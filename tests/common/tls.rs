use super::*;
use volto::h3api::{Connection, Stream};

/// ALPN identifiers padded until a ClientHello cannot fit in one Initial packet.
///
/// A first flight larger than an Initial packet is what the SNI gate's socket-level check
/// deliberately lets through, so this is the way to reach the branch behind it. `h3` stays on the
/// list and is what gets negotiated: the server offers only `h3`, so its ALPN callback can choose
/// nothing else.
pub fn bulk_alpn() -> Vec<String> {
    let mut alpn = vec!["h3".to_owned()];
    alpn.extend((0..8).map(|i| format!("{i}{}", "padding-".repeat(31))));
    alpn
}

/// A bare quinn server endpoint on a loopback port, with a self-signed certificate for `localhost`
/// and the `h3` ALPN, and quinn's default endpoint configuration.
///
/// [`TestServer`] is the whole proxy and hands nothing of its connections back. A test that needs
/// the server side of a connection in its own hands, or a server that is quinn's and not volto's,
/// builds it here. TLS 1.3, the `h3` ALPN and a loopback port are what `volto::tls` and
/// `volto::quic` would have produced.
pub fn h3_server_endpoint() -> (quicapi::Endpoint, CertificateDer<'static>) {
    server_endpoint(&["h3"], quicapi::TransportConfig::default())
}

/// Accepts one connection on `endpoint`, the server half of HTTP/3 on it, and one request on that,
/// and returns the QUIC connection, the HTTP/3 connection and the request's stream.
#[track_caller]
pub fn one_request(
    endpoint: &quicapi::Endpoint,
) -> impl Future<Output = (quicapi::Connection, Connection, Stream)> + '_ {
    let caller = Location::caller();
    async move {
        let quic = endpoint
            .accept()
            .await
            .unwrap_or_else(|| panic!("at {caller}: no incoming connection"))
            .await
            .unwrap_or_else(|error| panic!("at {caller}: the QUIC handshake failed: {error}"));
        let mut connection = Connection::handshake(
            quic.clone(),
            TIMEOUT,
            volto::quic::SEND_WINDOW,
            Arc::default(),
            false,
        )
        .await
        .unwrap_or_else(|error| panic!("at {caller}: the HTTP/3 handshake failed: {error}"));
        let (_, stream) = connection
            .accept()
            .await
            .unwrap_or_else(|error| panic!("at {caller}: no request arrived: {error}"))
            .resolve()
            .await
            .unwrap_or_else(|error| panic!("at {caller}: the request's headers failed: {error}"));
        (quic, connection, stream)
    }
}

/// [`h3_server_endpoint`] offering `alpn` and running on `transport`.
pub fn server_endpoint(
    alpn: &[&str],
    transport: quicapi::TransportConfig,
) -> (quicapi::Endpoint, CertificateDer<'static>) {
    server_endpoint_with(alpn, transport, |_| {})
}

/// [`server_endpoint`], with `configure` given the server configuration before the bind, for a
/// test that needs one of quinn's server settings that volto sets from a constant.
pub fn server_endpoint_with(
    alpn: &[&str],
    transport: quicapi::TransportConfig,
    configure: impl FnOnce(&mut quicapi::ServerConfig),
) -> (quicapi::Endpoint, CertificateDer<'static>) {
    let issued = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
        .expect("generate a self-signed certificate");
    let certificate = issued.cert.der().clone();
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(issued.signing_key.serialize_der().into());

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut crypto = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3")
        .with_no_client_auth()
        .with_single_cert(vec![certificate.clone()], key)
        .expect("a usable certificate and key");
    crypto.alpn_protocols = alpn.iter().map(|p| p.as_bytes().to_vec()).collect();

    let mut config = quicapi::ServerConfig::with_crypto(Arc::new(
        quinn::crypto::rustls::QuicServerConfig::try_from(crypto).expect("quic tls"),
    ));
    config.transport_config(Arc::new(transport));
    configure(&mut config);
    let endpoint = quicapi::Endpoint::server(config, "127.0.0.1:0".parse().expect("bind address"))
        .expect("bind the server endpoint");

    (endpoint, certificate)
}

/// A rustls TLS configuration with no identity at all, as a source of Initial keys for building
/// packets.
///
/// Initial keys depend on the client's Destination Connection ID alone (RFC 9001 §5.2), never on
/// the server's certificate. So a configuration with no certificate derives the keys the server
/// derives. The resolver is never asked for anything: nothing here starts a TLS session. The
/// packets are built by rustls and opened by the server's own code (`tls::awslc::keys`).
pub fn nameless_crypto() -> Arc<dyn quicapi::crypto::ServerConfig> {
    /// A resolver with nothing to present.
    #[derive(Debug)]
    struct NoIdentity;

    impl rustls::server::ResolvesServerCert for NoIdentity {
        fn resolve(
            &self,
            _: rustls::server::ClientHello<'_>,
        ) -> Option<Arc<rustls::sign::CertifiedKey>> {
            None
        }
    }

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let crypto = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("the aws-lc-rs crypto provider supports TLS 1.3")
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(NoIdentity));

    Arc::new(
        quinn::crypto::rustls::QuicServerConfig::try_from(crypto)
            .expect("a TLS 1.3 configuration carries an initial cipher suite"),
    )
}

/// A `quicapi::ClientConfig` built on rustls trusting `ca` with the `h3` ALPN.
pub fn rustls_quic_client_config(ca: &CertificateDer<'static>) -> quicapi::ClientConfig {
    let crypto = rustls_client(&Offer::Plain, None, roots_of(ca), &["h3"]);
    quinn::ClientConfig::new(Arc::new(
        QuicClientConfig::try_from(crypto).expect("quic tls"),
    ))
}

/// A QUIC client endpoint that trusts `ca` and offers `alpn`.
pub fn client_endpoint(ca: &CertificateDer<'static>, alpn: &[&str]) -> quicapi::Endpoint {
    client_endpoint_with(ca, alpn, None)
}

/// [`client_endpoint`] built on transport parameters the caller chose.
///
/// The escape hatch for tests whose subject is what the *peer's* transport parameters do to the
/// server (a client that grants no unidirectional streams, say, which is a legal QUIC peer and an
/// impossible HTTP/3 one).
pub fn client_endpoint_with_transport(
    ca: &CertificateDer<'static>,
    alpn: &[&str],
    transport: quicapi::TransportConfig,
) -> quicapi::Endpoint {
    client_endpoint_with(ca, alpn, Some(transport))
}

/// Transport parameters for a peer that leaves no room for an answer.
///
/// 24 bytes of connection-level allowance. The server's control stream takes 19 of them (its type
/// byte and an 18-byte SETTINGS frame), and its two QPACK streams take one type byte each, so 3 are
/// left, less than any response. Nothing that uses this reads the server's unidirectional streams,
/// so those 21 bytes are never credited back. One more SETTINGS pair would leave no room for the
/// QPACK stream types.
///
/// The keep-alive is what makes such a test about the application's deadline: with it, the
/// transport's own idle timeout can never be the thing that ends anything.
pub fn windowless_transport() -> quicapi::TransportConfig {
    let mut transport = quicapi::TransportConfig::default();
    transport.receive_window(24u32.into());
    transport.stream_receive_window(24u32.into());
    transport.keep_alive_interval(Some(Duration::from_millis(100)));
    transport
}

fn client_endpoint_with(
    ca: &CertificateDer<'static>,
    alpn: &[&str],
    transport: Option<quicapi::TransportConfig>,
) -> quicapi::Endpoint {
    endpoint_from(
        rustls_client(&Offer::Plain, None, roots_of(ca), alpn),
        transport,
    )
}

/// How a test client offers ECH.
#[derive(Clone, Debug)]
pub enum Offer {
    /// No ECH extension.
    Plain,
    /// ECH under this ECHConfigList.
    Ech(Vec<u8>),
    /// A GREASE ECH extension, which no key opens.
    Grease,
}

/// The rustls `EchMode` for `offer`, or none.
fn ech_mode(offer: &Offer) -> Option<EchMode> {
    match offer {
        Offer::Plain => None,
        Offer::Ech(list) => Some(EchMode::from(
            EchConfig::new(
                EchConfigListBytes::from(list.clone()),
                hpke::ALL_SUPPORTED_SUITES,
            )
            .expect("rustls reads the list"),
        )),
        Offer::Grease => {
            let suite = hpke::DH_KEM_X25519_HKDF_SHA256_AES_128;
            let (placeholder, _) =
                rustls::crypto::hpke::Hpke::generate_key_pair(suite).expect("a GREASE key");
            Some(EchMode::from(EchGreaseConfig::new(suite, placeholder)))
        }
    }
}

/// A store of trust roots holding `ca` alone.
pub fn roots_of(ca: &CertificateDer<'static>) -> rustls::RootCertStore {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca.clone()).expect("trust the test CA");
    roots
}

/// Sends a key share for the first group alone. rustls sends both a post-quantum and a classical
/// share by default, and the tests that draw a HelloRetryRequest rest on sending only the first
/// group (one the server does not take, with no share for the group it does).
#[derive(Debug)]
struct FirstGroupOnly;

impl rustls::client::KeyShareSelector for FirstGroupOnly {
    fn select_key_shares(
        &self,
        _hint: Option<usize>,
        _supported: &[&'static dyn SupportedKxGroup],
    ) -> rustls::client::KeyShareSelection {
        rustls::client::KeyShareSelection::new().with(0)
    }
}

/// A rustls client configuration on aws-lc-rs: TLS 1.3, offering `offer`, with the key exchange
/// `groups` in that order (the provider's own list when `None`), trusting `roots` and offering
/// `alpn`.
///
/// rustls, not the server's TLS (AWS-LC's libssl), so the client end of every handshake is an
/// independent implementation.
pub fn rustls_client(
    offer: &Offer,
    groups: Option<&[&'static dyn SupportedKxGroup]>,
    roots: rustls::RootCertStore,
    alpn: &[&str],
) -> rustls::ClientConfig {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    if let Some(groups) = groups {
        provider.kx_groups = groups.to_vec();
    }
    let builder = rustls::ClientConfig::builder_with_provider(Arc::new(provider));
    let builder = match ech_mode(offer) {
        Some(mode) => builder.with_ech(mode).expect("ECH with TLS 1.3"),
        None => builder
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3"),
    };
    let mut config = builder.with_root_certificates(roots).with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|p| p.as_bytes().to_vec()).collect();
    if groups.is_some() {
        config.kx_selector = &FirstGroupOnly;
    }
    config
}

/// A quinn client endpoint on loopback using `crypto`, with `transport` when given and quinn's
/// defaults otherwise.
pub fn endpoint_from(
    crypto: rustls::ClientConfig,
    transport: Option<quicapi::TransportConfig>,
) -> quicapi::Endpoint {
    let mut client_config = quinn::ClientConfig::new(Arc::new(
        QuicClientConfig::try_from(crypto).expect("quic tls"),
    ));
    if let Some(transport) = transport {
        client_config.transport_config(Arc::new(transport));
    }

    let mut endpoint =
        quicapi::Endpoint::client("127.0.0.1:0".parse().expect("bind address")).expect("client");
    endpoint.set_default_client_config(client_config);
    endpoint
}

/// The ALPN identifier the handshake of `connection` agreed on, from the handshake data of quinn's
/// rustls provider.
pub fn negotiated_alpn(connection: &quicapi::Connection) -> Option<Vec<u8>> {
    connection
        .handshake_data()
        .expect("handshake data")
        .downcast::<quinn::crypto::rustls::HandshakeData>()
        .expect("rustls handshake data")
        .protocol
}

/// Opens a raw QUIC connection to the server, without HTTP/3 on top.
pub async fn connect_quic(server: &TestServer) -> (quicapi::Endpoint, quicapi::Connection) {
    let endpoint = client_endpoint(&server.ca, &["h3"]);
    let connection = finish_connect(&endpoint, server.addr)
        .await
        .expect("handshake");

    (endpoint, connection)
}

/// Drives one QUIC handshake to `addr` to whatever end it reaches.
///
/// The handshake's *outcome* is returned rather than asserted, because several tests are about one
/// that must fail (a connection past `max_connections`, a client left trusting a certificate that
/// has been replaced). Only taking longer than [`TIMEOUT`] is a failure of the test rather than a
/// result, and that is what panics.
#[track_caller]
pub fn finish_connect(
    endpoint: &quicapi::Endpoint,
    addr: SocketAddr,
) -> impl Future<Output = Result<quicapi::Connection, quicapi::ConnectionError>> + '_ {
    finish_connect_as(endpoint, addr, "localhost")
}

/// [`finish_connect`] asking for `server_name` instead of `localhost`.
///
/// The name goes into the ClientHello's `server_name` extension and is also what the client
/// verifies the certificate against, so a test using this is choosing both at once, which is what
/// makes it the way to drive the SNI gate.
#[track_caller]
pub fn finish_connect_as<'a>(
    endpoint: &'a quicapi::Endpoint,
    addr: SocketAddr,
    server_name: &'a str,
) -> impl Future<Output = Result<quicapi::Connection, quicapi::ConnectionError>> + 'a {
    let caller = Location::caller();
    async move {
        let connecting = endpoint
            .connect(addr, server_name)
            .expect("start connecting");

        tokio::time::timeout(TIMEOUT, connecting)
            .await
            .unwrap_or_else(|_| {
                panic!("the handshake to {addr} started at {caller} took longer than {TIMEOUT:?}")
            })
    }
}

/// Opens a QUIC connection that keeps itself alive and never says anything.
///
/// The keep-alive is what makes a test using this about an *application* bound rather than about
/// the transport's: with it, every ACK restarts the server's idle timer, so the transport can never
/// be the thing that closes the connection and only an application bound can be.
#[track_caller]
pub fn silent_peer(
    server: &TestServer,
) -> impl Future<Output = (quicapi::Endpoint, quicapi::Connection)> + use<> {
    let caller = Location::caller();
    let ca = server.ca.clone();
    let addr = server.addr;

    async move {
        let mut transport = quicapi::TransportConfig::default();
        transport.keep_alive_interval(Some(Duration::from_millis(100)));

        let endpoint = client_endpoint_with_transport(&ca, &["h3"], transport);
        let connection = finish_connect(&endpoint, addr)
            .await
            .unwrap_or_else(|error| panic!("the handshake at {caller} failed: {error}"));

        (endpoint, connection)
    }
}

/// How long a client that is meant to hear nothing waits before it gives up.
///
/// The client's own idle timeout, which turns silence into `ConnectionError::TimedOut` rather than
/// into quinn's 30-second default. Two seconds, so a loaded machine cannot pass a slow reply off as
/// no reply.
pub const CLIENT_IDLE: Duration = Duration::from_secs(2);

/// Client transport parameters that give up on a silent server after [`CLIENT_IDLE`]. Keep-alives
/// are off, or the client would keep alive a connection the server never opened.
pub fn impatient_transport() -> quicapi::TransportConfig {
    let mut transport = quicapi::TransportConfig::default();
    transport.max_idle_timeout(Some(CLIENT_IDLE.try_into().expect("a legal idle timeout")));
    transport.keep_alive_interval(None);
    transport
}

/// A quinn client on rustls trusting `ca`, with `offer`, the key exchange `groups` in that order,
/// the `h3` ALPN and [`impatient_transport`], so that silence is a fast `TimedOut`.
pub fn impatient_rustls(
    ca: &CertificateDer<'static>,
    offer: &Offer,
    groups: &[&'static dyn SupportedKxGroup],
) -> quicapi::Endpoint {
    endpoint_from(
        rustls_client(offer, Some(groups), roots_of(ca), &["h3"]),
        Some(impatient_transport()),
    )
}

/// A raw QUIC connection to `server` on [`windowless_transport`], for a test whose subject is a
/// response the server cannot deliver.
#[track_caller]
pub fn windowless_connection(
    server: &TestServer,
) -> impl Future<Output = (quicapi::Endpoint, quicapi::Connection)> + '_ {
    windowless_connection_at(server, Location::caller())
}

/// [`windowless_connection`] with `caller` already captured.
pub async fn windowless_connection_at(
    server: &TestServer,
    caller: &'static Location<'static>,
) -> (quicapi::Endpoint, quicapi::Connection) {
    let endpoint = client_endpoint_with_transport(&server.ca, &["h3"], windowless_transport());
    let connection = finish_connect(&endpoint, server.addr)
        .await
        .unwrap_or_else(|error| panic!("the handshake at {caller} failed: {error}"));

    (endpoint, connection)
}
