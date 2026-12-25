//! Loopback connection pairs, for the tests of `quic` and of the modules that run over a QUIC
//! connection.

use std::sync::Arc;

use crate::quicapi::{self, crypto::QuicServerConfig};

/// [`loopback_pair`] on quinn's default transport parameters, which is what the tests in `h3` and
/// `tunnel` need.
pub(crate) async fn default_loopback_pair() -> (quicapi::Connection, quicapi::Connection) {
    loopback_pair(quicapi::TransportConfig::default()).await
}

/// A QUIC connection over the loopback whose server side uses `transport`, returned as the client's
/// side and the server's.
///
/// For the tests here and in `congestion` and `tunnel` that need a real connection.
pub(crate) async fn loopback_pair(
    transport: quicapi::TransportConfig,
) -> (quicapi::Connection, quicapi::Connection) {
    let (server_config, client_config) = loopback_configs(transport);
    let bind = "127.0.0.1:0".parse().expect("bind address");
    let server = quicapi::Endpoint::server(server_config, bind).expect("server endpoint");
    let addr = server.local_addr().expect("local address");
    let mut client = quicapi::Endpoint::client(bind).expect("client endpoint");
    client.set_default_client_config(client_config);

    // Both sides have to be driven for either handshake to finish.
    let (connection, accepted) = tokio::join!(
        client.connect(addr, "localhost").expect("start connecting"),
        async {
            server
                .accept()
                .await
                .expect("an incoming connection")
                .await
                .expect("the server side of the handshake")
        }
    );
    (
        connection.expect("the client side of the handshake"),
        accepted,
    )
}

/// A server configuration on a fresh self-signed certificate for `localhost`, whose transport is
/// `transport`, and a client configuration that trusts it. Both speak `h3`.
///
/// The certificate is generated here rather than taken from `tests/common`, which the lib target
/// cannot reach.
pub(crate) fn loopback_configs(
    transport: quicapi::TransportConfig,
) -> (quicapi::ServerConfig, quicapi::ClientConfig) {
    loopback_configs_named(transport, vec!["localhost".to_owned()])
}

/// [`loopback_configs`] on a certificate for `names`. A long list makes the server's handshake
/// flight span more datagrams.
pub(crate) fn loopback_configs_named(
    transport: quicapi::TransportConfig,
    names: Vec<String>,
) -> (quicapi::ServerConfig, quicapi::ClientConfig) {
    let issued =
        rcgen::generate_simple_self_signed(names).expect("generate a self-signed certificate");
    let certificate = issued.cert.der().clone();
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(issued.signing_key.serialize_der().into());

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut server_crypto = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3")
        .with_no_client_auth()
        .with_single_cert(vec![certificate.clone()], key)
        .expect("certificate and key");
    server_crypto.alpn_protocols = vec![b"h3".to_vec()];
    let mut server_config = quicapi::ServerConfig::with_crypto(Arc::new(
        QuicServerConfig::try_from(server_crypto).expect("quic tls"),
    ));
    server_config.transport_config(Arc::new(transport));

    let mut roots = rustls::RootCertStore::empty();
    roots.add(certificate).expect("trust the certificate");
    let mut client_crypto = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3")
        .with_root_certificates(roots)
        .with_no_client_auth();
    client_crypto.alpn_protocols = vec![b"h3".to_vec()];
    let client_config = quicapi::ClientConfig::new(Arc::new(
        quicapi::crypto::QuicClientConfig::try_from(client_crypto).expect("quic tls"),
    ));
    (server_config, client_config)
}

/// Writes 64 KiB chunks on one unread stream until the peer's connection window (`DATA_BLOCKED`)
/// or stream window (`STREAM_DATA_BLOCKED`) is exhausted, returning `(bytes_written,
/// hit_data_blocked)`.
pub(super) async fn fill_unread_stream(
    client: &quicapi::Connection,
    send: &mut quicapi::SendStream,
    timeout: std::time::Duration,
) -> (u64, bool) {
    let chunk = vec![0u8; 64 * 1024];
    let spent_data = client.stats().frame_tx.data_blocked;
    let spent_stream = client.stats().frame_tx.stream_data_blocked;
    let fill = async {
        let mut written_total = 0u64;
        loop {
            tokio::select! {
                written = send.write(&chunk) => {
                    let written = written.expect("peer must accept stream data");
                    written_total += u64::try_from(written).expect("fits in u64");
                }
                () = tokio::time::sleep(std::time::Duration::from_millis(10)) => {
                    let frames = client.stats().frame_tx;
                    if frames.data_blocked > spent_data {
                        return (written_total, true);
                    }
                    if frames.stream_data_blocked > spent_stream {
                        return (written_total, false);
                    }
                }
            }
        }
    };
    tokio::time::timeout(timeout, fill)
        .await
        .expect("unread stream fill must hit flow control within timeout")
}
