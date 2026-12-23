use super::*;

/// Config fragment opening up private address space.
///
/// Every target in these tests is on loopback, which the destination policy refuses by default — as
/// it must, since that default is what stops a client from reaching services that trust
/// `127.0.0.1`. Tests that are *about* the policy build their own `[security]` section instead; see
/// `it_policy`.
pub const ALLOW_PRIVATE: &str = "[security]\nallow_private_networks = true\n";

/// The SNI gate on, naming only `localhost`, with loopback targets reachable.
pub const GATE_LOCALHOST: &str =
    "[security]\nallow_private_networks = true\nexpected_sni = [\"localhost\"]\n";

/// One second of idle timeout, with keep-alives off so nothing refreshes it.
///
/// Keep-alives have to be disabled explicitly: the default 20s interval would both fail validation
/// against a 1s timeout and, if it did not, keep the connection alive forever. A client that
/// connects and then says nothing is timed out by the server after about a second.
pub const IMPATIENT: &str = "[limits]\nmax_idle_timeout = 1\nkeep_alive_interval = 0\n";

/// A 2s idle timeout, which is also how long any one response may take.
///
/// Long enough that a deadline lapsing is a deliberate act rather than a slow machine, and short
/// enough for a test to wait out — twice, where it has to be: the connection-level bound of D76 is
/// two of these, so a test can tell one deadline from the other.
pub const DELIBERATE: &str = "[limits]\nmax_idle_timeout = 2\nkeep_alive_interval = 0\n";

/// RFC 9114 §4.4's order for a TCP CONNECT: the 200 after the target has connected, so a connect
/// that fails is answered with a 502, 503 or 504 and `Proxy-Status` rather than a stream reset
/// after an early 200 (D135).
///
/// A line of the `[limits]` table, not a whole fragment, because a table may be opened only once in
/// a file: it goes after a fragment that ends inside `[limits]` (`DELIBERATE`, `IMPATIENT`), or
/// after a `[limits]` header the test writes itself.
pub const RFC_ORDER: &str = "answer_before_connect = false\n";

/// A path under the system temp directory, named for this process.
///
/// The pid is what keeps two `cargo test` runs at once from writing to the same path; `name` is
/// what tells one caller's scratch from another's in a directory listing after a crash.
///
/// Leaf modules have their own (`scripts::scratch_tree`), since they may not use this module (D66).
pub fn scratch_path(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!("volto-{name}-{}", std::process::id()))
}

/// A directory that deletes itself when dropped.
///
/// However the test ends, including a panic: the run somebody is about to go and look at is exactly
/// the run whose scratch would otherwise be left behind, and what one of these holds may be TLS
/// secrets.
pub struct TempDir {
    path: PathBuf,
}

impl TempDir {
    pub fn new(tag: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let path = scratch_path(&format!(
            "test-{tag}-{}",
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// A running Volto server on an ephemeral loopback port.
pub struct TestServer {
    /// The address the server is listening on.
    pub addr: SocketAddr,
    /// The self-signed certificate clients must trust.
    pub ca: CertificateDer<'static>,
    /// Kept alive: it holds the certificate, key and configuration file.
    dir: TempDir,
    /// The configuration file on disk, which `reload` re-reads.
    config_path: PathBuf,
    /// Certificate and key paths, so a rewritten config can point at them again.
    cert: PathBuf,
    key: PathBuf,
    /// The `[log]` additions the server started with, which a rewritten config keeps.
    log_extra: String,
    /// Fires the graceful shutdown, exactly as the SIGTERM handler does.
    trigger: Trigger,
    /// Replaces the running configuration, exactly as the SIGHUP handler does.
    ///
    /// `None` only inside [`TestServer::restart`].
    reload: Option<ReloadHandle>,
    /// How many connections the endpoint holds; see [`TestServer::open_connections`].
    open_connections: Box<dyn Fn() -> usize + Send + Sync>,
    /// The bound server, until its accept loop is started.
    ///
    /// `Some` only between [`TestServer::bind_with`] and [`TestServer::serve`]. Every other
    /// constructor starts the loop before it returns, so for every other test this is `None` from
    /// the first line.
    unserved: Option<Server>,
    /// `None` until the accept loop is started, and again once it has been awaited by
    /// `wait_until_stopped`.
    task: Option<JoinHandle<Stopped>>,
}

impl TestServer {
    /// Generates a certificate, binds the server and starts its accept loop.
    ///
    /// Loopback targets are reachable and authentication is off, which is what every test that is
    /// not about the security policy wants.
    pub async fn start() -> Self {
        Self::start_with(ALLOW_PRIVATE).await
    }

    /// Removes the server's temporary directory immediately, for `static` test harnesses whose
    /// `Drop` never runs at process exit. Only call on servers that will not `reload()` or
    /// `restart()`.
    pub fn remove_dir_now(&self) {
        let _ = std::fs::remove_dir_all(self.dir.path());
    }

    /// Starts a server whose UDP sessions time out after `seconds`.
    ///
    /// Well below the RFC 9298 §3.1 recommendation, which the config layer warns about; tests
    /// cannot wait out a realistic timeout.
    pub async fn start_with_udp_timeout(seconds: u64) -> Self {
        Self::start_with(&format!(
            "[limits]\nudp_session_timeout = {seconds}\n{ALLOW_PRIVATE}"
        ))
        .await
    }

    /// Starts a server with `extra` spliced into its configuration file.
    ///
    /// `extra` is inserted directly after the `[server]` keys, so bare keys land in `[server]` and
    /// anything starting with a table header opens its own section.
    pub async fn start_with(extra: &str) -> Self {
        Self::start_with_log(extra, "").await
    }

    /// Starts a server with `extra` after the `[server]` keys and `log_extra` appended inside the
    /// `[log]` section.
    pub async fn start_with_log(extra: &str, log_extra: &str) -> Self {
        Self::start_named(extra, log_extra, &[]).await
    }

    /// [`TestServer::start_with`] with a certificate that also covers `names`.
    ///
    /// The escape hatch for the SNI gate (`it_sni_gate`), which is the one subject that needs *two*
    /// names a client can complete a handshake under: with a single-name certificate, "the gate let
    /// this through" and "the certificate did not match" are the same outcome from the client's
    /// side.
    pub async fn start_with_certificate_names(extra: &str, names: &[&str]) -> Self {
        Self::start_named(extra, "", names).await
    }

    /// [`TestServer::start_with`], with the server bound and served on `runtime`.
    ///
    /// The endpoint, its driver task and the accept loop are all created while `runtime` is the
    /// current runtime, and quinn's tokio runtime spawns with a bare `tokio::spawn`, so the
    /// endpoint driver, every connection driver and every task the server spawns run on `runtime`'s
    /// threads. The caller's runtime keeps only the client and the targets. `it_bench` uses this to
    /// count the proxy's CPU apart from theirs.
    pub fn start_on(runtime: &tokio::runtime::Handle, extra: &str) -> Self {
        let _entered = runtime.enter();
        let mut server = Self::bind_named(extra, "", &[]);
        server.serve();
        server
    }

    /// Binds the server and leaves its accept loop unstarted.
    ///
    /// The endpoint is live from here: quinn spawns its driver task when the endpoint is built, so
    /// a client's first Initial is received and queued as an `Incoming` with nothing to accept it.
    /// That is the only way a test can put a reload between a handshake's arrival and its
    /// acceptance, which is the window `Incoming::accept_with` exists to cover. Call
    /// [`Self::serve`] to start the loop.
    pub async fn bind_with(extra: &str) -> Self {
        Self::bind_named(extra, "", &[])
    }

    /// Starts the accept loop of a server bound by [`Self::bind_with`].
    pub fn serve(&mut self) {
        let server = self
            .unserved
            .take()
            .expect("the accept loop is only started once");
        self.task = Some(tokio::spawn(async move { server.run().await }));
    }

    /// The body behind all of the constructors above.
    async fn start_named(extra: &str, log_extra: &str, extra_names: &[&str]) -> Self {
        let mut server = Self::bind_named(extra, log_extra, extra_names);
        server.serve();
        server
    }

    /// Everything [`Self::start_named`] does except starting the accept loop.
    fn bind_named(extra: &str, log_extra: &str, extra_names: &[&str]) -> Self {
        let dir = TempDir::new("server");
        let mut subject = vec!["localhost".to_owned()];
        subject.extend(extra_names.iter().map(|name| (*name).to_owned()));
        let issued =
            rcgen::generate_simple_self_signed(subject).expect("generate self-signed certificate");

        let cert = dir.path().join("cert.pem");
        let key = dir.path().join("key.pem");
        std::fs::write(&cert, issued.cert.pem()).expect("write cert");
        std::fs::write(&key, issued.signing_key.serialize_pem()).expect("write key");
        let ca = issued.cert.der().clone();

        // Written to disk and read with `Config::load`, as production does, so `reload` has a file
        // to re-read.
        let config_path = dir.path().join("config.toml");
        std::fs::write(&config_path, config_text(&cert, &key, extra, log_extra))
            .expect("write config");
        // Private, as an installed file is: a file every local user can read draws a warning on
        // every reload. A rewrite below keeps the mode.
        std::fs::set_permissions(
            &config_path,
            std::os::unix::fs::PermissionsExt::from_mode(0o600),
        )
        .expect("make the config private");

        let config = Config::load(&config_path).expect("the test config must load");

        let server = Server::bind(Arc::new(config)).expect("bind server");
        let addr = server.local_addr().expect("local address");
        // Taken before the server moves into its task.
        let trigger = server.shutdown_trigger();
        let reload = server.reload_handle();
        let open_connections = Box::new(server.open_connections());

        Self {
            addr,
            ca,
            dir,
            config_path,
            cert,
            key,
            log_extra: log_extra.to_owned(),
            trigger,
            reload: Some(reload),
            open_connections,
            unserved: Some(server),
            task: None,
        }
    }

    /// Rewrites the configuration file with a new `extra` section and the `[log]` additions the
    /// server started with.
    ///
    /// Does not apply it: call [`Self::reload`], which is what `SIGHUP` does.
    pub fn rewrite_config(&self, extra: &str) {
        std::fs::write(
            &self.config_path,
            config_text(&self.cert, &self.key, extra, &self.log_extra),
        )
        .expect("rewrite config");
    }

    /// Writes a deliberately broken configuration file.
    pub fn write_invalid_config(&self, text: &str) {
        std::fs::write(&self.config_path, text).expect("write invalid config");
    }

    /// Applies the configuration file, exactly as the `SIGHUP` handler does.
    pub fn reload(&self) -> anyhow::Result<()> {
        self.reload
            .as_ref()
            .expect("a server is bound")
            .reload(&self.config_path)
            .map(|_| ())
    }

    /// How many connections the server's endpoint holds now, those in their draining period
    /// included. Zero once quinn has forgotten every connection it had.
    pub fn open_connections(&self) -> usize {
        (self.open_connections)()
    }

    /// The directory holding this server's certificate, key and config.
    pub fn dir(&self) -> &Path {
        self.dir.path()
    }

    /// Starts the graceful shutdown, as SIGTERM does in production.
    pub fn shutdown(&self) {
        self.trigger.fire();
    }

    /// Waits for the accept loop to return, i.e. for shutdown to complete.
    ///
    /// Panics if it takes longer than `within`, which is how the grace period is asserted to be an
    /// upper bound rather than a suggestion. The loop has to end as a shutdown: an endpoint lost on
    /// the way is a failure (D124).
    pub async fn wait_until_stopped(&mut self, within: Duration) {
        let task = self.task.take().expect("the server is only awaited once");
        let stopped = tokio::time::timeout(within, task)
            .await
            .expect("the server stopped within the timeout")
            .expect("the server task did not panic");
        assert_eq!(stopped, Stopped::Shutdown, "the accept loop's ending");
    }

    /// Shuts the server down gracefully, waits for it to stop, and starts a new one on the same
    /// address with the same certificate and configuration file.
    ///
    /// The old endpoint's socket may outlive its task for a moment, so the bind is retried until
    /// [`TIMEOUT`].
    pub async fn restart(&mut self) {
        self.shutdown();
        self.wait_until_stopped(STOP_TIMEOUT).await;

        let text = std::fs::read_to_string(&self.config_path).expect("read config");
        let text = text.replace(
            "listen = \"127.0.0.1:0\"",
            &format!("listen = \"{}\"", self.addr),
        );
        std::fs::write(&self.config_path, text).expect("rewrite config");
        let config = Arc::new(Config::load(&self.config_path).expect("the test config must load"));

        // Both hold a clone of the old endpoint, which keeps its socket open.
        self.reload = None;
        self.open_connections = Box::new(|| 0);

        let deadline = tokio::time::Instant::now() + TIMEOUT;
        let server = loop {
            match Server::bind(config.clone()) {
                Ok(server) => break server,
                Err(_) if tokio::time::Instant::now() < deadline => {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                Err(error) => panic!("rebind {}: {error:#}", self.addr),
            }
        };
        self.trigger = server.shutdown_trigger();
        self.reload = Some(server.reload_handle());
        self.open_connections = Box::new(server.open_connections());
        self.task = Some(tokio::spawn(async move { server.run().await }));
    }
}

/// A `[auth]` section granting `users` access.
pub fn auth_section(users: &[(&str, &str)]) -> String {
    let mut section = String::from("[auth]\nusers = [\n");
    for (username, password) in users {
        section.push_str(&format!(
            "  {{ username = \"{username}\", password = \"{password}\" }},\n"
        ));
    }
    section.push_str("]\n");
    section
}

/// An HTTP Basic credentials field value.
///
/// Encoded here rather than through the server's own decoder, so a bug in that decoder cannot make
/// these tests agree with it.
pub fn basic_credentials(username: &str, password: &str) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    let plain = format!("{username}:{password}").into_bytes();
    let mut token = String::new();

    for quantum in plain.chunks(3) {
        let mut bits: u32 = 0;
        for i in 0..3 {
            bits = (bits << 8) | u32::from(quantum.get(i).copied().unwrap_or(0));
        }
        for i in 0..quantum.len() + 1 {
            token.push(char::from(
                ALPHABET[((bits >> (18 - 6 * i)) & 0x3f) as usize],
            ));
        }
        for _ in quantum.len() + 1..4 {
            token.push('=');
        }
    }

    format!("Basic {token}")
}

/// Renders a test configuration file.
///
/// See [`TestServer::start_with`] for where `extra` lands. Written unindented: a TOML table header
/// must start its own line.
fn config_text(cert: &Path, key: &Path, extra: &str, log_extra: &str) -> String {
    format!(
        "{}{extra}\n[log]\nlevel = \"debug\"\n{log_extra}\n",
        server_table::server_section(cert, key, "127.0.0.1:0"),
    )
}

impl Drop for TestServer {
    fn drop(&mut self) {
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}

impl TestServer {
    /// The `[server]` table of this server's own file: loopback on any port, and its certificate
    /// pair. For a test that writes a whole file with [`Self::write_invalid_config`].
    pub fn server_section(&self) -> String {
        server_table::server_section(&self.cert, &self.key, "127.0.0.1:0")
    }
}

/// Two requests that name no tunnel `server` serves: a method other than CONNECT, and a CONNECT
/// whose `:protocol` is one it does not implement.
pub fn requests_for_no_tunnel(server: &TestServer) -> [Request; 2] {
    let mut get = Request::new(Method::Other("GET".into()));
    get.scheme = Some("https".into());
    get.authority = Some(server.addr.to_string().into());
    get.path = Some("/".into());

    let mut connect_ip = Request::new(Method::Connect);
    connect_ip.scheme = Some("https".into());
    connect_ip.authority = Some(server.addr.to_string().into());
    connect_ip.path = Some("/.well-known/masque/ip/*/*/".into());
    connect_ip.protocol = Some("connect-ip".into());

    [get, connect_ip]
}
