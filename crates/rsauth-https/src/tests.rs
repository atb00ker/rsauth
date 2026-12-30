//! The TLS configuration, the root certificates, the fetch over hybrid post-quantum TLS, and the
//! URL rules.

use std::io;
use std::sync::Mutex;

use rcgen::{CertifiedKey, generate_simple_self_signed};
use rustls::crypto::aws_lc_rs::{self, kx_group};
use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::version::TLS13;
use rustls::{NamedGroup, ServerConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;
use tracing_subscriber::fmt::MakeWriter;

use super::*;
use crate::cache::causes;

/// A one-request HTTPS server on the loopback host with a fresh self-signed certificate,
/// TLS 1.3 only, that offers just the key exchange `groups` and answers `body`. Returns the
/// roots that trust it, its port, and the task that yields the group it negotiated.
async fn serve(
    groups: Vec<&'static dyn SupportedKxGroup>,
    body: &'static str,
) -> (RootCertStore, u16, JoinHandle<Option<NamedGroup>>) {
    let CertifiedKey { cert, signing_key } =
        generate_simple_self_signed(vec!["127.0.0.1".to_owned()]).expect("certificate");
    let mut roots = RootCertStore::empty();
    roots.add(cert.der().clone()).expect("root");
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(signing_key.serialize_der()));
    let provider = CryptoProvider {
        kx_groups: groups,
        ..aws_lc_rs::default_provider()
    };
    let config = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&TLS13])
        .expect("versions")
        .with_no_client_auth()
        .with_single_cert(vec![cert.der().clone()], key)
        .expect("server configuration");
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
    let port = listener.local_addr().expect("address").port();
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let server = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.expect("connection");
        let mut stream = acceptor.accept(socket).await.expect("handshake");
        let group = stream
            .get_ref()
            .1
            .negotiated_key_exchange_group()
            .map(SupportedKxGroup::name);
        let mut request = Vec::new();
        let mut buffer = [0; 1024];
        while !request.windows(4).any(|window| window == b"\r\n\r\n") {
            let read = stream.read(&mut buffer).await.expect("request");
            if read == 0 {
                break;
            }
            request.extend_from_slice(&buffer[..read]);
        }
        let head = format!(
            "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
            body.len()
        );
        stream
            .write_all(format!("{head}{body}").as_bytes())
            .await
            .expect("response");
        stream.shutdown().await.ok();
        group
    });
    (roots, port, server)
}

/// Servers that offer only the hybrid group, and servers that list classical groups first:
/// rustls servers pick the first group in the client's order that they support, so the
/// second case checks that the client prefers `X25519MLKEM768`, not only that it offers it.
fn servers() -> [Vec<&'static dyn SupportedKxGroup>; 2] {
    [
        vec![kx_group::X25519MLKEM768],
        vec![
            kx_group::X25519,
            kx_group::SECP256R1,
            kx_group::X25519MLKEM768,
        ],
    ]
}

#[test]
fn prefers_hybrid_post_quantum_key_exchange() {
    let tls = config(RootCertStore::empty(), KeyExchange::PreferHybrid).expect("configuration");
    let groups: Vec<NamedGroup> = tls
        .crypto_provider()
        .kx_groups
        .iter()
        .map(|group| group.name())
        .collect();
    assert_eq!(groups.first(), Some(&NamedGroup::X25519MLKEM768));
    assert!(groups.contains(&NamedGroup::X25519), "classical fallback");
}

#[tokio::test]
async fn fetches_over_hybrid_post_quantum_tls() {
    for groups in servers() {
        let (roots, port, server) = serve(groups, r#"{"keys":[]}"#).await;
        let fetcher = Fetcher::with(
            config(roots, KeyExchange::PreferHybrid).expect("configuration"),
            Matcher::builder().build(),
        );
        let body = fetcher
            .get(&format!("https://127.0.0.1:{port}/keys"))
            .await
            .expect("fetched");
        assert_eq!(body, br#"{"keys":[]}"#);
        let group = server.await.expect("server");
        assert_eq!(group, Some(NamedGroup::X25519MLKEM768));
    }
}

#[test]
fn hybrid_only_offers_nothing_else() {
    let tls = config(RootCertStore::empty(), KeyExchange::HybridOnly).expect("configuration");
    let groups: Vec<NamedGroup> = tls
        .crypto_provider()
        .kx_groups
        .iter()
        .map(|group| group.name())
        .collect();
    assert_eq!(groups, vec![NamedGroup::X25519MLKEM768]);
}

#[tokio::test]
async fn hybrid_only_reaches_hybrid_servers_and_refuses_classical_ones() {
    for groups in servers() {
        let (roots, port, server) = serve(groups, "{}").await;
        let fetcher = Fetcher::with(
            config(roots, KeyExchange::HybridOnly).expect("configuration"),
            Matcher::builder().build(),
        );
        fetcher
            .get(&format!("https://127.0.0.1:{port}/keys"))
            .await
            .expect("fetched");
        assert_eq!(
            server.await.expect("server"),
            Some(NamedGroup::X25519MLKEM768)
        );
    }
    let (roots, port, server) = serve(vec![kx_group::X25519, kx_group::SECP256R1], "{}").await;
    let fetcher = Fetcher::with(
        config(roots, KeyExchange::HybridOnly).expect("configuration"),
        Matcher::builder().build(),
    );
    assert!(
        fetcher
            .get(&format!("https://127.0.0.1:{port}/keys"))
            .await
            .is_err()
    );
    server.abort();
}

#[test]
fn refuses_urls_it_must_not_fetch() {
    let fetcher = Fetcher::new(false).expect("client");
    for url in [
        "http://127.0.0.1/keys",
        "http://auth.example.com/keys",
        "ftp://auth.example.com/keys",
        "/keys",
    ] {
        let error = fetcher.check(url).expect_err("refused");
        assert_eq!(error.to_string(), "only https URLs are fetched", "{url}");
    }
    let loopback = fetcher.loopback();
    for url in [
        "http://auth.example.com/.well-known/openid-configuration",
        "http://localhost.example.com/keys",
        "ftp://auth.example.com/keys",
        "/keys",
    ] {
        let error = loopback.check(url).expect_err("refused");
        assert!(error.to_string().contains("only https"), "{url}: {error}");
    }
    for url in [
        "http://localhost:8080/keys",
        "http://[::1]/keys",
        "https://auth.example.com/keys",
    ] {
        assert!(loopback.check(url).is_ok(), "{url}");
    }
    assert!(loopback.check("not a url").is_err());
}

#[test]
fn knows_the_loopback_hosts() {
    for host in ["localhost", "LOCALHOST", "127.0.0.1", "[::1]"] {
        assert!(is_loopback(host), "{host}");
    }
    for host in ["127.0.0.2", "localhost.example.com", "example.com"] {
        assert!(!is_loopback(host), "{host}");
    }
}

#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<u8>>>);

impl io::Write for Log {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().expect("lock").extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for Log {
    type Writer = Self;

    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

#[test]
fn a_wrong_certificate_path_is_logged_with_the_use_of_the_bundled_list() {
    let log = Log::default();
    let subscriber = tracing_subscriber::fmt().with_writer(log.clone()).finish();
    // Global, since a thread's own subscriber can miss a line that another test logged first.
    tracing::subscriber::set_global_default(subscriber).expect("the only global subscriber");
    let path = std::path::Path::new("/nonexistent/operator-roots.pem");
    let roots = roots(rustls_native_certs::load_certs_from_paths(Some(path), None));
    assert!(!roots.is_empty(), "the bundled roots");
    let logged = String::from_utf8(log.0.lock().expect("lock").clone()).expect("utf-8");
    for text in [
        "rsauth.https.roots.load-failed",
        "/nonexistent/operator-roots.pem",
        "rsauth.https.roots.bundled",
    ] {
        assert!(logged.contains(text), "{logged}");
    }
}

#[test]
fn a_failed_fetch_is_logged_with_its_causes() {
    let cause = io::Error::other("invalid peer certificate");
    let step = io::Error::other(Step(cause));
    assert_eq!(
        causes(&step),
        "client error (Connect): invalid peer certificate"
    );
}

/// An error like that of an HTTP client: it names its own step and keeps the cause.
#[derive(Debug)]
struct Step(io::Error);

impl std::fmt::Display for Step {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("client error (Connect)")
    }
}

impl std::error::Error for Step {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}
