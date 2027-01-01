use crate::executor::DefaultTokioExecutor;
use crate::protocols;
use crate::protocols::dns::DnsResolver;
use crate::restrictions::types;
use crate::restrictions::types::{AllowConfig, MatchConfig, RestrictionConfig, RestrictionsRules};
use crate::somark::SoMark;
use crate::tunnel::client::{WsClient, WsClientConfig};
use crate::tunnel::listeners::{TcpTunnelListener, UdpTunnelListener};
use crate::tunnel::server::{WsServer, WsServerConfig};
use crate::tunnel::transport::{TransportAddr, TransportScheme};
use bytes::BytesMut;
use futures_util::StreamExt;
use hyper::http::HeaderValue;
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use regex::Regex;
use rstest::{fixture, rstest};
use scopeguard::defer;
use serial_test::serial;
use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::pin;
use url::Host;

#[fixture]
fn dns_resolver() -> DnsResolver {
    DnsResolver::new_from_urls(&[], None, SoMark::new(None), true).expect("Cannot create DNS resolver")
}

#[fixture]
fn server_no_tls(dns_resolver: DnsResolver) -> WsServer {
    let server_config = WsServerConfig {
        socket_so_mark: SoMark::new(None),
        bind: "127.0.0.1:8080".parse().unwrap(),
        websocket_ping_frequency: Some(Duration::from_secs(10)),
        timeout_connect: Duration::from_secs(10),
        websocket_mask_frame: false,
        tls: None,
        dns_resolver,
        restriction_config: None,
        http_proxy: None,
        remote_server_idle_timeout: Duration::from_secs(30),
    };
    WsServer::new(server_config, DefaultTokioExecutor::default())
}

#[fixture]
async fn client_ws(dns_resolver: DnsResolver) -> WsClient {
    let client_config = WsClientConfig {
        remote_addr: TransportAddr::new(TransportScheme::Ws, Host::Ipv4("127.0.0.1".parse().unwrap()), 8080, None)
            .unwrap(),
        socket_so_mark: SoMark::new(None),
        http_upgrade_path_prefix: "wstunnel".to_string(),
        http_upgrade_credentials: None,
        http_headers: HashMap::new(),
        http_headers_file: None,
        http_header_host: HeaderValue::from_static("127.0.0.1:8080"),
        timeout_connect: Duration::from_secs(10),
        websocket_ping_frequency: Some(Duration::from_secs(10)),
        websocket_mask_frame: false,
        dns_resolver,
        http_proxy: None,
    };

    WsClient::new(
        client_config,
        1,
        Duration::from_secs(1),
        Duration::from_secs(1),
        DefaultTokioExecutor::default(),
    )
    .await
    .unwrap()
}

#[fixture]
fn no_restrictions() -> RestrictionsRules {
    pub fn default_host() -> Regex {
        Regex::new("^.*$").unwrap()
    }

    pub fn default_cidr() -> Vec<IpNet> {
        vec![IpNet::V4(Ipv4Net::default()), IpNet::V6(Ipv6Net::default())]
    }

    let tunnels = types::AllowConfig::Tunnel(types::AllowTunnelConfig {
        protocol: vec![],
        port: vec![],
        host: default_host(),
        cidr: default_cidr(),
    });
    let reverse_tunnel = AllowConfig::ReverseTunnel(types::AllowReverseTunnelConfig {
        protocol: vec![],
        port: vec![],
        port_mapping: Default::default(),
        cidr: default_cidr(),
        unix_path: default_host(),
    });

    RestrictionsRules {
        restrictions: vec![RestrictionConfig {
            name: "".to_string(),
            r#match: vec![MatchConfig::Any],
            allow: vec![tunnels, reverse_tunnel],
        }],
    }
}

const TUNNEL_LISTEN: (SocketAddr, Host) = (
    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 1), 9998)),
    Host::Ipv4(Ipv4Addr::new(127, 0, 0, 1)),
);
const ENDPOINT_LISTEN: (SocketAddr, Host) = (
    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 1), 9999)),
    Host::Ipv4(Ipv4Addr::new(127, 0, 0, 1)),
);

#[rstest]
#[timeout(Duration::from_secs(10))]
#[tokio::test]
#[serial]
async fn test_tcp_tunnel(
    #[future] client_ws: WsClient,
    server_no_tls: WsServer,
    no_restrictions: RestrictionsRules,
    dns_resolver: DnsResolver,
) {
    let server_h = tokio::spawn(server_no_tls.serve(no_restrictions));
    defer! { server_h.abort(); };

    let client_ws = client_ws.await;

    let server = TcpTunnelListener::new(TUNNEL_LISTEN.0, (ENDPOINT_LISTEN.1, ENDPOINT_LISTEN.0.port()), false)
        .await
        .unwrap();
    tokio::spawn(async move {
        client_ws.run_tunnel(server).await.unwrap();
    });

    let mut tcp_listener = protocols::tcp::run_server(ENDPOINT_LISTEN.0, false).await.unwrap();
    let mut client = protocols::tcp::connect(
        &TUNNEL_LISTEN.1,
        TUNNEL_LISTEN.0.port(),
        SoMark::new(None),
        Duration::from_secs(10),
        &dns_resolver,
    )
    .await
    .unwrap();

    client.write_all(b"Hello").await.unwrap();
    let mut dd = tcp_listener.next().await.unwrap().unwrap();
    let mut buf = BytesMut::new();
    dd.read_buf(&mut buf).await.unwrap();
    assert_eq!(&buf[..5], b"Hello");
    buf.clear();

    dd.write_all(b"world!").await.unwrap();
    client.read_buf(&mut buf).await.unwrap();
    assert_eq!(&buf[..6], b"world!");
}

#[rstest]
#[timeout(Duration::from_secs(10))]
#[tokio::test]
#[serial]
async fn test_udp_tunnel(
    #[future] client_ws: WsClient,
    server_no_tls: WsServer,
    no_restrictions: RestrictionsRules,
    dns_resolver: DnsResolver,
) {
    let server_h = tokio::spawn(server_no_tls.serve(no_restrictions));
    defer! { server_h.abort(); };

    let client_ws = client_ws.await;

    let server = UdpTunnelListener::new(TUNNEL_LISTEN.0, (ENDPOINT_LISTEN.1, ENDPOINT_LISTEN.0.port()), None)
        .await
        .unwrap();
    tokio::spawn(async move {
        client_ws.run_tunnel(server).await.unwrap();
    });

    let udp_listener = protocols::udp::run_server(ENDPOINT_LISTEN.0, None, |_| Ok(()), |s| Ok(s.clone()))
        .await
        .unwrap();
    let mut client = protocols::udp::connect(
        &TUNNEL_LISTEN.1,
        TUNNEL_LISTEN.0.port(),
        Duration::from_secs(10),
        SoMark::new(None),
        &dns_resolver,
    )
    .await
    .unwrap();

    client.write_all(b"Hello").await.unwrap();
    pin!(udp_listener);
    let dd = udp_listener.next().await.unwrap().unwrap();
    pin!(dd);
    let mut buf = BytesMut::new();
    dd.read_buf(&mut buf).await.unwrap();
    assert_eq!(&buf[..5], b"Hello");
    buf.clear();

    dd.writer().write_all(b"world!").await.unwrap();
    client.read_buf(&mut buf).await.unwrap();
    assert_eq!(&buf[..6], b"world!");
}

//#[rstest]
//#[timeout(Duration::from_secs(10))]
//#[tokio::test]
//async fn test_socks5_tunnel(
//    #[future] client_ws: WsClient,
//    server_no_tls: WsServer,
//    no_restrictions: RestrictionsRules,
//    dns_resolver: DnsResolver,
//) {
//    let server_h = tokio::spawn(server_no_tls.serve(no_restrictions));
//    defer! { server_h.abort(); };
//
//    let client_ws = client_ws.await;
//
//    let server = Socks5TunnelListener::new(TUNNEL_LISTEN.0, None, None).await.unwrap();
//    tokio::spawn(async move { client_ws.run_tunnel(server).await.unwrap(); });
//
//    let socks5_listener = protocols::socks5::run_server(ENDPOINT_LISTEN.0, None, None).await.unwrap();
//    let mut client = protocols::tcp::connect(&TUNNEL_LISTEN.1, TUNNEL_LISTEN.0.port(), None, Duration::from_secs(10), &dns_resolver).await.unwrap();
//
//    client.write_all(b"Hello").await.unwrap();
//    pin!(socks5_listener);
//    let (dd, _) = socks5_listener.next().await.unwrap().unwrap();
//    let (mut read, mut write) = dd.into_split();
//    let mut buf = BytesMut::new();
//    read.read_buf(&mut buf).await.unwrap();
//    assert_eq!(&buf[..5], b"Hello");
//    buf.clear();
//
//    write.write_all(b"world!").await.unwrap();
//    client.read_buf(&mut buf).await.unwrap();
//    assert_eq!(&buf[..6], b"world!");
//}

/// A server that refuses the upgrade request leaves the datagram of the UDP peer unread,
/// and the listener hands the same peer out again at once. The client waits between
/// those attempts.
#[rstest]
#[timeout(Duration::from_secs(10))]
#[tokio::test]
#[serial]
async fn test_udp_tunnel_waits_between_refused_attempts(
    #[future] client_ws: WsClient,
    server_no_tls: WsServer,
    dns_resolver: DnsResolver,
) {
    // No restriction allows a tunnel, so the server answers every upgrade request with 400
    let server_h = tokio::spawn(server_no_tls.serve(RestrictionsRules { restrictions: vec![] }));
    defer! { server_h.abort(); };

    let client_ws = client_ws.await;

    let handed_out = Arc::new(AtomicUsize::new(0));
    let listener = UdpTunnelListener::new(TUNNEL_LISTEN.0, (ENDPOINT_LISTEN.1, ENDPOINT_LISTEN.0.port()), None)
        .await
        .unwrap()
        .inspect({
            let handed_out = handed_out.clone();
            move |_| {
                handed_out.fetch_add(1, Ordering::Relaxed);
            }
        });
    tokio::spawn(async move {
        client_ws.run_tunnel(listener).await.unwrap();
    });

    let mut client = protocols::udp::connect(
        &TUNNEL_LISTEN.1,
        TUNNEL_LISTEN.0.port(),
        Duration::from_secs(10),
        SoMark::new(None),
        &dns_resolver,
    )
    .await
    .unwrap();
    client.write_all(b"Hello").await.unwrap();

    // The peer is handed out for the first attempt, again right after that attempt fails,
    // and again after the second attempt at 1s. The fourth time is due at 3s.
    tokio::time::sleep(Duration::from_millis(2500)).await;
    let handed_out = handed_out.load(Ordering::Relaxed);
    assert!(
        (2..=4).contains(&handed_out),
        "the peer was handed out {handed_out} times in 2.5s"
    );
}

/// A client that verifies the server certificate stops at the TLS handshake when no root
/// vouches for the server, so its upgrade request is never sent. On Apple targets the
/// system's trust evaluation decides, and a certificate file named in SSL_CERT_FILE does
/// not make a server trusted there.
#[rstest]
#[timeout(Duration::from_secs(10))]
#[tokio::test]
#[serial]
async fn test_client_that_verifies_refuses_an_untrusted_server() {
    use tokio::net::{TcpListener, TcpStream};
    use tokio_rustls::TlsAcceptor;
    use tokio_rustls::client::TlsStream;
    use tokio_rustls::rustls::ServerConfig;
    use tokio_rustls::rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};

    async fn handshake(verify: bool, server: SocketAddr) -> std::io::Result<TlsStream<TcpStream>> {
        let connector = protocols::tls::tls_connector(verify, vec![], true, None, None, None).unwrap();
        let stream = TcpStream::connect(server).await.unwrap();
        connector
            .connect(ServerName::try_from("localhost").unwrap(), stream)
            .await
    }

    // A server certificate for localhost that nobody but itself signed
    let key_pair = rcgen::KeyPair::generate().unwrap();
    let certificate = rcgen::CertificateParams::new(vec!["localhost".to_string()])
        .unwrap()
        .self_signed(&key_pair)
        .unwrap()
        .der()
        .clone();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialized_der().to_vec()));
    let acceptor = TlsAcceptor::from(Arc::new(
        ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![certificate.clone()], key)
            .unwrap(),
    ));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = listener.local_addr().unwrap();
    let server_h = tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                // Keeps the connection open until the client goes away
                if let Ok(mut stream) = acceptor.accept(stream).await {
                    let _ = stream.read_to_end(&mut Vec::new()).await;
                }
            });
        }
    });
    defer! { server_h.abort(); };

    assert!(handshake(false, server).await.is_ok(), "a client that does not verify connects");
    assert!(
        handshake(true, server).await.is_err(),
        "a client that verifies refuses a server no root vouches for"
    );

    // The same certificate, now offered as a root through SSL_CERT_FILE
    #[cfg(target_vendor = "apple")]
    {
        use base64::Engine;

        let base64 = base64::engine::general_purpose::STANDARD.encode(&certificate);
        let lines: Vec<&str> = base64
            .as_bytes()
            .chunks(64)
            .map(|line| std::str::from_utf8(line).unwrap())
            .collect();
        let pem = format!("-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n", lines.join("\n"));
        let pem_path = std::env::temp_dir().join(format!("wstunnel-test-root-{}.pem", std::process::id()));
        std::fs::write(&pem_path, pem).unwrap();
        unsafe { std::env::set_var("SSL_CERT_FILE", &pem_path) };
        defer! {
            unsafe { std::env::remove_var("SSL_CERT_FILE") };
            let _ = std::fs::remove_file(&pem_path);
        };

        assert!(
            handshake(true, server).await.is_err(),
            "on Apple targets the system decides, a certificate file does not"
        );
    }
}

/// On Apple targets a client that verifies accepts a server whose chain leads to a root it
/// trusts, and refuses a server that differs from that one in a single thing: the name, the
/// key, the intermediate, or the validity of the leaf. Each claim is made over TLS 1.3 and
/// over TLS 1.2. The test issues the chain itself and names its root to the verifier, because
/// a test cannot add a root to the system's store.
#[cfg(target_vendor = "apple")]
#[rstest]
#[timeout(Duration::from_secs(10))]
#[tokio::test]
#[serial]
async fn test_client_that_verifies_follows_the_chain_to_a_trusted_root() {
    use rcgen::{BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose};
    use rcgen::{IsCa, Issuer, KeyPair, KeyUsagePurpose};
    use std::time::{SystemTime, UNIX_EPOCH};
    use tokio::net::{TcpListener, TcpStream};
    use tokio_rustls::TlsAcceptor;
    use tokio_rustls::client::TlsStream;
    use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
    use tokio_rustls::rustls::server::{ClientHello, ResolvesServerCert};
    use tokio_rustls::rustls::sign::CertifiedKey;
    use tokio_rustls::rustls::version::{TLS12, TLS13};
    use tokio_rustls::rustls::{ServerConfig, SupportedProtocolVersion};

    /// Shows the chain and signs with the key it was given, whether or not they belong together
    #[derive(Debug)]
    struct AsGiven(Arc<CertifiedKey>);

    impl ResolvesServerCert for AsGiven {
        fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
            Some(self.0.clone())
        }
    }

    async fn serve(
        version: &'static SupportedProtocolVersion,
        chain: Vec<CertificateDer<'static>>,
        key: &KeyPair,
    ) -> SocketAddr {
        let builder = ServerConfig::builder_with_protocol_versions(&[version]);
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialized_der().to_vec()));
        let key = builder.crypto_provider().key_provider.load_private_key(key).unwrap();
        let config = builder
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(AsGiven(Arc::new(CertifiedKey::new(chain, key)))));
        let acceptor = TlsAcceptor::from(Arc::new(config));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    // Keeps the connection open until the client goes away
                    if let Ok(mut stream) = acceptor.accept(stream).await {
                        let _ = stream.read_to_end(&mut Vec::new()).await;
                    }
                });
            }
        });
        server
    }

    async fn handshake(name: &'static str, server: SocketAddr) -> std::io::Result<TlsStream<TcpStream>> {
        let connector = protocols::tls::tls_connector(true, vec![], true, None, None, None).unwrap();
        let stream = TcpStream::connect(server).await.unwrap();
        connector.connect(ServerName::try_from(name).unwrap(), stream).await
    }

    // A root, an intermediate signed by it, and two leaves for localhost signed by the
    // intermediate: one that is valid now and one whose validity ended yesterday
    let now = rcgen::date_time_ymd(1970, 1, 1) + SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let day = Duration::from_secs(24 * 60 * 60);
    let authority = |name: &str| {
        let mut params = CertificateParams::default();
        params.distinguished_name = DistinguishedName::new();
        params.distinguished_name.push(DnType::CommonName, name);
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        params.not_before = now - day;
        params.not_after = now + 30 * day;
        params
    };
    let leaf = |not_before, not_after| {
        let mut params = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.not_before = not_before;
        params.not_after = not_after;
        params
    };
    let root_key = KeyPair::generate().unwrap();
    let intermediate_key = KeyPair::generate().unwrap();
    let leaf_key = KeyPair::generate().unwrap();
    let another_key = KeyPair::generate().unwrap();

    let root_params = authority("test root");
    let root = root_params.self_signed(&root_key).unwrap().der().clone();
    let intermediate_params = authority("test intermediate");
    let intermediate = intermediate_params
        .signed_by(&intermediate_key, &Issuer::from_params(&root_params, &root_key))
        .unwrap()
        .der()
        .clone();
    let issuer = Issuer::from_params(&intermediate_params, &intermediate_key);
    let current = leaf(now - day, now + 30 * day)
        .signed_by(&leaf_key, &issuer)
        .unwrap()
        .der()
        .clone();
    let expired = leaf(now - 10 * day, now - day)
        .signed_by(&leaf_key, &issuer)
        .unwrap()
        .der()
        .clone();

    *protocols::tls::TEST_ROOT.lock().unwrap() = Some(root);
    defer! { *protocols::tls::TEST_ROOT.lock().unwrap() = None; };

    // Every claim is checked before the test fails, so one run names all that do not hold
    let mut broken = Vec::new();
    for (version, label) in [(&TLS13, "TLS 1.3"), (&TLS12, "TLS 1.2")] {
        let whole = serve(version, vec![current.clone(), intermediate.clone()], &leaf_key).await;
        let without_key = serve(version, vec![current.clone(), intermediate.clone()], &another_key).await;
        let without_intermediate = serve(version, vec![current.clone()], &leaf_key).await;
        let past_validity = serve(version, vec![expired.clone(), intermediate.clone()], &leaf_key).await;

        let claims = [
            (
                handshake("localhost", whole).await.is_ok(),
                "a chain that leads to the root is accepted",
            ),
            (
                handshake("other.test", whole).await.is_err(),
                "the leaf has to carry the name the client asks for",
            ),
            (
                handshake("localhost", without_key).await.is_err(),
                "the server has to hold the key of its leaf",
            ),
            (
                handshake("localhost", without_intermediate).await.is_err(),
                "the server has to send the intermediate",
            ),
            (
                handshake("localhost", past_validity).await.is_err(),
                "the leaf has to be within its validity",
            ),
        ];
        for (holds, claim) in claims {
            if !holds {
                broken.push(format!("{label}: {claim}"));
            }
        }
    }
    assert!(broken.is_empty(), "claims that do not hold: {broken:#?}");
}

/// On Apple targets the system's own store decides: a client that verifies refuses a server
/// until the system is told to trust its root, and accepts it after. A test cannot add a
/// root to that store, so this test runs only in the job of the test workflow that does.
/// The job names the files with the chain and the key of a server for localhost, and says
/// whether the system trusts the root by now.
#[cfg(target_vendor = "apple")]
#[rstest]
#[timeout(Duration::from_secs(10))]
#[tokio::test]
#[serial]
#[ignore = "run by the job of the test workflow that adds a root to the system's store"]
async fn test_client_that_verifies_asks_the_system_store() {
    use std::path::Path;
    use tokio::net::{TcpListener, TcpStream};
    use tokio_rustls::TlsAcceptor;
    use tokio_rustls::rustls::ServerConfig;
    use tokio_rustls::rustls::pki_types::ServerName;

    let named = |variable: &str| std::env::var(variable).unwrap_or_else(|_| panic!("{variable} is not set"));
    let chain = protocols::tls::load_certificates_from_pem(Path::new(&named("WSTUNNEL_TEST_CHAIN"))).unwrap();
    let key = protocols::tls::load_private_key_from_file(Path::new(&named("WSTUNNEL_TEST_KEY"))).unwrap();
    let trusted = match named("WSTUNNEL_TEST_SYSTEM_TRUSTS").as_str() {
        "yes" => true,
        "no" => false,
        other => panic!("WSTUNNEL_TEST_SYSTEM_TRUSTS is {other:?}, expected yes or no"),
    };

    let acceptor = TlsAcceptor::from(Arc::new(
        ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .unwrap(),
    ));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                // Keeps the connection open until the client goes away
                if let Ok(mut stream) = acceptor.accept(stream).await {
                    let _ = stream.read_to_end(&mut Vec::new()).await;
                }
            });
        }
    });

    let connector = protocols::tls::tls_connector(true, vec![], true, None, None, None).unwrap();
    let stream = TcpStream::connect(server).await.unwrap();
    let accepted = connector
        .connect(ServerName::try_from("localhost").unwrap(), stream)
        .await
        .is_ok();
    assert_eq!(
        accepted, trusted,
        "the client accepts the server exactly when the system trusts its root"
    );
}
