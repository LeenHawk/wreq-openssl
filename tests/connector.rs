//! Runs wreq over OpenSSL, next to BoringSSL clients in the same process.

#[path = "support/tls_cert.rs"]
mod tls_cert;

use std::{
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{Arc, LazyLock, Mutex},
    time::Duration,
};

use btls::{
    ex_data::Index,
    pkey::{PKey, Private},
    ssl::{AlpnError, NameType, Ssl, SslAcceptor, SslMethod},
    x509::X509,
};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{Request, Response, body::Incoming, service::service_fn};
use hyper_util::{
    rt::{TokioExecutor, TokioIo},
    server::conn::auto,
};
use openssl::ssl::SslVerifyMode;
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
};
use tokio_btls::SslStream;
use wreq::{
    Client, ClientBuilder, Emulation, Proxy, Version,
    tls::{AlpnProtocol, TlsInfo, trust::CertStore},
};
use wreq_openssl::{OpenSslConnector, OpenSslConnectorBuilder};

const H2_THEN_HTTP1: &[u8] = b"\x02h2\x08http/1.1";
const HTTP1_THEN_H2: &[u8] = b"\x08http/1.1\x02h2";
const HTTP1: &[u8] = b"\x08http/1.1";

/// The order Node.js offers.
const NODE: [AlpnProtocol; 2] = [AlpnProtocol::HTTP1, AlpnProtocol::HTTP2];

/// What a server saw in the ClientHello of one accepted TLS connection.
#[derive(Debug, Clone, PartialEq)]
struct Seen {
    /// The ALPN list in wire format, if the extension was sent.
    alpn: Option<Vec<u8>>,
    sni: Option<String>,
}

struct Server {
    addr: SocketAddr,
    seen: Arc<Mutex<Vec<Seen>>>,
}

impl Server {
    fn url(&self, host: &str) -> String {
        format!("https://{host}:{}/", self.addr.port())
    }

    fn connections(&self) -> usize {
        self.seen.lock().unwrap().len()
    }

    fn last(&self) -> Seen {
        self.seen.lock().unwrap().last().cloned().unwrap()
    }
}

/// Accepts TLS connections that select `h2` or `http/1.1`, and hands each to `serve`.
async fn tls_server<F, Fut>(ip: &str, (cert, key): &(X509, PKey<Private>), serve: F) -> Server
where
    F: Fn(SslStream<TcpStream>) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    static OFFERED: LazyLock<Index<Ssl, Vec<u8>>> = LazyLock::new(|| Ssl::new_ex_index().unwrap());

    let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
    acceptor.set_certificate(cert).unwrap();
    acceptor.set_private_key(key).unwrap();
    acceptor.set_alpn_select_callback(|ssl, client| {
        ssl.set_ex_data(*OFFERED, client.to_vec());
        btls::ssl::select_next_proto(H2_THEN_HTTP1, client).ok_or(AlpnError::NOACK)
    });
    let acceptor = acceptor.build();

    let listener = TcpListener::bind((ip, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen: Arc<Mutex<Vec<Seen>>> = Arc::default();
    let server = Server {
        addr,
        seen: seen.clone(),
    };
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let ssl = Ssl::new(acceptor.context()).unwrap();
            let mut stream = SslStream::new(ssl, tcp).unwrap();
            if Pin::new(&mut stream).accept().await.is_ok() {
                let ssl = stream.ssl();
                seen.lock().unwrap().push(Seen {
                    alpn: ssl.ex_data(*OFFERED).cloned(),
                    sni: ssl.servername(NameType::HOST_NAME).map(str::to_owned),
                });
                tokio::spawn(serve(stream));
            }
        }
    });
    server
}

/// Serves HTTP/1 and HTTP/2 over TLS, echoing request bodies.
async fn serve_on(ip: &str, cert: &(X509, PKey<Private>)) -> Server {
    tls_server(ip, cert, |stream| async move {
        let service = service_fn(|req: Request<Incoming>| async move {
            let body = req.into_body().collect().await?.to_bytes();
            Ok::<_, hyper::Error>(Response::new(Full::new(body)))
        });
        let _ = auto::Builder::new(TokioExecutor::new())
            .serve_connection(TokioIo::new(stream), service)
            .await;
    })
    .await
}

async fn serve(cert: &(X509, PKey<Private>)) -> Server {
    serve_on("127.0.0.1", cert).await
}

/// Tunnels a CONNECT request to the port it names, and answers any other request itself.
async fn proxy<S: AsyncRead + AsyncWrite + Unpin>(stream: S) {
    let mut stream = BufReader::new(stream);
    let mut request = String::new();
    while !request.ends_with("\r\n\r\n") {
        if stream.read_line(&mut request).await.unwrap_or(0) == 0 {
            return;
        }
    }
    let Some(target) = request.strip_prefix("CONNECT ") else {
        let response = b"HTTP/1.1 200 OK\r\ncontent-length: 7\r\n\r\nproxied";
        let _ = stream.write_all(response).await;
        return;
    };
    let port = target
        .split(' ')
        .next()
        .unwrap()
        .rsplit(':')
        .next()
        .unwrap();
    let mut upstream = TcpStream::connect(format!("127.0.0.1:{port}"))
        .await
        .unwrap();
    stream.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
    let _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await;
}

/// Accepts plain connections and hands each to `serve`.
async fn tcp_server<F, Fut>(serve: F) -> SocketAddr
where
    F: Fn(TcpStream) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            tokio::spawn(serve(tcp));
        }
    });
    addr
}

fn loopback_cert() -> (X509, PKey<Private>) {
    tls_cert::self_signed("wreq.test", [127, 0, 0, 1].into())
}

/// Starts a connector that trusts only `root`.
fn trusting(root: &X509) -> OpenSslConnectorBuilder {
    let root = openssl::x509::X509::from_der(&root.to_der().unwrap()).unwrap();
    let mut store = openssl::x509::store::X509StoreBuilder::new().unwrap();
    store.add_cert(root).unwrap();
    let mut builder = OpenSslConnector::builder().unwrap();
    builder.context_mut().set_cert_store(store.build());
    builder
}

/// A client over OpenSSL that resolves the test host names to `addr`.
fn openssl_client(connector: OpenSslConnectorBuilder, addr: SocketAddr) -> ClientBuilder {
    Client::builder()
        .no_proxy()
        .resolve("wreq.test", addr)
        .resolve("wreq.test.", addr)
        .resolve("other.test", addr)
        .timeout(Duration::from_secs(10))
        .tls_connector(connector.build())
}

/// A client over OpenSSL that reaches everything through `proxy`.
fn proxied_client(connector: OpenSslConnectorBuilder, proxy: &str) -> Client {
    Client::builder()
        .proxy(Proxy::all(proxy).unwrap())
        .timeout(Duration::from_secs(10))
        .tls_connector(connector.build())
        .build()
        .unwrap()
}

#[track_caller]
fn assert_rejected_cert(result: wreq::Result<wreq::Response>, context: &str) {
    let error = format!("{:?}", result.expect_err(context));
    assert!(
        error.contains("certificate verify failed"),
        "{context}: {error}"
    );
}

/// Returns the cipher suites and extension types of the ClientHello `builder` sends.
async fn client_hello(builder: ClientBuilder) -> (Vec<u16>, Vec<u16>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("https://{}/", listener.local_addr().unwrap());
    let client = builder.build().unwrap();
    let request = tokio::spawn(async move { client.get(url).send().await });
    let (mut tcp, _) = listener.accept().await.unwrap();
    let mut header = [0; 5];
    tcp.read_exact(&mut header).await.unwrap();
    let mut hello = vec![0; u16::from_be_bytes([header[3], header[4]]) as usize];
    tcp.read_exact(&mut hello).await.unwrap();
    request.abort();

    // Skip the message header, version and random, then the session ID.
    let u16_at = |pos: usize| u16::from_be_bytes([hello[pos], hello[pos + 1]]);
    let mut pos = 4 + 2 + 32;
    pos += 1 + hello[pos] as usize;
    let ciphers_end = pos + 2 + u16_at(pos) as usize;
    let ciphers = (pos + 2..ciphers_end).step_by(2).map(u16_at).collect();
    // Skip the compression methods and the length of the extensions.
    pos = ciphers_end + 1 + hello[ciphers_end] as usize + 2;
    let mut extensions = Vec::new();
    while pos < hello.len() {
        extensions.push(u16_at(pos));
        pos += 4 + u16_at(pos + 2) as usize;
    }
    (ciphers, extensions)
}

#[tokio::test]
async fn handshakes_come_from_openssl() {
    // BoringSSL implements neither encrypt-then-MAC nor ChaCha20 with finite-field DHE.
    const DHE_RSA_WITH_CHACHA20_POLY1305_SHA256: u16 = 0xccaa;
    const ENCRYPT_THEN_MAC: u16 = 22;

    let version = openssl::version::version();
    assert!(version.starts_with("OpenSSL "), "{version}");
    assert!(openssl::version::number() >= 0x3000_0000);

    let addr = SocketAddr::from(([127, 0, 0, 1], 0));
    let connector = OpenSslConnector::builder().unwrap();
    let (ciphers, extensions) = client_hello(openssl_client(connector, addr)).await;
    assert!(ciphers.contains(&DHE_RSA_WITH_CHACHA20_POLY1305_SHA256));
    assert!(extensions.contains(&ENCRYPT_THEN_MAC));

    let (ciphers, extensions) = client_hello(Client::builder().no_proxy()).await;
    assert!(!ciphers.is_empty() && !extensions.is_empty());
    assert!(!ciphers.contains(&DHE_RSA_WITH_CHACHA20_POLY1305_SHA256));
    assert!(!extensions.contains(&ENCRYPT_THEN_MAC));
}

#[tokio::test]
async fn both_libraries_share_a_process() {
    let cert = loopback_cert();
    let server = serve(&cert).await;
    let url = server.url("wreq.test");
    let der = cert.0.to_der().unwrap();
    let store = CertStore::from_der_certs([der.as_slice()]).unwrap();
    let boringssl = Client::builder()
        .no_proxy()
        .resolve("wreq.test", server.addr)
        .tls_cert_store(store)
        .tls_info(true)
        .build()
        .unwrap();
    let openssl = openssl_client(trusting(&cert.0), server.addr)
        .tls_info(true)
        .build()
        .unwrap();

    // Interleave both libraries to catch any symbol resolving to the wrong one.
    let exchange = async |client: &Client, version| {
        let body = Bytes::from(vec![7; 100_000]);
        let request = client.post(&url).version(version).body(body.clone());
        let response = request.send().await.unwrap();
        assert_eq!(response.version(), version);
        let info = response.extensions().get::<TlsInfo>().unwrap();
        assert_eq!(info.peer_certificate().unwrap(), der);
        assert_eq!(info.peer_certificate_chain().unwrap().count(), 1);
        assert_eq!(response.bytes().await.unwrap(), body);
    };
    tokio::join!(
        exchange(&openssl, Version::HTTP_2),
        exchange(&boringssl, Version::HTTP_2),
        exchange(&openssl, Version::HTTP_11),
        exchange(&boringssl, Version::HTTP_11),
    );
}

#[tokio::test]
async fn an_emulation_switches_one_request_to_openssl() {
    let cert = loopback_cert();
    let server = serve(&cert).await;
    let connector = trusting(&cert.0).alpn_protocols(NODE).build();
    let node = Emulation::builder()
        .tls_connector(connector)
        .build(Default::default());
    let client = Client::builder()
        .no_proxy()
        .resolve("wreq.test", server.addr)
        .build()
        .unwrap();

    let url = server.url("wreq.test");
    client.get(&url).emulation(node).send().await.unwrap();
    assert_eq!(server.last().alpn.unwrap(), HTTP1_THEN_H2);

    // Without it the request goes to BoringSSL, which does not trust the test certificate.
    let error = client.get(&url).send().await.unwrap_err();
    assert!(error.is_connect(), "{error:?}");
}

#[tokio::test]
async fn alpn_follows_wreq_unless_configured() {
    let cert = loopback_cert();
    let server = serve(&cert).await;
    let url = server.url("wreq.test");
    let get = |connector: OpenSslConnectorBuilder| {
        let client = openssl_client(connector, server.addr).build().unwrap();
        let url = url.clone();
        async move { client.get(url).send().await.unwrap().version() }
    };

    // wreq's own list. Concurrent HTTP/2 requests then share the connection.
    let client = openssl_client(trusting(&cert.0), server.addr)
        .build()
        .unwrap();
    let get_h2 = async || {
        let response = client.get(&url).send().await.unwrap();
        assert_eq!(response.version(), Version::HTTP_2);
    };
    get_h2().await;
    tokio::join!(get_h2(), get_h2(), get_h2(), get_h2());
    assert_eq!(server.connections(), 1);
    assert_eq!(server.last().alpn.unwrap(), H2_THEN_HTTP1);
    assert_eq!(server.last().sni.as_deref(), Some("wreq.test"));

    // A request pinned to HTTP/1.1 opens its own connection and offers only that.
    let response = client.get(&url).version(Version::HTTP_11).send().await;
    assert_eq!(response.unwrap().version(), Version::HTTP_11);
    assert_eq!(server.connections(), 2);
    assert_eq!(server.last().alpn.unwrap(), HTTP1);

    // HTTP/1.1 reuses the connection once a response is read.
    let http1 = openssl_client(trusting(&cert.0), server.addr)
        .http1_only()
        .build()
        .unwrap();
    for _ in 0..3 {
        let response = http1.get(&url).send().await.unwrap();
        assert_eq!(response.version(), Version::HTTP_11);
        response.bytes().await.unwrap();
    }
    assert_eq!(server.connections(), 3);
    assert_eq!(server.last().alpn.unwrap(), HTTP1);

    assert_eq!(
        get(trusting(&cert.0).alpn_protocols(NODE)).await,
        Version::HTTP_2
    );
    assert_eq!(server.last().alpn.unwrap(), HTTP1_THEN_H2);

    // A configured list never widens what a pinned client can use.
    let pinned = openssl_client(trusting(&cert.0).alpn_protocols(NODE), server.addr)
        .http1_only()
        .build()
        .unwrap();
    let response = pinned.get(&url).send().await.unwrap();
    assert_eq!(response.version(), Version::HTTP_11);
    assert_eq!(server.last().alpn.unwrap(), HTTP1);

    // No ALPN extension at all, even when the context has a list of its own.
    let mut connector = trusting(&cert.0).alpn_protocols([]);
    connector
        .context_mut()
        .set_alpn_protos(H2_THEN_HTTP1)
        .unwrap();
    assert_eq!(get(connector).await, Version::HTTP_11);
    assert_eq!(server.last().alpn, None);

    assert_eq!(get(trusting(&cert.0).sni(false)).await, Version::HTTP_2);
    assert_eq!(server.last().sni, None);
}

#[tokio::test]
async fn certificates_and_host_names_are_verified() {
    let cert = loopback_cert();
    let server = serve(&cert).await;
    let get = |connector: OpenSslConnectorBuilder, host: &str| {
        let client = openssl_client(connector, server.addr).build().unwrap();
        client.get(server.url(host)).send()
    };

    get(trusting(&cert.0), "wreq.test").await.unwrap();
    get(trusting(&cert.0), "127.0.0.1").await.unwrap();

    // A fully qualified name is sent and verified without its trailing dot.
    get(trusting(&cert.0), "wreq.test.").await.unwrap();
    assert_eq!(server.last().sni.as_deref(), Some("wreq.test"));

    // The default context trusts the system roots, not this certificate.
    let system = || OpenSslConnector::builder().unwrap();
    assert_rejected_cert(get(system(), "wreq.test").await, "untrusted root");
    assert_rejected_cert(
        get(system().verify_hostname(false), "wreq.test").await,
        "untrusted root without a hostname check",
    );
    let (other, _) = loopback_cert();
    assert_rejected_cert(get(trusting(&other), "wreq.test").await, "other root");
    let mut unverified = system();
    unverified.context_mut().set_verify(SslVerifyMode::NONE);
    get(unverified, "wreq.test").await.unwrap();

    assert_rejected_cert(get(trusting(&cert.0), "other.test").await, "wrong name");
    get(trusting(&cert.0).verify_hostname(false), "other.test")
        .await
        .unwrap();

    // IP literals must match an IP entry, for IPv4 and bracketed IPv6.
    let v6_cert = tls_cert::self_signed("wreq.test", IpAddr::from([0, 0, 0, 0, 0, 0, 0, 1]));
    let v6_server = serve_on("::1", &v6_cert).await;
    let v6_client = openssl_client(trusting(&v6_cert.0), v6_server.addr)
        .build()
        .unwrap();
    v6_client.get(v6_server.url("[::1]")).send().await.unwrap();
    assert_eq!(v6_server.last().sni, None);
    let v4_server = serve(&v6_cert).await;
    assert_rejected_cert(
        v6_client.get(v4_server.url("127.0.0.1")).send().await,
        "wrong IP",
    );
}

#[tokio::test]
async fn handshake_errors_keep_their_cause() {
    // Read the start of the ClientHello, then reset the connection.
    let addr = tcp_server(|mut tcp| async move {
        tcp.read_exact(&mut [0; 5]).await.unwrap();
        socket2::SockRef::from(&tcp)
            .set_linger(Some(Duration::ZERO))
            .unwrap();
    })
    .await;

    let client = openssl_client(OpenSslConnector::builder().unwrap(), addr)
        .build()
        .unwrap();
    let error = client.get(format!("https://{addr}/")).send().await;
    let error = error.unwrap_err();
    assert!(error.is_connection_reset(), "{error:?}");
}

#[tokio::test]
async fn connect_tunnels() {
    let cert = loopback_cert();
    let server = serve(&cert).await;
    let target = server.url("wreq.test");
    let plain_proxy = format!("http://{}", tcp_server(proxy).await);
    let tls_proxy = tls_server("127.0.0.1", &cert, proxy).await;
    let tls_proxy_url = format!("https://{}", tls_proxy.addr);
    // The context's own ALPN list must not reach either peer.
    let connector = || {
        let mut connector = trusting(&cert.0).alpn_protocols(NODE);
        connector.context_mut().set_alpn_protos(b"\x02h3").unwrap();
        connector
    };

    for proxy in [&plain_proxy, &tls_proxy_url] {
        let client = proxied_client(connector(), proxy);
        let before = server.connections();
        for _ in 0..3 {
            let response = client.get(&target).send().await.unwrap();
            assert_eq!(response.version(), Version::HTTP_2, "{proxy}");
        }
        assert_eq!(server.connections(), before + 1, "{proxy}");
        assert_eq!(server.last().alpn.unwrap(), HTTP1_THEN_H2);
        assert_eq!(server.last().sni.as_deref(), Some("wreq.test"));

        // The target is still verified inside the tunnel.
        let wrong = target.replace("wreq.test", "other.test");
        assert_rejected_cert(client.get(&wrong).send().await, "tunneled target");
    }

    // A plain target is forwarded over the TLS connection to the proxy.
    let client = proxied_client(connector(), &tls_proxy_url);
    let forwarded = client.get("http://wreq.test/").version(Version::HTTP_11);
    assert_eq!(
        forwarded.send().await.unwrap().text().await.unwrap(),
        "proxied"
    );

    // No handshake with the proxy offered ALPN, whatever the connector is configured with.
    let hop = Seen {
        alpn: None,
        sni: None,
    };
    assert_eq!(
        *tls_proxy.seen.lock().unwrap(),
        [hop.clone(), hop.clone(), hop]
    );

    // Turning the hostname check off for targets leaves the proxy's in place.
    let misnamed = Client::builder()
        .resolve("proxy.test", tls_proxy.addr)
        .proxy(Proxy::all(format!("https://proxy.test:{}", tls_proxy.addr.port())).unwrap())
        .timeout(Duration::from_secs(10))
        .tls_connector(trusting(&cert.0).verify_hostname(false).build())
        .build()
        .unwrap();
    assert_rejected_cert(misnamed.get(&target).send().await, "proxy name");
}

#[tokio::test]
async fn socks_tunnels() {
    let cert = loopback_cert();
    let server = serve(&cert).await;
    let upstream = server.addr;
    let proxy = tcp_server(move |mut tcp| async move {
        // Greeting with one method, then CONNECT to a domain name.
        let mut head = [0; 2];
        tcp.read_exact(&mut head).await.unwrap();
        tcp.read_exact(&mut vec![0; head[1] as usize])
            .await
            .unwrap();
        tcp.write_all(&[5, 0]).await.unwrap();
        let mut request = [0; 5];
        tcp.read_exact(&mut request).await.unwrap();
        assert_eq!(request[3], 3);
        tcp.read_exact(&mut vec![0; request[4] as usize + 2])
            .await
            .unwrap();
        tcp.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])
            .await
            .unwrap();
        let mut upstream = TcpStream::connect(upstream).await.unwrap();
        let _ = tokio::io::copy_bidirectional(&mut tcp, &mut upstream).await;
    })
    .await;

    let client = proxied_client(trusting(&cert.0), &format!("socks5h://{proxy}"));
    let url = server.url("wreq.test");
    let response = client.get(&url).send().await.unwrap();
    assert_eq!(response.version(), Version::HTTP_2);
    assert_eq!(server.last().alpn.unwrap(), H2_THEN_HTTP1);
    let wrong = url.replace("wreq.test", "other.test");
    assert_rejected_cert(client.get(wrong).send().await, "tunneled target");
}

#[cfg(unix)]
#[tokio::test]
async fn unix_socket_tunnel() {
    let cert = loopback_cert();
    let server = serve(&cert).await;
    let path = std::env::temp_dir().join(format!("wreq-openssl-{}.sock", std::process::id()));
    let listener = tokio::net::UnixListener::bind(&path).unwrap();
    let port = server.addr.port();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let mut connect = Vec::new();
            while !connect.ends_with(b"\r\n\r\n") {
                connect.push(socket.read_u8().await.unwrap());
            }
            assert!(connect.starts_with(b"CONNECT wreq.test:443 "));
            socket.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
            let mut upstream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            let _ = tokio::io::copy_bidirectional(&mut socket, &mut upstream).await;
        }
    });

    let client = Client::builder()
        .proxy(Proxy::unix(path.as_path()).unwrap())
        .timeout(Duration::from_secs(10))
        .tls_connector(trusting(&cert.0).build())
        .build()
        .unwrap();
    let response = client.get("https://wreq.test/").send().await;
    let _ = std::fs::remove_file(&path);
    assert_eq!(response.unwrap().version(), Version::HTTP_2);
    assert_eq!(server.last().alpn.unwrap(), H2_THEN_HTTP1);
    assert_eq!(server.last().sni.as_deref(), Some("wreq.test"));
}
