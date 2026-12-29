//! Runs wreq over OpenSSL, next to BoringSSL clients in the same process.

#[path = "support/tls_cert.rs"]
mod tls_cert;

use std::{
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use btls::{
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
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream, UnixListener},
};
use wreq::{
    Client, ClientBuilder, Proxy, Version,
    tls::{AlpnProtocol, TlsInfo, trust::CertStore},
};
use wreq_openssl::{OpenSslConnector, OpenSslConnectorBuilder};

/// What a server saw of one TLS connection.
#[derive(Debug, Clone)]
struct Seen {
    /// The ALPN list of the ClientHello in wire format, if the extension was sent.
    offered: Option<Vec<u8>>,
    sni: Option<String>,
}

struct Server {
    addr: SocketAddr,
    connections: Arc<AtomicUsize>,
    seen: Arc<Mutex<Vec<Seen>>>,
}

impl Server {
    fn url(&self, host: &str) -> String {
        format!("https://{host}:{}/", self.addr.port())
    }

    fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }

    fn last(&self) -> Seen {
        self.seen.lock().unwrap().last().cloned().unwrap()
    }
}

/// Builds an acceptor that selects `h2` or `http/1.1` and records each offered ALPN list.
fn acceptor(cert: &X509, key: &PKey<Private>) -> (SslAcceptor, Arc<Mutex<Vec<Vec<u8>>>>) {
    let offers: Arc<Mutex<Vec<Vec<u8>>>> = Arc::default();
    let recorded = offers.clone();
    let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
    acceptor.set_certificate(cert).unwrap();
    acceptor.set_private_key(key).unwrap();
    acceptor.set_alpn_select_callback(move |_, client| {
        recorded.lock().unwrap().push(client.to_vec());
        btls::ssl::select_next_proto(b"\x02h2\x08http/1.1", client).ok_or(AlpnError::NOACK)
    });
    (acceptor.build(), offers)
}

/// Accepts one TLS connection and reports what the client sent.
async fn accept<S>(
    acceptor: &SslAcceptor,
    offers: &Mutex<Vec<Vec<u8>>>,
    io: S,
) -> Option<(tokio_btls::SslStream<S>, Seen)>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let ssl = Ssl::new(acceptor.context()).unwrap();
    let mut stream = tokio_btls::SslStream::new(ssl, io).unwrap();
    let before = offers.lock().unwrap().len();
    Pin::new(&mut stream).accept().await.ok()?;
    let seen = Seen {
        // Each test server handles its handshakes one at a time.
        offered: offers.lock().unwrap().get(before).cloned(),
        sni: stream
            .ssl()
            .servername(NameType::HOST_NAME)
            .map(str::to_owned),
    };
    Some((stream, seen))
}

/// Serves HTTP/1 and HTTP/2 over TLS, echoing request bodies.
async fn serve_on(ip: &str, cert: &X509, key: &PKey<Private>) -> Server {
    let listener = TcpListener::bind((ip, 0)).await.unwrap();
    let server = Server {
        addr: listener.local_addr().unwrap(),
        connections: Arc::default(),
        seen: Arc::default(),
    };
    let (connections, seen) = (server.connections.clone(), server.seen.clone());
    let (acceptor, offers) = acceptor(cert, key);
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            connections.fetch_add(1, Ordering::SeqCst);
            let Some((stream, hello)) = accept(&acceptor, &offers, tcp).await else {
                continue;
            };
            seen.lock().unwrap().push(hello);
            tokio::spawn(async move {
                let service = service_fn(|req: Request<Incoming>| async move {
                    let body = req.into_body().collect().await?.to_bytes();
                    Ok::<_, hyper::Error>(Response::new(Full::new(body)))
                });
                let _ = auto::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    server
}

async fn serve(cert: &X509, key: &PKey<Private>) -> Server {
    serve_on("127.0.0.1", cert, key).await
}

/// Accepts CONNECT requests, over TLS when given a certificate, and reports each TLS hop.
async fn connect_proxy(
    tls: Option<(&X509, &PKey<Private>)>,
) -> (SocketAddr, Arc<Mutex<Vec<Seen>>>) {
    async fn tunnel<S: AsyncRead + AsyncWrite + Unpin>(stream: S) {
        let mut stream = BufReader::new(stream);
        let mut request = String::new();
        while !request.ends_with("\r\n\r\n") {
            if stream.read_line(&mut request).await.unwrap_or(0) == 0 {
                return;
            }
        }
        let target = request.strip_prefix("CONNECT ").expect("CONNECT request");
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
        stream.flush().await.unwrap();
        let _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await;
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hops: Arc<Mutex<Vec<Seen>>> = Arc::default();
    let seen = hops.clone();
    let tls = tls.map(|(cert, key)| acceptor(cert, key));
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let Some((acceptor, offers)) = &tls else {
                tokio::spawn(tunnel(tcp));
                continue;
            };
            if let Some((stream, hello)) = accept(acceptor, offers, tcp).await {
                seen.lock().unwrap().push(hello);
                tokio::spawn(tunnel(stream));
            }
        }
    });
    (addr, hops)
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

/// A client over OpenSSL that resolves `wreq.test` and `other.test` to `addr`.
fn openssl_client(connector: OpenSslConnectorBuilder, addr: SocketAddr) -> ClientBuilder {
    Client::builder()
        .no_proxy()
        .resolve("wreq.test", addr)
        .resolve("other.test", addr)
        .timeout(Duration::from_secs(10))
        .tls_connector(connector.build())
}

/// A client over the built-in BoringSSL backend with the same trust and name resolution.
fn boringssl_client(root: &X509, addr: SocketAddr) -> ClientBuilder {
    let store = CertStore::from_der_certs([root.to_der().unwrap().as_slice()]).unwrap();
    Client::builder()
        .no_proxy()
        .resolve("wreq.test", addr)
        .timeout(Duration::from_secs(10))
        .tls_cert_store(store)
}

#[track_caller]
fn assert_rejected_cert(result: wreq::Result<wreq::Response>, context: &str) {
    let error = format!("{:?}", result.expect_err(context)).to_lowercase();
    assert!(
        error.contains("certificate verify failed"),
        "{context}: {error}"
    );
}

/// The parts of a ClientHello that tell the two TLS libraries apart.
struct ClientHello {
    ciphers: Vec<u16>,
    extensions: Vec<u16>,
}

impl ClientHello {
    async fn capture(builder: ClientBuilder) -> ClientHello {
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
        let len = |pos: usize| u16::from_be_bytes([hello[pos], hello[pos + 1]]) as usize;
        let mut pos = 4 + 2 + 32;
        pos += 1 + hello[pos] as usize;
        let ciphers = (pos + 2..pos + 2 + len(pos))
            .step_by(2)
            .map(|pos| len(pos) as u16)
            .collect();
        pos += 2 + len(pos);
        pos += 1 + hello[pos] as usize;
        pos += 2;
        let mut extensions = Vec::new();
        while pos < hello.len() {
            extensions.push(len(pos) as u16);
            pos += 4 + len(pos + 2);
        }
        ClientHello {
            ciphers,
            extensions,
        }
    }

    /// BoringSSL implements neither finite-field DHE cipher suites nor encrypt-then-MAC.
    fn is_openssl(&self) -> bool {
        const DHE_RSA_WITH_AES_256_GCM_SHA384: u16 = 0x009f;
        const ENCRYPT_THEN_MAC: u16 = 22;
        self.ciphers.contains(&DHE_RSA_WITH_AES_256_GCM_SHA384)
            && self.extensions.contains(&ENCRYPT_THEN_MAC)
    }

    /// A TLS 1.3 ClientHello without either of them.
    fn is_boringssl(&self) -> bool {
        const AES_128_GCM_SHA256: u16 = 0x1301;
        !self.is_openssl() && self.ciphers.contains(&AES_128_GCM_SHA256)
    }
}

#[tokio::test]
async fn handshakes_come_from_openssl() {
    let version = openssl::version::version();
    assert!(version.starts_with("OpenSSL 3."), "{version}");
    assert!(openssl::version::number() >= 0x3000_0000);

    let addr = SocketAddr::from(([127, 0, 0, 1], 0));
    let connector = OpenSslConnector::builder().unwrap();
    let hello = ClientHello::capture(openssl_client(connector, addr)).await;
    assert!(hello.is_openssl(), "{:x?}", hello.ciphers);

    let hello = ClientHello::capture(Client::builder().no_proxy()).await;
    assert!(hello.is_boringssl(), "{:x?}", hello.ciphers);
}

#[tokio::test]
async fn both_libraries_share_a_process() {
    let (cert, key) = loopback_cert();
    let server = serve(&cert, &key).await;
    let url = server.url("wreq.test");
    let der = cert.to_der().unwrap();

    // Interleave both libraries to catch any symbol resolving to the wrong one.
    let requests = (0..32).map(|i| {
        let builder = match i % 2 {
            0 => openssl_client(trusting(&cert), server.addr),
            _ => boringssl_client(&cert, server.addr),
        };
        let (url, der) = (url.clone(), der.clone());
        tokio::spawn(async move {
            let client = builder.tls_info(true).build().unwrap();
            let body = Bytes::from(vec![i as u8; 200_000]);
            for version in [Version::HTTP_2, Version::HTTP_11] {
                let response = client
                    .post(&url)
                    .version(version)
                    .body(body.clone())
                    .send()
                    .await
                    .unwrap();
                assert_eq!(response.version(), version);
                let info = response.extensions().get::<TlsInfo>().unwrap();
                assert_eq!(info.peer_certificate().unwrap(), der);
                assert_eq!(info.peer_certificate_chain().unwrap().count(), 1);
                assert_eq!(response.bytes().await.unwrap(), body);
            }
        })
    });
    for request in requests.collect::<Vec<_>>() {
        request.await.unwrap();
    }
}

#[tokio::test]
async fn alpn_follows_wreq_unless_configured() {
    let (cert, key) = loopback_cert();
    let server = serve(&cert, &key).await;
    let url = server.url("wreq.test");
    let get = |connector: OpenSslConnectorBuilder| {
        let client = openssl_client(connector, server.addr).build().unwrap();
        let url = url.clone();
        async move { client.get(url).send().await.unwrap().version() }
    };

    // wreq's own list, and HTTP/2 shared by concurrent requests.
    let client = openssl_client(trusting(&cert), server.addr)
        .build()
        .unwrap();
    for response in futures_join((0..8).map(|_| client.get(&url).send())).await {
        assert_eq!(response.unwrap().version(), Version::HTTP_2);
    }
    assert_eq!(server.last().offered.unwrap(), b"\x02h2\x08http/1.1");
    assert_eq!(server.last().sni.as_deref(), Some("wreq.test"));

    // A request pinned to HTTP/1.1 opens its own connection and offers only that.
    let response = client.get(&url).version(Version::HTTP_11).send().await;
    assert_eq!(response.unwrap().version(), Version::HTTP_11);
    assert_eq!(server.last().offered.unwrap(), b"\x08http/1.1");

    // HTTP/1.1 reuses the connection once a response is read.
    let before = server.connections();
    let http1 = openssl_client(trusting(&cert), server.addr)
        .http1_only()
        .build()
        .unwrap();
    for _ in 0..3 {
        let response = http1.get(&url).send().await.unwrap();
        assert_eq!(response.version(), Version::HTTP_11);
        response.bytes().await.unwrap();
    }
    assert_eq!(server.connections(), before + 1);
    assert_eq!(server.last().offered.unwrap(), b"\x08http/1.1");

    // The order Node.js offers.
    let node = [AlpnProtocol::HTTP1, AlpnProtocol::HTTP2];
    assert_eq!(
        get(trusting(&cert).alpn_protocols(node)).await,
        Version::HTTP_2
    );
    assert_eq!(server.last().offered.unwrap(), b"\x08http/1.1\x02h2");

    // No ALPN extension at all.
    assert_eq!(
        get(trusting(&cert).alpn_protocols([])).await,
        Version::HTTP_11
    );
    assert_eq!(server.last().offered, None);

    // A configured list never widens what a pinned client can use.
    let pinned = openssl_client(trusting(&cert).alpn_protocols(node), server.addr)
        .http1_only()
        .build()
        .unwrap();
    let response = pinned.get(&url).send().await.unwrap();
    assert_eq!(response.version(), Version::HTTP_11);
    assert_eq!(server.last().offered.unwrap(), b"\x08http/1.1");

    assert_eq!(get(trusting(&cert).sni(false)).await, Version::HTTP_2);
    assert_eq!(server.last().sni, None);
}

async fn futures_join<F: Future>(futures: impl Iterator<Item = F>) -> Vec<F::Output> {
    let mut futures: Vec<_> = futures.map(Box::pin).collect();
    std::future::poll_fn(|cx| {
        let mut pending = false;
        let mut outputs = Vec::new();
        for future in &mut futures {
            match future.as_mut().poll(cx) {
                std::task::Poll::Ready(output) => outputs.push(output),
                std::task::Poll::Pending => pending = true,
            }
        }
        match pending {
            true => std::task::Poll::Pending,
            false => std::task::Poll::Ready(outputs),
        }
    })
    .await
}

#[tokio::test]
async fn certificates_and_host_names_are_verified() {
    let (cert, key) = loopback_cert();
    let server = serve(&cert, &key).await;
    let get = |connector: OpenSslConnectorBuilder, host: &str| {
        let client = openssl_client(connector, server.addr).build().unwrap();
        client.get(server.url(host)).send()
    };

    get(trusting(&cert), "wreq.test").await.unwrap();
    get(trusting(&cert), "127.0.0.1").await.unwrap();

    // The default context trusts the system roots, not this certificate.
    let system = || OpenSslConnector::builder().unwrap();
    assert_rejected_cert(get(system(), "wreq.test").await, "untrusted root");
    assert_rejected_cert(
        get(system().verify_hostname(false), "wreq.test").await,
        "untrusted root without a hostname check",
    );
    let (other, _) = loopback_cert();
    assert_rejected_cert(get(trusting(&other), "wreq.test").await, "other root");
    get(system().verify(false), "wreq.test").await.unwrap();

    assert_rejected_cert(get(trusting(&cert), "other.test").await, "wrong name");
    get(trusting(&cert).verify_hostname(false), "other.test")
        .await
        .unwrap();

    // IP literals must match an IP entry, for IPv4 and bracketed IPv6.
    let (v6_cert, v6_key) =
        tls_cert::self_signed("wreq.test", IpAddr::from([0, 0, 0, 0, 0, 0, 0, 1]));
    let v6_server = serve_on("::1", &v6_cert, &v6_key).await;
    let v6_client = openssl_client(trusting(&v6_cert), v6_server.addr)
        .build()
        .unwrap();
    v6_client.get(v6_server.url("[::1]")).send().await.unwrap();
    assert_eq!(v6_server.last().sni, None);
    let v4_server = serve(&v6_cert, &v6_key).await;
    assert_rejected_cert(
        v6_client.get(v4_server.url("127.0.0.1")).send().await,
        "wrong IP",
    );

    // A context supplied by the caller is verified as well.
    let context = openssl::ssl::SslContextBuilder::new(openssl::ssl::SslMethod::tls_client());
    let bare = OpenSslConnector::from_context(context.unwrap()).unwrap();
    assert_rejected_cert(get(bare, "wreq.test").await, "caller's context");
}

#[tokio::test]
async fn connect_tunnels() {
    let (cert, key) = loopback_cert();
    let server = serve(&cert, &key).await;
    let target = server.url("wreq.test");
    let (plain, _) = connect_proxy(None).await;
    let (tls, hops) = connect_proxy(Some((&cert, &key))).await;
    let node = [AlpnProtocol::HTTP1, AlpnProtocol::HTTP2];

    for proxy in [format!("http://{plain}"), format!("https://{tls}")] {
        let client = Client::builder()
            .proxy(Proxy::all(&proxy).unwrap())
            .timeout(Duration::from_secs(10))
            .tls_connector(trusting(&cert).alpn_protocols(node).build())
            .build()
            .unwrap();
        let before = server.connections();
        for _ in 0..3 {
            let response = client.get(&target).send().await.unwrap();
            assert_eq!(response.version(), Version::HTTP_2, "{proxy}");
        }
        assert_eq!(server.connections(), before + 1, "{proxy}");
        assert_eq!(server.last().offered.unwrap(), b"\x08http/1.1\x02h2");
        assert_eq!(server.last().sni.as_deref(), Some("wreq.test"));

        // The target is still verified inside the tunnel.
        let wrong = target.replace("wreq.test", "other.test");
        assert_rejected_cert(client.get(&wrong).send().await, "tunneled target");
    }

    // The handshake with the proxy offers no ALPN, whatever the connector is configured with.
    let tunnel_hops = std::mem::take(&mut *hops.lock().unwrap());
    assert!(!tunnel_hops.is_empty());
    for hop in tunnel_hops {
        assert_eq!(hop.offered, None);
    }

    // A plain request through the HTTPS proxy also keeps ALPN off the proxy handshake.
    let client = Client::builder()
        .proxy(Proxy::all(format!("https://{tls}")).unwrap())
        .timeout(Duration::from_secs(10))
        .tls_connector(trusting(&cert).build())
        .build()
        .unwrap();
    // The CONNECT-only test proxy drops a plain request; only its handshake matters here.
    let _ = client.get("http://wreq.test/").send().await;
    let hop = hops.lock().unwrap().pop().unwrap();
    assert_eq!(hop.offered, None);

    // The proxy's own certificate is verified against its host name.
    let misnamed = Client::builder()
        .resolve("proxy.test", tls)
        .proxy(Proxy::all(format!("https://proxy.test:{}", tls.port())).unwrap())
        .timeout(Duration::from_secs(10))
        .tls_connector(trusting(&cert).build())
        .build()
        .unwrap();
    assert_rejected_cert(misnamed.get(&target).send().await, "proxy name");
}

#[tokio::test]
async fn socks_tunnels() {
    let (cert, key) = loopback_cert();
    let server = serve(&cert, &key).await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = format!("socks5h://{}", listener.local_addr().unwrap());
    let upstream = server.addr;
    tokio::spawn(async move {
        while let Ok((mut tcp, _)) = listener.accept().await {
            tokio::spawn(async move {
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
            });
        }
    });

    let client = Client::builder()
        .proxy(Proxy::all(&proxy).unwrap())
        .timeout(Duration::from_secs(10))
        .tls_connector(trusting(&cert).build())
        .build()
        .unwrap();
    let url = server.url("wreq.test");
    let response = client.get(&url).send().await.unwrap();
    assert_eq!(response.version(), Version::HTTP_2);
    assert_eq!(server.last().offered.unwrap(), b"\x02h2\x08http/1.1");
    let wrong = url.replace("wreq.test", "other.test");
    assert_rejected_cert(client.get(wrong).send().await, "tunneled target");
}

#[tokio::test]
async fn unix_socket_tunnel() {
    let (cert, key) = loopback_cert();
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("target/scratch");
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(format!("connector-{}.sock", std::process::id()));
    let listener = UnixListener::bind(&path).unwrap();
    let (acceptor, offers) = acceptor(&cert, &key);
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut connect = Vec::new();
        while !connect.ends_with(b"\r\n\r\n") {
            connect.push(socket.read_u8().await.unwrap());
        }
        assert!(connect.starts_with(b"CONNECT wreq.test:443 "));
        socket.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();

        let (mut stream, seen) = accept(&acceptor, &offers, socket).await.unwrap();
        let _ = stream.read(&mut [0; 4096]).await.unwrap();
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nconnection: close\r\ncontent-length: 5\r\n\r\nhello")
            .await
            .unwrap();
        stream.shutdown().await.unwrap();
        seen
    });

    let client = Client::builder()
        .proxy(Proxy::unix(path.as_path()).unwrap())
        .timeout(Duration::from_secs(10))
        .http1_only()
        .tls_connector(trusting(&cert).build())
        .build()
        .unwrap();
    let response = client.get("https://wreq.test/").send().await;
    let _ = std::fs::remove_file(&path);
    assert_eq!(response.unwrap().text().await.unwrap(), "hello");
    let seen = server.await.unwrap();
    assert_eq!(seen.offered.unwrap(), b"\x08http/1.1");
    assert_eq!(seen.sni.as_deref(), Some("wreq.test"));
}
