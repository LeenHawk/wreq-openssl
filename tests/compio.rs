//! Runs wreq over OpenSSL on a compio runtime.

#[path = "support/tls_cert.rs"]
mod tls_cert;

use std::{net::SocketAddr, pin::Pin, sync::mpsc, thread};

use btls::ssl::{AlpnError, Ssl, SslAcceptor, SslMethod};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{Request, Response, body::Incoming, service::service_fn};
use hyper_util::{
    rt::{TokioExecutor, TokioIo},
    server::conn::auto,
};
use openssl::x509::X509;
use tokio::net::TcpListener;
use tokio_btls::SslStream;
use wreq::{Client, Version, tls::AlpnProtocol};
use wreq_openssl::OpenSslConnector;

/// Echoes request bodies over HTTP/1 and HTTP/2 from a thread of its own. Returns its address
/// and certificate.
fn serve() -> (SocketAddr, X509) {
    let (cert, key) = tls_cert::self_signed("wreq.test", [127, 0, 0, 1].into());
    let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
    acceptor.set_certificate(&cert).unwrap();
    acceptor.set_private_key(&key).unwrap();
    acceptor.set_alpn_select_callback(|_, client| {
        btls::ssl::select_next_proto(b"\x02h2\x08http/1.1", client).ok_or(AlpnError::NOACK)
    });
    let acceptor = acceptor.build();

    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        runtime.block_on(async move {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            sender.send(listener.local_addr().unwrap()).unwrap();
            while let Ok((tcp, _)) = listener.accept().await {
                let ssl = Ssl::new(acceptor.context()).unwrap();
                tokio::spawn(async move {
                    let mut stream = SslStream::new(ssl, tcp).unwrap();
                    if Pin::new(&mut stream).accept().await.is_err() {
                        return;
                    }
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
    });
    let cert = X509::from_der(&cert.to_der().unwrap()).unwrap();
    (receiver.recv().unwrap(), cert)
}

#[compio::test]
async fn requests_run_on_compio() {
    let (addr, cert) = serve();
    let body = Bytes::from(vec![b'x'; 200_000]);

    for (protocol, version) in [
        (AlpnProtocol::HTTP1, Version::HTTP_11),
        (AlpnProtocol::HTTP2, Version::HTTP_2),
    ] {
        let mut builder = OpenSslConnector::builder().unwrap();
        let store = builder.context_mut().cert_store_mut();
        store.add_cert(cert.clone()).unwrap();
        let client = Client::builder()
            .no_proxy()
            .tls_connector(builder.alpn_protocols([protocol]).build())
            .build()
            .unwrap();

        for _ in 0..2 {
            let request = client.post(format!("https://{addr}/")).body(body.clone());
            let response = request.send().await.unwrap();
            assert_eq!(response.version(), version);
            assert_eq!(response.bytes().await.unwrap(), body);
        }
    }
}
