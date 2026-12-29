//! An OpenSSL [`TlsConnector`] for [`wreq`].
//!
//! ```no_run
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! use wreq::tls::AlpnProtocol;
//! use wreq_openssl::OpenSslConnector;
//!
//! let mut builder = OpenSslConnector::builder()?;
//! builder.context_mut().set_ciphersuites("TLS_AES_256_GCM_SHA384")?;
//! let connector = builder
//!     .alpn_protocols([AlpnProtocol::HTTP1, AlpnProtocol::HTTP2])
//!     .build();
//!
//! let client = wreq::Client::builder().tls_connector(connector).build()?;
//! # Ok(())
//! # }
//! ```
//!
//! BoringSSL stays linked because `wreq` depends on it. This crate enables wreq's
//! `prefix-symbols` feature so that the two libraries do not share symbol names, and its build
//! script links OpenSSL's shared libraries by file name.

use std::{
    fmt, io,
    net::IpAddr,
    pin::Pin,
    task::{Context, Poll},
};

use openssl::{
    error::ErrorStack,
    ssl::{Ssl, SslContext, SslContextBuilder, SslMethod, SslMode, SslRef, SslVerifyMode},
    x509::verify::X509CheckFlags,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_openssl::SslStream;
use wreq::tls::{AlpnProtocol, TlsConnection, TlsConnector, TlsPeer};

/// Performs wreq's TLS handshakes with OpenSSL.
#[derive(Clone)]
pub struct OpenSslConnector {
    context: SslContext,
    alpn: Option<Vec<AlpnProtocol>>,
    verify: bool,
    verify_hostname: bool,
    sni: bool,
}

/// Configures an [`OpenSslConnector`].
pub struct OpenSslConnectorBuilder {
    context: SslContextBuilder,
    alpn: Option<Vec<AlpnProtocol>>,
    verify: bool,
    verify_hostname: bool,
    sni: bool,
}

/// A TLS stream established by an [`OpenSslConnector`].
pub struct OpenSslStream<Io>(SslStream<Io>);

/// An OpenSSL setup or handshake failure.
#[derive(Debug)]
pub struct Error(String);

// ===== impl OpenSslConnector =====

impl OpenSslConnector {
    /// Starts from a client context that trusts the system's default roots.
    ///
    /// # Errors
    ///
    /// Fails if the linked library is not OpenSSL 3 or later, which includes the case where
    /// BoringSSL was linked in its place.
    pub fn builder() -> Result<OpenSslConnectorBuilder, Error> {
        check_library()?;
        let mut context = SslContextBuilder::new(SslMethod::tls_client()).map_err(Error::new)?;
        context.set_default_verify_paths().map_err(Error::new)?;
        // Async writes may be retried from another buffer.
        context.set_mode(
            SslMode::AUTO_RETRY
                | SslMode::ENABLE_PARTIAL_WRITE
                | SslMode::ACCEPT_MOVING_WRITE_BUFFER
                | SslMode::RELEASE_BUFFERS,
        );
        // Read all available ciphertext at once. A close_notify left unread in the socket makes
        // the kernel reset the connection when it is closed.
        context.set_read_ahead(true);
        Self::from_context(context)
    }

    /// Starts from a context configured by the caller.
    ///
    /// The context is used as given, without the modes and read-ahead that
    /// [`OpenSslConnector::builder`] sets. Certificate verification is still enabled on every
    /// connection unless [`OpenSslConnectorBuilder::verify`] turns it off.
    ///
    /// # Errors
    ///
    /// See [`OpenSslConnector::builder`].
    pub fn from_context(context: SslContextBuilder) -> Result<OpenSslConnectorBuilder, Error> {
        check_library()?;
        Ok(OpenSslConnectorBuilder {
            context,
            alpn: None,
            verify: true,
            verify_hostname: true,
            sni: true,
        })
    }

    fn configure(&self, peer: &TlsPeer) -> Result<Ssl, ErrorStack> {
        let mut ssl = Ssl::new(&self.context)?;
        let host = peer.host();
        let ip = host.parse::<IpAddr>().ok();

        if self.sni && ip.is_none() {
            ssl.set_hostname(host)?;
        }

        let alpn = self.alpn_wire(peer.alpn_protocols());
        if !alpn.is_empty() {
            ssl.set_alpn_protos(&alpn)?;
        }

        // A verify callback installed on the context stays in place.
        ssl.set_verify(match self.verify {
            true => SslVerifyMode::PEER,
            false => SslVerifyMode::NONE,
        });
        if self.verify && self.verify_hostname {
            let param = ssl.param_mut();
            match ip {
                Some(ip) => param.set_ip(ip)?,
                None => {
                    param.set_hostflags(X509CheckFlags::NO_PARTIAL_WILDCARDS);
                    param.set_host(host)?;
                }
            }
        }

        Ok(ssl)
    }

    /// Encodes the ALPN list for one handshake.
    ///
    /// Without a configured list this is wreq's own list. A configured list keeps its order and
    /// drops the protocols wreq cannot use on this connection.
    fn alpn_wire(&self, allowed: &[AlpnProtocol]) -> Vec<u8> {
        let configured = self.alpn.as_deref().unwrap_or(allowed);
        let mut wire = Vec::new();
        for proto in configured.iter().filter(|proto| allowed.contains(proto)) {
            let name = proto.as_bytes();
            wire.push(name.len() as u8);
            wire.extend_from_slice(name);
        }
        wire
    }
}

impl<Io> TlsConnector<Io> for OpenSslConnector
where
    Io: AsyncRead + AsyncWrite + Send + Sync + Unpin + 'static,
{
    type Connection = OpenSslStream<Io>;
    type Error = Error;

    async fn connect(&self, io: Io, peer: TlsPeer) -> Result<Self::Connection, Self::Error> {
        // OpenSSL reads an empty name as "no check" and a leading dot as "any subdomain".
        let host = peer.host();
        if host.is_empty() || host.starts_with('.') {
            return Err(Error(format!("invalid TLS host name `{host}`")));
        }
        let ssl = self.configure(&peer).map_err(Error::new)?;
        let mut stream = SslStream::new(ssl, io).map_err(Error::new)?;
        match Pin::new(&mut stream).connect().await {
            Ok(()) => Ok(OpenSslStream(stream)),
            Err(err) => Err(Error::handshake(stream.ssl(), err)),
        }
    }
}

// ===== impl OpenSslConnectorBuilder =====

impl OpenSslConnectorBuilder {
    /// Returns the OpenSSL context to configure trust roots, protocol versions, cipher suites,
    /// groups, client certificates and anything else OpenSSL offers.
    ///
    /// SNI, ALPN and the verification target are set per connection by the connector; settings
    /// for those on the context are overridden.
    pub fn context_mut(&mut self) -> &mut SslContextBuilder {
        &mut self.context
    }

    /// Sets the ALPN protocols to offer, in this order, instead of wreq's own list.
    ///
    /// Each handshake offers only the protocols that wreq can also use on that connection, so
    /// the handshake with an HTTPS proxy still offers none and a request pinned to one HTTP
    /// version offers at most that one. An empty list never sends the extension.
    pub fn alpn_protocols<I>(mut self, protocols: I) -> Self
    where
        I: IntoIterator<Item = AlpnProtocol>,
    {
        self.alpn = Some(protocols.into_iter().collect());
        self
    }

    /// Controls certificate verification, which is on by default.
    ///
    /// Turning it off also turns off the hostname check.
    pub fn verify(mut self, enabled: bool) -> Self {
        self.verify = enabled;
        self
    }

    /// Controls whether the certificate must match the host, which is on by default.
    pub fn verify_hostname(mut self, enabled: bool) -> Self {
        self.verify_hostname = enabled;
        self
    }

    /// Controls whether DNS host names are sent as SNI, which is on by default.
    pub fn sni(mut self, enabled: bool) -> Self {
        self.sni = enabled;
        self
    }

    /// Builds the connector.
    pub fn build(self) -> OpenSslConnector {
        OpenSslConnector {
            context: self.context.build(),
            alpn: self.alpn,
            verify: self.verify,
            verify_hostname: self.verify_hostname,
            sni: self.sni,
        }
    }
}

/// Fails unless the `openssl` crate is bound to OpenSSL 3 or later.
///
/// BoringSSL exports the same function names. If its archive were linked in place of OpenSSL,
/// it would report itself here.
fn check_library() -> Result<(), Error> {
    let version = openssl::version::version();
    if version.starts_with("OpenSSL ") && openssl::version::number() >= 0x3000_0000 {
        return Ok(());
    }
    Err(Error(format!(
        "wreq-openssl needs OpenSSL 3 or later, but is linked against `{version}`"
    )))
}

// ===== impl OpenSslStream =====

impl<Io> OpenSslStream<Io> {
    /// Returns the OpenSSL session of this connection.
    pub fn ssl(&self) -> &SslRef {
        self.0.ssl()
    }
}

impl<Io> TlsConnection for OpenSslStream<Io>
where
    Io: AsyncRead + AsyncWrite + Send + Sync + Unpin + 'static,
{
    fn negotiated_alpn(&self) -> Option<&[u8]> {
        self.0.ssl().selected_alpn_protocol()
    }

    fn peer_certificate_chain(&self) -> Option<Vec<Vec<u8>>> {
        let chain = self.0.ssl().peer_cert_chain()?;
        chain.iter().map(|cert| cert.to_der().ok()).collect()
    }
}

impl<Io: AsyncRead + AsyncWrite + Unpin> AsyncRead for OpenSslStream<Io> {
    #[inline]
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl<Io: AsyncRead + AsyncWrite + Unpin> AsyncWrite for OpenSslStream<Io> {
    #[inline]
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    #[inline]
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    #[inline]
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

// ===== impl Error =====

impl Error {
    fn new(err: impl fmt::Display) -> Error {
        Error(err.to_string())
    }

    /// Describes a failed handshake, adding the reason when the certificate was rejected.
    fn handshake(ssl: &SslRef, err: openssl::ssl::Error) -> Error {
        let rejected = err.ssl_error().is_some_and(|stack| {
            stack
                .errors()
                .iter()
                .any(|err| err.reason() == Some("certificate verify failed"))
        });
        match rejected {
            true => Error(format!("{err}: {}", ssl.verify_result().error_string())),
            false => Error::new(err),
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}
