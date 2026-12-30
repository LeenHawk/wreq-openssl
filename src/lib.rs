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
//! `wreq::Emulation::builder().tls_connector(connector)` makes it part of an emulation instead,
//! which a client or a single request can use.
//!
//! # Runtimes
//!
//! The `tokio-rt` (default) and `compio-rt` features select wreq's runtime. compio also needs the
//! `openssl` crate with <https://github.com/rust-openssl/rust-openssl/pull/2709> applied, or
//! handshakes fail with `WouldBlock`.
//!
//! # Linking
//!
//! `wreq` always links BoringSSL, which exports the same symbols as OpenSSL and ships archives
//! with the same names. This crate enables wreq's `prefix-symbols` feature for the symbols. For
//! the names, its build script links OpenSSL's shared libraries by file name, which covers Linux
//! only; other systems are not supported yet. The script can go once `btls-sys` gives its
//! archives names of their own.

use std::{fmt, net::IpAddr, pin::Pin};

use openssl::{
    error::ErrorStack,
    ssl::{self, Ssl, SslContext, SslContextBuilder, SslMethod, SslMode, SslVerifyMode},
    x509::{X509VerifyResult, verify::X509CheckFlags},
};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_openssl::SslStream;
use wreq::tls::{AlpnProtocol, TlsConnector, TlsPeer};

/// Performs wreq's TLS handshakes with OpenSSL.
#[derive(Clone)]
pub struct OpenSslConnector {
    context: SslContext,
    alpn: Option<Vec<AlpnProtocol>>,
    verify_hostname: bool,
    sni: bool,
}

/// Configures an [`OpenSslConnector`].
pub struct OpenSslConnectorBuilder {
    context: SslContextBuilder,
    alpn: Option<Vec<AlpnProtocol>>,
    verify_hostname: bool,
    sni: bool,
}

/// An OpenSSL setup or handshake failure.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// OpenSSL rejected a setting.
    Setup(ErrorStack),
    /// The handshake failed. `verify` holds the outcome of certificate verification.
    Handshake {
        source: ssl::Error,
        verify: X509VerifyResult,
    },
    /// The peer's host name cannot be verified.
    InvalidHost(String),
    /// The `openssl` crate is bound to this library instead of OpenSSL 3 or later.
    UnsupportedLibrary(&'static str),
}

// ===== impl OpenSslConnector =====

impl OpenSslConnector {
    /// Starts from a client context that verifies certificates against the system's default
    /// roots.
    ///
    /// # Errors
    ///
    /// Fails if the linked library is not OpenSSL 3 or later, which includes the case where
    /// BoringSSL was linked in its place.
    pub fn builder() -> Result<OpenSslConnectorBuilder, Error> {
        let version = openssl::version::version();
        if !version.starts_with("OpenSSL ") || openssl::version::number() < 0x3000_0000 {
            return Err(Error::UnsupportedLibrary(version));
        }

        let mut context = SslContextBuilder::new(SslMethod::tls_client())?;
        context.set_default_verify_paths()?;
        context.set_verify(SslVerifyMode::PEER);
        context
            .verify_param_mut()
            .set_hostflags(X509CheckFlags::NO_PARTIAL_WILDCARDS);
        // tokio retries a pending write with whatever buffer it is polled with next.
        context.set_mode(SslMode::ENABLE_PARTIAL_WRITE | SslMode::ACCEPT_MOVING_WRITE_BUFFER);
        // Read all available ciphertext at once. A close_notify left unread in the socket makes
        // the kernel reset the connection when it is closed.
        context.set_read_ahead(true);

        Ok(OpenSslConnectorBuilder {
            context,
            alpn: None,
            verify_hostname: true,
            sni: true,
        })
    }

    /// Prepares the session of one handshake.
    fn configure(&self, peer: TlsPeer<'_>) -> Result<Ssl, Error> {
        let mut ssl = Ssl::new(&self.context)?;

        // Offer only what wreq can use on this connection.
        let allowed = peer.alpn_protocols();
        let mut alpn = Vec::new();
        for protocol in self.alpn.as_deref().unwrap_or(allowed) {
            if allowed.contains(protocol) {
                alpn.push(protocol.as_bytes().len() as u8);
                alpn.extend_from_slice(protocol.as_bytes());
            }
        }
        // An empty list also clears what the session inherited from the context.
        ssl.set_alpn_protos(&alpn)?;

        // A fully qualified name is sent and verified without its trailing dot.
        let host = peer.host().strip_suffix('.').unwrap_or(peer.host());
        let ip = host.parse::<IpAddr>().ok();
        if self.sni && ip.is_none() {
            ssl.set_hostname(host)?;
        }
        // Turning the hostname check off applies to request targets, never to a proxy.
        if self.verify_hostname || peer.is_proxy() {
            // OpenSSL reads an empty name as "no check" and a leading dot as "any subdomain".
            if host.is_empty() || host.starts_with('.') {
                return Err(Error::InvalidHost(host.to_owned()));
            }
            match ip {
                Some(ip) => ssl.param_mut().set_ip(ip)?,
                None => ssl.param_mut().set_host(host)?,
            }
        }

        Ok(ssl)
    }
}

impl<Io> TlsConnector<Io> for OpenSslConnector
where
    Io: AsyncRead + AsyncWrite + Send + Sync + Unpin + 'static,
{
    type Connection = SslStream<Io>;
    type Error = Error;

    async fn connect(&self, io: Io, peer: TlsPeer<'_>) -> Result<Self::Connection, Error> {
        let mut stream = SslStream::new(self.configure(peer)?, io)?;
        match Pin::new(&mut stream).connect().await {
            Ok(()) => Ok(stream),
            Err(source) => Err(Error::Handshake {
                source,
                verify: stream.ssl().verify_result(),
            }),
        }
    }

    fn negotiated_alpn(stream: &Self::Connection) -> Option<&[u8]> {
        stream.ssl().selected_alpn_protocol()
    }

    fn peer_certificate_chain(stream: &Self::Connection) -> Option<Vec<Vec<u8>>> {
        let ssl = stream.ssl();
        match ssl.peer_cert_chain() {
            Some(chain) => chain.iter().map(|cert| cert.to_der().ok()).collect(),
            // A resumed session keeps only the leaf.
            None => Some(vec![ssl.peer_certificate()?.to_der().ok()?]),
        }
    }
}

// ===== impl OpenSslConnectorBuilder =====

impl OpenSslConnectorBuilder {
    /// Returns the OpenSSL context, to configure trust roots, protocol versions, cipher suites,
    /// groups, client certificates and anything else OpenSSL offers. Certificate verification
    /// is turned off here too, with `set_verify(SslVerifyMode::NONE)`.
    ///
    /// The connector sets SNI, ALPN and the name to verify on every connection, so settings for
    /// those on the context have no effect.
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

    /// Controls whether the certificate of a request's target must match its host, which is on
    /// by default. The certificate of an HTTPS proxy must always match.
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
            verify_hostname: self.verify_hostname,
            sni: self.sni,
        }
    }
}

// ===== impl Error =====

impl From<ErrorStack> for Error {
    fn from(stack: ErrorStack) -> Error {
        Error::Setup(stack)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Setup(stack) => write!(f, "OpenSSL setup failed: {stack}"),
            Error::Handshake { source, verify } if *verify != X509VerifyResult::OK => {
                write!(f, "{source}: {}", verify.error_string())
            }
            Error::Handshake { source, .. } => source.fmt(f),
            Error::InvalidHost(host) => write!(f, "invalid TLS host name `{host}`"),
            Error::UnsupportedLibrary(version) => {
                write!(
                    f,
                    "OpenSSL 3 or later is required, but `{version}` is linked"
                )
            }
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Setup(stack) => Some(stack),
            Error::Handshake { source, .. } => Some(source),
            Error::InvalidHost(_) | Error::UnsupportedLibrary(_) => None,
        }
    }
}
