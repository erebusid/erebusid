//! Pluggable transports (§7.4): "censorship is a routing problem, not a
//! permission problem". The default transport is plain TCP over Tokio;
//! an obfs4-style pluggable transport is an **honest integration point**
//! behind the `obfs4-transport` feature — no fake crypto is compiled in.
//!
//! To a DPI observer, ErebusID traffic under a deployed obfs4 transport is
//! indistinguishable from ordinary TLS to a popular service (§7.4); until
//! that deployment, the skeleton below fails closed with a `Network` error
//! rather than pretending to obfuscate.

use erebusid_core::error::{ErebusIdError, Result};
use std::net::IpAddr;
use std::time::Duration;

/// A pluggable transport (§7.4).
///
/// The reference implementation uses Rust 1.75+ `async fn` in traits, so
/// no `async_trait` dependency is needed. The lint is silenced deliberately:
/// the auto-trait-bound limitation does not affect the two implementors in
/// this crate, which are used concretely, not through generic bounds.
#[allow(async_fn_in_trait)]
pub trait ErebusTransport: Send + Sync {
    /// Human-readable transport name (for logs and diagnostics).
    fn name(&self) -> &'static str;

    /// Start listening on `addr`. Returns when the listener is bound.
    async fn listen(&self, addr: &std::net::SocketAddr) -> Result<()>;

    /// Establish an outbound connection to `addr`.
    async fn dial(&self, addr: &std::net::SocketAddr) -> Result<()>;
}

/// The default transport: plain TCP over Tokio (§7.4 "default").
pub struct TokioTcpTransport {
    /// Dial timeout; partitions must be detected, not endured silently.
    pub dial_timeout: Duration,
}

impl Default for TokioTcpTransport {
    fn default() -> Self {
        TokioTcpTransport {
            dial_timeout: Duration::from_secs(15),
        }
    }
}

impl ErebusTransport for TokioTcpTransport {
    fn name(&self) -> &'static str {
        "tokio-tcp"
    }

    async fn listen(&self, addr: &std::net::SocketAddr) -> Result<()> {
        tokio::net::TcpListener::bind(addr)
            .await
            .map(|_| ())
            .map_err(|e| ErebusIdError::Network(format!("tcp listen {addr}: {e}")))
    }

    async fn dial(&self, addr: &std::net::SocketAddr) -> Result<()> {
        match tokio::time::timeout(self.dial_timeout, tokio::net::TcpStream::connect(addr)).await {
            Ok(Ok(_stream)) => Ok(()),
            Ok(Err(e)) => Err(ErebusIdError::Network(format!("tcp dial {addr}: {e}"))),
            Err(_) => Err(ErebusIdError::Network(format!(
                "tcp dial {addr}: timed out after {}s",
                self.dial_timeout.as_secs()
            ))),
        }
    }
}

#[cfg(feature = "obfs4-transport")]
pub mod obfs4 {
    //! obfs4-style pluggable transport skeleton (§7.4).
    //!
    //! **Honest integration point — TODO(obfs4):** wire in a real obfs4
    //! client/server (the `obfsvpn`/`lyrebird` line of work). The pieces an
    //! implementation must supply:
    //!
    //! 1. the obfs4 handshake (NTor-based, Elligator 2 encoding);
    //! 2. the packet framing/CBC-HMAC layer over arbitrary byte streams;
    //! 3. bridge parameter distribution (out of band, per §7.4 "domain
    //!    fronting and pluggable transports").
    //!
    //! Nothing here is simulated: every operation returns
    //! `ErebusIdError::Network` until a real implementation is linked. No
    //! fake crypto is compiled in, in any configuration.

    use super::{ErebusIdError, Result};

    /// obfs4 transport integration point.
    pub struct Obfs4Transport {
        /// Bridge parameters (node id, public key, iat mode) — opaque until
        /// the real implementation lands.
        pub bridge_params: Option<String>,
    }

    impl crate::transport::ErebusTransport for Obfs4Transport {
        fn name(&self) -> &'static str {
            "obfs4"
        }

        async fn listen(&self, _addr: &std::net::SocketAddr) -> Result<()> {
            Err(ErebusIdError::Network(
                "obfs4 transport: integration point — server side not implemented \
                 (TODO(obfs4), §7.4)"
                    .to_string(),
            ))
        }

        async fn dial(&self, _addr: &std::net::SocketAddr) -> Result<()> {
            Err(ErebusIdError::Network(
                "obfs4 transport: integration point — client side not implemented \
                 (TODO(obfs4), §7.4)"
                    .to_string(),
            ))
        }
    }
}

/// Parse a `/ip4/<a>/tcp/<p>` or `/ip6/<a>/tcp/<p>` multiaddr into a socket
/// address (the addresses the reference transports speak).
pub fn tcp_endpoint(multiaddr: &libp2p::Multiaddr) -> Result<std::net::SocketAddr> {
    let mut ip: Option<IpAddr> = None;
    let mut port: Option<u16> = None;
    for proto in multiaddr.iter() {
        match proto {
            libp2p::multiaddr::Protocol::Ip4(a) => ip = Some(a.into()),
            libp2p::multiaddr::Protocol::Ip6(a) => ip = Some(a.into()),
            libp2p::multiaddr::Protocol::Tcp(p) => port = Some(p),
            _ => {}
        }
    }
    match (ip, port) {
        (Some(ip), Some(port)) => Ok(std::net::SocketAddr::new(ip, port)),
        _ => Err(ErebusIdError::Usage(format!(
            "multiaddr {multiaddr}: expected /ip(4|6)/…/tcp/<port>"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn tcp_transport_dials_a_local_listener() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let t = TokioTcpTransport::default();
        assert_eq!(t.name(), "tokio-tcp");
        t.dial(&addr).await.expect("dial to a bound listener");
        let refused: std::net::SocketAddr = "127.0.0.1:1".parse().unwrap();
        assert!(matches!(
            t.dial(&refused).await,
            Err(ErebusIdError::Network(_))
        ));
    }

    #[test]
    fn tcp_endpoint_parses_ip4_and_ip6() {
        let ma4: libp2p::Multiaddr = "/ip4/10.0.0.1/tcp/4001".parse().unwrap();
        assert_eq!(
            tcp_endpoint(&ma4).unwrap().to_string(),
            "10.0.0.1:4001"
        );
        let ma6: libp2p::Multiaddr = "/ip6/2001:db8::1/tcp/4001".parse().unwrap();
        assert_eq!(
            tcp_endpoint(&ma6).unwrap().to_string(),
            "[2001:db8::1]:4001"
        );
        // Valid multiaddr, wrong transport — rejected, never a fake endpoint.
        // ("/unix/…" is not even a parseable multiaddr here: it dies at the
        // parse layer, which would make this unwrap panic, so we use UDP.)
        let udp: libp2p::Multiaddr = "/ip4/10.0.0.1/udp/4001".parse().unwrap();
        assert!(tcp_endpoint(&udp).is_err());
    }
}
