//! Pluggable transports (§7.4): "censorship is a routing problem, not a
//! permission problem". The default transport is plain TCP over Tokio.
//!
//! Scope discipline: this module ships ONLY transports that fully work. An
//! obfs4-style pluggable transport (§7.4) is a substantial piece of
//! cryptography — NTor handshake, Elligator 2, CBC-HMAC framing — and until
//! a complete, reviewed implementation exists, it is deliberately ABSENT
//! instead of stubbed: a type that always returns `Network` would be a
//! placeholder masquerading as a feature. The [`ErebusTransport`] trait is
//! the seam such a transport plugs into when it is built.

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
        assert_eq!(tcp_endpoint(&ma4).unwrap().to_string(), "10.0.0.1:4001");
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
