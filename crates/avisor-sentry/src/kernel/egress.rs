//! Default-deny guest egress policy (Stage 26; Milestone 1 of
//! `docs/design/https-egress-mediation.md`).
//!
//! When a container runs with an egress gateway (`--egress`), the proxy
//! variables in the guest's environment are configuration, not enforcement:
//! nothing would otherwise stop the guest from opening a direct connection
//! around the gateway and exfiltrating or fetching without mediation. This
//! policy is the enforcement half: the Sentry's `connect(2)` and datagram
//! send paths refuse any destination outside the allow-list (the gateway's
//! address) with `EPERM`, so the only reachable network peer is the
//! mediating gateway. With no gateway configured the policy is `Open` and
//! behavior is exactly as before.
//!
//! The check lives at the syscall boundary — the workload-side boundary the
//! design doc names — rather than in smoltcp, because it is a per-container
//! security decision, not a protocol behavior. gVisor makes the analogous
//! choice in its netstack's `pkg/tcpip` filter hooks, driven by runsc
//! configuration.

use std::net::IpAddr;

/// The guest's egress permission.
#[derive(Clone, Debug, Default)]
pub enum EgressPolicy {
    /// No restriction (the default; every container without `--egress`).
    #[default]
    Open,
    /// Only these (address, port) TCP destinations are reachable; all other
    /// TCP connections and every datagram send fail with `EPERM`.
    AllowOnly(Vec<(IpAddr, u16)>),
}

impl EgressPolicy {
    /// May the guest open a TCP connection to `ip:port`?
    pub fn check_tcp(&self, ip: IpAddr, port: u16) -> Result<(), i32> {
        match self {
            EgressPolicy::Open => Ok(()),
            EgressPolicy::AllowOnly(allowed) => {
                if allowed.iter().any(|&(addr, p)| addr == ip && p == port) {
                    Ok(())
                } else {
                    Err(avisor_abi::errno::EPERM)
                }
            }
        }
    }

    /// May the guest send a datagram (UDP or raw ICMP) to `ip`?
    ///
    /// The egress gateway is TCP-only, so an active policy denies all
    /// datagram egress — covering the design doc's "deny direct TCP,
    /// UDP/QUIC, and alternate resolver paths where not required".
    pub fn check_datagram(&self, _ip: IpAddr) -> Result<(), i32> {
        match self {
            EgressPolicy::Open => Ok(()),
            EgressPolicy::AllowOnly(_) => Err(avisor_abi::errno::EPERM),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_policy_allows_everything() {
        let policy = EgressPolicy::Open;
        assert!(policy.check_tcp("8.8.8.8".parse().unwrap(), 443).is_ok());
        assert!(policy.check_datagram("8.8.8.8".parse().unwrap()).is_ok());
    }

    #[test]
    fn allow_only_permits_exactly_the_listed_destinations() {
        let policy = EgressPolicy::AllowOnly(vec![("10.0.0.1".parse().unwrap(), 8443)]);
        assert!(policy.check_tcp("10.0.0.1".parse().unwrap(), 8443).is_ok());
        assert_eq!(
            policy.check_tcp("10.0.0.1".parse().unwrap(), 443),
            Err(avisor_abi::errno::EPERM)
        );
        assert_eq!(
            policy.check_tcp("10.0.0.2".parse().unwrap(), 8443),
            Err(avisor_abi::errno::EPERM)
        );
        assert_eq!(
            policy.check_datagram("10.0.0.1".parse().unwrap()),
            Err(avisor_abi::errno::EPERM)
        );
    }
}
