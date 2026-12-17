//! Caps on guests' TCP connections open at once, in all and per address (docs/protocol.md §1).

use std::{
    collections::HashMap,
    net::{IpAddr, Ipv6Addr},
    sync::{Arc, Mutex},
};

pub(crate) struct Gate {
    max: usize,
    per_ip: usize,
    state: Mutex<GateState>,
}

#[derive(Default)]
struct GateState {
    total: usize,
    by_ip: HashMap<IpAddr, usize>,
}

/// One guest connection let in; gives its place back when dropped.
pub(crate) struct Pass {
    gate: Arc<Gate>,
    ip: IpAddr,
}

impl Gate {
    pub fn new(max: usize, per_ip: usize) -> Arc<Gate> {
        Arc::new(Gate { max, per_ip, state: Mutex::default() })
    }

    /// A place for a connection from `ip`, or none when the relay or that address has its fill.
    pub fn enter(self: &Arc<Self>, ip: IpAddr) -> Option<Pass> {
        let ip = network(ip);
        let mut st = self.state.lock().unwrap();
        if st.total >= self.max || st.by_ip.get(&ip).is_some_and(|n| *n >= self.per_ip) {
            return None;
        }
        st.total += 1;
        *st.by_ip.entry(ip).or_default() += 1;
        Some(Pass { gate: self.clone(), ip })
    }
}

impl Drop for Pass {
    fn drop(&mut self) {
        let mut st = self.gate.state.lock().unwrap();
        st.total -= 1;
        if let Some(n) = st.by_ip.get_mut(&self.ip) {
            *n -= 1;
            if *n == 0 {
                st.by_ip.remove(&self.ip);
            }
        }
    }
}

/// The address limits count by: an IPv4 address, or an IPv6 /64 (what one machine or home usually has).
pub(crate) fn network(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from(u128::from(v6) & !u128::from(u64::MAX))),
        v4 => v4,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn places_are_counted_and_given_back() {
        let gate = Gate::new(3, 2);
        let a: IpAddr = "203.0.113.5".parse().unwrap();
        let first = gate.enter(a).unwrap();
        let _second = gate.enter(a).unwrap();
        assert!(gate.enter(a).is_none());
        let _other = gate.enter("2001:db8::1".parse().unwrap()).unwrap();
        assert!(gate.enter("198.51.100.7".parse().unwrap()).is_none());
        drop(first);
        assert!(gate.enter(a).is_some());
    }

    #[test]
    fn ipv6_counts_by_64() {
        let one = network("2001:db8:1:2:aaaa::1".parse().unwrap());
        assert_eq!(one, network("2001:db8:1:2:bbbb::9".parse().unwrap()));
        assert_ne!(one, network("2001:db8:1:3::1".parse().unwrap()));
        assert_eq!(network("::ffff:203.0.113.5".parse().unwrap()), "203.0.113.5".parse::<IpAddr>().unwrap());
    }
}
