//! The per-IP counters of `LoginGuard` and `RateLimiter`. An IPv4 client counts under its
//! address. An IPv6 client counts under its /64, because a single host usually controls a whole
//! /64, and under its /56 and /48 with larger limits, because one network can hold 65,536 /64s.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Most counters kept for each address family, so a flood of addresses cannot grow memory
/// without bound.
pub(crate) const MAX_ENTRIES: usize = 10_000;

/// Most counters the addresses of one IPv6 /48 hold, so it cannot fill the table alone.
pub(crate) const MAX_PER_SITE: usize = 1_000;

/// A network: its first address and prefix length.
pub(crate) type Network = (IpAddr, u8);

/// The networks `ip` counts under, the narrowest first.
pub(crate) fn networks(ip: IpAddr) -> Vec<Network> {
    match ip.to_canonical() {
        IpAddr::V4(ip) => vec![(IpAddr::V4(ip), 32)],
        ip => [64, 56, 48].map(|prefix| (mask(ip, prefix), prefix)).into(),
    }
}

/// How many times the limit of one client a network of this prefix length gets.
pub(crate) fn factor(prefix: u8) -> u32 {
    match prefix {
        56 => 4,
        48 => 16,
        _ => 1,
    }
}

fn mask(ip: IpAddr, prefix: u8) -> IpAddr {
    match ip {
        IpAddr::V4(ip) => {
            let mask = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);
            IpAddr::V4(Ipv4Addr::from_bits(ip.to_bits() & mask))
        }
        IpAddr::V6(ip) => {
            let mask = u128::MAX.checked_shl(128 - u32::from(prefix)).unwrap_or(0);
            IpAddr::V6(Ipv6Addr::from_bits(ip.to_bits() & mask))
        }
    }
}

/// The allocation a counter belongs to when a full table makes room.
fn holder((ip, _): &Network) -> IpAddr {
    mask(*ip, if ip.is_ipv4() { 16 } else { 32 })
}

/// Counters by network, IPv4 and IPv6 apart.
#[derive(Debug)]
pub(crate) struct NetworkMap<T> {
    v4: BTreeMap<Network, T>,
    v6: BTreeMap<Network, T>,
}

impl<T> Default for NetworkMap<T> {
    fn default() -> Self {
        Self {
            v4: BTreeMap::new(),
            v6: BTreeMap::new(),
        }
    }
}

impl<T> NetworkMap<T> {
    pub(crate) fn family(&mut self, ip: IpAddr) -> &mut BTreeMap<Network, T> {
        if ip.is_ipv4() {
            &mut self.v4
        } else {
            &mut self.v6
        }
    }

    pub(crate) fn get(&self, network: &Network) -> Option<&T> {
        let family = if network.0.is_ipv4() {
            &self.v4
        } else {
            &self.v6
        };
        family.get(network)
    }

    /// Makes room for the counters of `client` (from [`networks`]) that do not exist yet:
    /// drops the ones that are no longer `live` first and, while the table is still full, all
    /// counters of the allocation that holds the most. `false` when the client's /48 already
    /// holds [`MAX_PER_SITE`] live counters.
    pub(crate) fn make_room(
        &mut self,
        client: &[Network],
        live: impl Fn(&Network, &T) -> bool,
    ) -> bool {
        let Some(&(ip, _)) = client.first() else {
            return true;
        };
        let map = self.family(ip);
        let missing =
            |map: &BTreeMap<Network, T>| client.iter().filter(|key| !map.contains_key(key)).count();
        if missing(map) == 0 {
            return true;
        }
        if let IpAddr::V6(ip) = ip {
            let first = ip.to_bits() & (u128::MAX << 80);
            let range = (IpAddr::V6(Ipv6Addr::from_bits(first)), 0)
                ..=(
                    IpAddr::V6(Ipv6Addr::from_bits(first | (u128::MAX >> 48))),
                    128,
                );
            let held = map.range(range.clone()).count();
            if held + missing(map) > MAX_PER_SITE {
                let dead: Vec<Network> = map
                    .range(range.clone())
                    .filter(|(key, value)| !live(key, value))
                    .map(|(key, _)| *key)
                    .collect();
                for key in &dead {
                    map.remove(key);
                }
                if held - dead.len() + missing(map) > MAX_PER_SITE {
                    return false;
                }
            }
        }
        if map.len() + missing(map) > MAX_ENTRIES {
            map.retain(|key, value| live(key, value));
        }
        while map.len() + missing(map) > MAX_ENTRIES {
            let Some(largest) = largest_holder(map) else {
                break;
            };
            map.retain(|key, _| holder(key) != largest);
        }
        true
    }
}

/// The allocation with the most counters. Its counters are next to each other in the map.
fn largest_holder<T>(map: &BTreeMap<Network, T>) -> Option<IpAddr> {
    let mut largest = None;
    let (mut current, mut count, mut most) = (None, 0, 0);
    for key in map.keys() {
        let holder = holder(key);
        if current != Some(holder) {
            (current, count) = (Some(holder), 0);
        }
        count += 1;
        if count > most {
            (largest, most) = (current, count);
        }
    }
    largest
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(value: &str) -> IpAddr {
        value.parse().expect("valid address")
    }

    fn add(map: &mut NetworkMap<()>, address: IpAddr) -> bool {
        let client = networks(address);
        if !map.make_room(&client, |_, ()| true) {
            return false;
        }
        for network in client {
            map.family(network.0).insert(network, ());
        }
        true
    }

    #[test]
    fn counts_ipv6_by_64_56_and_48() {
        assert_eq!(
            networks(ip("2001:db8:1:2ff:aaaa::1")),
            [
                (ip("2001:db8:1:2ff::"), 64),
                (ip("2001:db8:1:200::"), 56),
                (ip("2001:db8:1::"), 48),
            ]
        );
        assert_eq!(networks(ip("192.0.2.1")), [(ip("192.0.2.1"), 32)]);
        assert_eq!(networks(ip("::ffff:192.0.2.1")), [(ip("192.0.2.1"), 32)]);
    }

    #[test]
    fn one_48_cannot_fill_the_table() {
        let mut map = NetworkMap::default();
        let added = (0..=u16::MAX)
            .filter(|&network| {
                let address = Ipv6Addr::new(0x2001, 0xdb8, 1, network, 0, 0, 0, 1);
                add(&mut map, address.into())
            })
            .count();
        assert!(added < MAX_PER_SITE);
        assert!(map.v6.len() <= MAX_PER_SITE);
        assert!(add(&mut map, ip("2001:db8:2::1")));
    }

    #[test]
    fn a_full_table_drops_the_largest_allocation_of_the_same_family() {
        let mut map = NetworkMap::default();
        assert!(add(&mut map, ip("192.0.2.1")));
        assert!(add(&mut map, ip("2001:db9::1")));
        // Many /48s of one /32 fill the IPv6 table.
        for site in 0..u16::try_from(MAX_ENTRIES / 3).expect("small") {
            let address = Ipv6Addr::new(0x2001, 0xdb8, site, 0, 0, 0, 0, 1);
            assert!(add(&mut map, address.into()));
        }
        assert!(add(&mut map, ip("2001:dba::1")));
        // db9, dba, and the site added after the flush.
        assert_eq!(map.v6.len(), 9);
        assert_eq!(map.v4.len(), 1);
    }
}
