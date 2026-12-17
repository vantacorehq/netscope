//! Packet event shared by the eBPF program and the userspace collector.
//!
//! This crate does not talk to the kernel. Address formatting lives in the
//! collector, where `std` is available.

#![no_std]

/// Packet arrived at the cgroup.
pub const DIR_RX: u8 = 0;
/// Packet left the cgroup.
pub const DIR_TX: u8 = 1;

pub const PROTO_TCP: u8 = 6;
pub const PROTO_UDP: u8 = 17;

pub const FAMILY_V4: u8 = 4;
pub const FAMILY_V6: u8 = 6;

/// One packet observed at the cgroup/skb hook.
///
/// Addresses are network byte order. IPv4 uses the first four bytes and
/// leaves the rest zero. `bytes` is the IP packet length at the hook
/// (header included), not a syscall return value.
///
/// `cgroup_skb` cannot call `bpf_get_current_pid_tgid`. Pid, comm and the
/// container id are attached later from `/proc`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct NetEvent {
    pub saddr: [u8; 16],
    pub daddr: [u8; 16],
    pub bytes: u32,
    pub sport: u16,
    pub dport: u16,
    pub proto: u8,
    pub dir: u8,
    pub family: u8,
    pub _pad: u8,
}

// Shared eBPF/userspace wire ABI: reject accidental layout changes at compile time.
const _: [(); 44] = [(); core::mem::size_of::<NetEvent>()];

impl NetEvent {
    /// Validate the ABI fields before a userspace consumer trusts the record.
    pub const fn is_valid(&self) -> bool {
        let valid_direction = self.dir == DIR_RX || self.dir == DIR_TX;
        let valid_protocol = self.proto == PROTO_TCP || self.proto == PROTO_UDP;
        let valid_family = self.family == FAMILY_V4 || self.family == FAMILY_V6;
        let valid_reserved = self._pad == 0;
        let mut valid_v4_padding = true;
        if self.family == FAMILY_V4 {
            let mut index = 4;
            while index < 16 {
                if self.saddr[index] != 0 || self.daddr[index] != 0 {
                    valid_v4_padding = false;
                    break;
                }
                index += 1;
            }
        }
        valid_direction
            && valid_protocol
            && valid_family
            && valid_reserved
            && valid_v4_padding
            && self.bytes > 0
    }

    pub const fn zero() -> Self {
        Self {
            saddr: [0; 16],
            daddr: [0; 16],
            bytes: 0,
            sport: 0,
            dport: 0,
            proto: 0,
            dir: 0,
            family: 0,
            _pad: 0,
        }
    }
}

#[cfg(feature = "user")]
unsafe impl aya::Pod for NetEvent {}

/// Flow identity with the local socket on the left.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct FlowKey {
    pub local: [u8; 16],
    pub remote: [u8; 16],
    pub lport: u16,
    pub rport: u16,
    pub proto: u8,
    pub family: u8,
}

impl FlowKey {
    pub fn from_event(ev: &NetEvent) -> Self {
        if ev.dir == DIR_TX {
            Self {
                local: ev.saddr,
                remote: ev.daddr,
                lport: ev.sport,
                rport: ev.dport,
                proto: ev.proto,
                family: ev.family,
            }
        } else {
            Self {
                local: ev.daddr,
                remote: ev.saddr,
                lport: ev.dport,
                rport: ev.sport,
                proto: ev.proto,
                family: ev.family,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn transmit_and_receive_events_normalize_to_the_same_local_flow() {
        let mut transmit = NetEvent::zero();
        transmit.saddr = [10, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        transmit.daddr = [10, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        transmit.sport = 41_000;
        transmit.dport = 443;
        transmit.proto = PROTO_TCP;
        transmit.dir = DIR_TX;
        transmit.family = FAMILY_V4;
        transmit.bytes = 128;

        let mut receive = transmit;
        receive.saddr = transmit.daddr;
        receive.daddr = transmit.saddr;
        receive.sport = transmit.dport;
        receive.dport = transmit.sport;
        receive.dir = DIR_RX;

        assert!(transmit.is_valid());
        assert!(receive.is_valid());
        assert_eq!(
            FlowKey::from_event(&transmit),
            FlowKey::from_event(&receive)
        );
        let key = FlowKey::from_event(&receive);
        assert_eq!(key.local, transmit.saddr);
        assert_eq!(key.remote, transmit.daddr);
        assert_eq!(key.lport, 41_000);
        assert_eq!(key.rport, 443);
        assert_eq!(key.proto, PROTO_TCP);
    }

    #[test]
    fn ipv6_flow_identity_preserves_all_address_bytes() {
        let mut event = NetEvent::zero();
        event.saddr = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        event.daddr = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
        event.sport = 52_000;
        event.dport = 53;
        event.proto = PROTO_UDP;
        event.dir = DIR_TX;
        event.family = FAMILY_V6;
        event.bytes = 96;

        assert!(event.is_valid());
        let key = FlowKey::from_event(&event);
        assert_eq!(key.local, event.saddr);
        assert_eq!(key.remote, event.daddr);
        assert_eq!(key.family, FAMILY_V6);
        assert_eq!(key.proto, PROTO_UDP);
    }

    #[test]
    fn validates_packet_event_abi_fields() {
        let mut event = NetEvent::zero();
        assert!(!event.is_valid());
        event.bytes = 64;
        event.proto = PROTO_TCP;
        event.dir = DIR_RX;
        event.family = FAMILY_V4;
        assert!(event.is_valid());
        event.dir = 9;
        assert!(!event.is_valid());
        event.dir = DIR_TX;
        event.proto = 1;
        assert!(!event.is_valid());
        event.proto = PROTO_UDP;
        event.family = 9;
        assert!(!event.is_valid());
        event.family = FAMILY_V6;
        event.bytes = 0;
        assert!(!event.is_valid());

        event.bytes = 64;
        event.family = FAMILY_V4;
        event._pad = 1;
        assert!(!event.is_valid());
        event._pad = 0;
        event.saddr[15] = 1;
        assert!(!event.is_valid());
        event.saddr[15] = 0;
        event.daddr[4] = 1;
        assert!(!event.is_valid());
    }
}

pub fn proto_name(proto: u8) -> &'static str {
    match proto {
        PROTO_TCP => "tcp",
        PROTO_UDP => "udp",
        _ => "other",
    }
}
