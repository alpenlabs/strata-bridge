//! Regression tests for DNS resolver configuration and P2P swarm transport startup.
//!
//! Covers issue #1092: `strata-bridge` previously pinned `hickory-resolver 0.26.3`, whose macOS
//! `system_conf::apple::read_system_conf` rejected scoped link-local IPv6 nameservers such as
//! `fe80::1%en0` and aborted swarm initialization at startup.

use std::time::Duration;

use libp2p::identity::ed25519::Keypair as EdKeypair;
use strata_p2p::swarm::{self, P2PConfig};

#[test]
fn default_p2p_transport_initializes_with_dns() {
    let config = P2PConfig {
        transport_keypair: EdKeypair::generate().into(),
        idle_connection_timeout: Duration::from_secs(30),
        max_retries: None,
        listening_addrs: vec!["/ip4/127.0.0.1/tcp/0".parse().expect("valid multiaddr")],
        connect_to: vec![],
        dial_timeout: None,
        general_timeout: None,
        connection_check_interval: None,
        protocol_name: None,
        channel_timeout: None,
        transport_allowlist: None,
        gossipsub_topic: None,
        gossipsub_max_transmit_size: None,
        gossipsub_score_params: None,
        gossipsub_score_thresholds: None,
        gossipsub_mesh_n: None,
        gossipsub_mesh_n_low: None,
        gossipsub_mesh_n_high: None,
        gossipsub_heartbeat_initial_delay: None,
        gossipsub_publish_queue_duration: None,
        gossipsub_forward_queue_duration: None,
        gossip_event_buffer_size: None,
        commands_event_buffer_size: None,
        command_buffer_size: None,
        handle_default_timeout: None,
        req_resp_event_buffer_size: None,
        req_resp_command_buffer_size: None,
        request_max_bytes: None,
        response_max_bytes: None,
        gossip_command_buffer_size: None,
        envelope_max_age: None,
        max_clock_skew: None,
        conn_limits: Default::default(),
    };

    let swarm = swarm::with_default_transport(&config);
    assert!(
        swarm.is_ok(),
        "default DNS-enabled swarm transport should initialize cleanly: {:?}",
        swarm.err()
    );
}

#[cfg(all(unix, not(any(target_os = "android", target_vendor = "apple"))))]
mod resolv_conf_tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use hickory_resolver::system_conf::parse_resolv_conf;

    #[test]
    fn parses_scoped_ipv6_nameservers() {
        let conf = b"nameserver fe80::1%en0\nnameserver fe80::1%utun0\n";
        let (resolver_cfg, _opts) =
            parse_resolv_conf(conf).expect("scoped IPv6 nameservers must parse");

        let addrs: Vec<IpAddr> = resolver_cfg.name_servers().iter().map(|ns| ns.ip).collect();
        let link_local = IpAddr::V6("fe80::1".parse::<Ipv6Addr>().expect("valid ipv6"));
        assert_eq!(addrs, vec![link_local, link_local]);
    }

    #[test]
    fn parses_mixed_ipv4_ipv6_and_scoped_ipv6_nameservers() {
        let conf = b"nameserver 1.1.1.1
nameserver 2001:4860:4860::8888
nameserver fe80::1%en0
nameserver fe80::1%utun0
";
        let (resolver_cfg, _opts) =
            parse_resolv_conf(conf).expect("mixed IPv4/IPv6/scoped nameservers must parse");

        let addrs: Vec<IpAddr> = resolver_cfg.name_servers().iter().map(|ns| ns.ip).collect();
        assert_eq!(
            addrs,
            vec![
                IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                IpAddr::V6(
                    "2001:4860:4860::8888"
                        .parse::<Ipv6Addr>()
                        .expect("valid ipv6")
                ),
                IpAddr::V6("fe80::1".parse::<Ipv6Addr>().expect("valid ipv6")),
                IpAddr::V6("fe80::1".parse::<Ipv6Addr>().expect("valid ipv6")),
            ]
        );
    }

    #[test]
    fn skips_invalid_nameserver_entries_when_valid_entries_exist() {
        let conf = b"nameserver not-an-ip
nameserver fe80::1%en0
nameserver 8.8.8.8
";
        let (resolver_cfg, _opts) =
            parse_resolv_conf(conf).expect("valid nameservers should survive malformed entries");

        let addrs: Vec<IpAddr> = resolver_cfg.name_servers().iter().map(|ns| ns.ip).collect();
        assert_eq!(
            addrs,
            vec![
                IpAddr::V6("fe80::1".parse::<Ipv6Addr>().expect("valid ipv6")),
                IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
            ]
        );
    }

    #[test]
    fn empty_resolv_conf_returns_error() {
        let conf = b"# comment only\n\n";
        let err = parse_resolv_conf(conf).expect_err("empty resolv.conf has no nameservers");
        assert!(
            err.to_string().contains("no nameservers"),
            "unexpected error for empty resolv.conf: {err}"
        );
    }
}

#[cfg(target_vendor = "apple")]
#[test]
fn apple_system_conf_does_not_reject_scoped_ipv6_nameservers() {
    if let Err(err) = hickory_resolver::system_conf::read_system_conf() {
        assert!(
            !err.to_string()
                .contains("failed to parse nameserver address"),
            "hickory-resolver >= 0.26.4 must not fail on scoped IPv6 nameservers: {err}"
        );
    }
}
