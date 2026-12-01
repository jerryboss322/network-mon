"""Phase 3 unit tests: MIB registry, SNMP, ICMP/MTR, Synthetic, Host, BGP, Syslog, NetFlow, and CollectorManager."""

from __future__ import annotations

import asyncio

from app.collectors import (
    BgpCollector,
    CircuitBreaker,
    CircuitState,
    CollectorManager,
    FlowAnalyzer,
    HostCollector,
    IcmpCollector,
    NetFlowDecoder,
    SnmpCollector,
    SyntheticCollector,
    SyslogParser,
    TargetSpec,
    build_netflow_v5_packet,
    parse_syslog_message,
)
from app.collectors.icmp_collector import parse_ping_output
from app.collectors.mib_registry import get_mib_registry
from app.collectors.snmp_collector import (
    InterfaceCounterSnapshot,
    compute_interface_rates,
    encode_snmp_get_request,
)


def test_mib_registry_lookup_and_tree() -> None:
    reg = get_mib_registry()
    assert len(reg.list_modules()) >= 15
    entry = reg.lookup_oid("1.3.6.1.2.1.1.1")
    assert entry is not None
    assert "sysDescr" in entry.name

    match = reg.longest_prefix_match("1.3.6.1.2.1.1.1.0")
    assert match is not None
    assert "sysDescr" in match[0].name
    assert match[1] == (0,)

    matches = reg.search("ifInOctets")
    assert len(matches) >= 1
    tree = reg.build_mib_tree()
    assert isinstance(tree, dict)


def test_snmp_ber_encoding_and_collector_simulation() -> None:
    pdu, request_id = encode_snmp_get_request(
        ["1.3.6.1.2.1.1.1.0"], community="public", request_id=42
    )
    assert isinstance(pdu, (bytes, bytearray))
    assert len(pdu) > 10
    assert request_id == 42

    previous = InterfaceCounterSnapshot(
        if_index=1,
        if_name="GigabitEthernet0/1",
        in_octets=4_294_967_000,
        out_octets=100,
        counter_bits=32,
        speed_mbps=1000,
    )
    current = InterfaceCounterSnapshot(
        if_index=1,
        if_name="GigabitEthernet0/1",
        in_octets=1_000,
        out_octets=2_100,
        counter_bits=32,
        speed_mbps=1000,
    )
    updated, total_in_mbps, total_out_mbps, _, _ = compute_interface_rates(
        [previous], [current], 10.0
    )
    assert len(updated) == 1
    assert total_in_mbps >= 0.0
    assert total_out_mbps >= 0.0
    assert updated[0].in_octets == 1_000

    collector = SnmpCollector(simulation_mode=True)
    target = TargetSpec(
        device_id="dev-1",
        host="10.10.0.1",
        hostname="iad-core-rtr-01",
        device_type="router",
        vendor="cisco",
    )
    res = asyncio.run(collector.execute_one(target))
    assert res.success
    assert "cpu_pct" in res.data


def test_icmp_parser_and_collector() -> None:
    linux_out = (
        "PING 8.8.8.8 (8.8.8.8) 56(84) bytes of data.\n"
        "64 bytes from 8.8.8.8: icmp_seq=1 ttl=118 time=12.4 ms\n"
        "64 bytes from 8.8.8.8: icmp_seq=2 ttl=118 time=14.1 ms\n"
        "--- 8.8.8.8 ping statistics ---\n"
        "2 packets transmitted, 2 received, 0% packet loss, time 1001ms\n"
        "rtt min/avg/max/mdev = 12.400/13.250/14.100/0.850 ms\n"
    )
    parsed = parse_ping_output(linux_out)
    assert parsed["packet_loss_pct"] == 0.0
    assert 12.0 <= parsed["stats"]["avg"] <= 15.0

    collector = IcmpCollector(simulation_mode=True)
    res = asyncio.run(
        collector.execute_one(TargetSpec(device_id="dev-2", host="8.8.8.8", hostname="google-dns"))
    )
    assert res.success
    assert "avg_rtt_ms" in res.data


def test_synthetic_host_and_bgp_collectors() -> None:
    syn = SyntheticCollector(simulation_mode=True)
    syn_res = asyncio.run(
        syn.execute_one(
            TargetSpec(
                device_id="dev-3",
                host="https://api.netpulse.example.com/health",
                hostname="api-health",
                protocol="https",
            )
        )
    )
    assert syn_res.success

    host_col = HostCollector(simulation_mode=True)
    host_res = asyncio.run(
        host_col.execute_one(TargetSpec(device_id="dev-4", host="127.0.0.1", hostname="iad-app-01"))
    )
    assert host_res.success
    assert "memory" in host_res.data
    assert 0.0 <= host_res.data["memory"]["used_pct"] <= 100.0
    assert any(metric["name"] == "host.mem_used_pct" for metric in host_res.metrics)

    bgp_col = BgpCollector(simulation_mode=True)
    bgp_res = asyncio.run(
        bgp_col.execute_one(
            TargetSpec(
                device_id="dev-5",
                host="10.10.0.1",
                hostname="iad-core-rtr-01",
                metadata={"peer_ip": "198.51.100.1", "peer_asn": 65001},
            )
        )
    )
    assert bgp_res.success


def test_syslog_rfc5424_and_cisco_parser() -> None:
    rfc5424 = '<165>1 2026-11-25T12:00:00Z iad-core-rtr-01 bgpd 4122 ID47 [meta sequenceId="1"] %BGP-5-ADJCHANGE: neighbor 203.0.113.54 Up'
    msg = parse_syslog_message(rfc5424, source_ip="10.10.0.1")
    assert msg.hostname == "iad-core-rtr-01"
    assert msg.app_name == "bgpd"
    assert msg.severity == 5
    assert msg.fingerprint

    bsd = "<38>Nov 25 12:01:00 iad-app-01 sshd[9123]: Failed password for invalid user admin from 198.51.100.77 port 52122 ssh2"
    msg2 = SyslogParser().parse(bsd, source_ip="10.10.20.11")
    assert "auth_failure" in msg2.tags


def test_netflow_v5_binary_decode_and_analyzer() -> None:
    pkt = build_netflow_v5_packet(
        [
            {
                "src_ip": "10.10.20.11",
                "dst_ip": "10.10.30.10",
                "src_port": 51234,
                "dst_port": 5432,
                "protocol": 6,
                "bytes_count": 125_000,
                "packets_count": 180,
                "tcp_flags": 0x18,
            },
            {
                "src_ip": "10.10.20.12",
                "dst_ip": "8.8.8.8",
                "src_port": 44120,
                "dst_port": 53,
                "protocol": 17,
                "bytes_count": 4_200,
                "packets_count": 40,
                "tcp_flags": 0,
            },
        ]
    )
    decoder = NetFlowDecoder()
    header, records = decoder.decode_packet(pkt, exporter_ip="10.10.0.1")
    assert header.version == 5
    assert len(records) == 2

    analyzer = FlowAnalyzer()
    assert analyzer.add_records(records) == 2
    talkers = analyzer.top_talkers(limit=5)
    assert len(talkers) >= 1
    assert talkers[0].total_bytes >= 125_000


def test_circuit_breaker_and_collector_manager() -> None:
    cb = CircuitBreaker(failure_threshold=2, recovery_timeout=30.0)
    assert cb.allow_request("t1")
    cb.record_failure("t1")
    cb.record_failure("t1")
    assert cb.get_state("t1") == CircuitState.OPEN
    assert not cb.allow_request("t1")

    mgr = CollectorManager(simulation_mode=True)
    health = mgr.health()
    assert health["collector_count"] >= 5
    assert "status" in health
    assert "collectors" in health
    tick = asyncio.run(
        mgr.generate_live_tick([TargetSpec(device_id="d1", host="10.10.0.1", hostname="rtr1")])
    )
    assert tick
    assert tick["devices"]
    assert tick["device_count"] == 1
