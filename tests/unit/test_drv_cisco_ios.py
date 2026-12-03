"""Unit tests for the Cisco IOS/IOS-XE driver."""

from __future__ import annotations

import json

import pytest

from app.drivers.drv_cisco_ios import (
    DRIVER_NAME,
    PLATFORM,
    VENDOR,
    CiscoIosDriver,
    DeviceFacts,
    InterfaceFact,
    ParseError,
    VlanFact,
    protocol_from_code,
    parse_config,
    parse_interfaces,
    parse_sysdescr,
    normalize_artifacts,
)

SHOW_VERSION = """Cisco IOS Software, C2960 Software (C2960-LANBASEK9-M), Version 15.0(2)SE11, RELEASE SOFTWARE (fc3)
Technical Support: http://www.cisco.com/techsupport
Copyright (c) 1986-2016 by Cisco Systems, Inc.
Compiled Fri 15-Jul-16 13:43 by prod_rel_team

ROM: Bootstrap program is C2960 boot loader
BOOTLDR: C2960 Boot Loader (C2960-HBOOT-M) Version 12.2(53r)SEY3, RELEASE SOFTWARE (fc1)

sw-core-01 uptime is 4 weeks, 3 days, 14 hours, 22 minutes
System returned to ROM by power-on
System restarted at 09:12:33 UTC Mon Jul 18 2016
System image file is "flash:c2960-lanbasek9-mz.150-2.SE11.bin"

cisco WS-C2960-24TC-L (PowerPC405) processor (revision K0) with 65536K bytes of memory.
Processor board ID FOC1712Z0LQ
Last reset from power-on
24 FastEthernet interfaces
2 GigabitEthernet interfaces
"""

SYS_DESCR = """Cisco IOS Software, C2960 Software (C2960-LANBASEK9-M), Version 15.0(2)SE11, RELEASE SOFTWARE (fc3)
Technical Support: http://www.cisco.com/techsupport
Copyright (c) 1986-2016 by Cisco Systems, Inc.
Compiled Fri 15-Jul-16 13:43 by prod_rel_team

ROM: Bootstrap program is C2960 boot loader
BOOTLDR: C2960 Boot Loader (C2960-HBOOT-M) Version 12.2(53r)SEY3, RELEASE SOFTWARE (fc1)

sw-core-01 uptime is 4 weeks, 3 days, 14 hours, 22 minutes
System returned to ROM by power-on

cisco WS-C2960-24TC-L (PowerPC405) processor (revision K0) with 65536K bytes of memory.
Processor board ID FOC1712Z0LQ
"""

SHOW_INTERFACES = """FastEthernet0/1 is up, line protocol is up (connected)
  Hardware is Fast Ethernet, address is 0011.2233.4455 (bia 0011.2233.4455)
  Description: Uplink to distribution
  Internet address is 10.20.30.1/24
  MTU 1500 bytes, BW 100000 Kbit/sec, DLY 100 usec,
     reliability 255/255, txload 1/255, rxload 1/255
  Encapsulation ARPA, loopback not set
  Keepalive set (10 sec)
  Full-duplex, 100Mb/s, media type is 10/100BaseTX
  5 minute input rate 45000 bits/sec, 60 packets/sec
  5 minute output rate 32000 bits/sec, 45 packets/sec
     5421312 packets input, 998877665 bytes, 0 no buffer
     Received 1200 broadcasts, 0 runts, 0 giants, 0 throttles
     3 input errors, 2 CRC, 0 frame, 0 overrun, 0 ignored
     0 output errors, 0 collisions, 2 interface resets
     Last input 0:00:07, output 0:00:01, output hang never

FastEthernet0/2 is down, line protocol is down (notconnect)
  Hardware is Fast Ethernet, address is 0011.2233.4456 (bia 0011.2233.4456)
  Description: Access port printer
  MTU 1500 bytes, BW 10000 Kbit/sec, DLY 1000 usec,
     reliability 255/255, txload 1/255, rxload 1/255
  Auto-duplex, Auto-speed, media type is 10/100BaseTX
  5 minute input rate 0 bits/sec, 0 packets/sec
  5 minute output rate 0 bits/sec, 0 packets/sec
     0 packets input, 0 bytes, 0 no buffer
     0 input errors, 0 CRC, 0 frame, 0 overrun, 0 ignored
     0 output errors, 0 collisions, 0 interface resets
     Last input never, output never, output hang never

GigabitEthernet0/1 is administratively down, line protocol is down
  Hardware is Gigabit Ethernet, address is 0011.2233.4460 (bia 0011.2233.4460)
  MTU 1500 bytes, BW 1000000 Kbit/sec, DLY 10 usec,
  Full-duplex, 1000Mb/s, media type is 10/100/1000BaseTX
  5 minute input rate 12500000 bits/sec, 14000 packets/sec
  5 minute output rate 9800000 bits/sec, 11000 packets/sec
     0 input errors, 0 CRC, 0 frame, 0 overrun, 0 ignored
     1 output errors, 0 collisions, 0 interface resets
"""

SHOW_IP_BRIEF = """Interface              IP-Address      OK? Method Status                Protocol
Vlan10                 10.20.30.1      YES manual up                    up
FastEthernet0/1        10.20.30.2      YES NVRAM  up                    up
FastEthernet0/2        unassigned      YES unset  down                  down
GigabitEthernet0/1     unassigned      YES unset  administratively down down
"""

SHOW_VLAN = """VLAN Name                             Status    Ports
---- -------------------------------- --------- -------------------------------
1    default                          active    Fa0/3, Fa0/4, Fa0/5
10   Management                       active    Fa0/1
20   Users                            active    Gi0/1, Gi0/2
30   Voice                            suspended Fa0/6
1002 fddi-default                     act/unsup
"""

SHOW_ROUTES = """Codes: L - local, C - connected, S - static, R - RIP, M - mobile, B - BGP
       D - EIGRP, EX - EIGRP external, O - OSPF, IA - OSPF inter area
       N1 - OSPF NSSA external type 1

Gateway of last resort is 10.20.30.254 to network 0.0.0.0

S*    0.0.0.0/0 [1/0] via 10.20.30.254
C     10.20.30.0/24 is directly connected, Vlan10
L     10.20.30.1/32 is directly connected, Vlan10
O     192.168.10.0/24 [110/20] via 10.20.30.254, FastEthernet0/1
B     172.16.0.0/16 [20/0] via 10.20.30.253
"""

CDP_NEIGHBORS = """-------------------------
Device ID: sw-dist-01.corp.example.com
Entry address(es):
  IP address: 10.20.30.254
Platform: Cisco WS-C3560-24PS, Capabilities: Router Switch IGMP
Interface: FastEthernet0/1, Port ID (outgoing port): GigabitEthernet0/1
Holdtime : 143 sec

Version :
Cisco IOS Software, C3560 Software (C3560-IPBASEK9-M), Version 12.2(55)SE10
-------------------------
Device ID: fw-edge-01.corp.example.com
Entry address(es):
  IP address: 10.20.30.253
Platform: Cisco ASA5520, Capabilities: Router Firewall
Interface: GigabitEthernet0/1, Port ID (outgoing port): GigabitEthernet0/2
Holdtime : 170 sec
"""

LLDP_NEIGHBORS = """Local Intf: Gi0/2
Chassis id: 0011.2233.9900
Port id: Eth1/5
Port Description: Uplink to core
SysName: sw-access-04.corp.example.com
System Description: Cisco IOS Software
Time remaining: 110 seconds

Local Intf: Gi0/3
Chassis id: 0011.2233.9911
Port id: Eth1/6
SysName: sw-access-05.corp.example.com
"""

RUNNING_CONFIG = """version 15.0
service timestamps debug datetime msec
service timestamps log datetime msec
hostname sw-core-01
!
vlan 10
 name Management
vlan 20
 name Users
vlan 30
!
interface FastEthernet0/1
 description Uplink to distribution
 ip address 10.20.30.1 255.255.255.0
 no shutdown
!
interface Vlan10
 ip address 10.20.30.10 255.255.255.0
!
ip route 0.0.0.0 0.0.0.0 10.20.30.254
ip route 172.16.0.0 255.255.0.0 10.20.30.253
!
end
"""

ARTIFACTS = {
    "sysdescr": SYS_DESCR,
    "show_version": SHOW_VERSION,
    "show_interfaces": SHOW_INTERFACES,
    "show_ip_interface_brief": SHOW_IP_BRIEF,
    "show_vlan_brief": SHOW_VLAN,
    "show_ip_route": SHOW_ROUTES,
    "show_cdp_neighbors_detail": CDP_NEIGHBORS,
    "running_config": RUNNING_CONFIG,
}


@pytest.fixture()
def driver() -> CiscoIosDriver:
    return CiscoIosDriver()


def test_driver_identity(driver: CiscoIosDriver) -> None:
    assert driver.name == DRIVER_NAME == "drv_cisco_ios"
    assert driver.vendor == VENDOR == "cisco"
    assert driver.platform == PLATFORM == "ios"


def test_parse_version_extracts_release_and_identity(driver: CiscoIosDriver) -> None:
    facts = driver.parse_version(SHOW_VERSION)
    assert facts.version == "15.0(2)SE11"
    assert facts.image == "flash:c2960-lanbasek9-mz.150-2.SE11.bin"
    assert facts.model == "WS-C2960-24TC-L"
    assert facts.serial == "FOC1712Z0LQ"
    assert facts.hostname == "sw-core-01"
    assert "4 weeks, 3 days" in facts.uptime_text
    assert facts.uptime_seconds == 2_730_120


def test_parse_sysdescr_extracts_uptime_and_model(driver: CiscoIosDriver) -> None:
    facts = driver.parse_sysdescr(SYS_DESCR)
    assert facts.version == "15.0(2)SE11"
    assert facts.hostname == "sw-core-01"
    assert facts.model == "WS-C2960-24TC-L"
    assert facts.serial == "FOC1712Z0LQ"
    assert facts.uptime_seconds == 2_730_120
    assert facts.raw == SYS_DESCR


def test_parse_interfaces_detailed_fields(driver: CiscoIosDriver) -> None:
    interfaces = driver.parse_interfaces(SHOW_INTERFACES)
    assert len(interfaces) == 3
    first = interfaces[0]
    assert first.name == "FastEthernet0/1"
    assert first.description == "Uplink to distribution"
    assert first.mac_address == "00:11:22:33:44:55"
    assert first.ipv4_addresses == ["10.20.30.1/24"]
    assert first.mtu == 1500
    assert first.bandwidth_kbps == 100_000
    assert first.speed_mbps == 100
    assert first.duplex == "full"
    assert first.input_rate_bps == 45_000
    assert first.output_rate_bps == 32_000
    assert first.input_packets_per_sec == 60
    assert first.output_packets_per_sec == 45
    assert first.input_errors == 3
    assert first.crc_errors == 2
    assert first.output_errors == 0
    assert first.last_input_seconds == 7
    assert first.is_up is True


def test_interface_states_and_speed_fallback(driver: CiscoIosDriver) -> None:
    interfaces = driver.parse_interfaces(SHOW_INTERFACES)
    second, third = interfaces[1], interfaces[2]
    assert second.name == "FastEthernet0/2"
    assert second.is_up is False
    assert second.admin_state == "down"
    assert second.description == "Access port printer"
    assert third.name == "GigabitEthernet0/1"
    assert third.admin_state == "down"
    assert third.speed_mbps == 1000
    assert third.output_errors == 1


def test_interface_normalized_schema(driver: CiscoIosDriver) -> None:
    fact = driver.parse_interfaces(SHOW_INTERFACES)[0]
    normalized = fact.normalized()
    assert normalized["name"] == "FastEthernet0/1"
    assert normalized["display_name"] == "Fa0/1"
    assert normalized["is_up"] is True
    assert normalized["speed_mbps"] == 100
    assert normalized["mtu"] == 1500
    assert set(normalized) >= {
        "name",
        "display_name",
        "description",
        "is_up",
        "admin_state",
        "oper_state",
        "mac_address",
        "ipv4_addresses",
        "ipv6_addresses",
        "mtu",
        "speed_mbps",
        "duplex",
        "vlan_id",
        "input_rate_bps",
        "output_rate_bps",
        "input_errors",
        "output_errors",
    }


def test_interface_speed_falls_back_to_bandwidth() -> None:
    fact = InterfaceFact(name="Ethernet1/1", bandwidth_kbps=10_000_000)
    assert fact.normalized()["speed_mbps"] == 10_000


def test_parse_interface_brief(driver: CiscoIosDriver) -> None:
    facts = driver.parse_interface_brief(SHOW_IP_BRIEF)
    assert len(facts) == 4
    assert facts[0].name == "Vlan10"
    assert facts[0].ipv4_addresses == ["10.20.30.1"]
    assert facts[0].is_up is True
    assert facts[2].ipv4_addresses == []
    assert facts[3].admin_state == "down"
    assert facts[3].oper_state == "down"


def test_parse_vlans(driver: CiscoIosDriver) -> None:
    vlans = driver.parse_vlans(SHOW_VLAN)
    assert len(vlans) == 5
    assert vlans[0].vlan_id == 1
    assert vlans[0].name == "default"
    assert vlans[0].ports == ["Fa0/3", "Fa0/4", "Fa0/5"]
    assert vlans[1].vlan_id == 10
    assert vlans[1].name == "Management"
    assert vlans[2].ports == ["Gi0/1", "Gi0/2"]
    assert vlans[3].status == "suspended"
    assert vlans[3].normalized()["is_active"] is False


def test_vlan_fact_serialization() -> None:
    payload = VlanFact(20, "Users", "active", ["Gi0/1"]).to_dict()
    assert payload["vlan_id"] == 20
    assert payload["port_count"] == 1
    assert payload["is_active"] is True


def test_parse_routes(driver: CiscoIosDriver) -> None:
    routes = driver.parse_routes(SHOW_ROUTES)
    assert len(routes) == 5
    default = routes[0]
    assert default.network == "0.0.0.0"
    assert default.prefix_length == 0
    assert default.protocol == "static"
    assert default.next_hop == "10.20.30.254"
    assert default.is_default is True
    assert default.is_candidate_default is True
    connected = routes[1]
    assert connected.protocol == "connected"
    assert connected.outgoing_interface == "Vlan10"
    ospf = routes[3]
    assert ospf.protocol == "ospf"
    assert ospf.admin_distance == 110
    assert ospf.metric == 20
    assert ospf.outgoing_interface == "FastEthernet0/1"
    bgp = routes[4]
    assert bgp.protocol == "bgp"
    assert bgp.next_hop == "10.20.30.253"


def test_route_normalized_schema(driver: CiscoIosDriver) -> None:
    route = driver.parse_routes(SHOW_ROUTES)[3]
    normalized = route.normalized()
    assert normalized["destination"] == "192.168.10.0/24"
    assert normalized["prefix_length"] == 24
    assert normalized["next_hop"] == "10.20.30.254"


def test_parse_cdp_neighbors(driver: CiscoIosDriver) -> None:
    neighbors = driver.parse_neighbors(CDP_NEIGHBORS)
    assert len(neighbors) == 2
    first = neighbors[0]
    assert first.device_id == "sw-dist-01.corp.example.com"
    assert first.ip_address == "10.20.30.254"
    assert first.platform == "Cisco WS-C3560-24PS"
    assert first.local_interface == "FastEthernet0/1"
    assert first.remote_interface == "GigabitEthernet0/1"
    assert first.holdtime_seconds == 143
    assert first.protocol == "cdp"
    assert neighbors[1].device_id == "fw-edge-01.corp.example.com"
    assert neighbors[1].ip_address == "10.20.30.253"


def test_parse_lldp_neighbors(driver: CiscoIosDriver) -> None:
    neighbors = driver.parse_neighbors(LLDP_NEIGHBORS)
    assert len(neighbors) == 2
    assert neighbors[0].device_id == "sw-access-04.corp.example.com"
    assert neighbors[0].local_interface == "Gi0/2"
    assert neighbors[0].remote_interface == "Eth1/5"
    assert neighbors[0].protocol == "lldp"
    assert neighbors[1].device_id == "sw-access-05.corp.example.com"


def test_parse_running_config(driver: CiscoIosDriver) -> None:
    config = driver.parse_running_config(RUNNING_CONFIG)
    assert config.hostname == "sw-core-01"
    assert config.interface_addresses["FastEthernet0/1"] == ["10.20.30.1/24"]
    assert config.interface_addresses["Vlan10"] == ["10.20.30.10/24"]
    assert config.vlans == [10, 20, 30]
    assert config.static_routes[0] == {
        "network": "0.0.0.0",
        "mask": "0.0.0.0",
        "next_hop": "10.20.30.254",
    }
    assert len(config.static_routes) == 2


def test_parse_full_artifacts(driver: CiscoIosDriver) -> None:
    facts = driver.parse(ARTIFACTS)
    assert facts.vendor == "cisco"
    assert facts.platform == "ios"
    assert facts.hostname == "sw-core-01"
    assert facts.management_ip == "10.20.30.1"
    assert len(facts.interfaces) == 4
    assert len(facts.vlans) == 5
    assert len(facts.routes) == 5
    assert len(facts.neighbors) == 2
    assert "show_version" in facts.source


def test_normalize_device(driver: CiscoIosDriver) -> None:
    normalized = driver.normalize(driver.parse(ARTIFACTS))
    assert normalized.schema_version == "1.0"
    assert normalized.vendor == "cisco"
    assert normalized.hostname == "sw-core-01"
    assert normalized.version == "15.0(2)SE11"
    assert normalized.model == "WS-C2960-24TC-L"
    assert normalized.serial == "FOC1712Z0LQ"
    assert normalized.uptime_seconds == 2_730_120
    assert len(normalized.interfaces) == 4
    assert normalized.interfaces[0]["display_name"] == "Fa0/1"
    assert normalized.vlans[1]["name"] == "Management"
    assert normalized.routes[0]["is_default"] is True
    assert normalized.neighbors[0]["protocol"] == "cdp"
    assert normalized.capabilities["cdp"] is True
    assert normalized.capabilities["parse_vlans"] is True


def test_validation_clean_on_good_data(driver: CiscoIosDriver) -> None:
    facts = driver.parse(ARTIFACTS)
    issues = driver.validate(facts)
    assert issues == []


def test_validation_detects_invalid_data(driver: CiscoIosDriver) -> None:
    facts = DeviceFacts(
        interfaces=[
            InterfaceFact(name="Fa0/1", ipv4_addresses=["999.1.1.1"], mtu=100),
            InterfaceFact(name="Fa0/1", ipv4_addresses=["10.0.0.1/24"]),
        ],
        vlans=[VlanFact(vlan_id=5000), VlanFact(vlan_id=10), VlanFact(vlan_id=10)],
    )
    issues = driver.validate(facts)
    codes = [issue.code for issue in issues]
    assert "MISSING_HOSTNAME" in codes
    assert "MISSING_MANAGEMENT_IP" not in codes
    assert "INVALID_IPV4" in codes
    assert "INVALID_MTU" in codes
    assert "DUPLICATE_INTERFACE" in codes
    assert "INVALID_VLAN_ID" in codes
    assert "DUPLICATE_VLAN" in codes
    assert all(issue.severity in {"error", "warning", "info"} for issue in issues)


def test_validation_detects_bad_route(driver: CiscoIosDriver) -> None:
    facts = driver.parse({"route": SHOW_ROUTES})
    facts.routes[0].prefix_length = 33
    facts.routes[0].next_hop = "not-an-ip"
    codes = [issue.code for issue in driver.validate(facts)]
    assert "INVALID_PREFIX" in codes
    assert "INVALID_NEXT_HOP" in codes


def test_capabilities_to_dict(driver: CiscoIosDriver) -> None:
    caps = driver.capabilities.to_dict()
    assert caps["parse_sysdescr"] is True
    assert caps["parse_interfaces"] is True
    assert caps["ipv6"] is True
    assert caps["config_diff"] is True
    assert len(caps) == 20


def test_to_dict_is_json_serializable(driver: CiscoIosDriver) -> None:
    payload = driver.to_dict(driver.parse(ARTIFACTS))
    assert payload["normalized"]["schema_version"] == "1.0"
    assert payload["interfaces"][0]["mac_address"] == "00:11:22:33:44:55"
    encoded = json.dumps(payload)
    assert '"hostname": "sw-core-01"' in encoded


def test_module_level_helpers() -> None:
    assert parse_sysdescr(SYS_DESCR).version == "15.0(2)SE11"
    assert len(parse_interfaces(SHOW_INTERFACES)) == 3
    assert parse_config(RUNNING_CONFIG).hostname == "sw-core-01"
    payload = normalize_artifacts(ARTIFACTS)
    assert payload["normalized"]["identity"]["platform"] == "ios"


def test_protocol_from_code() -> None:
    assert protocol_from_code("S*") == "static"
    assert protocol_from_code("B") == "bgp"
    assert protocol_from_code("X") == "x"


def test_parse_error_on_bad_input(driver: CiscoIosDriver) -> None:
    with pytest.raises(ParseError):
        driver.parse_sysdescr(None)  # type: ignore[arg-type]
    with pytest.raises(ParseError):
        driver.parse_version(b"not a string")  # type: ignore[arg-type]
    with pytest.raises(ParseError):
        driver.parse_interfaces(123)  # type: ignore[arg-type]
    with pytest.raises(ParseError):
        driver.parse([])  # type: ignore[arg-type]


def test_empty_inputs_produce_empty_facts(driver: CiscoIosDriver) -> None:
    assert driver.parse_interfaces("") == []
    assert driver.parse_vlans("") == []
    assert driver.parse_routes("") == []
    assert driver.parse_neighbors("") == []
    assert driver.parse_interface_brief("") == []
    facts = driver.parse({})
    assert facts.interfaces == []
    assert facts.hostname == ""
    assert facts.management_ip is None
