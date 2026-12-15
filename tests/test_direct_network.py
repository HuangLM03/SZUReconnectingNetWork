import socket
import struct
import unittest
from unittest.mock import Mock, patch

from szu_guardian.direct_network import (
    DIRECT_DNS_SERVERS,
    DNS_LOOKUP_TIMEOUT,
    DNS_SERVER_TIMEOUT,
    IP_BOUND_IF,
    IP_UNICAST_IF,
    AdapterDnsConfig,
    DirectNetworkError,
    DirectRoute,
    DirectHTTPSConnectionPool,
    _adapter_preference,
    _parse_ifconfig,
    _parse_scutil_dns,
    _pin_value,
    _valid_target_ipv4,
    is_campus_ipv4,
    macos_adapter_dns_configs,
    query_a_record,
)


IFCONFIG_SAMPLE = """lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384
	inet 127.0.0.1 netmask 0xff000000
en5: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
	inet 172.30.8.9 netmask 0xffff0000 broadcast 172.30.255.255
	status: active
utun4: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1380
	inet 198.18.0.1 --> 198.18.0.1 netmask 0xffffffff
en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
	inet 192.168.1.8 netmask 0xffffff00 broadcast 192.168.1.255
	status: active
en8: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
	inet 172.30.9.1 netmask 0xffff0000
	status: inactive
"""

IFCONFIG_WIRED_AND_WIFI = """en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
	inet 172.28.161.248 netmask 0xffff0000 broadcast 172.28.255.255
	status: active
en6: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
	inet 172.31.72.26 netmask 0xffffff00 broadcast 172.31.72.255
	status: active
"""

HARDWARE_PORTS_SAMPLE = """Hardware Port: Wi-Fi
Device: en0
Ethernet Address: c0:95:6d:34:f8:63

Hardware Port: USB 10/100 LAN
Device: en6
Ethernet Address: 20:7b:d5:1a:1e:28
"""


class AdapterTests(unittest.TestCase):
    def test_only_active_physical_ipv4_interfaces_are_discovered(self):
        self.assertEqual(
            _parse_ifconfig(IFCONFIG_SAMPLE),
            [("en5", "172.30.8.9"), ("en0", "192.168.1.8")],
        )

    def test_system_dns_is_deduplicated_and_fake_ip_excluded(self):
        output = """resolver #1
 nameserver[0] : 172.30.255.6
 nameserver[1] : 8.8.8.8
 nameserver[2] : 198.18.0.2
"""
        self.assertEqual(_parse_scutil_dns(output), ("172.30.255.6", "8.8.8.8"))

    def test_command_failures_yield_no_adapters(self):
        def failing(_args):
            raise OSError("denied")

        self.assertEqual(macos_adapter_dns_configs(command_runner=failing), [])

    def test_campus_network_sorts_before_hotspot(self):
        campus = AdapterDnsConfig("en5", "172.30.8.9", ())
        hotspot = AdapterDnsConfig("en0", "192.168.1.8", ())
        self.assertLess(_adapter_preference(campus), _adapter_preference(hotspot))

    def test_campus_wired_sorts_before_campus_wifi(self):
        wired_adapter = AdapterDnsConfig("en6", "172.31.72.26", ())
        wifi_adapter = AdapterDnsConfig("en0", "172.28.161.248", ())
        self.assertLess(
            _adapter_preference(wired_adapter, "en0"),
            _adapter_preference(wifi_adapter, "en0"),
        )

    def test_iphone_usb_sharing_is_not_campus(self):
        # 172.20.10.x 是 iPhone USB 共享网络；不能被当成校园有线。
        usb = AdapterDnsConfig("en7", "172.20.10.5", ())
        campus_wifi = AdapterDnsConfig("en0", "172.28.161.248", ())
        self.assertFalse(is_campus_ipv4("172.20.10.5"))
        self.assertTrue(is_campus_ipv4("172.31.72.26"))
        self.assertTrue(is_campus_ipv4("172.30.9.1"))
        self.assertLess(
            _adapter_preference(campus_wifi, "en0"),
            _adapter_preference(usb, "en0"),
        )

    def test_unknown_wifi_device_degrades_to_campus_ordering(self):
        # 查不到 Wi-Fi 设备名时不能错杀：校园网卡仍排在最前。
        campus_wifi = AdapterDnsConfig("en0", "172.28.161.248", ())
        self.assertEqual(_adapter_preference(campus_wifi, ""), (False, False, False))

    def test_macos_configs_prefer_campus_wired_adapter(self):
        def runner(args):
            if args[:1] == ["ifconfig"]:
                return IFCONFIG_WIRED_AND_WIFI
            if args[:2] == ["networksetup", "-listallhardwareports"]:
                return HARDWARE_PORTS_SAMPLE
            return ""

        configs = macos_adapter_dns_configs(command_runner=runner)
        self.assertEqual([config.interface for config in configs], ["en6", "en0"])

    def test_windows_pin_uses_network_byte_order(self):
        pin = _pin_value("", 5, platform="win32")
        self.assertEqual(pin, (socket.IPPROTO_IP, IP_UNICAST_IF, socket.ntohl(5)))

    @patch("szu_guardian.direct_network.socket.if_nametoindex", return_value=13)
    def test_macos_pin_uses_interface_index(self, _index):
        self.assertEqual(
            _pin_value("en0", 0),
            (socket.IPPROTO_IP, IP_BOUND_IF, 13),
        )


class RouteTests(unittest.TestCase):
    def setUp(self):
        # 即使回归到二次排序，测试也不能真的运行 networksetup（包括无候选的分支）。
        wifi = patch("szu_guardian.direct_network.macos_wifi_device", return_value="en0")
        self.wifi = wifi.start()
        self.addCleanup(wifi.stop)

    @patch("szu_guardian.direct_network.query_a_record", return_value=["172.31.63.36"])
    @patch("szu_guardian.direct_network.discover_adapter_configs")
    @patch("szu_guardian.direct_network._pin_value", return_value=(0, 25, 1))
    def test_discovery_requires_pinned_adapter_and_campus_dns(
        self, _pin, adapters, _query
    ):
        adapters.return_value = [
            AdapterDnsConfig("en0", "192.168.1.8", ("202.96.134.133",)),
            AdapterDnsConfig("en5", "172.30.230.97", ("202.96.134.133",)),
        ]
        route = DirectRoute.discover()
        self.assertEqual(route.interface, "en5")
        self.assertEqual(route.source_ip, "172.30.230.97")
        self.assertIn("223.5.5.5", route.dns_servers)

    @patch("szu_guardian.direct_network.discover_adapter_configs", return_value=[])
    def test_discovery_never_falls_back_to_unpinned_source_only(self, _adapters):
        with self.assertRaises(DirectNetworkError):
            DirectRoute.discover()

    @patch("szu_guardian.direct_network.discover_adapter_configs")
    @patch("szu_guardian.direct_network._pin_value", return_value=(0, 25, 6))
    @patch("szu_guardian.direct_network.query_a_record", side_effect=TimeoutError())
    def test_exact_route_skips_preflight_and_never_drifts_on_dns_failure(self, query, pin, adapters):
        selected = AdapterDnsConfig("en6", "172.31.72.26", ("172.31.1.1",), if_index=6)
        other = AdapterDnsConfig("en0", selected.source_ip, ("172.28.1.1",), if_index=4)
        changed = AdapterDnsConfig("en6", "172.31.72.27", (), if_index=6)
        adapters.return_value = [other, changed, selected]
        route = DirectRoute.discover(interface="en6", source_ip=selected.source_ip)
        self.assertEqual((route.interface, route.source_ip, route.if_index), ("en6", selected.source_ip, 6))
        pin.assert_called_once_with("en6", 6)
        query.assert_not_called()
        self.wifi.assert_not_called()
        with self.assertRaises(DirectNetworkError):
            route.resolve("test.example")
        self.assertGreater(query.call_count, 0)
        for request in query.call_args_list:
            self.assertEqual(request.args[2], selected.source_ip)
            self.assertEqual(request.kwargs["interface"], "en6")
            self.assertEqual(request.kwargs["if_index"], 6)
            self.assertNotEqual(request.args[1], "172.28.1.1")

        # 下一轮原 IP 改挂到其他接口，原接口也仍有别的 IP；不能只匹配其中一项。
        adapters.return_value = [changed, other]
        query.reset_mock()
        pin.reset_mock()
        with self.assertRaises(DirectNetworkError):
            DirectRoute.discover(interface="en6", source_ip=selected.source_ip)
        query.assert_not_called()
        pin.assert_not_called()

    @patch("szu_guardian.direct_network.discover_adapter_configs")
    @patch("szu_guardian.direct_network._pin_value", return_value=None)
    @patch("szu_guardian.direct_network.query_a_record")
    def test_exact_selection_still_requires_pin(self, query, pin, adapters):
        adapters.return_value = [AdapterDnsConfig("en6", "172.31.72.26", ())]
        with self.assertRaises(DirectNetworkError):
            DirectRoute.discover("en6", "172.31.72.26")
        pin.assert_called_once()
        query.assert_not_called()

    @patch("szu_guardian.direct_network.discover_adapter_configs")
    @patch("szu_guardian.direct_network._pin_value", return_value=(0, 25, 6))
    @patch("szu_guardian.direct_network.query_a_record")
    def test_auto_can_select_live_adapter_but_single_constraints_do_not_drift(self, query, _pin, adapters):
        wired = AdapterDnsConfig("en6", "172.31.72.26", ())
        wireless = AdapterDnsConfig("en0", "172.28.1.2", ())
        adapters.return_value = [wired, wireless]

        def dns(_host, _server, source_ip, **kwargs):
            if source_ip == wired.source_ip:
                raise TimeoutError()
            return ["172.31.63.36"]

        query.side_effect = dns
        route = DirectRoute.discover()
        self.assertEqual(route.source_ip, wireless.source_ip)
        for selector in ({"interface": wired.interface}, {"source_ip": wired.source_ip}):
            query.reset_mock()
            with self.assertRaises(DirectNetworkError):
                DirectRoute.discover(**selector)
            self.assertTrue(query.called)
            self.assertEqual({item.args[2] for item in query.call_args_list}, {wired.source_ip})

    @patch("szu_guardian.direct_network.time.monotonic")
    @patch("szu_guardian.direct_network.query_a_record")
    def test_dead_cable_dns_budget_is_shared_by_all_servers(self, query, clock):
        now = 0.0
        clock.side_effect = lambda: now

        def timeout(*args, **kwargs):
            nonlocal now
            self.assertGreater(kwargs["timeout"], 0)
            self.assertLessEqual(kwargs["timeout"], DNS_SERVER_TIMEOUT)
            now += kwargs["timeout"]
            raise TimeoutError()

        query.side_effect = timeout
        route = DirectRoute("172.31.72.26", tuple(f"10.0.0.{i}" for i in range(1, 50)), "en6")
        with self.assertRaises(DirectNetworkError):
            route.resolve("test.example")
        self.assertLessEqual(now, DNS_LOOKUP_TIMEOUT)
        self.assertLessEqual(DNS_LOOKUP_TIMEOUT, 2.0)
        self.assertLess(query.call_count, len(route.dns_servers))

    def test_no_rewrite_url_api_remains(self):
        self.assertFalse(hasattr(DirectRoute("172.30.8.9"), "rewrite_url"))

    def test_public_and_portal_target_policies_are_separate(self):
        self.assertTrue(_valid_target_ipv4("8.8.8.8", allow_private=False))
        self.assertFalse(_valid_target_ipv4("172.30.1.1", allow_private=False))
        self.assertTrue(_valid_target_ipv4("172.30.1.1", allow_private=True))
        self.assertFalse(_valid_target_ipv4("198.18.0.1", allow_private=True))
        self.assertFalse(_valid_target_ipv4("127.0.0.1", allow_private=True))

    @patch("szu_guardian.direct_network.create_connection", return_value=object())
    def test_tcp_target_changes_but_tls_hostname_does_not(self, connect):
        route = Mock()
        route.resolve.return_value = ["8.8.8.8"]
        pool = DirectHTTPSConnectionPool("www.baidu.com", 443)
        pool.direct_route = route
        pool.allow_private = False

        connection = pool._new_conn()
        raw_socket = connection._new_conn()

        self.assertIsNotNone(raw_socket)
        self.assertEqual(connection.host, "www.baidu.com")
        self.assertEqual(connection._dns_host, "www.baidu.com")
        self.assertEqual(connect.call_args.args[0], ("8.8.8.8", 443))
        route.resolve.assert_called_once_with("www.baidu.com")

    @patch("szu_guardian.direct_network.create_connection")
    def test_public_connection_refuses_private_dns_answer(self, connect):
        route = Mock()
        route.resolve.return_value = ["172.30.1.1"]
        pool = DirectHTTPSConnectionPool("www.baidu.com", 443)
        pool.direct_route = route
        pool.allow_private = False
        connection = pool._new_conn()

        from urllib3.exceptions import NewConnectionError

        with self.assertRaises(NewConnectionError):
            connection._new_conn()
        connect.assert_not_called()

    def test_tcp_addresses_share_one_connect_timeout(self):
        from urllib3.exceptions import NewConnectionError

        route = Mock()
        route.resolve.return_value = ["8.8.8.8", "1.1.1.1", "8.8.4.4"]
        pool = DirectHTTPSConnectionPool("www.baidu.com", 443)
        pool.direct_route = route
        pool.allow_private = False
        conn = pool._new_conn()
        conn.timeout = 3
        with (
            patch("szu_guardian.direct_network.time.monotonic", side_effect=[10, 10, 12, 13]),
            patch("szu_guardian.direct_network.create_connection", side_effect=TimeoutError()) as dial,
            self.assertRaises(NewConnectionError),
        ):
            conn._new_conn()
        self.assertEqual([item.kwargs["timeout"] for item in dial.call_args_list], [3, 1])

    def test_first_https_validation_also_has_direct_route(self):
        route = Mock()
        route.resolve.return_value = ["8.8.8.8"]
        pool = DirectHTTPSConnectionPool("www.baidu.com", 443)
        pool.direct_route = route
        pool.allow_private = False
        created = Mock()
        created.host = "www.baidu.com"
        created.sock = None
        created.is_closed = True
        created.is_verified = True
        created.proxy_is_verified = True

        with patch.object(pool, "ConnectionCls", return_value=created) as connection_cls:
            connection = pool._new_conn()

        self.assertIs(connection, created)
        self.assertIs(connection.direct_route, route)
        self.assertFalse(connection.allow_private)
        self.assertEqual(connection_cls.call_args.kwargs["host"], "www.baidu.com")
        pool._validate_conn(connection)  # 第一次请求即走直连，不能等复用时才注入
        connection.connect.assert_called_once()

    def test_missing_pin_fails_closed(self):
        with self.assertRaises(DirectNetworkError):
            DirectRoute("172.30.8.9").session()


# DNS 报文工具：answer/additional 分开构造，防止误把额外记录当答案。
def name_wire(name):
    return b"".join(bytes([len(label)]) + label.encode() for label in name.split(".")) + b"\0"


def dns_packet(*, answers, additionals=b"", question="example.com", flags=0x8180):
    header = struct.pack("!HHHHHH", 1234, flags, 1, len(answers), 0, 1 if additionals else 0)
    body = name_wire(question) + struct.pack("!HH", 1, 1)
    for answer_name, answer_type, value in answers:
        body += name_wire(answer_name) + struct.pack("!HHIH", answer_type, 1, 60, len(value)) + value
    return header + body + additionals


class DnsTests(unittest.TestCase):
    def query(self, packet):
        udp = Mock()
        udp.recv.return_value = packet
        with (
            patch("szu_guardian.direct_network.socket.socket", return_value=udp),
            patch("szu_guardian.direct_network._pin_socket"),
            patch("szu_guardian.direct_network.secrets.randbits", return_value=1234),
        ):
            result = query_a_record("example.com", "8.8.8.8", "172.30.1.2", interface="en0")
        udp.connect.assert_called_once_with(("8.8.8.8", 53))
        udp.send.assert_called_once()
        return result

    def test_only_answer_a_record_is_returned(self):
        extra_a = name_wire("example.com") + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton("172.30.1.1")
        packet = dns_packet(
            answers=[("example.com", 1, socket.inet_aton("8.8.8.8"))],
            additionals=extra_a,
        )
        self.assertEqual(self.query(packet), ["8.8.8.8"])

    def test_cname_chain_is_followed_but_unrelated_a_is_not(self):
        packet = dns_packet(
            answers=[
                ("example.com", 5, name_wire("cdn.example.net")),
                ("cdn.example.net", 1, socket.inet_aton("8.8.8.8")),
                ("unrelated.example", 1, socket.inet_aton("172.30.1.1")),
            ]
        )
        self.assertEqual(self.query(packet), ["8.8.8.8"])

    def test_non_response_packet_is_rejected(self):
        packet = dns_packet(
            answers=[("example.com", 1, socket.inet_aton("8.8.8.8"))],
            flags=0x0100,
        )
        with self.assertRaises(DirectNetworkError):
            self.query(packet)

    def test_mismatched_question_is_rejected(self):
        packet = dns_packet(
            answers=[("example.com", 1, socket.inet_aton("8.8.8.8"))],
            question="other.example",
        )
        with self.assertRaises(DirectNetworkError):
            self.query(packet)


if __name__ == "__main__":
    unittest.main()
