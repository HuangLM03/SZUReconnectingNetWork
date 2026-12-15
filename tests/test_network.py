import unittest
from unittest.mock import Mock, patch

import requests

from szu_guardian.connectivity import InternetStatus, PathReport, ProbeResult
from szu_guardian.direct_network import AdapterDnsConfig, DirectNetworkError, DirectRoute
from szu_guardian.models import AppConfig, ZONE_AUTO, ZONE_DORMITORY, ZONE_OFFICE
from szu_guardian.network import (
    AuthEvidence,
    AuthStatus,
    AuthenticationRejected,
    AuthenticationUnconfirmed,
    NetworkClient,
    PortalUnavailable,
    _combine_reports,
)


def report(status, path="direct", setup_error=""):
    probes = ()
    if status == InternetStatus.ONLINE:
        probes = tuple(
            ProbeResult(name, f"https://{name.lower()}.test", True, "verified")
            for name in ("Apple", "Baidu")
        )
    return PathReport(
        path=path,
        status=status,
        probes=probes,
        latency_ms=20,
        interface="en0" if path == "direct" else "",
        source_ip="172.30.1.2" if path == "direct" else "",
        setup_error=setup_error,
    )


def config(**kwargs):
    return AppConfig(username="user", password="password", **kwargs)


class NetworkClientTests(unittest.TestCase):
    def test_two_verified_paths_are_online_without_login(self):
        client = NetworkClient()
        with (
            patch.object(
                client,
                "check_connection",
                return_value=_combine_reports(
                    report(InternetStatus.ONLINE),
                    report(InternetStatus.ONLINE, "system"),
                    direct_enabled=True,
                ),
            ),
            patch.object(client, "send_login") as login,
        ):
            result = client.ensure_connected(config())

        self.assertTrue(result.connected)
        login.assert_not_called()

    def test_srun_offline_does_not_skip_initial_internet_check(self):
        client = NetworkClient()
        with (
            patch.object(client, "check_connection") as check,
            patch.object(client, "_teaching_online_status") as online,
            patch.object(client, "send_login") as login,
        ):
            check.return_value = _combine_reports(
                report(InternetStatus.ONLINE),
                report(InternetStatus.ONLINE, "system"),
                direct_enabled=True,
            )
            result = client.ensure_connected(config(zone=ZONE_OFFICE))

        self.assertTrue(result.connected)
        check.assert_called_once()
        online.assert_not_called()
        login.assert_not_called()

    def test_direct_online_but_system_blocked_is_degraded_not_recovered(self):
        client = NetworkClient()
        from szu_guardian.network import _combine_reports

        current = _combine_reports(
            report(InternetStatus.ONLINE),
            report(InternetStatus.BLOCKED, "system"),
            direct_enabled=True,
        )
        with (
            patch.object(client, "check_connection", return_value=current),
            patch.object(client, "send_login") as login,
        ):
            result = client.ensure_connected(config())

        self.assertEqual(result.status, InternetStatus.DEGRADED)
        self.assertFalse(result.connected)
        self.assertIn("系统代理/TUN", result.message)
        login.assert_not_called()

    def test_system_online_but_direct_blocked_is_not_campus_recovery(self):
        client = NetworkClient()
        from szu_guardian.network import _combine_reports

        current = _combine_reports(
            report(InternetStatus.BLOCKED),
            report(InternetStatus.ONLINE, "system"),
            direct_enabled=True,
        )
        with (
            patch.object(client, "check_connection", return_value=current),
            patch.object(client, "send_login") as login,
        ):
            result = client.ensure_connected(config())

        self.assertEqual(result.status, InternetStatus.DEGRADED)
        self.assertFalse(result.connected)
        login.assert_not_called()

    def test_accepted_auth_but_internet_blocked_never_connected(self):
        client = NetworkClient(verify_delays=(0, 0), sleeper=lambda _: None)
        from szu_guardian.network import _combine_reports, AuthEvidence

        blocked = _combine_reports(
            report(InternetStatus.BLOCKED),
            report(InternetStatus.BLOCKED, "system"),
            direct_enabled=True,
        )
        with (
            patch.object(client, "check_connection", return_value=blocked),
            patch.object(
                client,
                "send_login",
                return_value=AuthEvidence(AuthStatus.ACCEPTED, "认证成功", "172.30.1.2"),
            ),
        ):
            result = client.ensure_connected(config())

        self.assertFalse(result.connected)
        self.assertTrue(result.auth_succeeded)
        self.assertEqual(result.auth_client_ip, "172.30.1.2")
        self.assertIn("公共互联网仍未通过", result.message)

    def test_auth_is_not_attempted_when_direct_route_setup_failed(self):
        client = NetworkClient()
        from szu_guardian.network import _combine_reports

        current = _combine_reports(
            report(InternetStatus.UNKNOWN, setup_error="DNS unavailable"),
            report(InternetStatus.UNKNOWN, "system"),
            direct_enabled=True,
        )
        with (
            patch.object(client, "check_connection", return_value=current),
            patch.object(client, "send_login") as login,
        ):
            result = client.ensure_connected(config())

        self.assertFalse(result.connected)
        login.assert_not_called()

    def test_exact_route_dns_failure_is_setup_error_not_permission_to_login(self):
        selected = AdapterDnsConfig("en6", "172.31.72.26", ())
        client = NetworkClient(route_factory=lambda: DirectRoute.discover(
            interface=selected.interface, source_ip=selected.source_ip
        ))

        def failed_probe(_session, path, *, route):
            with self.assertRaises(DirectNetworkError):
                route.resolve("test.example")
            return report(InternetStatus.UNKNOWN, path)

        with (
            patch("szu_guardian.direct_network.discover_adapter_configs", return_value=[selected]),
            patch("szu_guardian.direct_network.macos_wifi_device", return_value="en0"),
            patch("szu_guardian.direct_network._pin_value", return_value=(0, 25, 6)),
            patch("szu_guardian.direct_network.query_a_record", side_effect=TimeoutError()),
            patch.object(DirectRoute, "session", side_effect=[Mock(), Mock()]),
            patch("szu_guardian.network.check_path", side_effect=failed_probe),
            patch.object(client, "send_login") as login,
        ):
            result = client.ensure_connected(config(zone=ZONE_AUTO), include_system=False)
        self.assertIn("DNS", result.direct_report.setup_error)
        self.assertEqual(result.auth_status, AuthStatus.NOT_ATTEMPTED)
        login.assert_not_called()

    def test_partial_direct_setup_never_reuses_public_session_as_portal(self):
        route, direct = Mock(), Mock()
        route.session.side_effect = [direct, DirectNetworkError("pin"), DirectNetworkError("pin")]
        client = NetworkClient(route_factory=lambda: route)
        with patch.object(client, "send_login") as login, patch("szu_guardian.network.check_path") as probe:
            for _ in range(2):
                result = client.ensure_connected(config(), include_system=False)
                self.assertTrue(result.direct_report.setup_error)
        direct.close.assert_called_once()
        probe.assert_not_called()
        login.assert_not_called()

    def test_explicit_rejection_does_not_get_retried_as_link_failure(self):
        client = NetworkClient()
        from szu_guardian.network import _combine_reports

        blocked = _combine_reports(
            report(InternetStatus.BLOCKED),
            report(InternetStatus.BLOCKED, "system"),
            direct_enabled=True,
        )
        with (
            patch.object(client, "check_connection", return_value=blocked),
            patch.object(
                client,
                "send_login",
                side_effect=AuthenticationRejected("Account locked"),
            ),
        ):
            result = client.ensure_connected(config())

        self.assertEqual(result.auth_status, AuthStatus.REJECTED)
        self.assertFalse(result.connected)

    def test_direct_only_mode_skips_system_path_and_concludes_on_direct(self):
        client = NetworkClient(session=Mock(), system_session=Mock())
        with (
            patch.object(client, "_configure_direct"),
            patch(
                "szu_guardian.network.check_path",
                return_value=report(InternetStatus.ONLINE),
            ) as probe,
        ):
            result = client.check_connection(config(), include_system=False)

        probe.assert_called_once()
        self.assertEqual(probe.call_args.args[1], "direct")
        self.assertTrue(result.connected)
        self.assertIsNone(result.system_report)
        self.assertIn("物理网卡直连", result.message)

    def test_direct_only_mode_reports_blocked_direct_as_not_connected(self):
        client = NetworkClient(session=Mock(), system_session=Mock())
        with (
            patch.object(client, "_configure_direct"),
            patch(
                "szu_guardian.network.check_path",
                return_value=report(InternetStatus.BLOCKED),
            ),
        ):
            result = client.check_connection(config(), include_system=False)

        self.assertFalse(result.connected)
        self.assertEqual(result.status, InternetStatus.BLOCKED)

    def test_direct_only_flag_reaches_every_check_during_login_verification(self):
        client = NetworkClient(verify_delays=(0, 0), sleeper=lambda _: None)
        from szu_guardian.network import AuthEvidence, _combine_reports

        blocked = _combine_reports(report(InternetStatus.BLOCKED), None, direct_enabled=True)
        online = _combine_reports(report(InternetStatus.ONLINE), None, direct_enabled=True)
        with (
            patch.object(client, "check_connection", side_effect=[blocked, online]) as check,
            patch.object(
                client,
                "send_login",
                return_value=AuthEvidence(AuthStatus.ACCEPTED, "认证成功", "172.30.1.2"),
            ),
        ):
            result = client.ensure_connected(config(), include_system=False)

        self.assertEqual(check.call_count, 2)
        self.assertTrue(all(not call.kwargs["include_system"] for call in check.call_args_list))
        self.assertTrue(result.connected)
        self.assertIsNone(result.system_report)
        self.assertIn("物理网卡直连", result.message)

    def test_cancelled_initial_probe_never_submits_credentials(self):
        client = NetworkClient(session=Mock(), portal_session=Mock())
        blocked = _combine_reports(report(InternetStatus.BLOCKED), None, direct_enabled=True)
        with (
            patch.object(client, "check_connection", return_value=blocked) as check,
            patch.object(client, "send_login") as login,
        ):
            result = client.ensure_connected(
                config(), include_system=False, cancel_check=lambda: check.called
            )
        self.assertEqual(result.auth_status, AuthStatus.NOT_ATTEMPTED)
        self.assertIn("取消", result.message)
        login.assert_not_called()

    def test_cancel_after_challenge_never_sends_password_or_falls_back(self):
        portal = Mock(headers={})
        client = NetworkClient(session=Mock(), portal_session=portal)
        portal.get.side_effect = [
            Mock(url="", text="ac_id=1"),
            Mock(url="", text='_({"error":"ok","challenge":"abc","client_ip":"172.30.1.2"})'),
        ]
        with patch("szu_guardian.network.check_path", return_value=report(InternetStatus.BLOCKED)):
            result = client.ensure_connected(
                config(zone=ZONE_AUTO), include_system=False, cancel_check=lambda: portal.get.call_count >= 2
            )
        self.assertEqual(portal.get.call_count, 2)
        self.assertNotIn("password", portal.get.call_args.kwargs["params"])
        self.assertEqual(result.auth_status, AuthStatus.NOT_ATTEMPTED)
        self.assertFalse(result.recovered)

    def test_cancel_during_progress_blocks_dormitory_and_auto_fallback(self):
        for zone in (ZONE_DORMITORY, ZONE_AUTO):
            portal = Mock(headers={})
            client = NetworkClient(session=Mock(), portal_session=portal)
            progress = []
            with (
                patch("szu_guardian.network.check_path", return_value=report(InternetStatus.BLOCKED)),
                patch.object(client, "_login_teaching", side_effect=PortalUnavailable()),
            ):
                result = client.ensure_connected(
                    config(zone=zone), progress_callback=progress.append, include_system=False,
                    cancel_check=lambda: any("宿舍区" in item for item in progress),
                )
            self.assertEqual(result.auth_status, AuthStatus.NOT_ATTEMPTED)
            portal.get.assert_not_called()

    def test_cancel_after_login_or_during_wait_stops_verification(self):
        for when in ("login", "wait", "recheck"):
            with self.subTest(when=when):
                sleeper = Mock()
                client = NetworkClient(session=Mock(), sleeper=sleeper)
                blocked = _combine_reports(report(InternetStatus.BLOCKED), None, direct_enabled=True)
                online = _combine_reports(report(InternetStatus.ONLINE), None, direct_enabled=True)
                with (
                    patch.object(client, "check_connection", side_effect=[blocked, online]) as check,
                    patch.object(client, "send_login", return_value=AuthEvidence(
                        AuthStatus.ACCEPTED, "认证成功", "172.30.1.2"
                    )) as login,
                ):
                    def cancelled():
                        if when == "login":
                            return login.called
                        if when == "wait":
                            return sleeper.called
                        return check.call_count == 2

                    result = client.ensure_connected(config(), include_system=False, cancel_check=cancelled)
                self.assertEqual(check.call_count, 2 if when == "recheck" else 1)
                self.assertEqual(sleeper.call_count, 0 if when == "login" else 1)
                self.assertEqual(result.auth_status, AuthStatus.ACCEPTED)
                self.assertEqual(result.auth_client_ip, "172.30.1.2")
                self.assertFalse(result.connected)
                self.assertFalse(result.recovered)
                self.assertIn("取消", result.message)

    def test_link_only_recovery_still_requires_full_recheck(self):
        route = Mock(source_ip="172.30.1.2")
        direct, portal, system = Mock(), Mock(), Mock()
        route.session.side_effect = [direct, portal]
        portal.get.return_value = Mock(url="", text='jsonpReturn({"result":1})')
        client = NetworkClient(
            route_factory=lambda: route, system_session=system, sleeper=lambda _: None, verify_delays=(0,)
        )
        cfg = config(zone=ZONE_DORMITORY)
        with patch("szu_guardian.network.check_path", side_effect=[
            report(InternetStatus.BLOCKED), report(InternetStatus.BLOCKED),
            report(InternetStatus.ONLINE), report(InternetStatus.ONLINE),
            report(InternetStatus.BLOCKED, "system"),
        ]) as probe:
            self.assertFalse(client.check_connection(cfg, include_system=False).connected)
            result = client.ensure_connected(
                cfg, progress_callback=Mock(), include_system=False, cancel_check=lambda: False
            )
            self.assertTrue(result.recovered)
            self.assertIsNone(result.system_report)
            full = client.check_connection(cfg)
        self.assertEqual(full.status, InternetStatus.DEGRADED)
        self.assertEqual([item.args[0] for item in probe.call_args_list], [direct] * 4 + [system])
        portal.get.assert_called_once()

    def test_direct_only_is_ignored_when_direct_mode_is_off(self):
        # 没有直连路径可判断时，不能什么都不测就下结论。
        client = NetworkClient(session=Mock(), system_session=Mock())
        with (
            patch.object(client, "_configure_direct"),
            patch(
                "szu_guardian.network.check_path",
                return_value=report(InternetStatus.ONLINE, "system"),
            ) as probe,
        ):
            result = client.check_connection(config(direct_mode=False), include_system=False)

        self.assertEqual(probe.call_args.args[1], "system")
        self.assertTrue(result.connected)

    def test_dormitory_requires_explicit_result_one(self):
        client = NetworkClient(portal_session=Mock(), session=Mock())
        client.portal_session.get.return_value.url = (
            "http://172.30.255.42:801/eportal/portal/login/"
        )
        client.portal_session.get.return_value.text = (
            'jsonpReturn({"result":0,"msg":"密码错误"});'
        )
        client.portal_session.get.return_value.raise_for_status.return_value = None

        with self.assertRaises(AuthenticationRejected):
            client._login_dormitory(config(zone=ZONE_DORMITORY))

    def test_dormitory_timeout_is_not_permanent_rejection(self):
        client = NetworkClient(portal_session=Mock(), session=Mock())
        client.portal_session.get.return_value.url = (
            "http://172.30.255.42:801/eportal/portal/login/"
        )
        client.portal_session.get.return_value.text = (
            'jsonpReturn({"result":0,"msg":"BAS respond timeout"});'
        )
        client.portal_session.get.return_value.raise_for_status.return_value = None

        with self.assertRaises(AuthenticationUnconfirmed):
            client._login_dormitory(config(zone=ZONE_DORMITORY))

    def test_dormitory_error_never_echoes_credentials(self):
        portal = Mock(headers={})
        client = NetworkClient(portal_session=portal, session=Mock())
        blocked = _combine_reports(report(InternetStatus.BLOCKED), None, direct_enabled=True)
        portal.get.side_effect = [
            requests.HTTPError("?user_password=test-secret"),
            Mock(url="", text='jsonpReturn({"result":0,"msg":"test-secret"})'),
            Mock(url="", text='jsonpReturn({"result":0,"msg":"密码错误 test-secret"})'),
        ]
        cfg = AppConfig(username="user", password="test-secret", zone=ZONE_DORMITORY)
        with patch.object(client, "check_connection", return_value=blocked):
            for status in (AuthStatus.UNKNOWN, AuthStatus.UNKNOWN, AuthStatus.REJECTED):
                result = client.ensure_connected(cfg, include_system=False)
                self.assertEqual(result.auth_status, status)
                self.assertNotIn("test-secret", str(result.public_dict()))

    def test_dormitory_accepts_result_one_not_success_text(self):
        client = NetworkClient(portal_session=Mock(), session=Mock())
        client.portal_session.get.return_value.url = (
            "http://172.30.255.42:801/eportal/portal/login/"
        )
        client.portal_session.get.return_value.text = (
            'jsonpReturn({"result":1,"msg":"ok"});'
        )
        client.portal_session.get.return_value.raise_for_status.return_value = None

        evidence = client._login_dormitory(config(zone=ZONE_DORMITORY))

        self.assertEqual(evidence.status, AuthStatus.ACCEPTED)

    def test_dormitory_rejects_cross_origin_redirect(self):
        client = NetworkClient(portal_session=Mock(), session=Mock())
        client.portal_session.get.return_value.url = "http://portal.example/login"
        client.portal_session.get.return_value.text = (
            'jsonpReturn({"result":1,"msg":"认证成功"});'
        )
        client.portal_session.get.return_value.raise_for_status.return_value = None

        with self.assertRaises(PortalUnavailable):
            client._login_dormitory(config(zone=ZONE_DORMITORY))

    def test_auto_mode_generic_response_stays_unknown_then_can_recover(self):
        portal = Mock(headers={})
        client = NetworkClient(
            session=Mock(), portal_session=portal, verify_delays=(0,), sleeper=lambda _: None
        )
        blocked = _combine_reports(report(InternetStatus.BLOCKED), None, direct_enabled=True)
        online = _combine_reports(report(InternetStatus.ONLINE), None, direct_enabled=True)
        handshake = [
            Mock(url="", text="ac_id=1"),
            Mock(url="", text='_({"error":"ok","challenge":"abc","client_ip":"172.30.1.2"})'),
        ]
        failure = Mock(url="", text=(
            '_({"error":"failure","error_msg":"Authentication failed, '
            'but no error message is returned."})'
        ))
        portal.get.side_effect = (handshake + [failure]) * 5 + handshake + [
            Mock(url="", text='_({"error":"ok","res":"ok","st":1})')
        ]
        with (
            patch.object(client, "check_connection", side_effect=[blocked] * 6 + [online]),
            patch.object(client, "_login_dormitory") as dorm,
        ):
            for _ in range(5):
                result = client.ensure_connected(config(zone=ZONE_AUTO), include_system=False)
                self.assertEqual(result.auth_status, AuthStatus.UNKNOWN)
                self.assertFalse(result.connected)
            result = client.ensure_connected(config(zone=ZONE_AUTO), include_system=False)
        dorm.assert_not_called()
        self.assertEqual(result.auth_status, AuthStatus.ACCEPTED)
        self.assertTrue(result.recovered)
        self.assertEqual(portal.get.call_count, 18)

    def test_auto_mode_falls_back_only_for_unavailable_teaching_portal(self):
        client = NetworkClient()
        with (
            patch.object(client, "_login_teaching", side_effect=PortalUnavailable("timeout")),
            patch.object(client, "_login_dormitory") as dormitory,
        ):
            client.send_login(config(zone=ZONE_AUTO))
        dormitory.assert_called_once()

    def test_auto_mode_does_not_retry_rejected_credentials_elsewhere(self):
        client = NetworkClient()
        with (
            patch.object(
                client,
                "_login_teaching",
                side_effect=AuthenticationRejected("bad password"),
            ),
            patch.object(client, "_login_dormitory") as dormitory,
        ):
            with self.assertRaises(AuthenticationRejected):
                client.send_login(config(zone=ZONE_AUTO))
        dormitory.assert_not_called()


if __name__ == "__main__":
    unittest.main()
