import unittest
from unittest.mock import Mock

from settings_window import SettingsWindow
from szu_guardian.models import AppConfig, ZONE_OFFICE


class SettingsFormTests(unittest.TestCase):
    def test_shadowrocket_option_roundtrips_without_creating_tk_window(self):
        window = SettingsWindow.__new__(SettingsWindow)
        window.config = AppConfig()
        values = {
            "username": "u",
            "password": "p",
            "zone": "教学 / 办公区（实验室）",
            "interval": "5",
            "wifi": "SZU_WLAN",
            "autostart": True,
            "start": True,
            "direct": True,
            "shadowrocket": True,
        }
        window.username_var = Mock(get=lambda: values["username"])
        window.password_var = Mock(get=lambda: values["password"])
        window.zone_var = Mock(get=lambda: values["zone"])
        window.interval_var = Mock(get=lambda: values["interval"])
        window.wifi_ssid_var = Mock(get=lambda: values["wifi"])
        window.autostart_var = Mock(get=lambda: values["autostart"])
        window.start_on_launch_var = Mock(get=lambda: values["start"])
        window.direct_mode_var = Mock(get=lambda: values["direct"])
        window.shadowrocket_recovery_var = Mock(get=lambda: values["shadowrocket"])

        config = window._read_form()

        self.assertEqual(config.zone, ZONE_OFFICE)
        self.assertTrue(config.shadowrocket_recovery)
        self.assertEqual(config.wifi_ssid, "SZU_WLAN")


if __name__ == "__main__":
    unittest.main()
