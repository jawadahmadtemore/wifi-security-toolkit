import unittest
from modules.advanced import create_wifi_qr, current_connected_wifi_for_qr
from modules.wifi_scanner import WifiNetwork

class QrSourceTests(unittest.TestCase):
    def test_current_termux_wifi_detected(self):
        nets=[WifiNetwork(ssid="Home", bssid="aa:bb:cc:dd:ee:ff", channel=6, frequency_mhz=2437, signal_dbm=-50, signal_percent=80, security="WPA2 + AES/CCMP + WPS", source="test")]
        result=current_connected_wifi_for_qr({"ssid":"Home","bssid":"AA:BB:CC:DD:EE:FF"}, nets)
        self.assertTrue(result["connected"])
        self.assertEqual(result["ssid"], "Home")
        self.assertEqual(result["security"], "WPA")

    def test_no_current_wifi(self):
        result=current_connected_wifi_for_qr({"ssid":"<unknown ssid>"}, [])
        self.assertFalse(result["connected"])

    def test_qr_result_does_not_print_payload_when_image_created(self):
        result=create_wifi_qr("Home", "secret-password", "WPA")
        if result.get("image_path"):
            self.assertNotIn("payload", result)
            self.assertNotIn("secret-password", str(result))

if __name__ == "__main__":
    unittest.main()
