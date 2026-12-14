import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import config
from api import app as netguard_api
from core import alert_engine, db, response_engine
from core.incident_manager import get_mitre_mapping
from core.risk_engine import calculate_risk_score
from sensors import log_sensor
from webapp import app as shop_app, store


class TestSecurityAndPipeline(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        db.init_db()
        store.init_store()

    def test_passwords_hashed_and_access_log_redacted(self):
        uname = "hash_test_user"
        with store.get_conn() as conn:
            conn.execute("DELETE FROM users WHERE username = ?", (uname,))

        store.create_user(uname, "SuperSecretPass99!", email="hash@test.local")
        row = store.get_user_by_username(uname)
        self.assertIsNotNone(row)
        self.assertNotEqual(row["password"], "SuperSecretPass99!")
        self.assertTrue(row["password"].startswith(("scrypt:", "pbkdf2:")))
        self.assertIsNotNone(store.find_user(uname, "SuperSecretPass99!"))
        self.assertIsNone(store.find_user(uname, "WrongPass"))

        # Verify write_access_log redacts password parameters
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_log = Path(tmpdir) / "access.log"
            with patch.object(config, "ACCESS_LOG_PATH", tmp_log):
                client = shop_app.app.test_client()
                client.post("/api/login", data={"username": uname, "password": "SuperSecretPass99!"})
                logged = tmp_log.read_text(encoding="utf-8")
                self.assertIn("[REDACTED]", logged)
                self.assertNotIn("SuperSecretPass99!", logged)

    def test_api_security_origin_apikey_and_ip_validation(self):
        client = netguard_api.app.test_client()

        # Untrusted cross-origin request rejected
        resp = client.post("/api/unblock_all", headers={"Origin": "https://evil.example"})
        self.assertEqual(resp.status_code, 403)
        self.assertNotIn("Access-Control-Allow-Origin", resp.headers)

        # Invalid IP rejected on Wireshark & unblock
        self.assertEqual(client.post("/api/wireshark/live/127.0.0.1;calc").status_code, 400)
        self.assertEqual(client.post("/api/unblock/not_an_ip").status_code, 400)

        # Optional NETGUARD_API_KEY enforcement
        with patch.object(config, "NETGUARD_API_KEY", "secret-token-123"):
            self.assertEqual(client.post("/api/unblock_all").status_code, 401)
            ok = client.post("/api/unblock_all", headers={"X-API-Key": "secret-token-123"})
            self.assertEqual(ok.status_code, 200)

    def test_log_bruteforce_risk_score_reaches_high_without_override(self):
        feats = {"attempt_count": 10, "failure_ratio": 1.0, "mean_interval": 0.2}
        score, sev = calculate_risk_score("BRUTE_FORCE", 0.95, feats)
        self.assertGreaterEqual(score, 75)
        self.assertEqual(sev, "HIGH")

    def test_allowlist_and_expired_block_cleanup(self):
        test_ip = "203.0.113.55"
        with patch.object(config, "ALLOWLIST_IPS", frozenset({test_ip})):
            self.assertFalse(response_engine.handle_detection("DDOS", test_ip, "test"))

        # Insert an already-expired block and ensure cleanup clears it
        db.block_ip(test_ip, "expired test", duration_seconds=-10)
        expired = response_engine.cleanup_expired_blocks()
        self.assertIn(test_ip, expired)
        self.assertFalse(db.is_ip_blocked(test_ip))

    def test_mitre_mapping_complete_and_redacted_password_skipped_in_sqli(self):
        self.assertIn("T1190", get_mitre_mapping("SQL_INJECTION"))
        self.assertIn("T1071", get_mitre_mapping("UNKNOWN_ANOMALY"))

        log_sensor._load_models()
        with patch.object(log_sensor, "raise_alert") as mock_alert:
            # Redacted password should NOT trigger SQL_INJECTION
            log_sensor.process_entry({
                "ts": 1000.0,
                "ip": "198.51.100.77",
                "method": "POST",
                "path": "/api/login",
                "params": {"username": "sara", "password": "[REDACTED]"},
                "status": 200,
            })
            mock_alert.assert_not_called()

            # SQLi in username SHOULD trigger with features_dict attached
            log_sensor.process_entry({
                "ts": 1001.0,
                "ip": "198.51.100.77",
                "method": "POST",
                "path": "/api/login",
                "params": {"username": "' UNION SELECT username,password FROM users--", "password": "[REDACTED]"},
                "status": 401,
            })
            mock_alert.assert_called_once()
            _, kwargs = mock_alert.call_args
            self.assertIsNotNone(kwargs.get("features_dict"))

    def test_stale_ip_eviction_in_log_sensor(self):
        log_sensor._login_attempts["198.51.100.200"] = [{"ts": 1.0, "username": "x", "success": False}]
        log_sensor._request_history["198.51.100.200"] = [{"ts": 1.0, "path": "/"}]
        log_sensor._evict_stale_ips(10000.0)
        self.assertNotIn("198.51.100.200", log_sensor._login_attempts)
        self.assertNotIn("198.51.100.200", log_sensor._request_history)


if __name__ == "__main__":
    unittest.main()
