"""[INTEGRATION / REAL PERSISTENT DPAPI & RESTART] Blocker C persistence & fail-secure tests."""

import os
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from src.app_bootstrap import PROD_ROOT, create_production_runtime
from src.brain.resource_guard import ResourceGuard
from src.interface.auth import SessionManager


class TestStage05PersistenceRestart(unittest.TestCase):
    def setUp(self) -> None:
        ResourceGuard.reset_for_tests(force=True)
        self.tmpdir = tempfile.TemporaryDirectory()
        self.data_dir = Path(self.tmpdir.name) / "prod_data"

    def tearDown(self) -> None:
        self.tmpdir.cleanup()
        ResourceGuard.reset_for_tests(force=True)

    def test_production_mode_forbids_in_memory_and_missing_key_fails_securely(self):
        with self.assertRaises(RuntimeError):
            SessionManager(auth_db_path=":memory:", production_mode=True)

        # Create valid persistent DB + DPAPI signing key, then delete key -> must fail securely on restart
        rt = create_production_runtime(prod_root=PROD_ROOT, data_dir=self.data_dir)
        rt.shutdown()
        key_file = self.data_dir / "signing_key.dpapi"
        self.assertTrue(key_file.exists())
        os.remove(key_file)

        with self.assertRaises(RuntimeError):
            create_production_runtime(prod_root=PROD_ROOT, data_dir=self.data_dir)

        # Corrupted DPAPI key also fails securely
        with open(key_file, "wb") as f:
            f.write(b"corrupted-dpapi-bytes")
        with self.assertRaises(RuntimeError):
            create_production_runtime(prod_root=PROD_ROOT, data_dir=self.data_dir)

    def test_auth_state_signing_key_and_revocations_survive_clean_restart(self):
        # Run 1: First startup, enroll admin, register user, revoke one token, then shutdown
        rt1 = create_production_runtime(prod_root=PROD_ROOT, data_dir=self.data_dir)
        c1 = TestClient(rt1.app)
        boot = rt1.session_manager.read_local_bootstrap_secret_for_desktop()
        adm_tok = c1.post(
            "/api/v1/auth/admin/enroll",
            json={"admin_id": "adm_persist", "admin_password": "PersistAdminPass!99", "bootstrap_secret": boot},
        ).json()["access_token"]
        u_tok_keep = c1.post(
            "/api/v1/auth/register",
            json={"user_id": "u_persist", "password": "PersistUserPass!99"},
        ).json()["access_token"]
        u_tok_revoke = c1.post(
            "/api/v1/auth/login",
            json={"user_id": "u_persist", "password": "PersistUserPass!99"},
        ).json()["access_token"]
        self.assertEqual(c1.post("/api/v1/auth/logout", headers={"Authorization": f"Bearer {u_tok_revoke}"}).status_code, 200)
        rt1.shutdown()

        # Run 2: Fresh restart on same data_dir -> same DPAPI signing key, persistent users, persistent revocation!
        rt2 = create_production_runtime(prod_root=PROD_ROOT, data_dir=self.data_dir)
        c2 = TestClient(rt2.app)
        # Admin enrollment remains permanently disabled
        self.assertTrue(rt2.session_manager.is_admin_enrolled())
        # Still-valid token issued before restart remains valid (DPAPI signing key persisted!)
        self.assertEqual(c2.get("/api/v1/workers", headers={"Authorization": f"Bearer {u_tok_keep}"}).status_code, 200)
        self.assertEqual(c2.get("/api/v1/health/detailed", headers={"Authorization": f"Bearer {adm_tok}"}).status_code, 200)
        # Revoked token remains revoked across restart!
        self.assertEqual(c2.get("/api/v1/workers", headers={"Authorization": f"Bearer {u_tok_revoke}"}).status_code, 401)
        # Persistent user & admin login work after restart
        self.assertEqual(
            c2.post("/api/v1/auth/login", json={"user_id": "u_persist", "password": "PersistUserPass!99"}).status_code,
            200,
        )
        self.assertEqual(
            c2.post("/api/v1/auth/admin/login", json={"admin_id": "adm_persist", "admin_password": "PersistAdminPass!99"}).status_code,
            200,
        )
        rt2.shutdown()


if __name__ == "__main__":
    unittest.main()
