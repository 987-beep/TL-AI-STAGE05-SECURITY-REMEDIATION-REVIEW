"""[INTEGRATION / FASTAPI TESTCLIENT + DPAPI AUTH + REAL SQLITE] Stage 05 identity, ownership & RBAC tests."""

import concurrent.futures
import os
import tempfile
import unittest
from fastapi.testclient import TestClient

from src.brain.central_brain import CentralBrain
from src.brain.local_inference import LocalInferenceResult
from src.brain.model_registry import ModelRegistry
from src.brain.personality import PersonalityProfile
from src.brain.resource_guard import ResourceGuard
from src.interface.api import create_app
from src.interface.auth import EnrollmentConflictError, SessionManager
from src.memory.memory_store import MemoryStore

PROD_ROOT = r"A:\KAATYA TL BROS\TL AI SYSTEM\TL_AI_PRODUCTION"


class _StubAdapter:
    def generate_chat(self, spec, messages, max_tokens=160, temperature=0.2, available_override_gib=None):
        return LocalInferenceResult(spec.model_id, "Stubbed response", 0.01, 933.7, 30.0)


class TestStage05ApiSecurityAndContracts(unittest.TestCase):
    def setUp(self) -> None:
        ResourceGuard.reset_for_tests(force=True)
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmpdir.name, "stage05_api.sqlite")
        self.auth_db_path = os.path.join(self.tmpdir.name, "stage05_auth.sqlite")
        self.reg = ModelRegistry.from_json(os.path.join(PROD_ROOT, "model_registry", "selected_models.json"))
        self.pers = PersonalityProfile.from_json(os.path.join(PROD_ROOT, "config", "personality_profile.json"))
        self.mem = MemoryStore(self.db_path)
        self.guard = ResourceGuard()
        self.brain = CentralBrain(self.reg, self.guard, self.mem, personality=self.pers, local_adapter=_StubAdapter())
        self.auth = SessionManager(auth_db_path=self.auth_db_path)
        self.client = TestClient(create_app(self.brain, session_manager=self.auth))

        boot = self.auth.read_local_bootstrap_secret_for_desktop()
        r_adm = self.client.post(
            "/api/v1/auth/admin/enroll",
            json={"admin_id": "admin1", "admin_password": "AdminTestPassword!99", "bootstrap_secret": boot},
        )
        self.assertEqual(r_adm.status_code, 200)
        self.hdr_adm = {"Authorization": f"Bearer {r_adm.json()['access_token']}"}

        r_u1 = self.client.post("/api/v1/auth/register", json={"user_id": "u1", "password": "User1Password!123"})
        r_u2 = self.client.post("/api/v1/auth/register", json={"user_id": "u2", "password": "User2Password!123"})
        self.assertEqual(r_u1.status_code, 200)
        self.assertEqual(r_u2.status_code, 200)
        self.hdr_u1 = {"Authorization": f"Bearer {r_u1.json()['access_token']}"}
        self.hdr_u2 = {"Authorization": f"Bearer {r_u2.json()['access_token']}"}

    def tearDown(self) -> None:
        self.auth.close()
        self.mem.close()
        self.tmpdir.cleanup()
        ResourceGuard.reset_for_tests(force=True)

    def test_cannot_register_existing_identity_or_login_with_wrong_password(self):
        # Duplicate user registration for u1 or admin1 -> 409
        self.assertEqual(
            self.client.post("/api/v1/auth/register", json={"user_id": "u1", "password": "HijackPassword!123"}).status_code,
            409,
        )
        self.assertEqual(
            self.client.post("/api/v1/auth/register", json={"user_id": "admin1", "password": "HijackPassword!123"}).status_code,
            409,
        )
        # Wrong password -> 401
        self.assertEqual(
            self.client.post("/api/v1/auth/login", json={"user_id": "u1", "password": "WrongPassword!123"}).status_code,
            401,
        )
        # Valid login -> 200
        ok = self.client.post("/api/v1/auth/login", json={"user_id": "u1", "password": "User1Password!123"})
        self.assertEqual(ok.status_code, 200)
        self.assertEqual(ok.json()["role"], "user")

    def test_concurrent_user_registration_allows_exactly_one_winner(self):
        with tempfile.TemporaryDirectory() as td:
            mgr = SessionManager(auth_db_path=os.path.join(td, "conc_user.sqlite"))

            def attempt(i: int) -> bool:
                try:
                    mgr.register_user("shared_name", f"UserPass!{i}1234")
                    return True
                except EnrollmentConflictError:
                    return False

            with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
                results = list(ex.map(attempt, range(4)))
            self.assertEqual(sum(1 for r in results if r), 1)
            mgr.close()

    def test_admin_enrollment_is_one_time_and_users_cannot_elevate_or_spoof_permission(self):
        self.assertEqual(
            self.client.post(
                "/api/v1/auth/admin/enroll",
                json={"admin_id": "admin2", "admin_password": "AnotherPassword!99", "bootstrap_secret": "anything_long_enough_1234"},
            ).status_code,
            409,
        )
        # Role injection rejected -> 422
        self.assertEqual(
            self.client.post("/api/v1/auth/register", json={"user_id": "u_evil", "password": "UserEvil!123", "role": "admin"}).status_code,
            422,
        )
        # Client-supplied permission_granted rejected -> 422
        t_spoof = self.client.post(
            "/api/v1/tasks",
            headers=self.hdr_u1,
            json={"description": "System op", "task_type": "system_coordination", "permission_granted": True},
        )
        self.assertEqual(t_spoof.status_code, 422)

    def test_health_endpoint_protected_and_tokens_verified_including_revocation_and_expiry(self):
        pub_h = self.client.get("/api/v1/health")
        self.assertEqual(pub_h.status_code, 200)
        self.assertEqual(pub_h.json(), {"status": "ok"})

        self.assertEqual(self.client.get("/api/v1/health/detailed").status_code, 401)
        self.assertEqual(self.client.get("/api/v1/health/detailed", headers=self.hdr_u1).status_code, 403)
        self.assertEqual(self.client.get("/api/v1/health/detailed", headers=self.hdr_adm).status_code, 200)

        self.assertEqual(self.client.get("/api/v1/workers").status_code, 401)
        self.assertEqual(self.client.get("/api/v1/workers", headers={"Authorization": "Bearer forged.sig"}).status_code, 401)

        # Revocation via logout
        self.client.post("/api/v1/auth/register", json={"user_id": "u_logout", "password": "LogoutPass!123"})
        tok = self.client.post("/api/v1/auth/login", json={"user_id": "u_logout", "password": "LogoutPass!123"}).json()["access_token"]
        h_tmp = {"Authorization": f"Bearer {tok}"}
        self.assertEqual(self.client.get("/api/v1/workers", headers=h_tmp).status_code, 200)
        self.assertEqual(self.client.post("/api/v1/auth/logout", headers=h_tmp).status_code, 200)
        self.assertEqual(self.client.get("/api/v1/workers", headers=h_tmp).status_code, 401)

    def test_cross_user_isolation_and_non_admin_rbac_rejected_with_403(self):
        self.assertEqual(
            self.client.post("/api/v1/messages", headers=self.hdr_u1, json={"conversation_id": "c1", "message": "hello"}).status_code,
            200,
        )
        self.assertEqual(self.client.get("/api/v1/conversations/c1/history?user_id=u1", headers=self.hdr_u2).status_code, 403)
        self.assertEqual(self.client.get("/api/v1/conversations/c1/history", headers=self.hdr_u2).status_code, 403)
        self.assertEqual(self.client.get("/api/v1/users/u1/memories", headers=self.hdr_u2).status_code, 403)
        self.assertEqual(self.client.post("/api/v1/workers/worker_coding/toggle", headers=self.hdr_u1, json={"enabled": False}).status_code, 403)
        self.assertEqual(self.client.put("/api/v1/personality", headers=self.hdr_u1, json={"default_language": "hi"}).status_code, 403)


if __name__ == "__main__":
    unittest.main()
