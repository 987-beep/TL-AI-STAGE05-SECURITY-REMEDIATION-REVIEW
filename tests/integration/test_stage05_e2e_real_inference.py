"""[INTEGRATION / REAL LLAMA-SERVER E2E] End-to-end CentralBrain + API + All 5 Real Workers."""

import os
import tempfile
import unittest
from fastapi.testclient import TestClient

from src.brain.central_brain import CentralBrain
from src.brain.model_registry import ModelRegistry
from src.brain.personality import PersonalityProfile
from src.brain.resource_guard import ResourceGuard
from src.interface.api import create_app
from src.interface.auth import SessionManager
from src.memory.memory_store import MemoryStore

PROD_ROOT = r"A:\KAATYA TL BROS\TL AI SYSTEM\TL_AI_PRODUCTION"


class TestStage05RealE2EInference(unittest.TestCase):
    def setUp(self) -> None:
        ResourceGuard.reset_for_tests(force=True)
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmpdir.name, "stage05_e2e.sqlite")
        self.reg = ModelRegistry.from_json(os.path.join(PROD_ROOT, "model_registry", "selected_models.json"))
        self.pers = PersonalityProfile.from_json(os.path.join(PROD_ROOT, "config", "personality_profile.json"))
        self.mem = MemoryStore(self.db_path)
        self.guard = ResourceGuard()
        self.brain = CentralBrain(self.reg, self.guard, self.mem, personality=self.pers)
        self.auth = SessionManager(auth_db_path=os.path.join(self.tmpdir.name, "e2e_auth.sqlite"))
        self.client = TestClient(create_app(self.brain, session_manager=self.auth))

        boot = self.auth.read_local_bootstrap_secret_for_desktop()
        adm_tok = self.client.post(
            "/api/v1/auth/admin/enroll",
            json={"admin_id": "adm_e2e", "admin_password": "AdminE2EPassword!99", "bootstrap_secret": boot},
        ).json()["access_token"]
        self.hdr_adm = {"Authorization": f"Bearer {adm_tok}"}

        usr_tok = self.client.post(
            "/api/v1/auth/register",
            json={"user_id": "u_e2e", "password": "UserE2EPassword!99"},
        ).json()["access_token"]
        self.hdr = {"Authorization": f"Bearer {usr_tok}"}

    def tearDown(self) -> None:
        self.auth.close()
        self.mem.close()
        self.tmpdir.cleanup()
        ResourceGuard.reset_for_tests(force=True)

    def test_e2e_authenticated_message_real_llama_server_and_persistence(self):
        snap = self.guard.read_host_memory()
        if snap.available_gib < 4.17:
            self.skipTest(f"Insufficient host RAM for real Qwen3-0.6B-tools E2E: {snap.available_gib} GiB < 4.17 GiB")

        resp = self.client.post(
            "/api/v1/messages",
            headers=self.hdr,
            json={"conversation_id": "conv_e2e", "message": "hello"},
        )
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data["execution_target"], "local")
        self.assertEqual(data["model_used"], "qwen3_0_6b_tools")
        self.assertGreater(len(data["reply"]), 0)
        self.assertGreater(data["measured_rss_mib"], 200.0)
        self.assertEqual(self.guard.active_models, {})

        hist = self.client.get("/api/v1/conversations/conv_e2e/history", headers=self.hdr).json()["messages"]
        self.assertEqual(len(hist), 2)
        self.assertEqual(hist[1]["content"], data["reply"])

    def test_real_five_workers_execution_and_ram_gating(self):
        snap = self.guard.read_host_memory()

        # 1. Knowledge retrieval worker
        self.mem.add_knowledge_doc("k1", "u_e2e", "doc.md", "ResourceGuard Policy", "Maintain at least 3.00 GiB free RAM.")
        self.mem.add_knowledge_doc("k2", "other_user", "secret.md", "Other Secret", "ResourceGuard private.")
        tk = self.client.post("/api/v1/tasks", headers=self.hdr, json={"description": "ResourceGuard", "task_type": "knowledge_retrieval"}).json()
        self.assertEqual(tk["status"], "COMPLETED")
        self.assertEqual(tk["result"]["match_count"], 1)
        self.assertEqual(tk["result"]["matches"][0]["doc_id"], "k1")

        # 2. Research worker (honestly reports unavailable)
        tr = self.client.post("/api/v1/tasks", headers=self.hdr, json={"description": "Latest Python release", "task_type": "research_info"}).json()
        self.assertEqual(tr["status"], "COMPLETED")
        self.assertEqual(tr["result"]["status"], "unavailable")

        # 3. System coordination worker: unprivileged user -> WAITING_FOR_PERMISSION; admin -> COMPLETED
        ts_usr = self.client.post("/api/v1/tasks", headers=self.hdr, json={"description": "Check memory", "task_type": "system_coordination"}).json()
        self.assertEqual(ts_usr["status"], "WAITING_FOR_PERMISSION")
        ts_adm = self.client.post("/api/v1/tasks", headers=self.hdr_adm, json={"description": "Check memory", "task_type": "system_coordination"}).json()
        self.assertEqual(ts_adm["status"], "COMPLETED")
        self.assertFalse(ts_adm["result"]["elevated_privileges_granted"])

        # 4. General reasoning worker (real Qwen2.5-1.5B if RAM >= 4.92 GiB, else WAITING_FOR_RESOURCE)
        tg = self.client.post("/api/v1/tasks", headers=self.hdr, json={"description": "Reply in 5 words: what is 2+2?", "task_type": "general_conversation"}).json()
        if snap.available_gib >= 4.92:
            self.assertEqual(tg["status"], "COMPLETED")
            self.assertGreater(len(tg["result"]["answer"]), 0)
        else:
            self.assertEqual(tg["status"], "WAITING_FOR_RESOURCE")

        # 5. Coding worker (real Qwen2.5-Coder-1.5B if RAM >= 4.41 GiB, else WAITING_FOR_RESOURCE)
        tc = self.client.post("/api/v1/tasks", headers=self.hdr, json={"description": "Write a 2-line Python function add(a, b).", "task_type": "coding"}).json()
        if snap.available_gib >= 4.41:
            self.assertEqual(tc["status"], "COMPLETED")
            self.assertFalse(tc["result"]["auto_executed"])
        else:
            self.assertEqual(tc["status"], "WAITING_FOR_RESOURCE")

        self.assertEqual(self.guard.active_models, {})


if __name__ == "__main__":
    unittest.main()
