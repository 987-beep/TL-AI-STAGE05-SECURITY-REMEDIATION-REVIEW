"""[UNIT / REAL SQLITE] Tests for MemoryStore persistence, isolation, retention, backup-restore & SQLi."""

import os
import sqlite3
import tempfile
import time
import unittest
from src.memory.memory_store import MemoryStore


class TestMemoryStore(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmpdir.name, "tl_mem.sqlite")
        self.store = MemoryStore(self.db_path)

    def tearDown(self) -> None:
        self.store.close()
        self.tmpdir.cleanup()

    def test_schema_migration_and_conversation_persistence_across_reopen(self):
        self.store.add_message("conv_1", "u1", "user", "Hello TL AI")
        self.store.add_message("conv_1", "u1", "assistant", "Hey! Ready to help.", model_used="qwen3_0_6b_tools")
        self.store.close()

        reopened = MemoryStore(self.db_path)
        hist = reopened.get_conversation_history("conv_1", "u1")
        self.assertEqual(len(hist), 2)
        self.assertEqual(hist[0]["content"], "Hello TL AI")
        reopened.close()
        self.store = MemoryStore(self.db_path)

    def test_cross_user_isolation_and_sql_injection_resistance(self):
        self.store.add_message("conv_u1", "u1", "user", "Secret note")
        with self.assertRaises(PermissionError):
            self.store.get_conversation_history("conv_u1", "u2")
        with self.assertRaises(PermissionError):
            self.store.get_conversation_history("conv_u1", "u1' OR '1'='1")
        self.store.save_task("t1", "u1", "Private task", "COMPLETED")
        with self.assertRaises(PermissionError):
            self.store.get_task("t1", user_id="u2")
        self.assertEqual(self.store.search_knowledge("u1' OR '1'='1", "' OR 1=1 --"), [])

    def test_approved_memory_requires_explicit_approval_and_rejects_biometrics(self):
        with self.assertRaises(PermissionError):
            self.store.add_approved_memory("u1", "preference", "Likes concise replies", "chat", explicit_approval=False)
        with self.assertRaises(ValueError):
            self.store.add_approved_memory("u1", "bio", "biometric_template=[0.1, 0.2]", "cam", explicit_approval=True)
        mid = self.store.add_approved_memory("u1", "preference", "Prefers Hinglish", "user_settings", explicit_approval=True)
        self.assertGreater(mid, 0)
        mems = self.store.get_approved_memories("u1")
        self.assertEqual(len(mems), 1)
        self.assertEqual(mems[0].content, "Prefers Hinglish")

    def test_knowledge_search_export_retention_backup_restore_and_deletion(self):
        self.store.add_knowledge_doc("d1", "u1", "local.md", "Stage 05 Design", "ResourceGuard enforces 3.00 GiB reserve.")
        hits = self.store.search_knowledge("u1", "ResourceGuard")
        self.assertEqual(len(hits), 1)

        backup_path = os.path.join(self.tmpdir.name, "backup.sqlite")
        restored_path = os.path.join(self.tmpdir.name, "restored.sqlite")
        self.store.backup_to(backup_path)
        self.assertTrue(os.path.exists(backup_path))

        b_conn = sqlite3.connect(backup_path)
        r_conn = sqlite3.connect(restored_path)
        b_conn.backup(r_conn)
        b_conn.close()
        r_conn.close()

        r_store = MemoryStore(restored_path)
        self.assertEqual(len(r_store.search_knowledge("u1", "ResourceGuard")), 1)
        r_store.close()

        exported = self.store.export_user_data("u1")
        self.assertEqual(len(exported["knowledge_docs"]), 1)

        self.store.add_message("conv_old", "u1", "user", "Old message")
        purged = self.store.purge_conversations_older_than("u1", time.time() + 10.0)
        self.assertGreaterEqual(purged, 1)

        self.store.delete_user_data("u1")
        self.assertEqual(self.store.get_approved_memories("u1"), [])
        self.assertEqual(self.store.search_knowledge("u1", "ResourceGuard"), [])


if __name__ == "__main__":
    unittest.main()
