"""[UNIT / MOCKED TRANSPORT & ADAPTER] Tests for CentralBrain, Explicit CloudConsent & Providers."""

import os
import unittest
from src.brain.central_brain import CentralBrain, PermissionPolicyManager, ResultValidator
from src.brain.local_inference import LocalInferenceResult
from src.brain.model_registry import ModelRegistry
from src.brain.personality import PersonalityProfile
from src.brain.resource_guard import ResourceGuard
from src.integrations.free_router_policy import FreeRouterPolicy, RoutingMode
from src.integrations.online_providers import (
    CloudConsent,
    CloudContextPayload,
    OnlineProviderSpec,
    ProviderRateLimitError,
    ProviderRouter,
    build_provider_request,
    parse_provider_response,
    validate_cloud_consent_and_build_prompt,
)
from src.memory.memory_store import MemoryStore

REG_PATH = r"A:\KAATYA TL BROS\TL AI SYSTEM\TL_AI_PRODUCTION\model_registry\selected_models.json"
PERS_PATH = r"A:\KAATYA TL BROS\TL AI SYSTEM\TL_AI_PRODUCTION\config\personality_profile.json"


class _FakeLocalAdapter:
    def generate_chat(self, spec, messages, max_tokens=160, temperature=0.2, available_override_gib=None):
        return LocalInferenceResult(
            model_id=spec.model_id,
            text="Hello! Mocked local response for unit test.",
            latency_s=0.05,
            measured_rss_mib=933.7,
            tokens_per_sec=35.0,
        )


class TestCentralBrainAndProviders(unittest.TestCase):
    def setUp(self) -> None:
        ResourceGuard.reset_for_tests(force=True)
        self.reg = ModelRegistry.from_json(REG_PATH)
        self.guard = ResourceGuard()
        self.mem = MemoryStore(":memory:")
        self.pers = PersonalityProfile.from_json(PERS_PATH)

    def tearDown(self) -> None:
        self.mem.close()
        ResourceGuard.reset_for_tests(force=True)

    def test_personality_loading_and_multilingual_prompt(self):
        self.assertEqual(self.pers.persona, "friendly_male")
        p_hi = self.pers.build_system_prompt("hinglish")
        self.assertIn("hinglish", p_hi)
        self.assertIn("friendly_male", p_hi)

    def test_real_provider_request_and_response_parsing_for_gemini_groq_openrouter(self):
        gem = OnlineProviderSpec("gemini_free", "Gemini", True, "GEMINI_API_KEY", "gemini-2.5-flash")
        url_g, hdr_g, body_g = build_provider_request(gem, "Hi", "dummy-key")
        self.assertIn("generativelanguage.googleapis.com", url_g)
        self.assertEqual(hdr_g["x-goog-api-key"], "dummy-key")
        self.assertEqual(body_g["contents"][0]["parts"][0]["text"], "Hi")
        self.assertEqual(parse_provider_response(gem, 200, {"candidates": [{"content": {"parts": [{"text": "Hello!"}]}}]}), "Hello!")

        groq = OnlineProviderSpec("groq_free", "Groq", True, "GROQ_API_KEY", "llama-3.1-8b-instant")
        url_q, hdr_q, _ = build_provider_request(groq, "Hi", "dummy-key")
        self.assertIn("api.groq.com", url_q)
        self.assertEqual(hdr_q["Authorization"], "Bearer dummy-key")
        self.assertEqual(parse_provider_response(groq, 200, {"choices": [{"message": {"content": "Yo!"}}]}), "Yo!")

        or_p = OnlineProviderSpec("openrouter_free", "OR", True, "OPENROUTER_API_KEY", "meta-llama/llama-3.2-3b-instruct:free")
        url_o, hdr_o, _ = build_provider_request(or_p, "Hi", "dummy-key")
        self.assertIn("openrouter.ai", url_o)
        self.assertEqual(hdr_o["Authorization"], "Bearer dummy-key")
        with self.assertRaises(ProviderRateLimitError):
            parse_provider_response(or_p, 429, {})

    def test_explicit_cloud_consent_required_and_blocks_provider_switching_or_reuse(self):
        os.environ["TL_TEST_KEY_1"] = "dummy-key-1"
        os.environ["TL_TEST_KEY_2"] = "dummy-key-2"
        try:
            calls = []

            def mock_transport(prov, prompt, timeout):
                calls.append(prov.provider_id)
                if prov.provider_id == "p1":
                    raise ProviderRateLimitError("429")
                return "Response from p2"

            router = ProviderRouter(
                providers=[
                    OnlineProviderSpec("p1", "P1", True, "TL_TEST_KEY_1", "m1"),
                    OnlineProviderSpec("p2", "P2", True, "TL_TEST_KEY_2", "m2"),
                ],
                transport=mock_transport,
            )

            # 1. Missing or denied consent never reaches transport
            with self.assertRaises(PermissionError):
                router.call_free_online(CloudContextPayload(user_query="Hi"), None, "u1")
            denied = CloudConsent("c0", "u1", approved=False, approved_provider_id="p2", approved_content_sha256="x")
            with self.assertRaises(PermissionError):
                router.call_free_online(CloudContextPayload(user_query="Hi"), denied, "u1")
            self.assertEqual(calls, [])

            # 2. Consent for p1 cannot silently switch to p2 when p1 is rate-limited
            c_p1 = CloudConsent.grant_for_query("c1", "u1", "p1", "Hi there")
            with self.assertRaises(ProviderRateLimitError):
                router.call_free_online(CloudContextPayload(user_query="Hi there"), c_p1, "u1")
            self.assertEqual(calls, ["p1"])  # p2 was NEVER called

            # 3. Consent for "Hi there" cannot authorize a different query or different user
            c_p2 = CloudConsent.grant_for_query("c2", "u1", "p2", "Hi there")
            with self.assertRaises(PermissionError):
                router.call_free_online(CloudContextPayload(user_query="Different private query"), c_p2, "u1")
            with self.assertRaises(PermissionError):
                router.call_free_online(CloudContextPayload(user_query="Hi there"), c_p2, "u2")

            # 4. Revoked consent is blocked
            c_p2.revoke()
            with self.assertRaises(PermissionError):
                router.call_free_online(CloudContextPayload(user_query="Hi there"), c_p2, "u1")

            # 5. Valid consent succeeds for exact query & provider, while sensitive markers remain blocked
            c_ok = CloudConsent.grant_for_query("c3", "u1", "p2", "Hi there")
            resp = router.call_free_online(CloudContextPayload(user_query="Hi there"), c_ok, "u1")
            self.assertEqual(resp.provider_id, "p2")

            fake_key = "sk-" + ("a" * 20)
            c_bad = CloudConsent.grant_for_query("c4", "u1", "p2", f"Leak {fake_key}")
            with self.assertRaises(PermissionError):
                validate_cloud_consent_and_build_prompt(CloudContextPayload(user_query=f"Leak {fake_key}"), c_bad, "u1")
        finally:
            os.environ.pop("TL_TEST_KEY_1", None)
            os.environ.pop("TL_TEST_KEY_2", None)

    def test_central_brain_never_silently_falls_back_to_cloud_without_consent(self):
        os.environ["TL_TEST_KEY_1"] = "dummy-key-1"
        try:
            cloud_called = []
            router = ProviderRouter(
                providers=[OnlineProviderSpec("p1", "P1", True, "TL_TEST_KEY_1", "m1")],
                transport=lambda p, pr, t: cloud_called.append(pr) or "cloud",
            )
            brain = CentralBrain(
                self.reg,
                self.guard,
                self.mem,
                personality=self.pers,
                free_router_policy=FreeRouterPolicy(RoutingMode.FREE_ONLINE_AND_LOCAL),
                provider_router=router,
                local_adapter=_FakeLocalAdapter(),
            )
            # Even with provider key present, low-RAM general_conversation without consent MUST NOT call cloud
            res = brain.submit_message("u1", "c1", "Explain CPU cache locality in detail", available_override_gib=4.30)
            self.assertEqual(res["execution_target"], "denied")
            self.assertEqual(cloud_called, [])
        finally:
            os.environ.pop("TL_TEST_KEY_1", None)

    def test_untrusted_tool_validation_blocks_dangerous_actions(self):
        pm = PermissionPolicyManager()
        rv = ResultValidator()
        with self.assertRaises(PermissionError):
            rv.validate_tool_payload({"tool": "shell_exec", "arguments": {"cmd": "dir"}}, pm)


if __name__ == "__main__":
    unittest.main()
