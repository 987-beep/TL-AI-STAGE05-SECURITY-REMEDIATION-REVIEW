# STAGE 05 — REMAINING LIMITATIONS

1. **Live External Online Provider Calls Unexecuted:** Gemini Free, Groq Free, and OpenRouter Free adapters (`build_provider_request`, `parse_provider_response`, `httpx` client, 429 cooldowns, `CloudConsent`, `CloudContextPayload`) are verified via controlled unit/mocked-transport tests; live external HTTP calls were not executed because no user API keys are configured.
2. **RAM-Gated Execution of 1.5B Models Under Host Load:** On this 15.88 GiB Windows 10 host, when background apps leave `~4.34 GiB` free RAM, `qwen2.5-1.5b-instruct` (`>= 4.92 GiB`) and `Qwen2.5-Coder-1.5B` (`>= 4.41 GiB`, `EXPERIMENTAL`) are safely blocked (`WAITING_FOR_RESOURCE`) by `ResourceGuard`, while `Qwen3-0.6B-tools` (`>= 4.17 GiB`) executes live when `>= 4.17 GiB` is free.
3. **Process-Local `ResourceGuard` Locking:** `ResourceGuard` enforces single-process thread-safe shared locking across all instances; multi-process model server launches require running a single backend application process.
4. **Localhost Threat Model:** The Stage 05 API binds to localhost/Tauri origins; transport encryption (TLS/mTLS) for remote access is out of scope for Stage 05.
5. **Deferred to Stage 06+:** Voice (VAD/STT/TTS), Live Vision (YuNet/MediaPipe/SFace), Biometric Vault integration, PC/browser automation, and Tauri Command Centre UI.
