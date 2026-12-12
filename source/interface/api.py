"""Authenticated, versioned FastAPI + Pydantic backend API for TL AI Command Centre."""

from __future__ import annotations

from typing import Any, Dict, List, Optional
from fastapi import Depends, FastAPI, Header, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, ConfigDict, Field

from src.brain.central_brain import CentralBrain
from src.integrations.online_providers import CloudConsent
from src.interface.auth import AuthError, EnrollmentConflictError, Principal, SessionManager


class UserAuthRequest(BaseModel):
    """User registration/login request: strictly rejects extra fields such as 'role'."""
    model_config = ConfigDict(extra="forbid")
    user_id: str = Field(..., min_length=1, max_length=64)
    password: str = Field(..., min_length=8, max_length=128)


class AdminEnrollRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    admin_id: str = Field(..., min_length=1, max_length=64)
    admin_password: str = Field(..., min_length=10, max_length=128)
    bootstrap_secret: str = Field(..., min_length=16, max_length=256)


class AdminLoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    admin_id: str = Field(..., min_length=1, max_length=64)
    admin_password: str = Field(..., min_length=10, max_length=128)


class CloudConsentInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    consent_id: str = Field(..., min_length=1, max_length=64)
    provider_id: str = Field(..., min_length=1, max_length=64)
    approved: bool


class MessageRequest(BaseModel):
    user_id: Optional[str] = Field(default=None, min_length=1, max_length=64)
    conversation_id: str = Field(..., min_length=1, max_length=64)
    message: str = Field(..., min_length=1, max_length=8000)
    language: Optional[str] = Field(default=None, pattern="^(en|hi|hinglish)$")
    cloud_consent: Optional[CloudConsentInput] = None


class TaskRequest(BaseModel):
    """Task request: forbids client-supplied permission_granted to prevent privilege bypass."""
    model_config = ConfigDict(extra="forbid")
    user_id: Optional[str] = Field(default=None, min_length=1, max_length=64)
    conversation_id: str = Field(default="")
    description: str = Field(..., min_length=1, max_length=2000)
    task_type: str = Field(..., min_length=1, max_length=64)
    idempotency_key: Optional[str] = Field(default=None, max_length=128)


class WorkerToggleRequest(BaseModel):
    enabled: bool


class PersonalityUpdateRequest(BaseModel):
    default_language: Optional[str] = Field(default=None, pattern="^(en|hi|hinglish)$")
    concise_by_default: Optional[bool] = None
    tone: Optional[List[str]] = None


def create_app(brain: CentralBrain, session_manager: Optional[SessionManager] = None) -> FastAPI:
    auth_mgr = session_manager or SessionManager()
    app = FastAPI(title="TL AI SYSTEM Backend API", version="1.3.0")
    app.state.session_manager = auth_mgr

    app.add_middleware(
        CORSMiddleware,
        allow_origins=["http://localhost:1420", "http://127.0.0.1:1420", "tauri://localhost"],
        allow_credentials=False,
        allow_methods=["GET", "POST", "PUT", "DELETE"],
        allow_headers=["Authorization", "Content-Type"],
    )

    def require_principal(authorization: Optional[str] = Header(default=None)) -> Principal:
        try:
            return auth_mgr.verify_token(authorization)
        except AuthError as exc:
            raise HTTPException(status_code=401, detail=str(exc))

    def require_admin(principal: Principal = Depends(require_principal)) -> Principal:
        if principal.role != "admin":
            raise HTTPException(status_code=403, detail="Admin role required")
        return principal

    def _assert_not_spoofed(principal: Principal, claimed_user_id: Optional[str]) -> str:
        if claimed_user_id is not None and claimed_user_id != principal.user_id:
            raise HTTPException(status_code=403, detail="Identity spoofing rejected: user_id does not match session")
        return principal.user_id

    @app.post("/api/v1/auth/register")
    def register_user(req: UserAuthRequest) -> Dict[str, str]:
        try:
            token = auth_mgr.register_user(req.user_id, req.password)
            return {"access_token": token, "token_type": "bearer", "user_id": req.user_id, "role": "user"}
        except EnrollmentConflictError as exc:
            raise HTTPException(status_code=409, detail=str(exc))
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @app.post("/api/v1/auth/login")
    def login_user(req: UserAuthRequest) -> Dict[str, str]:
        try:
            token = auth_mgr.authenticate_user(req.user_id, req.password)
            return {"access_token": token, "token_type": "bearer", "user_id": req.user_id, "role": "user"}
        except AuthError as exc:
            raise HTTPException(status_code=401, detail=str(exc))

    @app.post("/api/v1/auth/admin/enroll")
    def enroll_first_admin(req: AdminEnrollRequest) -> Dict[str, str]:
        try:
            token = auth_mgr.enroll_first_admin(req.admin_id, req.admin_password, req.bootstrap_secret)
            return {"access_token": token, "token_type": "bearer", "user_id": req.admin_id, "role": "admin"}
        except EnrollmentConflictError as exc:
            raise HTTPException(status_code=409, detail=str(exc))
        except AuthError as exc:
            raise HTTPException(status_code=401, detail=str(exc))
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @app.post("/api/v1/auth/admin/login")
    def login_admin(req: AdminLoginRequest) -> Dict[str, str]:
        try:
            token = auth_mgr.authenticate_admin(req.admin_id, req.admin_password)
            return {"access_token": token, "token_type": "bearer", "user_id": req.admin_id, "role": "admin"}
        except AuthError as exc:
            raise HTTPException(status_code=401, detail=str(exc))

    @app.post("/api/v1/auth/logout")
    def logout_session(principal: Principal = Depends(require_principal)) -> Dict[str, str]:
        auth_mgr.revoke_token(principal)
        return {"status": "revoked"}

    @app.post("/api/v1/messages")
    def submit_message(req: MessageRequest, principal: Principal = Depends(require_principal)) -> Dict[str, Any]:
        uid = _assert_not_spoofed(principal, req.user_id)
        consent: Optional[CloudConsent] = None
        if req.cloud_consent is not None and req.cloud_consent.approved:
            consent = CloudConsent.grant_for_query(
                consent_id=req.cloud_consent.consent_id,
                user_id=uid,
                provider_id=req.cloud_consent.provider_id,
                user_query=req.message,
            )
        try:
            return brain.submit_message(
                user_id=uid,
                conversation_id=req.conversation_id,
                message=req.message,
                language=req.language,
                cloud_consent=consent,
            )
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc))
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @app.get("/api/v1/conversations/{conversation_id}/history")
    def get_conversation_history(
        conversation_id: str,
        user_id: Optional[str] = Query(default=None),
        limit: int = Query(default=50, ge=1, le=200),
        principal: Principal = Depends(require_principal),
    ) -> Dict[str, Any]:
        uid = _assert_not_spoofed(principal, user_id)
        try:
            items = brain.memory_store.get_conversation_history(conversation_id, uid, limit=limit)
            return {"conversation_id": conversation_id, "messages": items}
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc))

    @app.get("/api/v1/users/{user_id}/memories")
    def get_approved_memories(
        user_id: str,
        category: Optional[str] = None,
        principal: Principal = Depends(require_principal),
    ) -> Dict[str, Any]:
        uid = _assert_not_spoofed(principal, user_id)
        mems = brain.memory_store.get_approved_memories(uid, category=category)
        return {
            "user_id": uid,
            "memories": [
                {
                    "memory_id": m.memory_id,
                    "category": m.category,
                    "content": m.content,
                    "provenance": m.provenance,
                    "created_ts": m.created_ts,
                }
                for m in mems
            ],
        }

    @app.post("/api/v1/tasks")
    def submit_task(req: TaskRequest, principal: Principal = Depends(require_principal)) -> Dict[str, Any]:
        uid = _assert_not_spoofed(principal, req.user_id)
        # Server-side authorization ONLY: never accept client-provided permission_granted
        server_permission = principal.role == "admin"
        try:
            t = brain.orchestrator.submit_task(
                user_id=uid,
                description=req.description,
                task_type=req.task_type,
                conversation_id=req.conversation_id,
                idempotency_key=req.idempotency_key,
                permission_granted=server_permission,
            )
            return {
                "task_id": t.task_id,
                "status": t.status.value,
                "worker_id": t.worker_id,
                "model_id": t.model_id,
                "result": t.result,
                "error": t.error,
            }
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        except RuntimeError as exc:
            raise HTTPException(status_code=429, detail=str(exc))

    @app.get("/api/v1/tasks/{task_id}")
    def get_task_status(
        task_id: str,
        user_id: Optional[str] = Query(default=None),
        principal: Principal = Depends(require_principal),
    ) -> Dict[str, Any]:
        uid = _assert_not_spoofed(principal, user_id)
        try:
            t = brain.memory_store.get_task(task_id, user_id=uid)
            if t is None:
                raise HTTPException(status_code=404, detail="Task not found")
            return t
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc))

    @app.post("/api/v1/tasks/{task_id}/cancel")
    def cancel_task(
        task_id: str,
        user_id: Optional[str] = Query(default=None),
        principal: Principal = Depends(require_principal),
    ) -> Dict[str, Any]:
        uid = _assert_not_spoofed(principal, user_id)
        try:
            t = brain.orchestrator.cancel_task(task_id, user_id=uid)
            return {"task_id": t.task_id, "status": t.status.value}
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc))
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc))

    @app.get("/api/v1/workers")
    def list_workers(principal: Principal = Depends(require_principal)) -> Dict[str, Any]:
        return {"workers": brain.orchestrator.list_workers()}

    @app.post("/api/v1/workers/{worker_id}/toggle")
    def toggle_worker(
        worker_id: str,
        req: WorkerToggleRequest,
        principal: Principal = Depends(require_admin),
    ) -> Dict[str, Any]:
        try:
            w = brain.orchestrator.set_worker_enabled(worker_id, req.enabled)
            return {"worker_id": w.worker_id, "enabled": w.enabled}
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc))

    @app.get("/api/v1/models")
    def list_models(principal: Principal = Depends(require_principal)) -> Dict[str, Any]:
        snap = brain.resource_guard.read_host_memory()
        out = []
        for spec in brain.registry.active_candidates():
            if spec.estimated_rss_mib <= 0:
                out.append({
                    "model_id": spec.model_id,
                    "filename": spec.filename,
                    "role": spec.role.value,
                    "selection_tier": spec.selection_tier,
                    "status": spec.status,
                    "estimated_rss_mib": spec.estimated_rss_mib,
                    "required_preload_gib": None,
                    "loadable_now": False,
                    "note": "Companion file (RSS included in parent model)",
                })
                continue
            dec = brain.resource_guard.can_load(
                spec.model_id,
                spec.estimated_rss_mib,
                is_primary_llm=(spec.role.value in ("primary_router_llm", "gated_reasoning_llm")),
                exclusive_heavy=(spec.role.value == "vision_language"),
                safety_margin_gib=spec.safety_margin_gib,
                available_override_gib=snap.available_gib,
            )
            out.append({
                "model_id": spec.model_id,
                "filename": spec.filename,
                "role": spec.role.value,
                "selection_tier": spec.selection_tier,
                "status": spec.status,
                "estimated_rss_mib": spec.estimated_rss_mib,
                "required_preload_gib": dec.required_preload_gib,
                "loadable_now": dec.allowed,
            })
        return {"host_available_gib": snap.available_gib, "models": out}

    @app.get("/api/v1/resources/status")
    def resource_status(principal: Principal = Depends(require_principal)) -> Dict[str, Any]:
        snap = brain.resource_guard.read_host_memory()
        return {
            "total_gib": snap.total_gib,
            "available_gib": snap.available_gib,
            "used_percent": snap.used_percent,
            "min_reserve_gib": brain.resource_guard.min_available_ram_gib,
            "active_models": brain.resource_guard.active_models,
            "active_primary_llm": brain.resource_guard.active_primary_llm,
            "providers": brain.provider_router.list_status(),
        }

    @app.put("/api/v1/personality")
    def update_personality(
        req: PersonalityUpdateRequest,
        principal: Principal = Depends(require_admin),
    ) -> Dict[str, Any]:
        updates = {k: v for k, v in req.model_dump().items() if v is not None}
        try:
            brain.personality.update(**updates)
            return brain.personality.to_dict()
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @app.get("/api/v1/health")
    def public_minimal_health() -> Dict[str, str]:
        return {"status": "ok"}

    @app.get("/api/v1/health/detailed")
    def detailed_admin_health(principal: Principal = Depends(require_admin)) -> Dict[str, Any]:
        return brain.get_system_health()

    return app
