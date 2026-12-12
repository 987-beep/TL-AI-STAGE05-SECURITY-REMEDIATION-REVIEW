"""Production application startup path with persistent SQLite & DPAPI signing key."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from fastapi import FastAPI

from src.brain.central_brain import CentralBrain
from src.brain.model_registry import ModelRegistry
from src.brain.personality import PersonalityProfile
from src.brain.resource_guard import ResourceGuard
from src.interface.api import create_app
from src.interface.auth import SessionManager
from src.memory.memory_store import MemoryStore

PROD_ROOT = Path(r"A:\KAATYA TL BROS\TL AI SYSTEM\TL_AI_PRODUCTION")
DEFAULT_PROD_DATA_DIR = PROD_ROOT / "data"


@dataclass
class ProductionRuntime:
    app: FastAPI
    brain: CentralBrain
    session_manager: SessionManager
    memory_store: MemoryStore

    def shutdown(self) -> None:
        self.session_manager.close()
        self.memory_store.close()


def create_production_runtime(
    prod_root: Path = PROD_ROOT,
    data_dir: Optional[Path] = None,
) -> ProductionRuntime:
    """Initializes persistent production auth, DPAPI signing key, memory & CentralBrain."""
    d_dir = data_dir or (prod_root / "data")
    os.makedirs(d_dir, exist_ok=True)

    auth_db = str(d_dir / "tl_auth.sqlite")
    signing_key = str(d_dir / "signing_key.dpapi")
    mem_db = str(d_dir / "tl_memory.sqlite")

    session_mgr = SessionManager(
        auth_db_path=auth_db,
        signing_key_path=signing_key,
        production_mode=True,
    )
    memory_store = MemoryStore(mem_db)
    registry = ModelRegistry.from_json(prod_root / "model_registry" / "selected_models.json")
    personality = PersonalityProfile.from_json(prod_root / "config" / "personality_profile.json")
    resource_guard = ResourceGuard(min_available_ram_gib=3.0, preload_safety_margin_gib=0.25)

    brain = CentralBrain(
        registry=registry,
        resource_guard=resource_guard,
        memory_store=memory_store,
        personality=personality,
    )
    app = create_app(brain, session_manager=session_mgr)
    return ProductionRuntime(app=app, brain=brain, session_manager=session_mgr, memory_store=memory_store)
