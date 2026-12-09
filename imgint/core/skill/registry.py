"""Skill registry and dynamic discovery engine for matazero."""

from __future__ import annotations
import importlib.util
import os
import sys
from pathlib import Path
from typing import Dict, List, Optional, Type

from imgint.core.skill.base import ForensicSkill
from imgint.core.skill.manifest import SkillManifest


class SkillRegistry:
    """Discovers, loads, and manages external forensic skills and plugins."""

    _instance: Optional[SkillRegistry] = None

    def __init__(self) -> None:
        self._skills: Dict[str, ForensicSkill] = {}
        self._manifests: Dict[str, SkillManifest] = {}

    @classmethod
    def get_default(cls) -> SkillRegistry:
        if cls._instance is None:
            cls._instance = SkillRegistry()
            cls._instance.discover_skills()
        return cls._instance

    def register_skill(self, skill: ForensicSkill, manifest: Optional[SkillManifest] = None) -> None:
        """Registers an initialized skill instance."""
        self._skills[skill.id] = skill
        if manifest:
            self._manifests[skill.id] = manifest

    def get_skill(self, skill_id: str) -> Optional[ForensicSkill]:
        return self._skills.get(skill_id)

    def get_manifest(self, skill_id: str) -> Optional[SkillManifest]:
        return self._manifests.get(skill_id)

    def list_skills(self) -> List[ForensicSkill]:
        return list(self._skills.values())

    def get_skills_for_tier(self, tier: int, format_name: str = "*") -> List[ForensicSkill]:
        res = []
        fmt_upper = format_name.upper()
        for s in self._skills.values():
            if s.target_tier == tier:
                supported_upper = {f.upper() for f in s.supported_formats}
                if "*" in supported_upper or fmt_upper in supported_upper:
                    res.append(s)
        return res

    def discover_skills(self, search_paths: Optional[List[Path]] = None) -> int:
        """Discovers skills from trusted user home directory or explicit search_paths.

        Security Note: Relative current-working-directory paths (./skills, ./.matazero/skills)
        are excluded from default auto-discovery to prevent arbitrary code execution when
        running matazero inside an untrusted evidence directory.
        """
        if search_paths is not None:
            paths = list(search_paths)
        else:
            paths = [Path.home() / ".matazero" / "skills"]
            env_skills_dir = os.environ.get("MATAZERO_SKILLS_DIR")
            if env_skills_dir:
                paths.append(Path(env_skills_dir))

        def _is_link_or_junction(path: Path) -> bool:
            return path.is_symlink() or (hasattr(path, "is_junction") and path.is_junction())

        count = 0
        for base_path in paths:
            if not base_path.exists() or not base_path.is_dir() or _is_link_or_junction(base_path):
                continue
            resolved_base = base_path.resolve()
            for skill_dir in base_path.iterdir():
                if not skill_dir.is_dir() or _is_link_or_junction(skill_dir):
                    continue
                if not skill_dir.resolve().is_relative_to(resolved_base):
                    continue
                manifest_file = None
                for mf_name in ("skill.yaml", "skill.yml", "skill.json"):
                    cand = skill_dir / mf_name
                    if cand.exists() and not _is_link_or_junction(cand):
                        manifest_file = cand
                        break

                if manifest_file:
                    try:
                        manifest = SkillManifest.from_file(manifest_file)
                        skill_inst = self._load_skill_from_directory(skill_dir, manifest)
                        if skill_inst:
                            self.register_skill(skill_inst, manifest)
                            count += 1
                    except Exception as e:
                        import logging
                        logging.getLogger(__name__).warning("Failed to load skill from %s: %s", skill_dir, e)

        return count

    def _load_skill_from_directory(self, skill_dir: Path, manifest: SkillManifest) -> Optional[ForensicSkill]:
        """Dynamically loads a skill Python module from a directory."""
        if skill_dir.is_symlink():
            raise ValueError(f"Skill directory '{skill_dir}' is a symlink, which is prohibited for security")

        entry_parts = manifest.entry_point.split(":")
        rel_file = entry_parts[0]
        class_name = entry_parts[1] if len(entry_parts) > 1 else "CustomSkill"

        resolved_dir = skill_dir.resolve()
        candidate_path = resolved_dir / rel_file
        if ".." in Path(rel_file).parts or candidate_path.is_symlink():
            raise ValueError(f"Skill entry_point '{rel_file}' attempts path traversal or symlink escape outside '{resolved_dir}'")
        py_file = candidate_path.resolve()
        if not py_file.is_relative_to(resolved_dir) or py_file.suffix.lower() != ".py":
            raise ValueError(f"Skill entry_point '{rel_file}' attempts path traversal outside '{resolved_dir}'")
        if not py_file.exists() or not py_file.is_file():
            return None

        spec = importlib.util.spec_from_file_location(f"matazero_skill_{manifest.id}", py_file)
        if not spec or not spec.loader:
            return None

        module = importlib.util.module_from_spec(spec)
        sys.modules[f"matazero_skill_{manifest.id}"] = module
        spec.loader.exec_module(module)

        skill_cls = getattr(module, class_name, None)
        if skill_cls and isinstance(skill_cls, type) and issubclass(skill_cls, ForensicSkill) and skill_cls is not ForensicSkill:
            return skill_cls()
        return None
