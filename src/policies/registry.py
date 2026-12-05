"""Versioned policy registry supporting hot-validation, activation, and historical lookup."""

from __future__ import annotations

from pathlib import Path

import yaml

from src.policies.loader import PolicyLoadError, load_policy_document, parse_policy_raw
from src.schemas.policies import PolicyDocument


class PolicyRegistry:
    """In-memory + disk-backed versioned policy store ensuring audit reproducibility."""

    def __init__(self, policies_dir: Path, active_version: str) -> None:
        self.policies_dir = policies_dir
        self._versions: dict[str, PolicyDocument] = {}
        self.active_version = active_version
        self.reload_from_disk()

    def reload_from_disk(self) -> None:
        """Load all *.yaml, *.yml, *.json policy files from policies_dir."""
        self.policies_dir.mkdir(parents=True, exist_ok=True)
        loaded: dict[str, PolicyDocument] = {}
        for path in sorted(self.policies_dir.iterdir()):
            if path.suffix.lower() in {".yaml", ".yml", ".json"}:
                doc = load_policy_document(path)
                loaded[doc.version] = doc
        if not loaded:
            raise PolicyLoadError(f"No policy definitions found in {self.policies_dir}")
        self._versions = loaded
        if self.active_version not in self._versions:
            # Fall back deterministically to the highest sorted version.
            self.active_version = sorted(self._versions.keys())[-1]

    def get(self, version: str | None = None) -> PolicyDocument:
        """Retrieve a specific policy version or the currently active version."""
        target = version or self.active_version
        if target not in self._versions:
            raise PolicyLoadError(f"Unknown policy version '{target}'. Available: {sorted(self._versions.keys())}")
        return self._versions[target]

    def list_versions(self) -> list[PolicyDocument]:
        """Return all registered policy documents ordered by version."""
        return [self._versions[k] for k in sorted(self._versions.keys())]

    def register_and_activate(self, raw_text: str, fmt: str = "yaml", persist: bool = True) -> PolicyDocument:
        """Validate, register, optionally persist to disk, and activate a new policy version."""
        doc = parse_policy_raw(raw_text, fmt=fmt)
        if persist:
            ext = "json" if fmt == "json" else "yaml"
            target_path = self.policies_dir / f"v{doc.version}.{ext}"
            if fmt == "json":
                target_path.write_text(raw_text, encoding="utf-8")
            else:
                # Preserve clean YAML formatting.
                parsed = yaml.safe_load(raw_text)
                target_path.write_text(yaml.safe_dump(parsed, sort_keys=False), encoding="utf-8")
        self._versions[doc.version] = doc
        self.active_version = doc.version
        return doc

    def set_active_version(self, version: str) -> PolicyDocument:
        """Switch active version to an already-loaded version."""
        doc = self.get(version)
        self.active_version = doc.version
        return doc
