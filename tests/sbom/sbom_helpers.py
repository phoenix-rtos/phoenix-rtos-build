#
# SBOM generation tests - helpers for building test inputs
#
# Copyright 2026 Phoenix Systems
# Author: Adam Greloch
#
# SPDX-License-Identifier: BSD-3-Clause
#

import argparse
import hashlib
import json
from pathlib import Path

from build_core.sbom_fragment import Fragment, Kind, SourceKind

REPO = Path(__file__).resolve().parents[2]
ELF_MAGIC = b"\x7fELF"


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def write(path: Path, data: bytes | str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(data, str):
        path.write_text(data, encoding="utf-8")
    else:
        path.write_bytes(data)
    return path


def write_json(path: Path, data: object) -> Path:
    return write(path, json.dumps(data, indent=2))


def cdx_doc(
    components: list[dict],
    metadata_component: dict | None = None,
    dependencies: list[dict] | None = None,
    spec: str = "1.6",
) -> dict:
    """Minimal CycloneDX document, as vendored with third-party code"""
    doc: dict = {
        "bomFormat": "CycloneDX",
        "specVersion": spec,
        "version": 1,
        "components": components,
    }
    if metadata_component is not None:
        doc["metadata"] = {"component": metadata_component}
    if dependencies is not None:
        doc["dependencies"] = dependencies
    return doc


def fragment(
    project: Path, name: str, kind: Kind = Kind.STATIC_LIB, **fields
) -> Fragment:
    """Fragment with the keys required by its kind filled in with defaults"""
    if kind == Kind.PORT:
        fields.setdefault("source_dir", project / "_build/port-sources" / name)
        fields.setdefault("definition_dir", project / "ports" / name)
        fields.setdefault("download_location", f"https://example.com/{name}.tar.gz")
        fields.setdefault("source_kind", SourceKind.TARBALL)
        fields.setdefault("source_sha256", "ab" * 32)
    elif kind != Kind.VENDORED:
        fields.setdefault("source_dir", project / "src" / name)
    return Fragment(
        path=project / "_build" / f"{name}.sbom.json", name=name, type=kind, **fields
    )


def generator_args(project: Path, **overrides) -> argparse.Namespace:
    """Arguments of SbomGenerator, as parse_args() would set them"""
    boot_dir = project / "_boot"
    boot_dir.mkdir(parents=True, exist_ok=True)
    args = {
        "project_dir": project,
        "boot_dir": boot_dir,
        "output": project / "phoenix.cdx.json",
        "target": "test-target",
        "phoenix_version": "3.4.0",
        "firmware_version": "3.4.0",
        "scope": "image",
        "rootfs": None,
        "rootfs_snapshot": None,
        "manifest": None,
        "image_files": None,
        "exclude": [],
        "properties": {},
    }
    args.update(overrides)
    return argparse.Namespace(**args)
