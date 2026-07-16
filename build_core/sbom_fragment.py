#
# Python build core
#
# SBOM fragments - metadata of components emitted by the build system
#
# Copyright 2026 Phoenix Systems
# Author: Adam Greloch
#
# SPDX-License-Identifier: BSD-3-Clause
#

import json
from dataclasses import dataclass, field, fields
from enum import Enum
from pathlib import Path
from types import NoneType, UnionType
from typing import Any, get_args


class Kind(Enum):
    """Component kind, the "type" of its SBOM fragment"""

    BINARY = "binary"
    STATIC_LIB = "static-lib"
    KERNEL = "kernel"
    BOOTLOADER = "bootloader"
    PORT = "port"
    VENDORED = "sbom"


class SourceKind(Enum):
    TARBALL = "tarball"
    GIT = "git"


class FragmentError(Exception):
    """Invalid SBOM fragment"""


def _from_json(annotation: Any, value: Any, project: Path) -> Any:
    optional = isinstance(annotation, UnionType) and NoneType in get_args(annotation)
    if optional:
        (annotation,) = (a for a in get_args(annotation) if a is not NoneType)

    if annotation in (list[str], list[Path]):
        value = [] if value is None else value
        if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
            raise TypeError("should be a list of strings")
        return [project / v for v in value] if annotation == list[Path] else value

    value = "" if value is None else value
    if not isinstance(value, str):
        raise TypeError("should be a string")
    if annotation is str:
        return value
    if not value and optional:
        return None
    if annotation is Path:
        return project / value
    return annotation(value)  # enum, ValueError if invalid


def _to_json(value: Any, project: Path) -> Any:
    if value is None:
        return ""
    if isinstance(value, list):
        return [_to_json(v, project) for v in value]
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, Path):
        value = value.absolute()
        return str(
            value.relative_to(project) if value.is_relative_to(project) else value
        )
    return value


@dataclass(frozen=True)
class Fragment:
    """SBOM fragment of a component emitted by the build system"""

    path: Path  # the fragment file itself
    name: str
    type: Kind
    version: str = ""  # empty: fallback to OS-VERSION
    license: str = ""  # SPDX expression, empty: not declared
    license_path: Path | None = (
        None  # license text, embedded if the license is a single LicenseRef
    )
    cpe: str = ""
    purl: str = ""  # if neither cpe nor purl is set, a generic PURL is generated
    deps: list[str] = field(
        default_factory=list
    )  # names of components linked into this one
    ports_libs: list[Path] = field(
        default_factory=list
    )  # libraries linked into this one, attributed to the components that built them
    artifacts: list[Path] = field(default_factory=list)  # built files of the component
    source_dir: Path | None = None  # scanned for copyright/licensing info
    definition_dir: Path | None = None  # port definition directory (ports only)
    extra_sbom: list[Path] = field(default_factory=list)  # vendored CycloneDX SBOMs

    # ports only
    download_location: str = ""
    source_kind: SourceKind | None = None
    source_sha256: str = ""

    def __post_init__(self) -> None:
        required = {
            Kind.PORT: (
                "source_dir",
                "definition_dir",
                "download_location",
                "source_kind",
                "source_sha256",
            ),
            Kind.VENDORED: ("extra_sbom",),
        }.get(self.type, ("source_dir",))
        missing = [key for key in ("name", *required) if not getattr(self, key)]
        if missing:
            raise FragmentError(
                f"SBOM fragment {self.path} ({self.type.value}) is missing: {', '.join(missing)}"
            )
        if self.type == Kind.VENDORED and len(self.extra_sbom) != 1:
            raise FragmentError(
                f"SBOM fragment {self.path}: expected exactly one vendored SBOM, got {len(self.extra_sbom)}"
            )

    @classmethod
    def load(cls, path: Path, project: Path) -> "Fragment":
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as e:
            raise FragmentError(f"SBOM fragment {path} is not valid JSON: {e}")
        if not isinstance(data, dict):
            raise FragmentError(f"SBOM fragment {path} is not a JSON object")
        keys = [f for f in fields(cls) if f.name != "path"]
        unknown = data.keys() - {f.name for f in keys}
        if unknown:
            raise FragmentError(
                f"SBOM fragment {path} has unknown keys: {', '.join(sorted(unknown))}"
            )

        values = {}
        for f in keys:
            try:
                values[f.name] = _from_json(f.type, data.get(f.name), project)
            except (TypeError, ValueError) as e:
                raise FragmentError(f"SBOM fragment {path}: '{f.name}': {e}")
        return cls(path=path, **values)

    def dump(self, project: Path) -> None:
        """Writes the fragment to its path"""
        data = {
            f.name: _to_json(getattr(self, f.name), project)
            for f in fields(self)
            if f.name != "path"
        }
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
