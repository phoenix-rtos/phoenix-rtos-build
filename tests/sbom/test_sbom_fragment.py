#
# Tests of SBOM fragments (build_core/sbom_fragment.py)
#
# Copyright 2026 Phoenix Systems
# Author: Adam Greloch
#
# SPDX-License-Identifier: BSD-3-Clause
#

import json
import re
from pathlib import Path

import pytest

from build_core.sbom_fragment import Fragment, FragmentError, Kind, SourceKind
from sbom_helpers import fragment, write, write_json

OUTSIDE = Path("/opt/toolchain/lib/libc.a")


def binary(project: Path) -> Fragment:
    return fragment(
        project,
        "app",
        Kind.BINARY,
        version="1.0",
        license="MIT",
        purl="pkg:generic/app@1.0",
        deps=["libfoo"],
        ports_libs=[project / "_build/lib/libz.a", OUTSIDE],
        artifacts=[project / "_build/prog/app"],
        source_dir=project / "apps/app",
    )


def test_round_trip(tmp_path):
    frag = binary(tmp_path)
    frag.dump(tmp_path)
    assert Fragment.load(frag.path, tmp_path) == frag


def test_port_round_trip(tmp_path):
    frag = fragment(
        tmp_path,
        "zlib",
        Kind.PORT,
        source_kind=SourceKind.GIT,
        license_path=tmp_path / "LICENSE",
    )
    frag.dump(tmp_path)
    assert Fragment.load(frag.path, tmp_path) == frag


def test_dump_records_paths_relative_to_project(tmp_path):
    frag = binary(tmp_path)
    frag.dump(tmp_path)
    data = json.loads(frag.path.read_text())
    assert data["artifacts"] == ["_build/prog/app"]
    # paths outside of the project stay absolute
    assert data["ports_libs"] == ["_build/lib/libz.a", str(OUTSIDE)]
    assert data["source_dir"] == "apps/app"
    assert data["type"] == "binary"
    assert data["license_path"] == ""
    assert "path" not in data


def test_missing_keys_are_empty(tmp_path):
    path = write_json(
        tmp_path / "lib.sbom.json",
        {"name": "lib", "type": "static-lib", "source_dir": "lib"},
    )
    frag = Fragment.load(path, tmp_path)
    assert frag.source_dir == tmp_path / "lib"
    assert (
        frag.version,
        frag.deps,
        frag.artifacts,
        frag.license_path,
        frag.source_kind,
    ) == ("", [], [], None, None)


@pytest.mark.parametrize(
    "data, error",
    [
        (
            {
                "name": "a",
                "type": "binary",
                "source_dir": "a",
                "makefile_path": "a/Makefile",
            },
            "has unknown keys: makefile_path",
        ),
        (
            {"name": "a", "type": "binary", "source_dir": "a", "deps": "b c"},
            "'deps': should be a list of strings",
        ),
        (
            {"name": "a", "type": "binary", "source_dir": "a", "deps": [1]},
            "'deps': should be a list of strings",
        ),
        (
            {"name": "a", "type": "binary", "source_dir": ["a"]},
            "'source_dir': should be a string",
        ),
        (
            {"name": "a", "type": "exe", "source_dir": "a"},
            "'type': 'exe' is not a valid Kind",
        ),
        (
            {"name": "a", "type": "binary", "source_dir": "a", "source_kind": "svn"},
            "'source_kind': 'svn' is not a valid SourceKind",
        ),
        ({"name": "a", "type": "binary"}, "(binary) is missing: source_dir"),
        ({"type": "binary", "source_dir": "a"}, "is missing: name"),
        ({"name": "fw", "type": "sbom"}, "(sbom) is missing: extra_sbom"),
        (
            {"name": "fw", "type": "sbom", "extra_sbom": ["a.json", "b.json"]},
            "expected exactly one vendored SBOM, got 2",
        ),
        (
            {"name": "zlib", "type": "port", "source_dir": "s"},
            "(port) is missing: definition_dir, download_location, source_kind, source_sha256",
        ),
        (["not", "an", "object"], "is not a JSON object"),
    ],
)
def test_load_rejects(tmp_path, data, error):
    path = write_json(tmp_path / "bad.sbom.json", data)
    with pytest.raises(
        FragmentError,
        match=re.escape(f"SBOM fragment {path}") + ".*" + re.escape(error),
    ):
        Fragment.load(path, tmp_path)


def test_load_rejects_invalid_json(tmp_path):
    path = write(tmp_path / "bad.sbom.json", "{")
    with pytest.raises(FragmentError, match="is not valid JSON"):
        Fragment.load(path, tmp_path)


def test_constructor_checks_required_keys(tmp_path):
    with pytest.raises(
        FragmentError, match="is missing: definition_dir, download_location"
    ):
        Fragment(
            path=tmp_path / "zlib.sbom.json",
            name="zlib",
            type=Kind.PORT,
            source_dir=tmp_path,
        )
