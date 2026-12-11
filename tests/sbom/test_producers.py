#
# Contract tests of SBOM fragment producers: their output has to load as
# build_core.sbom_fragment.Fragment
#
# Copyright 2026 Phoenix Systems
# Author: Adam Greloch
#
# SPDX-License-Identifier: BSD-3-Clause
#

import shutil
import subprocess
import textwrap
from pathlib import Path
from types import SimpleNamespace

import pytest

from build_core.sbom_fragment import Fragment, Kind, SourceKind
from port_manager import sbom as port_sbom
from sbom_helpers import REPO, cdx_doc, write, write_json

needs_jq = pytest.mark.skipif(shutil.which("jq") is None, reason="jq not installed")


#
# makes/generate-sbom.mk
#


@needs_jq
@pytest.mark.skipif(shutil.which("make") is None, reason="make not installed")
def test_generate_sbom_mk(tmp_path):
    project = tmp_path / "project"
    write_json(project / "repo/app/sbom.json", cdx_doc([]))
    # two components in one make invocation, like binary.mk/static-lib.mk do it
    write(
        tmp_path / "Makefile",
        textwrap.dedent(f"""\
        MAKES_PATH := {REPO}/makes
        BUILD_DIR := {tmp_path}/build
        PREFIX_PROJECT := {project}
        REPO_LICENSE := BSD-3-Clause

        NAME := app
        LOCAL_DIR := {project}/repo/app/
        SBOM_TYPE := binary
        SBOM_VERSION := 1.2
        SBOM_DEPS := libfoo  libbar
        SBOM_PORT_LIBS := {project}/_build/lib/libz.a /opt/toolchain/lib/libc.a
        SBOM_ARTIFACTS := {project}/_build/prog/app {project}/_build/prog.stripped/app
        LICENSE := MIT
        LOCAL_SBOM := sbom.json
        include $(MAKES_PATH)/generate-sbom.mk
        APP_FRAG := $(SBOM_FRAG)

        NAME := lib
        LOCAL_DIR := {project}/repo/lib/
        LICENSE :=
        LOCAL_SBOM :=
        SBOM_TYPE := static-lib
        include $(MAKES_PATH)/generate-sbom.mk

        all: $(APP_FRAG) $(SBOM_FRAG)
    """),
    )
    subprocess.run(
        ["make", "-s", "-C", str(tmp_path), "all"], check=True, capture_output=True
    )

    app = Fragment.load(tmp_path / "build/app.sbom.json", project)
    assert app == Fragment(
        path=tmp_path / "build/app.sbom.json",
        name="app",
        type=Kind.BINARY,
        version="1.2",
        license="MIT",
        deps=["libfoo", "libbar"],
        ports_libs=[project / "_build/lib/libz.a", Path("/opt/toolchain/lib/libc.a")],
        artifacts=[project / "_build/prog/app", project / "_build/prog.stripped/app"],
        source_dir=project / "repo/app",
        extra_sbom=[project / "repo/app/sbom.json"],
    )
    # SBOM_* inputs of the previous component mustn't leak into the next one,
    # LICENSE must override REPO_LICENSE only for the component
    lib = Fragment.load(tmp_path / "build/lib.sbom.json", project)
    assert (lib.type, lib.version, lib.deps, lib.ports_libs, lib.artifacts, lib.license) == (
        Kind.STATIC_LIB,
        "",
        [],
        [],
        [],
        "BSD-3-Clause",
    )


#
# b_sbom in build.subr
#


def b_sbom(tmp_path: Path, sbom: Path) -> subprocess.CompletedProcess:
    return subprocess.run(
        [
            "bash",
            "-c",
            'source "$1" && b_sbom "$2"',
            "_",
            str(REPO / "build.subr"),
            str(sbom),
        ],
        env={
            "PATH": "/usr/bin:/bin",
            "PREFIX_BUILD": str(tmp_path / "build"),
            "PREFIX_PROJECT": str(tmp_path),
        },
        capture_output=True,
        text=True,
    )


@needs_jq
def test_b_sbom(tmp_path):
    doc = cdx_doc([], metadata_component={"type": "firmware", "name": "wifi-fw"})
    sbom = write_json(tmp_path / "blob/sbom.json", doc)
    assert b_sbom(tmp_path, sbom).returncode == 0
    frag = Fragment.load(tmp_path / "build/sbom/wifi-fw.sbom.json", tmp_path)
    assert (frag.name, frag.type, frag.extra_sbom) == ("wifi-fw", Kind.VENDORED, [sbom])


@needs_jq
def test_b_sbom_requires_metadata_component_name(tmp_path):
    result = b_sbom(tmp_path, write_json(tmp_path / "blob/sbom.json", cdx_doc([])))
    assert result.returncode != 0
    assert "has no metadata.component.name" in result.stdout


#
# port_manager/sbom.py
#


class FakePort(SimpleNamespace):
    """The subset of port_manager's InstallableCandidate used for SBOM fragments"""

    def __str__(self) -> str:
        return f"{self.name}-{self.version}"


@pytest.fixture
def ports_env(tmp_path, monkeypatch) -> Path:
    monkeypatch.setenv("PREFIX_BUILD", str(tmp_path / "_build"))
    monkeypatch.setenv("PREFIX_PORT_SOURCES", str(tmp_path / "_build/port-sources"))
    monkeypatch.setenv("PREFIX_PROJECT", str(tmp_path))
    return tmp_path


def port(project: Path, name: str, **attrs) -> FakePort:
    defaults = dict(
        name=name,
        version="1.0",
        license="Zlib",
        license_path=str(project / f"_build/port-sources/{name}-1.0/LICENSE"),
        cpe23=f"cpe:2.3:a:{name}:{name}:1.0:*:*:*:*:*:*:*",
        origin_source=f"https://example.com/{name}-1.0.tar.gz",
        sources={"tarball": {}},
        sha256="ab" * 32,
        definition_path=str(project / f"ports/{name}/{name}.def.sh"),
        built_libs=[],
        built_progs=[],
        needed_by=[],
    )
    return FakePort(**(defaults | attrs))


def load_port_fragment(project: Path, name: str) -> Fragment:
    return Fragment.load(project / f"_build/ports-sbom/{name}.sbom.json", project)


def test_port_fragments(ports_env):
    project = ports_env
    libz = write(project / "_build/lib/libz.a", b"libz")
    curl = port(project, "curl", sources={"git": {}})
    zlib = port(project, "zlib", built_libs=[libz], needed_by=[curl])
    port_sbom.write_fragments([zlib, curl], set())

    assert load_port_fragment(project, "zlib") == Fragment(
        path=project / "_build/ports-sbom/zlib.sbom.json",
        name="zlib",
        type=Kind.PORT,
        version="1.0",
        license="Zlib",
        license_path=project / "_build/port-sources/zlib-1.0/LICENSE",
        cpe="cpe:2.3:a:zlib:zlib:1.0:*:*:*:*:*:*:*",
        artifacts=[libz],
        source_dir=project / "_build/port-sources/zlib-1.0",
        definition_dir=project / "ports/zlib",
        download_location="https://example.com/zlib-1.0.tar.gz",
        source_kind=SourceKind.TARBALL,
        source_sha256="ab" * 32,
    )
    curl_frag = load_port_fragment(project, "curl")
    assert (curl_frag.deps, curl_frag.source_kind) == (["zlib"], SourceKind.GIT)


def test_port_fragments_incremental_build(ports_env):
    project = ports_env
    libz = write(project / "_build/lib/libz.a", b"libz")
    libz_so = write(project / "_build/lib/libz.so", b"libz")
    port_sbom.write_fragments(
        [port(project, "zlib", built_libs=[libz, libz_so])], set()
    )

    # an incremental build doesn't install unchanged files again - the previous ones are kept if still there
    libz_so.unlink()
    port_sbom.write_fragments([port(project, "zlib")], set())
    assert load_port_fragment(project, "zlib").artifacts == [libz]

    # unless the port was cleaned
    port_sbom.write_fragments([port(project, "zlib")], {"zlib-1.0"})
    assert load_port_fragment(project, "zlib").artifacts == []


def test_port_fragments_of_removed_ports_are_deleted(ports_env):
    project = ports_env
    port_sbom.write_fragments([port(project, "zlib"), port(project, "curl")], set())
    port_sbom.write_fragments([port(project, "zlib")], set())
    assert sorted(p.name for p in (project / "_build/ports-sbom").iterdir()) == [
        "zlib.sbom.json"
    ]
