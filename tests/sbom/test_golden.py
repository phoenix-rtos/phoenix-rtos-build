#
# End-to-end test of SBOM generation on a small project, compared with the
# expected output (regenerate it with UPDATE_GOLDEN=1 after an intended change,
# and review the diff)
#
# Copyright 2026 Phoenix Systems
# Author: Adam Greloch
#
# SPDX-License-Identifier: BSD-3-Clause
#

import os
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

import generate_sbom
from build_core.sbom_fragment import Kind, SourceKind
from sbom_helpers import ELF_MAGIC, cdx_doc, fragment, sha256, write, write_json

GOLDEN = Path(__file__).parent / "golden/mini-project.cdx.json"


class FixedDatetime(datetime):
    @classmethod
    def now(cls, tz=None):
        return datetime(2026, 1, 1, tzinfo=timezone.utc)


def build_project(project: Path):
    # sources
    (project / "apps/.git").mkdir(parents=True)
    write(
        project / "apps/app/main.c",
        "// SPDX-FileCopyrightText: 2026 Example Corp\n// SPDX-License-Identifier: MIT\nint main(void);\n",
    )
    write(project / "libs/foo/foo.c", "// SPDX-License-Identifier: BSD-3-Clause\n")
    write(
        project / "_build/port-sources/zlib-1.3/zlib.h",
        "/* SPDX-License-Identifier: Zlib */\n",
    )
    write(
        project / "_build/port-sources/vendor-sdk-5.0/LICENSE.txt",
        "Vendor EULA: all rights reserved\n",
    )
    for port in ("zlib", "vendor-sdk"):
        (project / "ports" / port).mkdir(parents=True)

    # vendored SBOMs: third-party code in the app, firmware blob put into rootfs
    app_sbom = write_json(
        project / "apps/app/sbom.json",
        cdx_doc(
            [
                {
                    "type": "library",
                    "name": "tinylib",
                    "version": "2.1",
                    "supplier": {"name": "Example"},
                    "purl": "pkg:github/Example/TinyLib@2.1",
                    "licenses": [{"expression": "MIT"}],
                }
            ]
        ),
    )
    blob = b"wifi firmware"
    blob_sbom = write_json(
        project / "blob/sbom.json",
        cdx_doc(
            metadata_component={
                "type": "firmware",
                "name": "wifi-fw",
                "version": "1.0",
                "supplier": {"name": "Chip Inc"},
            },
            components=[
                {
                    "type": "file",
                    "name": "fw.bin",
                    "hashes": [{"alg": "SHA-256", "content": sha256(blob)}],
                }
            ],
        ),
    )

    # build results
    build = project / "_build"
    app = write(build / "prog.stripped/app", ELF_MAGIC + b"app")
    unused = write(build / "prog.stripped/unused", ELF_MAGIC + b"unused")
    libfoo = write(build / "lib/libfoo.a", b"libfoo")
    libphoenix = write(build / "lib/libphoenix.a", b"libphoenix")
    libz = write(build / "lib/libz.a", b"libz")
    libvendor = write(build / "lib/libvendor.a", b"libvendor")

    # image
    write(project / "_fs/root/bin/app", app.read_bytes())
    write(project / "_fs/root/lib/firmware/fw.bin", blob)
    write(project / "_boot/phoenix.img", b"image")

    for frag in (
        fragment(
            project,
            "app",
            Kind.BINARY,
            license="MIT",
            deps=["libfoo"],
            ports_libs=[libz, libvendor],
            artifacts=[app],
            source_dir=project / "apps/app",
            extra_sbom=[app_sbom],
        ),
        fragment(
            project, "libfoo", artifacts=[libfoo], source_dir=project / "libs/foo"
        ),
        fragment(project, "libphoenix", license="BSD-3-Clause", artifacts=[libphoenix]),
        fragment(project, "unused", Kind.BINARY, license="MIT", artifacts=[unused]),
        fragment(
            project,
            "zlib",
            Kind.PORT,
            version="1.3",
            license="Zlib",
            artifacts=[libz],
            cpe="cpe:2.3:a:zlib:zlib:1.3:*:*:*:*:*:*:*",
            source_dir=build / "port-sources/zlib-1.3",
        ),
        fragment(
            project,
            "vendor-sdk",
            Kind.PORT,
            version="5.0",
            license="LicenseRef-Vendor-EULA",
            license_path=build / "port-sources/vendor-sdk-5.0/LICENSE.txt",
            deps=["zlib"],
            artifacts=[libvendor],
            source_dir=build / "port-sources/vendor-sdk-5.0",
            source_kind=SourceKind.GIT,
            download_location="https://example.com/vendor-sdk.git",
        ),
        fragment(project, "wifi-fw", Kind.VENDORED, extra_sbom=[blob_sbom]),
    ):
        frag.dump(project)


def test_mini_project(tmp_path, monkeypatch):
    project = tmp_path / "project"
    build_project(project)
    monkeypatch.setattr(generate_sbom, "datetime", FixedDatetime)
    monkeypatch.setattr(generate_sbom.uuid, "uuid4", lambda: uuid.UUID(int=1))

    # environment and arguments as set by build.sh
    for var in (
        "IMAGE_MANIFEST",
        "SBOM_SCOPE",
        "SBOM_IMAGE_FILES",
        "SBOM_VERSION_FILE",
        "SBOM_PRODUCT",
        "TARGET_SUBFAMILY",
        "TARGET_PROJECT",
    ):
        monkeypatch.delenv(var, raising=False)
    for var, value in {
        "PREFIX_PROJECT": project,
        "PREFIX_BUILD": project / "_build",
        "PREFIX_PORT_SOURCES": project / "_build/port-sources",
        "PREFIX_BOOT": project / "_boot",
        "TARGET": "test-target",
        "TARGET_FAMILY": "armv7a7",
        "PHOENIX_VER": "3.4.0",
    }.items():
        monkeypatch.setenv(var, str(value))
    output = tmp_path / "phoenix.cdx.json"
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "generate_sbom.py",
            "--output",
            str(output),
            "--rootfs",
            str(project / "_fs/root"),
            "--property",
            "mmu=y",
        ],
    )
    generate_sbom.main()

    sbom = output.read_text()
    assert str(tmp_path) not in sbom, "machine-specific paths in the SBOM"
    if os.environ.get("UPDATE_GOLDEN"):
        write(GOLDEN, sbom)
    assert (
        sbom == GOLDEN.read_text()
    ), f"SBOM differs from {GOLDEN} (UPDATE_GOLDEN=1 to regenerate)"
