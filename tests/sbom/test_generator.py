#
# Tests of SBOM generator logic (generate_sbom.py): dependency resolution, image
# matching, scopes
#
# Copyright 2026 Phoenix Systems
# Author: Adam Greloch
#
# SPDX-License-Identifier: BSD-3-Clause
#

import sys
from pathlib import Path

import pytest

import generate_sbom
from build_core.sbom_fragment import Kind
from generate_sbom import PhoenixProperty, SbomGenerator, collect_fragments
from sbom_helpers import (
    ELF_MAGIC,
    cdx_doc,
    fragment,
    generator_args,
    sha256,
    write,
    write_json,
)


def artifact(project: Path, relpath: str, content: bytes) -> Path:
    return write(project / "_build" / relpath, content)


def load(project: Path, fragments, **args) -> SbomGenerator:
    gen = SbomGenerator(generator_args(project, **args))
    gen.load(fragments)
    return gen


def bom_deps(bom) -> dict[str, list[str]]:
    return {
        d.ref.value: sorted(x.ref.value for x in d.dependencies)
        for d in bom.dependencies
    }


#
# dependency resolution
#


def test_deps_by_name_follow_static_linking(tmp_path):
    gen = load(
        tmp_path,
        [
            fragment(tmp_path, "app", Kind.BINARY, deps=["libfoo", "tool", "missing"]),
            fragment(tmp_path, "libfoo"),
            fragment(tmp_path, "tool", Kind.BINARY),
            fragment(tmp_path, "libphoenix"),
        ],
    )
    # binaries aren't linked into each other, libc is linked into every binary
    assert gen.components["app"].deps == {"libfoo", "libphoenix"}


def test_port_deps_by_name(tmp_path):
    gen = load(
        tmp_path,
        [
            fragment(tmp_path, "curl", Kind.PORT, deps=["zlib", "openssl"]),
            fragment(tmp_path, "zlib", Kind.PORT),
            fragment(tmp_path, "openssl", Kind.PORT),
        ],
    )
    assert gen.components["curl"].deps == {"zlib", "openssl"}


def test_libs_attributed_by_path(tmp_path):
    libz = artifact(tmp_path, "lib/libz.a", b"libz")
    gen = load(
        tmp_path,
        [
            fragment(
                tmp_path,
                "app",
                Kind.BINARY,
                libs=[libz, tmp_path / "_build/lib/libmissing.a"],
            ),
            fragment(tmp_path, "zlib", Kind.PORT, artifacts=[libz]),
        ],
    )
    assert gen.components["app"].deps == {"zlib"}
    assert gen.components["app"].unattributed_libs == {
        tmp_path / "_build/lib/libmissing.a"
    }


def test_missing_artifacts_warned(tmp_path, capsys):
    load(
        tmp_path,
        [
            fragment(
                tmp_path, "app", Kind.BINARY, artifacts=[tmp_path / "_build/prog/app"]
            )
        ],
    )
    assert "Components with none of their artifacts found" in capsys.readouterr().err


def test_duplicate_component(tmp_path, capsys):
    with pytest.raises(SystemExit):
        load(tmp_path, [fragment(tmp_path, "a"), fragment(tmp_path, "a")])
    assert "Duplicate component 'a'" in capsys.readouterr().err


def test_invalid_vendored_sboms_reported_together(tmp_path, capsys):
    with pytest.raises(SystemExit):
        load(
            tmp_path,
            [
                fragment(tmp_path, "a", extra_sbom=[tmp_path / "a.json"]),
                fragment(tmp_path, "b", extra_sbom=[tmp_path / "b.json"]),
            ],
        )
    err = capsys.readouterr().err
    assert "a: vendored SBOM" in err and "b: vendored SBOM" in err


@pytest.mark.parametrize(
    "doc, error",
    [
        (
            cdx_doc(
                [
                    {
                        "type": "file",
                        "name": "fw.bin",
                        "hashes": [{"alg": "SHA-256", "content": "ab" * 32}],
                    }
                ]
            ),
            "has no metadata.component",
        ),
        (
            cdx_doc(
                [{"type": "file", "name": "fw.bin"}],
                metadata_component={"type": "firmware", "name": "fw"},
            ),
            "has a SHA-256 hash",
        ),
    ],
)
def test_standalone_vendored_sbom_checks(tmp_path, capsys, doc, error):
    sbom = write_json(tmp_path / "fw/sbom.json", doc)
    with pytest.raises(SystemExit):
        load(tmp_path, [fragment(tmp_path, "fw", Kind.VENDORED, extra_sbom=[sbom])])
    assert error in capsys.readouterr().err


#
# image contents
#


def test_image_roots_by_hash(tmp_path, capsys):
    app = artifact(tmp_path, "prog.stripped/app", ELF_MAGIC + b"app")
    rootfs = tmp_path / "rootfs"
    write(rootfs / "bin/app", app.read_bytes())
    write(rootfs / "bin/stray", ELF_MAGIC + b"stray")
    write(rootfs / "etc/config", b"not an executable")
    gen = load(
        tmp_path,
        [fragment(tmp_path, "app", Kind.BINARY, artifacts=[app])],
        rootfs=rootfs,
    )

    assert gen.find_image_roots([]) == {"app"}
    assert gen.components["app"].occurrences == {"/bin/app": sha256(app.read_bytes())}
    err = capsys.readouterr().err
    assert "/bin/stray" in err and "/etc/config" not in err


def test_image_file_derived_from_artifact(tmp_path):
    elf = artifact(tmp_path, "prog/phoenix.elf", ELF_MAGIC + b"kernel")
    # e.g. kernel .bin converted from .elf - matched by its name next to the artifact
    binary = artifact(tmp_path, "prog/phoenix.bin", b"kernel image")
    manifest = write_json(
        tmp_path / "_boot/image-manifest.json",
        {
            "devices": [],
            "images": [
                {
                    "image": "_boot/flash.img",
                    "contents": [
                        {
                            "path": "_build/prog/phoenix.bin",
                            "sha256": sha256(binary.read_bytes()),
                        },
                    ],
                }
            ],
        },
    )
    gen = load(
        tmp_path,
        [fragment(tmp_path, "kernel", Kind.KERNEL, artifacts=[elf])],
        manifest=manifest,
    )
    assert gen.find_image_roots([]) == {"kernel"}
    assert list(gen.components["kernel"].occurrences) == ["flash.img:phoenix.bin"]


def test_partition_images_in_manifest(tmp_path):
    part = artifact(tmp_path, "rootfs.jffs2", b"partition")
    manifest = write_json(
        tmp_path / "_boot/image-manifest.json",
        {
            "devices": [
                {
                    "image": "_boot/nand.img",
                    "partitions": [
                        {
                            "image": "_build/rootfs.jffs2",
                            "sha256": sha256(part.read_bytes()),
                            "contents": None,
                        },
                        {"image": None},
                    ],
                }
            ],
            "images": [],
        },
    )
    gen = load(
        tmp_path,
        [fragment(tmp_path, "fs", Kind.BINARY, artifacts=[part])],
        manifest=manifest,
    )
    assert gen.find_image_roots([]) == {"fs"}
    assert list(gen.components["fs"].occurrences) == ["nand.img:rootfs.jffs2"]


def test_partition_images_without_disk_image(tmp_path):
    # flashed partition by partition - the device is named by its layout only
    part = artifact(tmp_path, "rootfs.jffs2", b"partition")
    manifest = write_json(
        tmp_path / "_boot/image-manifest.json",
        {
            "devices": [
                {
                    "name": "flash0",
                    "image": None,
                    "partitions": [
                        {
                            "image": "_build/rootfs.jffs2",
                            "sha256": sha256(part.read_bytes()),
                            "contents": None,
                        },
                        {"image": None},
                    ],
                }
            ],
            "images": [],
        },
    )
    gen = load(
        tmp_path,
        [fragment(tmp_path, "fs", Kind.BINARY, artifacts=[part])],
        manifest=manifest,
    )
    assert gen.find_image_roots([]) == {"fs"}
    assert list(gen.components["fs"].occurrences) == ["flash0:rootfs.jffs2"]


def test_outdated_image(tmp_path, capsys):
    app = artifact(tmp_path, "prog.stripped/app", ELF_MAGIC + b"app")
    rootfs = tmp_path / "rootfs"
    write(rootfs / "bin/app", app.read_bytes())
    # recorded when the image was built, the file changed since
    snapshot = write(tmp_path / "rootfs.sha256", f"{'cd' * 32}  ./bin/app\n")
    gen = load(
        tmp_path,
        [fragment(tmp_path, "app", Kind.BINARY, artifacts=[app])],
        rootfs=rootfs,
        rootfs_snapshot=snapshot,
    )
    with pytest.raises(SystemExit):
        gen.find_image_roots([])
    assert "rebuild the image first" in capsys.readouterr().err


def test_standalone_vendored_sbom_found_by_hash(tmp_path, capsys):
    blob = b"firmware blob"
    rootfs = tmp_path / "rootfs"
    write(rootfs / "lib/firmware/fw.bin", blob)
    sbom = write_json(
        tmp_path / "fw/sbom.json",
        cdx_doc(
            metadata_component={"type": "firmware", "name": "wifi-fw"},
            components=[
                {
                    "type": "file",
                    "name": "fw.bin",
                    "hashes": [{"alg": "SHA-256", "content": sha256(blob)}],
                },
                {
                    "type": "file",
                    "name": "fw-extra.bin",
                    "hashes": [{"alg": "SHA-256", "content": "cd" * 32}],
                },
            ],
        ),
    )
    gen = load(
        tmp_path,
        [fragment(tmp_path, "wifi-fw", Kind.VENDORED, extra_sbom=[sbom])],
        rootfs=rootfs,
    )
    assert gen.find_image_roots([]) == {"wifi-fw"}
    # the other file of the vendored SBOM is not in the image
    assert "wifi-fw: fw-extra.bin" in capsys.readouterr().err


#
# SBOM scopes
#


def scoped_project(project: Path):
    app = artifact(project, "prog.stripped/app", ELF_MAGIC + b"app")
    other = artifact(project, "prog.stripped/other", ELF_MAGIC + b"other")
    rootfs = project / "rootfs"
    write(rootfs / "bin/app", app.read_bytes())
    return rootfs, [
        fragment(
            project, "app", Kind.BINARY, artifacts=[app], deps=["libfoo"], license="MIT"
        ),
        fragment(project, "libfoo", deps=["libbar"], license="MIT"),
        fragment(project, "libbar", license="MIT"),
        fragment(project, "other", Kind.BINARY, artifacts=[other], license="MIT"),
    ]


def test_image_scope_includes_what_is_reachable_from_the_image(tmp_path):
    rootfs, frags = scoped_project(tmp_path)
    bom = load(tmp_path, frags, rootfs=rootfs).generate()
    assert sorted(c.name for c in bom.components) == ["app", "libbar", "libfoo"]
    deps = bom_deps(bom)
    assert (deps["firmware"], deps["app"], deps["libfoo"]) == (
        ["app"],
        ["libfoo"],
        ["libbar"],
    )


def test_build_scope_includes_everything(tmp_path):
    rootfs, frags = scoped_project(tmp_path)
    bom = load(tmp_path, frags, rootfs=rootfs, scope="build").generate()
    assert sorted(c.name for c in bom.components) == [
        "app",
        "libbar",
        "libfoo",
        "other",
    ]
    # top-level components are the ones no other component depends on
    assert bom_deps(bom)["firmware"] == ["app", "other"]


def test_license_not_declared(tmp_path, capsys):
    app = artifact(tmp_path, "prog.stripped/app", ELF_MAGIC + b"app")
    bom = load(
        tmp_path,
        [fragment(tmp_path, "app", Kind.BINARY, artifacts=[app])],
        scope="build",
    ).generate()
    (comp,) = bom.components
    assert not comp.licenses
    assert "License not declared" in capsys.readouterr().err


def test_license_not_declared_vendored_licenses_not_concluded(tmp_path, capsys):
    frag = vendored_lib(tmp_path, "", "MIT")
    assert concluded(tmp_path, frag) == []
    assert "License not declared" in capsys.readouterr().err


def vendored_lib(project: Path, license: str, *vendored_licenses: str):
    sbom = write_json(
        project / "src/lib/sbom.json",
        cdx_doc(
            [
                {"type": "library", "name": f"v{i}", "licenses": [{"expression": e}]}
                for i, e in enumerate(vendored_licenses)
            ]
        ),
    )
    return fragment(project, "lib", license=license, extra_sbom=[sbom])


def concluded(project: Path, frag) -> list[str]:
    bom = load(project, [frag], scope="build").generate()
    (comp,) = bom.components
    return [lic.value for lic in comp.licenses]


def test_license_includes_vendored_licenses(tmp_path):
    frag = vendored_lib(
        tmp_path,
        "BSD-3-Clause",
        "MIT OR Apache-2.0 WITH LLVM-exception",
        "BSD-3-Clause",
    )
    assert concluded(tmp_path, frag) == [
        "BSD-3-Clause AND (MIT OR Apache-2.0 WITH LLVM-exception)"
    ]


def test_license_none_takes_vendored_licenses_only(tmp_path):
    frag = vendored_lib(tmp_path, "NONE", "Apache-2.0")
    assert concluded(tmp_path, frag) == ["Apache-2.0"]


def test_license_none_without_vendored_licenses(tmp_path, capsys):
    with pytest.raises(SystemExit):
        concluded(tmp_path, vendored_lib(tmp_path, "NONE"))
    assert "lib: LICENSE is NONE, but no licenses" in capsys.readouterr().err


def test_vendored_license_not_spdx(tmp_path, capsys):
    sbom = write_json(
        tmp_path / "sbom.json",
        cdx_doc(
            [
                {
                    "type": "library",
                    "name": "v",
                    "licenses": [{"license": {"name": "EULA"}}],
                }
            ]
        ),
    )
    with pytest.raises(SystemExit):
        load(tmp_path, [fragment(tmp_path, "lib", license="MIT", extra_sbom=[sbom])])
    assert "lib: vendored SBOM" in capsys.readouterr().err


def test_local_sbom_metadata_component_ignored(tmp_path, capsys):
    sbom = write_json(
        tmp_path / "sbom.json",
        cdx_doc(
            [{"type": "library", "name": "v", "licenses": [{"expression": "MIT"}]}],
            metadata_component={"type": "library", "name": "lib"},
        ),
    )
    load(tmp_path, [fragment(tmp_path, "lib", license="MIT", extra_sbom=[sbom])])
    assert f"lib: metadata.component of {sbom} is ignored" in capsys.readouterr().err


def test_local_sbom_missing_source_location(tmp_path, capsys):
    sbom = write_json(
        tmp_path / "src/lib/sbom.json",
        cdx_doc([{"type": "library", "name": "v", "evidence": {"occurrences": [{"location": "gone.c"}]}}]),
    )
    load(tmp_path, [fragment(tmp_path, "lib", license="MIT", extra_sbom=[sbom])])
    assert "Vendored files listed in LOCAL_SBOM evidence.occurrences not found" in capsys.readouterr().err


def test_standalone_vendored_sbom_may_name_licenses(tmp_path):
    # b_sbom SBOMs are not combined with any LICENSE, their licenses are kept as they are
    sbom = write_json(
        tmp_path / "sbom.json",
        cdx_doc(
            [
                {
                    "type": "firmware",
                    "name": "fw.bin",
                    "licenses": [{"license": {"name": "Vendor EULA"}}],
                    "hashes": [{"alg": "SHA-256", "content": "ab" * 32}],
                }
            ],
            metadata_component={"type": "firmware", "name": "fw"},
        ),
    )
    load(tmp_path, [fragment(tmp_path, "fw", Kind.VENDORED, extra_sbom=[sbom])])


#
# fragments collection, arguments
#


def test_collect_fragments_skips_port_sources(tmp_path):
    fragment(tmp_path, "lib").dump(tmp_path)
    write(
        tmp_path / "_build/port-sources/zlib-1.3/upstream.sbom.json", "not a fragment"
    )
    frags = collect_fragments(
        tmp_path / "_build", tmp_path / "_build/port-sources", tmp_path
    )
    assert [f.name for f in frags] == ["lib"]


def test_collect_fragments_reports_all_invalid(tmp_path, capsys):
    write(tmp_path / "_build/a.sbom.json", "{")
    write_json(tmp_path / "_build/b.sbom.json", {"name": "b", "type": "exe"})
    with pytest.raises(SystemExit):
        collect_fragments(
            tmp_path / "_build", tmp_path / "_build/port-sources", tmp_path
        )
    err = capsys.readouterr().err
    assert "a.sbom.json is not valid JSON" in err and "'exe' is not a valid Kind" in err


@pytest.fixture
def build_env(tmp_path, monkeypatch):
    for var, path in (("PREFIX_BUILD", "_build"), ("PREFIX_BOOT", "_boot")):
        (tmp_path / path).mkdir()
        monkeypatch.setenv(var, str(tmp_path / path))
    monkeypatch.setenv("PREFIX_PORT_SOURCES", str(tmp_path / "_build/port-sources"))
    monkeypatch.setenv("PREFIX_PROJECT", str(tmp_path))
    monkeypatch.setenv("TARGET", "test-target")
    monkeypatch.setenv("PHOENIX_VER", "3.4.0")
    monkeypatch.setenv("SBOM_SCOPE", "build")
    monkeypatch.setenv("TARGET_FAMILY", "armv7a7")


def test_parse_args_properties(build_env, monkeypatch):
    monkeypatch.setattr(
        sys, "argv", ["generate_sbom.py", "-o", "out.json", "--property", "mmu=y"]
    )
    args = generate_sbom.parse_args()
    names = [
        generate_sbom.phoenix_property(k, v).name for k, v in args.properties.items()
    ]
    assert names == ["phoenix:family", "phoenix:mmu"]
    assert args.properties[PhoenixProperty.FAMILY] == "armv7a7"


def test_parse_args_rejects_reserved_property(build_env, monkeypatch):
    monkeypatch.setattr(
        sys, "argv", ["generate_sbom.py", "-o", "out.json", "--property", "target=x"]
    )
    with pytest.raises(SystemExit) as e:
        generate_sbom.parse_args()
    assert "--property 'target' is reserved" in str(e.value.code)


def test_parse_args_image_manifest(build_env, tmp_path, monkeypatch):
    # as exported by build.sh
    manifest = write_json(tmp_path / "_boot/image-manifest.json", {})
    monkeypatch.setattr(sys, "argv", ["generate_sbom.py", "-o", "out.json"])
    monkeypatch.delenv("IMAGE_BUILDER_MANIFEST", raising=False)
    assert generate_sbom.parse_args().manifest is None
    monkeypatch.setenv("IMAGE_BUILDER_MANIFEST", str(manifest))
    assert generate_sbom.parse_args().manifest == manifest
