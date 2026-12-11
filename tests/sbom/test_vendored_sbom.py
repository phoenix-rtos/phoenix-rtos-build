#
# Tests of vendored CycloneDX SBOMs (VendoredSbom in generate_sbom.py)
#
# Copyright 2026 Phoenix Systems
# Author: Adam Greloch
#
# SPDX-License-Identifier: BSD-3-Clause
#

import pytest

from build_core import sbom_utils
from generate_sbom import VendoredSbom, VendoredSbomError
from sbom_helpers import cdx_doc, write, write_json

FILE_SHA256 = "AB" * 32


@pytest.fixture
def vendored(tmp_path) -> VendoredSbom:
    doc = cdx_doc(
        metadata_component={"type": "library", "name": "top", "bom-ref": "top"},
        components=[
            {
                "type": "library",
                "name": "lib-a",
                "bom-ref": "a",
                "supplier": {"name": "A Inc"},
                "components": [
                    {
                        # no bom-ref - its name is used
                        "type": "file",
                        "name": "a.bin",
                        "supplier": {"name": "A Inc"},
                        "hashes": [{"alg": "SHA-256", "content": FILE_SHA256}],
                        "evidence": {"copyright": [{"text": "(c) A Inc"}]},
                    }
                ],
            },
            {"type": "library", "name": "lib-b", "bom-ref": "b"},
        ],
        dependencies=[
            {"ref": "a", "dependsOn": ["b", "ghost"]},
            {"ref": "top", "dependsOn": ["a"]},
        ],
    )
    return VendoredSbom(write_json(tmp_path / "sbom.json", doc), "owner")


def by_name(vendored: VendoredSbom, name: str):
    return next(
        c for c in sbom_utils.iter_components(vendored.components) if c.name == name
    )


def test_bom_refs_prefixed_with_owner(vendored):
    refs = {
        c.name: c.bom_ref.value for c in sbom_utils.iter_components(vendored.components)
    }
    assert refs == {"lib-a": "owner/a", "a.bin": "owner/a.bin", "lib-b": "owner/b"}


def test_metadata_component_kept(vendored):
    assert vendored.metadata.name == "top"


def test_missing_supplier_warned(tmp_path, capsys):
    VendoredSbom(
        write_json(
            tmp_path / "sbom.json", cdx_doc([{"type": "library", "name": "lib-b"}])
        ),
        "owner",
    )
    assert (
        "owner: vendored component 'lib-b' has no supplier" in capsys.readouterr().err
    )


def test_dependencies_rewritten(vendored):
    # refs outside of the components (metadata component, unknown ones) are dropped
    deps = [
        (d.ref.value, [x.ref.value for x in d.dependencies])
        for d in vendored.dependencies
    ]
    assert deps == [("owner/a", ["owner/b"])]


def test_hashes(vendored):
    assert vendored.hashes == {FILE_SHA256.lower(): "a.bin"}


def test_add_occurrences(vendored):
    vendored.add_occurrences({"/lib/a.bin": FILE_SHA256.lower(), "/other": "cd" * 32})
    lib_a, a_bin = by_name(vendored, "lib-a"), by_name(vendored, "a.bin")
    assert [o.location for o in a_bin.evidence.occurrences] == ["/lib/a.bin"]
    # other evidence is kept
    assert [c.text for c in a_bin.evidence.copyright] == ["(c) A Inc"]
    assert by_name(vendored, "lib-b").evidence is None
    # components are hashed by all of their fields: the parent's set has to be rebuilt after the change
    assert a_bin in lib_a.components


def test_rebuilt_sets_after_renaming(vendored):
    lib_a, a_bin = by_name(vendored, "lib-a"), by_name(vendored, "a.bin")
    assert a_bin in lib_a.components


@pytest.mark.parametrize(
    "content, error",
    [
        (None, "does not exist"),
        ("{", "is not valid JSON"),
        ('{"bomFormat": "SPDX"}', "is not a CycloneDX SBOM"),
        (
            '{"bomFormat": "CycloneDX", "specVersion": "9.9"}',
            "has unsupported specVersion '9.9'",
        ),
        (
            '{"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "components": [{"type": "library"}]}',
            "is invalid: 'name' is a required property (at $.components[0])",
        ),
    ],
)
def test_invalid(tmp_path, content, error):
    path = tmp_path / "sbom.json"
    if content is not None:
        write(path, content)
    with pytest.raises(VendoredSbomError) as e:
        VendoredSbom(path, "owner")
    assert str(e.value).startswith(f"owner: vendored SBOM {path} {error}")


def licensed(tmp_path, *licenses: list[dict]) -> VendoredSbom:
    doc = cdx_doc(
        [
            {"type": "library", "name": f"lib{i}", "licenses": lic}
            for i, lic in enumerate(licenses)
        ]
    )
    return VendoredSbom(write_json(tmp_path / "sbom.json", doc), "owner")


def test_license_expressions(tmp_path):
    vendored = licensed(
        tmp_path,
        [{"expression": "MIT OR Apache-2.0 WITH LLVM-exception"}],
        [{"license": {"id": "BSD-3-Clause"}}],
        [
            {
                "license": {
                    "name": "LicenseRef-Vendor-EULA",
                    "url": "https://example.com/eula",
                }
            }
        ],
        [{"license": {"id": "BSD-3-Clause"}}],
        [],
    )
    assert vendored.license_expressions() == [
        "MIT OR Apache-2.0 WITH LLVM-exception",
        "BSD-3-Clause",
        "LicenseRef-Vendor-EULA",
    ]


@pytest.mark.parametrize(
    "lic, error",
    [
        (
            {"license": {"name": "Vendor EULA"}},
            "'lib0': license 'Vendor EULA' is neither an SPDX expression nor named LicenseRef-<id>",
        ),
        (
            {"expression": "MIT AND ("},
            "'lib0': invalid license expression 'MIT AND ('",
        ),
        (
            {"expression": "MIT AND NotALicense"},
            "'lib0': invalid license expression 'MIT AND NotALicense': unknown license identifiers ['NotALicense']",
        ),
    ],
)
def test_license_expressions_unusable(tmp_path, lic, error):
    vendored = licensed(tmp_path, [lic])
    with pytest.raises(VendoredSbomError) as e:
        vendored.license_expressions()
    assert "has unusable licenses" in str(e.value) and error in str(e.value)


def test_resolve_source_locations(tmp_path):
    project = tmp_path / "project"
    write(project / "repo/lib/vendor/foo.c", "")
    (project / "repo/lib/vendor/bar").mkdir()
    doc = cdx_doc(
        [
            {
                "type": "library",
                "name": "foo",
                "evidence": {
                    "occurrences": [
                        {"location": "vendor/foo.c"},
                        {"location": "vendor/bar"},
                        {"location": "vendor/gone.c"},
                    ]
                },
            }
        ]
    )
    vendored = VendoredSbom(write_json(project / "repo/lib/sbom.json", doc), "lib")
    missing = vendored.resolve_source_locations(project)
    (foo,) = vendored.components
    assert sorted(o.location for o in foo.evidence.occurrences) == [
        "repo/lib/vendor/bar",
        "repo/lib/vendor/foo.c",
        "repo/lib/vendor/gone.c",
    ]
    assert missing == [f"lib: 'vendor/gone.c' of 'foo' ({project / 'repo/lib/sbom.json'})"]
