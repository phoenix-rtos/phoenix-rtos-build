#
# Tests of CycloneDX helpers (build_core/sbom_utils.py)
#
# Copyright 2026 Phoenix Systems
# Author: Adam Greloch
#
# SPDX-License-Identifier: BSD-3-Clause
#

import json

import pytest
from cyclonedx.model import HashAlgorithm, HashType
from cyclonedx.model.bom import Bom
from cyclonedx.model.bom_ref import BomRef
from cyclonedx.model.component import Component, ComponentType
from cyclonedx.model.dependency import Dependency
from cyclonedx.model.license import (
    DisjunctiveLicense,
    LicenseAcknowledgement,
    LicenseExpression,
)
from cyclonedx.schema import SchemaVersion

from build_core import sbom_utils
from sbom_helpers import cdx_doc, write


def test_concluded_licenses_expression():
    (lic,) = sbom_utils.concluded_licenses("MIT OR Apache-2.0", "c")
    assert isinstance(lic, LicenseExpression)
    assert (lic.value, lic.acknowledgement) == (
        "MIT OR Apache-2.0",
        LicenseAcknowledgement.CONCLUDED,
    )


def test_concluded_licenses_single_license_ref_embeds_text():
    (lic,) = sbom_utils.concluded_licenses("LicenseRef-Foo", "c", "license text")
    assert isinstance(lic, DisjunctiveLicense)
    assert (lic.name, lic.text.content) == ("LicenseRef-Foo", "license text")


def test_concluded_licenses_license_ref_in_expression_not_embedded(capsys):
    (lic,) = sbom_utils.concluded_licenses(
        "MIT AND LicenseRef-Foo", "c", "license text"
    )
    assert isinstance(lic, LicenseExpression)
    assert "is not embedded" in capsys.readouterr().err


def test_concluded_licenses_rejects_unknown_identifier(capsys):
    with pytest.raises(SystemExit):
        sbom_utils.concluded_licenses("NotALicense", "comp")
    assert (
        "comp: invalid SPDX license expression 'NotALicense'" in capsys.readouterr().err
    )


@pytest.mark.parametrize(
    "expressions, combined",
    [
        (["Apache-2.0"], "Apache-2.0"),
        (
            ["BSD-3-Clause", "MIT OR Apache-2.0 WITH LLVM-exception"],
            "BSD-3-Clause AND (MIT OR Apache-2.0 WITH LLVM-exception)",
        ),
        # nested conjunctions are flattened, duplicate terms dropped
        (
            [
                "BSD-3-Clause",
                "BSD-3-Clause AND BSD-2-Clause",
                "LicenseRef-Foo",
                "BSD-2-Clause",
            ],
            "BSD-3-Clause AND BSD-2-Clause AND LicenseRef-Foo",
        ),
    ],
)
def test_combine_licenses(expressions, combined):
    assert sbom_utils.combine_licenses(expressions) == combined


def test_license_expression_error():
    assert sbom_utils.license_expression_error("MIT AND LicenseRef-Foo") is None
    assert "NotALicense" in sbom_utils.license_expression_error("MIT OR NotALicense")


def test_sanitize_license_symbols(tmp_path):
    symbols = ["MIT", "GTDGmbH", "MIT AND (", "Apache-2.0 OR GPL-2.0-only"]
    # non-SPDX identifiers become LicenseRef-s, unparsable expressions (REUSE garbage) are dropped
    assert list(sbom_utils.sanitize_license_symbols(symbols, tmp_path)) == [
        "MIT",
        "LicenseRef-GTDGmbH",
        "Apache-2.0 OR GPL-2.0-only",
    ]


def test_run_reuse_on_directory(tmp_path):
    write(
        tmp_path / "a.c",
        "/*\n * SPDX-FileCopyrightText: 2024 Example Corp\n * SPDX-License-Identifier: MIT\n */\n",
    )
    write(
        tmp_path / "b.py",
        "# SPDX-FileCopyrightText: 2023 Other Inc\n# SPDX-License-Identifier: GTDGmbH\n",
    )
    assert sbom_utils.run_reuse_on_directory(tmp_path) == (
        [
            "SPDX-FileCopyrightText: 2023 Other Inc",
            "SPDX-FileCopyrightText: 2024 Example Corp",
        ],
        "(LicenseRef-GTDGmbH) AND (MIT)",
    )


def test_run_reuse_on_missing_directory(tmp_path):
    with pytest.raises(FileNotFoundError):
        sbom_utils.run_reuse_on_directory(tmp_path / "missing")


@pytest.mark.parametrize(
    "notice",
    [
        # Character table from busybox docs/unicode_full-bmp.txt.
        "\u00a9 \u00aa\u00ab\u00ac\u00ad\u00ae\u00af\u00b0\u00c0\u00c1\u00df",
        # Fragments of sed scripts in configure.
        "Copyright /",
        "Copyright /!{",
        "Copyright .* The Acme Project Authors/;",
        "Copyright )\\(c\\)/&copy;/g;",
        # A make variable instead of the notice.
        "Copyright (C) $(ACME_COPYRIGHT_STR)",
        # Unfilled license templates.
        "Copyright (C) <year>  <name of author>",
        "Copyright (C) year  name of author",
        "Copyright (C) [YEAR] by [YOUR NAME] <YOUR EMAIL>",
        "Copyright [yyyy] [name of copyright owner]",
        # Markers alone, with no year or name.
        "Copyright",
        "(c)",
    ],
)
def test_sanitize_copyrights_drops(notice):
    assert sbom_utils.sanitize_copyrights([notice]) == []


@pytest.mark.parametrize(
    "notice",
    [
        "Copyright (c) Acme Corp",
        "Copyright 2008 Initech Inc.",
        # An Apache license template filled in without removing the brackets.
        "Copyright [2019] [Globex Corporation]",
        "\u00a9 2020 \u5f20\u4e09",
        "SPDX-FileCopyrightText: 2024 Example Corp",
    ],
)
def test_sanitize_copyrights_keeps(notice):
    assert sbom_utils.sanitize_copyrights([notice]) == [notice]


def test_sanitize_copyrights_trims_string_literals():
    notices = ['Copyright (C) 2002 Hooli Ltd.\\n";', '\u00a9 2001-2006 Umbrella Corp.\\n");']
    assert sbom_utils.sanitize_copyrights(notices) == [
        "Copyright (C) 2002 Hooli Ltd.",
        "\u00a9 2001-2006 Umbrella Corp.",
    ]


def test_component_sha256():
    def component(*hashes: HashType) -> Component:
        return Component(name="a", hashes=hashes)

    assert (
        sbom_utils.component_sha256(
            component(HashType(alg=HashAlgorithm.SHA_256, content="AB" * 32))
        )
        == "ab" * 32
    )
    assert (
        sbom_utils.component_sha256(
            component(HashType(alg=HashAlgorithm.MD5, content="ab" * 16))
        )
        is None
    )
    assert sbom_utils.component_sha256(component()) is None


def test_file_component(tmp_path):
    comp = sbom_utils.file_component(tmp_path / "app.elf", "ab" * 32, "app#app.elf")
    assert (comp.type, comp.name, comp.bom_ref.value) == (
        ComponentType.FILE,
        "app.elf",
        "app#app.elf",
    )
    assert sbom_utils.component_sha256(comp) == "ab" * 32


def test_iter_components_yields_parents_first():
    child = Component(name="child", components=[Component(name="grandchild")])
    top = [Component(name="a", components=[child]), Component(name="b")]
    assert [c.name for c in sbom_utils.iter_components(top)] == [
        "a",
        "child",
        "grandchild",
        "b",
    ]


def test_validation_error():
    valid = json.dumps(cdx_doc([{"type": "library", "name": "a"}]))
    invalid = json.dumps(cdx_doc([{"type": "library", "version": "1"}]))
    assert sbom_utils.validation_error(valid, SchemaVersion.V1_6) is None
    error = sbom_utils.validation_error(invalid, SchemaVersion.V1_6)
    assert error == "'name' is a required property (at $.components[0])"


def test_write_valid_bom(tmp_path):
    out = tmp_path / "out.cdx.json"
    sbom_utils.write_valid_bom_or_exit(
        Bom(components=[Component(name="a", bom_ref="a")]), out
    )
    data = json.loads(out.read_text())
    assert (data["specVersion"], [c["name"] for c in data["components"]]) == (
        "1.6",
        ["a"],
    )


def test_write_rejects_dependency_on_unknown_component(tmp_path, capsys):
    out = tmp_path / "out.cdx.json"
    bom = Bom(
        components=[Component(name="a", bom_ref="a")],
        dependencies=[
            Dependency(ref=BomRef("a"), dependencies=[Dependency(ref=BomRef("ghost"))])
        ],
    )
    with pytest.raises(SystemExit):
        sbom_utils.write_valid_bom_or_exit(bom, out)
    assert "dependencies on unknown components" in capsys.readouterr().err
    assert not out.exists()
