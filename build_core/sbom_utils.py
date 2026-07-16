#
# Python build core
#
# CycloneDX SBOM common utils
#
# Copyright 2026 Phoenix Systems
# Author: Adam Greloch
#
# SPDX-License-Identifier: BSD-3-Clause
#

import hashlib
import os
import re
from collections.abc import Iterable, Iterator
from functools import cache
from pathlib import Path

from cyclonedx.exception.model import UnknownComponentDependencyException
from cyclonedx.model import AttachedText, HashAlgorithm, HashType, XsUri
from cyclonedx.model.bom import Bom
from cyclonedx.model.component import Component, ComponentType
from cyclonedx.model.contact import OrganizationalEntity
from cyclonedx.model.license import DisjunctiveLicense, License, LicenseAcknowledgement, LicenseExpression
from cyclonedx.output import make_outputter
from cyclonedx.schema import OutputFormat, SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator

from license_expression import ExpressionError, combine_expressions, get_spdx_licensing

from reuse.project import Project

from build_core import die
from build_core.logger import logger


SCHEMA_VERSION = SchemaVersion.V1_6


def vendor() -> OrganizationalEntity:
    return OrganizationalEntity(name=os.environ["VENDOR_NAME"], urls=[XsUri(os.environ["VENDOR_URL"])])


spdx_licensing = get_spdx_licensing()


@cache
def sha256_file(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def sha256_hash(sha256: str) -> HashType:
    return HashType(alg=HashAlgorithm.SHA_256, content=sha256)


def iter_components(components: Iterable[Component]) -> Iterator[Component]:
    """Yields components along with their nested components, parents first"""
    for component in components:
        yield component
        yield from iter_components(component.components)


def component_sha256(component: Component) -> str | None:
    return next((h.content.lower() for h in component.hashes if h.alg == HashAlgorithm.SHA_256), None)


def file_component(path: Path, sha256: str, bom_ref: str) -> Component:
    return Component(type=ComponentType.FILE, bom_ref=bom_ref, name=path.name, hashes=[sha256_hash(sha256)])


def license_expression_error(expression: str) -> str | None:
    """Why the SPDX license expression is invalid, None if it is valid"""
    info = spdx_licensing.validate(expression)
    unknown = [s for s in info.invalid_symbols if not s.startswith("LicenseRef-")]
    if unknown:
        return f"unknown license identifiers {unknown}"
    if info.errors and not info.invalid_symbols:
        return "; ".join(info.errors)
    return None


def combine_licenses(expressions: Iterable[str]) -> str:
    """Conjunction of SPDX license expressions, with duplicate terms removed"""
    terms = []
    for expression in expressions:
        parsed = spdx_licensing.parse(expression)
        for term in parsed.args if isinstance(parsed, spdx_licensing.AND) else (parsed,):
            if term not in terms:
                terms.append(term)
    return str(combine_expressions(terms, licensing=spdx_licensing))


def concluded_licenses(expression: str, owner: str, license_text: str | None = None) -> list[License]:
    """Converts human-declared SPDX license expression into CycloneDX
    licenses. A single LicenseRef is emitted with its text, if available"""
    error = license_expression_error(expression)
    if error:
        die(f"{owner}: invalid SPDX license expression '{expression}':", error)
    info = spdx_licensing.validate(expression)

    if info.invalid_symbols and license_text:
        if expression.strip() == info.invalid_symbols[0]:
            return [
                DisjunctiveLicense(
                    name=info.invalid_symbols[0],
                    text=AttachedText(content=license_text, content_type="text/plain"),
                    acknowledgement=LicenseAcknowledgement.CONCLUDED,
                )
            ]
        logger.warning(f"{owner}: license text of LicenseRef in compound expression '{expression}' is not embedded")

    return [LicenseExpression(expression, acknowledgement=LicenseAcknowledgement.CONCLUDED)]


def sanitize_license_symbols(symbols: list[str], directory_path: Path) -> Iterable[str]:
    """Workaround sanitizer for broken spdx_licensing.validate() (as of
    license_expression 30.4.4). Non-SPDX identifiers (e.g. ones defined by
    vendored code, like LibmCS' "GTDGmbH") are turned into LicenseRef-s,
    expressions still invalid after that are dropped"""
    for symb in symbols:
        try:
            _ = spdx_licensing.parse(symb)
        except ExpressionError:
            continue
        unknown = [s for s in spdx_licensing.validate(symb).invalid_symbols if not s.startswith("LicenseRef-")]
        if unknown:
            for s in unknown:
                symb = re.sub(rf"(?<![\w.-]){re.escape(s)}(?![\w.-])", f"LicenseRef-{s}", symb)
            if any(not s.startswith("LicenseRef-") for s in spdx_licensing.validate(symb).invalid_symbols):
                logger.warning(f"{directory_path}: ignoring invalid license expression '{symb}'")
                continue
            logger.info(f"{directory_path}: non-SPDX license identifier(s) {unknown} recorded as LicenseRef-...")
        yield symb


# Matches the placeholders of unfilled license templates,
# such as "<year> <name of author>" in the GPL's "How to Apply These Terms".
_COPYRIGHT_PLACEHOLDER = re.compile(
    r"[<\[{](year|yyyy|name of (the )?(author|copyright owner)|your name)[>\]}]|\byear\s+name of author\b",
    re.IGNORECASE,
)
# Matches the end of a C string literal that holds a notice, such as the `\n");`
# in printf("Copyright (C) 2002 Foo <foo@bar.org>\n");
_STRING_LITERAL_END = re.compile(r'(\\n)?"\s*\)?\s*;?\s*$')


def sanitize_copyrights(notices: Iterable[str]) -> list[str]:
    """Removes false positives from the copyright notices reported by reuse
    (such as "©" in plain text, bare "Copyright" word occurrences, or license
    placeholders)"""
    sanitized = set()
    for notice in notices:
        notice = _STRING_LITERAL_END.sub("", notice).strip()
        # Strip the leading "Copyright", "(c)", "©" and "SPDX-FileCopyrightText:" markers.
        text = re.sub(r"^(SPDX-(File|Snippet)CopyrightText:|Copyright|\([Cc]\)|©|\s)*", "", notice)
        # Skip notices with no year or name left, and code such as "Copyright
        # /!{" or "Copyright .* The Authors/;".
        if not re.search(r"[A-Za-z0-9]{2}", text) or re.match(r"[/.)$*\\;,!|^]", text):
            continue
        if _COPYRIGHT_PLACEHOLDER.search(text):
            continue
        sanitized.add(notice)
    return sorted(sanitized)


@cache
def run_reuse_on_directory(directory_path: Path) -> tuple[list[str], str]:
    """Runs reuse tool on given path. Returns a pair: copyright notices and
    detected licenses SPDX expression (empty if none found)"""
    if not os.path.isdir(directory_path):
        raise FileNotFoundError(directory_path)

    project = Project(directory_path)
    unique_copyrights: set[str] = set()
    unique_licenses: set[str] = set()

    for filepath in project.all_files():
        try:
            for reuse_info in project.reuse_info_of(filepath):
                unique_copyrights.update(map(str, reuse_info.copyright_notices))
                unique_licenses.update(map(str, reuse_info.spdx_expressions))
        except Exception as e:
            logger.warning(f"Could not parse {filepath}: {e}")

    # As of reuse 6.2.0, the regex in reuse.extract.reuse_info_of_file() may
    # capture garbage at the end of the expressions, so we need to sanitize on
    # our own
    sanitized_sorted = sorted(sanitize_license_symbols(list(unique_licenses), directory_path))
    licenses_expr = " AND ".join([f"({lic})" for lic in sanitized_sorted])

    return sanitize_copyrights(unique_copyrights), licenses_expr


def validation_error(serialized: str, schema_version: SchemaVersion) -> str | None:
    """Validates CycloneDX JSON against its schema, returns the first error (with its location) if invalid"""
    error = JsonStrictValidator(schema_version).validate_str(serialized)
    return f"{error.data.message} (at {error.data.json_path})" if error else None


def write_valid_bom_or_exit(bom: Bom, output_path: Path) -> None:
    try:
        serialized = make_outputter(bom, OutputFormat.JSON, SCHEMA_VERSION).output_as_string(indent=2)
    except UnknownComponentDependencyException as e:
        die("Generated SBOM has dependencies on unknown components:", e)

    error = validation_error(serialized, SCHEMA_VERSION)
    if error:
        die("Generated SBOM is invalid:", error)

    output_path.write_text(serialized + "\n", encoding="utf-8")
    logger.info(f"CycloneDX SBOM saved to {output_path.absolute()}")
