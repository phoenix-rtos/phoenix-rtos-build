#!/usr/bin/env python3
#
# CycloneDX SBOM generator
#
# Collects *.sbom.json fragments emitted by the build system (Makefile
# components and ports), determines which components end up in the firmware
# image and emits a CycloneDX SBOM describing the image.
#
# Copyright 2026 Phoenix Systems
# Author: Adam Greloch
#
# SPDX-License-Identifier: BSD-3-Clause
#

import argparse
import json
import os
import re
import sys
import uuid
from collections import deque
from dataclasses import dataclass, field
from functools import cached_property
from datetime import datetime, timezone
from enum import Enum
from itertools import chain
from pathlib import Path

from cyclonedx.model import (
    BomRef,
    Copyright,
    ExternalReference,
    ExternalReferenceType,
    Property,
    XsUri,
)
from cyclonedx.model.bom import Bom, BomMetaData
from cyclonedx.model.component import Component as CdxComponent, ComponentType
from cyclonedx.model.component_evidence import ComponentEvidence, Occurrence
from cyclonedx.model.contact import OrganizationalContact, OrganizationalEntity
from cyclonedx.model.dependency import Dependency
from cyclonedx.model.license import (
    DisjunctiveLicense,
    LicenseAcknowledgement,
    LicenseExpression,
)
from cyclonedx.model.lifecycle import LifecyclePhase, PredefinedLifecycle
from cyclonedx.model.tool import ToolRepository
from cyclonedx.schema import SchemaVersion
from packageurl import PackageURL

from build_core.logger import logger, LogLevel
from build_core import die, sbom_utils
from build_core.sbom_fragment import Fragment, FragmentError, Kind, SourceKind

LIBC_NAME = "libphoenix"
FIRMWARE_REF = "firmware"
NO_OWN_LICENSE = "NONE"
LICENSE_REF = re.compile(r"LicenseRef-[A-Za-z0-9.-]+")


STATICALLY_LINKED_KINDS = (Kind.STATIC_LIB, Kind.PORT)


SOURCE_KIND_TO_CDX = {
    SourceKind.TARBALL: ExternalReferenceType.DISTRIBUTION,
    SourceKind.GIT: ExternalReferenceType.SCM,
}


class PhoenixProperty(str, Enum):
    """Names of the custom CycloneDX properties (phoenix:<name>) for SBOM consumers"""

    # component
    SOURCE = "source"  # source directory, relative to the project root
    REPOSITORY = "repository"  # git repository containing the source directory, relative to the project root
    # firmware
    OS_VERSION = "os-version"  # Phoenix-RTOS version
    # SBOM metadata
    TARGET = "target"  # TARGET the firmware was built for
    SBOM_SCOPE = "sbom-scope"  # "image" (components in the image) or "build" (all components built)
    FAMILY = "family"  # TARGET_FAMILY
    SUBFAMILY = "subfamily"  # TARGET_SUBFAMILY
    PROJECT = "project"  # TARGET_PROJECT
    PRODUCT = "product"  # SBOM_PRODUCT


def phoenix_property(name: PhoenixProperty | str, value: str) -> Property:
    """Custom property in the "phoenix:" namespace (free-form names come from --property)"""
    key = name.value if isinstance(name, PhoenixProperty) else name
    return Property(name=f"phoenix:{key}", value=value)


KIND_TO_CDX = {
    Kind.BINARY: ComponentType.APPLICATION,
    Kind.STATIC_LIB: ComponentType.LIBRARY,
    Kind.KERNEL: ComponentType.OPERATING_SYSTEM,
    Kind.BOOTLOADER: ComponentType.FIRMWARE,
}


class VendoredSbomError(Exception):
    """Invalid vendored SBOM"""


class VendoredSbom:
    """CycloneDX SBOM of third-party code shipped with a component (LOCAL_SBOM, b_sbom)."""

    def __init__(self, path: Path, owner_ref: str) -> None:
        if not path.is_file():
            raise VendoredSbomError(f"{owner_ref}: vendored SBOM {path} does not exist")
        text = path.read_text(encoding="utf-8")
        try:
            data = json.loads(text)
        except json.JSONDecodeError as e:
            raise VendoredSbomError(
                f"{owner_ref}: vendored SBOM {path} is not valid JSON: {e}"
            )
        if not isinstance(data, dict) or data.get("bomFormat") != "CycloneDX":
            raise VendoredSbomError(
                f"{owner_ref}: vendored SBOM {path} is not a CycloneDX SBOM"
            )
        try:
            schema_version = SchemaVersion.from_version(data.get("specVersion", ""))
        except ValueError:
            raise VendoredSbomError(
                f"{owner_ref}: vendored SBOM {path} has unsupported specVersion '{data.get('specVersion')}'"
            )
        error = sbom_utils.validation_error(text, schema_version)
        if error:
            raise VendoredSbomError(
                f"{owner_ref}: vendored SBOM {path} is invalid: {error}"
            )
        bom = Bom.from_json(data)

        self.path = path
        self.owner_ref = owner_ref
        self.metadata: CdxComponent | None = bom.metadata.component
        self.components: list[CdxComponent] = list(bom.components)

        refs: dict[str, str] = {}
        for sub in sbom_utils.iter_components(self.components):
            old_ref = sub.bom_ref.value or sub.name
            # prefix bom-refs of its components with the owner's bom-ref, so that
            # they stay unique in the final SBOM
            refs[old_ref] = sub.bom_ref.value = f"{owner_ref}/{old_ref}"
            if sub.supplier is None:
                logger.warning(
                    f"{owner_ref}: vendored component '{sub.name}' has no supplier"
                )
        self._rebuild_component_sets()

        # dependencies refer to components by bom-ref value, rewrite them to the prefixed ones
        self.dependencies = [
            Dependency(
                ref=BomRef(refs[dep.ref.value]),
                dependencies=[
                    Dependency(ref=BomRef(refs[d.ref.value]))
                    for d in dep.dependencies
                    if d.ref.value in refs
                ],
            )
            for dep in bom.dependencies
            if dep.ref.value in refs
        ]

    def _rebuild_component_sets(self) -> None:
        # Nested components are kept in sorted sets keyed by all of their
        # fields, so they have to be rebuilt after the components are modified
        # (children first)
        for sub in reversed(list(sbom_utils.iter_components(self.components))):
            sub.components = list(sub.components)

    def license_expressions(self) -> list[str]:
        """SPDX expressions of the licenses of the vendored components (LOCAL_SBOM)"""
        expressions: list[str] = []
        errors: list[str] = []
        for sub in sbom_utils.iter_components(self.components):
            for lic in sub.licenses:
                if isinstance(lic, LicenseExpression):
                    expression = lic.value
                elif isinstance(lic, DisjunctiveLicense) and lic.id:
                    expression = lic.id
                elif isinstance(lic, DisjunctiveLicense) and LICENSE_REF.fullmatch(
                    lic.name or ""
                ):
                    expression = lic.name
                else:
                    errors.append(
                        f"'{sub.name}': license '{lic.name}' is neither an SPDX expression nor named LicenseRef-<id>"
                    )
                    continue
                error = sbom_utils.license_expression_error(expression)
                if error:
                    errors.append(
                        f"'{sub.name}': invalid license expression '{expression}': {error}"
                    )
                elif expression not in expressions:
                    expressions.append(expression)
        if errors:
            raise VendoredSbomError(
                f"{self.owner_ref}: vendored SBOM {self.path} has unusable licenses:"
                + "".join(f"\n   - {e}" for e in errors)
            )
        return expressions

    @cached_property
    def hashes(self) -> dict[str, str]:
        """SHA-256 -> name of the components with a provided sha"""
        return {
            sha256: sub.name
            for sub in sbom_utils.iter_components(self.components)
            if (sha256 := sbom_utils.component_sha256(sub))
        }

    def resolve_source_locations(self, project: Path) -> list[str]:
        """Rewrites evidence.occurrences locations of the vendored components
        (LOCAL_SBOM: the vendored files, relative to the SBOM) to paths relative
        to the project root. Returns the locations that don't exist."""
        missing: list[str] = []
        for sub in sbom_utils.iter_components(self.components):
            if sub.evidence is None or not sub.evidence.occurrences:
                continue
            occurrences = list(sub.evidence.occurrences)
            for occ in occurrences:
                path = (self.path.parent / occ.location).resolve()
                if not path.exists():
                    missing.append(
                        f"{self.owner_ref}: '{occ.location}' of '{sub.name}' ({self.path})"
                    )
                if path.is_relative_to(project):
                    occ.location = str(path.relative_to(project))
            # occurrences are kept in a set sorted by their fields, rebuild it
            sub.evidence.occurrences = occurrences
        self._rebuild_component_sets()
        return missing

    def add_occurrences(self, occurrences: dict[str, str]) -> None:
        """Records image locations (location -> SHA-256) as evidence of the matching components"""
        for sub in sbom_utils.iter_components(self.components):
            sha256 = sbom_utils.component_sha256(sub)
            locations = (
                sorted(loc for loc, s in occurrences.items() if s == sha256)
                if sha256
                else []
            )
            if locations:
                if sub.evidence is None:
                    sub.evidence = ComponentEvidence()
                sub.evidence.occurrences = [
                    Occurrence(location=loc) for loc in locations
                ]
        self._rebuild_component_sets()


@dataclass
class Component:
    frag: Fragment
    version: str
    artifact_paths: dict[str, Path]
    dep_names: set[str]
    dep_lib_paths: set[Path]
    vendored: list[VendoredSbom] = field(default_factory=list)
    vendored_licenses: list[str] = field(default_factory=list)
    deps: set[str] = field(default_factory=set)
    unattributed_libs: set[Path] = field(default_factory=set)
    occurrences: dict[str, str] = field(default_factory=dict)

    @property
    def name(self) -> str:
        return self.frag.name

    @property
    def kind(self) -> Kind:
        return self.frag.type

    @property
    def bom_ref(self) -> str:
        return self.name

    @property
    def cdx_type(self) -> ComponentType:
        if self.kind == Kind.PORT:
            return (
                ComponentType.LIBRARY
                if all(p.suffix == ".a" for p in self.artifact_paths.values())
                else ComponentType.APPLICATION
            )
        return KIND_TO_CDX[self.kind]

    @property
    def vendored_hashes(self) -> dict[str, str]:
        """Files identifying a standalone vendored SBOM (b_sbom) in the image"""
        return self.vendored[0].hashes if self.kind == Kind.VENDORED else {}


def collect_fragments(
    build_dir: Path, port_sources_dir: Path, project: Path
) -> list[Fragment]:
    fragments: list[Fragment] = []
    errors: list[str] = []
    for path in sorted(build_dir.rglob("*.sbom.json")):
        if path.is_relative_to(port_sources_dir):
            # don't pick up files that may come with port sources
            continue
        try:
            fragments.append(Fragment.load(path, project))
        except FragmentError as e:
            errors.append(str(e))
    if errors:
        die(
            "Invalid SBOM fragments (stale ones from an older build? rebuild):",
            "".join(f"\n * {e}" for e in errors),
        )
    return fragments


def fragment_to_component(frag: Fragment, phoenix_version: str) -> Component:
    # the same file may be installed in several places (e.g. prog.stripped and rootfs)
    artifacts: dict[str, Path] = {}
    for artifact in frag.artifacts:
        if artifact.is_file():
            artifacts.setdefault(sbom_utils.sha256_file(artifact), artifact)

    dep_names = set(frag.deps)
    if frag.type == Kind.BINARY:
        dep_names.add(LIBC_NAME)

    comp = Component(
        frag=frag,
        version=frag.version or phoenix_version,
        artifact_paths=artifacts,
        dep_names=dep_names,
        dep_lib_paths=set(frag.libs),
    )
    comp.vendored = [VendoredSbom(p, comp.bom_ref) for p in frag.extra_sbom]

    if comp.kind != Kind.VENDORED:
        for vendored in comp.vendored:
            if vendored.metadata is not None:
                logger.warning(
                    f"{comp.name}: metadata.component of {vendored.path} is ignored, the component is described"
                    " by its Makefile (LOCAL_SBOM should list only the vendored components)"
                )
        comp.vendored_licenses = [
            expression
            for vendored in comp.vendored
            for expression in vendored.license_expressions()
        ]
    else:
        if comp.vendored[0].metadata is None:
            raise VendoredSbomError(
                f"{comp.name}: vendored SBOM {comp.vendored[0].path} has no metadata.component"
            )
        if not comp.vendored_hashes:
            raise VendoredSbomError(
                f"{comp.name}: no component of {comp.vendored[0].path} has a SHA-256 hash"
            )

    return comp


def iter_manifest_files(manifest: dict, project: Path):
    """Yields (location, path, sha256) of files put into the images described by
    the image_builder.py manifest"""

    def contents(image: str, entries: list[dict] | None):
        for content in entries or []:
            path = project / content["path"]
            yield f"{Path(image).name}:{path.name}", path, content["sha256"]

    for device in manifest["devices"]:
        for part in device["partitions"]:
            if part["image"] is None:
                continue
            part_name = Path(part["image"]).name
            # no disk image if the device is flashed partition by partition
            if device["image"] is not None:
                location = f"{Path(device['image']).name}:{part_name}"
            else:
                location = f"{device['name']}:{part_name}"
            yield location, project / part["image"], part["sha256"]
            yield from contents(part["image"], part["contents"])

    for image in manifest["images"]:
        yield from contents(image["image"], image["contents"])


def iter_image_files(
    rootfs: Path | None,
    rootfs_snapshot: Path | None,
    manifest: Path | None,
    project: Path,
):
    """Yields (location, path, sha256) of files put into the image. The hash is
    the one recorded when the image was built (None if not recorded)"""
    if rootfs and rootfs_snapshot:
        for line in rootfs_snapshot.read_text(encoding="utf-8").splitlines():
            sha256, _, relpath = line.partition("  ")
            location = "/" + relpath.removeprefix("./")
            yield location, rootfs / relpath, sha256
    elif rootfs:
        for path in sorted(rootfs.rglob("*")):
            if path.is_file() and not path.is_symlink():
                yield "/" + str(path.relative_to(rootfs)), path, None

    if manifest:
        yield from iter_manifest_files(
            json.loads(manifest.read_text(encoding="utf-8")), project
        )


def is_elf(path: Path) -> bool:
    with path.open("rb") as f:
        return f.read(4) == b"\x7fELF"


class SbomGenerator:
    def __init__(self, args: argparse.Namespace) -> None:
        self.args = args
        self.components: dict[str, Component] = {}
        self.by_hash: dict[str, Component] = {}
        self.by_path: dict[Path, Component] = {}

    def load(self, fragments: list[Fragment]) -> None:
        project = self.args.project_dir.resolve()
        missing: list[str] = []
        errors: list[str] = []
        for frag in fragments:
            try:
                comp = fragment_to_component(frag, self.args.phoenix_version)
            except VendoredSbomError as e:
                errors.append(str(e))
                continue
            if frag.artifacts and not comp.artifact_paths:
                missing.append(f"{comp.name}: {frag.artifacts[0]}")
            if comp.name in self.components:
                other = self.components[comp.name].frag.path
                die(
                    f"Duplicate component '{comp.name}': {frag.path} and {other}",
                    "(stale fragment? try a clean build)",
                )
            self.components[comp.name] = comp
            for sha256, artifact in comp.artifact_paths.items():
                self.by_hash[sha256] = comp
                self.by_path[artifact.resolve()] = comp
            for sha256 in comp.vendored_hashes:
                self.by_hash[sha256] = comp

        if errors:
            die("Invalid vendored SBOMs:", "".join(f"\n * {e}" for e in errors))

        # standalone SBOMs (b_sbom) get image locations instead in find_image_roots()
        missing_sources = [
            loc
            for comp in self.components.values()
            if comp.kind != Kind.VENDORED
            for vendored in comp.vendored
            for loc in vendored.resolve_source_locations(project)
        ]
        if missing_sources:
            logger.warning(
                "Vendored files listed in LOCAL_SBOM evidence.occurrences not found (SBOM out of date?):",
                "".join(f"\n * {m}" for m in missing_sources),
            )

        for comp in self.components.values():
            for name in comp.dep_names:
                dep = self.components.get(name)
                if (
                    dep is not None
                    and dep is not comp
                    and (comp.kind == Kind.PORT or dep.kind in STATICALLY_LINKED_KINDS)
                ):
                    comp.deps.add(name)
            for lib_path in comp.dep_lib_paths:
                dep = self.by_path.get(lib_path.resolve())
                if dep is not None:
                    comp.deps.add(dep.name)
                else:
                    comp.unattributed_libs.add(lib_path)

        if missing:
            logger.warning(
                f"Components with none of their artifacts found (not built? fragments from another project dir?"
                f" project dir: {project}):",
                "".join(f"\n * {m}" for m in missing),
            )

    def find_image_roots(self, image_files: list[Path]) -> set[str]:
        roots: set[str] = set()
        unmatched: list[str] = []
        outdated: list[str] = []

        image_contents = chain(
            iter_image_files(
                self.args.rootfs,
                self.args.rootfs_snapshot,
                self.args.manifest,
                self.args.project_dir.resolve(),
            ),
            ((path.name, path, None) for path in image_files),
        )
        for location, path, recorded in image_contents:
            current = sbom_utils.sha256_file(path) if path.is_file() else None
            if recorded and current and recorded != current:
                outdated.append(location)
                continue
            sha256 = recorded or current or ""
            comp = self.by_hash.get(sha256)
            if comp is None and ":" in location:
                # files derived from an artifact (e.g. kernel .bin from .elf)
                comp = next(
                    (
                        c
                        for a, c in self.by_path.items()
                        if a.parent == path.resolve().parent and a.stem == path.stem
                    ),
                    None,
                )
            if comp is not None:
                comp.occurrences[location] = sha256
                roots.add(comp.name)
            elif current and is_elf(path):
                unmatched.append(location)

        if unmatched:
            logger.warning(
                "Executables in the image not matching any SBOM component:",
                "".join(f"\n * {u}" for u in unmatched),
            )

        not_found = [
            f"{comp.name}: {name} ({comp.vendored[0].path})"
            for comp in self.components.values()
            for sha256, name in comp.vendored_hashes.items()
            if sha256 not in comp.occurrences.values()
        ]
        if not_found:
            logger.warning(
                "Vendored SBOM components not found in the image by their SHA-256 (file changed without updating"
                " the SBOM? stale fragment?):",
                "".join(f"\n * {n}" for n in not_found),
            )

        if outdated:
            die(
                "Files changed since the image was built, rebuild the image first:",
                "".join(f"\n * {o}" for o in outdated),
            )

        return roots

    def component_to_cdx(
        self, comp: Component, undeclared_licenses: list[str]
    ) -> CdxComponent:
        frag = comp.frag

        if comp.kind == Kind.VENDORED:
            vendored = comp.vendored[0]
            vendored.add_occurrences(comp.occurrences)
            cdx = vendored.metadata
            assert cdx is not None  # checked in fragment_to_component()
            cdx.bom_ref.value = comp.bom_ref
            cdx.components = vendored.components
            cdx.properties = [
                *cdx.properties,
                *self.source_properties(vendored.path.parent),
            ]
            return cdx

        if comp.kind == Kind.PORT:
            # TODO: pass explicit vendor in port defs?...
            supplier = OrganizationalEntity(name=comp.name)
            definition_dir = frag.definition_dir
        else:
            supplier = sbom_utils.vendor()
            definition_dir = frag.source_dir

        license_expr = None
        if not frag.license:
            undeclared_licenses.append(comp.name)
        else:
            licenses = [] if frag.license == NO_OWN_LICENSE else [frag.license]
            licenses += comp.vendored_licenses
            if not licenses:
                die(
                    f"{comp.name}: LICENSE is {NO_OWN_LICENSE}, but no licenses are given by LOCAL_SBOM"
                )
            license_expr = sbom_utils.combine_licenses(licenses)

        license_text = None
        if frag.license_path and frag.license_path.is_file():
            license_text = frag.license_path.read_text(
                encoding="utf-8", errors="replace"
            )

        copyrights: list[str] = []
        detected_licenses = ""
        if frag.source_dir and frag.source_dir.is_dir():
            copyrights, detected_licenses = sbom_utils.run_reuse_on_directory(
                frag.source_dir
            )

        cpe = frag.cpe or None
        purl = frag.purl
        if not cpe and not purl:
            namespace = (
                "" if comp.kind == Kind.PORT else f"{os.environ['PURL_NAMESPACE']}/"
            )
            purl = f"pkg:generic/{namespace}{comp.name}@{comp.version}"
            if comp.kind == Kind.PORT:
                logger.warning(
                    f"{comp.name}: no cpe23 defined, using fallback PURL: {purl}"
                )
        try:
            package_url = PackageURL.from_string(purl) if purl else None
        except ValueError as e:
            die(f"{comp.name}: invalid PURL '{purl}': {e}")

        external_references = []
        if frag.source_kind is not None:
            external_references.append(
                ExternalReference(
                    type=SOURCE_KIND_TO_CDX[frag.source_kind],
                    url=XsUri(frag.download_location),
                    hashes=[sbom_utils.sha256_hash(frag.source_sha256)],
                )
            )

        evidence = None
        if detected_licenses or copyrights or comp.occurrences:
            evidence = ComponentEvidence(
                licenses=(
                    [
                        LicenseExpression(
                            detected_licenses,
                            acknowledgement=LicenseAcknowledgement.DECLARED,
                        )
                    ]
                    if detected_licenses
                    else []
                ),
                copyright=[Copyright(text=c) for c in copyrights],
                occurrences=[
                    Occurrence(location=loc) for loc in sorted(comp.occurrences)
                ],
            )

        subcomponents = []
        if len(comp.artifact_paths) > 1:
            names = [a.name for a in comp.artifact_paths.values()]
            # the same name may come from different dirs (e.g. stripped and unstripped ELF)
            subcomponents += [
                sbom_utils.file_component(
                    a,
                    sha256,
                    f"{comp.bom_ref}#{a.name if names.count(a.name) == 1 else f'{a.parent.name}/{a.name}'}",
                )
                for sha256, a in comp.artifact_paths.items()
            ]
        subcomponents += [
            sub for vendored in comp.vendored for sub in vendored.components
        ]

        return CdxComponent(
            type=comp.cdx_type,
            bom_ref=comp.bom_ref,
            name=comp.name,
            version=comp.version,
            supplier=supplier,
            licenses=(
                sbom_utils.concluded_licenses(license_expr, comp.name, license_text)
                if license_expr
                else []
            ),
            copyright="\n".join(copyrights) or None,
            cpe=cpe,
            purl=package_url,
            hashes=(
                [sbom_utils.sha256_hash(next(iter(comp.artifact_paths)))]
                if len(comp.artifact_paths) == 1
                else []
            ),
            external_references=external_references,
            evidence=evidence,
            properties=self.source_properties(definition_dir),
            components=subcomponents,
        )

    def source_properties(self, definition_dir: Path | None) -> list[Property]:
        if definition_dir is None:
            return []
        project = self.args.project_dir.resolve()
        path = definition_dir.resolve()
        if not path.is_relative_to(project):
            return []
        properties = [
            phoenix_property(PhoenixProperty.SOURCE, str(path.relative_to(project)))
        ]
        repo = next(
            (
                d
                for d in (path, *path.parents)
                if d.is_relative_to(project) and (d / ".git").exists()
            ),
            None,
        )
        if repo is not None:
            properties.append(
                phoenix_property(
                    PhoenixProperty.REPOSITORY, str(repo.relative_to(project))
                )
            )
        return properties

    def image_files(self) -> list[Path]:
        boot_dir: Path = self.args.boot_dir
        if self.args.image_files:
            files = [boot_dir / f for f in self.args.image_files.split()]
            missing = [str(f) for f in files if not f.is_file()]
            if missing:
                die("Image files not found:", missing)
            return files

        exclude = set(self.args.exclude)
        generated = {self.args.output.resolve()}
        if self.args.manifest:
            generated.add(self.args.manifest.resolve())
        return sorted(
            p
            for p in boot_dir.iterdir()
            if p.is_file()
            and p.name not in exclude
            and p.resolve() not in generated
            and not p.name.endswith(".cdx.json")
        )

    def firmware_component(self, created: datetime, files: list[Path]) -> CdxComponent:
        if not files:
            logger.warning(f"No image files found in {self.args.boot_dir}")
        vendor = sbom_utils.vendor()
        return CdxComponent(
            type=ComponentType.FIRMWARE,
            bom_ref=FIRMWARE_REF,
            name=f"phoenix-rtos-{self.args.target}",
            version=self.args.firmware_version,
            supplier=vendor,
            licenses=[
                LicenseExpression(
                    os.environ["DEFAULT_LICENSE"], acknowledgement=LicenseAcknowledgement.CONCLUDED
                )
            ],
            copyright=f"Copyright {created.year} {vendor.name}",
            properties=[
                phoenix_property(PhoenixProperty.OS_VERSION, self.args.phoenix_version)
            ],
            components=[
                sbom_utils.file_component(
                    f, sbom_utils.sha256_file(f), f"{FIRMWARE_REF}#{f.name}"
                )
                for f in files
            ],
        )

    def generate(self) -> Bom:
        created = datetime.now(timezone.utc).replace(microsecond=0)
        image_files = self.image_files()

        roots = self.find_image_roots(image_files)
        if self.args.scope == "image":
            # image files are roots, static libs/ports linked into them are reached through deps
            included = set(roots)
            queue = deque(roots)
            while queue:
                for dep in self.components[queue.popleft()].deps:
                    if dep not in included:
                        included.add(dep)
                        queue.append(dep)
            excluded = sorted(set(self.components) - included)
            if excluded:
                logger.info(
                    "Components built but not in the image:", " ".join(excluded)
                )
        else:
            included = set(self.components)
            roots = included - set().union(
                *(comp.deps for comp in self.components.values())
            )

        undeclared_licenses: list[str] = []
        components = {
            name: self.component_to_cdx(self.components[name], undeclared_licenses)
            for name in sorted(included)
        }

        unattributed_libs = set().union(
            *(self.components[name].unattributed_libs for name in included)
        )
        if unattributed_libs:
            logger.warning(
                "Linked libraries not attributed to any component:",
                "".join(f"\n * {p}" for p in sorted(unattributed_libs)),
            )

        if undeclared_licenses:
            logger.warning(
                "License not declared for:",
                " ".join(undeclared_licenses),
            )

        roots_desc = (
            "found directly in the image" if self.args.scope == "image" else "top-level"
        )
        logger.info(f"{len(components)} components in SBOM ({len(roots)} {roots_desc})")

        firmware = self.firmware_component(created, image_files)
        bom = Bom(
            serial_number=uuid.uuid4(),
            metadata=BomMetaData(
                timestamp=created,
                lifecycles=[PredefinedLifecycle(LifecyclePhase.BUILD)],
                tools=ToolRepository(
                    components=[
                        CdxComponent(
                            type=ComponentType.APPLICATION,
                            group="phoenix-rtos-build",
                            name=Path(__file__).name,
                            version=self.args.phoenix_version,
                        )
                    ]
                ),
                authors=[OrganizationalContact(name=firmware.supplier.name)],
                supplier=firmware.supplier,
                component=firmware,
                properties=[
                    phoenix_property(PhoenixProperty.TARGET, self.args.target),
                    phoenix_property(PhoenixProperty.SBOM_SCOPE, self.args.scope),
                    *(
                        phoenix_property(key, value)
                        for key, value in self.args.properties.items()
                    ),
                ],
            ),
            components=components.values(),
            dependencies=[
                dep
                for name in included
                for vendored in self.components[name].vendored
                for dep in vendored.dependencies
            ],
        )
        bom.register_dependency(firmware, [components[name] for name in sorted(roots)])
        for name, cdx in components.items():
            bom.register_dependency(
                cdx, [components[dep] for dep in sorted(self.components[name].deps)]
            )
        return bom


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Generate CycloneDX SBOM of the firmware image (run by build.sh)",
    )
    parser.add_argument(
        "-o", "--output", required=True, type=Path, help="output CycloneDX JSON file"
    )
    parser.add_argument("--rootfs", type=Path, help="rootfs dir put into the image")
    parser.add_argument(
        "--rootfs-snapshot",
        type=Path,
        help="sha256sum of rootfs files taken when the image was built",
    )
    parser.add_argument(
        "--exclude", nargs="*", default=[], help="non-image file names in boot dir"
    )
    parser.add_argument(
        "--property",
        action="append",
        default=[],
        metavar="KEY=VALUE",
        help="property added to SBOM metadata as phoenix:KEY",
    )
    args = parser.parse_args()

    required = (
        "PREFIX_BUILD",
        "PREFIX_PORT_SOURCES",
        "PREFIX_BOOT",
        "PREFIX_PROJECT",
        "TARGET",
        "PHOENIX_VER",
        "VENDOR_NAME",
        "VENDOR_URL",
        "DEFAULT_LICENSE",
        "PURL_NAMESPACE",
    )
    missing = [var for var in required if not os.environ.get(var)]
    if missing:
        sys.exit(f"error: {', '.join(missing)} not set (run via build.sh)")
    args.build_dir = Path(os.environ["PREFIX_BUILD"])
    args.port_sources_dir = Path(os.environ["PREFIX_PORT_SOURCES"])
    args.boot_dir = Path(os.environ["PREFIX_BOOT"])
    args.project_dir = Path(os.environ["PREFIX_PROJECT"])
    args.target = os.environ["TARGET"]
    args.phoenix_version = os.environ["PHOENIX_VER"]
    args.manifest = (
        Path(os.environ["IMAGE_BUILDER_MANIFEST"])
        if os.environ.get("IMAGE_BUILDER_MANIFEST")
        else None
    )
    args.scope = os.environ.get("SBOM_SCOPE") or "image"
    if args.scope not in ("image", "build"):
        sys.exit(
            f"error: invalid SBOM_SCOPE '{args.scope}' (expected 'image' or 'build')"
        )
    args.image_files = os.environ.get("SBOM_IMAGE_FILES")
    args.version_file = os.environ.get("SBOM_VERSION_FILE")

    env_properties = {
        PhoenixProperty.FAMILY: "TARGET_FAMILY",
        PhoenixProperty.SUBFAMILY: "TARGET_SUBFAMILY",
        PhoenixProperty.PROJECT: "TARGET_PROJECT",
        PhoenixProperty.PRODUCT: "SBOM_PRODUCT",
    }
    args.properties: dict[str, str] = {
        key: os.environ[var]
        for key, var in env_properties.items()
        if os.environ.get(var)
    }
    for prop in args.property:
        key, sep, value = prop.partition("=")
        if not key or not sep:
            sys.exit(f"error: invalid --property '{prop}' (expected KEY=VALUE)")
        if key in {p.value for p in PhoenixProperty}:
            sys.exit(
                f"error: --property '{key}' is reserved, set by the generator itself"
            )
        args.properties[key] = value

    if not args.build_dir.is_dir():
        sys.exit(f"error: {args.build_dir} is not a directory")
    if not args.boot_dir.is_dir():
        sys.exit(f"error: {args.boot_dir} is not a directory")
    if args.manifest and not args.manifest.is_file():
        logger.warning(f"Image manifest {args.manifest} not found (image not built?)")
        args.manifest = None
    if args.rootfs and args.rootfs_snapshot and not args.rootfs_snapshot.is_file():
        logger.warning(
            f"rootfs snapshot {args.rootfs_snapshot} not found (image not built?), using current rootfs"
        )
        args.rootfs_snapshot = None
    if args.rootfs and not args.rootfs.is_dir():
        logger.warning(f"rootfs {args.rootfs} not found")
        args.rootfs = None
    if args.scope == "image" and not args.manifest and not args.rootfs:
        die(
            "Neither image manifest nor rootfs available, can't determine image contents"
        )

    args.firmware_version = args.phoenix_version
    if args.version_file:
        version_file = (
            args.rootfs / args.version_file.lstrip("/") if args.rootfs else None
        )
        if version_file is None or not version_file.is_file():
            die(
                f"Firmware version file {args.version_file} not found in rootfs {args.rootfs}"
            )
        args.firmware_version = (
            version_file.read_text(encoding="utf-8").partition("\n")[0].strip()
        )

    return args


def main() -> None:
    logger.set_level(LogLevel.INFO)
    args = parse_args()

    fragments = collect_fragments(
        args.build_dir, args.port_sources_dir, args.project_dir.resolve()
    )
    if not fragments:
        sys.exit(f"error: no *.sbom.json files found under {args.build_dir}")
    logger.info(f"Collected {len(fragments)} SBOM fragments")

    generator = SbomGenerator(args)
    generator.load(fragments)
    bom = generator.generate()

    sbom_utils.write_valid_bom_or_exit(bom, args.output)


if __name__ == "__main__":
    main()
