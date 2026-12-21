#
# Image manifest - describes the metadata and structure of image builder outputs
# (layouts, partitions, disks)
#
# Copyright 2026 Phoenix Systems
# Author: Adam Greloch
#
# SPDX-License-Identifier: BSD-3-Clause
#

from __future__ import annotations

import hashlib
import json
import logging
import os
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from nvm_config import FlashMemory, Partition

MANIFEST_VERSION = 1


def sha256(path: Path, ranges: Optional[List[Tuple[int, int]]] = None) -> str:
    """sha256 of the whole file, or of its data in the (offs, size) ranges only"""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for offs, size in ranges if ranges is not None else [(0, os.path.getsize(path))]:
            f.seek(offs)
            while size > 0:
                chunk = f.read(min(size, 65536))
                if not chunk:  # past the end of the file
                    break
                h.update(chunk)
                size -= len(chunk)
    return h.hexdigest()


def dump_json(data: Dict[str, Any], path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
        f.write("\n")

    return path


@dataclass
class PartitionLayout:
    name: str
    offs: int
    size: int
    type: str
    virtual: bool


@dataclass
class DeviceLayout:
    name: str
    plo_dev: str
    size: int
    block_size: int
    padding_byte: int
    partitions: List[PartitionLayout]

    @classmethod
    def from_flash(cls, flash: FlashMemory) -> DeviceLayout:
        return cls(flash.name, flash.name, flash.size, flash.block_size, flash.padding_byte,
                   [PartitionLayout(p.name, p.offs, p.size, p.type.name.lower(), p.virtual) for p in flash.parts])

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> DeviceLayout:
        return cls(**data | {"partitions": [PartitionLayout(**part) for part in data["partitions"]]})


@dataclass
class ContentEntry:
    path: str  # relative to the project
    offs: int
    size: int
    max_size: Optional[int]
    sha256: str  # of the file

    @classmethod
    def create(cls, path: Path, offs: int, size: int, max_size: int, project: Path) -> ContentEntry:
        return cls(os.path.relpath(path, project), offs, size, max_size or None, sha256(path))


@dataclass
class ImageRecord:
    image: str  # relative to the project
    device: Optional[str]
    partition: Optional[str]
    sha256: str
    contents_sha256: str  # detects if the contents are intact after the image is patched
    contents: List[ContentEntry]

    @classmethod
    def create(cls, img_path: Path, contents: List[ContentEntry], project: Path,
               part: Optional[Partition] = None) -> ImageRecord:
        return cls(os.path.relpath(img_path, project),
                   part.flash.name if part else None,
                   part.name if part else None,
                   sha256(img_path),
                   sha256(img_path, [(item.offs, item.size) for item in contents]),
                   contents)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> ImageRecord:
        return cls(**data | {"contents": [ContentEntry(**item) for item in data["contents"]]})


@dataclass
class DiskRecord:
    image: str  # relative to the project
    device: str
    partitions: Dict[str, str]  # partition name -> image (relative to the project)

    @classmethod
    def create(cls, disk_path: Path, device: str, part_imgs: Dict[str, Path], project: Path) -> DiskRecord:
        return cls(os.path.relpath(disk_path, project), device,
                   {name: os.path.relpath(img, project) for name, img in part_imgs.items()})


@dataclass
class Records:
    root: Path
    project: Path

    def _write(self, kind: str, name: str, record: Any) -> Path:
        return dump_json(asdict(record), self.root / kind / f"{name}.json")

    def _load(self, kind: str, from_dict: Callable[[Dict[str, Any]], Any]) -> list:
        records = []
        for path in sorted((self.root / kind).glob("*.json")):
            try:
                records.append(from_dict(json.loads(path.read_text(encoding="utf-8"))))
            except (KeyError, TypeError) as exc:
                raise ValueError(f"{path}: invalid record ({exc})") from exc
        return records

    def write_layout(self, flash: FlashMemory) -> Path:
        return self._write("layout", flash.name, DeviceLayout.from_flash(flash))

    def write_image(self, img_path: Path, contents: List[ContentEntry], part: Optional[Partition] = None) -> Path:
        return self._write("images", img_path.name, ImageRecord.create(img_path, contents, self.project, part))

    def write_disk(self, disk_path: Path, device: str, part_imgs: Dict[str, Path]) -> Path:
        return self._write("disks", disk_path.name, DiskRecord.create(disk_path, device, part_imgs, self.project))

    def load_layouts(self) -> List[DeviceLayout]:
        return self._load("layout", DeviceLayout.from_dict)

    def load_images(self) -> List[ImageRecord]:
        return self._load("images", ImageRecord.from_dict)

    def load_disks(self) -> List[DiskRecord]:
        return self._load("disks", lambda data: DiskRecord(**data))


@dataclass
class ImageEntry:
    image: Optional[str]  # relative to the project
    image_size: int
    sha256: Optional[str]
    contents: Optional[List[ContentEntry]]


@dataclass
class PartitionEntry(PartitionLayout):
    image: Optional[str]
    image_size: int
    sha256: Optional[str]
    contents: Optional[List[ContentEntry]]


@dataclass
class DeviceEntry:
    name: str
    plo_dev: str
    size: int
    block_size: int
    padding_byte: int
    image: Optional[str]
    image_size: int
    sha256: Optional[str]
    partitions: List[PartitionEntry]


@dataclass
class Manifest:
    version: int = field(default=MANIFEST_VERSION, init=False)
    target: str
    devices: List[DeviceEntry]
    images: List[ImageEntry]

    def write(self, path: Path) -> Path:
        return dump_json(asdict(self), path)


def resolve_image_entry(image: Optional[str], project: Path, records: Dict[str, ImageRecord]) -> ImageEntry:
    if image is None:
        return ImageEntry(None, 0, None, None)

    path = project / image
    digest = sha256(path)
    record = records.get(image)

    # The file might have been modified after its creation (e.g. CRC patched by a post-processing step)
    if record is not None and record.sha256 != digest:
        if sha256(path, [(item.offs, item.size) for item in record.contents]) == record.contents_sha256:
            logging.debug("%s: image modified outside of its contents", image)
        else:
            logging.warning("%s: contents modified after creation and might be outdated", image)

    return ImageEntry(image, os.path.getsize(path), digest, record.contents if record is not None else None)


def collect_records(records: Records, target: str) -> Manifest:
    layouts = {layout.name: layout for layout in records.load_layouts()}
    image_records = records.load_images()
    images: Dict[Tuple[str, str], str] = {}  # (device, partition) -> image

    for ir in image_records:
        if ir.device is None:
            continue
        if ir.device in layouts and ir.partition not in {part.name for part in layouts[ir.device].partitions}:
            raise ValueError(f"{ir.image}: recorded for unknown partition {ir.device}:{ir.partition}")
        idx = (ir.device, ir.partition)
        if idx in images:
            raise ValueError(f"partition {ir.device}:{ir.partition}: multiple images "
                             f"({images[idx]}, {ir.image})")
        images[idx] = ir.image

    disks: Dict[str, DiskRecord] = {}
    for disk in records.load_disks():
        if disk.device in disks:
            raise ValueError(f"device {disk.device}: multiple disk images ({disks[disk.device].image}, {disk.image})")
        disks[disk.device] = disk
        for part_name, img in disk.partitions.items():
            idx = (disk.device, part_name)
            if idx in images and images[idx] != img:
                logging.warning("%s: not used - disk image %s contains %s in partition %s:%s", images[idx],
                                disk.image, img, disk.device, part_name)
            images[idx] = img

    project = records.project
    by_image = {record.image: record for record in image_records}
    devices = []
    for dev_name in sorted(set(disks) | {device for device, _ in images}):
        if dev_name not in layouts:
            raise ValueError(f"device {dev_name}: layout not recorded")
        layout = layouts[dev_name]
        parts = []
        for part in layout.partitions:
            img = resolve_image_entry(images.get((dev_name, part.name)), project, by_image)
            parts.append(PartitionEntry(**vars(part), **vars(img)))

        disk = disks.get(dev_name)
        disk_img = resolve_image_entry(disk.image if disk is not None else None, project, {})
        devices.append(DeviceEntry(layout.name, layout.plo_dev, layout.size, layout.block_size, layout.padding_byte,
                                   disk_img.image, disk_img.image_size, disk_img.sha256, parts))

    on_devices = {part.image for device in devices for part in device.partitions}
    others = [resolve_image_entry(record.image, project, by_image) for record in image_records
              if record.device is None and record.image not in on_devices]

    return Manifest(target, devices, others)
