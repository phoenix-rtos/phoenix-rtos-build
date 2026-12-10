#
# image_manifest.py records and manifest model tests
#
# Copyright 2026 Phoenix Systems
# Author: Adam Greloch
#
# SPDX-License-Identifier: BSD-3-Clause
#

import json
from dataclasses import asdict
from pathlib import Path
from typing import Dict, List, Optional

import pytest

from image_manifest import ContentEntry, DeviceLayout, DiskRecord, ImageRecord, Records, collect_records, sha256
from nvm_config import FlashMemory, Partition, PartitionType, read_nvm


@pytest.fixture
def records(tree) -> Records:
    return Records(tree.records, tree.root)


@pytest.fixture
def flash(tree):
    tree.write("nvm.yaml", """
        flash0:
          size: 0x10000
          block_size: 0x1000
          padding_byte: 0xff
          ptable_blocks: 1
          partitions:
            - {name: plo, size: 0x4000}
            - {name: fs, type: jffs2}
        """)
    [flash] = read_nvm(str(tree.root / "nvm.yaml"))
    return flash


def test_layout(records, flash):
    records.write_layout(flash)

    [layout] = records.load_layouts()
    assert layout == DeviceLayout.from_flash(flash)
    assert [(p.name, p.offs, p.size, p.type, p.virtual) for p in layout.partitions] == [
        ("plo", 0, 0x4000, "raw", False),
        ("fs", 0x4000, 0xb000, "jffs2", False),
        ("ptable", 0xf000, 0x1000, "raw", True),
    ]


def test_image_record(tree, records, flash):
    prog = tree.payload("prog", 0x10)
    img = tree.payload("part_plo.img", 0x20, tree.boot)
    entry = ContentEntry.create(prog, 0x10, 0x10, 0x100, tree.root)
    path = records.write_image(img, [entry], flash.parts[0])

    assert path == tree.records / "images" / "part_plo.img.json"
    [record] = records.load_images()
    assert record == ImageRecord.create(img, [entry], tree.root, flash.parts[0])
    assert (record.image, record.device, record.partition) == ("boot/part_plo.img", "flash0", "plo")
    assert record.contents == [ContentEntry("prog.stripped/prog", 0x10, 0x10, 0x100, record.contents[0].sha256)]
    assert list(json.loads(path.read_text())) == ["image", "device", "partition", "sha256", "contents_sha256",
                                                  "contents"]


def test_image_record_not_placed(tree, records):
    img = tree.payload("phoenix.img", 0x20, tree.boot)
    record = ImageRecord.create(img, [], tree.root)

    assert (record.device, record.partition) == (None, None)


def test_contents_intact(tree):
    img = tree.payload("part.img", 0x30, tree.boot)
    record = ImageRecord.create(img, [ContentEntry.create(img, 0, 0x10, 0, tree.root)], tree.root)

    data = bytearray(img.read_bytes())
    data[0x20] ^= 0xff  # outside the contents
    img.write_bytes(data)
    assert sha256(img, [(0, 0x10)]) == record.contents_sha256

    data[0x0] ^= 0xff
    img.write_bytes(data)
    assert sha256(img, [(0, 0x10)]) != record.contents_sha256


def test_disk_record(tree, records):
    path = records.write_disk(tree.boot / "flash0.disk", "flash0", {"plo": tree.boot / "part_plo.img"})

    assert path == tree.records / "disks" / "flash0.disk.json"
    assert records.load_disks() == [DiskRecord("boot/flash0.disk", "flash0", {"plo": "boot/part_plo.img"})]


def test_no_records(records):
    assert (records.load_layouts(), records.load_images(), records.load_disks()) == ([], [], [])


@pytest.mark.parametrize("kind, data, error", [
    ("disks", {"image": "a.disk", "device": "flash0"}, "'partitions'"),
    ("disks", {"image": "a.disk", "device": "flash0", "partitions": {}, "extra": 1}, "'extra'"),
    ("images", {"image": "a.img", "sha256": "", "contents_sha256": ""}, "'contents'"),
    ("layout", {"name": "flash0", "plo_dev": "flash0", "size": 1, "block_size": 1, "padding_byte": 0,
                "partitions": [{"name": "a"}]}, "'offs'"),
])
def test_invalid_record(tree, records, kind, data, error):
    tree.write(f"build/image-records/{kind}/bad.json", json.dumps(data))

    with pytest.raises(ValueError, match="bad.json: invalid record") as exc:
        {"disks": records.load_disks, "images": records.load_images, "layout": records.load_layouts}[kind]()
    assert error in str(exc.value)


# collecting the manifest

class RecordsBuilder:
    """Creates image files and their records directly (as image_builder.py would)"""
    PARTS = (("plo", 0, 0x1000), ("kernel", 0x1000, 0x4000), ("rootfs", 0x5000, 0xb000))

    def __init__(self, tree):
        self.tree = tree
        self.records = Records(tree.records, tree.root)

    def layout(self, name: str = "flash0", parts=PARTS, block_size: int = 0x1000) -> None:
        flash = FlashMemory(name, 0x10000, block_size, 0xff)
        flash.parts = [Partition(offs, size, pname, PartitionType.RAW, flash=flash) for pname, offs, size in parts]
        self.records.write_layout(flash)

    def image(self, name: str, contents=((0, 0x100), (0x1000, 0x200)), placement: Optional[str] = None,
              record: bool = True, directory: Optional[Path] = None) -> Path:
        """Image built from payload files at (offs, size), padded with 0xff"""
        path = (directory or self.tree.boot) / name
        path.parent.mkdir(parents=True, exist_ok=True)
        data, entries = bytearray(), []
        for i, (offs, size) in enumerate(contents):
            src = self.tree.payload(f"{path.stem}.{i}", size)
            data = data.ljust(offs, b"\xff") + src.read_bytes()
            entries.append(ContentEntry.create(src, offs, size, 0, self.tree.root))
        path.write_bytes(data)
        if record:
            part = None
            if placement is not None:  # only the names are recorded
                device, pname = placement.split(":")
                part = Partition(0, 0, pname, PartitionType.RAW, flash=FlashMemory(device, 0, 0))
            self.records.write_image(path, entries, part)
        return path

    def disk(self, name: str, device: str, parts: Dict[str, Path]) -> Path:
        path = self.tree.payload(name, 0x100, self.tree.boot)
        self.records.write_disk(path, device, parts)
        return path

    def manifest(self) -> dict:
        return asdict(collect_records(self.records, "tgt"))

    def device(self, name: str = "flash0") -> dict:
        return next(d for d in self.manifest()["devices"] if d["name"] == name)

    def contents(self, img: Path) -> list:
        return json.loads((self.tree.records / "images" / f"{img.name}.json").read_text())["contents"]


@pytest.fixture
def rb(tree) -> RecordsBuilder:
    return RecordsBuilder(tree)


def warnings(caplog) -> List[str]:
    return [r.getMessage() for r in caplog.records if r.levelname == "WARNING"]


def patch_bytes(path: Path, offs: int, data: bytes):
    img = bytearray(path.read_bytes())
    img[offs:offs + len(data)] = data
    path.write_bytes(img)


def test_manifest_format(rb):
    rb.layout()
    kernel = rb.image("part_kernel.img", placement="flash0:kernel")
    rb.image("phoenix.img")
    rb.disk("flash0.disk", "flash0", {"kernel": kernel})

    data = rb.manifest()
    assert list(data) == ["version", "target", "devices", "images"]
    assert data["version"] == 1
    assert list(data["devices"][0]) == ["name", "plo_dev", "size", "block_size", "padding_byte", "image",
                                        "image_size", "sha256", "partitions"]
    assert list(data["devices"][0]["partitions"][1]) == ["name", "offs", "size", "type", "virtual", "image",
                                                         "image_size", "sha256", "contents"]
    assert list(data["devices"][0]["partitions"][1]["contents"][0]) == ["path", "offs", "size", "max_size", "sha256"]
    assert list(data["images"][0]) == ["image", "image_size", "sha256", "contents"]


def test_collect_empty(rb):
    assert rb.manifest() == {"version": 1, "target": "tgt", "devices": [], "images": []}


def test_collect_partitions_only(rb):
    rb.layout()
    kernel = rb.image("part_kernel.img", placement="flash0:kernel")

    manifest = rb.manifest()
    [dev] = manifest["devices"]
    assert (dev["name"], dev["image"], dev["image_size"], dev["sha256"]) == ("flash0", None, 0, None)
    assert [(p["name"], p["offs"], p["size"], p["image"]) for p in dev["partitions"]] == [
        ("plo", 0, 0x1000, None),
        ("kernel", 0x1000, 0x4000, "boot/part_kernel.img"),
        ("rootfs", 0x5000, 0xb000, None),
    ]
    assert (dev["partitions"][1]["sha256"], dev["partitions"][1]["contents"]) == (sha256(kernel), rb.contents(kernel))
    assert manifest["images"] == []


def test_collect_multiple_devices(rb):
    rb.layout("flash1", [("b", 0, 0x10000)], block_size=0x2000)
    rb.layout("flash0", [("a", 0, 0x10000)])
    rb.disk("flash1.disk", "flash1", {})
    rb.disk("flash0.disk", "flash0", {})

    assert [(d["name"], d["block_size"], d["image"], [p["name"] for p in d["partitions"]])
            for d in rb.manifest()["devices"]] == [
        ("flash0", 0x1000, "boot/flash0.disk", ["a"]),
        ("flash1", 0x2000, "boot/flash1.disk", ["b"]),
    ]


def test_collect_unused_device(rb):
    rb.layout("flash0")
    rb.layout("flash1")
    rb.image("part_kernel.img", placement="flash0:kernel")

    assert [d["name"] for d in rb.manifest()["devices"]] == ["flash0"]


def test_collect_partition_image_not_on_disk(rb, caplog):
    rb.layout()
    rb.image("part_plo.img", placement="flash0:plo")
    plo = rb.image("plo.img", record=False, directory=rb.tree.prog)
    rb.disk("flash0.disk", "flash0", {"plo": plo})

    # the disk image decides what is in the partition, the other image for it is dropped
    manifest = rb.manifest()
    assert [p["image"] for p in manifest["devices"][0]["partitions"]] == ["prog.stripped/plo.img", None, None]
    assert manifest["images"] == []
    [warning] = warnings(caplog)
    assert "boot/part_plo.img: not used" in warning


def test_collect_same_image_name(rb, caplog):
    rb.layout()
    rb.image("part_kernel.img", placement="flash0:kernel")
    other = rb.image("part_kernel.img", record=False, directory=rb.tree.root / "elsewhere")
    rb.disk("flash0.disk", "flash0", {"kernel": other})

    # contents are found by the image path, the record of the other image with the same name doesn't apply
    part = rb.device()["partitions"][1]
    assert (part["image"], part["contents"]) == ("elsewhere/part_kernel.img", None)
    assert not [w for w in warnings(caplog) if "contents modified" in w]


def test_collect_other_images(rb):
    rb.layout()
    rb.image("phoenix.img")
    used = rb.image("kernel.img")
    rb.disk("flash0.disk", "flash0", {"kernel": used})

    # image placed by the disk image only is not listed separately
    manifest = rb.manifest()
    assert manifest["devices"][0]["partitions"][1]["contents"] == rb.contents(used)
    assert [(i["image"], i["contents"] is not None) for i in manifest["images"]] == [("boot/phoenix.img", True)]


def test_collect_modified_padding(rb, caplog):
    rb.layout()
    kernel = rb.image("part_kernel.img", placement="flash0:kernel")
    patch_bytes(kernel, 0xffc, b"\x12\x34\x56\x78")  # eg. CRC forced in the padding after the first file

    part = rb.device()["partitions"][1]
    assert (part["contents"], part["sha256"]) == (rb.contents(kernel), sha256(kernel))
    assert warnings(caplog) == []


@pytest.mark.parametrize("modify", [
    pytest.param(lambda img: patch_bytes(img, 0x10, b"\x12\x34\x56\x78"), id="first-file"),
    pytest.param(lambda img: patch_bytes(img, 0x11ff, b"\0"), id="last-file"),
    pytest.param(lambda img: img.write_bytes(img.read_bytes()[:-1]), id="truncated"),
    pytest.param(lambda img: img.write_bytes(bytes(0x20)), id="replaced"),
])
def test_collect_modified_contents(rb, caplog, modify):
    rb.layout()
    kernel = rb.image("part_kernel.img", placement="flash0:kernel")
    contents = rb.contents(kernel)
    modify(kernel)

    # contents are kept (needed even if possibly outdated), the final image is described
    part = rb.device()["partitions"][1]
    assert (part["contents"], part["sha256"]) == (contents, sha256(kernel))
    [warning] = warnings(caplog)
    assert "contents modified" in warning


def test_collect_errors_same_device_twice(rb):
    rb.layout()
    rb.disk("flash0.disk", "flash0", {})
    rb.disk("phoenix.disk", "flash0", {})

    with pytest.raises(ValueError, match="multiple disk images"):
        rb.manifest()


def test_collect_errors_same_partition_twice(rb):
    rb.layout()
    rb.image("k.img", placement="flash0:kernel")
    rb.image("part_kernel.img", placement="flash0:kernel")

    with pytest.raises(ValueError, match="flash0:kernel: multiple images"):
        rb.manifest()


def test_collect_errors_unknown_partition(rb):
    rb.layout()
    rb.image("part_kernel.img", placement="flash0:kernel2")

    with pytest.raises(ValueError, match="unknown partition flash0:kernel2"):
        rb.manifest()


def test_collect_errors_no_layout(rb):
    rb.image("part_kernel.img", placement="flash0:kernel")

    with pytest.raises(ValueError, match="layout not recorded"):
        rb.manifest()
