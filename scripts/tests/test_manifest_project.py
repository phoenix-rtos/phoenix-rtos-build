#
# image_builder.py manifest of a project flashed partition by partition
#
# Copyright 2026 Phoenix Systems
# Author: Adam Greloch
#
# SPDX-License-Identifier: BSD-3-Clause
#

import hashlib
import json
import zlib

import pytest

# two NOR flashes with A/B banks of the plo scripts with programs (main*: system, aux*: additional apps),
# only bank A is built, other partitions are written in runtime (upgrades, filesystems)
NVM = """
    flash0:
      size: 0x200000
      block_size: 0x1000
      padding_byte: 0xff
      ptable_blocks: 1
      partitions:
        - {name: plo, size: 0x10000}
        - {name: main0, size: 0x40000}
        - {name: aux0, size: 0x40000}
        - {name: main1, size: 0x40000}
        - {name: aux1, size: 0x40000}
        - {name: diag, size: 0x10000}
        - {name: spare, size: 0x40000}
    flash1:
      size: 0x100000
      block_size: 0x1000
      padding_byte: 0xff
      ptable_blocks: 1
      partitions:
        - {name: data, size: 0x40000, type: jffs2}
        - {name: user0, size: 0x20000}
        - {name: user1, size: 0x20000}
    """

MAIN = """
    magic: '{{ env.MAGIC_USER_SCRIPT }}'
    size: 0x1000
    is_relative: true
    contents:
      - kernel {{ env.BOOT_DEVICE }}
      - app {{ env.BOOT_DEVICE }} -xn dummyfs xip ram
      - blob {{ env.BOOT_DEVICE }} /firmware/coproc.img xip
      - action: app
        device: '{{ env.BOOT_DEVICE }}'
        flags: EXEC_NO_COPY
        filename: server
        text_map: xip
        data_maps: ram
        args:
          - '{{ ("-c;0x%08x" % env.MAIN_CRC | int(0, 0)) if env.MAIN_CRC is defined else "" }}'
      # absolute call - the same script is used in main0/main1 banks, diag.plo is not banked
      - call -absolute {{ env.BOOT_DEVICE }} diag.plo {{ "%#x" % nvm.flash0.diag.offs }} {{ env.MAGIC_USER_SCRIPT }}
      - call -setbase {{ env.BOOT_DEVICE }} aux.plo {{ "%#x" % (nvm.flash0.aux0.offs - nvm.flash0.main0.offs) }}
        {{ env.MAGIC_USER_SCRIPT }}
    """

AUX = """
    magic: '{{ env.MAGIC_USER_SCRIPT }}'
    size: 0x1000
    is_relative: true
    contents:
      - app {{ env.BOOT_DEVICE }} -xn psh xip ram
      - go!
    """

DIAG = """
    magic: '{{ env.MAGIC_USER_SCRIPT }}'
    size: 0x1000
    offs: '{{ nvm.flash0.diag.offs }}'
    is_relative: false
    contents:
      - app {{ env.BOOT_DEVICE }} -xn selftest xip ram
      - go!
    """

CRC_OFFS = 0x1000 - 4  # last 4 bytes of the main plo script area


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def build_images(tree, run_ib, monkeypatch):
    """Mimics image building of such project: partitions built one by one, some of them built by other tools or
    modified after creation, disk images for factory programming with only some of them"""
    plo = tree.payload("plo.img", 0x8000)
    user0 = tree.payload("part_user0.img", 0x3000, tree.boot)  # filesystem image created by external tool

    assert run_ib("ptable") == 0
    assert run_ib("partition", "--name", "plo", "--contents", str(plo)) == 0
    assert run_ib("partition", "--name", "main0", "--script", "main.plo.yaml") == 0
    assert run_ib("partition", "--name", "diag", "--script", "diag.plo.yaml") == 0
    assert run_ib("partition", "--name", "aux0", "--script", "aux.plo.yaml") == 0

    # main0 rebuilt with its CRC embedded, then patched to match the CRC
    main0 = tree.boot / "part_main0.img"
    monkeypatch.setenv("MAIN_CRC", f"{zlib.crc32(main0.read_bytes()):#010x}")
    assert run_ib("partition", "--name", "main0", "--script", "main.plo.yaml") == 0
    data = bytearray(main0.read_bytes())
    data[CRC_OFFS:CRC_OFFS + 4] = b"\x12\x34\x56\x78"
    main0.write_bytes(data)

    assert run_ib("disk", "--name", "flash0", "--part", "main1=none", "--part", "aux1=none", "--part", "diag=none",
                  "--part", "spare=none") == 0
    assert run_ib("disk", "--name", "flash1", "--part", "data=none", "--part", f"user0={user0}",
                  "--part", "user1=none") == 0

    assert run_ib("manifest") == 0
    return json.loads((tree.boot / "image-manifest.json").read_text())


@pytest.fixture
def project(tree, psdisk):
    tree.write("nvm.yaml", NVM)
    tree.write("main.plo.yaml", MAIN)
    tree.write("aux.plo.yaml", AUX)
    tree.write("diag.plo.yaml", DIAG)
    tree.kernel()
    for name, size in (("dummyfs", 0x976c), ("server", 0x8123), ("psh", 0x3210), ("selftest", 0x1234)):
        tree.payload(name, size)
    tree.payload("firmware/coproc.img", 0x4000, tree.rootfs)
    return tree


def test_devices(project, run_ib, monkeypatch, caplog):
    manifest = build_images(project, run_ib, monkeypatch)

    assert [(d["name"], d["image"]) for d in manifest["devices"]] == [
        ("flash0", "boot/flash0.disk"), ("flash1", "boot/flash1.disk")]
    assert manifest["images"] == []

    # all partitions are described (the ones not created too), also the ones not written to the disk image
    flash0, flash1 = manifest["devices"]
    assert [(p["name"], p["offs"], p["size"], p["virtual"], p["image"], p["contents"] is not None)
            for p in flash0["partitions"]] == [
        ("plo", 0, 0x10000, False, "boot/part_plo.img", True),
        ("main0", 0x10000, 0x40000, False, "boot/part_main0.img", True),  # CRC patched in padding
        ("aux0", 0x50000, 0x40000, False, "boot/part_aux0.img", True),
        ("main1", 0x90000, 0x40000, False, None, False),
        ("aux1", 0xd0000, 0x40000, False, None, False),
        ("diag", 0x110000, 0x10000, False, "boot/part_diag.img", True),  # not on the disk image
        ("spare", 0x120000, 0x40000, False, None, False),
        ("ptable", 0x1ff000, 0x1000, True, "boot/part_flash0_ptable.img", True),
    ]
    assert [(p["name"], p["type"], p["image"], p["contents"] is not None) for p in flash1["partitions"]] == [
        ("data", "jffs2", None, False),
        ("user0", "raw", "boot/part_user0.img", False),  # created by other tool
        ("user1", "raw", None, False),
        ("ptable", "raw", "boot/part_flash1_ptable.img", True),
    ]
    assert not [r for r in caplog.records if r.levelname == "WARNING"]

    for dev in manifest["devices"]:
        for item in (dev, *dev["partitions"]):
            if item["image"] is not None:
                data = (project.root / item["image"]).read_bytes()
                assert (item["image_size"], item["sha256"]) == (len(data), sha256(data)), item["image"]


def test_partition_contents(project, run_ib, monkeypatch):
    flash0 = build_images(project, run_ib, monkeypatch)["devices"][0]
    parts = {p["name"]: p for p in flash0["partitions"]}

    assert [(c["path"], c["offs"]) for c in parts["aux0"]["contents"]] == [
        ("plo-scripts/aux.plo", 0), ("prog.stripped/psh", 0x1000)]
    # absolute script - contents offsets are relative to the partition
    assert [(c["path"], c["offs"]) for c in parts["diag"]["contents"]] == [
        ("plo-scripts/diag.plo", 0), ("prog.stripped/selftest", 0x1000)]
    assert [(c["path"], c["offs"]) for c in parts["ptable"]["contents"]] == [("boot/flash0.ptable", 0)]


def test_flash_by_partition(project, run_ib, monkeypatch):
    """Programming tool can resolve partitions to write without NVM config and image naming rules"""
    manifest = build_images(project, run_ib, monkeypatch)

    def resolve(name: str):
        dev_name, _, part_name = name.rpartition(":")
        for dev in manifest["devices"]:
            for part in dev["partitions"]:
                if dev["name"] == (dev_name or dev["name"]) and part["name"] == part_name:
                    return part["image"], dev["plo_dev"], part["offs"], part["size"]
        raise KeyError(name)

    assert [resolve(name) for name in ("flash0:ptable", "plo", "main0", "aux0", "diag", "flash1:ptable")] == [
        ("boot/part_flash0_ptable.img", "flash0", 0x1ff000, 0x1000),
        ("boot/part_plo.img", "flash0", 0, 0x10000),
        ("boot/part_main0.img", "flash0", 0x10000, 0x40000),
        ("boot/part_aux0.img", "flash0", 0x50000, 0x40000),
        ("boot/part_diag.img", "flash0", 0x110000, 0x10000),
        ("boot/part_flash1_ptable.img", "flash1", 0xff000, 0x1000),
    ]
    assert resolve("main1") == (None, "flash0", 0x90000, 0x40000)  # nothing to write, but can be erased


def test_flash_by_disk(project, run_ib, monkeypatch):
    """Disk image contains the partition images at their offsets, except the ones excluded from it"""
    manifest = build_images(project, run_ib, monkeypatch)

    for dev in manifest["devices"]:
        disk = (project.root / dev["image"]).read_bytes()
        for part in dev["partitions"]:
            area = disk[part["offs"]:part["offs"] + part["size"]]
            if part["name"] == "diag" or part["image"] is None:
                assert area.strip(b"\xff") == b"", part["name"]
            else:
                img = (project.root / part["image"]).read_bytes()
                assert area.startswith(img), part["name"]


def test_records(project, run_ib, monkeypatch):
    build_images(project, run_ib, monkeypatch)

    assert sorted(p.relative_to(project.records).as_posix() for p in project.records.rglob("*.json")) == [
        "disks/flash0.disk.json",
        "disks/flash1.disk.json",
        "images/part_aux0.img.json",
        "images/part_diag.img.json",
        "images/part_flash0_ptable.img.json",
        "images/part_flash1_ptable.img.json",
        "images/part_main0.img.json",
        "images/part_plo.img.json",
        "layout/flash0.json",
        "layout/flash1.json",
    ]
    disk = json.loads((project.records / "disks" / "flash1.disk.json").read_text())
    assert disk == {"image": "boot/flash1.disk", "device": "flash1",
                    "partitions": {"user0": "boot/part_user0.img", "ptable": "boot/part_flash1_ptable.img"}}
    main0 = json.loads((project.records / "images" / "part_main0.img.json").read_text())
    assert (main0["device"], main0["partition"]) == ("flash0", "main0")
