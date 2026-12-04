#
# image_builder.py command line (functional) tests
#
# Copyright 2026 Phoenix Systems
# Author: Marek Bialowas
#
# SPDX-License-Identifier: BSD-3-Clause
#

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from conftest import KERNEL

IMAGE_BUILDER = Path(__file__).resolve().parents[1] / "image_builder.py"

NVM = """
    flash0:
      size: 0x1000000
      block_size: 0x10000
      padding_byte: 0xff
      partitions:
        - name: plo
          size: 0x10000
        - name: kernel
          size: 0x100000
        - name: rootfs
          type: jffs2
    """

# zynq7000-like: absolute preinit script (built into plo) calling relative user script from `kernel` partition
PREINIT = """
    size: 0x1000
    is_relative: False
    contents:
      - map ddr 0x100000 0x1ffffff rwx
      - phfs {{ env.BOOT_DEVICE }} 2.0 raw
      - console 0.0
      - if: '{{ not(env.RAM_SCRIPT) | default(false) }}'
        action: call
        set_base: True
        device: '{{ env.BOOT_DEVICE }}'
        filename: user.plo
        offset: '{{ nvm.flash0.kernel.offs }}'
        target_magic: '{{ env.MAGIC_USER_SCRIPT }}'
    """

USER = """
    magic: '{{ env.MAGIC_USER_SCRIPT }}'
    size: 0x1000
    is_relative: True
    contents:
      - wait 500
      - kernel {{ env.BOOT_DEVICE }}
      - app {{ env.BOOT_DEVICE }} -x dummyfs;-N;devfs;-D ddr ddr
      - action: app
        device: '{{ env.BOOT_DEVICE }}'
        flags: EXEC
        filename: psh
        args: '-i;/etc/rc.psh;{{ "-v" if env.PSH_VERBOSE is defined else "" }}'
        text_map: ddr
        data_maps: ddr
      - blob {{ env.BOOT_DEVICE }} /etc/hostid ddr
      - go!
    """


@pytest.fixture
def project(tree):
    """Sample project: NVM config, plo scripts and all binaries they reference"""
    tree.write("nvm.yaml", NVM)
    tree.write("preinit.plo.yaml", PREINIT)
    tree.write("user.plo.yaml", USER)
    tree.kernel()
    tree.payload("dummyfs", 0x976c)
    tree.payload("psh", 0x3210)
    tree.payload("etc/hostid", 4, tree.rootfs)
    return tree


def kernel_elf_size(tree):
    return (tree.prog / f"{KERNEL}.elf").stat().st_size


def test_query(project, run_ib, capsys):
    assert run_ib("query", "{{ nvm.flash0.rootfs.offs }} {{ nvm.flash0._meta.block_size }} {{ env.BOOT_DEVICE }}") == 0
    assert capsys.readouterr().out == "1114112 65536 flash0\n"


def test_query_without_nvm(tree, run_ib, capsys):
    assert run_ib("query", "--nvm", "", "{{ 1 + 1 }}") == 0
    assert capsys.readouterr().out == "2\n"


def test_script_preinit(project, run_ib, monkeypatch):
    assert run_ib("script", "--script", "preinit.plo.yaml", "--out", "script.plo") == 0
    monkeypatch.setenv("RAM_SCRIPT", "1")
    assert run_ib("script", "--script", "preinit.plo.yaml", "--out", "script-ram.plo") == 0

    common = "map ddr 0x100000 0x1ffffff rwx\nphfs flash0 2.0 raw\nconsole 0.0\n"
    assert (project.plo / "script.plo").read_text() == common + (
        "alias -b 0x10000\n"
        "alias user.plo 0x10000 0x1000\n"
        "call flash0 user.plo dabaabad\n"
        "\0")
    assert (project.plo / "script-ram.plo").read_text() == common + "\0"


def test_script_user(project, run_ib):
    assert run_ib("script", "--script", "user.plo.yaml") == 0

    assert (project.plo / "user.plo").read_text() == (
        "dabaabad\n"
        "wait 500\n"
        f"alias -r {KERNEL}.elf 0x1000 {kernel_elf_size(project):#x}\n"
        "kernel flash0\n"
        "alias -r dummyfs 0x2000 0x976c\n"
        "app flash0 -x dummyfs;-N;devfs;-D ddr ddr\n"
        "alias -r psh 0xc000 0x3210\n"
        "app flash0 -x psh;-i;/etc/rc.psh ddr ddr\n"
        "alias -r hostid 0x10000 0x4\n"
        "blob flash0 hostid ddr\n"
        "go!\n"
        "\0")


def test_script_out_paths(project, run_ib):
    assert run_ib("script", "--script", "user.plo.yaml", "--out", "custom.plo") == 0
    assert run_ib("script", "--script", "user.plo.yaml", "--out", str(project.boot / "abs.plo")) == 0

    assert (project.plo / "custom.plo").read_text() == (project.boot / "abs.plo").read_text()


def test_script_error(project, run_ib):
    project.write("bad.plo.yaml", """
        size: 0x1000
        contents:
          - kernel {{ env.KERNEL_DEVICE }}
        """)

    with pytest.raises(ValueError, match="Failed to parse PLO CMD"):
        run_ib("script", "--script", "bad.plo.yaml")


def test_partition_relative_script(project, run_ib):
    assert run_ib("-v", "partition", "--name", "kernel", "--script", "user.plo.yaml") == 0

    img = (project.boot / "part_kernel.img").read_bytes()
    script = (project.plo / "user.plo").read_bytes()
    kernel = (project.prog / f"{KERNEL}.elf").read_bytes()
    expected = [(0, script), (0x1000, kernel), (0x2000, (project.prog / "dummyfs").read_bytes()),
                (0xc000, (project.prog / "psh").read_bytes()), (0x10000, (project.rootfs / "etc/hostid").read_bytes())]
    assert len(img) == 0x10004
    for offs, data in expected:
        assert img[offs:offs + len(data)] == data
    assert img[len(script):0x1000] == b"\xff" * (0x1000 - len(script))
    assert img[0x1000 + len(kernel):0x2000] == b"\xff" * (0x1000 - len(kernel))


def test_partition_absolute_script(project, run_ib):
    project.write("abs.plo.yaml", """
        size: 0x1000
        offs: '{{ nvm.flash0.kernel.offs }}'
        contents:
          - kernelimg {{ env.BOOT_DEVICE }}
          - app {{ env.BOOT_DEVICE }} -x psh ddr ddr
        """)

    assert run_ib("partition", "--name", "flash0:kernel", "--script", "abs.plo.yaml") == 0

    # aliases are absolute (flash offsets), partition image offsets are relative to the partition start
    assert (project.plo / "abs.plo").read_text() == (
        f"alias {KERNEL}.bin 0x11000 0x16e18\n"
        f"kernelimg flash0 {KERNEL}.bin 0xc0000000 0x17000 0xc0018000 0x19000\n"
        "alias psh 0x28000 0x3210\n"
        "app flash0 -x psh ddr ddr\n"
        "\0")
    img = (project.boot / "part_kernel.img").read_bytes()
    assert img[0x1000:0x1000 + 0x16e18] == (project.prog / f"{KERNEL}.bin").read_bytes()
    assert img[0x18000:] == (project.prog / "psh").read_bytes()


def test_partition_too_large(project, run_ib):
    project.payload("psh", 0x100000)

    with pytest.raises(AssertionError, match="exceeds total size"):
        run_ib("partition", "--name", "kernel", "--script", "user.plo.yaml")


def test_partition_unknown(project, run_ib):
    with pytest.raises(ValueError, match="Can't find target partition"):
        run_ib("partition", "--name", "flash1:kernel", "--script", "user.plo.yaml")


def test_partition_contents(project, run_ib):
    plo = project.payload("plo.img", 0x1234)
    extra = project.payload("extra.img", 0x10)

    assert run_ib("part", "--name", "plo", "--contents", str(plo), "--contents", f"{extra}:8192") == 0

    assert (project.boot / "part_plo.img").read_bytes() == plo.read_bytes() + b"\xff" * 0xdcc + extra.read_bytes()


def test_partition_contents_appended(project, run_ib):
    a, b = project.payload("a.img", 0x10), project.payload("b.img", 0x10)

    assert run_ib("part", "--name", "plo", "--contents", str(a), "--contents", str(b)) == 0

    assert (project.boot / "part_plo.img").read_bytes() == a.read_bytes() + b.read_bytes()


def test_partition_contents_hex_offset(project, run_ib):
    plo = project.payload("plo.img", 0x10)

    assert run_ib("part", "--name", "plo", "--contents", f"{plo}:0x1000") == 0
    assert (project.boot / "part_plo.img").read_bytes() == b"\xff" * 0x1000 + plo.read_bytes()


def test_disk(project, run_ib):
    run_ib("partition", "--name", "plo", "--contents", str(project.payload("plo.img", 0x800)))
    run_ib("partition", "--name", "kernel", "--script", "user.plo.yaml")
    rootfs = project.payload("rootfs.jffs2", 0x3000, project.boot)

    assert run_ib("disk", "--part", "rootfs=rootfs.jffs2") == 0

    disk = (project.boot / "flash0.disk").read_bytes()
    kernel = (project.boot / "part_kernel.img").read_bytes()
    assert len(disk) == 0x110000 + 0x3000
    assert disk[:0x800] == (project.boot / "part_plo.img").read_bytes()
    assert disk[0x800:0x10000] == b"\xff" * (0x10000 - 0x800)
    assert disk[0x10000:0x10000 + len(kernel)] == kernel
    assert disk[0x110000:] == rootfs.read_bytes()


def test_disk_overrides(project, run_ib, tmp_path):
    plo = project.payload("plo.img", 0x10, tmp_path / "elsewhere")
    project.payload("part_kernel.img", 0x20, project.boot)

    assert run_ib("disk", "--part", f"flash0:plo={plo}", "--part", "rootfs=none", "--out", "custom.disk") == 0

    disk = (project.boot / "custom.disk").read_bytes()
    assert disk == plo.read_bytes() + b"\xff" * 0xfff0 + (project.boot / "part_kernel.img").read_bytes()


def test_disk_empty_and_virtual(tree, run_ib):
    tree.write("nvm.yaml", """
        hd0:
          size: 0x10000
          block_size: 0x1000
          partitions:
            - {name: plo, size: 0x1000}
            - {name: mbr, offs: 0x1be, size: 0x10, virtual: True}
            - {name: extra, offs: 0x2000, size: 0x1000, virtual: True}
            - {name: data, offs: 0x4000, empty: True}
        """)
    plo = tree.payload("part_plo.img", 0x200, tree.boot)
    mbr = tree.payload("part_hd0_mbr.img", 0x10, tree.boot)

    assert run_ib("disk", "--out", str(tree.root / "hd0.img")) == 0

    # virtual partition (ia32 MBR) overwrites the reserved space in plo, missing virtual and empty ones are skipped
    plo_data = plo.read_bytes()
    assert (tree.root / "hd0.img").read_bytes() == plo_data[:0x1be] + mbr.read_bytes() + plo_data[0x1ce:]


def test_disk_select_flash(tree, run_ib):
    tree.write("nvm.yaml", """
        flash0:
          size: 0x10000
          block_size: 0x1000
          partitions: [{name: a}]
        flash1:
          size: 0x10000
          block_size: 0x1000
          partitions: [{name: b}]
        """)
    tree.payload("part_b.img", 0x10, tree.boot)

    assert run_ib("disk", "--name", "flash1") == 0
    assert (tree.boot / "flash1.disk").exists() and not (tree.boot / "flash0.disk").exists()

    with pytest.raises(ValueError, match="No disk image created"):
        run_ib("disk", "--name", "flash2")


def read_manifest(tree, run_ib) -> dict:
    assert run_ib("manifest") == 0
    return json.loads((tree.boot / "manifest.json").read_text())


def read_device(tree, run_ib, name: str = "flash0") -> dict:
    return next(d for d in read_manifest(tree, run_ib)["devices"] if d["name"] == name)


def read_contents(tree, img_name: str) -> list:
    """Intermediate partition image contents (from the build dir)"""
    return json.loads((tree.records / f"{img_name}.json").read_text())["contents"]


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_disk_meta(project, run_ib):
    run_ib("partition", "--name", "plo", "--contents", str(project.payload("plo.img", 0x800)))
    run_ib("partition", "--name", "kernel", "--script", "user.plo.yaml")
    rootfs = project.payload("rootfs.jffs2", 0x3000, project.boot)

    assert run_ib("disk", "--part", "rootfs=rootfs.jffs2") == 0

    disk = project.boot / "flash0.disk"
    kernel = project.boot / "part_kernel.img"
    manifest = read_manifest(project, run_ib)
    contents = [p.pop("contents") for d in manifest["devices"] for p in d["partitions"]]
    assert manifest == {
        "version": 1,
        "target": "armv7a7-imx6ull-evk",
        "devices": [{
            "name": "flash0", "plo_dev": "flash0", "size": 0x1000000, "block_size": 0x10000, "padding_byte": 0xff,
            "image": "boot/flash0.disk", "image_size": 0x113000, "sha256": sha256(disk),
            "partitions": [
                {"name": "plo", "offs": 0, "size": 0x10000, "type": "raw", "virtual": False, "optional": False,
                 "image": "boot/part_plo.img", "image_size": 0x800,
                 "sha256": sha256(project.boot / "part_plo.img")},
                {"name": "kernel", "offs": 0x10000, "size": 0x100000, "type": "raw", "virtual": False,
                 "optional": False, "image": "boot/part_kernel.img", "image_size": kernel.stat().st_size,
                 "sha256": sha256(kernel)},
                {"name": "rootfs", "offs": 0x110000, "size": 0xef0000, "type": "jffs2", "virtual": False,
                 "optional": False, "image": "boot/rootfs.jffs2", "image_size": 0x3000, "sha256": sha256(rootfs)},
            ],
        }],
        "images": [],
    }

    plo_contents, kernel_contents, rootfs_contents = contents
    assert plo_contents == [{"path": "prog.stripped/plo.img", "offs": 0, "size": 0x800, "max_size": None,
                             "sha256": sha256(project.prog / "plo.img")}]
    # partition contents are taken from the build dir, only the manifest lands in the boot dir
    assert kernel_contents == read_contents(project, "part_kernel.img")
    assert sorted(p.name for p in project.boot.glob("*.json")) == ["manifest.json"]
    assert [(c["path"], c["offs"], c["max_size"]) for c in kernel_contents] == [
        ("plo-scripts/user.plo", 0, 0x1000),
        (f"prog.stripped/{KERNEL}.elf", 0x1000, None),
        ("prog.stripped/dummyfs", 0x2000, None),
        ("prog.stripped/psh", 0xc000, None),
        ("rootfs/etc/hostid", 0x10000, None),
    ]
    assert all(c["sha256"] == sha256(project.root / c["path"]) for c in kernel_contents)
    assert rootfs_contents is None  # not built by image_builder


def test_disk_meta_stale_contents(project, run_ib, caplog):
    run_ib("partition", "--name", "kernel", "--script", "user.plo.yaml")
    project.payload("part_kernel.img", 0x20, project.boot)  # rebuilt by other means

    assert run_ib("disk", "--part", "plo=none", "--part", "rootfs=none") == 0

    assert read_device(project, run_ib)["partitions"][1]["contents"] is None
    assert "stale metadata" in caplog.text


def test_disk_meta_same_image_name(project, run_ib, tmp_path, caplog):
    run_ib("partition", "--name", "kernel", "--script", "user.plo.yaml")
    other = project.payload("part_kernel.img", 0x20, tmp_path / "elsewhere")

    assert run_ib("disk", "--part", "plo=none", "--part", f"kernel={other}", "--part", "rootfs=none") == 0

    assert read_device(project, run_ib)["partitions"][1]["contents"] is None
    assert "stale metadata" not in caplog.text


def test_ptable_meta(tree, run_ib, psdisk):
    tree.write("nvm.yaml", """
        flash0:
          size: 0x10000
          block_size: 0x1000
          ptable_blocks: 2
          partitions: [{name: a}]
        """)

    assert run_ib("ptable") == 0

    contents = read_contents(tree, "part_flash0_ptable.img")
    assert [(c["path"], c["offs"]) for c in contents] == [("boot/flash0.ptable", 0), ("boot/flash0.ptable", 0x1000)]


def test_disk_meta_skipped_parts(tree, run_ib):
    tree.write("nvm.yaml", """
        hd0:
          size: 0x10000
          block_size: 0x1000
          partitions:
            - {name: plo, size: 0x1000}
            - {name: mbr, offs: 0x1be, size: 0x10, virtual: True}
            - {name: kernel, offs: 0x1000, size: 0x1000}
            - {name: data, offs: 0x2000, size: 0x1000, optional: True}
            - {name: extra, offs: 0x3000, size: 0x1000, virtual: True}
            - {name: empty, offs: 0x4000, empty: True}
        """)
    plo = tree.payload("plo.img", 0x200, tree.prog)
    tree.payload("part_hd0_mbr.img", 0x10, tree.boot)
    tree.payload("part_data.img", 0x20, tree.boot)

    out = tree.root / "out" / "hd0.img"
    out.parent.mkdir()
    assert run_ib("disk", "--part", f"plo={plo}", "--part", "kernel=none", "--out", str(out)) == 0

    dev = read_device(tree, run_ib, "hd0")
    assert dev["image"] == "out/hd0.img"
    assert [(p["name"], p["image"], p["optional"]) for p in dev["partitions"]] == [
        ("plo", "prog.stripped/plo.img", False),  # override outside of the boot dir
        ("mbr", "boot/part_hd0_mbr.img", False),
        ("kernel", None, True),  # overridden with `none`
        ("data", "boot/part_data.img", True),  # optional in NVM config
        ("extra", None, True),  # missing virtual partition
        ("empty", None, True),
    ]
    assert dev["partitions"][2]["image_size"] == 0 and dev["partitions"][2]["sha256"] is None


def test_disk_meta_multiple_devices(tree, run_ib):
    tree.write("nvm.yaml", """
        flash0:
          size: 0x10000
          block_size: 0x1000
          partitions: [{name: a}]
        flash1:
          size: 0x20000
          block_size: 0x2000
          partitions: [{name: b}]
        """)
    tree.payload("part_a.img", 0x10, tree.boot)
    tree.payload("part_b.img", 0x10, tree.boot)

    # separate runs for each device - all of them are described
    assert run_ib("disk", "--name", "flash1") == 0
    assert run_ib("disk", "--name", "flash0") == 0

    devices = read_manifest(tree, run_ib)["devices"]
    assert [(d["name"], d["plo_dev"], d["block_size"], d["image"], [p["name"] for p in d["partitions"]])
            for d in devices] == [
        ("flash0", "flash0", 0x1000, "boot/flash0.disk", ["a"]),
        ("flash1", "flash1", 0x2000, "boot/flash1.disk", ["b"]),
    ]


def test_manifest_same_device_twice(project, run_ib):
    project.payload("part_plo.img", 0x10, project.boot)
    project.payload("part_kernel.img", 0x10, project.boot)

    assert run_ib("disk", "--part", "rootfs=none") == 0
    assert run_ib("disk", "--part", "rootfs=none", "--out", "phoenix.disk") == 0

    with pytest.raises(ValueError, match="device flash0: multiple disk images"):
        run_ib("manifest")


def test_manifest_other_images(project, run_ib):
    run_ib("partition", "--name", "kernel", "--script", "user.plo.yaml")
    plo = project.payload("plo.img", 0x800)
    run_ib("partition", "--name", "plo", "--contents", str(plo))

    # plo image built, but another one put on the device
    assert run_ib("disk", "--part", f"plo={plo}", "--part", "rootfs=none") == 0

    manifest = read_manifest(project, run_ib)
    part_plo = project.boot / "part_plo.img"
    assert [p["image"] for p in manifest["devices"][0]["partitions"]] == [
        "prog.stripped/plo.img", "boot/part_kernel.img", None]
    assert manifest["images"] == [{
        "image": "boot/part_plo.img", "image_size": 0x800, "sha256": sha256(part_plo),
        "contents": read_contents(project, "part_plo.img"),
    }]


def test_manifest_no_devices(project, run_ib):
    run_ib("partition", "--name", "kernel", "--script", "user.plo.yaml")

    manifest = read_manifest(project, run_ib)
    assert manifest["devices"] == []
    assert [i["image"] for i in manifest["images"]] == ["boot/part_kernel.img"]


@pytest.mark.parametrize("part, exc", [("unknown=x.img", KeyError), ("rootfs=big.img", ValueError)])
def test_disk_errors(project, run_ib, part, exc):
    with open(project.boot / "big.img", "wb") as f:
        f.truncate(0x1000000)

    with pytest.raises(exc):
        run_ib("disk", "--part", "plo=none", "--part", "kernel=none", "--part", part)


def test_ptable(tree, run_ib, psdisk):
    tree.write("nvm.yaml", """
        flash0:
          size: 0x100000
          block_size: 0x10000
          padding_byte: 0xff
          ptable_blocks: 2
          partitions:
            - {name: kernel, size: 0x40000}
            - {name: rootfs, size: 0x80000, type: jffs2}
            - {name: mtd, offs: 0, size: 0x100000, virtual: True}
        """)

    assert run_ib("ptable") == 0

    assert psdisk == [[str(tree.boot / "psdisk"), str(tree.boot / "flash0.ptable"), "-m", "0x100000,0x10000",
                       "-p", "kernel,0x0,0x40000,0x51", "-p", "rootfs,0x40000,0x80000,0x72"]]
    ptable = (tree.boot / "flash0.ptable").read_bytes()
    img = (tree.boot / "part_flash0_ptable.img").read_bytes()
    assert img == ptable + b"\xff" * (0x10000 - len(ptable)) + ptable


def test_ptable_as_regular_partition(tree, run_ib, psdisk):
    tree.write("nvm.yaml", """
        flash0:
          size: 0x100000
          block_size: 0x10000
          partitions:
            - {name: kernel, size: 0x40000}
            - {name: ptable, offs: 0xf0000}
        """)

    assert run_ib("ptable") == 0

    assert psdisk[0][-4:] == ["-p", "kernel,0x0,0x40000,0x51", "-p", "ptable,0xf0000,0x10000,0x51"]
    assert (tree.boot / "part_ptable.img").read_bytes() == (tree.boot / "flash0.ptable").read_bytes()


def test_ptable_missing_partition(project, run_ib, psdisk):
    with pytest.raises(ValueError, match="No ptable partition defined for flash flash0"):
        run_ib("ptable")


def test_no_subcommand(tree, run_ib, capsys):
    with pytest.raises(SystemExit):
        run_ib()
    assert "the following arguments are required: cmd" in capsys.readouterr().err


def test_missing_required_env(tree, run_ib, monkeypatch, capsys):
    monkeypatch.delenv("PREFIX_BOOT")

    with pytest.raises(SystemExit):
        run_ib("query", "x")
    assert "--prefix-boot" in capsys.readouterr().err

    # the same values can be given in command line instead
    assert run_ib("--prefix-boot", str(tree.boot), "query", "--nvm", "", "x") == 0


def test_image_manifest_path(project, run_ib, monkeypatch):
    project.payload("part_plo.img", 0x10, project.boot)
    project.payload("part_kernel.img", 0x10, project.boot)
    assert run_ib("disk", "--part", "rootfs=none") == 0

    out = project.root / "other" / "m.json"
    assert run_ib("--image-manifest", str(out), "manifest") == 0
    assert json.loads(out.read_text())["devices"][0]["name"] == "flash0"


def test_image_manifest_unset(project, run_ib, monkeypatch):
    project.payload("part_plo.img", 0x10, project.boot)
    project.payload("part_kernel.img", 0x10, project.boot)
    monkeypatch.delenv("IMAGE_MANIFEST")

    # only the `manifest` command needs it
    assert run_ib("disk", "--part", "rootfs=none") == 0
    with pytest.raises(ValueError, match="Image manifest path not set"):
        run_ib("manifest")


def test_image_records_unset(project, run_ib, monkeypatch):
    project.payload("part_plo.img", 0x10, project.boot)
    monkeypatch.delenv("IMAGE_RECORDS")
    monkeypatch.delenv("PREFIX_BUILD", raising=False)

    # images are created as usual, just not recorded
    assert run_ib("partition", "--name", "kernel", "--script", "user.plo.yaml") == 0
    assert run_ib("disk", "--part", "rootfs=none") == 0
    assert (project.boot / "flash0.disk").is_file() and not project.records.exists()

    with pytest.raises(ValueError, match="Image records directory not set"):
        run_ib("manifest")


def run_process(*argv):
    return subprocess.run([sys.executable, str(IMAGE_BUILDER), *argv], capture_output=True, text=True,
                          env=os.environ.copy(), check=False)


def test_process_version():
    proc = run_process("--version")

    assert (proc.returncode, proc.stdout) == (0, "image_builder.py 1.2.0\n")


def test_process_script(project):
    proc = run_process("-vv", "script", "--script", "user.plo.yaml")

    assert proc.returncode == 0, proc.stderr
    assert "PLO script written to" in proc.stderr
    assert (project.plo / "user.plo").exists()


def test_process_error(tree):
    proc = run_process("query", "--nvm", "missing.yaml", "x")

    assert proc.returncode != 0
    assert "FileNotFoundError" in proc.stderr
