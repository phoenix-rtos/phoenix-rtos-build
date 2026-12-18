#
# Tests - common setup
#
# Copyright 2026 Phoenix Systems
# Author: Adam Greloch
#
# SPDX-License-Identifier: BSD-3-Clause
#

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# the tested modules (generate_sbom.py, build_core, port_manager) live in the repository root
sys.path.insert(0, str(ROOT))


def _load_build_env() -> None:
    out = subprocess.run(
        ["env", "-i", "bash", "-c", 'set -a; source "$1"; env -0', "_", ROOT / "build.env"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    for entry in filter(None, out.split("\0")):
        key, value = entry.split("=", 1)
        os.environ.setdefault(key, value)


_load_build_env()
