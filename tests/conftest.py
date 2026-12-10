#
# Tests - common setup
#
# Copyright 2026 Phoenix Systems
# Author: Adam Greloch
#
# SPDX-License-Identifier: BSD-3-Clause
#

import sys
from pathlib import Path

# the tested modules (generate_sbom.py, build_core, port_manager) live in the repository root
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
