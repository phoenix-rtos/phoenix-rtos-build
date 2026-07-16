#
# Build core
#
# Copyright 2026 Phoenix Systems
# Author: Adam Greloch
#
# SPDX-License-Identifier: BSD-3-Clause
#

import sys
from functools import cache
from pathlib import Path
from typing import NoReturn

from build_core.logger import logger


BUILD_ENV_PATH = Path(__file__).parent.parent / "build.env"


def die(*fmt: object, sep: str = " ") -> NoReturn:
    """Logs an error and exits with failure (Python counterpart of b_die)"""
    logger.error(*fmt, sep=sep)
    sys.exit(1)


def parse_env(buf: str, null_terminated: bool = False) -> dict[str, str]:
    env = dict()
    for line in buf.split("\0" if null_terminated else "\n"):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if "=" in line:
            key, value = line.split("=", 1)
            env[key.strip()] = value.strip("'\" ")
    return env


@cache
def build_env() -> dict[str, str]:
    return parse_env(BUILD_ENV_PATH.read_text(encoding="utf-8"))
