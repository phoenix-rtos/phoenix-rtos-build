#
# Build core
#
# Copyright 2026 Phoenix Systems
# Author: Adam Greloch
#
# SPDX-License-Identifier: BSD-3-Clause
#

import sys
from typing import NoReturn

from build_core.logger import logger


def die(*fmt: object, sep: str = " ") -> NoReturn:
    """Logs an error and exits with failure (Python counterpart of b_die)"""
    logger.error(*fmt, sep=sep)
    sys.exit(1)
