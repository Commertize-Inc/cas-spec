# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Commertize, Inc.

# The tests run against the source tree (src/), stdlib only: python -m unittest discover -s tests -t .
import os
import sys

_SRC = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src")
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)
