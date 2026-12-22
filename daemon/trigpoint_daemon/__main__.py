# SPDX-License-Identifier: Apache-2.0
import sys

from .cli import main_safe

sys.exit(main_safe())          # the hook exits 2 on any fault this way too (round 15 reader L10)
