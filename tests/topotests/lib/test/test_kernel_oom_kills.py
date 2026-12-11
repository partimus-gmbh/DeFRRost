#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A process the kernel kills for memory vanishes without a line in its own
log, so the library reads the kernel's own count of such kills
(/proc/vmstat oom_kill) to name it next to a test that failed.
"""

import os
import sys

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../../"))

# pylint: disable=C0413
from lib.topotest import kernel_oom_kills, oom_kill_note

VMSTAT = """nr_free_pages 1013296
pgfault 81920
oom_kill 3
nr_unstable 0
"""


def test_count_read_from_vmstat(tmp_path):
    path = tmp_path / "vmstat"
    path.write_text(VMSTAT)
    assert kernel_oom_kills(str(path)) == 3


def test_count_unknown_without_the_line(tmp_path):
    path = tmp_path / "vmstat"
    path.write_text("nr_free_pages 1013296\npgfault 81920\n")
    assert kernel_oom_kills(str(path)) is None


def test_count_unknown_without_the_file(tmp_path):
    assert kernel_oom_kills(str(tmp_path / "missing")) is None


def test_note_names_the_kills_since_the_start():
    note = oom_kill_note(1, 4)
    assert "3" in note and "memory" in note


def test_no_note_without_a_kill():
    assert oom_kill_note(4, 4) == ""


def test_no_note_when_a_count_is_unknown():
    assert oom_kill_note(None, 4) == ""
    assert oom_kill_note(4, None) == ""
