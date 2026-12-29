# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import os
import re
import subprocess

import frrtest


class TestZebraTcMiss(frrtest.TestMultiOut):
    program = "./test_zebra_tc_miss"


for case in [
    "every count of the frames",
    "every word with every configuration",
    "every order of segments, passes and answers",
    "the configuration names the option, denies it or is silent",
]:
    TestZebraTcMiss.okfail(case)

TestZebraTcMiss.exit_cleanly()

# What the child of a process with threads may call (signal-safety(7)), and what
# a compiler puts into any object.
CHILD_CALLS = {
    "syscall",
    "__errno_location",
    "sigaction",
    "sigemptyset",
    "sigprocmask",
    "_exit",
    "memcpy",
    "memset",
    "_GLOBAL_OFFSET_TABLE_",
    "__stack_chk_fail",
}

# the sanitizers register the object when the program starts, not in the child
SANITIZER_START = re.compile(
    r"__asan_(init|version_mismatch_check_v\d+|(un)?register_(elf_)?globals)$"
)


def test_child_calls_nothing_else():
    objects = [
        os.path.join("..", "zebra", name)
        for name in ("zebra_tc_miss_child.o", "zebra_zebra-zebra_tc_miss_child.o")
    ]
    there = [name for name in objects if os.path.exists(name)]
    assert there, "no object file of the child: {}".format(objects)
    out = subprocess.check_output(["nm", "-u", there[0]], text=True)
    asked = {line.split()[-1].split("@")[0] for line in out.splitlines() if line}
    assert "syscall" in asked, out
    others = {
        name
        for name in asked - CHILD_CALLS
        if not SANITIZER_START.match(name) and not name.startswith("__gcov_")
    }
    assert not others, "the child of zebra calls {}".format(sorted(others))
