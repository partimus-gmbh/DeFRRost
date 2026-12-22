# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""Gives the stored inputs of a fuzzing harness to its program.

tests/fuzz/test_fuzz_TARGET.py belongs to the program of the same name. Its
inputs are the files of tests/fuzz/seeds/TARGET/ and
tests/fuzz/regressions/TARGET/. The command line is the same for the replay
driver and for a libFuzzer program: each file runs once.
"""

import os
import subprocess

import frrtest


def replay(test_file):
    base, name = os.path.split(os.path.abspath(test_file))
    name = os.path.splitext(name)[0]
    target = name[len("test_fuzz_") :]

    files = []
    for kind in ("seeds", "regressions"):
        directory = os.path.join(base, kind, target)
        if os.path.isdir(directory):
            files += [os.path.join(directory, f) for f in sorted(os.listdir(directory))]
    assert files, "no stored input for {}".format(target)

    proc = subprocess.run(
        [frrtest.binpath(os.path.join(base, name))] + files,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )
    output = proc.stdout.decode("utf8", "replace")
    assert proc.returncode == 0, "exit {}, the end of the output:\n{}".format(
        proc.returncode, output[-6000:]
    )
