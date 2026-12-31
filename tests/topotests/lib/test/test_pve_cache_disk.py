#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The build cache disk of a runner VM as vm/pve.sh configures it: with discard,
and never another disk.
"""

import os
import re
import subprocess

import pytest

VM = os.path.join(os.path.dirname(os.path.realpath(__file__)), "../../vm")
OURS = "pool:vm-9200-disk-1,iothread=1,serial=topotest-cache,size=64G"


def cache_disk(current, storage="pool"):
    "What pve.sh gives VM 9200 as scsi1: (exit status, output)"
    with open(os.path.join(VM, "pve.sh"), encoding="utf-8") as f:
        text = f.read()
    functions = [
        re.search(r"^\t%s\(\) \{\n.*?^\t\}\n" % name, text, re.M | re.S).group(0)
        for name in ("refuse", "cache_disk")
    ]
    script = "set -eu -o pipefail\nSTORAGE=$1\n%s\nd=$(cache_disk 9200 64 \"$2\")\necho \"$d\"" % (
        "\n".join(functions)
    )
    run = subprocess.run(
        ["bash", "-c", script, "_", storage, current],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        universal_newlines=True,
        check=False,
    )
    return run.returncode, run.stdout.strip()


def test_a_vm_without_the_disk_gets_one_with_discard():
    assert cache_disk("") == (
        0,
        "pool:64,iothread=1,discard=on,serial=topotest-cache",
    )


def test_a_disk_without_discard_stays_the_same_volume():
    assert cache_disk(OURS) == (0, OURS + ",discard=on")


@pytest.mark.parametrize("value", ["on", "ignore"])
def test_a_disk_that_says_what_it_does_is_left(value):
    assert cache_disk(OURS + ",discard=" + value) == (0, "")


@pytest.mark.parametrize(
    "current",
    [
        "pool:vm-9200-disk-1,iothread=1,size=64G",
        "pool:vm-9200-disk-1,serial=topotest-cache-2,size=64G",
        "pool:vm-9201-disk-1,iothread=1,serial=topotest-cache,size=64G",
        "other:vm-9200-disk-1,iothread=1,serial=topotest-cache,size=64G",
        "/dev/sdb,serial=topotest-cache",
    ],
)
def test_another_disk_is_refused(current):
    status, output = cache_disk(current)
    assert status == 3
    assert "scsi1" in output
