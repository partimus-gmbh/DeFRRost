#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The disks of a runner VM as vm/pve.sh configures them: the build cache disk
with discard, never another disk, and a new volume that a busy storage did not
make in time is asked for once more.
"""

import os
import re
import subprocess

import pytest

VM = os.path.join(os.path.dirname(os.path.realpath(__file__)), "../../vm")
OURS = "pool:vm-9200-disk-1,iothread=1,serial=topotest-cache,size=64G"


def run_with(names, script, *args):
    "Run script with these functions of pve.sh: (exit status, output)"
    with open(os.path.join(VM, "pve.sh"), encoding="utf-8") as f:
        text = f.read()
    functions = [
        re.search(r"^\t%s\(\) \{\n.*?^\t\}\n" % name, text, re.M | re.S).group(0)
        for name in names
    ]
    run = subprocess.run(
        ["bash", "-c", "set -eu -o pipefail\n" + "\n".join(functions) + script, "_"]
        + list(args),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        universal_newlines=True,
        check=False,
    )
    return run.returncode, run.stdout.strip()


def cache_disk(current, storage="pool"):
    "What pve.sh gives VM 9200 as scsi1: (exit status, output)"
    return run_with(
        ("refuse", "cache_disk"),
        'STORAGE=$1\nd=$(cache_disk 9200 64 "$2")\necho "$d"',
        storage,
        current,
    )


TIMEOUT = "command 'zfs create -s -V 12k pool/vm-9200-disk-0' failed: got timeout"


def set_new_disk(*answers):
    """
    Ask for a disk of a storage that answers so, "" is a success: (exit
    status, output, calls of qm)
    """
    status, output = run_with(
        ("set_new_disk",),
        """
answers=("$@")
n=$(mktemp)
trap 'echo "calls $(wc -l < "$n")"; rm -f "$n"' EXIT
sleep() { :; }
require_reserved() { [ "$*" = "9200 job runner" ]; }
qm() {
    [ "$*" = "set 9200 --scsi0 pool:0,ro=1" ] || return 99
    echo >> "$n"
    local a=${answers[$(($(wc -l < "$n") - 1))]}
    [ -z "$a" ] || { echo "$a" >&2; return 255; }
    echo "update VM 9200"
}
set_new_disk 9200 job --scsi0 pool:0,ro=1
""",
        *answers
    )
    lines = output.splitlines()
    return status, "\n".join(lines[:-1]), int(lines[-1].split()[1])


def test_a_disk_that_is_made_is_asked_for_once():
    assert set_new_disk("") == (0, "", 1)


def test_a_storage_that_took_too_long_is_asked_once_more():
    status, output, calls = set_new_disk(TIMEOUT, "")
    assert (status, calls) == (0, 2)
    assert "once more" in output and TIMEOUT in output


def test_a_storage_that_takes_too_long_twice_ends_it():
    status, output, calls = set_new_disk(TIMEOUT, TIMEOUT, "")
    assert (status, calls) == (255, 2)
    assert output.count(TIMEOUT) == 2


@pytest.mark.parametrize(
    "error", ["out of space", "command 'zfs destroy pool/x' failed: got timeout"]
)
def test_another_error_is_not_repeated(error):
    status, output, calls = set_new_disk(error, "")
    assert (status, calls) == (255, 1)
    assert error in output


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
