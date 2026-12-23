#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Which hook of a device a tc filter is at when the device has no plain clsact.
No daemon runs, each case has a network namespace of its own.

- A clsact whose ingress is a shared block: the ingress takes no filter by
  the device, the egress takes and shows one, and it can be deleted.
- A plain ingress qdisc: a filter put for the egress stands at the ingress,
  and a delete that names either hook takes it out.
- A clsact that came into the place of a plain ingress qdisc: a delete that
  names the egress leaves the filter with the same key at the ingress.
"""

import json
import os
import subprocess
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib.topolog import logger

KEY = "pref 20 handle 0x60030001 protocol all"


@pytest.fixture(name="tc")
def fixture_tc():
    "tc(ARGS) in the case's namespace: (exit code, output)."
    ns = "mhhook%d" % os.getpid()
    ip = ["ip", "netns", "exec", ns]
    subprocess.run(["ip", "netns", "add", ns], check=True)

    def run(args):
        p = subprocess.run(
            ip + ["tc"] + args.split(), capture_output=True, text=True, check=False
        )
        logger.info("tc %s: %d %s", args, p.returncode, p.stdout + p.stderr)
        return p.returncode, p.stdout

    try:
        subprocess.run(ip + ["ip", "link", "add", "t0", "type", "dummy"], check=True)
        yield run
    finally:
        subprocess.run(["ip", "netns", "del", ns], check=False)


def handles(tc, hook):
    rc, out = tc("-j filter show dev t0 %s" % hook)
    assert rc == 0
    return [
        f["options"]["handle"]
        for f in json.loads(out.strip() or "[]")
        if "handle" in f.get("options", {})
    ]


def test_shared_block_at_the_ingress_alone(tc):
    assert tc("qdisc add dev t0 ingress_block 22 clsact")[0] == 0
    assert tc("filter add dev t0 ingress %s flower action continue" % KEY)[0] != 0
    assert tc("filter add dev t0 egress %s flower action continue" % KEY)[0] == 0
    assert handles(tc, "egress") == [0x60030001]
    assert tc("filter del dev t0 egress %s flower" % KEY)[0] == 0
    assert handles(tc, "egress") == []


@pytest.mark.parametrize("hook", ["ingress", "egress"])
def test_delete_on_a_plain_ingress_qdisc(tc, hook):
    assert tc("qdisc add dev t0 ingress")[0] == 0
    assert tc("filter add dev t0 egress %s flower action continue" % KEY)[0] == 0
    assert handles(tc, "ingress") == [0x60030001]
    assert tc("filter del dev t0 %s %s flower" % (hook, KEY))[0] == 0
    assert handles(tc, "ingress") == []


def test_delete_names_the_hook_it_means(tc):
    """The answer to a look can be old: a delete for the egress, decided on a
    plain ingress qdisc, takes nothing from the ingress of a clsact."""
    assert tc("qdisc add dev t0 ingress")[0] == 0
    assert tc("filter add dev t0 egress %s flower action continue" % KEY)[0] == 0
    assert tc("qdisc del dev t0 ingress")[0] == 0
    assert tc("qdisc add dev t0 clsact")[0] == 0
    assert tc("filter add dev t0 ingress %s flower action continue" % KEY)[0] == 0
    assert tc("filter del dev t0 egress %s flower" % KEY)[0] != 0
    assert handles(tc, "ingress") == [0x60030001]
