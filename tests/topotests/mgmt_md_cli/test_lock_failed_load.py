#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A file load whose text part was refused loads no YANG section.

The text of a file and its YANG section are one load. When its text is
refused (a second affinity map with the bit position of the one of
r1/frr.conf), the load has failed:

- vtysh sends mgmtd's share, the refused line and the section, as one
  load request: mgmtd refuses it whole, names the refusal, writes no copy
  of the section next to the file, and vtysh fails;
- a file copied to running whose text a daemon commits in batches of its
  own (isisd) is not loaded when one of those batches fails, whatever
  command commits it: vtysh sends no section.
"""

import json
import os
import sys

import pytest
from lib.topogen import Topogen
from lib.topotest import write_daemon_file

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from lock_lib import names, reset, services_data

pytestmark = [pytest.mark.mgmtd, pytest.mark.staticd, pytest.mark.isisd]

DIVIDER = "yang-config json"
FILE = "/tmp/lock-failed.conf"
# the copy of a refused section the old loader wrote: never written now
REJECTED = FILE + ".yang-rejected"
# vtysh's line for mgmtd's answer to a refused load request
ANSWER_REFUSED = "load-answer refused"
# a line whose commit is refused: the bit position of r1/frr.conf's map
REFUSED_LINE = "affinity-map refused bit-position 1"
REFUSAL = "Unique data leaf"


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(
        os.path.join(CWD, "r1/frr.conf"), daemons=["zebra", "staticd", "isisd"]
    )
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


@pytest.fixture(autouse=True)
def skip_on_failure(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)


def test_vtysh_skips_section_after_refused_text(tgen):
    """vtysh -f of a file whose text is refused and whose section adds
    T47: the load request is refused whole, T47 is in neither datastore,
    no copy of the section is written, the refused line is not in
    running."""
    r1 = tgen.gears["r1"]
    section = json.dumps(services_data("T47"), indent=2) + "\n"
    write_daemon_file(r1, FILE, "%s\n%s\n%s" % (REFUSED_LINE, DIVIDER, section))
    r1.cmd("rm -f " + REJECTED)
    try:
        status, out, err = r1.net.cmd_status("timeout 120 vtysh -f " + FILE, warn=False)
        out += err
        assert REFUSAL in out, out
        assert ANSWER_REFUSED in out, out
        loaded = names(r1)
        assert loaded == [], (
            "the section of a file whose text was refused was loaded: running %s\n%s"
            % (loaded, out)
        )
        assert names(r1, "candidate") == []
        assert status != 0, out
        rejected = r1.cmd("ls %s 2>&1" % REJECTED)
        assert "No such file" in rejected, rejected
        assert REFUSED_LINE not in r1.vtysh_cmd("show running-config")
    finally:
        r1.cmd("rm -f %s %s" % (FILE, REJECTED))
        reset(r1)


def isis_full_batch():
    """isisd's text of a file whose batch fails at its commit: the second
    area address has another system ID (isisd refuses it at validation),
    and the batch is full (lib/northbound_cli.h, NB_CMD_BATCH_SIZE 5000) at
    its last line, whose command commits it."""
    return (
        [
            "router isis T74",
            " net 49.0001.1111.1111.1111.00",
            " net 49.0002.2222.2222.2222.00",
        ]
        + [" is-type level-1"] * 4997
        + ["exit"]
    )


def test_copy_skips_section_after_failed_daemon_batch(tgen):
    """copy FILE running-config of a file whose isisd text fails in a full
    batch and whose section adds T74: the copy fails, T74 is in neither
    datastore, no copy of the section is written, isisd has no instance
    T74."""
    r1 = tgen.gears["r1"]
    section = json.dumps(services_data("T74"), indent=2) + "\n"
    text = "\n".join(isis_full_batch())
    write_daemon_file(r1, FILE, "%s\n%s\n%s" % (text, DIVIDER, section))
    r1.cmd("rm -f " + REJECTED)
    try:
        status, out, err = r1.net.cmd_status(
            "timeout 300 vtysh -c 'copy %s running-config'" % FILE, warn=False
        )
        out += err
        assert "System ID must not change" in out, out[-4000:]
        loaded = names(r1)
        assert loaded == [], (
            "the section of a file whose daemon batch failed was loaded: running %s\n%s"
            % (loaded, out[-4000:])
        )
        assert names(r1, "candidate") == []
        assert "T74" not in r1.vtysh_cmd("show running-config", daemon="isisd")
        rejected = r1.cmd("ls %s 2>&1" % REJECTED)
        assert "No such file" in rejected, rejected
    finally:
        r1.cmd("rm -f %s %s" % (FILE, REJECTED))
        reset(r1)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
