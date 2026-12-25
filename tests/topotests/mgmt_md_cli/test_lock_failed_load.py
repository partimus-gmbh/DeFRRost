#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A file load whose text part was refused loads no YANG section.

The text of a file and its YANG section are two commits of one load. When
the commit of the text is refused (staticd refuses a gateway next to the
blackhole of 192.0.2.0/24), the load has failed:

- vtysh does not send the section and keeps it next to the file
  (FILE.yang-rejected), as for a section mgmtd refuses, and fails;
- mgmtd refuses a section sent in that session all the same;
- mgmtd refuses a section outside a file load (from the enable mode):
  a section belongs to the load of a file;
- a file copied to running whose text a daemon commits in batches of its
  own (isisd) is not loaded when one of those batches fails, whatever
  command commits it: vtysh sends no section.
"""

import base64
import json
import os
import sys

import pytest
from lib.md_cli import terminal
from lib.mgmt_edit import rejections
from lib.topogen import Topogen
from lib.topotest import write_daemon_file

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from lock_lib import BASE, contents, names, names_in, reset, services_data

pytestmark = [pytest.mark.mgmtd, pytest.mark.staticd, pytest.mark.isisd]

DIVIDER = "yang-config json"
FILE = "/tmp/lock-failed.conf"
REJECTED = FILE + ".yang-rejected"
# a line staticd refuses: a gateway next to the blackhole of BASE
REFUSED_LINE = "ip route %s 10.10.10.1" % BASE
REFUSAL = "blackhole and non-blackhole"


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


def section_steps(data):
    "The terminal steps that send data as the YANG section and load it."
    code = base64.b64encode(json.dumps(data).encode("utf-8")).decode("ascii")
    return [
        {"send": "XFRR_yang_section_data " + code},
        {"send": "XFRR_yang_section_load"},
    ]


def test_vtysh_skips_section_after_refused_text(tgen):
    """vtysh -f of a file whose text staticd refuses and whose section adds
    T47: the load fails, T47 is in neither datastore, the section is kept
    in FILE.yang-rejected, the refused line is not in running."""
    r1 = tgen.gears["r1"]
    section = json.dumps(services_data("T47"), indent=2) + "\n"
    write_daemon_file(r1, FILE, "%s\n%s\n%s" % (REFUSED_LINE, DIVIDER, section))
    r1.cmd("rm -f " + REJECTED)
    try:
        status, out, err = r1.net.cmd_status("timeout 120 vtysh -f " + FILE, warn=False)
        out += err
        assert REFUSAL in out, out
        loaded = names(r1)
        assert loaded == [], (
            "the section of a file whose text was refused was loaded: running %s\n%s"
            % (loaded, out)
        )
        assert names(r1, "candidate") == []
        assert status != 0, out
        kept = r1.cmd("cat " + REJECTED)
        assert kept == DIVIDER + "\n" + section, "the section is not kept:\n" + kept
        assert REFUSED_LINE not in r1.vtysh_cmd("show running-config")
    finally:
        r1.cmd("rm -f %s %s" % (FILE, REJECTED))
        reset(r1)


def test_mgmtd_refuses_section_after_refused_text(tgen):
    """A file-lock session whose text commit staticd refused sends a
    section with T48 all the same: mgmtd refuses it, T48 is in neither
    datastore."""
    r1 = tgen.gears["r1"]
    try:
        res = terminal(
            r1,
            [
                {"send": "configure terminal file-lock"},
                {"send": "XFRR_start_configuration"},
                {"send": REFUSED_LINE},
                {"send": "XFRR_end_configuration"},
            ]
            + section_steps(services_data("T48"))
            + [contents("running"), contents("candidate"), {"send": "end"}],
        )
        assert REFUSAL in res[3], res[3]
        assert "T48" not in names_in(
            res[6]
        ), "mgmtd loaded the section of a load whose text was refused: %s\n%s" % (
            res[6],
            res[5],
        )
        assert rejections(res[5]), "the section was not refused:\n" + res[5]
        assert "T48" not in names_in(res[7]), res[7]
    finally:
        reset(r1)


def test_section_outside_a_file_load(tgen):
    """A vtysh in the enable mode, in no file load, sends a section with
    T49: it is refused, T49 is in neither datastore."""
    r1 = tgen.gears["r1"]
    try:
        res = terminal(
            r1,
            section_steps(services_data("T49"))
            + [contents("running"), contents("candidate")],
        )
        assert "T49" not in names_in(
            res[2]
        ), "a section outside a file load was loaded: %s\n%s" % (res[2], res[1])
        assert rejections(res[0] + res[1]), res[0] + res[1]
        assert "T49" not in names_in(res[3]), res[3]
    finally:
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
    datastore, the section is kept in FILE.yang-rejected, isisd has no
    instance T74."""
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
        kept = r1.cmd("cat " + REJECTED)
        assert kept == DIVIDER + "\n" + section, "the section is not kept:\n" + kept
    finally:
        r1.cmd("rm -f %s %s" % (FILE, REJECTED))
        reset(r1)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
