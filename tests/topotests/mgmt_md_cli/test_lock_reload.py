#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
frr-reload.py sends no YANG replacement after a text stage that failed.

A reload applies the text of a file in steps of their own vtysh -f runs,
then the file's YANG section as one replacement. Each run is a load of its
own: another writer may act between them. When a text stage fails and is
not recovered, the reload does not send the section: the section is kept
next to the file (FILE.yang-rejected), the model-driven configuration
stays as it was and the reload fails.

The text stage fails here by a vtysh of the test that refuses the files of
lines to add (`--bindir`), and passes every other call to vtysh.
"""

import json
import os
import sys

import pytest
from lib.topogen import Topogen
from lib.topolog import logger
from lib.topotest import write_daemon_file

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from lock_lib import names, reset, routing, services_data

pytestmark = [pytest.mark.mgmtd, pytest.mark.staticd]

DIVIDER = "yang-config json"
RELOAD = "/usr/lib/frr/frr-reload.py"
FILE = "/tmp/lock-reload.conf"
REJECTED = FILE + ".yang-rejected"
WRAPDIR = "/tmp/lock-reload-bin"

# vtysh for frr-reload: the files of lines to add are refused, every other
# call goes to the real vtysh (VTYSH)
REFUSING = r"""#!/usr/bin/env python3
import os, re, sys

args = sys.argv[1:]
if "-f" in args:
    name = os.path.basename(args[args.index("-f") + 1])
    if re.fullmatch(r"reload-[a-z0-9_]+\.txt", name):
        sys.stderr.write("line 1: %% refused for the test: %s\n" % name)
        sys.exit(13)
os.execv(VTYSH, [VTYSH] + args)
"""


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(
        os.path.join(CWD, "r1/frr.conf"), daemons=["zebra", "staticd"]
    )
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


@pytest.fixture(autouse=True)
def skip_on_failure(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)


def test_no_section_after_failed_text_stage(tgen):
    """A reload of a file that adds a route in its text and T50 in its
    section, with the adds refused: the reload fails, T50 is not in
    running, the section is kept in FILE.yang-rejected."""
    r1 = tgen.gears["r1"]
    route = "198.51.100.51/32"
    vtysh = r1.cmd_raises("command -v vtysh").strip()
    r1.cmd_raises("mkdir -p " + WRAPDIR)
    write_daemon_file(
        r1, WRAPDIR + "/vtysh", REFUSING.replace("VTYSH", repr(vtysh)), mode=0o755
    )
    text = r1.vtysh_cmd("show running-config no-header")
    assert DIVIDER not in text, text
    section = json.dumps(services_data("T50"), indent=2) + "\n"
    write_daemon_file(
        r1,
        FILE,
        "%s\nip route %s blackhole\n%s\n%s" % (text, route, DIVIDER, section),
    )
    r1.cmd("rm -f " + REJECTED)
    try:
        status, out, err = r1.net.cmd_status(
            "%s --reload --bindir %s %s" % (RELOAD, WRAPDIR, FILE), warn=False
        )
        logger.info("reload: %d\n%s%s", status, out, err)
        assert "refused for the test" in out + err, out + err
        assert route not in routing(r1), "the refused text was applied"
        loaded = names(r1)
        assert loaded == [], (
            "the reload sent its YANG section after a failed text stage: "
            "running %s" % loaded
        )
        assert status != 0, out + err
        kept = r1.cmd("cat " + REJECTED)
        assert "T50" in kept and kept.startswith(DIVIDER), kept
    finally:
        r1.cmd("rm -rf %s %s %s" % (FILE, REJECTED, WRAPDIR))
        reset(r1, [route])


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
