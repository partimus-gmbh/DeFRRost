#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
frr-reload.py's text stage after the replace of mgmtd's share.

A reload replaces mgmtd's share of a file (its YANG section) in one load,
then applies the rest of the text in steps of their own vtysh -f runs. Each
run is a load of its own: another writer may act between them. When a text
step fails and is not recovered, the replace stays in running, the reload
ends 1 and says so, and the file is not saved.

The text stage fails here by a vtysh of the test that refuses the files of
lines to add (`--bindir`), and passes every other call to vtysh.

A failed file of line deletes is recovered line by line. A recovery that
did not apply every delete is a failed text stage: the deletes vtysh never
read, because it stopped reading the file, are applied again.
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
from lock_lib import names, reset, services_data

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


# SRv6 locators of zebra: text that no daemon takes from mgmtd, so only the
# text stage of a reload applies it
LOCATORS = {"LRA": "fcbb:aaaa:1::/48", "LRB": "fcbb:aaab:1::/48"}


def set_locators(node, add, names=tuple(LOCATORS)):
    "Each locator of names with its prefix, or without it."
    for name in names:
        lines = ["configure terminal", "segment-routing", " srv6", "  locators"]
        if add:
            lines += ["   locator %s" % name, "    prefix %s" % LOCATORS[name]]
        else:
            lines += ["   no locator %s" % name]
        node.vtysh_cmd("\n".join(lines))


def locators_in(text):
    "The locators of LOCATORS that text has."
    return [n for n in LOCATORS if " locator %s\n" % n in text]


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


def test_replace_stays_after_failed_text_stage(tgen):
    """A reload of a file that adds the locator LRA in its text and T50 in
    its section, with the adds refused: the reload ends 1 at the text stage
    and says so, T50 is in running, LRA is not, and no file is kept next
    to the file."""
    r1 = tgen.gears["r1"]
    vtysh = r1.cmd_raises("command -v vtysh").strip()
    r1.cmd_raises("mkdir -p " + WRAPDIR)
    write_daemon_file(
        r1, WRAPDIR + "/vtysh", REFUSING.replace("VTYSH", repr(vtysh)), mode=0o755
    )
    text = r1.vtysh_cmd("show running-config no-header")
    assert DIVIDER not in text, text
    set_locators(r1, True, ["LRA"])
    with_lra = r1.vtysh_cmd("show running-config no-header")
    set_locators(r1, False, ["LRA"])
    assert locators_in(with_lra) == ["LRA"], with_lra
    assert locators_in(r1.vtysh_cmd("show running-config")) == []
    section = json.dumps(services_data("T50"), indent=2) + "\n"
    write_daemon_file(r1, FILE, "%s\n%s\n%s" % (with_lra, DIVIDER, section))
    r1.cmd("rm -f " + REJECTED)
    try:
        status, out, err = r1.net.cmd_status(
            "%s --reload --bindir %s %s" % (RELOAD, WRAPDIR, FILE), warn=False
        )
        logger.info("reload: %d\n%s%s", status, out, err)
        assert status == 1, out + err
        assert "refused for the test" in out + err, out + err
        assert "The text of the file failed" in err, err
        running = r1.vtysh_cmd("show running-config")
        assert locators_in(running) == [], "the refused text was applied"
        assert names(r1) == ["T50"], "the replace did not stay: %s" % names(r1)
        assert r1.cmd("ls %s 2>/dev/null" % REJECTED).strip() == ""
    finally:
        r1.cmd("rm -rf %s %s %s" % (FILE, REJECTED, WRAPDIR))
        set_locators(r1, False)
        reset(r1)


# vtysh for frr-reload: a file of line deletes is not read past its first
# "exit", as when vtysh rejected the context line before it, and nothing of
# it is applied. The file "stop" next to it says how the read stopped: at an
# "exit" at the top level or by a read error. Every other call goes to the
# real vtysh (VTYSH).
STOPPING = r"""#!/usr/bin/env python3
import os, re, sys

args = sys.argv[1:]
if "-f" in args:
    path = args[args.index("-f") + 1]
    if re.fullmatch(r"reload-del-[a-z0-9_]+\.txt", os.path.basename(path)):
        with open(path) as f:
            lines = [line.strip() for line in f]
        with open(os.path.join(os.path.dirname(sys.argv[0]), "stop")) as f:
            stop = f.read().strip()
        if "exit" in lines:
            last = lines.index("exit") + 1
            sys.stderr.write("line 1: %% refused for the test: %s\n" % lines[0])
            if stop == "exit":
                sys.stderr.write(
                    "line %d: exit ends the read, the lines behind it are not read\n"
                    % last
                )
            else:
                sys.stderr.write(
                    "%% Could not read the configuration file after line %d: "
                    "Input/output error\n" % last
                )
            sys.exit(1)
os.execv(VTYSH, [VTYSH] + args)
"""


def test_deletes_behind_stopped_read(tgen):
    """A reload that deletes the two locators of LOCATORS, with a vtysh that
    stops reading the file of deletes after the first one, at an "exit" or
    by a read error: the locators are gone and the section T51 or T52 is
    loaded. A delete that vtysh never read is applied again, it is no
    delete that was done."""
    r1 = tgen.gears["r1"]
    vtysh = r1.cmd_raises("command -v vtysh").strip()
    r1.cmd_raises("mkdir -p " + WRAPDIR)
    write_daemon_file(
        r1, WRAPDIR + "/vtysh", STOPPING.replace("VTYSH", repr(vtysh)), mode=0o755
    )
    for stop, name in (("exit", "T51"), ("read", "T52")):
        r1.cmd_raises("echo %s > %s/stop" % (stop, WRAPDIR))
        text = r1.vtysh_cmd("show running-config no-header")
        assert DIVIDER not in text, text
        assert locators_in(text) == [], text
        set_locators(r1, True)
        assert locators_in(r1.vtysh_cmd("show running-config")) == list(LOCATORS)
        section = json.dumps(services_data(name), indent=2) + "\n"
        write_daemon_file(r1, FILE, "%s\n%s\n%s" % (text, DIVIDER, section))
        r1.cmd("rm -f " + REJECTED)
        try:
            status, out, err = r1.net.cmd_status(
                "%s --reload --bindir %s %s" % (RELOAD, WRAPDIR, FILE), warn=False
            )
            logger.info("reload, read stopped by %s: %d\n%s%s", stop, status, out, err)
            assert "refused for the test" in out + err, out + err
            left = locators_in(r1.vtysh_cmd("show running-config no-header"))
            loaded = names(r1)
            assert left == [], "deletes not applied: %s\n%s" % (left, out + err)
            assert loaded == [name], "running %s" % loaded
            assert status == 0, out + err
        finally:
            r1.cmd("rm -f %s %s" % (FILE, REJECTED))
            set_locators(r1, False)
            reset(r1)
    r1.cmd("rm -rf " + WRAPDIR)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
