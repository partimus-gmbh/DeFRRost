#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The legacy CLI never writes a model-driven module. A legacy command whose
changes reach one is refused whole, with the module and the MD-CLI named,
and leaves running and the candidate as they were. The other commands of
the same input apply.

frr-test-config is model-driven, mgmtd still has its legacy command
"mgmt test-config-value". frr-staticd is not model-driven.

- the command on a terminal session (vtysh -c), set and "no";
- the command in a file loaded with vtysh -f, next to a static route;
- the MD-CLI sets the same value, the legacy "no" form is refused too;
- the command in mgmtd's own file of the per-daemon configuration (r2),
  read by mgmtd at startup next to a static route.
"""

import glob
import json
import os

import pytest
from lib import topotest
from lib.md_cli import md_ok
from lib.mgmt_edit import config, datastore, rejections
from lib.topogen import Topogen, TopoRouter

pytestmark = [pytest.mark.mgmtd, pytest.mark.staticd]

CWD = os.path.dirname(os.path.realpath(__file__))

ROOT = "/frr-test-config:frr-test-config"
MESSAGE = "frr-test-config is model-driven, the MD-CLI configures it"


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1",), "s2": ("r2",)}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(
        os.path.join(CWD, "r1/frr.conf"), daemons=["zebra", "staticd"]
    )
    r2 = tgen.gears["r2"]
    r2.load_config(TopoRouter.RD_ZEBRA, os.path.join(CWD, "r2/zebra.conf"))
    r2.load_config(TopoRouter.RD_MGMTD, os.path.join(CWD, "r2/mgmtd.conf"))
    r2.load_config(TopoRouter.RD_STATIC)
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


@pytest.fixture(autouse=True)
def skip_on_failure(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)


def value_of(node, name="running"):
    "The test-value of frr-test-config in a datastore, None when unset."
    return (
        datastore(node, name, ROOT)
        .get("frr-test-config:frr-test-config", {})
        .get("test-value")
    )


def has_route(node, prefix):
    out = json.loads(node.vtysh_cmd("show ip route %s json" % prefix))
    return prefix in out


def expect_route(node, prefix, present=True):
    _, result = topotest.run_and_expect(
        lambda: has_route(node, prefix), present, count=30, wait=1
    )
    assert result == present, "route %s %s" % (
        prefix,
        "missing" if present else "still there",
    )


def legacy(node, lines):
    "Lines in the legacy configuration mode of one vtysh -c run: the output."
    args = " ".join("-c '%s'" % line for line in ["configure terminal"] + lines)
    _, out, err = node.net.cmd_status("vtysh " + args, warn=False)
    return out + err


def test_terminal(tgen):
    "The legacy command is refused on a terminal, the candidate keeps nothing."
    r1 = tgen.gears["r1"]
    out = legacy(r1, ["mgmt test-config-value legacy"])
    assert MESSAGE in out, out
    assert value_of(r1) is None
    assert value_of(r1, "candidate") is None


def test_file(tgen):
    """In a file loaded with vtysh -f the legacy command is refused and the
    static route of the same file applies."""
    r1 = tgen.gears["r1"]
    fname = topotest.get_file(
        "ip route 198.51.100.0/24 blackhole\nmgmt test-config-value file\n"
    )
    try:
        _, out, err = r1.net.cmd_status("vtysh -f " + fname, warn=False)
    finally:
        os.unlink(fname)
    assert MESSAGE in out + err, out + err
    expect_route(r1, "198.51.100.0/24")
    assert value_of(r1) is None
    assert value_of(r1, "candidate") is None
    config(r1, "configure terminal\nno ip route 198.51.100.0/24 blackhole\n")
    expect_route(r1, "198.51.100.0/24", False)


def test_no_form(tgen):
    """The MD-CLI sets the value, the legacy "no" form cannot remove it, the
    MD-CLI can."""
    r1 = tgen.gears["r1"]
    md_ok(
        r1,
        [
            "edit-config exclusive",
            "/configure frr-test-config test-value md",
            "commit",
            "quit-config",
        ],
    )
    assert value_of(r1) == "md"
    out = legacy(r1, ["no mgmt test-config-value"])
    assert MESSAGE in out, out
    assert value_of(r1) == "md"
    md_ok(
        r1,
        [
            "edit-config exclusive",
            "delete /configure frr-test-config test-value",
            "commit",
            "quit-config",
        ],
    )
    assert value_of(r1) is None
    assert not rejections(legacy(r1, ["ip route 198.51.100.0/24 blackhole"]))
    expect_route(r1, "198.51.100.0/24")
    legacy(r1, ["no ip route 198.51.100.0/24 blackhole"])


def test_per_daemon_file(tgen):
    """mgmtd reads its own file of the per-daemon configuration at startup:
    the legacy command is refused there too, the static route of the same
    file applies."""
    r2 = tgen.gears["r2"]
    expect_route(r2, "198.51.100.0/24")
    assert value_of(r2) is None
    assert value_of(r2, "candidate") is None
    logs = ""
    for fname in glob.glob(os.path.join(r2.gearlogdir, "mgmtd*")):
        with open(fname, errors="replace") as f:
            logs += f.read()
    assert MESSAGE in logs, "no refusal in the mgmtd logs of r2"


if __name__ == "__main__":
    import sys

    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
