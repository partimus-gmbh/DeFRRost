#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A replace drops a leaf without a default: the daemon reaches what the
leaf's absence means, not only running.

An interface shut by the CLI, then a replace with a file without its
`shutdown`: the answer is committed, running has no `shutdown` and the
link is up again, in the kernel and in zebra. The same when the file
leaves the whole interface out. An interface the kernel does not have yet
loses its `shutdown` the same way, and comes up with its address when the
kernel makes it.
"""

import json
import os

import pytest
from lib import topotest
from lib.topogen import Topogen
from lib.topolog import logger

pytestmark = [pytest.mark.mgmtd]

CWD = os.path.dirname(os.path.realpath(__file__))

BASE = "interface r1-eth0\n description base\nexit\n"


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(
        os.path.join(CWD, "r1/frr.conf"), daemons=["zebra"]
    )
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


@pytest.fixture(autouse=True)
def skip_on_failure(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)


def write_file(node, name, text):
    "Write text to the file name in node's log directory, its path."
    path = os.path.join(node.gearlogdir, name)
    with open(path, "w") as f:
        f.write(text)
    return path


def vtysh_run(node, args):
    "vtysh with args on node: its exit status and its output."
    out = node.cmd('vtysh %s 2>&1; echo "rc=$?"' % args)
    lines = out.rstrip().splitlines()
    logger.info("vtysh %s:\n%s", args, out)
    assert lines and lines[-1].startswith("rc="), out
    return int(lines[-1][3:]), "\n".join(lines[:-1])


def answers(out):
    "The answer lines vtysh printed."
    return [line.strip() for line in out.splitlines() if "load-answer" in line]


def configure(node, ifname, *lines):
    args = '-c "configure terminal" -c "interface %s"' % ifname
    args += "".join(' -c "%s"' % line for line in lines)
    rc, out = vtysh_run(node, args)
    assert rc == 0, out


def replace(node, name, text):
    path = write_file(node, name, text)
    rc, out = vtysh_run(node, "--load-mgmtd-replace -f %s" % path)
    assert rc == 0, out
    assert answers(out) == ["load-answer committed"], out


def enabled_in_running(node, ifname):
    "The value of zebra's enabled leaf of ifname in mgmtd's running, or None."
    out = node.vtysh_cmd(
        "show mgmt datastore-contents running xpath /frr-interface:lib json"
    )
    tree = json.loads(out).get("frr-interface:lib", {}) if out.strip() else {}
    for intf in tree.get("interface", []):
        if intf["name"] == ifname:
            return intf.get("frr-zebra:zebra", {}).get("enabled")
    return None


def kernel_up(node, ifname):
    "Whether the kernel has ifname administratively up."
    out = node.cmd("ip -j link show dev %s" % ifname)
    return "UP" in json.loads(out)[0]["flags"]


def zebra_status(node, ifname):
    out = json.loads(node.vtysh_cmd("show interface %s json" % ifname))
    return out.get(ifname, {}).get("administrativeStatus")


def expect_link(node, ifname, up):
    want = "up" if up else "down"

    def check():
        got = (kernel_up(node, ifname), zebra_status(node, ifname))
        return None if got == (up, want) else "kernel up, zebra: %s" % (got,)

    ok, why = topotest.run_and_expect(check, None, count=20, wait=0.5)
    assert ok, "%s should be %s: %s" % (ifname, want, why)


def shut(node):
    configure(node, "r1-eth0", "shutdown")
    assert enabled_in_running(node, "r1-eth0") is False
    expect_link(node, "r1-eth0", False)


def test_replace_without_shutdown_brings_link_up(tgen):
    r1 = tgen.gears["r1"]
    expect_link(r1, "r1-eth0", True)
    shut(r1)

    replace(r1, "absent1.conf", BASE)
    assert enabled_in_running(r1, "r1-eth0") is None
    assert "shutdown" not in r1.vtysh_cmd("show running-config")
    expect_link(r1, "r1-eth0", True)


def test_replace_without_interface_brings_link_up(tgen):
    r1 = tgen.gears["r1"]
    shut(r1)

    replace(r1, "absent2.conf", "interface lo\n description other\nexit\n")
    assert enabled_in_running(r1, "r1-eth0") is None
    expect_link(r1, "r1-eth0", True)

    replace(r1, "absent3.conf", BASE)


def test_replace_without_shutdown_before_the_kernel_has_it(tgen):
    r1 = tgen.gears["r1"]
    block = "interface absent0\n ip address 192.0.2.1/24\n%sexit\n"
    replace(r1, "absent4.conf", BASE + block % " shutdown\n")
    assert enabled_in_running(r1, "absent0") is False

    replace(r1, "absent5.conf", BASE + block % "")
    assert enabled_in_running(r1, "absent0") is None

    r1.cmd_raises("ip link add absent0 type dummy")

    def check():
        out = r1.cmd("ip -o -4 addr show dev absent0")
        if not kernel_up(r1, "absent0") or "192.0.2.1/24" not in out:
            return "absent0: up %s, %s" % (kernel_up(r1, "absent0"), out)
        return None

    ok, why = topotest.run_and_expect(check, None, count=20, wait=0.5)
    assert ok, why
    assert zebra_status(r1, "absent0") == "up"


if __name__ == "__main__":
    import sys

    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
