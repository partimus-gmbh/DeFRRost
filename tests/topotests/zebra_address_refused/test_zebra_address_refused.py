#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
An address of the configuration that the kernel refuses. Linux takes no IPv4 address on
a device with an MTU below 68 and no IPv6 address on one below 1280.

The device of r1 has an MTU of 60 when the address is configured. zebra asks for the
address again when the interface comes up, by the configuration ("shutdown", "no
shutdown") and by the kernel, and an address that was taken out of the configuration
meanwhile does not come.
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.mgmt_edit import config
from lib.topogen import Topogen

pytestmark = [pytest.mark.mgmtd]

ADDRESSES = [("ip", "192.0.2.1/24"), ("ipv6", "2001:db8::1/64")]


@pytest.fixture(scope="module")
def r1(request):
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    r1.cmd_raises("ip link add late type dummy")
    r1.cmd_raises("ip link set late up")
    r1.load_frr_config(extra_daemons=["staticd"])
    tgen.start_router()
    yield r1
    tgen.stop_topology()


def expect(fn, *args):
    "Run fn(*args) until it answers None."
    _, result = topotest.run_and_expect(lambda: fn(*args), None, count=20, wait=1)
    assert result is None, result


def configure(r1, line):
    config(r1, "configure terminal\ninterface late\n%s\n" % line)


def refusals(r1):
    "How many addresses the kernel has refused, by zebra's log."
    path = os.path.join(r1.gearlogdir, "zebra.log")
    with open(path, encoding="utf-8", errors="replace") as log:
        return sum("netlink-dp" in line and "RTM_NEWADDR" in line for line in log)


def check_refused(r1, before):
    found = refusals(r1)
    return None if found > before else "%d refusals, as before" % found


def check_kernel(r1, address, present):
    links = json.loads(r1.cmd_raises("ip -j addr show dev late"))
    found = {
        "%s/%d" % (info["local"], info["prefixlen"])
        for link in links
        for info in link.get("addr_info", [])
    }
    return None if (address in found) == present else "the kernel has %s" % found


def check_zebra(r1, address, present):
    "zebra lists the address, waiting or not, or does not know it."
    late = r1.vtysh_cmd("show interface late json", isjson=True)["late"]
    found = {info["address"] for info in late.get("ipAddresses", [])}
    return None if (address in found) == present else "zebra has %s" % found


def is_refused(r1, family, address):
    "Configure the address, the kernel refuses it. Then the MTU would do."
    before = refusals(r1)
    r1.cmd_raises("ip link set late mtu 60")
    configure(r1, "%s address %s" % (family, address))
    expect(check_refused, r1, before)
    expect(check_kernel, r1, address, False)
    r1.cmd_raises("ip link set late mtu 1500")


def is_removed(r1, family, address):
    configure(r1, "no %s address %s" % (family, address))
    expect(check_kernel, r1, address, False)
    expect(check_zebra, r1, address, False)


@pytest.mark.parametrize("family, address", ADDRESSES)
def test_no_shutdown_asks_again(r1, family, address):
    is_refused(r1, family, address)
    configure(r1, "shutdown")
    configure(r1, "no shutdown")
    expect(check_kernel, r1, address, True)
    is_removed(r1, family, address)


@pytest.mark.parametrize("family, address", ADDRESSES)
def test_link_up_asks_again(r1, family, address):
    is_refused(r1, family, address)
    r1.cmd_raises("ip link set late down")
    r1.cmd_raises("ip link set late up")
    expect(check_kernel, r1, address, True)
    is_removed(r1, family, address)


@pytest.mark.parametrize("family, address", ADDRESSES)
def test_not_configured_any_more(r1, family, address):
    is_refused(r1, family, address)
    is_removed(r1, family, address)
    configure(r1, "shutdown")
    configure(r1, "no shutdown")
    expect(check_kernel, r1, address, False)
    configure(r1, "%s address %s" % (family, address))
    expect(check_kernel, r1, address, True)
    is_removed(r1, family, address)


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
