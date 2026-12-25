#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Deleting the entry of an interface or of a VRF unconfigures it.

Everything configured below the entry goes, in each daemon and in the
kernel where it had an effect, as when each node is deleted on its own. An
interface or a VRF the kernel has stays and works on, one it does not have
goes with the entry.

r1 and r2 share s1 and run RIP over it. r1's address on r1-eth0, its
loopback address and its VRF red come from the kernel, not from FRR. The
tests run in order, each from the state the one before left.
"""

import json
import os
import shlex
import sys

import pytest
from lib import topotest
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

pytestmark = [pytest.mark.ripd, pytest.mark.mgmtd]

LOOPBACK = "10.254.1.1/32"
EXTRA = "10.9.9.1/24"
GHOST = "ghost0"
DUMMY = "dummy7"

R1_ETH0 = [
    "interface r1-eth0",
    " description uplink",
    " ip address %s" % EXTRA,
    " no link-detect",
    " bandwidth 1000",
    " ip rip receive version 1",
    " ip rip split-horizon poisoned-reverse",
    " ip rip authentication key-chain KC",
    "exit",
]


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1", "r2")}, request.module.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]
    r1.net.add_l3vrf("red", 10)
    for router in (r1, r2):
        router.load_frr_config(os.path.join(CWD, "%s/frr.conf" % router.name))
    tgen.start_router()
    # the start flushes the IPv4 addresses of the interfaces
    r1.cmd_raises("ip addr add 192.168.10.1/24 dev r1-eth0")
    r1.cmd_raises("ip addr add %s dev lo" % LOOPBACK)
    r2.cmd_raises("ip addr add 192.168.10.2/24 dev r2-eth0")
    yield tgen
    tgen.stop_topology()


def configure(router, lines):
    "Run lines in a configuration session of vtysh, which must succeed."
    args = " ".join("-c %s" % shlex.quote(line) for line in lines)
    status, out, err = router.net.cmd_status(
        "vtysh -c 'configure terminal' %s" % args, warn=False
    )
    assert status == 0, "%s refused (%d): %s%s" % (lines, status, out, err)


def expect(check, what):
    ok, why = topotest.run_and_expect(check, None, count=60, wait=0.5)
    assert ok, "%s: %s" % (what, why)


def zebra_interfaces(router):
    "zebra's interfaces, as `show interface json` gives them."
    return json.loads(router.vtysh_cmd("show interface json") or "{}")


def oper_interfaces(router, daemon):
    "The names of the interfaces daemon has."
    out = router.vtysh_cmd("show yang operational-data /frr-interface:lib %s" % daemon)
    data = json.loads(out or "{}")
    return sorted(
        i["name"] for i in data.get("frr-interface:lib", {}).get("interface", [])
    )


def kernel_addresses(router, ifname):
    "The IPv4 addresses the kernel has on ifname."
    out = router.cmd_raises("ip -4 -o addr show dev %s" % ifname)
    return sorted(line.split()[3] for line in out.splitlines() if line.strip())


def rip_interface(router, ifname):
    "ripd's send and receive versions and key chain of ifname, joined."
    out = router.vtysh_cmd("show ip rip status")
    for line in out.splitlines():
        words = line.split()
        if words and words[0] == ifname:
            return " ".join(words[1:])
    return None


def running(router):
    return router.vtysh_cmd("show running-config")


def r2_learns_loopback(r2):
    def check():
        out = json.loads(r2.vtysh_cmd("show ip route %s json" % LOOPBACK) or "{}")
        protocols = [route.get("protocol") for route in out.get(LOOPBACK, [])]
        return None if "rip" in protocols else "r2 routes: %s" % out

    expect(check, "r2 learns r1's loopback over RIP")


def r1_eth0_configured(r1):
    def check():
        got = zebra_interfaces(r1).get("r1-eth0", {})
        wrong = []
        if got.get("description") != "uplink":
            wrong.append("description %s" % got.get("description"))
        if got.get("linkDetection") is not False:
            wrong.append("linkDetection %s" % got.get("linkDetection"))
        if got.get("bandwidth") != 1000:
            wrong.append("bandwidth %s" % got.get("bandwidth"))
        if EXTRA not in kernel_addresses(r1, "r1-eth0"):
            wrong.append("no %s in the kernel" % EXTRA)
        if rip_interface(r1, "r1-eth0") != "2 1 KC":
            wrong.append("ripd: %s" % rip_interface(r1, "r1-eth0"))
        return ", ".join(wrong) or None

    expect(check, "r1-eth0 configured")


def r1_eth0_unconfigured(r1):
    def check():
        got = zebra_interfaces(r1).get("r1-eth0", {})
        wrong = []
        for key in ("description", "bandwidth"):
            if key in got:
                wrong.append("%s %s" % (key, got[key]))
        if got.get("linkDetection") is not True:
            wrong.append("linkDetection %s" % got.get("linkDetection"))
        if got.get("operationalStatus") != "up":
            wrong.append("operationalStatus %s" % got.get("operationalStatus"))
        addresses = kernel_addresses(r1, "r1-eth0")
        if addresses != ["192.168.10.1/24"]:
            wrong.append("kernel addresses %s" % addresses)
        if rip_interface(r1, "r1-eth0") != "2 1 2":
            wrong.append("ripd: %s" % rip_interface(r1, "r1-eth0"))
        return ", ".join(wrong) or None

    expect(check, "r1-eth0 unconfigured")


def test_rip_runs(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r2_learns_loopback(tgen.gears["r2"])


def test_live_interface_unconfigured(tgen):
    """The entry of r1-eth0 goes in one commit: what zebra and ripd had
    below it goes, r1-eth0 stays up and RIP runs on over it."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    configure(r1, R1_ETH0)
    r1_eth0_configured(r1)

    configure(r1, ["no interface r1-eth0"])
    r1_eth0_unconfigured(r1)
    assert "interface r1-eth0" not in running(r1)
    for daemon in ("zebra", "ripd"):
        assert "r1-eth0" in oper_interfaces(r1, daemon), daemon
    r2_learns_loopback(tgen.gears["r2"])


def test_live_interface_configured_again(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    configure(r1, R1_ETH0)
    r1_eth0_configured(r1)
    r2_learns_loopback(tgen.gears["r2"])
    configure(r1, ["no interface r1-eth0"])
    r1_eth0_unconfigured(r1)


def test_interface_not_in_the_kernel_goes(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    configure(
        r1,
        [
            "interface %s" % GHOST,
            " description nowhere",
            " ip address 10.7.7.1/24",
            " ip rip receive version 1",
            "exit",
        ],
    )
    for daemon in ("zebra", "ripd"):
        assert GHOST in oper_interfaces(r1, daemon), daemon

    configure(r1, ["no interface %s" % GHOST])
    for daemon in ("zebra", "ripd"):
        assert GHOST not in oper_interfaces(r1, daemon), daemon
    assert GHOST not in zebra_interfaces(r1)
    assert "interface %s" % GHOST not in running(r1)


def test_unconfigured_interface_leaves_the_kernel(tgen):
    """An interface unconfigured while the kernel has it goes from the
    daemons when it leaves the kernel."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    r1.cmd_raises("ip link add %s type dummy" % DUMMY)
    r1.cmd_raises("ip link set %s up" % DUMMY)
    configure(
        r1,
        [
            "interface %s" % DUMMY,
            " description short-lived",
            " ip address 10.6.6.1/24",
            " ip rip receive version 1",
            "exit",
        ],
    )
    expect(
        lambda: None
        if "10.6.6.1/24" in kernel_addresses(r1, DUMMY)
        else "no address on %s" % DUMMY,
        "the address on %s" % DUMMY,
    )
    configure(r1, ["no interface %s" % DUMMY])
    expect(
        lambda: None
        if kernel_addresses(r1, DUMMY) == []
        else "addresses %s" % kernel_addresses(r1, DUMMY),
        "%s without addresses" % DUMMY,
    )
    for daemon in ("zebra", "ripd"):
        assert DUMMY in oper_interfaces(r1, daemon), daemon

    r1.cmd_raises("ip link del %s" % DUMMY)

    def gone():
        left = [d for d in ("zebra", "ripd") if DUMMY in oper_interfaces(r1, d)]
        return "%s still has %s" % (left, DUMMY) if left else None

    expect(gone, "%s gone from the daemons" % DUMMY)
    assert DUMMY not in zebra_interfaces(r1)


def resolve_via_default(router, vrf):
    command = (
        "show ip nht json" if vrf == "default" else "show ip nht vrf %s json" % vrf
    )
    out = json.loads(router.vtysh_cmd(command) or "{}")
    return out.get(vrf, {}).get("ipv4", {}).get("resolveViaDefault")


def test_kernel_vrf_unconfigured(tgen):
    """`no vrf red` takes the entry of red and of its device: the setting
    goes in zebra, red stays."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    unset = resolve_via_default(r1, "red")
    assert unset is not None
    configure(
        r1,
        [
            "vrf red",
            " %sip nht resolve-via-default" % ("no " if unset else ""),
            "exit-vrf",
            "interface red",
            " description the device of red",
            "exit",
        ],
    )
    expect(
        lambda: None
        if resolve_via_default(r1, "red") is (not unset)
        else "resolveViaDefault %s" % resolve_via_default(r1, "red"),
        "the setting of red",
    )

    configure(r1, ["no vrf red"])
    expect(
        lambda: None
        if resolve_via_default(r1, "red") is unset
        else "resolveViaDefault %s" % resolve_via_default(r1, "red"),
        "red unconfigured",
    )
    assert "red" in zebra_interfaces(r1)
    assert "description" not in zebra_interfaces(r1)["red"]
    out = r1.vtysh_cmd("show vrf")
    assert "red" in out and "(configured)" not in out, out


def test_default_vrf_unconfigured(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    unset = resolve_via_default(r1, "default")
    assert unset is not None
    configure(r1, ["%sip nht resolve-via-default" % ("no " if unset else "")])
    expect(
        lambda: None
        if resolve_via_default(r1, "default") is (not unset)
        else "resolveViaDefault %s" % resolve_via_default(r1, "default"),
        "the setting of the default VRF",
    )

    configure(r1, ["no vrf default"])
    expect(
        lambda: None
        if resolve_via_default(r1, "default") is unset
        else "resolveViaDefault %s" % resolve_via_default(r1, "default"),
        "the default VRF unconfigured",
    )
    assert "ip nht resolve-via-default" not in running(r1)
    r2_learns_loopback(tgen.gears["r2"])


def test_memory_leak(tgen):
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
