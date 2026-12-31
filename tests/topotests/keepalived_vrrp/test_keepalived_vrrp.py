#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
keepalived on two hosts of one segment, no FRR daemon: the helper
lib/keepalived.py and the keepalived binary of the runner.

h1 (priority 200) and h2 (priority 100) run one instance of the same VRID
on their link to s1, or on their link to s2, which sits in the VRF blue
on both. Each case of CASES is a VRRP version and family, with use_vmac
or without, or the IPv4 address over the IPv6 instance (native_ipv6,
no_virtual_ipaddress, virtual_ipaddress_excluded), with use_vmac or
without, and with the forms of the excluded address that choose its
device. For each case:
- h1 becomes MASTER and h2 BACKUP. The master's device carries the
  virtual addresses, and with use_vmac the VRRP MAC in the macvlan mode
  keepalived gives its vmac, the backup's device none of them. Without
  use_vmac no interface of either host has the VRRP MAC. An excluded
  address of the other family is not on the vmac but on the interface,
  with its own use_vmac on a vmac of its family. It cannot name the
  instance's vmac (refused).
- A capture on h2 shows what h1 sends: source address, VRRP version,
  address count and addresses, source MAC.
- Failovers: h1 stopped (h2 takes over), h1 started again (it preempts),
  h2's priority raised above h1's (h2 takes over), and lowered again.
Then the IPv6 instance without no_virtual_ipaddress (refused), a kill of
the master (no priority 0) and an interface down (FAULT).
"""

import ipaddress
import json
import os
import sys

import pytest
from scapy.all import IP, Ether, IPv6, rdpcap

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.keepalived import (
    Keepalived,
    Instance,
    check_features,
    device,
    devices_with_mac,
    find_keepalived,
    vrrp_mac,
)
from lib.scapy_capture import start_capture, stop_capture
from lib.topogen import Topogen, get_topogen
from lib.topolog import logger

VRRP_PROTO = 112
HIGH, LOW, RAISED = 200, 100, 250

# per host: the address on each link, keyed by the link's interface
ADDR = {
    "h1": {"eth0": ("10.0.1.1/24", "2001:db8:1::1/64"), "eth1": ("10.0.2.1/24",)},
    "h2": {"eth0": ("10.0.1.2/24", "2001:db8:1::2/64"), "eth1": ("10.0.2.2/24",)},
}

VIP4 = ["10.0.1.254/24"]
VIP6 = ["fe80::5e:1/64", "2001:db8:1::254/64"]
VIP4_VRF = ["10.0.2.254/24"]
EXCLUDED = ["192.0.2.1/24"]

# id, link, instance parameters
CASES = [
    ("v2-ipv4", "eth0", dict(version=2, vips=VIP4)),
    ("v2-ipv4-vmac", "eth0", dict(version=2, vips=VIP4, use_vmac=True)),
    ("v3-ipv4", "eth0", dict(version=3, vips=VIP4)),
    ("v3-ipv4-vmac", "eth0", dict(version=3, vips=VIP4, use_vmac="vrrp4")),
    (
        "v3-ipv4-vmac-xmit-base",
        "eth0",
        dict(version=3, vips=VIP4, use_vmac=True, vmac_xmit_base=True),
    ),
    ("v3-ipv6", "eth0", dict(version=3, vips=VIP6)),
    ("v3-ipv6-vmac", "eth0", dict(version=3, vips=VIP6, use_vmac="vrrp6")),
    (
        "v3-ipv4-vmac-vrf",
        "eth1",
        dict(version=3, vips=VIP4_VRF, use_vmac="vrrpb", vrf="blue"),
    ),
    (
        "ipv4-over-ipv6",
        "eth0",
        dict(
            native_ipv6=True,
            no_virtual_ipaddress=True,
            excluded=EXCLUDED,
            excluded_on="base",
        ),
    ),
    (
        "ipv4-over-ipv6-vmac",
        "eth0",
        dict(
            native_ipv6=True,
            no_virtual_ipaddress=True,
            excluded=EXCLUDED,
            use_vmac="vrrpx",
            excluded_on="base",
        ),
    ),
    # the address's own use_vmac: a vmac of the address's family
    (
        "ipv4-over-ipv6-vmac-address-vmac",
        "eth0",
        dict(
            native_ipv6=True,
            no_virtual_ipaddress=True,
            excluded=["192.0.2.1/24 use_vmac"],
            use_vmac="vrrpx",
            excluded_on="vmac-ipv4",
        ),
    ),
]

speakers = {}


def build_topo(tgen):
    s1 = tgen.add_switch("s1")
    s2 = tgen.add_switch("s2")
    for name in ("h1", "h2"):
        host = tgen.add_host(name, ADDR[name]["eth0"][0], "via 10.0.1.254")
        s1.add_link(host)
        s2.add_link(host)


def link_local(node, ifname):
    "The interface's link-local address once DAD is done, else None."
    out = node.net.cmd_raises(["ip", "-j", "-6", "addr", "show", "dev", ifname])
    for line in json.loads(out):
        for a in line.get("addr_info", []):
            if a.get("scope") == "link" and not a.get("tentative"):
                return a["local"]
    return None


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    for name in ("h1", "h2"):
        host = tgen.gears[name]
        eth0, eth1 = "%s-eth0" % name, "%s-eth1" % name
        host.net.cmd_raises("sysctl -w net.ipv6.conf.all.disable_ipv6=0")
        host.net.cmd_raises("ip -6 addr add %s dev %s" % (ADDR[name]["eth0"][1], eth0))
        host.net.cmd_raises("ip link add blue type vrf table 10")
        host.net.cmd_raises("ip link set blue up")
        host.net.cmd_raises("ip link set %s master blue" % eth1)
        host.net.cmd_raises("ip addr add %s dev %s" % (ADDR[name]["eth1"][0], eth1))
        host.net.cmd_raises("ip link set %s up" % eth1)
    for name in ("h1", "h2"):
        host = tgen.gears[name]
        ok, _ = topotest.run_and_expect(
            lambda: link_local(host, "%s-eth0" % name) is not None, True, 60, 0.5
        )
        assert ok, "%s-eth0 has no link-local address" % name


def teardown_module(mod):
    for k in speakers.values():
        k.stop()
    get_topogen().stop_topology()


def speaker(name):
    if name not in speakers:
        speakers[name] = Keepalived(get_topogen().gears[name])
    return speakers[name]


def instance(host, link, vrid, priority, params):
    params = {k: v for k, v in params.items() if k != "excluded_on"}
    return Instance(
        name="vi%d" % vrid,
        interface="%s-%s" % (host, link),
        vrid=vrid,
        priority=priority,
        **params,
    )


def family_of(params):
    "The family of the instance's advertisements."
    if params.get("native_ipv6"):
        return 6
    vips = params.get("vips", [])
    return 6 if vips and ":" in vips[0] else 4


def plain(addresses):
    "The addresses without prefix length and options, sorted."
    return sorted(str(ipaddress.ip_interface(a.split()[0]).ip) for a in addresses)


def dev_addresses(dev):
    return plain(dev["addresses"]) if dev else []


# the environment


def test_runtime_environment():
    """The binary is found and accepts the keywords the tests need, and the
    runner gives it what it needs: the binary in PATH, /run writable in a
    node, the builds of keepalived and rtrlib in /usr/local."""
    tgen = get_topogen()
    binary = find_keepalived()
    logger.info("keepalived binary: %s", binary)
    check_features(tgen.gears["h1"], "h1-eth0")
    h1 = tgen.gears["h1"]
    rc, out, _ = h1.net.cmd_status("command -v keepalived", warn=False)
    logger.info("keepalived in a node's PATH: rc %s %s", rc, out.strip())
    assert rc == 0, "keepalived is not in a node's PATH (found at %s)" % binary
    version = h1.net.cmd_raises("%s --version 2>&1" % binary)
    logger.info("keepalived --version: %s", version)
    assert "v2.4.3" in version, version
    rc, out, _ = h1.net.cmd_status(
        "d=$(mktemp -d /run/keepalived-probe.XXXXXX) && rmdir $d && echo ok",
        warn=False,
    )
    assert rc == 0 and "ok" in out, "/run is not writable in a node: %s" % out
    builds = h1.net.cmd_raises(
        "ls /usr/local/lib/keepalived.commit /usr/local/lib/librtr.so* 2>&1; true"
    )
    logger.info("builds in /usr/local: %s", builds)
    assert "keepalived.commit" in builds and "librtr.so" in builds, builds
    assert "No such file" not in builds, builds


# the cases


def capture_adverts(tgen, master, receiver, ifname):
    """The VRRP packets receiver sees on ifname while master sends three
    advertisements: [(src mac, src address, version, type, vrid, priority,
    count, addresses)]."""
    host = tgen.gears[receiver]
    pcap = os.path.join(tgen.logdir, receiver, "vrrp-%s.pcap" % ifname)
    proc = start_capture(host, ifname, pcap)
    k = speakers[master]
    name = k.instances[0].name
    sent = k.stats()[name]["Sent Advertisements"]
    k.wait(
        lambda: k.stats()[name]["Sent Advertisements"] >= sent + 3,
        30,
        "three advertisements",
    )
    stop_capture(host, proc, pcap)
    out = []
    for p in rdpcap(pcap):
        if IP in p and p[IP].proto == VRRP_PROTO:
            src, raw, alen = p[IP].src, bytes(p[IP].payload), 4
        elif IPv6 in p and p[IPv6].nh == VRRP_PROTO:
            src, raw, alen = p[IPv6].src, bytes(p[IPv6].payload), 16
        else:
            continue
        count = raw[3]
        addrs = [
            str(ipaddress.ip_address(raw[8 + i * alen : 8 + (i + 1) * alen]))
            for i in range(count)
        ]
        out.append(
            (
                p[Ether].src,
                src,
                raw[0] >> 4,
                raw[0] & 0xF,
                raw[1],
                raw[2],
                count,
                sorted(addrs),
            )
        )
    logger.info("VRRP on %s %s: %s", receiver, ifname, out)
    return out


def holders_of(node, address):
    "The interfaces of node that have address."
    out = json.loads(node.net.cmd_raises(["ip", "-j", "addr", "show"]))
    return sorted(
        link["ifname"]
        for link in out
        for a in link.get("addr_info", [])
        if a["local"] == address
    )


def check_addresses(tgen, holder, other, vrid, params, link, held):
    """The virtual addresses on holder's device, the excluded ones on the
    interface or on a vmac of their own (params["excluded_on"] "base" or
    "vmac-ipv4"), none on other.
    Returns where each excluded address is."""
    vips = plain(params.get("vips", []))
    dev = held["device"]
    assert set(vips) <= set(dev_addresses(dev)), (holder, dev, vips)
    where = {}
    for a in plain(params.get("excluded", [])):
        on = holders_of(tgen.gears[holder], a)
        where[a] = [device(tgen.gears[holder], n) for n in on]
        logger.info("%s: excluded %s on %s", holder, a, where[a])
        assert len(on) == 1, (holder, a, where[a])
        kind = params.get("excluded_on", "base")
        got = where[a][0]
        if kind == "base":
            assert got["name"] == "%s-%s" % (holder, link), (a, got)
        else:
            assert got["kind"] == "macvlan" and got["name"] != dev["name"], got
            assert got["mac"] == vrrp_mac(vrid, 4), (a, got)
    for a in vips + plain(params.get("excluded", [])):
        assert holders_of(tgen.gears[other], a) == [], (other, a)
    return where


def check_holder(tgen, holder, other, vrid, params, link):
    """holder is MASTER, other BACKUP, the addresses and MAC on holder's
    devices only. Returns both snapshots."""
    family = family_of(params)
    mac = vrrp_mac(vrid, family)
    name = "vi%d" % vrid
    held = speakers[holder].wait_state(name, "MASTER")
    backup = speakers[other].wait_state(name, "BACKUP")
    check_addresses(tgen, holder, other, vrid, params, link, held)
    dev = held["device"]
    if params.get("use_vmac"):
        assert dev["kind"] == "macvlan", dev
        assert dev["mac"] == mac, (dev, mac)
        assert dev["up"], dev
        # recorded: the mode keepalived gives its vmac
        assert dev["mode"] == "private", dev
        assert dev["name"] != held["interface"]["name"]
        if params.get("vrf"):
            assert dev["master"] == params["vrf"], dev
    else:
        assert dev["name"] == "%s-%s" % (holder, link), dev
        for h in (holder, other):
            assert devices_with_mac(tgen.gears[h], mac) == [], (h, mac)
    return held, backup


@pytest.mark.parametrize("case,link,params", CASES, ids=[c[0] for c in CASES])
def test_case(case, link, params):
    tgen = get_topogen()
    vrid = 10 + [c[0] for c in CASES].index(case)
    name = "vi%d" % vrid
    family = family_of(params)
    h1, h2 = speaker("h1"), speaker("h2")
    h1if = "h1-%s" % link
    # before keepalived adds a link-local virtual address to it
    h1_ll = link_local(tgen.gears["h1"], h1if)
    try:
        h1.start([instance("h1", link, vrid, HIGH, params)])
        h2.start([instance("h2", link, vrid, LOW, params)])
        check_holder(tgen, "h1", "h2", vrid, params, link)

        # on the wire
        adverts = capture_adverts(tgen, "h1", "h2", "h2-%s" % link)
        sent = [a for a in adverts if a[5] == HIGH]
        assert len(sent) >= 3, adverts
        if family == 6:
            want_src = h1_ll
        else:
            want_src = ADDR["h1"][link][0].split("/")[0]
        want_mac = device(tgen.gears["h1"], h1if)["mac"]
        if params.get("use_vmac") and not params.get("vmac_xmit_base"):
            want_mac = vrrp_mac(vrid, family)
        want_addrs = [
            a for a in plain(params.get("vips", [])) if (":" in a) == (family == 6)
        ]
        for a in sent:
            mac, src, version, vtype, avrid, _, count, addrs = a
            assert (src, version, vtype, avrid) == (
                want_src,
                params.get("version", 3),
                1,
                vrid,
            ), a
            assert mac == want_mac, (a, want_mac)
            assert count == len(addrs) and addrs == want_addrs, (a, want_addrs)
        if family == 6:
            assert not [a for a in adverts if ":" not in a[1]], (
                "IPv4 VRRP from an IPv6 instance",
                adverts,
            )

        # failover: the master stops, then comes back and preempts
        vmac = h1.vmac_name(name)
        h1.stop()
        held = h2.wait_state(name, "MASTER")
        check_addresses(tgen, "h2", "h1", vrid, params, link, held)
        if vmac:
            left = device(tgen.gears["h1"], vmac)
            logger.info("h1's vmac %s after its stop: %s", vmac, left)
            assert left is None, left
        h1.start()
        check_holder(tgen, "h1", "h2", vrid, params, link)

        # failover: the backup's priority goes above the master's and back
        h2.set_priority(name, RAISED)
        check_holder(tgen, "h2", "h1", vrid, params, link)
        h2.set_priority(name, LOW)
        check_holder(tgen, "h1", "h2", vrid, params, link)
    finally:
        h1.stop()
        h2.stop()
        logger.info("%s: h1 %s", case, h1.history.get(name))
        logger.info("%s: h2 %s", case, h2.history.get(name))


def test_ipv6_instance_without_addresses_refused():
    """An instance with neither virtual addresses nor no_virtual_ipaddress
    is a configuration error: keepalived exits, the excluded addresses do
    not count as virtual ones."""
    h1 = speaker("h1")
    params = dict(native_ipv6=True, excluded=EXCLUDED)
    with pytest.raises(AssertionError) as error:
        h1.start([instance("h1", "eth0", 41, HIGH, params)])
    h1.stop()
    assert "No VIP specified" in str(error.value), error.value


def test_excluded_address_on_instance_vmac_refused():
    """An excluded address cannot name the instance's own vmac as its
    device: keepalived reads the configuration before it makes the vmac
    and exits on the unknown interface."""
    h1 = speaker("h1")
    params = dict(
        native_ipv6=True,
        no_virtual_ipaddress=True,
        excluded=["192.0.2.1/24 dev vrrpx"],
        use_vmac="vrrpx",
    )
    with pytest.raises(AssertionError) as error:
        h1.start([instance("h1", "eth0", 42, HIGH, params)])
    h1.stop()
    assert "interface vrrpx for ip address 192.0.2.1/24 doesn't exist" in str(
        error.value
    ), error.value


def test_kill_and_fault():
    """A master killed sends no priority 0: the backup takes over when the
    master is down for its timer, and the vmac and address of the killed
    one stay. An interface down puts the instance into FAULT."""
    tgen = get_topogen()
    params = dict(version=3, vips=VIP4, use_vmac="vrrpk")
    vrid = 40
    name = "vi%d" % vrid
    h1, h2 = speaker("h1"), speaker("h2")
    try:
        h1.start([instance("h1", "eth0", vrid, HIGH, params)])
        h2.start([instance("h2", "eth0", vrid, LOW, params)])
        check_holder(tgen, "h1", "h2", vrid, params, "eth0")
        before = h2.stats()[name]
        h1.kill()
        held = h2.wait_state(name, "MASTER")
        assert plain(VIP4)[0] in dev_addresses(held["device"]), held
        after = h2.stats()[name]
        assert after["Received Priority Zero"] == before["Received Priority Zero"]
        left = device(tgen.gears["h1"], "vrrpk")
        logger.info("h1's vmac after the kill: %s", left)
        assert left is not None and plain(VIP4)[0] in dev_addresses(left), left

        # a start over what the killed one left takes the vmac back
        h1.start()
        check_holder(tgen, "h1", "h2", vrid, params, "eth0")

        # FAULT on h2's interface down, BACKUP again on up
        h2host = tgen.gears["h2"]
        h2host.net.cmd_raises("ip link set h2-eth0 down")
        h2.wait_state(name, "FAULT")
        h2host.net.cmd_raises("ip link set h2-eth0 up")
        h2.wait_state(name, "BACKUP")
    finally:
        tgen.gears["h2"].net.cmd_status("ip link set h2-eth0 up", warn=False)
        h1.stop()
        h2.stop()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
