#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The devices, the shows and the log of the suite of VNIs nobody declares.
"""

import json
import re
import time

from lib import topotest
from lib.mgmt_edit import SERVICES, SERVICES_TOP, config_loads_ok, datastore, edits_ok

# the line of the log, and a VNI or a range of VNIs with its devices in it
LINE = "declared by no bridge domain or tenant: "
ENTRY = re.compile(r"(\d+)(?:-(\d+))? on [\w,. ]+?(?=, \d|\s*\(show evpn\)|$)")
# a VNI is in the log at most 20 s after zebra knew it
LOOKS = 26
# behind the last change for so long: no look is to come
QUIET = 25
# what r1's devices carry in every case, and the part of it nobody declares
CARRIED = {
    100: ["vxlan100"],
    200: ["vxlan200"],
    301: ["vxlan0"],
    302: ["vxlan0"],
    303: ["vxlan0"],
    3001: ["vxlan0"],
}
LIST = {vni: CARRIED[vni] for vni in (200, 301, 302, 303)}
UNDECLARED = set(LIST)

LAST_CHANGE = [0.0]


def changed():
    LAST_CHANGE[0] = time.monotonic()


def wait_until(moment, what):
    "Until time.monotonic() is moment: the time itself is what the case is about."
    left = max(moment - time.monotonic(), 0)
    topotest.run_and_expect(
        lambda: time.monotonic() >= moment, True, count=int(left) + 5, wait=1
    )
    assert time.monotonic() >= moment, what


def quiet():
    """Behind the last change for so long that no look runs or is to come: the
    next line is of what the case changes, not of an earlier change."""
    wait_until(LAST_CHANGE[0] + QUIET, "a quiet node")


def edit(router, edits):
    edits_ok(router, edits)
    changed()


def run(router, commands):
    "All commands in one shell: nothing of the test comes between two of them."
    router.cmd_raises("set -e; " + "; ".join(commands))
    changed()


def device_commands(vni, bridge=True):
    "br<vni> with vxlan<vni>, a device for one VNI."
    commands = [
        "ip link add vxlan%d type vxlan id %d dstport 4789 local 10.0.0.1 nolearning"
        % (vni, vni)
    ]
    if bridge:
        commands += [
            "ip link add br%d type bridge stp_state 0" % vni,
            "ip link set dev vxlan%d master br%d" % (vni, vni),
            "ip link set dev br%d up" % vni,
        ]
    return commands + ["ip link set dev vxlan%d up" % vni]


def delete_commands(vni):
    return ["ip link del dev vxlan%d" % vni, "ip link del dev br%d" % vni]


def vlan_commands(device, bridge, vid, vni, count=1):
    "count VLANs from vid on, on bridge and its port device, mapped to the VNIs from vni on."
    vids, vnis = str(vid), str(vni)
    if count > 1:
        vids, vnis = "%d-%d" % (vid, vid + count - 1), "%d-%d" % (vni, vni + count - 1)
    return [
        "bridge vlan add vid %s dev %s self" % (vids, bridge),
        "bridge vlan add dev %s vid %s" % (device, vids),
        "bridge vlan add dev %s vid %s tunnel_info id %s" % (device, vids, vnis),
    ]


def single_device_commands(device, bridge, port):
    "device, a single VXLAN device, as a port of the new bridge, without a VLAN of its own."
    return [
        "ip link add %s type bridge stp_state 0 vlan_filtering 1" % bridge,
        "ip link add %s type vxlan dstport %d local 10.0.0.1 nolearning external"
        % (device, port),
        "ip link set dev %s master %s" % (device, bridge),
        "bridge link set dev %s vlan_tunnel on" % device,
        "ip link set dev %s up" % bridge,
        "ip link set dev %s up" % device,
    ]


def start_devices(router):
    "The devices r1 has in every case."
    commands = device_commands(100) + device_commands(200)
    commands += [
        "ip link add red type vrf table 1001",
        "ip link set dev red up",
    ]
    commands += single_device_commands("vxlan0", "br0", 4790)
    for vid, vni in ((10, 3001), (11, 301), (12, 302), (13, 303)):
        commands += vlan_commands("vxlan0", "br0", vid, vni)
    commands += [
        "ip link add link br0 name vlan10 type vlan id 10",
        "ip link set dev vlan10 master red",
        "ip link set dev vlan10 up",
    ]
    run(router, commands)


def links(router):
    "The kernel's VXLAN devices and bridges."
    return {
        link["ifname"]
        for kind in ("vxlan", "bridge")
        for link in json.loads(router.cmd_raises("ip -j link show type " + kind))
    }


def bridge_domains(router):
    services = datastore(router, "running", SERVICES).get(SERVICES_TOP, {})
    return {vpls["name"] for vpls in services.get("vpls", [])}


def expect(get, want, what, count=40):
    _, result = topotest.run_and_expect(get, want, count=count, wait=1)
    assert result == want, "%s: %s, expected %s" % (what, result, want)


def vnis(router):
    "The VNIs that zebra has an instance for."
    out = router.vtysh_cmd("show evpn vni json", isjson=True) or {}
    return {vni for vni, entry in out.items() if entry["instance"]}


def served(router):
    "Those that are up."
    out = router.vtysh_cmd("show evpn vni json", isjson=True) or {}
    return {vni for vni, entry in out.items() if entry["state"] == "Up"}


def domain(router):
    return router.vtysh_cmd("show evpn domain json", isjson=True)


def log(router):
    return router.cmd_raises("cat %s/zebra.log" % router.gearlogdir)


def logged(router, since=0):
    "The VNIs of the lines of zebra's log behind the character since, with repeats."
    vnis = []
    for line in log(router)[since:].splitlines():
        if LINE not in line:
            continue
        for first, last in ENTRY.findall(line.split(LINE, 1)[1]):
            vnis += range(int(first), int(last or first) + 1)
    return sorted(vnis)


def expect_logged(router, since, vnis, what):
    "The lines behind since name each of vnis once and nothing else."
    expect(lambda: logged(router, since), sorted(vnis), what, count=LOOKS)


def inclusive_routes(router):
    "The VNIs of the multicast routes router has of 10.0.0.1, by its RDs."
    output = router.vtysh_cmd(
        "show bgp l2vpn evpn route type multicast json", isjson=True
    )
    return {
        rd
        for rd, routes in (output or {}).items()
        if isinstance(routes, dict) and "[3]:[0]:[32]:[10.0.0.1]" in routes
    }


def bridge_domain(name, vni):
    vpls = {"name": name, "domain": [{"name": "dc", "evpn": {"vni": vni}}]}
    return ("merge", SERVICES, {SERVICES_TOP: {"vpls": [vpls]}})


def no_bridge_domain(name):
    return ("remove", SERVICES + "/vpls[name='%s']" % name, None)


# The list


def show_evpn(router):
    return json.loads(router.vtysh_cmd("show evpn json"))


def in_show(router):
    "The list of show evpn json, {VNI: devices}. A VNI is there once."
    entries = show_evpn(router).get("undeclaredVnis", [])
    result = {entry["vni"]: sorted(entry["devices"]) for entry in entries}
    assert len(result) == len(entries), "a VNI twice: %s" % entries
    return result


def not_known(router):
    "The devices whose VNIs zebra cannot tell."
    return sorted(show_evpn(router).get("undeclaredUnknownDevices", []))


def tree_list(data):
    "The list of an answer that has the services tree, {VNI: devices}."
    entries = (data.get("frr-services:services") or {}).get("undeclared-vni", [])
    result = {int(entry["vni"]): sorted(entry.get("device", [])) for entry in entries}
    assert len(result) == len(entries), "a VNI twice in the services tree"
    return result


def in_tree(router):
    "The list of the services tree, read through mgmtd."
    return tree_list(
        json.loads(router.vtysh_cmd("show mgmt get-data %s json" % SERVICES))
    )


def expect_list(router, want, what, limit=None):
    """The show and the services tree have the list want. limit: seconds, for a
    list that has to be there at once."""
    want = {vni: sorted(devices) for vni, devices in want.items()}
    for get, where in ((in_show, "show evpn"), (in_tree, "the services tree")):
        desc = "%s, %s" % (what, where)
        if limit:
            topotest.expect_within(lambda: get(router), want, limit, desc)
        else:
            expect(lambda: get(router), want, desc)


# Daemons


def kill(router, names):
    for name in names:
        assert not router.net.killRouterDaemons([name]), name
    changed()


def start(router, names, load=False):
    "mgmtd first. load: frr.conf is loaded, else they take what mgmtd has."
    error = router.net.startRouterDaemons(names, replay_config=load)
    assert error == "", error
    if load:
        config_loads_ok(router)
    changed()


def restore_daemons(router):
    "Start what does not run, for a finally."
    missing = [
        name
        for name in ("mgmtd", "zebra", "bgpd", "staticd")
        if name in router.daemons_not_running()
    ]
    if "mgmtd" in missing and "bgpd" not in missing:
        kill(router, ["bgpd"])
        missing.append("bgpd")
    if missing:
        start(router, missing, load="mgmtd" in missing)
