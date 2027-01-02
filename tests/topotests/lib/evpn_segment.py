# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The Ethernet segments of a node: entries of the list ethernet-segment of
frr-services. An entry has the name of its interface where a test does not
give it another one.
"""

from lib.mgmt_edit import datastore, edit_ok, edit_refused

SERVICES = "/frr-services:services"
SEGMENTS = SERVICES + "/ethernet-segment"
MULTIHOMING = SERVICES + "/evpn/multihoming"


def type3(mac, number):
    "The ESI of a system MAC and a local number, RFC 7432 section 5."
    return "03:%s:%s" % (mac, ":".join("%02x" % o for o in number.to_bytes(3, "big")))


def segment_path(name):
    return "%s[name='%s']" % (SEGMENTS, name)


def segment_entry(name, esi, interface=None, preference=None):
    "One entry. Without a preference it has the default."
    entry = {"name": name, "esi": esi, "interface": interface or name}
    if preference is not None:
        entry["df-election"] = {"preference": preference}
    return {"frr-services:ethernet-segment": [entry]}


def segment_ok(node, name, esi, interface=None, preference=None):
    "The segment is configured, in place of an entry of that name."
    data = segment_entry(name, esi, interface, preference)
    return edit_ok(node, "replace", segment_path(name), data)


def beside_segments(node, services=None):
    """The edit that makes the services of node those of services, a document
    of frr-services:services (None: no service), and leaves its segments as
    they are now. A document that has segments of its own is taken as it is."""
    module = SERVICES[1:]
    document = dict((services or {}).get(module, {}))
    if "ethernet-segment" not in document:
        running = datastore(node, "running", SERVICES).get(module, {})
        if running.get("ethernet-segment"):
            document["ethernet-segment"] = running["ethernet-segment"]
    if not document:
        return ("remove", SERVICES, None)
    return ("replace", SERVICES, {module: document})


def no_segment_ok(node, name):
    "The entry goes."
    return edit_ok(node, "delete", segment_path(name))


def ac_influenced_ok(node, name, value):
    "The entry gets ac-influenced, None: the default. All else of it stays."
    path = segment_path(name)
    if value is None:
        return edit_ok(node, "delete", path + "/df-election/ac-influenced")
    entry = {"name": name, "df-election": {"ac-influenced": value}}
    return edit_ok(node, "merge", path, {"frr-services:ethernet-segment": [entry]})


def preference_ok(node, name, preference):
    "The entry gets the preference, None: the default. All else of it stays."
    path = segment_path(name)
    if preference is None:
        return edit_ok(node, "delete", path + "/df-election/preference")
    entry = {"name": name, "df-election": {"preference": preference}}
    return edit_ok(node, "merge", path, {"frr-services:ethernet-segment": [entry]})


def link_hold_ok(node, value, name=None):
    "What the node sets, or its segment of that name. None: it sets nothing."
    path = segment_path(name) if name else MULTIHOMING
    if value is None:
        edit_ok(node, "remove", path + "/link-hold")
    elif name:
        entry = {"name": name, "link-hold": value}
        edit_ok(node, "merge", path, {"frr-services:ethernet-segment": [entry]})
    else:
        data = {"frr-services:multihoming": {"link-hold": value}}
        edit_ok(node, "merge", path, data)


def _unanswered_hold(seconds):
    return MULTIHOMING, {"frr-services:multihoming": {"unanswered-hold": seconds}}


def unanswered_hold_ok(node, seconds):
    "How long node holds a silent host without an answer. None: it sets nothing."
    if seconds is None:
        edit_ok(node, "remove", MULTIHOMING + "/unanswered-hold")
    else:
        edit_ok(node, "merge", *_unanswered_hold(seconds))


def unanswered_hold_refused(node, seconds):
    path, data = _unanswered_hold(seconds)
    edit_refused(node, "merge", path, data, "range", MULTIHOMING)


def _raise_all(node, commands):
    for command in commands:
        node.cmd_raises(command)


def map_vni(node, dev, vni, vid):
    "The VXLAN device dev, external and in a bridge, has vni for the VLAN vid."
    _raise_all(
        node,
        (
            "bridge link set dev %s vlan_tunnel on learning off" % dev,
            "bridge vlan add vid %d dev %s" % (vid, dev),
            "bridge vlan add vid %d dev %s tunnel_info id %d" % (vid, dev, vni),
        ),
    )


def carry_vni(node, dev, vni, vid):
    "The same for a device with a VNI filter."
    node.cmd_raises("bridge vni add dev %s vni %d" % (dev, vni))
    map_vni(node, dev, vni, vid)


def add_segment_vxlan(node, vni, local=None, vid=1):
    """The VXLAN device vxlan<vni> of add_segment_bridge(): external, with this one
    VNI in the VLAN vid of vb<vni>. It has a UDP port of its own, by its VNI: the
    kernel has no other device up on that of an external one without a filter."""
    dev = "vxlan%d" % vni
    _raise_all(
        node,
        (
            "ip link add %s type vxlan dstport %d %s nolearning external"
            % (dev, 20000 + vni, "local %s" % local if local else ""),
            "ip link set %s master vb%d addrgenmode none" % (dev, vni),
            "bridge vlan del vid %d dev %s" % (vid, dev),
        ),
    )
    map_vni(node, dev, vni, vid)
    node.cmd_raises("ip link set %s up" % dev)


def add_segment_bridge(node, vni, local, vrf=None, vid=1, mac=None):
    """The bridge domain of vni as the port of an all-active segment needs it: the
    bridge vb<vni> filters VLANs and has the device of add_segment_vxlan(). A port
    joins with "master vb<vni>" alone and is in the VLAN vid, untagged. br<vni> is
    its SVI, in vrf. Both have the address mac: what the bridge does not know as
    its own it floods, also to a gateway with the same address on another leaf."""
    bridge = "vb%d" % vni
    _raise_all(
        node,
        (
            "ip link add %s type bridge stp_state 0 mcast_snooping 0 vlan_filtering 1"
            " vlan_default_pvid %d" % (bridge, vid),
            "ip link set %s addrgenmode none%s"
            % (bridge, " address %s" % mac if mac else ""),
            # tagged towards the SVI
            "bridge vlan del vid %d dev %s self" % (vid, bridge),
            "bridge vlan add vid %d dev %s self" % (vid, bridge),
            "ip link set %s up" % bridge,
            "ip link add link %s name br%d type vlan id %d" % (bridge, vni, vid),
        ),
    )
    if vrf:
        node.cmd_raises("ip link set br%d master %s" % (vni, vrf))
    node.cmd_raises("ip link set br%d up" % vni)
    add_segment_vxlan(node, vni, local, vid)
