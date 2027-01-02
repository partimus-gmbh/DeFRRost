# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The profile of defaults (the leaf /frr-defaults:defaults/profile) as bgpd
and zebra of r1 hold it.

bgpd: a neighbor of the base instance and one of view v1, neither with a
hold time of its own: the hold time bgpd holds for each is the one of the
profile (180 s traditional, 9 s datacenter, frr-bgp.yang). The same for
the backoff of the connect retry timer (on traditional, off datacenter).

zebra: a VRF whose resolve-via-default is unset has the profile's value
(on traditional, off datacenter), shown by `show ip nht vrf NAME json`.
The probe makes a new VRF each time.
"""

import json

from lib.common_config import join_yang_section, split_yang_section
from lib.mgmt_edit import datastore, edit_ok, edits_ok
from lib.topotest import write_daemon_file
from munet.testing.util import retry

BGP = "/frr-services:services/l3vpn[name='default']/frr-bgp:bgp"
TOP = "/frr-bgp:bgp"
MODULE = "frr-bgp:bgp"
DEFAULTS = "/frr-defaults:defaults"
PROFILE = DEFAULTS + "/profile"
VIEW = "v1"
PEER_BASE = "192.0.2.2"
PEER_VIEW = "192.0.2.3"
FRR_CONF = "/etc/frr/frr.conf"
DIVIDER = "yang-config json"
HOLD = {"traditional": 180, "datacenter": 9}
RESOLVE = {"traditional": True, "datacenter": False}

_vrfs = [0]


def section(profile=None):
    "The data of a section: the profile leaf when profile is given."
    if profile is None:
        return {}
    return {"frr-defaults:defaults": {"profile": "frr-defaults:" + profile}}


def with_section(text, data, replace=False):
    """A file: the classic lines of text, then one section of the text's own
    section data with data over it."""
    classic, tree = split_yang_section(text)
    tree.update(data)
    return join_yang_section(classic, tree, replace)


def instances_ok(router):
    "The base instance with neighbor PEER_BASE, view v1 with PEER_VIEW."
    view = {
        "name": VIEW,
        "autonomous-system": 65100,
        "neighbor": [{"address": PEER_VIEW, "remote-as": 65003}],
    }
    base = {
        "autonomous-system": 65001,
        "neighbor": [{"address": PEER_BASE, "remote-as": 65002}],
    }
    edits_ok(
        router,
        [
            ("merge", BGP, {MODULE: base}),
            ("merge", TOP, {MODULE: {"view": [view]}}),
        ],
    )


def set_profile(router, profile):
    "Set the leaf through the native edit of mgmtd (None: delete it)."
    if profile is None:
        edit_ok(router, "delete", PROFILE)
    else:
        edit_ok(router, "merge", DEFAULTS, section(profile))


def running_profile(router):
    "The leaf in mgmtd's running datastore, None when unset."
    data = datastore(router, "running", DEFAULTS)
    value = data.get("frr-defaults:defaults", {}).get("profile")
    return value.split(":")[-1] if value else None


def hold(router, view, address):
    "The hold time bgpd holds for a neighbor, in seconds, None if none."
    cmd = "show bgp %sneighbors %s json" % ("view %s " % view if view else "", address)
    try:
        reply = json.loads(router.vtysh_cmd(cmd))
    except ValueError:
        return None
    msecs = reply.get(address, {}).get("bgpTimerConfiguredHoldTimeMsecs")
    return None if msecs is None else msecs // 1000


def backoff(router, view, address):
    "Whether bgpd backs off the connect retry timer of a neighbor, None if unknown."
    cmd = "show bgp %sneighbors %s json" % ("view %s " % view if view else "", address)
    try:
        reply = json.loads(router.vtysh_cmd(cmd))
    except ValueError:
        return None
    return reply.get(address, {}).get("connectRetryBackoff")


@retry(retry_timeout=30)
def wait_bgpd(router, profile):
    "bgpd holds the hold time of profile for both neighbors."
    want = HOLD[profile]
    got = (hold(router, None, PEER_BASE), hold(router, VIEW, PEER_VIEW))
    if got == (want, want):
        return None
    return "bgpd holds %s s, not the %s s of %s" % (got, want, profile)


def _find(data, key):
    if isinstance(data, dict):
        if key in data:
            return data[key]
        for value in data.values():
            found = _find(value, key)
            if found is not None:
                return found
    return None


def zebra_resolve(router):
    """Make a new VRF and return resolve-via-default as zebra holds it for
    the VRF: the profile zebra holds now."""
    _vrfs[0] += 1
    name = "probe%d" % _vrfs[0]
    router.cmd_raises(
        "ip link add %s type vrf table %d && ip link set %s up"
        % (name, 1000 + _vrfs[0], name)
    )

    @retry(retry_timeout=30)
    def known():
        try:
            reply = json.loads(router.vtysh_cmd("show ip nht vrf %s json" % name))
        except ValueError:
            reply = {}
        got = _find(reply, "resolveViaDefault")
        return None if got is not None else "zebra does not know VRF %s" % name

    assert known() is None
    reply = json.loads(router.vtysh_cmd("show ip nht vrf %s json" % name))
    return _find(reply, "resolveViaDefault")


def zebra_ok(router, profile):
    "A VRF made now takes the resolve-via-default of profile in zebra."
    got = zebra_resolve(router)
    assert got == RESOLVE[profile], "zebra gave a new VRF %s, %s means %s" % (
        got,
        profile,
        RESOLVE[profile],
    )


def write_conf(router, text):
    write_daemon_file(router, FRR_CONF, text)
