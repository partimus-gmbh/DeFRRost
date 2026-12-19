# -*- coding: utf-8 eval: (blacken-mode 1) -*-
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
What the modules of bgp_af_settings share: editing a BGP instance of the
model, reading its running data, and waiting for a condition without a
sleep.
"""

import json

from lib import topotest
from lib.mgmt_edit import (
    datastore,
    edit_ok,
    edits_ok,
    vrf_entry,
    VRF_LIST,
    vrf_xpath,
)
from lib.vrf_types import typed


def bgp_xpath(vrf="default"):
    "The xpath of the BGP instance of vrf."
    return "/frr-vrf:vrf[name='%s']/frr-bgp:bgp" % vrf


def bgp_merge(router, bgp, vrf="default"):
    """Merges bgp, the data of vrf's BGP instance, into router's model, with
    the type of the vrf entry its families and leaks ask."""
    edits_ok(router, [bgp_edit(router, bgp, vrf)])


def bgp_edit(router, bgp, vrf="default"):
    """The merge of bgp (the content of frr-bgp:bgp) into router's vrf
    entry vrf, with the type its families and leaks ask joined to the one
    the entry has."""
    entry = {"name": vrf, "frr-bgp:bgp": bgp}
    kind = vrf_entry(router, vrf).get("type")
    if kind:
        entry["type"] = kind
    return ("merge", vrf_xpath(vrf), typed({VRF_LIST: [entry]}))


def running_bgp(router, vrf="default"):
    "vrf's BGP instance in router's running data ({}: none)."
    out = datastore(router, "running", bgp_xpath(vrf))
    assert out == {} or "frr-bgp:bgp" in out, "%s: no BGP in running data: %s" % (
        router.name,
        out,
    )
    return out.get("frr-bgp:bgp", {})


def config_block(router, header, daemon=None):
    """The lines of router's running configuration from the line header to
    the exit of its block (None: no such block). The lines keep their
    indentation."""
    lines = router.vtysh_cmd("show running-config", daemon=daemon).splitlines()
    if header not in lines:
        return None
    block = []
    for line in lines[lines.index(header) + 1 :]:
        if line == "exit":
            return block
        block.append(line)
    return block


def family_block(router, instance_header, family_header):
    """The lines of one address-family block of an instance (None: the block
    is not printed). family_header is the line without its indentation."""
    block = config_block(router, instance_header)
    if block is None or " " + family_header not in block:
        return None
    lines = []
    for line in block[block.index(" " + family_header) + 1 :]:
        if line == " exit-address-family":
            return lines
        lines.append(line.strip())
    return lines


def vtysh_json(router, command, daemon=None):
    "The JSON answer of command, {} when it is not JSON."
    try:
        return json.loads(router.vtysh_cmd(command, daemon=daemon))
    except ValueError:
        return {}


def wait_for(check, what, count=60, wait=1):
    """Waits until check() returns None and fails with its last answer and
    what otherwise."""
    _, result = topotest.run_and_expect(check, None, count=count, wait=wait)
    assert result is None, "%s: %s" % (what, result)
