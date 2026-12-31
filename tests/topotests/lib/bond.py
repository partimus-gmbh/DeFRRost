# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"The bond of a host that sends on one member at a time (active-backup)."

import json

from lib.topotest import expect_within


def member_is_up(node, member):
    """What the bond says of its member. It looks at the links by miimon, so it
    takes one as up later than the carrier is there."""
    shown = json.loads(node.cmd_raises("ip -d -j link show dev %s" % member))
    slave = shown[0].get("linkinfo", {}).get("info_slave_data", {})
    return slave.get("mii_status") == "UP"


def send_on(node, bond, member, limit=30):
    """node's bond sends on member from now on. The kernel refuses one that the
    bond does not take as up."""
    expect_within(
        lambda: member_is_up(node, member),
        True,
        limit,
        "%s: %s takes %s as up" % (node.name, bond, member),
        wait=0.05,
    )
    node.cmd_raises("ip link set %s type bond active_slave %s" % (bond, member))
