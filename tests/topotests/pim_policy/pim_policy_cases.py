# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
What pimd and pim6d do about the policies and prefix lists of /policy that their
lines name, while these change, go and come back. The cases are the same for both
daemons, a Family has what differs.

r1 has a receiver for the groups SERVED and OTHER and sends its joins to r2, the
RP, whose list RP-GROUPS has both. SSM-RANGE is the range of SSM, each router has
its own list of that name. On r2 the policy JOINS filters the joins, and
NEIGHBORS the neighbors. Each case ends with what the files have.
"""

import functools

from lib import topotest
from lib.mgmt_edit import config, edits_ok, edits_refused

POLICY = "/frr-policy:policy"
JOINS = POLICY + "/policy-statement[name='JOINS']"


class Family:
    "One of the daemons with its commands and addresses."

    def __init__(self, show, block, served, other, ranges, ssm, r1, r1_range):
        # the word of the show commands, and the line that opens the daemon's block
        self.show, self.block = show, block
        self.served, self.other = served, other
        # the ranges of SERVED and OTHER, and one with both
        self.served_range, self.other_range, self.all_range = ranges
        # two ranges with a group of each, and a group of the standard range
        self.ssm = ssm
        # r1 as a neighbor, and a range that has it
        self.r1, self.r1_range = r1, r1_range


def prefix_list(name, *prefixes):
    "The edit that writes the prefix list anew."
    entries = [{"ip-prefix": prefix, "type": "orlonger"} for prefix in prefixes]
    return (
        "replace",
        POLICY + "/prefix-list[name='%s']" % name,
        {"frr-policy:prefix-list": [{"name": name, "prefix": entries}]},
    )


def no_prefix_list(name):
    "The edit that takes the prefix list away."
    return ("delete", POLICY + "/prefix-list[name='%s']" % name, None)


def joins_policy(**action):
    "The edit that writes JOINS anew: it accepts the groups of JOIN-GROUPS, with action beside it."
    entry = {
        "name": "groups",
        "from": {"multicast": {"group-prefix-list": "JOIN-GROUPS"}},
        "action": dict({"type": "accept"}, **action),
    }
    statement = {
        "name": "JOINS",
        "entry": [entry],
        "default-action": {"type": "reject"},
    }
    return ("replace", JOINS, {"frr-policy:policy-statement": [statement]})


def expect(check, *args):
    "check(*args) comes to say None."
    _, result = topotest.run_and_expect(
        functools.partial(check, *args), None, count=60, wait=1
    )
    assert result is None, result


def joins(router, family, groups):
    "None when the (*,G) joins that router took on r2-eth0 are those for the groups."
    found = router.vtysh_cmd("show %s pim join json" % family.show, isjson=True)
    on_link = found.get("r2-eth0", {})
    have = sorted(
        group
        for group in (family.served, family.other)
        if "*" in on_link.get(group, {})
    )
    return None if have == sorted(groups) else have


def neighbor(router, family, there):
    "None when r1 is a neighbor of router, or is none."
    found = router.vtysh_cmd("show %s pim neighbor json" % family.show, isjson=True)
    have = [address for address in found.get("r2-eth0", {}) if family.r1(address)]
    return None if bool(have) == there else found


def group_types(router, family, expected):
    "None when the groups have these types."
    have = {
        group: router.vtysh_cmd(
            "show %s pim group-type %s json" % (family.show, group), isjson=True
        ).get("groupType")
        for group in expected
    }
    return None if have == expected else have


def rp_groups(tgen, *edits):
    "The same edits on both routers."
    for name in ("r1", "r2"):
        edits_ok(tgen.gears[name], list(edits))


def in_block(router, family, line):
    "Writes a line of the daemon's block."
    config(router, "configure terminal\n%s\n%s\n" % (family.block, line))


def start(tgen, family):
    "The files: r1 is a neighbor, and both groups have an RP."
    r2 = tgen.gears["r2"]
    expect(neighbor, r2, family, True)
    expect(joins, r2, family, [family.served, family.other])


def rp_list_changes(tgen, family):
    "A receiver that is there has an RP when the list has its group now, and else none."
    r2 = tgen.gears["r2"]
    rp_groups(tgen, prefix_list("RP-GROUPS", family.other_range))
    expect(joins, r2, family, [family.other])
    rp_groups(tgen, prefix_list("RP-GROUPS", family.served_range, family.other_range))
    expect(joins, r2, family, [family.served, family.other])


def rp_list_goes(tgen, family):
    "An RP serves no group while nothing defines its list, and its groups when it is back."
    r2 = tgen.gears["r2"]
    rp_groups(tgen, no_prefix_list("RP-GROUPS"))
    expect(joins, r2, family, [])
    rp_groups(tgen, prefix_list("RP-GROUPS", family.served_range, family.other_range))
    expect(joins, r2, family, [family.served, family.other])


def ssm_range(tgen, family):
    "SSM is what the list has. Nothing is while nothing defines it, the standard range neither."
    r2 = tgen.gears["r2"]
    (first_range, first), (second_range, second), standard = family.ssm
    expect(group_types, r2, family, {first: "SSM", second: "ASM", standard: "ASM"})
    edits_ok(r2, [prefix_list("SSM-RANGE", second_range)])
    expect(group_types, r2, family, {first: "ASM", second: "SSM", standard: "ASM"})
    edits_ok(r2, [no_prefix_list("SSM-RANGE")])
    expect(group_types, r2, family, {first: "ASM", second: "ASM", standard: "ASM"})
    edits_ok(r2, [prefix_list("SSM-RANGE", first_range)])
    expect(group_types, r2, family, {first: "SSM", second: "ASM", standard: "ASM"})


def ssm_receivers(tgen, family):
    "A receiver that is there has a (*,G) while the range of r1 does not have its group."
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    first_range = family.ssm[0][0]
    edits_ok(r1, [prefix_list("SSM-RANGE", first_range, family.served_range)])
    expect(joins, r2, family, [family.other])
    edits_ok(r1, [prefix_list("SSM-RANGE", first_range)])
    expect(joins, r2, family, [family.served, family.other])
    edits_ok(r1, [prefix_list("SSM-RANGE", family.all_range)])
    expect(joins, r2, family, [])
    in_block(r1, family, "no ssm prefix-list SSM-RANGE")
    expect(joins, r2, family, [family.served, family.other])
    in_block(r1, family, "ssm prefix-list SSM-RANGE")
    expect(joins, r2, family, [])
    edits_ok(r1, [prefix_list("SSM-RANGE", first_range)])
    expect(joins, r2, family, [family.served, family.other])


def join_filter(tgen, family):
    "r2 takes the joins that its policy accepts now, and none while nothing defines it."
    r2 = tgen.gears["r2"]
    edits_ok(r2, [prefix_list("JOIN-GROUPS", family.other_range)])
    expect(joins, r2, family, [family.other])
    edits_ok(r2, [("delete", JOINS, None)])
    expect(joins, r2, family, [])
    edits_ok(r2, [joins_policy()])
    expect(joins, r2, family, [family.other])
    edits_ok(r2, [prefix_list("JOIN-GROUPS", family.all_range)])
    expect(joins, r2, family, [family.served, family.other])


def join_filter_refused(tgen, family):
    "The daemon refuses a policy that its filter can not apply, and its joins stay."
    r2 = tgen.gears["r2"]
    edits_refused(
        r2,
        [joins_policy(metric={"set": 7})],
        "pim-join-policy",
        [JOINS],
        lambda: expect(joins, r2, family, [family.served, family.other]),
    )


def neighbor_filter(tgen, family):
    "r2 hears the neighbors of its list, and none while nothing defines it."
    r2 = tgen.gears["r2"]
    edits_ok(r2, [prefix_list("NEIGHBORS", family.served_range)])
    expect(neighbor, r2, family, False)
    edits_ok(r2, [prefix_list("NEIGHBORS", family.r1_range)])
    expect(neighbor, r2, family, True)
    edits_ok(r2, [no_prefix_list("NEIGHBORS")])
    expect(neighbor, r2, family, False)
    edits_ok(r2, [prefix_list("NEIGHBORS", family.r1_range)])
    expect(neighbor, r2, family, True)
    expect(joins, r2, family, [family.served, family.other])
