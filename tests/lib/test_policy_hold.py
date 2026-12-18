# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestPolicyHold(frrtest.TestMultiOut):
    program = "./test_policy_hold"


CASES = [
    "hold: a list edit in one transaction calls the list hook once",
    "hold: the map naming the list and edited in the same transaction gets one event",
    "hold: the applied hook runs once, after the finishes, before any policy hook",
    "hold: a goto value edit alone is one event of its map",
    "hold: a map leaf set explicitly to its default value calls no hook",
    "hold: that leaf made implicit again calls no hook",
    "hold: an aborted transaction calls no hook and no applied hook",
    "hold: a deleted list reaches its delete hook with its name, not found by lookup",
    "hold: a deleted map reaches its delete hook once, not found by lookup",
    "hold: delete and make again with the update pending keeps two objects until it",
    "hold: the update calls the daemon once for the name",
    "hold: delete, make again, delete with the update pending keeps both until it",
    "hold: that update calls the daemon once and frees both",
    "foreign: an entry whose only clause the process does not apply denies",
    "foreign: a later entry without it still permits",
    "foreign: the entry counts its inactive clause",
    "hold: an IPv4 and an IPv6 list of one name edited together each reach their hook once",
    "hold: the maps of either list, and the map calling one, get one event each",
    "hold: the IPv6 list edited alone reaches the hook of that list only",
    "hold: a map made in one transaction reaches the add hook once and no event",
    "hold: the binding by name finds the map made",
    "hold: an edit of the bound map reaches the binding",
    "dispatch: the hooks run inside the applied hook, the list's and the map's once",
    "dispatch: the add hook of the new map sees the new list final",
    "dispatch: the end of the hold calls no hook again",
    "dispatch: the next transaction without a dispatch calls its hook at the end",
    "identity: a foreign clause named like an installed rule makes its entry deny",
    "identity: the entry counts it as not applied here",
    "identity: an own augment clause is applied",
    "identity: a clause replaced by its sibling of the same rule keeps the new rule",
    "identity: the two siblings in one entry are refused",
    "identity: an own clause without its rule is refused by a commit",
    "identity: in a snapshot it is taken, the entry denies, unavailable, not foreign",
    "identity: by the prefix index the inactive entry is skipped, the next decides",
    "identity: a goto to an inactive entry goes on with the entry after it",
    "identity: a call of a map whose only permit is inactive denies",
    "augment: every module that augments a policy root is loaded",
    "augment: a BGP clause sent by mgmtd is held",
    "augment: a community-list below /frr-filter:lib is refused",
    "augment: the entry with the BGP clause never matches",
    "augment: a path below a policy root that resolves to no node is refused",
    "augment: a path outside the policy roots that resolves to no node is ignored",
    "rules: a permit entry with exit-policy next is taken, its action changed to deny "
    "refused",
]

for case in CASES:
    TestPolicyHold.okfail(case)
