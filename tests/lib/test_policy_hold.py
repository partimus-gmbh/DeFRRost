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
    "object: a received filter is a list of its own beside the configured one",
    "object: a received filter changes no map that names a configured list",
    "hold: a hold inside a hook calls what changed in it, the others are called once",
    "hold: the same inside a hook that a dispatch calls",
    "hold: an aborted transaction calls no hook and no applied hook",
    "hold: a deleted list reaches its delete hook with its name, not found by lookup",
    "hold: a deleted map reaches its delete hook once, not found by lookup",
    "object: a prefix list whose entries are all exchanged is the same one",
    "object: an access list whose entries are all exchanged is the same one",
    "object: a map whose entries are all exchanged is the same one",
    "object: a map that is gone is not found while an update is pending",
    "object: a map made again while an update is pending is the same one",
    "object: what nobody has in hand is gone with its definition",
    "holder: a name that nothing defines is held, and is not found",
    "holder: the map that comes under the name is the one held",
    "holder: a map that goes and comes again has its user still",
    "holder: the map goes with its last user",
    "holder: a list that nothing defines is held, denies and is not found",
    "holder: the list that comes under the name is the one held",
    "holder: the list of the other family is not there",
    "holder: a list that goes denies, and has its user still",
    "holder: a list goes with its last user",
    "holder: a binding moves to a name, to its own one and to none",
    "hold: the update calls the daemon once for the name",
    "hold: the map made again under a pending update has its new entry alone",
    "hold: a map that is deleted, made again and deleted is not found",
    "hold: the update calls the daemon once and the name is gone",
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
    "step: policies that a commit makes are one step, and no hook",
    "step: a changed list is in the set with the map that names it and its caller",
    "step: a changed list leaves the list of the other family out",
    "step: a dispatch runs it, and its set stays open until the end",
    "step: a change outside of a commit is a step of its own",
    "step: a commit that changes no policy has none",
    "step: policies that go are in the set of whoever still holds them",
]

HOOKS = [
    "add of a map",
    "delete of a map",
    "event of a map",
    "add of an access list",
    "delete of an access list",
    "add of a prefix list",
    "delete of a prefix list",
]

for case in CASES:
    TestPolicyHold.okfail(case)
for hook in HOOKS:
    TestPolicyHold.okfail("either: no step beside the hook for the " + hook)
    TestPolicyHold.okfail("either: no hook for the " + hook + " beside a step")
