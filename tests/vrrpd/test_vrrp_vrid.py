# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestVrrpVrid(frrtest.TestMultiOut):
    program = "./test_vrrp_vrid"


RULES = [
    "the classic router runs exactly when its group is configured, no set runs on the VRID"
    " and no set held it since the group's last commit without a set",
    "a set bound where no set runs makes its router, whatever the classic group",
    "no action for a router in another state, none at a delete, a second set waits",
    "an event that does not fit the state changes nothing",
    "never two running routers on the VRID",
    "the classic router starts only with its group's creation or a commit of it",
]
for rule in RULES:
    TestVrrpVrid.okfail("every order of up to 8 events: %s" % rule)
for case in (
    "a classic group without a set runs",
    "a commit of a running classic group leaves it running",
    "classic group first, then the set: the set runs, the classic router waits",
    "the set first, then the classic group: the set runs, the classic router waits",
    "the set's router could not be made: the classic router stays inactive",
    "the set that took the running classic group goes: the classic router stays inactive",
    "the set that held the VRID at the group's creation goes: the classic router stays"
    " inactive",
    "a commit of the group after the set went: the classic router runs",
    "a commit of the group while the set holds the VRID: inactive after the set went",
    "two sets in turn, then a commit of the group: the classic router runs",
    "the classic group goes while it waits: the set runs on, nothing is left",
    "the inactive group deleted and created again: the classic router runs",
    "a second set waits for the first",
):
    TestVrrpVrid.okfail(case)
for rule in (
    "a classic router has the device exactly while it is there, no set holds it and the"
    " router holds its VRID",
    "a device no set holds stays protodown when its classic router stops",
    "vrrpd asks for no protodown of a device a set holds",
):
    TestVrrpVrid.okfail("every order of up to 6 events of a device: %s" % rule)
