# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestVrrpVrid(frrtest.TestMultiOut):
    program = "./test_vrrp_vrid"


RULES = [
    "the classic router runs exactly when its group is configured and no set runs on the VRID",
    "a set bound where no set runs makes its router, whatever the classic group",
    "no action for a router in another state, none at a delete, a second set waits",
    "an event that does not fit the state changes nothing",
    "never two running routers on the VRID",
]
for rule in RULES:
    TestVrrpVrid.okfail("every order of up to 8 events: %s" % rule)
for case in (
    "classic group first, then the set: the set runs, the classic router waits",
    "the set first, then the classic group: the set runs, the classic router waits",
    "the set's router could not be made: the classic router runs again",
    "the set goes: the classic router runs",
    "the classic group goes while it waits: the set runs on, nothing is left",
    "a second set waits for the first",
):
    TestVrrpVrid.okfail(case)
