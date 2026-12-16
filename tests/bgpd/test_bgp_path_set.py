# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpPathSet(frrtest.TestMultiOut):
    program = "./test_bgp_path_set"


# The cases in the order the program prints them.
for case in [
    "an attribute change of the route, IPv4 unicast with an aggregate",
    "an attribute change of the route, IPv6 unicast without one",
    "an attribute change of the route, the table of a VNI",
    "an attribute change of the route, the table of an ES",
    "an attribute change of the route, aggregates held by the caller, IPv4 unicast with an aggregate",
    "an attribute change of the route, aggregates held by the caller, IPv6 unicast without one",
    "an attribute change of the route, aggregates held by the caller, the table of a VNI",
    "an attribute change of the route, aggregates held by the caller, the table of an ES",
    "an attribute change of local state, IPv4 unicast with an aggregate",
    "an attribute change of local state, IPv6 unicast without one",
    "an attribute change of local state, the table of a VNI",
    "an attribute change of local state, the table of an ES",
    "a change of the labels, IPv4 unicast with an aggregate",
    "a change of the labels, IPv6 unicast without one",
    "a change of the labels, the table of a VNI",
    "a change of the labels, the table of an ES",
    "a write of an event's flag, IPv4 unicast with an aggregate",
    "mark for delete and restore, IPv4 unicast with an aggregate",
    "a write of an event's flag, IPv6 unicast without one",
    "mark for delete and restore, IPv6 unicast without one",
    "a write of an event's flag, the table of a VNI",
    "mark for delete and restore, the table of a VNI",
    "a write of an event's flag, the table of an ES",
    "mark for delete and restore, the table of an ES",
    "the removal of a path counts in the instance that owns its table",
]:
    TestBgpPathSet.okfail("path set, %s" % case)
