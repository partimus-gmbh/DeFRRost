# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpPathNhtModel(frrtest.TestMultiOut):
    program = "./test_bgp_path_nht_model"


# The checks in the order the program prints them.
for check in [
    "a path compared last with what is true now holds what it asks for",
    "a path out of its table holds nothing, no entry is without a path",
    "a copy that was written is on its source's entry",
    "no entry changes its question",
    "the path in hand stays on the entry of the walk",
    "a path is valid as the last answer to its entry says",
    "no path holds an entry of an instance that was freed",
    "a copy that moved to another entry is selected again",
    "fault found: the reap of a source does not let go",
    "fault found: a path lets go when it is marked",
    "fault found: the old entry is left before the new one is found",
    "fault found: a copy asks by its own peer",
    "fault found: a copy asks its source's peer and not its entry",
    "fault found: a move is not reported",
    "fault found: a copy is refused only where it asks for no entry",
    "fault found: a path of a view waits for an answer",
    "fault found: the VPN form of an EVPN route has its neighbor's rule",
    "fault found: an importer writes its check to the network's entry",
    "fault found: an answer passes over a copy",
    "fault found: the end of an instance leaves paths of other instances",
]:
    TestBgpPathNhtModel.okfail(check)
