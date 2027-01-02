# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpPathNhtInputs(frrtest.TestMultiOut):
    program = "./test_bgp_path_nht_inputs"


# The checks in the order the program prints them.
for check in [
    "a path that would ask something else is among the readers",
    "inputs that change together have the readers of each",
    "a path that is compared again, every case",
    "left alone, a path is as a route that comes now",
    "left alone, a valid path is installed over the link of now",
    "a question that is open takes no path away",
    "a path out of its table is on no entry and no list",
    "a kept route that stops being valid goes until it is sent again",
    "fault found: the import check looks at entries alone",
    "fault found: a copy is asked before its source",
    "fault found: the copies are not asked",
    "fault found: an entry without an answer is a refusal",
    "fault found: a path on another entry is not installed again",
    "fault found: a path without an entry is not installed again",
    "fault found: a path without an entry is on no list",
    "fault found: a link-local address is asked for without its link",
    "fault found: the encapsulation is not asked",
    "fault found: a reaped path stays on its list",
    "fault found: a route kept over a restart is not asked",
    "fault found: the second input of a commit is lost",
    "fault found: a session that is back asks for nothing",
    "fault found: a new connection on another link asks for nothing",
    "fault found: a route is kept as long as its session is gone",
]:
    TestBgpPathNhtInputs.okfail(check)
