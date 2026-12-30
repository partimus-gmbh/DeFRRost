# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestMgmtStageTable(frrtest.TestMultiOut):
    program = "./test_mgmt_stage_table"


# The checks of test_mgmt_stage_table.c, in the order the program prints them.
CHECKS = [
    "every installed element has exactly one class",
    "no class entry is stale",
    "a model or split entry is attributed",
    "a block of direct lines holds only direct lines and its exits",
    "the static SID block stages into the target, nothing direct",
    "interface eth0 with nothing pending stages and commits nothing",
    "IS-IS lines that read a leaf a no-line removed stage",
    "a line vty block is recorded with its nodes, nothing staged",
    "an open block of direct lines refuses at the last line",
    "a line unknown in its node refuses, no walking up",
    "a refused line refuses before it runs",
    "an exit at the configuration node refuses",
    "a failed edit refuses with the sticky flag",
    "a line its handler declines refuses with what the handler said",
    "an intentional no-op stages, what it said kept",
    "an accepted line's warning is kept with its line",
    "the table's release leaves nothing of it",
    "isis periodic-csnp reads the network type a no-line removed",
    "isis periodic-csnp reads the CSNP interval a no-line removed",
    "isis csnp-interval reads the network type a no-line removed",
    "no ip router isis reads a routing family its container was made without",
    "isis csnp-interval reads periodic CSNPs of a container made without them",
    "isis bfd fails where IS-IS is not enabled",
    "isis periodic-csnp fails where IS-IS is not enabled",
    "metric-type without a type fails, its negative form succeeds",
    "a section of one object parses",
    "a section of one object in white space parses",
    "an empty section parses to nothing",
    "a section of white space parses to nothing",
    "a section with bytes behind its object is refused",
    "a section of two objects is refused",
    "a section of two objects on two lines is refused",
    "a section with a divider behind its object is refused",
    "a section with a byte order mark is refused",
    "a section with text before its object is refused",
    "a section of an array is refused",
    "a section of a number is refused",
    "a section of null is refused",
    "a section of a form feed is refused",
    "a section with a NUL byte is refused",
    "a section of an open object is refused",
    "a section with a trailing comma is refused before libyang",
    "a section of strict JSON libyang refuses is refused",
    "a section with a leaf that is gone is refused with the leaf to write",
    "a leaf that is gone is told behind another error of the section",
    "a leaf that is gone is told whatever libyang still has to say",
    "a value with the name of a leaf that is gone is not told",
    "a section with an old policy is refused with the way to convert it",
    "an old policy is told in front of another error of the section",
    "a section with a syntax error is that one's first",
    "a section with an old policy is libyang's as long as none is refused",
    "a section without a policy parses when an old one is refused",
    "a record parses",
    "a record parses when an old policy is refused",
    "a record that is not there is refused",
    "a record that does not read is refused with the reason",
    "a record with a NUL byte is refused",
    "a record with a NUL byte is refused in front of an old policy",
    "a record that is cut is refused",
    "a record with a default is refused",
    "a record with an old policy is refused and no conversion is named",
    "a record with an old policy is read as long as none is refused",
    "a section nested as deep as the bound passes the strict check",
    "a section nested one deeper than the bound is refused before libyang",
]

for check in CHECKS:
    TestMgmtStageTable.okfail("stage table, %s: " % check)
