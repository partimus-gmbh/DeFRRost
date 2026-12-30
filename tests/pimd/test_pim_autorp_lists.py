# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestPimAutorpLists(frrtest.TestMultiOut):
    program = "./test_pim_autorp_lists"


for case in (
    "a learned RP serves its groups and no others",
    "an RP that is announced again has its groups all the time",
    "an RP that is announced with other groups serves these",
    "an announcement with a group that is none leaves the RP the groups it has",
    "an RP whose first announcement has a group that is none is not learned",
    "another VRF that learns the address has groups of its own",
    "an RP that goes in one VRF serves the other as before",
    "an RP that is announced no more is gone",
    "a range that is announced first as none of the RP is not served",
    "the first range that has the group decides",
    "an RP without an address is not learned with its ranges",
    "the ranges of an RP without an address are gone",
    "as many RPs as there can be are learned",
    "one RP more is not learned with its ranges",
    "the ranges of one RP more are gone",
    "an RP among as many as there can be is announced again",
    "the ranges end with their VRF",
    "a candidate whose list nothing defines is not announced",
    "a candidate is announced with its group",
    "a candidate without its group is announced no more",
    "a list in the place of a group is the list alone",
    "a candidate is announced with its list, also with a long name",
    "a candidate without its list is announced no more",
    "an RP whose one group is refused keeps the groups it was announced with",
    "an RP takes one of its groups in the place of all",
    "an RP takes another group in the place of its one",
    "an RP whose other group is refused keeps its one",
    "an RP that had one group and then another is gone",
    "a configured RP takes a second group beside its first",
    "a configured RP whose one group is refused keeps its list",
    "a configured RP takes a group of its list in the place of the list",
    "a configured group stays beside learned ones",
    "a configured group stays when the learned ones expire",
    "a group is configured beside a learned list that has it",
    "a group configured after the learned list stays when that expires",
    "a configured group that goes leaves the learned ones",
    "a configured group stays when the same learned one expires",
    "a group configured after the same learned one stays when that expires",
    "a configured group stays when the bootstrap router has no RP for it",
    "a learned group stays beside a list that is configured",
    "a configured list stays when the learned group expires",
    "a configured list stays when the learned one expires",
    "a group of a configured RP goes to no learned one",
    "a configured RP takes the group of a learned one",
    "a configured RP keeps the group when the learned one expires",
    "a group is configured for another RP than the learned list that has it",
    "a mapping agent sends the candidate that it hears",
    "a mapping agent sends the candidate again",
    "a mapping agent stops behind one with a higher address",
    "a mapping agent that begins again sends the candidate",
    "a mapping agent ends with what it sent",
    "an RP with 128 groups is taken",
    "an RP with 129 groups is taken",
    "an RP with 255 groups is taken",
    "a mapping agent sends 255 RPs",
    "a mapping agent sends the first 255 of 256 RPs",
    "a mapping agent sends 42 RPs with 255 groups",
    "a mapping agent sends the first 42 of 60 RPs with 255 groups",
    "255 candidates are announced",
    "256 candidates are the first 255",
    "300 candidates are the first 255",
    "42 candidates with 255 groups are announced",
    "100 candidates with 255 groups are the first 42",
):
    TestPimAutorpLists.okfail(case)
TestPimAutorpLists.exit_cleanly()
