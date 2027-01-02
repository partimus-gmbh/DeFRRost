# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

import frrtest


class TestVrrpWords(frrtest.TestMultiOut):
    program = "./test_vrrp_words"


for case in [
    "two families of a gateway are one virtual router",
    "one of them ends, the other goes on",
    "a word for a run that is over is nothing",
    "one that does not run is shown beside it with its reason",
    "told of once more it is there once",
    "a new session: what runs is told, what does not is zebra's to say",
    "the virtual router goes with its last run",
    "a gateway of which nothing runs",
    "one with another number is another virtual router",
    "a run takes the place of what did not run",
    "a session with both",
    "an election for both families has the addresses of both",
    "it ends behind the start of one for IPv4: that one keeps its address",
    "one for both families begins before the one for IPv4 ends: it has its own alone",
    "a backup waits for three intervals and its skew",
    "a longer interval counts at once",
    "and a shorter one with a better priority",
    "from the last advertisement on",
    "a better master is heard",
    "one that leaves is followed after the skew",
    "which a better priority makes shorter",
    "version 2: the longest interval is waited for three times, too",
    "and shown as that of the master, who has no other one",
    "version 3 from then on: this node's counts until a master of it is heard",
    "version 2: one with another number of addresses is dropped",
    "but for that of the owner of the addresses",
    "version 3: this node's interval counts until a master is heard",
    "version 3: it counts all the same, the nodes can be configured one by one",
    "and then the master's does",
    "a master with a shorter interval sends by that one",
    "version 2: a backup lets a lower priority be",
    "version 2: a master whose devices do not serve yet sends nothing",
    "version 2: what a master does with three of a lower priority",
    "version 2: its own next one is sent when it was to be",
    "version 2: the same priority with a lower address is a lower one",
    "version 2: a higher one is followed and not answered",
    "version 3: a backup lets a lower priority be",
    "version 3: a master whose devices do not serve yet sends nothing",
    "version 3: what a master does with three of a lower priority",
    "version 3: its own next one is sent when it was to be",
    "version 3: the same priority with a lower address is a lower one",
    "version 3: a higher one is followed and not answered",
    "groups with one number on two interfaces that are not there",
    "those of one interface are shown alone",
    "the text says which group it is",
    "the state has each group once",
    "one that runs nothing has no priority",
    "a group that begins to run is the one that did not",
    "both families are one group",
    "the state of an election",
    "a run that ends is not the group's any more",
    "a group goes with its last run",
    "IPv4 elected for over IPv6 has the state of that election",
    "and the show says so, with the family of the advertisements",
    "an election over IPv4 advertises over IPv4",
    "the state of a gateway of a bridge domain is not here",
    "nothing is left of the groups",
    "an interface made anew, both families run: they stay one group",
    "the same with one that did not run before",
    "the same with one that does not run after",
    "the same with one that never runs",
    "what runs and what does not is what zebra said last, in each order",
    "a group is shown by the name that it is configured with",
    "two gateways without an interface are shown",
    "one that runs nothing is in Initialize",
    "an interface that zebra tells of later is shown",
    "and no longer when it is gone",
    "an end waits for the last word",
    "and goes on behind it",
    "nothing is left behind the end",
    "a raw socket takes another address without being made anew",
]:
    TestVrrpWords.okfail(case)

TestVrrpWords.onesimple("end.")
