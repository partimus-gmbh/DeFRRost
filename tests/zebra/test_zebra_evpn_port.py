# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraEvpnPort(frrtest.TestMultiOut):
    program = "./test_zebra_evpn_port"


# the checks of the program, in the order it runs them
CASES = [
    "kernel: a port without a VLAN is read and has none",
    "kernel: VLANs with VNIs, ranges, a PVID and two states",
    "kernel: VNI 1 behind a VLAN without a VNI, each VLAN with its statistics",
    "kernel: a VLAN with the tunnel id 0 makes the whole port unreadable",
    "kernel: an answer cut at any byte is unreadable",
    "kernel: an answer with any bit changed gives VLANs that rise or nothing",
    "lists: a read is readable exactly when each VLAN and VNI is in its place once",
    "lists: each VLAN has its VNI and state and each VNI its VLAN, nothing else is there",
    "lists: how the entries are put into messages does not matter",
    "pairs: taken exactly when both are readable and each VLAN says the same",
    "pairs: a read without its end, with an error or unreadable is the reason, the first one",
    "attributes: short, double, cut or missing ones are unreadable at every level, never absent",
    "model: a read during which nothing changes is what the kernel has",
    "model: one change never makes two reads wrong alike",
    "model: two do, and then one of them falls into each read",
    "model: two changes of states are enough, no VLAN comes or goes",
    "model: it has the size it was written for",
    "model: two range changes give a wrong state twice, the next answer repairs it",
    "reader: the standing follows from the link messages of the port and its master",
    "reader: every device, standing, part, filtering and VNI has the answer of the table",
    "reader: an answer from the standing has no time, whatever the part still has",
    "reader: a VNI outside 1 to 16777215 has no answer",
    "segment: its port is seen from the first answer on, in doubt for each reason, or it failed",
    "segment: the PVID and each VLAN that leaves untagged are those of that answer",
    "segment: what is not from the port stays",
    "names: every reason, standing and state has one",
    "pace: four times the read time, that counts to 250 ms, or the gap",
    "pace: a hold doubles from 200 ms up to its limit",
    "choice: at most 32 ports, those due for longest, in that order",
    "walk: the parts, the due times and each next question are those of the log",
    "walk: it has the size it was written for",
    "sequence: a port that rings every 50 ms is asked 100 ms after it was",
    "sequence: a message makes a port due that had 29 s left",
    "sequence: a port that was not reached keeps its place",
    "sequence: a new part goes behind a port that has been due for longer",
    "sequence: sending a question does not end the doubt, its answer does",
    "sequence: a new attachment is not seen yet, without a hold and due now",
    "sequence: a hold doubles, stops at a second, ignores messages and ends",
    "sequence: a part made anew under the same numbers gets no old answer",
    "sequence: a question without a read holds only the parts it named",
    "sequence: a question whose port is gone ends with its answer",
    "sequence: the time in a queue gives no pause, the reads do",
    "sequence: no question goes out once zebra is shutting down",
]

for case in CASES:
    TestZebraEvpnPort.okfail(case)
