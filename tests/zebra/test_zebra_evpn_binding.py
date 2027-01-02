# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraEvpnBinding(frrtest.TestMultiOut):
    program = "./test_zebra_evpn_binding"


# the checks of test_zebra_evpn_binding.c, in the order it runs them
CASES = [
    "end rule: at the end of VNI v on X every L2 binding of v naming X ends and no other, at the free hook every L2 binding naming X (D1, D2)",
    "end rule: an end in the selected table tells the VNI delete, one in another table does not (D3)",
    "end rule: the free walk clears exactly the fields naming X, the bridge with its VLAN (D4)",
    "end rule: no event ends an L3 binding, at a VNI end and the free hook its answer is nothing (D5)",
    "end rule: a violation exactly for an L2 binding naming X or without a device at the free walk (D6)",
    "end rule: an end asks for the uninstall exactly at a VNI end (D7)",
    "end rule: an end outside the selected table first, in it last (D8)",
    "lifetime: every L2 binding names a live device that carries its VNI (W1, W2)",
    "lifetime: after the free hook nothing names X, the free walk answers no violation (W3)",
    "lifetime: no end outside the selected table tells a VNI delete, and such ends come first (W4)",
    "lifetime: no end at the free hook asks for an uninstall (W5)",
    "lifetime: the walk rebinds a VNI left to one carrier",
    "mark: each value taken is greater than every value before (K1)",
    "mark: an answer with no live binding or with EVPN off gives the selection's value (K2)",
    "mark: at the counter's maximum nothing is taken (K3)",
    "mark: a start, a counted write, the unmapped withdraw, a change of what a binding answers and a change of the source take a value, nothing else (K4)",
    "mark: against the last answer with a live binding the mark is greater exactly when the incarnation, a counted change, a change of what it answers or of the source came between (M1)",
    "mark: an answer after a change of the source is greater than every answer before (M3)",
    "mark: a settle takes a value exactly when the gap or a component of the tuple differs (V1)",
    "mark: a source takes a value exactly when its table or EVPN on differs (S1)",
]

for case in CASES:
    TestZebraEvpnBinding.okfail(case)
