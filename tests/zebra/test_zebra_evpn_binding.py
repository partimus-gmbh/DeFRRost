# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraEvpnBinding(frrtest.TestMultiOut):
    program = "./test_zebra_evpn_binding"


# the checks of test_zebra_evpn_binding.c, in the order it runs them
CASES = [
    "mark: each value taken is greater than every value before (K1)",
    "mark: an answer with no live binding or with EVPN off gives the selection's value (K2)",
    "mark: at the counter's maximum nothing is taken (K3)",
    "mark: a start, a counted write, a change of what a binding answers and a change of the source take a value, nothing else (K4)",
    "mark: against the last answer with a live binding the mark is greater exactly when the incarnation, a counted change, a change of what it answers or of the source came between (M1)",
    "mark: an answer after a change of the source is greater than every answer before (M3)",
    "mark: a settle takes a value exactly when the gap or a component of the tuple differs (V1)",
    "mark: a source takes a value exactly when its selection or EVPN on differs (S1)",
]

for case in CASES:
    TestZebraEvpnBinding.okfail(case)
