# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpEvpnWithdrawAhead(frrtest.TestMultiOut):
    program = "./test_bgp_evpn_withdraw_ahead"


# The cases in the order the program prints them, and whether the end of the
# wait is judged too.
CASES = [
    ("it stays", True),
    ("its leaf withdraws it", True),
    ("its leaf withdraws it, another one has it", False),
    ("its two leaves withdraw it", True),
    ("its leaf withdraws the address and keeps the MAC", True),
    ("its leaf withdraws it, it is here now", True),
    ("it came here and goes back to its leaf", False),
    ("on a segment, a leaf of it withdraws it", False),
    ("its leaf withdraws it before its End-of-RIB", True),
    ("the session of its leaf ends", True),
    ("its leaf withdraws it and announces it again", False),
    ("its leaf announces it with other communities", False),
    ("the next hop to its leaf is lost", False),
    ("a commit adds an import route target", False),
    ("a leaf withdraws a prefix", True),
]

for host in ["an IPv4 host", "an IPv6 host"]:
    for case, end in CASES:
        TestBgpEvpnWithdrawAhead.okfail("in the wait, %s: %s" % (host, case))
        if end:
            TestBgpEvpnWithdrawAhead.okfail(
                "in the wait, %s: %s, the wait ends" % (host, case)
            )
    TestBgpEvpnWithdrawAhead.okfail("behind the wait, %s: its leaf withdraws it" % host)

TestBgpEvpnWithdrawAhead.onesimple("end.")
