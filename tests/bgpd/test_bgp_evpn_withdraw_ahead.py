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
    ("on a segment, a leaf of it withdraws it", False),
    ("its leaf withdraws it before its End-of-RIB", True),
    ("the session of its leaf ends", True),
    ("its leaf withdraws it and announces it again", False),
    ("its leaf announces it with other communities", False),
    ("the next hop to its leaf is lost", False),
    ("a commit adds an import route target", False),
    ("a leaf withdraws a prefix", True),
    ("its leaf withdraws it, a map of the table denies it", True),
    ("its leaf withdraws it, a map of the table sets the next hop", True),
    ("its leaf withdraws it, a map of the table sets the metric", True),
    ("its leaf withdraws it, a map of the table comes before zebra hears it", True),
    ("its leaf withdraws it, the map of the table went", True),
]

# What happens behind it when the host came here and went back to its leaf in the
# wait, and whether that is judged without the leaf's withdrawal too.
BACK_CASES = [
    ("it stays there", True),
    ("its leaf announces the MAC alone", False),
    ("its leaf announces the MAC alone too", True),
    ("its leaf announces it with other communities", True),
    ("its leaf withdraws it and announces it again", True),
    ("a commit adds an import route target", True),
    ("it goes on to another leaf", True),
    ("its leaf withdraws it", True),
    ("the session of its leaf ends", True),
    ("the next hop to its leaf is lost", True),
]

for host in ["an IPv4 host", "an IPv6 host"]:
    for case, end in CASES:
        TestBgpEvpnWithdrawAhead.okfail("in the wait, %s: %s" % (host, case))
        if end:
            TestBgpEvpnWithdrawAhead.okfail(
                "in the wait, %s: %s, the wait ends" % (host, case)
            )
    TestBgpEvpnWithdrawAhead.okfail("behind the wait, %s: its leaf withdraws it" % host)
    TestBgpEvpnWithdrawAhead.okfail(
        "behind the wait, %s: a route that cannot be sent takes the old one along"
        % host
    )

for host in ["an IPv4 host", "an IPv6 host"]:
    for case, unnoticed in BACK_CASES:
        for came in ["came here"] + ["came here unnoticed"] * unnoticed:
            title = "in the wait, %s %s and goes back: %s" % (host, came, case)
            for text in [title, title + ", the wait ends"]:
                TestBgpEvpnWithdrawAhead.okfail(text)
                TestBgpEvpnWithdrawAhead.okfail(text + ", announced here")

TestBgpEvpnWithdrawAhead.onesimple("end.")
TestBgpEvpnWithdrawAhead.okfail("bgpd ends with a host on its way to zebra")
TestBgpEvpnWithdrawAhead.exit_cleanly()
