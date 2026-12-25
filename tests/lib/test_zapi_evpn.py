# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZapiEvpn(frrtest.TestMultiOut):
    program = "./test_zapi_evpn"


# The lines are matched in the order the program prints them.
for line in (
    "pairs: two names are the same exactly if every part is",
    "pairs: a name is the same behind the stream",
    "lengths: a bridge domain has a domain and an entry of 1 to 64, a tenant of 0 to 64",
    "lengths: an L3VNI has a domain and an entry of 1 to 64 and no tenant",
    "longest: it has ZAPI_EVPN_NAME_MAX octets",
    "longest: no part of it is cut",
    "longest: its text is whole",
    "cut: a message that ends in the name has none",
    "refused: a kind that is none",
    "refused: an encapsulation that is not built",
    "refused: a string with a NUL in it",
    "replay: a request is whole or none",
    "replay: the end of one is whole or none",
    "replay: a scope that is none is refused",
):
    TestZapiEvpn.okfail(line)
TestZapiEvpn.exit_cleanly()
