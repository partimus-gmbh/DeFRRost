# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


# The cases of test_bgp_confed_session.c, in the order the program prints
# them.
class TestBgpConfedSession(frrtest.TestMultiOut):
    program = "./test_bgp_confed_session"


TestBgpConfedSession.okfail(
    "identifier changed: the neighbors whose OPEN differs are reset"
)
TestBgpConfedSession.okfail("member added: its neighbor is reset, the others are not")
TestBgpConfedSession.okfail(
    "member removed: its neighbors by number and by external are reset"
)
TestBgpConfedSession.okfail(
    "identifier removed: the neighbors whose OPEN differs are reset"
)
TestBgpConfedSession.okfail(
    "identifier set: an external neighbor outside the confederation is reset"
)
TestBgpConfedSession.okfail("internal in a confederation is internal before its OPEN")
TestBgpConfedSession.okfail(
    "external in a confederation is external until a member opens it"
)
TestBgpConfedSession.okfail("auto in a confederation takes its sort from the OPEN")
