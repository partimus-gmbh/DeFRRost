# SPDX-License-Identifier: GPL-2.0-or-later
import frrtest


class TestAllowasRmap(frrtest.TestMultiOut):
    program = "./test_allowas_rmap"


TestAllowasRmap.okfail(
    "allowas-in-rmap-uaf: UPDATE through allow-own-as-policy does not free the parsed attr's extra"
)
TestAllowasRmap.okfail(
    "allow-own-as-policy: the family of the session is the one it is asked in"
)
