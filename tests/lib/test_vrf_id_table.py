# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestVrfIdTable(frrtest.TestMultiOut):
    program = "./test_vrf_id_table"


TestVrfIdTable.okfail("interface: a held index stays with its interface")
TestVrfIdTable.okfail(
    "interface: the delete of an interface the table refused leaves the table"
)
TestVrfIdTable.okfail("number: a move to a held number leaves it with its VRF")
TestVrfIdTable.okfail("number: the next move leaves the table and is found")
TestVrfIdTable.okfail("number: the delete of a VRF the table refused leaves the table")
TestVrfIdTable.okfail("number: a held number stays with its VRF")
TestVrfIdTable.okfail(
    "number: the delete of a VRF the table never held leaves the table"
)
