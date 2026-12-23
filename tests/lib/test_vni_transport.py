# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestVniTransport(frrtest.TestMultiOut):
    program = "./test_vni_transport"


TestVniTransport.okfail("document: vni, vxlan")
TestVniTransport.okfail("document: vni, no transport")
TestVniTransport.okfail("document: vni, no such domain")
TestVniTransport.okfail("document: no vni, vxlan")
TestVniTransport.okfail("document: no vni, no transport")
TestVniTransport.okfail("document: no vni, no such domain")
TestVniTransport.okfail("document: l3vni, vxlan")
TestVniTransport.okfail("document: l3vni, no transport")
TestVniTransport.okfail("document: l3vni, no such domain")
TestVniTransport.okfail("document: no l3vni, vxlan")
TestVniTransport.okfail("document: no l3vni, no transport")
TestVniTransport.okfail("document: no l3vni, no such domain")
TestVniTransport.okfail("edit: the domain goes")
TestVniTransport.okfail("edit: the transport goes")
TestVniTransport.okfail("edit: the kind of the transport goes")
TestVniTransport.okfail("edit: the domain goes with its entries")
TestVniTransport.okfail("edit: the domain is made again")
TestVniTransport.okfail("edit: the domain is made again without a transport")
TestVniTransport.okfail("edit: the transport is made again")
TestVniTransport.okfail("edit: an entry comes before its domain")
TestVniTransport.okfail("edit: an entry comes with a domain without a transport")
TestVniTransport.okfail("cost: the condition of a vni")
TestVniTransport.okfail("cost: the condition of an l3vni")
TestVniTransport.okfail("cost: the validation of all vnis")
