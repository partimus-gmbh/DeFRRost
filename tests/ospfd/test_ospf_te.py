# SPDX-License-Identifier: GPL-2.0-or-later
import frrtest


class TestOspfTe(frrtest.TestMultiOut):
    program = "./test_ospf_te"


TestOspfTe.okfail("area router LSA from 10.0.0.1 updates the TED")
TestOspfTe.okfail("area RI LSA from 10.0.0.1 updates the TED")
TestOspfTe.okfail("area Ext-Prefix LSA from 10.0.0.1 updates the TED")
TestOspfTe.okfail("area Ext-Link LSA from 10.0.0.1 sets the Adj-SID")
TestOspfTe.okfail("ls_subnet_add() from 10.0.0.1 adds the subnet and its vertex")
TestOspfTe.okfail("AS-scope RI LSA with only a capabilities TLV is ignored")
TestOspfTe.okfail("AS-scope RI LSA with SR-Algorithm is ignored")
TestOspfTe.okfail("AS-scope Ext-Prefix LSA is ignored")
TestOspfTe.okfail("AS-scope Ext-Link LSA is ignored")
TestOspfTe.okfail("router LSA from 0.0.0.0 is rejected")
TestOspfTe.okfail("area RI LSA from 0.0.0.0 is rejected")
TestOspfTe.okfail("area Ext-Prefix LSA from 0.0.0.0 is rejected")
TestOspfTe.okfail("ls_subnet_add() from 0.0.0.0 returns NULL")
TestOspfTe.okfail("area Ext-Prefix LSA too short for its prefix is rejected")
TestOspfTe.okfail("AS-scope RI LSA with header only is rejected, no vertex")
TestOspfTe.okfail("Inter-AS LSA without a Remote ASBR ID adds no remote vertex")
TestOspfTe.okfail("AS-scope RI LSA from an area router leaves its vertex unchanged")
TestOspfTe.okfail("deleting an AS-scope RI LSA keeps area SR information")
TestOspfTe.okfail("deleting an AS-scope Ext-Prefix LSA keeps the area prefix SID")
TestOspfTe.okfail("deleting an AS-scope Ext-Link LSA keeps the area Adj-SID")
TestOspfTe.okfail("deleting an area Ext-Link LSA clears its Adj-SID")
TestOspfTe.okfail("deleting an unknown AS-scope RI LSA is rejected")
TestOspfTe.okfail("deleting an unknown area RI LSA is rejected")
TestOspfTe.okfail("Ext-Prefix LSA of a prefix length 32 updates the TED")
TestOspfTe.okfail("Ext-Prefix LSA of a prefix length 33 is rejected")
TestOspfTe.okfail("Ext-Prefix LSA of a prefix length 255 is rejected")
TestOspfTe.okfail(
    "deleting an Ext-Prefix LSA of a prefix length 255 keeps the area prefix SID"
)
TestOspfTe.okfail("Ext-Prefix TLV longer than its LSA adds no subnet")
TestOspfTe.okfail("Inter-AS LSA with a Remote ASBR ID adds both ASBRs")
TestOspfTe.okfail(
    "Inter-AS LSA whose Remote ASBR ID is its own router adds no remote vertex"
)
TestOspfTe.okfail(
    "deleting an Inter-AS LSA whose Remote ASBR ID is its own router keeps the ASBR"
)
TestOspfTe.okfail(
    "deleting an Inter-AS LSA whose remote interface is its own keeps the ASBR"
)
TestOspfTe.okfail(
    "deleting an Inter-AS LSA with a Remote ASBR ID removes the remote ASBR"
)
TestOspfTe.okfail(
    "deleting an Inter-AS LSA behind a Router Address TLV removes its subnet"
)
TestOspfTe.okfail(
    "deleting an Inter-AS LSA with the local address last removes its subnet"
)
TestOspfTe.okfail("deleting a TE LSA with header only is rejected")
TestOspfTe.okfail("deleting a TE LSA with a Router Address TLV alone changes nothing")
TestOspfTe.okfail(
    "deleting a TE LSA with a Router Address TLV longer than it is rejected"
)
TestOspfTe.okfail("deleting a TE LSA with a Link TLV longer than it changes nothing")
TestOspfTe.okfail("withdrawing a TE LSA keeps the edge of a Router LSA and an Adj-SID")
TestOspfTe.okfail("withdrawing a TE LSA keeps the edge of an Adj-SID alone")
TestOspfTe.okfail("withdrawing a TE LSA keeps the edge and the subnet of a Router LSA")
TestOspfTe.okfail("withdrawing a TE LSA keeps the subnet of a stub link")
TestOspfTe.okfail("withdrawing a TE LSA keeps the subnet of a Prefix-SID")
TestOspfTe.okfail("withdrawing a TE LSA alone removes its edge")
TestOspfTe.okfail("the exported deletion of an edge names it")
TestOspfTe.okfail(
    "withdrawing a TE LSA after the link left the Router LSA keeps the Adj-SID alone"
)
TestOspfTe.okfail(
    "a link that leaves the TE LSA first, then the Router LSA, is removed"
)
TestOspfTe.okfail(
    "a link that leaves the Router LSA first, then the TE LSA, is removed"
)
TestOspfTe.okfail("a link whose Adj-SID goes last is removed")
TestOspfTe.okfail("a link that leaves the Router LSA behind its Adj-SID is removed")
TestOspfTe.okfail("a link of the Router LSA alone is removed when it leaves it")
TestOspfTe.okfail("the Router LSA of another area keeps the link")
TestOspfTe.okfail(
    "a link that leaves the Router LSA keeps the edge of its TE LSA alone"
)
TestOspfTe.okfail("withdrawing an Adj-SID keeps the edge of its TE LSA")
TestOspfTe.okfail(
    "withdrawing an Inter-AS link that names itself keeps the router at its other end"
)
TestOspfTe.okfail(
    "withdrawing an Inter-AS link that names no ASBR keeps the router at its other end"
)
TestOspfTe.okfail(
    "withdrawing an Inter-AS link gives a router of the area its own type back"
)
TestOspfTe.okfail(
    "withdrawing an Inter-AS link keeps the subnet of its remote router's own LSA"
)
TestOspfTe.okfail(
    "withdrawing an Inter-AS link keeps a remote router known by Router Information"
)
TestOspfTe.okfail("withdrawing one of two Inter-AS links keeps their remote ASBR")
TestOspfTe.okfail("withdrawing both Inter-AS links removes their remote ASBR")
TestOspfTe.okfail("a Router LSA withdrawn before keeps no remote ASBR")
