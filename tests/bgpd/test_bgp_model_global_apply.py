# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpModelGlobalApply(frrtest.TestMultiOut):
    program = "./test_bgp_model_global_apply"


# the cases of test_bgp_model_global_apply.c, in the order it runs them
CASES = [
    "snmp: bgpd starts with the default notifications",
    "flowspec: a tree without the families is taken",
    "flowspec: no family, every interface",
    "flowspec: an interface of IPv4 is taken",
    "flowspec: the interface of IPv4, IPv6 every interface",
    "flowspec: two of IPv4 and one of IPv6",
    "flowspec: one of IPv4 taken out",
    "flowspec: the one of IPv4 replaced",
    "flowspec: the list of IPv4 removed, IPv6 kept",
    "flowspec: the families removed, every interface",
    "flowspec: the instance ends with the tree",
    "flowspec: a cold start equals the live change",
    "resend: the same list sends nothing",
    "resend: a changed list of IPv4 takes its installed entry down and sends both",
    "resend: the entry taken down is no longer installed",
    "resend: each entry sent holds the action once more",
    "resend: the list removed sends the entries for every interface",
    "resend: a list of IPv6 sends the entry of IPv6 alone",
    "mrt: a tree without dumps is taken",
    "mrt: no dump of any kind",
    "mrt: a dump of all messages is taken",
    "mrt: the dump of all messages runs",
    "mrt: its file is open",
    "mrt: another setting leaves the dump",
    "mrt: and does not open its file again",
    "mrt: extended timestamps",
    "mrt: the changed dump opens its file again",
    "mrt: an interval, the updates and the table",
    "mrt: the files of the updates and the table are open",
    "mrt: the dump of all messages removed, the others changed",
    "mrt: the empty tree ends every dump",
    "mrt: a cold start equals the live change",
    "mrt: an interval without a path is refused",
    "mrt: extended timestamps without a path are refused",
    "mrt: a refused tree leaves the dumps",
    "snmp: a tree without snmp is taken",
    "snmp: the defaults, BGP4-MIB and MPLS-L3VPN-STD-MIB",
    "snmp: rfc4273 off",
    "snmp: rfc4273 on",
    "snmp: rfc4382 off",
    "snmp: rfc4382 on",
    "snmp: bgp4-mibv2 on",
    "snmp: bgp4-mibv2 off",
    "snmp: every notification off",
    "snmp: one turned on, one back to its default, one off",
    "snmp: another setting leaves them",
    "snmp: removed, back to the defaults",
    "snmp: the empty tree, the defaults",
    "snmp: a cold start equals the live change",
    "snmp: agentx false is taken without the module",
    "snmp: agentx true is refused without the module",
    "snmp: the refused tree started nothing",
    "snmp: agentx true is taken with the module",
    "snmp: it starts the subagent once",
    "snmp: a second commit does not start it again",
    "snmp: agentx false leaves it on",
    "snmp: true again starts nothing more",
]

for case in CASES:
    TestBgpModelGlobalApply.okfail(case)
