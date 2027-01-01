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
    "next hop: it has its own identity, a target or both",
    "next hop: what is read is what was said",
    "next hop: a message that ends in it is refused",
    "next hop: neither of EVPN nor with a name, it is read",
    "next hop: of EVPN and without a name, it is read",
    "next hop: with a name and not of EVPN, it is read",
    "next hop: of EVPN and with a name, it is read",
    "word of a segment: what is read is what was said",
    "word of a segment: a message that ends in it is refused",
    "word of a segment: it is no longer than its bound",
    "word of a segment: one that names nobody is refused",
    "word of a segment: closed nodes beside a first name are refused",
    "word of a segment: a flag that is none is refused",
    "EVI of a segment: it is whole or none",
    "EVI of a segment: no number, no such VLAN, no such word before it",
    "EVI of a segment: it ends closed only if zebra says so",
    "word for an EVI: it is whole or none",
    "word for an EVI: no number, no such word, the name of an L3VNI",
    "word for an EVI: ZAPI_EVPN_ES_ROLE_MAX octets are enough",
    "an EVI that is closed: it is whole or none, and fits",
    "an EVI that is closed: no number, no word, the name of an L3VNI",
    "words for EVIs: what is in front of them is whole or none",
    "the heartbeat of the open ports: it is whole or none",
    "the heartbeat of the open ports: no such count, no such time",
    "place of an address: two are the same exactly if they say the same",
    "place of an address: it is whole or none",
    "place of an address: without a bridge domain it has one octet",
    "place of an address: no such kind, the name of an L3VNI",
    "what an L3VNI has: it is whole or none",
    "what an L3VNI has: two are the same exactly if they say the same",
    "what an L3VNI has: no such address, no such shared MAC, no MAC of a group",
    "what an L3VNI has: ZAPI_EVPN_L3_SAID_MAX octets are enough",
    "what is said of a bridge domain: it is whole or none",
    "what is said of a bridge domain: two are the same exactly if they say the same",
    "what is said of a bridge domain: no such word, one that does not fit the name",
    "word for a port: it is whole or none",
    "word for a port: no number, no such word, a member twice",
    "first routes: one octet with one of the words, or none",
):
    TestZapiEvpn.okfail(line)
TestZapiEvpn.exit_cleanly()
