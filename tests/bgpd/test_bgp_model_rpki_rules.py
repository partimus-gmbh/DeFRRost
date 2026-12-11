# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpModelRpkiRules(frrtest.TestMultiOut):
    program = "./test_bgp_model_rpki_rules"


CASES = [
    "schema: every node below rpki is a row bgpd applies",
    "tree: every leaf of l3vpn default with a tcp cache",
    "tree: no RPKI",
    "tree: a tcp cache of a tenant by name, an IPv4 source",
    "tree: an IPv6 cache and source",
    "source: IPv6 from an IPv4 host",
    "source: IPv4 from an IPv6 host of a tenant",
    "schema: expire shorter than polling",
    "schema: polling past the default expire",
    "schema: polling past the default expire with its expire",
    "schema: a cache without transport",
    "ssh: every leaf, rtrlib with SSH",
    "ssh: an IPv6 host, rtrlib with SSH",
    "ssh: rtrlib without SSH",
    "tcp: rtrlib without SSH",
    "tcp: rtrlib with SSH",
    "ssh: a host name",
    "ssh: an IPv4 source from an IPv4 host",
    "ssh: an IPv4 source from an IPv6 host",
    "zone: an IPv4 host with a zone, tcp",
    "zone: an IPv4 host with a zone, ssh",
    "zone: an IPv6 host with a zone, tcp",
    "zone: an IPv6 host with a zone, ssh",
    "port: tcp port 0",
    "port: ssh port 0",
    "port: tcp port 0 of a tenant",
    "first: none in a tree without RPKI",
    "first: a timer of a tenant",
    "first: a cache of l3vpn default",
    "of: defaults only write nothing",
    "of: a timer at its default value writes it",
    "of: a cache",
]

for case in CASES:
    TestBgpModelRpkiRules.okfail(case)
