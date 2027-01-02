# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpEvpnNames(frrtest.TestMultiOut):
    program = "./test_bgp_evpn_names"


# The rules, then the planted faults, in the order the program prints them.
for rule in [
    "a binding takes every input that comes",
    "no message changes an instance or object of another name",
    "a tenant with its L3VNI announces the prefix exactly while an object of it has it",
    "an object that is not published has no host",
    "an L3VNI is told behind the end of each subnet that is not announced any more",
    "both daemons come to rest from every state",
    "at rest an object is published exactly if zebra's instance is announced in its tenant",
    "at rest the hosts are those of zebra's instance",
    "at rest the subnets are those of zebra's instance",
    "at rest a tenant announces the prefix exactly if a bridge domain of it does",
    "at rest no request is open",
]:
    TestBgpEvpnNames.okfail("names, %s" % rule)
for fault in [
    "the domain is not compared",
    "the entry is not compared",
    "the tenant is not compared",
    "the VNI is not compared",
    "a request for an instance that is not there gets no DONE",
    "a new object asks for nothing",
    "a subnet hangs on the BGP instance",
    "a subnet goes with the publication of its bridge domain",
    "zebra tells the delete of the last producer alone",
    "a replay brings no subnet while the device is down",
    "the VRF of a subnet's header is asked for",
    "the walk of a tenant leaves out what is not published",
    "the sweep of the subnets leaves out what is not published",
    "a bridge domain that ends counts as another producer",
    "a subnet switched off ends behind the L3VNIs that start",
]:
    TestBgpEvpnNames.okfail("names, planted, %s" % fault)
TestBgpEvpnNames.exit_cleanly()
