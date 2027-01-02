# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestEvpnNeighTable(frrtest.TestMultiOut):
    program = "./test_evpn_neigh_table"


CASES = [
    "keys: a group, no address and 169.254.0.1 have no object",
    "keys: each other address has one of its own, a mapped one too",
    "kick: an address without an object gets one for a row of zebra or an empty place",
    "wish: it is read when it is sent, and the object goes behind the row",
    "noted: whether the MAC is refused is asked when the operation is sent",
    "given up: the row goes unless the host is here again",
    "noted: it does not sleep in the start",
    "heard: a host of the kernel makes no object",
    "heard: a row of zebra always has an object",
    "heard: a row that is as wished costs nothing, any other one is sent",
    "heard: what the caller has read is not read again",
    "heard: a host with the MAC that was refused goes again",
    "start: leftovers sleep",
    "start: a route wakes its own address alone",
    "start: the others are looked at behind it",
    "start: a stop takes what sleeps, and nothing comes behind it",
    "refused: the first one is told, each is counted",
    "refused: it is tried again behind the pause",
    "refused: one that cannot be queued is tried again too",
    "svi: a late answer says nothing of the next one with its number",
    "services: only the host that ended in this one loses its row",
    "services: the orders of the events send for the row",
    "services: a number that is always the same, or never, is found",
]

for case in CASES:
    TestEvpnNeighTable.okfail(case)
