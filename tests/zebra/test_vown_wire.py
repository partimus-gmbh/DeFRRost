# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

import frrtest


class TestVownWire(frrtest.TestMultiOut):
    program = "./test_vown_wire"


for case in [
    "a device is closed before anybody runs on it",
    "what the kernel tells of a request is no news: one of each",
    "a master serves: address, entry, filter, and the hold as the last",
    "and that took one request each",
    "a backup is closed",
    "and serves again",
    "a gateway that is removed: goodbye behind the hold, and nothing is left",
    "an address that is not zebra's is let be",
    "an address that is taken off by hand comes back",
    "the gateway's address with another length goes",
    "a filter that is put in by hand goes",
    "a parent that flaps gives a held device its carrier: held again",
    "the other address stays through all of it",
    "and has its device to itself",
    "the answers for a device that is gone arrive all the same",
    "the filter and the entry outlive it, and go",
    "made again with its ifindex: closed, and a new run",
    "a request that hits the next device with the ifindex: closed too",
    "a gateway removed without its device",
    "a second device with the MAC that is down is nobody's",
    "the other one is up now: a new run on it",
    "and the first one is given back",
    "the first one refuses to let go: the other one is closed all the same",
    "and it is given back a while later",
    "a message that crosses the answer: held again",
    "the same with an address",
    "an address that is there already is no refusal",
    "nor is one that is gone already",
    "an address that is refused: closed, and it is shown",
    "and asked for again after a while",
    "then nothing is refused",
    "a filter in the way goes first",
    "a hold that can not be read is no hold",
    "another MAC on the device: its run ends, and what the old MAC had goes",
    "the gateway of that MAC serves on it",
    "a zebra that goes leaves the device as it is",
    "the next one closes it before it has a configuration",
    "and goes on",
    "the gateway was removed meanwhile: nothing is left",
    "another device has the ifindex: it is asked nothing",
    "the hold has the bit that is configured",
    "before the configuration it is the bit of the zebra before",
    "a bit that is configured no longer does not stay",
    "the bridge domain has another VLAN: the entry is there, and no longer here",
    "there and back before the bridge has answered",
    "another VLAN since zebra was away: the entry of before goes",
    "another parent, the same bridge, VLAN and MAC: the entry is the new one's",
    "and stays its own when the old one goes",
    "zebra waits for the hold and the goodbye",
    "and ends behind them",
    "a vrrpd that hangs is not waited for without an end",
    "without a virtual router zebra ends at once",
    "vrrpd goes: closed",
    "a word of a run that is over opens nothing",
    "the next vrrpd has a new run",
    "a master that renews its word goes on",
    "one that hangs is closed before another node takes over",
    "a word waits for vrrpd's session",
    "a run of the zebra before without a file: closed, goodbye",
    "and the gateway has a new run",
    "the filter of a MAC of the operator's has a handle that is written down",
    "and the gateway serves",
    "each device was in the file before the first request about it",
    "no device was open that was not whole",
    "no goodbye went before the hold",
]:
    TestVownWire.okfail(case)

TestVownWire.onesimple("end.")
