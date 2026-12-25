# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraRouteChoice(frrtest.TestMultiOut):
    program = "./test_zebra_route_choice"


# the cases of test_zebra_route_choice.c, in the order it runs them
OBJECTS_ONLY = (
    "the device of its group moves to its VRF, up all the time",
    "the device of its group moves to its VRF, down and up",
    "objects of another program, the link flaps",
    "a group replaced before the answer",
    "a group replaced after a refusal",
    "a group replaced, its new member lost",
    "a group's members for who tracks its route",
    "a refused group for who tracks its route",
    "a refused replacement, and the route that was kept goes",
)
for mode in (
    "IPv4, objects",
    "IPv6, objects",
    "IPv4, next hops in the routes",
    "IPv6, next hops in the routes",
):
    for case in (
        "denied in a group, back comes an address",
        "denied alone, back comes an address",
        "denied in a group, back comes a route on link",
        "denied alone, back comes a route on link",
        "denied in a group, back comes the link",
        "denied alone, back comes the link",
        "permitted in a group, the link flaps",
        "permitted alone, the link flaps",
        "permitted, sent while the link is down",
        "denied, sent while the link is down",
        "denied while the link is down",
        "denied on a device without a carrier",
        "sent again while the link is down",
        "by the gateways alone, the link flaps",
        "by the gateways alone, sent while the link is down",
        "by the gateways alone, sent again while the link is down",
        "sent again while the link is down, now one is denied",
        "sent again, now one is denied",
        "sent again without the one whose link is down",
        "sent again without the denied one",
        "for the gateway's own subnet, another link flaps",
        "the gateway's own subnet goes, it is on link over a device that comes",
        "the gateway's own subnet goes, it is in a wider subnet of a device that comes",
        "the gateway's own subnet goes, it is in a wider subnet that is added to its own device",
        "the gateway's own subnet goes, it is nowhere else",
        "its device is new, up already",
        "its device is new and configured, up already",
        "its device is new, up already, then another link flaps",
        "its device is new and configured, up already, then another link flaps",
        "its device is new, up already, then it gets an address",
        "its device is new and configured, up already, then it gets an address",
        "its device is new, down, then its link comes",
        "its device is new and configured, down, then its link comes",
        "its device moves to its VRF, up all the time",
        "its device moves to its VRF, down and up",
        "its device moves to its VRF and is down there",
        "its device is new and held protodown",
        "its device is held protodown and gets an address",
        "many devices are new, one walk",
        "lost in the kernel, then a better one",
        "lost in the kernel, then one for the FIB and a better one",
        "lost in the kernel, then a better one and one for the FIB",
        "lost in the kernel, then both at once",
        "the one for the FIB lost, then another one for it",
        "the one for the FIB lost, then it goes",
        "the map changes while a kernel's route waits",
        "the map changes while a static route waits",
        "lost in the kernel while a new one waits",
        "a refused replacement for who tracks it",
        "a source of a gateway for who tracks it",
        "a source of a gateway, echoed by the kernel",
        "a source of a gateway, copied by an imported table",
    ) + (OBJECTS_ONLY if "objects" in mode else ()):
        TestZebraRouteChoice.okfail("%s: %s" % (mode, case))

for case in (
    "the kernel's own: by one device",
    "the kernel's own: by two devices",
    "the kernel's own: by one device, with a configured address",
    "the kernel's own: by two devices, with configured addresses",
    "every pair of entries: an answer has a prefix looked at only for a change",
    "every pair of entries: the prefix is looked at when another entry is to take over",
    "every pair of entries: refused again and again it comes to an end",
    "long lived: 2^31 numbers later",
    "long lived: 2^32 numbers later",
):
    TestZebraRouteChoice.okfail(case)

TestZebraRouteChoice.exit_cleanly()
