# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


# The cases that test_bgp_instance_cli_graceful.c adds to the program, in the
# order the program prints them.
class TestBgpInstanceCliGraceful(frrtest.TestMultiOut):
    program = "./test_bgp_instance_cli"


def case(name, start):
    "One case of the program: its name and what it starts from."
    TestBgpInstanceCliGraceful.okfail("%s, %s" % (name, start))


SHUTDOWN = ["no bgp graceful-shutdown", "bgp graceful-shutdown"]
CLEARS = ["the clears succeed", "the clear of a peer cannot clear inbound"]
ZEBRA = [
    "nothing to tell zebra",
    "a message to zebra after each address family",
    "a message to zebra after each address family fails",
    "the first message to zebra is written down",
]
HAS = ["the instance has it not", "the instance has it"]
PROCESS_HAS = ["the process has it not", "the process has it"]
# None: the case before zebra was told about an instance.
LOOKUP_ZEBRA = [
    None,
    "a message to zebra about the view after each address family",
    "a message to zebra about the view after each address family fails",
    "zebra was told about the instance that EVPN made",
]


def lookup_walk(says, start, both_clears):
    "The cases of one arrangement of the lookup, outside an instance."
    for on in (1, 0):
        for clear in CLEARS:
            if clear == CLEARS[0] and not both_clears:
                continue
            for zebra in LOOKUP_ZEBRA:
                if zebra:
                    name = "%s outside, %s, %s, %s" % (SHUTDOWN[on], says, clear, zebra)
                elif both_clears:
                    name = "%s outside, %s, %s" % (SHUTDOWN[on], says, clear)
                else:
                    name = "%s outside, %s" % (SHUTDOWN[on], says)
                case(name, start)


# Graceful shutdown with an instance that EVPN made, a view behind it,
# the name of another instance, and no default instance.
lookup_walk("an instance that EVPN made", "the lookup by its name finds none", True)
for on in (1, 0):
    for zebra in LOOKUP_ZEBRA[:3]:
        if zebra:
            case(
                "%s in a view, %s" % (SHUTDOWN[on], zebra),
                "the lookup by its name finds it",
            )
        else:
            case("%s in a view" % SHUTDOWN[on], "the lookup by its name finds it")
lookup_walk("an instance that EVPN made", "the lookup by its name finds vrf RED", True)
lookup_walk(
    "no instance is the default one", "the lookup without a name finds none", False
)

# Graceful shutdown with the two instances of the program.
for instance in ["", ", vrf RED"]:
    for line in SHUTDOWN:
        for has in HAS:
            for clear in CLEARS:
                for zebra in ZEBRA:
                    case("%s%s, %s, %s" % (line, instance, has, clear), zebra)
for instance in ["", ", vrf RED"]:
    for line in SHUTDOWN:
        for has in HAS:
            case("%s%s, the process has it" % (line, instance), has)
for line in SHUTDOWN:
    for process in PROCESS_HAS:
        for clear in CLEARS:
            for zebra in ZEBRA:
                case("%s outside, %s, %s" % (line, process, clear), zebra)
for line in SHUTDOWN:
    for which in [
        "the default instance",
        "vrf RED",
        "the default instance and vrf RED",
    ]:
        case("%s outside, the process has it not" % line, "%s has it" % which)

FORMS = [
    "bgp graceful-restart",
    "no bgp graceful-restart",
    "bgp graceful-restart-disable",
    "no bgp graceful-restart-disable",
]
MODES = ["helper", "restarting", "disabled", "no mode"]
TOLD = ["zebra was told nothing", "zebra was told to keep routes"]
SECOND = [
    "the second peer is a helper by its own mode",
    "the second peer restarts by its own mode",
    "the second peer takes the mode of the instance",
]
ANSWERS = [
    "the message is written down",
    "the message succeeds",
    "the message fails",
    "the first message succeeds and the next fails",
    "the second message fails",
    "the first message fails",
]
NOTIFY = ["a peer is not notified", "a peer is notified"]

# The mode in the default instance. Only the removal can send two messages.
for form in FORMS:
    for mode in MODES:
        for told in TOLD:
            for second in SECOND:
                for answer in ANSWERS[:4]:
                    if answer == ANSWERS[3] and form != FORMS[1]:
                        continue
                    for notify in NOTIFY:
                        case(
                            "%s, mode %s, %s, %s, %s"
                            % (form, mode, told, second, answer),
                            notify,
                        )
for form in FORMS:
    for mode in MODES:
        case("%s, mode %s" % (form, mode), "the startup timer runs")

# The mode in the instance of the VRF.
for form in FORMS:
    for mode in MODES:
        for told in TOLD:
            for answer in (ANSWERS[0], ANSWERS[2]):
                for notify in NOTIFY:
                    case(
                        "%s, vrf RED, mode %s, %s, %s" % (form, mode, told, answer),
                        notify,
                    )

PROCESS = [
    "the process has no mode",
    "the process restarts",
    "the process has it disabled",
]
KEEPS = [
    "zebra keeps the routes of vrf RED",
    "zebra keeps the routes of the default instance",
]

# The mode outside an instance.
for form in FORMS:
    for process in PROCESS:
        for mode_default in MODES:
            for mode_vrf in MODES:
                for keeps in KEEPS:
                    for answer in (ANSWERS[0], ANSWERS[2], ANSWERS[4], ANSWERS[5]):
                        case(
                            "%s outside, %s, the default instance in mode %s, "
                            "vrf RED in mode %s, %s"
                            % (form, process, mode_default, mode_vrf, answer),
                            keeps,
                        )
for form in FORMS:
    for process in PROCESS:
        case(
            "%s outside, %s, both instances in the mode of the process"
            % (form, process),
            NOTIFY[0],
        )

RESTART = [
    ("bgp graceful-restart restart-time 200", 120),
    ("bgp graceful-restart restart-time 4095", 200),
    ("bgp graceful-restart restart-time 0", 120),
    ("bgp graceful-restart restart-time 120", 120),
    ("bgp graceful-restart restart-time 200", 200),
    ("no bgp graceful-restart restart-time", 200),
    ("no bgp graceful-restart restart-time 77", 200),
    ("no bgp graceful-restart restart-time", 120),
]
RESTART_PEERS = [
    "the first peer restarts by the mode of the instance and has a session, "
    "the second has both dynamic capabilities",
    "the first peer has both dynamic capabilities, "
    "the second restarts by its own mode and has a session",
    "the first peer does not restart and has a session, "
    "the second restarts and has none",
    "each peer has one dynamic capability, "
    "the first restarts and waits for the confirmation, the second is a helper",
    "graceful restart is disabled for the instance, both peers have a session",
    "both peers restart and have a session",
]

# The restart time.
for line, before in RESTART:
    for peers in RESTART_PEERS:
        for where in [
            "in the default instance",
            "outside, vrf RED has another time",
            "outside, vrf RED and the process have the time",
        ]:
            case("%s from %d, %s" % (line, before, peers), where)
for line, before in RESTART:
    case(line, "in vrf RED")
