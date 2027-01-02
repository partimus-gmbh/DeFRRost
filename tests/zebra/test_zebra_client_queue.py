# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraClientQueue(frrtest.TestMultiOut):
    program = "./test_zebra_client_queue"


# the cases of test_zebra_client_queue.c, in the order it runs them
CASES = [
    "a client in front of a full queue is not looked at again and again",
    "neither are two clients in front of a full queue",
    "room for one message costs one call for it",
    "clients that wait take turns",
    "clients that wait for a batch each take turns",
    "a client that comes later does not pass one that waits",
    "a message that queues nothing waits for no room and no other client",
    "it waits behind a message of its own client that does",
    "the line stays as it is for those that need room",
    "what waited behind it comes with it, in the turn of its client",
    "a client takes turns with others when it queues nothing",
    "a flush of the queue lets the waiting clients go on",
    "the end of a session that filled the queue lets the next client go on",
    "a client that goes when it is its turn leaves it to the next",
    "the others keep their place when a waiting client goes",
    "messages that queue nothing all go on with the first room",
    "a higher limit lets the first client go on at once",
    "a limit above all that waits lets every client go on",
    "the queue waits while the dataplane is full",
    "the queue goes on when the dataplane hands back work",
    "the queue gets its turn between one result of the dataplane and the next",
    "a plugged queue stays plugged",
    "the queue waits while too much of the dataplane's work waits for zebra",
    "the queue goes on when zebra has taken it",
    "every order of four steps on two clients",
    "every order of three steps on three clients",
]

for case in CASES:
    TestZebraClientQueue.okfail(case)
