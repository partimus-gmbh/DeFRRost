# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraEvpnDevice(frrtest.TestMultiOut):
    program = "./test_zebra_evpn_device"


# the checks of test_zebra_evpn_device.c, in the order it runs them
CASES = [
    "walk: the reachable states stay within the bound",
    "walk: a record exists exactly after an applied NEW and before an applied DELETE",
    "walk: an incarnation is given at a make only and ranks above every referenced one",
    "walk: every step but a make keeps the incarnation of every record",
    "walk: a number is new exactly at a make and an attachment change, resolve and invalidate keep it",
    "walk: a bound incarnation was live at its index when the attachment was bound",
    "walk: after a delete nothing is unseen to its index, lost and bound attachments are kept",
    "walk: nothing is unseen to a live index or to itself, the reverse index is exact",
    "walk: one class per event, the change set is the changed fields, the class its highest flag",
    "walk: a rejected or ignored event changes no record, counter or reverse index",
    "walk: after terminate no record exists, every event is refused, a second terminate changes nothing",
    "walk: an action visits exactly the unseen attachments of its index",
    "walk: made at startup is set at the make only",
    "walk: a make with either counter at its end is exhausted and advances neither",
    "walk: an attachment change at the counter's end is exhausted and leaves the record",
    "walk: a counter's end changes nothing that does not need it",
    "allocator: the last value is INT64_MAX, then the counter refuses and stays",
    "allocator: a make with either counter or both at INT64_MAX is exhausted and advances neither",
    "allocator: the make that takes the last values works, the next is exhausted",
    "allocator: an attachment change at INT64_MAX is exhausted and leaves the record, a rename is not",
    "allocator: NEW, DELETE, NEW gives a greater incarnation",
    "facts: the lower link by namespace, kind and whether the typed data was read",
    "facts: each authoritative NEW replaces every carried fact, made at startup kept",
    "facts: the change set is exactly the changed facts, the class its highest flag",
    "facts: no event but an authoritative NEW changes a carried fact",
    "link facts: each told answer replaces each old one, unknown too",
    "link facts: a changed answer sets its own flag and no other, the class updated",
    "link facts: two facts that change together set exactly their two flags",
    "link facts: the table has every row: 134 single ones and 7609 of pairs",
    "link facts: a change of facts gives no number and touches no other record",
    "link facts: another family and a queued update change none of them",
    "link facts: a NEW that says none of them makes all unknown, beside a higher class",
    "link facts: an exhausted NEW leaves every fact",
    "sequence: a port unseen to a master deleted unknown stays lost at the make, its own NEW binds",
    "sequence: an unseen port that moves or detaches is not bound by its old master's make",
    "sequence: a bound port keeps its master's ended incarnation until its own NEW",
    "sequence: a move between two masters of an unknown kind is an attachment change",
    "sequence: rename, kind and master change at once set every flag, the class the highest",
    "sequence: every other family and every queued update is ignored and changes nothing",
    "sequence: index 0 or below, a negative master and self-master are invalid and change nothing",
    "sequence: terminate clears the table once, every event after it is refused",
    "sequence: a dump NEW then an identical live NEW is unchanged, made at startup stays",
]

for case in CASES:
    TestZebraEvpnDevice.okfail(case)
