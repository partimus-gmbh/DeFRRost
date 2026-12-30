# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
import frrtest


class TestVtyshLoad(frrtest.TestMultiOut):
    program = "./test_vtysh_load"


CHECKS = [
    "exit, 0, 2, 1 and 3 as the table says",
    "exit, only busy is sent again, an unknown outcome never",
    "exit, busy is retried 600 times every 100 ms, then 1",
    "result, the answer's kind, unknown when none parses, nothing unsubmitted",
    "run, the frames are begin, each chunk in order, submit, and submit again only after busy",
    "run, a refused capture or one over the cap writes the begin alone, never a chunk or a submit",
    "run, every request ends by closing mgmtd's connection once, after its last frame, before the lines and the exit",
    "run, a begin or chunk mgmtd did not take, refused, answered, not written or gone, is followed by the close",
    "run, the other daemons' lines come once, after the request's end, and only with another half",
    "run, only a busy answer is sent again, after a wait, an unknown outcome never",
    "run, the first busy answer is shown at its wait, no other one",
    "run, the exit is the request's when it is not 0, else the other half's",
    "run, an event the run does not wait for changes nothing",
    "run, every run that does not loop on busy or chunks ends within the depth",
    "run, every state meets every event",
    "run, the exit of every pair of the two halves",
    "run, a refused capture is begun and closed, never submitted, its exit 1 or the read's",
    "frame, a frame not written whole is unsent, a status other than success without an answer line refuses it, only a whole write whose answer broke off is gone",
    "capture, a capture not refused is a well formed payload",
    "capture, its lines are mgmtd's lines in file order with their numbers",
    "capture, an exit carries the last line before the one that made it, at the end the last line",
    "capture, replayed by the registered parents, every line comes in its match node and the end in CONFIG_NODE",
    "capture, a line whose node or text is refused refuses the capture for good",
    "capture, the section is the last record, its bytes as given",
    "capture, a vni after a vrf and another daemon's node",
    "capture, a line not the last read, a line after the end, a section before it or on a read line refuse",
    "reader, the payload is mgmtd's lines alone, each without the LF it was read with",
    "reader, replayed, each of mgmtd's lines comes in its match node, then mgmtd is in vtysh's node after it, at the end in CONFIG_NODE",
    "reader, an unmatched line, a line whose handler failed, a line that cannot be captured or a read that stopped early refuses for good",
    "reader, the divider goes in without its LF, the section's bytes as given",
    "reader, a capture is complete only once its end was taken and nothing refused it",
    "input, one that holds a NUL byte is not loaded, any other is",
    "input, one with an old policy is loaded as long as none is refused",
    "input, one with an old policy goes to nobody, and why is said",
    "preliminary, without a stop: enable, the await marker, configure, the start marker, the lines, a dry run without the markers",
    "preliminary, after a stop at any command, enable included, nothing more is written: no marker, no configure, no line",
    "preliminary, a configure not taken begins nothing",
    "preliminary, the lines and a load not begun are ends, every run gets to one",
]

for check in CHECKS:
    TestVtyshLoad.okfail("%s: " % check)
