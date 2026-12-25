# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
import frrtest


class TestConfigLoad(frrtest.TestMultiOut):
    program = "./test_config_load"


CHECKS = [
    "frames, the receiver as the reference says",
    "frames, a refusal drops the request and leaves the receiver idle",
    "frames, a complete request holds exactly the chunks sent, in the mode begun",
    "frames, only begin, every chunk in order and the submit complete a request",
    "frames, a malformed word refuses, another first word is not the load's",
    "frames, a chunk is taken exactly when its base64 is canonical",
    "frames, an empty request completes with a payload that is no NULL address",
    "frames, a payload over the cap refuses, by chunks or by its length, an empty one completes",
    "frames, the sender's frames read back as the payload sent",
    "payload, accepted exactly as the reference parser accepts",
    "payload, an accepted payload prints back byte for byte",
    "payload, a record refuses a LF, number 0 or another exit text",
    "payload, an empty payload at a NULL address iterates no address",
    "answer, encoded exactly when valid",
    "answer, a valid answer decodes back to itself",
    "answer, a malformed line is no answer, fields in any order are",
]

for check in CHECKS:
    TestConfigLoad.okfail("%s: " % check)
