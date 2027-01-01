# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2027 Robin Christ for partimus GmbH
#
import frrtest


class TestZclientSyncWant(frrtest.TestMultiOut):
    program = "./test_zclient_sync_want"


TestZclientSyncWant.okfail(
    "both sessions are there, or none, as soon as a label is wanted"
)
TestZclientSyncWant.okfail("an answer that can not be read ends the sessions")
