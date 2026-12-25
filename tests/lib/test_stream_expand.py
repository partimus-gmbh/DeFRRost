# SPDX-License-Identifier: GPL-2.0-or-later
import frrtest


class TestStreamExpand(frrtest.TestMultiOut):
    program = "./test_stream_expand"


TestStreamExpand.okfail("stream_put-expand-empty")
TestStreamExpand.okfail("stream_put-null-expand-empty")
TestStreamExpand.okfail("stream_put-expand-partial")
TestStreamExpand.okfail("stream_put-expand-full")
TestStreamExpand.okfail("stream_write-expand-empty")
TestStreamExpand.okfail("stream_write-expand-full")
TestStreamExpand.okfail("stream_put_ipv4-expand-full")
TestStreamExpand.okfail("stream_bound-fixed-all-written")
TestStreamExpand.okfail("stream_bound-fixed-taken-back")
TestStreamExpand.okfail("stream_bound-fixed-goes-on")
TestStreamExpand.okfail("stream_bound-expand-to-the-bound")
TestStreamExpand.okfail("stream_bound-expand-past-the-bound")
TestStreamExpand.okfail("stream_bound-given-up")
