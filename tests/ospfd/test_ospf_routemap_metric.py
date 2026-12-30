# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestOspfRoutemapMetric(frrtest.TestMultiOut):
    program = "./test_ospf_routemap_metric"


TestOspfRoutemapMetric.okfail("a raised maximum frees the metric")
TestOspfRoutemapMetric.okfail("a lowered minimum frees the metric")
TestOspfRoutemapMetric.okfail("a raised maximum beside a minimum frees the metric")
TestOspfRoutemapMetric.okfail("a lowered minimum beside a maximum frees the metric")
TestOspfRoutemapMetric.okfail("a raised maximum frees a relative metric")
TestOspfRoutemapMetric.okfail("the maximum cuts the metric of its entry")
TestOspfRoutemapMetric.okfail("the minimum lifts the metric of its entry")
TestOspfRoutemapMetric.okfail("a maximum alone cuts the metric it finds")
TestOspfRoutemapMetric.okfail("a minimum alone lifts the metric it finds")
TestOspfRoutemapMetric.okfail("a maximum holds for the metric of a later entry")
TestOspfRoutemapMetric.okfail("a minimum holds for the metric of a later entry")
TestOspfRoutemapMetric.okfail("a minimum above the maximum wins, with a metric")
TestOspfRoutemapMetric.okfail("a minimum above the maximum wins, without a metric")
TestOspfRoutemapMetric.okfail(
    "a maximum alone above the metric of the redistribution cuts nothing"
)
TestOspfRoutemapMetric.okfail("a maximum alone cuts the metric of the redistribution")
TestOspfRoutemapMetric.okfail(
    "a minimum alone below the metric of the redistribution lifts nothing"
)
TestOspfRoutemapMetric.okfail("a minimum alone lifts the metric of the redistribution")
TestOspfRoutemapMetric.okfail("a maximum below an earlier minimum holds")
TestOspfRoutemapMetric.okfail("a minimum above an earlier maximum holds")
TestOspfRoutemapMetric.okfail(
    "the values that each rule takes are those of the list, and the table says so"
)
TestOspfRoutemapMetric.exit_cleanly()
