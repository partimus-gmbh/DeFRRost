# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestIsisTilfaMaxMetric(frrtest.TestMultiOut):
    program = "./test_isis_tilfa_max_metric"


TestIsisTilfaMaxMetric.okfail("metric 1000 to rt3, the link to rt4 fails")
TestIsisTilfaMaxMetric.okfail("maximum metric to rt3, the link to rt4 fails")
TestIsisTilfaMaxMetric.okfail("maximum metric to rt3, the link to rt3 fails")
