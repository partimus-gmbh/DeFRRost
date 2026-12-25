# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import fuzzreplay


def test_replay():
    fuzzreplay.replay(__file__)
