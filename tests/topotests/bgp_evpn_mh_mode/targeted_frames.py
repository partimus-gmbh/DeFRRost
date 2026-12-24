#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
numbered_frames.py with another target of its kind "unknown" and numbers that
begin behind FIRST:

    targeted_frames.py DIRECTORY-OF-numbered_frames MAC FIRST send ...

A leaf that has the MAC in its FDB forwards the frame as known unicast. With a
FIRST of its own no frame of a run is one of an earlier run.
"""

import sys

sys.path.append(sys.argv.pop(1))

# pylint: disable=C0413
import numbered_frames

if __name__ == "__main__":
    numbered_frames.NOBODY = sys.argv.pop(1)
    first = int(sys.argv.pop(1))
    plain = numbered_frames.frame
    numbered_frames.frame = lambda sender, mac, vlan, kind, number, tagged: plain(
        sender, mac, vlan, kind, first + number, tagged
    )
    sys.exit(numbered_frames.main())
