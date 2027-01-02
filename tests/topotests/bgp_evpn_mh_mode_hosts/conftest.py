# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"The modules this suite shares with its two neighbours can be imported."

import os
import sys

CWD = os.path.dirname(os.path.realpath(__file__))
for shared in ("bgp_evpn_es_downstream_bridge", "bgp_evpn_mh_mode"):
    sys.path.append(os.path.join(CWD, "..", shared))
