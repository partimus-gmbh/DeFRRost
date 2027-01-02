# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"The modules of bgp_evpn_mh_mode and of the ruler can be imported."

import os
import sys

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../bgp_evpn_mh_mode"))
sys.path.append(os.path.join(CWD, "../bgp_evpn_es_downstream_bridge"))
