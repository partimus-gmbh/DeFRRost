// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * EVPN of a model bgpd, see bgp_model_evpn.h. The predicates of the drops
 * (no object is declared), the end of an object's replay, and the hidden
 * replay command.
 */

#include <zebra.h>

#include "command.h"
#include "log.h"
#include "vrf.h"
#include "vxlan.h"
#include "zclient.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_debug.h"
#include "bgpd/bgp_zebra.h"
#include "bgpd/bgp_model_evpn.h"

bool bgp_model_evpn_vni_declared(vni_t vni)
{
	/* the L2VNI objects of the bridge domains are not built: none is declared */
	return false;
}

bool bgp_model_evpn_ipvrf_declared(vrf_id_t vrf_id)
{
	/* the IP-VRF objects of l3vpn/domain/evpn are not built: none is declared */
	return false;
}

void bgp_model_evpn_replay_done(uint8_t scope, vni_t vni)
{
	/* the objects, which hold a "replay pending", are not built */
	if (BGP_DEBUG(zebra, ZEBRA))
		zlog_debug("EVPN replay of %s VNI %u done",
			   scope == ZAPI_EVPN_REPLAY_IPVRF ? "IP-VRF" : "L2VNI", vni);
}

/*
 * A test hook: ask zebra for a replay, as bgpd does for an object a commit
 * declares. Its answer shows in zebra's client counters
 * (show zebra client json) and in zebra's debug log.
 */
DEFUN_HIDDEN (test_bgp_evpn_zebra_replay,
	      test_bgp_evpn_zebra_replay_cmd,
	      "test bgp evpn zebra-replay <all|vni (1-16777215)|vrf NAME>",
	      "Test\n"
	      BGP_STR
	      "EVPN\n"
	      "Ask zebra to replay its EVPN state\n"
	      "Everything\n"
	      "One L2VNI\n"
	      "VNI number\n"
	      "One IP-VRF\n"
	      "VRF name\n")
{
	/* test bgp evpn zebra-replay WHAT [VALUE]: the keyword is argv[4] */
	const char *what = argv[4]->text;

	if (strmatch(what, "vni"))
		bgp_zebra_evpn_replay_request(ZAPI_EVPN_REPLAY_L2VNI,
					      strtoul(argv[5]->arg, NULL, 10), NULL);
	else if (strmatch(what, "vrf"))
		bgp_zebra_evpn_replay_request(ZAPI_EVPN_REPLAY_IPVRF, 0, argv[5]->arg);
	else
		bgp_zebra_evpn_replay_request(ZAPI_EVPN_REPLAY_ALL, 0, NULL);
	return CMD_SUCCESS;
}

void bgp_model_evpn_vty_init(void)
{
	install_element(ENABLE_NODE, &test_bgp_evpn_zebra_replay_cmd);
}
