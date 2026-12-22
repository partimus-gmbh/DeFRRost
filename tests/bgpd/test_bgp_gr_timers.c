// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The timers of graceful restart and the end of what they work on, in a
 * model bgpd (test_bgp_model_process.h) whose instance and listen range
 * are made and ended by commits.
 *
 * Each timer of struct graceful_restart_info has an allocated argument
 * that points to the instance. A case arms one of them, ends the instance
 * with the commit of the empty tree and looks at the memory of the
 * instance, which it holds: no timer is left, and no argument.
 */

#include <zebra.h>

#include "frrevent.h"
#include "memory.h"
#include "sockunion.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_fsm.h"

#include "tests/bgpd/test_bgp_model_process.h"

#define BGP_OF_VRF(body)                                                                          \
	"\"frr-vrf:vrf\":[{\"name\":\"default\",\"type\":\"shared\",\"frr-bgp:bgp\":{"            \
	"\"autonomous-system\":65001" body "}}]}"
#define BGP(body) "{" BGP_OF_VRF(body)

static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* The default instance, made by the commit of json. */
static struct bgp *made(const char *json)
{
	struct bgp *bgp;

	if (!model_committed(json)) {
		printf("refused: %s\n", model_refusal());
		exit(1);
	}
	bgp = bgp_get_default();
	if (!bgp) {
		printf("no default instance\n");
		exit(1);
	}
	return bgp;
}

static void no_expiry(struct event *event)
{
}

/* A timer of the restart info with its argument, as bgpd arms it. */
static void arm(struct bgp *bgp, struct event **timer)
{
	struct afi_safi_info *info = XCALLOC(MTYPE_TMP, sizeof(*info));

	info->afi = AFI_IP;
	info->safi = SAFI_UNICAST;
	info->bgp = bgp;
	event_add_timer(bm->master, no_expiry, info, 3600, timer);
}

enum armed { SELECT_DEFERRAL, SELECT_DEFERRAL_TIER2, ROUTE_SELECT };

static void instance_end_case(const char *name, enum armed which)
{
	struct bgp *bgp = made(BGP(""));
	struct graceful_restart_info *gr_info = &bgp->gr_info[AFI_IP][SAFI_UNICAST];
	size_t args = mtype_stats_alloc(MTYPE_TMP);
	char line[128];
	bool gone;

	switch (which) {
	case SELECT_DEFERRAL:
		arm(bgp, &gr_info->t_select_deferral);
		break;
	case SELECT_DEFERRAL_TIER2:
		bgp_start_tier2_deferral_timer(bgp, AFI_IP, SAFI_UNICAST);
		break;
	case ROUTE_SELECT:
		arm(bgp, &gr_info->t_route_select);
		break;
	}
	snprintfrr(line, sizeof(line), "%s: armed", name);
	check(line, mtype_stats_alloc(MTYPE_TMP) == args + 1);

	bgp_lock(bgp);
	if (!model_committed(NULL))
		exit(1);
	gone = !gr_info->t_select_deferral && !gr_info->t_select_deferral_tier2 &&
	       !gr_info->t_route_select;
	snprintfrr(line, sizeof(line), "%s: not scheduled after the end of the instance", name);
	check(line, gone);
	snprintfrr(line, sizeof(line), "%s: its argument is freed", name);
	check(line, mtype_stats_alloc(MTYPE_TMP) == args);

	/* what is left would run on the freed instance: end here */
	if (!gone)
		exit(1);
	bgp_unlock(bgp);
}

/* The end of a view leaves the timers of the default instance alone. */
static void other_instance_case(void)
{
	struct bgp *bgp = made(
		"{\"frr-bgp:bgp\":{\"view\":[{\"name\":\"V\",\"autonomous-system\":65002}]}," BGP_OF_VRF(
			""));
	struct bgp *view = bgp_lookup_by_name("V");
	struct graceful_restart_info *gr_info = &bgp->gr_info[AFI_IP][SAFI_UNICAST];

	if (!view) {
		printf("no view\n");
		exit(1);
	}
	bgp_start_tier2_deferral_timer(bgp, AFI_IP, SAFI_UNICAST);
	bgp_start_tier2_deferral_timer(view, AFI_IP, SAFI_UNICAST);
	if (!model_committed(BGP("")))
		exit(1);
	check("two instances: the end of the other one leaves the timer",
	      !bgp_lookup_by_name("V") && bgp_get_default() == bgp &&
		      event_is_scheduled(gr_info->t_select_deferral_tier2));
	if (!model_committed(NULL))
		exit(1);
}

int main(void)
{
	model_process_startup();

	instance_end_case("selection deferral timer", SELECT_DEFERRAL);
	instance_end_case("route selection timer", ROUTE_SELECT);
	instance_end_case("tier-2 selection deferral timer", SELECT_DEFERRAL_TIER2);
	other_instance_case();

	model_process_shutdown();
	return failed;
}
