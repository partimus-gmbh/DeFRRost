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
 *
 * A neighbor whose session ends while it can restart waits for its restart
 * timer, and for the long-lived stale timer of a family that has one. The
 * end of the wait takes a neighbor of a listen range away. It has no route
 * here, so nothing but the timer's own code can still refer to it: a use
 * after the delete is a use of freed memory (AddressSanitizer).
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

static void turn_over(struct event *event)
{
	*(bool *)EVENT_ARG(event) = true;
}

/* Runs what is due in the next msec. */
static void run_for(long msec)
{
	struct event *t = NULL, event;
	bool over = false;

	event_add_timer_msec(bm->master, turn_over, &over, msec, &t);
	while (!over && event_fetch(bm->master, &event))
		event_call(&event);
}

/* The session of peer ends as one that can restart, with a restart time of 0. */
static void session_ends_with_restart(struct peer *peer, uint32_t llgr_stale_time)
{
	peer->connection->status = Established;
	SET_FLAG(peer->sflags, PEER_STATUS_NSF_MODE);
	SET_FLAG(peer->sflags, PEER_STATUS_NSF_WAIT);
	peer->nsf[AFI_IP][SAFI_UNICAST] = 1;
	peer->llgr[AFI_IP][SAFI_UNICAST].stale_time = llgr_stale_time;
	peer->v_gr_restart = 0;
	bgp_stop(peer->connection);
}

static void restart_expiry_case(bool dynamic, uint32_t llgr_stale_time)
{
	struct bgp *bgp =
		made(BGP(",\"group\":[{\"name\":\"PG\",\"remote-as\":65002}],"
			 "\"neighbor\":[{\"address\":\"198.51.100.9\",\"remote-as\":65002}],"
			 "\"dynamic-neighbors\":{\"range\":["
			 "{\"prefix\":\"192.0.2.0/24\",\"group\":\"PG\"}]}"));
	const char *who = dynamic ? "neighbor of a range" : "configured neighbor";
	const char *how = llgr_stale_time ? "long-lived stale timer" : "restart timer";
	union sockunion su;
	struct peer *peer;
	char line[128];

	if (str2sockunion(dynamic ? "192.0.2.9" : "198.51.100.9", &su) < 0)
		exit(1);
	peer = dynamic ? peer_lookup_dynamic_shared(bgp, &su) : peer_lookup(bgp, &su);
	if (!peer) {
		printf("no %s\n", who);
		exit(1);
	}

	session_ends_with_restart(peer, llgr_stale_time);
	snprintfrr(line, sizeof(line), "%s, %s: waits", who, how);
	check(line,
	      peer_lookup(bgp, &su) == peer && event_is_scheduled(peer->connection->t_gr_restart));

	run_for(llgr_stale_time * 1000 + 100);
	if (dynamic) {
		snprintfrr(line, sizeof(line), "%s, %s: goes with the end of the wait", who, how);
		check(line, !peer_lookup(bgp, &su));
	} else {
		snprintfrr(line, sizeof(line), "%s, %s: stays, and waits no more", who, how);
		check(line, peer_lookup(bgp, &su) == peer &&
				    !CHECK_FLAG(peer->sflags, PEER_STATUS_NSF_WAIT) &&
				    !event_is_scheduled(peer->connection->t_gr_stale));
	}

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
	restart_expiry_case(false, 0);
	restart_expiry_case(false, 1);
	restart_expiry_case(true, 0);
	restart_expiry_case(true, 1);

	model_process_shutdown();
	return failed;
}
