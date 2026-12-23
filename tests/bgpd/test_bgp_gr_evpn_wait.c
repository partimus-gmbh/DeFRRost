// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The graceful restart of bgpd with tables that hold imports of EVPN
 * routes (bgpd/bgp_route.c): a unicast table of an instance with an L3VNI
 * is complete, and its deferred paths are selected, only once the EVPN
 * wait of the EVPN instance has ended. The instances are made by hand
 * (the default instance is the EVPN instance and has an L3VNI of its own,
 * RED has an L3VNI, BLUE has none) without a zebra connection: what bgpd
 * would tell zebra shows in the tables' graceful restart state, where
 * route_sync_tier2 is set when the table's route update complete goes out.
 *
 * An open wait ends by the End-of-RIB of the neighbors or by its timer. A
 * route that goes, or that the kernel got, is no end of it: it must leave
 * the timer alone, for with no End-of-RIB to come nothing else ends the wait.
 *
 * A tenant can lose its L3VNI while it waits. It holds no imports then, but
 * its tables waited: the end of the EVPN wait completes them all the same.
 */

#include <zebra.h>

#include "frrevent.h"
#include "linklist.h"
#include "memory.h"
#include "printfrr.h"
#include "privs.h"
#include "qobj.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_fsm.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_table.h"
#include "bgpd/bgp_vty.h"

/* bgpd's privileges are defined in bgp_main.c, which a test program does not link */
struct zebra_privs_t bgpd_privs = {};
struct event_loop *master;

#define RED_L3VNI 4001

static struct bgp_master test_bm;
static struct bgp evpn, red, blue;

static int failed;
static const char *case_name;
static int case_bad;

static void begin(const char *name)
{
	case_name = name;
	case_bad = 0;
}

static void due(const char *what, bool got, bool want)
{
	if (got == want)
		return;
	printf("gr evpn wait, %s: %s is %s, not %s\n", case_name, what, got ? "true" : "false",
	       want ? "true" : "false");
	case_bad = 1;
}

static void end(void)
{
	printf("gr evpn wait, %s: %s\n", case_name, case_bad ? "failed" : "OK");
	if (case_bad)
		failed = 1;
}

static void instance(struct bgp *bgp, const char *name, enum bgp_instance_type type,
		     vrf_id_t vrf_id, vni_t l3vni)
{
	afi_t afi;
	safi_t safi;

	memset(bgp, 0, sizeof(*bgp));
	bgp->name_pretty = XSTRDUP(MTYPE_TMP, name);
	bgp->inst_type = type;
	bgp->vrf_id = vrf_id;
	bgp->l3vni = l3vni;
	bgp->peer = list_new();
	bgp->global_gr_present_state = GLOBAL_GR;
	bgp->select_defer_time = 3600;
	FOREACH_AFI_SAFI_GR (afi, safi)
		bgp->rib[afi][safi] = bgp_table_init(bgp, afi, safi);
	listnode_add(bm->bgp, bgp);
}

/* every instance as a graceful restarter whose waits did not open yet */
static void reset(void)
{
	struct bgp *all[] = { &evpn, &red, &blue };

	for (size_t i = 0; i < array_size(all); i++) {
		afi_t afi;
		safi_t safi;

		FOREACH_AFI_SAFI_GR (afi, safi)
			bgp_gr_info_timers_cancel(&all[i]->gr_info[afi][safi]);
		UNSET_FLAG(all[i]->flags, BGP_FLAG_SUPPRESS_FIB_PENDING);
		memset(all[i]->gr_info, 0, sizeof(all[i]->gr_info));
		all[i]->gr_route_sync_pending = false;
	}
	SET_FLAG(bm->flags, BM_FLAG_GRACEFUL_RESTART);
	UNSET_FLAG(bm->flags, BM_FLAG_GR_COMPLETE | BM_FLAG_CONFIG_LOADED);
	bm->bgp_evpn = &evpn;
	red.l3vni = RED_L3VNI;
}

/* the wait of a table opened and ended by End-of-RIB, its paths selected */
static void wait_done(struct bgp *bgp, afi_t afi, safi_t safi)
{
	struct graceful_restart_info *gr_info = &bgp->gr_info[afi][safi];

	gr_info->af_enabled = true;
	gr_info->select_defer_over = true;
	bgp->gr_route_sync_pending = true;
}

static bool completed(struct bgp *bgp, afi_t afi, safi_t safi)
{
	return bgp->gr_info[afi][safi].route_sync_tier2;
}

/* a destination of a table loses its best path, or the kernel got its route (pending) */
static void route_goes(struct bgp *bgp, afi_t afi, safi_t safi, bool pending)
{
	struct bgp_table *table = bgp_table_init(bgp, afi, safi);
	struct prefix p = { .family = AF_INET, .prefixlen = 32 };
	struct bgp_dest *dest = bgp_node_get(table, &p);

	if (pending) {
		bgp_dest_increment_gr_fib_install_pending_count(dest);
		SET_FLAG(dest->flags, BGP_NODE_FIB_INSTALL_PENDING);
	}
	bgp_dest_decrement_gr_fib_install_pending_count(dest);
	UNSET_FLAG(dest->flags, BGP_NODE_FIB_INSTALL_PENDING);
	bgp_dest_unlock_node(dest);
	bgp_table_finish(&table);
}

/* no wait of bgp is open without a timer that ends it */
static bool waits_can_end(struct bgp *bgp)
{
	afi_t afi;
	safi_t safi;

	FOREACH_AFI_SAFI_GR (afi, safi) {
		if (bgp->gr_info[afi][safi].af_enabled &&
		    !BGP_GR_SELECT_DEFER_DONE(bgp, afi, safi) &&
		    !BGP_GR_SELECT_DEFERRAL_TIMER_IS_RUNNING(bgp, afi, safi))
			return false;
	}
	return true;
}

static void route_goes_in_open_wait(bool suppress, bool pending)
{
	struct bgp *bgp = &evpn;
	afi_t afi;
	safi_t safi;

	FOREACH_AFI_SAFI_GR (afi, safi) {
		char what[64];

		reset();
		if (suppress)
			SET_FLAG(bgp->flags, BGP_FLAG_SUPPRESS_FIB_PENDING);
		bgp_gr_start_all_deferral_timers(bgp);
		route_goes(bgp, afi, safi, pending);
		snprintfrr(what, sizeof(what), "the timer of %s",
			   get_afi_safi_str(afi, safi, false));
		due(what, BGP_GR_SELECT_DEFERRAL_TIMER_IS_RUNNING(bgp, afi, safi), true);
		snprintfrr(what, sizeof(what), "%s complete", get_afi_safi_str(afi, safi, false));
		due(what, completed(bgp, afi, safi), false);
	}
}

/* what happens to the EVPN table around the start of bgpd */
enum happening { LOAD_ENDS, END_OF_RIB, ROUTE_GOES, HAPPENINGS };

/* every order of up to four of them, the same one more than once */
static void every_order(void)
{
	static const char *const names[] = { "load ends", "End-of-RIB", "route goes" };
	struct graceful_restart_info *gr_info = &evpn.gr_info[AFI_L2VPN][SAFI_EVPN];
	int orders = 1;

	for (int length = 1; length <= 4; length++) {
		orders *= HAPPENINGS;
		for (int order = 0; order < orders; order++) {
			char what[128] = "a wait can end after";
			bool heard = false;

			reset();
			for (int i = 0, rest = order; i < length; i++, rest /= HAPPENINGS) {
				enum happening now = rest % HAPPENINGS;

				strlcat(what, i ? ", " : ": ", sizeof(what));
				strlcat(what, names[now], sizeof(what));
				switch (now) {
				case LOAD_ENDS:
					bgp_gr_start_all_deferral_timers(&evpn);
					break;
				case END_OF_RIB:
					/* nothing was deferred, so nothing is selected */
					bgp_gr_timer_cancel(&gr_info->t_select_deferral);
					gr_info->select_defer_over = true;
					bgp_process_gr_deferral_complete(&evpn, AFI_L2VPN,
									 SAFI_EVPN);
					heard = true;
					break;
				case ROUTE_GOES:
					route_goes(&evpn, AFI_L2VPN, SAFI_EVPN, false);
					break;
				case HAPPENINGS:
					break;
				}
			}
			due(what, waits_can_end(&evpn), true);
			/* no neighbor sends another End-of-RIB: only the timer would end it */
			strlcat(what, ", the timer runs", sizeof(what));
			if (heard)
				due(what, event_is_scheduled(gr_info->t_select_deferral), false);
		}
	}
}

/*
 * The tables of RED have a deferred route each and End-of-RIB of all their
 * neighbors while the EVPN wait is open: their own wait has ended, and the
 * end of the EVPN wait selects the routes.
 */
static void evpn_wait_ends_behind_own(bool suppress)
{
	for (afi_t afi = AFI_IP; afi <= AFI_IP6; afi++) {
		struct graceful_restart_info *gr_info = &red.gr_info[afi][SAFI_UNICAST];

		reset();
		if (suppress)
			SET_FLAG(red.flags, BGP_FLAG_SUPPRESS_FIB_PENDING);
		evpn.gr_info[AFI_L2VPN][SAFI_EVPN].af_enabled = true;
		bgp_gr_start_all_deferral_timers(&red);
		gr_info->gr_deferred = 1;
		bgp_gr_check_path_select(&red, afi, SAFI_UNICAST);
		due("RED's own wait over", gr_info->select_defer_over, true);
		due("RED's own timer",
		    BGP_GR_SELECT_DEFERRAL_TIMER_IS_RUNNING((&red), afi, SAFI_UNICAST), false);
		due("RED selected in the EVPN wait", !!gr_info->t_route_select, false);
		wait_done(&evpn, AFI_L2VPN, SAFI_EVPN);
		bgp_process_gr_deferral_complete(&evpn, AFI_L2VPN, SAFI_EVPN);
		due("RED selected at the end of the EVPN wait", !!gr_info->t_route_select, true);
	}
}

/* what RED waits for with its own neighbors, before the EVPN wait ends */
enum tenant { NEIGHBOR_WITH_ROUTE, NEIGHBOR, NO_NEIGHBOR, NEVER_OPENED, TENANTS };

/* what happens to RED in the EVPN wait, and that wait's end */
enum red_event { RED_END_OF_RIB, RED_WITHDRAWAL, RED_VRF_GOES, EVPN_WAIT_ENDS, RED_EVENTS };

/* the tables of RED with a route of its neighbor each */
static struct bgp_dest *red_routes(afi_t afi)
{
	struct prefix p = { .family = afi2family(afi), .prefixlen = 16 };

	return bgp_node_get(red.rib[afi][SAFI_UNICAST], &p);
}

static void red_routes_end(afi_t afi, struct bgp_dest *dest)
{
	bgp_dest_unlock_node(dest);
	bgp_table_finish(&red.rib[afi][SAFI_UNICAST]);
	red.rib[afi][SAFI_UNICAST] = bgp_table_init(&red, afi, SAFI_UNICAST);
}

/* the route-select timer of RED fired: every deferred route is selected */
static void red_selects(afi_t afi, struct bgp_dest *dest)
{
	struct graceful_restart_info *gr_info = &red.gr_info[afi][SAFI_UNICAST];

	if (!gr_info->t_route_select)
		return;
	bgp_dest_defer_end(dest);
	bgp_do_deferred_path_selection(&red, afi, SAFI_UNICAST);
}

/* the wait of each family without imports of EVPN routes ends, nothing is deferred */
static void red_other_families_end(void)
{
	afi_t afi;
	safi_t safi;

	FOREACH_AFI_SAFI_GR (afi, safi) {
		if (safi == SAFI_UNICAST || !red.gr_info[afi][safi].af_enabled)
			continue;
		red.gr_info[afi][safi].select_defer_over = true;
		bgp_process_gr_deferral_complete(&red, afi, safi);
	}
}

static void red_happens(enum red_event now, enum tenant tenant, struct bgp_dest *dest[])
{
	for (afi_t afi = AFI_IP; afi <= AFI_IP6; afi++) {
		switch (now) {
		case RED_END_OF_RIB:
			/* a neighbor without graceful restart ends the wait too */
			if (tenant != NO_NEIGHBOR)
				bgp_gr_check_path_select(&red, afi, SAFI_UNICAST);
			break;
		case RED_WITHDRAWAL:
			if (tenant != NEIGHBOR_WITH_ROUTE)
				break;
			/* a route that goes stays deferred while the timer runs */
			if (!BGP_GR_SELECT_DEFERRAL_TIMER_IS_RUNNING((&red), afi, SAFI_UNICAST))
				bgp_dest_defer_end(dest[afi]);
			bgp_dest_decrement_gr_fib_install_pending_count(dest[afi]);
			break;
		case RED_VRF_GOES:
		case EVPN_WAIT_ENDS:
		case RED_EVENTS:
			break;
		}
	}

	if (now == RED_VRF_GOES) {
		red.l3vni = 0;
		/* the end of the commit */
		bgp_gr_evpn_wait_check();
	}
	if (now == EVPN_WAIT_ENDS) {
		wait_done(&evpn, AFI_L2VPN, SAFI_EVPN);
		bgp_process_gr_deferral_complete(&evpn, AFI_L2VPN, SAFI_EVPN);
	}
	for (afi_t afi = AFI_IP; afi <= AFI_IP6; afi++)
		red_selects(afi, dest[afi]);
}

/*
 * RED goes through each of the events once, in every order: then its tables
 * are complete and nothing of RED holds up the restart of the daemon.
 */
static void red_every_order(enum tenant tenant, bool suppress, bool daemon_restarts)
{
	static const char *const names[] = { "End-of-RIB", "withdrawal", "the IP-VRF goes",
					     "the EVPN wait ends" };
	int orders = RED_EVENTS * RED_EVENTS * RED_EVENTS * RED_EVENTS;

	for (int order = 0; order < orders; order++) {
		struct bgp_dest *dest[AFI_MAX] = {};
		char what[160] = "RED complete after";
		unsigned int seen = 0;

		for (int i = 0, rest = order; i < RED_EVENTS; i++, rest /= RED_EVENTS)
			SET_FLAG(seen, 1U << (rest % RED_EVENTS));
		if (seen != (1U << RED_EVENTS) - 1)
			continue;

		reset();
		if (!daemon_restarts)
			UNSET_FLAG(bm->flags, BM_FLAG_GRACEFUL_RESTART);
		if (suppress)
			SET_FLAG(red.flags, BGP_FLAG_SUPPRESS_FIB_PENDING);
		evpn.gr_info[AFI_L2VPN][SAFI_EVPN].af_enabled = true;
		evpn.gr_route_sync_pending = true;
		for (afi_t afi = AFI_IP; afi <= AFI_IP6; afi++)
			dest[afi] = red_routes(afi);
		if (tenant == NO_NEIGHBOR)
			bgp_gr_peerless_start(&red);
		else if (tenant != NEVER_OPENED)
			bgp_gr_start_all_deferral_timers(&red);
		if (tenant == NEIGHBOR_WITH_ROUTE) {
			bgp_dest_defer(dest[AFI_IP]);
			bgp_dest_defer(dest[AFI_IP6]);
		}
		red_other_families_end();

		for (int i = 0, rest = order; i < RED_EVENTS; i++, rest /= RED_EVENTS) {
			strlcat(what, i ? ", " : ": ", sizeof(what));
			strlcat(what, names[rest % RED_EVENTS], sizeof(what));
			red_happens(rest % RED_EVENTS, tenant, dest);
		}
		due(what,
		    completed(&red, AFI_IP, SAFI_UNICAST) && completed(&red, AFI_IP6, SAFI_UNICAST),
		    true);
		due("RED pending", red.gr_route_sync_pending, false);
		due("the daemon's restart over", !!CHECK_FLAG(bm->flags, BM_FLAG_GR_COMPLETE),
		    daemon_restarts);

		for (afi_t afi = AFI_IP; afi <= AFI_IP6; afi++)
			red_routes_end(afi, dest[afi]);
	}
}

static void red_every_way(enum tenant tenant)
{
	for (int way = 0; way < 4; way++)
		red_every_order(tenant, way & 1, way & 2);
}

/*
 * RED has imports of EVPN routes, deferred while the EVPN wait is open. What
 * selects them, what opens and what ends the wait of RED's own neighbor come in
 * every order around the end of the load, and more than once.
 */
enum import_event {
	IMPORTS_EVPN_WAIT_ENDS,
	IMPORTS_LOAD_ENDS,
	IMPORTS_SELECTED,
	IMPORTS_NEIGHBOR_SENT_ALL,
	IMPORTS_TIMER,
	IMPORT_EVENTS
};

/* how many of them make an order */
#define IMPORT_LENGTH 5

static struct peer red_neighbor;
static struct peer_connection red_connection = { .peer = &red_neighbor };

static void window_ends(struct event *event)
{
}

static void imports_happens(enum import_event now, bool neighbor, bool *own_over)
{
	bool heard = now == IMPORTS_NEIGHBOR_SENT_ALL && neighbor;

	if (now == IMPORTS_EVPN_WAIT_ENDS) {
		if (completed(&evpn, AFI_L2VPN, SAFI_EVPN))
			return;
		wait_done(&evpn, AFI_L2VPN, SAFI_EVPN);
		bgp_process_gr_deferral_complete(&evpn, AFI_L2VPN, SAFI_EVPN);
	}
	if (now == IMPORTS_LOAD_ENDS && !neighbor)
		bgp_gr_peerless_start(&red);
	/* a neighbor that comes up opens the wait too */
	if ((now == IMPORTS_LOAD_ENDS && neighbor) || heard)
		bgp_gr_start_all_deferral_timers(&red);
	if (now == IMPORTS_LOAD_ENDS)
		SET_FLAG(bm->flags, BM_FLAG_CONFIG_LOADED);

	for (afi_t afi = AFI_IP; afi <= AFI_IP6; afi++) {
		struct graceful_restart_info *gr_info = &red.gr_info[afi][SAFI_UNICAST];

		if (heard) {
			UNSET_FLAG(red_neighbor.af_sflags[afi][SAFI_UNICAST],
				   PEER_STATUS_GR_WAIT_EOR);
			*own_over = true;
			if (!gr_info->select_defer_over)
				bgp_gr_check_path_select(&red, afi, SAFI_UNICAST);
		}
		if (now == IMPORTS_SELECTED && gr_info->t_route_select)
			bgp_do_deferred_path_selection(&red, afi, SAFI_UNICAST);
		if (now == IMPORTS_TIMER && gr_info->t_select_deferral) {
			bgp_gr_timer_cancel(&gr_info->t_select_deferral);
			gr_info->select_defer_over = true;
			*own_over = true;
			bgp_do_deferred_path_selection(&red, afi, SAFI_UNICAST);
		}
	}
}

static void imports_order(int order, bool neighbor, bool suppress)
{
	static const char *const names[] = { "the EVPN wait ends", "load ends", "imports selected",
					     "End-of-RIB", "timer" };
	struct bgp_dest *dest[AFI_MAX] = {};
	char what[256] = "RED IPv4 or IPv6 has deferred imports";
	bool own_over = !neighbor;

	reset();
	if (suppress)
		SET_FLAG(red.flags, BGP_FLAG_SUPPRESS_FIB_PENDING);
	if (neighbor)
		listnode_add(red.peer, &red_neighbor);
	evpn.gr_info[AFI_L2VPN][SAFI_EVPN].af_enabled = true;
	event_add_timer(master, window_ends, NULL, 3600, &red.t_startup);
	for (afi_t afi = AFI_IP; afi <= AFI_IP6; afi++) {
		SET_FLAG(red_neighbor.af_sflags[afi][SAFI_UNICAST], PEER_STATUS_GR_WAIT_EOR);
		dest[afi] = red_routes(afi);
		bgp_dest_defer(dest[afi]);
	}

	/* behind the order what has to come once, and what the timers do then */
	for (int i = 0, rest = order; i < IMPORT_LENGTH + 4; i++, rest /= IMPORT_EVENTS) {
		static const enum import_event last[] = { IMPORTS_EVPN_WAIT_ENDS, IMPORTS_LOAD_ENDS,
							  IMPORTS_TIMER, IMPORTS_SELECTED };
		enum import_event now;

		if (i < IMPORT_LENGTH)
			now = rest % IMPORT_EVENTS;
		else
			now = last[i - IMPORT_LENGTH];
		strlcat(what, i ? ", " : ": ", sizeof(what));
		strlcat(what, names[now], sizeof(what));
		imports_happens(now, neighbor, &own_over);

		for (afi_t afi = AFI_IP; afi <= AFI_IP6; afi++) {
			if (!completed(&red, afi, SAFI_UNICAST))
				continue;
			due(what, red.gr_info[afi][SAFI_UNICAST].gr_deferred, false);
			due("the own wait of RED over", own_over, true);
		}
	}
	red_other_families_end();
	due("RED IPv4 complete", completed(&red, AFI_IP, SAFI_UNICAST), true);
	due("RED IPv6 complete", completed(&red, AFI_IP6, SAFI_UNICAST), true);
	due("RED pending", red.gr_route_sync_pending, false);
	event_cancel(&red.t_startup);
	if (case_bad)
		printf("%s\n", what);

	for (afi_t afi = AFI_IP; afi <= AFI_IP6; afi++)
		red_routes_end(afi, dest[afi]);
	if (neighbor)
		listnode_delete(red.peer, &red_neighbor);
}

static void imports_every_order(bool neighbor, bool suppress)
{
	int orders = 1;

	for (int i = 0; i < IMPORT_LENGTH; i++)
		orders *= IMPORT_EVENTS;
	red_neighbor.host = XSTRDUP(MTYPE_TMP, "neighbor of RED");
	red_neighbor.bgp = &red;
	red_neighbor.connection = &red_connection;
	red_neighbor.flags = PEER_FLAG_CONFIG_NODE | PEER_FLAG_GRACEFUL_RESTART;
	red_neighbor.afc[AFI_IP][SAFI_UNICAST] = 1;
	red_neighbor.afc[AFI_IP6][SAFI_UNICAST] = 1;
	/* the first bad order says enough */
	for (int order = 0; order < orders && !case_bad; order++)
		imports_order(order, neighbor, suppress);
	XFREE(MTYPE_TMP, red_neighbor.host);
}

/*
 * No load ends and the neighbor of RED stays away: the imports wait for RED's
 * startup window and are selected behind it.
 */
static void imports_without_load(void)
{
	struct graceful_restart_info *gr_info = &red.gr_info[AFI_IP][SAFI_UNICAST];
	struct bgp_dest *dest = red_routes(AFI_IP);

	reset();
	listnode_add(red.peer, &red_neighbor);
	evpn.gr_info[AFI_L2VPN][SAFI_EVPN].af_enabled = true;
	bgp_dest_defer(dest);
	event_add_timer(master, window_ends, NULL, 3600, &red.t_startup);
	imports_happens(IMPORTS_EVPN_WAIT_ENDS, true, &(bool){ false });
	due("RED selected in its startup window", !!gr_info->t_route_select, false);
	due("RED IPv4 complete", completed(&red, AFI_IP, SAFI_UNICAST), false);

	event_cancel(&red.t_startup);
	UNSET_FLAG(bm->flags, BM_FLAG_GRACEFUL_RESTART);
	bgp_gr_evpn_wait_check();
	due("RED selected behind its startup window", !!gr_info->t_route_select, true);
	bgp_do_deferred_path_selection(&red, AFI_IP, SAFI_UNICAST);
	due("RED IPv4 complete behind it", completed(&red, AFI_IP, SAFI_UNICAST), true);

	red_routes_end(AFI_IP, dest);
	listnode_delete(red.peer, &red_neighbor);
}

/*
 * The end of the EVPN wait leaves a tenant alone whose own wait is still to
 * come, and one that is being deleted: zebra hears of its end.
 */
static void evpn_wait_end_leaves(bool deleted)
{
	reset();
	evpn.gr_info[AFI_L2VPN][SAFI_EVPN].af_enabled = true;
	red.l3vni = 0;
	if (deleted) {
		bgp_gr_peerless_start(&red);
		red.gr_info[AFI_IP][SAFI_UNICAST].route_sync_tier2 = false;
		SET_FLAG(red.flags, BGP_FLAG_DELETE_IN_PROGRESS);
	}
	wait_done(&evpn, AFI_L2VPN, SAFI_EVPN);
	bgp_process_gr_deferral_complete(&evpn, AFI_L2VPN, SAFI_EVPN);
	due("RED IPv4 complete", completed(&red, AFI_IP, SAFI_UNICAST), false);
	UNSET_FLAG(red.flags, BGP_FLAG_DELETE_IN_PROGRESS);
}

int main(void)
{
	master = event_master_create(NULL);
	bm = &test_bm;
	bm->master = master;
	bm->bgp = list_new();
	instance(&evpn, "VRF default", BGP_INSTANCE_TYPE_DEFAULT, VRF_DEFAULT, 4000);
	instance(&red, "VRF RED", BGP_INSTANCE_TYPE_VRF, 3, RED_L3VNI);
	instance(&blue, "VRF BLUE", BGP_INSTANCE_TYPE_VRF, 4, 0);

	begin("no EVPN instance holds no table");
	reset();
	bm->bgp_evpn = NULL;
	due("the EVPN wait ended", bgp_gr_evpn_wait_ended(), true);
	due("RED IPv4 waits", bgp_gr_waits_for_evpn(&red, AFI_IP, SAFI_UNICAST), false);
	end();

	begin("an EVPN instance that does not restart holds no table");
	reset();
	UNSET_FLAG(bm->flags, BM_FLAG_GRACEFUL_RESTART);
	due("the EVPN wait ended", bgp_gr_evpn_wait_ended(), true);
	due("RED IPv4 waits", bgp_gr_waits_for_evpn(&red, AFI_IP, SAFI_UNICAST), false);
	end();

	begin("an EVPN wait still to open holds the tables with an L3VNI");
	reset();
	due("the EVPN wait ended", bgp_gr_evpn_wait_ended(), false);
	due("RED IPv4 waits", bgp_gr_waits_for_evpn(&red, AFI_IP, SAFI_UNICAST), true);
	due("RED IPv6 waits", bgp_gr_waits_for_evpn(&red, AFI_IP6, SAFI_UNICAST), true);
	due("default IPv4 waits", bgp_gr_waits_for_evpn(&evpn, AFI_IP, SAFI_UNICAST), true);
	due("BLUE IPv4 waits", bgp_gr_waits_for_evpn(&blue, AFI_IP, SAFI_UNICAST), false);
	due("RED unreachability waits", bgp_gr_waits_for_evpn(&red, AFI_IP, SAFI_UNREACH), false);
	due("default EVPN waits", bgp_gr_waits_for_evpn(&evpn, AFI_L2VPN, SAFI_EVPN), false);
	end();

	begin("an EVPN instance in helper mode holds no table");
	reset();
	evpn.global_gr_present_state = GLOBAL_HELPER;
	due("the EVPN wait ended", bgp_gr_evpn_wait_ended(), true);
	due("RED IPv4 waits", bgp_gr_waits_for_evpn(&red, AFI_IP, SAFI_UNICAST), false);
	evpn.global_gr_present_state = GLOBAL_GR;
	end();

	begin("a table done while the EVPN wait is open is not complete");
	reset();
	evpn.gr_info[AFI_L2VPN][SAFI_EVPN].af_enabled = true;
	wait_done(&red, AFI_IP, SAFI_UNICAST);
	wait_done(&evpn, AFI_IP, SAFI_UNICAST);
	wait_done(&blue, AFI_IP, SAFI_UNICAST);
	bgp_process_gr_deferral_complete(&red, AFI_IP, SAFI_UNICAST);
	bgp_process_gr_deferral_complete(&evpn, AFI_IP, SAFI_UNICAST);
	bgp_process_gr_deferral_complete(&blue, AFI_IP, SAFI_UNICAST);
	due("RED IPv4 complete", completed(&red, AFI_IP, SAFI_UNICAST), false);
	due("default IPv4 complete", completed(&evpn, AFI_IP, SAFI_UNICAST), false);
	due("BLUE IPv4 complete", completed(&blue, AFI_IP, SAFI_UNICAST), true);
	end();

	begin("the end of the EVPN wait completes the tables it held");
	wait_done(&evpn, AFI_L2VPN, SAFI_EVPN);
	bgp_process_gr_deferral_complete(&evpn, AFI_L2VPN, SAFI_EVPN);
	due("EVPN complete", completed(&evpn, AFI_L2VPN, SAFI_EVPN), true);
	due("the EVPN wait ended", bgp_gr_evpn_wait_ended(), true);
	due("RED IPv4 complete", completed(&red, AFI_IP, SAFI_UNICAST), true);
	due("default IPv4 complete", completed(&evpn, AFI_IP, SAFI_UNICAST), true);
	end();

	begin("the end of the EVPN wait leaves a table whose own wait is open");
	reset();
	evpn.gr_info[AFI_L2VPN][SAFI_EVPN].af_enabled = true;
	red.gr_info[AFI_IP][SAFI_UNICAST].af_enabled = true;
	red.gr_route_sync_pending = true;
	wait_done(&evpn, AFI_L2VPN, SAFI_EVPN);
	bgp_process_gr_deferral_complete(&evpn, AFI_L2VPN, SAFI_EVPN);
	due("RED IPv4 complete", completed(&red, AFI_IP, SAFI_UNICAST), false);
	wait_done(&red, AFI_IP, SAFI_UNICAST);
	bgp_process_gr_deferral_complete(&red, AFI_IP, SAFI_UNICAST);
	due("RED IPv4 complete at its own end", completed(&red, AFI_IP, SAFI_UNICAST), true);
	end();

	/*
	 * The EVPN instance's other families ended their deferral without a
	 * wait (no peer negotiated them), its IPv4 wait is open: a peer that
	 * comes up can still open the EVPN wait.
	 */
	begin("an EVPN wait that never opened has not ended");
	reset();
	evpn.gr_info[AFI_IP][SAFI_UNICAST].af_enabled = true;
	evpn.gr_route_sync_pending = true;
	evpn.gr_info[AFI_IP6][SAFI_UNICAST].select_defer_over = true;
	evpn.gr_info[AFI_IP][SAFI_UNREACH].select_defer_over = true;
	evpn.gr_info[AFI_IP6][SAFI_UNREACH].select_defer_over = true;
	evpn.gr_info[AFI_L2VPN][SAFI_EVPN].select_defer_over = true;
	bgp_process_gr_deferral_complete(&evpn, AFI_L2VPN, SAFI_EVPN);
	due("the EVPN wait ended", bgp_gr_evpn_wait_ended(), false);
	due("EVPN complete", completed(&evpn, AFI_L2VPN, SAFI_EVPN), false);
	wait_done(&red, AFI_IP, SAFI_UNICAST);
	bgp_process_gr_deferral_complete(&red, AFI_IP, SAFI_UNICAST);
	due("RED IPv4 complete", completed(&red, AFI_IP, SAFI_UNICAST), false);
	blue.gr_info[AFI_IP][SAFI_UNICAST].select_defer_over = true;
	bgp_process_gr_deferral_complete(&blue, AFI_IP, SAFI_UNICAST);
	due("BLUE IPv4 complete", completed(&blue, AFI_IP, SAFI_UNICAST), true);
	end();

	/* the instance's last deferral ends: the EVPN wait can no longer open */
	begin("an EVPN wait that can no longer open ends without opening");
	evpn.gr_info[AFI_IP][SAFI_UNICAST].select_defer_over = true;
	bgp_process_gr_deferral_complete(&evpn, AFI_IP, SAFI_UNICAST);
	due("the EVPN wait ended", bgp_gr_evpn_wait_ended(), true);
	due("default IPv4 complete", completed(&evpn, AFI_IP, SAFI_UNICAST), true);
	due("EVPN complete", completed(&evpn, AFI_L2VPN, SAFI_EVPN), true);
	due("RED IPv4 complete", completed(&red, AFI_IP, SAFI_UNICAST), true);
	end();

	begin("a peerless instance holds its tables until the EVPN wait ends");
	reset();
	evpn.gr_info[AFI_L2VPN][SAFI_EVPN].af_enabled = true;
	bgp_gr_peerless_start(&red);
	due("RED IPv4 waits open", red.gr_info[AFI_IP][SAFI_UNICAST].af_enabled, true);
	due("RED IPv4 complete", completed(&red, AFI_IP, SAFI_UNICAST), false);
	bgp_gr_peerless_start(&blue);
	due("BLUE IPv4 complete", completed(&blue, AFI_IP, SAFI_UNICAST), true);
	wait_done(&evpn, AFI_L2VPN, SAFI_EVPN);
	bgp_process_gr_deferral_complete(&evpn, AFI_L2VPN, SAFI_EVPN);
	due("RED IPv4 complete after the EVPN wait", completed(&red, AFI_IP, SAFI_UNICAST), true);
	due("RED IPv6 complete after the EVPN wait", completed(&red, AFI_IP6, SAFI_UNICAST), true);
	end();

	begin("a route that goes in an open wait leaves its timer");
	route_goes_in_open_wait(false, false);
	end();

	begin("a route that goes in an open wait leaves its timer, fib suppress");
	route_goes_in_open_wait(true, false);
	end();

	begin("a route the kernel got in an open wait leaves its timer");
	route_goes_in_open_wait(true, true);
	end();

	begin("the last route the kernel got completes a wait that ended");
	reset();
	SET_FLAG(blue.flags, BGP_FLAG_SUPPRESS_FIB_PENDING);
	wait_done(&blue, AFI_IP, SAFI_UNICAST);
	route_goes(&blue, AFI_IP, SAFI_UNICAST, true);
	due("BLUE IPv4 complete", completed(&blue, AFI_IP, SAFI_UNICAST), true);
	end();

	begin("the end of the EVPN wait selects the imports");
	evpn_wait_ends_behind_own(false);
	end();

	begin("the end of the EVPN wait selects the imports, fib suppress");
	evpn_wait_ends_behind_own(true);
	end();

	begin("an open wait can end in every order of events");
	every_order();
	end();

	begin("a tenant with a route completes in every order of events");
	red_every_way(NEIGHBOR_WITH_ROUTE);
	end();

	begin("a tenant whose neighbor sent nothing completes in every order");
	red_every_way(NEIGHBOR);
	end();

	begin("a tenant without neighbors completes in every order");
	red_every_way(NO_NEIGHBOR);
	end();

	begin("a tenant that ended its wait unopened completes in every order");
	red_every_way(NEVER_OPENED);
	end();

	begin("imports are selected before their table is complete");
	imports_every_order(false, false);
	end();

	begin("imports are selected before their table is complete, fib suppress");
	imports_every_order(false, true);
	end();

	begin("imports do not end the wait of a tenant for its neighbor");
	imports_every_order(true, false);
	end();

	begin("imports do not end the wait of a tenant for its neighbor, fib suppress");
	imports_every_order(true, true);
	end();

	begin("imports are selected behind the startup window without a load");
	imports_without_load();
	end();

	begin("the end of the EVPN wait leaves a tenant still to open");
	evpn_wait_end_leaves(false);
	end();

	begin("the end of the EVPN wait leaves a tenant being deleted");
	evpn_wait_end_leaves(true);
	end();

	reset();
	return failed;
}
