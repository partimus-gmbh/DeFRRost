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
 *
 * The file is two programs of about the same length: test_bgp_gr_evpn_ends (GR_EVPN_ENDS)
 * has the walks over the ends of a table with a late L3VNI and of all tables together,
 * test_bgp_gr_evpn_wait everything else.
 */

#include <zebra.h>

#include "frrevent.h"
#include "hash.h"
#include "linklist.h"
#include "memory.h"
#include "printfrr.h"
#include "privs.h"
#include "qobj.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_attr_evpn.h"
#include "bgpd/bgp_bfd.h"
#include "bgpd/bgp_evpn_gateway_owner.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_fsm.h"
#include "bgpd/bgp_gr_table.h"
#include "bgpd/bgp_gr_words.h"
#include "bgpd/bgp_nexthop.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_table.h"
#include "bgpd/bgp_vty.h"
#include "bgpd/bgp_zebra.h"

#include "tests/bgpd/test_bgp_evpn_attached.h"
#include "tests/bgpd/test_bgp_gr_evpn_wait.h"

/* bgpd's privileges are defined in bgp_main.c, which a test program does not link */
struct zebra_privs_t bgpd_privs = {};
struct event_loop *master;

#ifndef GR_EVPN_ENDS
#define GR_EVPN_ENDS 0
#endif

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
	bgp->present_zebra_gr_state = ZEBRA_GR_ENABLE;
	bgp->select_defer_time = 3600;
	FOREACH_AFI_SAFI_GR (afi, safi)
		bgp->rib[afi][safi] = bgp_table_init(bgp, afi, safi);
	listnode_add(bm->bgp, bgp);
}

/* the marks in the selection queues, which no instance has here */
static struct bgp_dest_queue marks = STAILQ_HEAD_INITIALIZER(marks);

void __wrap_bgp_process_mark(struct bgp *bgp, struct bgp_dest *mark)
{
	STAILQ_INSERT_TAIL(&marks, mark, pq);
}

static void marks_go(void (*turn)(struct bgp_dest *mark))
{
	struct bgp_dest *mark;

	while ((mark = STAILQ_FIRST(&marks))) {
		STAILQ_REMOVE_HEAD(&marks, pq);
		turn(mark);
	}
}

static void mark_dropped(struct bgp_dest *mark)
{
	bgp_gr_item_free(container_of(mark, struct bgp_gr_item, dest));
}

/* every instance as a graceful restarter whose waits did not open yet */
static void reset(void)
{
	struct bgp *all[] = { &evpn, &red, &blue };

	event_cancel(&bm->t_gr_words);
	marks_go(mark_dropped);
	for (size_t i = 0; i < array_size(all); i++) {
		afi_t afi;
		safi_t safi;

		FOREACH_AFI_SAFI_GR (afi, safi)
			bgp_gr_info_timers_cancel(&all[i]->gr_info[afi][safi]);
		UNSET_FLAG(all[i]->flags, BGP_FLAG_SUPPRESS_FIB_PENDING);
		memset(all[i]->gr_info, 0, sizeof(all[i]->gr_info));
	}
	SET_FLAG(bm->flags, BM_FLAG_GRACEFUL_RESTART);
	UNSET_FLAG(bm->flags, BM_FLAG_GR_COMPLETE | BM_FLAG_CONFIG_LOADED | BM_FLAG_LOAD_OVER);
	test_evpn_attached(&evpn);
	red.l3vni = RED_L3VNI;
}

/* the wait of a table opened and ended by End-of-RIB, its paths selected */
static void wait_done(struct bgp *bgp, afi_t afi, safi_t safi)
{
	struct graceful_restart_info *gr_info = &bgp->gr_info[afi][safi];

	gr_info->af_enabled = true;
	gr_info->select_defer_over = true;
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
		SET_FLAG(bm->flags, BM_FLAG_LOAD_OVER);
		(void)bgp_gr_restart_look();
		due(what,
		    completed(&red, AFI_IP, SAFI_UNICAST) && completed(&red, AFI_IP6, SAFI_UNICAST),
		    true);
		due("RED pending", bgp_gr_tables_open(&red), false);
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
		SET_FLAG(bm->flags, BM_FLAG_CONFIG_LOADED | BM_FLAG_LOAD_OVER);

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
			/* it gives the neighbor up */
			UNSET_FLAG(red_neighbor.af_sflags[afi][SAFI_UNICAST],
				   PEER_STATUS_GR_WAIT_EOR);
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
	due("RED pending", bgp_gr_tables_open(&red), false);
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
	red_neighbor.ttl = BGP_DEFAULT_TTL;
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

/*
 * The IPv4 table of RED in every order of what opens, holds and ends its wait.
 * Its neighbor's route and an import of an EVPN route are deferred while the
 * wait or the EVPN wait asks for it. With suppress-fib-pending a selected
 * route waits for the answer of zebra. Whoever ends the wait:
 *
 * - zebra hears that the table is complete only when nothing is left to select
 *   and no answer is waited for: the timer of the installations ends that wait
 *   for a zebra that does not answer;
 * - a table that zebra was told to wait for has something to come that ends its
 *   wait, and in the end zebra hears that it is complete.
 */
enum table_event {
	TABLE_LOAD_ENDS,
	TABLE_EVPN_WAIT_ENDS,
	TABLE_END_OF_RIB,
	TABLE_ROUTE_COMES,
	TABLE_IMPORT_COMES,
	TABLE_SELECTS,
	TABLE_INSTALLED,
	TABLE_FIRST_TIMER,
	TABLE_SECOND_TIMER,
	/* zebra is waited for no more */
	TABLE_INSTALL_TIMER,
	/* a neighbor comes up that is no reason to wait for this family */
	TABLE_OTHER_NEIGHBOR,
	TABLE_L3VNI_COMES,
	TABLE_MULTIHOP_COMES,
	TABLE_MULTIHOP_END_OF_RIB,
	TABLE_EVENTS
};

static const char *const table_event_names[TABLE_EVENTS] = {
	"the load ends",
	"the EVPN wait ends",
	"End-of-RIB",
	"a route comes",
	"an import comes",
	"the table selects",
	"the routes are installed",
	"the first timer expires",
	"the second timer expires",
	"the timer of the installations expires",
	"another neighbor comes up",
	"the L3VNI comes",
	"a multihop neighbor comes up",
	"End-of-RIB of the multihop neighbor",
};

/* how many of them make an order */
#define TABLE_LENGTH 5

static struct peer red_multihop;
static struct peer_connection red_multihop_connection = { .peer = &red_multihop };

static struct {
	/* an order runs */
	bool runs;
	bool neighbor, suppress;
	/* one destination each for the route and the import */
	struct bgp_dest *route, *import;
	/* zebra answers for this one, its mark goes behind that */
	const struct bgp_dest *answered;
	bool pending, complete;
	/* the timer of the installations expired behind the last selection */
	bool gives_up;
	/* a route came when the table was complete: it is no part of the wait */
	bool late;
	const char *wrong;
} table;

/* the same for the orders of the ends of more than one table, see below */
static struct {
	bool runs, suppress;
	/* how often a table was asked whether it goes on, by the event that runs */
	unsigned int steps;
	char order[512];
} many;

/* zebra is given the route of a destination that is selected */
void __wrap_bgp_process_main_one(struct bgp *bgp, struct bgp_dest *dest, afi_t afi, safi_t safi)
{
	if (!table.runs && !many.runs) {
		__real_bgp_process_main_one(bgp, dest, afi, safi);
		return;
	}
	if (!table.suppress && !many.suppress)
		return;
	bgp_dest_increment_gr_fib_install_pending_count(dest);
	SET_FLAG(dest->flags, BGP_NODE_FIB_INSTALL_PENDING);
}

static bool table_waits_for_zebra(void)
{
	return (CHECK_FLAG(table.route->flags, BGP_NODE_FIB_INSTALL_PENDING) &&
		table.route != table.answered) ||
	       (CHECK_FLAG(table.import->flags, BGP_NODE_FIB_INSTALL_PENDING) &&
		table.import != table.answered);
}

bool __wrap_bgp_zebra_gr_can_tell(const struct bgp *bgp)
{
	return true;
}

/* how often zebra was told that a table waits */
static unsigned int pending_said;

static void ends_said(const struct bgp *bgp, afi_t afi, safi_t safi,
		      enum zserv_client_capabilities type);

enum zclient_send_status __wrap_bgp_zebra_update(struct bgp *bgp, afi_t afi, safi_t safi,
						 enum zserv_client_capabilities type)
{
	pending_said += type == ZEBRA_CLIENT_ROUTE_UPDATE_PENDING;
	ends_said(bgp, afi, safi, type);
	if (!table.runs || bgp != &red || afi != AFI_IP || safi != SAFI_UNICAST)
		return ZCLIENT_SEND_SUCCESS;

	table.pending = type == ZEBRA_CLIENT_ROUTE_UPDATE_PENDING;
	table.complete = type == ZEBRA_CLIENT_ROUTE_UPDATE_COMPLETE;
	if (table.complete && red.gr_info[afi][safi].gr_deferred)
		table.wrong = "complete with a route left to select";
	else if (table.complete && table_waits_for_zebra() && !table.gives_up && !table.late)
		table.wrong = "complete before zebra answered";
	return ZCLIENT_SEND_SUCCESS;
}

/* The time of a timer has come. false: it does not run. */
static bool expired(struct event **timer)
{
	struct event event;

	if (!event_is_scheduled(*timer))
		return false;
	event = **timer;
	event_cancel(timer);
	event_call(&event);
	return true;
}

/* what is asked for goes through the queues, until zebra heard all of it */
static void words_go(void)
{
	bool more;
	int looks = 0;

	do {
		if (++looks > 100) {
			printf("  a look asks for the next one without an end\n");
			case_bad = 1;
			end();
			exit(1);
		}
		more = expired(&bm->t_gr_words) || !STAILQ_EMPTY(&marks);
		marks_go(bgp_gr_mark_turn);
		more |= expired(&bm->t_bgp_zebra_route);
	} while (more);
}

static void table_gets(struct bgp_dest *dest, bool defers)
{
	if (CHECK_FLAG(dest->flags, BGP_NODE_SELECT_DEFER))
		return;
	if (defers)
		bgp_dest_defer(dest);
	else
		__wrap_bgp_process_main_one(&red, dest, AFI_IP, SAFI_UNICAST);
}

static bool table_end_of_rib(struct peer *peer)
{
	if (!CHECK_FLAG(peer->af_sflags[AFI_IP][SAFI_UNICAST], PEER_STATUS_GR_WAIT_EOR))
		return false;
	bgp_gr_end_of_rib_received(peer, AFI_IP, SAFI_UNICAST);
	return true;
}

/* false: it cannot happen now */
static bool table_happens(enum table_event now)
{
	struct graceful_restart_info *gr_info = &red.gr_info[AFI_IP][SAFI_UNICAST];
	bool deferring = BGP_GR_SELECT_DEFERRAL_TIMER_IS_RUNNING((&red), AFI_IP, SAFI_UNICAST);
	struct bgp_dest *dests[] = { table.route, table.import };

	switch (now) {
	case TABLE_LOAD_ENDS:
		if (CHECK_FLAG(bm->flags, BM_FLAG_CONFIG_LOADED))
			return false;
		if (table.neighbor || red.gr_multihop_peer_exists)
			bgp_gr_start_all_deferral_timers(&red);
		else
			bgp_gr_peerless_start(&red);
		SET_FLAG(bm->flags, BM_FLAG_CONFIG_LOADED | BM_FLAG_LOAD_OVER);
		return true;
	case TABLE_EVPN_WAIT_ENDS:
		if (completed(&evpn, AFI_L2VPN, SAFI_EVPN))
			return false;
		wait_done(&evpn, AFI_L2VPN, SAFI_EVPN);
		bgp_process_gr_deferral_complete(&evpn, AFI_L2VPN, SAFI_EVPN);
		return true;
	case TABLE_END_OF_RIB:
		if (!table.neighbor)
			return false;
		/* the neighbor that came up before it opened the wait */
		if (!gr_info->select_defer_over && !gr_info->t_select_deferral)
			bgp_gr_start_all_deferral_timers(&red);
		return table_end_of_rib(&red_neighbor);
	case TABLE_ROUTE_COMES:
		table.late |= completed(&red, AFI_IP, SAFI_UNICAST);
		table_gets(table.route, deferring);
		return true;
	case TABLE_IMPORT_COMES:
		if (!red.l3vni)
			return false;
		table.late |= completed(&red, AFI_IP, SAFI_UNICAST);
		table_gets(table.import,
			   deferring || bgp_gr_waits_for_evpn(&red, AFI_IP, SAFI_UNICAST));
		return true;
	case TABLE_SELECTS:
		return expired(&gr_info->t_route_select);
	case TABLE_INSTALLED:
		if (!table_waits_for_zebra())
			return false;
		table.gives_up = false;
		for (size_t i = 0; i < array_size(dests); i++) {
			if (!CHECK_FLAG(dests[i]->flags, BGP_NODE_FIB_INSTALL_PENDING))
				continue;
			table.answered = dests[i];
			bgp_dest_decrement_gr_fib_install_pending_count(dests[i]);
			UNSET_FLAG(dests[i]->flags, BGP_NODE_FIB_INSTALL_PENDING);
			table.answered = NULL;
		}
		return true;
	case TABLE_FIRST_TIMER:
		return expired(&gr_info->t_select_deferral);
	case TABLE_SECOND_TIMER:
		return expired(&gr_info->t_select_deferral_tier2);
	case TABLE_INSTALL_TIMER:
		if (!event_is_scheduled(gr_info->t_fib_install))
			return false;
		table.gives_up = true;
		return expired(&gr_info->t_fib_install);
	case TABLE_OTHER_NEIGHBOR:
		bgp_gr_check_path_select(&red, AFI_IP, SAFI_UNICAST);
		return true;
	case TABLE_L3VNI_COMES:
		if (red.l3vni)
			return false;
		red.l3vni = RED_L3VNI;
		return true;
	case TABLE_MULTIHOP_COMES:
		if (red.gr_multihop_peer_exists)
			return false;
		red.gr_multihop_peer_exists = true;
		listnode_add(red.peer, &red_multihop);
		if (!gr_info->select_defer_over && !gr_info->t_select_deferral)
			bgp_gr_start_all_deferral_timers(&red);
		return true;
	case TABLE_MULTIHOP_END_OF_RIB:
		return red.gr_multihop_peer_exists && table_end_of_rib(&red_multihop);
	case TABLE_EVENTS:
		break;
	}
	return false;
}

/* a table that zebra waits for has something to come that ends its wait */
static bool table_can_end(void)
{
	return !table.pending || red.gr_info[AFI_IP][SAFI_UNICAST].t_route_select ||
	       BGP_GR_SELECT_DEFERRAL_TIMER_IS_RUNNING((&red), AFI_IP, SAFI_UNICAST) ||
	       event_is_scheduled(red.gr_info[AFI_IP][SAFI_UNICAST].t_fib_install) ||
	       bgp_gr_waits_for_evpn(&red, AFI_IP, SAFI_UNICAST);
}

static void table_other_families_end(void)
{
	afi_t afi;
	safi_t safi;

	FOREACH_AFI_SAFI_GR (afi, safi) {
		if (afi == AFI_IP && safi == SAFI_UNICAST)
			continue;
		red.gr_info[afi][safi].select_defer_over = true;
		bgp_do_deferred_path_selection(&red, afi, safi);
	}
}

/* false: the order cannot happen */
static bool table_order(int order, bool late_l3vni, char *what, size_t len)
{
	/* what has to come once, and what the timers and zebra do then */
	static const enum table_event last[] = {
		TABLE_EVPN_WAIT_ENDS, TABLE_LOAD_ENDS,	  TABLE_FIRST_TIMER, TABLE_SELECTS,
		TABLE_INSTALLED,      TABLE_SECOND_TIMER, TABLE_SELECTS,     TABLE_INSTALLED,
	};
	struct peer *peers[] = { &red_neighbor, &red_multihop };
	bool can = true;

	reset();
	what[0] = '\0';
	table.pending = table.complete = table.gives_up = table.late = false;
	table.wrong = NULL;
	COND_FLAG(red.flags, BGP_FLAG_SUPPRESS_FIB_PENDING, table.suppress);
	red.gr_multihop_peer_exists = false;
	red.l3vni = late_l3vni ? 0 : RED_L3VNI;
	evpn.gr_info[AFI_L2VPN][SAFI_EVPN].af_enabled = true;
	for (size_t i = 0; i < array_size(peers); i++)
		SET_FLAG(peers[i]->af_sflags[AFI_IP][SAFI_UNICAST], PEER_STATUS_GR_WAIT_EOR);
	if (table.neighbor)
		listnode_add(red.peer, &red_neighbor);

	for (size_t i = 0, rest = order; i < TABLE_LENGTH + array_size(last) && !table.wrong;
	     i++, rest /= TABLE_EVENTS) {
		enum table_event now = i < TABLE_LENGTH ? (enum table_event)(rest % TABLE_EVENTS)
							: last[i - TABLE_LENGTH];
		const uint32_t deferred = red.gr_info[AFI_IP][SAFI_UNICAST].gr_deferred;
		const bool can_now = table_happens(now);

		/* zebra answers for a route that is selected now, and is waited for */
		if (red.gr_info[AFI_IP][SAFI_UNICAST].gr_deferred < deferred)
			table.gives_up = false;
		if (!can_now) {
			if (i >= TABLE_LENGTH)
				continue;
			can = false;
			break;
		}
		if (i)
			strlcat(what, ", ", len);
		strlcat(what, table_event_names[now], len);
		/* and what zebra hears of it */
		words_go();
		if (!table.wrong && !table_can_end())
			table.wrong = "nothing ends its wait";
	}
	if (can && !table.wrong && !table.complete) {
		/* a neighbor can open the wait of a table without one until all others ended */
		table_other_families_end();
		words_go();
	}
	if (can && !table.wrong && !table.complete)
		table.wrong = "zebra does not hear that it is complete";

	bgp_dest_defer_end(table.route);
	bgp_dest_defer_end(table.import);
	UNSET_FLAG(table.route->flags, BGP_NODE_FIB_INSTALL_PENDING);
	UNSET_FLAG(table.import->flags, BGP_NODE_FIB_INSTALL_PENDING);
	list_delete_all_node(red.peer);
	return can;
}

static void table_neighbor(struct peer *peer, struct peer_connection *connection, bool multihop)
{
	peer->host = XSTRDUP(MTYPE_TMP, multihop ? "multihop neighbor of RED" : "neighbor of RED");
	peer->bgp = &red;
	peer->connection = connection;
	peer->ttl = multihop ? MAXTTL : BGP_DEFAULT_TTL;
	peer->flags = PEER_FLAG_CONFIG_NODE | PEER_FLAG_GRACEFUL_RESTART;
	peer->afc[AFI_IP][SAFI_UNICAST] = 1;
}

static void table_every_order(bool neighbor, bool suppress, bool late_l3vni)
{
	const char *wrongs[4] = {};
	size_t ran = 0, wrong = 0;
	int orders = 1;

	table.neighbor = neighbor;
	table.suppress = suppress;
	table_neighbor(&red_neighbor, &red_connection, false);
	table_neighbor(&red_multihop, &red_multihop_connection, true);
	table.route = red_routes(AFI_IP);
	table.import = bgp_node_get(red.rib[AFI_IP][SAFI_UNICAST],
				    &(struct prefix){ .family = AF_INET, .prefixlen = 24 });
	table.runs = true;

	for (int i = 0; i < TABLE_LENGTH; i++)
		orders *= TABLE_EVENTS;
	for (int order = 0; order < orders; order++) {
		char what[512];

		if (!table_order(order, late_l3vni, what, sizeof(what)))
			continue;
		ran++;
		if (!table.wrong)
			continue;
		wrong++;
		/* the first order of each kind of fault */
		for (size_t i = 0; i < array_size(wrongs) && wrongs[i] != table.wrong; i++) {
			if (wrongs[i])
				continue;
			wrongs[i] = table.wrong;
			printf("  %s: %s\n", table.wrong, what);
			break;
		}
	}
	if (wrong)
		printf("  %zu of %zu orders\n", wrong, ran);
	due("a wrong end of the table", wrong || !ran, false);

	table.runs = false;
	reset();
	red.gr_multihop_peer_exists = false;
	bgp_dest_unlock_node(table.import);
	red_routes_end(AFI_IP, table.route);
	XFREE(MTYPE_TMP, red_neighbor.host);
	XFREE(MTYPE_TMP, red_multihop.host);
}

static unsigned int bd_key(const void *arg)
{
	return ((const struct evpn_bd *)arg)->vni;
}

static bool bd_same(const void *one, const void *other)
{
	return one == other;
}

/*
 * The EVPN instance has no neighbor to wait for, and its bridge domain has more
 * deferred routes than one batch takes: the EVPN table is complete behind the
 * last batch.
 */
static void routes_of_a_bridge_domain(void)
{
	struct graceful_restart_info *gr_info = &evpn.gr_info[AFI_L2VPN][SAFI_EVPN];
	struct evpn_bd bd = { .vni = 100 };

	reset();
	bd.mac_table = bgp_table_init(&evpn, AFI_L2VPN, SAFI_EVPN);
	bd.ip_table = bgp_table_init(&evpn, AFI_L2VPN, SAFI_EVPN);
	evpn.evpn_bd_hash = hash_create(bd_key, bd_same, "bridge domains");
	(void)hash_get(evpn.evpn_bd_hash, &bd, hash_alloc_intern);
	for (uint32_t i = 0; i <= BGP_MAX_BEST_ROUTE_SELECT; i++) {
		struct prefix p = { .family = AF_INET, .prefixlen = 32 };

		p.u.prefix4.s_addr = htonl(i);
		/* the lock stays, there is no path to hold the destination */
		bgp_dest_defer(bgp_node_get(bd.mac_table, &p));
	}

	bgp_gr_peerless_start(&evpn);
	due("EVPN complete behind the first batch", completed(&evpn, AFI_L2VPN, SAFI_EVPN), false);
	due("a second batch to come", expired(&gr_info->t_route_select), true);
	due("EVPN has deferred routes", gr_info->gr_deferred, false);
	due("EVPN complete", completed(&evpn, AFI_L2VPN, SAFI_EVPN), true);

	hash_clean_and_free(&evpn.evpn_bd_hash, NULL);
	bgp_table_finish(&bd.mac_table);
	bgp_table_finish(&bd.ip_table);
}

/*
 * The rule itself: every state of a table is held by the first of what is open,
 * and the end of that one alone never opens an earlier one again.
 */
/* one connection to zebra was made */
int __wrap_bgp_zebra_num_connects(void)
{
	return 1;
}

/*
 * zebra has not answered about a next hop of bgp when the tables of bgp end
 * their own wait, behind the EVPN wait or in front of its end (evpn_later).
 */
static void question_open(struct bgp *bgp, bool evpn_later)
{
	struct prefix p = { .family = AF_INET, .prefixlen = 32 };
	struct bgp_path_info path = {};
	struct bgp_nexthop_cache *bnc;

	reset();
	wait_done(&evpn, AFI_L2VPN, SAFI_EVPN);
	if (!evpn_later)
		bgp_process_gr_deferral_complete(&evpn, AFI_L2VPN, SAFI_EVPN);
	wait_done(bgp, AFI_IP, SAFI_UNICAST);
	wait_done(bgp, AFI_IP6, SAFI_UNICAST);
	if (evpn_later)
		bgp_process_gr_deferral_complete(bgp, AFI_IP, SAFI_UNICAST);

	bnc = bnc_new(&bgp->nexthop_cache_table[AFI_IP], &p, 0, 0, false, false);
	SET_FLAG(bnc->flags, BGP_NEXTHOP_REGISTERED);
	LIST_INSERT_HEAD(&bnc->paths, &path, nh_thread);
	if (evpn_later && bgp != &evpn) {
		bgp_process_gr_deferral_complete(&evpn, AFI_L2VPN, SAFI_EVPN);
	} else {
		bgp_process_gr_deferral_complete(bgp, AFI_IP, SAFI_UNICAST);
		bgp_process_gr_deferral_complete(bgp, AFI_IP6, SAFI_UNICAST);
	}
	due("IPv4 complete with an open question", completed(bgp, AFI_IP, SAFI_UNICAST), false);
	due("IPv6 complete with an open question", completed(bgp, AFI_IP6, SAFI_UNICAST), false);

	LIST_REMOVE(&path, nh_thread);
	UNSET_FLAG(bnc->flags, BGP_NEXTHOP_REGISTERED);
	bnc_free(bnc);
	words_go();
	due("IPv4 complete behind the answer", completed(bgp, AFI_IP, SAFI_UNICAST), true);
	due("IPv6 complete behind the answer", completed(bgp, AFI_IP6, SAFI_UNICAST), true);
}

/* A gateway IP of RED waits for its judgment when the tables of RED end their own wait */
static void judgment_open(void)
{
	struct prefix p = { .family = AF_INET, .prefixlen = 32 };
	struct bgp_nexthop_cache *bnc;
	void (*run)(struct event *event);
	struct evpn_gw_work *work;
	struct event ev = {};

	reset();
	wait_done(&evpn, AFI_L2VPN, SAFI_EVPN);
	bgp_process_gr_deferral_complete(&evpn, AFI_L2VPN, SAFI_EVPN);
	wait_done(&red, AFI_IP, SAFI_UNICAST);
	bnc = bnc_new(&red.nexthop_cache_table[AFI_IP], &p, 0, 0, true, false);
	bnc->bgp = &red;
	bnc->gateway = evpn_gw_new(bnc);
	evpn_gw_changed(bnc->gateway);
	bgp_process_gr_deferral_complete(&red, AFI_IP, SAFI_UNICAST);
	due("IPv4 complete with a judgment due", completed(&red, AFI_IP, SAFI_UNICAST), false);

	work = red.evpn_gateways;
	ev.arg = work;
	run = work->t_judge->func;
	event_cancel(&work->t_judge);
	run(&ev);
	words_go();
	due("IPv4 complete behind the judgment", completed(&red, AFI_IP, SAFI_UNICAST), true);
	bnc_free(bnc);
}

static void every_hold(void)
{
	for (unsigned int bits = 0; bits < 1U << 9; bits++) {
		struct bgp_gr_table t = {
			.complete = bits & 1,
			.first_tier_over = bits & 2,
			.tiers_over = bits & 4,
			.installing = bits & 8,
			.deferred = bits & 16,
			.evpn_wait = bits & 32,
			.opened = bits & 64,
			.work_open = bits & 128,
			.answers_over = bits & 256,
		};
		enum bgp_gr_table_hold hold = bgp_gr_table_hold(&t);
		bool open = !t.first_tier_over || !t.tiers_over || t.installing || t.deferred ||
			    t.evpn_wait || (t.opened && t.work_open && !t.answers_over);
		char what[64];

		snprintfrr(what, sizeof(what), "state %#x complete, or completes", bits);
		due(what, hold == BGP_GR_HOLD_NONE || hold == BGP_GR_COMPLETE, t.complete || !open);
		snprintfrr(what, sizeof(what), "state %#x told once", bits);
		due(what, hold == BGP_GR_COMPLETE, t.complete);

		/* the ends come one by one, each of them once */
		for (int ends = 0; hold < BGP_GR_HOLD_NONE; ends++) {
			switch (hold) {
			case BGP_GR_HOLD_NEIGHBORS:
				t.tiers_over = t.first_tier_over;
				t.first_tier_over = true;
				break;
			case BGP_GR_HOLD_INSTALLATION:
				t.installing = false;
				break;
			case BGP_GR_HOLD_SELECTION:
				t.deferred = false;
				break;
			case BGP_GR_HOLD_ANSWERS:
				t.work_open = false;
				break;
			case BGP_GR_HOLD_EVPN:
				t.evpn_wait = false;
				break;
			case BGP_GR_HOLD_NONE:
			case BGP_GR_COMPLETE:
				break;
			}
			hold = bgp_gr_table_hold(&t);
			if (ends > 6) {
				due("an end of the wait", false, true);
				return;
			}
		}
		if (!t.complete)
			due("the table completes in the end", hold == BGP_GR_HOLD_NONE, true);
	}
}

/* what bgpd told zebra of routes */
static struct {
	unsigned int adds, deletes;
} told;

enum zclient_send_status __wrap_zclient_route_send(uint8_t cmd, struct zclient *zclient,
						   struct zapi_route *api)
{
	if (cmd == ZEBRA_ROUTE_ADD)
		told.adds++;
	else
		told.deletes++;
	return ZCLIENT_SEND_SUCCESS;
}

/* the tables of the configured distances are not made here */
uint8_t __wrap_bgp_distance_apply(const struct prefix *p, struct bgp_path_info *path, afi_t afi,
				  safi_t safi, struct bgp *bgp)
{
	return 0;
}

/*
 * A table that waits for zebra's answers serves the change of its only route.
 * zebra answers for a route it gets. It does not for one that the table map
 * keeps from it, whatever it had of the route before.
 */
static void table_map_and_answers(bool denied, bool had)
{
	struct graceful_restart_info *gr_info = &blue.gr_info[AFI_IP][SAFI_UNICAST];
	struct bgp_rmap *map = &blue.table_map[AFI_IP][SAFI_UNICAST];
	struct prefix p = { .family = AF_INET, .prefixlen = 32 };
	struct peer peer = { .bgp = &blue, .sort = BGP_PEER_EBGP, .ttl = BGP_DEFAULT_TTL };
	struct attr attr = { .nexthop.s_addr = htonl(0x0a000001) };
	struct bgp_path_info path = { .type = ZEBRA_ROUTE_BGP, .peer = &peer, .attr = &attr };
	struct bgp_dest *dest;

	reset();
	memset(&told, 0, sizeof(told));
	SET_FLAG(blue.flags, BGP_FLAG_SUPPRESS_FIB_PENDING);
	dest = bgp_node_get(blue.rib[AFI_IP][SAFI_UNICAST], &p);
	path.net = dest;
	dest->za_told = had;

	wait_done(&blue, AFI_IP, SAFI_UNICAST);
	bgp_zebra_update_fib_install_pending(dest, &blue, true);
	bgp_process_gr_deferral_complete(&blue, AFI_IP, SAFI_UNICAST);
	due("complete before zebra was told", completed(&blue, AFI_IP, SAFI_UNICAST), false);

	/* a name without a route map denies every route */
	if (denied)
		map->name = XSTRDUP(MTYPE_TMP, "absent");
	bgp_zebra_announce_actual(dest, &path, &blue);
	XFREE(MTYPE_TMP, map->name);

	due("zebra got the route", told.adds == 1, !denied);
	due("zebra lost the route", told.deletes == 1, denied);
	due("the table waits for an answer", gr_info->gr_route_fib_install_pending_cnt, !denied);
	due("the timer of the answers runs", event_is_scheduled(gr_info->t_fib_install), !denied);
	due("complete", completed(&blue, AFI_IP, SAFI_UNICAST), denied);

	bgp_zebra_update_fib_install_pending(dest, &blue, false);
	dest->za_told = false;
	bgp_dest_unlock_node(dest);
	bgp_table_finish(&blue.rib[AFI_IP][SAFI_UNICAST]);
	blue.rib[AFI_IP][SAFI_UNICAST] = bgp_table_init(&blue, AFI_IP, SAFI_UNICAST);
}

/*
 * A selected route of each family that goes to zebra. zebra answers for a route
 * of one of its tables, so a table of bgpd waits for those. A flowspec rule is
 * none.
 */
static void family_and_answers(afi_t afi, safi_t safi)
{
	struct bgp_table *before = blue.rib[afi][safi];
	struct prefix p = { .family = AF_INET, .prefixlen = 32 };
	struct bgp_path_info path = { .type = ZEBRA_ROUTE_BGP };
	bool answers = safi != SAFI_FLOWSPEC;
	struct bgp_dest *dest;

	reset();
	SET_FLAG(blue.flags, BGP_FLAG_SUPPRESS_FIB_PENDING);
	blue.rib[afi][safi] = bgp_table_init(&blue, afi, safi);
	dest = bgp_node_get(blue.rib[afi][safi], &p);
	path.net = dest;

	/* the route is not served before the end of the update delay */
	blue.main_zebra_update_hold = 1;
	bgp_zebra_route_install(dest, &path, &blue, true, NULL, false);
	blue.main_zebra_update_hold = 0;

	due("the table waits for an answer",
	    blue.gr_info[afi][safi].gr_route_fib_install_pending_cnt, answers);
	due("the route waits for an answer",
	    !!CHECK_FLAG(dest->flags, BGP_NODE_FIB_INSTALL_PENDING), answers);
	due("the route is advertised", bgp_check_advertise(&blue, dest, safi), !answers);
	due("the route is held back without the answer", bgp_check_withdrawal(&blue, dest, safi),
	    answers);

	bgp_zebra_update_fib_install_pending(dest, &blue, false);
	bgp_dest_unlock_node(dest);
	bgp_table_finish(&blue.rib[afi][safi]);
	blue.rib[afi][safi] = before;
}

/* a neighbor of BLUE, which gets the EVPN family by a commit in the wait */
static struct peer blue_neighbor;
static struct peer_connection blue_connection = { .peer = &blue_neighbor };

/* a commit gives the domain to BLUE, and its neighbor the family */
static void domain_moves_to_blue(void)
{
	blue_neighbor.afc[AFI_L2VPN][SAFI_EVPN] = 1;
	test_evpn_attached(&blue);
	bgp_gr_commit_ends();
	bgp_gr_evpn_wait_check();
	words_go();
}

/* default waits for EVPN and RED for its imports, BLUE has nobody with the family */
static void blue_has_no_evpn_neighbor(void)
{
	reset();
	XFREE(MTYPE_TMP, blue_neighbor.host);
	memset(&blue_neighbor, 0, sizeof(blue_neighbor));
	table_neighbor(&blue_neighbor, &blue_connection, false);
	blue_neighbor.bgp = &blue;
	SET_FLAG(blue_neighbor.af_sflags[AFI_IP][SAFI_UNICAST], PEER_STATUS_GR_WAIT_EOR);
	SET_FLAG(blue_neighbor.af_sflags[AFI_L2VPN][SAFI_EVPN], PEER_STATUS_GR_WAIT_EOR);
	listnode_add(blue.peer, &blue_neighbor);

	evpn.gr_info[AFI_L2VPN][SAFI_EVPN].af_enabled = true;
	bgp_gr_peerless_start(&red);
	bgp_gr_start_all_deferral_timers(&blue);
	/* the load's own commit, and with it the look at BLUE's neighbor */
	bgp_gr_commit_ends();
	words_go();
	due("BLUE IPv4 waits for its neighbor",
	    BGP_GR_SELECT_DEFERRAL_TIMER_IS_RUNNING((&blue), AFI_IP, SAFI_UNICAST), true);
	due("BLUE EVPN waits",
	    BGP_GR_SELECT_DEFERRAL_TIMER_IS_RUNNING((&blue), AFI_L2VPN, SAFI_EVPN), false);
	due("RED IPv4 complete", completed(&red, AFI_IP, SAFI_UNICAST), false);
}

static void the_domain_moves(void)
{
	begin("a commit in the wait gives the domain to an instance");
	blue_has_no_evpn_neighbor();
	domain_moves_to_blue();
	due("BLUE EVPN waits behind the commit",
	    BGP_GR_SELECT_DEFERRAL_TIMER_IS_RUNNING((&blue), AFI_L2VPN, SAFI_EVPN), true);
	due("the EVPN wait ended", bgp_gr_evpn_wait_ended(), false);
	due("RED IPv4 complete behind the commit", completed(&red, AFI_IP, SAFI_UNICAST), false);
	bgp_gr_end_of_rib_received(&blue_neighbor, AFI_L2VPN, SAFI_EVPN);
	words_go();
	due("the EVPN wait ended with End-of-RIB", bgp_gr_evpn_wait_ended(), true);
	due("RED IPv4 complete with End-of-RIB", completed(&red, AFI_IP, SAFI_UNICAST), true);

	/* its word is given, a neighbor that is new now is not waited for */
	SET_FLAG(blue_neighbor.af_sflags[AFI_L2VPN][SAFI_EVPN], PEER_STATUS_GR_WAIT_EOR);
	domain_moves_to_blue();
	due("BLUE EVPN waits again",
	    BGP_GR_SELECT_DEFERRAL_TIMER_IS_RUNNING((&blue), AFI_L2VPN, SAFI_EVPN), false);
	list_delete_all_node(blue.peer);
	end();

	begin("a commit gives the domain to an instance when no import waits");
	blue_has_no_evpn_neighbor();
	wait_done(&evpn, AFI_L2VPN, SAFI_EVPN);
	bgp_process_gr_deferral_complete(&evpn, AFI_L2VPN, SAFI_EVPN);
	words_go();
	due("RED IPv4 complete before the commit", completed(&red, AFI_IP, SAFI_UNICAST), true);
	domain_moves_to_blue();
	due("BLUE EVPN waits",
	    BGP_GR_SELECT_DEFERRAL_TIMER_IS_RUNNING((&blue), AFI_L2VPN, SAFI_EVPN), false);
	due("RED IPv4 complete", completed(&red, AFI_IP, SAFI_UNICAST), true);
	list_delete_all_node(blue.peer);
	end();
}

/* a commit takes RED out of EVPN, whose wait goes on */
static void red_leaves_evpn(void)
{
	red.l3vni = 0;
	bgp_gr_commit_ends();
	bgp_gr_evpn_wait_check();
	words_go();
	due("the EVPN wait ended", bgp_gr_evpn_wait_ended(), false);
}

/* RED and BLUE wait for the end of the EVPN wait alone, for no neighbor of their own. */
static void a_tenant_leaves(void)
{
	reset();
	blue.l3vni = RED_L3VNI + 1;
	evpn.gr_info[AFI_L2VPN][SAFI_EVPN].af_enabled = true;
	bgp_gr_peerless_start(&red);
	bgp_gr_peerless_start(&blue);
	bgp_gr_commit_ends();
	bgp_gr_evpn_wait_check();
	words_go();
	for (afi_t afi = AFI_IP; afi <= AFI_IP6; afi++) {
		due("RED complete in the wait", completed(&red, afi, SAFI_UNICAST), false);
		due("BLUE complete in the wait", completed(&blue, afi, SAFI_UNICAST), false);
	}
	red_leaves_evpn();
	for (afi_t afi = AFI_IP; afi <= AFI_IP6; afi++) {
		due("RED complete behind the commit", completed(&red, afi, SAFI_UNICAST), true);
		due("BLUE complete behind the commit", completed(&blue, afi, SAFI_UNICAST), false);
	}
	wait_done(&evpn, AFI_L2VPN, SAFI_EVPN);
	bgp_process_gr_deferral_complete(&evpn, AFI_L2VPN, SAFI_EVPN);
	due("BLUE IPv4 complete at the end", completed(&blue, AFI_IP, SAFI_UNICAST), true);
	blue.l3vni = 0;
}

/* The same with a deferred route in the table of RED: the commit has it selected. */
static void a_tenant_with_a_route_leaves(void)
{
	for (afi_t afi = AFI_IP; afi <= AFI_IP6; afi++) {
		struct graceful_restart_info *gr_info = &red.gr_info[afi][SAFI_UNICAST];

		reset();
		evpn.gr_info[AFI_L2VPN][SAFI_EVPN].af_enabled = true;
		bgp_gr_start_all_deferral_timers(&red);
		gr_info->gr_deferred = 1;
		bgp_gr_check_path_select(&red, afi, SAFI_UNICAST);
		bgp_gr_evpn_wait_check();
		due("RED selected in the EVPN wait", !!gr_info->t_route_select, false);
		red_leaves_evpn();
		due("RED selected behind the commit", !!gr_info->t_route_select, true);
	}
}

/*
 * The load is behind bgpd, default waits for EVPN and RED for its imports. BLUE
 * restarted for nobody, so none of its waits opened. A commit makes it a
 * restarter and gives it the domain, with a neighbor that owes End-of-RIB or
 * without one.
 */
static void the_domain_moves_to_an_unopened(bool neighbor)
{
	reset();
	blue.global_gr_present_state = GLOBAL_HELPER;
	evpn.gr_info[AFI_L2VPN][SAFI_EVPN].af_enabled = true;
	bgp_gr_peerless_start(&red);
	SET_FLAG(bm->flags, BM_FLAG_CONFIG_LOADED | BM_FLAG_LOAD_OVER);
	bgp_gr_commit_ends();
	words_go();
	due("BLUE EVPN opened with the load", blue.gr_info[AFI_L2VPN][SAFI_EVPN].af_enabled, false);

	blue.global_gr_present_state = GLOBAL_GR;
	XFREE(MTYPE_TMP, blue_neighbor.host);
	memset(&blue_neighbor, 0, sizeof(blue_neighbor));
	if (neighbor) {
		table_neighbor(&blue_neighbor, &blue_connection, false);
		blue_neighbor.bgp = &blue;
		SET_FLAG(blue_neighbor.af_sflags[AFI_L2VPN][SAFI_EVPN], PEER_STATUS_GR_WAIT_EOR);
		listnode_add(blue.peer, &blue_neighbor);
	}
	event_add_timer(master, window_ends, NULL, 3600, &blue.t_startup);
	domain_moves_to_blue();
	event_cancel(&blue.t_startup);
	due("a timer ends the wait of BLUE",
	    BGP_GR_SELECT_DEFERRAL_TIMER_IS_RUNNING((&blue), AFI_L2VPN, SAFI_EVPN), neighbor);
	due("the EVPN wait ended", bgp_gr_evpn_wait_ended(), !neighbor);
	due("RED IPv4 complete behind the commit", completed(&red, AFI_IP, SAFI_UNICAST),
	    !neighbor);
	if (neighbor)
		bgp_gr_end_of_rib_received(&blue_neighbor, AFI_L2VPN, SAFI_EVPN);
	words_go();
	due("RED IPv4 complete", completed(&red, AFI_IP, SAFI_UNICAST), true);
	list_delete_all_node(blue.peer);
}

/*
 * The first tier of default's EVPN table ended by its timer, a multihop
 * neighbor still owes End-of-RIB and a part of the routes is not selected yet.
 * A commit about something else ends then.
 */
static void a_commit_in_the_selection(void)
{
	struct graceful_restart_info *gr_info = &evpn.gr_info[AFI_L2VPN][SAFI_EVPN];
	struct peer_connection connection = {};
	struct peer far = {};

	reset();
	table_neighbor(&far, &connection, true);
	connection.peer = &far;
	far.bgp = &evpn;
	far.afc[AFI_L2VPN][SAFI_EVPN] = 1;
	SET_FLAG(far.af_sflags[AFI_L2VPN][SAFI_EVPN], PEER_STATUS_GR_WAIT_EOR);
	listnode_add(evpn.peer, &far);
	gr_info->af_enabled = true;
	bgp_gr_words_open(&evpn, AFI_L2VPN, SAFI_EVPN);
	bgp_gr_peerless_start(&red);
	SET_FLAG(bm->flags, BM_FLAG_CONFIG_LOADED | BM_FLAG_LOAD_OVER);
	bgp_gr_commit_ends();
	words_go();

	gr_info->select_defer_over = true;
	event_add_timer(bm->master, window_ends, NULL, 3600, &gr_info->t_route_select);
	bgp_gr_commit_ends();
	due("the selection goes on", event_is_scheduled(gr_info->t_route_select), true);
	due("the first tier is over", gr_info->select_defer_over, true);
	due("the EVPN table waits anew",
	    BGP_GR_SELECT_DEFERRAL_TIMER_IS_RUNNING((&evpn), AFI_L2VPN, SAFI_EVPN), false);
	event_cancel(&gr_info->t_route_select);
	list_delete_all_node(evpn.peer);
	XFREE(MTYPE_TMP, far.host);
}

/*
 * Two tables of the EVPN instance and one of a tenant wait: for a neighbor each,
 * and as the case has it for the selection of a route, for the installation of
 * what is selected and for the answer about a next hop. Everything that can end
 * a part of that comes in every order, a commit and a neighbor that goes among
 * them. Whoever comes last:
 *
 * - the end of one table does not ask the others without an end;
 * - a table completes once, and zebra hears it once;
 * - zebra is waited for no more behind the time for its installations, unless a
 *   route is selected after that;
 * - a table that is not complete has something to come that ends its wait, and in
 *   the end all are complete and the restart is over;
 * - a look asks for the next one only a few times in a row.
 */
enum ends_event {
	ENDS_DEFAULT_TIMER,
	ENDS_EVPN_TIMER,
	ENDS_RED_TIMER,
	ENDS_NEIGHBOR_GOES,
	ENDS_DEFAULT_SELECTS,
	ENDS_RED_SELECTS,
	ENDS_DEFAULT_INSTALLED,
	ENDS_RED_INSTALLED,
	ENDS_DEFAULT_INSTALL_TIMER,
	ENDS_RED_INSTALL_TIMER,
	ENDS_DEFAULT_ANSWER,
	ENDS_RED_ANSWER,
	ENDS_LOOK,
	ENDS_ANSWERS_OVER,
	ENDS_COMMIT,
	ENDS_L3VNI_GOES,
	ENDS_EVENTS
};

static const char *const ends_event_names[ENDS_EVENTS] = {
	"the timer of default",
	"the timer of EVPN",
	"the timer of RED",
	"the neighbor of default goes",
	"default selects",
	"RED selects",
	"the routes of default are installed",
	"the routes of RED are installed",
	"the timer of the installations of default",
	"the timer of the installations of RED",
	"the answer for default",
	"the answer for RED",
	"the look",
	"the time for the answers is over",
	"a commit",
	"a commit takes the L3VNI of RED",
};

#define ENDS_LENGTH 4
/*
 * No event asks a table more often: the two of default can end by one, and each
 * end asks all of them again until none of them moves.
 */
#define ENDS_STEPS 32
#define ENDS_TIME  10
/* as often the timers and zebra are asked for what is left */
#define ENDS_ROUNDS 16

enum { ENDS_DEFAULT, ENDS_EVPN, ENDS_RED, ENDS_TABLES };

static struct ends_table {
	struct bgp *bgp;
	afi_t afi;
	safi_t safi;
	/* selected behind the wait, and one that has no valid next hop before the answer */
	struct bgp_dest *route, *late;
	struct bgp_nexthop_cache *bnc;
	struct bgp_path_info path;
	unsigned int pending, complete;
	bool ended, given_up;
} ends_tables[ENDS_TABLES] = {
	[ENDS_DEFAULT] = { .bgp = &evpn, .afi = AFI_IP, .safi = SAFI_UNICAST },
	[ENDS_EVPN] = { .bgp = &evpn, .afi = AFI_L2VPN, .safi = SAFI_EVPN },
	[ENDS_RED] = { .bgp = &red, .afi = AFI_IP, .safi = SAFI_UNICAST },
};

static struct graceful_restart_info *ends_info(const struct ends_table *t)
{
	return &t->bgp->gr_info[t->afi][t->safi];
}

static void ends_said(const struct bgp *bgp, afi_t afi, safi_t safi,
		      enum zserv_client_capabilities type)
{
	for (size_t i = 0; many.runs && i < ENDS_TABLES; i++) {
		struct ends_table *t = &ends_tables[i];

		if (t->bgp != bgp || t->afi != afi || t->safi != safi)
			continue;
		t->pending += type == ZEBRA_CLIENT_ROUTE_UPDATE_PENDING;
		t->complete += type == ZEBRA_CLIENT_ROUTE_UPDATE_COMPLETE;
	}
}

/* a table that goes on comes by here */
void __wrap_bgp_send_delayed_eor(struct bgp *bgp)
{
	if (many.runs && ++many.steps > ENDS_STEPS) {
		printf("  the tables are asked without an end: %s\n", many.order);
		case_bad = 1;
		end();
		exit(1);
	}
	__real_bgp_send_delayed_eor(bgp);
}

static void ends_route_comes(struct ends_table *t, struct bgp_dest *dest)
{
	if (BGP_GR_SELECT_DEFERRAL_TIMER_IS_RUNNING(t->bgp, t->afi, t->safi) ||
	    bgp_gr_waits_for_evpn(t->bgp, t->afi, t->safi))
		bgp_dest_defer(dest);
	else
		__wrap_bgp_process_main_one(t->bgp, dest, t->afi, t->safi);
}

static void ends_ask_zebra(struct ends_table *t)
{
	struct prefix p = { .family = AF_INET, .prefixlen = 32 };

	t->bnc = bnc_new(&t->bgp->nexthop_cache_table[AFI_IP], &p, 0, 0, false, false);
	SET_FLAG(t->bnc->flags, BGP_NEXTHOP_REGISTERED);
	LIST_INSERT_HEAD(&t->bnc->paths, &t->path, nh_thread);
}

/* false: nothing was asked. A route that comes behind the answer is a new one. */
static bool ends_answer(struct ends_table *t, bool route)
{
	if (!t->bnc)
		return false;
	LIST_REMOVE(&t->path, nh_thread);
	UNSET_FLAG(t->bnc->flags, BGP_NEXTHOP_REGISTERED);
	bnc_free(t->bnc);
	t->bnc = NULL;
	if (route)
		ends_route_comes(t, t->late);
	return true;
}

static bool ends_wait_timer(struct ends_table *t)
{
	return expired(&ends_info(t)->t_select_deferral) ||
	       expired(&ends_info(t)->t_select_deferral_tier2);
}

static bool ends_selects(struct ends_table *t)
{
	if (ends_info(t)->gr_deferred)
		t->given_up = false;
	return expired(&ends_info(t)->t_route_select);
}

static bool ends_installed(struct ends_table *t)
{
	struct bgp_dest *dests[] = { t->route, t->late };
	bool any = false;

	for (size_t i = 0; i < array_size(dests); i++) {
		if (!CHECK_FLAG(dests[i]->flags, BGP_NODE_FIB_INSTALL_PENDING))
			continue;
		any = true;
		t->given_up = false;
		bgp_dest_decrement_gr_fib_install_pending_count(dests[i]);
		UNSET_FLAG(dests[i]->flags, BGP_NODE_FIB_INSTALL_PENDING);
	}
	return any;
}

static bool ends_install_timer(struct ends_table *t)
{
	if (!event_is_scheduled(ends_info(t)->t_fib_install))
		return false;
	t->given_up = true;
	return expired(&ends_info(t)->t_fib_install);
}

static bool ends_answers_over(void)
{
	bool any = false;

	for (size_t i = 0; i < ENDS_TABLES; i++) {
		struct graceful_restart_info *gr_info = ends_info(&ends_tables[i]);

		if (!gr_info->answers_since || gr_info->route_sync_tier2)
			continue;
		any = true;
		gr_info->answers_since = monotime(NULL) - ENDS_TIME;
	}
	return any && (expired(&bm->t_gr_words) || expired(&bm->t_gr_look_again));
}

/* false: it cannot happen now */
static bool ends_happens(enum ends_event now)
{
	struct ends_table *of_default = &ends_tables[ENDS_DEFAULT];
	struct ends_table *of_red = &ends_tables[ENDS_RED];

	switch (now) {
	case ENDS_DEFAULT_TIMER:
		return ends_wait_timer(of_default);
	case ENDS_EVPN_TIMER:
		return ends_wait_timer(&ends_tables[ENDS_EVPN]);
	case ENDS_RED_TIMER:
		return ends_wait_timer(of_red);
	case ENDS_NEIGHBOR_GOES:
		if (!listcount(evpn.peer))
			return false;
		list_delete_all_node(evpn.peer);
		bgp_gr_waits_ask(&evpn);
		return true;
	case ENDS_DEFAULT_SELECTS:
		return ends_selects(of_default);
	case ENDS_RED_SELECTS:
		return ends_selects(of_red);
	case ENDS_DEFAULT_INSTALLED:
		return ends_installed(of_default);
	case ENDS_RED_INSTALLED:
		return ends_installed(of_red);
	case ENDS_DEFAULT_INSTALL_TIMER:
		return ends_install_timer(of_default);
	case ENDS_RED_INSTALL_TIMER:
		return ends_install_timer(of_red);
	case ENDS_DEFAULT_ANSWER:
		return ends_answer(of_default, true);
	case ENDS_RED_ANSWER:
		return ends_answer(of_red, true);
	case ENDS_LOOK:
		if (!expired(&bm->t_gr_words) && !expired(&bm->t_gr_look_again) &&
		    STAILQ_EMPTY(&marks))
			return false;
		words_go();
		return true;
	case ENDS_ANSWERS_OVER:
		return ends_answers_over();
	case ENDS_L3VNI_GOES:
		if (!red.l3vni)
			return false;
		red.l3vni = 0;
		fallthrough;
	case ENDS_COMMIT:
		bgp_gr_commit_ends();
		bgp_gr_evpn_wait_check();
		return true;
	case ENDS_EVENTS:
		break;
	}
	return false;
}

/* NULL: nothing is wrong behind an event */
static const char *ends_wrong(void)
{
	const bool look = event_is_scheduled(bm->t_gr_words) ||
			  event_is_scheduled(bm->t_gr_look_again);

	for (size_t i = 0; i < ENDS_TABLES; i++) {
		struct ends_table *t = &ends_tables[i];
		const struct graceful_restart_info *gr_info = ends_info(t);
		const bool waits = BGP_GR_SELECT_DEFERRAL_TIMER_IS_RUNNING(t->bgp, t->afi, t->safi);

		if (t->ended && !gr_info->route_sync_tier2)
			return "a table that is complete waits again";
		t->ended = gr_info->route_sync_tier2;
		if (t->pending > 1 || t->complete > 1)
			return "zebra hears a word of a table again";
		if (t->ended && gr_info->gr_deferred)
			return "complete with a route left to select";
		if (t->given_up && event_is_scheduled(gr_info->t_fib_install))
			return "zebra is waited for again behind the time for it";
		if (!t->ended && !waits && !event_is_scheduled(gr_info->t_route_select) &&
		    !event_is_scheduled(gr_info->t_fib_install) &&
		    !(gr_info->answers_since && look) && bgp_gr_evpn_wait_ended())
			return "nothing ends the wait of a table";
	}
	return NULL;
}

static void ends_begin(unsigned int open, bool deferred)
{
	reset();
	many.steps = 0;
	many.order[0] = '\0';
	for (size_t i = 0; i < ENDS_TABLES; i++) {
		struct ends_table *t = &ends_tables[i];

		t->pending = t->complete = 0;
		t->ended = t->given_up = false;
		COND_FLAG(t->bgp->flags, BGP_FLAG_SUPPRESS_FIB_PENDING, many.suppress);
		SET_FLAG(red_neighbor.af_sflags[t->afi][t->safi], PEER_STATUS_GR_WAIT_EOR);
	}
	SET_FLAG(red_multihop.af_sflags[AFI_IP][SAFI_UNICAST], PEER_STATUS_GR_WAIT_EOR);
	listnode_add(evpn.peer, &red_neighbor);
	listnode_add(red.peer, &red_multihop);
	for (size_t i = 0; i < ENDS_TABLES; i++) {
		struct ends_table *t = &ends_tables[i];

		(void)bgp_gr_wait_open(t->bgp, t->afi, t->safi, BGP_GR_OPENER_LOAD, true);
		if (t->route && deferred)
			bgp_dest_defer(t->route);
		if (t->route && (open & (1U << i)))
			ends_ask_zebra(t);
	}
	SET_FLAG(bm->flags, BM_FLAG_CONFIG_LOADED | BM_FLAG_LOAD_OVER);
	bgp_gr_commit_ends();
	words_go();
}

/* zebra and the timers do what is left. NULL: all is complete */
static const char *ends_rest(void)
{
	const char *wrong = NULL;
	bool any = true;

	for (int i = 0; any && !wrong; i++) {
		any = false;
		if (i == ENDS_ROUNDS)
			return "something goes on without an end";
		for (enum ends_event now = 0; now < ENDS_COMMIT && !wrong; now++) {
			many.steps = 0;
			if (!ends_happens(now))
				continue;
			any = true;
			wrong = ends_wrong();
		}
	}
	for (size_t i = 0; i < ENDS_TABLES && !wrong; i++)
		if (!ends_tables[i].ended || ends_tables[i].complete != 1)
			wrong = "zebra does not hear that a table is complete";
	if (!wrong && !CHECK_FLAG(bm->flags, BM_FLAG_GR_COMPLETE))
		wrong = "the restart does not end";
	return wrong;
}

static void ends_order_over(void)
{
	for (size_t i = 0; i < ENDS_TABLES; i++) {
		struct ends_table *t = &ends_tables[i];
		struct bgp_dest *dests[] = { t->route, t->late };

		if (!t->route)
			continue;
		(void)ends_answer(t, false);
		for (size_t k = 0; k < array_size(dests); k++) {
			bgp_dest_defer_end(dests[k]);
			UNSET_FLAG(dests[k]->flags, BGP_NODE_FIB_INSTALL_PENDING);
		}
	}
	list_delete_all_node(evpn.peer);
	list_delete_all_node(red.peer);
}

/* open: the tables with a question to zebra, by their bit */
static void ends_every_order(unsigned int open, bool deferred, bool suppress)
{
	enum ends_event order[ENDS_LENGTH] = {};
	size_t ran = 0, wrongs = 0;
	int at;

	many.runs = true;
	many.suppress = suppress;
	do {
		const char *wrong = NULL;

		ends_begin(open, deferred);
		for (at = 0; at < ENDS_LENGTH && !wrong; at++) {
			many.steps = 0;
			strlcat(many.order, at ? ", " : "", sizeof(many.order));
			strlcat(many.order, ends_event_names[order[at]], sizeof(many.order));
			if (!ends_happens(order[at]))
				break;
			wrong = ends_wrong();
		}
		/* what cannot happen here cannot with another end of the order either */
		if (at == ENDS_LENGTH || wrong)
			ran++;
		if (at == ENDS_LENGTH && !wrong)
			wrong = ends_rest();
		ends_order_over();
		if (wrong && !wrongs++)
			printf("  %s: %s\n", wrong, many.order);

		at = MIN(at, ENDS_LENGTH - 1);
		for (int i = at + 1; i < ENDS_LENGTH; i++)
			order[i] = 0;
		while (at >= 0 && ++order[at] == ENDS_EVENTS)
			order[at--] = 0;
	} while (at >= 0);
	many.runs = many.suppress = false;

	if (wrongs)
		printf("  %zu of %zu orders\n", wrongs, ran);
	due("a wrong end of the tables", wrongs || !ran, false);
}

static void tables_end_in_every_order(void)
{
	/* no question, one of default, one of RED, one of each */
	static const unsigned int questions[] = { 0, 1U << ENDS_DEFAULT, 1U << ENDS_RED,
						  1U << ENDS_DEFAULT | 1U << ENDS_RED };
	const struct prefix late = { .family = AF_INET, .prefixlen = 24 };
	const struct prefix p = { .family = AF_INET, .prefixlen = 16 };

	table_neighbor(&red_neighbor, &red_connection, false);
	red_neighbor.bgp = &evpn;
	red_neighbor.afc[AFI_L2VPN][SAFI_EVPN] = 1;
	table_neighbor(&red_multihop, &red_multihop_connection, false);
	evpn.select_defer_time = red.select_defer_time = ENDS_TIME;
	for (size_t i = 0; i < ENDS_TABLES; i++) {
		struct ends_table *t = &ends_tables[i];

		if (t->safi != SAFI_UNICAST)
			continue;
		t->route = bgp_node_get(t->bgp->rib[t->afi][t->safi], &p);
		t->late = bgp_node_get(t->bgp->rib[t->afi][t->safi], &late);
	}

	for (unsigned int i = 0; i < 4 * array_size(questions); i++) {
		static char name[128];
		const unsigned int open = questions[i / 4];

		snprintfrr(name, sizeof(name), "tables end in every order%s%s%s%s",
			   open & (1U << ENDS_DEFAULT) ? ", a question of default" : "",
			   open & (1U << ENDS_RED) ? ", a question of RED" : "",
			   i & 1 ? ", deferred routes" : "", i & 2 ? ", fib suppress" : "");
		begin(name);
		ends_every_order(open, i & 1, i & 2);
		end();
	}

	reset();
	for (size_t i = 0; i < ENDS_TABLES; i++) {
		if (!ends_tables[i].route)
			continue;
		bgp_dest_unlock_node(ends_tables[i].route);
		bgp_dest_unlock_node(ends_tables[i].late);
	}
	XFREE(MTYPE_TMP, red_neighbor.host);
	XFREE(MTYPE_TMP, red_multihop.host);
	evpn.select_defer_time = red.select_defer_time = 3600;
}

/* a load of the configuration runs */
static bool loading;

bool __wrap_bgp_config_inprocess(void)
{
	return loading;
}

static bool restart_runs(void)
{
	return bgp_gr_restart_look() && bgp_in_graceful_restart();
}

/* bgpd -K: what its restart waits for, and that it ends by itself without that. */
static void restart_of_bgpd(void)
{
	begin("the restart of bgpd waits for the load and for the open tables");
	reset();
	due("runs in the load", restart_runs(), true);
	bgp_gr_start_all_deferral_timers(&red);
	SET_FLAG(bm->flags, BM_FLAG_LOAD_OVER);
	due("runs while RED waits", restart_runs(), true);
	/* the word is given by the look that follows */
	due("RED pending", bgp_gr_tables_open(&red), true);
	bgp_gr_info_timers_cancel(&red.gr_info[AFI_IP][SAFI_UNICAST]);
	SET_FLAG(red.flags, BGP_FLAG_DELETE_IN_PROGRESS);
	due("runs behind the end of RED", restart_runs(), false);
	due("over", bgp_is_graceful_restart_complete(), true);
	UNSET_FLAG(red.flags, BGP_FLAG_DELETE_IN_PROGRESS);
	end();

	begin("a load whose time is up is a load that is over");
	reset();
	SET_FLAG(bm->flags, BM_FLAG_LOAD_OVER);
	due("runs without a table", restart_runs(), false);
	end();

	begin("the restart of bgpd waits for a second load too");
	reset();
	bgp_gr_start_all_deferral_timers(&red);
	SET_FLAG(bm->flags, BM_FLAG_LOAD_OVER);
	due("runs while RED waits", restart_runs(), true);
	loading = true;
	SET_FLAG(red.flags, BGP_FLAG_DELETE_IN_PROGRESS);
	due("runs behind the end of RED, in the load", restart_runs(), true);
	due("over", bgp_is_graceful_restart_complete(), false);
	loading = false;
	due("runs behind the load", restart_runs(), false);
	UNSET_FLAG(red.flags, BGP_FLAG_DELETE_IN_PROGRESS);
	end();

	begin("the restart of bgpd looks again by itself");
	reset();
	bgp_gr_start_all_deferral_timers(&red);
	SET_FLAG(bm->flags, BM_FLAG_LOAD_OVER);
	bgp_gr_words_ask();
	words_go();
	due("the next look comes", event_is_scheduled(bm->t_gr_look_again), true);
	event_cancel(&bm->t_gr_look_again);
	end();
}

/* The window of an instance does not go by the rest of bgpd. */
static void window_of_an_instance(void)
{
	begin("no wait opens because the rest of bgpd restarts");
	reset();
	bgp_gr_start_all_deferral_timers(&red);
	test_evpn_attached(&blue);
	due("BLUE's wait can open in the load", bgp_gr_wait_can_open(&blue), true);
	due("RED waits for it", bgp_gr_evpn_wait_ended(), false);
	SET_FLAG(bm->flags, BM_FLAG_CONFIG_LOADED | BM_FLAG_LOAD_OVER);
	due("bgpd restarts", bgp_in_graceful_restart(), true);
	due("BLUE's wait can open behind it", bgp_gr_wait_can_open(&blue), false);
	due("RED waits for none", bgp_gr_evpn_wait_ended(), true);
	bgp_gr_commit_ends();
	due("BLUE's wait is open", blue.gr_info[AFI_L2VPN][SAFI_EVPN].af_enabled, false);

	event_add_timer(master, window_ends, NULL, 3600, &blue.t_startup);
	due("BLUE's wait can open in its startup", bgp_gr_wait_can_open(&blue), true);
	event_cancel(&blue.t_startup);
	(void)bgp_gr_wait_open(&blue, AFI_IP, SAFI_UNICAST, BGP_GR_OPENER_LOAD, true);
	due("BLUE's wait can open while another one of it is", bgp_gr_wait_can_open(&blue), true);
	end();

	begin("a table without a wait has no second tier");
	reset();
	bgp_start_tier2_deferral_timer(&red, AFI_IP, SAFI_UNICAST);
	due("a timer runs", !!red.gr_info[AFI_IP][SAFI_UNICAST].t_select_deferral_tier2, false);
	reset();
	test_evpn_attached(&evpn);
	end();
}

/*
 * The sessions of an instance can come up before the load of the files ends. The
 * neighbor of the EVPN table is behind the others, and has none yet.
 */
static void a_session_in_front_of_the_load(void)
{
	afi_t afi;
	safi_t safi;

	begin("an unopened table with a neighbor to wait for can still open");
	reset();
	UNSET_FLAG(bm->flags, BM_FLAG_GRACEFUL_RESTART);
	event_add_timer(master, window_ends, NULL, 3600, &evpn.t_startup);
	XFREE(MTYPE_TMP, blue_neighbor.host);
	memset(&blue_neighbor, 0, sizeof(blue_neighbor));
	table_neighbor(&blue_neighbor, &blue_connection, true);
	blue_neighbor.bgp = &evpn;
	blue_neighbor.afc[AFI_IP][SAFI_UNICAST] = 0;
	blue_neighbor.afc[AFI_L2VPN][SAFI_EVPN] = 1;
	SET_FLAG(blue_neighbor.af_sflags[AFI_L2VPN][SAFI_EVPN], PEER_STATUS_GR_WAIT_EOR);
	listnode_add(evpn.peer, &blue_neighbor);
	bgp_gr_peerless_start(&red);

	/* a near neighbor with IPv4 alone comes up, and sends End-of-RIB */
	(void)bgp_gr_wait_open(&evpn, AFI_IP, SAFI_UNICAST, BGP_GR_OPENER_NEIGHBOR, true);
	FOREACH_AFI_SAFI_GR (afi, safi)
		if (afi != AFI_IP || safi != SAFI_UNICAST)
			bgp_gr_check_path_select(&evpn, afi, safi);
	bgp_gr_check_path_select(&evpn, AFI_IP, SAFI_UNICAST);
	words_go();
	due("the wait for EVPN can open", bgp_gr_wait_can_open(&evpn), true);
	due("it ended", bgp_gr_evpn_wait_ended(), false);
	due("RED IPv4 complete in front of it", completed(&red, AFI_IP, SAFI_UNICAST), false);

	/* over the routes of that one the other session comes up */
	due("it opens with the session",
	    bgp_gr_wait_open(&evpn, AFI_L2VPN, SAFI_EVPN, BGP_GR_OPENER_NEIGHBOR, true), true);
	bgp_gr_end_of_rib_received(&blue_neighbor, AFI_L2VPN, SAFI_EVPN);
	words_go();
	due("it ended with End-of-RIB", bgp_gr_evpn_wait_ended(), true);
	due("RED IPv4 complete", completed(&red, AFI_IP, SAFI_UNICAST), true);
	event_cancel(&evpn.t_startup);
	list_delete_all_node(evpn.peer);
	end();
}

/* a commit runs */
static bool commit_runs;

bool __wrap_bgp_commit_held(void)
{
	return commit_runs;
}

/*
 * The domain leaves BLUE in a commit, and is attached to it again or to none.
 * The table of the default instance is open where that of BLUE is not, and the
 * other way round: its answer is never the right one.
 */
static void domain_leaves_in_a_commit(bool ended, bool again)
{
	struct bgp *done = ended ? &blue : &evpn, *open = ended ? &evpn : &blue;
	char name[96];

	snprintfrr(name, sizeof(name), "the domain leaves %s its wait and is attached %s",
		   ended ? "behind" : "in", again ? "again" : "nowhere");
	begin(name);
	reset();
	test_evpn_attached(&blue);
	wait_done(done, AFI_L2VPN, SAFI_EVPN);
	done->gr_info[AFI_L2VPN][SAFI_EVPN].route_sync = true;
	done->gr_info[AFI_L2VPN][SAFI_EVPN].route_sync_tier2 = true;
	open->gr_info[AFI_L2VPN][SAFI_EVPN].af_enabled = true;
	open->gr_info[AFI_L2VPN][SAFI_EVPN].select_defer_over = true;
	due("the wait ended in front of the commit", bgp_gr_evpn_wait_ended(), ended);

	commit_runs = true;
	bgp_gr_evpn_wait_leaves();
	due("it ended while the domain leaves", bgp_gr_evpn_wait_ended(), ended);
	test_evpn_detached();
	due("it ended between the two", bgp_gr_evpn_wait_ended(), ended);
	due("RED puts an import off", bgp_gr_waits_for_evpn(&red, AFI_IP, SAFI_UNICAST), !ended);
	bgp_gr_evpn_wait_check();
	due("a table of the default instance is complete by it",
	    completed(&evpn, AFI_L2VPN, SAFI_EVPN), !ended);
	if (again) {
		test_evpn_attached(&blue);
		due("it ended with the domain back", bgp_gr_evpn_wait_ended(), ended);
	}
	commit_runs = false;
	bgp_gr_evpn_wait_check();
	/* where no domain runs the default instance speaks for EVPN */
	due("it ended behind the commit", bgp_gr_evpn_wait_ended(), again == ended);

	/* the next commit, which leaves nothing */
	commit_runs = true;
	due("it ended in the next commit", bgp_gr_evpn_wait_ended(), again == ended);
	commit_runs = false;
	end();
}

static void domain_leaves(void)
{
	for (int way = 0; way < 4; way++)
		domain_leaves_in_a_commit(way & 1, way & 2);
}

static void one_table_and_its_waits(void)
{
	begin("no EVPN instance holds no table");
	reset();
	/* no domain runs, and there is no default instance */
	test_evpn_detached();
	evpn.inst_type = BGP_INSTANCE_TYPE_VRF;
	due("the EVPN wait ended", bgp_gr_evpn_wait_ended(), true);
	due("RED IPv4 waits", bgp_gr_waits_for_evpn(&red, AFI_IP, SAFI_UNICAST), false);
	evpn.inst_type = BGP_INSTANCE_TYPE_DEFAULT;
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

	restart_of_bgpd();
	window_of_an_instance();
	a_session_in_front_of_the_load();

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

	begin("a later load opens no wait again, no neighbor");
	reset();
	bgp_gr_peerless_start(&blue);
	pending_said = 0;
	bgp_gr_peerless_start(&blue);
	due("zebra hears of a new wait", pending_said, false);
	due("BLUE IPv4 complete", completed(&blue, AFI_IP, SAFI_UNICAST), true);
	end();

	begin("a load ends the wait for neighbors that are shut now");
	reset();
	bgp_gr_start_all_deferral_timers(&blue);
	due("BLUE IPv4 complete", completed(&blue, AFI_IP, SAFI_UNICAST), false);
	bgp_gr_peerless_start(&blue);
	due("BLUE IPv4 complete", completed(&blue, AFI_IP, SAFI_UNICAST), true);
	due("BLUE IPv4 waits for its timer",
	    event_is_scheduled(blue.gr_info[AFI_IP][SAFI_UNICAST].t_select_deferral), false);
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

	the_domain_moves();

	begin("a commit in the wait takes a tenant out of EVPN");
	a_tenant_leaves();
	end();
	begin("a commit in the wait takes a tenant with a route out of EVPN");
	a_tenant_with_a_route_leaves();
	end();
	begin("a commit gives the domain to an instance that opened no wait");
	the_domain_moves_to_an_unopened(true);
	end();
	begin("a commit gives the domain to an instance without a wait or a neighbor");
	the_domain_moves_to_an_unopened(false);
	end();
	begin("a commit about something else leaves the selection alone");
	a_commit_in_the_selection();
	end();

	begin("a table waits for the answer for a route zebra got");
	table_map_and_answers(false, false);
	table_map_and_answers(false, true);
	end();

	begin("a table waits for no answer for a route its table map denies");
	table_map_and_answers(true, false);
	table_map_and_answers(true, true);
	end();

	begin("a route waits for an answer where zebra gives one");
	family_and_answers(AFI_IP, SAFI_UNICAST);
	family_and_answers(AFI_IP, SAFI_MULTICAST);
	end();

	begin("a flowspec rule waits for no answer");
	family_and_answers(AFI_IP, SAFI_FLOWSPEC);
	family_and_answers(AFI_IP6, SAFI_FLOWSPEC);
	end();

	begin("a table is complete when nothing holds it");
	every_hold();
	end();

	begin("a table waits for the open questions of a tenant");
	question_open(&red, false);
	question_open(&red, true);
	end();

	begin("a table waits for the open questions of the EVPN instance");
	question_open(&evpn, false);
	end();

	begin("a table waits for the judgment of a gateway IP");
	judgment_open();
	end();

	begin("every route of a bridge domain is selected before EVPN is complete");
	routes_of_a_bridge_domain();
	end();

	begin("a table ends in every order, no neighbor");
	table_every_order(false, false, false);
	end();

	begin("a table ends in every order, no neighbor, fib suppress");
	table_every_order(false, true, false);
	end();

	begin("a table ends in every order, a neighbor");
	table_every_order(true, false, false);
	end();

	begin("a table ends in every order, a neighbor, fib suppress");
	table_every_order(true, true, false);
	end();
}

/* the same, and the instance gets its L3VNI on the way */
static void one_table_with_a_late_l3vni(void)
{
	begin("a table ends in every order, no neighbor, a late L3VNI");
	table_every_order(false, false, true);
	end();

	begin("a table ends in every order, a neighbor, a late L3VNI");
	table_every_order(true, false, true);
	end();

	begin("a table ends in every order, a neighbor, a late L3VNI, fib suppress");
	table_every_order(true, true, true);
	end();
}

int main(void)
{
	/* a case that never ends or aborts leaves the lines in front of it */
	setvbuf(stdout, NULL, _IOLBF, 0);
	master = event_master_create(NULL);
	bm = &test_bm;
	bm->master = master;
	bm->bgp = list_new();
	zebra_announce_init(&bm->zebra_announce_head);
	zebra_announce_init(&bm->zebra_announce_early_head);
	instance(&evpn, "VRF default", BGP_INSTANCE_TYPE_DEFAULT, VRF_DEFAULT, 4000);
	instance(&red, "VRF RED", BGP_INSTANCE_TYPE_VRF, 3, RED_L3VNI);
	instance(&blue, "VRF BLUE", BGP_INSTANCE_TYPE_VRF, 4, 0);

	if (GR_EVPN_ENDS) {
		one_table_with_a_late_l3vni();
		tables_end_in_every_order();
	} else {
		one_table_and_its_waits();
		domain_leaves();
	}

	reset();
	return failed;
}
