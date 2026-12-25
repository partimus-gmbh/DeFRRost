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
 * The end of the instance takes its routes away behind the end of its
 * timers, and the last route of a table can complete the selection of
 * another one, which walks the instances that still have deferred routes.
 * An instance that ends starts no timer, by that walk or by itself.
 *
 * A neighbor whose session ends while it can restart waits for its restart
 * timer, and for the long-lived stale timer of a family that has one. The
 * end of the wait takes a neighbor of a listen range away. It has no route
 * here, so nothing but the timer's own code can still refer to it: a use
 * after the delete is a use of freed memory (AddressSanitizer).
 *
 * The wait of a family has two tiers, one for the neighbors that are directly
 * connected and one behind it for the multihop ones, with a timer each. A
 * table with a neighbor of both kinds is taken through every sequence of
 * EVENTS_IN_A_ROW events, with and without the routes that are advertised
 * only once they are installed. After each event:
 *
 * - a tier that has ended does not open again, also not at the end of a load;
 * - the timer of the first tier runs no longer than its tier, so it defers no
 *   route of a table that waits for installations or is complete;
 * - when nothing but the timers goes on, each expires once at most and the
 *   table is complete.
 *
 * Who is waited for is asked of two and three neighbors, through every order
 * of what can happen to them (neighbor_cases()).
 */

#include <zebra.h>

#include "frrevent.h"
#include "frr_pthread.h"
#include "if.h"
#include "memory.h"
#include "sockunion.h"
#include "vrf.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_bfd.h"
#include "bgpd/bgp_fsm.h"
#include "bgpd/bgp_gr_words.h"
#include "bgpd/bgp_instance_cfg.h"
#include "bgpd/bgp_packet.h"
#include "bgpd/bgp_path.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_table.h"
#include "bgpd/bgp_vty.h"
#include "bgpd/bgp_zebra.h"

#include "tests/bgpd/test_bgp_model_process.h"

#define BGP_OF_VRF(body)                                                                          \
	"\"frr-vrf:vrf\":[{\"name\":\"default\",\"type\":\"shared\",\"frr-bgp:bgp\":{"            \
	"\"autonomous-system\":65001" body "}}]}"
#define BGP(body)		"{" BGP_OF_VRF(body)
#define MODE(mode)		",\"graceful-restart\":{\"mode\":\"" mode "\"}"
#define NEIGHBORS(of)		",\"neighbor\":[" of "]"
#define NEIGHBOR(address, more) "{\"address\":\"" address "\",\"remote-as\":65002" more "}"
/* one of the AS of the instance */
#define INNER(address) "{\"address\":\"" address "\",\"remote-as\":65001}"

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
		gr_info->af_enabled = true;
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

static bool any_scheduled(struct bgp *bgp)
{
	afi_t afi;
	safi_t safi;

	FOREACH_AFI_SAFI (afi, safi) {
		struct graceful_restart_info *gr_info = &bgp->gr_info[afi][safi];

		if (gr_info->t_select_deferral || gr_info->t_select_deferral_tier2 ||
		    gr_info->t_route_select)
			return true;
	}
	return false;
}

/* No timer of bgp is scheduled. One that is goes here: it would run on freed memory. */
static void none_scheduled(const char *name, struct bgp *bgp)
{
	afi_t afi;
	safi_t safi;

	check(name, !any_scheduled(bgp));
	FOREACH_AFI_SAFI (afi, safi)
		bgp_gr_info_timers_cancel(&bgp->gr_info[afi][safi]);
}

/* A selected path of the neighbor of bgp for prefix, as the selection leaves it. */
static void selected_path(struct bgp *bgp, const char *prefix)
{
	struct attr attr = {};
	struct prefix p;
	struct bgp_dest *dest;
	struct bgp_path_info *pi;

	if (!str2prefix(prefix, &p))
		exit(1);
	bgp_attr_default_set(&attr, bgp, BGP_ORIGIN_IGP);
	dest = bgp_afi_node_get(bgp->rib[AFI_IP][SAFI_UNICAST], AFI_IP, SAFI_UNICAST, &p, NULL);
	pi = info_make(ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL, 0, listnode_head(bgp->peer),
		       bgp_attr_intern(&attr), dest);
	bgp_path_info_add(dest, pi);
	bgp_path_info_set_flag(dest, pi, BGP_PATH_VALID);
	bgp_dest_select(dest, pi);
	bgp_dest_unlock_node(dest);
	bgp_attr_flush(&attr);
}

/*
 * The instance has the EVPN role, whose own wait is over. Its IPv4 table is
 * selected, its IPv6 table waits for an End-of-RIB with a deferred route: the
 * end of the last IPv4 route completes that table, and the completion walks
 * the tables with deferred routes.
 */
static void walk_at_the_end_case(void)
{
	struct bgp *bgp =
		made(BGP(",\"neighbor\":[{\"address\":\"198.51.100.9\",\"remote-as\":65002}]"));
	struct graceful_restart_info *ip = &bgp->gr_info[AFI_IP][SAFI_UNICAST];
	struct graceful_restart_info *ip6 = &bgp->gr_info[AFI_IP6][SAFI_UNICAST];
	struct graceful_restart_info *evpn = &bgp->gr_info[AFI_L2VPN][SAFI_EVPN];
	size_t args = mtype_stats_alloc(MTYPE_TMP);

	bgp_set_evpn(bgp);
	evpn->af_enabled = true;
	evpn->select_defer_over = true;
	evpn->route_sync = true;
	evpn->route_sync_tier2 = true;

	ip->af_enabled = true;
	ip->select_defer_over = true;
	selected_path(bgp, "192.0.2.0/24");

	ip6->af_enabled = true;
	ip6->gr_deferred = 1;
	arm(bgp, &ip6->t_select_deferral);

	bgp_lock(bgp);
	if (!model_committed(NULL))
		exit(1);
	check("routes end behind the timers: the table completed", ip->route_sync);
	check("routes end behind the timers: no argument is left",
	      mtype_stats_alloc(MTYPE_TMP) == args);
	none_scheduled("routes end behind the timers: no timer is started", bgp);
	bgp_unlock(bgp);
}

/* "show event timers" prints name for timer. */
static bool named(const struct event *timer, const char *name)
{
	return timer && !strcmp(timer->xref->funcname, name);
}

/* An instance that ended starts none of its deferral timers. */
static void start_after_the_end_case(void)
{
	struct bgp *bgp = made(BGP(""));
	struct graceful_restart_info *gr_info = &bgp->gr_info[AFI_IP][SAFI_UNICAST];

	bgp_gr_start_all_deferral_timers(bgp);
	check("instance that is there: the selection deferral starts",
	      event_is_scheduled(gr_info->t_select_deferral) && gr_info->af_enabled &&
		      bgp_gr_tables_open(bgp));

	bgp_start_tier2_deferral_timer(bgp, AFI_IP, SAFI_UNICAST);
	gr_info->gr_deferred = 1;
	bgp_do_deferred_path_selection(bgp, AFI_IP, SAFI_UNICAST);
	check("instance that is there: the timers show their own names",
	      named(gr_info->t_select_deferral, "bgp_graceful_deferral_timer_expire") &&
		      named(gr_info->t_select_deferral_tier2,
			    "bgp_graceful_deferral_timer_expire") &&
		      named(gr_info->t_route_select, "bgp_route_select_timer_expire"));

	bgp_lock(bgp);
	if (!model_committed(NULL))
		exit(1);
	gr_info->af_enabled = false;
	gr_info->select_defer_tier2_required = false;
	bgp_gr_start_all_deferral_timers(bgp);
	none_scheduled("instance that ended: no selection deferral starts", bgp);
	check("instance that ended: no wait is open",
	      !gr_info->af_enabled && !bgp_gr_tables_open(bgp));

	bgp_start_tier2_deferral_timer(bgp, AFI_IP, SAFI_UNICAST);
	none_scheduled("instance that ended: no tier-2 selection deferral starts", bgp);
	check("instance that ended: no tier-2 wait is open", !gr_info->select_defer_tier2_required);
	bgp_unlock(bgp);
}

/* a neighbor more than a hop away, for which the second tier waits */
#define WAITS_FOR_ONE MODE("restarter") NEIGHBORS(INNER("203.0.113.9"))

/* The end of a view leaves the timers of the default instance alone. */
static void other_instance_case(void)
{
	struct bgp *bgp = made(
		"{\"frr-bgp:bgp\":{\"view\":[{\"name\":\"V\",\"autonomous-system\":65002}]}," BGP_OF_VRF(
			WAITS_FOR_ONE));
	struct bgp *view = bgp_lookup_by_name("V");
	struct graceful_restart_info *gr_info = &bgp->gr_info[AFI_IP][SAFI_UNICAST];

	if (!view) {
		printf("no view\n");
		exit(1);
	}
	gr_info->af_enabled = true;
	view->gr_info[AFI_IP][SAFI_UNICAST].af_enabled = true;
	bgp_start_tier2_deferral_timer(bgp, AFI_IP, SAFI_UNICAST);
	bgp_start_tier2_deferral_timer(view, AFI_IP, SAFI_UNICAST);
	if (!model_committed(BGP(WAITS_FOR_ONE)))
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

/*
 * A selection deferral that ends by its timer gives back what the timer
 * carried, also where nothing is left to select and a route is advertised
 * only after its installation.
 */
static void deferral_expires_case(void)
{
	struct bgp *bgp = made(BGP(""));
	struct graceful_restart_info *gr_info = &bgp->gr_info[AFI_IP][SAFI_UNICAST];
	size_t before = mtype_stats_alloc(MTYPE_TMP);

	SET_FLAG(bgp->flags, BGP_FLAG_SUPPRESS_FIB_PENDING);
	bgp->select_defer_time = 0;
	bgp_gr_start_all_deferral_timers(bgp);
	run_for(100);
	check("selection deferral that expires: the wait ended",
	      gr_info->select_defer_over && !gr_info->t_select_deferral);
	check("selection deferral that expires: its argument is freed",
	      mtype_stats_alloc(MTYPE_TMP) == before);
	UNSET_FLAG(bgp->flags, BGP_FLAG_SUPPRESS_FIB_PENDING);
	if (!model_committed(NULL))
		exit(1);
}

/* what happens to a table with a direct and a multihop neighbor around a restart */
enum tier_event {
	LOAD_ENDS,
	DIRECT_END_OF_RIB,
	MULTIHOP_END_OF_RIB,
	/* a neighbor without the family comes up */
	OTHER_NEIGHBOR_UP,
	FIRST_TIMER_EXPIRES,
	SECOND_TIMER_EXPIRES,
	/* these three in the IPv4 table only */
	ROUTE_COMES,
	INSTALLATION_ASKED,
	INSTALLED,
	TIER_EVENTS
};

static const char *const tier_event_names[TIER_EVENTS] = {
	"the load ends",
	"End-of-RIB of the direct neighbor",
	"End-of-RIB of the multihop neighbor",
	"another neighbor comes up",
	"the first timer expires",
	"the second timer expires",
	"a route comes",
	"a route is given to zebra",
	"a route is installed",
};

#define EVENTS_IN_A_ROW 5

struct tiers {
	struct bgp *bgp;
	struct peer *direct, *multihop;
	/* one gets routes that can be deferred, one waits for its installation */
	struct bgp_dest *route, *installing;
	afi_t afi;
	safi_t safi;
	/* bgpd itself restarts gracefully (-K), or the instance's startup alone waits */
	bool daemon;
};

static struct graceful_restart_info *tiers_info(struct tiers *t)
{
	return &t->bgp->gr_info[t->afi][t->safi];
}

static void tiers_reset(struct tiers *t, bool suppress)
{
	struct peer *peers[] = { t->direct, t->multihop };
	afi_t afi;
	safi_t safi;

	bgp_dest_defer_end(t->route);
	UNSET_FLAG(t->installing->flags, BGP_NODE_FIB_INSTALL_PENDING);
	FOREACH_AFI_SAFI_GR (afi, safi)
		bgp_gr_info_timers_cancel(&t->bgp->gr_info[afi][safi]);
	memset(t->bgp->gr_info, 0, sizeof(t->bgp->gr_info));
	t->bgp->gr_multihop_peer_exists = true;
	COND_FLAG(t->bgp->flags, BGP_FLAG_SUPPRESS_FIB_PENDING, suppress);
	COND_FLAG(bm->flags, BM_FLAG_GRACEFUL_RESTART, t->daemon);
	UNSET_FLAG(bm->flags, BM_FLAG_GR_COMPLETE);
	for (size_t i = 0; i < array_size(peers); i++) {
		SET_FLAG(peers[i]->flags, PEER_FLAG_GRACEFUL_RESTART);
		peers[i]->afc[t->afi][t->safi] = 1;
		SET_FLAG(peers[i]->af_sflags[t->afi][t->safi], PEER_STATUS_GR_WAIT_EOR);
		UNSET_FLAG(peers[i]->af_sflags[t->afi][t->safi], PEER_STATUS_EOR_RECEIVED);
	}
}

static void end_of_rib(struct tiers *t, struct peer *peer)
{
	SET_FLAG(peer->af_sflags[t->afi][t->safi], PEER_STATUS_EOR_RECEIVED);
	bgp_gr_end_of_rib_received(peer, t->afi, t->safi);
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

static void tier_event_do(struct tiers *t, enum tier_event now)
{
	struct graceful_restart_info *gr_info = tiers_info(t);

	switch (now) {
	case LOAD_ENDS:
		bgp_gr_start_all_deferral_timers(t->bgp);
		break;
	case DIRECT_END_OF_RIB:
		end_of_rib(t, t->direct);
		break;
	case MULTIHOP_END_OF_RIB:
		end_of_rib(t, t->multihop);
		break;
	case OTHER_NEIGHBOR_UP:
		bgp_gr_check_path_select(t->bgp, t->afi, t->safi);
		break;
	case FIRST_TIMER_EXPIRES:
		expired(&gr_info->t_select_deferral);
		break;
	case SECOND_TIMER_EXPIRES:
		expired(&gr_info->t_select_deferral_tier2);
		break;
	case ROUTE_COMES:
		if (BGP_GR_SELECT_DEFERRAL_TIMER_IS_RUNNING(t->bgp, t->afi, t->safi))
			bgp_dest_defer(t->route);
		break;
	case INSTALLATION_ASKED:
		bgp_dest_increment_gr_fib_install_pending_count(t->installing);
		SET_FLAG(t->installing->flags, BGP_NODE_FIB_INSTALL_PENDING);
		break;
	case INSTALLED:
		if (!CHECK_FLAG(t->installing->flags, BGP_NODE_FIB_INSTALL_PENDING))
			break;
		bgp_dest_decrement_gr_fib_install_pending_count(t->installing);
		UNSET_FLAG(t->installing->flags, BGP_NODE_FIB_INSTALL_PENDING);
		break;
	case TIER_EVENTS:
		break;
	}
}

/* what is wrong after the event now, NULL: nothing */
static const char *tier_event_wrong(struct tiers *t, bool first_over, bool second_over)
{
	const struct graceful_restart_info *gr_info = tiers_info(t);

	if (first_over && !gr_info->select_defer_over)
		return "the first tier is open again";
	if (second_over && (!gr_info->select_defer_over_tier2 ||
			    event_is_scheduled(gr_info->t_select_deferral_tier2)))
		return "the second tier is open again";
	if (event_is_scheduled(gr_info->t_select_deferral) && gr_info->select_defer_over)
		return "the first timer runs on";
	if (CHECK_FLAG(t->direct->af_sflags[t->afi][t->safi], PEER_STATUS_EOR_RECEIVED) &&
	    CHECK_FLAG(t->multihop->af_sflags[t->afi][t->safi], PEER_STATUS_EOR_RECEIVED) &&
	    BGP_GR_SELECT_DEFERRAL_TIMER_IS_RUNNING(t->bgp, t->afi, t->safi))
		return "every neighbor sent its End-of-RIB and a timer runs on";
	return NULL;
}

/* what is wrong when nothing but the timers goes on, NULL: nothing */
static const char *timers_left_wrong(struct tiers *t)
{
	struct graceful_restart_info *gr_info = tiers_info(t);

	/* no wait has begun */
	if (!gr_info->af_enabled && !gr_info->select_defer_over)
		return NULL;
	expired(&gr_info->t_select_deferral);
	if (event_is_scheduled(gr_info->t_select_deferral))
		return "the first timer starts itself again";
	expired(&gr_info->t_select_deferral_tier2);
	if (BGP_GR_SELECT_DEFERRAL_TIMER_IS_RUNNING(t->bgp, t->afi, t->safi))
		return "the second timer starts itself again";
	/* zebra does not answer for the route it was given */
	expired(&gr_info->t_fib_install);
	if (event_is_scheduled(gr_info->t_fib_install))
		return "the timer of the installations starts itself again";
	/* the end of the instance's other waits completes an EVPN table that opened none */
	if (t->afi == AFI_L2VPN && !gr_info->af_enabled)
		return NULL;
	return gr_info->route_sync_tier2 ? NULL : "the table is not complete";
}

static void tier_sequences(struct tiers *t, bool suppress)
{
	int kinds = t->afi == AFI_IP ? TIER_EVENTS : ROUTE_COMES;
	const char *wrongs[4] = {};
	char line[128];
	int orders = 1;

	for (int i = 0; i < EVENTS_IN_A_ROW; i++)
		orders *= kinds;
	for (int order = 0; order < orders; order++) {
		const char *wrong = NULL;
		int rest = order;
		int steps;

		tiers_reset(t, suppress);
		for (steps = 0; steps < EVENTS_IN_A_ROW && !wrong; steps++, rest /= kinds) {
			const struct graceful_restart_info *gr_info = tiers_info(t);
			bool first_over = gr_info->select_defer_over;
			bool second_over = gr_info->select_defer_over_tier2;

			tier_event_do(t, rest % kinds);
			wrong = tier_event_wrong(t, first_over, second_over);
		}
		if (!wrong)
			wrong = timers_left_wrong(t);
		if (!wrong)
			continue;

		/* the first sequence of each kind of fault */
		for (size_t i = 0; i < array_size(wrongs) && wrongs[i] != wrong; i++) {
			if (wrongs[i])
				continue;
			wrongs[i] = wrong;
			printf("  %s:", wrong);
			rest = order;
			for (int step = 0; step < steps; step++, rest /= kinds)
				printf("%s %s", step ? "," : "", tier_event_names[rest % kinds]);
			printf("\n");
			break;
		}
	}
	snprintfrr(line, sizeof(line), "two tiers, %s%s%s",
		   get_afi_safi_str(t->afi, t->safi, false),
		   t->daemon ? "" : ", without a graceful restart of bgpd",
		   suppress ? ", routes wait for their installation" : "");
	check(line, !wrongs[0]);
}

static struct bgp_dest *tier_dest(struct bgp *bgp, const char *prefix)
{
	struct prefix p;

	if (!str2prefix(prefix, &p))
		exit(1);
	return bgp_node_get(bgp->rib[AFI_IP][SAFI_UNICAST], &p);
}

/* A route of bgpd's own, which zebra is not asked to install. */
static void own_path(struct bgp *bgp, struct bgp_dest *dest)
{
	struct attr attr = {};
	struct bgp_path_info *pi;

	bgp_attr_default_set(&attr, bgp, BGP_ORIGIN_IGP);
	pi = info_make(ZEBRA_ROUTE_BGP, BGP_ROUTE_STATIC, 0, bgp->peer_self,
		       bgp_attr_intern(&attr), dest);
	bgp_path_info_add(dest, pi);
	bgp_path_info_set_flag(dest, pi, BGP_PATH_VALID);
	bgp_attr_flush(&attr);
}

static struct peer *tier_neighbor(struct bgp *bgp, const char *address, bool multihop)
{
	union sockunion su;
	struct peer *peer;

	if (str2sockunion(address, &su) < 0)
		exit(1);
	peer = peer_lookup(bgp, &su);
	if (!peer || !!PEER_IS_MULTIHOP(peer) != multihop) {
		printf("no such neighbor %s\n", address);
		exit(1);
	}
	return peer;
}

static void tier_cases(void)
{
	struct tiers t = {
		.bgp = made(BGP(",\"neighbor\":["
				"{\"address\":\"198.51.100.9\",\"remote-as\":65002},"
				"{\"address\":\"203.0.113.9\",\"remote-as\":65001}]")),
	};

	t.direct = tier_neighbor(t.bgp, "198.51.100.9", false);
	t.multihop = tier_neighbor(t.bgp, "203.0.113.9", true);
	/* a session has shown it */
	t.multihop->nexthop.ifp = if_get_by_name("eth0", VRF_DEFAULT, VRF_DEFAULT_NAME);
	t.route = tier_dest(t.bgp, "192.0.2.0/25");
	t.installing = tier_dest(t.bgp, "192.0.2.128/25");
	own_path(t.bgp, t.route);
	t.bgp->select_defer_time = 3600;

	for (int kind = 0; kind < 4; kind++) {
		t.daemon = kind < 2;
		t.afi = kind % 2 ? AFI_L2VPN : AFI_IP;
		t.safi = kind % 2 ? SAFI_EVPN : SAFI_UNICAST;
		tier_sequences(&t, false);
		tier_sequences(&t, true);
		tiers_reset(&t, false);
	}

	UNSET_FLAG(bm->flags, BM_FLAG_GRACEFUL_RESTART);
	bgp_dest_unlock_node(t.route);
	bgp_dest_unlock_node(t.installing);
	if (!model_committed(NULL))
		exit(1);
}

/*
 * What happens to the neighbors of a restarting instance. The first ones happen
 * to one neighbor each.
 */
enum neighbor_event {
	SESSION_UP,
	/* the session does not carry the family */
	SESSION_UP_WITHOUT,
	END_OF_RIB,
	SESSION_LOST,
	SHUT,
	EVENTS_OF_ONE,
	/* these to the last neighbor, or to the table */
	NEW = EVENTS_OF_ONE,
	FIRST_TIMER,
	SECOND_TIMER,
	/* the startup window of the instance is over, its waits go on */
	WINDOW_ENDS,
};

static const char *const neighbor_event_names[] = {
	[SESSION_UP] = "up",
	[SESSION_UP_WITHOUT] = "up without the family",
	[END_OF_RIB] = "End-of-RIB",
	[SESSION_LOST] = "lost",
	[SHUT] = "shut",
	[NEW] = "the last one is new",
	[FIRST_TIMER] = "the first timer",
	[SECOND_TIMER] = "the second timer",
	[WINDOW_ENDS] = "the end of the startup",
};

#define NEIGHBORS_MAX	    3
#define EVENTS_OF_NEIGHBORS (NEIGHBORS_MAX * EVENTS_OF_ONE + 4)
#define ORDER_MAX	    8

struct neighbor {
	const char *address;
	/* of this AS: its first session shows whether it is more than a hop away */
	bool far, stays_far;

	struct peer *peer;
	/* had_session: its distance is known */
	bool configured, shut, up, had_session;
	/* its End-of-RIB is to come: none came, and no timer gave it up */
	bool owes;
};

/* A table that waits for its neighbors, by what happened to them. */
struct waiting {
	const char *says;
	struct neighbor *neighbors[NEIGHBORS_MAX];
	size_t count;
	/* the last neighbor comes by a commit in the wait */
	bool late;
	/* the wait opens with the end of the load, else with the first session */
	bool load;
	size_t depth;

	struct tiers t;
	/* session_seen: with none the first timer is the last one */
	bool opened, second, over, window, session_seen;
	unsigned int order[ORDER_MAX];
	size_t steps;
	unsigned long orders;
	const char *wrongs[8];
};

static bool waited_for(const struct neighbor *n)
{
	return n->configured && !n->shut && n->owes;
}

static bool is_near(const struct neighbor *n)
{
	return !n->far || (n->had_session && !n->stays_far);
}

/* The timer of a tier has given up on the neighbors it stood for. */
static void timer_gives_up(struct waiting *w, bool all)
{
	for (size_t i = 0; i < w->count; i++)
		if (all || !w->session_seen || is_near(w->neighbors[i]))
			w->neighbors[i]->owes = false;
}

static const char *waiting_wrong(struct waiting *w);

static void waiting_reset(struct waiting *w)
{
	static unsigned int resets;
	struct bgp *bgp = w->t.bgp;
	struct listnode *node;
	struct peer *peer;
	afi_t afi;
	safi_t safi;

	/* the marks of the orders before have their turns, there are millions of them */
	if (!(++resets % 20000)) {
		/* not those of the sessions, which have no socket */
		for (ALL_LIST_ELEMENTS_RO(bgp->peer, node, peer))
			event_cancel_event(bm->master, peer->connection);
		run_for(200);
	}
	FOREACH_AFI_SAFI_GR (afi, safi)
		bgp_gr_info_timers_cancel(&bgp->gr_info[afi][safi]);
	memset(bgp->gr_info, 0, sizeof(bgp->gr_info));
	bgp->gr_multihop_peer_exists = false;
	bgp->gr_select_defer_evaluated = false;
	COND_FLAG(bm->flags, BM_FLAG_GRACEFUL_RESTART, w->t.daemon);
	UNSET_FLAG(bm->flags, BM_FLAG_GR_COMPLETE);
	event_cancel(&bgp->t_startup);
	event_add_timer(bm->master, no_expiry, NULL, 3600, &bgp->t_startup);
	w->window = true;
	w->session_seen = false;

	/* the neighbors of the other orders are not there */
	for (ALL_LIST_ELEMENTS_RO(bgp->peer, node, peer))
		UNSET_FLAG(peer->flags, PEER_FLAG_CONFIG_NODE);

	for (size_t i = 0; i < w->count; i++) {
		struct neighbor *n = w->neighbors[i];

		n->configured = !w->late || i + 1 < w->count;
		n->shut = false;
		n->up = false;
		n->had_session = false;
		n->owes = true;

		COND_FLAG(n->peer->flags, PEER_FLAG_CONFIG_NODE, n->configured);
		UNSET_FLAG(n->peer->flags, PEER_FLAG_SHUTDOWN);
		SET_FLAG(n->peer->flags, PEER_FLAG_GRACEFUL_RESTART);
		memset(&n->peer->nexthop, 0, sizeof(n->peer->nexthop));
		memset(n->peer->afc_nego, 0, sizeof(n->peer->afc_nego));
		n->peer->connection->status = Idle;
		n->peer->connection->ostatus = Idle;
		memset(n->peer->afc, 0, sizeof(n->peer->afc));
		n->peer->afc[w->t.afi][w->t.safi] = 1;
		memset(n->peer->af_sflags, 0, sizeof(n->peer->af_sflags));
		/* as a neighbor is made */
		SET_FLAG(n->peer->af_sflags[w->t.afi][w->t.safi], PEER_STATUS_GR_WAIT_EOR);
	}
	bgp->established_peers = 0;

	w->opened = w->load;
	w->second = false;
	w->over = false;
	if (w->load) {
		bgp_gr_start_all_deferral_timers(bgp);
		bgp_gr_check_path_select(bgp, w->t.afi, w->t.safi);
		(void)waiting_wrong(w);
	}
}

/* false: it cannot happen now, and nothing has changed */
static bool neighbor_event_do(struct waiting *w, unsigned int event)
{
	struct graceful_restart_info *gr_info = tiers_info(&w->t);
	struct neighbor *n = w->neighbors[w->count - 1];
	afi_t afi = w->t.afi;
	safi_t safi = w->t.safi;

	if (event == NEIGHBORS_MAX * EVENTS_OF_ONE) {
		/* a commit: asked at its end */
		if (n->configured || !w->opened)
			return false;
		n->configured = true;
		SET_FLAG(n->peer->flags, PEER_FLAG_CONFIG_NODE);
		return true;
	}
	if (event == NEIGHBORS_MAX * EVENTS_OF_ONE + 1) {
		if (!event_is_scheduled(gr_info->t_select_deferral))
			return false;
		timer_gives_up(w, false);
		w->second = true;
		return expired(&gr_info->t_select_deferral);
	}
	if (event == NEIGHBORS_MAX * EVENTS_OF_ONE + 2) {
		if (!event_is_scheduled(gr_info->t_select_deferral_tier2))
			return false;
		timer_gives_up(w, true);
		return expired(&gr_info->t_select_deferral_tier2);
	}
	if (event == NEIGHBORS_MAX * EVENTS_OF_ONE + 3) {
		/* a restart of bgpd has no such end */
		if (w->t.daemon || !w->window)
			return false;
		w->window = false;
		event_cancel(&w->t.bgp->t_startup);
		return true;
	}

	if (event / EVENTS_OF_ONE >= w->count)
		return false;
	n = w->neighbors[event / EVENTS_OF_ONE];
	if (!n->configured || n->shut)
		return false;

	switch ((enum neighbor_event)(event % EVENTS_OF_ONE)) {
	case SESSION_UP:
	case SESSION_UP_WITHOUT:
		if (n->up || (!w->opened && event % EVENTS_OF_ONE == SESSION_UP_WITHOUT))
			return false;
		n->up = true;
		n->had_session = true;
		n->owes = event % EVENTS_OF_ONE == SESSION_UP;
		w->opened |= w->window;
		w->session_seen |= w->window;
		SET_FLAG(n->peer->cap, PEER_CAP_RESTART_RCV | PEER_CAP_RESTART_ADV);
		n->peer->afc_nego[afi][safi] = n->owes;
		n->peer->nexthop.ifp = if_get_by_name("eth0", VRF_DEFAULT, VRF_DEFAULT_NAME);
		n->peer->nexthop.shared_network = !n->stays_far;
		bgp_fsm_change_status(n->peer->connection, Established);
		return true;
	case END_OF_RIB:
		if (!n->up || !n->owes)
			return false;
		n->owes = false;
		SET_FLAG(n->peer->af_sflags[afi][safi], PEER_STATUS_EOR_RECEIVED);
		bgp_gr_end_of_rib_received(n->peer, afi, safi);
		return true;
	case SESSION_LOST:
		if (!n->up)
			return false;
		n->up = false;
		/* bgp_stop() */
		UNSET_FLAG(n->peer->af_sflags[afi][safi], PEER_STATUS_EOR_RECEIVED);
		n->peer->afc_nego[afi][safi] = 0;
		bgp_fsm_change_status(n->peer->connection, Idle);
		return true;
	case SHUT:
		if (!w->opened)
			return false;
		n->shut = true;
		SET_FLAG(n->peer->flags, PEER_FLAG_SHUTDOWN);
		/* the end of the commit asks */
		bgp_gr_check_path_select(w->t.bgp, afi, safi);
		return true;
	case NEW:
	case FIRST_TIMER:
	case SECOND_TIMER:
	case WINDOW_ENDS:
		break;
	}
	return false;
}

/* What is wrong by what the neighbors did, NULL: nothing. */
static const char *waiting_wrong(struct waiting *w)
{
	const struct graceful_restart_info *gr_info = tiers_info(&w->t);
	bool first = event_is_scheduled(gr_info->t_select_deferral);
	bool second = event_is_scheduled(gr_info->t_select_deferral_tier2);
	bool any = false, near = false, unknown = false, heard = false;

	if (!w->opened)
		return NULL;
	for (size_t i = 0; i < w->count; i++) {
		const struct neighbor *n = w->neighbors[i];

		if (!waited_for(n)) {
			heard |= n->configured && !n->shut && n->up;
			continue;
		}
		any = true;
		near |= is_near(n);
		unknown |= !n->had_session;
	}

	if (!any)
		w->over = true;
	if (w->over) {
		if (first || second)
			return "nobody is waited for and a timer runs on";
		return gr_info->route_sync_tier2
			       ? NULL
			       : "nobody is waited for and the table is not complete";
	}
	/*
	 * one that can turn out to be near is waited for like one, until there
	 * are routes that its session can depend on
	 */
	if (!near && (!unknown || heard))
		w->second = true;
	if (gr_info->route_sync_tier2)
		return "the table is complete without a neighbor that is waited for";
	if (w->second)
		return second && !first ? NULL : "the second tier is not the one that waits";
	return first && !second ? NULL : "the first tier is not the one that waits";
}

static void order_print(const struct waiting *w)
{
	for (size_t i = 0; i < w->steps; i++) {
		unsigned int event = w->order[i];

		printf("%s", i ? ", " : " ");
		if (event < NEIGHBORS_MAX * EVENTS_OF_ONE)
			printf("%s %s", w->neighbors[event / EVENTS_OF_ONE]->address,
			       neighbor_event_names[event % EVENTS_OF_ONE]);
		else
			printf("%s",
			       neighbor_event_names[NEW + event - NEIGHBORS_MAX * EVENTS_OF_ONE]);
	}
	printf("\n");
}

/* The table as the steps of w->order leave it, which were right. */
static void order_again(struct waiting *w)
{
	waiting_reset(w);
	for (size_t i = 0; i < w->steps; i++) {
		(void)neighbor_event_do(w, w->order[i]);
		(void)waiting_wrong(w);
	}
}

/*
 * Every order that goes on from w->order, whose steps were right so far. The
 * table is as they left it, and is made so again behind each event that happened.
 */
static void orders_from(struct waiting *w)
{
	bool as_left = true;

	for (unsigned int event = 0; event < EVENTS_OF_NEIGHBORS; event++) {
		const char *wrong;

		if (!as_left)
			order_again(w);
		as_left = !neighbor_event_do(w, event);
		if (as_left)
			continue;
		wrong = waiting_wrong(w);
		w->order[w->steps] = event;
		w->orders++;
		w->steps++;
		if (wrong) {
			for (size_t i = 0; i < array_size(w->wrongs); i++) {
				if (w->wrongs[i] == wrong)
					break;
				if (w->wrongs[i])
					continue;
				w->wrongs[i] = wrong;
				printf("  %s:", wrong);
				order_print(w);
				break;
			}
		} else if (w->steps < w->depth) {
			orders_from(w);
		}
		w->steps--;
	}
}

/*
 * Every neighbor comes within a second, but the End-of-RIB of one is there
 * before the session of the other: the wait ends with the second End-of-RIB.
 */
static void one_before_the_other(struct bgp *bgp, struct neighbor *one, struct neighbor *other)
{
	static const unsigned int order[][2] = {
		{ 0, SESSION_UP }, { 0, END_OF_RIB }, { 1, SESSION_UP }, { 1, END_OF_RIB }
	};
	struct waiting w = { .neighbors = { one, other }, .count = 2, .load = true };
	char line[128];

	w.t.bgp = bgp;
	for (int kind = 0; kind < 4; kind++) {
		bool waits = true;

		w.t.daemon = kind & 1;
		w.t.afi = kind & 2 ? AFI_L2VPN : AFI_IP;
		w.t.safi = kind & 2 ? SAFI_EVPN : SAFI_UNICAST;
		waiting_reset(&w);
		for (size_t i = 0; i < array_size(order); i++) {
			waits &= !tiers_info(&w.t)->route_sync_tier2;
			neighbor_event_do(&w, order[i][0] * EVENTS_OF_ONE + order[i][1]);
		}
		snprintfrr(line, sizeof(line),
			   "End-of-RIB of one before the session of the other%s: %s",
			   w.t.daemon ? ", bgpd restarts gracefully" : "",
			   get_afi_safi_str(w.t.afi, w.t.safi, false));
		check(line,
		      waits && tiers_info(&w.t)->route_sync_tier2 &&
			      !BGP_GR_SELECT_DEFERRAL_TIMER_IS_RUNNING(bgp, w.t.afi, w.t.safi));
		waiting_reset(&w);
	}
}

/*
 * A table waits for the neighbors that are configured and not shut, have the
 * family and graceful restart, and owe their End-of-RIB: one that has none to
 * send by its session does not, nor one that a timer gave up. It is complete
 * with the last of them, not before and not later, whatever way the restart
 * began. The model says who that is, and a session that is lost is waited for
 * again.
 */
static void neighbor_cases(void)
{
	static struct neighbor near = { .address = "198.51.100.9" };
	static struct neighbor inner = { .address = "203.0.113.9", .far = true };
	static struct neighbor inner2 = { .address = "203.0.113.10", .far = true };
	static struct neighbor far = { .address = "203.0.113.11", .far = true, .stays_far = true };
	static struct neighbor *const all[] = { &near, &inner, &inner2, &far };
	static const struct waiting cases[] = {
		{ "a neighbor of another AS and one of this", { &near, &inner }, 2, .depth = 6 },
		{ "a neighbor that is near and one far away", { &near, &far }, 2, .depth = 6 },
		{ "two neighbors of this AS", { &inner, &inner2 }, 2, .depth = 6 },
		{ "a new neighbor of this AS", { &inner, &inner2 }, 2, .late = true, .depth = 6 },
		{ "a new neighbor of another AS", { &inner, &near }, 2, .late = true, .depth = 6 },
		{ "three neighbors", { &near, &inner, &far }, 3, .depth = 5 },
		{ "a new third neighbor", { &near, &far, &inner }, 3, .late = true, .depth = 5 },
	};
	struct bgp *bgp = made(BGP(NEIGHBORS(NEIGHBOR("198.51.100.9", "") "," INNER(
		"203.0.113.9") "," INNER("203.0.113.10") "," INNER("203.0.113.11"))));
	char line[160];

	for (size_t i = 0; i < array_size(all); i++)
		all[i]->peer = tier_neighbor(bgp, all[i]->address, all[i]->far);
	bgp->select_defer_time = 3600;

	for (size_t i = 0; i < array_size(cases); i++) {
		for (int kind = 0; kind < 8; kind++) {
			struct waiting w = cases[i];

			w.t.bgp = bgp;
			w.t.daemon = kind & 1;
			w.t.afi = kind & 2 ? AFI_L2VPN : AFI_IP;
			w.t.safi = kind & 2 ? SAFI_EVPN : SAFI_UNICAST;
			w.load = !(kind & 4);
			waiting_reset(&w);
			orders_from(&w);
			waiting_reset(&w);
			snprintfrr(line, sizeof(line), "who is waited for, %s%s%s: %s", w.says,
				   w.t.daemon ? ", bgpd restarts gracefully" : "",
				   w.load ? "" : ", no load ends",
				   get_afi_safi_str(w.t.afi, w.t.safi, false));
			printf("  %lu orders\n", w.orders);
			check(line, w.orders > 1000 && !w.wrongs[0]);
		}
	}

	one_before_the_other(bgp, &inner2, &far);

	UNSET_FLAG(bm->flags, BM_FLAG_GRACEFUL_RESTART);
	for (size_t i = 0; i < array_size(all); i++) {
		memset(&all[i]->peer->nexthop, 0, sizeof(all[i]->peer->nexthop));
		SET_FLAG(all[i]->peer->flags, PEER_FLAG_CONFIG_NODE);
		UNSET_FLAG(all[i]->peer->flags, PEER_FLAG_SHUTDOWN);
	}
	if (!model_committed(NULL))
		exit(1);
}

/* What zebra is told of a graceful restart of the instance, as the function writes it down. */
__typeof__(bgp_zebra_send_capabilities) __wrap_bgp_zebra_send_capabilities;
static char told[128];

int __wrap_bgp_zebra_send_capabilities(struct bgp *bgp, bool disable)
{
	/* zebra hears nothing of an instance whose VRF it did not name */
	if (bgp->vrf_id == VRF_UNKNOWN)
		return BGP_GR_SUCCESS;
	strlcat(told, disable ? " disable" : " enable", sizeof(told));
	bgp->present_zebra_gr_state = disable ? ZEBRA_GR_DISABLE : ZEBRA_GR_ENABLE;
	return BGP_GR_SUCCESS;
}

/*
 * An instance and its neighbors, changed from one commit to the next: a commit
 * says what is new for zebra once, by what stands at its end.
 */
static void record_cases(void)
{
	static const struct {
		const char *says;
		const char *json;
		const char *want;
	} commits[] = {
		{ "restarter without a neighbor", BGP(MODE("restarter")), " enable" },
		{ "a neighbor that inherits comes",
		  BGP(MODE("restarter") NEIGHBORS(NEIGHBOR("198.51.100.1", ""))), "" },
		{ "the only neighbor is disabled",
		  BGP(MODE("restarter") NEIGHBORS(NEIGHBOR("198.51.100.1", MODE("disable")))),
		  " disable" },
		{ "one that inherits comes beside it",
		  BGP(MODE("restarter") NEIGHBORS(
			  NEIGHBOR("198.51.100.1", MODE("disable")) "," NEIGHBOR("198.51.100.2",
										 ""))),
		  " enable" },
		{ "another one takes the place of that",
		  BGP(MODE("restarter") NEIGHBORS(
			  NEIGHBOR("198.51.100.1", MODE("disable")) "," NEIGHBOR("198.51.100.3",
										 ""))),
		  "" },
		{ "both are disabled",
		  BGP(MODE("restarter") NEIGHBORS(
			  NEIGHBOR("198.51.100.1", MODE("disable")) "," NEIGHBOR("198.51.100.3",
										 MODE("disable")))),
		  " disable" },
		{ "the last neighbor goes", BGP(MODE("restarter")), " enable" },
		{ "the mode moves to a neighbor",
		  BGP(NEIGHBORS(NEIGHBOR("198.51.100.1", MODE("restarter")))), "" },
		{ "a disabled neighbor alone comes with the mode",
		  BGP(MODE("restarter") NEIGHBORS(NEIGHBOR("198.51.100.4", MODE("disable")))),
		  " disable" },
		{ "neither has it", BGP(NEIGHBORS(NEIGHBOR("198.51.100.4", ""))), "" },
	};
	char line[128];

	for (size_t i = 0; i < array_size(commits); i++) {
		told[0] = '\0';
		made(commits[i].json);
		if (strcmp(told, commits[i].want))
			printf("  zebra is told \"%s\", not \"%s\"\n", told, commits[i].want);
		snprintfrr(line, sizeof(line), "the record at zebra: %s", commits[i].says);
		check(line, !strcmp(told, commits[i].want));
	}
	if (!model_committed(NULL))
		exit(1);
}

/* A mode of the instance is its own word, also the default; that of all instances is not. */
static void own_mode_cases(void)
{
	static const char of_all[] =
		"{\"frr-bgp:bgp\":{\"all-instances\":{\"graceful-restart\":{\"mode\":\"restarter\"}}},";
	static const struct {
		const char *says;
		const char *json;
		bool all, written;
	} commits[] = {
		{ "none", BGP(""), false, false },
		{ "helper", BGP(MODE("helper")), false, true },
		{ "disable", BGP(MODE("disable")), false, true },
		{ "none again", BGP(""), false, false },
		{ "restarter", BGP(MODE("restarter")), false, true },
		{ "the mode of all instances", BGP_OF_VRF(""), true, false },
		{ "helper beside it", BGP_OF_VRF(MODE("helper")), true, true },
		{ "the mode of a neighbor",
		  BGP(NEIGHBORS(NEIGHBOR("198.51.100.1", MODE("restarter")))), false, false },
	};
	char line[128], json[512];

	for (size_t i = 0; i < array_size(commits); i++) {
		snprintfrr(json, sizeof(json), "%s%s", commits[i].all ? of_all : "",
			   commits[i].json);
		snprintfrr(line, sizeof(line), "a mode of its own: %s", commits[i].says);
		check(line, made(json)->gr_mode_written == commits[i].written);
	}
	if (!model_committed(NULL))
		exit(1);
}

#define RED_ID 10

/* An IP-VRF beside the default instance, whose mode alone is written. more: of the default one. */
#define FOLLOWER(more) FOLLOWER_BY("", more)
/* vxlan: what is written of the transport */
#define FOLLOWER_BY(vxlan, more)                                                                  \
	"{\"frr-services:services\":{\"domain\":[{\"name\":\"dc\","                               \
	"\"underlay-vrf\":\"default\",\"transport\":{\"vxlan\":{" vxlan "}}}]},"                  \
	"\"frr-vrf:vrf\":[{\"name\":\"default\",\"type\":\"underlay\",\"frr-bgp:bgp\":{"          \
	"\"autonomous-system\":65001" MODE("restarter") more                                      \
		"}},{"                                                                            \
		"\"name\":\"RED\",\"linux-vrf\":\"RED\",\"type\":\"tenant\",\"frr-bgp:bgp\":{"    \
		"\"autonomous-system\":65001},\"frr-services:l3vpn\":{\"domain\":[{"              \
		"\"name\":\"dc\",\"evpn\":{\"l3vni\":4000}}]}}]}"

/* zebra names RED's VRF, in bgp_vrf_enable()'s order */
static void red_named(struct bgp *bgp)
{
	struct vrf *vrf = vrf_get(RED_ID, "RED");

	vrf_enable(vrf);
	if (!bgp || bgp->vrf_id == vrf->vrf_id)
		return;
	bgp_vrf_link(bgp, vrf);
	bgp_instance_gr_tell_zebra(bgp);
}

/* The load ends for an instance without a neighbor, as peer_unshut_after_cfg() has it. */
static void load_ends(struct bgp *bgp)
{
	if (!bgp_gr_restarter(bgp))
		return;
	bgp_instance_gr_tell_zebra(bgp);
	bgp_gr_peerless_start(bgp);
	bgp_gr_waits_ask(bgp);
}

/*
 * A tenant without a mode follows the EVPN instance over a restart, whenever
 * zebra names its VRF: zebra hears of the restart once it can, and of the end
 * of each table, behind which it sweeps what the bgpd before had there.
 */
static void follower_cases(void)
{
	enum named { BEFORE_THE_LOAD, BEHIND_THE_LOAD, BEHIND_A_COMMIT, NEVER };
	static const char *const says[] = {
		[BEFORE_THE_LOAD] = "before the load",
		[BEHIND_THE_LOAD] = "behind the load",
		[BEHIND_A_COMMIT] = "behind a later commit",
		[NEVER] = "never",
	};
	const struct graceful_restart_info *info;
	struct bgp *dflt, *red;
	struct vrf *vrf;
	char line[128];

	for (enum named when = BEFORE_THE_LOAD; when <= NEVER; when++) {
		if (when == BEFORE_THE_LOAD)
			red_named(NULL);
		dflt = made(FOLLOWER(""));
		red = bgp_lookup_by_name("RED");
		if (!red || (red->vrf_id == VRF_UNKNOWN) != (when != BEFORE_THE_LOAD)) {
			printf("no instance of RED, or not without its VRF\n");
			exit(1);
		}
		snprintfrr(line, sizeof(line), "a VRF named %s: its instance is a tenant",
			   says[when]);
		check(line, bgp_gr_evpn_tenant(red));

		load_ends(red);
		load_ends(dflt);
		if (when == BEHIND_THE_LOAD)
			red_named(red);
		made(FOLLOWER(",\"router-id\":\"10.0.0.1\""));
		if (when == BEHIND_A_COMMIT)
			red_named(red);
		made(FOLLOWER_BY("\"admin-state\":\"disable\"", ",\"router-id\":\"10.0.0.1\""));
		snprintfrr(line, sizeof(line),
			   "a VRF named %s: a tenant also while the transport is off", says[when]);
		check(line, bgp_gr_evpn_tenant(red));
		made(FOLLOWER(",\"router-id\":\"10.0.0.1\""));

		info = &red->gr_info[AFI_IP][SAFI_UNICAST];
		snprintfrr(line, sizeof(line), "a VRF named %s: its table has an end for zebra",
			   says[when]);
		check(line, info->af_enabled && info->route_sync_tier2 &&
				    info->zebra_word.state != BGP_GR_WORD_NONE);
		snprintfrr(line, sizeof(line), "a VRF named %s: the record at zebra", says[when]);
		check(line, (red->present_zebra_gr_state == ZEBRA_GR_ENABLE) == (when != NEVER));

		if (!model_committed(NULL))
			exit(1);
		vrf = vrf_lookup_by_name("RED");
		if (vrf) {
			vrf_disable(vrf);
			vrf_delete(vrf);
		}
	}
}

#define TWO_NEIGHBORS(more, second)                                                               \
	BGP(MODE("restarter") more NEIGHBORS(NEIGHBOR("198.51.100.1", "") second))

/*
 * A commit can take the last neighbor away that a table waits for: that ends the
 * wait. One that leaves the neighbor as it is does not.
 */
static void commit_in_the_wait_cases(void)
{
	static const char both[] = TWO_NEIGHBORS("", "," NEIGHBOR("198.51.100.2", ""));
	static const struct {
		const char *says;
		const char *json;
		bool ends;
	} commits[] = {
		{ "the neighbor is shut",
		  TWO_NEIGHBORS("", "," NEIGHBOR("198.51.100.2", ",\"admin-state\":\"disable\"")),
		  true },
		{ "the neighbor goes", TWO_NEIGHBORS("", ""), true },
		{ "the neighbor loses the family",
		  TWO_NEIGHBORS("",
				"," NEIGHBOR("198.51.100.2",
					     ",\"address-family\":{\"ipv4-unicast\":{\"admin-state\":\"disable\"}}")),
		  true },
		{ "the neighbor does without graceful restart",
		  TWO_NEIGHBORS("", "," NEIGHBOR("198.51.100.2", MODE("disable"))), true },
		{ "another neighbor takes its place",
		  TWO_NEIGHBORS("", "," NEIGHBOR("198.51.100.3", "")), false },
		{ "the instance is changed elsewhere",
		  TWO_NEIGHBORS(",\"router-id\":\"192.0.2.1\"", "," NEIGHBOR("198.51.100.2", "")),
		  false },
	};
	char line[128];

	for (size_t i = 0; i < array_size(commits); i++) {
		struct bgp *bgp = made(both);
		const struct graceful_restart_info *gr_info = &bgp->gr_info[AFI_IP][SAFI_UNICAST];
		struct peer *first = tier_neighbor(bgp, "198.51.100.1", false);
		bool waits;

		bgp_gr_start_all_deferral_timers(bgp);
		SET_FLAG(first->af_sflags[AFI_IP][SAFI_UNICAST], PEER_STATUS_EOR_RECEIVED);
		bgp_gr_end_of_rib_received(first, AFI_IP, SAFI_UNICAST);
		waits = event_is_scheduled(gr_info->t_select_deferral);
		made(commits[i].json);
		snprintfrr(line, sizeof(line), "a commit in the wait: %s", commits[i].says);
		check(line,
		      waits && gr_info->route_sync_tier2 == commits[i].ends &&
			      BGP_GR_SELECT_DEFERRAL_TIMER_IS_RUNNING(bgp, AFI_IP, SAFI_UNICAST) ==
				      !commits[i].ends);
		if (!model_committed(NULL))
			exit(1);
	}
}

/* The session of peer comes up and goes, and settles what is expected of it. */
static void had_a_session(struct peer *peer, afi_t afi, safi_t safi)
{
	SET_FLAG(peer->cap, PEER_CAP_RESTART_RCV | PEER_CAP_RESTART_ADV);
	peer->afc_nego[afi][safi] = 1;
	bgp_fsm_change_status(peer->connection, Established);
	peer->afc_nego[afi][safi] = 0;
	bgp_fsm_change_status(peer->connection, Idle);
}

/*
 * A commit gives what a table waits for to a neighbor that was there before and
 * had no part in the wait.
 */
static void responsibility_moves_cases(void)
{
#define FAMILIES(ipv4, ipv6)                                                                      \
	",\"address-family\":{\"ipv4-unicast\":{\"admin-state\":\"" ipv4                          \
	"\"},\"ipv6-unicast\":{\"admin-state\":\"" ipv6 "\"}}"
#define PAIR(one, other)                                                                          \
	BGP(MODE("restarter")                                                                     \
		    NEIGHBORS(NEIGHBOR("198.51.100.1", one) "," NEIGHBOR("198.51.100.2", other)))
	static const struct {
		const char *says;
		const char *before, *behind;
	} commits[] = {
		{ "the family", PAIR("", FAMILIES("disable", "enable")),
		  PAIR(FAMILIES("disable", "enable"), FAMILIES("enable", "enable")) },
		{ "graceful restart", PAIR("", MODE("disable")),
		  PAIR(",\"admin-state\":\"disable\"", MODE("restarter")) },
	};
	char line[128];

	for (size_t i = 0; i < array_size(commits); i++) {
		struct bgp *bgp = made(commits[i].before);
		const struct graceful_restart_info *gr_info = &bgp->gr_info[AFI_IP][SAFI_UNICAST];
		struct peer *other = tier_neighbor(bgp, "198.51.100.2", false);
		bool waits;

		bgp_gr_start_all_deferral_timers(bgp);
		had_a_session(other, i ? AFI_IP : AFI_IP6, SAFI_UNICAST);
		waits = event_is_scheduled(gr_info->t_select_deferral);
		made(commits[i].behind);
		snprintfrr(line, sizeof(line),
			   "a commit gives %s to another neighbor: it is waited for",
			   commits[i].says);
		check(line, waits && event_is_scheduled(gr_info->t_select_deferral) &&
				    !gr_info->route_sync_tier2);
		if (!model_committed(NULL))
			exit(1);
	}
#undef FAMILIES
#undef PAIR
}

/* A session behind the ends of all waits leaves nothing that is expected of a neighbor. */
static void session_behind_the_end_case(void)
{
	struct bgp *bgp = made(BGP(MODE("restarter") NEIGHBORS(NEIGHBOR("198.51.100.1", ""))));
	struct peer *peer = tier_neighbor(bgp, "198.51.100.1", false);
	afi_t afi;
	safi_t safi;

	bgp_gr_peerless_start(bgp);
	FOREACH_AFI_SAFI_GR (afi, safi)
		bgp->gr_info[afi][safi].select_defer_over = true;
	/* as the peer of an incoming connection brings it */
	bgp_gr_peer_expect(peer);
	bgp_fsm_change_status(peer->connection, Established);
	check("a session without graceful restart behind the end: no End-of-RIB is expected",
	      !CHECK_FLAG(peer->af_sflags[AFI_IP][SAFI_UNICAST], PEER_STATUS_GR_WAIT_EOR));
	bgp_fsm_change_status(peer->connection, Idle);
	if (!model_committed(NULL))
		exit(1);
}

/* A neighbor of a listen range, whose group has the mode of graceful restart. */
#define RANGE(mode)                                                                               \
	",\"group\":[{\"name\":\"PG\",\"remote-as\":65002" MODE(                                  \
		mode) "}],\"dynamic-neighbors\":{\"range\":[{\"prefix\":\"192.0.2.0/24\",\"group\":\"PG\"}]}"

/* A connection of the range is accepted: each call makes a neighbor. */
static struct peer *of_range(struct bgp *bgp)
{
	union sockunion su;
	struct peer *peer;

	if (str2sockunion("192.0.2.9", &su) < 0)
		exit(1);
	peer = peer_lookup_dynamic_shared(bgp, &su);
	if (!peer) {
		printf("no neighbor of the range\n");
		exit(1);
	}
	return peer;
}

/*
 * A neighbor of a listen range comes and goes, both outside a commit: zebra
 * keeps the routes of the instance and of its tenant by what stands then, and no
 * table waits for the one that went.
 */
static void range_neighbor_cases(void)
{
	const struct graceful_restart_info *gr_info;
	struct bgp *bgp, *red;
	struct peer *peer;
	struct vrf *vrf;

	red_named(NULL);
	bgp = made(FOLLOWER(RANGE("disable")));
	red = bgp_lookup_by_name("RED");
	check("a neighbor of a range: zebra keeps the routes before it comes",
	      red && bgp->present_zebra_gr_state == ZEBRA_GR_ENABLE &&
		      red->present_zebra_gr_state == ZEBRA_GR_ENABLE);
	peer = of_range(bgp);
	run_for(100);
	check("a neighbor of a range without graceful restart: zebra keeps no routes",
	      bgp->present_zebra_gr_state == ZEBRA_GR_DISABLE);
	check("a neighbor of a range without graceful restart: zebra keeps none of a tenant",
	      red->present_zebra_gr_state == ZEBRA_GR_DISABLE);
	bgp_stop(peer->connection);
	run_for(100);
	check("a neighbor of a range went: zebra keeps the routes",
	      bgp->present_zebra_gr_state == ZEBRA_GR_ENABLE);
	check("a neighbor of a range went: zebra keeps those of a tenant",
	      red->present_zebra_gr_state == ZEBRA_GR_ENABLE);
	if (!model_committed(NULL))
		exit(1);
	vrf = vrf_lookup_by_name("RED");
	vrf_disable(vrf);
	vrf_delete(vrf);

	bgp = made(BGP(MODE("restarter") RANGE("restarter")));
	gr_info = &bgp->gr_info[AFI_IP][SAFI_UNICAST];
	peer = of_range(bgp);
	bgp_gr_start_all_deferral_timers(bgp);
	bgp_gr_waits_ask(bgp);
	check("a neighbor of a range: a table waits for it",
	      event_is_scheduled(gr_info->t_select_deferral));
	bgp_stop(peer->connection);
	run_for(100);
	check("a neighbor of a range went: no table waits for it",
	      gr_info->route_sync_tier2 &&
		      !BGP_GR_SELECT_DEFERRAL_TIMER_IS_RUNNING(bgp, AFI_IP, SAFI_UNICAST));
	if (!model_committed(NULL))
		exit(1);
}

/* The thread that reads the packets finds a broken header, as bgp_io.c does. */
static void *notifies(void *arg)
{
	bgp_notify_io_invalid(arg, BGP_NOTIFY_HEADER_ERR, BGP_NOTIFY_HEADER_BAD_MESLEN, NULL, 0);
	return NULL;
}

/* What zebra and the tables are told of a neighbor is told by the main loop alone. */
static void other_thread_case(void)
{
	struct bgp *bgp = made(BGP(MODE("restarter") NEIGHBORS(NEIGHBOR("198.51.100.1", ""))));
	struct peer *peer = tier_neighbor(bgp, "198.51.100.1", false);
	pthread_t thread;

	/* zebra has to hear something */
	bgp->present_zebra_gr_state = ZEBRA_GR_DISABLE;
	told[0] = '\0';
	if (pthread_create(&thread, NULL, notifies, peer->connection))
		exit(1);
	pthread_join(thread, NULL);
	check("a broken packet: its thread tells zebra nothing", !told[0]);
	run_for(100);
	check("a broken packet: the main loop tells zebra", !strcmp(told, " enable"));
	if (!model_committed(NULL))
		exit(1);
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
	bgp_if_init();

	instance_end_case("selection deferral timer", SELECT_DEFERRAL);
	instance_end_case("route selection timer", ROUTE_SELECT);
	instance_end_case("tier-2 selection deferral timer", SELECT_DEFERRAL_TIER2);
	other_instance_case();
	walk_at_the_end_case();
	start_after_the_end_case();
	deferral_expires_case();
	tier_cases();
	neighbor_cases();
	record_cases();
	own_mode_cases();
	follower_cases();
	commit_in_the_wait_cases();
	responsibility_moves_cases();
	session_behind_the_end_case();
	range_neighbor_cases();
	other_thread_case();
	restart_expiry_case(false, 0);
	restart_expiry_case(false, 1);
	restart_expiry_case(true, 0);
	restart_expiry_case(true, 1);

	model_process_shutdown();
	return failed;
}
