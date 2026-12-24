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
 */

#include <zebra.h>

#include "frrevent.h"
#include "memory.h"
#include "sockunion.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_bfd.h"
#include "bgpd/bgp_fsm.h"
#include "bgpd/bgp_path.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_table.h"
#include "bgpd/bgp_vty.h"
#include "bgpd/bgp_zebra.h"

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
	bgp->gr_route_sync_pending = true;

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
		      bgp->gr_route_sync_pending);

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
	bgp->gr_route_sync_pending = false;
	bgp_gr_start_all_deferral_timers(bgp);
	none_scheduled("instance that ended: no selection deferral starts", bgp);
	check("instance that ended: no wait is open",
	      !gr_info->af_enabled && !bgp->gr_route_sync_pending);

	bgp_start_tier2_deferral_timer(bgp, AFI_IP, SAFI_UNICAST);
	none_scheduled("instance that ended: no tier-2 selection deferral starts", bgp);
	check("instance that ended: no tier-2 wait is open", !gr_info->select_defer_tier2_required);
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
	t->bgp->gr_route_sync_pending = false;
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

/* as bgp_update_receive_eor() takes it */
static void end_of_rib(struct tiers *t, struct peer *peer)
{
	SET_FLAG(peer->af_sflags[t->afi][t->safi], PEER_STATUS_EOR_RECEIVED);
	UNSET_FLAG(peer->af_sflags[t->afi][t->safi], PEER_STATUS_GR_WAIT_EOR);
	if (!tiers_info(t)->select_defer_over || BGP_MULTIHOP_GR_PENDING(t->bgp, t->afi, t->safi))
		bgp_gr_check_path_select(t->bgp, t->afi, t->safi);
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

/* What zebra is told of a graceful restart of the instance, as the function writes it down. */
__typeof__(bgp_zebra_send_capabilities) __wrap_bgp_zebra_send_capabilities;
static char told[128];

int __wrap_bgp_zebra_send_capabilities(struct bgp *bgp, bool disable)
{
	strlcat(told, disable ? " disable" : " enable", sizeof(told));
	bgp->present_zebra_gr_state = disable ? ZEBRA_GR_DISABLE : ZEBRA_GR_ENABLE;
	return BGP_GR_SUCCESS;
}

#define MODE(mode)		",\"graceful-restart\":{\"mode\":\"" mode "\"}"
#define NEIGHBORS(of)		",\"neighbor\":[" of "]"
#define NEIGHBOR(address, more) "{\"address\":\"" address "\",\"remote-as\":65002" more "}"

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
	walk_at_the_end_case();
	start_after_the_end_case();
	deferral_expires_case();
	tier_cases();
	record_cases();
	restart_expiry_case(false, 0);
	restart_expiry_case(false, 1);
	restart_expiry_case(true, 0);
	restart_expiry_case(true, 1);

	model_process_shutdown();
	return failed;
}
