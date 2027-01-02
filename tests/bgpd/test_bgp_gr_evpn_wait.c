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
	memset(bgp, 0, sizeof(*bgp));
	bgp->name_pretty = XSTRDUP(MTYPE_TMP, name);
	bgp->inst_type = type;
	bgp->vrf_id = vrf_id;
	bgp->l3vni = l3vni;
	bgp->peer = list_new();
	bgp->global_gr_present_state = GLOBAL_GR;
	bgp->select_defer_time = 3600;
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
	UNSET_FLAG(bm->flags, BM_FLAG_GR_COMPLETE);
	bm->bgp_evpn = &evpn;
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
					break;
				case ROUTE_GOES:
					route_goes(&evpn, AFI_L2VPN, SAFI_EVPN, false);
					break;
				case HAPPENINGS:
					break;
				}
			}
			due(what, waits_can_end(&evpn), true);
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

int main(void)
{
	master = event_master_create(NULL);
	bm = &test_bm;
	bm->master = master;
	bm->bgp = list_new();
	instance(&evpn, "VRF default", BGP_INSTANCE_TYPE_DEFAULT, VRF_DEFAULT, 4000);
	instance(&red, "VRF RED", BGP_INSTANCE_TYPE_VRF, 3, 4001);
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

	reset();
	return failed;
}
