// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What a tenant knows of a gateway IP that its EVPN IP prefix routes name
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/frrevent.h"
#include "lib/if.h"
#include "lib/ipaddr.h"
#include "lib/memory.h"
#include "lib/nexthop.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_debug.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_evpn_gateway_owner.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_nexthop.h"
#include "bgpd/bgp_nht.h"

DEFINE_MTYPE_STATIC(BGPD, EVPN_GW, "BGP EVPN gateway IP");
DEFINE_MTYPE_STATIC(BGPD, EVPN_GW_WORK, "BGP EVPN gateway IPs of a tenant");

static void evpn_gw_work_run(struct event *event);

static void evpn_gw_work_schedule(struct evpn_gw_work *work)
{
	event_add_event(bm->master, evpn_gw_work_run, work, 0, &work->t_judge);
}

static void evpn_gw_work_end(struct evpn_gw_work *work)
{
	if (work->gateways || work->runs)
		return;
	event_cancel(&work->t_judge);
	evpn_gw_waiting_fini(&work->waiting);
	evpn_gw_waiting_fini(&work->judging);
	work->tenant->evpn_gateways = NULL;
	XFREE(MTYPE_EVPN_GW_WORK, work);
}

struct evpn_gw *evpn_gw_new(struct bgp_nexthop_cache *bnc)
{
	struct evpn_gw *gw = XCALLOC(MTYPE_EVPN_GW, sizeof(*gw));
	struct evpn_gw_work *work = bnc->bgp->evpn_gateways;

	if (!work) {
		work = XCALLOC(MTYPE_EVPN_GW_WORK, sizeof(*work));
		work->tenant = bnc->bgp;
		evpn_gw_waiting_init(&work->waiting);
		evpn_gw_waiting_init(&work->judging);
		bnc->bgp->evpn_gateways = work;
	}
	work->gateways++;
	gw->bnc = bnc;
	gw->verdict = evpn_resolve_overlay_index() ? EVPN_GW_NO_ROUTE : EVPN_GW_OFF;
	return gw;
}

void evpn_gw_free(struct evpn_gw **gwp)
{
	struct evpn_gw *gw = *gwp;
	struct evpn_gw_work *work;

	if (!gw)
		return;
	work = gw->bnc->bgp->evpn_gateways;
	if (gw->on)
		evpn_gw_waiting_del(gw->on, gw);
	XFREE(MTYPE_EVPN_GW, *gwp);
	work->gateways--;
	evpn_gw_work_end(work);
}

void evpn_gw_changed(struct evpn_gw *gw)
{
	struct evpn_gw_work *work = gw->bnc->bgp->evpn_gateways;

	/* one that the run under way still has to judge is judged from what is true then */
	if (gw->on)
		return;
	gw->on = &work->waiting;
	evpn_gw_waiting_add_tail(gw->on, gw);
	evpn_gw_work_schedule(work);
}

void evpn_gw_answered(struct evpn_gw *gw, bool others)
{
	if (others)
		gw->changes++;
	evpn_gw_changed(gw);
}

void evpn_gw_address_changed(struct bgp *tenant, const struct ipaddr *address)
{
	const bool v6 = IS_IPADDR_V6(address);
	struct bgp_nexthop_cache *bnc;
	struct prefix p = {};

	if (!tenant || !tenant->evpn_gateways || ipaddr_is_zero(address))
		return;
	p.family = v6 ? AF_INET6 : AF_INET;
	p.prefixlen = v6 ? IPV6_MAX_BITLEN : IPV4_MAX_BITLEN;
	if (v6)
		p.u.prefix6 = address->ipaddr_v6;
	else
		p.u.prefix4 = address->ipaddr_v4;
	bnc = bnc_find(&tenant->nexthop_cache_table[v6 ? AFI_IP6 : AFI_IP], &p, 0, 0, true);
	if (bnc)
		evpn_gw_changed(bnc->gateway);
}

void evpn_gw_tenant_changed(struct bgp *tenant)
{
	struct evpn_gw_work *work = tenant ? tenant->evpn_gateways : NULL;

	if (!work || work->all)
		return;
	work->all = true;
	evpn_gw_work_schedule(work);
}

/* A next hop leads there: its device is up, or not known here yet. zebra resolved over it */
static bool evpn_gw_hop_usable(const struct nexthop *hop)
{
	const struct interface *ifp;

	if (hop->type == NEXTHOP_TYPE_BLACKHOLE)
		return false;
	ifp = hop->ifindex ? if_lookup_by_index(hop->ifindex, hop->vrf_id) : NULL;
	return !ifp || if_is_operative(ifp);
}

static enum evpn_gw_answer evpn_gw_answer_of(const struct bgp_nexthop_cache *bnc)
{
	if (!bnc->nexthop_num)
		return EVPN_GW_ANSWER_NONE;
	switch (bnc->answer_type) {
	case ZEBRA_ROUTE_LOCAL:
		return EVPN_GW_ANSWER_LOCAL;
	case ZEBRA_ROUTE_CONNECT:
		return EVPN_GW_ANSWER_CONNECTED;
	case ZEBRA_ROUTE_BGP:
		if (prefix_same(&bnc->resolved_prefix, &bnc->prefix))
			return EVPN_GW_ANSWER_HOST;
		break;
	default:
		break;
	}
	return EVPN_GW_ANSWER_OTHER;
}

static struct evpn_gw_evidence evpn_gw_look(const struct evpn_gw *gw)
{
	const struct bgp_nexthop_cache *bnc = gw->bnc;
	struct evpn_gw_evidence evidence = {
		.answer = evpn_gw_answer_of(bnc),
		.source = bnc->answer_source,
	};

	for (const struct nexthop *hop = bnc->nexthop; hop && !evidence.usable; hop = hop->next)
		evidence.usable = evpn_gw_hop_usable(hop);
	if (evidence.answer == EVPN_GW_ANSWER_CONNECTED)
		evidence.place = bgp_evpn_gateway_place(bnc, &evidence.bound);
	return evidence;
}

/* Judge a gateway and tell its paths. It can be gone behind that */
static void evpn_gw_judge_now(struct evpn_gw *gw)
{
	const enum evpn_gw_mode mode = evpn_resolve_overlay_index() ? EVPN_GW_MODE_STRICT
								    : EVPN_GW_MODE_DISABLED;
	const struct evpn_gw_evidence evidence = evpn_gw_look(gw);
	const struct evpn_gw_held held = {
		.verdict = gw->verdict,
		.by = gw->by,
		.stands = evidence.place == EVPN_GW_PLACE_LINKED && evidence.bound,
	};
	const uint32_t metric = gw->told.metric;
	struct bgp_nexthop_cache *bnc = gw->bnc;

	gw->verdict = evpn_gw_judge(mode, &held, &evidence);
	gw->by = evidence.answer;
	if (evpn_gw_step(&gw->told, gw->verdict, gw->changes, bnc->metric, false) ==
	    EVPN_GW_TELL_NOBODY) {
		COND_FLAG(bnc->flags, BGP_NEXTHOP_EVPN_INCOMPLETE,
			  !gw->told.resolved && bnc->nexthop_num);
		return;
	}
	if (BGP_DEBUG(nht, NHT))
		zlog_debug("%s(%u): gateway IP %pFX is %sresolved", bnc->bgp->name_pretty,
			   bnc->bgp->vrf_id, &bnc->prefix, gw->told.resolved ? "" : "not ");

	COND_FLAG(bnc->flags, BGP_NEXTHOP_VALID, gw->told.resolved);
	COND_FLAG(bnc->flags, BGP_NEXTHOP_EVPN_INCOMPLETE, !gw->told.resolved && bnc->nexthop_num);
	bnc->change_flags = 0;
	SET_FLAG(bnc->change_flags, BGP_NEXTHOP_CHANGED);
	if (metric != gw->told.metric)
		SET_FLAG(bnc->change_flags, BGP_NEXTHOP_METRIC_CHANGED);
	evaluate_paths(bnc);
}

static void evpn_gw_work_run(struct event *event)
{
	struct evpn_gw_work *work = EVENT_ARG(event);
	struct bgp_nexthop_cache *bnc;
	struct evpn_gw *gw;

	if (work->all) {
		work->all = false;
		for (afi_t afi = AFI_IP; afi <= AFI_IP6; afi++)
			frr_each (bgp_nexthop_cache, &work->tenant->nexthop_cache_table[afi], bnc)
				if (bnc->gateway)
					evpn_gw_changed(bnc->gateway);
		event_cancel(&work->t_judge);
	}
	/* what the deliveries add is for the next run */
	evpn_gw_waiting_swap_all(&work->judging, &work->waiting);
	frr_each (evpn_gw_waiting, &work->judging, gw)
		gw->on = &work->judging;
	work->runs = true;
	while ((gw = evpn_gw_waiting_pop(&work->judging))) {
		gw->on = NULL;
		evpn_gw_judge_now(gw);
	}
	work->runs = false;
	evpn_gw_work_end(work);
}
