// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What a tenant knows of a gateway IP that its EVPN IP prefix routes name
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/frrevent.h"
#include "lib/if.h"
#include "lib/ipaddr.h"
#include "lib/jhash.h"
#include "lib/memory.h"
#include "lib/nexthop.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_debug.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_evpn_gateway_owner.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_nexthop.h"
#include "bgpd/bgp_nht.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_table.h"
#include "bgpd/bgp_zebra.h"

DEFINE_MTYPE_STATIC(BGPD, EVPN_GW, "BGP EVPN gateway IP");
DEFINE_MTYPE_STATIC(BGPD, EVPN_GW_WORK, "BGP EVPN gateway IPs of a tenant");
DEFINE_MTYPE_STATIC(BGPD, EVPN_GW_COVER, "BGP route over an EVPN gateway IP");

/* A destination, held, with a route that may hide a gateway from now on, or no longer */
struct evpn_gw_cover {
	struct bgp_dest *dest;
	struct evpn_gw_covers_item item;
};

static int evpn_gw_cover_cmp(const struct evpn_gw_cover *a, const struct evpn_gw_cover *b)
{
	return numcmp((uintptr_t)a->dest, (uintptr_t)b->dest);
}

static uint32_t evpn_gw_cover_hash(const struct evpn_gw_cover *cover)
{
	return jhash(&cover->dest, sizeof(cover->dest), 0);
}

DECLARE_HASH(evpn_gw_covers, struct evpn_gw_cover, item, evpn_gw_cover_cmp, evpn_gw_cover_hash);

static void evpn_gw_work_run(struct event *event);

static void evpn_gw_work_schedule(struct evpn_gw_work *work)
{
	event_add_event(bm->master, evpn_gw_work_run, work, 0, &work->t_judge);
}

static void evpn_gw_work_end(struct evpn_gw_work *work)
{
	if (work->gateways || work->runs || evpn_gw_covers_count(&work->covers))
		return;
	event_cancel(&work->t_judge);
	evpn_gw_waiting_fini(&work->waiting);
	evpn_gw_waiting_fini(&work->judging);
	evpn_gw_covers_fini(&work->covers);
	work->tenant->evpn_gateways = NULL;
	XFREE(MTYPE_EVPN_GW_WORK, work);
}

/* The first gateway of the tenant that is in net, or the next one: they are in order */
static struct bgp_nexthop_cache *evpn_gw_first_in(struct bgp *tenant, const struct prefix *net)
{
	struct bgp_nexthop_cache from = { .is_evpn_gwip_nexthop = true, .prefix = *net };
	struct bgp_nexthop_cache *bnc;

	from.prefix.prefixlen = prefix_blen(net) * 8;
	bnc = bgp_nexthop_cache_find_gteq(&tenant->nexthop_cache_table[family2afi(net->family)],
					  &from);
	return bnc && bnc->gateway && prefix_match(net, &bnc->prefix) ? bnc : NULL;
}

static struct bgp_nexthop_cache *evpn_gw_next_in(struct bgp_nexthop_cache *bnc,
						 const struct prefix *net)
{
	bnc = bgp_nexthop_cache_next(bnc->tree, bnc);
	return bnc && bnc->gateway && prefix_match(net, &bnc->prefix) ? bnc : NULL;
}

/*
 * Whether this router made the path of other routes: a route behind a gateway, an
 * aggregate, or a copy from another instance that comes from one of them.
 */
static bool evpn_gw_path_is_made(const struct bgp_path_info *path)
{
	struct bgp_evpn_gateway gateway;

	while (path) {
		if (path->sub_type == BGP_ROUTE_AGGREGATE || bgp_path_evpn_gateway(path, &gateway))
			return true;
		path = path->sub_type == BGP_ROUTE_IMPORTED && path->extra && path->extra->vrfleak
			       ? path->extra->vrfleak->parent
			       : NULL;
	}
	return false;
}

const struct prefix *evpn_gw_path_hides(const struct bgp_path_info *path)
{
	const struct bgp_table *table = bgp_dest_table(path->net);
	const struct prefix *p = bgp_dest_get_prefix(path->net);

	if (table->safi != SAFI_UNICAST || !table->bgp->evpn_gateways ||
	    !evpn_gw_path_is_made(path))
		return NULL;
	for (struct bgp_nexthop_cache *bnc = evpn_gw_first_in(table->bgp, p); bnc;
	     bnc = evpn_gw_next_in(bnc, p))
		if (evpn_gw_hides(p->prefixlen, bnc->prefix.prefixlen,
				  bgp_connected_len(table->bgp, &bnc->prefix)))
			return &bnc->prefix;
	return NULL;
}

static void evpn_gw_cover_free(struct evpn_gw_cover *cover)
{
	bgp_dest_unlock_node(cover->dest);
	XFREE(MTYPE_EVPN_GW_COVER, cover);
}

/* The next run looks at the routes of dest: a caller can be in the middle of a selection */
static void evpn_gw_cover_add(struct evpn_gw_work *work, struct bgp_dest *dest)
{
	struct evpn_gw_cover *cover, key = { .dest = dest };

	if (CHECK_FLAG(work->tenant->flags, BGP_FLAG_DELETE_IN_PROGRESS) ||
	    evpn_gw_covers_find(&work->covers, &key))
		return;
	cover = XCALLOC(MTYPE_EVPN_GW_COVER, sizeof(*cover));
	cover->dest = bgp_dest_lock_node(dest);
	evpn_gw_covers_add(&work->covers, cover);
	evpn_gw_work_schedule(work);
}

/* An aggregate stays as it is but for zebra, a copy is valid or not */
static void evpn_gw_covers_look(struct evpn_gw_work *work)
{
	struct evpn_gw_cover *cover;
	struct bgp_path_info *pi;

	while ((cover = evpn_gw_covers_pop(&work->covers))) {
		const struct bgp_table *table = bgp_dest_table(cover->dest);

		for (pi = bgp_dest_get_bgp_path_info(cover->dest); pi; pi = pi->next)
			if (pi->sub_type == BGP_ROUTE_IMPORTED && evpn_gw_path_is_made(pi))
				bgp_path_nht_ask_copy(pi);
		pi = bgp_dest_selected(cover->dest);
		if (pi && pi->sub_type == BGP_ROUTE_AGGREGATE)
			bgp_zebra_announce_prefix(work->tenant, table->afi, table->safi,
						  bgp_dest_get_prefix(cover->dest));
		evpn_gw_cover_free(cover);
	}
}

void evpn_gw_tenant_ends(struct bgp *tenant)
{
	struct evpn_gw_work *work = tenant->evpn_gateways;
	struct evpn_gw_cover *cover;

	if (!work)
		return;
	while ((cover = evpn_gw_covers_pop(&work->covers)))
		evpn_gw_cover_free(cover);
	evpn_gw_work_end(work);
}

/* What may hide the gateway of bnc has changed: the routes that cover it look again */
static void evpn_gw_covering_changed(const struct bgp_nexthop_cache *bnc)
{
	struct bgp_table *table = bnc->bgp->rib[family2afi(bnc->prefix.family)][SAFI_UNICAST];
	struct bgp_dest *match = table ? bgp_node_match(table, &bnc->prefix) : NULL;
	const struct bgp_path_info *pi;

	for (struct bgp_dest *dest = match; dest; dest = bgp_dest_parent_nolock(dest))
		for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
			if (pi->nexthop && pi->nexthop->gateway) {
				pi->nexthop->gateway->hiding = true;
				evpn_gw_changed(pi->nexthop->gateway);
			} else if (evpn_gw_path_is_made(pi)) {
				evpn_gw_cover_add(bnc->bgp->evpn_gateways, dest);
			}
	if (match)
		bgp_dest_unlock_node(match);
}

void evpn_gw_connected_changed(struct bgp *tenant, const struct prefix *connected)
{
	if (!tenant->evpn_gateways)
		return;
	for (struct bgp_nexthop_cache *bnc = evpn_gw_first_in(tenant, connected); bnc;
	     bnc = evpn_gw_next_in(bnc, connected))
		evpn_gw_covering_changed(bnc);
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
		evpn_gw_covers_init(&work->covers);
		bnc->bgp->evpn_gateways = work;
	}
	work->gateways++;
	gw->bnc = bnc;
	gw->verdict = bnc->bgp->gateway_mode == EVPN_GW_MODE_DISABLED ? EVPN_GW_OFF
								      : EVPN_GW_NO_ROUTE;
	evpn_gw_covering_changed(bnc);
	return gw;
}

void evpn_gw_free(struct evpn_gw **gwp)
{
	struct evpn_gw *gw = *gwp;
	struct evpn_gw_work *work;

	if (!gw)
		return;
	work = gw->bnc->bgp->evpn_gateways;
	evpn_gw_covering_changed(gw->bnc);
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

bool evpn_gw_waits(const struct bgp *tenant)
{
	const struct evpn_gw_work *work = tenant->evpn_gateways;

	return work && (work->t_judge || work->runs);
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
	const struct evpn_gw_evidence evidence = evpn_gw_look(gw);
	const struct evpn_gw_held held = {
		.verdict = gw->verdict,
		.by = gw->by,
		.stands = evidence.place == EVPN_GW_PLACE_LINKED && evidence.bound,
	};
	const uint32_t metric = gw->told.metric;
	struct bgp_nexthop_cache *bnc = gw->bnc;
	enum evpn_gw_tell tell;

	gw->verdict = evpn_gw_judge(bnc->bgp->gateway_mode, &held, &evidence);
	gw->by = evidence.answer;
	tell = evpn_gw_step(&gw->told, gw->verdict, gw->changes, bnc->metric, gw->hiding);
	gw->hiding = false;
	COND_FLAG(bnc->flags, BGP_NEXTHOP_VALID, gw->told.resolved);
	COND_FLAG(bnc->flags, BGP_NEXTHOP_EVPN_INCOMPLETE, !gw->told.resolved && bnc->nexthop_num);
	bnc->change_flags = 0;
	if (tell == EVPN_GW_TELL_NOBODY)
		return;
	if (tell == EVPN_GW_TELL_HIDING) {
		evaluate_paths(bnc);
		return;
	}
	if (BGP_DEBUG(nht, NHT))
		zlog_debug("%s(%u): gateway IP %pFX is %sresolved", bnc->bgp->name_pretty,
			   bnc->bgp->vrf_id, &bnc->prefix, gw->told.resolved ? "" : "not ");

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
	evpn_gw_covers_look(work);
	while ((gw = evpn_gw_waiting_pop(&work->judging))) {
		gw->on = NULL;
		evpn_gw_judge_now(gw);
	}
	work->runs = false;
	evpn_gw_work_end(work);
}

const char *evpn_gw_show(const struct evpn_gw *gw, char *why, size_t len)
{
	const struct bgp_nexthop_cache *bnc = gw->bnc;
	const char *sources = bnc->bgp->gateway_mode == EVPN_GW_MODE_STRICT
				      ? "a MAC/IP route"
				      : "a MAC/IP route or an IP prefix route without a gateway";
	const vni_t vni = bnc->answer_place.bd.wire.vni;

	switch (gw->verdict) {
	case EVPN_GW_OFF:
		strlcpy(why, "gateway-ip-resolution is disabled", len);
		return "disabled";
	case EVPN_GW_NO_ROUTE:
		if (!bnc->nexthop_num)
			strlcpy(why, "no route to it", len);
		else if (bnc->nexthop && bnc->nexthop->type == NEXTHOP_TYPE_BLACKHOLE)
			strlcpy(why, "its route is a blackhole", len);
		else
			strlcpy(why, "the device of its route is down", len);
		return "no-route";
	case EVPN_GW_WAITING:
		if (gw->by == EVPN_GW_ANSWER_HOST)
			strlcpy(why, "it is not known yet what its host route is of", len);
		else
			strlcpy(why, "the bridge domain of its subnet is not known yet", len);
		return "waiting";
	case EVPN_GW_OWN_ADDRESS:
		strlcpy(why, "an address of this router", len);
		return "own-address";
	case EVPN_GW_NO_SOURCE:
		if (gw->by == EVPN_GW_ANSWER_HOST)
			snprintfrr(why, len, "its host route is not of %s", sources);
		else
			snprintfrr(why, len, "bridge domain of VNI %u has no MAC/IP route of it",
				   vni);
		return "no-source";
	case EVPN_GW_NOT_BOUND:
		if (gw->by == EVPN_GW_ANSWER_CONNECTED)
			snprintfrr(why, len, "its subnet %pFX is in no bridge domain of this VRF",
				   &bnc->resolved_prefix);
		else
			snprintfrr(why, len, "only the %s route %pFX leads to it",
				   zebra_route_string(bnc->answer_type), &bnc->resolved_prefix);
		return "not-bound";
	case EVPN_GW_RESOLVED:
		if (gw->by == EVPN_GW_ANSWER_HOST)
			snprintfrr(why, len, "by the host route of %s", sources);
		else
			snprintfrr(why, len, "in the bridge domain of VNI %u", vni);
		return "resolved";
	}
	assert(!"a verdict without a name");
}
