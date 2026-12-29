// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The routes of what this node gives up at a single-active Ethernet segment, see
 * bgp_evpn_farewell.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/evpn_handover.h"
#include "lib/jhash.h"
#include "lib/memory.h"
#include "lib/monotime.h"
#include "lib/typesafe.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_debug.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_evpn_df.h"
#include "bgpd/bgp_evpn_farewell.h"
#include "bgpd/bgp_evpn_handover.h"
#include "bgpd/bgp_evpn_mh.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_rd.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_table.h"

DEFINE_MTYPE_STATIC(BGPD, EVPN_FAREWELL, "BGP EVPN farewell");

PREDECL_HASH(farewells);
PREDECL_DLIST(farewells_order);

struct bgp_evpn_farewell {
	struct farewells_item item;
	struct farewells_order_item order;
	/* the EVI */
	esi_t esi;
	vni_t vni;
	/* the route */
	struct bgp *bgp;
	struct prefix_rd prd;
	struct prefix_evpn prefix;
	/* as its publisher: no other farewell of this process has it */
	uint64_t number;
	uint64_t last;
	struct evpn_ho_farewell state;
	/* when to step again if nothing happens, 0: never */
	int64_t wake;
};

static int farewell_cmp(const struct bgp_evpn_farewell *a, const struct bgp_evpn_farewell *b)
{
	return numcmp(a->vni, b->vni) ?: memcmp(&a->esi, &b->esi, sizeof(a->esi));
}

static uint32_t farewell_hash(const struct bgp_evpn_farewell *farewell)
{
	return jhash(&farewell->esi, sizeof(farewell->esi), farewell->vni);
}

DECLARE_HASH(farewells, struct bgp_evpn_farewell, item, farewell_cmp, farewell_hash);
DECLARE_DLIST(farewells_order, struct bgp_evpn_farewell, order);

static struct farewells_head farewells = INIT_HASH(farewells);
/* the one that began first is the first that is over */
static struct farewells_order_head in_order = INIT_DLIST(in_order);
static uint64_t farewells_begun;
static struct event *t_over;

static void over_event(struct event *event);

static int64_t now_ms(void)
{
	return monotime_ns() / 1000000;
}

static struct bgp_evpn_farewell *farewell_of(const struct bgp_evpn_es_evi *es_evi)
{
	const struct bgp_evpn_farewell key = { .esi = es_evi->es->esi, .vni = es_evi->vpn->vni };

	return farewells_find(&farewells, &key);
}

static void over_arm(void)
{
	const struct bgp_evpn_farewell *farewell;

	event_cancel(&t_over);
	frr_each (farewells_order_const, &in_order, farewell)
		if (farewell->wake) {
			event_add_timer_msec(bm->master, over_event, NULL,
					     MAX(farewell->wake - now_ms(), 0), &t_over);
			return;
		}
}

static void farewell_free(struct bgp_evpn_farewell *farewell)
{
	farewells_del(&farewells, farewell);
	farewells_order_del(&in_order, farewell);
	XFREE(MTYPE_EVPN_FAREWELL, farewell);
	if (!farewells_count(&farewells))
		event_cancel(&t_over);
}

static struct bgp_evpn_publisher publisher_of(const struct bgp_evpn_farewell *farewell)
{
	return (struct bgp_evpn_publisher){ .kind = BGP_EVPN_PUBLISHER_FAREWELL,
					    .number = farewell->number };
}

/* The node of the route in the global table, locked, or NULL. */
static struct bgp_dest *farewell_dest(const struct bgp_evpn_farewell *farewell)
{
	struct prefix_rd prd = farewell->prd;

	return bgp_evpn_global_node_lookup(farewell->bgp->rib[AFI_L2VPN][SAFI_EVPN], SAFI_EVPN,
					   &farewell->prefix, &prd, NULL);
}

/*
 * The route goes from one publisher to another as it is. False: from has none there.
 */
static bool route_goes(const struct bgp_evpn_farewell *farewell, struct bgp_evpn_publisher from,
		       struct bgp_evpn_publisher to)
{
	struct bgp_dest *dest = farewell_dest(farewell);
	struct bgp_path_info *pi;

	if (!dest)
		return false;
	pi = bgp_evpn_published_path(farewell->bgp, dest, from);
	if (pi)
		bgp_evpn_path_publisher_set(pi, to);
	bgp_dest_unlock_node(dest);
	return pi;
}

static void farewell_withdraw(struct bgp_evpn_farewell *farewell)
{
	struct bgp_dest *dest = farewell_dest(farewell);
	struct bgp_path_info *pi;
	char esi[ESI_STR_LEN];

	if (BGP_DEBUG(evpn_mh, EVPN_MH_RT))
		zlog_debug("ES %s VNI %u: the route goes behind its goodbye",
			   esi_to_str(&farewell->esi, esi, sizeof(esi)), farewell->vni);
	if (dest) {
		pi = delete_evpn_route_entry(farewell->bgp, AFI_L2VPN, SAFI_EVPN, dest,
					     publisher_of(farewell));
		if (pi)
			bgp_process(farewell->bgp, dest, pi, AFI_L2VPN, SAFI_EVPN);
		bgp_dest_unlock_node(dest);
	}
	farewell_free(farewell);
}

/* es_evi: NULL for an EVI that is not at the port. The route is out: whoever asks looks. */
static struct evpn_ho_farewell_facts facts_of(const struct bgp_evpn_es *es,
					      const struct bgp_evpn_es_evi *es_evi, bool closed)
{
	return (struct evpn_ho_farewell_facts){
		.now = now_ms(),
		.use = bgp_evpn_df_es_use(es, es_evi),
		.closed = closed,
		.out = true,
		.ready = es_evi && es->out.out && CHECK_FLAG(es->flags, BGP_EVPNES_ADV_EVI) &&
			 !bgp_evpn_handover_first_waits(es_evi),
	};
}

bool bgp_evpn_farewell_begins(const struct bgp_evpn_es_evi *es_evi, bool at_port, bool closed)
{
	const struct bgp_evpn_es *es = es_evi->es;
	const struct evpn_ho_farewell_facts facts = facts_of(es, at_port ? es_evi : NULL, closed);
	struct evpn_ho_farewell none = {};
	int64_t wake;

	/* the port of a segment that ends is open to everybody from then on */
	return !bm->terminating && es_evi->handover && es->out.single_active &&
	       !bgp_evpn_df_es_ended(es) && !farewell_of(es_evi) &&
	       evpn_ho_farewell_step(&none, &facts, &wake) == EVPN_HO_FAREWELL_SAYS;
}

void bgp_evpn_farewell_takes(const struct bgp_evpn_es_evi *es_evi, const struct prefix_evpn *p,
			     uint64_t last)
{
	const struct evpn_ho_farewell_facts facts = facts_of(es_evi->es, NULL, true);
	struct bgp_evpn_farewell *farewell = XCALLOC(MTYPE_EVPN_FAREWELL, sizeof(*farewell));

	farewell->esi = es_evi->es->esi;
	farewell->vni = es_evi->vpn->vni;
	farewell->bgp = bgp_evpn_local_es_bgp(es_evi->es);
	farewell->prd = es_evi->vpn->evi->prd;
	farewell->prefix = *p;
	farewell->number = ++farewells_begun;
	farewell->last = last;
	(void)evpn_ho_farewell_step(&farewell->state, &facts, &farewell->wake);
	farewells_add(&farewells, farewell);
	farewells_order_add_tail(&in_order, farewell);
	if (!route_goes(farewell, bgp_evpn_publisher_bd(es_evi->vpn), publisher_of(farewell))) {
		farewell_free(farewell);
		return;
	}
	if (!event_is_scheduled(t_over))
		over_arm();
	if (BGP_DEBUG(evpn_mh, EVPN_MH_RT))
		zlog_debug("ES %s VNI %u: goodbye", es_evi->es->esi_str, farewell->vni);
}

/* es_evi: NULL for an EVI that is not at the port. True: the route is still its own. */
static bool farewell_steps(struct bgp_evpn_farewell *farewell, const struct bgp_evpn_es *es,
			   struct bgp_evpn_es_evi *es_evi)
{
	const struct evpn_ho_farewell_facts facts = facts_of(es, es_evi, true);

	switch (evpn_ho_farewell_step(&farewell->state, &facts, &farewell->wake)) {
	case EVPN_HO_FAREWELL_KEEPS:
	case EVPN_HO_FAREWELL_SAYS:
		/* one that waited for its EVI can have a time again */
		if (farewell->wake && !event_is_scheduled(t_over))
			over_arm();
		return true;
	case EVPN_HO_FAREWELL_WITHDRAWS:
		farewell_withdraw(farewell);
		return false;
	case EVPN_HO_FAREWELL_ENDS:
		(void)route_goes(farewell, publisher_of(farewell),
				 bgp_evpn_publisher_bd(es_evi->vpn));
		farewell_free(farewell);
		/* the others have to hear that this node is back before it opens */
		bgp_evpn_df_evi_waits_anew(es_evi);
		return false;
	}
	return true;
}

bool bgp_evpn_farewell_owns(struct bgp_evpn_es_evi *es_evi, bool at_port)
{
	struct bgp_evpn_farewell *farewell = farewell_of(es_evi);

	if (!farewell)
		return false;
	if (bgp_evpn_df_es_ended(es_evi->es)) {
		farewell_withdraw(farewell);
		return false;
	}
	return farewell_steps(farewell, es_evi->es, at_port ? es_evi : NULL);
}

bool bgp_evpn_farewell_due(const struct bgp_evpn_es_evi *es_evi, bool closed)
{
	const struct evpn_ho_farewell_facts facts = facts_of(es_evi->es, es_evi, closed);
	const struct bgp_evpn_farewell *farewell = farewell_of(es_evi);
	struct evpn_ho_farewell state;
	int64_t wake;

	/* asked at each look, so an EVI whose route went must not be due for good */
	if (!farewell)
		return CHECK_FLAG(es_evi->es->flags, BGP_EVPNES_ADV_EVI) &&
		       bgp_evpn_farewell_begins(es_evi, true, closed) &&
		       bgp_evpn_es_evi_is_out(es_evi);
	state = farewell->state;
	/* one that waited for its EVI has a time again when nobody knows the port any more */
	return evpn_ho_farewell_step(&state, &facts, &wake) != EVPN_HO_FAREWELL_KEEPS ||
	       wake != farewell->wake;
}

bool bgp_evpn_farewell_is_out(const struct bgp_evpn_es_evi *es_evi)
{
	return farewell_of(es_evi);
}

uint64_t bgp_evpn_farewell_last(const struct bgp_evpn_es_evi *es_evi)
{
	const struct bgp_evpn_farewell *farewell = farewell_of(es_evi);

	return farewell ? farewell->last : 0;
}

unsigned int bgp_evpn_farewells_count(const struct bgp_evpn_es *es)
{
	const struct bgp_evpn_farewell *farewell;
	unsigned int count = 0;

	frr_each (farewells_order_const, &in_order, farewell)
		count += !memcmp(&farewell->esi, &es->esi, sizeof(es->esi));
	return count;
}

/* By what holds now of the segment and of the EVI there. */
static void farewell_look(struct bgp_evpn_farewell *farewell)
{
	struct evpn_bd *vpn = evpn_bd_lookup(farewell->bgp, farewell->vni);
	struct bgp_evpn_es *es = bgp_evpn_es_find(farewell->bgp, &farewell->esi);
	struct bgp_evpn_es_evi *es_evi = es && vpn ? bgp_evpn_es_evi_find(es, vpn) : NULL;

	if (!es || bgp_evpn_df_es_ended(es))
		farewell_withdraw(farewell);
	else if (es_evi && CHECK_FLAG(es_evi->flags, BGP_EVPNES_EVI_LOCAL))
		/* steps it by bgp_evpn_farewell_owns(), and has the route it may give back */
		bgp_evpn_es_evi_say(es_evi);
	else
		(void)farewell_steps(farewell, es, NULL);
}

static void over_event(struct event *event)
{
	const int64_t now = now_ms();
	struct bgp_evpn_farewell *farewell;

	frr_each_safe (farewells_order, &in_order, farewell) {
		if (!farewell->wake)
			continue;
		if (farewell->wake > now || event_should_yield(event))
			break;
		farewell_look(farewell);
	}
	over_arm();
}

void bgp_evpn_farewells_follow(const struct bgp_evpn_es *es)
{
	struct bgp_evpn_farewell *farewell;

	frr_each_safe (farewells_order, &in_order, farewell)
		if (!memcmp(&farewell->esi, &es->esi, sizeof(es->esi)))
			farewell_look(farewell);
}

void bgp_evpn_farewell_end(const struct bgp_evpn_es_evi *es_evi)
{
	struct bgp_evpn_farewell *farewell = farewell_of(es_evi);

	if (farewell)
		farewell_withdraw(farewell);
}

void bgp_evpn_farewells_es_end(const struct bgp_evpn_es *es)
{
	struct bgp_evpn_farewell *farewell;

	frr_each_safe (farewells_order, &in_order, farewell)
		if (!memcmp(&farewell->esi, &es->esi, sizeof(es->esi)))
			farewell_withdraw(farewell);
}

void bgp_evpn_farewells_vni_end(const struct bgp *bgp, vni_t vni)
{
	struct bgp_evpn_farewell *farewell;

	frr_each_safe (farewells_order, &in_order, farewell)
		if (farewell->bgp == bgp && farewell->vni == vni)
			farewell_withdraw(farewell);
}

void bgp_evpn_farewells_finish(void)
{
	struct bgp_evpn_farewell *farewell;

	while ((farewell = farewells_order_first(&in_order)))
		farewell_free(farewell);
	event_cancel(&t_over);
}
