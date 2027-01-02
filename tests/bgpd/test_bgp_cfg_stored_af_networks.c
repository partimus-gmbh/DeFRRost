// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Direct cases of setters that store and then report a refusal or a failed
 * later step (test_bgp_cfg_stored.c, whose frame test_bgp_cfg_stored.h
 * describes) for the networks, aggregates, table-map, distance and
 * dampening of an address family (bgp_af_cfg.h), with the names of the
 * cases in test_bgp_cfg_stored_af_networks.py and the stand-ins in the list
 * test_bgp_cfg_stored_wraps_af_networks.
 *
 * bgp_af_aggregate_set(). With other values in place it removes
 * the aggregate in place and then asks bgp_aggregate_route(), which can
 * refuse the new one: BGP_CFG_STORED_REFUSED (no aggregate of the prefix,
 * the old one removed). The same refusal without an aggregate in place is
 * a plain BGP_CFG_REFUSED. No input of the classic CLI was found that
 * makes bgp_aggregate_route() refuse (it refuses for an instance that is
 * being deleted or has no peer_self), so only this case shows the result.
 *
 * The instance is the frame's zeroed structure with a table of aggregates
 * of IPv4 unicast made by bgp_table_init(). The node of the prefix, where
 * a case puts an aggregate in place, carries one lock more than the
 * aggregate's, so that it stays to be read after the setter gave the
 * aggregate's lock back. The stand-ins (bgp_route.c, called from
 * bgp_af_cfg.c) record each call and do nothing else, while a case of this
 * file runs; outside of one the function itself runs:
 * - bgp_aggregate_delete(bgp, p, afi, safi, aggregate): the aggregate;
 * - bgp_aggregate_install(bgp, afi, safi, p, origin, ...,
 *   atomic_aggregate, aggregate): the aggregate and its count at the call;
 * - bgp_aggregate_route(bgp, p, afi, safi, aggregate): the aggregate and
 *   its summary-only at the call, answers what the case selects;
 * - bgp_upa_originate_all(), bgp_upa_withdraw_all(): counted.
 * Compared: the result, the text, the aggregate on the node (the raw
 * field), and the calls with what they got.
 */

#include <zebra.h>

#include "prefix.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_af_cfg.h"
#include "bgpd/bgp_cfg.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_table.h"

#include "tests/bgpd/test_bgp_cfg_stored.h"

#define NETWORKS_REPLACED "There is already same aggregate network.\n"

/* the stand-ins of the cases of this file, see the header comment */
extern void __wrap_bgp_aggregate_delete(struct bgp *bgp, const struct prefix *p, afi_t afi,
					safi_t safi, struct bgp_aggregate *aggregate);
extern void __real_bgp_aggregate_delete(struct bgp *bgp, const struct prefix *p, afi_t afi,
					safi_t safi, struct bgp_aggregate *aggregate);
extern void __wrap_bgp_aggregate_install(struct bgp *bgp, afi_t afi, safi_t safi,
					 const struct prefix *p, uint8_t origin,
					 struct aspath *aspath, struct community *community,
					 struct ecommunity *ecommunity,
					 struct lcommunity *lcommunity, uint8_t atomic_aggregate,
					 struct bgp_aggregate *aggregate);
extern void __real_bgp_aggregate_install(struct bgp *bgp, afi_t afi, safi_t safi,
					 const struct prefix *p, uint8_t origin,
					 struct aspath *aspath, struct community *community,
					 struct ecommunity *ecommunity,
					 struct lcommunity *lcommunity, uint8_t atomic_aggregate,
					 struct bgp_aggregate *aggregate);
extern bool __wrap_bgp_aggregate_route(struct bgp *bgp, const struct prefix *p, afi_t afi,
				       safi_t safi, struct bgp_aggregate *aggregate);
extern bool __real_bgp_aggregate_route(struct bgp *bgp, const struct prefix *p, afi_t afi,
				       safi_t safi, struct bgp_aggregate *aggregate);
extern void __wrap_bgp_upa_originate_all(struct bgp *bgp, const struct prefix *aggr_p, afi_t afi,
					 safi_t safi, struct bgp_aggregate *aggregate);
extern void __real_bgp_upa_originate_all(struct bgp *bgp, const struct prefix *aggr_p, afi_t afi,
					 safi_t safi, struct bgp_aggregate *aggregate);
extern void __wrap_bgp_upa_withdraw_all(struct bgp *bgp, const struct prefix *aggr_p, afi_t afi,
					safi_t safi);
extern void __real_bgp_upa_withdraw_all(struct bgp *bgp, const struct prefix *aggr_p, afi_t afi,
					safi_t safi);

static struct {
	/* a case of this file runs */
	bool on;
	bool route_answer;
	int deletes;
	struct bgp_aggregate *deleted;
	int installs;
	struct bgp_aggregate *installed;
	unsigned long installed_count;
	uint8_t installed_origin;
	int routes;
	struct bgp_aggregate *routed;
	uint8_t routed_summary_only;
	int upa_originates;
	int upa_withdraws;
} aggregate_calls;

void __wrap_bgp_aggregate_delete(struct bgp *bgp, const struct prefix *p, afi_t afi, safi_t safi,
				 struct bgp_aggregate *aggregate)
{
	if (!aggregate_calls.on) {
		__real_bgp_aggregate_delete(bgp, p, afi, safi, aggregate);
		return;
	}
	aggregate_calls.deletes++;
	aggregate_calls.deleted = aggregate;
}

void __wrap_bgp_aggregate_install(struct bgp *bgp, afi_t afi, safi_t safi, const struct prefix *p,
				  uint8_t origin, struct aspath *aspath,
				  struct community *community, struct ecommunity *ecommunity,
				  struct lcommunity *lcommunity, uint8_t atomic_aggregate,
				  struct bgp_aggregate *aggregate)
{
	if (!aggregate_calls.on) {
		__real_bgp_aggregate_install(bgp, afi, safi, p, origin, aspath, community,
					     ecommunity, lcommunity, atomic_aggregate, aggregate);
		return;
	}
	aggregate_calls.installs++;
	aggregate_calls.installed = aggregate;
	aggregate_calls.installed_count = aggregate->count;
	aggregate_calls.installed_origin = origin;
}

bool __wrap_bgp_aggregate_route(struct bgp *bgp, const struct prefix *p, afi_t afi, safi_t safi,
				struct bgp_aggregate *aggregate)
{
	if (!aggregate_calls.on)
		return __real_bgp_aggregate_route(bgp, p, afi, safi, aggregate);
	aggregate_calls.routes++;
	aggregate_calls.routed = aggregate;
	aggregate_calls.routed_summary_only = aggregate->summary_only;
	return aggregate_calls.route_answer;
}

void __wrap_bgp_upa_originate_all(struct bgp *bgp, const struct prefix *aggr_p, afi_t afi,
				  safi_t safi, struct bgp_aggregate *aggregate)
{
	if (!aggregate_calls.on) {
		__real_bgp_upa_originate_all(bgp, aggr_p, afi, safi, aggregate);
		return;
	}
	aggregate_calls.upa_originates++;
}

void __wrap_bgp_upa_withdraw_all(struct bgp *bgp, const struct prefix *aggr_p, afi_t afi,
				 safi_t safi)
{
	if (!aggregate_calls.on) {
		__real_bgp_upa_withdraw_all(bgp, aggr_p, afi, safi);
		return;
	}
	aggregate_calls.upa_withdraws++;
}

/*
 * One case of bgp_af_aggregate_set() for 10.20.0.0/16 in IPv4 unicast.
 * in_place: an aggregate is on the node first, with the values of the
 * command without parameters (no as-set, the origin unspecified, nothing
 * else set).
 * summary_only: the value given (1 differs from the one in place).
 * route_answer: what bgp_aggregate_route() answers.
 */
static void networks_aggregate_case(const char *name, bool in_place, uint8_t summary_only,
				    bool route_answer, enum bgp_cfg_result want, const char *text)
{
	struct bgp *bgp = stored_begin(name);
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	struct bgp_aggregate *old = NULL;
	struct bgp_dest *dest = NULL;
	struct bgp_aggregate *now;
	bool replaced = in_place && summary_only;
	bool made = route_answer && (!in_place || summary_only);
	struct prefix p;
	enum bgp_cfg_result ret;

	str2prefix("10.20.0.0/16", &p);
	memset(&aggregate_calls, 0, sizeof(aggregate_calls));
	aggregate_calls.route_answer = route_answer;
	bgp->aggregate[AFI_IP][SAFI_UNICAST] = bgp_table_init(bgp, AFI_IP, SAFI_UNICAST);
	if (in_place) {
		old = bgp_aggregate_new();
		old->as_set = AGGREGATE_AS_UNSET;
		old->origin = BGP_ORIGIN_UNSPECIFIED;
		dest = bgp_node_get(bgp->aggregate[AFI_IP][SAFI_UNICAST], &p);
		bgp_dest_lock_node(dest);
		bgp_dest_set_bgp_aggregate_info(dest, old);
	}

	aggregate_calls.on = true;
	ret = bgp_af_aggregate_set(bgp, AFI_IP, SAFI_UNICAST, &p, NULL, summary_only,
				   AGGREGATE_AS_UNSET, BGP_ORIGIN_UNSPECIFIED, false, NULL, false,
				   false, 0, &out);
	aggregate_calls.on = false;

	stored_due("the result", ret, want);
	stored_text_due(&out, text);
	bgp_cfg_out_fini(&out);

	if (!dest)
		dest = bgp_node_lookup(bgp->aggregate[AFI_IP][SAFI_UNICAST], &p);
	now = dest ? dest->info : NULL;
	stored_due("an aggregate on the node", now != NULL, made || (in_place && !replaced));
	if (in_place && !replaced)
		stored_due("the aggregate in place kept", now == old, true);
	if (made) {
		stored_due("the new aggregate on the node", now == aggregate_calls.routed, true);
		stored_due("its summary-only", now ? now->summary_only : 0, summary_only);
	}

	stored_due("the removals", aggregate_calls.deletes, replaced);
	stored_due("the uninstalls", aggregate_calls.installs, replaced);
	if (replaced) {
		stored_due("the aggregate removed", aggregate_calls.deleted == old, true);
		stored_due("the aggregate uninstalled", aggregate_calls.installed == old, true);
		stored_due("its count at the uninstall", aggregate_calls.installed_count, 0);
		stored_due("the origin of the uninstall", aggregate_calls.installed_origin, 0);
	}
	stored_due("the calls of bgp_aggregate_route()", aggregate_calls.routes,
		   !in_place || summary_only);
	if (aggregate_calls.routes)
		stored_due("the summary-only it got", aggregate_calls.routed_summary_only,
			   summary_only);
	stored_due("the upa calls", aggregate_calls.upa_originates + aggregate_calls.upa_withdraws,
		   0);

	/* the old aggregate was freed by the setter when it was replaced */
	if (now) {
		bgp_dest_set_bgp_aggregate_info(dest, NULL);
		bgp_free_aggregate_info(now);
	}
	bgp_table_finish(&bgp->aggregate[AFI_IP][SAFI_UNICAST]);
	stored_end();
}

void cfg_stored_cases_af_networks(void)
{
	networks_aggregate_case("aggregate replaced, the new one refused", true, 1, false,
				BGP_CFG_STORED_REFUSED, NETWORKS_REPLACED);
	networks_aggregate_case("aggregate made, refused", false, 1, false, BGP_CFG_REFUSED, NULL);
	networks_aggregate_case("aggregate replaced, the new one made", true, 1, true, BGP_CFG_OK,
				NETWORKS_REPLACED);
	networks_aggregate_case("aggregate given again with its values", true, 0, false,
				BGP_CFG_OK, NULL);
}
