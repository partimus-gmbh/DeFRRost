// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "prefix.h"
#include "routemap.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_aspath.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_debug.h"
#include "bgpd/bgp_label.h"
#include "bgpd/bgp_own_as.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_table.h"

static bool segment_in_scope(const struct assegment *seg, enum aspath_scope scope)
{
	return scope == ASPATH_SCOPE_ALL ||
	       (seg->type != AS_CONFED_SEQUENCE && seg->type != AS_CONFED_SET);
}

static bool segment_is_set(const struct assegment *seg)
{
	return seg->type == AS_SET || seg->type == AS_CONFED_SET;
}

static uint32_t segment_count(const struct assegment *seg, as_t as)
{
	uint32_t count = 0;
	unsigned int i;

	for (i = 0; i < seg->length; i++)
		count += seg->as[i] == as;
	return count;
}

/* What the walk over the elements knows besides the facts */
struct facts_walk {
	struct aspath_as_facts facts;
	/* an element was there */
	bool begun;
	/* the run of the AS that the path ends with so far, 0: with something else */
	uint32_t run;
	/* that run is a set */
	bool run_is_set;
};

/* The next element has the AS in so many members: at most one but for a set. */
static void facts_element(struct facts_walk *walk, uint32_t has, bool is_set)
{
	struct aspath_as_facts *facts = &walk->facts;
	bool longer = has && !is_set && walk->run && !walk->run_is_set;

	/* a run ends here, so it is not the last one */
	if (walk->run && !longer)
		facts->transit = true;

	if (!has) {
		walk->run = 0;
	} else if (longer) {
		walk->run++;
	} else {
		walk->run = has;
		walk->run_is_set = is_set;
		facts->separate++;
	}

	if (has) {
		facts->count += has;
		facts->longest = MAX(facts->longest, walk->run);
		if (!walk->begun)
			facts->neighbor = true;
	}
	walk->begun = true;
}

struct aspath_as_facts aspath_as_facts(const struct aspath *aspath, as_t as,
				       enum aspath_scope scope)
{
	const struct assegment *seg;
	struct facts_walk walk = {};
	unsigned int i;

	for (seg = aspath ? aspath->segments : NULL; seg; seg = seg->next) {
		if (!seg->length || !segment_in_scope(seg, scope))
			continue;
		if (segment_is_set(seg)) {
			facts_element(&walk, segment_count(seg, as), true);
			continue;
		}
		for (i = 0; i < seg->length; i++)
			facts_element(&walk, seg->as[i] == as, false);
	}
	walk.facts.origin = walk.run > 0;
	return walk.facts;
}

bool own_as_accepts(const struct aspath_as_facts *facts, const struct own_as_allowance *allowance)
{
	if (!facts->count)
		return true;
	if (allowance->only_consecutive && facts->separate > 1)
		return false;

	switch (allowance->kind) {
	case OWN_AS_NONE:
		return false;
	case OWN_AS_COUNT:
		return facts->count <= allowance->number;
	case OWN_AS_UNLIMITED:
		return true;
	case OWN_AS_ORIGIN:
		return facts->origin;
	}
	return false;
}

bool own_as_allowance_same(const struct own_as_allowance *a, const struct own_as_allowance *b)
{
	return a->kind == b->kind && a->only_consecutive == b->only_consecutive &&
	       (a->kind != OWN_AS_COUNT || a->number == b->number);
}

static bool own_as_permits(const struct aspath *aspath, as_t as, enum aspath_scope scope,
			   const struct own_as_allowance *allowance)
{
	struct aspath_as_facts facts;

	if (!as)
		return true;
	facts = aspath_as_facts(aspath, as, scope);
	return own_as_accepts(&facts, allowance);
}

enum own_as_receipt own_as_receipt(const struct aspath *aspath,
				   const struct own_as_receiver *receiver,
				   const struct own_as_allowance *allowance, enum own_as_gate gate)
{
	static const struct own_as_allowance nothing = {};
	static const struct own_as_allowance own_prepend = { .kind = OWN_AS_COUNT, .number = 1 };
	const struct own_as_allowance *of_local_as = allowance;
	enum own_as_receipt permitted;

	if (gate == OWN_AS_GATE_UNASKED) {
		/* what it denies is never more than what it permits */
		permitted = own_as_receipt(aspath, receiver, allowance, OWN_AS_GATE_PERMITS);
		if (permitted != OWN_AS_ACCEPTED ||
		    own_as_receipt(aspath, receiver, allowance, OWN_AS_GATE_DENIES) ==
			    OWN_AS_ACCEPTED)
			return permitted;
		return OWN_AS_ASK_GATE;
	}

	if (gate == OWN_AS_GATE_DENIES)
		allowance = of_local_as = &nothing;
	else if (receiver->prepended && (allowance->kind == OWN_AS_NONE ||
					 (allowance->kind == OWN_AS_COUNT && !allowance->number)))
		of_local_as = &own_prepend;

	if (!own_as_permits(aspath, receiver->local_as, ASPATH_SCOPE_ALL, of_local_as) ||
	    !own_as_permits(aspath, receiver->as, ASPATH_SCOPE_ALL, allowance))
		return OWN_AS_REFUSED;
	if (!own_as_permits(aspath, receiver->confed_id, ASPATH_SCOPE_PUBLIC, allowance))
		return OWN_AS_REFUSED_CONFED;
	return OWN_AS_ACCEPTED;
}

/*
 * Whether the route-map beside the setting permits the route. A name without a
 * route-map permits none.
 */
static bool own_as_gate_permits(struct peer *peer, afi_t afi, safi_t safi, struct bgp_dest *dest,
				struct attr *attr, struct bgp_labels *labels)
{
	const char *name = peer->allowas_in_rmap[afi][safi].name;
	struct route_map *map = bgp_rmap_map(&peer->allowas_in_rmap[afi][safi]);
	const struct prefix *p = bgp_dest_get_prefix(dest);
	struct bgp_path_info_extra extra;
	struct bgp_path_info path;
	route_map_result_t result;
	/*
	 * It is there to match: what it sets is set in a copy, with an extra
	 * part of its own, and goes with it.
	 */
	struct attr copy;

	if (!map)
		return false;

	bgp_attr_dup_into(&copy, attr);
	prep_for_rmap_apply(&path, &extra, dest, NULL, peer, NULL, &copy);
	if (labels && labels->num_labels)
		extra.labels = labels;

	if (BGP_DEBUG(update, UPDATE_IN))
		zlog_debug("%s: Applying allowas-in route-map %s for prefix %pFX from peer %s",
			   __func__, name, p, peer->host);

	SET_FLAG(peer->rmap_type, PEER_RMAP_TYPE_ALLOWAS_IN);
	result = route_map_apply(map, p, &path);
	peer->rmap_type = 0;

	if (BGP_DEBUG(update, UPDATE_IN))
		zlog_debug("%s: Route-map %s result for %pFX: %s", __func__, name, p,
			   result == RMAP_PERMITMATCH ? "PERMIT" : "DENY");
	bgp_attr_flush(&copy);
	return result == RMAP_PERMITMATCH;
}

static struct own_as_receiver own_as_receiver_of(const struct peer *peer)
{
	const struct bgp *bgp = peer->bgp;

	return (struct own_as_receiver){
		.as = bgp->as,
		.local_as = peer->change_local_as,
		.prepended = !CHECK_FLAG(peer->flags, PEER_FLAG_LOCAL_AS_NO_PREPEND),
		.confed_id = CHECK_FLAG(bgp->config, BGP_CONFIG_CONFEDERATION) ? bgp->confed_id : 0,
	};
}

enum own_as_receipt bgp_own_as_receipt(struct peer *peer, afi_t afi, safi_t safi,
				       struct bgp_dest *dest, struct attr *attr,
				       struct bgp_labels *labels)
{
	const struct own_as_allowance *allowance = &peer->own_as[afi][safi].allowance;
	const struct own_as_receiver receiver = own_as_receiver_of(peer);
	enum own_as_receipt receipt;

	receipt = own_as_receipt(attr->aspath, &receiver, allowance,
				 peer->allowas_in_rmap[afi][safi].name ? OWN_AS_GATE_UNASKED
								       : OWN_AS_GATE_PERMITS);
	if (receipt != OWN_AS_ASK_GATE)
		return receipt;
	return own_as_receipt(attr->aspath, &receiver, allowance,
			      own_as_gate_permits(peer, afi, safi, dest, attr, labels)
				      ? OWN_AS_GATE_PERMITS
				      : OWN_AS_GATE_DENIES);
}

static uint32_t own_as_version_next(uint32_t last)
{
	return last == OWN_AS_VERSION_NONE || last >= OWN_AS_VERSION_MAX ? OWN_AS_VERSION_NONE
									 : last + 1;
}

void own_as_versions_open(struct own_as_versions *versions)
{
	versions->first =
		(versions->last == OWN_AS_VERSION_NONE ? OWN_AS_VERSION_MAX : versions->last) + 1;
}

/*
 * The settings that change in one transition share its version, but for one that
 * changes in it again: a receipt may have come in between.
 */
void own_as_setting_changed(struct own_as_setting *setting, struct own_as_versions *versions)
{
	if (!own_as_setting_is_new(setting, versions->first))
		setting->before = setting->version;
	else if (setting->version == OWN_AS_VERSION_NONE)
		setting->before = OWN_AS_VERSION_NONE;
	if (versions->last < versions->first || setting->version == versions->last)
		versions->last = own_as_version_next(versions->last);
	setting->version = versions->last;
}

/* It has changed since first was the next version, or it can not be told. */
bool own_as_setting_is_new(const struct own_as_setting *setting, uint32_t first)
{
	return setting->version == OWN_AS_VERSION_NONE || setting->version >= first;
}

bool own_as_judged(const struct own_as_setting *setting, uint32_t version)
{
	return version != OWN_AS_VERSION_NONE && version == setting->version;
}

enum own_as_ask own_as_change_asks(const struct own_as_setting *setting, uint32_t version,
				   enum own_as_receipt receipt, enum own_as_receipt without)
{
	if (own_as_judged(setting, version))
		return OWN_AS_ASK_IN_PATH;
	if (receipt != OWN_AS_ACCEPTED)
		return OWN_AS_ASK_NOBODY;
	if (without == OWN_AS_ACCEPTED ||
	    (version != OWN_AS_VERSION_NONE && version == setting->before))
		return OWN_AS_ASK_IN_PATH;
	return OWN_AS_ASK_EVERYBODY;
}

/* The decision of receipt where nothing is allowed: a route it accepts is never refused. */
static enum own_as_receipt own_as_receipt_without(const struct peer *peer, const struct attr *attr)
{
	static const struct own_as_allowance nothing = {};
	const struct own_as_receiver receiver = own_as_receiver_of(peer);

	return own_as_receipt(attr->aspath, &receiver, &nothing, OWN_AS_GATE_DENIES);
}

bool bgp_own_as_may_be_held_back(const struct peer *peer, afi_t afi, safi_t safi,
				 const struct attr *attr, uint32_t version)
{
	return !own_as_judged(&peer->own_as[afi][safi], version) &&
	       own_as_receipt_without(peer, attr) != OWN_AS_ACCEPTED;
}

enum own_as_ask bgp_own_as_change_asks(struct peer *peer, afi_t afi, safi_t safi,
				       struct bgp_dest *dest, struct attr *attr,
				       struct bgp_labels *labels, uint32_t version)
{
	return own_as_change_asks(&peer->own_as[afi][safi], version,
				  bgp_own_as_receipt(peer, afi, safi, dest, attr, labels),
				  own_as_receipt_without(peer, attr));
}
