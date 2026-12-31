// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "prefix.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_aspath.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_debug.h"
#include "bgpd/bgp_label.h"
#include "bgpd/bgp_own_as_grant.h"
#include "bgpd/bgp_path.h"
#include "bgpd/bgp_policy_ask.h"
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

static struct aspath_as_facts path_as_facts(const struct own_as_path *path, as_t as,
					    enum aspath_scope scope)
{
	const struct assegment *seg;
	struct facts_walk walk = {};
	/* members of the next segment that nobody asks about */
	unsigned int ours = path->prepended ? 1 : 0;
	unsigned int i;

	for (seg = path->aspath ? path->aspath->segments : NULL; seg; seg = seg->next) {
		if (!seg->length || !segment_in_scope(seg, scope))
			continue;
		if (segment_is_set(seg)) {
			facts_element(&walk, segment_count(seg, as), true);
			continue;
		}
		for (i = ours; i < seg->length; i++)
			facts_element(&walk, seg->as[i] == as, false);
		ours = 0;
	}
	walk.facts.origin = walk.run > 0;
	return walk.facts;
}

struct aspath_as_facts aspath_as_facts(const struct aspath *aspath, as_t as,
				       enum aspath_scope scope)
{
	const struct own_as_path path = { .aspath = aspath };

	return path_as_facts(&path, as, scope);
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

as_t own_as_in_front(as_t as, as_t local_as, bool prepend_on_receive)
{
	return prepend_on_receive && local_as != as ? local_as : 0;
}

static bool own_as_permits(const struct own_as_path *path, as_t as, enum aspath_scope scope,
			   const struct own_as_allowance *allowance)
{
	struct aspath_as_facts facts;

	if (!as)
		return true;
	facts = path_as_facts(path, as, scope);
	return own_as_accepts(&facts, allowance);
}

enum own_as_receipt own_as_receipt(const struct own_as_path *path,
				   const struct own_as_receiver *receiver,
				   const struct own_as_allowance *allowance, enum own_as_gate gate)
{
	static const struct own_as_allowance nothing = {};
	enum own_as_receipt permitted;

	if (gate == OWN_AS_GATE_UNASKED) {
		/* what it denies is never more than what it permits */
		permitted = own_as_receipt(path, receiver, allowance, OWN_AS_GATE_PERMITS);
		if (permitted != OWN_AS_ACCEPTED ||
		    own_as_receipt(path, receiver, allowance, OWN_AS_GATE_DENIES) ==
			    OWN_AS_ACCEPTED)
			return permitted;
		return OWN_AS_ASK_GATE;
	}

	if (gate == OWN_AS_GATE_DENIES)
		allowance = &nothing;

	if (!own_as_permits(path, receiver->local_as, ASPATH_SCOPE_ALL, allowance) ||
	    !own_as_permits(path, receiver->as, ASPATH_SCOPE_ALL, allowance))
		return OWN_AS_REFUSED;
	if (!own_as_permits(path, receiver->confed_id, ASPATH_SCOPE_PUBLIC, allowance))
		return OWN_AS_REFUSED_CONFED;
	return OWN_AS_ACCEPTED;
}

/* What stands behind the first AS of a prepended path, interned */
static struct aspath *path_behind_first(const struct aspath *aspath)
{
	/* the parts that differ, over those that are the same */
	struct aspath behind = *aspath;
	struct assegment first = *aspath->segments;

	first.as++;
	first.length--;
	behind.segments = first.length ? &first : first.next;
	behind.count--;
	return aspath_intern(aspath_dup(&behind));
}

const struct own_as_setting *bgp_peer_own_as(const struct peer *peer, afi_t afi, safi_t safi)
{
	return &peer->own_as[afi][bgp_cfg_safi(BGP_CFG_RX_PATH, safi)];
}

const struct bgp_rmap *bgp_peer_own_as_policy(const struct peer *peer, afi_t afi, safi_t safi)
{
	return &peer->allowas_in_rmap[afi][bgp_cfg_safi(BGP_CFG_RX_PATH, safi)];
}

/* What the policies beside the setting say of the route, with the path that the neighbor sent. */
static struct own_as_answer policies_answer(struct peer *peer, afi_t afi, safi_t safi,
					    struct bgp_dest *dest, struct attr *attr,
					    bool prepended, struct bgp_labels *labels,
					    const struct bgp_route_evpn *overlay)
{
	const struct policy_chain *chain = bgp_rmap_chain(bgp_peer_own_as_policy(peer, afi, safi));
	struct aspath *sent = NULL;
	struct own_as_answer answer;
	struct attr asked;

	if (!chain)
		return own_as_answer_of(false, NULL);
	if (prepended) {
		/* a stored attribute: the copy borrows its path */
		bgp_attr_working_copy(&asked, attr);
		asked.aspath = sent = path_behind_first(attr->aspath);
		attr = &asked;
	}
	/* the policy is asked in the family that the route came in */
	answer = bgp_policy_ask_own_as(chain, afi, bgp_peer_rx_safi(peer, afi, safi), peer, dest,
				       labels, overlay, attr);
	if (prepended) {
		bgp_attr_working_copy_drop(&asked);
		aspath_unintern(&sent);
	}
	if (BGP_DEBUG(update, UPDATE_IN))
		zlog_debug("%s: allow-own-as-policy %s for %pFX from peer %s: %s", __func__,
			   chain->text, bgp_dest_get_prefix(dest), peer->host,
			   answer.kind != OWN_AS_ANSWER_DENIED ? "accept" : "reject");
	return answer;
}

static struct own_as_receiver own_as_receiver_of(const struct peer *peer)
{
	const struct bgp *bgp = peer->bgp;

	return (struct own_as_receiver){
		.as = bgp->as,
		.local_as = peer->change_local_as,
		.confed_id = CHECK_FLAG(bgp->config, BGP_CONFIG_CONFEDERATION) ? bgp->confed_id : 0,
	};
}

bool bgp_own_as_prepend(const struct peer *peer, struct attr *attr)
{
	const as_t as = own_as_in_front(peer->bgp->as, peer->change_local_as,
					!CHECK_FLAG(peer->flags, PEER_FLAG_LOCAL_AS_NO_PREPEND));

	if (!as || !attr->aspath)
		return false;
	/* the one that a policy made is attr's own, another one is shared */
	if (attr->aspath->refcnt)
		attr->aspath = aspath_dup(attr->aspath);
	attr->aspath = aspath_add_seq(attr->aspath, as);
	return true;
}

struct own_as_answer bgp_own_as_kept(const struct bgp_path_info *received)
{
	const struct bgp_own_as_grant *grant;

	if (CHECK_FLAG(received->flags, BGP_PATH_OWN_AS_DENIED))
		return own_as_answer_of(false, NULL);
	grant = received->extra ? bgp_own_as_grant_find(received->extra->own_as_grant) : NULL;
	return own_as_answer_of(true, grant ? &grant->grant : NULL);
}

void bgp_own_as_extra_end(struct bgp_path_info_extra *extra)
{
	bgp_own_as_grant_release(bgp_own_as_grant_find(extra->own_as_grant));
	extra->own_as_grant = 0;
}

static void note_write(struct bgp_path_info *path, uint32_t flag, bool set)
{
	if (set)
		bgp_path_info_note_set(path, flag);
	else
		bgp_path_info_note_unset(path, flag);
}

void bgp_own_as_accepted(struct bgp_path_info *path, const struct peer *peer, afi_t afi,
			 safi_t safi, bool prepended, const struct own_as_answer *answer)
{
	/* held before the one of the last receipt goes: it can be the same */
	struct bgp_own_as_grant *grant = bgp_own_as_grant_hold(bgp_own_as_grant_of(answer->grant));

	path->own_as_version = bgp_peer_own_as(peer, afi, safi)->version;
	note_write(path, BGP_PATH_OWN_AS_IN_FRONT, prepended);
	note_write(path, BGP_PATH_OWN_AS_DENIED, answer->kind == OWN_AS_ANSWER_DENIED);
	if (path->extra)
		bgp_own_as_extra_end(path->extra);
	if (grant)
		bgp_path_info_extra_get(path)->own_as_grant = grant->number;
}

/* The path of received, and whether receipt has put an AS in front of it */
static struct own_as_path stored_path(const struct bgp_path_info *received)
{
	return (struct own_as_path){
		.aspath = received->attr->aspath,
		.prepended = CHECK_FLAG(received->flags, BGP_PATH_OWN_AS_IN_FRONT),
	};
}

struct aspath *bgp_own_as_path_behind(const struct bgp_path_info *path)
{
	struct aspath *aspath = path->attr->aspath;

	if (stored_path(path).prepended)
		return path_behind_first(aspath);
	/* that of a stored attribute is interned: one more has it */
	if (aspath)
		aspath->refcnt++;
	return aspath;
}

static enum own_as_receipt route_receipt(struct peer *peer, afi_t afi, safi_t safi,
					 struct bgp_dest *dest, struct attr *attr, bool prepended,
					 struct bgp_labels *labels, struct own_as_answer *answer)
{
	const struct own_as_path path = { .aspath = attr->aspath, .prepended = prepended };
	const struct own_as_allowance *allowance = &bgp_peer_own_as(peer, afi, safi)->allowance;
	const struct own_as_receiver receiver = own_as_receiver_of(peer);
	enum own_as_receipt receipt;

	receipt = own_as_receipt(&path, &receiver, allowance,
				 bgp_peer_own_as_policy(peer, afi, safi)->name
					 ? OWN_AS_GATE_UNASKED
					 : OWN_AS_GATE_PERMITS);
	*answer = own_as_answer_of(true, NULL);
	if (receipt != OWN_AS_ASK_GATE)
		return receipt;
	*answer = policies_answer(peer, afi, safi, dest, attr, prepended, labels, NULL);
	return own_as_receipt(&path, &receiver, allowance,
			      answer->kind == OWN_AS_ANSWER_DENIED ? OWN_AS_GATE_DENIES
								   : OWN_AS_GATE_PERMITS);
}

enum own_as_receipt bgp_own_as_receipt(struct peer *peer, afi_t afi, safi_t safi,
				       struct bgp_dest *dest, struct attr *attr,
				       struct bgp_labels *labels,
				       const struct bgp_route_evpn *overlay,
				       struct own_as_answer *answer)
{
	const struct own_as_path path = { .aspath = attr->aspath };
	const struct own_as_receiver receiver = own_as_receiver_of(peer);

	*answer = bgp_peer_own_as_policy(peer, afi, safi)->name
			  ? policies_answer(peer, afi, safi, dest, attr, false, labels, overlay)
			  : own_as_answer_of(true, NULL);
	return own_as_receipt(&path, &receiver, &bgp_peer_own_as(peer, afi, safi)->allowance,
			      answer->kind == OWN_AS_ANSWER_DENIED ? OWN_AS_GATE_DENIES
								   : OWN_AS_GATE_PERMITS);
}

enum own_as_receipt bgp_own_as_stored_receipt(struct peer *peer, afi_t afi, safi_t safi,
					      const struct bgp_path_info *received)
{
	struct own_as_answer unread;

	return route_receipt(peer, afi, safi, received->net, received->attr,
			     stored_path(received).prepended,
			     received->extra ? received->extra->labels : NULL, &unread);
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

/* None left counts as the end: a transition took more than there were. */
bool own_as_versions_end(const struct own_as_versions *versions)
{
	return versions->last == OWN_AS_VERSION_NONE ||
	       versions->last > OWN_AS_VERSION_MAX - OWN_AS_VERSIONS_LEFT;
}

uint32_t own_as_version_anew(const struct own_as_setting *setting, uint32_t version)
{
	return own_as_judged(setting, version) ? OWN_AS_VERSION_MADE : OWN_AS_VERSION_NONE;
}

void own_as_setting_anew(struct own_as_setting *setting)
{
	setting->version = OWN_AS_VERSION_MADE;
	setting->before = OWN_AS_VERSION_NONE;
}

void own_as_versions_anew(struct own_as_versions *versions)
{
	versions->last = OWN_AS_VERSION_MADE;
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
static enum own_as_receipt own_as_receipt_without(const struct peer *peer,
						  const struct bgp_path_info *received)
{
	static const struct own_as_allowance nothing = {};
	const struct own_as_receiver receiver = own_as_receiver_of(peer);
	const struct own_as_path path = stored_path(received);

	return own_as_receipt(&path, &receiver, &nothing, OWN_AS_GATE_DENIES);
}

bool bgp_own_as_may_be_held_back(const struct peer *peer, afi_t afi, safi_t safi,
				 const struct bgp_path_info *received)
{
	return !own_as_judged(bgp_peer_own_as(peer, afi, safi), received->own_as_version) &&
	       own_as_receipt_without(peer, received) != OWN_AS_ACCEPTED;
}

enum own_as_ask bgp_own_as_change_asks(struct peer *peer, afi_t afi, safi_t safi,
				       const struct bgp_path_info *received)
{
	return own_as_change_asks(bgp_peer_own_as(peer, afi, safi), received->own_as_version,
				  bgp_own_as_stored_receipt(peer, afi, safi, received),
				  own_as_receipt_without(peer, received));
}
