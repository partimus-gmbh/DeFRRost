// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/* the owner of the VPN export label, see bgp_vpn_label.h. */

#include <zebra.h>

#include "frrevent.h"
#include "hash.h"
#include "if.h"
#include "jhash.h"
#include "json.h"
#include "linklist.h"
#include "memory.h"
#include "mpls.h"
#include "prefix.h"
#include "printfrr.h"
#include "vrf.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_label.h"
#include "bgpd/bgp_labelpool.h"
#include "bgpd/bgp_leak_hold.h"
#include "bgpd/bgp_mplsvpn.h"
#include "bgpd/bgp_vpn_label.h"
#include "bgpd/bgp_zebra.h"

DEFINE_MTYPE_STATIC(BGPD, BGP_VPN_LABEL_WAIT, "BGP VPN label wait of a route");

/* The retry of refused reservations: 1 s, doubled up to a minute. */
#define BGP_VPN_LABEL_RETRY_MIN 1
#define BGP_VPN_LABEL_RETRY_MAX 60

static struct event *bgp_vpn_label_retry_ev;
static unsigned int bgp_vpn_label_retry_s = BGP_VPN_LABEL_RETRY_MIN;

/* The outcome of one attempt to reserve. */
enum bgp_vpn_label_try {
	/* reserved now or before, or nothing to reserve */
	BGP_VPN_LABEL_RESERVED,
	/* another instance holds the value: handed over at its release */
	BGP_VPN_LABEL_TAKEN,
	/*
	 * not given: the label manager refused, or is not connected (the
	 * request answers false without asking). The retry asks again; the
	 * next connection of the label manager asks as well.
	 */
	BGP_VPN_LABEL_REFUSED,
};

/* A manual label whose range must be held. */
static bool bgp_vpn_label_manual(const struct vpn_policy *policy)
{
	return !CHECK_FLAG(policy->flags, BGP_VPN_POLICY_TOVPN_LABEL_AUTO) &&
	       policy->tovpn_label != MPLS_LABEL_NONE &&
	       policy->tovpn_label != BGP_PREVENT_VRF_2_VRF_LEAK &&
	       policy->tovpn_label >= MPLS_LABEL_UNRESERVED_MIN;
}

static bool bgp_vpn_label_is_reserved(const struct vpn_policy *policy)
{
	return CHECK_FLAG(policy->flags, BGP_VPN_POLICY_TOVPN_LABEL_MANUAL_REG);
}

/* A policy other than except that holds the range of label (NULL: none). */
static struct vpn_policy *bgp_vpn_label_holder(mpls_label_t label, const struct vpn_policy *except)
{
	struct listnode *node;
	struct vpn_policy *policy;
	struct bgp *bgp;
	afi_t afi;

	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp))
		for (afi = AFI_IP; afi <= AFI_IP6; afi++) {
			policy = &bgp->vpn_policy[afi];
			if (policy != except && bgp_vpn_label_is_reserved(policy) &&
			    policy->tovpn_label == label)
				return policy;
		}
	return NULL;
}

static void bgp_vpn_label_retry(struct event *event)
{
	bgp_vpn_label_reserve_all();
}

static void bgp_vpn_label_retry_arm(void)
{
	if (bgp_vpn_label_retry_ev)
		return;
	event_add_timer(bm->master, bgp_vpn_label_retry, NULL, bgp_vpn_label_retry_s,
			&bgp_vpn_label_retry_ev);
	bgp_vpn_label_retry_s = MIN(bgp_vpn_label_retry_s * 2, BGP_VPN_LABEL_RETRY_MAX);
}

static void bgp_vpn_label_retry_stop(void)
{
	event_cancel(&bgp_vpn_label_retry_ev);
	bgp_vpn_label_retry_s = BGP_VPN_LABEL_RETRY_MIN;
}

bool bgp_vpn_label_retry_armed(void)
{
	return bgp_vpn_label_retry_ev != NULL;
}

/*
 * The holder of the manual labels taken from a chunk
 * of the label pool (bgp_lp_label_take()): one for every policy, as the
 * range of a label is one for all its users.
 */
static char bgp_vpn_label_pool_holder;

static enum bgp_vpn_label_try bgp_vpn_label_try(struct vpn_policy *policy)
{
	struct vpn_policy *holder;

	if (!bgp_vpn_label_manual(policy) || bgp_vpn_label_is_reserved(policy))
		return BGP_VPN_LABEL_RESERVED;

	holder = bgp_vpn_label_holder(policy->tovpn_label, policy);
	if (holder) {
		if (holder->bgp != policy->bgp)
			return BGP_VPN_LABEL_TAKEN;
		/* the other family of the instance: one range, one more user */
		SET_FLAG(policy->flags, BGP_VPN_POLICY_TOVPN_LABEL_MANUAL_REG);
		return BGP_VPN_LABEL_RESERVED;
	}

	/*
	 * a label inside a chunk bgpd holds is taken
	 * from that chunk (zebra refuses a range inside it); refused while the
	 * pool granted it, asked for again by the retry. Live as at a cold
	 * start, where the reservation came before the chunk.
	 */
	switch (bgp_lp_label_take(policy->tovpn_label, &bgp_vpn_label_pool_holder)) {
	case BGP_LP_TAKE_TAKEN:
		SET_FLAG(policy->flags, BGP_VPN_POLICY_TOVPN_LABEL_MANUAL_REG);
		return BGP_VPN_LABEL_RESERVED;
	case BGP_LP_TAKE_IN_USE:
		return BGP_VPN_LABEL_REFUSED;
	case BGP_LP_TAKE_NOT_OWNED:
		break;
	}

	if (!bgp_zebra_request_label_range(policy->tovpn_label, 1, false))
		return BGP_VPN_LABEL_REFUSED;
	SET_FLAG(policy->flags, BGP_VPN_POLICY_TOVPN_LABEL_MANUAL_REG);
	return BGP_VPN_LABEL_RESERVED;
}

bool bgp_vpn_label_reserve(struct bgp *bgp, afi_t afi)
{
	switch (bgp_vpn_label_try(&bgp->vpn_policy[afi])) {
	case BGP_VPN_LABEL_RESERVED:
		return true;
	case BGP_VPN_LABEL_REFUSED:
		bgp_vpn_label_retry_arm();
		return false;
	case BGP_VPN_LABEL_TAKEN:
		return false;
	}
	return false;
}

/* The exports of a family that got its label now: installed (held: at the release). */
static void bgp_vpn_label_granted(struct vpn_policy *policy)
{
	vpn_leak_postchange(BGP_VPN_POLICY_DIR_TOVPN, policy->afi, bgp_get_default(), policy->bgp);
}

/*
 * The range of label, its last user in giver gone: to the policies of one
 * other instance that wait for the value, else back to zebra. A policy of
 * giver never waits for a value of its own instance (the other family
 * shares it at once): one with the value is the one that changes it or
 * ends with its instance.
 */
static void bgp_vpn_label_hand_over(mpls_label_t label, const struct bgp *giver)
{
	struct listnode *node;
	struct vpn_policy *policy;
	struct bgp *bgp, *taker = NULL;
	afi_t afi;

	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp)) {
		if (bgp == giver || CHECK_FLAG(bgp->flags, BGP_FLAG_DELETE_IN_PROGRESS))
			continue;
		for (afi = AFI_IP; afi <= AFI_IP6; afi++) {
			policy = &bgp->vpn_policy[afi];
			if (!bgp_vpn_label_manual(policy) || bgp_vpn_label_is_reserved(policy) ||
			    policy->tovpn_label != label || (taker && taker != bgp))
				continue;
			taker = bgp;
			SET_FLAG(policy->flags, BGP_VPN_POLICY_TOVPN_LABEL_MANUAL_REG);
			bgp_vpn_label_granted(policy);
		}
	}

	/* a slot of the pool goes back to the pool, a range to zebra */
	if (!taker && !bgp_lp_label_give(label, &bgp_vpn_label_pool_holder))
		bgp_zebra_release_label_range(label, label);
}

void bgp_vpn_label_release(struct bgp *bgp, afi_t afi)
{
	struct vpn_policy *policy = &bgp->vpn_policy[afi];
	mpls_label_t label = policy->tovpn_label;

	/*
	 * installed: out of zebra before anyone else may get the value
	 * (whatever this policy installed, also a value it holds no more)
	 */
	bgp_vpn_label_zebra_withdraw(bgp, afi);

	/*
	 * allocated: the pool's label, the per-next-hop fallback too, in any
	 * state. The request is the policy's whatever the mode says now: it
	 * is cancelled without asking the mode (a request ends with its
	 * requester, not with a flag).
	 */
	bgp_vpn_lp_cancel(policy);
	if (CHECK_FLAG(policy->flags, BGP_VPN_POLICY_TOVPN_LABEL_AUTO))
		policy->tovpn_label = MPLS_LABEL_NONE;

	/* reserved: one user less */
	if (bgp_vpn_label_is_reserved(policy)) {
		UNSET_FLAG(policy->flags, BGP_VPN_POLICY_TOVPN_LABEL_MANUAL_REG);
		if (!bgp_vpn_label_holder(label, NULL))
			bgp_vpn_label_hand_over(label, bgp);
	}
}

void bgp_vpn_label_reserve_all(void)
{
	struct listnode *node;
	struct bgp *bgp;
	bool refused = false;
	afi_t afi;

	/* a pass now: the retry armed before goes, this pass arms its own */
	event_cancel(&bgp_vpn_label_retry_ev);
	vpn_leak_hold_take();
	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp)) {
		if (CHECK_FLAG(bgp->flags, BGP_FLAG_DELETE_IN_PROGRESS))
			continue;
		for (afi = AFI_IP; afi <= AFI_IP6; afi++) {
			struct vpn_policy *policy = &bgp->vpn_policy[afi];

			if (!bgp_vpn_label_manual(policy) || bgp_vpn_label_is_reserved(policy))
				continue;
			switch (bgp_vpn_label_try(policy)) {
			case BGP_VPN_LABEL_RESERVED:
				bgp_vpn_label_granted(policy);
				break;
			case BGP_VPN_LABEL_REFUSED:
				refused = true;
				break;
			case BGP_VPN_LABEL_TAKEN:
				break;
			}
		}
	}
	vpn_leak_hold_release();

	if (refused)
		bgp_vpn_label_retry_arm();
	else
		bgp_vpn_label_retry_s = BGP_VPN_LABEL_RETRY_MIN;
}

void bgp_vpn_label_zebra_lost(void)
{
	struct listnode *node;
	struct bgp *bgp;
	afi_t afi;

	vpn_leak_hold_take();
	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp))
		for (afi = AFI_IP; afi < AFI_MAX; afi++) {
			struct vpn_policy *policy = &bgp->vpn_policy[afi];

			/* zebra drops the VRF labels of a client that goes */
			policy->tovpn_zebra_vrf_label_last_sent = MPLS_LABEL_NONE;
			if (!bgp_vpn_label_is_reserved(policy))
				continue;
			UNSET_FLAG(policy->flags, BGP_VPN_POLICY_TOVPN_LABEL_MANUAL_REG);
			/* what was exported with the label goes with it */
			if (afi <= AFI_IP6 && !CHECK_FLAG(bgp->flags, BGP_FLAG_DELETE_IN_PROGRESS))
				vpn_leak_prechange(BGP_VPN_POLICY_DIR_TOVPN, afi,
						   bgp_get_default(), bgp);
		}
	vpn_leak_hold_release();
	bgp_vpn_label_retry_stop();
}

mpls_label_t bgp_vpn_label_zebra_wanted(struct bgp *bgp, afi_t afi)
{
	struct interface *ifp;
	mpls_label_t label = bgp->vpn_policy[afi].tovpn_label;

	if (bgp->vrf_id == VRF_UNKNOWN)
		return MPLS_LABEL_NONE;
	if (!vpn_leak_to_vpn_active(bgp, afi, NULL, false))
		return MPLS_LABEL_NONE;
	ifp = if_get_vrf_loopback(bgp->vrf_id);
	if (!ifp || !if_is_up(ifp))
		return MPLS_LABEL_NONE;
	if (label == BGP_PREVENT_VRF_2_VRF_LEAK)
		return MPLS_LABEL_NONE;
	return label;
}

void bgp_vpn_label_zebra_reconcile(struct bgp *bgp, afi_t afi)
{
	if (bgp->vrf_id == VRF_UNKNOWN)
		return;
	if (bgp_vpn_label_zebra_wanted(bgp, afi) !=
	    bgp->vpn_policy[afi].tovpn_zebra_vrf_label_last_sent)
		vpn_leak_zebra_vrf_label_update(bgp, afi);
}

void bgp_vpn_label_zebra_ensure(struct bgp *bgp, afi_t afi)
{
	if (bgp_vpn_label_zebra_wanted(bgp, afi) != MPLS_LABEL_NONE)
		bgp_vpn_label_zebra_reconcile(bgp, afi);
}

/* what this instance installed, nothing else */
void bgp_vpn_label_zebra_withdraw(struct bgp *bgp, afi_t afi)
{
	if (bgp->vpn_policy[afi].tovpn_zebra_vrf_label_last_sent == MPLS_LABEL_NONE)
		return;
	vpn_leak_zebra_vrf_label_withdraw(bgp, afi);
}

/*
 * The waits of routes, per (policy, source path), with the prefix of the
 * path. One table for the process, made with the first wait and freed with
 * the last.
 */
struct bgp_vpn_label_waiting {
	const struct vpn_policy *policy;
	const struct bgp_path_info *path;
	struct prefix p;
	enum bgp_vpn_label_wait why;
};

static struct hash *bgp_vpn_label_waits;

static unsigned int bgp_vpn_label_waiting_key(const void *data)
{
	const struct bgp_vpn_label_waiting *w = data;

	return jhash_2words((uint32_t)(uintptr_t)w->policy, (uint32_t)(uintptr_t)w->path, 0);
}

static bool bgp_vpn_label_waiting_cmp(const void *a, const void *b)
{
	const struct bgp_vpn_label_waiting *wa = a, *wb = b;

	return wa->policy == wb->policy && wa->path == wb->path;
}

static void *bgp_vpn_label_waiting_alloc(void *arg)
{
	const struct bgp_vpn_label_waiting *key = arg;
	struct bgp_vpn_label_waiting *w = XCALLOC(MTYPE_BGP_VPN_LABEL_WAIT, sizeof(*w));

	*w = *key;
	return w;
}

static void bgp_vpn_label_waits_free_if_empty(void)
{
	if (!bgp_vpn_label_waits || hashcount(bgp_vpn_label_waits) != 0)
		return;
	hash_clean_and_free(&bgp_vpn_label_waits, NULL);
}

void bgp_vpn_label_wait_set(struct bgp *bgp, afi_t afi, const struct bgp_path_info *path,
			    enum bgp_vpn_label_wait why)
{
	struct bgp_vpn_label_waiting key = {}, *w;

	if (afi != AFI_IP && afi != AFI_IP6)
		return;
	key.policy = &bgp->vpn_policy[afi];
	key.path = path;
	key.why = why;

	if (why == BGP_VPN_LABEL_WAIT_NONE) {
		if (!bgp_vpn_label_waits)
			return;
		w = hash_release(bgp_vpn_label_waits, &key);
		XFREE(MTYPE_BGP_VPN_LABEL_WAIT, w);
		bgp_vpn_label_waits_free_if_empty();
		return;
	}

	if (!bgp_vpn_label_waits)
		bgp_vpn_label_waits = hash_create(bgp_vpn_label_waiting_key,
						  bgp_vpn_label_waiting_cmp, "BGP VPN label waits");
	w = hash_get(bgp_vpn_label_waits, &key, bgp_vpn_label_waiting_alloc);
	prefix_copy(&w->p, bgp_dest_get_prefix(path->net));
	w->why = why;
}

bool bgp_vpn_label_wait_of(struct bgp *bgp, afi_t afi, const struct bgp_path_info *path)
{
	struct bgp_vpn_label_waiting key = {};

	if (!bgp_vpn_label_waits || (afi != AFI_IP && afi != AFI_IP6))
		return false;
	key.policy = &bgp->vpn_policy[afi];
	key.path = path;
	return !!hash_lookup(bgp_vpn_label_waits, &key);
}

static void bgp_vpn_label_wait_flush_one(struct hash_bucket *bucket, void *arg)
{
	struct bgp_vpn_label_waiting *w = bucket->data;

	if (w->policy != arg)
		return;
	hash_release(bgp_vpn_label_waits, w);
	XFREE(MTYPE_BGP_VPN_LABEL_WAIT, w);
}

void bgp_vpn_label_wait_flush(struct bgp *bgp, afi_t afi)
{
	if (!bgp_vpn_label_waits || (afi != AFI_IP && afi != AFI_IP6))
		return;
	hash_iterate(bgp_vpn_label_waits, bgp_vpn_label_wait_flush_one, &bgp->vpn_policy[afi]);
	bgp_vpn_label_waits_free_if_empty();
}

struct bgp_vpn_label_show {
	const struct vpn_policy *policy;
	json_object *routes;
	unsigned int count;
};

/*
 * A prefix is listed once: "label" when one of its sources waits for a
 * label, else "nexthop".
 */
static void bgp_vpn_label_show_one(struct hash_bucket *bucket, void *arg)
{
	const struct bgp_vpn_label_waiting *w = bucket->data;
	struct bgp_vpn_label_show *show = arg;
	char buf[PREFIX_STRLEN];

	if (w->policy != show->policy)
		return;
	show->count++;
	if (!show->routes)
		return;
	snprintfrr(buf, sizeof(buf), "%pFX", &w->p);
	if (w->why == BGP_VPN_LABEL_WAIT_NEXTHOP &&
	    json_object_object_get_ex(show->routes, buf, NULL))
		return;
	json_object_string_add(show->routes, buf,
			       w->why == BGP_VPN_LABEL_WAIT_NEXTHOP ? "nexthop" : "label");
}

/* The routes of the policy that wait, into routes when not NULL; their count. */
static unsigned int bgp_vpn_label_waits_of(const struct vpn_policy *policy, json_object *routes)
{
	struct bgp_vpn_label_show show = { .policy = policy, .routes = routes };

	if (bgp_vpn_label_waits)
		hash_iterate(bgp_vpn_label_waits, bgp_vpn_label_show_one, &show);
	return show.count;
}

/*
 * Why the family does not export (or does, "none"): the conditions of
 * vpn_leak_to_vpn_active() in their order, the VRF and the default
 * instance before them, the label after them, then the routes.
 */
static const char *bgp_vpn_label_export_wait(struct bgp *bgp, afi_t afi)
{
	const struct vpn_policy *policy = &bgp->vpn_policy[afi];

	if (!CHECK_FLAG(bgp->af_flags[afi][SAFI_UNICAST], BGP_CONFIG_VRF_TO_MPLSVPN_EXPORT))
		return "export";
	if (bgp->vrf_id == VRF_UNKNOWN)
		return "vrf";
	if (!bgp_get_default())
		return "defaultInstance";
	if (!policy->rtlist[BGP_VPN_POLICY_DIR_TOVPN] &&
	    (!bgp_rmap_map(&policy->rmap[BGP_VPN_POLICY_DIR_TOVPN]) ||
	     !bgp_route_map_has_extcommunity_rt(
		     bgp_rmap_map(&policy->rmap[BGP_VPN_POLICY_DIR_TOVPN]))))
		return "routeTarget";
	if (!CHECK_FLAG(policy->flags, BGP_VPN_POLICY_TOVPN_RD_SET))
		return "routeDistinguisher";
	if (policy->rmap[BGP_VPN_POLICY_DIR_TOVPN].name &&
	    !bgp_rmap_map(&policy->rmap[BGP_VPN_POLICY_DIR_TOVPN]))
		return "routeMap";
	if (bgp_vpn_label_manual(policy) && !bgp_vpn_label_is_reserved(policy))
		return "labelRegistration";
	if (!vpn_leak_to_vpn_active(bgp, afi, NULL, false))
		/* the SID of SRv6 */
		return "sid";
	if (CHECK_FLAG(policy->flags, BGP_VPN_POLICY_TOVPN_LABEL_AUTO) &&
	    !CHECK_FLAG(policy->flags, BGP_VPN_POLICY_TOVPN_LABEL_PER_NEXTHOP) &&
	    policy->tovpn_label == MPLS_LABEL_NONE)
		return "label";
	if (bgp_vpn_label_waits_of(policy, NULL))
		return "routes";
	return "none";
}

void bgp_vpn_label_show_json(struct bgp *bgp, afi_t afi, json_object *json)
{
	const struct vpn_policy *policy = &bgp->vpn_policy[afi];
	json_object *jl = json_object_new_object();
	json_object *routes = json_object_new_object();

	if (CHECK_FLAG(policy->flags, BGP_VPN_POLICY_TOVPN_LABEL_AUTO))
		json_object_string_add(jl, "labelMode", "auto");
	else if (policy->tovpn_label == MPLS_LABEL_NONE ||
		 policy->tovpn_label == BGP_PREVENT_VRF_2_VRF_LEAK)
		json_object_string_add(jl, "labelMode", "none");
	else
		json_object_string_add(jl, "labelMode", "manual");
	json_object_string_add(jl, "allocationMode",
			       CHECK_FLAG(policy->flags, BGP_VPN_POLICY_TOVPN_LABEL_PER_NEXTHOP)
				       ? "perNexthop"
				       : "perVrf");
	if (policy->tovpn_label == MPLS_LABEL_NONE ||
	    policy->tovpn_label == BGP_PREVENT_VRF_2_VRF_LEAK)
		json_object_string_add(jl, "label", "none");
	else
		json_object_int_add(jl, "label", policy->tovpn_label);
	json_object_boolean_add(jl, "labelReserved",
				bgp_vpn_label_manual(policy) && bgp_vpn_label_is_reserved(policy));
	if (policy->tovpn_zebra_vrf_label_last_sent == MPLS_LABEL_NONE)
		json_object_string_add(jl, "labelInZebra", "none");
	else
		json_object_int_add(jl, "labelInZebra", policy->tovpn_zebra_vrf_label_last_sent);
	json_object_string_add(jl, "exportWaitingFor", bgp_vpn_label_export_wait(bgp, afi));
	bgp_vpn_label_waits_of(policy, routes);
	json_object_object_add(jl, "routesWaiting", routes);
	json_object_object_add(json, "labelExport", jl);
}
