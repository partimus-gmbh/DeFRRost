// SPDX-License-Identifier: GPL-2.0-or-later
/* BGP Nexthop tracking
 * Copyright (C) 2013 Cumulus Networks, Inc.
 */

#include <zebra.h>

#include "command.h"
#include "frrevent.h"
#include "prefix.h"
#include "zclient.h"
#include "stream.h"
#include "network.h"
#include "log.h"
#include "memory.h"
#include "nexthop.h"
#include "vrf.h"
#include "filter.h"
#include "nexthop_group.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_table.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_nexthop.h"
#include "bgpd/bgp_debug.h"
#include "bgpd/bgp_errors.h"
#include "bgpd/bgp_nht.h"
#include "bgpd/bgp_evpn_gateway_owner.h"
#include "bgpd/bgp_fsm.h"
#include "bgpd/bgp_gr_table.h"
#include "bgpd/bgp_zebra.h"
#include "bgpd/bgp_flowspec_util.h"
#include "bgpd/bgp_copy.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_evpn_first_routes.h"
#include "bgpd/bgp_evpn_import_pass.h"
#include "bgpd/bgp_evpn_mh.h"
#include "bgpd/bgp_evpn_vpn_table.h"
#include "bgpd/bgp_path.h"
#include "bgpd/bgp_path_nht.h"
#include "bgpd/bgp_ra_pass.h"
#include "bgpd/bgp_evpn_lease.h"
#include "bgpd/bgp_rd.h"
#include "bgpd/bgp_mplsvpn.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_zebra_assoc.h"

extern struct zclient *bgp_zclient;

static void bgp_nht_entry_ask(struct bgp_nexthop_cache *bnc);
static bool make_prefix(int afi, struct bgp_path_info *pi, struct prefix *p,
			struct bgp *bgp_nexthop, struct bgp_path_info *pi_source);
static void bgp_nht_ifp_initial(struct event *event);
static bool bgp_nht_srv6_sid_is_local(struct bgp *bgp, int afi, const struct in6_addr *sid);

DEFINE_HOOK(bgp_nht_path_update, (struct bgp *bgp, struct bgp_path_info *pi, bool valid),
	    (bgp, pi, valid));

/*
 * A next hop that is the unspecified address: no route resolves it, so zebra
 * is not asked for it and no path is valid through it. A network 0.0.0.0/32
 * or ::/128, whose entry is in the import check table, is not one.
 */
static bool bnc_is_unspecified_nexthop(const struct bgp_nexthop_cache *bnc)
{
	return !CHECK_FLAG(bnc->flags, BGP_STATIC_ROUTE) && is_default_host_route(&bnc->prefix);
}

struct bgp_nht_reach_step bgp_nht_reach_step(enum bgp_nht_reach reach, enum bgp_nht_reach_event ev)
{
	struct bgp_nht_reach_step step = { .next = reach };

	switch (ev) {
	case BGP_NHT_EV_ANSWER_ROUTE:
		step.next = BGP_NHT_REACH_ANSWERED;
		step.drop = reach == BGP_NHT_REACH_DEVICE_DOWN;
		break;
	case BGP_NHT_EV_ANSWER_NONE:
	case BGP_NHT_EV_ANSWER_ENDED:
		step.next = BGP_NHT_REACH_NONE;
		step.drop = reach == BGP_NHT_REACH_DEVICE_DOWN;
		break;
	case BGP_NHT_EV_DEVICE_DOWN:
		if (reach == BGP_NHT_REACH_DEVICE_DOWN)
			break;
		step.changed = true;
		if (reach == BGP_NHT_REACH_ANSWERED)
			step.next = BGP_NHT_REACH_DEVICE_DOWN;
		else
			/* left from an answer that ended: nothing to come back to */
			step.drop = true;
		break;
	case BGP_NHT_EV_DEVICE_UP:
		if (reach != BGP_NHT_REACH_DEVICE_DOWN)
			break;
		step.changed = true;
		step.next = BGP_NHT_REACH_ANSWERED;
		break;
	case BGP_NHT_EV_MAX:
		break;
	}
	return step;
}

struct bgp_peer_nht_step bgp_peer_nht_step(const struct bgp_peer_nht_facts *facts,
					   enum bgp_peer_nht_event ev)
{
	struct bgp_peer_nht_step step = {
		.told = facts->told,
		.ask_again = facts->ask_again,
		.was_up = facts->was_up,
	};
	bool lost = facts->known == BGP_NHT_DOWN && facts->told != BGP_NHT_DOWN;

	switch (ev) {
	case BGP_PEER_NHT_START:
		step.told = facts->known;
		step.go = facts->known == BGP_NHT_UP || !facts->zebra_seen;
		step.ask_again = facts->known != BGP_NHT_UP;
		/* the start can be the first to see the loss */
		step.tell_incoming = lost;
		break;
	case BGP_PEER_NHT_ATTACHED:
		step.told = facts->known;
		step.tell_incoming = lost;
		break;
	case BGP_PEER_NHT_CHANGED:
		if (facts->request_queued)
			break;
		fallthrough;
	case BGP_PEER_NHT_SETTLED:
	case BGP_PEER_NHT_TAKEOVER:
		if (facts->known == BGP_NHT_UNKNOWN || facts->known == facts->told)
			break;
		step.told = facts->known;
		step.tell = true;
		/* at a takeover the other connection is the one that goes */
		step.tell_incoming = lost && ev != BGP_PEER_NHT_TAKEOVER;
		break;
	case BGP_PEER_NHT_TAKEOVER_ATTACHED:
		step.told = facts->known;
		break;
	case BGP_PEER_NHT_FAILED:
		step.retry = facts->ask_again && facts->known == BGP_NHT_UP;
		step.ask_again = false;
		break;
	case BGP_PEER_NHT_LOST:
		step.told = BGP_NHT_UNKNOWN;
		break;
	case BGP_PEER_NHT_EVENT_MAX:
		break;
	}
	if (step.told != BGP_NHT_UNKNOWN)
		step.was_up = step.told == BGP_NHT_UP;
	return step;
}

enum bgp_nht_reaction bgp_nht_reaction(const struct bgp_nht_listener *listener, bool up)
{
	switch (listener->status) {
	case Idle:
		/*
		 * The start timer runs. Only a next hop that comes is a reason
		 * to pass it: a session that a setting or a failure ended over
		 * a good next hop waits for the timer.
		 */
		if (!up || !listener->may_start || listener->was_up)
			return BGP_NHT_REACT_NOTHING;
		return listener->early ? BGP_NHT_REACT_LATER : BGP_NHT_REACT_START;
	case Connect:
		return up ? BGP_NHT_REACT_NOTHING : BGP_NHT_REACT_END;
	case Active:
		/*
		 * A passive neighbor makes no attempt: Active is where it waits,
		 * without a connect timer (bgp_timer_set()).
		 */
		if (!up || listener->has_socket || listener->retry_queued || listener->passive ||
		    listener->bfd_held)
			return BGP_NHT_REACT_NOTHING;
		return listener->early ? BGP_NHT_REACT_LATER : BGP_NHT_REACT_RETRY;
	case OpenSent:
	case OpenConfirm:
	case Established:
		return !up && listener->ends_at_loss ? BGP_NHT_REACT_END : BGP_NHT_REACT_NOTHING;
	case Clearing:
	case Deleted:
	case BGP_STATUS_MAX:
		break;
	}
	return BGP_NHT_REACT_NOTHING;
}

static enum bgp_nht_reach bgp_nht_entry_reach(const struct bgp_nexthop_cache *bnc)
{
	if (CHECK_FLAG(bnc->flags, BGP_NEXTHOP_DEVICE_DOWN))
		return BGP_NHT_REACH_DEVICE_DOWN;
	if (CHECK_FLAG(bnc->flags, BGP_NEXTHOP_VALID))
		return BGP_NHT_REACH_ANSWERED;
	return BGP_NHT_REACH_NONE;
}

/* The next hops of bnc changed: the interfaces its neighbors need are theirs */
static void bgp_nht_entry_next_hops_changed(const struct bgp_nexthop_cache *bnc)
{
	if (!LIST_EMPTY(&bnc->peers))
		bgp_ra_schedule();
}

static void bgp_nht_entry_drop(struct bgp_nexthop_cache *bnc)
{
	UNSET_FLAG(bnc->flags, BGP_NEXTHOP_DEVICE_DOWN);
	bnc->metric = 0;
	bnc->nexthop_num = 0;
	bnc->answer_place = (struct zapi_nht_place){};
	bnc_nexthop_free(bnc);
	bnc->nexthop = NULL;
	bgp_nht_entry_next_hops_changed(bnc);
}

/* zebra's answer does not count for the entry any more */
static void bgp_nht_entry_answer_ended(struct bgp_nexthop_cache *bnc)
{
	struct peer *peer;

	/* its paths hear of that by the judgment */
	if (bnc->gateway) {
		bgp_nht_entry_drop(bnc);
		UNSET_FLAG(bnc->flags, BGP_NEXTHOP_ANSWERED);
		bnc->answered_conn = 0;
		evpn_gw_answered(bnc->gateway, true);
		return;
	}
	if (bgp_nht_reach_step(bgp_nht_entry_reach(bnc), BGP_NHT_EV_ANSWER_ENDED).drop)
		bgp_nht_entry_drop(bnc);
	UNSET_FLAG(bnc->flags, BGP_NEXTHOP_VALID);
	UNSET_FLAG(bnc->flags, BGP_NEXTHOP_ANSWERED);
	bnc->answered_conn = 0;
	LIST_FOREACH (peer, &bnc->peers, nht_thread) {
		bgp_peer_nht_event(peer, BGP_PEER_NHT_LOST);
		/* not known is not down */
		bgp_evpn_lease_session(peer);
	}
}

/* zebra, or the interface the entry is tracked by, has said what it asks */
static void bgp_nht_entry_answered(struct bgp_nexthop_cache *bnc)
{
	SET_FLAG(bnc->flags, BGP_NEXTHOP_ANSWERED);
	bnc->answered_conn = bgp_zebra_num_connects();
}

static bool bgp_nht_entry_question_open(const struct bgp_nexthop_cache *bnc)
{
	return bgp_gr_question_open(CHECK_FLAG(bnc->flags, BGP_NEXTHOP_REGISTERED),
				    bnc->answered_conn, bgp_zebra_num_connects(),
				    !LIST_EMPTY(&bnc->paths));
}

const struct bgp_nexthop_cache *bgp_nht_question_open(struct bgp *bgp)
{
	/* a view asks nobody */
	if (bgp->inst_type == BGP_INSTANCE_TYPE_VIEW)
		return NULL;

	for (afi_t afi = AFI_IP; afi < AFI_MAX; afi++) {
		struct bgp_nexthop_cache_head *caches[] = { &bgp->nexthop_cache_table[afi],
							    &bgp->import_check_table[afi] };

		for (size_t i = 0; i < array_size(caches); i++) {
			struct bgp_nexthop_cache *bnc;

			frr_each (bgp_nexthop_cache, caches[i], bnc)
				if (bgp_nht_entry_question_open(bnc))
					return bnc;
		}
	}

	return NULL;
}

/*
 * The election goes by a path on the entry, and the zebra of now has not answered: what one before
 * said is no answer, whether the entry is registered already or not.
 */
static bool bgp_nht_entry_election_waits(const struct bgp_nexthop_cache *bnc)
{
	return bnc->election_path_count && !bnc_is_unspecified_nexthop(bnc) &&
	       bnc->answered_conn != (uint32_t)bgp_zebra_num_connects();
}

uint64_t bgp_nht_election_waits_since(struct bgp *bgp)
{
	const struct bgp_nexthop_cache *bnc;
	uint64_t since = 0;

	/* a route of a neighbor asks no import check */
	for (afi_t afi = AFI_IP; afi < AFI_MAX; afi++)
		frr_each (bgp_nexthop_cache, &bgp->nexthop_cache_table[afi], bnc)
			if (bgp_nht_entry_election_waits(bnc) &&
			    (!since || bnc->election_since < since))
				since = bnc->election_since;
	return since;
}

/* What the entry asks has changed: zebra is asked again, its answer ends */
static void bgp_nht_entry_question_changed(struct bgp_nexthop_cache *bnc)
{
	UNSET_FLAG(bnc->flags, BGP_NEXTHOP_REGISTERED);
	bgp_nht_entry_answer_ended(bnc);
}

static int bgp_isvalid_nexthop(const struct bgp_nexthop_cache *bnc)
{
	if (bnc && bnc_is_unspecified_nexthop(bnc))
		return 0;

	return (bgp_zebra_num_connects() == 0
		|| (bnc && CHECK_FLAG(bnc->flags, BGP_NEXTHOP_VALID)
		    && bnc->nexthop_num > 0));
}

bool bgp_nht_election_hop_open(struct bgp *bgp)
{
	const struct bgp_nexthop_cache *bnc;

	/* a view asks nobody */
	if (bgp->inst_type == BGP_INSTANCE_TYPE_VIEW)
		return false;

	for (afi_t afi = AFI_IP; afi < AFI_MAX; afi++)
		frr_each (bgp_nexthop_cache, &bgp->nexthop_cache_table[afi], bnc)
			if (bgp_nht_entry_election_waits(bnc) ||
			    (bnc->election_path_count && !bgp_isvalid_nexthop(bnc)))
				return true;
	return false;
}

static int bgp_isvalid_nexthop_for_ebgp(struct bgp_nexthop_cache *bnc,
					struct bgp_path_info *path)
{
	struct interface *ifp = NULL;
	struct nexthop *nexthop;
	struct bgp_interface *iifp;
	struct peer *peer;

	if (!path->extra || !path->extra->vrfleak ||
	    !path->extra->vrfleak->peer_orig)
		return false;

	peer = path->extra->vrfleak->peer_orig;

	/* only connected ebgp peers are valid */
	if (!bgp_peer_needs_connected(peer))
		return false;

	for (nexthop = bnc->nexthop; nexthop; nexthop = nexthop->next) {
		if (nexthop->type == NEXTHOP_TYPE_IFINDEX ||
		    nexthop->type == NEXTHOP_TYPE_IPV4_IFINDEX ||
		    nexthop->type == NEXTHOP_TYPE_IPV6_IFINDEX) {
			ifp = if_lookup_by_index(bnc->ifindex_ipv6_ll
							 ? bnc->ifindex_ipv6_ll
							 : nexthop->ifindex,
						 bnc->bgp->vrf_id);
		}
		if (!ifp)
			continue;
		iifp = ifp->info;
		if (CHECK_FLAG(iifp->flags, BGP_INTERFACE_MPLS_BGP_FORWARDING))
			return true;
	}
	return false;
}

static int bgp_isvalid_nexthop_for_mplsovergre(struct bgp_nexthop_cache *bnc,
					       struct bgp_path_info *path)
{
	struct interface *ifp = NULL;
	struct nexthop *nexthop;

	for (nexthop = bnc->nexthop; nexthop; nexthop = nexthop->next) {
		if (nexthop->type != NEXTHOP_TYPE_BLACKHOLE) {
			ifp = if_lookup_by_index(bnc->ifindex_ipv6_ll
							 ? bnc->ifindex_ipv6_ll
							 : nexthop->ifindex,
						 bnc->bgp->vrf_id);
			if (!ifp)
				continue;
			if ((ifp->zif_type == ZEBRA_IF_GRE || ifp->zif_type == ZEBRA_IF_IP6GRE) &&
			    CHECK_FLAG(path->attr->rmap_change_flags, BATTR_RMAP_L3VPN_ACCEPT_GRE))
				return true;
			if ((ifp->zif_type == ZEBRA_IF_GRETAP ||
			     ifp->zif_type == ZEBRA_IF_IP6GRETAP) &&
			    CHECK_FLAG(path->attr->rmap_change_flags,
				       BATTR_RMAP_L3VPN_ACCEPT_GRETAP))
				return true;
		}
	}
	return false;
}

static int bgp_isvalid_nexthop_for_mpls(struct bgp_nexthop_cache *bnc,
					struct bgp_path_info *path)
{
	return (bnc && (bnc->nexthop_num > 0 && !CHECK_FLAG(bnc->flags, BGP_NEXTHOP_DEVICE_DOWN) &&
			(CHECK_FLAG(path->flags, BGP_PATH_ACCEPT_OWN) ||
			 CHECK_FLAG(bnc->flags, BGP_NEXTHOP_LABELED_VALID) ||
			 bgp_isvalid_nexthop_for_ebgp(bnc, path) ||
			 bgp_isvalid_nexthop_for_mplsovergre(bnc, path))));
}

static bool bgp_isvalid_nexthop_for_l3vpn(struct bgp_nexthop_cache *bnc,
					  struct bgp_path_info *path)
{
	struct bgp_table *table;
	bool nh_valid;

	if (bnc && bnc_is_unspecified_nexthop(bnc))
		return 0;

	if (bgp_zebra_num_connects() == 0)
		return 1;

	if (bgp_attr_get_srv6_l3service(path->attr) || bgp_attr_get_srv6_vpn(path->attr)) {
		/* In the case of SRv6-VPN, we need to track the reachability to the
		 * SID (in other words, IPv6 address). We check that the SID is
		 * available in the BGP update; then if it is available, we check
		 * for the nexthop reachability.
		 */
		if (bnc && (bnc->nexthop_num > 0 && bgp_isvalid_nexthop(bnc)))
			return 1;
		return 0;
	}

	/*
	 * In the case of MPLS-VPN, the label is learned from LDP or other
	 * protocols, and nexthop tracking is enabled for the label.
	 * The value is recorded as BGP_NEXTHOP_LABELED_VALID.
	 * - Otherwise check for mpls-gre acceptance
	 */
	nh_valid = bgp_isvalid_nexthop_for_mpls(bnc, path);

	table = path->net ? bgp_dest_table(path->net) : NULL;
	if (nh_valid && table && bnc->bgp->srv6_only &&
	    ((bgp_srv6_locator_is_configured(bnc->bgp) ||
	      (table->bgp && bgp_srv6_locator_is_configured(table->bgp)))))
		/* Control if srv6/mpls coexistence is autorised */
		nh_valid = false;

	return nh_valid;
}

/*
 * Whether path asks of its next hop no more than reachability: neither the
 * labelled path of an L3VPN nor the exemption of a VPN path of a peer, which
 * is resolved where it is imported. A path imported from another instance
 * carries no label (vpn_leak_to_vrf_update_onevrf() takes none for it).
 */
static bool bgp_path_nexthop_plain(struct bgp_path_info *path, safi_t safi)
{
	if (safi == SAFI_UNICAST && bgp_path_has_l3vpn_labels(path))
		return false;
	if (safi == SAFI_MPLS_VPN && path->sub_type != BGP_ROUTE_IMPORTED)
		return false;
	return true;
}

/*
 * Whether path is valid through its next hop entry bnc, decided from the
 * path and the entry alone: the one rule of the lookup that links a path to
 * its entry and of every update of the entry. The entry is shared by every
 * path through that next hop, so nothing one path left on it decides for
 * another.
 */
static bool bgp_path_nexthop_valid(struct bgp_nexthop_cache *bnc, struct bgp_path_info *path,
				   safi_t safi)
{
	if (bnc->gateway)
		return bnc->gateway->told.resolved && !evpn_gw_path_hides(path);
	if (safi == SAFI_UNICAST && bgp_path_has_l3vpn_labels(path))
		return bgp_isvalid_nexthop_for_l3vpn(bnc, path);
	if (!bgp_path_nexthop_plain(path, safi))
		return true;
	return bgp_isvalid_nexthop(bnc);
}

static void bgp_unlink_nexthop_check(struct bgp_nexthop_cache *bnc)
{
	if (LIST_EMPTY(&(bnc->paths)) && LIST_EMPTY(&bnc->peers)) {
		if (BGP_DEBUG(nht, NHT))
			zlog_debug("%s: freeing bnc %pFX(%d)(%u)(%s)", __func__, &bnc->prefix,
				   bnc->ifindex_ipv6_ll, bnc->srte_color, bnc->bgp->name_pretty);
		bnc_free(bnc);
	}
}

void bgp_unlink_nexthop(struct bgp_path_info *path)
{
	struct bgp_nexthop_cache *bnc = path->nexthop;

	bgp_mplsvpn_path_nh_label_unlink(path);
	bgp_mplsvpn_path_nh_label_bind_unlink(path);

	path_nh_map(path, NULL, false);

	if (bnc)
		bgp_unlink_nexthop_check(bnc);
}

/* What is known of the next hop of an entry, for a neighbor that holds it */
static enum bgp_nht_known bgp_nht_entry_known(const struct bgp_nexthop_cache *bnc)
{
	/* a view has no way to detect next hops */
	if (bnc->bgp->inst_type == BGP_INSTANCE_TYPE_VIEW)
		return BGP_NHT_UP;
	if (!CHECK_FLAG(bnc->flags, BGP_NEXTHOP_ANSWERED))
		return BGP_NHT_UNKNOWN;
	if (!CHECK_FLAG(bnc->flags, BGP_NEXTHOP_VALID) || !bnc->nexthop_num)
		return BGP_NHT_DOWN;
	/* no session across a blackhole */
	if (bnc->nexthop_num == 1 && bnc->nexthop && bnc->nexthop->type == NEXTHOP_TYPE_BLACKHOLE)
		return BGP_NHT_DOWN;
	return BGP_NHT_UP;
}

enum bgp_nht_known bgp_nht_peer_known(const struct peer *peer)
{
	return peer->nht_entry ? bgp_nht_entry_known(peer->nht_entry) : BGP_NHT_UNKNOWN;
}

struct bgp_peer_nht_step bgp_peer_nht_event(struct peer *peer, enum bgp_peer_nht_event ev)
{
	struct peer_connection *connection = peer->connection;
	struct peer *incoming = peer_incoming(peer);
	struct bgp_peer_nht_facts facts = {
		.told = peer->nht_told,
		.known = bgp_nht_peer_known(peer),
		.zebra_seen = bgp_zebra_num_connects() != 0,
		.ask_again = connection->nht_ask_again,
		.request_queued = event_is_scheduled(peer->t_nht_request),
		.was_up = peer->nht_was_up,
	};
	struct bgp_peer_nht_step step = bgp_peer_nht_step(&facts, ev);
	bool up = facts.known == BGP_NHT_UP;

	peer->nht_told = step.told;
	peer->nht_was_up = step.was_up;
	connection->nht_ask_again = step.ask_again;
	if (BGP_DEBUG(nht, NHT) && (step.tell || step.tell_incoming))
		zlog_debug("%s: next hop of peer %s(%s) is %s", __func__, peer->host,
			   peer->bgp->name_pretty, up ? "up" : "lost");
	if (step.tell)
		bgp_fsm_nht_update(connection, peer, up, facts.was_up);
	if (step.tell_incoming && incoming)
		bgp_fsm_nht_update(incoming->connection, peer, up, facts.was_up);
	return step;
}

void peer_nh_map(struct peer *peer, struct bgp_nexthop_cache *bnc)
{
	const struct bgp_nexthop_cache *held = peer->nht_entry;
	/* the same next hop, by another rule */
	bool same_hop = held && bnc && held->tree == bnc->tree &&
			held->ifindex_ipv6_ll == bnc->ifindex_ipv6_ll &&
			prefix_same(&held->prefix, &bnc->prefix);

	if (held)
		LIST_REMOVE(peer, nht_thread);
	peer->nht_entry = bnc;
	bgp_ra_schedule();
	if (bnc)
		LIST_INSERT_HEAD(&bnc->peers, peer, nht_thread);
	else
		event_cancel(&peer->t_nht_request);
	/* what it was told was about the other entry */
	bgp_peer_nht_event(peer, BGP_PEER_NHT_LOST);
	/* a new question is no flap of the route: its answer is worth a dial at once */
	peer->dial_back = (struct bgp_dial_back){};
	bgp_evpn_lease_session(peer);
	if (same_hop)
		return;
	peer->nht_was_up = false;
	/* and so is the attempt under way */
	if (peer->connection->status == Connect)
		peer->connection->nht_ask_again = true;
}

/* The peer holds bnc, which asks already, and leaves the entry it held */
static void bgp_nht_peer_hold(struct peer *peer, struct bgp_nexthop_cache *bnc)
{
	struct bgp_nexthop_cache *held = peer->nht_entry;

	if (held == bnc)
		return;
	peer_nh_map(peer, bnc);
	if (held)
		bgp_unlink_nexthop_check(held);
}

void bgp_nht_peer_release(struct peer *peer)
{
	bgp_nht_peer_hold(peer, NULL);
}

/*
 * The path that path, a copy without an entry of its own, forwards the way of.
 * NULL for a path on an entry, and for one that names no such path. Whom
 * bgp_path_igp_entry() asks is who has to tell path of a change
 * (bgp_path_igp_followers_mark()): both know it from here alone.
 */
static const struct bgp_path_info *bgp_path_igp_source(const struct bgp_path_info *path)
{
	if (path->nexthop || !path->extra)
		return NULL;
	if (vpn_path_is_evpn_projection(path))
		return evpn_vpn_copy_route(path);
	return path->extra->vrfleak ? path->extra->vrfleak->parent : NULL;
}

const struct bgp_nexthop_cache *bgp_path_igp_entry(const struct bgp_path_info *path)
{
	const struct bgp_path_info *source;

	while ((source = bgp_path_igp_source(path)))
		path = source;
	return path->nexthop;
}

/* The metric that the paths on bnc read, 0 while the next hop is lost */
static uint32_t bgp_nht_entry_metric(const struct bgp_nexthop_cache *bnc)
{
	if (bnc->gateway)
		return bnc->gateway->told.metric;
	return bgp_isvalid_nexthop(bnc) ? bnc->metric : 0;
}

uint32_t bgp_path_igp_metric(const struct bgp_path_info *path)
{
	const struct bgp_nexthop_cache *bnc = bgp_path_igp_entry(path);

	return bnc ? bgp_nht_entry_metric(bnc) : 0;
}

/*
 * The metric decides between paths: the only path of a destination has nothing
 * to select by it. It goes out in the AIGP metric all the same, and a table map
 * can give it to zebra. Nor does it decide over a host in a bridge domain: the
 * lower next hop comes before it (bgp_path_info_cmp()), and paths with one next
 * hop, as the routes of a MAC address with and without an IP address, forward
 * alike.
 */
static bool bgp_path_igp_metric_counts(const struct bgp_path_info *path)
{
	const struct prefix_evpn *evp = (const struct prefix_evpn *)bgp_dest_get_prefix(path->net);
	const struct bgp_table *table = bgp_dest_table(path->net);

	if (table->evpn_bd && evp->prefix.route_type == BGP_EVPN_MAC_IP_ROUTE)
		return false;
	if (path->prev || path->next)
		return true;
	return !table->owner_selects && (bgp_attr_exists(path->attr, BGP_ATTR_AIGP) ||
					 table->bgp->table_map[table->afi][table->safi].name);
}

/*
 * The metric of path changed: mark the copies that read it at path
 * (bgp_path_igp_source()), and theirs. No list of the entry has them. Nothing
 * is selected here: a table whose owner selects at once waits for
 * bgp_evpn_waiting_copies_select(), which comes when every copy that the event
 * changes is marked. A selection reads the new metric of each path at once, and
 * would take one that is not marked for sorted.
 */
static void bgp_path_igp_followers_mark(const struct bgp_path_info *path)
{
	struct bgp_path_info *copy;
	struct bgp_copy_link *link;

	if (!path->copies)
		return;
	frr_each (bgp_copy_links, &path->copies->links, link) {
		copy = link->copy;
		if (bgp_path_igp_source(copy) != path || CHECK_FLAG(copy->flags, BGP_PATH_REMOVED))
			continue;
		if (bgp_path_igp_metric_counts(copy))
			bgp_path_info_igp_changed(copy);
		bgp_path_igp_followers_mark(copy);
	}
}

bool bgp_peer_needs_connected(const struct peer *peer)
{
	return peer->sort == BGP_PEER_EBGP && peer->ttl == BGP_DEFAULT_TTL &&
	       !CHECK_FLAG(peer->flags, PEER_FLAG_DISABLE_CONNECTED_CHECK) &&
	       !CHECK_FLAG(peer->bgp->flags, BGP_FLAG_DISABLE_NH_CONNECTED_CHK);
}

bool bgp_path_needs_connected(const struct peer *peer, safi_t safi)
{
	return safi != SAFI_EVPN && bgp_peer_needs_connected(peer);
}

/* The entry of a question in the instance bgp, made if it is not there */
struct bgp_nht_key {
	struct bgp *bgp;
	afi_t afi;
	struct prefix p;
	uint32_t color;
	ifindex_t ifindex;
	bool gateway;
	/* a network, whose prefix has to be in the RIB itself */
	bool import;
	/* what the need of the user is for the entry, by bgp_nht_key_need() */
	struct bgp_nht_need need;
};

static struct bgp_nexthop_cache_head *bgp_nht_key_tree(const struct bgp_nht_key *key)
{
	return key->import ? &key->bgp->import_check_table[key->afi]
			   : &key->bgp->nexthop_cache_table[key->afi];
}

/* The user of key needs a connected route, or not. The other fields are there. */
static void bgp_nht_key_need(struct bgp_nht_key *key, bool connected)
{
	const struct bgp_nht_need_facts facts = {
		.needs = connected,
		.color = key->color != 0,
		.interface = key->ifindex != 0,
		.unspecified = !key->import && is_default_host_route(&key->p),
		.gateway = key->gateway,
		.import = key->import,
		.view = key->bgp->inst_type == BGP_INSTANCE_TYPE_VIEW,
	};

	key->need = bgp_nht_need(&facts);
}

static struct bgp_nexthop_cache *bgp_nht_entry_find(struct bgp_nht_key *key)
{
	return bnc_find_need(bgp_nht_key_tree(key), &key->p, key->color, key->ifindex,
			     key->gateway, key->need.key);
}

static struct bgp_nexthop_cache *bgp_nht_entry_make(struct bgp_nht_key *key)
{
	struct bgp_nexthop_cache *bnc = bnc_new(bgp_nht_key_tree(key), &key->p, key->color,
						key->ifindex, key->gateway, key->need.key);

	bnc->afi = key->afi;
	bnc->bgp = key->bgp;
	if (key->gateway)
		bnc->gateway = evpn_gw_new(bnc);
	if (key->import)
		SET_FLAG(bnc->flags, BGP_STATIC_ROUTE | BGP_STATIC_ROUTE_EXACT_MATCH);
	if (BGP_DEBUG(nht, NHT))
		zlog_debug("Allocated bnc %pFX(%d)(%u)(%s)", &bnc->prefix, bnc->ifindex_ipv6_ll,
			   bnc->srte_color, bnc->bgp->name_pretty);
	return bnc;
}

/* A holder of an entry with a color needs a connected route: from now on it asks for one */
static void bgp_nht_entry_need_raise(struct bgp_nexthop_cache *bnc, const struct bgp_nht_need *need)
{
	if (!need->raise || CHECK_FLAG(bnc->flags, BGP_NEXTHOP_CONNECTED))
		return;
	SET_FLAG(bnc->flags, BGP_NEXTHOP_CONNECTED);
	bgp_nht_entry_question_changed(bnc);
}

/* The entry asks, or in a view, which cannot detect next hops, has its answer */
static void bgp_nht_entry_start(struct bgp_nexthop_cache *bnc)
{
	if (bnc->bgp->inst_type == BGP_INSTANCE_TYPE_VIEW)
		SET_FLAG(bnc->flags, BGP_NEXTHOP_REGISTERED | BGP_NEXTHOP_VALID);
	else
		bgp_nht_entry_ask(bnc);
}

bool bgp_nht_peer_ask(struct peer *peer)
{
	const union sockunion *su = &peer->connection->su;
	struct bgp_nht_key key = { .bgp = peer->bgp, .afi = family2afi(su->sa.sa_family) };
	struct bgp_nexthop_cache *bnc;

	/* the peer of an incoming connection is never tracked itself */
	if (!peer_is_config_node(peer))
		return false;
	/* the interface events are those of its link */
	if (key.afi == AFI_IP6 && peer->conf_if && IN6_IS_ADDR_LINKLOCAL(&su->sin6.sin6_addr)) {
		key.ifindex = su->sin6.sin6_scope_id;
		if (!key.ifindex) {
			if (BGP_DEBUG(nht, NHT))
				zlog_debug("%s: Unable to locate ifindex, waiting till we have one",
					   peer->conf_if);
			bgp_nht_peer_release(peer);
			return false;
		}
	}
	if (!sockunion2hostprefix(su, &key.p)) {
		if (BGP_DEBUG(nht, NHT))
			zlog_debug("%s: %s has no address to track", __func__, peer->host);
		bgp_nht_peer_release(peer);
		return false;
	}

	bgp_nht_key_need(&key, bgp_peer_needs_connected(peer));
	bnc = bgp_nht_entry_find(&key);
	if (!bnc)
		bnc = bgp_nht_entry_make(&key);
	bgp_nht_entry_start(bnc);
	/* the entry asks already, so its request is held before the old one goes */
	bgp_nht_peer_hold(peer, bnc);
	return peer->bgp->inst_type == BGP_INSTANCE_TYPE_VIEW || bgp_isvalid_nexthop(bnc);
}

/* The family of the next hop of attr. An IPv4 route can have an IPv6 one (RFC 8950). */
static afi_t bgp_nht_attr_afi(const struct attr *attr)
{
	if (IS_MAPPED_IPV6(&attr->mp_nexthop_global))
		return AFI_IP;
	return BGP_ATTR_MP_NEXTHOP_LEN_IP6(attr) ? AFI_IP6 : AFI_IP;
}

/*
 * The link of a link-local next hop of a route that peer sent, 0 for none.
 *
 * It is the scope of the peer's address where that is the next hop. Only of an
 * unnumbered peer, whose scope is known before its session: with the scope of
 * another link-local peer, known only then, its routes would be on another
 * entry than the peer.
 *
 * Another link-local next hop (set by a route-map, or sent beside a global
 * address) is on the link of the session. Without it zebra would resolve
 * fe80::/64 over any interface.
 *
 * Read by number: the peer of a source can be deleted, and its interface gone.
 */
static ifindex_t bgp_nht_peer_link(const struct peer *peer, const struct in6_addr *hop)
{
	const union sockunion *su = &peer->connection->su;

	if (su->sa.sa_family != AF_INET6 || !IN6_IS_ADDR_LINKLOCAL(hop))
		return 0;
	if (IPV6_ADDR_SAME(&su->sin6.sin6_addr, hop))
		return peer->conf_if ? su->sin6.sin6_scope_id : 0;
	return peer->nexthop.ifindex;
}

/*
 * The link of the session, on which hop is, is gone or not known. Such a next
 * hop leads nowhere, and is not asked for: without a link zebra resolves
 * fe80::/64 over any interface. A view knows no links.
 */
static bool bgp_nht_peer_link_gone(const struct peer *peer, const struct in6_addr *hop)
{
	const union sockunion *su = &peer->connection->su;

	return su->sa.sa_family == AF_INET6 && IN6_IS_ADDR_LINKLOCAL(hop) &&
	       !IPV6_ADDR_SAME(&su->sin6.sin6_addr, hop) && !peer->nexthop.ifindex &&
	       peer->bgp->inst_type != BGP_INSTANCE_TYPE_VIEW;
}

/*
 * The neighbor is a reflector client in the family it uses for afi and safi.
 * A route whose prefix is its own next hop would loop here, but one of a client
 * is reflected all the same: it has to be selected for that.
 */
static bool bgp_nht_peer_is_client(const struct peer *peer, afi_t afi, safi_t safi)
{
	return CHECK_FLAG(peer->af_flags[afi][bgp_peer_rx_safi(peer, afi, bgp_rib_safi(safi))],
			  PEER_FLAG_REFLECTOR_CLIENT);
}

static enum bgp_path_nht_table bgp_path_nht_table_of(struct bgp_dest *dest)
{
	const struct bgp_table *table = bgp_dest_table(dest);

	if (table->safi == SAFI_EVPN)
		return bgp_evpn_is_prefix_nht_supported(bgp_dest_get_prefix(dest))
			       ? BGP_PNHT_TABLE_EVPN
			       : BGP_PNHT_TABLE_EVPN_OTHER;
	if (table->afi != AFI_IP && table->afi != AFI_IP6)
		return BGP_PNHT_TABLE_OTHER;
	if (table->safi == SAFI_UNICAST)
		return BGP_PNHT_TABLE_UNICAST;
	if (table->safi == SAFI_LABELED_UNICAST)
		return BGP_PNHT_TABLE_LABELED;
	if (table->safi == SAFI_MPLS_VPN)
		return BGP_PNHT_TABLE_VPN;
	return BGP_PNHT_TABLE_OTHER;
}

static enum bgp_path_nht_kind bgp_path_nht_kind_of(const struct bgp_path_info *pi)
{
	const struct bgp_path_info *parent = pi->extra && pi->extra->vrfleak
						     ? pi->extra->vrfleak->parent
						     : NULL;

	if (pi->sub_type == BGP_ROUTE_REDISTRIBUTE)
		return BGP_PNHT_REDISTRIBUTED;
	if (vpn_path_is_evpn_projection(pi))
		return BGP_PNHT_PROJECTION;
	if (pi->type != ZEBRA_ROUTE_BGP)
		return BGP_PNHT_OWN;
	switch (pi->sub_type) {
	case BGP_ROUTE_IMPORTED:
		if (!parent)
			return BGP_PNHT_ACCEPTED_OWN;
		return is_pi_family_evpn(parent) ? BGP_PNHT_EVPN_IMPORT : BGP_PNHT_COPY;
	case BGP_ROUTE_STATIC:
		return BGP_PNHT_NETWORK;
	case BGP_ROUTE_AGGREGATE:
		return BGP_PNHT_AGGREGATE;
	default:
		return pi->peer == pi->peer->bgp->peer_self ? BGP_PNHT_OWN : BGP_PNHT_RECEIVED;
	}
}

/* The first source of a copy */
static enum bgp_path_nht_source bgp_path_nht_source_of(const struct bgp_path_info *source)
{
	enum bgp_path_nht_kind kind = bgp_path_nht_kind_of(source);
	enum bgp_path_nht_table table = bgp_path_nht_table_of(source->net);

	if (kind == BGP_PNHT_REDISTRIBUTED)
		return BGP_PNHT_SOURCE_REDISTRIBUTED;
	if (kind == BGP_PNHT_AGGREGATE)
		return BGP_PNHT_SOURCE_AGGREGATE;
	if (kind == BGP_PNHT_PROJECTION)
		return BGP_PNHT_SOURCE_PROJECTION;
	if (kind == BGP_PNHT_ACCEPTED_OWN && CHECK_FLAG(source->flags, BGP_PATH_ACCEPT_OWN))
		return BGP_PNHT_SOURCE_ACCEPTED_OWN;
	if (kind == BGP_PNHT_NETWORK)
		return table == BGP_PNHT_TABLE_UNICAST || table == BGP_PNHT_TABLE_LABELED
			       ? BGP_PNHT_SOURCE_NETWORK
			       : BGP_PNHT_SOURCE_VPN_NETWORK;
	return is_pi_family_evpn(source) ? BGP_PNHT_SOURCE_EVPN : BGP_PNHT_SOURCE_RECEIVED;
}

/* A copy with a SID of another node is tracked by the SID, whatever its source's next hop is */
static bool bgp_nht_copy_has_sid(const struct bgp_path_info *pi, struct bgp *bgp, afi_t afi)
{
	const struct bgp_attr_srv6_service *service = bgp_attr_get_srv6_l3service(pi->attr);

	return afi == AFI_IP6 && service && !bgp_nht_srv6_sid_is_local(bgp, afi, &service->sid);
}

/*
 * What is known of pi, and the entry of its next hop, or of its source's. The
 * address, the instance and the link of a copy are those of the first source of
 * its chain: the policy of an export can have given the copy another next hop.
 */
static void bgp_path_nht_look(struct bgp_path_info *pi, struct bgp_path_nht_facts *facts,
			      struct bgp_nht_key *key)
{
	const struct prefix *p = bgp_dest_get_prefix(pi->net);
	struct bgp_table *table = bgp_dest_table(pi->net);
	struct bgp_path_info *source = NULL;
	struct bgp_evpn_gateway gateway;
	const struct peer *sender = pi->peer;

	*facts = (struct bgp_path_nht_facts){
		.kind = bgp_path_nht_kind_of(pi),
		.table = bgp_path_nht_table_of(pi->net),
		.removed = CHECK_FLAG(pi->flags, BGP_PATH_REMOVED),
		.import_check = CHECK_FLAG(table->bgp->flags, BGP_FLAG_IMPORT_CHECK),
		.gateway = bgp_path_evpn_gateway(pi, &gateway),
	};
	*key = (struct bgp_nht_key){ .bgp = table->bgp };

	switch (facts->kind) {
	case BGP_PNHT_NETWORK:
		key->afi = table->afi;
		key->import = true;
		prefix_copy(&key->p, p);
		return;
	case BGP_PNHT_COPY:
		source = bgp_get_imported_bpi_ultimate(pi);
		sender = source->peer;
		key->bgp = pi->extra->vrfleak->bgp_orig;
		facts->refused = !vpn_leak_copy_forwards(pi) ||
				 CHECK_FLAG(key->bgp->flags, BGP_FLAG_DELETE_IN_PROGRESS);
		facts->source = bgp_path_nht_source_of(source);
		facts->source_valid = CHECK_FLAG(source->flags, BGP_PATH_VALID);
		facts->labeled = table->safi == SAFI_UNICAST && bgp_path_has_l3vpn_labels(pi);
		facts->single_hop = bgp_peer_needs_connected(sender);
		break;
	case BGP_PNHT_EVPN_IMPORT:
		if (!facts->gateway)
			return;
		break;
	case BGP_PNHT_RECEIVED:
		if (facts->table == BGP_PNHT_TABLE_EVPN_OTHER ||
		    facts->table == BGP_PNHT_TABLE_OTHER)
			return;
		if (table->safi == SAFI_EVPN)
			key->bgp = evpn_path_underlay_vrf(pi);
		facts->client = bgp_nht_peer_is_client(sender, table->afi, table->safi);
		facts->single_hop = bgp_path_needs_connected(sender, table->safi);
		break;
	case BGP_PNHT_ACCEPTED_OWN:
	case BGP_PNHT_PROJECTION:
	case BGP_PNHT_REDISTRIBUTED:
	case BGP_PNHT_AGGREGATE:
	case BGP_PNHT_OWN:
	case BGP_PNHT_KINDS:
		return;
	}

	if (facts->gateway) {
		/* an address of the tenant: no color steers it, it has no link */
		key->bgp = gateway.tenant;
		key->gateway = true;
		key->afi = IS_IPADDR_V6(gateway.address) ? AFI_IP6 : AFI_IP;
		if (IS_IPADDR_V6(gateway.address)) {
			key->p.family = AF_INET6;
			key->p.prefixlen = IPV6_MAX_BITLEN;
			key->p.u.prefix6 = gateway.address->ipaddr_v6;
		} else {
			key->p.family = AF_INET;
			key->p.prefixlen = IPV4_MAX_BITLEN;
			key->p.u.prefix4 = gateway.address->ipaddr_v4;
		}
		return;
	}

	/* the next hop of a copy is for others, and can be of another family than its source's */
	key->afi = source && bgp_nht_copy_has_sid(pi, key->bgp, AFI_IP6)
			   ? AFI_IP6
			   : bgp_nht_attr_afi(source ? source->attr : pi->attr);
	key->color = bgp_path_info_get_srte_color(pi);
	facts->untracked = !make_prefix(key->afi, pi, &key->p, key->bgp, source);
	facts->own_next_hop = prefix_same(&key->p, p);
	if (source && source->nexthop && source->nexthop->bgp == key->bgp) {
		const struct bgp_nexthop_cache *held = source->nexthop;

		facts->holds = prefix_same(&held->prefix, &key->p) ? BGP_PNHT_HOLDS_ADDRESS
								   : BGP_PNHT_HOLDS_OTHER;
		if (facts->holds == BGP_PNHT_HOLDS_ADDRESS) {
			facts->entry_single_hop = CHECK_FLAG(held->flags, BGP_NEXTHOP_CONNECTED);
			key->ifindex = held->ifindex_ipv6_ll;
			return;
		}
	}
	if (key->afi == AFI_IP6) {
		key->ifindex = bgp_nht_peer_link(sender, &key->p.u.prefix6);
		facts->no_link = bgp_nht_peer_link_gone(sender, &key->p.u.prefix6);
	}
}

struct bgp_path_nht_result bgp_path_nht_sync(struct bgp_path_info *pi)
{
	struct bgp_nexthop_cache *held = pi->nexthop, *bnc = NULL;
	struct bgp_path_nht_result result;
	struct bgp_path_nht_facts facts;
	struct bgp_path_nht_want want;
	struct bgp_path_nht_step step;
	struct bgp_nht_key key;
	unsigned int wants = 0;
	safi_t safi;

	/* the walk over the entry goes on from the path in hand */
	assert(!held || held->in_hand != pi);

	bgp_path_nht_look(pi, &facts, &key);
	want = bgp_path_nht_want(&facts);
	if (want.ask == BGP_PNHT_ASK_NO_WORD)
		return (struct bgp_path_nht_result){};

	if (want.ask != BGP_PNHT_ASK_NONE) {
		bgp_nht_key_need(&key, want.single_hop);
		bnc = bgp_nht_entry_find(&key);
		wants = held && bnc == held ? 1 : 2;
		if (bnc)
			bgp_nht_entry_need_raise(bnc, &key.need);
	}
	step = bgp_path_nht_step(held ? 1 : 0, wants,
				 held && CHECK_FLAG(held->flags, BGP_NEXTHOP_REGISTERED));
	for (unsigned int a = 0; a < step.n; a++) {
		switch (step.actions[a]) {
		case BGP_PNHT_DO_FIND:
			if (bnc)
				break;
			bnc = bgp_nht_entry_make(&key);
			bgp_nht_entry_need_raise(bnc, &key.need);
			break;
		case BGP_PNHT_DO_ASK:
			bgp_nht_entry_start(bnc);
			break;
		case BGP_PNHT_DO_MOVE:
			bgp_mplsvpn_path_nh_label_unlink(pi);
			bgp_mplsvpn_path_nh_label_bind_unlink(pi);
			path_nh_map(pi, bnc, bnc != NULL);
			break;
		case BGP_PNHT_DO_RELEASE:
			bgp_unlink_nexthop_check(held);
			break;
		case BGP_PNHT_DO_NOTHING:
			break;
		}
	}
	if (!bnc)
		path_nh_list(pi, want.by == BGP_PNHT_BY_NEIGHBOR ? &key.bgp->nht_by_neighbor
				 : want.by == BGP_PNHT_BY_CHECK
					 ? &bgp_dest_table(pi->net)->bgp->nht_by_check
					 : NULL);
	if (step.moved)
		bgp_path_igp_followers_mark(pi);

	result = (struct bgp_path_nht_result){ .says = want.says,
					       .valid = want.valid,
					       .moved = step.moved };
	if (bnc) {
		safi = bgp_dest_table(pi->net)->safi;
		result.says = true;
		result.valid = bgp_path_nht_verdict(bnc->bgp->inst_type == BGP_INSTANCE_TYPE_VIEW,
						    bgp_path_nexthop_valid(bnc, pi, safi));
	}
	return result;
}

ifindex_t bgp_path_nht_link(struct bgp_path_info *pi, const struct in6_addr *hop)
{
	const struct bgp_nexthop_cache *bnc = pi->nexthop;

	if (!IN6_IS_ADDR_LINKLOCAL(hop))
		return 0;
	if (!bnc)
		return bgp_nht_peer_link(bgp_get_imported_bpi_ultimate(pi)->peer, hop);
	return bnc->prefix.family == AF_INET6 && IPV6_ADDR_SAME(&bnc->prefix.u.prefix6, hop)
		       ? bnc->ifindex_ipv6_ll
		       : 0;
}

bool bgp_path_nht_reachable(struct bgp_path_info *pi)
{
	return pi->nexthop &&
	       bgp_path_nht_verdict(pi->nexthop->bgp->inst_type == BGP_INSTANCE_TYPE_VIEW,
				    bgp_path_nexthop_valid(pi->nexthop, pi, SAFI_UNICAST));
}

static void bgp_bnc_mark_nht_important(struct bgp_nexthop_cache *bnc, struct zapi_route *nhr)
{
	struct bgp *bgp = bnc->bgp;
	afi_t afi = family2afi(nhr->prefix.family);
	struct bgp_table *table = bgp->rib[afi][nhr->safi];
	struct bgp_dest *dest;

	if (nhr->type != ZEBRA_ROUTE_BGP)
		return;

	if (!table)
		return;

	/*
	 * If the old resolved prefix is the same as the new resolved prefix
	 * nothing to mark here, move along
	 */
	if (prefix_same(&bnc->resolved_prefix, &nhr->prefix))
		return;

	dest = bgp_afi_node_get(table, afi, nhr->safi, &bnc->resolved_prefix, NULL);
	if (dest) {
		UNSET_FLAG(dest->flags, BGP_NODE_NHT_RESOLVED_NODE);
		bgp_dest_unlock_node(dest);
	}

	dest = bgp_afi_node_get(table, afi, nhr->safi, &nhr->prefix, NULL);
	if (!dest)
		return;

	SET_FLAG(dest->flags, BGP_NODE_NHT_RESOLVED_NODE);
	bgp_dest_unlock_node(dest);
}

static void bgp_process_nexthop_update(struct bgp_nexthop_cache *bnc, struct zapi_route *nhr,
				       const struct zapi_nht_answer *answer, bool import_check)
{
	struct nexthop *nexthop;
	struct nexthop *oldnh;
	struct nexthop *nhlist_head = NULL;
	struct nexthop *nhlist_tail = NULL;
	int i;
	/* the network is announced for a route of its own prefix, not of BGP */
	bool no_match = import_check &&
			(nhr->type == ZEBRA_ROUTE_BGP || !prefix_same(&bnc->prefix, &nhr->prefix));
	enum bgp_nht_reach_event ev = nhr->nexthop_num && !no_match ? BGP_NHT_EV_ANSWER_ROUTE
								    : BGP_NHT_EV_ANSWER_NONE;

	bnc->last_update = monotime(NULL);
	bnc->change_flags = 0;
	bgp_nht_entry_answered(bnc);

	/* debug print the input */
	if (BGP_DEBUG(nht, NHT)) {
		char bnc_buf[BNC_FLAG_DUMP_SIZE];

		zlog_debug("%s(%u): Rcvd NH update %pFX(%u)(%u) - metric %d/%d #nhops %d/%d flags %s redistributing protocol %s",
			   bnc->bgp->name_pretty, bnc->bgp->vrf_id, &nhr->prefix,
			   bnc->ifindex_ipv6_ll, bnc->srte_color, nhr->metric, bnc->metric,
			   nhr->nexthop_num, bnc->nexthop_num,
			   bgp_nexthop_dump_bnc_flags(bnc, bnc_buf, sizeof(bnc_buf)),
			   zebra_route_string(nhr->type));
	}

	bgp_bnc_mark_nht_important(bnc, nhr);

	/* nothing is left of an answer whose device is down to compare with */
	if (bgp_nht_reach_step(bgp_nht_entry_reach(bnc), ev).drop)
		bgp_nht_entry_drop(bnc);

	if (nhr->metric != bnc->metric)
		SET_FLAG(bnc->change_flags, BGP_NEXTHOP_METRIC_CHANGED);

	if (nhr->nexthop_num != bnc->nexthop_num)
		SET_FLAG(bnc->change_flags, BGP_NEXTHOP_CHANGED);

	/*
	 * A route-map can keep a next hop from bgpd that zebra resolves its routes
	 * by: they have to be sent again when it is another one. The counts of two
	 * sessions with zebra say nothing of each other.
	 */
	if (nhr->nexthop_num && answer->id == bnc->answer_id &&
	    answer->change != bnc->answer_change)
		SET_FLAG(bnc->change_flags, BGP_NEXTHOP_CHANGED);
	bnc->answer_id = answer->id;
	bnc->answer_change = answer->change;
	bnc->answer_type = nhr->type;
	bnc->answer_source = answer->source;
	/* the route-map can leave the route without its next hop, the check can refuse it */
	bnc->answer_place = ev == BGP_NHT_EV_ANSWER_ROUTE ? answer->place
							  : (struct zapi_nht_place){};

	if (no_match) {
		SET_FLAG(bnc->change_flags, BGP_NEXTHOP_CHANGED);
		UNSET_FLAG(bnc->flags, BGP_NEXTHOP_VALID);
		UNSET_FLAG(bnc->flags, BGP_NEXTHOP_LABELED_VALID);

		bnc->nexthop_num = 0;
		bnc_nexthop_free(bnc);
		bnc->nexthop = NULL;

		if (BGP_DEBUG(nht, NHT))
			zlog_debug(
				"%s: Import Check does not resolve to the same prefix for %pFX received %pFX or matching route is BGP",
				__func__, &bnc->prefix, &nhr->prefix);
	} else if (nhr->nexthop_num) {
		prefix_copy(&bnc->resolved_prefix, &nhr->prefix);

		if (!bnc->gateway)
			SET_FLAG(bnc->flags, BGP_NEXTHOP_VALID);
		bnc->metric = nhr->metric;
		bnc->nexthop_num = nhr->nexthop_num;

		UNSET_FLAG(bnc->flags,
			   BGP_NEXTHOP_LABELED_VALID); /* check below */

		for (i = 0; i < nhr->nexthop_num; i++) {
			int num_labels = 0;

			nexthop = nexthop_from_zapi_nexthop(&nhr->nexthops[i]);

			/* There is at least one label-switched path */
			if (nexthop->nh_label &&
				nexthop->nh_label->num_labels) {
				SET_FLAG(bnc->flags, BGP_NEXTHOP_LABELED_VALID);
				num_labels = nexthop->nh_label->num_labels;
			}

			if (BGP_DEBUG(nht, NHT)) {
				char buf[NEXTHOP_STRLEN];
				zlog_debug(
					"    nhop via %s (%d labels)",
					nexthop2str(nexthop, buf, sizeof(buf)),
					num_labels);
			}

			if (nhlist_tail) {
				nhlist_tail->next = nexthop;
				nhlist_tail = nexthop;
			} else {
				nhlist_tail = nexthop;
				nhlist_head = nexthop;
			}

			/* No need to evaluate the nexthop if we have already
			 * determined
			 * that there has been a change.
			 */
			if (CHECK_FLAG(bnc->change_flags, BGP_NEXTHOP_CHANGED))
				continue;

			for (oldnh = bnc->nexthop; oldnh; oldnh = oldnh->next)
				if (nexthop_same(oldnh, nexthop))
					break;

			if (!oldnh)
				SET_FLAG(bnc->change_flags, BGP_NEXTHOP_CHANGED);
		}
		bnc_nexthop_free(bnc);
		bnc->nexthop = nhlist_head;
	} else {
		memset(&bnc->resolved_prefix, 0, sizeof(bnc->resolved_prefix));
		if (!bnc->gateway)
			UNSET_FLAG(bnc->flags, BGP_NEXTHOP_VALID);
		UNSET_FLAG(bnc->flags, BGP_NEXTHOP_LABELED_VALID);
		bnc->nexthop_num = nhr->nexthop_num;

		bnc_nexthop_free(bnc);
		bnc->nexthop = NULL;
	}

	bgp_nht_entry_next_hops_changed(bnc);
	if (bnc->gateway) {
		/* the judgment tells the paths */
		evpn_gw_answered(bnc->gateway, CHECK_FLAG(bnc->change_flags, BGP_NEXTHOP_CHANGED));
		bnc->change_flags = 0;
		return;
	}
	evaluate_paths(bnc);
}

/* The device of the resolution of bnc, which zebra gave, is up or down */
static void bgp_nht_entry_device(struct bgp_nexthop_cache *bnc, bool up)
{
	struct bgp_nht_reach_step step = bgp_nht_reach_step(bgp_nht_entry_reach(bnc),
							    up ? BGP_NHT_EV_DEVICE_UP
							       : BGP_NHT_EV_DEVICE_DOWN);

	/* known to be down */
	if (!up && !step.changed)
		return;

	/*
	 * An "up" that changes nothing evaluates the paths all the same: their
	 * validity can follow the state and the flags of the device
	 * (bgp_isvalid_nexthop_for_ebgp()).
	 */
	bnc->change_flags = 0;
	if (step.changed) {
		bnc->last_update = monotime(NULL);
		SET_FLAG(bnc->change_flags, BGP_NEXTHOP_CHANGED);
		if (step.drop)
			bgp_nht_entry_drop(bnc);
		COND_FLAG(bnc->flags, BGP_NEXTHOP_DEVICE_DOWN,
			  step.next == BGP_NHT_REACH_DEVICE_DOWN);
		COND_FLAG(bnc->flags, BGP_NEXTHOP_VALID, step.next == BGP_NHT_REACH_ANSWERED);
	}
	evaluate_paths(bnc);
}

static void bgp_nht_ifp_table_handle(struct bgp *bgp,
				     struct bgp_nexthop_cache_head *table,
				     struct interface *ifp, bool up)
{
	struct bgp_nexthop_cache *bnc;

	if (ifp->ifindex == IFINDEX_INTERNAL) {
		zlog_warn("%s: The interface %s ignored", __func__, ifp->name);
		return;
	}

	frr_each (bgp_nexthop_cache, table, bnc) {
		if (bnc->gateway) {
			const struct nexthop *hop = bnc->nexthop;

			while (hop && hop->ifindex != ifp->ifindex)
				hop = hop->next;
			if (hop)
				evpn_gw_changed(bnc->gateway);
			continue;
		}

		/* tracked by the events of ifp, never by zebra */
		bool tracked_here = bnc->ifindex_ipv6_ll == ifp->ifindex;
		bool through_ifp = bnc->nexthop_num == 1 && bnc->nexthop &&
				   bnc->nexthop->ifindex == ifp->ifindex;

		if (!tracked_here) {
			/*
			 * zebra resolves this next hop: its resolution, a
			 * gateway on ifp or ifp alone, stays the one zebra
			 * gave. zebra tells a change of it, and nothing when
			 * ifp is back before zebra looks.
			 */
			if (through_ifp)
				bgp_nht_entry_device(bnc, up);
			continue;
		}

		/*
		 * A next hop tracked here has ifp as its resolution while ifp
		 * is up.
		 */
		bnc->last_update = monotime(NULL);
		bnc->change_flags = 0;
		bgp_nht_entry_answered(bnc);

		/*
		 * For interface based routes ( ala the v6 LL routes
		 * that this was written for ) the metric received
		 * for the connected route is 0 not 1.
		 */
		bnc->metric = 0;
		if (up) {
			struct nexthop *nh;

			SET_FLAG(bnc->change_flags, BGP_NEXTHOP_CHANGED);

			bnc_nexthop_free(bnc);
			nh = nexthop_new();
			nh->type = NEXTHOP_TYPE_IFINDEX;
			nh->ifindex = ifp->ifindex;
			nh->vrf_id = ifp->vrf->vrf_id;
			bnc->nexthop = nh;
			bnc->nexthop_num = 1;

			SET_FLAG(bnc->flags, BGP_NEXTHOP_VALID);
		} else {
			UNSET_FLAG(bnc->flags, BGP_NEXTHOP_VALID);
			SET_FLAG(bnc->change_flags, BGP_NEXTHOP_CHANGED);
			bnc_nexthop_free(bnc);
			bnc->nexthop = NULL;
			bnc->nexthop_num = 0;
		}

		bgp_nht_entry_next_hops_changed(bnc);
		evaluate_paths(bnc);
	}
}
static void bgp_nht_ifp_handle(struct interface *ifp, bool up)
{
	struct bgp *bgp;

	bgp = ifp->vrf->info;
	if (!bgp)
		return;

	if (!up)
		bgp_clearing_batch_begin(bgp);

	bgp_nht_ifp_table_handle(bgp, &bgp->nexthop_cache_table[AFI_IP], ifp,
				 up);
	bgp_nht_ifp_table_handle(bgp, &bgp->import_check_table[AFI_IP], ifp,
				 up);
	bgp_nht_ifp_table_handle(bgp, &bgp->nexthop_cache_table[AFI_IP6], ifp,
				 up);
	bgp_nht_ifp_table_handle(bgp, &bgp->import_check_table[AFI_IP6], ifp,
				 up);

	if (!up)
		bgp_clearing_batch_end_event_start(bgp);
}

void bgp_nht_ifp_up(struct interface *ifp)
{
	bgp_nht_ifp_handle(ifp, true);
}

void bgp_nht_ifp_down(struct interface *ifp)
{
	bgp_nht_ifp_handle(ifp, false);
}

void bgp_nht_ifp_forwarding_changed(struct interface *ifp)
{
	struct bgp *bgp = ifp->vrf->info;

	if (!bgp || ifp->ifindex == IFINDEX_INTERNAL)
		return;

	for (afi_t afi = AFI_IP; afi <= AFI_IP6; afi++) {
		struct bgp_nexthop_cache *bnc;

		frr_each (bgp_nexthop_cache, &bgp->nexthop_cache_table[afi], bnc) {
			const struct nexthop *hop = bnc->nexthop;

			/* what a gateway is does not depend on the setting */
			if (bnc->gateway)
				continue;
			while (hop && hop->ifindex != ifp->ifindex)
				hop = hop->next;
			if (!hop)
				continue;
			/* the ways and the metric are the ones they were */
			bnc->change_flags = 0;
			evaluate_paths(bnc);
		}
	}
}

static void bgp_nht_ifp_initial(struct event *event)
{
	ifindex_t ifindex = EVENT_VAL(event);
	struct bgp *bgp = EVENT_ARG(event);
	struct interface *ifp = if_lookup_by_index(ifindex, bgp->vrf_id);

	if (!ifp)
		return;

	if (BGP_DEBUG(nht, NHT))
		zlog_debug("Handle NHT initial update for Intf %s(%d) status %s", ifp->name,
			   ifp->ifindex, if_is_operative(ifp) ? "up" : "down");

	/* up as the interface events have it: operative, not IFF_UP alone */
	if (if_is_operative(ifp))
		bgp_nht_ifp_up(ifp);
	else
		bgp_nht_ifp_down(ifp);
}

/* The question of the entry, false when it has none. Not for an entry of a view. */
static bool bgp_nht_entry_question(const struct bgp_nexthop_cache *bnc, struct bgp_nht_question *q)
{
	struct bgp_nht_entry_facts facts = {
		.scoped = bnc->ifindex_ipv6_ll != 0,
		.unspecified = bnc_is_unspecified_nexthop(bnc),
		.import = CHECK_FLAG(bnc->flags, BGP_STATIC_ROUTE),
		.connected = CHECK_FLAG(bnc->flags, BGP_NEXTHOP_CONNECTED),
		.exact = CHECK_FLAG(bnc->flags, BGP_STATIC_ROUTE_EXACT_MATCH),
	};

	return bgp_nht_question(&facts, &bnc->prefix, q);
}

static bool bgp_nht_question_same(const struct bgp_nht_question *a,
				  const struct bgp_nht_question *b)
{
	return prefix_same(&a->prefix, &b->prefix) && a->connected == b->connected &&
	       a->resolve_via_default == b->resolve_via_default;
}

/*
 * Give zebra's answer nhr to the question answered to the entry, NULL for
 * none. True when the entry takes it: the entry asks this question now, and
 * the answer's color is one it follows.
 */
static bool bgp_nht_entry_answer(struct bgp_nexthop_cache *bnc,
				 const struct bgp_nht_question *answered, struct zapi_route *nhr,
				 const struct zapi_nht_answer *answer)
{
	struct bgp_nht_question q;
	struct bgp_nht_taker taker = {};

	if (!bnc)
		return false;

	taker.same_question = bgp_nht_entry_question(bnc, &q) &&
			      bgp_nht_question_same(&q, answered);
	taker.import = CHECK_FLAG(bnc->flags, BGP_STATIC_ROUTE);
	taker.gateway = bnc->is_evpn_gwip_nexthop;
	taker.color = bnc->srte_color;
	if (!bgp_nht_answer_takes(&taker, nhr->srte_color))
		return false;

	bgp_process_nexthop_update(bnc, nhr, answer, taker.import);
	return true;
}

void bgp_nexthop_update(struct vrf *vrf, struct prefix *match, struct zapi_route *nhr,
			const struct zapi_nht_answer *answer)
{
	struct bgp_nht_question answered = {
		.connected = CHECK_FLAG(answer->flags, ZAPI_NHT_CONNECTED),
		.resolve_via_default = CHECK_FLAG(answer->flags, ZAPI_NHT_RESOLVE_VIA_DEFAULT),
	};
	struct bgp_nexthop_cache_head *tree = NULL;
	struct bgp_nexthop_cache *bnc;
	struct bgp *bgp;
	afi_t afi;
	bool taken;

	/* an answer made for an association that has ended */
	if (!bgp_nht_answer_check(answer->id, bgp_zebra_assoc_living(answer->id))) {
		if (BGP_DEBUG(nht, NHT))
			zlog_debug("%s: answer for %pFX in VRF %u under the ended id %" PRIu64
				   " discarded",
				   __func__, match, vrf->vrf_id, answer->id);
		return;
	}

	if (!vrf->info) {
		flog_err(EC_BGP_NH_UPD,
			 "parse nexthop update: instance not found for vrf_id %u",
			 vrf->vrf_id);
		return;
	}

	bgp = (struct bgp *)vrf->info;
	afi = family2afi(match->family);
	prefix_copy(&answered.prefix, match);
	apply_mask(&answered.prefix);
	tree = &bgp->nexthop_cache_table[afi];

	/*
	 * the address may be tracked as a next hop and as a gateway IP. The
	 * second entry is looked up after the first one's paths are evaluated:
	 * that can end it.
	 */
	taken = bgp_nht_entry_answer(bnc_find_need(tree, match, nhr->srte_color, 0, false,
						   !nhr->srte_color && answered.connected),
				     &answered, nhr, answer);
	if (bgp_nht_entry_answer(bnc_find(tree, match, nhr->srte_color, 0, true), &answered, nhr,
				 answer))
		taken = true;

	tree = &bgp->import_check_table[afi];
	if (bgp_nht_entry_answer(bnc_find(tree, match, nhr->srte_color, 0, false), &answered, nhr,
				 answer))
		taken = true;

	/*
	 * HACK: if any BGP route is dependant on an SR-policy that doesn't
	 * exist, zebra will never send NH updates relative to that policy. In
	 * that case, whenever we receive an update about a colorless NH, update
	 * the corresponding colorful NHs that share the same endpoint but that
	 * are inactive. This ugly hack should work around the problem at the
	 * cost of a performance pernalty. Long term, what should be done is to
	 * make zebra's RNH subsystem aware of SR-TE colors (like bgpd is),
	 * which should provide a better infrastructure to solve this issue in
	 * a more efficient and elegant way.
	 *
	 * The walk below is only useful when colored entries exist. The
	 * cache tree is keyed by (srte_color, kind, ifindex, need, prefix), so colored
	 * entries always sort at the end of the tree: if the last entry is
	 * colorless, there is no colored entry at all and the walk can be
	 * skipped. Without this check, every colorless NH update walks the
	 * whole table for nothing, which makes convergence O(N^2) in the
	 * number of tracked nexthops for deployments not using SR-TE.
	 */
	tree = &bgp->nexthop_cache_table[afi];
	bnc = nhr->srte_color == 0 ? bgp_nexthop_cache_last(tree) : NULL;
	if (bnc && bnc->srte_color != 0) {
		frr_each (bgp_nexthop_cache, tree, bnc) {
			if (bnc->srte_color == 0 || !prefix_same(match, &bnc->prefix))
				continue;
			if (bgp_nht_entry_answer(bnc, &answered, nhr, answer))
				taken = true;
		}
	}

	if (!taken && BGP_DEBUG(nht, NHT))
		zlog_debug("%s: answer for %pFX(%u)(%s)%s%s: no entry asks for it", __func__,
			   match, nhr->srte_color, bgp->name_pretty,
			   answered.connected ? " connected" : "",
			   answered.resolve_via_default ? " via default" : "");
}

/*
 * Cleanup nexthop registration and status information for BGP nexthops
 * pertaining to this VRF. This is invoked upon VRF deletion.
 */
void bgp_cleanup_nexthops(struct bgp *bgp)
{
	bgp_nht_registrations_lost(bgp);

	for (afi_t afi = AFI_IP; afi < AFI_MAX; afi++) {
		struct bgp_nexthop_cache *bnc;

		frr_each (bgp_nexthop_cache, &bgp->nexthop_cache_table[afi], bnc)
			bgp_nht_entry_answer_ended(bnc);
	}
}

void bgp_nht_registrations_lost(struct bgp *bgp)
{
	/* the next hops of a view are marked registered, never sent */
	if (bgp->inst_type == BGP_INSTANCE_TYPE_VIEW)
		return;

	for (afi_t afi = AFI_IP; afi < AFI_MAX; afi++) {
		struct bgp_nexthop_cache *bnc;

		frr_each (bgp_nexthop_cache, &bgp->nexthop_cache_table[afi], bnc)
			UNSET_FLAG(bnc->flags, BGP_NEXTHOP_REGISTERED);
		frr_each (bgp_nexthop_cache, &bgp->import_check_table[afi], bnc)
			UNSET_FLAG(bnc->flags, BGP_NEXTHOP_REGISTERED);
	}
}

/**
 * make_prefix - make a prefix structure from the path (essentially
 * path's node.
 */
/* Whether an SRv6 SID belongs to a local SRv6 locator */
static bool bgp_nht_srv6_sid_is_local(struct bgp *bgp, int afi, const struct in6_addr *sid)
{
	struct prefix_ipv6 sid_prefix = {
		.family = AF_INET6,
		.prefixlen = IPV6_MAX_BITLEN,
		.prefix = *sid,
	};

	if (bgp->vpn_policy[afi].tovpn_sid_locator && bgp->vpn_policy[afi].tovpn_sid)
		return prefix_match(&bgp->vpn_policy[afi].tovpn_sid_locator->prefix, &sid_prefix);
	if (bgp->tovpn_sid_locator && bgp->tovpn_sid)
		return prefix_match(&bgp->tovpn_sid_locator->prefix, &sid_prefix);
	if (bgp->srv6_unicast[afi].sid_locator && bgp->srv6_unicast[afi].sid)
		return prefix_match(&bgp->srv6_unicast[afi].sid_locator->prefix, &sid_prefix);

	return false;
}

/*
 * The next hop of attr, of the family afi, for a prefix of the address family
 * family. An IPv4 address in its mapped form is given as IPv4. Of two IPv6
 * addresses it is the one that packets go to.
 */
static void bgp_attr_next_hop(const struct attr *attr, afi_t afi, uint8_t family,
			      struct prefix *hop)
{
	memset(hop, 0, sizeof(*hop));
	if (afi == AFI_IP) {
		hop->family = AF_INET;
		hop->prefixlen = IPV4_MAX_BITLEN;
		if (IS_MAPPED_IPV6(&attr->mp_nexthop_global))
			ipv4_mapped_ipv6_to_ipv4(&attr->mp_nexthop_global, &hop->u.prefix4);
		else
			hop->u.prefix4 = family == AF_EVPN ? attr->mp_nexthop_global_in
							   : attr->nexthop;
		return;
	}
	hop->family = AF_INET6;
	hop->prefixlen = IPV6_MAX_BITLEN;
	hop->u.prefix6 = attr->mp_nexthop_global;
	/*
	 * ::(LL) and LL(LL) have the link-local address alone, and of GA(LL) a
	 * route-map can choose the global one
	 */
	if (attr->mp_nexthop_len == BGP_ATTR_NHLEN_IPV6_GLOBAL_AND_LL &&
	    (IN6_IS_ADDR_UNSPECIFIED(&attr->mp_nexthop_global) ||
	     IN6_IS_ADDR_LINKLOCAL(&attr->mp_nexthop_global) ||
	     !CHECK_FLAG(attr->nh_flags, BGP_ATTR_NH_MP_PREFER_GLOBAL)))
		hop->u.prefix6 = attr->mp_nexthop_local;
}

static bool make_prefix(int afi, struct bgp_path_info *pi, struct prefix *p,
			struct bgp *bgp_nexthop, struct bgp_path_info *source_pi)
{

	int is_bgp_static = ((pi->type == ZEBRA_ROUTE_BGP)
			     && (pi->sub_type == BGP_ROUTE_STATIC))
				    ? 1
				    : 0;
	struct bgp_dest *net = pi->net;
	const struct prefix *p_orig = bgp_dest_get_prefix(net);
	struct peer *peer;
	struct attr *attr;

	if (source_pi) {
		attr = source_pi->attr;
		peer = source_pi->peer;
	} else {
		peer = pi->peer;
		attr = pi->attr;
	}

	if (p_orig->family == AF_FLOWSPEC) {
		if (!peer)
			return false;
		return bgp_flowspec_get_first_nh(peer->bgp, pi, p, afi);
	}
	memset(p, 0, sizeof(struct prefix));
	switch (afi) {
	case AFI_IP:
		p->family = AF_INET;
		if (is_bgp_static) {
			p->u.prefix4 = p_orig->u.prefix4;
			p->prefixlen = p_orig->prefixlen;
		} else
			bgp_attr_next_hop(attr, afi, p_orig->family, p);
		break;
	case AFI_IP6: {
		struct bgp_attr_srv6_service *srv6_l2service =
			p_orig->family == AF_EVPN ? bgp_attr_get_srv6_l2service(pi->attr) : NULL;
		struct bgp_attr_srv6_service *srv6_l3service =
			bgp_attr_get_srv6_l3service(pi->attr);

		if (srv6_l2service &&
		    bgp_nht_srv6_sid_is_local(bgp_nexthop, afi, &srv6_l2service->sid))
			srv6_l2service = NULL;
		if (srv6_l3service &&
		    bgp_nht_srv6_sid_is_local(bgp_nexthop, afi, &srv6_l3service->sid))
			srv6_l3service = NULL;

		p->family = AF_INET6;
		if (srv6_l2service) {
			p->prefixlen = IPV6_MAX_BITLEN;
			bgp_path_info_srv6_sid_transposed(p_orig, pi, srv6_l2service,
							  BGP_PREFIX_SID_SRV6_L2_SERVICE,
							  SAFI_EVPN, &p->u.prefix6);
		} else if (srv6_l3service) {
			p->prefixlen = IPV6_MAX_BITLEN;
			if (srv6_l3service->transposition_len != 0 && BGP_PATH_INFO_NUM_LABELS(pi)) {
				IPV6_ADDR_COPY(&p->u.prefix6, &srv6_l3service->sid);
				transpose_sid(&p->u.prefix6,
					      decode_label(&pi->extra->labels->label[0]),
					      srv6_l3service->transposition_offset,
					      srv6_l3service->transposition_len,
					      BGP_PREFIX_SID_SRV6_MAX_FUNCTION_LENGTH_FOR_LABEL);
			} else
				IPV6_ADDR_COPY(&(p->u.prefix6), &(srv6_l3service->sid));
		} else if (is_bgp_static) {
			p->u.prefix6 = p_orig->u.prefix6;
			p->prefixlen = p_orig->prefixlen;
		} else if (attr) {
			bgp_attr_next_hop(attr, afi, p_orig->family, p);
			/* a link-local address in the global field takes the capability */
			if (attr->mp_nexthop_len == BGP_ATTR_NHLEN_IPV6_GLOBAL &&
			    IN6_IS_ADDR_LINKLOCAL(&attr->mp_nexthop_global)) {
				if (PEER_HAS_LINK_LOCAL_CAPABILITY(peer))
					return false;
				zlog_warn("%s: received IPv6 global next-hop as Link-Local, but no capability exchanged",
					  __func__);
			}
		}
		break;
	}
	default:
		if (BGP_DEBUG(nht, NHT)) {
			zlog_debug(
				"%s: Attempting to make prefix with unknown AFI %d (not %d or %d)",
				__func__, afi, AFI_IP, AFI_IP6);
		}
		break;
	}
	return true;
}

/* What path was copied from between a VRF and the VPN, NULL for a path that is no such copy */
static const struct bgp_path_info *bgp_path_leaked_from(const struct bgp_path_info *path)
{
	const struct bgp_path_info_extra_vrfleak *leak = path->extra ? path->extra->vrfleak : NULL;

	if (!leak ||
	    (leak->link.kind != BGP_COPY_VPN_EXPORT && leak->link.kind != BGP_COPY_VRF_IMPORT))
		return NULL;
	return leak->parent;
}

/*
 * The first source of path: the route of the VRF that was exported, or the one
 * that a VPN neighbor sent, path itself for no copy. An EVPN route behind the
 * one of the VRF is not asked for: the VRF's own path says how it forwards.
 */
static const struct bgp_path_info *bgp_path_first_source(const struct bgp_path_info *path)
{
	const struct bgp_path_info *from;

	while ((from = bgp_path_leaked_from(path)))
		path = from;
	return path;
}

static enum bgp_path_entry_says bgp_path_entry_says(const struct bgp_path_info *path)
{
	const struct bgp_nexthop_cache *bnc = path->nexthop;

	if (!bnc)
		return BGP_PATH_ENTRY_NOTHING;
	if (CHECK_FLAG(bnc->flags, BGP_STATIC_ROUTE))
		return BGP_PATH_ENTRY_PREFIX;
	if (bnc->prefix.family == AF_INET6 && bgp_nht_copy_has_sid(path, bnc->bgp, AFI_IP6))
		return BGP_PATH_ENTRY_SID;
	return BGP_PATH_ENTRY_NEXT_HOP;
}

/* The next hop of source, which is on the entry or has it in its attribute alone */
static void bgp_path_way_to_next_hop(const struct bgp_path_info *source, struct bgp_path_way *way)
{
	const struct attr *attr = source->attr;
	const uint8_t family = bgp_dest_get_prefix(source->net)->family;
	const struct in6_addr *hop = &way->address.u.prefix6;

	if (attr->mp_nexthop_len == BGP_ATTR_NHLEN_IPV6_GLOBAL_AND_LL &&
	    !IN6_IS_ADDR_LINKLOCAL(&attr->mp_nexthop_global))
		way->global = attr->mp_nexthop_global;
	if (bgp_path_entry_has_hop(bgp_path_entry_says(source))) {
		way->address = source->nexthop->prefix;
		way->link = source->nexthop->ifindex_ipv6_ll;
		return;
	}
	bgp_attr_next_hop(attr, bgp_nht_attr_afi(attr), family, &way->address);
	if (way->address.family != AF_INET6 || !IN6_IS_ADDR_LINKLOCAL(hop))
		return;
	way->link = bgp_nht_peer_link(source->peer, hop);
	if (!way->link)
		way->link = attr->mp_nexthop_len == BGP_ATTR_NHLEN_IPV6_GLOBAL_AND_LL
				    ? attr->nh_lla_ifindex
				    : attr->nh_ifindex;
}

bool bgp_path_way_has_address(const struct bgp_path_way *way)
{
	return way->address.family == AF_INET
		       ? way->address.u.prefix4.s_addr != INADDR_ANY
		       : way->address.family == AF_INET6 &&
				 !IN6_IS_ADDR_UNSPECIFIED(&way->address.u.prefix6);
}

struct bgp_path_way bgp_path_way(const struct bgp_path_info *path)
{
	const struct bgp_path_info *source = bgp_path_first_source(path);
	const enum bgp_path_nht_source is = bgp_path_nht_source_of(source);
	const enum bgp_path_nht_kind kind = bgp_path_nht_kind_of(source);
	const struct bgp_table *table = bgp_dest_table(source->net);
	struct bgp_evpn_gateway gateway;
	struct bgp_path_way way = { .instance = table->bgp };
	struct bgp_path_hop_facts facts = {
		.leaked = source != path,
		.gateway = bgp_path_evpn_gateway(path, &gateway),
		.local = table->safi != SAFI_MPLS_VPN,
		.evpn = kind == BGP_PNHT_EVPN_IMPORT,
		.by_evpn = bgp_path_forwards_by_evpn(path),
	};

	if (facts.gateway) {
		way.kind = bgp_path_hop(&facts);
		way.instance = gateway.tenant;
		way.address.family = IS_IPADDR_V6(gateway.address) ? AF_INET6 : AF_INET;
		if (way.address.family == AF_INET6) {
			way.address.prefixlen = IPV6_MAX_BITLEN;
			way.address.u.prefix6 = gateway.address->ipaddr_v6;
		} else {
			way.address.prefixlen = IPV4_MAX_BITLEN;
			way.address.u.prefix4 = gateway.address->ipaddr_v4;
		}
		return way;
	}
	if (facts.leaked)
		way.instance = path->extra->vrfleak->bgp_orig;
	else if (table->safi == SAFI_EVPN)
		way.instance = evpn_path_underlay_vrf(source);

	/* what a network and an aggregate say of a next hop is for others */
	if (is != BGP_PNHT_SOURCE_NETWORK && is != BGP_PNHT_SOURCE_AGGREGATE)
		bgp_path_way_to_next_hop(source, &way);
	facts.no_next_hop = !bgp_path_way_has_address(&way);
	/* the instance that exported it: the default one has no device to look again */
	facts.accept_own = is == BGP_PNHT_SOURCE_ACCEPTED_OWN &&
			   way.instance->vrf_id != VRF_DEFAULT;
	way.kind = bgp_path_hop(&facts);
	if (way.kind == BGP_PATH_HOP_DEVICE) {
		const struct interface *device =
			way.instance->vrf_id == VRF_DEFAULT
				? NULL
				: if_get_vrf_loopback(way.instance->vrf_id);

		memset(&way.address, 0, sizeof(way.address));
		way.link = device ? device->ifindex : source->attr->nh_ifindex;
	}
	return way;
}

/* Put one register or unregister on the wire */
static enum bgp_zebra_assoc_result bgp_nht_wire_send(const struct bgp_zebra_assoc_msg *msg,
						     void *arg)
{
	switch (zclient_send_rnh_id(bgp_zclient, msg->command, &msg->prefix, SAFI_UNICAST,
				    msg->connected, msg->resolve_via_default, msg->vrf_id,
				    msg->id)) {
	case ZCLIENT_SEND_SUCCESS:
		return BGP_ZA_OK;
	case ZCLIENT_SEND_BUFFERED:
		return BGP_ZA_BUFFERED;
	case ZCLIENT_SEND_FAILURE:
		break;
	}
	return BGP_ZA_FAILED;
}

static struct bgp_zebra_assoc_ctx bgp_nht_assoc_ctx(struct bgp *bgp)
{
	struct bgp_zebra_assoc_ctx ctx = {};
	struct vrf *vrf;

	ctx.connected = bgp_zclient && bgp_zclient->sock >= 0;
	ctx.known = IS_BGP_INST_KNOWN_TO_ZEBRA(bgp);
	if (bgp->zassoc.state == BGP_ZEBRA_ASSOC_LIVING) {
		vrf = vrf_lookup_by_id(bgp->zassoc.vrf_id);
		ctx.named = vrf && vrf->info == bgp;
		ctx.same_record = bgp->zassoc.vrf_id == bgp->vrf_id &&
				  bgp->zassoc.conn == (uint32_t)bgp_zebra_num_connects();
	}
	return ctx;
}

/*
 * The one sender of bgpd's next-hop registers and unregisters, both for a
 * request that is held: BGP_ZA_REGISTER sends its register, BGP_ZA_RELEASE
 * takes one holder and sends its unregister with the last one, which ends
 * the request. The message has the request's question, the living id and the
 * recorded VRF id. Without a living association nothing is sent
 * (BGP_ZA_NOT_SENT).
 */
static enum bgp_zebra_assoc_result bgp_nht_zebra_send(struct bgp *bgp,
						      const struct bgp_nht_request *request,
						      enum bgp_zebra_assoc_event ev)
{
	/* the commit of a release can free the request */
	const struct bgp_nht_question q = request->question;
	struct bgp_zebra_assoc_ctx ctx = bgp_nht_assoc_ctx(bgp);
	enum bgp_zebra_assoc_result result = BGP_ZA_NOT_SENT;
	enum bgp_zebra_assoc_decision decision;
	struct bgp_zebra_assoc_msg msg;

	decision = bgp_zebra_assoc_decide_question(&bgp->zassoc, ev, &q, &ctx);
	if (decision == BGP_ZA_SEND) {
		bgp_zebra_assoc_msg_question(&bgp->zassoc, ev, &q, &msg);
		result = bgp_nht_wire_send(&msg, NULL);
		if (BGP_DEBUG(zebra, ZEBRA))
			zlog_debug("%s: %s %pFX%s%s (vrf %s)%s", __func__,
				   zserv_command_string(msg.command), &msg.prefix,
				   msg.connected ? " connected" : "",
				   msg.resolve_via_default ? " via default" : "", bgp->name_pretty,
				   result == BGP_ZA_FAILED ? " failed" : "");
		if (result == BGP_ZA_FAILED)
			flog_warn(EC_BGP_ZEBRA_SEND, "%s: zclient_send_message() failed", __func__);
	} else if (decision == BGP_ZA_REFUSE && BGP_DEBUG(zebra, ZEBRA))
		zlog_debug("%s: %pFX of %s not sent, no living association", __func__, &q.prefix,
			   bgp->name_pretty);

	bgp_zebra_assoc_commit_question(&bgp->zassoc, ev, &q, &ctx, result, VRF_UNKNOWN, 0);
	return result;
}

/* One entry more holds the request of the question q. Nothing is sent. */
static struct bgp_nht_request *bgp_nht_request_hold(struct bgp *bgp,
						    const struct bgp_nht_question *q)
{
	struct bgp_zebra_assoc_ctx ctx = bgp_nht_assoc_ctx(bgp);

	return bgp_zebra_assoc_commit_question(&bgp->zassoc, BGP_ZA_HOLD, q, &ctx, BGP_ZA_NOT_SENT,
					       VRF_UNKNOWN, 0);
}

void bgp_nht_assoc_open(struct bgp *bgp)
{
	struct bgp_zebra_assoc_ctx ctx = bgp_nht_assoc_ctx(bgp);

	bgp_zebra_assoc_commit_question(&bgp->zassoc, BGP_ZA_OPEN, NULL, &ctx, BGP_ZA_NOT_SENT,
					bgp->vrf_id, (uint32_t)bgp_zebra_num_connects());
	if (BGP_DEBUG(nht, NHT) && bgp->zassoc.state == BGP_ZEBRA_ASSOC_LIVING)
		zlog_debug("%s: %s registers under id %" PRIu64 " in VRF %u", __func__,
			   bgp->name_pretty, bgp->zassoc.id, bgp->zassoc.vrf_id);
}

void bgp_nht_assoc_end(struct bgp *bgp, enum bgp_zebra_assoc_event ev)
{
	struct bgp_zebra_assoc_ctx ctx = bgp_nht_assoc_ctx(bgp);

	if (BGP_DEBUG(nht, NHT) && bgp->zassoc.state == BGP_ZEBRA_ASSOC_LIVING)
		zlog_debug("%s: %s ends id %" PRIu64 ", %zu registrations%s", __func__,
			   bgp->name_pretty, bgp->zassoc.id,
			   bgp_zebra_assoc_sent_size(&bgp->zassoc),
			   ctx.named ? "" : " left, the VRF id names another instance");
	bgp_zebra_assoc_cancel(&bgp->zassoc, ev, &ctx, bgp_nht_wire_send, NULL);
}

void bgp_nht_assoc_conn(struct bgp *bgp, enum bgp_zebra_assoc_event ev)
{
	struct bgp_zebra_assoc_ctx ctx = bgp_nht_assoc_ctx(bgp);

	bgp_zebra_assoc_commit_question(&bgp->zassoc, ev, NULL, &ctx, BGP_ZA_NOT_SENT, VRF_UNKNOWN,
					0);
}

uint64_t bgp_nht_registration_id(const struct bgp_nexthop_cache *bnc)
{
	return bnc->request && bnc->request->sent ? bnc->bgp->zassoc.id : 0;
}

/*
 * The entry asks for its next hop, unless it is marked as registered: it
 * takes the request of its question, sends a register of its own and leaves
 * the request it held before. zebra answers every register, that is how the
 * entry learns the state of a request that others hold already.
 */
static void bgp_nht_entry_ask(struct bgp_nexthop_cache *bnc)
{
	struct bgp_nht_request *held = bnc->request;
	enum bgp_zebra_assoc_result result = BGP_ZA_NOT_SENT;
	enum bgp_nht_holds holds;
	struct bgp_nht_question q;
	struct bgp_nht_ask ask;
	bool has_question;

	has_question = bgp_nht_entry_question(bnc, &q);
	if (!held)
		holds = BGP_NHT_HOLDS_NOTHING;
	else if (has_question && bgp_nht_question_same(&held->question, &q))
		holds = BGP_NHT_HOLDS_ITS_QUESTION;
	else
		holds = BGP_NHT_HOLDS_ANOTHER;

	ask = bgp_nht_ask_step(holds, has_question, bnc->ifindex_ipv6_ll != 0,
			       CHECK_FLAG(bnc->flags, BGP_NEXTHOP_REGISTERED));
	assert(!ask.error);

	if (ask.hold)
		bnc->request = bgp_nht_request_hold(bnc->bgp, &q);
	else if (ask.release)
		bnc->request = NULL;
	if (ask.send_register)
		result = bgp_nht_zebra_send(bnc->bgp, bnc->request, BGP_ZA_REGISTER);
	if (ask.release)
		bgp_nht_zebra_send(bnc->bgp, held, BGP_ZA_RELEASE);
	/* the interface events come after this, its state now is the first answer */
	if (ask.track_here)
		event_add_event(bm->master, bgp_nht_ifp_initial, bnc->bgp, bnc->ifindex_ipv6_ll,
				NULL);

	COND_FLAG(bnc->flags, BGP_NEXTHOP_REGISTERED, bgp_nht_ask_marks(&ask, result));
}

void bgp_nht_entry_release(struct bgp_nexthop_cache *bnc)
{
	struct bgp_nht_request *held = bnc->request;

	if (!held)
		return;

	bnc->request = NULL;
	bgp_nht_zebra_send(bnc->bgp, held, BGP_ZA_RELEASE);
}

/*
 * A graceful restart kept the path, and its neighbor has not sent it again.
 * This is said by the path: the session can be back, which ends the restart for
 * the session (PEER_STATUS_NSF_WAIT), while this path still waits.
 */
static bool bgp_path_kept_by_restart(const struct bgp_path_info *path)
{
	return CHECK_FLAG(path->flags, BGP_PATH_STALE) &&
	       CHECK_FLAG(path->flags, BGP_PATH_RESTART_KEPT);
}

/* The session of the path's neighbor is gone, and no restart keeps the path: the clearing takes it */
static bool bgp_path_session_over(const struct bgp_path_info *path)
{
	const struct bgp_table *table = bgp_dest_table(path->net);

	return !peer_established(path->peer->connection) &&
	       !bgp_peer_restart_keeps(path->peer, table->afi, table->safi);
}

/*
 * Handle a GR-helper-context stale path whose tracked nexthop has just
 * become unreachable.
 *
 * RFC 4724 §4.2 allows the receiving speaker to delete stale routes from
 * a restarting peer once it determines the peer's forwarding state is no
 * longer viable.  A nexthop going unreachable is such a determination:
 * the link went down, so the peer's forwarding state was not preserved.
 *
 * BGP_PATH_STALE is also set during RFC 7313 Enhanced Route Refresh, so
 * we additionally gate on the GR-specific mark
 * (BGP_PATH_RESTART_KEPT) to apply this only in the GR helper context.
 *
 * SAFI_UNREACH has no forwarding state.  Per
 * draft-tantsura-idr-unreachability-safi GR semantics, stale routes
 * MUST NOT be withdrawn here; they are retained until EoR is received
 * or the peer's Restart Time expires.
 *
 * The caller found out that a restart kept the path
 * (bgp_path_kept_by_restart()), and does nothing else with it.
 */
static void bgp_nht_kept_path_end(struct bgp_path_info *path)
{
	struct bgp_dest *dest = path->net;
	const struct prefix *p = bgp_dest_get_prefix(dest);
	afi_t afi = family2afi(p->family);
	safi_t safi = bgp_dest_table(dest)->safi;

	if (safi == SAFI_UNREACH) {
		if (BGP_DEBUG(graceful_restart, GRACEFUL_RESTART))
			zlog_debug("%pBP NH unreachable.  Retaining stale path for %pFX in %s",
				   path->peer, p, get_afi_safi_str(afi, safi, false));
		return;
	}

	if (bgp_debug_neighbor_events(path->peer))
		zlog_debug("%pBP NH unreachable and path stale (GR helper), deleting %pFX",
			   path->peer, p);
	bgp_received_path_end(path);
}

/*
 * The packets of path would go to no address of another router. Only where the
 * next hop is one: a network has the entry of its prefix, the VPN's own path of
 * a neighbor is judged where it is imported.
 */
static bool bgp_path_way_martian(const struct bgp_path_info *path, safi_t safi)
{
	const struct bgp_path_way way = bgp_path_way(path);

	if (way.instance->allow_martian || way.address.family == AF_UNSPEC ||
	    (safi != SAFI_UNICAST && safi != SAFI_MULTICAST && safi != SAFI_EVPN))
		return false;
	return bgp_nexthop_is_martian(way.instance, &way.address, safi == SAFI_EVPN);
}

/*
 * Whether path is valid through its entry bnc for all who ask: by the rule of
 * the entry, by the check for addresses of this router, and by what a leaked
 * copy forwards through, of which the next hop says nothing.
 */
static bool bgp_path_nht_usable(struct bgp_nexthop_cache *bnc, struct bgp_path_info *path)
{
	struct bgp_dest *dest = path->net;
	const struct bgp_table *table = bgp_dest_table(dest);

	/* what a gateway is, an address of this router too, zebra says */
	if (!bnc->gateway && bgp_path_nexthop_plain(path, table->safi) &&
	    bgp_path_way_martian(path, table->safi)) {
		if (BGP_DEBUG(nht, NHT)) {
			struct bgp_debug_vrf dv = bgp_dest_debug_vrf(dest);

			zlog_debug("%s: prefix (%s:%u:%u)%pBD (vrf %s), ignoring path due to martian or self-next-hop",
				   __func__, dv.name, dv.id, dv.table_id, dest, table->bgp->name);
		}
		return false;
	}
	return bgp_path_nexthop_valid(bnc, path, table->safi) && vpn_leak_copy_forwards(path);
}

/*
 * The path starts or stops being valid by what is known of its next hop: for
 * its imports, its export to the VPN and who listens. The caller selects.
 */
static void bgp_path_nht_publish(struct bgp_path_info *path, bool valid)
{
	const struct bgp_table *table = bgp_dest_table(path->net);

	if (valid)
		bgp_path_info_set_flag(path->net, path, BGP_PATH_VALID);
	else
		bgp_path_info_unset_flag(path->net, path, BGP_PATH_VALID);

	if (table->safi == SAFI_EVPN)
		bgp_evpn_import_pass(path, EVPN_IMPORT_UPDATE, evpn_import_everywhere);
	if (table->safi == SAFI_UNICAST && table->bgp->inst_type != BGP_INSTANCE_TYPE_VIEW) {
		if (valid)
			vpn_leak_from_vrf_update(bgp_get_default(), table->bgp, path);
		else
			vpn_leak_from_vrf_withdraw(bgp_get_default(), table->bgp, path);
	}
	hook_call(bgp_nht_path_update, table->bgp, path, valid);
}

bool bgp_path_nht_listed(const struct bgp_path_info *path)
{
	return path->nh_thread.le_prev != NULL;
}

/* The address of the entry is the prefix of path itself */
static bool bgp_path_is_own_next_hop(const struct bgp_path_info *path,
				     const struct bgp_nexthop_cache *bnc)
{
	return path->net && prefix_same(bgp_dest_get_prefix(path->net), &bnc->prefix);
}

/* The routes by which the election of a forwarder knows another node (bgp_evpn_df.c) */
static bool bgp_path_is_of_election(const struct bgp_path_info *path)
{
	const struct prefix *p = path->net ? bgp_dest_get_prefix(path->net) : NULL;

	return p && p->family == AF_EVPN &&
	       (p->u.prefix_evpn.route_type == BGP_EVPN_ES_ROUTE ||
		p->u.prefix_evpn.route_type == BGP_EVPN_AD_ROUTE);
}

/* A path is asked again for the inputs that it reads, a bit each */
struct bgp_nht_reader {
	struct bgp_path_info *path;
	unsigned int inputs;
};

struct bgp_nht_readers {
	struct bgp_nht_reader *readers;
	unsigned int count, room;
};

DEFINE_MTYPE_STATIC(BGPD, BGP_NHT_READERS, "BGP paths that are asked again");

/* What changed for path, by the neighbor of its first source and the instances of both */
static unsigned int bgp_nht_path_inputs(const struct bgp *bgp, struct bgp_path_info *path)
{
	const struct peer *sender = bgp_get_imported_bpi_ultimate(path)->peer;
	const unsigned int check = 1U << BGP_NHT_INPUT_IMPORT_CHECK;
	unsigned int inputs = 0;

	if (sender->bgp == bgp)
		inputs |= sender->nht_inputs | (bgp->nht_inputs & ~check);
	if (bgp_dest_table(path->net)->bgp == bgp)
		inputs |= bgp->nht_inputs & check;
	return inputs;
}

/* path is in the sets, and is taken where one of them has a changed input of it */
static void bgp_nht_reader_take(struct bgp_nht_readers *found, const struct bgp *bgp,
				struct bgp_path_info *path, unsigned int sets)
{
	unsigned int inputs = bgp_nht_path_inputs(bgp, path);

	if (!(bgp_nht_input_readers(inputs) & sets))
		return;
	if (found->count == found->room) {
		found->room = found->room ? 2 * found->room : 64;
		found->readers = XREALLOC(MTYPE_BGP_NHT_READERS, found->readers,
					  found->room * sizeof(*found->readers));
	}
	bgp_dest_lock_node(path->net);
	found->readers[found->count++] = (struct bgp_nht_reader){ .path = bgp_path_info_lock(path),
								  .inputs = inputs };
}

/* The paths on the entries of the instance at, in the sets that bgp's inputs have readers in */
static void bgp_nht_entries_take(struct bgp_nht_readers *found, const struct bgp *bgp,
				 struct bgp *at, unsigned int sets)
{
	for (afi_t afi = AFI_IP; afi < AFI_MAX; afi++) {
		struct bgp_nexthop_cache *bnc;

		frr_each (bgp_nexthop_cache, &at->nexthop_cache_table[afi], bnc) {
			struct bgp_path_info *path;
			unsigned int in = 0;

			/* the gateway of an EVPN route depends on nothing of this */
			if (bnc->is_evpn_gwip_nexthop)
				continue;
			/* the neighbor of a path is of the instance that has the entry */
			if (at == bgp)
				in = BGP_NHT_READERS_ENTRIES;
			if (at == bgp && bnc->prefix.family == AF_INET6 &&
			    IN6_IS_ADDR_LINKLOCAL(&bnc->prefix.u.prefix6))
				in |= BGP_NHT_READERS_LINK_LOCAL;
			if (!(in & sets) &&
			    !(bnc->own_prefix_count && (sets & BGP_NHT_READERS_OWN)))
				continue;
			LIST_FOREACH (path, &bnc->paths, nh_thread)
				bgp_nht_reader_take(found, bgp, path,
						    bgp_path_is_own_next_hop(path, bnc)
							    ? in | BGP_NHT_READERS_OWN
							    : in);
		}
	}
}

/* The metric that path reads, BGP_NHT_METRIC_NOT_TOLD while its entry waits for an answer */
static uint32_t bgp_path_nht_metric_told(const struct bgp_path_info *path)
{
	return path->nexthop && !CHECK_FLAG(path->nexthop->flags, BGP_NEXTHOP_ANSWERED)
		       ? BGP_NHT_METRIC_NOT_TOLD
		       : bgp_path_igp_metric(path);
}

/*
 * path is on the entry that its question leads to now, and read the metric told
 * before. The import maps that read it get the one of this entry, at once or
 * with the answer that the entry waits for.
 */
static void bgp_path_nht_import_maps_follow(struct bgp_path_info *path, uint32_t told)
{
	const struct bgp_table *table = bgp_dest_table(path->net);
	const uint32_t metric = bgp_path_nht_metric_told(path);

	if (table->safi != SAFI_MPLS_VPN || CHECK_FLAG(path->flags, BGP_PATH_HISTORY) ||
	    !vpn_leak_path_received(table->bgp, path))
		return;
	if (metric == BGP_NHT_METRIC_NOT_TOLD)
		path->nexthop->metric_told = metric;
	else if (metric != told)
		vpn_leak_path_ask_readers(path, BGP_VPN_MAP_IGP_METRIC);
}

static void bgp_path_nht_compare_now(struct bgp_path_info *path, unsigned int inputs)
{
	const uint32_t metric_told = bgp_path_nht_metric_told(path);
	struct bgp_dest *dest = path->net;
	const struct bgp_table *table = bgp_dest_table(dest);
	struct bgp_path_nht_again_facts facts;
	struct bgp_path_nht_result result;
	struct bgp_nexthop_cache *bnc;

	result = bgp_path_nht_sync(path);
	bgp_path_nht_import_maps_follow(path, metric_told);
	bnc = path->nexthop;
	facts = (struct bgp_path_nht_again_facts){
		.says = result.says,
		.answered = !bnc || bnc->bgp->inst_type == BGP_INSTANCE_TYPE_VIEW ||
			    CHECK_FLAG(bnc->flags, BGP_NEXTHOP_ANSWERED),
		.valid = bnc ? bgp_path_nht_verdict(bnc->bgp->inst_type == BGP_INSTANCE_TYPE_VIEW,
						    bgp_path_nht_usable(bnc, path))
			     : result.valid,
		.was_valid = CHECK_FLAG(path->flags, BGP_PATH_VALID),
		/* one without an entry is installed over the link of its neighbor */
		.moved = result.moved || (!bnc && CHECK_FLAG(inputs, 1U << BGP_NHT_INPUT_LINK)),
		.history = CHECK_FLAG(path->flags, BGP_PATH_HISTORY),
		.kept = bgp_path_kept_by_restart(path),
	};
	facts.valid = facts.valid && bgp_path_encapsulation_accepted(path);

	switch (bgp_path_nht_again(&facts)) {
	case BGP_PNHT_AGAIN_NOTHING:
	case BGP_PNHT_AGAINS:
		return;
	case BGP_PNHT_AGAIN_END:
		bgp_nht_kept_path_end(path);
		return;
	case BGP_PNHT_AGAIN_INVALID:
		bgp_path_nht_publish(path, false);
		break;
	case BGP_PNHT_AGAIN_VALID:
		bgp_path_nht_publish(path, true);
		break;
	case BGP_PNHT_AGAIN_INSTALL:
		bgp_path_info_set_flag(dest, path, BGP_PATH_IGP_CHANGED);
		if (table->safi == SAFI_UNICAST && table->bgp->inst_type != BGP_INSTANCE_TYPE_VIEW)
			vpn_leak_from_vrf_update(bgp_get_default(), table->bgp, path);
		break;
	}
	bgp_process(table->bgp, dest, path, family2afi(bgp_dest_get_prefix(dest)->family),
		    table->safi);
}

/*
 * Compare path once more, because inputs of its question changed, and give a
 * changed verdict to who owns the path: the flag, its copies, the selection,
 * which tells zebra and the neighbors.
 */
static void bgp_path_nht_compare(struct bgp_path_info *path, unsigned int inputs)
{
	if (bgp_dest_table(path->net)->safi != SAFI_EVPN) {
		bgp_path_nht_compare_now(path, inputs);
		return;
	}
	bgp_path_dest_selections_hold();
	bgp_path_nht_compare_now(path, inputs);
	bgp_evpn_waiting_copies_select(path);
	bgp_path_dest_selections_release();
}

static void bgp_path_nht_ask_again(struct bgp_path_info *path, unsigned int inputs)
{
	if (CHECK_FLAG(path->flags, BGP_PATH_REMOVED) || !bgp_path_nht_listed(path))
		return;
	/* the session is gone: its paths go too, but for those that a restart keeps */
	if (bgp_path_nht_kind_of(path) == BGP_PNHT_RECEIVED && bgp_path_session_over(path))
		return;
	bgp_path_nht_compare(path, inputs);
}

void bgp_path_nht_ask_copy(struct bgp_path_info *copy)
{
	if (!CHECK_FLAG(copy->flags, BGP_PATH_REMOVED))
		bgp_path_nht_compare(copy, 0);
}

/* The readers are taken first: to ask one moves it, and can write and move others */
static void bgp_nht_inputs_look(struct event *event)
{
	struct bgp *bgp = EVENT_ARG(event), *at;
	struct bgp_nht_readers found = {};
	unsigned int inputs = bgp->nht_inputs, sets;
	struct bgp_path_info *path;
	struct listnode *node;
	struct peer *peer;

	for (ALL_LIST_ELEMENTS_RO(bgp->peer, node, peer))
		inputs |= peer->nht_inputs;
	sets = bgp_nht_input_readers(inputs);

	bgp_nht_entries_take(&found, bgp, bgp, sets);
	/* a copy with the import check of bgp is on an entry of its source's instance */
	if (sets & BGP_NHT_READERS_OWN)
		for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, at))
			if (at != bgp)
				bgp_nht_entries_take(&found, bgp, at, sets);
	LIST_FOREACH (path, &bgp->nht_by_neighbor, nh_thread)
		bgp_nht_reader_take(&found, bgp, path, BGP_NHT_READERS_BY_NEIGHBOR);
	LIST_FOREACH (path, &bgp->nht_by_check, nh_thread)
		bgp_nht_reader_take(&found, bgp, path, BGP_NHT_READERS_BY_CHECK);

	bgp->nht_inputs = 0;
	for (ALL_LIST_ELEMENTS_RO(bgp->peer, node, peer))
		peer->nht_inputs = 0;

	/* a copy reads the entry of its first source, so it comes after that */
	for (unsigned int copies = 0; copies < 2; copies++)
		for (unsigned int i = 0; i < found.count; i++) {
			path = found.readers[i].path;
			if ((bgp_get_imported_bpi_ultimate(path) != path) == copies)
				bgp_path_nht_ask_again(path, found.readers[i].inputs);
		}

	for (unsigned int i = 0; i < found.count; i++) {
		struct bgp_dest *dest = found.readers[i].path->net;

		bgp_path_info_unlock(found.readers[i].path);
		bgp_dest_unlock_node(dest);
	}
	XFREE(MTYPE_BGP_NHT_READERS, found.readers);
}

void bgp_nht_input_changed(struct bgp *bgp, struct peer *peer, enum bgp_nht_input input)
{
	if (CHECK_FLAG(bgp->flags, BGP_FLAG_DELETE_IN_PROGRESS))
		return;
	/* a group sends nothing: its members are told each */
	if (peer && CHECK_FLAG(peer->sflags, PEER_STATUS_GROUP))
		return;
	if (peer)
		SET_FLAG(peer->nht_inputs, 1U << input);
	else
		SET_FLAG(bgp->nht_inputs, 1U << input);
	event_add_event(bm->master, bgp_nht_inputs_look, bgp, 0, &bgp->t_nht_inputs);
}

/* What evaluate_paths() found out once for all paths of the entry */
struct bgp_nht_walk {
	/* what the answer changed: the ways, the metric */
	bool ways, metric;
	/* an import map reads the metric, asked at the first route that it is for */
	enum { BGP_NHT_MAPS_NOT_ASKED = 0, BGP_NHT_MAPS_NO, BGP_NHT_MAPS_READ } maps;
};

/*
 * The route of the VPN table that carries what a neighbor sent as path, and
 * that VRFs import: path itself, or the copy of an EVPN prefix route, which is
 * on no entry. It reads the metric of path. NULL for any other path.
 */
static struct bgp_path_info *bgp_path_vpn_route(struct bgp_path_info *path)
{
	const struct bgp_table *table = bgp_dest_table(path->net);

	if (table->safi == SAFI_EVPN)
		return evpn_vpn_copy_of(path);
	return table->safi == SAFI_MPLS_VPN && vpn_leak_path_received(table->bgp, path) ? path
											: NULL;
}

/* The metric of route, of the VPN table or NULL, changed, and the map of an import reads it */
static bool bgp_nht_walk_import_maps(struct bgp_nht_walk *walk, const struct bgp_path_info *route)
{
	if (!route)
		return false;
	if (walk->maps == BGP_NHT_MAPS_NOT_ASKED)
		walk->maps = vpn_leak_any_import_reads(BGP_VPN_MAP_IGP_METRIC) ? BGP_NHT_MAPS_READ
									       : BGP_NHT_MAPS_NO;
	return walk->maps == BGP_NHT_MAPS_READ;
}

/* The answer about bnc, for path that is on it: bgp_path_answer() decides, this does it */
static void bgp_path_nht_answered(struct bgp_nexthop_cache *bnc, struct bgp_path_info *path,
				  struct bgp_nht_walk *walk)
{
	struct bgp_dest *dest = path->net;
	const struct bgp_table *table = bgp_dest_table(dest);
	struct bgp_path_answer_facts facts = {
		.gone = CHECK_FLAG(path->flags, BGP_PATH_REMOVED | BGP_PATH_HISTORY),
		/*
		 * The clearing takes the routes of a session that ended, and one of
		 * its neighbor's own address often ends by the same loss. A route
		 * that a restart keeps is none of them: it goes here with its next
		 * hop (RFC 4724, 4.2).
		 */
		.session_over = path->peer->nht_entry == bnc && bgp_path_session_over(path),
	};
	struct bgp_path_info *vpn_route = walk->metric ? bgp_path_vpn_route(path) : NULL;
	unsigned int does;

	if (!facts.gone && !facts.session_over) {
		facts.was_valid = CHECK_FLAG(path->flags, BGP_PATH_VALID);
		facts.valid = bgp_path_nht_usable(bnc, path);
		facts.kept = bgp_path_kept_by_restart(path);
		facts.gateway = bnc->gateway != NULL;
		facts.ways = walk->ways;
		facts.metric = walk->metric;
		facts.color = bgp_path_info_get_srte_color(path) != 0;
		facts.export_reads_metric = walk->metric && bgp_mplsvpn_nh_metric_source(path);
		facts.export_reads_ways = walk->ways && bgp_mplsvpn_nh_label_source_exports(path);
		facts.import_reads_metric = bgp_nht_walk_import_maps(walk, vpn_route);
	}
	does = bgp_path_answer(&facts);

	if (BGP_DEBUG(nht, NHT)) {
		struct bgp_debug_vrf dv = bgp_dest_debug_vrf(dest);
		char rd_buf[RD_ADDRSTRLEN] = "";

		if (bgp_dest_rd(dest))
			prefix_rd2str(bgp_dest_rd(dest), rd_buf, sizeof(rd_buf),
				      bgp_get_asnotation(bnc->bgp));
		zlog_debug("... eval path %d/%d (%s:%u:%u)%pBD%s%s %s flags 0x%x, does 0x%x",
			   table->afi, table->safi, dv.name, dv.id, dv.table_id, dest,
			   rd_buf[0] ? " RD " : "", rd_buf, table->bgp->name_pretty, path->flags,
			   does);
	}

	if (CHECK_FLAG(does, BGP_ANSWER_END)) {
		bgp_nht_kept_path_end(path);
		return;
	}
	if (CHECK_FLAG(does, BGP_ANSWER_MARK))
		bgp_path_info_set_flag(dest, path, BGP_PATH_IGP_CHANGED);
	if (CHECK_FLAG(does, BGP_ANSWER_VERDICT))
		bgp_path_nht_publish(path, facts.valid);
	if (CHECK_FLAG(does, BGP_ANSWER_EXPORT))
		vpn_leak_from_vrf_update(bgp_get_default(), table->bgp, path);
	if (CHECK_FLAG(does, BGP_ANSWER_IMPORT_MAPS))
		vpn_leak_path_ask_readers(vpn_route, BGP_VPN_MAP_IGP_METRIC);
	if (CHECK_FLAG(does, BGP_ANSWER_SELECT))
		bgp_process(table->bgp, dest, path, table->afi, table->safi);
}

void evaluate_paths(struct bgp_nexthop_cache *bnc)
{
	struct bgp_path_info *path;
	struct peer *peer;
	/* a walk can run inside another one over the same entry, and ends its change flags */
	const struct bgp_path_info *in_hand = bnc->in_hand;
	const uint32_t metric = bgp_nht_entry_metric(bnc);
	struct bgp_nht_walk walk = {};

	/* now: an answer that is taken back before the peers are told counts too */
	LIST_FOREACH (peer, &bnc->peers, nht_thread)
		bgp_evpn_lease_session(peer);

	if (BGP_DEBUG(nht, NHT)) {
		char bnc_buf[BNC_FLAG_DUMP_SIZE];
		char chg_buf[BNC_FLAG_DUMP_SIZE];

		zlog_debug(
			"NH update for %pFX(%d)(%u)(%s) - flags %s chgflags %s- evaluate paths",
			&bnc->prefix, bnc->ifindex_ipv6_ll, bnc->srte_color,
			bnc->bgp->name_pretty,
			bgp_nexthop_dump_bnc_flags(bnc, bnc_buf,
						   sizeof(bnc_buf)),
			bgp_nexthop_dump_bnc_change_flags(bnc, chg_buf,
							  sizeof(bnc_buf)));
	}

	/* a next hop that is lost, or back with the metric it had, changes what is read */
	if (metric != bnc->metric_told)
		SET_FLAG(bnc->change_flags, BGP_NEXTHOP_METRIC_CHANGED);
	bnc->metric_told = metric;
	walk.ways = CHECK_FLAG(bnc->change_flags, BGP_NEXTHOP_CHANGED);
	walk.metric = CHECK_FLAG(bnc->change_flags, BGP_NEXTHOP_METRIC_CHANGED);

	/*
	 * The new metric is that of every path of the entry and of its copies from
	 * the answer on, so all are marked before the walk leads to a selection.
	 */
	if (walk.metric) {
		bgp_path_dest_selections_hold();
		LIST_FOREACH (path, &bnc->paths, nh_thread)
			bgp_path_igp_followers_mark(path);
	}

	LIST_FOREACH (path, &(bnc->paths), nh_thread) {
		bnc->in_hand = path;
		bgp_path_nht_answered(bnc, path, &walk);
	}

	/* the copies in tables that select at once, also of the paths left out above */
	if (walk.metric) {
		LIST_FOREACH (path, &bnc->paths, nh_thread) {
			bnc->in_hand = path;
			if (bgp_dest_table(path->net)->safi == SAFI_EVPN)
				bgp_evpn_waiting_copies_select(path);
		}
		bgp_path_dest_selections_release();
	}
	bnc->in_hand = in_hand;

	LIST_FOREACH (peer, &bnc->peers, nht_thread)
		bgp_peer_nht_event(peer, BGP_PEER_NHT_CHANGED);

	if (bnc->election_path_count)
		bgp_evpn_first_routes_hop_look();

	RESET_FLAG(bnc->change_flags);
}

/**
 * path_nh_map - make or break path-to-nexthop association.
 * ARGUMENTS:
 *   path - pointer to the path structure
 *   bnc - pointer to the nexthop structure
 *   make - if set, make the association. if unset, just break the existing
 *          association.
 */
void path_nh_map(struct bgp_path_info *path, struct bgp_nexthop_cache *bnc,
		 bool make)
{
	if (path->nexthop) {
		path->nexthop->path_count--;
		if (bgp_path_is_of_election(path) && !--path->nexthop->election_path_count)
			bgp_evpn_first_routes_hop_look();
		if (bgp_path_is_own_next_hop(path, path->nexthop))
			path->nexthop->own_prefix_count--;
		path->nexthop = NULL;
	}
	if (bgp_path_nht_listed(path)) {
		LIST_REMOVE(path, nh_thread);
		path->nh_thread.le_prev = NULL;
	}
	if (make) {
		LIST_INSERT_HEAD(&(bnc->paths), path, nh_thread);
		path->nexthop = bnc;
		path->nexthop->path_count++;
		if (bgp_path_is_own_next_hop(path, bnc))
			bnc->own_prefix_count++;
		if (bgp_path_is_of_election(path) && !bnc->election_path_count++)
			bnc->election_since = monotime_ns() / 1000000;
	}
}

void path_nh_list(struct bgp_path_info *path, struct bgp_path_nht_list *list)
{
	path_nh_map(path, NULL, false);
	if (list)
		LIST_INSERT_HEAD(list, path, nh_thread);
}

void bgp_path_nht_lists_reset(struct bgp *bgp)
{
	struct bgp_path_info *path;

	while ((path = LIST_FIRST(&bgp->nht_by_neighbor)))
		path_nh_list(path, NULL);
	while ((path = LIST_FIRST(&bgp->nht_by_check)))
		path_nh_list(path, NULL);
}

/*
 * This function is called to register nexthops to zebra
 * as that we may have tried to install the nexthops
 * before we actually have a zebra connection
 */
void bgp_nht_register_nexthops(struct bgp *bgp)
{
	for (afi_t afi = AFI_IP; afi < AFI_MAX; afi++) {
		struct bgp_nexthop_cache *bnc;

		frr_each (bgp_nexthop_cache, &bgp->nexthop_cache_table[afi], bnc)
			bgp_nht_entry_ask(bnc);
		frr_each (bgp_nexthop_cache, &bgp->import_check_table[afi], bnc)
			bgp_nht_entry_ask(bnc);
	}
}
