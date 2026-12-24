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
#include "bgpd/bgp_fsm.h"
#include "bgpd/bgp_zebra.h"
#include "bgpd/bgp_flowspec_util.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_rd.h"
#include "bgpd/bgp_mplsvpn.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_zebra_assoc.h"

extern struct zclient *bgp_zclient;

static void bgp_nht_entry_ask(struct bgp_nexthop_cache *bnc);
static bool make_prefix(int afi, struct bgp_path_info *pi, struct prefix *p,
			struct bgp *bgp_nexthop, struct bgp_path_info *pi_source);
static void bgp_nht_ifp_initial(struct event *event);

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
	struct bgp_peer_nht_step step = { .told = facts->told, .ask_again = facts->ask_again };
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
	case BGP_PEER_NHT_TAKEOVER:
		if (facts->known == BGP_NHT_UNKNOWN || facts->known == facts->told)
			break;
		step.told = facts->known;
		step.tell = true;
		/* at a takeover the other connection is the one that goes */
		step.tell_incoming = lost && ev == BGP_PEER_NHT_CHANGED;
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
	return step;
}

enum bgp_nht_reaction bgp_nht_reaction(const struct bgp_nht_listener *listener, bool up)
{
	switch (listener->status) {
	case Idle:
		return up && listener->may_start ? BGP_NHT_REACT_START : BGP_NHT_REACT_NOTHING;
	case Connect:
		return up ? BGP_NHT_REACT_NOTHING : BGP_NHT_REACT_END;
	case Active:
		/*
		 * A passive neighbor makes no attempt: Active is where it waits,
		 * without a connect timer (bgp_timer_set()).
		 */
		return up && !listener->has_socket && !listener->retry_queued &&
				       !listener->passive && !listener->bfd_held
			       ? BGP_NHT_REACT_RETRY
			       : BGP_NHT_REACT_NOTHING;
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
	if (CHECK_FLAG(bnc->flags, BGP_NEXTHOP_VALID | BGP_NEXTHOP_EVPN_INCOMPLETE))
		return BGP_NHT_REACH_ANSWERED;
	return BGP_NHT_REACH_NONE;
}

static void bgp_nht_entry_drop(struct bgp_nexthop_cache *bnc)
{
	UNSET_FLAG(bnc->flags, BGP_NEXTHOP_DEVICE_DOWN);
	bnc->metric = 0;
	bnc->nexthop_num = 0;
	bnc_nexthop_free(bnc);
	bnc->nexthop = NULL;
}

/* zebra's answer does not count for the entry any more */
static void bgp_nht_entry_answer_ended(struct bgp_nexthop_cache *bnc)
{
	if (bgp_nht_reach_step(bgp_nht_entry_reach(bnc), BGP_NHT_EV_ANSWER_ENDED).drop)
		bgp_nht_entry_drop(bnc);
	UNSET_FLAG(bnc->flags, BGP_NEXTHOP_VALID);
	UNSET_FLAG(bnc->flags, BGP_NEXTHOP_EVPN_INCOMPLETE);
}

/* What the entry asks has changed: zebra is asked again, its answer ends */
static void bgp_nht_entry_question_changed(struct bgp_nexthop_cache *bnc)
{
	UNSET_FLAG(bnc->flags, BGP_NEXTHOP_REGISTERED);
	bgp_nht_entry_answer_ended(bnc);
}

/* The resolution counts: L3 reachable, a gateway IP also needs its MAC/IP route */
static void bgp_nht_entry_reachable(struct bgp_nexthop_cache *bnc)
{
	bool complete = !bnc->is_evpn_gwip_nexthop || bgp_evpn_is_gateway_ip_resolved(bnc);

	COND_FLAG(bnc->flags, BGP_NEXTHOP_VALID, complete);
	COND_FLAG(bnc->flags, BGP_NEXTHOP_EVPN_INCOMPLETE, !complete);
}

static int bgp_isvalid_nexthop(struct bgp_nexthop_cache *bnc)
{
	if (bnc && bnc_is_unspecified_nexthop(bnc))
		return 0;

	return (bgp_zebra_num_connects() == 0
		|| (bnc && CHECK_FLAG(bnc->flags, BGP_NEXTHOP_VALID)
		    && bnc->nexthop_num > 0));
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
	if (peer->sort != BGP_PEER_EBGP || peer->ttl != BGP_DEFAULT_TTL ||
	    CHECK_FLAG(peer->flags, PEER_FLAG_DISABLE_CONNECTED_CHECK) ||
	    CHECK_FLAG(peer->bgp->flags, BGP_FLAG_DISABLE_NH_CONNECTED_CHK))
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
	if (safi == SAFI_UNICAST && bgp_path_has_l3vpn_labels(path))
		return bgp_isvalid_nexthop_for_l3vpn(bnc, path);
	if (!bgp_path_nexthop_plain(path, safi))
		return true;
	return bgp_isvalid_nexthop(bnc);
}

static void bgp_unlink_nexthop_check(struct bgp_nexthop_cache *bnc)
{
	if (LIST_EMPTY(&(bnc->paths)) && !bnc->nht_info) {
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

	if (!bnc)
		return;

	path_nh_map(path, NULL, false);

	bgp_unlink_nexthop_check(bnc);
}

void bgp_replace_nexthop_by_peer(struct peer_connection *from, struct peer_connection *to)
{
	struct peer *from_peer = from->peer;
	struct peer *to_peer = to->peer;
	struct prefix pp;
	struct prefix pt;
	struct bgp_nexthop_cache *bncp, *bnct;
	afi_t afi;
	ifindex_t ifindex = 0;

	if (!sockunion2hostprefix(&from->su, &pp))
		return;

	/*
	 * Gather the ifindex for if up/down events to be
	 * tagged into this fun
	 */
	if (from_peer->conf_if && IN6_IS_ADDR_LINKLOCAL(&from->su.sin6.sin6_addr))
		ifindex = from->su.sin6.sin6_scope_id;

	afi = family2afi(pp.family);
	bncp = bnc_find(&from_peer->bgp->nexthop_cache_table[afi], &pp, 0, ifindex, false);

	if (!sockunion2hostprefix(&to->su, &pt))
		return;

	/*
	 * Gather the ifindex for if up/down events to be
	 * tagged into this fun
	 */
	ifindex = 0;
	if (to_peer->conf_if && IN6_IS_ADDR_LINKLOCAL(&to->su.sin6.sin6_addr))
		ifindex = to->su.sin6.sin6_scope_id;
	bnct = bnc_find(&to_peer->bgp->nexthop_cache_table[afi], &pt, 0, ifindex, false);

	if (bnct != bncp)
		return;

	if (bnct)
		bnct->nht_info = to_peer;
}

/*
 * Returns the bnc whose bnc->nht_info matches the LL peer by
 * looping through the IPv6 nexthop table
 */
static struct bgp_nexthop_cache *
bgp_find_ipv6_nexthop_matching_peer(struct peer *peer)
{
	struct bgp_nexthop_cache *bnc;

	frr_each (bgp_nexthop_cache, &peer->bgp->nexthop_cache_table[AFI_IP6],
		  bnc) {
		if (bnc->nht_info == peer) {
			if (BGP_DEBUG(nht, NHT)) {
				zlog_debug(
					"Found bnc: %pFX(%u)(%u)(%p) for peer: %s(%s) %p",
					&bnc->prefix, bnc->ifindex_ipv6_ll,
					bnc->srte_color, bnc, peer->host,
					peer->bgp->name_pretty, peer);
			}
			return bnc;
		}
	}

	if (BGP_DEBUG(nht, NHT))
		zlog_debug(
			"Could not find bnc for peer %s(%s) %p in v6 nexthop table",
			peer->host, peer->bgp->name_pretty, peer);

	return NULL;
}

void bgp_unlink_nexthop_by_peer(struct peer *peer)
{
	struct prefix p;
	struct bgp_nexthop_cache *bnc;
	afi_t afi = family2afi(peer->connection->su.sa.sa_family);
	ifindex_t ifindex = 0;

	if (!sockunion2hostprefix(&peer->connection->su, &p)) {
		/*
		 * In scenarios where unnumbered BGP session is brought
		 * down by shutting down the interface before unconfiguring
		 * the BGP neighbor, neighbor information in peer->su.sa
		 * will be cleared when the interface is shutdown. So
		 * during the deletion of unnumbered bgp peer, above check
		 * will return true. Therefore, in this case,BGP needs to
		 * find the bnc whose bnc->nht_info matches the
		 * peer being deleted and free it.
		 */
		bnc = bgp_find_ipv6_nexthop_matching_peer(peer);
	} else {
		/*
		 * Gather the ifindex for if up/down events to be
		 * tagged into this fun
		 */
		if (afi == AFI_IP6 && peer->conf_if &&
		    IN6_IS_ADDR_LINKLOCAL(&peer->connection->su.sin6.sin6_addr))
			ifindex = peer->connection->su.sin6.sin6_scope_id;
		bnc = bnc_find(&peer->bgp->nexthop_cache_table[afi], &p, 0, ifindex, false);
	}

	if (!bnc)
		return;

	/* cleanup the peer reference */
	bnc->nht_info = NULL;

	bgp_unlink_nexthop_check(bnc);
}

/*
 * A numbered peer with extended next hop turns on IPv6 RAs on the
 * interfaces its address resolves over, so that IPv4 routes over its
 * IPv6 next hops work. The entry's nexthops are zebra's last answer.
 */
static void bgp_nht_peer_radv(struct bgp_nexthop_cache *bnc)
{
	struct peer *peer = bnc->nht_info;
	struct nexthop *nhop;
	struct interface *ifp;

	if (!peer || peer->ifp || !CHECK_FLAG(peer->flags, PEER_FLAG_CAPABILITY_ENHE) ||
	    CHECK_FLAG(bnc->bgp->flags, BGP_FLAG_IPV6_NO_AUTO_RA) || bnc->prefix.family != AF_INET6)
		return;

	for (nhop = bnc->nexthop; nhop; nhop = nhop->next) {
		if (nhop->type == NEXTHOP_TYPE_BLACKHOLE)
			continue;
		ifp = if_lookup_by_index(nhop->ifindex, nhop->vrf_id);
		if (ifp)
			zclient_send_interface_radv_req(bgp_zclient, nhop->vrf_id, ifp, true,
							BGP_UNNUM_DEFAULT_RA_INTERVAL);
	}
}

/*
 * The path whose metric the selection and the route-maps read for path (path
 * itself, or the one it is imported from) gets the metric of the entry bnc.
 * True when that changed it.
 */
static bool bgp_path_igpmetric_take(struct bgp_path_info *path, struct bgp_nexthop_cache *bnc)
{
	struct bgp_path_info *bpi_ultimate = bgp_get_imported_bpi_ultimate(path);
	uint32_t before = bpi_ultimate->extra ? bpi_ultimate->extra->igpmetric : 0;
	uint32_t metric = bgp_isvalid_nexthop(bnc) ? bnc->metric : 0;

	if (metric == before)
		return false;
	bgp_path_info_extra_get(bpi_ultimate)->igpmetric = metric;
	return true;
}

/*
 * A route and its nexthop might belong to different VRFs. Therefore,
 * we need both the bgp_route and bgp_nexthop pointers.
 */
int bgp_find_or_add_nexthop(struct bgp *bgp_route, struct bgp *bgp_nexthop, afi_t afi, safi_t safi,
			    struct bgp_path_info *pi, struct peer *peer, int connected,
			    const struct prefix *orig_prefix, struct bgp_path_info *source_pi)
{
	struct bgp_nexthop_cache_head *tree = NULL;
	struct bgp_nexthop_cache *bnc;
	struct prefix p = {};
	uint32_t srte_color = 0;
	int is_bgp_static_route = 0;
	ifindex_t ifindex = 0;
	bool evpn_gwip = false;

	if (pi) {
		is_bgp_static_route = ((pi->type == ZEBRA_ROUTE_BGP)
				       && (pi->sub_type == BGP_ROUTE_STATIC))
					      ? 1
					      : 0;

		/* Since Extended Next-hop Encoding (RFC5549) support, we want
		   to derive
		   address-family from the next-hop. */
		if (!is_bgp_static_route)
			afi = BGP_ATTR_MP_NEXTHOP_LEN_IP6(pi->attr) ? AFI_IP6
								    : AFI_IP;

		/* Validation for the ipv4 mapped ipv6 nexthop. */
		if (IS_MAPPED_IPV6(&pi->attr->mp_nexthop_global)) {
			afi = AFI_IP;
		}

		/* This will return true if the global IPv6 NH is a link local
		 * addr */
		if (!make_prefix(afi, pi, &p, bgp_nexthop, source_pi)) {
			/*
			 * Valid with a next hop that is not tracked: no answer
			 * about the one it had before is about this path. An
			 * entry of the same address is left alone, it can be the
			 * one whose answer is being handed out.
			 */
			if (pi->nexthop && !prefix_same(&pi->nexthop->prefix, &p))
				bgp_unlink_nexthop(pi);
			return 1;
		}

		/*
		 * If it's a V6 nexthop, path is learnt from a v6 LL peer,
		 * and if the NH prefix matches peer's LL address then
		 * set the ifindex to peer's interface index so that
		 * correct nexthop can be found in nexthop tree.
		 *
		 * NH could be set to different v6 LL address (compared to
		 * peer's LL) using route-map. In such a scenario, do not set
		 * the ifindex.
		 *
		 * Only do this for dynamic LL peers (conf_if set) where
		 * scope_id is populated early from ifp->ifindex.  For
		 * explicit LL peers (conf_if NULL, e.g. "neighbor fe80::X
		 * interface swpN") the scope_id arrives only after the TCP
		 * handshake; using it here would create a BNC keyed with the
		 * real ifindex while peer-tracking already created one with
		 * ifindex 0, causing a stale NHT entry after session flaps.
		 */
		if (afi == AFI_IP6 && pi->peer->conf_if &&
		    IN6_IS_ADDR_LINKLOCAL(
			    &pi->peer->connection->su.sin6.sin6_addr) &&
		    IPV6_ADDR_SAME(&pi->peer->connection->su.sin6.sin6_addr,
				   &p.u.prefix6))
			ifindex = pi->peer->connection->su.sin6.sin6_scope_id;

		/*
		 * A route may carry a link-local nexthop that differs from
		 * the peer address (e.g. set by route-map, or from a
		 * global-address peer advertising an LL nexthop).  Without
		 * an ifindex the BNC is registered with zebra NHT, which
		 * resolves the ambiguous fe80::/64 against an arbitrary
		 * interface.  If that interface goes down, zebra marks the
		 * nexthop unreachable and BGP withdraws routes even though
		 * the real peer interface is still up.
		 *
		 * Derive ifindex from the peer's connected interface so
		 * the BNC is tracked locally via interface events instead.
		 * Skip when the nexthop equals the peer address to avoid
		 * conflicting with the peer-tracking BNC (ifindex 0) that
		 * is created before the TCP handshake for explicit LL
		 * peers.
		 */
		if (afi == AFI_IP6 && !ifindex && IN6_IS_ADDR_LINKLOCAL(&p.u.prefix6) &&
		    pi->peer->connection->su.sa.sa_family == AF_INET6 &&
		    !IPV6_ADDR_SAME(&pi->peer->connection->su.sin6.sin6_addr, &p.u.prefix6) &&
		    pi->peer->nexthop.ifp)
			ifindex = pi->peer->nexthop.ifp->ifindex;

		if (!is_bgp_static_route && orig_prefix && prefix_same(&p, orig_prefix) &&
		    CHECK_FLAG(bgp_route->flags, BGP_FLAG_IMPORT_CHECK)) {
			if (BGP_DEBUG(nht, NHT)) {
				zlog_debug("%s(%pFX): prefix loops through itself (import-check enabled)",
					   __func__, &p);
			}
			/*
			 * Refused until its next update: an answer about the next
			 * hop it had before must not make it valid.
			 */
			bgp_unlink_nexthop(pi);
			return 0;
		}

		srte_color = bgp_path_info_get_srte_color(pi);
		evpn_gwip = is_route_nexthop_evpn_gateway_ip(pi);

	} else if (peer) {
		/*
		 * Gather the ifindex for if up/down events to be
		 * tagged into this fun
		 */
		if (afi == AFI_IP6 && peer->conf_if &&
		    IN6_IS_ADDR_LINKLOCAL(&peer->connection->su.sin6.sin6_addr)) {
			ifindex = peer->connection->su.sin6.sin6_scope_id;
			if (ifindex == 0) {
				if (BGP_DEBUG(nht, NHT)) {
					zlog_debug(
						"%s: Unable to locate ifindex, waiting till we have one",
						peer->conf_if);
				}
				return 0;
			}
		}

		if (!sockunion2hostprefix(&peer->connection->su, &p)) {
			if (BGP_DEBUG(nht, NHT)) {
				zlog_debug(
					"%s: Attempting to register with unknown AFI %d (not %d or %d)",
					__func__, afi, AFI_IP, AFI_IP6);
			}
			return 0;
		}
	} else
		return 0;

	if (is_bgp_static_route)
		tree = &bgp_nexthop->import_check_table[afi];
	else
		tree = &bgp_nexthop->nexthop_cache_table[afi];

	bnc = bnc_find(tree, &p, srte_color, ifindex, evpn_gwip);
	if (!bnc) {
		bnc = bnc_new(tree, &p, srte_color, ifindex, evpn_gwip);
		bnc->afi = afi;
		bnc->bgp = bgp_nexthop;
		if (BGP_DEBUG(nht, NHT))
			zlog_debug("Allocated bnc %pFX(%d)(%u)(%s) peer %p",
				   &bnc->prefix, bnc->ifindex_ipv6_ll,
				   bnc->srte_color, bnc->bgp->name_pretty,
				   peer);
	} else {
		if (BGP_DEBUG(nht, NHT))
			zlog_debug("Found existing bnc %pFX(%d)(%s) flags 0x%x ifindex %d #paths %d peer %p, resolved prefix %pFX",
				   &bnc->prefix, bnc->ifindex_ipv6_ll,
				   bnc->bgp->name_pretty, bnc->flags,
				   bnc->ifindex_ipv6_ll, bnc->path_count,
				   bnc->nht_info, &bnc->resolved_prefix);
	}

	if (is_bgp_static_route && !CHECK_FLAG(bnc->flags, BGP_STATIC_ROUTE)) {
		SET_FLAG(bnc->flags, BGP_STATIC_ROUTE);

		/* If we're toggling the type, re-register */
		if ((CHECK_FLAG(bgp_route->flags, BGP_FLAG_IMPORT_CHECK))
		    && !CHECK_FLAG(bnc->flags, BGP_STATIC_ROUTE_EXACT_MATCH)) {
			SET_FLAG(bnc->flags, BGP_STATIC_ROUTE_EXACT_MATCH);
			bgp_nht_entry_question_changed(bnc);
		} else if ((!CHECK_FLAG(bgp_route->flags,
					BGP_FLAG_IMPORT_CHECK))
			   && CHECK_FLAG(bnc->flags,
					 BGP_STATIC_ROUTE_EXACT_MATCH)) {
			UNSET_FLAG(bnc->flags, BGP_STATIC_ROUTE_EXACT_MATCH);
			bgp_nht_entry_question_changed(bnc);
		}
	}
	/* When nexthop is already known, but now requires 'connected'
	 * resolution,
	 * re-register it. The reverse scenario where the nexthop currently
	 * requires
	 * 'connected' resolution does not need a re-register (i.e., we treat
	 * 'connected-required' as an override) except in the scenario where
	 * this
	 * is actually a case of tracking a peer for connectivity (e.g., after
	 * disable connected-check).
	 * NOTE: We don't track the number of paths separately for 'connected-
	 * required' vs 'connected-not-required' as this change is not a common
	 * scenario.
	 */
	else if (connected && !CHECK_FLAG(bnc->flags, BGP_NEXTHOP_CONNECTED)) {
		SET_FLAG(bnc->flags, BGP_NEXTHOP_CONNECTED);
		bgp_nht_entry_question_changed(bnc);
	} else if (peer && !connected
		   && CHECK_FLAG(bnc->flags, BGP_NEXTHOP_CONNECTED)) {
		UNSET_FLAG(bnc->flags, BGP_NEXTHOP_CONNECTED);
		bgp_nht_entry_question_changed(bnc);
	}
	if (bgp_route->inst_type == BGP_INSTANCE_TYPE_VIEW) {
		SET_FLAG(bnc->flags, BGP_NEXTHOP_REGISTERED);
		SET_FLAG(bnc->flags, BGP_NEXTHOP_VALID);
	} else
		bgp_nht_entry_ask(bnc);

	if (pi && pi->nexthop != bnc) {
		/* Unlink from existing nexthop cache, if any. This will also
		 * free
		 * the nexthop cache entry, if appropriate.
		 */
		bgp_unlink_nexthop(pi);

		/* updates NHT pi list reference */
		path_nh_map(pi, bnc, true);

		bgp_path_igpmetric_take(pi, bnc);
	} else if (pi && bgp_get_imported_bpi_ultimate(pi) == pi) {
		/*
		 * The answers of the entry go past a path that is withdrawn or
		 * kept by dampening as history: back on the same entry, it takes
		 * the metric it missed. Not for an import or a copy: the metric
		 * it writes is that of another path, with an entry of its own.
		 */
		if (bgp_path_igpmetric_take(pi, bnc))
			bgp_path_info_set_flag(pi->net, pi, BGP_PATH_IGP_CHANGED);
	} else if (peer) {
		/*
		 * Let's not accidentally save the peer data for a peer
		 * we are going to throw away in a second or so.
		 * When we come back around we'll fix up this
		 * data properly in replace_nexthop_by_peer
		 */
		if (peer_is_config_node(peer)) {
			bnc->nht_info = (void *)peer; /* NHT peer reference */
			/*
			 * Zebra sends no new answer for an entry it has
			 * answered already: start the RAs its answer starts.
			 */
			if (CHECK_FLAG(bnc->flags, BGP_NEXTHOP_VALID))
				bgp_nht_peer_radv(bnc);
		}
	}

	/*
	 * We are cheating here.  Views have no associated underlying
	 * ability to detect nexthops.  So when we have a view
	 * just tell everyone the nexthop is valid
	 */
	if (bgp_route->inst_type == BGP_INSTANCE_TYPE_VIEW)
		return 1;
	if (pi)
		return bgp_path_nexthop_valid(bnc, pi, safi);
	return bgp_isvalid_nexthop(bnc);
}

void bgp_delete_connected_nexthop(afi_t afi, struct peer *peer)
{
	struct bgp_nexthop_cache *bnc;
	struct prefix p;
	ifindex_t ifindex = 0;

	if (!peer)
		return;

	if (!sockunion2hostprefix(&peer->connection->su, &p)) {
		/*
		 * If peer->connection->su is cleared before peer deletion,
		 * find the bnc whose nht_info matches the peer and free it.
		 */
		bnc = bgp_find_ipv6_nexthop_matching_peer(peer);
	} else {
		/*
		 * Gather the ifindex for if up/down events to be
		 * tagged into this fun
		 */
		if (afi == AFI_IP6 && peer->conf_if &&
		    IN6_IS_ADDR_LINKLOCAL(&peer->connection->su.sin6.sin6_addr))
			ifindex = peer->connection->su.sin6.sin6_scope_id;
		bnc = bnc_find(&peer->bgp->nexthop_cache_table[family2afi(p.family)], &p, 0,
			       ifindex, false);
	}

	if (!bnc) {
		if (BGP_DEBUG(nht, NHT))
			zlog_debug(
				"Cannot find connected NHT node for peer %s(%s)",
				peer->host, peer->bgp->name_pretty);
		return;
	}

	if (bnc->nht_info != peer) {
		if (BGP_DEBUG(nht, NHT))
			zlog_debug(
				"Connected NHT %p node for peer %s(%s) points to %p",
				bnc, peer->host, bnc->bgp->name_pretty,
				bnc->nht_info);
		return;
	}

	bnc->nht_info = NULL;

	if (LIST_EMPTY(&(bnc->paths))) {
		if (BGP_DEBUG(nht, NHT))
			zlog_debug("Freeing connected NHT node %p for peer %s(%s)", bnc,
				   peer->host, bnc->bgp->name_pretty);
		bnc_free(bnc);
	}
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

static void bgp_process_nexthop_update(struct bgp_nexthop_cache *bnc,
				       struct zapi_route *nhr,
				       bool import_check)
{
	struct nexthop *nexthop;
	struct nexthop *oldnh;
	struct nexthop *nhlist_head = NULL;
	struct nexthop *nhlist_tail = NULL;
	int i;
	bool evpn_resolved = false;
	/* the network is announced for a route of its own prefix, not of BGP */
	bool no_match = import_check &&
			(nhr->type == ZEBRA_ROUTE_BGP || !prefix_same(&bnc->prefix, &nhr->prefix));
	enum bgp_nht_reach_event ev = nhr->nexthop_num && !no_match ? BGP_NHT_EV_ANSWER_ROUTE
								    : BGP_NHT_EV_ANSWER_NONE;

	bnc->last_update = monotime(NULL);
	bnc->change_flags = 0;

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

	if (no_match) {
		SET_FLAG(bnc->change_flags, BGP_NEXTHOP_CHANGED);
		UNSET_FLAG(bnc->flags, BGP_NEXTHOP_VALID);
		UNSET_FLAG(bnc->flags, BGP_NEXTHOP_LABELED_VALID);
		UNSET_FLAG(bnc->flags, BGP_NEXTHOP_EVPN_INCOMPLETE);

		bnc_nexthop_free(bnc);
		bnc->nexthop = NULL;

		if (BGP_DEBUG(nht, NHT))
			zlog_debug(
				"%s: Import Check does not resolve to the same prefix for %pFX received %pFX or matching route is BGP",
				__func__, &bnc->prefix, &nhr->prefix);
	} else if (nhr->nexthop_num) {
		prefix_copy(&bnc->resolved_prefix, &nhr->prefix);

		/* notify bgp fsm if nbr ip goes from invalid->valid */
		if (!bnc->nexthop_num)
			UNSET_FLAG(bnc->flags, BGP_NEXTHOP_PEER_NOTIFIED);

		if (!bnc->is_evpn_gwip_nexthop)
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
		bgp_nht_peer_radv(bnc);

		/*
		 * Gateway IP nexthop is L3 reachable. Mark it as
		 * BGP_NEXTHOP_VALID only if it is recursively resolved with a
		 * remote EVPN RT-2.
		 * Else, mark it as BGP_NEXTHOP_EVPN_INCOMPLETE.
		 * When its mapping with EVPN RT-2 is established, unset
		 * BGP_NEXTHOP_EVPN_INCOMPLETE and set BGP_NEXTHOP_VALID.
		 */
		if (bnc->is_evpn_gwip_nexthop) {
			evpn_resolved = bgp_evpn_is_gateway_ip_resolved(bnc);

			if (BGP_DEBUG(nht, NHT))
				zlog_debug(
					"EVPN gateway IP %pFX recursive MAC/IP lookup %s",
					&bnc->prefix,
					(evpn_resolved ? "successful"
						       : "failed"));

			if (evpn_resolved) {
				SET_FLAG(bnc->flags, BGP_NEXTHOP_VALID);
				UNSET_FLAG(bnc->flags,
					   BGP_NEXTHOP_EVPN_INCOMPLETE);
				SET_FLAG(bnc->change_flags,
					 BGP_NEXTHOP_MACIP_CHANGED);
			} else {
				SET_FLAG(bnc->flags,
					 BGP_NEXTHOP_EVPN_INCOMPLETE);
				UNSET_FLAG(bnc->flags, BGP_NEXTHOP_VALID);
			}
		}
	} else {
		memset(&bnc->resolved_prefix, 0, sizeof(bnc->resolved_prefix));
		UNSET_FLAG(bnc->flags, BGP_NEXTHOP_EVPN_INCOMPLETE);
		UNSET_FLAG(bnc->flags, BGP_NEXTHOP_VALID);
		UNSET_FLAG(bnc->flags, BGP_NEXTHOP_LABELED_VALID);
		bnc->nexthop_num = nhr->nexthop_num;

		/* notify bgp fsm if nbr ip goes from valid->invalid */
		UNSET_FLAG(bnc->flags, BGP_NEXTHOP_PEER_NOTIFIED);

		bnc_nexthop_free(bnc);
		bnc->nexthop = NULL;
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
		UNSET_FLAG(bnc->flags, BGP_NEXTHOP_PEER_NOTIFIED);
		SET_FLAG(bnc->change_flags, BGP_NEXTHOP_CHANGED);
		if (step.drop)
			bgp_nht_entry_drop(bnc);
		COND_FLAG(bnc->flags, BGP_NEXTHOP_DEVICE_DOWN,
			  step.next == BGP_NHT_REACH_DEVICE_DOWN);
		if (step.next == BGP_NHT_REACH_ANSWERED) {
			bgp_nht_entry_reachable(bnc);
			/* for a neighbor that came while the device was down */
			bgp_nht_peer_radv(bnc);
		} else {
			UNSET_FLAG(bnc->flags, BGP_NEXTHOP_VALID);
			UNSET_FLAG(bnc->flags, BGP_NEXTHOP_EVPN_INCOMPLETE);
		}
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

		/*
		 * For interface based routes ( ala the v6 LL routes
		 * that this was written for ) the metric received
		 * for the connected route is 0 not 1.
		 */
		bnc->metric = 0;
		if (up) {
			struct nexthop *nh;

			/* Clear PEER_NOTIFIED so evaluate_paths() always
			 * re-notifies the FSM on an UP transition.
			 */
			UNSET_FLAG(bnc->flags, BGP_NEXTHOP_PEER_NOTIFIED);
			SET_FLAG(bnc->change_flags, BGP_NEXTHOP_CHANGED);

			bnc_nexthop_free(bnc);
			nh = nexthop_new();
			nh->type = NEXTHOP_TYPE_IFINDEX;
			nh->ifindex = ifp->ifindex;
			nh->vrf_id = ifp->vrf->vrf_id;
			bnc->nexthop = nh;
			bnc->nexthop_num = 1;

			bgp_nht_entry_reachable(bnc);
		} else {
			UNSET_FLAG(bnc->flags, BGP_NEXTHOP_PEER_NOTIFIED);
			UNSET_FLAG(bnc->flags, BGP_NEXTHOP_VALID);
			UNSET_FLAG(bnc->flags, BGP_NEXTHOP_EVPN_INCOMPLETE);
			SET_FLAG(bnc->change_flags, BGP_NEXTHOP_CHANGED);
			bnc_nexthop_free(bnc);
			bnc->nexthop = NULL;
			bnc->nexthop_num = 0;
		}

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

/*
 * So the bnc code has the ability to handle interface up/down
 * events to properly handle v6 LL peering.
 * What is happening here:
 * The event system for peering expects the nht code to
 * report on the tracking events after we move to active
 * So let's give the system a chance to report on that event
 * in a manner that is expected.
 */
void bgp_nht_interface_events(struct peer *peer)
{
	struct bgp *bgp = peer->bgp;
	struct bgp_nexthop_cache_head *table;
	struct bgp_nexthop_cache *bnc;
	struct prefix p;
	ifindex_t ifindex = 0;

	if (!IN6_IS_ADDR_LINKLOCAL(&peer->connection->su.sin6.sin6_addr))
		return;

	if (!sockunion2hostprefix(&peer->connection->su, &p))
		return;
	/*
	 * Gather the ifindex for if up/down events to be
	 * tagged into this fun
	 */
	if (peer->conf_if &&
	    IN6_IS_ADDR_LINKLOCAL(&peer->connection->su.sin6.sin6_addr))
		ifindex = peer->connection->su.sin6.sin6_scope_id;

	table = &bgp->nexthop_cache_table[AFI_IP6];
	bnc = bnc_find(table, &p, 0, ifindex, false);
	if (!bnc)
		return;

	if (bnc->ifindex_ipv6_ll)
		event_add_event(bm->master, bgp_nht_ifp_initial, bnc->bgp,
				bnc->ifindex_ipv6_ll, NULL);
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
				 const struct bgp_nht_question *answered, struct zapi_route *nhr)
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

	bgp_process_nexthop_update(bnc, nhr, taker.import);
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
	struct bgp *bgp, *bgp_default;
	struct bgp_path_info *pi;
	struct bgp_dest *dest;
	safi_t safi;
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
	taken = bgp_nht_entry_answer(bnc_find(tree, match, nhr->srte_color, 0, false), &answered,
				     nhr);
	if (bgp_nht_entry_answer(bnc_find(tree, match, nhr->srte_color, 0, true), &answered, nhr))
		taken = true;

	tree = &bgp->import_check_table[afi];

	if (bgp_nht_entry_answer(bnc_find(tree, match, nhr->srte_color, 0, false), &answered, nhr)) {
		taken = true;

		bgp_default = bgp_get_default();
		safi = nhr->safi;
		if (bgp != bgp_default && bgp->rib[afi][safi]) {
			dest = bgp_afi_node_get(bgp->rib[afi][safi], afi, safi,
						match, NULL);

			for (pi = bgp_dest_get_bgp_path_info(dest); pi;
			     pi = pi->next)
				if (pi->peer == bgp->peer_self &&
				    pi->type == ZEBRA_ROUTE_BGP &&
				    pi->sub_type == BGP_ROUTE_STATIC)
					vpn_leak_from_vrf_update(bgp_default,
								 bgp, pi);
			bgp_dest_unlock_node(dest);
		}
	}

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
	 * cache tree is keyed by (srte_color, kind, ifindex, prefix), so colored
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
			if (bgp_nht_entry_answer(bnc, &answered, nhr))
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

		frr_each (bgp_nexthop_cache, &bgp->nexthop_cache_table[afi],
			  bnc) {
			/* Clear relevant flags. */
			bgp_nht_entry_answer_ended(bnc);
			UNSET_FLAG(bnc->flags, BGP_NEXTHOP_PEER_NOTIFIED);
		}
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

static bool make_prefix(int afi, struct bgp_path_info *pi, struct prefix *p,
			struct bgp *bgp_nexthop, struct bgp_path_info *source_pi)
{

	int is_bgp_static = ((pi->type == ZEBRA_ROUTE_BGP)
			     && (pi->sub_type == BGP_ROUTE_STATIC))
				    ? 1
				    : 0;
	struct bgp_dest *net = pi->net;
	const struct prefix *p_orig = bgp_dest_get_prefix(net);
	struct in_addr ipv4;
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
		} else {
			if (IS_MAPPED_IPV6(&attr->mp_nexthop_global)) {
				ipv4_mapped_ipv6_to_ipv4(&attr->mp_nexthop_global, &ipv4);
				p->u.prefix4 = ipv4;
				p->prefixlen = IPV4_MAX_BITLEN;
			} else {
				if (p_orig->family == AF_EVPN)
					p->u.prefix4 = attr->mp_nexthop_global_in;
				else
					p->u.prefix4 = attr->nexthop;
				p->prefixlen = IPV4_MAX_BITLEN;
			}
		}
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
			/* If we receive MP_REACH nexthop with ::(LL)
			 * or LL(LL), use LL address as nexthop cache.
			 */
			if (attr->mp_nexthop_len == BGP_ATTR_NHLEN_IPV6_GLOBAL_AND_LL &&
			    (IN6_IS_ADDR_UNSPECIFIED(&attr->mp_nexthop_global) ||
			     IN6_IS_ADDR_LINKLOCAL(&attr->mp_nexthop_global)))
				p->u.prefix6 = attr->mp_nexthop_local;
			/* If we receive MR_REACH with (GA)::(LL)
			 * then check for route-map to choose GA or LL
			 */
			else if (attr->mp_nexthop_len == BGP_ATTR_NHLEN_IPV6_GLOBAL_AND_LL) {
				if (CHECK_FLAG(attr->nh_flags, BGP_ATTR_NH_MP_PREFER_GLOBAL))
					p->u.prefix6 = attr->mp_nexthop_global;
				else
					p->u.prefix6 = attr->mp_nexthop_local;
			} else if (attr->mp_nexthop_len == BGP_ATTR_NHLEN_IPV6_GLOBAL &&
				   IN6_IS_ADDR_LINKLOCAL(&attr->mp_nexthop_global)) {
				/* If we receive MP_REACH with GUA as LL, we should
				 * check if we have Link-Local Next Hop capability also.
				 */
				if (!PEER_HAS_LINK_LOCAL_CAPABILITY(peer)) {
					zlog_warn("%s: received IPv6 global next-hop as Link-Local, but no capability exchanged",
						  __func__);
					p->u.prefix6 = attr->mp_nexthop_global;
				} else {
					p->u.prefix6 = attr->mp_nexthop_global;
					p->prefixlen = IPV6_MAX_BITLEN;
					return false;
				}
			} else
				p->u.prefix6 = attr->mp_nexthop_global;
			p->prefixlen = IPV6_MAX_BITLEN;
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
	/*
	 * Explicit LL peers (conf_if set) already get validated via
	 * bgp_nht_interface_events(), so this is a no-op for them.
	 * Global-address peers with LL nexthops do not go through that path, so
	 * they need this.
	 */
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
 * Handle a GR-helper-context stale path whose tracked nexthop has just
 * become unreachable.
 *
 * RFC 4724 §4.2 allows the receiving speaker to delete stale routes from
 * a restarting peer once it determines the peer's forwarding state is no
 * longer viable.  A nexthop going unreachable is such a determination:
 * the link went down, so the peer's forwarding state was not preserved.
 *
 * BGP_PATH_STALE is also set during RFC 7313 Enhanced Route Refresh, so
 * we additionally gate on the GR-specific markers
 * (PEER_STATUS_NSF_WAIT, peer->nsf[afi][safi]) to apply this only in the
 * GR helper context.
 *
 * SAFI_UNREACH has no forwarding state.  Per
 * draft-tantsura-idr-unreachability-safi GR semantics, stale routes
 * MUST NOT be withdrawn here; they are retained until EoR is received
 * or the peer's Restart Time expires.
 *
 * Returns true if the path was handled (retained or deleted) and the
 * caller should advance to the next path; false if the path is not in
 * GR helper context and the caller should continue with normal
 * NH-unreachable handling.
 */
static bool bgp_nht_handle_gr_stale_nh_unreach(struct bgp_path_info *path,
					       struct bgp_nexthop_cache *bnc,
					       struct bgp_dest *dest,
					       const struct prefix *p,
					       struct bgp *bgp_path, afi_t afi,
					       safi_t safi)
{
	if (!CHECK_FLAG(path->flags, BGP_PATH_STALE))
		return false;
	if (!CHECK_FLAG(path->peer->sflags, PEER_STATUS_NSF_WAIT))
		return false;
	if (!path->peer->nsf[afi][safi])
		return false;

	if (safi == SAFI_UNREACH) {
		if (BGP_DEBUG(graceful_restart, GRACEFUL_RESTART))
			zlog_debug("%pBP NH %pFX unreachable.  Retaining stale path for %pFX in %s",
				   path->peer, &bnc->prefix, p,
				   get_afi_safi_str(afi, safi, false));
		return true;
	}

	if (bgp_debug_neighbor_events(path->peer))
		zlog_debug("%pBP NH %pFX unreachable and path stale (GR helper), deleting %pFX",
			   path->peer, &bnc->prefix, p);
	if (safi == SAFI_EVPN &&
	    bgp_evpn_is_prefix_nht_supported(bgp_dest_get_prefix(dest)))
		bgp_evpn_unimport_route(bgp_path, afi, safi,
					bgp_dest_get_prefix(dest), path);
	if (safi == SAFI_UNICAST &&
	    bgp_path->inst_type != BGP_INSTANCE_TYPE_VIEW)
		vpn_leak_from_vrf_withdraw(bgp_get_default(), bgp_path, path);
	bgp_rib_remove(dest, path, path->peer, afi, safi);
	return true;
}

/**
 * evaluate_paths - Evaluate the paths/nets associated with a nexthop.
 * ARGUMENTS:
 *   struct bgp_nexthop_cache *bnc -- the nexthop structure.
 * RETURNS:
 *   void.
 */
void evaluate_paths(struct bgp_nexthop_cache *bnc)
{
	struct bgp_dest *dest;
	struct bgp_path_info *path;
	struct bgp_path_info *bpi_ultimate;
	int afi;
	struct peer *peer = (struct peer *)bnc->nht_info;
	struct bgp_table *table;
	safi_t safi;
	struct bgp *bgp_path;
	const struct prefix *p;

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

	LIST_FOREACH (path, &(bnc->paths), nh_thread) {
		dest = path->net;
		assert(dest && bgp_dest_table(dest));
		p = bgp_dest_get_prefix(dest);
		afi = family2afi(p->family);
		table = bgp_dest_table(dest);
		safi = table->safi;

		/*
		 * Currently when a peer goes down, bgp immediately sees this
		 * via the interface events (if it is directly connected).
		 * The peer-down queue processes the associated path infos in
		 * the future.  Meanwhile zebra sends a nexthop removal event
		 * to BGP too, triggering an evaluate_paths() walk that would
		 * redo work already scheduled on the peer-down queue.  Skip
		 * such paths here.
		 *
		 * Exception: GR-helper paths in a GR-covered (afi, safi) are
		 * intentionally retained and are not removed by the peer-down
		 * queue in bgp_clear_route_node().  Do not skip those paths
		 * here so that an NH-unreachable event can drop them per RFC
		 * 4724 §4.2 via bgp_nht_handle_gr_stale_nh_unreach().
		 */
		if (peer && path->peer == peer && !peer_established(peer->connection) &&
		    !(CHECK_FLAG(peer->sflags, PEER_STATUS_NSF_WAIT) && peer->nsf[afi][safi]))
			continue;

		if (path->type == ZEBRA_ROUTE_BGP &&
		    (path->sub_type == BGP_ROUTE_NORMAL ||
		     path->sub_type == BGP_ROUTE_STATIC ||
		     path->sub_type == BGP_ROUTE_IMPORTED))
			/* evaluate the path */
			;
		else if (path->sub_type == BGP_ROUTE_REDISTRIBUTE)
			/* evaluate the path for redistributed routes */
			;
		else
			/* don't evaluate the path */
			continue;

		/*
		 * handle routes from other VRFs (they can have a
		 * nexthop in THIS VRF). bgp_path is the bgp instance
		 * that owns the route referencing this nexthop.
		 */
		bgp_path = table->bgp;

		/*
		 * Path becomes valid/invalid depending on whether the nexthop
		 * reachable/unreachable.
		 *
		 * In case of unicast routes that were imported from vpn
		 * and that have labels, they are valid only if there are
		 * nexthops with labels
		 */

		bool bnc_is_valid_nexthop = false;
		bool old_path_valid = false;
		bool exported_again;

		if (bgp_path_nexthop_plain(path, safi) &&
		    bgp_update_martian_nexthop(bnc->bgp, afi, safi, path->type, path->sub_type,
					       path->attr, dest)) {
			if (BGP_DEBUG(nht, NHT)) {
				struct bgp_debug_vrf dv = bgp_dest_debug_vrf(dest);

				zlog_debug("%s: prefix (%s:%u:%u)%pBD (vrf %s), ignoring path due to martian or self-next-hop",
					   __func__, dv.name, dv.id, dv.table_id, dest,
					   bgp_path->name);
			}
		} else
			bnc_is_valid_nexthop = bgp_path_nexthop_valid(bnc, path, safi);

		if (BGP_DEBUG(nht, NHT)) {
			struct bgp_debug_vrf dv = bgp_dest_debug_vrf(dest);

			if (bgp_dest_rd(dest)) {
				char rd_buf[RD_ADDRSTRLEN];

				prefix_rd2str(bgp_dest_rd(dest), rd_buf, sizeof(rd_buf),
					      bgp_get_asnotation(bnc->bgp));
				zlog_debug(
					"... eval path %d/%d (%s:%u:%u)%pBD RD %s %s flags 0x%x",
					afi, safi, dv.name, dv.id, dv.table_id, dest, rd_buf,
					bgp_path->name_pretty, path->flags);
			} else
				zlog_debug(
					"... eval path %d/%d (%s:%u:%u)%pBD %s flags 0x%x",
					afi, safi, dv.name, dv.id, dv.table_id, dest,
					bgp_path->name_pretty, path->flags);
		}

		/* Skip paths marked for removal or as history. */
		if (CHECK_FLAG(path->flags, BGP_PATH_REMOVED)
		    || CHECK_FLAG(path->flags, BGP_PATH_HISTORY))
			continue;

		/* the next hop says nothing about what a leaked copy forwards through */
		bnc_is_valid_nexthop = bnc_is_valid_nexthop && vpn_leak_copy_forwards(path);

		/* Copy the metric to the path. Will be used for bestpath
		 * computation */
		bgp_path_igpmetric_take(path, bnc);

		if (CHECK_FLAG(bnc->change_flags, BGP_NEXTHOP_METRIC_CHANGED) ||
		    CHECK_FLAG(bnc->change_flags, BGP_NEXTHOP_CHANGED) ||
		    bgp_path_info_get_srte_color(path))
			bgp_path_info_set_flag(path->net, path, BGP_PATH_IGP_CHANGED);

		old_path_valid = CHECK_FLAG(path->flags, BGP_PATH_VALID);
		exported_again = false;
		if (path->type == ZEBRA_ROUTE_BGP && path->sub_type == BGP_ROUTE_STATIC &&
		    !CHECK_FLAG(bgp_path->flags, BGP_FLAG_IMPORT_CHECK)) {
			/* static routes with 'no bgp network import-check' are
			 * always valid. if nht is called with static routes,
			 * the vpn exportation needs to be triggered
			 */
			vpn_leak_from_vrf_update(bgp_get_default(), bgp_path,
						 path);
			exported_again = true;
		} else if (path->sub_type == BGP_ROUTE_REDISTRIBUTE && safi == SAFI_UNICAST &&
			   (bgp_path->inst_type == BGP_INSTANCE_TYPE_VRF ||
			    bgp_path->inst_type == BGP_INSTANCE_TYPE_DEFAULT)) {
			/* redistribute routes are always valid
			 * if nht is called with redistribute routes, the vpn
			 * exportation needs to be triggered
			 */
			vpn_leak_from_vrf_update(bgp_get_default(), bgp_path,
						 path);
			exported_again = true;
		} else if (old_path_valid != bnc_is_valid_nexthop) {
			if (old_path_valid) {
				if (bgp_nht_handle_gr_stale_nh_unreach(path, bnc, dest, p,
								       bgp_path, afi, safi))
					continue;

				/* No longer valid, clear flag; also for EVPN
				 * routes, unimport from VRFs if needed.
				 */
				bgp_path_info_unset_flag(dest, path,
							 BGP_PATH_VALID);
				if (safi == SAFI_EVPN &&
				    bgp_evpn_is_prefix_nht_supported(bgp_dest_get_prefix(dest)))
					bgp_evpn_unimport_route(bgp_path,
						afi, safi, bgp_dest_get_prefix(dest), path);
				if (safi == SAFI_UNICAST &&
				    (bgp_path->inst_type !=
				     BGP_INSTANCE_TYPE_VIEW))
					vpn_leak_from_vrf_withdraw(
						bgp_get_default(), bgp_path,
						path);
			} else {
				/* Path becomes valid, set flag; also for EVPN
				 * routes, import from VRFs if needed.
				 */
				bgp_path_info_set_flag(dest, path, BGP_PATH_VALID);
				if (safi == SAFI_EVPN &&
				    bgp_evpn_is_prefix_nht_supported(bgp_dest_get_prefix(dest)))
					bgp_evpn_import_route(bgp_path,
						afi, safi, bgp_dest_get_prefix(dest), path);
				if (safi == SAFI_UNICAST &&
				    (bgp_path->inst_type !=
				     BGP_INSTANCE_TYPE_VIEW))
					vpn_leak_from_vrf_update(
						bgp_get_default(), bgp_path,
						path);
			}
		}

		/*
		 * valid before and after: the per-next-hop label of the path is
		 * the one of its new resolution (another gateway, several, or
		 * another interface to the same gateway), and its export map may
		 * read the new metric. The static and redistributed routes above
		 * exported again already.
		 */
		if (old_path_valid && bnc_is_valid_nexthop && !exported_again)
			bgp_mplsvpn_path_nh_answered(path, bnc);

		if (old_path_valid != bnc_is_valid_nexthop)
			hook_call(bgp_nht_path_update, bgp_path, path, bnc_is_valid_nexthop);

		if (old_path_valid != bnc_is_valid_nexthop ||
		    CHECK_FLAG(bnc->change_flags, BGP_NEXTHOP_METRIC_CHANGED) ||
		    CHECK_FLAG(bnc->change_flags, BGP_NEXTHOP_CHANGED))
			bgp_process(bgp_path, dest, path, afi, safi);
	}

	if (peer) {
		int valid_nexthops = bgp_isvalid_nexthop(bnc);

		if (valid_nexthops) {
			/*
			 * Peering cannot occur across a blackhole nexthop
			 */
			if (bnc->nexthop_num == 1 && bnc->nexthop &&
			    bnc->nexthop->type == NEXTHOP_TYPE_BLACKHOLE)
				valid_nexthops = 0;
		}

		if (!CHECK_FLAG(bnc->flags, BGP_NEXTHOP_PEER_NOTIFIED)) {
			if (BGP_DEBUG(nht, NHT))
				zlog_debug(
					"%s: Updating peer (%s(%s)) status with NHT nexthops %d",
					__func__, peer->host,
					peer->bgp->name_pretty,
					!!valid_nexthops);
			bgp_fsm_nht_update(peer->connection, peer,
					   !!valid_nexthops);
			SET_FLAG(bnc->flags, BGP_NEXTHOP_PEER_NOTIFIED);
		}
	}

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
		LIST_REMOVE(path, nh_thread);
		path->nexthop->path_count--;
		path->nexthop = NULL;
	}
	if (make) {
		LIST_INSERT_HEAD(&(bnc->paths), path, nh_thread);
		path->nexthop = bnc;
		path->nexthop->path_count++;
	}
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

void bgp_nht_reg_enhe_cap_intfs(struct peer *peer)
{
	struct bgp *bgp;
	struct bgp_nexthop_cache *bnc;
	struct prefix p;
	ifindex_t ifindex = 0;

	if (peer->ifp)
		return;

	bgp = peer->bgp;

	if (!sockunion2hostprefix(&peer->connection->su, &p)) {
		zlog_warn("%s: Unable to convert sockunion to prefix for %s",
			  __func__, peer->host);
		return;
	}

	if (p.family != AF_INET6)
		return;
	/*
	 * Gather the ifindex for if up/down events to be
	 * tagged into this fun
	 */
	if (peer->conf_if &&
	    IN6_IS_ADDR_LINKLOCAL(&peer->connection->su.sin6.sin6_addr))
		ifindex = peer->connection->su.sin6.sin6_scope_id;

	bnc = bnc_find(&bgp->nexthop_cache_table[AFI_IP6], &p, 0, ifindex, false);
	if (!bnc)
		return;

	if (peer != bnc->nht_info)
		return;

	bgp_nht_peer_radv(bnc);
}

void bgp_nht_dereg_enhe_cap_intfs(struct peer *peer)
{
	struct bgp *bgp;
	struct bgp_nexthop_cache *bnc;
	struct nexthop *nhop;
	struct interface *ifp;
	struct prefix p;
	ifindex_t ifindex = 0;

	if (peer->ifp)
		return;

	bgp = peer->bgp;

	if (!sockunion2hostprefix(&peer->connection->su, &p)) {
		zlog_warn("%s: Unable to convert sockunion to prefix for %s",
			  __func__, peer->host);
		return;
	}

	if (p.family != AF_INET6)
		return;
	/*
	 * Gather the ifindex for if up/down events to be
	 * tagged into this fun
	 */
	if (peer->conf_if &&
	    IN6_IS_ADDR_LINKLOCAL(&peer->connection->su.sin6.sin6_addr))
		ifindex = peer->connection->su.sin6.sin6_scope_id;

	bnc = bnc_find(&bgp->nexthop_cache_table[AFI_IP6], &p, 0, ifindex, false);
	if (!bnc)
		return;

	if (peer != bnc->nht_info)
		return;

	for (nhop = bnc->nexthop; nhop; nhop = nhop->next) {
		ifp = if_lookup_by_index(nhop->ifindex, nhop->vrf_id);

		if (!ifp)
			continue;

		zclient_send_interface_radv_req(bgp_zclient, nhop->vrf_id, ifp, 0,
						0);
	}
}
