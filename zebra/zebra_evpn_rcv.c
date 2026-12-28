// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * EVPN receive side, see zebra_evpn_rcv.h for the model.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "darr.h"
#include "if.h"
#include "jhash.h"
#include "memory.h"
#include "stream.h"
#include "vrf.h"

#include "zebra/debug.h"
#include "zebra/zebra_errors.h"
#include "zebra/zebra_evpn.h"
#include "zebra/zebra_evpn_addr_look.h"
#include "zebra/zebra_evpn_domain.h"
#include "zebra/zebra_evpn_l2.h"
#include "zebra/zebra_evpn_fdb_wire.h"
#include "zebra/zebra_evpn_mac.h"
#include "zebra/zebra_evpn_neigh.h"
#include "zebra/zebra_evpn_neigh_wire.h"
#include "zebra/zebra_evpn_own_wire.h"
#include "zebra/rib.h"
#include "zebra/zebra_evpn_rcv.h"
#include "zebra/zebra_evpn_adv.h"
#include "zebra/zebra_evpn_mh.h"
#include "zebra/zebra_ns.h"
#include "zebra/interface.h"
#include "zebra/zebra_services.h"
#include "zebra/zebra_vrf.h"
#include "zebra/zebra_vxlan.h"
#include "zebra/zserv.h"

DEFINE_MTYPE_STATIC(ZEBRA, ZEVPN_RCV_MAC, "EVPN IRB MAC peer paths");
DEFINE_MTYPE_STATIC(ZEBRA, ZEVPN_RCV_ROUTE, "EVPN kept peer route");

static int zebra_evpn_rcv_mac_cmp(const struct zebra_evpn_rcv_mac *a,
				  const struct zebra_evpn_rcv_mac *b)
{
	return memcmp(&a->mac, &b->mac, ETH_ALEN);
}

static uint32_t zebra_evpn_rcv_mac_hash(const struct zebra_evpn_rcv_mac *m)
{
	return jhash(&m->mac, ETH_ALEN, 0x5a17c0de);
}

DECLARE_HASH(zebra_evpn_rcv_macs, struct zebra_evpn_rcv_mac, item, zebra_evpn_rcv_mac_cmp,
	     zebra_evpn_rcv_mac_hash);

/* The binding: the address, the MAC of a MAC-only route. */
static int zebra_evpn_rcv_route_cmp(const struct zebra_evpn_rcv_route *a,
				    const struct zebra_evpn_rcv_route *b)
{
	bool a_mac = IS_IPADDR_NONE(&a->ip), b_mac = IS_IPADDR_NONE(&b->ip);

	if (a_mac != b_mac)
		return a_mac ? -1 : 1;
	if (a_mac)
		return memcmp(&a->mac, &b->mac, ETH_ALEN);
	return ipaddr_cmp(&a->ip, &b->ip);
}

static uint32_t zebra_evpn_rcv_route_hash(const struct zebra_evpn_rcv_route *r)
{
	if (IS_IPADDR_V4(&r->ip))
		return jhash(&r->ip.ipaddr_v4, IPV4_MAX_BYTELEN, 0x9a4c0ffe);
	if (IS_IPADDR_V6(&r->ip))
		return jhash(&r->ip.ipaddr_v6, IPV6_MAX_BYTELEN, 0x9a4c0ffe);
	return jhash(&r->mac, ETH_ALEN, 0x9a4c0ffe);
}

DECLARE_HASH(zebra_evpn_rcv_routes, struct zebra_evpn_rcv_route, item, zebra_evpn_rcv_route_cmp,
	     zebra_evpn_rcv_route_hash);

/* The routes of a MAC in a row, its MAC-only route first (IPADDR_NONE is 0). */
static int zebra_evpn_rcv_bymac_cmp(const struct zebra_evpn_rcv_route *a,
				    const struct zebra_evpn_rcv_route *b)
{
	int r = memcmp(&a->mac, &b->mac, ETH_ALEN);

	if (r)
		return r;
	if (a->ip.ipa_type != b->ip.ipa_type)
		return a->ip.ipa_type < b->ip.ipa_type ? -1 : 1;
	return IS_IPADDR_NONE(&a->ip) ? 0 : ipaddr_cmp(&a->ip, &b->ip);
}

DECLARE_RBTREE_UNIQ(zebra_evpn_rcv_bymac, struct zebra_evpn_rcv_route, mitem,
		    zebra_evpn_rcv_bymac_cmp);

static const char *const zebra_evpn_rcv_reason_names[] = {
	[ZEBRA_EVPN_RCV_UNIQUE_MAC] = "unique-mac",
	[ZEBRA_EVPN_RCV_IRB_ADDRESS] = "irb-address",
	[ZEBRA_EVPN_RCV_DEVICE_MAC] = "device-mac",
	[ZEBRA_EVPN_RCV_LOCAL_IRB_ADDRESS] = "local-irb-address",
	[ZEBRA_EVPN_RCV_LOCAL_REMOTE_STATIC] = "local-remote-static",
	[ZEBRA_EVPN_RCV_LOCAL_IRB_MAC] = "local-irb-mac",
	[ZEBRA_EVPN_RCV_LOCAL_REMOTE_IMMUTABLE] = "local-remote-immutable",
};

static const char *const zebra_evpn_rcv_reason_text[] = {
	[ZEBRA_EVPN_RCV_UNIQUE_MAC] = "a peer's route for this node's unique IRB MAC",
	[ZEBRA_EVPN_RCV_IRB_ADDRESS] = "a peer's route for an IRB address with another MAC",
	[ZEBRA_EVPN_RCV_DEVICE_MAC] = "a peer's route for the MAC of local interface",
	[ZEBRA_EVPN_RCV_LOCAL_IRB_ADDRESS] = "a local neighbor for an IRB address",
	[ZEBRA_EVPN_RCV_LOCAL_REMOTE_STATIC] = "a local claim of a peer's static entry",
	[ZEBRA_EVPN_RCV_LOCAL_IRB_MAC] = "a local neighbor with an IRB MAC",
	[ZEBRA_EVPN_RCV_LOCAL_REMOTE_IMMUTABLE] =
		"a local claim of a peer's immutable binding with another MAC",
};

const char *zebra_evpn_rcv_reason_name(enum zebra_evpn_rcv_reason reason)
{
	return zebra_evpn_rcv_reason_names[reason];
}

/*
 * Count a refusal, remember the offender, warn unless warned lately. vtep:
 * the VTEP of the peer whose route it is (not the forwarding next hop, zero
 * for a route on an ES), NULL for a local claim.
 */
static void zebra_evpn_rcv_refuse(struct zebra_evpn *zevpn, enum zebra_evpn_rcv_reason reason,
				  const struct ethaddr *mac, const struct ipaddr *ip,
				  const struct ipaddr *vtep, const char *ifname)
{
	struct zebra_evpn_rcv *rcv = &zevpn->rcv;
	struct zebra_evpn_rcv_offender *last = &rcv->last;
	time_t now = monotime(NULL);

	rcv->refused[reason]++;
	last->valid = true;
	last->reason = reason;
	last->mac = *mac;
	last->ip = ip ? *ip : (struct ipaddr){ .ipa_type = IPADDR_NONE };
	last->vtep = vtep ? *vtep : (struct ipaddr){ .ipa_type = IPADDR_NONE };
	last->when = time(NULL);

	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("VNI %u: refused %s: MAC %pEA IP %pIA VTEP %pIA%s%s", zevpn->vni,
			   zebra_evpn_rcv_reason_text[reason], mac, &last->ip, &last->vtep,
			   ifname ? " interface " : "", ifname ? ifname : "");

	if (rcv->warned[reason] && now - rcv->warned[reason] < ZEBRA_EVPN_RCV_WARN_SECS)
		return;
	rcv->warned[reason] = now;
	if (vtep)
		flog_warn(EC_ZEBRA_EVPN_RECEIVE_CONFLICT,
			  "VNI %u: ignoring %s%s%s from VTEP %pIA: MAC %pEA%s%pIA (%u so far)",
			  zevpn->vni, zebra_evpn_rcv_reason_text[reason], ifname ? " " : "",
			  ifname ? ifname : "", vtep, mac, ip ? " IP " : "", &last->ip,
			  rcv->refused[reason]);
	else
		flog_warn(EC_ZEBRA_EVPN_RECEIVE_CONFLICT,
			  "VNI %u: not learning %s: MAC %pEA%s%pIA (%u so far)", zevpn->vni,
			  zebra_evpn_rcv_reason_text[reason], mac, ip ? " IP " : "", &last->ip,
			  rcv->refused[reason]);
}

static bool zebra_evpn_rcv_irb_neigh(const struct zebra_neigh *n)
{
	return n && n->now.who == ZADDR_GATEWAY;
}

/*
 * Why zebra refuses a peer route for mac and ip (NULL: MAC-only),
 * ZEBRA_EVPN_RCV_REASONS if it does not. quiet: a peer serving the same
 * anycast set, not counted. ifname: a device with the MAC.
 */
static enum zebra_evpn_rcv_reason zebra_evpn_rcv_classify(struct zebra_evpn *zevpn,
							  const struct ethaddr *mac,
							  const struct ipaddr *ip, bool *quiet,
							  const char **ifname)
{
	ifindex_t device;
	const enum zown_owner owner = zevpn_own_mac(zevpn, mac, &device);
	const struct interface *ifp;

	*ifname = NULL;
	/*
	 * A MAC that this node announces for a set: the peer serves the same
	 * set. Up to then the peer's route is let in. Its row waits beneath the
	 * bridge's own entry, and is at hand when the set gives the MAC up.
	 */
	*quiet = owner == ZOWN_SET_SERVED || owner == ZOWN_SET_ANYCAST;
	if (*quiet || owner == ZOWN_SET_UNIQUE)
		return ZEBRA_EVPN_RCV_UNIQUE_MAC;
	if (ip && zebra_evpn_rcv_irb_neigh(zebra_evpn_neigh_lookup(zevpn, ip)))
		return ZEBRA_EVPN_RCV_IRB_ADDRESS;
	/* one that a set delivers holds no entry here: the peer's route installs */
	if (owner != ZOWN_DEVICE)
		return ZEBRA_EVPN_RCV_REASONS;
	ifp = if_lookup_by_index_per_ns(zebra_ns_get(), device);
	*ifname = ifp ? ifp->name : NULL;
	return ZEBRA_EVPN_RCV_DEVICE_MAC;
}

static uint16_t zebra_evpn_rcv_ipa_len(const struct ipaddr *ip)
{
	if (IS_IPADDR_V4(ip))
		return IPV4_MAX_BYTELEN;
	if (IS_IPADDR_V6(ip))
		return IPV6_MAX_BYTELEN;
	return 0;
}

static struct zebra_evpn_rcv_route *zebra_evpn_rcv_route_find(struct zebra_evpn *zevpn,
							      const struct ethaddr *mac,
							      const struct ipaddr *ip)
{
	struct zebra_evpn_rcv_route ref = {};

	if (mac)
		ref.mac = *mac;
	ref.ip = ip ? *ip : (struct ipaddr){ .ipa_type = IPADDR_NONE };
	return zebra_evpn_rcv_routes_find(&zevpn->rcv.routes, &ref);
}

const struct zebra_evpn_rcv_route *zebra_evpn_rcv_of_address(struct zebra_evpn *zevpn,
							     const struct ipaddr *ip)
{
	return zebra_evpn_rcv_route_find(zevpn, NULL, ip);
}

const struct zebra_evpn_rcv_route *zebra_evpn_rcv_of_neigh(const struct zebra_neigh *n)
{
	const struct zebra_evpn_rcv_route *r = zebra_evpn_rcv_of_address(n->zevpn, &n->ip);

	return r && !memcmp(&r->mac, &n->emac, ETH_ALEN) ? r : NULL;
}

static void zebra_evpn_rcv_route_free(struct zebra_evpn *zevpn, struct zebra_evpn_rcv_route *r)
{
	zebra_evpn_rcv_routes_del(&zevpn->rcv.routes, r);
	zebra_evpn_rcv_bymac_del(&zevpn->rcv.bymac, r);
	XFREE(MTYPE_ZEVPN_RCV_ROUTE, r);
}

/* What zebra makes of a route kept, and its removal. */
static void zebra_evpn_rcv_route_install(struct zebra_evpn *zevpn,
					 const struct zebra_evpn_rcv_route *r)
{
	zebra_evpn_rem_macip_install(zevpn, &r->mac, zebra_evpn_rcv_ipa_len(&r->ip), &r->ip,
				     r->flags, r->arp_nd, r->seq, &r->vtep, &r->peer, &r->esi,
				     r->session);
}

static void zebra_evpn_rcv_route_uninstall(struct zebra_evpn *zevpn,
					   const struct zebra_evpn_rcv_route *r)
{
	zebra_evpn_rem_macip_uninstall(zevpn, &r->mac, zebra_evpn_rcv_ipa_len(&r->ip), &r->ip,
				       &r->vtep);
}

/* What zebra makes of r now, see zebra_evpn_rcv.h. */
static uint8_t zebra_evpn_rcv_outcome(const struct zebra_evpn *zevpn,
				      const struct zebra_evpn_rcv_route *r)
{
	if (r->refused)
		return ZEBRA_EVPN_RCV_NONE;
	if (!CHECK_FLAG(r->flags, ZEBRA_MACIP_TYPE_SYNC_PATH))
		return ZEBRA_EVPN_RCV_REMOTE;
	/* an ES not ready takes nothing, nor a closed form, and a peer's static entry is not synced */
	if (!zebra_evpn_rem_macip_is_sync(r->flags, &r->esi) ||
	    zebra_evpn_es_dp_closed(zebra_evpn_es_find(&r->esi)) ||
	    zebra_evpn_rcv_flags_static(zevpn, r->flags))
		return ZEBRA_EVPN_RCV_NONE;
	return ZEBRA_EVPN_RCV_SYNC;
}

/*
 * Bring what is installed for r in line with what zebra makes of it now.
 * old is r as it was installed when r changed, NULL if only the rules did.
 * A changed outcome, or a sync entry of another MAC, goes before the new
 * one comes: a remote entry moves to its new MAC by itself. The entry of an
 * address with a sync route is made by the look at the end.
 */
static void zebra_evpn_rcv_route_apply(struct zebra_evpn *zevpn, struct zebra_evpn_rcv_route *r,
				       const struct zebra_evpn_rcv_route *old)
{
	uint8_t now = zebra_evpn_rcv_outcome(zevpn, r);
	bool moved = old && memcmp(&old->mac, &r->mac, ETH_ALEN);
	const bool of_address = !IS_IPADDR_NONE(&r->ip);
	/* the peer hears the host at another segment, where its MAC can come later */
	const bool elsewhere = old && memcmp(&old->esi, &r->esi, sizeof(r->esi));

	/* a segment that bgpd does not have takes no word, that is not the peer's doing */
	if (of_address && (now != ZEBRA_EVPN_RCV_NONE || r->refused) &&
	    (now != ZEBRA_EVPN_RCV_SYNC || elsewhere ||
	     CHECK_FLAG(r->flags, ZEBRA_MACIP_TYPE_PROXY_ADVERT)))
		zaddr_peer_ends(zevpn, old ? old : r);
	if (r->applied != ZEBRA_EVPN_RCV_NONE &&
	    (r->applied != now || (moved && now == ZEBRA_EVPN_RCV_SYNC)))
		zebra_evpn_rcv_route_uninstall(zevpn, old ? old : r);
	r->applied = now;
	if (now != ZEBRA_EVPN_RCV_NONE)
		zebra_evpn_rcv_route_install(zevpn, r);
	r->moved = false;
	if (of_address)
		zaddr_look(zevpn, &r->ip);
}

void zebra_evpn_rcv_in_force(struct zebra_evpn *zevpn, const struct zebra_evpn_rcv_route *r)
{
	if (r->applied == ZEBRA_EVPN_RCV_REMOTE)
		zebra_evpn_rcv_route_install(zevpn, r);
}

struct rcv_segment {
	const esi_t *esi;
	/* its port shares no hosts with the peers */
	bool closed;
	/* a darr */
	struct zebra_evpn_rcv_route **routes;
};

static void zebra_evpn_rcv_segment_evpn(struct zebra_evpn *zevpn, void *arg)
{
	struct rcv_segment *segment = arg;
	struct zebra_evpn_rcv_route *r, **i;
	uint8_t now;

	/* that of a MAC in front of those of its addresses */
	frr_each (zebra_evpn_rcv_bymac, &zevpn->rcv.bymac, r) {
		if (!CHECK_FLAG(r->flags, ZEBRA_MACIP_TYPE_SYNC_PATH) ||
		    memcmp(&r->esi, segment->esi, sizeof(r->esi)))
			continue;
		now = zebra_evpn_rcv_outcome(zevpn, r);
		if (now == r->applied)
			continue;
		/*
		 * A segment that bgpd has lost alone still reaches the MACs of its peers: bgpd
		 * says anew where they are, or that they end
		 */
		if (now == ZEBRA_EVPN_RCV_NONE && IS_IPADDR_NONE(&r->ip) && !segment->closed)
			continue;
		*darr_append(segment->routes) = r;
	}
	darr_foreach_p (segment->routes, i)
		zebra_evpn_rcv_route_apply(zevpn, *i, NULL);
	darr_reset(segment->routes);
}

void zebra_evpn_rcv_segment_changed(const esi_t *esi)
{
	const struct zebra_evpn_es *es = zebra_evpn_es_find(esi);
	struct rcv_segment segment = { .esi = esi, .closed = es && zebra_evpn_es_dp_closed(es) };

	zevpn_l2_walk(zebra_evpn_rcv_segment_evpn, &segment);
	darr_free(segment.routes);
}

void zebra_evpn_rcv_mac_in_force(struct zebra_evpn *zevpn, const struct ethaddr *mac,
				 bool remote_alone)
{
	struct zebra_evpn_rcv_route *r = zebra_evpn_rcv_route_find(zevpn, mac, NULL);

	if (!r || !zserv_session_is_open(r->session))
		return;
	if (remote_alone && zebra_evpn_rcv_outcome(zevpn, r) != ZEBRA_EVPN_RCV_REMOTE)
		return;
	zebra_evpn_rcv_route_apply(zevpn, r, NULL);
}

/* The entry says nothing of what has changed from old to r, and its row is looked at for it */
static bool zebra_evpn_rcv_row_follows(struct zebra_evpn *zevpn,
				       const struct zebra_evpn_rcv_route *old,
				       const struct zebra_evpn_rcv_route *r)
{
	const struct zebra_neigh *n = zebra_evpn_neigh_lookup(zevpn, &r->ip);

	if (zebra_evpn_rcv_flags_static(zevpn, old->flags) !=
	    zebra_evpn_rcv_flags_static(zevpn, r->flags))
		return true;
	/* the binding can be immutable now, or not any more */
	if (n && zebra_evpn_neigh_is_remote(n) && old->arp_nd != r->arp_nd)
		return true;
	return n && zebra_evpn_neigh_is_static(n) &&
	       zebra_evpn_rcv_router(zevpn, &r->ip, old->flags, old->arp_nd) !=
		       zebra_evpn_rcv_router(zevpn, &r->ip, r->flags, r->arp_nd);
}

void zebra_evpn_rcv_remote_add(struct zebra_evpn *zevpn, const struct ethaddr *mac,
			       const struct ipaddr *ip, uint8_t flags, uint8_t arp_nd,
			       uint32_t seq, const struct ipaddr *vtep, const esi_t *esi,
			       const struct ipaddr *peer, uint32_t session)
{
	enum zebra_evpn_rcv_reason reason;
	struct zebra_evpn_rcv_route *r, old;
	const char *ifname;
	bool quiet, had;

	if (ip)
		zaddr_take_turn(zevpn, ip);
	r = zebra_evpn_rcv_route_find(zevpn, mac, ip);
	had = !!r;
	if (r && session < r->session)
		return;
	if (r) {
		old = *r;
	} else {
		r = XCALLOC(MTYPE_ZEVPN_RCV_ROUTE, sizeof(*r));
		r->mac = *mac;
		r->ip = ip ? *ip : (struct ipaddr){ .ipa_type = IPADDR_NONE };
		zebra_evpn_rcv_routes_add(&zevpn->rcv.routes, r);
		zebra_evpn_rcv_bymac_add(&zevpn->rcv.bymac, r);
	}
	if (memcmp(&r->mac, mac, ETH_ALEN)) {
		zebra_evpn_rcv_bymac_del(&zevpn->rcv.bymac, r);
		r->mac = *mac;
		zebra_evpn_rcv_bymac_add(&zevpn->rcv.bymac, r);
	}
	r->moved = had && (!ipaddr_is_same(&r->vtep, vtep) || r->seq != seq);
	r->vtep = *vtep;
	r->peer = *peer;
	r->session = session;
	r->flags = flags;
	r->arp_nd = arp_nd;
	r->seq = seq;
	r->esi = esi ? *esi : *zero_esi;

	reason = zebra_evpn_rcv_classify(zevpn, mac, ip, &quiet, &ifname);
	r->refused = reason != ZEBRA_EVPN_RCV_REASONS;
	/* the reports name the peer: vtep is zero for a route on an ES */
	if (r->refused) {
		if (quiet) {
			if (IS_ZEBRA_DEBUG_VXLAN)
				zlog_debug("VNI %u: VTEP %pIA serves anycast MAC %pEA%s%pIA too",
					   zevpn->vni, peer, mac, ip ? " IP " : "",
					   ip ? ip : &(struct ipaddr){});
		} else {
			zebra_evpn_rcv_refuse(zevpn, reason, mac, ip, peer, ifname);
		}
	}
	zebra_evpn_rcv_route_apply(zevpn, r, had ? &old : NULL);
	if (ip && had && zebra_evpn_rcv_row_follows(zevpn, &old, r))
		zneigh_kick(zevpn->binding, ip);
}

/*
 * Whether there is an entry without a route kept for it that the withdrawal of
 * ip on mac, or of mac alone, is about. That of a MAC has to go to vtep, one of
 * an address without a route is nobody's. The row of a MAC is not meant by an
 * address on it that zebra does not have.
 */
static bool zebra_evpn_rcv_entry_is_of(struct zebra_evpn *zevpn, const struct ethaddr *mac,
				       const struct ipaddr *ip, const struct ipaddr *vtep)
{
	const struct zebra_neigh *n;
	const struct zebra_mac *zmac;

	if (ip) {
		n = zebra_evpn_neigh_lookup(zevpn, ip);
		return n && zebra_evpn_neigh_is_remote(n) && !memcmp(&n->emac, mac, ETH_ALEN);
	}
	zmac = zebra_evpn_mac_lookup(zevpn, mac);
	return zmac && zmac->own.remote != ZEVPN_MAC_REMOTE_NONE &&
	       ipaddr_is_same(&zmac->fwd_info.r_vtep_ip, vtep);
}

void zebra_evpn_rcv_remote_del(struct zebra_evpn *zevpn, const struct ethaddr *mac,
			       const struct ipaddr *ip, const struct ipaddr *vtep, uint32_t session)
{
	uint16_t ipa_len = ip ? zebra_evpn_rcv_ipa_len(ip) : 0;
	struct zebra_evpn_rcv_route *r;

	if (ip)
		zaddr_take_turn(zevpn, ip);
	r = zebra_evpn_rcv_route_find(zevpn, mac, ip);

	/* nothing kept (an entry from before a graceful restart): take it out */
	if (!r) {
		if (zebra_evpn_rcv_entry_is_of(zevpn, mac, ip, vtep))
			zebra_evpn_rem_macip_uninstall(zevpn, mac, ipa_len, ip, vtep);
		return;
	}
	/* bgpd knows nothing of what an earlier session said: only that vtep lost the host */
	if (r->session < session &&
	    (memcmp(&r->mac, mac, ETH_ALEN) || !ipaddr_is_same(&r->vtep, vtep)))
		return;
	/* BGP has no path for the prefix any more: the kept route goes */
	if (!memcmp(&r->mac, mac, ETH_ALEN)) {
		if (ip)
			zaddr_peer_ends(zevpn, r);
		if (r->applied != ZEBRA_EVPN_RCV_NONE)
			zebra_evpn_rcv_route_uninstall(zevpn, r);
		zebra_evpn_rcv_route_free(zevpn, r);
		if (ip)
			zaddr_look(zevpn, ip);
		return;
	}
	/*
	 * A binding BGP replaced already: what is still installed of it goes
	 * (the sequence rule may have kept it), the kept one takes its place.
	 */
	zebra_evpn_rem_macip_uninstall(zevpn, mac, ipa_len, ip, vtep);
	if (r->applied != ZEBRA_EVPN_RCV_NONE)
		zebra_evpn_rcv_route_install(zevpn, r);
	if (ip)
		zaddr_look(zevpn, ip);
}

/* The routes kept for mac (ip NULL) or ip, MAC-only first. */
static struct zebra_evpn_rcv_route **zebra_evpn_rcv_routes_of(struct zebra_evpn *zevpn,
							      const struct ethaddr *mac,
							      const struct ipaddr *ip)
{
	struct zebra_evpn_rcv_route ref = {}, **rs = NULL, *r, *from;

	if (ip) {
		r = zebra_evpn_rcv_route_find(zevpn, NULL, ip);
		if (r)
			*darr_append(rs) = r;
		return rs;
	}
	ref.mac = *mac;
	ref.ip.ipa_type = IPADDR_NONE;
	from = zebra_evpn_rcv_bymac_find_gteq(&zevpn->rcv.bymac, &ref);
	frr_each_from (zebra_evpn_rcv_bymac, &zevpn->rcv.bymac, r, from) {
		if (memcmp(&r->mac, mac, ETH_ALEN))
			break;
		*darr_append(rs) = r;
	}
	return rs;
}

uint32_t zebra_evpn_rcv_mac_seq(struct zebra_evpn *zevpn, const struct ethaddr *mac,
				const esi_t *esi)
{
	struct zebra_evpn_rcv_route **routes = zebra_evpn_rcv_routes_of(zevpn, mac, NULL), **i;
	uint32_t seq = 0;

	darr_foreach_p (routes, i) {
		const struct zevpn_hosts_route r = {
			.seq = (*i)->seq,
			.same_segment = !memcmp(&(*i)->esi, esi, sizeof(*esi)),
		};

		if (!(*i)->refused)
			seq = zevpn_hosts_seq(seq, &r, 1);
	}
	darr_free(routes);
	return seq;
}

bool zebra_evpn_rcv_names(struct zebra_evpn *zevpn, const struct ethaddr *mac,
			  const struct ipaddr *ip, int64_t cut)
{
	const struct zebra_evpn_rcv_route *r = zebra_evpn_rcv_route_find(zevpn, mac, ip);

	return r && r->applied == ZEBRA_EVPN_RCV_REMOTE && !rib_session_is_stale(r->session, cut);
}

void zebra_evpn_rcv_owner_taking(struct zebra_evpn *zevpn, const struct ethaddr *mac,
				 const struct ipaddr *ip)
{
	struct zebra_evpn_rcv_route **rs = zebra_evpn_rcv_routes_of(zevpn, mac, ip), **rp;

	/* the engine removes the peer's entry itself */
	darr_foreach_p (rs, rp) {
		(*rp)->refused = true;
		(*rp)->applied = ZEBRA_EVPN_RCV_NONE;
		if (!IS_IPADDR_NONE(&(*rp)->ip))
			zaddr_note(zevpn, &(*rp)->ip);
	}
	darr_free(rs);
}

void zebra_evpn_rcv_note_addresses(struct zebra_evpn *zevpn, const struct ethaddr *mac)
{
	struct zebra_evpn_rcv_route ref = { .mac = *mac, .ip.ipa_type = IPADDR_NONE }, *r, *from;

	from = zebra_evpn_rcv_bymac_find_gteq(&zevpn->rcv.bymac, &ref);
	frr_each_from (zebra_evpn_rcv_bymac, &zevpn->rcv.bymac, r, from) {
		if (memcmp(&r->mac, mac, ETH_ALEN))
			break;
		if (!IS_IPADDR_NONE(&r->ip) && r->applied == ZEBRA_EVPN_RCV_SYNC)
			zaddr_note(zevpn, &r->ip);
	}
}

/* Judge the routes anew, and free the darr of them */
static void zebra_evpn_rcv_judge(struct zebra_evpn *zevpn, struct zebra_evpn_rcv_route **rs)
{
	struct zebra_evpn_rcv_route **rp;

	darr_foreach_p (rs, rp) {
		struct zebra_evpn_rcv_route *r = *rp;
		const struct ipaddr *rip = IS_IPADDR_NONE(&r->ip) ? NULL : &r->ip;
		enum zebra_evpn_rcv_reason reason;
		const char *ifname;
		bool quiet;

		reason = zebra_evpn_rcv_classify(zevpn, &r->mac, rip, &quiet, &ifname);
		if ((reason != ZEBRA_EVPN_RCV_REASONS) == r->refused)
			continue;
		r->refused = reason != ZEBRA_EVPN_RCV_REASONS;
		/* refused from now on, counted as on arrival */
		if (r->refused && !quiet)
			zebra_evpn_rcv_refuse(zevpn, reason, &r->mac, rip, &r->peer, ifname);
		zebra_evpn_rcv_route_apply(zevpn, r, NULL);
	}
	darr_free(rs);
}

void zebra_evpn_rcv_owner_changed(struct zebra_evpn *zevpn, const struct ethaddr *mac,
				  const struct ipaddr *ip)
{
	zebra_evpn_rcv_judge(zevpn, zebra_evpn_rcv_routes_of(zevpn, mac, ip));
}

struct rcv_noted {
	struct zebra_evpn *zevpn;
	struct zebra_evpn_rcv_route **rs; /* darr */
};

static void zebra_evpn_rcv_noted(const struct ethaddr *mac, void *arg)
{
	struct rcv_noted *noted = arg;
	struct zebra_evpn_rcv_route **of = zebra_evpn_rcv_routes_of(noted->zevpn, mac, NULL), **rp;

	darr_foreach_p (of, rp)
		*darr_append(noted->rs) = *rp;
	darr_free(of);
}

void zebra_evpn_rcv_owners_changed(struct zebra_evpn *zevpn, const struct zown_notes_head *notes,
				   const struct zown_place *place, size_t count)
{
	struct rcv_noted noted = { .zevpn = zevpn };
	struct zebra_evpn_rcv_route *r;

	if (zebra_evpn_rcv_bymac_count(&zevpn->rcv.bymac) > count) {
		zown_notes_at(notes, place, zebra_evpn_rcv_noted, &noted);
	} else {
		frr_each (zebra_evpn_rcv_bymac, &zevpn->rcv.bymac, r)
			if (zown_noted(notes, place, &r->mac))
				*darr_append(noted.rs) = r;
	}
	zebra_evpn_rcv_judge(zevpn, noted.rs);
}

bool zebra_evpn_rcv_neigh_claimed(struct zebra_evpn *zevpn, const struct zebra_neigh *n)
{
	const struct zebra_evpn_rcv_route *r;

	if (!zebra_evpn_neigh_is_silent(n) || zaddr_host_answers(n) ||
	    zebra_evpn_neigh_is_static(n))
		return false;
	r = zebra_evpn_rcv_route_find(zevpn, NULL, &n->ip);
	return r && r->applied == ZEBRA_EVPN_RCV_REMOTE && memcmp(&r->mac, &n->emac, ETH_ALEN);
}

void zebra_evpn_rcv_place_changed(struct zebra_evpn *zevpn)
{
	struct zebra_evpn_rcv_route **rs = NULL, *r;

	frr_each (zebra_evpn_rcv_bymac, &zevpn->rcv.bymac, r)
		*darr_append(rs) = r;
	zebra_evpn_rcv_judge(zevpn, rs);
}

/*
 * The route kept for ip that binds it immutably to another MAC than mac,
 * installed as a remote or a sync entry: it owns ip against a local learn.
 * zebra's neighbor of ip may have turned local in the meantime by a learn on
 * the route's own MAC, which moved nothing: BGP still has the route selected.
 */
static struct zebra_evpn_rcv_route *zebra_evpn_rcv_immutable_owner(struct zebra_evpn *zevpn,
								   const struct ipaddr *ip,
								   const struct ethaddr *mac)
{
	struct zebra_evpn_rcv_route *r = zebra_evpn_rcv_route_find(zevpn, NULL, ip);

	if (!r || r->applied == ZEBRA_EVPN_RCV_NONE || !memcmp(&r->mac, mac, ETH_ALEN) ||
	    !zebra_evpn_rcv_immutable(ip, r->arp_nd))
		return NULL;
	return r;
}

bool zebra_evpn_rcv_neigh_static(struct zebra_evpn *zevpn, const struct zebra_neigh *n)
{
	const struct zebra_evpn_rcv_route *r;

	if (!zebra_evpn_neigh_is_remote(n))
		return false;
	if (n->mac && zebra_evpn_rcv_mac_is_remote_static(zevpn, n->mac))
		return true;
	r = zebra_evpn_rcv_route_find(zevpn, NULL, &n->ip);
	return r && r->applied == ZEBRA_EVPN_RCV_REMOTE && !memcmp(&r->mac, &n->emac, ETH_ALEN) &&
	       zebra_evpn_rcv_flags_static(zevpn, r->flags);
}

/* Why the kernel's neighbor is not learned, ZEBRA_EVPN_RCV_REASONS if it is */
static enum zebra_evpn_rcv_reason zebra_evpn_rcv_local_neigh_reason(struct zebra_evpn *zevpn,
								    struct zebra_neigh *n,
								    const struct ipaddr *ip,
								    const struct ethaddr *mac)
{
	if (zebra_evpn_rcv_irb_neigh(n))
		return ZEBRA_EVPN_RCV_LOCAL_IRB_ADDRESS;
	/* the MAC of an IRB device: no host has it, whatever the address */
	if (zevpn_own_mark(zevpn, mac) != ZOWN_MARK_NONE)
		return ZEBRA_EVPN_RCV_LOCAL_IRB_MAC;
	/* a peer's static address: the kernel learned a host for it anyway */
	if (n && zebra_evpn_neigh_is_remote(n) && n->mac &&
	    zebra_evpn_rcv_mac_is_remote_static(zevpn, n->mac))
		return ZEBRA_EVPN_RCV_LOCAL_REMOTE_STATIC;
	/* a peer's immutable binding: the kernel learned a host for it anyway */
	if (zebra_evpn_rcv_immutable_owner(zevpn, ip, mac))
		return ZEBRA_EVPN_RCV_LOCAL_REMOTE_IMMUTABLE;
	return ZEBRA_EVPN_RCV_REASONS;
}

bool zebra_evpn_rcv_local_neigh_refusal(struct zebra_evpn *zevpn, struct zebra_neigh *n,
					const struct ipaddr *ip, const struct ethaddr *mac)
{
	return zebra_evpn_rcv_local_neigh_reason(zevpn, n, ip, mac) != ZEBRA_EVPN_RCV_REASONS;
}

bool zebra_evpn_rcv_local_neigh_refused(struct zebra_evpn *zevpn, struct zebra_neigh *n,
					const struct ipaddr *ip, const struct ethaddr *mac)
{
	struct zebra_evpn_rcv_route *owner = zebra_evpn_rcv_immutable_owner(zevpn, ip, mac);
	enum zebra_evpn_rcv_reason reason = zebra_evpn_rcv_local_neigh_reason(zevpn, n, ip, mac);

	if (reason == ZEBRA_EVPN_RCV_REASONS)
		return false;

	/*
	 * The counter says why. What the kernel gets instead of its binding
	 * depends only on who owns the address, whichever reason counted: an
	 * immutable owner whose neighbor turned local is installed again,
	 * which makes the neighbor its own again.
	 */
	zebra_evpn_rcv_refuse(zevpn, reason, mac, ip, NULL, NULL);
	if (owner && !(n && zebra_evpn_neigh_is_remote(n))) {
		/* the row that the host spoke in names another MAC now */
		if (n && zaddr_is_judged(n))
			n->host = ZADDR_HOST_NONE;
		zaddr_look(zevpn, ip);
	}
	zneigh_refused(zevpn->binding, ip, mac);
	return true;
}

bool zebra_evpn_rcv_flags_static(const struct zebra_evpn *zevpn, uint8_t flags)
{
	if (CHECK_FLAG(flags, ZEBRA_MACIP_TYPE_STICKY))
		return true;
	return CHECK_FLAG(flags, ZEBRA_MACIP_TYPE_GW) &&
	       zsvc_vni_default_gateway_as_static(zevpn->vni);
}

bool zebra_evpn_rcv_router(const struct zebra_evpn *zevpn, const struct ipaddr *ip, uint8_t flags,
			   uint8_t arp_nd)
{
	if (!ip || !IS_IPADDR_V6(ip))
		return false;
	if (CHECK_FLAG(arp_nd, ZEBRA_MACIP_ARP_ND_SEND))
		return !!CHECK_FLAG(arp_nd, ZEBRA_MACIP_ARP_ND_ROUTER);
	if (CHECK_FLAG(flags, ZEBRA_MACIP_TYPE_GW))
		return true;
	return zsvc_vni_arp_nd_default_router(zevpn->vni);
}

bool zebra_evpn_rcv_immutable(const struct ipaddr *ip, uint8_t arp_nd)
{
	return ip && !IS_IPADDR_NONE(ip) && CHECK_FLAG(arp_nd, ZEBRA_MACIP_ARP_ND_IMMUTABLE);
}

bool zebra_evpn_rcv_mac_is_remote_static(const struct zebra_evpn *zevpn,
					 const struct zebra_mac *mac)
{
	uint8_t flags = 0;

	/* a MAC at a port here can be static too */
	if (mac->own.remote == ZEVPN_MAC_REMOTE_NONE)
		return false;
	if (zevpn_mac_is_sticky(&mac->own))
		SET_FLAG(flags, ZEBRA_MACIP_TYPE_STICKY);
	if (mac->own.route_gateway)
		SET_FLAG(flags, ZEBRA_MACIP_TYPE_GW);
	return zebra_evpn_rcv_flags_static(zevpn, flags);
}

bool zebra_evpn_rcv_neigh_bound(struct zebra_evpn *zevpn, const struct zebra_neigh *n)
{
	const struct zebra_evpn_rcv_route *r;

	if (!zebra_evpn_neigh_is_remote(n))
		return false;
	if (zebra_evpn_rcv_neigh_static(zevpn, n))
		return true;
	r = zebra_evpn_rcv_of_neigh(n);
	return r && zebra_evpn_rcv_immutable(&n->ip, r->arp_nd);
}

static void zebra_evpn_rcv_gateway_mac(struct hash_bucket *bucket, void *arg)
{
	struct zebra_mac *mac = bucket->data;

	if (!mac->own.route_gateway)
		return;
	zebra_evpn_mac_fwd_changed(mac);
	zebra_evpn_neigh_of_mac_changed(mac);
}

/*
 * The routes kept with the community under the policy now, through the
 * same step as a route update: a sync route of a local ES is synced unless
 * static, a route a local host beat competes again. A remote MAC is
 * installed again as well, sticky or not, unless frozen as duplicate.
 */
static void zebra_evpn_rcv_default_gateway_apply(struct zebra_evpn *zevpn)
{
	struct zebra_evpn_rcv_route **rs = NULL, **rp, *r;
	const struct zebra_mac *done = NULL;

	/*
	 * Also one that a neighbor keeps without its route. In front of the
	 * routes: those write their MACs' rows at once, which ends what this
	 * asks for. Behind them it would have each row written again.
	 */
	hash_iterate(zevpn->mac_table, zebra_evpn_rcv_gateway_mac, NULL);

	frr_each (zebra_evpn_rcv_bymac, &zevpn->rcv.bymac, r)
		if (CHECK_FLAG(r->flags, ZEBRA_MACIP_TYPE_GW))
			*darr_append(rs) = r;
	darr_foreach_p (rs, rp) {
		struct zebra_mac *mac;

		r = *rp;
		zebra_evpn_rcv_route_apply(zevpn, r, NULL);
		if (r->applied != ZEBRA_EVPN_RCV_REMOTE)
			continue;
		if (!IS_IPADDR_NONE(&r->ip))
			zneigh_kick(zevpn->binding, &r->ip);
		mac = zebra_evpn_mac_lookup(zevpn, &r->mac);
		if (!mac || mac == done || mac->own.remote == ZEVPN_MAC_REMOTE_NONE ||
		    zebra_evpn_mac_frozen(mac))
			continue;
		done = mac;
		zebra_evpn_mac_fwd_changed(mac);
	}
	darr_free(rs);
}

/*
 * The routes kept whose neighbor takes the default R (IPv6, neither an
 * ARP/ND nor the Default Gateway community, see zebra_evpn_rcv_router())
 * under the default now, through the same step as a route update: a
 * remote or sync neighbor whose R changes is installed again.
 */
static void zebra_evpn_rcv_default_router_apply(struct zebra_evpn *zevpn)
{
	struct zebra_evpn_rcv_route **rs = NULL, **rp, *r;
	const struct zebra_neigh *n;

	frr_each (zebra_evpn_rcv_bymac, &zevpn->rcv.bymac, r)
		if (IS_IPADDR_V6(&r->ip) && !CHECK_FLAG(r->arp_nd, ZEBRA_MACIP_ARP_ND_SEND) &&
		    !CHECK_FLAG(r->flags, ZEBRA_MACIP_TYPE_GW))
			*darr_append(rs) = r;
	darr_foreach_p (rs, rp) {
		zebra_evpn_rcv_route_apply(zevpn, *rp, NULL);
		/* its peer gives it another R now */
		n = zebra_evpn_neigh_lookup(zevpn, &(*rp)->ip);
		if (n && zebra_evpn_neigh_is_static(n))
			zneigh_kick(zevpn->binding, &n->ip);
	}
	darr_free(rs);
}

static void zebra_evpn_rcv_settings_reconcile_evpn(struct zebra_evpn *zevpn, void *arg)
{
	bool as_static = zsvc_vni_default_gateway_as_static(zevpn->vni);
	bool router = zsvc_vni_arp_nd_default_router(zevpn->vni);

	if (as_static != zevpn->rcv.default_gateway_as_static) {
		zevpn->rcv.default_gateway_as_static = as_static;
		zebra_evpn_rcv_default_gateway_apply(zevpn);
	}
	if (router != zevpn->rcv.default_router) {
		zevpn->rcv.default_router = router;
		zebra_evpn_rcv_default_router_apply(zevpn);
	}
}

void zebra_evpn_rcv_settings_reconcile(void)
{
	zevpn_l2_walk(zebra_evpn_rcv_settings_reconcile_evpn, NULL);
}

/* Whether the MAC-only route kept for mac is what zebra has for it, or why not */
static enum zebra_evpn_rcv_force zebra_evpn_rcv_route_force(const struct zebra_evpn *zevpn,
							    const struct zebra_evpn_rcv_route *r,
							    const struct zebra_mac *mac)
{
	const uint8_t outcome = zebra_evpn_rcv_outcome(zevpn, r);

	if (r->refused)
		return ZEBRA_EVPN_RCV_OWN_MAC;
	if (outcome == ZEBRA_EVPN_RCV_NONE)
		return zebra_evpn_rcv_flags_static(zevpn, r->flags)
			       ? ZEBRA_EVPN_RCV_STATIC_ON_SEGMENT
			       : ZEBRA_EVPN_RCV_SEGMENT_NOT_READY;
	if (r->applied == outcome && zebra_evpn_mac_route_has(mac))
		return ZEBRA_EVPN_RCV_IN_FORCE;
	return zevpn_mac_at_node(&mac->own) ? ZEBRA_EVPN_RCV_HOST : ZEBRA_EVPN_RCV_WAITING;
}

void zebra_evpn_rcv_route_show(struct vty *vty, json_object *json, const struct zebra_mac *mac)
{
	static const struct {
		const char *word;
		const char *text;
	} reasons[] = {
		[ZEBRA_EVPN_RCV_OWN_MAC] = { "ownMac", "the MAC is this node's own" },
		[ZEBRA_EVPN_RCV_STATIC_ON_SEGMENT] = { "staticOnSegment",
						       "a static MAC of a segment of this node" },
		[ZEBRA_EVPN_RCV_SEGMENT_NOT_READY] = { "segmentNotReady",
						       "the segment is not ready" },
		[ZEBRA_EVPN_RCV_HOST] = { "host", "a host is here with the MAC" },
		[ZEBRA_EVPN_RCV_WAITING] = { "waiting", "bgpd has to say it again" },
	};
	const struct zebra_evpn_rcv_route *r = zebra_evpn_rcv_route_find(mac->zevpn, &mac->macaddr,
									 NULL);
	const bool on_segment = r && memcmp(&r->esi, zero_esi, sizeof(r->esi));
	enum zebra_evpn_rcv_force force;
	char esi[ESI_STR_LEN];
	json_object *json_route;

	if (!r)
		return;
	force = zebra_evpn_rcv_route_force(mac->zevpn, r, mac);
	if (!json) {
		vty_out(vty, " BGP route: VTEP %pIA", &r->peer);
		if (on_segment)
			vty_out(vty, " ESI %s", esi_to_str(&r->esi, esi, sizeof(esi)));
		vty_out(vty, " Seq: %u", r->seq);
		if (force == ZEBRA_EVPN_RCV_IN_FORCE)
			vty_out(vty, " in force\n");
		else
			vty_out(vty, " not in force: %s\n", reasons[force].text);
		return;
	}
	json_route = json_object_new_object();
	json_object_string_addf(json_route, "vtep", "%pIA", &r->peer);
	if (on_segment)
		json_object_string_add(json_route, "esi", esi_to_str(&r->esi, esi, sizeof(esi)));
	json_object_int_add(json_route, "mmSeqNum", r->seq);
	json_object_boolean_add(json_route, "inForce", force == ZEBRA_EVPN_RCV_IN_FORCE);
	if (force != ZEBRA_EVPN_RCV_IN_FORCE)
		json_object_string_add(json_route, "reason", reasons[force].word);
	json_object_object_add(json, "bgpRoute", json_route);
}

void zebra_evpn_rcv_local_claim(struct zebra_evpn *zevpn, const struct ethaddr *mac,
				const struct ipaddr *ip)
{
	zebra_evpn_rcv_refuse(zevpn, ZEBRA_EVPN_RCV_LOCAL_REMOTE_STATIC, mac, ip, NULL, NULL);
}

void zebra_evpn_rcv_init(struct zebra_evpn *zevpn)
{
	zebra_evpn_rcv_macs_init(&zevpn->rcv.macs);
	zebra_evpn_rcv_routes_init(&zevpn->rcv.routes);
	zebra_evpn_rcv_bymac_init(&zevpn->rcv.bymac);
	zevpn->rcv.default_gateway_as_static = zsvc_vni_default_gateway_as_static(zevpn->vni);
	zevpn->rcv.default_router = zsvc_vni_arp_nd_default_router(zevpn->vni);
}

static void zebra_evpn_rcv_mac_free(struct zebra_evpn_rcv_mac *m)
{
	darr_free(m->paths);
	XFREE(MTYPE_ZEVPN_RCV_MAC, m);
}

/* Go on from the bucket of the last one: from the first each time costs by the square */
static void zebra_evpn_rcv_empty(struct zebra_evpn *zevpn)
{
	struct zebra_evpn_rcv_mac *m;
	struct zebra_evpn_rcv_route *r;
	uint32_t bucket = 0;

	while ((m = zebra_evpn_rcv_macs_pop_all(&zevpn->rcv.macs, &bucket)))
		zebra_evpn_rcv_mac_free(m);
	zebra_evpn_rcv_macs_fini(&zevpn->rcv.macs);

	bucket = 0;
	while ((r = zebra_evpn_rcv_routes_pop_all(&zevpn->rcv.routes, &bucket))) {
		zebra_evpn_rcv_bymac_del(&zevpn->rcv.bymac, r);
		XFREE(MTYPE_ZEVPN_RCV_ROUTE, r);
	}
	zebra_evpn_rcv_routes_fini(&zevpn->rcv.routes);
}

void zebra_evpn_rcv_flush(struct zebra_evpn *zevpn)
{
	bool had = zebra_evpn_rcv_macs_count(&zevpn->rcv.macs);
	struct zebra_evpn_rcv_route *r;

	/* as if each peer had taken its word back */
	frr_each (zebra_evpn_rcv_bymac, &zevpn->rcv.bymac, r) {
		if (IS_IPADDR_NONE(&r->ip) || r->applied != ZEBRA_EVPN_RCV_SYNC)
			continue;
		zaddr_peer_ends(zevpn, r);
		zaddr_note(zevpn, &r->ip);
	}
	zebra_evpn_rcv_empty(zevpn);
	zebra_evpn_rcv_macs_init(&zevpn->rcv.macs);
	zebra_evpn_rcv_routes_init(&zevpn->rcv.routes);
	/* the anycast sets compare their peers again */
	if (had)
		zebra_evpn_adv_schedule(zevpn, false);
}

void zebra_evpn_rcv_cleanup(struct zebra_evpn *zevpn)
{
	zebra_evpn_rcv_empty(zevpn);
	zebra_evpn_rcv_bymac_fini(&zevpn->rcv.bymac);
}

const struct zebra_evpn_rcv_path *zebra_evpn_rcv_paths(struct zebra_evpn *zevpn,
						       const struct ethaddr *mac)
{
	struct zebra_evpn_rcv_mac ref = { .mac = *mac }, *m;

	m = zebra_evpn_rcv_macs_find(&zevpn->rcv.macs, &ref);
	return m ? m->paths : NULL;
}

bool zebra_evpn_rcv_paths_complete(struct zebra_evpn *zevpn, const struct ethaddr *mac)
{
	struct zebra_evpn_rcv_mac ref = { .mac = *mac }, *m;

	m = zebra_evpn_rcv_macs_find(&zevpn->rcv.macs, &ref);
	return !m || !m->incomplete;
}

static bool zebra_evpn_rcv_path_in(const struct zebra_evpn_rcv_path *paths,
				   const struct zebra_evpn_rcv_path *path)
{
	const struct zebra_evpn_rcv_path *p;

	darr_foreach_p (paths, p)
		if (ipaddr_is_same(&p->vtep, &path->vtep) &&
		    !memcmp(&p->mac, &path->mac, ETH_ALEN) && ipaddr_is_same(&p->ip, &path->ip))
			return true;
	return false;
}

/* Replace the peers' paths of a MAC, an empty list drops the MAC. */
static void zebra_evpn_rcv_paths_set(struct zebra_evpn *zevpn, const struct ethaddr *mac,
				     struct zebra_evpn_rcv_path *paths, bool incomplete,
				     uint32_t session)
{
	struct zebra_evpn_rcv_mac ref = { .mac = *mac }, *m;
	const struct zebra_evpn_rcv_path *path;

	m = zebra_evpn_rcv_macs_find(&zevpn->rcv.macs, &ref);

	/* a new claim of one of the MAC's addresses with another MAC */
	darr_foreach_p (paths, path)
		if (memcmp(&path->mac, mac, ETH_ALEN) &&
		    !zebra_evpn_rcv_path_in(m ? m->paths : NULL, path))
			zebra_evpn_rcv_refuse(zevpn, ZEBRA_EVPN_RCV_IRB_ADDRESS, &path->mac,
					      &path->ip, &path->vtep, NULL);

	if (!darr_len(paths)) {
		darr_free(paths);
		if (m) {
			zebra_evpn_rcv_macs_del(&zevpn->rcv.macs, m);
			zebra_evpn_rcv_mac_free(m);
			zebra_evpn_adv_schedule(zevpn, false);
		}
		return;
	}
	if (!m) {
		m = XCALLOC(MTYPE_ZEVPN_RCV_MAC, sizeof(*m));
		m->mac = *mac;
		zebra_evpn_rcv_macs_add(&zevpn->rcv.macs, m);
	}
	darr_free(m->paths);
	m->paths = paths;
	m->incomplete = incomplete;
	m->session = session;
	/* the anycast sets compare their peers after the pass */
	zebra_evpn_adv_schedule(zevpn, false);
}

void zebra_evpn_rcv_routes_end(struct zebra_evpn *zevpn, int64_t cut, unsigned int *left)
{
	struct zebra_evpn_rcv_route *r;

	frr_each_safe (zebra_evpn_rcv_bymac, &zevpn->rcv.bymac, r) {
		struct zebra_evpn_rcv_route gone = *r;

		if (zebra_evpn_sweep_turn_over(left))
			return;
		if (!rib_session_is_stale(r->session, cut))
			continue;
		zebra_evpn_sweep_row_ends(left);
		zebra_evpn_rcv_remote_del(zevpn, &gone.mac,
					  IS_IPADDR_NONE(&gone.ip) ? NULL : &gone.ip, &gone.vtep,
					  gone.session);
	}
}

void zebra_evpn_rcv_peers_end(struct zebra_evpn *zevpn, int64_t cut, unsigned int *left)
{
	struct zebra_evpn_rcv_mac *m;

	frr_each_safe (zebra_evpn_rcv_macs, &zevpn->rcv.macs, m) {
		struct ethaddr mac = m->mac;

		if (zebra_evpn_sweep_turn_over(left))
			return;
		if (!rib_session_is_stale(m->session, cut))
			continue;
		zebra_evpn_sweep_row_ends(left);
		zebra_evpn_rcv_paths_set(zevpn, &mac, NULL, false, 0);
	}
}

/* A path's address as in MACIP ADD: length 0 (MAC-only), 4 or 16. */
static bool zebra_evpn_rcv_get_ip(struct stream *s, struct ipaddr *ip)
{
	uint16_t len;

	memset(ip, 0, sizeof(*ip));
	if (!stream_getw2(s, &len))
		return false;
	switch (len) {
	case 0:
		ip->ipa_type = IPADDR_NONE;
		return true;
	case IPV4_MAX_BYTELEN:
		ip->ipa_type = IPADDR_V4;
		break;
	case IPV6_MAX_BYTELEN:
		ip->ipa_type = IPADDR_V6;
		break;
	default:
		return false;
	}
	return stream_get2(&ip->ip.addr, s, len);
}

void zebra_evpn_rcv_zapi_peers(ZAPI_HANDLER_ARGS)
{
	struct zebra_evpn_rcv_path *paths = NULL;
	struct zapi_evpn_name name;
	struct zebra_evpn *zevpn;
	uint64_t incarnation;
	struct ethaddr mac;
	uint16_t count;
	uint8_t complete;
	vni_t vni;

	if (!zebra_evpn_on_vrf(zvrf))
		return;

	if (!zapi_evpn_name_decode(msg, &name) || !stream_get2(&mac.octet, msg, ETH_ALEN) ||
	    !stream_getw2(msg, &count) || !stream_getc2(msg, &complete))
		return;
	for (uint i = 0; i < count; i++) {
		struct zebra_evpn_rcv_path *p = darr_append(paths);

		if (!stream_get_ipaddr(msg, &p->vtep) ||
		    !stream_get2(&p->mac.octet, msg, ETH_ALEN) ||
		    !zebra_evpn_rcv_get_ip(msg, &p->ip) || !stream_getc2(msg, &p->flags) ||
		    !stream_getl2(msg, &p->seq)) {
			darr_free(paths);
			return;
		}
	}

	vni = name.wire.vni;
	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("Recv MACIP PEERS VNI %u MAC %pEA paths %u%s from %s", vni, &mac, count,
			   complete ? "" : " (incomplete)", zebra_route_string(client->proto));

	/* applied here and now: to the instance of this life, if it is there */
	incarnation = zevpn_msg_applied(ZAPI_EVPN_L2, &name, "MACIP PEERS");
	zevpn = incarnation ? zebra_evpn_lookup(vni) : NULL;
	if (!zevpn || zevpn->incarnation != incarnation) {
		darr_free(paths);
		return;
	}
	zebra_evpn_rcv_paths_set(zevpn, &mac, paths, !complete, zserv_client_number(client));
}
