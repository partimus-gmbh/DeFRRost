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
#include "zebra/zebra_evpn_domain.h"
#include "zebra/zebra_evpn_l2.h"
#include "zebra/zebra_evpn_fdb_wire.h"
#include "zebra/zebra_evpn_mac.h"
#include "zebra/zebra_evpn_neigh.h"
#include "zebra/zebra_evpn_neigh_wire.h"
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
DEFINE_MTYPE_STATIC(ZEBRA, ZEVPN_RCV_DEVMAC, "EVPN local device MAC");
DEFINE_MTYPE_STATIC(ZEBRA, ZEVPN_RCV_DEVIF, "EVPN local device");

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

/*
 * The MACs of the local devices, in any VRF, counted: a peer route for one
 * would move the bridge's local FDB entry to the VXLAN port. Kept by the
 * interface hooks, so a route lookup does not walk the interfaces.
 */
PREDECL_HASH(zebra_evpn_rcv_devmacs);
struct zebra_evpn_rcv_devmac {
	struct zebra_evpn_rcv_devmacs_item item;
	struct ethaddr mac;
	uint32_t count;
	ifindex_t ifindex; /* one of the devices, to name it */
};

static int zebra_evpn_rcv_devmac_cmp(const struct zebra_evpn_rcv_devmac *a,
				     const struct zebra_evpn_rcv_devmac *b)
{
	return memcmp(&a->mac, &b->mac, ETH_ALEN);
}

static uint32_t zebra_evpn_rcv_devmac_hash(const struct zebra_evpn_rcv_devmac *d)
{
	return jhash(&d->mac, ETH_ALEN, 0xde7ace5);
}

DECLARE_HASH(zebra_evpn_rcv_devmacs, struct zebra_evpn_rcv_devmac, item, zebra_evpn_rcv_devmac_cmp,
	     zebra_evpn_rcv_devmac_hash);

static struct zebra_evpn_rcv_devmacs_head zebra_evpn_rcv_devmacs;

/* The MAC each device counts in the index, while the kernel has it. */
PREDECL_HASH(zebra_evpn_rcv_devifs);
struct zebra_evpn_rcv_devif {
	struct zebra_evpn_rcv_devifs_item item;
	const struct interface *ifp;
	struct ethaddr mac;
};

static int zebra_evpn_rcv_devif_cmp(const struct zebra_evpn_rcv_devif *a,
				    const struct zebra_evpn_rcv_devif *b)
{
	return numcmp((uintptr_t)a->ifp, (uintptr_t)b->ifp);
}

static uint32_t zebra_evpn_rcv_devif_hash(const struct zebra_evpn_rcv_devif *d)
{
	uintptr_t v = (uintptr_t)d->ifp;

	return jhash(&v, sizeof(v), 0x1fde71f);
}

DECLARE_HASH(zebra_evpn_rcv_devifs, struct zebra_evpn_rcv_devif, item, zebra_evpn_rcv_devif_cmp,
	     zebra_evpn_rcv_devif_hash);

static struct zebra_evpn_rcv_devifs_head zebra_evpn_rcv_devifs;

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

/* Whether a local device has the MAC, in any VRF, and the name of one. */
static bool zebra_evpn_rcv_device(const struct ethaddr *mac, const char **ifname)
{
	struct zebra_evpn_rcv_devmac ref = { .mac = *mac }, *d;
	struct interface *ifp;

	d = zebra_evpn_rcv_devmacs_find(&zebra_evpn_rcv_devmacs, &ref);
	if (!d)
		return false;
	ifp = if_lookup_by_index_per_ns(zebra_ns_get(), d->ifindex);
	*ifname = ifp ? ifp->name : NULL;
	return true;
}

static void zebra_evpn_rcv_owner_changed_all(const struct ethaddr *mac);

static void zebra_evpn_rcv_devmac_ref(const struct ethaddr *mac, const struct interface *ifp)
{
	struct zebra_evpn_rcv_devmac ref = { .mac = *mac }, *d;

	if (is_zero_mac(mac))
		return;
	d = zebra_evpn_rcv_devmacs_find(&zebra_evpn_rcv_devmacs, &ref);
	if (!d) {
		d = XCALLOC(MTYPE_ZEVPN_RCV_DEVMAC, sizeof(*d));
		d->mac = *mac;
		zebra_evpn_rcv_devmacs_add(&zebra_evpn_rcv_devmacs, d);
	}
	d->ifindex = ifp->ifindex;
	if (d->count++ == 0)
		zebra_evpn_rcv_owner_changed_all(mac);
}

static void zebra_evpn_rcv_devmac_unref(const struct ethaddr *mac)
{
	struct zebra_evpn_rcv_devmac ref = { .mac = *mac }, *d;

	d = zebra_evpn_rcv_devmacs_find(&zebra_evpn_rcv_devmacs, &ref);
	if (!d || --d->count)
		return;
	zebra_evpn_rcv_devmacs_del(&zebra_evpn_rcv_devmacs, d);
	XFREE(MTYPE_ZEVPN_RCV_DEVMAC, d);
	zebra_evpn_rcv_owner_changed_all(mac);
}

/* Drop what ifp counts in the index. */
static void zebra_evpn_rcv_if_drop(const struct interface *ifp)
{
	struct zebra_evpn_rcv_devif ref = { .ifp = ifp }, *d;
	struct ethaddr mac;

	d = zebra_evpn_rcv_devifs_find(&zebra_evpn_rcv_devifs, &ref);
	if (!d)
		return;
	mac = d->mac;
	zebra_evpn_rcv_devifs_del(&zebra_evpn_rcv_devifs, d);
	XFREE(MTYPE_ZEVPN_RCV_DEVIF, d);
	zebra_evpn_rcv_devmac_unref(&mac);
}

void zebra_evpn_rcv_if_update(struct interface *ifp)
{
	struct zebra_evpn_rcv_devif ref = { .ifp = ifp }, *d;
	const struct ethaddr *mac = (const struct ethaddr *)ifp->hw_addr;
	bool want = CHECK_FLAG(ifp->status, ZEBRA_INTERFACE_ACTIVE) &&
		    ifp->hw_addr_len == ETH_ALEN && !is_zero_mac(mac);

	d = zebra_evpn_rcv_devifs_find(&zebra_evpn_rcv_devifs, &ref);
	if (d && want && !memcmp(&d->mac, mac, ETH_ALEN))
		return;
	if (d)
		zebra_evpn_rcv_if_drop(ifp);
	if (!want)
		return;
	d = XCALLOC(MTYPE_ZEVPN_RCV_DEVIF, sizeof(*d));
	d->ifp = ifp;
	d->mac = *mac;
	zebra_evpn_rcv_devifs_add(&zebra_evpn_rcv_devifs, d);
	zebra_evpn_rcv_devmac_ref(mac, ifp);
}

static int zebra_evpn_rcv_if_hw_addr(struct interface *ifp, const uint8_t *old_addr, uint old_len)
{
	zebra_evpn_rcv_if_update(ifp);
	return 0;
}

static int zebra_evpn_rcv_if_del(struct interface *ifp)
{
	zebra_evpn_rcv_if_drop(ifp);
	return 0;
}

void zebra_evpn_rcv_global_init(void)
{
	zebra_evpn_rcv_devmacs_init(&zebra_evpn_rcv_devmacs);
	zebra_evpn_rcv_devifs_init(&zebra_evpn_rcv_devifs);
	hook_register(if_hw_addr, zebra_evpn_rcv_if_hw_addr);
	hook_register(if_del, zebra_evpn_rcv_if_del);
}

void zebra_evpn_rcv_global_terminate(void)
{
	struct zebra_evpn_rcv_devmac *d;
	struct zebra_evpn_rcv_devif *i;

	hook_unregister(if_hw_addr, zebra_evpn_rcv_if_hw_addr);
	hook_unregister(if_del, zebra_evpn_rcv_if_del);
	while ((i = zebra_evpn_rcv_devifs_pop(&zebra_evpn_rcv_devifs)))
		XFREE(MTYPE_ZEVPN_RCV_DEVIF, i);
	zebra_evpn_rcv_devifs_fini(&zebra_evpn_rcv_devifs);
	while ((d = zebra_evpn_rcv_devmacs_pop(&zebra_evpn_rcv_devmacs)))
		XFREE(MTYPE_ZEVPN_RCV_DEVMAC, d);
	zebra_evpn_rcv_devmacs_fini(&zebra_evpn_rcv_devmacs);
}

static bool zebra_evpn_rcv_irb_mac(struct zebra_evpn *zevpn, const struct ethaddr *macaddr,
				   bool *anycast)
{
	struct zebra_mac *mac = zebra_evpn_mac_lookup(zevpn, macaddr);

	if (!mac || !CHECK_FLAG(mac->flags, ZEBRA_MAC_LOCAL) ||
	    !CHECK_FLAG(mac->flags, ZEBRA_MAC_IRB))
		return false;
	*anycast = !!CHECK_FLAG(mac->flags, ZEBRA_MAC_IRB_ANYCAST);
	return true;
}

static bool zebra_evpn_rcv_irb_neigh(const struct zebra_neigh *n)
{
	return n && CHECK_FLAG(n->flags, ZEBRA_NEIGH_LOCAL) &&
	       CHECK_FLAG(n->flags, ZEBRA_NEIGH_IRB);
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
	enum zsvc_mac_delivery delivery = zsvc_vni_mac_delivery(zevpn->vni, mac);
	bool anycast;

	*quiet = false;
	*ifname = NULL;
	/*
	 * A MAC that this node announces for a set: the peer serves the same
	 * set. Up to then the peer's route is let in. Its row waits beneath the
	 * bridge's own entry, and is at hand when the set gives the MAC up.
	 */
	if (delivery == ZSVC_MAC_READY) {
		*quiet = true;
		return ZEBRA_EVPN_RCV_UNIQUE_MAC;
	}
	if (zebra_evpn_rcv_irb_mac(zevpn, mac, &anycast)) {
		*quiet = anycast;
		return ZEBRA_EVPN_RCV_UNIQUE_MAC;
	}
	if (ip && zebra_evpn_rcv_irb_neigh(zebra_evpn_neigh_lookup(zevpn, ip)))
		return ZEBRA_EVPN_RCV_IRB_ADDRESS;
	/*
	 * A device with the MAC that no set delivers holds nothing off. One a
	 * set delivers holds no entry here: the peer's route installs.
	 */
	if (delivery == ZSVC_MAC_NOT_DELIVERED && zebra_evpn_rcv_device(mac, ifname))
		return ZEBRA_EVPN_RCV_DEVICE_MAC;
	return ZEBRA_EVPN_RCV_REASONS;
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
	/* an ES not ready takes nothing, a peer's static entry is not synced */
	if (!zebra_evpn_rem_macip_is_sync(r->flags, &r->esi) ||
	    zebra_evpn_rcv_flags_static(zevpn, r->flags))
		return ZEBRA_EVPN_RCV_NONE;
	return ZEBRA_EVPN_RCV_SYNC;
}

/*
 * Bring what is installed for r in line with what zebra makes of it now.
 * old is r as it was installed when r changed, NULL if only the rules did.
 * A changed outcome, or a sync entry of another MAC, goes before the new
 * one comes: a remote entry moves to its new MAC by itself.
 */
static void zebra_evpn_rcv_route_apply(struct zebra_evpn *zevpn, struct zebra_evpn_rcv_route *r,
				       const struct zebra_evpn_rcv_route *old)
{
	uint8_t now = zebra_evpn_rcv_outcome(zevpn, r);
	bool moved = old && memcmp(&old->mac, &r->mac, ETH_ALEN);

	if (r->applied != ZEBRA_EVPN_RCV_NONE &&
	    (r->applied != now || (moved && now == ZEBRA_EVPN_RCV_SYNC)))
		zebra_evpn_rcv_route_uninstall(zevpn, old ? old : r);
	r->applied = now;
	if (now != ZEBRA_EVPN_RCV_NONE)
		zebra_evpn_rcv_route_install(zevpn, r);
}

/*
 * A peer's route with I for ip replaces the kept one with I and another
 * MAC, see zebra_evpn_rcv.h. The next warning after a quiet interval
 * counts those left out.
 */
static void zebra_evpn_rcv_immutable_conflict(struct zebra_evpn *zevpn, const struct ipaddr *ip,
					      const struct zebra_evpn_rcv_route *old,
					      const struct ethaddr *mac, const struct ipaddr *peer)
{
	struct zebra_evpn_rcv *rcv = &zevpn->rcv;
	time_t now = monotime(NULL);
	char more[48] = "";

	if (rcv->immutable_warned && now - rcv->immutable_warned < ZEBRA_EVPN_RCV_WARN_SECS) {
		rcv->immutable_unlogged++;
		return;
	}
	if (rcv->immutable_unlogged)
		snprintfrr(more, sizeof(more), " (%u more like it not logged)",
			   rcv->immutable_unlogged);
	rcv->immutable_warned = now;
	rcv->immutable_unlogged = 0;
	flog_warn(EC_ZEBRA_EVPN_IMMUTABLE_CONFLICT,
		  "VNI %u: two peer bindings of %pIA with the immutable flag: MAC %pEA from VTEP %pIA replaces MAC %pEA from VTEP %pIA%s",
		  zevpn->vni, ip, mac, peer, &old->mac, &old->peer, more);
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
	if (had && ip && memcmp(&old.mac, mac, ETH_ALEN) &&
	    zebra_evpn_rcv_immutable(zevpn, ip, old.arp_nd) &&
	    zebra_evpn_rcv_immutable(zevpn, ip, arp_nd))
		zebra_evpn_rcv_immutable_conflict(zevpn, ip, &old, mac, peer);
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
}

/*
 * Whether there is an entry without a route kept for it that the withdrawal of
 * ip on mac, or of mac alone, is about: one of a peer that goes to vtep. The
 * row of a MAC is not meant by an address on it that zebra does not have.
 */
static bool zebra_evpn_rcv_entry_is_of(struct zebra_evpn *zevpn, const struct ethaddr *mac,
				       const struct ipaddr *ip, const struct ipaddr *vtep)
{
	const struct zebra_neigh *n;
	const struct zebra_mac *zmac;

	if (ip) {
		n = zebra_evpn_neigh_lookup(zevpn, ip);
		return n && CHECK_FLAG(n->flags, ZEBRA_NEIGH_REMOTE) &&
		       !memcmp(&n->emac, mac, ETH_ALEN) && ipaddr_is_same(&n->r_vtep_ip, vtep);
	}
	zmac = zebra_evpn_mac_lookup(zevpn, mac);
	return zmac && CHECK_FLAG(zmac->flags, ZEBRA_MAC_REMOTE) &&
	       ipaddr_is_same(&zmac->fwd_info.r_vtep_ip, vtep);
}

void zebra_evpn_rcv_remote_del(struct zebra_evpn *zevpn, const struct ethaddr *mac,
			       const struct ipaddr *ip, const struct ipaddr *vtep, uint32_t session)
{
	struct zebra_evpn_rcv_route *r = zebra_evpn_rcv_route_find(zevpn, mac, ip);
	uint16_t ipa_len = ip ? zebra_evpn_rcv_ipa_len(ip) : 0;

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
		if (r->applied != ZEBRA_EVPN_RCV_NONE)
			zebra_evpn_rcv_route_uninstall(zevpn, r);
		zebra_evpn_rcv_route_free(zevpn, r);
		return;
	}
	/*
	 * A binding BGP replaced already: what is still installed of it goes
	 * (the sequence rule may have kept it), the kept one takes its place.
	 */
	zebra_evpn_rem_macip_uninstall(zevpn, mac, ipa_len, ip, vtep);
	if (r->applied != ZEBRA_EVPN_RCV_NONE)
		zebra_evpn_rcv_route_install(zevpn, r);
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
	}
	darr_free(rs);
}

void zebra_evpn_rcv_owner_changed(struct zebra_evpn *zevpn, const struct ethaddr *mac,
				  const struct ipaddr *ip)
{
	struct zebra_evpn_rcv_route **rs = zebra_evpn_rcv_routes_of(zevpn, mac, ip), **rp;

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

static void zebra_evpn_rcv_owner_changed_evpn(struct zebra_evpn *zevpn, void *arg)
{
	zebra_evpn_rcv_owner_changed(zevpn, arg, NULL);
}

static void zebra_evpn_rcv_owner_changed_all(const struct ethaddr *mac)
{
	zevpn_l2_walk(zebra_evpn_rcv_owner_changed_evpn, (void *)mac);
}

/*
 * The route kept for ip that binds it immutably to another MAC than mac,
 * installed as a remote entry: it owns ip against a local learn. zebra's
 * neighbor of ip may have turned local in the meantime by a learn on the
 * route's own MAC, which moved nothing: BGP still has the route selected.
 */
static struct zebra_evpn_rcv_route *zebra_evpn_rcv_immutable_owner(struct zebra_evpn *zevpn,
								   const struct ipaddr *ip,
								   const struct ethaddr *mac)
{
	struct zebra_evpn_rcv_route *r = zebra_evpn_rcv_route_find(zevpn, NULL, ip);

	if (!r || r->applied != ZEBRA_EVPN_RCV_REMOTE || !memcmp(&r->mac, mac, ETH_ALEN) ||
	    !zebra_evpn_rcv_immutable(zevpn, ip, r->arp_nd))
		return NULL;
	return r;
}

/* Why the kernel's neighbor is not learned, ZEBRA_EVPN_RCV_REASONS if it is */
static enum zebra_evpn_rcv_reason zebra_evpn_rcv_local_neigh_reason(struct zebra_evpn *zevpn,
								    struct zebra_neigh *n,
								    const struct ipaddr *ip,
								    const struct ethaddr *mac)
{
	bool anycast;

	if (zebra_evpn_rcv_irb_neigh(n))
		return ZEBRA_EVPN_RCV_LOCAL_IRB_ADDRESS;
	/* the MAC of an IRB device: no host has it, whatever the address */
	if (zebra_evpn_rcv_irb_mac(zevpn, mac, &anycast))
		return ZEBRA_EVPN_RCV_LOCAL_IRB_MAC;
	/* a peer's static address: the kernel learned a host for it anyway */
	if (n && CHECK_FLAG(n->flags, ZEBRA_NEIGH_REMOTE) && n->mac &&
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
	if (owner && !(n && CHECK_FLAG(n->flags, ZEBRA_NEIGH_REMOTE)))
		zebra_evpn_rcv_route_install(zevpn, owner);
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

bool zebra_evpn_rcv_immutable(const struct zebra_evpn *zevpn, const struct ipaddr *ip,
			      uint8_t arp_nd)
{
	if (!ip || IS_IPADDR_NONE(ip) || !CHECK_FLAG(arp_nd, ZEBRA_MACIP_ARP_ND_SEND) ||
	    !CHECK_FLAG(arp_nd, ZEBRA_MACIP_ARP_ND_IMMUTABLE))
		return false;
	return zsvc_vni_arp_nd_honor_immutable(zevpn->vni);
}

bool zebra_evpn_rcv_mac_is_remote_static(const struct zebra_evpn *zevpn,
					 const struct zebra_mac *mac)
{
	uint8_t flags = 0;

	if (CHECK_FLAG(mac->flags, ZEBRA_MAC_STICKY))
		SET_FLAG(flags, ZEBRA_MACIP_TYPE_STICKY);
	if (CHECK_FLAG(mac->flags, ZEBRA_MAC_REMOTE_DEF_GW))
		SET_FLAG(flags, ZEBRA_MACIP_TYPE_GW);
	return zebra_evpn_rcv_flags_static(zevpn, flags);
}

static void zebra_evpn_rcv_gateway_mac(struct hash_bucket *bucket, void *arg)
{
	struct zebra_mac *mac = bucket->data;

	if (CHECK_FLAG(mac->flags, ZEBRA_MAC_REMOTE_DEF_GW))
		zebra_evpn_mac_fwd_changed(mac);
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
		mac = zebra_evpn_mac_lookup(zevpn, &r->mac);
		if (!mac || mac == done || !CHECK_FLAG(mac->flags, ZEBRA_MAC_REMOTE) ||
		    CHECK_FLAG(mac->flags, ZEBRA_MAC_LOCAL) || zebra_evpn_mac_frozen(mac))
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

	frr_each (zebra_evpn_rcv_bymac, &zevpn->rcv.bymac, r)
		if (IS_IPADDR_V6(&r->ip) && !CHECK_FLAG(r->arp_nd, ZEBRA_MACIP_ARP_ND_SEND) &&
		    !CHECK_FLAG(r->flags, ZEBRA_MACIP_TYPE_GW))
			*darr_append(rs) = r;
	darr_foreach_p (rs, rp)
		zebra_evpn_rcv_route_apply(zevpn, *rp, NULL);
	darr_free(rs);
}

/*
 * The routes kept with I (an address and the ARP/ND community with I, see
 * zebra_evpn_rcv_immutable()) under honor, entered now, through the same
 * step as a route update: such a binding gets back the address that a
 * local neighbor took under ignore while BGP still hands zebra the route
 * (the neighbor is not advertised, its MAC is not local). Entering ignore
 * calls nothing: what is installed stays until the host or BGP changes it.
 */
static void zebra_evpn_rcv_immutable_apply(struct zebra_evpn *zevpn)
{
	struct zebra_evpn_rcv_route **rs = NULL, **rp, *r;

	frr_each (zebra_evpn_rcv_bymac, &zevpn->rcv.bymac, r)
		if (!IS_IPADDR_NONE(&r->ip) && CHECK_FLAG(r->arp_nd, ZEBRA_MACIP_ARP_ND_SEND) &&
		    CHECK_FLAG(r->arp_nd, ZEBRA_MACIP_ARP_ND_IMMUTABLE))
			*darr_append(rs) = r;
	darr_foreach_p (rs, rp)
		zebra_evpn_rcv_route_apply(zevpn, *rp, NULL);
	darr_free(rs);
}

static void zebra_evpn_rcv_settings_reconcile_evpn(struct zebra_evpn *zevpn, void *arg)
{
	bool as_static = zsvc_vni_default_gateway_as_static(zevpn->vni);
	bool router = zsvc_vni_arp_nd_default_router(zevpn->vni);
	bool honor = zsvc_vni_arp_nd_honor_immutable(zevpn->vni);

	if (as_static != zevpn->rcv.default_gateway_as_static) {
		zevpn->rcv.default_gateway_as_static = as_static;
		zebra_evpn_rcv_default_gateway_apply(zevpn);
	}
	if (router != zevpn->rcv.default_router) {
		zevpn->rcv.default_router = router;
		zebra_evpn_rcv_default_router_apply(zevpn);
	}
	if (honor != zevpn->rcv.honor_immutable) {
		zevpn->rcv.honor_immutable = honor;
		if (honor)
			zebra_evpn_rcv_immutable_apply(zevpn);
	}
}

void zebra_evpn_rcv_settings_reconcile(void)
{
	zevpn_l2_walk(zebra_evpn_rcv_settings_reconcile_evpn, NULL);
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
	zevpn->rcv.honor_immutable = zsvc_vni_arp_nd_honor_immutable(zevpn->vni);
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
