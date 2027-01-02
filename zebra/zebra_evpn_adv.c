// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * EVPN advertisement of the IRB address sets configured in frr-services,
 * see zebra_evpn_adv.h for the model.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "darr.h"
#include "hash.h"
#include "if.h"
#include "memory.h"
#include "prefix.h"
#include "stream.h"
#include "frrevent.h"

#include "zebra/debug.h"
#include "zebra/interface.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_vrf.h"
#include "zebra/zebra_vxlan.h"
#include "zebra/zebra_vxlan_private.h"
#include "zebra/zebra_vxlan_if.h"
#include "zebra/zebra_evpn.h"
#include "zebra/zebra_evpn_adv.h"
#include "zebra/zebra_evpn_l2.h"
#include "zebra/zebra_evpn_rcv.h"
#include "zebra/zebra_evpn_mac.h"
#include "zebra/zebra_evpn_neigh.h"
#include "zebra/zebra_evpn_mh.h"
#include "zebra/zebra_evpn_adapter_dev.h"
#include "zebra/zebra_services.h"
#include "zebra/zserv.h"

DEFINE_MTYPE_STATIC(ZEBRA, ZEVPN_ADV, "EVPN IRB advertisement entry");

DECLARE_DLIST(zebra_evpn_adv_list, struct zebra_evpn_adv_entry, item);
DECLARE_DLIST(zebra_evpn_adv_pending, struct zebra_evpn, adv.pending_item);

/* EVPNs waiting for the next pass, and the pass itself */
static struct zebra_evpn_adv_pending_head adv_pending = INIT_DLIST(adv_pending);
static struct event *adv_run_ev;
/* A disagreement waits for its hold time: evaluate everything again. */
static struct event *adv_warn_ev;
/* the time adv_warn_ev is planned for */
static time_t adv_warn_at;
/* Shutdown: the services store frees its objects after the EVPN VRF. */
static bool adv_terminating;

void zebra_evpn_adv_init(struct zebra_evpn *zevpn)
{
	zebra_evpn_adv_list_init(&zevpn->adv.applied);
}

static void zebra_evpn_adv_list_flush(struct zebra_evpn_adv_list_head *head)
{
	struct zebra_evpn_adv_entry *entry;

	while ((entry = zebra_evpn_adv_list_pop(head)))
		XFREE(MTYPE_ZEVPN_ADV, entry);
}

static void zebra_evpn_adv_held_free(struct zebra_evpn_adv_hold **held)
{
	struct zebra_evpn_adv_hold *h;

	darr_foreach_p (*held, h)
		darr_free(h->ips);
	darr_free(*held);
}

void zebra_evpn_adv_cleanup(struct zebra_evpn *zevpn)
{
	if (zevpn->adv.pending) {
		zebra_evpn_adv_pending_del(&adv_pending, zevpn);
		zevpn->adv.pending = false;
	}
	zebra_evpn_adv_list_flush(&zevpn->adv.applied);
	zebra_evpn_adv_list_fini(&zevpn->adv.applied);
	zebra_evpn_adv_held_free(&zevpn->adv.held);
}

static struct zebra_evpn_adv_hold *zebra_evpn_adv_hold_find(struct zebra_evpn_adv_hold *held,
							    const struct ethaddr *mac)
{
	struct zebra_evpn_adv_hold *h;

	darr_foreach_p (held, h)
		if (!memcmp(&h->mac, mac, ETH_ALEN))
			return h;
	return NULL;
}

static bool zebra_evpn_adv_ip_in(const struct ipaddr *ips, const struct ipaddr *ip)
{
	const struct ipaddr *i;

	darr_foreach_p (ips, i)
		if (ipaddr_is_same(i, ip))
			return true;
	return false;
}

static bool zebra_evpn_adv_hold_same(const struct zebra_evpn_adv_hold *a,
				     const struct zebra_evpn_adv_hold *b)
{
	const struct ipaddr *i;

	if (darr_len(a->ips) != darr_len(b->ips))
		return false;
	darr_foreach_p (a->ips, i)
		if (!zebra_evpn_adv_ip_in(b->ips, i))
			return false;
	return true;
}

/*
 * ZEBRA_EVPN_IRB_HOLD: the name of the instance, MAC, flags (ZEBRA_EVPN_IRB_HOLD_*), the
 * addresses held with it, ZEBRA_EVPN_IRB_HOLD_CHUNK at most per message.
 */
static void zebra_evpn_adv_hold_send(struct zebra_evpn *zevpn, const struct ethaddr *mac,
				     bool held, const struct ipaddr *ips)
{
	struct zserv *client = zserv_find_client(ZEBRA_ROUTE_BGP, 0);
	uint n = darr_len(ips), off = 0;
	struct stream *s;

	if (!client)
		return;
	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("Send IRB HOLD VNI %u MAC %pEA%s addresses %u to %s", zevpn->vni, mac,
			   held ? "" : " (released)", n, zebra_route_string(client->proto));
	do {
		uint cnt = MIN(n - off, ZEBRA_EVPN_IRB_HOLD_CHUNK);
		uint8_t flags = 0;

		if (held)
			SET_FLAG(flags, ZEBRA_EVPN_IRB_HOLD_HELD);
		if (!off)
			SET_FLAG(flags, ZEBRA_EVPN_IRB_HOLD_FIRST);
		if (off + cnt == n)
			SET_FLAG(flags, ZEBRA_EVPN_IRB_HOLD_LAST);
		s = stream_new(ZEBRA_MAX_PACKET_SIZ);
		zclient_create_header(s, ZEBRA_EVPN_IRB_HOLD, zebra_vrf_get_evpn_id());
		zebra_evpn_name_put(s, zevpn);
		stream_put(s, mac, ETH_ALEN);
		stream_putc(s, flags);
		stream_putw(s, cnt);
		for (uint i = off; i < off + cnt; i++)
			stream_put_ipaddr(s, &ips[i]);
		stream_putw_at(s, 0, stream_get_endp(s));
		zserv_send_message(client, s);
		off += cnt;
	} while (off < n);
}

/*
 * Tell bgpd what the sets hold now, the applied entries exported or not:
 * every MAC and address that changed, all of them on a replay.
 */
static void zebra_evpn_adv_hold_sync(struct zebra_evpn *zevpn, bool replay)
{
	struct zebra_evpn_adv_hold *held = NULL, *h, *old;
	struct zebra_evpn_adv_entry *entry;

	frr_each (zebra_evpn_adv_list, &zevpn->adv.applied, entry) {
		h = zebra_evpn_adv_hold_find(held, &entry->macaddr);
		if (!h) {
			h = darr_append(held);
			*h = (struct zebra_evpn_adv_hold){ .mac = entry->macaddr };
		}
		if (!entry->mac_only && !IS_IPADDR_NONE(&entry->ip) &&
		    !zebra_evpn_adv_ip_in(h->ips, &entry->ip))
			*darr_append(h->ips) = entry->ip;
	}
	darr_foreach_p (zevpn->adv.held, old)
		if (!zebra_evpn_adv_hold_find(held, &old->mac))
			zebra_evpn_adv_hold_send(zevpn, &old->mac, false, NULL);
	darr_foreach_p (held, h) {
		old = zebra_evpn_adv_hold_find(zevpn->adv.held, &h->mac);
		if (replay || !old || !zebra_evpn_adv_hold_same(old, h))
			zebra_evpn_adv_hold_send(zevpn, &h->mac, true, h->ips);
	}
	zebra_evpn_adv_held_free(&zevpn->adv.held);
	zevpn->adv.held = held;
}

/* Counterpart of ref in another set: MAC/IP entries by IP, MAC-only by MAC. */
static struct zebra_evpn_adv_entry *
zebra_evpn_adv_entry_match(struct zebra_evpn_adv_list_head *head,
			   const struct zebra_evpn_adv_entry *ref)
{
	struct zebra_evpn_adv_entry *entry;

	frr_each (zebra_evpn_adv_list, head, entry) {
		if (entry->mac_only != ref->mac_only)
			continue;
		if (ref->mac_only) {
			if (!memcmp(&entry->macaddr, &ref->macaddr, ETH_ALEN))
				return entry;
		} else if (ipaddr_is_same(&entry->ip, &ref->ip)) {
			return entry;
		}
	}
	return NULL;
}

static bool zebra_evpn_adv_entry_same(const struct zebra_evpn_adv_entry *a,
				      const struct zebra_evpn_adv_entry *b)
{
	return a->ifindex == b->ifindex && !memcmp(&a->macaddr, &b->macaddr, ETH_ALEN) &&
	       a->unique == b->unique && a->anycast == b->anycast && a->router == b->router &&
	       a->export == b->export && a->arp_nd == b->arp_nd;
}

/*
 * Collect a desired entry. The first set claiming an IP wins, an EVPN
 * advertises one MAC binding per IP; a MAC gets one MAC-only route.
 */
static void zebra_evpn_adv_desired_add(const struct zsvc_adv_entry *e, void *arg)
{
	struct zebra_evpn_adv_list_head *desired = arg;
	struct zebra_evpn_adv_entry *entry, ref = {
		.macaddr = e->mac,
		.ip = e->ip,
		.mac_only = e->mac_only,
	};

	if (zebra_evpn_adv_entry_match(desired, &ref))
		return;

	entry = XCALLOC(MTYPE_ZEVPN_ADV, sizeof(*entry));
	entry->ifindex = e->ifindex;
	entry->macaddr = e->mac;
	entry->ip = e->mac_only ? (struct ipaddr){ .ipa_type = IPADDR_NONE } : e->ip;
	entry->mac_only = e->mac_only;
	entry->export = e->export;
	entry->unique = e->unique;
	entry->anycast = e->anycast;
	entry->router = e->router && IS_IPADDR_V6(&e->ip);
	entry->arp_nd = e->arp_nd;
	zebra_evpn_adv_list_add_tail(desired, entry);
}

/* The IRB MAC of an entry, local on the device that carries it. */
static struct zebra_mac *zebra_evpn_adv_mac_set(struct zebra_evpn *zevpn,
						const struct zebra_evpn_adv_entry *entry)
{
	struct zebra_if *zif = zevpn->binding->vxlan_if ? zevpn->binding->vxlan_if->info : NULL;
	struct zebra_vxlan_vni *vni = zif ? zebra_vxlan_if_vni_find(zif, zevpn->vni) : NULL;
	struct zebra_mac *mac;

	mac = zebra_evpn_mac_lookup(zevpn, &entry->macaddr);
	bool was_irb;

	if (!mac)
		mac = zebra_evpn_mac_add(zevpn, &entry->macaddr);

	mac->restored = false;
	was_irb = CHECK_FLAG(mac->flags, ZEBRA_MAC_IRB) && CHECK_FLAG(mac->flags, ZEBRA_MAC_LOCAL);
	/*
	 * The MAC's owner until now lets go first, its neighbors included: a
	 * peer (nothing in the kernel replaces its entry), a host or a peer
	 * on a local ES. What the duplicate detection knew of it goes too.
	 */
	zebra_evpn_rcv_owner_taking(zevpn, &entry->macaddr, NULL);
	if (!was_irb) {
		zebra_evpn_neigh_release_mac(zevpn, mac);
		zebra_evpn_mac_dad_clear(mac);
	}
	zebra_evpn_mac_remote_release(zevpn, mac);
	zebra_evpn_mac_local_release(zevpn, mac);
	zebra_evpn_mac_clear_fwd_info(mac);
	SET_FLAG(mac->flags, ZEBRA_MAC_LOCAL | ZEBRA_MAC_AUTO | ZEBRA_MAC_IRB);
	if (entry->anycast)
		SET_FLAG(mac->flags, ZEBRA_MAC_IRB_ANYCAST);
	else
		UNSET_FLAG(mac->flags, ZEBRA_MAC_IRB_ANYCAST);
	mac->fwd_info.local.ifindex = entry->ifindex;
	mac->fwd_info.local.vid = zebra_vxlan_if_fdb_vid(zif, vni);
	/* a set's MAC is static, it does not move: sequence 0, as its routes say */
	mac->loc_seq = 0;
	zebra_evpn_mac_fwd_changed(mac);
	/* the peers' routes on the MAC are refused from now on */
	if (!was_irb)
		zebra_evpn_rcv_owner_changed(zevpn, &entry->macaddr, NULL);
	return mac;
}

/* After the last IRB use of a MAC: drop it unless something else uses it. */
/* A set still uses the MAC: its MAC-only route or one of its addresses. */
static bool zebra_evpn_adv_mac_in_use(const struct zebra_mac *mac)
{
	const struct zebra_neigh *n;
	struct listnode *node;

	if (CHECK_FLAG(mac->flags, ZEBRA_MAC_IRB_MAC_ONLY))
		return true;
	for (ALL_LIST_ELEMENTS_RO(mac->neigh_list, node, n))
		if (CHECK_FLAG(n->flags, ZEBRA_NEIGH_IRB))
			return true;
	return false;
}

static void zebra_evpn_adv_mac_release(struct zebra_evpn *zevpn, struct zebra_mac *mac)
{
	struct ethaddr macaddr = mac->macaddr;

	if (zebra_evpn_adv_mac_in_use(mac))
		return;
	UNSET_FLAG(mac->flags, ZEBRA_MAC_IRB | ZEBRA_MAC_IRB_ANYCAST);
	/* a neighbor may keep it */
	zebra_evpn_mac_fwd_changed(mac);
	zebra_evpn_deref_ip2mac(zevpn, mac);
	/* the peers' routes kept for the MAC may go in now */
	zebra_evpn_rcv_owner_changed(zevpn, &macaddr, NULL);
}

static void zebra_evpn_adv_macip_add(struct zebra_evpn *zevpn,
				     const struct zebra_evpn_adv_entry *entry,
				     const struct zebra_evpn_adv_entry *cached)
{
	struct zebra_mac *mac;
	struct zebra_neigh *n = zebra_evpn_neigh_lookup(zevpn, &entry->ip);
	uint32_t flags = ZEBRA_NEIGH_IRB;
	bool owned = n && CHECK_FLAG(n->flags, ZEBRA_NEIGH_IRB) &&
		     CHECK_FLAG(n->flags, ZEBRA_NEIGH_LOCAL);

	/* a peer's route for the address is refused from now on */
	if (!owned)
		zebra_evpn_rcv_owner_taking(zevpn, NULL, &entry->ip);
	/* exported before, held now */
	if (!entry->export && cached && cached->export && owned &&
	    zebra_evpn_send_to_client_ok(zevpn))
		zebra_evpn_neigh_send_del_to_client(n, ZEBRA_NEIGH_ACTIVE, false /* force */);

	mac = zebra_evpn_adv_mac_set(zevpn, entry);
	if (entry->unique)
		SET_FLAG(flags, ZEBRA_NEIGH_SVI_IP);
	if (entry->router)
		SET_FLAG(flags, ZEBRA_NEIGH_ROUTER_FLAG);
	if (!entry->export)
		SET_FLAG(flags, ZEBRA_NEIGH_IRB_HELD);
	n = zebra_evpn_neigh_irb_set(zevpn, &entry->ip, mac, entry->ifindex, flags, entry->arp_nd);

	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("VNI %u: %s IRB %s MAC %pEA IP %pIA", zevpn->vni,
			   entry->export ? "advertising" : "holding",
			   entry->unique ? "unique" : "anycast", &entry->macaddr, &entry->ip);
	zebra_evpn_neigh_send_add_to_client(n);
}

static void zebra_evpn_adv_macip_del(struct zebra_evpn *zevpn,
				     const struct zebra_evpn_adv_entry *entry)
{
	struct zebra_neigh *n = zebra_evpn_neigh_lookup(zevpn, &entry->ip);
	struct zebra_mac *mac;

	if (!n || !CHECK_FLAG(n->flags, ZEBRA_NEIGH_IRB) ||
	    !CHECK_FLAG(n->flags, ZEBRA_NEIGH_LOCAL))
		return;

	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("VNI %u: withdrawing IRB MAC %pEA IP %pIA", zevpn->vni, &n->emac,
			   &entry->ip);
	if (!CHECK_FLAG(n->flags, ZEBRA_NEIGH_IRB_HELD) && zebra_evpn_send_to_client_ok(zevpn))
		zebra_evpn_neigh_send_del_to_client(n, ZEBRA_NEIGH_ACTIVE, false /* force */);
	mac = n->mac;
	zebra_evpn_neigh_del(zevpn, n);
	/* the peers' route kept for the address may go in now */
	zebra_evpn_rcv_owner_changed(zevpn, NULL, &entry->ip);
	if (mac)
		zebra_evpn_adv_mac_release(zevpn, mac);
}

static void zebra_evpn_adv_mac_only_add(struct zebra_evpn *zevpn,
					const struct zebra_evpn_adv_entry *entry)
{
	struct zebra_mac *mac = zebra_evpn_adv_mac_set(zevpn, entry);

	SET_FLAG(mac->flags, ZEBRA_MAC_IRB_MAC_ONLY);
	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("VNI %u: advertising IRB %s MAC %pEA (MAC-only)", zevpn->vni,
			   entry->unique ? "unique" : "anycast", &entry->macaddr);
	zebra_evpn_mac_send_add_to_client(mac);
}

static void zebra_evpn_adv_mac_only_del(struct zebra_evpn *zevpn, const struct ethaddr *macaddr)
{
	struct zebra_mac *mac = zebra_evpn_mac_lookup(zevpn, macaddr);

	if (!mac || !CHECK_FLAG(mac->flags, ZEBRA_MAC_IRB_MAC_ONLY))
		return;

	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("VNI %u: withdrawing IRB MAC %pEA (MAC-only)", zevpn->vni, macaddr);
	UNSET_FLAG(mac->flags, ZEBRA_MAC_IRB_MAC_ONLY);
	if (zebra_evpn_send_to_client_ok(zevpn))
		zebra_evpn_mac_send_del_to_client(mac, false);
	zebra_evpn_adv_mac_release(zevpn, mac);
}

/*
 * Whether the tables still hold what the entry advertised: catches entries
 * torn down behind the cache's back (a peer's route taken over, a VNI flap
 * flushing the tables).
 */
static bool zebra_evpn_adv_entry_is_current(struct zebra_evpn *zevpn,
					    const struct zebra_evpn_adv_entry *entry)
{
	struct zebra_neigh *n;

	if (entry->mac_only) {
		struct zebra_mac *mac = zebra_evpn_mac_lookup(zevpn, &entry->macaddr);

		return mac && CHECK_FLAG(mac->flags, ZEBRA_MAC_LOCAL) &&
		       CHECK_FLAG(mac->flags, ZEBRA_MAC_IRB_MAC_ONLY) &&
		       mac->fwd_info.local.ifindex == entry->ifindex &&
		       entry->anycast == !!CHECK_FLAG(mac->flags, ZEBRA_MAC_IRB_ANYCAST);
	}

	n = zebra_evpn_neigh_lookup(zevpn, &entry->ip);

	if (!n || !n->mac || memcmp(&n->emac, &entry->macaddr, ETH_ALEN))
		return false;
	if (!CHECK_FLAG(n->flags, ZEBRA_NEIGH_LOCAL) || !CHECK_FLAG(n->flags, ZEBRA_NEIGH_IRB))
		return false;
	if (n->ifindex != entry->ifindex)
		return false;
	if (entry->unique != !!CHECK_FLAG(n->flags, ZEBRA_NEIGH_SVI_IP))
		return false;
	if (entry->arp_nd != n->irb_arp_nd)
		return false;
	return entry->router == !!CHECK_FLAG(n->flags, ZEBRA_NEIGH_ROUTER_FLAG);
}

static void zebra_evpn_adv_withdraw_mac_cb(struct hash_bucket *bucket, void *arg)
{
	struct zebra_mac *mac = bucket->data;

	if (CHECK_FLAG(mac->flags, ZEBRA_MAC_LOCAL))
		zebra_evpn_mac_send_del_to_client(mac, false);
}

/* Withdraw every local MAC and MAC/IP route of the EVPN. */
static void zebra_evpn_adv_withdraw_local(struct zebra_evpn *zevpn)
{
	struct zebra_neigh *n;

	frr_each (zebra_neigh_db, zevpn->neigh_table, n) {
		if (CHECK_FLAG(n->flags, ZEBRA_NEIGH_LOCAL) && IS_ZEBRA_NEIGH_ACTIVE(n))
			zebra_evpn_neigh_send_del_to_client(n, n->state, false);
	}
	if (zevpn->mac_table)
		hash_iterate(zevpn->mac_table, zebra_evpn_adv_withdraw_mac_cb, zevpn);
}

bool zebra_evpn_adv_mac_ip_changed(struct zebra_evpn *zevpn)
{
	bool off = !zsvc_vni_mac_ip_advertise(zevpn->vni);

	if (off == zevpn->adv.mac_ip_off)
		return false;
	zevpn->adv.mac_ip_off = off;
	return true;
}

/*
 * domain/evpn/mac-ip/advertise switches every MAC/IP route of the bridge
 * domain, learned hosts included: withdraw them all, or replay them.
 * zebra_evpn_macip_send_msg_to_client() stops new ones meanwhile. Returns
 * true if the routes come back, so the IRB routes must be replayed too.
 */
static bool zebra_evpn_adv_mac_ip_switch(struct zebra_evpn *zevpn)
{
	bool off;

	if (!zebra_evpn_adv_mac_ip_changed(zevpn))
		return false;
	off = zevpn->adv.mac_ip_off;
	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("VNI %u: MAC/IP advertisement %s", zevpn->vni,
			   off ? "disabled" : "enabled");
	if (off) {
		zebra_evpn_adv_withdraw_local(zevpn);
		return false;
	}
	zebra_evpn_send_mac_list_to_client(zevpn);
	zebra_evpn_send_neigh_to_client(zevpn);
	return true;
}

static void zebra_evpn_adv_reconcile(struct zebra_evpn *zevpn, bool force)
{
	struct zebra_evpn_adv_list_head desired;
	struct zebra_evpn_adv_entry *entry, *cached;
	bool told = zebra_evpn_send_to_client_ok(zevpn);

	/*
	 * The addresses are the node's whether BGP knows the EVPN or not, so
	 * that no host gets one of them. Nothing is advertised before it does:
	 * its announcement replays the desired set.
	 */
	if (!is_evpn_enabled())
		return;

	if (told && zebra_evpn_adv_mac_ip_switch(zevpn))
		force = true;

	zebra_evpn_adv_list_init(&desired);
	zsvc_adv_desired(zevpn->vni, zebra_evpn_adv_desired_add, &desired);

	/* Withdraw what is no longer desired, or desired differently. */
	frr_each_safe (zebra_evpn_adv_list, &zevpn->adv.applied, cached) {
		entry = zebra_evpn_adv_entry_match(&desired, cached);
		if (entry && (entry->mac_only || zebra_evpn_adv_entry_same(entry, cached) ||
			      !memcmp(&entry->macaddr, &cached->macaddr, ETH_ALEN)))
			continue;

		zebra_evpn_adv_list_del(&zevpn->adv.applied, cached);
		if (cached->mac_only)
			zebra_evpn_adv_mac_only_del(zevpn, &cached->macaddr);
		else
			zebra_evpn_adv_macip_del(zevpn, cached);
		XFREE(MTYPE_ZEVPN_ADV, cached);
	}

	/* Advertise new entries, changed ones and those whose state was lost. */
	frr_each (zebra_evpn_adv_list, &desired, entry) {
		cached = zebra_evpn_adv_entry_match(&zevpn->adv.applied, entry);
		if (!force && cached && zebra_evpn_adv_entry_same(cached, entry) &&
		    zebra_evpn_adv_entry_is_current(zevpn, entry))
			continue;
		if (entry->mac_only)
			zebra_evpn_adv_mac_only_add(zevpn, entry);
		else
			zebra_evpn_adv_macip_add(zevpn, entry, cached);
	}

	/* The desired set becomes the applied one. */
	zebra_evpn_adv_list_flush(&zevpn->adv.applied);
	while ((entry = zebra_evpn_adv_list_pop(&desired)))
		zebra_evpn_adv_list_add_tail(&zevpn->adv.applied, entry);
	zebra_evpn_adv_list_fini(&desired);
	if (!told)
		return;
	zebra_evpn_adv_hold_sync(zevpn, force);

	/* The peers of the anycast sets against what is advertised now. */
	zsvc_adv_peers_check(zevpn->vni);
}

/* The timer's pass covers every VNI, see zsvc_adv_begin(). */
static bool adv_warn_due;
/* A commit queued work for the pending pass (debug log, zsvc_adv_begin()). */
static bool adv_commit;

static void zebra_evpn_adv_warn_cb(struct event *ev)
{
	adv_warn_due = true;
	zebra_evpn_adv_schedule_all(false);
}

/* Every EVPN that waits is reconciled, on one device snapshot. */
static void zebra_evpn_adv_pass(void)
{
	struct zebra_evpn *zevpn;
	bool replay;

	zsvc_adv_begin(adv_warn_due, adv_commit);
	adv_warn_due = false;
	adv_commit = false;
	while ((zevpn = zebra_evpn_adv_pending_pop(&adv_pending))) {
		replay = zevpn->adv.replay;
		zevpn->adv.pending = false;
		zevpn->adv.replay = false;
		/* the SVI's addresses may have changed */
		zebra_evpn_subnets_sync(zevpn);
		zebra_evpn_adv_reconcile(zevpn, replay);
	}
}

/* The event stays planned: what waits for the end of the pass waits for it. */
void zebra_evpn_adv_settle(const struct zebra_evpn *zevpn)
{
	if (zevpn->adv.pending)
		zebra_evpn_adv_pass();
}

static void zebra_evpn_adv_run(struct event *ev)
{
	long delay;

	zebra_evpn_adv_pass();
	zebra_vxlan_evpn_replay_sync_flush();

	/* Evaluate again when the earliest waiting disagreement is due. */
	delay = zsvc_adv_warn_delay();
	if (delay >= 0) {
		time_t at = monotime(NULL) + delay + 1;

		/* passes that follow each other closely do not put it off */
		if (event_is_scheduled(adv_warn_ev) && adv_warn_at <= at)
			return;
		adv_warn_at = at;
		event_cancel(&adv_warn_ev);
		event_add_timer(zrouter.master, zebra_evpn_adv_warn_cb, NULL, delay + 1,
				&adv_warn_ev);
	}
}

void zebra_evpn_adv_schedule(struct zebra_evpn *zevpn, bool replay)
{
	if (!zevpn || adv_terminating)
		return;
	if (replay)
		zevpn->adv.replay = true;
	if (!zevpn->adv.pending) {
		zevpn->adv.pending = true;
		zebra_evpn_adv_pending_add_tail(&adv_pending, zevpn);
	}
	event_add_event(zrouter.master, zebra_evpn_adv_run, NULL, 0, &adv_run_ev);
}

bool zebra_evpn_adv_idle(void)
{
	return !zebra_evpn_adv_pending_count(&adv_pending);
}

bool zebra_evpn_adv_vni_ready(vni_t vni)
{
	struct zebra_evpn *zevpn = zebra_evpn_lookup(vni);

	return is_evpn_enabled() && zevpn && zebra_evpn_send_to_client_ok(zevpn);
}

void zebra_evpn_adv_schedule_vni(vni_t vni, bool commit)
{
	struct zebra_evpn *zevpn;

	if (adv_terminating || !is_evpn_enabled())
		return;
	zevpn = zebra_evpn_lookup(vni);
	if (!zevpn)
		return;
	zebra_evpn_adv_schedule(zevpn, false);
	/* for the debug log: only work the commit itself queued */
	if (commit)
		adv_commit = true;
}

static void zebra_evpn_adv_schedule_one(struct zebra_evpn *zevpn, void *arg)
{
	zebra_evpn_adv_schedule(zevpn, false);
}

void zebra_evpn_adv_schedule_all(bool commit)
{
	if (adv_terminating)
		return;
	zevpn_l2_walk(zebra_evpn_adv_schedule_one, NULL);
	/* for the debug log: only work the commit itself queued */
	if (commit && zevpn_domain_l2_count())
		adv_commit = true;
}

void zebra_evpn_adv_schedule_if(struct interface *ifp)
{
	struct zebra_if *zif = ifp->info;
	struct interface *svi = ifp;
	struct zebra_if *svi_zif;

	if (!zif || adv_terminating || !is_evpn_enabled())
		return;

	/* A secondary MAC sits on a macvlan stacked on the SVI. */
	if (IS_ZEBRA_IF_MACVLAN(ifp)) {
		svi = zif->link;
		if (!svi || !svi->info)
			return;
	}
	svi_zif = svi->info;
	if (IS_ZEBRA_IF_VLAN(svi) && svi_zif->link)
		zebra_evpn_adv_schedule(zebra_evpn_from_svi(svi, svi_zif->link), false);
	else if (IS_ZEBRA_IF_BRIDGE(svi))
		zebra_evpn_adv_schedule(zebra_evpn_from_svi(svi, svi), false);
}

void zebra_evpn_adv_applied_walk(struct zebra_evpn *zevpn,
				 void (*cb)(const struct zebra_evpn_adv_entry *entry, void *arg),
				 void *arg)
{
	struct zebra_evpn_adv_entry *entry;

	frr_each (zebra_evpn_adv_list, &zevpn->adv.applied, entry)
		cb(entry, arg);
}

void zebra_evpn_adv_terminate(void)
{
	struct zebra_evpn *zevpn;

	adv_terminating = true;
	while ((zevpn = zebra_evpn_adv_pending_pop(&adv_pending)))
		zevpn->adv.pending = false;
	event_cancel(&adv_run_ev);
	event_cancel(&adv_warn_ev);
}
