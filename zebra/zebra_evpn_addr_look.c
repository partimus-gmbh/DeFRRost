// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The look at the IP address of a host: what the entry is now, and what bgpd is told
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "zebra/zebra_evpn.h"
#include "zebra/zebra_evpn_addr_look.h"
#include "zebra/zebra_evpn_mac.h"
#include "zebra/zebra_evpn_mh.h"
#include "zebra/zebra_evpn_neigh.h"
#include "zebra/zebra_services.h"
#include "zebra/zebra_vxlan_private.h"

/* ---- the door to bgpd ---- */

/*
 * The ARP/ND community of a local neighbor's route (RFC 9047 3.1): an IRB
 * address's as frr-services decided it for its set. A learned host's
 * IPv6 routes carry one with evpn/arp-nd-community/send always: R as its
 * neighbor advertisements say (the kernel's router flag, or the ES
 * peer's for a proxy route), O 1, I 0. Its IPv4 routes carry none, an
 * IPv4 binding has no R or O. The proxy flag of a proxy route is bgpd's
 * to add.
 */
static uint8_t arp_nd_of(const struct zebra_neigh *n)
{
	uint8_t arp_nd;

	if (CHECK_FLAG(n->flags, ZEBRA_NEIGH_IRB))
		return n->irb_arp_nd;
	if (!IS_IPADDR_V6(&n->ip) || !zsvc_vni_arp_nd_hosts(n->zevpn->vni))
		return 0;
	arp_nd = ZEBRA_MACIP_ARP_ND_SEND | ZEBRA_MACIP_ARP_ND_OVERRIDE;
	if (CHECK_FLAG(n->flags, ZEBRA_NEIGH_ROUTER_FLAG))
		SET_FLAG(arp_nd, ZEBRA_MACIP_ARP_ND_ROUTER);
	return arp_nd;
}

/* What bgpd is to have of n */
static struct zaddr_told wanted(struct zebra_neigh *n)
{
	struct zaddr_told want = {};

	/* bgpd takes no host before its VNI, whose announcement replays the hosts */
	if (!zebra_evpn_send_to_client_ok(n->zevpn) || !zsvc_vni_mac_ip_advertise(n->zevpn->vni))
		return want;
	/* the freeze keeps a duplicate out of BGP, whichever update wants it there */
	if (!zebra_evpn_neigh_is_ready_for_bgp(n) || zebra_evpn_neigh_frozen(n))
		return want;
	/* held, not exported: the node owns the address, BGP does not get it */
	if (CHECK_FLAG(n->flags, ZEBRA_NEIGH_IRB_HELD))
		return want;

	want.there = true;
	want.session = zebra_evpn_bgpd_session();
	want.publication = n->zevpn->publication;
	want.mac = n->emac;
	if (n->mac->es)
		want.esi = n->mac->es->esi;
	/* the peers of its segment hear the host, this node does not */
	if (CHECK_FLAG(n->flags, ZEBRA_NEIGH_LOCAL_INACTIVE))
		SET_FLAG(want.flags, ZEBRA_MACIP_TYPE_PROXY_ADVERT);
	/*
	 * An IRB address is configured: advertised with the static flag, and
	 * bgpd reports the peers' paths for its MAC (bgp_evpn_irb.h).
	 */
	if (CHECK_FLAG(n->flags, ZEBRA_NEIGH_IRB))
		SET_FLAG(want.flags, ZEBRA_MACIP_TYPE_STICKY | ZEBRA_MACIP_TYPE_IRB);
	if (CHECK_FLAG(n->flags, ZEBRA_NEIGH_SVI_IP))
		SET_FLAG(want.flags, ZEBRA_MACIP_TYPE_SVI_IP);
	want.arp_nd = arp_nd_of(n);
	want.seq = n->loc_seq;
	return want;
}

static bool told_is_of_now(const struct zebra_neigh *n)
{
	return n->told.there && zebra_evpn_send_to_client_ok(n->zevpn) &&
	       n->told.session == zebra_evpn_bgpd_session() &&
	       n->told.publication == n->zevpn->publication;
}

static bool told_same(const struct zaddr_told *a, const struct zaddr_told *b)
{
	return !memcmp(&a->mac, &b->mac, sizeof(a->mac)) &&
	       !memcmp(&a->esi, &b->esi, sizeof(a->esi)) && a->flags == b->flags &&
	       a->arp_nd == b->arp_nd && a->seq == b->seq;
}

static void withdraw(struct zebra_neigh *n)
{
	const bool taken = CHECK_FLAG(n->flags, ZEBRA_NEIGH_REMOTE);
	const struct ethaddr mac = n->told.mac;
	const bool there = told_is_of_now(n);

	n->told = (struct zaddr_told){};
	if (there)
		zebra_evpn_macip_send_msg_to_client(n->zevpn, &mac, &n->ip, 0, 0, 0,
						    taken ? ZEBRA_NEIGH_TAKEN : ZEBRA_NEIGH_ACTIVE,
						    NULL, ZEBRA_MACIP_DEL);
}

static void tell(struct zebra_neigh *n)
{
	const struct zaddr_told want = wanted(n);

	/* another MAC is another route */
	if (!want.there || memcmp(&want.mac, &n->told.mac, sizeof(want.mac)))
		withdraw(n);
	if (!want.there || (told_is_of_now(n) && told_same(&want, &n->told)))
		return;
	/* one that is not there hears of it at the replay */
	if (!zserv_find_client(ZEBRA_ROUTE_BGP, 0))
		return;
	n->told = want;
	zebra_evpn_macip_send_msg_to_client(n->zevpn, &want.mac, &n->ip, want.flags, want.arp_nd,
					    want.seq, ZEBRA_NEIGH_ACTIVE, n->mac->es,
					    ZEBRA_MACIP_ADD);
}

/* ---- the look ---- */

void zaddr_look(struct zebra_neigh *n)
{
	tell(n);
}

void zaddr_ends(struct zebra_neigh *n)
{
	withdraw(n);
}

void zaddr_replay(struct zebra_evpn *zevpn)
{
	struct zebra_neigh *n;

	frr_each (zebra_neigh_db, zevpn->neigh_table, n) {
		/* bgpd asks for what it may have too */
		n->told = (struct zaddr_told){};
		if (!CHECK_FLAG(n->flags, ZEBRA_NEIGH_IRB))
			zaddr_look(n);
	}
}

void zaddr_withdraw_all(struct zebra_evpn *zevpn)
{
	struct zebra_neigh *n;

	frr_each (zebra_neigh_db, zevpn->neigh_table, n)
		withdraw(n);
}

void zaddr_ask_for_route(const struct zebra_neigh *n)
{
	if (zebra_evpn_send_to_client_ok(n->zevpn))
		zebra_evpn_macip_send_msg_to_client(n->zevpn, &n->emac, &n->ip, 0, 0, 0,
						    ZEBRA_NEIGH_INACTIVE, NULL, ZEBRA_MACIP_DEL);
}
