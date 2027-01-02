// SPDX-License-Identifier: GPL-2.0-or-later
/* BGP nexthop scan
 * Copyright (C) 2000 Kunihiro Ishiguro
 */

#include <zebra.h>

#include "command.h"
#include "frrevent.h"
#include "prefix.h"
#include "lib/json.h"
#include "zclient.h"
#include "stream.h"
#include "network.h"
#include "log.h"
#include "memory.h"
#include "hash.h"
#include "jhash.h"
#include "nexthop.h"
#include "queue.h"
#include "filter.h"
#include "printfrr.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_nexthop.h"
#include "bgpd/bgp_evpn_gateway_owner.h"
#include "bgpd/bgp_nht.h"
#include "bgpd/bgp_debug.h"
#include "bgpd/bgp_damp.h"
#include "bgpd/bgp_fsm.h"
#include "bgpd/bgp_vty.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_rd.h"
#include "bgpd/bgp_mplsvpn.h"
#include "bgpd/bgp_bfd.h"
#include "bgpd/bgp_updgrp.h"
#include "bgpd/bgp_zebra.h"

DEFINE_MTYPE_STATIC(BGPD, MARTIAN_STRING, "BGP Martian Addr Intf String");

int bgp_nexthop_cache_compare(const struct bgp_nexthop_cache *a,
			      const struct bgp_nexthop_cache *b)
{
	if (a->srte_color < b->srte_color)
		return -1;
	if (a->srte_color > b->srte_color)
		return 1;

	if (a->is_evpn_gwip_nexthop != b->is_evpn_gwip_nexthop)
		return a->is_evpn_gwip_nexthop ? 1 : -1;

	if (a->ifindex_ipv6_ll < b->ifindex_ipv6_ll)
		return -1;
	if (a->ifindex_ipv6_ll > b->ifindex_ipv6_ll)
		return 1;

	if (a->must_be_connected != b->must_be_connected)
		return a->must_be_connected ? 1 : -1;

	return prefix_cmp(&a->prefix, &b->prefix);
}

void bnc_nexthop_free(struct bgp_nexthop_cache *bnc)
{
	nexthops_free(bnc->nexthop);
}

struct bgp_nexthop_cache *bnc_new(struct bgp_nexthop_cache_head *tree, struct prefix *prefix,
				  uint32_t srte_color, ifindex_t ifindex, bool evpn_gwip,
				  bool must_be_connected)
{
	struct bgp_nexthop_cache *bnc;

	bnc = XCALLOC(MTYPE_BGP_NEXTHOP_CACHE,
		      sizeof(struct bgp_nexthop_cache));
	bnc->prefix = *prefix;
	bnc->ifindex_ipv6_ll = ifindex;
	bnc->srte_color = srte_color;
	bnc->is_evpn_gwip_nexthop = evpn_gwip;
	bnc->must_be_connected = must_be_connected;
	if (must_be_connected)
		SET_FLAG(bnc->flags, BGP_NEXTHOP_CONNECTED);
	bnc->tree = tree;
	LIST_INIT(&(bnc->paths));
	LIST_INIT(&bnc->peers);
	bgp_nexthop_cache_add(tree, bnc);

	return bnc;
}

void bnc_free(struct bgp_nexthop_cache *bnc)
{
	bgp_nht_entry_release(bnc);
	evpn_gw_free(&bnc->gateway);
	bnc_nexthop_free(bnc);
	bgp_nexthop_cache_del(bnc->tree, bnc);
	XFREE(MTYPE_BGP_NEXTHOP_CACHE, bnc);
}

struct bgp_nexthop_cache *bnc_find_need(struct bgp_nexthop_cache_head *tree, struct prefix *prefix,
					uint32_t srte_color, ifindex_t ifindex, bool evpn_gwip,
					bool must_be_connected)
{
	struct bgp_nexthop_cache bnc = {};

	if (!tree)
		return NULL;

	bnc.prefix = *prefix;
	bnc.srte_color = srte_color;
	bnc.ifindex_ipv6_ll = ifindex;
	bnc.is_evpn_gwip_nexthop = evpn_gwip;
	bnc.must_be_connected = must_be_connected;
	return bgp_nexthop_cache_find(tree, &bnc);
}

struct bgp_nexthop_cache *bnc_find(struct bgp_nexthop_cache_head *tree, struct prefix *prefix,
				   uint32_t srte_color, ifindex_t ifindex, bool evpn_gwip)
{
	return bnc_find_need(tree, prefix, srte_color, ifindex, evpn_gwip, false);
}

/* Reset and free all BGP nexthop cache. */
static void bgp_nexthop_cache_reset(struct bgp_nexthop_cache_head *tree)
{
	struct bgp_nexthop_cache *bnc;

	while (bgp_nexthop_cache_count(tree) > 0) {
		bnc = bgp_nexthop_cache_first(tree);

		while (!LIST_EMPTY(&(bnc->paths))) {
			struct bgp_path_info *path = LIST_FIRST(&(bnc->paths));

			bgp_mplsvpn_path_nh_label_unlink(path);
			bgp_mplsvpn_path_nh_label_bind_unlink(path);

			path_nh_map(path, bnc, false);
		}
		while (!LIST_EMPTY(&bnc->peers))
			peer_nh_map(LIST_FIRST(&bnc->peers), NULL);

		bnc_free(bnc);
	}
}

static void bgp_own_address_changed(struct bgp *bgp, const struct prefix *address, bool was);

/* The address of a tunnel, as bgp_nexthop_is_own() is asked for it */
static struct prefix bgp_tip_address(const struct ipaddr *tip)
{
	struct prefix address = { .family = AF_INET6, .prefixlen = IPV6_MAX_BITLEN };

	if (IS_IPADDR_V4(tip)) {
		address.family = AF_INET;
		address.prefixlen = IPV4_MAX_BITLEN;
		address.u.prefix4 = tip->ipaddr_v4;
	} else {
		address.u.prefix6 = tip->ipaddr_v6;
	}
	return address;
}

static void *bgp_tip_hash_alloc(void *p)
{
	const struct ipaddr *val = (const struct ipaddr *)p;
	struct tip_addr *addr;

	addr = XMALLOC(MTYPE_TIP_ADDR, sizeof(struct tip_addr));
	addr->refcnt = 0;
	addr->dropped = false;
	addr->addr = *val;

	return addr;
}

static void bgp_tip_hash_free(void *addr)
{
	XFREE(MTYPE_TIP_ADDR, addr);
}

static unsigned int bgp_tip_hash_key_make(const void *p)
{
	const struct tip_addr *addr = p;

	if (IS_IPADDR_V4(&addr->addr)) {
		return jhash_1word(addr->addr.ipaddr_v4.s_addr, 0);
	} else {
		return jhash2(addr->addr.ipaddr_v6.s6_addr32,
				array_size(addr->addr.ipaddr_v6.s6_addr32), 0);
	}
}

static bool bgp_tip_hash_cmp(const void *p1, const void *p2)
{
	const struct tip_addr *addr1 = p1;
	const struct tip_addr *addr2 = p2;

	return ipaddr_is_same(&addr1->addr, &addr2->addr);
}

void bgp_tip_hash_init(struct bgp *bgp)
{
	bgp->tip_hash = hash_create(bgp_tip_hash_key_make, bgp_tip_hash_cmp,
				    "BGP TIP hash");
}

void bgp_tip_hash_destroy(struct bgp *bgp)
{
	event_cancel(&bgp->t_tip_gone);
	hash_clean_and_free(&bgp->tip_hash, bgp_tip_hash_free);
}

/* Add/Update Tunnel-IP entry of bgp martian next-hop table.
 *
 * Returns true only if we add a _new_ TIP so the caller knows that an
 * actionable change has occurred. If we find an existing TIP then we
 * only need to update the refcnt, since the collection of known TIPs
 * has not changed.
 */
bool bgp_tip_add(struct bgp *bgp, struct ipaddr *tip)
{
	struct tip_addr tmp;
	struct tip_addr *addr;
	struct prefix address;
	bool tip_added = false;
	bool was;

	tmp.addr = *tip;

	addr = hash_lookup(bgp->tip_hash, &tmp);
	if (!addr) {
		address = bgp_tip_address(tip);
		was = bgp_nexthop_is_own(bgp, &address, false);
		addr = hash_get(bgp->tip_hash, &tmp, bgp_tip_hash_alloc);
		tip_added = true;
		bgp_own_address_changed(bgp, &address, was);
	}

	addr->refcnt++;

	return tip_added;
}

/*
 * One use of the tunnel address ends. With the last one it is another node's:
 * the routes that were dropped for it are wanted again, behind what the caller
 * is in the middle of.
 */
void bgp_tip_del(struct bgp *bgp, struct ipaddr *tip)
{
	struct tip_addr tmp;
	struct tip_addr *addr;
	struct prefix address;
	bool was;

	tmp.addr = *tip;

	addr = hash_lookup(bgp->tip_hash, &tmp);
	/* may have been deleted earlier by bgp_interface_down() */
	if (addr == NULL)
		return;

	addr->refcnt--;

	if (addr->refcnt == 0) {
		if (addr->dropped && !CHECK_FLAG(bgp->flags, BGP_FLAG_DELETE_IN_PROGRESS))
			event_add_event(bm->master, bgp_evpn_own_address_gone, bgp, 0,
					&bgp->t_tip_gone);
		address = bgp_tip_address(tip);
		was = bgp_nexthop_is_own(bgp, &address, false);
		hash_release(bgp->tip_hash, addr);
		XFREE(MTYPE_TIP_ADDR, addr);
		bgp_own_address_changed(bgp, &address, was);
	}
}

/* An address of an interface: the name of that, and the connected prefix with it */
struct bgp_addr_on {
	struct prefix connected;
	char ifname[];
};

/* What this router knows of an address, its own or another router's */
struct bgp_addr {
	struct prefix p;
	/* where it has it, of struct bgp_addr_on, each once. Empty: it is not its own. */
	struct list *on;
	/*
	 * the families that went out, or were kept back, by the answer to whether it is
	 * an own one, a bit each (bgp_address_asked())
	 */
	uint8_t asked;
};

static void show_address_entry(struct hash_bucket *bucket, void *args)
{
	struct vty *vty = (struct vty *)args;
	struct bgp_addr *addr = (struct bgp_addr *)bucket->data;
	struct bgp_addr_on *on;
	struct listnode *node;
	char str[INET6_ADDRSTRLEN] = {0};

	/* an address of another router, which is asked for */
	if (list_isempty(addr->on))
		return;

	vty_out(vty, "addr: %s, count: %d : ",
		inet_ntop(addr->p.family, &(addr->p.u.prefix), str, INET6_ADDRSTRLEN),
		addr->on->count);

	for (ALL_LIST_ELEMENTS_RO(addr->on, node, on))
		vty_out(vty, " %s,", on->ifname);

	vty_out(vty, "\n");
}

void bgp_nexthop_show_address_hash(struct vty *vty, struct bgp *bgp)
{
	hash_iterate(bgp->address_hash,
		     (void (*)(struct hash_bucket *, void *))show_address_entry,
		     vty);
}

static void bgp_address_on_free(void *val)
{
	struct bgp_addr_on *on = val;

	XFREE(MTYPE_MARTIAN_STRING, on);
}

static void *bgp_address_hash_alloc(void *p)
{
	struct bgp_addr *copy_addr = p;
	struct bgp_addr *addr = NULL;

	addr = XMALLOC(MTYPE_BGP_ADDR, sizeof(struct bgp_addr));
	prefix_copy(&addr->p, &copy_addr->p);

	addr->on = list_new();
	addr->on->del = bgp_address_on_free;
	addr->asked = 0;

	return addr;
}

static void bgp_address_hash_free(void *data)
{
	struct bgp_addr *addr = data;

	list_delete(&addr->on);
	XFREE(MTYPE_BGP_ADDR, addr);
}

static unsigned int bgp_address_hash_key_make(const void *p)
{
	const struct bgp_addr *addr = p;

	return prefix_hash_key(&addr->p);
}

static bool bgp_address_hash_cmp(const void *p1, const void *p2)
{
	const struct bgp_addr *addr1 = p1;
	const struct bgp_addr *addr2 = p2;

	return prefix_same(&addr1->p, &addr2->p);
}

void bgp_address_init(struct bgp *bgp)
{
	bgp->address_hash =
		hash_create(bgp_address_hash_key_make, bgp_address_hash_cmp,
				"BGP Connected Address Hash");
}

void bgp_address_destroy(struct bgp *bgp)
{
	hash_clean_and_free(&bgp->address_hash, bgp_address_hash_free);
}

/* The address of ifc without its mask, as the key of the table of addresses */
static struct bgp_addr bgp_address_key(const struct connected *ifc)
{
	struct bgp_addr key = { .p = *ifc->address };

	if (key.p.family == AF_INET)
		key.p.prefixlen = IPV4_MAX_BITLEN;
	else if (key.p.family == AF_INET6)
		key.p.prefixlen = IPV6_MAX_BITLEN;
	return key;
}

static struct bgp_addr_on *bgp_address_on_lookup(const struct bgp_addr *addr, const char *ifname,
						 const struct prefix *connected)
{
	struct bgp_addr_on *on;
	struct listnode *node;

	for (ALL_LIST_ELEMENTS_RO(addr->on, node, on))
		if (strmatch(on->ifname, ifname) && prefix_same(&on->connected, connected))
			return on;
	return NULL;
}

static bool bgp_address_on_interface(const struct bgp *bgp, const struct prefix *address)
{
	struct bgp_addr key = { .p = *address };
	const struct bgp_addr *addr = hash_lookup(bgp->address_hash, &key);

	return addr && !list_isempty(addr->on);
}

/* The families whose routes go out with a label that hangs on the next hop, a bit each */
static const struct {
	afi_t afi;
	safi_t safi;
} bgp_labeled_families[] = {
	{ AFI_IP, SAFI_LABELED_UNICAST },
	{ AFI_IP6, SAFI_LABELED_UNICAST },
	{ AFI_IP, SAFI_MPLS_VPN },
	{ AFI_IP6, SAFI_MPLS_VPN },
};

/* The bit of the family that the routes of a table go out in, 0 for all others */
static uint8_t bgp_labeled_family(afi_t afi, safi_t safi)
{
	if (safi == SAFI_UNICAST)
		safi = SAFI_LABELED_UNICAST;
	for (size_t i = 0; i < array_size(bgp_labeled_families); i++)
		if (bgp_labeled_families[i].afi == afi && bgp_labeled_families[i].safi == safi)
			return 1 << i;
	return 0;
}

void bgp_address_asked(struct bgp *bgp, const struct prefix *address, afi_t afi, safi_t safi)
{
	struct bgp_addr key = { .p = *address };
	struct bgp_addr *addr = hash_get(bgp->address_hash, &key, bgp_address_hash_alloc);

	SET_FLAG(addr->asked, bgp_labeled_family(afi, safi));
}

/*
 * The families of the routes whose next hop is address, from the entries that
 * next-hop tracking has for it: one without a color and one for each color, each
 * with the need for a connected route or without.
 */
static uint8_t bgp_next_hop_families(struct bgp *bgp, const struct prefix *address)
{
	struct bgp_nexthop_cache_head *tree =
		&bgp->nexthop_cache_table[family2afi(address->family)];
	struct bgp_nexthop_cache from = { .prefix = *address };
	const struct bgp_nexthop_cache *bnc;
	const struct bgp_path_info *path;
	const struct bgp_table *table;
	uint8_t families = 0;

	while ((bnc = bgp_nexthop_cache_find_gteq(tree, &from))) {
		if (bnc->srte_color != from.srte_color) {
			from.srte_color = bnc->srte_color;
			from.must_be_connected = false;
			continue;
		}
		if (!bnc->is_evpn_gwip_nexthop && !bnc->ifindex_ipv6_ll &&
		    bnc->must_be_connected == from.must_be_connected &&
		    prefix_same(&bnc->prefix, address))
			LIST_FOREACH (path, &bnc->paths, nh_thread) {
				table = bgp_dest_table(path->net);
				SET_FLAG(families, bgp_labeled_family(table->afi, table->safi));
			}
		if (!from.must_be_connected) {
			from.must_be_connected = true;
			continue;
		}
		if (from.srte_color == UINT32_MAX)
			break;
		from.srte_color++;
		from.must_be_connected = false;
	}
	return families;
}

/* Ask the announcements of the families again: what changed goes out, and no more. */
static void bgp_labeled_families_announce(struct bgp *bgp, uint8_t families)
{
	struct listnode *node;
	struct peer *peer;

	for (size_t i = 0; i < array_size(bgp_labeled_families); i++) {
		if (!CHECK_FLAG(families, 1 << i))
			continue;
		for (ALL_LIST_ELEMENTS_RO(bgp->peer, node, peer))
			bgp_announce_route(peer, bgp_labeled_families[i].afi,
					   bgp_labeled_families[i].safi, false);
	}
}

/*
 * The one place that every change of this router's addresses passes, of interfaces
 * and of tunnels. was: address was one of this router before it. Where that is another
 * now, the label beside this next hop is another, or the route goes out, or stays here.
 *
 * What is asked again are all routes of the families of which one went out, or was
 * kept back, by this answer: with the address in no policy and as the next hop of no
 * route, none. The walk notes the address again where it is still asked for.
 */
static void bgp_own_address_changed(struct bgp *bgp, const struct prefix *address, bool was)
{
	struct bgp_addr key = { .p = *address };
	struct bgp_addr *addr;
	uint8_t families;

	addr = hash_lookup(bgp->address_hash, &key);
	if (bgp_nexthop_is_own(bgp, address, false) != was) {
		families = bgp_next_hop_families(bgp, address);
		if (addr) {
			SET_FLAG(families, addr->asked);
			addr->asked = 0;
		}
		bgp_labeled_families_announce(bgp, families);
	}
	/* the entry ends with the last one that has a use for it */
	if (addr && list_isempty(addr->on) && !addr->asked) {
		hash_release(bgp->address_hash, addr);
		bgp_address_hash_free(addr);
	}
}

/* False: bgp has the address with this connected prefix on this interface already. */
static bool bgp_address_add(struct bgp *bgp, const struct connected *ifc,
			    const struct prefix *connected)
{
	struct bgp_addr key = bgp_address_key(ifc);
	const bool was = bgp_nexthop_is_own(bgp, &key.p, false);
	struct bgp_addr *addr = hash_get(bgp->address_hash, &key, bgp_address_hash_alloc);
	size_t size = strlen(ifc->ifp->name) + 1;
	struct bgp_addr_on *on;

	if (bgp_address_on_lookup(addr, ifc->ifp->name, connected))
		return false;

	on = XCALLOC(MTYPE_MARTIAN_STRING, sizeof(*on) + size);
	prefix_copy(&on->connected, connected);
	strlcpy(on->ifname, ifc->ifp->name, size);
	listnode_add(addr->on, on);
	bgp_own_address_changed(bgp, &key.p, was);
	return true;
}

/* False: bgp does not have it. */
static bool bgp_address_del(struct bgp *bgp, const struct connected *ifc,
			    const struct prefix *connected)
{
	struct bgp_addr key = bgp_address_key(ifc);
	struct bgp_addr *addr = hash_lookup(bgp->address_hash, &key);
	struct bgp_addr_on *on;

	/* it went with the link, or with the VRF */
	if (!addr)
		return false;
	on = bgp_address_on_lookup(addr, ifc->ifp->name, connected);
	if (!on)
		return false;

	listnode_delete(addr->on, on);
	bgp_address_on_free(on);
	bgp_own_address_changed(bgp, &key.p, true);
	return true;
}

/* Whether two sessions' next hops put their peers on the same link, or both on none. */
static bool bgp_nexthop_link_same(const struct bgp_nexthop *a, const struct bgp_nexthop *b)
{
	if (a->link.family != b->link.family)
		return false;
	return !a->link.family || prefix_same(&a->link, &b->link);
}

/* Whether two derivations of a session's next hops came out the same. */
static bool bgp_nexthop_same(const struct bgp_nexthop *a, const struct bgp_nexthop *b)
{
	return a->ifp == b->ifp && IPV4_ADDR_SAME(&a->v4, &b->v4) &&
	       IPV6_ADDR_SAME(&a->v6_global, &b->v6_global) &&
	       IPV6_ADDR_SAME(&a->v6_local, &b->v6_local) && a->afi == b->afi &&
	       a->shared_network == b->shared_network && bgp_nexthop_link_same(a, b) &&
	       a->link_ifp == b->link_ifp;
}

/*
 * Whether the routes peer was sent with next hops old may go out otherwise
 * with next hops new: the encoding of an UPDATE and the announce check
 * (bpacket_reformat_for_peer(), subgroup_announce_check()) read the
 * session's addresses, its family, whether it sends a link-local address,
 * and towards an external peer the link third-party next hops are kept on.
 */
static bool bgp_nexthop_outbound_differs(const struct peer *peer, const struct bgp_nexthop *old,
					 const struct bgp_nexthop *new)
{
	if (!IPV4_ADDR_SAME(&old->v4, &new->v4) ||
	    !IPV6_ADDR_SAME(&old->v6_global, &new->v6_global) ||
	    !IPV6_ADDR_SAME(&old->v6_local, &new->v6_local) || old->afi != new->afi ||
	    bgp_nexthop_has_link_local(old) != bgp_nexthop_has_link_local(new))
		return true;

	return peer->sort == BGP_PEER_EBGP && !bgp_nexthop_link_same(old, new);
}

void bgp_peer_nexthop_changed(struct peer *peer, const struct bgp_nexthop *old)
{
	if (old->ifindex != peer->nexthop.ifindex)
		bgp_nht_input_changed(peer->bgp, peer, BGP_NHT_INPUT_LINK);
	/* the capability counts for a session that has a link-local address itself */
	if (!!IN6_IS_ADDR_LINKLOCAL(&old->v6_local) !=
	    !!IN6_IS_ADDR_LINKLOCAL(&peer->nexthop.v6_local))
		bgp_nht_input_changed(peer->bgp, peer, BGP_NHT_INPUT_CAPABILITY);
}

/* Derive peer's next hops again and apply what changed to its session. */
static void bgp_peer_nexthop_refresh(struct peer *peer)
{
	struct peer_connection *connection = peer->connection;
	struct bgp_nexthop nexthop, old;
	afi_t afi;
	safi_t safi;

	if (!connection || !connection->su_local || !connection->su_remote)
		return;

	old = peer->nexthop;
	if (!bgp_nexthop_derive(peer, connection->su_local, connection->su_remote, &peer->nexthop,
				&nexthop)) {
		/*
		 * Addresses that cannot carry the session are not taken, it
		 * keeps sending its own. Its interface and reachability, where
		 * the result found them, hold all the same.
		 */
		if (!nexthop.ifp)
			return;
		nexthop.v4 = old.v4;
		nexthop.v6_global = old.v6_global;
		nexthop.v6_local = old.v6_local;
	}

	if (bgp_nexthop_same(&old, &nexthop))
		return;

	peer->nexthop = nexthop;
	bgp_peer_nexthop_changed(peer, &old);

	if (BGP_DEBUG(zebra, ZEBRA))
		zlog_debug("%pBP nexthop changed: ifp %s -> %s, v4 %pI4 -> %pI4, global %pI6 -> %pI6, local %pI6 -> %pI6, shared network %d -> %d, link %pFX -> %pFX",
			   peer, old.ifp ? old.ifp->name : "(none)",
			   nexthop.ifp ? nexthop.ifp->name : "(none)", &old.v4, &nexthop.v4,
			   &old.v6_global, &nexthop.v6_global, &old.v6_local, &nexthop.v6_local,
			   old.shared_network, nexthop.shared_network, &old.link, &nexthop.link);

	if (!peer_established(connection))
		return;

	/* The update groups are told apart by parts of the next hops. */
	update_group_adjust_peer_afs(peer);
	if (!bgp_nexthop_outbound_differs(peer, &old, &nexthop))
		return;

	FOREACH_AFI_SAFI (afi, safi)
		bgp_announce_route(peer, afi, safi, true);
}

static void bgp_peers_nexthop_refresh_now(struct bgp *bgp)
{
	struct listnode *node, *nnode;
	struct peer *peer;

	for (ALL_LIST_ELEMENTS(bgp->peer, node, nnode, peer)) {
		bgp_peer_nexthop_refresh(peer);
		bgp_peer_bfd_update_source(peer);
	}
}

static void bgp_peers_nexthop_refresh_event(struct event *event)
{
	bgp_peers_nexthop_refresh_now(EVENT_ARG(event));
}

/*
 * The addresses bgpd knows on the interfaces of bgp's VRF changed: every
 * peer with a connection derives its next hops again, and every peer brings
 * its BFD session in line with them and with its update-source interface.
 *
 * Each derivation looks through the interfaces of the VRF. It is done once
 * behind all that zebra told in this turn, from what the interfaces have by
 * then. A new connection derives its own at once (bgp_getsockname()), and who
 * writes the next hops into an UPDATE settles them first
 * (bgp_peers_nexthop_settle()).
 */
void bgp_peers_nexthop_refresh(struct bgp *bgp)
{
	if (CHECK_FLAG(bgp->flags, BGP_FLAG_DELETE_IN_PROGRESS))
		return;
	event_add_event(bm->master, bgp_peers_nexthop_refresh_event, bgp, 0,
			&bgp->t_nexthop_refresh);
}

/*
 * The sessions' next hops are those of the addresses bgpd knows: a derivation
 * that is due is done now. An event that was ready before the address changed
 * runs in front of the one that derives.
 */
void bgp_peers_nexthop_settle(struct bgp *bgp)
{
	if (!event_is_scheduled(bgp->t_nexthop_refresh))
		return;
	event_cancel(&bgp->t_nexthop_refresh);
	bgp_peers_nexthop_refresh_now(bgp);
}

/*
 * The addresses of this node on one prefix of the connected table. The object
 * holds one lock of its destination from bgp_connected_ref_new() to
 * bgp_connected_ref_free(), however many addresses it counts, and nothing else
 * keeps a lock there: a prefix is in the table as long as it has an object.
 */
struct bgp_connected_ref {
	unsigned int refcnt;
};

/* The object of dest, which has none. It takes over the caller's lock. */
static struct bgp_connected_ref *bgp_connected_ref_new(struct bgp_dest *dest)
{
	struct bgp_connected_ref *bc = XCALLOC(MTYPE_BGP_CONN, sizeof(*bc));

	bgp_dest_set_bgp_connected_ref_info(dest, bc);
	return bc;
}

/* The object goes with its lock. The caller has a lock of dest of its own. */
static void bgp_connected_ref_free(struct bgp_dest *dest, struct bgp_connected_ref *bc)
{
	XFREE(MTYPE_BGP_CONN, bc);
	bgp_dest_set_bgp_connected_ref_info(dest, NULL);
	bgp_dest_unlock_node(dest);
}

/*
 * The addresses of ifc's interface changed: its neighbors that are not up
 * derive their address again, at a start (an address added gives them one,
 * a removed one may leave another candidate that no other neighbor holds).
 */
static void bgp_connected_peers_start(struct bgp *bgp, struct connected *ifc)
{
	struct listnode *node, *nnode;
	struct peer *peer;
	struct peer_connection *connection;

	for (ALL_LIST_ELEMENTS(bgp->peer, node, nnode, peer)) {
		if (peer->conf_if && (strcmp(peer->conf_if, ifc->ifp->name) == 0) &&
		    !peer_established(peer->connection) &&
		    !CHECK_FLAG(peer->flags, PEER_FLAG_IFPEER_V6ONLY)) {
			connection = peer->connection;
			if (peer_active(connection) == BGP_PEER_ACTIVE)
				BGP_EVENT_ADD(connection, BGP_Stop);
			BGP_EVENT_ADD(connection, BGP_Start);
		}
	}
}

bool bgp_connected_prefix(const struct connected *ifc, struct prefix *p)
{
	prefix_copy(p, CONNECTED_PREFIX(ifc));
	apply_mask(p);
	if (p->family == AF_INET)
		return !prefix_ipv4_any((struct prefix_ipv4 *)p);
	if (p->family == AF_INET6)
		return !IN6_IS_ADDR_UNSPECIFIED(&p->u.prefix6) &&
		       !IN6_IS_ADDR_LINKLOCAL(&p->u.prefix6);
	return false;
}

void bgp_connected_add(struct bgp *bgp, struct connected *ifc)
{
	struct prefix p;
	struct bgp_dest *dest;
	struct bgp_connected_ref *bc;

	if (!bgp_connected_prefix(ifc, &p))
		return;

	/*
	 * zebra names an address again: with each message of a link that is up, and
	 * when bgpd asks for the interfaces of a VRF. It counts once.
	 */
	if (bgp_address_add(bgp, ifc, &p)) {
		dest = bgp_node_get(bgp->connected_table[family2afi(p.family)], &p);
		bc = bgp_dest_get_bgp_connected_ref_info(dest);
		if (bc)
			bgp_dest_unlock_node(dest);
		else
			bc = bgp_connected_ref_new(dest);
		bc->refcnt++;
		evpn_gw_connected_changed(bgp, &p);
	}

	/* If it's a BGP unnumbered get her flowing if necessary. */
	bgp_connected_peers_start(bgp, ifc);
}

void bgp_connected_delete(struct bgp *bgp, struct connected *ifc)
{
	struct prefix p;
	struct bgp_dest *dest;
	struct bgp_connected_ref *bc;
	bool counted;

	if (!bgp_connected_prefix(ifc, &p))
		return;

	counted = bgp_address_del(bgp, ifc, &p);

	/* as at an address added */
	bgp_connected_peers_start(bgp, ifc);

	if (!counted)
		return;

	dest = bgp_node_lookup(bgp->connected_table[family2afi(p.family)], &p);
	if (!dest)
		return;

	bc = bgp_dest_get_bgp_connected_ref_info(dest);
	bc->refcnt--;
	if (bc->refcnt == 0)
		bgp_connected_ref_free(dest, bc);

	/* the lock of the lookup */
	bgp_dest_unlock_node(dest);
	evpn_gw_connected_changed(bgp, &p);
}

int bgp_connected_len(const struct bgp *bgp, const struct prefix *address)
{
	struct bgp_dest *dest = bgp_node_match(bgp->connected_table[family2afi(address->family)],
					       address);
	int len = -1;

	if (dest) {
		len = bgp_dest_get_prefix(dest)->prefixlen;
		bgp_dest_unlock_node(dest);
	}
	return len;
}

/* The address of the bucket is on no interface any more: note it in the list. */
static void bgp_address_off(struct hash_bucket *bucket, void *list)
{
	struct bgp_addr *addr = bucket->data;
	struct prefix *address;

	if (list_isempty(addr->on))
		return;
	list_delete_all_node(addr->on);
	address = prefix_new();
	prefix_copy(address, &addr->p);
	listnode_add(list, address);
}

/*
 * zebra took bgp's VRF: bgp is on no link and has no address of its own any
 * more. The interfaces of the VRF may stay in it or go elsewhere, and zebra's
 * messages on them name a VRF bgpd does not know, so none of them takes back
 * what it added here. When the VRF is back zebra sends its interfaces again.
 */
void bgp_connected_drop(struct bgp *bgp)
{
	struct list *gone = list_new();
	struct bgp_connected_ref *bc;
	struct bgp_dest *dest;
	struct prefix *address;
	struct listnode *node;
	afi_t afi;

	gone->del = prefix_free_lists;

	for (afi = AFI_IP; afi < AFI_MAX; afi++) {
		for (dest = bgp_table_top(bgp->connected_table[afi]); dest;
		     dest = bgp_route_next(dest)) {
			bc = bgp_dest_get_bgp_connected_ref_info(dest);
			/* the walk has a lock of its own */
			if (bc)
				bgp_connected_ref_free(dest, bc);
		}
	}

	hash_iterate(bgp->address_hash, bgp_address_off, gone);
	for (ALL_LIST_ELEMENTS_RO(gone, node, address))
		bgp_own_address_changed(bgp, address, true);
	list_delete(&gone);
}

/*
 * The table ends, and its nodes go with it whatever locks they have: the
 * object is freed, its lock is not given back.
 */
static void bgp_connected_cleanup(struct route_table *table,
				  struct route_node *rn)
{
	struct bgp_connected_ref *bc;
	struct bgp_dest *bn = bgp_dest_from_rnode(rn);

	bc = bgp_dest_get_bgp_connected_ref_info(bn);
	if (!bc)
		return;

	XFREE(MTYPE_BGP_CONN, bc);
	bgp_dest_set_bgp_connected_ref_info(bn, NULL);
}

/*
 * address, the whole of it, is one of this router in bgp: of an interface, or
 * of a tunnel. dropped: it is the next hop of an EVPN route that a neighbor
 * sent, which goes for it, and which is asked for again when the tunnel ends.
 */
bool bgp_nexthop_is_own(struct bgp *bgp, const struct prefix *address, bool dropped)
{
	struct tip_addr tunnel = {}, *tip;

	if (bgp_address_on_interface(bgp, address))
		return true;
	if (address->family != AF_INET || !hashcount(bgp->tip_hash))
		return false;
	ipaddr_set_v4(&tunnel.addr, address->u.prefix4);
	tip = hash_lookup(bgp->tip_hash, &tunnel);
	if (!tip)
		return false;
	tip->dropped = tip->dropped || dropped;
	return true;
}

/* address can be the next hop of no route in bgp: by its range, or it is one of this router */
bool bgp_nexthop_is_martian(struct bgp *bgp, const struct prefix *address, bool dropped)
{
	const struct in6_addr *ipv6 = &address->u.prefix6;

	if (address->family == AF_INET &&
	    (address->u.prefix4.s_addr == INADDR_ANY ||
	     !ipv4_unicast_valid(&address->u.prefix4, cmd_allow_reserved_ranges_get())))
		return true;
	if (address->family == AF_INET6 &&
	    (IN6_IS_ADDR_UNSPECIFIED(ipv6) || IN6_IS_ADDR_LOOPBACK(ipv6) ||
	     IN6_IS_ADDR_MULTICAST(ipv6)))
		return true;
	return bgp_nexthop_is_own(bgp, address, dropped);
}

bool bgp_nexthop_self(struct bgp *bgp, afi_t afi, uint8_t type,
		      uint8_t sub_type, struct attr *attr,
		      struct bgp_dest *dest)
{
	uint8_t new_afi = afi == AFI_IP ? AF_INET : AF_INET6;
	struct prefix address = {};
	const struct prefix *p = bgp_dest_get_prefix(dest);
	bool is_bgp_static_route =
		((type == ZEBRA_ROUTE_BGP) && (sub_type == BGP_ROUTE_STATIC))
			? true
			: false;

	if (!is_bgp_static_route)
		new_afi = BGP_ATTR_NEXTHOP_AFI_IP6(attr) ? AF_INET6 : AF_INET;

	address.family = new_afi;
	switch (new_afi) {
	case AF_INET:
		if (is_bgp_static_route) {
			address.u.prefix4 = p->u.prefix4;
			address.prefixlen = p->prefixlen;
		} else {
			/* Here we need to find out which nexthop to be used*/
			if (bgp_attr_exists(attr, BGP_ATTR_NEXT_HOP)) {
				address.u.prefix4 = attr->nexthop;
				address.prefixlen = IPV4_MAX_BITLEN;
			} else if ((attr->mp_nexthop_len) &&
				   ((attr->mp_nexthop_len == BGP_ATTR_NHLEN_IPV4) ||
				    (attr->mp_nexthop_len == BGP_ATTR_NHLEN_VPNV4))) {
				address.u.prefix4 = attr->mp_nexthop_global_in;
				address.prefixlen = IPV4_MAX_BITLEN;
			} else
				return false;
		}
		break;
	case AF_INET6:
		if (is_bgp_static_route) {
			address.u.prefix6 = p->u.prefix6;
			address.prefixlen = p->prefixlen;
		} else {
			address.u.prefix6 = attr->mp_nexthop_global;
			address.prefixlen = IPV6_MAX_BITLEN;
		}
		break;
	default:
		break;
	}

	return bgp_nexthop_is_own(bgp, &address, afi == AFI_L2VPN);
}

bool bgp_hostroute_self(struct bgp *bgp, const struct prefix *p)
{
	return bgp_address_on_interface(bgp, p);
}

/*
 * The prefix of the connected table that covers the next hop nh most
 * specifically, into link: the link of this node nh is on. False when nh is
 * on none.
 */
static bool bgp_nexthop_link_lookup(struct bgp *bgp, const struct prefix *nh, struct prefix *link)
{
	struct bgp_dest *dest;

	dest = bgp_node_match(bgp->connected_table[family2afi(nh->family)], nh);
	if (!dest)
		return false;
	prefix_copy(link, bgp_dest_get_prefix(dest));
	bgp_dest_unlock_node(dest);
	return true;
}

/* Whether a next hop on link is on the link of peer's session. */
static bool bgp_nexthop_on_peer_link(const struct prefix *link, const struct peer *peer)
{
	return peer->nexthop.link.family == link->family && prefix_same(&peer->nexthop.link, link);
}

/*
 * Whether the next hop nh is on the link of peer's session, or of a peer of
 * subgrp other than exclude when subgrp is given: there it may go out as it
 * is, a third-party next hop.
 */
static bool bgp_multiaccess_check(struct bgp *bgp, const struct prefix *nh, struct peer *peer,
				  struct update_subgroup *subgrp, struct peer *exclude)
{
	struct prefix link;
	struct peer_af *paf;

	if (!bgp_nexthop_link_lookup(bgp, nh, &link))
		return false;
	if (!subgrp)
		return bgp_nexthop_on_peer_link(&link, peer);

	SUBGRP_FOREACH_PEER (subgrp, paf) {
		/* Skip peer we're told to exclude - e.g., source of route. */
		if (paf->peer == exclude)
			continue;
		if (bgp_nexthop_on_peer_link(&link, paf->peer))
			return true;
	}
	return false;
}

bool bgp_multiaccess_check_v4(struct in_addr nexthop, struct peer *peer)
{
	struct prefix nh = { .family = AF_INET, .prefixlen = IPV4_MAX_BITLEN };

	nh.u.prefix4 = nexthop;
	return bgp_multiaccess_check(peer->bgp, &nh, peer, NULL, NULL);
}

bool bgp_multiaccess_check_v6(struct in6_addr nexthop, struct peer *peer)
{
	struct prefix nh = { .family = AF_INET6, .prefixlen = IPV6_MAX_BITLEN };

	nh.u.prefix6 = nexthop;
	return bgp_multiaccess_check(peer->bgp, &nh, peer, NULL, NULL);
}

bool bgp_subgrp_multiaccess_check_v6(struct in6_addr nexthop, struct update_subgroup *subgrp,
				     struct peer *exclude)
{
	struct prefix nh = { .family = AF_INET6, .prefixlen = IPV6_MAX_BITLEN };

	nh.u.prefix6 = nexthop;
	return bgp_multiaccess_check(SUBGRP_INST(subgrp), &nh, NULL, subgrp, exclude);
}

bool bgp_subgrp_multiaccess_check_v4(struct in_addr nexthop, struct update_subgroup *subgrp,
				     struct peer *exclude)
{
	struct prefix nh = { .family = AF_INET, .prefixlen = IPV4_MAX_BITLEN };

	nh.u.prefix4 = nexthop;
	return bgp_multiaccess_check(SUBGRP_INST(subgrp), &nh, NULL, subgrp, exclude);
}

static void bgp_show_bgp_path_info_flags(const struct bgp_path_info *path, json_object *json)
{
	json_object *json_flags = NULL;
	uint32_t flags = path->flags;

	if (!json)
		return;

	json_flags = json_object_new_object();
	json_object_boolean_add(json_flags, "igpChanged",
				CHECK_FLAG(flags, BGP_PATH_IGP_CHANGED));
	json_object_boolean_add(json_flags, "damped",
				CHECK_FLAG(flags, BGP_PATH_DAMPED));
	json_object_boolean_add(json_flags, "history",
				CHECK_FLAG(flags, BGP_PATH_HISTORY));
	json_object_boolean_add(json_flags, "bestpath", bgp_path_is_selected(path));
	json_object_boolean_add(json_flags, "valid",
				CHECK_FLAG(flags, BGP_PATH_VALID));
	json_object_boolean_add(json_flags, "attrChanged",
				CHECK_FLAG(flags, BGP_PATH_ATTR_CHANGED));
	json_object_boolean_add(json_flags, "deterministicMedCheck",
				CHECK_FLAG(flags, BGP_PATH_DMED_CHECK));
	json_object_boolean_add(json_flags, "deterministicMedSelected",
				CHECK_FLAG(flags, BGP_PATH_DMED_SELECTED));
	json_object_boolean_add(json_flags, "stale",
				CHECK_FLAG(flags, BGP_PATH_STALE));
	json_object_boolean_add(json_flags, "removed",
				CHECK_FLAG(flags, BGP_PATH_REMOVED));
	json_object_boolean_add(json_flags, "counted",
				CHECK_FLAG(flags, BGP_PATH_COUNTED));
	json_object_boolean_add(json_flags, "multipath",
				CHECK_FLAG(flags, BGP_PATH_MULTIPATH));
	json_object_boolean_add(json_flags, "multipathChanged",
				CHECK_FLAG(flags, BGP_PATH_MULTIPATH_CHG));
	json_object_boolean_add(json_flags, "ribAttributeChanged",
				CHECK_FLAG(flags, BGP_PATH_RIB_ATTR_CHG));
	json_object_boolean_add(json_flags, "nexthopSelf",
				CHECK_FLAG(flags, BGP_PATH_ANNC_NH_SELF));
	json_object_boolean_add(json_flags, "linkBandwidthChanged",
				CHECK_FLAG(flags, BGP_PATH_LINK_BW_CHG));
	json_object_boolean_add(json_flags, "acceptOwn",
				CHECK_FLAG(flags, BGP_PATH_ACCEPT_OWN));
	json_object_object_add(json, "flags", json_flags);
}

static void bgp_show_nexthop_paths(struct vty *vty, struct bgp *bgp,
				   struct bgp_nexthop_cache *bnc,
				   json_object *json)
{
	struct bgp_dest *dest;
	struct bgp_path_info *path;
	afi_t afi;
	safi_t safi;
	struct bgp_table *table;
	struct bgp *bgp_path;
	json_object *paths = NULL;
	json_object *json_path = NULL;

	if (json)
		paths = json_object_new_array();
	else
		vty_out(vty, "  Paths:\n");
	LIST_FOREACH (path, &(bnc->paths), nh_thread) {
		dest = path->net;
		assert(dest && bgp_dest_table(dest));
		afi = family2afi(bgp_dest_get_prefix(dest)->family);
		table = bgp_dest_table(dest);
		safi = table->safi;
		bgp_path = table->bgp;


		if (json) {
			json_path = json_object_new_object();
			json_object_string_add(json_path, "afi", afi2str(afi));
			json_object_string_add(json_path, "safi",
					       safi2str(safi));
			json_object_string_addf(json_path, "prefix", "%pFX",
						bgp_dest_get_prefix(dest));
			if (bgp_dest_rd(dest))
				json_object_string_addf(json_path, "rd",
							BGP_RD_AS_FORMAT(bgp->asnotation),
							bgp_dest_rd(dest));
			json_object_string_add(
				json_path, "vrf",
				vrf_id_to_name(bgp_path->vrf_id));
			bgp_show_bgp_path_info_flags(path, json_path);
			json_object_array_add(paths, json_path);
			continue;
		}
		if (bgp_dest_rd(dest)) {
			vty_out(vty, "    %d/%d %pFX RD ", afi, safi, bgp_dest_get_prefix(dest));
			vty_out(vty, BGP_RD_AS_FORMAT(bgp->asnotation), bgp_dest_rd(dest));
			vty_out(vty, " %s flags 0x%x\n", bgp_path->name_pretty,
				path->flags);
		} else
			vty_out(vty, "    %d/%d %pFX %s flags 0x%x\n", afi, safi,
				bgp_dest_get_prefix(dest), bgp_path->name_pretty, path->flags);
	}
	if (json)
		json_object_object_add(json, "paths", paths);
}

static void bgp_show_nexthops_detail(struct vty *vty, struct bgp *bgp,
				     struct bgp_nexthop_cache *bnc,
				     json_object *json)
{
	struct nexthop *nexthop;
	json_object *json_gates = NULL;
	json_object *json_gate = NULL;

	zapi_nht_place_show(vty, json, &bnc->answer_place);
	if (json)
		json_gates = json_object_new_array();
	for (nexthop = bnc->nexthop; nexthop; nexthop = nexthop->next) {
		if (json) {
			json_gate = json_object_new_object();
			switch (nexthop->type) {
			case NEXTHOP_TYPE_IPV6:
				json_object_string_addf(json_gate, "ip", "%pI6",
							&nexthop->gate.ipv6);
				break;
			case NEXTHOP_TYPE_IPV6_IFINDEX:
				json_object_string_addf(json_gate, "ip", "%pI6",
							&nexthop->gate.ipv6);
				json_object_string_add(
					json_gate, "interfaceName",
					ifindex2ifname(
						bnc->ifindex_ipv6_ll
							? bnc->ifindex_ipv6_ll
							: nexthop->ifindex,
						bgp->vrf_id));
				json_object_int_add(json_gate, "ifindex",
						    bnc->ifindex_ipv6_ll ? bnc->ifindex_ipv6_ll
									 : nexthop->ifindex);
				break;
			case NEXTHOP_TYPE_IPV4:
				json_object_string_addf(json_gate, "ip", "%pI4",
							&nexthop->gate.ipv4);
				break;
			case NEXTHOP_TYPE_IFINDEX:
				json_object_string_add(
					json_gate, "interfaceName",
					ifindex2ifname(
						bnc->ifindex_ipv6_ll
							? bnc->ifindex_ipv6_ll
							: nexthop->ifindex,
						bgp->vrf_id));
				json_object_int_add(json_gate, "ifindex",
						    bnc->ifindex_ipv6_ll ? bnc->ifindex_ipv6_ll
									 : nexthop->ifindex);
				break;
			case NEXTHOP_TYPE_IPV4_IFINDEX:
				json_object_string_addf(json_gate, "ip", "%pI4",
							&nexthop->gate.ipv4);
				json_object_string_add(
					json_gate, "interfaceName",
					ifindex2ifname(
						bnc->ifindex_ipv6_ll
							? bnc->ifindex_ipv6_ll
							: nexthop->ifindex,
						bgp->vrf_id));
				json_object_int_add(json_gate, "ifindex",
						    bnc->ifindex_ipv6_ll ? bnc->ifindex_ipv6_ll
									 : nexthop->ifindex);
				break;
			case NEXTHOP_TYPE_BLACKHOLE:
				json_object_boolean_true_add(json_gate,
							     "unreachable");
				switch (nexthop->bh_type) {
				case BLACKHOLE_REJECT:
					json_object_boolean_true_add(json_gate,
								     "reject");
					break;
				case BLACKHOLE_ADMINPROHIB:
					json_object_boolean_true_add(
						json_gate, "adminProhibited");
					break;
				case BLACKHOLE_NULL:
					json_object_boolean_true_add(
						json_gate, "blackhole");
					break;
				case BLACKHOLE_UNSPEC:
					break;
				}
				break;
			default:
				break;
			}
			json_object_array_add(json_gates, json_gate);
			continue;
		}
		switch (nexthop->type) {
		case NEXTHOP_TYPE_IPV6:
		case NEXTHOP_TYPE_IPV6_IFINDEX:
			vty_out(vty, "  gate %pI6", &nexthop->gate.ipv6);
			if (nexthop->type == NEXTHOP_TYPE_IPV6_IFINDEX &&
			    bnc->ifindex_ipv6_ll)
				vty_out(vty, ", if %s, ifindex %d\n",
					ifindex2ifname(bnc->ifindex_ipv6_ll, bgp->vrf_id),
					bnc->ifindex_ipv6_ll);
			else if (nexthop->ifindex)
				vty_out(vty, ", if %s, ifindex %d\n",
					ifindex2ifname(nexthop->ifindex, bgp->vrf_id),
					nexthop->ifindex);
			else
				vty_out(vty, "\n");
			break;
		case NEXTHOP_TYPE_IPV4:
		case NEXTHOP_TYPE_IPV4_IFINDEX:
			vty_out(vty, "  gate %pI4", &nexthop->gate.ipv4);
			if (nexthop->type == NEXTHOP_TYPE_IPV4_IFINDEX &&
			    bnc->ifindex_ipv6_ll)
				vty_out(vty, ", if %s, ifindex %d\n",
					ifindex2ifname(bnc->ifindex_ipv6_ll, bgp->vrf_id),
					bnc->ifindex_ipv6_ll);
			else if (nexthop->ifindex)
				vty_out(vty, ", if %s, ifindex %d\n",
					ifindex2ifname(nexthop->ifindex, bgp->vrf_id),
					nexthop->ifindex);
			else
				vty_out(vty, "\n");
			break;
		case NEXTHOP_TYPE_IFINDEX:
			vty_out(vty, "  if %s, ifindex %d\n",
				ifindex2ifname(bnc->ifindex_ipv6_ll ? bnc->ifindex_ipv6_ll
								    : nexthop->ifindex,
					       bgp->vrf_id),
				bnc->ifindex_ipv6_ll ? bnc->ifindex_ipv6_ll : nexthop->ifindex);
			break;
		case NEXTHOP_TYPE_BLACKHOLE:
			vty_out(vty, "  blackhole\n");
			break;
		default:
			vty_out(vty, "  invalid nexthop type %u\n",
				nexthop->type);
		}
	}
	if (json)
		json_object_object_add(json, "nexthops", json_gates);
}

/*
 * The key of a cache entry in the JSON of the cache: its address, followed
 * by each field of bgp_nexthop_cache_compare() that tells it from the other
 * entries of that address: the prefix length of an import check prefix
 * shorter than a host route, the interface of a link-local next hop, its
 * SR-TE color, whether it is the gateway IP of EVPN type-5 routes, and whether
 * it has to be connected. An ordinary next hop is keyed by its address alone.
 */
static void bnc_json_key(const struct bgp_nexthop_cache *bnc, char *buf, size_t len)
{
	uint8_t host = bnc->prefix.family == AF_INET ? IPV4_MAX_BITLEN : IPV6_MAX_BITLEN;
	struct interface *ifp;

	inet_ntop(bnc->prefix.family, &bnc->prefix.u.prefix, buf, len);
	if (bnc->prefix.prefixlen < host)
		snprintfrr(buf + strlen(buf), len - strlen(buf), "/%u", bnc->prefix.prefixlen);
	if (bnc->ifindex_ipv6_ll) {
		ifp = if_lookup_by_index(bnc->ifindex_ipv6_ll, bnc->bgp->vrf_id);
		if (ifp)
			snprintfrr(buf + strlen(buf), len - strlen(buf), " interface %s",
				   ifp->name);
		else
			snprintfrr(buf + strlen(buf), len - strlen(buf), " ifindex %u",
				   bnc->ifindex_ipv6_ll);
	}
	if (bnc->srte_color)
		snprintfrr(buf + strlen(buf), len - strlen(buf), " color %u", bnc->srte_color);
	if (bnc->is_evpn_gwip_nexthop)
		strlcat(buf, " evpn-gateway-ip", len);
	if (bnc->must_be_connected)
		strlcat(buf, " connected", len);
}

static void bgp_show_nexthop(struct vty *vty, struct bgp *bgp, struct bgp_nexthop_cache *bnc,
			     bool detail, bool uj)
{
	char buf[PREFIX2STR_BUFFER];
	char key[PREFIX2STR_BUFFER + IFNAMSIZ + 64];
	time_t tbuf;
	char timebuf[32];
	const struct peer *peer = LIST_FIRST(&bnc->peers);
	json_object *json_last_update = NULL;
	json_object *json_nexthop = NULL;
	char time_buf[64];
	const char *state;
	char why[128];

	if (uj)
		json_nexthop = json_object_new_object();
	if (bnc->srte_color) {
		if (uj)
			json_object_int_add(json_nexthop, "srteColor",
					    bnc->srte_color);
		else
			vty_out(vty, " SR-TE color %u -", bnc->srte_color);
	}
	if (uj)
		json_object_int_add(json_nexthop, "zebraRegistrationId",
				    (int64_t)bgp_nht_registration_id(bnc));
	inet_ntop(bnc->prefix.family, &bnc->prefix.u.prefix, buf, sizeof(buf));
	if (CHECK_FLAG(bnc->flags, BGP_NEXTHOP_VALID)) {
		if (uj) {
			json_object_boolean_true_add(json_nexthop, "valid");
			json_object_boolean_true_add(json_nexthop, "complete");
			json_object_int_add(json_nexthop, "igpMetric",
					    bnc->metric);
			json_object_int_add(json_nexthop, "pathCount",
					    bnc->path_count);
			if (peer)
				json_object_string_add(json_nexthop, "peer",
						       peer->host);
			if (bnc->is_evpn_gwip_nexthop)
				json_object_boolean_true_add(json_nexthop,
							     "isEvpnGatewayIp");
			json_object_string_addf(json_nexthop, "resolvedPrefix", "%pFX",
						&bnc->resolved_prefix);
			if (bnc->answer_source != ZAPI_NHT_SOURCE_NO)
				json_object_string_add(json_nexthop, "gatewaySource",
						       zapi_nht_source_str(bnc->answer_source));
		} else {
			vty_out(vty, " %s valid [IGP metric %d], #paths %d",
				buf, bnc->metric, bnc->path_count);
			if (peer)
				vty_out(vty, ", peer %s", peer->host);
			if (bnc->is_evpn_gwip_nexthop)
				vty_out(vty, " EVPN Gateway IP");
			vty_out(vty, "\n  Resolved prefix %pFX",
				&bnc->resolved_prefix);
			vty_out(vty, "\n");
		}
		bgp_show_nexthops_detail(vty, bgp, bnc, json_nexthop);
	} else if (CHECK_FLAG(bnc->flags, BGP_NEXTHOP_EVPN_INCOMPLETE)) {
		if (uj) {
			json_object_boolean_true_add(json_nexthop, "valid");
			json_object_boolean_false_add(json_nexthop, "complete");
			json_object_int_add(json_nexthop, "igpMetric",
					    bnc->metric);
			json_object_int_add(json_nexthop, "pathCount",
					    bnc->path_count);
			if (bnc->is_evpn_gwip_nexthop)
				json_object_boolean_true_add(json_nexthop,
							     "isEvpnGatewayIp");
		} else {
			vty_out(vty,
				" %s overlay index unresolved [IGP metric %d], #paths %d",
				buf, bnc->metric, bnc->path_count);
			if (bnc->is_evpn_gwip_nexthop)
				vty_out(vty, " EVPN Gateway IP");
			vty_out(vty, "\n");
		}
		bgp_show_nexthops_detail(vty, bgp, bnc, json_nexthop);
	} else {
		if (uj) {
			json_object_boolean_false_add(json_nexthop, "valid");
			json_object_boolean_false_add(json_nexthop, "complete");
			json_object_int_add(json_nexthop, "pathCount",
					    bnc->path_count);
			if (peer)
				json_object_string_add(json_nexthop, "peer",
						       peer->host);
			if (bnc->is_evpn_gwip_nexthop)
				json_object_boolean_true_add(json_nexthop, "isEvpnGatewayIp");
			if (!CHECK_FLAG(bnc->flags, BGP_NEXTHOP_REGISTERED))
				json_object_boolean_false_add(json_nexthop, "isRegistered");
		} else {
			vty_out(vty, " %s invalid, #paths %d", buf,
				bnc->path_count);
			if (peer)
				vty_out(vty, ", peer %s", peer->host);
			if (bnc->is_evpn_gwip_nexthop)
				vty_out(vty, " EVPN Gateway IP");
			vty_out(vty, "\n");
			if (!CHECK_FLAG(bnc->flags, BGP_NEXTHOP_REGISTERED))
				vty_out(vty, "  Is not Registered\n");
		}
	}
	if (bnc->gateway) {
		state = evpn_gw_show(bnc->gateway, why, sizeof(why));
		if (uj)
			json_object_string_add(json_nexthop, "gatewayState", state);
		else
			vty_out(vty, "  Gateway: %s\n", why);
	}
	if (uj)
		json_object_boolean_add(json_nexthop, "mustBeConnected",
					CHECK_FLAG(bnc->flags, BGP_NEXTHOP_CONNECTED));
	else if (CHECK_FLAG(bnc->flags, BGP_NEXTHOP_CONNECTED))
		vty_out(vty, "  Must be Connected\n");
	tbuf = time(NULL) - (monotime(NULL) - bnc->last_update);
	if (uj) {
		if (detail) {
			json_last_update = json_object_new_object();
			json_object_int_add(json_last_update, "epoch", tbuf);
			json_object_string_add(json_last_update, "string",
					       time_to_string_json(bnc->last_update, timebuf));
			json_object_object_add(json_nexthop, "lastUpdate",
					       json_last_update);
		} else {
			json_object_int_add(json_nexthop, "lastUpdate", tbuf);
		}
		/* Calculate last-update time and convert it into dd:hh:mm:ss
		 * display format
		 */
		time_to_date_string(bnc->last_update, time_buf, sizeof(time_buf));
		json_object_string_add(json_nexthop, "lastUpdateStr", time_buf);
	} else {
		vty_out(vty, "  Last update: %s", time_to_string(bnc->last_update, timebuf));
	}

	/* show paths dependent on nexthop, if needed. */
	if (detail)
		bgp_show_nexthop_paths(vty, bgp, bnc, json_nexthop);

	if (uj) {
		bnc_json_key(bnc, key, sizeof(key));
		vty_out(vty, "\"%s\":", key);
		vty_json_no_pretty(vty, json_nexthop);
	}
}

static void bgp_show_nexthops(struct vty *vty, struct bgp *bgp, bool import_table, bool uj,
			      afi_t afi, bool detail)
{
	struct bgp_nexthop_cache *bnc;
	struct bgp_nexthop_cache_head(*tree)[AFI_MAX];
	bool firstafi = true;
	bool firstnh = true;

	if (!uj) {
		if (import_table)
			vty_out(vty, "Current BGP import check cache:\n");
		else
			vty_out(vty, "Current BGP nexthop cache:\n");
	}
	if (import_table)
		tree = &bgp->import_check_table;
	else
		tree = &bgp->nexthop_cache_table;

	if (afi == AFI_IP || afi == AFI_IP6) {
		if (uj)
			vty_out(vty, "%s:{", (afi == AFI_IP) ? "\"ipv4\"" : "\"ipv6\"");
		frr_each (bgp_nexthop_cache, &(*tree)[afi], bnc) {
			if (uj)
				vty_out(vty, "%s", firstnh ? "" : ",");
			bgp_show_nexthop(vty, bgp, bnc, detail, uj);
			firstnh = false;
		}
		if (uj)
			vty_out(vty, "}");
		return;
	}

	for (afi = AFI_IP; afi < AFI_MAX; afi++) {
		if (afi != AFI_IP && afi != AFI_IP6)
			continue;
		if (uj)
			vty_out(vty, "%s%s:{", firstafi ? "" : ",",
				(afi == AFI_IP) ? "\"ipv4\"" : "\"ipv6\"");
		firstafi = false;
		firstnh = true;
		frr_each (bgp_nexthop_cache, &(*tree)[afi], bnc) {
			if (uj)
				vty_out(vty, "%s", firstnh ? "" : ",");
			bgp_show_nexthop(vty, bgp, bnc, detail, uj);
			firstnh = false;
		}

		if (uj)
			vty_out(vty, "}");
	}
}

static int show_ip_bgp_nexthop_table(struct vty *vty, const char *name, const char *nhopip_str,
				     bool import_table, bool uj, afi_t afi, bool detail)
{
	struct bgp *bgp;

	if (name && !strmatch(name, VRF_DEFAULT_NAME))
		bgp = bgp_lookup_by_name(name);
	else
		bgp = bgp_get_default();
	if (!bgp) {
		if (!uj)
			vty_out(vty, "%% No such BGP instance exist\n");
		return CMD_WARNING;
	}

	if (nhopip_str) {
		struct prefix nhop;
		struct bgp_nexthop_cache_head (*tree)[AFI_MAX];
		struct bgp_nexthop_cache *bnc;
		bool found = false;

		if (!str2prefix(nhopip_str, &nhop)) {
			if (!uj)
				vty_out(vty, "nexthop address is malformed\n");
			return CMD_WARNING;
		}
		tree = import_table ? &bgp->import_check_table
				    : &bgp->nexthop_cache_table;
		if (uj)
			vty_out(vty, "%s:{",
				(family2afi(nhop.family) == AFI_IP) ? "\"ipv4\"" : "\"ipv6\"");
		frr_each (bgp_nexthop_cache, &(*tree)[family2afi(nhop.family)],
			  bnc) {
			if (prefix_cmp(&bnc->prefix, &nhop))
				continue;
			if (uj && found)
				vty_out(vty, ",");
			bgp_show_nexthop(vty, bgp, bnc, true, uj);
			found = true;
		}
		if (!found && !uj)
			vty_out(vty, "nexthop %s does not have entry\n",
				nhopip_str);

		if (uj)
			vty_out(vty, "}");
	} else
		bgp_show_nexthops(vty, bgp, import_table, uj, afi, detail);

	return CMD_SUCCESS;
}

static void bgp_show_all_instances_nexthops_vty(struct vty *vty, bool uj, afi_t afi, bool detail)
{
	struct listnode *node, *nnode;
	struct bgp *bgp;
	const char *inst_name;
	bool firstinst = true;

	for (ALL_LIST_ELEMENTS(bm->bgp, node, nnode, bgp)) {
		inst_name = (bgp->inst_type == BGP_INSTANCE_TYPE_DEFAULT)
				    ? VRF_DEFAULT_NAME
				    : bgp->name;
		if (uj)
			vty_out(vty, "%s%pSJ:{", firstinst ? "" : ",", inst_name);

		else
			vty_out(vty, "\nInstance %s:\n", inst_name);

		bgp_show_nexthops(vty, bgp, false, uj, afi, detail);
		firstinst = false;
		if (uj)
			vty_out(vty, "}");
	}
}

#include "bgpd/bgp_nexthop_clippy.c"

DEFPY (show_ip_bgp_nexthop,
       show_ip_bgp_nexthop_cmd,
       "show [ip] bgp [<view|vrf> VIEWVRFNAME$vrf] nexthop [<A.B.C.D|X:X::X:X>$nhop] [<ipv4$afi [A.B.C.D$nhop]|ipv6$afi [X:X::X:X$nhop]>] [detail$detail] [json$uj]",
       SHOW_STR
       IP_STR
       BGP_STR
       BGP_INSTANCE_HELP_STR
       "BGP nexthop table\n"
       "IPv4 nexthop address\n"
       "IPv6 nexthop address\n"
       "BGP nexthop IPv4 table\n"
       "IPv4 nexthop address\n"
       "BGP nexthop IPv6 table\n"
       "IPv6 nexthop address\n"
       "Show detailed information\n"
       JSON_STR)
{
	int rc = 0;
	afi_t afiz = AFI_UNSPEC;

	if (uj)
		vty_out(vty, "{\n");

	if (afi)
		afiz = bgp_vty_afi_from_str(afi);

	rc = show_ip_bgp_nexthop_table(vty, vrf, nhop_str, false, uj, afiz, detail);

	if (uj)
		vty_out(vty, "}\n");

	return rc;
}

DEFPY (show_ip_bgp_import_check,
       show_ip_bgp_import_check_cmd,
       "show [ip] bgp [<view|vrf> VIEWVRFNAME$vrf] import-check-table [detail$detail] [json$uj]",
       SHOW_STR
       IP_STR
       BGP_STR
       BGP_INSTANCE_HELP_STR
       "BGP import check table\n"
       "Show detailed information\n"
       JSON_STR)
{
	int rc = 0;

	if (uj)
		vty_out(vty, "{\n");

	rc = show_ip_bgp_nexthop_table(vty, vrf, NULL, true, uj, AFI_UNSPEC, detail);

	if (uj)
		vty_out(vty, "}\n");

	return rc;
}

DEFPY (show_ip_bgp_instance_all_nexthop,
       show_ip_bgp_instance_all_nexthop_cmd,
       "show [ip] bgp <view|vrf> all nexthop [<ipv4|ipv6>$afi] [detail$detail] [json$uj]",
       SHOW_STR
       IP_STR
       BGP_STR
       BGP_INSTANCE_ALL_HELP_STR
       "BGP nexthop table\n"
       "BGP IPv4 nexthop table\n"
       "BGP IPv6 nexthop table\n"
       "Show detailed information\n"
       JSON_STR)
{
	afi_t afiz = AFI_UNSPEC;

	if (uj)
		vty_out(vty, "{");

	if (afi)
		afiz = bgp_vty_afi_from_str(afi);

	bgp_show_all_instances_nexthops_vty(vty, uj, afiz, detail);

	if (uj)
		vty_out(vty, "}");

	return CMD_SUCCESS;
}

void bgp_scan_init(struct bgp *bgp)
{
	afi_t afi;

	LIST_INIT(&bgp->nht_by_neighbor);
	LIST_INIT(&bgp->nht_by_check);

	for (afi = AFI_IP; afi < AFI_MAX; afi++) {
		bgp_nexthop_cache_init(&bgp->nexthop_cache_table[afi]);
		bgp_nexthop_cache_init(&bgp->import_check_table[afi]);
		bgp->connected_table[afi] = bgp_table_init(bgp, afi,
			SAFI_UNICAST);
	}
}

void bgp_scan_vty_init(void)
{
	install_element(VIEW_NODE, &show_ip_bgp_nexthop_cmd);
	install_element(VIEW_NODE, &show_ip_bgp_import_check_cmd);
	install_element(VIEW_NODE, &show_ip_bgp_instance_all_nexthop_cmd);
}

void bgp_scan_finish(struct bgp *bgp)
{
	afi_t afi;

	bgp_path_nht_lists_reset(bgp);

	for (afi = AFI_IP; afi < AFI_MAX; afi++) {
		/* Only the current one needs to be reset. */
		bgp_nexthop_cache_reset(&bgp->nexthop_cache_table[afi]);
		bgp_nexthop_cache_reset(&bgp->import_check_table[afi]);

		bgp->connected_table[afi]->route_table->cleanup =
			bgp_connected_cleanup;
		bgp_table_unlock(bgp->connected_table[afi]);
		bgp->connected_table[afi] = NULL;
	}
}

char *bgp_nexthop_dump_bnc_flags(struct bgp_nexthop_cache *bnc, char *buf,
				 size_t len)
{
	if (bnc->flags == 0) {
		snprintfrr(buf, len, "None ");
		return buf;
	}

	snprintfrr(buf, len, "%s%s%s%s%s%s%s",
		   CHECK_FLAG(bnc->flags, BGP_NEXTHOP_VALID) ? "Valid " : "",
		   CHECK_FLAG(bnc->flags, BGP_NEXTHOP_REGISTERED) ? "Reg " : "",
		   CHECK_FLAG(bnc->flags, BGP_NEXTHOP_CONNECTED) ? "Conn " : "",
		   CHECK_FLAG(bnc->flags, BGP_NEXTHOP_ANSWERED) ? "Answered " : "",
		   CHECK_FLAG(bnc->flags, BGP_STATIC_ROUTE) ? "Static " : "",
		   CHECK_FLAG(bnc->flags, BGP_STATIC_ROUTE_EXACT_MATCH) ? "Static Exact " : "",
		   CHECK_FLAG(bnc->flags, BGP_NEXTHOP_LABELED_VALID) ? "Label Valid " : "");

	return buf;
}

char *bgp_nexthop_dump_bnc_change_flags(struct bgp_nexthop_cache *bnc,
					char *buf, size_t len)
{
	if (bnc->flags == 0) {
		snprintfrr(buf, len, "None ");
		return buf;
	}

	snprintfrr(buf, len, "%s%s",
		   CHECK_FLAG(bnc->change_flags, BGP_NEXTHOP_CHANGED) ? "Changed " : "",
		   CHECK_FLAG(bnc->change_flags, BGP_NEXTHOP_METRIC_CHANGED) ? "Metric " : "");

	return buf;
}
