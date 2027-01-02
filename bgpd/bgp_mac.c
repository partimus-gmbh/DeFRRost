// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * BGPd - Mac hash code
 * Copyright (C) 2018 Cumulus Networks, Inc.
 *               Donald Sharp
 */
#include <zebra.h>

#include <jhash.h>
#include <hash.h>
#include <prefix.h>
#include <memory.h>
#include <darr.h>

#include "bgpd/bgpd.h"
#include "bgpd/bgp_mac.h"
#include "bgpd/bgp_memory.h"
#include "bgpd/bgp_label.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_packet.h"
#include "bgpd/bgp_rd.h"
#include "bgpd/bgp_debug.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_trace.h"

DEFINE_MTYPE_STATIC(BGPD, BSM, "Mac Hash Entry");
DEFINE_MTYPE_STATIC(BGPD, BSM_STRING, "Mac Hash Entry Intf String");

PREDECL_HASH(self_names);
PREDECL_DLIST(mac_names);

struct bgp_self_mac {
	struct ethaddr macaddr;
	/* the interfaces that have it, in the order they came: never none */
	struct mac_names_head names;
};

/* The name of an interface and the one MAC it has. */
struct bgp_self_name {
	struct self_names_item names_item;
	struct mac_names_item mac_item;
	struct bgp_self_mac *bsm;
	char ifname[IFNAMSIZ];
};

DECLARE_DLIST(mac_names, struct bgp_self_name, mac_item);

static int self_names_cmp(const struct bgp_self_name *a, const struct bgp_self_name *b)
{
	return strcmp(a->ifname, b->ifname);
}

static uint32_t self_names_hash(const struct bgp_self_name *name)
{
	return jhash(name->ifname, strlen(name->ifname), 0xa5a5dead);
}

DECLARE_HASH(self_names, struct bgp_self_name, names_item, self_names_cmp, self_names_hash);
static struct self_names_head self_names;

/*
 * The router MACs that routes of this node have, or can have, by what is written and
 * what zebra said: sorted, each once. No record of who has one is kept: they are
 * gathered anew behind each change (bgp_evpn_announced_macs()).
 */
static struct ethaddr *announced;
static struct event *t_announced;

static int mac_cmp(const void *a, const void *b)
{
	return memcmp(a, b, ETH_ALEN);
}

static bool mac_in(const struct ethaddr *macs, const struct ethaddr *mac)
{
	return macs && bsearch(mac, macs, darr_len(macs), sizeof(*macs), mac_cmp);
}

static unsigned int bgp_mac_hash_key_make(const void *data)
{
	const struct bgp_self_mac *bsm = data;

	return jhash(&bsm->macaddr, ETH_ALEN, 0xa5a5dead);
}

static bool bgp_mac_hash_cmp(const void *d1, const void *d2)
{
	const struct bgp_self_mac *bsm1 = d1;
	const struct bgp_self_mac *bsm2 = d2;

	if (memcmp(&bsm1->macaddr, &bsm2->macaddr, ETH_ALEN) == 0)
		return true;

	return false;
}

void bgp_mac_init(void)
{
	bm->self_mac_hash = hash_create(bgp_mac_hash_key_make, bgp_mac_hash_cmp,
					"BGP MAC Hash");
	self_names_init(&self_names);
}

static void bgp_mac_hash_free(void *data)
{
	struct bgp_self_mac *bsm = data;
	struct bgp_self_name *name;

	while ((name = mac_names_pop(&bsm->names))) {
		self_names_del(&self_names, name);
		XFREE(MTYPE_BSM_STRING, name);
	}
	mac_names_fini(&bsm->names);

	XFREE(MTYPE_BSM, bsm);
}

void bgp_mac_finish(void)
{
	event_cancel(&t_announced);
	darr_free(announced);
	hash_clean_and_free(&bm->self_mac_hash, bgp_mac_hash_free);
	self_names_fini(&self_names);
}

static void *bgp_mac_hash_alloc(void *p)
{
	const struct bgp_self_mac *orig = p;
	struct bgp_self_mac *bsm;

	bsm = XCALLOC(MTYPE_BSM, sizeof(struct bgp_self_mac));
	memcpy(&bsm->macaddr, &orig->macaddr, ETH_ALEN);
	mac_names_init(&bsm->names);

	return bsm;
}

static struct bgp_self_name *self_name_find(const char *ifname)
{
	struct bgp_self_name key;

	strlcpy(key.ifname, ifname, sizeof(key.ifname));
	return self_names_find(&self_names, &key);
}

/* name leaves its MAC, which goes with the last one that has it */
static void self_name_leave(struct bgp_self_name *name)
{
	struct bgp_self_mac *bsm = name->bsm;
	struct ethaddr mac = bsm->macaddr;

	mac_names_del(&bsm->names, name);
	name->bsm = NULL;
	if (mac_names_count(&bsm->names))
		return;
	hash_release(bm->self_mac_hash, bsm);
	bgp_mac_hash_free(bsm);
	if (!mac_in(announced, &mac))
		bgp_evpn_self_mac_changed(&mac);
}

/* Add/Update entry of the 'bgp mac hash' table.
 * The VRF imports only need a new look if
 * a new hash bucket is allocated.
 * Learning an existing mac on a new interface (or
 * having an existing mac move from one interface to
 * another) does not result in changes to self mac
 * state, so nothing needs a new look.
 */
void bgp_mac_add_mac_entry(struct interface *ifp)
{
	struct bgp_self_mac lookup;
	struct bgp_self_name *name = self_name_find(ifp->name);
	struct bgp_self_mac *bsm;
	bool mac_added = false;

	memcpy(&lookup.macaddr, &ifp->hw_addr, ETH_ALEN);
	bsm = hash_lookup(bm->self_mac_hash, &lookup);
	if (!bsm) {
		bsm = hash_get(bm->self_mac_hash, &lookup, bgp_mac_hash_alloc);
		/* mac is new, the VRF imports need a new look */
		mac_added = true;
	}

	/* the interface has it already */
	if (name && name->bsm == bsm)
		return;

	/* a move, or an interface that is new */
	if (name) {
		self_name_leave(name);
	} else {
		name = XCALLOC(MTYPE_BSM_STRING, sizeof(*name));
		strlcpy(name->ifname, ifp->name, sizeof(name->ifname));
		self_names_add(&self_names, name);
	}
	name->bsm = bsm;
	mac_names_add_tail(&bsm->names, name);

	if (mac_added && !mac_in(announced, &bsm->macaddr))
		bgp_evpn_self_mac_changed(&bsm->macaddr);
}

void bgp_mac_del_mac_entry(struct interface *ifp)
{
	struct bgp_self_name *name = self_name_find(ifp->name);

	/* whatever MAC ifp has by now: the entry is the interface's, not the MAC's */
	if (!name)
		return;

	/*
	 * Write code to allow old mac address to no-longer
	 * win if we happen to have received it from a peer.
	 */
	self_name_leave(name);
	self_names_del(&self_names, name);
	XFREE(MTYPE_BSM_STRING, name);
}

static bool interface_has(const struct ethaddr *mac)
{
	struct bgp_self_mac lookup = { .macaddr = *mac };

	return hash_lookup(bm->self_mac_hash, &lookup);
}

/* Whether mac is one of this node's own: a local interface has it, or a route of this
 * node as its router MAC. The VRF import of EVPN routes refuses routes whose router
 * MAC is one of them.
 */
bool bgp_mac_exist(const struct ethaddr *mac)
{
	return !is_zero_mac(mac) && (interface_has(mac) || mac_in(announced, mac));
}

/* The MACs that one of the two has and the other has not are news, but for an interface's */
static void announced_told(const struct ethaddr *macs, const struct ethaddr *others)
{
	const struct ethaddr *mac;

	darr_foreach_p (macs, mac)
		if (!mac_in(others, mac) && !interface_has(mac))
			bgp_evpn_self_mac_changed(mac);
}

static void announced_gather(struct event *event)
{
	struct ethaddr *macs = bgp_evpn_announced_macs(), *was = announced;
	unsigned int n = 0;

	if (macs)
		qsort(macs, darr_len(macs), sizeof(*macs), mac_cmp);
	for (unsigned int i = 0; i < darr_len(macs); i++)
		if (!is_zero_mac(&macs[i]) && (!n || memcmp(&macs[n - 1], &macs[i], ETH_ALEN)))
			macs[n++] = macs[i];
	if (macs)
		darr_setlen(macs, n);

	/* the imports ask bgp_mac_exist() while they are told */
	announced = macs;
	announced_told(was, macs);
	announced_told(macs, was);
	darr_free(was);
}

bool bgp_mac_announced_any(void)
{
	return darr_len(announced) != 0;
}

/* a commit or a start of zebra changes many instances one behind the other */
#define ANNOUNCED_GATHER_MS 10

void bgp_mac_announced_ask(void)
{
	/* what ends with the daemon imports nothing again */
	if (!bm->terminating)
		event_add_timer_msec(bm->master, announced_gather, NULL, ANNOUNCED_GATHER_MS,
				     &t_announced);
}

static void bgp_mac_show_mac_entry(struct hash_bucket *bucket, void *arg)
{
	struct vty *vty = arg;
	struct bgp_self_mac *bsm = bucket->data;
	const struct bgp_self_name *name;
	char buf_mac[ETHER_ADDR_STRLEN];

	vty_out(vty, "Mac Address: %s ",
		prefix_mac2str(&bsm->macaddr, buf_mac, sizeof(buf_mac)));

	frr_each (mac_names, &bsm->names, name)
		vty_out(vty, "%s ", name->ifname);
	if (mac_in(announced, &bsm->macaddr))
		vty_out(vty, "(announced) ");

	vty_out(vty, "\n");
}

void bgp_mac_dump_table(struct vty *vty)
{
	const struct ethaddr *mac;

	hash_iterate(bm->self_mac_hash, bgp_mac_show_mac_entry, vty);
	/* those that no interface has */
	darr_foreach_p (announced, mac)
		if (!interface_has(mac))
			vty_out(vty, "Mac Address: %pEA (announced)\n", mac);
}
