// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The owner of zebra's L2 instances, see zebra_evpn_l2.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "darr.h"
#include "frrevent.h"
#include "log.h"
#include "monotime.h"

#include "zebra/debug.h"
#include "zebra/interface.h"
#include "zebra/rib.h"
#include "zebra/zebra_evpn.h"
#include "zebra/zebra_evpn_adapter.h"
#include "zebra/zebra_evpn_adv.h"
#include "zebra/zebra_evpn_domain.h"
#include "zebra/zebra_evpn_es_word.h"
#include "zebra/zebra_evpn_fdb_read_wire.h"
#include "zebra/zebra_evpn_fdb_wire.h"
#include "zebra/zebra_evpn_flood_wire.h"
#include "zebra/zebra_evpn_l2.h"
#include "zebra/zebra_evpn_look.h"
#include "zebra/zebra_evpn_mac.h"
#include "zebra/zebra_evpn_mh.h"
#include "zebra/zebra_evpn_neigh.h"
#include "zebra/zebra_evpn_neigh_wire.h"
#include "zebra/zebra_evpn_place.h"
#include "zebra/zebra_evpn_vxlan.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_trace.h"
#include "zebra/zebra_vrf.h"
#include "zebra/zebra_vxlan.h"
#include "zebra/zebra_vxlan_if.h"
#include "zebra/zebra_vxlan_private.h"

void zevpn_l2_walk(void (*func)(struct zebra_evpn *zevpn, void *arg), void *arg)
{
	struct zebra_evpn *zevpn, *next;

	for (zevpn = zevpn_domain_l2_first(); zevpn; zevpn = next) {
		next = zevpn_domain_l2_next(zevpn);
		func(zevpn, arg);
	}
}

struct zebra_evpn *zevpn_l2_find(bool (*match)(struct zebra_evpn *zevpn, void *arg), void *arg)
{
	struct zebra_evpn *zevpn;

	for (zevpn = zevpn_domain_l2_first(); zevpn; zevpn = zevpn_domain_l2_next(zevpn))
		if (match(zevpn, arg))
			return zevpn;
	return NULL;
}

static struct zevpn_l2_elem l2_elem_of(const struct zebra_evpn *zevpn)
{
	struct zevpn_l2_elem elem = {
		.key = zevpn->key,
		.vni = zevpn->vni,
		.incarnation = zevpn->incarnation,
		.selection = zevpn->selection,
		.device = zevpn->binding->vxlan_if,
	};

	strlcpy(elem.tenant, zevpn->tenant, sizeof(elem.tenant));
	return elem;
}

static struct zevpn_vrf_ref l2_selection_ref(struct zebra_vrf *zvrf)
{
	return (struct zevpn_vrf_ref){ .object = zvrf, .id = zvrf ? zvrf_id(zvrf) : 0 };
}

/* What every run finds, but for the entries, the carriers and the selection asked for */
static struct zevpn_l2_world l2_world(enum zevpn_l2_run run, struct zebra_vrf *held)
{
	return (struct zevpn_l2_world){
		.run = run,
		.held = l2_selection_ref(held),
		.held_number = zebra_evpn_selection_number(),
		.ending = zebra_router_in_shutdown(),
	};
}

static void l2_elem_collect(struct zebra_evpn *zevpn, void *arg)
{
	struct zevpn_l2_elem **elems = arg;

	*darr_append(*elems) = l2_elem_of(zevpn);
}

/* The plan of a run over every VNI */
static void l2_plan_all(struct zevpn_l2_world *world, const struct zevpn_l2_carrier *carriers,
			struct zevpn_l2_plan *plan)
{
	struct zevpn_l2_elem *elems = NULL;

	zevpn_l2_walk(l2_elem_collect, &elems);
	world->entries = zevpn_inventory_applied(&world->transport);
	world->n_entries = darr_len(world->entries);
	world->carriers = carriers;
	world->n_carriers = darr_len(carriers);
	zevpn_l2_plan(elems, darr_len(elems), world, plan);
	darr_free(elems);
}

/* ---- the look ---- */

/*
 * The VRF of the SVI in use, which bgpd is told, the instance's place in the
 * list of that tenant's L3VNI and the subnets it sends for the tenant. Without
 * such an SVI, or while it does not serve, it is of no tenant.
 */
static void l2_tenant_follow(struct zebra_evpn *zevpn)
{
	const struct interface *svi = zebra_evpn_svi(zevpn);
	const ifindex_t subnet_on = svi && zevpn->held.word == ZEVPN_PLACE_UP ? svi->ifindex : 0;
	vrf_id_t vrf_id = zebra_evpn_svi_vrf_id(zevpn);
	struct zebra_l3vni *before;

	if (zevpn->vrf_id != vrf_id) {
		before = zl3vni_from_vrf(zevpn->vrf_id);
		if (before)
			listnode_delete(before->l2vnis, zevpn);
		zevpn->vrf_id = vrf_id;
	}
	zebra_evpn_l3vni_membership_sync(zevpn);
	zebra_evpn_subnets_sync(zevpn);

	/* the clients are told of an address in the subnet which bridge domain it is in */
	if (zevpn->subnet_on != subnet_on) {
		zevpn->subnet_on = subnet_on;
		zebra_rib_queue_nht_look();
	}
}

/*
 * The instance does not serve, its word says why. bgpd hears the end first, then
 * what it had of the hosts goes, uninstall: from the kernel too.
 */
static void l2_withdraw(struct zebra_evpn *zevpn, bool uninstall)
{
	l2_tenant_follow(zevpn);
	zebra_evpn_send_del_to_client(zevpn);
	zebra_evpn_neigh_del_all(zevpn, uninstall, 0, DEL_ALL_NEIGH, NULL);
	zebra_evpn_mac_del_all(zevpn, uninstall, 0, DEL_ALL_MAC, NULL);
	zebra_evpn_vtep_del_all(zevpn, NULL);
	zebra_evpn_es_words_end(zevpn, RIB_CUT_ALL, NULL);
	/* the addresses of the IRB sets went with the hosts, they stay the node's */
	zebra_evpn_adv_schedule(zevpn, false);
}

static void l2_local_mac_take(struct hash_bucket *bucket, void *arg)
{
	const struct zebra_mac *mac = bucket->data;
	struct ethaddr **macs = arg;

	if (zevpn_mac_is_here(&mac->own))
		*darr_append(*macs) = mac->macaddr;
}

/*
 * What the kernel gave at the place that is left ends as if the kernel had told
 * its delete: bgpd hears it, and an entry that a peer of the segment has too
 * stays. Those of the gateways are the node's, wherever it stands.
 */
static void l2_hosts_end(struct zebra_evpn *zevpn, bool with_macs)
{
	struct ipaddr *ips = NULL, *ip;
	struct ethaddr *macs = NULL, *macaddr;
	struct zebra_neigh *n;
	struct zebra_mac *mac;

	frr_each (zebra_neigh_db, zevpn->neigh_table, n)
		if (CHECK_FLAG(n->flags, ZEBRA_NEIGH_LOCAL) &&
		    !CHECK_FLAG(n->flags, ZEBRA_NEIGH_IRB))
			*darr_append(ips) = n->ip;
	darr_foreach_p (ips, ip)
		zebra_evpn_neigh_del_ip(zevpn, ip);
	darr_free(ips);
	if (!with_macs)
		return;

	hash_iterate(zevpn->mac_table, l2_local_mac_take, &macs);
	darr_foreach_p (macs, macaddr) {
		/* one that was kept for its neighbors alone went with them */
		mac = zebra_evpn_mac_lookup(zevpn, macaddr);
		if (mac && zevpn_mac_is_here(&mac->own))
			zebra_evpn_del_local_mac(zevpn, mac, false);
	}
	darr_free(macs);
}

/*
 * The one writer of the word. Whether zebra may use the device at all is a fact of
 * the flood entries, as the binding is.
 */
static void l2_word_set(struct zebra_evpn *zevpn, enum zevpn_word word)
{
	const bool refused = zevpn_place_refuses(zevpn->held.word);

	zevpn->held.word = word;
	if (refused != zevpn_place_refuses(word))
		zflood_kick_instance(zevpn);
}

/* It has these devices and is at that place. The hosts of the one before have ended. */
static void l2_stand(struct zebra_evpn *zevpn, const struct zevpn_place *place,
		     const struct zevpn_devices *devs, const struct zevpn_l2_moves *moves)
{
	const struct zevpn_binding *b = zevpn->binding;
	struct zebra_neigh *n;

	l2_word_set(zevpn, place->word);
	zevpn->held = *place;
	zevpn_bind(b, devs, false);
	if (!moves->svi)
		return;
	/* the SVI can be up or down with the same devices */
	zneigh_kick_instance(b);
	/* a neighbor behind a tunnel is active where an SVI can have it */
	frr_each (zebra_neigh_db, zevpn->neigh_table, n)
		zebra_evpn_neigh_remote_settle(n, place->svi_up);
}

static void l2_stand_log(const struct zebra_evpn *zevpn)
{
	const struct zevpn_binding *b = zevpn->binding;
	const char *word = zevpn_word_name(zevpn->held.word);

	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("L2-VNI %u: device %s, bridge %s, VLAN %u, SVI %s%s, %s", zevpn->vni,
			   b->vxlan_if ? b->vxlan_if->name : "none",
			   b->bridge_if ? b->bridge_if->name : "none", b->vid,
			   b->svi_if ? b->svi_if->name : "none",
			   b->svi_if && !zevpn->held.svi_up ? " (down)" : "", word ? word : "up");
}

/* While it has the VLAN it has the EVIs of the segments on the ports there, told or not */
static void l2_segments_follow(struct zebra_evpn *zevpn)
{
	const struct zevpn_binding *b = zevpn->binding;

	if (zevpn->held.has)
		zebra_evpn_acc_bd_follow(zevpn, b->bridge_if, b->vid);
	else
		zebra_evpn_acc_bd_follow(zevpn, NULL, 0);
}

/* What it had of the hosts is of the service before */
static void l2_serves_anew(struct zebra_evpn *zevpn)
{
	static uint32_t services;

	/* 0 is no service's number */
	services = services + 1 ? services + 1 : 1;
	zevpn->service = services;
}

/* What the kernel has at the place now. The full read brings the hosts of every instance. */
static void l2_read(struct zebra_evpn *zevpn, const struct zevpn_l2_moves *moves)
{
	const struct zevpn_binding *b = zevpn->binding;
	struct zebra_ns *zns = zebra_ns_get();

	if (zebra_evpn_hosts_read_ahead())
		return;
	if (moves->read_hosts) {
		zfdb_read_hosts(b->bridge_if, b->filters ? b->vid : 0);
		/* the row for flooded frames by multicast, if there is one */
		dplane_fdb_read_mcast_for_vni(zns, b->vxlan_if, zevpn->vni);
	}
	if (moves->read_neighbors)
		dplane_neigh_read_for_vlan(zns, b->svi_if);
}

/* ---- the time of an SVI that is outside of its tenant's VRF ---- */

DECLARE_DLIST(zevpn_svi_waits, struct zebra_evpn, svi_wait_item);

/* each time is equally long: the first one is over first */
static struct zevpn_svi_waits_head svi_waits = INIT_DLIST(svi_waits);
static struct event *svi_wait_event;

static int64_t now_usec(void)
{
	struct timeval now;

	monotime(&now);
	return (int64_t)now.tv_sec * 1000000 + now.tv_usec;
}

static void svi_wait_plan(int64_t now);

static void svi_wait_over(struct event *event)
{
	const int64_t now = now_usec();
	struct zebra_evpn *zevpn;

	frr_each (zevpn_svi_waits, &svi_waits, zevpn) {
		if (now - zevpn->svi_wait.since < ZEVPN_SVI_WAIT_USEC)
			break;
		zevpn_due(zevpn->binding);
	}
	zevpn_look_due();
	svi_wait_plan(now_usec());
}

static void svi_wait_plan(int64_t now)
{
	const struct zebra_evpn *first = zevpn_svi_waits_first(&svi_waits);
	int64_t left;

	event_cancel(&svi_wait_event);
	if (!first || zebra_router_in_shutdown())
		return;
	left = first->svi_wait.since + ZEVPN_SVI_WAIT_USEC - now;
	event_add_timer_msec(zrouter.master, svi_wait_over, NULL, MAX(left, 0) / 1000 + 1,
			     &svi_wait_event);
}

/* The one writer of svi_wait and of the list */
static void svi_wait_set(struct zebra_evpn *zevpn, struct zevpn_svi_wait next, int64_t now)
{
	const bool before = zevpn->svi_wait.runs;

	zevpn->svi_wait = next;
	if (next.runs == before)
		return;
	if (next.runs)
		zevpn_svi_waits_add_tail(&svi_waits, zevpn);
	else
		zevpn_svi_waits_del(&svi_waits, zevpn);
	svi_wait_plan(now);
}

/* The word at a look, with the time of its SVI */
static enum zevpn_word svi_wait_look(struct zebra_evpn *zevpn, const struct zevpn_place *now)
{
	const int64_t usec = now_usec();
	const bool ran = zevpn->svi_wait.runs;

	svi_wait_set(zevpn,
		     zevpn_svi_wait_step(&zevpn->svi_wait, now->svi_outside,
					 zevpn->held.word == ZEVPN_PLACE_UP, usec),
		     usec);
	if (ran && zevpn->svi_wait.over)
		zlog_warn("L2-VNI %u of %s/%s is not served: its SVI is in the default VRF and not in that of its tenant",
			  zevpn->vni, zevpn->key.domain, zevpn->key.entry);
	return zevpn_svi_wait_word(&zevpn->svi_wait, now->word);
}

void zevpn_l2_look(struct zebra_evpn *zevpn, bool asked)
{
	const struct zevpn_binding *b = zevpn->binding;
	const struct zevpn_place held = zevpn->held;
	bool was = held.word == ZEVPN_PLACE_UP || zebra_evpn_send_to_client_ok(zevpn);
	struct zevpn_devices devs;
	struct zevpn_place now = zevpn_stand_now(b, &devs).place;
	struct zevpn_l2_moves moves;

	now.word = svi_wait_look(zevpn, &now);
	moves = zevpn_l2_moves(&held, &now);

	/* first the end: what follows takes things away that bgpd counts on */
	if (was && now.word != ZEVPN_PLACE_UP) {
		l2_word_set(zevpn, now.word);
		l2_withdraw(zevpn, true);
	}

	/* the place. A move from one where it serves to another keeps what bgpd's routes hold */
	if (moves.svi) {
		l2_hosts_end(zevpn, moves.rows);
		l2_stand(zevpn, &now, &devs, &moves);
	}
	/* rows of an earlier zebra on what became the instance's */
	if (moves.leftovers)
		zfdb_look_ask();

	/* serving needs the pair of the endpoint */
	zevpn_ep_look(b);
	l2_word_set(zevpn, now.word);
	if (now.word == ZEVPN_PLACE_UP && !zevpn_pair_serves(b, &zevpn->pair)) {
		l2_word_set(zevpn, ZEVPN_PLACE_BRIDGE_UNSETTLED);
		if (was)
			l2_withdraw(zevpn, true);
	}
	/* from here on what the endpoint left of it counts */
	moves = zevpn_l2_moves(&held, &zevpn->held);
	if (moves.read_hosts)
		l2_serves_anew(zevpn);
	if (moves.write) {
		l2_stand_log(zevpn);
		l2_segments_follow(zevpn);
		/* the segments are told with the address of a tunnel's end that works */
		zebra_evpn_es_set_base_evpn(zevpn);
		/* the gateways and the vrrp sets of the bridge domain look where they are */
		zebra_evpn_adv_schedule(zevpn, false);
		zsvc_irb_devices_schedule();
	}

	l2_tenant_follow(zevpn);
	zebra_evpn_tell(zevpn, asked);
	/* by its VLAN, which can be another one, it is elected at each segment */
	zebra_evpn_update_all_es(zevpn);
	if (moves.read_hosts || moves.read_neighbors)
		l2_read(zevpn, &moves);
}

void zevpn_l2_let_go(struct zebra_evpn *zevpn, const struct interface *ifp)
{
	const struct zevpn_binding *b = zevpn->binding;
	struct zevpn_place place = zevpn->held;
	struct zevpn_devices left = { .vxlan = b->vxlan_if };
	struct zevpn_l2_moves moves;

	/* the word stays: if it served the look finds it so, and bgpd hears what comes of it */
	place.svi = (struct zevpn_if_id){};
	place.svi_up = false;
	if (b->bridge_if == ifp) {
		place.bridge = (struct zevpn_if_id){};
		place.filters = false;
		place.stay = 0;
		place.vlan = 0;
		place.has = false;
		zebra_evpn_acc_bd_follow(zevpn, NULL, 0);
	} else {
		left.bridge = b->bridge_if;
		left.filters = b->filters;
		left.vlan = b->vid;
		left.has = b->has;
		left.stay = b->stay;
	}
	moves = zevpn_l2_moves(&zevpn->held, &place);
	l2_hosts_end(zevpn, moves.rows);
	l2_stand(zevpn, &place, &left, &moves);
	l2_tenant_follow(zevpn);
}

/* ---- the set ---- */

/* The one end of an instance */
static void l2_end(struct zebra_evpn *zevpn, bool uninstall)
{
	static const struct zevpn_place nowhere = { .word = ZEVPN_PLACE_NO_VXLAN_DEVICE };
	static const struct zevpn_devices none;
	const struct zevpn_l2_moves moves = zevpn_l2_moves(&zevpn->held, &nowhere);

	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("L2-VNI %u of %s/%s ends", zevpn->vni, zevpn->key.domain,
			   zevpn->key.entry);
	l2_word_set(zevpn, ZEVPN_PLACE_NO_VXLAN_DEVICE);
	svi_wait_set(zevpn, (struct zevpn_svi_wait){}, now_usec());
	/* the subnets go in front of the VNI */
	zevpn->advertise_subnet = 0;
	zebra_evpn_subnets_sync(zevpn);
	l2_withdraw(zevpn, uninstall);
	zevpn->held.has = false;
	l2_segments_follow(zevpn);
	l2_stand(zevpn, &nowhere, &none, &moves);
	/* the group of its endpoint is given back */
	zevpn_ep_look(zevpn->binding);
	zebra_evpn_del(zevpn);
}

/* The one start of an instance: on its device alone, the look finds the rest */
static void l2_start(const struct zevpn_l2_elem *elem)
{
	/* a device of the walk this run made */
	const struct zevpn_devices devs = { .vxlan = (struct interface *)elem->device };
	struct zebra_evpn *zevpn = zebra_evpn_add(elem->vni);

	zevpn->key = elem->key;
	strlcpy(zevpn->tenant, elem->tenant, sizeof(zevpn->tenant));
	zevpn->incarnation = elem->incarnation;
	zevpn->selection = elem->selection;
	l2_word_set(zevpn, ZEVPN_PLACE_NO_BRIDGE);
	zevpn_bind(zevpn->binding, &devs, false);

	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("L2-VNI %u of %s/%s starts on %s(%u)", elem->vni, elem->key.domain,
			   elem->key.entry, devs.vxlan->name, devs.vxlan->ifindex);
	frrtrace(4, frr_zebra, zevpn_build_l2vni_hash, elem->vni, devs.vxlan->name,
		 devs.vxlan->ifindex, &zevpn->pair.source);
	/* the IRB sets of a configuration that came first have their addresses, told or not */
	zebra_evpn_adv_schedule(zevpn, true /* replay */);
	zevpn_due(zevpn->binding);
}

static void l2_ends(const struct zevpn_l2_plan *plan)
{
	const struct zevpn_l2_elem *elem;

	darr_foreach_p (plan->ends, elem)
		l2_end(zebra_evpn_lookup(elem->vni), true);
}

static void l2_starts(const struct zevpn_l2_plan *plan)
{
	const struct zevpn_l2_elem *elem;

	darr_foreach_p (plan->starts, elem)
		l2_start(elem);
}

void zevpn_l2_pass_plan(struct zevpn_l2_plan *plan, struct zebra_vrf *held, struct zebra_vrf *asked)
{
	struct zevpn_l2_world world = l2_world(ZEVPN_L2_RUN_PASS, held);
	struct zevpn_l2_carrier *carriers = zebra_vxlan_carriers_all();

	world.asked = l2_selection_ref(asked);
	l2_plan_all(&world, carriers, plan);
	darr_free(carriers);
}

void zevpn_l2_pass_ends(const struct zevpn_l2_plan *plan)
{
	l2_ends(plan);
}

void zevpn_l2_pass_starts(struct zevpn_l2_plan *plan, bool apply)
{
	if (apply)
		l2_starts(plan);
	zevpn_l2_plan_free(plan);
}

void zevpn_l2_run_all(const struct zevpn_l2_carrier *carriers)
{
	struct zevpn_l2_world world = l2_world(ZEVPN_L2_RUN_ALL, zebra_vrf_get_evpn());
	struct zevpn_l2_plan plan;

	l2_plan_all(&world, carriers, &plan);
	l2_ends(&plan);
	l2_starts(&plan);
	zevpn_l2_plan_free(&plan);
}

/* What carries vni, gone not counted */
static struct zevpn_l2_carrier l2_carrier_of(vni_t vni, const struct interface *gone)
{
	struct zevpn_l2_carrier carrier = { .vni = vni };
	struct zebra_vni_carriers found;

	zebra_vxlan_vni_carriers(vni, gone, &found);
	if (found.count > 1)
		carrier.kind = ZEVPN_L2_CARRIER_SEVERAL;
	else if (found.count)
		carrier = (struct zevpn_l2_carrier){ vni, ZEVPN_L2_CARRIER_ONE, found.ifp[0] };
	return carrier;
}

bool zevpn_l2_run_vni(vni_t vni, const struct interface *gone)
{
	struct zevpn_l2_world world = l2_world(ZEVPN_L2_RUN_VNI, zebra_vrf_get_evpn());
	const struct zebra_evpn *zevpn = zebra_evpn_lookup(vni);
	struct zevpn_l2_elem held = {};
	struct zevpn_l2_carrier carrier;
	struct zevpn_l2_plan plan;
	bool acts;

	world.vni = vni;
	zevpn_inventory_applied(&world.transport);
	world.entries = zevpn_l2_entry_applied(vni);
	world.n_entries = world.entries ? 1 : 0;
	/* neither there nor declared: no device makes a difference */
	if (!zevpn && !world.entries)
		return false;
	if (zevpn)
		held = l2_elem_of(zevpn);
	carrier = l2_carrier_of(vni, gone);
	world.carriers = &carrier;
	world.n_carriers = 1;
	zevpn_l2_plan(&held, zevpn ? 1 : 0, &world, &plan);
	acts = darr_len(plan.ends) || darr_len(plan.starts);
	l2_ends(&plan);
	l2_starts(&plan);
	zevpn_l2_plan_free(&plan);
	return acts;
}

void zevpn_l2_device_end(const struct interface *ifp, vni_t vni, bool uninstall)
{
	struct zebra_evpn **ends = zevpn_l2_on_device(ifp, vni), **zevpn;

	darr_foreach_p (ends, zevpn)
		l2_end(*zevpn, uninstall);
	darr_free(ends);
}
