// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Which instance of EVPN has a VLAN of a bridge: the lists of those that claim
 * it, and the time that goes by while several do.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/darr.h"
#include "lib/frrevent.h"
#include "lib/monotime.h"

#include "zebra/interface.h"
#include "zebra/zebra_evpn.h"
#include "zebra/zebra_evpn_adapter_dev.h"
#include "zebra/zebra_evpn_claim.h"
#include "zebra/zebra_evpn_mh.h"
#include "zebra/zebra_l2.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_vxlan_private.h"

static vni_t vni_of(const struct zevpn_binding *b)
{
	return b->kind == ZEVPN_INST_L2 ? b->inst.l2->vni : b->inst.l3->vni;
}

static int claim_cmp(const struct zevpn_binding *a, const struct zevpn_binding *b)
{
	return numcmp(vni_of(a), vni_of(b));
}

DECLARE_RBTREE_UNIQ(zevpn_claims, struct zevpn_binding, claim_item, claim_cmp);
DECLARE_DLIST(zevpn_vlans, struct zevpn_vlan, changed_item);
DECLARE_DLIST(zevpn_vlan_times, struct zevpn_vlan_kind, time_item);

static struct zevpn_vlans_head changed = INIT_DLIST(changed);
/* each time is equally long: the first one is over first */
static struct zevpn_vlan_times_head times = INIT_DLIST(times);
static struct event *time_event;

static int64_t now_usec(void)
{
	struct timeval now;

	monotime(&now);
	return (int64_t)now.tv_sec * 1000000 + now.tv_usec;
}

/* ---- a place ---- */

void zevpn_vlan_start(struct zevpn_vlan *vlan, struct interface *br_if, vlanid_t vid)
{
	*vlan = (struct zevpn_vlan){ .br_if = br_if, .vid = vid };
	for (unsigned int i = 0; i < ZEVPN_VLAN_KINDS; i++) {
		vlan->kinds[i].vlan = vlan;
		zevpn_claims_init(&vlan->kinds[i].claims);
	}
}

void zevpn_vlan_end(struct zevpn_vlan *vlan)
{
	for (unsigned int i = 0; i < ZEVPN_VLAN_KINDS; i++) {
		assert(!zevpn_claims_count(&vlan->kinds[i].claims));
		if (zevpn_vlan_times_anywhere(&vlan->kinds[i]))
			zevpn_vlan_times_del(&times, &vlan->kinds[i]);
	}
	if (zevpn_vlans_anywhere(vlan))
		zevpn_vlans_del(&changed, vlan);
	*vlan = (struct zevpn_vlan){};
}

bool zevpn_vlan_idle(const struct zevpn_vlan *vlan)
{
	for (unsigned int i = 0; i < ZEVPN_VLAN_KINDS; i++)
		if (zevpn_claims_count(&vlan->kinds[i].claims) ||
		    zevpn_vlan_times_anywhere(&vlan->kinds[i]))
			return false;
	return !zevpn_vlans_anywhere(vlan);
}

unsigned int zevpn_vlan_count(const struct zevpn_vlan *vlan)
{
	return zevpn_claims_count(&vlan->kinds[ZEVPN_INST_L2].claims) +
	       zevpn_claims_count(&vlan->kinds[ZEVPN_INST_L3].claims);
}

struct zevpn_vlan *zevpn_vlan_at(const struct interface *br_if, vlanid_t vid)
{
	struct zebra_if *zif = br_if ? br_if->info : NULL;
	struct zebra_evpn_access_bd *acc_bd;

	if (!zif || !IS_ZEBRA_IF_BRIDGE(br_if) || !zif->l2info.br.bridge.vlan_table)
		return NULL;
	if (!vid)
		return &zif->l2info.br.bridge.place;
	acc_bd = zebra_evpn_acc_vl_find_index(vid, br_if->ifindex);
	return acc_bd ? &acc_bd->place : NULL;
}

/* ---- the claims ---- */

static void vlan_changed(struct zevpn_vlan *vlan)
{
	if (!zevpn_vlans_anywhere(vlan))
		zevpn_vlans_add_tail(&changed, vlan);
	zevpn_look_ask();
}

void zevpn_vlan_claim(struct zevpn_binding *binding, struct zevpn_vlan *vlan)
{
	struct zevpn_vlan *before = binding->claims;

	if (vlan == before)
		return;
	if (before) {
		zevpn_claims_del(&before->kinds[binding->kind].claims, binding);
		vlan_changed(before);
	}
	binding->claims = vlan;
	if (vlan) {
		zevpn_claims_add(&vlan->kinds[binding->kind].claims, binding);
		vlan_changed(vlan);
	}
}

const struct zevpn_binding *zevpn_vlan_first(const struct zevpn_vlan *vlan,
					     enum zevpn_inst_kind kind)
{
	return zevpn_claims_const_first(&vlan->kinds[kind].claims);
}

const struct zevpn_binding *zevpn_vlan_next(const struct zevpn_binding *binding)
{
	return zevpn_claims_const_next(&binding->claims->kinds[binding->kind].claims, binding);
}

static const struct zevpn_binding *claim_of(const struct zevpn_vlan_kind *k, vni_t vni)
{
	const struct zevpn_binding *b = vni ? zevpn_claims_const_first(&k->claims) : NULL;

	while (b && vni_of(b) != vni)
		b = zevpn_vlan_next(b);
	return b;
}

const struct zevpn_binding *zevpn_vlan_holder(const struct zevpn_vlan *vlan,
					      enum zevpn_inst_kind kind)
{
	return vlan ? claim_of(&vlan->kinds[kind], vlan->kinds[kind].state.holder) : NULL;
}

bool zevpn_vlan_taken(const struct zevpn_binding *binding)
{
	return binding->claims &&
	       binding->claims->kinds[binding->kind].state.holder != vni_of(binding);
}

static const char *device_of(const struct zevpn_binding *b)
{
	/* one that claims a VLAN is on the one device that has its VNI, bound to it or not yet */
	const struct interface *vxlan = zebra_vxlan_vni_device(vni_of(b), NULL);

	return vxlan ? vxlan->name : "-";
}

/* ---- what is shown ---- */

void zevpn_vlan_claims_show(const struct zevpn_binding *binding, struct vty *vty, json_object *json)
{
	const struct zevpn_vlan_kind *k;
	const struct zevpn_binding *b;
	json_object *others, *other;
	int64_t since;

	if (!binding->claims)
		return;
	k = &binding->claims->kinds[binding->kind];
	if (zevpn_claims_count(&k->claims) < 2)
		return;
	since = k->state.holder == vni_of(binding) && k->state.shared
			? (now_usec() - k->state.since) / 1000000
			: -1;
	if (json) {
		others = json_object_new_array();
		for (b = zevpn_claims_const_first(&k->claims); b; b = zevpn_vlan_next(b)) {
			if (b == binding)
				continue;
			other = json_object_new_object();
			json_object_int_add(other, "vni", vni_of(b));
			json_object_string_add(other, "vxlanIf", device_of(b));
			json_object_array_add(others, other);
		}
		json_object_object_add(json, "claimedBy", others);
		if (since >= 0)
			json_object_int_add(json, "contestedSeconds", since);
		return;
	}
	vty_out(vty, "  VLAN claimed by:");
	for (b = zevpn_claims_const_first(&k->claims); b; b = zevpn_vlan_next(b))
		if (b != binding)
			vty_out(vty, " VNI %u (%s)", vni_of(b), device_of(b));
	if (since >= 0)
		vty_out(vty, ", for %" PRId64 " seconds", since);
	vty_out(vty, "\n");
}

unsigned int zevpn_vlan_vnis_show(const struct zevpn_vlan *vlan, vlanid_t vid, struct vty *vty,
				  json_object *json)
{
	const struct zevpn_binding *b;
	json_object *entry;
	unsigned int n = 0;
	bool holds;

	for (unsigned int i = 0; vlan && i < ZEVPN_VLAN_KINDS; i++)
		for (b = zevpn_claims_const_first(&vlan->kinds[i].claims); b;
		     b = zevpn_vlan_next(b)) {
			if (!vlan->vid && b->held.place.vlan != vid)
				continue;
			n++;
			holds = vlan->kinds[i].state.holder == vni_of(b);
			if (vty)
				vty_out(vty, "    %u %s %s%s\n", vni_of(b),
					i == ZEVPN_INST_L2 ? "L2" : "L3", device_of(b),
					holds ? " (has it)" : "");
			if (!json)
				continue;
			entry = json_object_new_object();
			json_object_int_add(entry, "vni", vni_of(b));
			json_object_string_add(entry, "type", i == ZEVPN_INST_L2 ? "L2" : "L3");
			json_object_string_add(entry, "vxlanIf", device_of(b));
			json_object_boolean_add(entry, "holds", holds);
			json_object_array_add(json, entry);
		}
	return n;
}

/* ---- the round ---- */

/* How many places have lost their holder in this round, and how many of them the log names */
static unsigned int lost_places;
#define LOST_PLACES_NAMED 8

/* Two or more share the place, and from now on none of them is served: once, whoever comes or goes then */
static void loss_log(const struct zevpn_vlan_kind *k)
{
	const struct zevpn_binding *b, *next;
	char *text = NULL;

	if (++lost_places > LOST_PLACES_NAMED)
		return;
	for (b = zevpn_claims_const_first(&k->claims); b; b = next) {
		next = zevpn_vlan_next(b);
		darr_in_strcatf(text, "%sVNI %u (%s)",
				!text  ? ""
				: next ? ", "
				       : " and ",
				vni_of(b), device_of(b));
	}
	if (k->vlan->vid)
		zlog_warn("VLAN %u of bridge %s is claimed by %s: none of them is served",
			  k->vlan->vid, k->vlan->br_if->name, text);
	else
		zlog_warn("Bridge %s, which does not filter, is claimed by %s: none of them is served",
			  k->vlan->br_if->name, text);
	darr_free(text);
}

static void kind_step(struct zevpn_vlan_kind *k, int64_t now)
{
	const struct zevpn_vlan_hold before = k->state;
	const struct zevpn_binding *b, *old, *new;
	const bool unserved = k->unserved;
	vni_t *vnis = NULL;

	for (b = zevpn_claims_const_first(&k->claims); b; b = zevpn_vlan_next(b))
		*darr_append(vnis) = vni_of(b);
	k->state = zevpn_vlan_step(&before, vnis, darr_len(vnis), now);
	darr_free(vnis);

	if (k->state.shared && !before.shared)
		zevpn_vlan_times_add_tail(&times, k);
	else if (!k->state.shared && before.shared)
		zevpn_vlan_times_del(&times, k);
	k->unserved = !k->state.holder && zevpn_claims_count(&k->claims);
	if (k->unserved && !unserved)
		loss_log(k);
	if (k->state.holder == before.holder)
		return;
	/* one that has left has its mark by what it left for */
	old = claim_of(k, before.holder);
	new = claim_of(k, k->state.holder);
	if (old)
		zevpn_due(old);
	if (new)
		zevpn_due(new);
}

static void time_run(struct event *event)
{
	const int64_t now = now_usec();
	struct zevpn_vlan_kind *k;

	frr_each (zevpn_vlan_times, &times, k) {
		if (now - k->state.since < ZEVPN_VLAN_SHARED_USEC)
			break;
		vlan_changed(k->vlan);
	}
	zevpn_look_due();
}

static void time_plan(int64_t now)
{
	const struct zevpn_vlan_kind *first = zevpn_vlan_times_const_first(&times);
	int64_t left;

	event_cancel(&time_event);
	if (!first || zebra_router_in_shutdown())
		return;
	left = first->state.since + ZEVPN_VLAN_SHARED_USEC - now;
	event_add_timer_msec(zrouter.master, time_run, NULL, MAX(left, 0) / 1000 + 1, &time_event);
}

void zevpn_vlans_step(void)
{
	const int64_t now = now_usec();
	struct zevpn_vlan *vlan;

	lost_places = 0;
	while ((vlan = zevpn_vlans_pop(&changed))) {
		for (unsigned int i = 0; i < ZEVPN_VLAN_KINDS; i++)
			kind_step(&vlan->kinds[i], now);
		if (vlan->vid)
			zebra_evpn_acc_vl_settle(vlan);
	}
	if (lost_places > LOST_PLACES_NAMED)
		zlog_warn("%u more VLANs are claimed by several VNIs of a kind each: none of those is served",
			  lost_places - LOST_PLACES_NAMED);
	time_plan(now);
}

void zevpn_vlans_stop(void)
{
	event_cancel(&time_event);
}
