// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The Ethernet segments as configured, and the pass that attaches them.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/darr.h"
#include "lib/northbound.h"
#include "lib/yang.h"
#include "lib/yang_wrappers.h"

#include "zebra/interface.h"
#include "zebra/zebra_admin_if.h"
#include "zebra/zebra_evpn_es_conf.h"
#include "zebra/zebra_evpn_mh.h"
#include "zebra/zebra_ns.h"

/* in the order of their ESIs, each of them once: the commit is refused otherwise */
static struct zebra_es_conf *es_confs;

static int es_conf_cmp(const void *a, const void *b)
{
	const struct zebra_es_conf *one = a, *two = b;

	return memcmp(&one->esi, &two->esi, ESI_BYTES);
}

/* so many devices the kernel has on top of each other at the most */
#define ES_CONF_LEVELS 8

struct es_conf_above {
	unsigned int levels;
	bool bridged;
};

static int es_conf_look_above(struct interface *upper, void *arg);

/* The frames of the device get into a bridge: by itself, by its bond or by a VLAN device on it */
static bool es_conf_bridged(const struct interface *ifp, unsigned int levels)
{
	const struct zebra_if *zif = ifp->info;
	struct es_conf_above above = { .levels = levels - 1 };

	if (zif->brslave_info.bridge_ifindex != IFINDEX_INTERNAL)
		return true;
	if (!levels)
		return false;
	if (zif->bondslave_info.bond_if && es_conf_bridged(zif->bondslave_info.bond_if, levels - 1))
		return true;
	zebra_l2_uppers_walk_all(ifp->ifindex, es_conf_look_above, &above);
	return above.bridged;
}

static int es_conf_look_above(struct interface *upper, void *arg)
{
	struct es_conf_above *above = arg;

	above->bridged = es_conf_bridged(upper, above->levels);
	return above->bridged ? ZNS_WALK_STOP : ZNS_WALK_CONTINUE;
}

/* The entry of the bond closes it. That of a segment that is all-active does not. NULL: no bond */
static bool es_conf_closes(const struct interface *bond_if)
{
	const struct zebra_es_conf *entry = bond_if ? zebra_evpn_es_conf_at(bond_if->name) : NULL;

	return entry && zebra_es_conf_kind(entry) != EVPN_ES_ENTRY_ALL_ACTIVE;
}

/* The device as the plan asks for it. One that zebra has not read has no index. */
static struct zebra_es_plan_port es_conf_port(const struct interface *ifp)
{
	const struct zebra_if *zif = ifp ? ifp->info : NULL;
	struct zebra_es_plan_port port = {};

	if (!zif || !CHECK_FLAG(ifp->status, ZEBRA_INTERFACE_ACTIVE) ||
	    ifp->ifindex == IFINDEX_INTERNAL)
		return port;
	port.found = true;
	port.bond = zif->zif_type == ZEBRA_IF_BOND;
	port.plain = !port.bond && zebra_evpn_is_if_es_capable(zif);
	port.vxlan = zif->zif_type == ZEBRA_IF_VXLAN;
	port.bridged = !port.bond && es_conf_bridged(ifp, ES_CONF_LEVELS);
	port.in_bridge = zif->brslave_info.bridge_ifindex != IFINDEX_INTERNAL;
	port.member = IS_ZEBRA_IF_BOND_SLAVE(ifp);
	port.closed_by_bond = es_conf_closes(zif->bondslave_info.bond_if);
	port.has_segment = zif->es_info.es;
	port.unjudged = !zebra_evpn_link_es(ifp) || zebra_evpn_link_unjudged(ifp);
	port.ifindex = ifp->ifindex;
	return port;
}

/*
 * The link of a device that an entry closes though no segment is there that does it, or
 * that needs no such hold any more. entry: the one that names ifp, or NULL.
 */
static void es_conf_hold(struct interface *ifp, const struct zebra_es_conf *entry,
			 enum zebra_es_plan_turn turn)
{
	const struct zebra_if *zif = ifp->info;
	struct zebra_es_plan_entry plan = { .names_interface = !!entry };
	bool held;

	if (!zif)
		return;
	held = CHECK_FLAG(zif->admin.reasons, ZEBRA_ADMIN_BIT(ZEBRA_ADMIN_NO_BOND));
	/* the turn that puts a hold lifts none, and the other way round */
	if (held == (turn == ZEBRA_ES_PLAN_CLOSES))
		return;
	plan.port = es_conf_port(ifp);
	if (entry)
		plan.kind = zebra_es_conf_kind(entry);
	if (!zebra_es_plan_hold_turns(&plan, held, turn))
		return;
	/* one that only waits for the filters of its bond is no news */
	if (!held && entry && !plan.port.closed_by_bond && zif->bondslave_info.bond_if)
		zlog_warn("Ethernet segment %s: %s is a member of the bond %s, so nothing closes it beside the ports of the other nodes. Its link is held down. Name the bond in the segment, not the member",
			  entry->name, ifp->name, zif->bondslave_info.bond_if->name);
	else if (!held && entry && !plan.port.closed_by_bond)
		zlog_warn("Ethernet segment %s: the frames of %s get into a bridge, and it can not be the port of the segment, so nothing closes it beside the ports of the other nodes. Its link is held down. Name a port that is in the bridge itself, or a bond",
			  entry->name, ifp->name);
	zebra_if_admin_want(ifp, ZEBRA_ADMIN_NO_BOND, !held);
}

/*
 * The device of each of these entries, by the entry that names it now: those of now or of
 * before. The links of a bond too: a hold there can have waited for its segment.
 */
static void es_conf_hold_all(const struct zebra_es_conf *confs, enum zebra_es_plan_turn turn)
{
	const struct zebra_es_conf *entry;
	const struct zebra_if *link;
	struct interface *ifp;

	darr_foreach_p (confs, entry) {
		if (!entry->ifname[0])
			continue;
		ifp = zebra_ns_lookup_ifp_name(zebra_ns_get(), entry->ifname);
		if (!ifp || !ifp->info)
			continue;
		es_conf_hold(ifp, zebra_evpn_es_conf_at(ifp->name), turn);
		link = NULL;
		while ((link = zebra_evpn_port_link_next(ifp->info, link)))
			if (link->ifp != ifp)
				es_conf_hold(link->ifp, zebra_evpn_es_conf_at(link->ifp->name),
					     turn);
	}
}

void zebra_evpn_es_conf_judged(struct interface *link)
{
	es_conf_hold(link, zebra_evpn_es_conf_at(link->name), ZEBRA_ES_PLAN_OPENS);
}

struct es_conf_walk {
	struct zebra_es_plan_entry *entries;
	struct zebra_if **zifs;
};

/* A name of a device is at one entry at most */
static int es_conf_walk_ifp(struct interface *ifp, void *arg)
{
	struct es_conf_walk *walk = arg;

	for (size_t e = 0; e < darr_len(es_confs); e++) {
		if (strcmp(es_confs[e].ifname, ifp->name))
			continue;
		walk->entries[e].port = es_conf_port(ifp);
		walk->zifs[e] = ifp->info;
		break;
	}
	return ZNS_WALK_CONTINUE;
}

/*
 * One run over all entries and all attached segments. It keeps nothing: what
 * it needs is taken from the devices and from the segments themselves.
 */
static void es_conf_pass(void)
{
	struct zebra_es_plan_attached *attached = NULL;
	struct zebra_evpn_es **segments = NULL;
	struct zebra_es_plan_step *steps = NULL;
	struct es_conf_walk walk = {};
	struct zebra_evpn_es *es;
	size_t n;

	if (!zmh_info)
		return;

	for (size_t e = 0; e < darr_len(es_confs); e++) {
		*darr_append(walk.entries) = (struct zebra_es_plan_entry){
			.esi = es_confs[e].esi,
			.names_interface = es_confs[e].ifname[0] != '\0',
			.kind = zebra_es_conf_kind(&es_confs[e]),
		};
		*darr_append(walk.zifs) = NULL;
	}
	if (es_confs)
		zebra_ns_ifp_walk(zebra_ns_get(), es_conf_walk_ifp, &walk);

	/* the tree of all segments has the order of the ESIs */
	RB_FOREACH (es, zebra_es_rb_head, &zmh_info->es_rb_tree) {
		if (!CHECK_FLAG(es->flags, ZEBRA_EVPNES_LOCAL))
			continue;
		*darr_append(attached) = (struct zebra_es_plan_attached){
			.esi = es->esi,
			.ifindex = es->attached_ifindex,
			.kind = es->entry,
		};
		*darr_append(segments) = es;
	}

	darr_ensure_avail(steps, darr_len(walk.entries) + darr_len(attached));
	n = zebra_es_plan(walk.entries, darr_len(walk.entries), attached, darr_len(attached),
			  steps);
	for (size_t s = 0; s < n; s++) {
		const struct zebra_es_plan_entry *entry = &walk.entries[steps[s].at];

		switch (steps[s].op) {
		case ZEBRA_ES_PLAN_DETACH:
			zebra_evpn_es_detach(segments[steps[s].at]);
			break;
		case ZEBRA_ES_PLAN_ATTACH:
			zebra_evpn_es_attach(walk.zifs[steps[s].at], &entry->esi);
			break;
		case ZEBRA_ES_PLAN_SETTINGS:
			zebra_evpn_es_settings(zebra_evpn_es_find(&entry->esi));
			break;
		}
	}
	zebra_evpn_es_signal_confs();
	zebra_evpn_es_hold_confs();

	darr_free(steps);
	darr_free(segments);
	darr_free(attached);
	darr_free(walk.zifs);
	darr_free(walk.entries);
}

/* arg: what the node sets for how a port is held */
static int es_conf_load(const struct lyd_node *dnode, void *arg)
{
	struct zebra_es_conf *entry = darr_append(es_confs);
	const enum zevpn_hold_method *node = arg;

	memset(entry, 0, sizeof(*entry));
	strlcpy(entry->name, yang_dnode_get_string(dnode, "name"), sizeof(entry->name));
	/* the model has checked the form */
	str_to_esi(yang_dnode_get_string(dnode, "esi"), &entry->esi);
	if (yang_dnode_exists(dnode, "interface"))
		strlcpy(entry->ifname, yang_dnode_get_string(dnode, "interface"),
			sizeof(entry->ifname));
	entry->port_active = !strcmp(yang_dnode_get_string(dnode, "mode"), "port-active");
	entry->single_active = entry->port_active ||
			       !strcmp(yang_dnode_get_string(dnode, "mode"), "single-active");
	entry->disabled = !strcmp(yang_dnode_get_string(dnode, "admin-state"), "disable");
	entry->link_hold = *node;
	if (yang_dnode_exists(dnode, "link-hold"))
		entry->link_hold = yang_dnode_get_enum(dnode, "link-hold");
	return YANG_ITER_CONTINUE;
}

void zebra_evpn_es_conf_commit(const struct lyd_node *tree)
{
	static const char node_hold[] = "/frr-services:services/evpn/multihoming/link-hold";
	static const char node_unanswered[] =
		"/frr-services:services/evpn/multihoming/unanswered-hold";
	uint32_t unanswered = ZEBRA_EVPN_MH_UNANSWERED_HOLD_DEF;
	enum zevpn_hold_method hold = ZEVPN_HOLD_LACP_OUT_OF_SYNC;
	struct zebra_es_conf *before = es_confs;

	es_confs = NULL;
	if (tree && yang_dnode_exists(tree, node_hold))
		hold = yang_dnode_get_enum(tree, node_hold);
	if (tree && yang_dnode_exists(tree, node_unanswered))
		unanswered = yang_dnode_get_uint32(tree, node_unanswered);
	zebra_evpn_mh_unanswered_hold_set(unanswered);
	if (tree)
		yang_dnode_iterate(es_conf_load, &hold, tree,
				   "/frr-services:services/ethernet-segment");
	if (es_confs)
		qsort(es_confs, darr_len(es_confs), sizeof(*es_confs), es_conf_cmp);
	es_conf_hold_all(es_confs, ZEBRA_ES_PLAN_CLOSES);
	es_conf_pass();
	es_conf_hold_all(es_confs, ZEBRA_ES_PLAN_OPENS);
	es_conf_hold_all(before, ZEBRA_ES_PLAN_OPENS);
	darr_free(before);
}

void zebra_evpn_es_conf_device(const char *ifname)
{
	/* it can be a device on the one that an entry names, or its bond, or one that is gone */
	es_conf_hold_all(es_confs, ZEBRA_ES_PLAN_CLOSES);
	if (zebra_evpn_es_conf_at(ifname))
		es_conf_pass();
	es_conf_hold_all(es_confs, ZEBRA_ES_PLAN_OPENS);
}

void zebra_evpn_es_conf_closes(struct interface *ifp)
{
	const struct zebra_es_conf *entry = zebra_evpn_es_conf_at(ifp->name);

	if (entry)
		es_conf_hold(ifp, entry, ZEBRA_ES_PLAN_CLOSES);
}

size_t zebra_evpn_es_conf_entries(const struct zebra_es_conf **entries)
{
	*entries = es_confs;
	return darr_len(es_confs);
}

const struct zebra_es_conf *zebra_evpn_es_conf_find(const esi_t *esi)
{
	struct zebra_es_conf key = { .esi = *esi };

	if (!es_confs)
		return NULL;
	return bsearch(&key, es_confs, darr_len(es_confs), sizeof(*es_confs), es_conf_cmp);
}

const struct zebra_es_conf *zebra_evpn_es_conf_at(const char *ifname)
{
	for (size_t e = 0; e < darr_len(es_confs); e++) {
		if (!strcmp(es_confs[e].ifname, ifname))
			return &es_confs[e];
	}
	return NULL;
}

const struct zebra_es_conf *zebra_evpn_es_conf_find_name(const char *name)
{
	for (size_t e = 0; e < darr_len(es_confs); e++) {
		if (!strcmp(es_confs[e].name, name))
			return &es_confs[e];
	}
	return NULL;
}

enum zebra_es_attachment_state zebra_evpn_es_conf_state(const struct zebra_es_conf *entry)
{
	struct zebra_es_plan_entry plan = { .esi = entry->esi, .kind = zebra_es_conf_kind(entry) };

	if (entry->ifname[0]) {
		plan.names_interface = true;
		plan.port = es_conf_port(zebra_ns_lookup_ifp_name(zebra_ns_get(), entry->ifname));
	}
	return zebra_es_plan_state(&plan);
}

const char *zebra_evpn_es_conf_state2str(enum zebra_es_attachment_state state)
{
	switch (state) {
	case ZEBRA_ES_ATTACHED:
		return "attached";
	case ZEBRA_ES_NO_ATTACHMENT:
		return "no-attachment";
	case ZEBRA_ES_INTERFACE_MISSING:
		return "interface-missing";
	case ZEBRA_ES_NOT_A_BOND:
		return "not-a-bond";
	case ZEBRA_ES_NOT_BRIDGED:
		return "not-bridged";
	}
	return "unknown";
}

void zebra_evpn_es_conf_terminate(void)
{
	darr_free(es_confs);
}
