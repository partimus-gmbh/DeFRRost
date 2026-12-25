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
	port.ifindex = ifp->ifindex;
	return port;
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

	darr_free(steps);
	darr_free(segments);
	darr_free(attached);
	darr_free(walk.zifs);
	darr_free(walk.entries);
}

static int es_conf_load(const struct lyd_node *dnode, void *arg)
{
	struct zebra_es_conf *entry = darr_append(es_confs);

	memset(entry, 0, sizeof(*entry));
	strlcpy(entry->name, yang_dnode_get_string(dnode, "name"), sizeof(entry->name));
	/* the model has checked the form */
	str_to_esi(yang_dnode_get_string(dnode, "esi"), &entry->esi);
	if (yang_dnode_exists(dnode, "interface"))
		strlcpy(entry->ifname, yang_dnode_get_string(dnode, "interface"),
			sizeof(entry->ifname));
	entry->single_active = yang_dnode_get_enum(dnode, "mode");
	entry->disabled = !strcmp(yang_dnode_get_string(dnode, "admin-state"), "disable");
	return YANG_ITER_CONTINUE;
}

void zebra_evpn_es_conf_commit(const struct lyd_node *tree)
{
	darr_reset(es_confs);
	if (tree)
		yang_dnode_iterate(es_conf_load, NULL, tree,
				   "/frr-services:services/ethernet-segment");
	if (es_confs)
		qsort(es_confs, darr_len(es_confs), sizeof(*es_confs), es_conf_cmp);
	es_conf_pass();
}

void zebra_evpn_es_conf_device(const char *ifname)
{
	if (zebra_evpn_es_conf_at(ifname))
		es_conf_pass();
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
	struct zebra_es_plan_entry plan = { .esi = entry->esi };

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
	}
	return "unknown";
}

void zebra_evpn_es_conf_terminate(void)
{
	darr_free(es_confs);
}
