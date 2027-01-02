// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The virtual routers on interfaces, /frr-vrrp:vrrp/group: what zebra has configured of
 * them, what it knows of their interfaces, and their state
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/darr.h"
#include "lib/northbound.h"
#include "lib/yang_wrappers.h"

#include "zebra/interface.h"
#include "zebra/zebra_host_setting.h"
#include "zebra/zebra_services.h"
#include "zebra/zebra_vrrp_ra.h"
#include "zebra/zebra_vrrp_serve.h"

/* What the last pass found of the election that decides for a family of a group */
struct zvgrps_family {
	bool there; /* the family has an election */
	bool able;
	char name[64];
	char why[256];
	uint8_t n;
	struct ethaddr macs[ZVGRP_LEGS];
};

struct zvgrps_seen {
	ifindex_t parent;
	struct zvgrps_family ipv4, ipv6;
};

/* darrs, by interface and number. The second one has an entry for each of the first */
static struct zvgrp *groups;
static struct zvgrps_seen *seen;

/* The first group of the interface, or where it would be */
static size_t first_of(const char *interface)
{
	size_t from = 0, to = darr_len(groups);

	while (from < to) {
		size_t mid = from + (to - from) / 2;

		if (strcmp(groups[mid].interface, interface) < 0)
			from = mid + 1;
		else
			to = mid;
	}
	return from;
}

static size_t behind(size_t first)
{
	size_t i = first;

	while (i < darr_len(groups) && strmatch(groups[i].interface, groups[first].interface))
		i++;
	return i;
}

static void groups_free(void)
{
	zvgrp_free(groups);
	groups = NULL;
	darr_free(seen);
}

void zvgrps_config(const struct lyd_node *tree)
{
	groups_free();
	groups = zvgrp_read(tree);
	for (size_t i = 0; i < darr_len(groups); i++)
		darr_appendz(seen);
	zvgrps_ra_config(groups);
}

void zvgrps_fini(void)
{
	zvgrps_ra_config(NULL);
	groups_free();
}

size_t zvgrps_count(void)
{
	return darr_len(groups);
}

const char *zvgrps_interface_next(const char *name)
{
	size_t i = name ? behind(first_of(name)) : 0;

	return i < darr_len(groups) ? groups[i].interface : NULL;
}

bool zvgrps_on(const char *interface)
{
	const size_t i = first_of(interface);

	return i < darr_len(groups) && strmatch(groups[i].interface, interface);
}

void zvgrps_place(const struct interface *ifp, ifindex_t *bridge, vlanid_t *vlan)
{
	const struct zebra_if *zif = ifp->info;

	*bridge = 0;
	*vlan = 0;
	if (IS_ZEBRA_IF_BRIDGE(ifp))
		*bridge = ifp->ifindex;
	else if (IS_ZEBRA_IF_VLAN(ifp) && zif->link && IS_ZEBRA_IF_BRIDGE(zif->link)) {
		*bridge = zif->link->ifindex;
		*vlan = zif->l2info.vl.vid;
	}
}

/* Its own addresses, darr */
static struct zvgrp_addr *addrs_of(struct interface *ifp)
{
	struct zvgrp_addr *addrs = NULL;
	struct connected *c;

	frr_each (if_connected, ifp->connected, c)
		if (CHECK_FLAG(c->conf, ZEBRA_IFC_REAL))
			*darr_append(addrs) = (struct zvgrp_addr){
				.p = *c->address,
				.usable = !CHECK_FLAG(c->flags,
						      ZEBRA_IFA_TENTATIVE | ZEBRA_IFA_DADFAILED),
			};
	return addrs;
}

/* The state of a family is asked for later, and by its group */
static void remember(size_t group, const struct zvgrp_elect *e, ifindex_t parent)
{
	struct zvgrps_family f = { .there = true, .able = e->able, .n = e->n };
	const struct vrrp_shape *shape = &groups[group].shape;

	strlcpy(f.name, e->name, sizeof(f.name));
	strlcpy(f.why, e->why, sizeof(f.why));
	for (uint8_t l = 0; l < e->n; l++)
		f.macs[l] = e->leg[l].mac;
	seen[group].parent = parent;
	if (e->ipv6)
		seen[group].ipv6 = f;
	if (!e->ipv6 || shape->ipv4_over_ipv6)
		seen[group].ipv4 = f;
}

/*
 * With IPv4 addresses on the interface: it is not to answer for them itself, and no device of
 * the operator's for a virtual MAC there either
 */
static void settings_want(const struct zvgrp_elect *elects, ifindex_t parent)
{
	bool ipv4 = false;

	for (size_t i = 0; i < darr_len(elects); i++)
		ipv4 = ipv4 || elects[i].group->shape.ipv4;
	if (!ipv4 || !parent)
		return;
	zhost_want(parent, parent, ZHOST_ARP_ANSWERS);
	for (size_t i = 0; i < darr_len(elects); i++)
		for (uint8_t l = 0; l < elects[i].n; l++) {
			const ifindex_t dev = zvown_dev(parent, &elects[i].leg[l].mac);

			if (dev && !zvown_made(dev))
				zhost_want(parent, dev, ZHOST_ARP_ANSWERS);
		}
}

void zvgrps_wants(const char *interface, struct interface *ifp, struct zvgrp_if *on,
		  struct zvown_want **wants, zvgrps_waits waits)
{
	const size_t first = first_of(interface);
	const size_t n = zvgrps_on(interface) ? behind(first) - first : 0;
	const ifindex_t parent = ifp ? ifp->ifindex : 0;
	struct zvgrp_addr *addrs = ifp ? addrs_of(ifp) : NULL;
	struct zvgrp_elect *elects;

	on->there = !!ifp;
	on->up = ifp && CHECK_FLAG(ifp->flags, IFF_UP);
	on->macvlan = ifp && IS_ZEBRA_IF_MACVLAN(ifp);
	on->vrf = ifp ? ifp->vrf->vrf_id : VRF_UNKNOWN;
	on->addrs = addrs;
	on->n_addrs = darr_len(addrs);
	for (size_t i = first; i < first + n; i++)
		seen[i] = (struct zvgrps_seen){};
	elects = zvgrp_decide(&groups[first], n, on);
	settings_want(elects, parent);
	for (size_t i = 0; i < darr_len(elects); i++) {
		struct zvgrp_elect *e = &elects[i];
		struct zvown_want *w = darr_appendz(*wants);
		const struct vown_elect *runs;

		remember(e->group - groups, e, parent);
		strlcpy(w->name, e->name, sizeof(w->name));
		w->group = e->group->shape.vrid;
		w->want.able = e->able;
		w->want.make = !on->macvlan;
		w->want.ipv6 = e->ipv6;
		w->want.vrid = e->group->shape.vrid;
		w->want.vrf = on->vrf;
		w->want.n = e->n;
		for (uint8_t l = 0; l < e->n; l++) {
			w->want.leg[l].mac = e->leg[l].mac;
			w->addrs[l] = e->leg[l].addrs;
			e->leg[l].addrs = NULL;
		}
		w->version = e->version;
		w->priority = e->group->priority;
		w->interval = e->group->interval;
		w->preempt = e->group->preempt;
		w->checksum_pseudo = e->group->checksum_pseudo;
		runs = ifp ? zvown_elect(parent, w->name) : NULL;
		if (!e->able && !(runs && runs->run))
			waits(w, parent, e->why);
	}
	zvgrp_elects_free(elects);
	darr_free(addrs);
}

/* ---- the state ---- */

/* A leaf below ipv6 of the group, not below ipv4. No name of an interface has a slash */
static bool of_ipv6(const struct nb_cb_get_elem_args *args)
{
	return !!strstr(args->xpath, "/ipv6/");
}

static const struct zvgrps_family *family_of(const struct nb_cb_get_elem_args *args)
{
	const struct zvgrps_seen *s = &seen[(const struct zvgrp *)args->list_entry - groups];

	return of_ipv6(args) ? &s->ipv6 : &s->ipv4;
}

static ifindex_t parent_of(const struct nb_cb_get_elem_args *args)
{
	return seen[(const struct zvgrp *)args->list_entry - groups].parent;
}

static const struct ethaddr *mac_of(const struct nb_cb_get_elem_args *args)
{
	const struct zvgrp *g = args->list_entry;

	if (of_ipv6(args))
		return g->shape.ipv6 || g->shape.ipv4_over_ipv6 ? &g->shape.mac6 : NULL;
	return g->shape.ipv4 ? &g->shape.mac4 : NULL;
}

/* f: the family of the group, on parent */
static enum zsvc_vrrp_state family_state(const struct zvgrp *g, const struct zvgrps_family *f,
					 ifindex_t parent, char *why, size_t len)
{
	if (!f->there || !f->able) {
		strlcpy(why, f->there ? f->why : "it is about to be looked at", len);
		return ZSVC_VRRP_INITIALIZE;
	}
	return zsvc_vrrp_elect_state(parent, f->name, g->shape.vrid, f->macs, f->n, why, len);
}

bool zvgrps_ipv6_master(const struct zvgrp *group, ifindex_t *parent)
{
	const struct zvgrps_seen *s = &seen[group - groups];
	char why[256];

	*parent = s->parent;
	return family_state(group, &s->ipv6, s->parent, why, sizeof(why)) == ZSVC_VRRP_MASTER;
}

static enum zsvc_vrrp_state state_of(const struct nb_cb_get_elem_args *args, char *why, size_t len)
{
	const struct zvgrps_family *f = family_of(args);
	enum zsvc_vrrp_state state;

	state = family_state(args->list_entry, f, parent_of(args), why, len);
	if (!f->there || !f->able)
		return state;
	/* what the kernel refuses is why its devices are not closed */
	for (uint8_t l = 0; state == ZSVC_VRRP_INITIALIZE && l < f->n; l++)
		if (zvown_trouble(parent_of(args), &f->macs[l], why, len))
			break;
	return state;
}

/* It has addresses of the family */
static bool has_family(const struct nb_cb_get_elem_args *args)
{
	const struct zvgrp *g = args->list_entry;

	return of_ipv6(args) ? g->shape.ipv6 : g->shape.ipv4;
}

static struct yang_data *state_elem(struct nb_cb_get_elem_args *args)
{
	char why[256];

	if (!has_family(args))
		return NULL;
	return yang_data_new_string(args->xpath,
				    zsvc_vrrp_state_str(state_of(args, why, sizeof(why))));
}

static struct yang_data *detail_elem(struct nb_cb_get_elem_args *args)
{
	char why[256 + 1024] = "";
	size_t n;

	if (!has_family(args))
		return NULL;
	if (state_of(args, why, 256) != ZSVC_VRRP_INITIALIZE)
		why[0] = '\0';
	/* it counts as soon as the instance runs, so one that does not run has it too */
	if (!of_ipv6(args)) {
		n = why[0] ? strlcat(why, "; ", sizeof(why)) : 0;
		if (!zhost_detail(parent_of(args), ZHOST_ARP_ANSWERS, why + n, sizeof(why) - n) &&
		    n)
			why[n - 2] = '\0';
	}
	return why[0] ? yang_data_new_string(args->xpath, why) : NULL;
}

static struct yang_data *mac_elem(struct nb_cb_get_elem_args *args)
{
	const struct ethaddr *mac = mac_of(args);

	return mac ? yang_data_new_mac(args->xpath, mac) : NULL;
}

static struct interface *device_of(const struct nb_cb_get_elem_args *args,
				   struct zvown_shown *shown)
{
	const struct ethaddr *mac = mac_of(args);

	*shown = (struct zvown_shown){};
	if (mac)
		(void)zvown_shown(parent_of(args), mac, shown);
	/* an anycast set can have the MAC while the group waits for it */
	if (shown->elect && !strmatch(shown->elect, family_of(args)->name))
		*shown = (struct zvown_shown){};
	return shown->ifindex ? if_lookup_by_index_per_ns(zebra_ns_get(), shown->ifindex) : NULL;
}

static struct yang_data *device_name_elem(struct nb_cb_get_elem_args *args)
{
	struct zvown_shown shown;
	const struct interface *ifp = device_of(args, &shown);

	return ifp ? yang_data_new_string(args->xpath, ifp->name) : NULL;
}

static struct yang_data *device_state_elem(struct nb_cb_get_elem_args *args)
{
	const struct zvgrps_family *f = family_of(args);
	const struct zvgrp_elect e = { .able = f->able };
	struct zvown_shown shown;
	const struct interface *ifp = device_of(args, &shown);
	struct zvgrp_shown is = {
		.there = !!ifp,
		.up = ifp && CHECK_FLAG(ifp->flags, IFF_UP),
		.held = shown.held,
		.whole = shown.whole,
	};
	char why[256];

	if (!mac_of(args))
		return NULL;
	is.serves = state_of(args, why, sizeof(why)) == ZSVC_VRRP_MASTER;
	return yang_data_new_string(args->xpath, zvgrp_device_state(f->there ? &e : NULL, &is));
}

static struct yang_data *device_detail_elem(struct nb_cb_get_elem_args *args)
{
	const struct ethaddr *mac = mac_of(args);
	char what[256];

	if (!mac || !zvown_trouble(parent_of(args), mac, what, sizeof(what)))
		return NULL;
	return yang_data_new_string(args->xpath, what);
}

static const void *group_get_next(struct nb_cb_get_next_args *args)
{
	const struct zvgrp *g = args->list_entry;
	const size_t i = g ? (size_t)(g - groups) + 1 : 0;

	return i < darr_len(groups) ? &groups[i] : NULL;
}

static int group_get_keys(struct nb_cb_get_keys_args *args)
{
	const struct zvgrp *g = args->list_entry;

	args->keys->num = 2;
	strlcpy(args->keys->key[0], g->interface, sizeof(args->keys->key[0]));
	snprintfrr(args->keys->key[1], sizeof(args->keys->key[1]), "%u", g->shape.vrid);
	return NB_OK;
}

static const void *group_lookup_entry(struct nb_cb_lookup_entry_args *args)
{
	const unsigned long vrid = strtoul(args->keys->key[1], NULL, 10);

	for (size_t i = first_of(args->keys->key[0]);
	     i < darr_len(groups) && strmatch(groups[i].interface, args->keys->key[0]); i++)
		if (groups[i].shape.vrid == vrid)
			return &groups[i];
	return NULL;
}

/* ---- the configuration ---- */

/* Called for each group that changed: the first call of a transaction takes them all */
static void group_finish(struct nb_cb_apply_finish_args *args)
{
	static uint64_t done;
	const uint64_t transaction = nb_transaction_open();

	if (transaction && transaction == done)
		return;
	done = transaction;
	zvgrps_config(args->tree);
	zsvc_vrrp_groups_changed();
}

#define GROUP "/frr-vrrp:vrrp/group"

const struct frr_yang_module_info frr_vrrp_info = {
	.name = "frr-vrrp",
	/* also for commits made in zebra directly */
	.validate_candidate = vrrp_model_validate_candidate,
	.nodes = {
		{
			.xpath = GROUP,
			.cbs.apply_finish = group_finish,
			.cbs.flags = F_NB_CB_FINISH_OBJECT,
			.cbs.get_next = group_get_next,
			.cbs.get_keys = group_get_keys,
			.cbs.lookup_entry = group_lookup_entry,
		},
		/* the leaves that are elsewhere are vrrpd's */
		{
			.xpath = GROUP "/ipv4/state",
			.cbs.get_elem = state_elem,
		},
		{
			.xpath = GROUP "/ipv4/state-detail",
			.cbs.get_elem = detail_elem,
		},
		{
			.xpath = GROUP "/ipv4/virtual-mac",
			.cbs.get_elem = mac_elem,
		},
		{
			.xpath = GROUP "/ipv4/device/name",
			.cbs.get_elem = device_name_elem,
		},
		{
			.xpath = GROUP "/ipv4/device/state",
			.cbs.get_elem = device_state_elem,
		},
		{
			.xpath = GROUP "/ipv4/device/detail",
			.cbs.get_elem = device_detail_elem,
		},
		{
			.xpath = GROUP "/ipv4/source-address",
			.cbs.flags = F_NB_CB_STATE_ELSEWHERE,
		},
		{
			.xpath = GROUP "/ipv4/effective-priority",
			.cbs.flags = F_NB_CB_STATE_ELSEWHERE,
		},
		{
			.xpath = GROUP "/ipv4/master-advertisement-interval",
			.cbs.flags = F_NB_CB_STATE_ELSEWHERE,
		},
		{
			.xpath = GROUP "/ipv4/skew-time",
			.cbs.flags = F_NB_CB_STATE_ELSEWHERE,
		},
		{
			.xpath = GROUP "/ipv4/counters",
			.cbs.flags = F_NB_CB_STATE_ELSEWHERE,
		},
		{
			.xpath = GROUP "/ipv6/state",
			.cbs.get_elem = state_elem,
		},
		{
			.xpath = GROUP "/ipv6/state-detail",
			.cbs.get_elem = detail_elem,
		},
		{
			.xpath = GROUP "/ipv6/virtual-mac",
			.cbs.get_elem = mac_elem,
		},
		{
			.xpath = GROUP "/ipv6/device/name",
			.cbs.get_elem = device_name_elem,
		},
		{
			.xpath = GROUP "/ipv6/device/state",
			.cbs.get_elem = device_state_elem,
		},
		{
			.xpath = GROUP "/ipv6/device/detail",
			.cbs.get_elem = device_detail_elem,
		},
		{
			.xpath = GROUP "/ipv6/source-address",
			.cbs.flags = F_NB_CB_STATE_ELSEWHERE,
		},
		{
			.xpath = GROUP "/ipv6/effective-priority",
			.cbs.flags = F_NB_CB_STATE_ELSEWHERE,
		},
		{
			.xpath = GROUP "/ipv6/master-advertisement-interval",
			.cbs.flags = F_NB_CB_STATE_ELSEWHERE,
		},
		{
			.xpath = GROUP "/ipv6/skew-time",
			.cbs.flags = F_NB_CB_STATE_ELSEWHERE,
		},
		{
			.xpath = GROUP "/ipv6/counters",
			.cbs.flags = F_NB_CB_STATE_ELSEWHERE,
		},
		{
			.xpath = NULL,
		},
	},
};
