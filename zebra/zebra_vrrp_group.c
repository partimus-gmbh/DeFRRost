// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The virtual routers on interfaces, /frr-vrrp:vrrp/group: from the configuration to
 * the elections that vrrpd is to run and the devices that they need
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/darr.h"
#include "lib/printfrr.h"
#include "lib/yang_wrappers.h"

#include "zebra/zebra_vrrp_group.h"

/* ---- the configuration ---- */

static int read_address(const struct lyd_node *dnode, void *arg)
{
	struct prefix **addrs = arg, p = {};

	(void)str2prefix(yang_dnode_get_string(dnode, "ip"), &p);
	p.prefixlen = 0;
	if (yang_dnode_exists(dnode, "prefix-length"))
		p.prefixlen = yang_dnode_get_uint8(dnode, "prefix-length");
	*darr_append(*addrs) = p;
	return YANG_ITER_CONTINUE;
}

static int read_group(const struct lyd_node *dnode, void *arg)
{
	static const char *const advertises = "ipv6/router-advertisement/admin-state";
	struct zvgrp **groups = arg, *g = darr_appendz(*groups);

	strlcpy(g->interface, yang_dnode_get_string(dnode, "interface"), sizeof(g->interface));
	vrrp_group_shape(dnode, &g->shape);
	g->enabled = strmatch(yang_dnode_get_string(dnode, "admin-state"), "enable");
	g->version4 = strmatch(yang_dnode_get_string(dnode, "ipv4/version"), "2") ? 2 : 3;
	g->priority = yang_dnode_get_uint8(dnode, "priority");
	g->interval = yang_dnode_get_uint16(dnode, "advertisement-interval");
	g->preempt = yang_dnode_get_bool(dnode, "preempt");
	g->checksum_pseudo = yang_dnode_get_bool(dnode, "checksum-ipv4-pseudo-header");
	g->advertises_router = yang_dnode_exists(dnode, advertises) &&
			       strmatch(yang_dnode_get_string(dnode, advertises), "enable");
	yang_dnode_iterate(read_address, &g->addrs4, dnode, "ipv4/address");
	if (yang_dnode_exists(dnode, "ipv6/link-local")) {
		struct prefix *p = darr_appendz(g->addrs6);

		p->family = AF_INET6;
		yang_dnode_get_ipv6(&p->u.prefix6, dnode, "ipv6/link-local");
	}
	yang_dnode_iterate(read_address, &g->addrs6, dnode, "ipv6/address");
	return YANG_ITER_CONTINUE;
}

static int group_cmp(const void *a, const void *b)
{
	const struct zvgrp *g = a, *h = b;

	return strcmp(g->interface, h->interface) ?: numcmp(g->shape.vrid, h->shape.vrid);
}

struct zvgrp *zvgrp_read(const struct lyd_node *tree)
{
	struct zvgrp *groups = NULL;

	if (tree)
		yang_dnode_iterate(read_group, &groups, tree, "/frr-vrrp:vrrp/group");
	if (groups)
		qsort(groups, darr_len(groups), sizeof(*groups), group_cmp);
	return groups;
}

void zvgrp_free(struct zvgrp *groups)
{
	struct zvgrp *g;

	darr_foreach_p (groups, g) {
		darr_free(g->addrs4);
		darr_free(g->addrs6);
	}
	darr_free(groups);
}

/* ---- the elections ---- */

static uint8_t max_len(const struct prefix *p)
{
	return p->family == AF_INET ? IPV4_MAX_BITLEN : IPV6_MAX_BITLEN;
}

/* The length of the longest subnet of the interface that holds the address, else a host's */
static uint8_t subnet_len(const struct zvgrp_if *on, const struct prefix *p)
{
	struct prefix host = *p;
	uint8_t best = 0;

	host.prefixlen = max_len(p);
	for (size_t i = 0; i < on->n_addrs; i++) {
		const struct prefix *q = &on->addrs[i].p;

		if (q->family == p->family && q->prefixlen < max_len(p) && q->prefixlen > best &&
		    prefix_match(q, &host))
			best = q->prefixlen;
	}
	return best ?: max_len(p);
}

static void leg_add(struct zvgrp_elect *e, const struct ethaddr *mac, const struct prefix *addrs,
		    const struct zvgrp_if *on)
{
	uint8_t l;

	/* one device for the addresses of both families */
	for (l = 0; l < e->n; l++)
		if (!memcmp(&e->leg[l].mac, mac, sizeof(*mac)))
			break;
	if (l == e->n) {
		e->leg[l].mac = *mac;
		e->n++;
	}
	for (size_t i = 0; i < darr_len(addrs); i++) {
		struct prefix *p = darr_append(e->leg[l].addrs);

		*p = addrs[i];
		p->prefixlen = p->prefixlen ?: subnet_len(on, p);
	}
}

/* ---- why one cannot run ---- */

static bool source_there(const struct zvgrp_if *on, bool ipv6)
{
	for (size_t i = 0; i < on->n_addrs; i++) {
		const struct prefix *p = &on->addrs[i].p;

		if (on->addrs[i].usable && p->family == (ipv6 ? AF_INET6 : AF_INET) &&
		    (!ipv6 || IN6_IS_ADDR_LINKLOCAL(&p->u.prefix6)))
			return true;
	}
	return false;
}

/* The device for the MAC. Of several with one MAC the kernel lets one be up */
static const struct zvgrp_dev *dev_of(const struct zvgrp_if *on, const struct ethaddr *mac)
{
	const struct zvgrp_dev *first = NULL;

	for (size_t i = 0; i < on->n_devs; i++) {
		if (memcmp(&on->devs[i].mac, mac, sizeof(*mac)))
			continue;
		if (on->devs[i].up)
			return &on->devs[i];
		first = first ?: &on->devs[i];
	}
	return first;
}

/* zebra changes no setting of a device that the operator made */
static void why_device(struct zvgrp_elect *e, const struct zvgrp_if *on, const struct ethaddr *mac)
{
	const struct zvgrp_dev *dev = dev_of(on, mac);

	if (!dev || dev->made)
		return;
	if (dev->vrf != on->vrf)
		snprintfrr(e->why, sizeof(e->why), "%s is not in the VRF of %s", dev->name,
			   e->group->interface);
	else if (dev->isolated)
		snprintfrr(e->why, sizeof(e->why),
			   "%s is a macvlan in mode private or source, %s cannot receive the master's advertisements",
			   dev->name, e->group->interface);
	else if (!dev->up)
		snprintfrr(e->why, sizeof(e->why), "%s is administratively down", dev->name);
}

static void why_address(struct zvgrp_elect *e, const struct zvgrp_if *on, const struct prefix *p)
{
	char what[128];

	if (vrrp_addr_no_gateway(what, sizeof(what), p)) {
		snprintfrr(e->why, sizeof(e->why), "%s, no host can have it as its gateway", what);
		return;
	}
	/* a backup would answer for it */
	for (size_t i = 0; i < on->n_addrs; i++) {
		if (on->addrs[i].p.family != p->family ||
		    memcmp(&on->addrs[i].p.u, &p->u, prefix_blen(p)))
			continue;
		snprintfrr(e->why, sizeof(e->why), "%s itself has address %pFXh",
			   e->group->interface, p);
		return;
	}
}

static void why_not(struct zvgrp_elect *e, const struct zvgrp_if *on, const struct vrrp_wait *wait)
{
	const char *interface = e->group->interface;

	if (!e->group->enabled)
		strlcpy(e->why, "admin-state disable", sizeof(e->why));
	else if (!on->there)
		snprintfrr(e->why, sizeof(e->why), "there is no interface %s", interface);
	else if (on->macvlan)
		snprintfrr(e->why, sizeof(e->why),
			   "%s is a macvlan, the kernel puts no other one on it", interface);
	else if (wait->holder != VRRP_NO_HOLDER)
		vrrp_wait_text(e->why, sizeof(e->why), wait,
			       wait->holder < on->n_sets ? on->sets[wait->holder]
							 : "another group");
	else if (!on->up)
		snprintfrr(e->why, sizeof(e->why), "%s is administratively down", interface);
	for (uint8_t l = 0; !e->why[0] && l < e->n; l++) {
		for (size_t i = 0; !e->why[0] && i < darr_len(e->leg[l].addrs); i++)
			why_address(e, on, &e->leg[l].addrs[i]);
		if (!e->why[0])
			why_device(e, on, &e->leg[l].mac);
	}
	if (!e->why[0] && !source_there(on, e->ipv6))
		snprintfrr(e->why, sizeof(e->why), "%s has no %s", interface,
			   e->ipv6 ? "IPv6 link-local" : "IPv4 address");
	e->able = !e->why[0];
}

static void uses_add_addresses(struct vrrp_use **uses, uint32_t user, const struct zvgrp *g,
			       const struct prefix *addrs)
{
	for (size_t i = 0; i < darr_len(addrs); i++) {
		struct ipaddr ip = { .ipa_type = addrs[i].family == AF_INET ? IPADDR_V4
									    : IPADDR_V6 };

		memcpy(&ip.ip, &addrs[i].u, prefix_blen(&addrs[i]));
		vrrp_uses_add_address(uses, user, g->interface, &ip);
	}
}

/* Who may run: the sets of the interface, and behind them the groups. A darr */
static struct vrrp_wait *groups_wait(const struct zvgrp *groups, size_t n,
				     const struct zvgrp_if *on)
{
	struct vrrp_wait *waits = NULL;
	struct vrrp_use *uses = NULL;

	darr_append_nz(waits, on->n_sets + n);
	for (size_t i = 0; i < on->n_uses; i++)
		*darr_append(uses) = on->uses[i];
	for (size_t i = 0; i < n; i++) {
		const struct zvgrp *g = &groups[i];

		vrrp_uses_add_shape(&uses, on->n_sets + i, g->interface, &g->shape);
		uses_add_addresses(&uses, on->n_sets + i, g, g->addrs4);
		uses_add_addresses(&uses, on->n_sets + i, g, g->addrs6);
	}
	vrrp_users_decide(uses, darr_len(uses), waits, on->n_sets + n);
	darr_free(uses);
	return waits;
}

static struct zvgrp_elect *elect_add(struct zvgrp_elect **elects, const struct zvgrp *g, bool ipv6)
{
	struct zvgrp_elect *e = darr_appendz(*elects);

	e->group = g;
	e->ipv6 = ipv6;
	e->version = ipv6 ? 3 : g->version4;
	snprintfrr(e->name, sizeof(e->name), "/%s/%u/%s", g->interface, g->shape.vrid,
		   ipv6 ? "ipv6" : "ipv4");
	return e;
}

struct zvgrp_elect *zvgrp_decide(const struct zvgrp *groups, size_t n, const struct zvgrp_if *on)
{
	struct vrrp_wait *waits = n ? groups_wait(groups, n, on) : NULL;
	struct zvgrp_elect *elects = NULL, *e;

	for (size_t i = 0; i < n; i++) {
		const struct zvgrp *g = &groups[i];
		const struct vrrp_shape *s = &g->shape;

		if (s->ipv4 && !s->ipv4_over_ipv6) {
			e = elect_add(&elects, g, false);
			leg_add(e, &s->mac4, g->addrs4, on);
			why_not(e, on, &waits[on->n_sets + i]);
		}
		if (s->ipv6 || s->ipv4_over_ipv6) {
			e = elect_add(&elects, g, true);
			leg_add(e, &s->mac6, g->addrs6, on);
			if (s->ipv4_over_ipv6)
				leg_add(e, &s->mac4, g->addrs4, on);
			why_not(e, on, &waits[on->n_sets + i]);
		}
	}
	darr_free(waits);
	return elects;
}

void zvgrp_elects_free(struct zvgrp_elect *elects)
{
	struct zvgrp_elect *e;

	darr_foreach_p (elects, e)
		for (uint8_t l = 0; l < ZVGRP_LEGS; l++)
			darr_free(e->leg[l].addrs);
	darr_free(elects);
}

/* ---- the state ---- */

const char *zvgrp_device_state(const struct zvgrp_elect *e, const struct zvgrp_shown *shown)
{
	const bool answers = shown->there && shown->up && !shown->held;

	if (!shown->there)
		return !e ? "none" : e->able ? "preparing" : "waiting";
	/* an open device that is not whole, or not the master's, should be held */
	if (answers)
		return e && e->able && shown->serves && shown->whole ? "serving" : "not-held";
	if (!e)
		return "leaving";
	return shown->up && !shown->serves ? "held" : "preparing";
}
