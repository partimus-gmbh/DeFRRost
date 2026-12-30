// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The IPv6 router advertisements of the virtual routers on interfaces,
 * /frr-vrrp:vrrp/group/ipv6/router-advertisement
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/darr.h"
#include "lib/prefix.h"

#include "zebra/debug.h"
#include "zebra/interface.h"
#include "zebra/rtadv.h"
#include "zebra/zebra_services.h"
#include "zebra/zebra_vown_wire.h"
#include "zebra/zebra_vrrp_ra.h"
#include "zebra/zebra_vrrp_serve.h"

DEFINE_MTYPE_STATIC(ZEBRA, ZVGRP_RA, "Virtual router advertisements");

/*
 * What hosts have heard of a router is in its sender. So that has to outlast a commit, and
 * is not a part of the group, which each commit reads anew.
 */
struct ra_group {
	char interface[IFNAMSIZ];
	uint8_t vrid;
	const struct zvgrp *group;
	enum zvgrp_ra_state state;
	struct prefix_ipv6 *prefixes; /* darr: those that the sender advertises */
	struct rtadv_sender sender;
};

/* a darr, by interface and number */
static struct ra_group **ra_groups;

static const char *const state_names[] = {
	[ZVGRP_RA_SENDING] = "sending",
	[ZVGRP_RA_STANDBY] = "standby",
	[ZVGRP_RA_CLOSED] = "device-closed",
	[ZVGRP_RA_NOT_WHOLE] = "device-not-ready",
	[ZVGRP_RA_NO_SOURCE] = "no-source-address",
};

enum zvgrp_ra_state zvgrp_ra_decide(const struct zvgrp_ra_now *now)
{
	if (!now->master)
		return ZVGRP_RA_STANDBY;
	if (!now->open)
		return ZVGRP_RA_CLOSED;
	if (!now->whole)
		return ZVGRP_RA_NOT_WHOLE;
	return now->source ? ZVGRP_RA_SENDING : ZVGRP_RA_NO_SOURCE;
}

/* ---- the groups that advertise ---- */

static struct ra_group *ra_group_new(const struct zvgrp *g)
{
	struct ra_group *r = XCALLOC(MTYPE_ZVGRP_RA, sizeof(*r));

	strlcpy(r->interface, g->interface, sizeof(r->interface));
	r->vrid = g->shape.vrid;
	r->state = ZVGRP_RA_STANDBY;
	rtadv_sender_init(&r->sender);
	return r;
}

static void ra_group_free(struct ra_group *r)
{
	rtadv_sender_fini(&r->sender);
	darr_free(r->prefixes);
	XFREE(MTYPE_ZVGRP_RA, r);
}

void zvgrps_ra_config(const struct zvgrp *groups)
{
	struct ra_group **was = ra_groups;
	const struct zvgrp *g;
	size_t w = 0;

	ra_groups = NULL;
	darr_foreach_p (groups, g) {
		struct ra_group *r = NULL;

		if (!g->enabled || !g->advertises_router)
			continue;
		for (; w < darr_len(was) && !r; w++) {
			const int cmp = strcmp(was[w]->interface, g->interface)
						?: numcmp(was[w]->vrid, g->shape.vrid);

			if (cmp > 0)
				break;
			if (cmp < 0)
				ra_group_free(was[w]);
			else
				r = was[w];
		}
		if (!r)
			r = ra_group_new(g);
		r->group = g;
		*darr_append(ra_groups) = r;
	}
	for (; w < darr_len(was); w++)
		ra_group_free(was[w]);
	darr_free(was);
}

/* ---- what they advertise ---- */

static int prefixes_cmp(const void *a, const void *b)
{
	return prefix_cmp(a, b);
}

/* The IPv6 subnets of the interface itself, a darr in their order */
static struct prefix_ipv6 *subnets_of(struct interface *ifp)
{
	struct prefix_ipv6 *subnets = NULL;
	struct connected *c;
	size_t n = 0;

	frr_each (if_connected, ifp->connected, c) {
		struct prefix_ipv6 p;

		if (!CHECK_FLAG(c->conf, ZEBRA_IFC_REAL) || CONNECTED_PEER(c) ||
		    c->address->family != AF_INET6 || c->address->prefixlen == IPV6_MAX_BITLEN ||
		    IN6_IS_ADDR_LINKLOCAL(&c->address->u.prefix6))
			continue;
		prefix_copy(&p, c->address);
		apply_mask_ipv6(&p);
		*darr_append(subnets) = p;
	}
	if (!subnets)
		return NULL;
	qsort(subnets, darr_len(subnets), sizeof(*subnets), prefixes_cmp);
	for (size_t i = 0; i < darr_len(subnets); i++)
		if (!n || !prefix_same(&subnets[n - 1], &subnets[i]))
			subnets[n++] = subnets[i];
	darr_setlen(subnets, n);
	return subnets;
}

static bool subnets_same(const struct prefix_ipv6 *a, const struct prefix_ipv6 *b)
{
	if (darr_len(a) != darr_len(b))
		return false;
	for (size_t i = 0; i < darr_len(a); i++)
		if (!prefix_same(&a[i], &b[i]))
			return false;
	return true;
}

/* They come and go without a commit. The sender takes those that are gone back from hosts */
static void follow_subnets(struct ra_group *r, struct interface *parent)
{
	struct prefix_ipv6 *subnets = subnets_of(parent), *p;
	struct rtadvconf conf;

	if (subnets_same(subnets, r->prefixes)) {
		darr_free(subnets);
		return;
	}
	rtadv_conf_init(&conf);
	conf.AdvSendAdvertisements = 1;
	darr_foreach_p (subnets, p)
		rtadv_conf_add_prefix(&conf,
				      &(struct rtadv_prefix){
					      .prefix = *p,
					      .AdvOnLinkFlag = 1,
					      .AdvAutonomousFlag = 1,
					      .AdvValidLifetime = RTADV_VALID_LIFETIME,
					      .AdvPreferredLifetime = RTADV_PREFERRED_LIFETIME,
				      });
	rtadv_sender_set_conf(&r->sender, &conf);
	darr_free(r->prefixes);
	r->prefixes = subnets;
}

static void ra_group_pass(struct ra_group *r)
{
	const struct zvgrp *g = r->group;
	struct zvgrp_ra_now now = {};
	struct interface *parent = NULL, *dev = NULL;
	const struct in6_addr *src = NULL;
	struct zvown_shown shown;
	enum zvgrp_ra_state state;
	ifindex_t ifindex;
	bool down, so;

	now.master = zvgrps_ipv6_master(g, &ifindex);
	if (now.master) {
		/* the link-local address is in front of the others, and the container needs one */
		src = &g->addrs6[0].u.prefix6;
		(void)zvown_shown(ifindex, &g->shape.mac6, &shown);
		parent = if_lookup_by_index_per_ns(zebra_ns_get(), ifindex);
		dev = shown.ifindex ? if_lookup_by_index_per_ns(zebra_ns_get(), shown.ifindex)
				    : NULL;
	}
	if (parent && dev) {
		now.open = zvown_hold(shown.ifindex, &down, &so) && !down && so &&
			   if_is_operative(dev);
		now.whole = shown.whole;
		now.source = zsvc_if_has_addr(dev, AF_INET6, src, 0, true);
	}
	state = zvgrp_ra_decide(&now);
	if (state != r->state && IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("frr-vrrp: group %u on %s: router advertisements %s", r->vrid,
			   r->interface, state_names[state]);
	r->state = state;
	if (state != ZVGRP_RA_SENDING) {
		rtadv_sender_release(&r->sender);
		return;
	}
	follow_subnets(r, parent);
	/*
	 * Shared: the router stays at its address when this node stops. The sender is not bound to
	 * the link: that would silence the interface itself, and the other groups have their own.
	 */
	rtadv_sender_claim(&r->sender, dev, src, ifindex, true);
}

void zvgrps_ra_pass(void)
{
	struct ra_group **r;

	darr_foreach_p (ra_groups, r)
		ra_group_pass(*r);
}
