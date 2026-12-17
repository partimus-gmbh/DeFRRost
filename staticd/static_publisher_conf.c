// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The static routes a configuration of frr-static holds, and the
 * destinations a commit touches (static_publisher.h).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/memory.h"
#include "lib/vrf.h"
#include "lib/yang.h"

#include "staticd/static_model_rules.h"
#include "staticd/static_publisher.h"

DECLARE_MGROUP(STATIC);
DEFINE_MTYPE_STATIC(STATIC, STATIC_PUB_CONF, "Static route configuration");

#define CMP(a, b) ((a) < (b) ? -1 : (a) > (b) ? 1 : 0)

static int prefix_order(const struct prefix *a, const struct prefix *b)
{
	int r = CMP(a->family, b->family);

	if (!r)
		r = CMP(a->prefixlen, b->prefixlen);
	if (!r)
		r = memcmp(&a->u.prefix, &b->u.prefix, prefix_blen(a));
	return r;
}

int static_pub_dest_cmp(const struct static_pub_dest *a, const struct static_pub_dest *b)
{
	int r = strcmp(a->vrf, b->vrf);

	if (!r)
		r = CMP(a->table, b->table);
	if (!r)
		r = CMP(a->afi, b->afi);
	if (!r)
		r = CMP(a->safi, b->safi);
	if (!r)
		r = prefix_order(&a->dst, &b->dst);
	if (!r)
		r = prefix_order((const struct prefix *)&a->src, (const struct prefix *)&b->src);
	return r;
}

/* One next hop of a configuration with its destination, before they are grouped. */
struct item {
	struct static_pub_dest dest;
	struct static_plan_nh nh;
};

struct items {
	struct item *items;
	size_t count, size;
};

static bool schema_is(const struct lyd_node *node, const char *name)
{
	return node && node->schema && !strcmp(node->schema->name, name);
}

/* The destination of route, a route entry of the l3vpn l3vpn. */
static void dest_of(const struct lyd_node *l3vpn, const struct lyd_node *route,
		    struct static_pub_dest *dest)
{
	const struct lyd_node *parent = lyd_parent(route);

	memset(dest, 0, sizeof(*dest));
	strlcpy(dest->vrf, vrf_of_l3vpn(l3vpn, NULL), sizeof(dest->vrf));
	if (schema_is(parent, "table"))
		dest->table = yang_dnode_get_uint32(parent, "id");
	yang_dnode_get_prefix(&dest->dst, route, "prefix");
	apply_mask(&dest->dst);
	dest->afi = family2afi(dest->dst.family);
	dest->safi = schema_is(route, "multicast-route") ? SAFI_MULTICAST : SAFI_UNICAST;
	if (schema_is(route, "source-specific-route")) {
		struct prefix src;

		yang_dnode_get_prefix(&src, route, "source-prefix");
		apply_mask(&src);
		if (src.prefixlen)
			prefix_copy((struct prefix *)&dest->src, &src);
	}
}

static void items_add_route(struct items *items, const struct lyd_node *l3vpn,
			    const struct lyd_node *route)
{
	struct static_pub_dest dest;
	struct static_plan_nh *nhs;
	size_t n = static_model_nh_count(route);

	if (!n)
		return;
	dest_of(l3vpn, route, &dest);
	if (items->count + n > items->size) {
		items->size = MAX(items->size * 2, items->count + n);
		items->items = XREALLOC(MTYPE_STATIC_PUB_CONF, items->items,
					items->size * sizeof(*items->items));
	}
	nhs = XCALLOC(MTYPE_STATIC_PUB_CONF, n * sizeof(*nhs));
	n = static_model_read(route, nhs);
	for (size_t i = 0; i < n; i++) {
		items->items[items->count].dest = dest;
		items->items[items->count].nh = nhs[i];
		items->count++;
	}
	XFREE(MTYPE_STATIC_PUB_CONF, nhs);
}

static int item_cmp(const void *pa, const void *pb)
{
	const struct item *a = pa, *b = pb;
	int r = static_pub_dest_cmp(&a->dest, &b->dest);

	return r ? r : static_plan_nh_cmp(&a->nh, &b->nh);
}

void static_pub_collect(const struct lyd_node *root, struct static_pub_conf *conf)
{
	const struct lyd_node *services, *l3vpn, *routes, *route;
	struct items items = {};

	memset(conf, 0, sizeof(*conf));
	services = root ? yang_dnode_get(root, "/frr-services:services") : NULL;
	if (services)
		LY_LIST_FOR (lyd_child(services), l3vpn) {
			if (!schema_is(l3vpn, "l3vpn"))
				continue;
			routes = static_model_routes(l3vpn);
			for (route = static_model_route_next(routes, NULL); route;
			     route = static_model_route_next(routes, route))
				items_add_route(&items, l3vpn, route);
		}
	if (!items.count)
		return;
	qsort(items.items, items.count, sizeof(*items.items), item_cmp);

	conf->dests = XCALLOC(MTYPE_STATIC_PUB_CONF, items.count * sizeof(*conf->dests));
	conf->nhs = XCALLOC(MTYPE_STATIC_PUB_CONF, items.count * sizeof(*conf->nhs));
	for (size_t i = 0; i < items.count; i++) {
		const struct item *it = &items.items[i];
		struct static_pub_conf_dest *d = conf->ndests ? &conf->dests[conf->ndests - 1]
							      : NULL;

		if (!d || static_pub_dest_cmp(&d->dest, &it->dest)) {
			d = &conf->dests[conf->ndests++];
			d->dest = it->dest;
			d->first = conf->nnhs;
			d->count = 0;
		} else if (!static_plan_nh_id_cmp(&conf->nhs[conf->nnhs - 1], &it->nh)) {
			/* one identity twice in a destination: the first is kept */
			continue;
		}
		conf->nhs[conf->nnhs++] = it->nh;
		d->count++;
	}
	XFREE(MTYPE_STATIC_PUB_CONF, items.items);
}

void static_pub_conf_free(struct static_pub_conf *conf)
{
	XFREE(MTYPE_STATIC_PUB_CONF, conf->dests);
	XFREE(MTYPE_STATIC_PUB_CONF, conf->nhs);
	memset(conf, 0, sizeof(*conf));
}

const struct static_pub_conf_dest *static_pub_conf_find(const struct static_pub_conf *conf,
							const struct static_pub_dest *dest)
{
	size_t lo = 0, hi = conf->ndests;

	while (lo < hi) {
		size_t mid = lo + (hi - lo) / 2;
		int r = static_pub_dest_cmp(&conf->dests[mid].dest, dest);

		if (!r)
			return &conf->dests[mid];
		if (r < 0)
			lo = mid + 1;
		else
			hi = mid;
	}
	return NULL;
}

/* Whether the destinations a of ca and b of cb hold the same next hops. */
static bool same_content(const struct static_pub_conf *ca, const struct static_pub_conf_dest *a,
			 const struct static_pub_conf *cb, const struct static_pub_conf_dest *b)
{
	if (a->count != b->count)
		return false;
	for (size_t i = 0; i < a->count; i++)
		if (static_plan_nh_cmp(&ca->nhs[a->first + i], &cb->nhs[b->first + i]))
			return false;
	return true;
}

size_t static_pub_touched(const struct static_pub_conf *from, const struct static_pub_conf *to,
			  struct static_pub_dest *touched)
{
	size_t i = 0, j = 0, n = 0;

	while (i < from->ndests || j < to->ndests) {
		int r = i == from->ndests ? 1
			: j == to->ndests
				? -1
				: static_pub_dest_cmp(&from->dests[i].dest, &to->dests[j].dest);

		if (r < 0) {
			touched[n++] = from->dests[i++].dest;
		} else if (r > 0) {
			touched[n++] = to->dests[j++].dest;
		} else {
			if (!same_content(from, &from->dests[i], to, &to->dests[j]))
				touched[n++] = from->dests[i].dest;
			i++;
			j++;
		}
	}
	return n;
}
