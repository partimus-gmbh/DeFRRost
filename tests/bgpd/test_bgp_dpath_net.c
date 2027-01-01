// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * One prefix in a fabric of tenants that leak: see test_bgp_dpath_net.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "tests/bgpd/test_bgp_dpath_orders.h"

#define PATHS	      80
#define AS_LONGEST    26
#define AS_PATHS      60000
#define DPATHS	      250
#define DPATH_LONGEST 8
#define ROUTES	      60000

/*
 * D-PATHs and AS paths by number, 0 is the empty one
 */

struct dpath_entry {
	struct bgp_dpath_domain domain[DPATH_LONGEST];
	struct bgp_dpath view;
};

static struct dpath_entry dpaths[DPATHS];
static unsigned int dpath_count = 1;

const struct bgp_dpath *path_view(uint8_t index)
{
	return &dpaths[index].view;
}

uint8_t path_index(const struct bgp_dpath *path)
{
	unsigned int i, d;

	for (i = 0; i < dpath_count; i++) {
		if (dpaths[i].view.length != path->length ||
		    dpaths[i].view.written != path->written)
			continue;
		for (d = 0; d < path->length; d++)
			if (dpaths[i].domain[d].id.global_admin != path->domain[d].id.global_admin ||
			    dpaths[i].domain[d].id.local_admin != path->domain[d].id.local_admin ||
			    dpaths[i].domain[d].isf != path->domain[d].isf)
				break;
		if (d == path->length)
			return i;
	}
	assert(dpath_count < DPATHS && path->length <= DPATH_LONGEST);
	memcpy(dpaths[i].domain, path->domain, path->length * sizeof(path->domain[0]));
	dpaths[i].view = (struct bgp_dpath){ .length = path->length,
					     .domain = dpaths[i].domain,
					     .written = path->written };
	dpath_count++;
	return i;
}

static uint8_t dpath_with(uint8_t index, const struct bgp_dpath_domain *mark)
{
	struct bgp_dpath_domain domain[DPATH_LONGEST + 1];
	const struct bgp_dpath *path = path_view(index);
	struct bgp_dpath longer = { .length = path->length + 1,
				    .domain = domain,
				    .written = path->written + 1 };

	domain[0] = *mark;
	if (path->length)
		memcpy(domain + 1, path->domain, path->length * sizeof(domain[0]));
	return path_index(&longer);
}

/* What another leaf has of it: the domains, and none that it wrote itself */
static uint8_t dpath_received(uint8_t index)
{
	struct bgp_dpath path = *path_view(index);

	path.written = 0;
	return path_index(&path);
}

struct as_entry {
	uint8_t length;
	uint8_t as[AS_LONGEST];
};

static struct as_entry as_paths[AS_PATHS];
static unsigned int as_count = 1;
static uint16_t as_hash[1 << 17];
bool as_runaway;

uint32_t hash_bytes(const void *data, size_t size)
{
	const uint8_t *byte = data;
	uint32_t hash = 2166136261u;

	while (size--)
		hash = (hash ^ *byte++) * 16777619u;
	return hash ^ hash >> 15;
}

uint16_t as_index(const uint8_t *as, uint8_t length)
{
	uint32_t at;

	if (!length)
		return 0;
	if (length > AS_LONGEST || as_count == AS_PATHS) {
		as_runaway = true;
		length = AS_LONGEST;
		if (as_count == AS_PATHS)
			return 1;
	}
	for (at = hash_bytes(as, length) % array_size(as_hash); as_hash[at];
	     at = (at + 1) % array_size(as_hash))
		if (as_paths[as_hash[at]].length == length &&
		    !memcmp(as_paths[as_hash[at]].as, as, length))
			return as_hash[at];
	as_paths[as_count].length = length;
	memcpy(as_paths[as_count].as, as, length);
	as_hash[at] = as_count;
	return as_count++;
}

static uint16_t as_with(uint16_t index, uint8_t as)
{
	uint8_t longer[AS_LONGEST + 1];

	longer[0] = as;
	memcpy(longer + 1, as_paths[index].as, as_paths[index].length);
	return as_index(longer, as_paths[index].length + 1);
}

static unsigned int as_times(uint16_t index, uint8_t as)
{
	unsigned int times = 0;

	for (unsigned int i = 0; i < as_paths[index].length; i++)
		times += as_paths[index].as[i] == as;
	return times;
}

/*
 * What a leaf tells of a tenant's prefix, by number, 0 is nothing
 */

struct route {
	uint16_t as;
	uint8_t dpath, pref, med, router, vpn, pad;
};

static struct route routes[ROUTES];
static unsigned int route_count = 1;
static uint16_t route_hash[1 << 17];

static uint16_t route_index(const struct route *route)
{
	uint32_t at;

	for (at = hash_bytes(route, sizeof(*route)) % array_size(route_hash); route_hash[at];
	     at = (at + 1) % array_size(route_hash))
		if (!memcmp(&routes[route_hash[at]], route, sizeof(*route)))
			return route_hash[at];
	assert(route_count < ROUTES);
	routes[route_count] = *route;
	route_hash[at] = route_count;
	return route_count++;
}

bool planted(const struct net *net, enum fault fault)
{
	return net->faults & BIT(fault);
}

/*
 * The leaf
 */

struct bgp_dpath_tenant tenant_of(const struct net *net, uint8_t leaf, uint8_t tenant)
{
	struct bgp_dpath_tenant id = { .has_id = !!(net->ids & BIT(leaf)) };

	if (id.has_id) {
		id.id.global_admin = planted(net, FAULT_ONE_ID) ? 5001 : 5001u + tenant;
		id.id.local_admin = 1;
	}
	return id;
}

static uint8_t leaf_as(const struct net *net, uint8_t leaf)
{
	switch (net->fabric) {
	case FABRIC_IBGP:
		return AS_FABRIC;
	case FABRIC_ONE_AS:
		return AS_LEAF;
	case FABRIC_MIXED:
		return leaf < 2 ? AS_FABRIC : AS_LEAF + leaf;
	case FABRIC_SPINE:
	case FABRICS:
		break;
	}
	return AS_LEAF + leaf;
}

static uint8_t tenant_as(const struct net *net, uint8_t leaf, uint8_t tenant)
{
	return net->tenant_as[tenant] ? net->tenant_as[tenant] : leaf_as(net, leaf);
}

static bool session_ebgp(const struct net *net, uint8_t leaf, uint8_t other)
{
	return net->fabric == FABRIC_ONE_AS || leaf_as(net, leaf) != leaf_as(net, other);
}

bool hears(const struct net *net, uint8_t leaf, uint8_t other)
{
	return leaf != other && other < net->leaves && net->has[leaf] && net->has[other] &&
	       !(net->down[leaf] & BIT(other));
}

bool wants(const struct net *net, uint8_t leaf, uint8_t tenant)
{
	uint8_t wanted = net->has[leaf];

	for (uint8_t to = 0; to < TENANTS; to++)
		if (net->has[leaf] & BIT(to))
			wanted |= net->targets[leaf][to];
	return wanted & BIT(tenant);
}

/* The AS path of what other tells leaf, false where a node on the way refuses it */
static bool as_over_session(const struct net *net, uint8_t leaf, uint8_t other, uint16_t *as)
{
	if (session_ebgp(net, leaf, other)) {
		*as = as_with(*as, leaf_as(net, other));
		if (net->fabric != FABRIC_MIXED) {
			if (as_times(*as, AS_SPINE) > net->own_as_spine)
				return false;
			*as = as_with(*as, AS_SPINE);
		}
	}
	return as_times(*as, leaf_as(net, leaf)) <= net->own_as_neighbor;
}

static bool as_at_import(const struct net *net, uint8_t leaf, uint8_t source, uint8_t target,
			 uint16_t *as)
{
	uint8_t own = tenant_as(net, leaf, target);
	unsigned int allowed = net->own_as_import;

	if (net->own_as_session_alone && own != leaf_as(net, leaf))
		allowed = 0;
	if (as_times(*as, own) > allowed)
		return false;
	if (own != tenant_as(net, leaf, source))
		*as = as_with(*as, tenant_as(net, leaf, source));
	return true;
}

static struct model_path path_home(const struct ask *ask, uint8_t h)
{
	const struct net *net = ask->net;
	const struct home *home = &net->home[h];
	enum bgp_dpath_way way = BGP_DPATH_WAY_MADE_HERE;
	struct model_path path = {
		.leaf = home->leaf,
		.tenant = home->tenant,
		.pref = 100,
		.med = home->med,
		.distance = 200,
		.weight = 32768,
		.router_id = LEAVES + 1 + home->leaf,
	};
	uint8_t as[4];

	switch (home->source) {
	case SOURCE_CONNECTED:
		path.local = path.redistributed = true;
		path.distance = 0;
		break;
	case SOURCE_IGP:
		path.local = path.redistributed = true;
		path.distance = 110;
		path.router = h + 1;
		break;
	case SOURCE_CUSTOMER:
		memset(as, home->as, sizeof(as));
		path.as = as_index(as, home->times);
		path.weight = 0;
		path.distance = 20;
		path.ebgp = true;
		path.router = h + 1;
		path.router_id = (net->customer_first & BIT(2) ? 0 : 20) +
				 (net->customer_first & BIT(h) ? 1 : 3);
		break;
	case SOURCE_VPN:
		path.vpn = true;
		path.weight = 0;
		path.router = h + 1;
		way = BGP_DPATH_WAY_VPN;
		break;
	case SOURCE_AGGREGATE:
		path.local = true;
		path.dpath = home->dpath;
		break;
	}
	path.source_as = path.as;
	path.source_med = path.med;
	path.from = home->source == SOURCE_AGGREGATE ? home->from
						     : bgp_dpath_from(way, path_view(0));
	return path;
}

static bool path_fabric(const struct ask *ask, uint8_t leaf, uint8_t other, uint8_t of,
			uint8_t slot, uint16_t number, struct model_path *path)
{
	const struct net *net = ask->net;
	const struct route *route = &routes[number];
	bool ebgp = session_ebgp(net, leaf, other);
	uint16_t as = route->as;

	if (!number || !as_over_session(net, leaf, other, &as))
		return false;
	*path = (struct model_path){
		.fabric = true,
		.leaf = other,
		.tenant = of,
		.slot = slot,
		.dpath = route->dpath,
		.as = as,
		.source_as = as,
		.pref = ebgp ? 100 : route->pref,
		.med = route->med,
		.source_med = route->med,
		.router = route->router,
		.vpn = route->vpn,
		.ebgp = ebgp,
		.distance = ebgp ? 20 : 200,
		.router_id = ebgp && net->fabric != FABRIC_MIXED ? 15 : LEAVES + 1 + other,
	};
	path->from = bgp_dpath_from(planted(net, FAULT_FABRIC_AS_HOME) ? BGP_DPATH_WAY_MADE_HERE
								       : BGP_DPATH_WAY_FABRIC,
				    path_view(path->dpath));
	return true;
}

/* source, a path of a tenant of leaf that was not leaked, into another tenant */
static bool path_leak(const struct ask *ask, uint8_t leaf, uint8_t of, uint8_t to,
		      const struct model_path *source, struct model_path *path)
{
	const struct net *net = ask->net;
	struct bgp_dpath_domain mark = {};
	enum bgp_dpath_door door;

	*path = *source;
	if (!as_at_import(net, leaf, of, to, &path->as))
		return false;
	if (planted(net, FAULT_TARGET_REFUSES) &&
	    bgp_dpath_looped(path_view(source->dpath), &ask->id[leaf][to]))
		return false;
	door = bgp_dpath_leak(&ask->id[leaf][of], &source->from, path_view(source->dpath), &mark);
	if (planted(net, FAULT_HOME_LEAKS_BARE) && source->from.origin == BGP_DPATH_HOME)
		door = BGP_DPATH_AS_IT_IS;
	if (planted(net, FAULT_HOME_LEAKS_FOREIGN) && source->from.origin == BGP_DPATH_HOME)
		mark.id.global_admin = 9999;
	if (door == BGP_DPATH_WITH_DOMAIN)
		path->dpath = dpath_with(source->dpath, &mark);
	else if (door != BGP_DPATH_AS_IT_IS)
		return false;
	path->leaked = true;
	path->source_fabric = source->fabric;
	path->fabric = path->local = path->redistributed = false;
	if (!source->fabric) {
		path->tenant = of;
		if (source->local)
			path->distance = 200;
	}
	if (net->leak_pref[leaf][to])
		path->pref = net->leak_pref[leaf][to];
	if (net->leak_weight[leaf][to])
		path->weight = net->leak_weight[leaf][to];
	path->from = bgp_dpath_from(BGP_DPATH_WAY_LEAKED, path_view(path->dpath));
	return true;
}

/*
 * The selection
 */

static int by_number(int a, int b)
{
	return a < b ? -1 : a > b;
}

static int by_dpath(const struct net *net, uint8_t leaf, uint8_t tenant,
		    const struct model_path *a, const struct model_path *b)
{
	struct bgp_dpath_tenant id = tenant_of(net, leaf, tenant);
	const struct bgp_dpath *a_path = path_view(a->dpath), *b_path = path_view(b->dpath);

	if (planted(net, FAULT_OWN_DOMAIN_COUNTS))
		return by_number(a_path->length, b_path->length);
	if (planted(net, FAULT_COPY_LAST))
		return by_number(a_path->length, b_path->length) ?: by_number(a->leaked, b->leaked);
	return bgp_dpath_cmp(&id, &a->from, a_path, &b->from, b_path);
}

/* How many domains count before the administrative distance: with those written here */
static int against_distance(const struct net *net, const struct model_path *path)
{
	const struct bgp_dpath *dpath = path_view(path->dpath);

	return dpath->length - (planted(net, FAULT_RECEIVED_BEFORE_DISTANCE) ? dpath->written : 0);
}

int model_cmp(const struct net *net, uint8_t leaf, uint8_t tenant, const struct model_path *a,
	      const struct model_path *b, bool *equal)
{
	uint16_t a_as = net->imported_attributes ? a->as : a->source_as;
	uint16_t b_as = net->imported_attributes ? b->as : b->source_as;
	uint8_t a_first, b_first;
	int found;

	*equal = false;
	if (a->redistributed || b->redistributed) {
		/* what is at home stays in front of what came through another domain */
		found = a->pref == b->pref && !planted(net, FAULT_DISTANCE_FIRST)
				? by_number(against_distance(net, a), against_distance(net, b))
				: 0;
		/* the weight goes before the domains: against it the distance decides */
		if (found && (found < 0 ? b->weight > a->weight : a->weight > b->weight) &&
		    !planted(net, FAULT_DOMAINS_OVER_WEIGHT))
			found = 0;
		if (!found)
			found = by_number(a->distance, b->distance);
		if (found)
			return found;
	}
	found = -by_number(a->weight, b->weight);
	if (!found)
		found = -by_number(a->pref, b->pref);
	if (!found)
		found = by_dpath(net, leaf, tenant, a, b);
	if (!found)
		found = -by_number(a->local, b->local);
	if (!found)
		found = by_number(as_paths[a_as].length, as_paths[b_as].length);
	if (found)
		return found;
	a_first = as_paths[a_as].length ? as_paths[a_as].as[0] : 0;
	b_first = as_paths[b_as].length ? as_paths[b_as].as[0] : 0;
	if (a_first == b_first) {
		found = net->imported_attributes ? by_number(a->med, b->med)
						 : by_number(a->source_med, b->source_med);
		if (found)
			return found;
	}
	found = -by_number(a->ebgp, b->ebgp);
	if (found)
		return found;
	if (net->any_as)
		*equal = true;
	else if (!a->ebgp)
		*equal = a->source_as == b->source_as;
	else
		*equal = as_paths[a->source_as].as[0] == as_paths[b->source_as].as[0];
	if (net->one_path)
		*equal = false;
	found = by_number(a->router_id, b->router_id);
	if (!found)
		found = by_number(a->leaked, b->leaked);
	if (!found)
		found = by_number(a->leaf, b->leaf);
	if (!found)
		found = by_number(a->tenant, b->tenant);
	if (!found)
		found = by_number(a->slot, b->slot);
	return found;
}

/* The best of what is redistributed is compared with the best of the others, not each with each */
const struct model_path *best_of(const struct net *net, uint8_t leaf, uint8_t tenant,
				 const struct model_path *path, unsigned int count)
{
	const struct model_path *best[2] = {};
	bool equal, apart = !planted(net, FAULT_DISTANCE_PAIRWISE);

	for (unsigned int i = 0; i < count; i++) {
		const struct model_path **of = &best[apart && path[i].redistributed];

		if (!*of || model_cmp(net, leaf, tenant, &path[i], *of, &equal) < 0)
			*of = &path[i];
	}
	if (best[0] && best[1])
		return model_cmp(net, leaf, tenant, best[1], best[0], &equal) < 0 ? best[1]
										  : best[0];
	return best[0] ? best[0] : best[1];
}

static bool shares(const struct net *net, uint8_t leaf, uint8_t tenant,
		   const struct model_path *best, const struct model_path *path)
{
	bool equal;

	if (path == best)
		return true;
	model_cmp(net, leaf, tenant, path, best, &equal);
	return equal && !(net->copy_shares_not && !planted(net, FAULT_COPY_SHARES) &&
			  path->leaked && !best->leaked);
}

/* The place whose table says where path goes, for a customer's router: that of its address */
static const struct hop *router_of(const struct ask *ask, uint8_t leaf, uint8_t tenant,
				   const struct model_path *path)
{
	bool there = ask->net->direct && path->leaked && path->source_fabric;

	return &ask->router[path->router - 1][leaf][there ? path->tenant : tenant];
}

/* A path by a customer's router counts while the tenant has a way to that address */
static bool path_usable(const struct ask *ask, uint8_t leaf, uint8_t tenant,
			const struct model_path *path)
{
	return !path->router || ask->any_router || !(path->fabric || path->source_fabric) ||
	       router_of(ask, leaf, tenant, path)->kind != HOP_NONE;
}

uint8_t kinds_of_route(const struct ask *ask, uint8_t leaf, uint8_t tenant, uint8_t other,
		       uint8_t of, uint8_t slot, uint16_t number, struct model_path kind[KINDS])
{
	const struct net *net = ask->net;
	struct model_path source;
	uint8_t kinds = 0;

	if (!number || !path_fabric(ask, leaf, other, of, slot, number, &source))
		return 0;
	if ((of == tenant || net->targets[leaf][tenant] & BIT(of)) &&
	    path_usable(ask, leaf, tenant, &source)) {
		kind[0] = source;
		kinds |= BIT(0);
	}
	for (uint8_t from = 0; from < TENANTS; from++)
		if (net->imports[leaf][tenant] & BIT(from) &&
		    (of == from || net->targets[leaf][from] & BIT(of)) &&
		    path_leak(ask, leaf, from, tenant, &source, &kind[1 + from])) {
			/* to the other leaf with evpn-route-next-hop direct, else to the source */
			if (!net->direct)
				kind[1 + from].tenant = from;
			if (path_usable(ask, leaf, tenant, &kind[1 + from]))
				kinds |= BIT(1 + from);
		}
	return kinds;
}

unsigned int table_of_homes(const struct ask *ask, uint8_t leaf, uint8_t tenant, uint8_t homes,
			    struct model_path *table)
{
	const struct net *net = ask->net;
	struct model_path source, copy;
	unsigned int count = 0;

	for (uint8_t h = 0; h < net->homes; h++) {
		if (!(homes & BIT(h)) || net->home[h].leaf != leaf)
			continue;
		source = path_home(ask, h);
		if (net->home[h].tenant == tenant)
			table[count++] = source;
		else if (net->imports[leaf][tenant] & BIT(net->home[h].tenant) &&
			 path_leak(ask, leaf, net->home[h].tenant, tenant, &source, &copy))
			table[count++] = copy;
	}
	return count;
}

static unsigned int table_of(const struct ask *ask, uint8_t leaf, uint8_t tenant,
			     const struct heard *heard, struct model_path *table)
{
	const struct net *net = ask->net;
	unsigned int count = table_of_homes(ask, leaf, tenant, ask->homes, table);
	struct model_path kind[KINDS];
	uint8_t kinds;

	for (uint8_t other = 0; other < net->leaves; other++) {
		if (!hears(net, leaf, other))
			continue;
		for (uint8_t of = 0; of < TENANTS; of++)
			for (uint8_t slot = 0; slot < SLOTS; slot++) {
				kinds = kinds_of_route(ask, leaf, tenant, other, of, slot,
						       heard->of[other][of][slot], kind);
				for (uint8_t k = 0; k < KINDS; k++)
					if (kinds & BIT(k)) {
						assert(count < PATHS);
						table[count++] = kind[k];
					}
			}
	}
	return count;
}

/*
 * What a leaf tells
 */

uint16_t told(const struct ask *ask, uint8_t leaf, uint8_t tenant, const struct model_path *path,
	      bool selected)
{
	const struct net *net = ask->net;
	struct route route = { .as = path->as, .pref = path->pref, .med = path->med };
	const struct bgp_dpath_tenant *id = &ask->id[leaf][tenant];
	uint8_t transport = leaf_as(net, leaf);

	if (path->fabric || net->suppressed[leaf] & BIT(tenant))
		return 0;
	if (path->leaked && path->source_fabric &&
	    (net->disable & BIT(leaf) || planted(net, FAULT_NOT_AGAIN)))
		return 0;
	if (planted(net, FAULT_TELLS_UNUSED))
		selected = true;
	route.dpath = dpath_received(path->dpath);
	route.vpn = path->vpn;
	if (net->mode != MODE_BEST)
		route.router = path->router;
	if (id->has_id && !path->leaked &&
	    ((planted(net, FAULT_HOME_HAS_ID) && !path->vpn) ||
	     (planted(net, FAULT_VPN_HAS_TENANT_ID) && path->vpn))) {
		const struct bgp_dpath_domain own = { .id = id->id, .isf = BGP_DPATH_ISF_LOCAL };

		route.dpath = dpath_received(dpath_with(path->dpath, &own));
	} else if (bgp_dpath_announce(id, &path->from, path_view(path->dpath), selected) !=
		   BGP_DPATH_AS_IT_IS)
		return 0;
	if (tenant_as(net, leaf, tenant) != transport)
		route.as = as_with(route.as, tenant_as(net, leaf, tenant));
	if (net->out_pref[leaf][tenant])
		route.pref = net->out_pref[leaf][tenant];
	if (net->out_med[leaf][tenant])
		route.med = net->out_med[leaf][tenant];
	return route_index(&route);
}

uint16_t told_of_two(uint16_t a, uint16_t b)
{
	int found;

	if (!a || !b)
		return a ? a : b;
	found = -by_number(routes[a].pref, routes[b].pref);
	if (!found)
		found = by_number(as_paths[routes[a].as].length, as_paths[routes[b].as].length);
	if (!found)
		found = by_number(routes[a].med, routes[b].med);
	return found <= 0 ? a : b;
}

static void tenant_tells(const struct ask *ask, uint8_t leaf, uint8_t tenant,
			 const struct model_path *table, unsigned int count,
			 const struct model_path *best, uint16_t tells[SLOTS])
{
	const struct net *net = ask->net;
	unsigned int sharing = 0;

	tells[0] = tells[1] = 0;
	if (!best)
		return;
	if (net->mode == MODE_BEST) {
		tells[1] = told(ask, leaf, tenant, best, true);
		if (planted(net, FAULT_TELLS_UNUSED)) {
			uint16_t other;

			for (unsigned int i = 0; i < count; i++) {
				other = &table[i] == best
						? 0
						: told(ask, leaf, tenant, &table[i], false);
				if (other)
					tells[1] = other;
			}
		}
		if (planted(net, FAULT_TELLS_MULTIPATH) && tells[1]) {
			struct route route = routes[tells[1]];

			for (unsigned int i = 0; i < count; i++)
				sharing += shares(net, leaf, tenant, best, &table[i]);
			if (sharing > 1) {
				route.as = as_with(route.as, AS_CUSTOMER + 5);
				tells[1] = route_index(&route);
			}
		}
		return;
	}
	/* what the tenant has itself comes first where the two are equal */
	for (int leaked = 0; leaked < 2; leaked++)
		for (unsigned int i = 0; i < count; i++) {
			uint8_t slot = net->mode == MODE_GATEWAY_ALL && !leaked ? 0 : 1;

			if (table[i].leaked != leaked)
				continue;
			tells[slot] = told_of_two(tells[slot], told(ask, leaf, tenant, &table[i],
								    &table[i] == best));
		}
}

void leaf_tells(const struct ask *ask, uint8_t leaf, const struct heard *heard,
		uint16_t tells[TENANTS][SLOTS])
{
	struct model_path table[PATHS];
	unsigned int count;

	for (uint8_t tenant = 0; tenant < TENANTS; tenant++) {
		tells[tenant][0] = tells[tenant][1] = 0;
		if (!(ask->net->has[leaf] & BIT(tenant)))
			continue;
		count = table_of(ask, leaf, tenant, heard, table);
		tenant_tells(ask, leaf, tenant, table, count,
			     best_of(ask->net, leaf, tenant, table, count), tells[tenant]);
	}
}

/*
 * Who has to have the prefix: everybody to whom some row of leaves can hand it, each
 * leaf with the leaks that it has, no tenant left twice. ask_as: the rules for the own
 * AS stand on the way.
 */
struct reach {
	const struct net *net;
	bool ask_as;
	uint8_t has[LEAVES];
};

static void reach_on(struct reach *reach, uint8_t leaf, uint8_t tenant, bool fabric, bool leaked,
		     uint16_t as, uint8_t been)
{
	const struct net *net = reach->net;
	uint16_t next;

	reach->has[leaf] |= BIT(tenant);
	if (!fabric) {
		uint16_t out = as;

		if (tenant_as(net, leaf, tenant) != leaf_as(net, leaf))
			out = as_with(out, tenant_as(net, leaf, tenant));
		for (uint8_t other = 0; other < net->leaves; other++) {
			if (!hears(net, other, leaf))
				continue;
			next = out;
			if (!as_over_session(net, other, leaf, &next) && reach->ask_as)
				continue;
			for (uint8_t to = 0; to < TENANTS; to++)
				if (net->has[other] & BIT(to) &&
				    (to == tenant || net->targets[other][to] & BIT(tenant)))
					reach_on(reach, other, to, true, false, next, been);
		}
	}
	if (leaked)
		return;
	for (uint8_t to = 0; to < TENANTS; to++) {
		if (!(net->imports[leaf][to] & BIT(tenant)) || !(net->has[leaf] & BIT(to)))
			continue;
		if (been & BIT(to)) {
			reach->has[leaf] |= BIT(to);
			continue;
		}
		next = as;
		if (!as_at_import(net, leaf, tenant, to, &next) && reach->ask_as)
			continue;
		reach_on(reach, leaf, to, false, true, next, been | BIT(to));
	}
}

static struct reach reach_of(const struct net *net, uint8_t homes, bool ask_as)
{
	struct reach reach = { .net = net, .ask_as = ask_as };
	uint8_t as[4];

	for (uint8_t h = 0; h < net->homes; h++) {
		const struct home *home = &net->home[h];

		if (!(homes & BIT(h)))
			continue;
		memset(as, home->as, sizeof(as));
		reach_on(&reach, home->leaf, home->tenant, false, false,
			 as_index(as, home->source == SOURCE_CUSTOMER ? home->times : 0),
			 BIT(home->tenant));
	}
	return reach;
}

/*
 * The end: every table, every way of a packet
 */

struct tables {
	struct model_path path[LEAVES][TENANTS][PATHS];
	unsigned int count[LEAVES][TENANTS];
	const struct model_path *best[LEAVES][TENANTS];
};

static void tables_fill(const struct ask *ask, const struct heard heard[LEAVES], struct tables *all)
{
	for (uint8_t leaf = 0; leaf < ask->net->leaves; leaf++)
		for (uint8_t tenant = 0; tenant < TENANTS; tenant++) {
			unsigned int count = 0;

			if (ask->net->has[leaf] & BIT(tenant))
				count = table_of(ask, leaf, tenant, &heard[leaf],
						 all->path[leaf][tenant]);
			all->count[leaf][tenant] = count;
			all->best[leaf][tenant] = best_of(ask->net, leaf, tenant,
							  all->path[leaf][tenant], count);
		}
}

static struct hop path_hop(const struct ask *ask, uint8_t leaf, uint8_t tenant,
			   const struct model_path *path)
{
	/* a copy of a route by a router leads to that router, any other one into its tenant */
	if (!path->fabric && !path->source_fabric &&
	    (!path->leaked || (path->router && !planted(ask->net, FAULT_COPY_ASKS_AGAIN))))
		return (struct hop){ .kind = HOP_THERE };
	if (path->router && !planted(ask->net, FAULT_COPY_ASKS_AGAIN))
		return *router_of(ask, leaf, tenant, path);
	if (path->fabric || (ask->net->direct && path->source_fabric))
		return (struct hop){ HOP_TO, path->leaf, path->tenant };
	return (struct hop){ HOP_TO, leaf, path->tenant };
}

/* The homes that packets come to by any path that shares the load, false: one does not arrive */
static bool packets(const struct ask *ask, const struct tables *all, uint8_t leaf, uint8_t tenant,
		    uint32_t been, uint8_t *exits)
{
	const struct model_path *best = all->best[leaf][tenant];
	bool arrive = true;

	if (!best || been & BIT(leaf * TENANTS + tenant))
		return false;
	been |= BIT(leaf * TENANTS + tenant);
	for (unsigned int i = 0; i < all->count[leaf][tenant]; i++) {
		const struct model_path *path = &all->path[leaf][tenant][i];
		struct hop hop;

		if (!shares(ask->net, leaf, tenant, best, path))
			continue;
		hop = path_hop(ask, leaf, tenant, path);
		if (hop.kind == HOP_THERE) {
			for (uint8_t h = 0; h < ask->net->homes; h++)
				if (path->router ? path->router == h + 1
						 : ask->net->home[h].leaf == leaf &&
							   ask->net->home[h].tenant == tenant)
					*exits |= BIT(h);
		} else if (hop.kind == HOP_NONE ||
			   !packets(ask, all, hop.leaf, hop.tenant, been, exits))
			arrive = false;
	}
	return arrive;
}

/*
 * leaf has no route for tenant: whether somebody holds one back that it could have, a
 * source of a leak on the leaf itself or another leaf that uses a path of its own. Else
 * the others use what they heard from the fabric, which no node of a mesh passes on.
 */
static bool held_back(const struct ask *ask, const struct tables *all, uint8_t leaf, uint8_t tenant)
{
	const struct net *net = ask->net;

	for (uint8_t from = 0; from < TENANTS; from++)
		for (unsigned int i = 0; i < all->count[leaf][from]; i++)
			if (net->imports[leaf][tenant] & BIT(from) &&
			    !all->path[leaf][from][i].leaked)
				return true;
	for (uint8_t other = 0; other < net->leaves; other++)
		if (hears(net, leaf, other) && all->best[other][tenant] &&
		    !all->best[other][tenant]->fabric)
			return true;
	return false;
}

/*
 * leaf was told and refused it for its own AS: the leaf that told it uses a path through
 * leaf's AS, and another one that it has does not count.
 */
static bool as_refused(const struct ask *ask, const struct heard *heard, uint8_t leaf,
		       uint8_t tenant)
{
	for (uint8_t other = 0; other < ask->net->leaves; other++)
		for (uint8_t slot = 0; slot < SLOTS; slot++) {
			const uint16_t number = heard->of[other][tenant][slot];
			uint16_t as = routes[number].as;

			if (number && !as_over_session(ask->net, leaf, other, &as))
				return true;
		}
	return false;
}

/* Whether the D-PATH of path says something else than from where the one home is */
static bool astray(const struct net *net, uint8_t tenant, const struct model_path *path)
{
	const struct bgp_dpath *dpath = path_view(path->dpath);

	if (!dpath->length)
		return tenant != net->home[0].tenant;
	return dpath->domain[dpath->length - 1].id.global_admin !=
	       (planted(net, FAULT_ONE_ID) ? 5001 : 5001u + net->home[0].tenant);
}

static void judge(const struct ask *ask, const struct heard heard[LEAVES], struct verdict *verdict)
{
	static struct tables all;
	const struct net *net = ask->net;
	struct reach due = reach_of(net, ask->homes, true);
	struct reach any = reach_of(net, ask->homes, false);
	bool whole_ids = net->homes == 1 && net->ids == BIT(net->leaves) - 1 &&
			 net->home[0].source != SOURCE_AGGREGATE;
	bool whole = true, lost = verdict->lost, missing = verdict->missing;

	verdict->lost = verdict->missing = false;
	for (uint8_t leaf = 0; leaf < net->leaves; leaf++) {
		whole &= !net->down[leaf];
		for (uint8_t tenant = 0; tenant < TENANTS; tenant++)
			whole_ids &= !net->targets[leaf][tenant];
	}
	tables_fill(ask, heard, &all);
	for (uint8_t leaf = 0; leaf < net->leaves; leaf++)
		for (uint8_t tenant = 0; tenant < TENANTS; tenant++) {
			const struct model_path *best = all.best[leaf][tenant];
			uint16_t tells[SLOTS];

			if (!best) {
				if (net->has[leaf] & BIT(tenant))
					verdict->absent[leaf] |= BIT(tenant);
				if (due.has[leaf] & BIT(tenant)) {
					if (as_refused(ask, &heard[leaf], leaf, tenant))
						verdict->barred = true;
					else if (whole || held_back(ask, &all, leaf, tenant))
						verdict->missing = true;
					else
						verdict->hidden = true;
				}
				verdict->barred |= any.has[leaf] & BIT(tenant) &&
						   !(due.has[leaf] & BIT(tenant));
				continue;
			}
			verdict->present[leaf] |= BIT(tenant);
			verdict->dpath[leaf][tenant] = best->dpath;
			verdict->from[leaf][tenant] = best->from;
			if (!packets(ask, &all, leaf, tenant, 0, &verdict->exits[leaf][tenant])) {
				verdict->lost = true;
				verdict->lost_at[leaf] |= BIT(tenant);
			}
			verdict->astray |= whole_ids && astray(net, tenant, best);
			verdict->hops[leaf][tenant] = 0;
			for (unsigned int i = 0; i < all.count[leaf][tenant]; i++) {
				const struct model_path *path = &all.path[leaf][tenant][i];

				if (shares(net, leaf, tenant, best, path) &&
				    verdict->hops[leaf][tenant] < array_size(verdict->hop[0][0]))
					verdict->hop[leaf][tenant][verdict->hops[leaf][tenant]++] =
						path_hop(ask, leaf, tenant, path);
			}
			tenant_tells(ask, leaf, tenant, all.path[leaf][tenant],
				     all.count[leaf][tenant], best, tells);
			if (net->mode == MODE_BEST &&
			    tells[1] != told(ask, leaf, tenant, best, true))
				verdict->untrue = true;
		}
	verdict->fine |= !verdict->lost && !verdict->missing;
	verdict->lost |= lost;
	verdict->missing |= missing;
}

static bool empty(const struct ask *ask, const struct heard heard[LEAVES])
{
	static struct tables all;

	tables_fill(ask, heard, &all);
	for (uint8_t leaf = 0; leaf < ask->net->leaves; leaf++)
		for (uint8_t tenant = 0; tenant < TENANTS; tenant++)
			if (all.best[leaf][tenant])
				return false;
	return true;
}

/* Where each tenant has the address of the customer's router of home h */
static void routers_find(struct ask *ask)
{
	const struct net *net = ask->net;

	ask->any_router = planted(net, FAULT_COPY_ASKS_AGAIN);
	for (uint8_t h = 0; h < net->homes; h++) {
		static struct tables all;
		struct heard heard[LEAVES] = {}, next[LEAVES];
		struct net one = *net;
		struct ask router = { .net = &one, .homes = 1 };

		if (net->mode == MODE_BEST || net->home[h].source == SOURCE_CONNECTED)
			continue;
		one.homes = 1;
		one.home[0] = (struct home){ .leaf = net->home[h].leaf,
					     .tenant = net->home[h].tenant,
					     .source = SOURCE_CONNECTED };
		memcpy(router.id, ask->id, sizeof(router.id));
		for (int round = 0; round < 40; round++) {
			uint16_t tells[LEAVES][TENANTS][SLOTS] = {};

			for (uint8_t leaf = 0; leaf < net->leaves; leaf++)
				leaf_tells(&router, leaf, &heard[leaf], tells[leaf]);
			memset(next, 0, sizeof(next));
			for (uint8_t leaf = 0; leaf < net->leaves; leaf++)
				for (uint8_t other = 0; other < net->leaves; other++)
					if (hears(net, leaf, other))
						memcpy(next[leaf].of[other], tells[other],
						       sizeof(tells[other]));
			if (!memcmp(next, heard, sizeof(next)))
				break;
			memcpy(heard, next, sizeof(next));
		}
		tables_fill(&router, heard, &all);
		for (uint8_t leaf = 0; leaf < net->leaves; leaf++)
			for (uint8_t tenant = 0; tenant < TENANTS; tenant++)
				if (all.best[leaf][tenant])
					ask->router[h][leaf][tenant] =
						path_hop(&router, leaf, tenant,
							 all.best[leaf][tenant]);
	}
}

static bool provable(const struct net *net)
{
	if (net->faults &
	    (BIT(FAULT_TELLS_UNUSED) | BIT(FAULT_TELLS_MULTIPATH) | BIT(FAULT_DISTANCE_PAIRWISE)))
		return false;
	return net->mode == MODE_BEST || net->ids == BIT(net->leaves) - 1;
}

struct verdict net_ask(const struct net *net, bool explore)
{
	static struct box everything;
	struct verdict verdict = {};
	struct ask ask = { .net = net };
	struct heard there[LEAVES], gone[LEAVES];
	struct state nothing = {}, *ends, *left;
	unsigned int count, after, stay = 0;

	as_runaway = false;
	for (uint8_t leaf = 0; leaf < net->leaves; leaf++)
		for (uint8_t tenant = 0; tenant < TENANTS; tenant++)
			ask.id[leaf][tenant] = tenant_of(net, leaf, tenant);
	routers_find(&ask);
	if (!explore && provable(net) && everything_of(&ask, &everything)) {
		ask.homes = BIT(net->homes) - 1;
		verdict.proved = box_shrinks(&ask, &everything, there);
		ask.homes = 0;
		verdict.proved = verdict.proved && box_shrinks(&ask, &everything, gone);
	}
	if (verdict.proved) {
		verdict.ends = 1;
		ask.homes = BIT(net->homes) - 1;
		judge(&ask, there, &verdict);
		ask.homes = 0;
		verdict.stays = verdict.always_stays = !empty(&ask, gone);
		return verdict;
	}
	ask.homes = BIT(net->homes) - 1;
	as_runaway = false;
	count = orders_walk(&ask, &nothing, 1, &ends, &verdict.restless, &verdict.drawn);
	verdict.ends = count;
	for (unsigned int i = 0; i < count; i++)
		judge(&ask, ends[i].heard, &verdict);
	if (count) {
		bool endless = false;

		ask.homes = 0;
		as_runaway = false;
		after = orders_walk(&ask, ends, count, &left, &endless, &verdict.drawn);
		verdict.restless |= endless;
		for (unsigned int i = 0; i < after; i++)
			stay += !empty(&ask, left[i].heard);
		/* what goes round without an end is a prefix that somebody has */
		verdict.stays = stay || endless;
		verdict.always_stays = stay == after;
		free(left);
	}
	free(ends);
	return verdict;
}
