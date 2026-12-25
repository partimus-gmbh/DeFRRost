// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The publisher of static routes (staticd/static_publisher.h), checked
 * exhaustively within small bounds.
 *
 * Collection: a catalogue of small configurations of frr-static, each
 * written as a description from which the tree is made. Every
 * configuration is collected from its tree, and every ordered pair of them
 * gives the touched destinations from the first to the second. Both are
 * checked against an oracle that reads the description alone: a
 * destination is its VRF (the l3vpn's vrf, else its name), table, unicast
 * or multicast, prefix and source (none for ::/0), its content the next
 * hops as written with the VRF each one leaks into. A destination is
 * touched where its content differs between the two, also where it is in
 * one of them only.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "command.h"
#include "debug.h"
#include "frrevent.h"
#include "lib_vty.h"
#include "memory.h"
#include "northbound.h"
#include "printfrr.h"
#include "vty.h"
#include "yang.h"

#include "staticd/static_model_rules.h"
#include "staticd/static_publisher.h"

DEFINE_MGROUP(STATIC, "staticd");

static struct event_loop *master;

/* the modules beside frr-static, without rules of their own */
static const struct frr_yang_module_info frr_services_plain = {
	.name = "frr-services",
	.ignore_cfg_cbs = true,
	.nodes = { { .xpath = NULL } },
};

static const struct frr_yang_module_info frr_routing_plain = {
	.name = "frr-routing",
	.ignore_cfg_cbs = true,
	.nodes = { { .xpath = NULL } },
};

static const struct frr_yang_module_info frr_staticd_plain = {
	.name = "frr-staticd",
	.ignore_cfg_cbs = true,
	.nodes = { { .xpath = NULL } },
};

static const struct frr_yang_module_info *const modules[] = {
	&frr_services_plain,
	&frr_routing_plain,
	&frr_staticd_plain,
	&frr_static_cli_info,
};

static int failed;

/* One case: its name and whether it held. */
static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* The first failure of a group of cases, printed once. */
static bool group_ok;

static void fail(const char *fmt, ...) PRINTFRR(1, 2);
static void fail(const char *fmt, ...)
{
	char text[512];
	va_list ap;

	if (!group_ok)
		return;
	group_ok = false;
	va_start(ap, fmt);
	vsnprintfrr(text, sizeof(text), fmt, ap);
	va_end(ap);
	printf("%s\n", text);
}

/* Text appended to a buffer of its size. */
struct text {
	char buf[8192];
	size_t len;
};

static void add(struct text *t, const char *fmt, ...) PRINTFRR(2, 3);
static void add(struct text *t, const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	t->len += vsnprintfrr(t->buf + t->len, sizeof(t->buf) - t->len, fmt, ap);
	va_end(ap);
	assert(t->len < sizeof(t->buf));
}

/*
 * The catalogue. A next hop: its list, its leaves in JSON without the
 * l3vpn it leaks into, and that l3vpn (NULL for none).
 */
struct cat_nh {
	const char *list;
	const char *body;
	const char *leak;
};

/* A route entry: its list, its kernel table (0 for none), prefix and source. */
struct cat_route {
	const char *list;
	uint32_t table;
	const char *prefix;
	const char *src;
	struct cat_nh nhs[3];
};

struct cat_l3vpn {
	const char *name;
	const char *vrf;
	struct cat_route routes[4];
};

struct cat_tree {
	const char *name;
	struct cat_l3vpn l3vpns[3];
};

/* clang-format off */
#define R(prefix, ...)	       { "route", 0, prefix, NULL, { __VA_ARGS__ } }
#define RT(table, prefix, ...) { "route", table, prefix, NULL, { __VA_ARGS__ } }
#define SSR(prefix, src, ...)  { "source-specific-route", 0, prefix, src, { __VA_ARGS__ } }
#define MR(prefix, ...)	       { "multicast-route", 0, prefix, NULL, { __VA_ARGS__ } }
#define GW(addr, extra)	       { "gateway", "\"address\": \"" addr "\"" extra, NULL }
#define GWL(addr, leak)	       { "gateway", "\"address\": \"" addr "\"", leak }
#define GWIF(addr, ifname)     { "gateway-on-interface", "\"address\": \"" addr "\", \"interface\": \"" ifname "\"", NULL }
#define IFC(ifname)	       { "interface", "\"name\": \"" ifname "\"", NULL }
#define BH(extra)	       { "blackhole", extra, NULL }
#define DFLT(...)	       { "default", NULL, { __VA_ARGS__ } }
#define A_IN(vrf, ...)	       { "A", vrf, { __VA_ARGS__ } }
#define B_IN(vrf, ...)	       { "B", vrf, { __VA_ARGS__ } }

static const struct cat_tree catalogue[] = {
	{ "empty", { } },
	{ "only l3vpns", { DFLT(), A_IN("va"), B_IN("vb") } },
	{ "one gateway", { DFLT(R("10.0.0.0/8", GW("192.0.2.1", ""))) } },
	{ "one gateway again", { DFLT(R("10.0.0.0/8", GW("192.0.2.1", ""))), A_IN("va") } },
	{ "the gateway at distance 10", { DFLT(R("10.0.0.0/8", GW("192.0.2.1", ", \"distance\": 10"))) } },
	{ "the gateway with metric 5", { DFLT(R("10.0.0.0/8", GW("192.0.2.1", ", \"metric\": 5"))) } },
	{ "the gateway with tag 5", { DFLT(R("10.0.0.0/8", GW("192.0.2.1", ", \"tag\": 5"))) } },
	{ "the gateway with a label", { DFLT(R("10.0.0.0/8", GW("192.0.2.1", ", \"label\": [16001]"))) } },
	{ "the gateway with BFD", { DFLT(R("10.0.0.0/8", GW("192.0.2.1", ", \"bfd\": {}"))) } },
	{ "the gateway with multi-hop BFD", { DFLT(R("10.0.0.0/8", GW("192.0.2.1", ", \"bfd\": {\"multi-hop\": true}"))) } },
	{ "two gateways", { DFLT(R("10.0.0.0/8", GW("192.0.2.1", ""), GW("192.0.2.2", ""))) } },
	{ "two gateways written the other way", { DFLT(R("10.0.0.0/8", GW("192.0.2.2", ""), GW("192.0.2.1", ""))) } },
	{ "two gateways in two paths", { DFLT(R("10.0.0.0/8", GW("192.0.2.1", ", \"distance\": 10"), GW("192.0.2.2", ", \"distance\": 20"))) } },
	{ "a blackhole", { DFLT(R("10.0.0.0/8", BH(""))) } },
	{ "a reject blackhole", { DFLT(R("10.0.0.0/8", BH("\"action\": \"reject\""))) } },
	{ "an interface", { DFLT(R("10.0.0.0/8", IFC("eth0"))) } },
	{ "a kernel table", { DFLT(RT(100, "10.0.0.0/8", GW("192.0.2.1", ""))) } },
	{ "the VRF's and a kernel table", { DFLT(R("10.0.0.0/8", GW("192.0.2.1", "")), RT(100, "10.0.0.0/8", GW("192.0.2.1", ""))) } },
	{ "two kernel tables", { DFLT(RT(100, "10.0.0.0/8", GW("192.0.2.1", "")), RT(200, "10.0.0.0/8", GW("192.0.2.1", ""))) } },
	{ "the second kernel table", { DFLT(RT(200, "10.0.0.0/8", GW("192.0.2.1", ""))) } },
	{ "two l3vpns", { DFLT(), A_IN("va", R("10.0.0.0/8", GW("192.0.2.1", ""))), B_IN("vb", R("10.0.0.0/8", GW("192.0.2.2", ""))) } },
	{ "two l3vpns that exchanged VRFs", { DFLT(), A_IN("vb", R("10.0.0.0/8", GW("192.0.2.1", ""))), B_IN("va", R("10.0.0.0/8", GW("192.0.2.2", ""))) } },
	{ "an l3vpn in the VRF of its name", { DFLT(), A_IN(NULL, R("10.0.0.0/8", GW("192.0.2.1", ""))), B_IN("vb", R("10.0.0.0/8", GW("192.0.2.2", ""))) } },
	{ "a leak", { DFLT(R("10.0.0.0/8", GWL("192.0.2.1", "A"))), A_IN("va") } },
	{ "a leak into a moved VRF", { DFLT(R("10.0.0.0/8", GWL("192.0.2.1", "A"))), A_IN("vc") } },
	{ "a leak into the route's own l3vpn", { DFLT(R("10.0.0.0/8", GWL("192.0.2.1", "default"))), A_IN("va") } },
	{ "an IPv6 route", { DFLT(R("2001:db8::/32", GW("2001:db8::1", ""))) } },
	{ "a source-specific route", { DFLT(SSR("2001:db8::/32", "2001:db8:1::/48", GW("2001:db8::1", ""))) } },
	{ "an IPv6 route with two gateways", { DFLT(R("2001:db8::/32", GW("2001:db8::1", ""), GW("2001:db8::2", ""))) } },
	{ "a link-local gateway on eth0", { DFLT(R("2001:db8::/32", GWIF("fe80::1", "eth0"))) } },
	{ "a link-local gateway on eth1", { DFLT(R("2001:db8::/32", GWIF("fe80::1", "eth1"))) } },
	{ "a multicast route", { DFLT(MR("10.0.0.0/8", GW("192.0.2.1", ""))) } },
	{ "a unicast and a multicast route", { DFLT(R("10.0.0.0/8", GW("192.0.2.1", "")), MR("10.0.0.0/8", GW("192.0.2.1", ""))) } },
};
/* clang-format on */

#define N_CAT array_size(catalogue)

/* The next hops of r as JSON members of its route entry, each after ", ". */
static void json_nhs(struct text *t, const struct cat_route *r)
{
	static const char *const lists[] = { "gateway", "gateway-on-interface", "interface" };

	for (size_t i = 0; i < array_size(r->nhs) && r->nhs[i].list; i++)
		if (!strcmp(r->nhs[i].list, "blackhole"))
			add(t, ", \"blackhole\": {%s}", r->nhs[i].body);
	for (size_t l = 0; l < array_size(lists); l++) {
		size_t n = 0;

		for (size_t i = 0; i < array_size(r->nhs) && r->nhs[i].list; i++) {
			const struct cat_nh *nh = &r->nhs[i];

			if (strcmp(nh->list, lists[l]))
				continue;
			if (n++)
				add(t, ", {%s", nh->body);
			else
				add(t, ", \"%s\": [{%s", lists[l], nh->body);
			if (nh->leak)
				add(t, ", \"l3vpn\": \"%s\"", nh->leak);
			add(t, "}");
		}
		if (n)
			add(t, "]");
	}
}

/* The route entries of l in the list named list and of the kernel table given (0 for none), as JSON. */
static void json_routes(struct text *t, const struct cat_l3vpn *l, const char *list, uint32_t table)
{
	size_t n = 0;

	add(t, "[");
	for (size_t i = 0; i < array_size(l->routes) && l->routes[i].list; i++) {
		const struct cat_route *r = &l->routes[i];

		if (strcmp(r->list, list) || r->table != table)
			continue;
		add(t, "%s{\"prefix\": \"%s\"", n++ ? ", " : "", r->prefix);
		if (r->src)
			add(t, ", \"source-prefix\": \"%s\"", r->src);
		json_nhs(t, r);
		add(t, "}");
	}
	add(t, "]");
}

/* Whether l has a route entry in the list named list and of the kernel table given. */
static bool has_routes(const struct cat_l3vpn *l, const char *list, uint32_t table)
{
	for (size_t i = 0; i < array_size(l->routes) && l->routes[i].list; i++)
		if (!strcmp(l->routes[i].list, list) && l->routes[i].table == table)
			return true;
	return false;
}

/* The tree of a configuration of the catalogue as JSON. */
static void json_tree(struct text *t, const struct cat_tree *c)
{
	static const char *const lists[] = { "route", "source-specific-route", "multicast-route" };

	add(t, "{");
	for (size_t i = 0; i < array_size(c->l3vpns) && c->l3vpns[i].name; i++) {
		const struct cat_l3vpn *l = &c->l3vpns[i];
		uint32_t tables[array_size(l->routes)];
		size_t ntables = 0, n = 0;

		add(t, "%s{\"name\": \"%s\"",
		    i ? ", " : "\"frr-services:services\": {\"l3vpn\": [", l->name);
		if (l->vrf)
			add(t, ", \"vrf\": \"%s\"", l->vrf);
		for (size_t j = 0; j < array_size(l->routes) && l->routes[j].list; j++) {
			bool seen = !l->routes[j].table;

			for (size_t k = 0; k < ntables; k++)
				seen = seen || tables[k] == l->routes[j].table;
			if (!seen)
				tables[ntables++] = l->routes[j].table;
		}
		if (l->routes[0].list)
			add(t, ", \"frr-static:static-routes\": {");
		for (size_t j = 0; j < array_size(lists); j++) {
			if (!has_routes(l, lists[j], 0))
				continue;
			add(t, "%s\"%s\": ", n++ ? ", " : "", lists[j]);
			json_routes(t, l, lists[j], 0);
		}
		for (size_t k = 0; k < ntables; k++) {
			add(t, "%s%s{\"id\": %u, \"route\": ", n ? ", " : "",
			    k ? "" : "\"table\": [", tables[k]);
			json_routes(t, l, "route", tables[k]);
			add(t, "}%s", k + 1 == ntables ? "]" : "");
			n++;
		}
		if (l->routes[0].list)
			add(t, "}");
		add(t, "}");
	}
	if (c->l3vpns[0].name)
		add(t, "]}");
	add(t, "}");
}

/* The tree of a configuration of the catalogue, validated. */
static struct lyd_node *tree_of(const struct cat_tree *c)
{
	struct lyd_node *dnode = NULL;
	struct text t = {};

	json_tree(&t, c);
	if (lyd_parse_data_mem(ly_native_ctx, t.buf, LYD_JSON, LYD_PARSE_STRICT,
			       LYD_VALIDATE_NO_STATE, &dnode)) {
		printf("%s: libyang refuses %s: %s\n", c->name, t.buf, ly_last_errmsg());
		failed = 1;
		lyd_free_all(dnode);
		return NULL;
	}
	return dnode;
}

/*
 * The oracle. A destination of the description as a line of text: VRF,
 * table, unicast or multicast, prefix, source. Its content: the next hops
 * as written, each with the VRF of its next hop, sorted, one line.
 */
struct oracle_dest {
	char key[128];
	char content[1024];
};

static const char *vrf_named(const struct cat_tree *c, const char *name)
{
	for (size_t i = 0; i < array_size(c->l3vpns) && c->l3vpns[i].name; i++)
		if (!strcmp(c->l3vpns[i].name, name))
			return c->l3vpns[i].vrf ? c->l3vpns[i].vrf : c->l3vpns[i].name;
	assert(!"a leak into an l3vpn of the tree");
	return NULL;
}

static int str_cmp(const void *a, const void *b)
{
	return strcmp(*(const char *const *)a, *(const char *const *)b);
}

static int oracle_cmp(const void *a, const void *b)
{
	return strcmp(((const struct oracle_dest *)a)->key, ((const struct oracle_dest *)b)->key);
}

/* The destinations of c into out, sorted by key: their count. */
static size_t oracle_of(const struct cat_tree *c, struct oracle_dest *out)
{
	char lines[64][160];
	const char *keys[64], *members[64];
	char key_of[64][128];
	size_t n = 0, nd = 0;

	for (size_t i = 0; i < array_size(c->l3vpns) && c->l3vpns[i].name; i++) {
		const struct cat_l3vpn *l = &c->l3vpns[i];
		const char *vrf = l->vrf ? l->vrf : l->name;

		for (size_t j = 0; j < array_size(l->routes) && l->routes[j].list; j++) {
			const struct cat_route *r = &l->routes[j];
			bool src = r->src && strcmp(r->src, "::/0");

			for (size_t k = 0; k < array_size(r->nhs) && r->nhs[k].list; k++) {
				const struct cat_nh *nh = &r->nhs[k];

				snprintfrr(key_of[n], sizeof(key_of[n]), "%s|%u|%s|%s|%s", vrf,
					   r->table, strcmp(r->list, "multicast-route") ? "u" : "m",
					   r->prefix, src ? r->src : "");
				snprintfrr(lines[n], sizeof(lines[n]), "%s{%s}@%s", nh->list,
					   nh->body, nh->leak ? vrf_named(c, nh->leak) : vrf);
				keys[n] = key_of[n];
				members[n] = lines[n];
				n++;
			}
		}
	}
	/* each distinct key with its members, sorted */
	for (size_t i = 0; i < n; i++) {
		const char *mine[64];
		size_t m = 0;
		bool seen = false;

		for (size_t j = 0; j < i; j++)
			seen = seen || !strcmp(keys[j], keys[i]);
		if (seen)
			continue;
		for (size_t j = i; j < n; j++)
			if (!strcmp(keys[j], keys[i]))
				mine[m++] = members[j];
		qsort(mine, m, sizeof(mine[0]), str_cmp);
		strlcpy(out[nd].key, keys[i], sizeof(out[nd].key));
		out[nd].content[0] = 0;
		for (size_t j = 0; j < m; j++) {
			strlcat(out[nd].content, mine[j], sizeof(out[nd].content));
			strlcat(out[nd].content, ";", sizeof(out[nd].content));
		}
		nd++;
	}
	qsort(out, nd, sizeof(out[0]), oracle_cmp);
	return nd;
}

/* A destination of the publisher as the oracle writes it. */
static void key_of_dest(const struct static_pub_dest *d, char *buf, size_t size)
{
	char src[64] = "";

	if (d->src.prefixlen)
		snprintfrr(src, sizeof(src), "%pFX", (const struct prefix *)&d->src);
	snprintfrr(buf, size, "%s|%u|%s|%pFX|%s", d->vrf, d->table,
		   d->safi == SAFI_MULTICAST ? "m" : "u", &d->dst, src);
}

static struct static_pub_conf confs[N_CAT];
static struct oracle_dest oracles[N_CAT][16];
static size_t noracles[N_CAT];

/* Every configuration of the catalogue, collected, against the oracle. */
static void collect_cases(void)
{
	char name[128];

	group_ok = true;
	for (size_t i = 0; i < N_CAT; i++) {
		struct lyd_node *dnode = tree_of(&catalogue[i]);
		const struct static_pub_conf *c = &confs[i];

		static_pub_collect(dnode, &confs[i]);
		lyd_free_all(dnode);
		noracles[i] = oracle_of(&catalogue[i], oracles[i]);
		if (c->ndests != noracles[i]) {
			fail("%s: %zu destinations, the oracle %zu", catalogue[i].name, c->ndests,
			     noracles[i]);
			continue;
		}
		for (size_t j = 0; j < c->ndests; j++) {
			const struct static_pub_conf_dest *d = &c->dests[j];
			const struct oracle_dest *o = NULL;
			char key[128];
			size_t members = 0;

			key_of_dest(&d->dest, key, sizeof(key));
			for (size_t k = 0; k < noracles[i]; k++)
				if (!strcmp(key, oracles[i][k].key))
					o = &oracles[i][k];
			for (const char *p = o ? o->content : ""; *p; p++)
				members += *p == ';';
			if (!o || d->count != members)
				fail("%s: destination %s with %zu next hops, the oracle has %zu",
				     catalogue[i].name, key, d->count, members);
			if (static_pub_conf_find(c, &d->dest) != d)
				fail("%s: %s not found", catalogue[i].name, key);
			for (size_t k = 1; k < d->count; k++)
				if (static_plan_nh_cmp(&c->nhs[d->first + k - 1],
						       &c->nhs[d->first + k]) >= 0)
					fail("%s: %s not sorted", catalogue[i].name, key);
		}
	}
	snprintfrr(name, sizeof(name), "e1: %zu configurations collected as the oracle reads them",
		   (size_t)N_CAT);
	check(name, group_ok);
}

/* The touched destinations of every ordered pair, against the oracle. */
static void touched_cases(void)
{
	struct static_pub_dest touched[32];
	unsigned long npairs = 0, ntouched = 0;
	char name[128];

	group_ok = true;
	for (size_t i = 0; i < N_CAT; i++)
		for (size_t j = 0; j < N_CAT; j++) {
			const char *want[32], *got[32];
			char gotbuf[32][128];
			size_t nwant = 0, ngot, a = 0, b = 0;

			/* the oracle: a merge of two sorted lists */
			while (a < noracles[i] || b < noracles[j]) {
				int r = a == noracles[i] ? 1
					: b == noracles[j]
						? -1
						: strcmp(oracles[i][a].key, oracles[j][b].key);

				if (r < 0)
					want[nwant++] = oracles[i][a++].key;
				else if (r > 0)
					want[nwant++] = oracles[j][b++].key;
				else {
					if (strcmp(oracles[i][a].content, oracles[j][b].content))
						want[nwant++] = oracles[i][a].key;
					a++;
					b++;
				}
			}
			ngot = static_pub_touched(&confs[i], &confs[j], touched);
			for (size_t k = 0; k < ngot; k++) {
				key_of_dest(&touched[k], gotbuf[k], sizeof(gotbuf[k]));
				got[k] = gotbuf[k];
			}
			qsort(want, nwant, sizeof(want[0]), str_cmp);
			qsort(got, ngot, sizeof(got[0]), str_cmp);
			npairs++;
			ntouched += ngot;
			if (ngot != nwant) {
				fail("from %s to %s: %zu touched, the oracle %zu",
				     catalogue[i].name, catalogue[j].name, ngot, nwant);
				continue;
			}
			for (size_t k = 0; k < ngot; k++)
				if (strcmp(got[k], want[k]))
					fail("from %s to %s: touched %s, the oracle %s",
					     catalogue[i].name, catalogue[j].name, got[k], want[k]);
		}
	printf("e1: %lu ordered pairs, %lu touched destinations in all\n", npairs, ntouched);
	snprintfrr(name, sizeof(name),
		   "e1: every ordered pair of %zu configurations touches what the oracle does",
		   (size_t)N_CAT);
	check(name, group_ok);
}

/*
 * One destination: four members (gateways A and B, a blackhole and an
 * interface, each with its own tag), each absent or in one of three paths
 * (distance 10, 20 and 30).
 */
#define N_MEMBERS 4
#define N_KEYS	  3
#define M_A	  0
#define M_B	  1
#define M_BH	  2
#define M_IF	  3

static const struct static_pub_key keys[N_KEYS] = { { 10, 0 }, { 20, 0 }, { 30, 0 } };

/* member m in the path of keys[k], as staticd plans it */
static void member(size_t m, size_t k, struct static_plan_nh *nh)
{
	memset(nh, 0, sizeof(*nh));
	strlcpy(nh->vrf, "default", sizeof(nh->vrf));
	nh->distance = keys[k].distance;
	nh->metric = keys[k].metric;
	nh->tag = m + 1;
	switch (m) {
	case M_A:
	case M_B:
		nh->kind = STATIC_PLAN_GATEWAY;
		str2ipaddr(m == M_A ? "192.0.2.1" : "192.0.2.2", &nh->addr);
		break;
	case M_BH:
		nh->kind = STATIC_PLAN_BLACKHOLE;
		break;
	case M_IF:
		nh->kind = STATIC_PLAN_INTERFACE;
		strlcpy(nh->ifname, "eth0", sizeof(nh->ifname));
		break;
	}
}

/*
 * A placement of the members: two bits per member, 0 for absent, else the
 * path keys[value - 1]. Its next hops into nhs, in the order of
 * static_plan_nh_cmp(): their count. member_of[i] is the member of nhs[i].
 */
static size_t placed(unsigned int placement, struct static_plan_nh *nhs, size_t *member_of)
{
	size_t n = 0;

	for (size_t m = 0; m < N_MEMBERS; m++) {
		unsigned int at = (placement >> (2 * m)) & 3;

		if (!at)
			continue;
		member(m, at - 1, &nhs[n]);
		if (member_of)
			member_of[n] = m;
		n++;
	}
	for (size_t i = 1; i < n; i++)
		for (size_t j = i; j > 0 && static_plan_nh_cmp(&nhs[j - 1], &nhs[j]) > 0; j--) {
			struct static_plan_nh t = nhs[j];
			size_t tm = member_of ? member_of[j] : 0;

			nhs[j] = nhs[j - 1];
			nhs[j - 1] = t;
			if (member_of) {
				member_of[j] = member_of[j - 1];
				member_of[j - 1] = tm;
			}
		}
	return n;
}

#define N_PLACEMENTS (1u << (2 * N_MEMBERS))

/* the place of every image of the cases below that has one place */
static const struct static_pub_place place0 = { .vrf_id = VRF_DEFAULT, .table = 0 };

/*
 * Phase A over every pair of placements, the old one held, with the
 * records of its paths in each of three states (an image submitted on this
 * connection, one of an earlier connection, none), beside no orphan or an
 * orphan at the second path. The memory operations are static_plan_diff()'s
 * (test_static_model_plan checks them). The records become those of the
 * new placement's paths, sorted, a record that stays keeps its last image
 * untouched, a new one has none and owes nothing, and each record that
 * leaves with an image of this connection adds an orphan withdrawal at its
 * place and key, once.
 */
/* One case of phase A: from and to placements, st the state of the held records. */
static unsigned long phase_a_case(unsigned int from, unsigned int to, unsigned int st)
{
	const uint32_t gen = 7;
	struct static_plan_nh held[N_MEMBERS], want[N_MEMBERS];
	struct static_pub_key hkeys[N_KEYS], wkeys[N_KEYS];
	size_t nheld = placed(from, held, NULL), nwant = placed(to, want, NULL);
	size_t nhkeys = static_pub_paths(held, nheld, hkeys);
	size_t nwkeys = static_pub_paths(want, nwant, wkeys);
	unsigned long leaving = 0;
	struct static_pub_path_rec recs[2 * N_MEMBERS], before[N_KEYS];
	struct static_plan_op ops[2 * N_MEMBERS], ops2[2 * N_MEMBERS];
	struct static_pub_dest_rec dest = {};
	struct static_pub_orphan want_orphans[N_KEYS + 1];
	size_t nrecs = nhkeys, nops, nwant_orphans = 0;
	unsigned int s = st / 2;
	bool orphan = st % 2;

	if (orphan) {
		struct static_pub_path_rec gone;

		static_pub_path_init(&gone, keys[1]);
		gone.has_last = true;
		gone.last_generation = gen;
		gone.last.place = place0;
		gone.last.key = keys[1];
		static_pub_path_leave(&dest, &gone, gen);
		want_orphans[nwant_orphans++] = (struct static_pub_orphan){ place0, keys[1], gen };
	}
	for (size_t k = 0; k < nhkeys; k++, s /= 3) {
		static_pub_path_init(&recs[k], hkeys[k]);
		if (s % 3) {
			recs[k].has_last = true;
			recs[k].last_generation = s % 3 == 1 ? gen : gen - 1;
			recs[k].last.place = place0;
			recs[k].last.key = hkeys[k];
		}
		before[k] = recs[k];
	}
	/* the orphans due: those before, then one per leaving image */
	for (size_t k = 0; k < nhkeys; k++) {
		bool stays = false, dup = false;

		for (size_t j = 0; j < nwkeys; j++)
			stays = stays || !static_pub_key_cmp(&wkeys[j], &hkeys[k]);
		if (stays || !before[k].has_last || before[k].last_generation != gen)
			continue;
		leaving++;
		for (size_t j = 0; j < nwant_orphans; j++)
			dup = dup || !static_pub_key_cmp(&want_orphans[j].key, &hkeys[k]);
		if (!dup)
			want_orphans[nwant_orphans++] =
				(struct static_pub_orphan){ place0, hkeys[k], gen };
	}
	nops = static_pub_phase_a(held, nheld, want, nwant, 0, ops, recs, &nrecs, &dest, gen);
	if (nops != static_plan_diff(held, nheld, want, nwant, 0, ops2))
		fail("phase A %04x to %04x: %zu operations", from, to, nops);
	if (nrecs != nwkeys)
		fail("phase A %04x to %04x: %zu records for %zu paths", from, to, nrecs, nwkeys);
	for (size_t k = 0; k < nrecs && k < nwkeys; k++) {
		const struct static_pub_path_rec *r = &recs[k], *b = NULL;

		if (static_pub_key_cmp(&r->key, &wkeys[k]))
			fail("phase A %04x to %04x: record %zu of distance %u", from, to, k,
			     r->key.distance);
		for (size_t j = 0; j < nhkeys; j++)
			if (!static_pub_key_cmp(&before[j].key, &r->key))
				b = &before[j];
		if (b ? (r->has_last != b->has_last || r->last_generation != b->last_generation ||
			 r->owed != b->owed)
		      : (r->has_last || r->owed || r->reasons))
			fail("phase A %04x to %04x: the record of distance %u changed", from, to,
			     r->key.distance);
	}
	if (dest.norphans != nwant_orphans)
		fail("phase A %04x to %04x state %u: %zu orphans, %zu due", from, to, st,
		     dest.norphans, nwant_orphans);
	for (size_t j = 0; j < dest.norphans && j < nwant_orphans; j++)
		if (static_pub_key_cmp(&dest.orphans[j].key, &want_orphans[j].key) ||
		    dest.orphans[j].generation != gen ||
		    dest.orphans[j].place.vrf_id != place0.vrf_id ||
		    dest.orphans[j].place.table != place0.table)
			fail("phase A %04x to %04x state %u: orphan %zu", from, to, st, j);
	for (size_t k = 0; k < nrecs; k++)
		static_pub_path_fini(&recs[k]);
	static_pub_dest_fini(&dest);
	return leaving;
}

static void phase_a_cases(void)
{
	unsigned long cases = 0, leaving = 0;
	char name[160];

	group_ok = true;
	for (unsigned int from = 0; from < N_PLACEMENTS; from++)
		for (unsigned int to = 0; to < N_PLACEMENTS; to++) {
			struct static_plan_nh held[N_MEMBERS];
			struct static_pub_key hkeys[N_KEYS];
			size_t nhkeys = static_pub_paths(held, placed(from, held, NULL), hkeys);
			unsigned int states = 2;

			for (size_t k = 0; k < nhkeys; k++)
				states *= 3;
			for (unsigned int st = 0; st < states; st++) {
				leaving += phase_a_case(from, to, st);
				cases++;
			}
		}
	printf("phase A: %lu cases, %lu records left with an image of this connection\n", cases,
	       leaving);
	snprintfrr(name, sizeof(name),
		   "phase A: %u pairs of placements, each path's record in three states, with and without an orphan",
		   N_PLACEMENTS * N_PLACEMENTS);
	check(name, group_ok);
}

/*
 * E2: phase B of one destination over every pair of placements, as held
 * (old) and as configured (new), under every pair of facts of the two
 * gateways (eligible, never answered, answered without next hops, gate
 * closed), with an ECMP limit of two. The blackhole and the interface are
 * always eligible. The old images are phase B's projection of the old
 * placement, submitted, and a model zebra holds them. The sends of the new
 * projection are applied to it in their order.
 *
 * The oracle of a path: a blackhole beside a forwarding member, or more
 * members than the limit, leave it without image, so does having no
 * eligible member. Otherwise its image holds its eligible members, with
 * the highest tag of all its members.
 *
 * Checked: every image phase B makes is the oracle's; every image sent
 * mixes no blackhole with forwarding members and has one to two hops;
 * where the old and the new projection each have an image, zebra holds
 * one after every send; at the end zebra holds the new projection exactly.
 * Where a next hop leaves path X for path Y and both are sent, Y goes
 * first, unless X and Y wait for each other (a cycle), in which case the
 * cycle's lowest distance is the first of it sent. The chain (A from 10 to 20, B from
 * 20 to 30) is sent 30, 20 and then 10 deleted, the cycle (A from 10 to
 * 20, B from 20 to 10) starts with 10.
 */
enum gw_fact { F_ELIGIBLE, F_NEVER, F_ZERO, F_GATE, N_FACTS };

#define E2_GEN	1
#define E2_ECMP 2

static const struct static_pub_global e2_global = {
	.generation = E2_GEN,
	.capabilities = true,
	.ecmp = E2_ECMP,
	.mpls = true,
	.default_table_known = true,
	.default_table = 254,
};

static struct static_pub_dest e2_dest = { .vrf = "default", .afi = AFI_IP, .safi = SAFI_UNICAST };

/* The facts of member m, a gateway's being f. */
static void facts_of(size_t m, enum gw_fact f, struct static_pub_facts *out)
{
	memset(out, 0, sizeof(*out));
	out->vrf_id = VRF_DEFAULT;
	out->ifindex = m == M_IF ? 2 : IFINDEX_INTERNAL;
	if (m != M_A && m != M_B)
		return;
	out->nht = f == F_NEVER	 ? STATIC_PUB_NHT_NEVER
		   : f == F_ZERO ? STATIC_PUB_NHT_ZERO
				 : STATIC_PUB_NHT_ROUTES;
	out->nht_generation = E2_GEN;
	out->gate_closed = f == F_GATE;
}

/* A route of a path in zebra or in the oracle: its members as a bit set, its tag. */
struct route {
	bool present;
	unsigned int members;
	uint32_t tag;
};

/* The oracle's projection of placement with the gateways' facts fa and fb, per path. */
static void oracle_projection(unsigned int placement, enum gw_fact fa, enum gw_fact fb,
			      struct route *proj)
{
	for (size_t k = 0; k < N_KEYS; k++) {
		unsigned int all = 0, eligible = 0, count = 0;
		uint32_t tag = 0;

		for (size_t m = 0; m < N_MEMBERS; m++) {
			if (((placement >> (2 * m)) & 3) != k + 1)
				continue;
			all |= 1u << m;
			count++;
			tag = MAX(tag, m + 1);
			if ((m == M_A && fa != F_ELIGIBLE) || (m == M_B && fb != F_ELIGIBLE))
				continue;
			eligible |= 1u << m;
		}
		proj[k] = (struct route){ .members = eligible, .tag = tag };
		proj[k].present = eligible && count <= E2_ECMP &&
				  !((all & (1u << M_BH)) && (all & ~(1u << M_BH)));
	}
}

/* The member of a hop of the destination. */
static size_t member_of_hop(const struct static_pub_hop *hop)
{
	struct ipaddr a;

	if (hop->kind == STATIC_PLAN_BLACKHOLE)
		return M_BH;
	if (hop->kind == STATIC_PLAN_INTERFACE)
		return M_IF;
	str2ipaddr("192.0.2.1", &a);
	return ipaddr_cmp(&hop->addr, &a) ? M_B : M_A;
}

static unsigned int members_of(const struct static_pub_image *image)
{
	unsigned int members = 0;

	for (uint32_t i = 0; i < image->nhops; i++)
		members |= 1u << member_of_hop(&image->hops[i]);
	return members;
}

static size_t key_index(const struct static_pub_key *key)
{
	for (size_t k = 0; k < N_KEYS; k++)
		if (!static_pub_key_cmp(&keys[k], key))
			return k;
	assert(!"a key of the domain");
	return 0;
}

/* One destination's configuration with its facts and records, as phase B takes them. */
struct dest_state {
	struct static_plan_nh nhs[N_MEMBERS];
	struct static_pub_facts facts[N_MEMBERS];
	size_t n;
	struct static_pub_path_rec recs[2 * N_MEMBERS];
	size_t nrecs;
	struct static_pub_dest_rec rec;
	/* phase B's arrays */
	uint32_t reasons[2 * N_MEMBERS];
	struct static_pub_image images[2 * N_MEMBERS];
	struct static_pub_hop hops[N_MEMBERS];
	struct static_pub_send sends[4 * N_MEMBERS + 8];
	struct static_pub_projection proj;
};

/* The destination configured with placement, the gateways' facts fa and fb, through phase A. */
static void configure(struct dest_state *d, unsigned int placement, enum gw_fact fa,
		      enum gw_fact fb)
{
	struct static_plan_nh held[N_MEMBERS], want[N_MEMBERS];
	struct static_plan_op ops[2 * N_MEMBERS];
	size_t member_of[N_MEMBERS], nheld = d->n, nwant;

	memcpy(held, d->nhs, sizeof(held));
	nwant = placed(placement, want, member_of);
	static_pub_phase_a(held, nheld, want, nwant, 0, ops, d->recs, &d->nrecs, &d->rec, E2_GEN);
	memcpy(d->nhs, want, sizeof(want));
	d->n = nwant;
	for (size_t i = 0; i < nwant; i++)
		facts_of(member_of[i], member_of[i] == M_A ? fa : fb, &d->facts[i]);
}

static void project(struct dest_state *d, const struct static_pub_global *g)
{
	struct static_pub_input in = {
		.dest = &e2_dest,
		.vrf_id = VRF_DEFAULT,
		.nhs = d->nhs,
		.facts = d->facts,
		.n = d->n,
		.recs = d->recs,
		.nrecs = d->nrecs,
		.rec = &d->rec,
	};

	d->proj = (struct static_pub_projection){ d->reasons, d->images, d->hops, d->sends, 0 };
	static_pub_phase_b(&in, g, &d->proj);
}

static void dest_free(struct dest_state *d)
{
	for (size_t i = 0; i < d->nrecs; i++)
		static_pub_path_fini(&d->recs[i]);
	static_pub_dest_fini(&d->rec);
}

/* Whether path x of the sends waits for path y: a member leaves x for y. */
static bool e2_waits(const struct route *old, const struct route *next, size_t x, size_t y)
{
	return old[x].present && (old[x].members & ~next[x].members & next[y].members);
}

static unsigned long e2_chains, e2_cycles, e2_broken;

/* The order of the image sends of a case against the rule. */
static void order_check(unsigned int from, unsigned int to, const struct route *old,
			const struct route *next, const struct dest_state *d)
{
	int pos[N_KEYS] = { -1, -1, -1 };
	bool wait[N_KEYS][N_KEYS] = {}, reach[N_KEYS][N_KEYS] = {};

	for (size_t i = 0; i < d->proj.nsends; i++)
		if (d->sends[i].kind == STATIC_PUB_SEND_IMAGE)
			pos[key_index(&d->sends[i].key)] = i;
	for (size_t x = 0; x < N_KEYS; x++)
		for (size_t y = 0; y < N_KEYS; y++)
			reach[x][y] = wait[x][y] = x != y && pos[x] >= 0 && pos[y] >= 0 &&
						   e2_waits(old, next, x, y);
	for (size_t z = 0; z < N_KEYS; z++)
		for (size_t x = 0; x < N_KEYS; x++)
			for (size_t y = 0; y < N_KEYS; y++)
				reach[x][y] = reach[x][y] || (reach[x][z] && reach[z][y]);
	for (size_t x = 0; x < N_KEYS; x++)
		for (size_t y = 0; y < N_KEYS; y++) {
			if (!wait[x][y] || pos[y] < pos[x])
				continue;
			if (!reach[y][x])
				fail("e2 %04x to %04x: path %u sent before path %u it waits for",
				     from, to, keys[x].distance, keys[y].distance);
			e2_broken++;
		}
	/* a cycle starts at its lowest distance: the first sent of it */
	for (size_t x = 0; x < N_KEYS; x++)
		for (size_t y = 0; y < N_KEYS; y++)
			if (reach[x][y] && reach[y][x] && pos[y] < pos[x] &&
			    keys[x].distance < keys[y].distance) {
				bool first = true;

				for (size_t z = 0; z < N_KEYS; z++)
					if (reach[y][z] && reach[z][y] && pos[z] < pos[y])
						first = false;
				if (first)
					fail("e2 %04x to %04x: the cycle of %u and %u starts at %u",
					     from, to, keys[x].distance, keys[y].distance,
					     keys[y].distance);
			}
}

/* The two named sequences, whose order is fixed. */
static void named_check(unsigned int from, unsigned int to, enum gw_fact fa, enum gw_fact fb,
			const struct dest_state *d)
{
	/* A in 10, B in 20 to A in 20, B in 30: the chain */
	unsigned int chain_from = 1 << (2 * M_A) | 2 << (2 * M_B);
	unsigned int chain_to = 2 << (2 * M_A) | 3 << (2 * M_B);
	/* A in 10, B in 20 to A in 20, B in 10: the cycle */
	unsigned int cycle_to = 2 << (2 * M_A) | 1 << (2 * M_B);

	if (fa != F_ELIGIBLE || fb != F_ELIGIBLE || from != chain_from)
		return;
	if (to == chain_to) {
		e2_chains++;
		if (d->proj.nsends != 3 || d->sends[0].key.distance != 30 ||
		    d->sends[1].key.distance != 20 || d->sends[2].key.distance != 10 ||
		    d->sends[2].kind != STATIC_PUB_SEND_DELETE)
			fail("e2: the chain is not sent 30, 20, then 10 deleted");
	}
	if (to == cycle_to) {
		e2_cycles++;
		if (d->proj.nsends != 2 || d->sends[0].key.distance != 10 ||
		    d->sends[1].key.distance != 20)
			fail("e2: the cycle is not sent 10, then 20");
	}
}

static void e2_case(unsigned int from, unsigned int to, enum gw_fact fa, enum gw_fact fb)
{
	struct dest_state d = {};
	struct route old[N_KEYS], next[N_KEYS], zebra[N_KEYS];
	bool before = false, after = false;

	/* the old placement, its images submitted and in zebra */
	oracle_projection(from, fa, fb, old);
	configure(&d, from, fa, fb);
	project(&d, &e2_global);
	for (size_t i = 0; i < d.nrecs; i++) {
		if (!d.images[i].nhops)
			continue;
		d.recs[i].has_last = true;
		d.recs[i].last_generation = E2_GEN;
		static_pub_image_copy(&d.recs[i].last, &d.images[i]);
	}
	for (size_t k = 0; k < N_KEYS; k++) {
		zebra[k] = old[k];
		before = before || old[k].present;
	}

	/* the new placement */
	oracle_projection(to, fa, fb, next);
	configure(&d, to, fa, fb);
	project(&d, &e2_global);
	for (size_t i = 0; i < d.nrecs; i++) {
		size_t k = key_index(&d.recs[i].key);
		struct route got = { d.images[i].nhops > 0, members_of(&d.images[i]),
				     d.images[i].nhops ? d.images[i].tag : 0 };

		if (got.present != next[k].present ||
		    (got.present && (got.members != next[k].members || got.tag != next[k].tag)))
			fail("e2 %04x to %04x facts %d %d: the image of %u holds %x tag %u, the oracle %x tag %u",
			     from, to, fa, fb, keys[k].distance, got.members, got.tag,
			     next[k].present ? next[k].members : 0, next[k].tag);
	}
	for (size_t k = 0; k < N_KEYS; k++)
		after = after || next[k].present;
	for (size_t i = 0; i < d.proj.nsends; i++) {
		const struct static_pub_send *s = &d.sends[i];
		size_t k = key_index(&s->key);
		bool any = false;

		if (s->kind == STATIC_PUB_SEND_IMAGE) {
			unsigned int mem = members_of(s->image);

			if (!s->image->nhops || s->image->nhops > E2_ECMP ||
			    ((mem & (1u << M_BH)) && (mem & ~(1u << M_BH))))
				fail("e2 %04x to %04x: an image of %u hops, members %x", from, to,
				     s->image->nhops, mem);
			zebra[k] = (struct route){ true, mem, s->image->tag };
		} else {
			zebra[k].present = false;
		}
		for (size_t j = 0; j < N_KEYS; j++)
			any = any || zebra[j].present;
		if (before && after && !any)
			fail("e2 %04x to %04x facts %d %d: no path in zebra after send %zu", from,
			     to, fa, fb, i);
	}
	for (size_t k = 0; k < N_KEYS; k++)
		if (zebra[k].present != next[k].present ||
		    (next[k].present &&
		     (zebra[k].members != next[k].members || zebra[k].tag != next[k].tag)))
			fail("e2 %04x to %04x facts %d %d: zebra holds %x at %u, the oracle %x",
			     from, to, fa, fb, zebra[k].present ? zebra[k].members : 0,
			     keys[k].distance, next[k].present ? next[k].members : 0);
	order_check(from, to, old, next, &d);
	named_check(from, to, fa, fb, &d);
	dest_free(&d);
}

static void e2_cases(void)
{
	unsigned long cases = 0;
	char name[160];

	group_ok = true;
	for (unsigned int f = 0; f < N_FACTS * N_FACTS; f++)
		for (unsigned int from = 0; from < N_PLACEMENTS; from++)
			for (unsigned int to = 0; to < N_PLACEMENTS; to++) {
				e2_case(from, to, f % N_FACTS, f / N_FACTS);
				cases++;
			}
	printf("e2: %lu cases, %lu waits broken by a cycle, the chain %lu and the cycle %lu times\n",
	       cases, e2_broken, e2_chains, e2_cycles);
	snprintfrr(name, sizeof(name),
		   "e2: %u pairs of placements under %u pairs of facts project and send as the oracle",
		   N_PLACEMENTS * N_PLACEMENTS, N_FACTS * N_FACTS);
	check(name, group_ok && e2_chains == 1 && e2_cycles == 1);
}

/*
 * Transition C over every record state, send and result of one path (key
 * 10) beside its destination's orphans. The path's last image: none, at
 * place P0 or P1 of this connection, at P0 of an earlier one; what it
 * owes: nothing, its image, a delete; orphans present or not at (P0, 10),
 * (P1, 10) and (P0, 20). The send: the image at P0 or P1, the path's
 * delete at P0 or P1, an orphan's delete at P0 or P1. The result: sent,
 * buffered, failed. The oracle is the rule of 2.6, written out below.
 */
static const struct static_pub_place place1 = { .vrf_id = 5, .table = 0 };

struct c_orphan {
	const struct static_pub_place *place;
	const struct static_pub_key *key;
};

/* One case of transition C. */
static void transition_case(int last, int owed, unsigned int os, int send, int r)
{
	const struct c_orphan orphans[3] = { { &place0, &keys[0] },
					     { &place1, &keys[0] },
					     { &place0, &keys[1] } };
	const struct static_pub_place *places[2] = { &place0, &place1 };
	const uint32_t gen = 3;
	struct static_pub_hop hop = { .kind = STATIC_PLAN_BLACKHOLE };
	struct static_pub_hop hop2 = { .kind = STATIC_PLAN_BLACKHOLE, .drop = STATIC_PLAN_REJECT };
	struct static_pub_path_rec rec;
	struct static_pub_dest_rec dest = {};
	struct static_pub_image image = { *places[send % 2], keys[0], 9, 1, &hop2 };
	struct static_pub_send s = {
		.kind = send < 2 ? STATIC_PUB_SEND_IMAGE : STATIC_PUB_SEND_DELETE,
		.place = *places[send % 2],
		.key = keys[0],
		.image = send < 2 ? &image : NULL,
		.path = send < 4 ? 0 : -1,
	};
	bool want_orphan[3], retry, send_failed = r == STATIC_PUB_FAILED;
	bool want_last, cur = last == 1 || last == 2;
	const struct static_pub_place *want_place = NULL;
	enum static_pub_owed want_owed = owed;

	/* the record and the orphans before */
	static_pub_path_init(&rec, keys[0]);
	if (last) {
		struct static_pub_image l = { last == 2 ? place1 : place0, keys[0], 4, 1, &hop };

		rec.has_last = true;
		rec.last_generation = last == 3 ? gen - 1 : gen;
		static_pub_image_copy(&rec.last, &l);
	}
	rec.owed = owed;
	for (int o = 0; o < 3; o++) {
		struct static_pub_path_rec gone;

		if (!(os & (1u << o)))
			continue;
		static_pub_path_init(&gone, *orphans[o].key);
		gone.has_last = true;
		gone.last_generation = gen;
		gone.last.place = *orphans[o].place;
		gone.last.key = *orphans[o].key;
		static_pub_path_leave(&dest, &gone, gen);
	}

	/* the oracle */
	for (int o = 0; o < 3; o++)
		want_orphan[o] = os & (1u << o);
	want_last = !!last;
	if (last)
		want_place = last == 2 ? &place1 : &place0;
	if (s.kind == STATIC_PUB_SEND_IMAGE) {
		if (send_failed) {
			want_owed = STATIC_PUB_OWED_IMAGE;
		} else {
			/* the old place's image of this connection becomes an orphan */
			if (cur && want_place != places[send % 2])
				want_orphan[want_place == &place0 ? 0 : 1] = true;
			want_orphan[send % 2] = false;
			want_last = true;
			want_place = places[send % 2];
			want_owed = STATIC_PUB_OWED_NOTHING;
		}
	} else if (want_orphan[send % 2]) {
		if (!send_failed)
			want_orphan[send % 2] = false;
	} else if (s.path >= 0) {
		if (send_failed) {
			want_owed = STATIC_PUB_OWED_DELETE;
		} else {
			if (cur && want_place == places[send % 2])
				want_last = false;
			want_owed = STATIC_PUB_OWED_NOTHING;
		}
	}

	retry = static_pub_transition(&rec, 1, &dest, &s, r, gen);
	if (retry != send_failed)
		fail("transition %d %d %x %d %d: retry %d", last, owed, os, send, r, retry);
	if (rec.has_last != want_last || rec.owed != want_owed ||
	    (want_last && (rec.last.place.vrf_id != want_place->vrf_id)))
		fail("transition %d %d %x %d %d: last %d at %u owed %d, the oracle %d at %u owed %d",
		     last, owed, os, send, r, rec.has_last, rec.last.place.vrf_id, rec.owed,
		     want_last, want_place ? want_place->vrf_id : 0, want_owed);
	if (s.kind == STATIC_PUB_SEND_IMAGE && !send_failed &&
	    (rec.last.hops == image.hops || !static_pub_image_same(&rec.last, &image) ||
	     rec.last_generation != gen || rec.last_buffered != (r == STATIC_PUB_BUFFERED)))
		fail("transition %d %d %x %d %d: the last image is not a copy of the image sent",
		     last, owed, os, send, r);
	for (int o = 0; o < 3; o++) {
		bool there = false;

		for (size_t j = 0; j < dest.norphans; j++)
			there = there ||
				(dest.orphans[j].place.vrf_id == orphans[o].place->vrf_id &&
				 !static_pub_key_cmp(&dest.orphans[j].key, orphans[o].key));
		if (there != want_orphan[o])
			fail("transition %d %d %x %d %d: orphan %d %s", last, owed, os, send, r, o,
			     there ? "there" : "missing");
	}
	if (static_pub_owes(&rec, 1, &dest, gen) !=
	    (want_owed != STATIC_PUB_OWED_NOTHING || want_orphan[0] || want_orphan[1] ||
	     want_orphan[2]))
		fail("transition %d %d %x %d %d: owes", last, owed, os, send, r);
	static_pub_path_fini(&rec);
	static_pub_dest_fini(&dest);
}

static void transition_cases(void)
{
	unsigned long cases = 0;
	char name[160];

	group_ok = true;
	for (unsigned int c = 0; c < 4 * 3 * 8 * 6 * 3; c++) {
		transition_case(c % 4, c / 4 % 3, c / 12 % 8, c / 96 % 6, c / 576);
		cases++;
	}
	snprintfrr(name, sizeof(name),
		   "transition C: %lu cases of record, orphans, send and result against the oracle",
		   cases);
	check(name, group_ok);
}

/*
 * The retry timer over every sequence of up to seven events: a hold whose
 * flushes send_failed (something is owed then), one without failure that still
 * owes, one that owes nothing, the timer firing, a new connection. After
 * each event: armed exactly while something is owed since the last
 * update, never more than 30 s, the delays of consecutive failures 1, 2,
 * 4, 8, 16 and then 30 s, back to 1 s after nothing was owed or a new
 * connection, and an armed timer kept rather than restarted.
 */
static void retry_cases(void)
{
	unsigned long seqs = 0, total = 1;
	char name[160];

	group_ok = true;
	for (int len = 1; len <= 7; len++) {
		total *= 5;
		for (unsigned long code = 0; code < total; code++) {
			struct static_pub_retry r = {};
			uint32_t want_delay = 0;
			bool timer = false, owed = false;
			unsigned long c = code;

			seqs++;
			for (int e = 0; e < len; e++, c /= 5) {
				enum static_pub_retry_action a = STATIC_PUB_RETRY_KEEP;
				int ev = c % 5;

				switch (ev) {
				case 0:
					a = static_pub_retry_update(&r, true, true);
					want_delay = want_delay ? MIN(2 * want_delay, 30000) : 1000;
					owed = true;
					if (a != STATIC_PUB_RETRY_ARM || r.delay_ms != want_delay)
						fail("retry %lu/%d: a failure armed %d with %u ms, want %u",
						     code, len, a, r.delay_ms, want_delay);
					break;
				case 1:
					a = static_pub_retry_update(&r, false, true);
					owed = true;
					if (timer ? a != STATIC_PUB_RETRY_KEEP
						  : a != STATIC_PUB_RETRY_ARM)
						fail("retry %lu/%d: an owed hold gave %d", code,
						     len, a);
					if (!want_delay)
						want_delay = 1000;
					break;
				case 2:
					a = static_pub_retry_update(&r, false, false);
					owed = false;
					want_delay = 0;
					if (a != STATIC_PUB_RETRY_STOP)
						fail("retry %lu/%d: nothing owed gave %d", code,
						     len, a);
					break;
				case 3:
					static_pub_retry_fired(&r);
					timer = false;
					break;
				case 4:
					static_pub_retry_reset(&r);
					timer = false;
					want_delay = 0;
					break;
				}
				if (a == STATIC_PUB_RETRY_ARM)
					timer = true;
				if (a == STATIC_PUB_RETRY_STOP)
					timer = false;
				if (ev <= 2 && timer != owed)
					fail("retry %lu/%d: the timer is %s while %s is owed",
					     code, len, timer ? "armed" : "off",
					     owed ? "something" : "nothing");
				if (r.armed != timer || r.delay_ms > 30000 ||
				    (timer && r.delay_ms != want_delay))
					fail("retry %lu/%d: armed %d delay %u, want %d %u", code,
					     len, r.armed, r.delay_ms, timer, want_delay);
			}
		}
	}
	snprintfrr(name, sizeof(name), "retry: %lu sequences of up to seven events", seqs);
	check(name, group_ok);
}

/* A model zebra for one destination of E2: what it holds per path, how sends end. */
struct zebra_model {
	struct route at[N_KEYS];
	/* the send that fails, -1 for none, and the result of the others */
	int fail_at;
	enum static_pub_result ok;
	int count;
	const char *what;
};

static enum static_pub_result zebra_send(const struct static_pub_dest *dest,
					 const struct static_pub_send *s, void *arg)
{
	struct zebra_model *z = arg;
	size_t k = key_index(&s->key);

	if (z->count++ == z->fail_at)
		return STATIC_PUB_FAILED;
	if (s->kind == STATIC_PUB_SEND_IMAGE) {
		unsigned int mem = members_of(s->image);

		if (!s->image->nhops || s->image->nhops > E2_ECMP ||
		    ((mem & (1u << M_BH)) && (mem & ~(1u << M_BH))))
			fail("%s: an image of %u hops, members %x", z->what, s->image->nhops, mem);
		z->at[k] = (struct route){ true, mem, s->image->tag };
	} else {
		z->at[k].present = false;
	}
	return z->ok;
}

static bool route_same(const struct route *a, const struct route *b)
{
	return a->present == b->present &&
	       (!a->present || (a->members == b->members && a->tag == b->tag));
}

static bool flush_dest(struct dest_state *d, struct zebra_model *z)
{
	struct static_pub_input in = {
		.dest = &e2_dest,
		.vrf_id = VRF_DEFAULT,
		.nhs = d->nhs,
		.facts = d->facts,
		.n = d->n,
		.recs = d->recs,
		.nrecs = d->nrecs,
		.rec = &d->rec,
	};
	struct static_pub_io io = { .send = zebra_send, .arg = z };

	d->proj = (struct static_pub_projection){ d->reasons, d->images, d->hops, d->sends, 0 };
	return static_pub_flush(&in, &e2_global, &d->proj, &io);
}

/*
 * The flush with failures: every pair of placements with eligible
 * gateways, the old one flushed into a model zebra, then the new one
 * flushed with its k-th send failing (each k, and none), the other sends
 * sent or buffered. After it: each record's last image is what zebra
 * holds of its path, every path where zebra differs from the projection
 * owes (its record, or an orphan at its key), the failure asks for a
 * retry. Then either a retry, or a configuration without routes (the
 * paths deleted before the retry), flushed with every send succeeding:
 * zebra holds exactly its projection and nothing is owed.
 */
static bool has_rec(const struct dest_state *d, size_t key)
{
	for (size_t i = 0; i < d->nrecs; i++)
		if (!static_pub_key_cmp(&d->recs[i].key, &keys[key]))
			return true;
	return false;
}

static bool has_orphan(const struct dest_state *d, size_t key)
{
	for (size_t j = 0; j < d->rec.norphans; j++)
		if (!static_pub_key_cmp(&d->rec.orphans[j].key, &keys[key]))
			return true;
	return false;
}

/* One case of the flush with failures: the number of sends of the failing flush. */
static int flush_case(unsigned int from, unsigned int to, bool buffered, int k, bool then)
{
	struct dest_state d = {};
	struct zebra_model z = { .fail_at = -1,
				 .ok = buffered ? STATIC_PUB_BUFFERED : STATIC_PUB_SENT,
				 .what = "flush" };
	struct route proj[N_KEYS], last[N_KEYS] = {};
	unsigned int third = then ? 0 : to;
	bool send_failed;
	int sends;

	configure(&d, from, F_ELIGIBLE, F_ELIGIBLE);
	flush_dest(&d, &z);
	configure(&d, to, F_ELIGIBLE, F_ELIGIBLE);
	z.fail_at = k;
	z.count = 0;
	send_failed = flush_dest(&d, &z);
	sends = d.proj.nsends;
	if (send_failed != (k >= 0))
		fail("flush %04x to %04x fail at %d: send_failed %d", from, to, k, send_failed);
	oracle_projection(to, F_ELIGIBLE, F_ELIGIBLE, proj);
	for (size_t i = 0; i < d.nrecs; i++) {
		size_t key = key_index(&d.recs[i].key);

		if (d.recs[i].has_last)
			last[key] = (struct route){ true, members_of(&d.recs[i].last),
						    d.recs[i].last.tag };
	}
	for (size_t key = 0; key < N_KEYS; key++) {
		bool owed = false;

		for (size_t i = 0; i < d.nrecs; i++)
			if (!static_pub_key_cmp(&d.recs[i].key, &keys[key]))
				owed = d.recs[i].owed != STATIC_PUB_OWED_NOTHING;
		for (size_t j = 0; j < d.rec.norphans; j++)
			owed = owed || !static_pub_key_cmp(&d.rec.orphans[j].key, &keys[key]);
		/* what was submitted: the record's last image, or an orphan of a path gone */
		if (has_rec(&d, key) ? !route_same(&last[key], &z.at[key])
				     : z.at[key].present != has_orphan(&d, key))
			fail("flush %04x to %04x fail at %d: the records of %u are not zebra's",
			     from, to, k, keys[key].distance);
		if (!route_same(&proj[key], &z.at[key]) && !owed)
			fail("flush %04x to %04x fail at %d: %u differs and is not owed", from, to,
			     k, keys[key].distance);
	}
	configure(&d, third, F_ELIGIBLE, F_ELIGIBLE);
	z.fail_at = -1;
	flush_dest(&d, &z);
	oracle_projection(third, F_ELIGIBLE, F_ELIGIBLE, proj);
	for (size_t key = 0; key < N_KEYS; key++)
		if (!route_same(&proj[key], &z.at[key]))
			fail("flush %04x to %04x fail at %d then %04x: zebra at %u is not the projection",
			     from, to, k, third, keys[key].distance);
	if (static_pub_owes(d.recs, d.nrecs, &d.rec, E2_GEN))
		fail("flush %04x to %04x fail at %d then %04x: still owes", from, to, k, third);
	dest_free(&d);
	return sends;
}

static void flush_cases(void)
{
	unsigned long cases = 0, failures = 0;
	char name[160];

	group_ok = true;
	for (unsigned int from = 0; from < N_PLACEMENTS; from++)
		for (unsigned int to = 0; to < N_PLACEMENTS; to++)
			for (int buffered = 0; buffered < 2; buffered++)
				for (int then = 0; then < 2; then++) {
					int sends = flush_case(from, to, buffered, -1, then);

					cases++;
					for (int k = 0; k < sends; k++) {
						flush_case(from, to, buffered, k, then);
						cases++;
						failures++;
					}
				}
	printf("flush: %lu cases, %lu with a failed send\n", cases, failures);
	snprintfrr(name, sizeof(name),
		   "flush: %u pairs of placements, each send failing in turn, sent or buffered, then a retry or a delete",
		   N_PLACEMENTS * N_PLACEMENTS);
	check(name, group_ok);
}

/*
 * The reasons of a path over every combination of the facts they read:
 * capabilities known or not, an ECMP limit of 1 or 2, MPLS or not, the
 * default VRF's table known or not and 100 or 254, another VRF's table
 * none, 100 or 1001, the destination's VRF known or not, its table own or
 * 100, and five paths (a gateway, a gateway beside an interface, a gateway
 * with a label, a blackhole, a blackhole beside an interface). Each
 * against the rule written out below; a path has an image exactly where it
 * has no reason (every member is eligible here).
 */
/*
 * zebra resolves a route's gateways in its RIB when the route is sent, and
 * does not resolve it again when the RIB changes: every answer of the next
 * hop tracking of such a gateway asks for a send. One path of one member,
 * each kind (a gateway, a gateway on an interface, the same onlink or with
 * an IPv6 link-local address, an interface, a blackhole), under every
 * sequence of up to four answers (zero or next hops), flushed after each
 * answer into a model zebra that records the answer it resolved a gateway
 * against. After each flush: zebra holds the member exactly when it is
 * eligible, a gateway it resolves in its RIB resolved against the last
 * answer, and an answer made a send only where zebra resolves in its RIB.
 */
enum res_kind { RES_GW, RES_GW_IF, RES_GW_IF_ONLINK, RES_GW_IF_LL, RES_IF, RES_BH, N_RES };

static const char *const res_names[N_RES] = { "gateway",	"gateway on an interface",
					      "onlink gateway", "link-local gateway",
					      "interface",	"blackhole" };

struct res_zebra {
	/* the answer of the RIB now */
	uint32_t rib_answer;
	bool present;
	/* the answer the member was resolved against at its last send */
	uint32_t resolved;
	unsigned int sends;
};

static enum static_pub_result res_send(const struct static_pub_dest *dest,
				       const struct static_pub_send *s, void *arg)
{
	struct res_zebra *z = arg;

	z->sends++;
	z->present = s->kind == STATIC_PUB_SEND_IMAGE;
	z->resolved = z->rib_answer;
	return STATIC_PUB_SENT;
}

static void res_member(enum res_kind k, struct static_plan_nh *nh, struct static_pub_dest *dest)
{
	bool v6 = k == RES_GW_IF_LL;

	memset(nh, 0, sizeof(*nh));
	*dest = (struct static_pub_dest){ .vrf = "default",
					  .afi = v6 ? AFI_IP6 : AFI_IP,
					  .safi = SAFI_UNICAST };
	strlcpy(nh->vrf, "default", sizeof(nh->vrf));
	nh->distance = 1;
	nh->kind = k == RES_GW	 ? STATIC_PLAN_GATEWAY
		   : k == RES_IF ? STATIC_PLAN_INTERFACE
		   : k == RES_BH ? STATIC_PLAN_BLACKHOLE
				 : STATIC_PLAN_GATEWAY_IF;
	if (k != RES_IF && k != RES_BH)
		str2ipaddr(v6 ? "fe80::1" : "192.0.2.1", &nh->addr);
	if (nh->kind != STATIC_PLAN_GATEWAY && k != RES_BH)
		strlcpy(nh->ifname, "eth0", sizeof(nh->ifname));
	nh->onlink = k == RES_GW_IF_ONLINK;
}

/* One sequence of len answers of member kind k, bit i of seq the (i+1)-th: next hops or zero. */
static void resolution_case(enum res_kind k, unsigned int len, unsigned int seq)
{
	struct static_pub_global g = e2_global;
	struct static_pub_dest dest;
	struct static_plan_nh nh;
	struct static_pub_facts f = { .vrf_id = VRF_DEFAULT, .ifindex = 2 };
	struct static_pub_path_rec rec;
	struct static_pub_dest_rec drec = {};
	uint32_t reasons[1];
	struct static_pub_image images[1];
	struct static_pub_hop hops[1];
	struct static_pub_send sends[2];
	struct static_pub_projection proj = { reasons, images, hops, sends, 0 };
	struct res_zebra z = {};
	struct static_pub_io io = { .send = res_send, .arg = &z };
	struct static_pub_input in = {
		.dest = &dest,
		.vrf_id = VRF_DEFAULT,
		.nhs = &nh,
		.facts = &f,
		.n = 1,
		.recs = &rec,
		.nrecs = 1,
		.rec = &drec,
	};
	bool rib = k == RES_GW || k == RES_GW_IF;

	res_member(k, &nh, &dest);
	f.nht_generation = g.generation;
	static_pub_path_init(&rec, (struct static_pub_key){ 1, 0 });
	for (unsigned int i = 0; i <= len; i++) {
		unsigned int before = z.sends;
		bool eligible;

		if (i) {
			f.nht = seq & (1u << (i - 1)) ? STATIC_PUB_NHT_ROUTES : STATIC_PUB_NHT_ZERO;
			f.nht_answer = i;
			z.rib_answer = i;
		}
		proj.nsends = 0;
		static_pub_flush(&in, &g, &proj, &io);
		eligible = nh.kind != STATIC_PLAN_GATEWAY || f.nht == STATIC_PUB_NHT_ROUTES;
		if (z.present != eligible)
			fail("%s, answers %x of %u, after %u: zebra holds it %d, eligible %d",
			     res_names[k], seq, len, i, z.present, eligible);
		if (z.present && rib && z.resolved != z.rib_answer)
			fail("%s, answers %x of %u, after %u: resolved against answer %u, the RIB's is %u",
			     res_names[k], seq, len, i, z.resolved, z.rib_answer);
		if (i && !rib && z.sends != before)
			fail("%s, answers %x of %u, after %u: %u sends for an answer zebra does not read",
			     res_names[k], seq, len, i, z.sends - before);
	}
	static_pub_path_fini(&rec);
	static_pub_dest_fini(&drec);
}

static void resolution_cases(void)
{
	unsigned long cases = 0;

	group_ok = true;
	for (unsigned int k = 0; k < N_RES; k++)
		for (unsigned int len = 1; len <= 4; len++)
			for (unsigned int seq = 0; seq < (1u << len); seq++, cases++)
				resolution_case(k, len, seq);
	printf("resolution: %lu sequences\n", cases);
	check("resolution: each answer for a gateway zebra resolves in its RIB is sent, no other",
	      group_ok);
}

static void reasons_cases(void)
{
	static const uint32_t others[3][1] = { { 0 }, { 100 }, { 1001 } };
	unsigned long cases = 0, active = 0;
	char name[160];

	group_ok = true;
	for (unsigned int c = 0; c < 2 * 2 * 2 * 2 * 2 * 3 * 2 * 2 * 5; c++) {
		bool caps = c & 1, mpls = c & 4, known = c & 8, vrf = c / 96 % 2;
		uint32_t ecmp = c & 2 ? 2 : 1, dflt = c & 16 ? 254 : 100;
		uint32_t table = c / 192 % 2 ? 100 : 0;
		unsigned int other = c / 32 % 3, path = c / 384;
		struct static_pub_global g = {
			.generation = 1,
			.capabilities = caps,
			.ecmp = ecmp,
			.mpls = mpls,
			.default_table_known = known,
			.default_table = dflt,
			.vrf_tables = others[other],
			.nvrf_tables = other != 0,
		};
		struct static_pub_dest dest = {
			.vrf = "default", .table = table, .afi = AFI_IP, .safi = SAFI_UNICAST
		};
		struct static_plan_nh nhs[2];
		struct static_pub_facts facts[2];
		struct static_pub_path_rec rec;
		uint32_t reasons[1], want = 0;
		struct static_pub_image images[1];
		struct static_pub_hop hops[2];
		struct static_pub_send sends[4];
		struct static_pub_projection proj = { reasons, images, hops, sends, 0 };
		size_t n = 1;

		member(path >= 3 ? M_BH : M_A, 0, &nhs[0]);
		if (path == 1 || path == 4)
			member(M_IF, 0, &nhs[n++]);
		if (path == 2)
			nhs[0].labels[nhs[0].num_labels++] = 16001;
		for (size_t i = 0; i < n; i++) {
			facts_of(i ? M_IF : M_A, F_ELIGIBLE, &facts[i]);
			facts[i].nht_generation = 1;
		}
		static_pub_path_init(&rec, keys[0]);
		{
			struct static_pub_input in = {
				.dest = &dest,
				.vrf_id = vrf ? VRF_DEFAULT : VRF_UNKNOWN,
				.nhs = nhs,
				.facts = facts,
				.n = n,
				.recs = &rec,
				.nrecs = 1,
			};

			static_pub_phase_b(&in, &g, &proj);
		}

		/* the rule */
		if (!caps)
			want |= STATIC_PUB_R_CAPABILITIES;
		if (!vrf)
			want |= STATIC_PUB_R_VRF;
		if (table && !known)
			want |= STATIC_PUB_R_TABLE_FACTS;
		if (table && known && (table == dflt || (other && others[other][0] == table)))
			want |= STATIC_PUB_R_TABLE;
		if (caps && n > ecmp)
			want |= STATIC_PUB_R_ECMP;
		if (caps && path == 2 && !mpls)
			want |= STATIC_PUB_R_MPLS;
		if (path == 4)
			want |= STATIC_PUB_R_BLACKHOLE;

		cases++;
		active += !want;
		if (reasons[0] != want || !!images[0].nhops != !want)
			fail("reasons case %u: %x with %u hops, the rule %x", c, reasons[0],
			     images[0].nhops, want);
	}
	snprintfrr(name, sizeof(name), "reasons: %lu combinations of facts and paths, %lu active",
		   cases, active);
	check(name, group_ok);
}

/*
 * The commit's decision: one destination, a path (distance 1) of each of
 * four configurations (a gateway, two gateways, a gateway with a label, a
 * gateway beside a blackhole) in each of four tables (the VRF's own, the
 * default VRF's 254, another VRF's 100, a free 50), absent from running or
 * there in any of them, under every combination of the facts (capabilities
 * known or not, ECMP 1 or 2, MPLS or not, the default table known or not)
 * and with running known to be committed or not. Beside it in both, a path
 * of distance 2 with two gateways, inactive under ECMP 1. The rule: the
 * commit is refused where the candidate's path has a reason running's path
 * of the same table and key has not (the ECMP limit, labels without MPLS,
 * a blackhole beside forwarding next hops), and running is known to be
 * committed. A table that is not free never refuses: which VRF holds a
 * table changes at run time, it holds the path inactive.
 */
#define C_CONFS 4
static const uint32_t c_tables[] = { 0, 254, 100, 50 };
static const uint32_t c_others[] = { 100 };

/* The next hops of configuration conf in table into nhs (the distance 2 path first): their count. */
static size_t c_config(int conf, uint32_t table, struct static_plan_nh *nhs)
{
	size_t n = 0;

	for (int i = 0; i < 2; i++) {
		member(M_A + i, 1, &nhs[n]);
		nhs[n++].distance = 2;
	}
	if (conf < 0)
		return n;
	member(M_A, 0, &nhs[n]);
	nhs[n].distance = 1;
	nhs[n++].table = table;
	if (conf == 1) {
		member(M_B, 0, &nhs[n]);
		nhs[n].distance = 1;
		nhs[n++].table = table;
	}
	if (conf == 2)
		nhs[n - 1].labels[nhs[n - 1].num_labels++] = 16001;
	if (conf == 3) {
		member(M_BH, 0, &nhs[n]);
		nhs[n].distance = 1;
		nhs[n++].table = table;
	}
	return n;
}

/* The rule's reasons of configuration conf (-1: none) in table under g that refuse. */
static uint32_t c_reasons(int conf, uint32_t table, const struct static_pub_global *g)
{
	uint32_t r = 0;

	if (conf < 0)
		return 0;
	/* a table another VRF holds is a fact of the VRF inventory: it never refuses */
	(void)table;
	/* a blackhole counts toward the set's size as well */
	if (g->capabilities && (conf == 1 || conf == 3) && g->ecmp < 2)
		r |= STATIC_PUB_R_ECMP;
	if (g->capabilities && conf == 2 && !g->mpls)
		r |= STATIC_PUB_R_MPLS;
	if (conf == 3)
		r |= STATIC_PUB_R_BLACKHOLE;
	return r;
}

/* A member's unicast tracking for its BFD source, per SAFI of its route and source kind. */
static void source_tracking_cases(void)
{
	static const safi_t safis[] = { SAFI_UNICAST, SAFI_MULTICAST };
	unsigned int cases = 0;

	group_ok = true;
	for (size_t i = 0; i < array_size(safis); i++)
		for (int a = 0; a < 2; a++) {
			bool want = safis[i] != SAFI_UNICAST && a;

			cases++;
			if (static_pub_tracks_source(safis[i], a) != want)
				fail("source tracking, SAFI %d, automatic source %d: %d", safis[i],
				     a, !want);
		}
	printf("source tracking: %u cases\n", cases);
	check("source tracking: a multicast route's automatic source tracks in unicast", group_ok);
}

/*
 * One commit under the facts c (bit 0 capabilities, 1 ECMP 2, 2 MPLS, 3
 * the default table known, 4 running not known to be committed), from
 * configuration fc in c_tables[ft] to tc in c_tables[tt]: whether the rule
 * refuses it.
 */
static bool commit_case(unsigned int c, int fc, unsigned int ft, int tc, unsigned int tt)
{
	struct static_pub_global g = {
		.generation = 1,
		.capabilities = c & 1,
		.ecmp = c & 2 ? 2 : 1,
		.mpls = c & 4,
		.default_table_known = c & 8,
		.default_table = 254,
		.vrf_tables = c_others,
		.nvrf_tables = 1,
	};
	bool unknown = c & 16, ok, want;
	struct static_pub_dest dest = { .vrf = "default", .afi = AFI_IP, .safi = SAFI_UNICAST };
	struct static_plan_nh from[6], to[6];
	size_t nfrom = c_config(fc, c_tables[ft], from), nto = c_config(tc, c_tables[tt], to);
	struct static_pub_added added = {};
	uint32_t was, now = c_reasons(tc, c_tables[tt], &g);

	was = ft == tt ? c_reasons(fc, c_tables[ft], &g) : 0;
	want = unknown || !(now & ~was);
	ok = static_pub_commit_ok(&dest, VRF_DEFAULT, from, nfrom, to, nto, unknown, &g, &added);
	if (ok != want)
		fail("commit %x from %d in %u to %d in %u: ok %d, the rule %d", c, fc,
		     c_tables[ft], tc, c_tables[tt], ok, want);
	else if (!ok && (added.table != c_tables[tt] || added.key.distance != 1 ||
			 added.reasons != (now & ~was)))
		fail("commit %x from %d in %u to %d in %u: added %u/%u %x, the rule %u/1 %x", c,
		     fc, c_tables[ft], tc, c_tables[tt], added.table, added.key.distance,
		     added.reasons, c_tables[tt], now & ~was);
	return !want;
}

static void commit_cases(void)
{
	unsigned long cases = 0, refused = 0;
	char name[160];

	group_ok = true;
	/* from: none, or a configuration in a table; to: a configuration in a table */
	for (unsigned int c = 0; c < 32; c++)
		for (unsigned int f = 0; f < 1 + C_CONFS * 4; f++)
			for (unsigned int t = 0; t < C_CONFS * 4; t++) {
				cases++;
				refused += commit_case(c, f ? (int)(f - 1) / 4 : -1,
						       f ? (f - 1) % 4 : 0, t / 4, t % 4);
			}
	snprintfrr(name, sizeof(name), "commit: %lu commits, %lu refused as the rule", cases,
		   refused);
	check(name, group_ok);
}

/*
 * Owner changes of a table: two destinations at one route node of zebra,
 * D (the default VRF's route in the explicit table 100) and V (the route
 * of VRF blue in its own table), each one blackhole at one distance and
 * metric, so zebra keeps them as one route where their tables are one.
 * blue is down, up on table 200 or up on table 100 (it takes D's table,
 * and D is inactive), D is configured or not.
 *
 * Every pair of a state before and after: the state before flushed into a
 * model zebra that keeps routes as zebra does (table, route node, distance
 * and metric), the world moved (blue going down drops the routes sent to
 * its own table, coming up takes the routes in its table), then the state
 * after flushed with the two destinations in either order and the k-th
 * send failing (each k, and none), then flushed again with every send
 * succeeding. After each flush without a failure: zebra holds exactly the
 * images of the projection, each from its destination, nothing is owed.
 *
 * Then a withdrawal that hits another destination's submitted route: blue
 * takes table 100 and its image is sent while D is left out of the flush,
 * then both are flushed: D's withdrawal removes blue's route, which must
 * be sent again in the same flush.
 */
#define G_D	      0
#define G_V	      1
#define G_BLUE_DOWN   0
#define G_BLUE_OTHER  1
#define G_BLUE_TAKES  2
#define G_BLUE_STATES 3

struct g_route {
	bool used;
	uint32_t table;
	int owner;
	bool explicit;
};

struct g_state {
	int blue;
	vrf_id_t blue_id;
	bool d_conf;
	struct static_plan_nh nhs[2][1];
	size_t n[2];
	struct static_pub_path_rec recs[2][2];
	size_t nrecs[2];
	struct static_pub_dest_rec rec[2];
	/* zebra's routes: one per table */
	struct g_route z[2];
	int fail_at;
	int count;
	const char *what;
};

static struct static_pub_dest g_dests[2] = {
	{ .vrf = "default", .table = 100, .afi = AFI_IP, .safi = SAFI_UNICAST },
	{ .vrf = "blue", .afi = AFI_IP, .safi = SAFI_UNICAST },
};

static uint32_t g_blue_table(int blue)
{
	return blue == G_BLUE_TAKES ? 100 : blue == G_BLUE_OTHER ? 200 : 0;
}

static struct g_route *g_at(struct g_state *st, uint32_t table)
{
	return table == 100 ? &st->z[0] : table == 200 ? &st->z[1] : NULL;
}

static enum static_pub_result g_send(const struct static_pub_dest *dest,
				     const struct static_pub_send *s, void *arg)
{
	struct g_state *st = arg;
	int owner = dest == &g_dests[G_D] ? G_D : G_V;
	uint32_t table = 0;
	struct g_route *z;

	if (st->count++ == st->fail_at)
		return STATIC_PUB_FAILED;
	if (s->place.vrf_id == VRF_DEFAULT)
		table = s->place.table;
	else if (st->blue != G_BLUE_DOWN && s->place.vrf_id == st->blue_id)
		table = s->place.table ? s->place.table : g_blue_table(st->blue);
	z = g_at(st, table);
	if (!z)
		return STATIC_PUB_SENT;
	if (s->kind == STATIC_PUB_SEND_IMAGE)
		*z = (struct g_route){ true, table, owner, s->place.table != 0 };
	else
		z->used = false;
	return STATIC_PUB_SENT;
}

/* The configuration of st into its destinations through phase A. */
static void g_configure(struct g_state *st)
{
	for (int i = 0; i < 2; i++) {
		struct static_plan_nh want;
		struct static_plan_op ops[2];
		size_t nwant = i == G_V || st->d_conf;

		memset(&want, 0, sizeof(want));
		strlcpy(want.vrf, i == G_D ? "default" : "blue", sizeof(want.vrf));
		want.table = g_dests[i].table;
		want.distance = 1;
		want.kind = STATIC_PLAN_BLACKHOLE;
		static_pub_phase_a(st->nhs[i], st->n[i], &want, nwant, g_dests[i].table, ops,
				   st->recs[i], &st->nrecs[i], &st->rec[i], 1);
		if (nwant)
			st->nhs[i][0] = want;
		st->n[i] = nwant;
	}
}

/* The flush of the destinations of order[0..n) (G_D, G_V) in that order. */
static bool g_flush(struct g_state *st, const int *order, size_t n)
{
	struct static_pub_facts facts[2] = {};
	uint32_t reasons[2][2], tables[1] = { g_blue_table(st->blue) };
	struct static_pub_image images[2][2];
	struct static_pub_hop hops[2][1];
	struct static_pub_send sends[2][6];
	struct static_pub_input ins[2];
	struct static_pub_projection works[2];
	struct static_pub_global g = {
		.generation = 1,
		.capabilities = true,
		.ecmp = 4,
		.default_table_known = true,
		.default_table = 254,
		.vrf_tables = tables,
		.nvrf_tables = st->blue != G_BLUE_DOWN,
	};
	struct static_pub_io io = { .send = g_send, .arg = st };

	for (size_t k = 0; k < n; k++) {
		int i = order[k];
		bool v = i == G_V, up = st->blue != G_BLUE_DOWN;

		facts[i].vrf_id = v ? (up ? st->blue_id : VRF_UNKNOWN) : VRF_DEFAULT;
		ins[k] = (struct static_pub_input){
			.dest = &g_dests[i],
			.vrf_id = facts[i].vrf_id,
			.vrf_table = v ? g_blue_table(st->blue) : 254,
			.nhs = st->nhs[i],
			.facts = &facts[i],
			.n = st->n[i],
			.recs = st->recs[i],
			.nrecs = st->nrecs[i],
			.rec = &st->rec[i],
		};
		works[k] = (struct static_pub_projection){ reasons[i], images[i], hops[i],
							   sends[i], 0 };
	}
	st->count = 0;
	return static_pub_flush_group(ins, n, &g, works, &io);
}

/* blue moves to the state blue: down drops the routes sent to its own table. */
static void g_move(struct g_state *st, int blue)
{
	if (st->blue == blue)
		return;
	if (st->blue != G_BLUE_DOWN) {
		struct g_route *z = g_at(st, g_blue_table(st->blue));

		if (z->used && !z->explicit)
			z->used = false;
	}
	st->blue = blue;
	if (blue != G_BLUE_DOWN)
		st->blue_id++;
}

/* Whether zebra holds exactly the projection and nothing is owed. */
static bool g_settled(struct g_state *st)
{
	bool d_active = st->d_conf && st->blue != G_BLUE_TAKES;
	bool v_active = st->blue != G_BLUE_DOWN;
	uint32_t vt = g_blue_table(st->blue);
	struct g_route want[2] = {};

	if (d_active)
		want[0] = (struct g_route){ true, 100, G_D, true };
	if (v_active)
		*(vt == 100 ? &want[0] : &want[1]) = (struct g_route){ true, vt, G_V, false };
	for (int t = 0; t < 2; t++)
		if (want[t].used != st->z[t].used ||
		    (want[t].used && want[t].owner != st->z[t].owner))
			return false;
	return !static_pub_owes(st->recs[G_D], st->nrecs[G_D], &st->rec[G_D], 1) &&
	       !static_pub_owes(st->recs[G_V], st->nrecs[G_V], &st->rec[G_V], 1);
}

static void g_free(struct g_state *st)
{
	for (int i = 0; i < 2; i++) {
		for (size_t r = 0; r < st->nrecs[i]; r++)
			static_pub_path_fini(&st->recs[i][r]);
		static_pub_dest_fini(&st->rec[i]);
	}
}

static const char *const g_blue_names[G_BLUE_STATES] = { "blue down", "blue on 200",
							 "blue on 100" };

static const int g_orders[2][2] = { { G_D, G_V }, { G_V, G_D } };

/* One owner change: blue b0 and D d0 before, b1 and d1 after, in order o, send k failing. */
static void g_case(int b0, int d0, int b1, int d1, int o, int k)
{
	struct g_state st = {
		.fail_at = -1, .blue = b0, .blue_id = b0 != G_BLUE_DOWN, .d_conf = d0
	};
	bool send_failed;

	g_configure(&st);
	g_flush(&st, g_orders[0], 2);
	if (!g_settled(&st))
		fail("group %s, D %d: the start is not settled", g_blue_names[b0], d0);
	g_move(&st, b1);
	st.d_conf = d1;
	g_configure(&st);
	st.fail_at = k;
	send_failed = g_flush(&st, g_orders[o], 2);
	if (!send_failed && !g_settled(&st))
		fail("group %s, D %d to %s, D %d, %s first, send %d fails: zebra or the records differ from the projection",
		     g_blue_names[b0], d0, g_blue_names[b1], d1, o ? "blue" : "D", k);
	st.fail_at = -1;
	g_flush(&st, g_orders[o], 2);
	if (!g_settled(&st))
		fail("group %s, D %d to %s, D %d, %s first, send %d fails: not settled after the retry",
		     g_blue_names[b0], d0, g_blue_names[b1], d1, o ? "blue" : "D", k);
	g_free(&st);
}

static void group_cases(void)
{
	unsigned long cases = 0;
	char name[160];

	group_ok = true;
	/* blue and D before, blue and D after, the order, the failing send (-1 to 3) */
	for (int c = 0; c < G_BLUE_STATES * 2 * G_BLUE_STATES * 2 * 2 * 5; c++, cases++) {
		int v = c, k = v % 5 - 1, o, d1, b1, d0;

		v /= 5;
		o = v % 2;
		v /= 2;
		d1 = v % 2;
		v /= 2;
		b1 = v % G_BLUE_STATES;
		v /= G_BLUE_STATES;
		d0 = v % 2;
		v /= 2;
		g_case(v, d0, b1, d1, o, k);
	}
	snprintfrr(name, sizeof(name),
		   "group: %lu owner changes of a table, both orders, each send failing", cases);
	check(name, group_ok);

	group_ok = true;
	for (int o = 0; o < 2; o++) {
		struct g_state st = { .fail_at = -1, .blue = G_BLUE_DOWN, .d_conf = true };
		static const int blue_alone[1] = { G_V };

		g_configure(&st);
		g_flush(&st, g_orders[0], 2);
		g_move(&st, G_BLUE_TAKES);
		g_flush(&st, blue_alone, 1);
		g_flush(&st, g_orders[o], 2);
		if (!g_settled(&st))
			fail("group: D's withdrawal after blue's image, %s first: zebra or the records differ from the projection",
			     o ? "blue" : "D");
		g_free(&st);
	}
	check("group: a withdrawal that removes another destination's route has it sent again",
	      group_ok);
}

/*
 * E3: sequences of up to five events through a model staticd, made of the
 * real collection, phase A, the flush (phase B and transition C) and the
 * retry timer, against a model zebra. Three configurations: A (a gateway
 * with BFD and an interface in one path, a route of kernel table 100, an
 * interface route in the l3vpn T1 of VRF t1 and one of the table route's
 * prefix with its distance and metric), B (the gateway moved to distance
 * 20 with a label, T1's route leaking to the gateway in the default VRF,
 * the table route gone, T1's route of its prefix a blackhole) and C (the
 * gateway gone, a blackhole at distance 30, the table route through the
 * interface, T1's route of its prefix gone). The start: connected,
 * capabilities (ECMP 2, MPLS) and the VRF inventory known, the gateway
 * answered, its session up, eth0 up, t1 up on table 1001, A committed.
 *
 * The events: a commit of A, B or C; the gateway's answer with next hops
 * or without; its BFD session down, up, or its identity changed; eth0 down
 * or up; t1 disabled, enabled on table 1001 or on table 100 (a new VRF id),
 * staticd requesting the VRF's destinations and then the explicit tables
 * under one hold as lib's enable hook and its VRF_ADD handler do; the
 * capabilities as at the start or different (ECMP 1, no MPLS), each
 * followed by the VRF inventory; a disconnect; a connect; sends failing,
 * buffered or sent from then on; the retry timer firing. Requests are
 * flushed in their order, each with the destinations of its route node.
 *
 * The model zebra keeps a route as zebra does: per table id, route node
 * and distance and metric, whatever VRF or destination sent it. A VRF
 * coming up on a table takes the routes in it, a VRF going down drops the
 * routes sent to its own table, a delete or an image for a VRF zebra does
 * not know is dropped, and a disconnect drops every route of the client.
 *
 * After every event: no image sent mixes a blackhole with forwarding next
 * hops, exceeds the ECMP limit or is empty; a destination with an image
 * in zebra before a flush and in the projection after never has none in
 * zebra while its sends succeed; every destination where zebra differs
 * from the projection owes; while connected, owing arms the retry timer;
 * where nothing is owed the records (local submission), zebra's routes
 * (acceptance) and zebra's selected route per destination (selection)
 * each equal the projection. The recovery appended to every sequence
 * (sends succeed, connect, capabilities, the timer firing where armed)
 * leaves nothing owed and the three equal to the projection. The
 * projection is phase B's on records without images (E2 checks it against
 * an oracle).
 */
/* clang-format off */
static const struct cat_tree e3_trees[] = {
	{ "A", { DFLT(R("10.0.0.0/8", GW("192.0.2.1", ", \"distance\": 10, \"bfd\": {}"),
		      { "interface", "\"name\": \"eth0\", \"distance\": 10", NULL }),
		    RT(100, "10.1.0.0/16", GW("192.0.2.1", ""))),
		 { "T1", "t1", { R("10.2.0.0/16", IFC("eth1")), R("10.1.0.0/16", IFC("eth1")) } } } },
	{ "B", { DFLT(R("10.0.0.0/8", GW("192.0.2.1", ", \"distance\": 20, \"bfd\": {}, \"label\": [16001]"),
		      { "interface", "\"name\": \"eth0\", \"distance\": 10", NULL })),
		 { "T1", "t1", { R("10.2.0.0/16", GWL("192.0.2.1", "default")), R("10.1.0.0/16", BH("")) } } } },
	{ "C", { DFLT(R("10.0.0.0/8", { "interface", "\"name\": \"eth0\", \"distance\": 10", NULL },
		      BH("\"distance\": 30")),
		    RT(100, "10.1.0.0/16", IFC("eth0"))),
		 { "T1", "t1", { R("10.2.0.0/16", IFC("eth1")) } } } },
};
/* clang-format on */

#define E3_TREES   3
#define E3_EMPTY   E3_TREES
#define E3_DESTS   5
#define E3_NH	   4
#define E3_RECS	   8
#define E3_ZEBRA   32
#define E3_HOPS	   4
#define E3_DEPTH   5
#define T1_TABLE   1001
#define TAKEN	   100
#define MAIN_TABLE 254

enum e3_event {
	EV_COMMIT_A,
	EV_COMMIT_B,
	EV_COMMIT_C,
	EV_NHT_ROUTES,
	EV_NHT_ZERO,
	EV_BFD_DOWN,
	EV_BFD_UP,
	EV_BFD_IDENTITY,
	EV_IF_DOWN,
	EV_IF_UP,
	EV_VRF_DOWN,
	EV_VRF_UP,
	EV_VRF_TAKE,
	EV_CAPS_SAME,
	EV_CAPS_OTHER,
	EV_DISCONNECT,
	EV_CONNECT,
	EV_SEND_FAIL,
	EV_SEND_BUFFER,
	EV_SEND_OK,
	EV_RETRY,
	N_EVENTS,
};

/* the configurations collected once (the last one empty), the destinations of all */
static struct static_pub_conf e3_confs[E3_TREES + 1];
static struct static_pub_dest e3_keys[E3_DESTS];
/* the route node of each destination in zebra: its AFI, SAFI, prefix and source */
static size_t e3_node[E3_DESTS];
static size_t e3_ndests;

/* The facts zebra, bfdd and the kernel give, and the sends' fate. */
struct world {
	uint32_t gen;
	bool connected;
	bool caps;
	uint32_t ecmp;
	bool mpls;
	bool default_table;
	bool t1_up;
	vrf_id_t t1_id;
	/* the table of t1 and whether staticd was told it */
	uint32_t t1_tableid;
	bool t1_table;
	enum static_pub_nht nht;
	uint32_t nht_gen;
	uint32_t nht_answer;
	bool bfd_up;
	bool eth0_up;
	enum static_pub_result mode;
	struct static_pub_retry retry;
	bool timer;
	int conf;
	/* the stamp of the last request */
	unsigned int requests;
};

struct e3_dest {
	struct static_plan_nh nhs[E3_NH];
	size_t n;
	struct static_pub_path_rec recs[E3_RECS];
	size_t nrecs;
	struct static_pub_dest_rec rec;
	/* the stamp of its request, 0 for none */
	unsigned int requested;
};

/*
 * A route zebra holds: its table, route node and key, which are its
 * identity, the destination whose image it is, whether that image named
 * the table explicitly, its tag and hops.
 */
struct zroute {
	bool used;
	uint32_t table;
	size_t node;
	struct static_pub_key key;
	size_t dest;
	bool explicit;
	uint32_t tag;
	uint32_t nhops;
	struct static_pub_hop hops[E3_HOPS];
};

struct e3_state {
	struct world w;
	struct e3_dest d[E3_DESTS];
	struct zroute z[E3_ZEBRA];
};

/* the context of the current flush for the model zebra's checks */
struct e3_flush {
	struct e3_state *st;
	/* per destination: a route in zebra before and in the projection after */
	bool promise[E3_DESTS];
	const char *seq;
};

static unsigned long e3_sends, e3_failed_sends;

static const char *const ev_names[N_EVENTS] = {
	"commit A",	"commit B",	"commit C",   "NHT answer", "NHT zero", "BFD down",
	"BFD up",	"BFD identity", "eth0 down",  "eth0 up",    "t1 down",	"t1 up",
	"t1 up on 100", "caps same",	"caps other", "disconnect", "connect",	"sends fail",
	"sends buffer", "sends ok",	"retry",
};

/* The table zebra resolves a place to, 0 where zebra knows no such VRF. */
static uint32_t z_table(const struct world *w, const struct static_pub_place *place)
{
	bool t1 = w->t1_up && place->vrf_id == w->t1_id;

	if (place->vrf_id != VRF_DEFAULT && !t1)
		return 0;
	if (place->table)
		return place->table;
	return t1 ? w->t1_tableid : MAIN_TABLE;
}

/* zebra's route at a table, route node and key, whichever destination sent it. */
static struct zroute *z_find(struct e3_state *st, uint32_t table, size_t node,
			     const struct static_pub_key *key)
{
	for (size_t i = 0; i < E3_ZEBRA; i++)
		if (st->z[i].used && st->z[i].table == table && st->z[i].node == node &&
		    !static_pub_key_cmp(&st->z[i].key, key))
			return &st->z[i];
	return NULL;
}

static size_t z_count(const struct e3_state *st, size_t dest)
{
	size_t n = 0;

	for (size_t i = 0; i < E3_ZEBRA; i++)
		n += st->z[i].used && st->z[i].dest == dest;
	return n;
}

static enum static_pub_result e3_send(const struct static_pub_dest *dest,
				      const struct static_pub_send *s, void *arg)
{
	struct e3_flush *f = arg;
	struct e3_state *st = f->st;
	size_t d = dest - e3_keys;
	uint32_t table;
	struct zroute *zr;

	e3_sends++;
	if (!st->w.connected || st->w.mode == STATIC_PUB_FAILED) {
		e3_failed_sends++;
		return STATIC_PUB_FAILED;
	}
	table = z_table(&st->w, &s->place);
	if (s->kind == STATIC_PUB_SEND_IMAGE) {
		const struct static_pub_image *im = s->image;
		bool bh = false, fwd = false;

		for (uint32_t i = 0; i < im->nhops; i++) {
			bh = bh || im->hops[i].kind == STATIC_PLAN_BLACKHOLE;
			fwd = fwd || im->hops[i].kind != STATIC_PLAN_BLACKHOLE;
		}
		if (!im->nhops || im->nhops > st->w.ecmp || im->nhops > E3_HOPS || (bh && fwd))
			fail("e3 %s: an image of %u hops, blackhole %d, forwarding %d", f->seq,
			     im->nhops, bh, fwd);
		if (table && im->nhops <= E3_HOPS) {
			/* it replaces whatever zebra holds there */
			zr = z_find(st, table, e3_node[d], &s->key);
			for (size_t i = 0; !zr && i < E3_ZEBRA; i++)
				if (!st->z[i].used)
					zr = &st->z[i];
			assert(zr);
			*zr = (struct zroute){
				.used = true,
				.table = table,
				.node = e3_node[d],
				.key = s->key,
				.dest = d,
				.explicit = s->place.table != 0,
				.tag = im->tag,
				.nhops = im->nhops,
			};
			memcpy(zr->hops, im->hops, im->nhops * sizeof(im->hops[0]));
		}
	} else if (table) {
		/* a delete names no next hop: whatever zebra holds there goes */
		zr = z_find(st, table, e3_node[d], &s->key);
		if (zr)
			zr->used = false;
	}
	for (size_t i = 0; i < e3_ndests; i++)
		if (f->promise[i] && !z_count(st, i))
			fail("e3 %s: destination %zu has no route in zebra during the sends",
			     f->seq, i);
	return st->w.mode;
}

/* The facts of the next hop nh in the world w. */
static void e3_facts(const struct world *w, const struct static_plan_nh *nh,
		     struct static_pub_facts *f)
{
	bool t1 = !strcmp(nh->vrf, "t1");

	memset(f, 0, sizeof(*f));
	f->vrf_id = !t1 ? VRF_DEFAULT : w->t1_up ? w->t1_id : VRF_UNKNOWN;
	f->ifindex = IFINDEX_INTERNAL;
	if (nh->kind == STATIC_PLAN_INTERFACE && !strcmp(nh->ifname, "eth0") && w->eth0_up)
		f->ifindex = 2;
	if (nh->kind == STATIC_PLAN_INTERFACE && !strcmp(nh->ifname, "eth1") && t1 && w->t1_up)
		f->ifindex = 3;
	if (nh->kind == STATIC_PLAN_GATEWAY && !t1) {
		f->nht = w->nht;
		f->nht_generation = w->nht_gen;
		f->nht_answer = w->nht_answer;
	}
	f->gate_closed = nh->bfd.on && !w->bfd_up;
}

static void e3_global(const struct world *w, struct static_pub_global *g, uint32_t *tables)
{
	*g = (struct static_pub_global){
		.generation = w->gen,
		.capabilities = w->caps,
		.ecmp = w->ecmp,
		.mpls = w->mpls,
		.default_table_known = w->default_table,
		.default_table = MAIN_TABLE,
		.vrf_tables = tables,
		.nvrf_tables = w->t1_table && w->t1_up,
	};
	tables[0] = w->t1_tableid;
}

/* The VRF id of a destination in the world w. */
static vrf_id_t e3_vrf(const struct world *w, size_t dest)
{
	if (!strcmp(e3_keys[dest].vrf, "default"))
		return VRF_DEFAULT;
	return w->t1_up ? w->t1_id : VRF_UNKNOWN;
}

/* Phase B's arrays for one destination. */
struct e3_work {
	struct static_pub_facts facts[E3_NH];
	uint32_t reasons[E3_RECS];
	struct static_pub_image images[E3_RECS];
	struct static_pub_hop hops[E3_NH];
	struct static_pub_send sends[2 * E3_RECS + E3_ZEBRA];
	struct static_pub_projection proj;
	struct static_pub_input in;
	struct static_pub_global g;
	uint32_t tables[1];
};

static void e3_input(struct e3_state *st, size_t i, struct e3_dest *d, struct e3_work *wk)
{
	bool dflt = !strcmp(e3_keys[i].vrf, "default");

	for (size_t j = 0; j < d->n; j++)
		e3_facts(&st->w, &d->nhs[j], &wk->facts[j]);
	e3_global(&st->w, &wk->g, wk->tables);
	wk->in = (struct static_pub_input){
		.dest = &e3_keys[i],
		.vrf_id = e3_vrf(&st->w, i),
		.vrf_table = dflt ? (st->w.default_table ? MAIN_TABLE : 0)
				  : (st->w.t1_up && st->w.t1_table ? st->w.t1_tableid : 0),
		.nhs = d->nhs,
		.facts = wk->facts,
		.n = d->n,
		.recs = d->recs,
		.nrecs = d->nrecs,
		.rec = &d->rec,
	};
	wk->proj = (struct static_pub_projection){ wk->reasons, wk->images, wk->hops, wk->sends,
						   0 };
}

/* A request of destination i, flushed in the order of the requests. */
static void e3_request(struct e3_state *st, size_t i)
{
	if (!st->d[i].requested)
		st->d[i].requested = ++st->w.requests;
}

/*
 * The hold released: the first request flushed with every destination of
 * its route node, until none is left, then the retry timer updated.
 */
static void e3_release(struct e3_state *st, const char *seq)
{
	bool send_failed = false, owed = false;

	for (;;) {
		struct e3_flush f = { .st = st, .seq = seq };
		struct static_pub_io io = { .send = e3_send, .arg = &f };
		struct static_pub_input ins[E3_DESTS];
		struct static_pub_projection works[E3_DESTS];
		struct e3_work wk[E3_DESTS];
		size_t group[E3_DESTS], first = e3_ndests, n = 0;

		for (size_t i = 0; i < e3_ndests; i++)
			if (st->d[i].requested &&
			    (first == e3_ndests || st->d[i].requested < st->d[first].requested))
				first = i;
		if (first == e3_ndests)
			break;
		group[n++] = first;
		for (size_t i = 0; i < e3_ndests; i++)
			if (i != first && e3_node[i] == e3_node[first])
				group[n++] = i;
		for (size_t k = 0; k < n; k++) {
			size_t i = group[k];
			struct e3_dest *d = &st->d[i], fresh = {};
			struct e3_work proj;

			d->requested = 0;
			/* the promise: a route in zebra before and in the projection after */
			memcpy(fresh.nhs, d->nhs, sizeof(d->nhs));
			fresh.n = d->n;
			for (size_t r = 0; r < d->nrecs; r++)
				static_pub_path_init(&fresh.recs[r], d->recs[r].key);
			fresh.nrecs = d->nrecs;
			e3_input(st, i, &fresh, &proj);
			static_pub_phase_b(&proj.in, &proj.g, &proj.proj);
			for (size_t r = 0; r < d->nrecs; r++)
				f.promise[i] = f.promise[i] || proj.images[r].nhops;
			f.promise[i] = f.promise[i] && z_count(st, i) &&
				       st->w.mode != STATIC_PUB_FAILED && st->w.connected;
			e3_input(st, i, d, &wk[k]);
			ins[k] = wk[k].in;
			works[k] = wk[k].proj;
		}
		send_failed = static_pub_flush_group(ins, n, &wk[0].g, works, &io) || send_failed;
	}
	for (size_t i = 0; i < e3_ndests; i++)
		owed = owed ||
		       static_pub_owes(st->d[i].recs, st->d[i].nrecs, &st->d[i].rec, st->w.gen);
	switch (static_pub_retry_update(&st->w.retry, send_failed, owed)) {
	case STATIC_PUB_RETRY_ARM:
		st->w.timer = true;
		break;
	case STATIC_PUB_RETRY_STOP:
		st->w.timer = false;
		break;
	case STATIC_PUB_RETRY_KEEP:
		break;
	}
}

/* Request every destination with a next hop for which match holds. */
static void e3_request_if(struct e3_state *st, bool (*match)(const struct static_plan_nh *nh))
{
	for (size_t i = 0; i < e3_ndests; i++)
		for (size_t j = 0; j < st->d[i].n; j++)
			if (match(&st->d[i].nhs[j]))
				e3_request(st, i);
}

static void e3_request_all(struct e3_state *st)
{
	for (size_t i = 0; i < e3_ndests; i++)
		e3_request(st, i);
}

static bool in_t1(const struct static_plan_nh *nh);

/* Request the destinations of the VRF t1, then those of explicit tables. */
static void e3_request_vrf(struct e3_state *st)
{
	for (size_t i = 0; i < e3_ndests; i++)
		if (!strcmp(e3_keys[i].vrf, "t1"))
			e3_request(st, i);
	e3_request_if(st, in_t1);
	for (size_t i = 0; i < e3_ndests; i++)
		if (e3_keys[i].table)
			e3_request(st, i);
}

static bool is_gateway(const struct static_plan_nh *nh)
{
	return nh->kind == STATIC_PLAN_GATEWAY;
}

static bool is_monitored(const struct static_plan_nh *nh)
{
	return nh->bfd.on;
}

static bool is_eth0(const struct static_plan_nh *nh)
{
	return !strcmp(nh->ifname, "eth0");
}

static bool in_t1(const struct static_plan_nh *nh)
{
	return !strcmp(nh->vrf, "t1");
}

/* A commit of the configuration to: phase A of every touched destination, each requested. */
static void e3_commit(struct e3_state *st, int to)
{
	struct static_pub_dest touched[2 * E3_DESTS];
	size_t n = static_pub_touched(&e3_confs[st->w.conf], &e3_confs[to], touched);

	for (size_t t = 0; t < n; t++) {
		const struct static_pub_conf_dest *cd = static_pub_conf_find(&e3_confs[to],
									     &touched[t]);
		struct static_plan_op ops[2 * E3_NH];
		size_t i = 0, nwant = cd ? cd->count : 0;
		struct e3_dest *d;

		while (static_pub_dest_cmp(&e3_keys[i], &touched[t]))
			i++;
		d = &st->d[i];
		assert(nwant <= E3_NH);
		static_pub_phase_a(d->nhs, d->n, cd ? &e3_confs[to].nhs[cd->first] : NULL, nwant,
				   touched[t].table, ops, d->recs, &d->nrecs, &d->rec, st->w.gen);
		if (nwant)
			memcpy(d->nhs, &e3_confs[to].nhs[cd->first], nwant * sizeof(d->nhs[0]));
		d->n = nwant;
		e3_request(st, i);
	}
	st->w.conf = to;
}

/* What zebra tells after its capabilities: the VRF inventory. */
static void e3_capabilities(struct e3_state *st, bool same, const char *seq)
{
	if (!st->w.connected)
		return;
	st->w.caps = true;
	st->w.ecmp = same ? 2 : 1;
	st->w.mpls = same;
	e3_request_all(st);
	e3_release(st, seq);
	st->w.default_table = true;
	st->w.t1_table = st->w.t1_table || st->w.t1_up;
	e3_request_all(st);
}

/*
 * The event ev in st. False where it changes nothing at all: a message
 * zebra cannot send (an answer, a VRF change while disconnected), a
 * connect while connected, a disconnect while disconnected, the sends'
 * fate set to what it is, the timer firing while it is off.
 */
static bool e3_event(struct e3_state *st, enum e3_event ev, const char *seq)
{
	struct world *w = &st->w;

	switch (ev) {
	case EV_COMMIT_A:
	case EV_COMMIT_B:
	case EV_COMMIT_C:
		e3_commit(st, ev - EV_COMMIT_A);
		break;
	case EV_NHT_ROUTES:
	case EV_NHT_ZERO:
		if (!w->connected)
			return false;
		w->nht = ev == EV_NHT_ROUTES ? STATIC_PUB_NHT_ROUTES : STATIC_PUB_NHT_ZERO;
		w->nht_gen = w->gen;
		w->nht_answer++;
		e3_request_if(st, is_gateway);
		break;
	case EV_BFD_DOWN:
	case EV_BFD_UP:
	case EV_BFD_IDENTITY:
		w->bfd_up = ev == EV_BFD_UP;
		e3_request_if(st, is_monitored);
		break;
	case EV_IF_DOWN:
	case EV_IF_UP:
		w->eth0_up = ev == EV_IF_UP;
		e3_request_if(st, is_eth0);
		break;
	case EV_VRF_DOWN:
		if (!w->connected || !w->t1_up)
			return false;
		w->t1_up = false;
		/* zebra drops the routes sent to the VRF's own table, keeps the table's others */
		for (size_t i = 0; i < E3_ZEBRA; i++)
			if (st->z[i].table == w->t1_tableid && !st->z[i].explicit)
				st->z[i].used = false;
		e3_request_vrf(st);
		break;
	case EV_VRF_UP:
	case EV_VRF_TAKE:
		if (!w->connected || w->t1_up)
			return false;
		/* zebra's routes in the table become the VRF's */
		w->t1_up = true;
		w->t1_id++;
		w->t1_tableid = ev == EV_VRF_TAKE ? TAKEN : T1_TABLE;
		w->t1_table = true;
		e3_request_vrf(st);
		break;
	case EV_CAPS_SAME:
	case EV_CAPS_OTHER:
		e3_capabilities(st, ev == EV_CAPS_SAME, seq);
		break;
	case EV_DISCONNECT:
		if (!w->connected)
			return false;
		w->connected = false;
		w->gen++;
		w->caps = false;
		w->default_table = false;
		static_pub_retry_reset(&w->retry);
		w->timer = false;
		/* zebra drops the routes of the client */
		memset(st->z, 0, sizeof(st->z));
		return true;
	case EV_CONNECT:
		if (w->connected)
			return false;
		w->connected = true;
		e3_request_all(st);
		break;
	case EV_SEND_FAIL:
		if (w->mode == STATIC_PUB_FAILED)
			return false;
		w->mode = STATIC_PUB_FAILED;
		return true;
	case EV_SEND_BUFFER:
		if (w->mode == STATIC_PUB_BUFFERED)
			return false;
		w->mode = STATIC_PUB_BUFFERED;
		return true;
	case EV_SEND_OK:
		if (w->mode == STATIC_PUB_SENT)
			return false;
		w->mode = STATIC_PUB_SENT;
		return true;
	case EV_RETRY:
		if (!w->timer)
			return false;
		static_pub_retry_fired(&w->retry);
		w->timer = false;
		for (size_t i = 0; i < e3_ndests; i++)
			if (static_pub_owes(st->d[i].recs, st->d[i].nrecs, &st->d[i].rec, w->gen))
				e3_request(st, i);
		break;
	case N_EVENTS:
		return false;
	}
	e3_release(st, seq);
	return true;
}

static void e3_copy(struct e3_state *to, const struct e3_state *from)
{
	*to = *from;
	for (size_t i = 0; i < e3_ndests; i++) {
		struct e3_dest *d = &to->d[i];

		for (size_t r = 0; r < d->nrecs; r++)
			if (d->recs[r].has_last)
				static_pub_image_copy(&d->recs[r].last, &from->d[i].recs[r].last);
		d->rec = (struct static_pub_dest_rec){};
		for (size_t o = 0; o < from->d[i].rec.norphans; o++) {
			const struct static_pub_orphan *orph = &from->d[i].rec.orphans[o];
			struct static_pub_path_rec gone;

			static_pub_path_init(&gone, orph->key);
			gone.has_last = true;
			gone.last_generation = orph->generation;
			gone.last.place = orph->place;
			gone.last.key = orph->key;
			static_pub_path_leave(&d->rec, &gone, orph->generation);
		}
	}
}

static void e3_free(struct e3_state *st)
{
	for (size_t i = 0; i < e3_ndests; i++) {
		for (size_t r = 0; r < st->d[i].nrecs; r++)
			static_pub_path_fini(&st->d[i].recs[r]);
		static_pub_dest_fini(&st->d[i].rec);
	}
}

static bool zroute_is(const struct zroute *z, const struct static_pub_image *im)
{
	if (z->tag != im->tag || z->nhops != im->nhops)
		return false;
	for (uint32_t h = 0; h < im->nhops; h++)
		if (static_pub_hop_cmp(&z->hops[h], &im->hops[h]))
			return false;
	return true;
}

static unsigned long e3_settled, e3_owing;

/*
 * The invariants of a state. full: nothing may be owed (after the
 * recovery).
 */
static void e3_check(struct e3_state *st, const char *seq, bool full)
{
	bool owed_any = false;

	for (size_t i = 0; i < e3_ndests; i++) {
		struct e3_dest *d = &st->d[i], fresh = {};
		struct e3_work proj;
		bool owes = static_pub_owes(d->recs, d->nrecs, &d->rec, st->w.gen);
		bool zebra_ok = true, local_ok = true;
		const struct static_pub_image *best = NULL;
		const struct zroute *zbest = NULL;

		memcpy(fresh.nhs, d->nhs, sizeof(d->nhs));
		fresh.n = d->n;
		for (size_t r = 0; r < d->nrecs; r++)
			static_pub_path_init(&fresh.recs[r], d->recs[r].key);
		fresh.nrecs = d->nrecs;
		e3_input(st, i, &fresh, &proj);
		static_pub_phase_b(&proj.in, &proj.g, &proj.proj);
		owed_any = owed_any || owes;

		/* acceptance: each image in zebra, nothing else there */
		for (size_t r = 0; r < d->nrecs; r++) {
			const struct static_pub_image *im = &proj.images[r];
			struct zroute *z;

			if (!im->nhops)
				continue;
			z = z_find(st, z_table(&st->w, &im->place), e3_node[i], &im->key);
			zebra_ok = zebra_ok && z && z->dest == i && zroute_is(z, im);
			if (!best)
				best = im;
		}
		for (size_t k = 0; k < E3_ZEBRA; k++) {
			bool expected = false;

			if (!st->z[k].used || st->z[k].dest != i)
				continue;
			for (size_t r = 0; r < d->nrecs; r++)
				expected =
					expected ||
					(proj.images[r].nhops &&
					 z_table(&st->w, &proj.images[r].place) == st->z[k].table &&
					 !static_pub_key_cmp(&proj.images[r].key, &st->z[k].key));
			zebra_ok = zebra_ok && expected;
			if (!zbest || static_pub_key_cmp(&st->z[k].key, &zbest->key) < 0)
				zbest = &st->z[k];
		}
		/* local submission: the records' images of this connection, no orphan */
		for (size_t r = 0; r < d->nrecs; r++) {
			const struct static_pub_path_rec *rec = &d->recs[r];
			bool has = rec->has_last && rec->last_generation == st->w.gen;

			local_ok = local_ok && has == !!proj.images[r].nhops &&
				   (!has || static_pub_image_same(&rec->last, &proj.images[r]));
		}
		for (size_t o = 0; o < d->rec.norphans; o++)
			local_ok = local_ok && d->rec.orphans[o].generation != st->w.gen;

		if (!zebra_ok && !owes)
			fail("e3 %s: destination %zu differs in zebra and owes nothing", seq, i);
		if (full && owes)
			fail("e3 %s: destination %zu still owes after the recovery", seq, i);
		if (!owes && st->w.connected) {
			if (!local_ok)
				fail("e3 %s: destination %zu owes nothing, its records differ from the projection",
				     seq, i);
			if ((best == NULL) != (zbest == NULL) ||
			    (best && static_pub_key_cmp(&best->key, &zbest->key)))
				fail("e3 %s: destination %zu: zebra selects another path", seq, i);
		}
		if (!owes && st->w.connected)
			e3_settled++;
		else
			e3_owing++;
	}
	if (owed_any && st->w.connected && !st->w.timer)
		fail("e3 %s: something is owed and the retry timer is off", seq);
}

/*
 * Whether each step of the recovery would change nothing: sends succeed,
 * connected, capabilities known, the timer off.
 */
static bool e3_quiet(const struct e3_state *st)
{
	return st->w.mode != STATIC_PUB_FAILED && st->w.connected && st->w.caps && !st->w.timer;
}

/* The recovery on a copy of st: sends succeed, connect, capabilities, the timer fires. */
static void e3_recover(const struct e3_state *st, const char *seq)
{
	struct e3_state r;

	e3_copy(&r, st);
	e3_event(&r, EV_SEND_OK, seq);
	e3_event(&r, EV_CONNECT, seq);
	if (!r.w.caps)
		e3_event(&r, EV_CAPS_SAME, seq);
	e3_event(&r, EV_RETRY, seq);
	e3_check(&r, seq, true);
	e3_free(&r);
}

static unsigned long e3_seqs, e3_pruned;

/* The number of sequences of up to depth events, the empty one included. */
static unsigned long e3_subtree(int depth)
{
	unsigned long n = 1, level = 1;

	for (int d = 1; d < depth; d++) {
		level *= N_EVENTS;
		n += level;
	}
	return n - 1;
}
static int e3_depth = E3_DEPTH;

static void e3_walk(const struct e3_state *st, int depth, char *seq, size_t len)
{
	for (int ev = 0; ev < N_EVENTS; ev++) {
		struct e3_state next;
		size_t l = len +
			   snprintfrr(seq + len, 256 - len, "%s%s", len ? ", " : "", ev_names[ev]);

		e3_copy(&next, st);
		e3_seqs++;
		if (!e3_event(&next, ev, seq)) {
			/* the state of the parent: its sequences of one event less cover these */
			e3_pruned += e3_subtree(depth);
			e3_free(&next);
			seq[len] = 0;
			continue;
		}
		if (e3_quiet(&next)) {
			e3_check(&next, seq, true);
		} else {
			e3_check(&next, seq, false);
			e3_recover(&next, seq);
		}
		if (depth > 1 && group_ok)
			e3_walk(&next, depth - 1, seq, l);
		e3_free(&next);
		seq[len] = 0;
	}
}

static void e3_cases(void)
{
	struct e3_state start = {};
	char seq[256] = "";
	char name[160];
	size_t n = 0;

	group_ok = true;
	for (int t = 0; t < E3_TREES; t++) {
		struct lyd_node *dnode = tree_of(&e3_trees[t]);

		if (!dnode)
			return;
		static_pub_collect(dnode, &e3_confs[t]);
		lyd_free_all(dnode);
		for (size_t i = 0; i < e3_confs[t].ndests; i++) {
			bool seen = false;

			for (size_t j = 0; j < n; j++)
				seen = seen || !static_pub_dest_cmp(&e3_keys[j],
								    &e3_confs[t].dests[i].dest);
			if (!seen)
				e3_keys[n++] = e3_confs[t].dests[i].dest;
		}
	}
	assert(n <= E3_DESTS);
	e3_ndests = n;
	for (size_t i = 1; i < n; i++)
		for (size_t j = i; j > 0 && static_pub_dest_cmp(&e3_keys[j - 1], &e3_keys[j]) > 0;
		     j--) {
			struct static_pub_dest t = e3_keys[j];

			e3_keys[j] = e3_keys[j - 1];
			e3_keys[j - 1] = t;
		}
	/* a route node: the first destination of its AFI, SAFI, prefix and source */
	for (size_t i = 0; i < n; i++) {
		struct static_pub_dest a = e3_keys[i];

		memset(a.vrf, 0, sizeof(a.vrf));
		a.table = 0;
		for (e3_node[i] = 0; e3_node[i] < i; e3_node[i]++) {
			struct static_pub_dest b = e3_keys[e3_node[i]];

			memset(b.vrf, 0, sizeof(b.vrf));
			b.table = 0;
			if (!static_pub_dest_cmp(&a, &b))
				break;
		}
	}

	/* the start: connected, everything known and up, A committed */
	start.w = (struct world){ .gen = 1,
				  .connected = true,
				  .bfd_up = true,
				  .eth0_up = true,
				  .t1_up = true,
				  .t1_id = 5,
				  .t1_tableid = T1_TABLE,
				  .mode = STATIC_PUB_SENT,
				  .conf = E3_EMPTY,
				  .nht = STATIC_PUB_NHT_ROUTES,
				  .nht_gen = 1 };
	e3_capabilities(&start, true, "start");
	e3_release(&start, "start");
	e3_event(&start, EV_COMMIT_A, "start");
	e3_check(&start, "start", true);
	for (size_t i = 0; i < n; i++)
		if (!z_count(&start, i))
			fail("e3: destination %zu has no route at the start", i);

	e3_walk(&start, e3_depth, seq, 0);
	e3_free(&start);
	for (int t = 0; t <= E3_TREES; t++)
		static_pub_conf_free(&e3_confs[t]);
	printf("e3: %lu sequences run, %lu more equal to shorter ones after an event that changes nothing\n",
	       e3_seqs, e3_pruned);
	printf("e3: %lu sequences, %lu sends (%lu failed), destination states %lu settled, %lu owing\n",
	       e3_seqs, e3_sends, e3_failed_sends, e3_settled, e3_owing);
	snprintfrr(name, sizeof(name),
		   "e3: every sequence of up to %d of %d events keeps the invariants and recovers",
		   e3_depth, N_EVENTS);
	check(name, group_ok);
}

int main(int argc, char **argv)
{
	master = event_master_create(NULL);
	cmd_init(1);
	cmd_hostname_set("test");
	vty_init(master, false);
	lib_cmd_init();
	debug_init();
	nb_init(master, modules, array_size(modules), false);

	/* with an argument: E3 alone, to that depth */
	if (argc > 1) {
		e3_depth = atoi(argv[1]);
		e3_cases();
	} else {
		collect_cases();
		touched_cases();
		phase_a_cases();
		e2_cases();
		transition_cases();
		retry_cases();
		flush_cases();
		resolution_cases();
		reasons_cases();
		commit_cases();
		source_tracking_cases();
		group_cases();
		e3_cases();
	}

	for (size_t i = 0; i < N_CAT; i++)
		static_pub_conf_free(&confs[i]);
	printf("end.\n");

	cmd_terminate();
	vty_terminate();
	nb_terminate();
	yang_terminate();
	event_master_free(master);
	return failed;
}
