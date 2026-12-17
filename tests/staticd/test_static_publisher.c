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
	{ "a source-specific route from ::/0", { DFLT(SSR("2001:db8::/32", "::/0", GW("2001:db8::1", ""))) } },
	{ "an IPv6 route beside one from ::/0", { DFLT(R("2001:db8::/32", GW("2001:db8::1", "")), SSR("2001:db8::/32", "::/0", GW("2001:db8::2", ""))) } },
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

int main(int argc, char **argv)
{
	master = event_master_create(NULL);
	cmd_init(1);
	cmd_hostname_set("test");
	vty_init(master, false);
	lib_cmd_init();
	debug_init();
	nb_init(master, modules, array_size(modules), false);

	collect_cases();
	touched_cases();
	phase_a_cases();
	e2_cases();
	transition_cases();
	retry_cases();
	flush_cases();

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
