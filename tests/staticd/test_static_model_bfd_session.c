// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * frr-static's rule that the monitored gateways that are one BFD session
 * agree on its settings (staticd/static_model_rules.c), checked
 * exhaustively over pairs: each pair is a tree of two routes that
 * static_model_check() takes or refuses.
 *
 * A pair is made of:
 * - the VRF of its next hops: both routes in one l3vpn; the second in
 *   another l3vpn of another VRF; the second in another l3vpn, leaking
 *   into the first one's VRF; both in one l3vpn, the second leaking into
 *   another VRF;
 * - the gateway: IPv4, IPv6 global or IPv6 link-local, the same address on
 *   both or two addresses;
 * - the interface: none on both (gateway), none and one, one and none,
 *   the same one, two (gateway-on-interface);
 * - multi-hop on each side: unset, false, true;
 * - the source address and the profile: unset on both, unset and set, set
 *   and unset, the same, two different ones.
 * A pair the schema refuses (a link-local gateway without interface or
 * with multi-hop) is left out.
 *
 * The tuple of a gateway is what bfdd finds its session by: the family,
 * the gateway, the source (none where unset), multi-hop, the interface
 * (none for a multi-hop registration, which carries none) and the VRF of
 * the next hop.
 * The tree is refused exactly where the pair is one tuple with two
 * profiles or where the tuples overlap (bfdd's wildcard search can put
 * both on one session), with a text that names both routes, and for an
 * overlap says which field is unset on which.
 *
 * Each pair also goes to static_plan_bfd_pair() directly, whose answer
 * must be that of the rule of tuples: apart where a field (VRF, gateway,
 * hop mode, the interface of a single-hop session, the source) is set to
 * two values, otherwise one session where every field is equal (agreeing
 * or differing in the profile), overlapping where a field is unset on one
 * side only.
 *
 * Then the time static_model_check() takes on trees of many monitored
 * routes: over as many gateways, over one gateway, over one gateway on as
 * many interfaces, and that this time grows near n log n: ten times the
 * routes over one gateway on as many interfaces take less than 30 times
 * as long, where comparing every pair would take a hundred times.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <time.h>

#include "command.h"
#include "debug.h"
#include "frrevent.h"
#include "lib_vty.h"
#include "northbound.h"
#include "printfrr.h"
#include "vty.h"
#include "yang.h"

#include "staticd/static_model_rules.h"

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

/* the gateway's address family */
enum family { FAM_V4, FAM_V6, FAM_LL, FAM_COUNT };
static const char *const family_name[] = { "IPv4", "IPv6 global", "IPv6 link-local" };
static const char *const gateways[FAM_COUNT][2] = {
	{ "192.0.2.1", "192.0.2.2" },
	{ "2001:db8::1", "2001:db8::2" },
	{ "fe80::1", "fe80::2" },
};
static const char *const sources[FAM_COUNT][2] = {
	{ "192.0.2.100", "192.0.2.101" },
	{ "2001:db8::100", "2001:db8::101" },
	{ "2001:db8::100", "2001:db8::101" },
};
static const char *const prefixes[FAM_COUNT][2] = {
	{ "10.7.0.0/16", "10.8.0.0/16" },
	{ "2001:db8:7::/48", "2001:db8:8::/48" },
	{ "2001:db8:7::/48", "2001:db8:8::/48" },
};
static const char *const profiles[2] = { "P", "Q" };

/* where the two routes are */
enum place { SAME_L3VPN, OTHER_VRF, LEAK_IN, LEAK_OUT, PLACE_COUNT };
static const char *const place_name[] = {
	"one l3vpn",
	"two l3vpns of two VRFs",
	"two l3vpns, the second leaking into the first one's VRF",
	"one l3vpn, the second leaking into another VRF",
};

/* a value of a pair: none on both, none and one, one and none, the same, two */
#define RELATIONS 5
static const int rel_a[RELATIONS] = { -1, -1, 0, 0, 0 };
static const int rel_b[RELATIONS] = { -1, 0, -1, 0, 1 };

/* multi-hop of a side */
enum mhop { MH_UNSET, MH_FALSE, MH_TRUE, MH_COUNT };

/* one side of a pair: the index of its address, interface, source, profile (-1 none) */
struct side {
	int addr;
	int ifc;
	enum mhop mh;
	int src;
	int prof;
};

#define TREE_MAX 4096
/* the pairs of a place and family: address, interface, multi-hop of each, source, profile */
#define PAIRS (2 * RELATIONS * MH_COUNT * MH_COUNT * RELATIONS * RELATIONS)

static size_t gateway_json(char *buf, size_t len, enum family f, const struct side *s,
			   const char *leak)
{
	char bfd[256] = "", extra[64] = "";
	size_t n = 0;

	if (s->prof >= 0)
		n += snprintfrr(bfd + n, sizeof(bfd) - n, "\"profile\": \"%s\"", profiles[s->prof]);
	if (s->mh != MH_UNSET)
		n += snprintfrr(bfd + n, sizeof(bfd) - n, "%s\"multi-hop\": %s", n ? ", " : "",
				s->mh == MH_TRUE ? "true" : "false");
	if (s->src >= 0)
		n += snprintfrr(bfd + n, sizeof(bfd) - n, "%s\"source-address\": \"%s\"",
				n ? ", " : "", sources[f][s->src]);
	if (leak)
		snprintfrr(extra, sizeof(extra), ", \"l3vpn\": \"%s\"", leak);
	if (s->ifc < 0)
		return snprintfrr(buf, len, "\"gateway\": [{\"address\": \"%s\"%s, \"bfd\": {%s}}]",
				  gateways[f][s->addr], extra, bfd);
	return snprintfrr(buf, len,
			  "\"gateway-on-interface\": [{\"address\": \"%s\", \"interface\": \"eth%d\"%s, \"bfd\": {%s}}]",
			  gateways[f][s->addr], s->ifc, extra, bfd);
}

/* the parts of the trees: the profiles P and Q, the head of the l3vpns default and T1 */
static const char PROFILES[] =
	"\"frr-bfd:bfd\": {\"profile\": [{\"name\": \"P\"}, {\"name\": \"Q\"}]}";
static const char DFLT_HEAD[] =
	"{\"name\": \"default\", \"frr-static:static-routes\": {\"route\": [";
static const char T1_HEAD[] =
	"{\"name\": \"T1\", \"vrf\": \"t1\", \"frr-static:static-routes\": {\"route\": [";
static const char T1_PLAIN[] = "{\"name\": \"T1\", \"vrf\": \"t1\"}";

/* The tree of the pair a, b at the place where: two routes, the profiles P and Q. */
static void pair_tree(char *buf, size_t len, enum family f, enum place where, const struct side *a,
		      const struct side *b)
{
	char ga[512], gb[512], ra[600], rb[600];

	gateway_json(ga, sizeof(ga), f, a, NULL);
	gateway_json(gb, sizeof(gb), f, b,
		     where == LEAK_IN	 ? "default"
		     : where == LEAK_OUT ? "T1"
					 : NULL);
	snprintfrr(ra, sizeof(ra), "{\"prefix\": \"%s\", %s}", prefixes[f][0], ga);
	snprintfrr(rb, sizeof(rb), "{\"prefix\": \"%s\", %s}", prefixes[f][1], gb);
	if (where == SAME_L3VPN || where == LEAK_OUT)
		snprintfrr(buf, len,
			   "{%s, \"frr-services:services\": {\"l3vpn\": [%s%s, %s]}}, %s]}}",
			   PROFILES, DFLT_HEAD, ra, rb, T1_PLAIN);
	else
		snprintfrr(buf, len,
			   "{%s, \"frr-services:services\": {\"l3vpn\": [%s%s]}}, %s%s]}}]}}",
			   PROFILES, DFLT_HEAD, ra, T1_HEAD, rb);
}

/*
 * What the pair is to bfdd by the rule of tuples, field by field on one
 * VRF, gateway and hop mode: a single-hop session counts interface and
 * source, a multi-hop one the source only. A field unset on one side is a
 * wildcard. Any field set to two values: two sessions. All fields equal:
 * one session, agreeing where the profile is the same. Otherwise the
 * tuples overlap.
 */
static enum static_plan_bfd_pair oracle_pair(enum place where, const struct side *a,
					     const struct side *b)
{
	bool other_vrf = where == OTHER_VRF || where == LEAK_OUT;
	bool mh = a->mh == MH_TRUE, equal = true;
	int fa[2] = { a->src, mh ? -1 : a->ifc }, fb[2] = { b->src, mh ? -1 : b->ifc };

	if (other_vrf || a->addr != b->addr || mh != (b->mh == MH_TRUE))
		return STATIC_PLAN_BFD_APART;
	for (int i = 0; i < 2; i++) {
		if (fa[i] >= 0 && fb[i] >= 0 && fa[i] != fb[i])
			return STATIC_PLAN_BFD_APART;
		equal = equal && fa[i] == fb[i];
	}
	if (!equal)
		return STATIC_PLAN_BFD_OVERLAP;
	return a->prof == b->prof ? STATIC_PLAN_BFD_AGREE : STATIC_PLAN_BFD_DIFFER;
}

/* Whether the tree of a, b is refused. */
static bool oracle_refused(enum place where, const struct side *a, const struct side *b)
{
	enum static_plan_bfd_pair pair = oracle_pair(where, a, b);

	return pair == STATIC_PLAN_BFD_DIFFER || pair == STATIC_PLAN_BFD_OVERLAP;
}

/* The gateway of s as staticd plans it, in the VRF vrf. */
static void side_nh(enum family f, const struct side *s, const char *vrf, struct static_plan_nh *nh)
{
	memset(nh, 0, sizeof(*nh));
	nh->kind = s->ifc >= 0 ? STATIC_PLAN_GATEWAY_IF : STATIC_PLAN_GATEWAY;
	str2ipaddr(gateways[f][s->addr], &nh->addr);
	if (s->ifc >= 0)
		snprintfrr(nh->ifname, sizeof(nh->ifname), "eth%d", s->ifc);
	strlcpy(nh->vrf, vrf, sizeof(nh->vrf));
	nh->bfd.on = true;
	nh->bfd.multi_hop = s->mh == MH_TRUE;
	if (s->src >= 0) {
		nh->bfd.has_source = true;
		str2ipaddr(sources[f][s->src], &nh->bfd.source);
	}
	if (s->prof >= 0)
		strlcpy(nh->bfd.profile, profiles[s->prof], sizeof(nh->bfd.profile));
}

/* the schema refuses a link-local gateway without interface or with multi-hop */
static bool schema_takes(enum family f, const struct side *s)
{
	return f != FAM_LL || (s->ifc >= 0 && s->mh != MH_TRUE);
}

static const char *mhop_name(enum mhop mh)
{
	return mh == MH_UNSET ? "unset" : mh == MH_TRUE ? "true" : "false";
}

static void side_print(const char *what, enum family f, const struct side *s)
{
	printf(" %s %s", what, gateways[f][s->addr]);
	if (s->ifc >= 0)
		printf(" on eth%d", s->ifc);
	printf(" mh=%s src=%s prof=%s", mhop_name(s->mh),
	       s->src >= 0 ? sources[f][s->src] : "unset",
	       s->prof >= 0 ? profiles[s->prof] : "unset");
}

/* Every pair of f at the place where: the tree is refused exactly where the oracle says so. */
static void pair_cases(enum family f, enum place where)
{
	unsigned long count = 0, refusals = 0, wrong = 0, wrong_answers = 0;
	unsigned long answers[STATIC_PLAN_BFD_OVERLAP + 1] = {};
	char name[160], errmsg[1024];
	char *json = XMALLOC(MTYPE_TMP, TREE_MAX);

	for (int i = 0; i < PAIRS; i++) {
		int prof = i % RELATIONS, src = i / RELATIONS % RELATIONS;
		int mhb = i / (RELATIONS * RELATIONS) % MH_COUNT;
		int mha = i / (RELATIONS * RELATIONS * MH_COUNT) % MH_COUNT;
		int ifc = i / (RELATIONS * RELATIONS * MH_COUNT * MH_COUNT) % RELATIONS;
		int addr = i / (RELATIONS * RELATIONS * MH_COUNT * MH_COUNT * RELATIONS);
		struct side a = { 0, rel_a[ifc], mha, rel_a[src], rel_a[prof] };
		struct side b = { addr, rel_b[ifc], mhb, rel_b[src], rel_b[prof] };
		struct lyd_node *dnode = NULL;
		struct static_plan_nh na, nb;
		enum static_plan_bfd_pair answer;
		bool want, refused, named;

		if (!schema_takes(f, &a) || !schema_takes(f, &b))
			continue;
		pair_tree(json, TREE_MAX, f, where, &a, &b);
		if (lyd_parse_data_mem(ly_native_ctx, json, LYD_JSON, LYD_PARSE_STRICT,
				       LYD_VALIDATE_NO_STATE, &dnode)) {
			if (wrong++ < 5)
				printf("libyang refused %s: %s\n", json, ly_last_errmsg());
			lyd_free_all(dnode);
			continue;
		}
		count++;
		side_nh(f, &a, "default", &na);
		side_nh(f, &b, where == OTHER_VRF || where == LEAK_OUT ? "t1" : "default", &nb);
		answer = static_plan_bfd_pair(&na, &nb);
		answers[answer]++;
		if (answer != oracle_pair(where, &a, &b) && wrong_answers++ < 5) {
			printf("the pair function answers %d where %d was due:", answer,
			       oracle_pair(where, &a, &b));
			side_print("a", f, &a);
			side_print("b", f, &b);
			printf("\n");
		}
		errmsg[0] = '\0';
		want = oracle_refused(where, &a, &b);
		refused = static_model_check(dnode, errmsg, sizeof(errmsg)) == NB_ERR_VALIDATION;
		named = !refused ||
			(strstr(errmsg, prefixes[f][0]) && strstr(errmsg, prefixes[f][1]) &&
			 (oracle_pair(where, &a, &b) != STATIC_PLAN_BFD_OVERLAP ||
			  strstr(errmsg, "unset on the")));
		refusals += refused;
		lyd_free_all(dnode);
		if (want == refused && named)
			continue;
		if (wrong++ < 5) {
			printf("%s where %s:", refused ? "refused" : "taken",
			       want ? "a refusal was due" : "no refusal was due");
			side_print("a", f, &a);
			side_print("b", f, &b);
			printf("%s%s\n", refused ? ": " : "", errmsg);
		}
	}
	XFREE(MTYPE_TMP, json);
	printf("%s, %s: %lu pairs, %lu refused, %lu wrong\n", place_name[where], family_name[f],
	       count, refusals, wrong);
	snprintfrr(name, sizeof(name), "pairs: %s, %s", place_name[where], family_name[f]);
	check(name, wrong == 0 && count > 0);
	printf("%s, %s: %lu apart, %lu agree, %lu differ, %lu overlap, %lu answered wrong\n",
	       place_name[where], family_name[f], answers[STATIC_PLAN_BFD_APART],
	       answers[STATIC_PLAN_BFD_AGREE], answers[STATIC_PLAN_BFD_DIFFER],
	       answers[STATIC_PLAN_BFD_OVERLAP], wrong_answers);
	snprintfrr(name, sizeof(name), "answers: %s, %s", place_name[where], family_name[f]);
	check(name, wrong_answers == 0 && count > 0);
}

/* the routes of a large tree */
enum large { OWN_GATEWAYS, ONE_GATEWAY, ONE_GATEWAY_INTERFACES };

/* A tree of n routes of the default l3vpn, monitored with profile P, as large says. */
static char *large_tree(enum large large, int n)
{
	size_t len = 256 + (size_t)n * 200, at = 0;
	char *json = XMALLOC(MTYPE_TMP, len);

	at += snprintfrr(json + at, len - at, "{%s, \"frr-services:services\": {\"l3vpn\": [%s",
			 PROFILES, DFLT_HEAD);
	for (int i = 0; i < n; i++) {
		const char *sep = i ? ", " : "";
		int hi = i / 256, lo = i % 256;

		if (large == OWN_GATEWAYS)
			at += snprintfrr(json + at, len - at,
					 "%s{\"prefix\": \"100.%d.%d.0/24\", \"gateway\": [{\"address\": \"10.%d.%d.1\", \"bfd\": {\"profile\": \"P\"}}]}",
					 sep, hi, lo, hi, lo);
		else if (large == ONE_GATEWAY)
			at += snprintfrr(json + at, len - at,
					 "%s{\"prefix\": \"100.%d.%d.0/24\", \"gateway\": [{\"address\": \"192.0.2.1\", \"bfd\": {\"profile\": \"P\"}}]}",
					 sep, hi, lo);
		else
			at += snprintfrr(json + at, len - at,
					 "%s{\"prefix\": \"100.%d.%d.0/24\", \"gateway-on-interface\": [{\"address\": \"192.0.2.1\", \"interface\": \"eth%d\", \"bfd\": {\"profile\": \"P\"}}]}",
					 sep, hi, lo, i);
	}
	snprintfrr(json + at, len - at, "]}}]}}");
	return json;
}

static double ms_since(const struct timespec *start)
{
	struct timespec now;

	clock_gettime(CLOCK_MONOTONIC, &now);
	return (now.tv_sec - start->tv_sec) * 1e3 + (now.tv_nsec - start->tv_nsec) / 1e6;
}

/* The rules take the tree of large with n routes: the best time of three in ms, -1 where refused. */
static double time_of(enum large large, int n)
{
	char *json = large_tree(large, n);
	struct lyd_node *dnode = NULL;
	char errmsg[1024] = "";
	double best = -1;
	bool ok = true;

	if (lyd_parse_data_mem(ly_native_ctx, json, LYD_JSON, LYD_PARSE_STRICT,
			       LYD_VALIDATE_NO_STATE, &dnode)) {
		printf("libyang refused the tree: %s\n", ly_last_errmsg());
		ok = false;
	}
	for (int i = 0; ok && i < 3; i++) {
		struct timespec start;
		double ms;

		clock_gettime(CLOCK_MONOTONIC, &start);
		ok = static_model_check(dnode, errmsg, sizeof(errmsg)) == NB_OK;
		ms = ms_since(&start);
		if (best < 0 || ms < best)
			best = ms;
	}
	if (!ok && errmsg[0])
		printf("refused: %s\n", errmsg);
	printf("%d routes: the rules took %.1f ms\n", n, best);
	lyd_free_all(dnode);
	XFREE(MTYPE_TMP, json);
	return ok ? best : -1;
}

static void time_case(const char *name, enum large large, int n)
{
	check(name, time_of(large, n) >= 0);
}

/* Ten times the routes of large take less than 30 times as long as n. */
static void growth_case(const char *name, enum large large, int n)
{
	double small = time_of(large, n), big = time_of(large, 10 * n);

	printf("%d and %d routes: %.1f and %.1f ms\n", n, 10 * n, small, big);
	check(name, small >= 0 && big >= 0 && big < 30 * (small > 0.1 ? small : 0.1));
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

	for (int where = 0; where < PLACE_COUNT; where++)
		for (int f = 0; f < FAM_COUNT; f++)
			pair_cases(f, where);

	time_case("time: 20000 routes over 20000 gateways", OWN_GATEWAYS, 20000);
	time_case("time: 2000 routes over one gateway", ONE_GATEWAY, 2000);
	time_case("time: 2000 routes over one gateway on 2000 interfaces", ONE_GATEWAY_INTERFACES,
		  2000);
	growth_case("time: 10000 routes over one gateway on 10000 interfaces, near n log n",
		    ONE_GATEWAY_INTERFACES, 1000);

	printf("end.\n");

	cmd_terminate();
	vty_terminate();
	nb_terminate();
	yang_terminate();
	event_master_free(master);
	return failed;
}
