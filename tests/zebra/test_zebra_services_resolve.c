// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The resolver of the EVPN service settings (zebra/zebra_services_resolve.c)
 * on trees of the real schema. Each chain with every level written and unset:
 * - rt2-irb-model, its leaves send and receive: l3vpn/domain/evpn >
 *   l3vpn/evpn > domain/evpn > services/evpn > prefer-symmetric,
 *   accept-symmetric. Each level written with a value over the other value
 *   written at every level below it; each level unset, the one below it
 *   deciding; a tenant without an IP-VRF in the domain; both leaves
 *   written, each decided at another level;
 * - flooding of a bridge domain: BD > domain/evpn > head-end-replication;
 * - receive-immutable-flag of a bridge domain: BD > domain/evpn > services/evpn >
 *   honor;
 * - auto-route-target-format per direction of a bridge domain and of an
 *   IP-VRF: route-target/<dir> > domain/evpn > as-vni, the other direction's
 *   leaf not taken;
 * - auto-route-target per direction: the leaf as written, an explicit
 *   if-no-manual apart from unset;
 * - duplicate-address-detection as one set, multihoming, gateway-ip-resolution,
 *   mac-vrf-site-of-origin and advertise-subnet-prefix-route: each leaf
 *   written and unset.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "command.h"
#include "debug.h"
#include "frrevent.h"
#include "lib_vty.h"
#include "northbound.h"
#include "printfrr.h"
#include "vty.h"
#include "yang.h"

#include "zebra/zebra_services_resolve.h"

static struct event_loop *master;

/* the schema of frr-services, without callbacks */
static const struct frr_yang_module_info frr_services_schema_info = {
	.name = "frr-services",
	.ignore_cfg_cbs = true,
	.nodes = { { .xpath = NULL } },
};

static const struct frr_yang_module_info *const modules[] = {
	&frr_services_schema_info,
};

static int failed;

/* One case: its name and whether it held. */
static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* A validated tree of json with implicit defaults, NULL where libyang refuses it. */
static struct lyd_node *parsed(const char *json)
{
	struct lyd_node *dnode = NULL;

	if (lyd_parse_data_mem(ly_native_ctx, json, LYD_JSON, LYD_PARSE_STRICT,
			       LYD_VALIDATE_NO_STATE, &dnode)) {
		printf("cannot parse %s: %s\n", json, ly_last_errmsg());
		lyd_free_all(dnode);
		return NULL;
	}
	return dnode;
}

/* The node at xpath of tree, NULL without a tree. */
static const struct lyd_node *node_at(const struct lyd_node *tree, const char *xpath)
{
	return tree ? yang_dnode_get(tree, xpath) : NULL;
}

/* "<key>":<value>, behind a comma unless first; nothing for a NULL value. */
static void member(char *buf, size_t size, const char *key, const char *value)
{
	size_t len = strlen(buf);

	if (!value)
		return;
	snprintfrr(buf + len, size - len, "%s\"%s\":%s", len ? "," : "", key, value);
}

#define X_SVC	  "/frr-services:services"
#define X_DOM	  X_SVC "/domain[name='dc']"
#define X_T1	  "/frr-vrf:vrf[name='t1']"
#define X_IPVRF	  X_T1 "/frr-services:l3vpn/domain[name='dc']"
#define X_BD	  X_SVC "/vpls[name='bd100']/domain[name='dc']"
#define DOMAIN_DC "\"name\":\"dc\",\"underlay-vrf\":\"default\",\"transport\":{\"vxlan\":{}}"

/* A JSON string of value, NULL for NULL. */
static const char *quoted(char *buf, size_t size, const char *value)
{
	if (!value)
		return NULL;
	snprintfrr(buf, size, "\"%s\"", value);
	return buf;
}

/*
 * The tree with: services/evpn (node), the domain dc's evpn (domain), the
 * tenant t1 (an entry of /frr-vrf:vrf) with the evpn of its l3vpn block
 * (tenant), its IP-VRF in dc (ipvrf, NULL: none) and its bridge domain
 * bd100 in dc with VNI 100 (bd, NULL: none). Each a JSON object body, NULL
 * where the tree writes none. The default VRF is the domain's underlay.
 */
static struct lyd_node *tree_of(const char *node, const char *domain, const char *tenant,
				const char *ipvrf, const char *bd)
{
	char json[6144], dom[1024] = "", t1[2048] = "", top[3072] = "", obj[1024];
	char entry[2304];

	snprintfrr(dom, sizeof(dom), DOMAIN_DC);
	if (domain) {
		snprintfrr(obj, sizeof(obj), "{%s}", domain);
		member(dom, sizeof(dom), "evpn", obj);
	}

	if (tenant) {
		snprintfrr(obj, sizeof(obj), "{%s}", tenant);
		member(t1, sizeof(t1), "evpn", obj);
	}
	if (ipvrf) {
		snprintfrr(obj, sizeof(obj), "[{\"name\":\"dc\",\"evpn\":{%s}}]", ipvrf);
		member(t1, sizeof(t1), "domain", obj);
	}
	if (bd) {
		snprintfrr(obj, sizeof(obj),
			   "[{\"name\":\"bd100\",\"vrf\":\"t1\",\"domain\":[{\"name\":\"dc\",\"evpn\":{\"vni\":100%s%s}}]}]",
			   bd[0] ? "," : "", bd);
		member(top, sizeof(top), "vpls", obj);
	}

	if (node) {
		snprintfrr(obj, sizeof(obj), "{%s}", node);
		member(top, sizeof(top), "evpn", obj);
	}
	snprintfrr(obj, sizeof(obj), "[{%s}]", dom);
	member(top, sizeof(top), "domain", obj);
	snprintfrr(entry, sizeof(entry),
		   "{\"name\":\"t1\",\"type\":\"tenant\",\"frr-services:l3vpn\":{%s}}", t1);
	snprintfrr(json, sizeof(json), "{\"frr-vrf:vrf\":[%s,%s],\"frr-services:services\":{%s}}",
		   "{\"name\":\"default\",\"type\":\"shared\"}", entry, top);
	return parsed(json);
}

/*
 * rt2-irb-model: the leaves send and receive, both through the same chain.
 */

static const char *const rt2_levels[] = {
	"l3vpn/domain/evpn",
	"l3vpn/evpn",
	"domain/evpn",
	"services/evpn",
};
#define RT2_LEVELS array_size(rt2_levels)

static const char *rt2_send(const struct lyd_node *tenant)
{
	return zsvc_resolve_rt2_send(tenant, "dc") == ZSVC_RT2_ASYMMETRIC_ONLY
		       ? "asymmetric-only"
		       : "prefer-symmetric";
}

static const char *rt2_receive(const struct lyd_node *tenant)
{
	return zsvc_resolve_rt2_receive(tenant, "dc") == ZSVC_RT2_STRIP_SYMMETRIC
		       ? "strip-symmetric"
		       : "accept-symmetric";
}

struct rt2_leaf {
	const char *name;
	/* its two values, the unset one last */
	const char *values[2];
	const char *(*resolved)(const struct lyd_node *tenant);
};

static const struct rt2_leaf rt2_leaves[] = {
	{ "send", { "asymmetric-only", "prefer-symmetric" }, rt2_send },
	{ "receive", { "strip-symmetric", "accept-symmetric" }, rt2_receive },
};

/*
 * The tree whose level i writes send[i] and receive[i] (NULL: unset), levels
 * as rt2_levels. with_ipvrf: t1 has its IP-VRF in dc.
 */
static struct lyd_node *rt2_tree(const char *const send[RT2_LEVELS],
				 const char *const receive[RT2_LEVELS], bool with_ipvrf)
{
	char body[RT2_LEVELS][128], q[64];
	const char *part[RT2_LEVELS];
	size_t i;

	for (i = 0; i < RT2_LEVELS; i++) {
		size_t at = 0;

		part[i] = NULL;
		if (!send[i] && !receive[i])
			continue;
		at += snprintfrr(body[i], sizeof(body[i]), "\"rt2-irb-model\":{");
		if (send[i])
			at += snprintfrr(body[i] + at, sizeof(body[i]) - at, "\"send\":%s%s",
					 quoted(q, sizeof(q), send[i]), receive[i] ? "," : "");
		if (receive[i])
			at += snprintfrr(body[i] + at, sizeof(body[i]) - at, "\"receive\":%s",
					 quoted(q, sizeof(q), receive[i]));
		snprintfrr(body[i] + at, sizeof(body[i]) - at, "}");
		part[i] = body[i];
	}
	return tree_of(part[3], part[2], part[1], with_ipvrf ? (part[0] ? part[0] : "") : NULL,
		       NULL);
}

/* Only one leaf written, as values says: it resolves to want. */
static bool rt2_is(const struct rt2_leaf *leaf, const char *const values[RT2_LEVELS],
		   bool with_ipvrf, const char *want)
{
	static const char *const unset[RT2_LEVELS] = {};
	bool sends = leaf->resolved == rt2_send;
	struct lyd_node *tree = rt2_tree(sends ? values : unset, sends ? unset : values,
					 with_ipvrf);
	bool is = tree && !strcmp(leaf->resolved(node_at(tree, X_T1)), want);

	lyd_free_all(tree);
	return is;
}

static void rt2_leaf_cases(const struct rt2_leaf *leaf)
{
	const char *const *values = leaf->values;
	const char *levels[RT2_LEVELS];
	char name[256];
	size_t i, k, v;

	/* level i writes a value, every level below it the other one */
	for (i = 0; i < RT2_LEVELS; i++)
		for (v = 0; v < 2; v++) {
			for (k = 0; k < RT2_LEVELS; k++)
				levels[k] = k < i ? NULL : k == i ? values[v] : values[!v];
			snprintfrr(name, sizeof(name),
				   "rt2-irb-model %s: %s %s over the levels below", leaf->name,
				   rt2_levels[i], values[v]);
			check(name, rt2_is(leaf, levels, true, values[v]));
		}

	/* level i unset: the level below it decides, over the one below that */
	for (i = 0; i + 1 < RT2_LEVELS; i++) {
		for (k = 0; k < RT2_LEVELS; k++)
			levels[k] = k <= i ? NULL : k == i + 1 ? values[0] : values[1];
		snprintfrr(name, sizeof(name), "rt2-irb-model %s: %s unset, %s decides",
			   leaf->name, rt2_levels[i], rt2_levels[i + 1]);
		check(name, rt2_is(leaf, levels, true, values[0]));
	}
	for (k = 0; k < RT2_LEVELS; k++)
		levels[k] = NULL;
	snprintfrr(name, sizeof(name), "rt2-irb-model %s: every level unset, %s", leaf->name,
		   values[1]);
	check(name, rt2_is(leaf, levels, true, values[1]));

	/* no IP-VRF entry: the tenant's level is the most specific one */
	levels[0] = NULL;
	levels[1] = values[0];
	levels[2] = values[1];
	levels[3] = values[1];
	snprintfrr(name, sizeof(name),
		   "rt2-irb-model %s: a tenant without an IP-VRF in the domain, l3vpn/evpn decides",
		   leaf->name);
	check(name, rt2_is(leaf, levels, false, values[0]));
}

/* Both leaves written, each decided at another level: neither reads the other. */
static void rt2_apart(const char *name, const char *const send[RT2_LEVELS],
		      const char *const receive[RT2_LEVELS], const char *want_send,
		      const char *want_receive)
{
	struct lyd_node *tree = rt2_tree(send, receive, true);
	const struct lyd_node *tenant = node_at(tree, X_T1);

	check(name, tree && !strcmp(rt2_send(tenant), want_send) &&
			    !strcmp(rt2_receive(tenant), want_receive));
	lyd_free_all(tree);
}

static void rt2_cases(void)
{
	static const char *const send_below[RT2_LEVELS] = { NULL, NULL, "asymmetric-only",
							    "prefer-symmetric" };
	static const char *const receive_above[RT2_LEVELS] = { "accept-symmetric", NULL, NULL,
							       "strip-symmetric" };
	static const char *const send_above[RT2_LEVELS] = { "prefer-symmetric", NULL,
							    "asymmetric-only", NULL };
	static const char *const receive_below[RT2_LEVELS] = { NULL, "strip-symmetric",
							       "accept-symmetric", NULL };

	for (size_t i = 0; i < array_size(rt2_leaves); i++)
		rt2_leaf_cases(&rt2_leaves[i]);

	rt2_apart("rt2-irb-model: receive decided above send", send_below, receive_above,
		  "asymmetric-only", "accept-symmetric");
	rt2_apart("rt2-irb-model: send decided above receive", send_above, receive_below,
		  "prefer-symmetric", "strip-symmetric");
}

/*
 * Flooding of a bridge domain.
 */

static enum zsvc_flooding flooding_of(const char *bd, const char *domain, bool *ok)
{
	char bdb[128] = "", domb[128] = "", q[64];
	struct lyd_node *tree;
	enum zsvc_flooding got;

	member(bdb, sizeof(bdb), "flooding", quoted(q, sizeof(q), bd));
	member(domb, sizeof(domb), "flooding", quoted(q, sizeof(q), domain));
	tree = tree_of(NULL, domb[0] ? domb : NULL, NULL, NULL, bdb);
	*ok = tree != NULL;
	got = zsvc_resolve_flooding(node_at(tree, X_BD));
	lyd_free_all(tree);
	return got;
}

/*
 * receive-immutable-flag of a bridge domain.
 */

static bool honor_immutable(const char *bd, const char *domain, const char *node, bool *ok)
{
	const char *const values[] = { bd, domain, node };
	char bodies[3][128] = {};
	struct lyd_node *tree;
	bool got;

	for (size_t i = 0; i < array_size(values); i++)
		if (values[i])
			snprintfrr(bodies[i], sizeof(bodies[i]),
				   "\"arp-nd-community\":{\"receive-immutable-flag\":\"%s\"}",
				   values[i]);
	tree = tree_of(node ? bodies[2] : NULL, domain ? bodies[1] : NULL, NULL, NULL, bodies[0]);
	*ok = tree != NULL;
	got = zsvc_resolve_honor_immutable(node_at(tree, X_BD));
	lyd_free_all(tree);
	return got;
}

static void immutable_cases(void)
{
	static const char *const values[] = { NULL, "honor", "ignore" };
	char name[128];

	for (int i = 0; i < 27; i++) {
		const char *bd = values[i / 9], *domain = values[i / 3 % 3], *node = values[i % 3];
		const char *want = bd ? bd : domain ? domain : node ? node : "honor";
		bool ok, got = honor_immutable(bd, domain, node, &ok);

		snprintfrr(name, sizeof(name), "receive-immutable-flag: BD %s, domain %s, node %s",
			   bd ? bd : "unset", domain ? domain : "unset", node ? node : "unset");
		check(name, ok && got == !strcmp(want, "honor"));
	}
}

static void flooding_cases(void)
{
	bool ok;

	check("flooding: BD disable over domain head-end-replication",
	      flooding_of("disable", "head-end-replication", &ok) == ZSVC_FLOOD_DISABLE && ok);
	check("flooding: BD head-end-replication over domain disable",
	      flooding_of("head-end-replication", "disable", &ok) ==
			      ZSVC_FLOOD_HEAD_END_REPLICATION &&
		      ok);
	check("flooding: BD unset, domain disable",
	      flooding_of(NULL, "disable", &ok) == ZSVC_FLOOD_DISABLE && ok);
	check("flooding: BD unset, domain head-end-replication",
	      flooding_of(NULL, "head-end-replication", &ok) == ZSVC_FLOOD_HEAD_END_REPLICATION &&
		      ok);
	check("flooding: both unset, head-end-replication",
	      flooding_of(NULL, NULL, &ok) == ZSVC_FLOOD_HEAD_END_REPLICATION && ok);
}

/*
 * Automatic route targets.
 */

static const char *dir_name(enum zsvc_rt_dir dir)
{
	return dir == ZSVC_RT_IMPORT ? "import" : "export";
}

/*
 * The route-target container of an entry with leaf written in dir (value,
 * NULL: nothing) and other written in the other direction (NULL: nothing).
 */
static void rt_body(char *buf, size_t size, enum zsvc_rt_dir dir, const char *leaf,
		    const char *value, const char *other)
{
	char inner[2][128] = { "", "" }, q[64], obj[512];

	member(inner[dir], sizeof(inner[dir]), leaf, quoted(q, sizeof(q), value));
	member(inner[!dir], sizeof(inner[!dir]), leaf, quoted(q, sizeof(q), other));
	buf[0] = '\0';
	snprintfrr(obj, sizeof(obj), "{%s}", inner[ZSVC_RT_IMPORT]);
	member(buf, size, "import", inner[ZSVC_RT_IMPORT][0] ? obj : NULL);
	snprintfrr(obj, sizeof(obj), "{%s}", inner[ZSVC_RT_EXPORT]);
	member(buf, size, "export", inner[ZSVC_RT_EXPORT][0] ? obj : NULL);
	if (buf[0]) {
		snprintfrr(obj, sizeof(obj), "{%s}", buf);
		buf[0] = '\0';
		member(buf, size, "route-target", obj);
	}
}

/*
 * The format for the BD (ipvrf false) or the IP-VRF of t1 in dc, with the
 * entry's leaf in dir (value), the other direction's (other) and the
 * domain's (domain).
 */
static enum zsvc_autort_format format_of(bool ipvrf, enum zsvc_rt_dir dir, const char *value,
					 const char *other, const char *domain, bool *ok)
{
	char entry[512], domb[128] = "", q[64];
	struct lyd_node *tree;
	enum zsvc_autort_format got;

	rt_body(entry, sizeof(entry), dir, "auto-route-target-format", value, other);
	member(domb, sizeof(domb), "auto-route-target-format", quoted(q, sizeof(q), domain));
	tree = tree_of(NULL, domb[0] ? domb : NULL, NULL, ipvrf ? entry : NULL,
		       ipvrf ? NULL : entry);
	*ok = tree != NULL;
	got = zsvc_resolve_autort_format(node_at(tree, ipvrf ? X_IPVRF : X_BD), dir);
	lyd_free_all(tree);
	return got;
}

static void format_cases(void)
{
	char name[256];
	bool ok, held;

	for (int ipvrf = 0; ipvrf < 2; ipvrf++)
		for (int d = 0; d < 2; d++) {
			enum zsvc_rt_dir dir = d ? ZSVC_RT_EXPORT : ZSVC_RT_IMPORT;
			const char *what = ipvrf ? "IP-VRF" : "BD";

			snprintfrr(name, sizeof(name),
				   "auto-route-target-format: %s %s rfc8365 over domain as-vni",
				   what, dir_name(dir));
			held = format_of(ipvrf, dir, "rfc8365", NULL, "as-vni", &ok) ==
			       ZSVC_AUTORT_FORMAT_RFC8365;
			check(name, held && ok);

			snprintfrr(name, sizeof(name),
				   "auto-route-target-format: %s %s as-vni over domain rfc8365",
				   what, dir_name(dir));
			held = format_of(ipvrf, dir, "as-vni", NULL, "rfc8365", &ok) ==
			       ZSVC_AUTORT_FORMAT_AS_VNI;
			check(name, held && ok);

			snprintfrr(name, sizeof(name),
				   "auto-route-target-format: %s %s unset, the other direction rfc8365, domain as-vni",
				   what, dir_name(dir));
			held = format_of(ipvrf, dir, NULL, "rfc8365", "as-vni", &ok) ==
			       ZSVC_AUTORT_FORMAT_AS_VNI;
			check(name, held && ok);

			snprintfrr(name, sizeof(name),
				   "auto-route-target-format: %s %s unset, domain rfc8365", what,
				   dir_name(dir));
			held = format_of(ipvrf, dir, NULL, NULL, "rfc8365", &ok) ==
			       ZSVC_AUTORT_FORMAT_RFC8365;
			check(name, held && ok);

			snprintfrr(name, sizeof(name),
				   "auto-route-target-format: %s %s all unset, as-vni", what,
				   dir_name(dir));
			held = format_of(ipvrf, dir, NULL, NULL, NULL, &ok) ==
			       ZSVC_AUTORT_FORMAT_AS_VNI;
			check(name, held && ok);
		}
}

static enum zsvc_autort autort_of(enum zsvc_rt_dir dir, const char *value, const char *other,
				  bool *ok)
{
	char entry[512];
	struct lyd_node *tree;
	enum zsvc_autort got;

	rt_body(entry, sizeof(entry), dir, "auto-route-target", value, other);
	tree = tree_of(NULL, NULL, NULL, NULL, entry);
	*ok = tree != NULL;
	got = zsvc_resolve_autort(node_at(tree, X_BD), dir);
	lyd_free_all(tree);
	return got;
}

static void autort_cases(void)
{
	static const struct {
		const char *value;
		enum zsvc_autort want;
	} values[] = {
		{ "always", ZSVC_AUTORT_ALWAYS },
		{ "if-no-manual", ZSVC_AUTORT_IF_NO_MANUAL },
		{ "never", ZSVC_AUTORT_NEVER },
	};
	char name[256];
	bool ok;

	for (int d = 0; d < 2; d++) {
		enum zsvc_rt_dir dir = d ? ZSVC_RT_EXPORT : ZSVC_RT_IMPORT;

		for (size_t v = 0; v < array_size(values); v++) {
			snprintfrr(name, sizeof(name), "auto-route-target: %s %s", dir_name(dir),
				   values[v].value);
			check(name,
			      autort_of(dir, values[v].value, NULL, &ok) == values[v].want && ok);
		}
		snprintfrr(name, sizeof(name),
			   "auto-route-target: %s unset, the other direction never", dir_name(dir));
		check(name, autort_of(dir, NULL, "never", &ok) == ZSVC_AUTORT_UNSET && ok);
		snprintfrr(name, sizeof(name),
			   "auto-route-target: %s unset, the other direction if-no-manual",
			   dir_name(dir));
		check(name, autort_of(dir, NULL, "if-no-manual", &ok) == ZSVC_AUTORT_UNSET && ok);
		snprintfrr(name, sizeof(name), "auto-route-target: %s unset, both unset",
			   dir_name(dir));
		check(name, autort_of(dir, NULL, NULL, &ok) == ZSVC_AUTORT_UNSET && ok);
	}
}

/*
 * The settings of a domain.
 */

/* The tree with the domain dc's evpn body (NULL: none); the domain node. */
static struct lyd_node *domain_tree(const char *body, const struct lyd_node **domain)
{
	struct lyd_node *tree = tree_of(NULL, body, NULL, NULL, NULL);

	*domain = node_at(tree, X_DOM);
	return tree;
}

static bool dad_is(const char *body, struct zsvc_dad want)
{
	const struct lyd_node *domain;
	struct lyd_node *tree = domain_tree(body, &domain);
	struct zsvc_dad got;

	zsvc_resolve_dad(domain, &got);
	lyd_free_all(tree);
	if (!tree || !domain)
		return false;
	/* field by field: the padding of the structs is not compared */
	if (got.detect == want.detect && got.max_moves == want.max_moves &&
	    got.detection_time == want.detection_time && got.freeze == want.freeze &&
	    got.freeze_permanent == want.freeze_permanent && got.freeze_time == want.freeze_time)
		return true;
	printf("got detect %d max-moves %u time %u freeze %d permanent %d %u\n", got.detect,
	       got.max_moves, got.detection_time, got.freeze, got.freeze_permanent,
	       got.freeze_time);
	return false;
}

#define DAD(body) "\"duplicate-address-detection\":{" body "}"

static void dad_cases(void)
{
	const struct zsvc_dad unset = {
		.detect = true,
		.max_moves = ZSVC_DAD_MAX_MOVES,
		.detection_time = ZSVC_DAD_DETECTION_TIME,
	};
	struct zsvc_dad want;

	check("duplicate-address-detection: unset, detect with 5 moves in 180 s, no freeze",
	      dad_is(NULL, unset));
	want = unset;
	want.detect = false;
	check("duplicate-address-detection: detect disable",
	      dad_is(DAD("\"detect\":\"disable\""), want));
	check("duplicate-address-detection: detect enable",
	      dad_is(DAD("\"detect\":\"enable\""), unset));
	want = unset;
	want.max_moves = 10;
	check("duplicate-address-detection: max-moves 10, the rest unset",
	      dad_is(DAD("\"max-moves\":10"), want));
	want = unset;
	want.detection_time = 60;
	check("duplicate-address-detection: detection-time 60, the rest unset",
	      dad_is(DAD("\"detection-time\":60"), want));
	want = unset;
	want.freeze = true;
	want.freeze_time = 300;
	check("duplicate-address-detection: freeze 300", dad_is(DAD("\"freeze\":300"), want));
	want = unset;
	want.freeze = true;
	want.freeze_permanent = true;
	check("duplicate-address-detection: freeze permanent",
	      dad_is(DAD("\"freeze\":\"permanent\""), want));
}

static bool mh_is(const char *body, struct zsvc_mh want)
{
	const struct lyd_node *domain;
	struct lyd_node *tree = domain_tree(body, &domain);
	struct zsvc_mh got;

	zsvc_resolve_mh(domain, &got);
	lyd_free_all(tree);
	return tree && domain && got.ead_es_route_evi_limit == want.ead_es_route_evi_limit &&
	       got.es_host_routes_use_nhg == want.es_host_routes_use_nhg &&
	       got.ead_evi_receive == want.ead_evi_receive &&
	       got.ead_evi_send == want.ead_evi_send;
}

#define MH(body) "\"multihoming\":{" body "}"

static void mh_cases(void)
{
	const struct zsvc_mh unset = {
		.ead_es_route_evi_limit = ZSVC_MH_EAD_ES_EVI_LIMIT,
		.es_host_routes_use_nhg = true,
		.ead_evi_receive = true,
		.ead_evi_send = true,
	};
	struct zsvc_mh want;

	check("multihoming: unset, limit 128, everything enabled", mh_is(NULL, unset));
	want = unset;
	want.ead_es_route_evi_limit = 16;
	check("multihoming: ead-es-route-evi-limit 16",
	      mh_is(MH("\"ead-es-route-evi-limit\":16"), want));
	want = unset;
	want.es_host_routes_use_nhg = false;
	check("multihoming: es-host-routes-use-nexthop-group disable",
	      mh_is(MH("\"es-host-routes-use-nexthop-group\":\"disable\""), want));
	check("multihoming: es-host-routes-use-nexthop-group enable",
	      mh_is(MH("\"es-host-routes-use-nexthop-group\":\"enable\""), unset));
	want = unset;
	want.ead_evi_receive = false;
	check("multihoming: ead-evi-receive disable",
	      mh_is(MH("\"ead-evi-receive\":\"disable\""), want));
	check("multihoming: ead-evi-receive enable",
	      mh_is(MH("\"ead-evi-receive\":\"enable\""), unset));
	want = unset;
	want.ead_evi_send = false;
	check("multihoming: ead-evi-send disable", mh_is(MH("\"ead-evi-send\":\"disable\""), want));
	check("multihoming: ead-evi-send enable", mh_is(MH("\"ead-evi-send\":\"enable\""), unset));
}

/* gateway-ip-resolution mode: each value of a tenant's entry with each of its domain */
static void gateway_mode_cases(void)
{
	static const struct {
		const char *name;
		enum zsvc_gateway_mode mode;
	} modes[] = {
		{ NULL, ZSVC_GATEWAY_EXTENDED },
		{ "disabled", ZSVC_GATEWAY_DISABLED },
		{ "strict", ZSVC_GATEWAY_STRICT },
		{ "extended", ZSVC_GATEWAY_EXTENDED },
	};
	char domain[96], ipvrf[128], name[128];

	for (size_t i = 0; i < array_size(modes) * array_size(modes); i++) {
		const size_t t = i / array_size(modes), d = i % array_size(modes);
		const char *level = modes[t].name   ? "tenant"
				    : modes[d].name ? "domain"
						    : "default";
		const char *from = "";
		struct lyd_node *tree;
		bool ok;

		snprintfrr(domain, sizeof(domain), "\"gateway-ip-resolution\":{\"mode\":\"%s\"}",
			   modes[d].name ? modes[d].name : "");
		snprintfrr(ipvrf, sizeof(ipvrf),
			   "\"ip-prefix-routes\":{\"gateway-ip-resolution\":{\"mode\":\"%s\"}}",
			   modes[t].name ? modes[t].name : "");
		tree = tree_of(NULL, modes[d].name ? domain : NULL, NULL,
			       modes[t].name ? ipvrf : "", NULL);
		ok = tree &&
		     zsvc_resolve_gateway_mode(node_at(tree, X_T1), "dc", &from) ==
			     (modes[t].name ? modes[t].mode : modes[d].mode) &&
		     !strcmp(from, level);
		lyd_free_all(tree);
		snprintfrr(name, sizeof(name), "gateway-ip-resolution: tenant %s, domain %s",
			   modes[t].name ? modes[t].name : "unset",
			   modes[d].name ? modes[d].name : "unset");
		check(name, ok);
	}
}

static int soo_of(const char *body)
{
	const struct lyd_node *domain;
	struct lyd_node *tree = domain_tree(body, &domain);
	bool got = zsvc_resolve_macvrf_soo(domain) != NULL;

	lyd_free_all(tree);
	return tree && domain ? got : -1;
}

static int subnet_of(const char *bd)
{
	struct lyd_node *tree = tree_of(NULL, NULL, NULL, NULL, bd);
	const struct lyd_node *entry = node_at(tree, X_BD);
	bool got = zsvc_resolve_advertise_subnet(entry);

	lyd_free_all(tree);
	return tree && entry ? got : -1;
}

static void leaf_cases(void)
{
	gateway_mode_cases();

	check("mac-vrf-site-of-origin: unset, none", soo_of(NULL) == 0);
	check("mac-vrf-site-of-origin: written",
	      soo_of("\"mac-vrf-site-of-origin\":{\"as2\":{\"global-admin\":65000,\"local-admin\":1}}") ==
		      1);

	check("advertise-subnet-prefix-route: unset, disable", subnet_of("") == 0);
	check("advertise-subnet-prefix-route: enable",
	      subnet_of("\"advertise-subnet-prefix-route\":\"enable\"") == 1);
	check("advertise-subnet-prefix-route: disable",
	      subnet_of("\"advertise-subnet-prefix-route\":\"disable\"") == 0);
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

	rt2_cases();
	flooding_cases();
	immutable_cases();
	format_cases();
	autort_cases();
	dad_cases();
	mh_cases();
	leaf_cases();

	printf("end.\n");

	cmd_terminate();
	vty_terminate();
	nb_terminate();
	yang_terminate();
	event_master_free(master);
	return failed;
}
