// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The references of the route-maps a binding of the BGP model names, as
 * mgmtd and bgpd check them (bgp_model_instance_rules()), on trees of the
 * real schema (frr-route-map, frr-filter, frr-bgp-policy, frr-bgp and the
 * clauses of frr-bgp-route-map and frr-ospf-route-map):
 * - a list a clause names exists, of the kind and the family of the clause;
 * - a called map exists, and the calls form no cycle and stay within the
 *   depth the library applies;
 * - a set clause the binding never applies is refused;
 * - a map no binding of the model names is not checked;
 * - a change of a list alone runs the check (the delete of a list a bound
 *   map names is refused).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "command.h"
#include "debug.h"
#include "filter.h"
#include "frrevent.h"
#include "lib_vty.h"
#include "northbound.h"
#include "printfrr.h"
#include "routemap.h"
#include "routemap_clauses.h"
#include "vty.h"
#include "yang.h"

#include "bgpd/bgp_model.h"
#include "bgpd/bgp_model_policy_refs.h"

static struct event_loop *master;

/* The clause modules as mgmtd loads them: the schema, no callbacks. */
static const struct frr_yang_module_info bgp_route_map_schema = {
	.name = "frr-bgp-route-map",
	.ignore_cfg_cbs = true,
	.nodes = { { .xpath = NULL } },
};

static const struct frr_yang_module_info ospf_route_map_schema = {
	.name = "frr-ospf-route-map",
	.ignore_cfg_cbs = true,
	.nodes = { { .xpath = NULL } },
};

static const struct frr_yang_module_info *const modules[] = {
	&frr_filter_cli_info,	&frr_route_map_cli_info, &bgp_route_map_schema,
	&ospf_route_map_schema, &frr_bgp_cli_info,	 &frr_bgp_policy_cli_info,
};

static int failed;

/* tmpl with each %s in it replaced by value: the templates are data */
static void fill(char *out, size_t size, const char *tmpl, const char *value)
{
	size_t len = 0;

	for (; *tmpl && len + 1 < size; tmpl++) {
		if (tmpl[0] == '%' && tmpl[1] == 's') {
			len += strlcpy(out + len, value, size - len);
			if (len >= size)
				len = size - 1;
			tmpl++;
			continue;
		}
		out[len++] = *tmpl;
	}
	out[len] = '\0';
}

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/*
 * The parts of a tree: the route-maps (the items of the list), the
 * content of frr-filter:lib and of frr-bgp-policy:bgp-policy, and the
 * BGP of vrf default after its AS.
 */
struct parts {
	const char *maps;
	const char *filter;
	const char *policy;
	const char *bgp;
	/* the content of /frr-bgp:bgp, NULL for none */
	const char *top;
	/* vrf entries after vrf default, each with a comma in front */
	const char *vrfs;
	/* the services, the domain over vrf default, NULL for none */
	const char *svc;
};

/* r2's IPv4 unicast settings family in vrf default */
#define NEIGHBOR_AF(family)                                                                       \
	",\"neighbor\":[{\"address\":\"192.0.2.2\",\"remote-as\":65002,"                          \
	"\"address-family\":{\"ipv4-unicast\":{" family "}}}]"
#define IMPORT_M NEIGHBOR_AF("\"import-route-map\":\"M\"")

#define MATCH(condition, value)                                                                   \
	"{\"condition\":\"" condition "\",\"rmap-match-condition\":{" value "}}"
#define SET(action, value)    "{\"action\":\"" action "\",\"rmap-set-action\":{" value "}}"
#define ENTRY(sequence, body) "{\"sequence\":" #sequence ",\"action\":\"permit\"" body "}"
#define MATCHES(items)	      ",\"match-condition\":[" items "]"
#define SETS(items)	      ",\"set-action\":[" items "]"
#define CALL(name)	      ",\"call\":\"" name "\""
#define MAP(name, entries)    "{\"name\":\"" name "\",\"entry\":[" entries "]}"

#define COMM_LIST(name)                                                                           \
	MATCH("frr-bgp-route-map:match-community",                                                \
	      "\"frr-bgp-route-map:comm-list\":{\"comm-list-name\":\"" name "\"}")
#define PREFIX_LIST(name) MATCH("frr-route-map:ipv4-prefix-list", "\"list-name\":\"" name "\"")
#define LOCAL_PREF                                                                                \
	SET("frr-bgp-route-map:set-local-preference", "\"frr-bgp-route-map:local-pref\":\"200\"")
#define METRIC_TYPE                                                                               \
	SET("frr-ospf-route-map:metric-type", "\"frr-ospf-route-map:metric-type\":\"type-1\"")

/* a list of frr-bgp-policy has an entry at least */
#define REGEX_ENTRY "\"entry\":[{\"sequence\":5,\"action\":\"permit\",\"regex\":\"_1_\"}]"
#define CLIST(name)                                                                               \
	"\"community-list\":[{\"name\":\"" name "\",\"type\":\"expanded\"," REGEX_ENTRY "}]"
#define PLIST(type, name) "\"prefix-list\":[{\"type\":\"" type "\",\"name\":\"" name "\"}]"
#define ALIST(type, name) "\"access-list\":[{\"type\":\"" type "\",\"name\":\"" name "\"}]"

/* the maps of the cases, one entry 10 each, joined by AND */
#define AND		 ","
#define M_COMM_C	 MAP("M", ENTRY(10, MATCHES(COMM_LIST("C"))))
#define M_PREFIX_P	 MAP("M", ENTRY(10, MATCHES(PREFIX_LIST("P"))))
#define N_COMM_C	 MAP("N", ENTRY(10, MATCHES(COMM_LIST("C"))))
#define N_PREFIX_P	 MAP("N", ENTRY(10, MATCHES(PREFIX_LIST("P"))))
#define CALLS(map, name) MAP(map, ENTRY(10, CALL(name)))

/* a conditional advertisement of the maps M and N, condition sense */
#define COND_ADV(sense)                                                                           \
	"\"conditional-advertisement\":{\"advertise-route-map\":\"M\",\"condition\":\"" sense     \
	"\",\"condition-route-map\":\"N\"}"
#define COND_ALONE                                                                                \
	"address-family/ipv4-unicast/conditional-advertisement: condition and "                   \
	"condition-route-map are set only beside advertise-route-map"

#define NOT_BUILT "this setting is not built yet in bgpd, remove it from the configuration"

/* The JSON of parts into buf. */
static void json_of(const struct parts *parts, char *buf, size_t size)
{
	snprintfrr(buf, size,
		   "{\"frr-route-map:lib\":{\"route-map\":[%s]},\"frr-filter:lib\":{%s},\"frr-bgp-policy:bgp-policy\":{%s}%s%s%s,\"frr-vrf:vrf\":[{\"name\":\"default\",\"type\":\"shared\",\"frr-bgp:bgp\":{\"autonomous-system\":65001%s}}%s]%s%s}",
		   parts->maps, parts->filter ? parts->filter : "",
		   parts->policy ? parts->policy : "", parts->top ? ",\"frr-bgp:bgp\":{" : "",
		   parts->top ? parts->top : "", parts->top ? "}" : "",
		   parts->bgp ? parts->bgp : "", parts->vrfs ? parts->vrfs : "",
		   parts->svc ? ",\"frr-services:services\":" : "", parts->svc ? parts->svc : "");
}

/* A validated tree of parts, as mgmtd holds a candidate. */
static struct nb_config *config_of(const struct parts *parts)
{
	struct lyd_node *dnode = NULL;
	char json[8192];

	json_of(parts, json, sizeof(json));
	if (lyd_parse_data_mem(ly_native_ctx, json, LYD_JSON, LYD_PARSE_STRICT,
			       LYD_VALIDATE_NO_STATE, &dnode)) {
		printf("cannot parse %s: %s\n", json, ly_last_errmsg());
		exit(1);
	}
	return nb_config_new(dnode);
}

/*
 * Whether the rules took the tree or refused it only because the
 * binding (a leaf named leaf) is not built yet: the references passed.
 */
static bool references_passed(int ret, const char *errmsg, const char *leaf)
{
	if (ret == NB_OK)
		return true;
	return strstr(errmsg, NOT_BUILT) && strstr(errmsg, leaf);
}

/* The rules on the tree of parts: the result, the text in errmsg. */
static int rules_on(const struct parts *parts, char *errmsg, size_t size)
{
	struct nb_config *config = config_of(parts);
	int ret;

	errmsg[0] = '\0';
	ret = bgp_model_instance_rules(config, NULL, errmsg, size);
	nb_config_free(config);
	return ret;
}

/* The references of parts pass; leaf: the name of the binding's leaf. */
static void accepted(const char *name, const struct parts *parts, const char *leaf)
{
	char errmsg[1024];
	bool ok = references_passed(rules_on(parts, errmsg, sizeof(errmsg)), errmsg, leaf);

	if (!ok)
		printf("refused: %s\n", errmsg);
	check(name, ok);
}

/* The rules refuse the tree of parts with exactly want. */
static void refused(const char *name, const struct parts *parts, const char *want)
{
	char errmsg[1024];
	bool ok = rules_on(parts, errmsg, sizeof(errmsg)) == NB_ERR_VALIDATION &&
		  !strcmp(errmsg, want);

	if (!ok)
		printf("got '%s' where '%s' was due\n", errmsg, want);
	check(name, ok);
}

/*
 * The validation of the modules mgmtd runs on a commit from the tree of
 * before to the tree of after: only the modules whose nodes changed, or
 * whose validate_on names a changed node, run their rules.
 */
static int commit_on(const struct parts *before, const struct parts *after, char *errmsg,
		     size_t size)
{
	struct nb_config *running = config_of(before);
	struct nb_config *candidate = config_of(after);
	struct nb_config_cbs changes = { 0 };
	int ret;

	RB_INIT(nb_config_cbs, &changes);
	nb_config_diff(running, candidate, &changes);
	errmsg[0] = '\0';
	ret = nb_candidate_validate_modules(NULL, candidate, &changes, errmsg, size);
	nb_config_diff_del_changes(&changes);
	nb_config_free(candidate);
	nb_config_free(running);
	return ret;
}

/*
 * The references of the bindings of the BGP of vrf default: lists,
 * calls, set clauses, and maps no binding names.
 */
static void reference_cases(void)
{
	struct parts parts = {
		.maps = M_COMM_C,
		.bgp = IMPORT_M,
	};

	refused("refs: the community-list an import map names does not exist", &parts,
		"route-map M entry 10 names community-list C, which does not exist");
	parts.policy = CLIST("C");
	accepted("refs: the community-list an import map names exists", &parts, "import-route-map");
	parts.policy = CLIST("D");
	refused("refs: another community-list than the one named exists", &parts,
		"route-map M entry 10 names community-list C, which does not exist");

	parts = (struct parts){
		.maps = M_PREFIX_P,
		.filter = PLIST("ipv6", "P"),
		.bgp = IMPORT_M,
	};
	refused("refs: an IPv6 prefix-list named by match ip address prefix-list", &parts,
		"route-map M entry 10 names ipv4 prefix-list P, which does not exist");
	parts.filter = ALIST("ipv4", "P");
	refused("refs: an IPv4 access-list named by match ip address prefix-list", &parts,
		"route-map M entry 10 names ipv4 prefix-list P, which does not exist");
	parts.filter = PLIST("ipv4", "P");
	accepted("refs: the IPv4 prefix-list named by match ip address prefix-list", &parts,
		 "import-route-map");

	parts = (struct parts){
		.maps = M_PREFIX_P AND N_COMM_C,
		.filter = PLIST("ipv4", "P"),
		.bgp = IMPORT_M,
	};
	accepted("refs: a map no binding names may name a list that does not exist", &parts,
		 "import-route-map");
	parts.bgp = NEIGHBOR_AF("\"import-route-map\":\"N\"");
	refused("refs: the same map bound is checked", &parts,
		"route-map N entry 10 names community-list C, which does not exist");

	parts = (struct parts){
		.maps = M_COMM_C,
		.bgp = ",\"group\":[{\"name\":\"G\",\"address-family\":{\"ipv4-unicast\":{\"import-route-map\":\"M\"}}}]",
	};
	refused("refs: the import map of a group", &parts,
		"route-map M entry 10 names community-list C, which does not exist");
	parts.bgp = NULL;
	parts.top = "\"view\":[{\"name\":\"v1\",\"autonomous-system\":65010" IMPORT_M "}]";
	refused("refs: the import map of a neighbor of a view", &parts,
		"route-map M entry 10 names community-list C, which does not exist");
	parts.top = NULL;
	parts.vrfs = ",{\"name\":\"t1\",\"frr-bgp:bgp\":{\"autonomous-system\":65003" IMPORT_M "}}";
	refused("refs: the import map of a neighbor of a tenant", &parts,
		"route-map M entry 10 names community-list C, which does not exist");
}

/* The calls of a bound map. */
static void call_cases(void)
{
	char maps[4096];
	char want[256];
	struct parts parts = {
		.maps = CALLS("M", "M2") AND CALLS("M2", "M"),
		.bgp = IMPORT_M,
	};
	size_t len;
	int at;

	refused("calls: M calls M2, M2 calls M", &parts,
		"route-map M2 entry 10 calls route-map M, a call cycle");
	parts.maps = CALLS("M", "M");
	refused("calls: M calls itself", &parts,
		"route-map M entry 10 calls route-map M, a call cycle");
	parts.maps = CALLS("M", "M2");
	refused("calls: M calls M2, which does not exist", &parts,
		"route-map M entry 10 calls route-map M2, which does not exist");
	/* M calls M2 and M4, M2 calls M4, M4 calls M5: no cycle */
	parts.maps = MAP("M", ENTRY(10, CALL("M2")) AND ENTRY(20, CALL("M4")))
		AND CALLS("M2", "M4") AND CALLS("M4", "M5") AND MAP("M5", ENTRY(10, ""));
	accepted("calls: two paths to one map, no cycle", &parts, "import-route-map");
	parts.maps = CALLS("M", "M2") AND MAP("M2", ENTRY(10, MATCHES(COMM_LIST("C"))));
	refused("calls: the list of a called map does not exist", &parts,
		"route-map M2 entry 10 names community-list C, which does not exist");

	/* a chain of maps R0 .. Rn, R0 bound: R0 calls R1 and so on */
	for (int depth = RMAP_RECURSION_LIMIT; depth <= RMAP_RECURSION_LIMIT + 1; depth++) {
		len = strlcpy(maps, "", sizeof(maps));
		for (at = 0; at <= depth; at++) {
			char call[64] = "";

			if (at < depth)
				snprintfrr(call, sizeof(call), ",\"call\":\"R%d\"", at + 1);
			len += snprintfrr(maps + len, sizeof(maps) - len,
					  "%s{\"name\":\"R%d\",\"entry\":[{\"sequence\":10,\"action\":\"permit\"%s}]}",
					  at ? "," : "", at, call);
		}
		parts.maps = maps;
		parts.bgp = NEIGHBOR_AF("\"import-route-map\":\"R0\"");
		if (depth == RMAP_RECURSION_LIMIT) {
			accepted("calls: a chain of as many calls as a route-map applies", &parts,
				 "import-route-map");
			continue;
		}
		snprintfrr(want, sizeof(want),
			   "route-map R%d entry 10 calls route-map R%d, deeper than the %d nested calls a route-map applies",
			   depth - 1, depth, RMAP_RECURSION_LIMIT);
		refused("calls: a chain of one call more", &parts, want);
	}
}

/* The set clauses the context of a binding applies. */
static void set_cases(void)
{
	struct parts parts = {
		.maps = CALLS("M", "M2") AND MAP("M2", ENTRY(10, SETS(LOCAL_PREF AND METRIC_TYPE))),
		.bgp = IMPORT_M,
	};

	refused("sets: an OSPF set in a map an import map calls", &parts,
		"route-map M2 entry 10: frr-ospf-route-map:metric-type is never applied in a bgp-import map");
	parts.maps = CALLS("M", "M2") AND MAP("M2", ENTRY(10, SETS(LOCAL_PREF)));
	accepted("sets: a BGP set in a map an import map calls", &parts, "import-route-map");

	parts.maps = MAP("M3", ENTRY(10, SETS(LOCAL_PREF)));
	parts.bgp = NEIGHBOR_AF("\"allow-own-as\":1,\"allow-own-as-route-map\":\"M3\"");
	refused("sets: a set in an allow-own-as map", &parts,
		"route-map M3 entry 10: frr-bgp-route-map:set-local-preference is never applied in a bgp-allow-own-as map");
	parts.maps = MAP("M3", ENTRY(10, MATCHES(PREFIX_LIST("P"))));
	parts.filter = PLIST("ipv4", "P");
	accepted("sets: a match alone in an allow-own-as map", &parts, "allow-own-as-route-map");

	parts.maps = MAP("M", ENTRY(10, SETS(LOCAL_PREF)));
	parts.filter = NULL;
	parts.bgp = ",\"address-family\":{\"ipv4-unicast\":{\"rib-route-map\":\"M\"}}";
	refused("sets: a local-preference set in a RIB map", &parts,
		"route-map M entry 10: frr-bgp-route-map:set-local-preference is never applied in a bgp-rib map");

	/* the routes of a met condition go in the form the advertise map gives them */
	parts.maps = MAP("M", ENTRY(10, SETS(LOCAL_PREF))) AND N_PREFIX_P;
	parts.filter = PLIST("ipv4", "P");
	parts.bgp = NEIGHBOR_AF(COND_ADV("exist"));
	accepted("sets: a set in an advertise map", &parts, "advertise-route-map");
	parts.maps = M_PREFIX_P AND MAP("N", ENTRY(10, SETS(LOCAL_PREF)));
	refused("sets: a set in a condition map", &parts,
		"route-map N entry 10: frr-bgp-route-map:set-local-preference is never applied in a bgp-condition map");
}

/*
 * The export map of the IP prefix routes of t1's IP-VRF in the domain dc
 * (family ipv4): its references and its sets, in the context of the EVPN
 * export.
 */
#define IPVRF_EXPORT_M                                                                                \
	",{\"name\":\"t1\",\"type\":\"tenant\",\"frr-services:l3vpn\":{\"domain\":[{\"name\":\"dc\"," \
	"\"evpn\":{\"l3vni\":4001,\"ip-prefix-routes\":{\"ipv4\":{\"advertise\":\"enable\","          \
	"\"export-route-map\":\"M\"}}}}]}}"
/* the domain dc over vrf default */
#define SVC_DC                                                                                    \
	"{\"domain\":[{\"name\":\"dc\",\"underlay-vrf\":\"default\",\"transport\":{\"vxlan\":{}}}]}"

static void evpn_export_cases(void)
{
	struct parts parts = {
		.maps = M_COMM_C,
		.vrfs = IPVRF_EXPORT_M,
		.svc = SVC_DC,
	};

	refused("evpn: the community-list an IP-VRF's export map names does not exist", &parts,
		"route-map M entry 10 names community-list C, which does not exist");
	parts.policy = CLIST("C");
	accepted("evpn: the community-list an IP-VRF's export map names exists", &parts,
		 "export-route-map");
	parts.policy = NULL;
	parts.maps = CALLS("M", "M2") AND MAP("M2", ENTRY(10, SETS(LOCAL_PREF AND METRIC_TYPE)));
	refused("evpn: an OSPF set in a map an IP-VRF's export map calls", &parts,
		"route-map M2 entry 10: frr-ospf-route-map:metric-type is never applied in a bgp-evpn-export map");
	parts.maps = MAP("M", ENTRY(10, SETS(LOCAL_PREF)));
	accepted("evpn: a BGP set in an IP-VRF's export map", &parts, "export-route-map");
}

/* The kind of the list of row in the texts of the rule: "ipv4 prefix-list". */
static void kind_text(const struct routemap_clause *row, char *buf, size_t size)
{
	static const char *const types[] = {
		[ROUTEMAP_LIST_TYPE_NONE] = "",
		[ROUTEMAP_LIST_TYPE_IPV4] = "ipv4 ",
		[ROUTEMAP_LIST_TYPE_IPV6] = "ipv6 ",
		[ROUTEMAP_LIST_TYPE_MAC] = "mac ",
	};
	static const char *const kinds[] = {
		[ROUTEMAP_LIST_ACCESS] = "access-list",
		[ROUTEMAP_LIST_PREFIX] = "prefix-list",
		[ROUTEMAP_LIST_AS_PATH] = "as-path-list",
		[ROUTEMAP_LIST_COMMUNITY] = "community-list",
		[ROUTEMAP_LIST_LARGE_COMMUNITY] = "large-community-list",
		[ROUTEMAP_LIST_EXTCOMMUNITY] = "extended-community-list",
	};

	snprintfrr(buf, size, "%s%s", types[row->list_type], kinds[row->list]);
}

/* The list L of the kind of row, as the content of frr-filter:lib or frr-bgp-policy. */
static void list_json(const struct routemap_clause *row, char *buf, size_t size)
{
	static const char *const types[] = {
		[ROUTEMAP_LIST_TYPE_IPV4] = "ipv4",
		[ROUTEMAP_LIST_TYPE_IPV6] = "ipv6",
		[ROUTEMAP_LIST_TYPE_MAC] = "mac",
	};

	switch (row->list) {
	case ROUTEMAP_LIST_ACCESS:
	case ROUTEMAP_LIST_PREFIX:
		snprintfrr(buf, size, "\"%s\":[{\"type\":\"%s\",\"name\":\"L\"}]",
			   row->list == ROUTEMAP_LIST_ACCESS ? "access-list" : "prefix-list",
			   types[row->list_type]);
		break;
	case ROUTEMAP_LIST_AS_PATH:
		snprintfrr(buf, size, "\"as-path-list\":[{\"name\":\"L\"," REGEX_ENTRY "}]");
		break;
	case ROUTEMAP_LIST_COMMUNITY:
	case ROUTEMAP_LIST_LARGE_COMMUNITY:
	case ROUTEMAP_LIST_EXTCOMMUNITY:
		snprintfrr(buf, size,
			   "\"%s\":[{\"name\":\"L\",\"type\":\"expanded\"," REGEX_ENTRY "}]",
			   row->list == ROUTEMAP_LIST_COMMUNITY	     ? "community-list"
			   : row->list == ROUTEMAP_LIST_EXTCOMMUNITY ? "extended-community-list"
								     : "large-community-list");
		break;
	case ROUTEMAP_LIST_NONE:
	case ROUTEMAP_LIST_COMMUNITY_ALIAS:
		buf[0] = '\0';
		break;
	}
}

/*
 * The clause of row naming the list L, as an item of match-condition or
 * set-action: its first operand (the name of the list) as nested
 * objects, the first one of the row's module where it is not
 * frr-route-map's.
 */
static void clause_json(const struct routemap_clause *row, char *buf, size_t size)
{
	char path[128], value[512];
	const char *seg, *slash;
	size_t len = strcspn(row->operands, " |");
	int depth = 0;
	size_t at = 0;

	snprintfrr(path, sizeof(path), "%.*s", (int)len, row->operands);
	value[0] = '\0';
	for (seg = path; seg; seg = slash ? slash + 1 : NULL, depth++) {
		slash = strchr(seg, '/');
		len = slash ? (size_t)(slash - seg) : strlen(seg);
		at += snprintfrr(value + at, sizeof(value) - at, "\"%s%s%.*s\":%s",
				 depth || !strcmp(row->module, "frr-route-map") ? "" : row->module,
				 depth || !strcmp(row->module, "frr-route-map") ? "" : ":",
				 (int)len, seg, slash ? "{" : "");
	}
	at += snprintfrr(value + at, sizeof(value) - at, "\"%sL\"",
			 CHECK_FLAG(row->flags, ROUTEMAP_CLAUSE_F_LIST_FORM)
				 ? "as-path-access-list "
				 : "");
	for (; depth > 1; depth--)
		at += snprintfrr(value + at, sizeof(value) - at, "}");
	snprintfrr(buf, size, "\"%s\":[{\"%s\":\"%s:%s\",\"%s\":{%s}}]",
		   row->kind == ROUTEMAP_CLAUSE_SET ? "set-action" : "match-condition",
		   row->kind == ROUTEMAP_CLAUSE_SET ? "action" : "condition", row->module,
		   row->identity,
		   row->kind == ROUTEMAP_CLAUSE_SET ? "rmap-set-action" : "rmap-match-condition",
		   value);
}

/*
 * Every clause of frr-route-map and frr-bgp-route-map that bgpd applies
 * and that names a list: taken with its list, refused without it.
 */
static void row_cases(void)
{
	unsigned int rows[2] = { 0 }, taken = 0, refusals = 0;
	char clause[1024], map[1200], list[256], kind[64], want[256], errmsg[1024];
	const struct routemap_clause *row;
	struct parts parts = { .maps = map, .bgp = IMPORT_M };
	size_t i;
	int ret;

	for (i = 0; i < routemap_clauses_count; i++) {
		bool common;

		row = &routemap_clauses[i];
		common = !strcmp(row->module, "frr-route-map");
		if (row->list == ROUTEMAP_LIST_NONE || row->list == ROUTEMAP_LIST_COMMUNITY_ALIAS ||
		    !(row->daemons & ROUTEMAP_DAEMON_BGPD) ||
		    (!common && strcmp(row->module, "frr-bgp-route-map")))
			continue;
		rows[common]++;
		clause_json(row, clause, sizeof(clause));
		snprintfrr(map, sizeof(map),
			   "{\"name\":\"M\",\"entry\":[{\"sequence\":10,\"action\":\"permit\",%s}]}",
			   clause);
		list_json(row, list, sizeof(list));
		kind_text(row, kind, sizeof(kind));

		parts.filter = row->list <= ROUTEMAP_LIST_PREFIX ? list : NULL;
		parts.policy = row->list > ROUTEMAP_LIST_PREFIX ? list : NULL;
		ret = rules_on(&parts, errmsg, sizeof(errmsg));
		if (references_passed(ret, errmsg, "import-route-map"))
			taken++;
		else
			printf("%s:%s with its list: refused: %s\n", row->module, row->identity,
			       errmsg);

		parts.filter = NULL;
		parts.policy = NULL;
		snprintfrr(want, sizeof(want),
			   "route-map M entry 10 names %s L, which does not exist", kind);
		ret = rules_on(&parts, errmsg, sizeof(errmsg));
		if (ret == NB_ERR_VALIDATION && !strcmp(errmsg, want))
			refusals++;
		else
			printf("%s:%s without its list: got '%s' where '%s' was due\n",
			       row->module, row->identity, errmsg, want);
	}
	printf("   %u rows of frr-route-map, %u of frr-bgp-route-map\n", rows[1], rows[0]);
	check("rows: every clause of the two modules that names a list is taken with its list",
	      rows[0] && rows[1] && taken == rows[0] + rows[1]);
	check("rows: every clause of the two modules that names a list is refused without it",
	      rows[0] && rows[1] && refusals == rows[0] + rows[1]);
}

/* A change of a list alone runs the rules, as mgmtd validates a commit. */
static void delete_cases(void)
{
	struct parts before = {
		.maps = M_COMM_C AND N_PREFIX_P,
		.filter = PLIST("ipv4", "P"),
		.policy = CLIST("C"),
		.bgp = IMPORT_M,
	};
	struct parts after = before;
	char errmsg[1024];
	int ret;

	after.policy = NULL;
	ret = commit_on(&before, &after, errmsg, sizeof(errmsg));
	if (ret != NB_ERR_VALIDATION)
		printf("got %d '%s'\n", ret, errmsg);
	check("delete: the community-list a bound map names",
	      ret == NB_ERR_VALIDATION &&
		      !strcmp(errmsg,
			      "route-map M entry 10 names community-list C, which does not exist"));

	after = before;
	after.filter = NULL;
	ret = commit_on(&before, &after, errmsg, sizeof(errmsg));
	if (!references_passed(ret, errmsg, "import-route-map"))
		printf("got %d '%s'\n", ret, errmsg);
	check("delete: the prefix-list only a map no binding names names",
	      references_passed(ret, errmsg, "import-route-map"));
	/* the binding is not built: the rules of the instances would refuse it */
	check("delete: a commit of policy objects alone runs the references alone", ret == NB_OK);

	before.bgp = NEIGHBOR_AF("\"import-route-map\":\"N\"");
	after = before;
	after.filter = NULL;
	ret = commit_on(&before, &after, errmsg, sizeof(errmsg));
	check("delete: the prefix-list a bound map names",
	      ret == NB_ERR_VALIDATION &&
		      !strcmp(errmsg,
			      "route-map N entry 10 names ipv4 prefix-list P, which does not exist"));

	after = before;
	after.maps = M_COMM_C AND MAP("N", ENTRY(10, MATCHES(PREFIX_LIST("P")))
						   AND ENTRY(20, CALL("N")));
	ret = commit_on(&before, &after, errmsg, sizeof(errmsg));
	check("edit: an entry of a bound map that calls the map",
	      ret == NB_ERR_VALIDATION &&
		      !strcmp(errmsg, "route-map N entry 20 calls route-map N, a call cycle"));
}

struct binding_count {
	unsigned int bindings;
	unsigned int without_row;
};

/* One node of the schema: a binding has a row of the table. */
static LY_ERR binding_node(struct lysc_node *snode, void *arg, ly_bool *dfs_continue)
{
	struct binding_count *count = arg;
	enum routemap_context context;
	char path[XPATH_MAXLEN];

	if (!bgp_model_policy_binding_is(snode))
		return LY_SUCCESS;
	count->bindings++;
	lysc_path(snode, LYSC_PATH_DATA, path, sizeof(path));
	if (!bgp_model_policy_binding_context(snode, &context)) {
		count->without_row++;
		printf("   no row: %s\n", path);
	} else if (context != ROUTEMAP_CTX_END) {
		printf("   %s: %s\n", path, routemap_contexts[context].name);
	} else {
		printf("   %s: no context\n", path);
	}
	return LY_SUCCESS;
}

/*
 * Every leaf of frr-bgp that names a route-map, in /frr-bgp:bgp and
 * below the vrf entries of frr-services, has its row: a binding the
 * schema gains is a case here before it is taken.
 */
static void binding_table_cases(void)
{
	struct binding_count count = {};
	const char *const names[] = { "frr-bgp", "frr-services" };
	const struct lys_module *module;
	size_t at;

	for (at = 0; at < array_size(names); at++) {
		module = ly_ctx_get_module_implemented(ly_native_ctx, names[at]);
		if (module)
			lysc_module_dfs_full(module, binding_node, &count);
	}
	printf("   %u bindings, %u without a row\n", count.bindings, count.without_row);
	check("bindings: every leaf of frr-bgp that names a route-map has a row of the table",
	      count.bindings && !count.without_row);
}

/* The rules take the tree of parts as it is. */
static void taken(const char *name, const struct parts *parts)
{
	char errmsg[1024];
	bool ok = rules_on(parts, errmsg, sizeof(errmsg)) == NB_OK;

	if (!ok)
		printf("refused: %s\n", errmsg);
	check(name, ok);
}

/*
 * The policy objects the built bindings name: the maps M and N, the
 * prefix-lists P and Q and the access-lists P and Q of both types, the AS
 * path lists P and Q.
 */
#define BOUND_LISTS(kind)                                                                         \
	"\"" kind "\":[{\"type\":\"ipv4\",\"name\":\"P\"},{\"type\":\"ipv4\",\"name\":\"Q\"},"    \
	"{\"type\":\"ipv6\",\"name\":\"P\"},{\"type\":\"ipv6\",\"name\":\"Q\"}]"
#define BOUND_FILTER BOUND_LISTS("prefix-list") "," BOUND_LISTS("access-list")
#define BOUND_POLICY                                                                              \
	"\"as-path-list\":[{\"name\":\"P\"," REGEX_ENTRY "},{\"name\":\"Q\"," REGEX_ENTRY "}]"

/* The families of a neighbor, as bits: which take a binding, which refuse it. */
#define FAM_UNICAST  0x1 /* unicast, multicast and labeled unicast */
#define FAM_VPN	     0x2
#define FAM_EVPN     0x4
#define FAM_FLOWSPEC 0x8

static const struct {
	const char *name;
	unsigned int kind;
} neighbor_families[] = {
	{ "ipv4-unicast", FAM_UNICAST },
	{ "ipv4-multicast", FAM_UNICAST },
	{ "ipv4-labeled-unicast", FAM_UNICAST },
	{ "ipv6-unicast", FAM_UNICAST },
	{ "ipv6-multicast", FAM_UNICAST },
	{ "ipv6-labeled-unicast", FAM_UNICAST },
	{ "ipv4-vpn", FAM_VPN },
	{ "ipv6-vpn", FAM_VPN },
	{ "l2vpn-evpn", FAM_EVPN },
	{ "ipv4-flowspec", FAM_FLOWSPEC },
	{ "ipv6-flowspec", FAM_FLOWSPEC },
};

/* The rules refuse the tree of parts with a text that holds want. */
static void refused_with(const char *name, const struct parts *parts, const char *want)
{
	char errmsg[1024];
	bool ok = rules_on(parts, errmsg, sizeof(errmsg)) == NB_ERR_VALIDATION &&
		  strstr(errmsg, want);

	if (!ok)
		printf("got '%s' where '...%s...' was due\n", errmsg, want);
	check(name, ok);
}

/*
 * A built binding: its name in the texts of the cases, and its JSON in a
 * family with %s for the name of its map or list (first M or P, then N
 * or Q); the families that take it (those whose node of the classic CLI
 * has its command), those whose schema has it but that refuse it as
 * not of the family, and those whose classic node has it but that refuse
 * it as not built.
 */
static const struct {
	const char *name;
	const char *json;
	const char *first;
	const char *second;
	unsigned int in;
	unsigned int not_of;
	unsigned int not_built;
} built_bindings[] = {
	{ "the import map", "\"import-route-map\":\"%s\"", "M", "N",
	  FAM_UNICAST | FAM_VPN | FAM_EVPN | FAM_FLOWSPEC },
	{ "the export map", "\"export-route-map\":\"%s\"", "M", "N",
	  FAM_UNICAST | FAM_VPN | FAM_EVPN | FAM_FLOWSPEC },
	{ "the import prefix-list", "\"import-prefix-list\":\"%s\"", "P", "Q",
	  FAM_UNICAST | FAM_VPN, FAM_EVPN, FAM_FLOWSPEC },
	{ "the export prefix-list", "\"export-prefix-list\":\"%s\"", "P", "Q",
	  FAM_UNICAST | FAM_VPN, FAM_EVPN, FAM_FLOWSPEC },
	{ "the import access-list", "\"import-access-list\":\"%s\"", "P", "Q",
	  FAM_UNICAST | FAM_VPN, FAM_EVPN },
	{ "the export access-list", "\"export-access-list\":\"%s\"", "P", "Q",
	  FAM_UNICAST | FAM_VPN, FAM_EVPN },
	{ "the import AS path list", "\"import-as-path-list\":\"%s\"", "P", "Q",
	  FAM_UNICAST | FAM_VPN | FAM_FLOWSPEC, FAM_EVPN },
	{ "the export AS path list", "\"export-as-path-list\":\"%s\"", "P", "Q",
	  FAM_UNICAST | FAM_VPN | FAM_FLOWSPEC, FAM_EVPN },
	{ "the map of default-originate",
	  "\"default-originate\":{\"enabled\":true,\"route-map\":\"%s\"}", "M", "N", FAM_UNICAST },
	{ "the map of allow-own-as", "\"allow-own-as\":1,\"allow-own-as-route-map\":\"%s\"", "M",
	  "N", FAM_UNICAST | FAM_VPN | FAM_EVPN },
	{ "the unsuppress map", "\"unsuppress-route-map\":\"%s\"", "M", "N", FAM_UNICAST | FAM_VPN,
	  FAM_EVPN },
	{ "the conditional advertisement",
	  "\"conditional-advertisement\":{\"advertise-route-map\":\"%s\",\"condition\":\"exist\","
	  "\"condition-route-map\":\"M\"}",
	  "M", "N", FAM_UNICAST | FAM_VPN, FAM_EVPN },
};

/*
 * Binding i of built_bindings[] is taken at a neighbor in each family
 * that has it and refused as not of the family in each family whose
 * schema has it but not bgpd; it is taken at a group and inherited by
 * its member, at a member over its group's, at a neighbor of a view and
 * of a tenant.
 */
static void built_binding_cases(size_t i)
{
	struct parts parts = {
		.maps = M_PREFIX_P AND N_PREFIX_P,
		.filter = BOUND_FILTER,
		.policy = BOUND_POLICY,
	};
	char first[256], second[256], neighbor[1024], group[1024], name[256], errmsg[1024];
	char want[256];
	bool ok = true, refused_ok = true, unbuilt_ok = true;
	unsigned int kind;
	size_t fam;
	int ret;

	fill(first, sizeof(first), built_bindings[i].json, built_bindings[i].first);
	fill(second, sizeof(second), built_bindings[i].json, built_bindings[i].second);
	for (fam = 0; fam < array_size(neighbor_families); fam++) {
		kind = neighbor_families[fam].kind;
		if (!CHECK_FLAG(built_bindings[i].in | built_bindings[i].not_of |
					built_bindings[i].not_built,
				kind))
			continue;
		snprintfrr(neighbor, sizeof(neighbor),
			   ",\"neighbor\":[{\"address\":\"192.0.2.2\",\"remote-as\":65002,"
			   "\"address-family\":{\"%s\":{%s}}}]",
			   neighbor_families[fam].name, first);
		parts.bgp = neighbor;
		ret = rules_on(&parts, errmsg, sizeof(errmsg));
		if (CHECK_FLAG(built_bindings[i].in, kind)) {
			if (ret != NB_OK) {
				printf("%s refused: %s\n", neighbor_families[fam].name, errmsg);
				ok = false;
			}
			continue;
		}
		snprintfrr(want, sizeof(want), "address-family/%s/", neighbor_families[fam].name);
		if (CHECK_FLAG(built_bindings[i].not_built, kind)) {
			if (ret != NB_ERR_VALIDATION || !strstr(errmsg, want) ||
			    !strstr(errmsg, BGP_MODEL_NOT_BUILT)) {
				printf("%s: got '%s' where not built was due\n",
				       neighbor_families[fam].name, errmsg);
				unbuilt_ok = false;
			}
			continue;
		}
		if (ret != NB_ERR_VALIDATION || !strstr(errmsg, want) ||
		    !strstr(errmsg, BGP_MODEL_NOT_OF_FAMILY)) {
			printf("%s: got '%s' where not of the family was due\n",
			       neighbor_families[fam].name, errmsg);
			refused_ok = false;
		}
	}
	snprintfrr(name, sizeof(name), "built: %s of a neighbor in each family that has it",
		   built_bindings[i].name);
	check(name, ok);
	if (built_bindings[i].not_of) {
		snprintfrr(name, sizeof(name),
			   "built: %s is not of the families whose classic node lacks it",
			   built_bindings[i].name);
		check(name, refused_ok);
	}
	if (built_bindings[i].not_built) {
		snprintfrr(name, sizeof(name),
			   "built: %s is not built in the families whose routes it cannot match",
			   built_bindings[i].name);
		check(name, unbuilt_ok);
	}

	snprintfrr(group, sizeof(group),
		   ",\"group\":[{\"name\":\"G\",\"address-family\":{\"ipv4-unicast\":{%s}}}]"
		   ",\"neighbor\":[{\"address\":\"192.0.2.2\",\"remote-as\":65002,\"group\":\"G\"}]",
		   first);
	parts.bgp = group;
	snprintfrr(name, sizeof(name), "built: %s of a group, inherited by its member",
		   built_bindings[i].name);
	taken(name, &parts);

	snprintfrr(group, sizeof(group),
		   ",\"group\":[{\"name\":\"G\",\"address-family\":{\"ipv4-unicast\":{%s}}}]"
		   ",\"neighbor\":[{\"address\":\"192.0.2.2\",\"remote-as\":65002,\"group\":\"G\","
		   "\"address-family\":{\"ipv4-unicast\":{%s}}}]",
		   first, second);
	snprintfrr(name, sizeof(name), "built: %s of a member over its group's",
		   built_bindings[i].name);
	taken(name, &parts);
	parts.bgp = NULL;

	snprintfrr(neighbor, sizeof(neighbor),
		   "\"view\":[{\"name\":\"v1\",\"autonomous-system\":65010"
		   ",\"neighbor\":[{\"address\":\"192.0.2.2\",\"remote-as\":65002,"
		   "\"address-family\":{\"ipv4-unicast\":{%s}}}]}]",
		   first);
	parts.top = neighbor;
	snprintfrr(name, sizeof(name), "built: %s of a neighbor of a view", built_bindings[i].name);
	taken(name, &parts);
	parts.top = NULL;

	snprintfrr(neighbor, sizeof(neighbor),
		   ",{\"name\":\"t1\",\"frr-bgp:bgp\":{\"autonomous-system\":65003"
		   ",\"neighbor\":[{\"address\":\"192.0.2.2\",\"remote-as\":65002,"
		   "\"address-family\":{\"ipv4-unicast\":{%s}}}]}}",
		   first);
	parts.vrfs = neighbor;
	snprintfrr(name, sizeof(name), "built: %s of a neighbor of a tenant",
		   built_bindings[i].name);
	taken(name, &parts);
}

/*
 * The bindings of built_bindings[] are built, at the neighbor and at its
 * group, in every instance; conditional advertisement in VPN too, in
 * EVPN not.
 */
static void built_cases(void)
{
	struct parts parts = {
		.maps = M_PREFIX_P AND N_PREFIX_P,
		.filter = PLIST("ipv4", "P"),
	};
	char errmsg[1024];
	size_t i;
	bool ok;
	int ret;

	for (i = 0; i < array_size(built_bindings); i++)
		built_binding_cases(i);

	/* one direction takes a prefix-list or an access-list, over the group too */
	parts.filter = BOUND_FILTER;
	parts.bgp = ",\"group\":[{\"name\":\"G\",\"address-family\":{\"ipv4-unicast\":"
		    "{\"import-prefix-list\":\"P\"}}}]"
		    ",\"neighbor\":[{\"address\":\"192.0.2.2\",\"remote-as\":65002,\"group\":\"G\","
		    "\"address-family\":{\"ipv4-unicast\":{\"import-access-list\":\"Q\"}}}]";
	ret = rules_on(&parts, errmsg, sizeof(errmsg));
	ok = ret == NB_ERR_VALIDATION &&
	     strstr(errmsg, "address-family/ipv4-unicast/import-prefix-list: import-prefix-list "
			    "and import-access-list exclude each other");
	if (!ok)
		printf("got '%s'\n", errmsg);
	check("built: a group's import prefix-list and its member's import access-list", ok);
	parts.bgp = ",\"group\":[{\"name\":\"G\",\"address-family\":{\"ipv4-unicast\":"
		    "{\"export-access-list\":\"P\"}}}]"
		    ",\"neighbor\":[{\"address\":\"192.0.2.2\",\"remote-as\":65002,\"group\":\"G\","
		    "\"address-family\":{\"ipv4-unicast\":{\"export-prefix-list\":\"Q\"}}}]";
	ret = rules_on(&parts, errmsg, sizeof(errmsg));
	ok = ret == NB_ERR_VALIDATION &&
	     strstr(errmsg, "address-family/ipv4-unicast/export-prefix-list: export-prefix-list "
			    "and export-access-list exclude each other");
	if (!ok)
		printf("got '%s'\n", errmsg);
	check("built: a group's export access-list and its member's export prefix-list", ok);
	parts.bgp = ",\"neighbor\":[{\"address\":\"192.0.2.2\",\"remote-as\":65002,"
		    "\"address-family\":{\"ipv4-unicast\":{\"import-prefix-list\":\"P\","
		    "\"export-access-list\":\"Q\"}}}]";
	taken("built: an import prefix-list beside an export access-list", &parts);

	/* the map of default-originate goes with default-originate enabled */
	parts.bgp = NEIGHBOR_AF("\"default-originate\":{\"route-map\":\"M\"}");
	ret = rules_on(&parts, errmsg, sizeof(errmsg));
	ok = ret == NB_ERR_VALIDATION &&
	     strstr(errmsg, "address-family/ipv4-unicast/default-originate/route-map: "
			    "needs default-originate/enabled true");
	if (!ok)
		printf("got '%s'\n", errmsg);
	check("built: the map of default-originate without default-originate", ok);
	parts.bgp = NEIGHBOR_AF("\"default-originate\":{\"enabled\":false,\"route-map\":\"M\"}");
	ret = rules_on(&parts, errmsg, sizeof(errmsg));
	ok = ret == NB_ERR_VALIDATION &&
	     strstr(errmsg, "address-family/ipv4-unicast/default-originate/route-map: "
			    "needs default-originate/enabled true");
	if (!ok)
		printf("got '%s'\n", errmsg);
	check("built: the map of default-originate with default-originate disabled", ok);
	parts.bgp =
		",\"group\":[{\"name\":\"G\",\"address-family\":{\"ipv4-unicast\":"
		"{\"default-originate\":{\"enabled\":true}}}}]"
		",\"neighbor\":[{\"address\":\"192.0.2.2\",\"remote-as\":65002,\"group\":\"G\","
		"\"address-family\":{\"ipv4-unicast\":{\"default-originate\":{\"route-map\":\"M\"}}}}]";
	taken("built: the map of default-originate of a member, enabled by its group", &parts);

	/* the map of allow-own-as goes with allow-own-as */
	parts.bgp = NEIGHBOR_AF("\"allow-own-as-route-map\":\"M\"");
	ret = rules_on(&parts, errmsg, sizeof(errmsg));
	ok = ret == NB_ERR_VALIDATION &&
	     strstr(errmsg,
		    "address-family/ipv4-unicast/allow-own-as-route-map: needs allow-own-as");
	if (!ok)
		printf("got '%s'\n", errmsg);
	check("built: the map of allow-own-as without allow-own-as", ok);
	parts.bgp = ",\"group\":[{\"name\":\"G\",\"address-family\":{\"ipv4-unicast\":"
		    "{\"allow-own-as\":\"origin\"}}}]"
		    ",\"neighbor\":[{\"address\":\"192.0.2.2\",\"remote-as\":65002,\"group\":\"G\","
		    "\"address-family\":{\"ipv4-unicast\":{\"allow-own-as-route-map\":\"M\"}}}]";
	taken("built: the map of allow-own-as of a member, allow-own-as from its group", &parts);
	parts.bgp = ",\"neighbor\":[{\"address\":\"192.0.2.2\",\"remote-as\":65002,"
		    "\"address-family\":{\"ipv4-vpn\":{\"allow-own-as\":2,"
		    "\"allow-own-as-route-map\":\"M\"},\"ipv4-unreachability\":"
		    "{\"allow-own-as\":2,\"allow-own-as-route-map\":\"M\"}}}]";
	taken("built: the map of allow-own-as in VPN and unreachability", &parts);
	parts.filter = PLIST("ipv4", "P");

	/* conditional advertisement: unicast, multicast, labeled unicast and VPN */
	parts.bgp = ",\"neighbor\":[{\"address\":\"192.0.2.2\",\"remote-as\":65002,"
		    "\"address-family\":{\"ipv4-vpn\":{" COND_ADV(
			    "exist") "},"
				     "\"ipv6-vpn\":{" COND_ADV("non-exist") "}}}]";
	taken("built: the conditional advertisement in VPN", &parts);
	parts.bgp = ",\"neighbor\":[{\"address\":\"192.0.2.2\",\"remote-as\":65002,"
		    "\"address-family\":{\"l2vpn-evpn\":{" COND_ADV("exist") "}}}]";
	refused_with("built: the conditional advertisement in EVPN is not", &parts,
		     "/address-family/l2vpn-evpn/conditional-advertisement/advertise-route-map: " BGP_MODEL_NOT_OF_FAMILY);

	/* the condition goes with the advertise-map of its layer */
	parts.bgp = NEIGHBOR_AF("\"conditional-advertisement\":{\"condition\":\"exist\","
				"\"condition-route-map\":\"N\"}");
	refused_with("built: the condition without an advertise-map", &parts, COND_ALONE);
	parts.bgp = NEIGHBOR_AF("\"conditional-advertisement\":{\"condition\":\"non-exist\"}");
	refused_with("built: the sense of a condition without an advertise-map", &parts,
		     COND_ALONE);
	parts.bgp = ",\"group\":[{\"name\":\"G\",\"address-family\":{\"ipv4-unicast\":"
		    "{\"conditional-advertisement\":{\"condition-route-map\":\"N\"}}}}]";
	refused_with("built: the condition of a group without an advertise-map", &parts,
		     COND_ALONE);
	parts.bgp =
		",\"group\":[{\"name\":\"G\",\"address-family\":{\"ipv4-unicast\":"
		"{" COND_ADV(
			"exist") "}}}]"
				 ",\"neighbor\":[{\"address\":\"192.0.2.2\",\"remote-as\":65002,\"group\":\"G\","
				 "\"address-family\":{\"ipv4-unicast\":{\"conditional-advertisement\":"
				 "{\"condition-route-map\":\"N\"}}}}]";
	refused_with("built: a member's condition without an advertise-map, its group's whole",
		     &parts, COND_ALONE);
}

/* the kinds of instance a binding of a family is in */
#define IN_BASE	  0x1
#define IN_VIEW	  0x2
#define IN_TENANT 0x4
#define IN_ALL	  (IN_BASE | IN_VIEW | IN_TENANT)

/*
 * A built binding of the family of an instance: its name in the texts of
 * the cases, the family, its JSON in the family with %s for the name of
 * its map, and the kinds of instance it is in.
 */
static const struct {
	const char *name;
	const char *family;
	const char *json;
	unsigned int kinds;
} af_bindings[] = {
	{ "the map of a network", "ipv4-unicast",
	  "\"network\":[{\"prefix\":\"192.0.2.0/24\",\"route-map\":\"%s\"}]", IN_ALL },
	{ "the map of a VPN network of an as2 RD", "ipv4-vpn",
	  "\"network\":{\"rd-as2\":[{\"administrator\":65000,\"assigned-number\":7,"
	  "\"prefix\":\"192.0.2.0/24\",\"label\":100,\"route-map\":\"%s\"}]}",
	  IN_BASE },
	{ "the map of a VPN network of an IPv4 RD", "ipv6-vpn",
	  "\"network\":{\"rd-ipv4\":[{\"administrator\":\"192.0.2.1\",\"assigned-number\":7,"
	  "\"prefix\":\"2001:db8::/64\",\"label\":100,\"route-map\":\"%s\"}]}",
	  IN_BASE },
	{ "the map of a VPN network of an as4 RD", "ipv4-vpn",
	  "\"network\":{\"rd-as4\":[{\"administrator\":65000,\"assigned-number\":7,"
	  "\"prefix\":\"192.0.2.0/24\",\"label\":100,\"route-map\":\"%s\"}]}",
	  IN_BASE },
	{ "the map of a redistribution", "ipv6-unicast",
	  "\"redistribute\":[{\"protocol\":\"connected\",\"route-map\":\"%s\"}]",
	  IN_BASE | IN_TENANT },
	{ "the map of a redistribution of an OSPF instance", "ipv4-unicast",
	  "\"redistribute-ospf-instance\":[{\"instance\":2,\"route-map\":\"%s\"}]",
	  IN_BASE | IN_TENANT },
	{ "the map of a redistribution of a table", "ipv4-unicast",
	  "\"redistribute-table\":[{\"table-id\":10,\"route-map\":\"%s\"}]", IN_BASE | IN_TENANT },
	{ "the map of a redistribution of a table directly", "ipv4-unicast",
	  "\"redistribute-table-direct\":[{\"table-id\":10,\"route-map\":\"%s\"}]",
	  IN_BASE | IN_TENANT },
	{ "the import map of the leaking", "ipv4-unicast",
	  "\"vpn-leaking\":{\"import-route-map\":\"%s\"}", IN_BASE | IN_TENANT },
	{ "the export map of the leaking", "ipv6-unicast",
	  "\"vpn-leaking\":{\"export-route-map\":\"%s\"}", IN_BASE | IN_TENANT },
	{ "the map of an aggregate", "ipv4-unicast",
	  "\"aggregate\":[{\"prefix\":\"192.0.2.0/24\",\"route-map\":\"%s\"}]", IN_ALL },
	{ "the suppress map of an aggregate", "ipv6-unicast",
	  "\"aggregate\":[{\"prefix\":\"2001:db8::/64\",\"suppress-route-map\":\"%s\"}]", IN_ALL },
	{ "the RIB map", "ipv4-unicast", "\"rib-route-map\":\"%s\"", IN_ALL },
	{ "the RIB map of IPv4 multicast", "ipv4-multicast", "\"rib-route-map\":\"%s\"", IN_ALL },
	{ "the RIB map of IPv6 unicast", "ipv6-unicast", "\"rib-route-map\":\"%s\"", IN_ALL },
};

/* The family of an instance of kind with body, as parts. */
static void af_parts(unsigned int kind, const char *family, const char *body, struct parts *parts,
		     char *buf, size_t size)
{
	parts->bgp = parts->top = parts->vrfs = NULL;
	switch (kind) {
	case IN_BASE:
		snprintfrr(buf, size, ",\"address-family\":{\"%s\":{%s}}", family, body);
		parts->bgp = buf;
		break;
	case IN_VIEW:
		snprintfrr(buf, size,
			   "\"view\":[{\"name\":\"v1\",\"autonomous-system\":65010,"
			   "\"address-family\":{\"%s\":{%s}}}]",
			   family, body);
		parts->top = buf;
		break;
	case IN_TENANT:
		snprintfrr(buf, size,
			   ",{\"name\":\"t1\",\"frr-bgp:bgp\":{\"autonomous-system\":65003,"
			   "\"address-family\":{\"%s\":{%s}}}}",
			   family, body);
		parts->vrfs = buf;
		break;
	}
}

/* libyang refuses the tree of parts: a binding names a map that is not in it. */
static void map_missing(const char *name, const struct parts *parts)
{
	struct lyd_node *dnode = NULL;
	char json[8192];
	bool ok;

	json_of(parts, json, sizeof(json));
	ok = lyd_parse_data_mem(ly_native_ctx, json, LYD_JSON, LYD_PARSE_STRICT,
				LYD_VALIDATE_NO_STATE, &dnode) != LY_SUCCESS &&
	     strstr(ly_last_errmsg(), "\"X\"");
	if (!ok)
		printf("taken, or refused with '%s'\n", ly_last_errmsg());
	lyd_free_all(dnode);
	check(name, ok);
}

/*
 * Binding i of af_bindings[] is taken with the map M in each kind of
 * instance it is in, with the map N in its place, and refused where it
 * names a map the tree has not.
 */
static void af_binding_cases(size_t i)
{
	static const struct {
		unsigned int kind;
		const char *text;
	} kinds[] = {
		{ IN_BASE, "of vrf default" },
		{ IN_VIEW, "of a view" },
		{ IN_TENANT, "of a tenant" },
	};
	struct parts parts = {
		.maps = M_PREFIX_P AND N_PREFIX_P,
		.filter = PLIST("ipv4", "P"),
	};
	char body[1024], af[1536], name[256];
	size_t k;

	for (k = 0; k < array_size(kinds); k++) {
		if (!(af_bindings[i].kinds & kinds[k].kind))
			continue;
		fill(body, sizeof(body), af_bindings[i].json, "M");
		af_parts(kinds[k].kind, af_bindings[i].family, body, &parts, af, sizeof(af));
		snprintfrr(name, sizeof(name), "built: %s %s", af_bindings[i].name, kinds[k].text);
		taken(name, &parts);
	}
	fill(body, sizeof(body), af_bindings[i].json, "N");
	af_parts(IN_BASE, af_bindings[i].family, body, &parts, af, sizeof(af));
	if (!(af_bindings[i].kinds & IN_BASE))
		af_parts(IN_TENANT, af_bindings[i].family, body, &parts, af, sizeof(af));
	snprintfrr(name, sizeof(name), "built: %s changed to another map", af_bindings[i].name);
	taken(name, &parts);
	fill(body, sizeof(body), af_bindings[i].json, "X");
	af_parts(af_bindings[i].kinds & IN_BASE ? IN_BASE : IN_TENANT, af_bindings[i].family, body,
		 &parts, af, sizeof(af));
	snprintfrr(name, sizeof(name), "built: %s naming a map not in the tree",
		   af_bindings[i].name);
	map_missing(name, &parts);
}

static void af_built_cases(void)
{
	static const char *const without[] = {
		"ipv6-multicast", "ipv4-labeled-unicast", "ipv6-labeled-unicast", "ipv4-vpn",
		"ipv6-vpn",
	};
	struct parts parts = {
		.maps = M_PREFIX_P,
		.filter = PLIST("ipv4", "P"),
	};
	char af[256], want[256], errmsg[1024];
	bool ok = true;
	size_t i;

	for (i = 0; i < array_size(af_bindings); i++)
		af_binding_cases(i);

	for (i = 0; i < array_size(without); i++) {
		af_parts(IN_BASE, without[i], "\"rib-route-map\":\"M\"", &parts, af, sizeof(af));
		snprintfrr(want, sizeof(want), "address-family/%s/rib-route-map: %s", without[i],
			   BGP_MODEL_NOT_OF_FAMILY);
		if (rules_on(&parts, errmsg, sizeof(errmsg)) != NB_ERR_VALIDATION ||
		    !strstr(errmsg, want)) {
			printf("%s: got '%s'\n", without[i], errmsg);
			ok = false;
		}
	}
	check("built: the RIB map is not of the families without the classic table-map", ok);
}

/* bgpd applies a change of a map without a delay the model sets. */
static void delay_cases(void)
{
	bool queue = lys_find_path(ly_native_ctx, NULL,
				   "/frr-bgp:bgp/all-instances/output-queue-limit", 0);
	bool delay = lys_find_path(ly_native_ctx, NULL,
				   "/frr-bgp:bgp/all-instances/route-map-change-delay", 0);

	check("schema: all-instances has no route-map-change-delay", queue && !delay);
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

	binding_table_cases();
	reference_cases();
	call_cases();
	set_cases();
	evpn_export_cases();
	row_cases();
	delete_cases();
	built_cases();
	af_built_cases();
	delay_cases();

	printf("end.\n");

	cmd_terminate();
	vty_terminate();
	nb_terminate();
	yang_terminate();
	event_master_free(master);
	return failed;
}
