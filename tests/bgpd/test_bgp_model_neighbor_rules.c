// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The neighbors of the BGP model as mgmtd and bgpd read and check them
 * (bgpd/bgp_model_rules.c), on trees of the real schema (frr-bgp):
 * - the resolver at each layer (the neighbor, its group,
 *   neighbor-defaults, the default), for a leaf alone, each unit and a
 *   leaf-list, with the readers of a bool, a number, a string and an enum;
 * - each rule on values, with its text;
 * - the walk of the rules on whole trees: what bgpd builds is
 *   accepted, what it does not build is refused by the path of the leaf,
 *   and the rules refuse on resolved values;
 * - the leaf table against the schema: every leaf below neighbor and
 *   group is either a row of the table or refused as not built, so
 *   that a new leaf of the schema cannot be taken and ignored.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "command.h"
#include "debug.h"
#include "frrevent.h"
#include "frrstr.h"
#include "lib_vty.h"
#include "northbound.h"
#include "printfrr.h"
#include "privs.h"
#include "vty.h"
#include "yang.h"
#include "yang_wrappers.h"

#include "bgpd/bgp_model.h"
#include "bgpd/bgp_model_neighbor.h"

/* bgp_model_neighbor_af_family() comes with bgpd's objects, which need it */
struct zebra_privs_t bgpd_privs = {};

#define NOT_BUILT "this setting is not built yet in bgpd, remove it from the configuration"

#define REMOTE_AS_G "remote-as: neither the neighbor nor its group G sets it"

#define REMOTE_AS_NONE "remote-as: a neighbor needs it, from itself or from its group"

#define PASSWORD_82 "tcp-md5-password has 82 bytes: a TCP MD5 key holds at most 80 bytes of UTF-8"
#define TRANSPARENT                                                                               \
	"transport/ip-transparent needs transport/source-address or transport/source-interface"

/* The text of the families rule for afi, named name in the text. */
#define BOTH(afi, name)                                                                              \
	"address-family/" afi "-unicast and address-family/" afi                                     \
	"-labeled-unicast are both enabled: a neighbor is in unicast or in labeled unicast of " name \
	", not in both"

static struct event_loop *master;

static const struct frr_yang_module_info *const modules[] = {
	&frr_bgp_cli_info,
	&frr_bgp_policy_cli_info,
};

static int failed;

/* One case: its name and whether it held. */
static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* A validated tree of json, as mgmtd holds a candidate (implicit defaults included). */
static struct lyd_node *tree_of(const char *json)
{
	struct lyd_node *dnode = NULL;

	if (lyd_parse_data_mem(ly_native_ctx, json, LYD_JSON, LYD_PARSE_STRICT,
			       LYD_VALIDATE_NO_STATE, &dnode)) {
		printf("cannot parse %s: %s\n", json, ly_last_errmsg());
		exit(1);
	}
	return dnode;
}

/* The rules on the tree of json: the result, the text in errmsg. */
static int rules_on(const char *json, char *errmsg, size_t size)
{
	struct nb_config *config = nb_config_new(tree_of(json));
	int ret;

	errmsg[0] = '\0';
	ret = bgp_model_instance_rules(config, NULL, errmsg, size);
	nb_config_free(config);
	return ret;
}

/* The rules accept the tree of json. */
static void accepted(const char *name, const char *json)
{
	char errmsg[1024];
	bool ok = rules_on(json, errmsg, sizeof(errmsg)) == NB_OK;

	if (!ok)
		printf("refused: %s\n", errmsg);
	check(name, ok);
}

/* The rules refuse the tree of json with exactly want. */
static void refused(const char *name, const char *json, const char *want)
{
	char errmsg[1024];
	bool ok = rules_on(json, errmsg, sizeof(errmsg)) == NB_ERR_VALIDATION &&
		  !strcmp(errmsg, want);

	if (!ok)
		printf("got '%s' where '%s' was due\n", errmsg, want);
	check(name, ok);
}

/* The rules refuse the tree of json, which holds vrf default's BGP, with want after vrf default's name. */
static void refused_default(const char *name, const char *json, const char *want)
{
	char text[1024];

	snprintfrr(text, sizeof(text), "vrf default: %s", want);
	refused(name, json, text);
}

/* The rules refuse the tree of json as not built, by a path that holds leaf. */
static void not_built(const char *name, const char *json, const char *leaf)
{
	char errmsg[1024];
	bool ok = rules_on(json, errmsg, sizeof(errmsg)) == NB_ERR_VALIDATION &&
		  strstr(errmsg, leaf) && strstr(errmsg, NOT_BUILT);

	if (!ok)
		printf("got '%s' where '%s: %s' was due\n", errmsg, leaf, NOT_BUILT);
	check(name, ok);
}

/* The frr-bfd profile the BFD leaves of the trees name. */
#define BFD_PROFILE "\"frr-bfd:bfd\":{\"profile\":[{\"name\":\"fast\"}]},"
/* The BGP of vrf default with its AS and body. */
#define BGP(body)                                                                                 \
	"{" BFD_PROFILE "\"frr-vrf:vrf\":[{\"name\":\"default\",\"type\":\"shared\","             \
	"\"frr-bgp:bgp\":{\"autonomous-system\":65001," body "}}]}"
/* /frr-bgp:bgp with body: the views and all-instances. */
#define TOP(body) "{\"frr-bgp:bgp\":{" body "}}"
/* BGP(base) beside TOP(top). */
#define BASE_TOP(base, top)                                                                       \
	"{\"frr-bgp:bgp\":{" top "},\"frr-vrf:vrf\":[{\"name\":\"default\",\"type\":\"shared\","  \
	"\"frr-bgp:bgp\":{\"autonomous-system\":65001," base "}}]}"
/* The node of vrf default's BGP, as data and as schema path. */
#define BASE	    "/frr-vrf:vrf[name='default']/frr-bgp:bgp"
#define BASE_SCHEMA "/frr-vrf:vrf/frr-bgp:bgp"

/*
 * The resolver.
 */

/*
 * G sets several leaves, neighbor-defaults some others. 192.0.2.1 is a
 * member of G that sets its own admin-state, connect-retry, a local-as
 * option without as-number, a source address, ttl-security-hops and a
 * discard list. 192.0.2.2 is a member that sets nothing. 192.0.2.3 is in
 * no group. 192.0.2.4 is a member with its own local-as as-number only.
 */
static const char layered[] = BGP(
	"\"neighbor-defaults\":{\"admin-state\":\"disable\",\"enforce-first-as\":true,"
	"\"timers\":{\"holdtime\":90}},"
	"\"group\":[{\"name\":\"G\",\"remote-as\":\"external\",\"enforce-first-as\":false,"
	"\"shutdown-message\":\"group\",\"timers\":{\"keepalive\":20},"
	"\"local-as\":{\"as-number\":65100,\"dual-as\":true},"
	"\"transport\":{\"source-interface\":\"eth0\"},\"ebgp-multihop\":5,"
	"\"discard-attributes\":[5,6]}],"
	"\"neighbor\":["
	"{\"address\":\"192.0.2.1\",\"group\":\"G\",\"admin-state\":\"enable\","
	"\"timers\":{\"connect-retry\":7},\"local-as\":{\"prepend-on-receive\":false},"
	"\"transport\":{\"source-address\":\"192.0.2.100\"},\"ttl-security-hops\":2,"
	"\"discard-attributes\":[7]},"
	"{\"address\":\"192.0.2.2\",\"group\":\"G\"},"
	"{\"address\":\"192.0.2.3\",\"remote-as\":65003},"
	"{\"address\":\"192.0.2.4\",\"group\":\"G\",\"local-as\":{\"as-number\":65200}}]");

static void layers_of_entry(const struct lyd_node *tree, const char *xpath,
			    struct bgp_model_layers *layers)
{
	const struct lyd_node *entry = yang_dnode_get(tree, xpath);

	assert(entry);
	bgp_model_layers_of(entry, layers);
}

#define NEIGHBOR(address) BASE "/neighbor[address='" address "']"
#define INTERFACE(name)	  BASE "/interface-neighbor[interface='" name "']"

/* The items of the leaf-list path below layer, as "5 6". */
static void items_of(const struct lyd_node *layer, const char *path, char *buf, size_t size)
{
	const struct lyd_node *item;

	buf[0] = '\0';
	for (item = bgp_model_item_next(layer, path, NULL); item;
	     item = bgp_model_item_next(layer, path, item)) {
		if (buf[0])
			strlcat(buf, " ", size);
		strlcat(buf, yang_dnode_get_string(item, NULL), size);
	}
}

/* A bool leaf of a unit, from the layer of the unit: dflt where that does not write it. */
static bool unit_bool(const struct bgp_model_layers *layers, const char *path,
		      enum bgp_model_unit unit, bool dflt)
{
	const struct lyd_node *from = bgp_model_resolve(layers, path, unit, false);

	if (!bgp_model_written(from, path))
		return dflt;
	return yang_dnode_get_bool(from, "%s", path);
}

static void resolver_cases(void)
{
	struct lyd_node *tree = tree_of(layered);
	struct bgp_model_layers n1, n2, n3, n4, group;
	const struct lyd_node *from;
	char items[64];

	layers_of_entry(tree, NEIGHBOR("192.0.2.1"), &n1);
	layers_of_entry(tree, NEIGHBOR("192.0.2.2"), &n2);
	layers_of_entry(tree, NEIGHBOR("192.0.2.3"), &n3);
	layers_of_entry(tree, NEIGHBOR("192.0.2.4"), &n4);
	layers_of_entry(tree, BASE "/group[name='G']", &group);

	check("layers: a member has its group and neighbor-defaults",
	      n1.group == group.own && n1.defaults && n1.own != n1.group);
	check("layers: a neighbor in no group has none", !n3.group && n3.defaults == n1.defaults);
	check("layers: a group has no group layer", !group.group && group.defaults);

	/* a leaf alone */
	check("alone: the neighbor's own value",
	      bgp_model_inherited(&n1, "admin-state") == n1.own &&
		      bgp_model_inherited_is(&n1, "admin-state", "enable", "enable"));
	check("alone: the group's value",
	      bgp_model_inherited(&n2, "enforce-first-as") == n2.group &&
		      !bgp_model_inherited_bool(&n2, "enforce-first-as", true));
	check("alone: the value of neighbor-defaults",
	      bgp_model_inherited(&n3, "enforce-first-as") == n3.defaults &&
		      bgp_model_inherited_bool(&n3, "enforce-first-as", false));
	check("alone: neighbor-defaults under a group that does not set it",
	      bgp_model_inherited_is(&n2, "admin-state", "disable", "enable"));
	check("alone: the default where no layer writes it",
	      !bgp_model_inherited(&n3, "capability/dynamic") &&
		      bgp_model_inherited_bool(&n3, "capability/dynamic", true) &&
		      !bgp_model_inherited_bool(&n3, "capability/dynamic", false));
	check("alone: a YANG default of neighbor-defaults is a layer that writes",
	      bgp_model_inherited(&n3, "address-family/ipv4-unicast/admin-state") == n3.defaults &&
		      bgp_model_inherited_is(&n3, "address-family/ipv4-unicast/admin-state",
					     "enable", "disable") &&
		      bgp_model_inherited_is(&n3, "address-family/ipv6-unicast/admin-state",
					     "disable", "enable"));
	check("alone: a leaf neighbor-defaults has not comes from the group or the default",
	      !strcmp(bgp_model_inherited_string(&n2, "shutdown-message", "none"), "group") &&
		      !strcmp(bgp_model_inherited_string(&n3, "shutdown-message", "none"), "none"));
	check("number: own, group, neighbor-defaults and default",
	      bgp_model_inherited_number(&n1, "timers/connect-retry", 30) == 7 &&
		      bgp_model_inherited_number(&n1, "timers/keepalive", 60) == 20 &&
		      bgp_model_inherited_number(&n1, "timers/holdtime", 180) == 90 &&
		      bgp_model_inherited_number(&n3, "timers/keepalive", 60) == 60);
	check("string: remote-as from the group, a number of its own",
	      !strcmp(bgp_model_inherited_string(&n2, "remote-as", ""), "external") &&
		      !strcmp(bgp_model_inherited_string(&n3, "remote-as", ""), "65003"));
	check("group: only the neighbor's own",
	      !strcmp(bgp_model_inherited_string(&n1, "group", ""), "G") &&
		      !bgp_model_inherited_string(&n3, "group", NULL));
	check("a group resolves from itself and neighbor-defaults",
	      bgp_model_inherited(&group, "enforce-first-as") == group.own &&
		      bgp_model_inherited_is(&group, "admin-state", "disable", "enable"));

	/* the units */
	check("unit local-as: an option without the key takes the layer of the key",
	      bgp_model_resolve(&n1, "local-as/prepend-on-receive", BGP_MODEL_UNIT_LOCAL_AS,
				false) == n1.group &&
		      unit_bool(&n1, "local-as/prepend-on-receive", BGP_MODEL_UNIT_LOCAL_AS, true) &&
		      unit_bool(&n1, "local-as/dual-as", BGP_MODEL_UNIT_LOCAL_AS, false));
	check("unit local-as: the key at the neighbor leaves the group's options",
	      bgp_model_resolve(&n4, "local-as/dual-as", BGP_MODEL_UNIT_LOCAL_AS, false) == n4.own &&
		      !unit_bool(&n4, "local-as/dual-as", BGP_MODEL_UNIT_LOCAL_AS, false));
	from = bgp_model_resolve(&n1, "transport/source-interface", BGP_MODEL_UNIT_SOURCE, false);
	check("unit source: the neighbor's address replaces the group's interface",
	      from == n1.own && !bgp_model_written(from, "transport/source-interface") &&
		      bgp_model_written(from, "transport/source-address"));
	from = bgp_model_resolve(&n2, "transport/source-interface", BGP_MODEL_UNIT_SOURCE, false);
	check("unit source: the group's interface",
	      from == n2.group && bgp_model_written(from, "transport/source-interface"));
	from = bgp_model_resolve(&n1, "ebgp-multihop", BGP_MODEL_UNIT_TTL, false);
	check("unit ttl: ttl-security-hops of the neighbor replaces the group's multihop",
	      from == n1.own && !bgp_model_written(from, "ebgp-multihop"));
	from = bgp_model_resolve(&n2, "ebgp-multihop", BGP_MODEL_UNIT_TTL, false);
	check("unit ttl: the group's multihop",
	      from == n2.group && bgp_model_leaf_number(from, "ebgp-multihop", 0) == 5);
	check("unit: none where no layer writes a key",
	      !bgp_model_resolve(&n3, "local-as/dual-as", BGP_MODEL_UNIT_LOCAL_AS, false) &&
		      !bgp_model_resolve(&n3, "ttl-security-hops", BGP_MODEL_UNIT_TTL, false));
	check("unit: the leaves of each unit",
	      bgp_model_unit_has(BGP_MODEL_UNIT_LOCAL_AS, "local-as/as-number") &&
		      bgp_model_unit_has(BGP_MODEL_UNIT_LOCAL_AS, "local-as/dual-as") &&
		      bgp_model_unit_has(BGP_MODEL_UNIT_SOURCE, "transport/source-address") &&
		      bgp_model_unit_has(BGP_MODEL_UNIT_TTL, "ttl-security-hops") &&
		      !bgp_model_unit_has(BGP_MODEL_UNIT_TTL, "remote-as") &&
		      !bgp_model_unit_has(BGP_MODEL_ALONE, "remote-as"));

	/* a leaf-list */
	from = bgp_model_resolve(&n1, "discard-attributes", BGP_MODEL_ALONE, false);
	items_of(from, "discard-attributes", items, sizeof(items));
	check("leaf-list: the neighbor's list replaces the group's", !strcmp(items, "7"));
	from = bgp_model_resolve(&n2, "discard-attributes", BGP_MODEL_ALONE, false);
	items_of(from, "discard-attributes", items, sizeof(items));
	check("leaf-list: the group's list whole", !strcmp(items, "5 6"));
	from = bgp_model_resolve(&n3, "discard-attributes", BGP_MODEL_ALONE, false);
	items_of(from, "discard-attributes", items, sizeof(items));
	check("leaf-list: none", !from && !items[0]);

	yang_dnode_free(tree);
}

/*
 * The rules on values.
 */

static void value_rule_cases(void)
{
	char text[512] = "";
	char message[300];
	bool refuses;

	refuses = bgp_model_remote_as_refused("65002", "G", text, sizeof(text));
	check("rule remote-as: resolved", !refuses);
	check("rule remote-as: neither the neighbor nor its group",
	      bgp_model_remote_as_refused(NULL, "G", text, sizeof(text)) &&
		      !strcmp(text, REMOTE_AS_G));
	check("rule remote-as: no group",
	      bgp_model_remote_as_refused(NULL, NULL, text, sizeof(text)) &&
		      !strcmp(text, REMOTE_AS_NONE));

	memset(message, 'x', 255);
	message[255] = '\0';
	check("rule shutdown-message: 255 bytes",
	      !bgp_shutdown_message_refused(strlen(message), text, sizeof(text)));
	check("rule shutdown-message: 256 bytes",
	      bgp_shutdown_message_refused(256, text, sizeof(text)) &&
		      !strcmp(text, "% Shutdown message size exceeded 255"));

	check("rule families: unicast alone",
	      !bgp_model_unicast_labeled_refused("ipv4", true, false, text, sizeof(text)));
	check("rule families: labeled unicast alone",
	      !bgp_model_unicast_labeled_refused("ipv4", false, true, text, sizeof(text)));
	check("rule families: both of IPv4",
	      bgp_model_unicast_labeled_refused("ipv4", true, true, text, sizeof(text)) &&
		      !strcmp(text, BOTH("ipv4", "IPv4")));
	check("rule families: both of IPv6",
	      bgp_model_unicast_labeled_refused("ipv6", true, true, text, sizeof(text)) &&
		      !strcmp(text, BOTH("ipv6", "IPv6")));

	check("rule password: 80 bytes", !bgp_model_password_refused(80, text, sizeof(text)));
	check("rule password: 82 bytes",
	      bgp_model_password_refused(82, text, sizeof(text)) && !strcmp(text, PASSWORD_82));
	check("rule ip-transparent: with a source",
	      !bgp_model_ip_transparent_refused(true, true, text, sizeof(text)));
	check("rule ip-transparent: off without a source",
	      !bgp_model_ip_transparent_refused(false, false, text, sizeof(text)));
	check("rule ip-transparent: on without a source",
	      bgp_model_ip_transparent_refused(true, false, text, sizeof(text)) &&
		      !strcmp(text, TRANSPARENT));
}

/*
 * The walk on trees.
 */

#define NEIGHBOR_REMOTE "{\"address\":\"192.0.2.2\",\"remote-as\":65002"

/* Every basic leaf at a group and at a member of it. */
#define BASIC_LEAVES                                                                              \
	"\"admin-state\":\"disable\",\"shutdown-message\":\"maintenance\","                       \
	"\"enforce-first-as\":true,"                                                              \
	"\"timers\":{\"keepalive\":10,\"holdtime\":30,\"connect-retry\":5},"                      \
	"\"capability\":{\"dynamic\":true,\"software-version\":true,"                             \
	"\"software-version-latest-encoding\":true,\"link-local-next-hop\":true},"                \
	"\"transport\":{\"passive-mode\":true},"                                                  \
	"\"address-family\":{"                                                                    \
	"\"ipv4-unicast\":{\"admin-state\":\"disable\"},"                                         \
	"\"ipv4-multicast\":{\"admin-state\":\"enable\"},"                                        \
	"\"ipv4-labeled-unicast\":{\"admin-state\":\"enable\"},"                                  \
	"\"ipv6-unicast\":{\"admin-state\":\"enable\"},"                                          \
	"\"ipv6-multicast\":{\"admin-state\":\"enable\"},"                                        \
	"\"ipv6-labeled-unicast\":{\"admin-state\":\"disable\"},"                                 \
	"\"ipv4-vpn\":{\"admin-state\":\"enable\"},"                                              \
	"\"ipv6-vpn\":{\"admin-state\":\"enable\"},"                                              \
	"\"ipv4-flowspec\":{\"admin-state\":\"enable\"},"                                         \
	"\"ipv6-flowspec\":{\"admin-state\":\"enable\"},"                                         \
	"\"l2vpn-evpn\":{\"admin-state\":\"enable\"}}"

/* 128 characters of 2 bytes each in UTF-8. */
#define E2	 "\xc3\xa9\xc3\xa9"
#define E8	 E2 E2 E2 E2
#define E32	 E8 E8 E8 E8
#define TOO_LONG E32 E32 E32 E32

/* 40 and 41 characters of 2 bytes each */
#define E40 E32 E8
#define E41 E32 E8 "\xc3\xa9"

/* Every transport leaf but the TTL unit, at a group and at a member of it. */
#define TRANSPORT_LEAVES                                                                          \
	"\"tcp-md5-password\":\"secret\","                                                        \
	"\"shutdown-on-high-rtt\":{\"threshold\":10,\"count\":2},"                                \
	"\"bfd\":{\"enabled\":true,\"profile\":\"fast\",\"detect-multiplier\":4,"                 \
	"\"receive-interval\":100,\"transmit-interval\":200,"                                     \
	"\"check-control-plane-failure\":true,\"wait-for-bfd-up\":true,"                          \
	"\"wait-for-bfd-up-time\":10},"                                                           \
	"\"transport\":{\"remote-port\":1179,\"source-address\":\"192.0.2.1\","                   \
	"\"bind-interface\":\"eth0\",\"tcp-mss\":500,\"ip-transparent\":true},"                   \
	"\"connected-check\":false,"                                                              \
	"\"timers\":{\"delay-open\":5,\"advertisement-interval\":3}"

static void walk_cases(void)
{
	accepted("walk: every basic leaf at a group and a member",
		 BGP("\"group\":[{\"name\":\"G\",\"remote-as\":\"external\"," BASIC_LEAVES "}],"
		     "\"neighbor\":[{\"address\":\"192.0.2.2\",\"group\":\"G\"," BASIC_LEAVES
		     "}]"));
	accepted("walk: an empty group of vrf default", BGP("\"group\":[{\"name\":\"G\"}]"));
	/* outbound-route-filter is not built */
	not_built("walk: a neighbor leaf that is not built",
		  BGP("\"neighbor\":[" NEIGHBOR_REMOTE ",\"address-family\":{\"ipv6-unicast\":"
		      "{\"outbound-route-filter\":\"receive\"}}}]"),
		  BASE "/neighbor[address='192.0.2.2']/address-family/ipv6-unicast"
		       "/outbound-route-filter");
	/* a family leaf of a group that is not built */
	not_built("walk: a group leaf that is not built",
		  BGP("\"group\":[{\"name\":\"G\",\"address-family\":{\"ipv4-unicast\":{\"outbound-route-filter\":\"receive\"}}}]"),
		  BASE "/group[name='G']/address-family/ipv4-unicast/outbound-route-filter");
	not_built("walk: a family leaf that is not built",
		  BGP("\"neighbor\":[" NEIGHBOR_REMOTE
		      ",\"address-family\":{\"ipv4-unicast\":{\"outbound-route-filter\":\"receive\"}}}]"),
		  BASE
		  "/neighbor[address='192.0.2.2']/address-family/ipv4-unicast/outbound-route-filter");
	/* bgpd builds no SRv6 */
	not_built("walk: encapsulation-srv6 of a VPN family",
		  BGP("\"neighbor\":[" NEIGHBOR_REMOTE
		      ",\"address-family\":{\"ipv4-vpn\":{\"encapsulation-srv6\":true}}}]"),
		  BASE "/neighbor[address='192.0.2.2']/address-family/ipv4-vpn/encapsulation-srv6");
	not_built("walk: encapsulation-mpls of a VPN family written false",
		  BGP("\"group\":[{\"name\":\"G\",\"address-family\":{\"ipv6-vpn\":{\"encapsulation-mpls\":false}}}]"),
		  BASE "/group[name='G']/address-family/ipv6-vpn/encapsulation-mpls");
	not_built("walk: the encapsulation of a unicast family",
		  BGP("\"neighbor\":[" NEIGHBOR_REMOTE
		      ",\"address-family\":{\"ipv4-unicast\":{\"encapsulation\":\"srv6\"}}}]"),
		  BASE "/neighbor[address='192.0.2.2']/address-family/ipv4-unicast/encapsulation");
	/* built (FAMILY_ALONE), the schema has none at neighbor-defaults */
	accepted("walk: a family admin-state neighbor-defaults has not is built",
		 BGP("\"neighbor\":[" NEIGHBOR_REMOTE
		     ",\"address-family\":{\"link-state\":{\"admin-state\":\"enable\"}}}]"));
	/* the only leaf-lists below neighbor are built */
	accepted("walk: a leaf-list of the session leaves is built",
		 BGP("\"neighbor\":[" NEIGHBOR_REMOTE ",\"discard-attributes\":[5]}]"));
	/* interface neighbors are built, leaf by leaf as the neighbors */
	not_built("walk: an interface neighbor leaf that is not built",
		  BGP("\"interface-neighbor\":[{\"interface\":\"eth0\",\"remote-as\":\"external\",\"address-family\":{\"ipv6-unicast\":"
		      "{\"outbound-route-filter\":\"receive\"}}}]"),
		  BASE
		  "/interface-neighbor[interface='eth0']/address-family/ipv6-unicast/outbound-route-filter");
	accepted("walk: a range of dynamic neighbors",
		 BGP("\"group\":[{\"name\":\"G\",\"remote-as\":\"external\"}],\"dynamic-neighbors\":{\"range\":[{\"prefix\":\"192.0.2.0/24\","
		     "\"group\":\"G\"}]}"));
	/* the neighbors and groups of a view are built (view_cases()) */
	accepted("walk: a neighbor of a view",
		 TOP("\"view\":[{\"name\":\"v1\",\"autonomous-system\":65010,"
		     "\"neighbor\":[" NEIGHBOR_REMOTE "}]}]"));
	accepted("walk: a group of a view with its name only",
		 TOP("\"view\":[{\"name\":\"v1\",\"autonomous-system\":65010,"
		     "\"group\":[{\"name\":\"G\"}]}]"));
	/* the neighbors of a tenant are built (tenant_cases()) */
	accepted("walk: a neighbor of the BGP of a tenant",
		 "{\"frr-vrf:vrf\":[{\"name\":\"t1\",\"frr-bgp:bgp\":{"
		 "\"autonomous-system\":65010,\"neighbor\":[" NEIGHBOR_REMOTE "}]}}]}");

	refused_default("walk: remote-as from neither the neighbor nor its group",
			BGP("\"group\":[{\"name\":\"G\"}],"
			    "\"neighbor\":[{\"address\":\"192.0.2.2\",\"group\":\"G\"}]"),
			"neighbor 192.0.2.2: " REMOTE_AS_G);
	accepted("walk: remote-as from the group",
		 BGP("\"group\":[{\"name\":\"G\",\"remote-as\":\"internal\"}],"
		     "\"neighbor\":[{\"address\":\"192.0.2.2\",\"group\":\"G\"}]"));
	refused_default("walk: a shutdown message of 256 bytes from the group",
			BGP("\"group\":[{\"name\":\"G\",\"remote-as\":\"internal\","
			    "\"shutdown-message\":\"" TOO_LONG "\"}],"
			    "\"neighbor\":[{\"address\":\"192.0.2.2\",\"group\":\"G\"}]"),
			"neighbor 192.0.2.2: % Shutdown message size exceeded 255");
	refused_default("walk: a shutdown message of 256 bytes of the neighbor",
			BGP("\"neighbor\":[" NEIGHBOR_REMOTE ",\"shutdown-message\":\"" TOO_LONG
			    "\"}]"),
			"neighbor 192.0.2.2: % Shutdown message size exceeded 255");
	accepted("walk: the same message at a group without members",
		 BGP("\"group\":[{\"name\":\"G\",\"shutdown-message\":\"" TOO_LONG "\"}]"));
	refused_default("walk: labeled unicast of the group beside unicast of neighbor-defaults",
			BGP("\"group\":[{\"name\":\"G\",\"remote-as\":\"internal\","
			    "\"address-family\":{\"ipv4-labeled-unicast\":{\"admin-state\":\"enable\"}}}],"
			    "\"neighbor\":[{\"address\":\"192.0.2.2\",\"group\":\"G\"}]"),
			"neighbor 192.0.2.2: " BOTH("ipv4", "IPv4"));
	accepted("walk: labeled unicast where neighbor-defaults disables unicast",
		 BGP("\"neighbor-defaults\":{\"address-family\":{\"ipv4-unicast\":"
		     "{\"admin-state\":\"disable\"}}},"
		     "\"neighbor\":[" NEIGHBOR_REMOTE
		     ",\"address-family\":{\"ipv4-labeled-unicast\":"
		     "{\"admin-state\":\"enable\"}}}]"));
	refused_default("walk: both of IPv6 at the neighbor",
			BGP("\"neighbor\":[" NEIGHBOR_REMOTE ",\"address-family\":{"
			    "\"ipv6-unicast\":{\"admin-state\":\"enable\"},"
			    "\"ipv6-labeled-unicast\":{\"admin-state\":\"enable\"}}}]"),
			"neighbor 192.0.2.2: " BOTH("ipv6", "IPv6"));

	accepted("walk: every transport leaf at a group and a member",
		 BGP("\"group\":[{\"name\":\"G\",\"remote-as\":\"external\"," TRANSPORT_LEAVES
		     ",\"ebgp-multihop\":3}],"
		     "\"neighbor\":[{\"address\":\"192.0.2.2\",\"group\":\"G\"," TRANSPORT_LEAVES
		     ",\"ttl-security-hops\":2}]"));
	accepted("walk: a password of 80 bytes",
		 BGP("\"neighbor\":[" NEIGHBOR_REMOTE ",\"tcp-md5-password\":\"" E40 "\"}]"));
	refused_default("walk: a password of 82 bytes from the group",
			BGP("\"group\":[{\"name\":\"G\",\"remote-as\":\"internal\","
			    "\"tcp-md5-password\":\"" E41 "\"}],"
			    "\"neighbor\":[{\"address\":\"192.0.2.2\",\"group\":\"G\"}]"),
			"neighbor 192.0.2.2: " PASSWORD_82);
	refused_default("walk: a password of 82 bytes of the neighbor",
			BGP("\"neighbor\":[" NEIGHBOR_REMOTE ",\"tcp-md5-password\":\"" E41 "\"}]"),
			"neighbor 192.0.2.2: " PASSWORD_82);
	refused_default("walk: ip-transparent without a source",
			BGP("\"neighbor\":[" NEIGHBOR_REMOTE
			    ",\"transport\":{\"ip-transparent\":true}}]"),
			"neighbor 192.0.2.2: " TRANSPARENT);
	accepted("walk: ip-transparent of the group, the source of the member",
		 BGP("\"group\":[{\"name\":\"G\",\"remote-as\":\"internal\","
		     "\"transport\":{\"ip-transparent\":true}}],"
		     "\"neighbor\":[{\"address\":\"192.0.2.2\",\"group\":\"G\","
		     "\"transport\":{\"source-interface\":\"eth0\"}}]"));
	refused_default("walk: ip-transparent of the member, no source at any layer",
			BGP("\"group\":[{\"name\":\"G\",\"remote-as\":\"internal\"}],"
			    "\"neighbor\":[{\"address\":\"192.0.2.2\",\"group\":\"G\","
			    "\"transport\":{\"ip-transparent\":true}}]"),
			"neighbor 192.0.2.2: " TRANSPARENT);
}

/*
 * The other session leaves: the sort of a neighbor, the rules of
 * the attribute lists on values, against the lists of bgp_neighbor_cfg.c,
 * and on trees.
 */

#define SESSION_BOTH(code)                                                                          \
	code " is in discard-attributes and in treat-as-withdraw-attributes: a received attribute " \
	     "is discarded or makes the route withdrawn, not both"

/* The codes bgp_neighbor_path_attribute_fixed() and _ebgp_only() name. */
static const uint8_t session_fixed[] = { 1, 2, 3, 4, 14, 15, 16, 35 };
static const uint8_t session_external_only[] = { 5, 9, 10 };

static bool session_listed(const uint8_t *codes, size_t count, unsigned int code)
{
	size_t i;

	for (i = 0; i < count; i++)
		if (codes[i] == code)
			return true;
	return false;
}

/*
 * The one sort of the shared rules (bgp_model_session_of()) gives
 * the reason want why the session is not external (NULL: external, or no
 * AS of the instance). member: the remote AS is the one member of the
 * confederation.
 */
static bool sort_is(uint32_t instance_as, uint32_t confederation, bool member,
		    const char *remote_as, uint32_t local_as, const char *want)
{
	struct bgp_model_session_in in = {
		.instance_as = instance_as,
		.confed_id = confederation,
		.has_members = member,
		.remote_is_member = member,
		.local_as = local_as,
	};
	const char *got;

	if (!strcmp(remote_as, "internal"))
		in.remote = BGP_MODEL_REMOTE_INTERNAL;
	else if (!strcmp(remote_as, "external"))
		in.remote = BGP_MODEL_REMOTE_EXTERNAL;
	else if (!strcmp(remote_as, "auto"))
		in.remote = BGP_MODEL_REMOTE_AUTO;
	else
		in.remote_as = strtoul(remote_as, NULL, 10);
	got = bgp_model_session_not_external(bgp_model_session_of(&in));

	if (!got || !want)
		return got == want;
	return !strcmp(got, want);
}

static void session_value_cases(void)
{
	bool external_ok = true, other_ok = true, fixed, external_only;
	char text[512] = "";
	unsigned int code;

	for (code = 1; code <= 255; code++) {
		fixed = session_listed(session_fixed, array_size(session_fixed), code);
		external_only = session_listed(session_external_only,
					       array_size(session_external_only), code);
		if (bgp_model_attribute_refused("discard-attributes", code, NULL, text,
						sizeof(text)) != fixed)
			external_ok = false;
		if (bgp_model_attribute_refused("treat-as-withdraw-attributes", code,
						"this one is internal", text,
						sizeof(text)) != (fixed || external_only))
			other_ok = false;
	}
	check("rule attributes: an external neighbor lists every code but the fixed ones",
	      external_ok);
	check("rule attributes: another neighbor lists no fixed and no external-only code",
	      other_ok);
	check("rule attributes: the text of a fixed code",
	      bgp_model_attribute_refused("discard-attributes", 2, NULL, text, sizeof(text)) &&
		      !strcmp(text,
			      "discard-attributes: 2 (AS_PATH) cannot be listed: BGP needs the attribute"));
	check("rule attributes: the text of an external-only code",
	      bgp_model_attribute_refused("treat-as-withdraw-attributes", 5,
					  "this one is internal", text, sizeof(text)) &&
		      !strcmp(text,
			      "treat-as-withdraw-attributes: 5 (LOCAL_PREF) is for an external "
			      "neighbor only: this one is internal"));
	check("rule attributes: a code in one list",
	      !bgp_model_attribute_both_refused(8, true, false, text, sizeof(text)) &&
		      !bgp_model_attribute_both_refused(8, false, true, text, sizeof(text)));
	check("rule attributes: a code in both lists",
	      bgp_model_attribute_both_refused(8, true, true, text, sizeof(text)) &&
		      !strcmp(text, SESSION_BOTH("8")));

	check("sort: external, internal and auto by name",
	      sort_is(65001, 0, false, "external", 0, NULL) &&
		      sort_is(65001, 0, false, "internal", 0, "this one is internal") &&
		      sort_is(65001, 0, false, "auto", 0,
			      "remote-as auto leaves the type to the peer's OPEN"));
	check("sort: a number against the instance's AS",
	      sort_is(65001, 0, false, "65002", 0, NULL) &&
		      sort_is(65001, 0, false, "65001", 0, "this one is internal"));
	check("sort: local-as replaces the instance's AS",
	      sort_is(65001, 0, false, "65002", 65002, "this one is internal") &&
		      sort_is(65001, 0, false, "65001", 65100, NULL));
	/* no neighbor of it runs, the commit that gives it an AS is checked */
	check("sort: no AS of the instance", sort_is(0, 0, false, "65002", 0, NULL));
	check("sort: external in a confederation with members",
	      sort_is(65001, 100, true, "external", 0,
		      "remote-as external can be a member AS of the confederation"));
	check("sort: a member of the confederation",
	      sort_is(65001, 100, true, "65002", 0,
		      "this one is to a member AS of the confederation"));
	check("sort: outside the confederation, by its identifier",
	      sort_is(65001, 100, false, "65003", 0, NULL));
	check("sort: the own member AS and the identifier are internal",
	      sort_is(65001, 100, false, "65001", 0, "this one is internal") &&
		      sort_is(65001, 100, false, "100", 0, "this one is internal"));
}

/* r2 in G, which writes the leaves of group; r2 writes the leaves of member. */
#define SESSION_MEMBER(group, member)                                                             \
	BGP("\"group\":[{\"name\":\"G\",\"remote-as\":65002" group "}],"                          \
	    "\"neighbor\":[{\"address\":\"192.0.2.2\",\"group\":\"G\"" member "}]")

static void session_walk_cases(void)
{
	struct lyd_node *tree;
	struct bgp_model_layers n2;
	const struct lyd_node *from;
	char items[64];

	accepted("session walk: every session leaf at a group and a member",
		 SESSION_MEMBER(",\"graceful-restart\":{\"mode\":\"restarter\"},\"graceful-shutdown\":true,"
				"\"wait-for-rpki-cache\":true,\"suppress-routes-with-peer-as\":true,"
				"\"send-next-hop-characteristics\":true,"
				"\"link-bandwidth-encoding\":\"uint32\",\"extended-link-bandwidth\":true,"
				"\"link-state-local-link-id\":7,\"link-state-remote-link-id\":9,"
				"\"advertise-routes-back\":false,\"discard-attributes\":[8,5],"
				"\"treat-as-withdraw-attributes\":[32]",
				",\"graceful-restart\":{\"mode\":\"disable\"},\"graceful-shutdown\":false,"
				"\"wait-for-rpki-cache\":false,\"suppress-routes-with-peer-as\":false,"
				"\"send-next-hop-characteristics\":false,"
				"\"link-bandwidth-encoding\":\"ieee-floating-point\","
				"\"extended-link-bandwidth\":false,\"link-state-local-link-id\":8,"
				"\"link-state-remote-link-id\":10,\"advertise-routes-back\":true,"
				"\"discard-attributes\":[9],\"treat-as-withdraw-attributes\":[33]"));
	accepted("session walk: the member's list replaces the group's, a code of the group moves",
		 SESSION_MEMBER(",\"discard-attributes\":[8]",
				",\"discard-attributes\":[32],\"treat-as-withdraw-attributes\":[8]"));
	refused_default("session walk: a code of the group's list in the member's other list",
			SESSION_MEMBER(",\"discard-attributes\":[8]",
				       ",\"treat-as-withdraw-attributes\":[8]"),
			"neighbor 192.0.2.2: " SESSION_BOTH("8"));
	refused_default("session walk: a fixed code of the group",
			SESSION_MEMBER(",\"treat-as-withdraw-attributes\":[35]", ""),
			"neighbor 192.0.2.2: treat-as-withdraw-attributes: 35 (OTC) cannot be listed: BGP "
			"needs the attribute");
	refused_default("session walk: an external-only code of an internal neighbor",
			BGP("\"neighbor\":[{\"address\":\"192.0.2.2\",\"remote-as\":65001,"
			    "\"discard-attributes\":[9]}]"),
			"neighbor 192.0.2.2: discard-attributes: 9 (ORIGINATOR_ID) is for an external "
			"neighbor only: this one is internal");
	refused_default("session walk: an external-only code of remote-as auto",
			BGP("\"neighbor\":[{\"address\":\"192.0.2.2\",\"remote-as\":\"auto\","
			    "\"discard-attributes\":[10]}]"),
			"neighbor 192.0.2.2: discard-attributes: 10 (CLUSTER_LIST) is for an external "
			"neighbor only: remote-as auto leaves the type to the peer's OPEN");
	refused_default("session walk: an external-only code toward a member of the confederation",
			BGP("\"confederation\":{\"identifier\":100,\"member-as\":[65002]},"
			    "\"neighbor\":[{\"address\":\"192.0.2.2\",\"remote-as\":65002,"
			    "\"discard-attributes\":[5]}]"),
			"neighbor 192.0.2.2: discard-attributes: 5 (LOCAL_PREF) is for an external "
			"neighbor only: this one is to a member AS of the confederation");
	accepted("session walk: an external-only code of remote-as external",
		 BGP("\"neighbor\":[{\"address\":\"192.0.2.2\",\"remote-as\":\"external\","
		     "\"treat-as-withdraw-attributes\":[5,9,10]}]"));
	refused_default("session walk: an external-only code of remote-as external in a confederation with members",
			BGP("\"confederation\":{\"identifier\":100,\"member-as\":[65002]},"
			    "\"neighbor\":[{\"address\":\"192.0.2.2\",\"remote-as\":\"external\","
			    "\"discard-attributes\":[5]}]"),
			"neighbor 192.0.2.2: discard-attributes: 5 (LOCAL_PREF) is for an external "
			"neighbor only: remote-as external can be a member AS of the confederation");
	accepted("session walk: an overlap at a group without members",
		 BGP("\"group\":[{\"name\":\"G\",\"discard-attributes\":[8],"
		     "\"treat-as-withdraw-attributes\":[8]}]"));

	/* the resolver on the new leaves: the member's own mode, the group's list whole */
	tree = tree_of(SESSION_MEMBER(",\"graceful-restart\":{\"mode\":\"helper\"},"
				      "\"discard-attributes\":[8,32]",
				      ",\"graceful-restart\":{\"mode\":\"disable\"}"));
	layers_of_entry(tree, NEIGHBOR("192.0.2.2"), &n2);
	check("session resolve: the member's graceful-restart mode over the group's",
	      bgp_model_inherited(&n2, "graceful-restart/mode") == n2.own &&
		      bgp_model_inherited_is(&n2, "graceful-restart/mode", "disable", "helper"));
	from = bgp_model_inherited(&n2, "discard-attributes");
	items_of(from, "discard-attributes", items, sizeof(items));
	check("session resolve: the group's list where the member has no item",
	      from == n2.group && !strcmp(items, "8 32"));
	check("session resolve: no list where no layer has an item",
	      !bgp_model_inherited(&n2, "treat-as-withdraw-attributes"));
	yang_dnode_free(tree);
}

/*
 * Interface neighbors: the walk takes them leaf by leaf as the
 * neighbors, with every rule of a neighbor and the rules of their kind; a
 * view's are refused by their own text.
 */

#define INTERFACE_NEIGHBOR(leaves) "{\"interface\":\"eth0\"" leaves "}"

#define INTERFACE_PREFIX "interface-neighbor eth0: "

#define INTERFACE_VIEW                                                                            \
	"a view has no interface neighbors: it shares the interfaces of the default VRF with "    \
	"vrf default, use a neighbor by its address"

#define INTERFACE_SAME_NAME                                                                       \
	"a group has the same name: bgpd finds a neighbor on an interface and a group "           \
	"by one name"

/* The texts of the rule of the kind on the capability and transport leaves. */
#define INTERFACE_CONNECTED                                                                       \
	"connected-check false: the peer at the other end of an interface is directly connected"
#define INTERFACE_MULTIHOP                                                                        \
	"ebgp-multihop: the peer at the other end of an interface is one hop away"
#define INTERFACE_GTSM_2                                                                          \
	"ttl-security-hops 2: the peer at the other end of an interface is one hop away, at most 1"
#define INTERFACE_SOURCE(leaf)                                                                    \
	leaf ": the session of an interface neighbor uses the address of its interface"
#define INTERFACE_ENHE                                                                            \
	"capability/extended-next-hop false: an interface neighbor carries IPv4 routes with an "  \
	"IPv6 next hop (RFC 8950)"
#define INTERFACE_BIND                                                                            \
	"transport/bind-interface: the session of an interface neighbor is bound to its interface"

/*
 * The rule of the kind on the interface neighbor eth0 of a tree that holds
 * the group G with group_leaves and eth0, its member, with own_leaves:
 * want is the text it refuses with, NULL where it takes it.
 */
static void interface_rule_case(const char *name, const char *group_leaves, const char *own_leaves,
				const char *want)
{
	char json[2048], text[512] = "";
	struct bgp_model_layers layers;
	struct lyd_node *tree;
	bool refuses;

	snprintfrr(json, sizeof(json),
		   BGP("\"group\":[{\"name\":\"G\",\"remote-as\":\"external\"%s}],"
		       "\"interface-neighbor\":[{\"interface\":\"eth0\",\"group\":\"G\"%s}]"),
		   group_leaves, own_leaves);
	tree = tree_of(json);
	layers_of_entry(tree, INTERFACE("eth0"), &layers);
	refuses = bgp_model_interface_neighbor_refused(lyd_parent(layers.own), "eth0", &layers,
						       text, sizeof(text));
	if (want ? !refuses || strcmp(text, want) : refuses)
		printf("got '%s' where '%s' was due\n", refuses ? text : "(taken)",
		       want ? want : "(taken)");
	check(name, want ? refuses && !strcmp(text, want) : !refuses);
	lyd_free_all(tree);
}

static void interface_rule_cases(void)
{
	check("extended-next-hop unset: true for an interface neighbor, false for an address",
	      bgp_model_extended_next_hop_unset(true) && !bgp_model_extended_next_hop_unset(false));

	interface_rule_case("interface rule: nothing of the kind written", "", "", NULL);
	interface_rule_case("interface rule: connected-check true", "",
			    ",\"connected-check\":true", NULL);
	interface_rule_case("interface rule: connected-check false of the neighbor", "",
			    ",\"connected-check\":false", INTERFACE_CONNECTED);
	interface_rule_case("interface rule: connected-check false of the group",
			    ",\"connected-check\":false", "", INTERFACE_CONNECTED);
	interface_rule_case("interface rule: the neighbor's connected-check true over the group's false",
			    ",\"connected-check\":false", ",\"connected-check\":true", NULL);
	interface_rule_case("interface rule: ebgp-multihop of the group", ",\"ebgp-multihop\":2",
			    "", INTERFACE_MULTIHOP);
	interface_rule_case("interface rule: the neighbor's ttl-security 1 over the group's multihop (unit)",
			    ",\"ebgp-multihop\":2", ",\"ttl-security-hops\":1", NULL);
	interface_rule_case("interface rule: ttl-security-hops 2", "", ",\"ttl-security-hops\":2",
			    INTERFACE_GTSM_2);
	interface_rule_case("interface rule: source-address", "",
			    ",\"transport\":{\"source-address\":\"192.0.2.9\"}",
			    INTERFACE_SOURCE("transport/source-address"));
	interface_rule_case("interface rule: source-interface of the group",
			    ",\"transport\":{\"source-interface\":\"lo\"}", "",
			    INTERFACE_SOURCE("transport/source-interface"));
	interface_rule_case("interface rule: extended-next-hop true", "",
			    ",\"capability\":{\"extended-next-hop\":true}", NULL);
	interface_rule_case("interface rule: extended-next-hop false of the group",
			    ",\"capability\":{\"extended-next-hop\":false}", "", INTERFACE_ENHE);
	interface_rule_case("interface rule: bind-interface", "",
			    ",\"transport\":{\"bind-interface\":\"eth0\"}", INTERFACE_BIND);
}

static void interface_walk_cases(void)
{
	accepted("interface walk: an interface neighbor with remote-as",
		 BGP("\"interface-neighbor\":[" INTERFACE_NEIGHBOR(
			 ",\"remote-as\":\"external\"") "]"));
	accepted("interface walk: ipv6-only true and false",
		 BGP("\"interface-neighbor\":[{\"interface\":\"eth0\",\"remote-as\":\"external\",\"ipv6-only\":true},{\"interface\":\"eth1\",\"remote-as\":65002,\"ipv6-only\":false}]"));
	accepted("interface walk: every basic leaf at a group and an interface member",
		 BGP("\"group\":[{\"name\":\"G\",\"remote-as\":\"external\"," BASIC_LEAVES
		     "}],\"interface-neighbor\":[{\"interface\":\"eth0\",\"group\":\"G\"," BASIC_LEAVES
		     "}]"));
	accepted("interface walk: an interface neighbor beside an address neighbor of a group",
		 BGP("\"group\":[{\"name\":\"G\",\"remote-as\":\"external\"}],\"neighbor\":[{\"address\":\"192.0.2.2\",\"group\":\"G\"}],\"interface-neighbor\":[{\"interface\":\"eth0\",\"group\":\"G\"}]"));
	refused_default("interface walk: remote-as from neither the interface neighbor nor its group",
			BGP("\"group\":[{\"name\":\"G\"}],\"interface-neighbor\":[{\"interface\":\"eth0\",\"group\":\"G\"}]"),
			INTERFACE_PREFIX REMOTE_AS_G);
	refused_default("interface walk: a shutdown message of 256 bytes of an interface neighbor",
			BGP("\"interface-neighbor\":[{\"interface\":\"eth0\",\"remote-as\":\"external\",\"shutdown-message\":\"" TOO_LONG
			    "\"}]"),
			INTERFACE_PREFIX "% Shutdown message size exceeded 255");
	refused_default("interface walk: both of IPv6 at an interface neighbor",
			BGP("\"interface-neighbor\":[{\"interface\":\"eth0\",\"remote-as\":\"external\",\"address-family\":{\"ipv6-unicast\":{\"admin-state\":\"enable\"},\"ipv6-labeled-unicast\":{\"admin-state\":\"enable\"}}}]"),
			INTERFACE_PREFIX BOTH("ipv6", "IPv6"));
	refused_default("interface walk: an interface neighbor named as a group",
			BGP("\"group\":[{\"name\":\"eth0\",\"remote-as\":\"external\"}],\"interface-neighbor\":[" INTERFACE_NEIGHBOR(
				",\"remote-as\":\"external\"") "]"),
			INTERFACE_PREFIX INTERFACE_SAME_NAME);
	refused("interface walk: an interface neighbor of a view",
		TOP("\"view\":[{\"name\":\"v1\",\"autonomous-system\":65010,\"interface-neighbor\":[" INTERFACE_NEIGHBOR(
			",\"remote-as\":\"external\"") "]}]"),
		"view v1: /frr-bgp:bgp/view[name='v1']/interface-neighbor[interface='eth0']: " INTERFACE_VIEW);
	/* the interface neighbors of a tenant are built */
	accepted("interface walk: an interface neighbor of the BGP of a tenant",
		 "{\"frr-vrf:vrf\":[{\"name\":\"t1\",\"frr-bgp:bgp\":{"
		 "\"autonomous-system\":65010,"
		 "\"interface-neighbor\":[" INTERFACE_NEIGHBOR(
			 ",\"remote-as\":\"external\"") "]}}]}");
	/* a capability leaf */
	refused_default(
		"interface walk: extended-next-hop false of an interface neighbor",
		BGP("\"interface-neighbor\":[" INTERFACE_NEIGHBOR(
			",\"remote-as\":\"external\",\"capability\":{\"extended-next-hop\":false}") "]"),
		INTERFACE_PREFIX INTERFACE_ENHE);
}

/*
 * The spelling of a neighbor's address and the name of a group, and a
 * group found by its key whatever quotes its name holds.
 */

#define MAPPED                                                                                    \
	"an IPv4 address in IPv6 spelling, which no IPv4 connection finds: write it as 192.0.2.2"

#define AS_ADDRESS "a route-map's match peer reads this name as an address, not as a group"

#define AS_LOCAL "a route-map's match peer reads this name as the word local, not as a group"

/* The rule on name refuses it with want, or (want NULL) takes it. */
static void name_case(const char *name, const char *want)
{
	char text[256] = "";
	char label[128];
	bool refuses = bgp_model_group_name_refused(name, text, sizeof(text));

	snprintfrr(label, sizeof(label), "rule group name: %s", name);
	check(label, want ? refuses && !strcmp(text, want) : !refuses);
}

static void address_name_cases(void)
{
	char text[256] = "";

	check("rule address: an IPv4 address in IPv6 spelling",
	      bgp_model_neighbor_address_refused("::ffff:192.0.2.2", text, sizeof(text)) &&
		      !strcmp(text, MAPPED));
	check("rule address: IPv4",
	      !bgp_model_neighbor_address_refused("192.0.2.2", text, sizeof(text)));
	check("rule address: IPv6",
	      !bgp_model_neighbor_address_refused("2001:db8::2", text, sizeof(text)));
	/* RFC 4291 2.5.5.1, deprecated: an IPv6 address of its own, no spelling of 192.0.2.2 */
	check("rule address: IPv4-compatible IPv6",
	      !bgp_model_neighbor_address_refused("::192.0.2.2", text, sizeof(text)));

	name_case("192.0.2.99", AS_ADDRESS);
	name_case("2001:db8::99", AS_ADDRESS);
	name_case("::ffff:192.0.2.99", AS_ADDRESS);
	name_case("local", AS_LOCAL);
	name_case("G", NULL);
	name_case("local2", NULL);
	name_case("192.0.2.0/24", NULL);

	refused_default("walk: a neighbor at an IPv4 address in IPv6 spelling",
			BGP("\"neighbor\":[{\"address\":\"::ffff:192.0.2.2\",\"remote-as\":65002}]"),
			"neighbor ::ffff:192.0.2.2: " MAPPED);
	refused_default("walk: a group named as an address",
			BGP("\"group\":[{\"name\":\"192.0.2.99\",\"remote-as\":\"external\"}]"),
			"group 192.0.2.99: " AS_ADDRESS);
	refused_default("walk: a group named local", BGP("\"group\":[{\"name\":\"local\"}]"),
			"group local: " AS_LOCAL);
	/* remote-as only from the group: a group not found is refused for it */
	accepted("walk: a member of a group whose name holds a single quote",
		 BGP("\"group\":[{\"name\":\"G\"},{\"name\":\"it's\",\"remote-as\":\"external\"}],"
		     "\"neighbor\":[{\"address\":\"192.0.2.2\",\"group\":\"it's\"}]"));
	accepted("walk: a member of a group whose name holds both quotes",
		 BGP("\"group\":[{\"name\":\"a'b\\\"c\",\"remote-as\":\"external\"}],"
		     "\"neighbor\":[{\"address\":\"192.0.2.2\",\"group\":\"a'b\\\"c\"}]"));
	refused_default("walk: a member of a group without remote-as among groups with it",
			BGP("\"group\":[{\"name\":\"G\"},{\"name\":\"H\",\"remote-as\":\"external\"}],"
			    "\"neighbor\":[{\"address\":\"192.0.2.2\",\"group\":\"G\"}]"),
			"neighbor 192.0.2.2: " REMOTE_AS_G);
}

/*
 * The leaf table against the schema.
 */

static const struct lysc_node *schema_at(const struct lysc_node *from, const char *path)
{
	uint32_t quiet = 0;
	const struct lysc_node *found;

	/* a path the schema lacks is an answer here, not an error to log */
	ly_temp_log_options(&quiet);
	found = lys_find_path(from ? NULL : ly_native_ctx, from, path, 0);
	ly_temp_log_options(NULL);
	return found;
}

/* The data path of node below list, without choice and case: "transport/source-address". */
static void schema_path(const struct lysc_node *list, const struct lysc_node *node, char *path,
			size_t size)
{
	char below[XPATH_MAXLEN];

	path[0] = '\0';
	for (; node && node != list; node = node->parent) {
		if (CHECK_FLAG(node->nodetype, LYS_CHOICE | LYS_CASE))
			continue;
		strlcpy(below, path, sizeof(below));
		snprintfrr(path, size, "%s%s%s", node->name, below[0] ? "/" : "", below);
	}
}

static bool is_leaf(const struct lysc_node *node)
{
	return node && CHECK_FLAG(node->nodetype, LYS_LEAF | LYS_LEAFLIST);
}

static void table_cases(void)
{
	const struct lysc_node *neighbor = schema_at(NULL, BASE_SCHEMA "/neighbor");
	const struct lysc_node *group = schema_at(NULL, BASE_SCHEMA "/group");
	const struct lysc_node *defaults = schema_at(NULL, BASE_SCHEMA "/neighbor-defaults");
	const struct bgp_model_neighbor_leaf *row;
	bool of_neighbor = true, of_group = true, of_defaults = true, of_unit = true;
	bool units_known = true, named_plain;
	static const char *const unit_leaves[] = {
		"local-as/as-number",
		"local-as/prepend-on-receive",
		"local-as/prepend-instance-as-on-send",
		"local-as/dual-as",
		"transport/source-address",
		"transport/source-interface",
		"ebgp-multihop",
		"ttl-security-hops",
	};
	size_t i;

	const struct lysc_node *interface = schema_at(NULL, BASE_SCHEMA "/interface-neighbor");
	bool of_interface = true;

	assert(neighbor && group && defaults && interface);
	for (i = 0; i < bgp_model_neighbor_leaves_count; i++) {
		row = &bgp_model_neighbor_leaves[i];
		/* every row is a leaf of an interface neighbor, a leaf of a neighbor where not interface_only */
		if (!is_leaf(schema_at(interface, row->path)) ||
		    is_leaf(schema_at(neighbor, row->path)) == row->interface_only ||
		    (row->interface_only && !row->member_only)) {
			printf("interface_only wrong: %s\n", row->path);
			of_interface = false;
		}
		if (!row->interface_only && !is_leaf(schema_at(neighbor, row->path))) {
			printf("no leaf of neighbor: %s\n", row->path);
			of_neighbor = false;
		}
		if (is_leaf(schema_at(group, row->path)) == row->member_only) {
			printf("member_only wrong: %s\n", row->path);
			of_group = false;
		}
		if (is_leaf(schema_at(defaults, row->path)) != row->defaults) {
			printf("defaults wrong: %s\n", row->path);
			of_defaults = false;
		}
		if (row->unit != BGP_MODEL_ALONE && !bgp_model_unit_has(row->unit, row->path)) {
			printf("not of its unit: %s\n", row->path);
			of_unit = false;
		}
		if (bgp_model_neighbor_leaf(row->path) != row) {
			printf("two rows: %s\n", row->path);
			of_neighbor = false;
		}
		named_plain = !strcmp(bgp_model_owner_name(row->owner), "plain");
		if (named_plain != (row->owner == BGP_MODEL_PLAIN)) {
			printf("owner name: %s\n", row->path);
			of_neighbor = false;
		}
	}
	for (i = 0; i < array_size(unit_leaves); i++)
		if (!is_leaf(schema_at(neighbor, unit_leaves[i])) ||
		    (!bgp_model_unit_has(BGP_MODEL_UNIT_LOCAL_AS, unit_leaves[i]) &&
		     !bgp_model_unit_has(BGP_MODEL_UNIT_SOURCE, unit_leaves[i]) &&
		     !bgp_model_unit_has(BGP_MODEL_UNIT_TTL, unit_leaves[i]))) {
			printf("unit leaf: %s\n", unit_leaves[i]);
			units_known = false;
		}
	check("table: every row is one leaf of neighbor, with its owner's name", of_neighbor);
	check("table: every row is a leaf of group, but a member's group", of_group);
	check("table: neighbor-defaults has a row's leaf exactly where the row says", of_defaults);
	check("table: a row of a unit is a leaf of the unit", of_unit);
	check("table: the leaves of the units are leaves of neighbor", units_known);
	check("table: every row is a leaf of interface-neighbor, interface_only ones of it alone",
	      of_interface);
}

/* The names of an enumeration in type, also in a union and behind a leafref. */
static void enum_names(const struct lysc_type *type, const char **names, size_t *count, size_t max)
{
	const struct lysc_type_enum *named;
	const struct lysc_type_union *one_of;
	unsigned int at;

	if (type->basetype == LY_TYPE_ENUM) {
		named = (const struct lysc_type_enum *)type;
		for (at = 0; at < LYA_COUNT(named->enums) && *count < max; at++)
			names[(*count)++] = named->enums[at].name;
	} else if (type->basetype == LY_TYPE_UNION) {
		one_of = (const struct lysc_type_union *)type;
		for (at = 0; at < LYA_COUNT(one_of->types); at++)
			enum_names(one_of->types[at], names, count, max);
	} else if (type->basetype == LY_TYPE_LEAFREF) {
		enum_names(((const struct lysc_type_leafref *)type)->realtype, names, count, max);
	}
}

/*
 * Values that the types below neighbor take, tried in turn: the lowest
 * ends of their ranges (holdtime 0 | 3.., detect-multiplier 2..,
 * BFD intervals 50..), both bools, a string, addresses and a prefix.
 */
static const char *const guesses[] = {
	"1", "0", "2", "3", "50", "true", "false", "x", "192.0.2.9", "2001:db8::9", "192.0.2.0/24",
};

/*
 * The leaves a rule takes only beside a sibling (bgp_model_rules.c): the
 * options of prefix-limit beside its maximum, the options of local-as
 * beside its as-number, which is not the instance's AS (65001, a view's
 * 65010), the route-map of default-originate beside its enabled true,
 * the route-map of allow-own-as and its only-consecutive beside
 * allow-own-as.
 */
static const struct {
	const char *leaf;
	const char *sibling;
	const char *value;
} companions[] = {
	{ "prefix-limit/warning-threshold", "prefix-limit/maximum", "100" },
	{ "prefix-limit/warning-only", "prefix-limit/maximum", "100" },
	{ "prefix-limit/restart-interval", "prefix-limit/maximum", "100" },
	{ "prefix-limit/count-rejected-routes", "prefix-limit/maximum", "100" },
	{ "local-as/prepend-on-receive", "local-as/as-number", "65003" },
	{ "local-as/prepend-instance-as-on-send", "local-as/as-number", "65003" },
	{ "local-as/dual-as", "local-as/as-number", "65003" },
	{ "default-originate/route-map", "default-originate/enabled", "true" },
	{ "allow-own-as-route-map", "allow-own-as", "1" },
	{ "allow-own-as-only-consecutive", "allow-own-as", "1" },
	{ "conditional-advertisement/condition-route-map",
	  "conditional-advertisement/advertise-route-map", "M" },
	{ "conditional-advertisement/condition", "conditional-advertisement/advertise-route-map",
	  "M" },
};

/*
 * The sibling the leaf of path (below entry) is set beside, its xpath in
 * xpath: its value, NULL where the leaf has none.
 */
static const char *companion_of(const char *entry, const char *path, char *xpath, size_t size)
{
	size_t len = strlen(path), at, i;

	for (i = 0; i < array_size(companions); i++) {
		at = strlen(companions[i].leaf);
		if (len < at || strcmp(path + len - at, companions[i].leaf) ||
		    (len > at && path[len - at - 1] != '/'))
			continue;
		snprintfrr(xpath, size, "%s/%.*s%s", entry, (int)(len - at), path,
			   companions[i].sibling);
		return companions[i].value;
	}
	return NULL;
}

/*
 * A tree with entry (a neighbor, interface neighbor or the group G,
 * with its own remote-as, of vrf default, a view or a tenant)
 * and the leaf of path below it, with implicit defaults. With beside, the
 * sibling a rule needs beside the leaf is written too (companion_of()).
 * The values the leaf may take are tried in turn from *next on, *next is
 * then the one after the value of the tree. vrf default has AS 65001,
 * a view 65010. NULL where no value from *next on is one the leaf takes.
 */
static struct lyd_node *tree_with(const char *entry, const struct lysc_node *leaf,
				  const char *path, bool beside, size_t *next)
{
	const struct lysc_type *type = CHECK_FLAG(leaf->nodetype, LYS_LEAF)
					       ? ((const struct lysc_node_leaf *)leaf)->type
					       : ((const struct lysc_node_leaflist *)leaf)->type;
	const char *values[32], *as = BASE "/autonomous-system";
	const char *view = strstr(entry, "/view["), *end, *sibling;
	char xpath[XPATH_MAXLEN], own[XPATH_MAXLEN];
	struct lyd_node *tree;
	size_t count = 0, i;
	uint32_t quiet = 0;
	LY_ERR err;

	enum_names(type, values, &count, array_size(values) - array_size(guesses));
	for (i = 0; i < array_size(guesses); i++)
		values[count++] = guesses[i];
	snprintfrr(xpath, sizeof(xpath), "%s/%s", entry, path);
	for (i = *next; i < count; i++) {
		tree = NULL;
		/* an empty tree: its defaults come once the leaf is in */
		lyd_new_path(NULL, ly_native_ctx, as, "65001", 0, &tree); /* dflt-ok */
		/* vrf default runs every family: the type that allows them all */
		lyd_new_path(tree, ly_native_ctx, /* dflt-ok */
			     "/frr-vrf:vrf[name='default']/type", "shared", 0, NULL);
		end = view ? strchr(view, ']') : NULL;
		if (end) {
			snprintfrr(own, sizeof(own), "%.*s/autonomous-system",
				   (int)(end + 1 - entry), entry);
			lyd_new_path(tree, ly_native_ctx, own, "65010", 0, NULL); /* dflt-ok */
		}
		/*
		 * the session of the entry probed, not of another instance's: an
		 * external one, which every session setting takes
		 */
		snprintfrr(own, sizeof(own), "%s/remote-as", entry);
		lyd_new_path(tree, ly_native_ctx, own, /* dflt-ok */
			     strstr(entry, "/interface-neighbor[") ? "external" : "65002", 0, NULL);
		/* a value the leaf does not take is the next one to try; remote-as is there */
		ly_temp_log_options(&quiet);
		err = lyd_new_path(tree, ly_native_ctx, xpath, values[i], LYD_NEW_PATH_UPDATE,
				   NULL);
		ly_temp_log_options(NULL);
		sibling = beside ? companion_of(entry, path, own, sizeof(own)) : NULL;
		if (err == LY_SUCCESS && sibling) {
			/* the sibling takes its value: a failure ends the walk of the leaf */
			if (lyd_new_path(tree, ly_native_ctx, own, sibling, 0, /* dflt-ok */
					 NULL) != LY_SUCCESS) {
				printf("%s: the sibling %s does not take %s\n", path, own, sibling);
				lyd_free_all(tree);
				break;
			}
		}
		if (err == LY_SUCCESS) {
			lyd_new_implicit_all(&tree, ly_native_ctx, LYD_IMPLICIT_NO_STATE, NULL);
			*next = i + 1;
			return tree;
		}
		lyd_free_all(tree);
	}
	*next = count;
	return NULL;
}

/* The rules on tree, which they consume: the result, the text in errmsg. */
static int rules_on_tree(struct lyd_node *tree, char *errmsg, size_t size)
{
	struct nb_config *config = nb_config_new(tree);
	int ret;

	errmsg[0] = '\0';
	ret = bgp_model_instance_rules(config, NULL, errmsg, size);
	nb_config_free(config);
	return ret;
}

/*
 * Whether path, below entry (of vrf default, of a view or of the BGP of
 * a tenant), is outside the families or in one the instance has: the
 * family table's answer (bgp_model_fam_of_kind()), which knows the
 * families of the neighbors alone as well.
 */
static bool family_of_kind(const char *path, const char *entry)
{
	unsigned int kind = BGP_MODEL_AF_IN_TENANT;
	const char *prefix = "address-family/", *name, *slash;
	char family[64];

	if (strstr(entry, "/view["))
		kind = BGP_MODEL_AF_IN_VIEW;
	else if (strstr(entry, "/frr-vrf:vrf[name='default']/"))
		kind = BGP_MODEL_AF_IN_BASE;

	if (strncmp(path, prefix, strlen(prefix)))
		return true;
	name = path + strlen(prefix);
	slash = strchr(name, '/');
	if (!slash)
		return true;
	snprintfrr(family, sizeof(family), "%.*s", (int)(slash - name), name);
	return bgp_model_fam_of_kind(bgp_model_fam_by_name(family), kind);
}

/*
 * Whether errmsg is the refusal of the leaf of path below entry by a rule
 * of the kind of entry that names the path, whatever its value: an
 * interface neighbor has its session on its interface, and only vrf entry
 * default exchanges the EVPN routes of a service domain.
 */
static bool refused_by_its_rule(const char *entry, const char *path, const char *errmsg)
{
	static const char *const of_interface[] = {
		INTERFACE_MULTIHOP,
		INTERFACE_SOURCE("transport/source-address"),
		INTERFACE_SOURCE("transport/source-interface"),
		INTERFACE_BIND,
	};
	char want[XPATH_MAXLEN + 256];
	const char *at;
	size_t i;

	if (strstr(entry, "/interface-neighbor[interface='eth0']"))
		for (i = 0; i < array_size(of_interface); i++) {
			if (strncmp(of_interface[i], path, strlen(path)) ||
			    of_interface[i][strlen(path)] != ':')
				continue;
			snprintfrr(want, sizeof(want), ": " INTERFACE_PREFIX "%s", of_interface[i]);
			return frrstr_endswith(errmsg, want);
		}
	if (strcmp(path, "domain") || strstr(entry, "/frr-vrf:vrf[name='default']/"))
		return false;
	/*
	 * By the xpath of the leaf-list entry, which starts the text or
	 * follows the instance's prefix, then the text alone.
	 */
	snprintfrr(want, sizeof(want), "%s/domain[.='", entry);
	at = strstr(errmsg, want);
	if (!at || (at != errmsg && (at - errmsg < 2 || strncmp(at - 2, ": ", 2))))
		return false;
	at = strchr(at + strlen(want), '\'');
	return at && !strcmp(at, "']: " BGP_MODEL_DOMAIN_BASE_ONLY);
}

/*
 * Every leaf below list (neighbor or group of vrf default, a view or
 * a tenant): a tree that writes it alone is refused as not built where the
 * table lacks it, by its path. A leaf in a family the instance has not (a
 * view's, a tenant's) is refused as not of the family. A leaf the table has
 * passes the rules as a whole with one of the values it takes, written
 * beside the sibling a rule sets it only beside (companion_of()), or every
 * value is refused by the rule of its kind of entry that names its path
 * (refused_by_its_rule()).
 */
static void schema_cases(const char *name, const char *list_path, const char *entry)
{
	const struct lysc_node *list = schema_at(NULL, list_path);
	const struct lysc_node *node;
	struct lyd_node *tree;
	char path[XPATH_MAXLEN], errmsg[1024], first[1024];
	bool ok = true, built, passed, by_rule;
	size_t leaves = 0, next;
	int ret;
	/* the rows that are leaves of list: a view's neighbor lacks those of base-only families */
	size_t rows = 0, i;

	for (i = 0; list && i < bgp_model_neighbor_leaves_count; i++)
		rows += is_leaf(schema_at(list, bgp_model_neighbor_leaves[i].path));

	assert(list);
	LYSC_TREE_DFS_BEGIN(list, node)
	{
		if (is_leaf(node) && !lysc_is_key(node)) {
			leaves++;
			schema_path(list, node, path, sizeof(path));
			built = bgp_model_neighbor_leaf(path) != NULL;
			/* refused in a family the instance has not */
			built = built && family_of_kind(path, entry);
			next = 0;
			tree = tree_with(entry, node, path, built, &next);
			if (!tree) {
				printf("no value for %s\n", path);
				ok = false;
			} else if (!built) {
				ret = rules_on_tree(tree, errmsg, sizeof(errmsg));
				/* not built, or a setting bgpd has in other families only */
				if (ret == NB_OK || !strstr(errmsg, path) ||
				    (!strstr(errmsg, NOT_BUILT) &&
				     !strstr(errmsg, BGP_MODEL_NOT_OF_FAMILY))) {
					printf("%s: not built, the rules said %d '%s'\n", path,
					       ret, errmsg);
					ok = false;
				}
			} else {
				passed = false;
				by_rule = true;
				first[0] = '\0';
				while (tree) {
					ret = rules_on_tree(tree, errmsg, sizeof(errmsg));
					passed = ret == NB_OK;
					by_rule = by_rule && !passed &&
						  refused_by_its_rule(entry, path, errmsg);
					if (!first[0])
						strlcpy(first, errmsg, sizeof(first));
					tree = passed ? NULL
						      : tree_with(entry, node, path, true, &next);
				}
				if (!passed && !by_rule) {
					printf("%s: built, no value passes, the rules said '%s'\n",
					       path, first);
					ok = false;
				}
			}
		}
		LYSC_TREE_DFS_END(list, node);
	}
	printf("%zu leaves below %s\n", leaves, list_path);
	/* the rows of list, not the whole table */
	check(name, ok && leaves > rows);
}

#define OPTIONS_ONLY                                                                                 \
	"local-as: prepend-on-receive, prepend-instance-as-on-send and dual-as are set only beside " \
	"as-number"
#define MATCH_BOTH                                                                                 \
	"capability/ignore-received-capabilities and capability/strict-match are both true: they " \
	"exclude each other"
#define STRICT_ALONE  "local-role-strict-mode is true without a local-role"
#define LOCAL_AS_CONFED                                                                           \
	"local-as/as-number in an instance with confederation/identifier 100: the OPEN would "    \
	"carry the local-as and the AS path start with the identifier, so the neighbor would "    \
	"discard the updates by their first AS"
#define EXTERNAL_ONLY "%s needs an external session, %s"

/* The session type of a number remote-as with the instance's AS 65001 and in. */
static enum bgp_model_session session_of(uint32_t remote_as, uint32_t local_as, uint32_t confed_id,
					 bool has_members, bool remote_is_member)
{
	struct bgp_model_session_in in = {
		.instance_as = 65001,
		.confed_id = confed_id,
		.has_members = has_members,
		.remote_is_member = remote_is_member,
		.remote = BGP_MODEL_REMOTE_NUMBER,
		.remote_as = remote_as,
		.local_as = local_as,
	};

	return bgp_model_session_of(&in);
}

static enum bgp_model_session session_kind(enum bgp_model_remote remote, uint32_t instance_as,
					   uint32_t confed_id, bool has_members)
{
	struct bgp_model_session_in in = {
		.instance_as = instance_as,
		.confed_id = confed_id,
		.has_members = has_members,
		.remote = remote,
	};

	return bgp_model_session_of(&in);
}

/* text is the external-only refusal of leaf for why. */
static bool external_text(const char *text, const char *leaf, const char *why)
{
	char want[256];

	snprintfrr(want, sizeof(want), EXTERNAL_ONLY, leaf, why);
	if (strcmp(text, want))
		printf("got '%s' where '%s' was due\n", text, want);
	return !strcmp(text, want);
}

static void capability_value_cases(void)
{
	char text[512] = "";

	check("rule local-as options: beside as-number",
	      !bgp_model_local_as_options_refused(true, true, text, sizeof(text)));
	check("rule local-as options: as-number alone",
	      !bgp_model_local_as_options_refused(true, false, text, sizeof(text)));
	check("rule local-as options: none at the layer",
	      !bgp_model_local_as_options_refused(false, false, text, sizeof(text)));
	check("rule local-as options: an option without as-number",
	      bgp_model_local_as_options_refused(false, true, text, sizeof(text)) &&
		      !strcmp(text, OPTIONS_ONLY));
	check("rule local-as: another AS", !bgp_model_local_as_refused(65100, 65001, text, 64));
	check("rule local-as: none", !bgp_model_local_as_refused(0, 65001, text, 64));
	check("rule local-as: an instance without AS",
	      !bgp_model_local_as_refused(65100, 0, text, 64));
	check("rule local-as: the instance's AS",
	      bgp_model_local_as_refused(65001, 65001, text, sizeof(text)) &&
		      !strcmp(text,
			      "local-as/as-number 65001 is the instance's autonomous-system"));
	check("rule capability match: each alone",
	      !bgp_model_capability_match_refused(true, false, text, sizeof(text)) &&
		      !bgp_model_capability_match_refused(false, true, text, sizeof(text)) &&
		      !bgp_model_capability_match_refused(false, false, text, sizeof(text)));
	check("rule capability match: both",
	      bgp_model_capability_match_refused(true, true, text, sizeof(text)) &&
		      !strcmp(text, MATCH_BOTH));
	check("rule role strict: with a role, or off",
	      !bgp_model_role_strict_refused(true, true, text, sizeof(text)) &&
		      !bgp_model_role_strict_refused(false, false, text, sizeof(text)));
	check("rule role strict: without a role",
	      bgp_model_role_strict_refused(false, true, text, sizeof(text)) &&
		      !strcmp(text, STRICT_ALONE));

	/* the session type, as peer_calc_sort() for a peer in no group */
	check("session: another AS is external",
	      session_of(65002, 0, 0, false, false) == BGP_MODEL_SESSION_EXTERNAL);
	check("session: the instance's AS is internal",
	      session_of(65001, 0, 0, false, false) == BGP_MODEL_SESSION_INTERNAL);
	check("session: local-as equal to the remote AS makes it internal",
	      session_of(65100, 65100, 0, false, false) == BGP_MODEL_SESSION_INTERNAL);
	check("session: local-as makes the instance's AS external",
	      session_of(65001, 65100, 0, false, false) == BGP_MODEL_SESSION_EXTERNAL);
	check("session: a member AS of the confederation",
	      session_of(65010, 0, 100, true, true) == BGP_MODEL_SESSION_CONFED_MEMBER);
	check("session: outside the confederation is external",
	      session_of(65002, 0, 100, true, false) == BGP_MODEL_SESSION_EXTERNAL);
	check("session: the confederation identifier is internal",
	      session_of(100, 0, 100, true, false) == BGP_MODEL_SESSION_INTERNAL);
	check("session: the own member AS in a confederation is internal",
	      session_of(65001, 0, 100, true, false) == BGP_MODEL_SESSION_INTERNAL);
	check("session: auto",
	      session_kind(BGP_MODEL_REMOTE_AUTO, 65001, 0, false) == BGP_MODEL_SESSION_AUTO);
	check("session: internal and external as written",
	      session_kind(BGP_MODEL_REMOTE_INTERNAL, 65001, 100, true) ==
			      BGP_MODEL_SESSION_INTERNAL &&
		      session_kind(BGP_MODEL_REMOTE_EXTERNAL, 65001, 0, false) ==
			      BGP_MODEL_SESSION_EXTERNAL &&
		      session_kind(BGP_MODEL_REMOTE_EXTERNAL, 65001, 100, false) ==
			      BGP_MODEL_SESSION_EXTERNAL);
	check("session: external in a confederation with members",
	      session_kind(BGP_MODEL_REMOTE_EXTERNAL, 65001, 100, true) ==
		      BGP_MODEL_SESSION_EXTERNAL_OR_MEMBER);
	check("session: an instance without AS",
	      session_kind(BGP_MODEL_REMOTE_EXTERNAL, 0, 0, false) == BGP_MODEL_SESSION_NO_AS &&
		      session_of(65002, 0, 0, false, false) != BGP_MODEL_SESSION_NO_AS);

	check("rule external only: external and no AS pass",
	      !bgp_model_external_only_refused("local-role", BGP_MODEL_SESSION_EXTERNAL, text,
					       sizeof(text)) &&
		      !bgp_model_external_only_refused("local-role", BGP_MODEL_SESSION_NO_AS, text,
						       sizeof(text)));
	check("rule external only: internal",
	      bgp_model_external_only_refused("local-role", BGP_MODEL_SESSION_INTERNAL, text,
					      sizeof(text)) &&
		      external_text(text, "local-role", "this one is internal"));
	check("rule external only: a confederation member",
	      bgp_model_external_only_refused("one-administrative-domain",
					      BGP_MODEL_SESSION_CONFED_MEMBER, text, sizeof(text)) &&
		      external_text(text, "one-administrative-domain",
				    "this one is to a member AS of the confederation"));
	check("rule external only: auto",
	      bgp_model_external_only_refused("local-role", BGP_MODEL_SESSION_AUTO, text,
					      sizeof(text)) &&
		      external_text(text, "local-role",
				    "remote-as auto leaves the type to the peer's OPEN"));
	check("rule external only: external in a confederation with members",
	      bgp_model_external_only_refused("local-role", BGP_MODEL_SESSION_EXTERNAL_OR_MEMBER,
					      text, sizeof(text)) &&
		      external_text(text, "local-role",
				    "remote-as external can be a member AS of the confederation"));
}

/* Every capability leaf at a group G (remote-as 65002) and a member of it. */
#define CAPABILITY_LEAVES                                                                         \
	"\"description\":\"r2\",\"open-extended-optional-parameters\":true,"                      \
	"\"local-as\":{\"as-number\":65100,\"prepend-on-receive\":false,"                         \
	"\"prepend-instance-as-on-send\":false,\"dual-as\":true},"                                \
	"\"capability\":{\"extended-next-hop\":true,\"hostname\":false,\"negotiation\":false,"    \
	"\"ignore-received-capabilities\":true,\"strict-match\":false},"                          \
	"\"local-role\":\"customer\",\"local-role-strict-mode\":true,"                            \
	"\"one-administrative-domain\":true,\"aigp\":true"

#define CONFED "\"confederation\":{\"identifier\":100,\"member-as\":[65010]},"

static void capability_walk_cases(void)
{
	accepted("capability walk: every capability leaf at a group and a member",
		 BGP("\"group\":[{\"name\":\"G\",\"remote-as\":65002," CAPABILITY_LEAVES "}],"
		     "\"neighbor\":[{\"address\":\"192.0.2.2\",\"group\":\"G\"," CAPABILITY_LEAVES
		     "}]"));
	refused_default("capability walk: a local-as option of the neighbor under the group's as-number",
			BGP("\"group\":[{\"name\":\"G\",\"remote-as\":65002,"
			    "\"local-as\":{\"as-number\":65100}}],"
			    "\"neighbor\":[{\"address\":\"192.0.2.2\",\"group\":\"G\","
			    "\"local-as\":{\"dual-as\":true}}]"),
			"neighbor 192.0.2.2: " OPTIONS_ONLY);
	refused_default("capability walk: a local-as option at a group without members",
			BGP("\"group\":[{\"name\":\"G\",\"local-as\":{\"prepend-on-receive\":false}}]"),
			"group G: " OPTIONS_ONLY);
	refused_default("capability walk: local-as of the group is the instance's AS",
			BGP("\"group\":[{\"name\":\"G\",\"remote-as\":65002,"
			    "\"local-as\":{\"as-number\":65001}}],"
			    "\"neighbor\":[{\"address\":\"192.0.2.2\",\"group\":\"G\"}]"),
			"neighbor 192.0.2.2: local-as/as-number 65001 is the instance's autonomous-system");
	refused_default("capability walk: ignore-received-capabilities of the group, strict-match of the member",
			BGP("\"group\":[{\"name\":\"G\",\"remote-as\":65002,"
			    "\"capability\":{\"ignore-received-capabilities\":true}}],"
			    "\"neighbor\":[{\"address\":\"192.0.2.2\",\"group\":\"G\","
			    "\"capability\":{\"strict-match\":true}}]"),
			"neighbor 192.0.2.2: " MATCH_BOTH);
	accepted("capability walk: the member turns the group's ignore-received-capabilities off",
		 BGP("\"group\":[{\"name\":\"G\",\"remote-as\":65002,"
		     "\"capability\":{\"ignore-received-capabilities\":true}}],"
		     "\"neighbor\":[{\"address\":\"192.0.2.2\",\"group\":\"G\","
		     "\"capability\":{\"ignore-received-capabilities\":false,"
		     "\"strict-match\":true}}]"));
	refused_default("capability walk: strict mode without a role",
			BGP("\"neighbor\":[" NEIGHBOR_REMOTE ",\"local-role-strict-mode\":true}]"),
			"neighbor 192.0.2.2: " STRICT_ALONE);
	refused_default("capability walk: a role where local-as makes the session internal",
			BGP("\"neighbor\":[{\"address\":\"192.0.2.2\",\"remote-as\":65100,"
			    "\"local-as\":{\"as-number\":65100},\"local-role\":\"peer\"}]"),
			"neighbor 192.0.2.2: local-role needs an external session, this one is internal");
	refused_default("capability walk: a role of the group on remote-as auto",
			BGP("\"group\":[{\"name\":\"G\",\"local-role\":\"provider\"}],"
			    "\"neighbor\":[{\"address\":\"192.0.2.2\",\"remote-as\":\"auto\","
			    "\"group\":\"G\"}]"),
			"neighbor 192.0.2.2: local-role needs an external session, remote-as auto leaves "
			"the type to the peer's OPEN");
	refused_default("capability walk: one-administrative-domain on an internal session",
			BGP("\"neighbor\":[{\"address\":\"192.0.2.2\",\"remote-as\":\"internal\","
			    "\"one-administrative-domain\":true}]"),
			"neighbor 192.0.2.2: one-administrative-domain needs an external session, this one "
			"is internal");
	accepted("capability walk: one-administrative-domain false on an internal session",
		 BGP("\"neighbor\":[{\"address\":\"192.0.2.2\",\"remote-as\":\"internal\","
		     "\"one-administrative-domain\":false}]"));
	refused_default("capability walk: a role toward a member AS of the confederation",
			BGP(CONFED "\"neighbor\":[{\"address\":\"192.0.2.2\",\"remote-as\":65010,"
				   "\"local-role\":\"peer\"}]"),
			"neighbor 192.0.2.2: local-role needs an external session, this one is to a member "
			"AS of the confederation");
	accepted("capability walk: a role outside the confederation",
		 BGP(CONFED "\"neighbor\":[{\"address\":\"192.0.2.2\",\"remote-as\":65002,"
			    "\"local-role\":\"peer\"}]"));
	refused_default("capability walk: local-as of a neighbor in a confederation",
			BGP(CONFED "\"neighbor\":[{\"address\":\"192.0.2.2\",\"remote-as\":65002,"
				   "\"local-as\":{\"as-number\":65100}}]"),
			"neighbor 192.0.2.2: " LOCAL_AS_CONFED);
	refused_default("capability walk: local-as of a group without members in a confederation",
			BGP(CONFED
			    "\"group\":[{\"name\":\"G\",\"local-as\":{\"as-number\":65100}}]"),
			"group G: " LOCAL_AS_CONFED);
	refused_default("capability walk: local-as of an interface neighbor in a confederation",
			BGP(CONFED
			    "\"interface-neighbor\":[{\"interface\":\"eth1\",\"remote-as\":\"external\","
			    "\"local-as\":{\"as-number\":65100}}]"),
			"interface-neighbor eth1: " LOCAL_AS_CONFED);
	accepted("capability walk: local-as without a confederation, members alone are none",
		 BGP("\"confederation\":{\"member-as\":[65010]},"
		     "\"neighbor\":[{\"address\":\"192.0.2.2\",\"remote-as\":65002,"
		     "\"local-as\":{\"as-number\":65100}}]"));
	refused("capability walk: a role on internal in vrf default without AS, refused for the AS",
		"{\"frr-vrf:vrf\":[{\"name\":\"default\",\"type\":\"shared\",\"frr-bgp:bgp\":{"
		"\"neighbor\":[{\"address\":\"192.0.2.2\","
		"\"remote-as\":\"internal\",\"local-role\":\"peer\"}]}}]}",
		"vrf default: " BGP_MODEL_DEFAULT_NO_AS);
}

/* The transport leaves that an interface neighbor takes. */
#define INTERFACE_TRANSPORT_LEAVES                                                                \
	"\"tcp-md5-password\":\"secret\","                                                        \
	"\"shutdown-on-high-rtt\":{\"threshold\":10,\"count\":2},"                                \
	"\"bfd\":{\"enabled\":true,\"profile\":\"fast\",\"detect-multiplier\":4,"                 \
	"\"receive-interval\":100,\"transmit-interval\":200,"                                     \
	"\"check-control-plane-failure\":true,\"wait-for-bfd-up\":true,"                          \
	"\"wait-for-bfd-up-time\":10},"                                                           \
	"\"transport\":{\"remote-port\":1179,\"tcp-mss\":500},"                                   \
	"\"connected-check\":true,\"ttl-security-hops\":1,"                                       \
	"\"timers\":{\"delay-open\":5,\"advertisement-interval\":3}"

/* The interface neighbor eth0, member of G (remote-as remote and group), with own. */
#define INTERFACE_MEMBER(remote, group, own)                                                      \
	BGP("\"group\":[{\"name\":\"G\",\"remote-as\":" remote group "}],"                        \
	    "\"interface-neighbor\":[{\"interface\":\"eth0\",\"group\":\"G\"" own "}]")

/*
 * The rules of the capability and transport leaves and the rule of the kind on an interface
 * neighbor, through the walk of the instance: each leaf resolved over its
 * layers as for an address neighbor.
 */
static void interface_merged_walk_cases(void)
{
	accepted("interface walk: every capability leaf at a group and an interface member",
		 INTERFACE_MEMBER("65002", "," CAPABILITY_LEAVES, "," CAPABILITY_LEAVES));
	accepted("interface walk: the transport leaves an interface neighbor takes, at a group and a member",
		 INTERFACE_MEMBER("\"external\"", "," INTERFACE_TRANSPORT_LEAVES,
				  "," INTERFACE_TRANSPORT_LEAVES));
	refused_default("interface walk: connected-check false of the group of an interface neighbor",
			INTERFACE_MEMBER("\"external\"", ",\"connected-check\":false", ""),
			INTERFACE_PREFIX INTERFACE_CONNECTED);
	refused_default("interface walk: ebgp-multihop of the group of an interface neighbor",
			INTERFACE_MEMBER("\"external\"", ",\"ebgp-multihop\":2", ""),
			INTERFACE_PREFIX INTERFACE_MULTIHOP);
	accepted("interface walk: ttl-security-hops 1 of an interface neighbor over the group's multihop",
		 INTERFACE_MEMBER("\"external\"", ",\"ebgp-multihop\":2",
				  ",\"ttl-security-hops\":1"));
	refused_default("interface walk: ttl-security-hops 2 of an interface neighbor",
			INTERFACE_MEMBER("\"external\"", "", ",\"ttl-security-hops\":2"),
			INTERFACE_PREFIX INTERFACE_GTSM_2);
	refused_default("interface walk: source-address of an interface neighbor",
			INTERFACE_MEMBER("\"external\"", "",
					 ",\"transport\":{\"source-address\":\"192.0.2.9\"}"),
			INTERFACE_PREFIX INTERFACE_SOURCE("transport/source-address"));
	refused_default("interface walk: source-interface of the group of an interface neighbor",
			INTERFACE_MEMBER("\"external\"",
					 ",\"transport\":{\"source-interface\":\"lo\"}", ""),
			INTERFACE_PREFIX INTERFACE_SOURCE("transport/source-interface"));
	refused_default("interface walk: extended-next-hop false of the group of an interface neighbor",
			INTERFACE_MEMBER("\"external\"",
					 ",\"capability\":{\"extended-next-hop\":false}", ""),
			INTERFACE_PREFIX INTERFACE_ENHE);
	accepted("interface walk: extended-next-hop true of the group of an interface neighbor",
		 INTERFACE_MEMBER("\"external\"", ",\"capability\":{\"extended-next-hop\":true}",
				  ""));
	refused_default("interface walk: bind-interface of an interface neighbor",
			INTERFACE_MEMBER("\"external\"", "",
					 ",\"transport\":{\"bind-interface\":\"eth0\"}"),
			INTERFACE_PREFIX INTERFACE_BIND);
	refused_default("interface walk: ip-transparent of an interface neighbor",
			INTERFACE_MEMBER("\"external\"", "",
					 ",\"transport\":{\"ip-transparent\":true}"),
			INTERFACE_PREFIX TRANSPARENT);
	refused_default("interface walk: a password of 82 bytes of the group of an interface neighbor",
			INTERFACE_MEMBER("\"external\"", ",\"tcp-md5-password\":\"" E41 "\"", ""),
			INTERFACE_PREFIX PASSWORD_82);
	refused_default("interface walk: a local-as option of an interface neighbor under the group's as-number",
			INTERFACE_MEMBER("65002", ",\"local-as\":{\"as-number\":65100}",
					 ",\"local-as\":{\"dual-as\":true}"),
			INTERFACE_PREFIX OPTIONS_ONLY);
	refused_default("interface walk: local-as of the group of an interface neighbor is the instance's AS",
			INTERFACE_MEMBER("65002", ",\"local-as\":{\"as-number\":65001}", ""),
			INTERFACE_PREFIX
			"local-as/as-number 65001 is the instance's autonomous-system");
	refused_default("interface walk: a role on an internal interface neighbor",
			INTERFACE_MEMBER("\"internal\"", "", ",\"local-role\":\"peer\""),
			INTERFACE_PREFIX
			"local-role needs an external session, this one is internal");
}

/* The view v1 (AS 65010) with body, as an element of TOP(). */
#define VIEW1(body) "\"view\":[{\"name\":\"v1\",\"autonomous-system\":65010," body "}]"
/* The views v1 and v2 with body1 and body2. */
#define VIEWS(body1, body2)                                                                       \
	"\"view\":[{\"name\":\"v1\",\"autonomous-system\":65010," body1 "},"                      \
	"{\"name\":\"v2\",\"autonomous-system\":65020," body2 "}]"
#define SHARED(address, first, second)                                                            \
	"neighbor " address " is in " first " and in " second ": " BGP_MODEL_SHARED_ADDRESS

/*
 * The neighbors of a view: built leaf by leaf, resolved inside the view
 * (its groups, its neighbor-defaults), and the rule of the addresses
 * of the default VRF across vrf default and the views.
 */
static void view_cases(void)
{
	accepted("view: a group and a member of a view, with an override",
		 TOP(VIEW1(
			 "\"group\":[{\"name\":\"G\",\"remote-as\":\"external\",\"admin-state\":\"disable\"}],\"neighbor\":[{\"address\":\"192.0.2.2\",\"group\":\"G\",\"admin-state\":\"enable\",\"transport\":{\"passive-mode\":true}}]")));
	/* outbound-route-filter is not built */
	not_built("view: a neighbor leaf of a view that is not built",
		  TOP(VIEW1(
			  "\"neighbor\":[" NEIGHBOR_REMOTE
			  ",\"address-family\":{\"ipv4-unicast\":{\"outbound-route-filter\":\"receive\"}}}]")),
		  "view v1: /frr-bgp:bgp/view[name='v1']/neighbor[address='192.0.2.2']/address-family/ipv4-unicast/outbound-route-filter");
	refused("view: a member resolves the group of its view, not vrf default's",
		BASE_TOP("\"group\":[{\"name\":\"G\",\"remote-as\":\"external\"}]",
			 VIEW1("\"group\":[{\"name\":\"G\"}],\"neighbor\":[{\"address\":\"192.0.2.2\",\"group\":\"G\"}]")),
		"view v1: neighbor 192.0.2.2: " REMOTE_AS_G);
	accepted("view: vrf default's group of the name without remote-as does not count",
		 BASE_TOP("\"group\":[{\"name\":\"G\"}]",
			  VIEW1("\"group\":[{\"name\":\"G\",\"remote-as\":\"external\"}],\"neighbor\":[{\"address\":\"192.0.2.2\",\"group\":\"G\"}]")));
	/*
	 * labeled unicast is not of a view, which this case relies on to show
	 * the view's neighbor-defaults resolved: the family is refused before
	 */
	refused("view: labeled unicast of a view's neighbor is not of the family",
		BASE_TOP("\"neighbor-defaults\":{\"address-family\":{"
			 "\"ipv4-unicast\":{\"admin-state\":\"disable\"}}}",
			 VIEW1("\"neighbor\":[" NEIGHBOR_REMOTE ",\"address-family\":{"
			       "\"ipv4-labeled-unicast\":{\"admin-state\":\"enable\"}}}]")),
		"view v1: /frr-bgp:bgp/view[name='v1']/neighbor[address='192.0.2.2']/address-family/ipv4-labeled-unicast/admin-state: " BGP_MODEL_NOT_OF_FAMILY);
	refused("view: one address in vrf default and a view",
		BASE_TOP("\"neighbor\":[" NEIGHBOR_REMOTE "}]",
			 VIEW1("\"neighbor\":[" NEIGHBOR_REMOTE "}]")),
		SHARED("192.0.2.2", "vrf default", "view v1"));
	refused("view: one address in two views",
		TOP(VIEWS("\"neighbor\":[{\"address\":\"192.0.2.3\",\"remote-as\":65003}]",
			  "\"neighbor\":[{\"address\":\"192.0.2.3\",\"remote-as\":65003}]")),
		SHARED("192.0.2.3", "view v1", "view v2"));
	refused("view: one IPv6 address spelled two ways",
		BASE_TOP("\"neighbor\":[{\"address\":\"2001:db8::2\",\"remote-as\":65002}]",
			 VIEW1("\"neighbor\":[{\"address\":\"2001:db8:0:0::2\",\"remote-as\":65002}]")),
		SHARED("2001:db8::2", "vrf default", "view v1"));
	accepted("view: other addresses in vrf default and two views",
		 BASE_TOP("\"neighbor\":[" NEIGHBOR_REMOTE "}]",
			  VIEWS("\"neighbor\":[{\"address\":\"192.0.2.3\",\"remote-as\":65003}]",
				"\"neighbor\":[{\"address\":\"192.0.2.4\",\"remote-as\":65004}]")));
}

/*
 * The settings of a neighbor in its families: the units below a
 * family, the rules on values and on trees, the next hop bgpd holds, and
 * the leaves of a family that another family has (not of the family).
 */

/* The rules refuse the tree of json as not of the family, by a path that holds leaf. */
static void not_of_family(const char *name, const char *json, const char *leaf)
{
	char errmsg[1024];
	bool ok = rules_on(json, errmsg, sizeof(errmsg)) == NB_ERR_VALIDATION &&
		  strstr(errmsg, leaf) && strstr(errmsg, BGP_MODEL_NOT_OF_FAMILY);

	if (!ok)
		printf("got '%s' where '%s: %s' was due\n", errmsg, leaf, BGP_MODEL_NOT_OF_FAMILY);
	check(name, ok);
}

/* Every leaf of the family settings by the families that have it; rr: route-reflector-client. */
#define FAMILY_EVERY(rr)                                                                          \
	"\"route-reflector-client\":" rr ",\"route-server-client\":true,"                         \
	"\"keep-pre-policy-routes\":true,"                                                        \
	"\"send-unchanged\":{\"as-path\":true,\"next-hop\":true,\"med\":true}"
#define FAMILY_ROUTES                                                                             \
	",\"next-hop-self\":{\"enabled\":false,\"force\":false},\"allow-own-as\":\"origin\","     \
	"\"site-of-origin\":{\"as2\":{\"global-admin\":65002,\"local-admin\":7}}"
/* sort: the leaves of an external session only, or none */
#define FAMILY_TABLES(sort)                                                                       \
	",\"send-community\":{\"standard\":false,\"extended\":true,\"large\":false,"              \
	"\"extended-rpki\":true},\"weight\":100,\"advertised-prefix-limit\":50" sort
#define FAMILY_EXTERNAL ",\"remove-private-as\":\"all\",\"as-override\":true"
#define FAMILY_DAMP(half, reuse, suppress)                                                        \
	"\"dampening\":{\"enabled\":true,\"half-life\":" half ",\"reuse-threshold\":" reuse       \
	",\"suppress-threshold\":" suppress ",\"max-suppress-time\":20}"
#define FAMILY_UNICAST                                                                            \
	",\"default-originate\":{\"enabled\":true},\"upa\":true," FAMILY_DAMP("5", "500", "1500")
#define FAMILY_VPN ",\"accept-own\":true"
#define FAMILY_UNICAST_ENTRY(rr, sort)                                                            \
	"{" FAMILY_EVERY(rr) FAMILY_ROUTES FAMILY_TABLES(sort) FAMILY_UNICAST
#define FAMILY_FAMILIES(rr, sort)                                                                                               \
	"\"address-family\":{"                                                                                                  \
	"\"ipv4-unicast\":" FAMILY_UNICAST_ENTRY(                                                                               \
		rr,                                                                                                             \
		sort) "},"                                                                                                      \
		      "\"ipv4-multicast\":" FAMILY_UNICAST_ENTRY(                                                               \
			      rr,                                                                                               \
			      sort) "},"                                                                                        \
				    "\"ipv4-labeled-unicast\":" FAMILY_UNICAST_ENTRY(                                           \
					    rr,                                                                                 \
					    sort) "},"                                                                          \
						  "\"ipv6-unicast\":" FAMILY_UNICAST_ENTRY(                                     \
							  rr,                                                                   \
							  sort) ",\"link-local-next-hop-unchanged\":true},"                     \
								"\"ipv6-multicast\":" FAMILY_UNICAST_ENTRY(                     \
									rr,                                                     \
									sort) "},"                                              \
									      "\"ipv6-labeled-unicast\":" FAMILY_UNICAST_ENTRY( \
										      rr,                                       \
										      sort) "},"                                \
											    "\"ipv4-vpn\":{" FAMILY_EVERY(      \
												    rr) FAMILY_ROUTES           \
											    FAMILY_TABLES(                      \
												    sort)                       \
												    FAMILY_VPN                  \
		"},"                                                                                                            \
		"\"ipv6-vpn\":{" FAMILY_EVERY(rr) FAMILY_ROUTES FAMILY_TABLES(sort) FAMILY_VPN                                  \
		"},"                                                                                                            \
		"\"ipv4-flowspec\":{" FAMILY_EVERY(                                                                             \
			rr) "},"                                                                                                \
			    "\"ipv6-flowspec\":{" FAMILY_EVERY(                                                                 \
				    rr) "},"                                                                                    \
					"\"l2vpn-evpn\":{" FAMILY_EVERY(rr) FAMILY_ROUTES "}}"
/* G with remote-as remote and its member 192.0.2.2, both with FAMILY_FAMILIES(rr, sort) */
#define FAMILY_EVERYWHERE(remote, rr, sort)                                                                        \
	BGP("\"group\":[{\"name\":\"G\",\"remote-as\":" remote                                                     \
	    "," FAMILY_FAMILIES(rr,                                                                                \
				sort) "}],"                                                                        \
				      "\"neighbor\":[{\"address\":\"192.0.2.2\",\"group\":\"G\"," FAMILY_FAMILIES( \
					      rr, sort) "}]")

/* The member 192.0.2.2 of G with remote-as remote at G, the family leaves group and own. */
#define FAMILY_MEMBER(remote, group, own)                                                         \
	BGP("\"group\":[{\"name\":\"G\",\"remote-as\":" remote ",\"address-family\":{" group      \
	    "}}],"                                                                                \
	    "\"neighbor\":[{\"address\":\"192.0.2.2\",\"group\":\"G\","                           \
	    "\"address-family\":{" own "}}]")

#define FAMILY_PREFIX "neighbor 192.0.2.2: address-family/"
#define FAMILY_NOT_INTERNAL(family, why)                                                          \
	FAMILY_PREFIX family "/route-reflector-client needs an internal session, " why
#define FAMILY_NOT_EXTERNAL(family, leaf, why)                                                    \
	FAMILY_PREFIX family "/" leaf " needs an external session, " why
#define FAMILY_BOTH_NEXT_HOP(family, which)                                                       \
	FAMILY_PREFIX family                                                                      \
		"/send-unchanged/next-hop is true beside next-hop-self/" which                    \
		" true: the next hop is sent as received or as this router's address, not both"

/* G writes a site-of-origin and dampening, the member some of its own. */
static const char family_layered[] = FAMILY_MEMBER(
	"65002",
	"\"ipv4-unicast\":{\"site-of-origin\":{\"as2\":{\"global-admin\":65002,\"local-admin\":7}}," FAMILY_DAMP(
		"5", "500",
		"1500") "},\"ipv6-unicast\":{\"site-of-origin\":{\"as4\":{\"global-admin\":4200000000,\"local-admin\":9}}," FAMILY_DAMP("5",
																	"500",
																	"1500") "}",
	"\"ipv4-unicast\":{\"site-of-origin\":{\"ipv4\":{\"global-admin\":\"192.0.2.9\",\"local-admin\":3}},\"dampening\":{\"half-life\":10}},\"ipv6-unicast\":{\"dampening\":{\"enabled\":false}}");

static void family_resolver_cases(void)
{
	struct lyd_node *tree = tree_of(family_layered);
	const char *v4 = "address-family/ipv4-unicast/";
	const char *v6 = "address-family/ipv6-unicast/";
	struct bgp_model_layers n2;
	char path[128];

	layers_of_entry(tree, NEIGHBOR("192.0.2.2"), &n2);
#define AT(family, leaf) (snprintfrr(path, sizeof(path), "%s%s", family, leaf), path)
	check("family unit site-of-origin: the member's arm replaces the group's other arm",
	      bgp_model_inherited(&n2, AT(v4, "site-of-origin/as2/global-admin")) == n2.own &&
		      !bgp_model_written(n2.own, AT(v4, "site-of-origin/as2/global-admin")) &&
		      bgp_model_inherited_number(&n2, AT(v4, "site-of-origin/ipv4/local-admin"),
						 0) == 3);
	check("family unit site-of-origin: the group's value where the member writes none",
	      bgp_model_inherited(&n2, AT(v6, "site-of-origin/ipv4/local-admin")) == n2.group &&
		      bgp_model_inherited_number(&n2, AT(v6, "site-of-origin/as4/local-admin"),
						 0) == 9);
	check("family unit dampening: the member's half-life leaves the group's thresholds",
	      bgp_model_inherited(&n2, AT(v4, "dampening/reuse-threshold")) == n2.own &&
		      bgp_model_inherited_number(&n2, AT(v4, "dampening/reuse-threshold"), 750) ==
			      750 &&
		      bgp_model_inherited_number(&n2, AT(v4, "dampening/half-life"), 15) == 10);
	check("family unit dampening: enabled resolves alone, the thresholds from the group",
	      !bgp_model_inherited_bool(&n2, AT(v6, "dampening/enabled"), true) &&
		      bgp_model_inherited(&n2, AT(v4, "dampening/enabled")) == n2.group &&
		      bgp_model_inherited_number(&n2, AT(v6, "dampening/reuse-threshold"), 750) ==
			      500);
	check("family unit: the leaves of both units below every family",
	      bgp_model_unit_has(BGP_MODEL_UNIT_SOO,
				 "address-family/l2vpn-evpn/site-of-origin/as4/local-admin") &&
		      bgp_model_unit_has(BGP_MODEL_UNIT_DAMPENING,
					 "address-family/ipv6-multicast/dampening/max-suppress-time") &&
		      !bgp_model_unit_has(BGP_MODEL_UNIT_DAMPENING,
					  "address-family/ipv4-unicast/dampening/enabled") &&
		      !bgp_model_unit_has(BGP_MODEL_UNIT_SOO, "site-of-origin/as2/local-admin"));
#undef AT
	yang_dnode_free(tree);
}

static void family_value_cases(void)
{
	char text[512] = "";

	/* (written, value, route-server-client, l2vpn-evpn, self, force) */
	check("family next hop: written true and false as written",
	      bgp_model_next_hop_unchanged(true, true, false, false, false, false) &&
		      !bgp_model_next_hop_unchanged(true, false, true, true, false, false));
	check("family next hop: unset, a route-server-client keeps the next hop",
	      bgp_model_next_hop_unchanged(false, false, true, false, false, false));
	check("family next hop: unset, l2vpn-evpn keeps the next hop",
	      bgp_model_next_hop_unchanged(false, false, false, true, false, false));
	check("family next hop: unset, next-hop-self or force of a route-server-client wins",
	      !bgp_model_next_hop_unchanged(false, false, true, false, true, false) &&
		      !bgp_model_next_hop_unchanged(false, false, true, false, false, true));
	check("family next hop: unset, next-hop-self or force in l2vpn-evpn wins",
	      !bgp_model_next_hop_unchanged(false, false, false, true, true, false) &&
		      !bgp_model_next_hop_unchanged(false, false, false, true, false, true));
	check("family next hop: unset, otherwise not kept",
	      !bgp_model_next_hop_unchanged(false, false, false, false, false, false));

	check("family rule next hop: unchanged alone or self alone",
	      !bgp_model_next_hop_refused("ipv4-unicast", true, false, false, text, sizeof(text)) &&
		      !bgp_model_next_hop_refused("ipv4-unicast", false, true, true, text,
						  sizeof(text)));
	check("family rule next hop: unchanged beside self",
	      bgp_model_next_hop_refused("ipv4-unicast", true, true, false, text, sizeof(text)) &&
		      !strcmp(text, FAMILY_BOTH_NEXT_HOP("ipv4-unicast", "enabled") +
					    strlen("neighbor 192.0.2.2: ")));
	check("family rule next hop: unchanged beside force",
	      bgp_model_next_hop_refused("l2vpn-evpn", true, false, true, text, sizeof(text)) &&
		      !strcmp(text, FAMILY_BOTH_NEXT_HOP("l2vpn-evpn", "force") +
					    strlen("neighbor 192.0.2.2: ")));
	check("family rule internal only: internal and no AS pass",
	      !bgp_model_internal_only_refused("x", BGP_MODEL_SESSION_INTERNAL, text,
					       sizeof(text)) &&
		      !bgp_model_internal_only_refused("x", BGP_MODEL_SESSION_NO_AS, text,
						       sizeof(text)));
	check("family rule internal only: external",
	      bgp_model_internal_only_refused("x", BGP_MODEL_SESSION_EXTERNAL, text, sizeof(text)) &&
		      !strcmp(text, "x needs an internal session, this one is external"));
	check("family rule internal only: a confederation member",
	      bgp_model_internal_only_refused("x", BGP_MODEL_SESSION_CONFED_MEMBER, text,
					      sizeof(text)) &&
		      !strcmp(text,
			      "x needs an internal session, this one is to a member AS of the confederation"));
	check("family rule internal only: auto",
	      bgp_model_internal_only_refused("x", BGP_MODEL_SESSION_AUTO, text, sizeof(text)) &&
		      !strcmp(text,
			      "x needs an internal session, remote-as auto leaves the type to the peer's OPEN"));
	check("family rule dampening: suppress equal to reuse",
	      !bgp_model_neighbor_damp_refused("ipv4-unicast", 750, 750, text, sizeof(text)));
	check("family rule dampening: suppress below reuse",
	      bgp_model_neighbor_damp_refused("ipv6-multicast", 800, 700, text, sizeof(text)) &&
		      !strcmp(text,
			      "address-family/ipv6-multicast/dampening: suppress-threshold 700 is below reuse-threshold 800"));
}

static void family_walk_cases(void)
{
	accepted("family walk: every family leaf in every family at a group and an internal member",
		 FAMILY_EVERYWHERE("\"internal\"", "true", ""));
	accepted("family walk: every family leaf in every family at a group and an external member",
		 FAMILY_EVERYWHERE("65002", "false", FAMILY_EXTERNAL));
	refused_default("family walk: route-reflector-client of an external neighbor",
			FAMILY_MEMBER("65002", "",
				      "\"ipv4-unicast\":{\"route-reflector-client\":true}"),
			FAMILY_NOT_INTERNAL("ipv4-unicast", "this one is external"));
	refused_default("family walk: route-reflector-client of the group on remote-as auto",
			FAMILY_MEMBER("\"auto\"", "\"ipv6-vpn\":{\"route-reflector-client\":true}",
				      ""),
			FAMILY_NOT_INTERNAL("ipv6-vpn",
					    "remote-as auto leaves the type to the peer's OPEN"));
	refused_default(
		"family walk: route-reflector-client in flowspec toward a member of the confederation",
		BGP(CONFED
		    "\"neighbor\":[{\"address\":\"192.0.2.2\",\"remote-as\":65010,\"address-family\":{\"ipv4-flowspec\":{\"route-reflector-client\":true}}}]"),
		FAMILY_NOT_INTERNAL("ipv4-flowspec",
				    "this one is to a member AS of the confederation"));
	accepted("family walk: the member's route-reflector-client false under the group's true",
		 FAMILY_MEMBER("65002", "\"ipv4-unicast\":{\"route-reflector-client\":true}",
			       "\"ipv4-unicast\":{\"route-reflector-client\":false}"));
	refused_default("family walk: as-override of an internal neighbor",
			FAMILY_MEMBER("\"internal\"", "",
				      "\"ipv4-unicast\":{\"as-override\":true}"),
			FAMILY_NOT_EXTERNAL("ipv4-unicast", "as-override", "this one is internal"));
	refused_default(
		"family walk: remove-private-as of the group toward a member of the confederation",
		BGP(CONFED
		    "\"group\":[{\"name\":\"G\",\"remote-as\":65010,\"address-family\":{\"ipv4-vpn\":{\"remove-private-as\":\"replace-all\"}}}],\"neighbor\":[{\"address\":\"192.0.2.2\",\"group\":\"G\"}]"),
		FAMILY_NOT_EXTERNAL("ipv4-vpn", "remove-private-as",
				    "this one is to a member AS of the confederation"));
	refused_default("family walk: remove-private-as where local-as makes the session internal",
			BGP("\"neighbor\":[{\"address\":\"192.0.2.2\",\"remote-as\":65100,\"local-as\":{\"as-number\":65100},\"address-family\":{\"ipv6-multicast\":{\"remove-private-as\":\"if-only-private\"}}}]"),
			FAMILY_NOT_EXTERNAL("ipv6-multicast", "remove-private-as",
					    "this one is internal"));
	accepted("family walk: as-override false of an internal neighbor",
		 FAMILY_MEMBER("\"internal\"", "", "\"ipv4-unicast\":{\"as-override\":false}"));
	refused("family walk: route-reflector-client of an external neighbor in vrf default without AS, refused for the AS",
		"{\"frr-vrf:vrf\":[{\"name\":\"default\",\"type\":\"shared\",\"frr-bgp:bgp\":{"
		"\"neighbor\":[{\"address\":\"192.0.2.2\",\"remote-as\":65002,\"address-family\":{\"ipv4-unicast\":{\"route-reflector-client\":true}}}]}}]}",
		"vrf default: " BGP_MODEL_DEFAULT_NO_AS);
	refused_default("family walk: next-hop unchanged of the member beside the group's force",
			FAMILY_MEMBER("65002",
				      "\"l2vpn-evpn\":{\"next-hop-self\":{\"force\":true}}",
				      "\"l2vpn-evpn\":{\"send-unchanged\":{\"next-hop\":true}}"),
			FAMILY_BOTH_NEXT_HOP("l2vpn-evpn", "force"));
	accepted("family walk: next-hop unchanged false beside next-hop-self",
		 FAMILY_MEMBER("65002", "\"ipv4-unicast\":{\"next-hop-self\":{\"enabled\":true}}",
			       "\"ipv4-unicast\":{\"send-unchanged\":{\"next-hop\":false}}"));
	refused_default("family walk: dampening suppress below reuse of the member",
			FAMILY_MEMBER("65002", "",
				      "\"ipv4-multicast\":{" FAMILY_DAMP("5", "800", "700") "}"),
			"neighbor 192.0.2.2: address-family/ipv4-multicast/dampening: suppress-threshold 700 is below reuse-threshold 800");
	refused_default(
		"family walk: dampening suppress below reuse of the group, not enabled",
		FAMILY_MEMBER("65002",
			      "\"ipv6-unicast\":{\"dampening\":{\"half-life\":5,\"reuse-threshold\":800,\"suppress-threshold\":700,\"max-suppress-time\":20}}",
			      ""),
		"neighbor 192.0.2.2: address-family/ipv6-unicast/dampening: suppress-threshold 700 is below reuse-threshold 800");
	accepted("family walk: the member's half-life replaces the group's thresholds",
		 FAMILY_MEMBER("65002",
			       "\"ipv6-unicast\":{\"dampening\":{\"half-life\":5,\"reuse-threshold\":800,\"suppress-threshold\":700,\"max-suppress-time\":20}}",
			       "\"ipv6-unicast\":{\"dampening\":{\"half-life\":10}}"));
	not_of_family("family walk: dampening in ipv4-vpn is not of the family",
		      BGP("\"neighbor\":[" NEIGHBOR_REMOTE
			  ",\"address-family\":{\"ipv4-vpn\":{\"dampening\":{\"enabled\":true}}}}]"),
		      "/address-family/ipv4-vpn/dampening/enabled");
	not_of_family("family walk: weight in l2vpn-evpn is not of the family",
		      BGP("\"group\":[{\"name\":\"G\",\"address-family\":{\"l2vpn-evpn\":{\"weight\":5}}}]"),
		      "/address-family/l2vpn-evpn/weight");
	not_of_family("family walk: link-local-next-hop-unchanged in ipv6-multicast is not of the family",
		      BGP("\"neighbor\":[" NEIGHBOR_REMOTE
			  ",\"address-family\":{\"ipv6-multicast\":{\"link-local-next-hop-unchanged\":true}}}]"),
		      "/address-family/ipv6-multicast/link-local-next-hop-unchanged");
	not_of_family("family walk: as-override in l2vpn-evpn is not of the family",
		      BGP("\"neighbor\":[" NEIGHBOR_REMOTE
			  ",\"address-family\":{\"l2vpn-evpn\":{\"as-override\":true}}}]"),
		      "/address-family/l2vpn-evpn/as-override");
	/* built since, accepted (were refused as not built before it) */
	accepted("family session walk: allow-own-as of unreachability is built",
		 BGP("\"neighbor\":[" NEIGHBOR_REMOTE
		     ",\"address-family\":{\"ipv4-unreachability\":{\"allow-own-as\":2}}}]"));
	accepted("family session walk: the session side is built: prefix-limit",
		 BGP("\"neighbor\":[" NEIGHBOR_REMOTE
		     ",\"address-family\":{\"ipv4-unicast\":{\"prefix-limit\":{\"maximum\":10}}}}]"));
}

/* Whether the table has a row below the family container name. */
static bool family_rows_in(const char *name)
{
	char prefix[XPATH_MAXLEN];
	size_t i;

	snprintfrr(prefix, sizeof(prefix), "address-family/%s/", name);
	for (i = 0; i < bgp_model_neighbor_leaves_count; i++)
		if (!strncmp(bgp_model_neighbor_leaves[i].path, prefix, strlen(prefix)))
			return true;
	return false;
}

/*
 * Every family through the lookup of the family walks
 * (bgp_model_neighbor_af_family()): every pair bgpd holds for a peer
 * (FOREACH_AFI_SAFI and the unspecified ones) has an answer without
 * stopping the program (l2vpn-evpn included),
 * and every family container of the schema below a neighbor, a group
 * and an interface neighbor is either applied by the walks with rows in the
 * table, or has no row (its leaves are refused, schema_cases()).
 */
static void families_cases(void)
{
	static const char *const lists[] = {
		BASE_SCHEMA "/neighbor/address-family",
		BASE_SCHEMA "/group/address-family",
		BASE_SCHEMA "/interface-neighbor/address-family",
		/* the six families of a view's neighbor and group */
		"/frr-bgp:bgp/view/neighbor/address-family",
		"/frr-bgp:bgp/view/group/address-family",
	};
	const char *name, *labeled, *lu_name, *lu_labeled;
	const struct lysc_node *container, *family;
	bool pairs_ok = true, schema_ok = true, applied;
	size_t count = 0, i;
	afi_t afi;
	safi_t safi;

	for (afi = AFI_UNSPEC; afi < AFI_MAX; afi++)
		for (safi = SAFI_UNSPEC; safi < SAFI_MAX; safi++) {
			name = bgp_model_neighbor_af_family(afi, safi, &labeled);
			if (!name) {
				if (labeled) {
					printf("pair %d/%d: no family but a labeled one\n", afi,
					       safi);
					pairs_ok = false;
				}
				continue;
			}
			count++;
			if (!schema_at(schema_at(NULL, lists[0]), name) || !family_rows_in(name)) {
				printf("pair %d/%d: %s is no family of the schema with rows\n",
				       afi, safi, name);
				pairs_ok = false;
			}
			if (!labeled)
				continue;
			lu_name = bgp_model_neighbor_af_family(afi, SAFI_LABELED_UNICAST,
							       &lu_labeled);
			if (safi != SAFI_UNICAST || !lu_name || strcmp(lu_name, labeled) ||
			    lu_labeled) {
				printf("pair %d/%d: labeled unicast %s is not of its AFI\n", afi,
				       safi, labeled);
				pairs_ok = false;
			}
		}
	/* and the two of unreachability and link-state */
	check("families: every pair of bgpd has an answer, fourteen are applied",
	      pairs_ok && count == 14);

	for (i = 0; i < array_size(lists); i++) {
		container = schema_at(NULL, lists[i]);
		assert(container);
		for (family = lysc_node_child(container); family; family = family->next) {
			applied = false;
			for (afi = AFI_UNSPEC; afi < AFI_MAX; afi++)
				for (safi = SAFI_UNSPEC; safi < SAFI_MAX; safi++) {
					name = bgp_model_neighbor_af_family(afi, safi, &labeled);
					if (name && !strcmp(name, family->name))
						applied = true;
				}
			if (applied != family_rows_in(family->name)) {
				printf("%s/%s: %s by the walks, %s in the table\n", lists[i],
				       family->name, applied ? "applied" : "not applied",
				       family_rows_in(family->name) ? "rows" : "no row");
				schema_ok = false;
			}
		}
	}
	check("families: every family of the schema is applied with rows or has no row", schema_ok);
}

/*
 * The settings in a family of a neighbor of a view: built in the six
 * families a view's neighbor has, resolved inside the view, the rules as
 * for vrf default under the view's AS.
 */
static void family_view_cases(void)
{
	accepted("family view: the family leaves at a group and a member of a view",
		 TOP(VIEW1("\"group\":[{\"name\":\"G\",\"remote-as\":65002,\"address-family\":{\"ipv4-unicast\":" FAMILY_UNICAST_ENTRY(
			 "false",
			 FAMILY_EXTERNAL) "}}}],\"neighbor\":[{\"address\":\"192.0.2.2\",\"group\":\"G\","
					  /* multicast, labeled unicast is not of a view */
					  "\"address-family\":{\"ipv6-multicast\":" FAMILY_UNICAST_ENTRY(
						  "false", "") "}}}]")));
	refused("family view: route-reflector-client of an external neighbor of a view",
		TOP(VIEW1(
			"\"neighbor\":[{\"address\":\"192.0.2.2\",\"remote-as\":65002,\"address-family\":{\"ipv4-unicast\":{\"route-reflector-client\":true}}}]")),
		"view v1: " FAMILY_NOT_INTERNAL("ipv4-unicast", "this one is external"));
	refused("family view: as-override of an internal neighbor of a view by the view's AS",
		TOP(VIEW1(
			"\"neighbor\":[{\"address\":\"192.0.2.2\",\"remote-as\":65010,\"address-family\":{\"ipv4-multicast\":{\"as-override\":true}}}]")),
		"view v1: " FAMILY_NOT_EXTERNAL("ipv4-multicast", "as-override",
						"this one is internal"));
}

#define LABELED_VIEW "view v1: /frr-bgp:bgp/view[name='v1']/"

/*
 * Labeled unicast is a family of vrf default alone: what a neighbor,
 * group or the neighbor-defaults of a view or a tenant sets in it is
 * refused as not of the family, before every other refusal of the instance;
 * its implicit default is no setting, the other families stay.
 */
static void labeled_unicast_cases(void)
{
	refused("labeled unicast: a group of a view in labeled unicast",
		TOP(VIEW1("\"group\":[{\"name\":\"G\",\"address-family\":{"
			  "\"ipv6-labeled-unicast\":{\"route-reflector-client\":true}}}]")),
		LABELED_VIEW
		"group[name='G']/address-family/ipv6-labeled-unicast/route-reflector-client: " BGP_MODEL_NOT_OF_FAMILY);
	refused("labeled unicast: the neighbor-defaults of a view in labeled unicast",
		TOP(VIEW1("\"neighbor-defaults\":{\"address-family\":{"
			  "\"ipv6-labeled-unicast\":{\"admin-state\":\"enable\"}}}")),
		LABELED_VIEW
		"neighbor-defaults/address-family/ipv6-labeled-unicast/admin-state: " BGP_MODEL_NOT_OF_FAMILY);
	accepted("labeled unicast: the neighbor-defaults of a view, labeled unicast disabled at its default",
		 TOP(VIEW1("\"neighbor-defaults\":{\"address-family\":{"
			   "\"ipv4-multicast\":{\"admin-state\":\"enable\"}}}")));
	accepted("labeled unicast: a neighbor of a view in multicast",
		 TOP(VIEW1("\"neighbor\":[" NEIGHBOR_REMOTE ",\"address-family\":{"
			   "\"ipv4-multicast\":{\"admin-state\":\"enable\"}}}]")));
	refused("labeled unicast: a neighbor of a tenant in labeled unicast",
		"{\"frr-vrf:vrf\":[{\"name\":\"t1\",\"frr-bgp:bgp\":{"
		"\"neighbor\":[" NEIGHBOR_REMOTE ",\"address-family\":{"
		"\"ipv4-labeled-unicast\":{\"admin-state\":\"enable\"}}}]}}]}",
		"/frr-vrf:vrf[name='t1']/frr-bgp:bgp/neighbor[address='192.0.2.2']/address-family/ipv4-labeled-unicast/admin-state: " BGP_MODEL_NOT_OF_FAMILY);
	accepted("labeled unicast: a neighbor of vrf default in labeled unicast",
		 BGP("\"neighbor\":[" NEIGHBOR_REMOTE ",\"address-family\":{"
		     "\"ipv4-unicast\":{\"admin-state\":\"disable\"},\"ipv4-labeled-unicast\":{\"admin-state\":\"enable\"}}}]"));
}

/* A vrf entry name with body as its BGP. */
#define TENANT_L3VPN(name, body) "{\"name\":\"" name "\",\"frr-bgp:bgp\":{" body "}}"
/* vrf default (AS 65001) with base, and the vrf entries vrfs. */
#define TENANT_TREE(base, vrfs)                                                                   \
	"{\"frr-vrf:vrf\":[{\"name\":\"default\",\"type\":\"shared\",\"frr-bgp:bgp\":{"           \
	"\"autonomous-system\":65001" base "}}," vrfs "]}"
#define TENANT_PREFIX "vrf t1: neighbor 192.0.2.2: "
#define TENANT_PATH   "/frr-vrf:vrf[name='t1']/frr-bgp:bgp/"
#define TENANT_SHARED(name, first, second)                                                        \
	"interface-neighbor " name " is in " first " and in " second                              \
	": " BGP_MODEL_SHARED_INTERFACE
#define TENANT_IFACE(name) "{\"interface\":\"" name "\",\"remote-as\":\"external\"}"

/*
 * The families of vrf default only in the neighbor-defaults of a
 * tenant: the admin-state of each is refused as not of the family. The
 * families are this test's own list, not the family table it checks.
 * Labeled unicast has its case in tenant_cases(), the schema's must
 * refuses IPv4 labeled unicast beside unicast first.
 */
static void tenant_defaults_cases(void)
{
	static const char *const families[] = {
		"ipv4-vpn", "ipv6-vpn", "ipv4-flowspec", "ipv6-flowspec", "l2vpn-evpn",
	};
	char json[1024], want[1024], errmsg[1024];
	bool ok = true;
	size_t i;

	for (i = 0; i < array_size(families); i++) {
		snprintfrr(json, sizeof(json),
			   TENANT_TREE("",
				       TENANT_L3VPN("t1",
						    "\"neighbor-defaults\":{\"address-family\":{\"%s\":{\"admin-state\":\"enable\"}}}")),
			   families[i]);
		snprintfrr(want, sizeof(want),
			   TENANT_PATH "neighbor-defaults/address-family/%s/admin-state: %s",
			   families[i], BGP_MODEL_NOT_OF_FAMILY);
		if (rules_on(json, errmsg, sizeof(errmsg)) != NB_ERR_VALIDATION ||
		    strcmp(errmsg, want)) {
			printf("%s: got '%s' where '%s' was due\n", families[i], errmsg, want);
			ok = false;
		}
	}
	check("tenant: every family of vrf default only in a tenant's neighbor-defaults is not of the family",
	      ok);
}

/*
 * The neighbors of the BGP of a tenant: built leaf by leaf and resolved
 * inside the tenant, the rules that ask the session type with the AS the
 * tenant runs with (its own, else vrf default's), labeled unicast not of the family, one
 * address in vrf default and a tenant (each VRF has its own), and
 * one interface the interface neighbor of one instance at most.
 */
static void tenant_cases(void)
{
	accepted("tenant: a group and a member of a tenant, with an override",
		 TENANT_TREE("",
			     TENANT_L3VPN("t1",
					  "\"group\":[{\"name\":\"G\",\"remote-as\":\"external\",\"admin-state\":\"disable\"}],\"neighbor\":[{\"address\":\"192.0.2.2\",\"group\":\"G\",\"admin-state\":\"enable\",\"transport\":{\"passive-mode\":true}}]")));
	refused("tenant: a member resolves the group of its tenant, not vrf default's",
		TENANT_TREE(",\"group\":[{\"name\":\"G\",\"remote-as\":\"external\"}]",
			    TENANT_L3VPN("t1",
					 "\"group\":[{\"name\":\"G\"}],\"neighbor\":[{\"address\":\"192.0.2.2\",\"group\":\"G\"}]")),
		TENANT_PREFIX REMOTE_AS_G);
	refused("tenant: local-as of a tenant's neighbor is vrf default's AS the tenant runs with",
		TENANT_TREE("", TENANT_L3VPN("t1", "\"neighbor\":[" NEIGHBOR_REMOTE
						   ",\"local-as\":{\"as-number\":65001}}]")),
		TENANT_PREFIX "local-as/as-number 65001 is the instance's autonomous-system");
	accepted("tenant: local-as of a tenant's neighbor is vrf default's AS, the tenant has its own",
		 TENANT_TREE("",
			     TENANT_L3VPN("t1",
					  "\"autonomous-system\":65010,\"neighbor\":[" NEIGHBOR_REMOTE
					  ",\"local-as\":{\"as-number\":65001}}]")));
	refused("tenant: route-reflector-client of an external neighbor of a tenant on vrf default's AS",
		TENANT_TREE("",
			    TENANT_L3VPN("t1",
					 "\"neighbor\":[" NEIGHBOR_REMOTE
					 ",\"address-family\":{\"ipv4-unicast\":{\"route-reflector-client\":true}}}]")),
		"vrf t1: " FAMILY_NOT_INTERNAL("ipv4-unicast", "this one is external"));
	accepted("tenant: route-reflector-client of a neighbor of vrf default's AS in a tenant",
		 TENANT_TREE("",
			     TENANT_L3VPN("t1",
					  "\"neighbor\":[{\"address\":\"192.0.2.2\",\"remote-as\":65001,\"address-family\":{\"ipv4-unicast\":{\"route-reflector-client\":true}}}]")));
	not_built("tenant: a neighbor leaf of a tenant that is not built",
		  TENANT_TREE("",
			      TENANT_L3VPN("t1",
					   "\"neighbor\":[" NEIGHBOR_REMOTE
					   ",\"address-family\":{\"ipv4-unicast\":{\"outbound-route-filter\":\"receive\"}}}]")),
		  TENANT_PATH
		  "neighbor[address='192.0.2.2']/address-family/ipv4-unicast/outbound-route-filter");
	/*
	 * IPv6: ipv4-unicast of neighbor-defaults is enabled at its default,
	 * so the schema's must refuses IPv4 labeled unicast beside it before
	 * any rule runs.
	 */
	refused("tenant: labeled unicast in the neighbor-defaults of a tenant",
		TENANT_TREE("",
			    TENANT_L3VPN("t1",
					 "\"neighbor-defaults\":{\"address-family\":{\"ipv6-labeled-unicast\":{\"admin-state\":\"enable\"}}}")),
		TENANT_PATH
		"neighbor-defaults/address-family/ipv6-labeled-unicast/admin-state: " BGP_MODEL_NOT_OF_FAMILY);
	accepted("tenant: one address in vrf default and a tenant",
		 TENANT_TREE(",\"neighbor\":[" NEIGHBOR_REMOTE "}]",
			     TENANT_L3VPN("t1", "\"neighbor\":[" NEIGHBOR_REMOTE "}]")));
	refused("tenant: one interface in vrf default and a tenant",
		TENANT_TREE(",\"interface-neighbor\":[" TENANT_IFACE("eth0") "]",
			    TENANT_L3VPN("t1", "\"interface-neighbor\":[" TENANT_IFACE("eth0") "]")),
		TENANT_SHARED("eth0", "vrf default", "vrf t1"));
	refused("tenant: one interface in two tenants",
		TENANT_TREE("",
			    TENANT_L3VPN("t1",
					 "\"interface-neighbor\":[" TENANT_IFACE(
						 "eth1") "]") "," TENANT_L3VPN("t2",
									       "\"interface-neighbor\":[" TENANT_IFACE(
										       "eth1") "]")),
		TENANT_SHARED("eth1", "vrf t1", "vrf t2"));
	accepted("tenant: other interfaces in vrf default and two tenants",
		 TENANT_TREE(",\"interface-neighbor\":[" TENANT_IFACE("eth0") "]",
			     TENANT_L3VPN("t1",
					  "\"interface-neighbor\":[" TENANT_IFACE(
						  "eth1") "]") "," TENANT_L3VPN("t2",
										"\"interface-neighbor\":[" TENANT_IFACE(
											"eth2") "]")));
}

/*
 * The service domain of a session: a session leaf a member inherits from
 * its group, at most one, and only in vrf default.
 */

#define DOMAIN_DC "{\"name\":\"dc\",\"underlay-vrf\":\"default\",\"transport\":{\"vxlan\":{}}}"
/* frr-services with the domain dc and the vrf entries vrfs. */
#define DOMAIN_SVC(vrfs)                                                                          \
	"\"frr-services:services\":{\"domain\":[" DOMAIN_DC "]},\"frr-vrf:vrf\":[" vrfs "]"
/* The entry of vrf default (AS 65001), the domain's underlay, with body. */
#define DOMAIN_DEFAULT(body)                                                                            \
	"{\"name\":\"default\",\"type\":\"underlay\",\"frr-bgp:bgp\":{\"autonomous-system\":65001" body \
	"}}"
/* vrf default with body and the domain dc. */
#define DOMAIN_TREE(body) "{" DOMAIN_SVC(DOMAIN_DEFAULT(body)) "}"
/* The same with the view v1, whose body is view. */
#define DOMAIN_VIEW_TREE(view)                                                                    \
	"{\"frr-bgp:bgp\":{" VIEW1(view) "}," DOMAIN_SVC(DOMAIN_DEFAULT("")) "}"
/* The same with the tenant t1, whose BGP is body. */
#define DOMAIN_TENANT_TREE(body)                                                                  \
	"{" DOMAIN_SVC(DOMAIN_DEFAULT("") "," TENANT_L3VPN("t1", body)) "}"
#define DOMAIN_GROUP  "\"group\":[{\"name\":\"G\",\"remote-as\":\"external\",\"domain\":[\"dc\"]}]"
#define DOMAIN_MEMBER "{\"address\":\"192.0.2.2\",\"group\":\"G\"}"
#define DOMAIN_OWN    NEIGHBOR_REMOTE ",\"domain\":[\"dc\"]}"

/* The rules refuse the tree of json for the domain of an instance other than vrf default. */
static void domain_refused(const char *name, const char *json, const char *path)
{
	char errmsg[1024];
	bool ok = rules_on(json, errmsg, sizeof(errmsg)) == NB_ERR_VALIDATION &&
		  strstr(errmsg, path) && strstr(errmsg, BGP_MODEL_DOMAIN_BASE_ONLY);

	if (!ok)
		printf("got '%s' where '%s...: %s' was due\n", errmsg, path,
		       BGP_MODEL_DOMAIN_BASE_ONLY);
	check(name, ok);
}

/* libyang refuses the tree of json with a text that holds want. */
static void schema_refused(const char *name, const char *json, const char *want)
{
	struct lyd_node *dnode = NULL;
	const char *why;
	bool ok;

	ok = lyd_parse_data_mem(ly_native_ctx, json, LYD_JSON, LYD_PARSE_STRICT,
				LYD_VALIDATE_NO_STATE, &dnode) != LY_SUCCESS;
	why = ly_last_errmsg();
	ok = ok && why && strstr(why, want);
	if (!ok)
		printf("got '%s' where a refusal with '%s' was due\n", why ? why : "", want);
	lyd_free_all(dnode);
	check(name, ok);
}

static void domain_cases(void)
{
	struct lyd_node *tree;
	struct bgp_model_layers member, own, alone;
	const struct lyd_node *from;
	char items[64];

	accepted("domain: a neighbor's own in vrf default",
		 DOMAIN_TREE(",\"neighbor\":[" DOMAIN_OWN "]"));
	accepted("domain: a group's and its member's in vrf default",
		 DOMAIN_TREE("," DOMAIN_GROUP ",\"neighbor\":[" DOMAIN_MEMBER "]"));
	accepted("domain: an interface neighbor's own in vrf default",
		 DOMAIN_TREE(",\"interface-neighbor\":[{\"interface\":\"eth0\","
			     "\"remote-as\":\"external\",\"domain\":[\"dc\"]}]"));

	tree = tree_of(DOMAIN_TREE("," DOMAIN_GROUP ",\"neighbor\":[" DOMAIN_MEMBER
				   ",{\"address\":\"192.0.2.3\",\"group\":\"G\","
				   "\"domain\":[\"dc\"]},"
				   "{\"address\":\"192.0.2.4\",\"remote-as\":65004}]"));
	layers_of_entry(tree, NEIGHBOR("192.0.2.2"), &member);
	layers_of_entry(tree, NEIGHBOR("192.0.2.3"), &own);
	layers_of_entry(tree, NEIGHBOR("192.0.2.4"), &alone);
	from = bgp_model_inherited(&member, "domain");
	items_of(from, "domain", items, sizeof(items));
	check("domain: a member that writes none has its group's",
	      from && from == member.group && !strcmp(items, "dc"));
	from = bgp_model_inherited(&own, "domain");
	items_of(from, "domain", items, sizeof(items));
	check("domain: a member's own", from && from == own.own && !strcmp(items, "dc"));
	check("domain: none where no layer writes it", !bgp_model_inherited(&alone, "domain"));
	lyd_free_all(tree);

	schema_refused("domain: a second entry",
		       "{\"frr-services:services\":{\"domain\":[" DOMAIN_DC ","
		       "{\"name\":\"dc2\",\"underlay-vrf\":\"default\",\"transport\":{\"vxlan\":{}}}]},"
		       "\"frr-vrf:vrf\":[" DOMAIN_DEFAULT(",\"neighbor\":[" NEIGHBOR_REMOTE
							  ",\"domain\":[\"dc\",\"dc2\"]}]") "]}",
		       "Too many \"domain\" instances");

	domain_refused("domain: a neighbor of a view",
		       DOMAIN_VIEW_TREE("\"neighbor\":[" DOMAIN_OWN "]"),
		       "/frr-bgp:bgp/view[name='v1']/neighbor[address='192.0.2.2']/domain");
	domain_refused("domain: a group of a view", DOMAIN_VIEW_TREE(DOMAIN_GROUP),
		       "/frr-bgp:bgp/view[name='v1']/group[name='G']/domain");
	domain_refused("domain: a neighbor of a tenant",
		       DOMAIN_TENANT_TREE("\"neighbor\":[" DOMAIN_OWN "]"),
		       TENANT_PATH "neighbor[address='192.0.2.2']/domain");
	domain_refused("domain: a group of a tenant", DOMAIN_TENANT_TREE(DOMAIN_GROUP),
		       TENANT_PATH "group[name='G']/domain");
	domain_refused("domain: an interface neighbor of a tenant",
		       DOMAIN_TENANT_TREE("\"interface-neighbor\":[{\"interface\":\"eth0\","
					  "\"remote-as\":\"external\",\"domain\":[\"dc\"]}]"),
		       TENANT_PATH "interface-neighbor[interface='eth0']/domain");
	accepted("domain: a view's neighbors without it",
		 DOMAIN_VIEW_TREE("\"neighbor\":[" NEIGHBOR_REMOTE "}]"));
}

/*
 * The session side of a neighbor's families: the units
 * prefix-limit/ and addpath/send, the rules on values and on trees
 * (deterministic MED written for best-per-neighbor-as, count-rejected-routes
 * with keep-pre-policy-routes, no prefix-limit option without its maximum
 * at a layer).
 */

#define DMED_TRUE  "\"best-path\":{\"med\":{\"deterministic\":true}},"
#define DMED_FALSE "\"best-path\":{\"med\":{\"deterministic\":false}},"
#define FAMILY_SESSION_PMAX                                                                       \
	"\"prefix-limit\":{\"maximum\":100,\"warning-threshold\":80,\"warning-only\":true,"       \
	"\"restart-interval\":5,\"count-rejected-routes\":true}"
/* the addpath leaves with send send */
#define FAMILY_SESSION_ADDPATH(send)                                                              \
	"\"addpath\":{" send ",\"receive\":false,\"receive-paths-limit\":4}"
#define FAMILY_SESSION_SELECTED "\"send\":\"best-selected\",\"best-selected-count\":2"
#define FAMILY_SESSION_LEAVES(send)                                                               \
	"{\"keep-pre-policy-routes\":true," FAMILY_SESSION_PMAX "," FAMILY_SESSION_ADDPATH(send)
/* every leaf of the session side in every family of vrf default that has it */
#define FAMILY_SESSION_FAMILIES(send)                                                                                                                                                                                         \
	"\"address-family\":{"                                                                                                                                                                                                \
	"\"ipv4-unicast\":" FAMILY_SESSION_LEAVES(                                                                                                                                                                            \
		send) "},"                                                                                                                                                                                                    \
		      "\"ipv4-multicast\":" FAMILY_SESSION_LEAVES(                                                                                                                                                            \
			      send) "},"                                                                                                                                                                                      \
				    "\"ipv4-labeled-unicast\":" FAMILY_SESSION_LEAVES(                                                                                                                                        \
					    send) "},"                                                                                                                                                                        \
						  "\"ipv6-unicast\":" FAMILY_SESSION_LEAVES(                                                                                                                                  \
							  send) "},"                                                                                                                                                          \
								"\"ipv6-multicast\":" FAMILY_SESSION_LEAVES(                                                                                                                  \
									send) "},"                                                                                                                                            \
									      "\"ipv6-labeled-unicast\":" FAMILY_SESSION_LEAVES(                                                                                              \
										      send) "},"                                                                                                                              \
											    "\"ipv4-vpn\":" FAMILY_SESSION_LEAVES(                                                                                            \
												    send) "},"                                                                                                                \
													  "\"ipv6-vpn\":" FAMILY_SESSION_LEAVES(                                                                              \
														  send) "},"                                                                                                  \
															"\"l2vpn-evpn\":" FAMILY_SESSION_LEAVES(                                                              \
																send) "},"                                                                                    \
																      "\"ipv4-unreachability\":{\"admin-state\":\"enable\",\"prefix-limit\":{\"maximum\":10," \
																      "\"warning-only\":false},\"advertised-prefix-limit\":20,\"allow-own-as\":\"origin\"},"  \
																      "\"ipv6-unreachability\":{\"admin-state\":\"disable\",\"allow-own-as\":3},"             \
																      "\"link-state\":{\"admin-state\":\"enable\"}}"
/* G and its member 192.0.2.2, both with FAMILY_SESSION_FAMILIES(send), in an instance with head */
#define FAMILY_SESSION_EVERYWHERE(head, send)                                                              \
	BGP(head "\"group\":[{\"name\":\"G\",\"remote-as\":65002," FAMILY_SESSION_FAMILIES(                \
		send) "}],"                                                                                \
		      "\"neighbor\":[{\"address\":\"192.0.2.2\",\"group\":\"G\"," FAMILY_SESSION_FAMILIES( \
			      send) "}]")

/* The member 192.0.2.2 of G (remote-as 65002) in an instance with head, the leaves group and own. */
#define FAMILY_SESSION_MEMBER(head, group, own)                                                   \
	BGP(head "\"group\":[{\"name\":\"G\",\"remote-as\":65002,\"address-family\":{" group      \
		 "}}],"                                                                           \
		 "\"neighbor\":[{\"address\":\"192.0.2.2\",\"group\":\"G\","                      \
		 "\"address-family\":{" own "}}]")

#define FAMILY_SESSION_PER_AS(family)                                                             \
	"address-family/" family "/addpath/send best-per-neighbor-as needs "                      \
	"best-path/med/deterministic written true in the instance: bgpd sends the best path "     \
	"per AS only with deterministic MED"
#define FAMILY_SESSION_COUNT_KEEP(family)                                                         \
	"address-family/" family "/prefix-limit/count-rejected-routes needs "                     \
	"keep-pre-policy-routes true: bgpd counts the rejected routes it keeps"
#define FAMILY_SESSION_COUNT_NONE(family)                                                         \
	"address-family/" family "/prefix-limit/count-rejected-routes is true: this family "      \
	"keeps no rejected routes to count"
#define FAMILY_SESSION_OPTIONS(family)                                                            \
	"address-family/" family "/prefix-limit: warning-threshold, warning-only, "               \
	"restart-interval and count-rejected-routes are set only beside maximum"

/* G writes a limit with options and best-selected, the member a maximum alone and all paths. */
static const char family_session_layered[] = FAMILY_SESSION_MEMBER(
	"",
	"\"ipv4-unicast\":{\"prefix-limit\":{\"maximum\":100,\"restart-interval\":5,\"warning-only\":true},\"addpath\":{" FAMILY_SESSION_SELECTED
	",\"receive-paths-limit\":4}},\"ipv6-unicast\":{\"prefix-limit\":{\"maximum\":100,\"restart-interval\":5},\"addpath\":{" FAMILY_SESSION_SELECTED
	"}}",
	"\"ipv4-unicast\":{\"prefix-limit\":{\"maximum\":10},\"addpath\":{\"send\":\"all\"}}");

static void family_session_resolver_cases(void)
{
	struct lyd_node *tree = tree_of(family_session_layered);
	const char *v4 = "address-family/ipv4-unicast/";
	const char *v6 = "address-family/ipv6-unicast/";
	struct bgp_model_layers n2;
	char path[128];

	layers_of_entry(tree, NEIGHBOR("192.0.2.2"), &n2);
#define AT(family, leaf) (snprintfrr(path, sizeof(path), "%s%s", family, leaf), path)
	check("family session unit prefix-limit: the member's maximum leaves the group's options",
	      bgp_model_inherited(&n2, AT(v4, "prefix-limit/restart-interval")) == n2.own &&
		      bgp_model_inherited_number(&n2, AT(v4, "prefix-limit/restart-interval"),
						 0) == 0 &&
		      !bgp_model_inherited_bool(&n2, AT(v4, "prefix-limit/warning-only"), false) &&
		      bgp_model_inherited_number(&n2, AT(v4, "prefix-limit/maximum"), 0) == 10);
	check("family session unit prefix-limit: the group's limit with its options where the member writes none",
	      bgp_model_inherited(&n2, AT(v6, "prefix-limit/warning-threshold")) == n2.group &&
		      bgp_model_inherited_number(&n2, AT(v6, "prefix-limit/restart-interval"),
						 0) == 5);
	check("family session unit addpath: the member's send leaves the group's count",
	      bgp_model_inherited(&n2, AT(v4, "addpath/best-selected-count")) == n2.own &&
		      bgp_model_inherited_number(&n2, AT(v4, "addpath/best-selected-count"), 0) ==
			      0);
	check("family session addpath: receive-paths-limit resolves alone, from the group",
	      bgp_model_inherited(&n2, AT(v4, "addpath/receive-paths-limit")) == n2.group &&
		      bgp_model_inherited_number(&n2, AT(v4, "addpath/receive-paths-limit"), 0) ==
			      4);
	check("family session unit: the leaves of both units below every family",
	      bgp_model_unit_has(BGP_MODEL_UNIT_PREFIX_LIMIT,
				 "address-family/ipv4-unreachability/prefix-limit/count-rejected-routes") &&
		      bgp_model_unit_has(BGP_MODEL_UNIT_ADDPATH,
					 "address-family/l2vpn-evpn/addpath/best-selected-count") &&
		      !bgp_model_unit_has(BGP_MODEL_UNIT_ADDPATH,
					  "address-family/ipv4-unicast/addpath/receive") &&
		      !bgp_model_unit_has(BGP_MODEL_UNIT_PREFIX_LIMIT, "prefix-limit/maximum"));
#undef AT
	yang_dnode_free(tree);
}

static void family_session_value_cases(void)
{
	char text[512] = "";

	check("family session rule best-per-neighbor-as: with deterministic MED written true, or another send",
	      !bgp_model_best_per_as_refused("ipv4-unicast", true, true, text, sizeof(text)) &&
		      !bgp_model_best_per_as_refused("ipv4-unicast", false, false, text,
						     sizeof(text)));
	check("family session rule best-per-neighbor-as: without deterministic MED written true",
	      bgp_model_best_per_as_refused("ipv6-vpn", true, false, text, sizeof(text)) &&
		      !strcmp(text, FAMILY_SESSION_PER_AS("ipv6-vpn")));
	check("family session rule count-rejected-routes: with keep-pre-policy-routes, or false",
	      !bgp_model_count_rejected_refused("ipv4-unicast", true, true, true, text,
						sizeof(text)) &&
		      !bgp_model_count_rejected_refused("ipv4-unicast", false, false, true, text,
							sizeof(text)));
	check("family session rule count-rejected-routes: without keep-pre-policy-routes",
	      bgp_model_count_rejected_refused("l2vpn-evpn", true, false, true, text,
					       sizeof(text)) &&
		      !strcmp(text, FAMILY_SESSION_COUNT_KEEP("l2vpn-evpn")));
	check("family session rule count-rejected-routes: in a family that keeps nothing",
	      bgp_model_count_rejected_refused("ipv4-unreachability", true, false, false, text,
					       sizeof(text)) &&
		      !strcmp(text, FAMILY_SESSION_COUNT_NONE("ipv4-unreachability")));
	check("family session rule prefix-limit options: beside maximum, or none",
	      !bgp_model_prefix_limit_options_refused("ipv4-unicast", true, true, text,
						      sizeof(text)) &&
		      !bgp_model_prefix_limit_options_refused("ipv4-unicast", false, false, text,
							      sizeof(text)));
	check("family session rule prefix-limit options: without maximum",
	      bgp_model_prefix_limit_options_refused("ipv6-multicast", false, true, text,
						     sizeof(text)) &&
		      !strcmp(text, FAMILY_SESSION_OPTIONS("ipv6-multicast")));
}

static void family_session_walk_cases(void)
{
	accepted("family session walk: every family session leaf in every family at a group and a member",
		 FAMILY_SESSION_EVERYWHERE(DMED_TRUE, FAMILY_SESSION_SELECTED));
	accepted("family session walk: best-per-neighbor-as everywhere with deterministic MED written true",
		 FAMILY_SESSION_EVERYWHERE(DMED_TRUE, "\"send\":\"best-per-neighbor-as\""));
	refused_default("family session walk: best-per-neighbor-as without deterministic MED written",
			FAMILY_SESSION_MEMBER(
				"", "",
				"\"ipv4-unicast\":{\"addpath\":{\"send\":\"best-per-neighbor-as\"}}"),
			"neighbor 192.0.2.2: " FAMILY_SESSION_PER_AS("ipv4-unicast"));
	refused_default("family session walk: best-per-neighbor-as of the group with deterministic MED written false",
			FAMILY_SESSION_MEMBER(DMED_FALSE,
					      "\"l2vpn-evpn\":{\"addpath\":{\"send\":\"best-per-neighbor-as\"}}",
					      ""),
			"neighbor 192.0.2.2: " FAMILY_SESSION_PER_AS("l2vpn-evpn"));
	refused_default("family session walk: best-per-neighbor-as in a family that is disabled",
			FAMILY_SESSION_MEMBER("",
					      "\"ipv6-multicast\":{\"admin-state\":\"disable\",\"addpath\":{\"send\":\"best-per-neighbor-as\"}}",
					      ""),
			"neighbor 192.0.2.2: " FAMILY_SESSION_PER_AS("ipv6-multicast"));
	accepted("family session walk: the member's send all under the group's best-per-neighbor-as",
		 FAMILY_SESSION_MEMBER("",
				       "\"ipv4-unicast\":{\"addpath\":{\"send\":\"best-per-neighbor-as\"}}",
				       "\"ipv4-unicast\":{\"addpath\":{\"send\":\"all\"}}"));
	refused("family session walk: best-per-neighbor-as of a view's neighbor without the view's deterministic MED",
		BASE_TOP("\"best-path\":{\"med\":{\"deterministic\":true}}",
			 VIEW1("\"neighbor\":[{\"address\":\"192.0.2.2\",\"remote-as\":65002,\"address-family\":{\"ipv4-unicast\":{\"addpath\":{\"send\":\"best-per-neighbor-as\"}}}}]")),
		"view v1: neighbor 192.0.2.2: " FAMILY_SESSION_PER_AS("ipv4-unicast"));
	refused_default("family session walk: count-rejected-routes without keep-pre-policy-routes",
			FAMILY_SESSION_MEMBER(
				"", "\"ipv4-vpn\":{\"prefix-limit\":{\"maximum\":10}}",
				"\"ipv4-vpn\":{\"prefix-limit\":{\"maximum\":20,\"count-rejected-routes\":true}}"),
			"neighbor 192.0.2.2: " FAMILY_SESSION_COUNT_KEEP("ipv4-vpn"));
	accepted("family session walk: count-rejected-routes with the group's keep-pre-policy-routes",
		 FAMILY_SESSION_MEMBER(
			 "", "\"ipv4-unicast\":{\"keep-pre-policy-routes\":true}",
			 "\"ipv4-unicast\":{\"prefix-limit\":{\"maximum\":20,\"count-rejected-routes\":true}}"));
	refused_default("family session walk: count-rejected-routes in unreachability",
			FAMILY_SESSION_MEMBER(
				"", "",
				"\"ipv6-unreachability\":{\"prefix-limit\":{\"maximum\":20,\"count-rejected-routes\":true}}"),
			"neighbor 192.0.2.2: " FAMILY_SESSION_COUNT_NONE("ipv6-unreachability"));
	refused_default(
		"family session walk: a prefix-limit option of the member without its maximum",
		FAMILY_SESSION_MEMBER("", "\"ipv4-unicast\":{\"prefix-limit\":{\"maximum\":10}}",
				      "\"ipv4-unicast\":{\"prefix-limit\":{\"restart-interval\":5}}"),
		"neighbor 192.0.2.2: " FAMILY_SESSION_OPTIONS("ipv4-unicast"));
	refused_default("family session walk: a prefix-limit option of the group without its maximum",
			FAMILY_SESSION_MEMBER("",
					      "\"ipv4-unreachability\":{\"prefix-limit\":{\"warning-only\":true}}",
					      ""),
			"group G: " FAMILY_SESSION_OPTIONS("ipv4-unreachability"));
	accepted("family session walk: the member's maximum alone under the group's limit with options",
		 FAMILY_SESSION_MEMBER("",
				       "\"ipv4-unicast\":{\"prefix-limit\":{\"maximum\":10,\"restart-interval\":5,\"warning-threshold\":50}}",
				       "\"ipv4-unicast\":{\"prefix-limit\":{\"maximum\":20}}"));
}

/* vrf default of the given type, with its AS and body */
#define BGP_TYPED(type, body)                                                                     \
	"{\"frr-vrf:vrf\":[{\"name\":\"default\",\"type\":\"" type "\",\"frr-bgp:bgp\":{"         \
	"\"autonomous-system\":65001," body "}}]}"
#define X_DEFAULT_BGP "/frr-vrf:vrf[name='default']/frr-bgp:bgp/"

/*
 * A neighbor's, a group's or the neighbor-defaults' VPN family or EVPN is
 * of a vrf of type underlay or shared, as the instance's own.
 */
static void type_cases(void)
{
	refused("type: a neighbor's ipv4-vpn in a plain vrf default",
		BGP_TYPED("plain", "\"neighbor\":[" NEIGHBOR_REMOTE ",\"address-family\":{"
				   "\"ipv4-vpn\":{\"admin-state\":\"enable\"}}}]"),
		X_DEFAULT_BGP
		"neighbor[address='192.0.2.2']/address-family/ipv4-vpn/admin-state: " BGP_MODEL_TYPE_UNDERLAY);
	refused("type: a group's EVPN in a tenant vrf default",
		BGP_TYPED("tenant", "\"group\":[{\"name\":\"G\",\"address-family\":{"
				    "\"l2vpn-evpn\":{\"admin-state\":\"enable\"}}}]"),
		X_DEFAULT_BGP
		"group[name='G']/address-family/l2vpn-evpn/admin-state: " BGP_MODEL_TYPE_UNDERLAY);
	refused("type: the neighbor-defaults' EVPN in a plain vrf default",
		BGP_TYPED("plain", "\"neighbor-defaults\":{\"address-family\":{"
				   "\"l2vpn-evpn\":{\"admin-state\":\"enable\"}}}"),
		X_DEFAULT_BGP
		"neighbor-defaults/address-family/l2vpn-evpn/admin-state: " BGP_MODEL_TYPE_UNDERLAY);
	accepted("type: a neighbor's ipv4-vpn and EVPN in an underlay vrf default",
		 BGP_TYPED("underlay", "\"neighbor\":[" NEIGHBOR_REMOTE ",\"address-family\":{"
				       "\"ipv4-vpn\":{"
				       "\"admin-state\":\"enable\"},\"l2vpn-evpn\":{"
				       "\"admin-state\":\"enable\"}}}]"));
	accepted("type: a neighbor's labeled unicast in a plain vrf default",
		 BGP_TYPED("plain", "\"neighbor\":[" NEIGHBOR_REMOTE ",\"address-family\":{"
				    "\"ipv4-unicast\":{"
				    "\"admin-state\":\"disable\"},\"ipv4-labeled-unicast\":{"
				    "\"admin-state\":\"enable\"}}}]"));
}

/* a domain with the underlay-vrf ul, vrf default with base and ul with fabric */
#define TWO_UNDERLAYS(base, fabric)                                                               \
	"{\"frr-services:services\":{\"domain\":[{\"name\":\"dc\",\"underlay-vrf\":\"ul\","       \
	"\"transport\":{\"vxlan\":{}}}]},\"frr-vrf:vrf\":[{\"name\":\"default\","                 \
	"\"type\":\"shared\",\"frr-bgp:bgp\":{\"autonomous-system\":65001," base "}},{"           \
	"\"name\":\"ul\",\"linux-vrf\":\"ul\",\"type\":\"underlay\",\"frr-bgp:bgp\":{"            \
	"\"autonomous-system\":65001," fabric "}}]}"
#define NO_NEIGHBOR "\"router-id\":\"192.0.2.1\""
#define EVPN_NEIGHBOR                                                                             \
	"\"neighbor\":[" NEIGHBOR_REMOTE                                                          \
	",\"address-family\":{\"l2vpn-evpn\":{\"admin-state\":\"enable\"}}}]"

/*
 * EVPN routes come from the neighbors of one instance, the BGP of the
 * domain's underlay-vrf: whatever imports them has one table to look at.
 */
static void evpn_instance_cases(void)
{
	accepted("EVPN instance: a neighbor of the underlay-vrf",
		 TWO_UNDERLAYS(NO_NEIGHBOR, EVPN_NEIGHBOR));
	refused("EVPN instance: a neighbor of vrf default beside another underlay-vrf",
		TWO_UNDERLAYS(EVPN_NEIGHBOR, NO_NEIGHBOR),
		X_DEFAULT_BGP
		"neighbor[address='192.0.2.2']/address-family/l2vpn-evpn/admin-state: " BGP_MODEL_NOT_OF_FAMILY);
	refused("EVPN instance: neighbors of the underlay-vrf and of vrf default",
		TWO_UNDERLAYS(EVPN_NEIGHBOR, EVPN_NEIGHBOR),
		X_DEFAULT_BGP
		"neighbor[address='192.0.2.2']/address-family/l2vpn-evpn/admin-state: " BGP_MODEL_NOT_OF_FAMILY);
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

	resolver_cases();
	value_rule_cases();
	walk_cases();
	address_name_cases();
	session_value_cases();
	session_walk_cases();
	capability_value_cases();
	capability_walk_cases();
	interface_rule_cases();
	interface_walk_cases();
	interface_merged_walk_cases();
	view_cases();
	family_resolver_cases();
	family_value_cases();
	family_walk_cases();
	families_cases();
	family_view_cases();
	labeled_unicast_cases();
	tenant_cases();
	tenant_defaults_cases();
	domain_cases();
	family_session_resolver_cases();
	family_session_value_cases();
	family_session_walk_cases();
	table_cases();
	schema_cases("schema: every leaf below neighbor is built or refused by its path",
		     BASE_SCHEMA "/neighbor", NEIGHBOR("192.0.2.2"));
	schema_cases("schema: every leaf below group is built or refused by its path",
		     BASE_SCHEMA "/group", BASE "/group[name='G']");
	schema_cases("schema: every leaf below interface-neighbor is built or refused by its path",
		     BASE_SCHEMA "/interface-neighbor", INTERFACE("eth0"));
	schema_cases("schema: every leaf below a view's neighbor is built or refused by its path",
		     "/frr-bgp:bgp/view/neighbor",
		     "/frr-bgp:bgp/view[name='v1']/neighbor[address='192.0.2.2']");
	schema_cases("schema: every leaf below a view's group is built or refused by its path",
		     "/frr-bgp:bgp/view/group", "/frr-bgp:bgp/view[name='v1']/group[name='G']");
	schema_cases("schema: every leaf below a tenant's neighbor is built or refused by its path",
		     "/frr-vrf:vrf/frr-bgp:bgp/neighbor",
		     TENANT_PATH "neighbor[address='192.0.2.2']");
	schema_cases("schema: every leaf below a tenant's group is built or refused by its path",
		     "/frr-vrf:vrf/frr-bgp:bgp/group", TENANT_PATH "group[name='G']");
	schema_cases("schema: every leaf below a tenant's interface neighbor is built or refused by its path",
		     "/frr-vrf:vrf/frr-bgp:bgp/interface-neighbor",
		     TENANT_PATH "interface-neighbor[interface='eth0']");
	evpn_instance_cases();

	type_cases();

	printf("end.\n");

	cmd_terminate();
	vty_terminate();
	nb_terminate();
	yang_terminate();
	event_master_free(master);
	return failed;
}
