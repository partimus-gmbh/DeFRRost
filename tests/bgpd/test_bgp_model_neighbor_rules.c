// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The neighbors of the BGP model as mgmtd and bgpd read and check them
 * (bgpd/bgp_model_rules.c), on trees of the real schema (frr-bgp):
 * - the resolver at each layer (the neighbor, its peer-group,
 *   neighbor-defaults, the default), for a leaf alone, each unit and a
 *   leaf-list, with the readers of a bool, a number, a string and an enum;
 * - each rule on values, with its text;
 * - the walk of the rules on whole trees: what bgpd builds is
 *   accepted, what it does not build is refused by the path of the leaf,
 *   and the rules refuse on resolved values;
 * - the leaf table against the schema: every leaf below neighbor and
 *   peer-group is either a row of the table or refused as not built, so
 *   that a new leaf of the schema cannot be taken and ignored.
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
#include "yang_wrappers.h"

#include "bgpd/bgp_model.h"

#define NOT_BUILT "this setting is not built yet in bgpd, remove it from the configuration"

#define REMOTE_AS_G "remote-as: neither the neighbor nor its peer-group G sets it"

#define REMOTE_AS_NONE "remote-as: a neighbor needs it, from itself or from its peer-group"

#define PASSWORD_82 "tcp-md5-password has 82 bytes: a TCP MD5 key holds at most 80 bytes of UTF-8"
#define PROFILE_64                                                                                \
	"bfd/profile has 64 bytes: bgpd holds a BFD profile name of at most 63 bytes of UTF-8"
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

#define BGP(body) "{\"frr-bgp:bgp\":{\"autonomous-system\":65001," body "}}"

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
	"\"peer-group\":[{\"name\":\"G\",\"remote-as\":\"external\",\"enforce-first-as\":false,"
	"\"shutdown-message\":\"group\",\"timers\":{\"keepalive\":20},"
	"\"local-as\":{\"as-number\":65100,\"dual-as\":true},"
	"\"transport\":{\"source-interface\":\"eth0\"},\"ebgp-multihop\":5,"
	"\"discard-attributes\":[5,6]}],"
	"\"neighbor\":["
	"{\"address\":\"192.0.2.1\",\"peer-group\":\"G\",\"admin-state\":\"enable\","
	"\"timers\":{\"connect-retry\":7},\"local-as\":{\"prepend-on-receive\":false},"
	"\"transport\":{\"source-address\":\"192.0.2.100\"},\"ttl-security-hops\":2,"
	"\"discard-attributes\":[7]},"
	"{\"address\":\"192.0.2.2\",\"peer-group\":\"G\"},"
	"{\"address\":\"192.0.2.3\",\"remote-as\":65003},"
	"{\"address\":\"192.0.2.4\",\"peer-group\":\"G\",\"local-as\":{\"as-number\":65200}}]");

static void layers_of_entry(const struct lyd_node *tree, const char *xpath,
			    struct bgp_model_layers *layers)
{
	const struct lyd_node *entry = yang_dnode_get(tree, xpath);

	assert(entry);
	bgp_model_layers_of(entry, layers);
}

#define NEIGHBOR(address) "/frr-bgp:bgp/neighbor[address='" address "']"
#define INTERFACE(name)	  "/frr-bgp:bgp/interface-neighbor[interface='" name "']"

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
	layers_of_entry(tree, "/frr-bgp:bgp/peer-group[name='G']", &group);

	check("layers: a member has its group and neighbor-defaults",
	      n1.group == group.own && n1.defaults && n1.own != n1.group);
	check("layers: a neighbor in no group has none", !n3.group && n3.defaults == n1.defaults);
	check("layers: a peer-group has no group layer", !group.group && group.defaults);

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
	check("peer-group: only the neighbor's own",
	      !strcmp(bgp_model_inherited_string(&n1, "peer-group", ""), "G") &&
		      !bgp_model_inherited_string(&n3, "peer-group", NULL));
	check("a peer-group resolves from itself and neighbor-defaults",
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
	check("rule bfd profile: 63 bytes", !bgp_model_bfd_profile_refused(63, text, sizeof(text)));
	check("rule bfd profile: 64 bytes",
	      bgp_model_bfd_profile_refused(64, text, sizeof(text)) && !strcmp(text, PROFILE_64));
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

/* 31, 40 and 41 characters of 2 bytes each */
#define E31 E8 E8 E8 E2 E2 E2 "\xc3\xa9"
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
		 BGP("\"peer-group\":[{\"name\":\"G\",\"remote-as\":\"external\"," BASIC_LEAVES "}],"
		     "\"neighbor\":[{\"address\":\"192.0.2.2\",\"peer-group\":\"G\"," BASIC_LEAVES
		     "}]"));
	accepted("walk: an empty peer-group of the base instance",
		 BGP("\"peer-group\":[{\"name\":\"G\"}]"));
	not_built("walk: a neighbor leaf that is not built",
		  BGP("\"neighbor\":[" NEIGHBOR_REMOTE
		      ",\"address-family\":{\"ipv6-unicast\":{\"weight\":10}}}]"),
		  "/frr-bgp:bgp/neighbor[address='192.0.2.2']/address-family/ipv6-unicast/weight");
	/* tcp-md5-password is built, so the case takes a family leaf of a group */
	not_built("walk: a peer-group leaf that is not built",
		  BGP("\"peer-group\":[{\"name\":\"G\","
		      "\"address-family\":{\"ipv4-unicast\":{\"weight\":10}}}]"),
		  "/frr-bgp:bgp/peer-group[name='G']/address-family/ipv4-unicast/weight");
	not_built("walk: a family leaf that is not built",
		  BGP("\"neighbor\":[" NEIGHBOR_REMOTE
		      ",\"address-family\":{\"ipv4-unicast\":{\"weight\":10}}}]"),
		  "/frr-bgp:bgp/neighbor[address='192.0.2.2']/address-family/ipv4-unicast/weight");
	not_built("walk: a family admin-state neighbor-defaults has not",
		  BGP("\"neighbor\":[" NEIGHBOR_REMOTE
		      ",\"address-family\":{\"link-state\":{\"admin-state\":\"enable\"}}}]"),
		  "/address-family/link-state/admin-state");
	/* the only leaf-lists below neighbor are built */
	accepted("walk: a leaf-list of the session leaves is built",
		 BGP("\"neighbor\":[" NEIGHBOR_REMOTE ",\"discard-attributes\":[5]}]"));
	/* interface neighbors are built, leaf by leaf as the neighbors */
	not_built("walk: an interface neighbor leaf that is not built",
		  BGP("\"interface-neighbor\":[{\"interface\":\"eth0\","
		      "\"remote-as\":\"external\","
		      "\"address-family\":{\"ipv6-unicast\":{\"weight\":10}}}]"),
		  "/frr-bgp:bgp/interface-neighbor[interface='eth0']/address-family/ipv6-unicast/weight");
	not_built("walk: a range of dynamic neighbors",
		  BGP("\"peer-group\":[{\"name\":\"G\",\"remote-as\":\"external\"}],"
		      "\"dynamic-neighbors\":{\"range\":[{\"prefix\":\"192.0.2.0/24\","
		      "\"peer-group\":\"G\"}]}"),
		  "/frr-bgp:bgp/dynamic-neighbors/range[prefix='192.0.2.0/24']/peer-group");
	/* the neighbors and peer-groups of a view are built (view_cases()) */
	accepted("walk: a neighbor of a view",
		 BGP("\"view\":[{\"name\":\"v1\",\"autonomous-system\":65010,"
		     "\"neighbor\":[" NEIGHBOR_REMOTE "}]}]"));
	accepted("walk: a peer-group of a view with its name only",
		 BGP("\"view\":[{\"name\":\"v1\",\"autonomous-system\":65010,"
		     "\"peer-group\":[{\"name\":\"G\"}]}]"));
	not_built("walk: a neighbor of the BGP of a tenant",
		  "{\"frr-services:services\":{\"l3vpn\":[{\"name\":\"t1\",\"frr-bgp:bgp\":{"
		  "\"neighbor\":[" NEIGHBOR_REMOTE "}]}}]}}",
		  "/frr-services:services/l3vpn[name='t1']/frr-bgp:bgp"
		  "/neighbor[address='192.0.2.2']/remote-as");

	refused("walk: remote-as from neither the neighbor nor its peer-group",
		BGP("\"peer-group\":[{\"name\":\"G\"}],"
		    "\"neighbor\":[{\"address\":\"192.0.2.2\",\"peer-group\":\"G\"}]"),
		"neighbor 192.0.2.2: " REMOTE_AS_G);
	accepted("walk: remote-as from the peer-group",
		 BGP("\"peer-group\":[{\"name\":\"G\",\"remote-as\":\"internal\"}],"
		     "\"neighbor\":[{\"address\":\"192.0.2.2\",\"peer-group\":\"G\"}]"));
	refused("walk: a shutdown message of 256 bytes from the peer-group",
		BGP("\"peer-group\":[{\"name\":\"G\",\"remote-as\":\"internal\","
		    "\"shutdown-message\":\"" TOO_LONG "\"}],"
		    "\"neighbor\":[{\"address\":\"192.0.2.2\",\"peer-group\":\"G\"}]"),
		"neighbor 192.0.2.2: % Shutdown message size exceeded 255");
	refused("walk: a shutdown message of 256 bytes of the neighbor",
		BGP("\"neighbor\":[" NEIGHBOR_REMOTE ",\"shutdown-message\":\"" TOO_LONG "\"}]"),
		"neighbor 192.0.2.2: % Shutdown message size exceeded 255");
	accepted("walk: the same message at a peer-group without members",
		 BGP("\"peer-group\":[{\"name\":\"G\",\"shutdown-message\":\"" TOO_LONG "\"}]"));
	refused("walk: labeled unicast of the group beside unicast of neighbor-defaults",
		BGP("\"peer-group\":[{\"name\":\"G\",\"remote-as\":\"internal\","
		    "\"address-family\":{\"ipv4-labeled-unicast\":{\"admin-state\":\"enable\"}}}],"
		    "\"neighbor\":[{\"address\":\"192.0.2.2\",\"peer-group\":\"G\"}]"),
		"neighbor 192.0.2.2: " BOTH("ipv4", "IPv4"));
	accepted("walk: labeled unicast where neighbor-defaults disables unicast",
		 BGP("\"neighbor-defaults\":{\"address-family\":{\"ipv4-unicast\":"
		     "{\"admin-state\":\"disable\"}}},"
		     "\"neighbor\":[" NEIGHBOR_REMOTE
		     ",\"address-family\":{\"ipv4-labeled-unicast\":"
		     "{\"admin-state\":\"enable\"}}}]"));
	refused("walk: both of IPv6 at the neighbor",
		BGP("\"neighbor\":[" NEIGHBOR_REMOTE ",\"address-family\":{"
		    "\"ipv6-unicast\":{\"admin-state\":\"enable\"},"
		    "\"ipv6-labeled-unicast\":{\"admin-state\":\"enable\"}}}]"),
		"neighbor 192.0.2.2: " BOTH("ipv6", "IPv6"));

	accepted("walk: every transport leaf at a group and a member",
		 BGP("\"peer-group\":[{\"name\":\"G\",\"remote-as\":\"external\"," TRANSPORT_LEAVES
		     ",\"ebgp-multihop\":3}],"
		     "\"neighbor\":[{\"address\":\"192.0.2.2\",\"peer-group\":\"G\"," TRANSPORT_LEAVES
		     ",\"ttl-security-hops\":2}]"));
	accepted("walk: a password of 80 bytes",
		 BGP("\"neighbor\":[" NEIGHBOR_REMOTE ",\"tcp-md5-password\":\"" E40 "\"}]"));
	refused("walk: a password of 82 bytes from the peer-group",
		BGP("\"peer-group\":[{\"name\":\"G\",\"remote-as\":\"internal\","
		    "\"tcp-md5-password\":\"" E41 "\"}],"
		    "\"neighbor\":[{\"address\":\"192.0.2.2\",\"peer-group\":\"G\"}]"),
		"neighbor 192.0.2.2: " PASSWORD_82);
	refused("walk: a password of 82 bytes of the neighbor",
		BGP("\"neighbor\":[" NEIGHBOR_REMOTE ",\"tcp-md5-password\":\"" E41 "\"}]"),
		"neighbor 192.0.2.2: " PASSWORD_82);
	accepted("walk: a BFD profile of 63 bytes",
		 BGP("\"neighbor\":[" NEIGHBOR_REMOTE ",\"bfd\":{\"enabled\":true,"
		     "\"profile\":\"" E31 "x\"}}]"));
	refused("walk: a BFD profile of 64 bytes from the peer-group, BFD off",
		BGP("\"peer-group\":[{\"name\":\"G\",\"remote-as\":\"internal\","
		    "\"bfd\":{\"profile\":\"" E32 "\"}}],"
		    "\"neighbor\":[{\"address\":\"192.0.2.2\",\"peer-group\":\"G\"}]"),
		"neighbor 192.0.2.2: " PROFILE_64);
	refused("walk: ip-transparent without a source",
		BGP("\"neighbor\":[" NEIGHBOR_REMOTE ",\"transport\":{\"ip-transparent\":true}}]"),
		"neighbor 192.0.2.2: " TRANSPARENT);
	accepted("walk: ip-transparent of the group, the source of the member",
		 BGP("\"peer-group\":[{\"name\":\"G\",\"remote-as\":\"internal\","
		     "\"transport\":{\"ip-transparent\":true}}],"
		     "\"neighbor\":[{\"address\":\"192.0.2.2\",\"peer-group\":\"G\","
		     "\"transport\":{\"source-interface\":\"eth0\"}}]"));
	refused("walk: ip-transparent of the member, no source at any layer",
		BGP("\"peer-group\":[{\"name\":\"G\",\"remote-as\":\"internal\"}],"
		    "\"neighbor\":[{\"address\":\"192.0.2.2\",\"peer-group\":\"G\","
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
	BGP("\"peer-group\":[{\"name\":\"G\",\"remote-as\":65002" group "}],"                     \
	    "\"neighbor\":[{\"address\":\"192.0.2.2\",\"peer-group\":\"G\"" member "}]")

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
	refused("session walk: a code of the group's list in the member's other list",
		SESSION_MEMBER(",\"discard-attributes\":[8]",
			       ",\"treat-as-withdraw-attributes\":[8]"),
		"neighbor 192.0.2.2: " SESSION_BOTH("8"));
	refused("session walk: a fixed code of the group",
		SESSION_MEMBER(",\"treat-as-withdraw-attributes\":[35]", ""),
		"neighbor 192.0.2.2: treat-as-withdraw-attributes: 35 (OTC) cannot be listed: BGP "
		"needs the attribute");
	refused("session walk: an external-only code of an internal neighbor",
		BGP("\"neighbor\":[{\"address\":\"192.0.2.2\",\"remote-as\":65001,"
		    "\"discard-attributes\":[9]}]"),
		"neighbor 192.0.2.2: discard-attributes: 9 (ORIGINATOR_ID) is for an external "
		"neighbor only: this one is internal");
	refused("session walk: an external-only code of remote-as auto",
		BGP("\"neighbor\":[{\"address\":\"192.0.2.2\",\"remote-as\":\"auto\","
		    "\"discard-attributes\":[10]}]"),
		"neighbor 192.0.2.2: discard-attributes: 10 (CLUSTER_LIST) is for an external "
		"neighbor only: remote-as auto leaves the type to the peer's OPEN");
	refused("session walk: an external-only code toward a member of the confederation",
		BGP("\"confederation\":{\"identifier\":100,\"member-as\":[65002]},"
		    "\"neighbor\":[{\"address\":\"192.0.2.2\",\"remote-as\":65002,"
		    "\"discard-attributes\":[5]}]"),
		"neighbor 192.0.2.2: discard-attributes: 5 (LOCAL_PREF) is for an external "
		"neighbor only: this one is to a member AS of the confederation");
	accepted("session walk: an external-only code of remote-as external",
		 BGP("\"neighbor\":[{\"address\":\"192.0.2.2\",\"remote-as\":\"external\","
		     "\"treat-as-withdraw-attributes\":[5,9,10]}]"));
	refused("session walk: an external-only code of remote-as external in a confederation with members",
		BGP("\"confederation\":{\"identifier\":100,\"member-as\":[65002]},"
		    "\"neighbor\":[{\"address\":\"192.0.2.2\",\"remote-as\":\"external\","
		    "\"discard-attributes\":[5]}]"),
		"neighbor 192.0.2.2: discard-attributes: 5 (LOCAL_PREF) is for an external "
		"neighbor only: remote-as external can be a member AS of the confederation");
	accepted("session walk: an overlap at a peer-group without members",
		 BGP("\"peer-group\":[{\"name\":\"G\",\"discard-attributes\":[8],"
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

#define INTERFACE_VIEW                                                                             \
	"a view has no interface neighbors: it shares the interfaces of the default VRF with the " \
	"base instance, use a neighbor by its address"

#define INTERFACE_SAME_NAME                                                                       \
	"a peer-group has the same name: bgpd finds a neighbor on an interface and a peer-group " \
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
		   BGP("\"peer-group\":[{\"name\":\"G\",\"remote-as\":\"external\"%s}],"
		       "\"interface-neighbor\":[{\"interface\":\"eth0\",\"peer-group\":\"G\"%s}]"),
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
		 BGP("\"interface-neighbor\":["
		     "{\"interface\":\"eth0\",\"remote-as\":\"external\",\"ipv6-only\":true},"
		     "{\"interface\":\"eth1\",\"remote-as\":65002,\"ipv6-only\":false}]"));
	accepted("interface walk: every basic leaf at a group and an interface member",
		 BGP("\"peer-group\":[{\"name\":\"G\",\"remote-as\":\"external\"," BASIC_LEAVES "}],"
		     "\"interface-neighbor\":[{\"interface\":\"eth0\",\"peer-group\":\"G\"," BASIC_LEAVES
		     "}]"));
	accepted("interface walk: an interface neighbor beside an address neighbor of a group",
		 BGP("\"peer-group\":[{\"name\":\"G\",\"remote-as\":\"external\"}],"
		     "\"neighbor\":[{\"address\":\"192.0.2.2\",\"peer-group\":\"G\"}],"
		     "\"interface-neighbor\":[{\"interface\":\"eth0\",\"peer-group\":\"G\"}]"));
	refused("interface walk: remote-as from neither the interface neighbor nor its group",
		BGP("\"peer-group\":[{\"name\":\"G\"}],"
		    "\"interface-neighbor\":[{\"interface\":\"eth0\",\"peer-group\":\"G\"}]"),
		INTERFACE_PREFIX REMOTE_AS_G);
	refused("interface walk: a shutdown message of 256 bytes of an interface neighbor",
		BGP("\"interface-neighbor\":[{\"interface\":\"eth0\",\"remote-as\":\"external\","
		    "\"shutdown-message\":\"" TOO_LONG "\"}]"),
		INTERFACE_PREFIX "% Shutdown message size exceeded 255");
	refused("interface walk: both of IPv6 at an interface neighbor",
		BGP("\"interface-neighbor\":[{\"interface\":\"eth0\",\"remote-as\":\"external\","
		    "\"address-family\":{\"ipv6-unicast\":{\"admin-state\":\"enable\"},"
		    "\"ipv6-labeled-unicast\":{\"admin-state\":\"enable\"}}}]"),
		INTERFACE_PREFIX BOTH("ipv6", "IPv6"));
	refused("interface walk: an interface neighbor named as a peer-group",
		BGP("\"peer-group\":[{\"name\":\"eth0\",\"remote-as\":\"external\"}],"
		    "\"interface-neighbor\":[" INTERFACE_NEIGHBOR(
			    ",\"remote-as\":\"external\"") "]"),
		INTERFACE_PREFIX INTERFACE_SAME_NAME);
	refused("interface walk: an interface neighbor of a view",
		BGP("\"view\":[{\"name\":\"v1\",\"autonomous-system\":65010,"
		    "\"interface-neighbor\":[" INTERFACE_NEIGHBOR(
			    ",\"remote-as\":\"external\"") "]}]"),
		"view v1: /frr-bgp:bgp/view[name='v1']/interface-neighbor[interface='eth0']: " INTERFACE_VIEW);
	not_built("interface walk: an interface neighbor of the BGP of a tenant",
		  "{\"frr-services:services\":{\"l3vpn\":[{\"name\":\"t1\",\"frr-bgp:bgp\":{"
		  "\"interface-neighbor\":[" INTERFACE_NEIGHBOR(
			  ",\"remote-as\":\"external\"") "]}}]}}",
		  "/frr-services:services/l3vpn[name='t1']/frr-bgp:bgp"
		  "/interface-neighbor[interface='eth0']/remote-as");
	/* a capability and identity leaf, built: refused by its rule */
	refused("interface walk: extended-next-hop false of an interface neighbor",
		BGP("\"interface-neighbor\":[" INTERFACE_NEIGHBOR(
			",\"remote-as\":\"external\",\"capability\":{\"extended-next-hop\":false}") "]"),
		INTERFACE_PREFIX INTERFACE_ENHE);
}

/*
 * The spelling of a neighbor's address and the name of a peer-group, and a
 * peer-group found by its key whatever quotes its name holds.
 */

#define MAPPED                                                                                    \
	"an IPv4 address in IPv6 spelling, which no IPv4 connection finds: write it as 192.0.2.2"

#define AS_ADDRESS "a route-map's match peer reads this name as an address, not as a peer-group"

#define AS_LOCAL "a route-map's match peer reads this name as the word local, not as a peer-group"

/* The rule on name refuses it with want, or (want NULL) takes it. */
static void name_case(const char *name, const char *want)
{
	char text[256] = "";
	char label[128];
	bool refuses = bgp_model_group_name_refused(name, text, sizeof(text));

	snprintfrr(label, sizeof(label), "rule peer-group name: %s", name);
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

	refused("walk: a neighbor at an IPv4 address in IPv6 spelling",
		BGP("\"neighbor\":[{\"address\":\"::ffff:192.0.2.2\",\"remote-as\":65002}]"),
		"neighbor ::ffff:192.0.2.2: " MAPPED);
	refused("walk: a peer-group named as an address",
		BGP("\"peer-group\":[{\"name\":\"192.0.2.99\",\"remote-as\":\"external\"}]"),
		"peer-group 192.0.2.99: " AS_ADDRESS);
	refused("walk: a peer-group named local", BGP("\"peer-group\":[{\"name\":\"local\"}]"),
		"peer-group local: " AS_LOCAL);
	/* remote-as only from the group: a group not found is refused for it */
	accepted("walk: a member of a group whose name holds a single quote",
		 BGP("\"peer-group\":[{\"name\":\"G\"},{\"name\":\"it's\","
		     "\"remote-as\":\"external\"}],"
		     "\"neighbor\":[{\"address\":\"192.0.2.2\",\"peer-group\":\"it's\"}]"));
	accepted("walk: a member of a group whose name holds both quotes",
		 BGP("\"peer-group\":[{\"name\":\"a'b\\\"c\",\"remote-as\":\"external\"}],"
		     "\"neighbor\":[{\"address\":\"192.0.2.2\",\"peer-group\":\"a'b\\\"c\"}]"));
	refused("walk: a member of a group without remote-as among groups with it",
		BGP("\"peer-group\":[{\"name\":\"G\"},{\"name\":\"H\",\"remote-as\":\"external\"}],"
		    "\"neighbor\":[{\"address\":\"192.0.2.2\",\"peer-group\":\"G\"}]"),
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
	const struct lysc_node *neighbor = schema_at(NULL, "/frr-bgp:bgp/neighbor");
	const struct lysc_node *group = schema_at(NULL, "/frr-bgp:bgp/peer-group");
	const struct lysc_node *defaults = schema_at(NULL, "/frr-bgp:bgp/neighbor-defaults");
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

	const struct lysc_node *interface = schema_at(NULL, "/frr-bgp:bgp/interface-neighbor");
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
	check("table: every row is a leaf of peer-group, but a member's peer-group", of_group);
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
 * BFD intervals 50..), a bool, a string, addresses and a prefix.
 */
static const char *const guesses[] = {
	"1", "0", "2", "3", "50", "true", "x", "192.0.2.9", "2001:db8::9", "192.0.2.0/24",
};

/*
 * A tree of the base instance with entry (a neighbor with remote-as or the
 * peer-group G) and the leaf of path below it, with implicit defaults:
 * NULL where none of the values tried is one the leaf takes.
 */
static struct lyd_node *tree_with(const char *entry, const struct lysc_node *leaf, const char *path)
{
	const struct lysc_type *type = CHECK_FLAG(leaf->nodetype, LYS_LEAF)
					       ? ((const struct lysc_node_leaf *)leaf)->type
					       : ((const struct lysc_node_leaflist *)leaf)->type;
	const char *values[32];
	char xpath[XPATH_MAXLEN];
	struct lyd_node *tree;
	size_t count = 0, i;
	uint32_t quiet = 0;
	LY_ERR err;

	enum_names(type, values, &count, array_size(values) - array_size(guesses));
	for (i = 0; i < array_size(guesses); i++)
		values[count++] = guesses[i];
	snprintfrr(xpath, sizeof(xpath), "%s/%s", entry, path);
	for (i = 0; i < count; i++) {
		tree = NULL;
		lyd_new_path(NULL, ly_native_ctx, "/frr-bgp:bgp/autonomous-system", "65001", 0,
			     &tree);
		if (strstr(entry, "/neighbor["))
			lyd_new_path(tree, ly_native_ctx, NEIGHBOR("192.0.2.2") "/remote-as",
				     "65002", 0, NULL);
		if (strstr(entry, "/interface-neighbor["))
			lyd_new_path(tree, ly_native_ctx, INTERFACE("eth0") "/remote-as",
				     "external", 0, NULL);
		/* a value the leaf does not take is the next one to try; remote-as is there */
		ly_temp_log_options(&quiet);
		err = lyd_new_path(tree, ly_native_ctx, xpath, values[i], LYD_NEW_PATH_UPDATE,
				   NULL);
		ly_temp_log_options(NULL);
		if (err == LY_SUCCESS) {
			lyd_new_implicit_all(&tree, ly_native_ctx, LYD_IMPLICIT_NO_STATE, NULL);
			return tree;
		}
		lyd_free_all(tree);
	}
	return NULL;
}

/*
 * Every leaf below list (neighbor or peer-group of the base instance): a
 * tree that writes it alone is refused as not built where the table lacks
 * it, by its path, and is not where the table has it.
 */
static void schema_cases(const char *name, const char *list_path, const char *entry)
{
	const struct lysc_node *list = schema_at(NULL, list_path);
	const struct lysc_node *node;
	struct nb_config *config;
	struct lyd_node *tree;
	char path[XPATH_MAXLEN], errmsg[1024];
	bool ok = true, built, is_refused;
	size_t leaves = 0;

	assert(list);
	LYSC_TREE_DFS_BEGIN(list, node)
	{
		if (is_leaf(node) && !lysc_is_key(node)) {
			leaves++;
			schema_path(list, node, path, sizeof(path));
			built = bgp_model_neighbor_leaf(path) != NULL;
			tree = tree_with(entry, node, path);
			if (!tree) {
				printf("no value for %s\n", path);
				ok = false;
			} else {
				config = nb_config_new(tree);
				errmsg[0] = '\0';
				bgp_model_instance_rules(config, NULL, errmsg, sizeof(errmsg));
				nb_config_free(config);
				is_refused = strstr(errmsg, NOT_BUILT) && strstr(errmsg, path);
				if (is_refused == built) {
					printf("%s: %s, the rules said '%s'\n", path,
					       built ? "built" : "not built", errmsg);
					ok = false;
				}
			}
		}
		LYSC_TREE_DFS_END(list, node);
	}
	printf("%zu leaves below %s\n", leaves, list_path);
	check(name, ok && leaves > bgp_model_neighbor_leaves_count);
}

#define OPTIONS_ONLY                                                                                 \
	"local-as: prepend-on-receive, prepend-instance-as-on-send and dual-as are set only beside " \
	"as-number"
#define MATCH_BOTH                                                                                 \
	"capability/ignore-received-capabilities and capability/strict-match are both true: they " \
	"exclude each other"
#define STRICT_ALONE  "local-role-strict-mode is true without a local-role"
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
		 BGP("\"peer-group\":[{\"name\":\"G\",\"remote-as\":65002," CAPABILITY_LEAVES "}],"
		     "\"neighbor\":[{\"address\":\"192.0.2.2\",\"peer-group\":\"G\"," CAPABILITY_LEAVES
		     "}]"));
	refused("capability walk: a local-as option of the neighbor under the group's as-number",
		BGP("\"peer-group\":[{\"name\":\"G\",\"remote-as\":65002,"
		    "\"local-as\":{\"as-number\":65100}}],"
		    "\"neighbor\":[{\"address\":\"192.0.2.2\",\"peer-group\":\"G\","
		    "\"local-as\":{\"dual-as\":true}}]"),
		"neighbor 192.0.2.2: " OPTIONS_ONLY);
	refused("capability walk: a local-as option at a peer-group without members",
		BGP("\"peer-group\":[{\"name\":\"G\",\"local-as\":{\"prepend-on-receive\":false}}]"),
		"peer-group G: " OPTIONS_ONLY);
	refused("capability walk: local-as of the group is the instance's AS",
		BGP("\"peer-group\":[{\"name\":\"G\",\"remote-as\":65002,"
		    "\"local-as\":{\"as-number\":65001}}],"
		    "\"neighbor\":[{\"address\":\"192.0.2.2\",\"peer-group\":\"G\"}]"),
		"neighbor 192.0.2.2: local-as/as-number 65001 is the instance's autonomous-system");
	refused("capability walk: ignore-received-capabilities of the group, strict-match of the member",
		BGP("\"peer-group\":[{\"name\":\"G\",\"remote-as\":65002,"
		    "\"capability\":{\"ignore-received-capabilities\":true}}],"
		    "\"neighbor\":[{\"address\":\"192.0.2.2\",\"peer-group\":\"G\","
		    "\"capability\":{\"strict-match\":true}}]"),
		"neighbor 192.0.2.2: " MATCH_BOTH);
	accepted("capability walk: the member turns the group's ignore-received-capabilities off",
		 BGP("\"peer-group\":[{\"name\":\"G\",\"remote-as\":65002,"
		     "\"capability\":{\"ignore-received-capabilities\":true}}],"
		     "\"neighbor\":[{\"address\":\"192.0.2.2\",\"peer-group\":\"G\","
		     "\"capability\":{\"ignore-received-capabilities\":false,"
		     "\"strict-match\":true}}]"));
	refused("capability walk: strict mode without a role",
		BGP("\"neighbor\":[" NEIGHBOR_REMOTE ",\"local-role-strict-mode\":true}]"),
		"neighbor 192.0.2.2: " STRICT_ALONE);
	refused("capability walk: a role where local-as makes the session internal",
		BGP("\"neighbor\":[{\"address\":\"192.0.2.2\",\"remote-as\":65100,"
		    "\"local-as\":{\"as-number\":65100},\"local-role\":\"peer\"}]"),
		"neighbor 192.0.2.2: local-role needs an external session, this one is internal");
	refused("capability walk: a role of the group on remote-as auto",
		BGP("\"peer-group\":[{\"name\":\"G\",\"local-role\":\"provider\"}],"
		    "\"neighbor\":[{\"address\":\"192.0.2.2\",\"remote-as\":\"auto\","
		    "\"peer-group\":\"G\"}]"),
		"neighbor 192.0.2.2: local-role needs an external session, remote-as auto leaves "
		"the type to the peer's OPEN");
	refused("capability walk: one-administrative-domain on an internal session",
		BGP("\"neighbor\":[{\"address\":\"192.0.2.2\",\"remote-as\":\"internal\","
		    "\"one-administrative-domain\":true}]"),
		"neighbor 192.0.2.2: one-administrative-domain needs an external session, this one "
		"is internal");
	accepted("capability walk: one-administrative-domain false on an internal session",
		 BGP("\"neighbor\":[{\"address\":\"192.0.2.2\",\"remote-as\":\"internal\","
		     "\"one-administrative-domain\":false}]"));
	refused("capability walk: a role toward a member AS of the confederation",
		BGP(CONFED "\"neighbor\":[{\"address\":\"192.0.2.2\",\"remote-as\":65010,"
			   "\"local-role\":\"peer\"}]"),
		"neighbor 192.0.2.2: local-role needs an external session, this one is to a member "
		"AS of the confederation");
	accepted("capability walk: a role outside the confederation",
		 BGP(CONFED "\"neighbor\":[{\"address\":\"192.0.2.2\",\"remote-as\":65002,"
			    "\"local-role\":\"peer\"}]"));
	accepted("capability walk: a role on internal in an instance without AS (no neighbor of it runs)",
		 "{\"frr-bgp:bgp\":{\"neighbor\":[{\"address\":\"192.0.2.2\","
		 "\"remote-as\":\"internal\",\"local-role\":\"peer\"}]}}");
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
	BGP("\"peer-group\":[{\"name\":\"G\",\"remote-as\":" remote group "}],"                   \
	    "\"interface-neighbor\":[{\"interface\":\"eth0\",\"peer-group\":\"G\"" own "}]")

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
	refused("interface walk: connected-check false of the group of an interface neighbor",
		INTERFACE_MEMBER("\"external\"", ",\"connected-check\":false", ""),
		INTERFACE_PREFIX INTERFACE_CONNECTED);
	refused("interface walk: ebgp-multihop of the group of an interface neighbor",
		INTERFACE_MEMBER("\"external\"", ",\"ebgp-multihop\":2", ""),
		INTERFACE_PREFIX INTERFACE_MULTIHOP);
	accepted("interface walk: ttl-security-hops 1 of an interface neighbor over the group's multihop",
		 INTERFACE_MEMBER("\"external\"", ",\"ebgp-multihop\":2",
				  ",\"ttl-security-hops\":1"));
	refused("interface walk: ttl-security-hops 2 of an interface neighbor",
		INTERFACE_MEMBER("\"external\"", "", ",\"ttl-security-hops\":2"),
		INTERFACE_PREFIX INTERFACE_GTSM_2);
	refused("interface walk: source-address of an interface neighbor",
		INTERFACE_MEMBER("\"external\"", "",
				 ",\"transport\":{\"source-address\":\"192.0.2.9\"}"),
		INTERFACE_PREFIX INTERFACE_SOURCE("transport/source-address"));
	refused("interface walk: source-interface of the group of an interface neighbor",
		INTERFACE_MEMBER("\"external\"", ",\"transport\":{\"source-interface\":\"lo\"}",
				 ""),
		INTERFACE_PREFIX INTERFACE_SOURCE("transport/source-interface"));
	refused("interface walk: extended-next-hop false of the group of an interface neighbor",
		INTERFACE_MEMBER("\"external\"", ",\"capability\":{\"extended-next-hop\":false}",
				 ""),
		INTERFACE_PREFIX INTERFACE_ENHE);
	accepted("interface walk: extended-next-hop true of the group of an interface neighbor",
		 INTERFACE_MEMBER("\"external\"", ",\"capability\":{\"extended-next-hop\":true}",
				  ""));
	refused("interface walk: bind-interface of an interface neighbor",
		INTERFACE_MEMBER("\"external\"", "",
				 ",\"transport\":{\"bind-interface\":\"eth0\"}"),
		INTERFACE_PREFIX INTERFACE_BIND);
	refused("interface walk: ip-transparent of an interface neighbor",
		INTERFACE_MEMBER("\"external\"", "", ",\"transport\":{\"ip-transparent\":true}"),
		INTERFACE_PREFIX TRANSPARENT);
	refused("interface walk: a password of 82 bytes of the group of an interface neighbor",
		INTERFACE_MEMBER("\"external\"", ",\"tcp-md5-password\":\"" E41 "\"", ""),
		INTERFACE_PREFIX PASSWORD_82);
	refused("interface walk: a local-as option of an interface neighbor under the group's as-number",
		INTERFACE_MEMBER("65002", ",\"local-as\":{\"as-number\":65100}",
				 ",\"local-as\":{\"dual-as\":true}"),
		INTERFACE_PREFIX OPTIONS_ONLY);
	refused("interface walk: local-as of the group of an interface neighbor is the instance's AS",
		INTERFACE_MEMBER("65002", ",\"local-as\":{\"as-number\":65001}", ""),
		INTERFACE_PREFIX "local-as/as-number 65001 is the instance's autonomous-system");
	refused("interface walk: a role on an internal interface neighbor",
		INTERFACE_MEMBER("\"internal\"", "", ",\"local-role\":\"peer\""),
		INTERFACE_PREFIX "local-role needs an external session, this one is internal");
}

/* The view v1 (AS 65010) with body, as an element of the base instance. */
#define VIEW1(body) "\"view\":[{\"name\":\"v1\",\"autonomous-system\":65010," body "}]"
/* The views v1 and v2 with body1 and body2. */
#define VIEWS(body1, body2)                                                                       \
	"\"view\":[{\"name\":\"v1\",\"autonomous-system\":65010," body1 "},"                      \
	"{\"name\":\"v2\",\"autonomous-system\":65020," body2 "}]"
#define SHARED(address, first, second)                                                            \
	"neighbor " address " is in " first " and in " second ": " BGP_MODEL_SHARED_ADDRESS

/*
 * The neighbors of a view: built leaf by leaf, resolved inside the view
 * (its peer-groups, its neighbor-defaults), and the rule of the addresses
 * of the default VRF across the base instance and the views.
 */
static void view_cases(void)
{
	accepted("view: a group and a member of a view, with an override",
		 BGP(VIEW1("\"peer-group\":[{\"name\":\"G\",\"remote-as\":\"external\","
			   "\"admin-state\":\"disable\"}],"
			   "\"neighbor\":[{\"address\":\"192.0.2.2\",\"peer-group\":\"G\","
			   "\"admin-state\":\"enable\",\"transport\":{\"passive-mode\":true}}]")));
	not_built("view: a neighbor leaf of a view that is not built",
		  BGP(VIEW1("\"neighbor\":[" NEIGHBOR_REMOTE
			    ",\"address-family\":{\"ipv4-unicast\":{\"weight\":10}}}]")),
		  "view v1: /frr-bgp:bgp/view[name='v1']/neighbor[address='192.0.2.2']"
		  "/address-family/ipv4-unicast/weight");
	refused("view: a member resolves the peer-group of its view, not the base instance's",
		BGP("\"peer-group\":[{\"name\":\"G\",\"remote-as\":\"external\"}]," VIEW1(
			"\"peer-group\":[{\"name\":\"G\"}],"
			"\"neighbor\":[{\"address\":\"192.0.2.2\",\"peer-group\":\"G\"}]")),
		"view v1: neighbor 192.0.2.2: " REMOTE_AS_G);
	accepted("view: the base instance's group of the name without remote-as does not count",
		 BGP("\"peer-group\":[{\"name\":\"G\"}]," VIEW1(
			 "\"peer-group\":[{\"name\":\"G\",\"remote-as\":\"external\"}],"
			 "\"neighbor\":[{\"address\":\"192.0.2.2\",\"peer-group\":\"G\"}]")));
	refused("view: a neighbor resolves the neighbor-defaults of its view",
		BGP("\"neighbor-defaults\":{\"address-family\":{"
		    "\"ipv4-unicast\":{\"admin-state\":\"disable\"}}}," VIEW1(
			    "\"neighbor\":[" NEIGHBOR_REMOTE ",\"address-family\":{"
			    "\"ipv4-labeled-unicast\":{\"admin-state\":\"enable\"}}}]")),
		"view v1: neighbor 192.0.2.2: " BOTH("ipv4", "IPv4"));
	refused("view: one address in the base instance and a view",
		BGP("\"neighbor\":[" NEIGHBOR_REMOTE
		    "}]," VIEW1("\"neighbor\":[" NEIGHBOR_REMOTE "}]")),
		SHARED("192.0.2.2", "the base instance", "view v1"));
	refused("view: one address in two views",
		BGP(VIEWS("\"neighbor\":[{\"address\":\"192.0.2.3\",\"remote-as\":65003}]",
			  "\"neighbor\":[{\"address\":\"192.0.2.3\",\"remote-as\":65003}]")),
		SHARED("192.0.2.3", "view v1", "view v2"));
	refused("view: one IPv6 address spelled two ways",
		BGP("\"neighbor\":[{\"address\":\"2001:db8::2\",\"remote-as\":65002}]," VIEW1(
			"\"neighbor\":[{\"address\":\"2001:db8:0:0::2\","
			"\"remote-as\":65002}]")),
		SHARED("2001:db8::2", "the base instance", "view v1"));
	accepted("view: other addresses in the base instance and two views",
		 BGP("\"neighbor\":[" NEIGHBOR_REMOTE
		     "}]," VIEWS("\"neighbor\":[{\"address\":\"192.0.2.3\",\"remote-as\":65003}]",
				 "\"neighbor\":[{\"address\":\"192.0.2.4\",\"remote-as\":65004}]")));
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
	table_cases();
	schema_cases("schema: every leaf below neighbor is built or refused by its path",
		     "/frr-bgp:bgp/neighbor", NEIGHBOR("192.0.2.2"));
	schema_cases("schema: every leaf below peer-group is built or refused by its path",
		     "/frr-bgp:bgp/peer-group", "/frr-bgp:bgp/peer-group[name='G']");
	schema_cases("schema: every leaf below interface-neighbor is built or refused by its path",
		     "/frr-bgp:bgp/interface-neighbor", INTERFACE("eth0"));
	schema_cases("schema: every leaf below a view's neighbor is built or refused by its path",
		     "/frr-bgp:bgp/view/neighbor",
		     "/frr-bgp:bgp/view[name='v1']/neighbor[address='192.0.2.2']");
	schema_cases("schema: every leaf below a view's peer-group is built or refused by its path",
		     "/frr-bgp:bgp/view/peer-group",
		     "/frr-bgp:bgp/view[name='v1']/peer-group[name='G']");

	printf("end.\n");

	cmd_terminate();
	vty_terminate();
	nb_terminate();
	yang_terminate();
	event_master_free(master);
	return failed;
}
