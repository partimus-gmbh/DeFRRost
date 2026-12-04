// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The rules of the neighbor area (bgp_neighbor_cfg.h) for making neighbors
 * and groups and binding a member, and (part 2) for removing them, for the
 * listen ranges and for the password, in the program
 * test_bgp_neighbor_cfg_rules (the frame is test_bgp_cfg_rules.h). Every
 * rule with each of its results and its exact text, and the order of the
 * refusals of the bind rule. The checks read a live instance: their cases
 * are in the probe program (test_bgp_neighbor_cli_lifecycle.c, the direct cases).
 */

#include <zebra.h>

#include "bgpd/bgp_neighbor_cfg.h"

#include "tests/bgpd/test_bgp_neighbor_cfg_rules.h"

#define SELF	    "% Can not configure the local system as neighbor\n"
#define DYNAMIC	    "% Operation not allowed on a dynamic neighbor\n"
#define NOT_BOTH    "% Create the peer-group or interface first\n"
#define NO_GROUP    "% Configure the peer-group first\n"
#define GROUP_NAMED "% Name conflict with peer-group \n"
#define IF_NAMED    "% Name conflict with interface: \n"
#define MALFORMED   "% Malformed address or name: nl-eth9\n"
#define CANT_CHANGE "% Cannot change the peer-group. Deconfigure first\n"
#define TTL_HACK    "% ebgp-multihop and ttl-security cannot be configured together\n"
#define NO_AS	    "% Specify remote-as or peer-group remote AS first\n"

static void lifecycle_rule_case(const char *name, enum bgp_cfg_result got,
				enum bgp_cfg_result want, struct bgp_cfg_out *out, const char *text)
{
	rules_begin(name);
	rules_due("the result", got, want);
	rules_text_due(out, text);
	rules_end();
}

static void lifecycle_rules(void)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;

	lifecycle_rule_case("lifecycle, self rule: the local system",
			    bgp_neighbor_self_rule(true, &out), BGP_CFG_REFUSED, &out, SELF);
	lifecycle_rule_case("lifecycle, self rule: another system",
			    bgp_neighbor_self_rule(false, &out), BGP_CFG_OK, &out, NULL);
	lifecycle_rule_case("lifecycle, dynamic rule: dynamic",
			    bgp_neighbor_dynamic_rule(true, &out), BGP_CFG_REFUSED, &out, DYNAMIC);
	lifecycle_rule_case("lifecycle, dynamic rule: configured",
			    bgp_neighbor_dynamic_rule(false, &out), BGP_CFG_OK, &out, NULL);
	lifecycle_rule_case("lifecycle, interface or group rule: neither",
			    bgp_neighbor_interface_or_group_rule(false, &out), BGP_CFG_REFUSED,
			    &out, NOT_BOTH);
	lifecycle_rule_case("lifecycle, interface or group rule: found",
			    bgp_neighbor_interface_or_group_rule(true, &out), BGP_CFG_OK, &out,
			    NULL);
	lifecycle_rule_case("lifecycle, group found rule: not there",
			    bgp_neighbor_group_found_rule(false, &out), BGP_CFG_REFUSED, &out,
			    NO_GROUP);
	lifecycle_rule_case("lifecycle, group found rule: there",
			    bgp_neighbor_group_found_rule(true, &out), BGP_CFG_OK, &out, NULL);
	lifecycle_rule_case("lifecycle, interface name rule: a group's name",
			    bgp_neighbor_interface_name_rule(true, &out), BGP_CFG_REFUSED, &out,
			    GROUP_NAMED);
	lifecycle_rule_case("lifecycle, interface name rule: a free name",
			    bgp_neighbor_interface_name_rule(false, &out), BGP_CFG_OK, &out, NULL);
	lifecycle_rule_case("lifecycle, group name rule: an interface neighbor's name",
			    bgp_neighbor_group_name_rule(true, &out), BGP_CFG_REFUSED, &out,
			    IF_NAMED);
	lifecycle_rule_case("lifecycle, group name rule: a free name",
			    bgp_neighbor_group_name_rule(false, &out), BGP_CFG_OK, &out, NULL);
	lifecycle_rule_case("lifecycle, member name rule: no neighbor",
			    bgp_neighbor_member_name_rule(false, "nl-eth9", &out), BGP_CFG_REFUSED,
			    &out, MALFORMED);
	lifecycle_rule_case("lifecycle, member name rule: a neighbor",
			    bgp_neighbor_member_name_rule(true, "nl-eth9", &out), BGP_CFG_OK, &out,
			    NULL);
	lifecycle_rule_case("lifecycle, bind new rule: no AS",
			    bgp_neighbor_bind_new_rule(true, &out), BGP_CFG_REFUSED, &out, NO_AS);
	lifecycle_rule_case("lifecycle, bind new rule: an AS",
			    bgp_neighbor_bind_new_rule(false, &out), BGP_CFG_OK, &out, NULL);
}

/*
 * The bind rule: a member of another group is refused before the TTL
 * conflict, a member of the same group is accepted before it (the early
 * accept of peer_group_bind()).
 */
static void lifecycle_bind_rules(void)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;

	lifecycle_rule_case("lifecycle, bind rule: not a member",
			    bgp_neighbor_bind_rule(false, false, false, &out), BGP_CFG_OK, &out,
			    NULL);
	lifecycle_rule_case("lifecycle, bind rule: not a member, a TTL conflict",
			    bgp_neighbor_bind_rule(false, false, true, &out), BGP_CFG_REFUSED,
			    &out, TTL_HACK);
	lifecycle_rule_case("lifecycle, bind rule: a member of another group",
			    bgp_neighbor_bind_rule(true, false, false, &out), BGP_CFG_REFUSED,
			    &out, CANT_CHANGE);
	lifecycle_rule_case("lifecycle, bind rule: a member of another group, a TTL conflict",
			    bgp_neighbor_bind_rule(true, false, true, &out), BGP_CFG_REFUSED, &out,
			    CANT_CHANGE);
	lifecycle_rule_case("lifecycle, bind rule: a member of the group",
			    bgp_neighbor_bind_rule(true, true, false, &out), BGP_CFG_OK, &out,
			    NULL);
	lifecycle_rule_case("lifecycle, bind rule: a member of the group, a TTL conflict",
			    bgp_neighbor_bind_rule(true, true, true, &out), BGP_CFG_OK, &out, NULL);
}

/* Part 2: removal, listening and the password. */
static void nl2_rules(void)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;

	lifecycle_rule_case("lifecycle, group unset rule: not there",
			    bgp_neighbor_group_unset_rule(false, &out), BGP_CFG_REFUSED, &out,
			    "% Create the peer-group first\n");
	lifecycle_rule_case("lifecycle, group unset rule: there",
			    bgp_neighbor_group_unset_rule(true, &out), BGP_CFG_OK, &out, NULL);
	lifecycle_rule_case("lifecycle, group listen range rule: two ranges",
			    bgp_neighbor_group_listen_range_rule("NL2G", 2, &out), BGP_CFG_REFUSED,
			    &out,
			    "%Peer-group NL2G is attached to 2 listen-range(s), delete them first\n");
	lifecycle_rule_case("lifecycle, group listen range rule: none",
			    bgp_neighbor_group_listen_range_rule("NL2G", 0, &out), BGP_CFG_OK,
			    &out, NULL);
	lifecycle_rule_case("lifecycle, interface unset rule: not there",
			    bgp_neighbor_interface_unset_rule(false, &out), BGP_CFG_REFUSED, &out,
			    "% Create the bgp interface first\n");
	lifecycle_rule_case("lifecycle, interface unset rule: there",
			    bgp_neighbor_interface_unset_rule(true, &out), BGP_CFG_OK, &out, NULL);
	lifecycle_rule_case("lifecycle, listen range attached rule: another group",
			    bgp_listen_range_attached_rule("NL2G", &out), BGP_CFG_REFUSED, &out,
			    "% Same listen range is attached to peer-group NL2G\n");
	lifecycle_rule_case("lifecycle, listen range attached rule: none",
			    bgp_listen_range_attached_rule(NULL, &out), BGP_CFG_OK, &out, NULL);
	lifecycle_rule_case("lifecycle, listen range overlap rule: overlaps",
			    bgp_listen_range_overlap_rule(true, &out), BGP_CFG_REFUSED, &out,
			    "% Listen range overlaps with existing listen range\n");
	lifecycle_rule_case("lifecycle, listen range overlap rule: free",
			    bgp_listen_range_overlap_rule(false, &out), BGP_CFG_OK, &out, NULL);
	lifecycle_rule_case("lifecycle, listen range group rule: not there",
			    bgp_listen_range_group_rule(false, &out), BGP_CFG_REFUSED, &out,
			    "% Peer-group does not exist\n");
	lifecycle_rule_case("lifecycle, listen range group rule: there",
			    bgp_listen_range_group_rule(true, &out), BGP_CFG_OK, &out, NULL);
	lifecycle_rule_case("lifecycle, password rule: none",
			    bgp_neighbor_password_set_rule(0, &out), BGP_CFG_REFUSED, &out,
			    "% Invalid value\n");
	lifecycle_rule_case("lifecycle, password rule: the shortest",
			    bgp_neighbor_password_set_rule(PEER_PASSWORD_MINLEN, &out), BGP_CFG_OK,
			    &out, NULL);
	lifecycle_rule_case("lifecycle, password rule: the longest",
			    bgp_neighbor_password_set_rule(PEER_PASSWORD_MAXLEN, &out), BGP_CFG_OK,
			    &out, NULL);
	lifecycle_rule_case("lifecycle, password rule: too long",
			    bgp_neighbor_password_set_rule(PEER_PASSWORD_MAXLEN + 1, &out),
			    BGP_CFG_REFUSED, &out, "% Invalid value\n");
}

void neighbor_cfg_rules_cases_lifecycle(void)
{
	lifecycle_rules();
	lifecycle_bind_rules();
	nl2_rules();
}
