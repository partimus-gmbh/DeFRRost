// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The rules of the neighbor area (bgp_neighbor_cfg.h) for the flags
 * of a neighbor in an address family, in the program
 * test_bgp_neighbor_cfg_rules (the frame is test_bgp_cfg_rules.h). Every
 * rule with each of its results and its exact text, and the order of its
 * refusals for a value that holds two of their flags (no command gives
 * one: each gives a single flag). The rule of the flags has no check: it
 * has no caller in the classic CLI (see the header).
 *
 * The rules of encapsulation-srv6 in the unicast nodes, each
 * result with its text, the accept of the form configured before the
 * refusal of either form, and the two checks on a peer that is a zeroed
 * structure (no instance): a neighbor, and a member of a peer-group that
 * holds the group's flag without its own mark. A check is due to leave
 * every byte of the peer as it was.
 */

#include <zebra.h>

#include "bgpd/bgp_cfg.h"
#include "bgpd/bgp_neighbor_cfg.h"
#include "bgpd/bgpd.h"

#include "tests/bgpd/test_bgp_neighbor_cfg_rules.h"

#define NOT_INTERNAL   "% Invalid command. Not an internal neighbor\n"
#define NO_RPAS	       "% remove-private-AS cannot be configured for IBGP peers\n"
#define NO_OVERRIDE    "% as-override cannot be configured for IBGP peers\n"
#define CONFIGURED     "% Peer is already configured, unset it first.\n"
#define NOT_CONFIGURED "% Peer is not configured.\n"
#define SRV6	       PEER_FLAG_CONFIG_ENCAPSULATION_SRV6
#define RELAX	       PEER_FLAG_CONFIG_ENCAPSULATION_SRV6_RELAX

static void flags_rule_case(const char *name, uint64_t flag, bool internal,
			    enum bgp_cfg_result want, const char *text)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;

	rules_begin(name);
	rules_due("the result", bgp_neighbor_af_flag_rule(flag, internal, &out), want);
	rules_text_due(&out, text);
	rules_end();
}

static void flags_encap_set_rule_case(const char *name, bool configured, bool either,
				      enum bgp_cfg_result want, const char *text)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;

	rules_begin(name);
	rules_due("the result", bgp_neighbor_af_encap_srv6_set_rule(configured, either, &out),
		  want);
	rules_text_due(&out, text);
	rules_end();
}

static void flags_encap_unset_rule_case(const char *name, bool configured,
					enum bgp_cfg_result want, const char *text)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;

	rules_begin(name);
	rules_due("the result", bgp_neighbor_af_encap_srv6_unset_rule(configured, &out), want);
	rules_text_due(&out, text);
	rules_end();
}

static struct peer flags_peer;
static struct peer flags_peer_before;
static struct peer_group flags_group;

/*
 * A check of encapsulation-srv6 in IPv4 unicast on flags_peer with flags set
 * (and, for a member, the peer-group flags_group and no mark of its own).
 */
static void flags_encap_check_case(const char *name, bool member, uint64_t flags, bool unset,
				   bool relax, enum bgp_cfg_result want, const char *text)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	enum bgp_cfg_result got;

	rules_begin(name);
	memset(&flags_peer, 0, sizeof(flags_peer));
	memset(&flags_group, 0, sizeof(flags_group));
	if (member)
		flags_peer.group = &flags_group;
	flags_peer.af_flags[AFI_IP][SAFI_UNICAST] = flags;
	memcpy(&flags_peer_before, &flags_peer, sizeof(flags_peer));
	if (unset)
		got = bgp_neighbor_af_encap_srv6_unset_check(&flags_peer, AFI_IP, SAFI_UNICAST,
							     relax, &out);
	else
		got = bgp_neighbor_af_encap_srv6_set_check(&flags_peer, AFI_IP, SAFI_UNICAST,
							   relax, &out);
	rules_due("the result", got, want);
	rules_due("the peer changed",
		  memcmp(&flags_peer, &flags_peer_before, sizeof(flags_peer)) != 0, false);
	rules_text_due(&out, text);
	rules_end();
}

void neighbor_cfg_rules_cases_af_flags(void)
{
	flags_rule_case("af flag rule: route-reflector-client, not internal",
			PEER_FLAG_REFLECTOR_CLIENT, false, BGP_CFG_REFUSED, NOT_INTERNAL);
	flags_rule_case("af flag rule: route-reflector-client, internal",
			PEER_FLAG_REFLECTOR_CLIENT, true, BGP_CFG_OK, NULL);
	flags_rule_case("af flag rule: remove-private-AS, internal", PEER_FLAG_REMOVE_PRIVATE_AS,
			true, BGP_CFG_REFUSED, NO_RPAS);
	flags_rule_case("af flag rule: remove-private-AS, not internal",
			PEER_FLAG_REMOVE_PRIVATE_AS, false, BGP_CFG_OK, NULL);
	flags_rule_case("af flag rule: remove-private-AS all, internal",
			PEER_FLAG_REMOVE_PRIVATE_AS_ALL, true, BGP_CFG_OK, NULL);
	flags_rule_case("af flag rule: remove-private-AS replace-AS, internal",
			PEER_FLAG_REMOVE_PRIVATE_AS_REPLACE, true, BGP_CFG_OK, NULL);
	flags_rule_case("af flag rule: remove-private-AS all replace-AS, internal",
			PEER_FLAG_REMOVE_PRIVATE_AS_ALL_REPLACE, true, BGP_CFG_OK, NULL);
	flags_rule_case("af flag rule: as-override, internal", PEER_FLAG_AS_OVERRIDE, true,
			BGP_CFG_REFUSED, NO_OVERRIDE);
	flags_rule_case("af flag rule: as-override, not internal", PEER_FLAG_AS_OVERRIDE, false,
			BGP_CFG_OK, NULL);
	flags_rule_case("af flag rule: next-hop-self, internal", PEER_FLAG_NEXTHOP_SELF, true,
			BGP_CFG_OK, NULL);
	flags_rule_case("af flag rule: next-hop-self, not internal", PEER_FLAG_NEXTHOP_SELF, false,
			BGP_CFG_OK, NULL);
	flags_rule_case("af flag rule: order, route-reflector-client before remove-private-AS",
			PEER_FLAG_REFLECTOR_CLIENT | PEER_FLAG_REMOVE_PRIVATE_AS, false,
			BGP_CFG_REFUSED, NOT_INTERNAL);
	flags_rule_case("af flag rule: order, remove-private-AS before as-override",
			PEER_FLAG_REMOVE_PRIVATE_AS | PEER_FLAG_AS_OVERRIDE, true, BGP_CFG_REFUSED,
			NO_RPAS);

	flags_encap_set_rule_case("encap srv6 set rule: the form configured", true, true,
				  BGP_CFG_OK, NULL);
	flags_encap_set_rule_case("encap srv6 set rule: the other form configured", false, true,
				  BGP_CFG_REFUSED, CONFIGURED);
	flags_encap_set_rule_case("encap srv6 set rule: none configured", false, false, BGP_CFG_OK,
				  NULL);
	flags_encap_unset_rule_case("encap srv6 unset rule: not configured", false,
				    BGP_CFG_REFUSED, NOT_CONFIGURED);
	flags_encap_unset_rule_case("encap srv6 unset rule: configured", true, BGP_CFG_OK, NULL);
	flags_encap_check_case("encap srv6 set check: the form set", false, SRV6, false, false,
			       BGP_CFG_OK, NULL);
	flags_encap_check_case("encap srv6 set check: relax set", false, RELAX, false, false,
			       BGP_CFG_REFUSED, CONFIGURED);
	flags_encap_check_case("encap srv6 set check: a member with the group's srv6", true, SRV6,
			       false, true, BGP_CFG_OK, NULL);
	flags_encap_check_case("encap srv6 unset check: a member with the group's srv6", true,
			       SRV6, true, false, BGP_CFG_REFUSED, NOT_CONFIGURED);
	flags_encap_check_case("encap srv6 unset check: the form set", false, SRV6, true, false,
			       BGP_CFG_OK, NULL);
}
