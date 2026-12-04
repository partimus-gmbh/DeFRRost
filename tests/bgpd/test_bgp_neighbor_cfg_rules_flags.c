// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The rules of the neighbor area (bgp_neighbor_cfg.h) for the flags and the
 * BFD settings of a neighbor, in the program test_bgp_neighbor_cfg_rules (the
 * frame is test_bgp_cfg_rules.h). Every rule with each of its results and
 * its exact text, and every check on a peer that is nothing but a zeroed
 * structure with the fields it reads set by hand: the result, the text,
 * and every byte of the peer as it was before the check.
 */

#include <zebra.h>

#include "bgpd/bgp_neighbor_cfg.h"

#include "tests/bgpd/test_bgp_neighbor_cfg_rules.h"

#define DIRECT "r1-eth0 is directly connected peer, cannot accept disable-connected-check\n"
#define CONFLICT "% Can't set override-capability and strict-capability-match at the same time\n"
#define ENHE_OFF "Peer r1-eth0 cannot have capability extended-nexthop turned off\n"
#define NO_SOURCE "% Missing update-source\n"

static char interface_name[] = "r1-eth0";
static struct peer peer;
static struct peer peer_before;

static void flags_rule_case(const char *name, enum bgp_cfg_result got, enum bgp_cfg_result want,
			    struct bgp_cfg_out *out, const char *text)
{
	rules_begin(name);
	rules_due("the result", got, want);
	rules_text_due(out, text);
	rules_end();
}

static void flags_rules(void)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;

	flags_rule_case("connected check rule: on an interface",
			bgp_neighbor_connected_check_rule(true, "r1-eth0", &out), BGP_CFG_REFUSED,
			&out, DIRECT);
	flags_rule_case("connected check rule: not on an interface",
			bgp_neighbor_connected_check_rule(false, "r1-eth0", &out), BGP_CFG_OK,
			&out, NULL);
	flags_rule_case("capability match rule: both",
			bgp_neighbor_capability_match_rule(true, true, &out), BGP_CFG_REFUSED,
			&out, CONFLICT);
	flags_rule_case("capability match rule: strict only",
			bgp_neighbor_capability_match_rule(true, false, &out), BGP_CFG_OK, &out,
			NULL);
	flags_rule_case("capability match rule: override only",
			bgp_neighbor_capability_match_rule(false, true, &out), BGP_CFG_OK, &out,
			NULL);
	flags_rule_case("capability match rule: neither",
		     bgp_neighbor_capability_match_rule(false, false, &out), BGP_CFG_OK, &out, NULL);
	flags_rule_case("extended-nexthop removal rule: on an interface",
			bgp_neighbor_capability_enhe_unset_rule(true, "r1-eth0", &out),
			BGP_CFG_REFUSED, &out, ENHE_OFF);
	flags_rule_case("extended-nexthop removal rule: not on an interface",
			bgp_neighbor_capability_enhe_unset_rule(false, "r1-eth0", &out),
			BGP_CFG_OK, &out, NULL);
	flags_rule_case("ip-transparent rule: no update-source",
			bgp_neighbor_ip_transparent_set_rule(false, &out), BGP_CFG_REFUSED, &out,
			NO_SOURCE);
	flags_rule_case("ip-transparent rule: an update-source",
			bgp_neighbor_ip_transparent_set_rule(true, &out), BGP_CFG_OK, &out, NULL);
}

/* The peer of a check case: on the interface or not, with these flags. */
static struct peer *flags_peer(bool on_interface, uint64_t flags)
{
	memset(&peer, 0, sizeof(peer));
	peer.conf_if = on_interface ? interface_name : NULL;
	peer.flags = flags;
	memcpy(&peer_before, &peer, sizeof(peer));
	return &peer;
}

static void flags_check_end(enum bgp_cfg_result got, enum bgp_cfg_result want,
			    struct bgp_cfg_out *out, const char *text)
{
	rules_due("the result", got, want);
	rules_text_due(out, text);
	rules_due("the peer being changed", memcmp(&peer, &peer_before, sizeof(peer)) != 0, false);
	rules_end();
}

/*
 * The checks of the helper. A flag set on a peer that holds both flags of
 * the capability match is refused whatever the flag (bgpd.c compares the
 * flags together with the new one), and on the interface the connected
 * check comes first.
 */
static void flags_flag_checks(void)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	struct peer *p;

	rules_begin("flag set check: disable-connected-check on an interface");
	p = flags_peer(true, 0);
	flags_check_end(bgp_neighbor_flag_set_check(p, PEER_FLAG_DISABLE_CONNECTED_CHECK,
						    "r1-eth0", &out),
			BGP_CFG_REFUSED, &out, DIRECT);

	rules_begin("flag set check: disable-connected-check not on an interface");
	p = flags_peer(false, 0);
	flags_check_end(bgp_neighbor_flag_set_check(p, PEER_FLAG_DISABLE_CONNECTED_CHECK,
						    "r1-eth0", &out),
			BGP_CFG_OK, &out, NULL);

	rules_begin("flag set check: passive on an interface");
	p = flags_peer(true, 0);
	flags_check_end(bgp_neighbor_flag_set_check(p, PEER_FLAG_PASSIVE, "r1-eth0", &out),
			BGP_CFG_OK, &out, NULL);

	rules_begin("flag set check: strict beside override");
	p = flags_peer(false, PEER_FLAG_OVERRIDE_CAPABILITY);
	flags_check_end(bgp_neighbor_flag_set_check(p, PEER_FLAG_STRICT_CAP_MATCH, "192.0.2.2",
						    &out),
			BGP_CFG_REFUSED, &out, CONFLICT);

	rules_begin("flag set check: override beside strict");
	p = flags_peer(false, PEER_FLAG_STRICT_CAP_MATCH);
	flags_check_end(bgp_neighbor_flag_set_check(p, PEER_FLAG_OVERRIDE_CAPABILITY, "192.0.2.2",
						    &out),
			BGP_CFG_REFUSED, &out, CONFLICT);

	rules_begin("flag set check: strict alone");
	p = flags_peer(false, 0);
	flags_check_end(bgp_neighbor_flag_set_check(p, PEER_FLAG_STRICT_CAP_MATCH, "192.0.2.2",
						    &out),
			BGP_CFG_OK, &out, NULL);

	rules_begin("flag set check: passive beside both");
	p = flags_peer(false, PEER_FLAG_STRICT_CAP_MATCH | PEER_FLAG_OVERRIDE_CAPABILITY);
	flags_check_end(bgp_neighbor_flag_set_check(p, PEER_FLAG_PASSIVE, "192.0.2.2", &out),
			BGP_CFG_REFUSED, &out, CONFLICT);

	rules_begin("flag set check: disable-connected-check on an interface beside both");
	p = flags_peer(true, PEER_FLAG_STRICT_CAP_MATCH | PEER_FLAG_OVERRIDE_CAPABILITY);
	flags_check_end(bgp_neighbor_flag_set_check(p, PEER_FLAG_DISABLE_CONNECTED_CHECK,
						    "r1-eth0", &out),
			BGP_CFG_REFUSED, &out, DIRECT);

	rules_begin("flag unset check: disable-connected-check on an interface");
	p = flags_peer(true, PEER_FLAG_DISABLE_CONNECTED_CHECK);
	flags_check_end(bgp_neighbor_flag_unset_check(p, PEER_FLAG_DISABLE_CONNECTED_CHECK,
						   "r1-eth0", &out),
		     BGP_CFG_REFUSED, &out, DIRECT);

	rules_begin("flag unset check: disable-connected-check not on an interface");
	p = flags_peer(false, PEER_FLAG_DISABLE_CONNECTED_CHECK);
	flags_check_end(bgp_neighbor_flag_unset_check(p, PEER_FLAG_DISABLE_CONNECTED_CHECK,
						      "192.0.2.2", &out),
			BGP_CFG_OK, &out, NULL);

	rules_begin("flag unset check: strict beside override");
	p = flags_peer(false, PEER_FLAG_STRICT_CAP_MATCH | PEER_FLAG_OVERRIDE_CAPABILITY);
	flags_check_end(bgp_neighbor_flag_unset_check(p, PEER_FLAG_STRICT_CAP_MATCH, "192.0.2.2",
						      &out),
			BGP_CFG_OK, &out, NULL);
}

/* The checks of extended next-hop and ip-transparent. */
static void flags_handler_checks(void)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	struct peer *p;

	rules_begin("extended-nexthop removal check: on an interface");
	p = flags_peer(true, PEER_FLAG_CAPABILITY_ENHE);
	flags_check_end(bgp_neighbor_capability_enhe_unset_check(p, "r1-eth0", &out),
		     BGP_CFG_REFUSED, &out, ENHE_OFF);

	rules_begin("extended-nexthop removal check: not on an interface");
	p = flags_peer(false, PEER_FLAG_CAPABILITY_ENHE);
	flags_check_end(bgp_neighbor_capability_enhe_unset_check(p, "192.0.2.2", &out), BGP_CFG_OK,
			&out, NULL);

	rules_begin("ip-transparent check: no update-source");
	p = flags_peer(false, 0);
	flags_check_end(bgp_neighbor_ip_transparent_set_check(p, &out), BGP_CFG_REFUSED, &out,
			NO_SOURCE);

	rules_begin("ip-transparent check: an update-source");
	p = flags_peer(false, PEER_FLAG_UPDATE_SOURCE);
	flags_check_end(bgp_neighbor_ip_transparent_set_check(p, &out), BGP_CFG_OK, &out, NULL);
}

void neighbor_cfg_rules_cases_flags(void)
{
	flags_rules();
	flags_flag_checks();
	flags_handler_checks();
}
