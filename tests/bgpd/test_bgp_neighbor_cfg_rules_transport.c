// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The rules of the neighbor area (bgp_neighbor_cfg.h) for the transport, the
 * timers and the identity of a neighbor, in the program
 * test_bgp_neighbor_cfg_rules (the frame is test_bgp_cfg_rules.h). Every
 * rule with each of its results and its exact text, and every check on a
 * peer that is nothing but a zeroed structure with the fields it reads set
 * by hand: the result, the text, and every byte of the peer as it was
 * before the check. The check of ebgp-multihop on a group also walks the
 * members: there the group, the member and the list are compared too.
 * The check of local-as reads the AS of the peer's instance: there the
 * instance, a zeroed structure too, is compared as well.
 */

#include <zebra.h>

#include "linklist.h"

#include "bgpd/bgp_neighbor_cfg.h"

#include "tests/bgpd/test_bgp_neighbor_cfg_rules.h"

#define DIRECT	 "% Operation not allowed on a directly connected neighbor\n"
#define TTLHACK	 "% ebgp-multihop and ttl-security cannot be configured together\n"
#define INVALID	 "% Invalid value\n"
#define BAD_PEER "% BGP invalid peer r1-eth0\n"
#define HOPS	 "r1-eth0 is directly connected peer, hops cannot exceed 1\n"
#define SAME_AS	 "% Cannot have local-as same as BGP AS number\n"

static char interface_name[] = "r1-eth0";
static struct peer peer;
static struct peer peer_before;

static void transport_rule_case(const char *name, enum bgp_cfg_result got,
				enum bgp_cfg_result want, struct bgp_cfg_out *out, const char *text)
{
	rules_begin(name);
	rules_due("the result", got, want);
	rules_text_due(out, text);
	rules_end();
}

static void transport_rules(void)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;

	transport_rule_case("ebgp-multihop rule: on an interface",
			    bgp_neighbor_ebgp_multihop_set_rule(true, false, &out),
			    BGP_CFG_REFUSED, &out, DIRECT);
	transport_rule_case("ebgp-multihop rule: beside ttl-security",
			    bgp_neighbor_ebgp_multihop_set_rule(false, true, &out),
			    BGP_CFG_REFUSED, &out, TTLHACK);
	transport_rule_case("ebgp-multihop rule: on an interface beside ttl-security",
			    bgp_neighbor_ebgp_multihop_set_rule(true, true, &out), BGP_CFG_REFUSED,
			    &out, DIRECT);
	transport_rule_case("ebgp-multihop rule: neither",
			    bgp_neighbor_ebgp_multihop_set_rule(false, false, &out), BGP_CFG_OK,
			    &out, NULL);
	transport_rule_case("update-source rule: on an interface",
			    bgp_neighbor_update_source_rule(true, &out), BGP_CFG_WARNED, &out,
			    NULL);
	transport_rule_case("update-source rule: not on an interface",
			    bgp_neighbor_update_source_rule(false, &out), BGP_CFG_OK, &out, NULL);
	transport_rule_case("interface rule: on an interface",
			    bgp_neighbor_ifname_rule(true, "r1-eth0", &out), BGP_CFG_REFUSED, &out,
			    BAD_PEER);
	transport_rule_case("interface rule: not on an interface",
			    bgp_neighbor_ifname_rule(false, "r1-eth0", &out), BGP_CFG_OK, &out,
			    NULL);
	transport_rule_case("timers rule: holdtime 1", bgp_neighbor_timers_set_rule(0, 1, &out),
			    BGP_CFG_REFUSED, &out, INVALID);
	transport_rule_case("timers rule: holdtime 2", bgp_neighbor_timers_set_rule(60, 2, &out),
			    BGP_CFG_REFUSED, &out, INVALID);
	transport_rule_case("timers rule: holdtime 0", bgp_neighbor_timers_set_rule(60, 0, &out),
			    BGP_CFG_OK, &out, NULL);
	transport_rule_case("timers rule: holdtime 3", bgp_neighbor_timers_set_rule(60, 3, &out),
			    BGP_CFG_OK, &out, NULL);
	transport_rule_case("timers rule: holdtime 65535",
			    bgp_neighbor_timers_set_rule(65535, 65535, &out), BGP_CFG_OK, &out,
			    NULL);
	transport_rule_case("timers rule: keepalive 65536",
			    bgp_neighbor_timers_set_rule(65536, 90, &out), BGP_CFG_REFUSED, &out,
			    INVALID);
	transport_rule_case("timers rule: holdtime 65536",
			    bgp_neighbor_timers_set_rule(30, 65536, &out), BGP_CFG_REFUSED, &out,
			    INVALID);
	transport_rule_case("ttl-security rule: 2 hops on an interface",
			    bgp_neighbor_ttl_security_set_rule(true, 2, "r1-eth0", &out),
			    BGP_CFG_REFUSED, &out, HOPS);
	transport_rule_case("ttl-security rule: 1 hop on an interface",
			    bgp_neighbor_ttl_security_set_rule(true, 1, "r1-eth0", &out),
			    BGP_CFG_OK, &out, NULL);
	transport_rule_case("ttl-security rule: 254 hops not on an interface",
			    bgp_neighbor_ttl_security_set_rule(false, 254, "r1-eth0", &out),
			    BGP_CFG_OK, &out, NULL);
	transport_rule_case("local-as rule: the AS of the instance",
			    bgp_neighbor_local_as_set_rule(65001, 65001, &out), BGP_CFG_REFUSED,
			    &out, SAME_AS);
	transport_rule_case("local-as rule: another AS",
			    bgp_neighbor_local_as_set_rule(65010, 65001, &out), BGP_CFG_OK, &out,
			    NULL);
}

/* The peer of a check case: on the interface or not, with this hop count. */
static struct peer *transport_peer(bool on_interface, int gtsm_hops)
{
	memset(&peer, 0, sizeof(peer));
	peer.conf_if = on_interface ? interface_name : NULL;
	peer.gtsm_hops = gtsm_hops;
	memcpy(&peer_before, &peer, sizeof(peer));
	return &peer;
}

static void transport_check_end(enum bgp_cfg_result got, enum bgp_cfg_result want,
				struct bgp_cfg_out *out, const char *text)
{
	rules_due("the result", got, want);
	rules_text_due(out, text);
	rules_due("the peer being changed", memcmp(&peer, &peer_before, sizeof(peer)) != 0, false);
	rules_end();
}

static void transport_checks(void)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	struct peer *p;

	rules_begin("ebgp-multihop check: on an interface beside ttl-security");
	p = transport_peer(true, 1);
	transport_check_end(bgp_neighbor_ebgp_multihop_set_check(p, &out), BGP_CFG_REFUSED, &out,
			    DIRECT);

	rules_begin("ebgp-multihop check: beside ttl-security");
	p = transport_peer(false, 3);
	transport_check_end(bgp_neighbor_ebgp_multihop_set_check(p, &out), BGP_CFG_REFUSED, &out,
			    TTLHACK);

	rules_begin("ebgp-multihop check: neither");
	p = transport_peer(false, BGP_GTSM_HOPS_DISABLED);
	transport_check_end(bgp_neighbor_ebgp_multihop_set_check(p, &out), BGP_CFG_OK, &out, NULL);

	rules_begin("update-source set check: on an interface");
	p = transport_peer(true, 0);
	transport_check_end(bgp_neighbor_update_source_set_check(p, &out), BGP_CFG_WARNED, &out,
			    NULL);

	rules_begin("update-source set check: not on an interface");
	p = transport_peer(false, 0);
	transport_check_end(bgp_neighbor_update_source_set_check(p, &out), BGP_CFG_OK, &out, NULL);

	rules_begin("update-source unset check: on an interface");
	p = transport_peer(true, 0);
	transport_check_end(bgp_neighbor_update_source_unset_check(p, &out), BGP_CFG_WARNED, &out,
			    NULL);

	rules_begin("update-source unset check: not on an interface");
	p = transport_peer(false, 0);
	transport_check_end(bgp_neighbor_update_source_unset_check(p, &out), BGP_CFG_OK, &out,
			    NULL);

	rules_begin("interface set check: on an interface");
	p = transport_peer(true, 0);
	transport_check_end(bgp_neighbor_ifname_set_check(p, "r1-eth0", &out), BGP_CFG_REFUSED,
			    &out, BAD_PEER);

	rules_begin("interface set check: not on an interface");
	p = transport_peer(false, 0);
	transport_check_end(bgp_neighbor_ifname_set_check(p, "r1-eth0", &out), BGP_CFG_OK, &out,
			    NULL);

	rules_begin("interface unset check: on an interface");
	p = transport_peer(true, 0);
	transport_check_end(bgp_neighbor_ifname_unset_check(p, "r1-eth0", &out), BGP_CFG_REFUSED,
			    &out, BAD_PEER);

	rules_begin("interface unset check: not on an interface");
	p = transport_peer(false, 0);
	transport_check_end(bgp_neighbor_ifname_unset_check(p, "r1-eth0", &out), BGP_CFG_OK, &out,
			    NULL);

	rules_begin("ttl-security check: 2 hops on an interface");
	p = transport_peer(true, 0);
	transport_check_end(bgp_neighbor_ttl_security_set_check(p, 2, "r1-eth0", &out),
			    BGP_CFG_REFUSED, &out, HOPS);

	rules_begin("ttl-security check: 1 hop on an interface");
	p = transport_peer(true, 0);
	transport_check_end(bgp_neighbor_ttl_security_set_check(p, 1, "r1-eth0", &out), BGP_CFG_OK,
			    &out, NULL);

	rules_begin("ttl-security check: 2 hops not on an interface");
	p = transport_peer(false, 0);
	transport_check_end(bgp_neighbor_ttl_security_set_check(p, 2, "r1-eth0", &out), BGP_CFG_OK,
			    &out, NULL);
}

/* The check of local-as on a peer of an instance of AS 65001. */
static void transport_local_as_check_case(const char *name, as_t as, enum bgp_cfg_result want,
					  const char *text)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	static struct bgp bgp, bgp_before;

	rules_begin(name);
	memset(&bgp, 0, sizeof(bgp));
	bgp.as = 65001;
	memcpy(&bgp_before, &bgp, sizeof(bgp));
	transport_peer(false, 0);
	peer.bgp = &bgp;
	memcpy(&peer_before, &peer, sizeof(peer));
	rules_due("the result", bgp_neighbor_local_as_set_check(&peer, as, &out), want);
	rules_text_due(&out, text);
	rules_due("the peer being changed", memcmp(&peer, &peer_before, sizeof(peer)) != 0, false);
	rules_due("the instance being changed", memcmp(&bgp, &bgp_before, sizeof(bgp)) != 0, false);
	rules_end();
}

/*
 * The check of ebgp-multihop on a group: the conf (the peer itself) with
 * ttl-security, or a member of the list with it. The peer is the group's
 * conf, the member a second zeroed structure on the group's list.
 */
static void transport_group_case(const char *name, int conf_hops, int member_hops,
				 enum bgp_cfg_result want, const char *text)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	static struct peer member, member_before;
	static struct peer_group group, group_before;
	struct rules_list_shape shape;
	struct list *list = list_new();
	bool same_list;

	rules_begin(name);
	memset(&member, 0, sizeof(member));
	member.gtsm_hops = member_hops;
	memset(&group, 0, sizeof(group));
	group.conf = &peer;
	group.peer = list;
	listnode_add(list, &member);
	memset(&peer, 0, sizeof(peer));
	SET_FLAG(peer.sflags, PEER_STATUS_GROUP);
	peer.group = &group;
	peer.gtsm_hops = conf_hops;
	memcpy(&peer_before, &peer, sizeof(peer));
	memcpy(&member_before, &member, sizeof(member));
	memcpy(&group_before, &group, sizeof(group));
	rules_list_shape_of(list, &shape);

	rules_due("the result", bgp_neighbor_ebgp_multihop_set_check(&peer, &out), want);
	rules_text_due(&out, text);
	rules_due("the peer being changed", memcmp(&peer, &peer_before, sizeof(peer)) != 0, false);
	rules_due("the member being changed", memcmp(&member, &member_before, sizeof(member)) != 0,
		  false);
	rules_due("the group being changed", memcmp(&group, &group_before, sizeof(group)) != 0,
		  false);
	same_list = group.peer == list;
	rules_due("another list of the group", !same_list, false);
	same_list = same_list && rules_list_due("the list of members", list, &shape);
	rules_end();
	/* only a list found as it was is deleted */
	if (same_list)
		list_delete(&list);
}

void neighbor_cfg_rules_cases_transport(void)
{
	transport_rules();
	transport_checks();
	transport_group_case("ebgp-multihop check: a group with ttl-security", 3, 0,
			     BGP_CFG_REFUSED, TTLHACK);
	transport_group_case("ebgp-multihop check: a member with ttl-security", 0, 3,
			     BGP_CFG_REFUSED, TTLHACK);
	transport_group_case("ebgp-multihop check: a group without ttl-security", 0, 0, BGP_CFG_OK,
			     NULL);
	transport_local_as_check_case("local-as check: the AS of the instance", 65001,
				      BGP_CFG_REFUSED, SAME_AS);
	transport_local_as_check_case("local-as check: another AS", 65010, BGP_CFG_OK, NULL);
}
