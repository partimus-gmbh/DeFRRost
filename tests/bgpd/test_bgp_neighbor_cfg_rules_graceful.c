// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The rules of the neighbor area (bgp_neighbor_cfg.h) for graceful restart,
 * graceful shutdown, the role, the path attributes and the BGP-LS link ids of
 * a neighbor, in the program test_bgp_neighbor_cfg_rules (the frame is
 * test_bgp_cfg_rules.h).
 *
 * The rule of the role with each of its results and its exact text, and
 * its check on peers that are nothing but zeroed structures with the
 * fields it reads set by hand (the sort, the group mark, the group with
 * its list of members): the result, the text, every byte of each peer and
 * of the group as they were before the check, and the list of members
 * (rules_list_due()). Graceful restart and graceful shutdown have no rule
 * and no check of their own (graceful shutdown asks the check of the flag
 * helper, whose cases are in test_bgp_neighbor_cfg_rules_flags.c).
 */

#include <zebra.h>

#include "linklist.h"

#include "bgpd/bgp_neighbor_cfg.h"

#include "tests/bgpd/test_bgp_neighbor_cfg_rules.h"

#define INTERNAL "% External roles can be set only on eBGP session\n"

static struct peer conf, conf_before;
static struct peer members[2], members_before[2];
static struct peer_group group, group_before;

static void graceful_rule_case(const char *name, enum bgp_cfg_result got, enum bgp_cfg_result want,
			       struct bgp_cfg_out *out, const char *text)
{
	rules_begin(name);
	rules_due("the result", got, want);
	rules_text_due(out, text);
	rules_end();
}

static void graceful_rules(void)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;

	graceful_rule_case("role rule: external", bgp_neighbor_role_set_rule(true, &out),
			   BGP_CFG_OK, &out, NULL);
	graceful_rule_case("role rule: not external", bgp_neighbor_role_set_rule(false, &out),
			   BGP_CFG_REFUSED, &out, INTERNAL);
}

/* A neighbor that is no group, of this sort. */
static struct peer *graceful_neighbor(enum bgp_peer_sort sort)
{
	memset(&conf, 0, sizeof(conf));
	conf.sort = sort;
	memcpy(&conf_before, &conf, sizeof(conf));
	return &conf;
}

/*
 * A group: its conf (the group mark, its group, a sort of its own that the
 * check does not look at) and count members of these sorts in its list.
 */
static struct peer *graceful_group(int count, enum bgp_peer_sort first, enum bgp_peer_sort second)
{
	enum bgp_peer_sort sorts[2] = { first, second };
	int i;

	memset(&group, 0, sizeof(group));
	memset(&conf, 0, sizeof(conf));
	memset(members, 0, sizeof(members));
	group.peer = list_new();
	group.conf = &conf;
	conf.group = &group;
	conf.sort = BGP_PEER_IBGP;
	SET_FLAG(conf.sflags, PEER_STATUS_GROUP);
	for (i = 0; i < count; i++) {
		members[i].sort = sorts[i];
		members[i].group = &group;
		listnode_add(group.peer, &members[i]);
	}
	memcpy(&conf_before, &conf, sizeof(conf));
	memcpy(members_before, members, sizeof(members));
	memcpy(&group_before, &group, sizeof(group));
	return &conf;
}

static void graceful_check_end(enum bgp_cfg_result got, enum bgp_cfg_result want,
			       struct bgp_cfg_out *out, const char *text,
			       const struct rules_list_shape *list)
{
	struct list *saved = group_before.peer;
	bool same;

	rules_due("the result", got, want);
	rules_text_due(out, text);
	rules_due("the peer being changed", memcmp(&conf, &conf_before, sizeof(conf)) != 0, false);
	rules_due("a member being changed", memcmp(members, members_before, sizeof(members)) != 0,
		  false);
	if (!list) {
		rules_end();
		return;
	}
	rules_due("the group being changed", memcmp(&group, &group_before, sizeof(group)) != 0,
		  false);
	/* the list is read only where it was before the check */
	same = group.peer == saved && rules_list_due("the list of members", saved, list);
	rules_end();
	if (same)
		list_delete(&group.peer);
}

static void graceful_role_checks(void)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	struct rules_list_shape shape;
	struct peer *p;

	rules_begin("role check: an external neighbor");
	p = graceful_neighbor(BGP_PEER_EBGP);
	graceful_check_end(bgp_neighbor_role_set_check(p, &out), BGP_CFG_OK, &out, NULL, NULL);

	rules_begin("role check: an internal neighbor");
	p = graceful_neighbor(BGP_PEER_IBGP);
	graceful_check_end(bgp_neighbor_role_set_check(p, &out), BGP_CFG_REFUSED, &out, INTERNAL,
			   NULL);

	rules_begin("role check: a neighbor of the confederation");
	p = graceful_neighbor(BGP_PEER_CONFED);
	graceful_check_end(bgp_neighbor_role_set_check(p, &out), BGP_CFG_REFUSED, &out, INTERNAL,
			   NULL);

	/* the sort of the group's conf is not looked at */
	rules_begin("role check: a group without members");
	p = graceful_group(0, BGP_PEER_EBGP, BGP_PEER_EBGP);
	rules_list_shape_of(group.peer, &shape);
	graceful_check_end(bgp_neighbor_role_set_check(p, &out), BGP_CFG_OK, &out, NULL, &shape);

	rules_begin("role check: a group of external members");
	p = graceful_group(2, BGP_PEER_EBGP, BGP_PEER_EBGP);
	rules_list_shape_of(group.peer, &shape);
	graceful_check_end(bgp_neighbor_role_set_check(p, &out), BGP_CFG_OK, &out, NULL, &shape);

	/* one text, also where both members are internal */
	rules_begin("role check: a group whose first member is internal");
	p = graceful_group(2, BGP_PEER_IBGP, BGP_PEER_IBGP);
	rules_list_shape_of(group.peer, &shape);
	graceful_check_end(bgp_neighbor_role_set_check(p, &out), BGP_CFG_REFUSED, &out, INTERNAL,
			   &shape);

	rules_begin("role check: a group whose last member is internal");
	p = graceful_group(2, BGP_PEER_EBGP, BGP_PEER_IBGP);
	rules_list_shape_of(group.peer, &shape);
	graceful_check_end(bgp_neighbor_role_set_check(p, &out), BGP_CFG_REFUSED, &out, INTERNAL,
			   &shape);
}

void neighbor_cfg_rules_cases_graceful(void)
{
	graceful_rules();
	graceful_role_checks();
}
