// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Direct cases of setters that store and then report a refusal or a failed
 * later step (test_bgp_cfg_stored.c, whose frame test_bgp_cfg_stored.h
 * describes) for the activation of a neighbor (bgp_neighbor_cfg.h).
 *
 * bgp_neighbor_af_activate_set() answers BGP_CFG_STORED_REFUSED where
 * peer_activate() wrote the activation and then gave a code with a text,
 * and BGP_CFG_REFUSED with the same text where it wrote nothing: the classic
 * CLI printed the text and answered CMD_WARNING_CONFIG_FAILED for both. The
 * cases run bgpd.c's own peer_activate() and peer_deactivate() on zeroed
 * structures, an instance of the frame, peers and a group whose fields the
 * paths read are set by hand, with no stand-in:
 * - a group with a member that is active in IPv4 labeled-unicast, activated
 *   in IPv4 unicast: the group's activation is written, the member's code
 *   is the conflict;
 * - a group without members in link-state: the activation is written, then
 *   bgp_ls_register() answers false by itself (the instance has no
 *   link-state data, bgp->ls_info) and the code is -1;
 * - a neighbor active in IPv4 labeled-unicast, activated in IPv4 unicast,
 *   and a group active there: the conflict before any write;
 * - a group without members in IPv4 multicast: no code;
 * - the removal of a neighbor whose activation is set without the family
 *   structure (peer_af_delete() fails behind the cleared activation): the
 *   code 1, which has no text.
 * Compared: the raw result, the text, the activation of each peer (the raw
 * field) and every other byte of each peer as it was before.
 */

#include <zebra.h>

#include "linklist.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_cfg.h"
#include "bgpd/bgp_neighbor_cfg.h"

#include "tests/bgpd/test_bgp_cfg_stored.h"

#define ACTIVATION_CONFLICT                                                                       \
	"% Cannot activate peer for both 'ipv4 unicast' and 'ipv4 labeled-unicast'\n"
#define ACTIVATION_INVALID "% Invalid value\n"

static struct peer conf;
static struct peer conf_after;
static struct peer member;
static struct peer member_before;
static struct peer_group group;

/*
 * The conf of a group of the instance of name, with a member when
 * with_member, which is active in IPv4 labeled-unicast.
 */
static struct peer *activation_group(const char *name, bool with_member)
{
	struct bgp *bgp = stored_begin(name);

	memset(&conf, 0, sizeof(conf));
	memset(&member, 0, sizeof(member));
	memset(&group, 0, sizeof(group));
	group.conf = &conf;
	group.peer = list_new();
	conf.bgp = bgp;
	conf.group = &group;
	SET_FLAG(conf.sflags, PEER_STATUS_GROUP);
	member.bgp = bgp;
	member.group = &group;
	member.afc[AFI_IP][SAFI_LABELED_UNICAST] = 1;
	if (with_member)
		listnode_add(group.peer, &member);
	memcpy(&conf_after, &conf, sizeof(conf));
	memcpy(&member_before, &member, sizeof(member));
	return &conf;
}

/* A neighbor of the instance of name, active in IPv4 labeled-unicast. */
static struct peer *activation_neighbor(const char *name)
{
	struct bgp *bgp = stored_begin(name);

	memset(&member, 0, sizeof(member));
	member.bgp = bgp;
	member.afc[AFI_IP][SAFI_LABELED_UNICAST] = 1;
	memcpy(&member_before, &member, sizeof(member));
	return &member;
}

static void activation_group_end(enum bgp_cfg_result got, enum bgp_cfg_result want,
				 struct bgp_cfg_out *out, const char *text)
{
	stored_due("the result", got, want);
	stored_text_due(out, text);
	stored_due("the group other than due", memcmp(&conf, &conf_after, sizeof(conf)) != 0,
		   false);
	stored_due("the member changed", memcmp(&member, &member_before, sizeof(member)) != 0,
		   false);
	bgp_cfg_out_fini(out);
	list_delete(&group.peer);
	stored_end();
}

void cfg_stored_cases_af_activation(void)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	enum bgp_cfg_result got;
	struct peer *p;

	/* written for the group, refused for its member */
	p = activation_group("af activation, activate, a group's member in the other family", true);
	got = bgp_neighbor_af_activate_set(p, AFI_IP, SAFI_UNICAST, &out);
	stored_due("the group active", conf.afc[AFI_IP][SAFI_UNICAST], 1);
	stored_due("the member active", member.afc[AFI_IP][SAFI_UNICAST], 0);
	conf_after.afc[AFI_IP][SAFI_UNICAST] = 1;
	activation_group_end(got, BGP_CFG_STORED_REFUSED, &out, ACTIVATION_CONFLICT);

	/* written, then the registration with the link-state database fails */
	p = activation_group("af activation, activate, link-state not registered", false);
	got = bgp_neighbor_af_activate_set(p, AFI_BGP_LS, SAFI_BGP_LS, &out);
	stored_due("the group active", conf.afc[AFI_BGP_LS][SAFI_BGP_LS], 1);
	conf_after.afc[AFI_BGP_LS][SAFI_BGP_LS] = 1;
	activation_group_end(got, BGP_CFG_STORED_REFUSED, &out, ACTIVATION_INVALID);

	/* the group itself in the other family: nothing written */
	p = activation_group("af activation, activate, a group in the other family", false);
	conf.afc[AFI_IP][SAFI_LABELED_UNICAST] = 1;
	conf_after.afc[AFI_IP][SAFI_LABELED_UNICAST] = 1;
	got = bgp_neighbor_af_activate_set(p, AFI_IP, SAFI_UNICAST, &out);
	activation_group_end(got, BGP_CFG_REFUSED, &out, ACTIVATION_CONFLICT);

	/* no member, no code */
	p = activation_group("af activation, activate, a group without members", false);
	got = bgp_neighbor_af_activate_set(p, AFI_IP, SAFI_MULTICAST, &out);
	stored_due("the group active", conf.afc[AFI_IP][SAFI_MULTICAST], 1);
	conf_after.afc[AFI_IP][SAFI_MULTICAST] = 1;
	activation_group_end(got, BGP_CFG_OK, &out, NULL);

	/* a neighbor in the other family: nothing written */
	p = activation_neighbor("af activation, activate, a neighbor in the other family");
	got = bgp_neighbor_af_activate_set(p, AFI_IP, SAFI_UNICAST, &out);
	stored_due("the result", got, BGP_CFG_REFUSED);
	stored_text_due(&out, ACTIVATION_CONFLICT);
	stored_due("the neighbor changed", memcmp(&member, &member_before, sizeof(member)) != 0,
		   false);
	bgp_cfg_out_fini(&out);
	stored_end();

	/*
	 * The removal: the activation is cleared, peer_af_delete() finds no
	 * family structure, peer_deactivate() answers 1, the classic CLI
	 * printed nothing and answered success.
	 */
	p = activation_neighbor("af activation, deactivate, no family structure");
	got = bgp_neighbor_af_activate_unset(p, AFI_IP, SAFI_LABELED_UNICAST);
	stored_due("the result", got, BGP_CFG_OK);
	stored_due("the neighbor active", member.afc[AFI_IP][SAFI_LABELED_UNICAST], 0);
	member_before.afc[AFI_IP][SAFI_LABELED_UNICAST] = 0;
	stored_due("the neighbor other than due",
		   memcmp(&member, &member_before, sizeof(member)) != 0, false);
	stored_end();
}
