// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The rules of the instance area of bgpd's configuration API
 * (bgp_instance_cfg.h) over their facts, and each classic adapter on an
 * instance that is nothing but a zeroed structure with the fields of the
 * case set by hand: what it says, its text, and that it leaves the
 * instance and its peers as they were.
 */

#include <zebra.h>

#include "linklist.h"
#include "printfrr.h"
#include "privs.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_cfg.h"
#include "bgpd/bgp_instance_cfg.h"

#include "tests/bgpd/test_bgp_instance_cfg_rules.h"

/* Satisfy link requirements from including bgpd.h */
struct zebra_privs_t bgpd_privs = {};

#define IN_USE                                                                                    \
	"bgp deterministic-med cannot be disabled while addpath-tx-bestpath-per-AS is in use\n"

static void rule_case(const char *name, bool deterministic_med, bool in_use,
		      enum bgp_cfg_result want, const char *text)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;

	rules_begin(name);
	rules_due("the result", bgp_deterministic_med_unset_rule(deterministic_med, in_use, &out),
		  want);
	rules_text_due(&out, text);
	rules_end();
}

/*
 * The adapter on an instance with two peers. The second peer sends the
 * best path per AS in IPv6 unicast when in_use says so.
 */
static void adapter_case(const char *name, bool deterministic_med, bool in_use,
			 enum bgp_cfg_result want, const char *text)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	/* static: the two structures are large */
	static struct bgp bgp, bgp_before;
	static struct peer peers[2], peers_before[2];
	struct rules_list_shape list_before;
	struct list *list;
	bool list_kept;
	size_t i;

	rules_begin(name);
	memset(&bgp, 0, sizeof(bgp));
	memset(peers, 0, sizeof(peers));
	bgp.peer = list_new();
	for (i = 0; i < array_size(peers); i++)
		listnode_add(bgp.peer, &peers[i]);
	if (deterministic_med)
		SET_FLAG(bgp.flags, BGP_FLAG_DETERMINISTIC_MED);
	/* another flag, which the question does not depend on */
	SET_FLAG(bgp.flags, BGP_FLAG_ALWAYS_COMPARE_MED);
	if (in_use)
		peers[1].addpath_type[AFI_IP6][SAFI_UNICAST] = BGP_ADDPATH_BEST_PER_AS;
	memcpy(&bgp_before, &bgp, sizeof(bgp));
	memcpy(peers_before, peers, sizeof(peers));
	list = bgp.peer;
	rules_list_shape_of(list, &list_before);

	rules_due("the result", bgp_instance_deterministic_med_unset_check(&bgp, &out), want);
	rules_text_due(&out, text);
	rules_due("the instance being changed", memcmp(&bgp, &bgp_before, sizeof(bgp)) != 0, false);
	rules_due("a peer being changed", memcmp(peers, peers_before, sizeof(peers)) != 0, false);
	/*
	 * The list the check walks: the same object, nodes, links and
	 * members, read through the pointer from before the check, and
	 * not read at all when the instance has another list. Nothing of
	 * the list is touched after that comparison when it found a change.
	 */
	rules_due("the instance having another list", bgp.peer != list, false);
	list_kept = bgp.peer == list && rules_list_due("the list of peers", list, &list_before);
	rules_end();
	if (list_kept)
		list_delete(&list);
}

int main(int argc, char **argv)
{
	rule_case("deterministic-med rule: not set, no peer needs it", false, false, BGP_CFG_OK,
		  NULL);
	rule_case("deterministic-med rule: not set, a peer needs it", false, true, BGP_CFG_OK,
		  NULL);
	rule_case("deterministic-med rule: set, no peer needs it", true, false, BGP_CFG_OK, NULL);
	rule_case("deterministic-med rule: set, a peer needs it", true, true, BGP_CFG_REFUSED,
		  IN_USE);

	adapter_case("deterministic-med check: not set, no peer needs it", false, false,
		     BGP_CFG_OK, NULL);
	adapter_case("deterministic-med check: not set, a peer needs it", false, true, BGP_CFG_OK,
		     NULL);
	adapter_case("deterministic-med check: set, no peer needs it", true, false, BGP_CFG_OK,
		     NULL);
	adapter_case("deterministic-med check: set, a peer needs it", true, true, BGP_CFG_REFUSED,
		     IN_USE);

	/* the rules of further groups of commands, each in a file of its own */
	instance_cfg_rules_cases_identity();
	instance_cfg_rules_cases_restart_notes();
	instance_cfg_rules_cases_soft_clear();
	instance_cfg_rules_cases_graceful();
	instance_cfg_rules_cases_timers();
	instance_cfg_rules_cases_process();
	instance_cfg_rules_cases_lifecycle();

	return rules_failed();
}
