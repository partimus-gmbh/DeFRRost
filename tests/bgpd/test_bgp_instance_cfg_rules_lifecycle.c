// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The rules of the two commands that make and end an instance
 * (bgp_global_cfg.h) over their facts, and their checks on a process of
 * the case's own, which is nothing but zeroed structures with the fields
 * of the case set by hand: what each says, its text, and that a check
 * leaves the process, its list and every instance as they were.
 */

#include <zebra.h>

#include "linklist.h"
#include "printfrr.h"
#include "vxlan.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_cfg.h"
#include "bgpd/bgp_global_cfg.h"

#include "tests/bgpd/test_bgp_instance_cfg_rules.h"

#define NO_PROCESS "% No BGP process is configured\n"
#define SPECIFY	   "% Please specify ASN and VRF\n"
#define CANT_FIND  "% Can't find BGP instance\n"
#define L3VNI	   "% Please unconfigure l3vni 4711\n"
#define DEPENDENT  "% Cannot delete default BGP instance. Dependent VRF instances exist\n"

static void sole_rule_case(const char *name, bool has_default, unsigned int instances,
			   enum bgp_cfg_result want, const char *text)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;

	rules_begin(name);
	rules_due("the result", bgp_sole_instance_rule(has_default, instances, &out), want);
	rules_text_due(&out, text);
	rules_end();
}

static void found_rule_case(const char *name, bool found, enum bgp_cfg_result want,
			    const char *text)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;

	rules_begin(name);
	rules_due("the result", bgp_instance_found_rule(found, &out), want);
	rules_text_due(&out, text);
	rules_end();
}

static void l3vni_rule_case(const char *name, vni_t l3vni, enum bgp_cfg_result want,
			    const char *text)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;

	rules_begin(name);
	rules_due("the result", bgp_instance_l3vni_rule(l3vni, &out), want);
	rules_text_due(&out, text);
	rules_end();
}

/* Every combination of the three facts: any one of them holds. */
static void dependent_rule_cases(void)
{
	static const char *const says[] = { "no", "a" };
	char name[160];
	int facts;

	for (facts = 0; facts < 8; facts++) {
		struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
		bool vpn_leak = facts & 1;
		bool evpn_advertise = facts & 2;
		bool l3vni = facts & 4;

		snprintfrr(name, sizeof(name),
			   "dependent VRF rule: %s VPN leak, %s EVPN advertisement, %s L3VNI",
			   says[vpn_leak], says[evpn_advertise], says[l3vni]);
		rules_begin(name);
		rules_due("the result",
			  bgp_instance_dependent_vrf_rule(vpn_leak, evpn_advertise, l3vni, &out),
			  facts ? BGP_CFG_REFUSED : BGP_CFG_OK);
		rules_text_due(&out, facts ? DEPENDENT : NULL);
		rules_end();
	}
}

/* A process of a case: the structure, its list and its instances. */
#define INSTANCES 3
static struct bgp_master process, process_before;
/* static: the structures are large */
static struct bgp instances[INSTANCES], instances_before[INSTANCES];
static struct rules_list_shape list_before;

enum which_check { SOLE_SET, SOLE_UNSET, UNSET };

/*
 * A check on a process with `count` instances, the first of them a
 * default instance when has_default says so. given: the check gets the
 * first instance, else none. l3vni: the L3VNI of the first instance.
 */
static void check_case(const char *name, enum which_check which, unsigned int count,
		       bool has_default, bool given, vni_t l3vni, enum bgp_cfg_result want,
		       const char *text)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	struct bgp_master *kept = bm;
	const struct bgp *bgp = given ? &instances[0] : NULL;
	enum bgp_cfg_result ret = BGP_CFG_OK;
	unsigned int i;

	rules_begin(name);
	memset(&process, 0, sizeof(process));
	memset(instances, 0, sizeof(instances));
	process.bgp = list_new();
	for (i = 0; i < count && i < INSTANCES; i++) {
		instances[i].inst_type = i == 0 && has_default ? BGP_INSTANCE_TYPE_DEFAULT
							       : BGP_INSTANCE_TYPE_VRF;
		listnode_add(process.bgp, &instances[i]);
	}
	instances[0].l3vni = l3vni;
	memcpy(&process_before, &process, sizeof(process));
	memcpy(instances_before, instances, sizeof(instances));
	rules_list_shape_of(process.bgp, &list_before);
	bm = &process;

	switch (which) {
	case SOLE_SET:
		ret = bgp_global_sole_instance_set_check(bgp, &out);
		break;
	case SOLE_UNSET:
		ret = bgp_global_sole_instance_unset_check(bgp, &out);
		break;
	case UNSET:
		ret = bgp_global_instance_unset_check(bgp, &out);
		break;
	}

	rules_due("the result", ret, want);
	rules_text_due(&out, text);
	/* the pointer the case redirected, before it is put back */
	rules_due("the process pointer being another", bm != &process, false);
	bm = kept;
	rules_due("the process being changed",
		  memcmp(&process, &process_before, sizeof(process)) != 0, false);
	rules_due("an instance being changed",
		  memcmp(instances, instances_before, sizeof(instances)) != 0, false);
	rules_due("the process having another list", process.bgp != process_before.bgp, false);
	/* the list is read only where the process still has the one it had */
	if (process.bgp == process_before.bgp &&
	    rules_list_due("the list of the instances", process_before.bgp, &list_before)) {
		rules_end();
		list_delete(&process.bgp);
		return;
	}
	rules_end();
}

void instance_cfg_rules_cases_lifecycle(void)
{
	sole_rule_case("sole instance rule: no default instance, no instance", false, 0,
		       BGP_CFG_REFUSED, NO_PROCESS);
	sole_rule_case("sole instance rule: no default instance, three instances", false, 3,
		       BGP_CFG_REFUSED, NO_PROCESS);
	sole_rule_case("sole instance rule: a default instance alone", true, 1, BGP_CFG_OK, NULL);
	sole_rule_case("sole instance rule: a default instance and one more", true, 2,
		       BGP_CFG_REFUSED, SPECIFY);
	sole_rule_case("sole instance rule: a default instance and four more", true, 5,
		       BGP_CFG_REFUSED, SPECIFY);

	found_rule_case("instance found rule: found", true, BGP_CFG_OK, NULL);
	found_rule_case("instance found rule: not found", false, BGP_CFG_REFUSED, CANT_FIND);

	l3vni_rule_case("instance L3VNI rule: none", 0, BGP_CFG_OK, NULL);
	l3vni_rule_case("instance L3VNI rule: 1", 1, BGP_CFG_REFUSED,
			"% Please unconfigure l3vni 1\n");
	l3vni_rule_case("instance L3VNI rule: 4711", 4711, BGP_CFG_REFUSED, L3VNI);
	l3vni_rule_case("instance L3VNI rule: 16777215", 16777215, BGP_CFG_REFUSED,
			"% Please unconfigure l3vni 16777215\n");

	dependent_rule_cases();

	check_case("sole instance set check: no instance", SOLE_SET, 0, false, false, 0,
		   BGP_CFG_REFUSED, NO_PROCESS);
	check_case("sole instance set check: two instances of VRFs, no default instance", SOLE_SET,
		   2, false, false, 0, BGP_CFG_REFUSED, NO_PROCESS);
	check_case("sole instance set check: a default instance alone", SOLE_SET, 1, true, true, 0,
		   BGP_CFG_OK, NULL);
	check_case("sole instance set check: a default instance alone with an L3VNI", SOLE_SET, 1,
		   true, true, 4711, BGP_CFG_OK, NULL);
	check_case("sole instance set check: a default instance and one more", SOLE_SET, 2, true,
		   true, 0, BGP_CFG_REFUSED, SPECIFY);
	check_case("sole instance set check: a default instance and two more", SOLE_SET, 3, true,
		   true, 0, BGP_CFG_REFUSED, SPECIFY);

	check_case("sole instance removal check: no instance", SOLE_UNSET, 0, false, false, 0,
		   BGP_CFG_REFUSED, NO_PROCESS);
	check_case("sole instance removal check: an instance of a VRF, no default instance",
		   SOLE_UNSET, 1, false, false, 0, BGP_CFG_REFUSED, NO_PROCESS);
	check_case("sole instance removal check: a default instance alone", SOLE_UNSET, 1, true,
		   true, 0, BGP_CFG_OK, NULL);
	check_case("sole instance removal check: a default instance alone with an L3VNI",
		   SOLE_UNSET, 1, true, true, 4711, BGP_CFG_REFUSED, L3VNI);
	check_case("sole instance removal check: a default instance and one more", SOLE_UNSET, 2,
		   true, true, 0, BGP_CFG_REFUSED, SPECIFY);
	/* the number of instances is asked before the L3VNI */
	check_case("sole instance removal check: a default instance with an L3VNI and one more",
		   SOLE_UNSET, 2, true, true, 4711, BGP_CFG_REFUSED, SPECIFY);

	check_case("instance removal check: no such instance", UNSET, 2, true, false, 0,
		   BGP_CFG_REFUSED, CANT_FIND);
	check_case("instance removal check: a default instance", UNSET, 2, true, true, 0,
		   BGP_CFG_OK, NULL);
	check_case("instance removal check: a default instance with an L3VNI", UNSET, 2, true,
		   true, 4711, BGP_CFG_REFUSED, L3VNI);
	check_case("instance removal check: the instance of a VRF", UNSET, 2, false, true, 0,
		   BGP_CFG_OK, NULL);
	check_case("instance removal check: the instance of a VRF with an L3VNI", UNSET, 2, false,
		   true, 4711, BGP_CFG_REFUSED, L3VNI);
}
