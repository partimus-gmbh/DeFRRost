// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The rules of the end of an instance (bgp_global_cfg.h) over their
 * facts, and its check on a process of the case's own, which is nothing
 * but zeroed structures with the fields of the case set by hand: what each
 * says, its text, and that the check leaves the process, its list and
 * every instance as they were.
 */

#include <zebra.h>

#include "linklist.h"
#include "printfrr.h"
#include "vxlan.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_cfg.h"
#include "bgpd/bgp_global_cfg.h"

#include "tests/bgpd/test_bgp_instance_cfg_rules.h"

#define CANT_FIND  "% Can't find BGP instance\n"
#define L3VNI	   "% Please unconfigure l3vni 4711\n"
#define DEPENDENT  "% Cannot delete default BGP instance. Dependent VRF instances exist\n"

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

/*
 * The check of the removal on a process with `count` instances, the first
 * of them a default instance when has_default says so. given: the check
 * gets the first instance, else none. l3vni: the L3VNI of the first
 * instance.
 */
static void check_case(const char *name, unsigned int count, bool has_default, bool given,
		       vni_t l3vni, enum bgp_cfg_result want, const char *text)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	struct bgp_master *kept = bm;
	const struct bgp *bgp = given ? &instances[0] : NULL;
	enum bgp_cfg_result ret;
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

	ret = bgp_global_instance_unset_check(bgp, &out);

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
	found_rule_case("instance found rule: found", true, BGP_CFG_OK, NULL);
	found_rule_case("instance found rule: not found", false, BGP_CFG_REFUSED, CANT_FIND);

	l3vni_rule_case("instance L3VNI rule: none", 0, BGP_CFG_OK, NULL);
	l3vni_rule_case("instance L3VNI rule: 1", 1, BGP_CFG_REFUSED,
			"% Please unconfigure l3vni 1\n");
	l3vni_rule_case("instance L3VNI rule: 4711", 4711, BGP_CFG_REFUSED, L3VNI);
	l3vni_rule_case("instance L3VNI rule: 16777215", 16777215, BGP_CFG_REFUSED,
			"% Please unconfigure l3vni 16777215\n");

	dependent_rule_cases();

	check_case("instance removal check: no such instance", 2, true, false, 0, BGP_CFG_REFUSED,
		   CANT_FIND);
	check_case("instance removal check: a default instance", 2, true, true, 0, BGP_CFG_OK,
		   NULL);
	check_case("instance removal check: a default instance with an L3VNI", 2, true, true, 4711,
		   BGP_CFG_REFUSED, L3VNI);
	check_case("instance removal check: the instance of a VRF", 2, false, true, 0, BGP_CFG_OK,
		   NULL);
	check_case("instance removal check: the instance of a VRF with an L3VNI", 2, false, true,
		   4711, BGP_CFG_REFUSED, L3VNI);
}
