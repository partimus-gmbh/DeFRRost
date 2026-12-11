// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The rules and classic adapters of the timers and of the update delay
 * (see test_bgp_instance_cfg_rules.c and its header): the holdtime of
 * `timers bgp`, the update delay of an instance and its removal, and the
 * update delay given outside an instance.
 *
 * The adapters of the update delay read the process (`bm`) and no
 * instance. Each of their cases has a process of its own, a zeroed
 * structure with the fields of the case set by hand and three instances
 * in its list, and compares the process, the instances and the list
 * afterwards.
 */

#include <zebra.h>

#include "linklist.h"
#include "printfrr.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_instance_cfg.h"
#include "bgpd/bgp_global_cfg.h"

#include "tests/bgpd/test_bgp_instance_cfg_rules.h"

#define HOLDTIME_REFUSED "% hold time value must be either 0 or greater than 3\n"
#define NOT_WITH_GLOBAL                                                                           \
	"%Failed: per-vrf update-delay config not permitted with global update-delay\n"
#define WAIT_LONGER "%Failed: update-delay less than the establish-wait!\n"
#define GLOBAL_STAYS                                                                              \
	"%Failed: bgp update-delay configured globally. Delete per-vrf not permitted\n"
#define FOUND_DEFAULT "% update-delay configuration found in vrf default\n"
#define FOUND_RED     "% update-delay configuration found in vrf RED\n"
#define FOUND_BLUE    "% update-delay configuration found in vrf BLUE\n"
#define NOT_PERMITTED "%Failed: global update-delay config not permitted\n"

/* The most texts a case of this file is due. */
#define TEXTS_MAX 4

/* The texts of out are the n texts of want, in their order. out ends. */
static void texts_due(struct bgp_cfg_out *out, const char *const *want, int n)
{
	const struct bgp_cfg_out_chunk *chunk = out->first;
	int i;

	for (i = 0; i < n && chunk; i++) {
		rules_due("a text being another", strcmp(chunk->text, want[i]) != 0, false);
		chunk = chunk->next;
	}
	rules_due("the number of texts that are there", i, n);
	rules_due("the presence of a text too many", chunk != NULL, false);
	bgp_cfg_out_fini(out);
}

/* The rule of `timers bgp`: the holdtime alone. */
static void holdtime_rule_case(const char *says, uint32_t holdtime, enum bgp_cfg_result want,
			       const char *text)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	char name[96];

	snprintfrr(name, sizeof(name), "timers rule: %s", says);
	rules_begin(name);
	rules_due("the result", bgp_timers_set_rule(holdtime, &out), want);
	rules_text_due(&out, text);
	rules_end();
}

/* The establish wait against the update delay. */
static void wait_rule_case(const char *says, uint16_t update_delay, uint16_t establish_wait,
			   enum bgp_cfg_result want, const char *text)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	char name[96];

	snprintfrr(name, sizeof(name), "establish wait rule: %s", says);
	rules_begin(name);
	rules_due("the result", bgp_update_delay_wait_rule(update_delay, establish_wait, &out),
		  want);
	rules_text_due(&out, text);
	rules_end();
}

/* An update delay of an instance against the one of the process. */
static void set_rule_case(const char *says, uint16_t global_update_delay, uint16_t update_delay,
			  uint16_t establish_wait, enum bgp_cfg_result want, const char *text)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	char name[96];

	snprintfrr(name, sizeof(name), "update delay rule: %s", says);
	rules_begin(name);
	rules_due("the result",
		  bgp_update_delay_set_rule(global_update_delay, update_delay, establish_wait,
					    &out),
		  want);
	rules_text_due(&out, text);
	rules_end();
}

static void unset_rule_case(const char *says, uint16_t global_update_delay,
			    enum bgp_cfg_result want, const char *text)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	char name[96];

	snprintfrr(name, sizeof(name), "update delay removal rule: %s", says);
	rules_begin(name);
	rules_due("the result", bgp_update_delay_unset_rule(global_update_delay, &out), want);
	rules_text_due(&out, text);
	rules_end();
}

/* One instance against the first update delay of the process. */
static void instance_rule_case(const char *says, uint16_t global_update_delay,
			       uint16_t instance_update_delay, const char *vrf_name,
			       enum bgp_cfg_result want, const char *text)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	char name[96];

	snprintfrr(name, sizeof(name), "global update delay rule of an instance: %s", says);
	rules_begin(name);
	rules_due("the result",
		  bgp_global_update_delay_instance_rule(global_update_delay, instance_update_delay,
							vrf_name, &out),
		  want);
	rules_text_due(&out, text);
	rules_end();
}

static void global_rule_case(const char *says, bool instance_conflict, uint16_t update_delay,
			     uint16_t establish_wait, enum bgp_cfg_result want, const char *text)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	char name[96];

	snprintfrr(name, sizeof(name), "global update delay rule: %s", says);
	rules_begin(name);
	rules_due("the result",
		  bgp_global_update_delay_set_rule(instance_conflict, update_delay, establish_wait,
						   &out),
		  want);
	rules_text_due(&out, text);
	rules_end();
}

/* The three checks that read the process. */
enum which_check { SET_CHECK, UNSET_CHECK, GLOBAL_SET_CHECK };

/*
 * A check on a process with three instances in its list: the default
 * instance, the instance of VRF RED and the view BLUE, in that order.
 * process and instance are the update delay and the establish wait that
 * each has. Neither the process nor an instance nor the list changes.
 */
static void check_case(const char *says, enum which_check which, const uint16_t process[2],
		       const uint16_t instance[3][2], uint16_t update_delay,
		       uint16_t establish_wait, enum bgp_cfg_result want, const char *const *texts,
		       int n_texts)
{
	static const char *const prefix[] = { "update delay check", "update delay removal check",
					      "global update delay check" };
	static const char names_due[3][8] = { "", "RED", "BLUE" };
	/* not const: an instance points at its name, and a check could write there */
	static char names[3][8];
	static const enum bgp_instance_type types[3] = { BGP_INSTANCE_TYPE_DEFAULT,
							 BGP_INSTANCE_TYPE_VRF,
							 BGP_INSTANCE_TYPE_VIEW };
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	/* static: the structures are large */
	static struct bgp_master master, master_before;
	static struct bgp instances[3], instances_before[3];
	struct bgp_master *kept = bm;
	struct bgp_master *process_after;
	struct rules_list_shape list_before;
	struct list *list;
	enum bgp_cfg_result got = BGP_CFG_OK;
	bool list_kept;
	char name[128];
	size_t i;

	snprintfrr(name, sizeof(name), "%s: %s", prefix[which], says);
	rules_begin(name);
	memset(&master, 0, sizeof(master));
	memset(instances, 0, sizeof(instances));
	memcpy(names, names_due, sizeof(names));
	master.bgp = list_new();
	master.v_update_delay = process[0];
	master.v_establish_wait = process[1];
	for (i = 0; i < array_size(instances); i++) {
		instances[i].inst_type = types[i];
		instances[i].name = i ? names[i] : NULL;
		instances[i].v_update_delay = instance[i][0];
		instances[i].v_establish_wait = instance[i][1];
		listnode_add(master.bgp, &instances[i]);
	}
	memcpy(&master_before, &master, sizeof(master));
	memcpy(instances_before, instances, sizeof(instances));
	list = master.bgp;
	rules_list_shape_of(list, &list_before);

	bm = &master;
	switch (which) {
	case SET_CHECK:
		got = bgp_instance_update_delay_set_check(update_delay, establish_wait, &out);
		break;
	case UNSET_CHECK:
		got = bgp_instance_update_delay_unset_check(&out);
		break;
	case GLOBAL_SET_CHECK:
		got = bgp_global_update_delay_set_check(update_delay, establish_wait, &out);
		break;
	}
	/* where the check left the pointer to the process, before it is put back */
	process_after = bm;
	bm = kept;

	rules_due("the result", got, want);
	texts_due(&out, texts, n_texts);
	rules_due("the pointer to the process being another", process_after != &master, false);
	rules_due("the process being changed",
		  memcmp(&master, &master_before, sizeof(master)) != 0, false);
	rules_due("an instance being changed",
		  memcmp(instances, instances_before, sizeof(instances)) != 0, false);
	/* the copies of the instances hold the pointers to the names, not their bytes */
	rules_due("a name of an instance being changed",
		  memcmp(names, names_due, sizeof(names)) != 0, false);
	/*
	 * The list the check walks: the same object, nodes, links and
	 * members, read through the pointer from before the check, and
	 * not read at all when the process has another list.
	 */
	rules_due("the process having another list", master.bgp != list, false);
	list_kept = master.bgp == list &&
		    rules_list_due("the list of instances", list, &list_before);
	rules_end();
	if (list_kept)
		list_delete(&list);
}

static void timers_cases(void)
{
	holdtime_rule_case("a holdtime of 0", 0, BGP_CFG_OK, NULL);
	holdtime_rule_case("a holdtime of 1", 1, BGP_CFG_REFUSED, HOLDTIME_REFUSED);
	holdtime_rule_case("a holdtime of 2", 2, BGP_CFG_REFUSED, HOLDTIME_REFUSED);
	/* the text says greater than 3, and 3 is taken */
	holdtime_rule_case("a holdtime of 3", 3, BGP_CFG_OK, NULL);
	holdtime_rule_case("a holdtime of 4", 4, BGP_CFG_OK, NULL);
	holdtime_rule_case("a holdtime of 65535", 65535, BGP_CFG_OK, NULL);
}

static void update_delay_cases(void)
{
	static const uint16_t none[2] = { 0, 0 };
	static const uint16_t global[2] = { 60, 45 };
	static const uint16_t nobody[3][2] = { { 0, 0 }, { 0, 0 }, { 0, 0 } };
	static const uint16_t as_global[3][2] = { { 60, 45 }, { 60, 45 }, { 60, 45 } };
	static const uint16_t first_and_third[3][2] = { { 10, 10 }, { 0, 0 }, { 30, 5 } };
	static const uint16_t second[3][2] = { { 0, 0 }, { 20, 5 }, { 0, 0 } };
	static const uint16_t all[3][2] = { { 10, 10 }, { 20, 5 }, { 30, 5 } };
	static const char *const not_with_global[] = { NOT_WITH_GLOBAL };
	static const char *const wait_longer[] = { WAIT_LONGER };
	static const char *const global_stays[] = { GLOBAL_STAYS };
	static const char *const found_two[] = { FOUND_DEFAULT, FOUND_BLUE, NOT_PERMITTED };
	static const char *const found_second[] = { FOUND_RED, NOT_PERMITTED };
	static const char *const found_all[] = { FOUND_DEFAULT, FOUND_RED, FOUND_BLUE,
						 NOT_PERMITTED };

	wait_rule_case("the two alike", 30, 30, BGP_CFG_OK, NULL);
	wait_rule_case("a shorter wait", 30, 20, BGP_CFG_OK, NULL);
	wait_rule_case("a longer wait", 30, 31, BGP_CFG_REFUSED, WAIT_LONGER);
	wait_rule_case("both 0", 0, 0, BGP_CFG_OK, NULL);
	wait_rule_case("a wait and no update delay", 0, 1, BGP_CFG_REFUSED, WAIT_LONGER);
	wait_rule_case("both 3600", 3600, 3600, BGP_CFG_OK, NULL);

	set_rule_case("the process has none", 0, 30, 20, BGP_CFG_OK, NULL);
	set_rule_case("the process has none, a longer wait", 0, 30, 31, BGP_CFG_REFUSED,
		      WAIT_LONGER);
	set_rule_case("the process has one", 60, 30, 20, BGP_CFG_REFUSED, NOT_WITH_GLOBAL);
	/* the process is asked first */
	set_rule_case("the process has one, a longer wait", 60, 30, 31, BGP_CFG_REFUSED,
		      NOT_WITH_GLOBAL);
	set_rule_case("the process has one, an update delay of 0", 60, 0, 0, BGP_CFG_REFUSED,
		      NOT_WITH_GLOBAL);

	unset_rule_case("the process has none", 0, BGP_CFG_OK, NULL);
	unset_rule_case("the process has one", 60, BGP_CFG_REFUSED, GLOBAL_STAYS);

	instance_rule_case("neither has one", 0, 0, "RED", BGP_CFG_OK, NULL);
	instance_rule_case("the instance has one", 0, 10, "RED", BGP_CFG_WARNED, FOUND_RED);
	instance_rule_case("the default instance has one", 0, 10, "default", BGP_CFG_WARNED,
			   FOUND_DEFAULT);
	instance_rule_case("both have one", 60, 10, "RED", BGP_CFG_OK, NULL);
	instance_rule_case("the process has one", 60, 0, "RED", BGP_CFG_OK, NULL);

	global_rule_case("no instance has one", false, 30, 20, BGP_CFG_OK, NULL);
	global_rule_case("no instance has one, a longer wait", false, 30, 31, BGP_CFG_REFUSED,
			 WAIT_LONGER);
	global_rule_case("an instance has one", true, 30, 20, BGP_CFG_WARNED, NOT_PERMITTED);
	/* the instances are asked first */
	global_rule_case("an instance has one, a longer wait", true, 30, 31, BGP_CFG_WARNED,
			 NOT_PERMITTED);

	check_case("the process has none", SET_CHECK, none, all, 30, 20, BGP_CFG_OK, NULL, 0);
	check_case("the process has none, a longer wait", SET_CHECK, none, all, 30, 31,
		   BGP_CFG_REFUSED, wait_longer, 1);
	check_case("the process has one", SET_CHECK, global, as_global, 30, 20, BGP_CFG_REFUSED,
		   not_with_global, 1);
	check_case("the process has one, a longer wait", SET_CHECK, global, as_global, 30, 31,
		   BGP_CFG_REFUSED, not_with_global, 1);

	check_case("the process has none", UNSET_CHECK, none, all, 0, 0, BGP_CFG_OK, NULL, 0);
	check_case("the process has one", UNSET_CHECK, global, as_global, 0, 0, BGP_CFG_REFUSED,
		   global_stays, 1);

	check_case("no instance has one", GLOBAL_SET_CHECK, none, nobody, 30, 20, BGP_CFG_OK, NULL,
		   0);
	check_case("no instance has one, a longer wait", GLOBAL_SET_CHECK, none, nobody, 30, 31,
		   BGP_CFG_REFUSED, wait_longer, 1);
	/* a line for each instance that has one, in the order of the list */
	check_case("the first and the third instance have one", GLOBAL_SET_CHECK, none,
		   first_and_third, 30, 20, BGP_CFG_WARNED, found_two, 3);
	check_case("the second instance has one", GLOBAL_SET_CHECK, none, second, 30, 20,
		   BGP_CFG_WARNED, found_second, 2);
	check_case("every instance has one, a longer wait", GLOBAL_SET_CHECK, none, all, 30, 31,
		   BGP_CFG_WARNED, found_all, 4);
	check_case("every instance has one, an update delay of 0", GLOBAL_SET_CHECK, none, all, 0,
		   0, BGP_CFG_WARNED, found_all, 4);
	/* the process has one: no instance is asked */
	check_case("the process and every instance have one", GLOBAL_SET_CHECK, global, all, 30,
		   20, BGP_CFG_OK, NULL, 0);
	check_case("the process and every instance have one, a longer wait", GLOBAL_SET_CHECK,
		   global, all, 30, 31, BGP_CFG_REFUSED, wait_longer, 1);
}

void instance_cfg_rules_cases_timers(void)
{
	timers_cases();
	update_delay_cases();
}
