// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The rules and classic adapters of graceful restart and graceful shutdown
 * (see test_bgp_instance_cfg_rules.c and its header): the mode of graceful
 * restart of the process against the modes of the instances, and graceful
 * shutdown of the process and of an instance against each other.
 *
 * A rule here can add more than one text, so the cases compare every text
 * of an output in order. The adapters read the process and its list of
 * instances: the cases give them a process of their own, which is nothing
 * but a zeroed structure with a list of zeroed instances, and compare
 * afterwards: the pointer to the process, the process, the list, every
 * instance and the bytes of the names the instances point at. A case is
 * printed before its list is deleted, and a list that the check changed is
 * not deleted.
 */

#include <zebra.h>

#include "linklist.h"
#include "printfrr.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_instance_cfg.h"
#include "bgpd/bgp_global_cfg.h"

#include "tests/bgpd/test_bgp_instance_cfg_rules.h"

#define INSTANCES_MAX 3

#define FOUND_DEFAULT_1 "% graceful-restart configuration found in VRF default, mode 1\n"
#define FOUND_RED_2	"% graceful-restart configuration found in VRF RED, mode 2\n"
#define FOUND_BLUE_3	"% graceful-restart configuration found in VIEW BLUE, mode 3\n"
#define GR_FAILED "%Failed: global graceful-restart not permitted with per-vrf configuration\n"

/* Every text of out in order is want, "" for none. out ends. */
static void texts_due(struct bgp_cfg_out *out, const char *want)
{
	const struct bgp_cfg_out_chunk *chunk;
	char texts[1024] = "";

	for (chunk = out->first; chunk; chunk = chunk->next)
		rules_due("the texts not fitting the case",
			  strlcat(texts, chunk->text, sizeof(texts)) >= sizeof(texts), false);
	rules_due("the texts being others", strcmp(texts, want) != 0, false);
	bgp_cfg_out_fini(out);
}

/* The instances of a case: their names and modes, in the order of the list. */
struct fixture {
	size_t count;
	struct bgp_gr_instance_mode instance[INSTANCES_MAX];
};

static const struct fixture none = { 0 };
static const struct fixture helpers = { 3,
					{ { "VRF default", GLOBAL_HELPER },
					  { "VRF RED", GLOBAL_HELPER },
					  { "VIEW BLUE", GLOBAL_HELPER } } };
static const struct fixture first = { 3,
				      { { "VRF default", GLOBAL_GR },
					{ "VRF RED", GLOBAL_HELPER },
					{ "VIEW BLUE", GLOBAL_HELPER } } };
static const struct fixture second = { 3,
				       { { "VRF default", GLOBAL_HELPER },
					 { "VRF RED", GLOBAL_DISABLE },
					 { "VIEW BLUE", GLOBAL_HELPER } } };
static const struct fixture all = { 3,
				    { { "VRF default", GLOBAL_GR },
				      { "VRF RED", GLOBAL_DISABLE },
				      { "VIEW BLUE", GLOBAL_INVALID } } };

static const struct {
	const char *name;
	bool in_place;
	bool process_has_mode;
	const struct fixture *instances;
	enum bgp_cfg_result want;
	const char *texts;
} mode_cases[] = {
	{ "no instance", false, false, &none, BGP_CFG_OK, "" },
	{ "every instance is a helper", false, false, &helpers, BGP_CFG_OK, "" },
	{ "the first instance restarts", false, false, &first, BGP_CFG_WARNED,
	  FOUND_DEFAULT_1 GR_FAILED },
	{ "the second instance has it disabled", false, false, &second, BGP_CFG_WARNED,
	  FOUND_RED_2 GR_FAILED },
	{ "every instance has a mode", false, false, &all, BGP_CFG_WARNED,
	  FOUND_DEFAULT_1 FOUND_RED_2 FOUND_BLUE_3 GR_FAILED },
	/* an early accept shadows the modes of the instances */
	{ "the flag is in place, every instance has a mode", true, false, &all, BGP_CFG_OK, "" },
	{ "the process has a mode, every instance has a mode", false, true, &all, BGP_CFG_OK, "" },
	{ "the flag is in place and the process has a mode", true, true, &all, BGP_CFG_OK, "" },
};

/* The rule of the mode of the process, on facts alone. */
static void mode_rule_cases(void)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	char name[128];
	size_t i;

	for (i = 0; i < array_size(mode_cases); i++) {
		snprintfrr(name, sizeof(name), "mode of the process rule: %s", mode_cases[i].name);
		rules_begin(name);
		rules_due("the result",
			  bgp_gr_global_mode_rule(mode_cases[i].in_place,
						  mode_cases[i].process_has_mode,
						  mode_cases[i].instances->count
							  ? mode_cases[i].instances->instance
							  : NULL,
						  mode_cases[i].instances->count, &out),
			  mode_cases[i].want);
		texts_due(&out, mode_cases[i].texts);
		rules_end();
	}
}

/*
 * A process of a case: the structure, its list, its instances and the
 * names that the instances point at.
 */
static struct bgp_master process, process_before;
/* static: the structures are large */
static struct bgp instances[INSTANCES_MAX], instances_before[INSTANCES_MAX];
static char names[INSTANCES_MAX][32], names_before[INSTANCES_MAX][32];
/* the list of the process as the case made it, and what it looked like */
static struct list *list;
static struct rules_list_shape list_before;
static struct bgp_master *bm_before;

/*
 * Give the adapters a process with flags and count zeroed instances, which
 * the case then fills. process_ready() takes what the adapter may not
 * change and points bm at the process.
 */
static void process_begin(size_t count, uint32_t flags)
{
	size_t i;

	bm_before = bm;
	memset(&process, 0, sizeof(process));
	memset(instances, 0, sizeof(instances));
	memset(names, 0, sizeof(names));
	process.flags = flags;
	process.bgp = list_new();
	for (i = 0; i < count; i++)
		listnode_add(process.bgp, &instances[i]);
}

static void process_ready(void)
{
	memcpy(&process_before, &process, sizeof(process));
	memcpy(instances_before, instances, sizeof(instances));
	memcpy(names_before, names, sizeof(names));
	list = process.bgp;
	rules_list_shape_of(list, &list_before);
	bm = &process;
}

/*
 * The adapter changed nothing: the pointer to the process, which is
 * compared with what process_ready() set it to BEFORE it is put back, the
 * process, every instance, the bytes of the names the instances point at
 * (the copy of an instance compares the pointer only) and the list. The
 * list is read through the pointer taken before the check, and not at all
 * when the process has another one. True: the list is the one the case
 * made and nothing of it changed. Only then process_free() deletes it,
 * behind the line of the case: nothing is deleted through a list that
 * changed.
 */
static bool process_compared(void)
{
	rules_due("the pointer to the process being changed", bm != &process, false);
	bm = bm_before;
	rules_due("the process being changed",
		  memcmp(&process, &process_before, sizeof(process)) != 0, false);
	rules_due("an instance being changed",
		  memcmp(instances, instances_before, sizeof(instances)) != 0, false);
	rules_due("the name of an instance being changed",
		  memcmp(names, names_before, sizeof(names)) != 0, false);
	rules_due("the process having another list", process.bgp != list, false);
	return process.bgp == list &&
	       rules_list_due("the list of the instances", list, &list_before);
}

static void process_free(bool list_kept)
{
	if (list_kept)
		list_delete(&list);
}

/*
 * The two adapters of the mode on a process: the flags it has, and the
 * instances of the fixture.
 */
static void mode_check_case(const char *name, bool disabled, uint32_t flags,
			    const struct fixture *fixture, enum bgp_cfg_result want,
			    const char *texts)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	enum bgp_cfg_result ret;
	bool list_kept;
	size_t i;

	rules_begin(name);
	process_begin(fixture->count, flags);
	for (i = 0; i < fixture->count; i++) {
		strlcpy(names[i], fixture->instance[i].name, sizeof(names[i]));
		instances[i].name_pretty = names[i];
		instances[i].global_gr_present_state = fixture->instance[i].mode;
	}
	process_ready();
	if (disabled)
		ret = bgp_global_gr_disabled_set_check(&out);
	else
		ret = bgp_global_gr_restarter_set_check(&out);
	list_kept = process_compared();
	rules_due("the result", ret, want);
	texts_due(&out, texts);
	rules_end();
	process_free(list_kept);
}

static void mode_check_cases(void)
{
	static const struct {
		const char *name;
		uint32_t flags;
		const struct fixture *fixture;
		/* [the command sets the mode that disables] */
		enum bgp_cfg_result want[2];
		const char *texts[2];
	} cases[] = {
		{ "the process has no mode, no instance",
		  0,
		  &none,
		  { BGP_CFG_OK, BGP_CFG_OK },
		  { "", "" } },
		{ "the process has no mode, every instance is a helper",
		  0,
		  &helpers,
		  { BGP_CFG_OK, BGP_CFG_OK },
		  { "", "" } },
		{ "the process has no mode, the first instance restarts",
		  0,
		  &first,
		  { BGP_CFG_WARNED, BGP_CFG_WARNED },
		  { FOUND_DEFAULT_1 GR_FAILED, FOUND_DEFAULT_1 GR_FAILED } },
		{ "the process has no mode, every instance has a mode",
		  0,
		  &all,
		  { BGP_CFG_WARNED, BGP_CFG_WARNED },
		  { FOUND_DEFAULT_1 FOUND_RED_2 FOUND_BLUE_3 GR_FAILED,
		    FOUND_DEFAULT_1 FOUND_RED_2 FOUND_BLUE_3 GR_FAILED } },
		/* a flag of the process that the check has no business with */
		{ "the process has no mode but another flag, the second instance has it disabled",
		  BM_FLAG_GRACEFUL_SHUTDOWN,
		  &second,
		  { BGP_CFG_WARNED, BGP_CFG_WARNED },
		  { FOUND_RED_2 GR_FAILED, FOUND_RED_2 GR_FAILED } },
		{ "the process restarts, every instance has a mode",
		  BM_FLAG_GR_RESTARTER,
		  &all,
		  { BGP_CFG_OK, BGP_CFG_OK },
		  { "", "" } },
		{ "the process has it disabled, every instance has a mode",
		  BM_FLAG_GR_DISABLED,
		  &all,
		  { BGP_CFG_OK, BGP_CFG_OK },
		  { "", "" } },
	};
	char name[160];
	size_t i;
	int disabled;

	for (disabled = 0; disabled < 2; disabled++)
		for (i = 0; i < array_size(cases); i++) {
			snprintfrr(name, sizeof(name), "%s check: %s",
				   disabled ? "disabled mode of the process"
					    : "restarting mode of the process",
				   cases[i].name);
			mode_check_case(name, disabled, cases[i].flags, cases[i].fixture,
					cases[i].want[disabled], cases[i].texts[disabled]);
		}
}

#define PER_VRF                                                                                   \
	"%Failed: per-vrf graceful-shutdown config not permitted with global graceful-shutdown\n"
#define GLOBALLY                                                                                  \
	"%Failed: bgp graceful-shutdown configured globally. Delete per-vrf not permitted\n"

#define SHUT_DEFAULT "% graceful-shutdown configuration found in vrf default\n"
#define SHUT_RED     "% graceful-shutdown configuration found in vrf RED\n"
#define SHUT_BLUE    "% graceful-shutdown configuration found in vrf BLUE\n"
#define SHUT_FAILED  "%Failed: global graceful-shutdown not permitted\n"

/*
 * Graceful shutdown of an instance: the two rules on the one fact, and the
 * two adapters on a process that has it or not, next to another flag and
 * to an instance that has it, which the question does not ask for.
 */
static void shutdown_instance_cases(void)
{
	static const struct {
		const char *says;
		enum bgp_cfg_result (*rule)(bool has, struct bgp_cfg_out *out);
		enum bgp_cfg_result (*check)(struct bgp_cfg_out *out);
		const char *text;
	} forms[] = {
		{ "graceful shutdown of an instance", bgp_graceful_shutdown_instance_set_rule,
		  bgp_instance_graceful_shutdown_set_check, PER_VRF },
		{ "graceful shutdown removal of an instance",
		  bgp_graceful_shutdown_instance_unset_rule,
		  bgp_instance_graceful_shutdown_unset_check, GLOBALLY },
	};
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	enum bgp_cfg_result ret;
	bool list_kept;
	char name[128];
	size_t f;
	int has;

	for (f = 0; f < array_size(forms); f++)
		for (has = 0; has < 2; has++) {
			snprintfrr(name, sizeof(name), "%s rule: %s", forms[f].says,
				   has ? "the process has it" : "the process has it not");
			rules_begin(name);
			rules_due("the result", forms[f].rule(has, &out),
				  has ? BGP_CFG_REFUSED : BGP_CFG_OK);
			texts_due(&out, has ? forms[f].text : "");
			rules_end();

			snprintfrr(name, sizeof(name), "%s check: %s", forms[f].says,
				   has ? "the process has it" : "the process has it not");
			rules_begin(name);
			process_begin(1, BM_FLAG_GR_RESTARTER |
						 (has ? BM_FLAG_GRACEFUL_SHUTDOWN : 0));
			SET_FLAG(instances[0].flags, BGP_FLAG_GRACEFUL_SHUTDOWN);
			process_ready();
			ret = forms[f].check(&out);
			list_kept = process_compared();
			rules_due("the result", ret, has ? BGP_CFG_REFUSED : BGP_CFG_OK);
			texts_due(&out, has ? forms[f].text : "");
			rules_end();
			process_free(list_kept);
		}
}

/*
 * Graceful shutdown of the process: the rule on facts, and the adapter on
 * a process with the default instance, the instance of a VRF and a view.
 * has: which of the three have graceful shutdown of their own.
 */
static void shutdown_process_cases(void)
{
	static const struct {
		const char *says;
		bool in_place;
		size_t count;
		bool has[INSTANCES_MAX];
		enum bgp_cfg_result want;
		const char *texts;
	} rows[] = {
		{ "no instance", false, 0, { false, false, false }, BGP_CFG_OK, "" },
		{ "no instance has it", false, 3, { false, false, false }, BGP_CFG_OK, "" },
		{ "the first instance has it",
		  false,
		  3,
		  { true, false, false },
		  BGP_CFG_WARNED,
		  SHUT_DEFAULT SHUT_FAILED },
		{ "the second instance has it",
		  false,
		  3,
		  { false, true, false },
		  BGP_CFG_WARNED,
		  SHUT_RED SHUT_FAILED },
		{ "every instance has it",
		  false,
		  3,
		  { true, true, true },
		  BGP_CFG_WARNED,
		  SHUT_DEFAULT SHUT_RED SHUT_BLUE SHUT_FAILED },
		/* an early accept shadows the instances */
		{ "the process has it, every instance has it",
		  true,
		  3,
		  { true, true, true },
		  BGP_CFG_OK,
		  "" },
	};
	static const char *const vrf_names[INSTANCES_MAX] = { "default", "RED", "BLUE" };
	struct bgp_graceful_shutdown_instance facts[INSTANCES_MAX];
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	enum bgp_cfg_result ret;
	bool list_kept;
	char name[128];
	size_t c, i;

	for (c = 0; c < array_size(rows); c++) {
		snprintfrr(name, sizeof(name), "graceful shutdown of the process rule: %s",
			   rows[c].says);
		rules_begin(name);
		for (i = 0; i < rows[c].count; i++) {
			facts[i].vrf_name = vrf_names[i];
			facts[i].graceful_shutdown = rows[c].has[i];
		}
		rules_due("the result",
			  bgp_graceful_shutdown_global_set_rule(rows[c].in_place,
								rows[c].count ? facts : NULL,
								rows[c].count, &out),
			  rows[c].want);
		texts_due(&out, rows[c].texts);
		rules_end();
	}

	for (c = 0; c < array_size(rows); c++) {
		snprintfrr(name, sizeof(name), "graceful shutdown of the process check: %s",
			   rows[c].says);
		rules_begin(name);
		/* a flag of the process that the check has no business with */
		process_begin(rows[c].count,
			      BM_FLAG_GR_RESTARTER |
				      (rows[c].in_place ? BM_FLAG_GRACEFUL_SHUTDOWN : 0));
		instances[0].inst_type = BGP_INSTANCE_TYPE_DEFAULT;
		instances[1].inst_type = BGP_INSTANCE_TYPE_VRF;
		instances[2].inst_type = BGP_INSTANCE_TYPE_VIEW;
		for (i = 1; i < INSTANCES_MAX; i++) {
			strlcpy(names[i], vrf_names[i], sizeof(names[i]));
			instances[i].name = names[i];
		}
		for (i = 0; i < rows[c].count; i++)
			if (rows[c].has[i])
				SET_FLAG(instances[i].flags, BGP_FLAG_GRACEFUL_SHUTDOWN);
		process_ready();
		ret = bgp_global_graceful_shutdown_set_check(&out);
		list_kept = process_compared();
		rules_due("the result", ret, rows[c].want);
		texts_due(&out, rows[c].texts);
		rules_end();
		process_free(list_kept);
	}
}

void instance_cfg_rules_cases_graceful(void)
{
	mode_rule_cases();
	mode_check_cases();
	shutdown_instance_cases();
	shutdown_process_cases();
}
