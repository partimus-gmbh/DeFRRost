// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The rules and classic adapters of graceful shutdown of an instance (see
 * test_bgp_instance_cfg_rules.c and its header) against graceful shutdown
 * of the process.
 *
 * The cases compare every text of an output in order. The adapters read
 * the process and its list of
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

#include "tests/bgpd/test_bgp_instance_cfg_rules.h"

#define INSTANCES_MAX 3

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

#define PER_VRF                                                                                   \
	"%Failed: per-vrf graceful-shutdown config not permitted with global graceful-shutdown\n"
#define GLOBALLY                                                                                  \
	"%Failed: bgp graceful-shutdown configured globally. Delete per-vrf not permitted\n"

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

void instance_cfg_rules_cases_graceful(void)
{
	shutdown_instance_cases();
}
