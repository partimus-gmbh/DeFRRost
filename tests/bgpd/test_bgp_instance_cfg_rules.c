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

static int failed;

/* One case: its name, and what was not as due. */
static const char *case_name;
static char case_bad[2048];

void rules_begin(const char *name)
{
	case_name = name;
	case_bad[0] = '\0';
}

void rules_due(const char *what, uint64_t got, uint64_t want)
{
	char line[256];

	if (got == want)
		return;
	snprintfrr(line, sizeof(line), "  %s is %" PRIu64 " where %" PRIu64 " was due\n", what,
		   got, want);
	strlcat(case_bad, line, sizeof(case_bad));
}

void rules_end(void)
{
	if (!case_bad[0]) {
		printf("%s: OK\n", case_name);
	} else {
		printf("%s: failed\n%s", case_name, case_bad);
		failed = 1;
	}
	fflush(stdout);
}

/* The one text of out is want, or out is empty when want is NULL. out ends. */
void rules_text_due(struct bgp_cfg_out *out, const char *want)
{
	rules_due("the presence of a text", out->first != NULL, want != NULL);
	if (want && out->first) {
		rules_due("the text being another", strcmp(out->first->text, want) != 0, false);
		rules_due("the presence of a second text", out->first->next != NULL, false);
	}
	bgp_cfg_out_fini(out);
}

/*
 * A list as a check may not leave it. The copy of a structure that holds
 * the pointer to a list says nothing about the list itself.
 */
void rules_list_shape_of(const struct list *list, struct rules_list_shape *shape)
{
	struct listnode *node;

	memset(shape, 0, sizeof(*shape));
	/* every byte of the object, so that no field of it is left out */
	memcpy(&shape->list, list, sizeof(*list));
	for (node = list->head; node && shape->nodes < RULES_LIST_MAX; node = node->next) {
		shape->node[shape->nodes] = node;
		shape->prev[shape->nodes] = node->prev;
		shape->next[shape->nodes] = node->next;
		shape->data[shape->nodes] = node->data;
		shape->nodes++;
	}
	/* a node beyond the ones kept: the shape then never compares equal */
	shape->more = node != NULL;
}

/*
 * Compare list with what it was: the object first, and then the nodes it
 * had, each at the address it had. No pointer that the check left behind
 * is followed. The object and the nodes are read where they were: the
 * limit of this comparison is a check that frees the list or a node. A
 * freed object that is read here can end the program before the case is
 * printed, and one that is not read (the comparison stops at the first
 * difference) shows as a change. False: the list is another, and nothing
 * about it can be relied on.
 */
bool rules_list_due(const char *what, const struct list *list, const struct rules_list_shape *want)
{
	char line[128];
	bool changed;
	unsigned int i;

	changed = want->more || memcmp(list, &want->list, sizeof(*list)) != 0;
	for (i = 0; !changed && i < want->nodes; i++) {
		const struct listnode *node = want->node[i];

		changed = node->prev != want->prev[i] || node->next != want->next[i] ||
			  node->data != want->data[i];
	}
	snprintfrr(line, sizeof(line), "%s being changed (the list object, links or members)",
		   what);
	rules_due(line, changed, false);
	return !changed;
}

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

	return failed;
}
