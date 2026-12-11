// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The frame of a rule test program, see test_bgp_cfg_rules.h.
 * test_bgp_instance_cfg_rules.c and test_bgp_neighbor_cfg_rules.c share
 * it. The code was the first half of test_bgp_instance_cfg_rules.c and is
 * moved unchanged: that program's output is the same.
 */

#include <zebra.h>

#include "linklist.h"
#include "printfrr.h"

#include "bgpd/bgp_cfg.h"

#include "tests/bgpd/test_bgp_cfg_rules.h"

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

int rules_failed(void)
{
	return failed;
}
