// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The rules of frr-filter that read the tree only, see filter_rules.h.
 * They walk the nodes of a list, never an XPath made of its keys: a name
 * may hold any character. mgmtd and every process with the lists run them on
 * those a commit changes (filter_validate_candidate() of lib/filter_nb.c).
 */

#include <zebra.h>

#include "memory.h"
#include "prefix.h"
#include "printfrr.h"
/* before filter.h, whose prototypes name struct lyd_node */
#include "yang.h"

#include "filter.h"
#include "filter_rules.h"

DEFINE_MTYPE_STATIC(LIB, FILTER_RULES, "Filter rule check");

/*
 * The values of an access-list entry: its action and every leaf below it
 * but its sequence, each by its schema node, sorted by it. A leaf with a
 * default (an exact-match) is there with that value, so an explicit
 * default is the same as none. The schema has at most four value leaves
 * in a case; an entry with more than fit is no duplicate of any.
 */
#define ACL_VALUES_MAX 16

struct acl_values {
	const struct lyd_node *entry;
	uint32_t sequence;
	size_t pos;
	const char *action;
	size_t count;
	bool overflow;
	struct {
		const struct lysc_node *snode;
		const char *value;
	} v[ACL_VALUES_MAX];
};

/* Add the leaf node to the values of av, sorted by its schema node. */
static void acl_values_add(struct acl_values *av, const struct lyd_node *node)
{
	size_t i;

	if (av->count == ACL_VALUES_MAX) {
		av->overflow = true;
		return;
	}
	for (i = av->count; i > 0 && av->v[i - 1].snode > node->schema; i--)
		av->v[i] = av->v[i - 1];
	av->v[i].snode = node->schema;
	av->v[i].value = lyd_get_value(node);
	av->count++;
}

static void acl_values_get(const struct lyd_node *entry, size_t pos, struct acl_values *av)
{
	struct lyd_node *node;

	memset(av, 0, sizeof(*av));
	av->entry = entry;
	av->pos = pos;
	av->action = "";
	LYD_TREE_DFS_BEGIN ((struct lyd_node *)entry, node) {
		if (node != entry && (node->schema->nodetype & LYD_NODE_TERM)) {
			if (lyd_parent(node) == entry && !strcmp(node->schema->name, "sequence"))
				av->sequence = yang_dnode_get_uint32(node, NULL);
			else if (lyd_parent(node) == entry && !strcmp(node->schema->name, "action"))
				av->action = lyd_get_value(node);
			else
				acl_values_add(av, node);
		}
		LYD_TREE_DFS_END(entry, node);
	}
}

/* The order of two entries by their values, 0 when they are the same. */
static int acl_values_cmp(const struct acl_values *a, const struct acl_values *b)
{
	int ret;

	ret = strcmp(a->action, b->action);
	if (ret)
		return ret;
	if (a->count != b->count)
		return a->count < b->count ? -1 : 1;
	for (size_t i = 0; i < a->count; i++) {
		if (a->v[i].snode != b->v[i].snode)
			return a->v[i].snode < b->v[i].snode ? -1 : 1;
		ret = strcmp(a->v[i].value, b->v[i].value);
		if (ret)
			return ret;
	}
	return 0;
}

static int acl_values_pos_qsort(const void *a, const void *b)
{
	const struct acl_values *va = a, *vb = b;

	return va->pos < vb->pos ? -1 : va->pos > vb->pos;
}

static bool acl_values_same(const struct acl_values *a, const struct acl_values *b)
{
	return !a->overflow && !b->overflow && acl_values_cmp(a, b) == 0;
}

bool filter_rules_plist_lengths_ok(const struct lyd_node *entry, char *errmsg, size_t errmsg_len)
{
	const char *xpath_prefix, *xpath_le, *xpath_ge;
	struct prefix p;
	uint8_t le, ge;
	bool ok = true;

	if (yang_dnode_get_enum(entry, "../type") == YPLT_IPV4) {
		xpath_prefix = "ipv4-prefix";
		xpath_le = "ipv4-prefix-length-lesser-or-equal";
		xpath_ge = "ipv4-prefix-length-greater-or-equal";
	} else {
		xpath_prefix = "ipv6-prefix";
		xpath_le = "ipv6-prefix-length-lesser-or-equal";
		xpath_ge = "ipv6-prefix-length-greater-or-equal";
	}
	if (!yang_dnode_exists(entry, xpath_prefix))
		return true;
	yang_dnode_get_prefix(&p, entry, "%s", xpath_prefix);

	/* prefix length <= le */
	if (yang_dnode_exists(entry, xpath_le)) {
		le = yang_dnode_get_uint8(entry, "%s", xpath_le);
		if (p.prefixlen > le)
			ok = false;
	}

	/* prefix length <= ge */
	if (ok && yang_dnode_exists(entry, xpath_ge)) {
		ge = yang_dnode_get_uint8(entry, "%s", xpath_ge);
		if (p.prefixlen > ge)
			ok = false;
	}

	/* ge <= le */
	if (ok && yang_dnode_exists(entry, xpath_le) && yang_dnode_exists(entry, xpath_ge)) {
		le = yang_dnode_get_uint8(entry, "%s", xpath_le);
		ge = yang_dnode_get_uint8(entry, "%s", xpath_ge);
		if (ge > le)
			ok = false;
	}

	if (!ok)
		snprintfrr(errmsg, errmsg_len,
			   "Invalid prefix range for %pFX: Make sure that mask length <= ge <= le",
			   &p);
	return ok;
}

/* What a check of lists reports to. */
struct filter_rules_walk {
	filter_rules_report_fn report;
	void *arg;
	unsigned int findings;
};

static void filter_rules_finding(struct filter_rules_walk *walk, const struct lyd_node *entry,
				 const char *finding)
{
	walk->findings++;
	if (walk->report)
		walk->report(entry, finding, walk->arg);
}

static int acl_values_qsort(const void *a, const void *b)
{
	const struct acl_values *va = a, *vb = b;
	int ret = acl_values_cmp(va, vb);

	if (ret)
		return ret;
	return va->sequence < vb->sequence ? -1 : va->sequence > vb->sequence;
}

/*
 * The duplicates of an access-list: its entries sorted by their values,
 * each entry that has the values of one before it in that order is a
 * finding, with the sequence of the first of them, in the order of the
 * list.
 */
static void filter_rules_acl(const struct lyd_node *list, struct filter_rules_walk *walk)
{
	const struct lyd_node *child;
	struct acl_values *values;
	uint32_t *dup_of;
	size_t count = 0, i, first;
	char finding[128];

	LY_LIST_FOR (lyd_child(list), child)
		if (!strcmp(child->schema->name, "entry"))
			count++;
	if (count < 2)
		return;
	values = XCALLOC(MTYPE_FILTER_RULES, count * sizeof(*values));
	dup_of = XCALLOC(MTYPE_FILTER_RULES, count * sizeof(*dup_of));
	count = 0;
	LY_LIST_FOR (lyd_child(list), child)
		if (!strcmp(child->schema->name, "entry")) {
			acl_values_get(child, count, &values[count]);
			count++;
		}
	qsort(values, count, sizeof(*values), acl_values_qsort);
	for (first = 0, i = 1; i < count; i++) {
		if (!acl_values_same(&values[first], &values[i])) {
			first = i;
			continue;
		}
		/* a sequence is at least 1, 0 is no duplicate */
		dup_of[values[i].pos] = values[first].sequence;
	}
	/* back in the order of the list */
	qsort(values, count, sizeof(*values), acl_values_pos_qsort);
	for (i = 0; i < count; i++) {
		if (!dup_of[i])
			continue;
		snprintfrr(finding, sizeof(finding),
			   "duplicated access list value: the entry of sequence %u", dup_of[i]);
		filter_rules_finding(walk, values[i].entry, finding);
	}
	XFREE(MTYPE_FILTER_RULES, dup_of);
	XFREE(MTYPE_FILTER_RULES, values);
}

/* The prefix of a prefix-list entry is of the family of its list. */
static bool plist_family_ok(const struct lyd_node *entry, char *errmsg, size_t errmsg_len)
{
	const char *type = yang_dnode_get_string(entry, "../type");
	const char *other = strcmp(type, "ipv4") ? "ipv4-prefix" : "ipv6-prefix";

	if (!yang_dnode_exists(entry, other))
		return true;
	snprintfrr(errmsg, errmsg_len, "the %s prefix-list has an %s", type, other);
	return false;
}

static void filter_rules_plist(const struct lyd_node *list, struct filter_rules_walk *walk)
{
	const struct lyd_node *child;
	char finding[256];

	LY_LIST_FOR (lyd_child(list), child)
		if (!strcmp(child->schema->name, "entry") &&
		    (!plist_family_ok(child, finding, sizeof(finding)) ||
		     !filter_rules_plist_lengths_ok(child, finding, sizeof(finding))))
			filter_rules_finding(walk, child, finding);
}

unsigned int filter_rules_check_list(const struct lyd_node *list, filter_rules_report_fn report,
				     void *arg)
{
	struct filter_rules_walk walk = {
		.report = report,
		.arg = arg,
	};

	if (!strcmp(list->schema->name, "access-list"))
		filter_rules_acl(list, &walk);
	else if (!strcmp(list->schema->name, "prefix-list"))
		filter_rules_plist(list, &walk);
	return walk.findings;
}

static int filter_rules_list(const struct lyd_node *list, void *arg)
{
	struct filter_rules_walk *walk = arg;

	walk->findings += filter_rules_check_list(list, walk->report, walk->arg);
	return YANG_ITER_CONTINUE;
}

unsigned int filter_rules_check(const struct lyd_node *root, filter_rules_report_fn report,
				void *arg)
{
	struct filter_rules_walk walk = {
		.report = report,
		.arg = arg,
	};

	yang_dnode_iterate(filter_rules_list, &walk, root, "/frr-filter:lib/access-list");
	yang_dnode_iterate(filter_rules_list, &walk, root, "/frr-filter:lib/prefix-list");
	return walk.findings;
}
