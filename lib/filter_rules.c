// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The rules of frr-filter that read the tree only, see filter_rules.h.
 * The duplicate checks and the prefix length check came from
 * lib/filter_nb.c as they were (acl_is_dup() and plist_is_dup() keep
 * their declarations in lib/filter.h). mgmtd runs them on every commit
 * (lib/filter_nb.c, frr_filter_cli_info).
 */

#include <zebra.h>

#include "prefix.h"
#include "printfrr.h"
/* before filter.h, whose prototypes name struct lyd_node */
#include "yang.h"

#include "filter.h"
#include "filter_rules.h"

static int acl_dup_walk(const struct lyd_node *dnode, void *arg)
{
	struct acl_dup_args *ada = arg;
	int idx;

	/* This entry is the caller, so skip it. */
	if (ada->ada_entry_dnode && ada->ada_entry_dnode == dnode)
		return YANG_ITER_CONTINUE;

	if (strcmp(yang_dnode_get_string(dnode, "action"), ada->ada_action))
		return YANG_ITER_CONTINUE;

	/* Check if all values match. */
	for (idx = 0; idx < ADA_MAX_VALUES; idx++) {
		/* No more values. */
		if (ada->ada_xpath[idx] == NULL)
			break;

		/* Not same type, just skip it. */
		if (!yang_dnode_exists(dnode, ada->ada_xpath[idx]))
			return YANG_ITER_CONTINUE;

		/* Check if different value. */
		if (strcmp(yang_dnode_get_string(dnode, "%s", ada->ada_xpath[idx]),
			   ada->ada_value[idx]))
			return YANG_ITER_CONTINUE;
	}

	ada->ada_found = true;
	ada->ada_seq = yang_dnode_get_uint32(dnode, "sequence");

	return YANG_ITER_STOP;
}

bool acl_is_dup(const struct lyd_node *dnode, struct acl_dup_args *ada)
{
	ada->ada_found = false;

	yang_dnode_iterate(acl_dup_walk, ada, dnode,
			   "/frr-filter:lib/access-list[type='%s'][name='%s']/entry",
			   ada->ada_type, ada->ada_name);

	return ada->ada_found;
}

/* The values of a cisco-style entry, and of a zebra-style one. */
static const char *const cisco_entries[] = {
	"./host",
	"./network/address",
	"./network/mask",
	"./source-any",
	"./destination-host",
	"./destination-network/address",
	"./destination-network/mask",
	"./destination-any",
	NULL,
};

/*
 * The cisco-style values of an ipv6 entry. lib/filter_nb.c compared an
 * ipv6 entry with the ipv4 values in the ipv4 list of the same name:
 * having none of them, any entry of that list with the same action read
 * as a duplicate.
 */
static const char *const cisco6_entries[] = {
	"./ipv6-host",
	"./ipv6-network/address",
	"./ipv6-network/mask",
	"./ipv6-source-any",
	"./ipv6-destination-host",
	"./ipv6-destination-network/address",
	"./ipv6-destination-network/mask",
	"./ipv6-destination-any",
	NULL,
};

static const char *const zebra_entries[] = {
	"./ipv4-prefix",
	"./ipv4-exact-match",
	"./ipv6-prefix",
	"./ipv6-exact-match",
	"./mac",
	"./any",
	NULL,
};

/* Another entry of the list of entry, of type, with its action and the values it has. */
static bool acl_entry_dup(const struct lyd_node *entry, const char *type,
			  const char *const *values, int64_t *seq)
{
	struct acl_dup_args ada = {};
	int idx, arg_idx = 0;

	ada.ada_type = type;
	ada.ada_name = yang_dnode_get_string(entry, "../name");
	ada.ada_action = yang_dnode_get_string(entry, "action");
	ada.ada_entry_dnode = entry;

	/* Load all values/XPaths. */
	for (idx = 0; values[idx] != NULL && arg_idx < ADA_MAX_VALUES; idx++) {
		if (!yang_dnode_exists(entry, values[idx]))
			continue;
		ada.ada_xpath[arg_idx] = values[idx];
		ada.ada_value[arg_idx] = yang_dnode_get_string(entry, "%s", values[idx]);
		arg_idx++;
	}

	if (!acl_is_dup(entry, &ada))
		return false;
	if (seq)
		*seq = ada.ada_seq;
	return true;
}

bool filter_rules_acl_cisco_dup(const struct lyd_node *entry, int64_t *seq)
{
	if (yang_dnode_get_enum(entry, "../type") == YALT_IPV6)
		return acl_entry_dup(entry, "ipv6", cisco6_entries, seq);
	return acl_entry_dup(entry, "ipv4", cisco_entries, seq);
}

bool filter_rules_acl_zebra_dup(const struct lyd_node *entry, int64_t *seq)
{
	const char *type = "ipv4";

	switch (yang_dnode_get_enum(entry, "../type")) {
	case YALT_IPV4:
		type = "ipv4";
		break;
	case YALT_IPV6:
		type = "ipv6";
		break;
	case YALT_MAC:
		type = "mac";
		break;
	}
	return acl_entry_dup(entry, type, zebra_entries, seq);
}

bool filter_rules_acl_entry_cisco(const struct lyd_node *entry)
{
	int idx;

	for (idx = 0; cisco_entries[idx] != NULL; idx++)
		if (yang_dnode_exists(entry, cisco_entries[idx]) ||
		    yang_dnode_exists(entry, cisco6_entries[idx]))
			return true;
	return false;
}

static void plist_dnode_to_prefix(const struct lyd_node *dnode, bool *any, struct prefix *p,
				  int *ge, int *le)
{
	*any = false;
	*ge = 0;
	*le = 0;

	if (yang_dnode_exists(dnode, "any")) {
		*any = true;
		return;
	}

	switch (yang_dnode_get_enum(dnode, "../type")) {
	case YPLT_IPV4:
		yang_dnode_get_prefix(p, dnode, "ipv4-prefix");
		if (yang_dnode_exists(dnode, "./ipv4-prefix-length-greater-or-equal"))
			*ge = yang_dnode_get_uint8(dnode, "./ipv4-prefix-length-greater-or-equal");
		if (yang_dnode_exists(dnode, "./ipv4-prefix-length-lesser-or-equal"))
			*le = yang_dnode_get_uint8(dnode, "./ipv4-prefix-length-lesser-or-equal");
		break;
	case YPLT_IPV6:
		yang_dnode_get_prefix(p, dnode, "ipv6-prefix");
		if (yang_dnode_exists(dnode, "./ipv6-prefix-length-greater-or-equal"))
			*ge = yang_dnode_get_uint8(dnode, "./ipv6-prefix-length-greater-or-equal");
		if (yang_dnode_exists(dnode, "./ipv6-prefix-length-lesser-or-equal"))
			*le = yang_dnode_get_uint8(dnode, "./ipv6-prefix-length-lesser-or-equal");
		break;
	}
}

static int plist_dup_walk(const struct lyd_node *dnode, void *arg)
{
	struct plist_dup_args *pda = arg;
	struct prefix p = {};
	int ge, le;
	bool any;

	/* This entry is the caller, so skip it. */
	if (pda->pda_entry_dnode && pda->pda_entry_dnode == dnode)
		return YANG_ITER_CONTINUE;

	if (strcmp(yang_dnode_get_string(dnode, "action"), pda->pda_action))
		return YANG_ITER_CONTINUE;

	plist_dnode_to_prefix(dnode, &any, &p, &ge, &le);

	if (pda->any) {
		if (!any)
			return YANG_ITER_CONTINUE;
	} else {
		if (!prefix_same(&pda->prefix, &p) || pda->ge != ge || pda->le != le)
			return YANG_ITER_CONTINUE;
	}

	pda->pda_found = true;
	pda->pda_seq = yang_dnode_get_uint32(dnode, "sequence");

	return YANG_ITER_STOP;
}

bool plist_is_dup(const struct lyd_node *dnode, struct plist_dup_args *pda)
{
	pda->pda_found = false;

	yang_dnode_iterate(plist_dup_walk, pda, dnode,
			   "/frr-filter:lib/prefix-list[type='%s'][name='%s']/entry",
			   pda->pda_type, pda->pda_name);

	return pda->pda_found;
}

bool filter_rules_plist_dup(const struct lyd_node *entry, int64_t *seq)
{
	struct plist_dup_args pda = {};

	pda.pda_type = yang_dnode_get_enum(entry, "../type") == YPLT_IPV6 ? "ipv6" : "ipv4";
	pda.pda_name = yang_dnode_get_string(entry, "../name");
	pda.pda_action = yang_dnode_get_string(entry, "action");
	pda.pda_entry_dnode = entry;
	plist_dnode_to_prefix(entry, &pda.any, &pda.prefix, &pda.ge, &pda.le);

	if (!plist_is_dup(entry, &pda))
		return false;
	if (seq)
		*seq = pda.pda_seq;
	return true;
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

/* What filter_rules_check() walks with. */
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

static int filter_rules_acl_entry(const struct lyd_node *entry, void *arg)
{
	struct filter_rules_walk *walk = arg;
	char finding[128];
	int64_t seq = 0;
	bool dup;

	if (filter_rules_acl_entry_cisco(entry))
		dup = filter_rules_acl_cisco_dup(entry, &seq);
	else
		dup = filter_rules_acl_zebra_dup(entry, &seq);
	if (dup) {
		snprintfrr(finding, sizeof(finding),
			   "duplicated access list value: the entry of sequence %" PRId64, seq);
		filter_rules_finding(walk, entry, finding);
	}
	return YANG_ITER_CONTINUE;
}

static int filter_rules_plist_entry(const struct lyd_node *entry, void *arg)
{
	struct filter_rules_walk *walk = arg;
	char finding[256];

	if (!filter_rules_plist_lengths_ok(entry, finding, sizeof(finding)))
		filter_rules_finding(walk, entry, finding);
	return YANG_ITER_CONTINUE;
}

unsigned int filter_rules_check(const struct lyd_node *root, filter_rules_report_fn report,
				void *arg)
{
	struct filter_rules_walk walk = {
		.report = report,
		.arg = arg,
	};

	yang_dnode_iterate(filter_rules_acl_entry, &walk, root,
			   "/frr-filter:lib/access-list/entry");
	yang_dnode_iterate(filter_rules_plist_entry, &walk, root,
			   "/frr-filter:lib/prefix-list/entry");
	return walk.findings;
}
