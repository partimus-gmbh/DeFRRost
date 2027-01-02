// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * FRR filter northbound implementation.
 *
 * Copyright (C) 2019 Network Device Education Foundation, Inc. ("NetDEF")
 *                    Rafael Zalamena
 */

#include "zebra.h"

#include "lib/darr.h"
#include "lib/northbound.h"
#include "lib/prefix.h"
#include "lib/printfrr.h"

#include "lib/filter.h"
#include "lib/filter_rules.h"
#include "lib/policy_change.h"

/*
 * The lists are built from the new tree before any callback of the commit
 * runs. An entry with a change is built whole and takes the place of the one
 * with its sequence, the others stay as they are.
 */

static const char *list_remark(const struct lyd_node *list)
{
	return yang_dnode_exists(list, "remark") ? yang_dnode_get_string(list, "remark") : NULL;
}

/* The name of a node without the family it is for. */
static const char *node_form(const struct lyd_node *node)
{
	const char *name = node->schema->name;

	return !strncmp(name, "ipv4-", 5) || !strncmp(name, "ipv6-", 5) ? name + 5 : name;
}

/*
 * The address and the wildcard mask of a source or a destination, which is
 * given as a host, a network or any. False when it is none of them.
 */
static bool wildcard4_get(const struct lyd_node *node, const char *form, struct in_addr *addr,
			  struct in_addr *mask)
{
	if (!strcmp(form, "host")) {
		yang_dnode_get_ipv4(addr, node, NULL);
		mask->s_addr = CISCO_BIN_HOST_WILDCARD_MASK;
	} else if (!strcmp(form, "network") && lyd_child(node)) {
		yang_dnode_get_ipv4(addr, node, "address");
		yang_dnode_get_ipv4(mask, node, "mask");
	} else if (!strcmp(form, "any")) {
		addr->s_addr = INADDR_ANY;
		mask->s_addr = CISCO_BIN_ANY_WILDCARD_MASK;
	} else
		return false;
	return true;
}

static bool wildcard6_get(const struct lyd_node *node, const char *form, struct in6_addr *addr,
			  struct in6_addr *mask)
{
	if (!strcmp(form, "host")) {
		yang_dnode_get_ipv6(addr, node, NULL);
		memset(mask, 0, sizeof(*mask));
	} else if (!strcmp(form, "network") && lyd_child(node)) {
		yang_dnode_get_ipv6(addr, node, "address");
		yang_dnode_get_ipv6(mask, node, "mask");
	} else if (!strcmp(form, "any")) {
		memset(addr, 0, sizeof(*addr));
		memset(mask, 0xFF, sizeof(*mask));
	} else
		return false;
	return true;
}

static struct filter *filter_from_tree(const struct lyd_node *entry, int type)
{
	struct filter_cisco cisco = { .ipv6 = type == YALT_IPV6 };
	struct filter_zebra zebra = {};
	struct filter *filter = filter_new();
	bool source = false, destination = false;
	const struct lyd_node *node;
	const char *form;

	LY_LIST_FOR (lyd_child(entry), node) {
		form = node_form(node);
		if (!strcmp(form, "sequence"))
			filter->seq = yang_dnode_get_uint32(node, NULL);
		else if (!strcmp(form, "action"))
			filter->type = yang_dnode_get_enum(node, NULL) == YPLA_PERMIT
					       ? FILTER_PERMIT
					       : FILTER_DENY;
		else if (!strcmp(form, "prefix"))
			yang_dnode_get_prefix(&zebra.prefix, node, NULL);
		else if (!strcmp(form, "exact-match"))
			zebra.exact = yang_dnode_get_bool(node, NULL);
		else if (!strcmp(form, "any"))
			zebra.prefix.family = type == YALT_IPV4 ? AF_INET : AF_INET6;
		else if (!strncmp(form, "destination-", strlen("destination-"))) {
			form += strlen("destination-");
			destination |= cisco.ipv6 ? wildcard6_get(node, form, &cisco.sadr6.dst,
								  &cisco.sadr6.dst_mask)
						  : wildcard4_get(node, form, &cisco.sadr.dst,
								  &cisco.sadr.dst_mask);
		} else {
			if (!strncmp(form, "source-", strlen("source-")))
				form += strlen("source-");
			source |= cisco.ipv6 ? wildcard6_get(node, form, &cisco.sadr6.src,
							     &cisco.sadr6.src_mask)
					     : wildcard4_get(node, form, &cisco.sadr.src,
							     &cisco.sadr.src_mask);
		}
	}

	filter->cisco = source;
	if (source) {
		cisco.extended = destination;
		filter->u.cfilter = cisco;
	} else {
		/* a destination alone: the prefix has no family, so nothing matches */
		zebra.exact |= destination;
		filter->u.zfilter = zebra;
	}
	return filter;
}

/* count changes of one list, in the order of the sequences. */
static void access_list_build(const struct policy_change *changes, size_t count)
{
	const struct lyd_node *list = changes->policy;
	int type = yang_dnode_get_enum(list, "type");
	const char *name = yang_dnode_get_string(list, "name");
	afi_t afi = type == YALT_IPV4 ? AFI_IP : AFI_IP6;
	struct filter *out, *in, *at = NULL;
	struct access_list *access;
	size_t i;

	if (changes->gone) {
		access = access_list_lookup(afi, name);
		if (access)
			access_list_delete(access);
		return;
	}
	access = access_list_get(afi, name);
	policy_object_remark_set(&access->obj, list_remark(list));
	for (i = 0; i < count; i++) {
		if (changes[i].sequence < 0)
			continue;
		out = access_list_filter_find(access, at, changes[i].sequence);
		in = changes[i].entry ? filter_from_tree(changes[i].entry, type) : NULL;
		if (in)
			at = in;
		else if (out)
			at = out->prev;
		policy_object_edit(&access->obj, out, in);
	}
	access_list_changed(access);
}

static void filter_apply_ahead(const struct nb_config_cbs *changes, const struct lyd_node *tree)
{
	struct policy_change *all = policy_changes_gather(changes, tree, "frr-filter");
	size_t from, to;

	for (from = 0; from < darr_len(all); from = to) {
		to = policy_changes_end(all, from);
		access_list_build(&all[from], to - from);
	}
	darr_free(all);
}

/* The first finding of filter_rules_check_list(), with its entry. */
struct filter_first_finding {
	char *errmsg;
	size_t errmsg_len;
	bool found;
};

static void filter_first_finding(const struct lyd_node *entry, const char *finding, void *arg)
{
	struct filter_first_finding *first = arg;
	char path[XPATH_MAXLEN];

	if (first->found)
		return;
	first->found = true;
	snprintfrr(first->errmsg, first->errmsg_len, "%s: %s",
		   yang_dnode_get_path(entry, path, sizeof(path)), finding);
}

/*
 * The access list of the candidate that the change cb is in, NULL for a
 * change above the lists or of a list that goes.
 */
static const struct lyd_node *filter_changed_list(const struct nb_config *candidate,
						  const struct nb_config_cb *cb)
{
	struct policy_change change;

	if (!policy_change_get(cb, candidate->dnode, "frr-filter", &change) || change.gone)
		return NULL;
	return change.policy;
}

/*
 * The rules of lib/filter_rules.h, for mgmtd, which holds the lists without
 * callbacks, and for every process that applies them: mgmtd refuses what each
 * of them would refuse, also when no process is connected yet (a start from
 * per-daemon files). A list is checked once in a commit, not once for each of
 * its entries, and one the commit does not change is not checked.
 */
static int filter_validate_candidate(const struct nb_config *candidate,
				     const struct nb_config_cbs *changes, char *errmsg,
				     size_t errmsg_len)
{
	struct filter_first_finding first = {
		.errmsg = errmsg,
		.errmsg_len = errmsg_len,
	};
	const struct lyd_node *list;
	struct nb_config_cb *cb;
	struct ly_set *lists = NULL;
	LY_ERR err;
	uint32_t i;

	err = ly_set_new(&lists);
	RB_FOREACH (cb, nb_config_cbs, (struct nb_config_cbs *)changes) {
		if (err)
			break;
		list = filter_changed_list(candidate, cb);
		/* the set takes a list once */
		if (list)
			err = ly_set_add(lists, (void *)list, false, NULL);
	}
	if (err) {
		ly_set_free(lists, NULL);
		snprintfrr(errmsg, errmsg_len, "no memory to check the changed access lists");
		return NB_ERR_RESOURCE;
	}
	for (i = 0; i < lists->count && !first.found; i++)
		filter_rules_check_list(lists->dnodes[i], filter_first_finding, &first);
	ly_set_free(lists, NULL);
	return first.found ? NB_ERR_VALIDATION : NB_OK;
}

const struct frr_yang_module_info frr_filter_info = {
	.name = "frr-filter",
	.ignore_cfg_cbs = true,
	.validate_candidate = filter_validate_candidate,
	.apply_ahead = filter_apply_ahead,
	.nodes = {
		{
			.xpath = NULL,
		},
	},
};

const struct frr_yang_module_info frr_filter_cli_info = {
	.name = "frr-filter",
	.ignore_cfg_cbs = true,
	.validate_candidate = filter_validate_candidate,
	.nodes = {
		{
			.xpath = NULL,
		},
	}
};
