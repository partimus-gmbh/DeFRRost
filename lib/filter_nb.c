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
#include "lib/plist.h"
#include "lib/plist_int.h"

/*
 * The lists are built from the new tree before any callback of the commit
 * runs. An entry with a change is built whole and takes the place of the one
 * with its sequence, the others stay as they are.
 */

/* One list, or one entry of it, that a commit changes. */
struct list_change {
	/* in the new tree, in the old one for a list that goes */
	const struct lyd_node *list;
	bool gone;
	/* -1 for the list itself, which comes before its entries */
	int64_t sequence;
	/* in the new tree, NULL for an entry that goes */
	const struct lyd_node *entry;
};

/* The list of tree with the keys of list, NULL for none. */
static struct lyd_node *list_in_tree(const struct lyd_node *tree, const struct lyd_node *list)
{
	const struct lyd_node *top;
	struct lyd_node *match = NULL;

	if (!tree)
		return NULL;
	LY_LIST_FOR (lyd_first_sibling(tree), top)
		if (top->schema == lyd_parent(list)->schema)
			break;
	if (!top || lyd_find_sibling_first(lyd_child(top), list, &match))
		return NULL;
	return match;
}

/* What cb changes, false when it is no change of an access- or prefix-list. */
static bool list_change_get(const struct nb_config_cb *cb, const struct lyd_node *tree,
			    struct list_change *change)
{
	const struct lyd_node *node, *list = NULL, *entry = NULL;
	struct lyd_node *match = NULL;

	if (!cb->dnode)
		return false;
	for (node = cb->dnode; lyd_parent(node); node = lyd_parent(node)) {
		entry = list;
		list = node;
	}
	if (!list || strcmp(list->schema->module->name, "frr-filter") ||
	    (strcmp(list->schema->name, "access-list") &&
	     strcmp(list->schema->name, "prefix-list")))
		return false;
	if (entry && strcmp(entry->schema->name, "entry"))
		entry = NULL;

	*change = (struct list_change){ .list = list, .sequence = -1, .entry = entry };
	/* a change that deletes a node gives the node of the old tree */
	if (cb->operation == NB_CB_DESTROY || cb->deleted) {
		change->list = list_in_tree(tree, list);
		if (!change->list) {
			change->list = list;
			change->gone = true;
			change->entry = NULL;
			return true;
		}
		if (entry && lyd_find_sibling_first(lyd_child(change->list), entry, &match))
			match = NULL;
		change->entry = match;
	}
	if (entry)
		change->sequence = yang_dnode_get_uint32(lyd_child(entry), NULL);
	return true;
}

static int list_change_cmp(const void *a, const void *b)
{
	const struct list_change *one = a, *two = b;

	if (one->list != two->list)
		return numcmp((uintptr_t)one->list, (uintptr_t)two->list);
	return numcmp(one->sequence, two->sequence);
}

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
		else if (!strcmp(form, "prefix") || !strcmp(form, "mac"))
			yang_dnode_get_prefix(&zebra.prefix, node, NULL);
		else if (!strcmp(form, "exact-match"))
			zebra.exact = yang_dnode_get_bool(node, NULL);
		else if (!strcmp(form, "any"))
			zebra.prefix.family = type == YALT_IPV4	  ? AF_INET
					      : type == YALT_IPV6 ? AF_INET6
								  : AF_ETHERNET;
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

static struct prefix_list_entry *plist_entry_from_tree(const struct lyd_node *entry, int type)
{
	struct prefix_list_entry *ple = prefix_list_entry_new();
	const struct lyd_node *node;
	const char *form;

	LY_LIST_FOR (lyd_child(entry), node) {
		form = node_form(node);
		if (!strcmp(form, "sequence"))
			ple->seq = yang_dnode_get_uint32(node, NULL);
		else if (!strcmp(form, "action"))
			ple->type = yang_dnode_get_enum(node, NULL) == YPLA_PERMIT ? PREFIX_PERMIT
										   : PREFIX_DENY;
		else if (!strcmp(form, "prefix")) {
			yang_dnode_get_prefix(&ple->prefix, node, NULL);
			apply_mask(&ple->prefix);
		} else if (!strcmp(form, "prefix-length-greater-or-equal"))
			ple->ge = yang_dnode_get_uint8(node, NULL);
		else if (!strcmp(form, "prefix-length-lesser-or-equal"))
			ple->le = yang_dnode_get_uint8(node, NULL);
		else if (!strcmp(form, "any")) {
			ple->any = true;
			ple->prefix.family = type == YPLT_IPV4 ? AF_INET : AF_INET6;
			ple->le = type == YPLT_IPV4 ? IPV4_MAX_BITLEN : IPV6_MAX_BITLEN;
		}
	}
	return ple;
}

/* count changes of one list, in the order of the sequences. */
static void access_list_build(const struct list_change *changes, size_t count)
{
	const struct lyd_node *list = changes->list;
	int type = yang_dnode_get_enum(list, "type");
	const char *name = yang_dnode_get_string(list, "name");
	afi_t afi = type == YALT_IPV4 ? AFI_IP : type == YALT_IPV6 ? AFI_IP6 : AFI_L2VPN;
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
		if (changes[i].sequence < 0 ||
		    (i && changes[i].sequence == changes[i - 1].sequence))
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

static void prefix_list_build(const struct list_change *changes, size_t count)
{
	const struct lyd_node *list = changes->list;
	int type = yang_dnode_get_enum(list, "type");
	const char *name = yang_dnode_get_string(list, "name");
	afi_t afi = type == YPLT_IPV4 ? AFI_IP : AFI_IP6;
	struct prefix_list_entry *out, *in, *at = NULL;
	struct prefix_list *plist;
	size_t i;

	if (changes->gone) {
		plist = prefix_list_lookup(afi, name);
		if (plist)
			prefix_list_delete(plist);
		return;
	}
	plist = prefix_list_get(afi, POLICY_SPACE_CONFIG, name);
	policy_object_remark_set(&plist->obj, list_remark(list));
	for (i = 0; i < count; i++) {
		if (changes[i].sequence < 0 ||
		    (i && changes[i].sequence == changes[i - 1].sequence))
			continue;
		out = prefix_list_entry_find(plist, at, changes[i].sequence);
		in = changes[i].entry ? plist_entry_from_tree(changes[i].entry, type) : NULL;
		if (in && out) {
			in->refcnt = out->refcnt;
			in->hitcnt = out->hitcnt;
		}
		if (in)
			at = in;
		else if (out)
			at = out->prev;
		policy_object_edit(&plist->obj, out, in);
	}
	prefix_list_changed(plist);
}

static void filter_apply_ahead(const struct nb_config_cbs *changes, const struct lyd_node *tree)
{
	struct list_change *all = NULL, change;
	struct nb_config_cb *cb;
	size_t from, to;

	RB_FOREACH (cb, nb_config_cbs, (struct nb_config_cbs *)changes) {
		if (cb->same_value || !list_change_get(cb, tree, &change))
			continue;
		/* the leaves of an entry follow each other */
		if (darr_len(all) && !list_change_cmp(darr_last(all), &change))
			continue;
		*darr_append(all) = change;
	}
	if (all)
		qsort(all, darr_len(all), sizeof(*all), list_change_cmp);
	for (from = 0; from < darr_len(all); from = to) {
		to = from + 1;
		while (to < darr_len(all) && all[to].list == all[from].list)
			to++;
		if (!strcmp(all[from].list->schema->name, "access-list"))
			access_list_build(&all[from], to - from);
		else
			prefix_list_build(&all[from], to - from);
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
 * The access-list or prefix-list of the candidate that the change cb is
 * in, NULL for a change above the lists or of a list that goes.
 */
static const struct lyd_node *filter_changed_list(const struct nb_config *candidate,
						  const struct nb_config_cb *cb)
{
	struct list_change change;

	if (!list_change_get(cb, candidate->dnode, &change) || change.gone)
		return NULL;
	return change.list;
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
	struct ly_set *lists;
	uint32_t i;

	if (ly_set_new(&lists))
		return NB_ERR_RESOURCE;
	RB_FOREACH (cb, nb_config_cbs, (struct nb_config_cbs *)changes) {
		list = filter_changed_list(candidate, cb);
		/* the set takes a list once */
		if (list)
			ly_set_add(lists, (void *)list, false, NULL);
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
