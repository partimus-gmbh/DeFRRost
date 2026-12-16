// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The rules of frr-bfd that read the configuration alone. mgmtd runs them
 * on every commit that changes frr-bfd or frr-bfdd, before any backend
 * sees it, and so does bfdd on what it is sent.
 *
 * What the schema cannot say:
 * - a multi-hop session (the list multi-hop, an S-BFD session with
 *   multi-hop true) takes no link-local address, neither as its peer nor
 *   as its source: a link-local address means one link;
 * - the name of an S-BFD session is unique on the router, over all
 *   l3vpns;
 * - the reflector entries do not overlap (the arithmetic of
 *   sbfd_reflector_range.c, shared with frr-bfdd's entries);
 * - one model at a time: a tree where frr-bfd and frr-bfdd both hold a
 *   profile, a session or a reflector entry is refused, whichever of the
 *   two the change touched.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/darr.h"
#include "lib/ipaddr.h"
#include "lib/northbound.h"
#include "lib/prefix.h"
#include "lib/printfrr.h"
#include "lib/yang.h"

#include "bfd_key.h"
#include "bfd_model.h"
#include "sbfd_reflector_range.h"

static int sbfd_reflector_read_entry(const struct lyd_node *dnode, void *arg)
{
	struct sbfd_reflector_list *list = arg;
	struct sbfd_reflector_range range = {};
	/* an entry of frr-bfdd names the source of the answers, one of frr-bfd none */
	bool sourced = strmatch(dnode->schema->module->name, "frr-bfdd");

	range.first = yang_dnode_get_uint32(dnode, "first-discriminator");
	/* the candidate of another writer may lack them until its commit */
	if (!yang_dnode_exists(dnode, "last-discriminator"))
		list->missing = "last-discriminator";
	else if (sourced && !yang_dnode_exists(dnode, "source-address"))
		list->missing = "source-address";
	if (list->missing) {
		list->incomplete = range.first;
		return YANG_ITER_STOP;
	}
	range.last = yang_dnode_get_uint32(dnode, "last-discriminator");
	if (sourced)
		yang_dnode_get_ipv6(&range.source, dnode, "source-address");
	darr_push(list->ranges, range);
	return YANG_ITER_CONTINUE;
}

bool sbfd_reflector_read(const struct lyd_node *parent, struct sbfd_reflector_list *list)
{
	if (parent)
		yang_dnode_iterate(sbfd_reflector_read_entry, list, parent, "./sbfd-reflector");
	sbfd_reflector_range_sort(list->ranges);
	return list->missing == NULL;
}

int sbfd_reflector_entries_check(const struct lyd_node *parent, char *errmsg, size_t errmsg_len)
{
	struct sbfd_reflector_list list = {};
	char one[SBFD_REFLECTOR_RANGE_STRLEN], two[SBFD_REFLECTOR_RANGE_STRLEN];
	int i, ret = NB_OK;

	if (!sbfd_reflector_read(parent, &list)) {
		/* the schema's check of the mandatory leaves refuses it first */
		snprintfrr(errmsg, errmsg_len, "The sbfd reflector entry %u has no %s",
			   list.incomplete, list.missing);
		darr_free(list.ranges);
		return NB_ERR_VALIDATION;
	}
	i = sbfd_reflector_range_overlap(list.ranges);
	if (i >= 0) {
		snprintfrr(errmsg, errmsg_len, "The sbfd reflector entries %s and %s overlap",
			   sbfd_reflector_range_str(list.ranges[i].first, list.ranges[i].last, one,
						    sizeof(one)),
			   sbfd_reflector_range_str(list.ranges[i + 1].first,
						    list.ranges[i + 1].last, two, sizeof(two)));
		ret = NB_ERR_VALIDATION;
	}
	darr_free(list.ranges);
	return ret;
}

/*
 * The key of an entry.
 */

/* The address of leaf of e: *family and the bytes of the address. */
static const void *entry_address(const struct lyd_node *e, const char *leaf, struct ipaddr *addr,
				 int *family)
{
	yang_dnode_get_ip(addr, e, "%s", leaf);
	*family = IS_IPADDR_V4(addr) ? AF_INET : AF_INET6;
	return addr->ip.addrbytes;
}

void bfd_model_entry_key(const struct lyd_node *e, const char *vrf, struct bfd_key *key)
{
	const char *kind = e->schema->name;
	struct ipaddr peer, local;
	const void *local_bytes = NULL;
	const char *ifname = NULL, *name = NULL;
	const void *peer_bytes;
	bool mhop;
	int family, local_family;

	if (strmatch(kind, "sbfd")) {
		bool initiator = yang_dnode_exists(e, "initiator");

		name = yang_dnode_get_string(e, "name");
		mhop = yang_dnode_exists(e, "multi-hop") && yang_dnode_get_bool(e, "multi-hop");
		/* an echo session's packets come back to its source */
		peer_bytes = entry_address(e, initiator ? "initiator/address" : "source-address",
					   &peer, &family);
		local_bytes = entry_address(e, "source-address", &local, &local_family);
	} else {
		mhop = strmatch(kind, "multi-hop");
		if (!mhop)
			ifname = yang_dnode_get_string(e, "interface");
		peer_bytes = entry_address(e, "address", &peer, &family);
		if (yang_dnode_exists(e, "source-address"))
			local_bytes = entry_address(e, "source-address", &local, &local_family);
	}
	bfd_key_make(key, family, peer_bytes, local_bytes, mhop, ifname, vrf, name);
}

/*
 * Multi-hop sessions.
 */

struct link_local_check {
	char *errmsg;
	size_t errmsg_len;
	int ret;
};

/* The link-local one of the leaves of dnode (fe80::/10, 169.254.0.0/16), NULL if none is. */
static const char *link_local_of(const struct lyd_node *dnode, const char *const *leaves)
{
	struct ipaddr addr;

	for (; *leaves; leaves++) {
		if (!yang_dnode_exists(dnode, *leaves))
			continue;
		yang_dnode_get_ip(&addr, dnode, "%s", *leaves);
		if ((IS_IPADDR_V6(&addr) && IN6_IS_ADDR_LINKLOCAL(&addr.ipaddr_v6)) ||
		    (IS_IPADDR_V4(&addr) && IPV4_LINKLOCAL(ntohl(addr.ipaddr_v4.s_addr))))
			return yang_dnode_get_string(dnode, "%s", *leaves);
	}
	return NULL;
}

static const char *l3vpn_of(const struct lyd_node *dnode)
{
	return yang_dnode_get_string(yang_dnode_get_parent(dnode, "l3vpn"), "name");
}

static int multi_hop_check_cb(const struct lyd_node *dnode, void *arg)
{
	static const char *const leaves[] = { "address", "source-address", NULL };
	struct link_local_check *check = arg;
	const char *addr = link_local_of(dnode, leaves);

	if (!addr)
		return YANG_ITER_CONTINUE;
	snprintfrr(check->errmsg, check->errmsg_len,
		   "l3vpn %s: bfd multi-hop %s %s: a multi-hop session takes no link-local address (%s)",
		   l3vpn_of(dnode), yang_dnode_get_string(dnode, "address"),
		   yang_dnode_get_string(dnode, "source-address"), addr);
	check->ret = NB_ERR_VALIDATION;
	return YANG_ITER_STOP;
}

static int sbfd_multi_hop_check_cb(const struct lyd_node *dnode, void *arg)
{
	static const char *const leaves[] = { "source-address", "initiator/address", NULL };
	struct link_local_check *check = arg;
	const char *addr;

	if (!yang_dnode_exists(dnode, "multi-hop") || !yang_dnode_get_bool(dnode, "multi-hop"))
		return YANG_ITER_CONTINUE;
	addr = link_local_of(dnode, leaves);
	if (!addr)
		return YANG_ITER_CONTINUE;
	snprintfrr(check->errmsg, check->errmsg_len,
		   "l3vpn %s: bfd sbfd %s: a multi-hop session takes no link-local address (%s)",
		   l3vpn_of(dnode), yang_dnode_get_string(dnode, "name"), addr);
	check->ret = NB_ERR_VALIDATION;
	return YANG_ITER_STOP;
}

static int multi_hop_check(const struct lyd_node *root, char *errmsg, size_t errmsg_len)
{
	struct link_local_check check = {
		.errmsg = errmsg,
		.errmsg_len = errmsg_len,
		.ret = NB_OK,
	};

	yang_dnode_iterate(multi_hop_check_cb, &check, root, BFD_MODEL_SESSIONS "/multi-hop");
	if (check.ret == NB_OK)
		yang_dnode_iterate(sbfd_multi_hop_check_cb, &check, root,
				   BFD_MODEL_SESSIONS "/sbfd");
	return check.ret;
}

/*
 * S-BFD names.
 */

struct sbfd_name {
	const char *name;
	const char *l3vpn;
};

static int sbfd_name_read(const struct lyd_node *dnode, void *arg)
{
	struct sbfd_name **names = arg;
	struct sbfd_name one = {
		.name = yang_dnode_get_string(dnode, "name"),
		.l3vpn = l3vpn_of(dnode),
	};

	darr_push(*names, one);
	return YANG_ITER_CONTINUE;
}

static int sbfd_name_cmp(const void *a, const void *b)
{
	const struct sbfd_name *x = a, *y = b;
	int cmp = strcmp(x->name, y->name);

	return cmp ? cmp : strcmp(x->l3vpn, y->l3vpn);
}

/* Two l3vpns with one name: the first two by l3vpn name, whatever the order of the tree. */
static int sbfd_name_check(const struct lyd_node *root, char *errmsg, size_t errmsg_len)
{
	struct sbfd_name *names = NULL;
	int ret = NB_OK;
	unsigned int i;

	yang_dnode_iterate(sbfd_name_read, &names, root, BFD_MODEL_SESSIONS "/sbfd");
	if (darr_len(names) > 1)
		qsort(names, darr_len(names), sizeof(*names), sbfd_name_cmp);
	for (i = 1; i < darr_len(names); i++) {
		if (strcmp(names[i - 1].name, names[i].name))
			continue;
		snprintfrr(errmsg, errmsg_len,
			   "bfd sbfd %s: in l3vpn %s and in l3vpn %s: an S-BFD session name is unique on the router",
			   names[i].name, names[i - 1].l3vpn, names[i].l3vpn);
		ret = NB_ERR_VALIDATION;
		break;
	}
	darr_free(names);
	return ret;
}

/*
 * One model at a time.
 */

static int first_found(const struct lyd_node *dnode, void *arg)
{
	*(const struct lyd_node **)arg = dnode;
	return YANG_ITER_STOP;
}

/* The first node of root on one of paths, NULL if none is there. */
static const struct lyd_node *first_of(const struct lyd_node *root, const char *const *paths)
{
	const struct lyd_node *found = NULL;

	for (; *paths && !found; paths++)
		yang_dnode_iterate(first_found, &found, root, "%s", *paths);
	return found;
}

static int one_model_check(const struct lyd_node *root, char *errmsg, size_t errmsg_len)
{
	static const char *const bfd[] = {
		BFD_MODEL_TOP "/profile",	  BFD_MODEL_TOP "/sbfd-reflector",
		BFD_MODEL_SESSIONS "/single-hop", BFD_MODEL_SESSIONS "/multi-hop",
		BFD_MODEL_SESSIONS "/sbfd",	  NULL,
	};
	static const char *const bfdd[] = {
		"/frr-bfdd:bfdd/bfd/profile",
		"/frr-bfdd:bfdd/bfd/sessions/single-hop",
		"/frr-bfdd:bfdd/bfd/sessions/multi-hop",
		"/frr-bfdd:bfdd/bfd/sessions/sbfd-echo",
		"/frr-bfdd:bfdd/bfd/sessions/sbfd-init",
		"/frr-bfdd:bfdd/bfd/sbfd-reflector",
		NULL,
	};
	const struct lyd_node *of_bfd, *of_bfdd;
	char one[XPATH_MAXLEN], two[XPATH_MAXLEN];

	/* a process without frr-bfdd has only one model */
	if (!ly_ctx_get_module_implemented(ly_native_ctx, "frr-bfdd"))
		return NB_OK;
	of_bfd = first_of(root, bfd);
	if (!of_bfd)
		return NB_OK;
	of_bfdd = first_of(root, bfdd);
	if (!of_bfdd)
		return NB_OK;
	yang_dnode_get_path(of_bfd, one, sizeof(one));
	yang_dnode_get_path(of_bfdd, two, sizeof(two));
	snprintfrr(errmsg, errmsg_len,
		   "frr-bfd and frr-bfdd both hold BFD configuration (%s and %s): configure BFD in one of them",
		   one, two);
	return NB_ERR_VALIDATION;
}

int bfd_model_validate_candidate(const struct nb_config *candidate,
				 const struct nb_config_cbs *changes, char *errmsg,
				 size_t errmsg_len)
{
	const struct lyd_node *root = candidate->dnode;
	int ret;

	ret = one_model_check(root, errmsg, errmsg_len);
	if (ret == NB_OK)
		ret = multi_hop_check(root, errmsg, errmsg_len);
	if (ret == NB_OK)
		ret = sbfd_name_check(root, errmsg, errmsg_len);
	if (ret == NB_OK)
		ret = sbfd_reflector_entries_check(yang_dnode_get(root, BFD_MODEL_TOP), errmsg,
						   errmsg_len);
	return ret;
}

/* frr-bfdd's nodes: a change of them alone runs the rule of one model at a time */
const char *const bfd_model_validate_on[] = {
	"/frr-bfdd:bfdd",
	NULL,
};

const struct frr_yang_module_info frr_bfd_cli_info = {
	.name = "frr-bfd",
	.ignore_cfg_cbs = true,
	.validate_candidate = bfd_model_validate_candidate,
	.validate_on = bfd_model_validate_on,
	.nodes = { { .xpath = NULL } },
};
