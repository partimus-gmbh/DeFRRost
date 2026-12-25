// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The rules of frr-bfd that read the configuration alone. mgmtd runs them
 * on every commit that changes frr-bfd, before any backend sees it, and so
 * does bfdd on what it is sent.
 *
 * What the schema cannot say:
 * - a multi-hop session (the list multi-hop, an S-BFD session with
 *   multi-hop true) takes no link-local address, neither as its peer nor
 *   as its source: a link-local address means one link;
 * - the name of an S-BFD session is unique on the router, over all
 *   vrfs;
 * - the reflector entries do not overlap (the arithmetic of
 *   sbfd_reflector_range.c).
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

#include "lib/bfd_key.h"
#include "bfd_model.h"
#include "sbfd_reflector_range.h"

/* The entries of a list sbfd-reflector as read, sorted by first. */
struct sbfd_reflector_list {
	struct sbfd_reflector_range *ranges;
	/* an entry without its last discriminator: its first discriminator */
	uint32_t incomplete;
	const char *missing;
};

static int sbfd_reflector_read_entry(const struct lyd_node *dnode, void *arg)
{
	struct sbfd_reflector_list *list = arg;
	struct sbfd_reflector_range range = {};

	range.first = yang_dnode_get_uint32(dnode, "first-discriminator");
	/* the candidate of another writer may lack them until its commit */
	if (!yang_dnode_exists(dnode, "last-discriminator")) {
		list->missing = "last-discriminator";
		list->incomplete = range.first;
		return YANG_ITER_STOP;
	}
	range.last = yang_dnode_get_uint32(dnode, "last-discriminator");
	darr_push(list->ranges, range);
	return YANG_ITER_CONTINUE;
}

/*
 * The entries of the list sbfd-reflector below parent into list. False
 * when an entry lacks its last discriminator (list->missing names it): the
 * entries are then not all read.
 */
static bool sbfd_reflector_read(const struct lyd_node *parent, struct sbfd_reflector_list *list)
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

/* The name of the entry of /frr-vrf:vrf that holds dnode. */
static const char *vrf_of(const struct lyd_node *dnode)
{
	return yang_dnode_get_string(yang_dnode_get_parent(dnode, "vrf"), "name");
}

static int multi_hop_check_cb(const struct lyd_node *dnode, void *arg)
{
	static const char *const leaves[] = { "address", "source-address", NULL };
	struct link_local_check *check = arg;
	const char *addr = link_local_of(dnode, leaves);

	if (!addr)
		return YANG_ITER_CONTINUE;
	snprintfrr(check->errmsg, check->errmsg_len,
		   "vrf %s: bfd multi-hop %s %s: a multi-hop session takes no link-local address (%s)",
		   vrf_of(dnode), yang_dnode_get_string(dnode, "address"),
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
		   "vrf %s: bfd sbfd %s: a multi-hop session takes no link-local address (%s)",
		   vrf_of(dnode), yang_dnode_get_string(dnode, "name"), addr);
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
	const char *vrf;
};

static int sbfd_name_read(const struct lyd_node *dnode, void *arg)
{
	struct sbfd_name **names = arg;
	struct sbfd_name one = {
		.name = yang_dnode_get_string(dnode, "name"),
		.vrf = vrf_of(dnode),
	};

	darr_push(*names, one);
	return YANG_ITER_CONTINUE;
}

static int sbfd_name_cmp(const void *a, const void *b)
{
	const struct sbfd_name *x = a, *y = b;
	int cmp = strcmp(x->name, y->name);

	return cmp ? cmp : strcmp(x->vrf, y->vrf);
}

/* Two vrfs with one name: the first two by vrf name, whatever the order of the tree. */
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
			   "bfd sbfd %s: in vrf %s and in vrf %s: an S-BFD session name is unique on the router",
			   names[i].name, names[i - 1].vrf, names[i].vrf);
		ret = NB_ERR_VALIDATION;
		break;
	}
	darr_free(names);
	return ret;
}

int bfd_model_validate_candidate(const struct nb_config *candidate,
				 const struct nb_config_cbs *changes, char *errmsg,
				 size_t errmsg_len)
{
	const struct lyd_node *root = candidate->dnode;
	int ret;

	ret = multi_hop_check(root, errmsg, errmsg_len);
	if (ret == NB_OK)
		ret = sbfd_name_check(root, errmsg, errmsg_len);
	if (ret == NB_OK)
		ret = sbfd_reflector_entries_check(yang_dnode_get(root, BFD_MODEL_TOP), errmsg,
						   errmsg_len);
	return ret;
}

const struct frr_yang_module_info frr_bfd_cli_info = {
	.name = "frr-bfd",
	.ignore_cfg_cbs = true,
	.validate_candidate = bfd_model_validate_candidate,
	.nodes = { { .xpath = NULL } },
};
