// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Who has a number, a MAC or an address of VRRP on an interface
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "darr.h"
#include "memory.h"
#include "printfrr.h"
#include "vrrp_model.h"
#include "yang.h"
#include "yang_wrappers.h"

DEFINE_MTYPE_STATIC(LIB, VRRP_USES, "VRRP uses of an interface");

static struct vrrp_use *use_add(struct vrrp_use **uses, uint32_t user, const char *interface,
				enum vrrp_use_kind kind)
{
	struct vrrp_use *use = darr_appendz(*uses);

	use->user = user;
	use->interface = interface;
	use->kind = kind;
	return use;
}

static void use_add_mac(struct vrrp_use **uses, uint32_t user, const char *interface,
			const struct ethaddr *mac)
{
	use_add(uses, user, interface, VRRP_USE_MAC)->mac = *mac;
}

static void use_add_number(struct vrrp_use **uses, uint32_t user, const char *interface,
			   uint8_t vrid, bool ipv6)
{
	struct vrrp_use *use = use_add(uses, user, interface, VRRP_USE_NUMBER);

	use->number.vrid = vrid;
	use->number.ipv6 = ipv6;
}

void vrrp_uses_add_shape(struct vrrp_use **uses, uint32_t user, const char *interface,
			 const struct vrrp_shape *shape)
{
	bool over_ipv6 = shape->ipv4 && shape->ipv4_over_ipv6;
	bool mac6 = shape->ipv6 || over_ipv6;
	bool two_elections;

	if (shape->vrid && shape->ipv4 && !over_ipv6)
		use_add_number(uses, user, interface, shape->vrid, false);
	if (shape->vrid && mac6)
		use_add_number(uses, user, interface, shape->vrid, true);
	if (mac6)
		use_add_mac(uses, user, interface, &shape->mac6);
	/*
	 * One MAC for both families is one device. Not where each family has its own
	 * election: the device would have to be up for the one and down for the other.
	 * That user has the MAC twice.
	 */
	two_elections = shape->vrid && shape->ipv4 && shape->ipv6 && !over_ipv6;
	if (shape->ipv4 && (two_elections || !mac6 || memcmp(&shape->mac4, &shape->mac6, ETH_ALEN)))
		use_add_mac(uses, user, interface, &shape->mac4);
}

void vrrp_uses_add_address(struct vrrp_use **uses, uint32_t user, const char *interface,
			   const struct ipaddr *addr)
{
	use_add(uses, user, interface, VRRP_USE_ADDRESS)->addr = *addr;
}

/* A use and the number of its value: equal values have the same one. */
struct use_ref {
	const struct vrrp_use *use;
	uint32_t value;
};

static int use_value_cmp(const struct vrrp_use *a, const struct vrrp_use *b)
{
	int ret = strcmp(a->interface, b->interface);

	if (!ret)
		ret = numcmp(a->kind, b->kind);
	if (ret)
		return ret;
	switch (a->kind) {
	case VRRP_USE_NUMBER:
		ret = numcmp(a->number.vrid, b->number.vrid);
		return ret ? ret : numcmp(a->number.ipv6, b->number.ipv6);
	case VRRP_USE_MAC:
		return memcmp(&a->mac, &b->mac, sizeof(a->mac));
	case VRRP_USE_ADDRESS:
		return ipaddr_cmp(&a->addr, &b->addr);
	}
	assert(!"a kind of use without a value");
}

static int ref_by_value(const void *a, const void *b)
{
	const struct use_ref *x = a, *y = b;

	return use_value_cmp(x->use, y->use);
}

static int ref_by_user(const void *a, const void *b)
{
	const struct use_ref *x = a, *y = b;
	int ret = numcmp(x->use->user, y->use->user);

	return ret ? ret : numcmp(x->value, y->value);
}

/* The uses with an interface, by user and value. *values is the number of values. */
static struct use_ref *refs_of(const struct vrrp_use *uses, size_t count, size_t *known,
			       uint32_t *values)
{
	struct use_ref *refs = XCALLOC(MTYPE_VRRP_USES, (count + 1) * sizeof(*refs));
	size_t i, n = 0;

	for (i = 0; i < count; i++)
		if (uses[i].interface)
			refs[n++].use = &uses[i];
	qsort(refs, n, sizeof(*refs), ref_by_value);
	for (i = 1; i < n; i++)
		refs[i].value = refs[i - 1].value + !!ref_by_value(&refs[i - 1], &refs[i]);
	*values = n ? refs[n - 1].value + 1 : 0;
	qsort(refs, n, sizeof(*refs), ref_by_user);
	*known = n;
	return refs;
}

void vrrp_users_decide(const struct vrrp_use *uses, size_t count, struct vrrp_wait *waits,
		       uint32_t users)
{
	uint32_t *holders, values, user, value;
	struct use_ref *refs;
	size_t known, first, end, i;

	refs = refs_of(uses, count, &known, &values);
	holders = XCALLOC(MTYPE_VRRP_USES, (values + 1) * sizeof(*holders));
	for (value = 0; value < values; value++)
		holders[value] = VRRP_NO_HOLDER;

	for (user = 0, first = 0; user < users; user++, first = end) {
		struct vrrp_wait *wait = &waits[user];

		*wait = (struct vrrp_wait){ .holder = VRRP_NO_HOLDER };
		for (end = first; end < known && refs[end].use->user == user; end++) {
			if (wait->holder != VRRP_NO_HOLDER)
				continue;
			wait->holder = holders[refs[end].value];
			if (end > first && refs[end - 1].value == refs[end].value)
				wait->holder = user;
			wait->use = *refs[end].use;
		}
		for (i = first; i < end && wait->holder == VRRP_NO_HOLDER; i++)
			holders[refs[i].value] = user;
	}
	assert(first == known);
	XFREE(MTYPE_VRRP_USES, holders);
	XFREE(MTYPE_VRRP_USES, refs);
}

static void use_text(char *buf, size_t size, const struct vrrp_use *use)
{
	switch (use->kind) {
	case VRRP_USE_NUMBER:
		snprintfrr(buf, size, "number %u", use->number.vrid);
		break;
	case VRRP_USE_MAC:
		snprintfrr(buf, size, "MAC %pEA", &use->mac);
		break;
	case VRRP_USE_ADDRESS:
		snprintfrr(buf, size, "address %pIA", &use->addr);
		break;
	}
}

void vrrp_wait_text(char *buf, size_t size, const struct vrrp_wait *wait, const char *holder)
{
	char what[64];

	use_text(what, sizeof(what), &wait->use);
	snprintfrr(buf, size, "%s on %s is that of %s", what, wait->use.interface, holder);
}

bool vrrp_addr_no_gateway(char *buf, size_t size, const struct prefix *addr)
{
	struct prefix subnet = *addr;
	const char *what;

	if (addr->family != AF_INET || addr->prefixlen >= IPV4_MAX_BITLEN - 1)
		return false;
	apply_mask(&subnet);
	if (addr->u.prefix4.s_addr == subnet.u.prefix4.s_addr)
		what = "network";
	else if (addr->u.prefix4.s_addr ==
		 ipv4_broadcast_addr(subnet.u.prefix4.s_addr, subnet.prefixlen))
		what = "broadcast";
	else
		return false;
	snprintfrr(buf, size, "%pI4 is the %s address of %pFX", &addr->u.prefix4, what, &subnet);
	return true;
}

/*
 * The groups of a configuration.
 */

static void group_mac(const struct lyd_node *group, bool ipv6, struct ethaddr *mac)
{
	const char *value = yang_dnode_get_string(group, ipv6 ? "ipv6/mac" : "ipv4/mac");

	if (strmatch(value, "ipv6")) {
		group_mac(group, true, mac);
		return;
	}
	if (!strmatch(value, "auto")) {
		yang_str2mac(value, mac);
		return;
	}
	/* RFC 9568 section 7.3 */
	*mac = (struct ethaddr){
		.octet = { 0x00, 0x00, 0x5e, 0x00, ipv6 ? 0x02 : 0x01,
			   yang_dnode_get_uint8(group, "group-id") },
	};
}

void vrrp_group_shape(const struct lyd_node *group, struct vrrp_shape *shape)
{
	*shape = (struct vrrp_shape){
		.vrid = yang_dnode_get_uint8(group, "group-id"),
		.ipv4 = yang_dnode_exists(group, "ipv4/address"),
		.ipv6 = yang_dnode_exists(group, "ipv6/link-local"),
		.ipv4_over_ipv6 =
			strmatch(yang_dnode_get_string(group, "ipv4/advertisement-family"), "ipv6"),
	};
	group_mac(group, false, &shape->mac4);
	group_mac(group, true, &shape->mac6);
}

struct group_addresses {
	struct vrrp_use **uses;
	uint32_t user;
	const char *interface;
};

static int group_address(const struct lyd_node *dnode, void *arg)
{
	struct group_addresses *to = arg;
	struct ipaddr addr;

	yang_dnode_get_ip(&addr, dnode, NULL);
	vrrp_uses_add_address(to->uses, to->user, to->interface, &addr);
	return YANG_ITER_CONTINUE;
}

static void group_uses(const struct lyd_node *group, uint32_t user, struct vrrp_use **uses)
{
	struct group_addresses to = {
		.uses = uses,
		.user = user,
		.interface = yang_dnode_get_string(group, "interface"),
	};
	struct vrrp_shape shape;

	vrrp_group_shape(group, &shape);
	vrrp_uses_add_shape(uses, user, to.interface, &shape);
	yang_dnode_iterate(group_address, &to, group, "ipv4/address/ip");
	yang_dnode_iterate(group_address, &to, group, "ipv6/link-local");
	yang_dnode_iterate(group_address, &to, group, "ipv6/address/ip");
}

struct subnet_end {
	char *errmsg;
	size_t errmsg_len;
	bool found;
};

/* A length that is not configured is that of the interface's subnet, which is not known here */
static int group_subnet_end(const struct lyd_node *dnode, void *arg)
{
	struct subnet_end *end = arg;
	const struct lyd_node *group;
	struct prefix addr = {};
	char what[128];

	if (!yang_dnode_exists(dnode, "prefix-length"))
		return YANG_ITER_CONTINUE;
	addr.family = AF_INET;
	yang_dnode_get_ipv4(&addr.u.prefix4, dnode, "ip");
	addr.prefixlen = yang_dnode_get_uint8(dnode, "prefix-length");
	if (!vrrp_addr_no_gateway(what, sizeof(what), &addr))
		return YANG_ITER_CONTINUE;
	group = yang_dnode_get_parent(dnode, "group");
	snprintfrr(end->errmsg, end->errmsg_len,
		   "Group %u on %s: %s, no host can have it as its gateway",
		   yang_dnode_get_uint8(group, "group-id"),
		   yang_dnode_get_string(group, "interface"), what);
	end->found = true;
	return YANG_ITER_STOP;
}

static int group_collect(const struct lyd_node *dnode, void *arg)
{
	const struct lyd_node ***groups = arg;

	*darr_append(*groups) = dnode;
	return YANG_ITER_CONTINUE;
}

/* Why the group cannot run beside the ones in front of it. */
static void group_refusal(const struct lyd_node *const *groups, uint32_t user,
			  const struct vrrp_wait *wait, char *errmsg, size_t errmsg_len)
{
	unsigned int number = yang_dnode_get_uint8(groups[user], "group-id");
	char what[64];

	use_text(what, sizeof(what), &wait->use);
	if (wait->holder != user)
		snprintfrr(errmsg, errmsg_len, "Groups %u and %u on %s both use %s",
			   yang_dnode_get_uint8(groups[wait->holder], "group-id"), number,
			   wait->use.interface, what);
	else if (wait->use.kind == VRRP_USE_MAC)
		snprintfrr(errmsg, errmsg_len,
			   "Group %u on %s has one MAC for both address families: with ipv4 advertisement-family ipv4 each family elects its own master, so each needs its own MAC",
			   number, wait->use.interface);
	else
		snprintfrr(errmsg, errmsg_len, "Group %u on %s has %s twice", number,
			   wait->use.interface, what);
}

int vrrp_model_validate_candidate(const struct nb_config *candidate,
				  const struct nb_config_cbs *changes, char *errmsg,
				  size_t errmsg_len)
{
	const struct lyd_node **groups = NULL;
	struct subnet_end end = { .errmsg = errmsg, .errmsg_len = errmsg_len };
	struct vrrp_use *uses = NULL;
	struct vrrp_wait *waits;
	int ret = NB_OK;
	uint32_t user;

	yang_dnode_iterate(group_subnet_end, &end, candidate->dnode,
			   "/frr-vrrp:vrrp/group/ipv4/address");
	if (end.found)
		return NB_ERR_VALIDATION;
	yang_dnode_iterate(group_collect, &groups, candidate->dnode, "/frr-vrrp:vrrp/group");
	for (user = 0; user < darr_len(groups); user++)
		group_uses(groups[user], user, &uses);
	waits = XCALLOC(MTYPE_VRRP_USES, (darr_len(groups) + 1) * sizeof(*waits));
	vrrp_users_decide(uses, darr_len(uses), waits, darr_len(groups));
	for (user = 0; user < darr_len(groups) && ret == NB_OK; user++) {
		if (waits[user].holder == VRRP_NO_HOLDER)
			continue;
		group_refusal(groups, user, &waits[user], errmsg, errmsg_len);
		ret = NB_ERR_VALIDATION;
	}
	XFREE(MTYPE_VRRP_USES, waits);
	darr_free(uses);
	darr_free(groups);
	return ret;
}

const struct frr_yang_module_info frr_vrrp_cli_info = {
	.name = "frr-vrrp",
	.ignore_cfg_cbs = true,
	.validate_candidate = vrrp_model_validate_candidate,
	.nodes = { { .xpath = NULL } },
};
