// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Nexthop module test.
 *
 * Copyright (C) 2021 by Volta Networks, Inc.
 */

#include <zebra.h>
#include <nexthop.h>
#include "lib/buffer.h"
#include "lib/json.h"
#include "lib/vty.h"

static bool verbose;

static void test_run_first(void)
{
	int ret, i;
	struct nexthop *nh1, *nh2;
	struct in_addr addr;
	struct in6_addr addr6;
	mpls_label_t labels[MPLS_MAX_LABELS];

	/* Test comparison apis */

	/* ifindex comparisons */
	nh1 = nexthop_from_ifindex(11, 0);
	nh2 = nexthop_from_ifindex(12, 0);

	ret = nexthop_cmp_basic(nh1, nh2);
	assert(ret < 0);

	nexthop_free(nh1);
	nh1 = nexthop_from_ifindex(12, 0);

	ret = nexthop_cmp_basic(nh1, nh2);
	assert(ret == 0);

	nexthop_free(nh1);
	nexthop_free(nh2);

	/* ipv4, vrf */
	addr.s_addr = 0x04030201;
	nh1 = nexthop_from_ipv4(&addr, NULL, 0);
	nh2 = nexthop_from_ipv4(&addr, NULL, 111);

	ret = nexthop_cmp_basic(nh1, nh2);
	assert(ret != 0);

	nexthop_free(nh2);

	addr.s_addr = 0x04030202;
	nh2 = nexthop_from_ipv4(&addr, NULL, 0);

	ret = nexthop_cmp_basic(nh1, nh2);
	assert(ret != 0);

	nexthop_free(nh2);

	addr.s_addr = 0x04030201;
	nh2 = nexthop_from_ipv4(&addr, NULL, 0);

	ret = nexthop_cmp_basic(nh1, nh2);
	assert(ret == 0);

	/* Weight */
	nh2->weight = 20;

	ret = nexthop_cmp_basic(nh1, nh2);
	assert(ret != 0);

	nexthop_free(nh1);
	nexthop_free(nh2);

	/* ipv6 */
	memset(addr6.s6_addr, 0, sizeof(addr6.s6_addr));
	nh1 = nexthop_from_ipv6(&addr6, 0);
	nh2 = nexthop_from_ipv6(&addr6, 0);

	ret = nexthop_cmp_basic(nh1, nh2);
	assert(ret == 0);

	nexthop_free(nh2);

	nh2 = nexthop_from_ipv6(&addr6, 1);

	ret = nexthop_cmp_basic(nh1, nh2);
	assert(ret != 0);

	nexthop_free(nh2);

	addr6.s6_addr[14] = 1;
	addr6.s6_addr[15] = 1;
	nh2 = nexthop_from_ipv6(&addr6, 0);

	ret = nexthop_cmp_basic(nh1, nh2);
	assert(ret != 0);

	nexthop_free(nh1);
	nexthop_free(nh2);

	/* Blackhole */
	nh1 = nexthop_from_blackhole(BLACKHOLE_REJECT, 0);
	nh2 = nexthop_from_blackhole(BLACKHOLE_REJECT, 0);

	ret = nexthop_cmp_basic(nh1, nh2);
	assert(ret == 0);

	nexthop_free(nh2);

	nh2 = nexthop_from_blackhole(BLACKHOLE_NULL, 0);

	ret = nexthop_cmp_basic(nh1, nh2);
	assert(ret != 0);

	nexthop_free(nh1);
	nexthop_free(nh2);

	/* Labels */
	addr.s_addr = 0x04030201;
	nh1 = nexthop_from_ipv4(&addr, NULL, 0);
	nh2 = nexthop_from_ipv4(&addr, NULL, 0);

	memset(labels, 0, sizeof(labels));
	labels[0] = 111;
	labels[1] = 222;

	nexthop_add_labels(nh1, ZEBRA_LSP_STATIC, 2, labels);

	ret = nexthop_cmp_basic(nh1, nh2);
	assert(ret != 0);

	nexthop_add_labels(nh2, ZEBRA_LSP_STATIC, 2, labels);

	ret = nexthop_cmp_basic(nh1, nh2);
	assert(ret == 0);

	nexthop_free(nh2);

	/* LSP type isn't included */
	nh2 = nexthop_from_ipv4(&addr, NULL, 0);
	nexthop_add_labels(nh2, ZEBRA_LSP_LDP, 2, labels);

	ret = nexthop_cmp_basic(nh1, nh2);
	assert(ret == 0);

	nexthop_free(nh2);

	labels[2] = 333;
	nh2 = nexthop_from_ipv4(&addr, NULL, 0);
	nexthop_add_labels(nh2, ZEBRA_LSP_LDP, 3, labels);

	ret = nexthop_cmp_basic(nh1, nh2);
	assert(ret != 0);

	nexthop_free(nh1);
	nexthop_free(nh2);

	nh1 = nexthop_from_ipv4(&addr, NULL, 0);
	nh2 = nexthop_from_ipv4(&addr, NULL, 0);

	for (i = 0; i < MPLS_MAX_LABELS; i++)
		labels[i] = 111 * (i + 1);

	nexthop_add_labels(nh1, ZEBRA_LSP_LDP, MPLS_MAX_LABELS, labels);
	nexthop_add_labels(nh2, ZEBRA_LSP_LDP, MPLS_MAX_LABELS, labels);

	ret = nexthop_cmp_basic(nh1, nh2);
	assert(ret == 0);

	nexthop_free(nh2);

	/* Test very last label in stack */
	labels[15] = 999;
	nh2 = nexthop_from_ipv4(&addr, NULL, 0);
	nexthop_add_labels(nh2, ZEBRA_LSP_LDP, MPLS_MAX_LABELS, labels);

	ret = nexthop_cmp_basic(nh1, nh2);
	assert(ret != 0);

	/* End */
	nexthop_free(nh1);
	nexthop_free(nh2);
}

/* An EVPN nexthop to 10.0.0.2 with VNI 3000 */
static struct nexthop *evpn_nexthop(void)
{
	struct in_addr gate = { .s_addr = htonl(0x0a000002) };
	struct nexthop *nh = nexthop_from_ipv4_ifindex(&gate, NULL, 0, 0);
	mpls_label_t vni;

	vni2label(3000, &vni);

	nexthop_add_labels(nh, ZEBRA_LSP_EVPN, 1, &vni);
	return nh;
}

static void set_tunnel_src(struct nexthop *nh, const char *address)
{
	if (!address) {
		memset(&nh->tunnel_src, 0, sizeof(nh->tunnel_src));
		return;
	}
	assert(str2ipaddr(address, &nh->tunnel_src) == 0);
	nh->tunnel_src_status = NEXTHOP_TUNNEL_SRC_SET;
}

/* Every way of telling two nexthops apart agrees: same, cmp, cmp_basic, hash */
static void assert_distinct(const struct nexthop *nh1, const struct nexthop *nh2, bool distinct)
{
	assert(nexthop_same(nh1, nh2) == !distinct);
	assert(nexthop_same_no_weight(nh1, nh2) == !distinct);
	assert(nexthop_same_no_ifindex(nh1, nh2) == !distinct);
	assert((nexthop_cmp(nh1, nh2) != 0) == distinct);
	assert((nexthop_cmp(nh1, nh2) > 0) == (nexthop_cmp(nh2, nh1) < 0));
	assert((nexthop_cmp_basic(nh1, nh2) != 0) == distinct);
	if (!distinct)
		assert(nexthop_hash(nh1) == nexthop_hash(nh2));
	else
		assert(nexthop_hash(nh1) != nexthop_hash(nh2));
}

static char *vty_text(const struct nexthop *nh)
{
	struct vty *vty = vty_new();
	char *out;

	vty->type = VTY_TERM;
	nexthop_vty_helper(vty, nh, false, AF_INET);
	out = buffer_getstr(vty->obuf);
	vty_close(vty);
	return out;
}

static const char *json_string(const struct nexthop *nh, const char *key, char *buf, size_t size)
{
	json_object *json = json_object_new_object();
	json_object *value;
	const char *ret = NULL;

	nexthop_json_helper(json, nh, false, AF_INET, false);
	if (json_object_object_get_ex(json, key, &value)) {
		strlcpy(buf, json_object_get_string(value), size);
		ret = buf;
	}
	json_object_free(json);
	return ret;
}

/*
 * The tunnel source of an EVPN nexthop: a nexthop that differs from another
 * only in its tunnel source or in why it has none is a different one, for
 * every comparison and for the hash, and a copy keeps both.
 */
static void test_tunnel_src(void)
{
	struct nexthop *nh1 = evpn_nexthop();
	struct nexthop *nh2 = evpn_nexthop();
	struct nexthop *copy;
	char buf[128];
	char *text;

	/* neither resolved */
	assert_distinct(nh1, nh2, false);

	/* a source on one of them */
	set_tunnel_src(nh1, "10.10.10.1");
	assert_distinct(nh1, nh2, true);

	/* the same source on both */
	set_tunnel_src(nh2, "10.10.10.1");
	assert_distinct(nh1, nh2, false);

	/* another source, another family */
	set_tunnel_src(nh2, "10.10.11.1");
	assert_distinct(nh1, nh2, true);
	set_tunnel_src(nh2, "2001:db8::1");
	assert_distinct(nh1, nh2, true);

	/* no source on either, for different reasons */
	set_tunnel_src(nh1, NULL);
	set_tunnel_src(nh2, NULL);
	nh1->tunnel_src_status = NEXTHOP_TUNNEL_SRC_NO_LOCAL_ADDRESS;
	nh2->tunnel_src_status = NEXTHOP_TUNNEL_SRC_FAMILY_MISMATCH;
	assert_distinct(nh1, nh2, true);
	nh2->tunnel_src_status = NEXTHOP_TUNNEL_SRC_NO_LOCAL_ADDRESS;
	assert_distinct(nh1, nh2, false);

	/* the copies keep the source and its status */
	set_tunnel_src(nh1, "2001:db8::1");
	copy = nexthop_dup(nh1, NULL);
	assert_distinct(nh1, copy, false);
	assert(copy->tunnel_src_status == NEXTHOP_TUNNEL_SRC_SET);
	assert(ipaddr_is_same(&copy->tunnel_src, &nh1->tunnel_src));
	nexthop_free(copy);
	copy = nexthop_dup_no_recurse(nh2, NULL);
	assert_distinct(nh2, copy, false);
	assert(copy->tunnel_src_status == NEXTHOP_TUNNEL_SRC_NO_LOCAL_ADDRESS);
	nexthop_free(copy);

	/*
	 * A lookup by the forwarding fields alone (a kernel notification, a
	 * state key) carries no encapsulation: it matches whatever the source.
	 */
	assert(nexthop_same_no_labels(nh1, nh2));

	/* the show output */
	set_tunnel_src(nh1, "10.10.10.1");
	text = vty_text(nh1);
	assert(strstr(text, ", tunnel source 10.10.10.1"));
	XFREE(MTYPE_TMP, text);
	assert(!strcmp(json_string(nh1, "tunnelSource", buf, sizeof(buf)), "10.10.10.1"));
	assert(!strcmp(json_string(nh1, "tunnelSourceStatus", buf, sizeof(buf)), "set"));

	text = vty_text(nh2);
	assert(strstr(text, ", no tunnel source (the VXLAN device has no local address)"));
	XFREE(MTYPE_TMP, text);
	assert(!json_string(nh2, "tunnelSource", buf, sizeof(buf)));
	assert(!strcmp(json_string(nh2, "tunnelSourceStatus", buf, sizeof(buf)),
		       "no-local-address"));

	/* a nexthop zebra did not resolve as VXLAN shows nothing of it */
	nh2->tunnel_src_status = NEXTHOP_TUNNEL_SRC_NONE;
	text = vty_text(nh2);
	assert(!strstr(text, "tunnel source"));
	XFREE(MTYPE_TMP, text);
	assert(!json_string(nh2, "tunnelSourceStatus", buf, sizeof(buf)));

	nexthop_free(nh1);
	nexthop_free(nh2);
}

/*
 * The VRF the owner named for an EVPN nexthop: a nexthop that differs from
 * another only in it resolves from another VRF, so it is a different one
 * for every comparison and for the hash, and a copy keeps it. zebra moving
 * the nexthop onto a device of another VRF (vrf_id) does not change it.
 */
static void test_named_vrf(void)
{
	struct nexthop *nh1 = evpn_nexthop();
	struct nexthop *nh2 = evpn_nexthop();
	struct nexthop *copy;
	char buf[128];

	/* both named the default VRF */
	assert_distinct(nh1, nh2, false);

	/* named another VRF */
	nh1->named_vrf_id = 5;
	assert_distinct(nh1, nh2, true);
	nh2->named_vrf_id = 6;
	assert_distinct(nh1, nh2, true);
	nh2->named_vrf_id = 5;
	assert_distinct(nh1, nh2, false);

	/* resolved onto the same device, still named apart */
	nh1->vrf_id = nh2->vrf_id = VRF_DEFAULT;
	nh1->ifindex = nh2->ifindex = 48;
	nh2->named_vrf_id = 6;
	assert_distinct(nh1, nh2, true);

	/* the copies keep it */
	copy = nexthop_dup(nh1, NULL);
	assert_distinct(nh1, copy, false);
	assert(copy->named_vrf_id == 5);
	nexthop_free(copy);
	copy = nexthop_dup_no_recurse(nh2, NULL);
	assert_distinct(nh2, copy, false);
	assert(copy->named_vrf_id == 6);
	nexthop_free(copy);

	/* and with the L3 instance that it names in that VRF */
	nh2->named_vrf_id = 5;
	SET_FLAG(nh1->flags, NEXTHOP_FLAG_EVPN_NAMED);
	assert_distinct(nh1, nh2, true);
	SET_FLAG(nh2->flags, NEXTHOP_FLAG_EVPN_NAMED);
	assert_distinct(nh1, nh2, false);
	nh1->named_own = evpn_wire_id_vni(5000);
	assert_distinct(nh1, nh2, true);
	nh2->named_own = evpn_wire_id_vni(6000);
	assert_distinct(nh1, nh2, true);
	copy = nexthop_dup(nh1, NULL);
	assert_distinct(nh1, copy, false);
	assert(copy->named_own.vni == 5000);
	nexthop_free(copy);

	/* a lookup by the forwarding fields alone matches whatever was named */
	assert(nexthop_same_no_labels(nh1, nh2));

	/* JSON names it for an EVPN nexthop zebra moved to another VRF */
	SET_FLAG(nh1->flags, NEXTHOP_FLAG_EVPN);
	assert(json_string(nh1, "namedVrf", buf, sizeof(buf)));
	nh1->vrf_id = 5;
	assert(!json_string(nh1, "namedVrf", buf, sizeof(buf)));

	nexthop_free(nh1);
	nexthop_free(nh2);
}

int main(int argc, char **argv)
{
	if (argc >= 2 && !strcmp("-v", argv[1]))
		verbose = true;
	test_run_first();
	printf("Simple test passed.\n");
	test_tunnel_src();
	printf("Tunnel source test passed.\n");
	test_named_vrf();
	printf("Named VRF test passed.\n");
}
