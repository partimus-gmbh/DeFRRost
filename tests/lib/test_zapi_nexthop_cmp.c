// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * zapi_nexthop_cmp() says two zapi nexthops are the same nexthop only
 * where they forward the same way: the same gateway, interface and VRF,
 * and the same labels, all of each label and of the same kind (an MPLS
 * label is no VNI of the same number).
 */

#include <zebra.h>

#include "lib/memory.h"
#include "lib/mpls.h"
#include "lib/zclient.h"

static bool all_ok = true;

static void result(const char *what, bool ok)
{
	printf("%s: %s\n", what, ok ? "OK" : "failed");
	if (!ok)
		all_ok = false;
}

/* an EVPN nexthop to the VTEP 10.0.0.2 on ifindex 5 with the VNI vni */
static void evpn_nexthop(struct zapi_nexthop *nh, mpls_label_t vni)
{
	zapi_nexthop_init(nh);
	nh->type = NEXTHOP_TYPE_IPV4_IFINDEX;
	nh->vrf_id = VRF_DEFAULT;
	nh->ifindex = 5;
	inet_pton(AF_INET, "10.0.0.2", &nh->gate.ipv4);
	SET_FLAG(nh->flags,
		 ZAPI_NEXTHOP_FLAG_EVPN | ZAPI_NEXTHOP_FLAG_ONLINK | ZAPI_NEXTHOP_FLAG_LABEL);
	nh->label_type = ZEBRA_LSP_EVPN;
	nh->label_num = 1;
	nh->labels[0] = vni;
}

/* an EVPN next hop that names its L3 instance, 0 for none */
static struct zapi_nexthop named(vni_t own, vni_t target)
{
	struct zapi_nexthop nh;

	evpn_nexthop(&nh, 0);
	UNSET_FLAG(nh.flags, ZAPI_NEXTHOP_FLAG_LABEL);
	nh.label_num = 0;
	nh.label_type = ZEBRA_LSP_NONE;
	SET_FLAG(nh.flags, ZAPI_NEXTHOP_FLAG_EVPN_NAMED);
	nh.evpn.own = evpn_wire_id_vni(own);
	nh.evpn.target = evpn_wire_id_vni(target);
	nh.ifindex = 0;
	return nh;
}

static bool sent_and_read(struct zapi_nexthop *nh, struct zapi_nexthop *back)
{
	struct stream *s = stream_new(512);
	bool ok = !zapi_nexthop_encode(s, nh, 0, 0) && !zapi_nexthop_decode(s, back, 0, 0) &&
		  !STREAM_READABLE(s);

	stream_free(s);
	return ok;
}

static void test_names(void)
{
	static const vni_t vni[] = { 0, 3000, 3256 };
	struct zapi_nexthop unnamed, back, one, two;
	bool order = true, round = true;
	unsigned int i, j;

	evpn_nexthop(&unnamed, 0);
	unnamed.ifindex = 0;
	unnamed.label_num = 0;
	unnamed.label_type = ZEBRA_LSP_NONE;
	for (i = 0; i < 9; i++) {
		one = named(vni[i % 3], vni[i / 3]);
		for (j = 0; j < 9; j++) {
			int cmp;

			two = named(vni[j % 3], vni[j / 3]);
			cmp = zapi_nexthop_cmp(&one, &two);
			order = order && !cmp == (i == j) &&
				(cmp < 0) == (zapi_nexthop_cmp(&two, &one) > 0);
		}
		order = order && zapi_nexthop_cmp(&one, &unnamed) > 0 &&
			zapi_nexthop_cmp(&unnamed, &one) < 0;
		round = round && sent_and_read(&one, &back) == !!i &&
			(!i || !zapi_nexthop_cmp(&one, &back));
	}
	result("a name with another part is another nexthop, and one without a name", order);
	result("a name is read as it was sent, one that says nothing is refused", round);

	one = named(3000, 0);
	SET_FLAG(one.flags, ZAPI_NEXTHOP_FLAG_LABEL);
	one.label_type = ZEBRA_LSP_EVPN;
	one.label_num = 1;
	result("a nexthop with a name and a label is refused", !sent_and_read(&one, &back));
	one = named(3000, 0);
	one.type = NEXTHOP_TYPE_IPV4;
	result("a gateway with a name is refused", !sent_and_read(&one, &back));
	one = named(3000, 0);
	one.ifindex = 7;
	result("an interface with a name is refused", !sent_and_read(&one, &back));
}

int main(int argc, char **argv)
{
	struct zapi_nexthop a, b;

	evpn_nexthop(&a, 3000);
	evpn_nexthop(&b, 3000);
	result("the same VNI is the same nexthop", zapi_nexthop_cmp(&a, &b) == 0);

	/* 3000 and 3256 have the same lowest byte */
	evpn_nexthop(&b, 3256);
	result("VNIs that differ above the lowest byte differ",
	       zapi_nexthop_cmp(&a, &b) != 0 && zapi_nexthop_cmp(&b, &a) != 0);

	evpn_nexthop(&b, 3000);
	b.label_type = ZEBRA_LSP_BGP;
	result("an MPLS label is no VNI of the same number",
	       zapi_nexthop_cmp(&a, &b) != 0 && zapi_nexthop_cmp(&b, &a) != 0);

	evpn_nexthop(&b, 3000);
	b.labels[0] = 3000;
	b.label_num = 0;
	result("a nexthop without a label is no labelled one", zapi_nexthop_cmp(&a, &b) != 0);

	/*
	 * A count beyond the label array, as a caller may hand the route
	 * encoder, which sorts before it refuses such a nexthop: the
	 * comparison reads the array and nothing past it (each nexthop in an
	 * allocation of its own size, so a read past it is one past the
	 * allocation).
	 */
	struct zapi_nexthop *c = XMALLOC(MTYPE_TMP, sizeof(*c));
	struct zapi_nexthop *d = XMALLOC(MTYPE_TMP, sizeof(*d));

	evpn_nexthop(c, 3000);
	c->label_num = UINT8_MAX;
	*d = *c;
	result("a count beyond the labels compares the labels alone", zapi_nexthop_cmp(c, d) == 0);
	XFREE(MTYPE_TMP, c);
	XFREE(MTYPE_TMP, d);

	test_names();

	return all_ok ? 0 : 1;
}
