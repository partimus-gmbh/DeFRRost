// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * A nexthop resolved through another one (zebra/zebra_nhg.c,
 * nexthop_set_resolved()): what it takes over from the nexthop it resolves
 * through.
 *
 * A route whose gateway another route reaches resolves to that route's
 * nexthops. The nexthop built for it leaves the way the resolving nexthop
 * does: its device, its gateway, its labels and, for a downstream VNI
 * nexthop, the tunnel source zebra resolved for it and the VRF its owner
 * named. It is then the same nexthop as the resolving one, so it finds the
 * resolving route's group and goes to the kernel with the same source.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <linux/rtnetlink.h>

#include "lib/frrevent.h"
#include "lib/nexthop.h"
#include "lib/privs.h"

#include "zebra/rib.h"
#include "zebra/zebra_nhg.h"
#include "zebra/zebra_router.h"

struct zebra_privs_t zserv_privs;
uint32_t rt_table_main_id = RT_TABLE_MAIN;
uint32_t rcvbufsize = 128 * 1024;

void zebra_main_router_started(void)
{
}

void zebra_finalize(struct event *event)
{
	_exit(1);
}

static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

#define VXLAN_IFINDEX 48
#define NAMED_VRF     5

/*
 * The nexthop of a downstream VNI route as zebra resolved it: the remote
 * VTEP on the VXLAN device, VNI 3000, the tunnel source and its status
 */
static struct nexthop *dvni_nexthop(const char *vtep, const char *source,
				    enum nexthop_tunnel_src_status status)
{
	struct nexthop *nh = nexthop_new();
	struct ipaddr gate;
	mpls_label_t vni;

	assert(str2ipaddr(vtep, &gate) == 0);
	if (IS_IPADDR_V4(&gate)) {
		nh->type = NEXTHOP_TYPE_IPV4_IFINDEX;
		nh->gate.ipv4 = gate.ipaddr_v4;
	} else {
		nh->type = NEXTHOP_TYPE_IPV6_IFINDEX;
		nh->gate.ipv6 = gate.ipaddr_v6;
	}
	nh->ifindex = VXLAN_IFINDEX;
	nh->vrf_id = VRF_DEFAULT;
	nh->weight = 1;
	SET_FLAG(nh->flags, NEXTHOP_FLAG_ACTIVE | NEXTHOP_FLAG_ONLINK | NEXTHOP_FLAG_EVPN);
	vni2label(3000, &vni);
	nexthop_add_labels(nh, ZEBRA_LSP_EVPN, 1, &vni);
	nh->named_vrf_id = NAMED_VRF;
	if (source)
		assert(str2ipaddr(source, &nh->tunnel_src) == 0);
	nh->tunnel_src_status = status;
	return nh;
}

/* A route's gateway that newhop's route reaches */
static struct nexthop *gateway_nexthop(const char *gateway)
{
	struct nexthop *nh = nexthop_new();
	struct ipaddr gate;

	assert(str2ipaddr(gateway, &gate) == 0);
	if (IS_IPADDR_V4(&gate)) {
		nh->type = NEXTHOP_TYPE_IPV4;
		nh->gate.ipv4 = gate.ipaddr_v4;
	} else {
		nh->type = NEXTHOP_TYPE_IPV6;
		nh->gate.ipv6 = gate.ipaddr_v6;
	}
	nh->vrf_id = NAMED_VRF;
	nh->weight = 1;
	return nh;
}

/*
 * Resolve a gateway nexthop through newhop: the nexthop built is the same
 * nexthop as newhop for every comparison and the hash, and carries newhop's
 * tunnel source, its status and the VRF newhop's owner named.
 */
static bool resolves_as(afi_t afi, const char *gateway, struct nexthop *newhop)
{
	struct nexthop *parent = gateway_nexthop(gateway);
	struct nexthop *resolved;
	bool ok;

	resolved = nexthop_set_resolved(afi, newhop, parent, NULL, 0);
	ok = resolved == parent->resolved && resolved->rparent == parent &&
	     resolved->tunnel_src_status == newhop->tunnel_src_status &&
	     ipaddr_is_same(&resolved->tunnel_src, &newhop->tunnel_src) &&
	     resolved->named_vrf_id == newhop->named_vrf_id && nexthop_same(resolved, newhop) &&
	     nexthop_hash(resolved) == nexthop_hash(newhop);
	if (!ok) {
		char rbuf[INET6_ADDRSTRLEN], nbuf[INET6_ADDRSTRLEN];

		fprintf(stderr,
			"  resolved: source %s status %s named %u, same %d; newhop: source %s status %s named %u\n",
			ipaddr2str(&resolved->tunnel_src, rbuf, sizeof(rbuf)),
			nexthop_tunnel_src_status2str(resolved->tunnel_src_status),
			resolved->named_vrf_id, nexthop_same(resolved, newhop),
			ipaddr2str(&newhop->tunnel_src, nbuf, sizeof(nbuf)),
			nexthop_tunnel_src_status2str(newhop->tunnel_src_status),
			newhop->named_vrf_id);
	}
	nexthop_free(parent);
	nexthop_free(newhop);
	return ok;
}

int main(int argc, char **argv)
{
	struct nexthop *newhop;

	check("through an IPv4 downstream VNI nexthop: its tunnel source and named VRF",
	      resolves_as(AFI_IP, "203.0.120.1",
			  dvni_nexthop("10.10.10.2", "10.10.10.1", NEXTHOP_TUNNEL_SRC_SET)));
	check("through an IPv6 downstream VNI nexthop: its tunnel source and named VRF",
	      resolves_as(AFI_IP6, "2001:db8:120::1",
			  dvni_nexthop("2001:db8:ff::5", "2001:db8:ff::4", NEXTHOP_TUNNEL_SRC_SET)));
	check("through an IPv4 mapped VTEP: the IPv4 tunnel source",
	      resolves_as(AFI_IP6, "2001:db8:120::1",
			  dvni_nexthop("::ffff:10.10.10.2", "10.10.10.1", NEXTHOP_TUNNEL_SRC_SET)));
	check("through a downstream VNI nexthop without a source: why it has none",
	      resolves_as(AFI_IP, "203.0.120.1",
			  dvni_nexthop("10.10.10.2", NULL, NEXTHOP_TUNNEL_SRC_NO_LOCAL_ADDRESS)));

	newhop = gateway_nexthop("10.0.0.2");
	newhop->ifindex = 2;
	newhop->type = NEXTHOP_TYPE_IPV4_IFINDEX;
	newhop->vrf_id = VRF_DEFAULT;
	SET_FLAG(newhop->flags, NEXTHOP_FLAG_ACTIVE);
	check("through a plain nexthop: no tunnel source, no named VRF",
	      resolves_as(AFI_IP, "203.0.113.1", newhop));

	return failed;
}
