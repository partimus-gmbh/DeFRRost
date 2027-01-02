// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The EVPN labels of a route's nexthops (zebra/zebra_nhg.c,
 * nexthop_list_set_evpn_dvni()): what it finds and what it does to them.
 *
 * A route whose nexthops carry no EVPN label is no EVPN route: the list
 * stays as it is and nothing of it changed. Labels that all are the L3VNI
 * of the route's VRF make an ordinary EVPN route: they are removed, which
 * changes the route. A label of another VNI makes downstream VNI nexthops,
 * which keep their labels.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <linux/rtnetlink.h>

#include "lib/frrevent.h"
#include "lib/nexthop.h"
#include "lib/nexthop_group.h"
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

#define VRF_L3VNI 1000

/* A gateway nexthop, with an EVPN label of vni or an MPLS label, or none */
static struct nexthop *gateway(const char *address, enum lsp_types_t type, uint32_t label)
{
	struct nexthop *nh = nexthop_new();
	mpls_label_t value;

	nh->type = NEXTHOP_TYPE_IPV4_IFINDEX;
	assert(inet_pton(AF_INET, address, &nh->gate.ipv4) == 1);
	nh->ifindex = 2;
	SET_FLAG(nh->flags, NEXTHOP_FLAG_ONLINK);
	if (type == ZEBRA_LSP_EVPN) {
		vni2label(label, &value);
		nexthop_add_labels(nh, type, 1, &value);
	} else if (type != ZEBRA_LSP_NONE) {
		value = label;
		nexthop_add_labels(nh, type, 1, &value);
	}
	return nh;
}

static unsigned int labelled(const struct nexthop_group *nhg)
{
	const struct nexthop *nh;
	unsigned int n = 0;

	for (nh = nhg->nexthop; nh; nh = nh->next)
		if (nh->nh_label && nh->nh_label->num_labels)
			n++;
	return n;
}

/*
 * The list of two nexthops, the first with label first, the second with
 * label second (0 none), in a route whose VRF has the L3VNI vrf_l3vni:
 * the result, and how many nexthops keep a label after it
 */
static bool finds(enum lsp_types_t type, uint32_t first, uint32_t second, vni_t vrf_l3vni,
		  enum nhg_evpn_labels expected, unsigned int keep)
{
	struct nexthop_group nhg = {};
	enum nhg_evpn_labels result;
	unsigned int left;

	nhg.nexthop = gateway("10.10.10.2", first ? type : ZEBRA_LSP_NONE, first);
	nhg.nexthop->next = gateway("10.10.10.3", second ? type : ZEBRA_LSP_NONE, second);
	nhg.nexthop->next->prev = nhg.nexthop;
	result = nexthop_list_set_evpn_dvni(&nhg, vrf_l3vni);
	left = labelled(&nhg);
	nexthops_free(nhg.nexthop);
	if (result == expected && left == keep)
		return true;
	fprintf(stderr, "  result %d, %u labelled left; expected %d, %u\n", result, left, expected,
		keep);
	return false;
}

int main(int argc, char **argv)
{
	check("no label: not an EVPN list, nothing changed",
	      finds(ZEBRA_LSP_EVPN, 0, 0, VRF_L3VNI, NHG_EVPN_LABELS_NONE, 0));
	check("no label, the route's VRF without an L3VNI: nothing changed",
	      finds(ZEBRA_LSP_EVPN, 0, 0, 0, NHG_EVPN_LABELS_NONE, 0));
	check("MPLS labels: not an EVPN list, the labels stay",
	      finds(ZEBRA_LSP_BGP, 16, 17, VRF_L3VNI, NHG_EVPN_LABELS_NONE, 2));
	check("the first nexthop without a label decides: not an EVPN list",
	      finds(ZEBRA_LSP_EVPN, 0, 3000, VRF_L3VNI, NHG_EVPN_LABELS_NONE, 1));
	check("every label the VRF's L3VNI: removed, the route changed",
	      finds(ZEBRA_LSP_EVPN, VRF_L3VNI, VRF_L3VNI, VRF_L3VNI, NHG_EVPN_LABELS_REMOVED, 0));
	check("a label of another VNI: downstream VNI, every label stays",
	      finds(ZEBRA_LSP_EVPN, VRF_L3VNI, 3000, VRF_L3VNI, NHG_EVPN_LABELS_DVNI, 2));
	check("a label in a VRF without an L3VNI: downstream VNI, the label stays",
	      finds(ZEBRA_LSP_EVPN, 3000, 0, 0, NHG_EVPN_LABELS_DVNI, 1));

	return failed;
}
