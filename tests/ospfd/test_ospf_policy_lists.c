// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The lists that ospfd's configuration names. An area with a filter-list is
 * configured and stays, whatever else of it goes. The neighbor filter of an
 * address is the one configured for that address, or else the one of its
 * interface: a change of either never puts the other in its place.
 *
 * Here PERMIT is a prefix-list without an entry, which permits every
 * neighbor, and ABSENT is defined by nothing, so it permits none.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "command.h"
#include "frrevent.h"
#include "if.h"
#include "log.h"
#include "plist.h"
#include "policy_object.h"
#include "prefix.h"
#include "privs.h"
#include "vrf.h"
#include "vty.h"
#include "zclient.h"

#include "ospfd/ospfd.h"
#include "ospfd/ospf_interface.h"
#include "ospfd/ospf_ism.h"
#include "ospfd/ospf_lsa.h"
#include "ospfd/ospf_lsdb.h"
#include "ospfd/ospf_neighbor.h"
#include "ospfd/ospf_nsm.h"
#include "ospfd/ospf_packet.h"
#include "ospfd/ospf_vty.h"

struct event_loop *master;

/* Referenced by ospfd objects that are linked in but not exercised here. */
struct zebra_privs_t ospfd_privs;

static struct vty *vty;
static int failed;

static void check(const char *what, bool ok)
{
	printf("%s: %s\n", what, ok ? "OK" : "failed!");
	if (!ok)
		failed++;
}

static void run(const char *command)
{
	int ret = cmd_execute(vty, command, NULL, 0);

	if (ret == CMD_SUCCESS)
		return;
	printf("   \"%s\": %d\n", command, ret);
	failed++;
}

static void area_cases(struct ospf *ospf)
{
	struct in_addr area_id;

	inet_aton("0.0.0.1", &area_id);
	vty->node = OSPF_NODE;
	VTY_PUSH_CONTEXT(OSPF_NODE, ospf);

	run("area 0.0.0.1 filter-list prefix ABSENT in");
	run("area 0.0.0.1 filter-list prefix ABSENT out");
	ospf_area_check_free(ospf, area_id);
	check("an area with two filter-lists stays",
	      ospf_area_lookup_by_area_id(ospf, area_id) != NULL);
	run("no area 0.0.0.1 filter-list prefix ABSENT in");
	ospf_area_check_free(ospf, area_id);
	check("an area with one filter-list stays",
	      ospf_area_lookup_by_area_id(ospf, area_id) != NULL);
	run("no area 0.0.0.1 filter-list prefix ABSENT out");
	check("an area whose last filter-list goes, goes with it",
	      ospf_area_lookup_by_area_id(ospf, area_id) == NULL);
}

static void add_neighbor(struct ospf_interface *oi, const char *addr, const char *rid)
{
	struct ospf_header ospfh = {};
	struct ip iph = {};
	struct prefix p = {};
	struct ospf_neighbor *nbr;

	ospfh.version = OSPF_VERSION;
	ospfh.type = OSPF_MSG_HELLO;
	ospfh.area_id = oi->area->area_id;
	ospfh.auth_type = htons(OSPF_AUTH_NULL);
	inet_aton(rid, &ospfh.router_id);
	inet_aton(addr, &iph.ip_src);
	p.family = AF_INET;
	p.prefixlen = IPV4_MAX_BITLEN;
	p.u.prefix4 = iph.ip_src;

	nbr = ospf_nbr_get(oi, &ospfh, &iph, &p);
	OSPF_NSM_EVENT_EXECUTE(nbr, NSM_HelloReceived);
}

/* Whether a neighbor on oi outlives the command, which applies the filter to it. */
static bool admits(struct ospf_interface *oi, const char *command)
{
	struct ospf_neighbor *nbr;
	struct in_addr rid;

	add_neighbor(oi, "10.0.0.2", "192.0.2.2");
	run(command);
	inet_aton("192.0.2.2", &rid);
	nbr = ospf_nbr_lookup_by_routerid(oi->nbrs, &rid);
	if (!nbr)
		return false;
	OSPF_NSM_EVENT_EXECUTE(nbr, NSM_KillNbr);
	return true;
}

static void neighbor_filter_cases(struct ospf_interface *oi)
{
	struct interface *ifp = oi->ifp;

	prefix_list_get(AFI_IP, POLICY_SPACE_CONFIG, "PERMIT");
	vty->node = INTERFACE_NODE;
	VTY_PUSH_CONTEXT(INTERFACE_NODE, ifp);

	check("a filter of the interface permits", admits(oi, "ip ospf neighbor-filter PERMIT"));
	check("a filter whose list is not defined permits no neighbor",
	      !admits(oi, "ip ospf neighbor-filter ABSENT"));
	check("a filter of the address goes before the one of the interface",
	      admits(oi, "ip ospf neighbor-filter PERMIT 10.0.0.1"));
	check("a change of the interface's filter leaves the one of the address",
	      admits(oi, "ip ospf neighbor-filter ABSENT"));
	run("ip ospf neighbor-filter ABSENT 10.0.0.1");
	run("ip ospf neighbor-filter PERMIT");
	check("without a filter of the address the one of the interface is back",
	      admits(oi, "no ip ospf neighbor-filter ABSENT 10.0.0.1"));
	check("without any filter every neighbor is permitted",
	      admits(oi, "no ip ospf neighbor-filter PERMIT"));
}

int main(int argc, char **argv)
{
	struct ospf_interface *oi;
	struct ospf_area *area;
	struct interface *ifp;
	struct prefix *p;
	struct ospf *ospf;

	master = event_master_create(NULL);
	cmd_init(1);
	vty_init(master, false);
	zlog_aux_init("NONE: ", LOG_ERR);
	vrf_init(NULL, NULL, NULL, NULL);
	prefix_list_init();
	ospf_master_init(master);
	ospf_if_init();
	ospf_vty_init();
	vty = vty_new();

	ospf = ospf_new_alloc(0, VRF_DEFAULT_NAME);
	inet_aton("192.0.2.1", &ospf->router_id);
	ospf->fd = socket(AF_INET, SOCK_DGRAM, 0); /* the loop never runs: writes stay queued */
	assert(ospf->fd >= 0);
	ospf_zclient = zclient_new(master, &zclient_options_default, NULL, 0);
	area = ospf_area_get(ospf, (struct in_addr){ .s_addr = OSPF_AREA_BACKBONE });

	ifp = if_get_by_name("eth0", VRF_DEFAULT, VRF_DEFAULT_NAME);
	ifp->flags = IFF_UP | IFF_RUNNING;
	ifp->mtu = 1500;
	p = prefix_new();
	assert(str2prefix("10.0.0.1/24", p));
	oi = ospf_if_new(ospf, ifp, p);
	oi->area = area;
	oi->connected = connected_new();
	oi->connected->ifp = ifp;
	oi->connected->address = p;
	oi->type = OSPF_IFTYPE_POINTOPOINT;
	oi->state = ISM_PointToPoint;
	ospf_nbr_add_self(oi, ospf->router_id);
	/* the commands of an instance that runs, here without its sockets */
	ospf->oi_running = 1;

	area_cases(ospf);
	neighbor_filter_cases(oi);
	fflush(stdout);
	return failed ? 1 : 0;
}
