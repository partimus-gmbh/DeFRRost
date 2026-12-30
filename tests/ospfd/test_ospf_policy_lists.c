// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The lists that ospfd's configuration names. An area with a filter-list is
 * configured and stays, whatever else of it goes. The neighbor filter of an
 * address is the one configured for that address, or else the one of its
 * interface: a change of either never puts the other in its place.
 *
 * Here PERMIT is a prefix-list that has every neighbor, EMPTY has none, and
 * ABSENT is defined by nothing, so it permits none either.
 *
 * What a commit changes of the policies that the configuration names is done
 * once, behind the commit and for who names it: the task of an area border
 * router for the lists of its areas, the neighbors of an interface for its
 * filter, the redistributed routes for a policy or a list in it.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "command.h"
#include "debug.h"
#include "filter.h"
#include "frrevent.h"
#include "if.h"
#include "lib_vty.h"
#include "log.h"
#include "northbound.h"
#include "policy_chain.h"
#include "policy_hold.h"
#include "policy_hold_engines.h"
#include "policy_object.h"
#include "prefix.h"
#include "printfrr.h"
#include "privs.h"
#include "vrf.h"
#include "vty.h"
#include "zclient.h"

#include "ospfd/ospfd.h"
#include "ospfd/ospf_abr.h"
#include "ospfd/ospf_asbr.h"
#include "ospfd/ospf_interface.h"
#include "ospfd/ospf_ism.h"
#include "ospfd/ospf_lsa.h"
#include "ospfd/ospf_lsdb.h"
#include "ospfd/ospf_neighbor.h"
#include "ospfd/ospf_nsm.h"
#include "ospfd/ospf_packet.h"
#include "ospfd/ospf_policy_bind.h"
#include "ospfd/ospf_policy_clauses.h"
#include "ospfd/ospf_vty.h"
#include "ospfd/ospf_zebra.h"

#include "tests/ospfd/policy_bind_test.h"
#include "tests/ospfd/test_ospf_policy_lists.h"

struct event_loop *master;

/* Referenced by ospfd objects that are linked in but not exercised here. */
struct zebra_privs_t ospfd_privs;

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

	prefixes_edit("PERMIT", "10.0.0.0/8");
	prefixes_edit("EMPTY", NULL);
	check("a list with a prefix and one without", commits());
	vty->node = INTERFACE_NODE;
	VTY_PUSH_CONTEXT(INTERFACE_NODE, ifp);

	check("a filter of the interface permits", admits(oi, "ip ospf neighbor-filter PERMIT"));
	check("a filter whose list is not defined permits no neighbor",
	      !admits(oi, "ip ospf neighbor-filter ABSENT"));
	check("a filter whose list is empty permits no neighbor",
	      !admits(oi, "ip ospf neighbor-filter EMPTY"));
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

/* The tasks of area border routers and the walks over neighbors since the last commit. */
static unsigned int tasks, walks;
static const struct ospf *task_of;

void __wrap_ospf_schedule_abr_task(struct ospf *ospf)
{
	tasks++;
	task_of = ospf;
}

void __wrap_ospf_intf_neighbor_filter_apply(struct ospf_interface *oi)
{
	walks++;
	__real_ospf_intf_neighbor_filter_apply(oi);
}

/* The commit of what was edited has this many tasks and walks, and goes over the routes or not. */
static bool gives(struct ospf *ospf, unsigned int want_tasks, unsigned int want_walks,
		  bool want_routes)
{
	bool routes, ok;

	event_cancel(&ospf->t_distribute_update);
	tasks = walks = 0;
	task_of = NULL;
	ok = commits();
	routes = event_is_scheduled(ospf->t_distribute_update);
	printf("   %u tasks, %u walks, routes: %s\n", tasks, walks, routes ? "yes" : "no");
	return ok && tasks == want_tasks && walks == want_walks && routes == want_routes;
}

static void commit_cases(struct ospf *ospf, struct ospf_interface *oi)
{
	struct ospf_area *area = oi->area;
	struct in_addr nexthop = { .s_addr = INADDR_ANY };
	struct ospf *other;
	struct in_addr rid;
	struct prefix_ipv4 p;

	check("commit: a step for the policies, a hook for access lists",
	      policy_hold_has_step() && access_list_hooked());

	/* a route is redistributed by MAP, a second instance names no list */
	assert(str2prefix_ipv4("10.1.0.0/24", &p));
	assert(ospf_external_info_add(ospf, ZEBRA_ROUTE_STATIC, 0, p, 0, nexthop, 0, 0));
	ospf_policy_bind(&ospf_redist_add(ospf, ZEBRA_ROUTE_STATIC, 0)->policy, "MAP");
	other = ospf_new_alloc(0, "other");
	listnode_add(om->ospf, ospf);
	listnode_add(om->ospf, other);
	SET_FLAG(ospf->flags, OSPF_FLAG_ABR);
	SET_FLAG(other->flags, OSPF_FLAG_ABR);
	ospf_prefixes_bind(&area->prefixes_in, "IN");
	ospf_prefixes_bind(&area->prefixes_out, "OUT");
	ospf_area_import_list_set(ospf, area, "ACCESS");
	run("ip ospf neighbor-filter NEIGHBORS");

	prefixes_edit("IN", "10.0.0.2/32");
	prefixes_edit("OUT", "10.0.0.2/32");
	check("commit: two lists of an area are one task", gives(ospf, 1, 0, false));
	check("commit: an instance that names no list has no task", task_of == ospf);

	prefixes_edit("UNUSED", "10.0.0.2/32");
	check("commit: a prefix list that nothing names does nothing", gives(ospf, 0, 0, false));

	prefixes_edit("NEIGHBORS", "10.0.0.2/32");
	check("commit: the list of an interface is one walk over its neighbors",
	      gives(ospf, 0, 1, false));
	add_neighbor(oi, "10.0.0.2", "192.0.2.2");
	prefixes_edit("NEIGHBORS", "10.0.0.3/32");
	prefixes_edit("IN", "10.0.0.3/32");
	inet_aton("192.0.2.2", &rid);
	check("commit: a neighbor that the list denies now goes",
	      gives(ospf, 1, 1, false) && !ospf_nbr_lookup_by_routerid(oi->nbrs, &rid));

	policy_edit("MAP", "ten", "action/tag", "7");
	check("commit: a policy that arrives is for the routes", gives(ospf, 0, 0, true));
	prefixes_edit("ROUTES", "10.0.0.2/32");
	policy_edit("MAP", "ten", "from/prefix-list", "ROUTES");
	check("commit: a policy that changes is for the routes", gives(ospf, 0, 0, true));
	prefixes_edit("ROUTES", "10.0.0.3/32");
	check("commit: a prefix list in the policy is for the routes", gives(ospf, 0, 0, true));

	access_edit("ipv4", "UNUSED", "10.0.0.2/32", "permit");
	check("commit: an access list that nothing names does nothing", gives(ospf, 0, 0, false));
	access_edit("ipv4", "ACCESS", "10.0.0.2/32", "permit");
	check("commit: an access list of an area is one task", gives(ospf, 1, 0, false));
	policy_edit("ASKED", "ten", "from/tag", "7");
	policy_edit("MAP", "ten", "from/policy", "ASKED");
	check("commit: a policy that the policy asks arrives with it", gives(ospf, 0, 0, true));
	policy_edit("ASKED", "ten", "from/tag", "8");
	check("commit: a policy that the policy asks is for the routes", gives(ospf, 0, 0, true));

	policy_remove("MAP");
	prefixes_remove("IN");
	prefixes_remove("NEIGHBORS");
	check("commit: a policy and lists that go are told like a change", gives(ospf, 1, 1, true));
}

int main(int argc, char **argv)
{
	struct ospf_interface *oi;
	struct ospf_area *area;
	struct interface *ifp;
	struct prefix *p;
	struct ospf *ospf;

	master = event_master_create(NULL);
	bind_begin(master, &ospf_policy_daemon, ospf_policy_vote, &frr_filter_info);
	vty_init(master, false);
	lib_cmd_init();
	zlog_aux_init("NONE: ", LOG_ERR);
	vrf_init(NULL, NULL, NULL, NULL);
	access_list_init_new(true);
	ospf_master_init(master);
	ospf_if_init();
	ospf_vty_init();
	ospf_zebra_init(master, 0);
	vty = vty_new();

	ospf = ospf_new_alloc(0, VRF_DEFAULT_NAME);
	inet_aton("192.0.2.1", &ospf->router_id);
	ospf->fd = socket(AF_INET, SOCK_DGRAM, 0); /* the loop never runs: writes stay queued */
	assert(ospf->fd >= 0);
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
	commit_cases(ospf, oi);
	fflush(stdout);
	return failed ? 1 : 0;
}
