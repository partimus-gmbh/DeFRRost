// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What zebra walks for a message about one device beside the VRFs, bridges and
 * VXLAN devices of many tenants: as much with a hundred of them as with ten.
 * And that what is found without the walk is what the walk found.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <sys/mman.h>
#include <sys/wait.h>
#include <linux/if.h>
#include <linux/rtnetlink.h>

#include "lib/command.h"
#include "lib/debug.h"
#include "lib/frrevent.h"
#include "lib/lib_vty.h"
#include "lib/memory.h"
#include "lib/northbound.h"
#include "lib/printfrr.h"
#include "lib/privs.h"
#include "lib/srcdest_table.h"
#include "lib/typerb.h"
#include "lib/wheel.h"

#include "zebra/interface.h"
#include "zebra/rib.h"
#include "zebra/table_manager.h"
#include "zebra/zebra_backend.h"
#include "zebra/zebra_dplane.h"
#include "zebra/zebra_evpn_adapter.h"
#include "zebra/zebra_evpn_mh.h"
#include "zebra/zebra_evpn_mh_dp.h"
#include "zebra/zebra_l2.h"
#include "zebra/zebra_neigh.h"
#include "zebra/zebra_pbr.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_tc.h"
#include "zebra/zebra_vrf.h"
#include "zebra/zebra_vxlan.h"
#include "zebra/zebra_vxlan_if.h"
#include "zebra/zebra_vxlan_private.h"
#include "zebra/zserv.h"

#include "tests/zebra/test_zebra_evpn_bgpd.h"
#include "tests/helpers/c/fork_alone.h"

/* what zebra/main.c has for the rest of zebra */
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

static void check(const char *name, const char *got, const char *want)
{
	bool ok = strmatch(got, want);

	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok) {
		fprintf(stderr, "%s\n  got:  %s\n  want: %s\n", name, got, want);
		failed = 1;
	}
}

/* ---- what zebra walks ---- */

/*
 * Steps from one to the next of the interfaces, VRFs and route tables, which
 * are trees of one kind, from one to the next of the routes, and the device
 * records that a walk over all reads.
 */
static unsigned int work;

__typeof__(_rb_next) __real__rb_next, __wrap__rb_next;
__typeof__(srcdest_route_next) __real_srcdest_route_next, __wrap_srcdest_route_next;
__typeof__(zevpn_dev_walk) __real_zevpn_dev_walk, __wrap_zevpn_dev_walk;

void *__wrap__rb_next(const struct rb_type *type, void *at)
{
	work++;
	return __real__rb_next(type, at);
}

/* The tenants have routes, the steps from one to the next count */
static bool routes_count;

struct route_node *__wrap_srcdest_route_next(struct route_node *rn)
{
	work += routes_count;
	return __real_srcdest_route_next(rn);
}

static void count_record(const struct zevpn_dev_record *rec, void *arg)
{
	work++;
}

void __wrap_zevpn_dev_walk(void (*fn)(const struct zevpn_dev_record *record, void *arg), void *arg)
{
	__real_zevpn_dev_walk(count_record, NULL);
	__real_zevpn_dev_walk(fn, arg);
}

/* ---- the tenants ---- */

/* tenant i, from 1 on: its VRF "v<i>" with the id and the table 1000 + i, its bridge, its VNI */
#define VRF_OF(i)   (1000 + (i))
#define L3VNI_OF(i) (10000 + (i))
#define BR_OF(i)    (2000 + (i))
#define VX_OF(i)    (3000 + (i))
/* the lower link of the VXLAN device of tenant 1, a bridge as good as any */
#define LOWER 4000

static const char *named(const char *kind, unsigned int i)
{
	static char name[IFNAMSIZ];

	snprintfrr(name, sizeof(name), "%s%u", kind, i);
	return name;
}

/* A message of the kernel about the VRF device */
static void vrf_says(const char *name, vrf_id_t id, bool gone)
{
	struct zebra_dplane_ctx *ctx = dplane_ctx_alloc();
	uint8_t mac[ETH_ALEN] = { 0x02, 1, 0, 0, id >> 8, id };

	dplane_ctx_set_op(ctx, gone ? DPLANE_OP_INTF_DELETE : DPLANE_OP_INTF_INSTALL);
	dplane_ctx_set_status(ctx, ZEBRA_DPLANE_REQUEST_QUEUED);
	dplane_ctx_set_ifname(ctx, name);
	dplane_ctx_set_ifindex(ctx, id);
	dplane_ctx_set_ifp_vrf_id(ctx, id);
	dplane_ctx_set_ifp_table_id(ctx, id);
	dplane_ctx_set_ifp_family(ctx, AF_UNSPEC);
	dplane_ctx_set_ifp_hw_addr(ctx, ETH_ALEN, mac);
	dplane_ctx_set_ifp_flags(ctx, IFF_UP | IFF_RUNNING | IFF_LOWER_UP);
	dplane_ctx_set_ifp_zif_type(ctx, ZEBRA_IF_VRF);
	dplane_ctx_set_ifp_zif_slave_type(ctx, ZEBRA_IF_SLAVE_NONE);
	zebra_if_dplane_result(ctx);
	dplane_ctx_fini(&ctx);
}

/* The bridge of the tenant, in the tenant's VRF or in none */
static void svi_says(unsigned int i, bool in_vrf)
{
	struct link_says br = {
		.name = named("br", i),
		.ifindex = BR_OF(i),
		.vrf_id = in_vrf ? VRF_OF(i) : VRF_DEFAULT,
	};

	link_message(&br);
}

static void vxlan_says(unsigned int i, bool gone)
{
	struct link_says vx = {
		.name = named("vx", i),
		.ifindex = VX_OF(i),
		.vni = L3VNI_OF(i),
		.source = "192.0.2.1",
		.in = BR_OF(i),
		.link_read = true,
		.link = i == 1 ? LOWER : 0,
		.gone = gone,
	};

	link_message(&vx);
}

static void vrf_comes(unsigned int i)
{
	vrf_says(named("v", i), VRF_OF(i), false);
	svi_says(i, true);
}

static void lower_says(bool gone)
{
	link_message(&(struct link_says){ .name = "low", .ifindex = LOWER, .gone = gone });
}

static const struct zebra_if *zif_of(ifindex_t ifindex)
{
	const struct interface *ifp = if_lookup_by_index_per_ns(zebra_ns_get(), ifindex);

	return ifp ? ifp->info : NULL;
}

static void tenants(unsigned int n)
{
	lower_says(false);
	for (unsigned int i = 1; i <= n; i++) {
		vrf_comes(i);
		vxlan_says(i, false);
	}
	zebra_settle();
	assert(zif_of(VX_OF(n))->brslave_info.br_if == zif_of(BR_OF(n))->ifp);
	assert(zif_of(VX_OF(1))->link == zif_of(LOWER)->ifp);
}

/* ---- as much with a hundred as with ten ---- */

static void routes_walked(unsigned int n)
{
	rib_update_handle_vrf_all(RIB_UPDATE_KERNEL, ZEBRA_ROUTE_KERNEL);
	rib_look_for_lost(NULL, RIB_UPDATE_INTERFACE_DOWN);
}

static void bridge_updated(unsigned int n)
{
	const struct zebra_l2info_bridge info = {};
	struct interface *br = zif_of(BR_OF(1))->ifp;

	zebra_l2_bridge_add_update(br, &info);
	assert(zif_of(VX_OF(1))->brslave_info.br_if == br);
}

static void bridge_deleted(unsigned int n)
{
	zebra_l2_bridge_del(zif_of(BR_OF(1))->ifp);
	assert(!zif_of(VX_OF(1))->brslave_info.br_if);
}

static void device_forgotten(unsigned int n)
{
	struct interface *low = zif_of(LOWER)->ifp;

	if_delete(&low);
	assert(!zif_of(VX_OF(1))->link);
}

static void segments_asked(unsigned int n)
{
	struct zevpn_dp_view view;
	int64_t now;

	vxlan_says(1, true);
	work = 0;
	zebra_evpn_mh_dp_view(&view, &now);
	assert(!view.facts->es_count);
}

static void one_message(unsigned int n)
{
	link_message(&(struct link_says){
		.name = "br1", .ifindex = BR_OF(1), .vrf_id = VRF_OF(1), .down = true });
	zebra_settle();
	vxlan_says(1, true);
	zebra_settle();
	vxlan_says(1, false);
	zebra_settle();
}

static struct route_node *kernel_route(unsigned int i, bool comes);

/* Each tenant has a route, and none is over the bridge of the first one */
static void routes_beside(unsigned int n)
{
	/* no dataplane takes what is queued for it, and zebra's queue waits behind that */
	dplane_set_in_queue_limit(UINT32_MAX, true);
	routes_count = true;
	for (unsigned int i = 1; i <= n; i++)
		assert(kernel_route(i, true));
}

static void first_bridge_is_down(void)
{
	link_message(&(struct link_says){
		.name = "br1", .ifindex = BR_OF(1), .vrf_id = VRF_OF(1), .down = true });
}

static void down_beside_routes(unsigned int n)
{
	routes_beside(n);
	work = 0;
	first_bridge_is_down();
}

/* Until nothing is left to do about it */
static void down_until_rest(unsigned int n)
{
	routes_beside(n);
	zebra_settle();
	work = 0;
	first_bridge_is_down();
	zebra_settle();
}

static void down_told_again(unsigned int n)
{
	routes_beside(n);
	first_bridge_is_down();
	zebra_settle();
	work = 0;
	first_bridge_is_down();
}

/* The work of the event with n tenants, in a child of its own; UINT_MAX: it failed */
static unsigned int work_with(void (*event)(unsigned int n), unsigned int n)
{
	unsigned int *shared = mmap(NULL, sizeof(*shared), PROT_READ | PROT_WRITE,
				    MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	unsigned int result;
	int status = 0;
	pid_t pid;

	assert(shared != MAP_FAILED);
	fflush(NULL);
	pid = fork_alone();
	assert(pid >= 0);
	if (!pid) {
		tenants(n);
		work = 0;
		event(n);
		*shared = work;
		fflush(NULL);
		_exit(0);
	}
	waitpid(pid, &status, 0);
	result = WIFEXITED(status) && !WEXITSTATUS(status) ? *shared : UINT_MAX;
	munmap(shared, sizeof(*shared));
	return result;
}

static void check_work(const char *name, void (*event)(unsigned int n))
{
	unsigned int one = work_with(event, 1), ten = work_with(event, 10),
		     hundred = work_with(event, 100);
	const char *want = "as much as with ten";
	char got[128];

	snprintfrr(got, sizeof(got), "%u with one, %u with 10, %u with 100", one, ten, hundred);
	printf("  %s\n", got);
	/* a child that failed says -1 */
	check(name, one != UINT_MAX && ten != UINT_MAX && hundred <= ten + 10 ? want : got, want);
}

/* ---- found as the walk found it ---- */

static void in_child(const char *name, void (*rows)(void))
{
	int status = 0;
	pid_t pid;

	fflush(NULL);
	pid = fork_alone();
	assert(pid >= 0);
	if (!pid) {
		rows();
		fflush(NULL);
		/* a status of its own for failed cases: a sanitizer's end has 1 */
		_exit(failed ? 3 : 0);
	}
	waitpid(pid, &status, 0);
	if (!WIFEXITED(status) || WEXITSTATUS(status))
		failed = 1;
	check(name, WIFEXITED(status) && WEXITSTATUS(status) != 1 ? "ended" : "died", "ended");
}

/* zebra decides the routes that wait, its queue holds them back for a moment */
static void routes_decided(void)
{
	do
		zebra_settle();
	while (zrouter.mq->size);
}

/* A route in the table, that the VRF has or that is nobody's own and the default VRF has it */
static struct route_node *route_told(int type, vrf_id_t vrf_id, uint32_t table_id, bool comes)
{
	struct nexthop nh = { .type = NEXTHOP_TYPE_BLACKHOLE,
			      .bh_type = BLACKHOLE_NULL,
			      .vrf_id = vrf_id };
	struct route_table *table;
	struct prefix p;

	assert(str2prefix("192.0.2.0/24", &p));
	if (comes)
		rib_add(AFI_IP, SAFI_UNICAST, vrf_id, type, 0, 0, &p, NULL, &nh, 0, table_id, 0, 0,
			0, 0, false, false);
	else
		rib_delete(AFI_IP, SAFI_UNICAST, vrf_id, type, 0, 0, &p, NULL, &nh, 0, table_id, 0,
			   0, false);
	routes_decided();
	table = zebra_router_find_table(NULL, table_id, AFI_IP, SAFI_UNICAST);
	return table ? route_node_lookup(table, &p) : NULL;
}

static struct route_node *kernel_route(unsigned int i, bool comes)
{
	return route_told(ZEBRA_ROUTE_KERNEL, VRF_OF(i), VRF_OF(i), comes);
}

/* The routes of the node that wait to be decided again */
static unsigned int looked_at(struct route_node *rn)
{
	struct route_entry *re;
	unsigned int n = 0;

	RNODE_FOREACH_RE (rn, re)
		n += CHECK_FLAG(re->status, ROUTE_ENTRY_CHANGED) != 0;
	return n;
}

/* A kernel's route is decided again at a device's message, whosever table it is in */
/* The kernel has a route of tenant i over its bridge */
static void route_over_bridge(unsigned int i)
{
	struct nexthop nh = { .type = NEXTHOP_TYPE_IFINDEX,
			      .ifindex = BR_OF(i),
			      .vrf_id = VRF_OF(i) };
	struct prefix p;

	assert(str2prefix("198.51.100.0/24", &p));
	rib_add(AFI_IP, SAFI_UNICAST, VRF_OF(i), ZEBRA_ROUTE_KERNEL, 0, 0, &p, NULL, &nh, 0,
		VRF_OF(i), 0, 0, 0, 0, false, false);
	routes_decided();
}

/* Beside many others, with a walk over all of them that says what the looks miss */
static void routes_lost(void)
{
	const unsigned int n = 100;
	struct rib_lost_check before, after;
	char got[64];

	tenants(n);
	dplane_set_in_queue_limit(UINT32_MAX, true);
	for (unsigned int i = 1; i <= n; i++)
		route_over_bridge(i);
	rib_lost_check_set(true);
	check("lost: every route is on the list of its group", rib_lists_wrong() ? "no" : "yes",
	      "yes");

	before = rib_lost_check_get();
	first_bridge_is_down();
	after = rib_lost_check_get();
	snprintfrr(got, sizeof(got), "%" PRIu64 " looked at, %" PRIu64 " missed",
		   after.nodes - before.nodes, after.missed);
	check("lost: a device goes down, and its one route of a hundred is looked at", got,
	      "1 looked at, 0 missed");
	routes_decided();
	check("lost: the lists after that", rib_lists_wrong() ? "wrong" : "right", "right");

	before = rib_lost_check_get();
	first_bridge_is_down();
	after = rib_lost_check_get();
	snprintfrr(got, sizeof(got), "%" PRIu64 " looked at, %" PRIu64 " missed",
		   after.nodes - before.nodes, after.missed);
	check("lost: it says so again, and no route is over it any more", got,
	      "0 looked at, 0 missed");

	/* the bridge of the second tenant is up, its route stays */
	before = rib_lost_check_get();
	for (unsigned int i = 0; i < 3; i++)
		rib_look_for_lost(zif_of(BR_OF(2))->ifp, RIB_UPDATE_INTERFACE_DOWN);
	after = rib_lost_check_get();
	snprintfrr(got, sizeof(got), "%" PRIu64 " looked at, %lu wrong",
		   after.nodes - before.nodes, rib_lists_wrong());
	check("lost: three looks see a route that stays three times and leave no mark", got,
	      "3 looked at, 0 wrong");
}

static void routes_found(void)
{
	struct route_node *first, *third;

	tenants(3);
	first = kernel_route(1, true);
	third = kernel_route(3, true);
	assert(first && third && !looked_at(first) && !looked_at(third));
	rib_update_handle_vrf_all(RIB_UPDATE_KERNEL, ZEBRA_ROUTE_KERNEL);
	check("routes: each of the kernel's is looked at",
	      looked_at(first) == 1 && looked_at(third) == 1 ? "both" : "not both", "both");
	routes_decided();
	assert(!looked_at(first) && !looked_at(third));
	route_unlock_node(first);
	kernel_route(1, false);
	route_unlock_node(third);
	kernel_route(3, false);
	routes_count = true;
	work = 0;
	rib_update_handle_vrf_all(RIB_UPDATE_KERNEL, ZEBRA_ROUTE_KERNEL);
	check("routes: no table without a route is walked", work ? "some" : "none", "none");
	first = kernel_route(1, true);
	assert(first && !looked_at(first));
	rib_update_handle_vrf_all(RIB_UPDATE_KERNEL, ZEBRA_ROUTE_KERNEL);
	check("routes: one that is back is looked at", looked_at(first) == 1 ? "yes" : "no", "yes");
}

/*
 * Tenant 1 has a route and its VRF goes: is the table kept, has it the route, does
 * that answer the default VRF for a next hop, and is it looked at for a device
 */
static void vrf_ends(int type, char *buf, size_t size)
{
	struct in_addr hop = { .s_addr = htonl(0xc0000201) }; /* 192.0.2.1 */
	union g_addr gate = { .ipv4 = hop };
	struct route_node *rn, *found = NULL;
	const struct route_entry *answer;

	rn = route_told(type, VRF_OF(1), VRF_OF(1), true);
	assert(rn && rn->info);
	route_unlock_node(rn);
	svi_says(1, false);
	vrf_says("v1", VRF_OF(1), true);
	routes_decided();

	rn = NULL;
	if (zebra_router_find_table(NULL, VRF_OF(1), AFI_IP, SAFI_UNICAST)) {
		struct prefix p;

		assert(str2prefix("192.0.2.0/24", &p));
		rn = route_node_lookup(zebra_router_find_table(NULL, VRF_OF(1), AFI_IP,
							       SAFI_UNICAST),
				       &p);
	}
	answer = rib_match(AFI_IP, SAFI_UNICAST, VRF_DEFAULT, &gate, &found);
	routes_count = true;
	work = 0;
	rib_update_handle_vrf_all(RIB_UPDATE_KERNEL, ZEBRA_ROUTE_KERNEL);
	snprintfrr(buf, size, "table %s, route %s, next hop %s, %s",
		   zebra_vrf_lookup_table_with_table_id(AFI_IP, SAFI_UNICAST, VRF_DEFAULT,
							VRF_OF(1))
			   ? "of the default VRF"
			   : "gone",
		   rn && rn->info ? "there" : "gone", answer ? "answered" : "not answered",
		   work ? "walked" : "not walked");
	if (rn)
		route_unlock_node(rn);
}

/* The kernel keeps its own route in the table when the VRF's device goes, so zebra does */
static void kernel_route_vrf_ends(void)
{
	char got[128];

	tenants(1);
	vrf_ends(ZEBRA_ROUTE_KERNEL, got, sizeof(got));
	check("VRF ends: the kernel's route stays in the table", got,
	      "table of the default VRF, route there, next hop not answered, walked");
	route_told(ZEBRA_ROUTE_KERNEL, VRF_DEFAULT, VRF_OF(1), false);
	work = 0;
	rib_update_handle_vrf_all(RIB_UPDATE_KERNEL, ZEBRA_ROUTE_KERNEL);
	check("VRF ends: the table is not walked once the kernel's route is gone",
	      work ? "walked" : "not walked", "not walked");
}

static void static_route_vrf_ends(void)
{
	char got[128];

	tenants(1);
	vrf_ends(ZEBRA_ROUTE_STATIC, got, sizeof(got));
	check("VRF ends: a static route goes with it", got,
	      "table gone, route gone, next hop not answered, not walked");
}

/* No bgpd is connected, as while one restarts and zebra keeps its routes */
static void bgp_route_vrf_ends(void)
{
	char got[128];

	tenants(1);
	vrf_ends(ZEBRA_ROUTE_BGP, got, sizeof(got));
	check("VRF ends: a route of a bgpd that is away goes with it", got,
	      "table gone, route gone, next hop not answered, not walked");
}

static const char *port_of(ifindex_t port)
{
	const struct zebra_if *zif = zif_of(port);

	return zif->brslave_info.br_if ? zif->brslave_info.br_if->name : "none";
}

static void port_in(ifindex_t bridge)
{
	link_message(&(struct link_says){ .name = "vx1",
					  .ifindex = VX_OF(1),
					  .vni = L3VNI_OF(1),
					  .source = "192.0.2.1",
					  .in = bridge,
					  .link_read = true });
}

static int port_seen(struct interface *ifp, void *arg)
{
	*(bool *)arg = true;
	return ZNS_WALK_STOP;
}

/* A port names its bridge by a number, the bridge can come later, go and come again */
static void ports_found(void)
{
	bool seen = false;

	port_in(BR_OF(1));
	check("ports: no bridge has the number yet", port_of(VX_OF(1)), "none");
	svi_says(1, false);
	check("ports: the bridge comes behind its port", port_of(VX_OF(1)), "br1");
	link_message(&(struct link_says){ .name = "br1", .ifindex = BR_OF(1), .gone = true });
	check("ports: the bridge goes", port_of(VX_OF(1)), "none");
	svi_says(1, false);
	check("ports: the bridge is back", port_of(VX_OF(1)), "br1");
	svi_says(2, false);
	port_in(BR_OF(2));
	check("ports: the port names another one", port_of(VX_OF(1)), "br2");
	svi_says(1, false);
	check("ports: a message of the first bridge takes it no more", port_of(VX_OF(1)), "br2");
	port_in(0);
	svi_says(2, false);
	check("ports: it left", port_of(VX_OF(1)), "none");
	port_in(BR_OF(3));
	vxlan_says(1, true);
	svi_says(3, false);
	zebra_l2_bridge_port_walk(zif_of(BR_OF(3))->ifp, port_seen, &seen);
	check("ports: a port that is gone waits for nothing", seen ? "there" : "gone", "gone");
}

/* A device forgets the lower one that goes, and has it again when it is back */
static void links_found(void)
{
	const struct zebra_if *vx;

	tenants(2);
	lower_says(true);
	vx = zif_of(VX_OF(1));
	check("links: the lower one is gone", vx->link ? "there" : "gone", "gone");
	lower_says(false);
	vxlan_says(1, false);
	check("links: it is back", vx->link == zif_of(LOWER)->ifp ? "yes" : "no", "yes");
	/* the upper one goes first */
	vxlan_says(1, true);
	lower_says(true);
	lower_says(false);
	vxlan_says(1, false);
	check("links: the upper one went first and is back",
	      zif_of(VX_OF(1))->link == zif_of(LOWER)->ifp ? "yes" : "no", "yes");
}

/* A bond goes with a member in it: no member points to it */
static void bonds_found(void)
{
	struct interface *bond, *member;
	const struct zebra_if *zif;

	link_message(&(struct link_says){ .name = "bond1", .ifindex = LOWER, .bond = true });
	svi_says(1, false);
	bond = zif_of(LOWER)->ifp;
	member = zif_of(BR_OF(1))->ifp;
	zif = member->info;
	zebra_l2if_update_bond(bond, true);
	((struct zebra_if *)member->info)->zif_slave_type = ZEBRA_IF_SLAVE_BOND;
	zebra_l2if_update_bond_slave(member, LOWER, false);
	assert(zif->bondslave_info.bond_if == bond);
	if_delete(&bond);
	check("bonds: the member has none", zif->bondslave_info.bond_if ? "there" : "gone", "gone");
}

/* What a message of the kernel's list of filter places says, there is one: of vx1 */
__typeof__(dplane_ctx_tc_qdisc_notify_get_type) __wrap_dplane_ctx_tc_qdisc_notify_get_type;
__typeof__(dplane_ctx_tc_qdisc_notify_get_ifindex) __wrap_dplane_ctx_tc_qdisc_notify_get_ifindex;
__typeof__(dplane_ctx_tc_qdisc_notify_get_kind) __wrap_dplane_ctx_tc_qdisc_notify_get_kind;

enum dplane_tc_qdisc_notify_e
__wrap_dplane_ctx_tc_qdisc_notify_get_type(const struct zebra_dplane_ctx *ctx)
{
	return DPLANE_TC_QDISC_NOTIFY_NEW;
}

ifindex_t __wrap_dplane_ctx_tc_qdisc_notify_get_ifindex(const struct zebra_dplane_ctx *ctx)
{
	return VX_OF(1);
}

int __wrap_dplane_ctx_tc_qdisc_notify_get_kind(const struct zebra_dplane_ctx *ctx)
{
	return TC_QDISC_CLSACT;
}

/* The devices are read once there is something that a segment left on one */
static void segments_found(void)
{
	struct zebra_dplane_ctx *ctx = dplane_ctx_alloc();
	struct zevpn_dp_view view;
	int64_t now;

	tenants(2);
	zebra_evpn_mh_dp_view(&view, &now);
	assert(!view.facts->es_count);
	dplane_ctx_set_op(ctx, DPLANE_OP_TC_QDISC_NOTIFY);
	dplane_ctx_set_startup(ctx, true);
	zebra_tc_qdisc_handle_notify(ctx);
	dplane_ctx_fini(&ctx);
	zebra_evpn_mh_dp_view(&view, &now);
	check("segments: a device with a filter place is known with its bridge",
	      view.facts->dev_count ? "yes" : "no", "yes");
}

static int no_results(struct dplane_ctx_list_head *ctxs)
{
	return 0;
}

/* the router advertisement wheel an interface's down stops, never run */
static unsigned int ra_key(const void *arg)
{
	return 0;
}

static void ra_run(void *arg)
{
}

/* zebra's modules with its callbacks, as zebra/main.c has them */
static const struct frr_yang_module_info *const modules[] = { ZEBRA_YANG_MODULES };

int main(int argc, char **argv)
{
	setvbuf(stdout, NULL, _IOLBF, 0);
	zrouter.master = event_master_create("test");
	zserv_client_list_init(&zrouter.client_list);
	zserv_stale_client_list_init(&zrouter.stale_client_list);
	cmd_init(1);
	cmd_hostname_set("test");
	vty_init(zrouter.master, false);
	lib_cmd_init();
	debug_init();
	nb_init(zrouter.master, modules, array_size(modules), false);
	zebra_if_init();
	zebra_dplane_init(no_results);
	zrouter.ra_wheel = wheel_init(zrouter.master, 1000, 1, ra_key, ra_run, NULL);
	zrouter.nhgs = hash_create_size(8, zebra_nhg_hash_key, zebra_nhg_hash_equal, "groups");
	zrouter.nhgs_id = hash_create_size(8, zebra_nhg_id_key, zebra_nhg_hash_id_equal,
					   "groups by id");
	zebra_rib_init();
	zebra_pbr_init();
	zebra_tc_init();
	zebra_evpn_mh_dp_init();
	zebra_vxlan_init();
	zebra_neigh_init();
	{
		struct vrf *vrf = vrf_get(VRF_DEFAULT, VRF_DEFAULT_NAME);

		table_manager_enable(zebra_vrf_alloc(vrf));
		vrf_enable(vrf);
		zebra_vrf_init();
	}
	zebra_vty_init();
	zebra_vxlan_evpn_declared_set(false, VRF_DEFAULT_NAME);
	zrouter.mgmt_config_ready = true;

	check_work("the walk over the routes", routes_walked);
	check_work("a message about a bridge", bridge_updated);
	check_work("the end of a bridge", bridge_deleted);
	check_work("the end of a device", device_forgotten);
	check_work("the segments, of which there are none", segments_asked);
	check_work("the messages about the devices of one tenant", one_message);
	check_work("a device goes down that no route is over", down_beside_routes);
	check_work("a device goes down that no route is over, until zebra is at rest",
		   down_until_rest);
	check_work("a device that is down says so again", down_told_again);
	in_child("routes: the case ran to its end", routes_found);
	in_child("lost: the case ran to its end", routes_lost);
	in_child("VRF ends: the kernel's case ran to its end", kernel_route_vrf_ends);
	in_child("VRF ends: the static case ran to its end", static_route_vrf_ends);
	in_child("VRF ends: the BGP case ran to its end", bgp_route_vrf_ends);
	in_child("ports: the case ran to its end", ports_found);
	in_child("links: the case ran to its end", links_found);
	in_child("bonds: the case ran to its end", bonds_found);
	in_child("segments: the case ran to its end", segments_found);

	printf("end.\n");
	/* the dataplane's provider and the requests it queued stay: no thread runs it */
	_exit(failed);
}
