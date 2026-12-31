// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Who has a routing table of zebra: a VRF whose device names it, and each VRF
 * with a route into it by its number. They come and go in every order, and
 * none of them may be left with a table that is gone, or a table with a VRF
 * that is.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <linux/rtnetlink.h>
#include <sys/wait.h>

#include "lib/command.h"
#include "lib/debug.h"
#include "lib/frrevent.h"
#include "lib/lib_vty.h"
#include "lib/nexthop.h"
#include "lib/northbound.h"
#include "lib/printfrr.h"
#include "lib/privs.h"
#include "lib/srcdest_table.h"
#include "lib/table.h"
#include "lib/vrf.h"
#include "lib/wheel.h"
#include "lib/workqueue.h"
#include "lib/zclient.h"

#include "zebra/interface.h"
#include "zebra/rib.h"
#include "zebra/table_manager.h"
#include "zebra/zebra_backend.h"
#include "zebra/zebra_evpn.h"
#include "zebra/zebra_neigh.h"
#include "zebra/zebra_rnh.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_vrf.h"
#include "zebra/zebra_vxlan.h"
#include "zebra/zserv.h"

#include "tests/helpers/c/fork_alone.h"

/* what zebra/main.c has for the rest of zebra */
struct zebra_privs_t zserv_privs;
uint32_t rt_table_main_id = RT_TABLE_MAIN;
uint32_t rcvbufsize = 128 * 1024;

/* how often zebra was told that its start is over, which lets the clients in */
static unsigned int started;

void zebra_main_router_started(void)
{
	started++;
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

enum who { DEF, RED, BLUE, VRFS };

/* red and blue each have a table of their own, OTHER is no VRF's */
#define OTHER 1077
static const struct {
	const char *name;
	vrf_id_t vrf_id;
	uint32_t table;
} vrfs[VRFS] = {
	[DEF] = { VRF_DEFAULT_NAME, VRF_DEFAULT, RT_TABLE_MAIN },
	[RED] = { "red", 10, 1010 },
	[BLUE] = { "blue", 20, 1020 },
};

static struct zebra_vrf *zvrf_of(enum who who)
{
	return zebra_vrf_lookup_by_id(vrfs[who].vrf_id);
}

/* the route queue waits, so routes are in it when a VRF comes or goes */
static bool queue_waits;

static void settle(void)
{
	struct event ev;
	unsigned int i;

	if (queue_waits)
		return;

	/* what is due, the route queue included: a second is far off for both */
	for (i = 0; i < 1000 && zrouter.mq->size; i++)
		if (event_fetch(zrouter.master, &ev))
			event_call(&ev);
	assert(!zrouter.mq->size);
}

/* The VRF's device comes, or goes and the VRF with it. */
static void device(enum who who, bool comes)
{
	struct vrf *vrf;

	if (comes) {
		vrf = vrf_update(vrfs[who].vrf_id, vrfs[who].name);
		zebra_vrf_device_table(vrf, vrfs[who].table);
		assert(vrf_is_enabled(vrf));
	} else {
		vrf = vrf_lookup_by_id(vrfs[who].vrf_id);
		zebra_vrf_device_gone(vrf);
		vrf_delete(vrf);
		assert(!vrf_lookup_by_id(vrfs[who].vrf_id));
	}
	settle();
}

/* each VRF has a prefix of its own, or all have one */
static bool one_prefix;

static const char *prefix_of(enum who who)
{
	if (one_prefix)
		return "192.0.2.0/24";
	return who == DEF ? "192.0.2.0/24" : who == RED ? "198.51.100.0/24" : "203.0.113.0/24";
}

/* The distance of a VRF's routes: blue's go before those of the others */
static uint8_t distance_of(enum who who)
{
	return who == BLUE ? 1 : 5;
}

/* A static route of the VRF into the table comes or goes. */
static void route(enum who who, uint32_t table, bool comes)
{
	struct nexthop nh = { .type = NEXTHOP_TYPE_BLACKHOLE,
			      .bh_type = BLACKHOLE_NULL,
			      .vrf_id = vrfs[who].vrf_id };
	struct prefix p;

	assert(str2prefix(prefix_of(who), &p));
	if (comes)
		rib_add(AFI_IP, SAFI_UNICAST, vrfs[who].vrf_id, ZEBRA_ROUTE_STATIC, 0,
			ZEBRA_FLAG_TABLEID | ZEBRA_FLAG_RR_USE_DISTANCE, &p, NULL, &nh, 0, table,
			0, 0, distance_of(who), 0, false, false);
	else
		rib_delete(AFI_IP, SAFI_UNICAST, vrfs[who].vrf_id, ZEBRA_ROUTE_STATIC, 0,
			   ZEBRA_FLAG_TABLEID | ZEBRA_FLAG_RR_USE_DISTANCE, &p, NULL, NULL, 0,
			   table, 0, distance_of(who), false);
	settle();
}

/* How many routes the table has, those of who's prefix, or all for VRFS */
static unsigned int routes_in(uint32_t table, enum who who)
{
	struct route_table *t = zebra_router_find_table(NULL, table, AFI_IP, SAFI_UNICAST);
	struct route_node *rn;
	struct route_entry *re;
	unsigned int n = 0;
	struct prefix p;

	assert(who == VRFS || str2prefix(prefix_of(who), &p));
	for (rn = t ? route_top(t) : NULL; rn; rn = route_next(rn))
		if (rn->info && (who == VRFS || prefix_same(&rn->p, &p)))
			RNODE_FOREACH_RE (rn, re)
				n += !CHECK_FLAG(re->status, ROUTE_ENTRY_REMOVED);
	return n;
}

/* What a VRF finds by a table's number is the table zebra has by it, if it finds one. */
static bool finds_the_table(enum who who, uint32_t table)
{
	struct route_table *found = zebra_vrf_lookup_table_with_table_id(AFI_IP, SAFI_UNICAST,
									 vrfs[who].vrf_id, table);

	return !found || found == zebra_router_find_table(NULL, table, AFI_IP, SAFI_UNICAST);
}

static const char *what_is_wrong(void)
{
	static const uint32_t tables[] = { 1010, 1020, OTHER };
	struct zebra_router_table *zrt;
	const struct rib_table_info *info;
	struct route_node *rn;
	struct route_entry *re;
	unsigned int i, who;

	for (who = 0; who < VRFS; who++)
		for (i = 0; i < array_size(tables); i++)
			if (zvrf_of(who) && !finds_the_table(who, tables[i]))
				return "a VRF has a table that is gone";

	RB_FOREACH (zrt, zebra_router_table_head, &zrouter.tables) {
		bool there = false;

		info = route_table_get_info(zrt->table);
		for (who = 0; who < VRFS; who++)
			there |= zvrf_of(who) && info->zvrf == zvrf_of(who);
		if (!there)
			return "a table has a VRF that is gone";
		for (rn = route_top(zrt->table); rn; rn = srcdest_route_next(rn)) {
			if (!rn->info)
				continue;
			RNODE_FOREACH_RE (rn, re)
				if (!zebra_vrf_lookup_by_id(re->vrf_id)) {
					route_unlock_node(rn);
					return "a table has a route of a VRF that is gone";
				}
		}
	}
	return NULL;
}

/* The default VRF has a route into the table of a VRF that comes and goes. */
static void default_beside_a_vrf(void)
{
	route(DEF, 1010, true);
	device(RED, true);
	check("default beside red: red's table is the one of the route",
	      finds_the_table(DEF, 1010) && finds_the_table(RED, 1010) &&
		      routes_in(1010, VRFS) == 1);
	route(DEF, 1010, false);
	device(RED, false);
	check("default beside red: the default VRF has no table that is gone",
	      finds_the_table(DEF, 1010));
	route(DEF, 1010, true);
	check("default beside red: the next route is in the table", routes_in(1010, VRFS) == 1);
	device(RED, true);
	device(RED, false);
	check("default beside red: a route by the table's number outlives the VRF",
	      routes_in(1010, VRFS) == 1 && finds_the_table(DEF, 1010));
	route(DEF, 1010, false);
	check("default beside red: it goes when it is withdrawn", routes_in(1010, VRFS) == 0);
}

/* A VRF goes that had a route into another one's table. */
static void vrf_beside_a_vrf(void)
{
	device(RED, true);
	device(BLUE, true);
	route(RED, 1010, true);
	route(BLUE, 1010, true);
	check("blue beside red: both routes are in red's table", routes_in(1010, VRFS) == 2);
	device(BLUE, false);
	check("blue beside red: red keeps its table", finds_the_table(RED, 1010));
	check("blue beside red: with its own route alone", routes_in(1010, VRFS) == 1);
	route(RED, 1010, false);
	check("blue beside red: which goes when it is withdrawn", routes_in(1010, VRFS) == 0);
	device(RED, false);
}

/* The VRF whose route of the one prefix the table forwards by, VRFS for none */
static enum who forwards_by(uint32_t table)
{
	struct route_table *t = zebra_router_find_table(NULL, table, AFI_IP, SAFI_UNICAST);
	const struct route_entry *re = NULL;
	struct route_node *rn;
	struct prefix p;
	enum who who;

	assert(str2prefix("192.0.2.0/24", &p));
	rn = t ? route_node_lookup(t, &p) : NULL;
	if (rn) {
		re = rib_dest_from_rnode(rn)->selected_fib;
		route_unlock_node(rn);
	}
	for (who = 0; re && who < VRFS; who++)
		if (vrfs[who].vrf_id == re->vrf_id)
			return who;
	return VRFS;
}

/* blue made a table that is no VRF's, and its route goes before the default VRF's. */
static void table_of_none(void)
{
	one_prefix = true;
	device(BLUE, true);
	route(BLUE, OTHER, true);
	route(DEF, OTHER, true);
	check("table of none: blue's route is before the default VRF's",
	      routes_in(OTHER, VRFS) == 2 && forwards_by(OTHER) == BLUE);
	device(BLUE, false);
	check("table of none: blue goes, the default VRF still has the table",
	      zvrf_of(DEF) && zebra_router_find_table(NULL, OTHER, AFI_IP, SAFI_UNICAST) &&
		      finds_the_table(DEF, OTHER));
	check("table of none: and forwards by its own route",
	      routes_in(OTHER, VRFS) == 1 && forwards_by(OTHER) == DEF);
}

/*
 * zebra has read the kernel, and the mark that says so waits behind what it
 * read. VRFs end before the queue gets there: in the queue of its own, behind
 * routes of a VRF that ends, and of one that stays.
 */
static void vrfs_end_at_the_start(void)
{
	static const struct {
		const char *name;
		bool routes, red_ends, red_comes_back, blue_ends;
	} starts[] = {
		{ "no VRF ends", true, false, false, false },
		{ "a VRF ends", false, true, false, false },
		{ "a VRF ends that has routes", true, true, false, false },
		{ "a VRF gets a new device", true, true, true, false },
		{ "two VRFs end", true, true, false, true },
	};
	char name[96];

	for (size_t i = 0; i < array_size(starts); i++) {
		started = 0;
		device(RED, true);
		device(BLUE, true);
		queue_waits = true;
		for (enum who who = DEF; starts[i].routes && who < VRFS; who++)
			route(who, vrfs[who].table, true);
		rib_add_finished_startup();
		if (starts[i].red_ends)
			device(RED, false);
		if (starts[i].red_comes_back)
			device(RED, true);
		if (starts[i].blue_ends)
			device(BLUE, false);
		snprintfrr(name, sizeof(name), "start of zebra, %s: it is not over early",
			   starts[i].name);
		check(name, !started);
		queue_waits = false;
		settle();
		snprintfrr(name, sizeof(name), "start of zebra, %s: it is over once",
			   starts[i].name);
		check(name, started == 1);
		for (enum who who = RED; who < VRFS; who++)
			if (zvrf_of(who))
				device(who, false);
	}
}

/* zebra -r: a VRF leaves its routes in the kernel */
static bool routes_stay;

/*
 * zebra is told to end while the mark waits: its VRFs end, and events go on
 * until the dataplane is done. No client is let in and nothing swept by then.
 */
static void zebra_ends_at_the_start(void)
{
	started = 0;
	device(RED, true);
	queue_waits = true;
	route(DEF, RT_TABLE_MAIN, true);
	route(RED, vrfs[RED].table, true);
	rib_add_finished_startup();

	atomic_store_explicit(&zrouter.in_shutdown, true, memory_order_relaxed);
	for (enum who who = DEF; who <= RED; who++) {
		if (routes_stay)
			SET_FLAG(zvrf_of(who)->flags, ZEBRA_VRF_RETAIN);
		vrf_disable(vrf_lookup_by_id(vrfs[who].vrf_id));
	}
	queue_waits = false;
	settle();
	check(routes_stay ? "end of zebra at its start, its routes stay: the start is not finished"
			  : "end of zebra at its start: the start is not finished",
	      !started);
}

/* How many destinations the table keeps without a route, the default ones apart */
static unsigned int empty_destinations(uint32_t table)
{
	struct route_table *t = zebra_router_find_table(NULL, table, AFI_IP, SAFI_UNICAST);
	struct route_node *rn;
	unsigned int n = 0;

	for (rn = t ? route_top(t) : NULL; rn; rn = route_next(rn))
		if (rn->info && !is_default_prefix(&rn->p) &&
		    !re_list_first(&rib_dest_from_rnode(rn)->routes))
			n++;
	return n;
}

/*
 * blue's route is all that a node of red's table has. The node waits in the
 * queue when blue ends. blue is configured, so it stays without its device,
 * and its own tables stay with the default VRF: nothing on the way empties the
 * queue.
 */
static void node_waits_when_its_route_ends(void)
{
	device(RED, true);
	device(BLUE, true);
	for (afi_t afi = AFI_IP; afi <= AFI_IP6; afi++)
		for (safi_t safi = SAFI_UNICAST; safi <= SAFI_MULTICAST; safi++)
			assert(zebra_vrf_get_table_with_table_id(afi, safi, VRF_DEFAULT,
								 vrfs[BLUE].table));
	SET_FLAG(vrf_lookup_by_name("blue")->status, VRF_CONFIGURED);
	route(BLUE, 1010, true);
	queue_waits = true;
	rib_update_table(zebra_router_find_table(NULL, 1010, AFI_IP, SAFI_UNICAST),
			 RIB_UPDATE_OTHER, ZEBRA_ROUTE_ALL);
	check("a node waits: it is in the queue", zrouter.mq->size == 1);
	device(BLUE, false);
	check("a node waits: blue's route is gone with blue", routes_in(1010, VRFS) == 0);
	queue_waits = false;
	settle();
	check("a node waits: nothing is left of it after the queue", !empty_destinations(1010));
	route(RED, 1010, true);
	check("a node waits: red's table takes a route", routes_in(1010, VRFS) == 1);
	route(RED, 1010, false);

	/* the same, and red ends before the queue runs */
	device(BLUE, true);
	route(BLUE, 1010, true);
	queue_waits = true;
	rib_update_table(zebra_router_find_table(NULL, 1010, AFI_IP, SAFI_UNICAST),
			 RIB_UPDATE_OTHER, ZEBRA_ROUTE_ALL);
	device(BLUE, false);
	device(RED, false);
	queue_waits = false;
	settle();
	check("a node waits: nothing is left of it when red ends before the queue runs",
	      !empty_destinations(1010));
}

/* The next hop red's client asked about is resolved by a route. */
static bool resolved(const struct rnh *rnh)
{
	return rnh->state;
}

/*
 * blue has the default route of red's table, and a next hop of red hangs on
 * it. It is looked at again when blue ends.
 */
static void next_hop_on_a_default_route(void)
{
	static struct zserv client = { .proto = ZEBRA_ROUTE_SHARP, .sock = -1 };
	struct nexthop nh = { .type = NEXTHOP_TYPE_BLACKHOLE, .bh_type = BLACKHOLE_NULL };
	struct prefix p, all;
	struct route_node *rn;
	struct route_entry *re;
	struct rnh *rnh;

	assert(str2prefix("192.0.2.9/32", &p) && str2prefix("0.0.0.0/0", &all));
	device(RED, true);
	device(BLUE, true);
	nh.vrf_id = vrfs[BLUE].vrf_id;
	rib_add(AFI_IP, SAFI_UNICAST, vrfs[BLUE].vrf_id, ZEBRA_ROUTE_STATIC, 0, ZEBRA_FLAG_TABLEID,
		&all, NULL, &nh, 0, 1010, 0, 0, 1, 0, false, false);
	settle();
	rn = route_node_lookup(zebra_router_find_table(NULL, 1010, AFI_IP, SAFI_UNICAST), &all);
	assert(rn);
	/* the kernel took it */
	RNODE_FOREACH_RE (rn, re) {
		struct nexthop *hop;

		UNSET_FLAG(re->status, ROUTE_ENTRY_QUEUED);
		SET_FLAG(re->status, ROUTE_ENTRY_INSTALLED);
		for (ALL_NEXTHOPS(re->nhe->nhg, hop))
			SET_FLAG(hop->flags, NEXTHOP_FLAG_FIB);
	}

	rnh = zebra_add_rnh(&p, vrfs[RED].vrf_id, SAFI_UNICAST, &client, false, true);
	assert(rnh);
	zebra_evaluate_rnh(zvrf_of(RED), AFI_IP, 1, &p, SAFI_UNICAST);
	check("a next hop on a default route: blue's route resolves it", resolved(rnh));
	device(BLUE, false);
	check("a next hop on a default route: it is not resolved without blue", !resolved(rnh));
	route_unlock_node(rn);
}

/*
 * Every order of four events, each sequence behind the one before: red and
 * blue come or go, the default VRF and blue have a route into red's table or
 * not, and red has one into the table of none.
 */
enum { EV_RED, EV_BLUE, EV_DEF_ROUTE, EV_BLUE_ROUTE, EV_RED_ROUTE, EVENTS };
#define SEQUENCES (EVENTS * EVENTS * EVENTS * EVENTS)

static void every_order(void)
{
	bool there[VRFS] = { [DEF] = true }, has[VRFS] = {};
	unsigned int seq, i, n = 0;
	const char *wrong = NULL;

	for (seq = 0; seq < SEQUENCES && !wrong; seq++) {
		unsigned int left = seq;

		for (i = 0; i < 4 && !wrong; i++, left /= EVENTS) {
			unsigned int ev = left % EVENTS;
			enum who who = ev == EV_RED || ev == EV_RED_ROUTE ? RED
				       : ev == EV_DEF_ROUTE		  ? DEF
									  : BLUE;

			if (ev == EV_RED || ev == EV_BLUE) {
				there[who] = !there[who];
				device(who, there[who]);
				/* its routes went with it */
				has[who] = false;
			} else if (there[who]) {
				has[who] = !has[who];
				route(who, who == RED ? OTHER : 1010, has[who]);
			}
			n++;
			/* and some sequences long, the queue works off what waits */
			if (queue_waits && n % 7 == 0) {
				queue_waits = false;
				settle();
				queue_waits = true;
			}
			wrong = what_is_wrong();
			if (!wrong && !queue_waits && routes_in(1010, DEF) != has[DEF])
				wrong = "red's table and the default VRF's route do not agree";
			if (wrong)
				printf("  sequence %u, event %u: %s\n", seq, i, wrong);
		}
	}
	printf("  %u events\n", n);
	check("every order: each VRF finds the table zebra has, each table a VRF", !wrong);
}

/* Each in a child of its own: a use of freed memory ends one. */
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
		_exit(failed ? 3 : 0);
	}
	waitpid(pid, &status, 0);
	if (!WIFEXITED(status) || WEXITSTATUS(status))
		failed = 1;
	check(name, WIFEXITED(status) && WEXITSTATUS(status) != 1);
}

static int no_results(struct dplane_ctx_list_head *ctxs)
{
	return 0;
}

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
	struct vrf *def;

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
	zrouter.nhgs = hash_create_size(8, zebra_nhg_hash_key, zebra_nhg_hash_equal,
					"test next-hop groups");
	zrouter.nhgs_id = hash_create_size(8, zebra_nhg_id_key, zebra_nhg_hash_id_equal,
					   "test next-hop groups by id");
	zrouter.ra_wheel = wheel_init(zrouter.master, 1000, 1, ra_key, ra_run, NULL);
	zebra_rib_init();
	zebra_evpn_init();
	zebra_vxlan_init();
	zebra_neigh_init();
	/* before zebra's callbacks are there: they open a socket for it */
	def = vrf_get(VRF_DEFAULT, VRF_DEFAULT_NAME);
	table_manager_enable(zebra_vrf_alloc(def));
	vrf_enable(def);
	zebra_vrf_init();
	/* nothing takes the requests, and the route queue is not to wait for that */
	dplane_set_in_queue_limit(UINT32_MAX, true);

	in_child("default beside red: ran to the end", default_beside_a_vrf);
	in_child("blue beside red: ran to the end", vrf_beside_a_vrf);
	in_child("table of none: ran to the end", table_of_none);
	in_child("start of zebra: ran to the end", vrfs_end_at_the_start);
	in_child("end of zebra at its start: ran to the end", zebra_ends_at_the_start);
	routes_stay = true;
	in_child("end of zebra at its start, its routes stay: ran to the end",
		 zebra_ends_at_the_start);
	in_child("a node waits: ran to the end", node_waits_when_its_route_ends);
	in_child("a next hop on a default route: ran to the end", next_hop_on_a_default_route);
	in_child("every order: ran to the end", every_order);
	printf("-- the queue waits\n");
	queue_waits = true;
	in_child("every order, the queue waits: ran to the end", every_order);

	printf("end.\n");
	/* the dataplane's provider and the requests it queued stay: no thread runs it */
	_exit(failed);
}
