// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The count of the destinations whose selection waits for the end of a
 * graceful restart (gr_deferred of an instance's family), on the default
 * instance of a model bgpd with the EVPN domain dc: the wait of a family
 * ends when its count is 0. So the count is the number of its destinations
 * marked with BGP_NODE_SELECT_DEFER, after every step, and the walk that
 * selects at the end of the wait (bgp_do_deferred_path_selection()) leaves
 * none.
 *
 * First a table that ends with marked destinations in it, and one walk over
 * two bridge domains whose destinations fill more than one batch.
 *
 * Then one destination is taken through every sequence of STEPS events, in each
 * table that holds paths of the neighbor 192.0.2.2: the IPv4 unicast RIB,
 * the EVPN table of an RD, the MAC table of the bridge domain bd100 and the
 * table of a local Ethernet segment. The events:
 *
 * - add: the neighbor's path comes, up to two at a time;
 * - lose: a path goes the way its table loses one, removed and taken by the
 *   work queue in a RIB, reaped in the table of a VNI or a segment;
 * - select: the walk of the end of the wait;
 * - hold: another user takes a lock of the destination, or gives it back,
 *   and that can be the last one;
 * - wait: the wait of the family opens, or is over;
 * - empty: a walk of the table reaps every path of the neighbor, and its own
 *   step gives the last lock back.
 *
 * The paths are not usable: the sequence is about the mark, so nothing is
 * selected and nothing goes to zebra. A marked destination can be without a
 * path while another user holds it: the walk has nothing to select there.
 */

#include <zebra.h>

#include "frrevent.h"
#include "memory.h"
#include "prefix.h"
#include "printfrr.h"
#include "sockunion.h"
#include "vrf.h"
#include "workqueue.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_evpn_mh.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_model_evpn.h"
#include "bgpd/bgp_path.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_table.h"

#include "tests/bgpd/test_bgp_evpn_attached.h"
#include "tests/bgpd/test_bgp_model_evpn_zebra.h"
#include "tests/bgpd/test_bgp_model_process.h"

#include "test_evpn_said.h"

#define STEPS	 5
#define PATHS	 2
#define VNI_MACS 5100

static struct bgp *bgp;
static struct peer *peer;
static struct evpn_bd *bds[2];
static struct bgp_evpn_es *es;
static esi_t esi;
static int failed;
static char case_bad[1024];

bool __wrap_bgp_zebra_evpn_connected(void)
{
	return true;
}

void __wrap_bgp_zebra_evpn_replay_request(enum zapi_evpn_replay_scope scope,
					  const struct zapi_evpn_name *name, uint32_t id)
{
}

static void given(const char *what, bool holds)
{
	if (holds)
		return;
	printf("setup failed: %s\n", what);
	exit(2);
}

/* The first thing that is not as due stands for its case. */
static void due(const char *where, const char *what, long got, long want)
{
	if (got != want && !case_bad[0])
		snprintfrr(case_bad, sizeof(case_bad), "  %s: %s: %ld, not %ld\n", where, what,
			   got, want);
}

static void end(const char *name)
{
	bool bad = case_bad[0];

	printf("gr deferred, %s: %s\n%s", name, bad ? "failed" : "OK", case_bad);
	if (bad)
		failed = 1;
	case_bad[0] = '\0';
}

/* The tables. */

enum table_kind { T_V4, T_RD, T_ES, T_VNI, T_COUNT };

static const char *const kind_names[T_COUNT] = {
	"the IPv4 unicast RIB",
	"the EVPN table of an RD",
	"the table of an Ethernet segment",
	"the MAC table of a VNI",
};

static const struct prefix_rd rd = {
	.family = AF_UNSPEC,
	.prefixlen = 64,
	.val = { 0, 0, 65002 >> 8, 65002 & 0xff, 0, 0, 0, 7 },
};

static afi_t afi_of(enum table_kind kind)
{
	return kind == T_V4 ? AFI_IP : AFI_L2VPN;
}

static safi_t safi_of(enum table_kind kind)
{
	return kind == T_V4 ? SAFI_UNICAST : SAFI_EVPN;
}

static struct graceful_restart_info *gr_of(enum table_kind kind)
{
	return &bgp->gr_info[afi_of(kind)][safi_of(kind)];
}

static void mac_key(struct prefix *p, uint32_t number)
{
	struct prefix_evpn evp = {};

	evp.family = AF_EVPN;
	evp.prefixlen = EVPN_ROUTE_PREFIXLEN;
	evp.prefix.route_type = BGP_EVPN_MAC_IP_ROUTE;
	evp.prefix.macip_addr.mac.octet[0] = 0x02;
	evp.prefix.macip_addr.mac.octet[4] = number >> 8;
	evp.prefix.macip_addr.mac.octet[5] = number & 0xff;
	memcpy(p, &evp, sizeof(evp));
}

static void segment_key(struct prefix *p)
{
	struct prefix_evpn evp = {};
	struct ipaddr vtep;

	str2ipaddr("192.0.2.2", &vtep);
	build_evpn_type4_prefix(&evp, &esi, vtep);
	memcpy(p, &evp, sizeof(evp));
}

/* The destination of the sequence, made if there is none, with a lock for the caller. */
static struct bgp_dest *dest_get(enum table_kind kind)
{
	struct prefix_rd prd = rd;
	union {
		struct prefix p;
		struct prefix_evpn evp;
	} key = {};

	switch (kind) {
	case T_V4:
		str2prefix("10.1.1.0/24", &key.p);
		return bgp_node_get(bgp->rib[AFI_IP][SAFI_UNICAST], &key.p);
	case T_RD:
		mac_key(&key.p, 1);
		return bgp_afi_node_get(bgp->rib[AFI_L2VPN][SAFI_EVPN], AFI_L2VPN, SAFI_EVPN,
					&key.p, &prd);
	case T_VNI:
		mac_key(&key.p, 1);
		return bgp_node_get(bds[0]->mac_table, &key.p);
	case T_ES:
		segment_key(&key.p);
		return bgp_node_get(es->route_table, &key.p);
	case T_COUNT:
		break;
	}
	assert(!"no such table");
	return NULL;
}

static unsigned int marked_in(struct bgp_table *table)
{
	struct bgp_dest *dest;
	unsigned int marked = 0;

	for (dest = bgp_table_top(table); dest; dest = bgp_route_next(dest))
		if (CHECK_FLAG(dest->flags, BGP_NODE_SELECT_DEFER))
			marked++;
	return marked;
}

/* The marked destinations of the family of kind, in every table it has. */
static unsigned int marked(enum table_kind kind)
{
	struct bgp_rd_iter it;
	struct bgp_table *table;
	unsigned int count = 0;

	if (kind == T_V4)
		return marked_in(bgp->rib[AFI_IP][SAFI_UNICAST]);
	for (table = bgp_rd_first(&it, bgp->rib[AFI_L2VPN][SAFI_EVPN]); table;
	     table = bgp_rd_next(&it))
		count += marked_in(table);
	bgp_rd_iter_done(&it);
	for (size_t i = 0; i < array_size(bds); i++)
		count += marked_in(bds[i]->mac_table) + marked_in(bds[i]->ip_table);
	return count + marked_in(es->route_table);
}

/* The events. */

static void never(struct event *event)
{
}

static void wait_set(enum table_kind kind, bool open)
{
	struct graceful_restart_info *gr_info = gr_of(kind);

	if (open)
		event_add_timer(bm->master, never, NULL, 3600, &gr_info->t_select_deferral);
	else
		event_cancel(&gr_info->t_select_deferral);
}

/* The work queue run to its end: removed paths reaped. */
static void drain(void)
{
	struct event ev = { .arg = bgp->process_queue, .master = bm->master };

	while (bgp->process_queue && !work_queue_empty(bgp->process_queue)) {
		event_cancel(&bgp->process_queue->event);
		work_queue_run(&ev);
	}
}

static void path_add(struct bgp_dest *dest)
{
	struct attr attr = {};
	struct bgp_path_info *pi;

	bgp_attr_default_set(&attr, bgp, BGP_ORIGIN_IGP);
	pi = info_make(ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL, 0, peer, bgp_attr_intern(&attr), dest);
	bgp_path_info_add(dest, pi);
}

static bool of_neighbor(const struct bgp_path_info *pi)
{
	return pi->peer == peer && !CHECK_FLAG(pi->flags, BGP_PATH_REMOVED);
}

static unsigned int paths_of(enum table_kind kind)
{
	struct bgp_dest *dest = dest_get(kind);
	struct bgp_path_info *pi;
	unsigned int count = 0;

	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
		count += of_neighbor(pi);
	bgp_dest_unlock_node(dest);
	return count;
}

static void path_lose(enum table_kind kind)
{
	struct bgp_dest *dest = dest_get(kind);
	struct bgp_path_info *pi;

	for (pi = bgp_dest_get_bgp_path_info(dest); pi && !of_neighbor(pi); pi = pi->next)
		;
	if (pi && (kind == T_V4 || kind == T_RD))
		bgp_rib_remove(dest, pi, peer, afi_of(kind), safi_of(kind));
	else if (pi)
		dest = bgp_path_info_reap(dest, pi);
	bgp_dest_unlock_node(dest);
	drain();
}

/* Every path of the neighbor out of table, the walk's step gives back the last lock. */
static void table_empty(struct bgp_table *table)
{
	struct bgp_dest *dest;
	struct bgp_path_info *pi, *next;

	for (dest = bgp_table_top(table); dest; dest = bgp_route_next(dest)) {
		for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = next) {
			next = pi->next;
			if (pi->peer != peer)
				continue;
			dest = bgp_path_info_reap(dest, pi);
			assert(dest);
		}
	}
}

static void paths_empty(enum table_kind kind)
{
	struct bgp_dest *dest = dest_get(kind);
	struct bgp_table *table = bgp_dest_table(dest);

	bgp_table_lock(table);
	bgp_dest_unlock_node(dest);
	table_empty(table);
	bgp_table_unlock(table);
}

enum step { S_ADD, S_LOSE, S_SELECT, S_HOLD, S_WAIT, S_EMPTY, S_COUNT };

static const char *const step_names[S_COUNT] = { "add", "lose", "select", "hold", "wait", "empty" };

struct walk {
	enum table_kind kind;
	bool open;
	struct bgp_dest *held;
};

/* False: the event can not happen here. */
static bool step_do(struct walk *w, enum step step)
{
	struct bgp_dest *dest;

	switch (step) {
	case S_ADD:
		if (paths_of(w->kind) == PATHS)
			return false;
		dest = dest_get(w->kind);
		path_add(dest);
		bgp_dest_unlock_node(dest);
		return true;
	case S_LOSE:
		if (!paths_of(w->kind))
			return false;
		path_lose(w->kind);
		return true;
	case S_SELECT:
		bgp_do_deferred_path_selection(bgp, afi_of(w->kind), safi_of(w->kind));
		drain();
		return true;
	case S_HOLD:
		if (w->held) {
			bgp_dest_unlock_node(w->held);
			w->held = NULL;
		} else
			w->held = dest_get(w->kind);
		return true;
	case S_WAIT:
		w->open = !w->open;
		wait_set(w->kind, w->open);
		return true;
	case S_EMPTY:
		paths_empty(w->kind);
		return true;
	case S_COUNT:
		break;
	}
	return false;
}

/* One sequence from an empty destination and an open wait, and back to that. */
static void sequence_run(enum table_kind kind, const enum step *steps)
{
	struct walk w = { .kind = kind, .open = true };
	uint32_t *count = &gr_of(kind)->gr_deferred;
	char where[128] = "";

	wait_set(kind, true);
	for (size_t i = 0; i < STEPS; i++) {
		if (!step_do(&w, steps[i]))
			break;
		strlcat(where, i ? ", " : "", sizeof(where));
		strlcat(where, step_names[steps[i]], sizeof(where));
		due(where, "deferred destinations", *count, marked(kind));
		if (steps[i] == S_SELECT)
			due(where, "deferred after the walk", *count, 0);
	}

	paths_empty(kind);
	if (w.held)
		bgp_dest_unlock_node(w.held);
	if (w.open)
		wait_set(kind, false);
	event_cancel(&gr_of(kind)->t_route_select);
	strlcat(where, ", all gone", sizeof(where));
	due(where, "deferred destinations", *count, 0);
	/* the next sequence starts right, whatever this one left */
	*count = 0;
}

static void sequence_cases(void)
{
	enum step steps[STEPS];
	unsigned int sequences = 1;
	char name[160];

	for (size_t i = 0; i < STEPS; i++)
		sequences *= S_COUNT;
	for (enum table_kind kind = 0; kind < T_COUNT; kind++) {
		for (unsigned int n = 0; n < sequences; n++) {
			unsigned int rest = n;

			for (size_t i = 0; i < STEPS; i++, rest /= S_COUNT)
				steps[i] = rest % S_COUNT;
			sequence_run(kind, steps);
		}
		snprintfrr(name, sizeof(name), "every sequence of events in %s", kind_names[kind]);
		end(name);
	}
}

/* A table ends with destinations another user still holds. */
static void table_end_case(void)
{
	struct bgp_table *table = bgp_table_init(bgp, AFI_IP, SAFI_UNICAST);
	uint32_t *count = &gr_of(T_V4)->gr_deferred;
	struct prefix p;

	wait_set(T_V4, true);
	for (unsigned int i = 0; i < 3; i++) {
		struct bgp_dest *dest;

		str2prefix("10.2.0.0/24", &p);
		p.u.prefix4.s_addr |= htonl(i << 8);
		dest = bgp_node_get(table, &p);
		path_add(dest);
	}
	due("before the end", "deferred destinations", *count, 3);
	table_empty(table);
	due("without a path", "deferred destinations", *count, marked_in(table));
	bgp_table_finish(&table);
	due("after the end", "deferred destinations", *count, 0);
	wait_set(T_V4, false);
	*count = 0;
	end("a table that ends takes its destinations out of the count");
}

/* Two bridge domains, together more than a batch: a walk takes a full one, each destination once. */
static void batch_case(void)
{
	uint32_t *count = &gr_of(T_VNI)->gr_deferred;
	const uint32_t all = array_size(bds) * VNI_MACS;
	union {
		struct prefix p;
		struct prefix_evpn evp;
	} key;

	wait_set(T_VNI, true);
	for (size_t i = 0; i < array_size(bds); i++)
		for (unsigned int n = 0; n < VNI_MACS; n++) {
			struct bgp_dest *dest;

			memset(&key, 0, sizeof(key));
			mac_key(&key.p, n);
			dest = bgp_node_get(bds[i]->mac_table, &key.p);
			path_add(dest);
			bgp_dest_unlock_node(dest);
		}
	due("before the walk", "deferred destinations", *count, all);
	bgp_evpn_handle_deferred_bestpath_for_vnis(bgp, 0);
	due("after one walk", "deferred destinations", *count, all - BGP_MAX_BEST_ROUTE_SELECT);
	bgp_evpn_handle_deferred_bestpath_for_vnis(bgp, 0);
	due("after the second walk", "deferred destinations", *count, 0);
	for (size_t i = 0; i < array_size(bds); i++)
		table_empty(bds[i]->mac_table);
	wait_set(T_VNI, false);
	*count = 0;
	end("a walk over the VNIs selects a full batch");
}

static void start(void)
{
	static const char *const tree[] = {
		"{\"frr-services:services\":{\"domain\":[{",
		"\"name\":\"dc\",\"underlay-vrf\":\"default\",\"transport\":{\"vxlan\":{}}}],",
		"\"vpls\":[{\"name\":\"bd100\",\"domain\":[{\"name\":\"dc\",\"evpn\":{\"vni\":100}}]},",
		"{\"name\":\"bd200\",\"domain\":[{\"name\":\"dc\",\"evpn\":{\"vni\":200}}]}]},",
		"\"frr-vrf:vrf\":[{\"name\":\"default\",\"type\":\"underlay\",\"frr-bgp:bgp\":{",
		"\"autonomous-system\":65001,\"router-id\":\"192.0.2.1\",\"neighbor\":[{",
		"\"address\":\"192.0.2.2\",\"remote-as\":65001,\"address-family\":{\"l2vpn-evpn\":{",
		"\"admin-state\":\"enable\"}}}]}}]}",
	};
	char text[1024] = "";
	static const vni_t vnis[] = { 100, 200 };
	struct zapi_evpn_name name;
	struct in_addr mcast = {};
	struct ipaddr vtep;
	union sockunion su;

	for (size_t i = 0; i < array_size(tree); i++)
		strlcat(text, tree[i], sizeof(text));
	if (!model_committed(text)) {
		printf("refused: %s\n", model_refusal());
		exit(2);
	}
	bgp = bgp_get_default();
	given("the default instance", !!bgp);
	str2ipaddr("192.0.2.1", &vtep);
	for (size_t i = 0; i < array_size(bds); i++) {
		zapi_evpn_name_l2(&name, "dc", i ? "bd200" : "bd100", "", vnis[i]);
		bgp_model_evpn_vni_add(bgp, &name,
				       l2_said(&name, &vtep, VRF_DEFAULT, mcast, 1100 + i));
		bds[i] = evpn_bd_lookup(bgp, vnis[i]);
		given("a live bridge domain", bds[i] && evpn_bd_is_live(bds[i]));
	}
	str_to_esi("03:00:00:5e:00:53:00:00:00:01", &esi);
	bgp_evpn_local_es_add(bgp, &esi, vtep, true, 32767, false, false, 0);
	es = test_evpn_segment(&esi);
	given("a local segment", !!es);

	str2sockunion("192.0.2.2", &su);
	peer = peer_lookup(bgp, &su);
	given("the neighbor", !!peer);
	/* a session of this restarter with a neighbor that did not restart */
	SET_FLAG(peer->flags, PEER_FLAG_GRACEFUL_RESTART);
	SET_FLAG(peer->cap, PEER_CAP_RESTART_ADV | PEER_CAP_RESTART_RCV |
				    PEER_CAP_GRACEFUL_RESTART_R_BIT_ADV);
	drain();
	given("nothing deferred", !gr_of(T_V4)->gr_deferred && !gr_of(T_RD)->gr_deferred);
}

int main(int argc, char **argv)
{
	/* each line out at once, also before an abort */
	setvbuf(stdout, NULL, _IOLBF, 0);
	model_process_startup();
	start();

	table_end_case();
	batch_case();
	sequence_cases();

	bgp_evpn_local_es_del(bgp, &esi);
	drain();
	model_committed(NULL);
	model_process_shutdown();
	return failed;
}
