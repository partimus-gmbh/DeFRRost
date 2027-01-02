// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The bgpd of the fuzzing harnesses, see bgp_world.h.
 */
#include <zebra.h>

#include <fcntl.h>

#include "frrevent.h"
#include "ipaddr.h"
#include "memory.h"
#include "stream.h"
#include "vrf.h"
#include "workqueue.h"
#include "zapi_evpn.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_aspath.h"
#include "bgpd/bgp_debug.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_fsm.h"
#include "bgpd/bgp_memory.h"
#include "bgpd/bgp_model_evpn.h"
#include "bgpd/bgp_nhg.h"
#include "bgpd/bgp_nht.h"
#include "bgpd/bgp_open.h"
#include "bgpd/bgp_packet.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_vty.h"

#include "tests/bgpd/test_bgp_model_process.h"
#include "tests/fuzz/bgp_world.h"
#include "tests/fuzz/fuzz.h"

#define TENANT_ID 10
#define L2VNI	  100
#define L3VNI	  4000

/* The configuration, from its smallest part to the whole. */
#define FAMILY(name) "\"" name "\":{\"admin-state\":\"enable\"}"
#define FAMILIES_IP(ip)                                                                           \
	FAMILY(ip "-unicast")                                                                     \
	"," FAMILY(ip "-multicast") "," FAMILY(ip "-vpn") "," FAMILY(ip "-flowspec") "," FAMILY(  \
		ip "-unreachability")
#define FAMILIES                                                                                  \
	FAMILIES_IP("ipv4")                                                                       \
	"," FAMILIES_IP("ipv6") "," FAMILY("l2vpn-evpn") "," FAMILY("link-state")
#define NEIGHBOR(address, as)                                                                     \
	"{\"address\":\"" address "\",\"remote-as\":" as ",\"address-family\":{" FAMILIES "}}"

#define TRANSPORT "\"underlay-vrf\":\"default\",\"transport\":{\"vxlan\":{}}"
#define DOMAIN	  "\"domain\":[{\"name\":\"dc\"," TRANSPORT "}]"
#define VPLS_VNI  "\"domain\":[{\"name\":\"dc\",\"evpn\":{\"vni\":100}}]"
#define VPLS	  "\"vpls\":[{\"name\":\"bd100\",\"vrf\":\"RED\"," VPLS_VNI "}]"
#define SERVICES  "\"frr-services:services\":{" DOMAIN "," VPLS "}"
#define OPEN_EBGP "\"router-id\":\"192.0.2.1\",\"ebgp-requires-policy\":false"
#define NEIGHBORS                                                                                 \
	"\"neighbor\":[" NEIGHBOR("192.0.2.2", "65001") "," NEIGHBOR("192.0.2.3", "65002") "]"
#define BGP(more) "\"frr-bgp:bgp\":{\"autonomous-system\":65001" more "}"
#define UNDERLAY                                                                                  \
	"{\"name\":\"default\",\"type\":\"underlay\"," BGP("," OPEN_EBGP "," NEIGHBORS) "}"
#define L3VPN_VNI "\"domain\":[{\"name\":\"dc\",\"evpn\":{\"l3vni\":4000}}]"
#define L3VPN	  "\"frr-services:l3vpn\":{" L3VPN_VNI "}"
#define TENANT	  "{\"name\":\"RED\",\"linux-vrf\":\"RED\",\"type\":\"tenant\"," BGP("") "," L3VPN "}"

static const char config[] = "{" SERVICES ",\"frr-vrf:vrf\":[" UNDERLAY "," TENANT "]}";

static struct peer *peers[2];

/* What a session changes in a neighbor, as it was before the input. */
static struct peer before;
static enum bgp_fsm_status status_before;

/*
 * From here on no timer is started, and the events that are scheduled run
 * before the next input (run_events()), but those of the state machine.
 */
static bool started;
static bool events_scheduled;

/*
 * The stand-ins. A next hop is always reachable, no zebra says otherwise.
 * The state machine does not act on the result of a message.
 */

bool __wrap_bgp_nht_peer_ask(struct peer *asking)
{
	return true;
}

struct bgp_path_nht_result __wrap_bgp_path_nht_sync(struct bgp_path_info *pi)
{
	return (struct bgp_path_nht_result){ .says = true, .valid = true };
}

int __wrap_bgp_getsockname(struct peer_connection *connection)
{
	return 0;
}

int __wrap_bgp_event_update(struct peer_connection *connection, enum bgp_fsm_events event)
{
	return FSM_PEER_NOOP;
}

bool __wrap_bgp_zebra_evpn_connected(void)
{
	return true;
}

void __wrap_bgp_zebra_evpn_replay_request(enum zapi_evpn_replay_scope scope,
					  const struct zapi_evpn_name *name, uint32_t id)
{
}

void __wrap__event_add_event(const struct xref_eventsched *xref, struct event_loop *m,
			     void (*fn)(struct event *), void *arg, int val, struct event **tref)
{
	if (started && fn == bgp_event)
		return;
	events_scheduled = true;
	__real__event_add_event(xref, m, fn, arg, val, tref);
}

void __wrap__event_add_timer(const struct xref_eventsched *xref, struct event_loop *m,
			     void (*fn)(struct event *), void *arg, long t, struct event **tref)
{
	if (!started)
		__real__event_add_timer(xref, m, fn, arg, t, tref);
}

void __wrap__event_add_timer_msec(const struct xref_eventsched *xref, struct event_loop *m,
				  void (*fn)(struct event *), void *arg, long t,
				  struct event **tref)
{
	if (!started)
		__real__event_add_timer_msec(xref, m, fn, arg, t, tref);
}

/* The world. */

static void given(const char *what, bool holds)
{
	if (holds)
		return;
	fprintf(stderr, "setup failed: %s %s\n", what, model_refusal());
	exit(2);
}

/* A work queue, run to its end. */
static void drain(struct work_queue *wq)
{
	struct event ev = { .arg = wq, .master = bm->master };

	while (wq && !work_queue_empty(wq)) {
		event_cancel(&wq->event);
		work_queue_run(&ev);
	}
}

/* The best paths of every instance, one round. Whether there were any. */
static bool drain_instances(void)
{
	struct listnode *node;
	struct bgp *bgp;
	bool any = false;

	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp)) {
		if (!bgp->process_queue || work_queue_empty(bgp->process_queue))
			continue;
		drain(bgp->process_queue);
		any = true;
	}
	return any;
}

static void last_event(struct event *event)
{
	*(bool *)EVENT_ARG(event) = true;
}

/* The scheduled events, until they schedule no more. */
static void run_events(void)
{
	while (events_scheduled) {
		struct event ev;
		bool done = false;

		event_add_event(bm->master, last_event, &done, 0, NULL);
		events_scheduled = false;
		while (!done && event_fetch(bm->master, &ev))
			event_call(&ev);
	}
}

/* Everything that the calls so far left to do. */
static void settle(void)
{
	do {
		run_events();
	} while (drain_instances() || events_scheduled);
}

static struct peer *peer_of(const char *address)
{
	union sockunion su;
	struct peer *peer;

	str2sockunion(address, &su);
	peer = peer_lookup(bgp_get_default(), &su);
	given("the neighbor", !!peer);

	/* what a NOTIFICATION is written to */
	peer->connection->fd = open("/dev/null", O_WRONLY | O_CLOEXEC);
	given("/dev/null", peer->connection->fd >= 0);

	/* makes the queue its routes are cleared through */
	bgp_clear_route(peer, AFI_IP, SAFI_UNICAST);
	return peer;
}

void bgp_world_start(void)
{
	struct ethaddr vrr = { .octet = { 0x02, 0, 0, 0, 2, 1 } };
	struct zapi_evpn_l2_said said = { .linux_vrf = "RED", .svi = ZAPI_EVPN_SVI_ROUTED };
	struct zapi_evpn_name name;
	struct aspath *own;
	struct ipaddr vtep;
	struct bgp *bgp;

	model_process_startup();
	fuzz_init();

	vrf_get(TENANT_ID, "RED");
	given("the configuration", model_committed(config));
	bgp = bgp_get_default();
	given("the instances", bgp && bgp_lookup_by_vrf_id(TENANT_ID));

	str2ipaddr("192.0.2.1", &vtep);
	zapi_evpn_name_l2(&name, "dc", "bd100", "RED", L2VNI);
	said.source = vtep;
	bgp_model_evpn_vni_add(bgp, &name, &said);
	zapi_evpn_name_l3(&name, "dc", "RED", L3VNI);
	bgp_model_evpn_l3vni_add(&name, TENANT_ID,
				 &(const struct zapi_evpn_l3_said){ .source = vtep, .own = vrr });

	peers[0] = peer_of("192.0.2.2");
	peers[1] = peer_of("192.0.2.3");
	/* the bucket arrays of the hashes and tables that grow with the routes */
	fuzz_mem_ignore("Hash Index");
	fuzz_mem_ignore("Typed-hash bucket");
	fuzz_mem_ignore("Typed-heap array");
	/* the event loop keeps the events that ran, and counts them by function */
	fuzz_mem_ignore("Thread");
	fuzz_mem_ignore("Thread stats");

	/* made with the first next hop group: its command node and the identifiers */
	bgp_nhg_window_told((struct nhg_window){ .first = 1, .last = 4096 });
	bgp_nhg_id_free(bgp_nhg_id_alloc());

	/* the path of bgpd's own routes keeps the text it was asked for once */
	own = aspath_empty(bgp->asnotation);
	aspath_print(own);
	aspath_unintern(&own);

	started = true;
	settle();
}

static void debug_set(unsigned long flags)
{
	term_bgp_debug_bestpath = flags;
	term_bgp_debug_flowspec = flags;
	term_bgp_debug_graceful_restart = flags;
	term_bgp_debug_labelpool = flags;
	term_bgp_debug_linkstate = flags;
	term_bgp_debug_neighbor_events = flags;
	term_bgp_debug_nht = flags;
	term_bgp_debug_packet = flags;
	term_bgp_debug_unreachability = flags;
	term_bgp_debug_update = flags;
	term_bgp_debug_vpn = flags;
	term_bgp_debug_zebra = flags;
}

struct peer *bgp_world_peer(uint8_t options)
{
	struct peer *peer = peers[CHECK_FLAG(options, BGP_WORLD_EBGP) ? 1 : 0];
	afi_t afi;
	safi_t safi;

	before = *peer;
	status_before = peer->connection->status;
	fuzz_mem_mark();

	peer->connection->status = Established;
	if (!CHECK_FLAG(options, BGP_WORLD_AS2))
		SET_FLAG(peer->cap, PEER_CAP_AS4_RCV | PEER_CAP_AS4_ADV);
	if (CHECK_FLAG(options, BGP_WORLD_EXTENDED)) {
		SET_FLAG(peer->cap, PEER_CAP_EXTENDED_MESSAGE_RCV | PEER_CAP_EXTENDED_MESSAGE_ADV);
		peer->max_packet_size = BGP_EXTENDED_MESSAGE_MAX_PACKET_SIZE;
	}
	debug_set(CHECK_FLAG(options, BGP_WORLD_DEBUG) ? ~0UL : 0);
	if (CHECK_FLAG(options, BGP_WORLD_LABELED)) {
		for (afi = AFI_IP; afi <= AFI_IP6; afi++) {
			peer->afc[afi][SAFI_UNICAST] = 0;
			peer->afc[afi][SAFI_LABELED_UNICAST] = 1;
		}
	}
	FOREACH_AFI_SAFI (afi, safi) {
		if (!peer->afc[afi][safi])
			continue;
		peer->afc_adv[afi][safi] = 1;
		peer->afc_recv[afi][safi] = 1;
		peer->afc_nego[afi][safi] = 1;
		if (CHECK_FLAG(options, BGP_WORLD_ADDPATH))
			SET_FLAG(peer->af_cap[afi][safi],
				 PEER_CAP_ADDPATH_AF_RX_ADV | PEER_CAP_ADDPATH_AF_TX_RCV);
		if (CHECK_FLAG(options, BGP_WORLD_ADJ_IN))
			SET_FLAG(peer->af_flags[afi][safi], PEER_FLAG_SOFT_RECONFIG);
	}
	return peer;
}

void bgp_world_receive(struct peer *peer, uint8_t type, const uint8_t *body, size_t size)
{
	struct peer_connection *connection = peer->connection;
	struct event ev = { .master = bm->master, .yield = LONG_MAX };
	struct stream *s;

	/* as bgp_io.c hands a message over: a stream of its exact size */
	s = stream_new(BGP_HEADER_SIZE + size);
	for (int i = 0; i < BGP_MARKER_SIZE; i++)
		stream_putc(s, 0xff);
	stream_putw(s, BGP_HEADER_SIZE + size);
	stream_putc(s, type);
	stream_put(s, body, size);

	monotime(&ev.real);
	frr_with_mutex (&connection->io_mtx) {
		stream_fifo_push(connection->ibuf, s);
	}
	frr_with_mutex (&bm->peer_connection_mtx) {
		peer_connection_fifo_add_tail(&bm->connection_fifo, connection);
	}
	bgp_process_packet(&ev);
}

void bgp_world_current(struct peer *peer, const uint8_t *body, size_t size)
{
	stream_free(peer->connection->curr);
	peer->connection->curr = stream_new(size);
	stream_put(peer->connection->curr, body, size);
}

void bgp_world_reset(struct peer *peer)
{
	struct peer_connection *connection = peer->connection;
	afi_t afi;
	safi_t safi;

	/* the best paths of what came, then all of it gone */
	settle();
	FOREACH_AFI_SAFI (afi, safi) {
		if (bgp_rib_safi(safi) == safi)
			bgp_clear_route(peer, afi, safi);
	}
	drain(peer->clear_node_queue);
	settle();

	FOREACH_AFI_SAFI (afi, safi) {
		if (peer->pcount[afi][safi] == before.pcount[afi][safi])
			continue;
		fprintf(stderr, "%s: %u routes of the neighbor counted after their removal\n",
			get_afi_safi_str(afi, safi, false), peer->pcount[afi][safi]);
		abort();
	}
	if (peer->lock != before.lock) {
		fprintf(stderr, "the neighbor has %d locks, %d before the input\n", peer->lock,
			before.lock);
		abort();
	}

	/* what a neighbor holds of its session */
	stream_fifo_clean(connection->ibuf);
	stream_fifo_clean(connection->obuf);
	stream_free(connection->curr);
	connection->curr = NULL;
	connection->status = status_before;
	stream_free(peer->last_reset_cause);
	XFREE(MTYPE_BGP_NOTIFICATION, peer->notify.data);
	XFREE(MTYPE_BGP_PEER_HOST, peer->hostname);
	XFREE(MTYPE_BGP_PEER_HOST, peer->domainname);
	XFREE(MTYPE_BGP_SOFT_VERSION, peer->soft_version);
	*peer = before;

	fuzz_mem_check();
}
