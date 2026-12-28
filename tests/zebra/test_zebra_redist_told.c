// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What the clients that redistribute have been told of a prefix, while its
 * routes come and go and the requests to the kernel are on their way.
 *
 * A route of one protocol loses its place to that of another one. The answer
 * of the kernel to that can come late, be a refusal, or be of no use any more:
 * the new route is gone, its device went, or a third route took the place. At
 * rest each client has the route that the kernel forwards by, if it asked for
 * routes of that protocol and the protocol still has it, and nothing else. Each
 * route has a tag of its own: another one of the same protocol, that takes its
 * place or that another VRF put into the table, is not the same route.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <linux/if.h>
#include <linux/nexthop.h>
#include <linux/rtnetlink.h>

#include "lib/command.h"
#include "lib/debug.h"
#include "lib/frrevent.h"
#include "lib/hash.h"
#include "lib/if.h"
#include "lib/lib_vty.h"
#include "lib/nexthop.h"
#include "lib/nexthop_group.h"
#include "lib/northbound.h"
#include "lib/privs.h"
#include "lib/srcdest_table.h"
#include "lib/vrf.h"
#include "lib/wheel.h"

#include "zebra/connected.h"
#include "zebra/interface.h"
#include "zebra/redistribute.h"
#include "zebra/rib.h"
#include "zebra/router-id.h"
#include "zebra/table_manager.h"
#include "zebra/zebra_backend.h"
#include "zebra/zebra_dplane.h"
#include "zebra/zebra_evpn.h"
#include "zebra/zebra_neigh.h"
#include "zebra/zebra_nhg.h"
#include "zebra/zebra_nhg_private.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_vrf.h"
#include "zebra/zebra_vxlan.h"
#include "zebra/zserv.h"

#include "tests/zebra/test_zebra_redist_told.h"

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

#define DEVICE_UP (IFF_UP | IFF_RUNNING | IFF_LOWER_UP)

/*
 * The routes of the prefix, each over a device of its own. A later one wins.
 * FOREIGN is the static route that another VRF put into the table: no client
 * takes it.
 */
enum source { BGP, OSPF, STATIC, FOREIGN, SOURCES };

#define VRF_OTHER 5

static const struct {
	const char *device;
	vrf_id_t vrf;
	int type;
	uint8_t distance;
	uint32_t metric;
} sources[SOURCES] = {
	[BGP] = { "a", VRF_DEFAULT, ZEBRA_ROUTE_BGP, 20, 33 },
	[OSPF] = { "b", VRF_DEFAULT, ZEBRA_ROUTE_OSPF, 20, 14 },
	[STATIC] = { "c", VRF_DEFAULT, ZEBRA_ROUTE_STATIC, 1, 7 },
	[FOREIGN] = { "d", VRF_OTHER, ZEBRA_ROUTE_STATIC, 1, 0 },
};
#define IFINDEX(source) (10 + (int)(source))

static struct interface *devices[SOURCES];
/* the tag of the route that the source has, 0 for none */
static route_tag_t given[SOURCES];
static struct prefix where;

enum who { WANTS_BGP, WANTS_OSPF, WANTS_ALL, CLIENTS };

static struct {
	struct zserv *client;
	bool wants[SOURCES];
	/* the tag of the route it has, 0 for none, and the type */
	route_tag_t has;
	int type;
} clients[CLIENTS] = {
	[WANTS_BGP] = { .wants = { [BGP] = true } },
	[WANTS_OSPF] = { .wants = { [OSPF] = true } },
	[WANTS_ALL] = { .wants = { [BGP] = true, [OSPF] = true, [STATIC] = true } },
};

#define QUEUE 256

struct request {
	struct zebra_dplane_ctx *ctx;
	uint64_t seq, old_seq;
	/* how often the device had gone down then */
	unsigned int downs;
};

static unsigned int downs[SOURCES];

/*
 * The routes name a nexthop group, and the kernel drops that with its device: a
 * request for a route that names one that is gone is refused. Only then a request
 * can fail before the kernel sees it, where zebra knows of no such group
 * (dplane_ctx_route_init()).
 */
static bool by_groups;

static struct {
	/* the tag of the route it has, 0 for none, and its device */
	route_tag_t tag;
	enum source source;
	ifindex_t ifindex;
	struct request requests[QUEUE], answers[QUEUE];
	size_t request_first, request_end, answer_first, answer_end;
} kernel;

/* the next request does not get as far as the kernel's queue */
static bool request_fails;

/*
 * The kernel took a route by an answer that names no entry: its entry has gone, or
 * was in a later request, which gave it another number.
 */
static bool number_gone;
/* The clients had been told of none of its kind then */
static bool told_no_such;

/* the numbers of the answer zebra is at */
static uint64_t answer_seq, answer_old_seq;
static int (*results)(struct dplane_ctx_list_head *ctxs);

__typeof__(dplane_ctx_get_seq(NULL)) __wrap_dplane_ctx_get_seq(const struct zebra_dplane_ctx *ctx)
{
	return answer_seq;
}

__typeof__(dplane_ctx_get_old_seq(NULL))
__wrap_dplane_ctx_get_old_seq(const struct zebra_dplane_ctx *ctx)
{
	return answer_old_seq;
}

void __wrap_zebra_dplane_init(int (*results_fp)(struct dplane_ctx_list_head *))
{
	__real_zebra_dplane_init(results_fp);
	results = results_fp;
}

enum zebra_dplane_result __wrap_dplane_nexthop_delete(struct nhg_hash_entry *nhe)
{
	return ZEBRA_DPLANE_REQUEST_QUEUED;
}

enum zebra_dplane_result __wrap_dplane_intf_speed_get(const struct interface *ifp)
{
	return ZEBRA_DPLANE_REQUEST_QUEUED;
}

/* as dplane_route_update_internal() */
static enum zebra_dplane_result route_request(enum dplane_op_e op, struct route_node *rn,
					      struct route_entry *re, struct route_entry *old_re)
{
	struct request request = {};

	/* a delete needs nothing that could be missing */
	if (request_fails && op != DPLANE_OP_ROUTE_DELETE) {
		request_fails = false;
		return ZEBRA_DPLANE_REQUEST_FAILURE;
	}
	request.ctx = dplane_ctx_alloc();
	assert(dplane_ctx_route_init(request.ctx, op, rn, re) == 0);
	request.downs = downs[dplane_ctx_get_ng(request.ctx)->nexthop->ifindex - IFINDEX(0)];
	re->dplane_sequence = request.seq = zebra_router_get_next_sequence();
	if (old_re && old_re != re)
		old_re->dplane_sequence = request.old_seq = zebra_router_get_next_sequence();
	assert(kernel.request_end < QUEUE);
	kernel.requests[kernel.request_end++] = request;
	return ZEBRA_DPLANE_REQUEST_QUEUED;
}

enum zebra_dplane_result __wrap_dplane_route_add(struct route_node *rn, struct route_entry *re)
{
	return route_request(DPLANE_OP_ROUTE_INSTALL, rn, re, NULL);
}

enum zebra_dplane_result __wrap_dplane_route_update(struct route_node *rn, struct route_entry *re,
						    struct route_entry *old_re)
{
	return route_request(DPLANE_OP_ROUTE_UPDATE, rn, re, old_re);
}

enum zebra_dplane_result __wrap_dplane_route_delete(struct route_node *rn, struct route_entry *re)
{
	return route_request(DPLANE_OP_ROUTE_DELETE, rn, re, NULL);
}

/*
 * As the daemons do it: the route of another protocol takes the place of the one
 * before. One in the wrong VRF is none that this router has.
 */
int __wrap_zserv_send_message(struct zserv *client, struct stream *msg)
{
	struct zapi_route route;
	struct zmsghdr header;
	enum who who;

	for (who = 0; who < CLIENTS && clients[who].client != client; who++)
		;
	stream_set_getp(msg, 0);
	assert(who < CLIENTS && zapi_parse_header(msg, &header));
	if (header.command == ZEBRA_REDISTRIBUTE_ROUTE_ADD ||
	    header.command == ZEBRA_REDISTRIBUTE_ROUTE_DEL) {
		assert(zapi_route_decode(msg, &route) == 0);
		if (header.command == ZEBRA_REDISTRIBUTE_ROUTE_ADD) {
			clients[who].has = header.vrf_id == VRF_DEFAULT ? route.tag : ROUTE_TAG_MAX;
			clients[who].type = route.type;
		} else if (clients[who].type == route.type) {
			clients[who].has = 0;
		}
	}
	stream_free(msg);
	return 0;
}

static void turn_over(struct event *event)
{
	*(bool *)EVENT_ARG(event) = true;
}

/* zebra does what it has to do before it hears of the next thing */
static void settle(void)
{
	struct event ev;
	unsigned int i;
	bool over;

	/* an event can ask for one more, twice is enough */
	for (i = 0; i < 2; i++) {
		over = false;
		event_add_event(zrouter.master, turn_over, &over, 0, NULL);
		while ((!over || zrouter.mq->size) && event_fetch(zrouter.master, &ev))
			event_call(&ev);
	}
}

static bool is_up(enum source source)
{
	return CHECK_FLAG(devices[source]->flags, DEVICE_UP);
}

/* The kernel comes to the next request. A refused one leaves what was there. */
static void kernel_takes_one(bool refuses)
{
	struct request *request = &kernel.requests[kernel.request_first++];
	enum dplane_op_e op = dplane_ctx_get_op(request->ctx);
	const struct nexthop *nexthop = dplane_ctx_get_ng(request->ctx)->nexthop;
	const enum source source = nexthop->ifindex - IFINDEX(0);
	bool taken = !refuses && is_up(source) && (!by_groups || request->downs == downs[source]);

	if (op == DPLANE_OP_ROUTE_DELETE) {
		kernel.tag = 0;
		taken = true;
	} else if (taken) {
		kernel.tag = dplane_ctx_get_tag(request->ctx);
		kernel.source = source;
		kernel.ifindex = nexthop->ifindex;
	}
	dplane_ctx_set_status(request->ctx,
			      taken ? ZEBRA_DPLANE_REQUEST_SUCCESS : ZEBRA_DPLANE_REQUEST_FAILURE);
	kernel.answers[kernel.answer_end++] = *request;
}

static const rib_dest_t *prefix_is(void)
{
	struct route_node *rn =
		route_node_lookup(zebra_vrf_table(AFI_IP, SAFI_UNICAST, VRF_DEFAULT), &where);

	if (!rn)
		return NULL;
	route_unlock_node(rn);
	return rib_dest_from_rnode(rn);
}

static bool is_told_of(int type, vrf_id_t vrf_id)
{
	const rib_dest_t *dest = prefix_is();

	return dest && dest->redist_told.type == type &&
	       dest->redist_told.foreign == (vrf_id != VRF_DEFAULT);
}

static bool names_an_entry(uint64_t seq)
{
	struct route_node *rn =
		route_node_lookup(zebra_vrf_table(AFI_IP, SAFI_UNICAST, VRF_DEFAULT), &where);
	struct route_entry *re;
	bool found = false;

	if (!rn)
		return false;
	RNODE_FOREACH_RE (rn, re)
		found = found || re->dplane_sequence == seq;
	route_unlock_node(rn);
	return found;
}

static void zebra_hears(void)
{
	const struct request *answer = &kernel.answers[kernel.answer_first++];
	struct dplane_ctx_list_head ctxs;

	if (dplane_ctx_get_status(answer->ctx) == ZEBRA_DPLANE_REQUEST_SUCCESS) {
		told_no_such = !is_told_of(dplane_ctx_get_type(answer->ctx),
					   dplane_ctx_get_vrf(answer->ctx));
		number_gone = dplane_ctx_get_op(answer->ctx) != DPLANE_OP_ROUTE_DELETE &&
			      !names_an_entry(answer->seq);
	}

	answer_seq = answer->seq;
	answer_old_seq = answer->old_seq;
	dplane_ctx_q_init(&ctxs);
	dplane_ctx_enqueue_tail(&ctxs, answer->ctx);
	results(&ctxs);
	settle();
}

/* the kernel and zebra come to rest, false: they do not */
static bool rest(void)
{
	unsigned int i;

	settle();
	for (i = 0; i < QUEUE / 2; i++) {
		if (kernel.answer_first < kernel.answer_end)
			zebra_hears();
		else if (kernel.request_first < kernel.request_end)
			kernel_takes_one(false);
		else {
			kernel.answer_first = kernel.answer_end = 0;
			kernel.request_first = kernel.request_end = 0;
			return true;
		}
	}
	return false;
}

/* A new route of the source, in the place of the one it has */
static void comes(enum source source)
{
	static route_tag_t tags;
	struct route_entry *re = zebra_rib_route_entry_new(sources[source].vrf,
							   sources[source].type, 0, 0, 0,
							   RT_TABLE_MAIN, sources[source].metric,
							   0, sources[source].distance, ++tags);
	struct nexthop_group *nhg = nexthop_group_new();

	nexthop_group_add_sorted(nhg, nexthop_from_ifindex(IFINDEX(source), VRF_DEFAULT));
	rib_add_multipath(AFI_IP, SAFI_UNICAST, &where, NULL, re, nhg, false, false);
	nexthop_group_delete(&nhg);
	given[source] = tags;
	settle();
}

static void goes(enum source source)
{
	rib_delete(AFI_IP, SAFI_UNICAST, sources[source].vrf, sources[source].type, 0, 0, &where,
		   NULL, NULL, 0, RT_TABLE_MAIN, sources[source].metric, sources[source].distance,
		   false);
	given[source] = 0;
	settle();
}

/* The kernel drops the route over a device that goes down, in silence */
static void device_flips(enum source source)
{
	struct interface *ifp = devices[source];

	if (is_up(source)) {
		UNSET_FLAG(ifp->flags, DEVICE_UP);
		downs[source]++;
		if (kernel.ifindex == ifp->ifindex)
			kernel.tag = 0;
		if_down(ifp);
	} else {
		SET_FLAG(ifp->flags, DEVICE_UP);
		if_up(ifp, true);
	}
	settle();
}

static void registers(enum who who, bool in)
{
	struct stream *msg = stream_new(16);
	struct zebra_vrf *zvrf = zebra_vrf_lookup_by_id(VRF_DEFAULT);
	struct zmsghdr header = {};
	enum source source;

	for (source = 0; source < SOURCES; source++) {
		if (!clients[who].wants[source])
			continue;
		stream_reset(msg);
		stream_putc(msg, AFI_IP);
		stream_putc(msg, sources[source].type);
		stream_putw(msg, 0);
		if (in)
			zebra_redistribute_add(clients[who].client, &header, msg, zvrf);
		else
			zebra_redistribute_delete(clients[who].client, &header, msg, zvrf);
	}
	/* a client that ends its registration lets go of the routes by itself */
	if (!in)
		clients[who].has = 0;
	stream_free(msg);
}

/* What can happen next */
enum happens {
	BGP_COMES, /* also in the place of the one that is there */
	BGP_GOES,
	OSPF_COMES,
	OSPF_GOES,
	STATIC_COMES,
	STATIC_GOES,
	FOREIGN_COMES,
	FOREIGN_GOES,
	OSPF_DEVICE, /* goes down, or up */
	BGP_DEVICE,
	KERNEL,	 /* comes to the next request */
	REFUSES, /* and refuses it */
	FAILS,	 /* the next request, before the kernel sees it */
	ZEBRA,	 /* hears of the next answer */
	RESTS,
	REGISTERS, /* the client of all ends its registration, or begins one */
	HAPPENS,
};

static bool registered = true;
/*
 * The route that the kernel had when the client of all began its registration, if
 * its source had let go of it: zebra has no entry to give the client.
 */
static route_tag_t registered_behind;

/* false: it can not happen now, or changes nothing */
static bool happens(enum happens what)
{
	switch (what) {
	case BGP_COMES:
	case OSPF_COMES:
	case STATIC_COMES:
	case FOREIGN_COMES:
		comes(what / 2);
		return true;
	case BGP_GOES:
	case OSPF_GOES:
	case STATIC_GOES:
	case FOREIGN_GOES:
		if (!given[what / 2])
			return false;
		goes(what / 2);
		return true;
	case OSPF_DEVICE:
		device_flips(OSPF);
		return true;
	case BGP_DEVICE:
		device_flips(BGP);
		return true;
	case KERNEL:
	case REFUSES:
		if (kernel.request_first == kernel.request_end)
			return false;
		kernel_takes_one(what == REFUSES);
		return true;
	case FAILS:
		if (request_fails || !by_groups)
			return false;
		request_fails = true;
		return true;
	case ZEBRA:
		if (kernel.answer_first == kernel.answer_end)
			return false;
		zebra_hears();
		return true;
	case RESTS:
		assert(rest());
		return true;
	case REGISTERS:
		registered = !registered;
		registers(WANTS_ALL, registered);
		registered_behind = kernel.tag && given[kernel.source] != kernel.tag ? kernel.tag
										     : 0;
		return true;
	case HAPPENS:
		break;
	}
	return false;
}

/*
 * Whether the clients should have the kernel's route. Its source has it still, or has
 * a newer one that has the place in the FIB, which the kernel refused.
 */
static bool forwards(void)
{
	enum source source, best = SOURCES;

	if (!kernel.tag || !given[kernel.source])
		return false;
	for (source = 0; source < SOURCES; source++)
		if (given[source] && is_up(source))
			best = source;
	return given[kernel.source] == kernel.tag || best == kernel.source;
}

/* The tag of the route that the client should have, 0 for none */
static route_tag_t expected(enum who who)
{
	return forwards() && clients[who].wants[kernel.source] && (who != WANTS_ALL || registered)
		       ? kernel.tag
		       : 0;
}

/*
 * It has that. Where the source has a newer one, which the kernel refused, and where
 * the number of the kernel's route is gone, it has one of the source: a client knows a
 * route by its type, instance and VRF.
 */
static bool has_it(enum who who)
{
	const route_tag_t tag = expected(who);

	if (!tag || (given[kernel.source] == tag && !number_gone))
		return clients[who].has == tag;
	return clients[who].has && clients[who].has != ROUTE_TAG_MAX &&
	       clients[who].type == sources[kernel.source].type;
}

/* Each client has the route that this router forwards by, if it asked for its protocol */
static bool all_have_it(void)
{
	enum who who;

	for (who = 0; who < CLIENTS; who++)
		if (!has_it(who))
			return false;
	return true;
}

/*
 * One exception: the clients have nothing while the kernel has a route whose
 * number is gone. Its entry was in two requests at once, and the kernel took the
 * first and refused each one after that. Zebra has no entry for the kernel's route
 * then. That is one of two cases, and the next route that the kernel takes settles it.
 */
enum unknown {
	/* the clients were told of no route of its kind before, there is none to keep */
	TOLD_NO_SUCH,
	/* the request that was refused, which has the place in the FIB, was for another kind */
	REFUSED_ANOTHER,
	UNKNOWNS,
};

static enum unknown is_unknown(void)
{
	const rib_dest_t *dest = prefix_is();
	enum who who;

	for (who = 0; who < CLIENTS; who++)
		if (clients[who].has)
			return UNKNOWNS;
	if (!number_gone)
		return UNKNOWNS;
	if (told_no_such)
		return TOLD_NO_SUCH;
	if (dest && dest->selected_fib &&
	    (dest->selected_fib->type != sources[kernel.source].type ||
	     dest->selected_fib->vrf_id != sources[kernel.source].vrf))
		return REFUSED_ANOTHER;
	return UNKNOWNS;
}

/*
 * The other one: the client of all has nothing because it registered when the source
 * had let go of the route that the kernel has. It gets the next one that is taken.
 */
static bool registered_too_late(void)
{
	enum who who;

	for (who = 0; who < CLIENTS; who++)
		if (who != WANTS_ALL && !has_it(who))
			return false;
	return registered_behind && registered_behind == kernel.tag && !clients[WANTS_ALL].has;
}

/* BGP's route is in the kernel, and those who want it have it */
static void start(void)
{
	enum source source;
	enum who who;

	request_fails = false;
	assert(rest());
	for (source = 0; source < SOURCES; source++) {
		if (given[source])
			goes(source);
		if (!is_up(source))
			device_flips(source);
	}
	if (!registered)
		assert(happens(REGISTERS));
	assert(rest() && !kernel.tag);
	/* what a row before left with a client is that row's failure */
	for (who = 0; who < CLIENTS; who++)
		clients[who].has = 0;
	comes(BGP);
	assert(rest());
	assert(kernel.source == BGP && forwards() && all_have_it());
}

#define ROW 7

static const struct {
	const char *name;
	enum happens row[ROW];
	size_t count;
} rows[] = {
	{ "the new route is taken, the old one goes later", { OSPF_COMES, RESTS, BGP_GOES }, 3 },
	{ "the old route goes, a new one comes", { BGP_GOES, OSPF_COMES }, 2 },
	{ "the new route goes before the answer, the old one goes later",
	  { OSPF_COMES, OSPF_GOES, BGP_GOES },
	  3 },
	{ "the old route goes, then the new one before the answer",
	  { OSPF_COMES, BGP_GOES, OSPF_GOES },
	  3 },
	{ "the device of the new route goes before the answer, then the old route",
	  { OSPF_COMES, KERNEL, OSPF_DEVICE, BGP_GOES },
	  4 },
	{ "the device of the new route goes behind the request, the old route before that",
	  { OSPF_COMES, KERNEL, BGP_GOES, OSPF_DEVICE },
	  4 },
	{ "the device of the new route goes and comes before the answer, the old route goes",
	  { OSPF_COMES, KERNEL, OSPF_DEVICE, BGP_GOES, OSPF_DEVICE },
	  5 },
	{ "the new route is refused, the old one stays", { OSPF_COMES, REFUSES, ZEBRA }, 3 },
	{ "the new route is refused, the old one goes later",
	  { OSPF_COMES, REFUSES, ZEBRA, BGP_GOES },
	  4 },
	{ "the new route is refused, the old one is gone",
	  { OSPF_COMES, BGP_GOES, REFUSES, ZEBRA },
	  4 },
	{ "a third route takes the place before the answer", { OSPF_COMES, STATIC_COMES }, 2 },
	{ "a third route takes the place before the answer, the two others go",
	  { OSPF_COMES, STATIC_COMES, OSPF_GOES, BGP_GOES },
	  4 },
	{ "the new route goes, comes again and goes before the first answer",
	  { OSPF_COMES, OSPF_GOES, OSPF_COMES, OSPF_GOES, BGP_GOES },
	  5 },
	{ "the device of the only route goes", { BGP_DEVICE }, 1 },
	{ "the device of the only route goes and comes", { BGP_DEVICE, BGP_DEVICE }, 2 },
	{ "a client registers while the request is out", { REGISTERS, OSPF_COMES, REGISTERS }, 3 },
	{ "a client registers while the request is out, which is refused",
	  { REGISTERS, OSPF_COMES, REGISTERS, REFUSES, ZEBRA },
	  5 },
	{ "another VRF's route is taken in the place of one of the same protocol",
	  { STATIC_COMES, RESTS, FOREIGN_COMES },
	  3 },
	{ "another VRF's route of the same protocol is refused, then a client registers",
	  { REGISTERS, STATIC_COMES, RESTS, FOREIGN_COMES, REFUSES, ZEBRA, REGISTERS },
	  7 },
	{ "a new route of the same protocol is taken", { BGP_COMES }, 1 },
	{ "a new route of the same protocol is refused", { BGP_COMES, REFUSES }, 2 },
	{ "the request for a new route of the same protocol fails at once",
	  { FAILS, BGP_COMES },
	  2 },
	{ "two new routes of the same protocol, the request for the second one fails at once",
	  { BGP_COMES, FAILS, BGP_COMES },
	  3 },
	{ "two new routes of the same protocol, the second one is refused",
	  { BGP_COMES, BGP_COMES, KERNEL, REFUSES },
	  4 },
	{ "a new route of the same protocol is refused, the next one is taken",
	  { BGP_COMES, REFUSES, ZEBRA, BGP_COMES },
	  4 },
	{ "a new route of the same protocol is refused, then it goes",
	  { BGP_COMES, REFUSES, ZEBRA, BGP_GOES },
	  4 },
	{ "a new route of the same protocol is refused, the kernel had taken another one",
	  { STATIC_COMES, STATIC_GOES, KERNEL, REFUSES },
	  4 },
	{ "the request for the new route fails at once, the old one stays",
	  { FAILS, OSPF_COMES },
	  2 },
	{ "the request for the new route fails at once, the old one goes later",
	  { FAILS, OSPF_COMES, RESTS, FAILS, BGP_GOES },
	  5 },
	{ "the answer for a route comes when the request for the next one has failed at once",
	  { OSPF_COMES, FAILS, STATIC_COMES },
	  3 },
};

static bool row_holds(const enum happens *row, size_t count)
{
	size_t i;

	start();
	for (i = 0; i < count; i++)
		if (!happens(row[i]))
			return true;
	assert(rest());
	return all_have_it();
}

static void row_is_printed(const char *what, const enum happens *row, size_t count)
{
	size_t i;

	printf("%s, with%s groups:", what, by_groups ? "" : "out");
	for (i = 0; i < count; i++)
		printf(" %d", row[i]);
	printf(", the clients should have %u %u %u, they have %u %u %u\n", expected(0),
	       expected(1), expected(2), clients[0].has, clients[1].has, clients[2].has);
}

/* Every row of up to LONG things that happen. A row that can not happen has no longer ones. */
#define LONG 4

static unsigned int every_row(size_t *tried, unsigned int *unknown, unsigned int *late)
{
	unsigned int broken = 0;
	enum unknown why;
	size_t count, i, number, all;
	enum happens row[LONG];

	for (count = 1, all = HAPPENS; count <= LONG; count++, all *= HAPPENS)
		for (number = 0; number < all; number++) {
			size_t left = number;

			for (i = 0; i < count; i++, left /= HAPPENS)
				row[i] = left % HAPPENS;
			(*tried)++;
			if (row_holds(row, count))
				continue;
			why = is_unknown();
			if (why < UNKNOWNS) {
				unknown[why]++;
				continue;
			}
			if (registered_too_late()) {
				(*late)++;
				continue;
			}
			if (broken++ < 5)
				row_is_printed("broken", row, count);
		}
	return broken;
}

static unsigned int ra_key(const void *arg)
{
	return 0;
}

static void ra_run(void *arg)
{
}

static const struct frr_yang_module_info *const modules[] = { ZEBRA_YANG_MODULES };

static void client_starts(enum who who)
{
	struct zserv *client = XCALLOC(MTYPE_TMP, sizeof(*client));
	unsigned int type;
	afi_t afi;

	/* none of the owners of a route */
	client->proto = ZEBRA_ROUTE_SHARP;
	for (afi = 0; afi < AFI_MAX; afi++) {
		for (type = 0; type < ZEBRA_ROUTE_MAX; type++)
			vrf_bitmap_init(&client->redist[afi][type]);
		vrf_bitmap_init(&client->redist_default[afi]);
	}
	zserv_client_list_add_tail(&zrouter.client_list, client);
	clients[who].client = client;
	registers(who, true);
}

static void setup(void)
{
	struct zebra_vrf *zvrf;
	enum source source;
	struct vrf *def, *other;
	enum who who;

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
	router_id_init(def->info);
	zvrf = def->info;
	zvrf->table_id = RT_TABLE_MAIN;
	zvrf->table[AFI_IP][SAFI_UNICAST] = zebra_router_get_table(zvrf, RT_TABLE_MAIN, AFI_IP,
								   SAFI_UNICAST);
	other = vrf_get(VRF_OTHER, "other");
	((struct zebra_vrf *)other->info)->table_id = VRF_OTHER;
	/* nothing else takes the requests, the route queue is not to wait for that */
	dplane_set_in_queue_limit(UINT32_MAX, true);
	zrouter.ribq->spec.hold = 0;
	/* the routes carry their nexthops themselves */
	zebra_router_set_supports_nhgs(false);
	zebra_nhg_enable_kernel_nexthops(false);

	str2prefix("10.0.94.0/24", &where);
	for (source = 0; source < SOURCES; source++) {
		devices[source] = if_get_by_name(sources[source].device, VRF_DEFAULT,
						 VRF_DEFAULT_NAME);
		if_set_index(devices[source], IFINDEX(source));
		SET_FLAG(devices[source]->status, ZEBRA_INTERFACE_ACTIVE);
		device_flips(source);
	}
	for (who = 0; who < CLIENTS; who++)
		client_starts(who);
}

int main(int argc, char **argv)
{
	unsigned int broken, unknown[UNKNOWNS] = {}, late = 0;
	size_t i, tried = 0;
	int failed = 0;
	bool holds;

	setvbuf(stdout, NULL, _IOLBF, 0);
	setup();

	by_groups = true;
	for (i = 0; i < array_size(rows); i++) {
		holds = row_holds(rows[i].row, rows[i].count);
		printf("%s: %s\n", rows[i].name, holds ? "OK" : "failed");
		failed |= !holds;
	}
	broken = every_row(&tried, unknown, &late);
	by_groups = false;
	broken += every_row(&tried, unknown, &late);
	printf("%zu rows, %u broken\n", tried, broken);
	printf("told of none while the kernel has a route whose number is gone: %u rows where they had none of its kind, %u where one of another kind was refused\n",
	       unknown[TOLD_NO_SUCH], unknown[REFUSED_ANOTHER]);
	printf("registered behind the route that the kernel has, and has nothing: %u rows\n", late);
	printf("at rest each client has what the router forwards by, in every other row: %s\n",
	       broken ? "failed" : "OK");
	failed |= !!broken;
	printf("end.\n");
	/* the dataplane's provider and the requests it queued stay: no thread runs it */
	_exit(failed);
}
