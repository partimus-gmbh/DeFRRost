// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What a client is told of a next hop while the routes of its prefix come and
 * go: two of the kernel, one of a daemon, and one that no way leads to. zebra
 * asks the kernel for nothing when a route of the kernel's own goes, so there is
 * no answer behind which it would look at who asked.
 *
 * At rest the client was told last of the route by which the kernel gets there, and
 * of none when it does not. No two messages in a row say the same, but for a
 * "none" in front of a route: that says that the one before was lost in between.
 *
 * Copyright (c) 2027 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <linux/if.h>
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
#include "lib/zclient.h"

#include "zebra/interface.h"
#include "zebra/rib.h"
#include "zebra/router-id.h"
#include "zebra/table_manager.h"
#include "zebra/zebra_backend.h"
#include "zebra/zebra_dplane.h"
#include "zebra/zebra_neigh.h"
#include "zebra/zebra_nhg.h"
#include "zebra/zebra_rnh.h"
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

/* The routes, each over a device of its own. The first of these that is there is in use. */
enum source { LOW, HIGH, OWNED, IDLE, SOURCES };

static const struct {
	const char *device;
	int type;
	uint8_t distance;
	uint32_t metric;
} sources[SOURCES] = {
	[LOW] = { "a", ZEBRA_ROUTE_KERNEL, 0, 100 },
	[HIGH] = { "b", ZEBRA_ROUTE_KERNEL, 0, 200 },
	[OWNED] = { "c", ZEBRA_ROUTE_OSPF, 110, 14 },
	/* its gateway is out of reach */
	[IDLE] = { "d", ZEBRA_ROUTE_SHARP, 150, 0 },
};
#define IFINDEX(source) (10 + (int)(source))

#define TRACKED 2

/* a prefix, the route of the kernel around it that stays, and what the client asks for */
static const struct where {
	const char *name, *prefix, *around, *tracked[TRACKED], *out_of_reach;
} places[] = {
	{ "the default route", "0.0.0.0/0", NULL, { "0.0.0.0/0", "192.0.2.1/32" }, "192.0.2.9" },
	{ "the default route of IPv6", "::/0", NULL, { "::/0", "2001:db8::1/128" }, "2001:db8::9" },
	{ "another prefix", "10.9.0.0/24", NULL, { "10.9.0.0/24", "10.9.0.5/32" }, "192.0.2.9" },
	{ "another one of IPv6",
	  "2001:db8:9::/64",
	  NULL,
	  { "2001:db8:9::/64", "2001:db8:9::5/128" },
	  "2001:db8::9" },
	{ "a prefix in a wider one",
	  "10.9.0.0/24",
	  "10.0.0.0/8",
	  { "10.9.0.0/24", "10.9.0.5/32" },
	  "192.0.2.9" },
	{ "one of IPv6 in a wider one",
	  "2001:db8:9::/64",
	  "2001:db8:8::/45",
	  { "2001:db8:9::/64", "2001:db8:9::5/128" },
	  "2001:db8::9" },
};
static const struct where *place;
static afi_t afi;
static struct prefix where, around;

/* what the daemons and the kernel gave zebra, and zebra has not been told to forget */
static bool given[SOURCES];

static struct zserv *client;
/* what the client was told */
static struct {
	struct prefix prefix;
	bool has;
	/* of the last message */
	uint8_t type;
	uint32_t metric;
	ifindex_t ifindex;
	struct prefix by;
	/* it says the same as the one before */
	bool again;
	bool repeated;
} tracked[TRACKED];
static unsigned int messages;

/* a request for each of BESIDE routes */
#define BESIDE 1000
#define QUEUE  (2 * BESIDE)

struct request {
	struct zebra_dplane_ctx *ctx;
	uint64_t seq, old_seq;
	bool takes_owned, has_owned;
};

static struct {
	/* it has the route of the daemon */
	bool owned;
	struct request requests[QUEUE];
	size_t first, end;
} kernel;

/* the next request for the daemon's route does not get to the kernel */
static bool request_fails;

/* the numbers of the answer zebra is at */
static uint64_t answer_seq, answer_old_seq;
static int (*results)(struct dplane_ctx_list_head *ctxs);

uint64_t __wrap_dplane_ctx_get_seq(const struct zebra_dplane_ctx *ctx)
{
	return answer_seq;
}

uint64_t __wrap_dplane_ctx_get_old_seq(const struct zebra_dplane_ctx *ctx)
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
	bool owned = re->type == ZEBRA_ROUTE_OSPF;
	struct request request = {};

	if (request_fails && owned && op != DPLANE_OP_ROUTE_DELETE) {
		request_fails = false;
		return ZEBRA_DPLANE_REQUEST_FAILURE;
	}
	request.ctx = dplane_ctx_alloc();
	assert(dplane_ctx_route_init(request.ctx, op, rn, re) == 0);
	request.has_owned = owned && op != DPLANE_OP_ROUTE_DELETE;
	request.takes_owned = owned ? op == DPLANE_OP_ROUTE_DELETE
				    : old_re && old_re->type == ZEBRA_ROUTE_OSPF;
	re->dplane_sequence = request.seq = zebra_router_get_next_sequence();
	if (old_re && old_re != re)
		old_re->dplane_sequence = request.old_seq = zebra_router_get_next_sequence();
	assert(kernel.end < QUEUE);
	kernel.requests[kernel.end++] = request;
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

int __wrap_zserv_send_message(struct zserv *to, struct stream *msg)
{
	struct zapi_nht_answer answer = {};
	struct zapi_route route = {};
	struct zmsghdr header;
	struct prefix asked;
	bool has, same;

	stream_set_getp(msg, 0);
	assert(zapi_parse_header(msg, &header));
	if (header.command != ZEBRA_NEXTHOP_UPDATE) {
		stream_free(msg);
		return 0;
	}
	assert(zapi_nexthop_update_decode(msg, &asked, &route, &answer));
	messages++;
	for (size_t i = 0; i < TRACKED; i++) {
		if (!prefix_same(&tracked[i].prefix, &asked))
			continue;
		has = route.nexthop_num;
		same = tracked[i].has == has &&
		       (!has ||
			(tracked[i].type == route.type && tracked[i].metric == route.metric &&
			 tracked[i].ifindex == route.nexthops[0].ifindex &&
			 prefix_same(&tracked[i].by, &route.prefix)));
		tracked[i].repeated = tracked[i].repeated || (same && has) ||
				      (tracked[i].again && !has);
		tracked[i].again = same && !has;
		tracked[i].has = has;
		tracked[i].type = route.type;
		tracked[i].metric = route.metric;
		tracked[i].ifindex = route.nexthops[0].ifindex;
		tracked[i].by = route.prefix;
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
	bool over;

	/* an event can ask for one more, twice is enough */
	for (unsigned int i = 0; i < 2; i++) {
		over = false;
		event_add_event(zrouter.master, turn_over, &over, 0, NULL);
		while ((!over || zrouter.mq->size) && event_fetch(zrouter.master, &ev))
			event_call(&ev);
	}
}

/* The kernel takes the requests so far, and zebra hears of each. */
static void kernel_answers(void)
{
	struct dplane_ctx_list_head ctxs;
	struct request *request;

	while (kernel.first < kernel.end) {
		request = &kernel.requests[kernel.first++];
		kernel.owned = request->has_owned || (kernel.owned && !request->takes_owned);
		dplane_ctx_set_status(request->ctx, ZEBRA_DPLANE_REQUEST_SUCCESS);
		answer_seq = request->seq;
		answer_old_seq = request->old_seq;
		dplane_ctx_q_init(&ctxs);
		dplane_ctx_enqueue_tail(&ctxs, request->ctx);
		results(&ctxs);
		settle();
	}
	kernel.first = kernel.end = 0;
}

static struct nexthop *nexthop_of(enum source source)
{
	struct ipaddr gate;

	if (source != IDLE)
		return nexthop_from_ifindex(IFINDEX(source), VRF_DEFAULT);
	assert(str2ipaddr(place->out_of_reach, &gate) == 0);
	return afi == AFI_IP ? nexthop_from_ipv4(&gate.ipaddr_v4, NULL, VRF_DEFAULT)
			     : nexthop_from_ipv6(&gate.ipaddr_v6, VRF_DEFAULT);
}

static void comes_to(struct prefix *p, enum source source)
{
	struct route_entry *re = zebra_rib_route_entry_new(VRF_DEFAULT, sources[source].type, 0, 0,
							   0, RT_TABLE_MAIN, sources[source].metric,
							   0, sources[source].distance, 0);
	struct nexthop_group *nhg = nexthop_group_new();

	nhg->nexthop = nexthop_of(source);
	rib_add_multipath(afi, SAFI_UNICAST, p, NULL, re, nhg, false, false);
	nexthop_group_delete(&nhg);
}

static void goes_from(const struct prefix *p, enum source from, bool by_the_kernel)
{
	struct nexthop *nh = nexthop_of(from);
	bool own = sources[from].type != ZEBRA_ROUTE_KERNEL;

	rib_delete(afi, SAFI_UNICAST, VRF_DEFAULT, sources[from].type, 0,
		   by_the_kernel && own ? ZEBRA_FLAG_SELFROUTE : 0, p, NULL, nh, 0, RT_TABLE_MAIN,
		   sources[from].metric, sources[from].distance, by_the_kernel);
	nexthop_free(nh);
}

enum happens {
	/* a route comes, or goes when it is there */
	LOW_FLIPS,
	HIGH_FLIPS,
	OWNED_FLIPS,
	IDLE_FLIPS,
	/* the daemon takes its route back while the kernel has lost it, and zebra hears both */
	OWNED_GOES_TWICE,
	KERNEL_ANSWERS,
	/* the next request for the daemon's route does not get to the kernel */
	REQUEST_FAILS,
	THINGS,
};

static const char *const names[THINGS] = {
	[LOW_FLIPS] = "kernel 100",
	[HIGH_FLIPS] = "kernel 200",
	[OWNED_FLIPS] = "daemon",
	[IDLE_FLIPS] = "unreachable",
	[OWNED_GOES_TWICE] = "daemon and kernel take it back",
	[REQUEST_FAILS] = "next fails",
	[KERNEL_ANSWERS] = "answer",
};

static void flips(enum source source)
{
	if (given[source])
		goes_from(&where, source, sources[source].type == ZEBRA_ROUTE_KERNEL);
	else
		comes_to(&where, source);
	given[source] = !given[source];
}

/* false: it can not happen now */
static bool happens(enum happens what)
{
	switch (what) {
	case LOW_FLIPS:
	case HIGH_FLIPS:
	case OWNED_FLIPS:
	case IDLE_FLIPS:
		flips((enum source)what);
		break;
	case OWNED_GOES_TWICE:
		/* the route of a request that is still on its way is not the one that is lost */
		if (!given[OWNED] || !kernel.owned || kernel.first < kernel.end)
			return false;
		kernel.owned = false;
		flips(OWNED);
		goes_from(&where, OWNED, true);
		break;
	case REQUEST_FAILS:
		if (request_fails)
			return false;
		request_fails = true;
		break;
	case KERNEL_ANSWERS:
		if (kernel.first == kernel.end)
			return false;
		kernel_answers();
		break;
	case THINGS:
		break;
	}
	settle();
	return true;
}

/* At rest the client has what is there, and was not told twice. */
static bool client_is_right(void)
{
	const enum source by = given[LOW]     ? LOW
			       : given[HIGH]  ? HIGH
			       : kernel.owned ? OWNED
					      : SOURCES;
	const struct prefix *leads = by != SOURCES ? &where : place->around ? &around : NULL;
	bool right = true;

	for (size_t i = 0; i < TRACKED; i++) {
		right = right && tracked[i].has == !!leads && !tracked[i].repeated &&
			!tracked[i].again;
		if (right && leads)
			right = prefix_same(&tracked[i].by, leads) &&
				tracked[i].ifindex == IFINDEX(by != SOURCES ? by : LOW);
	}
	return right;
}

static void clean(void)
{
	request_fails = false;
	for (enum source source = 0; source < SOURCES; source++)
		if (given[source])
			flips(source);
	settle();
	kernel_answers();
	assert(!kernel.owned);
}

/* Does the row, and sees to it that the next one begins without a route. */
static bool row_holds(const enum happens *row, size_t count, bool *possible)
{
	bool right;

	*possible = true;
	for (size_t i = 0; i < count && *possible; i++)
		*possible = happens(row[i]);
	kernel_answers();
	right = client_is_right();
	clean();
	right = right && client_is_right();
	/* what one row breaks is not counted for the next */
	zebra_evaluate_rnh(vrf_info_lookup(VRF_DEFAULT), afi, 1, NULL, SAFI_UNICAST);
	for (size_t i = 0; i < TRACKED; i++)
		tracked[i].repeated = tracked[i].again = false;
	assert(client_is_right());
	return right || !*possible;
}

#define LONGEST 5

static unsigned int every_row(size_t longest, size_t *tried)
{
	enum happens row[LONGEST];
	unsigned int broken = 0;
	bool possible;
	size_t rows = 1;

	for (size_t count = 1; count <= longest; count++) {
		rows *= THINGS;
		for (size_t number = 0; number < rows; number++) {
			size_t rest = number;

			for (size_t i = 0; i < count; i++, rest /= THINGS)
				row[count - 1 - i] = rest % THINGS;
			/* it does nothing at the end */
			if (row[count - 1] == REQUEST_FAILS)
				continue;
			if (!row_holds(row, count, &possible) && broken++ < 5) {
				printf("  %s:", place->name);
				for (size_t i = 0; i < count; i++)
					printf(" %s%s", names[row[i]], i + 1 < count ? "," : "\n");
			}
			*tried += possible;
		}
	}
	return broken;
}

/* Many routes of the kernel come and go that lead to nothing the client asked for. */
static bool others_hear_nothing(void)
{
	struct prefix p;
	unsigned int before;

	assert(str2prefix("172.16.0.0/32", &p));
	for (unsigned int i = 0; i < BESIDE; i++) {
		p.u.prefix4.s_addr = htonl(0xac100000 + i);
		comes_to(&p, LOW);
	}
	settle();
	kernel_answers();
	before = messages;
	for (unsigned int i = 0; i < BESIDE; i++) {
		p.u.prefix4.s_addr = htonl(0xac100000 + i);
		goes_from(&p, LOW, true);
	}
	settle();
	kernel_answers();
	return messages == before;
}

static void tracks(const char *what, size_t i)
{
	struct zebra_vrf *zvrf = vrf_info_lookup(VRF_DEFAULT);
	struct rnh *rnh;

	memset(&tracked[i], 0, sizeof(tracked[i]));
	assert(str2prefix(what, &tracked[i].prefix));
	rnh = zebra_add_rnh(&tracked[i].prefix, VRF_DEFAULT, SAFI_UNICAST, client, false, true);
	assert(rnh);
	zebra_add_rnh_client(rnh, client, zvrf);
	zebra_evaluate_rnh(zvrf, afi, 1, &tracked[i].prefix, SAFI_UNICAST);
	tracked[i].repeated = tracked[i].again = false;
}

static void tracks_no_more(size_t i)
{
	struct rnh *rnh = zebra_lookup_rnh(&tracked[i].prefix, VRF_DEFAULT, SAFI_UNICAST, client,
					   false, true);

	assert(rnh);
	zebra_remove_rnh_client(rnh, client);
}

static unsigned int ra_key(const void *arg)
{
	return 0;
}

static void ra_run(void *arg)
{
}

static const struct frr_yang_module_info *const modules[] = { ZEBRA_YANG_MODULES };

static void setup(void)
{
	struct zebra_vrf *zvrf;
	struct interface *ifp;
	struct prefix all;
	struct vrf *def;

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
	zebra_vxlan_init();
	zebra_neigh_init();
	zebra_rnh_init();
	/* before zebra's callbacks are there: they open a socket for it */
	def = vrf_get(VRF_DEFAULT, VRF_DEFAULT_NAME);
	table_manager_enable(zebra_vrf_alloc(def));
	vrf_enable(def);
	zebra_vrf_init();
	router_id_init(def->info);
	zvrf = def->info;
	zvrf->table_id = RT_TABLE_MAIN;
	for (afi = AFI_IP; afi <= AFI_IP6; afi++) {
		zvrf->table[afi][SAFI_UNICAST] = zebra_router_get_table(zvrf, RT_TABLE_MAIN, afi,
									SAFI_UNICAST);
		zvrf->rnh_table[afi] = route_table_init();
		/* as zebra_vrf_table_create(): what no route leads to is kept there */
		assert(str2prefix(afi == AFI_IP ? "0.0.0.0/0" : "::/0", &all));
		zebra_rib_create_dest(
			srcdest_rnode_get(zvrf->table[afi][SAFI_UNICAST], &all, NULL));
	}
	/* nothing else takes the requests, the route queue is not to wait for that */
	dplane_set_in_queue_limit(UINT32_MAX, true);
	zrouter.ribq->spec.hold = 0;
	/* the routes carry their nexthops themselves */
	zebra_router_set_supports_nhgs(false);
	zebra_nhg_enable_kernel_nexthops(false);

	for (enum source source = 0; source < SOURCES; source++) {
		ifp = if_get_by_name(sources[source].device, VRF_DEFAULT, VRF_DEFAULT_NAME);
		if_set_index(ifp, IFINDEX(source));
		SET_FLAG(ifp->status, ZEBRA_INTERFACE_ACTIVE);
		SET_FLAG(ifp->flags, DEVICE_UP);
		if_up(ifp, true);
	}
	client = XCALLOC(MTYPE_TMP, sizeof(*client));
	client->proto = ZEBRA_ROUTE_BGP;
	zserv_client_list_add_tail(&zrouter.client_list, client);
	settle();
	kernel_answers();
}

int main(int argc, char **argv)
{
	unsigned int broken;
	size_t tried;
	bool ok, failed = false;

	setvbuf(stdout, NULL, _IOLBF, 0);
	setup();
	for (size_t i = 0; i < array_size(places); i++) {
		place = &places[i];
		assert(str2prefix(place->prefix, &where));
		afi = family2afi(where.family);
		if (place->around) {
			assert(str2prefix(place->around, &around));
			comes_to(&around, LOW);
			settle();
			kernel_answers();
		}
		for (size_t t = 0; t < TRACKED; t++)
			tracks(place->tracked[t], t);
		tried = 0;
		broken = every_row(i ? LONGEST - 1 : LONGEST, &tried);
		printf("%zu rows, %u broken\n", tried, broken);
		printf("%s: %s\n", place->name, broken ? "failed" : "OK");
		failed = failed || broken;
		if (!place->around && afi == AFI_IP) {
			ok = others_hear_nothing();
			printf("%s: nobody hears of the routes beside it: %s\n", place->name,
			       ok ? "OK" : "failed");
			failed = failed || !ok;
		}
		for (size_t t = 0; t < TRACKED; t++)
			tracks_no_more(t);
		if (place->around) {
			goes_from(&around, LOW, true);
			settle();
			kernel_answers();
		}
	}
	printf("end.\n");
	/* the dataplane's provider and the requests it queued stay: no thread runs it */
	_exit(failed);
}
