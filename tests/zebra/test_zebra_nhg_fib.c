// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What the dataplane holds of zebra's nexthop groups (zebra/zebra_nhg.c),
 * over a model of the kernel.
 *
 * dplane_nexthop_add() and dplane_nexthop_delete() are stood in
 * (--wrap, the list is in tests/zebra/subdir.am): each request is built as
 * zebra builds it and waits in a queue until the test lets the kernel take
 * it, and its answer waits until the test hands it to zebra. The kernel of
 * the model does what net/ipv4/nexthop.c does as far as it matters here:
 * - it refuses a nexthop whose link is down and a group that names a nexthop
 *   it does not have;
 * - when a link goes down it drops the link's nexthops, takes them out of
 *   their groups and drops a group that is left without members, all without
 *   a message;
 * - a request under an id it has replaces the object.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <linux/if.h>
#include <linux/rtnetlink.h>
#include <sys/wait.h>

#include "lib/command.h"
#include "lib/frrevent.h"
#include "lib/hash.h"
#include "lib/if.h"
#include "lib/nexthop.h"
#include "lib/nexthop_group.h"
#include "lib/privs.h"
#include "lib/srcdest_table.h"
#include "lib/vrf.h"
#include "lib/zclient.h"

#include "zebra/interface.h"
#include "zebra/rib.h"
#include "zebra/zapi_msg.h"
#include "zebra/zebra_dplane.h"
#include "zebra/zebra_nhg.h"
#include "zebra/zebra_nhg_private.h"
#include "zebra/zebra_pbr.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_tc.h"
#include "zebra/zebra_vrf.h"
#include "zebra/zserv.h"

#include "tests/zebra/test_zebra_nhg_fib.h"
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

static bool quiet;

static bool expect(bool ok, const char *fmt, ...) PRINTFRR(2, 3);

/* say what was expected and is not so */
static bool expect(bool ok, const char *fmt, ...)
{
	va_list ap;
	char buf[512];

	if (ok || quiet)
		return ok;
	va_start(ap, fmt);
	vsnprintfrr(buf, sizeof(buf), fmt, ap);
	va_end(ap);
	fprintf(stderr, "  not so: %s\n", buf);
	return false;
}

/* the links and, by link, the gateways behind them */
enum link { LINK_A, LINK_B, LINKS };
enum gateway { GW_A, GW_B1, GW_B2, GATEWAYS };

static const struct {
	enum link link;
	const char *address;
	uint8_t weight;
} gateways[GATEWAYS] = {
	[GW_A] = { LINK_A, "192.0.2.1", 1 },
	[GW_B1] = { LINK_B, "198.51.100.1", 2 },
	[GW_B2] = { LINK_B, "198.51.100.2", 3 },
};

static struct interface *links[LINKS];
static struct zebra_if zifs[LINKS];
static struct zebra_vrf zvrf_default;

#define LINK_UP		   (IFF_UP | IFF_RUNNING | IFF_LOWER_UP)
#define LINK_IFINDEX(link) (10 + (int)(link))
#define GROUP_ID	   (ZEBRA_NHG_PROTO_LOWER + 7)
#define OTHER_GROUP_ID	   (ZEBRA_NHG_PROTO_LOWER + 8)

/* the kernel of the model */
#define OBJECTS	 32
#define REQUESTS 64

struct object {
	uint32_t id;	   /* 0: the slot is free */
	ifindex_t ifindex; /* of a nexthop, 0 for a group */
	uint32_t gate;
	uint16_t count;
	struct nh_grp members[GATEWAYS];
};

static struct {
	bool up[LINKS];
	struct object objects[OBJECTS];

	/* requests zebra sent and the kernel has not taken */
	struct zebra_dplane_ctx *requests[REQUESTS];
	size_t waiting;
	/* answers zebra has not taken */
	struct zebra_dplane_ctx *answers[REQUESTS];
	size_t answered;
	/* link changes zebra has not heard of */
	struct {
		enum link link;
		bool up;
	} changes[REQUESTS];
	size_t changed;

	unsigned int total; /* requests since the start of the run */
	bool refuse_next;
	unsigned int not_queued;      /* so many requests are not even queued */
	unsigned int refuse_gateways; /* nexthops it refuses for good */
	bool refuse_groups;
} kernel;

static struct object *kernel_find(uint32_t id)
{
	size_t i;

	for (i = 0; i < OBJECTS; i++)
		if (kernel.objects[i].id == id)
			return &kernel.objects[i];
	return NULL;
}

static void kernel_drop(uint32_t id)
{
	struct object *obj = kernel_find(id);
	size_t i;
	uint16_t j, kept;

	if (!obj)
		return;
	memset(obj, 0, sizeof(*obj));

	for (i = 0; i < OBJECTS; i++) {
		obj = &kernel.objects[i];
		if (!obj->id || !obj->count)
			continue;
		for (j = 0, kept = 0; j < obj->count; j++)
			if (obj->members[j].id != id)
				obj->members[kept++] = obj->members[j];
		obj->count = kept;
		if (!kept)
			memset(obj, 0, sizeof(*obj));
	}
}

static bool kernel_refuses(const struct nexthop *nh)
{
	enum gateway gw;
	struct in_addr addr;

	for (gw = 0; gw < GATEWAYS; gw++) {
		inet_pton(AF_INET, gateways[gw].address, &addr);
		if (kernel.refuse_gateways & (1U << gw) && addr.s_addr == nh->gate.ipv4.s_addr)
			return true;
	}
	return false;
}

static bool kernel_add(const struct zebra_dplane_ctx *ctx)
{
	uint32_t id = dplane_ctx_get_nhe_id(ctx);
	uint16_t count = dplane_ctx_get_nhe_nh_grp_count(ctx);
	const struct nh_grp *members = dplane_ctx_get_nhe_nh_grp(ctx);
	const struct nexthop *nh = dplane_ctx_get_nhe_ng(ctx)->nexthop;
	struct object *obj, new = { .id = id, .count = count };
	uint16_t i;

	if (count) {
		assert(count <= GATEWAYS);
		if (kernel.refuse_groups)
			return false;
		for (i = 0; i < count; i++) {
			obj = kernel_find(members[i].id);
			if (!obj || obj->count)
				return false;
			new.members[i] = members[i];
		}
	} else {
		if (!kernel.up[nh->ifindex - LINK_IFINDEX(0)] || kernel_refuses(nh))
			return false;
		new.ifindex = nh->ifindex;
		new.gate = nh->gate.ipv4.s_addr;
	}

	obj = kernel_find(id);
	if (!obj)
		obj = kernel_find(0);
	assert(obj);
	*obj = new;
	return true;
}

static void kernel_link(enum link link, bool up)
{
	size_t i;

	kernel.up[link] = up;
	for (i = 0; !up && i < OBJECTS; i++)
		if (kernel.objects[i].id && kernel.objects[i].ifindex == LINK_IFINDEX(link))
			kernel_drop(kernel.objects[i].id);
	assert(kernel.changed < REQUESTS);
	kernel.changes[kernel.changed].link = link;
	kernel.changes[kernel.changed++].up = up;
}

static struct zebra_dplane_ctx *shift(struct zebra_dplane_ctx **queue, size_t *count)
{
	struct zebra_dplane_ctx *first = queue[0];

	assert(*count);
	memmove(queue, queue + 1, --*count * sizeof(*queue));
	return first;
}

/* the kernel takes the oldest request */
static void kernel_step(void)
{
	struct zebra_dplane_ctx *ctx = shift(kernel.requests, &kernel.waiting);
	bool done = true;

	if (dplane_ctx_get_op(ctx) == DPLANE_OP_NH_DELETE)
		kernel_drop(dplane_ctx_get_nhe_id(ctx));
	else if (dplane_ctx_is_skip_kernel(ctx))
		;
	else if (kernel.refuse_next) {
		kernel.refuse_next = false;
		done = false;
	} else
		done = kernel_add(ctx);

	dplane_ctx_set_status(ctx,
			      done ? ZEBRA_DPLANE_REQUEST_SUCCESS : ZEBRA_DPLANE_REQUEST_FAILURE);
	assert(kernel.answered < REQUESTS);
	kernel.answers[kernel.answered++] = ctx;
}

/* zebra takes the oldest answer */
static void answer_step(void)
{
	struct zebra_dplane_ctx *ctx = shift(kernel.answers, &kernel.answered);

	zebra_nhg_dplane_result(ctx);
	dplane_ctx_fini(&ctx);
}

/* zebra hears of the oldest link change, as if_down() and if_up() do */
static void change_step(void)
{
	enum link link = kernel.changes[0].link;
	bool up = kernel.changes[0].up;
	struct interface *ifp = links[link];
	struct nhg_connected *dep;

	memmove(kernel.changes, kernel.changes + 1, --kernel.changed * sizeof(kernel.changes[0]));
	if (up) {
		SET_FLAG(ifp->flags, LINK_UP);
		zebra_interface_nhg_reinstall(ifp);
		return;
	}
	UNSET_FLAG(ifp->flags, LINK_UP);
	frr_each (nhg_connected_tree, &zifs[link].nhg_dependents, dep)
		zebra_nhg_check_valid(dep->nhe);
}

/* until nothing waits anywhere; false when it does not come to an end */
static bool settle(void)
{
	unsigned int steps;

	for (steps = 0; steps < 200; steps++) {
		if (kernel.changed)
			change_step();
		else if (kernel.waiting)
			kernel_step();
		else if (kernel.answered)
			answer_step();
		else
			return true;
	}
	return expect(false, "the requests come to an end");
}

static enum zebra_dplane_result request(struct nhg_hash_entry *nhe, enum dplane_op_e op)
{
	struct zebra_dplane_ctx *ctx;

	if (kernel.not_queued) {
		kernel.not_queued--;
		return ZEBRA_DPLANE_REQUEST_FAILURE;
	}
	ctx = dplane_ctx_alloc();
	assert(dplane_ctx_nexthop_init(ctx, op, nhe) == 0);
	if (CHECK_FLAG(nhe->flags, NEXTHOP_GROUP_INITIAL_DELAY_INSTALL))
		dplane_ctx_set_skip_kernel(ctx);
	assert(kernel.waiting < REQUESTS);
	kernel.requests[kernel.waiting++] = ctx;
	kernel.total++;
	return ZEBRA_DPLANE_REQUEST_QUEUED;
}

enum zebra_dplane_result __wrap_dplane_nexthop_add(struct nhg_hash_entry *nhe)
{
	return request(nhe, DPLANE_OP_NH_INSTALL);
}

enum zebra_dplane_result __wrap_dplane_nexthop_delete(struct nhg_hash_entry *nhe)
{
	return request(nhe, DPLANE_OP_NH_DELETE);
}

/* a group of the gateways of the mask */
static struct nexthop_group *nexthops(unsigned int mask)
{
	struct nexthop_group *nhg = nexthop_group_new();
	enum gateway gw;

	for (gw = 0; gw < GATEWAYS; gw++) {
		struct nexthop *nh;
		struct in_addr addr;

		if (!(mask & (1U << gw)))
			continue;
		assert(inet_pton(AF_INET, gateways[gw].address, &addr) == 1);
		nh = nexthop_from_ipv4_ifindex(&addr, NULL, LINK_IFINDEX(gateways[gw].link),
					       VRF_DEFAULT);
		nh->weight = gateways[gw].weight;
		nexthop_group_add_sorted(nhg, nh);
	}
	return nhg;
}

/* a daemon adds or replaces the group id with the gateways of the mask */
static struct nhg_hash_entry *group_add(uint32_t id, unsigned int mask)
{
	struct nexthop_group *nhg = nexthops(mask);
	struct nhg_hash_entry *nhe;

	nhe = zebra_nhg_proto_add(id, ZEBRA_ROUTE_SHARP, 0, 0, 1, nhg, AFI_IP);
	nexthop_group_delete(&nhg);
	assert(nhe);
	return nhe;
}

/*
 * zebra's own group for a route with the gateways of the mask, as
 * nexthop_active_update() finds it: a nexthop without a link is not active
 */
static uint32_t route_add(unsigned int mask)
{
	struct nexthop_group *nhg = nexthops(mask);
	struct nhg_hash_entry lookup, *nhe;
	struct nexthop *nh;

	for (ALL_NEXTHOPS_PTR(nhg, nh))
		if (if_is_operative(links[nh->ifindex - LINK_IFINDEX(0)]))
			SET_FLAG(nh->flags, NEXTHOP_FLAG_ACTIVE);
	zebra_nhe_init(&lookup, AFI_IP, nhg->nexthop);
	lookup.type = ZEBRA_ROUTE_NHG;
	lookup.nhg.nexthop = nhg->nexthop;
	nhe = zebra_nhg_rib_find_nhe(&lookup, AFI_IP);
	nexthop_group_delete(&nhg);
	assert(nhe);
	zebra_nhg_increment_ref(nhe);
	zebra_nhg_install_kernel(nhe, ZEBRA_ROUTE_STATIC);
	return nhe->id;
}

static void route_del(uint32_t id)
{
	zebra_nhg_decrement_ref(zebra_nhg_lookup_id(id));
}

/* a link came, what is active of the route's nexthops is decided again */
static uint32_t route_again(uint32_t id, unsigned int mask)
{
	uint32_t new_id = route_add(mask);

	route_del(id);
	return new_id;
}

/* a route wants the group, as rib_install_kernel() asks for it */
static void route_wants(uint32_t id)
{
	struct nhg_hash_entry *nhe = zebra_nhg_lookup_id(id);

	if (nhe)
		zebra_nhg_install_kernel(nhe, ZEBRA_ROUTE_SHARP);
}

/* the kernel's group has exactly the gateways of the mask that have a link */
static bool kernel_has(uint32_t id, unsigned int mask)
{
	const struct object *obj = kernel_find(id), *member;
	unsigned int have = 0, want = 0;
	enum gateway gw;
	struct in_addr addr;
	bool weights = true;
	uint16_t i;

	for (gw = 0; gw < GATEWAYS; gw++) {
		if (!(mask & (1U << gw)) || !kernel.up[gateways[gw].link])
			continue;
		want |= 1U << gw;
	}
	for (i = 0; obj && i < obj->count; i++) {
		member = kernel_find(obj->members[i].id);
		assert(member);
		for (gw = 0; gw < GATEWAYS; gw++) {
			inet_pton(AF_INET, gateways[gw].address, &addr);
			if (addr.s_addr != member->gate)
				continue;
			have |= 1U << gw;
			if (obj->members[i].weight != gateways[gw].weight)
				weights = false;
		}
	}
	return expect(have == want, "the kernel's group has the gateways 0x%x, not 0x%x", want,
		      have) &&
	       expect(weights, "the members have their weights");
}

/* zebra says of the group what is so */
static bool zebra_says_installed(uint32_t id)
{
	const struct nhg_hash_entry *nhe = zebra_nhg_lookup_id(id);
	const uint32_t about = NEXTHOP_GROUP_INSTALLED | NEXTHOP_GROUP_QUEUED |
			       NEXTHOP_GROUP_REINSTALL;

	return expect((nhe->flags & about) == NEXTHOP_GROUP_INSTALLED,
		      "the group is marked installed and nothing else, not 0x%x",
		      nhe->flags & about);
}

static void collect(struct hash_bucket *bucket, void *arg)
{
	struct nhg_hash_entry **parked = arg, *nhe = bucket->data;

	if (CHECK_FLAG(nhe->flags, NEXTHOP_GROUP_KEEP_AROUND) && nhe->refcnt == 1)
		*parked = nhe;
}

/* zebra comes to all that waits in its queue */
static void queue_runs(void)
{
	while (zebra_rib_meta_queue_size())
		zrouter.ribq->spec.workfunc(zrouter.ribq, zrouter.mq);
}

/* a session of the daemon ended, its groups with it once nothing waits */
static void session_is_over(void)
{
	zebra_nhg_session_ended(ZEBRA_ROUTE_SHARP, 0, 0, 1);
	queue_runs();
}

/* the daemon takes its groups back, the timers of all entries run out */
static void give_back(void)
{
	struct nhg_hash_entry *parked;
	const uint32_t ids[] = { GROUP_ID, OTHER_GROUP_ID };
	size_t i;

	for (i = 0; i < array_size(ids); i++)
		zebra_nhg_proto_del(ids[i], ZEBRA_ROUTE_SHARP);
	queue_runs();
	do {
		parked = NULL;
		hash_iterate(zrouter.nhgs_id, collect, &parked);
		if (parked) {
			event_cancel(&parked->timer);
			zebra_nhg_decrement_ref(parked);
		}
	} while (parked);
}

static bool release_all(void)
{
	size_t i, left = 0;

	give_back();
	if (!settle())
		return false;

	for (i = 0; i < OBJECTS; i++)
		if (kernel.objects[i].id)
			left++;
	return expect(left == 0, "the kernel has nothing left of what zebra released") &&
	       expect(hashcount(zrouter.nhgs_id) == 0, "zebra has no entry left");
}

static void start(bool a_up, bool b_up)
{
	const bool up[LINKS] = { a_up, b_up };
	enum link link;

	memset(&kernel, 0, sizeof(kernel));
	for (link = 0; link < LINKS; link++) {
		kernel.up[link] = up[link];
		if (up[link])
			SET_FLAG(links[link]->flags, LINK_UP);
		else
			UNSET_FLAG(links[link]->flags, LINK_UP);
		assert(!!if_is_operative(links[link]) == up[link]);
	}
}

#define ALL ((1U << GATEWAYS) - 1)

/* a member's link comes up while the group without it is on its way */
static bool member_ready_under_way(void)
{
	uint32_t id;
	bool ok;

	start(true, false);
	id = route_add(ALL);
	kernel_step();
	kernel_link(LINK_B, true);
	change_step();
	id = route_again(id, ALL);
	ok = settle() && kernel_has(id, ALL) && zebra_says_installed(id);
	route_del(id);
	return release_all() && ok;
}

/* a member's link comes up after the group without it is in the kernel */
static bool member_ready_later(void)
{
	uint32_t id;
	bool ok;

	start(true, false);
	id = route_add(ALL);
	ok = settle() && kernel_has(id, ALL) && zebra_says_installed(id);
	kernel_link(LINK_B, true);
	ok = settle() && ok;
	id = route_again(id, ALL);
	ok = settle() && kernel_has(id, ALL) && zebra_says_installed(id) && ok;
	route_del(id);
	return release_all() && ok;
}

/* the link of a daemon's group's member is down when the daemon adds it */
static bool member_without_a_link(void)
{
	bool ok;

	start(true, false);
	group_add(GROUP_ID, ALL);
	ok = settle() && kernel_has(GROUP_ID, ALL);
	kernel_link(LINK_B, true);
	ok = settle() && kernel_has(GROUP_ID, ALL) && zebra_says_installed(GROUP_ID) && ok;
	return release_all() && ok;
}

/* the kernel refuses a member once and takes it at the next request */
static bool member_refused_once(void)
{
	bool ok;

	start(true, true);
	group_add(GROUP_ID, (1U << GW_A) | (1U << GW_B1));
	kernel_step();
	kernel.refuse_next = true;
	ok = settle();
	route_wants(GROUP_ID);
	ok = settle() && kernel_has(GROUP_ID, (1U << GW_A) | (1U << GW_B1)) &&
	     zebra_says_installed(GROUP_ID) && ok;
	return release_all() && ok;
}

/* a member the kernel refuses does not keep the others out */
static bool member_refused_leaves_the_others(void)
{
	bool ok;

	start(true, true);
	group_add(GROUP_ID, (1U << GW_A) | (1U << GW_B1));
	kernel_step();
	kernel.refuse_next = true;
	ok = settle() && expect(kernel_find(GROUP_ID) != NULL, "the kernel has the group") &&
	     expect(kernel_find(GROUP_ID)->count == 1, "with the member it took");
	return release_all() && ok;
}

/* a link goes down while the group with its member waits for the kernel */
static bool member_lost_under_way(void)
{
	bool ok;

	start(true, true);
	group_add(GROUP_ID, ALL);
	kernel_link(LINK_B, false);
	change_step();
	ok = settle() && kernel_has(GROUP_ID, ALL) && zebra_says_installed(GROUP_ID);
	return release_all() && ok;
}

/* a group that loses a member is sent again without it, once and complete */
static bool member_lost_is_told(void)
{
	const struct nh_grp *members;
	unsigned int before;
	bool ok;

	start(true, true);
	group_add(GROUP_ID, ALL);
	ok = settle();
	before = kernel.total;
	kernel_link(LINK_B, false);
	change_step();
	ok = expect(kernel.total == before + 1, "one request, not %u", kernel.total - before) &&
	     expect(dplane_ctx_get_nhe_id(kernel.requests[0]) == GROUP_ID, "it is the group's") &&
	     expect(dplane_ctx_get_nhe_nh_grp_count(kernel.requests[0]) == 1,
		    "it names one member, not %u",
		    dplane_ctx_get_nhe_nh_grp_count(kernel.requests[0])) &&
	     ok;
	if (ok) {
		members = dplane_ctx_get_nhe_nh_grp(kernel.requests[0]);
		ok = expect(members[0].weight == gateways[GW_A].weight, "it is the live one") &&
		     expect(dplane_ctx_is_skip_kernel(kernel.requests[0]),
			    "the kernel is not asked for what it did by itself");
	}
	ok = settle() && kernel_has(GROUP_ID, ALL) && zebra_says_installed(GROUP_ID) && ok;
	return release_all() && ok;
}

/*
 * A link that is not running and yet has its carrier (it is dormant) is down
 * for zebra, the kernel keeps its nexthops.
 */
static bool member_lost_for_zebra_only(void)
{
	struct nhg_connected *dep;
	bool ok;

	start(true, true);
	SET_FLAG(links[LINK_B]->status, ZEBRA_INTERFACE_LINKDETECTION);
	group_add(GROUP_ID, ALL);
	ok = settle();
	UNSET_FLAG(links[LINK_B]->flags, IFF_RUNNING);
	frr_each (nhg_connected_tree, &zifs[LINK_B].nhg_dependents, dep)
		zebra_nhg_check_valid(dep->nhe);
	ok = settle() && ok;
	ok = expect(kernel_find(GROUP_ID) && kernel_find(GROUP_ID)->count == 1,
		    "the kernel's group has one member") &&
	     zebra_says_installed(GROUP_ID) && ok;

	SET_FLAG(links[LINK_B]->flags, IFF_RUNNING);
	zebra_interface_nhg_reinstall(links[LINK_B]);
	ok = settle() && kernel_has(GROUP_ID, ALL) && zebra_says_installed(GROUP_ID) && ok;
	return release_all() && ok;
}

/* the kernel refused a replacement: what it took a member out of is another group */
static bool member_lost_after_a_refusal(void)
{
	bool ok;

	start(true, true);
	group_add(GROUP_ID, (1U << GW_A) | (1U << GW_B1) | (1U << GW_B2));
	ok = settle();
	group_add(GROUP_ID, (1U << GW_A) | (1U << GW_B1));
	kernel.refuse_next = true;
	ok = settle() && ok;
	kernel_link(LINK_B, false);
	change_step();
	ok = expect(kernel.waiting == 1 && !dplane_ctx_is_skip_kernel(kernel.requests[0]),
		    "the kernel is asked, what it has is another group") &&
	     ok;
	ok = settle() && kernel_has(GROUP_ID, 1U << GW_A) && zebra_says_installed(GROUP_ID) && ok;
	return release_all() && ok;
}

/* the answers of before a link's flap arrive after zebra has seen it */
static bool answers_of_before_a_flap(void)
{
	bool ok;

	start(true, true);
	group_add(GROUP_ID, ALL);
	while (kernel.waiting)
		kernel_step();
	kernel_link(LINK_B, false);
	kernel_link(LINK_B, true);
	change_step();
	change_step();
	ok = settle() && kernel_has(GROUP_ID, ALL) && zebra_says_installed(GROUP_ID);
	return release_all() && ok;
}

/* the same for a group with one member, which the kernel drops as well */
static bool answers_of_before_a_flap_single(void)
{
	const unsigned int mask = 1U << GW_B1;
	bool ok;

	start(true, true);
	group_add(GROUP_ID, mask);
	while (kernel.waiting)
		kernel_step();
	kernel_link(LINK_B, false);
	kernel_link(LINK_B, true);
	change_step();
	change_step();
	ok = settle() && kernel_has(GROUP_ID, mask) && zebra_says_installed(GROUP_ID);
	return release_all() && ok;
}

/*
 * A group only connected routes use is not sent, its answer is a pretence.
 * When another route needs it, that answer says nothing of the real request.
 */
static bool pretended_answer(void)
{
	const unsigned int mask = 1U << GW_A;
	struct nexthop_group *nhg = nexthops(mask);
	struct nhg_hash_entry lookup, *nhe;
	bool ok;

	start(true, true);
	SET_FLAG(nhg->nexthop->flags, NEXTHOP_FLAG_ACTIVE);
	zebra_nhe_init(&lookup, AFI_IP, nhg->nexthop);
	lookup.type = ZEBRA_ROUTE_NHG;
	lookup.nhg.nexthop = nhg->nexthop;
	SET_FLAG(lookup.flags, NEXTHOP_GROUP_INITIAL_DELAY_INSTALL);
	nhe = zebra_nhg_rib_find_nhe(&lookup, AFI_IP);
	nexthop_group_delete(&nhg);
	zebra_nhg_increment_ref(nhe);
	zebra_nhg_install_kernel(nhe, ZEBRA_ROUTE_CONNECT);
	while (kernel.waiting)
		kernel_step();
	ok = expect(kernel_find(nhe->id) == NULL, "a connected route's group is not sent");

	zebra_nhg_install_kernel(nhe, ZEBRA_ROUTE_STATIC);
	while (kernel.answered)
		answer_step();
	ok = expect(CHECK_FLAG(nhe->flags, NEXTHOP_GROUP_QUEUED),
		    "the group still waits for its own answer") &&
	     ok;
	ok = settle() && kernel_has(nhe->id, mask) && zebra_says_installed(nhe->id) && ok;
	route_del(nhe->id);
	return release_all() && ok;
}

/* the answer to the group that was says nothing of the one that replaced it */
static bool answer_to_the_group_before(void)
{
	bool ok;

	start(true, true);
	group_add(GROUP_ID, ALL);
	while (kernel.waiting)
		kernel_step();
	group_add(GROUP_ID, 1U << GW_A);
	while (kernel.answered)
		answer_step();
	ok = expect(CHECK_FLAG(zebra_nhg_lookup_id(GROUP_ID)->flags, NEXTHOP_GROUP_QUEUED),
		    "the new group still waits for its own answer");
	ok = settle() && kernel_has(GROUP_ID, 1U << GW_A) && zebra_says_installed(GROUP_ID) && ok;
	return release_all() && ok;
}

/* the answers to a group that is deleted since say nothing of its successor */
static bool answers_to_a_deleted_group(void)
{
	bool ok;

	start(true, true);
	group_add(GROUP_ID, ALL);
	while (kernel.waiting)
		kernel_step();
	give_back();
	ok = expect(!zebra_nhg_lookup_id(GROUP_ID), "zebra has no group between the two");
	group_add(GROUP_ID, 1U << GW_A);
	while (kernel.answered)
		answer_step();
	ok = expect(CHECK_FLAG(zebra_nhg_lookup_id(GROUP_ID)->flags, NEXTHOP_GROUP_QUEUED),
		    "the new group still waits for its own answer") &&
	     ok;
	ok = settle() && kernel_has(GROUP_ID, 1U << GW_A) && zebra_says_installed(GROUP_ID) && ok;
	return release_all() && ok;
}

/* an answer that comes once more, after the kernel dropped what it was about */
static bool answer_that_comes_twice(void)
{
	const unsigned int mask = (1U << GW_A) | (1U << GW_B1);
	struct zebra_dplane_ctx *again = dplane_ctx_alloc();
	struct nhg_hash_entry *group, *member = NULL;
	struct nhg_connected *dep;
	bool ok;

	start(true, true);
	group = group_add(GROUP_ID, mask);
	frr_each (nhg_connected_tree, &group->nhg_depends, dep)
		if (dep->nhe->ifp == links[LINK_A])
			member = dep->nhe;
	assert(member);
	ok = settle();
	assert(dplane_ctx_nexthop_init(again, DPLANE_OP_NH_INSTALL, member) == 0);
	dplane_ctx_set_status(again, ZEBRA_DPLANE_REQUEST_SUCCESS);

	kernel_link(LINK_A, false);
	change_step();
	zebra_nhg_dplane_result(again);
	dplane_ctx_fini(&again);
	ok = expect(!CHECK_FLAG(member->flags, NEXTHOP_GROUP_INSTALLED),
		    "the second answer installs nothing") &&
	     ok;
	kernel_link(LINK_A, true);
	ok = settle() && kernel_has(GROUP_ID, mask) && zebra_says_installed(GROUP_ID) && ok;
	return release_all() && ok;
}

/* one request for each who wants it, and none without */
static bool refused_for_good(void)
{
	unsigned int i, before;
	bool ok;

	start(true, true);
	kernel.refuse_gateways = 1U << GW_B1;
	group_add(GROUP_ID, (1U << GW_A) | (1U << GW_B1));
	ok = settle() && kernel_has(GROUP_ID, 1U << GW_A) && zebra_says_installed(GROUP_ID);
	/* two nexthops, the group with both and the group with the one it took */
	ok = expect(kernel.total == 4, "four requests, not %u", kernel.total) && ok;
	for (i = 0; i < 3; i++) {
		before = kernel.total;
		route_wants(GROUP_ID);
		ok = settle() && kernel_has(GROUP_ID, 1U << GW_A) &&
		     zebra_says_installed(GROUP_ID) && ok;
		ok = expect(kernel.total == before + 1, "one request for the nexthop, not %u",
			    kernel.total - before) &&
		     ok;
	}
	ok = release_all() && ok;

	start(true, true);
	kernel.refuse_groups = true;
	group_add(GROUP_ID, ALL);
	ok = settle() && ok;
	ok = expect(kernel.total == GATEWAYS + 1, "one request for each entry, not %u in all",
		    kernel.total) &&
	     ok;
	for (i = 0; i < 3; i++) {
		before = kernel.total;
		route_wants(GROUP_ID);
		ok = settle() && ok;
		ok = expect(kernel.total == before + 1, "one request for the group, not %u",
			    kernel.total - before) &&
		     ok;
	}
	return release_all() && ok;
}

/* a refused replacement leaves the group before it, and zebra knows it */
static bool refused_replacement(void)
{
	const struct nhg_hash_entry *nhe;
	bool ok;

	start(true, true);
	group_add(GROUP_ID, ALL);
	ok = settle();
	group_add(GROUP_ID, 1U << GW_A);
	assert(kernel.waiting == 1);
	kernel.refuse_next = true;
	ok = settle() && ok;
	nhe = zebra_nhg_lookup_id(GROUP_ID);
	ok = expect(CHECK_FLAG(nhe->flags, NEXTHOP_GROUP_REINSTALL),
		    "the group is marked to be sent again") &&
	     ok;
	route_wants(GROUP_ID);
	ok = settle() && kernel_has(GROUP_ID, 1U << GW_A) && zebra_says_installed(GROUP_ID) && ok;
	return release_all() && ok;
}

/* the kernel took the first members and refuses the next ones: it has a group, which goes */
static bool refused_behind_one_on_its_way(void)
{
	bool ok;

	start(true, true);
	group_add(GROUP_ID, ALL);
	while (kernel.waiting)
		kernel_step();
	group_add(GROUP_ID, 1U << GW_A);
	assert(kernel.waiting == 1);
	kernel.refuse_next = true;
	ok = settle() && kernel_has(GROUP_ID, ALL);
	return release_all() && ok;
}

/*
 * Other members that cannot even be queued, once or twice, behind a request on
 * its way: they are sent with its answer. Behind none the next who asks sends them.
 */
static bool not_queued_is_sent_later(void)
{
	bool ok = true;

	for (unsigned int times = 1; times <= 2; times++)
		for (int under_way = 0; under_way < 2; under_way++) {
			start(true, true);
			group_add(GROUP_ID, ALL);
			if (!under_way)
				ok = settle() && ok;
			kernel.not_queued = times;
			for (unsigned int i = 0; i < times; i++)
				group_add(GROUP_ID, 1U << (i % 2 ? GW_B1 : GW_A));
			ok = expect(!kernel.not_queued, "each word asks") && ok;
			ok = settle() && ok;
			if (!under_way)
				route_wants(GROUP_ID);
			ok = settle() && kernel_has(GROUP_ID, 1U << (times == 2 ? GW_B1 : GW_A)) &&
			     zebra_says_installed(GROUP_ID) && ok;
			ok = release_all() && ok;
		}
	return ok;
}

/*
 * A device goes down, into another VRF and up there: its gateways are not sent
 * again, whoever asks, before it is back.
 */
static bool device_in_another_vrf(void)
{
	uint32_t id;
	bool ok;

	start(true, true);
	id = route_add(1U << GW_A);
	ok = settle() && kernel_has(id, 1U << GW_A);
	kernel_link(LINK_A, false);
	ok = settle() && ok;
	if_update_to_new_vrf(links[LINK_A], vrf_get(10, "red")->vrf_id);
	kernel_link(LINK_A, true);
	ok = settle() && ok;
	route_wants(id);
	ok = settle() && expect(!kernel_find(id), "nothing is sent for a device in another VRF") &&
	     ok;

	kernel_link(LINK_A, false);
	ok = settle() && ok;
	if_update_to_new_vrf(links[LINK_A], VRF_DEFAULT);
	kernel_link(LINK_A, true);
	ok = settle() && ok;
	route_wants(id);
	ok = settle() && kernel_has(id, 1U << GW_A) && zebra_says_installed(id) && ok;
	route_del(id);
	return release_all() && ok;
}

/* a refused replacement nobody asks for again is still deleted in the end */
static bool refused_replacement_is_deleted(void)
{
	bool ok;

	start(true, true);
	group_add(GROUP_ID, ALL);
	ok = settle();
	group_add(GROUP_ID, 1U << GW_A);
	kernel.refuse_next = true;
	ok = settle() && ok;
	return release_all() && ok;
}

/* a group nothing happens to is sent once, whoever wants it */
static bool unchanged_group_is_sent_once(void)
{
	unsigned int sent;
	bool ok;

	start(true, true);
	group_add(GROUP_ID, ALL);
	ok = settle();
	sent = kernel.total;
	ok = expect(sent == GATEWAYS + 1, "one request for each entry, not %u in all", sent) && ok;
	route_wants(GROUP_ID);
	group_add(OTHER_GROUP_ID, (1U << GW_A) | (1U << GW_B1));
	ok = settle() && ok;
	ok = expect(kernel.total == sent + 1, "one more for the other group, not %u",
		    kernel.total - sent) &&
	     kernel_has(OTHER_GROUP_ID, (1U << GW_A) | (1U << GW_B1)) && ok;
	return release_all() && ok;
}

/*
 * Who holds a daemon's group: the daemon from its add to its delete or the
 * end of its session, and every route that uses it. One route is enough here.
 */
static struct {
	struct route_node *rn;
	struct route_entry *re;
} route;

static void group_route_add(uint32_t id)
{
	struct nhg_hash_entry *nhe = zebra_nhg_lookup_id(id);
	struct prefix p;

	assert(nhe && !route.re);
	assert(str2prefix("203.0.113.0/24", &p));
	route.rn = srcdest_rnode_get(zebra_router_get_table(&zvrf_default, RT_TABLE_MAIN, AFI_IP,
							    SAFI_UNICAST),
				     &p, NULL);
	route.re = zebra_rib_route_entry_new(VRF_DEFAULT, ZEBRA_ROUTE_SHARP, 0, 0, id,
					     RT_TABLE_MAIN, 0, 0, 0, 0);
	route_entry_update_nhe(route.re, nhe);
	/* as rib_add_multipath_nhe() keeps what it was given */
	route.re->nhe_received = nhe;
	zebra_nhg_increment_ref(nhe);
	if (!route.rn->info)
		zebra_rib_create_dest(route.rn);
	re_list_add_head(&rib_dest_from_rnode(route.rn)->routes, route.re);
	zebra_nhg_install_kernel(nhe, ZEBRA_ROUTE_SHARP);
}

static void group_route_del(void)
{
	re_list_del(&rib_dest_from_rnode(route.rn)->routes, route.re);
	route_entry_update_nhe(route.re, NULL);
	zebra_rib_route_entry_free(route.re);
	route_unlock_node(route.rn);
	route.re = NULL;
	route.rn = NULL;
}

/*
 * A daemon says a group again whose members name no L3 instance: it stays the
 * entry that it is, and is sent each time, since the daemon waits to hear of it.
 */
static bool said_again(void)
{
	const struct nhg_hash_entry *nhe;
	unsigned int sent;
	bool ok;

	start(true, true);
	nhe = group_add(GROUP_ID, ALL);
	group_route_add(GROUP_ID);
	ok = settle();
	sent = kernel.total;
	group_add(GROUP_ID, ALL);
	ok = settle() && ok;
	ok = expect(kernel.total == sent + 1, "one request for the same members, not %u",
		    kernel.total - sent) &&
	     ok;
	group_add(GROUP_ID, 1U << GW_A);
	ok = settle() && ok;
	ok = expect(kernel.total == sent + 2, "one more for other members, not %u in all",
		    kernel.total - sent) &&
	     ok;
	ok = kernel_has(GROUP_ID, 1U << GW_A) && zebra_says_installed(GROUP_ID) && ok;
	ok = expect(zebra_nhg_lookup_id(GROUP_ID) == nhe, "the group is the same entry") && ok;
	group_route_del();
	return release_all() && ok;
}

/* the daemon sends the group's delete, as process_subq_nhg() takes it */
static bool daemon_deletes(uint32_t id)
{
	bool deleted = zebra_nhg_proto_del(id, ZEBRA_ROUTE_SHARP);

	queue_runs();
	return deleted;
}

/* zebra starts and finds a group of a daemon in the kernel, with its members */
static void read_from_kernel(uint32_t id)
{
	const struct {
		enum gateway gw;
		uint32_t id;
	} members[] = { { GW_A, 5000001 }, { GW_B1, 5000002 } };
	struct nh_grp grp[array_size(members)];
	struct object *obj;
	size_t i;

	for (i = 0; i < array_size(members); i++) {
		struct nexthop_group *nhg = nexthops(1U << members[i].gw);

		obj = kernel_find(0);
		obj->id = members[i].id;
		obj->ifindex = nhg->nexthop->ifindex;
		obj->gate = nhg->nexthop->gate.ipv4.s_addr;
		nhg->nexthop->weight = 1;
		zebra_nhg_kernel_find(members[i].id, nhg->nexthop, NULL, 0, VRF_DEFAULT, AFI_IP,
				      ZEBRA_ROUTE_NHG, true, NULL);
		nexthop_group_delete(&nhg);
		grp[i] = (struct nh_grp){ .id = members[i].id,
					  .weight = gateways[members[i].gw].weight };
	}
	obj = kernel_find(0);
	obj->id = id;
	obj->count = array_size(members);
	memcpy(obj->members, grp, sizeof(grp));
	zebra_nhg_kernel_find(id, NULL, grp, array_size(grp), VRF_DEFAULT, AFI_UNSPEC,
			      ZEBRA_ROUTE_SHARP, true, NULL);
}

/*
 * Another program replaces a nexthop of its own in the kernel. A route and a
 * group of that program have it: both stay on it, by its new device.
 */
static bool kernel_replaces_its_own(void)
{
	const uint32_t id = 5000001, group_id = 5000002;
	struct nh_grp grp[] = { { .id = id, .weight = 1 } };
	struct nexthop_group *before = nexthops(1U << GW_A), *after = nexthops(1U << GW_B1);
	const struct nhg_hash_entry *nhe, *group;
	struct nhg_connected lookup;
	bool ok;

	start(true, true);
	zebra_nhg_kernel_find(id, before->nexthop, NULL, 0, VRF_DEFAULT, AFI_IP,
			      ZEBRA_ROUTE_KERNEL, true, NULL);
	zebra_nhg_kernel_find(group_id, NULL, grp, 1, VRF_DEFAULT, AFI_UNSPEC, ZEBRA_ROUTE_KERNEL,
			      true, NULL);
	nhe = zebra_nhg_lookup_id(id);
	group = zebra_nhg_lookup_id(group_id);
	lookup.nhe = zebra_nhg_lookup_id(id);
	group_route_add(id);

	zebra_nhg_kernel_find(id, after->nexthop, NULL, 0, VRF_DEFAULT, AFI_IP, ZEBRA_ROUTE_KERNEL,
			      false, NULL);
	zrouter.ribq->spec.workfunc(zrouter.ribq, zrouter.mq);
	ok = expect(zebra_nhg_lookup_id(id) == nhe && route.re->nhe == nhe,
		    "the nexthop is the same entry") &&
	     expect(nhe->nhg.nexthop->gate.ipv4.s_addr == after->nexthop->gate.ipv4.s_addr,
		    "it has the new gateway") &&
	     expect(zebra_nhg_depends_count(group) == 1 &&
			    CHECK_FLAG(group->flags, NEXTHOP_GROUP_VALID),
		    "the group has it still") &&
	     expect(nhe->refcnt == 3, "two references of the route, one of the group, not %u",
		    nhe->refcnt) &&
	     expect(nhe->ifp == links[LINK_B] &&
			    !nhg_connected_tree_find(&zifs[LINK_A].nhg_dependents, &lookup) &&
			    nhg_connected_tree_find(&zifs[LINK_B].nhg_dependents, &lookup),
		    "it goes with its new device");
	if (!ok)
		return false;

	group_route_del();
	zebra_nhg_kernel_del(group_id, VRF_DEFAULT);
	zebra_nhg_kernel_del(id, VRF_DEFAULT);
	while (zrouter.mq->size)
		zrouter.ribq->spec.workfunc(zrouter.ribq, zrouter.mq);
	nexthop_group_delete(&before);
	nexthop_group_delete(&after);
	return expect(hashcount(zrouter.nhgs_id) == 0, "zebra has no entry left");
}

static void last_timer(struct event *event)
{
	bool *over = EVENT_ARG(event);

	*over = true;
}

/* every timer that is due runs, those of the entries that wait are */
static bool timers_run(void)
{
	struct event event, *last;
	bool over;
	int round;

	/* the end of one entry parks its members, whose timers come after it */
	for (round = 0; round < 4; round++) {
		over = false;
		last = NULL;
		event_add_timer_msec(zrouter.master, last_timer, &over, 0, &last);
		while (!over && event_fetch(zrouter.master, &event))
			event_call(&event);
		if (!settle())
			return false;
	}
	return true;
}

#define READ_MASK ((1U << GW_A) | (1U << GW_B1))

/* the kernel and zebra have the group, before and after the timers */
static bool group_stays(uint32_t id, unsigned int mask)
{
	const struct nhg_hash_entry *nhe;
	bool ok;

	ok = settle() && expect(zebra_nhg_lookup_id(id) != NULL, "zebra has the group") &&
	     kernel_has(id, mask);
	nhe = zebra_nhg_lookup_id(id);
	return ok && timers_run() &&
	       expect(zebra_nhg_lookup_id(id) == nhe, "zebra still has it after the timers") &&
	       kernel_has(id, mask);
}

/* after the last holder is gone nothing is left, in zebra and in the kernel */
static bool all_goes(void)
{
	size_t i, left = 0;
	bool ok;

	ok = settle() && timers_run();
	/* what was read from the kernel and nobody took goes with the sweep */
	zebra_nhg_sweep_table(zrouter.nhgs_id, false);
	ok = settle() && timers_run() && ok;
	for (i = 0; i < OBJECTS; i++)
		if (kernel.objects[i].id)
			left++;
	return expect(left == 0, "the kernel has nothing left, not %zu objects", left) &&
	       expect(hashcount(zrouter.nhgs_id) == 0, "zebra has no entry left") && ok;
}

static void start_held(void)
{
	start(true, true);
	zrouter.nhg_keep = 0;
}

/* read from the kernel, in use, and the daemon adds it again */
static bool taken_back_after_a_restart(void)
{
	bool ok;

	start_held();
	read_from_kernel(GROUP_ID);
	group_route_add(GROUP_ID);
	group_add(GROUP_ID, READ_MASK);
	ok = group_stays(GROUP_ID, READ_MASK);
	group_route_del();
	ok = ok && group_stays(GROUP_ID, READ_MASK);
	daemon_deletes(GROUP_ID);
	return all_goes() && ok;
}

/* the daemon's session ended, a route still uses the group, it is added again */
static bool taken_back_after_a_session(void)
{
	bool ok;

	start_held();
	group_add(GROUP_ID, READ_MASK);
	group_route_add(GROUP_ID);
	ok = settle();
	session_is_over();
	ok = ok && group_stays(GROUP_ID, READ_MASK);
	group_add(GROUP_ID, READ_MASK);
	ok = ok && group_stays(GROUP_ID, READ_MASK);
	group_route_del();
	ok = ok && group_stays(GROUP_ID, READ_MASK);
	daemon_deletes(GROUP_ID);
	return all_goes() && ok;
}

/* the same after a delete that came while the route used the group */
static bool taken_back_after_a_delete(void)
{
	bool ok;

	start_held();
	group_add(GROUP_ID, READ_MASK);
	group_route_add(GROUP_ID);
	ok = settle() && expect(daemon_deletes(GROUP_ID), "the daemon's group is deleted");
	ok = ok && group_stays(GROUP_ID, READ_MASK);
	group_add(GROUP_ID, READ_MASK);
	ok = ok && group_stays(GROUP_ID, READ_MASK);
	group_route_del();
	ok = ok && group_stays(GROUP_ID, READ_MASK);
	daemon_deletes(GROUP_ID);
	return all_goes() && ok;
}

/* two sessions of the daemon end, only the first had the group */
static bool second_session_ends(void)
{
	bool ok;

	start_held();
	group_add(GROUP_ID, READ_MASK);
	group_route_add(GROUP_ID);
	ok = settle();
	session_is_over();
	session_is_over();
	session_is_over();
	ok = ok &&
	     expect(route.re->nhe == zebra_nhg_lookup_id(GROUP_ID),
		    "the route's group is the one zebra has") &&
	     group_stays(GROUP_ID, READ_MASK);
	if (!ok)
		return false;
	group_route_del();
	return all_goes();
}

/* a session of the daemon ends that never took a group of before a restart */
static bool session_ends_without_the_group(void)
{
	bool ok;

	start_held();
	read_from_kernel(GROUP_ID);
	group_route_add(GROUP_ID);
	session_is_over();
	session_is_over();
	ok = expect(route.re->nhe == zebra_nhg_lookup_id(GROUP_ID),
		    "the route's group is the one zebra has") &&
	     group_stays(GROUP_ID, READ_MASK);
	if (!ok)
		return false;
	group_route_del();
	return all_goes();
}

/* the daemon deletes what it did not add in this life of zebra */
static bool delete_without_an_add(void)
{
	bool ok;

	start_held();
	read_from_kernel(GROUP_ID);
	group_route_add(GROUP_ID);
	ok = expect(!daemon_deletes(GROUP_ID), "there is nothing of the daemon's to delete") &&
	     expect(route.re->nhe == zebra_nhg_lookup_id(GROUP_ID),
		    "the route's group is the one zebra has") &&
	     group_stays(GROUP_ID, READ_MASK);
	if (!ok)
		return false;
	group_route_del();
	return all_goes();
}

/* what can happen to who holds the group */
enum holder_event { ADDED, DELETED, SESSION_ENDS, ROUTE_COMES, ROUTE_GOES, TIMERS, HOLDER_EVENTS };

static const char *const holder_names[HOLDER_EVENTS] = {
	[ADDED] = "added",
	[DELETED] = "deleted",
	[SESSION_ENDS] = "session ends",
	[ROUTE_COMES] = "route comes",
	[ROUTE_GOES] = "route goes",
	[TIMERS] = "timers",
};

#define HOLDER_DEPTH 6

/* one order; the model beside it knows who holds the group */
static bool one_order_of_holders(const enum holder_event *order, size_t depth, bool from_kernel,
				 unsigned int *ran)
{
	bool held = false, used = false, ok = true;
	unsigned int mask = READ_MASK;
	size_t i;

	start_held();
	if (from_kernel) {
		read_from_kernel(GROUP_ID);
		group_route_add(GROUP_ID);
		used = true;
	} else {
		group_add(GROUP_ID, mask);
		held = true;
	}

	for (i = 0; i < depth && ok; i++) {
		switch (order[i]) {
		case ADDED:
			group_add(GROUP_ID, mask);
			held = true;
			break;
		case DELETED:
			ok = expect(daemon_deletes(GROUP_ID) == held,
				    "a delete is taken when the daemon has the group");
			held = false;
			break;
		case SESSION_ENDS:
			session_is_over();
			held = false;
			break;
		case ROUTE_COMES:
			if (used || !zebra_nhg_lookup_id(GROUP_ID))
				break;
			group_route_add(GROUP_ID);
			used = true;
			break;
		case ROUTE_GOES:
			if (used)
				group_route_del();
			used = false;
			break;
		case TIMERS:
			ok = timers_run();
			break;
		case HOLDER_EVENTS:
			break;
		}
		if (held || used)
			ok = ok && settle() &&
			     expect(zebra_nhg_lookup_id(GROUP_ID) != NULL, "zebra has the group") &&
			     kernel_has(GROUP_ID, mask) &&
			     expect(!used || route.re->nhe == zebra_nhg_lookup_id(GROUP_ID),
				    "the route's group is the one zebra has");
	}
	(*ran)++;
	if (ok && (held || used))
		ok = group_stays(GROUP_ID, mask);
	if (!ok) {
		fprintf(stderr, "  %s:", from_kernel ? "read from the kernel" : "added");
		for (i = 0; i < depth; i++)
			fprintf(stderr, " %s,", holder_names[order[i]]);
		fprintf(stderr, "\n");
		return false;
	}
	if (used)
		group_route_del();
	session_is_over();
	return all_goes();
}

static bool every_order_of_holders(void)
{
	enum holder_event order[HOLDER_DEPTH];
	unsigned int ran = 0;
	int from_kernel;
	size_t i;

	/* the first bad order ends it, what it leaves behind is not to be read */
	for (from_kernel = 0; from_kernel < 2; from_kernel++) {
		memset(order, 0, sizeof(order));
		do {
			if (!one_order_of_holders(order, HOLDER_DEPTH, from_kernel, &ran))
				return false;
			for (i = 0; i < HOLDER_DEPTH && ++order[i] == HOLDER_EVENTS; i++)
				order[i] = 0;
		} while (i < HOLDER_DEPTH);
	}
	fprintf(stderr, "  %u orders of holders\n", ran);
	return ran > 1000;
}

/* a session ends, and zebra comes to what follows */
static void session_closes(struct zserv *client)
{
	zserv_close_client(client);
	queue_runs();
}

/*
 * The sessions of the daemon, through zebra's queue: what each one says of a
 * group, and what its end lets go.
 */
static struct zserv sessions[16384];
static unsigned int nsessions;

/* the daemon connects: with its main session, or another one with its own id */
static struct zserv *session_connects(uint32_t session_id, bool synchronous)
{
	struct zserv *client = &sessions[nsessions++];

	assert(nsessions < array_size(sessions));
	/* zebra scales the weights of a message: the highest of READ_MASK stays 2 */
	zrouter.nexthop_weight_scale_value = 2;
	memset(client, 0, sizeof(*client));
	client->stale_up_to = RIB_CUT_NONE;
	client->sock = -1;
	client->proto = ZEBRA_ROUTE_SHARP;
	client->session_id = session_id;
	client->synchronous = synchronous;
	/* the test has the object: its session ends, and nobody frees it */
	client->busy_count = 1;
	TAILQ_INIT(&client->gr_info_queue);
	zserv_client_connected(client);
	zserv_client_identified(client);
	zebra_gr_client_reconnect(client);
	return client;
}

/* the daemon's main session, with graceful restart or without */
static struct zserv *session_starts(bool restarts)
{
	struct zserv *client = session_connects(0, false);
	struct stream *s;

	if (!restarts)
		return client;

	s = stream_new(64);
	stream_putl(s, ZEBRA_CLIENT_GR_CAPABILITIES);
	/* the stale time */
	stream_putl(s, 1000);
	stream_putl(s, VRF_DEFAULT);
	zread_client_capabilities(client, NULL, s, NULL);
	stream_free(s);
	assert(!TAILQ_EMPTY(&client->gr_info_queue));
	return client;
}

/* the session says a group, or its end with a mask of 0: that waits in the queue */
static void session_says(struct zserv *client, uint32_t id, unsigned int mask)
{
	struct stream_fifo *fifo = stream_fifo_new();
	struct nexthop_group *nhg = nexthops(mask);
	struct stream *s = stream_new(ZEBRA_MAX_PACKET_SIZ);
	struct zapi_nexthop znh;
	struct nexthop *nh;

	zclient_create_header(s, mask ? ZEBRA_NHG_ADD : ZEBRA_NHG_DEL, VRF_DEFAULT);
	stream_putw(s, ZEBRA_ROUTE_SHARP);
	stream_putl(s, id);
	/* the resilience, none */
	stream_putw(s, 0);
	stream_putl(s, 0);
	stream_putl(s, 0);
	if (mask) {
		stream_putw(s, nexthop_group_nexthop_num(nhg));
		for (ALL_NEXTHOPS_PTR(nhg, nh)) {
			zapi_nexthop_from_nexthop(&znh, nh);
			zapi_nexthop_encode(s, &znh, 0, 0);
		}
		stream_putw(s, 0);
	}
	stream_putw_at(s, 0, stream_get_endp(s));
	stream_fifo_push(fifo, s);
	zserv_handle_commands(client, fifo);
	stream_fifo_free(fifo);
	nexthop_group_delete(&nhg);
}
/* the restart of the daemon is over, it never came back */
static void restart_is_over(void)
{
	struct zserv *client;

	while ((client = zserv_stale_client_list_first(&zrouter.stale_client_list))) {
		zserv_stale_client_list_del(&zrouter.stale_client_list, client);
		zebra_gr_client_final_shutdown(client);
	}
}

/* another client's route, which no end of a session of the daemon takes */
static void others_route_add(uint32_t id)
{
	group_route_add(id);
	route.re->session = RIB_SESSION_ZEBRA;
}

static bool is_held(uint32_t id)
{
	const struct nhg_hash_entry *nhe = zebra_nhg_lookup_id(id);

	return nhe && CHECK_FLAG(nhe->flags, NEXTHOP_GROUP_PROTO_HELD) &&
	       !CHECK_FLAG(nhe->flags, NEXTHOP_GROUP_PROTO_ENDING);
}

/* a daemon with graceful restart is gone: its group ends with the route that is kept on it */
static bool kept_route_keeps_the_group(void)
{
	struct zserv *client;
	bool ok;

	start_held();
	client = session_starts(true);
	session_says(client, GROUP_ID, READ_MASK);
	queue_runs();
	others_route_add(GROUP_ID);
	ok = settle();
	session_closes(client);
	ok = ok && group_stays(GROUP_ID, READ_MASK) &&
	     expect(!is_held(GROUP_ID), "a session that ended holds no group");
	group_route_del();
	return all_goes() && ok;
}

/* zebra sees the end of the old session behind what the new one said */
static bool old_session_ends_last(void)
{
	struct zserv *old, *new;
	bool ok;

	start_held();
	old = session_starts(false);
	session_says(old, GROUP_ID, READ_MASK);
	queue_runs();
	new = session_starts(false);
	session_says(new, OTHER_GROUP_ID, READ_MASK);
	queue_runs();
	session_closes(old);
	ok = settle() && expect(!is_held(GROUP_ID), "the old session holds its group no more") &&
	     group_stays(OTHER_GROUP_ID, READ_MASK) &&
	     expect(is_held(OTHER_GROUP_ID), "the new session holds its group");
	session_closes(new);
	return all_goes() && ok;
}

/* a session beside the daemon's main one says a group: the end of the daemon ends that hold */
static bool session_beside_the_main_one_says(bool synchronous)
{
	struct zserv *client, *beside;
	bool ok;

	start_held();
	client = session_starts(false);
	beside = session_connects(1, synchronous);
	session_says(client, OTHER_GROUP_ID, READ_MASK);
	session_says(beside, GROUP_ID, READ_MASK);
	queue_runs();
	ok = settle() && expect(is_held(GROUP_ID), "zebra has the group");
	session_closes(client);
	ok = ok && settle() && expect(!is_held(GROUP_ID), "no session is left, and no hold") &&
	     expect(!is_held(OTHER_GROUP_ID), "the main session holds its group no more");
	return all_goes() && ok;
}

static bool synchronous_session_says(void)
{
	return session_beside_the_main_one_says(true);
}

static bool second_asynchronous_session_says(void)
{
	return session_beside_the_main_one_says(false);
}

/* the end of a session is seen before its last word of a group, a kept route needs that */
static bool add_behind_the_end(bool restarts)
{
	struct zserv *client;
	bool ok;

	start_held();
	/* one that nobody uses stays until the timers run */
	client = session_starts(restarts);
	session_says(client, GROUP_ID, READ_MASK);
	session_closes(client);
	queue_runs();
	ok = settle() && expect(zebra_nhg_lookup_id(GROUP_ID) != NULL, "zebra has the group") &&
	     expect(!is_held(GROUP_ID), "a session that ended holds no group");
	others_route_add(GROUP_ID);
	ok = ok && group_stays(GROUP_ID, READ_MASK);
	group_route_del();
	return all_goes() && ok;
}

static bool add_behind_the_end_of_a_restarting_one(void)
{
	return add_behind_the_end(true);
}

static bool add_behind_the_end_of_another(void)
{
	return add_behind_the_end(false);
}

/* what two sessions of the daemon do, one behind the other, and a route */
enum session_event {
	OLD_SAYS,
	OLD_DELETES,
	OLD_ENDS,
	NEW_SAYS,
	NEW_DELETES,
	NEW_ENDS,
	QUEUE_RUNS,
	ROUTE_IS_ADDED,
	ROUTE_IS_DELETED,
	TIMERS_RUN,
	SESSION_EVENTS,
};

static const char *const session_event_names[SESSION_EVENTS] = {
	[OLD_SAYS] = "old says",
	[OLD_DELETES] = "old deletes",
	[OLD_ENDS] = "old ends",
	[NEW_SAYS] = "new says",
	[NEW_DELETES] = "new deletes",
	[NEW_ENDS] = "new ends",
	[QUEUE_RUNS] = "queue runs",
	[ROUTE_IS_ADDED] = "route added",
	[ROUTE_IS_DELETED] = "route deleted",
	[TIMERS_RUN] = "timers",
};

#define SESSION_DEPTH 5

/* whose session it is */
enum life { NOBODY, OLD, NEW };

/*
 * One order of these. The model beside it: the last word that waits, whose it
 * is, and which session holds the group.
 */
static bool one_order_of_sessions(const enum session_event *order, bool restarts)
{
	enum life holder = NOBODY, waits = NOBODY;
	struct zserv *clients[] = { [OLD] = session_starts(restarts), [NEW] = NULL };
	bool ends = false, deletes, said = false, used = false, ok = true;
	size_t i;

	for (i = 0; i < SESSION_DEPTH && ok; i++) {
		enum life who = order[i] >= NEW_SAYS && order[i] <= NEW_ENDS ? NEW : OLD;

		switch (order[i]) {
		case NEW_SAYS:
		case NEW_DELETES:
			/* it connects with its first word */
			if (!said) {
				clients[NEW] = session_starts(restarts);
				said = true;
			}
			fallthrough;
		case OLD_SAYS:
		case OLD_DELETES:
			if (!clients[who])
				break;
			deletes = order[i] == OLD_DELETES || order[i] == NEW_DELETES;
			session_says(clients[who], GROUP_ID, deletes ? 0 : READ_MASK);
			/* nobody hears the old one behind the new one, gone or not */
			if (who == OLD && said)
				break;
			waits = who;
			ends = deletes;
			break;
		case OLD_ENDS:
		case NEW_ENDS:
			if (!clients[who])
				break;
			zserv_close_client(clients[who]);
			clients[who] = NULL;
			/* what the ones before it held goes too, they are at their end */
			if (holder <= who)
				holder = NOBODY;
			break;
		case QUEUE_RUNS:
			queue_runs();
			if (waits != NOBODY)
				holder = !ends && clients[waits] ? waits : NOBODY;
			waits = NOBODY;
			break;
		case ROUTE_IS_ADDED:
			if (used || !zebra_nhg_lookup_id(GROUP_ID))
				break;
			others_route_add(GROUP_ID);
			used = true;
			break;
		case ROUTE_IS_DELETED:
			if (used)
				group_route_del();
			used = false;
			break;
		case TIMERS_RUN:
			ok = timers_run();
			break;
		case SESSION_EVENTS:
			break;
		}
		ok = ok && settle() &&
		     expect(is_held(GROUP_ID) == (holder != NOBODY),
			    "the group is %sheld by a session", holder == NOBODY ? "not " : "") &&
		     (!used || kernel_has(GROUP_ID, READ_MASK));
	}
	queue_runs();
	for (i = OLD; i <= NEW; i++)
		if (clients[i])
			session_closes(clients[i]);
	if (used)
		group_route_del();
	restart_is_over();
	return all_goes() && ok;
}

static bool every_order_of_sessions(void)
{
	enum session_event order[SESSION_DEPTH];
	unsigned int ran = 0;
	size_t i;

	start_held();
	/* the queue runs when an order says so, the timers do not run it */
	zrouter.ribq->spec.hold = 1000000;
	for (int restarts = 0; restarts < 2; restarts++) {
		memset(order, 0, sizeof(order));
		do {
			nsessions = 0;
			ran++;
			if (!one_order_of_sessions(order, restarts)) {
				fprintf(stderr,
					"  %s graceful restart:", restarts ? "with" : "without");
				for (i = 0; i < SESSION_DEPTH; i++)
					fprintf(stderr, " %s,", session_event_names[order[i]]);
				fprintf(stderr, "\n");
				return false;
			}
			for (i = 0; i < SESSION_DEPTH && ++order[i] == SESSION_EVENTS; i++)
				order[i] = 0;
		} while (i < SESSION_DEPTH);
	}
	fprintf(stderr, "  %u orders of sessions\n", ran);
	return ran == 200000;
}

/*
 * What zebra says of the numbers it holds no group of, in its last answer to a
 * hello or word of a setting: the first and the last one, 0 0 when it says none.
 */
static struct {
	unsigned int messages;
	uint32_t first, last;
} told;

__typeof__(zserv_send_message) __wrap_zserv_send_message;

int __wrap_zserv_send_message(struct zserv *client, struct stream *msg)
{
	/* the setting of MPLS, the multipath number, two more settings */
	const size_t numbers = ZEBRA_HEADER_SIZE + 1 + 4 + 1 + 1;

	if (stream_getw_from(msg, ZEBRA_HEADER_SIZE - 2) == ZEBRA_CAPABILITIES) {
		told.messages++;
		told.first = told.last = 0;
		if (stream_get_endp(msg) >= numbers + 8) {
			told.first = stream_getl_from(msg, numbers);
			told.last = stream_getl_from(msg, numbers + 4);
		}
	}
	stream_free(msg);
	return 0;
}

/* a session says hello as proto */
static void says_hello(uint8_t proto)
{
	struct zserv *client = &sessions[nsessions++];
	struct stream_fifo *fifo = stream_fifo_new();
	struct stream *s = stream_new(ZEBRA_MAX_PACKET_SIZ);

	client->stale_up_to = RIB_CUT_NONE;
	client->sock = -1;
	client->busy_count = 1;
	TAILQ_INIT(&client->gr_info_queue);
	zserv_client_connected(client);
	zclient_create_header(s, ZEBRA_HELLO, VRF_DEFAULT);
	stream_putc(s, proto);
	stream_putw(s, 0);
	stream_putl(s, 0);
	stream_putc(s, 0);
	stream_putw_at(s, 0, stream_get_endp(s));
	stream_fifo_push(fifo, s);
	memset(&told, 0, sizeof(told));
	zserv_handle_commands(client, fifo);
	stream_fifo_free(fifo);
}

/* the numbers of SHARP from its place first to last were told */
static bool numbers_told(const char *when, uint32_t first, uint32_t last)
{
	uint32_t start = zclient_get_nhg_start(ZEBRA_ROUTE_SHARP);

	return expect(told.messages == 1, "%s: one message, not %u", when, told.messages) &&
	       expect(told.first == start + first && told.last == start + last,
		      "%s: %u to %u, not %d to %d", when, first, last, (int)(told.first - start),
		      (int)(told.last - start));
}

/*
 * The answer to a hello names a stretch of the protocol's numbers in which
 * zebra has no group, whoever's it is, and none on its way.
 */
static bool free_numbers_are_told(void)
{
	const uint32_t start = zclient_get_nhg_start(ZEBRA_ROUTE_SHARP);
	const uint32_t eighth = ZEBRA_NHG_PROTO_SPACING / 8;
	struct zserv *client;
	bool ok;

	start_held();
	says_hello(ZEBRA_ROUTE_SHARP);
	ok = numbers_told("no group", 0, eighth - 1);

	client = session_starts(true);
	session_says(client, start + 7, READ_MASK);
	queue_runs();
	says_hello(ZEBRA_ROUTE_SHARP);
	ok = numbers_told("a group", 8, 8 + eighth - 1) && ok;

	client = session_starts(true);
	session_says(client, start + 9, READ_MASK);
	says_hello(ZEBRA_ROUTE_SHARP);
	ok = numbers_told("a group on its way", 10, 10 + eighth - 1) && ok;
	queue_runs();

	read_from_kernel(start + 11);
	says_hello(ZEBRA_ROUTE_SHARP);
	ok = numbers_told("a group of the kernel", 12, 12 + eighth - 1) && ok;

	/* a word of a setting is no answer to a hello, zebra may not know the protocol */
	restart_is_over();
	while ((client = zserv_client_list_first(&zrouter.client_list)))
		zserv_client_list_del(&zrouter.client_list, client);
	client = session_starts(false);
	memset(&told, 0, sizeof(told));
	told.first = 1;
	zsend_capabilities_all_clients();
	return expect(told.messages == 1 && !told.first && !told.last,
		      "a setting: no numbers, not %u to %u", told.first, told.last) &&
	       ok;
}

/* the events of the walk; one that cannot happen now ends its branch */
enum event_kind {
	A_CHANGES,
	B_CHANGES,
	ZEBRA_HEARS,
	KERNEL_TAKES,
	ZEBRA_TAKES,
	ROUTE_WANTS,
	REFUSED,
	REPLACED,
	EVENTS,
};

static const char *const event_names[EVENTS] = {
	[A_CHANGES] = "link a changes", [B_CHANGES] = "link b changes",
	[ZEBRA_HEARS] = "zebra hears",	[KERNEL_TAKES] = "kernel takes",
	[ZEBRA_TAKES] = "zebra takes",	[ROUTE_WANTS] = "route wants",
	[REFUSED] = "kernel refuses",	[REPLACED] = "daemon replaces",
};

static bool happen(enum event_kind event, unsigned int *mask)
{
	switch (event) {
	case A_CHANGES:
		kernel_link(LINK_A, !kernel.up[LINK_A]);
		return true;
	case B_CHANGES:
		kernel_link(LINK_B, !kernel.up[LINK_B]);
		return true;
	case ZEBRA_HEARS:
		if (!kernel.changed)
			return false;
		change_step();
		return true;
	case KERNEL_TAKES:
		if (!kernel.waiting)
			return false;
		kernel_step();
		return true;
	case REFUSED:
		if (!kernel.waiting || dplane_ctx_get_op(kernel.requests[0]) == DPLANE_OP_NH_DELETE)
			return false;
		kernel.refuse_next = true;
		kernel_step();
		return true;
	case ZEBRA_TAKES:
		if (!kernel.answered)
			return false;
		answer_step();
		return true;
	case ROUTE_WANTS:
		route_wants(GROUP_ID);
		return true;
	case REPLACED:
		*mask = *mask == ALL ? (1U << GW_A) | (1U << GW_B1) : ALL;
		group_add(GROUP_ID, *mask);
		return true;
	case EVENTS:
		break;
	}
	return false;
}

#define DEPTH 5

struct walk {
	unsigned int runs, bad;
};

/* one order of events after the group was added in the link state given */
static void one_order(struct walk *walk, const enum event_kind *order, size_t depth, bool b_up,
		      size_t before)
{
	unsigned int mask = ALL;
	size_t i;
	bool ok, refused = false;

	start(true, b_up);
	group_add(GROUP_ID, mask);
	/* so many steps of the plain course before the events begin */
	for (i = 0; i < before; i++) {
		if (kernel.waiting)
			kernel_step();
		else if (kernel.answered)
			answer_step();
	}
	for (i = 0; i < depth; i++) {
		if (!happen(order[i], &mask)) {
			quiet = true;
			release_all();
			quiet = false;
			return;
		}
		refused = refused || order[i] == REFUSED;
	}

	walk->runs++;
	quiet = walk->bad >= 3;
	ok = settle();
	/* what the kernel refused for its own reasons, the next route asks for */
	if (refused) {
		route_wants(GROUP_ID);
		ok = settle() && ok;
	}
	ok = ok && kernel_has(GROUP_ID, mask);
	if (kernel.up[LINK_A] || kernel.up[LINK_B])
		ok = ok && zebra_says_installed(GROUP_ID);
	ok = release_all() && ok;
	if (!ok) {
		walk->bad++;
		if (!quiet) {
			fprintf(stderr, "  after %zu steps, link b %s:", before,
				b_up ? "up" : "down");
			for (i = 0; i < depth; i++)
				fprintf(stderr, " %s,", event_names[order[i]]);
			fprintf(stderr, "\n");
		}
	}
	quiet = false;
}

static bool every_order(void)
{
	enum event_kind order[DEPTH] = {};
	struct walk walk = {};
	size_t depth, before, i;
	int b_up;

	for (b_up = 0; b_up < 2; b_up++)
		for (before = 0; before <= 8; before += 2)
			for (depth = 1; depth <= (before == 0 || before == 8 ? DEPTH : 4);
			     depth++) {
				memset(order, 0, sizeof(order));
				do {
					one_order(&walk, order, depth, b_up, before);
					for (i = 0; i < depth && ++order[i] == EVENTS; i++)
						order[i] = 0;
				} while (i < depth);
			}
	fprintf(stderr, "  %u orders, %u of them bad\n", walk.runs, walk.bad);
	return walk.runs > 1000 && walk.bad == 0;
}

static const struct {
	const char *name;
	bool (*run)(void);
} cases[] = {
	{ "a group nothing happens to is sent once", unchanged_group_is_sent_once },
	{ "a member ready while the group is on its way joins it", member_ready_under_way },
	{ "a member ready after the group is installed joins it", member_ready_later },
	{ "a member without a link leaves the others their group and joins it later",
	  member_without_a_link },
	{ "a member the kernel refused once joins at the next request", member_refused_once },
	{ "a member the kernel refuses leaves the others their group",
	  member_refused_leaves_the_others },
	{ "a member lost while the group is on its way leaves the others their group",
	  member_lost_under_way },
	{ "a group that loses a member is sent again without it", member_lost_is_told },
	{ "a member only zebra lost is taken out by a request", member_lost_for_zebra_only },
	{ "a member lost after a refused replacement asks the kernel again",
	  member_lost_after_a_refusal },
	{ "answers of before a flap install nothing", answers_of_before_a_flap },
	{ "answers of before a flap install nothing, one member", answers_of_before_a_flap_single },
	{ "an answer to a request that was not sent installs nothing", pretended_answer },
	{ "an answer to the group before does not install its replacement",
	  answer_to_the_group_before },
	{ "answers to a group deleted since do not install its successor",
	  answers_to_a_deleted_group },
	{ "an answer that comes twice counts once", answer_that_comes_twice },
	{ "what is refused for good is sent once for each who wants it", refused_for_good },
	{ "a refused replacement is sent again", refused_replacement },
	{ "a refused replacement is deleted in the end", refused_replacement_is_deleted },
	{ "members refused behind a request on its way leave the group before to delete",
	  refused_behind_one_on_its_way },
	{ "members that are not queued are sent later", not_queued_is_sent_later },
	{ "a device in another VRF gets no next hop", device_in_another_vrf },
	{ "a group said again is the same entry and is sent again", said_again },
	{ "a nexthop that another program replaces is the same entry", kernel_replaces_its_own },
	{ "every order of events ends with the group as it is", every_order },
	{ "a group read from the kernel and added again stays", taken_back_after_a_restart },
	{ "a group added again after its session's end stays", taken_back_after_a_session },
	{ "a group added again after its delete stays", taken_back_after_a_delete },
	{ "the end of a session that has no group leaves the route's", second_session_ends },
	{ "the end of a session that did not take the group back leaves the route's",
	  session_ends_without_the_group },
	{ "a delete of a group not taken back leaves the route's", delete_without_an_add },
	{ "every order of holders keeps the group while it has one", every_order_of_holders },
	{ "a kept route keeps the group of a session that ended, and nothing else",
	  kept_route_keeps_the_group },
	{ "an old session that ends last leaves the group of the new one", old_session_ends_last },
	{ "the group of a synchronous session goes with it", synchronous_session_says },
	{ "the group of a second asynchronous session goes with it",
	  second_asynchronous_session_says },
	{ "a group added behind the end of its session is there for a route alone",
	  add_behind_the_end_of_another },
	{ "the same with graceful restart", add_behind_the_end_of_a_restarting_one },
	{ "every order of two sessions: only a living one holds the group",
	  every_order_of_sessions },
	{ "the answer to a hello tells numbers without a group", free_numbers_are_told },
};

static void setup(void)
{
	static const char *const names[LINKS] = { "a", "b" };
	struct vrf *vrf;
	enum link link;

	zrouter.master = event_master_create("test");
	zserv_client_list_init(&zrouter.client_list);
	zserv_stale_client_list_init(&zrouter.stale_client_list);
	zrouter.nhgs = hash_create_size(8, zebra_nhg_hash_key, zebra_nhg_hash_equal, "groups");
	zrouter.nhgs_id = hash_create_size(8, zebra_nhg_id_key, zebra_nhg_hash_id_equal,
					   "groups by id");
	zrouter.nhg_keep = ZEBRA_DEFAULT_NHG_KEEP_TIMER;
	cmd_init(0);
	zebra_rib_init();
	zebra_pbr_init();
	zebra_tc_init();

	vrf = vrf_get(VRF_DEFAULT, VRF_DEFAULT_NAME);
	zvrf_default.vrf = vrf;
	zvrf_default.table_id = RT_TABLE_MAIN;
	vrf->info = &zvrf_default;

	for (link = 0; link < LINKS; link++) {
		links[link] = if_get_by_name(names[link], VRF_DEFAULT, VRF_DEFAULT_NAME);
		if_set_index(links[link], LINK_IFINDEX(link));
		links[link]->info = &zifs[link];
		zifs[link].ifp = links[link];
		nhg_connected_tree_init(&zifs[link].nhg_dependents);
	}
}

static bool report(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		fprintf(stderr, "failed: %s\n", name);
	return ok;
}

int main(int argc, char **argv)
{
	int failed = 0, status;
	pid_t pid;
	size_t i;
	bool ok;

	setup();

	for (i = 0; i < array_size(cases); i++) {
		fflush(stdout);
		pid = fork_alone();
		assert(pid >= 0);
		if (pid == 0) {
			ok = cases[i].run();
			fflush(stdout);
			_exit(ok ? 0 : 1);
		}
		assert(waitpid(pid, &status, 0) == pid);
		if (WIFSIGNALED(status))
			fprintf(stderr, "  not so: the case ends, not by signal %d\n",
				WTERMSIG(status));
		if (!report(cases[i].name, status == 0))
			failed = 1;
	}

	printf("end.\n");
	return failed;
}
