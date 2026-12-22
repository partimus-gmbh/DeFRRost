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
#include "lib/vrf.h"

#include "zebra/interface.h"
#include "zebra/rib.h"
#include "zebra/zebra_dplane.h"
#include "zebra/zebra_nhg.h"
#include "zebra/zebra_nhg_private.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_vrf.h"

#include "tests/zebra/test_zebra_nhg_fib.h"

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
		for (i = 0; i < count; i++) {
			obj = kernel_find(members[i].id);
			if (!obj || obj->count)
				return false;
			new.members[i] = members[i];
		}
	} else {
		if (!kernel.up[nh->ifindex - LINK_IFINDEX(0)])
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
	struct zebra_dplane_ctx *ctx = dplane_ctx_alloc();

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

	nhe = zebra_nhg_proto_add(id, ZEBRA_ROUTE_SHARP, 0, 0, nhg, AFI_IP);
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

/* the daemon takes its groups back, the timers of all entries run out */
static bool release_all(void)
{
	struct nhg_hash_entry *parked;
	const uint32_t ids[] = { GROUP_ID, OTHER_GROUP_ID };
	size_t i, left = 0;

	for (i = 0; i < array_size(ids); i++) {
		struct nhg_hash_entry *nhe = zebra_nhg_proto_del(ids[i], ZEBRA_ROUTE_SHARP);

		if (nhe)
			zebra_nhg_decrement_ref(nhe);
	}
	do {
		parked = NULL;
		hash_iterate(zrouter.nhgs_id, collect, &parked);
		if (parked) {
			event_cancel(&parked->timer);
			zebra_nhg_decrement_ref(parked);
		}
	} while (parked);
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
		ok = expect(members[0].weight == gateways[GW_A].weight, "it is the live one");
	}
	ok = settle() && kernel_has(GROUP_ID, ALL) && zebra_says_installed(GROUP_ID) && ok;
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
	{ "answers of before a flap install nothing", answers_of_before_a_flap },
	{ "answers of before a flap install nothing, one member", answers_of_before_a_flap_single },
	{ "an answer to the group before does not install its replacement",
	  answer_to_the_group_before },
	{ "a refused replacement is sent again", refused_replacement },
	{ "a refused replacement is deleted in the end", refused_replacement_is_deleted },
	{ "every order of events ends with the group as it is", every_order },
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
		pid = fork();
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
