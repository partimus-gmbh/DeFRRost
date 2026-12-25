// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The numbers of the next hops and groups of Ethernet segments, with zebra's
 * own code for the segments and for what its start reads from the kernel, and
 * a model of the kernel that holds zebra's requests until a case lets it do
 * them:
 * - A segment ends and another one comes. The kernel has not deleted the
 *   first one's group and next hop yet, or refuses to: the second one has
 *   other numbers.
 * - A segment ends, the kernel says that its things are gone, and another one
 *   comes, many times: the numbers are used again.
 * - A peer comes and another one leaves, and the kernel refuses the group's
 *   change: the next hop of the one that left stays while the group has it.
 * - The sweep of what an old zebra left waits for a read of the whole FDB, as
 *   the end of any group does: the rows that go with it would hide others.
 * - zebra has started again and the kernel has the group of a segment of the
 *   zebra before. A local segment is configured before zebra has read it or
 *   after that, and the sweep of what the old zebra left runs before the
 *   segment has a peer or after that. Then a second segment comes: each has a
 *   group of its own, with its own peer. Or the second segment's peer comes
 *   before the one of the first.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <linux/rtnetlink.h>
#include <sys/wait.h>

#include "lib/command.h"
#include "lib/debug.h"
#include "lib/frrevent.h"
#include "lib/if.h"
#include "lib/lib_vty.h"
#include "lib/nexthop.h"
#include "lib/northbound.h"
#include "lib/printfrr.h"
#include "lib/privs.h"
#include "lib/vrf.h"
#include "lib/vty.h"
#include "lib/wheel.h"

#include "zebra/interface.h"
#include "zebra/rib.h"
#include "zebra/table_manager.h"
#include "zebra/zebra_backend.h"
#include "zebra/zebra_evpn.h"
#include "zebra/zebra_evpn_mh.h"
#include "zebra/zebra_nhg.h"
#include "zebra/zebra_ns.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_vrf.h"
#include "zebra/zebra_vxlan.h"
#include "zebra/zserv.h"

#include "tests/zebra/test_zebra_evpn_l2_nhg.h"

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
		printf("  got:  %s\n  want: %s\n", got, want);
		failed = 1;
	}
}

/*
 * The kernel: a next hop has an address, a group has members. zebra's requests
 * wait in their order until kernel_runs(), which gives zebra an answer to
 * each. With keeps_all the kernel refuses to delete anything, with
 * refuses_changes it takes no other members for a group that is there.
 */
#define MEMBERS_MAX 4

struct thing {
	uint32_t id;
	struct ipaddr gateway;
	unsigned int n_members;
	uint32_t members[MEMBERS_MAX];
};

struct request {
	struct thing thing;
	bool delete;
	/* zebra's sweep: no answer for the segments' code */
	bool sweep;
	enum zebra_dplane_result result;
};

static struct thing kernel[64];
static struct request requests[64];
static unsigned int n_requests;
static bool keeps_all, refuses_changes;
/* a group of the kernel has lost a member by the end of a next hop */
static bool member_cut;
/* a group was to end by a request that passes a read of the FDB */
static bool passes_read;

static struct thing *kernel_find(uint32_t id)
{
	for (unsigned int i = 0; i < array_size(kernel); i++)
		if (kernel[i].id == id)
			return &kernel[i];
	return NULL;
}

/* A deleted next hop leaves its groups, and an empty group goes. */
static void kernel_delete(uint32_t id)
{
	struct thing *t = kernel_find(id);

	if (!t)
		return;
	t->id = 0;
	for (unsigned int i = 0; i < array_size(kernel); i++) {
		unsigned int left = 0;

		t = &kernel[i];
		if (!t->id || !t->n_members)
			continue;
		for (unsigned int m = 0; m < t->n_members; m++)
			member_cut |= t->members[m] == id;
		for (unsigned int m = 0; m < t->n_members; m++)
			if (t->members[m] != id)
				t->members[left++] = t->members[m];
		t->n_members = left;
		if (!left)
			t->id = 0;
	}
}

static bool kernel_put(const struct thing *wish)
{
	struct thing *t;

	for (unsigned int m = 0; m < wish->n_members; m++)
		if (!kernel_find(wish->members[m]))
			return false;
	t = kernel_find(wish->id);
	if (t && t->n_members && refuses_changes)
		return false;
	if (!t)
		t = kernel_find(0);
	assert(t);
	*t = *wish;
	return true;
}

static void kernel_runs(void)
{
	for (unsigned int i = 0; i < n_requests; i++) {
		struct request *r = &requests[i];
		bool done = true;

		if (r->delete && keeps_all)
			done = false;
		else if (r->delete)
			kernel_delete(r->thing.id);
		else
			done = kernel_put(&r->thing);
		r->result = done ? ZEBRA_DPLANE_REQUEST_SUCCESS : ZEBRA_DPLANE_REQUEST_FAILURE;
	}
	for (unsigned int i = 0; i < n_requests; i++)
		if (!requests[i].sweep)
			zebra_evpn_l2_nh_dplane_result((struct zebra_dplane_ctx *)&requests[i]);
	n_requests = 0;
}

static struct request *request_new(uint32_t id)
{
	struct request *r = &requests[n_requests++];

	assert(n_requests < array_size(requests));
	memset(r, 0, sizeof(*r));
	r->thing.id = id;
	return r;
}

/* zebra's requests to the dataplane, in place of its own functions (-Wl,--wrap) */
enum zebra_dplane_result __wrap_dplane_nh_fdb_add(uint32_t nh_id, const struct ipaddr *vtep_ip)
{
	request_new(nh_id)->thing.gateway = *vtep_ip;
	return ZEBRA_DPLANE_REQUEST_QUEUED;
}

enum zebra_dplane_result __wrap_dplane_nhg_fdb_add(uint32_t nhg_id, uint32_t nh_cnt,
						   const struct nh_grp *nh_ids)
{
	struct thing *t = &request_new(nhg_id)->thing;

	assert(nh_cnt <= MEMBERS_MAX);
	for (t->n_members = 0; t->n_members < nh_cnt; t->n_members++)
		t->members[t->n_members] = nh_ids[t->n_members].id;
	return ZEBRA_DPLANE_REQUEST_QUEUED;
}

enum zebra_dplane_result __wrap_dplane_nh_fdb_del(uint32_t id)
{
	request_new(id)->delete = true;
	return ZEBRA_DPLANE_REQUEST_QUEUED;
}

enum zebra_dplane_result __wrap_dplane_nexthop_delete(struct nhg_hash_entry *nhe)
{
	struct request *r = request_new(nhe->id);

	/* the dataplane holds back the end of an FDB next hop or group, not that of a route's */
	passes_read |= zebra_evpn_mh_is_fdb_nh(nhe->id);
	r->delete = true;
	r->sweep = true;
	return ZEBRA_DPLANE_REQUEST_QUEUED;
}

/* zebra reads an answer: each context it gets here is a request of the model */
static const struct request *request_of(const struct zebra_dplane_ctx *ctx)
{
	return (const struct request *)ctx;
}

enum dplane_op_e __wrap_dplane_ctx_get_op(const struct zebra_dplane_ctx *ctx)
{
	return request_of(ctx)->delete ? DPLANE_OP_NH_FDB_DELETE : DPLANE_OP_NH_FDB_INSTALL;
}

enum zebra_dplane_result __wrap_dplane_ctx_get_status(const struct zebra_dplane_ctx *ctx)
{
	return request_of(ctx)->result;
}

uint32_t __wrap_dplane_ctx_get_fdb_nh_id(const struct zebra_dplane_ctx *ctx)
{
	return request_of(ctx)->thing.id;
}

const struct ipaddr *__wrap_dplane_ctx_get_fdb_nh_vtep_ip(const struct zebra_dplane_ctx *ctx)
{
	return &request_of(ctx)->thing.gateway;
}

uint16_t __wrap_dplane_ctx_get_fdb_nh_grp_count(const struct zebra_dplane_ctx *ctx)
{
	return request_of(ctx)->thing.n_members;
}

/* The segments, by their last octet, and bgpd's word for a peer of one. */
static esi_t esi_of(uint8_t segment)
{
	esi_t esi = { .val = { 0, 1, 2, 3, 4, 5, 6, 7, 8, segment } };

	return esi;
}

static struct ipaddr vtep_of(uint8_t host)
{
	struct ipaddr vtep = { .ipa_type = IPADDR_V4 };

	vtep.ipaddr_v4.s_addr = htonl(0xc0000200 + host);
	return vtep;
}

static void peer_comes(uint8_t segment, uint8_t host)
{
	esi_t esi = esi_of(segment);
	struct ipaddr vtep = vtep_of(host);

	zebra_evpn_remote_es_add(&esi, &vtep, ZAPI_ES_VTEP_FLAG_NEXT_HOP, 1);
}

static void peer_goes(uint8_t segment, uint8_t host)
{
	esi_t esi = esi_of(segment);
	struct ipaddr vtep = vtep_of(host);

	zebra_evpn_remote_es_del(&esi, &vtep, 1);
}

/* The number of a segment's group, the one its MACs' rows name. */
static uint32_t group_of(uint8_t segment)
{
	esi_t esi = esi_of(segment);
	struct zebra_evpn_es *es = zebra_evpn_es_find(&esi);

	return es ? es->nhg_id : 0;
}

/* The number of the next hop to host that the kernel has or is asked for last. */
static uint32_t next_hop_of(uint8_t host)
{
	struct ipaddr vtep = vtep_of(host);

	for (unsigned int i = n_requests; i--;)
		if (!requests[i].delete && !requests[i].thing.n_members &&
		    ipaddr_is_same(&requests[i].thing.gateway, &vtep))
			return requests[i].thing.id;
	for (unsigned int i = 0; i < array_size(kernel); i++)
		if (kernel[i].id && !kernel[i].n_members &&
		    ipaddr_is_same(&kernel[i].gateway, &vtep))
			return kernel[i].id;
	return 0;
}

/* The addresses the kernel sends a segment's frames to. */
static void peers_text(uint8_t segment, char *buf, size_t size)
{
	uint32_t id = group_of(segment);
	const struct thing *group = id ? kernel_find(id) : NULL;

	snprintfrr(buf, size, "es%u", segment);
	for (unsigned int m = 0; group && m < group->n_members; m++)
		snprintfrr(buf + strlen(buf), size - strlen(buf), " %pIA",
			   &kernel_find(group->members[m])->gateway);
	if (!group)
		strlcat(buf, " no group", size);
}

/* A segment has ended, the kernel still has its things: what does the next one get? */
static void next_segment(const char *name, bool refused)
{
	uint32_t group, next_hop;
	char got[128];

	peer_comes(1, 2);
	kernel_runs();
	group = group_of(1);
	next_hop = next_hop_of(2);
	assert(group && next_hop && kernel_find(group) && kernel_find(next_hop));
	peer_goes(1, 2);
	keeps_all = refused;
	if (refused)
		kernel_runs();
	peer_comes(2, 3);
	assert(kernel_find(group) && kernel_find(next_hop));
	snprintfrr(got, sizeof(got), "%s group, %s next hop",
		   group_of(2) == group ? "the first one's" : "another",
		   next_hop_of(3) == next_hop ? "the first one's" : "another");
	check(name, got, "another group, another next hop");
}

static void deletes_wait(void)
{
	next_segment("a segment comes, the deletes of the one before wait", false);
}

static void deletes_are_refused(void)
{
	next_segment("a segment comes, the deletes of the one before are refused", true);
}

static void change_is_refused(void)
{
	peer_comes(1, 2);
	kernel_runs();
	assert(kernel_find(group_of(1)));
	refuses_changes = true;
	member_cut = false;
	peer_comes(1, 3);
	peer_goes(1, 2);
	kernel_runs();
	check("a group's change is refused, one of its members has left",
	      member_cut ? "its next hop ends in the group" : "its next hop stays",
	      "its next hop stays");
}

static void numbers_come_back(void)
{
	uint32_t highest = 0;

	for (unsigned int i = 0; i < 1000; i++) {
		peer_comes(1, 2);
		kernel_runs();
		highest = MAX(highest, group_of(1) & EVPN_NH_ID_VAL_MASK);
		highest = MAX(highest, next_hop_of(2) & EVPN_NH_ID_VAL_MASK);
		peer_goes(1, 2);
		kernel_runs();
	}
	check("a segment comes and goes, its numbers are used again",
	      highest <= 4 ? "used again" : "they grow", "used again");
}

/* The bond of the local segment 1, without a bridge. */
static void segment_configured(void)
{
	struct interface *ifp = if_get_by_name("bond1", VRF_DEFAULT, NULL);
	struct zebra_if *zif = ifp->info;
	esi_t esi = esi_of(1);

	if_set_index(ifp, 100);
	zebra_ns_link_ifp(zebra_ns_get(), ifp);
	zif->zif_type = ZEBRA_IF_BOND;
	zebra_evpn_es_attach(zif, &esi);
	assert(zebra_evpn_es_find(&esi));
}

/* zebra's start reads a group and its next hop, which the zebra before had made. */
static void start_reads(void)
{
	struct thing old_nh = { .id = EVPN_NH_ID_TYPE_BIT | 2, .gateway = vtep_of(9) };
	struct thing old_group = {
		.id = EVPN_NHG_ID_TYPE_BIT | 1,
		.n_members = 1,
		.members = { EVPN_NH_ID_TYPE_BIT | 2 },
	};
	struct nexthop nh = {
		.type = NEXTHOP_TYPE_IPV4,
		.vrf_id = VRF_DEFAULT,
		.gate.ipv4 = old_nh.gateway.ipaddr_v4,
	};
	struct nh_grp members[] = { { .id = old_nh.id, .weight = 1 } };

	assert(kernel_put(&old_nh) && kernel_put(&old_group));
	zebra_nhg_kernel_find(old_nh.id, &nh, NULL, 0, VRF_DEFAULT, AFI_IP, ZEBRA_ROUTE_NHG, true,
			      NULL);
	zebra_nhg_kernel_find(old_group.id, NULL, members, 1, VRF_DEFAULT, AFI_UNSPEC,
			      ZEBRA_ROUTE_NHG, true, NULL);
	assert(zebra_nhg_lookup_id(old_nh.id) && zebra_nhg_lookup_id(old_group.id));
}

static void sweep(void)
{
	zebra_router_sweep_nhgs();
	kernel_runs();
	assert(!zebra_nhg_lookup_id(EVPN_NHG_ID_TYPE_BIT | 1));
}

static void both_have_theirs(const char *name)
{
	char got[256], more[64];

	peers_text(1, got, sizeof(got));
	peers_text(2, more, sizeof(more));
	snprintfrr(got + strlen(got), sizeof(got) - strlen(got), ", %s, %s", more,
		   group_of(1) == group_of(2) ? "one number for both" : "two numbers");
	check(name, got, "es1 192.0.2.2, es2 192.0.2.3, two numbers");
}

/* zebra has started again: the local segment 1, and later the segment 2 */
static void restart(const char *order, bool configured_first, bool sweep_first)
{
	char name[128], got[256];

	if (configured_first)
		segment_configured();
	start_reads();
	if (!configured_first)
		segment_configured();
	if (sweep_first)
		sweep();
	peer_comes(1, 2);
	kernel_runs();
	if (!sweep_first)
		sweep();
	snprintfrr(name, sizeof(name), "%s: the first segment after the sweep", order);
	peers_text(1, got, sizeof(got));
	check(name, got, "es1 192.0.2.2");

	peer_comes(2, 3);
	kernel_runs();
	snprintfrr(name, sizeof(name), "%s: a second segment", order);
	both_have_theirs(name);
}

static void read_first_sweep_first(void)
{
	restart("read, configured, swept, a peer", false, true);
}

static void read_first_sweep_late(void)
{
	restart("read, configured, a peer, swept", false, false);
}

static void configured_first_sweep_first(void)
{
	restart("configured, read, swept, a peer", true, true);
}

static void configured_first_sweep_late(void)
{
	restart("configured, read, a peer, swept", true, false);
}

static void sweep_waits(void)
{
	start_reads();
	sweep();
	check("what an old zebra left is swept",
	      passes_read ? "it passes a read of the FDB" : "it waits for a read of the FDB",
	      "it waits for a read of the FDB");
}

/* bgpd tells the segments in its own order: the one that is not local comes first */
static void other_segment_first(void)
{
	segment_configured();
	start_reads();
	sweep();
	peer_comes(2, 3);
	peer_comes(1, 2);
	kernel_runs();
	both_have_theirs("configured, read, swept, the other segment's peer, a peer");
}

/* zebra's segments and numbers have no end but the process: a child for each case */
static void in_child(const char *title, void (*run)(void))
{
	char name[128];
	int status = 0;
	pid_t pid;

	fflush(NULL);
	pid = fork();
	assert(pid >= 0);
	if (!pid) {
		run();
		fflush(NULL);
		/* a status of its own for failed cases: a sanitizer's end has 1 */
		_exit(failed ? 3 : 0);
	}
	waitpid(pid, &status, 0);
	if (!WIFEXITED(status) || WEXITSTATUS(status))
		failed = 1;
	snprintfrr(name, sizeof(name), "%s: ran to its end", title);
	check(name, WIFEXITED(status) && WEXITSTATUS(status) != 1 ? "ended" : "died", "ended");
}

static int no_results(struct dplane_ctx_list_head *ctxs)
{
	return 0;
}

/* zebra's modules with its callbacks, as zebra/main.c has them */
static const struct frr_yang_module_info *const modules[] = { ZEBRA_YANG_MODULES };

int main(int argc, char **argv)
{
	struct vrf *vrf;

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
	zebra_rib_init();
	/* none of the dataplane's requests is waited for, its thread does not run */
	dplane_set_in_queue_limit(UINT32_MAX, true);
	zrouter.nhgs = hash_create_size(8, zebra_nhg_hash_key, zebra_nhg_hash_equal, "groups");
	zrouter.nhgs_id = hash_create_size(8, zebra_nhg_id_key, zebra_nhg_hash_id_equal,
					   "groups by id");
	zebra_evpn_init();
	zebra_vxlan_init();
	vrf = vrf_get(VRF_DEFAULT, VRF_DEFAULT_NAME);
	/* enabled before zebra's callbacks are there, which open a socket for it */
	table_manager_enable(zebra_vrf_alloc(vrf));
	vrf_enable(vrf);
	zebra_vrf_init();

	in_child("waiting deletes", deletes_wait);
	in_child("refused deletes", deletes_are_refused);
	in_child("a refused change", change_is_refused);
	in_child("numbers", numbers_come_back);
	in_child("read, configured, swept, a peer", read_first_sweep_first);
	in_child("read, configured, a peer, swept", read_first_sweep_late);
	in_child("configured, read, swept, a peer", configured_first_sweep_first);
	in_child("configured, read, a peer, swept", configured_first_sweep_late);
	in_child("the other segment first", other_segment_first);
	in_child("the sweep", sweep_waits);

	/* the dataplane's provider and the requests it queued stay: no thread runs it */
	_exit(failed);
}
