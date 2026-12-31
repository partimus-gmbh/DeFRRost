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
#include "zebra/zebra_evpn_adapter.h"
#include "zebra/zebra_evpn_fdb_wire.h"
#include "zebra/zebra_evpn_mac.h"
#include "zebra/zebra_evpn_mh.h"
#include "zebra/zebra_evpn_nhg_wire.h"
#include "zebra/zebra_nhg.h"
#include "zebra/zebra_ns.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_vrf.h"
#include "zebra/zebra_vxlan.h"
#include "zebra/zserv.h"

#include "tests/zebra/test_zebra_evpn_l2_nhg.h"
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
struct thing {
	uint32_t id;
	struct znh_wish is;
};

static struct thing kernel[64];
static struct zebra_dplane_ctx *requests[64];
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
static int kernel_delete(uint32_t id)
{
	struct thing *t = kernel_find(id);

	if (keeps_all)
		return -EPERM;
	if (!t)
		return -ENOENT;
	t->id = 0;
	for (unsigned int i = 0; i < array_size(kernel); i++) {
		unsigned int left = 0;

		t = &kernel[i];
		if (!t->id || t->is.what != ZNH_GROUP)
			continue;
		for (unsigned int m = 0; m < t->is.n; m++)
			member_cut |= t->is.members[m] == id;
		for (unsigned int m = 0; m < t->is.n; m++)
			if (t->is.members[m] != id)
				t->is.members[left++] = t->is.members[m];
		t->is.n = left;
		if (!left)
			t->id = 0;
	}
	return 0;
}

static int kernel_put(uint32_t id, const struct znh_wish *wish, enum zfdb_dev_msg msg)
{
	struct thing *t = kernel_find(id);

	for (unsigned int m = 0; m < wish->n; m++)
		if (!kernel_find(wish->members[m]))
			return -EINVAL;
	if (t && msg == ZFDB_DEV_MSG_CREATE)
		return -EEXIST;
	if (!t && msg == ZFDB_DEV_MSG_PUT)
		return -ENOENT;
	if (t && (t->is.what != wish->what || (t->is.what == ZNH_GROUP && refuses_changes)))
		return -EINVAL;
	if (!t)
		t = kernel_find(0);
	assert(t);
	*t = (struct thing){ .id = id, .is = *wish };
	return 0;
}

static struct znh_answer kernel_says(uint32_t id, const struct znh_operation *op,
				     enum zfdb_dev_msg msg)
{
	struct znh_answer answer = { .kind = ZFDB_DEV_ANSWER_ROW };
	const struct thing *t = kernel_find(id);

	if (msg == ZFDB_DEV_MSG_LOOK && t) {
		answer.found.what = t->is.what;
		answer.found.gateway = t->is.gateway;
		answer.found.members.n = t->is.n;
		memcpy(answer.found.members.ids, t->is.members, t->is.n * sizeof(uint32_t));
		return answer;
	}
	if (msg == ZFDB_DEV_MSG_LOOK)
		answer.err = ENOENT;
	else if (msg == ZFDB_DEV_MSG_DELETE)
		answer.err = -kernel_delete(id);
	else
		answer.err = -kernel_put(id, &op->put, msg);
	answer.kind = answer.err ? ZFDB_DEV_ANSWER_ERROR : ZFDB_DEV_ANSWER_TAKEN;
	return answer;
}

/* zebra sends what is due, and the kernel does not answer yet */
static void zebra_sends(void)
{
	zfdb_rows_take();
}

static void kernel_runs(void)
{
	struct zebra_dplane_ctx *now[array_size(requests)];
	unsigned int n;

	for (zebra_sends(); n_requests; zebra_sends()) {
		n = n_requests;
		memcpy(now, requests, sizeof(now));
		n_requests = 0;
		for (unsigned int i = 0; i < n; i++) {
			struct dplane_nh_fdb_set *set = dplane_ctx_get_nh_fdb_set(now[i]);
			enum zfdb_dev_msg msg = znh_next(&set->op, NULL);
			struct znh_answer answer;

			while (msg != ZFDB_DEV_MSG_END) {
				answer = kernel_says(set->number, &set->op, msg);
				msg = znh_next(&set->op, &answer);
			}
		}
		for (unsigned int i = 0; i < n; i++) {
			zevpn_req_route(now[i]);
			dplane_ctx_fini(&now[i]);
		}
	}
}

/* zebra's requests to the dataplane, in place of its own functions (-Wl,--wrap) */
void __wrap_dplane_tagged_enqueue(struct zebra_dplane_ctx **ctx)
{
	assert(dplane_ctx_get_op(*ctx) == DPLANE_OP_NH_FDB_SET);
	assert(n_requests < array_size(requests));
	requests[n_requests++] = *ctx;
	*ctx = NULL;
}

enum zebra_dplane_result __wrap_dplane_nexthop_delete(struct nhg_hash_entry *nhe)
{
	/* the dataplane holds back the end of an FDB next hop or group, not that of a route's */
	passes_read |= zebra_evpn_mh_is_fdb_nh(nhe->id);
	return ZEBRA_DPLANE_REQUEST_QUEUED;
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

	for (unsigned int i = n_requests; i--;) {
		const struct dplane_nh_fdb_set *set = dplane_ctx_get_nh_fdb_set(requests[i]);

		if (set->op.wish.what == ZNH_HOP && ipaddr_is_same(&set->op.wish.gateway, &vtep))
			return set->number;
	}
	for (unsigned int i = 0; i < array_size(kernel); i++)
		if (kernel[i].id && kernel[i].is.what == ZNH_HOP &&
		    ipaddr_is_same(&kernel[i].is.gateway, &vtep))
			return kernel[i].id;
	return 0;
}

/* The addresses the kernel sends a segment's frames to. */
static void peers_text(uint8_t segment, char *buf, size_t size)
{
	uint32_t id = group_of(segment);
	const struct thing *group = id ? kernel_find(id) : NULL;

	snprintfrr(buf, size, "es%u", segment);
	for (unsigned int m = 0; group && m < group->is.n; m++)
		snprintfrr(buf + strlen(buf), size - strlen(buf), " %pIA",
			   &kernel_find(group->is.members[m])->is.gateway);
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
	else
		zebra_sends();
	peer_comes(2, 3);
	zebra_sends();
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

/* Nobody says that the kernel would take it now: the timer brings the next try */
static void refused_group_is_tried_again(void)
{
	char got[128];
	struct event event;

	peer_comes(1, 2);
	kernel_runs();
	refuses_changes = true;
	peer_comes(1, 3);
	kernel_runs();
	peers_text(1, got, sizeof(got));
	check("a group's change is refused, a peer has come", got, "es1 192.0.2.2");
	refuses_changes = false;
	/* what has no timer would be waited for */
	alarm(30);
	for (int i = 0; i < 100 && strcmp(got, "es1 192.0.2.2 192.0.2.3"); i++) {
		if (event_fetch(zrouter.master, &event))
			event_call(&event);
		kernel_runs();
		peers_text(1, got, sizeof(got));
	}
	check("the kernel takes it later", got, "es1 192.0.2.2 192.0.2.3");
}

/* Of what a next hop's end does, zebra hears the one message: that it is gone */
static void group_is_not_heard(void)
{
	struct dplane_nh_fdb_told told = { .of_zebra = true, .deleted = true };
	struct zebra_dplane_ctx *ctx;
	char got[128];

	peer_comes(1, 2);
	peer_comes(1, 3);
	kernel_runs();
	told.number = next_hop_of(3);
	assert(!kernel_delete(told.number));
	ctx = dplane_nh_fdb_told_ctx(&told);
	zebra_evpn_nh_told(ctx);
	dplane_ctx_fini(&ctx);
	kernel_runs();
	peers_text(1, got, sizeof(got));
	check("a next hop is deleted, that its group has lost it is not heard", got,
	      "es1 192.0.2.2 192.0.2.3");
}

static void numbers_come_back(void)
{
	uint32_t highest = 0;

	for (unsigned int i = 0; i < 1000; i++) {
		peer_comes(1, 2);
		kernel_runs();
		highest = MAX(highest, group_of(1) & (EVPN_NH_ID_MAX - 1));
		highest = MAX(highest, next_hop_of(2) & (EVPN_NH_ID_MAX - 1));
		peer_goes(1, 2);
		kernel_runs();
	}
	check("a segment comes and goes, its numbers are used again",
	      highest <= 4 ? "used again" : "they grow", "used again");
}

/* Another program has the number, or lets go of it. */
static void others_have(uint32_t number, bool has)
{
	const struct dplane_nh_fdb_told told = { .number = number, .read = has, .deleted = !has };
	struct zebra_dplane_ctx *ctx = dplane_nh_fdb_told_ctx(&told);

	zebra_evpn_nh_told(ctx);
	dplane_ctx_fini(&ctx);
}

/* All numbers but those that zebra has. */
static void others_have_all(bool has)
{
	for (uint32_t i = 1; i < EVPN_NH_ID_MAX; i++) {
		if (!kernel_find(EVPN_NH_ID_TYPE_BIT | i))
			others_have(EVPN_NH_ID_TYPE_BIT | i, has);
		if (!kernel_find(EVPN_NHG_ID_TYPE_BIT | i))
			others_have(EVPN_NHG_ID_TYPE_BIT | i, has);
	}
}

static const char *number_text(uint32_t number)
{
	const uint32_t index = number & ~(EVPN_NH_ID_TYPE_BIT | EVPN_NHG_ID_TYPE_BIT);

	return !number ? "none" : index < EVPN_NH_ID_MAX ? "one" : "one out of the range";
}

/*
 * No number is left. A peer of a single-active segment gets none, then the peer
 * that has one leaves, and the way of a MAC has nobody to go to.
 */
static void numbers_run_out(void)
{
	static struct zebra_evpn zevpn;
	struct zebra_mac mac = { .zevpn = &zevpn,
				 .own.remote = ZEVPN_MAC_REMOTE_SAID,
				 .reporter = vtep_of(2) };
	struct ipaddr first = vtep_of(2), second = vtep_of(3);
	esi_t esi = esi_of(1);
	char got[128];

	zebra_evpn_remote_es_add(&esi, &first,
				 ZAPI_ES_VTEP_FLAG_NEXT_HOP | ZAPI_ES_VTEP_FLAG_SINGLE_ACTIVE, 1);
	mac.es = zebra_evpn_es_find(&esi);
	zebra_evpn_mac_es_fwd_set(&mac);
	kernel_runs();
	assert(mac.es_fwd && mac.es_fwd->nhg_id);

	others_have_all(true);
	zebra_evpn_remote_es_add(&esi, &second,
				 ZAPI_ES_VTEP_FLAG_NEXT_HOP | ZAPI_ES_VTEP_FLAG_SINGLE_ACTIVE, 1);
	peer_comes(2, 3);
	kernel_runs();
	snprintfrr(got, sizeof(got), "next hop: %s, group: %s", number_text(next_hop_of(3)),
		   number_text(group_of(2)));
	check("no number is left, a peer and a segment come", got, "next hop: none, group: none");
	peer_goes(1, 2);
	kernel_runs();
	check("no number is left, the peer that has one leaves",
	      zebra_evpn_mac_es_group(&mac) ? "the way has a group" : "flooded", "flooded");

	others_have_all(false);
	zebra_evpn_remote_es_add(&esi, &second,
				 ZAPI_ES_VTEP_FLAG_NEXT_HOP | ZAPI_ES_VTEP_FLAG_SINGLE_ACTIVE, 1);
	kernel_runs();
	snprintfrr(got, sizeof(got), "next hop: %s, group: %s", number_text(next_hop_of(3)),
		   number_text(zebra_evpn_mac_es_group(&mac)));
	check("numbers are free again, the peer is told again", got, "next hop: one, group: one");
}

/* What the show of the segment and that of the MAC say of the node the frames go to. */
static void way_text(struct zebra_mac *mac, char *buf, size_t size)
{
	static const char *const from[] = { ", now ", "Forwarding VTEP: " };
	struct vty *vty = vty_new();
	const char *at;
	char *out;

	vty->type = VTY_TERM;
	zebra_evpn_es_show_esi(vty, false, &mac->es->esi);
	zebra_evpn_print_mac(mac, vty, NULL);
	out = buffer_getstr(vty->obuf);
	vty_close(vty);
	buf[0] = '\0';
	for (unsigned int i = 0; i < array_size(from); i++) {
		at = strstr(out, from[i]);
		if (!at)
			continue;
		at += strlen(from[i]);
		snprintfrr(buf + strlen(buf), size - strlen(buf), "%s%.*s", buf[0] ? " | " : "",
			   (int)strcspn(at, i ? "\r\n" : ",\r\n"), at);
	}
	XFREE(MTYPE_TMP, out);
}

/*
 * The MAC's reporter becomes a next hop of the segment after another node, and
 * the group of the way changes over once the kernel has its next hop.
 */
static void way_changes_over(void)
{
	static struct zevpn_binding binding;
	static struct zebra_evpn zevpn = { .binding = &binding };
	struct zebra_mac mac = { .zevpn = &zevpn,
				 .own.remote = ZEVPN_MAC_REMOTE_SAID,
				 .neigh_list = list_new(),
				 .reporter = vtep_of(2) };
	const uint16_t flags = ZAPI_ES_VTEP_FLAG_NEXT_HOP | ZAPI_ES_VTEP_FLAG_SINGLE_ACTIVE;
	struct ipaddr preferred = vtep_of(2), other = vtep_of(3);
	esi_t esi = esi_of(1);
	struct event event;
	char got[256];

	zebra_evpn_remote_es_add(&esi, &other, flags, 1);
	mac.es = zebra_evpn_es_find(&esi);
	zebra_evpn_mac_es_fwd_set(&mac);
	way_text(&mac, got, sizeof(got));
	check("the kernel has no group of the way yet", got,
	      "192.0.2.3 (wanted) | 192.0.2.3 (only other node, wanted)");
	kernel_runs();
	way_text(&mac, got, sizeof(got));
	check("the kernel has the group of the way", got,
	      "192.0.2.3 | 192.0.2.3 (only other node)");

	refuses_changes = true;
	zebra_evpn_remote_es_add(&esi, &preferred, flags, 1);
	way_text(&mac, got, sizeof(got));
	check("the way has another node, its group is not told yet", got,
	      "192.0.2.2 (wanted) | 192.0.2.2 (reports it, wanted)");
	zebra_sends();
	way_text(&mac, got, sizeof(got));
	check("the way has another node, the kernel is asked", got,
	      "192.0.2.2 (wanted) | 192.0.2.2 (reports it, wanted)");
	kernel_runs();
	way_text(&mac, got, sizeof(got));
	check("the way has another node, the kernel refuses it", got,
	      "192.0.2.2 (wanted) | 192.0.2.2 (reports it, wanted)");
	refuses_changes = false;
	/* the timer brings the next try */
	alarm(30);
	for (int i = 0; i < 100 && strstr(got, "wanted"); i++) {
		if (event_fetch(zrouter.master, &event))
			event_call(&event);
		kernel_runs();
		way_text(&mac, got, sizeof(got));
	}
	check("the way has another node, the kernel has it", got,
	      "192.0.2.2 | 192.0.2.2 (reports it)");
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
	struct dplane_nh_fdb_told nh = {
		.number = EVPN_NH_ID_TYPE_BIT | 2,
		.read = true,
		.of_zebra = true,
		.found = { .what = ZNH_HOP, .gateway = vtep_of(9) },
	};
	struct dplane_nh_fdb_told group = {
		.number = EVPN_NHG_ID_TYPE_BIT | 1,
		.read = true,
		.of_zebra = true,
		.found = { .what = ZNH_GROUP, .members = { .n = 1, .ids = { nh.number } } },
	};
	const struct znh_wish was_nh = { .what = ZNH_HOP, .gateway = nh.found.gateway };
	const struct znh_wish was_group = {
		.what = ZNH_GROUP,
		.n = 1,
		.members = { nh.number },
	};
	struct zebra_dplane_ctx *ctx;

	assert(!kernel_put(nh.number, &was_nh, ZFDB_DEV_MSG_CREATE));
	assert(!kernel_put(group.number, &was_group, ZFDB_DEV_MSG_CREATE));
	/* the group first: a read has no order */
	ctx = dplane_nh_fdb_told_ctx(&group);
	zebra_evpn_nh_told(ctx);
	dplane_ctx_fini(&ctx);
	ctx = dplane_nh_fdb_told_ctx(&nh);
	zebra_evpn_nh_told(ctx);
	dplane_ctx_fini(&ctx);
}

static void sweep(void)
{
	zebra_router_sweep_nhgs();
	zebra_evpn_nh_sweep();
	kernel_runs();
	assert(!kernel_find(EVPN_NHG_ID_TYPE_BIT | 1) && !kernel_find(EVPN_NH_ID_TYPE_BIT | 2));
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

/* The kernel tells of a next hop of another program, to VTEP 9 */
static void others_told(uint32_t number, bool read, bool deleted)
{
	const struct dplane_nh_fdb_told told = {
		.number = number,
		.read = read,
		.deleted = deleted,
		.found.what = deleted ? ZNH_NONE : ZNH_HOP,
		.found.gateway = vtep_of(9),
	};
	const struct znh_wish is = { .what = ZNH_HOP, .gateway = vtep_of(9) };
	struct zebra_dplane_ctx *ctx = dplane_nh_fdb_told_ctx(&told);

	if (deleted)
		assert(!kernel_delete(number));
	else
		assert(!kernel_put(number, &is, ZFDB_DEV_MSG_CREATE));
	zebra_evpn_nh_told(ctx);
	dplane_ctx_fini(&ctx);
}

/* The segment 1 and its one peer after what was told of number */
static void others_stay(const char *name, uint32_t number)
{
	const struct ipaddr vtep = vtep_of(9);
	const struct thing *t;
	char got[128];

	peer_comes(1, 2);
	kernel_runs();
	peers_text(1, got, sizeof(got));
	t = kernel_find(number);
	if (t && ipaddr_is_same(&t->is.gateway, &vtep))
		strlcat(got, ", the other one stays", sizeof(got));
	check(name, got, "es1 192.0.2.2, the other one stays");
}

/* An old group and another program's next hop have their low bits in common */
static void others_and_old(void)
{
	start_reads();
	others_told(EVPN_NH_ID_TYPE_BIT | 1, true, false);
	sweep();
	others_stay("an old group ends, another program has the next hop of its low bits",
		    EVPN_NH_ID_TYPE_BIT | 1);
}

static void others_come_later(void)
{
	others_told(EVPN_NH_ID_TYPE_BIT | 1, false, false);
	others_told(EVPN_NH_ID_TYPE_BIT | 2, false, false);
	others_stay("another program makes a next hop while zebra runs", EVPN_NH_ID_TYPE_BIT | 1);
}

static void others_go(void)
{
	char got[128];

	others_told(EVPN_NH_ID_TYPE_BIT | 1, true, false);
	others_told(EVPN_NH_ID_TYPE_BIT | 1, false, true);
	peer_comes(1, 2);
	kernel_runs();
	snprintfrr(got, sizeof(got), "0x%x", next_hop_of(2));
	check("another program deletes its next hop, and the number is free", got, "0x10000001");
}

/* What another program has at a number of zebra's range is no old thing of zebra */
static void sweep_leaves_others(void)
{
	const struct dplane_nh_fdb_told told = {
		.number = EVPN_NH_ID_TYPE_BIT | 9,
		.read = true,
		.found.what = ZNH_HOP,
		.found.gateway = vtep_of(9),
	};
	const struct znh_wish is = { .what = ZNH_HOP, .gateway = vtep_of(9) };
	struct zebra_dplane_ctx *ctx = dplane_nh_fdb_told_ctx(&told);

	assert(!kernel_put(told.number, &is, ZFDB_DEV_MSG_CREATE));
	zebra_evpn_nh_told(ctx);
	dplane_ctx_fini(&ctx);
	sweep();
	kernel_runs();
	check("another program's next hop at the sweep",
	      kernel_find(told.number) ? "it stays" : "it is deleted", "it stays");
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
	pid = fork_alone();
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
	in_child("the next try", refused_group_is_tried_again);
	in_child("a lost message", group_is_not_heard);
	in_child("numbers", numbers_come_back);
	in_child("no number", numbers_run_out);
	in_child("a way", way_changes_over);
	in_child("read, configured, swept, a peer", read_first_sweep_first);
	in_child("read, configured, a peer, swept", read_first_sweep_late);
	in_child("configured, read, swept, a peer", configured_first_sweep_first);
	in_child("configured, read, a peer, swept", configured_first_sweep_late);
	in_child("the other segment first", other_segment_first);
	in_child("the sweep", sweep_waits);
	in_child("the sweep and another program", sweep_leaves_others);
	in_child("another program and an old group", others_and_old);
	in_child("another program comes", others_come_later);
	in_child("another program goes", others_go);

	/* the dataplane's provider and the requests it queued stay: no thread runs it */
	_exit(failed);
}
