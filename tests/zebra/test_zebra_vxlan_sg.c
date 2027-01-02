// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Who is told the multicast groups of the VXLAN devices: every session that
 * asked for them, and nobody else. The production code of zebra runs on
 * session objects that no socket backs, through zserv_close_client() at their
 * end. Two sessions that ask and one of the same protocol that does not come
 * and go in every order, beside the groups and the VRF EVPN runs in: three
 * daemons of one protocol are more than a router has.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <linux/rtnetlink.h>

#include "lib/frrevent.h"
#include "lib/privs.h"
#include "lib/stream.h"

#include "zebra/rib.h"
#include "zebra/zebra_evpn.h"
#include "zebra/zebra_evpn_domain.h"
#include "zebra/zebra_mpls.h"
#include "zebra/zebra_nhg.h"
#include "zebra/zebra_pbr.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_tc.h"
#include "zebra/zebra_vrf.h"
#include "zebra/zebra_vxlan.h"
#include "zebra/zebra_vxlan_private.h"
#include "zebra/zserv.h"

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

/* ---- the events ---- */

enum ev {
	/* an instance with this source and group comes or goes */
	JOIN_S1_G1,
	LEAVE_S1_G1,
	JOIN_S2_G1,
	LEAVE_S2_G1,
	JOIN_S1_G2,
	LEAVE_S1_G2,
	/* the session asks, it connects before if it is not there */
	ASK_A,
	END_A,
	ASK_B,
	END_B,
	/* a session that never asks */
	CONNECT_C,
	END_C,
	/* EVPN runs in the next one of: no VRF, the default one, another one */
	EVPN_MOVES,
	EV_MAX,
	EV_NONE = EV_MAX,
};

static const char *const ev_names[EV_MAX] = {
	[JOIN_S1_G1] = "+S1,G1",     [LEAVE_S1_G1] = "-S1,G1", [JOIN_S2_G1] = "+S2,G1",
	[LEAVE_S2_G1] = "-S2,G1",    [JOIN_S1_G2] = "+S1,G2",  [LEAVE_S1_G2] = "-S1,G2",
	[ASK_A] = "A asks",	     [END_A] = "A ends",       [ASK_B] = "B asks",
	[END_B] = "B ends",	     [CONNECT_C] = "C comes",  [END_C] = "C ends",
	[EVPN_MOVES] = "EVPN moves",
};

/* ---- what zebra is to tell ---- */

/* source 0 is the (*,G) */
#define SOURCES 3
#define GROUPS	2

enum { A, B, C, SESSIONS };

static struct zserv *sessions[SESSIONS];
static bool asked[SESSIONS];
static unsigned int refs[SOURCES][GROUPS];
static unsigned int evpn_vrf;

/* what each session was told in the event at hand */
struct told {
	unsigned int add[SOURCES][GROUPS];
	unsigned int del[SOURCES][GROUPS];
	/* an (S,G) came in front of its (*,G) */
	bool early;
};

static struct told told[SESSIONS];
static unsigned int strays;

/* the rules, each fails for the first sequence that breaks it */
enum rule {
	R_ASK,
	R_CHANGE,
	R_ORDER,
	R_SILENT,
	R_QUIET,
	R_MESSAGE,
	R_MAX,
};

static const char *const rule_names[R_MAX] = {
	[R_ASK] = "a session that asks is told every group there is, and no other session is",
	[R_CHANGE] = "a group that comes or goes is told once to each session that asked",
	[R_ORDER] = "a group that comes is told as (*,G) before its (S,G)",
	[R_SILENT] = "a session that did not ask is told nothing",
	[R_QUIET] = "a session that connects or ends and a move of EVPN tell nobody anything",
	[R_MESSAGE] = "each message is an IPv4 source and group of the default VRF",
};

static unsigned int broken;

static void expect(enum rule rule, bool ok)
{
	if (!ok)
		broken |= 1U << rule;
}

static struct in_addr source_of(unsigned int src)
{
	return (struct in_addr){ .s_addr = src ? htonl(0x0a000000 + src) : INADDR_ANY };
}

static struct in_addr group_of(unsigned int grp)
{
	return (struct in_addr){ .s_addr = htonl(0xef010101 + grp) };
}

int __wrap_zserv_send_message(struct zserv *client, struct stream *msg);

int __wrap_zserv_send_message(struct zserv *client, struct stream *msg)
{
	unsigned int session, src, grp;
	struct in_addr source, group;
	uint16_t size, cmd;
	uint32_t vrf_id;

	size = stream_getw(msg);
	stream_forward_getp(msg, 2);
	vrf_id = stream_getl(msg);
	cmd = stream_getw(msg);
	if (cmd != ZEBRA_VXLAN_SG_ADD && cmd != ZEBRA_VXLAN_SG_DEL) {
		stream_free(msg);
		return 0;
	}

	expect(R_MESSAGE, size == stream_get_endp(msg) && STREAM_READABLE(msg) == 12 &&
				  vrf_id == VRF_DEFAULT && stream_getl(msg) == IPV4_MAX_BYTELEN);
	source.s_addr = stream_get_ipv4(msg);
	group.s_addr = stream_get_ipv4(msg);
	stream_free(msg);

	for (session = 0; session < SESSIONS; session++)
		if (sessions[session] == client)
			break;
	for (src = 0; src < SOURCES; src++)
		if (source_of(src).s_addr == source.s_addr)
			break;
	for (grp = 0; grp < GROUPS; grp++)
		if (group_of(grp).s_addr == group.s_addr)
			break;
	if (session == SESSIONS || src == SOURCES || grp == GROUPS) {
		strays++;
		return 0;
	}

	if (cmd == ZEBRA_VXLAN_SG_DEL) {
		told[session].del[src][grp]++;
		return 0;
	}
	told[session].add[src][grp]++;
	if (src && !told[session].add[0][grp] && refs[1][grp] + refs[2][grp] == 1)
		told[session].early = true;
	return 0;
}

/* ---- one event ---- */

/* the group is held: a source of it for the (*,G) */
static bool held(unsigned int src, unsigned int grp)
{
	return src ? refs[src][grp] : refs[1][grp] || refs[2][grp];
}

static void connect_session(unsigned int session)
{
	struct zserv *client;

	if (sessions[session])
		return;
	client = XCALLOC(MTYPE_TMP, sizeof(*client));
	client->proto = ZEBRA_ROUTE_PIM;
	/* a user holds it, so its close ends the session and leaves the object */
	client->busy_count = 1;
	TAILQ_INIT(&client->gr_info_queue);
	zserv_client_connected(client);
	sessions[session] = client;
	zserv_client_identified(client);
}

static void end_session(unsigned int session)
{
	struct zserv *client = sessions[session];

	if (!client)
		return;
	zserv_close_client(client);
	sessions[session] = NULL;
	asked[session] = false;
	XFREE(MTYPE_TMP, client);
}

static void ask(unsigned int session)
{
	struct zmsghdr hdr = { .command = ZEBRA_VXLAN_SG_REPLAY, .vrf_id = VRF_DEFAULT };

	connect_session(session);
	asked[session] = true;
	zebra_vxlan_sg_replay(sessions[session], &hdr, NULL, zebra_vrf_lookup_by_id(VRF_DEFAULT));
}

static void group_event(unsigned int src, unsigned int grp, bool join)
{
	struct ipaddr source = { .ipa_type = IPADDR_V4, .ipaddr_v4 = source_of(src) };

	if (join) {
		refs[src][grp]++;
		zebra_vxlan_sg_ref(&source, group_of(grp));
	} else if (refs[src][grp]) {
		refs[src][grp]--;
		zebra_vxlan_sg_deref(&source, group_of(grp));
	}
}

static void evpn_in(unsigned int number)
{
	struct zebra_vrf *zvrf = NULL;

	evpn_vrf = number % 3;
	if (evpn_vrf)
		zvrf = vrf_lookup_by_name(evpn_vrf == 1 ? VRF_DEFAULT_NAME : "UL")->info;
	zevpn_domain_select(zvrf);
}

/* What session was told is exactly this: the groups in add and in del, once each. */
static bool told_is(unsigned int session, bool add[SOURCES][GROUPS], bool del[SOURCES][GROUPS])
{
	for (unsigned int src = 0; src < SOURCES; src++)
		for (unsigned int grp = 0; grp < GROUPS; grp++)
			if (told[session].add[src][grp] != add[src][grp] ||
			    told[session].del[src][grp] != del[src][grp])
				return false;
	return true;
}

static void run(enum ev ev)
{
	bool add[SOURCES][GROUPS] = {}, del[SOURCES][GROUPS] = {}, none[SOURCES][GROUPS] = {};
	bool was[SOURCES][GROUPS];
	unsigned int asks = SESSIONS;
	bool group = ev <= LEAVE_S1_G2;
	bool now;

	memset(told, 0, sizeof(told));
	strays = 0;
	for (unsigned int src = 0; src < SOURCES; src++)
		for (unsigned int grp = 0; grp < GROUPS; grp++)
			was[src][grp] = held(src, grp);

	switch (ev) {
	case JOIN_S1_G1:
	case LEAVE_S1_G1:
		group_event(1, 0, ev == JOIN_S1_G1);
		break;
	case JOIN_S2_G1:
	case LEAVE_S2_G1:
		group_event(2, 0, ev == JOIN_S2_G1);
		break;
	case JOIN_S1_G2:
	case LEAVE_S1_G2:
		group_event(1, 1, ev == JOIN_S1_G2);
		break;
	case ASK_A:
	case ASK_B:
		asks = ev == ASK_A ? A : B;
		ask(asks);
		break;
	case END_A:
	case END_B:
		end_session(ev == END_A ? A : B);
		break;
	case CONNECT_C:
		connect_session(C);
		break;
	case END_C:
		end_session(C);
		break;
	case EVPN_MOVES:
		evpn_in(evpn_vrf + 1);
		break;
	case EV_MAX:
		break;
	}

	for (unsigned int src = 0; src < SOURCES; src++) {
		for (unsigned int grp = 0; grp < GROUPS; grp++) {
			now = held(src, grp);
			add[src][grp] = asks < SESSIONS ? now : now && !was[src][grp];
			del[src][grp] = was[src][grp] && !now;
		}
	}

	for (unsigned int session = 0; session < SESSIONS; session++) {
		if (!asked[session])
			expect(R_SILENT, told_is(session, none, none));
		else if (group)
			expect(R_CHANGE, told_is(session, add, del));
		else if (asks < SESSIONS)
			expect(R_ASK, session == asks ? told_is(session, add, none)
						      : told_is(session, none, none));
		else
			expect(R_QUIET, told_is(session, none, none));
		if (group)
			expect(R_ORDER, !told[session].early);
	}
	expect(group ? R_CHANGE : asks < SESSIONS ? R_ASK : R_QUIET, !strays);
}

/* nothing held, no session, EVPN in no VRF */
static void from_the_start(void)
{
	for (unsigned int session = 0; session < SESSIONS; session++)
		end_session(session);
	for (unsigned int src = 1; src < SOURCES; src++)
		for (unsigned int grp = 0; grp < GROUPS; grp++)
			while (refs[src][grp])
				group_event(src, grp, false);
	evpn_in(0);
	broken = 0;
}

/* ---- the cases ---- */

static int failed;

static void print_sequence(const enum ev *evs, unsigned int count)
{
	for (unsigned int i = 0; i < count && evs[i] != EV_NONE; i++)
		printf("%s%s", i ? ", " : "  ", ev_names[evs[i]]);
	printf("\n");
}

static void sequence(const char *name, const enum ev *evs, unsigned int count)
{
	from_the_start();
	for (unsigned int i = 0; i < count; i++)
		run(evs[i]);
	printf("%s: %s\n", name, broken ? "failed" : "OK");
	if (!broken)
		return;
	failed = 1;
	print_sequence(evs, count);
	for (unsigned int rule = 0; rule < R_MAX; rule++)
		if (broken & (1U << rule))
			printf("  not so: %s\n", rule_names[rule]);
}

#define SEQUENCE(name, ...)                                                                       \
	do {                                                                                      \
		static const enum ev evs[] = { __VA_ARGS__ };                                     \
                                                                                                  \
		sequence(name, evs, array_size(evs));                                             \
	} while (0)

static void named_sequences(void)
{
	SEQUENCE("two sessions ask, EVPN runs in the default VRF", EVPN_MOVES, JOIN_S1_G1,
		 JOIN_S1_G2, ASK_A, ASK_B);
	SEQUENCE("two sessions ask, EVPN runs in another VRF", EVPN_MOVES, EVPN_MOVES, JOIN_S1_G1,
		 JOIN_S1_G2, ASK_A, ASK_B);
	SEQUENCE("a session asks before EVPN runs", ASK_A, EVPN_MOVES, JOIN_S1_G1, EVPN_MOVES,
		 JOIN_S1_G2);
	SEQUENCE("two sessions ask before EVPN runs", ASK_A, ASK_B, EVPN_MOVES, JOIN_S1_G1);
	SEQUENCE("a group comes and goes beside a newer session that did not ask", EVPN_MOVES,
		 ASK_A, CONNECT_C, JOIN_S1_G1, LEAVE_S1_G1);
	SEQUENCE("a session that did not ask ends, then a group comes", EVPN_MOVES, CONNECT_C,
		 ASK_A, END_C, JOIN_S1_G1);
	SEQUENCE("the older of two that asked ends, then a group comes", EVPN_MOVES, ASK_A, ASK_B,
		 END_A, JOIN_S1_G1);
	SEQUENCE("the newer of two that asked ends, then a group comes", EVPN_MOVES, ASK_A, ASK_B,
		 END_B, JOIN_S1_G1);
	SEQUENCE("two instances share a source and a group", EVPN_MOVES, ASK_A, ASK_B, JOIN_S1_G1,
		 JOIN_S1_G1, LEAVE_S1_G1, LEAVE_S1_G1);
	SEQUENCE("two sources share a group", EVPN_MOVES, ASK_A, ASK_B, JOIN_S1_G1, JOIN_S2_G1,
		 LEAVE_S1_G1, LEAVE_S2_G1);
	SEQUENCE("the only source of a group is replaced", EVPN_MOVES, ASK_A, ASK_B, JOIN_S1_G1,
		 LEAVE_S1_G1, JOIN_S2_G1);
}

/* every sequence of this many events, all rules after each event */
#define DEPTH 5

static void every_sequence(void)
{
	enum ev evs[DEPTH] = {}, first[R_MAX][DEPTH];
	unsigned int length[R_MAX] = {};
	unsigned int at, seen;

	do {
		from_the_start();
		for (at = 0; at < DEPTH; at++) {
			seen = broken;
			run(evs[at]);
			for (unsigned int rule = 0; rule < R_MAX; rule++) {
				if (!((broken & ~seen) & (1U << rule)) ||
				    (length[rule] && length[rule] <= at + 1))
					continue;
				length[rule] = at + 1;
				memcpy(first[rule], evs, sizeof(evs));
			}
		}
		/* the next one, the last event counts fastest */
		for (at = DEPTH; at > 0; at--) {
			if (++evs[at - 1] < EV_MAX)
				break;
			evs[at - 1] = 0;
		}
	} while (at);

	for (unsigned int rule = 0; rule < R_MAX; rule++) {
		printf("%s: %s\n", rule_names[rule], length[rule] ? "failed" : "OK");
		if (!length[rule])
			continue;
		failed = 1;
		print_sequence(first[rule], length[rule]);
	}
}

static struct zebra_vrf zvrf_default, zvrf_underlay;

static void vrf_init_as(struct zebra_vrf *zvrf, vrf_id_t vrf_id, const char *name)
{
	struct vrf *vrf = vrf_get(vrf_id, name);

	zvrf->vrf = vrf;
	vrf->info = zvrf;
	zvrf->label[AFI_IP] = zvrf->label[AFI_IP6] = MPLS_LABEL_NONE;
	zebra_mpls_init_tables(zvrf);
	zebra_vxlan_init_tables(zvrf);
}

int main(int argc, char **argv)
{
	zrouter.master = event_master_create("test");
	/* zebra has no next-hop group */
	zrouter.nhgs_id = hash_create(zebra_nhg_id_key, zebra_nhg_hash_id_equal, "test");
	zserv_client_list_init(&zrouter.client_list);
	zserv_stale_client_list_init(&zrouter.stale_client_list);
	zebra_rib_init();
	zebra_pbr_init();
	zebra_tc_init();
	vrf_init_as(&zvrf_default, VRF_DEFAULT, VRF_DEFAULT_NAME);
	vrf_init_as(&zvrf_underlay, 7, "UL");
	zevpn_domain_declared_set(true, VRF_DEFAULT_NAME);

	named_sequences();
	every_sequence();
	from_the_start();

	printf("end.\n");
	return failed;
}
