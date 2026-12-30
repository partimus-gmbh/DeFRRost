// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The neighbor row of an address on an SVI (zebra/zebra_evpn_neigh_row.c).
 *
 * Rows: every protocol, mark and state, against a list of whose they are.
 *
 * Tables: every value of what the two instances of an SVI know, against a
 * list of what is wanted. The first line that fits applies.
 *
 * News: every message, against a list too.
 *
 * Operation: a model kernel with one address. Every row that can be found,
 * every wish, and each message answered, refused, or lost before or behind its
 * write. The same with a change by the kernel or by another program in front
 * of one of the messages. The messages of each line of the operation's table
 * are written down as well.
 *
 * Object: the main thread's side, the queue to the kernel, the model kernel
 * and its messages together, driven through every order of the events up to a
 * depth. States that were seen are not entered twice. From each state all is
 * then sent, answered and read, and the row has to be the one that is wanted
 * last.
 *
 * Faults: each is one wrong decision, put around the functions. It has to
 * break the check that is named for it.
 *
 * What a row has to be comes from the lists of this file, never from the
 * functions that are tested.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <errno.h>
#include <linux/neighbour.h>
#include <linux/rtnetlink.h>

#include "lib/jhash.h"
#include "lib/memory.h"
#include "lib/printfrr.h"

#include "zebra/zebra_evpn_neigh_row.h"
#include "zebra/zebra_evpn_pace.h"

DEFINE_MGROUP(ZEBRA, "zebra");
DEFINE_MTYPE_STATIC(ZEBRA, TEST_STATES, "states of a walk");

static int failed;
/* a fault is looked for: a check that fails is what is wanted */
static bool quiet;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* ---- faults ---- */

enum fault {
	FAULT_NONE,
	FAULT_ONE_INSTANCE_ASKED,
	FAULT_HOST_BEFORE_NEXT_HOP,
	FAULT_NEXT_HOP_WITHOUT_MAC,
	FAULT_WISH_AT_THE_KICK,
	FAULT_EXISTS_IS_DONE,
	FAULT_BELL_ENDS_THE_PAUSE,
	FAULT_ALWAYS_REACHABLE,
	FAULT_MARK_STAYS,
	FAULT_NOT_ASKED,
	FAULT_HOSTS_ROW_IS_DELETED,
	FAULT_QUESTION_IS_TAKEN,
	FAULT_STATE_COMPARED,
	FAULT_DELETE_WITHOUT_LOOK,
	FAULT_ANY_PROTOCOL,
	FAULT_PROBE_TAKES_REMOTE,
	FAULT_PROBE_BRINGS_OLD_MAC,
	FAULT_UNKNOWN_ROW_BRINGS_MAC,
	FAULT_STEP_BRINGS_OLD_MAC,
	FAULT_ANSWER_HIDES_WHAT_WAS_TOLD,
	FAULT_HOST_IS_NOT_HEARD,
	FAULT_ANY_NODES_HOST,
	FAULT_CLAIM_IS_AN_ANSWER,
	FAULT_REFUSED_UNMARK_DELETES,
	FAULT_REFUSED_PUT_DELETES_HOST,
	FAULT_REFUSAL_AT_THE_KICK,
	FAULT_LEFTOVER_GOES_AT_ONCE,
	FAULT_ASLEEP_FOR_GOOD,
	FAULT_SENT_AND_SLEEPS,
	FAULT_STALE_IS_A_HOST,
	FAULT_LOST_IS_DONE,
	FAULT_GIVEN_UP_NOT_NOTED,
	FAULT_GIVEN_UP_UNTIL_ANY_ANSWER,
	FAULT_MAC_HERE_IS_NO_NEWS,
	FAULT_ROW_STAYS_THE_ROUTES,
	FAULT_MAC_SEEN_IS_MAC_HERE,
	FAULT_QUESTION_IS_AN_ANSWER,
	FAULT_MISS_IS_THE_END,
	FAULT_ASKED_ONCE_ALONE,
	FAULT_END_BEFORE_THE_RESULT,
	FAULT_ANSWER_GROWS_OLD,
};

static enum fault fault;

/* ---- MACs ---- */

/* they are numbers in this file, 0 is none */
enum { NO_MAC, A, B, C, D };

static struct ethaddr mac_of(int mac)
{
	struct ethaddr ea = {};

	if (mac) {
		ea.octet[0] = 0x02;
		ea.octet[5] = mac;
	}
	return ea;
}

static int mac_number(const struct ethaddr *ea)
{
	return ea->octet[5];
}

/* ---- the kernel's row ---- */

#define OTHER_PROTOCOL 100

/* as the kernel keeps it */
struct krow {
	bool there;
	bool learned, synced, router;
	uint8_t protocol;
	uint8_t mac;
	uint16_t state;
};

static struct zneigh_row read_row(const struct krow *k)
{
	struct ethaddr ea = mac_of(k->mac);
	uint8_t protocol = k->protocol;
	struct zneigh_row row;

	if (!k->there)
		return (struct zneigh_row){};
	if (fault == FAULT_ANY_PROTOCOL && (k->learned || k->synced))
		protocol = RTPROT_ZEBRA;
	row = zneigh_row(protocol,
			 (k->learned ? NTF_EXT_LEARNED : 0) | (k->router ? NTF_ROUTER : 0),
			 k->synced ? NTF_E_MH_PEER_SYNC : 0, k->state, k->mac ? &ea : NULL);
	if (fault == FAULT_STALE_IS_A_HOST && row.whose == ZNEIGH_SYNC && row.state == NUD_STALE)
		row.whose = ZNEIGH_HOSTS;
	return row;
}

static bool krow_same(const struct krow *a, const struct krow *b)
{
	if (!a->there || !b->there)
		return a->there == b->there;
	return a->learned == b->learned && a->synced == b->synced && a->router == b->router &&
	       a->protocol == b->protocol && a->mac == b->mac && a->state == b->state;
}

static const uint16_t states[] = { NUD_NONE,   NUD_INCOMPLETE, NUD_REACHABLE,
				   NUD_STALE,  NUD_DELAY,      NUD_PROBE,
				   NUD_FAILED, NUD_NOARP,      NUD_PERMANENT };

/* The list of whose a row is, the state apart */
static const struct {
	uint8_t protocol;
	bool learned, synced;
	enum zneigh_whose whose;
} marks[] = {
	{ RTPROT_ZEBRA, false, false, ZNEIGH_HOSTS },
	{ RTPROT_ZEBRA, true, false, ZNEIGH_REMOTE },
	{ RTPROT_ZEBRA, false, true, ZNEIGH_SYNC },
	{ RTPROT_ZEBRA, true, true, ZNEIGH_REMOTE },
	{ RTPROT_UNSPEC, false, false, ZNEIGH_HOSTS },
	{ RTPROT_UNSPEC, true, false, ZNEIGH_HOSTS },
	{ RTPROT_UNSPEC, false, true, ZNEIGH_HOSTS },
	{ RTPROT_UNSPEC, true, true, ZNEIGH_HOSTS },
	{ OTHER_PROTOCOL, false, false, ZNEIGH_HOSTS },
	{ OTHER_PROTOCOL, true, false, ZNEIGH_HOSTS },
	{ OTHER_PROTOCOL, false, true, ZNEIGH_HOSTS },
	{ OTHER_PROTOCOL, true, true, ZNEIGH_HOSTS },
};

static bool state_has_mac(uint16_t state)
{
	return state != NUD_NONE && state != NUD_INCOMPLETE && state != NUD_FAILED;
}

static bool rows_right(void)
{
	for (unsigned int i = 0; i < array_size(marks); i++)
		for (unsigned int s = 0; s < array_size(states); s++) {
			struct krow k = { .there = true,
					  .learned = marks[i].learned,
					  .synced = marks[i].synced,
					  .router = s & 1,
					  .protocol = marks[i].protocol,
					  .mac = A,
					  .state = states[s] };
			bool has_mac = state_has_mac(states[s]);
			struct zneigh_row row = read_row(&k);

			if (row.whose != (has_mac ? marks[i].whose : ZNEIGH_NOBODYS) ||
			    row.state != states[s])
				return false;
			if (has_mac && (mac_number(&row.mac) != A || row.synced != k.synced ||
					row.router != k.router))
				return false;
			k.mac = NO_MAC;
			if (read_row(&k).whose != ZNEIGH_NOBODYS)
				return false;
		}
	return true;
}

/* ---- wishes by name ---- */

enum wish_name {
	W_NONE,
	/* the same, and a host with MAC A is refused */
	W_NONE_NOT_A,
	W_KERNEL,
	W_KERNEL_NOT_A,
	/* nobody knows whether the host is there */
	W_KERNEL_ASKED,
	/* a host here has the address with this MAC */
	W_KERNEL_OF_A,
	/* the same, and it has only claimed the address */
	W_KERNEL_CLAIMED,
	W_EMPTY,
	W_REMOTE_A,
	W_REMOTE_B,
	W_REMOTE_A_R,
	W_REMOTE_B_R,
	/* the same, and the kernel hears the host */
	W_REMOTE_A_HEARD,
	W_REMOTE_B_HEARD,
	W_REMOTE_A_HEARD_R,
	W_REMOTE_B_HEARD_R,
	W_SYNC_A,
	W_SYNC_B,
	W_SYNC_A_R,
	W_SYNC_B_R,
	/* the host is active here: the router flag of a row that is there stays */
	W_SYNC_A_ACTIVE,
	W_SYNC_B_ACTIVE,
	W_MAX
};

static bool wants_remote(enum wish_name name)
{
	return name >= W_REMOTE_A && name <= W_REMOTE_B_HEARD_R;
}

static bool wants_heard(enum wish_name name)
{
	return name >= W_REMOTE_A_HEARD && name <= W_REMOTE_B_HEARD_R;
}

static bool wants_sync(enum wish_name name)
{
	return name >= W_SYNC_A;
}

static int wish_mac(enum wish_name name)
{
	if (name < W_REMOTE_A)
		return name == W_KERNEL_OF_A || name == W_KERNEL_CLAIMED ? A : NO_MAC;
	return (name - W_REMOTE_A) % 2 ? B : A;
}

static bool wish_router(enum wish_name name)
{
	return name == W_REMOTE_A_R || name == W_REMOTE_B_R || name == W_REMOTE_A_HEARD_R ||
	       name == W_REMOTE_B_HEARD_R || name == W_SYNC_A_R || name == W_SYNC_B_R;
}

static struct zneigh_wish wish_of(enum wish_name name)
{
	struct zneigh_wish wish = {};

	if (name < W_REMOTE_A) {
		if (name == W_NONE_NOT_A || name == W_KERNEL_NOT_A)
			wish.refused = mac_of(A);
		wish.want = name == W_EMPTY    ? ZNEIGH_WANT_EMPTY
			    : name >= W_KERNEL ? ZNEIGH_WANT_KERNEL
					       : ZNEIGH_WANT_NONE;
		wish.ask = name == W_KERNEL_ASKED || name == W_KERNEL_CLAIMED;
		wish.mac = mac_of(wish_mac(name));
		return wish;
	}
	wish.want = wants_remote(name) ? ZNEIGH_WANT_REMOTE : ZNEIGH_WANT_SYNC;
	wish.mac = mac_of(wish_mac(name));
	wish.router = wish_router(name);
	wish.router_stays = name >= W_SYNC_A_ACTIVE;
	wish.heard = wants_heard(name);
	return wish;
}

static bool krow_zebras(const struct krow *k)
{
	return k->there && state_has_mac(k->state) && k->protocol == RTPROT_ZEBRA &&
	       (k->learned || k->synced);
}

/* The same whether there is somebody at the address or not */
static bool krow_marked(const struct krow *k)
{
	return k->there && k->protocol == RTPROT_ZEBRA && (k->learned || k->synced);
}

/* zebra's row of a host elsewhere, which the kernel keeps and in which it takes a new MAC */
static bool krow_kept_remote(const struct krow *k)
{
	return krow_zebras(k) && k->learned && k->synced;
}

static bool krow_hosts(const struct krow *k)
{
	return k->there && state_has_mac(k->state) && !krow_zebras(k);
}

/* The row, or that there is none, is what is wanted */
static bool row_right(const struct krow *k, enum wish_name name)
{
	if (wants_heard(name))
		return krow_kept_remote(k) && k->state != NUD_NOARP && k->state != NUD_PERMANENT &&
		       k->mac == wish_mac(name) && k->router == wish_router(name);
	if (wants_remote(name))
		return krow_zebras(k) && k->learned && !k->synced && k->state == NUD_NOARP &&
		       k->mac == wish_mac(name) && k->router == wish_router(name);
	if (wants_sync(name))
		return krow_zebras(k) && !k->learned && k->synced && k->state != NUD_NOARP &&
		       k->state != NUD_PERMANENT && k->mac == wish_mac(name) &&
		       (name >= W_SYNC_A_ACTIVE || k->router == wish_router(name));
	if (krow_marked(k))
		return false;
	if (name == W_EMPTY)
		return !k->there;
	if (name == W_NONE_NOT_A || name == W_KERNEL_NOT_A)
		return !krow_hosts(k) || k->mac != A;
	/* the kernel would not ask the host by itself, or has told of the answer before */
	if (name == W_KERNEL_CLAIMED)
		return !krow_hosts(k) || (k->state != NUD_STALE && k->state != NUD_REACHABLE);
	return true;
}

/* ---- what the tables have ---- */

static struct zneigh_wish wish_from(const struct zneigh_facts *facts)
{
	struct zneigh_facts seen = *facts;

	if (fault == FAULT_ONE_INSTANCE_ASKED && seen.has_l3)
		seen.has_l2 = false;
	if (fault == FAULT_HOST_BEFORE_NEXT_HOP && seen.has_l2 && seen.kind != ZNEIGH_KIND_NONE)
		seen.has_l3 = false;
	if (fault == FAULT_NEXT_HOP_WITHOUT_MAC && seen.has_l3 && seen.next_hop &&
	    is_zero_mac(&seen.next_hop_mac))
		return (struct zneigh_wish){ .want = ZNEIGH_WANT_REMOTE };
	return zneigh_wish(&seen);
}

/* Any value */
#define X (-1)

/* The list of wishes: the first line that fits applies */
static const struct wish_line {
	/* the address is a next hop of the L3 instance, with a MAC and in the VRF */
	int next_hop;
	int l2, gateway, kind, frozen, has_mac;
	/* a peer has it, or speaks for it */
	int peer;
	enum zneigh_want want;
	/* whose MAC and router flag the row has, or the MAC alone */
	bool of_next_hop, of_entry, mac_of_entry;
	/* a refused MAC counts */
	bool refusal;
	/* only if zebra ends, or if it knows the row in this service */
	bool at_stop, if_known;
	/* the kernel asks the host */
	bool ask;
	/* only if a port here has the MAC of the entry and can, or that the row had last */
	bool if_here;
	/* the MAC that the row had last */
	bool of_left;
} wish_lines[] = {
	{ 1, X, X, X, X, X, X, ZNEIGH_WANT_REMOTE, .of_next_hop = true },
	{ 0, 0, X, X, X, X, X, ZNEIGH_WANT_NONE, .at_stop = true },
	{ 0, 0, X, X, X, X, X, ZNEIGH_WANT_KERNEL, .ask = true },
	{ 0, 1, 1, X, X, X, X, ZNEIGH_WANT_EMPTY },
	{ 0, 1, 0, ZNEIGH_KIND_REMOTE, 0, 1, X, ZNEIGH_WANT_KERNEL, .refusal = true, .ask = true,
	  .if_here = true, .mac_of_entry = true },
	{ 0, 1, 0, ZNEIGH_KIND_REMOTE, 0, 1, X, ZNEIGH_WANT_REMOTE, .of_entry = true },
	{ 0, 1, 0, ZNEIGH_KIND_REMOTE, X, X, X, ZNEIGH_WANT_NONE, .refusal = true },
	{ 0, 1, 0, ZNEIGH_KIND_LOCAL, X, 1, 1, ZNEIGH_WANT_SYNC, .of_entry = true },
	{ 0, 1, 0, ZNEIGH_KIND_LOCAL, X, X, X, ZNEIGH_WANT_KERNEL, .refusal = true,
	  .mac_of_entry = true },
	{ 0, 1, 0, ZNEIGH_KIND_NONE, X, X, X, ZNEIGH_WANT_KERNEL, .refusal = true, .ask = true,
	  .if_here = true, .of_left = true },
	{ 0, 1, 0, ZNEIGH_KIND_NONE, X, X, X, ZNEIGH_WANT_NONE, .refusal = true, .if_known = true },
	{ 0, 1, 0, ZNEIGH_KIND_NONE, X, X, X, ZNEIGH_WANT_KERNEL, .refusal = true, .ask = true },
};

static bool fits(int line, int value)
{
	return line == X || line == value;
}

enum { L3_NONE, L3_NO_NEXT_HOP, L3_NO_MAC, L3_OTHER_VRF, L3_NEXT_HOP, L3_MAX };

/* One set of what the tables have for each number */
#define FACTS_L2 (2 * 2 * 2 * 2 * 2 * 2 * 2 * 2 * 3 << 8)

static struct zneigh_facts facts_of(unsigned int n, int l3)
{
	unsigned int bits = n & 0xff;

	return (struct zneigh_facts){
		.has_l3 = l3 != L3_NONE && l3 != L3_OTHER_VRF,
		.next_hop = l3 >= L3_NO_MAC,
		.next_hop_mac = mac_of(l3 == L3_NO_MAC || l3 < L3_NO_MAC ? NO_MAC : C),
		.kind = (n >> 8) % 3,
		.given_up = (n >> 8) / 3 & 1,
		.stopping = (n >> 8) / 3 & 2,
		.known = (n >> 8) / 3 & 4,
		.kernel_vouches = (n >> 8) / 3 & 8,
		.bound = (n >> 8) / 3 & 16,
		.claimed = (n >> 8) / 3 & 32,
		.here = (n >> 8) / 3 & 64,
		.peers_mac = (n >> 8) / 3 & 128,
		.left_mac = mac_of(bits & 1 ? B : D),
		.peer_active = bits & 2,
		.peer_proxy = bits & 4,
		.active = bits & 8,
		.router = !(bits & 1),
		.frozen = bits & 16,
		.mac = mac_of(bits & 32 ? A : NO_MAC),
		.gateway = bits & 64,
		.refused = bits & 128,
		.refused_mac = mac_of(B),
	};
}

static bool wish_line_right(const struct zneigh_facts *facts, int l3)
{
	/* one given up for a route has the address no more, and is not here again */
	bool goes = facts->refused ||
		    (facts->given_up && !facts->gateway && facts->kind == ZNEIGH_KIND_NONE &&
		     !(facts->here && mac_number(&facts->left_mac) == B));
	struct zneigh_wish got = wish_from(facts);
	const struct wish_line *line = wish_lines;
	/* a MAC that is a peer's static one can be seen here, and is not here */
	bool here = facts->here && !(facts->peers_mac && facts->kind == ZNEIGH_KIND_REMOTE);

	while (!(fits(line->next_hop, l3 == L3_NEXT_HOP) && fits(line->l2, facts->has_l2) &&
		 fits(line->gateway, facts->gateway) && fits(line->kind, facts->kind) &&
		 fits(line->frozen, facts->frozen) &&
		 fits(line->has_mac, mac_number(&facts->mac) != NO_MAC) &&
		 fits(line->peer, facts->peer_active || facts->peer_proxy) &&
		 (!line->at_stop || facts->stopping) && (!line->if_known || facts->known) &&
		 (!line->if_here || here)))
		line++;

	if (got.want != line->want ||
	    got.ask != (line->ask || (line->mac_of_entry && facts->claimed)) ||
	    mac_number(&got.refused) != (line->refusal && goes ? B : NO_MAC))
		return false;
	if (line->of_next_hop)
		return mac_number(&got.mac) == C && !got.router && !got.router_stays && !got.heard;
	if (got.heard != (line->want == ZNEIGH_WANT_REMOTE && line->of_entry &&
			  facts->kernel_vouches && !facts->bound))
		return false;
	if (line->of_entry)
		return mac_number(&got.mac) == A && got.router == facts->router &&
		       got.router_stays == (line->want == ZNEIGH_WANT_SYNC && facts->active);
	return mac_number(&got.mac) == (line->mac_of_entry ? mac_number(&facts->mac)
					: line->of_left	   ? mac_number(&facts->left_mac)
							   : NO_MAC) &&
	       !got.router && !got.router_stays;
}

static unsigned int walked_facts;

static bool wishes_right(void)
{
	walked_facts = 0;
	for (unsigned int n = 0; n < FACTS_L2; n++)
		for (int l2 = 0; l2 < 2; l2++)
			for (int l3 = 0; l3 < L3_MAX; l3++) {
				struct zneigh_facts facts = facts_of(n, l3);

				facts.has_l2 = l2;
				walked_facts++;
				if (!wish_line_right(&facts, l3))
					return false;
			}
	return true;
}

/* ---- the news of a message ---- */

/* obj is NULL for an address without one */
static enum zneigh_news news_of(const struct zneigh_facts *facts, const struct zneigh_row *row,
				const struct zneigh_obj *obj)
{
	struct zneigh_facts seen = *facts;
	struct zneigh_obj known = obj ? *obj : (struct zneigh_obj){};
	const struct ethaddr nobodys = { { 0x02, 0xff } };

	if (fault == FAULT_PROBE_TAKES_REMOTE && seen.kind == ZNEIGH_KIND_REMOTE)
		seen.kind = ZNEIGH_KIND_LOCAL;
	if (fault == FAULT_ANY_NODES_HOST)
		seen.said_here = true;
	if (fault == FAULT_CLAIM_IS_AN_ANSWER)
		seen.claimed = false;
	if (fault == FAULT_PROBE_TAKES_REMOTE || fault == FAULT_PROBE_BRINGS_OLD_MAC)
		memset(known.wrote, 0, sizeof(known.wrote));
	/* the row is taken for one that had another MAC before */
	if (fault == FAULT_STEP_BRINGS_OLD_MAC ||
	    (fault == FAULT_UNKNOWN_ROW_BRINGS_MAC && is_zero_mac(&known.shown)))
		known.shown = nobodys;
	if (fault == FAULT_HOST_IS_NOT_HEARD)
		known.shown = row->mac;
	if (fault == FAULT_QUESTION_IS_AN_ANSWER && row->whose == ZNEIGH_HOSTS &&
	    row->state == NUD_PROBE)
		return ZNEIGH_NEWS_ANSWERED;
	return zneigh_news(&seen, row, obj || fault != FAULT_NONE ? &known : NULL);
}

enum entry_name { E_NONE, E_LOCAL, E_SYNC, E_REMOTE, E_NEXT_HOP, E_NO_L2, E_MAX };

/*
 * The entry has MAC A. zebra wrote A last and B before, C is new.
 * answers: the state of the row says so, or the kernel asks a host that did
 * newer: the row has the entry's MAC, or one that a host has put into it. That of
 * a host elsewhere: one that a host here has put into it, also one that zebra wrote
 */
static const struct news_line {
	enum zneigh_whose whose;
	int answers, local, newer;
	enum zneigh_news news;
} news_lines[] = {
	{ ZNEIGH_NOBODYS, X, X, X, ZNEIGH_NEWS_GONE },
	{ ZNEIGH_HOSTS, 1, X, X, ZNEIGH_NEWS_ANSWERED },
	{ ZNEIGH_HOSTS, 0, X, X, ZNEIGH_NEWS_NOT_ACTIVE },
	{ ZNEIGH_REMOTE, 1, X, 1, ZNEIGH_NEWS_ANSWERED },
	{ ZNEIGH_REMOTE, 0, X, 1, ZNEIGH_NEWS_NOT_ACTIVE },
	{ ZNEIGH_REMOTE, X, X, X, ZNEIGH_NEWS_NONE },
	{ ZNEIGH_SYNC, 1, X, X, ZNEIGH_NEWS_ANSWERED },
	{ ZNEIGH_SYNC, 0, 1, 1, ZNEIGH_NEWS_NOT_ACTIVE },
	{ ZNEIGH_SYNC, 0, X, X, ZNEIGH_NEWS_NONE },
};

static unsigned int walked_news;

/* What is known of the row, the MAC it had last is one of A to C */
enum { KNOWS_NO_OBJECT, KNOWS_NOTHING, KNOWS_A, KNOWS_B, KNOWS_C, KNOWS_MAX };

/*
 * Whether the host of the row answers here, by the state of the row and by what
 * it was before. counts: a host's row says so in every state
 */
static bool host_answers(const struct krow *k, enum zneigh_whose whose, bool local, bool counts,
			 bool active)
{
	switch (k->state) {
	case NUD_REACHABLE:
	case NUD_NOARP:
	case NUD_PERMANENT:
		return true;
	case NUD_DELAY:
	case NUD_PROBE:
		return (whose == ZNEIGH_HOSTS && counts) || (local && active && k->mac == A);
	default:
		return whose == ZNEIGH_HOSTS && counts;
	}
}

/*
 * A route has the address, and the row is still that of a host a peer told of.
 * new: the row had another MAC or none. claims: a host here has put it there
 */
static enum zneigh_news over_synced_row(const struct krow *k, bool new, bool claims, bool to_ask)
{
	if (k->state == NUD_NOARP || k->state == NUD_PERMANENT)
		return ZNEIGH_NEWS_ANSWERED;
	if (new && k->state == NUD_REACHABLE)
		return to_ask ? ZNEIGH_NEWS_NOT_ACTIVE : ZNEIGH_NEWS_ANSWERED;
	return new && claims ? ZNEIGH_NEWS_NOT_ACTIVE : ZNEIGH_NEWS_NONE;
}

/*
 * wrote_a: zebra has written the entry's MAC. If not, the entry is newer than the operation
 * at_segment: the host is at a segment, it is here while it answers
 * active: the entry's host did
 * here: the MAC of the row is at a port here
 * claimed: the entry's host has only claimed the address
 */
static bool news_line_right(const struct krow *k, enum zneigh_whose whose, enum entry_name entry,
			    bool wrote_a, int knows, bool at_segment, bool active, bool here,
			    bool claimed)
{
	const int had = knows >= KNOWS_A ? knows - KNOWS_A + A : NO_MAC;
	const struct zneigh_obj obj = {
		.wrote = { mac_of(B), mac_of(wrote_a ? A : NO_MAC) },
		.shown = mac_of(had),
		.shown_whose = whose,
	};
	struct zneigh_facts facts = {
		.has_l2 = entry != E_NO_L2,
		.has_l3 = entry == E_NEXT_HOP,
		.next_hop = entry == E_NEXT_HOP,
		.next_hop_mac = mac_of(C),
		.kind = entry == E_NONE	    ? ZNEIGH_KIND_NONE
			: entry == E_REMOTE ? ZNEIGH_KIND_REMOTE
					    : ZNEIGH_KIND_LOCAL,
		.peer_active = entry == E_SYNC,
		.active = active,
		.at_segment = at_segment,
		.mac = mac_of(entry == E_NONE ? NO_MAC : A),
		.said_here = here,
		.claimed = claimed,
	};
	struct zneigh_row row = read_row(k);
	enum zneigh_news news = news_of(&facts, &row, knows == KNOWS_NO_OBJECT ? NULL : &obj);
	bool had_other = had != NO_MAC && had != k->mac;
	bool kept = k->state != NUD_NOARP && k->state != NUD_PERMANENT;
	bool newer = whose == ZNEIGH_REMOTE
			     ? entry == E_REMOTE && here && kept && k->mac != A && had_other
			     : k->mac == A || (k->mac == C && had_other);
	bool local = entry == E_LOCAL || entry == E_SYNC;
	/* the tables have the address elsewhere, or with a host that has another MAC */
	bool others = entry == E_REMOTE || (local && k->mac != A);
	/* against another host elsewhere it has to answer */
	bool counts = !at_segment && !claimed && !(entry == E_REMOTE && k->mac != A);
	bool answers = host_answers(k, whose, local, counts, active);
	const struct news_line *line = news_lines;
	/* zebra's question can be read before the answer, and nobody here has said the address */
	bool asked = whose == ZNEIGH_HOSTS && k->state == NUD_PROBE && entry == E_NONE;
	/* the row had another MAC or none, as far as anybody knows */
	bool new = had != k->mac;
	bool set = k->state == NUD_NOARP || k->state == NUD_PERMANENT;
	/* nobody has said anything: the kernel asks the one that has the address, or the old one */
	bool silent = (!new && !set) ||
		      ((k->state == NUD_DELAY || k->state == NUD_PROBE) && k->mac == A);

	/* nobody knows the row, and a host elsewhere has the address: it is asked */
	bool to_ask = entry == E_REMOTE && k->mac != A && had == NO_MAC &&
		      k->state == NUD_REACHABLE;

	if (entry == E_NEXT_HOP || entry == E_NO_L2)
		return news == ZNEIGH_NEWS_NONE;
	if (whose == ZNEIGH_HOSTS && to_ask)
		return news == ZNEIGH_NEWS_NOT_ACTIVE;
	if (whose == ZNEIGH_HOSTS && ((others && silent) || (asked && !at_segment)))
		return news == ZNEIGH_NEWS_NONE;
	if (whose == ZNEIGH_SYNC && entry == E_REMOTE)
		return news == over_synced_row(k, new, here && k->mac != A && had_other, to_ask);
	while (line->whose != whose || !fits(line->answers, answers) ||
	       !fits(line->local, local) || !fits(line->newer, newer))
		line++;
	return news == line->news;
}

static bool news_right(void)
{
	walked_news = 0;
	for (unsigned int m = 0; m < array_size(marks); m++)
		for (unsigned int s = 0; s < array_size(states); s++)
			for (int mac = A; mac <= C; mac++)
				for (int entry = 0; entry < 32 * E_MAX * KNOWS_MAX; entry++) {
					struct krow k = { .there = true,
							  .learned = marks[m].learned,
							  .synced = marks[m].synced,
							  .protocol = marks[m].protocol,
							  .mac = mac,
							  .state = states[s] };

					walked_news++;
					if (!news_line_right(&k,
							     state_has_mac(states[s])
								     ? marks[m].whose
								     : ZNEIGH_NOBODYS,
							     entry / 32 % E_MAX, entry % 2,
							     entry / (32 * E_MAX), entry & 2,
							     entry & 4, entry & 8, entry & 16))
						return false;
				}
	return true;
}

/* ---- the model kernel ---- */

enum fate {
	/* as the kernel has it: taken, a row, EEXIST or ENOENT */
	FATE_ANSWERED,
	/* refused, before the kernel looks whether there is a row or behind that */
	FATE_REFUSED_FIRST,
	FATE_REFUSED,
	/* no answer, and nothing was done or all of it */
	FATE_LOST,
	FATE_DONE_AND_LOST,
	/* a look or a delete does not find the row that is there, see zneigh_wish.there */
	FATE_MISSED,
	FATE_MAX
};

#define REFUSAL EINVAL

/* What happens at the address while no message of zebra's is there */
enum change {
	CHANGE_NONE,
	/* a host answers, with MAC A or C */
	CHANGE_HOST_A,
	CHANGE_HOST_C,
	CHANGE_ROW_GOES,
	CHANGE_RESOLVES,
	/* another program has a row with a mark */
	CHANGE_PROGRAM,
	/* a row that is there: its host answers */
	CHANGE_ANSWERS,
	CHANGE_MAX
};

static void changed(struct krow *k, enum change change)
{
	switch (change) {
	case CHANGE_NONE:
	case CHANGE_MAX:
		break;
	case CHANGE_HOST_A:
	case CHANGE_HOST_C:
		*k = (struct krow){ .there = true,
				    .state = NUD_REACHABLE,
				    .mac = change == CHANGE_HOST_A ? A : C };
		break;
	case CHANGE_ROW_GOES:
		*k = (struct krow){};
		break;
	case CHANGE_RESOLVES:
		*k = (struct krow){ .there = true, .state = NUD_INCOMPLETE };
		break;
	case CHANGE_PROGRAM:
		*k = (struct krow){ .there = true,
				    .learned = true,
				    .protocol = OTHER_PROTOCOL,
				    .state = NUD_STALE,
				    .mac = B };
		break;
	case CHANGE_ANSWERS:
		if (k->there && k->state != NUD_NOARP && k->state != NUD_PERMANENT && k->mac)
			k->state = NUD_REACHABLE;
		break;
	}
}

static struct zneigh_answer error(int err)
{
	return (struct zneigh_answer){ .kind = ZFDB_DEV_ANSWER_ERROR, .err = err };
}

/* The kernel's answer to one message, and what the message does */
static struct zneigh_answer kernel_answer(struct krow *k, enum zfdb_dev_msg msg,
					  const struct zneigh_write *write, enum fate fate)
{
	struct zneigh_answer answer = { .kind = ZFDB_DEV_ANSWER_TAKEN };

	if (fate == FATE_LOST)
		return (struct zneigh_answer){ .kind = ZFDB_DEV_ANSWER_LOST };
	if (fate == FATE_REFUSED_FIRST)
		return error(REFUSAL);
	if (msg == ZFDB_DEV_MSG_CREATE && k->there)
		answer = error(EEXIST);
	else if ((msg == ZFDB_DEV_MSG_LOOK || msg == ZFDB_DEV_MSG_DELETE) &&
		 (!k->there || fate == FATE_MISSED))
		answer = error(ENOENT);
	else if (fate == FATE_REFUSED)
		answer = error(REFUSAL);
	else if (msg == ZFDB_DEV_MSG_LOOK)
		answer = (struct zneigh_answer){ .kind = ZFDB_DEV_ANSWER_ROW, .row = read_row(k) };
	else if (msg == ZFDB_DEV_MSG_DELETE)
		*k = (struct krow){};
	else if (write->use && !k->there)
		answer = error(ENOENT);
	else if (write->use)
		k->state = NUD_INCOMPLETE;
	else
		*k = (struct krow){ .there = true,
				    .learned = write->learned,
				    .synced = write->synced,
				    .router = write->router,
				    .protocol = RTPROT_ZEBRA,
				    .mac = mac_number(&write->mac),
				    .state = write->state };
	if (fate == FATE_DONE_AND_LOST)
		answer = (struct zneigh_answer){ .kind = ZFDB_DEV_ANSWER_LOST };
	return answer;
}

/* The operation's next message, with a fault around it */
static enum zfdb_dev_msg next(struct zneigh_operation *op, const struct zneigh_answer *answer)
{
	enum zneigh_phase phase = op->phase;
	bool refused = answer && answer->kind == ZFDB_DEV_ANSWER_ERROR;
	enum zfdb_dev_msg msg;

	if (fault == FAULT_EXISTS_IS_DONE && phase == ZNEIGH_PHASE_CREATE && refused &&
	    answer->err == EEXIST) {
		op->result.outcome = ZFDB_DEV_STANDS;
		return ZFDB_DEV_MSG_END;
	}
	if (fault == FAULT_LOST_IS_DONE && answer && answer->kind == ZFDB_DEV_ANSWER_LOST) {
		op->result.outcome = op->wish.mac.octet[5] ? ZFDB_DEV_STANDS : ZFDB_DEV_NO_ROW;
		return ZFDB_DEV_MSG_END;
	}
	if ((fault == FAULT_REFUSED_UNMARK_DELETES && phase == ZNEIGH_PHASE_UNMARK && refused) ||
	    (fault == FAULT_REFUSED_PUT_DELETES_HOST && phase == ZNEIGH_PHASE_PUT && refused)) {
		op->refused = answer->err;
		op->phase = ZNEIGH_PHASE_DELETE_REFUSED;
		return ZFDB_DEV_MSG_DELETE;
	}

	if (fault == FAULT_HOSTS_ROW_IS_DELETED && op->wish.want == ZNEIGH_WANT_KERNEL)
		op->wish.mac = (struct ethaddr){};

	msg = zneigh_next(op, answer);

	if (fault == FAULT_DELETE_WITHOUT_LOOK && phase == ZNEIGH_PHASE_START &&
	    msg == ZFDB_DEV_MSG_LOOK) {
		op->phase = ZNEIGH_PHASE_DELETE_UNWANTED;
		return ZFDB_DEV_MSG_DELETE;
	}
	if (fault == FAULT_MARK_STAYS && op->phase == ZNEIGH_PHASE_UNMARK) {
		op->result.outcome = ZFDB_DEV_LEFT;
		return ZFDB_DEV_MSG_END;
	}
	if (fault == FAULT_ALWAYS_REACHABLE && op->write.synced)
		op->write.state = NUD_REACHABLE;
	if (op->write.state == NUD_PROBE &&
	    fault == (op->write.synced ? FAULT_QUESTION_IS_TAKEN : FAULT_NOT_ASKED))
		op->write.state = NUD_STALE;
	return msg;
}

/* ---- one operation ---- */

/* The fate of each message, and a change in front of one of them */
struct path {
	uint8_t fate[ZNEIGH_MSG_MAX];
	uint8_t change;
	uint8_t change_at;
	/* the kernel takes no row at the address, as with IPv6 off */
	bool no_writes;
	/* the tables know that there is a row */
	bool knows;
};

struct trace {
	unsigned int n;
	enum zfdb_dev_msg msgs[ZNEIGH_MSG_MAX + 1];
	struct zfdb_dev_result result;
	/* it was refused a write, and so many messages came behind that */
	bool refused;
	unsigned int behind;
	/* it took a row away that was there: the kernel tells of that */
	bool deleted;
	/* a row says that its host answers, and the kernel did not say so before */
	bool invented;
};

static struct trace operate_wish(struct krow *k, struct zneigh_wish wish, const struct path *path)
{
	struct zneigh_operation op = { .wish = wish };
	enum zfdb_dev_msg msg = next(&op, NULL);
	struct zneigh_answer answer;
	struct trace trace = {};
	enum fate fate;
	/* the MACs whose host has answered so far, by the kernel's word */
	unsigned int answered = 0;

	while (msg != ZFDB_DEV_MSG_END && trace.n <= ZNEIGH_MSG_MAX) {
		if (path->change && path->change_at == trace.n)
			changed(k, path->change);
		trace.msgs[trace.n] = msg;
		if (trace.n++ == ZNEIGH_MSG_MAX)
			break;
		trace.behind += trace.refused;
		if (k->there && k->state == NUD_REACHABLE)
			answered |= 1U << k->mac;
		if (k->there && msg == ZFDB_DEV_MSG_DELETE)
			trace.deleted = true;
		fate = path->fate[trace.n - 1];
		if (path->no_writes && (msg == ZFDB_DEV_MSG_CREATE || msg == ZFDB_DEV_MSG_PUT))
			fate = FATE_REFUSED;
		answer = kernel_answer(k, msg, &op.write, fate);
		trace.deleted &= !(msg == ZFDB_DEV_MSG_DELETE && k->there);
		if (k->there && k->state == NUD_REACHABLE && !(answered & 1U << k->mac))
			trace.invented = true;
		if (msg != ZFDB_DEV_MSG_LOOK && msg != ZFDB_DEV_MSG_DELETE &&
		    answer.kind == ZFDB_DEV_ANSWER_ERROR && answer.err != EEXIST)
			trace.refused = true;
		msg = next(&op, &answer);
	}
	trace.result = op.result;
	return trace;
}

static struct trace operate(struct krow *k, enum wish_name name, const struct path *path)
{
	struct zneigh_wish wish = wish_of(name);

	wish.there = path->knows && fault != FAULT_MISS_IS_THE_END;
	return operate_wish(k, wish, path);
}

/* The rows an operation can find */
static const struct krow found_rows[] = {
	{},
	{ true, false, false, false, RTPROT_UNSPEC, NO_MAC, NUD_INCOMPLETE },
	{ true, false, false, false, RTPROT_UNSPEC, A, NUD_REACHABLE },
	{ true, false, false, false, RTPROT_UNSPEC, A, NUD_STALE },
	{ true, false, false, false, RTPROT_STATIC, A, NUD_PERMANENT },
	{ true, true, false, false, RTPROT_ZEBRA, A, NUD_NOARP },
	{ true, true, false, false, RTPROT_ZEBRA, B, NUD_NOARP },
	{ true, true, false, true, RTPROT_ZEBRA, A, NUD_NOARP },
	{ true, true, false, true, RTPROT_ZEBRA, B, NUD_NOARP },
	{ true, true, false, false, OTHER_PROTOCOL, A, NUD_NOARP },
	{ true, false, true, false, RTPROT_ZEBRA, A, NUD_REACHABLE },
	{ true, false, true, false, RTPROT_ZEBRA, B, NUD_REACHABLE },
	{ true, false, true, true, RTPROT_ZEBRA, A, NUD_REACHABLE },
	{ true, false, true, true, RTPROT_ZEBRA, B, NUD_REACHABLE },
	{ true, false, true, false, RTPROT_ZEBRA, A, NUD_STALE },
	{ true, false, true, false, RTPROT_ZEBRA, B, NUD_STALE },
	{ true, false, true, true, RTPROT_ZEBRA, A, NUD_STALE },
	{ true, false, true, true, RTPROT_ZEBRA, B, NUD_STALE },
	/* nobody has answered, the marks of the row stay */
	{ true, false, false, false, RTPROT_UNSPEC, A, NUD_FAILED },
	{ true, true, false, false, RTPROT_ZEBRA, A, NUD_FAILED },
	{ true, false, true, false, RTPROT_ZEBRA, A, NUD_FAILED },
	{ true, true, false, false, OTHER_PROTOCOL, A, NUD_FAILED },
	/* the kernel asks the host of a row that was let go */
	{ true, false, false, false, RTPROT_ZEBRA, A, NUD_PROBE },
	/* a host elsewhere, and the kernel keeps the row and takes a new MAC in it */
	{ true, true, true, false, RTPROT_ZEBRA, A, NUD_STALE },
	{ true, true, true, true, RTPROT_ZEBRA, A, NUD_REACHABLE },
	{ true, true, true, true, RTPROT_ZEBRA, B, NUD_PROBE },
	{ true, true, true, false, RTPROT_ZEBRA, A, NUD_FAILED },
};

static bool wants_row(enum wish_name name)
{
	return wants_remote(name) || wants_sync(name);
}

/* What has to hold behind each operation, whatever else has written there */
static bool operation_sound(const struct trace *t, enum wish_name name)
{
	return t->n <= (wants_row(name) ? ZNEIGH_MSG_MAX : 2) && t->behind <= 2 && !t->invented;
}

/* Nobody else has written: found was there before, k is now */
static bool operation_right(const struct krow *found, const struct krow *k, enum wish_name name,
			    const struct path *path, const struct trace *t)
{
	/* the host here gets the row of one elsewhere */
	const bool to_host = (name == W_KERNEL_OF_A || name == W_KERNEL_CLAIMED) &&
			     (krow_kept_remote(found) ||
			      (krow_zebras(found) && found->learned && found->mac == A));
	const bool asked = name == W_KERNEL_ASKED || name == W_KERNEL_CLAIMED;
	bool lost = false, no = false;

	for (unsigned int i = 0; i < t->n && i < ZNEIGH_MSG_MAX; i++) {
		lost |= path->fate[i] == FATE_LOST || path->fate[i] == FATE_DONE_AND_LOST;
		no |= path->fate[i] != FATE_ANSWERED;
	}
	if (!operation_sound(t, name))
		return false;

	/* a host's row goes only for a wish that takes it */
	if (krow_hosts(found) && !krow_same(found, k) && !row_right(k, name))
		return false;
	if (krow_hosts(found) && !k->there && name != W_EMPTY &&
	    !((name == W_NONE_NOT_A || name == W_KERNEL_NOT_A) && found->mac == A))
		return false;

	/* the host of a row that stays has answered as before, and is a router if it was one */
	if (!wants_remote(name) && !asked && !to_host && k->there && k->mac &&
	    k->mac == found->mac && found->state == NUD_REACHABLE && k->state != NUD_REACHABLE)
		return false;
	/* and one that the kernel asks is still asked */
	if ((!wants_remote(name) || wants_heard(name)) && k->there && k->mac == found->mac &&
	    found->state == NUD_PROBE && k->state != NUD_PROBE)
		return false;
	if (name >= W_SYNC_A_ACTIVE && t->result.outcome == ZFDB_DEV_STANDS &&
	    k->router != (found->there && found->router))
		return false;

	switch (t->result.outcome) {
	case ZFDB_DEV_STANDS:
		return wants_row(name) && row_right(k, name) && !t->result.err &&
		       t->result.replaced == (krow_hosts(found) && !krow_same(found, k));
	case ZFDB_DEV_NO_ROW:
		return !wants_row(name) && !k->there && !to_host &&
		       t->result.replaced == krow_hosts(found);
	case ZFDB_DEV_LEFT:
		/* its MAC is that of the host here, which has only claimed the address so far */
		if (to_host)
			return k->mac == A && k->state == NUD_PROBE && !krow_marked(k) &&
			       k->router == (found->router && found->mac == A) &&
			       !t->result.replaced;
		/* a synchronized row that is the kernel's now is the same but for the mark */
		if (krow_zebras(found) && (k->mac != found->mac || k->router != found->router))
			return false;
		/* the kernel asks for this one, or it could stay for good. No other row is written */
		if (asked && krow_zebras(found) && k->state != NUD_PROBE)
			return false;
		if (asked && krow_hosts(found) && !row_right(found, name)) {
			struct krow want = *found;

			want.protocol = RTPROT_ZEBRA;
			want.learned = want.synced = false;
			want.state = NUD_PROBE;
			return krow_same(&want, k);
		}
		if (asked && !krow_zebras(found) && !krow_same(found, k))
			return false;
		return !wants_row(name) && k->there && row_right(k, name) && !t->result.replaced;
	case ZFDB_DEV_REFUSED:
		if (!t->refused || t->result.err != REFUSAL)
			return false;
		/* the mark could not be taken off */
		if (!wants_row(name))
			return krow_same(found, k);
		return !krow_marked(k);
	case ZFDB_DEV_NOT_KNOWN:
		return lost || no || (path->knows && !found->there && t->result.err == EAGAIN);
	case ZFDB_DEV_OUTCOME_NONE:
	case ZFDB_DEV_NO_KERNEL:
		break;
	}
	return false;
}

static unsigned int walked_paths, walked_known, walked_starts, walked_writers;

/* Every fate of the messages from at on */
static bool walk_paths(int found, enum wish_name name, struct path *path, unsigned int at)
{
	for (int fate = 0; fate < FATE_MAX; fate++) {
		struct krow k = found_rows[found];
		struct trace t;

		if (fate == FATE_MISSED && !path->knows)
			continue;
		path->fate[at] = fate;
		t = operate(&k, name, path);
		/* the messages behind this one do not depend on what comes later */
		if (t.n > at + 1 && at + 1 < ZNEIGH_MSG_MAX) {
			if (!walk_paths(found, name, path, at + 1))
				return false;
			continue;
		}
		walked_paths++;
		if (!operation_right(&found_rows[found], &k, name, path, &t)) {
			if (!quiet)
				printf("  row %d, wish %d, fates %d %d %d %d %d %d: outcome %d\n",
				       found, name, path->fate[0], path->fate[1], path->fate[2],
				       path->fate[3], path->fate[4], path->fate[5],
				       t.result.outcome);
			return false;
		}
		if (t.n < at + 1)
			break;
	}
	path->fate[at] = FATE_ANSWERED;
	return true;
}

static bool operations_right(void)
{
	walked_paths = walked_starts = 0;
	for (unsigned int found = 0; found < array_size(found_rows); found++)
		for (int name = 0; name < W_MAX; name++) {
			struct path path = {};

			walked_starts++;
			if (!walk_paths(found, name, &path, 0))
				return false;
		}
	return true;
}

/* A host has put its MAC into the row, zebra has not read it, and the kernel takes no write */
static bool unread_word_stays(void)
{
	struct path path = { .fate = { FATE_REFUSED_FIRST } };
	struct zneigh_wish wish = wish_of(W_SYNC_A);
	struct krow k = { true, false, true, false, RTPROT_ZEBRA, B, NUD_STALE };
	struct trace t;

	wish.seen = mac_of(A);
	t = operate_wish(&k, wish, &path);
	return k.there && k.mac == B && t.result.outcome == ZFDB_DEV_NOT_KNOWN;
}

/* The same where a look misses the row, once or each time: nothing goes over what is there */
static bool missed_word_stays(void)
{
	static const struct path once = { .fate = { FATE_ANSWERED, FATE_MISSED } };
	static const struct path always = { .fate = { FATE_ANSWERED, FATE_MISSED, FATE_ANSWERED,
						      FATE_MISSED } };
	const struct krow there = { true, false, true, false, RTPROT_ZEBRA, B, NUD_STALE };
	struct zneigh_wish wish = wish_of(W_SYNC_A);
	struct krow k = there, also = there;
	struct trace t;

	wish.seen = mac_of(A);
	t = operate_wish(&k, wish, &once);
	if (!krow_same(&there, &k) || t.result.outcome != ZFDB_DEV_NOT_KNOWN)
		return false;
	t = operate_wish(&also, wish, &always);
	return krow_same(&there, &also) && t.result.outcome == ZFDB_DEV_NOT_KNOWN &&
	       t.result.err == EAGAIN;
}

/* The same where the host writes behind the look, and the put is refused */
static bool late_word_stays(void)
{
	struct path path = { .fate = { [2] = FATE_REFUSED_FIRST },
			     .change = CHANGE_HOST_C,
			     .change_at = 3 };
	struct krow k = { true, false, true, false, RTPROT_ZEBRA, B, NUD_STALE };
	struct zneigh_wish wish = wish_of(W_SYNC_A);
	struct trace t;

	wish.seen = mac_of(B);
	t = operate_wish(&k, wish, &path);
	return k.there && k.mac == C && t.result.outcome == ZFDB_DEV_NOT_KNOWN;
}

/* The same for a wish that is no row, with a row that the kernel has told of */
static bool known_rows_right(void)
{
	const unsigned int others = walked_paths;
	bool right = true;

	walked_paths = 0;
	for (unsigned int found = 0; right && found < array_size(found_rows); found++)
		for (int name = 0; right && name < W_MAX; name++) {
			struct path path = { .knows = true };

			if (!wants_row(name))
				right = walk_paths(found, name, &path, 0);
		}
	walked_known = walked_paths;
	walked_paths = others;
	return right;
}

/* Somebody writes while the operation is under way. The next one, behind the bell, is right */
static bool walk_writer(int found, enum wish_name name, struct path *path, unsigned int at)
{
	static const struct path plain;

	for (int fate = 0; fate < FATE_MAX; fate++) {
		struct krow k = found_rows[found], then;
		struct trace t;

		if (fate == FATE_MISSED)
			continue;
		path->fate[at] = fate;
		t = operate(&k, name, path);
		if (t.n > at + 1 && at + 1 < ZNEIGH_MSG_MAX) {
			if (!walk_writer(found, name, path, at + 1))
				return false;
			continue;
		}
		walked_writers++;
		if (!operation_sound(&t, name))
			return false;
		then = k;
		t = operate(&k, name, &plain);
		if (!operation_right(&then, &k, name, &plain, &t) || !row_right(&k, name))
			return false;
	}
	path->fate[at] = FATE_ANSWERED;
	return true;
}

static bool writers_right(void)
{
	walked_writers = 0;
	for (unsigned int found = 0; found < array_size(found_rows); found++)
		for (int name = 0; name < W_MAX; name++)
			for (int change = CHANGE_NONE + 1; change < CHANGE_MAX; change++)
				for (int at = 0; at < ZNEIGH_MSG_MAX; at++) {
					struct path path = { .change = change, .change_at = at };

					if (!walk_writer(found, name, &path, 0))
						return false;
				}
	return true;
}

/* The operation's table, a line for each of its answers. R: refused, L: lost */
static const struct {
	uint8_t found;
	uint8_t name;
	const char *fates;
	/* C: create, L: look, P: put, D: delete */
	const char *msgs;
	enum zfdb_dev_outcome outcome;
	uint8_t goes_at;
} plains[] = {
	{ 0, W_REMOTE_A, "", "C", ZFDB_DEV_STANDS },
	{ 0, W_SYNC_A, "", "C", ZFDB_DEV_STANDS },
	{ 0, W_REMOTE_A, "L", "C", ZFDB_DEV_NOT_KNOWN },
	{ 5, W_REMOTE_A, "", "CL", ZFDB_DEV_STANDS },
	{ 10, W_SYNC_A, "", "CL", ZFDB_DEV_STANDS },
	{ 2, W_REMOTE_A, "", "CLC", ZFDB_DEV_STANDS, .goes_at = 1 },
	{ 5, W_REMOTE_A, ".R", "CL", ZFDB_DEV_NOT_KNOWN },
	{ 5, W_REMOTE_A, ".L", "CL", ZFDB_DEV_NOT_KNOWN },
	{ 0, W_REMOTE_A, "R", "CL", ZFDB_DEV_REFUSED },
	{ 6, W_REMOTE_A, "RR", "CL", ZFDB_DEV_NOT_KNOWN },
	{ 6, W_REMOTE_A, "RL", "CL", ZFDB_DEV_NOT_KNOWN },
	{ 5, W_REMOTE_A, "R", "CL", ZFDB_DEV_STANDS },
	{ 6, W_REMOTE_A, "R", "CLD", ZFDB_DEV_REFUSED },
	{ 14, W_REMOTE_A, "R", "CLD", ZFDB_DEV_REFUSED },
	{ 2, W_REMOTE_A, "R", "CL", ZFDB_DEV_REFUSED },
	{ 1, W_REMOTE_A, "", "CLP", ZFDB_DEV_STANDS },
	{ 2, W_REMOTE_A, "", "CLP", ZFDB_DEV_STANDS },
	{ 6, W_REMOTE_A, "", "CLP", ZFDB_DEV_STANDS },
	{ 14, W_REMOTE_A, "", "CLP", ZFDB_DEV_STANDS },
	{ 5, W_SYNC_A, "", "CLP", ZFDB_DEV_STANDS },
	{ 0, W_REMOTE_A_HEARD, "", "C", ZFDB_DEV_STANDS },
	{ 0, W_REMOTE_A_HEARD, "R", "CL", ZFDB_DEV_REFUSED },
	{ 5, W_REMOTE_A_HEARD, "", "CLP", ZFDB_DEV_STANDS },
	{ 23, W_REMOTE_A_HEARD, "", "CL", ZFDB_DEV_STANDS },
	{ 24, W_REMOTE_A_HEARD_R, "", "CL", ZFDB_DEV_STANDS },
	{ 25, W_REMOTE_A_HEARD, "", "CLP", ZFDB_DEV_STANDS },
	{ 26, W_REMOTE_A_HEARD, "", "CLP", ZFDB_DEV_STANDS },
	{ 23, W_REMOTE_A, "", "CLP", ZFDB_DEV_STANDS },
	{ 25, W_REMOTE_A_HEARD, "..R", "CLPLD", ZFDB_DEV_REFUSED },
	{ 6, W_REMOTE_A, "..R", "CLPLD", ZFDB_DEV_REFUSED },
	{ 2, W_REMOTE_A, "..R", "CLPL", ZFDB_DEV_REFUSED },
	{ 2, W_REMOTE_A, "..L", "CLP", ZFDB_DEV_NOT_KNOWN },
	{ 6, W_REMOTE_A, "R.", "CLD", ZFDB_DEV_REFUSED, .goes_at = 2 },
	{ 6, W_REMOTE_A, "R.R", "CLD", ZFDB_DEV_NOT_KNOWN },
	{ 6, W_REMOTE_A, "R.L", "CLD", ZFDB_DEV_NOT_KNOWN },
	{ 0, W_NONE, "", "L", ZFDB_DEV_NO_ROW },
	{ 5, W_NONE, "R", "L", ZFDB_DEV_NOT_KNOWN },
	{ 5, W_NONE, "L", "L", ZFDB_DEV_NOT_KNOWN },
	{ 5, W_NONE, "", "LD", ZFDB_DEV_NO_ROW },
	{ 14, W_NONE, "", "LD", ZFDB_DEV_NO_ROW },
	{ 2, W_NONE, "", "L", ZFDB_DEV_LEFT },
	{ 9, W_NONE, "", "L", ZFDB_DEV_LEFT },
	{ 2, W_NONE_NOT_A, "", "LD", ZFDB_DEV_NO_ROW },
	{ 5, W_KERNEL, "", "LD", ZFDB_DEV_NO_ROW },
	{ 14, W_KERNEL, "", "LP", ZFDB_DEV_LEFT },
	{ 2, W_KERNEL, "", "L", ZFDB_DEV_LEFT },
	{ 2, W_KERNEL_NOT_A, "", "LD", ZFDB_DEV_NO_ROW },
	{ 14, W_KERNEL_NOT_A, "", "LD", ZFDB_DEV_NO_ROW },
	{ 15, W_KERNEL_NOT_A, "", "LP", ZFDB_DEV_LEFT },
	{ 10, W_KERNEL_ASKED, "", "LP", ZFDB_DEV_LEFT },
	{ 2, W_KERNEL_ASKED, "", "L", ZFDB_DEV_LEFT },
	{ 5, W_KERNEL_ASKED, "", "LD", ZFDB_DEV_NO_ROW },
	{ 23, W_KERNEL_OF_A, "", "LP", ZFDB_DEV_LEFT },
	{ 25, W_KERNEL_OF_A, "", "LP", ZFDB_DEV_LEFT },
	{ 25, W_KERNEL_OF_A, ".R", "LP", ZFDB_DEV_REFUSED },
	{ 25, W_KERNEL_OF_A, ".L", "LP", ZFDB_DEV_NOT_KNOWN },
	{ 26, W_KERNEL_OF_A, "", "LD", ZFDB_DEV_NO_ROW },
	{ 5, W_KERNEL_OF_A, "", "LP", ZFDB_DEV_LEFT },
	{ 5, W_KERNEL_CLAIMED, "", "LP", ZFDB_DEV_LEFT },
	{ 3, W_KERNEL_CLAIMED, "", "LP", ZFDB_DEV_LEFT },
	{ 3, W_KERNEL_CLAIMED, ".R", "LP", ZFDB_DEV_REFUSED },
	{ 2, W_KERNEL_CLAIMED, "", "LP", ZFDB_DEV_LEFT },
	{ 22, W_KERNEL_CLAIMED, "", "L", ZFDB_DEV_LEFT },
	{ 25, W_KERNEL_CLAIMED, "", "LP", ZFDB_DEV_LEFT },
	{ 3, W_KERNEL_OF_A, "", "L", ZFDB_DEV_LEFT },
	{ 14, W_KERNEL_OF_A, "", "LP", ZFDB_DEV_LEFT },
	{ 23, W_KERNEL, "", "LD", ZFDB_DEV_NO_ROW },
	{ 23, W_KERNEL_ASKED, "", "LD", ZFDB_DEV_NO_ROW },
	{ 1, W_EMPTY, "", "LD", ZFDB_DEV_NO_ROW },
	{ 18, W_EMPTY, "", "LD", ZFDB_DEV_NO_ROW },
	{ 1, W_NONE, "", "L", ZFDB_DEV_LEFT },
	{ 18, W_NONE_NOT_A, "", "L", ZFDB_DEV_LEFT },
	{ 19, W_NONE, "", "LD", ZFDB_DEV_NO_ROW },
	{ 20, W_NONE, "", "LD", ZFDB_DEV_NO_ROW },
	{ 20, W_KERNEL, "", "LD", ZFDB_DEV_NO_ROW },
	{ 21, W_NONE, "", "L", ZFDB_DEV_LEFT },
	{ 20, W_REMOTE_A, "R", "CLD", ZFDB_DEV_REFUSED },
	{ 18, W_REMOTE_A, "R", "CL", ZFDB_DEV_REFUSED },
	{ 4, W_EMPTY, "", "LD", ZFDB_DEV_NO_ROW },
	{ 5, W_NONE, "", "LD", ZFDB_DEV_NO_ROW, .goes_at = 1 },
	{ 5, W_NONE, ".R", "LD", ZFDB_DEV_NOT_KNOWN },
	{ 5, W_NONE, ".L", "LD", ZFDB_DEV_NOT_KNOWN },
	{ 14, W_KERNEL, ".R", "LP", ZFDB_DEV_REFUSED },
	{ 14, W_KERNEL, ".L", "LP", ZFDB_DEV_NOT_KNOWN },
};

static bool plains_right(void)
{
	static const char letters[] = { [ZFDB_DEV_MSG_LOOK] = 'L',
					[ZFDB_DEV_MSG_CREATE] = 'C',
					[ZFDB_DEV_MSG_PUT] = 'P',
					[ZFDB_DEV_MSG_DELETE] = 'D' };

	for (unsigned int i = 0; i < array_size(plains); i++) {
		struct krow k = found_rows[plains[i].found];
		struct path path = {};
		char msgs[ZNEIGH_MSG_MAX + 2] = {};
		struct trace t;

		for (unsigned int at = 0; plains[i].fates[at]; at++)
			path.fate[at] = plains[i].fates[at] == 'R'   ? FATE_REFUSED_FIRST
					: plains[i].fates[at] == 'L' ? FATE_LOST
								     : FATE_ANSWERED;
		if (plains[i].goes_at) {
			path.change = CHANGE_ROW_GOES;
			path.change_at = plains[i].goes_at;
		}
		t = operate(&k, plains[i].name, &path);
		for (unsigned int at = 0; at < t.n; at++)
			msgs[at] = letters[t.msgs[at]];
		if (strcmp(msgs, plains[i].msgs) || t.result.outcome != plains[i].outcome) {
			if (!quiet)
				printf("  line %u: %s, outcome %d\n", i, msgs, t.result.outcome);
			return false;
		}
	}
	return true;
}

/* A message about a row is compared as an operation compares what it finds */
static bool compared_right(void)
{
	for (unsigned int found = 0; found < array_size(found_rows); found++)
		for (int name = 0; name < W_MAX; name++) {
			struct zneigh_row row = read_row(&found_rows[found]);
			struct zneigh_wish wish = wish_of(name);

			if (zneigh_as_wished(&row, &wish) != row_right(&found_rows[found], name)) {
				if (!quiet)
					printf("  row %u, wish %d\n", found, name);
				return false;
			}
		}
	return true;
}

/* ---- the main thread's side ---- */

#define ASKED_MAX 3
#define TOLD_MAX  3

/* An operation from the send to its answer */
struct asked {
	uint32_t request;
	uint8_t name;
	/* of the SVI it is for */
	uint8_t svi;
	bool done;
	struct zfdb_dev_result result;
};

struct world {
	struct zneigh_obj obj;
	int64_t now;
	uint32_t requests;
	/* what the tables want now, and wanted when the key was kicked */
	uint8_t name, name_at_kick;
	bool start_over;
	/* the SVI is there, and which one it is */
	bool lives;
	uint8_t svi;
	bool stopped;
	/* zebra stops without having read something, or its last operation failed */
	bool behind_the_stop;
	/* a route took the host with this row, and nobody has heard of the host since */
	bool old_row;
	unsigned int sent;
	struct krow row;
	unsigned int n_asked, n_told;
	struct asked asked[ASKED_MAX];
	/* the kernel's messages nobody has read yet */
	struct krow told[TOLD_MAX];
};

static struct zfdb_do world_step(struct world *w, struct zneigh_event *ev)
{
	ev->now = w->now;
	ev->waits = true;
	ev->device_lives = w->lives;
	return zneigh_step(&w->obj, ev);
}

static void world_kick(struct world *w)
{
	struct zneigh_event ev = { .kind = ZFDB_EV_KICK };

	if (fault == FAULT_ASLEEP_FOR_GOOD && w->obj.asleep)
		return;
	if (w->obj.state != ZFDB_DUE)
		w->name_at_kick = w->name;
	world_step(w, &ev);
}

/* What the tables want, and what the object knows of a host that was given up */
static enum wish_name world_wants(const struct world *w)
{
	return w->obj.given_up && w->name == W_NONE ? W_NONE_NOT_A : w->name;
}

/* What the operation is told of the wish of now */
static enum wish_name world_reads(const struct world *w)
{
	if (fault == FAULT_WISH_AT_THE_KICK)
		return w->name_at_kick;
	if (fault == FAULT_REFUSAL_AT_THE_KICK && w->name == W_NONE_NOT_A &&
	    w->name_at_kick == W_NONE)
		return W_NONE;
	return world_wants(w);
}

static void world_queue(struct world *w, enum wish_name name, bool taken)
{
	struct zneigh_event ev = { .kind = ZFDB_EV_QUEUED };

	if (taken) {
		ev.request = ++w->requests;
		w->sent++;
		assert(w->n_asked < ASKED_MAX);
		w->asked[w->n_asked++] =
			(struct asked){ .request = ev.request, .name = name, .svi = w->svi };
	}
	world_step(w, &ev);
}

/* A turn of the main thread */
static void world_send(struct world *w, bool taken)
{
	enum wish_name name = world_reads(w);
	struct zneigh_event ev = { .kind = ZFDB_EV_SEND,
				   .start_over = w->start_over,
				   .wish = wish_of(name) };

	if (fault == FAULT_LEFTOVER_GOES_AT_ONCE)
		ev.start_over = true;
	if (fault == FAULT_SENT_AND_SLEEPS)
		w->obj.sent_one = false;
	if (world_step(w, &ev).send)
		world_queue(w, name, taken);
}

static void world_tell(struct world *w)
{
	if (w->n_told < TOLD_MAX)
		w->told[w->n_told++] = w->row;
}

static struct asked *world_first(struct world *w, bool done)
{
	for (unsigned int i = 0; i < w->n_asked; i++)
		if (w->asked[i].done == done)
			return &w->asked[i];
	return NULL;
}

/* The dataplane thread does the first operation. The kernel tells of a delete, not of a put */
static void world_work(struct world *w, const struct path *path)
{
	struct asked *asked = world_first(w, false);
	struct trace t;

	asked->done = true;
	if (!w->lives || asked->svi != w->svi) {
		asked->result = (struct zfdb_dev_result){ .outcome = ZFDB_DEV_REFUSED,
							  .err = ENODEV };
		return;
	}
	t = operate(&w->row, asked->name, path);
	asked->result = t.result;
	w->behind_the_stop |= w->stopped && zfdb_dev_failed(t.result.outcome);
	if (t.deleted) {
		struct krow row = w->row;

		w->row = (struct krow){};
		world_tell(w);
		w->row = row;
	}
}

static void world_read_answer(struct world *w)
{
	struct asked *asked = world_first(w, true);
	struct zneigh_event ev = { .kind = ZFDB_EV_ANSWER,
				   .request = asked->request,
				   .result = asked->result };

	w->n_asked--;
	memmove(asked, asked + 1, (w->n_asked - (asked - w->asked)) * sizeof(*asked));
	/* also one for an SVI that has ended: its number is not the one that is out */
	world_step(w, &ev);
	if (fault == FAULT_GIVEN_UP_UNTIL_ANY_ANSWER)
		w->obj.given_up = false;
}

/* The bell: the message shows a row that is not the one of now */
static void world_read_told(struct world *w)
{
	struct zneigh_wish wish = wish_of(world_wants(w));
	struct krow told = w->told[0];
	struct zneigh_row row = read_row(&told);
	bool same = zneigh_as_wished(&row, &wish);

	w->n_told--;
	memmove(w->told, w->told + 1, w->n_told * sizeof(w->told[0]));
	if (fault == FAULT_STATE_COMPARED && row.whose == ZNEIGH_SYNC && row.state != NUD_STALE)
		same = false;
	if (same || !w->lives)
		return;
	world_kick(w);
	if (fault == FAULT_BELL_ENDS_THE_PAUSE)
		w->obj.pause = 0;
}

static void world_time(struct world *w, int64_t now)
{
	struct zneigh_event ev = { .kind = ZFDB_EV_PAUSE_OVER };

	w->now = MAX(now, w->now);
	world_step(w, &ev);
}

static void world_start_over(struct world *w)
{
	w->start_over = true;
	if (w->obj.state != ZFDB_NONE && w->obj.asleep)
		world_kick(w);
}

static void world_svi_ends(struct world *w)
{
	struct zneigh_event ev = { .kind = ZFDB_EV_DEVICE_ENDED };

	w->lives = false;
	w->old_row = false;
	w->row = (struct krow){};
	w->n_told = 0;
	world_step(w, &ev);
}

static void world_svi_comes(struct world *w)
{
	w->lives = true;
	w->svi++;
	world_kick(w);
}

static void world_stop(struct world *w)
{
	enum wish_name name = world_reads(w);
	struct zneigh_event ev = { .kind = ZFDB_EV_STOP, .wish = wish_of(name) };

	w->behind_the_stop = w->n_told;
	w->stopped = true;
	if (w->obj.state != ZFDB_NONE && world_step(w, &ev).send) {
		w->n_asked = MIN(w->n_asked, ASKED_MAX - 1U);
		world_queue(w, name, true);
	}
}

/* The kernel or a host does something, and the kernel tells of it */
static void world_happens(struct world *w, enum change change)
{
	struct krow before = w->row;

	/* a host does not get past zebra's rows: the kernel ignores it, or keeps the marks */
	if (change == CHANGE_HOST_C && krow_kept_remote(&w->row)) {
		w->row.mac = C;
		w->row.state = NUD_STALE;
	} else if (change != CHANGE_HOST_C || !krow_zebras(&w->row)) {
		changed(&w->row, change);
	}
	if (krow_same(&before, &w->row))
		return;
	w->old_row = false;
	world_tell(w);
	w->behind_the_stop |= w->stopped;
}

/* A route takes the address from the host with MAC A, which is here */
static void world_gives_up(struct world *w)
{
	struct ethaddr mac = mac_of(A);

	w->name = W_REMOTE_B;
	w->old_row = w->lives && krow_hosts(&w->row);
	world_kick(w);
	if (w->obj.state != ZFDB_NONE && fault != FAULT_GIVEN_UP_NOT_NOTED)
		zneigh_give_up(&w->obj, &mac);
}

/* ---- every order of the events ---- */

enum event {
	EV_WANT_NONE,
	EV_WANT_KERNEL,
	EV_WANT_REMOTE,
	EV_WANT_SYNC,
	EV_WANT_EMPTY,
	EV_WANT_HEARD,
	EV_WANT_HOSTS,
	EV_SEND,
	EV_SEND_NOT_TAKEN,
	EV_WORK,
	EV_WORK_REFUSED,
	EV_WORK_LOST,
	EV_WORK_WRITE_LOST,
	EV_ANSWER,
	EV_TOLD,
	EV_PAUSE_OVER,
	EV_START_OVER,
	EV_HOST,
	EV_ROW_GOES,
	EV_ROW_ANSWERS,
	EV_SVI_ENDS,
	EV_SVI_COMES,
	EV_STOP,
	EV_GIVEN_UP,
	EV_MAX
};

static const uint8_t wanted[] = { W_NONE,  W_KERNEL,	     W_REMOTE_B,   W_SYNC_A,
				  W_EMPTY, W_REMOTE_B_HEARD, W_KERNEL_OF_A };

/* Whether the event can happen now */
static bool world_event(struct world *w, enum event e)
{
	/* nobody reads behind the stop */
	bool room = w->n_told < TOLD_MAX || w->stopped;

	switch (e) {
	case EV_WANT_NONE:
	case EV_WANT_KERNEL:
	case EV_WANT_REMOTE:
	case EV_WANT_SYNC:
	case EV_WANT_EMPTY:
	case EV_WANT_HEARD:
	case EV_WANT_HOSTS:
		if (w->stopped || w->name == wanted[e])
			return false;
		w->name = wanted[e];
		if (e != EV_WANT_NONE && e != EV_WANT_REMOTE && e != EV_WANT_HEARD)
			w->old_row = false;
		world_kick(w);
		return true;
	case EV_SEND:
	case EV_SEND_NOT_TAKEN:
		if (w->obj.state != ZFDB_DUE || w->n_asked == ASKED_MAX)
			return false;
		world_send(w, e == EV_SEND);
		return true;
	case EV_WORK:
	case EV_WORK_REFUSED:
	case EV_WORK_LOST:
	case EV_WORK_WRITE_LOST:
		if (!world_first(w, false) || !room)
			return false;
		world_work(w, &(struct path){
				      .no_writes = e == EV_WORK_REFUSED,
				      .fate = { e == EV_WORK_LOST ? FATE_LOST : FATE_ANSWERED,
						e == EV_WORK_WRITE_LOST ? FATE_DONE_AND_LOST
									: FATE_ANSWERED },
			      });
		return true;
	case EV_ANSWER:
		if (!world_first(w, true))
			return false;
		world_read_answer(w);
		return true;
	case EV_TOLD:
		if (!w->n_told || w->stopped)
			return false;
		world_read_told(w);
		return true;
	case EV_PAUSE_OVER:
		if (w->obj.state != ZFDB_HOLD)
			return false;
		world_time(w, w->obj.next_try);
		return true;
	case EV_START_OVER:
		if (w->start_over || w->stopped)
			return false;
		world_start_over(w);
		return true;
	case EV_HOST:
	case EV_ROW_GOES:
	case EV_ROW_ANSWERS:
		if (!w->lives || !room)
			return false;
		world_happens(w, e == EV_HOST	    ? CHANGE_HOST_C
				 : e == EV_ROW_GOES ? CHANGE_ROW_GOES
						    : CHANGE_ANSWERS);
		return true;
	case EV_SVI_ENDS:
		if (!w->lives || w->stopped)
			return false;
		world_svi_ends(w);
		return true;
	case EV_SVI_COMES:
		if (w->lives || w->stopped || w->n_asked == ASKED_MAX)
			return false;
		world_svi_comes(w);
		return true;
	case EV_STOP:
		if (w->stopped || w->n_asked == ASKED_MAX)
			return false;
		world_stop(w);
		return true;
	case EV_GIVEN_UP:
		if (w->stopped || (w->name != W_KERNEL && w->name != W_SYNC_A) ||
		    (krow_hosts(&w->row) && w->row.mac != A))
			return false;
		world_gives_up(w);
		return true;
	case EV_MAX:
		break;
	}
	return false;
}

/* What holds in every state */
static bool world_sound(const struct world *w)
{
	const struct zneigh_obj *obj = &w->obj;

	/* what sleeps has never sent, and nothing sleeps behind the start */
	if (obj->state == ZFDB_SETTLED && obj->asleep && (obj->sent_one || w->start_over))
		return false;
	/* what is done is not known any more */
	if (obj->given_up && (obj->state == ZFDB_SETTLED || obj->state == ZFDB_NONE))
		return false;
	/* one is out for the SVI of now, and the object waits for it */
	if (obj->state == ZFDB_OUT && !w->n_asked)
		return false;
	/* a row of zebra's has an object, or a message that makes one */
	if (w->lives && !w->stopped && obj->state == ZFDB_NONE && !w->n_told &&
	    krow_zebras(&w->row) && !row_right(&w->row, w->name))
		return false;
	return true;
}

/* All is sent, answered and read, and time goes by */
static bool world_drains(const struct world *from)
{
	struct world w = *from;
	unsigned int sent = w.sent;

	for (unsigned int i = 0; i < 60; i++) {
		if (world_event(&w, EV_WORK) || world_event(&w, EV_ANSWER) ||
		    world_event(&w, EV_TOLD) || world_event(&w, EV_SEND) ||
		    world_event(&w, EV_PAUSE_OVER))
			continue;
		/* a row nobody wants is left alone until the start is over */
		if (w.obj.state == ZFDB_SETTLED && w.obj.asleep && w.sent != sent && !w.stopped)
			return false;
		if (!world_event(&w, EV_START_OVER))
			break;
		sent = w.sent;
	}
	if (w.n_asked || (w.n_told && !w.stopped) || w.obj.state == ZFDB_DUE ||
	    w.obj.state == ZFDB_HOLD || w.obj.state == ZFDB_OUT)
		return false;
	if (!w.lives)
		return true;
	return w.behind_the_stop ||
	       row_right(&w.row, w.old_row && w.name == W_NONE ? W_NONE_NOT_A : w.name);
}

/* A state without what makes no difference: the time, the numbers of the operations */
struct canon {
	struct krow row, told[TOLD_MAX];
	struct {
		uint8_t name, svi_now, done, outcome, waited_for;
	} asked[ASKED_MAX];
	int64_t pause, next_try;
	uint8_t state, changed, asleep, stands, sent_one, last, sent_want, sent_mac, wrote[2];
	uint8_t name, start_over, lives, stopped, behind_the_stop, n_asked, n_told;
	uint8_t given_up, sent_not_a, old_row, sent_heard;
};

static uint64_t world_hash(const struct world *w)
{
	struct canon c;

	memset(&c, 0, sizeof(c));
	c.row = w->row;
	for (unsigned int i = 0; i < w->n_told; i++)
		c.told[i] = w->told[i];
	for (unsigned int i = 0; i < w->n_asked; i++) {
		c.asked[i].name = w->asked[i].name;
		c.asked[i].svi_now = w->asked[i].svi == w->svi;
		c.asked[i].done = w->asked[i].done;
		c.asked[i].outcome = w->asked[i].result.outcome;
		c.asked[i].waited_for = w->asked[i].request == w->obj.request;
	}
	if (w->obj.state != ZFDB_NONE) {
		c.pause = w->obj.pause;
		c.next_try = w->obj.pause ? w->obj.next_try - w->now : 0;
		c.state = w->obj.state;
		c.changed = w->obj.changed;
		c.asleep = w->obj.asleep;
		c.stands = w->obj.stands;
		c.sent_one = w->obj.sent_one;
		c.last = w->obj.last.outcome;
		c.sent_want = w->obj.sent.want;
		c.sent_mac = mac_number(&w->obj.sent.mac);
		c.sent_heard = w->obj.sent.heard;
		c.wrote[0] = mac_number(&w->obj.wrote[0]);
		c.wrote[1] = mac_number(&w->obj.wrote[1]);
		c.given_up = w->obj.given_up;
		c.sent_not_a = !is_zero_mac(&w->obj.sent.refused);
	}
	c.old_row = w->old_row;
	c.name = w->name;
	c.start_over = w->start_over;
	c.lives = w->lives;
	c.stopped = w->stopped;
	c.behind_the_stop = w->behind_the_stop;
	c.n_asked = w->n_asked;
	c.n_told = w->n_told;
	return ((uint64_t)jhash(&c, sizeof(c), 1) << 32 | jhash(&c, sizeof(c), 2)) | 1;
}

/* The states that were entered, each with how many events were still to come */
#define SEEN_SIZE (1U << 21)

static struct seen {
	uint64_t hash;
	uint8_t left;
} *seen;

static unsigned int walked_states, walked_orders;

static bool seen_before(uint64_t hash, uint8_t left, bool *new)
{
	unsigned int at = hash >> 20 & (SEEN_SIZE - 1);

	while (seen[at].hash && seen[at].hash != hash)
		at = (at + 1) & (SEEN_SIZE - 1);
	*new = !seen[at].hash;
	if (*new)
		assert(++walked_states < SEEN_SIZE / 2);
	else if (seen[at].left >= left)
		return true;
	seen[at] = (struct seen){ hash, left };
	return false;
}

static bool walk_events(const struct world *from, uint8_t left)
{
	bool new;

	walked_orders++;
	if (seen_before(world_hash(from), left, &new))
		return true;
	if (new && (!world_sound(from) || !world_drains(from)))
		return false;
	if (!left)
		return true;
	for (int e = 0; e < EV_MAX; e++) {
		struct world w = *from;

		if (!world_event(&w, e))
			continue;
		if (!walk_events(&w, left - 1)) {
			if (!quiet)
				printf("  event %d, %d to come\n", e, left - 1);
			return false;
		}
	}
	return true;
}

/* zebra starts, and has read the row that is there */
static struct world world_new(int found, enum wish_name name)
{
	struct world w = { .now = 1000000, .lives = true, .name = name };

	w.row = found_rows[found];
	if (w.row.there) {
		world_tell(&w);
		world_read_told(&w);
	}
	return w;
}

#define DEPTH 9

static bool objects_right(void)
{
	/* none, a host's, a remote leftover and a synchronized one */
	static const uint8_t starts[] = { 0, 3, 5, 14 };
	bool ok = true;

	walked_states = walked_orders = 0;
	seen = XCALLOC(MTYPE_TEST_STATES, SEEN_SIZE * sizeof(*seen));
	for (unsigned int i = 0; i < array_size(starts) && ok; i++) {
		struct world w = world_new(starts[i], W_NONE);

		ok = walk_events(&w, DEPTH);
		/* and behind the first operation */
		w = world_new(starts[i], W_SYNC_A);
		w.start_over = true;
		world_kick(&w);
		world_send(&w, true);
		ok = ok && walk_events(&w, DEPTH);
	}
	XFREE(MTYPE_TEST_STATES, seen);
	return ok;
}

/* ---- who has said the MAC of a synchronized row ---- */

/*
 * A row of a host of the segment, zebra's entry and what is under way between
 * them. Each MAC has the time at which somebody said it, a host by a message
 * that the row's MAC changes, the peer by a route.
 */
#define UNDER_WAY_MAX 5

struct under_way {
	bool answer;
	/* a host has put the MAC into the row, not a step of the row */
	bool host_says;
	/* nothing else was under way then */
	bool alone;
	uint8_t mac, over;
	uint16_t state;
	uint8_t said;
	uint32_t request;
};

struct saying {
	struct zneigh_obj obj;
	uint8_t row, entry;
	uint16_t state;
	bool peer;
	/* the time now, and that of the MAC of the row, the entry and what is sent */
	uint8_t now, row_said, entry_said, sent_said;
	/* the MAC this zebra has put last, and the one of its that the row's was put over, or 0 */
	uint8_t put, over;
	uint32_t requests;
	/* an operation is out, and was done */
	bool out, done;
	unsigned int n;
	/* the messages and the answers, in the order in which zebra reads them */
	struct under_way way[UNDER_WAY_MAX];
};

enum say {
	SAY_HOST_A,
	SAY_HOST_C,
	SAY_PEER_A,
	SAY_PEER_B,
	SAY_STEP,
	SAY_ANSWERS,
	SAY_SEND,
	SAY_WORK,
	SAY_ANSWER,
	SAY_READ,
	SAY_RESTART,
	SAY_MAX
};

static struct zneigh_wish saying_wish(const struct saying *w)
{
	const struct zneigh_facts facts = {
		.has_l2 = true,
		.kind = w->entry ? ZNEIGH_KIND_LOCAL : ZNEIGH_KIND_NONE,
		.peer_active = w->peer,
		.mac = mac_of(w->entry),
	};

	return zneigh_wish(&facts);
}

static void saying_step(struct saying *w, enum zfdb_event_kind kind)
{
	struct zneigh_event ev = { .kind = kind };

	if (fault == FAULT_ANSWER_HIDES_WHAT_WAS_TOLD)
		w->obj.told = false;
	ev.waits = true;
	ev.device_lives = true;
	ev.request = w->requests;
	ev.wish = saying_wish(w);
	ev.result.outcome = ZFDB_DEV_STANDS;
	if (!zneigh_step(&w->obj, &ev).send)
		return;
	w->sent_said = w->entry_said;
	w->out = true;
	w->done = false;
	ev.kind = ZFDB_EV_QUEUED;
	ev.request = ++w->requests;
	zneigh_step(&w->obj, &ev);
}

static void saying_told(struct saying *w, bool host_says)
{
	const struct zneigh_obj *obj = &w->obj;

	w->way[w->n] = (struct under_way){
		.host_says = host_says,
		.alone = !w->n && obj->state == ZFDB_SETTLED && !is_zero_mac(&obj->shown),
		.mac = w->row,
		.over = w->over,
		.state = w->state,
		.said = w->row_said,
	};
	w->n++;
}

/* false: the entry has something older now, or did not hear a host */
static bool saying_read(struct saying *w)
{
	const struct under_way first = w->way[0];
	const struct krow k = { true, false, true, false, RTPROT_ZEBRA, first.mac, first.state };
	const struct zneigh_facts facts = {
		.has_l2 = true,
		.kind = w->entry ? ZNEIGH_KIND_LOCAL : ZNEIGH_KIND_NONE,
		.peer_active = w->peer,
		.mac = mac_of(w->entry),
	};
	const struct zneigh_row row = read_row(&k);
	bool wrote = false;
	struct zneigh_wish wish;
	enum zneigh_news news;

	w->n--;
	memmove(w->way, w->way + 1, w->n * sizeof(w->way[0]));
	if (first.answer) {
		saying_step(w, ZFDB_EV_ANSWER);
		return true;
	}
	for (unsigned int i = 0; i < ZNEIGH_WROTE; i++)
		wrote |= mac_number(&w->obj.wrote[i]) == first.mac;
	news = news_of(&facts, &row, w->obj.state == ZFDB_NONE ? NULL : &w->obj);
	/* a host that has put it over the entry's MAC may be later than the peer, or not */
	if (news == ZNEIGH_NEWS_NOT_ACTIVE && first.mac != w->entry && !first.host_says &&
	    first.said < w->entry_said && first.over != w->entry)
		return false;
	if (news == ZNEIGH_NEWS_NONE && first.host_says && first.alone && !wrote && w->entry &&
	    first.said > w->entry_said)
		return false;
	if (news != ZNEIGH_NEWS_NONE && first.mac != w->entry) {
		w->entry = first.mac;
		w->entry_said = first.said;
		saying_step(w, ZFDB_EV_KICK);
	}
	wish = saying_wish(w);
	if (w->obj.state == ZFDB_NONE || !zneigh_as_wished(&row, &wish))
		saying_step(w, ZFDB_EV_KICK);
	zneigh_shown(&w->obj, &row);
	return true;
}

/* 0: it cannot happen now, -1: what it leads to is wrong */
static int saying_event(struct saying *w, enum say e)
{
	int mac;

	if (w->n == UNDER_WAY_MAX && e != SAY_READ && e != SAY_SEND)
		return 0;
	switch (e) {
	case SAY_HOST_A:
	case SAY_HOST_C:
		mac = e == SAY_HOST_A ? A : C;
		if (w->row == mac)
			return 0;
		if (w->row == w->put)
			w->over = w->put;
		w->row = mac;
		w->state = NUD_STALE;
		w->row_said = ++w->now;
		saying_told(w, true);
		return 1;
	case SAY_PEER_A:
	case SAY_PEER_B:
		mac = e == SAY_PEER_A ? A : B;
		if (w->entry == mac && w->peer)
			return 0;
		w->entry = mac;
		w->entry_said = ++w->now;
		w->peer = true;
		saying_step(w, ZFDB_EV_KICK);
		return 1;
	case SAY_STEP:
		w->state = w->state == NUD_STALE ? NUD_PROBE : NUD_STALE;
		saying_told(w, false);
		return 1;
	case SAY_ANSWERS:
		if (w->state == NUD_REACHABLE)
			return 0;
		w->state = NUD_REACHABLE;
		w->row_said = ++w->now;
		saying_told(w, false);
		return 1;
	case SAY_SEND:
		if (w->obj.state != ZFDB_DUE)
			return 0;
		saying_step(w, ZFDB_EV_SEND);
		return 1;
	case SAY_WORK:
		if (!w->out || w->done)
			return 0;
		w->done = true;
		mac = mac_number(&w->obj.sent.mac);
		w->put = mac;
		w->over = NO_MAC;
		if (mac == w->row)
			return 1;
		w->row = mac;
		w->state = NUD_STALE;
		w->row_said = w->sent_said;
		return 1;
	case SAY_ANSWER:
		if (!w->out || !w->done)
			return 0;
		w->out = false;
		w->way[w->n++] = (struct under_way){ .answer = true };
		return 1;
	case SAY_READ:
		if (!w->n)
			return 0;
		return saying_read(w) ? 1 : -1;
	case SAY_RESTART:
		/* another zebra, which reads the row that is there */
		if (w->obj.state == ZFDB_NONE)
			return 0;
		*w = (struct saying){
			.row = w->row, .state = w->state, .now = w->now, .row_said = w->row_said
		};
		saying_told(w, false);
		return 1;
	case SAY_MAX:
		break;
	}
	return 0;
}

/* All is sent, answered and read: the row has the MAC of the entry */
static bool saying_drains(const struct saying *from)
{
	struct saying w = *from;
	int happened = 1;

	for (unsigned int i = 0; i < 40 && happened; i++) {
		happened = 0;
		for (int e = SAY_SEND; e <= SAY_READ && !happened; e++)
			happened = saying_event(&w, e);
		if (happened < 0)
			return false;
	}
	return !happened && (!w.peer || w.row == w.entry);
}

/* The order of the times counts, not the times */
static uint8_t rank_of(const struct saying *w, uint8_t said)
{
	const uint8_t own[] = { w->row_said, w->entry_said, w->sent_said };
	uint64_t below = 0;

	for (unsigned int i = 0; i < array_size(own); i++)
		if (own[i] < said)
			below |= 1ULL << own[i];
	for (unsigned int i = 0; i < w->n; i++)
		if (w->way[i].said < said)
			below |= 1ULL << w->way[i].said;
	return __builtin_popcountll(below);
}

static uint64_t saying_hash(const struct saying *w)
{
	struct {
		uint8_t row, entry, state, peer, out, done, n, row_said, entry_said, sent_said;
		uint8_t put, over, told, obj[6], macs[4];
		uint8_t way[UNDER_WAY_MAX][7];
	} c;

	memset(&c, 0, sizeof(c));
	c.row = w->row;
	c.entry = w->entry;
	c.state = w->state;
	c.peer = w->peer;
	c.out = w->out;
	c.done = w->done;
	c.n = w->n;
	c.row_said = rank_of(w, w->row_said);
	c.entry_said = rank_of(w, w->entry_said);
	c.sent_said = rank_of(w, w->sent_said);
	c.put = w->put;
	c.over = w->over;
	c.told = w->obj.told;
	c.obj[0] = w->obj.state;
	c.obj[1] = w->obj.changed;
	c.obj[2] = w->obj.asleep;
	c.obj[3] = w->obj.stands;
	c.obj[4] = w->obj.sent_one;
	c.obj[5] = w->obj.sent.want;
	c.macs[0] = mac_number(&w->obj.shown);
	c.macs[1] = mac_number(&w->obj.wrote[0]);
	c.macs[2] = mac_number(&w->obj.wrote[1]);
	c.macs[3] = mac_number(&w->obj.sent.mac);
	for (unsigned int i = 0; i < w->n; i++) {
		c.way[i][0] = w->way[i].answer;
		c.way[i][1] = w->way[i].host_says;
		c.way[i][2] = w->way[i].alone;
		c.way[i][3] = w->way[i].mac;
		c.way[i][4] = w->way[i].state;
		c.way[i][5] = rank_of(w, w->way[i].said);
		c.way[i][6] = w->way[i].over;
	}
	return ((uint64_t)jhash(&c, sizeof(c), 1) << 32 | jhash(&c, sizeof(c), 2)) | 1;
}

static bool walk_sayings(const struct saying *from, uint8_t left)
{
	bool new;
	int ret;

	if (seen_before(saying_hash(from), left, &new))
		return true;
	if (new && !saying_drains(from))
		return false;
	for (int e = 0; left && e < SAY_MAX; e++) {
		struct saying w = *from;

		ret = saying_event(&w, e);
		if (ret < 0 || (ret && !walk_sayings(&w, left - 1))) {
			if (!quiet)
				printf("  event %d, %d to come\n", e, left - 1);
			return false;
		}
	}
	return true;
}

static unsigned int walked_sayings;

static bool sayings_right(void)
{
	/* an earlier zebra's row is there */
	struct saying w = { .row = A, .state = NUD_STALE, .now = 1, .row_said = 1 };
	bool ok;

	walked_states = 0;
	seen = XCALLOC(MTYPE_TEST_STATES, SEEN_SIZE * sizeof(*seen));
	saying_told(&w, false);
	ok = walk_sayings(&w, 9);
	XFREE(MTYPE_TEST_STATES, seen);
	walked_sayings = walked_states;
	return ok;
}

/* ---- a host that comes with the address of one elsewhere ---- */

/*
 * A row that the kernel keeps for a host elsewhere, zebra's entry and what is
 * under way between them. The peers' route binds the address to MAC A or C. The
 * hosts with MAC B and D speak at a port here or at another node.
 */
struct claim_way {
	bool answer;
	/* the host has put its MAC into the row, not a step of the row */
	bool said;
	/* nothing else was under way then */
	bool alone;
	struct krow row;
	struct zfdb_dev_result result;
};

struct claim {
	struct zneigh_obj obj;
	struct krow row;
	/* the entry, the MAC of the route and whether B and D are at a port here */
	enum zneigh_kind kind;
	/* the entry's host has answered: bgpd has it */
	bool active;
	uint8_t entry, route;
	bool here;
	int64_t now;
	uint32_t requests;
	/* an operation is out, and was done */
	bool out, done;
	struct zfdb_dev_result result;
	unsigned int n;
	/* the messages and the answers, in the order in which zebra reads them */
	struct claim_way way[UNDER_WAY_MAX];
};

enum claim_event {
	CLAIM_SPEAKS,
	CLAIM_OTHER_SPEAKS,
	CLAIM_MOVES,
	CLAIM_ROUTE,
	CLAIM_STEP,
	CLAIM_ANSWERS,
	CLAIM_FAILS,
	CLAIM_WORK_REFUSED,
	CLAIM_SEND,
	CLAIM_WORK,
	CLAIM_ANSWER,
	CLAIM_READ,
	CLAIM_PAUSE_OVER,
	CLAIM_MAX
};

static struct zneigh_facts claim_facts(const struct claim *w, uint8_t said)
{
	return (struct zneigh_facts){
		.has_l2 = true,
		.known = true,
		.kernel_vouches = true,
		.kind = w->kind,
		.mac = mac_of(w->entry),
		.said_here = w->here && (said == B || said == D),
		.active = w->active,
		.claimed = w->kind == ZNEIGH_KIND_LOCAL && !w->active,
		.given_up = w->obj.given_up,
		.refused_mac = w->obj.noted,
	};
}

static struct zneigh_wish claim_wish(const struct claim *w)
{
	const struct zneigh_facts facts = claim_facts(w, NO_MAC);

	return zneigh_wish(&facts);
}

static void claim_step(struct claim *w, enum zfdb_event_kind kind,
		       const struct zfdb_dev_result *result)
{
	struct zneigh_event ev = { .kind = kind };

	ev.now = w->now;
	ev.waits = true;
	ev.device_lives = true;
	ev.start_over = true;
	ev.request = w->requests;
	ev.wish = claim_wish(w);
	if (result)
		ev.result = *result;
	if (!zneigh_step(&w->obj, &ev).send)
		return;
	w->out = true;
	w->done = false;
	ev.kind = ZFDB_EV_QUEUED;
	ev.request = ++w->requests;
	zneigh_step(&w->obj, &ev);
}

static void claim_told(struct claim *w, bool said, bool alone)
{
	w->way[w->n++] = (struct claim_way){ .said = said, .alone = alone, .row = w->row };
}

static void claim_done(struct claim *w, bool refused)
{
	const struct path path = { .no_writes = refused };
	struct trace t = operate_wish(&w->row, w->obj.sent, &path);

	w->done = true;
	w->result = t.result;
	if (t.deleted) {
		struct krow row = w->row;

		w->row = (struct krow){};
		claim_told(w, false, false);
		w->row = row;
	}
}

/* false: the entry has a host that is not here, or did not hear one that is */
static bool claim_read(struct claim *w)
{
	const struct claim_way first = w->way[0];
	const struct zneigh_facts facts = claim_facts(w, first.row.mac);
	const struct zneigh_row row = read_row(&first.row);
	struct zneigh_wish wish;
	enum zneigh_news news;
	bool host;

	w->n--;
	memmove(w->way, w->way + 1, w->n * sizeof(w->way[0]));
	if (first.answer) {
		claim_step(w, ZFDB_EV_ANSWER, &first.result);
		return true;
	}
	news = news_of(&facts, &row, w->obj.state == ZFDB_NONE ? NULL : &w->obj);
	host = news == ZNEIGH_NEWS_ANSWERED || news == ZNEIGH_NEWS_NOT_ACTIVE;
	if (host && krow_marked(&first.row) &&
	    !(first.said && (first.row.mac == B || first.row.mac == D) && w->here &&
	      w->kind == ZNEIGH_KIND_REMOTE))
		return false;
	/* bgpd hears of a host that claims the address with its answer, never before */
	if (news == ZNEIGH_NEWS_ANSWERED && w->kind == ZNEIGH_KIND_LOCAL && !w->active &&
	    first.row.state != NUD_REACHABLE)
		return false;
	if (!host && first.said && first.alone && w->here && w->kind == ZNEIGH_KIND_REMOTE)
		return false;
	if (host)
		w->active = news == ZNEIGH_NEWS_ANSWERED;
	if (host && (w->kind != ZNEIGH_KIND_LOCAL || w->entry != first.row.mac)) {
		w->kind = ZNEIGH_KIND_LOCAL;
		w->entry = first.row.mac;
		claim_step(w, ZFDB_EV_KICK, NULL);
	} else if (news == ZNEIGH_NEWS_GONE && w->kind == ZNEIGH_KIND_LOCAL) {
		/* the peers' route is there again */
		w->kind = ZNEIGH_KIND_REMOTE;
		w->entry = w->route;
		w->active = false;
		claim_step(w, ZFDB_EV_KICK, NULL);
	}
	wish = claim_wish(w);
	if (!zneigh_as_wished(&row, &wish) ||
	    (w->obj.state == ZFDB_NONE && krow_marked(&first.row)))
		claim_step(w, ZFDB_EV_KICK, NULL);
	if (w->obj.state != ZFDB_NONE)
		zneigh_shown(&w->obj, &row);
	return true;
}

/* 0: it cannot happen now, -1: what it leads to is wrong */
static int claim_event(struct claim *w, enum claim_event e)
{
	const struct ethaddr had = mac_of(w->entry);
	const uint8_t mac = e == CLAIM_SPEAKS ? B : D;
	bool host = krow_hosts(&w->row), alone;

	/* an operation that is done can tell of a delete, and has an answer */
	if (w->n + 2 > UNDER_WAY_MAX && e != CLAIM_READ && e != CLAIM_SEND && e != CLAIM_ANSWER)
		return 0;
	switch (e) {
	case CLAIM_SPEAKS:
	case CLAIM_OTHER_SPEAKS:
		if ((w->row.there && w->row.mac == mac) ||
		    (krow_marked(&w->row) && !krow_kept_remote(&w->row)))
			return 0;
		alone = !w->n && w->obj.state == ZFDB_SETTLED && krow_kept_remote(&w->row) &&
			mac_number(&w->obj.shown) == w->row.mac;
		w->row.there = true;
		w->row.mac = mac;
		w->row.state = NUD_STALE;
		claim_told(w, true, alone);
		return 1;
	case CLAIM_MOVES:
		w->here = !w->here;
		return 1;
	case CLAIM_ROUTE:
		w->route = w->route == A ? C : A;
		host = w->kind == ZNEIGH_KIND_LOCAL;
		w->kind = ZNEIGH_KIND_REMOTE;
		w->entry = w->route;
		w->active = false;
		claim_step(w, ZFDB_EV_KICK, NULL);
		if (host)
			zneigh_give_up(&w->obj, &had);
		return 1;
	case CLAIM_STEP:
		if (!w->row.there)
			return 0;
		w->row.state = w->row.state == NUD_STALE ? NUD_PROBE : NUD_STALE;
		claim_told(w, false, false);
		return 1;
	case CLAIM_ANSWERS:
		if (!w->row.there || w->row.state == NUD_REACHABLE)
			return 0;
		w->row.state = NUD_REACHABLE;
		claim_told(w, false, false);
		return 1;
	case CLAIM_FAILS:
		if (!host || w->row.state != NUD_PROBE)
			return 0;
		w->row = (struct krow){};
		claim_told(w, false, false);
		return 1;
	case CLAIM_WORK_REFUSED:
	case CLAIM_WORK:
		if (!w->out || w->done)
			return 0;
		claim_done(w, e == CLAIM_WORK_REFUSED);
		return 1;
	case CLAIM_SEND:
		if (w->obj.state != ZFDB_DUE)
			return 0;
		claim_step(w, ZFDB_EV_SEND, NULL);
		return 1;
	case CLAIM_ANSWER:
		if (!w->out || !w->done)
			return 0;
		w->out = false;
		w->way[w->n++] = (struct claim_way){ .answer = true, .result = w->result };
		return 1;
	case CLAIM_READ:
		if (!w->n)
			return 0;
		return claim_read(w) ? 1 : -1;
	case CLAIM_PAUSE_OVER:
		if (w->obj.state != ZFDB_HOLD)
			return 0;
		w->now = MAX(w->now, w->obj.next_try);
		claim_step(w, ZFDB_EV_PAUSE_OVER, NULL);
		return 1;
	case CLAIM_MAX:
		break;
	}
	return 0;
}

/* All is sent, answered and read */
static bool claim_settles(struct claim *w)
{
	int happened = 1;

	for (unsigned int i = 0; i < 60 && happened; i++) {
		happened = 0;
		for (int e = CLAIM_SEND; e <= CLAIM_PAUSE_OVER && !happened; e++)
			happened = claim_event(w, e);
		if (happened < 0)
			return false;
	}
	return !happened;
}

/*
 * A host elsewhere has a row that the kernel keeps, one here that has answered
 * has the kernel's own.
 */
static bool claim_end_right(const struct claim *w)
{
	if (w->kind == ZNEIGH_KIND_REMOTE)
		return krow_kept_remote(&w->row) && w->row.mac == w->entry;
	return w->active && krow_hosts(&w->row) && w->row.mac == w->entry;
}

/*
 * Where it ends. A host here lost the address to nobody. While one has only
 * claimed it the kernel is asking, and what comes of that ends right.
 */
static bool claim_drains(const struct claim *from)
{
	struct claim w = *from, answers, fails;
	bool stays = w.kind == ZNEIGH_KIND_LOCAL && w.row.there;

	for (unsigned int i = 0; i < w.n; i++)
		stays = stays && (w.way[i].answer || w.way[i].row.there);
	if (!claim_settles(&w) || (stays && w.kind != ZNEIGH_KIND_LOCAL))
		return false;
	if (w.kind == ZNEIGH_KIND_REMOTE || w.active)
		return claim_end_right(&w);
	if (!krow_hosts(&w.row) || w.row.state != NUD_PROBE)
		return false;
	answers = fails = w;
	return claim_event(&answers, CLAIM_ANSWERS) > 0 && claim_settles(&answers) &&
	       answers.active && claim_end_right(&answers) &&
	       claim_event(&fails, CLAIM_FAILS) > 0 && claim_settles(&fails) &&
	       fails.kind == ZNEIGH_KIND_REMOTE && claim_end_right(&fails);
}

static uint64_t claim_hash(const struct claim *w)
{
	struct {
		struct krow row, told[UNDER_WAY_MAX];
		int64_t pause;
		uint8_t kind, entry, route, here, out, done, outcome, n, active, obj[12], macs[5];
		uint8_t way[UNDER_WAY_MAX][4];
	} c;

	memset(&c, 0, sizeof(c));
	c.row = w->row;
	c.pause = w->obj.pause;
	c.kind = w->kind;
	c.entry = w->entry;
	c.route = w->route;
	c.here = w->here;
	c.out = w->out;
	c.done = w->done;
	c.outcome = w->done ? w->result.outcome : 0;
	c.n = w->n;
	c.active = w->active;
	c.obj[11] = w->obj.sent.ask;
	c.obj[0] = w->obj.state;
	c.obj[1] = w->obj.changed;
	c.obj[2] = w->obj.asleep;
	c.obj[3] = w->obj.stands;
	c.obj[4] = w->obj.sent_one;
	c.obj[5] = w->obj.sent.want;
	c.obj[6] = w->obj.told;
	c.obj[7] = w->obj.given_up;
	c.obj[8] = w->obj.last.outcome;
	c.obj[9] = !is_zero_mac(&w->obj.sent.refused);
	c.obj[10] = w->obj.next_try > w->now;
	c.macs[0] = mac_number(&w->obj.shown);
	c.macs[1] = mac_number(&w->obj.wrote[0]);
	c.macs[2] = mac_number(&w->obj.wrote[1]);
	c.macs[3] = mac_number(&w->obj.sent.mac);
	c.macs[4] = mac_number(&w->obj.noted);
	for (unsigned int i = 0; i < w->n; i++) {
		c.told[i] = w->way[i].row;
		c.way[i][0] = w->way[i].answer;
		c.way[i][1] = w->way[i].said;
		c.way[i][2] = w->way[i].alone;
		c.way[i][3] = w->way[i].result.outcome;
	}
	return ((uint64_t)jhash(&c, sizeof(c), 1) << 32 | jhash(&c, sizeof(c), 2)) | 1;
}

static bool walk_claims(const struct claim *from, uint8_t left)
{
	bool new;
	int ret;

	if (seen_before(claim_hash(from), left, &new))
		return true;
	if (new && !claim_drains(from)) {
		if (!quiet)
			printf("  the end is wrong\n");
		return false;
	}
	for (int e = 0; left && e < CLAIM_MAX; e++) {
		struct claim w = *from;

		ret = claim_event(&w, e);
		if (ret < 0 || (ret && !walk_claims(&w, left - 1))) {
			if (!quiet)
				printf("  event %d, %d to come\n", e, left - 1);
			return false;
		}
	}
	return true;
}

static unsigned int walked_claims;

static bool claims_right(void)
{
	/* the route has come, and its row was written */
	struct claim w = { .now = 1000000, .kind = ZNEIGH_KIND_REMOTE, .entry = A, .route = A };
	bool ok;

	walked_states = 0;
	seen = XCALLOC(MTYPE_TEST_STATES, SEEN_SIZE * sizeof(*seen));
	claim_step(&w, ZFDB_EV_KICK, NULL);
	ok = walk_claims(&w, 11);
	XFREE(MTYPE_TEST_STATES, seen);
	walked_claims = walked_states;
	return ok;
}

/* ---- sequences that are written down ---- */

/* ---- a host that comes back with the MAC its row has ---- */

/*
 * The host has MAC A, and so has the peers' route. While there is a row with A
 * its request changes nothing in it, and the kernel tells nobody. zebra hears of
 * the MAC alone: the bridge has it at a port here.
 */
struct back_way {
	bool answer;
	/* the MAC has come to a port here or has gone */
	bool mac;
	bool here;
	struct krow row;
	struct zfdb_dev_result result;
};

struct back {
	struct zneigh_obj obj;
	struct krow row;
	enum zneigh_kind kind;
	/* bgpd has the host */
	bool active;
	/* the peers have the address, and the MAC as a static one */
	bool route, bound;
	/* it has been a static one: the host here is promised nothing any more */
	bool was_static;
	/* the host is behind a port here, and what zebra has read of that */
	bool at, here;
	/* the kernel knows the mark, and the host answers when it is asked */
	bool vouches, answers;
	/*
	 * the host has no address until it asks for its gateway. A question of zebra's has
	 * ended without an answer, and it may be asked once more
	 */
	bool late, may_ask;
	/*
	 * the kernel asks because zebra wrote the row so, not for a packet, and the host has
	 * asked for its gateway behind the last question
	 */
	bool ours, behind;
	/* it has asked for its gateway since it came, and it has ever said its address */
	bool said, known;
	int64_t now;
	uint32_t requests;
	/* an operation is out, was done, and was sent without the MAC being here */
	bool out, done, blind;
	/* one that was sent with the MAC being here has taken the row away */
	bool took;
	/* it was sent for a host that zebra has as its own, and a rule for that is broken */
	bool own, broke;
	struct zfdb_dev_result result;
	unsigned int n;
	struct back_way way[UNDER_WAY_MAX];
};

enum back_event {
	BACK_COMES,
	BACK_GOES,
	BACK_ROUTE_COMES,
	BACK_ROUTE_GOES,
	/* the route's MAC is a static one now, or no longer */
	BACK_BINDS,
	BACK_SPEAKS,
	BACK_USED,
	/* what comes of the kernel's question */
	BACK_ASKED,
	/* a late host has its address behind the last question, and nobody has asked again */
	BACK_ASKED_BEFORE,
	/* the row is told while the kernel asks: the table is read, or a program has changed it */
	BACK_HEARD_ASKED,
	BACK_SEND,
	BACK_WORK_REFUSED,
	BACK_WORK,
	BACK_ANSWER,
	BACK_READ,
	BACK_PAUSE_OVER,
	BACK_MAX
};

static struct zneigh_facts back_facts(const struct back *w, const struct ethaddr *left)
{
	struct zneigh_facts facts = {
		.has_l2 = true,
		.known = true,
		.kernel_vouches = w->vouches,
		.kind = w->kind,
		.active = w->active,
		.given_up = w->obj.given_up,
		.refused_mac = w->obj.noted,
	};

	if (w->kind == ZNEIGH_KIND_NONE)
		facts.left_mac = *left;
	else
		facts.mac = mac_of(A);
	facts.here = w->here && (w->kind == ZNEIGH_KIND_REMOTE || mac_number(&facts.left_mac) == A);
	if (fault == FAULT_MAC_HERE_IS_NO_NEWS ||
	    (fault == FAULT_ROW_STAYS_THE_ROUTES && w->kind == ZNEIGH_KIND_REMOTE))
		facts.here = false;
	facts.peers_mac = w->bound && w->kind == ZNEIGH_KIND_REMOTE;
	facts.bound = facts.peers_mac;
	if (fault == FAULT_MAC_SEEN_IS_MAC_HERE)
		facts.peers_mac = false;
	return facts;
}

static struct zneigh_wish back_wish(const struct back *w, const struct ethaddr *left)
{
	const struct zneigh_facts facts = back_facts(w, left);
	struct zneigh_wish wish = zneigh_wish(&facts);

	zneigh_wish_seen(&wish, &facts, w->obj.state != ZFDB_NONE ? &w->obj : NULL);
	if (fault == FAULT_ASKED_ONCE_ALONE)
		wish.again = false;
	return wish;
}

static void back_step(struct back *w, enum zfdb_event_kind kind,
		      const struct zfdb_dev_result *result)
{
	struct zneigh_event ev = { .kind = kind };

	ev.now = w->now;
	ev.waits = true;
	ev.device_lives = true;
	ev.start_over = true;
	ev.request = w->requests;
	ev.wish = back_wish(w, &w->obj.shown);
	if (result)
		ev.result = *result;
	if (fault == FAULT_END_BEFORE_THE_RESULT && kind == ZFDB_EV_ANSWER)
		w->obj.ended = false;
	if (!zneigh_step(&w->obj, &ev).send)
		return;
	w->blind = !w->here;
	w->own = w->kind == ZNEIGH_KIND_LOCAL;
	w->out = true;
	w->done = false;
	ev.kind = ZFDB_EV_QUEUED;
	ev.request = ++w->requests;
	zneigh_step(&w->obj, &ev);
}

/* The tables have changed: a row that nothing was written for is looked at for a row alone */
static void back_kick(struct back *w)
{
	const struct zneigh_wish wish = back_wish(w, &w->obj.shown);

	if (w->obj.state != ZFDB_NONE || wish.want == ZNEIGH_WANT_REMOTE)
		back_step(w, ZFDB_EV_KICK, NULL);
}

static void back_entry(struct back *w, enum zneigh_kind kind, bool active)
{
	const struct ethaddr mac = mac_of(A);
	enum zneigh_kind was = w->kind;

	w->kind = kind;
	w->active = active;
	/* bgpd is told of a host that nobody has heard */
	w->broke = w->broke || (kind == ZNEIGH_KIND_LOCAL && active && !w->known);
	if (was == kind)
		return;
	if (was != ZNEIGH_KIND_LOCAL || kind != ZNEIGH_KIND_REMOTE) {
		back_kick(w);
		return;
	}
	back_step(w, ZFDB_EV_KICK, NULL);
	zneigh_give_up(&w->obj, &mac);
}

static void back_told(struct back *w)
{
	w->way[w->n++] = (struct back_way){ .row = w->row };
}

static void back_done(struct back *w, bool refused)
{
	const struct path path = { .no_writes = refused };
	const bool marked = krow_marked(&w->row);
	const uint16_t state = w->row.state;
	struct trace t = operate_wish(&w->row, w->obj.sent, &path);

	if (state != NUD_PROBE) {
		w->ours = w->row.state == NUD_PROBE;
		w->behind = false;
	}
	/* the kernel has resolved nothing by itself here */
	if (w->late && w->row.state == NUD_INCOMPLETE && state != NUD_INCOMPLETE) {
		w->broke = w->broke || !w->may_ask;
		w->may_ask = false;
	}
	w->done = true;
	w->result = t.result;
	/* a row whose mark the kernel does not let go is not written by the operation */
	w->broke = w->broke || (w->own && (t.deleted || (!marked && krow_marked(&w->row))));
	if (t.deleted) {
		struct krow row = w->row;

		/* the bridge's message was still to be read: the word went with the row */
		if (w->blind)
			w->said = false;
		else
			w->took = true;
		w->row = (struct krow){};
		back_told(w);
		w->row = row;
	}
}

static void back_read_mac(struct back *w, bool here)
{
	w->here = here;
	switch (w->kind) {
	case ZNEIGH_KIND_REMOTE:
		back_kick(w);
		break;
	case ZNEIGH_KIND_LOCAL:
		w->active = here;
		/* the MAC is elsewhere, and the peers' route has the address again */
		if (!here && w->route)
			back_entry(w, ZNEIGH_KIND_REMOTE, false);
		break;
	case ZNEIGH_KIND_NONE:
		break;
	}
}

static void back_read(struct back *w)
{
	const struct back_way first = w->way[0];
	const struct zneigh_row row = read_row(&first.row);
	const struct zneigh_facts facts = back_facts(w, &row.mac);
	struct zneigh_wish wish;
	bool known;

	w->n--;
	memmove(w->way, w->way + 1, w->n * sizeof(w->way[0]));
	if (first.answer) {
		back_step(w, ZFDB_EV_ANSWER, &first.result);
		return;
	}
	if (first.mac) {
		back_read_mac(w, first.here);
		return;
	}
	switch (news_of(&facts, &row, w->obj.state == ZFDB_NONE ? NULL : &w->obj)) {
	case ZNEIGH_NEWS_ANSWERED:
	case ZNEIGH_NEWS_NOT_ACTIVE:
		/* also while the route of the address alone says that the MAC is static */
		back_entry(w, ZNEIGH_KIND_LOCAL, w->here);
		break;
	case ZNEIGH_NEWS_GONE:
		if (w->kind == ZNEIGH_KIND_LOCAL)
			back_entry(w, w->route ? ZNEIGH_KIND_REMOTE : ZNEIGH_KIND_NONE, false);
		break;
	/* no host here is one that others can speak for */
	case ZNEIGH_NEWS_NO_ANSWER:
		assert(!"a missing answer");
		break;
	case ZNEIGH_NEWS_NONE:
		break;
	}
	known = w->obj.state != ZFDB_NONE;
	if (known)
		zneigh_shown(&w->obj, &row);
	wish = back_wish(w, w->obj.state != ZFDB_NONE ? &w->obj.shown : &row.mac);
	/* as zneigh_table_heard() */
	if (zneigh_as_wished(&row, &wish) && !wish.again && zneigh_is_over(&w->obj)) {
		back_step(w, ZFDB_EV_DEVICE_ENDED, NULL);
	} else if (!zneigh_as_wished(&row, &wish) || wish.again ||
		   (w->obj.state == ZFDB_NONE && krow_marked(&first.row))) {
		back_step(w, ZFDB_EV_KICK, NULL);
		if (!known)
			zneigh_shown(&w->obj, &row);
	}
}

/* A peer can say that the MAC is a static one */
static bool walks_static;

/* false: it cannot happen now */
static bool back_event(struct back *w, enum back_event e)
{
	bool valid = w->row.there && state_has_mac(w->row.state);
	bool answered;

	/* an operation that is done can tell of a delete, and has an answer */
	if (w->n + 2 > UNDER_WAY_MAX && e != BACK_READ && e != BACK_SEND && e != BACK_ANSWER)
		return false;
	switch (e) {
	case BACK_COMES:
	case BACK_GOES:
		if (w->at == (e == BACK_COMES))
			return false;
		w->at = !w->at;
		w->said = w->behind = false;
		w->way[w->n++] = (struct back_way){ .mac = true, .here = w->at };
		return true;
	case BACK_ROUTE_COMES:
		if (w->route)
			return false;
		w->route = true;
		/* a host here that has answered is newer than the route */
		if (w->kind == ZNEIGH_KIND_LOCAL && w->here)
			return true;
		back_entry(w, ZNEIGH_KIND_REMOTE, false);
		return true;
	case BACK_ROUTE_GOES:
		if (!w->route)
			return false;
		w->route = false;
		w->bound = false;
		if (w->kind == ZNEIGH_KIND_REMOTE)
			back_entry(w, ZNEIGH_KIND_NONE, false);
		return true;
	case BACK_BINDS:
		if (!w->route || !walks_static)
			return false;
		w->bound = !w->bound;
		w->was_static = true;
		/* a static MAC takes the address from the host here, whatever is newer */
		if (w->bound && w->kind == ZNEIGH_KIND_LOCAL)
			back_entry(w, ZNEIGH_KIND_REMOTE, false);
		else
			back_kick(w);
		return true;
	case BACK_SPEAKS:
		if (!w->at || w->said)
			return false;
		w->said = true;
		w->known = true;
		w->behind = valid && w->row.state == NUD_PROBE && w->ours;
		if (valid)
			return true;
		w->row.there = true;
		w->row.mac = A;
		w->row.state = NUD_STALE;
		back_told(w);
		return true;
	case BACK_USED:
		if (!valid || w->row.state != NUD_STALE)
			return false;
		w->row.state = NUD_PROBE;
		w->ours = false;
		back_told(w);
		return true;
	case BACK_ASKED:
	case BACK_ASKED_BEFORE:
		if (e == BACK_ASKED_BEFORE && (!w->late || !w->behind || w->row.synced || !valid))
			return false;
		if (!w->row.there || (w->row.state != NUD_PROBE && w->row.state != NUD_INCOMPLETE))
			return false;
		answered = w->at && w->answers && (!w->late || w->said) && e == BACK_ASKED;
		w->known |= answered;
		w->behind = false;
		if (answered) {
			w->row.mac = A;
			w->row.state = NUD_REACHABLE;
		} else if (w->row.synced) {
			w->row.state = NUD_STALE;
		} else {
			w->may_ask = w->row.state == NUD_PROBE;
			w->row = (struct krow){ .there = w->late,
						.state = w->late ? NUD_FAILED : NUD_NONE };
		}
		back_told(w);
		return true;
	case BACK_HEARD_ASKED:
		if (!valid || w->row.state != NUD_PROBE)
			return false;
		back_told(w);
		return true;
	case BACK_WORK_REFUSED:
	case BACK_WORK:
		if (!w->out || w->done)
			return false;
		back_done(w, e == BACK_WORK_REFUSED);
		return true;
	case BACK_SEND:
		if (w->obj.state != ZFDB_DUE)
			return false;
		back_step(w, ZFDB_EV_SEND, NULL);
		return true;
	case BACK_ANSWER:
		if (!w->out || !w->done)
			return false;
		w->out = false;
		w->way[w->n++] = (struct back_way){ .answer = true, .result = w->result };
		return true;
	case BACK_READ:
		if (!w->n)
			return false;
		back_read(w);
		return true;
	case BACK_PAUSE_OVER:
		if (w->obj.state != ZFDB_HOLD)
			return false;
		w->now = MAX(w->now, w->obj.next_try);
		back_step(w, ZFDB_EV_PAUSE_OVER, NULL);
		return true;
	case BACK_MAX:
		break;
	}
	return false;
}

/* All is read, sent and answered, and the kernel's questions too */
static bool back_settles(struct back *w)
{
	static const uint8_t order[] = { BACK_READ,   BACK_SEND,       BACK_WORK,
					 BACK_ANSWER, BACK_PAUSE_OVER, BACK_ASKED };
	bool happened = true;

	for (unsigned int i = 0; i < 80 && happened; i++) {
		happened = false;
		for (unsigned int at = 0; at < array_size(order) && !happened; at++)
			happened = back_event(w, order[at]);
	}
	return !happened;
}

/*
 * Where it ends if no peer has called the MAC a static one. A host that has asked
 * for its gateway once since it came, and that answers, has the address here,
 * whatever row its request has met and whether a route stands or not. zebra has a
 * row there for a route alone, and only while no port here has the MAC. No
 * operation that knew that one has it took the row away.
 */
static bool back_promise_kept(const struct back *w)
{
	if (w->took)
		return false;
	return !w->said || !w->at || !w->answers || (w->kind == ZNEIGH_KIND_LOCAL && w->active);
}

/*
 * Where it ends in any case: the row of a route is zebra's while its MAC is static
 * or at no port here, and nothing of zebra's is left behind for anybody else. The
 * row of a host that zebra has as its own is the kernel's, and no operation for it
 * wrote one of zebra's or took it away. bgpd was told of no host that has said nothing.
 */
static bool back_is_safe(const struct back *w)
{
	bool heard = w->vouches && !w->bound;

	if (w->broke)
		return false;
	switch (w->kind) {
	case ZNEIGH_KIND_REMOTE:
		if (!w->route)
			return false;
		if (w->here && !w->bound)
			break;
		return krow_zebras(&w->row) && w->row.learned && w->row.mac == A &&
		       w->row.synced == heard;
	case ZNEIGH_KIND_LOCAL:
		return krow_hosts(&w->row);
	case ZNEIGH_KIND_NONE:
		if (w->route)
			return false;
		break;
	}
	return !krow_marked(&w->row);
}

static bool back_drains(const struct back *from)
{
	struct back w = *from;

	/* the other walk has these */
	if (walks_static && !w.was_static)
		return true;
	if (!w.was_static && w.took)
		return false;
	return back_settles(&w) && back_is_safe(&w) && (w.was_static || back_promise_kept(&w));
}

static uint64_t back_hash(const struct back *w)
{
	struct {
		struct krow row, told[UNDER_WAY_MAX];
		int64_t pause;
		uint8_t kind, active, route, bound, was_static, at, here, said, out, done, outcome,
			n, obj[14], macs[4];
		uint8_t way[UNDER_WAY_MAX][4];
	} c;

	memset(&c, 0, sizeof(c));
	c.row = w->row;
	c.pause = w->obj.pause;
	c.kind = w->kind;
	c.active = w->active;
	c.route = w->route;
	c.bound = w->bound;
	c.was_static = w->was_static;
	c.at = w->at;
	c.here = w->here;
	c.said = w->said;
	c.out = w->out;
	c.done = w->done;
	c.outcome = w->done ? w->result.outcome : 0;
	c.n = w->n;
	c.obj[0] = w->obj.state;
	c.obj[1] = w->obj.changed;
	c.obj[2] = w->obj.asleep;
	c.obj[3] = w->obj.stands;
	c.obj[4] = w->obj.sent_one;
	c.obj[5] = w->obj.sent.want;
	c.obj[6] = w->obj.told;
	c.obj[7] = !is_zero_mac(&w->obj.sent.refused);
	c.obj[8] = w->obj.last.outcome;
	c.obj[9] = w->obj.sent.ask;
	c.obj[10] = w->obj.next_try > w->now;
	c.obj[11] = w->obj.sent.heard;
	c.obj[12] = w->blind | w->own << 1 | w->broke << 2 | w->known << 3 |
		    (w->late && w->ours) << 4 | w->obj.ended << 5;
	c.obj[13] = w->obj.given_up | w->obj.asked << 1 | w->obj.again << 2 | w->behind << 3 |
		    w->may_ask << 4 | w->obj.sent.again << 5 | w->result.asked << 6 |
		    w->obj.sent.there << 7;
	c.macs[3] = mac_number(&w->obj.noted);
	c.macs[0] = mac_number(&w->obj.shown);
	c.macs[1] = mac_number(&w->obj.wrote[0]);
	c.macs[2] = mac_number(&w->obj.sent.mac);
	for (unsigned int i = 0; i < w->n; i++) {
		c.told[i] = w->way[i].row;
		c.way[i][0] = w->way[i].answer;
		c.way[i][1] = w->way[i].mac;
		c.way[i][2] = w->way[i].here;
		c.way[i][3] = w->way[i].result.outcome | w->way[i].result.asked << 4;
	}
	return ((uint64_t)jhash(&c, sizeof(c), 1) << 32 | jhash(&c, sizeof(c), 2)) | 1;
}

static bool walk_backs(const struct back *from, uint8_t left)
{
	bool new;

	if (seen_before(back_hash(from), left, &new))
		return true;
	if (new && !back_drains(from)) {
		if (!quiet)
			printf("  the end is wrong\n");
		return false;
	}
	for (int e = 0; left && e < BACK_MAX; e++) {
		struct back w = *from;

		if (back_event(&w, e) && !walk_backs(&w, left - 1)) {
			if (!quiet)
				printf("  event %d, %d to come\n", e, left - 1);
			return false;
		}
	}
	return true;
}

static unsigned int walk_every_back(bool with_static, bool late)
{
	unsigned int walked = 0;
	bool ok = true;

	walks_static = with_static;
	for (int n = 0; n < 4 && ok; n++) {
		/* the route has come, and its row is to be written */
		struct back w = {
			.late = late,
			.now = 1000000,
			.kind = ZNEIGH_KIND_REMOTE,
			.route = true,
			.vouches = n & 1,
			.answers = n & 2,
		};

		walked_states = 0;
		seen = XCALLOC(MTYPE_TEST_STATES, SEEN_SIZE * sizeof(*seen));
		back_step(&w, ZFDB_EV_KICK, NULL);
		ok = walk_backs(&w, 11);
		XFREE(MTYPE_TEST_STATES, seen);
		walked += walked_states;
	}
	return ok ? walked : 0;
}

static unsigned int walked_backs, walked_static_backs, walked_late_backs;

static bool backs_right(void)
{
	walked_backs = walk_every_back(false, false);
	return walked_backs;
}

static bool static_backs_right(void)
{
	walked_static_backs = walk_every_back(true, false);
	return walked_static_backs;
}

/* As with DHCP or SLAAC: the MAC speaks first, and has the address some seconds later */
static bool late_backs_right(void)
{
	walked_late_backs = walk_every_back(false, true);
	return walked_late_backs;
}

static void turn(struct world *w)
{
	world_event(w, EV_SEND);
	while (world_event(w, EV_WORK) || world_event(w, EV_ANSWER))
		;
}

static void want(struct world *w, enum wish_name name)
{
	w->name = name;
	world_kick(w);
}

static bool seq_changed_while_due(void)
{
	struct world w = world_new(0, W_REMOTE_A);

	world_kick(&w);
	want(&w, W_REMOTE_B);
	turn(&w);
	return w.sent == 1 && row_right(&w.row, W_REMOTE_B);
}

static bool seq_changed_while_out(void)
{
	struct world w = world_new(0, W_REMOTE_A);

	world_kick(&w);
	world_event(&w, EV_SEND);
	want(&w, W_REMOTE_B);
	want(&w, W_SYNC_B);
	if (world_event(&w, EV_SEND) || w.sent != 1)
		return false;
	world_event(&w, EV_WORK);
	world_event(&w, EV_ANSWER);
	turn(&w);
	return w.sent == 2 && w.obj.state == ZFDB_SETTLED && row_right(&w.row, W_SYNC_B);
}

static bool seq_pause(void)
{
	struct world w = world_new(0, W_REMOTE_A);

	world_kick(&w);
	for (int64_t pause = ZEVPN_PACE_HOLD_FIRST; pause < ZFDB_PAUSE_MAX; pause *= 2) {
		world_event(&w, EV_SEND);
		world_event(&w, EV_WORK_REFUSED);
		world_event(&w, EV_ANSWER);
		if (w.obj.state != ZFDB_HOLD || w.obj.next_try != w.now + pause)
			return false;
		/* the kernel resolves the address by itself meanwhile, and tells */
		world_happens(&w, CHANGE_ROW_GOES);
		world_happens(&w, CHANGE_HOST_C);
		while (world_event(&w, EV_TOLD))
			;
		world_event(&w, EV_SEND);
		if (w.obj.state != ZFDB_HOLD)
			return false;
		world_event(&w, EV_PAUSE_OVER);
	}
	/* another wish does not wait */
	world_event(&w, EV_SEND);
	world_event(&w, EV_WORK_REFUSED);
	world_event(&w, EV_ANSWER);
	want(&w, W_REMOTE_B);
	turn(&w);
	return row_right(&w.row, W_REMOTE_B);
}

/*
 * The host of a peer's row that says NUD_REACHABLE is asked, and nobody here heard it. One
 * question, whatever comes of it: unless the host answers here the row is written once more
 * and stays the peer's, and nothing is sent behind that, also when the table is read
 */
enum asked_ends { ASKED_SILENT, ASKED_ANSWERS_ELSEWHERE, ASKED_ANSWERS_HERE, ASKED_ENDS };

static bool peers_host_asked(enum asked_ends ends)
{
	struct zneigh_facts facts = {
		.has_l2 = true,
		.known = true,
		.kind = ZNEIGH_KIND_LOCAL,
		.mac = mac_of(A),
		.at_segment = true,
		.peer_proxy = true,
		.unheard = true,
		.in_reach = true,
	};
	const struct path plain = {};
	struct krow k = found_rows[10];
	struct zneigh_obj obj = {};
	unsigned int sent = 0, questions = 0, gone = 0;
	struct zneigh_wish wish;
	/* the entry has it by the peer's word now */
	bool kicked = true;

	/* behind the last write each turn is a read of the table */
	for (unsigned int n = 0; n < 12; n++) {
		struct zneigh_event ev = { .kind = ZFDB_EV_KICK,
					   .device_lives = true,
					   .waits = true,
					   .start_over = true,
					   .now = n };
		struct zneigh_row row;

		if (k.state == NUD_PROBE) {
			/* the answer at the other leaf is in the peer's next word */
			facts.peer_active = ends == ASKED_ANSWERS_ELSEWHERE;
			facts.peer_proxy = !facts.peer_active;
			k.state = ends == ASKED_ANSWERS_HERE ? NUD_REACHABLE : NUD_FAILED;
			kicked = ends != ASKED_SILENT;
			row = read_row(&k);
			switch (zneigh_news(&facts, &row, &obj)) {
			case ZNEIGH_NEWS_GONE:
				gone++;
				break;
			case ZNEIGH_NEWS_ANSWERED:
				facts.unheard = false;
				facts.active = true;
				break;
			case ZNEIGH_NEWS_NONE:
			case ZNEIGH_NEWS_NOT_ACTIVE:
			case ZNEIGH_NEWS_NO_ANSWER:
				return false;
			}
		}
		row = read_row(&k);
		wish = zneigh_wish(&facts);
		if (n) {
			facts.before = row;
			zneigh_shown(&obj, &row);
		}
		if (!kicked && zneigh_as_wished(&row, &wish))
			continue;
		kicked = false;
		zneigh_step(&obj, &ev);
		ev.kind = ZFDB_EV_SEND;
		ev.wish = wish;
		zneigh_wish_seen(&ev.wish, &facts, &obj);
		if (!zneigh_step(&obj, &ev).send)
			continue;
		ev.kind = ZFDB_EV_QUEUED;
		ev.request = ++sent;
		zneigh_step(&obj, &ev);
		ev.result = operate_wish(&k, wish, &plain).result;
		questions += k.state == NUD_PROBE;
		ev.kind = ZFDB_EV_ANSWER;
		zneigh_step(&obj, &ev);
	}
	if (!quiet && (questions != 1 || sent != 2))
		printf("  %d: %u sent, %u questions, state 0x%x\n", ends, sent, questions, k.state);
	return questions == 1 && sent == 2 && gone == (ends != ASKED_ANSWERS_HERE) &&
	       obj.state == ZFDB_SETTLED && k.synced && k.mac == A &&
	       k.state == (ends == ASKED_ANSWERS_HERE ? NUD_REACHABLE : NUD_STALE);
}

static bool seq_peers_host_asked(void)
{
	bool right = true;

	for (int ends = 0; ends < ASKED_ENDS; ends++)
		right &= peers_host_asked(ends);
	return right;
}

static bool seq_probes(void)
{
	static const uint16_t probes[] = { NUD_REACHABLE, NUD_STALE, NUD_DELAY, NUD_PROBE,
					   NUD_REACHABLE };
	struct world w = world_new(0, W_SYNC_A);

	world_kick(&w);
	turn(&w);
	for (unsigned int i = 0; i < array_size(probes); i++) {
		w.row.state = probes[i];
		world_tell(&w);
		world_event(&w, EV_TOLD);
		turn(&w);
	}
	return w.sent == 1 && row_right(&w.row, W_SYNC_A) && w.row.state == NUD_REACHABLE;
}

/* A gateway takes the MAC of a host: its flags are there behind the kick */
static bool seq_refused_later(void)
{
	struct world w = world_new(2, W_NONE);
	struct ethaddr mac = mac_of(A);

	world_kick(&w);
	zneigh_note(&w.obj, &mac);
	w.name = W_NONE_NOT_A;
	turn(&w);
	if (w.row.there || w.sent != 1)
		return false;

	/* the gateway has let go of it before the operation is sent */
	w = world_new(2, W_NONE_NOT_A);
	world_kick(&w);
	zneigh_note(&w.obj, &mac);
	w.name = W_NONE;
	turn(&w);
	return krow_same(&w.row, &found_rows[2]);
}

/* A peer has a host of this node, and the route ends before the row is written */
static bool seq_given_up(void)
{
	struct world w = world_new(2, W_KERNEL);

	world_event(&w, EV_GIVEN_UP);
	want(&w, W_NONE);
	turn(&w);
	if (w.row.there || w.sent != 1 || w.obj.state != ZFDB_NONE)
		return false;

	/* the host is heard in between: it keeps its row */
	w = world_new(2, W_KERNEL);
	world_event(&w, EV_GIVEN_UP);
	want(&w, W_NONE);
	want(&w, W_KERNEL);
	turn(&w);
	return krow_same(&w.row, &found_rows[2]) && w.obj.state == ZFDB_NONE;
}

/* The same while an operation is out, and one that fails */
static bool seq_given_up_while_out(void)
{
	struct world w = world_new(2, W_KERNEL);

	w.start_over = true;
	want(&w, W_SYNC_A);
	world_event(&w, EV_SEND);
	world_event(&w, EV_GIVEN_UP);
	want(&w, W_NONE);
	/* the first one is refused, so the row is still the host's */
	world_event(&w, EV_WORK_REFUSED);
	world_event(&w, EV_ANSWER);
	if (!krow_hosts(&w.row))
		return false;
	while (world_event(&w, EV_PAUSE_OVER) || world_event(&w, EV_SEND) ||
	       world_event(&w, EV_WORK) || world_event(&w, EV_ANSWER))
		;
	return !w.row.there;
}

static bool seq_leftover(void)
{
	static const uint8_t leftovers[] = { 5, 14 };

	for (unsigned int i = 0; i < array_size(leftovers); i++) {
		struct world w = world_new(leftovers[i], W_NONE);

		turn(&w);
		want(&w, W_KERNEL);
		turn(&w);
		want(&w, W_NONE);
		turn(&w);
		if (w.sent || !w.obj.asleep || !w.row.there)
			return false;
		world_start_over(&w);
		turn(&w);
		if (w.sent != 1 || w.row.there || w.obj.state != ZFDB_NONE)
			return false;
	}
	return true;
}

static bool seq_leftover_wanted(void)
{
	struct world w = world_new(5, W_NONE);

	turn(&w);
	want(&w, W_REMOTE_A);
	turn(&w);
	return w.sent == 1 && w.obj.stands && !w.obj.asleep && w.obj.state == ZFDB_SETTLED;
}

/* What this zebra has written does not wait for the start to be over */
static bool seq_own_row_in_the_start(void)
{
	struct world w = world_new(0, W_REMOTE_A);

	world_kick(&w);
	turn(&w);
	want(&w, W_NONE);
	turn(&w);
	return w.sent == 2 && !w.row.there && w.obj.state == ZFDB_NONE;
}

static bool seq_leftover_at_the_stop(void)
{
	struct world w = world_new(5, W_NONE);

	turn(&w);
	world_stop(&w);
	while (world_event(&w, EV_WORK) || world_event(&w, EV_ANSWER))
		;
	if (w.sent != 1 || w.row.there)
		return false;

	/* a row that stands is not written again */
	w = world_new(0, W_REMOTE_A);
	world_kick(&w);
	turn(&w);
	world_stop(&w);
	return w.sent == 1 && row_right(&w.row, W_REMOTE_A);
}

static bool seq_lost(void)
{
	struct world w = world_new(0, W_REMOTE_A);

	world_kick(&w);
	world_event(&w, EV_SEND);
	world_event(&w, EV_WORK_LOST);
	world_event(&w, EV_ANSWER);
	return w.obj.state == ZFDB_HOLD && w.obj.last.outcome == ZFDB_DEV_NOT_KNOWN &&
	       world_drains(&w);
}

static bool seq_not_taken(void)
{
	struct world w = world_new(5, W_NONE);

	want(&w, W_REMOTE_B);
	world_event(&w, EV_SEND_NOT_TAKEN);
	if (w.obj.state != ZFDB_HOLD || w.obj.last.outcome != ZFDB_DEV_NOT_KNOWN || w.obj.sent_one)
		return false;
	/* nothing was sent, so the leftover waits as before */
	want(&w, W_NONE);
	turn(&w);
	return !w.sent && w.obj.asleep;
}

static bool seq_answer_of_an_old_svi(void)
{
	struct world w = world_new(0, W_REMOTE_A);

	world_kick(&w);
	world_event(&w, EV_SEND);
	world_svi_ends(&w);
	if (w.obj.state != ZFDB_NONE)
		return false;
	world_svi_comes(&w);
	world_event(&w, EV_SEND);
	world_event(&w, EV_WORK);
	world_event(&w, EV_ANSWER);
	if (w.obj.state != ZFDB_OUT || w.row.there)
		return false;
	turn(&w);
	return w.obj.stands && row_right(&w.row, W_REMOTE_A);
}

/* A host the kernel has learned costs nothing */
static bool seq_host_without_object(void)
{
	struct world w = world_new(2, W_KERNEL);

	world_happens(&w, CHANGE_HOST_C);
	world_event(&w, EV_TOLD);
	world_happens(&w, CHANGE_ROW_GOES);
	world_event(&w, EV_TOLD);
	return w.obj.state == ZFDB_NONE && !w.sent;
}

static bool wrote_are(const struct world *w, int last, int before)
{
	return mac_number(&w->obj.wrote[0]) == last && mac_number(&w->obj.wrote[1]) == before;
}

/* The MACs zebra wrote: a second try and a wish without a MAC change nothing */
static bool seq_wrote(void)
{
	struct world w = world_new(0, W_SYNC_A);

	world_kick(&w);
	world_event(&w, EV_SEND);
	if (!wrote_are(&w, A, NO_MAC))
		return false;
	/* the row is known to have it: a row with it later is a host's word */
	turn(&w);
	if (!wrote_are(&w, NO_MAC, NO_MAC))
		return false;
	want(&w, W_SYNC_B);
	world_event(&w, EV_SEND);
	return wrote_are(&w, B, NO_MAC);
}

/* What a message says of the host in the row, with what the entry had of its own before */
static bool words_right(void)
{
	static const struct {
		uint16_t state;
		enum zneigh_news what;
		enum zneigh_kind kind;
		/* the row has the MAC of the entry, and nobody had it in the row before */
		bool same, first;
		enum zaddr_host was, want;
	} list[] = {
#define SAYS(state, what, kind, same, first, was, want)                                           \
	{ NUD_##state, ZNEIGH_NEWS_##what, ZNEIGH_KIND_##kind, same,                              \
	  first,       ZADDR_HOST_##was,   ZADDR_HOST_##want }
		/* no news leave it as it is */
		SAYS(STALE, NONE, LOCAL, false, true, ANSWERED, ANSWERED),
		SAYS(REACHABLE, NONE, REMOTE, false, true, NONE, NONE),
		/* an answer is one, whatever was there */
		SAYS(REACHABLE, ANSWERED, NONE, false, true, NONE, ANSWERED),
		SAYS(REACHABLE, ANSWERED, LOCAL, true, false, WRITTEN, ANSWERED),
		SAYS(REACHABLE, ANSWERED, LOCAL, true, false, CLAIMED, ANSWERED),
		SAYS(REACHABLE, ANSWERED, REMOTE, false, true, NONE, ANSWERED),
		SAYS(PERMANENT, ANSWERED, LOCAL, true, false, CONTESTS, ANSWERED),
		/* it grows old, and a question says nothing yet */
		SAYS(STALE, NOT_ACTIVE, LOCAL, true, false, ANSWERED, OLD),
		SAYS(STALE, ANSWERED, LOCAL, true, false, ANSWERED, OLD),
		SAYS(PROBE, ANSWERED, LOCAL, true, false, ANSWERED, ANSWERED),
		SAYS(PROBE, NOT_ACTIVE, LOCAL, true, false, OLD, OLD),
		SAYS(PROBE, NOT_ACTIVE, LOCAL, false, true, ANSWERED, OLD),
		SAYS(DELAY, ANSWERED, NONE, false, true, NONE, OLD),
		/* a MAC that comes as STALE is a claim until it is answered */
		SAYS(STALE, NOT_ACTIVE, NONE, false, true, NONE, CLAIMED),
		SAYS(STALE, ANSWERED, NONE, false, true, NONE, CLAIMED),
		SAYS(STALE, NOT_ACTIVE, LOCAL, false, true, ANSWERED, CLAIMED),
		SAYS(STALE, NOT_ACTIVE, LOCAL, true, false, CLAIMED, CLAIMED),
		SAYS(PROBE, NOT_ACTIVE, LOCAL, true, false, CLAIMED, CLAIMED),
		/* one to an address of a host elsewhere stays such a one, also for a third MAC */
		SAYS(STALE, NOT_ACTIVE, REMOTE, false, true, NONE, CONTESTS),
		SAYS(REACHABLE, NOT_ACTIVE, REMOTE, false, true, NONE, CONTESTS),
		SAYS(STALE, NOT_ACTIVE, LOCAL, true, false, CONTESTS, CONTESTS),
		SAYS(STALE, NOT_ACTIVE, LOCAL, false, true, CONTESTS, CONTESTS),
		/* the host that is elsewhere had this MAC: that is no claim of another one */
		SAYS(STALE, NOT_ACTIVE, REMOTE, true, false, NONE, OLD),
#undef SAYS
	};
	const struct ethaddr one = { { 2, 0, 0, 0, 0, 1 } }, two = { { 2, 0, 0, 0, 0, 2 } };
	bool right = true;

	for (unsigned int i = 0; i < array_size(list); i++) {
		const struct zneigh_row row = { .whose = ZNEIGH_HOSTS,
						.state = list[i].state,
						.mac = one };
		const struct zneigh_facts facts = {
			.has_l2 = true,
			.kind = list[i].kind,
			.mac = list[i].kind == ZNEIGH_KIND_NONE ? (struct ethaddr){}
			       : list[i].same			? one
								: two,
			.before = { .there = !list[i].first,
				    .whose = list[i].first ? ZNEIGH_NOBODYS : ZNEIGH_HOSTS,
				    .mac = list[i].first ? (struct ethaddr){} : one },
			.announced = list[i].was == ZADDR_HOST_CLAIMED ||
				     list[i].was == ZADDR_HOST_CONTESTS,
		};

		if (zneigh_host_word(&facts, &row, NULL, list[i].what, list[i].was) !=
		    list[i].want) {
			printf("  word %u is wrong\n", i);
			right = false;
		}
	}
	return right;
}

/*
 * What a host has answered at another place is no answer where it is now, and its row is
 * asked, also one that a peer has too: the answer that the row says can be one from here that
 * zebra has read since it sent the operation, or will. Written as stale it would be lost.
 * away: the port is, and then no answer counts and nobody is asked
 */
static bool places_right(void)
{
	static const struct {
		uint16_t state;
		bool peer, asks, unheard, away;
		/* in which it is written, 0 for a row that stays as it is */
		uint16_t want;
	} list[] = {
		{ NUD_REACHABLE, false, true, false, false, NUD_PROBE },
		{ NUD_STALE, false, true, false, false, NUD_PROBE },
		{ NUD_REACHABLE, false, false, false, false, 0 },
		{ NUD_STALE, false, false, false, false, 0 },
		{ NUD_REACHABLE, true, false, true, false, NUD_PROBE },
		{ NUD_REACHABLE, true, false, true, true, NUD_STALE },
		{ NUD_STALE, true, false, true, false, 0 },
		{ NUD_PROBE, true, false, true, false, 0 },
		{ NUD_REACHABLE, true, false, false, false, 0 },
	};
	const struct ethaddr mac = { { 2, 0, 0, 0, 0, 1 } };
	bool right = true;

	for (unsigned int i = 0; i < array_size(list); i++) {
		const struct zneigh_facts facts = {
			.has_l2 = true,
			.known = true,
			.kind = ZNEIGH_KIND_LOCAL,
			.mac = mac,
			.at_segment = true,
			.peer_active = list[i].peer,
			.asks = list[i].asks,
			.unheard = list[i].unheard,
			.in_reach = !list[i].away,
		};
		const struct zneigh_answer taken = { .kind = ZFDB_DEV_ANSWER_TAKEN };
		const struct zneigh_answer row = {
			.kind = ZFDB_DEV_ANSWER_ROW,
			.row = { .there = true,
				 .whose = list[i].peer ? ZNEIGH_SYNC : ZNEIGH_HOSTS,
				 .state = list[i].state,
				 .mac = mac },
		};
		const struct zneigh_answer exists = { .kind = ZFDB_DEV_ANSWER_ERROR,
						      .err = EEXIST };
		struct zneigh_operation op = { .wish = zneigh_wish(&facts) };
		const bool stands = zneigh_as_wished(&row.row, &op.wish);
		enum zfdb_dev_msg msg = zneigh_next(&op, NULL);
		uint16_t written = 0;

		for (unsigned int n = 0; msg != ZFDB_DEV_MSG_END && n < 8; n++) {
			if (msg == ZFDB_DEV_MSG_PUT)
				written = op.write.state;
			if (fault == FAULT_ANSWER_GROWS_OLD && op.wish.stale &&
			    written == NUD_PROBE && list[i].state == NUD_REACHABLE)
				written = NUD_STALE;
			msg = zneigh_next(&op, msg == ZFDB_DEV_MSG_LOOK	    ? &row
					       : msg == ZFDB_DEV_MSG_CREATE ? &exists
									    : &taken);
		}
		if (written != list[i].want || stands == !!list[i].want) {
			printf("  place %u: written 0x%x, stands %d\n", i, written, stands);
			right = false;
		}
	}
	return right;
}

/* ---- the checks and the faults ---- */

/*
 * An object that is made for a row the entry has heard of: a host that puts its MAC into
 * the row before zebra has read the result of the first operation has claimed the address.
 */
static bool new_object_hears_a_claim(void)
{
	static const enum zfdb_state under_way[] = { ZFDB_DUE, ZFDB_OUT, ZFDB_HOLD };

	for (unsigned int i = 0; i < array_size(under_way); i++) {
		struct zneigh_facts facts = {
			.has_l2 = true,
			.known = true,
			.at_segment = true,
			.kind = ZNEIGH_KIND_LOCAL,
			.mac = mac_of(A),
			.before = { .there = true, .mac = mac_of(A) },
		};
		struct zneigh_row row = {
			.whose = ZNEIGH_SYNC,
			.state = NUD_STALE,
			.mac = mac_of(B),
		};
		struct zneigh_obj obj = { .state = under_way[i] };

		if (obj.state == ZFDB_OUT) {
			obj.sent.want = ZNEIGH_WANT_SYNC;
			obj.sent.mac = mac_of(A);
		}
		if (news_of(&facts, &row, &obj) != ZNEIGH_NEWS_NOT_ACTIVE ||
		    !zneigh_announced(&facts, &row, &obj))
			return false;
		/* the MAC that was there before is no news, nor is one that nothing was known of */
		row.mac = mac_of(A);
		if (zneigh_announced(&facts, &row, &obj))
			return false;
		row.mac = mac_of(B);
		facts.before.there = false;
		facts.before.mac = mac_of(NO_MAC);
		if (zneigh_announced(&facts, &row, &obj))
			return false;
	}
	return true;
}

static const struct {
	const char *name;
	bool (*run)(void);
} checks[] = {
	{ "rows: each protocol, mark and state has the owner of the list", rows_right },
	{ "tables: each value of what two instances know has the wish of the list", wishes_right },
	{ "news: each message about a row says what the list has", news_right },
	{ "rows: each one is compared with each wish as the list of rows has it", compared_right },
	{ "operation: the messages of each answer are those of the list", plains_right },
	{ "operation: every found row, wish and fate of each message", operations_right },
	{ "operation: a look that misses a row the kernel has told of", known_rows_right },
	{ "operation: the unread word of a host stays when a write is refused", unread_word_stays },
	{ "operation: the unread word of a host stays when a look misses it", missed_word_stays },
	{ "operation: what a host writes behind the look stays when the put is refused",
	  late_word_stays },
	{ "operation: another writer in it, the next one brings the row there", writers_right },
	{ "object: what is due is sent as it is then", seq_changed_while_due },
	{ "object: a change while one is out is sent once, behind its answer",
	  seq_changed_while_out },
	{ "object: a refused row is tried again behind a pause, whatever the kernel tells",
	  seq_pause },
	{ "object: the kernel asks a synchronized host, nothing is sent", seq_probes },
	{ "object: a peer's host is asked once, whoever answers", seq_peers_host_asked },
	{ "object: whether a MAC is refused is asked when the operation is sent",
	  seq_refused_later },
	{ "object: the row of a host goes with a route that ends before it is written",
	  seq_given_up },
	{ "object: the same behind an operation that is out", seq_given_up_while_out },
	{ "object: a leftover stays until the start is over, then it goes", seq_leftover },
	{ "object: a leftover that is wanted stands", seq_leftover_wanted },
	{ "object: a row of this zebra goes at once, also in the start", seq_own_row_in_the_start },
	{ "object: a stop takes the leftovers, and no row that stands", seq_leftover_at_the_stop },
	{ "object: a lost answer is tried again", seq_lost },
	{ "object: what could not be queued is tried again and was not sent", seq_not_taken },
	{ "object: an answer for an SVI that has ended changes nothing", seq_answer_of_an_old_svi },
	{ "object: a host the kernel has learned makes no object", seq_host_without_object },
	{ "object: a MAC that was written is known until the row has it", seq_wrote },
	{ "object: a new one hears a claim in front of its first result",
	  new_object_hears_a_claim },
	{ "news: each message has the word of the host that the list has", words_right },
	{ "operation: what a host has answered at another place is no answer", places_right },
	{ "news: every order of a host, the peer, the row and a restart", sayings_right },
	{ "news: every order of a host that comes, the peers' route and the row", claims_right },
	{ "news: every order of a host that comes back with its MAC, the route and the row",
	  backs_right },
	{ "news: every order of the same where a peer can call the MAC a static one",
	  static_backs_right },
	{ "news: every order of a host that gets its address behind its MAC", late_backs_right },
	{ "object: every order of the events", objects_right },
};

static const struct {
	enum fault fault;
	const char *name;
	bool (*breaks)(void);
} faults[] = {
	{ FAULT_ONE_INSTANCE_ASKED, "one instance alone is asked", wishes_right },
	{ FAULT_HOST_BEFORE_NEXT_HOP, "a host goes before a next hop", wishes_right },
	{ FAULT_NEXT_HOP_WITHOUT_MAC, "a next hop without a MAC has the address", wishes_right },
	{ FAULT_ANY_PROTOCOL, "the mark of another program is taken for zebra's", rows_right },
	{ FAULT_STALE_IS_A_HOST, "a stale row with the mark is taken for a host's", rows_right },
	{ FAULT_PROBE_TAKES_REMOTE, "a probe turns a remote entry local", news_right },
	{ FAULT_PROBE_BRINGS_OLD_MAC, "a probe brings an older MAC back", news_right },
	{ FAULT_UNKNOWN_ROW_BRINGS_MAC, "a row nothing is known of is taken for a host's word",
	  news_right },
	{ FAULT_UNKNOWN_ROW_BRINGS_MAC,
	  "a row nothing is known of is taken for a host's word, in every order", sayings_right },
	{ FAULT_STEP_BRINGS_OLD_MAC, "a step of a row is taken for a host's word", news_right },
	{ FAULT_STEP_BRINGS_OLD_MAC, "a step of a row is taken for a host's word, in every order",
	  sayings_right },
	{ FAULT_ANSWER_HIDES_WHAT_WAS_TOLD, "an answer hides what was told while it was out",
	  sayings_right },
	{ FAULT_HOST_IS_NOT_HEARD, "a host with a new MAC is not heard", news_right },
	{ FAULT_HOST_IS_NOT_HEARD, "a host with a new MAC is not heard, in every order",
	  sayings_right },
	{ FAULT_ANY_NODES_HOST, "a host that was heard over the overlay is taken for one here",
	  news_right },
	{ FAULT_ANY_NODES_HOST,
	  "a host that was heard over the overlay is taken for one here, in every order",
	  claims_right },
	{ FAULT_STEP_BRINGS_OLD_MAC, "a step of a remote row is taken for a host's word",
	  claims_right },
	{ FAULT_HOST_IS_NOT_HEARD, "a host that comes is not heard", claims_right },
	{ FAULT_CLAIM_IS_AN_ANSWER, "a host counts before it has answered", news_right },
	{ FAULT_CLAIM_IS_AN_ANSWER, "a host counts before it has answered, in every order",
	  claims_right },
	{ FAULT_EXISTS_IS_DONE, "a row that is there already is taken for the wished one",
	  operations_right },
	{ FAULT_ALWAYS_REACHABLE, "each synchronized row is written as one that answers",
	  operations_right },
	{ FAULT_MARK_STAYS, "the mark is not taken off", operations_right },
	{ FAULT_NOT_ASKED, "nobody asks the host of a row that is let go", operations_right },
	{ FAULT_HOSTS_ROW_IS_DELETED, "the row of a host that has come here is deleted",
	  operations_right },
	{ FAULT_HOSTS_ROW_IS_DELETED, "a host that has come here is forgotten with its row",
	  claims_right },
	{ FAULT_QUESTION_IS_TAKEN, "a peer's word ends the kernel's question", operations_right },
	{ FAULT_DELETE_WITHOUT_LOOK, "a row is deleted without a look", operations_right },
	{ FAULT_REFUSED_UNMARK_DELETES, "the row goes if its mark cannot be taken off",
	  operations_right },
	{ FAULT_REFUSED_PUT_DELETES_HOST, "a refused put takes a host's row", operations_right },
	{ FAULT_LOST_IS_DONE, "a lost answer is taken for done", operations_right },
	{ FAULT_LOST_IS_DONE, "a lost answer is not tried again", seq_lost },
	{ FAULT_MISS_IS_THE_END, "one look that misses a row is believed", known_rows_right },
	{ FAULT_ASKED_ONCE_ALONE, "a host that gets its address late is not asked again",
	  late_backs_right },
	{ FAULT_END_BEFORE_THE_RESULT, "an end that is read in front of the result is forgotten",
	  late_backs_right },
	{ FAULT_ANSWER_GROWS_OLD, "an answer that zebra does not know of is written as stale",
	  places_right },
	{ FAULT_WISH_AT_THE_KICK, "the wish is the one of the kick", seq_changed_while_due },
	{ FAULT_BELL_ENDS_THE_PAUSE, "a message ends the pause", seq_pause },
	{ FAULT_STATE_COMPARED, "the state of a synchronized row is compared", seq_probes },
	{ FAULT_REFUSAL_AT_THE_KICK, "a refusal is asked at the kick", seq_refused_later },
	{ FAULT_GIVEN_UP_NOT_NOTED, "a host that was given up is forgotten", seq_given_up },
	{ FAULT_GIVEN_UP_NOT_NOTED, "a host that was given up is forgotten, in every order",
	  objects_right },
	{ FAULT_GIVEN_UP_UNTIL_ANY_ANSWER, "it is forgotten with an answer for what was before",
	  seq_given_up_while_out },
	{ FAULT_LEFTOVER_GOES_AT_ONCE, "a leftover goes before the start is over", seq_leftover },
	{ FAULT_ASLEEP_FOR_GOOD, "a new wish does not wake what sleeps", seq_leftover_wanted },
	{ FAULT_SENT_AND_SLEEPS, "what this zebra wrote sleeps in the start",
	  seq_own_row_in_the_start },
	{ FAULT_ASLEEP_FOR_GOOD, "what sleeps is not woken, in every order", objects_right },
	{ FAULT_WISH_AT_THE_KICK, "the wish is the one of the kick, in every order",
	  objects_right },
	{ FAULT_MAC_HERE_IS_NO_NEWS, "the row of a host that is back goes with the route",
	  backs_right },
	{ FAULT_ROW_STAYS_THE_ROUTES, "the row stays the route's while the route stands",
	  backs_right },
	{ FAULT_EXISTS_IS_DONE,
	  "a row that is there already is taken for the wished one, a host that comes back",
	  backs_right },
	{ FAULT_MARK_STAYS, "the mark is not taken off, a host that comes back", backs_right },
	{ FAULT_NOT_ASKED, "nobody asks the host of a row that is let go, a host that comes back",
	  backs_right },
	{ FAULT_HOSTS_ROW_IS_DELETED,
	  "the row of a host that has come here is deleted, a host that comes back", backs_right },
	{ FAULT_DELETE_WITHOUT_LOOK, "a row is deleted without a look, a host that comes back",
	  backs_right },
	{ FAULT_REFUSED_UNMARK_DELETES,
	  "the row goes if its mark cannot be taken off, a host that comes back", backs_right },
	{ FAULT_EXISTS_IS_DONE,
	  "a row that is there already is taken for the wished one, with a static MAC",
	  static_backs_right },
	{ FAULT_MARK_STAYS, "the mark is not taken off, with a static MAC", static_backs_right },
	{ FAULT_HOSTS_ROW_IS_DELETED,
	  "the row of a host that has come here is deleted, with a static MAC",
	  static_backs_right },
	{ FAULT_DELETE_WITHOUT_LOOK, "a row is deleted without a look, with a static MAC",
	  static_backs_right },
	{ FAULT_REFUSED_UNMARK_DELETES,
	  "the row goes if its mark cannot be taken off, with a static MAC", static_backs_right },
	{ FAULT_MAC_HERE_IS_NO_NEWS,
	  "the row of a host that is back goes with the route, with a static MAC",
	  static_backs_right },
	{ FAULT_ROW_STAYS_THE_ROUTES,
	  "the row stays the route's while the route stands, with a static MAC",
	  static_backs_right },
	{ FAULT_QUESTION_IS_AN_ANSWER, "a question is taken for the answer", news_right },
	{ FAULT_QUESTION_IS_AN_ANSWER,
	  "a question is taken for the answer, a host that comes back", backs_right },
	{ FAULT_QUESTION_IS_AN_ANSWER, "a question is taken for the answer, with a static MAC",
	  static_backs_right },
	{ FAULT_MAC_SEEN_IS_MAC_HERE, "a peer's static MAC is taken for one that has moved here",
	  static_backs_right },
};

int main(int argc, char **argv)
{
	char name[160];

	for (unsigned int i = 0; i < array_size(checks); i++)
		check(checks[i].name, checks[i].run());

	printf("%u sets of facts, %u messages, %u starts, %u paths, %u of a known row, %u with a writer, %u orders, %u states, %u of who has said a MAC, %u of who comes, %u of who comes back, %u with a static MAC, %u with a late address\n",
	       walked_facts, walked_news, walked_starts, walked_paths, walked_known,
	       walked_writers, walked_orders, walked_states, walked_sayings, walked_claims,
	       walked_backs, walked_static_backs, walked_late_backs);
	check("the walks have the size they were written for",
	      walked_facts == 1966080 && walked_news == 311040 && walked_starts == 594 &&
		      walked_paths == 20870 && walked_writers == 811748 &&
		      walked_states == 595930 && walked_sayings == 111065 &&
		      walked_claims == 333668 && walked_backs == 63693 &&
		      walked_static_backs == 151843 && walked_late_backs == 64756 &&
		      walked_known == 2116);

	quiet = true;
	for (unsigned int i = 0; i < array_size(faults); i++) {
		fault = faults[i].fault;
		snprintfrr(name, sizeof(name), "fault: %s", faults[i].name);
		check(name, !faults[i].breaks());
	}
	fault = FAULT_NONE;
	return failed;
}
