// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * A host of a segment says that it has an address, and two leaves have to find out
 * whether it does (zebra/zebra_evpn_neigh_row.c).
 *
 * A gratuitous ARP or an unsolicited neighbor advertisement changes the MAC of the row,
 * and the kernel asks nobody. The host is advertised once it has answered. So each leaf
 * asks once for each claim that it hears, unless its peer has the answer already.
 *
 * Two leaves share one segment, and two hosts of it take one address from each other.
 * The functions of the row are zebra's own, with its object and its operations. What
 * the tables make of the news and of a route is written down here again, and so is
 * bgpd's selection. Every order is walked: a claim that one leaf hears or both, the
 * answer, that comes to the leaf that asked or always to the same one, no answer, the
 * routes between the leaves, rows that grow old, a packet, the end of a hold time, a
 * daemon that starts again, the port of the segment at one leaf, a MAC that a leaf knows
 * before the claim or behind it, a MAC that goes to another port of a leaf, a look that does
 * not find a row that is there. States that were seen are not entered twice.
 *
 * Promises:
 * - at rest the host that claimed last and answers is advertised, and no other one. For
 *   a claim that the kernel of one leaf alone tells of this holds if all was at rest
 *   before it, and nothing but claims happens
 * - no route names a MAC that has never answered
 * - what a host has answered counts where its MAC was then. One whose MAC has gone to another
 *   place is asked there
 * - a leaf asks at most once for each claim that it hears and for each place that the MAC of
 *   a host comes to, once more if a peer's word on it ends before its answer is read or the
 *   answer is read from the table, and once more for each question that is not about a claim
 *   and has ended without an answer
 * - a route with another MAC and a lower number takes no address from a claim
 * - it ends: without an event from outside no state comes again
 *
 * Faults: each is one wrong decision, put around the functions. Each has to break the
 * promise that is named for it.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <linux/neighbour.h>
#include <linux/rtnetlink.h>

#include "lib/memory.h"
#include "lib/printfrr.h"

#include "zebra/zebra_evpn_neigh_row.h"

DEFINE_MGROUP(ZEBRA, "zebra");
DEFINE_MTYPE_STATIC(ZEBRA, TEST_SEEN, "states that were seen");

static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* ---- the world ---- */

#define LEAVES	     2
#define QUEUE	     8
#define PATH_MAX_LEN 160

enum mac { NO_MAC, OLD, NEW, MACS };

enum fault {
	FAULT_NONE,
	/* the claim is asked by nobody */
	FAULT_NOT_ASKED,
	/* a host that has only grown silent is asked too */
	FAULT_SILENT_ASKED,
	/* the claim counts as an answer */
	FAULT_CLAIM_IS_ANSWER,
	/* a row that is new says nothing: only the MAC of an entry counts */
	FAULT_UNKNOWN_NOT_ASKED,
	/* the answer of the peer does not end the claim */
	FAULT_PEER_ENDS_NOTHING,
	/* any route takes the address from a claim */
	FAULT_ROUTE_TAKES,
	/* no route does */
	FAULT_NO_ROUTE_TAKES,
	/* a claim whose MAC was not known is not looked at again when the MAC comes */
	FAULT_MAC_ASKS_NOBODY,
	/* it goes on as the host of an ordinary port, which it was until then */
	FAULT_MAC_IS_ANSWER,
	/* one look that finds no row is believed */
	FAULT_MISS_IS_BELIEVED,
	/* what nobody has answered is asked again without an end */
	FAULT_ASKED_ON,
	/* the row of a read is taken for a message, and what zebra has written for a claim */
	FAULT_READ_IS_MESSAGE,
	/* a read with another MAC than the entry is old news with nothing under way too */
	FAULT_READ_IS_OLD,
	/* the row of a read that is old news is what zebra compares the next word with */
	FAULT_OLD_IS_NOTED,
	/* a host whose MAC has gone to another place is asked by nobody */
	FAULT_MOVED_NOT_ASKED,
	/* a row that is read counts for an answer, wherever its host has given it */
	FAULT_ELSEWHERE_COUNTS,
	/* what the host has said stays when the kernel says that the address is gone */
	FAULT_WORD_STAYS,
	/* a row whose answer zebra did not know when it sent the operation is written as stale */
	FAULT_ANSWER_GROWS_OLD,
};

enum promise {
	KEPT,
	/* the host that claimed last is not advertised, or another one is */
	BROKEN_REST,
	BROKEN_UNHEARD,
	BROKEN_ASKED_TWICE,
	BROKEN_UNDONE,
	BROKEN_NO_END,
	BROKEN_DEAF,
	BROKEN_OLD_ANSWER,
	BROKEN_MOVED,
	/* the queue of the model is too short, or its table */
	BROKEN_MODEL,
};

static const char *const promises[] = {
	[KEPT] = "kept",
	[BROKEN_REST] = "the host that claimed last is not advertised, or another one is",
	[BROKEN_UNHEARD] = "a route names a MAC that has not answered",
	[BROKEN_ASKED_TWICE] = "a question without a claim",
	[BROKEN_UNDONE] = "a lower number has undone a claim",
	[BROKEN_NO_END] = "it does not end",
	[BROKEN_DEAF] = "nothing comes of a claim behind a read with the same MAC",
	[BROKEN_OLD_ANSWER] = "what a host has answered at another place counts",
	[BROKEN_MOVED] = "a host whose MAC has moved has not answered since, and nobody asks it",
	[BROKEN_MODEL] = "the model is too small",
};

struct route {
	uint8_t mac;
	uint8_t seq;
	bool proxy;
};

enum word { KERNELS, CLAIM, ANSWER };

struct told {
	bool result;
	struct zneigh_row row;
	uint8_t word;
	struct zfdb_dev_result outcome;
};

struct leaf {
	/* the kernel */
	struct zneigh_row row;
	struct told queue[QUEUE];
	unsigned int n;
	bool port;
	/* a question for a MAC has ended without an answer */
	bool may_use;
	/* the table was read while zebra ran */
	bool was_read;
	/* the judge's: the host has answered since its MAC came to the place where it is */
	bool answer_is_new;
	/* the MAC of a row from before the entry, which a read has shown as the last word */
	uint8_t old_read;

	/* zebra knows the MAC, by the bridge or by the peer's route: it is at the segment */
	bool here[MACS];

	/* the entry of zebra */
	uint8_t mac;
	/* its MAC was known when it was told: bgpd can hear of it */
	bool placed;
	/* enum zaddr_host */
	uint8_t host;
	/* its last word is of the place where its MAC is now */
	bool spoke_there;
	bool active;
	bool peer_active;
	bool peer_proxy;
	/* the word of the peer has gone, and stands until its time is over */
	bool held;
	uint8_t seq;
	uint8_t mac_seq[MACS];
	struct zneigh_row heard;
	/* the row's object */
	struct zneigh_obj obj;
	bool landed;
	/* the result of the operation that has landed, not on its way yet */
	bool holds_result;
	struct zfdb_dev_result result;
	bool start_over;
	/* the route that zebra keeps, bgpd has told it */
	struct route kept;

	/* bgpd: what the peer has sent, for each MAC */
	struct route from_peer[MACS];

	/* the judge's: claims that were heard and not asked for */
	uint8_t may_ask;
	/* the claim that zebra has read, and that nobody has answered */
	uint8_t claims;
	/* the MACs that have answered here, a bit for each, since they claimed last */
	uint8_t answered;
	/* the host of the entry has, since its MAC came to the place where it is */
	bool vouched;
	/* an answer was read while the question of the host whose MAC has moved was out */
	bool crossed;
	/* the kernel asks such a host */
	bool asked_there;
};

/* How a walk is set up */
struct setup {
	/* a leaf that all answers go to, LEAVES: the one that has asked */
	unsigned int answers_to;
	/* the host that loses the address goes on answering for it */
	bool both_answer;
	/* the kernel keeps a row with a mark whose host does not answer */
	bool keeps;
	/* no leaf knows the MAC of the host that claims before the claim */
	bool new_mac;
	/*
	 * zebra reads what the kernel says of a row in front of the result of the operation
	 * that wrote it
	 */
	bool late_result;
	/* no route comes from the other leaf */
	bool alone;
	/*
	 * What comes from outside, at most. A read of the kernel's table alone shows what zebra
	 * itself has written: no message tells of it. A read can come in place of a message
	 */
	uint8_t claims, deaths, ages, packets, holds, restarts, ports, misses, reads, losses, moves;
};

struct world {
	struct leaf l[LEAVES];
	/* whether a host is there, and whether it answers for the address */
	bool alive[MACS];
	bool has_ip[MACS];
	/* it has sent something, so each leaf learns its MAC in the end */
	bool spoke[MACS];
	/* what may still come */
	struct setup left;

	/* the judge's */
	uint8_t last;
	bool ever_answered[MACS];
	/* nothing is promised for the last claim */
	bool excused;
	/* one leaf alone has heard it, and something else than a claim has happened */
	bool one_leaf;
	bool disturbed;
	/*
	 * the numbers of a leaf are lost with its zebra: the route of the host before can
	 * stand beside, by proxy, until its hold time is over
	 */
	bool restarted;

	/* how it came here: what is above is the state, see key_of() */
	uint8_t path[PATH_MAX_LEN];
	unsigned int steps;
};

static enum fault fault;
static enum promise broken;
static unsigned int asked_again;

static void breaks(enum promise promise)
{
	if (broken == KEPT)
		broken = promise;
}

static struct ethaddr mac_of(uint8_t which)
{
	return (struct ethaddr){ .octet = { which == NO_MAC ? 0 : 0x02, 0, 0, 0, 0, which } };
}

static uint8_t mac_in(const struct zneigh_row *row)
{
	return row->mac.octet[5];
}

/* ---- the kernel ---- */

/* Of a row that has failed zebra reads no more than that it is nobody's */
static void tell(struct leaf *l, enum word word)
{
	const struct zneigh_row none = {};
	const struct zneigh_row *row = l->row.whose == ZNEIGH_NOBODYS ? &none : &l->row;

	if (l->n == QUEUE) {
		breaks(BROKEN_MODEL);
		return;
	}
	l->queue[l->n++] = (struct told){ .row = *row, .word = word };
}

static void table_read(struct leaf *l)
{
	unsigned int at = l->n;

	tell(l, CHECK_FLAG(l->row.state, NUD_REACHABLE) && l->answer_is_new ? ANSWER : KERNELS);
	if (l->n > at && l->queue[at].row.whose != ZNEIGH_NOBODYS)
		l->queue[at].row.of_read = fault != FAULT_READ_IS_MESSAGE;
}

/* false: the MAC is in the row already, and the kernel says nothing */
static bool kernel_hears(struct leaf *l, uint8_t mac, uint16_t state, enum word word)
{
	if (word == ANSWER || mac_in(&l->row) != mac)
		l->answer_is_new = word == ANSWER;
	if (l->row.there && mac_in(&l->row) == mac && (state == NUD_STALE || l->row.state == state))
		return false;
	if (l->row.whose == ZNEIGH_NOBODYS)
		l->row = (struct zneigh_row){ .whose = ZNEIGH_HOSTS, .there = true };
	l->row.mac = mac_of(mac);
	l->row.state = state;
	tell(l, word);
	return true;
}

/* A MAC travels from leaf to leaf faster than a question ends or a daemon starts */
static bool macs_known(const struct world *w)
{
	for (uint8_t mac = OLD; mac < MACS; mac++)
		if (w->spoke[mac] && !(w->l[0].here[mac] && w->l[1].here[mac]))
			return false;
	return true;
}

/* The kernel asks for the address, not for a MAC: who answers that */
static uint8_t host_with_address(const struct world *w)
{
	uint8_t other = w->last == OLD ? NEW : OLD;

	if (w->last != NO_MAC && w->alive[w->last] && w->has_ip[w->last])
		return w->last;
	return w->alive[other] && w->has_ip[other] ? other : NO_MAC;
}

static bool is_asked(const struct leaf *l)
{
	return l->row.there && CHECK_FLAG(l->row.state, NUD_PROBE | NUD_INCOMPLETE);
}

/* What is under way here for a host that answers is done in milliseconds */
static bool is_faster(const struct world *w, const struct leaf *l)
{
	return l->n || l->obj.state == ZFDB_DUE || (l->obj.state == ZFDB_OUT && !l->landed) ||
	       (is_asked(l) && host_with_address(w) != NO_MAC);
}

/* The question of the kernel at leaf i ends */
static bool probe_ends(struct world *w, unsigned int i)
{
	struct leaf *l = &w->l[i];
	bool probe = l->row.state == NUD_PROBE;
	uint8_t mac = probe ? mac_in(&l->row) : host_with_address(w);
	unsigned int to = w->left.answers_to == LEAVES ? i : w->left.answers_to;
	bool heard = false;

	if (!l->row.there || (!probe && l->row.state != NUD_INCOMPLETE))
		return false;
	/*
	 * The question to a host at its new place takes three seconds without an answer. What
	 * comes in the milliseconds around its end is not walked, see known_gap()
	 */
	if (l->asked_there && !(w->alive[mac] && w->has_ip[mac]) && is_faster(w, &w->l[!i]))
		return false;
	l->asked_there = false;
	if (!w->l[to].port)
		to = !to;
	if (w->alive[mac] && w->has_ip[mac] && w->l[to].port) {
		/* an answer makes no row */
		if (w->l[to].row.there) {
			kernel_hears(&w->l[to], mac, NUD_REACHABLE, ANSWER);
			w->ever_answered[mac] = true;
			heard = to == i;
		} else if (mac == w->last) {
			w->excused = true;
		}
	}
	if (heard)
		return true;
	/* it takes three seconds */
	if (!macs_known(w))
		return false;
	if (l->row.whose == ZNEIGH_SYNC && w->left.keeps) {
		l->row.state = NUD_STALE;
	} else {
		l->row = (struct zneigh_row){ .there = true, .state = NUD_FAILED };
		l->may_use = probe;
	}
	tell(l, KERNELS);
	return true;
}

static void kernel_takes(struct leaf *l, enum zfdb_dev_msg msg, const struct zneigh_write *write,
			 struct zneigh_answer *answer)
{
	*answer = (struct zneigh_answer){ .kind = ZFDB_DEV_ANSWER_TAKEN };
	if (msg == ZFDB_DEV_MSG_LOOK || (msg == ZFDB_DEV_MSG_CREATE && l->row.there)) {
		answer->kind = l->row.there && msg == ZFDB_DEV_MSG_LOOK ? ZFDB_DEV_ANSWER_ROW
									: ZFDB_DEV_ANSWER_ERROR;
		answer->err = l->row.there ? EEXIST : ENOENT;
		answer->row = l->row;
		return;
	}
	if (msg == ZFDB_DEV_MSG_DELETE) {
		l->row = (struct zneigh_row){};
		tell(l, KERNELS);
		return;
	}
	/* the second question, one for each of zebra's that has ended without an answer */
	if (write->use) {
		if (!l->row.there || l->row.state != NUD_FAILED || !l->may_use)
			breaks(BROKEN_ASKED_TWICE);
		l->may_use = false;
		asked_again++;
		l->row.state = NUD_INCOMPLETE;
		return;
	}
	l->row = (struct zneigh_row){
		.whose = write->learned	 ? ZNEIGH_REMOTE
			 : write->synced ? ZNEIGH_SYNC
					 : ZNEIGH_HOSTS,
		.there = true,
		.synced = write->synced,
		.state = write->state,
		.mac = write->mac,
	};
}

/* ---- zebra: the row ---- */

static bool obj_known(const struct leaf *l)
{
	return l->obj.state != ZFDB_NONE;
}

static bool claims_it(const struct leaf *l)
{
	return l->host == ZADDR_HOST_CLAIMED || l->host == ZADDR_HOST_CONTESTS;
}

/*
 * No peer says anything of the host: it is asked once its MAC has come to another place, and
 * before anybody knows where its MAC is if a peer has the address with another one
 */
static bool asks_there(const struct leaf *l)
{
	if (l->host <= ZADDR_HOST_WRITTEN)
		return false;
	if (l->here[l->mac])
		return l->port && !l->spoke_there;
	return l->kept.mac != NO_MAC && l->kept.mac != l->mac &&
	       !(l->host == ZADDR_HOST_ANSWERED && l->spoke_there);
}

static struct zneigh_facts facts_of(const struct leaf *l, uint8_t row_mac)
{
	uint8_t left = l->mac != NO_MAC ? NO_MAC
		       : row_mac	? row_mac
		       : obj_known(l)	? l->obj.shown.octet[5]
					: NO_MAC;
	const bool peers = l->peer_active || l->peer_proxy;
	struct zneigh_facts facts = {
		.has_l2 = true,
		.service = 1,
		.known = obj_known(l) && zfdb_row_known(l->obj.service, 1),
		.kind = l->mac == NO_MAC ? ZNEIGH_KIND_NONE : ZNEIGH_KIND_LOCAL,
		.mac = mac_of(l->mac),
		.active = l->active,
		.peer_active = l->peer_active,
		.peer_proxy = l->peer_proxy,
		.at_segment = l->here[row_mac != NO_MAC ? row_mac : l->mac],
		.left_mac = mac_of(left),
		.here = l->here[left],
		.kernel_vouches = true,
	};

	if (l->mac == NO_MAC)
		return facts;
	facts.asks = !peers && asks_there(l);
	facts.unheard = peers && !l->active;
	facts.in_reach = l->here[l->mac] && l->port;
	facts.elsewhere = l->host == ZADDR_HOST_ANSWERED && !l->spoke_there;
	facts.before = l->heard;
	facts.announced = claims_it(l);
	if (fault == FAULT_MOVED_NOT_ASKED)
		facts.asks = false;
	if (fault == FAULT_ELSEWHERE_COUNTS)
		facts.elsewhere = false;
	if (fault == FAULT_NOT_ASKED)
		facts.announced = false;
	if (fault == FAULT_SILENT_ASKED)
		facts.announced = true;
	return facts;
}

static void row_step(struct leaf *l, enum zfdb_event_kind kind, const struct told *answer)
{
	const struct zneigh_facts facts = facts_of(l, NO_MAC);
	struct zneigh_event ev = { .kind = kind };

	ev.now = 1;
	ev.waits = true;
	ev.device_lives = true;
	ev.start_over = l->start_over;
	ev.service = 1;
	ev.request = 1;
	ev.wish = zneigh_wish(&facts);
	zneigh_wish_seen(&ev.wish, &facts, obj_known(l) ? &l->obj : NULL);
	if (fault == FAULT_ASKED_ON)
		ev.wish.again |= ev.wish.want == ZNEIGH_WANT_KERNEL && ev.wish.ask;
	if (answer)
		ev.result = answer->outcome;
	if (!zneigh_step(&l->obj, &ev).send || kind != ZFDB_EV_SEND)
		return;
	ev.kind = ZFDB_EV_QUEUED;
	zneigh_step(&l->obj, &ev);
	l->landed = l->crossed = false;
}

/* What is due is sent in a turn of its own */
static bool turn(struct leaf *l)
{
	if (l->obj.state != ZFDB_DUE)
		return false;
	row_step(l, ZFDB_EV_SEND, NULL);
	return true;
}

/* As zneigh_table_kick(): a row that zebra has not made needs no object */
static void row_changed(struct leaf *l)
{
	const struct zneigh_facts facts = facts_of(l, NO_MAC);
	const struct zneigh_wish wish = zneigh_wish(&facts);

	if (obj_known(l) || wish.want == ZNEIGH_WANT_SYNC || (wish.ask && !is_zero_mac(&wish.mac)))
		row_step(l, ZFDB_EV_KICK, NULL);
}

/* The result is on its way to zebra */
static bool result_told(struct leaf *l)
{
	if (!l->holds_result)
		return false;
	if (l->n == QUEUE) {
		breaks(BROKEN_MODEL);
		return true;
	}
	l->queue[l->n++] = (struct told){ .result = true, .outcome = l->result };
	l->holds_result = false;
	l->result = (struct zfdb_dev_result){};
	return true;
}

/*
 * misses: the first look finds no row, though there is one.
 * late: the result comes by an event of its own
 */
static bool operation(struct leaf *l, bool misses, bool late)
{
	struct zneigh_operation op = { .wish = l->obj.sent };
	enum zfdb_dev_msg msg;
	struct zneigh_answer answer;
	bool missed = misses, crossed;

	if (l->obj.state != ZFDB_OUT || l->landed || (misses && !l->row.there))
		return false;
	/* the answer of the host at its new place was not read when this was sent */
	crossed = l->crossed;
	for (unsigned int i = 0; i < l->n; i++)
		crossed |= !l->queue[i].result && l->queue[i].word == ANSWER;
	for (msg = zneigh_next(&op, NULL); msg != ZFDB_DEV_MSG_END;
	     msg = zneigh_next(&op, &answer)) {
		if (op.phase == ZNEIGH_PHASE_UNMARK && op.wish.ask_once &&
		    op.found.state != NUD_PROBE) {
			l->asked_there = op.wish.moved;
			if (l->may_ask)
				l->may_ask--;
			else if (!l->was_read && !(op.wish.moved && crossed))
				breaks(BROKEN_ASKED_TWICE);
		}
		if (fault == FAULT_ANSWER_GROWS_OLD && op.wish.stale &&
		    op.write.state == NUD_PROBE && op.found.state == NUD_REACHABLE)
			op.write.state = NUD_STALE;
		kernel_takes(l, msg, &op.write, &answer);
		if (!misses || msg != ZFDB_DEV_MSG_LOOK)
			continue;
		answer = (struct zneigh_answer){ .kind = ZFDB_DEV_ANSWER_ERROR, .err = ENOENT };
		misses = false;
	}
	/* there was no look */
	if (misses)
		return false;
	if (missed && fault == FAULT_MISS_IS_BELIEVED && !l->row.synced)
		op.result = (struct zfdb_dev_result){ .outcome = ZFDB_DEV_NO_ROW };
	l->landed = true;
	l->holds_result = true;
	l->result = op.result;
	return late || result_told(l);
}

/* ---- zebra: the entry ---- */

static bool entry_told(const struct leaf *l)
{
	return l->mac != NO_MAC && l->placed && (l->active || l->peer_active);
}

/* What zebra has told bgpd of the host here */
static struct route own_route(const struct leaf *l)
{
	if (!entry_told(l))
		return (struct route){};
	return (struct route){ .mac = l->mac, .seq = l->seq, .proxy = !l->active };
}

static void entry_ends(struct leaf *l)
{
	l->mac = NO_MAC;
	l->host = ZADDR_HOST_NONE;
	l->active = l->peer_active = l->peer_proxy = l->held = false;
	l->spoke_there = l->vouched = false;
	l->seq = 0;
	l->heard = (struct zneigh_row){};
	row_changed(l);
}

static void host_heard(struct leaf *l, uint8_t mac, bool active, enum zaddr_host host, bool spoke)
{
	bool moves = l->mac != mac;

	if (l->mac == NO_MAC) {
		l->seq = l->mac_seq[mac];
	} else if (moves) {
		l->mac_seq[mac] = MAX(l->mac_seq[mac], l->mac_seq[l->mac] + 1);
		l->seq = l->mac_seq[mac];
		l->peer_active = l->peer_proxy = l->held = false;
	}
	if (moves)
		l->vouched = false;
	/* one that is heard while its port is away has spoken by the network */
	if (moves || spoke || l->host <= ZADDR_HOST_WRITTEN)
		l->spoke_there = l->port || !l->here[mac];
	l->host = host;
	l->mac = mac;
	l->active = active;
	l->placed = l->here[mac];
	if (!l->placed)
		l->seq = 0;
	if (moves)
		row_changed(l);
}

/* The MAC of the entry has come to another place: zaddr_mac_placed() */
static void place_changes(struct leaf *l)
{
	l->answer_is_new = false;
	if (l->mac == NO_MAC)
		return;
	l->spoke_there = l->vouched = false;
	if (l->port && l->host > ZADDR_HOST_WRITTEN)
		l->may_ask++;
	row_changed(l);
}

/* The bridge tells of the MAC, or the peer's route: zebra_evpn_process_neigh_on_local_mac_change() */
static void mac_comes(struct leaf *l, uint8_t mac)
{
	l->here[mac] = true;
	if (l->mac != mac)
		return;
	l->placed = true;
	l->seq = l->mac_seq[mac];
	/* one that had answered is said on while it is asked */
	l->active = l->host == ZADDR_HOST_ANSWERED || fault == FAULT_MAC_IS_ANSWER;
	if (fault != FAULT_MAC_ASKS_NOBODY)
		place_changes(l);
}

static unsigned int unread_claims(const struct leaf *l)
{
	unsigned int n = 0;

	for (unsigned int i = 0; i < l->n; i++)
		n += !l->queue[i].result && l->queue[i].word == CLAIM;
	return n;
}

static void route_installed(struct leaf *l, const struct route *r)
{
	bool other = l->mac != NO_MAC && l->mac != r->mac;
	struct leaf was;

	/* the peer's route of the MAC alone goes in front of it */
	if (!l->here[r->mac])
		mac_comes(l, r->mac);
	was = *l;
	l->mac_seq[r->mac] = MAX(l->mac_seq[r->mac], r->seq);
	if (l->mac != NO_MAC) {
		struct zneigh_facts facts = facts_of(l, NO_MAC);
		struct ethaddr mac = mac_of(r->mac);
		bool takes;

		if (l->claims && fault == FAULT_NO_ROUTE_TAKES)
			takes = !other;
		else if (l->claims && fault == FAULT_ROUTE_TAKES)
			takes = true;
		else
			takes = zneigh_route_takes(&facts, l->seq, entry_told(l), &mac, r->seq);
		if (!takes)
			return;
	}
	l->placed = true;
	if (l->mac == NO_MAC || other) {
		l->active = l->peer_active = l->peer_proxy = l->held = false;
		l->host = ZADDR_HOST_WRITTEN;
		l->spoke_there = l->vouched = false;
		l->seq = 0;
	}
	l->mac = r->mac;
	l->peer_proxy = r->proxy;
	if (r->proxy) {
		l->held |= l->peer_active;
	} else {
		l->peer_active = true;
		l->held = false;
		if (claims_it(l) && fault != FAULT_PEER_ENDS_NOTHING)
			l->host = ZADDR_HOST_OLD;
		if (l->claims == r->mac) {
			l->claims = NO_MAC;
			/* what is left to ask for are the claims that zebra has not read */
			if (l->obj.state != ZFDB_OUT)
				l->may_ask = unread_claims(l);
		}
	}
	l->seq = MAX(l->seq, r->seq);
	if (other && was.claims == was.mac && was.mac != NO_MAC && r->seq < was.seq)
		breaks(BROKEN_UNDONE);
	if (other)
		l->claims = NO_MAC;
	row_changed(l);
}

/* The host is asked again if its answer was not read before a peer spoke of it */
static void peers_word_ends(struct leaf *l)
{
	if (!l->peer_active && !l->peer_proxy && asks_there(l))
		l->may_ask++;
	row_changed(l);
}

static void route_uninstalled(struct leaf *l, uint8_t mac)
{
	if (l->mac != mac)
		return;
	l->peer_proxy = false;
	l->held |= l->peer_active;
	peers_word_ends(l);
}

static bool hold_ends(struct leaf *l)
{
	if (!l->held)
		return false;
	l->held = l->peer_active = false;
	peers_word_ends(l);
	return true;
}

static void host_gone(struct leaf *l)
{
	if (l->mac == NO_MAC)
		return;
	l->vouched = false;
	if (fault != FAULT_WORD_STAYS) {
		l->host = ZADDR_HOST_NONE;
		l->spoke_there = false;
	}
	if (l->peer_active || l->peer_proxy) {
		l->active = false;
		return;
	}
	entry_ends(l);
	if (l->kept.mac != NO_MAC)
		route_installed(l, &l->kept);
}

/* zebra reads what the kernel has told, or the result of an operation */
static bool reads(struct leaf *l)
{
	const struct told first = l->queue[0];
	const uint8_t mac = mac_in(&first.row);
	const bool known = obj_known(l);
	const bool spoke = zneigh_row_spoke(&first.row) != ZADDR_SPOKE_NOT;
	const struct zneigh_obj *obj = known ? &l->obj : NULL;
	struct zneigh_facts facts;
	struct zneigh_wish wish;
	enum zneigh_news news;
	enum zaddr_host host;
	uint8_t behind;

	if (!l->n)
		return false;
	memmove(l->queue, l->queue + 1, --l->n * sizeof(l->queue[0]));
	memset(&l->queue[l->n], 0, sizeof(l->queue[0]));
	if (first.result) {
		row_step(l, ZFDB_EV_ANSWER, &first);
		return true;
	}

	facts = facts_of(l, mac);
	behind = l->old_read;
	l->old_read = first.row.of_read && known && l->obj.state != ZFDB_SETTLED &&
				      l->mac != NO_MAC && l->mac != mac
			      ? mac
			      : NO_MAC;
	if (zneigh_is_old(&facts, &first.row, obj)) {
		if (fault == FAULT_OLD_IS_NOTED) {
			l->heard = first.row;
			zneigh_shown(&l->obj, &first.row);
		}
		return true;
	}
	news = zneigh_news(&facts, &first.row, obj);
	if (fault == FAULT_READ_IS_OLD && first.row.of_read && known && l->mac != NO_MAC &&
	    mac != l->mac)
		news = ZNEIGH_NEWS_NONE;
	host = zneigh_host_word(&facts, &first.row, obj, news, l->host);
	/* an answer of the peer that is read in front of a claim is one to it */
	if (l->peer_active && l->mac == mac && host == ZADDR_HOST_CLAIMED &&
	    fault != FAULT_PEER_ENDS_NOTHING)
		host = ZADDR_HOST_OLD;
	if (fault == FAULT_CLAIM_IS_ANSWER && host == ZADDR_HOST_CLAIMED) {
		news = ZNEIGH_NEWS_ANSWERED;
		host = ZADDR_HOST_ANSWERED;
	}
	if (first.word == CLAIM && news == ZNEIGH_NEWS_NONE && l->mac != NO_MAC && l->mac != mac &&
	    behind == mac)
		breaks(BROKEN_DEAF);
	if (fault == FAULT_UNKNOWN_NOT_ASKED && l->mac == NO_MAC && host == ZADDR_HOST_CLAIMED)
		host = ZADDR_HOST_OLD;
	if (l->mac != NO_MAC)
		l->heard = first.row;
	if (first.word == ANSWER || first.row.whose == ZNEIGH_NOBODYS)
		l->claims = NO_MAC;
	if (first.word == ANSWER) {
		l->answered |= 1 << mac;
		l->crossed |= l->obj.state == ZFDB_OUT && l->obj.sent.moved;
	}
	if (first.word == CLAIM)
		l->answered &= ~(1 << mac);

	switch (news) {
	case ZNEIGH_NEWS_NONE:
		break;
	case ZNEIGH_NEWS_ANSWERED:
		host_heard(l, mac, true, host, spoke);
		if (first.word == CLAIM && !l->here[mac])
			l->claims = mac;
		break;
	case ZNEIGH_NEWS_NOT_ACTIVE:
		host_heard(l, mac, false, host, spoke);
		/* that a peer hears the host is an answer to it */
		if (first.word == CLAIM && !l->peer_active)
			l->claims = mac;
		break;
	case ZNEIGH_NEWS_GONE:
		host_gone(l);
		break;
	/* no host here is one that others can speak for */
	case ZNEIGH_NEWS_NO_ANSWER:
		assert(!"a missing answer");
		break;
	}
	if (l->mac != NO_MAC)
		l->heard = first.row;
	if (l->mac == mac && first.word == ANSWER)
		l->vouched = true;

	if (obj_known(l))
		zneigh_shown(&l->obj, &first.row);
	facts = facts_of(l, NO_MAC);
	wish = zneigh_wish(&facts);
	zneigh_wish_seen(&wish, &facts, obj_known(l) ? &l->obj : NULL);
	if (zneigh_as_wished(&first.row, &wish) && !wish.again &&
	    (obj_known(l) || first.row.whose == ZNEIGH_HOSTS || first.row.whose == ZNEIGH_NOBODYS)) {
		if (zneigh_is_over(&l->obj))
			l->obj = (struct zneigh_obj){};
		return true;
	}
	if (obj_known(l)) {
		row_step(l, ZFDB_EV_KICK, NULL);
		return true;
	}
	row_step(l, ZFDB_EV_KICK, NULL);
	zneigh_shown(&l->obj, &first.row);
	return true;
}

/* ---- bgpd ---- */

static bool same_route(const struct route *a, const struct route *b)
{
	return a->mac == b->mac && a->seq == b->seq && a->proxy == b->proxy;
}

/*
 * What bgpd has for zebra: the route of the peer with the highest number, and beside a
 * host here that wins or has the same MAC what the peer says of that MAC
 */
static struct route for_zebra(const struct leaf *l)
{
	const struct route own = own_route(l);
	const struct route *best = &l->from_peer[OLD];

	if (l->from_peer[NEW].mac && (!best->mac || l->from_peer[NEW].seq >= best->seq))
		best = &l->from_peer[NEW];
	if (own.mac && own.seq >= best->seq)
		best = &l->from_peer[own.mac];
	return *best;
}

static bool bgpd_tells(struct leaf *l)
{
	const struct route now = for_zebra(l), was = l->kept;

	if (same_route(&now, &was))
		return false;
	l->kept = now;
	if (was.mac != NO_MAC && was.mac != now.mac)
		route_uninstalled(l, was.mac);
	if (now.mac != NO_MAC)
		route_installed(l, &now);
	return true;
}

/*
 * What leaf i says now comes to the other leaf: the end of the route for the other MAC
 * in front of the one for this MAC, as one session brings them
 */
static bool route_travels(struct world *w, unsigned int i)
{
	const struct route own = own_route(&w->l[i]);
	struct route *there = w->l[!i].from_peer;

	if (w->left.alone)
		return false;
	for (uint8_t mac = OLD; mac < MACS; mac++) {
		if (own.mac == mac || !there[mac].mac)
			continue;
		there[mac] = (struct route){};
		return true;
	}
	if (own.mac == NO_MAC || same_route(&own, &there[own.mac]))
		return false;
	there[own.mac] = own;
	return true;
}

/* ---- the events ---- */

enum happens {
	/* what goes on by itself */
	READ,
	TURN = READ + LEAVES,
	PAUSE_ENDS = TURN + LEAVES,
	OPERATION = PAUSE_ENDS + LEAVES,
	PROBE_ENDS = OPERATION + LEAVES,
	BGPD_TELLS = PROBE_ENDS + LEAVES,
	START_IS_OVER = BGPD_TELLS + LEAVES,
	ROUTE_TRAVELS = START_IS_OVER + LEAVES,
	MAC_COMES = ROUTE_TRAVELS + LEAVES,
	RESULT = MAC_COMES + LEAVES,
	BY_ITSELF = RESULT + LEAVES,

	/* what comes from outside: which leaves hear the claim is a mask */
	HOST_CLAIMS = BY_ITSELF,
	HOST_DIES = HOST_CLAIMS + 2 * 3,
	ROW_AGES = HOST_DIES + 2,
	PACKET = ROW_AGES + LEAVES,
	HOLD_ENDS = PACKET + LEAVES,
	ZEBRA_RESTARTS = HOLD_ENDS + LEAVES,
	BGPD_RESTARTS = ZEBRA_RESTARTS + LEAVES,
	PORT_GOES = BGPD_RESTARTS + LEAVES,
	LOOK_MISSES = PORT_GOES + LEAVES,
	TABLE_READ = LOOK_MISSES + LEAVES,
	MESSAGE_LOST = TABLE_READ + LEAVES,
	MAC_MOVES = MESSAGE_LOST + LEAVES,
	HAPPENS_MAX = MAC_MOVES + LEAVES,
};

static bool happen(struct world *w, unsigned int what);

static bool at_rest(const struct world *w)
{
	for (unsigned int what = 0; what < BY_ITSELF; what++) {
		struct world next = *w;

		if (happen(&next, what))
			return false;
	}
	return true;
}

static bool host_claims(struct world *w, uint8_t mac, unsigned int mask)
{
	unsigned int told = 0;
	bool rest, known = true;

	if (!w->left.claims || !w->alive[mac] || (!w->l[0].port && !w->l[1].port))
		return false;
	rest = at_rest(w);
	w->left.claims--;
	w->has_ip[mac] = true;
	w->spoke[mac] = true;
	if (!w->left.both_answer)
		w->has_ip[mac == OLD ? NEW : OLD] = false;
	w->last = mac;
	/* a claim that no row shows changes nothing */
	w->excused = true;
	for (unsigned int i = 0; i < LEAVES; i++) {
		if (!(mask & (1 << i)))
			continue;
		if (!kernel_hears(&w->l[i], mac, NUD_STALE, CLAIM))
			continue;
		w->l[i].may_ask++;
		w->excused = false;
		known &= w->l[i].here[mac];
		told++;
	}
	w->one_leaf = told != LEAVES;
	/*
	 * A leaf that has heard the host at its own port has the MAC from the bridge first. One
	 * that hears it over the overlay is not alone: the leaf at the port has heard it too.
	 * Until the MAC comes a route that is on its way takes the address from the claim
	 */
	w->excused |= w->one_leaf ? !rest || !known : !rest && !known;
	return true;
}

static bool zebra_restarts(struct world *w, unsigned int i)
{
	struct leaf *l = &w->l[i], was = *l;

	if (!w->left.restarts || !macs_known(w))
		return false;
	w->left.restarts--;
	*l = (struct leaf){
		.row = was.row,
		.port = was.port,
		.answered = was.answered,
		/* zebra has seen no other place of the MAC */
		.answer_is_new = CHECK_FLAG(was.row.state, NUD_REACHABLE),
	};
	memcpy(l->here, was.here, sizeof(l->here));
	memcpy(l->from_peer, was.from_peer, sizeof(l->from_peer));
	w->restarted = true;
	/* it has not asked yet: by the mark of the row nobody can tell that this is a claim */
	if (was.row.whose == ZNEIGH_SYNC && mac_in(&was.row) == w->last &&
	    !CHECK_FLAG(was.answered, 1 << w->last))
		w->excused = true;
	/*
	 * It was asking the host at its new place, and what the row says now is no answer. An
	 * older route of the peer can have the address until the host speaks again
	 */
	if (was.mac == w->last &&
	    (!was.spoke_there || (was.asked_there && was.row.state == NUD_PROBE)))
		w->excused = true;
	/* whose row it is nobody knows any more: it can be a claim */
	l->may_ask = 1;
	if (!l->row.there)
		return true;
	/* zebra reads the kernel's table before it hears bgpd */
	table_read(l);
	return reads(l);
}

static bool bgpd_restarts(struct world *w, unsigned int i)
{
	struct leaf *l = &w->l[i];
	uint8_t was = l->kept.mac;

	if (!w->left.restarts || !macs_known(w))
		return false;
	w->left.restarts--;
	memset(l->from_peer, 0, sizeof(l->from_peer));
	memset(w->l[!i].from_peer, 0, sizeof(l->from_peer));
	l->kept = (struct route){};
	if (was != NO_MAC)
		route_uninstalled(l, was);
	return true;
}

static bool happen(struct world *w, unsigned int what)
{
	unsigned int i = what & 1;
	struct leaf *l = &w->l[i];

	if (what < TURN)
		return reads(l);
	if (what < PAUSE_ENDS)
		return turn(l);
	if (what < OPERATION) {
		if (l->obj.state != ZFDB_HOLD)
			return false;
		l->obj.next_try = 0;
		row_step(l, ZFDB_EV_PAUSE_OVER, NULL);
		return true;
	}
	if (what < PROBE_ENDS)
		return operation(l, false, w->left.late_result);
	if (what < BGPD_TELLS)
		return probe_ends(w, i);
	if (what < START_IS_OVER)
		return bgpd_tells(l);
	if (what < ROUTE_TRAVELS) {
		const struct route now = for_zebra(l);

		if (l->start_over || l->n || !same_route(&now, &l->kept))
			return false;
		l->start_over = true;
		if (l->obj.asleep)
			row_changed(l);
		return true;
	}
	if (what < MAC_COMES)
		return route_travels(w, i);
	if (what >= RESULT && what < BY_ITSELF)
		return result_told(l);
	if (what < BY_ITSELF) {
		for (uint8_t mac = OLD; mac < MACS; mac++) {
			if (!w->spoke[mac] || l->here[mac])
				continue;
			mac_comes(l, mac);
			return true;
		}
		return false;
	}

	if (what < HOST_DIES)
		return host_claims(w, (what - HOST_CLAIMS) / 3 + OLD, (what - HOST_CLAIMS) % 3 + 1);
	if (what >= MAC_MOVES) {
		/* to another port of this leaf, and at once back to its segment */
		if (!w->left.moves || l->mac == NO_MAC || !l->here[l->mac] || !l->port)
			return false;
		w->left.moves--;
		w->disturbed = true;
		place_changes(l);
		return true;
	}
	if (what >= MESSAGE_LOST) {
		/*
		 * Of a host that has spoken or answered, with nothing under way for the row. zebra
		 * ends when the kernel says that it has dropped messages, so with an operation
		 * under way the message comes too
		 */
		if (!w->left.losses || l->n != 1 || l->queue[0].result ||
		    l->queue[0].row.whose == ZNEIGH_NOBODYS || l->obj.state == ZFDB_OUT ||
		    l->obj.state == ZFDB_DUE)
			return false;
		w->left.losses--;
		/* the read does not say where the host has answered, so it is asked again */
		if (l->host == ZADDR_HOST_ANSWERED && !l->spoke_there)
			l->may_ask++;
		l->n = 0;
		table_read(l);
		return reads(l);
	}
	if (what >= TABLE_READ) {
		if (!w->left.reads || !l->row.there)
			return false;
		w->left.reads--;
		table_read(l);
		/*
		 * As at a start nobody can tell since when the row is there. How often it is
		 * asked is not promised from now on, one question for nothing does no harm
		 */
		l->was_read = true;
		return true;
	}
	if (what >= LOOK_MISSES) {
		if (!w->left.misses || !operation(l, true, false))
			return false;
		w->left.misses--;
		return true;
	}
	/* the caller drops what does not happen */
	w->disturbed = true;
	if (what < ROW_AGES) {
		uint8_t mac = what - HOST_DIES + OLD;

		if (!w->left.deaths || !w->alive[mac])
			return false;
		w->left.deaths--;
		w->alive[mac] = false;
		/* until now two hosts have answered, and either could have the address */
		if (mac != w->last && w->has_ip[mac])
			w->excused = true;
		return true;
	}
	if (what < PACKET) {
		/* an operation is much faster than that */
		if (!w->left.ages || !l->row.there || l->row.state != NUD_REACHABLE || l->n ||
		    l->obj.state == ZFDB_DUE || l->obj.state == ZFDB_OUT)
			return false;
		w->left.ages--;
		l->row.state = NUD_STALE;
		tell(l, KERNELS);
		/* a host that has grown silent at both leaves is nobody's */
		w->excused = true;
		return true;
	}
	if (what < HOLD_ENDS) {
		if (!w->left.packets || !l->row.there || l->row.state != NUD_STALE)
			return false;
		w->left.packets--;
		l->row.state = NUD_PROBE;
		tell(l, KERNELS);
		return true;
	}
	if (what < ZEBRA_RESTARTS) {
		if (!w->left.holds || !hold_ends(l))
			return false;
		w->left.holds--;
		return true;
	}
	if (what < BGPD_RESTARTS)
		return zebra_restarts(w, i);
	if (what < PORT_GOES)
		return bgpd_restarts(w, i);
	if (!w->left.ports || !l->port)
		return false;
	w->left.ports--;
	l->port = false;
	place_changes(l);
	return true;
}

/* ---- the walk ---- */

struct key {
	uint64_t a, b;
};

static struct key *seen;
static bool *on_path;
static size_t seen_size, seen_count;
static unsigned int rests, longest;

static void mix(struct key *key, uint64_t value)
{
	key->a = (key->a ^ value) * 0x9e3779b97f4a7c15ULL;
	key->a ^= key->a >> 29;
	key->b = (key->b + value + 1) * 0xc2b2ae3d27d4eb4fULL;
	key->b ^= key->b >> 31;
}

/*
 * All of a state, so a field that is new in one of the structures is part of the key at once:
 * two states with one key count as one, and what lies behind the second is not looked at.
 * Left out are the way to the state and what is named here, nobody reads that
 */
static struct key key_of(const struct world *w)
{
	struct key key = { 1, 2 };
	struct world state;
	uint64_t part;
	size_t at;

	memcpy(&state, w, offsetof(struct world, path));
	__builtin_clear_padding(&state);
	for (unsigned int i = 0; i < LEAVES; i++) {
		state.l[i].heard.of_read = false;
		state.l[i].obj.last.asked = state.l[i].obj.last.replaced = false;
		/* the judge asks for it at a row that is reachable */
		state.l[i].answer_is_new &= CHECK_FLAG(state.l[i].row.state, NUD_REACHABLE);
	}
	for (at = 0; at + sizeof(part) <= offsetof(struct world, path); at += sizeof(part)) {
		memcpy(&part, (const uint8_t *)&state + at, sizeof(part));
		mix(&key, part);
	}
	part = 0;
	memcpy(&part, (const uint8_t *)&state + at, offsetof(struct world, path) - at);
	if (at < offsetof(struct world, path))
		mix(&key, part);
	return key;
}

static size_t seen_at(const struct key *key)
{
	size_t at = key->a & (seen_size - 1);

	while ((seen[at].a || seen[at].b) && (seen[at].a != key->a || seen[at].b != key->b))
		at = (at + 1) & (seen_size - 1);
	return at;
}

static void seen_new(size_t size)
{
	struct key *keys = seen;
	bool *paths = on_path;
	size_t old = seen_size;

	seen = XCALLOC(MTYPE_TEST_SEEN, size * sizeof(*seen));
	on_path = XCALLOC(MTYPE_TEST_SEEN, size * sizeof(*on_path));
	seen_size = size;
	for (size_t i = 0; i < old; i++) {
		size_t at;

		if (!keys[i].a && !keys[i].b)
			continue;
		at = seen_at(&keys[i]);
		seen[at] = keys[i];
		on_path[at] = paths[i];
	}
	XFREE(MTYPE_TEST_SEEN, keys);
	XFREE(MTYPE_TEST_SEEN, paths);
}

/* What holds in each state */
static void judge(const struct world *w)
{
	for (unsigned int i = 0; i < LEAVES; i++) {
		const struct route own = own_route(&w->l[i]);

		if (own.mac && !w->ever_answered[own.mac])
			breaks(BROKEN_UNHEARD);
		if (own.mac && !own.proxy && !CHECK_FLAG(w->l[i].answered, 1 << own.mac))
			breaks(BROKEN_UNHEARD);
	}
}

/* What holds when nothing goes on by itself any more */
static void judge_rest(const struct world *w)
{
	uint8_t other = w->last == OLD ? NEW : OLD;
	bool said = false;

	rests++;
	/*
	 * An entry that has gone to another host and has come back by a route does not know that
	 * the MAC has moved, and takes a row that is read for an answer. The end of the question
	 * is told behind that read, so this is asked at rest
	 */
	for (unsigned int i = 0; i < LEAVES; i++)
		if (w->l[i].host == ZADDR_HOST_ANSWERED && w->l[i].spoke_there && !w->l[i].vouched)
			breaks(BROKEN_OLD_ANSWER);
	/* the kernel asks the host of a synchronized row by itself, when that has grown old */
	for (unsigned int i = 0; i < LEAVES; i++)
		if (w->l[i].port && w->l[i].active && !w->l[i].spoke_there &&
		    !w->l[i].peer_active && !w->l[i].peer_proxy)
			breaks(BROKEN_MOVED);
	if (w->excused || (w->one_leaf && w->disturbed) || !w->last || !w->alive[w->last] ||
	    !w->has_ip[w->last] || (!w->l[0].port && !w->l[1].port))
		return;
	/* two hosts that answer for one address: who is advertised is not promised */
	if (w->alive[other] && w->has_ip[other])
		return;
	for (unsigned int i = 0; i < LEAVES; i++) {
		const struct route own = own_route(&w->l[i]);

		if (own.mac == w->last && !own.proxy)
			said = true;
		if (own.mac == other && !(w->restarted && own.proxy))
			breaks(BROKEN_REST);
	}
	if (!said)
		breaks(BROKEN_REST);
}

static void show(const struct world *w)
{
	printf("    %s, behind:", promises[broken]);
	for (unsigned int i = 0; i < w->steps; i++)
		printf(" %u", w->path[i]);
	printf("\n");
	for (unsigned int i = 0; i < LEAVES; i++) {
		const struct leaf *l = &w->l[i];

		printf("    leaf %u: row whose %d state 0x%x MAC %d, entry MAC %d seq %d%s%s%s%s%s, kept MAC %d seq %d%s, wrote %d %d, shown %d\n",
		       i + 1, l->row.whose, l->row.state, mac_in(&l->row), l->mac, l->seq,
		       l->active ? " active" : "", l->peer_active ? " peer-active" : "",
		       l->peer_proxy ? " peer-proxy" : "", l->held ? " held" : "",
		       claims_it(l) ? " claimed" : "", l->kept.mac, l->kept.seq,
		       l->kept.proxy ? " proxy" : "", l->obj.wrote[0].octet[5],
		       l->obj.wrote[1].octet[5], l->obj.shown.octet[5]);
	}
}

/* Whether happen() can do something with what is left. Most of a walk has little left */
static bool is_left(const struct setup *left, unsigned int what)
{
	if (what < HOST_CLAIMS)
		return true;
	if (what < HOST_DIES)
		return left->claims;
	if (what < ROW_AGES)
		return left->deaths;
	if (what < PACKET)
		return left->ages;
	if (what < HOLD_ENDS)
		return left->packets;
	if (what < ZEBRA_RESTARTS)
		return left->holds;
	if (what < PORT_GOES)
		return left->restarts;
	if (what < LOOK_MISSES)
		return left->ports;
	if (what < TABLE_READ)
		return left->misses;
	if (what < MESSAGE_LOST)
		return left->reads;
	if (what < MAC_MOVES)
		return left->losses;
	return left->moves;
}

/*
 * What disturbs a claim: a host, a row, a daemon or a port, not what a look, a read or a message
 * does to a question that is under way. If calm it comes only when nothing goes on by itself
 */
static bool calm;

static bool disturbs(unsigned int what)
{
	return what >= HOST_DIES && (what < LOOK_MISSES || what >= MAC_MOVES);
}

/* false: a promise is broken, and the walk is over */
static bool walk(const struct world *from)
{
	struct key key = key_of(from);
	size_t at = seen_at(&key);
	bool rest = true;
	struct world w;

	if (seen[at].a || seen[at].b) {
		if (!on_path[at])
			return true;
		breaks(BROKEN_NO_END);
		show(from);
		return false;
	}
	if (++seen_count * 2 > seen_size) {
		seen_new(seen_size * 2);
		at = seen_at(&key);
	}
	seen[at] = key;
	on_path[at] = true;
	longest = MAX(longest, from->steps);

	for (unsigned int what = 0; what < HAPPENS_MAX; what++) {
		/* what comes from outside never comes back to a state before it */
		if (what == BY_ITSELF) {
			if (rest)
				judge_rest(from);
			if (broken != KEPT) {
				show(from);
				return false;
			}
			on_path[seen_at(&key)] = false;
		}
		if (!is_left(&from->left, what) || (calm && !rest && disturbs(what)))
			continue;
		w = *from;
		if (!happen(&w, what))
			continue;
		if (what < BY_ITSELF)
			rest = false;
		if (w.steps == PATH_MAX_LEN)
			breaks(BROKEN_NO_END);
		else
			w.path[w.steps++] = what;
		judge(&w);
		if (broken != KEPT) {
			show(&w);
			return false;
		}
		if (!walk(&w))
			return false;
	}
	return true;
}

/* How the address is at first */
enum start { START_NOBODY, START_BOTH_HEAR, START_ONE_HEARS, START_MAX };

static const char *const starts[] = {
	[START_NOBODY] = "nobody has it",
	[START_BOTH_HEAR] = "both leaves hear a host",
	[START_ONE_HEARS] = "one leaf hears a host",
};

static void rest(struct world *w)
{
	for (bool more = true; more;) {
		more = false;
		for (unsigned int what = 0; what < BY_ITSELF; what++)
			more |= happen(w, what);
	}
}

static void begins(struct world *w, enum start how, const struct setup *setup)
{
	*w = (struct world){ .left = *setup };
	w->alive[OLD] = w->alive[NEW] = true;
	for (unsigned int i = 0; i < LEAVES; i++) {
		w->l[i].port = true;
		w->l[i].start_over = true;
		w->l[i].here[OLD] = how != START_NOBODY || !setup->new_mac;
		w->l[i].here[NEW] = !setup->new_mac;
		if (how == START_NOBODY || (i && how == START_ONE_HEARS))
			continue;
		w->has_ip[OLD] = true;
		w->last = OLD;
		w->ever_answered[OLD] = true;
		kernel_hears(&w->l[i], OLD, NUD_REACHABLE, ANSWER);
	}
	rest(w);
}

static enum promise walked(enum start start, const struct setup *setup)
{
	struct world w;

	broken = KEPT;
	seen_count = 0;
	XFREE(MTYPE_TEST_SEEN, seen);
	XFREE(MTYPE_TEST_SEEN, on_path);
	seen_size = 0;
	seen_new(1 << 16);
	begins(&w, start, setup);
	walk(&w);
	return broken;
}

/* ---- a gap that is known ---- */

static bool is_said(const struct world *w, uint8_t mac)
{
	const struct route a = own_route(&w->l[0]), b = own_route(&w->l[1]);

	return (a.mac == mac || b.mac == mac) && (a.mac == mac || a.mac == NO_MAC) &&
	       (b.mac == mac || b.mac == NO_MAC);
}

/*
 * The first leaf asks a host at its new place and says it on meanwhile. The other leaf asks
 * another host, that has claimed the address there, and its answer is lost: so the route of
 * the first leaf counts again and is given back by proxy. The question at the first leaf
 * ends, and the number of the address with it. If the other host claims the address there
 * before that proxy route has come, some milliseconds, its number is too low, and the
 * address stays with the host that is gone until the other one speaks again.
 */
static void known_gap(void)
{
	/* NEW claims and answers at the first leaf, its MAC comes, OLD claims at the other one */
	static const uint8_t before[] = {
		HOST_CLAIMS + 3,   READ,       TURN,	      OPERATION,      READ,
		PROBE_ENDS,	   READ,       ROUTE_TRAVELS, BGPD_TELLS + 1, TURN + 1,
		OPERATION + 1,	   READ + 1,   MAC_COMES,     BGPD_TELLS,     ROUTE_TRAVELS,
		BGPD_TELLS + 1,	   TURN + 1,   OPERATION + 1, READ + 1,	      ROUTE_TRAVELS + 1,
		ROUTE_TRAVELS + 1, BGPD_TELLS, TURN,	      OPERATION,      READ,
		HOST_CLAIMS + 1,   READ + 1,   TURN + 1,      OPERATION + 1,  READ + 1,
		ROUTE_TRAVELS + 1, BGPD_TELLS, TURN,	      OPERATION,      READ,
	};
	struct world w;
	bool ok = true;

	begins(&w, START_ONE_HEARS,
	       &(struct setup){ .answers_to = LEAVES, .claims = 4, .new_mac = true });
	for (unsigned int i = 0; i < array_size(before); i++)
		ok &= happen(&w, before[i]);
	check("the gap: both leaves ask", ok && is_asked(&w.l[0]) && is_asked(&w.l[1]));

	w.has_ip[OLD] = false;
	ok = happen(&w, PROBE_ENDS + 1) && happen(&w, READ + 1) && happen(&w, TURN + 1) &&
	     happen(&w, OPERATION + 1) && happen(&w, READ + 1);
	/* the proxy route of the other leaf is on its way */
	ok = ok && happen(&w, PROBE_ENDS) && happen(&w, READ) && happen(&w, HOST_CLAIMS);
	rest(&w);
	check("the gap: the host that is gone has the address", ok && is_said(&w, NEW));
	ok = happen(&w, HOST_CLAIMS);
	rest(&w);
	check("the gap: until the other one speaks again", ok && is_said(&w, OLD));
}

/* ---- an answer in front of zebra's own write ---- */

/*
 * The second leaf writes the row for the word of its peer, and the host answers there before
 * the write is done. zebra has read the answer, and the kernel tells nobody of the write. So
 * a look at the table behind it still has to say that the host answers.
 */
static bool answer_in_front(struct world *w)
{
	begins(w, START_ONE_HEARS,
	       &(struct setup){ .answers_to = 1, .packets = 1, .restarts = 1, .reads = 1 });
	return happen(w, BGPD_RESTARTS + 1) && happen(w, TURN + 1) && happen(w, PACKET + 1) &&
	       happen(w, PROBE_ENDS + 1) && happen(w, READ + 1) && happen(w, READ + 1) &&
	       w->l[1].active && happen(w, OPERATION + 1);
}

static bool answer_stays(void)
{
	struct world w;
	bool ok = answer_in_front(&w);

	rest(&w);
	ok = ok && happen(&w, TABLE_READ + 1);
	rest(&w);
	return ok && w.l[1].active;
}

/*
 * The write asks the host again, and nobody answers this leaf: the host is silent, or its
 * answer goes to the other leaf. The peer has the address as before and this leaf goes on
 * with it by proxy. One operation writes the row again, one more looks at it because the host
 * is not active any more, and nobody is asked behind that
 */
static bool no_answer_leaves_the_peers(bool elsewhere)
{
	unsigned int sent = 0;
	struct world w;
	bool ok = answer_in_front(&w) && w.l[1].row.state == NUD_PROBE;

	if (elsewhere)
		w.left.answers_to = 0;
	else
		w.has_ip[OLD] = false;
	ok = ok && happen(&w, PROBE_ENDS + 1);
	for (bool more = true; more;) {
		more = false;
		for (unsigned int what = 0; what < BY_ITSELF; what++) {
			bool did = happen(&w, what);

			sent += did && what == OPERATION + 1;
			more |= did;
			/* the address is never without one that says it */
			ok = ok && is_said(&w, OLD) && w.l[0].active &&
			     w.l[1].row.state != NUD_PROBE;
		}
	}
	return ok && sent == 2 && !w.l[1].active && own_route(&w.l[1]).proxy &&
	       w.l[1].row.whose == ZNEIGH_SYNC && w.l[1].row.state == NUD_STALE;
}

/* ---- the walks ---- */

static const struct setup setups[] = {
	/* one against the host that has the address, and the first host again */
	{ .claims = 2 },
	{ .claims = 1, .deaths = 1, .packets = 1 },
	{ .claims = 1, .ages = 1, .holds = 1 },
	{ .claims = 1, .restarts = 1 },
	{ .claims = 1, .ports = 1 },
	{ .claims = 2, .new_mac = true },
	{ .claims = 1, .new_mac = true, .deaths = 1, .packets = 1 },
	{ .claims = 1, .new_mac = true, .restarts = 1 },
	/* the kernel's table doubles in milliseconds, a pause is longer */
	{ .claims = 2, .misses = 1 },
	{ .claims = 1, .late_result = true },
	{ .claims = 1, .late_result = true, .reads = 1 },
	{ .claims = 2, .losses = 1 },
	{ .claims = 1, .losses = 1, .late_result = true },
	{ .claims = 1, .late_result = true, .ages = 1, .holds = 1 },
	{ .claims = 1, .late_result = true, .deaths = 1, .packets = 1 },
	{ .claims = 1, .losses = 1, .ages = 1, .holds = 1 },
	{ .claims = 1, .losses = 1, .deaths = 1, .packets = 1 },
	{ .claims = 1, .late_result = true, .reads = 1, .ages = 1, .holds = 1 },
	{ .claims = 1, .late_result = true, .reads = 1, .deaths = 1, .packets = 1 },
	{ .claims = 1, .late_result = true, .reads = 2 },
	{ .claims = 1, .late_result = true, .reads = 2, .ages = 1, .holds = 1 },
	{ .claims = 1, .late_result = true, .reads = 2, .deaths = 1, .packets = 1 },
	{ .claims = 2, .reads = 1 },
	{ .claims = 1, .moves = 1 },
	{ .moves = 1, .late_result = true, .reads = 1 },
	{ .moves = 1, .deaths = 1, .packets = 1 },
	{ .moves = 1, .ages = 1, .holds = 1 },
	{ .moves = 1, .restarts = 1 },
	{ .claims = 1, .moves = 1, .late_result = true, .reads = 1 },
	{ .claims = 1, .moves = 1, .losses = 1 },
	{ .moves = 1, .alone = true, .deaths = 1, .packets = 1 },
};

/* From here on the program without an argument has no kernel that keeps a silent host's row */
#define SETUPS_SHORT 5
/* and these are walked with an argument alone: tens of millions of states each */
#define SETUPS_LONG 13

/* A MAC behind its claim with a host that has the address already has up to 50 million states */
static bool in_short(enum start how, unsigned int which)
{
	if (setups[which].new_mac && setups[which].claims == 1 && how != START_NOBODY)
		return false;
	if (setups[which].moves && setups[which].claims && setups[which].late_result)
		return false;
	return which < SETUPS_LONG || setups[which].moves;
}

/*
 * The program with an argument walks all that there is, billions of states. Without one it takes
 * less than a minute: one or two of the twelve ways to answer, two claims only with nothing else
 * beside them where nobody has the address, and what disturbs a claim comes at any time only
 * where nobody has the address and the MACs are known. Else it comes at rest. What is planted is
 * walked without these limits, in the way to answer that shows it.
 */
static bool walk_all;

static const char *const setup_names[] = {
	"two claims",
	"a host dies and a packet is sent",
	"a row grows old and a hold time ends",
	"a daemon starts again",
	"a port goes",
	"two claims, their MACs come behind them",
	"a MAC comes behind its claim, a host dies and a packet is sent",
	"a MAC comes behind its claim, a daemon starts again",
	"two claims, a look that misses the row",
	"a message in front of the result",
	"a read in front of the result",
	"two claims, a read in place of a message",
	"a read in place of a message, a message in front of the result",
	"a message in front of the result, a row grows old and a hold time ends",
	"a message in front of the result, a host dies and a packet is sent",
	"a read in place of a message, a row grows old and a hold time ends",
	"a read in place of a message, a host dies and a packet is sent",
	"a read in front of the result, a row grows old and a hold time ends",
	"a read in front of the result, a host dies and a packet is sent",
	"two reads in front of the result",
	"two reads in front of the result, a row grows old and a hold time ends",
	"two reads in front of the result, a host dies and a packet is sent",
	"two claims, a read",
	"a MAC goes to another port",
	"a MAC goes to another port, a read in front of the result",
	"a MAC goes to another port, a host dies and a packet is sent",
	"a MAC goes to another port, a row grows old and a hold time ends",
	"a MAC goes to another port, a daemon starts again",
	"a claim and a MAC that goes to another port, a read in front of the result",
	"a claim and a MAC that goes to another port, a read in place of a message",
	"a MAC goes to another port of a leaf that is alone",
};

static size_t states;
/* enum way: the program without an argument walks the fault that is planted in this one */
static unsigned int planted_way;

/*
 * The ways to answer, in the numbers of walked_all(): who gets the answers, one host or two that
 * answer, and what the kernel keeps
 */
enum way {
	/* one leaf gets all answers: here a look that misses a row breaks a promise */
	WAY_ONE_LEAF = 0,
	/* the leaf that has asked */
	WAY_ASKER = 2,
	/* one leaf, and the kernel keeps the row of a host that is silent */
	WAY_KEEPS = 6,
};

/* What the program without an argument takes of them */
static bool walked_short(enum start start, unsigned int which, unsigned int kind)
{
	if (fault != FAULT_NONE)
		return kind == planted_way;
	return kind == WAY_ASKER ||
	       (kind == WAY_KEEPS && which < SETUPS_SHORT && (which || start != START_NOBODY)) ||
	       (kind == WAY_ONE_LEAF && (setups[which].misses || setups[which].losses));
}

static enum promise walked_all(enum start start, unsigned int which)
{
	for (unsigned int kind = 0; kind < 3 * 2 * 2; kind++) {
		struct setup setup = setups[which];
		enum promise promise;

		if (!walk_all && !walked_short(start, which, kind))
			continue;
		if (!walk_all && fault == FAULT_NONE && (start != START_NOBODY || which))
			setup.claims = MIN(setup.claims, 1);
		calm = !walk_all && fault == FAULT_NONE && (start != START_NOBODY || setup.new_mac);
		setup.answers_to = kind % 3;
		setup.both_answer = kind / 3 % 2;
		setup.keeps = kind / 6;
		promise = walked(start, &setup);
		states += seen_count;
		if (promise != KEPT) {
			printf("    answers to %u, both answer %d, keeps %d\n", setup.answers_to,
			       setup.both_answer, setup.keeps);
			return promise;
		}
	}
	return KEPT;
}

static const struct {
	enum fault fault;
	const char *name;
	enum start start;
	unsigned int setup;
	enum promise breaks;
	enum way way;
} faults[] = {
	{ FAULT_NOT_ASKED, "nobody asks", START_NOBODY, 0, BROKEN_REST, WAY_ASKER },
	{ FAULT_SILENT_ASKED, "a silent host is asked", START_BOTH_HEAR, 2, BROKEN_ASKED_TWICE,
	  WAY_ASKER },
	{ FAULT_CLAIM_IS_ANSWER, "a claim is an answer", START_NOBODY, 0, BROKEN_UNHEARD,
	  WAY_ASKER },
	{ FAULT_UNKNOWN_NOT_ASKED, "a new row is no claim", START_NOBODY, 0, BROKEN_REST,
	  WAY_ASKER },
	{ FAULT_PEER_ENDS_NOTHING, "the answer at the peer ends no claim", START_NOBODY, 2,
	  BROKEN_ASKED_TWICE, WAY_ASKER },
	{ FAULT_ROUTE_TAKES, "any route takes a claim", START_BOTH_HEAR, 0, BROKEN_UNDONE,
	  WAY_ASKER },
	{ FAULT_NO_ROUTE_TAKES, "no route takes a claim", START_BOTH_HEAR, 0, BROKEN_REST,
	  WAY_ASKER },
	{ FAULT_MAC_ASKS_NOBODY, "a MAC that comes asks nobody", START_NOBODY, 5, BROKEN_REST,
	  WAY_ASKER },
	{ FAULT_MAC_IS_ANSWER, "a MAC that comes is an answer", START_NOBODY, 5, BROKEN_UNHEARD,
	  WAY_ASKER },
	{ FAULT_MISS_IS_BELIEVED, "a look that misses is believed", START_NOBODY, 8, BROKEN_REST,
	  WAY_ONE_LEAF },
	{ FAULT_ASKED_ON, "asked without an end", START_BOTH_HEAR, 2, BROKEN_ASKED_TWICE,
	  WAY_KEEPS },
	{ FAULT_READ_IS_MESSAGE, "the row of a read is taken for a message", START_BOTH_HEAR, 10,
	  BROKEN_REST, WAY_ASKER },
	{ FAULT_READ_IS_OLD, "a read is old news with nothing under way", START_BOTH_HEAR, 11,
	  BROKEN_REST, WAY_ONE_LEAF },
	{ FAULT_OLD_IS_NOTED, "a row that is old news is noted", START_BOTH_HEAR, 22, BROKEN_DEAF,
	  WAY_ASKER },
	{ FAULT_MOVED_NOT_ASKED, "a host whose MAC has moved is not asked", START_ONE_HEARS, 30,
	  BROKEN_MOVED, WAY_ASKER },
	{ FAULT_ELSEWHERE_COUNTS, "a row from another place is an answer", START_ONE_HEARS, 24,
	  BROKEN_OLD_ANSWER, WAY_ASKER },
	{ FAULT_WORD_STAYS, "the word of a host that is gone stays", START_BOTH_HEAR, 1,
	  BROKEN_OLD_ANSWER, WAY_ASKER },
};

int main(int argc, char **argv)
{
	char name[160];

	setvbuf(stdout, NULL, _IOLBF, 0);
	walk_all = argc > 1;
	for (enum start start = 0; start < START_MAX; start++)
		for (unsigned int i = 0; i < array_size(setups); i++) {
			if (!walk_all && !in_short(start, i))
				continue;
			snprintfrr(name, sizeof(name), "every order: %s, %s", starts[start],
				   setup_names[i]);
			check(name, walked_all(start, i) == KEPT);
		}
	printf("states: %zu, at rest: %u, longest: %u, second questions: %u\n", states, rests,
	       longest, asked_again);
	check("the second question was among it", asked_again || argc > 2);
	known_gap();
	check("an answer in front of a write stays one", answer_stays());
	check("a silent host stays the peer's, asked once", no_answer_leaves_the_peers(false));
	check("a host that answers the other leaf stays the peer's, asked once",
	      no_answer_leaves_the_peers(true));

	for (unsigned int i = 0; i < array_size(faults); i++) {
		fault = faults[i].fault;
		planted_way = faults[i].way;
		snprintfrr(name, sizeof(name), "found: %s", faults[i].name);
		check(name, walked_all(faults[i].start, faults[i].setup) == faults[i].breaks);
	}
	fault = FAULT_ANSWER_GROWS_OLD;
	check("found: an answer in front of a write grows old", !answer_stays());
	XFREE(MTYPE_TEST_SEEN, seen);
	XFREE(MTYPE_TEST_SEEN, on_path);
	return failed;
}
