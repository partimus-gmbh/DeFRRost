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
 * before the claim or behind it, a look that does not find a row that is there. States
 * that were seen are not entered twice.
 *
 * Promises:
 * - at rest the host that claimed last and answers is advertised, and no other one. For
 *   a claim that the kernel of one leaf alone tells of this holds if all was at rest
 *   before it, and nothing but claims happens
 * - no route names a MAC that has never answered
 * - a leaf asks at most once for each claim that it hears, and once more for each question
 *   that is not about a claim and has ended without an answer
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
	/* the MAC of a row from before the entry, which a read has shown as the last word */
	uint8_t old_read;

	/* zebra knows the MAC, by the bridge or by the peer's route: it is at the segment */
	bool here[MACS];

	/* the entry of zebra */
	uint8_t mac;
	/* its MAC was known when it was told: bgpd can hear of it */
	bool placed;
	bool active;
	bool peer_active;
	bool peer_proxy;
	/* the word of the peer has gone, and stands until its time is over */
	bool held;
	bool announced;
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
	/*
	 * What comes from outside, at most. A read of the kernel's table alone shows what zebra
	 * itself has written: no message tells of it. A read can come in place of a message
	 */
	uint8_t claims, deaths, ages, packets, holds, restarts, ports, misses, reads, losses;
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

	tell(l, CHECK_FLAG(l->row.state, NUD_REACHABLE) ? ANSWER : KERNELS);
	if (l->n > at && l->queue[at].row.whose != ZNEIGH_NOBODYS)
		l->queue[at].row.of_read = fault != FAULT_READ_IS_MESSAGE;
}

/* false: the MAC is in the row already, and the kernel says nothing */
static bool kernel_hears(struct leaf *l, uint8_t mac, uint16_t state, enum word word)
{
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

static struct zneigh_facts facts_of(const struct leaf *l, uint8_t row_mac)
{
	uint8_t left = l->mac != NO_MAC ? NO_MAC
		       : row_mac	? row_mac
		       : obj_known(l)	? l->obj.shown.octet[5]
					: NO_MAC;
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
	facts.unheard = (l->peer_active || l->peer_proxy) && !l->active;
	facts.before = l->heard;
	facts.announced = l->announced && mac_in(&l->heard) == l->mac;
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
	l->landed = false;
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

	if (obj_known(l) || wish.want == ZNEIGH_WANT_SYNC || wish.ask_once)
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
	bool missed = misses;

	if (l->obj.state != ZFDB_OUT || l->landed || (misses && !l->row.there))
		return false;
	for (msg = zneigh_next(&op, NULL); msg != ZFDB_DEV_MSG_END;
	     msg = zneigh_next(&op, &answer)) {
		if (op.phase == ZNEIGH_PHASE_UNMARK && op.wish.ask_once &&
		    op.found.state != NUD_PROBE) {
			if (l->may_ask)
				l->may_ask--;
			else if (!l->was_read)
				breaks(BROKEN_ASKED_TWICE);
		}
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
	l->active = l->peer_active = l->peer_proxy = l->held = l->announced = false;
	l->seq = 0;
	l->heard = (struct zneigh_row){};
	row_changed(l);
}

static void host_heard(struct leaf *l, uint8_t mac, bool active)
{
	bool moves = l->mac != mac;

	if (l->mac == NO_MAC) {
		l->seq = l->mac_seq[mac];
	} else if (moves) {
		l->mac_seq[mac] = MAX(l->mac_seq[mac], l->mac_seq[l->mac] + 1);
		l->seq = l->mac_seq[mac];
		l->peer_active = l->peer_proxy = l->held = false;
	}
	l->mac = mac;
	l->active = active;
	l->placed = l->here[mac];
	if (!l->placed)
		l->seq = 0;
	if (moves)
		row_changed(l);
}

/* The bridge tells of the MAC, or the peer's route: zebra_evpn_process_neigh_on_local_mac_change() */
static void mac_comes(struct leaf *l, uint8_t mac)
{
	struct zneigh_facts facts;
	enum zneigh_news news;

	l->here[mac] = true;
	if (l->mac != mac)
		return;
	if (mac_in(&l->heard) == mac && fault != FAULT_MAC_IS_ANSWER) {
		facts = facts_of(l, mac);
		news = zneigh_news(&facts, &l->heard, NULL);
		if (news == ZNEIGH_NEWS_ANSWERED || news == ZNEIGH_NEWS_NOT_ACTIVE)
			l->active = news == ZNEIGH_NEWS_ANSWERED;
	}
	if (fault != FAULT_MAC_ASKS_NOBODY)
		row_changed(l);
	l->placed = true;
	l->seq = l->mac_seq[mac];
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
		l->seq = 0;
	}
	l->mac = r->mac;
	l->peer_proxy = r->proxy;
	if (r->proxy) {
		l->held |= l->peer_active;
	} else {
		l->peer_active = true;
		l->held = false;
		if (fault != FAULT_PEER_ENDS_NOTHING)
			l->announced = false;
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

static void route_uninstalled(struct leaf *l, uint8_t mac)
{
	if (l->mac != mac)
		return;
	l->peer_proxy = false;
	l->held |= l->peer_active;
	row_changed(l);
}

static bool hold_ends(struct leaf *l)
{
	if (!l->held)
		return false;
	l->held = l->peer_active = false;
	row_changed(l);
	return true;
}

static void host_gone(struct leaf *l)
{
	if (l->mac == NO_MAC)
		return;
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
	const struct zneigh_obj *obj = known ? &l->obj : NULL;
	struct zneigh_facts facts;
	struct zneigh_wish wish;
	enum zneigh_news news;
	uint8_t behind;
	bool announced;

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
	announced = zneigh_announced(&facts, &first.row, obj);
	if (fault == FAULT_CLAIM_IS_ANSWER && news == ZNEIGH_NEWS_NOT_ACTIVE && announced)
		news = ZNEIGH_NEWS_ANSWERED;
	if (fault == FAULT_READ_IS_OLD && first.row.of_read && known && l->mac != NO_MAC &&
	    mac != l->mac) {
		news = ZNEIGH_NEWS_NONE;
		announced = false;
	}
	if (first.word == CLAIM && news == ZNEIGH_NEWS_NONE && l->mac != NO_MAC && l->mac != mac &&
	    behind == mac)
		breaks(BROKEN_DEAF);
	if (fault == FAULT_UNKNOWN_NOT_ASKED && l->mac == NO_MAC)
		announced = false;
	if (l->mac != NO_MAC) {
		l->heard = first.row;
		l->announced = announced;
	}
	if (first.word == ANSWER || first.row.whose == ZNEIGH_NOBODYS)
		l->claims = NO_MAC;
	if (first.word == ANSWER)
		l->answered |= 1 << mac;
	if (first.word == CLAIM)
		l->answered &= ~(1 << mac);

	switch (news) {
	case ZNEIGH_NEWS_NONE:
		break;
	case ZNEIGH_NEWS_ANSWERED:
		host_heard(l, mac, true);
		if (first.word == CLAIM && !l->here[mac])
			l->claims = mac;
		break;
	case ZNEIGH_NEWS_NOT_ACTIVE:
		host_heard(l, mac, false);
		if (first.word == CLAIM)
			l->claims = mac;
		break;
	case ZNEIGH_NEWS_GONE:
		host_gone(l);
		break;
	}
	if (l->mac != NO_MAC) {
		l->heard = first.row;
		l->announced = announced;
	}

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
	HAPPENS_MAX = MESSAGE_LOST + LEAVES,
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
	bool rest = at_rest(w), known = true;

	if (!w->left.claims || !w->alive[mac] || (!w->l[0].port && !w->l[1].port))
		return false;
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
	*l = (struct leaf){ .row = was.row, .port = was.port, .answered = was.answered };
	memcpy(l->here, was.here, sizeof(l->here));
	memcpy(l->from_peer, was.from_peer, sizeof(l->from_peer));
	w->restarted = true;
	/* it has not asked yet: by the mark of the row nobody can tell that this is a claim */
	if (was.row.whose == ZNEIGH_SYNC && mac_in(&was.row) == w->last &&
	    !CHECK_FLAG(was.answered, 1 << w->last))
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

static uint64_t row_value(const struct zneigh_row *row)
{
	return row->whose | row->there << 4 | row->synced << 5 | (uint64_t)row->state << 8 |
	       (uint64_t)mac_in(row) << 32;
}

static uint64_t route_value(const struct route *r)
{
	return r->mac | r->seq << 8 | r->proxy << 16;
}

static struct key key_of(const struct world *w)
{
	struct key key = { 1, 2 };

	for (unsigned int i = 0; i < LEAVES; i++) {
		const struct leaf *l = &w->l[i];
		const struct zneigh_obj *obj = &l->obj;

		mix(&key, row_value(&l->row));
		mix(&key, l->n | l->port << 8 | l->mac << 9 | l->active << 12 |
				  l->peer_active << 13 | l->peer_proxy << 14 | l->held << 15 |
				  l->announced << 16 | l->landed << 17 | l->start_over << 18 |
				  l->claims << 19 | l->answered << 22 | (uint64_t)l->seq << 32 |
				  (uint64_t)l->may_ask << 40 | (uint64_t)l->placed << 48 |
				  (uint64_t)l->here[OLD] << 49 | (uint64_t)l->here[NEW] << 50 |
				  (uint64_t)l->may_use << 51 | (uint64_t)l->holds_result << 52 |
				  (uint64_t)l->was_read << 60 | (uint64_t)l->old_read << 61 |
				  (uint64_t)l->result.outcome << 53 |
				  (uint64_t)l->result.asked << 58 |
				  (uint64_t)l->result.replaced << 59);
		for (unsigned int q = 0; q < l->n; q++) {
			mix(&key, row_value(&l->queue[q].row));
			mix(&key, l->queue[q].result | l->queue[q].word << 1 |
					  l->queue[q].row.of_read << 18 |
					  l->queue[q].outcome.outcome << 8 |
					  l->queue[q].outcome.replaced << 16 |
					  l->queue[q].outcome.asked << 17);
		}
		mix(&key, row_value(&l->heard));
		mix(&key, route_value(&l->kept));
		mix(&key, route_value(&l->from_peer[OLD]) | route_value(&l->from_peer[NEW]) << 32);
		mix(&key, l->mac_seq[OLD] | l->mac_seq[NEW] << 8);
		mix(&key, obj->state | obj->changed << 4 | obj->asleep << 5 | obj->stands << 6 |
				  obj->sent_one << 7 | obj->told << 8 | (obj->next_try > 1) << 9 |
				  obj->shown_whose << 12 | obj->shown.octet[5] << 16 |
				  obj->wrote[0].octet[5] << 20 | obj->wrote[1].octet[5] << 24 |
				  (uint64_t)obj->service << 32 | (uint64_t)obj->last.outcome << 40);
		mix(&key, obj->sent.want | obj->sent.ask << 4 | obj->sent.router_stays << 5 |
				  obj->sent.mac.octet[5] << 8 | obj->sent.ask_once << 12 |
				  obj->sent.seen.octet[5] << 16 | obj->asked << 20 |
				  obj->again << 21 | obj->sent.again << 22 |
				  obj->sent.there << 23 | obj->ended << 24);
	}
	mix(&key, w->alive[OLD] | w->alive[NEW] << 1 | w->has_ip[OLD] << 2 | w->has_ip[NEW] << 3 |
			  w->ever_answered[OLD] << 4 | w->ever_answered[NEW] << 5 |
			  w->excused << 6 | w->last << 8 | w->one_leaf << 10 | w->disturbed << 11 |
			  w->restarted << 12 | w->spoke[OLD] << 13 | w->spoke[NEW] << 14);
	mix(&key, w->left.claims | w->left.deaths << 3 | w->left.ages << 6 | w->left.packets << 9 |
			  w->left.holds << 12 | w->left.restarts << 15 | w->left.ports << 18 |
			  w->left.misses << 21 | w->left.reads << 24 | w->left.losses << 26);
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
		       l->announced ? " announced" : "", l->kept.mac, l->kept.seq,
		       l->kept.proxy ? " proxy" : "", l->obj.wrote[0].octet[5],
		       l->obj.wrote[1].octet[5], l->obj.shown.octet[5]);
	}
}

/* false: a promise is broken, and the walk is over */
static bool walk(const struct world *from)
{
	struct key key = key_of(from);
	size_t at = seen_at(&key);
	bool rest = true;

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
		struct world w = *from;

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

static enum promise walked(enum start start, const struct setup *setup)
{
	struct world w = { .left = *setup };
	bool more = true;

	broken = KEPT;
	seen_count = 0;
	XFREE(MTYPE_TEST_SEEN, seen);
	XFREE(MTYPE_TEST_SEEN, on_path);
	seen_size = 0;
	seen_new(1 << 16);

	w.alive[OLD] = w.alive[NEW] = true;
	for (unsigned int i = 0; i < LEAVES; i++) {
		w.l[i].port = true;
		w.l[i].start_over = true;
		w.l[i].here[OLD] = start != START_NOBODY || !setup->new_mac;
		w.l[i].here[NEW] = !setup->new_mac;
		if (start == START_NOBODY || (i && start == START_ONE_HEARS))
			continue;
		w.has_ip[OLD] = true;
		w.last = OLD;
		w.ever_answered[OLD] = true;
		kernel_hears(&w.l[i], OLD, NUD_REACHABLE, ANSWER);
	}
	while (more) {
		more = false;
		for (unsigned int what = 0; what < BY_ITSELF; what++)
			more |= happen(&w, what);
	}
	walk(&w);
	return broken;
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
};

/* From here on the program without an argument takes one way to answer, and one claim */
#define SETUPS_SHORT 5
/* and these are walked with an argument alone: tens of millions of states each */
#define SETUPS_LONG 13

/*
 * The program with an argument walks all that there is, some 220 million states. Without
 * one it takes two of the twelve ways to answer, and one claim if a host has the address.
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
};

static size_t states;

/* The way of the answers, one host or two that answer, and what the kernel keeps */
/*
 * What the program without an argument takes of the ways to answer. A look that misses a row
 * breaks a promise only where one leaf gets all answers and two hosts claim the address
 */
static bool walked_short(unsigned int which, unsigned int kind)
{
	return kind == 2 || (kind == 6 && which < SETUPS_SHORT) ||
	       (kind == 0 && (setups[which].misses || setups[which].losses));
}

static enum promise walked_all(enum start start, unsigned int which)
{
	for (unsigned int kind = 0; kind < 3 * 2 * 2; kind++) {
		struct setup setup = setups[which];
		enum promise promise;

		if (!walk_all && !walked_short(which, kind))
			continue;
		if (!walk_all && fault == FAULT_NONE &&
		    (start != START_NOBODY ||
		     (which >= SETUPS_SHORT && !setup.misses && !setup.losses)))
			setup.claims = 1;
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
} faults[] = {
	{ FAULT_NOT_ASKED, "nobody asks", START_NOBODY, 0, BROKEN_REST },
	{ FAULT_SILENT_ASKED, "a silent host is asked", START_BOTH_HEAR, 2, BROKEN_ASKED_TWICE },
	{ FAULT_CLAIM_IS_ANSWER, "a claim is an answer", START_NOBODY, 0, BROKEN_UNHEARD },
	{ FAULT_UNKNOWN_NOT_ASKED, "a new row is no claim", START_NOBODY, 0, BROKEN_REST },
	{ FAULT_PEER_ENDS_NOTHING, "the answer at the peer ends no claim", START_NOBODY, 2,
	  BROKEN_ASKED_TWICE },
	{ FAULT_ROUTE_TAKES, "any route takes a claim", START_BOTH_HEAR, 0, BROKEN_UNDONE },
	{ FAULT_NO_ROUTE_TAKES, "no route takes a claim", START_BOTH_HEAR, 0, BROKEN_REST },
	{ FAULT_MAC_ASKS_NOBODY, "a MAC that comes asks nobody", START_NOBODY, 5, BROKEN_REST },
	{ FAULT_MAC_IS_ANSWER, "a MAC that comes is an answer", START_NOBODY, 5, BROKEN_UNHEARD },
	{ FAULT_MISS_IS_BELIEVED, "a look that misses is believed", START_NOBODY, 8, BROKEN_REST },
	{ FAULT_ASKED_ON, "asked without an end", START_BOTH_HEAR, 2, BROKEN_ASKED_TWICE },
	{ FAULT_READ_IS_MESSAGE, "the row of a read is taken for a message", START_BOTH_HEAR, 10,
	  BROKEN_REST },
	{ FAULT_READ_IS_OLD, "a read is old news with nothing under way", START_BOTH_HEAR, 11,
	  BROKEN_REST },
	{ FAULT_OLD_IS_NOTED, "a row that is old news is noted", START_BOTH_HEAR, 22, BROKEN_DEAF },
};

int main(int argc, char **argv)
{
	char name[160];

	setvbuf(stdout, NULL, _IOLBF, 0);
	walk_all = argc > 1;
	for (enum start start = 0; start < START_MAX; start++)
		for (unsigned int i = 0; i < (walk_all ? array_size(setups) : SETUPS_LONG); i++) {
			snprintfrr(name, sizeof(name), "every order: %s, %s", starts[start],
				   setup_names[i]);
			check(name, walked_all(start, i) == KEPT);
		}
	printf("states: %zu, at rest: %u, longest: %u, second questions: %u\n", states, rests,
	       longest, asked_again);
	check("the second question was among it", asked_again || argc > 2);

	for (unsigned int i = 0; i < array_size(faults); i++) {
		fault = faults[i].fault;
		snprintfrr(name, sizeof(name), "found: %s", faults[i].name);
		check(name, walked_all(faults[i].start, faults[i].setup) == faults[i].breaks);
	}
	XFREE(MTYPE_TEST_SEEN, seen);
	XFREE(MTYPE_TEST_SEEN, on_path);
	return failed;
}
