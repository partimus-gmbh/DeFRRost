// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What the kernel does with a neighbor row by itself is no word of the host
 * (zneigh_news(), zebra/zebra_evpn_neigh_row.c).
 *
 * The kernel tells of a row when its state changes. Some changes are a word of the
 * host: it has put its MAC into the row, or it has answered. Others are the kernel's
 * own: the row grows old (STALE), the kernel asks (PROBE), or its timer finds that an
 * older confirmation still counts (DELAY to REACHABLE). All of them name the MAC of
 * the host, also when the host has long gone and a route has given its address to
 * another node or to another MAC. Taken for the host's word they bring a dead host
 * back, against the one that has the address now.
 *
 * First a list: each state, the MAC that the row had before, who has the address,
 * and where the port is. Then a small kernel and zebra with a queue of messages
 * between them, and every order of events: the host speaks, answers or dies, time
 * goes by, a packet is sent, the route comes, zebra's write lands, a message is read.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <linux/neighbour.h>
#include <linux/rtnetlink.h>

#include "lib/memory.h"

#include "zebra/zebra_evpn_neigh_row.h"

DEFINE_MGROUP(ZEBRA, "zebra");

static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* A is the host at a port here, B the one that has the address now */
enum mac { NO_MAC, A, B };

static struct ethaddr mac_of(enum mac which)
{
	return (struct ethaddr){ .octet = { which == NO_MAC ? 0 : 0x02, 0, 0, 0, 0, which } };
}

/* Who has the address by the tables */
enum holder {
	/* a host behind another node */
	HELD_ELSEWHERE,
	/* the same host, it has moved to another node with its MAC */
	HELD_BY_MOVED,
	/* a host at a segment of this node that a peer has told of */
	HELD_AT_SEGMENT,
	HOLDER_MAX,
};

static const char *const holder_names[] = {
	[HELD_ELSEWHERE] = "a host elsewhere",
	[HELD_BY_MOVED] = "the host itself, elsewhere",
	[HELD_AT_SEGMENT] = "a host that a peer of the segment told of",
};

static struct zneigh_facts facts_of(enum holder who, bool at_segment,
				    const struct zneigh_row *before)
{
	return (struct zneigh_facts){
		.has_l2 = true,
		.service = 1,
		.known = true,
		.kind = who == HELD_AT_SEGMENT ? ZNEIGH_KIND_LOCAL : ZNEIGH_KIND_REMOTE,
		.mac = mac_of(who == HELD_BY_MOVED ? A : B),
		.peer_active = who == HELD_AT_SEGMENT,
		.kernel_vouches = true,
		.at_segment = at_segment,
		.before = *before,
	};
}

/* A row of the kernel's own */
static struct zneigh_row row_of(uint16_t state, enum mac which)
{
	struct ethaddr addr = mac_of(which);

	return zneigh_row(RTPROT_KERNEL, 0, 0, state,
			  CHECK_FLAG(state, NUD_INCOMPLETE | NUD_FAILED) ? NULL : &addr);
}

/* ---- the list ---- */

/* What the kernel told of the row before */
enum before {
	/* nothing: the first look at a row that is there */
	TOLD_NOTHING,
	TOLD_NOBODY,
	TOLD_OTHER_MAC,
	TOLD_REACHABLE,
	TOLD_STALE,
	TOLD_PROBE,
	BEFORE_MAX,
};

static struct zneigh_row before_row(enum before told)
{
	switch (told) {
	case TOLD_NOBODY:
		return row_of(NUD_FAILED, NO_MAC);
	case TOLD_OTHER_MAC:
		return row_of(NUD_STALE, B);
	case TOLD_REACHABLE:
		return row_of(NUD_REACHABLE, A);
	case TOLD_STALE:
		return row_of(NUD_STALE, A);
	case TOLD_PROBE:
		return row_of(NUD_PROBE, A);
	case TOLD_NOTHING:
	case BEFORE_MAX:
		break;
	}
	return (struct zneigh_row){};
}

/* A host has spoken: the MAC was not there, or it answers the kernel's question */
static bool spoken(uint16_t state, enum before told)
{
	if (state == NUD_DELAY || state == NUD_PROBE)
		return false;
	if (told < TOLD_REACHABLE || state == NUD_NOARP || state == NUD_PERMANENT)
		return true;
	return state == NUD_REACHABLE && told == TOLD_PROBE;
}

static enum zneigh_news wanted(uint16_t state, enum before told, enum holder who, bool at_segment)
{
	if (!spoken(state, told))
		return ZNEIGH_NEWS_NONE;
	/* one that says STALE has claimed the address, and is asked */
	if (state == NUD_STALE && (at_segment || who == HELD_ELSEWHERE))
		return ZNEIGH_NEWS_NOT_ACTIVE;
	return ZNEIGH_NEWS_ANSWERED;
}

static unsigned int listed;

static bool list_right(enum holder who)
{
	static const uint16_t states[] = { NUD_REACHABLE, NUD_STALE, NUD_DELAY,
					   NUD_PROBE,	  NUD_NOARP, NUD_PERMANENT };
	bool ok = true;

	for (unsigned int s = 0; s < array_size(states); s++)
		for (int before = 0; before < BEFORE_MAX; before++)
			for (int at_segment = 0; at_segment < 2; at_segment++) {
				struct zneigh_row was = before_row(before);
				struct zneigh_row row = row_of(states[s], A);
				struct zneigh_facts facts = facts_of(who, at_segment, &was);
				enum zneigh_news got = zneigh_news(&facts, &row, NULL);
				enum zneigh_news want = wanted(states[s], before, who, at_segment);

				listed++;
				if (got == want)
					continue;
				printf("  %s has it, state 0x%x, before %d, segment %d: news %d, not %d\n",
				       holder_names[who], states[s], before, at_segment, got, want);
				ok = false;
			}
	return ok;
}

/*
 * zebra asks for the host that is back with the MAC that the route has. Its question
 * is its own write, and no message tells of it: the answer is one all the same.
 */
static bool own_question_right(void)
{
	for (int before = 0; before < BEFORE_MAX; before++) {
		struct zneigh_row was = before_row(before);
		struct zneigh_row row = row_of(NUD_REACHABLE, A);
		struct zneigh_facts facts = facts_of(HELD_BY_MOVED, false, &was);

		facts.here = true;
		if (zneigh_news(&facts, &row, NULL) != ZNEIGH_NEWS_ANSWERED)
			return false;
	}
	return true;
}

/*
 * A peer's host had the row by zebra's write, of which no message tells. Then a host
 * here puts its MAC back into the row: the kernel had that MAC before, the row had not.
 */
static bool back_over_a_write_right(void)
{
	struct zneigh_row was = row_of(NUD_STALE, A);
	struct zneigh_row row = row_of(NUD_STALE, A);
	struct zneigh_facts facts = facts_of(HELD_AT_SEGMENT, false, &was);
	struct zneigh_obj obj = { .shown = mac_of(B) };

	return zneigh_news(&facts, &row, &obj) == ZNEIGH_NEWS_ANSWERED;
}

/* ---- every order ---- */

#define ORDER_LEN 12
#define QUEUE_MAX 4

enum happens {
	/* the host says once that it has the address */
	HOST_CLAIMS,
	HOST_DIES,
	/* the kernel's timer runs out */
	TIME_GOES,
	/* a packet for the host, and its upper layer confirms the host while it lives */
	PACKET,
	ROUTE_COMES,
	WRITE_LANDS,
	MESSAGE_READ,
	HAPPENS_MAX,
};

struct told {
	struct zneigh_row row;
	bool hosts_word;
};

struct world {
	/* the kernel's row: 0 there is none, or that of zebra's write */
	uint16_t state;
	bool zebras;
	bool confirmed;
	bool alive;

	struct told queue[QUEUE_MAX];
	unsigned int n;

	/* zebra: the last message, whether the route has come and its write has landed */
	struct zneigh_row before;
	bool route;
	/* a host here has the address again, or is asked for it */
	bool taken_back;
};

static unsigned int orders;

static bool tell(struct world *w, uint16_t state, bool hosts_word)
{
	w->state = state;
	if (w->n == QUEUE_MAX)
		return false;
	w->queue[w->n++] = (struct told){ row_of(state, A), hosts_word };
	if (state == NUD_FAILED)
		w->state = 0;
	return true;
}

static bool time_goes(struct world *w)
{
	bool confirmed = w->confirmed;

	switch (w->state) {
	case NUD_REACHABLE:
		w->confirmed = false;
		return tell(w, NUD_STALE, false);
	case NUD_DELAY:
		w->confirmed = false;
		/* the timer's own doing in both cases */
		return tell(w, confirmed ? NUD_REACHABLE : NUD_PROBE, false);
	case NUD_PROBE:
		w->confirmed = false;
		return tell(w, w->alive ? NUD_REACHABLE : NUD_FAILED, w->alive);
	}
	return false;
}

/* false: news that nobody has said, or a word that nobody hears */
static bool read_one(struct world *w, enum holder who, bool at_segment)
{
	const struct told first = w->queue[0];
	struct zneigh_facts facts = facts_of(who, at_segment, &w->before);
	enum zneigh_news news;

	memmove(w->queue, w->queue + 1, --w->n * sizeof(w->queue[0]));
	if (!w->route) {
		w->before = first.row;
		return true;
	}
	news = zneigh_news(&facts, &first.row, NULL);
	w->before = first.row;
	if (first.row.whose == ZNEIGH_NOBODYS)
		return news == ZNEIGH_NEWS_GONE;
	if (news != ZNEIGH_NEWS_NONE)
		w->taken_back = true;
	return first.hosts_word == (news != ZNEIGH_NEWS_NONE);
}

/* false: it cannot happen now. right: what it leads to */
static bool happen(struct world *w, enum happens what, enum holder who, bool at_segment,
		   bool *right)
{
	switch (what) {
	case HOST_CLAIMS:
		/* a MAC that the row has already changes nothing, and nothing is told */
		return w->alive && !w->zebras && !w->state && tell(w, NUD_STALE, true);
	case HOST_DIES:
		if (!w->alive)
			return false;
		w->alive = false;
		return true;
	case TIME_GOES:
		return !w->zebras && time_goes(w);
	case PACKET:
		if (w->zebras || (w->state != NUD_STALE && w->state != NUD_DELAY))
			return false;
		if (w->state == NUD_DELAY && (!w->alive || w->confirmed))
			return false;
		w->confirmed = w->state == NUD_DELAY;
		w->state = NUD_DELAY;
		return true;
	case ROUTE_COMES:
		/* zebra has read of the host, else it has no address to lose */
		if (w->route || w->before.whose != ZNEIGH_HOSTS)
			return false;
		w->route = true;
		return true;
	case WRITE_LANDS:
		if (!w->route || w->zebras)
			return false;
		w->zebras = true;
		return true;
	case MESSAGE_READ:
		if (!w->n)
			return false;
		*right = read_one(w, who, at_segment);
		return true;
	case HAPPENS_MAX:
		break;
	}
	return false;
}

static bool orders_right(const struct world *from, enum holder who, bool at_segment,
			 unsigned int left)
{
	for (int what = 0; left && what < HAPPENS_MAX; what++) {
		struct world w = *from;
		bool right = true;

		if (!happen(&w, what, who, at_segment, &right))
			continue;
		orders++;
		if (!right) {
			printf("  %s has it, segment %d: wrong after %u more events\n",
			       holder_names[who], at_segment, ORDER_LEN - left);
			return false;
		}
		if (!w.taken_back && !orders_right(&w, who, at_segment, left - 1))
			return false;
	}
	return true;
}

static bool every_order_right(enum holder who, bool at_segment)
{
	const struct world start = { .alive = true };

	return orders_right(&start, who, at_segment, ORDER_LEN);
}

int main(int argc, char **argv)
{
	check("the list: a host elsewhere", list_right(HELD_ELSEWHERE));
	check("the list: the host itself, elsewhere", list_right(HELD_BY_MOVED));
	check("the list: a host of a peer", list_right(HELD_AT_SEGMENT));
	check("the answer to a question of zebra's", own_question_right());
	check("a host is back over a row that zebra wrote", back_over_a_write_right());
	check("every order: a host elsewhere", every_order_right(HELD_ELSEWHERE, false));
	check("every order: a host elsewhere, the old one at a segment",
	      every_order_right(HELD_ELSEWHERE, true));
	check("every order: the host itself, elsewhere", every_order_right(HELD_BY_MOVED, false));
	check("every order: the host itself, elsewhere, from a segment",
	      every_order_right(HELD_BY_MOVED, true));
	check("every order: a host of a peer", every_order_right(HELD_AT_SEGMENT, false));
	check("every order: a host of a peer, the old one at a segment",
	      every_order_right(HELD_AT_SEGMENT, true));
	printf("listed: %u, orders: %u\n", listed, orders);
	return failed;
}
