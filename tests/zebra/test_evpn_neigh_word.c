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
 * between them, and every order of events: the host speaks, answers or dies, another
 * one claims the address, time goes by, a packet is sent, the route comes, zebra's
 * write lands, a message is read. Then the same with another program that writes the
 * row: the MAC of the host or a new one in each state, in front of zebra's write and
 * behind it. The row is the kernel's own at first, or zebra's for
 * a host that a peer of the segment told of: a claim leaves its mark there.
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

/* A is the host at a port here, B the one that has the address now, C another one here */
enum mac { NO_MAC, A, B, C };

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

/* A row of zebra's for a host that a peer of the segment knows, whoever has it now */
static struct zneigh_row synced_row(uint16_t state, enum mac which)
{
	struct ethaddr addr = mac_of(which);

	return zneigh_row(RTPROT_ZEBRA, 0, NTF_E_MH_PEER_SYNC, state, &addr);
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

static bool state_asks(uint16_t state)
{
	return state == NUD_DELAY || state == NUD_PROBE;
}

static bool state_answers(uint16_t state)
{
	return state == NUD_REACHABLE || state == NUD_NOARP || state == NUD_PERMANENT;
}

/* The message says something: the MAC was not there, or the host answers a question */
static bool says_something(uint16_t state, enum before told)
{
	if (told < TOLD_REACHABLE || state == NUD_NOARP || state == NUD_PERMANENT)
		return true;
	return state == NUD_REACHABLE && told == TOLD_PROBE;
}

/*
 * What follows for the entry from a row with A that is new. known: something was known
 * of the row before. Else the kernel's timer can have said REACHABLE
 */
static enum zneigh_news news_of_new(uint16_t state, enum holder who, bool at_segment, bool known)
{
	/* the question to the one that the route names, zebra asks it too */
	if (who == HELD_BY_MOVED && state_asks(state))
		return ZNEIGH_NEWS_NONE;
	if (!known && who == HELD_ELSEWHERE && state == NUD_REACHABLE)
		return ZNEIGH_NEWS_NOT_ACTIVE;
	/* one that has not answered has claimed the address, and is asked */
	if (!state_answers(state) && (at_segment || who == HELD_ELSEWHERE))
		return ZNEIGH_NEWS_NOT_ACTIVE;
	return ZNEIGH_NEWS_ANSWERED;
}

static enum zneigh_news wanted(uint16_t state, enum before told, enum holder who, bool at_segment)
{
	return says_something(state, told)
		       ? news_of_new(state, who, at_segment, told >= TOLD_OTHER_MAC)
		       : ZNEIGH_NEWS_NONE;
}

static unsigned int listed;

static const uint16_t states[] = { NUD_REACHABLE, NUD_STALE, NUD_DELAY,
				   NUD_PROBE,	  NUD_NOARP, NUD_PERMANENT };

static bool list_right(enum holder who)
{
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

/* Whose row zebra writes for the holder */
static enum zneigh_whose held_whose(enum holder who)
{
	return who == HELD_AT_SEGMENT ? ZNEIGH_SYNC : ZNEIGH_REMOTE;
}

/* The MAC that the holder has, and zebra writes */
static enum mac held_mac(enum holder who)
{
	return who == HELD_BY_MOVED ? A : B;
}

/*
 * The holder had the row by zebra's write, of which no message tells. Then somebody
 * here has a row of the kernel's in its place, whatever its MAC and state: the kernel
 * had told of the same before, and it is new all the same.
 */
static bool over_a_write_right(enum holder who)
{
	const struct zneigh_obj obj = { .shown = mac_of(held_mac(who)),
					.shown_whose = held_whose(who) };

	for (unsigned int was = 0; was < array_size(states); was++)
		for (unsigned int is = 0; is < array_size(states); is++)
			for (int at_segment = 0; at_segment < 2; at_segment++) {
				struct zneigh_row before = row_of(states[was], A);
				struct zneigh_row row = row_of(states[is], A);
				struct zneigh_facts facts = facts_of(who, at_segment, &before);

				if (zneigh_news(&facts, &row, &obj) !=
				    news_of_new(states[is], who, at_segment, true))
					return false;
			}
	return true;
}

/* ---- every order ---- */

#define ORDER_LEN	 12
#define ORDER_LEN_OTHERS 9
#define QUEUE_MAX	 4

enum happens {
	/* the host says once that it has the address */
	HOST_CLAIMS,
	HOST_DIES,
	/* another host here says once that the address is its own */
	OTHER_CLAIMS,
	/* the kernel's timer runs out */
	TIME_GOES,
	/* a packet for the host, and its upper layer confirms the host while it lives */
	PACKET,
	ROUTE_COMES,
	WRITE_LANDS,
	MESSAGE_READ,
	/* another program writes a row: one of its MACs in one of its states */
	WRITTEN_BY_OTHER,
	HAPPENS_MAX = WRITTEN_BY_OTHER + 12,
};

static const enum mac other_macs[] = { A, C };

/* What stands behind a message */
enum truth {
	KERNELS_DOING,
	/* a host has spoken, or somebody has written one that is not asked into the row */
	WORD,
	/* somebody has written one that is asked */
	QUESTION,
	/* somebody has, and the message is the one that the kernel's doing has too */
	LOOKS_ALIKE,
};

static const char *const truths[] = {
	[KERNELS_DOING] = "the kernel's own doing",
	[WORD] = "a word of the host",
	[QUESTION] = "somebody has written a question",
	[LOOKS_ALIKE] = "looks alike",
};

struct told {
	struct zneigh_row row;
	enum truth truth;
	/* no message, the answer to zebra's write. What was told before is read before it */
	bool answer;
};

struct world {
	/* the kernel's row: 0 there is none, or that of zebra's write */
	uint16_t state;
	enum mac mac;
	/* it has the mark of a synchronized one */
	bool synced;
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
	/* what zebra knows of a row that it has written */
	struct zneigh_obj obj;
	bool wrote;
	/* zebra's write is on its way, it has landed, and another one has to follow */
	bool out;
	bool landed;
	bool again;
	/* so many rows another program still writes */
	unsigned int others;
};

static unsigned int orders;

static bool tell(struct world *w, uint16_t state, enum truth truth)
{
	w->state = state;
	if (w->n == QUEUE_MAX)
		return false;
	w->queue[w->n++] = (struct told){
		.row = w->synced && state != NUD_FAILED ? synced_row(state, w->mac)
							: row_of(state, w->mac),
		.truth = truth,
	};
	if (state == NUD_FAILED) {
		w->state = 0;
		w->synced = false;
	}
	return true;
}

static bool time_goes(struct world *w)
{
	bool confirmed = w->confirmed;
	/* the other one stays */
	bool answers = w->alive || w->mac == C;

	switch (w->state) {
	case NUD_REACHABLE:
		w->confirmed = false;
		return tell(w, NUD_STALE, KERNELS_DOING);
	case NUD_DELAY:
		w->confirmed = false;
		/* the timer's own doing in both cases */
		return tell(w, confirmed ? NUD_REACHABLE : NUD_PROBE, KERNELS_DOING);
	case NUD_PROBE:
		w->confirmed = false;
		return answers ? tell(w, NUD_REACHABLE, WORD) : tell(w, NUD_FAILED, KERNELS_DOING);
	}
	return false;
}

static void send_write(struct world *w, enum holder who)
{
	const struct ethaddr held = mac_of(held_mac(who));

	if (w->out) {
		w->again = true;
		return;
	}
	w->out = true;
	w->landed = false;
	w->again = false;
	w->obj.told = false;
	if (memcmp(&w->obj.wrote[0], &held, ETH_ALEN)) {
		w->obj.wrote[1] = w->obj.wrote[0];
		w->obj.wrote[0] = held;
	}
}

static void answer_read(struct world *w, enum holder who)
{
	w->out = false;
	if (!w->obj.told)
		w->obj.shown = mac_of(held_mac(who));
	if (!w->obj.told)
		w->obj.shown_whose = held_whose(who);
	if (w->again)
		send_write(w, who);
}

/* The news are what has happened, and no host elsewhere loses the address without an answer */
static bool truth_heard(enum holder who, const struct told *told, enum zneigh_news news)
{
	const bool same = told->row.mac.octet[5] == held_mac(who);

	if (who != HELD_AT_SEGMENT && !same && news == ZNEIGH_NEWS_ANSWERED &&
	    !state_answers(told->row.state))
		return false;
	switch (told->truth) {
	case KERNELS_DOING:
		return news == ZNEIGH_NEWS_NONE;
	case WORD:
		return news != ZNEIGH_NEWS_NONE;
	case QUESTION:
		return same == (news == ZNEIGH_NEWS_NONE);
	case LOOKS_ALIKE:
		break;
	}
	return true;
}

/* false: news that nobody has said, or a word that nobody hears */
static bool read_one(struct world *w, enum holder who, bool at_segment)
{
	const struct told first = w->queue[0];
	struct zneigh_facts facts = facts_of(who, at_segment, &w->before);
	const struct zneigh_obj obj = w->obj;
	enum zneigh_news news;

	memmove(w->queue, w->queue + 1, --w->n * sizeof(w->queue[0]));
	if (first.answer) {
		answer_read(w, who);
		return true;
	}
	facts.said_here = true;
	zneigh_shown(&w->obj, &first.row);
	if (!w->route) {
		w->before = first.row;
		return true;
	}
	news = zneigh_news(&facts, &first.row, &obj);
	w->before = first.row;
	/* the row is not the wished one */
	if (news == ZNEIGH_NEWS_NONE || news == ZNEIGH_NEWS_GONE)
		send_write(w, who);
	else
		w->taken_back = true;
	if (first.row.whose == ZNEIGH_NOBODYS)
		return news == ZNEIGH_NEWS_GONE;
	if (truth_heard(who, &first, news))
		return true;
	printf("  state 0x%x with MAC %d, %s: news %d\n", first.row.state, first.row.mac.octet[5],
	       truths[first.truth], news);
	return false;
}

/*
 * What the message of another program's write says. The same MAC in another state is
 * what the kernel tells by itself. So it is while a write of zebra's is on its way and
 * a message with this MAC was read or waits: zebra cannot know yet which of them was
 * the last. Its write, or the one behind it, goes over the row in any case.
 */
static enum truth truth_of_write(const struct world *w, enum holder who, enum mac which,
				 uint16_t state)
{
	const struct ethaddr mac = mac_of(which);
	bool unsure = !memcmp(&w->obj.shown, &mac, ETH_ALEN);

	if (state == NUD_NOARP || state == NUD_PERMANENT)
		return WORD;
	/* the answer that is read next, with nothing in front of it, says that zebra's was */
	if (w->landed && !w->obj.told)
		unsure = false;
	for (unsigned int i = 0; i < w->n; i++)
		unsure |= !memcmp(&w->queue[i].row.mac, &mac, ETH_ALEN);
	if (w->out && unsure)
		return LOOKS_ALIKE;
	/* a mark that goes with the write says nothing, zebra takes it off too */
	if (!w->zebras && w->state && w->mac == which)
		return state_asks(state) ? KERNELS_DOING : LOOKS_ALIKE;
	return state_asks(state) ? QUESTION : WORD;
}

static bool other_writes(struct world *w, enum holder who, enum mac which, uint16_t state)
{
	enum truth truth = truth_of_write(w, who, which, state);

	if (!w->others || (!w->zebras && w->mac == which && w->state == state))
		return false;
	w->others--;
	w->zebras = false;
	w->synced = false;
	w->confirmed = false;
	w->mac = which;
	return tell(w, state, truth);
}

/* false: it cannot happen now. right: what it leads to */
static bool happen(struct world *w, enum happens what, enum holder who, bool at_segment,
		   bool *right)
{
	switch (what) {
	case HOST_CLAIMS:
		/* a MAC that the row has already changes nothing, and nothing is told */
		if (!w->alive || w->zebras || w->state)
			return false;
		w->mac = A;
		return tell(w, NUD_STALE, WORD);
	case OTHER_CLAIMS:
		/* the kernel lets nobody change a configured row */
		if (w->zebras || (w->mac == C && w->state) ||
		    CHECK_FLAG(w->state, NUD_NOARP | NUD_PERMANENT))
			return false;
		w->mac = C;
		w->confirmed = false;
		return tell(w, NUD_STALE, WORD);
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
		if (w->state == NUD_DELAY && ((!w->alive && w->mac == A) || w->confirmed))
			return false;
		w->confirmed = w->state == NUD_DELAY;
		w->state = NUD_DELAY;
		return true;
	case ROUTE_COMES:
		/* zebra has read of the host, else it has no address to lose */
		if (w->route || (w->before.whose == ZNEIGH_NOBODYS && !w->wrote))
			return false;
		w->route = true;
		if (!w->wrote)
			w->obj.shown = mac_of(NO_MAC);
		send_write(w, who);
		return true;
	case WRITE_LANDS:
		if (!w->out || w->landed || w->n == QUEUE_MAX)
			return false;
		w->landed = true;
		w->zebras = true;
		w->queue[w->n++] = (struct told){ .answer = true };
		return true;
	case MESSAGE_READ:
		if (!w->n)
			return false;
		*right = read_one(w, who, at_segment);
		return true;
	case WRITTEN_BY_OTHER:
	case HAPPENS_MAX:
		break;
	}
	what -= WRITTEN_BY_OTHER;
	return other_writes(w, who, other_macs[what / array_size(states)],
			    states[what % array_size(states)]);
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
			printf("  %s has it, segment %d: wrong\n", holder_names[who], at_segment);
			return false;
		}
		if (!w.taken_back && !orders_right(&w, who, at_segment, left - 1))
			return false;
	}
	return true;
}

/* others: so many rows another program writes in between */
static bool every_order_right(enum holder who, bool at_segment, unsigned int others)
{
	const struct world start = { .alive = true, .others = others };

	return orders_right(&start, who, at_segment, others ? ORDER_LEN_OTHERS : ORDER_LEN);
}

/* The row is zebra's, a peer had told of the host, and no message has told of the row */
static bool every_order_of_synced_right(bool at_segment, unsigned int others)
{
	const struct world start = {
		.alive = true,
		.others = others,
		.state = NUD_STALE,
		.mac = A,
		.synced = true,
		.wrote = true,
		.obj = { .shown = mac_of(A), .shown_whose = ZNEIGH_SYNC, .wrote = { mac_of(A) } },
	};

	return orders_right(&start, HELD_ELSEWHERE, at_segment,
			    others ? ORDER_LEN_OTHERS : ORDER_LEN);
}

/* ---- every operation ---- */

/*
 * zebra's side as it is: the entry, the wish, the operations and the object. The
 * first host has its row, a peer of the segment told of it. Then the peer goes, routes
 * come and go, and each operation ends in each way it can.
 */
#define ORDER_LEN_REAL 9

enum has_it {
	/* the host here, by its own row */
	HAS_HOST,
	/* the host here, and a peer has told of it */
	HAS_PEERS_HOST,
	/* B elsewhere */
	HAS_REMOTE,
	/* no entry */
	HAS_NOBODY,
};

/* How an operation goes */
enum goes {
	GOES_WELL,
	/* the kernel takes no write */
	GOES_REFUSED,
	/* the answer to the first write is lost, and nothing was done or all of it */
	GOES_LOST,
	GOES_DONE_AND_LOST,
	GOES_MAX,
};

enum real_happens {
	REAL_HOST_COMES_BACK,
	REAL_OTHER_CLAIMS,
	REAL_HOST_DIES,
	REAL_TIME_GOES,
	REAL_PACKET,
	REAL_PEER_GOES,
	REAL_ROUTE_COMES,
	REAL_ROUTE_GOES,
	REAL_READ,
	REAL_PAUSE_OVER,
	REAL_OPERATION,
	REAL_MAX = REAL_OPERATION + GOES_MAX,
};

struct real_told {
	struct zneigh_row row;
	enum truth truth;
	bool answer;
	uint32_t request;
	struct zfdb_dev_result result;
};

struct real {
	struct zneigh_row row;
	bool confirmed;
	bool alive;
	struct real_told queue[QUEUE_MAX];
	unsigned int n;

	enum has_it entry;
	struct zneigh_row before;
	struct zneigh_obj obj;
	bool landed;
	uint32_t requests;
	int64_t now;
	/* what follows is another entry's */
	bool ended;
};

static struct zneigh_facts real_facts(const struct real *w)
{
	return (struct zneigh_facts){
		.has_l2 = true,
		.service = 1,
		.known = true,
		.kind = w->entry == HAS_NOBODY	 ? ZNEIGH_KIND_NONE
			: w->entry == HAS_REMOTE ? ZNEIGH_KIND_REMOTE
						 : ZNEIGH_KIND_LOCAL,
		.mac = mac_of(w->entry == HAS_NOBODY   ? NO_MAC
			      : w->entry == HAS_REMOTE ? B
						       : A),
		.peer_active = w->entry == HAS_PEERS_HOST,
		.kernel_vouches = true,
		.said_here = true,
		.before = w->before,
	};
}

static void real_step(struct real *w, enum zfdb_event_kind kind, const struct real_told *answer)
{
	const struct zneigh_facts facts = real_facts(w);
	struct zneigh_event ev = { .kind = kind };

	ev.now = w->now;
	ev.waits = true;
	ev.device_lives = true;
	ev.start_over = true;
	ev.service = 1;
	ev.wish = zneigh_wish(&facts);
	if (answer) {
		ev.request = answer->request;
		ev.result = answer->result;
	}
	zneigh_step(&w->obj, &ev);
	if (w->obj.state != ZFDB_DUE)
		return;
	ev.kind = ZFDB_EV_SEND;
	if (!zneigh_step(&w->obj, &ev).send)
		return;
	ev.kind = ZFDB_EV_QUEUED;
	ev.request = ++w->requests;
	zneigh_step(&w->obj, &ev);
	w->landed = false;
}

static bool real_tell(struct real *w, enum truth truth)
{
	if (w->n == QUEUE_MAX)
		return false;
	w->queue[w->n++] = (struct real_told){ .row = w->row, .truth = truth };
	return true;
}

/* A host says that it has the address. In the row of another its mark stays */
static bool real_claims(struct real *w, enum mac which)
{
	const struct ethaddr mac = mac_of(which);

	if (w->row.whose != ZNEIGH_NOBODYS && !memcmp(&w->row.mac, &mac, ETH_ALEN))
		return false;
	if (w->row.whose == ZNEIGH_NOBODYS)
		w->row = row_of(NUD_STALE, which);
	w->row.mac = mac;
	w->row.state = NUD_STALE;
	w->confirmed = false;
	return real_tell(w, WORD);
}

static bool real_time_goes(struct real *w)
{
	bool confirmed = w->confirmed;
	bool answers = w->alive || w->row.mac.octet[5] == C;

	/* a host elsewhere is not asked here */
	if (w->row.whose != ZNEIGH_HOSTS && w->row.whose != ZNEIGH_SYNC)
		return false;
	w->confirmed = false;
	switch (w->row.state) {
	case NUD_REACHABLE:
		w->row.state = NUD_STALE;
		return real_tell(w, KERNELS_DOING);
	case NUD_DELAY:
		w->row.state = confirmed ? NUD_REACHABLE : NUD_PROBE;
		return real_tell(w, KERNELS_DOING);
	case NUD_PROBE:
		if (answers)
			w->row.state = NUD_REACHABLE;
		else if (w->row.whose == ZNEIGH_SYNC)
			/* the kernel keeps a row with the mark */
			w->row.state = NUD_STALE;
		else
			w->row = (struct zneigh_row){};
		return real_tell(w, answers ? WORD : KERNELS_DOING);
	}
	return false;
}

/* The kernel's answer to one message. false: there is no room for what it tells */
static bool real_kernel(struct real *w, enum zfdb_dev_msg msg, const struct zneigh_write *write,
			enum goes *goes, struct zneigh_answer *answer)
{
	bool lost = *goes == GOES_LOST || *goes == GOES_DONE_AND_LOST;
	bool there = w->row.whose != ZNEIGH_NOBODYS;

	*answer = (struct zneigh_answer){ .kind = ZFDB_DEV_ANSWER_TAKEN };
	if (msg == ZFDB_DEV_MSG_LOOK || (msg == ZFDB_DEV_MSG_CREATE && there)) {
		answer->kind = there && msg == ZFDB_DEV_MSG_LOOK ? ZFDB_DEV_ANSWER_ROW
								 : ZFDB_DEV_ANSWER_ERROR;
		answer->err = there ? EEXIST : ENOENT;
		answer->row = w->row;
		return true;
	}
	if (msg != ZFDB_DEV_MSG_DELETE && *goes == GOES_REFUSED) {
		*answer = (struct zneigh_answer){ .kind = ZFDB_DEV_ANSWER_ERROR, .err = EINVAL };
		return true;
	}
	if (lost)
		answer->kind = ZFDB_DEV_ANSWER_LOST;
	if (*goes == GOES_LOST)
		return true;
	if (msg == ZFDB_DEV_MSG_DELETE) {
		w->row = (struct zneigh_row){};
		return real_tell(w, KERNELS_DOING);
	}
	w->row = (struct zneigh_row){
		.whose = write->learned	 ? ZNEIGH_REMOTE
			 : write->synced ? ZNEIGH_SYNC
					 : ZNEIGH_HOSTS,
		.there = true,
		.synced = write->synced,
		.state = write->state,
		.mac = write->mac,
	};
	w->confirmed = false;
	return true;
}

static bool real_operation(struct real *w, enum goes goes)
{
	struct zneigh_operation op = { .wish = w->obj.sent };
	enum zfdb_dev_msg msg;
	struct zneigh_answer answer;

	if (w->obj.state != ZFDB_OUT || w->landed)
		return false;
	for (msg = zneigh_next(&op, NULL); msg != ZFDB_DEV_MSG_END; msg = zneigh_next(&op, &answer))
		if (!real_kernel(w, msg, &op.write, &goes, &answer))
			return false;
	if (w->n == QUEUE_MAX)
		return false;
	w->landed = true;
	w->queue[w->n++] = (struct real_told){
		.answer = true,
		.request = w->obj.request,
		.result = op.result,
	};
	return true;
}

static bool real_read(struct real *w)
{
	const struct real_told first = w->queue[0];
	const struct zneigh_facts facts = real_facts(w);
	const bool known = w->obj.state != ZFDB_NONE;
	const struct zneigh_wish wish = zneigh_wish(&facts);
	const struct zneigh_obj was = known ? w->obj : (struct zneigh_obj){};
	enum zneigh_news news;

	memmove(w->queue, w->queue + 1, --w->n * sizeof(w->queue[0]));
	if (first.answer) {
		real_step(w, ZFDB_EV_ANSWER, &first);
		return true;
	}
	news = zneigh_news(&facts, &first.row, known ? &w->obj : NULL);
	if (known)
		zneigh_shown(&w->obj, &first.row);
	w->before = first.row;
	if (w->entry != HAS_REMOTE) {
		/* the entry is another one behind that */
		w->ended = first.truth == WORD || first.row.whose == ZNEIGH_NOBODYS;
	} else if (news == ZNEIGH_NEWS_ANSWERED || news == ZNEIGH_NEWS_NOT_ACTIVE) {
		w->ended = true;
	}
	if (!w->ended && (!zneigh_as_wished(&first.row, &wish) ||
			  (!known && first.row.whose != ZNEIGH_HOSTS))) {
		real_step(w, ZFDB_EV_KICK, NULL);
		if (!known)
			zneigh_shown(&w->obj, &first.row);
	}
	if (w->entry != HAS_REMOTE || first.row.whose == ZNEIGH_NOBODYS ||
	    truth_heard(HELD_ELSEWHERE, &(struct told){ first.row, first.truth }, news))
		return true;
	/* nobody knows the row: it is asked, and not announced */
	if (first.truth == KERNELS_DOING && news == ZNEIGH_NEWS_NOT_ACTIVE &&
	    facts.before.whose == ZNEIGH_NOBODYS && is_zero_mac(&was.shown))
		return true;
	/* zebra does not know its own row until it has tried again */
	if (first.truth == WORD && first.row.whose == ZNEIGH_REMOTE &&
	    was.last.outcome == ZFDB_DEV_NOT_KNOWN)
		return true;
	printf("  whose %d state 0x%x with MAC %d, %s: news %d. Before: whose %d MAC %d, told %d\n",
	       first.row.whose, first.row.state, first.row.mac.octet[5], truths[first.truth], news,
	       was.shown_whose, was.shown.octet[5], was.told);
	return false;
}

static bool real_entry(struct real *w, enum has_it entry)
{
	w->entry = entry;
	real_step(w, ZFDB_EV_KICK, NULL);
	return true;
}

static bool real_happen(struct real *w, int what, bool *right)
{
	switch (what) {
	case REAL_HOST_COMES_BACK:
		return w->alive && real_claims(w, A);
	case REAL_OTHER_CLAIMS:
		return real_claims(w, C);
	case REAL_HOST_DIES:
		if (!w->alive)
			return false;
		w->alive = false;
		return true;
	case REAL_TIME_GOES:
		return real_time_goes(w);
	case REAL_PACKET:
		if (w->row.whose == ZNEIGH_REMOTE ||
		    (w->row.state != NUD_STALE && w->row.state != NUD_DELAY) || w->confirmed)
			return false;
		w->confirmed = w->row.state == NUD_DELAY && w->alive;
		w->row.state = NUD_DELAY;
		return true;
	case REAL_PEER_GOES:
		return w->entry == HAS_PEERS_HOST && real_entry(w, HAS_HOST);
	case REAL_ROUTE_COMES:
		return w->entry != HAS_REMOTE && real_entry(w, HAS_REMOTE);
	case REAL_ROUTE_GOES:
		return w->entry == HAS_REMOTE && real_entry(w, HAS_NOBODY);
	case REAL_READ:
		if (!w->n)
			return false;
		*right = real_read(w);
		return true;
	case REAL_PAUSE_OVER:
		if (w->obj.state != ZFDB_HOLD)
			return false;
		w->now += 1000000000;
		real_step(w, ZFDB_EV_PAUSE_OVER, NULL);
		return true;
	}
	return real_operation(w, what - REAL_OPERATION);
}

static unsigned int real_orders;

static bool real_orders_right(const struct real *from, unsigned int left)
{
	for (int what = 0; left && what < REAL_MAX; what++) {
		struct real w = *from;
		bool right = true;

		if (!real_happen(&w, what, &right))
			continue;
		real_orders++;
		if (!right || (!w.ended && !real_orders_right(&w, left - 1))) {
			printf("    behind event %d\n", what);
			return false;
		}
	}
	return true;
}

/* synced: a peer has told of the host. Else the row is the kernel's own, and told */
static bool every_operation_right(bool synced, uint16_t state)
{
	struct real start = { .alive = true, .now = 1, .entry = synced ? HAS_PEERS_HOST : HAS_HOST };

	if (synced) {
		real_step(&start, ZFDB_EV_KICK, NULL);
		real_operation(&start, GOES_WELL);
		real_read(&start);
		start.row.state = state;
	} else {
		start.row = row_of(state, A);
		start.before = start.row;
	}
	return real_orders_right(&start, ORDER_LEN_REAL);
}

int main(int argc, char **argv)
{
	check("the list: a host elsewhere", list_right(HELD_ELSEWHERE));
	check("the list: the host itself, elsewhere", list_right(HELD_BY_MOVED));
	check("the list: a host of a peer", list_right(HELD_AT_SEGMENT));
	check("the answer to a question of zebra's", own_question_right());
	check("over zebra's row: a host elsewhere", over_a_write_right(HELD_ELSEWHERE));
	check("over zebra's row: the host itself, elsewhere", over_a_write_right(HELD_BY_MOVED));
	check("over zebra's row: a host of a peer", over_a_write_right(HELD_AT_SEGMENT));
	for (unsigned int others = 0; others < 2; others++) {
		const char *by = others ? ", and another program writes" : "";
		char name[160];

		for (int who = 0; who < HOLDER_MAX; who++)
			for (int at_segment = 0; at_segment < 2; at_segment++) {
				snprintfrr(name, sizeof(name), "every order: %s%s%s",
					   holder_names[who],
					   at_segment ? ", the old one at a segment" : "", by);
				check(name, every_order_right(who, at_segment, others));
			}
		for (int at_segment = 0; at_segment < 2; at_segment++) {
			snprintfrr(name, sizeof(name),
				   "every order: a host elsewhere, over a row of a peer's host%s%s",
				   at_segment ? " at a segment" : "", by);
			check(name, every_order_of_synced_right(at_segment, others));
		}
	}
	check("every operation: a host of a peer has the row, reachable",
	      every_operation_right(true, NUD_REACHABLE));
	check("every operation: a host of a peer has the row, stale",
	      every_operation_right(true, NUD_STALE));
	check("every operation: the row is the host's own, reachable",
	      every_operation_right(false, NUD_REACHABLE));
	check("every operation: the row is the host's own, stale",
	      every_operation_right(false, NUD_STALE));
	printf("listed: %u, orders: %u, with real operations: %u\n", listed, orders, real_orders);
	return failed;
}
