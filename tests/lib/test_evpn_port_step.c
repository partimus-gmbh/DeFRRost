// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The step of a segment's port (lib/evpn_port_step.h), first alone, every state by
 * every event and every two events. Then between two or three nodes of a segment with
 * two EVIs: each has a small zebra, a small bgpd, the queues between the two, the
 * rows of its port as a write of their own and its routes on the way to the others.
 * Everything that has an event of its own in the daemons is a step here.
 *
 * From each pair of settings every event is followed by every second one at each
 * point behind it, a bgpd starts beside a node that serves, and long orders of
 * events are drawn from a fixed seed. Behind each step no port may open beside an
 * open one unless that one is about to close, no port may open that was closed and
 * has no answer, and no answer may be older than the last thing zebra told. When
 * nothing is under way each node has to be what a computation from nothing says.
 *
 * The time the others have to hear of a changed segment is over when all that was
 * under way at its beginning has been read.
 *
 * Left out of the checks, by design: an all-active port that was never closed opens
 * beside one that serves alone until the mode is heard, for a new VLAN too, and so
 * does one whose bgpd is away.
 *
 * The orders run once more for each planted fault and have to find it. Two are known
 * that they cannot see, both only cost time: EVPN_PORT_FREE that does not wait for
 * the others, since each EVI has to have its word first, and EVPN_PORT_SHUT that is
 * dropped for an older number, since bgpd says it again behind the newest one.
 */

#include <zebra.h>

#include "evpn_port_step.h"
#include "printfrr.h"

enum fault {
	NO_FAULT,
	NOT_READY_WITHOUT_NUMBER,
	ANY_WORD_FREES,
	TIME_FREES,
	OLD_FREE_COUNTS,
	FREE_BEFORE_REPLAY,
	FREE_BEFORE_ROUTES,
	ROUTES_START_NO_WAIT,
	NUMBER_FREES,
	SHUT_OVERTAKES,
	DISABLED_KEEPS_ROUTES,
	FORWARDER_OPENS,
	DELETE_WITHOUT_NEWEST,
	IMPORT_IS_DECIDED,
	SHUT_FOR_TWO_MODES_ALONE,
	LOCAL_BY_ENTRY,
	DIFFERENCE_OUTLIVES,
	ADD_WITHOUT_NEWEST,
	DELETE_MARKS_NOTHING,
	ROWS_FORGOTTEN,
	MEMBER_NOT_TOLD,
	HOSTS_BY_SAID,
	MOVED_NOT_TOLD,
	FAULTS,
};

static const char *const fault_text[] = {
	[NOT_READY_WITHOUT_NUMBER] = "an EVI that is ready no more draws no number",
	[ANY_WORD_FREES] = "the word of one EVI frees the port",
	[TIME_FREES] = "time frees the port",
	[OLD_FREE_COUNTS] = "a word that frees counts with an older number",
	[FREE_BEFORE_REPLAY] = "the port is freed before zebra has told all its EVIs",
	[FREE_BEFORE_ROUTES] = "the port is freed before the first routes",
	[ROUTES_START_NO_WAIT] = "the first routes start no wait",
	[NUMBER_FREES] = "a new number frees the port",
	[SHUT_OVERTAKES] = "the word that locks overtakes the queue",
	[DISABLED_KEEPS_ROUTES] = "a disabled segment keeps the routes of its EVIs",
	[FORWARDER_OPENS] = "a word for all-active opens a single-active port",
	[DELETE_WITHOUT_NEWEST] = "the end of an EVI does not tell the newest number",
	[IMPORT_IS_DECIDED] = "an EVI that waits for its import counts as decided",
	[SHUT_FOR_TWO_MODES_ALONE] = "bgpd locks for two modes alone",
	[LOCAL_BY_ENTRY] = "the hosts are local by the entry alone",
	[DIFFERENCE_OUTLIVES] = "the difference of an EVI outlives it",
	[ADD_WITHOUT_NEWEST] = "the segment tells its own number alone",
	[DELETE_MARKS_NOTHING] = "the end of an EVI marks nothing",
	[ROWS_FORGOTTEN] = "a new zebra forgets that the port was closed",
	[MEMBER_NOT_TOLD] = "zebra is not told that this node is no member any more",
	[HOSTS_BY_SAID] = "bgpd takes the port for free because it said so",
	[MOVED_NOT_TOLD] = "zebra does not tell that the port was locked or freed",
};

static enum fault fault;

#define NODES	 3
#define EVIS	 2
#define ALL_EVIS ((1 << EVIS) - 1)
#define QUEUE	 24
#define COMMITS	 2

enum msg_kind {
	/* zebra to bgpd */
	ES_ADD,
	EVI_ADD,
	EVI_DEL,
	REPLAY_DONE,
	/* bgpd to zebra */
	WORD,
	PORT,
};

struct msg {
	enum msg_kind kind;
	unsigned int evi;
	/* ES_ADD */
	bool up, locked;
	/* the last number that was drawn, 0: the message has none */
	uint64_t newest;
	/* of the segment or the EVI, of a word the one bgpd made it for */
	uint64_t number;
	enum evpn_df_word word;
	enum evpn_port_word port;
	bool member;
	/* for the checks: what zebra had told when it was made, and EVIs not compared */
	unsigned int told;
	bool undecided;
	/* the nodes whose wait has to outlast it, as in all that is under way */
	unsigned int waited_by;
};

struct queue {
	unsigned int count;
	struct msg msgs[QUEUE];
};

enum route_kind {
	ROUTE_ES,
	ROUTE_EAD_ES,
	ROUTE_EAD_EVI,
	ROUTE_END_OF_RIB = ROUTE_EAD_EVI + EVIS,
	ROUTES,
};

/* What a route says. One that is not there says nothing. */
struct say {
	bool there, single_active;
	unsigned int evis;
};

/* A route of a node to another: one change that waits to leave, one on the wire. */
struct way {
	bool waits, flies;
	struct say next, wire;
	unsigned int next_waited_by, wire_waited_by;
};

struct commits {
	unsigned int count;
	enum evpn_es_entry entries[COMMITS];
	unsigned int waited_by;
};

struct zebra {
	enum evpn_es_entry entry;
	struct commits commits;
	bool up;
	unsigned int ready;
	uint64_t count, es_number, evi_number[EVIS];
	struct evpn_port_lock lock;
	enum evpn_df_word word[EVIS];
	bool member;
	/* the rows: the VLANs that are open, and whether they are those of a closed port */
	unsigned int open;
	bool closed, write_due, look_due;
	unsigned int write_waited_by;
	/* for the checks */
	unsigned int told;
	bool was_locked;
};

struct bgpd {
	bool alive;
	enum evpn_es_entry entry;
	struct commits commits;
	bool es, up, replayed;
	unsigned int local, importing, import_waited_by;
	uint64_t newest, es_number, evi_number[EVIS];
	unsigned int told;
	/* the waits: of the segment, of each EVI, behind the first routes */
	bool waits, evis_wait_all, had_wait, first_routes;
	unsigned int evis_wait;
	/* what it said last */
	bool said_port, said_member, said_word[EVIS];
	enum evpn_port_word port;
	uint64_t port_number, word_number[EVIS];
	enum evpn_df_word word[EVIS];
	/* the port, as zebra told it last */
	struct evpn_port_lock lock;
	unsigned int differ;
	bool hosts_local, marked, out;
	unsigned int marked_waited_by, evis_out;
	/* the routes of the others, and which of them are of a session that ended */
	struct say rib[NODES][ROUTES];
	bool stale[NODES], stale_route[NODES][ROUTES];
	bool sent[NODES][ROUTES];
	struct say sent_say[NODES][ROUTES];
};

struct node {
	struct zebra z;
	struct bgpd b;
	struct queue to_bgpd, to_zebra;
};

struct net {
	unsigned int nodes;
	bool graceful;
	struct node n[NODES];
	struct way ways[NODES][NODES][ROUTES];
	bool session[NODES][NODES];
	/* no session comes up for now */
	bool apart;
	/* the node whose routes leave when nothing else is left, 0: none */
	unsigned int slow;
};

static const char *found;
static unsigned long steps_done;

static void bad(const char *what)
{
	if (!found)
		found = what;
}

static void queue_push(struct queue *queue, struct msg msg)
{
	assert(queue->count < QUEUE);
	queue->msgs[queue->count++] = msg;
}

static struct msg queue_take(struct queue *queue, unsigned int at)
{
	const struct msg msg = queue->msgs[at];

	queue->count--;
	memmove(&queue->msgs[at], &queue->msgs[at + 1], (queue->count - at) * sizeof(msg));
	return msg;
}

/* ------------------------------------------------------------------ */
/* zebra                                                              */
/* ------------------------------------------------------------------ */

static bool z_closed(const struct zebra *z)
{
	return evpn_port_closed(&z->lock, z->entry);
}

/* The VLANs whose frames pass the port, all-active: known unicast. */
static unsigned int z_opens(const struct zebra *z)
{
	unsigned int open = 0;

	if (!z_closed(z))
		return ALL_EVIS;
	for (unsigned int e = 0; e < EVIS; e++)
		if (evpn_port_forwards(&z->lock, z->entry, z->word[e]) ||
		    (fault == FORWARDER_OPENS && z->entry == EVPN_ES_ENTRY_SINGLE_ACTIVE &&
		     z->word[e] == EVPN_DF_WORD_FORWARDER))
			open |= 1 << e;
	return open;
}

static void z_look(struct zebra *z, unsigned int waited_by)
{
	if (!z->write_due && z->open == z_opens(z) && z->closed == z_closed(z))
		return;
	z->write_due = true;
	z->write_waited_by |= waited_by;
}

static void z_say(struct node *n, struct msg msg, unsigned int waited_by)
{
	if (!n->b.alive)
		return;
	msg.told = n->z.told;
	msg.waited_by = waited_by;
	queue_push(&n->to_bgpd, msg);
}

static void z_say_es(struct node *n, unsigned int waited_by)
{
	const struct zebra *z = &n->z;

	z_say(n,
	      (struct msg){
		      .kind = ES_ADD,
		      .up = z->up,
		      .locked = z->lock.locked,
		      .number = z->es_number,
		      .newest = fault == ADD_WITHOUT_NEWEST ? z->es_number : z->count,
	      },
	      waited_by);
}

static void z_say_evi(struct node *n, unsigned int e, unsigned int waited_by)
{
	const struct zebra *z = &n->z;
	const bool add = z->ready & 1 << e;

	z_say(n,
	      (struct msg){
		      .kind = add ? EVI_ADD : EVI_DEL,
		      .evi = e,
		      .number = z->evi_number[e],
		      .newest = !add && fault == DELETE_WITHOUT_NEWEST ? 0 : z->count,
	      },
	      waited_by);
}

/* The segment is at the port anew, its port went down, or it has another setting. */
static void z_segment_changes(struct node *n, unsigned int waited_by)
{
	struct zebra *z = &n->z;

	z->told++;
	z->es_number = ++z->count;
	memset(z->word, 0, sizeof(z->word));
	if (fault == NUMBER_FREES && z->entry == EVPN_ES_ENTRY_ALL_ACTIVE)
		z->lock.locked = false;
	z_say_es(n, waited_by);
	z_look(z, waited_by);
}

static void z_evi_changes(struct node *n, unsigned int e)
{
	struct zebra *z = &n->z;

	z->told++;
	z->word[e] = EVPN_DF_WORD_NONE;
	if (z->ready & 1 << e || fault != NOT_READY_WITHOUT_NUMBER)
		z->evi_number[e] = ++z->count;
	z_say_evi(n, e, 0);
	z_look(z, 0);
}

static void z_replay(struct node *n)
{
	z_say_es(n, 0);
	for (unsigned int e = 0; e < EVIS; e++)
		if (n->z.ready & 1 << e)
			z_say_evi(n, e, 0);
	z_say(n, (struct msg){ .kind = REPLAY_DONE }, 0);
}

static void z_attach(struct zebra *z)
{
	evpn_port_attach(&z->lock, z->entry);
	z->es_number = ++z->count;
	for (unsigned int e = 0; e < EVIS; e++)
		if (z->ready & 1 << e)
			z->evi_number[e] = ++z->count;
	z->look_due = z->write_due = true;
}

static void z_hears_port(struct node *n, const struct msg *msg)
{
	struct zebra *z = &n->z;
	const bool was = z->lock.locked;
	const bool newest = msg->newest == z->count;

	if (z->member != msg->member)
		z->member = msg->member;
	evpn_port_hear(&z->lock, z->entry, msg->port, newest || fault == OLD_FREE_COUNTS);
	if (was && !z->lock.locked) {
		if (msg->told != z->told)
			bad("an answer opens the port that is older than what zebra told last");
		if (msg->undecided)
			bad("the port is freed while an EVI was not compared yet");
	}
	if (was != z->lock.locked && fault != MOVED_NOT_TOLD && fault != HOSTS_BY_SAID)
		z_say_es(n, msg->waited_by);
	z_look(z, msg->waited_by);
}

static void z_hears_word(struct node *n, const struct msg *msg)
{
	struct zebra *z = &n->z;
	const unsigned int e = msg->evi;

	if (msg->number != evpn_df_life(z->es_number, z->evi_number[e]))
		return;
	z->word[e] = msg->word;
	if (fault == ANY_WORD_FREES && z->entry == EVPN_ES_ENTRY_ALL_ACTIVE &&
	    msg->word != EVPN_DF_WORD_NONE)
		z->lock.locked = false;
	z_look(z, msg->waited_by);
}

static void z_reads(struct node *n)
{
	const struct msg msg = queue_take(&n->to_zebra, 0);

	if (msg.kind == PORT)
		z_hears_port(n, &msg);
	else
		z_hears_word(n, &msg);
}

static void z_writes(struct node *n)
{
	struct zebra *z = &n->z;

	if (z->look_due && z->closed && fault != ROWS_FORGOTTEN && evpn_port_found_closed(&z->lock))
		z_say_es(n, z->write_waited_by);
	z->look_due = false;
	if (z->closed && !z_closed(z) && !z->lock.freed)
		bad("a closed port opens without an answer");
	z->open = z_opens(z);
	z->closed = z_closed(z);
	z->write_due = false;
	z->write_waited_by = 0;
}

static enum evpn_es_entry commit_take(struct commits *commits, unsigned int *waited_by)
{
	const enum evpn_es_entry entry = commits->entries[0];

	*waited_by = commits->waited_by;
	commits->entries[0] = commits->entries[1];
	if (!--commits->count)
		commits->waited_by = 0;
	return entry;
}

static void z_reads_commit(struct node *n)
{
	struct zebra *z = &n->z;
	unsigned int waited_by;
	const enum evpn_es_entry entry = commit_take(&z->commits, &waited_by);

	if (entry == z->entry)
		return;
	z->entry = entry;
	evpn_port_entry(&z->lock, entry);
	z_segment_changes(n, waited_by);
}

/* ------------------------------------------------------------------ */
/* bgpd                                                               */
/* ------------------------------------------------------------------ */

static void b_mark(struct bgpd *b, unsigned int waited_by)
{
	b->marked = true;
	b->marked_waited_by |= waited_by;
}

/* A wait of node i begins: it has to outlast all that is under way. */
static void wait_begins(struct net *net, unsigned int i)
{
	const unsigned int bit = 1 << i;

	for (unsigned int j = 0; j < net->nodes; j++) {
		struct node *n = &net->n[j];

		if (n->z.commits.count)
			n->z.commits.waited_by |= bit;
		if (n->b.alive && n->b.commits.count)
			n->b.commits.waited_by |= bit;
		if (n->z.write_due)
			n->z.write_waited_by |= bit;
		if (n->b.importing)
			n->b.import_waited_by |= bit;
		if (n->b.marked)
			n->b.marked_waited_by |= bit;
		for (unsigned int m = 0; m < n->to_bgpd.count; m++)
			n->to_bgpd.msgs[m].waited_by |= bit;
		for (unsigned int m = 0; m < n->to_zebra.count; m++)
			n->to_zebra.msgs[m].waited_by |= bit;
		for (unsigned int k = 0; k < net->nodes; k++)
			for (unsigned int r = 0; r < ROUTES; r++) {
				struct way *way = &net->ways[j][k][r];

				if (way->waits)
					way->next_waited_by |= bit;
				if (way->flies)
					way->wire_waited_by |= bit;
			}
	}
}

static bool wait_is_over(const struct net *net, unsigned int i)
{
	const unsigned int bit = 1 << i;
	unsigned int all = 0;

	for (unsigned int j = 0; j < net->nodes; j++) {
		const struct node *n = &net->n[j];

		all |= n->z.commits.waited_by | n->b.commits.waited_by | n->z.write_waited_by |
		       n->b.import_waited_by | n->b.marked_waited_by;
		for (unsigned int m = 0; m < n->to_bgpd.count; m++)
			all |= n->to_bgpd.msgs[m].waited_by;
		for (unsigned int m = 0; m < n->to_zebra.count; m++)
			all |= n->to_zebra.msgs[m].waited_by;
		for (unsigned int k = 0; k < net->nodes; k++)
			for (unsigned int r = 0; r < ROUTES; r++)
				all |= net->ways[j][k][r].next_waited_by |
				       net->ways[j][k][r].wire_waited_by;
	}
	return !(all & bit);
}

static bool say_same(const struct say *a, const struct say *b)
{
	return a->there == b->there && a->single_active == b->single_active && a->evis == b->evis;
}

/* Node i sends the route to each peer that does not have it so. */
static void b_route(struct net *net, unsigned int i, unsigned int r, struct say say,
		    unsigned int waited_by)
{
	struct bgpd *b = &net->n[i].b;

	if (!say.there)
		say = (struct say){};
	for (unsigned int j = 0; j < net->nodes; j++) {
		struct way *way = &net->ways[i][j][r];

		if (j == i || !net->session[i][j])
			continue;
		if (b->sent[j][r] ? say_same(&b->sent_say[j][r], &say) : !say.there)
			continue;
		b->sent[j][r] = true;
		b->sent_say[j][r] = say;
		way->waits = true;
		way->next = say;
		way->next_waited_by |= waited_by;
	}
}

/* Whether node j stands for the EVI by the routes that are here. */
static bool b_stands(const struct bgpd *b, unsigned int j, unsigned int e)
{
	return b->rib[j][ROUTE_ES].there && b->rib[j][ROUTE_EAD_ES].there &&
	       b->rib[j][ROUTE_EAD_ES].evis & 1 << e && b->rib[j][ROUTE_EAD_EVI + e].there;
}

/* The routes of node i, and the waits that begin with them. */
static void b_routes(struct net *net, unsigned int i, unsigned int waited_by)
{
	struct bgpd *b = &net->n[i].b;
	const bool disabled = b->entry == EVPN_ES_ENTRY_DISABLED;
	const bool single = b->entry == EVPN_ES_ENTRY_SINGLE_ACTIVE;
	const bool out = b->es && b->up && !disabled;
	const bool keeps = disabled && fault == DISABLED_KEEPS_ROUTES;
	unsigned int evis_out = 0;

	b_route(net, i, ROUTE_ES, (struct say){ .there = out }, waited_by);
	b_route(net, i, ROUTE_EAD_ES,
		(struct say){ .there = out, .single_active = single, .evis = b->local }, waited_by);
	for (unsigned int e = 0; e < EVIS; e++) {
		const bool evi = b->es && b->local & 1 << e &&
				 ((!disabled && (out || !single)) || keeps);

		b_route(net, i, ROUTE_EAD_EVI + e, (struct say){ .there = evi }, waited_by);
		evis_out |= evi << e;
	}
	if (evis_out & ~b->evis_out) {
		b->evis_wait |= evis_out & ~b->evis_out;
		wait_begins(net, i);
	}
	b->evis_out = evis_out;
	if (b->replayed && b->es)
		b_route(net, i, ROUTE_END_OF_RIB, (struct say){ .there = true }, waited_by);
	/* all-active: once. single-active: each time the route goes out anew */
	if (out && !b->out && (single || !b->had_wait)) {
		b->had_wait = b->waits = true;
		wait_begins(net, i);
	}
	b->out = out;
}

static bool b_differs(const struct net *net, const struct bgpd *b, unsigned int i, unsigned int e)
{
	if (b->entry == EVPN_ES_ENTRY_DISABLED || b->importing & 1 << e)
		return false;
	for (unsigned int j = 0; j < net->nodes; j++) {
		const struct say *say = &b->rib[j][ROUTE_EAD_ES];

		if (j != i && say->there && say->evis & 1 << e &&
		    say->single_active != (b->entry == EVPN_ES_ENTRY_SINGLE_ACTIVE))
			return true;
	}
	return false;
}

/* EVI 0 goes to the first node that stands for it, EVI 1 to the last one. */
static enum evpn_df_word b_word(const struct net *net, const struct bgpd *b, unsigned int i,
				unsigned int e)
{
	const bool single = b->entry == EVPN_ES_ENTRY_SINGLE_ACTIVE;
	struct evpn_port_evi_facts facts = {
		.entry = b->entry,
		.differs = b->differ & 1 << e,
		.first_routes = b->first_routes,
	};
	unsigned int forwarder = NODES;

	/* what closes waits for nothing */
	if (b->entry == EVPN_ES_ENTRY_DISABLED || facts.differs)
		return evpn_port_evi_word(&facts);
	if (b->importing & 1 << e && fault != IMPORT_IS_DECIDED)
		return EVPN_DF_WORD_NONE;
	if (b->waits || (single && (b->evis_wait_all || b->evis_wait & 1 << e)))
		return EVPN_DF_WORD_NONE;
	for (unsigned int j = 0; j < net->nodes; j++)
		if ((j == i ? b->out : b_stands(b, j, e)) && (forwarder == NODES || e))
			forwarder = j;
	facts.elected = forwarder == i;
	return evpn_port_evi_word(&facts);
}

static void b_say_port(struct node *n, enum evpn_port_word port, unsigned int waited_by)
{
	struct bgpd *b = &n->b;

	if (b->said_port && b->port == port && b->port_number == b->newest &&
	    (b->said_member == b->out || fault == MEMBER_NOT_TOLD))
		return;
	b->said_port = true;
	b->port = port;
	b->port_number = b->newest;
	b->said_member = b->out;
	queue_push(&n->to_zebra, (struct msg){ .kind = PORT,
					       .port = port,
					       .newest = b->newest,
					       .member = b->out,
					       .told = b->told,
					       .undecided = b->importing,
					       .waited_by = waited_by });
}

static void b_say_words(struct node *n, const enum evpn_df_word words[EVIS], bool opening,
			unsigned int waited_by)
{
	struct bgpd *b = &n->b;

	for (unsigned int e = 0; e < EVIS; e++) {
		const uint64_t number = evpn_df_life(b->es_number, b->evi_number[e]);

		if (!(b->local & 1 << e) || (words[e] >= EVPN_DF_WORD_FORWARDER) != opening)
			continue;
		if (b->said_word[e] && b->word[e] == words[e] && b->word_number[e] == number)
			continue;
		b->said_word[e] = true;
		b->word[e] = words[e];
		b->word_number[e] = number;
		queue_push(&n->to_zebra, (struct msg){ .kind = WORD,
						       .evi = e,
						       .word = words[e],
						       .number = number,
						       .waited_by = waited_by });
	}
}

static enum evpn_port_word b_port(const struct bgpd *b)
{
	struct evpn_port_facts facts = {
		.entry = b->entry,
		.replayed = b->replayed || fault == FREE_BEFORE_REPLAY,
		.waits = b->waits || b->evis_wait_all,
		.first_routes = b->first_routes || fault == FREE_BEFORE_ROUTES,
		.undecided = fault == IMPORT_IS_DECIDED ? 0 : b->importing,
		.differ = b->differ,
	};

	if (fault == SHUT_FOR_TWO_MODES_ALONE)
		facts.entry = EVPN_ES_ENTRY_ALL_ACTIVE;
	return evpn_port_say(&facts);
}

static void b_hosts_look(struct bgpd *b)
{
	b->hosts_local = fault == LOCAL_BY_ENTRY ? b->entry == EVPN_ES_ENTRY_ALL_ACTIVE
						 : !evpn_port_closed(&b->lock, b->entry);
}

/* What closes is said first, and that the port is free last. */
static void b_pass(struct net *net, unsigned int i)
{
	struct node *n = &net->n[i];
	struct bgpd *b = &n->b;
	const unsigned int waited_by = b->marked_waited_by;
	enum evpn_df_word words[EVIS] = {};
	enum evpn_port_word port;

	b->marked = false;
	b->marked_waited_by = 0;
	b_routes(net, i, waited_by);
	if (!b->es)
		return;
	for (unsigned int e = 0; e < EVIS; e++) {
		if (!(b->local & 1 << e))
			continue;
		b->differ &= ~(1 << e);
		b->differ |= b_differs(net, b, i, e) << e;
		words[e] = b_word(net, b, i, e);
	}
	port = b_port(b);
	if (port == EVPN_PORT_SHUT)
		b_say_port(n, port, waited_by);
	b_say_words(n, words, false, waited_by);
	b_say_words(n, words, true, waited_by);
	if (port != EVPN_PORT_SHUT)
		b_say_port(n, port, waited_by);
	if (fault == HOSTS_BY_SAID) {
		evpn_port_entry(&b->lock, b->entry);
		evpn_port_hear(&b->lock, b->entry, port, true);
	}
	b_hosts_look(b);
}

static void b_reads(struct node *n)
{
	struct bgpd *b = &n->b;
	const struct msg msg = queue_take(&n->to_bgpd, 0);
	const unsigned int evi = 1 << msg.evi;

	if (msg.newest)
		b->newest = msg.newest;
	if (msg.kind != REPLAY_DONE)
		b->told = msg.told;
	switch (msg.kind) {
	case ES_ADD:
		b->es = true;
		b->up = msg.up;
		b->es_number = msg.number;
		b->lock.locked = msg.locked;
		b_hosts_look(b);
		break;
	case EVI_ADD:
		b->local |= evi;
		b->importing |= evi;
		b->import_waited_by |= msg.waited_by;
		b->evi_number[msg.evi] = msg.number;
		b->said_word[msg.evi] = false;
		break;
	case EVI_DEL:
		b->local &= ~evi;
		b->importing &= ~evi;
		if (!b->importing)
			b->import_waited_by = 0;
		b->said_word[msg.evi] = false;
		if (fault != DIFFERENCE_OUTLIVES)
			b->differ &= ~evi;
		if (fault == DELETE_MARKS_NOTHING)
			return;
		break;
	case REPLAY_DONE:
		b->replayed = true;
		break;
	case WORD:
	case PORT:
		break;
	}
	b_mark(b, msg.waited_by);
}

static void b_reads_commit(struct net *net, unsigned int i)
{
	struct bgpd *b = &net->n[i].b;
	unsigned int waited_by;
	const enum evpn_es_entry entry = commit_take(&b->commits, &waited_by);

	if (entry == b->entry)
		return;
	b->entry = entry;
	b_mark(b, waited_by);
	b->had_wait = true;
	if (entry == EVPN_ES_ENTRY_DISABLED)
		return;
	b->waits = true;
	wait_begins(net, i);
}

static void b_first_routes(struct net *net, unsigned int i)
{
	struct bgpd *b = &net->n[i].b;

	if (b->first_routes)
		return;
	for (unsigned int j = 0; j < net->nodes; j++)
		if (j != i && net->n[j].b.alive &&
		    (!b->rib[j][ROUTE_END_OF_RIB].there || b->stale[j]))
			return;
	b->first_routes = true;
	if (fault == ROUTES_START_NO_WAIT)
		return;
	b->evis_wait_all = true;
	wait_begins(net, i);
}

/* Node j reads the route of node i. */
static void b_reads_route(struct net *net, unsigned int i, unsigned int j, unsigned int r)
{
	struct way *way = &net->ways[i][j][r];
	struct bgpd *b = &net->n[j].b;
	const unsigned int waited_by = way->wire_waited_by;

	way->flies = false;
	way->wire_waited_by = 0;
	b->rib[i][r] = way->wire;
	b->stale_route[i][r] = false;
	if (r == ROUTE_END_OF_RIB) {
		for (unsigned int k = 0; k < ROUTE_END_OF_RIB; k++)
			if (b->stale_route[i][k]) {
				b->stale_route[i][k] = false;
				b->rib[i][k] = (struct say){};
			}
		b->stale[i] = false;
		b_first_routes(net, j);
	}
	b_mark(b, waited_by);
}

static void session_up(struct net *net, unsigned int i, unsigned int j)
{
	net->session[i][j] = net->session[j][i] = true;
	memset(net->n[i].b.sent[j], 0, sizeof(net->n[i].b.sent[j]));
	memset(net->n[j].b.sent[i], 0, sizeof(net->n[j].b.sent[i]));
	b_mark(&net->n[i].b, 0);
	b_mark(&net->n[j].b, 0);
}

static void sessions_end(struct net *net, unsigned int i)
{
	for (unsigned int j = 0; j < net->nodes; j++) {
		net->session[i][j] = net->session[j][i] = false;
		memset(net->ways[i][j], 0, sizeof(net->ways[i][j]));
		memset(net->ways[j][i], 0, sizeof(net->ways[j][i]));
	}
}

static void bgpd_starts(struct net *net, unsigned int i)
{
	struct node *n = &net->n[i];
	struct commits *commits = &n->b.commits;
	const enum evpn_es_entry entry = commits->count ? commits->entries[commits->count - 1]
							: n->b.entry;

	n->b = (struct bgpd){ .alive = true, .entry = entry };
	n->to_bgpd.count = n->to_zebra.count = 0;
	sessions_end(net, i);
	z_replay(n);
	b_first_routes(net, i);
}

/* A word that opens a single-active port ends with the session that said it. */
static void bgpd_ends(struct net *net, unsigned int i, bool graceful)
{
	struct node *n = &net->n[i];

	n->b = (struct bgpd){ .entry = n->b.entry, .commits = n->b.commits };
	n->b.commits.waited_by = 0;
	n->to_bgpd.count = n->to_zebra.count = 0;
	for (unsigned int e = 0; e < EVIS; e++)
		if (!graceful || n->z.word[e] == EVPN_DF_WORD_OPEN)
			n->z.word[e] = EVPN_DF_WORD_NONE;
	if (!graceful)
		n->z.member = false;
	z_look(&n->z, 0);
	sessions_end(net, i);
	for (unsigned int j = 0; j < net->nodes; j++) {
		struct bgpd *b = &net->n[j].b;

		if (j == i || !b->alive)
			continue;
		if (graceful) {
			b->stale[i] = true;
			for (unsigned int r = 0; r < ROUTES; r++)
				b->stale_route[i][r] = b->rib[i][r].there;
		} else {
			b->stale[i] = false;
			memset(b->rib[i], 0, sizeof(b->rib[i]));
		}
		b_mark(b, 0);
		b_first_routes(net, j);
	}
}

static void zebra_starts(struct node *n)
{
	struct zebra *z = &n->z;
	struct bgpd *b = &n->b;
	const struct commits *commits = &z->commits;

	n->z = (struct zebra){
		.entry = commits->count ? commits->entries[commits->count - 1] : z->entry,
		.up = z->up,
		.ready = z->ready,
		.open = z->open,
		.closed = z->closed,
		.told = z->told + 1,
		.was_locked = z->closed,
	};
	n->to_bgpd.count = n->to_zebra.count = 0;
	z_attach(z);
	if (!b->alive)
		return;
	/* bgpd takes nothing of the zebra before */
	b->es = b->up = b->had_wait = b->said_port = b->said_member = b->hosts_local =
		b->replayed = false;
	b->local = b->importing = b->import_waited_by = b->differ = 0;
	b->newest = 0;
	b->lock = (struct evpn_port_lock){};
	memset(b->said_word, 0, sizeof(b->said_word));
	b_mark(b, 0);
	z_replay(n);
}

/* ------------------------------------------------------------------ */
/* the steps and the events                                           */
/* ------------------------------------------------------------------ */

enum step_kind {
	STEP_ZEBRA_COMMIT,
	STEP_BGPD_COMMIT,
	STEP_BGPD_READS,
	STEP_ZEBRA_READS,
	STEP_PASS,
	STEP_WRITE,
	STEP_IMPORT,
	STEP_SESSION,
	STEP_LEAVES,
	STEP_ARRIVES,
	/* time passes */
	STEP_WAIT_OVER,
	/* of planted faults */
	STEP_OVERTAKES,
	STEP_TIME_FREES,
	STEP_EVENT,
};

struct step {
	enum step_kind kind;
	unsigned int node, other, route;
};

#define STEPS_MAX 256

struct steps {
	unsigned int count;
	struct step steps[STEPS_MAX];
};

static void step_add(struct steps *steps, enum step_kind kind, unsigned int node,
		     unsigned int other, unsigned int route)
{
	assert(steps->count < STEPS_MAX);
	steps->steps[steps->count++] = (struct step){ kind, node, other, route };
}

static int shut_behind(const struct queue *queue)
{
	for (unsigned int m = 1; m < queue->count; m++)
		if (queue->msgs[m].kind == PORT && queue->msgs[m].port == EVPN_PORT_SHUT)
			return m;
	return -1;
}

static void steps_of_node(const struct net *net, unsigned int i, struct steps *steps)
{
	const struct node *n = &net->n[i];

	if (n->z.commits.count)
		step_add(steps, STEP_ZEBRA_COMMIT, i, 0, 0);
	if (n->b.commits.count && n->b.alive)
		step_add(steps, STEP_BGPD_COMMIT, i, 0, 0);
	if (n->to_bgpd.count)
		step_add(steps, STEP_BGPD_READS, i, 0, 0);
	if (n->to_zebra.count)
		step_add(steps, STEP_ZEBRA_READS, i, 0, 0);
	if (n->b.marked)
		step_add(steps, STEP_PASS, i, 0, 0);
	if (n->z.write_due)
		step_add(steps, STEP_WRITE, i, 0, 0);
	if (n->b.importing)
		step_add(steps, STEP_IMPORT, i, 0, 0);
	if (fault == SHUT_OVERTAKES && shut_behind(&n->to_zebra) > 0)
		step_add(steps, STEP_OVERTAKES, i, 0, 0);
	if (fault == TIME_FREES && n->z.entry == EVPN_ES_ENTRY_ALL_ACTIVE && n->z.lock.locked)
		step_add(steps, STEP_TIME_FREES, i, 0, 0);
	for (unsigned int j = i + 1; j < net->nodes; j++)
		if (n->b.alive && net->n[j].b.alive && !net->session[i][j] && !net->apart)
			step_add(steps, STEP_SESSION, i, j, 0);
}

static void steps_of_routes(const struct net *net, unsigned int i, unsigned int j,
			    struct steps *steps)
{
	const struct way *ways = net->ways[i][j];
	/* End-of-RIB is behind all others */
	bool others = net->n[i].b.marked;

	for (unsigned int r = 0; r < ROUTES; r++) {
		if (r == ROUTE_END_OF_RIB && others)
			return;
		if (ways[r].flies)
			step_add(steps, STEP_ARRIVES, i, j, r);
		else if (ways[r].waits)
			step_add(steps, STEP_LEAVES, i, j, r);
		others |= ways[r].flies || ways[r].waits;
	}
}

static void steps_get(const struct net *net, struct steps *steps)
{
	steps->count = 0;
	for (unsigned int i = 0; i < net->nodes; i++) {
		steps_of_node(net, i, steps);
		for (unsigned int j = 0; j < net->nodes; j++)
			if (j != i)
				steps_of_routes(net, i, j, steps);
	}
	for (unsigned int i = 0; i < net->nodes; i++) {
		const struct bgpd *b = &net->n[i].b;

		if ((b->waits || b->evis_wait_all || b->evis_wait) && wait_is_over(net, i))
			step_add(steps, STEP_WAIT_OVER, i, 0, 0);
	}
}

enum event {
	EV_ALL_ACTIVE,
	EV_SINGLE_ACTIVE,
	EV_DISABLE,
	EV_PORT,
	EV_PORT_FLAPS,
	EV_EVI,
	EV_EVI_LAST = EV_EVI + EVIS - 1,
	EV_BGPD_ENDS,
	EV_BGPD_ENDS_GRACEFULLY,
	EV_BGPD_STARTS,
	EV_BGPD_RESTARTS,
	EV_ZEBRA_RESTARTS,
	EVENTS,
};

static bool commit(struct node *n, enum evpn_es_entry entry)
{
	struct commits *z = &n->z.commits, *b = &n->b.commits;

	if (entry == (z->count ? z->entries[z->count - 1] : n->z.entry) || z->count == COMMITS ||
	    b->count == COMMITS)
		return false;
	z->entries[z->count++] = entry;
	b->entries[b->count++] = entry;
	return true;
}

static void port_moves(struct node *n)
{
	n->z.up = !n->z.up;
	/* no word can open a port that bgpd has as down: up needs no number */
	if (n->z.up)
		z_say_es(n, 0);
	else
		z_segment_changes(n, 0);
}

static bool event_do(struct net *net, unsigned int i, enum event event)
{
	struct node *n = &net->n[i];

	switch (event) {
	case EV_ALL_ACTIVE:
	case EV_SINGLE_ACTIVE:
	case EV_DISABLE:
		return commit(n, event == EV_ALL_ACTIVE	     ? EVPN_ES_ENTRY_ALL_ACTIVE
				 : event == EV_SINGLE_ACTIVE ? EVPN_ES_ENTRY_SINGLE_ACTIVE
							     : EVPN_ES_ENTRY_DISABLED);
	case EV_PORT_FLAPS:
		if (!n->z.up)
			return false;
		port_moves(n);
		fallthrough;
	case EV_PORT:
		port_moves(n);
		return true;
	case EV_BGPD_ENDS_GRACEFULLY:
		if (!net->graceful)
			return false;
		fallthrough;
	case EV_BGPD_ENDS:
		if (!n->b.alive)
			return false;
		bgpd_ends(net, i, event == EV_BGPD_ENDS_GRACEFULLY);
		return true;
	case EV_BGPD_STARTS:
		if (n->b.alive)
			return false;
		bgpd_starts(net, i);
		return true;
	case EV_BGPD_RESTARTS:
		if (!n->b.alive)
			return false;
		bgpd_ends(net, i, net->graceful);
		bgpd_starts(net, i);
		return true;
	case EV_ZEBRA_RESTARTS:
		zebra_starts(n);
		return true;
	case EV_EVI ... EV_EVI_LAST:
		n->z.ready ^= 1 << (event - EV_EVI);
		z_evi_changes(n, event - EV_EVI);
		return true;
	case EVENTS:
		break;
	}
	return false;
}

static void step_do(struct net *net, const struct step *step)
{
	struct node *n = &net->n[step->node];
	struct way *way = &net->ways[step->node][step->other][step->route];
	unsigned int waited_by;

	switch (step->kind) {
	case STEP_ZEBRA_COMMIT:
		z_reads_commit(n);
		break;
	case STEP_BGPD_COMMIT:
		b_reads_commit(net, step->node);
		break;
	case STEP_BGPD_READS:
		b_reads(n);
		break;
	case STEP_ZEBRA_READS:
		z_reads(n);
		break;
	case STEP_PASS:
		b_pass(net, step->node);
		break;
	case STEP_WRITE:
		z_writes(n);
		break;
	case STEP_IMPORT:
		waited_by = n->b.import_waited_by;
		n->b.importing = n->b.import_waited_by = 0;
		b_mark(&n->b, waited_by);
		break;
	case STEP_SESSION:
		session_up(net, step->node, step->other);
		break;
	case STEP_LEAVES:
		way->flies = true;
		way->wire = way->next;
		way->wire_waited_by = way->next_waited_by;
		way->waits = false;
		way->next_waited_by = 0;
		break;
	case STEP_ARRIVES:
		b_reads_route(net, step->node, step->other, step->route);
		break;
	case STEP_WAIT_OVER:
		n->b.waits = n->b.evis_wait_all = false;
		n->b.evis_wait = 0;
		b_mark(&n->b, 0);
		break;
	case STEP_OVERTAKES:
		waited_by = queue_take(&n->to_zebra, shut_behind(&n->to_zebra)).waited_by;
		evpn_port_hear(&n->z.lock, n->z.entry, EVPN_PORT_SHUT, true);
		z_look(&n->z, waited_by);
		break;
	case STEP_TIME_FREES:
		n->z.lock.locked = false;
		n->z.lock.freed = true;
		z_look(&n->z, 0);
		break;
	case STEP_EVENT:
		event_do(net, step->node, step->other);
		break;
	}
}

/* ------------------------------------------------------------------ */
/* the checks                                                         */
/* ------------------------------------------------------------------ */

static bool all_active(const struct node *n)
{
	return n->z.entry == EVPN_ES_ENTRY_ALL_ACTIVE;
}

static bool open_now(const struct node *n, unsigned int e)
{
	return n->z.up && n->z.open & 1 << e;
}

struct pair {
	unsigned int a, b, evi;
};

/* Two open ports for one EVI, of which one at least serves alone. */
static bool two_open(const struct net *net, struct pair *pair)
{
	for (unsigned int e = 0; e < EVIS; e++)
		for (unsigned int a = 0; a < net->nodes; a++)
			for (unsigned int b = a + 1; b < net->nodes; b++) {
				const struct node *x = &net->n[a], *y = &net->n[b];

				if (!open_now(x, e) || !open_now(y, e) ||
				    !(x->z.ready & y->z.ready & 1 << e) ||
				    (all_active(x) && all_active(y)))
					continue;
				*pair = (struct pair){ a, b, e };
				return true;
			}
	return false;
}

static bool closes_soon(const struct node *n, unsigned int e)
{
	return !(z_opens(&n->z) & 1 << e);
}

/* An all-active port that was not closed, or not for this VLAN, which bgpd has not compared. */
static bool never_closed(const struct node *was, const struct node *n, unsigned int e)
{
	const struct bgpd *b = &n->b;

	if (!all_active(n))
		return false;
	return !b->alive || !n->z.was_locked ||
	       (!was->z.closed && (!(b->local & 1 << e) || b->importing & 1 << e ||
				   n->to_bgpd.count || n->to_zebra.count || !b->said_word[e]));
}

static void check_opens(const struct net *was, const struct net *net, unsigned int opener,
			unsigned int other, unsigned int e)
{
	const struct node *n = &net->n[opener], *o = &net->n[other];

	/* it was open before, and the other one opened or came to share the VLAN */
	if (open_now(&was->n[opener], e))
		return;
	if (closes_soon(n, e) || never_closed(&was->n[opener], n, e) || closes_soon(o, e))
		return;
	if (all_active(n))
		bad("a port that was locked opens beside an open one");
	if (!all_active(o) && o->b.alive && !o->z.write_due && !o->to_zebra.count &&
	    !o->z.commits.count && !o->b.commits.count && !o->b.marked)
		bad("a port opens beside an open one that nothing closes");
}

static bool shares(const struct net *net, unsigned int j, unsigned int e)
{
	const struct node *n = &net->n[j];

	return n->b.alive && n->z.up && n->z.entry != EVPN_ES_ENTRY_DISABLED && n->z.ready & 1 << e;
}

/* Nothing is under way: node i has to be what its settings and the others make of it. */
static void check_node(const struct net *net, unsigned int i)
{
	const struct node *n = &net->n[i];
	const bool enabled = n->z.entry != EVPN_ES_ENTRY_DISABLED;
	unsigned int differ = 0, open = 0;
	bool locked;

	for (unsigned int e = 0; e < EVIS; e++) {
		unsigned int forwarder = NODES;

		if (!(n->z.ready & 1 << e))
			continue;
		for (unsigned int j = 0; j < net->nodes; j++) {
			if (!shares(net, j, e))
				continue;
			if (net->n[j].z.entry != n->z.entry && enabled)
				differ |= 1 << e;
			if (forwarder == NODES || e)
				forwarder = j;
		}
		if (n->z.entry == EVPN_ES_ENTRY_SINGLE_ACTIVE && forwarder == i &&
		    !(differ & 1 << e))
			open |= 1 << e;
	}
	locked = !all_active(n) || differ;
	if (n->z.lock.locked != locked)
		bad(locked ? "a port runs that has to be closed" : "a port is locked for ever");
	if (!locked)
		open = ALL_EVIS;
	if (n->z.open != open)
		bad(n->z.open & ~open ? "a VLAN is open for ever" : "a VLAN is dark for ever");
	if (n->b.lock.locked != locked)
		bad("bgpd has the port as another one than zebra");
	if (n->b.hosts_local == locked)
		bad("the hosts are not where the port says");
	if (n->z.member != (enabled && n->z.up))
		bad("zebra has it wrong whether this node is a member");
	for (unsigned int j = 0; j < net->nodes; j++)
		for (unsigned int r = 0; !enabled && r < ROUTE_END_OF_RIB; r++)
			if (j != i && net->n[j].b.alive && net->n[j].b.rib[i][r].there)
				bad("a route of a disabled segment stays");
}

/*
 * bgpd has read all that zebra has told, a number it drew while a word of bgpd was
 * on its way too: the hosts behind a closed port are not here.
 */
static void check_hosts(const struct node *n)
{
	if (n->b.alive && n->b.es && !n->to_bgpd.count && !n->b.marked && !n->z.commits.count &&
	    !n->b.commits.count && n->b.hosts_local && z_closed(&n->z))
		bad("the hosts are here at a port that is closed");
}

static void check(const struct net *was, struct net *net)
{
	struct steps steps;
	struct pair pair, before;
	bool all_alive = true;

	for (unsigned int i = 0; i < net->nodes; i++) {
		net->n[i].z.was_locked |= net->n[i].z.lock.locked;
		all_alive &= net->n[i].b.alive;
		check_hosts(&net->n[i]);
	}
	if (two_open(net, &pair) && !two_open(was, &before)) {
		check_opens(was, net, pair.a, pair.b, pair.evi);
		check_opens(was, net, pair.b, pair.a, pair.evi);
	}
	steps_get(net, &steps);
	if (steps.count || net->apart)
		return;
	if (two_open(net, &pair) && (!all_active(&net->n[pair.a]) || net->n[pair.a].b.alive) &&
	    (!all_active(&net->n[pair.b]) || net->n[pair.b].b.alive))
		bad("two ports are open for ever");
	for (unsigned int i = 0; i < net->nodes; i++)
		/* the others keep the routes of one that restarts gracefully */
		if (net->n[i].b.alive && (all_alive || !net->graceful))
			check_node(net, i);
		else if (!net->n[i].b.alive && net->n[i].z.entry == EVPN_ES_ENTRY_SINGLE_ACTIVE &&
			 net->n[i].z.open)
			bad("a single-active port is open without bgpd");
}

/* ------------------------------------------------------------------ */
/* the orders                                                         */
/* ------------------------------------------------------------------ */

static uint64_t random_state;

static unsigned int random_below(unsigned int n)
{
	random_state ^= random_state << 13;
	random_state ^= random_state >> 7;
	random_state ^= random_state << 17;
	return (random_state >> 20) % n;
}

static void random_from(uint64_t seed)
{
	random_state = seed * 0x9e3779b97f4a7c15ull + 0x1234567;
}

static void net_start(struct net *net, unsigned int nodes, bool graceful,
		      const enum evpn_es_entry entries[NODES])
{
	*net = (struct net){ .nodes = nodes, .graceful = graceful };
	for (unsigned int i = 0; i < nodes; i++) {
		struct zebra *z = &net->n[i].z;

		z->entry = net->n[i].b.entry = entries[i];
		z->up = true;
		z->ready = ALL_EVIS;
		/* nothing is left there, and what is closed was closed by the attach */
		z_attach(z);
		z->closed = z->was_locked = z->lock.locked;
		net->n[i].b.alive = true;
	}
	for (unsigned int i = 0; i < nodes; i++)
		bgpd_starts(net, i);
}

/* One step, by chance. False: none is left. */
static bool net_step(struct net *net)
{
	struct steps steps;
	unsigned int pick;
	struct net was;

	steps_get(net, &steps);
	if (!steps.count)
		return false;
	was = *net;
	pick = random_below(steps.count);
	for (unsigned int s = 0; net->slow && s < steps.count; s++)
		if (steps.steps[pick].kind == STEP_LEAVES && steps.steps[pick].node == net->slow)
			pick = (pick + 1) % steps.count;
	step_do(net, &steps.steps[pick]);
	check(&was, net);
	steps_done++;
	return true;
}

static bool net_event(struct net *net, unsigned int i, enum event event)
{
	const struct net was = *net;

	for (unsigned int j = 0; j < net->nodes; j++)
		if (net->n[j].to_bgpd.count > QUEUE - 8 || net->n[j].to_zebra.count > QUEUE - 8)
			return false;
	if (!event_do(net, i, event))
		return false;
	check(&was, net);
	return true;
}

static void net_settle(struct net *net)
{
	for (unsigned int n = 0; !found && net_step(net); n++)
		if (n > 5000)
			bad("the nodes never come to an end");
}

static void second_events(const struct net *net, uint64_t seed)
{
	for (unsigned int event = 0; event < net->nodes * EVENTS && !found; event++) {
		struct net then = *net;

		random_from(seed * 97 + event);
		if (net_event(&then, event / EVENTS, event % EVENTS))
			net_settle(&then);
	}
}

/* Each event, and each second one behind each step that follows, from nodes that settled. */
static void every_two_events(bool graceful)
{
	uint64_t seed = 1;

	for (unsigned int from = 0; from < 9 && !found; from++) {
		const enum evpn_es_entry entries[NODES] = { from / 3, from % 3 };
		struct net settled;

		random_from(seed++);
		net_start(&settled, 2, graceful, entries);
		net_settle(&settled);
		for (unsigned int event = 0; event < 2 * EVENTS && !found; event++) {
			struct net net = settled;
			uint64_t resume;

			random_from(seed++);
			if (!net_event(&net, event / EVENTS, event % EVENTS))
				continue;
			do {
				resume = random_state;
				second_events(&net, seed++);
				random_state = resume;
			} while (!found && net_step(&net));
		}
	}
}

/*
 * bgpd of one node is away until the other one has settled without it, and starts. Its
 * session comes up late, and its own routes leave behind all others.
 */
static void every_start(bool graceful, unsigned int runs)
{
	for (unsigned int run = 0; run < runs && !found; run++) {
		const enum evpn_es_entry entries[NODES] = { run % 9 / 3, run % 3 };
		struct net net;

		random_from(run + 7919);
		net_start(&net, 2, graceful, entries);
		net_settle(&net);
		net_event(&net, 1, graceful ? EV_BGPD_ENDS_GRACEFULLY : EV_BGPD_ENDS);
		net_settle(&net);
		net.apart = true;
		net_event(&net, 1, EV_BGPD_STARTS);
		net_settle(&net);
		net.apart = false;
		net.slow = 1;
		net_settle(&net);
	}
}

static void long_orders(unsigned int nodes, bool graceful, unsigned int runs)
{
	for (unsigned int run = 0; run < runs && !found; run++) {
		enum evpn_es_entry entries[NODES];
		struct net net;

		random_from(run + 1000003ull * (nodes * 2 + graceful));
		for (unsigned int i = 0; i < NODES; i++)
			entries[i] = random_below(3);
		net_start(&net, nodes, graceful, entries);
		for (unsigned int n = 0; n < 120 && !found; n++)
			if (random_below(10) ||
			    !net_event(&net, random_below(nodes), random_below(EVENTS)))
				net_step(&net);
		net_settle(&net);
	}
}

/* ------------------------------------------------------------------ */
/* the step alone                                                     */
/* ------------------------------------------------------------------ */

static bool all_ok = true;

static void result(const char *what, bool ok)
{
	printf("%s: %s\n", what, ok ? "OK" : "failed");
	fflush(stdout);
	if (!ok)
		all_ok = false;
}

static void test_say(void)
{
	bool ok = true;

	for (enum evpn_es_entry entry = 0; entry <= EVPN_ES_ENTRY_DISABLED; entry++)
		for (unsigned int bits = 0; bits < 8; bits++)
			for (unsigned int counts = 0; counts < 9; counts++) {
				const struct evpn_port_facts facts = {
					.entry = entry,
					.waits = bits & 1,
					.first_routes = bits & 2,
					.replayed = bits & 4,
					.undecided = counts / 3,
					.differ = counts % 3,
				};
				const enum evpn_port_word word = evpn_port_say(&facts);

				ok &= (word == EVPN_PORT_SHUT) == (entry || facts.differ);
				ok &= (word == EVPN_PORT_FREE) ==
				      (!entry && !facts.differ && bits == 6 && !facts.undecided);
			}
	result("say: what closes comes first, free is said when all is heard", ok);

	ok = evpn_es_entry(false, false) == EVPN_ES_ENTRY_ALL_ACTIVE;
	ok &= evpn_es_entry(true, false) == EVPN_ES_ENTRY_SINGLE_ACTIVE;
	ok &= evpn_es_entry(false, true) == EVPN_ES_ENTRY_DISABLED;
	ok &= evpn_es_entry(true, true) == EVPN_ES_ENTRY_DISABLED;
	for (enum evpn_es_entry entry = 0; entry <= EVPN_ES_ENTRY_DISABLED; entry++)
		for (enum evpn_df_word word = 0; word <= EVPN_DF_WORD_OPEN; word++)
			for (unsigned int locked = 0; locked < 2; locked++) {
				const struct evpn_port_lock lock = { .locked = locked };

				ok &= evpn_port_forwards(&lock, entry, word) ==
				      ((!entry && !locked &&
					(word == EVPN_DF_WORD_FORWARDER ||
					 word == EVPN_DF_WORD_ALONE)) ||
				       (entry == EVPN_ES_ENTRY_SINGLE_ACTIVE &&
					word == EVPN_DF_WORD_OPEN));
			}
	result("word: it counts for the mode it names, and at a locked port nowhere", ok);

	ok = true;
	for (enum evpn_es_entry entry = 0; entry <= EVPN_ES_ENTRY_DISABLED; entry++)
		for (unsigned int bits = 0; bits < 16; bits++) {
			const struct evpn_port_evi_facts facts = {
				.entry = entry,
				.elected = bits & 1,
				.differs = bits & 2,
				.first_routes = bits & 4,
				.open = bits & 8,
			};
			enum evpn_df_word want = EVPN_DF_WORD_NOT;

			if (!entry && facts.elected && !facts.differs)
				want = EVPN_DF_WORD_FORWARDER;
			/* a peer that is new closes nothing, and is waited for before more opens */
			if (entry == EVPN_ES_ENTRY_SINGLE_ACTIVE && (bits & 3) == 1 && bits & 12)
				want = EVPN_DF_WORD_OPEN;
			ok &= evpn_port_evi_word(&facts) == want;
		}
	result("word: who is elected opens by the mode, where all say the same", ok);
}

/* An event at the port: another entry, a word of three with a number, or the rows found. */
#define PORT_EVENTS (3 + 6 + 1)

struct port {
	enum evpn_es_entry entry;
	struct evpn_port_lock lock;
};

static bool port_event(struct port *port, unsigned int event)
{
	const struct port was = *port;
	const bool newest = event < 6;
	bool moved, opens, right;

	if (event < 3) {
		port->entry = event;
		moved = evpn_port_entry(&port->lock, port->entry);
	} else if (event < 9) {
		moved = evpn_port_hear(&port->lock, port->entry, (event - 3) % 3, newest);
	} else {
		moved = evpn_port_found_closed(&port->lock);
	}
	opens = evpn_port_closed(&was.lock, was.entry) &&
		!evpn_port_closed(&port->lock, port->entry);
	/* a port that no word and no entry locked opens with its entry, and has none now */
	right = !opens || (event == 3 + EVPN_PORT_FREE);
	right &= moved == (was.lock.locked != port->lock.locked);
	right &= port->entry == EVPN_ES_ENTRY_ALL_ACTIVE || port->lock.locked;
	right &= event != 3 + EVPN_PORT_SHUT || port->lock.locked;
	right &= event != 6 + EVPN_PORT_SHUT || port->lock.locked;
	right &= event != 9 || port->lock.locked || port->lock.freed;
	right &= port->lock.freed == (was.lock.freed || (event == 3 + EVPN_PORT_FREE &&
							 port->entry == EVPN_ES_ENTRY_ALL_ACTIVE));
	return right;
}

static void test_step(void)
{
	bool ok = true;

	for (enum evpn_es_entry entry = 0; entry <= EVPN_ES_ENTRY_DISABLED; entry++)
		for (unsigned int one = 0; one < PORT_EVENTS; one++)
			for (unsigned int two = 0; two < PORT_EVENTS; two++)
				for (unsigned int three = 0; three < PORT_EVENTS; three++) {
					struct port port = { .entry = entry };

					evpn_port_attach(&port.lock, entry);
					ok &= evpn_port_closed(&port.lock, entry) == !!entry;
					ok &= port_event(&port, one);
					ok &= port_event(&port, two);
					ok &= port_event(&port, three);
				}
	result("step: every three events, a closed port opens by the newest answer alone", ok);
}

static void orders(unsigned int runs)
{
	for (unsigned int graceful = 0; graceful < 2; graceful++) {
		every_two_events(graceful);
		every_start(graceful, runs);
		long_orders(2, graceful, runs);
		long_orders(3, graceful, runs / 2);
	}
}

int main(int argc, char **argv)
{
	char line[128];

	test_say();
	test_step();

	orders(4000);
	printf("%lu steps%s%s\n", steps_done, found ? ", " : "", found ?: "");
	result("nodes: every two events, the second behind each step of the first, and long orders",
	       !found && steps_done > 1000000);

	for (fault = NO_FAULT + 1; fault < FAULTS; fault++) {
		found = NULL;
		orders(4000);
		printf("seen as: %s\n", found ?: "nothing");
		snprintfrr(line, sizeof(line), "planted: %s", fault_text[fault]);
		result(line, found);
	}
	return all_ok ? 0 : 1;
}
