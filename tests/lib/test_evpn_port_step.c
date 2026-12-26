// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The step of a segment's port (lib/evpn_port_step.h), first alone, every state by
 * every event and every two events. Then between two or three nodes of a segment with
 * two EVIs: each has a small zebra, a small bgpd, the queues between the two, the
 * rows of its port as a write of their own and its routes on the way to the others.
 * Everything that has an event of its own in the daemons is a step here. The nodes
 * are each other's EVPN neighbors, and each can have one more without the segment.
 *
 * What a word or a look stands on can end or change before it is used: the segment
 * goes from bgpd and returns, a session ends with words in zebra's queue, zebra
 * starts anew, the last neighbor that gave its routes goes. A word may not count
 * behind the end of what it was about, and a look that nobody asked for may have
 * nothing new to say.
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
 * does one whose bgpd is away. With graceful restart the others keep the routes of a
 * bgpd that is away, or forget them at any time.
 *
 * Last each single failure by itself, from nodes that serve one EVI each: which of them
 * leave two ports open, and what would close one of them.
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
	EARLIER_LIFE_COUNTS,
	RETURN_WITHOUT_NUMBER,
	LAST_SESSION_WAKES_NOBODY,
	HEARD_OUTLIVES_SESSIONS,
	NEW_NEIGHBOR_IS_IN,
	SAID_OUTLIVES_SEGMENT,
	OPEN_OUTLIVES_SESSION,
	LATE_OPEN_COUNTS,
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
	[EARLIER_LIFE_COUNTS] = "a word for the port counts from before the segment was away",
	[RETURN_WITHOUT_NUMBER] = "a segment that returns to bgpd draws no number",
	[LAST_SESSION_WAKES_NOBODY] =
		"the end of the last session that gave its routes wakes nobody",
	[HEARD_OUTLIVES_SESSIONS] = "the first routes count without a session that gave them",
	[NEW_NEIGHBOR_IS_IN] = "a neighbor that is new is not waited for",
	[SAID_OUTLIVES_SEGMENT] = "what bgpd said of the port outlives the segment",
	[OPEN_OUTLIVES_SESSION] = "what bgpd opened stays over its graceful restart",
	[LATE_OPEN_COUNTS] = "a word of a session that ended opens",
};

static enum fault fault;

#define NODES	 3
#define EVIS	 2
#define ALL_EVIS ((1 << EVIS) - 1)
#define QUEUE	 28
#define COMMITS	 2

enum msg_kind {
	/* zebra to bgpd */
	ES_ADD,
	ES_DEL,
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
	/* its session ended before it was read */
	bool over;
	/* for the checks: what zebra had told when it was made, and EVIs not compared */
	unsigned int told, life;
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
	/* the segment is at the port, and there is an EVPN instance: bgpd is told of it */
	bool attached, overlay;
	/* the number that was drawn when bgpd was told of it anew */
	uint64_t announced;
	/* a replay waits for the words of the session of bgpd that ended */
	bool replay_due;
	/* the EVIs that would be ready, z_ready(): those that are */
	unsigned int ready;
	uint64_t count, es_number, evi_number[EVIS];
	struct evpn_port_lock lock;
	enum evpn_df_word word[EVIS];
	bool member;
	/* the rows: the VLANs that are open, and whether they are those of a closed port */
	unsigned int open;
	bool closed, write_due, look_due;
	unsigned int write_waited_by;
	/* for the checks: life counts each time that bgpd is told of the segment anew */
	unsigned int told, life;
	bool was_locked;
};

/* A neighbor without the segment, beside the other nodes. */
enum silent {
	SILENT_NONE,
	SILENT_NEW,
	SILENT_GAVE,
};

struct bgpd {
	bool alive;
	/* it ended its session to zebra, those to the neighbors are about to end */
	bool stops;
	/* it runs no more and has not ended: zebra has its session, the neighbors gave it up */
	bool stands;
	enum evpn_es_entry entry;
	struct commits commits;
	bool es, up, replayed;
	unsigned int local, importing, import_waited_by;
	uint64_t newest, es_number, evi_number[EVIS];
	unsigned int told, life;
	enum evpn_first_routes first_routes;
	enum silent silent;
	/* the nodes that were configured, or lost, since the first routes were in */
	unsigned int awaited;
	bool silent_awaited;
	/* the waits: of the segment, of its port and of each EVI behind the first routes */
	bool waits, port_waits, had_wait;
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
	/* the session ended between two that go on, and is not back with all routes */
	bool cut[NODES][NODES];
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

static bool z_told(const struct zebra *z)
{
	return z->attached && z->overlay;
}

static unsigned int z_ready(const struct zebra *z)
{
	return z_told(z) ? z->ready : 0;
}

static bool z_closed(const struct zebra *z)
{
	return evpn_port_closed(&z->lock, z->entry);
}

/* The VLANs whose frames pass the port, all-active: known unicast. */
static unsigned int z_opens(const struct zebra *z)
{
	unsigned int open = 0;

	if (!z->attached || !z_closed(z))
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
	if (!z->attached || (!z->write_due && z->open == z_opens(z) && z->closed == z_closed(z)))
		return;
	z->write_due = true;
	z->write_waited_by |= waited_by;
}

static void z_say(struct node *n, struct msg msg, unsigned int waited_by)
{
	if (!n->b.alive)
		return;
	msg.told = n->z.told;
	msg.life = n->z.life;
	msg.waited_by = waited_by;
	queue_push(&n->to_bgpd, msg);
}

static void z_say_es(struct node *n, unsigned int waited_by)
{
	const struct zebra *z = &n->z;

	if (!z_told(z))
		return;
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
	const bool add = z_ready(z) & 1 << e;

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
	if (z_ready(z) & 1 << e || fault != NOT_READY_WITHOUT_NUMBER)
		z->evi_number[e] = ++z->count;
	z_say_evi(n, e, 0);
	z_look(z, 0);
}

/* The EVIs that are ready come with the segment. */
static void z_evis_come(struct node *n)
{
	for (unsigned int e = 0; e < EVIS; e++)
		if (z_ready(&n->z) & 1 << e)
			z_evi_changes(n, e);
}

/* bgpd is told of the segment that it does not have. */
static void z_segment_told(struct node *n)
{
	struct zebra *z = &n->z;

	z->told++;
	z->life++;
	z->announced = fault == RETURN_WITHOUT_NUMBER ? z->count : ++z->count;
	z_say_es(n, 0);
	z_evis_come(n);
	z_look(z, 0);
}

/* bgpd loses the segment. The caller has taken away what it stood on. */
static void z_segment_gone(struct node *n, unsigned int ready)
{
	struct zebra *z = &n->z;

	for (unsigned int e = 0; e < EVIS; e++)
		if (ready & 1 << e)
			z_evi_changes(n, e);
	z->told++;
	z->life++;
	z_say(n, (struct msg){ .kind = ES_DEL }, 0);
	if (fault != SAID_OUTLIVES_SEGMENT)
		z->member = false;
	z_look(z, 0);
}

static void z_replay(struct node *n)
{
	n->z.replay_due = false;
	z_say_es(n, 0);
	for (unsigned int e = 0; e < EVIS; e++)
		if (z_ready(&n->z) & 1 << e)
			z_say_evi(n, e, 0);
	z_say(n, (struct msg){ .kind = REPLAY_DONE }, 0);
}

static void z_attach(struct zebra *z)
{
	evpn_port_attach(&z->lock, z->entry);
	z->attached = true;
	z->es_number = ++z->count;
	z->announced = ++z->count;
	z->life++;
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

	if (!evpn_port_word_counts(z_told(z) ? z->announced : 0, msg->newest) &&
	    (!z_told(z) || fault != EARLIER_LIFE_COUNTS))
		return;
	if (msg->life != z->life && (z->member != msg->member || msg->port != EVPN_PORT_WAIT))
		bad("a word for the port counts from before the segment was away");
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

	if (!(z_ready(z) & 1 << e) || msg->number != evpn_df_life(z->es_number, z->evi_number[e]))
		return;
	z->word[e] = msg->over && msg->word == EVPN_DF_WORD_OPEN && fault != LATE_OPEN_COUNTS
			     ? EVPN_DF_WORD_NONE
			     : msg->word;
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
	/* all that are left are of the session that ended */
	if (n->z.replay_due && !n->to_zebra.count)
		z_replay(n);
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
	for (unsigned int e = 0; e < EVIS; e++)
		if (z->closed && z->open & 1 << e && z->word[e] != EVPN_DF_WORD_OPEN)
			bad("a VLAN of a closed port is open by another word");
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
	if (!b->alive)
		return;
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
	if (b->replayed)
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
		.open = b->said_word[e] && b->word[e] == EVPN_DF_WORD_OPEN,
		/* how long a neighbor holds a node goes by time, which nothing in here has */
		.held = true,
	};
	unsigned int forwarder = NODES;

	/* what closes waits for nothing */
	if (b->entry == EVPN_ES_ENTRY_DISABLED || facts.differs ||
	    (single && !evpn_port_evi_heard(&facts)))
		return evpn_port_evi_word(&facts);
	if (b->importing & 1 << e && fault != IMPORT_IS_DECIDED)
		return EVPN_DF_WORD_NONE;
	if (b->waits || (single && b->evis_wait & 1 << e))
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
					       .life = b->life,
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
		/* what is behind it, as a reflector is, can have nodes that are open */
		if (words[e] == EVPN_DF_WORD_OPEN && b->word[e] != EVPN_DF_WORD_OPEN &&
		    b->silent == SILENT_NEW && b->silent_awaited)
			bad("a VLAN opens before a neighbor that is new gave its routes");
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
		.waits = b->waits || b->port_waits,
		.first_routes = fault == FREE_BEFORE_ROUTES ? EVPN_FIRST_ROUTES_IN
							    : b->first_routes,
		.undecided = fault == IMPORT_IS_DECIDED ? 0 : b->importing,
		.differ = b->differ,
	};

	if (fault == SHUT_FOR_TWO_MODES_ALONE)
		facts.entry = EVPN_ES_ENTRY_ALL_ACTIVE;
	return evpn_port_say(&facts);
}

static void b_hosts_look(struct bgpd *b)
{
	b->hosts_local = b->es && (fault == LOCAL_BY_ENTRY ? b->entry == EVPN_ES_ENTRY_ALL_ACTIVE
							   : !evpn_port_closed(&b->lock, b->entry));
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
	if (msg.kind != REPLAY_DONE) {
		b->told = msg.told;
		b->life = msg.life;
	}
	switch (msg.kind) {
	case ES_ADD:
		b->es = true;
		b->up = msg.up;
		b->es_number = msg.number;
		b->lock.locked = msg.locked;
		b_hosts_look(b);
		break;
	case ES_DEL:
		b->es = b->up = b->had_wait = b->waits = b->port_waits = false;
		b->said_port = b->said_member = false;
		b->newest = 0;
		b->lock = (struct evpn_port_lock){};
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

/*
 * What is known of the first routes of node i's neighbors (bgp_evpn_first_routes_look()):
 * the time in which one that is down is waited for is over at once. A neighbor that had
 * given its own and is lost is not waited for, one that came since they were in is.
 */
static enum evpn_first_routes b_first_routes_look(const struct net *net, unsigned int i)
{
	const struct bgpd *b = &net->n[i].b;
	bool gave = b->silent == SILENT_GAVE;
	bool awaited = b->silent == SILENT_NEW && b->silent_awaited;

	for (unsigned int j = 0; j < net->nodes; j++) {
		if (j == i)
			continue;
		if (net->session[i][j] && b->rib[j][ROUTE_END_OF_RIB].there && !b->stale[j])
			gave = true;
		else if (net->n[j].b.alive && b->awaited & 1 << j)
			awaited = true;
	}
	if (fault == NEW_NEIGHBOR_IS_IN && b->first_routes != EVPN_FIRST_ROUTES_NONE)
		awaited = false;
	if (!gave)
		return fault == HEARD_OUTLIVES_SESSIONS ? b->first_routes : EVPN_FIRST_ROUTES_NONE;
	if (!awaited)
		return EVPN_FIRST_ROUTES_IN;
	return b->first_routes == EVPN_FIRST_ROUTES_NONE ? EVPN_FIRST_ROUTES_NONE
							 : EVPN_FIRST_ROUTES_HEARD;
}

/* A session or a neighbor came or went, or End-of-RIB came: who reads it looks again. */
static void b_first_routes(struct net *net, unsigned int i)
{
	struct bgpd *b = &net->n[i].b;
	const enum evpn_first_routes was = b->first_routes;

	if (!b->alive)
		return;
	b->first_routes = b_first_routes_look(net, i);
	if (b->first_routes == was)
		return;
	if (fault != LAST_SESSION_WAKES_NOBODY || was == EVPN_FIRST_ROUTES_IN ||
	    b->first_routes == EVPN_FIRST_ROUTES_IN)
		b_mark(b, 0);
	if (b->first_routes == EVPN_FIRST_ROUTES_NONE) {
		b->awaited = ~0u;
		b->silent_awaited = true;
	}
	if (b->first_routes != EVPN_FIRST_ROUTES_IN)
		return;
	b->awaited = 0;
	b->silent_awaited = false;
	if (fault == ROUTES_START_NO_WAIT)
		return;
	b->port_waits = true;
	/* one that is open has waited for them before */
	for (unsigned int e = 0; e < EVIS; e++)
		if (!b->said_word[e] || b->word[e] != EVPN_DF_WORD_OPEN)
			b->evis_wait |= 1 << e;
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
		if (net->n[i].b.rib[j][ROUTE_END_OF_RIB].there && !net->n[i].b.stale[j])
			net->cut[i][j] = net->cut[j][i] = false;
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
	b_first_routes(net, i);
	b_first_routes(net, j);
}

static void sessions_end(struct net *net, unsigned int i)
{
	for (unsigned int j = 0; j < net->nodes; j++) {
		net->session[i][j] = net->session[j][i] = false;
		memset(net->ways[i][j], 0, sizeof(net->ways[i][j]));
		memset(net->ways[j][i], 0, sizeof(net->ways[j][i]));
	}
}

/* Node j loses the session to node i: with graceful restart the routes stay for now. */
static void session_lost(struct net *net, unsigned int i, unsigned int j, bool graceful)
{
	struct bgpd *b = &net->n[j].b;

	if (!b->alive)
		return;
	b->stale[i] = graceful;
	for (unsigned int r = 0; r < ROUTES; r++) {
		b->stale_route[i][r] = graceful && b->rib[i][r].there;
		if (graceful || !b->rib[i][r].there)
			continue;
		b->rib[i][r] = (struct say){};
		/* a route that goes asks, the end of the session alone does not */
		if (r != ROUTE_END_OF_RIB)
			b_mark(b, 0);
	}
	b_first_routes(net, j);
}

static void bgpd_starts(struct net *net, unsigned int i)
{
	struct node *n = &net->n[i];
	struct commits *commits = &n->b.commits;
	const enum evpn_es_entry entry = commits->count ? commits->entries[commits->count - 1]
							: n->b.entry;

	n->b = (struct bgpd){
		.alive = true,
		.entry = entry,
		.silent = n->b.silent ? SILENT_NEW : SILENT_NONE,
		.awaited = ~0u,
		.silent_awaited = true,
	};
	n->to_bgpd.count = 0;
	sessions_end(net, i);
	/* behind the words of the session before */
	n->z.replay_due = n->to_zebra.count;
	if (!n->z.replay_due)
		z_replay(n);
}

/*
 * The session to zebra ends, and what it said with it. With graceful restart zebra keeps
 * all of it but what opens a VLAN, and reads in its turn what it did not read yet.
 */
static void bgpd_leaves_zebra(struct node *n, bool graceful)
{
	n->z.replay_due = false;
	n->b = (struct bgpd){
		.entry = n->b.entry,
		.commits = n->b.commits,
		.silent = n->b.silent,
	};
	n->b.commits.waited_by = 0;
	n->to_bgpd.count = 0;
	if (!graceful) {
		n->to_zebra.count = 0;
		memset(n->z.word, 0, sizeof(n->z.word));
		n->z.member = false;
	}
	for (unsigned int m = 0; m < n->to_zebra.count; m++)
		n->to_zebra.msgs[m].over = true;
	for (unsigned int e = 0; e < EVIS; e++)
		if (n->z.word[e] == EVPN_DF_WORD_OPEN && fault != OPEN_OUTLIVES_SESSION)
			n->z.word[e] = EVPN_DF_WORD_NONE;
	z_look(&n->z, 0);
}

static void bgpd_leaves_neighbors(struct net *net, unsigned int i, bool graceful)
{
	net->n[i].b.stops = false;
	sessions_end(net, i);
	for (unsigned int j = 0; j < net->nodes; j++) {
		net->cut[i][j] = net->cut[j][i] = false;
		if (j != i)
			session_lost(net, i, j, graceful);
	}
}

static void bgpd_ends(struct net *net, unsigned int i, bool graceful)
{
	bgpd_leaves_zebra(&net->n[i], graceful);
	bgpd_leaves_neighbors(net, i, graceful);
}

/* The others keep the routes of a node that is away no longer. */
static bool neighbors_forget(struct net *net, unsigned int i)
{
	bool any = false;

	for (unsigned int j = 0; j < net->nodes; j++) {
		if (j == i || !net->n[j].b.alive || !net->n[j].b.stale[i] || net->session[i][j])
			continue;
		any = true;
		session_lost(net, i, j, false);
	}
	return any;
}

/* The sessions between nodes that go on. */
static bool sessions_lost(struct net *net, unsigned int i)
{
	bool any = false;

	for (unsigned int j = 0; j < net->nodes; j++) {
		if (!net->session[i][j] || !net->n[i].b.alive || !net->n[j].b.alive)
			continue;
		any = true;
		net->session[i][j] = net->session[j][i] = false;
		net->cut[i][j] = net->cut[j][i] = true;
		memset(net->ways[i][j], 0, sizeof(net->ways[i][j]));
		memset(net->ways[j][i], 0, sizeof(net->ways[j][i]));
		session_lost(net, i, j, net->graceful);
		session_lost(net, j, i, net->graceful);
	}
	return any;
}

static void zebra_starts(struct node *n)
{
	struct zebra *z = &n->z;
	struct bgpd *b = &n->b;
	const struct commits *commits = &z->commits;

	n->z = (struct zebra){
		.entry = commits->count ? commits->entries[commits->count - 1] : z->entry,
		.up = z->up,
		.overlay = z->overlay,
		.attached = z->attached,
		.ready = z->ready,
		.open = z->open,
		.closed = z->closed,
		.told = z->told + 1,
		.life = z->life + 1,
		.was_locked = z->closed,
	};
	n->to_bgpd.count = n->to_zebra.count = 0;
	if (z->attached)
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

/* All daemons end, and what stands at the port stays. */
static void frr_stops(struct net *net, unsigned int i)
{
	struct zebra *z = &net->n[i].z;

	bgpd_ends(net, i, net->graceful);
	net->n[i].to_zebra.count = 0;
	z->write_due = z->look_due = false;
	z->write_waited_by = 0;
}

static void frr_starts(struct net *net, unsigned int i)
{
	zebra_starts(&net->n[i]);
	bgpd_starts(net, i);
}

/* The segment is taken off the port, which has no rows from there on. */
static void segment_goes(struct node *n)
{
	struct zebra *z = &n->z;
	const unsigned int ready = z_ready(z);
	const bool told = z_told(z);

	z->attached = z->look_due = z->write_due = z->closed = z->was_locked = false;
	z->write_waited_by = 0;
	z->open = ALL_EVIS;
	if (told)
		z_segment_gone(n, ready);
}

static void segment_comes(struct node *n)
{
	z_attach(&n->z);
	n->z.was_locked = n->z.lock.locked;
	if (n->z.overlay)
		z_segment_told(n);
}

/* The first EVPN instance comes, or the last one goes. */
static void overlay_moves(struct node *n)
{
	const unsigned int ready = z_ready(&n->z);

	n->z.overlay = !n->z.overlay;
	if (!n->z.attached)
		return;
	if (n->z.overlay)
		z_segment_told(n);
	else
		z_segment_gone(n, ready);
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
	/* a neighbor without the segment gives its End-of-RIB, or its time is over */
	STEP_SILENT,
	/* bgpd that stops ends its sessions to the neighbors */
	STEP_STOPPED,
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
	if (n->to_zebra.count)
		step_add(steps, STEP_ZEBRA_READS, i, 0, 0);
	if (n->z.write_due)
		step_add(steps, STEP_WRITE, i, 0, 0);
	if (n->b.stands)
		return;
	if (n->b.commits.count && n->b.alive)
		step_add(steps, STEP_BGPD_COMMIT, i, 0, 0);
	if (n->to_bgpd.count)
		step_add(steps, STEP_BGPD_READS, i, 0, 0);
	if (n->b.marked)
		step_add(steps, STEP_PASS, i, 0, 0);
	if (n->b.importing)
		step_add(steps, STEP_IMPORT, i, 0, 0);
	if (n->b.alive && n->b.silent == SILENT_NEW)
		step_add(steps, STEP_SILENT, i, 0, 0);
	if (n->b.stops)
		step_add(steps, STEP_STOPPED, i, 0, 0);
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

		if ((b->waits || b->port_waits || b->evis_wait) && wait_is_over(net, i))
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
	/* its session to zebra ends first */
	EV_BGPD_STOPS,
	/* the last EVPN instance goes, or one comes */
	EV_INSTANCE,
	EV_INSTANCE_RETURNS,
	/* the ESI is taken off the port, or is put there */
	EV_SEGMENT,
	EV_SEGMENT_RETURNS,
	/* an EVPN neighbor without the segment is configured, or goes */
	EV_NEIGHBOR,
	EV_SESSIONS_END,
	EV_NEIGHBORS_FORGET,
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
		if (n->b.alive || n->b.stops)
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
	case EV_BGPD_STOPS:
		if (!n->b.alive || !net->graceful)
			return false;
		bgpd_leaves_zebra(n, true);
		n->b.stops = true;
		return true;
	case EV_INSTANCE_RETURNS:
		if (!n->z.overlay)
			return false;
		overlay_moves(n);
		fallthrough;
	case EV_INSTANCE:
		overlay_moves(n);
		return true;
	case EV_SEGMENT:
	case EV_SEGMENT_RETURNS:
		if (!n->z.attached) {
			segment_comes(n);
			return event == EV_SEGMENT;
		}
		segment_goes(n);
		if (event == EV_SEGMENT_RETURNS)
			segment_comes(n);
		return true;
	case EV_NEIGHBOR:
		if (!n->b.alive)
			return false;
		n->b.silent = n->b.silent == SILENT_NONE ? SILENT_NEW : SILENT_NONE;
		n->b.silent_awaited = true;
		b_first_routes(net, i);
		return true;
	case EV_SESSIONS_END:
		return sessions_lost(net, i);
	case EV_NEIGHBORS_FORGET:
		return neighbors_forget(net, i);
	case EV_EVI ... EV_EVI_LAST:
		n->z.ready ^= 1 << (event - EV_EVI);
		/* bgpd hears of no EVI without the segment */
		if (z_told(&n->z))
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
	case STEP_SILENT:
		n->b.silent = SILENT_GAVE;
		b_first_routes(net, step->node);
		break;
	case STEP_STOPPED:
		bgpd_leaves_neighbors(net, step->node, true);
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
		n->b.waits = n->b.port_waits = false;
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
				    !(z_ready(&x->z) & z_ready(&y->z) & 1 << e) ||
				    (all_active(x) && all_active(y)))
					continue;
				*pair = (struct pair){ a, b, e };
				return true;
			}
	return false;
}

/* By what zebra has read, and by a commit that it has and reads next. */
static bool closes_soon(const struct node *n, unsigned int e)
{
	struct zebra z = n->z;

	for (unsigned int c = 0; c < n->z.commits.count; c++) {
		z.entry = n->z.commits.entries[c];
		evpn_port_entry(&z.lock, z.entry);
	}
	return !(z_opens(&z) & 1 << e);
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

	/* neither can know of the other one. With the session it waits for its routes */
	if (net->cut[opener][other] && !net->session[opener][other])
		return;
	/* what is kept for a bgpd that is away stays until it is back, at an all-active port */
	if (net->graceful && !o->b.alive && all_active(o))
		return;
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

	return n->b.alive && n->z.up && n->z.entry != EVPN_ES_ENTRY_DISABLED &&
	       z_ready(&n->z) & 1 << e;
}

/* Nothing is under way: node i has to be what its settings and the others make of it. */
static void check_node(const struct net *net, unsigned int i)
{
	const struct node *n = &net->n[i];
	const bool enabled = n->z.entry != EVPN_ES_ENTRY_DISABLED;
	bool locked, heard = n->b.silent == SILENT_GAVE;
	unsigned int differ = 0, open = 0;

	if (!z_told(&n->z)) {
		if (n->z.member)
			bad("a node is a member of a segment that bgpd does not have");
		if (n->z.attached && n->z.entry != EVPN_ES_ENTRY_ALL_ACTIVE && n->z.open)
			bad("a VLAN is open that bgpd does not know");
		if (n->b.es || n->b.hosts_local)
			bad("bgpd has a segment that is not there");
		return;
	}
	for (unsigned int j = 0; j < net->nodes; j++)
		heard |= net->session[i][j];
	for (unsigned int e = 0; e < EVIS; e++) {
		unsigned int forwarder = NODES;

		if (!(z_ready(&n->z) & 1 << e))
			continue;
		for (unsigned int j = 0; j < net->nodes; j++) {
			if (!shares(net, j, e))
				continue;
			if (net->n[j].z.entry != n->z.entry && enabled)
				differ |= 1 << e;
			if (forwarder == NODES || e)
				forwarder = j;
		}
		if (n->z.entry == EVPN_ES_ENTRY_SINGLE_ACTIVE && forwarder == i && heard &&
		    !(differ & 1 << e))
			open |= 1 << e;
	}
	/* a port that is locked stays so until somebody has told all */
	locked = !all_active(n) || differ || (!heard && n->z.lock.locked);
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

/* What a look of bgpd stands on wakes it when it moves: one that nobody asked for says nothing. */
static void check_asked(const struct net *was, const struct net *net, unsigned int i)
{
	struct net then;

	if (!net->n[i].b.es || net->n[i].b.marked ||
	    !memcmp(&was->n[i].b, &net->n[i].b, sizeof(net->n[i].b)))
		return;
	then = *net;
	b_pass(&then, i);
	if (then.n[i].to_zebra.count != net->n[i].to_zebra.count)
		bad("bgpd has something else to say, and nothing asks it");
}

/* bgpd is there, or the port has to be closed without it. */
static bool answers_for_itself(const struct net *net, unsigned int i)
{
	return net->n[i].b.alive || !all_active(&net->n[i]);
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
		check_asked(was, net, i);
	}
	if (two_open(net, &pair) && !two_open(was, &before)) {
		check_opens(was, net, pair.a, pair.b, pair.evi);
		check_opens(was, net, pair.b, pair.a, pair.evi);
	}
	steps_get(net, &steps);
	if (steps.count || net->apart)
		return;
	if (two_open(net, &pair) && answers_for_itself(net, pair.a) &&
	    answers_for_itself(net, pair.b))
		bad("two ports are open for ever");
	for (unsigned int i = 0; i < net->nodes; i++)
		/* the others keep the routes of one that restarts gracefully */
		if (net->n[i].b.alive && (all_alive || !net->graceful))
			check_node(net, i);
		else if (!net->n[i].b.alive && net->n[i].z.entry == EVPN_ES_ENTRY_SINGLE_ACTIVE &&
			 net->n[i].z.attached && net->n[i].z.open)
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
		z->up = z->overlay = true;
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

/* Each event, and each second one behind the steps that follow, from nodes that settled. */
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
				/* behind every second step: the seeds differ from start to start */
				resume = random_state;
				if (seed++ % 2)
					second_events(&net, seed);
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
		/* with it node 0 serves on while the other one is away */
		if (run / 9 % 2)
			net.n[0].b.silent = SILENT_NEW;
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
/* each single failure                                                */
/* ------------------------------------------------------------------ */

/* Node i does not know yet that node j, which goes on, gave it up. */
static void given_up(struct net *net, unsigned int i, unsigned int j)
{
	net->apart = true;
	sessions_end(net, i);
	session_lost(net, i, j, false);
}

static bool bgpd_away(struct net *net, unsigned int moment)
{
	if (!moment)
		bgpd_ends(net, 0, net->graceful);
	else
		bgpd_starts(net, 0);
	return !moment;
}

static bool bgpd_long_away(struct net *net, unsigned int moment)
{
	if (moment != 1)
		return bgpd_away(net, moment);
	neighbors_forget(net, 0);
	return true;
}

static bool bgpd_forgotten(struct net *net, unsigned int moment)
{
	const bool more = bgpd_away(net, moment);

	if (more)
		neighbors_forget(net, 0);
	return more;
}

static bool bgpd_stands(struct net *net, unsigned int moment)
{
	net->n[0].b.stands = !moment;
	if (!moment) {
		given_up(net, 0, 1);
		return true;
	}
	session_lost(net, 1, 0, false);
	net->apart = false;
	return false;
}

static bool frr_away(struct net *net, unsigned int moment)
{
	if (!moment)
		frr_stops(net, 0);
	else
		frr_starts(net, 0);
	return !moment;
}

static bool zebra_anew(struct net *net, unsigned int moment)
{
	zebra_starts(&net->n[0]);
	return false;
}

static bool sessions_time_out(struct net *net, unsigned int moment)
{
	if (!moment)
		given_up(net, 0, 1);
	else if (moment == 1)
		session_lost(net, 1, 0, false);
	else
		net->apart = false;
	return moment < 2;
}

static bool session_between(struct net *net, unsigned int moment)
{
	if (!moment) {
		net->apart = true;
		sessions_lost(net, 0);
		return true;
	}
	net->apart = false;
	return false;
}

/* The uplinks go, and with them the port. */
static bool uplinks_away(struct net *net, unsigned int moment)
{
	if (moment != 1)
		port_moves(&net->n[0]);
	return sessions_time_out(net, moment);
}

static bool segment_away(struct net *net, unsigned int moment)
{
	if (!moment)
		segment_goes(&net->n[0]);
	else
		segment_comes(&net->n[0]);
	return !moment;
}

/*
 * closed_by: two ports are open until it is over, and what is missing that would close
 * one of them. NULL: there are never two. Behind its end there are never two either.
 */
static const struct failure {
	const char *name;
	/* the node hears a neighbor that the other one hears too */
	bool third;
	bool graceful;
	/* does what happens at the moment. False: that was the end of the failure */
	bool (*happens)(struct net *net, unsigned int moment);
	const char *closed_by;
} failures[] = {
	{ "bgpd ends and starts", false, false, bgpd_away },
	{ "bgpd restarts gracefully", false, true, bgpd_away },
	{ "bgpd restarts gracefully, for longer than its neighbors wait", false, true,
	  bgpd_long_away },
	{ "bgpd restarts gracefully, beside a node that forgets it at once", false, true,
	  bgpd_forgotten },
	{ "zebra starts anew beside its bgpd", false, false, zebra_anew },
	{ "the uplinks fail, and the port goes down with them", false, false, uplinks_away },
	{ "the segment comes to one more node", false, false, segment_away },
	{ "bgpd stands", false, false, bgpd_stands, "the lease (lib/evpn_lease.h), not in here" },
	{ "all sessions are lost, and the other node sees it first", false, false,
	  sessions_time_out, "the lease (lib/evpn_lease.h), not in here" },
	{ "all daemons are stopped, or zebra is killed", false, false, frr_away,
	  "zebra before it ends, or the stop script (zebra/zebra_evpn_lease_fsm.h), not in here" },
	{ "the session between two nodes that both hear a third one", true, false, session_between,
	  "the same reflectors for both, nothing in here" },
};

/* What happens to one of two nodes that serve one EVI each. Whether two ports were open. */
static bool failure_leaves_two(const struct failure *failure, uint64_t seed, bool *at_the_end)
{
	static const enum evpn_es_entry entries[NODES] = { EVPN_ES_ENTRY_SINGLE_ACTIVE,
							   EVPN_ES_ENTRY_SINGLE_ACTIVE };
	unsigned int moment = 0;
	bool two = false, more;
	struct pair pair;
	struct net net;

	random_from(seed);
	net_start(&net, 2, failure->graceful, entries);
	/* the other node goes on without this one */
	net.n[1].b.silent = SILENT_NEW;
	if (failure->third)
		net.n[0].b.silent = SILENT_NEW;
	net_settle(&net);
	do {
		more = failure->happens(&net, moment++);
		net_settle(&net);
		/* what the checks say of two that are expected does not end the walk */
		while (found && failure->closed_by) {
			found = NULL;
			net_settle(&net);
		}
		if (more)
			two |= two_open(&net, &pair);
	} while (more);
	*at_the_end = two_open(&net, &pair);
	return two;
}

static void result(const char *what, bool ok);

static void test_failures(void)
{
	char line[256];

	for (size_t f = 0; f < array_size(failures); f++) {
		const char *closed_by = failures[f].closed_by;
		bool ok = true, at_the_end;

		for (uint64_t seed = 1; seed <= 200; seed++) {
			found = NULL;
			if (failure_leaves_two(&failures[f], seed, &at_the_end) != !!closed_by ||
			    at_the_end || (!closed_by && found)) {
				if (ok)
					printf("  seed %llu: %s%s\n", (unsigned long long)seed,
					       found ?: "nothing is told",
					       at_the_end ? ", two are open at the end" : "");
				ok = false;
			}
		}
		snprintfrr(line, sizeof(line), "failure: %s: %s%s", failures[f].name,
			   closed_by ? "two are open, what is missing is " : "never two open",
			   closed_by ?: "");
		result(line, ok);
	}
	found = NULL;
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
		for (unsigned int bits = 0; bits < 12; bits++)
			for (unsigned int counts = 0; counts < 9; counts++) {
				const struct evpn_port_facts facts = {
					.entry = entry,
					.waits = bits & 1,
					.replayed = bits & 2,
					.first_routes = bits / 4,
					.undecided = counts / 3,
					.differ = counts % 3,
				};
				const enum evpn_port_word word = evpn_port_say(&facts);

				ok &= (word == EVPN_PORT_SHUT) == (entry || facts.differ);
				ok &= (word == EVPN_PORT_FREE) ==
				      (!entry && !facts.differ && !facts.waits && facts.replayed &&
				       bits / 4 == EVPN_FIRST_ROUTES_IN && !facts.undecided);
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
		for (unsigned int bits = 0; bits < 48; bits++) {
			const struct evpn_port_evi_facts facts = {
				.entry = entry,
				.held = bits >= 24,
				.elected = bits & 1,
				.differs = bits & 2,
				.open = bits & 4,
				.first_routes = bits / 8 % 3,
			};
			enum evpn_df_word want = EVPN_DF_WORD_NOT;

			if (!entry && facts.elected && !facts.differs)
				want = EVPN_DF_WORD_FORWARDER;
			/* a peer that is new closes nothing, and is waited for before more opens */
			if (entry == EVPN_ES_ENTRY_SINGLE_ACTIVE && (bits & 3) == 1 && facts.held &&
			    bits / 8 % 3 >=
				    (facts.open ? EVPN_FIRST_ROUTES_HEARD : EVPN_FIRST_ROUTES_IN))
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

	ok = !evpn_port_word_counts(0, 0) && !evpn_port_word_counts(0, 7) &&
	     !evpn_port_word_counts(7, 0) && !evpn_port_word_counts(7, 6) &&
	     evpn_port_word_counts(7, 7) && evpn_port_word_counts(7, 8);
	result("step: a word counts from the number with which bgpd was told of the segment", ok);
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
	test_failures();

	for (fault = NO_FAULT + 1; fault < FAULTS; fault++) {
		found = NULL;
		orders(4000);
		printf("seen as: %s\n", found ?: "nothing");
		snprintfrr(line, sizeof(line), "planted: %s", fault_text[fault]);
		result(line, found);
	}
	return all_ok ? 0 : 1;
}
