// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The rows that the kernel tells of while zebra reads some
 *
 * The memory of what was told, and with it the walk through a table and the read
 * of one row in a small world: a kernel with the row of one host, its socket with
 * messages, zebra's dataplane pthread, and a zebra that hears both and gets the
 * host's moves to another node from bgpd. Three events of all kinds at each point
 * of a read, and two that show what goes wrong with other rules.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "zebra/netlink_told.h"
#include "zebra/netlink_walk.h"
#include "zebra/rib.h"

DEFINE_MGROUP(ZEBRA, "zebra");

static int failed;

static void check(const char *what, bool ok)
{
	printf("%s: %s\n", what, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* ---- the memory ---- */

static struct netlink_row_key key_of(int n)
{
	struct netlink_row_key key = { .family = AF_BRIDGE, .ifindex = 3, .vlan = 10 };

	key.mac.octet[5] = n;
	return key;
}

static void memory(void)
{
	struct netlink_row_key a = key_of(1), b = key_of(2);
	struct netlink_told told;
	uint64_t first, second;

	netlink_told_init(&told);
	netlink_told_hear(&told, &a);
	check("without a read nothing is kept", !netlink_told_count(&told));
	first = netlink_told_begin(&told);
	check("what was told before a read does not count", !netlink_told_since(&told, &a, first));
	netlink_told_hear(&told, &a);
	second = netlink_told_begin(&told);
	netlink_told_hear(&told, &b);
	check("a read has what was told since it began, a later one less",
	      netlink_told_since(&told, &a, first) && !netlink_told_since(&told, &a, second) &&
		      netlink_told_since(&told, &b, first) &&
		      netlink_told_since(&told, &b, second));
	netlink_told_hear(&told, &a);
	check("a row that is told again counts again",
	      netlink_told_since(&told, &a, second) && netlink_told_count(&told) == 2);
	netlink_told_end(&told);
	check("one read ends, the other one keeps its rows", netlink_told_since(&told, &b, second));
	netlink_told_end(&told);
	check("behind the last read nothing is kept",
	      !netlink_told_count(&told) && !netlink_told_reads(&told));
}

/* A large table of which every row is told, and the VTEPs of a VNI in its flood rows */
static void many(void)
{
	enum { ROWS_TOLD = 100000, VTEPS = 5000 };
	struct netlink_told told;
	size_t steps;

	netlink_told_init(&told);
	netlink_told_begin(&told);
	for (int i = 0; i < ROWS_TOLD; i++) {
		struct netlink_row_key key = key_of(i);

		key.vlan = i >> 8;
		netlink_told_hear(&told, &key);
		netlink_told_hear(&told, &key);
	}
	check("a row that is told twice is kept once", netlink_told_count(&told) == ROWS_TOLD);
	steps = netlink_told_end(&told);
	check("the end goes over the rows once",
	      !netlink_told_count(&told) && steps >= ROWS_TOLD && steps < 16 * ROWS_TOLD);

	/* few of them share a hash, which is all that a lookup goes by */
	netlink_told_begin(&told);
	for (int i = 0; i < VTEPS; i++) {
		struct netlink_row_key key = {
			.family = AF_BRIDGE, .flags = 2, .ifindex = 3, .vni = 9
		};

		SET_IPADDR_V4(&key.path.to);
		key.path.to.ipaddr_v4.s_addr = i;
		/* a key of its own for each hash */
		key = (struct netlink_row_key){ .vlan = netlink_row_key_hash(&key) };
		netlink_told_hear(&told, &key);
	}
	check("the flood rows of a VNI have hashes of their own",
	      netlink_told_count(&told) > VTEPS - VTEPS / 100);
	netlink_told_end(&told);
}

/* Each part of a key makes another row of it */
static void each_part(void)
{
	struct netlink_row_key all[13];
	struct netlink_told told;
	bool apart = true, hashes = true;

	for (size_t i = 0; i < array_size(all); i++)
		all[i] = key_of(1);
	all[1].family = AF_INET;
	all[2].flags = 2;
	all[3].ifindex++;
	all[4].vlan++;
	all[5].vni = 1;
	all[6].mac.octet[0] = 1;
	SET_IPADDR_V4(&all[7].ip);
	SET_IPADDR_V4(&all[8].path.to);
	all[8].path.to.ipaddr_v4.s_addr = 1;
	all[9].path.group = 1;
	all[10].path.vni = 1;
	all[11].path.ifindex = 1;
	all[12].path.port = 1;
	for (size_t i = 0; i < array_size(all); i++) {
		uint64_t began;

		netlink_told_init(&told);
		began = netlink_told_begin(&told);
		netlink_told_hear(&told, &all[i]);
		for (size_t j = 0; j < array_size(all); j++)
			apart = apart && netlink_told_since(&told, &all[j], began) == (i == j);
		netlink_told_end(&told);
		for (size_t j = 0; j < i; j++)
			hashes = hashes &&
				 netlink_row_key_hash(&all[i]) != netlink_row_key_hash(&all[j]);
	}
	check("two keys are two rows if one part of them differs", apart);
	check("and have two hashes", hashes);
}

/* ---- the world ---- */

enum place { NOWHERE, PORT_A, PORT_B, REMOTE };

/* The row, and which word of the host made it. Of the others that is 0 */
struct row {
	enum place place;
	int word;
};

enum happening {
	SPEAKS_A,
	SPEAKS_B,
	AGES,
	/* bgpd says that the host is at another node */
	MOVES,
	/* zebra asks for the host's row alone */
	LOOK,
	EVENTS,
	/* the kernel has the new row, and sends its message later */
	SPEAKS_LATE = EVENTS,
	TELLS,
};

struct rules {
	/* messages wait for the end of a read, and the rows go first */
	bool words_wait;
	/* the row of a look goes to zebra before the messages are taken */
	bool look_at_once;
	/* a row that was told is handed on all the same */
	bool told_stays;
	/* the kernel does not tell zebra of what zebra writes, as with neighbors */
	bool own_silent;
	/* and zebra does not note it */
	bool own_forgotten;
};

#define STEPS	3 /* of a pass: write, read, listen */
#define WORDS	32
#define TURNS	40
#define ROWS	3 /* one of them is the host's, each is a turn */
#define CHANGES 4

struct plan {
	struct {
		int step;
		enum happening event;
	} at[CHANGES];
	int n;
};

struct words {
	struct row row[WORDS];
	int n, taken;
};

static struct world {
	const struct rules *rules;
	struct row kernel, late;
	int spoken;
	struct words socket, waiting;
	/* the dataplane pthread */
	struct netlink_told told;
	struct netlink_walk walk;
	int host_at, at, given; /* the host's place in the table, the dump's, the rows' */
	uint64_t began, look_began;
	struct row dumped, looked;
	bool look_out;
	/* zebra */
	enum place place;
	int heard;
	bool write, write_out, look;
	/* what went wrong */
	bool old_as_new, overwritten;
} w;

static void tell(struct words *words, struct row row)
{
	assert(words->n < WORDS);
	words->row[words->n++] = row;
}

static void speaks(enum place port, bool late)
{
	/* a frame that changes nothing is no word */
	if (w.kernel.place == port)
		return;
	w.kernel = (struct row){ port, ++w.spoken };
	if (late)
		w.late = w.kernel;
	else
		tell(&w.socket, w.kernel);
}

static bool unsettled(void)
{
	return w.write || w.write_out;
}

static void zebra_hears(struct row row, bool of_read)
{
	if (of_read && unsettled()) {
		w.look = true;
		return;
	}
	if (row.place == REMOTE) {
		/* zebra's own write, and a host has spoken since zebra wanted it */
		if (w.place != REMOTE)
			w.overwritten = true;
		return;
	}
	if (row.place != NOWHERE && row.place != w.place && row.word <= w.heard)
		w.old_as_new = true;
	w.heard = MAX(w.heard, row.word);
	if (row.place != NOWHERE) {
		w.place = row.place;
		w.write = false;
	} else if (w.place != REMOTE) {
		w.place = NOWHERE;
	}
}

static void happens(enum happening event)
{
	switch (event) {
	case SPEAKS_A:
		speaks(PORT_A, false);
		break;
	case SPEAKS_B:
		speaks(PORT_B, false);
		break;
	case AGES:
		if (w.kernel.place == PORT_A || w.kernel.place == PORT_B) {
			w.kernel = (struct row){};
			tell(&w.socket, w.kernel);
		}
		break;
	case MOVES:
		if (w.place != REMOTE)
			w.write = true;
		w.place = REMOTE;
		break;
	case LOOK:
		w.look = true;
		break;
	case SPEAKS_LATE:
		speaks(PORT_A, true);
		break;
	case TELLS:
		if (w.late.word)
			tell(&w.socket, w.late);
		w.late = (struct row){};
		break;
	}
}

/* zebra's writes wait for a dump, and so does a look */
static void step_write(void)
{
	struct netlink_row_key key = key_of(1);

	if (netlink_walk_still(&w.walk))
		return;
	if (w.write) {
		w.write = false;
		w.write_out = true;
		w.kernel = (struct row){ REMOTE, 0 };
		if (!w.rules->own_silent)
			tell(&w.socket, w.kernel);
		else if (!w.rules->own_forgotten)
			netlink_told_hear(&w.told, &key);
	} else if (w.look) {
		w.look = false;
		if (w.kernel.place == NOWHERE)
			return;
		if (w.rules->look_at_once) {
			zebra_hears(w.kernel, true);
			return;
		}
		w.look_began = netlink_told_begin(&w.told);
		w.looked = w.kernel;
		w.look_out = true;
	}
}

static void give(struct row row, uint64_t began)
{
	struct netlink_row_key key = key_of(1);

	if (row.place == NOWHERE ||
	    (!w.rules->told_stays && netlink_told_since(&w.told, &key, began)))
		return;
	zebra_hears(row, true);
}

static void step_read(void)
{
	switch (w.walk.state) {
	case NETLINK_WALK_ASK:
		w.at = 0;
		netlink_walk_step(&w.walk, NETLINK_WALK_EV_ASKED, 0, false);
		break;
	case NETLINK_WALK_TAKE:
		if (w.at == ROWS) {
			netlink_walk_step(&w.walk, NETLINK_WALK_EV_WHOLE, 0, false);
			break;
		}
		if (w.at++ == w.host_at && w.kernel.place != NOWHERE)
			w.dumped = w.kernel;
		break;
	case NETLINK_WALK_LISTEN:
		netlink_walk_step(&w.walk, NETLINK_WALK_EV_LISTENED, 0, false);
		break;
	case NETLINK_WALK_GIVE:
		if (w.given++ == w.host_at)
			give(w.dumped, w.began);
		if (w.given < ROWS)
			break;
		netlink_walk_step(&w.walk, NETLINK_WALK_EV_GIVEN, 0, false);
		netlink_told_end(&w.told);
		while (w.waiting.taken < w.waiting.n)
			zebra_hears(w.waiting.row[w.waiting.taken++], false);
		break;
	case NETLINK_WALK_SETTLE:
	case NETLINK_WALK_PAUSE:
	case NETLINK_WALK_OVER:
		break;
	}
}

static void step_listen(void)
{
	struct netlink_row_key key = key_of(1);

	while (w.socket.taken < w.socket.n) {
		struct row row = w.socket.row[w.socket.taken++];

		netlink_told_hear(&w.told, &key);
		if (row.place == NOWHERE)
			netlink_walk_step(&w.walk, NETLINK_WALK_EV_ROW_WENT, 0, false);
		if (w.rules->words_wait && w.walk.state != NETLINK_WALK_OVER)
			tell(&w.waiting, row);
		else
			zebra_hears(row, false);
	}
	if (w.look_out) {
		w.look_out = false;
		give(w.looked, w.look_began);
		netlink_told_end(&w.told);
	}
	/*
	 * The answer to a write is behind what the write caused. If a host has
	 * spoken in front of the write, zebra has to write once more.
	 */
	if (w.write_out && w.place != REMOTE)
		w.overwritten = true;
	w.write_out = false;
}

static struct seen {
	unsigned int runs, old_as_new, unlike;
} seen;

/* The host is known here, or its domain is new and zebra has to find it, or it is nowhere */
enum start { KNOWN, FOUND, ABSENT, STARTS };

static void run(const struct rules *rules, const struct plan *plan, enum start start, int host_at)
{
	int next = 0;

	w = (struct world){ .rules = rules, .walk.most = 10, .host_at = host_at };
	netlink_told_init(&w.told);
	if (start != ABSENT)
		w.kernel = (struct row){ PORT_A, ++w.spoken };
	if (start == KNOWN) {
		w.place = PORT_A;
		w.heard = 1;
	}
	w.began = netlink_told_begin(&w.told);
	netlink_walk_step(&w.walk, NETLINK_WALK_EV_BEGIN, 0, false);
	for (int step = 0; step < TURNS * STEPS; step++) {
		if (step % STEPS == 0 && next == plan->n && w.walk.state == NETLINK_WALK_OVER &&
		    w.socket.taken == w.socket.n && !w.write && !w.look)
			break;
		while (next < plan->n && plan->at[next].step == step)
			happens(plan->at[next++].event);
		if (step % STEPS == 0)
			step_write();
		else if (step % STEPS == 1)
			step_read();
		else
			step_listen();
	}
	assert(w.walk.state == NETLINK_WALK_OVER && !netlink_told_reads(&w.told));
	seen.runs++;
	seen.old_as_new += w.old_as_new;
	seen.unlike += !w.overwritten && w.place != w.kernel.place;
}

/* A read without a second dump takes so many steps, and one more pass */
#define SPAN ((2 * ROWS + 4) * STEPS)

static void every_plan(const struct rules *rules, struct plan *plan, int most, int from,
		       enum happening first, enum happening last)
{
	for (enum start start = 0; start < STARTS; start++)
		for (int host_at = 0; host_at < ROWS; host_at += ROWS - 1)
			run(rules, plan, start, host_at);
	if (plan->n == most)
		return;
	plan->n++;
	for (int step = from; step < SPAN; step++)
		for (enum happening event = first; event <= last; event++) {
			plan->at[plan->n - 1].step = step;
			plan->at[plan->n - 1].event = event;
			every_plan(rules, plan, most, step, first, last);
		}
	plan->n--;
}

static struct seen under(const struct rules *rules, int most, enum happening first,
			 enum happening last)
{
	struct plan plan = {};

	seen = (struct seen){};
	every_plan(rules, &plan, most, 0, first, last);
	return seen;
}

static void world(void)
{
	static const struct rules as_built,
		silent = { .own_silent = true },
		forgotten = { .own_silent = true, .own_forgotten = true },
		wait = { .words_wait = true, .told_stays = true },
		at_once = { .look_at_once = true }, stays = { .told_stays = true };
	struct seen s = under(&as_built, 3, 0, EVENTS - 1);

	printf("%u runs with three events\n", s.runs);
	check("three events: no word of the host is news twice", !s.old_as_new);
	check("three events: zebra has the host where the kernel has it", !s.unlike);
	s = under(&silent, 3, 0, EVENTS - 1);
	check("neighbors, three events: no word of the host is news twice", !s.old_as_new);
	check("neighbors, three events: zebra has the host where the kernel has it", !s.unlike);
	s = under(&forgotten, 2, 0, EVENTS - 1);
	check("neighbors: zebra has to note what it writes", s.old_as_new || s.unlike);
	s = under(&wait, 2, 0, EVENTS - 1);
	check("with messages that wait for the rows an old word would be news", s.old_as_new);
	s = under(&at_once, 3, 0, EVENTS - 1);
	check("with the row of a look in front of the messages it would be too", s.old_as_new);
	s = under(&stays, 2, 0, EVENTS - 1);
	check("with rows that were told it would be too", s.old_as_new);
	/* the kernel changes a row and tells of it behind that, some microseconds later */
	s = under(&as_built, 3, MOVES, TELLS);
	check("a message that the kernel sends behind the end of a read is news again",
	      s.old_as_new);
}

int main(void)
{
	memory();
	many();
	each_part();
	world();
	return failed;
}
