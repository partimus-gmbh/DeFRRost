// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The turns in which zebra sends the rows of its MACs and neighbors, without
 * I/O: every sequence of kicks, turns, answers and refusals over a few keys of
 * three tables.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/memory.h"
#include "lib/printfrr.h"

#include "zebra/zebra_evpn_fdb_obj.h"

/* the memory group of the rows, zebra/main.c has it in zebra */
DEFINE_MGROUP(ZEBRA, "zebra");
DEFINE_MTYPE_STATIC(ZEBRA, TEST_ROW, "row of a test");

/* the list of a table's rows that are due, as the table has it */
DECLARE_DLIST(zfdb_due, struct zfdb_entry, due_item);

/* the bridge's rows, the device's and the neighbors', in the order of a turn */
#define TABLES	 3
#define NEIGH	 2
#define KEYS	 2
#define KEYS_BIG 2500
/* The bound under which so many are out if none takes another one along */
#define ONLY(n) ((n) + ZFDB_OUT_EACH - 1)

struct row {
	struct zfdb_entry entry;
	struct zfdb_obj obj;
	int half;
};

/* one of the tables, and what the kernel was last told for each key */
struct half {
	struct zfdb_table table;
	struct {
		int wish;
		/* 0 for none */
		int sent;
		bool asleep;
	} *key;
};

static struct {
	struct half half[TABLES];
	struct zfdb_turns turns;
	int64_t now;
	unsigned int planned;
	bool timer;
	/* the next one is not queued */
	bool refuse;
	/* a row of the first bridge's key takes that of the first device's along in front */
	bool along;
	/* that is being done */
	bool taken;

	unsigned int n_out;
	uint32_t requests;

	/* in a turn and at a group's end: what a send may not do */
	bool in_turn;
	bool group_ends;
	/* sent since it was last set to 0 */
	unsigned int sends;
	const char *wrong;
} b;

/* the operations that are out, the oldest first */
static struct {
	int half, key;
	uint32_t request;
} out[TABLES * KEYS_BIG];

static int failures;
static unsigned long sequences;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failures++;
}

static void wrong(const char *why)
{
	if (!b.wrong)
		b.wrong = why;
}

/* ---- the kind of row, the least that the table asks for ---- */

static struct zfdb_entry *row_make(void)
{
	struct row *row = XCALLOC(MTYPE_TEST_ROW, sizeof(*row));

	row->entry.obj = &row->obj;
	return &row->entry;
}

static void row_free(struct zfdb_entry *entry)
{
	struct row *row = container_of(entry, struct row, entry);

	XFREE(MTYPE_TEST_ROW, row);
}

static void row_step(struct zfdb_entry *entry, const struct zfdb_event *ev, struct zfdb_do *todo)
{
	*todo = zfdb_step(entry->obj, ev);
}

/* The keys of a MAC differ by the MAC, those of a neighbor by the address alone */
static bool row_is_key(const struct zfdb_key *key)
{
	return zfdb_key_of_station(key) || IS_IPADDR_V4(&key->ip);
}

static int key_nr(const struct zfdb_entry *entry)
{
	if (IS_IPADDR_V4(&entry->key.ip))
		return ntohl(entry->key.ip.ipaddr_v4.s_addr) & 0xffff;
	return entry->key.mac.octet[4] << 8 | entry->key.mac.octet[5];
}

/* every other wish of a key has the group */
static bool row_to_group(const struct zfdb_entry *entry, uint32_t group)
{
	int h = container_of(entry, struct row, entry)->half;

	return b.half[h].key[key_nr(entry)].sent % 2 == 1;
}

/* A row of the table that was sent last with the group is due */
static bool group_due(int h)
{
	const struct zfdb_entry *entry;

	frr_each (zfdb_due_const, &b.half[h].table.due, entry)
		if (row_to_group(entry, 1))
			return true;
	return false;
}

static struct zfdb_key key_of(int h, int key)
{
	struct zfdb_key k = { .ifindex = 1, .incarnation = 1, .vni = 1 };

	if (h == NEIGH) {
		SET_IPADDR_V4(&k.ip);
		k.ip.ipaddr_v4.s_addr = htonl(0x0a000000 | key);
		return k;
	}
	k.mac.octet[4] = key >> 8;
	k.mac.octet[5] = key;
	/* no zero address */
	k.mac.octet[0] = 2;
	return k;
}

static void row_send(struct zfdb_table *table, struct zfdb_entry *entry, enum zfdb_event_kind kind)
{
	int h = container_of(entry, struct row, entry)->half, key = key_nr(entry);
	struct half *half = &b.half[h];
	struct zfdb_event ev = {
		.kind = kind,
		.asleep = half->key[key].asleep,
		.same = half->key[key].sent == half->key[key].wish,
	};
	struct zfdb_key first = key_of(1, 0);
	struct zfdb_do todo;

	if (!h && !key && b.along && !half->key[key].asleep) {
		b.taken = true;
		zfdb_table_send_key(&b.half[1].table, &first);
		b.taken = false;
	}
	for (int before = 0; before < h && b.in_turn && !b.taken; before++)
		if (zfdb_due_count(&b.half[before].table.due))
			wrong("a row goes in front of those of a table before its own");
	if (b.group_ends && !b.taken && (h == NEIGH || !row_to_group(entry, 1)))
		wrong("a row of no group goes at a group's end");
	if (b.group_ends && !b.taken && h && group_due(0))
		wrong("a device's row goes in front of a bridge's at a group's end");
	if (!zfdb_table_step(table, entry, &ev, &todo))
		return;
	if (!todo.send)
		return;
	half->key[key].sent = half->key[key].wish;
	b.sends++;
	if (b.refuse) {
		b.refuse = false;
		zfdb_table_queued(table, entry, 0);
		return;
	}
	out[b.n_out].half = h;
	out[b.n_out].key = key;
	out[b.n_out++].request = ++b.requests;
	if (b.in_turn && b.n_out > b.turns.out_max)
		wrong("more than are allowed are out");
	zfdb_table_queued(table, entry, b.requests);
}

static struct zfdb_entry *row_make_device(void)
{
	struct zfdb_entry *entry = row_make();

	container_of(entry, struct row, entry)->half = 1;
	return entry;
}

static struct zfdb_entry *row_make_neigh(void)
{
	struct zfdb_entry *entry = row_make();

	container_of(entry, struct row, entry)->half = NEIGH;
	return entry;
}

/* a device's row does not wait for the answer, the others do */
static const struct zfdb_kind kinds[TABLES] = {
	{
		.is_key = row_is_key,
		.make = row_make,
		.free = row_free,
		.step = row_step,
		.send = row_send,
		.to_group = row_to_group,
		.waits = true,
	},
	{
		.is_key = row_is_key,
		.make = row_make_device,
		.free = row_free,
		.step = row_step,
		.send = row_send,
		.to_group = row_to_group,
	},
	{
		.is_key = row_is_key,
		.make = row_make_neigh,
		.free = row_free,
		.step = row_step,
		.send = row_send,
		.waits = true,
	},
};

/* ---- the caller ---- */

static int64_t call_now(void *arg)
{
	return b.now;
}

static bool call_lives(void *arg, ifindex_t ifindex, int64_t incarnation)
{
	return true;
}

/* its answer comes all the same, and is out until then */
static void call_forget(void *arg, uint32_t request)
{
}

static void call_wake(void *arg)
{
	zfdb_turns_look(&b.turns);
}

static void call_wake_at(void *arg, int64_t when)
{
	b.timer = true;
}

static const struct zfdb_calls calls = {
	.now = call_now,
	.device_lives = call_lives,
	.forget = call_forget,
	.wake = call_wake,
	.wake_at = call_wake_at,
};

static unsigned int call_out(void *arg)
{
	return b.n_out;
}

static void call_plan(void *arg)
{
	if (b.planned++)
		wrong("a turn is planned twice");
}

static const struct zfdb_turns_calls turns_calls = {
	.out = call_out,
	.plan = call_plan,
};

static void begin(int keys, unsigned int out_max, bool along)
{
	memset(&b, 0, sizeof(b));
	b.now = 1;
	b.along = along;
	for (int h = 0; h < TABLES; h++) {
		zfdb_table_setup(&b.half[h].table, &kinds[h], &calls, NULL);
		b.half[h].key = XCALLOC(MTYPE_TEST_ROW, keys * sizeof(*b.half[h].key));
	}
	b.turns = (struct zfdb_turns){
		.calls = &turns_calls,
		.out_max = out_max,
		.bridge = &b.half[0].table,
		.device = &b.half[1].table,
		.neigh = &b.half[NEIGH].table,
	};
}

static void end(void)
{
	for (int h = 0; h < TABLES; h++) {
		zfdb_table_fini(&b.half[h].table);
		XFREE(MTYPE_TEST_ROW, b.half[h].key);
	}
}

/* ---- the events ---- */

static void kick(int h, int key)
{
	struct zfdb_key k = key_of(h, key);

	b.half[h].key[key].wish++;
	zfdb_table_kick(&b.half[h].table, &k);
}

static void take(void)
{
	b.planned--;
	b.in_turn = true;
	zfdb_turns_take(&b.turns);
	b.in_turn = false;
}

/* As zebra's requests are answered: the table first, then there is room */
static void answer(unsigned int i, bool failed)
{
	struct zfdb_event ev = {
		.kind = ZFDB_EV_ANSWER,
		.request = out[i].request,
		.stands = !failed,
		.failed = failed,
	};
	struct zfdb_key k = key_of(out[i].half, out[i].key);
	struct zfdb_table *table = &b.half[out[i].half].table;
	struct zfdb_entry *entry = zfdb_table_entry(table, &k);
	struct zfdb_do todo;

	memmove(&out[i], &out[i + 1], (--b.n_out - i) * sizeof(out[0]));
	if (entry && zfdb_table_step(table, entry, &ev, &todo) && todo.answered)
		zfdb_table_answered(table);
	zfdb_turns_look(&b.turns);
}

static void timer(void)
{
	b.timer = false;
	b.now += 2 * ZFDB_PAUSE_MAX;
	for (int h = 0; h < TABLES; h++)
		zfdb_table_turn(&b.half[h].table);
}

enum {
	E_KICK,				  /* one for each key */
	E_SLEEP = E_KICK + TABLES * KEYS, /* the first key of each table falls asleep or wakes up */
	E_TURN = E_SLEEP + TABLES,
	E_OK,
	E_OK_LAST,
	E_FAILS,
	E_REFUSE,
	E_TIMER,
	E_GROUP,
	E_STOP,
	E_MAX,
};

/* false: it cannot happen now */
static bool event(int e)
{
	int h;

	if (e < E_SLEEP) {
		kick(e / KEYS, e % KEYS);
		return true;
	}
	switch (e) {
	case E_SLEEP ... E_TURN - 1:
		h = e - E_SLEEP;
		b.half[h].key[0].asleep = !b.half[h].key[0].asleep;
		/* one that falls asleep says so when it is sent */
		if (!b.half[h].key[0].asleep)
			kick(h, 0);
		return true;
	case E_TURN:
		if (!b.planned)
			return false;
		take();
		return true;
	case E_OK:
	case E_FAILS:
		if (!b.n_out)
			return false;
		answer(0, e == E_FAILS);
		return true;
	case E_OK_LAST:
		if (b.n_out < 2)
			return false;
		answer(b.n_out - 1, false);
		return true;
	case E_REFUSE:
		if (b.refuse)
			return false;
		b.refuse = true;
		return true;
	case E_TIMER:
		if (!b.timer)
			return false;
		timer();
		return true;
	case E_GROUP:
		b.group_ends = true;
		zfdb_turns_group(&b.turns, 1);
		b.group_ends = false;
		if (group_due(0) || group_due(1))
			wrong("a row of the group is due behind its end");
		return true;
	default:
		if (b.half[0].table.stopped)
			return false;
		for (h = TABLES - 1; h >= 0; h--)
			zfdb_table_stop(&b.half[h].table);
		return true;
	}
}

static unsigned int due(void)
{
	unsigned int n = 0;

	for (int h = 0; h < TABLES; h++)
		n += zfdb_due_count(&b.half[h].table.due);
	return n;
}

static void always(void)
{
	if (due() && !b.planned && b.n_out + ZFDB_OUT_EACH <= b.turns.out_max)
		wrong("a key waits, there is room, and no turn is planned");
}

/* Nothing happens but the turns that are planned */
static void no_answer_comes(void)
{
	unsigned int n = 0;

	while (b.planned && !b.wrong) {
		take();
		always();
		if (++n > TABLES * KEYS + 1)
			wrong("turns without an end while nothing happens");
	}
}

/* The kernel answers all, and the pauses end */
static void settle(void)
{
	unsigned int n = 0, most = 50 + 4 * (b.n_out + due());

	b.refuse = false;
	while (!b.wrong && (b.planned || b.n_out || b.timer)) {
		if (b.planned)
			take();
		else if (b.n_out)
			answer(0, false);
		else
			timer();
		always();
		if (++n > most)
			wrong("it does not come to rest");
	}
	for (int h = 0; h < TABLES && !b.half[0].table.stopped; h++) {
		for (int key = 0; key < KEYS; key++) {
			struct zfdb_key k = key_of(h, key);
			struct zfdb_entry *entry = zfdb_table_entry(&b.half[h].table, &k);

			if (!entry || (b.half[h].key[key].asleep && entry->obj->asleep))
				continue;
			if (entry->obj->state != ZFDB_SETTLED ||
			    b.half[h].key[key].sent != b.half[h].key[key].wish)
				wrong("the kernel does not have the last wish");
		}
	}
	if (due())
		wrong("something is due at the end");
}

/* The sequence from the start. false: its last event cannot happen there */
static bool run(const int *events, int n, unsigned int out_max, bool along, bool answers)
{
	bool can = true;

	begin(KEYS, out_max, along);
	for (int i = 0; i < n && can && !b.wrong; i++) {
		can = event(events[i]);
		always();
	}
	if (can && !b.wrong) {
		no_answer_comes();
		if (answers)
			settle();
	}
	end();
	return can;
}

static bool walk(int *events, int n, int depth, unsigned int out_max, bool along)
{
	for (int e = 0; e < E_MAX; e++) {
		events[n] = e;
		if (!run(events, n + 1, out_max, along, true))
			continue;
		sequences++;
		if (b.wrong) {
			printf("%s, at most %u out:", b.wrong, out_max);
			for (int i = 0; i <= n; i++)
				printf(" %d", events[i]);
			printf("\n");
			return false;
		}
		if (n + 1 < depth && !walk(events, n + 1, depth, out_max, along))
			return false;
	}
	return true;
}

/* Both rows of a key were sent with the group, and are to go elsewhere */
static void test_group(void)
{
	static const int events[] = { E_KICK, E_KICK + KEYS, E_TURN, E_OK,
				      E_KICK, E_KICK + KEYS, E_GROUP };
	bool can = run(events, array_size(events), ONLY(2), false, true);

	check("group: the bridge's row goes in front of the device's at its end", can && !b.wrong);
}

/* ---- many keys ---- */

static void many(int h, int n)
{
	for (int key = 0; key < n; key++)
		kick(h, key);
}

static void test_many(void)
{
	bool ok;

	begin(KEYS_BIG, ONLY(1000), false);
	many(0, KEYS_BIG);
	take();
	ok = b.n_out == 1000 && !b.planned;
	/* one that goes makes room for one, whether it is waited for or not */
	answer(0, false);
	ok &= b.planned == 1;
	take();
	ok &= b.n_out == 1000 && !b.planned && b.sends == 1001;
	check("many: as many as allowed are out, one answer makes room for one", ok && !b.wrong);

	/* the wish of one that waits changes twice */
	b.sends = 0;
	kick(0, KEYS_BIG - 1);
	kick(0, KEYS_BIG - 1);
	settle();
	check("many: a key that waits is sent once, with its last wish",
	      b.sends == KEYS_BIG - 1001 &&
		      b.half[0].key[KEYS_BIG - 1].sent == b.half[0].key[KEYS_BIG - 1].wish &&
		      !b.wrong);
	end();

	begin(KEYS_BIG, ONLY(1000), false);
	many(1, 700);
	many(0, 700);
	take();
	ok = b.n_out == 1000 && zfdb_due_count(&b.half[1].table.due) == 400 &&
	     !zfdb_due_count(&b.half[0].table.due);
	check("many: the bound is that of both tables, and the bridge's rows go first",
	      ok && !b.wrong);
	end();

	begin(KEYS_BIG, ONLY(1000), false);
	many(NEIGH, 700);
	many(1, 300);
	many(0, 300);
	take();
	ok = b.n_out == 1000 && due() == 300 && zfdb_due_count(&b.half[NEIGH].table.due) == 300;
	check("many: the neighbors are in the bound too, behind the rows of the MACs",
	      ok && !b.wrong);
	end();

	/* the device's answers are not waited for once a key changes, but they are out */
	begin(KEYS_BIG, ONLY(1000), false);
	many(1, 1000);
	take();
	many(1, 1000);
	ok = !b.planned && b.n_out == 1000;
	for (int i = 0; i < 1000; i++)
		answer(0, false);
	ok &= b.planned == 1 && !b.n_out;
	take();
	check("many: an answer that nobody waits for makes room too",
	      ok && b.n_out == 1000 && !due() && !b.wrong);
	end();

	begin(KEYS_BIG, ONLY(1000), false);
	for (int key = 0; key < KEYS_BIG; key++)
		b.half[0].key[key].asleep = true;
	many(0, KEYS_BIG);
	take();
	ok = b.planned == 1 && zfdb_due_count(&b.half[0].table.due) == KEYS_BIG - ONLY(1000);
	take();
	ok &= b.planned == 1;
	take();
	check("many: a turn of keys that sleep plans the next one, and the last one none",
	      ok && !b.planned && !b.sends && !due() && !b.wrong);
	end();

	/* every third one may sleep */
	begin(KEYS_BIG, ONLY(1000), false);
	for (int key = 0; key < 900; key += 3)
		b.half[NEIGH].key[key].asleep = true;
	many(NEIGH, 900);
	settle();
	b.sends = 0;
	for (int key = 0; key < 900; key += 3)
		b.half[NEIGH].key[key].asleep = false;
	zfdb_table_kick_asleep(&b.half[NEIGH].table);
	ok = due() == 300 && b.planned == 1;
	settle();
	check("many: what sleeps is kicked all at once, and nothing else",
	      ok && b.sends == 300 && !b.wrong);
	b.sends = 0;
	zfdb_table_kick_asleep(&b.half[NEIGH].table);
	check("many: it is awake behind that", !due() && !b.planned);
	end();
}

/* ---- what the rows name goes in front ---- */

enum { HOPS, GROUPS, BRIDGE, DEVICE, FRONTS };

static struct {
	struct zfdb_table table[FRONTS];
	struct zfdb_turns turns;
	int64_t now;
	uint32_t requests;
	unsigned int out;
	bool planned;
	/* a row of the bridge lets go of a group */
	bool lets_go;
	char sent[32];
} f;

static struct zfdb_key front_key(int t)
{
	struct zfdb_key key = {};

	if (t == HOPS || t == GROUPS)
		key.number = 1;
	else
		key.mac.octet[5] = 1;
	return key;
}

static void front_kick(int t)
{
	const struct zfdb_key key = front_key(t);

	zfdb_table_kick(&f.table[t], &key);
}

static void front_send(struct zfdb_table *table, struct zfdb_entry *entry,
		       enum zfdb_event_kind kind)
{
	struct zfdb_event ev = { .kind = kind, .same = true };
	struct zfdb_do todo;
	int t = table - f.table;

	zfdb_table_step(table, entry, &ev, &todo);
	if (!todo.send)
		return;
	f.sent[strlen(f.sent)] = "hgbd"[t];
	zfdb_table_queued(table, entry, ++f.requests);
	if (t == BRIDGE && f.lets_go)
		front_kick(GROUPS);
}

static bool front_is_key(const struct zfdb_key *key)
{
	return true;
}

static int64_t front_now(void *arg)
{
	return f.now;
}

static void front_wake(void *arg)
{
	zfdb_turns_look(&f.turns);
}

static void front_wake_at(void *arg, int64_t when)
{
}

static unsigned int front_out(void *arg)
{
	return f.out;
}

static void front_plan(void *arg)
{
	f.planned = true;
}

static void front_begin(void)
{
	static const struct zfdb_kind kind = {
		.is_key = front_is_key,
		.make = row_make,
		.free = row_free,
		.step = row_step,
		.send = front_send,
		.waits = true,
	};
	/* none of the keys has a device */
	static const struct zfdb_calls front_calls = {
		.now = front_now,
		.forget = call_forget,
		.wake = front_wake,
		.wake_at = front_wake_at,
	};
	static const struct zfdb_turns_calls front_turns = {
		.out = front_out,
		.plan = front_plan,
	};

	memset(&f, 0, sizeof(f));
	f.now = 1;
	for (int t = 0; t < FRONTS; t++)
		zfdb_table_setup(&f.table[t], &kind, &front_calls, NULL);
	f.turns = (struct zfdb_turns){
		.calls = &front_turns,
		.out_max = 10,
		.bridge = &f.table[BRIDGE],
		.device = &f.table[DEVICE],
	};
	zfdb_turns_things(&f.turns, &f.table[HOPS], &f.table[GROUPS]);
}

/* What was sent, each by a letter: next hops, groups, the bridge's rows, the device's */
static void front_check(const char *name, const char *want)
{
	char title[128];
	bool ok = strmatch(f.sent, want);

	snprintfrr(title, sizeof(title), "in front of the rows, %s", name);
	if (!ok)
		printf("  got: %s, want: %s\n", f.sent, want);
	check(title, ok);
	for (int t = 0; t < FRONTS; t++)
		zfdb_table_fini(&f.table[t]);
}

static void things_in_front(void)
{
	const struct zfdb_key row = front_key(DEVICE);
	struct zfdb_event refused = { .kind = ZFDB_EV_ANSWER, .failed = true };
	struct zfdb_entry *entry;
	struct zfdb_do todo;

	front_begin();
	for (int t = FRONTS - 1; t >= 0; t--)
		front_kick(t);
	zfdb_turns_take(&f.turns);
	front_check("in a turn", "hgbd");

	front_begin();
	f.out = f.turns.out_max;
	front_kick(BRIDGE);
	check("in front of the rows, no turn without room", !f.planned);
	front_kick(GROUPS);
	front_kick(HOPS);
	check("in front of the rows, a turn without room for what they name", f.planned);
	zfdb_turns_take(&f.turns);
	front_check("without room for a row", "hg");

	front_begin();
	front_kick(GROUPS);
	front_kick(HOPS);
	zfdb_table_write(&f.table[BRIDGE], &row);
	front_check("at a write", "hgb");

	front_begin();
	front_kick(DEVICE);
	front_kick(GROUPS);
	zfdb_table_send_key(&f.table[DEVICE], &row);
	front_check("at a key that is sent now", "gd");

	front_begin();
	front_kick(DEVICE);
	front_kick(HOPS);
	zfdb_table_send_due(&f.table[DEVICE]);
	front_check("at all that is due", "hd");

	front_begin();
	zfdb_table_write(&f.table[DEVICE], &row);
	entry = zfdb_table_entry(&f.table[DEVICE], &row);
	refused.request = entry->obj->request;
	zfdb_table_step(&f.table[DEVICE], entry, &refused, &todo);
	front_kick(GROUPS);
	f.now += ZFDB_PAUSE_MAX;
	zfdb_table_turn(&f.table[DEVICE]);
	front_check("at the end of a pause", "dgd");

	front_begin();
	f.lets_go = true;
	front_kick(DEVICE);
	front_kick(BRIDGE);
	zfdb_turns_take(&f.turns);
	front_check("when a row lets go of a group", "bgd");
}

int main(int argc, char **argv)
{
	static const struct {
		const char *name;
		unsigned int out_max;
		bool along;
		unsigned long sequences;
	} walks[] = {
		{ "every sequence of five events, one may be out", ONLY(1), false, 329153 },
		{ "every sequence of five events, two may be out", ONLY(2), false, 331912 },
		{ "every sequence of five events, a row takes another one along", ZFDB_OUT_EACH,
		  true, 329254 },
	};
	int events[8];

	for (unsigned int i = 0; i < array_size(walks); i++) {
		bool ok;

		sequences = 0;
		ok = walk(events, 0, 5, walks[i].out_max, walks[i].along);
		/* fewer: something is not walked any more */
		if (sequences != walks[i].sequences)
			printf("%lu sequences and not %lu\n", sequences, walks[i].sequences);
		check(walks[i].name, ok && sequences == walks[i].sequences);
	}
	test_group();
	test_many();
	things_in_front();
	return failures ? 1 : 0;
}
