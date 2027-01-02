// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The BMP fan-out queue (bgpd/bgp_bmp_fanq.h) alone, without BGP: a queue
 * is the updates of one BMP target, a cursor is one session of it. Every
 * session reads every entry queued after it came, once, in queue order,
 * and the final state of an entry that changed while queued. An entry is
 * freed only when no cursor can reach it, and everything is freed at the
 * end. The program runs under AddressSanitizer in the build, so an entry
 * read after its free or never freed fails it too.
 */

#include <zebra.h>

#include "printfrr.h"

#include "bgpd/bgp_bmp_fanq.h"

static int failed;
static char case_bad[2048];

static void due(const char *what, long got, long want)
{
	size_t len = strlen(case_bad);

	if (got == want)
		return;
	snprintfrr(case_bad + len, sizeof(case_bad) - len, "  %s: %ld, due %ld\n", what, got, want);
}

static void case_end(const char *name)
{
	if (!case_bad[0]) {
		printf("bmp fanq, %s: OK\n", name);
	} else {
		printf("bmp fanq, %s: failed\n%s", name, case_bad);
		failed = 1;
	}
	fflush(stdout);
	case_bad[0] = '\0';
}

struct entry {
	struct bmp_fanq_item;

	char name;
	/* the queue the entry is in, for the checks of the callbacks */
	struct bmp_fanq *q;
};

static long n_alloc, n_free, n_unlinked;

/* an entry left its queue or is freed by it: no cursor may still point at it */
static void no_cursor_on(struct bmp_fanq *q, struct bmp_fanq_item *item, const char *when)
{
	struct bmp_fanq_cursor *c;

	frr_each (bmp_fanq_cursors, &q->cursors, c)
		if (c->pos == item)
			due(when, 1, 0);
}

static void cb_unlinked(struct bmp_fanq *q, struct bmp_fanq_item *item)
{
	struct entry *e = (struct entry *)item;

	due("an unlinked entry has refcount 0", item->refcount, 0);
	due("the entry is unlinked from its own queue", e->q == q, 1);
	no_cursor_on(q, item, "a cursor points at an unlinked entry");
	n_unlinked++;
}

static void cb_free(struct bmp_fanq *q, struct bmp_fanq_item *item)
{
	due("a freed entry has refcount 0", item->refcount, 0);
	no_cursor_on(q, item, "a cursor points at a freed entry");
	n_free++;
	free(item);
}

static const struct bmp_fanq_ops ops = {
	.unlinked = cb_unlinked,
	.free = cb_free,
};

static struct entry *mk(struct bmp_fanq *q, char name)
{
	struct entry *e = calloc(1, sizeof(*e));

	e->name = name;
	e->q = q;
	e->size = 100;
	n_alloc++;
	return e;
}

/* a new entry, queued */
static struct entry *push(struct bmp_fanq *q, char name)
{
	struct entry *e = mk(q, name);

	due("the push is taken", bmp_fanq_push(q, (struct bmp_fanq_item *)e), true);
	return e;
}

/* what the session reads next, as the BMP writers do: the reader frees an
 * entry nobody else reaches. Returns its name, '-' when there is none.
 */
static char pull(struct bmp_fanq_cursor *c)
{
	struct bmp_fanq_item *item = bmp_fanq_pull(c);
	char name;

	if (!item)
		return '-';
	name = ((struct entry *)item)->name;
	if (!item->refcount) {
		n_free++;
		free(item);
	}
	return name;
}

/* everything the session reads until it has read all, as a string */
static void pull_all(struct bmp_fanq_cursor *c, char *buf, size_t size)
{
	size_t i = 0;
	char name;

	while ((name = pull(c)) != '-' && i + 1 < size)
		buf[i++] = name;
	buf[i] = '\0';
}

static void due_str(const char *what, const char *got, const char *want)
{
	size_t len = strlen(case_bad);

	if (!strcmp(got, want))
		return;
	snprintfrr(case_bad + len, sizeof(case_bad) - len, "  %s: \"%s\", due \"%s\"\n", what, got,
		   want);
}

static void fresh(void)
{
	n_alloc = n_free = n_unlinked = 0;
}

/* the end of each case: no cursor, no entry, nothing left allocated */
static void finish(struct bmp_fanq *q)
{
	due("entries left in the queue", bmp_fanq_count(q), 0);
	due("bytes left in the queue", bmp_fanq_bytes(q), 0);
	due("entries freed", n_free, n_alloc);
	bmp_fanq_fini(q);
}

static void case_two_sessions(void)
{
	struct bmp_fanq q;
	struct bmp_fanq_cursor s1, s2;
	struct entry *a, *b;
	char got[16];

	fresh();
	bmp_fanq_init(&q, &ops, NULL);
	bmp_fanq_cursor_attach(&q, &s1);
	bmp_fanq_cursor_attach(&q, &s2);

	a = push(&q, 'A');
	b = push(&q, 'B');
	due("A counts both sessions", a->refcount, 2);
	due("B counts both sessions", b->refcount, 2);
	due("the queue's bytes", bmp_fanq_bytes(&q), 200);

	due("s1 reads A", pull(&s1), 'A');
	due("A counts s2 only", a->refcount, 1);
	due("A is not unlinked while s2 stands on it", n_unlinked, 0);
	due("s2 reads A", pull(&s2), 'A');
	due("A is unlinked after its last reader", n_unlinked, 1);
	due("B still counts both", b->refcount, 2);
	pull_all(&s1, got, sizeof(got));
	due_str("s1 reads the rest", got, "B");
	pull_all(&s2, got, sizeof(got));
	due_str("s2 reads the rest", got, "B");

	bmp_fanq_cursor_detach(&s1);
	bmp_fanq_cursor_detach(&s2);
	finish(&q);
	case_end("two sessions read every entry once");
}

/* X then Y queued; s1 reads X; X changes while s2 still stands on it */
static void case_change_under_cursor(void)
{
	struct bmp_fanq q;
	struct bmp_fanq_cursor s1, s2;
	struct entry *x, *y;
	char got[16];

	fresh();
	bmp_fanq_init(&q, &ops, NULL);
	bmp_fanq_cursor_attach(&q, &s1);
	bmp_fanq_cursor_attach(&q, &s2);

	x = push(&q, 'X');
	y = push(&q, 'Y');
	due("s1 reads X", pull(&s1), 'X');
	due("X counts s2", x->refcount, 1);

	due("the changed X moves to the tail", bmp_fanq_requeue(&q, (struct bmp_fanq_item *)x),
	    true);
	due("X counts both sessions again", x->refcount, 2);
	due("Y still counts both sessions", y->refcount, 2);
	due("nothing unlinked", n_unlinked, 0);
	due("the queue's bytes", bmp_fanq_bytes(&q), 200);

	pull_all(&s2, got, sizeof(got));
	due_str("s2 (it stood on X) reads Y, then the new X", got, "YX");
	pull_all(&s1, got, sizeof(got));
	due_str("s1 reads Y, then the new X", got, "YX");

	bmp_fanq_cursor_detach(&s1);
	bmp_fanq_cursor_detach(&s2);
	finish(&q);
	case_end("an entry changes while a session stands on it");
}

static void case_change_unread(void)
{
	struct bmp_fanq q;
	struct bmp_fanq_cursor s1, s2;
	struct entry *x;
	char got[16];

	fresh();
	bmp_fanq_init(&q, &ops, NULL);
	bmp_fanq_cursor_attach(&q, &s1);
	bmp_fanq_cursor_attach(&q, &s2);

	x = push(&q, 'X');
	push(&q, 'Y');
	due("X nobody read keeps its place", bmp_fanq_requeue(&q, (struct bmp_fanq_item *)x),
	    false);
	due("X counts both sessions", x->refcount, 2);

	pull_all(&s1, got, sizeof(got));
	due_str("s1 reads", got, "XY");
	pull_all(&s2, got, sizeof(got));
	due_str("s2 reads", got, "XY");

	bmp_fanq_cursor_detach(&s1);
	bmp_fanq_cursor_detach(&s2);
	finish(&q);
	case_end("an entry nobody read changes");
}

static void case_change_tail_under_cursor(void)
{
	struct bmp_fanq q;
	struct bmp_fanq_cursor s1, s2;
	struct entry *x;
	char got[16];

	fresh();
	bmp_fanq_init(&q, &ops, NULL);
	bmp_fanq_cursor_attach(&q, &s1);
	bmp_fanq_cursor_attach(&q, &s2);

	x = push(&q, 'X');
	due("s1 reads X", pull(&s1), 'X');
	due("the changed tail X is queued again", bmp_fanq_requeue(&q, (struct bmp_fanq_item *)x),
	    true);
	due("X counts both sessions", x->refcount, 2);
	due("one entry in the queue", bmp_fanq_count(&q), 1);

	pull_all(&s1, got, sizeof(got));
	due_str("s1 reads the new X", got, "X");
	pull_all(&s2, got, sizeof(got));
	due_str("s2 reads X once", got, "X");

	bmp_fanq_cursor_detach(&s1);
	bmp_fanq_cursor_detach(&s2);
	finish(&q);
	case_end("the tail entry changes while a session stands on it");
}

static void case_close_mid_queue(void)
{
	struct bmp_fanq q;
	struct bmp_fanq_cursor s1, s2;
	struct entry *a, *b, *c;

	fresh();
	bmp_fanq_init(&q, &ops, NULL);
	bmp_fanq_cursor_attach(&q, &s1);
	bmp_fanq_cursor_attach(&q, &s2);

	a = push(&q, 'A');
	b = push(&q, 'B');
	c = push(&q, 'C');
	due("s1 reads A", pull(&s1), 'A');

	bmp_fanq_cursor_detach(&s1);
	due("the closed session leaves no cursor", bmp_fanq_cursor_count(&q), 1);
	due("A counts s2", a->refcount, 1);
	due("B counts s2", b->refcount, 1);
	due("C counts s2", c->refcount, 1);
	due("nothing freed while s2 reaches it", n_free, 0);

	due("s2 reads A", pull(&s2), 'A');
	due("s2 reads B", pull(&s2), 'B');

	/* s2 closes on C: the queue frees C itself */
	bmp_fanq_cursor_detach(&s2);
	due("C freed by the queue", n_unlinked, 3);
	finish(&q);
	case_end("sessions close mid-queue");
}

static void case_late_session(void)
{
	struct bmp_fanq q;
	struct bmp_fanq_cursor s1, s2;
	struct entry *a, *b;
	char got[16];

	fresh();
	bmp_fanq_init(&q, &ops, NULL);
	bmp_fanq_cursor_attach(&q, &s1);

	a = push(&q, 'A');
	bmp_fanq_cursor_attach(&q, &s2);
	due("A counts s1 only", a->refcount, 1);
	b = push(&q, 'B');
	due("B counts both", b->refcount, 2);

	/* A changes: s2 came after it and reads its new state at the tail */
	due("A moves to the tail", bmp_fanq_requeue(&q, (struct bmp_fanq_item *)a), true);
	due("A counts both", a->refcount, 2);

	pull_all(&s2, got, sizeof(got));
	due_str("s2 reads", got, "BA");
	pull_all(&s1, got, sizeof(got));
	due_str("s1 reads", got, "BA");

	bmp_fanq_cursor_detach(&s1);
	bmp_fanq_cursor_detach(&s2);
	finish(&q);
	case_end("a session that comes later starts at the tail");
}

static void case_no_session(void)
{
	struct bmp_fanq q;
	struct entry *e;

	fresh();
	bmp_fanq_init(&q, &ops, NULL);
	e = mk(&q, 'A');
	due("a queue without sessions takes nothing", bmp_fanq_push(&q, (struct bmp_fanq_item *)e),
	    false);
	free(e);
	n_free++;
	finish(&q);
	case_end("a queue without sessions");
}

/* two targets, one queue each: target a monitors instances P and A,
 * target b only P. Each target queues only what it monitors.
 */
static void case_two_targets(void)
{
	struct bmp_fanq qa, qb;
	struct bmp_fanq_cursor sa1, sa2, sb;
	char got[16];

	fresh();
	bmp_fanq_init(&qa, &ops, NULL);
	bmp_fanq_init(&qb, &ops, NULL);
	bmp_fanq_cursor_attach(&qa, &sa1);
	bmp_fanq_cursor_attach(&qa, &sa2);
	bmp_fanq_cursor_attach(&qb, &sb);

	push(&qa, 'P');
	push(&qb, 'P');
	push(&qa, 'A');
	push(&qa, 'Q');
	push(&qb, 'Q');

	due("target a's queue", bmp_fanq_count(&qa), 3);
	due("target b's queue", bmp_fanq_count(&qb), 2);

	pull_all(&sb, got, sizeof(got));
	due_str("the session of b reads", got, "PQ");
	due("b's queue is empty", bmp_fanq_count(&qb), 0);
	due("a's queue is untouched", bmp_fanq_count(&qa), 3);
	pull_all(&sa1, got, sizeof(got));
	due_str("the first session of a reads", got, "PAQ");
	due("a's queue keeps what sa2 reaches", bmp_fanq_count(&qa), 3);
	pull_all(&sa2, got, sizeof(got));
	due_str("the second session of a reads", got, "PAQ");

	bmp_fanq_cursor_detach(&sa1);
	bmp_fanq_cursor_detach(&sa2);
	bmp_fanq_cursor_detach(&sb);
	due("all freed", n_free, n_alloc);
	bmp_fanq_fini(&qa);
	bmp_fanq_fini(&qb);
	case_end("two targets with different membership");
}

static struct bmp_fanq_cursor *dropped_cursors[4];
static int n_dropped;

static void cb_dropped(struct bmp_fanq_cursor *c)
{
	if (n_dropped < 4)
		dropped_cursors[n_dropped] = c;
	n_dropped++;
}

/* the size limit drops the backlog of the session furthest behind */
static void case_cull(void)
{
	struct bmp_fanq q;
	struct bmp_fanq_cursor fast, slow;
	struct entry *a, *b, *c;
	char got[16];

	fresh();
	n_dropped = 0;
	bmp_fanq_init(&q, &ops, NULL);
	bmp_fanq_cursor_attach(&q, &fast);
	bmp_fanq_cursor_attach(&q, &slow);

	a = push(&q, 'A');
	b = push(&q, 'B');
	c = push(&q, 'C');
	due("fast reads A", pull(&fast), 'A');
	due("fast reads B", pull(&fast), 'B');
	due("A counts slow", a->refcount, 1);
	due("B counts slow", b->refcount, 1);
	due("C counts both", c->refcount, 2);
	due("the queue's bytes", bmp_fanq_bytes(&q), 300);

	due("one session dropped", bmp_fanq_drop_first(&q, cb_dropped), 1);
	due("the callback ran once", n_dropped, 1);
	due("for the slow session", dropped_cursors[0] == &slow, true);
	due("slow has nothing left to read", slow.pos == NULL, true);
	due("A and B freed", n_free, 2);
	due("C counts fast only", c->refcount, 1);
	due("the queue's bytes", bmp_fanq_bytes(&q), 100);

	pull_all(&slow, got, sizeof(got));
	due_str("slow reads", got, "");
	push(&q, 'D');
	pull_all(&slow, got, sizeof(got));
	due_str("slow reads what came after the drop", got, "D");
	pull_all(&fast, got, sizeof(got));
	due_str("fast reads", got, "CD");

	due("an empty queue drops nothing", bmp_fanq_drop_first(&q, cb_dropped), 0);

	bmp_fanq_cursor_detach(&fast);
	bmp_fanq_cursor_detach(&slow);
	finish(&q);
	case_end("the size limit with a lagging session");
}

/* both sessions stand on the first entry: both lose their backlog */
static void case_cull_both(void)
{
	struct bmp_fanq q;
	struct bmp_fanq_cursor s1, s2;

	fresh();
	n_dropped = 0;
	bmp_fanq_init(&q, &ops, NULL);
	bmp_fanq_cursor_attach(&q, &s1);
	bmp_fanq_cursor_attach(&q, &s2);

	push(&q, 'A');
	push(&q, 'B');
	due("two sessions dropped", bmp_fanq_drop_first(&q, cb_dropped), 2);
	due("the callback ran twice", n_dropped, 2);
	due("the queue is empty", bmp_fanq_count(&q), 0);

	bmp_fanq_cursor_detach(&s1);
	bmp_fanq_cursor_detach(&s2);
	finish(&q);
	case_end("the size limit with every session behind");
}

int main(int argc, char **argv)
{
	case_two_sessions();
	case_change_under_cursor();
	case_change_unread();
	case_change_tail_under_cursor();
	case_close_mid_queue();
	case_late_session();
	case_no_session();
	case_two_targets();
	case_cull();
	case_cull_both();

	return failed;
}
