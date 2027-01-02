// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * A kernel device's record by its index (zebra/zebra_evpn_device.c).
 *
 * The walk: every state reachable from the empty table of three indexes
 * 1 to 3, driven by the step, resolve and invalidate functions through an
 * array table with a reverse index of unseen attachments, as the adapter
 * drives them. 65 events: an install of AF_UNSPEC for each index with two
 * kinds, two names and master 0 to 3 (its own index included), a delete of
 * AF_UNSPEC for each index, per index an AF_BRIDGE install, an AF_INET6
 * install and delete and a queued update, an install with index 0, and
 * terminate. A state's key replaces each referenced incarnation by its
 * rank: attachment numbers are not in it, they are checked per step. Each
 * step is checked against rules written here apart from the code, and each
 * install is run again with each counter at INT64_MAX and with both.
 *
 * Beside the walk: the allocator at INT64_MAX, a table over every class
 * of the carried facts, and named sequences.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <time.h>

#include "zebra/zebra_evpn_device.h"

static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

#define NIDX 3

/* The table as the walk keeps it: records by index, counters, reverse index */
struct table {
	bool terminated;
	bool has[NIDX + 1];
	struct zevpn_dev_record rec[NIDX + 1];
	struct zevpn_dev_counters ctr;
	/* per master index, the set of records unseen to it (bit j: index j) */
	uint8_t rev[NIDX + 1];
};

/* What the driver did beside the step */
struct applied {
	struct zevpn_dev_out out;
	bool terminate;
	enum zevpn_dev_action terminate_action;
	/* records the action visited, and how many it bound or made lost */
	int visits;
	int bound;
	int lost;
	/* unseen attachments to the action's index found by a full scan */
	int unseen_found;
};

static bool unseen_to(const struct table *t, int j, ifindex_t m)
{
	return t->has[j] && t->rec[j].attachment.state == ZEVPN_MASTER_UNSEEN &&
	       t->rec[j].attachment.master == m;
}

static void rev_del(struct table *t, int j)
{
	const struct zevpn_dev_attachment *a = &t->rec[j].attachment;

	if (t->has[j] && a->state == ZEVPN_MASTER_UNSEEN && a->master > 0 && a->master <= NIDX)
		t->rev[a->master] &= ~(1u << j);
}

static void rev_add(struct table *t, int j)
{
	const struct zevpn_dev_attachment *a = &t->rec[j].attachment;

	if (t->has[j] && a->state == ZEVPN_MASTER_UNSEEN && a->master > 0 && a->master <= NIDX)
		t->rev[a->master] |= 1u << j;
}

static void drive_action(struct table *t, struct applied *ap)
{
	const struct zevpn_dev_out *out = &ap->out;
	ifindex_t i = out->action_ifindex;
	uint8_t set;

	if (out->action != ZEVPN_DEV_ACT_RESOLVE && out->action != ZEVPN_DEV_ACT_INVALIDATE)
		return;
	if (i <= 0 || i > NIDX)
		return;
	for (int j = 1; j <= NIDX; j++)
		if (unseen_to(t, j, i))
			ap->unseen_found++;
	set = t->rev[i];
	t->rev[i] = 0;
	for (int j = 1; j <= NIDX; j++) {
		if (!(set & (1u << j)))
			continue;
		ap->visits++;
		if (out->action == ZEVPN_DEV_ACT_RESOLVE) {
			t->rec[j].attachment = zevpn_dev_resolve(t->rec[j].attachment,
								 out->action_incarnation);
			ap->bound++;
		} else {
			t->rec[j].attachment = zevpn_dev_invalidate(t->rec[j].attachment);
			ap->lost++;
		}
	}
}

/* One event through the step, the table update and the action */
static struct applied drive(struct table *t, const struct zevpn_dev_event *e)
{
	struct applied ap = {};
	const struct zevpn_dev_record *r = NULL;
	int64_t mi = 0;
	int i = e->ifindex;

	if (i > 0 && i <= NIDX && t->has[i])
		r = &t->rec[i];
	if (e->master > 0 && e->master <= NIDX && t->has[e->master])
		mi = t->rec[e->master].incarnation;
	ap.out = zevpn_dev_step(t->terminated, r, mi, t->ctr, e);
	t->ctr = ap.out.counters;
	if (i > 0 && i <= NIDX) {
		rev_del(t, i);
		t->has[i] = ap.out.has_record;
		if (ap.out.has_record)
			t->rec[i] = ap.out.record;
		else
			memset(&t->rec[i], 0, sizeof(t->rec[i]));
		rev_add(t, i);
	}
	drive_action(t, &ap);
	return ap;
}

static struct applied drive_terminate(struct table *t)
{
	struct applied ap = { .terminate = true };

	ap.terminate_action = zevpn_dev_terminate(t->terminated);
	if (ap.terminate_action == ZEVPN_DEV_ACT_CLEAR_TABLE) {
		memset(t->has, 0, sizeof(t->has));
		memset(t->rec, 0, sizeof(t->rec));
		memset(t->rev, 0, sizeof(t->rev));
	}
	t->terminated = true;
	return ap;
}

/* The events of the walk */
enum wkind { W_NEW, W_DEL, W_BRIDGE, W_INET6_NEW, W_INET6_DEL, W_UPDATE, W_INDEX0, W_TERM };

struct wevent {
	enum wkind kind;
	int index;
	int kindsel;
	int namesel;
	int master;
};

#define NEVENTS 65
static struct wevent events[NEVENTS];

static void make_events(void)
{
	int n = 0;

	for (int i = 1; i <= NIDX; i++)
		for (int k = 0; k < 2; k++)
			for (int nm = 0; nm < 2; nm++)
				for (int m = 0; m <= NIDX; m++)
					events[n++] = (struct wevent){ W_NEW, i, k, nm, m };
	for (int i = 1; i <= NIDX; i++)
		events[n++] = (struct wevent){ W_DEL, i };
	for (int i = 1; i <= NIDX; i++) {
		events[n++] = (struct wevent){ W_BRIDGE, i };
		events[n++] = (struct wevent){ W_INET6_NEW, i };
		events[n++] = (struct wevent){ W_INET6_DEL, i };
		events[n++] = (struct wevent){ W_UPDATE, i };
	}
	events[n++] = (struct wevent){ W_INDEX0, 0 };
	events[n++] = (struct wevent){ W_TERM, 0 };
	assert(n == NEVENTS);
}

static struct zevpn_dev_event to_event(const struct wevent *w)
{
	struct zevpn_dev_event e = {
		.op = ZEVPN_DEV_OP_INSTALL,
		.family = AF_UNSPEC,
		.ifindex = w->index,
		.kind = w->kindsel ? ZEBRA_IF_BRIDGE : ZEBRA_IF_DUMMY,
		.master = w->master,
		.flags = 0x1043,
	};

	strlcpy(e.name, w->namesel ? "b" : "a", sizeof(e.name));
	switch (w->kind) {
	case W_NEW:
	case W_INDEX0:
	case W_TERM:
		break;
	case W_DEL:
		e.op = ZEVPN_DEV_OP_DELETE;
		break;
	case W_BRIDGE:
		e.family = AF_BRIDGE;
		break;
	case W_INET6_NEW:
		e.family = AF_INET6;
		break;
	case W_INET6_DEL:
		e.family = AF_INET6;
		e.op = ZEVPN_DEV_OP_DELETE;
		break;
	case W_UPDATE:
		e.op = ZEVPN_DEV_OP_UPDATE;
		break;
	}
	return e;
}

/* Every incarnation the table references: live records and bound masters */
static int referenced(const struct table *t, int64_t *incs)
{
	int n = 0;

	for (int j = 1; j <= NIDX; j++) {
		if (!t->has[j])
			continue;
		incs[n++] = t->rec[j].incarnation;
		if (t->rec[j].attachment.state == ZEVPN_MASTER_BOUND)
			incs[n++] = t->rec[j].attachment.incarnation;
	}
	return n;
}

static int64_t max_referenced(const struct table *t)
{
	int64_t incs[2 * NIDX], max = 0;
	int n = referenced(t, incs);

	for (int i = 0; i < n; i++)
		max = MAX(max, incs[i]);
	return max;
}

static int rank_of(const int64_t *incs, int n, int64_t inc)
{
	int r = 0;

	for (int i = 0; i < n; i++) {
		bool earlier = false;

		/* count each distinct smaller value once */
		for (int k = 0; k < i; k++)
			if (incs[k] == incs[i])
				earlier = true;
		if (!earlier && incs[i] < inc)
			r++;
	}
	return r;
}

static uint64_t key_of(const struct table *t)
{
	int64_t incs[2 * NIDX];
	int n = referenced(t, incs);
	uint64_t key = t->terminated;

	for (int j = 1; j <= NIDX; j++) {
		const struct zevpn_dev_record *r = &t->rec[j];
		uint64_t part = 0;

		if (t->has[j]) {
			part = 1;
			part |= (uint64_t)(r->kind == ZEBRA_IF_BRIDGE) << 1;
			part |= (uint64_t)(r->name[0] == 'b') << 2;
			part |= (uint64_t)rank_of(incs, n, r->incarnation) << 3;
			part |= (uint64_t)r->attachment.master << 6;
			part |= (uint64_t)r->attachment.state << 8;
			if (r->attachment.state == ZEVPN_MASTER_BOUND)
				part |= (uint64_t)rank_of(incs, n, r->attachment.incarnation) << 10;
		}
		key |= part << (1 + 13 * (j - 1));
	}
	return key;
}

/* A set of 64-bit keys, open addressing */
#define SET_BITS 22
#define SET_SIZE (1u << SET_BITS)

static uint64_t *set_keys;
static uint32_t set_count;

static bool set_add(uint64_t key)
{
	uint64_t k = key + 1;
	uint32_t h = (uint32_t)((k * 0x9E3779B97F4A7C15ull) >> (64 - SET_BITS));

	while (set_keys[h]) {
		if (set_keys[h] == k)
			return false;
		h = (h + 1) & (SET_SIZE - 1);
	}
	set_keys[h] = k;
	set_count++;
	return true;
}

/* The rules, one flag each */
enum rule {
	R_PRESENCE,
	R_INC_NEW,
	R_INC_KEPT,
	R_NUMBER,
	R_BOUND,
	R_DELETE,
	R_UNSEEN,
	R_CLASS,
	R_REJECTED,
	R_TERMINATE,
	R_VISITS,
	R_STARTUP,
	R_EXHAUST_MAKE,
	R_EXHAUST_ATTACH,
	R_EXHAUST_OTHER,
	R_COUNT,
};

static bool broken[R_COUNT];
static const char *broken_where[R_COUNT];

static void rule(enum rule r, bool ok, const char *where)
{
	if (!ok && !broken[r]) {
		broken[r] = true;
		broken_where[r] = where;
	}
}

static bool is_new(const struct wevent *w)
{
	return w->kind == W_NEW;
}

static bool att_same(const struct zevpn_dev_attachment *a, const struct zevpn_dev_attachment *b)
{
	return a->master == b->master && a->state == b->state && a->incarnation == b->incarnation;
}

/* The changed dimensions of two records, by field */
static uint32_t field_changes(const struct zevpn_dev_record *a, const struct zevpn_dev_record *b)
{
	uint32_t c = 0;

	if (!att_same(&a->attachment, &b->attachment))
		c |= ZEVPN_DEV_CHG_ATTACHMENT;
	if (a->kind != b->kind)
		c |= ZEVPN_DEV_CHG_KIND;
	if (strcmp(a->name, b->name))
		c |= ZEVPN_DEV_CHG_NAME;
	if (a->slave_type != b->slave_type)
		c |= ZEVPN_DEV_CHG_SLAVE_TYPE;
	if (a->flags != b->flags)
		c |= ZEVPN_DEV_CHG_FLAGS;
	if (a->link_state != b->link_state || a->link != b->link)
		c |= ZEVPN_DEV_CHG_LINK;
	return c;
}

static enum zevpn_dev_class highest(uint32_t c)
{
	if (c & ZEVPN_DEV_CHG_ATTACHMENT)
		return ZEVPN_DEV_ATTACHMENT;
	if (c & ZEVPN_DEV_CHG_KIND)
		return ZEVPN_DEV_KIND;
	if (c & ZEVPN_DEV_CHG_NAME)
		return ZEVPN_DEV_RENAMED;
	if (c)
		return ZEVPN_DEV_UPDATED;
	return ZEVPN_DEV_UNCHANGED;
}

static bool tables_equal(const struct table *a, const struct table *b)
{
	if (a->terminated != b->terminated || memcmp(&a->ctr, &b->ctr, sizeof(a->ctr)) ||
	    memcmp(a->rev, b->rev, sizeof(a->rev)))
		return false;
	for (int j = 1; j <= NIDX; j++) {
		if (a->has[j] != b->has[j])
			return false;
		if (a->has[j] && memcmp(&a->rec[j], &b->rec[j], sizeof(a->rec[j])))
			return false;
	}
	return true;
}

/* The class the rules give an event, the exhaustion apart */
static enum zevpn_dev_class expected_class(const struct table *b, const struct wevent *w)
{
	if (b->terminated)
		return ZEVPN_DEV_REFUSED;
	if (w->kind == W_INDEX0)
		return ZEVPN_DEV_INVALID;
	if (w->kind != W_NEW && w->kind != W_DEL)
		return ZEVPN_DEV_IGNORED;
	if (w->kind == W_DEL)
		return b->has[w->index] ? ZEVPN_DEV_ENDED : ZEVPN_DEV_UNKNOWN_DELETE;
	if (w->master == w->index)
		return ZEVPN_DEV_INVALID;
	if (!b->has[w->index])
		return ZEVPN_DEV_MADE;
	/* a NEW on a record: the class of its changes, checked by field */
	return ZEVPN_DEV_UNCHANGED;
}

static bool accepted_new(enum zevpn_dev_class c)
{
	switch (c) {
	case ZEVPN_DEV_MADE:
	case ZEVPN_DEV_ATTACHMENT:
	case ZEVPN_DEV_KIND:
	case ZEVPN_DEV_RENAMED:
	case ZEVPN_DEV_UPDATED:
	case ZEVPN_DEV_UNCHANGED:
		return true;
	case ZEVPN_DEV_ENDED:
	case ZEVPN_DEV_UNKNOWN_DELETE:
	case ZEVPN_DEV_IGNORED:
	case ZEVPN_DEV_INVALID:
	case ZEVPN_DEV_EXHAUSTED:
	case ZEVPN_DEV_REFUSED:
		break;
	}
	return false;
}

static void check_step(const struct table *b, const struct wevent *w, const struct table *a,
		       const struct applied *ap)
{
	const struct zevpn_dev_out *out = &ap->out;
	enum zevpn_dev_class c = out->dev_class;
	enum zevpn_dev_class want = expected_class(b, w);
	int i = w->index;
	bool authoritative = w->kind == W_NEW || w->kind == W_DEL;

	if (w->kind == W_TERM) {
		bool empty = true;

		for (int j = 1; j <= NIDX; j++)
			if (a->has[j])
				empty = false;
		for (int m = 1; m <= NIDX; m++)
			if (a->rev[m])
				empty = false;
		rule(R_TERMINATE, empty && a->terminated, "terminate leaves a record");
		rule(R_TERMINATE, !b->terminated || tables_equal(a, b),
		     "a second terminate changes the table");
		rule(R_TERMINATE,
		     ap->terminate_action ==
			     (b->terminated ? ZEVPN_DEV_ACT_NONE : ZEVPN_DEV_ACT_CLEAR_TABLE),
		     "terminate's action");
		return;
	}

	/* one class, the one the rules give */
	if (want == ZEVPN_DEV_UNCHANGED)
		rule(R_CLASS, c == highest(field_changes(&b->rec[i], &a->rec[i])),
		     "class of a NEW");
	else
		rule(R_CLASS, c == want, "class");

	/* the record exists exactly after an applied NEW, not after an applied DELETE */
	if (i > 0) {
		bool want_has = b->has[i];

		if (!b->terminated && authoritative && w->master != i)
			want_has = w->kind == W_NEW;
		if (!b->terminated && w->kind == W_DEL)
			want_has = false;
		rule(R_PRESENCE, a->has[i] == want_has, "presence after the event");
	}

	/* rejected and ignored events change nothing in the table */
	if (!accepted_new(c) && c != ZEVPN_DEV_ENDED && c != ZEVPN_DEV_UNKNOWN_DELETE) {
		rule(R_REJECTED, tables_equal(a, b), "a rejected event changed the table");
		rule(R_REJECTED, out->changes == 0 && out->action == ZEVPN_DEV_ACT_NONE,
		     "a rejected event has changes or an action");
	}
	if (c == ZEVPN_DEV_REFUSED)
		rule(R_TERMINATE, b->terminated, "refused before terminate");
	if (b->terminated)
		rule(R_TERMINATE, c == ZEVPN_DEV_REFUSED, "an event after terminate not refused");

	/* the change set is the changed fields of a NEW on a record, else empty */
	if (accepted_new(c) && c != ZEVPN_DEV_MADE)
		rule(R_CLASS,
		     b->has[i] && out->changes == field_changes(&b->rec[i], &a->rec[i]) &&
			     c == highest(out->changes),
		     "change set");
	else
		rule(R_CLASS, out->changes == 0, "a change set outside a NEW on a record");

	/* incarnations: new only at a make, above every referenced one */
	if (c == ZEVPN_DEV_MADE) {
		rule(R_INC_NEW,
		     a->rec[i].incarnation > max_referenced(b) &&
			     a->rec[i].incarnation == b->ctr.incarnation + 1 &&
			     a->ctr.incarnation == b->ctr.incarnation + 1,
		     "a made incarnation");
		rule(R_STARTUP, a->rec[i].made_at_startup == false,
		     "made at startup by a live NEW");
	} else
		rule(R_INC_NEW, a->ctr.incarnation == b->ctr.incarnation, "an incarnation given");
	for (int j = 1; j <= NIDX; j++) {
		if (!b->has[j] || !a->has[j])
			continue;
		rule(R_INC_KEPT, a->rec[j].incarnation == b->rec[j].incarnation,
		     "incarnation kept");
		rule(R_STARTUP, a->rec[j].made_at_startup == b->rec[j].made_at_startup,
		     "made at startup changed");
	}

	/* numbers: new exactly at a make and an attachment change */
	if (c == ZEVPN_DEV_MADE || c == ZEVPN_DEV_ATTACHMENT) {
		rule(R_NUMBER,
		     a->rec[i].attachment.number == b->ctr.attachment + 1 &&
			     a->ctr.attachment == b->ctr.attachment + 1,
		     "a new number");
	} else
		rule(R_NUMBER, a->ctr.attachment == b->ctr.attachment, "a number given");
	for (int j = 1; j <= NIDX; j++) {
		if (!b->has[j] || !a->has[j])
			continue;
		if (j == i && c == ZEVPN_DEV_ATTACHMENT)
			continue;
		rule(R_NUMBER, a->rec[j].attachment.number == b->rec[j].attachment.number,
		     "number kept");
	}

	/* a bound incarnation was live at its index when it was bound */
	for (int j = 1; j <= NIDX; j++) {
		const struct zevpn_dev_attachment *aa = &a->rec[j].attachment;
		ifindex_t m = aa->master;
		bool own, made;

		if (!a->has[j] || aa->state != ZEVPN_MASTER_BOUND)
			continue;
		if (b->has[j] && att_same(&b->rec[j].attachment, aa))
			continue;
		own = j == i && is_new(w) && b->has[m] && b->rec[m].incarnation == aa->incarnation;
		made = c == ZEVPN_DEV_MADE && m == i && aa->incarnation == a->rec[i].incarnation &&
		       b->has[j] && b->rec[j].attachment.state == ZEVPN_MASTER_UNSEEN &&
		       b->rec[j].attachment.master == m;
		rule(R_BOUND, own || made, "a bound incarnation not live when bound");
	}

	/* a delete leaves nothing unseen to its index, lost and bound are kept */
	for (int j = 1; j <= NIDX; j++) {
		const struct zevpn_dev_attachment *ba = &b->rec[j].attachment;
		const struct zevpn_dev_attachment *aa = &a->rec[j].attachment;

		if (c == ZEVPN_DEV_ENDED || c == ZEVPN_DEV_UNKNOWN_DELETE)
			rule(R_DELETE, !unseen_to(a, j, i), "unseen after a delete of the master");
		if (!b->has[j] || !a->has[j])
			continue;
		if (ba->state == ZEVPN_MASTER_LOST && !(j == i && accepted_new(c)))
			rule(R_DELETE, att_same(ba, aa), "a lost attachment changed");
		if (ba->state == ZEVPN_MASTER_BOUND && c == ZEVPN_DEV_MADE && ba->master == i)
			rule(R_DELETE, att_same(ba, aa), "a bound attachment rebound by a make");
	}

	/* nothing unseen to a live index or to itself, the reverse index exact */
	for (int m = 1; m <= NIDX; m++) {
		uint8_t want_rev = 0;

		for (int j = 1; j <= NIDX; j++) {
			if (unseen_to(a, j, m))
				want_rev |= 1u << j;
			if (a->has[j])
				rule(R_UNSEEN, a->rec[j].attachment.master != j, "own master");
		}
		rule(R_UNSEEN, a->rev[m] == want_rev, "reverse index");
		rule(R_UNSEEN, !a->has[m] || want_rev == 0, "unseen to a live index");
	}

	/* the action visits exactly the unseen attachments of its index */
	rule(R_VISITS,
	     ap->visits == ap->unseen_found &&
		     ap->visits == (out->action == ZEVPN_DEV_ACT_RESOLVE ? ap->bound : ap->lost),
	     "visits");
	if (c == ZEVPN_DEV_MADE)
		rule(R_VISITS, out->action == ZEVPN_DEV_ACT_RESOLVE && out->action_ifindex == i,
		     "a make resolves");
	if (c == ZEVPN_DEV_ENDED || c == ZEVPN_DEV_UNKNOWN_DELETE)
		rule(R_VISITS, out->action == ZEVPN_DEV_ACT_INVALIDATE && out->action_ifindex == i,
		     "a delete invalidates");
}

/* The step at a counter's end: exhausted exactly where the rules say, nothing changed */
static void check_exhaustion(const struct table *b, const struct wevent *w,
			     const struct zevpn_dev_out *normal)
{
	struct zevpn_dev_event e = to_event(w);
	const struct zevpn_dev_record *r = b->has[w->index] ? &b->rec[w->index] : NULL;
	int64_t mi = (w->master > 0 && b->has[w->master]) ? b->rec[w->master].incarnation : 0;

	if (!accepted_new(normal->dev_class))
		return;
	for (int v = 1; v <= 3; v++) {
		struct zevpn_dev_counters ctr = b->ctr;
		struct zevpn_dev_out out;
		bool inc_max = v & 1, att_max = v & 2, want;

		if (inc_max)
			ctr.incarnation = INT64_MAX;
		if (att_max)
			ctr.attachment = INT64_MAX;
		out = zevpn_dev_step(b->terminated, r, mi, ctr, &e);
		if (!r)
			want = true;
		else
			want = att_max && (normal->changes & ZEVPN_DEV_CHG_ATTACHMENT);
		if (want) {
			bool same = out.dev_class == ZEVPN_DEV_EXHAUSTED && out.changes == 0 &&
				    out.action == ZEVPN_DEV_ACT_NONE &&
				    !memcmp(&out.counters, &ctr, sizeof(ctr)) &&
				    out.has_record == !!r &&
				    (!r || !memcmp(&out.record, r, sizeof(*r)));

			rule(r ? R_EXHAUST_ATTACH : R_EXHAUST_MAKE, same, "exhausted");
		} else {
			int64_t att = ctr.attachment +
				      !!(normal->changes & ZEVPN_DEV_CHG_ATTACHMENT);
			bool same = out.dev_class == normal->dev_class &&
				    out.changes == normal->changes &&
				    !memcmp(&out.record, &normal->record, sizeof(out.record)) &&
				    out.counters.incarnation == ctr.incarnation &&
				    out.counters.attachment == att;

			rule(R_EXHAUST_OTHER, same, "exhausted where nothing ran out");
		}
	}
}

static void explore(void)
{
	struct table *queue;
	size_t qcap = 1u << 18, qhead = 0, qtail = 0;
	uint64_t transitions = 0;
	struct timespec t0, t1;
	double secs;
	const uint64_t bound = 409ull * 409 * 409 + 1;

	set_keys = calloc(SET_SIZE, sizeof(*set_keys));
	queue = malloc(qcap * sizeof(*queue));
	assert(set_keys && queue);
	clock_gettime(CLOCK_MONOTONIC, &t0);

	memset(&queue[qtail], 0, sizeof(queue[qtail]));
	set_add(key_of(&queue[qtail]));
	qtail++;
	while (qhead < qtail) {
		struct table b = queue[qhead++];

		for (int ev = 0; ev < NEVENTS; ev++) {
			const struct wevent *w = &events[ev];
			struct table a = b;
			struct applied ap;

			if (w->kind == W_TERM)
				ap = drive_terminate(&a);
			else {
				struct zevpn_dev_event e = to_event(w);

				ap = drive(&a, &e);
				if (is_new(w))
					check_exhaustion(&b, w, &ap.out);
			}
			transitions++;
			check_step(&b, w, &a, &ap);
			if (set_add(key_of(&a))) {
				if (qtail == qcap) {
					qcap *= 2;
					queue = realloc(queue, qcap * sizeof(*queue));
					assert(queue);
				}
				queue[qtail++] = a;
			}
			assert(set_count < SET_SIZE / 2);
		}
	}
	clock_gettime(CLOCK_MONOTONIC, &t1);
	secs = (t1.tv_sec - t0.tv_sec) + (t1.tv_nsec - t0.tv_nsec) / 1e9;
	printf("walk: %u states, %llu transitions, %.1f s\n", set_count,
	       (unsigned long long)transitions, secs);
	check("walk: the reachable states stay within the bound", set_count <= bound);

	check("walk: a record exists exactly after an applied NEW and before an applied DELETE",
	      !broken[R_PRESENCE]);
	check("walk: an incarnation is given at a make only and ranks above every referenced one",
	      !broken[R_INC_NEW]);
	check("walk: every step but a make keeps the incarnation of every record",
	      !broken[R_INC_KEPT]);
	check("walk: a number is new exactly at a make and an attachment change, resolve and invalidate keep it",
	      !broken[R_NUMBER]);
	check("walk: a bound incarnation was live at its index when the attachment was bound",
	      !broken[R_BOUND]);
	check("walk: after a delete nothing is unseen to its index, lost and bound attachments are kept",
	      !broken[R_DELETE]);
	check("walk: nothing is unseen to a live index or to itself, the reverse index is exact",
	      !broken[R_UNSEEN]);
	check("walk: one class per event, the change set is the changed fields, the class its highest flag",
	      !broken[R_CLASS]);
	check("walk: a rejected or ignored event changes no record, counter or reverse index",
	      !broken[R_REJECTED]);
	check("walk: after terminate no record exists, every event is refused, a second terminate changes nothing",
	      !broken[R_TERMINATE]);
	check("walk: an action visits exactly the unseen attachments of its index",
	      !broken[R_VISITS]);
	check("walk: made at startup is set at the make only", !broken[R_STARTUP]);
	check("walk: a make with either counter at its end is exhausted and advances neither",
	      !broken[R_EXHAUST_MAKE]);
	check("walk: an attachment change at the counter's end is exhausted and leaves the record",
	      !broken[R_EXHAUST_ATTACH]);
	check("walk: a counter's end changes nothing that does not need it",
	      !broken[R_EXHAUST_OTHER]);
	for (int r = 0; r < R_COUNT; r++)
		if (broken[r])
			printf("walk: rule %d first broken at: %s\n", r, broken_where[r]);
	free(queue);
	free(set_keys);
}

static struct zevpn_dev_event ev_new(int index, const char *name, enum zebra_iftype kind,
				     int master)
{
	struct zevpn_dev_event e = {
		.op = ZEVPN_DEV_OP_INSTALL,
		.family = AF_UNSPEC,
		.ifindex = index,
		.kind = kind,
		.master = master,
	};

	strlcpy(e.name, name, sizeof(e.name));
	return e;
}

static struct zevpn_dev_event ev_del(int index)
{
	return (struct zevpn_dev_event){ .op = ZEVPN_DEV_OP_DELETE,
					 .family = AF_UNSPEC,
					 .ifindex = index };
}

static struct applied drive_new(struct table *t, int index, const char *name,
				enum zebra_iftype kind, int master)
{
	struct zevpn_dev_event e = ev_new(index, name, kind, master);

	return drive(t, &e);
}

static struct applied drive_del(struct table *t, int index)
{
	struct zevpn_dev_event e = ev_del(index);

	return drive(t, &e);
}

/* The counter at its end and a make or an attachment change there */
static void counter_end(void)
{
	int64_t c = INT64_MAX - 1;
	struct zevpn_dev_counters ctr;
	struct zevpn_dev_event e = ev_new(1, "a", ZEBRA_IF_DUMMY, 0);
	struct zevpn_dev_event move = ev_new(1, "b", ZEBRA_IF_DUMMY, 2);
	struct zevpn_dev_event rename = ev_new(1, "b", ZEBRA_IF_DUMMY, 0);
	struct zevpn_dev_out out, made;
	struct table t = {};
	int64_t first;
	bool ok;

	ok = zevpn_dev_next(&c) == INT64_MAX && c == INT64_MAX;
	ok = ok && zevpn_dev_next(&c) == 0 && c == INT64_MAX;
	check("allocator: the last value is INT64_MAX, then the counter refuses and stays", ok);

	ok = true;
	for (int v = 1; v <= 3; v++) {
		ctr.incarnation = (v & 1) ? INT64_MAX : 7;
		ctr.attachment = (v & 2) ? INT64_MAX : 9;
		out = zevpn_dev_step(false, NULL, 0, ctr, &e);
		ok = ok && out.dev_class == ZEVPN_DEV_EXHAUSTED && !out.has_record &&
		     out.action == ZEVPN_DEV_ACT_NONE && out.changes == 0 &&
		     out.counters.incarnation == ctr.incarnation &&
		     out.counters.attachment == ctr.attachment;
	}
	check("allocator: a make with either counter or both at INT64_MAX is exhausted and advances neither",
	      ok);

	ctr = (struct zevpn_dev_counters){ INT64_MAX - 1, INT64_MAX - 1 };
	made = zevpn_dev_step(false, NULL, 0, ctr, &e);
	ok = made.dev_class == ZEVPN_DEV_MADE && made.record.incarnation == INT64_MAX &&
	     made.record.attachment.number == INT64_MAX;
	e = ev_new(2, "c", ZEBRA_IF_DUMMY, 0);
	out = zevpn_dev_step(false, NULL, 0, made.counters, &e);
	e = ev_new(1, "a", ZEBRA_IF_DUMMY, 0);
	ok = ok && out.dev_class == ZEVPN_DEV_EXHAUSTED;
	check("allocator: the make that takes the last values works, the next is exhausted", ok);

	/* an attachment change at the end leaves every field, the rename in it too */
	ctr = (struct zevpn_dev_counters){ 1, 1 };
	made = zevpn_dev_step(false, NULL, 0, ctr, &e);
	ctr = (struct zevpn_dev_counters){ made.counters.incarnation, INT64_MAX };
	out = zevpn_dev_step(false, &made.record, 0, ctr, &move);
	ok = out.dev_class == ZEVPN_DEV_EXHAUSTED && out.changes == 0 && out.has_record &&
	     !memcmp(&out.record, &made.record, sizeof(made.record)) &&
	     !memcmp(&out.counters, &ctr, sizeof(ctr));
	out = zevpn_dev_step(false, &made.record, 0, ctr, &rename);
	ok = ok && out.dev_class == ZEVPN_DEV_RENAMED &&
	     out.record.attachment.number == made.record.attachment.number &&
	     !memcmp(&out.counters, &ctr, sizeof(ctr));
	check("allocator: an attachment change at INT64_MAX is exhausted and leaves the record, a rename is not",
	      ok);

	/* the counter does not restart when the table empties */
	drive(&t, &e);
	first = t.rec[1].incarnation;
	drive_del(&t, 1);
	ok = !t.has[1];
	drive(&t, &e);
	ok = ok && t.has[1] && t.rec[1].incarnation > first;
	check("allocator: NEW, DELETE, NEW gives a greater incarnation", ok);
}

/* The facts of an install, by class, with the lower link they give */
struct facts {
	enum zebra_iftype kind;
	bool other_ns;
	bool typed_read;
	ifindex_t typed_link;
	ifindex_t generic_link;
	enum zebra_slave_iftype slave;
	uint32_t flags;
	bool startup;
};

static const enum zebra_iftype fact_kinds[] = { ZEBRA_IF_DUMMY, ZEBRA_IF_VLAN, ZEBRA_IF_VXLAN,
						ZEBRA_IF_GRE, ZEBRA_IF_IP6GRETAP };
static const enum zebra_slave_iftype fact_slaves[] = { ZEBRA_IF_SLAVE_NONE, ZEBRA_IF_SLAVE_BRIDGE,
						       ZEBRA_IF_SLAVE_OTHER };
static const uint32_t fact_flags[] = { 0x1003, 0x1043 };

#define NFACTS (array_size(fact_kinds) * 2 * 2 * 2 * 2 * array_size(fact_slaves) * 2 * 2)

static struct facts fact(size_t n)
{
	struct facts f;

	f.startup = n % 2;
	n /= 2;
	f.flags = fact_flags[n % 2];
	n /= 2;
	f.slave = fact_slaves[n % array_size(fact_slaves)];
	n /= array_size(fact_slaves);
	f.generic_link = (n % 2) ? 9 : 0;
	n /= 2;
	f.typed_link = (n % 2) ? 7 : 0;
	n /= 2;
	f.typed_read = n % 2;
	n /= 2;
	f.other_ns = n % 2;
	n /= 2;
	f.kind = fact_kinds[n % array_size(fact_kinds)];
	return f;
}

static struct zevpn_dev_event fact_event(const struct facts *f)
{
	struct zevpn_dev_event e = ev_new(1, "a", f->kind, 0);

	e.link_other_ns = f->other_ns;
	e.typed_link_read = f->typed_read;
	e.typed_link = f->typed_link;
	e.generic_link = f->generic_link;
	e.slave_type = f->slave;
	e.flags = f->flags;
	e.startup = f->startup;
	return e;
}

/* The lower link the rules give: another namespace first, then by kind */
static void fact_link(const struct facts *f, enum zevpn_link_state *state, ifindex_t *link)
{
	bool typed = f->kind == ZEBRA_IF_VXLAN || f->kind == ZEBRA_IF_GRE ||
		     f->kind == ZEBRA_IF_IP6GRETAP;
	ifindex_t l = typed ? f->typed_link : f->generic_link;

	*link = 0;
	if (f->other_ns)
		*state = ZEVPN_LINK_OTHER_NS;
	else if (typed && !f->typed_read)
		*state = ZEVPN_LINK_UNKNOWN;
	else if (l == 0)
		*state = ZEVPN_LINK_NONE;
	else {
		*state = ZEVPN_LINK_INDEX;
		*link = l;
	}
}

static void facts_table(void)
{
	bool replaced = true, flags_exact = true, others_keep = true, link_ok = true;
	struct zevpn_dev_counters ctr = {};

	for (size_t x = 0; x < NFACTS; x++) {
		struct facts fx = fact(x);
		struct zevpn_dev_event ex = fact_event(&fx);
		struct zevpn_dev_out first = zevpn_dev_step(false, NULL, 0, ctr, &ex);
		enum zevpn_link_state ls;
		ifindex_t l;

		fact_link(&fx, &ls, &l);
		link_ok = link_ok && first.record.link_state == ls && first.record.link == l &&
			  first.record.made_at_startup == fx.startup;
		for (size_t y = 0; y < NFACTS; y++) {
			struct facts fy = fact(y);
			struct zevpn_dev_event ey = fact_event(&fy);
			struct zevpn_dev_out out = zevpn_dev_step(false, &first.record, 0,
								  first.counters, &ey);
			uint32_t want = 0;
			enum zevpn_link_state lsx;
			ifindex_t lx;

			fact_link(&fy, &ls, &l);
			fact_link(&fx, &lsx, &lx);
			if (fx.kind != fy.kind)
				want |= ZEVPN_DEV_CHG_KIND;
			if (fx.slave != fy.slave)
				want |= ZEVPN_DEV_CHG_SLAVE_TYPE;
			if (fx.flags != fy.flags)
				want |= ZEVPN_DEV_CHG_FLAGS;
			if (ls != lsx || l != lx)
				want |= ZEVPN_DEV_CHG_LINK;
			replaced = replaced && out.record.kind == fy.kind &&
				   out.record.slave_type == fy.slave &&
				   out.record.flags == fy.flags && out.record.link_state == ls &&
				   out.record.link == l &&
				   out.record.made_at_startup == fx.startup &&
				   out.record.incarnation == first.record.incarnation;
			flags_exact = flags_exact && out.changes == want &&
				      out.dev_class == highest(want);

			/* the same facts in events that are no authoritative NEW */
			ey.family = AF_BRIDGE;
			out = zevpn_dev_step(false, &first.record, 0, first.counters, &ey);
			others_keep = others_keep &&
				      !memcmp(&out.record, &first.record, sizeof(out.record));
			ey.family = AF_UNSPEC;
			ey.op = ZEVPN_DEV_OP_UPDATE;
			out = zevpn_dev_step(false, &first.record, 0, first.counters, &ey);
			others_keep = others_keep &&
				      !memcmp(&out.record, &first.record, sizeof(out.record));
		}
	}
	check("facts: the lower link by namespace, kind and whether the typed data was read",
	      link_ok);
	check("facts: each authoritative NEW replaces every carried fact, made at startup kept",
	      replaced);
	check("facts: the change set is exactly the changed facts, the class its highest flag",
	      flags_exact);
	check("facts: no event but an authoritative NEW changes a carried fact", others_keep);
}

/*
 * Each fact of a link message with every answer it can have. The flag, the
 * answers and what makes two of them the same are written out here, apart
 * from the code's.
 */
enum link_fact { F_MAC, F_VLAN_ID, F_FILTERING, F_MODE, F_VNI, F_SOURCE, F_PORT, F_REMOTE };

#define NLINK_FACTS (F_REMOTE + 1)

static const struct {
	uint32_t flag;
	int answers;
} link_facts_of[NLINK_FACTS] = {
	[F_MAC] = { 0x40, 4 },	  [F_VLAN_ID] = { 0x80, 4 },  [F_FILTERING] = { 0x100, 3 },
	[F_MODE] = { 0x200, 3 },  [F_VNI] = { 0x400, 4 },     [F_SOURCE] = { 0x800, 6 },
	[F_PORT] = { 0x1000, 4 }, [F_REMOTE] = { 0x2000, 4 },
};

/* Answer 0 of every fact is unknown, 1 is none where there is one */
static void answer_set(struct zevpn_link_facts *f, enum link_fact fact, int answer)
{
	enum zevpn_fact known = answer == 1 ? ZEVPN_FACT_NONE : ZEVPN_FACT_VALUE;

	if (answer == 0)
		return;
	switch (fact) {
	case F_MAC:
		f->mac_fact = known;
		if (answer > 1)
			f->mac = (struct ethaddr){ { 2, 0, 0, 0, 0, answer } };
		break;
	case F_VLAN_ID:
		/* no "none": the id 0 is a value */
		f->vlan_id_fact = ZEVPN_FACT_VALUE;
		f->vlan_id = (answer - 1) * 10;
		break;
	case F_FILTERING:
		f->filtering = answer == 1 ? ZEVPN_FILTERING_OFF : ZEVPN_FILTERING_ON;
		break;
	case F_MODE:
		f->vxlan_mode = answer == 1 ? ZEVPN_VXLAN_MODE_PER_VNI : ZEVPN_VXLAN_MODE_SINGLE;
		break;
	case F_VNI:
		f->vni_fact = known;
		f->vni = answer > 1 ? answer * 100 : 0;
		break;
	case F_SOURCE:
		f->source_fact = known;
		if (answer == 2 || answer == 3) {
			f->source.ipa_type = IPADDR_V4;
			f->source.ipaddr_v4.s_addr = htonl(0x0a000000 + answer);
		} else if (answer > 3) {
			/* 4 begins with the octets of the IPv4 address of 2 */
			f->source.ipa_type = IPADDR_V6;
			f->source.ipaddr_v6.s6_addr[0] = 0x0a;
			f->source.ipaddr_v6.s6_addr[3] = 2;
			f->source.ipaddr_v6.s6_addr[15] = answer - 4;
		}
		break;
	case F_PORT:
		f->udp_port_fact = known;
		f->udp_port = answer > 1 ? 4787 + answer : 0;
		break;
	case F_REMOTE:
		f->remote_fact = known;
		f->remote.s_addr = answer > 1 ? htonl(0xef010100 + answer) : 0;
		break;
	}
}

static bool links_equal(const struct zevpn_link_facts *a, const struct zevpn_link_facts *b)
{
	return a->mac_fact == b->mac_fact && !memcmp(&a->mac, &b->mac, sizeof(a->mac)) &&
	       a->vlan_id_fact == b->vlan_id_fact && a->vlan_id == b->vlan_id &&
	       a->filtering == b->filtering && a->vxlan_mode == b->vxlan_mode &&
	       a->vni_fact == b->vni_fact && a->vni == b->vni &&
	       a->source_fact == b->source_fact &&
	       !memcmp(&a->source, &b->source, sizeof(a->source)) &&
	       a->udp_port_fact == b->udp_port_fact && a->udp_port == b->udp_port &&
	       a->remote_fact == b->remote_fact && a->remote.s_addr == b->remote.s_addr;
}

/* What the table below found, each one over all its rows */
static struct {
	unsigned int steps;
	bool taken, exact, counters, others;
} link_table;

/* A NEW with the facts of told after one with the facts of old */
static void link_row(const struct zevpn_link_facts *old, const struct zevpn_link_facts *told,
		     uint32_t want)
{
	static const struct {
		enum zevpn_dev_op op;
		uint8_t family;
	} no_new[] = {
		{ ZEVPN_DEV_OP_INSTALL, AF_BRIDGE },
		{ ZEVPN_DEV_OP_INSTALL, AF_INET6 },
		{ ZEVPN_DEV_OP_UPDATE, AF_UNSPEC },
	};
	struct zevpn_dev_counters ctr = {};
	struct zevpn_dev_event e = ev_new(1, "a", ZEBRA_IF_VXLAN, 0);
	struct zevpn_dev_out first, out;

	link_table.steps++;
	e.facts = *old;
	first = zevpn_dev_step(false, NULL, 0, ctr, &e);
	e.facts = *told;
	out = zevpn_dev_step(false, &first.record, 0, first.counters, &e);
	link_table.taken = link_table.taken && links_equal(&first.record.facts, old) &&
			   out.has_record && links_equal(&out.record.facts, told);
	link_table.exact = link_table.exact && first.changes == 0 && out.changes == want &&
			   out.dev_class == (want ? ZEVPN_DEV_UPDATED : ZEVPN_DEV_UNCHANGED);
	link_table.counters = link_table.counters &&
			      !memcmp(&out.counters, &first.counters, sizeof(out.counters)) &&
			      out.record.incarnation == first.record.incarnation &&
			      out.record.attachment.number == first.record.attachment.number &&
			      out.action == ZEVPN_DEV_ACT_NONE;
	for (size_t i = 0; i < array_size(no_new); i++) {
		e.op = no_new[i].op;
		e.family = no_new[i].family;
		out = zevpn_dev_step(false, &first.record, 0, first.counters, &e);
		link_table.others = link_table.others && out.changes == 0 &&
				    out.dev_class == ZEVPN_DEV_IGNORED &&
				    links_equal(&out.record.facts, old);
	}
}

static uint32_t link_want(enum link_fact fact, int old, int told)
{
	return old == told ? 0 : link_facts_of[fact].flag;
}

/* Every pair of facts, each with every old answer and every told one */
static void link_pair(enum link_fact a, enum link_fact b)
{
	int na = link_facts_of[a].answers, nb = link_facts_of[b].answers;

	for (int i = 0; i < na * na * nb * nb; i++) {
		int old_a = i % na, told_a = i / na % na;
		int old_b = i / (na * na) % nb, told_b = i / (na * na * nb);
		struct zevpn_link_facts old = {}, told = {};

		answer_set(&old, a, old_a);
		answer_set(&old, b, old_b);
		answer_set(&told, a, told_a);
		answer_set(&told, b, told_b);
		link_row(&old, &told, link_want(a, old_a, told_a) | link_want(b, old_b, told_b));
	}
}

static void link_facts_table(void)
{
	unsigned int singles = 0, pairs = 0, want_singles = 0, want_pairs = 0;
	struct zevpn_link_facts all = {}, none = {};
	struct zevpn_dev_counters ctr = {};
	struct zevpn_dev_event e;
	struct zevpn_dev_out first, out;
	uint32_t every = 0;

	link_table.taken = link_table.exact = link_table.counters = link_table.others = true;
	for (enum link_fact f = 0; f < NLINK_FACTS; f++) {
		int n = link_facts_of[f].answers;

		want_singles += n * n;
		for (int old = 0; old < n; old++)
			for (int told = 0; told < n; told++) {
				struct zevpn_link_facts o = {}, t = {};

				answer_set(&o, f, old);
				answer_set(&t, f, told);
				link_row(&o, &t, link_want(f, old, told));
			}
	}
	singles = link_table.steps;
	check("link facts: each told answer replaces each old one, unknown too", link_table.taken);
	check("link facts: a changed answer sets its own flag and no other, the class updated",
	      link_table.exact);
	for (enum link_fact a = 0; a < NLINK_FACTS; a++)
		for (enum link_fact b = a + 1; b < NLINK_FACTS; b++) {
			int na = link_facts_of[a].answers, nb = link_facts_of[b].answers;

			want_pairs += na * na * nb * nb;
			link_pair(a, b);
		}
	pairs = link_table.steps - singles;
	printf("link facts: %u single steps, %u steps of pairs\n", singles, pairs);
	check("link facts: two facts that change together set exactly their two flags",
	      link_table.taken && link_table.exact);
	check("link facts: the table has every row: 134 single ones and 7609 of pairs",
	      singles == 134 && pairs == 7609 && singles == want_singles && pairs == want_pairs);
	check("link facts: a change of facts gives no number and touches no other record",
	      link_table.counters);
	check("link facts: another family and a queued update change none of them",
	      link_table.others);

	/* every fact at once with the name, the kind and the master */
	for (enum link_fact f = 0; f < NLINK_FACTS; f++) {
		answer_set(&all, f, 2);
		every |= link_facts_of[f].flag;
	}
	e = ev_new(1, "a", ZEBRA_IF_VXLAN, 0);
	e.typed_link_read = true;
	e.facts = all;
	first = zevpn_dev_step(false, NULL, 0, ctr, &e);
	e = ev_new(1, "b", ZEBRA_IF_DUMMY, 2);
	out = zevpn_dev_step(false, &first.record, 0, first.counters, &e);
	check("link facts: a NEW that says none of them makes all unknown, beside a higher class",
	      out.changes == (every | ZEVPN_DEV_CHG_NAME | ZEVPN_DEV_CHG_KIND |
			      ZEVPN_DEV_CHG_ATTACHMENT) &&
		      out.dev_class == ZEVPN_DEV_ATTACHMENT &&
		      links_equal(&out.record.facts, &none));

	/* the attachment's counter at its end: the facts stay too */
	first.counters.attachment = INT64_MAX;
	out = zevpn_dev_step(false, &first.record, 0, first.counters, &e);
	check("link facts: an exhausted NEW leaves every fact",
	      out.dev_class == ZEVPN_DEV_EXHAUSTED && out.changes == 0 &&
		      links_equal(&out.record.facts, &all));
}

static int count_class(const struct applied *ap, enum zevpn_dev_class c)
{
	return ap->out.dev_class == c;
}

static void sequences(void)
{
	struct table t;
	struct applied ap;
	int64_t number, inc;
	bool ok;

	/* an unseen port, an unknown delete of its master, a make there */
	memset(&t, 0, sizeof(t));
	drive_new(&t, 1, "port", ZEBRA_IF_DUMMY, 2);
	ok = t.rec[1].attachment.state == ZEVPN_MASTER_UNSEEN;
	number = t.rec[1].attachment.number;
	ap = drive_del(&t, 2);
	ok = ok && count_class(&ap, ZEVPN_DEV_UNKNOWN_DELETE) && ap.lost == 1 &&
	     t.rec[1].attachment.state == ZEVPN_MASTER_LOST;
	ap = drive_new(&t, 2, "br", ZEBRA_IF_BRIDGE, 0);
	ok = ok && count_class(&ap, ZEVPN_DEV_MADE) && ap.bound == 0 && ap.visits == 0 &&
	     t.rec[1].attachment.state == ZEVPN_MASTER_LOST &&
	     t.rec[1].attachment.number == number;
	ap = drive_new(&t, 1, "port", ZEBRA_IF_DUMMY, 2);
	ok = ok && count_class(&ap, ZEVPN_DEV_ATTACHMENT) &&
	     t.rec[1].attachment.state == ZEVPN_MASTER_BOUND &&
	     t.rec[1].attachment.incarnation == t.rec[2].incarnation &&
	     t.rec[1].attachment.number > number;
	check("sequence: a port unseen to a master deleted unknown stays lost at the make, its own NEW binds",
	      ok);

	/* an unseen port moves, then detaches, before its master comes */
	memset(&t, 0, sizeof(t));
	drive_new(&t, 1, "port", ZEBRA_IF_DUMMY, 2);
	ap = drive_new(&t, 1, "port", ZEBRA_IF_DUMMY, 3);
	ok = count_class(&ap, ZEVPN_DEV_ATTACHMENT) && t.rev[2] == 0 && t.rev[3] == 1u << 1;
	ap = drive_new(&t, 1, "port", ZEBRA_IF_DUMMY, 0);
	ok = ok && count_class(&ap, ZEVPN_DEV_ATTACHMENT) && t.rev[3] == 0 &&
	     t.rec[1].attachment.state == ZEVPN_MASTER_NONE;
	ap = drive_new(&t, 2, "br2", ZEBRA_IF_BRIDGE, 0);
	ok = ok && ap.visits == 0;
	ap = drive_new(&t, 3, "br3", ZEBRA_IF_BRIDGE, 0);
	ok = ok && ap.visits == 0 && t.rec[1].attachment.state == ZEVPN_MASTER_NONE;
	check("sequence: an unseen port that moves or detaches is not bound by its old master's make",
	      ok);

	/* port before bridge: bound at the make with its number */
	memset(&t, 0, sizeof(t));
	drive_new(&t, 1, "port", ZEBRA_IF_DUMMY, 2);
	number = t.rec[1].attachment.number;
	ap = drive_new(&t, 2, "br", ZEBRA_IF_BRIDGE, 0);
	ok = ap.bound == 1 && t.rec[1].attachment.state == ZEVPN_MASTER_BOUND &&
	     t.rec[1].attachment.incarnation == t.rec[2].incarnation &&
	     t.rec[1].attachment.number == number;
	/* the master deleted and made again: still bound to the old one, until the port's NEW */
	inc = t.rec[2].incarnation;
	drive_del(&t, 2);
	ok = ok && t.rec[1].attachment.state == ZEVPN_MASTER_BOUND &&
	     t.rec[1].attachment.incarnation == inc;
	ap = drive_new(&t, 2, "br", ZEBRA_IF_BRIDGE, 0);
	ok = ok && ap.bound == 0 && t.rec[1].attachment.incarnation == inc &&
	     t.rec[2].incarnation > inc;
	ap = drive_new(&t, 1, "port", ZEBRA_IF_DUMMY, 2);
	ok = ok && count_class(&ap, ZEVPN_DEV_ATTACHMENT) &&
	     ap.out.changes == ZEVPN_DEV_CHG_ATTACHMENT &&
	     t.rec[1].attachment.incarnation == t.rec[2].incarnation &&
	     t.rec[1].attachment.number > number;
	check("sequence: a bound port keeps its master's ended incarnation until its own NEW", ok);

	/* a move between two masters of a kind zebra does not know */
	memset(&t, 0, sizeof(t));
	drive_new(&t, 2, "team2", ZEBRA_IF_OTHER, 0);
	drive_new(&t, 3, "team3", ZEBRA_IF_OTHER, 0);
	{
		struct zevpn_dev_event e = ev_new(1, "port", ZEBRA_IF_DUMMY, 2);

		e.slave_type = ZEBRA_IF_SLAVE_OTHER;
		drive(&t, &e);
		number = t.rec[1].attachment.number;
		e.master = 3;
		ap = drive(&t, &e);
	}
	ok = count_class(&ap, ZEVPN_DEV_ATTACHMENT) && t.rec[1].attachment.master == 3 &&
	     t.rec[1].attachment.incarnation == t.rec[3].incarnation &&
	     t.rec[1].attachment.number > number;
	check("sequence: a move between two masters of an unknown kind is an attachment change",
	      ok);

	/* rename, kind and master change at once */
	memset(&t, 0, sizeof(t));
	drive_new(&t, 2, "br", ZEBRA_IF_BRIDGE, 0);
	drive_new(&t, 1, "a", ZEBRA_IF_DUMMY, 0);
	inc = t.rec[1].incarnation;
	ap = drive_new(&t, 1, "b", ZEBRA_IF_VLAN, 2);
	ok = count_class(&ap, ZEVPN_DEV_ATTACHMENT) &&
	     ap.out.changes ==
		     (ZEVPN_DEV_CHG_ATTACHMENT | ZEVPN_DEV_CHG_KIND | ZEVPN_DEV_CHG_NAME) &&
	     t.rec[1].incarnation == inc && !strcmp(t.rec[1].name, "b");
	ap = drive_new(&t, 1, "c", ZEBRA_IF_DUMMY, 2);
	ok = ok && count_class(&ap, ZEVPN_DEV_KIND) &&
	     ap.out.changes == (ZEVPN_DEV_CHG_KIND | ZEVPN_DEV_CHG_NAME);
	ap = drive_new(&t, 1, "d", ZEBRA_IF_DUMMY, 2);
	ok = ok && count_class(&ap, ZEVPN_DEV_RENAMED) && ap.out.changes == ZEVPN_DEV_CHG_NAME;
	check("sequence: rename, kind and master change at once set every flag, the class the highest",
	      ok);

	/* every ignored combination, with and without a record */
	ok = true;
	for (int with = 0; with < 2; with++) {
		static const struct {
			enum zevpn_dev_op op;
			uint8_t family;
		} ignored[] = {
			{ ZEVPN_DEV_OP_INSTALL, AF_BRIDGE }, { ZEVPN_DEV_OP_DELETE, AF_BRIDGE },
			{ ZEVPN_DEV_OP_UPDATE, AF_BRIDGE },  { ZEVPN_DEV_OP_INSTALL, AF_INET6 },
			{ ZEVPN_DEV_OP_DELETE, AF_INET6 },   { ZEVPN_DEV_OP_UPDATE, AF_INET6 },
			{ ZEVPN_DEV_OP_UPDATE, AF_UNSPEC },
		};

		memset(&t, 0, sizeof(t));
		if (with)
			drive_new(&t, 1, "a", ZEBRA_IF_DUMMY, 0);
		for (size_t i = 0; i < array_size(ignored); i++) {
			struct table before = t;
			struct zevpn_dev_event e = ev_new(1, "b", ZEBRA_IF_BRIDGE, 2);

			e.op = ignored[i].op;
			e.family = ignored[i].family;
			ap = drive(&t, &e);
			ok = ok && count_class(&ap, ZEVPN_DEV_IGNORED) && tables_equal(&t, &before);
		}
	}
	check("sequence: every other family and every queued update is ignored and changes nothing",
	      ok);

	/* index 0, a negative master, self-master: invalid and nothing changed */
	memset(&t, 0, sizeof(t));
	drive_new(&t, 1, "a", ZEBRA_IF_DUMMY, 0);
	{
		struct table before = t;

		ok = count_class((ap = drive_new(&t, 0, "z", ZEBRA_IF_DUMMY, 0), &ap),
				 ZEVPN_DEV_INVALID);
		ok = ok && count_class((ap = drive_new(&t, -1, "z", ZEBRA_IF_DUMMY, 0), &ap),
				       ZEVPN_DEV_INVALID);
		ok = ok && count_class((ap = drive_del(&t, 0), &ap), ZEVPN_DEV_INVALID);
		ok = ok && count_class((ap = drive_new(&t, 1, "b", ZEBRA_IF_DUMMY, -5), &ap),
				       ZEVPN_DEV_INVALID);
		ok = ok && count_class((ap = drive_new(&t, 1, "b", ZEBRA_IF_DUMMY, 1), &ap),
				       ZEVPN_DEV_INVALID);
		ok = ok && count_class((ap = drive_new(&t, 2, "b", ZEBRA_IF_DUMMY, 2), &ap),
				       ZEVPN_DEV_INVALID);
		ok = ok && ap.out.changes == 0 && tables_equal(&t, &before);
	}
	check("sequence: index 0 or below, a negative master and self-master are invalid and change nothing",
	      ok);

	/* two terminates */
	ap = drive_terminate(&t);
	ok = ap.terminate_action == ZEVPN_DEV_ACT_CLEAR_TABLE && !t.has[1] && t.terminated;
	ap = drive_terminate(&t);
	ok = ok && ap.terminate_action == ZEVPN_DEV_ACT_NONE;
	ap = drive_new(&t, 1, "a", ZEBRA_IF_DUMMY, 0);
	ok = ok && count_class(&ap, ZEVPN_DEV_REFUSED) && !t.has[1];
	check("sequence: terminate clears the table once, every event after it is refused", ok);

	/* the start dump's NEW, then an identical live NEW */
	memset(&t, 0, sizeof(t));
	{
		struct zevpn_dev_event e = ev_new(1, "a", ZEBRA_IF_DUMMY, 0);

		e.startup = true;
		drive(&t, &e);
		e.startup = false;
		ap = drive(&t, &e);
	}
	ok = count_class(&ap, ZEVPN_DEV_UNCHANGED) && ap.out.changes == 0 &&
	     t.rec[1].made_at_startup;
	check("sequence: a dump NEW then an identical live NEW is unchanged, made at startup stays",
	      ok);
}

int main(void)
{
	make_events();
	explore();
	counter_end();
	facts_table();
	link_facts_table();
	sequences();
	return failed;
}
