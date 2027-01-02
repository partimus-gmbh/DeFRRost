// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Who holds an incoming label among FECs (zebra/zebra_fec_label.c).
 *
 * Four FECs and the facts that decide what they want: A's configured
 * binding and its client's label, B's client's label, C's client's label
 * index (its label derived from the global label block), D's configured
 * binding, and the start of the global label block. Each event sets one
 * fact. Every order of up to four events is walked, settled after each
 * event and settled once after all of them (one commit), and after every
 * settle:
 *
 * - each FEC holds what the rule gives for the facts, computed here from
 *   the facts alone, so FECs hold the same for every order of events that
 *   ends in the same facts;
 * - the forwarding of each label is the forwarding of the FECs that hold
 *   it, nothing else (a retire takes all forwarding of its label, as
 *   zebra's does);
 * - the clients of each FEC were told the label it holds.
 *
 * The rule for each pair of kinds is checked by name before that.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/printfrr.h"
#include "zebra/zebra_fec_label.h"

#define NONE MPLS_INVALID_LABEL

/* the labels of the cases */
#define K 100
#define L 200
#define M 300
#define N 400
/* a label index of 0: the label is the global block's start */

enum fec { A, B, C, D, FECS };
static const char *const fec_name[FECS] = { "A", "B", "C", "D" };

struct facts {
	mpls_label_t a_configured, a_client, b_client;
	bool c_index;
	mpls_label_t block_start;
	mpls_label_t d_configured;
};

static const struct facts no_facts = {
	.a_configured = NONE,
	.a_client = NONE,
	.b_client = NONE,
	.block_start = L,
	.d_configured = NONE,
};

struct world {
	struct fec_label_book book;
	struct fec_label_owner owner[FECS];
	bool present[FECS];
	/* the label each FEC's clients were told */
	mpls_label_t told[FECS];
	/* the FECs that forward at label 100 * i, a bit per FEC */
	unsigned int forward[5];
	struct facts facts;
};

static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

static enum fec fec_of(struct world *w, struct fec_label_owner *owner)
{
	return owner - w->owner;
}

static unsigned int *forwarding(struct world *w, mpls_label_t label)
{
	assert(label % 100 == 0 && label / 100 < array_size(w->forward));
	return &w->forward[label / 100];
}

/* a label with forwarding of its own */
static bool forwards(mpls_label_t label)
{
	return label != NONE && label != MPLS_LABEL_IMPLICIT_NULL;
}

static void op_retire(struct fec_label_owner *owner, mpls_label_t label, void *arg)
{
	if (forwards(label))
		*forwarding(arg, label) = 0;
}

static void op_take(struct fec_label_owner *owner, mpls_label_t before, mpls_label_t label,
		    void *arg)
{
	struct world *w = arg;

	w->told[fec_of(w, owner)] = label;
	if (forwards(label))
		*forwarding(w, label) |= 1u << fec_of(w, owner);
}

static void op_reinstall(struct fec_label_owner *owner, mpls_label_t label, void *arg)
{
	struct world *w = arg;

	*forwarding(w, label) |= 1u << fec_of(w, owner);
}

static void op_dropped(struct fec_label_owner *owner, void *arg)
{
	struct world *w = arg;
	enum fec f = fec_of(w, owner);

	w->present[f] = false;
	w->told[f] = NONE;
	fec_label_owner_init(owner);
}

static const struct fec_label_ops ops = {
	.retire = op_retire,
	.take = op_take,
	.reinstall = op_reinstall,
	.dropped = op_dropped,
};

static void world_init(struct world *w)
{
	int f;

	memset(w, 0, sizeof(*w));
	fec_label_book_init(&w->book);
	for (f = 0; f < FECS; f++) {
		fec_label_owner_init(&w->owner[f]);
		w->told[f] = NONE;
	}
	w->facts = no_facts;
}

static void world_fini(struct world *w)
{
	fec_label_book_fini(&w->book);
}

/* What each FEC wants for facts */
static struct fec_label_want wanted(const struct facts *facts, enum fec f)
{
	struct fec_label_want want = { NONE, NONE };

	switch (f) {
	case A:
		want.configured = facts->a_configured;
		want.client = facts->a_client;
		break;
	case B:
		want.client = facts->b_client;
		break;
	case C:
		if (facts->c_index)
			want.client = facts->block_start;
		break;
	case D:
		want.configured = facts->d_configured;
		break;
	case FECS:
		break;
	}
	return want;
}

/* Tell the book what f wants now, as zebra does: a FEC that wants nothing goes */
static void world_want(struct world *w, enum fec f)
{
	struct fec_label_want want = wanted(&w->facts, f);

	if (want.configured == NONE && want.client == NONE) {
		if (w->present[f])
			fec_label_drop(&w->book, &w->owner[f]);
		return;
	}
	w->present[f] = true;
	fec_label_want(&w->book, &w->owner[f], &want);
}

static void world_settle(struct world *w)
{
	fec_label_settle(&w->book, &ops, w);
}

/*
 * The rule, from the facts alone: a FEC without a binding holds its
 * clients' label. A binding holds its label when no FEC without a binding
 * wants it and no other binding has it. A waiting binding's FEC holds its
 * clients' label unless that is the binding's own or a binding holds it.
 */
static mpls_label_t rule(const struct facts *facts, enum fec f)
{
	struct fec_label_want want[FECS];
	int g, unbound, bound;
	mpls_label_t c, r;

	for (g = 0; g < FECS; g++)
		want[g] = wanted(facts, g);

	c = want[f].configured;
	r = want[f].client;
	if (c == NONE)
		return r;
	for (int pass = 0; pass < 2; pass++) {
		mpls_label_t label = pass == 0 ? c : r;
		bool binding_holds;

		if (pass == 1 && (r == NONE || r == c))
			return NONE;
		if (label < MPLS_LABEL_UNRESERVED_MIN)
			return label;
		unbound = bound = 0;
		for (g = 0; g < FECS; g++) {
			if (want[g].configured == NONE && want[g].client == label)
				unbound++;
			if (want[g].configured == label)
				bound++;
		}
		binding_holds = unbound == 0 && bound == 1;
		if (pass == 0 && binding_holds)
			return c;
		if (pass == 1)
			return binding_holds ? NONE : r;
	}
	return NONE;
}

/* After a settle: holders, forwarding and what clients were told are the rule's */
static bool world_right(struct world *w, const char *what)
{
	unsigned int want_forward[5] = {};
	bool ok = true;
	int f;

	for (f = 0; f < FECS; f++) {
		mpls_label_t want = rule(&w->facts, f);
		mpls_label_t held = w->present[f] ? w->owner[f].held : NONE;

		if (held != want) {
			fprintf(stderr, "  %s: %s holds %u, the rule gives %u\n", what,
				fec_name[f], held, want);
			ok = false;
		}
		if (w->told[f] != want) {
			fprintf(stderr, "  %s: %s's clients were told %u, it holds %u\n", what,
				fec_name[f], w->told[f], want);
			ok = false;
		}
		if (forwards(want))
			want_forward[want / 100] |= 1u << f;
	}
	for (f = 0; f < (int)array_size(w->forward); f++) {
		if (w->forward[f] != want_forward[f]) {
			fprintf(stderr, "  %s: label %u forwards for FECs 0x%x, not 0x%x\n", what,
				f * 100, w->forward[f], want_forward[f]);
			ok = false;
		}
	}
	return ok;
}

/* The events: each sets one fact */
struct event {
	const char *name;
	void (*set)(struct facts *facts, mpls_label_t value);
	mpls_label_t value;
	/* the FECs whose wants it changes */
	unsigned int fecs;
};

static void set_a_configured(struct facts *facts, mpls_label_t v)
{
	facts->a_configured = v;
}

static void set_a_client(struct facts *facts, mpls_label_t v)
{
	facts->a_client = v;
}

static void set_b_client(struct facts *facts, mpls_label_t v)
{
	facts->b_client = v;
}

static void set_c_index(struct facts *facts, mpls_label_t v)
{
	facts->c_index = v;
}

static void set_block(struct facts *facts, mpls_label_t v)
{
	facts->block_start = v;
}

static void set_d_configured(struct facts *facts, mpls_label_t v)
{
	facts->d_configured = v;
}

#define BIT(f) (1u << (f))

static const struct event events[] = {
	{ "A configured none", set_a_configured, NONE, BIT(A) },
	{ "A configured L", set_a_configured, L, BIT(A) },
	{ "A configured M", set_a_configured, M, BIT(A) },
	{ "A's client none", set_a_client, NONE, BIT(A) },
	{ "A's client K", set_a_client, K, BIT(A) },
	{ "A's client L", set_a_client, L, BIT(A) },
	{ "B's client none", set_b_client, NONE, BIT(B) },
	{ "B's client L", set_b_client, L, BIT(B) },
	{ "B's client M", set_b_client, M, BIT(B) },
	{ "C's index gone", set_c_index, false, BIT(C) },
	{ "C's index 0", set_c_index, true, BIT(C) },
	{ "block at L", set_block, L, BIT(C) },
	{ "block at M", set_block, M, BIT(C) },
	{ "block at N", set_block, N, BIT(C) },
	{ "D configured none", set_d_configured, NONE, BIT(D) },
	{ "D configured K", set_d_configured, K, BIT(D) },
	{ "D configured M", set_d_configured, M, BIT(D) },
};

static void apply(struct world *w, const struct event *e)
{
	int f;

	e->set(&w->facts, e->value);
	for (f = 0; f < FECS; f++)
		if (e->fecs & BIT(f))
			world_want(w, f);
}

#define DEPTH 4

/*
 * Every sequence of DEPTH events, settled after each event and settled
 * once at the end; the first sequence that fails is printed.
 */
static bool every_order(void)
{
	size_t n = array_size(events), seq[DEPTH], total = 1, i, k, s;
	struct world w;
	char what[256];
	bool ok = true;

	for (k = 0; k < DEPTH; k++)
		total *= n;
	for (s = 0; s < total && ok; s++) {
		size_t code = s;

		for (k = 0; k < DEPTH; k++, code /= n)
			seq[k] = code % n;

		for (int once = 0; once < 2 && ok; once++) {
			world_init(&w);
			for (k = 0; k < DEPTH && ok; k++) {
				apply(&w, &events[seq[k]]);
				if (once && k < DEPTH - 1)
					continue;
				world_settle(&w);
				what[0] = 0;
				for (i = 0; i <= k; i++)
					snprintfrr(what + strlen(what), sizeof(what) - strlen(what),
						   "%s%s", i ? ", " : (once ? "one settle: " : ""),
						   events[seq[i]].name);
				ok = world_right(&w, what);
			}
			world_fini(&w);
		}
	}
	return ok;
}

/*
 * A named case: the first alone events of names settled one by one, the
 * rest in one settle, and the holders after.
 */
static bool events_hold(const char *const *names, size_t count, size_t alone,
			const mpls_label_t want[FECS])
{
	struct world w;
	bool ok = true;
	size_t i, e;
	int f;

	world_init(&w);
	for (i = 0; i < count; i++) {
		for (e = 0; e < array_size(events); e++)
			if (strmatch(events[e].name, names[i]))
				break;
		assert(e < array_size(events));
		apply(&w, &events[e]);
		if (i < alone || i == count - 1)
			world_settle(&w);
	}
	ok = world_right(&w, names[count - 1]);
	for (f = 0; f < FECS; f++) {
		mpls_label_t held = w.present[f] ? w.owner[f].held : NONE;

		if (held != want[f]) {
			fprintf(stderr, "  %s holds %u, %u wanted\n", fec_name[f], held, want[f]);
			ok = false;
		}
	}
	world_fini(&w);
	return ok;
}

/* each event settled alone */
#define EACH ((size_t)-1)

#define HOLD(alone, a, b, c, d, ...)                                                              \
	({                                                                                        \
		const char *const names_[] = { __VA_ARGS__ };                                     \
		const mpls_label_t want_[FECS] = { a, b, c, d };                                  \
		events_hold(names_, array_size(names_), alone, want_);                            \
	})

/* A swap and a rotation of bindings, in one settle, in every order of the wants */
static bool bindings_move(int count)
{
	const mpls_label_t labels[3] = { K, L, M };
	struct world w;
	int order[3], perm, i, j;
	bool ok = true;

	for (perm = 0; perm < 6; perm++) {
		/* the order of the wants of the move */
		order[0] = perm / 2 % 3;
		order[1] = (order[0] + 1 + perm % 2) % 3;
		order[2] = 3 - order[0] - order[1];
		if (count == 2 && order[0] == 2)
			continue;

		world_init(&w);
		/* the bindings at the start: FEC i on labels[i] */
		for (i = 0; i < count; i++) {
			struct fec_label_want want = { labels[i], NONE };

			fec_label_owner_init(&w.owner[i]);
			w.present[i] = true;
			fec_label_want(&w.book, &w.owner[i], &want);
		}
		world_settle(&w);
		/* the move: FEC i takes the label of FEC i + 1 */
		for (j = 0; j < 3; j++) {
			struct fec_label_want want = { NONE, NONE };

			i = order[j];
			if (i >= count)
				continue;
			want.configured = labels[(i + 1) % count];
			fec_label_want(&w.book, &w.owner[i], &want);
		}
		world_settle(&w);
		for (i = 0; i < count; i++) {
			mpls_label_t label = labels[(i + 1) % count];

			if (w.owner[i].held != label || w.told[i] != label ||
			    *forwarding(&w, label) != BIT(i)) {
				fprintf(stderr,
					"  move of %d, order %d %d %d: FEC %d holds %u, told %u, label %u forwards for 0x%x\n",
					count, order[0], order[1], order[2], i, w.owner[i].held,
					w.told[i], label, *forwarding(&w, label));
				ok = false;
			}
		}
		world_fini(&w);
	}
	return ok;
}

int main(int argc, char **argv)
{
	check("configured against registered: the client's FEC holds the label, the binding then",
	      HOLD(EACH, NONE, L, NONE, NONE, "B's client L", "A configured L") &&
		      HOLD(EACH, NONE, L, NONE, NONE, "A configured L", "B's client L") &&
		      HOLD(EACH, L, NONE, NONE, NONE, "A configured L", "B's client L",
			   "B's client none"));
	check("configured against index-derived: the index's FEC holds the label, moved by the block",
	      HOLD(EACH, NONE, NONE, L, NONE, "C's index 0", "A configured L") &&
		      HOLD(EACH, NONE, NONE, L, NONE, "A configured L", "C's index 0") &&
		      HOLD(EACH, L, NONE, N, NONE, "A configured L", "C's index 0", "block at N") &&
		      HOLD(EACH, NONE, NONE, L, NONE, "block at N", "C's index 0",
			   "A configured L", "block at L"));
	check("configured against configured: neither binding holds the label",
	      HOLD(EACH, NONE, NONE, NONE, NONE, "A configured M", "D configured M") &&
		      HOLD(EACH, NONE, NONE, NONE, NONE, "D configured M", "A configured M") &&
		      HOLD(EACH, NONE, NONE, NONE, M, "A configured M", "D configured M",
			   "A configured none"));
	check("registered against index-derived: both hold the label",
	      HOLD(EACH, NONE, L, L, NONE, "B's client L", "C's index 0") &&
		      HOLD(EACH, NONE, L, L, NONE, "C's index 0", "B's client L"));
	check("a waiting binding keeps its client's label, unless a binding holds that one",
	      HOLD(EACH, K, L, NONE, NONE, "A's client K", "B's client L", "A configured L") &&
		      HOLD(EACH, NONE, L, NONE, K, "A's client K", "B's client L",
			   "A configured L", "D configured K") &&
		      HOLD(EACH, NONE, L, NONE, NONE, "A's client L", "B's client L",
			   "A configured L"));
	check("a binding takes its label in the settle its holder lets it go",
	      HOLD(2, L, NONE, NONE, NONE, "B's client L", "A configured L", "B's client none") &&
		      HOLD(2, L, NONE, M, NONE, "C's index 0", "A configured L", "block at M"));
	check("a swap of two bindings in one settle, both orders", bindings_move(2));
	check("a rotation of three bindings in one settle, every order", bindings_move(3));
	check("a binding and an index-derived label swap with the block in one settle",
	      HOLD(2, L, NONE, M, NONE, "C's index 0", "A configured M", "A configured L",
		   "block at M"));
	check("every order of up to four events, settled after each and once", every_order());

	return failed;
}
