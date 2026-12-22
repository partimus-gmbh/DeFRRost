// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 *
 * The association of a BGP instance with zebra and the requests of its
 * next-hop cache entries (bgpd/bgp_zebra_assoc.h):
 * - the transition over its abstract domain. The states are NONE and
 *   ENDED with 0 to 3 holders of the request in hand, LIVING with 0 to 3
 *   holders and the request sent or not. Every state by every event,
 *   context and result, and every sequence of two inputs from each state;
 *   the second runs from the state the first reached, so a hold at 3 is
 *   followed to 4 and 5. What a step does depends only on none, one or
 *   more holders;
 * - the same rows with one wrong transition each: the check of a row has
 *   to refuse it;
 * - the question of an entry, over every combination of its facts;
 * - the entries an answer reaches, over every kind of entry and color,
 *   against a selection by lookups;
 * - what an entry does when it asks, over every combination of what it
 *   holds, what it asks, where it is tracked and its mark, with the mark
 *   after each result;
 * - the messages, the ids and the table of requests with concrete values,
 *   by example;
 * - the cancellation over zero to three requests, each sent or not, two
 *   of them for one prefix: every vector of send results up to a first
 *   failure;
 * - the answer check;
 * - an event about one request without its question.
 */
#ifdef NDEBUG
#undef NDEBUG
#endif
#include <zebra.h>

#include <sys/wait.h>

#include "lib/zclient.h"

#include "bgpd/bgp_zebra_assoc.h"

static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

static const char *const state_names[] = {
	[BGP_ZEBRA_ASSOC_NONE] = "none",
	[BGP_ZEBRA_ASSOC_LIVING] = "living",
	[BGP_ZEBRA_ASSOC_ENDED] = "ended",
};

static const char *const ev_names[] = {
	[BGP_ZA_OPEN] = "open",
	[BGP_ZA_HOLD] = "hold",
	[BGP_ZA_REGISTER] = "register",
	[BGP_ZA_RELEASE] = "release",
	[BGP_ZA_UNREGISTER] = "unregister",
	[BGP_ZA_ID_CHANGE] = "id change",
	[BGP_ZA_INSTANCE_END] = "instance end",
	[BGP_ZA_CONN_DOWN] = "connection down",
	[BGP_ZA_CONN_UP] = "connection up",
};

/* ------------------------------------------------------------------ */
/* the transition                                                     */
/* ------------------------------------------------------------------ */

#define NAT  16
#define NCTX 16

/* 0 to 3 NONE by holders, 4 to 7 ENDED, 8 to 15 LIVING by holders and sent */
static struct bgp_zebra_assoc_at at_nr(unsigned int n)
{
	struct bgp_zebra_assoc_at at = {};

	if (n >= 8) {
		at.state = BGP_ZEBRA_ASSOC_LIVING;
		at.holders = (n - 8) / 2;
		at.sent = n % 2;
	} else {
		at.state = n >= 4 ? BGP_ZEBRA_ASSOC_ENDED : BGP_ZEBRA_ASSOC_NONE;
		at.holders = n % 4;
	}
	return at;
}

static struct bgp_zebra_assoc_ctx ctx_of(unsigned int bits)
{
	struct bgp_zebra_assoc_ctx ctx = {
		.connected = !!(bits & 1),
		.known = !!(bits & 2),
		.named = !!(bits & 4),
		.same_record = !!(bits & 8),
	};

	return ctx;
}

static bool living(const struct bgp_zebra_assoc_at *at)
{
	return at->state == BGP_ZEBRA_ASSOC_LIVING;
}

static bool is_end(enum bgp_zebra_assoc_event ev)
{
	return ev == BGP_ZA_ID_CHANGE || ev == BGP_ZA_INSTANCE_END || ev == BGP_ZA_CONN_DOWN ||
	       ev == BGP_ZA_CONN_UP;
}

static bool is_cancellation(enum bgp_zebra_assoc_event ev)
{
	return ev == BGP_ZA_ID_CHANGE || ev == BGP_ZA_INSTANCE_END;
}

/* the transition under test; a wrong one takes the place of either half */
struct transition {
	enum bgp_zebra_assoc_decision (*decide)(const struct bgp_zebra_assoc_at *at,
						enum bgp_zebra_assoc_event ev,
						const struct bgp_zebra_assoc_ctx *ctx);
	struct bgp_zebra_assoc_step (*commit)(const struct bgp_zebra_assoc_at *at,
					      enum bgp_zebra_assoc_event ev,
					      const struct bgp_zebra_assoc_ctx *ctx,
					      enum bgp_zebra_assoc_result result);
};

static const struct transition real = { bgp_zebra_assoc_decide, bgp_zebra_assoc_commit };

/* the rows without a meaning */
static bool error_row(const struct bgp_zebra_assoc_at *at, enum bgp_zebra_assoc_event ev,
		      const struct bgp_zebra_assoc_ctx *ctx)
{
	/* an association lives only on an id zebra knows */
	if (living(at) && !ctx->known)
		return true;
	/* it ends once, and opens once per record */
	if (ev == BGP_ZA_OPEN && at->state == BGP_ZEBRA_ASSOC_ENDED)
		return true;
	if (ev == BGP_ZA_OPEN && living(at) && !ctx->same_record)
		return true;
	/* nobody holds what is released, somebody what is unregistered beside its holders */
	if (ev == BGP_ZA_RELEASE && at->holders == 0)
		return true;
	return ev == BGP_ZA_UNREGISTER && at->holders;
}

/* where a message belongs */
static bool sends(const struct bgp_zebra_assoc_at *at, enum bgp_zebra_assoc_event ev,
		  const struct bgp_zebra_assoc_ctx *ctx)
{
	if (!living(at))
		return false;
	if (ev == BGP_ZA_REGISTER || ev == BGP_ZA_UNREGISTER)
		return true;
	if (ev == BGP_ZA_RELEASE)
		return at->holders == 1 && at->sent;
	return is_cancellation(ev) && at->sent && ctx->named;
}

/* the request in hand after an accepted row */
static const char *request_breaks(const struct bgp_zebra_assoc_at *at,
				  enum bgp_zebra_assoc_event ev, enum bgp_zebra_assoc_result r,
				  const struct bgp_zebra_assoc_step *s)
{
	bool went = r == BGP_ZA_OK || r == BGP_ZA_BUFFERED;
	uint32_t holders = at->holders + (ev == BGP_ZA_HOLD) - (ev == BGP_ZA_RELEASE);
	bool sent = at->sent;

	if (s->next.holders != holders)
		return "the count is not the holders before, one more or one less";
	if (s->next.sent && !living(&s->next))
		return "a request is sent outside LIVING";
	if (s->next.sent && !s->next.holders && at->holders)
		return "a sent request survives its last holder";
	if (is_end(ev))
		sent = false;
	else if (ev == BGP_ZA_REGISTER && went)
		sent = true;
	else if ((ev == BGP_ZA_UNREGISTER && went) || (ev == BGP_ZA_RELEASE && !holders))
		sent = false;
	if (s->next.sent != sent)
		return "sent does not follow the messages and the ends";
	return NULL;
}

/* the association after an accepted row */
static const char *assoc_breaks(const struct bgp_zebra_assoc_at *at, enum bgp_zebra_assoc_event ev,
				const struct bgp_zebra_assoc_ctx *ctx,
				const struct bgp_zebra_assoc_step *s)
{
	enum bgp_zebra_assoc_state want = at->state;

	if (s->id_opened != (ev == BGP_ZA_OPEN && at->state == BGP_ZEBRA_ASSOC_NONE &&
			     ctx->connected && ctx->known))
		return "an id opened outside OPEN from NONE while connected and known";
	if (s->id_ended != (is_end(ev) && living(at)))
		return "an id ended outside an end from LIVING";
	if (s->id_opened)
		want = BGP_ZEBRA_ASSOC_LIVING;
	else if (ev == BGP_ZA_INSTANCE_END)
		want = BGP_ZEBRA_ASSOC_ENDED;
	else if (s->id_ended)
		want = BGP_ZEBRA_ASSOC_NONE;
	if (s->next.state != want)
		return "the state does not follow the id";
	return NULL;
}

/*
 * One row: the decision and the commit against the properties of the
 * transition. Returns NULL when they hold, else what broke.
 */
static const char *row_breaks(const struct transition *t, const struct bgp_zebra_assoc_at *at,
			      enum bgp_zebra_assoc_event ev, const struct bgp_zebra_assoc_ctx *ctx,
			      enum bgp_zebra_assoc_result r, struct bgp_zebra_assoc_step *out)
{
	enum bgp_zebra_assoc_decision d = t->decide(at, ev, ctx);
	struct bgp_zebra_assoc_step s = t->commit(at, ev, ctx, r);
	const char *why;

	*out = s;
	if (error_row(at, ev, ctx))
		return d == BGP_ZA_ERROR && s.error ? NULL : "an error row not refused";
	if (d == BGP_ZA_ERROR)
		return "an error outside the error rows";
	if ((d == BGP_ZA_SEND) != sends(at, ev, ctx))
		return "SEND not exactly where it belongs";
	if ((d == BGP_ZA_REFUSE) !=
	    (!living(at) && (ev == BGP_ZA_REGISTER || ev == BGP_ZA_UNREGISTER)))
		return "REFUSE not exactly for a register or unregister outside LIVING";

	/* a result follows its decision */
	if ((d == BGP_ZA_SEND) != (r != BGP_ZA_NOT_SENT))
		return s.error ? NULL : "a result that does not follow its decision accepted";
	if (s.error)
		return "a valid row refused";
	why = request_breaks(at, ev, r, &s);
	return why ? why : assoc_breaks(at, ev, ctx, &s);
}

/* every row of a transition: what broke first, or NULL */
static const char *rows_break(const struct transition *t, unsigned int *rows, bool print)
{
	const char *why = NULL;
	struct bgp_zebra_assoc_step s;

	*rows = 0;
	for (unsigned int n = 0; n < NAT; n++)
		for (int ev = 0; ev < BGP_ZA_EVENT_MAX; ev++)
			for (unsigned int c = 0; c < NCTX; c++)
				for (int r = 0; r < BGP_ZA_RESULT_MAX; r++) {
					struct bgp_zebra_assoc_at at = at_nr(n);
					struct bgp_zebra_assoc_ctx ctx = ctx_of(c);
					const char *w = row_breaks(t, &at, ev, &ctx, r, &s);

					(*rows)++;
					if (!w || why)
						continue;
					why = w;
					if (print)
						printf("  %s, %u holders, sent %d, %s, ctx %u, result %d: %s\n",
						       state_names[at.state], at.holders, at.sent,
						       ev_names[ev], c, r, w);
				}
	return why;
}

/* 16 states x 9 events x 16 contexts x 4 results */
static void every_row(void)
{
	unsigned int rows;
	const char *why = rows_break(&real, &rows, true);

	printf("  %u rows\n", rows);
	check("every state by every event, context and result", !why && rows == 9216);
}

/* one sequence of two inputs, i and j, from at: NULL when it keeps the properties */
static const char *pair_breaks(const struct bgp_zebra_assoc_at *at, unsigned int i, unsigned int j)
{
	struct bgp_zebra_assoc_ctx c1 = ctx_of((i / BGP_ZA_RESULT_MAX) % NCTX);
	struct bgp_zebra_assoc_ctx c2 = ctx_of((j / BGP_ZA_RESULT_MAX) % NCTX);
	int ev1 = i / (NCTX * BGP_ZA_RESULT_MAX), ev2 = j / (NCTX * BGP_ZA_RESULT_MAX);
	int r1 = i % BGP_ZA_RESULT_MAX, r2 = j % BGP_ZA_RESULT_MAX;
	struct bgp_zebra_assoc_step s1, s2;
	const char *w;
	int ids;

	w = row_breaks(&real, at, ev1, &c1, r1, &s1);
	if (w || s1.error)
		return w;
	w = row_breaks(&real, &s1.next, ev2, &c2, r2, &s2);
	if (w || s2.error)
		return w;
	/* the ids living after both: one exactly while LIVING */
	ids = living(at) + s1.id_opened - s1.id_ended + s2.id_opened - s2.id_ended;
	if (ids != (living(&s2.next) ? 1 : 0))
		return "the living ids do not follow the state";
	if (at->state == BGP_ZEBRA_ASSOC_ENDED && s2.next.state != BGP_ZEBRA_ASSOC_ENDED)
		return "ENDED left over two inputs";
	/* a new id starts without a sent request */
	if (s1.id_ended && s2.id_opened && s2.next.sent)
		return "sent carried from one id to the next";
	return NULL;
}

static void every_pair(void)
{
	unsigned long pairs = 0;
	const char *why = NULL, *w;
	unsigned int ninputs = BGP_ZA_EVENT_MAX * NCTX * BGP_ZA_RESULT_MAX;

	for (unsigned int n = 0; n < NAT; n++) {
		struct bgp_zebra_assoc_at at = at_nr(n);

		for (unsigned int i = 0; i < ninputs; i++)
			for (unsigned int j = 0; j < ninputs; j++) {
				pairs++;
				w = pair_breaks(&at, i, j);
				if (w && !why) {
					why = w;
					printf("  from state %u, inputs %u then %u: %s\n", n, i, j,
					       w);
				}
			}
	}
	printf("  %lu sequences\n", pairs);
	check("every sequence of two inputs from every state", !why && pairs == 5308416);
}

/* one wrong transition each */
enum wrong {
	WRONG_HOLD_NOT_COUNTED,
	WRONG_RELEASE_NOT_COUNTED,
	WRONG_END_DROPS_HOLDERS,
	WRONG_END_KEEPS_SENT,
	WRONG_SENT_OUTSIDE_LIVING,
	WRONG_FAILED_IS_SENT,
	WRONG_UNREGISTER_WITH_HOLDERS,
	WRONG_CANCELS_UNSENT,
	WRONG_LAST_RELEASE_STAYS,
	WRONG_OPEN_UNCONNECTED,
	WRONG_ID_SURVIVES,
	WRONG_MAX,
};

static const char *const wrong_names[] = {
	[WRONG_HOLD_NOT_COUNTED] = "a hold adds nothing",
	[WRONG_RELEASE_NOT_COUNTED] = "a release takes nothing",
	[WRONG_END_DROPS_HOLDERS] = "an end drops the holders",
	[WRONG_END_KEEPS_SENT] = "an end keeps sent",
	[WRONG_SENT_OUTSIDE_LIVING] = "a register goes out without a living association",
	[WRONG_FAILED_IS_SENT] = "a failed register counts as sent",
	[WRONG_UNREGISTER_WITH_HOLDERS] = "a release unregisters what others hold",
	[WRONG_CANCELS_UNSENT] = "a cancellation of an unsent request",
	[WRONG_LAST_RELEASE_STAYS] = "a request stays when its last unregister fails",
	[WRONG_OPEN_UNCONNECTED] = "an id opens without a connection",
	[WRONG_ID_SURVIVES] = "an id survives the id change",
};

static enum wrong wrong;

static enum bgp_zebra_assoc_decision wrong_decide(const struct bgp_zebra_assoc_at *at,
						  enum bgp_zebra_assoc_event ev,
						  const struct bgp_zebra_assoc_ctx *ctx)
{
	enum bgp_zebra_assoc_decision d = bgp_zebra_assoc_decide(at, ev, ctx);

	if (wrong == WRONG_SENT_OUTSIDE_LIVING && ev == BGP_ZA_REGISTER && d == BGP_ZA_REFUSE)
		return BGP_ZA_SEND;
	if (wrong == WRONG_UNREGISTER_WITH_HOLDERS && ev == BGP_ZA_RELEASE && at->sent &&
	    d == BGP_ZA_NOTHING)
		return BGP_ZA_SEND;
	if (wrong == WRONG_CANCELS_UNSENT && is_cancellation(ev) && living(at) && ctx->named &&
	    d == BGP_ZA_NOTHING)
		return BGP_ZA_SEND;
	return d;
}

static struct bgp_zebra_assoc_step wrong_commit(const struct bgp_zebra_assoc_at *at,
						enum bgp_zebra_assoc_event ev,
						const struct bgp_zebra_assoc_ctx *ctx,
						enum bgp_zebra_assoc_result r)
{
	struct bgp_zebra_assoc_step s = bgp_zebra_assoc_commit(at, ev, ctx, r);

	if (s.error)
		return s;
	switch (wrong) {
	case WRONG_HOLD_NOT_COUNTED:
		if (ev == BGP_ZA_HOLD)
			s.next.holders = at->holders;
		break;
	case WRONG_RELEASE_NOT_COUNTED:
		if (ev == BGP_ZA_RELEASE)
			s.next.holders = at->holders;
		break;
	case WRONG_END_DROPS_HOLDERS:
		if (s.id_ended)
			s.next.holders = 0;
		break;
	case WRONG_END_KEEPS_SENT:
		if (s.id_ended)
			s.next.sent = at->sent;
		break;
	case WRONG_FAILED_IS_SENT:
		if (ev == BGP_ZA_REGISTER && r == BGP_ZA_FAILED)
			s.next.sent = true;
		break;
	case WRONG_LAST_RELEASE_STAYS:
		if (ev == BGP_ZA_RELEASE && r == BGP_ZA_FAILED)
			s.next.sent = true;
		break;
	case WRONG_OPEN_UNCONNECTED:
		if (ev == BGP_ZA_OPEN && at->state == BGP_ZEBRA_ASSOC_NONE && !ctx->connected) {
			s.next.state = BGP_ZEBRA_ASSOC_LIVING;
			s.id_opened = true;
		}
		break;
	case WRONG_ID_SURVIVES:
		if (ev == BGP_ZA_ID_CHANGE)
			s.id_ended = false;
		break;
	case WRONG_SENT_OUTSIDE_LIVING:
	case WRONG_UNREGISTER_WITH_HOLDERS:
	case WRONG_CANCELS_UNSENT:
	case WRONG_MAX:
		break;
	}
	return s;
}

static void every_wrong_transition(void)
{
	static const struct transition t = { wrong_decide, wrong_commit };
	bool ok = true;
	unsigned int rows;

	for (wrong = 0; wrong < WRONG_MAX; wrong++) {
		const char *why = rows_break(&t, &rows, false);

		printf("  %s: %s\n", wrong_names[wrong], why ? why : "not seen");
		ok = ok && why;
	}
	check("each wrong transition breaks a row", ok);
}

/* ------------------------------------------------------------------ */
/* the entry's functions                                              */
/* ------------------------------------------------------------------ */

static void prefix_of(struct prefix *p, unsigned int n)
{
	memset(p, 0, sizeof(*p));
	p->family = AF_INET;
	p->prefixlen = IPV4_MAX_BITLEN;
	p->u.prefix4.s_addr = htonl(0x0a000000 + n);
}

static struct bgp_nht_question question_of(unsigned int n, bool connected, bool via_default)
{
	struct bgp_nht_question q = {
		.connected = connected,
		.resolve_via_default = via_default,
	};

	prefix_of(&q.prefix, n);
	return q;
}

static bool same_question(const struct bgp_nht_question *a, const struct bgp_nht_question *b)
{
	return prefix_same(&a->prefix, &b->prefix) && a->connected == b->connected &&
	       a->resolve_via_default == b->resolve_via_default;
}

/* 32 rows: an entry with an interface index asks nothing, nor does an unspecified next hop */
static void every_question(void)
{
	struct bgp_nht_question q, want;
	unsigned int rows = 0, asking = 0;
	struct prefix p, net;
	bool ok = true;

	prefix_of(&p, 1);
	for (unsigned int f = 0; f < 32; f++) {
		struct bgp_nht_entry_facts facts = {
			.scoped = f & 1,
			.unspecified = f & 2,
			.import = f & 4,
			.connected = f & 8,
			.exact = f & 16,
		};
		bool asks = bgp_nht_question(&facts, &p, &q);

		rows++;
		asking += asks;
		want = question_of(1, f & 8, f & 16);
		switch (f & 7) {
		case 0: /* a next hop */
		case 4: /* a network */
		case 6: /* the network 0.0.0.0/32 */
			ok = ok && asks && same_question(&q, &want);
			break;
		default:
			ok = ok && !asks;
			break;
		}
	}
	check("the question of an entry, every combination of its facts",
	      ok && rows == 32 && asking == 12);

	/* a network's prefix has host bits only by mistake: the question has none */
	p.prefixlen = 24;
	prefix_of(&net, 0);
	net.prefixlen = 24;
	ok = bgp_nht_question(&(struct bgp_nht_entry_facts){ .import = true }, &p, &q);
	check("a question's prefix is masked", ok && prefix_same(&q.prefix, &net));
}

/* the lookup of one entry in one of the two trees by its color and kind */
static bool found(const struct bgp_nht_taker *e, bool import, uint32_t color, bool gateway)
{
	return e->import == import && e->color == color && e->gateway == gateway;
}

/*
 * 48 rows against the selection by lookups: in the next-hop tree the
 * answer's color as a next hop and as a gateway, in the import tree the
 * answer's color, and for a colorless answer every colored entry of the
 * next-hop tree.
 */
static void every_taker(void)
{
	static const uint32_t colors[] = { 0, 10, 20 };
	unsigned int rows = 0, taken = 0;
	bool ok = true;

	for (unsigned int f = 0; f < 8; f++)
		for (size_t c = 0; c < array_size(colors); c++)
			for (size_t a = 0; a < 2; a++) {
				struct bgp_nht_taker e = {
					.same_question = f & 1,
					.import = f & 2,
					.gateway = f & 4,
					.color = colors[c],
				};
				uint32_t color = colors[a];
				bool want = found(&e, false, color, false) ||
					    found(&e, false, color, true) ||
					    found(&e, true, color, false) ||
					    (color == 0 && !e.import && e.color != 0);
				bool takes = bgp_nht_answer_takes(&e, color);

				rows++;
				taken += takes;
				if (takes != (e.same_question && want))
					ok = false;
			}
	check("the entries an answer reaches, every kind and color",
	      ok && rows == 48 && taken == 10);
}

/* the 14 rows of an entry that asks, each with the mark after every result */
static void every_ask(void)
{
	static const struct {
		enum bgp_nht_holds holds;
		bool question, tracked_here, marked;
		struct bgp_nht_ask want;
	} rows[] = {
		/* unmarked, with a question */
		{ BGP_NHT_HOLDS_NOTHING, true, false, false, { .hold = true, .send_register = true } },
		{ BGP_NHT_HOLDS_ITS_QUESTION, true, false, false, { .send_register = true } },
		{ BGP_NHT_HOLDS_ANOTHER,
		  true,
		  false,
		  false,
		  { .hold = true, .send_register = true, .release = true } },
		/* unmarked, without one */
		{ BGP_NHT_HOLDS_NOTHING, false, true, false, { .track_here = true } },
		{ BGP_NHT_HOLDS_NOTHING, false, false, false, {} },
		{ BGP_NHT_HOLDS_ANOTHER, false, true, false, { .release = true } },
		{ BGP_NHT_HOLDS_ANOTHER, false, false, false, { .release = true } },
		/* marked: it asked for what it has, or a change left the mark */
		{ BGP_NHT_HOLDS_NOTHING, true, false, true, { .marked = true, .error = true } },
		{ BGP_NHT_HOLDS_ITS_QUESTION, true, false, true, { .marked = true } },
		{ BGP_NHT_HOLDS_ANOTHER, true, false, true, { .marked = true, .error = true } },
		{ BGP_NHT_HOLDS_NOTHING, false, true, true, { .marked = true } },
		{ BGP_NHT_HOLDS_NOTHING, false, false, true, { .marked = true, .error = true } },
		{ BGP_NHT_HOLDS_ANOTHER, false, true, true, { .marked = true, .error = true } },
		{ BGP_NHT_HOLDS_ANOTHER, false, false, true, { .marked = true, .error = true } },
	};
	bool ok = true, marks = true;
	unsigned int n = 0;

	for (size_t i = 0; i < array_size(rows); i++) {
		struct bgp_nht_ask ask = bgp_nht_ask_step(rows[i].holds, rows[i].question,
							  rows[i].tracked_here, rows[i].marked);
		const struct bgp_nht_ask *w = &rows[i].want;

		if (ask.hold != w->hold || ask.send_register != w->send_register ||
		    ask.release != w->release || ask.track_here != w->track_here ||
		    ask.marked != w->marked || ask.error != w->error) {
			printf("  row %zu\n", i);
			ok = false;
		}
		for (int r = 0; r < BGP_ZA_RESULT_MAX; r++) {
			bool went = r == BGP_ZA_OK || r == BGP_ZA_BUFFERED;
			bool want = rows[i].marked || w->track_here || (w->send_register && went);

			n++;
			marks = marks && bgp_nht_ask_marks(&ask, r) == want;
		}
	}
	check("what an entry does when it asks, every row", ok && array_size(rows) == 14);
	check("the mark after every result of every row", marks && n == 56);
}

/* ------------------------------------------------------------------ */
/* concrete values                                                    */
/* ------------------------------------------------------------------ */

static const struct bgp_zebra_assoc_ctx up = {
	.connected = true,
	.known = true,
	.named = true,
	.same_record = true,
};

static void open_at(struct bgp_zebra_assoc *a, vrf_id_t vrf_id, uint32_t conn)
{
	bgp_zebra_assoc_commit_on(a, BGP_ZA_OPEN, NULL, &up, BGP_ZA_NOT_SENT, vrf_id, conn);
}

static struct bgp_nht_request *commit(struct bgp_zebra_assoc *a, enum bgp_zebra_assoc_event ev,
				      const struct bgp_nht_question *q,
				      enum bgp_zebra_assoc_result r)
{
	return bgp_zebra_assoc_commit_question(a, ev, q, &up, r, 0, 0);
}

/* the message of (12, id 3) with the question's prefix and these flags */
static bool msg_is(const struct bgp_zebra_assoc_msg *m, int command,
		   const struct bgp_nht_question *q, bool connected, bool via_default)
{
	return m->command == command && m->vrf_id == 12 && m->id == 3 &&
	       prefix_same(&m->prefix, &q->prefix) && m->connected == connected &&
	       m->resolve_via_default == via_default;
}

/* every SEND row's message for one question: a register, both unregisters, a cancellation's */
static bool messages_of(struct bgp_zebra_assoc *a, const struct bgp_nht_question *q)
{
	static const enum bgp_zebra_assoc_event evs[] = { BGP_ZA_RELEASE, BGP_ZA_ID_CHANGE,
							  BGP_ZA_INSTANCE_END };
	struct bgp_zebra_assoc_msg m;
	bool ok = true;

	commit(a, BGP_ZA_HOLD, q, BGP_ZA_NOT_SENT);
	/* a register from an unsent and from a sent request */
	for (int sent = 0; sent < 2; sent++) {
		ok = ok &&
		     bgp_zebra_assoc_decide_question(a, BGP_ZA_REGISTER, q, &up) == BGP_ZA_SEND;
		bgp_zebra_assoc_msg_question(a, BGP_ZA_REGISTER, q, &m);
		ok = ok &&
		     msg_is(&m, ZEBRA_NEXTHOP_REGISTER, q, q->connected, q->resolve_via_default);
		commit(a, BGP_ZA_REGISTER, q, BGP_ZA_OK);
	}
	for (size_t i = 0; i < array_size(evs); i++) {
		ok = ok && bgp_zebra_assoc_decide_question(a, evs[i], q, &up) == BGP_ZA_SEND;
		bgp_zebra_assoc_msg_question(a, evs[i], q, &m);
		ok = ok &&
		     msg_is(&m, ZEBRA_NEXTHOP_UNREGISTER, q, q->connected, q->resolve_via_default);
	}
	return ok && !commit(a, BGP_ZA_RELEASE, q, BGP_ZA_OK);
}

/* the same by prefix: the register has the caller's flags, an unregister none */
static bool messages_by_prefix(struct bgp_zebra_assoc *a, const struct bgp_nht_question *q)
{
	const struct prefix *p = &q->prefix;
	struct bgp_zebra_assoc_msg m;
	bool ok = true;

	for (int sent = 0; sent < 2; sent++) {
		ok = ok && bgp_zebra_assoc_sent_has(a, p) == sent;
		ok = ok && bgp_zebra_assoc_decide_on(a, BGP_ZA_REGISTER, p, &up) == BGP_ZA_SEND;
		bgp_zebra_assoc_msg(a, BGP_ZA_REGISTER, p, q->connected, q->resolve_via_default,
				    &m);
		ok = ok &&
		     msg_is(&m, ZEBRA_NEXTHOP_REGISTER, q, q->connected, q->resolve_via_default);
		bgp_zebra_assoc_commit_on(a, BGP_ZA_REGISTER, p, &up, BGP_ZA_OK, 0, 0);
	}
	ok = ok && bgp_zebra_assoc_sent_size(a) == 1;
	for (int ev = BGP_ZA_UNREGISTER; ev <= BGP_ZA_INSTANCE_END; ev++) {
		ok = ok && bgp_zebra_assoc_decide_on(a, ev, p, &up) == BGP_ZA_SEND;
		bgp_zebra_assoc_msg(a, ev, p, q->connected, q->resolve_via_default, &m);
		ok = ok && msg_is(&m, ZEBRA_NEXTHOP_UNREGISTER, q, false, false);
	}
	bgp_zebra_assoc_commit_on(a, BGP_ZA_UNREGISTER, p, &up, BGP_ZA_OK, 0, 0);
	return ok && !bgp_zebra_assoc_sent_has(a, p) && bgp_zebra_assoc_sent_size(a) == 0;
}

/* the ids from the counter, the index, the messages */
static void ids_and_messages(void)
{
	struct bgp_zebra_assoc a, b;
	bool ok = true, by_question = true, by_prefix = true;

	bgp_zebra_assoc_init(&a);
	bgp_zebra_assoc_init(&b);

	/* three OPENs and ends give 1, 2, 3; the index holds exactly the living ones */
	open_at(&a, 12, 3);
	ok = ok && a.id == 1 && a.vrf_id == 12 && a.conn == 3 && bgp_zebra_assoc_living(1);
	open_at(&b, 12, 3);
	ok = ok && b.id == 2 && bgp_zebra_assoc_living(1) && bgp_zebra_assoc_living(2);
	bgp_zebra_assoc_commit_on(&a, BGP_ZA_CONN_DOWN, NULL, &up, BGP_ZA_NOT_SENT, 0, 0);
	ok = ok && a.state == BGP_ZEBRA_ASSOC_NONE && a.id == 0 && !bgp_zebra_assoc_living(1) &&
	     bgp_zebra_assoc_living(2);
	open_at(&a, 12, 3);
	ok = ok && a.id == 3 && !bgp_zebra_assoc_living(1) && bgp_zebra_assoc_living(3);
	bgp_zebra_assoc_commit_on(&b, BGP_ZA_INSTANCE_END, NULL, &up, BGP_ZA_NOT_SENT, 0, 0);
	ok = ok && b.state == BGP_ZEBRA_ASSOC_ENDED && !bgp_zebra_assoc_living(2) &&
	     bgp_zebra_assoc_living(3) && !bgp_zebra_assoc_living(0) && !bgp_zebra_assoc_living(4);
	check("three OPENs give ids 1, 2, 3, the index holds the living ones", ok);

	for (unsigned int f = 0; f < 4; f++) {
		struct bgp_nht_question q = question_of(1, f & 1, f & 2);

		by_question = by_question && messages_of(&a, &q);
		by_prefix = by_prefix && messages_by_prefix(&a, &q);
	}
	check("each SEND row's message carries the record, the living id and the question",
	      by_question);
	check("by prefix a register has its caller's flags, an unregister none", by_prefix);

	commit(&a, BGP_ZA_INSTANCE_END, NULL, BGP_ZA_NOT_SENT);
	bgp_zebra_assoc_fini(&a);
	bgp_zebra_assoc_fini(&b);
}

static void count_one(const struct bgp_nht_request *request, void *arg)
{
	(*(size_t *)arg)++;
}

/* how many requests a table has, sent or not */
static size_t request_count(const struct bgp_zebra_assoc *a)
{
	size_t n = 0;

	bgp_zebra_assoc_requests_each(a, count_one, &n);
	return n;
}

/* the requests of a table, as the read function gives them */
struct listing {
	struct bgp_nht_request seen[8];
	unsigned int n;
};

static void list_one(const struct bgp_nht_request *request, void *arg)
{
	struct listing *l = arg;

	assert(l->n < array_size(l->seen));
	l->seen[l->n++] = *request;
}

static bool listed(const struct listing *l, unsigned int i, const struct bgp_nht_question *q,
		   uint32_t holders, bool sent)
{
	return i < l->n && same_question(&l->seen[i].question, q) &&
	       l->seen[i].holders == holders && l->seen[i].sent == sent;
}

static void request_table(void)
{
	struct bgp_nht_question first = question_of(1, false, false);
	struct bgp_nht_question via_default = question_of(1, false, true);
	struct bgp_nht_question connected = question_of(1, true, false);
	struct bgp_nht_question other = question_of(2, false, false);
	struct bgp_nht_question net = question_of(0x101, false, true), masked = net;
	struct bgp_nht_request *request;
	struct bgp_zebra_assoc a;
	struct listing l = {};
	bool ok = true;

	net.prefix.prefixlen = 24;
	masked.prefix.prefixlen = 24;
	apply_mask(&masked.prefix);

	/* held before the association opens, and refused there */
	bgp_zebra_assoc_init(&a);
	request = commit(&a, BGP_ZA_HOLD, &first, BGP_ZA_NOT_SENT);
	ok = ok && request && commit(&a, BGP_ZA_REGISTER, &first, BGP_ZA_NOT_SENT) == request;
	ok = ok && !request->sent && request->holders == 1;
	/* refused without a holder, nothing appears */
	ok = ok && !commit(&a, BGP_ZA_REGISTER, &other, BGP_ZA_NOT_SENT);
	open_at(&a, 12, 3);

	/* the request keeps its place while others come and go */
	commit(&a, BGP_ZA_HOLD, &other, BGP_ZA_NOT_SENT);
	commit(&a, BGP_ZA_HOLD, &connected, BGP_ZA_NOT_SENT);
	commit(&a, BGP_ZA_HOLD, &via_default, BGP_ZA_NOT_SENT);
	commit(&a, BGP_ZA_HOLD, &net, BGP_ZA_NOT_SENT);
	ok = ok && commit(&a, BGP_ZA_HOLD, &first, BGP_ZA_NOT_SENT) == request;
	commit(&a, BGP_ZA_REGISTER, &via_default, BGP_ZA_BUFFERED);
	commit(&a, BGP_ZA_REGISTER, &net, BGP_ZA_FAILED);

	bgp_zebra_assoc_requests_each(&a, list_one, &l);
	ok = ok && l.n == 5 && bgp_zebra_assoc_sent_size(&a) == 1;
	for (unsigned int i = 0; i < l.n; i++)
		ok = ok && (same_question(&l.seen[i].question, &masked)
				    ? l.seen[i].holders == 1 && !l.seen[i].sent
				    : true);
	/* one prefix: by connected, then by resolve-via-default */
	for (unsigned int i = 0; i + 2 < l.n; i++)
		if (same_question(&l.seen[i].question, &first))
			ok = ok && listed(&l, i, &first, 2, false) &&
			     listed(&l, i + 1, &via_default, 1, true) &&
			     listed(&l, i + 2, &connected, 1, false);
	ok = ok && bgp_zebra_assoc_request(&a, &masked) == bgp_zebra_assoc_request(&a, &net) &&
	     bgp_zebra_assoc_request(&a, &net);
	/* by prefix is the question without flags */
	ok = ok && !bgp_zebra_assoc_sent_has(&a, &first.prefix);
	commit(&a, BGP_ZA_REGISTER, &first, BGP_ZA_OK);
	ok = ok && bgp_zebra_assoc_sent_has(&a, &first.prefix);

	/* the end keeps the holders, each release frees */
	bgp_zebra_assoc_commit_on(&a, BGP_ZA_CONN_DOWN, NULL, &up, BGP_ZA_NOT_SENT, 0, 0);
	ok = ok && bgp_zebra_assoc_sent_size(&a) == 0 &&
	     bgp_zebra_assoc_request(&a, &first) == request && request->holders == 2;
	ok = ok && commit(&a, BGP_ZA_RELEASE, &first, BGP_ZA_NOT_SENT) == request;
	ok = ok && !commit(&a, BGP_ZA_RELEASE, &first, BGP_ZA_NOT_SENT);
	ok = ok && !commit(&a, BGP_ZA_RELEASE, &other, BGP_ZA_NOT_SENT);
	ok = ok && !commit(&a, BGP_ZA_RELEASE, &connected, BGP_ZA_NOT_SENT);
	ok = ok && !commit(&a, BGP_ZA_RELEASE, &via_default, BGP_ZA_NOT_SENT);
	ok = ok && !commit(&a, BGP_ZA_RELEASE, &net, BGP_ZA_NOT_SENT);
	l.n = 0;
	bgp_zebra_assoc_requests_each(&a, list_one, &l);
	ok = ok && l.n == 0;
	bgp_zebra_assoc_fini(&a);
	check("a request per question, with its holders, across the end of the association", ok);
}

/* ------------------------------------------------------------------ */
/* the cancellation                                                   */
/* ------------------------------------------------------------------ */

/* in table order: two questions of one prefix, a third of another */
static struct bgp_nht_question cancel_question(unsigned int i)
{
	return i < 2 ? question_of(1, i, !i) : question_of(2, false, false);
}

/* the cancellation's sends, recorded with the association seen at each */
struct history {
	const struct bgp_zebra_assoc *a;
	uint64_t id;
	vrf_id_t vrf_id;
	size_t nrequests, sent_before;
	const enum bgp_zebra_assoc_result *results;
	unsigned int nresults;
	unsigned int nsent;
	struct bgp_nht_question sent[4];
	bool kept; /* the record and the requests intact and LIVING at each send */
};

static enum bgp_zebra_assoc_result record_send(const struct bgp_zebra_assoc_msg *msg, void *arg)
{
	struct history *h = arg;
	const struct bgp_zebra_assoc *a = h->a;

	if (a->state != BGP_ZEBRA_ASSOC_LIVING || a->id != h->id || a->vrf_id != h->vrf_id ||
	    request_count(a) != h->nrequests || bgp_zebra_assoc_sent_size(a) != h->sent_before ||
	    msg->id != h->id || msg->vrf_id != h->vrf_id ||
	    msg->command != ZEBRA_NEXTHOP_UNREGISTER || h->nsent >= h->nresults)
		h->kept = false;
	if (h->nsent < array_size(h->sent)) {
		prefix_copy(&h->sent[h->nsent].prefix, &msg->prefix);
		h->sent[h->nsent].connected = msg->connected;
		h->sent[h->nsent].resolve_via_default = msg->resolve_via_default;
	}
	return h->nsent < h->nresults ? h->results[h->nsent++] : BGP_ZA_FAILED;
}

/* n requests, the ones of the mask sent, held or registered without a holder */
struct cancel_set {
	unsigned int n, mask;
	bool held;
};

static struct bgp_nht_question set_question(const struct cancel_set *set, unsigned int i)
{
	return set->held ? cancel_question(i) : question_of(i + 1, false, false);
}

/* the unregisters of the sent requests in table order, one per result */
static bool in_order(const struct cancel_set *set, const struct history *h)
{
	unsigned int k = 0;

	for (unsigned int i = 0; i < set->n && k < h->nsent; i++) {
		struct bgp_nht_question q = set_question(set, i);

		if (!(set->mask & (1U << i)))
			continue;
		if (!same_question(&h->sent[k++], &q))
			return false;
	}
	return k == h->nsent;
}

/* the end: nothing sent, every holder still there; then the holders go */
static bool holders_kept(struct bgp_zebra_assoc *a, const struct cancel_set *set)
{
	bool ok = bgp_zebra_assoc_sent_size(a) == 0 && request_count(a) == (set->held ? set->n : 0);

	for (unsigned int i = 0; set->held && i < set->n; i++) {
		struct bgp_nht_question q = set_question(set, i);
		const struct bgp_nht_request *request = bgp_zebra_assoc_request(a, &q);

		ok = ok && request && request->holders == 1;
		if (request)
			commit(a, BGP_ZA_RELEASE, &q, BGP_ZA_NOT_SENT);
	}
	return ok;
}

/* one history: a set of requests, a vector of results, named or not */
static const char *cancel_history(enum bgp_zebra_assoc_event ev, const struct cancel_set *set,
				  bool named, const enum bgp_zebra_assoc_result *results,
				  unsigned int nresults)
{
	struct bgp_zebra_assoc a;
	struct bgp_zebra_assoc_ctx ctx = up;
	struct history h = { .a = &a, .results = results, .nresults = nresults, .kept = true };
	const char *why = NULL;

	bgp_zebra_assoc_init(&a);
	open_at(&a, 12, 3);
	/* made in the reverse order: the table's order is its own */
	for (unsigned int i = set->n; i > 0; i--) {
		struct bgp_nht_question q = set_question(set, i - 1);

		if (set->held)
			commit(&a, BGP_ZA_HOLD, &q, BGP_ZA_NOT_SENT);
		if (set->mask & (1U << (i - 1)))
			commit(&a, BGP_ZA_REGISTER, &q, BGP_ZA_OK);
	}
	h.id = a.id;
	h.vrf_id = a.vrf_id;
	h.nrequests = request_count(&a);
	h.sent_before = bgp_zebra_assoc_sent_size(&a);
	ctx.named = named;

	bgp_zebra_assoc_cancel(&a, ev, &ctx, record_send, &h);

	if (!h.kept)
		why = "a send without the record and the requests it had";
	else if (h.nsent != nresults)
		why = "not the sent requests' unregisters up to the first failure";
	else if (!in_order(set, &h))
		why = "not each sent request's own question in table order";
	else if (a.state != (ev == BGP_ZA_INSTANCE_END ? BGP_ZEBRA_ASSOC_ENDED
						       : BGP_ZEBRA_ASSOC_NONE) ||
		 a.id != 0 || bgp_zebra_assoc_living(h.id))
		why = "the end not committed whatever the sends did";

	if (a.state == BGP_ZEBRA_ASSOC_LIVING)
		commit(&a, BGP_ZA_CONN_DOWN, NULL, BGP_ZA_NOT_SENT);
	if (!holders_kept(&a, set) && !why)
		why = "the end did not clear sent alone";
	bgp_zebra_assoc_fini(&a);
	return why;
}

/* the named histories of a set: OK or BUFFERED by bits, then a FAILED or not */
static const char *named_history(enum bgp_zebra_assoc_event ev, const struct cancel_set *set,
				 unsigned int len, unsigned int bits, bool fail,
				 unsigned int *histories)
{
	enum bgp_zebra_assoc_result v[3];
	unsigned int nsent = __builtin_popcount(set->mask), k = len;

	/* without a failure the vector covers the sent ones, a failure ends a shorter one */
	if (fail ? len >= nsent : len != nsent)
		return NULL;
	for (unsigned int i = 0; i < len; i++)
		v[i] = (bits >> i) & 1 ? BGP_ZA_BUFFERED : BGP_ZA_OK;
	if (fail)
		v[k++] = BGP_ZA_FAILED;
	(*histories)++;
	return cancel_history(ev, set, true, v, k);
}

/* every history of a set: named with every vector, and not named */
static const char *set_histories(enum bgp_zebra_assoc_event ev, const struct cancel_set *set,
				 unsigned int *histories)
{
	const char *why = NULL, *w;

	for (unsigned int len = 0; len <= set->n; len++)
		for (unsigned int bits = 0; bits < (1U << len); bits++)
			for (int fail = 0; fail < 2; fail++) {
				w = named_history(ev, set, len, bits, fail, histories);
				if (w && !why)
					why = w;
			}
	/* not named: nothing sent */
	(*histories)++;
	w = cancel_history(ev, set, false, NULL, 0);
	return why ? why : w;
}

static void every_cancellation(bool held, unsigned int want, const char *name)
{
	unsigned int histories = 0;
	const char *why = NULL, *w;

	for (int ev = BGP_ZA_ID_CHANGE; ev <= BGP_ZA_INSTANCE_END; ev++)
		for (unsigned int n = 0; n <= 3; n++)
			for (unsigned int mask = 0; mask < (1U << n); mask++) {
				struct cancel_set set = { n, mask, held };

				/* without a holder only a sent request exists */
				if (!held && mask != (1U << n) - 1)
					continue;
				w = set_histories(ev, &set, &histories);
				if (w && !why)
					why = w;
			}
	if (why)
		printf("  %s\n", why);
	printf("  %u histories\n", histories);
	check(name, !why && histories == want);
}

static void answer_check(void)
{
	check("an answer is discarded exactly when its id is nonzero and not living",
	      bgp_nht_answer_check(0, false) && bgp_nht_answer_check(5, true) &&
		      !bgp_nht_answer_check(5, false));
}

/* ------------------------------------------------------------------ */
/* what the commit refuses                                            */
/* ------------------------------------------------------------------ */

/* an association in each concrete state: none, living (12, 3), ended */
static void state_at(struct bgp_zebra_assoc *a, enum bgp_zebra_assoc_state state)
{
	bgp_zebra_assoc_init(a);
	if (state == BGP_ZEBRA_ASSOC_LIVING)
		open_at(a, 12, 3);
	else if (state == BGP_ZEBRA_ASSOC_ENDED)
		commit(a, BGP_ZA_INSTANCE_END, NULL, BGP_ZA_NOT_SENT);
}

#define ABORTED 3

/* the child's abort ends it here, without the core of a sanitized process */
static void on_abort(int sig)
{
	_exit(ABORTED);
}

/* the commit of ev, in a child: true when the child aborts */
static bool commit_aborts(enum bgp_zebra_assoc_state state, enum bgp_zebra_assoc_event ev,
			  const struct bgp_nht_question *q, uint32_t holders,
			  enum bgp_zebra_assoc_result result)
{
	struct bgp_zebra_assoc a;
	int status;
	pid_t pid;

	fflush(stdout);
	fflush(stderr);
	pid = fork();
	if (pid == 0) {
		signal(SIGABRT, on_abort);
		state_at(&a, state);
		if (holders)
			commit(&a, BGP_ZA_HOLD, q, BGP_ZA_NOT_SENT)->holders = holders;
		commit(&a, ev, q, result);
		_exit(0);
	}
	if (pid < 0 || waitpid(pid, &status, 0) != pid)
		return false;
	return WIFEXITED(status) && WEXITSTATUS(status) == ABORTED;
}

/* the events about one request name its question, in every state */
static void refused_commits(void)
{
	struct bgp_nht_question q = question_of(1, false, false);
	struct bgp_zebra_assoc a;
	bool decided = true, refused = true;

	for (int st = BGP_ZEBRA_ASSOC_NONE; st <= BGP_ZEBRA_ASSOC_ENDED; st++) {
		state_at(&a, st);
		for (int ev = BGP_ZA_HOLD; ev <= BGP_ZA_UNREGISTER; ev++) {
			decided = decided && bgp_zebra_assoc_decide_question(&a, ev, NULL, &up) ==
						     BGP_ZA_ERROR;
			for (int r = 0; r < BGP_ZA_RESULT_MAX; r++)
				refused = refused && commit_aborts(st, ev, NULL, 0, r);
		}
		if (st == BGP_ZEBRA_ASSOC_LIVING)
			commit(&a, BGP_ZA_INSTANCE_END, NULL, BGP_ZA_NOT_SENT);
		bgp_zebra_assoc_fini(&a);
	}
	check("an event about one request without its question is an error in every state",
	      decided);
	check("the commit of an event about one request without its question is refused", refused);
	check("a hold past the counter's end and a release without a holder are refused",
	      commit_aborts(BGP_ZEBRA_ASSOC_NONE, BGP_ZA_HOLD, &q, UINT32_MAX, BGP_ZA_NOT_SENT) &&
		      !commit_aborts(BGP_ZEBRA_ASSOC_NONE, BGP_ZA_HOLD, &q, UINT32_MAX - 1,
				     BGP_ZA_NOT_SENT) &&
		      commit_aborts(BGP_ZEBRA_ASSOC_LIVING, BGP_ZA_RELEASE, &q, 0,
				    BGP_ZA_NOT_SENT));
}

int main(int argc, char **argv)
{
	/* first: the ids it counts are the process's first */
	ids_and_messages();
	request_table();
	every_row();
	every_pair();
	every_wrong_transition();
	every_question();
	every_taker();
	every_ask();
	every_cancellation(true, 160,
			   "every cancellation of held requests ends once after its sends");
	every_cancellation(false, 60,
			   "every cancellation without holders ends once after its sends");
	answer_check();
	refused_commits();

	printf("end.\n");
	return failed;
}
