// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 *
 * The association of a BGP instance with zebra (bgpd/bgp_zebra_assoc.h):
 * - the transition over its abstract domain, every state by every event,
 *   context and result, and every sequence of two inputs from each state;
 * - the messages and the ids with concrete values, by example;
 * - the cancellation over sets of up to three prefixes, every vector of
 *   send results up to a first failure;
 * - the answer check;
 * - a register or an unregister without its prefix.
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

static const char *const at_names[] = {
	[BGP_ZA_NONE] = "none",
	[BGP_ZA_LIVING_OUT] = "living, prefix outside",
	[BGP_ZA_LIVING_IN] = "living, prefix inside",
	[BGP_ZA_ENDED] = "ended",
};

static const char *const ev_names[] = {
	[BGP_ZA_OPEN] = "open",
	[BGP_ZA_REGISTER] = "register",
	[BGP_ZA_UNREGISTER] = "unregister",
	[BGP_ZA_ID_CHANGE] = "id change",
	[BGP_ZA_INSTANCE_END] = "instance end",
	[BGP_ZA_CONN_DOWN] = "connection down",
	[BGP_ZA_CONN_UP] = "connection up",
};

#define NCTX 16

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

static bool living(enum bgp_zebra_assoc_at at)
{
	return at == BGP_ZA_LIVING_OUT || at == BGP_ZA_LIVING_IN;
}

static bool is_end(enum bgp_zebra_assoc_event ev)
{
	return ev == BGP_ZA_ID_CHANGE || ev == BGP_ZA_INSTANCE_END || ev == BGP_ZA_CONN_DOWN ||
	       ev == BGP_ZA_CONN_UP;
}

/* the error rows: OPEN on ENDED, OPEN on LIVING with another record, LIVING while unknown */
static bool error_row(enum bgp_zebra_assoc_at at, enum bgp_zebra_assoc_event ev,
		      const struct bgp_zebra_assoc_ctx *ctx)
{
	if (living(at) && !ctx->known)
		return true;
	if (ev == BGP_ZA_OPEN && at == BGP_ZA_ENDED)
		return true;
	if (ev == BGP_ZA_OPEN && living(at) && !ctx->same_record)
		return true;
	return false;
}

/*
 * One row: the decision and the commit against the properties of the
 * transition. Returns NULL when they hold, else what broke.
 */
static const char *row_breaks(enum bgp_zebra_assoc_at at, enum bgp_zebra_assoc_event ev,
			      const struct bgp_zebra_assoc_ctx *ctx, enum bgp_zebra_assoc_result r,
			      struct bgp_zebra_assoc_step *out)
{
	enum bgp_zebra_assoc_decision d = bgp_zebra_assoc_decide(at, ev, ctx);
	struct bgp_zebra_assoc_step s = bgp_zebra_assoc_commit(at, ev, ctx, r);
	bool err = error_row(at, ev, ctx);
	bool want_send;

	*out = s;
	if (err)
		return d == BGP_ZA_ERROR && s.error ? NULL : "an error row not refused";
	if (d == BGP_ZA_ERROR)
		return "an error outside the error rows";

	want_send = living(at) && (ev == BGP_ZA_REGISTER || ev == BGP_ZA_UNREGISTER ||
				   ((ev == BGP_ZA_ID_CHANGE || ev == BGP_ZA_INSTANCE_END) &&
				    at == BGP_ZA_LIVING_IN && ctx->named));
	if ((d == BGP_ZA_SEND) != want_send)
		return "SEND not exactly where it belongs";
	if ((d == BGP_ZA_REFUSE) !=
	    (!living(at) && (ev == BGP_ZA_REGISTER || ev == BGP_ZA_UNREGISTER)))
		return "REFUSE not exactly for a register or unregister outside LIVING";

	/* a result follows its decision */
	if ((d == BGP_ZA_SEND) != (r != BGP_ZA_NOT_SENT))
		return s.error ? NULL : "a result that does not follow its decision accepted";
	if (s.error)
		return "a valid row refused";

	if (s.id_opened != (ev == BGP_ZA_OPEN && at == BGP_ZA_NONE && ctx->connected && ctx->known))
		return "an id opened outside OPEN from NONE while connected and known";
	if (s.id_opened && (s.next != BGP_ZA_LIVING_OUT || s.set != BGP_ZA_SET_KEEP))
		return "an opened id not LIVING with an empty set";
	if (s.id_ended != (is_end(ev) && living(at)))
		return "an id ended outside an end from LIVING";
	if (s.id_ended && (s.set != BGP_ZA_SET_EMPTY ||
			   s.next != (ev == BGP_ZA_INSTANCE_END ? BGP_ZA_ENDED : BGP_ZA_NONE)))
		return "an end that keeps its set or goes elsewhere";
	if (at == BGP_ZA_ENDED && s.next != BGP_ZA_ENDED)
		return "ENDED left";
	if (ev == BGP_ZA_INSTANCE_END && s.next != BGP_ZA_ENDED)
		return "an instance end not ENDED";
	if (living(s.next) && !living(at) && !s.id_opened)
		return "LIVING entered without an id";
	if ((d == BGP_ZA_REFUSE || r == BGP_ZA_FAILED) &&
	    (ev == BGP_ZA_REGISTER || ev == BGP_ZA_UNREGISTER) &&
	    (s.next != at || s.id_opened || s.id_ended || s.set != BGP_ZA_SET_KEEP))
		return "a refusal or a failed send changed something";
	if (ev == BGP_ZA_REGISTER && (r == BGP_ZA_OK || r == BGP_ZA_BUFFERED) &&
	    (s.next != BGP_ZA_LIVING_IN || s.set != BGP_ZA_SET_ADD))
		return "a sent register not in the set";
	if (ev == BGP_ZA_UNREGISTER && (r == BGP_ZA_OK || r == BGP_ZA_BUFFERED) &&
	    (s.next != BGP_ZA_LIVING_OUT || s.set != BGP_ZA_SET_REMOVE))
		return "a sent unregister still in the set";
	if ((ev == BGP_ZA_OPEN || ev == BGP_ZA_CONN_DOWN || ev == BGP_ZA_CONN_UP) &&
	    d != BGP_ZA_NOTHING)
		return "OPEN or a connection event sends";
	if (!s.id_opened && !s.id_ended && s.set == BGP_ZA_SET_KEEP && s.next != at &&
	    !(ev == BGP_ZA_INSTANCE_END && s.next == BGP_ZA_ENDED))
		return "a state change without an id or set change";
	return NULL;
}

/* every state by every event, context and result: 4 x 7 x 16 x 4 rows */
static void every_row(void)
{
	unsigned int rows = 0;
	const char *why = NULL;
	struct bgp_zebra_assoc_step s;

	for (int at = 0; at < BGP_ZA_AT_MAX; at++)
		for (int ev = 0; ev < BGP_ZA_EVENT_MAX; ev++)
			for (unsigned int c = 0; c < NCTX; c++)
				for (int r = 0; r < BGP_ZA_RESULT_MAX; r++) {
					struct bgp_zebra_assoc_ctx ctx = ctx_of(c);
					const char *w = row_breaks(at, ev, &ctx, r, &s);

					rows++;
					if (w && !why) {
						why = w;
						printf("  %s, %s, ctx %u, result %d: %s\n",
						       at_names[at], ev_names[ev], c, r, w);
					}
				}
	check("every state by every event, context and result", !why && rows == 1792);
}

/* one sequence of two inputs, i and j, from at: NULL when it keeps the properties */
static const char *pair_breaks(enum bgp_zebra_assoc_at at, unsigned int i, unsigned int j)
{
	struct bgp_zebra_assoc_ctx c1 = ctx_of((i / BGP_ZA_RESULT_MAX) % NCTX);
	struct bgp_zebra_assoc_ctx c2 = ctx_of((j / BGP_ZA_RESULT_MAX) % NCTX);
	int ev1 = i / (NCTX * BGP_ZA_RESULT_MAX), ev2 = j / (NCTX * BGP_ZA_RESULT_MAX);
	int r1 = i % BGP_ZA_RESULT_MAX, r2 = j % BGP_ZA_RESULT_MAX;
	struct bgp_zebra_assoc_step s1, s2;
	const char *w;
	int ids;

	w = row_breaks(at, ev1, &c1, r1, &s1);
	if (w || s1.error)
		return w;
	w = row_breaks(s1.next, ev2, &c2, r2, &s2);
	if (w || s2.error)
		return w;
	/* the ids living after both: one exactly while LIVING */
	ids = living(at) + s1.id_opened - s1.id_ended + s2.id_opened - s2.id_ended;
	if (ids != (living(s2.next) ? 1 : 0))
		return "the living ids do not follow the state";
	if (at == BGP_ZA_ENDED && s2.next != BGP_ZA_ENDED)
		return "ENDED left over two inputs";
	if (s1.id_ended && s2.id_opened && s1.next == BGP_ZA_ENDED)
		return "an ended association opened again";
	return NULL;
}

/* one living id per LIVING state, across two inputs */
static void every_pair(void)
{
	unsigned long pairs = 0;
	const char *why = NULL, *w;
	unsigned int ninputs = BGP_ZA_EVENT_MAX * NCTX * BGP_ZA_RESULT_MAX;

	for (int at = 0; at < BGP_ZA_AT_MAX; at++)
		for (unsigned int i = 0; i < ninputs; i++)
			for (unsigned int j = 0; j < ninputs; j++) {
				pairs++;
				w = pair_breaks(at, i, j);
				if (w && !why) {
					why = w;
					printf("  from %s, inputs %u then %u: %s\n", at_names[at],
					       i, j, w);
				}
			}
	check("every sequence of two inputs from every state", !why && pairs == 802816);
}

static void prefix_of(struct prefix *p, unsigned int n)
{
	memset(p, 0, sizeof(*p));
	p->family = AF_INET;
	p->prefixlen = IPV4_MAX_BITLEN;
	p->u.prefix4.s_addr = htonl(0x0a000000 + n);
}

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

/* concrete values: the ids from the counter, the index, the messages */
static void ids_and_messages(void)
{
	struct bgp_zebra_assoc a, b;
	struct bgp_zebra_assoc_msg m;
	struct prefix p;
	bool ok = true, msg_ok = true;

	bgp_zebra_assoc_init(&a);
	bgp_zebra_assoc_init(&b);
	prefix_of(&p, 1);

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

	/* every SEND row's message, each pair of flag bytes */
	for (unsigned int f = 0; f < 4; f++) {
		bool conn = f & 1, res = f & 2;

		/* a register from outside and from inside the set */
		for (int in = 0; in < 2; in++) {
			if (in)
				bgp_zebra_assoc_commit_on(&a, BGP_ZA_REGISTER, &p, &up, BGP_ZA_OK,
							  0, 0);
			msg_ok = msg_ok && bgp_zebra_assoc_decide_on(&a, BGP_ZA_REGISTER, &p,
								     &up) == BGP_ZA_SEND;
			bgp_zebra_assoc_msg(&a, BGP_ZA_REGISTER, &p, conn, res, &m);
			msg_ok = msg_ok && m.command == ZEBRA_NEXTHOP_REGISTER && m.vrf_id == 12 &&
				 m.id == 3 && prefix_same(&m.prefix, &p) && m.connected == conn &&
				 m.resolve_via_default == res;
			msg_ok = msg_ok && bgp_zebra_assoc_decide_on(&a, BGP_ZA_UNREGISTER, &p,
								     &up) == BGP_ZA_SEND;
			bgp_zebra_assoc_msg(&a, BGP_ZA_UNREGISTER, &p, conn, res, &m);
			msg_ok = msg_ok && m.command == ZEBRA_NEXTHOP_UNREGISTER &&
				 m.vrf_id == 12 && m.id == 3 && prefix_same(&m.prefix, &p) &&
				 !m.connected && !m.resolve_via_default;
		}
		/* the cancellation's unregister of a prefix inside, at either end */
		for (int ev = BGP_ZA_ID_CHANGE; ev <= BGP_ZA_INSTANCE_END; ev++) {
			msg_ok = msg_ok &&
				 bgp_zebra_assoc_decide_on(&a, ev, &p, &up) == BGP_ZA_SEND;
			bgp_zebra_assoc_msg(&a, ev, &p, conn, res, &m);
			msg_ok = msg_ok && m.command == ZEBRA_NEXTHOP_UNREGISTER &&
				 m.vrf_id == 12 && m.id == 3 && prefix_same(&m.prefix, &p) &&
				 !m.connected && !m.resolve_via_default;
		}
		bgp_zebra_assoc_commit_on(&a, BGP_ZA_UNREGISTER, &p, &up, BGP_ZA_OK, 0, 0);
		msg_ok = msg_ok && bgp_zebra_assoc_sent_size(&a) == 0;
	}
	check("each SEND row's message carries the record, the living id and the flags", msg_ok);

	bgp_zebra_assoc_commit_on(&a, BGP_ZA_INSTANCE_END, NULL, &up, BGP_ZA_NOT_SENT, 0, 0);
	bgp_zebra_assoc_fini(&a);
	bgp_zebra_assoc_fini(&b);
}

/* the cancellation's sends, recorded with the association seen at each */
struct history {
	const struct bgp_zebra_assoc *a;
	uint64_t id;
	vrf_id_t vrf_id;
	size_t set_size;
	const enum bgp_zebra_assoc_result *results;
	unsigned int nresults;
	unsigned int nsent;
	struct prefix sent[4];
	bool kept; /* the record and the set intact and LIVING at each send */
};

static enum bgp_zebra_assoc_result record_send(const struct bgp_zebra_assoc_msg *msg, void *arg)
{
	struct history *h = arg;
	const struct bgp_zebra_assoc *a = h->a;

	if (a->state != BGP_ZEBRA_ASSOC_LIVING || a->id != h->id || a->vrf_id != h->vrf_id ||
	    bgp_zebra_assoc_sent_size(a) != h->set_size || msg->id != h->id ||
	    msg->vrf_id != h->vrf_id || msg->command != ZEBRA_NEXTHOP_UNREGISTER ||
	    msg->connected || msg->resolve_via_default || h->nsent >= h->nresults)
		h->kept = false;
	if (h->nsent < array_size(h->sent))
		prefix_copy(&h->sent[h->nsent], &msg->prefix);
	return h->nsent < h->nresults ? h->results[h->nsent++] : BGP_ZA_FAILED;
}

/* one history: a set of n prefixes, a vector of results, named or not */
static const char *cancel_history(enum bgp_zebra_assoc_event ev, unsigned int n, bool named,
				  const enum bgp_zebra_assoc_result *results, unsigned int nresults)
{
	struct bgp_zebra_assoc a;
	struct bgp_zebra_assoc_ctx ctx = up;
	struct history h = { .a = &a, .results = results, .nresults = nresults, .kept = true };
	struct prefix p;
	uint64_t id;
	unsigned int want;
	const char *why = NULL;

	bgp_zebra_assoc_init(&a);
	open_at(&a, 12, 3);
	/* registered in the reverse order: the set's order is its own */
	for (unsigned int i = n; i > 0; i--) {
		prefix_of(&p, i);
		bgp_zebra_assoc_commit_on(&a, BGP_ZA_REGISTER, &p, &up, BGP_ZA_OK, 0, 0);
	}
	id = a.id;
	h.id = id;
	h.vrf_id = a.vrf_id;
	h.set_size = n;
	ctx.named = named;

	bgp_zebra_assoc_cancel(&a, ev, &ctx, record_send, &h);

	want = named ? nresults : 0;
	if (!h.kept)
		why = "a send without the record and the set it had";
	else if (h.nsent != want)
		why = "not the set's unregisters up to the first failure";
	for (unsigned int i = 0; !why && i < h.nsent; i++) {
		prefix_of(&p, i + 1);
		if (!prefix_same(&h.sent[i], &p))
			why = "not in set order";
	}
	if (!why &&
	    (a.state != (ev == BGP_ZA_INSTANCE_END ? BGP_ZEBRA_ASSOC_ENDED : BGP_ZEBRA_ASSOC_NONE) ||
	     bgp_zebra_assoc_sent_size(&a) != 0 || a.id != 0 || bgp_zebra_assoc_living(id)))
		why = "the end not committed whatever the sends did";

	if (a.state == BGP_ZEBRA_ASSOC_LIVING)
		bgp_zebra_assoc_commit_on(&a, BGP_ZA_CONN_DOWN, NULL, &up, BGP_ZA_NOT_SENT, 0, 0);
	bgp_zebra_assoc_fini(&a);
	return why;
}

/* the named histories of a set of n: OK or BUFFERED by bits, then a FAILED or not */
static const char *named_history(enum bgp_zebra_assoc_event ev, unsigned int n, unsigned int len,
				 unsigned int bits, bool fail, unsigned int *histories)
{
	enum bgp_zebra_assoc_result v[3];
	unsigned int k = len;

	/* without a failure the vector covers the set, a failure ends a shorter one */
	if (fail ? len >= n : len != n)
		return NULL;
	for (unsigned int i = 0; i < len; i++)
		v[i] = (bits >> i) & 1 ? BGP_ZA_BUFFERED : BGP_ZA_OK;
	if (fail)
		v[k++] = BGP_ZA_FAILED;
	(*histories)++;
	return cancel_history(ev, n, true, v, k);
}

/* every named history of a set of n prefixes */
static const char *named_histories(enum bgp_zebra_assoc_event ev, unsigned int n,
				   unsigned int *histories)
{
	const char *why = NULL, *w;

	for (unsigned int len = 0; len <= n; len++)
		for (unsigned int bits = 0; bits < (1U << len); bits++)
			for (int fail = 0; fail < 2; fail++) {
				w = named_history(ev, n, len, bits, fail, histories);
				if (w && !why)
					why = w;
			}
	return why;
}

static void every_cancellation(void)
{
	unsigned int histories = 0;
	const char *why = NULL, *w;

	for (int ev = BGP_ZA_ID_CHANGE; ev <= BGP_ZA_INSTANCE_END; ev++)
		for (unsigned int n = 0; n <= 3; n++) {
			w = named_histories(ev, n, &histories);
			if (w && !why)
				why = w;
			/* not named: nothing sent */
			histories++;
			w = cancel_history(ev, n, false, NULL, 0);
			if (w && !why)
				why = w;
		}
	if (why)
		printf("  %s\n", why);
	check("every cancellation history ends once after its sends", !why && histories == 60);
}

static void answer_check(void)
{
	check("an answer is discarded exactly when its id is nonzero and not living",
	      bgp_nht_answer_check(0, false) && bgp_nht_answer_check(5, true) &&
		      !bgp_nht_answer_check(5, false));
}

/* an association in each concrete state: none, living (12, 3), ended */
static void state_at(struct bgp_zebra_assoc *a, enum bgp_zebra_assoc_state state)
{
	bgp_zebra_assoc_init(a);
	if (state == BGP_ZEBRA_ASSOC_LIVING)
		open_at(a, 12, 3);
	else if (state == BGP_ZEBRA_ASSOC_ENDED)
		bgp_zebra_assoc_commit_on(a, BGP_ZA_INSTANCE_END, NULL, &up, BGP_ZA_NOT_SENT, 0, 0);
}

/* the commit of ev without a prefix, in a child: true when the child aborts */
static bool commit_aborts(enum bgp_zebra_assoc_state state, enum bgp_zebra_assoc_event ev,
			  enum bgp_zebra_assoc_result result)
{
	struct bgp_zebra_assoc a;
	int status;
	pid_t pid;

	fflush(stdout);
	fflush(stderr);
	pid = fork();
	if (pid == 0) {
		state_at(&a, state);
		bgp_zebra_assoc_commit_on(&a, ev, NULL, &up, result, 0, 0);
		_exit(0);
	}
	if (pid < 0 || waitpid(pid, &status, 0) != pid)
		return false;
	return WIFSIGNALED(status) && WTERMSIG(status) == SIGABRT;
}

/* a register and an unregister name their prefix, in every state */
static void missing_prefix(void)
{
	static const enum bgp_zebra_assoc_state states[] = {
		BGP_ZEBRA_ASSOC_NONE,
		BGP_ZEBRA_ASSOC_LIVING,
		BGP_ZEBRA_ASSOC_ENDED,
	};
	struct bgp_zebra_assoc a;
	bool decided = true, refused = true;

	for (size_t i = 0; i < array_size(states); i++) {
		bool living = states[i] == BGP_ZEBRA_ASSOC_LIVING;

		state_at(&a, states[i]);
		for (int ev = BGP_ZA_REGISTER; ev <= BGP_ZA_UNREGISTER; ev++) {
			decided = decided &&
				  bgp_zebra_assoc_decide_on(&a, ev, NULL, &up) == BGP_ZA_ERROR;
			refused = refused && commit_aborts(states[i], ev,
							   living ? BGP_ZA_OK : BGP_ZA_NOT_SENT);
			if (living)
				refused = refused && commit_aborts(states[i], ev, BGP_ZA_BUFFERED);
		}
		if (living)
			bgp_zebra_assoc_commit_on(&a, BGP_ZA_INSTANCE_END, NULL, &up,
						  BGP_ZA_NOT_SENT, 0, 0);
		bgp_zebra_assoc_fini(&a);
	}
	check("a register or an unregister without a prefix is an error in every state", decided);
	check("the commit of a register or an unregister without a prefix is refused", refused);
}

int main(int argc, char **argv)
{
	/* first: the ids it counts are the process's first */
	ids_and_messages();
	every_row();
	every_pair();
	every_cancellation();
	answer_check();
	missing_prefix();

	printf("end.\n");
	return failed;
}
