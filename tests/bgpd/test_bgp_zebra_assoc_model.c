// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 *
 * A model of bgpd's next-hop registrations with zebra, driven through the
 * pure functions of bgpd/bgp_zebra_assoc.h: the association's transition,
 * an entry's question, what an entry does when it asks and which answers
 * it takes. It is searched breadth first and walked along scripted
 * histories. After every event it checks the invariants below.
 *
 * bgpd: the instances blue and red, VRF numbers 12 and 17, one address,
 * and per instance up to three cache entries. The kinds are the entries
 * the two cache trees can hold for the address: ordinary with or without
 * the connected flag, tracked by its interface (scoped), a gateway
 * address, colored with or without connected, a network's import check
 * with or without resolve-via-default, the same with a color; and the
 * unspecified next hop, which asks nothing. An ordinary and a gateway
 * entry have one address and one color and are two entries. A scoped
 * colored entry has no question, like a scoped one, and has no kind of its
 * own. An entry changes its connected flag, an ordinary one both ways, a
 * colored one from unset to set. A change of question, a replay and an
 * entry's end hold, register and release through the functions under test,
 * the replay in the order of the trees: color, gateway kind, interface
 * index, then the import tree.
 *
 * lib's objects, one per name: there are only the two names of the two
 * instances, no third. An object has a number or none, a place in the id
 * table or not, an instance as its info or none, and configuration keeps
 * it or not (fixed per search). The link and unlink, the enable and
 * disable hooks' lookups by name, an add that renames an object holding
 * its number under another name, an add of a name held without a number
 * while another object holds it, a delete that keeps a configured object
 * with its info and its reinsertion by name.
 *
 * zebra per number: absent, up with its tables, held down without; while
 * bgpd is away it may delete, add and rename freely. It keeps one
 * registration per number and question for bgpd's session, with its id,
 * and the question the session asked last. A register that repeats the
 * question asked last is answered alone, every other one draws an answer
 * for each registration of the number. An unregister ends the question it
 * names and forgets the last one asked. A VRF delete and the session's end
 * remove the registrations, an absent VRF draws an error reply for a
 * register and nothing for an unregister (not queued: bgpd ignores it), a
 * VRF held down ignores the message. A change of the RIB or of a policy
 * can change one question and leave another: it answers any of the
 * registrations, and a change of the RIB may give each of them two answers
 * (the removal told first). An answer carries its question and its id, not
 * what it says. Both directions are FIFO.
 *
 * A connection is up, closing (a write failed or zebra went: every send
 * fails, nothing is read, the disconnect callback is pending) or down. An
 * instance deleted while entries or a lib object still name it lives on as
 * a ghost until they go; it is deleted again only after that.
 *
 * Events: an entry made with its register, a flag change, an entry
 * removed, a RIB change and a policy change for a number, zebra's VRF add
 * and delete, zebra's changes while bgpd is away, an instance made and
 * deleted (with or without the route cleanup removing its entries), zebra
 * reads, bgpd reads, a failed write at any send of an event (inside a
 * cancellation too), zebra's end of the connection, the disconnect
 * callback, the connect with its replay and zebra's inventory.
 *
 * The evidence for the invariants is kept apart from zebra's
 * registrations. An entry is accepted when zebra reads that entry's own
 * last register; that ends with the VRF's loss in zebra, the session's or
 * the association's end, the entry's next register and its removal, and
 * not with an unregister. A register in the queue names its entry, an
 * answer in the queue names the entries whose last register zebra had read
 * when it made the answer, and a new register, a removal or the end of the
 * association takes the entry out of everything queued before. An entry
 * has taken an answer when it takes one that names it. The scripted
 * histories number the registers as well and compare every credit with the
 * numbers.
 *
 * The invariants:
 * - I1: the holders of a request are the entries that hold it, at least
 *   one. An entry that asks holds the request of its present question,
 *   every other entry holds none.
 * - I2: nothing sent is without a holder, nothing is sent outside LIVING.
 * - I3: an unregister is sent by the release of the last holder of a sent
 *   request, or by a cancellation, one for each sent request up to the
 *   first failure.
 * - I4: an entry that asks is marked only by a register that was sent, and
 *   one marked under the living id holds a sent request.
 * - I5: while the connection is up and the association lives, every entry
 *   that asks is marked.
 * - I6: an answer reaches exactly the entries that hold its question among
 *   those its color and tree select.
 * - I7: for a number never in a double hold, connected and with both
 *   queues empty: zebra holds of bgpd exactly the sent requests whose
 *   register it accepted in a VRF it kept since, with the living id.
 * - I8: in the same case an entry whose register under the living id zebra
 *   accepted has its question registered and has taken an answer made
 *   after zebra read that register. Not a colored import entry: the
 *   selection gives it no colorless answer.
 * - W2: an applied answer's id is zero or living, a discarded one has
 *   ended; under the single hold at the read, a living id's answer reaches
 *   its association's instance.
 * - W3: a send carries its instance's living id and recorded number, a
 *   cancellation is sent only while that number names the instance,
 *   nothing is sent without a living association.
 * - W4: an ended id never lives again; an end ends the association
 *   whatever the sends did and changes no cache mark.
 * - W6: a living association's number is its instance's and its
 *   connection is the current one; an id opens only while connected.
 * - W7: for a number never in a double hold, a register zebra reads finds
 *   no registration of its question or one with the same id.
 *
 * The scripted histories do not depend on a depth. Each runs to a quiet
 * state, and reads both queues to the end before something takes away what
 * I7 and I8 compare. Each invariant is shown to see its fault: a history
 * runs again with one wrong function and has to break the invariant named
 * for it.
 *
 * An answer changes nothing but the credit of the entries it names, and a
 * register always draws one after zebra read it. So an answer to a change
 * of the RIB or of a policy, one or two of them, credits nobody anew: the
 * entries it could credit have been answered or wait for the answer to
 * their register, which was made before. What it can do wrong depends on
 * the entries, its question, its color and its id alone. The short form of
 * a state therefore leaves out the queued answers that credit nobody, the
 * searches in it have no event for these changes, and each new state is
 * checked against an answer of every question and color, under each living
 * id and an ended one.
 *
 * The full form keeps every answer in the queue, both of a change that
 * tells the removal first, and has the changes of the RIB and of a policy
 * as events between any two others. The searches in it also run each event
 * from the short form of the state and compare: what is left out has to
 * make no difference to any event, whatever comes between two answers.
 *
 * The searches go breadth first, each to a depth that fits the time of a
 * unit program. None of them closes: each still finds new states at its
 * last depth. A fault that takes more events than that is not excluded by
 * them, only the scripted histories go further, on their one way each.
 * - "one entry": both instances and names, both numbers, one entry per
 *   instance. It covers an association that opens, moves and ends while an
 *   entry asks, not entries that share a question.
 * - "two entries": the same with two entries per instance, a question
 *   shared and left while the association changes, not as deep.
 * - "one number": one instance on one number, which zebra has, loses and
 *   gets back, with three entries of the kinds that have a question. No
 *   second name, no renaming, no configured VRF.
 * - "one number, every answer" with two entries and "both numbers, every
 *   answer" with one: the same two layouts in the full form.
 *
 * No search has three entries per instance over both numbers, four that
 * hold one question, or two of one kind: colored entries of several colors
 * are in a scripted history only. A history that needs more than QMAX
 * messages in one direction is cut (the cuts are counted). One address and
 * one session of bgpd: what other clients of zebra ask is not modelled. No
 * paths, labels or peers.
 *
 * With the arguments SEARCH DEPTH ENTRIES the program runs one search
 * alone, SEARCH from 0 in the order above. "2 12 2" is one number with two
 * entries to depth 12: it is not part of the default run, which has to stay
 * below a minute with the sanitizer.
 *
 * In the packed state the request an entry holds and the count of a
 * request are not stored: I1 has been checked, so they follow from the
 * entries' questions. Ids are renamed in first-occurrence order over every
 * place that holds one, an ended id stays distinct while anything names
 * it, the counter is one above every id named. The entries of an instance
 * are sorted, and the queues' names of them follow.
 */
#ifdef NDEBUG
#undef NDEBUG
#endif
#include <zebra.h>

#include "bgpd/bgp_zebra_assoc.h"

#define MODEL_CAP 10000000U

#define NI	 2 /* names and instances: blue 0, red 1 */
#define NN	 2 /* numbers: 12 is 0, 17 is 1 */
#define NUM_NONE 2 /* no number, VRF_UNKNOWN */
#define NE	 4 /* entries per instance, the fourth in a scripted history */
#define NQ	 3 /* questions, in the order of the table of requests */
#define Q_NONE	 NQ
#define QMAX	 8

/* the questions bgpd asks; nobody asks for connected via the default route */
#define Q_PLAIN	    0
#define Q_DEFAULT   1
#define Q_CONNECTED 2

/* entry kinds, in the order bgp_nht_register_nexthops() walks them */
enum ekind {
	EK_NONE,
	EK_ORD,
	EK_UNSPEC, /* the unspecified next hop, another address than the rest */
	EK_SCOPED,
	EK_GW,
	EK_COL,
	EK_IMP,
	EK_ICOL,
	EK_MAX,
};

struct ment {
	uint8_t kind, flag, marked;
	uint8_t held;	  /* the question it holds + 1, by HOLD and RELEASE alone */
	uint8_t cur;	  /* its last register was sent under the living id */
	uint8_t acc;	  /* zebra accepted that register and kept it */
	uint8_t answered; /* it took an answer made after zebra read it */
	/* not in the packed state: */
	uint8_t color;
	uint8_t taken; /* answers taken */
	uint16_t seq;  /* the number of its last register */
};

struct mreq {
	uint8_t holders, sent;
	uint8_t zacc; /* zebra accepted a register of it and kept it */
};

struct minst {
	uint8_t exists;
	uint8_t num;   /* bgp->vrf_id */
	uint8_t state; /* enum bgp_zebra_assoc_state */
	uint8_t id, rec_num, rec_cur;
	struct mreq req[NQ];
	struct ment e[NE];
};

#define INFO_NONE     0
#define INFO_INST(n)  (1 + (n))
#define INFO_GHOST(n) (3 + (n))

struct mobj {
	uint8_t exists, num, in_table, enabled, info, kept;
};

enum { ZV_ABSENT, ZV_UP, ZV_HELD };

struct mzreg {
	uint8_t present, id;
};

/* a number in zebra: its VRF, bgpd's registrations, the question asked last */
struct mzv {
	uint8_t st, name, last;
	struct mzreg reg[NQ];
};

/* the name of an entry in the queues; a ghost's entries have none */
#define WHO(n, j) ((n) * NE + (j))
#define WHO_NONE  0xff

enum { ZM_REG, ZM_UNREG };
struct zmsg {
	uint8_t type, num, q, id;
	uint8_t who;
	uint16_t seq;
};

enum { BM_ANSWER, BM_ADD, BM_DEL };
struct bmsg {
	uint8_t type, num, q, id, color, name;
	uint8_t whos; /* one bit per WHO */
	uint16_t seq; /* the last register zebra had read */
};

enum { CONN_UP, CONN_CLOSING, CONN_DOWN };

struct mstate {
	struct minst inst[NI], ghost[NI];
	struct mobj obj[NI];
	struct mzv zv[NN];
	struct zmsg tz[QMAX];
	struct bmsg tb[QMAX];
	uint8_t ntz, ntb, conn, next_id;
	uint8_t dh[NN]; /* the number has been in a double hold */
	/* not in the packed state: the last register sent and read */
	uint16_t seq, zseq;
};

/* ------------------------------------------------------------------ */
/* one step's context                                                 */
/* ------------------------------------------------------------------ */

enum inv {
	INV_I1,
	INV_I2,
	INV_I3,
	INV_I4,
	INV_I5,
	INV_I6,
	INV_I7,
	INV_I8,
	INV_W2,
	INV_W3,
	INV_W4,
	INV_W6,
	INV_W7,
	INV_STEP, /* a function under test refused what the model does */
	INV_MAX,
};

static const char *const inv_names[] = {
	"I1", "I2", "I3", "I4", "I5", "I6", "I7", "I8", "W2", "W3", "W4", "W6", "W7", "the step",
};

static int send_idx, fail_at;
static int max_entries = NE;
static bool overflow;
static unsigned int broken; /* one bit per enum inv */
static const char *broken_why;

/* what a scripted history counts */
static unsigned int n_reg, n_unreg;
static uint8_t last_unreg;

static void breaks(enum inv inv, const char *why)
{
	if (!broken)
		broken_why = why;
	broken |= 1U << inv;
}

/* ------------------------------------------------------------------ */
/* the functions under test, and one wrong one at a time               */
/* ------------------------------------------------------------------ */

enum fault {
	F_NONE,
	F_HOLD_AT_REPLAY,    /* an entry holds its question again when it asks again */
	F_RELEASE_AT_REPLAY, /* it releases the same question */
	F_MOVE_KEEPS,	     /* a change of question leaves the old request held */
	F_REFUSED_MARKS,     /* a refused register marks */
	F_FAILED_MARKS,	     /* a failed register marks */
	F_UNREGISTERS_HELD,  /* a release unregisters what another entry holds */
	F_CANCEL_STOPS,	     /* a cancellation stops at a request that is not sent */
	F_CANCEL_UNNAMED,    /* a cancellation under a number that names another */
	F_CANCEL_WITHHELD,   /* no cancellation */
	F_SENT_STAYS,	     /* the end leaves sent */
	F_ID_STAYS,	     /* the end leaves the id */
	F_END_LEFT_OUT,	     /* the disconnect does not end the association */
	F_NO_REPLAY,	     /* a connect without the replay */
	F_TAKES_ANY,	     /* an entry takes the answers to other questions */
	F_ENDED_APPLIES,     /* an ended id's answer is applied */
	F_NAME_STAYS,	     /* a removed entry stays named in its queued register */
	F_MAX,
};

static enum fault fault;

static enum bgp_zebra_assoc_decision t_decide(const struct bgp_zebra_assoc_at *at,
					      enum bgp_zebra_assoc_event ev,
					      const struct bgp_zebra_assoc_ctx *ctx)
{
	if (fault == F_UNREGISTERS_HELD && ev == BGP_ZA_RELEASE && at->holders && at->sent)
		return BGP_ZA_SEND;
	return bgp_zebra_assoc_decide(at, ev, ctx);
}

static struct bgp_zebra_assoc_step t_commit(const struct bgp_zebra_assoc_at *at,
					    enum bgp_zebra_assoc_event ev,
					    const struct bgp_zebra_assoc_ctx *ctx,
					    enum bgp_zebra_assoc_result r)
{
	if (fault == F_UNREGISTERS_HELD && ev == BGP_ZA_RELEASE && at->holders > 1)
		r = BGP_ZA_NOT_SENT;
	return bgp_zebra_assoc_commit(at, ev, ctx, r);
}

static struct bgp_nht_ask t_ask_step(enum bgp_nht_holds holds, bool has_question,
				     bool tracked_here, bool marked)
{
	struct bgp_nht_ask ask = bgp_nht_ask_step(holds, has_question, tracked_here, marked);
	bool again = holds == BGP_NHT_HOLDS_ITS_QUESTION && !marked;

	if (fault == F_HOLD_AT_REPLAY && again)
		ask.hold = true;
	if (fault == F_RELEASE_AT_REPLAY && again)
		ask.release = true;
	if (fault == F_MOVE_KEEPS)
		ask.release = false;
	return ask;
}

static bool t_ask_marks(const struct bgp_nht_ask *ask, enum bgp_zebra_assoc_result r)
{
	if (ask->send_register && ((fault == F_REFUSED_MARKS && r == BGP_ZA_NOT_SENT) ||
				   (fault == F_FAILED_MARKS && r == BGP_ZA_FAILED)))
		return true;
	return bgp_nht_ask_marks(ask, r);
}

static bool t_answer_takes(struct bgp_nht_taker taker, uint32_t color)
{
	if (fault == F_TAKES_ANY)
		taker.same_question = true;
	return bgp_nht_answer_takes(&taker, color);
}

/* the question of each kind with either flag, by the function under test */
static uint8_t question_table[EK_MAX][2];

static void make_question_table(void)
{
	struct prefix p = { .family = AF_INET, .prefixlen = IPV4_MAX_BITLEN };
	struct bgp_nht_question q;

	p.u.prefix4.s_addr = htonl(0x0a000001);
	for (int kind = EK_NONE; kind < EK_MAX; kind++)
		for (int flag = 0; flag < 2; flag++) {
			bool import = kind == EK_IMP || kind == EK_ICOL;
			struct bgp_nht_entry_facts facts = {
				.scoped = kind == EK_SCOPED,
				.unspecified = kind == EK_UNSPEC,
				.import = import,
				.connected = flag && !import,
				.exact = flag && import,
			};

			question_table[kind][flag] = Q_NONE;
			if (kind == EK_NONE || !bgp_nht_question(&facts, &p, &q))
				continue;
			assert(!q.connected || !q.resolve_via_default);
			question_table[kind][flag] = q.connected	     ? Q_CONNECTED
						     : q.resolve_via_default ? Q_DEFAULT
									     : Q_PLAIN;
		}
}

/* the present question of an entry */
static uint8_t question(const struct ment *e)
{
	return question_table[e->kind][e->flag];
}

/* ------------------------------------------------------------------ */
/* the evidence and the wire                                          */
/* ------------------------------------------------------------------ */

static void go_closing(struct mstate *s);

/* an entry is taken out of everything queued */
static void forget(struct mstate *s, int who)
{
	for (int i = 0; i < s->ntz; i++)
		if (s->tz[i].who == who)
			s->tz[i].who = WHO_NONE;
	for (int i = 0; i < s->ntb; i++)
		s->tb[i].whos &= ~(1U << who);
}

/* its last register no longer counts */
static void evidence_end(struct mstate *s, int n, int j)
{
	struct ment *e = &s->inst[n].e[j];

	/* without one nothing queued names it */
	if (!e->cur)
		return;
	e->cur = e->acc = e->answered = 0;
	forget(s, WHO(n, j));
}

/* zebra loses the VRF of a number, or bgpd's session: its registrations go */
static void zebra_loses(struct mstate *s, int v)
{
	memset(s->zv[v].reg, 0, sizeof(s->zv[v].reg));
	s->zv[v].last = Q_NONE;
	for (int n = 0; n < NI; n++) {
		struct minst *in = &s->inst[n];

		if (in->rec_num != v)
			continue;
		for (int q = 0; q < NQ; q++)
			in->req[q].zacc = 0;
		for (int j = 0; j < NE; j++)
			in->e[j].acc = 0;
	}
}

static void push_tb(struct mstate *s, struct bmsg m)
{
	if (s->ntb >= QMAX) {
		overflow = true;
		return;
	}
	s->tb[s->ntb++] = m;
}

/* zebra's answer for one registration, naming the entries whose last register it read */
static void push_answer(struct mstate *s, int v, int q, uint8_t color)
{
	struct bmsg m = {
		.type = BM_ANSWER,
		.num = v,
		.q = q,
		.id = s->zv[v].reg[q].id,
		.color = color,
		.seq = s->zseq,
	};

	for (int n = 0; n < NI; n++)
		for (int j = 0; s->inst[n].rec_num == v && j < NE; j++)
			if (s->inst[n].e[j].acc && question(&s->inst[n].e[j]) == q)
				m.whos |= 1U << WHO(n, j);
	push_tb(s, m);
}

/* bgpd's write: fails on a socket that is not up, or where the event says */
static bool transmit(struct mstate *s, struct zmsg m)
{
	if (s->conn != CONN_UP)
		return false;
	if (send_idx++ == fail_at) {
		go_closing(s);
		return false;
	}
	if (s->ntz >= QMAX) {
		overflow = true;
		return false;
	}
	s->tz[s->ntz++] = m;
	if (m.type == ZM_REG)
		n_reg++;
	else {
		n_unreg++;
		last_unreg = m.q;
	}
	return true;
}

static void go_closing(struct mstate *s)
{
	s->conn = CONN_CLOSING;
	s->ntz = s->ntb = 0;
	for (int v = 0; v < NN; v++)
		zebra_loses(s, v);
}

/* ------------------------------------------------------------------ */
/* lib's objects                                                      */
/* ------------------------------------------------------------------ */

/* the object lib's id table gives v to, or -1 */
static int table_obj(const struct mstate *s, int v)
{
	for (int n = 0; n < NI; n++)
		if (s->obj[n].exists && s->obj[n].in_table && s->obj[n].num == v)
			return n;
	return -1;
}

/* the instance named n holds a number its table entry does not give it */
static bool not_named(const struct mstate *s, int n)
{
	const struct minst *in = &s->inst[n];
	int o;

	if (!in->exists || in->num == NUM_NONE)
		return false;
	o = table_obj(s, in->num);
	return o < 0 || s->obj[o].info != INFO_INST(n);
}

static bool double_hold(const struct mstate *s, int v)
{
	for (int n = 0; n < NI; n++)
		if (not_named(s, n) && s->inst[n].num == v)
			return true;
	return false;
}

/* the recorded number names the instance */
static bool named(const struct mstate *s, int n)
{
	int o = table_obj(s, s->inst[n].rec_num);

	return s->inst[n].rec_num != NUM_NONE && o >= 0 && s->obj[o].info == INFO_INST(n);
}

/* ------------------------------------------------------------------ */
/* the association                                                    */
/* ------------------------------------------------------------------ */

static bool id_named(const struct mstate *s, uint8_t id);

static int name_of(const struct mstate *s, const struct minst *in)
{
	for (int n = 0; n < NI; n++)
		if (in == &s->inst[n] || in == &s->ghost[n])
			return n;
	return 0;
}

static bool is_current(const struct mstate *s, const struct minst *in)
{
	return in == &s->inst[0] || in == &s->inst[1];
}

static struct bgp_zebra_assoc_ctx ctx_of(const struct mstate *s, const struct minst *in)
{
	struct bgp_zebra_assoc_ctx ctx = {
		.connected = s->conn == CONN_UP,
		.known = in->num != NUM_NONE,
		.named = is_current(s, in) && named(s, name_of(s, in)),
		.same_record = in->rec_num == in->num && in->rec_cur,
	};

	return ctx;
}

/* the state with the request of q in hand, or none */
static struct bgp_zebra_assoc_at at_of(const struct minst *in, int q)
{
	struct bgp_zebra_assoc_at at = { .state = in->state };

	if (q != Q_NONE) {
		at.holders = in->req[q].holders;
		at.sent = in->req[q].sent;
	}
	return at;
}

/* the end of an id: no request is sent, no register counts; the holders stay */
static void id_end(struct mstate *s, struct minst *in)
{
	int n = name_of(s, in);

	in->id = 0;
	in->rec_num = NUM_NONE;
	in->rec_cur = 0;
	for (int q = 0; q < NQ; q++) {
		if (fault != F_SENT_STAYS)
			in->req[q].sent = 0;
		in->req[q].zacc = 0;
	}
	for (int j = 0; is_current(s, in) && j < NE; j++)
		evidence_end(s, n, j);
}

/* a commit of the association's transition, applied to the model */
static void apply(struct mstate *s, struct minst *in, int q, enum bgp_zebra_assoc_event ev,
		  const struct bgp_zebra_assoc_ctx *ctx, enum bgp_zebra_assoc_result r)
{
	struct bgp_zebra_assoc_at at = at_of(in, q);
	struct bgp_zebra_assoc_step st = t_commit(&at, ev, ctx, r);

	if (st.error) {
		breaks(INV_STEP, "the transition refused a step the model makes");
		return;
	}
	if (st.id_ended && fault != F_ID_STAYS)
		id_end(s, in);
	if (st.id_opened) {
		if (s->conn != CONN_UP)
			breaks(INV_W6, "an id opened while not connected");
		/* the next id is named nowhere */
		if (id_named(s, s->next_id))
			breaks(INV_W4, "an id opened that something still names");
		in->id = s->next_id++;
		in->rec_num = in->num;
		in->rec_cur = 1;
	}
	in->state = st.next.state;
	if (q == Q_NONE)
		return;
	in->req[q].holders = st.next.holders;
	if (st.id_ended)
		return;
	in->req[q].sent = st.next.sent;
	if (!st.next.sent)
		in->req[q].zacc = 0;
}

/* the entries other than e that hold q, counted from the entries */
static int others_hold(const struct minst *in, const struct ment *e, int q)
{
	int n = 0;

	for (int j = 0; j < NE; j++)
		n += &in->e[j] != e && in->e[j].held == q + 1;
	return n;
}

/* ------------------------------------------------------------------ */
/* the entries                                                        */
/* ------------------------------------------------------------------ */

static void entry_hold(struct mstate *s, struct minst *in, struct ment *e, int q)
{
	struct bgp_zebra_assoc_ctx ctx = ctx_of(s, in);

	apply(s, in, q, BGP_ZA_HOLD, &ctx, BGP_ZA_NOT_SENT);
	e->held = q + 1;
}

static struct zmsg message(const struct minst *in, int type, int q)
{
	struct zmsg m = {
		.type = type,
		.num = in->rec_num,
		.q = q,
		.id = in->id,
		.who = WHO_NONE,
	};

	/* W3 */
	if (in->state != BGP_ZEBRA_ASSOC_LIVING || in->id == 0 || in->rec_num == NUM_NONE)
		breaks(INV_W3, "a send without a living association");
	return m;
}

static enum bgp_zebra_assoc_result entry_register(struct mstate *s, struct minst *in,
						  struct ment *e, int q)
{
	struct bgp_zebra_assoc_ctx ctx = ctx_of(s, in);
	struct bgp_zebra_assoc_at at = at_of(in, q);
	enum bgp_zebra_assoc_decision d = t_decide(&at, BGP_ZA_REGISTER, &ctx);
	enum bgp_zebra_assoc_result r = BGP_ZA_NOT_SENT;
	int n = name_of(s, in), j = e - in->e;
	struct zmsg m;

	if (d == BGP_ZA_ERROR) {
		breaks(INV_STEP, "the transition refused a register the model makes");
		return r;
	}
	evidence_end(s, n, j);
	if (d == BGP_ZA_SEND) {
		m = message(in, ZM_REG, q);
		m.who = WHO(n, j);
		m.seq = e->seq = ++s->seq;
		r = transmit(s, m) ? BGP_ZA_OK : BGP_ZA_FAILED;
	}
	apply(s, in, q, BGP_ZA_REGISTER, &ctx, r);
	e->cur = r == BGP_ZA_OK;
	return r;
}

static void entry_release(struct mstate *s, struct minst *in, struct ment *e, int q)
{
	struct bgp_zebra_assoc_ctx ctx = ctx_of(s, in);
	struct bgp_zebra_assoc_at at = at_of(in, q);
	enum bgp_zebra_assoc_decision d = t_decide(&at, BGP_ZA_RELEASE, &ctx);
	enum bgp_zebra_assoc_result r = BGP_ZA_NOT_SENT;

	if (d == BGP_ZA_ERROR) {
		breaks(INV_STEP, "the transition refused a release the model makes");
		return;
	}
	if (d == BGP_ZA_SEND) {
		if (others_hold(in, e, q) || !in->req[q].sent)
			breaks(INV_I3, "an unregister that is not the last holder's of a sent one");
		r = transmit(s, message(in, ZM_UNREG, q)) ? BGP_ZA_OK : BGP_ZA_FAILED;
	} else if (in->state == BGP_ZEBRA_ASSOC_LIVING && in->req[q].sent && !others_hold(in, e, q))
		breaks(INV_I3, "the last holder of a sent request leaves without an unregister");
	apply(s, in, q, BGP_ZA_RELEASE, &ctx, r);
	if (e->held == q + 1)
		e->held = 0;
}

/* an entry asks */
static void entry_ask(struct mstate *s, struct minst *in, struct ment *e)
{
	enum bgp_zebra_assoc_result r = BGP_ZA_NOT_SENT;
	enum bgp_nht_holds holds = BGP_NHT_HOLDS_ANOTHER;
	uint8_t q = question(e), held = e->held;
	struct bgp_nht_ask ask;

	if (!held)
		holds = BGP_NHT_HOLDS_NOTHING;
	else if (held == q + 1)
		holds = BGP_NHT_HOLDS_ITS_QUESTION;
	ask = t_ask_step(holds, q != Q_NONE, e->kind == EK_SCOPED, e->marked);
	if (ask.error) {
		breaks(INV_STEP, "an entry asks in a state it cannot be in");
		return;
	}
	if (ask.hold)
		entry_hold(s, in, e, q);
	if (ask.send_register)
		r = entry_register(s, in, e, q);
	if (ask.release)
		entry_release(s, in, e, held - 1);
	e->marked = t_ask_marks(&ask, r);
	if (ask.send_register && e->marked && r != BGP_ZA_OK)
		breaks(INV_I4, "a mark without a register sent");
}

/* bgp_nht_register_nexthops(): every entry in tree order */
static void replay(struct mstate *s, struct minst *in)
{
	if (fault == F_NO_REPLAY)
		return;
	for (int k = EK_ORD; k < EK_MAX; k++)
		for (int j = 0; j < NE; j++)
			if (in->e[j].kind == k)
				entry_ask(s, in, &in->e[j]);
}

static void unmark_all(struct minst *in)
{
	for (int j = 0; j < NE; j++)
		in->e[j].marked = 0;
}

/* bnc_free(): the entry ends, whatever ended it, and releases what it holds */
static void entry_remove(struct mstate *s, struct minst *in, int j)
{
	struct ment *e = &in->e[j];

	if (e->held)
		entry_release(s, in, e, e->held - 1);
	if (is_current(s, in) && fault != F_NAME_STAYS)
		forget(s, WHO(name_of(s, in), j));
	memset(e, 0, sizeof(*e));
}

/* ------------------------------------------------------------------ */
/* the ends and the open                                              */
/* ------------------------------------------------------------------ */

/* the cancellation's sends: returns the last request sent, r its result */
static int cancel(struct mstate *s, struct minst *in, enum bgp_zebra_assoc_event ev,
		  const struct bgp_zebra_assoc_ctx *ctx, enum bgp_zebra_assoc_result *r)
{
	int last = Q_NONE;

	for (int q = 0; q < NQ; q++) {
		struct bgp_zebra_assoc_at at = at_of(in, q);

		if (t_decide(&at, ev, ctx) != BGP_ZA_SEND) {
			if (fault == F_CANCEL_STOPS && at.holders)
				break;
			continue;
		}
		if (!named(s, name_of(s, in)))
			breaks(INV_W3, "a cancellation under a number that does not name it");
		*r = transmit(s, message(in, ZM_UNREG, q)) ? BGP_ZA_OK : BGP_ZA_FAILED;
		last = q;
		if (*r == BGP_ZA_FAILED)
			break;
	}
	return last;
}

/* bgp_nht_assoc_end(): the cancellation, then the end */
static void assoc_end(struct mstate *s, int n, enum bgp_zebra_assoc_event ev)
{
	struct minst *in = &s->inst[n];
	struct bgp_zebra_assoc_ctx ctx = ctx_of(s, in);
	enum bgp_zebra_assoc_result r = BGP_ZA_NOT_SENT;
	bool lived = in->state == BGP_ZEBRA_ASSOC_LIVING;
	unsigned int before = n_unreg, want = 0;
	uint8_t marks[NE];
	int last;

	if (fault == F_CANCEL_UNNAMED)
		ctx.named = true;
	if (fault == F_CANCEL_WITHHELD)
		ctx.named = false;
	for (int j = 0; j < NE; j++)
		marks[j] = in->e[j].marked;
	for (int q = 0; q < NQ; q++)
		want += in->req[q].sent;
	last = cancel(s, in, ev, &ctx, &r);
	if (ctx.named && r != BGP_ZA_FAILED && n_unreg - before != want && !overflow)
		breaks(INV_I3, "a cancellation that is not one unregister per sent request");
	apply(s, in, last, ev, &ctx, r);
	/* W4 */
	if (lived && (in->state == BGP_ZEBRA_ASSOC_LIVING || in->id))
		breaks(INV_W4, "the association lives on after its end");
	for (int j = 0; j < NE; j++)
		if (marks[j] != in->e[j].marked)
			breaks(INV_W4, "the end changed a cache mark");
}

/* bgp_zebra_instance_register(): OPEN, then the replay */
static void instance_register(struct mstate *s, int n)
{
	struct minst *in = &s->inst[n];
	struct bgp_zebra_assoc_ctx ctx = ctx_of(s, in);
	struct bgp_zebra_assoc_at at = at_of(in, Q_NONE);

	if (s->conn != CONN_UP)
		return;
	if (t_decide(&at, BGP_ZA_OPEN, &ctx) == BGP_ZA_ERROR) {
		breaks(INV_STEP, "an OPEN on an association it cannot open");
		return;
	}
	apply(s, in, Q_NONE, BGP_ZA_OPEN, &ctx, BGP_ZA_NOT_SENT);
	replay(s, in);
}

/* bgp_vrf_link() and bgp_vrf_unlink() with the end at an id change */
static void vrf_link(struct mstate *s, int n, int o)
{
	if (s->inst[n].num != s->obj[o].num)
		assoc_end(s, n, BGP_ZA_ID_CHANGE);
	s->inst[n].num = s->obj[o].num;
	if (s->obj[o].info != INFO_INST(n))
		s->obj[o].info = INFO_INST(n);
}

static void vrf_unlink(struct mstate *s, int n, int o)
{
	if (s->inst[n].num != NUM_NONE)
		assoc_end(s, n, BGP_ZA_ID_CHANGE);
	s->inst[n].num = NUM_NONE;
	if (s->obj[o].info == INFO_INST(n))
		s->obj[o].info = INFO_NONE;
}

/* bgp_vrf_enable() of the object of name o */
static void hook_enable(struct mstate *s, int o)
{
	struct minst *in = &s->inst[o];

	if (!in->exists || in->num == s->obj[o].num)
		return;
	vrf_link(s, o, o);
	instance_register(s, o);
}

/* bgp_vrf_disable(): bgp_instance_down()'s cleanup, then the unlink */
static void hook_disable(struct mstate *s, int o)
{
	struct minst *in = &s->inst[o];

	if (!in->exists)
		return;
	unmark_all(in);
	vrf_unlink(s, o, o);
}

/* the add of (v, name n) in lib: vrf_get(), then vrf_enable() */
static void lib_add(struct mstate *s, int v, int n)
{
	int o = s->obj[n].exists ? n : -1;

	if (o >= 0 && s->obj[o].num != NUM_NONE && s->obj[o].num != v)
		return; /* a known name under another known number is refused */
	if (o < 0)
		o = table_obj(s, v);
	if (o < 0) {
		o = n;
		memset(&s->obj[o], 0, sizeof(s->obj[o]));
		s->obj[o].exists = 1;
		s->obj[o].num = NUM_NONE;
	}
	if (s->obj[o].num == NUM_NONE) {
		s->obj[o].num = v;
		s->obj[o].in_table = table_obj(s, v) < 0;
	}
	if (o != n) {
		/* the object holding v under another name takes the name, no hook */
		s->obj[n] = s->obj[o];
		memset(&s->obj[o], 0, sizeof(s->obj[o]));
		o = n;
	}
	if (!s->obj[o].enabled) {
		s->obj[o].enabled = 1;
		hook_enable(s, o);
	}
}

/* the delete of v in lib: vrf_delete() of the object the table gives v to */
static void lib_del(struct mstate *s, int v)
{
	int o = table_obj(s, v);

	if (o < 0)
		return;
	if (s->obj[o].enabled) {
		s->obj[o].enabled = 0;
		hook_disable(s, o);
	}
	s->obj[o].num = NUM_NONE;
	s->obj[o].in_table = 0;
	if (!s->obj[o].kept)
		memset(&s->obj[o], 0, sizeof(s->obj[o]));
}

/* ------------------------------------------------------------------ */
/* the reads                                                          */
/* ------------------------------------------------------------------ */

/*
 * The entries an answer is for, from what they hold: of its question, and
 * selected by color and tree. A colorless answer reaches the colorless
 * entries of both trees and the colored next hops, a colored one the
 * entries of the color.
 */
static bool meant_for(const struct ment *e, const struct bmsg *m)
{
	if (e->held != m->q + 1)
		return false;
	switch (e->kind) {
	case EK_ORD:
	case EK_GW:
	case EK_IMP:
		return m->color == 0;
	case EK_COL:
		return m->color == 0 || m->color == e->color;
	case EK_ICOL:
		return m->color == e->color;
	default:
		return false;
	}
}

static int owner_of(const struct mstate *s, uint8_t id)
{
	for (int n = 0; n < NI; n++)
		if (id && s->inst[n].state == BGP_ZEBRA_ASSOC_LIVING && s->inst[n].id == id)
			return n;
	return -1;
}

/* an entry takes an answer; one that names it answers its last register */
static void entry_take(struct minst *in, int n, int j, const struct bmsg *m, bool current)
{
	struct ment *e = &in->e[j];

	e->taken++;
	if (!current || !(m->whos & (1U << WHO(n, j))))
		return;
	if (m->seq < e->seq)
		breaks(INV_I8, "an answer made before zebra read the entry's register");
	e->answered = 1;
}

/* an answer against every entry of an instance; read: it is read, and taken */
static void dispatch(struct mstate *s, struct minst *target, const struct bmsg *m, bool read)
{
	for (int j = 0; j < NE; j++) {
		struct ment *e = &target->e[j];
		struct bgp_nht_taker taker = {
			.same_question = question(e) == m->q,
			.import = e->kind == EK_IMP || e->kind == EK_ICOL,
			.gateway = e->kind == EK_GW,
			.color = e->color,
		};
		bool takes;

		if (e->kind == EK_NONE)
			continue;
		takes = t_answer_takes(taker, m->color);
		if (takes != meant_for(e, m))
			breaks(INV_I6,
			       "an answer reached other entries than those of its question");
		if (read && takes)
			entry_take(target, name_of(s, target), j, m, is_current(s, target));
	}
}

/* bgp_nexthop_update(): the check of the id, the instance of the number, the entries */
static void answer_read(struct mstate *s, const struct bmsg *m, bool read)
{
	int o = table_obj(s, m->num);
	struct minst *target;
	bool living, pass;
	int owner;

	if (o < 0 || s->obj[o].info == INFO_NONE)
		return;
	target = s->obj[o].info <= INFO_INST(NI - 1) ? &s->inst[s->obj[o].info - 1]
						     : &s->ghost[s->obj[o].info - 3];
	owner = owner_of(s, m->id);
	living = owner >= 0;
	pass = bgp_nht_answer_check(m->id, living) || fault == F_ENDED_APPLIES;

	if (!pass) {
		if (m->id == 0 || living)
			breaks(INV_W2, "an answer discarded whose id has not ended");
		return;
	}
	if (m->id != 0 && !living)
		breaks(INV_W2, "an answer applied with an ended id");
	if (living && !double_hold(s, m->num) && target != &s->inst[owner])
		breaks(INV_W2, "a living id's answer reached another instance");
	dispatch(s, target, m, read);
}

/* zebra accepted a register: its request, and the entry that sent it */
static void accepted(struct mstate *s, const struct zmsg *m)
{
	struct ment *e;

	s->zseq = m->seq;
	for (int n = 0; n < NI; n++) {
		struct minst *in = &s->inst[n];

		if (in->state == BGP_ZEBRA_ASSOC_LIVING && in->id == m->id && in->req[m->q].sent)
			in->req[m->q].zacc = 1;
	}
	if (m->who == WHO_NONE)
		return;
	e = &s->inst[m->who / NE].e[m->who % NE];
	if (e->seq != m->seq)
		breaks(INV_I8, "a register credits an entry that did not send it last");
	e->acc = 1;
}

static void zebra_read(struct mstate *s)
{
	struct zmsg m = s->tz[0];
	struct mzv *zv = &s->zv[m.num];
	struct mzreg *r = &zv->reg[m.q];
	bool again;

	s->ntz--;
	memmove(&s->tz[0], &s->tz[1], s->ntz * sizeof(s->tz[0]));

	if (m.type == ZM_REG && !s->dh[m.num] && r->present && r->id != m.id)
		breaks(INV_W7, "a register meets another id's registration");
	if (zv->st != ZV_UP)
		return; /* an error reply, or a VRF without tables */
	if (m.type == ZM_UNREG) {
		memset(r, 0, sizeof(*r));
		zv->last = Q_NONE;
		return;
	}
	again = r->present && zv->last == m.q;
	r->present = 1;
	r->id = m.id;
	zv->last = m.q;
	accepted(s, &m);
	/* the question asked last again: its answer alone, else the whole address */
	for (int q = 0; q < NQ; q++)
		if (zv->reg[q].present && (!again || q == m.q))
			push_answer(s, m.num, q, 0);
}

static void bgpd_read(struct mstate *s)
{
	struct bmsg m = s->tb[0];

	s->ntb--;
	memmove(&s->tb[0], &s->tb[1], s->ntb * sizeof(s->tb[0]));
	switch (m.type) {
	case BM_ANSWER:
		answer_read(s, &m, true);
		break;
	case BM_ADD:
		lib_add(s, m.num, m.name);
		break;
	case BM_DEL:
		lib_del(s, m.num);
		break;
	}
}

static void instance_delete(struct mstate *s, int n, bool cleanup)
{
	struct minst *in = &s->inst[n];

	for (int j = 0; cleanup && j < NE; j++)
		if (in->e[j].kind)
			entry_remove(s, in, j);
	assoc_end(s, n, BGP_ZA_INSTANCE_END);
	if (s->obj[n].exists)
		vrf_unlink(s, n, n);
	for (int o = 0; o < NI; o++)
		if (s->obj[o].exists && s->obj[o].info == INFO_INST(n))
			s->obj[o].info = INFO_GHOST(n);
	s->ghost[n] = *in;
	memset(in, 0, sizeof(*in));
	in->num = in->rec_num = NUM_NONE;
}

/* ------------------------------------------------------------------ */
/* events                                                             */
/* ------------------------------------------------------------------ */

enum mev {
	EV_ENTRY,  /* a: instance, b: kind and flag, as entry_kinds[] */
	EV_FLAG,   /* a: instance, b: slot */
	EV_REMOVE, /* a: instance or ghost (2 + name), b: slot */
	EV_RIB,	   /* a: number, b: the questions answered, c: twice each */
	EV_POLICY, /* a: number, b: the questions answered */
	EV_ZADD,   /* a: number, b: name */
	EV_ZDEL,   /* a: number */
	EV_ZAWAY,  /* b: zebra's VRF at 12, c: at 17, as zv_of[] */
	EV_IMAKE,  /* a: name */
	EV_IDEL,   /* a: name, b: cleanup */
	EV_ZREAD,
	EV_BREAD,
	EV_CLOSE,
	EV_DISC,
	EV_CONN,
	EV_MAX,
};

static const char *const ev_names[] = {
	"entry made",
	"flag change",
	"entry removed",
	"RIB change",
	"policy change",
	"zebra adds",
	"zebra deletes",
	"zebra while away",
	"instance made",
	"instance deleted",
	"zebra reads",
	"bgpd reads",
	"zebra ends the connection",
	"disconnect callback",
	"connect",
};

/* what an entry is made as; the ones from K_ASKING on have a question */
enum {
	K_SCOPED,
	K_UNSPEC,
	K_ASKING,
	K_ORD = K_ASKING,
	K_ORD_CONNECTED,
	K_GW,
	K_COL,
	K_COL_CONNECTED,
	K_IMP,
	K_IMP_DEFAULT,
	K_ICOL,
	K_ICOL_DEFAULT,
	K_MAX,
};

static const uint8_t entry_kinds[K_MAX][2] = {
	[K_SCOPED] = { EK_SCOPED, 0 },
	[K_UNSPEC] = { EK_UNSPEC, 0 },
	[K_ORD] = { EK_ORD, 0 },
	[K_ORD_CONNECTED] = { EK_ORD, 1 },
	[K_GW] = { EK_GW, 0 },
	[K_COL] = { EK_COL, 0 },
	[K_COL_CONNECTED] = { EK_COL, 1 },
	[K_IMP] = { EK_IMP, 0 },
	[K_IMP_DEFAULT] = { EK_IMP, 1 },
	[K_ICOL] = { EK_ICOL, 0 },
	[K_ICOL_DEFAULT] = { EK_ICOL, 1 },
};

/* zebra's VRF of a number: absent, up or held down, under either name */
enum { Z_ABSENT, Z_UP_BLUE, Z_UP_RED, Z_HELD_BLUE, Z_HELD_RED, Z_MAX };

static const uint8_t zv_of[Z_MAX][2] = {
	{ ZV_ABSENT, 0 }, { ZV_UP, 0 }, { ZV_UP, 1 }, { ZV_HELD, 0 }, { ZV_HELD, 1 },
};

#define COLOR 10

static uint8_t color_of(int kind)
{
	return kind == EK_COL || kind == EK_ICOL ? COLOR : 0;
}

static uint32_t code(int ev, int a, int b, int c)
{
	return ev | a << 8 | b << 12 | c << 16;
}

/* a scripted history may have a color per colored entry */
static bool colors_apart;

static bool run_entry(struct mstate *s, int n, int b)
{
	struct minst *in = &s->inst[n];
	uint8_t kind = entry_kinds[b][0];
	int slot = -1, used = 0;

	if (!in->exists)
		return false;
	for (int j = 0; j < NE; j++) {
		if (in->e[j].kind == kind && !colors_apart)
			return false;
		if (in->e[j].kind)
			used++;
		else if (slot < 0)
			slot = j;
	}
	if (slot < 0 || used >= max_entries)
		return false;
	in->e[slot].kind = kind;
	in->e[slot].flag = entry_kinds[b][1];
	in->e[slot].color = color_of(kind) + (colors_apart ? slot : 0);
	entry_ask(s, in, &in->e[slot]);
	return true;
}

/* another requirement of an entry: the mark goes, the entry asks */
static bool run_flag(struct mstate *s, int n, int j)
{
	struct minst *in = &s->inst[n];
	struct ment *e = &in->e[j];

	if (!in->exists || (e->kind != EK_ORD && !(e->kind == EK_COL && !e->flag)))
		return false;
	e->flag ^= 1;
	e->marked = 0;
	entry_ask(s, in, e);
	return true;
}

/* zebra answers the registrations of a mask, twice each or once */
static bool run_answers(struct mstate *s, int v, unsigned int mask, bool twice, uint8_t color)
{
	unsigned int present = 0;

	for (int q = 0; q < NQ; q++)
		present |= s->zv[v].reg[q].present << q;
	if (s->zv[v].st != ZV_UP || s->conn != CONN_UP || (mask & ~present))
		return false;
	for (int q = 0; q < NQ; q++)
		for (int i = 0; (mask & (1U << q)) && i <= twice; i++)
			push_answer(s, v, q, color);
	return true;
}

static bool run_zebra_add(struct mstate *s, int v, int n)
{
	if (s->conn != CONN_UP || s->zv[v].st != ZV_ABSENT ||
	    (s->zv[!v].st != ZV_ABSENT && s->zv[!v].name == n))
		return false;
	s->zv[v].st = ZV_UP;
	s->zv[v].name = n;
	push_tb(s, (struct bmsg){ .type = BM_ADD, .num = v, .name = n });
	return true;
}

static bool run_zebra_delete(struct mstate *s, int v)
{
	if (s->zv[v].st == ZV_ABSENT || s->conn != CONN_UP)
		return false;
	zebra_loses(s, v);
	s->zv[v].st = ZV_ABSENT;
	s->zv[v].name = 0;
	push_tb(s, (struct bmsg){ .type = BM_DEL, .num = v });
	return true;
}

/* zebra's VRFs after its time away: b for 12, c for 17 */
static bool run_zebra_away(struct mstate *s, int b, int c)
{
	const uint8_t *to[NN] = { zv_of[b], zv_of[c] };
	bool same = true;

	for (int v = 0; v < NN; v++)
		same = same && s->zv[v].st == to[v][0] && s->zv[v].name == to[v][1];
	if (s->conn != CONN_DOWN || same ||
	    (to[0][0] != ZV_ABSENT && to[1][0] != ZV_ABSENT && to[0][1] == to[1][1]))
		return false;
	for (int v = 0; v < NN; v++) {
		s->zv[v].st = to[v][0];
		s->zv[v].name = to[v][1];
	}
	return true;
}

static bool run_instance_make(struct mstate *s, int n)
{
	struct minst *in = &s->inst[n];

	if (in->exists)
		return false;
	memset(in, 0, sizeof(*in));
	in->exists = 1;
	in->num = NUM_NONE;
	in->rec_num = NUM_NONE;
	if (s->obj[n].exists)
		vrf_link(s, n, n);
	if (in->num != NUM_NONE)
		instance_register(s, n);
	return true;
}

static bool run_disconnect(struct mstate *s)
{
	if (s->conn != CONN_CLOSING)
		return false;
	s->conn = CONN_DOWN;
	for (int n = 0; n < NI; n++) {
		struct minst *in = &s->inst[n];
		struct bgp_zebra_assoc_ctx ctx = ctx_of(s, in);

		if (!in->exists)
			continue;
		if (fault != F_END_LEFT_OUT)
			apply(s, in, Q_NONE, BGP_ZA_CONN_DOWN, &ctx, BGP_ZA_NOT_SENT);
		unmark_all(in);
	}
	return true;
}

/* the connect: every association, then every instance's register call */
static bool run_connect(struct mstate *s)
{
	if (s->conn != CONN_DOWN)
		return false;
	s->conn = CONN_UP;
	for (int n = 0; n < NI; n++)
		s->inst[n].rec_cur = 0;
	/* zebra's inventory, queued at the hello */
	for (int v = 0; v < NN; v++)
		if (s->zv[v].st != ZV_ABSENT)
			push_tb(s,
				(struct bmsg){ .type = BM_ADD, .num = v, .name = s->zv[v].name });
	for (int n = 0; n < NI; n++) {
		struct bgp_zebra_assoc_ctx ctx = ctx_of(s, &s->inst[n]);

		if (s->inst[n].exists)
			apply(s, &s->inst[n], Q_NONE, BGP_ZA_CONN_UP, &ctx, BGP_ZA_NOT_SENT);
	}
	for (int n = 0; n < NI; n++)
		if (s->inst[n].exists && s->inst[n].num != NUM_NONE)
			instance_register(s, n);
	return true;
}

/* run one event; false, with nothing changed, when it is not enabled in this state */
static bool run(struct mstate *s, uint32_t c)
{
	int ev = c & 0xff, a = (c >> 8) & 0xf, b = (c >> 12) & 0xf, cc = (c >> 16) & 0xf;
	struct minst *in;

	switch (ev) {
	case EV_ENTRY:
		return run_entry(s, a, b);
	case EV_FLAG:
		return run_flag(s, a, b);
	case EV_REMOVE:
		in = a < NI ? &s->inst[a] : &s->ghost[a - NI];
		if (!in->e[b].kind)
			return false;
		entry_remove(s, in, b);
		return true;
	case EV_RIB:
		return run_answers(s, a, b, cc, 0);
	case EV_POLICY:
		return run_answers(s, a, b, false, COLOR);
	case EV_ZADD:
		return run_zebra_add(s, a, b);
	case EV_ZDEL:
		return run_zebra_delete(s, a);
	case EV_ZAWAY:
		return run_zebra_away(s, b, cc);
	case EV_IMAKE:
		return run_instance_make(s, a);
	case EV_IDEL:
		if (!s->inst[a].exists || s->ghost[a].exists)
			return false;
		instance_delete(s, a, b);
		return true;
	case EV_ZREAD:
		if (!s->ntz || s->conn != CONN_UP)
			return false;
		zebra_read(s);
		return true;
	case EV_BREAD:
		if (!s->ntb || s->conn != CONN_UP)
			return false;
		bgpd_read(s);
		return true;
	case EV_CLOSE:
		if (s->conn != CONN_UP)
			return false;
		go_closing(s);
		return true;
	case EV_DISC:
		return run_disconnect(s);
	case EV_CONN:
		return run_connect(s);
	}
	return false;
}

/* every event code of a search, once */
static uint32_t codes[256];
static unsigned int ncodes;

/* the events of ninst instances, nnum numbers and nent slots; answers: with those of the full form */
static void make_codes(int ninst, int nnum, int nent, bool answers)
{
	bool both = ninst == NI;

	ncodes = 0;
	for (int n = 0; n < ninst; n++) {
		for (int k = both ? 0 : K_ASKING; k < K_MAX; k++)
			codes[ncodes++] = code(EV_ENTRY, n, k, 0);
		for (int j = 0; j < nent; j++) {
			codes[ncodes++] = code(EV_FLAG, n, j, 0);
			codes[ncodes++] = code(EV_REMOVE, n, j, 0);
			if (both)
				codes[ncodes++] = code(EV_REMOVE, n + NI, j, 0);
		}
		if (!both)
			continue;
		codes[ncodes++] = code(EV_IMAKE, n, 0, 0);
		codes[ncodes++] = code(EV_IDEL, n, 0, 0);
		codes[ncodes++] = code(EV_IDEL, n, 1, 0);
	}
	for (int v = 0; v < nnum; v++) {
		codes[ncodes++] = code(EV_ZDEL, v, 0, 0);
		for (int n = 0; n < ninst; n++)
			codes[ncodes++] = code(EV_ZADD, v, n, 0);
		for (int mask = 1; answers && mask < 1 << NQ; mask++) {
			codes[ncodes++] = code(EV_RIB, v, mask, 0);
			codes[ncodes++] = code(EV_RIB, v, mask, 1);
			codes[ncodes++] = code(EV_POLICY, v, mask, 0);
		}
	}
	for (int x = 0; x < Z_MAX; x++)
		for (int y = 0; y < Z_MAX; y++)
			if (both || (y == Z_ABSENT && x != Z_UP_RED && x != Z_HELD_RED))
				codes[ncodes++] = code(EV_ZAWAY, 0, x, y);
	codes[ncodes++] = code(EV_ZREAD, 0, 0, 0);
	codes[ncodes++] = code(EV_BREAD, 0, 0, 0);
	codes[ncodes++] = code(EV_CLOSE, 0, 0, 0);
	codes[ncodes++] = code(EV_DISC, 0, 0, 0);
	codes[ncodes++] = code(EV_CONN, 0, 0, 0);
	assert(ncodes <= array_size(codes));
}

/* ------------------------------------------------------------------ */
/* the invariants after a step, and the normal form                   */
/* ------------------------------------------------------------------ */

static bool id_named(const struct mstate *s, uint8_t id)
{
	for (int n = 0; n < NI; n++)
		if (s->inst[n].id == id)
			return true;
	for (int i = 0; i < s->ntz; i++)
		if (s->tz[i].id == id)
			return true;
	for (int i = 0; i < s->ntb; i++)
		if (s->tb[i].type == BM_ANSWER && s->tb[i].id == id)
			return true;
	for (int v = 0; v < NN; v++)
		for (int q = 0; q < NQ; q++)
			if (s->zv[v].reg[q].present && s->zv[v].reg[q].id == id)
				return true;
	return false;
}

/* I1 and I2, from the entries of an instance or a ghost */
static void check_requests(const struct minst *in)
{
	uint8_t count[NQ] = {};

	for (int j = 0; j < NE; j++) {
		const struct ment *e = &in->e[j];
		uint8_t q = question(e);

		if (e->held != (q == Q_NONE ? 0 : q + 1))
			breaks(INV_I1, "an entry does not hold its present question alone");
		if (e->held)
			count[e->held - 1]++;
	}
	for (int q = 0; q < NQ; q++) {
		if (in->req[q].holders != count[q])
			breaks(INV_I1, "the holders are not the entries that hold the request");
		if (!in->req[q].sent)
			continue;
		if (!in->req[q].holders)
			breaks(INV_I2, "a sent request without a holder");
		if (in->state != BGP_ZEBRA_ASSOC_LIVING)
			breaks(INV_I2, "a sent request outside LIVING");
	}
}

/* I4, I5 and W6 of an instance */
static void check_instance(const struct mstate *s, const struct minst *in)
{
	bool living = in->state == BGP_ZEBRA_ASSOC_LIVING;

	if (living && (in->rec_num != in->num || !in->rec_cur || s->conn == CONN_DOWN))
		breaks(INV_W6, "a living association off its instance's number or connection");
	for (int j = 0; j < NE; j++) {
		const struct ment *e = &in->e[j];

		if (question(e) == Q_NONE)
			continue;
		if (e->marked && e->cur && (!living || !e->held || !in->req[e->held - 1].sent))
			breaks(INV_I4, "marked under the living id without a sent request");
		if (living && s->conn == CONN_UP && !e->marked)
			breaks(INV_I5, "an entry of a living association has not asked");
	}
}

/* I7 for a number: what zebra holds against what was sent and accepted */
static void check_registrations(const struct mstate *s, int v)
{
	const struct minst *a = NULL;

	for (int n = 0; n < NI; n++)
		if (s->inst[n].state == BGP_ZEBRA_ASSOC_LIVING && s->inst[n].rec_num == v)
			a = &s->inst[n];
	for (int q = 0; q < NQ; q++) {
		const struct mzreg *r = &s->zv[v].reg[q];

		if (r->present && (!a || !a->req[q].sent || r->id != a->id))
			breaks(INV_I7, "zebra holds a registration no living association sent");
		if (a && a->req[q].sent && a->req[q].zacc && (!r->present || r->id != a->id))
			breaks(INV_I7, "zebra lost a registration it accepted and kept");
	}
}

/* I8 for an instance */
static void check_promise(const struct mstate *s, const struct minst *in)
{
	for (int j = 0; j < NE; j++) {
		const struct ment *e = &in->e[j];
		uint8_t q = question(e);
		const struct mzreg *r;

		if (q == Q_NONE || e->kind == EK_ICOL || !e->cur || !e->acc)
			continue;
		r = &s->zv[in->num].reg[q];
		if (!r->present || r->id != in->id)
			breaks(INV_I8, "an entry's question is no longer registered");
		if (!e->answered)
			breaks(INV_I8, "an entry without the answer to its own register");
	}
}

static void invariants(struct mstate *s)
{
	for (int v = 0; v < NN; v++)
		if (double_hold(s, v))
			s->dh[v] = 1;

	for (int n = 0; n < NI; n++) {
		if (s->ghost[n].state == BGP_ZEBRA_ASSOC_LIVING)
			breaks(INV_W6, "a deleted instance's association lives");
		check_requests(&s->ghost[n]);
		check_requests(&s->inst[n]);
		check_instance(s, &s->inst[n]);
	}
	if (s->conn != CONN_UP || s->ntz || s->ntb)
		return;
	for (int v = 0; v < NN; v++)
		if (!s->dh[v])
			check_registrations(s, v);
	for (int n = 0; n < NI; n++)
		if (s->inst[n].state == BGP_ZEBRA_ASSOC_LIVING && !s->dh[s->inst[n].num])
			check_promise(s, &s->inst[n]);
}

static unsigned int ent_key(const struct ment *e)
{
	return e->kind << 5 | e->flag << 4 | e->marked << 3 | e->cur << 2 | e->acc << 1 |
	       e->answered;
}

/* the queues' names of two entries of an instance change places */
static void swap_names(struct mstate *s, int a, int b)
{
	for (int i = 0; i < s->ntz; i++) {
		if (s->tz[i].who == a)
			s->tz[i].who = b;
		else if (s->tz[i].who == b)
			s->tz[i].who = a;
	}
	for (int i = 0; i < s->ntb; i++) {
		uint8_t whos = s->tb[i].whos, both = 1U << a | 1U << b;

		if ((whos & both) != 0 && (whos & both) != both)
			s->tb[i].whos = whos ^ both;
	}
}

/* the entries of instance or ghost k sorted, an instance's with their names */
static void sort_entries(struct mstate *s, struct minst *in, int n, bool names)
{
	for (int i = 1; i < max_entries; i++)
		for (int j = i; j > 0 && ent_key(&in->e[j]) < ent_key(&in->e[j - 1]); j--) {
			struct ment e = in->e[j];

			in->e[j] = in->e[j - 1];
			in->e[j - 1] = e;
			if (names)
				swap_names(s, WHO(n, j), WHO(n, j - 1));
		}
}

/* a ghost keeps its entries and what they hold, while something names it */
static void normalize_ghost(struct mstate *s, int n)
{
	struct minst *g = &s->ghost[n];
	bool used = false;

	for (int o = 0; o < NI; o++)
		if (s->obj[o].exists && s->obj[o].info == INFO_GHOST(n))
			used = true;
	for (int j = 0; j < max_entries; j++) {
		used = used || g->e[j].kind;
		g->e[j].marked = 0;
	}
	if (!used)
		memset(g, 0, sizeof(*g));
	g->exists = used;
	sort_entries(s, g, n, false);
}

/* the entries an answer would credit, as far as no answer before it does */
static uint8_t credits(const struct mstate *s, const struct bmsg *m, uint8_t *seen)
{
	uint8_t whos = 0;

	for (int n = 0; n < NI; n++)
		for (int j = 0; j < max_entries; j++) {
			uint8_t bit = 1U << WHO(n, j);

			if (!(m->whos & bit) || (*seen & bit) || s->inst[n].e[j].answered ||
			    !meant_for(&s->inst[n].e[j], m))
				continue;
			whos |= bit;
			*seen |= bit;
		}
	return whos;
}

/*
 * The short form of a state: an entry stays named in the first answer that
 * credits it, the others credit nobody and go. Tells whether the one to be
 * read next went.
 */
static bool shorten(struct mstate *s)
{
	bool first = false;
	uint8_t seen = 0;
	int kept = 0;

	for (int i = 0; i < s->ntb; i++) {
		struct bmsg m = s->tb[i];

		if (m.type == BM_ANSWER) {
			m.whos = credits(s, &m, &seen);
			if (!m.whos) {
				first = first || i == 0;
				continue;
			}
		}
		s->tb[kept++] = m;
	}
	s->ntb = kept;
	return first;
}

/* only an entry with a register of the living id is named in the queues */
static void check_names(const struct mstate *s)
{
	uint8_t whos = 0;

	for (int i = 0; i < s->ntz; i++)
		if (s->tz[i].who != WHO_NONE)
			whos |= 1U << s->tz[i].who;
	for (int i = 0; i < s->ntb; i++)
		whos |= s->tb[i].whos;
	for (int n = 0; n < NI; n++)
		for (int j = 0; j < NE; j++)
			if ((whos & (1U << WHO(n, j))) && !s->inst[n].e[j].cur)
				breaks(INV_STEP, "a queue names an entry without a register");
}

/* an id no association lives under */
#define ID_ENDED 63

/* an answer of every question and color to each number, under a living and an ended id */
static void check_answers(struct mstate *s)
{
	for (int i = 0; i < NN * NQ * 2 * (NI + 1); i++) {
		int n = i / (NN * NQ * 2);
		struct bmsg m = {
			.type = BM_ANSWER,
			.num = i % NN,
			.q = i / NN % NQ,
			.color = i / (NN * NQ) % 2 ? COLOR : 0,
			.id = n < NI ? s->inst[n].id : ID_ENDED,
		};

		/* an id is answered for the number its association recorded */
		if (n == NI || (m.id && s->inst[n].rec_num == m.num))
			answer_read(s, &m, false);
	}
}

static void rename_id(uint8_t *map, uint8_t *next, uint8_t *id)
{
	if (!*id)
		return;
	if (!map[*id])
		map[*id] = (*next)++;
	*id = map[*id];
}

static void normalize(struct mstate *s)
{
	uint8_t map[64] = {}, next = 1;

	check_names(s);
	for (int n = 0; n < NI; n++) {
		sort_entries(s, &s->inst[n], n, true);
		normalize_ghost(s, n);
	}
	for (int n = 0; n < NI; n++)
		rename_id(map, &next, &s->inst[n].id);
	for (int i = 0; i < s->ntz; i++)
		rename_id(map, &next, &s->tz[i].id);
	for (int v = 0; v < NN; v++)
		for (int q = 0; q < NQ; q++)
			rename_id(map, &next, &s->zv[v].reg[q].id);
	for (int i = 0; i < s->ntb; i++)
		rename_id(map, &next, &s->tb[i].id);
	s->next_id = next;
	assert(next < 32);
}

/* ------------------------------------------------------------------ */
/* the packed state, the visited set and the search                   */
/* ------------------------------------------------------------------ */

#define KEYWORDS 7

struct key {
	uint64_t w[KEYWORDS];
};

struct bits {
	struct key *key;
	unsigned int pos;
	bool write;
};

static inline __attribute__((always_inline)) void field(struct bits *b, uint8_t *v,
							unsigned int width)
{
	unsigned int word = b->pos / 64, bit = b->pos % 64;
	uint64_t mask = (1U << width) - 1, x;

	b->pos += width;
	assert(b->pos <= KEYWORDS * 64);
	if (b->write) {
		x = *v & mask;
		b->key->w[word] |= x << bit;
		if (bit + width > 64)
			b->key->w[word + 1] |= x >> (64 - bit);
		return;
	}
	x = b->key->w[word] >> bit;
	if (bit + width > 64)
		x |= b->key->w[word + 1] << (64 - bit);
	*v = x & mask;
}

static void codec_instance(struct bits *b, struct minst *in)
{
	field(b, &in->exists, 1);
	if (!in->exists)
		return;
	field(b, &in->num, 2);
	field(b, &in->state, 2);
	field(b, &in->id, 5);
	field(b, &in->rec_num, 2);
	field(b, &in->rec_cur, 1);
	for (int q = 0; q < NQ; q++) {
		field(b, &in->req[q].sent, 1);
		field(b, &in->req[q].zacc, 1);
	}
	for (int j = 0; j < max_entries; j++) {
		struct ment *e = &in->e[j];

		field(b, &e->kind, 3);
		field(b, &e->flag, 1);
		field(b, &e->marked, 1);
		field(b, &e->cur, 1);
		field(b, &e->acc, 1);
		field(b, &e->answered, 1);
	}
}

static void codec_ghost(struct bits *b, struct minst *in)
{
	field(b, &in->exists, 1);
	for (int j = 0; in->exists && j < max_entries; j++) {
		field(b, &in->e[j].kind, 3);
		field(b, &in->e[j].flag, 1);
	}
}

/* zebra's messages; a name of an entry fits because the fourth slot is not searched */
static void codec_queues(struct bits *b, struct mstate *s)
{
	field(b, &s->ntz, 4);
	for (int i = 0; i < s->ntz; i++) {
		struct zmsg *m = &s->tz[i];
		uint8_t who = m->who == WHO_NONE ? 7 : m->who;

		field(b, &m->type, 1);
		field(b, &m->num, 1);
		field(b, &m->q, 2);
		field(b, &m->id, 5);
		field(b, &who, 3);
		m->who = who == 7 ? WHO_NONE : who;
	}
	field(b, &s->ntb, 4);
	for (int i = 0; i < s->ntb; i++) {
		struct bmsg *m = &s->tb[i];
		uint8_t colored = m->color != 0;

		field(b, &m->type, 2);
		field(b, &m->num, 1);
		if (m->type != BM_ANSWER) {
			field(b, &m->name, 1);
			continue;
		}
		field(b, &m->q, 2);
		field(b, &m->id, 5);
		field(b, &colored, 1);
		field(b, &m->whos, 7);
		m->color = colored ? COLOR : 0;
	}
}

/* one walk over every field, to pack and to unpack */
static void codec(struct mstate *s, struct bits *b)
{
	for (int n = 0; n < NI; n++) {
		codec_instance(b, &s->inst[n]);
		codec_ghost(b, &s->ghost[n]);
		field(b, &s->obj[n].exists, 1);
		field(b, &s->obj[n].num, 2);
		field(b, &s->obj[n].in_table, 1);
		field(b, &s->obj[n].enabled, 1);
		field(b, &s->obj[n].info, 3);
		field(b, &s->obj[n].kept, 1);
	}
	for (int v = 0; v < NN; v++) {
		field(b, &s->zv[v].st, 2);
		field(b, &s->zv[v].name, 1);
		field(b, &s->zv[v].last, 2);
		field(b, &s->dh[v], 1);
		for (int q = 0; q < NQ; q++) {
			field(b, &s->zv[v].reg[q].present, 1);
			if (s->zv[v].reg[q].present)
				field(b, &s->zv[v].reg[q].id, 5);
		}
	}
	codec_queues(b, s);
	field(b, &s->conn, 2);
	field(b, &s->next_id, 5);
}

static void pack(struct mstate *s, struct key *key)
{
	struct bits b = { key, 0, true };

	memset(key, 0, sizeof(*key));
	codec(s, &b);
}

/* what the packed state leaves out: the requests held follow from I1 */
static void derive(struct minst *in)
{
	for (int j = 0; j < max_entries; j++) {
		struct ment *e = &in->e[j];
		uint8_t q = question(e);

		e->color = color_of(e->kind);
		if (q == Q_NONE)
			continue;
		e->held = q + 1;
		in->req[q].holders++;
	}
}

static void unpack(struct key *key, struct mstate *s)
{
	struct bits b = { key, 0, false };

	memset(s, 0, sizeof(*s));
	codec(s, &b);
	for (int n = 0; n < NI; n++) {
		if (!s->inst[n].exists)
			s->inst[n].num = s->inst[n].rec_num = NUM_NONE;
		if (s->ghost[n].exists)
			s->ghost[n].state = BGP_ZEBRA_ASSOC_ENDED;
		s->ghost[n].num = s->ghost[n].rec_num = NUM_NONE;
		derive(&s->inst[n]);
		derive(&s->ghost[n]);
	}
}

static struct key *keys;
static uint32_t *parent, *via;
static unsigned int nstates;
static uint32_t *table;
static unsigned int table_size;

static uint32_t key_hash(const struct key *key)
{
	uint64_t h = 0;

	for (int i = 0; i < KEYWORDS; i++) {
		h = (h ^ key->w[i]) * 0x9e3779b97f4a7c15ULL;
		h ^= h >> 32;
	}
	return h;
}

enum visited { V_KNOWN, V_NEW, V_CAP };

/* add a state unless it is known or the cap is reached */
static enum visited visit(const struct key *key, uint32_t from, uint32_t ev)
{
	uint32_t i = key_hash(key) & (table_size - 1);

	while (table[i]) {
		if (!memcmp(&keys[table[i] - 1], key, sizeof(*key)))
			return V_KNOWN;
		i = (i + 1) & (table_size - 1);
	}
	if (nstates == MODEL_CAP)
		return V_CAP;
	keys[nstates] = *key;
	parent[nstates] = from;
	via[nstates] = ev;
	table[i] = ++nstates;
	return V_NEW;
}

static void print_event(uint32_t c)
{
	printf("    %s %u %u %u, fail at %d\n", ev_names[c & 0xff], (c >> 8) & 0xf,
	       (c >> 12) & 0xf, (c >> 16) & 0xf, (int)(c >> 24) - 1);
}

static void print_broken(void)
{
	for (int i = 0; i < INV_MAX; i++)
		if (broken & (1U << i))
			printf("  broken: %s\n", inv_names[i]);
	printf("  first: %s\n", broken_why);
}

static void print_trace(uint32_t idx, uint32_t last)
{
	uint32_t path[64];
	int n = 0;

	path[n++] = last;
	while (idx != UINT32_MAX && parent[idx] != UINT32_MAX && n < 64) {
		path[n++] = via[idx];
		idx = parent[idx];
	}
	while (n--)
		print_event(path[n]);
}

static struct mstate initial(int kept)
{
	struct mstate s = {};

	s.conn = CONN_UP;
	s.next_id = 1;
	for (int n = 0; n < NI; n++) {
		s.inst[n].num = s.inst[n].rec_num = NUM_NONE;
		s.ghost[n].num = s.ghost[n].rec_num = NUM_NONE;
		s.obj[n].num = NUM_NONE;
		s.zv[n].last = Q_NONE;
		/* a configured VRF exists in lib without a number and stays */
		if (kept & (1 << n)) {
			s.obj[n].exists = 1;
			s.obj[n].kept = 1;
		}
	}
	return s;
}

/* one event of a start or of a scripted history, with the invariants after it */
static bool step(struct mstate *s, uint32_t c, int fail)
{
	send_idx = 0;
	fail_at = fail;
	overflow = false;
	if (!run(s, c))
		return false;
	invariants(s);
	return !overflow;
}

/* blue lives on number 12: zebra has the VRF, bgpd the instance */
static struct mstate living_blue(int kept)
{
	struct mstate s = initial(kept);

	step(&s, code(EV_ZADD, 0, 0, 0), -1);
	step(&s, code(EV_BREAD, 0, 0, 0), -1);
	step(&s, code(EV_IMAKE, 0, 0, 0), -1);
	return s;
}

struct search {
	const char *what;
	int instances, entries;
	unsigned int depth;
	bool answers; /* in the full form */
	const char *name;
};

/*
 * An event led from one state to another. It has to lead from the short
 * form of the first to the short form of the second. The read of an answer
 * that is not in the short form is no event there.
 */
static void check_short_form(struct mstate from, struct mstate to, uint32_t c, int fail)
{
	bool left_out = shorten(&from);
	struct key a, b;

	shorten(&to);
	normalize(&to);
	pack(&to, &a);
	send_idx = 0;
	fail_at = fail;
	if (!(left_out && (c & 0xff) == EV_BREAD))
		run(&from, c);
	for (int v = 0; v < NN; v++)
		from.dh[v] = from.dh[v] || double_hold(&from, v);
	shorten(&from);
	normalize(&from);
	pack(&from, &b);
	if (memcmp(&a, &b, sizeof(a)))
		breaks(INV_STEP, "an answer that credits nobody made a difference");
}

/* the successors of a state; false when an invariant broke or the cap is passed */
static bool expand(unsigned int i, bool answers, unsigned long *cut)
{
	struct mstate from, s;
	struct key key;

	unpack(&keys[i], &from);
	s = from;
	for (unsigned int c = 0; c < ncodes; c++) {
		int sends = 1;

		for (int f = -1; f < sends; f++) {
			uint32_t ev = codes[c] | (uint32_t)(f + 1) << 24;
			enum visited v;

			send_idx = 0;
			fail_at = f;
			overflow = false;
			if (!run(&s, codes[c]))
				break;
			if (f < 0)
				sends = send_idx;
			if (overflow) {
				(*cut)++;
				broken = 0;
				s = from;
				continue;
			}
			invariants(&s);
			if (answers)
				check_short_form(from, s, codes[c], f);
			else
				shorten(&s);
			normalize(&s);
			pack(&s, &key);
			v = visit(&key, i, ev);
			if (v == V_NEW)
				check_answers(&s);
			if (broken) {
				print_broken();
				print_trace(i, ev);
				return false;
			}
			if (v == V_CAP) {
				printf("  more than %u states\n", MODEL_CAP);
				return false;
			}
			s = from;
		}
	}
	return true;
}

/* one breadth-first search from its starts, to its depth or until it closes */
static bool search(const struct search *what)
{
	unsigned int start = 0, end;
	unsigned long cut = 0;
	struct key key;

	max_entries = what->entries;
	make_codes(what->instances, what->instances, what->entries, what->answers);
	nstates = 0;
	memset(table, 0, table_size * sizeof(*table));

	/* the starts: connected, each name configured or not; blue alone is not */
	for (int kept = 0; kept < (what->instances == NI ? 4 : 1); kept++) {
		struct mstate s = what->instances == NI ? initial(kept) : living_blue(kept);

		normalize(&s);
		pack(&s, &key);
		visit(&key, UINT32_MAX, 0);
	}
	end = nstates;
	printf("%s, depth 0: %u states\n", what->what, nstates);

	for (unsigned int depth = 1; depth <= what->depth && end > start; depth++) {
		for (unsigned int i = start; i < end; i++)
			if (!expand(i, what->answers, &cut))
				return false;
		start = end;
		end = nstates;
		printf("%s, depth %u: %u states, %u new\n", what->what, depth, nstates,
		       end - start);
	}
	printf("%s: %lu successors cut at the queue bound of %d%s\n", what->what, cut, QMAX,
	       end == start ? ", no new state" : "");
	return true;
}

/* ------------------------------------------------------------------ */
/* the scripted histories                                             */
/* ------------------------------------------------------------------ */

/* the state a history walks, whether each step ran and each count held */
static struct mstate H;
static bool hist_ok;

#define BLUE (&H.inst[0])
#define RED  (&H.inst[1])

static void expect(const char *what, bool ok)
{
	if (ok)
		return;
	hist_ok = false;
	if (fault == F_NONE)
		printf("  not so: %s\n", what);
}

static void event_fails(int ev, int a, int b, int c, int fail)
{
	expect(ev_names[ev], step(&H, code(ev, a, b, c), fail));
}

static void event(int ev, int a, int b, int c)
{
	event_fails(ev, a, b, c, -1);
}

/* both queues read to the end, zebra first */
static void drain(void)
{
	while (H.conn == CONN_UP && (H.ntz || H.ntb))
		event(H.ntz ? EV_ZREAD : EV_BREAD, 0, 0, 0);
}

static void reconnect(void)
{
	event(EV_DISC, 0, 0, 0);
	event(EV_CONN, 0, 0, 0);
}

/* the entry of blue of a kind */
static struct ment *entry(int kind)
{
	for (int j = 0; j < NE; j++)
		if (BLUE->e[j].kind == kind)
			return &BLUE->e[j];
	return &BLUE->e[NE - 1];
}

static void entry_gone(int kind)
{
	event(EV_REMOVE, 0, entry(kind) - BLUE->e, 0);
}

static void flag_changes(int kind)
{
	event(EV_FLAG, 0, entry(kind) - BLUE->e, 0);
}

/* an entry that holds a sent request and has its answer */
static bool settled(const struct ment *e)
{
	return e->marked && e->cur && e->acc && e->answered;
}

static unsigned int registrations(int v)
{
	unsigned int n = 0;

	for (int q = 0; q < NQ; q++)
		n += H.zv[v].reg[q].present;
	return n;
}

static unsigned int holders(const struct minst *in)
{
	unsigned int n = 0;

	for (int q = 0; q < NQ; q++)
		n += in->req[q].holders;
	return n;
}

/* the end of blue's association at an id change, by hand: no event of lib does it here */
static void id_changes(void)
{
	assoc_end(&H, 0, BGP_ZA_ID_CHANGE);
	invariants(&H);
}

/* a network's entry goes beside a colored one: the colored one keeps its registration */
static void h_network_goes(void)
{
	uint8_t taken;

	event(EV_ENTRY, 0, K_COL, 0);
	event(EV_ENTRY, 0, K_IMP_DEFAULT, 0);
	drain();
	expect("both registered", registrations(0) == 2 && settled(entry(EK_COL)));
	taken = entry(EK_COL)->taken;
	entry_gone(EK_IMP);
	event(EV_ZREAD, 0, 0, 0);
	event(EV_RIB, 0, 1U << Q_PLAIN, 0);
	drain();
	expect("one unregister, of the network's question",
	       n_unreg == 1 && last_unreg == Q_DEFAULT);
	expect("the colored entry has the new answer", entry(EK_COL)->taken == taken + 1);
}

/* one entry, the connection lost and replayed twice */
static void h_replayed_twice(void)
{
	event(EV_ENTRY, 0, K_ORD, 0);
	drain();
	for (int i = 0; i < 2; i++) {
		event(EV_CLOSE, 0, 0, 0);
		reconnect();
		drain();
	}
	expect("three registers, no unregister", n_reg == 3 && n_unreg == 0);
	expect("one holder, marked", BLUE->req[Q_PLAIN].holders == 1 && settled(entry(EK_ORD)));
}

/*
 * zebra comes back with blue's number under the name red and blue on
 * another: the object of the old number takes the name red without a hook,
 * the add of blue changes the instance's id without a take-down.
 */
static void renumbered(void)
{
	event(EV_CLOSE, 0, 0, 0);
	event(EV_DISC, 0, 0, 0);
	event(EV_ZAWAY, 0, Z_UP_RED, Z_UP_BLUE);
	event(EV_CONN, 0, 0, 0);
}

/* a marked entry keeps an unsent request, another's is cancelled past it */
static void h_unsent_first(void)
{
	event(EV_ENTRY, 0, K_ORD, 0);
	drain();
	renumbered();
	drain();
	expect("the entry kept its mark and an unsent request on the new number",
	       BLUE->num == 1 && BLUE->state == BGP_ZEBRA_ASSOC_LIVING && entry(EK_ORD)->marked &&
		       !entry(EK_ORD)->cur && !BLUE->req[Q_PLAIN].sent &&
		       BLUE->req[Q_PLAIN].holders == 1);
	event(EV_ENTRY, 0, K_IMP_DEFAULT, 0);
	drain();
	expect("the second is registered", registrations(1) == 1 && settled(entry(EK_IMP)));
	n_unreg = 0;
	id_changes();
	expect("one unregister, for the second", n_unreg == 1 && last_unreg == Q_DEFAULT);
	drain();
	expect("zebra has none left", registrations(0) + registrations(1) == 0);
	/* the instance goes before its entries */
	event(EV_IDEL, 0, 0, 0);
	expect("the deleted instance has both holders", holders(&H.ghost[0]) == 2);
	event(EV_REMOVE, 2, 0, 0);
	event(EV_REMOVE, 2, 1, 0);
	expect("freed with an empty table", holders(&H.ghost[0]) == 0 && n_unreg == 1);
}

/* four colors of one question leave one by one */
static void h_four_colors(void)
{
	colors_apart = true;
	for (int i = 0; i < 4; i++)
		event(EV_ENTRY, 0, K_COL, 0);
	colors_apart = false;
	drain();
	expect("four holders, one registration",
	       BLUE->req[Q_PLAIN].holders == 4 && registrations(0) == 1);
	for (int i = 0; i < 4; i++) {
		expect("no unregister before the last goes", n_unreg == 0);
		event(EV_REMOVE, 0, i, 0);
		drain();
	}
	expect("one unregister, at the last", n_unreg == 1 && registrations(0) == 0);
}

/* to another question and back with the first answer unread */
static void h_there_and_back(void)
{
	event(EV_ENTRY, 0, K_ORD, 0);
	event(EV_ZREAD, 0, 0, 0);
	flag_changes(EK_ORD);
	flag_changes(EK_ORD);
	event(EV_BREAD, 0, 0, 0);
	expect("the old answer is applied and does not answer the new register",
	       entry(EK_ORD)->taken == 1 && !entry(EK_ORD)->answered);
	drain();
	/* the register of the other question drew one more answer to the old one */
	expect("the new register's answer follows",
	       entry(EK_ORD)->taken == 3 && settled(entry(EK_ORD)) && registrations(0) == 1);
}

/*
 * An entry made and three changes of its question before zebra reads: the
 * register, then three times a register and an unregister. The send number
 * fail fails, none when it is negative.
 */
static void three_changes(int fail)
{
	event_fails(EV_ENTRY, 0, K_ORD, 0, fail);
	for (int i = 0; i < 3; i++)
		event_fails(EV_FLAG, 0, 0, 0,
			    (fail - 1) / 2 == i && fail > 0 ? (fail - 1) % 2 : -1);
	if (fail < 0)
		expect("seven messages", n_reg == 4 && n_unreg == 3);
	else {
		expect("the connection is over, the entry unmarked",
		       H.conn == CONN_CLOSING && (fail == 6 || !entry(EK_ORD)->marked));
		reconnect();
	}
	drain();
	expect("one holder, one registration, its answer",
	       holders(BLUE) == 1 && BLUE->req[Q_CONNECTED].holders == 1 &&
		       registrations(0) == 1 && settled(entry(EK_ORD)));
}

static void h_three_changes(void)
{
	three_changes(-1);
}

static void h_fails_at_register(void)
{
	three_changes(0);
}

/* the ordinary and the gateway entry hold one question; one changes, one goes */
static void h_gateway_stays(void)
{
	uint8_t taken;

	event(EV_ENTRY, 0, K_ORD, 0);
	event(EV_ENTRY, 0, K_GW, 0);
	event(EV_ZREAD, 0, 0, 0);
	event(EV_ZREAD, 0, 0, 0);
	flag_changes(EK_ORD);
	expect("no unregister while the gateway holds it", n_unreg == 0);
	while (H.ntb)
		event(EV_BREAD, 0, 0, 0);
	expect("the outstanding answers reach the gateway alone",
	       entry(EK_ORD)->taken == 0 && entry(EK_GW)->taken == 2);
	drain();
	taken = entry(EK_ORD)->taken;
	entry_gone(EK_GW);
	drain();
	expect("the gateway's end releases the question", n_unreg == 1 && last_unreg == Q_PLAIN);
	expect("the ordinary entry has its own",
	       registrations(0) == 1 && settled(entry(EK_ORD)) && entry(EK_ORD)->taken == taken);
}

/* two entries hold one question, the first goes, the route changes */
static void h_first_of_two_goes(void)
{
	event(EV_ENTRY, 0, K_ORD, 0);
	event(EV_ENTRY, 0, K_GW, 0);
	drain();
	entry_gone(EK_ORD);
	drain();
	expect("the question stays registered", n_unreg == 0 && registrations(0) == 1);
}

/* an entry goes with its register unread, another takes its slot */
static void h_slot_again(void)
{
	event(EV_ENTRY, 0, K_ORD, 0);
	entry_gone(EK_ORD);
	event(EV_ENTRY, 0, K_GW, 0);
	expect("the same slot", entry(EK_GW) == &BLUE->e[0]);
	event(EV_ZREAD, 0, 0, 0);
	expect("the old register credits nobody", !entry(EK_GW)->acc);
	drain();
	expect("the new one its entry", settled(entry(EK_GW)));
}

/* an answer read after its association has ended */
static void h_late_answer(void)
{
	uint8_t taken;

	event(EV_ENTRY, 0, K_ORD, 0);
	drain();
	renumbered();
	event(EV_ZREAD, 0, 0, 0);
	taken = entry(EK_ORD)->taken;
	expect("the answer waits behind the inventory", H.ntb == 3);
	drain();
	expect("it is discarded", entry(EK_ORD)->taken == taken);
}

/* the number names another instance when the association ends */
static void h_not_named(void)
{
	event(EV_ENTRY, 0, K_ORD, 0);
	drain();
	event(EV_CLOSE, 0, 0, 0);
	event(EV_DISC, 0, 0, 0);
	event(EV_ZAWAY, 0, Z_UP_RED, Z_ABSENT);
	event(EV_CONN, 0, 0, 0);
	drain();
	event(EV_IMAKE, 1, 0, 0);
	expect("both on one number", RED->num == 0 && BLUE->num == 0);
	event(EV_IDEL, 0, 0, 0);
	expect("no cancellation", n_unreg == 0);
	drain();
}

/* the association ends and opens again on the same number */
static void h_id_again(void)
{
	event(EV_ENTRY, 0, K_ORD, 0);
	drain();
	id_changes();
	unmark_all(BLUE);
	instance_register(&H, 0);
	invariants(&H);
	drain();
	expect("one unregister between two registers", n_reg == 2 && n_unreg == 1);
	expect("registered under the new id", registrations(0) == 1 && settled(entry(EK_ORD)));
}

/* an entry made while zebra does not know the instance's VRF */
static void h_vrf_unknown(void)
{
	H = initial(0);
	event(EV_IMAKE, 0, 0, 0);
	event(EV_ENTRY, 0, K_ORD, 0);
	expect("held, not sent, not marked",
	       n_reg == 0 && BLUE->req[Q_PLAIN].holders == 1 && !entry(EK_ORD)->marked);
	event(EV_ZADD, 0, 0, 0);
	drain();
	expect("the VRF's arrival registers it", n_reg == 1 && settled(entry(EK_ORD)));
}

/* an entry that asks nothing, and the kinds that do beside each other */
static void h_no_question(void)
{
	event(EV_ENTRY, 0, K_UNSPEC, 0);
	expect("the unspecified next hop does nothing",
	       n_reg == 0 && !entry(EK_UNSPEC)->marked && holders(BLUE) == 0);
	event(EV_ENTRY, 0, K_SCOPED, 0);
	expect("a scoped entry is marked and sends nothing",
	       n_reg == 0 && entry(EK_SCOPED)->marked && holders(BLUE) == 0);
	event(EV_ENTRY, 0, K_GW, 0);
	drain();
	entry_gone(EK_GW);
	drain();
	expect("the last one that asks unregisters beside them",
	       n_unreg == 1 && registrations(0) == 0);
}

/* a change of the RIB answers one registration twice, something happens between the two */
static void h_two_answers(void)
{
	uint8_t ord, gw;

	event(EV_ENTRY, 0, K_ORD, 0);
	event(EV_ENTRY, 0, K_GW, 0);
	drain();
	ord = entry(EK_ORD)->taken;
	gw = entry(EK_GW)->taken;
	event(EV_RIB, 0, 1U << Q_PLAIN, 1);
	expect("two answers wait", H.ntb == 2);
	event(EV_BREAD, 0, 0, 0);
	flag_changes(EK_ORD);
	event(EV_BREAD, 0, 0, 0);
	expect("the second reaches the entry that still asks, alone",
	       entry(EK_ORD)->taken == ord + 1 && entry(EK_GW)->taken == gw + 2);
	flag_changes(EK_ORD);
	drain();

	ord = entry(EK_ORD)->taken;
	event(EV_RIB, 0, 1U << Q_PLAIN, 1);
	event(EV_BREAD, 0, 0, 0);
	flag_changes(EK_ORD);
	flag_changes(EK_ORD);
	event(EV_BREAD, 0, 0, 0);
	expect("an entry back at its question takes the second and is not answered by it",
	       entry(EK_ORD)->taken == ord + 2 && !entry(EK_ORD)->answered);
	drain();
	expect("its own answer follows", settled(entry(EK_ORD)));

	event(EV_RIB, 0, 1U << Q_PLAIN, 1);
	event(EV_BREAD, 0, 0, 0);
	ord = entry(EK_ORD)->taken;
	id_changes();
	event(EV_BREAD, 0, 0, 0);
	expect("the second is discarded after the end", entry(EK_ORD)->taken == ord);
	unmark_all(BLUE);
	instance_register(&H, 0);
	invariants(&H);
	drain();
	expect("both have the answer under the new id",
	       settled(entry(EK_ORD)) && settled(entry(EK_GW)) && registrations(0) == 1);
}

struct history {
	const char *name;
	void (*walk)(void);
};

/* one history from blue on number 12, with the function that is wrong */
static bool walk(void (*history)(void), enum fault wrong)
{
	fault = F_NONE;
	max_entries = NE;
	H = living_blue(0);
	fault = wrong;
	hist_ok = true;
	n_reg = n_unreg = 0;
	broken = 0;
	history();
	expect("a quiet end", H.conn == CONN_UP && !H.ntz && !H.ntb);
	fault = F_NONE;
	return hist_ok && !broken;
}

static bool histories(void)
{
	static const struct history list[] = {
		{ "a network's entry goes beside a colored one", h_network_goes },
		{ "one entry replayed twice", h_replayed_twice },
		{ "an unsent request sorts before a sent one at the end", h_unsent_first },
		{ "four colors hold one question", h_four_colors },
		{ "to another question and back with the first answer unread", h_there_and_back },
		{ "three changes before zebra reads", h_three_changes },
		{ "a gateway holds what an ordinary entry leaves", h_gateway_stays },
		{ "the first of two holders goes", h_first_of_two_goes },
		{ "a slot used again with a register unread", h_slot_again },
		{ "an answer after its association", h_late_answer },
		{ "an end while the number names another instance", h_not_named },
		{ "a new association on the same number", h_id_again },
		{ "an entry before its VRF", h_vrf_unknown },
		{ "entries without a question", h_no_question },
		{ "two answers of one change", h_two_answers },
	};
	bool ok = true;

	for (size_t i = 0; i < array_size(list); i++) {
		if (walk(list[i].walk, F_NONE))
			continue;
		printf("  history: %s\n", list[i].name);
		if (broken)
			print_broken();
		ok = false;
	}
	return ok;
}

/* a failure at each of the seven sends of three changes */
static bool failures(void)
{
	bool ok = true;

	for (int fail = 0; fail < 7; fail++) {
		H = living_blue(0);
		hist_ok = true;
		n_reg = n_unreg = 0;
		broken = 0;
		three_changes(fail);
		if (hist_ok && !broken)
			continue;
		printf("  a failure at send %d\n", fail);
		if (broken)
			print_broken();
		ok = false;
	}
	return ok;
}

/* each fault breaks the invariant named for it, in one history */
static bool faults(void)
{
	static const struct {
		enum fault fault;
		void (*walk)(void);
		enum inv breaks;
	} list[] = {
		{ F_HOLD_AT_REPLAY, h_replayed_twice, INV_I1 },
		{ F_RELEASE_AT_REPLAY, h_replayed_twice, INV_I1 },
		{ F_MOVE_KEEPS, h_there_and_back, INV_I1 },
		{ F_SENT_STAYS, h_replayed_twice, INV_I2 },
		{ F_UNREGISTERS_HELD, h_first_of_two_goes, INV_I3 },
		{ F_UNREGISTERS_HELD, h_first_of_two_goes, INV_I8 },
		{ F_REFUSED_MARKS, h_vrf_unknown, INV_I4 },
		{ F_FAILED_MARKS, h_fails_at_register, INV_I4 },
		{ F_NO_REPLAY, h_replayed_twice, INV_I5 },
		{ F_TAKES_ANY, h_network_goes, INV_I6 },
		{ F_CANCEL_STOPS, h_unsent_first, INV_I7 },
		{ F_NAME_STAYS, h_slot_again, INV_I8 },
		{ F_ENDED_APPLIES, h_late_answer, INV_W2 },
		{ F_CANCEL_UNNAMED, h_not_named, INV_W3 },
		{ F_ID_STAYS, h_id_again, INV_W4 },
		{ F_END_LEFT_OUT, h_replayed_twice, INV_W6 },
		{ F_CANCEL_WITHHELD, h_id_again, INV_W7 },
	};
	unsigned int seen_faults = 0, seen_invs = 0;
	bool ok = true;

	for (size_t i = 0; i < array_size(list); i++) {
		/* the same history without the fault breaks nothing */
		walk(list[i].walk, F_NONE);
		if (broken)
			ok = false;
		walk(list[i].walk, list[i].fault);
		seen_faults |= 1U << list[i].fault;
		seen_invs |= 1U << list[i].breaks;
		printf("  fault %d: %s %s\n", list[i].fault, inv_names[list[i].breaks],
		       broken & (1U << list[i].breaks) ? "broken" : "not broken");
		if (!(broken & (1U << list[i].breaks)))
			ok = false;
	}
	broken = 0;
	/* every fault has its line, every invariant its fault */
	return ok && seen_faults == (1U << F_MAX) - 2 && seen_invs == (1U << INV_STEP) - 1;
}

/* the depths, see search() for the cut at the queues */
static const struct search searches[] = {
	{ "one entry", NI, 1, 9, false,
	  "one entry per instance, every history of at most 9 events keeps the invariants" },
	{ "two entries", NI, 2, 7, false,
	  "two entries per instance, every history of at most 7 events keeps the invariants" },
	{ "one number", 1, 3, 8, false,
	  "three entries of one number, every history of at most 8 events keeps the invariants" },
	{ "one number, every answer", 1, 2, 7, true,
	  "every answer to two entries of one number, at most 7 events, keeps the invariants" },
	{ "both numbers, every answer", NI, 1, 7, true,
	  "every answer to one entry per instance, at most 7 events, keeps the invariants" },
};

static bool searched(const struct search *what)
{
	bool ok;

	broken = 0;
	ok = search(what);
	printf("%s: %s\n", what->name, ok ? "OK" : "failed");
	return ok;
}

static bool checked(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	return ok;
}

int main(int argc, char **argv)
{
	bool ok;

	setvbuf(stdout, NULL, _IOLBF, 0);
	make_question_table();
	table_size = 1U << 25;
	table = calloc(table_size, sizeof(*table));
	keys = malloc(MODEL_CAP * sizeof(*keys));
	parent = malloc(MODEL_CAP * sizeof(*parent));
	via = malloc(MODEL_CAP * sizeof(*via));
	assert(table && keys && parent && via);

	if (argc > 3) {
		/* a search of its own: which one, depth, entries per instance */
		struct search own = searches[atoi(argv[1]) % array_size(searches)];

		own.depth = atoi(argv[2]);
		own.entries = atoi(argv[3]);
		own.name = "the search asked for";
		assert(own.entries < NE);
		ok = searched(&own);
	} else {
		ok = checked("the scripted histories keep the invariants", histories());
		ok &= checked("a failure at each send of three changes is repaired", failures());
		ok &= checked("each fault breaks the invariant named for it", faults());
		for (size_t i = 0; i < array_size(searches); i++)
			ok &= searched(&searches[i]);
	}
	printf("end.\n");
	free(table);
	free(keys);
	free(parent);
	free(via);
	return !ok;
}
