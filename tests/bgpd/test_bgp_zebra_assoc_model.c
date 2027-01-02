// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 *
 * A model of bgpd's next-hop registrations with zebra, driven through the
 * association's transition (bgpd/bgp_zebra_assoc.h), searched breadth
 * first. After every step it checks the invariants of the association.
 *
 * The model: the instances blue and red, VRF numbers 12 and 17, one
 * prefix, up to two cache entries per instance (ordinary with either
 * flag, import check, colored, scoped), removed by the entry's last path
 * or by a peer's tracking end with today's suppression, a flag change that
 * unmarks and registers again. lib's objects, one per name: there are
 * only the two names of the two instances, no third. An object has a
 * number or none, a place in the id table or not, an instance as its info
 * or none, and configuration keeps it or not (fixed per search). Today's
 * link and unlink, the enable and disable hooks' lookups by name, an add
 * that renames an object holding its number under another name, an add
 * of a name held without a number while another object holds it, a
 * delete that keeps a configured object with its info and its reinsertion
 * by name. zebra per number: absent, up with its tables, held down
 * without; while bgpd is away it may delete, add and rename freely. zebra
 * keeps one registration per number for bgpd: flags and id written at
 * each register, every accepted register answered once, an unregister
 * removes whatever its id, a VRF delete and the session's end remove
 * them, an absent VRF draws an error reply for a register and nothing
 * for an unregister (not queued: bgpd ignores it), a VRF held down
 * ignores the message. Both directions are FIFO. A
 * connection is up, closing (a write failed or zebra went: every send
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
 * The state hashed holds, beyond objects, registrations and queues: per
 * number whether it has ever been in a double hold, per association
 * whether zebra accepted its last register and kept it, per entry whether
 * zebra accepted its last register and kept it and whether it took an
 * answer of its own id since. Ids are renamed in first-occurrence order
 * over every place that holds one, an ended id stays distinct while
 * anything names it, the counter is one above every id named.
 *
 * The invariants:
 * - WI1: for a number never in a double hold, at quiescence and
 *   connected, zebra holds of bgpd in it exactly the sent set of the
 *   living association recorded there, as far as zebra accepted its last
 *   register and kept it, with that association's id.
 * - WI2: an applied answer's id is zero or living; under the single hold
 *   at the read, a living id's answer reaches its association's instance.
 * - WI3: a send carries its instance's living id and recorded number, a
 *   cancellation is sent only while that number names the instance,
 *   nothing is sent without a living association.
 * - WI4: an ended id never lives again; a cancellation ends the
 *   association whatever the sends did and changes no cache mark.
 * - WI5: an answer the check passes reaches exactly the entries today's
 *   dispatch gives it to, one it discards has an ended id; at quiescence
 *   and connected, an entry of an instance whose number was never in a
 *   double hold, that registered under the living id, that today's
 *   dispatch of a RIB answer selects, and whose register zebra accepted
 *   and kept, has taken an answer of its own id since that register.
 * - WI6: a living association's number is its instance's and its
 *   connection is the current one; an id opens only while connected.
 * - WI7: for a number never in a double hold, a register zebra reads
 *   finds no registration there or one with the same id.
 *
 * Depth and cap: breadth first, one entry per instance to depth 10 and
 * two entries per instance to depth 8, each search failing past 10^7
 * states; the states per depth are printed. Depth 12, the aim, passes the
 * cap with either: one entry grows about threefold per depth (3.3 * 10^6
 * states at 10), two about 3.5-fold (7 * 10^5 at 8). Depth 10 reaches
 * zebra's restart with the renaming of blue's number to red and the end
 * of blue's association at its new number; the same with red's instance
 * made before it (a double hold) needs one event more.
 */
#ifdef NDEBUG
#undef NDEBUG
#endif
#include <zebra.h>

#include "bgpd/bgp_zebra_assoc.h"

/* the depths of the two searches, see above */
#define MODEL_DEPTH_ONE 10
#define MODEL_DEPTH_TWO 8
#define MODEL_CAP	10000000U

#define NI	 2 /* names and instances: blue 0, red 1 */
#define NN	 2 /* numbers: 12 is 0, 17 is 1 */
#define NUM_NONE 2 /* no number, VRF_UNKNOWN */
#define NE	 2 /* entries per instance */
#define QMAX	 5

/* entry kinds, in the order bgp_nht_register_nexthops() walks them */
enum ekind { EK_NONE, EK_ORD, EK_SCOPED, EK_COL, EK_IMP, EK_MAX };

struct ment {
	uint8_t kind, flag, marked;
	uint8_t reg_id, reg_num; /* the id and number of its last register sent */
	uint8_t acc;		 /* zebra accepted that register and kept it */
	uint8_t answered;	 /* took an answer of reg_id since */
};

struct minst {
	uint8_t exists;
	uint8_t num;   /* bgp->vrf_id */
	uint8_t state; /* enum bgp_zebra_assoc_state */
	uint8_t id, rec_num, rec_cur;
	uint8_t sent; /* the prefix is in the sent set */
	uint8_t zacc; /* zebra accepted the association's last register and kept it */
	struct ment e[NE];
};

#define INFO_NONE     0
#define INFO_INST(n)  (1 + (n))
#define INFO_GHOST(n) (3 + (n))

struct mobj {
	uint8_t exists, num, in_table, enabled, info, kept;
};

enum { ZV_ABSENT, ZV_UP, ZV_HELD };
struct mzv {
	uint8_t st, name;
};

struct mzreg {
	uint8_t present, flag, id;
};

enum { ZM_REG, ZM_UNREG };
struct zmsg {
	uint8_t type, num, flag, id;
};

enum { BM_ANSWER, BM_ADD, BM_DEL };
struct bmsg {
	uint8_t type, num, id, color, name;
};

enum { CONN_UP, CONN_CLOSING, CONN_DOWN };

struct mstate {
	struct minst inst[NI], ghost[NI];
	struct mobj obj[NI];
	struct mzv zv[NN];
	struct mzreg zreg[NN];
	struct zmsg tz[QMAX];
	struct bmsg tb[QMAX];
	uint8_t ntz, ntb, conn, next_id;
	uint8_t dh[NN];
};

/* ------------------------------------------------------------------ */
/* one step's context                                                 */
/* ------------------------------------------------------------------ */

static int send_idx, fail_at;
static int max_entries = NE;
static bool overflow, broken;
static const char *broken_why;

static bool failed_any;

static void breaks(const char *why)
{
	if (!broken) {
		broken = true;
		broken_why = why;
	}
	failed_any = true;
}

static void go_closing(struct mstate *s);

/* zebra drops its registration of a number */
static void zebra_remove(struct mstate *s, int v)
{
	memset(&s->zreg[v], 0, sizeof(s->zreg[v]));
	for (int k = 0; k < 2 * NI; k++) {
		struct minst *in = k < NI ? &s->inst[k] : &s->ghost[k - NI];

		if (in->rec_num == v)
			in->zacc = 0;
		for (int j = 0; j < NE; j++)
			if (in->e[j].reg_num == v)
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
	return true;
}

static void go_closing(struct mstate *s)
{
	s->conn = CONN_CLOSING;
	s->ntz = s->ntb = 0;
	for (int v = 0; v < NN; v++)
		zebra_remove(s, v);
}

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

static enum bgp_zebra_assoc_at at_of(const struct minst *in)
{
	switch (in->state) {
	case BGP_ZEBRA_ASSOC_NONE:
		return BGP_ZA_NONE;
	case BGP_ZEBRA_ASSOC_LIVING:
		return in->sent ? BGP_ZA_LIVING_IN : BGP_ZA_LIVING_OUT;
	}
	return BGP_ZA_ENDED;
}

static bool id_named(const struct mstate *s, uint8_t id);

/* the commit of the association's transition, applied to the model */
static void apply(struct mstate *s, struct minst *in, enum bgp_zebra_assoc_at at,
		  enum bgp_zebra_assoc_event ev, const struct bgp_zebra_assoc_ctx *ctx,
		  enum bgp_zebra_assoc_result r)
{
	struct bgp_zebra_assoc_step st = bgp_zebra_assoc_commit(at, ev, ctx, r);

	if (st.error) {
		breaks("the transition refused a step the model makes");
		return;
	}
	if (st.id_ended) {
		in->id = 0;
		in->rec_num = NUM_NONE;
		in->rec_cur = 0;
	}
	switch (st.set) {
	case BGP_ZA_SET_KEEP:
		break;
	case BGP_ZA_SET_ADD:
		in->sent = 1;
		break;
	case BGP_ZA_SET_REMOVE:
	case BGP_ZA_SET_EMPTY:
		in->sent = 0;
		in->zacc = 0;
		break;
	}
	if (st.id_opened) {
		if (s->conn != CONN_UP)
			breaks("WI6: an id opened while not connected");
		/* WI4: the next id is named nowhere */
		if (id_named(s, s->next_id))
			breaks("WI4: an id opened that something still names");
		in->id = s->next_id++;
		in->rec_num = in->num;
		in->rec_cur = 1;
		in->zacc = 0;
	}
	switch (st.next) {
	case BGP_ZA_NONE:
		in->state = BGP_ZEBRA_ASSOC_NONE;
		break;
	case BGP_ZA_LIVING_OUT:
	case BGP_ZA_LIVING_IN:
		in->state = BGP_ZEBRA_ASSOC_LIVING;
		break;
	case BGP_ZA_ENDED:
	case BGP_ZA_AT_MAX:
		in->state = BGP_ZEBRA_ASSOC_ENDED;
		break;
	}
}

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

/* today's sendmsg_zebra_rnh() through the one wire sender */
static void model_send(struct mstate *s, struct minst *in, struct ment *e, bool reg)
{
	enum bgp_zebra_assoc_event ev = reg ? BGP_ZA_REGISTER : BGP_ZA_UNREGISTER;
	struct bgp_zebra_assoc_ctx ctx = {
		.connected = s->conn == CONN_UP,
		.known = true,
	};
	enum bgp_zebra_assoc_at at;
	enum bgp_zebra_assoc_decision d;
	struct zmsg m;
	bool ok;

	/* today's check: an instance zebra does not know sends nothing */
	if (in->num == NUM_NONE)
		return;
	ctx.named = is_current(s, in) && named(s, name_of(s, in));
	ctx.same_record = true;
	at = at_of(in);
	d = bgp_zebra_assoc_decide(at, ev, &ctx);
	if (d == BGP_ZA_ERROR) {
		breaks("the transition refused a send the model makes");
		return;
	}
	if (d != BGP_ZA_SEND) {
		apply(s, in, at, ev, &ctx, BGP_ZA_NOT_SENT);
		return;
	}
	/* WI3 */
	if (in->state != BGP_ZEBRA_ASSOC_LIVING || in->id == 0 || in->rec_num == NUM_NONE)
		breaks("WI3: a send without a living association");
	m.type = reg ? ZM_REG : ZM_UNREG;
	m.num = in->rec_num;
	m.flag = reg ? e->flag : 0;
	m.id = in->id;
	ok = transmit(s, m);
	apply(s, in, at, ev, &ctx, ok ? BGP_ZA_OK : BGP_ZA_FAILED);
	if (!ok)
		return;
	if (reg) {
		e->marked = 1;
		e->reg_id = m.id;
		e->reg_num = m.num;
		e->acc = 0;
		e->answered = 0;
	} else
		e->marked = 0;
}

/* register_zebra_rnh() */
static void entry_register(struct mstate *s, struct minst *in, struct ment *e)
{
	if (e->marked)
		return;
	if (e->kind == EK_SCOPED) {
		e->marked = 1;
		return;
	}
	model_send(s, in, e, true);
}

static bool same_tree(int k1, int k2)
{
	return (k1 == EK_IMP) == (k2 == EK_IMP);
}

/* unregister_zebra_rnh() with its suppression */
static void entry_unregister(struct mstate *s, struct minst *in, struct ment *e)
{
	if (!e->marked)
		return;
	if (e->kind == EK_SCOPED) {
		e->marked = 0;
		return;
	}
	/* a colorless entry of the prefix, ordinary or import, other than this one */
	for (int j = 0; j < NE; j++) {
		struct ment *o = &in->e[j];

		if (o != e && (o->kind == EK_ORD || o->kind == EK_IMP))
			return;
	}
	model_send(s, in, e, false);
}

/* bgp_nht_register_nexthops(): every unmarked entry in tree order */
static void replay(struct mstate *s, struct minst *in)
{
	for (int k = EK_ORD; k < EK_MAX; k++)
		for (int j = 0; j < NE; j++)
			if (in->e[j].kind == k)
				entry_register(s, in, &in->e[j]);
}

static void unmark_all(struct minst *in)
{
	for (int j = 0; j < NE; j++)
		in->e[j].marked = 0;
}

/* bgp_nht_assoc_end(): the cancellation, then the end */
static void assoc_end(struct mstate *s, int n, enum bgp_zebra_assoc_event ev)
{
	struct minst *in = &s->inst[n];
	struct bgp_zebra_assoc_ctx ctx = {
		.connected = s->conn == CONN_UP,
		.known = in->num != NUM_NONE,
		.named = named(s, n),
		.same_record = true,
	};
	enum bgp_zebra_assoc_at at = at_of(in), last = at;
	enum bgp_zebra_assoc_result r = BGP_ZA_NOT_SENT;
	uint8_t marks[NE];

	for (int j = 0; j < NE; j++)
		marks[j] = in->e[j].marked;
	if (at == BGP_ZA_LIVING_IN) {
		last = BGP_ZA_LIVING_OUT;
		if (bgp_zebra_assoc_decide(at, ev, &ctx) == BGP_ZA_SEND) {
			struct zmsg m = { ZM_UNREG, in->rec_num, 0, in->id };

			if (!named(s, n))
				breaks("WI3: a cancellation under a number that does not name it");
			last = at;
			r = transmit(s, m) ? BGP_ZA_OK : BGP_ZA_FAILED;
		}
	}
	apply(s, in, last, ev, &ctx, r);
	/* WI4 */
	if (at != BGP_ZA_NONE && at != BGP_ZA_ENDED &&
	    (in->state == BGP_ZEBRA_ASSOC_LIVING || in->sent || in->id))
		breaks("WI4: the association lives on after its end");
	for (int j = 0; j < NE; j++)
		if (marks[j] != in->e[j].marked)
			breaks("WI4: the end changed a cache mark");
}

/* bgp_zebra_instance_register(): OPEN, then the replay */
static void instance_register(struct mstate *s, int n)
{
	struct minst *in = &s->inst[n];
	struct bgp_zebra_assoc_ctx ctx = {
		.connected = true,
		.known = in->num != NUM_NONE,
		.named = named(s, n),
		.same_record = in->rec_num == in->num && in->rec_cur,
	};
	enum bgp_zebra_assoc_at at = at_of(in);

	if (s->conn != CONN_UP)
		return;
	if (bgp_zebra_assoc_decide(at, BGP_ZA_OPEN, &ctx) == BGP_ZA_ERROR) {
		breaks("NA-G3: OPEN on an association it cannot open");
		return;
	}
	apply(s, in, at, BGP_ZA_OPEN, &ctx, BGP_ZA_NOT_SENT);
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

/* today's dispatch: the entries an answer of a color reaches */
static unsigned int dispatch(const struct minst *in, uint8_t color)
{
	unsigned int set = 0;

	for (int j = 0; j < NE; j++) {
		int k = in->e[j].kind;

		if (color == 0 && (k == EK_ORD || k == EK_IMP || k == EK_COL))
			set |= 1U << j;
		if (color != 0 && k == EK_COL)
			set |= 1U << j;
	}
	return set;
}

static int owner_of(const struct mstate *s, uint8_t id)
{
	for (int n = 0; n < NI; n++)
		if (id && s->inst[n].state == BGP_ZEBRA_ASSOC_LIVING && s->inst[n].id == id)
			return n;
	return -1;
}

static void bgpd_read_answer(struct mstate *s, struct bmsg m)
{
	int o = table_obj(s, m.num);
	struct minst *target;
	bool living, pass;
	unsigned int today, applied;
	int owner;

	if (o < 0 || s->obj[o].info == INFO_NONE)
		return;
	target = s->obj[o].info <= INFO_INST(NI - 1) ? &s->inst[s->obj[o].info - 1]
						     : &s->ghost[s->obj[o].info - 3];
	owner = owner_of(s, m.id);
	living = owner >= 0;
	pass = bgp_nht_answer_check(m.id, living);
	today = dispatch(target, m.color);
	applied = pass ? dispatch(target, m.color) : 0;

	/* WI5: the check passes today's dispatch through, or the id has ended */
	if (pass && applied != today)
		breaks("WI5: a passed answer reached other entries than today's");
	if (!pass && (m.id == 0 || living || m.id >= s->next_id))
		breaks("WI5: an answer discarded whose id has not ended");
	if (!pass)
		return;
	/* WI2 */
	if (m.id != 0 && !living)
		breaks("WI2: an answer applied with an ended id");
	if (living && !double_hold(s, m.num) && target != &s->inst[owner])
		breaks("WI2: a living id's answer reached another instance");
	for (int j = 0; j < NE; j++)
		if ((applied & (1U << j)) && target->e[j].reg_id == m.id)
			target->e[j].answered = 1;
}

static void zebra_read(struct mstate *s)
{
	struct zmsg m = s->tz[0];
	struct mzreg *r = &s->zreg[m.num];

	s->ntz--;
	memmove(&s->tz[0], &s->tz[1], s->ntz * sizeof(s->tz[0]));

	if (m.type == ZM_REG && !s->dh[m.num] && r->present && r->id != m.id)
		breaks("WI7: a register meets another id's registration");
	if (s->zv[m.num].st != ZV_UP)
		return; /* an error reply, or a VRF without tables */
	if (m.type == ZM_UNREG) {
		if (r->present)
			zebra_remove(s, m.num);
		return;
	}
	r->present = 1;
	r->flag = m.flag;
	r->id = m.id;
	for (int k = 0; k < 2 * NI; k++) {
		struct minst *in = k < NI ? &s->inst[k] : &s->ghost[k - NI];

		if (in->id == m.id && in->state == BGP_ZEBRA_ASSOC_LIVING)
			in->zacc = 1;
		for (int j = 0; j < NE; j++)
			if (in->e[j].reg_id == m.id && in->e[j].reg_num == m.num)
				in->e[j].acc = 1;
	}
	/* a first register, changed flags or a repeated one: answered once */
	push_tb(s, (struct bmsg){ BM_ANSWER, m.num, m.id, 0, 0 });
}

static void bgpd_read(struct mstate *s)
{
	struct bmsg m = s->tb[0];

	s->ntb--;
	memmove(&s->tb[0], &s->tb[1], s->ntb * sizeof(s->tb[0]));
	switch (m.type) {
	case BM_ANSWER:
		bgpd_read_answer(s, m);
		break;
	case BM_ADD:
		lib_add(s, m.num, m.name);
		break;
	case BM_DEL:
		lib_del(s, m.num);
		break;
	}
}

/* an entry goes: by its last path (a), or by a peer's tracking end (b) */
static void entry_remove(struct mstate *s, struct minst *in, int j, bool path_b)
{
	struct ment *e = &in->e[j];
	bool other = false;

	for (int i = 0; i < NE; i++)
		if (i != j && in->e[i].kind && same_tree(in->e[i].kind, e->kind))
			other = true;
	if (path_b || !other)
		entry_unregister(s, in, e);
	memset(e, 0, sizeof(*e));
	e->reg_num = NUM_NONE;
}

static void instance_delete(struct mstate *s, int n, bool cleanup)
{
	struct minst *in = &s->inst[n];

	if (cleanup)
		for (int j = 0; j < NE; j++)
			if (in->e[j].kind)
				entry_remove(s, in, j, false);
	assoc_end(s, n, BGP_ZA_INSTANCE_END);
	if (s->obj[n].exists)
		vrf_unlink(s, n, n);
	for (int o = 0; o < NI; o++)
		if (s->obj[o].exists && s->obj[o].info == INFO_INST(n))
			s->obj[o].info = INFO_GHOST(n);
	s->ghost[n] = *in;
	memset(in, 0, sizeof(*in));
}

/* ------------------------------------------------------------------ */
/* events                                                             */
/* ------------------------------------------------------------------ */

enum mev {
	EV_ENTRY,  /* a: instance, b: kind and flag 0..4 */
	EV_FLAG,   /* a: instance, b: slot */
	EV_REMOVE, /* a: instance or ghost (2 + name), b: slot, c: path b */
	EV_RIB,	   /* a: number */
	EV_POLICY, /* a: number */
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

static const uint8_t entry_kinds[5][2] = {
	{ EK_ORD, 0 }, { EK_ORD, 1 }, { EK_IMP, 0 }, { EK_COL, 0 }, { EK_SCOPED, 0 },
};

/* zebra's VRF of a number: absent, up or held down, under either name */
static const uint8_t zv_of[5][2] = {
	{ ZV_ABSENT, 0 }, { ZV_UP, 0 }, { ZV_UP, 1 }, { ZV_HELD, 0 }, { ZV_HELD, 1 },
};

static uint32_t code(int ev, int a, int b, int c)
{
	return ev | a << 8 | b << 12 | c << 16;
}

/* run one event; false when it is not enabled in this state */
static bool run(struct mstate *s, uint32_t c)
{
	int ev = c & 0xff, a = (c >> 8) & 0xf, b = (c >> 12) & 0xf, cc = (c >> 16) & 0xf;
	struct minst *in;
	int slot, used = 0;

	switch (ev) {
	case EV_ENTRY:
		in = &s->inst[a];
		if (!in->exists)
			return false;
		slot = -1;
		for (int j = 0; j < NE; j++) {
			if (in->e[j].kind == entry_kinds[b][0])
				return false;
			if (in->e[j].kind)
				used++;
			else if (slot < 0)
				slot = j;
		}
		if (slot < 0 || used >= max_entries)
			return false;
		in->e[slot].kind = entry_kinds[b][0];
		in->e[slot].flag = entry_kinds[b][1];
		in->e[slot].reg_num = NUM_NONE;
		entry_register(s, in, &in->e[slot]);
		return true;
	case EV_FLAG:
		in = &s->inst[a];
		if (!in->exists || (in->e[b].kind != EK_ORD && in->e[b].kind != EK_IMP))
			return false;
		in->e[b].flag ^= 1;
		in->e[b].marked = 0;
		entry_register(s, in, &in->e[b]);
		return true;
	case EV_REMOVE:
		in = a < NI ? &s->inst[a] : &s->ghost[a - NI];
		if (!in->e[b].kind || (cc && in->e[b].kind != EK_ORD && in->e[b].kind != EK_SCOPED))
			return false;
		entry_remove(s, in, b, cc);
		return true;
	case EV_RIB:
	case EV_POLICY:
		if (s->zv[a].st != ZV_UP || !s->zreg[a].present || s->conn != CONN_UP)
			return false;
		push_tb(s,
			(struct bmsg){ BM_ANSWER, a, s->zreg[a].id, ev == EV_POLICY ? 10 : 0, 0 });
		return true;
	case EV_ZADD:
		if (s->conn != CONN_UP || s->zv[a].st != ZV_ABSENT ||
		    (s->zv[!a].st != ZV_ABSENT && s->zv[!a].name == b))
			return false;
		s->zv[a].st = ZV_UP;
		s->zv[a].name = b;
		push_tb(s, (struct bmsg){ BM_ADD, a, 0, 0, b });
		return true;
	case EV_ZDEL:
		if (s->zv[a].st == ZV_ABSENT || s->conn != CONN_UP)
			return false;
		zebra_remove(s, a);
		memset(&s->zv[a], 0, sizeof(s->zv[a]));
		push_tb(s, (struct bmsg){ BM_DEL, a, 0, 0, 0 });
		return true;
	case EV_ZAWAY: {
		/* zebra's VRFs after its time away: b for 12, c for 17 */
		struct mzv to[NN] = { { zv_of[b][0], zv_of[b][1] },
				      { zv_of[cc][0], zv_of[cc][1] } };

		if (s->conn != CONN_DOWN || !memcmp(to, s->zv, sizeof(to)) ||
		    (to[0].st != ZV_ABSENT && to[1].st != ZV_ABSENT && to[0].name == to[1].name))
			return false;
		memcpy(s->zv, to, sizeof(to));
		return true;
	}
	case EV_IMAKE:
		in = &s->inst[a];
		if (in->exists)
			return false;
		memset(in, 0, sizeof(*in));
		in->exists = 1;
		in->num = NUM_NONE;
		in->rec_num = NUM_NONE;
		for (int j = 0; j < NE; j++)
			in->e[j].reg_num = NUM_NONE;
		if (s->obj[a].exists)
			vrf_link(s, a, a);
		if (in->num != NUM_NONE)
			instance_register(s, a);
		return true;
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
		if (s->conn != CONN_CLOSING)
			return false;
		s->conn = CONN_DOWN;
		for (int n = 0; n < NI; n++) {
			in = &s->inst[n];
			if (!in->exists)
				continue;
			apply(s, in, at_of(in), BGP_ZA_CONN_DOWN,
			      &(struct bgp_zebra_assoc_ctx){ .known = in->num != NUM_NONE },
			      BGP_ZA_NOT_SENT);
			unmark_all(in);
		}
		return true;
	case EV_CONN:
		if (s->conn != CONN_DOWN)
			return false;
		s->conn = CONN_UP;
		for (int n = 0; n < NI; n++)
			s->inst[n].rec_cur = 0;
		/* zebra's inventory, queued at the hello */
		for (int v = 0; v < NN; v++)
			if (s->zv[v].st != ZV_ABSENT)
				push_tb(s, (struct bmsg){ BM_ADD, v, 0, 0, s->zv[v].name });
		for (int n = 0; n < NI; n++) {
			in = &s->inst[n];
			if (!in->exists)
				continue;
			apply(s, in, at_of(in), BGP_ZA_CONN_UP,
			      &(struct bgp_zebra_assoc_ctx){ .connected = true,
							     .known = in->num != NUM_NONE },
			      BGP_ZA_NOT_SENT);
		}
		for (int n = 0; n < NI; n++)
			if (s->inst[n].exists && s->inst[n].num != NUM_NONE)
				instance_register(s, n);
		return true;
	}
	return false;
}

/* every event code, once */
static uint32_t codes[256];
static unsigned int ncodes;

static void make_codes(void)
{
	for (int n = 0; n < NI; n++) {
		for (int k = 0; k < 5; k++)
			codes[ncodes++] = code(EV_ENTRY, n, k, 0);
		for (int j = 0; j < NE; j++)
			codes[ncodes++] = code(EV_FLAG, n, j, 0);
		for (int g = 0; g < 2; g++)
			for (int j = 0; j < NE; j++)
				for (int p = 0; p < 2; p++)
					codes[ncodes++] = code(EV_REMOVE, n + g * NI, j, p);
		codes[ncodes++] = code(EV_IMAKE, n, 0, 0);
		codes[ncodes++] = code(EV_IDEL, n, 0, 0);
		codes[ncodes++] = code(EV_IDEL, n, 1, 0);
	}
	for (int v = 0; v < NN; v++) {
		codes[ncodes++] = code(EV_RIB, v, 0, 0);
		codes[ncodes++] = code(EV_POLICY, v, 0, 0);
		codes[ncodes++] = code(EV_ZDEL, v, 0, 0);
		for (int n = 0; n < NI; n++)
			codes[ncodes++] = code(EV_ZADD, v, n, 0);
	}
	for (int x = 0; x < 5; x++)
		for (int y = 0; y < 5; y++)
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
	for (int k = 0; k < 2 * NI; k++) {
		const struct minst *in = k < NI ? &s->inst[k] : &s->ghost[k - NI];

		if (in->id == id)
			return true;
		for (int j = 0; j < NE; j++)
			if (in->e[j].reg_id == id)
				return true;
	}
	for (int i = 0; i < s->ntz; i++)
		if (s->tz[i].id == id)
			return true;
	for (int i = 0; i < s->ntb; i++)
		if (s->tb[i].type == BM_ANSWER && s->tb[i].id == id)
			return true;
	for (int v = 0; v < NN; v++)
		if (s->zreg[v].present && s->zreg[v].id == id)
			return true;
	return false;
}

static void invariants(struct mstate *s)
{
	bool quiet = s->conn == CONN_UP && !s->ntz && !s->ntb;

	for (int v = 0; v < NN; v++)
		if (double_hold(s, v))
			s->dh[v] = 1;

	for (int n = 0; n < NI; n++) {
		const struct minst *in = &s->inst[n];

		if (s->ghost[n].state == BGP_ZEBRA_ASSOC_LIVING)
			breaks("WI6: a deleted instance's association lives");
		if (in->state != BGP_ZEBRA_ASSOC_LIVING)
			continue;
		if (in->rec_num != in->num || !in->rec_cur || s->conn == CONN_DOWN)
			breaks("WI6: a living association off its instance's number or connection");
	}
	if (!quiet)
		return;

	/* WI1 */
	for (int v = 0; v < NN; v++) {
		const struct minst *a = NULL;

		if (s->dh[v])
			continue;
		for (int n = 0; n < NI; n++)
			if (s->inst[n].state == BGP_ZEBRA_ASSOC_LIVING && s->inst[n].rec_num == v)
				a = &s->inst[n];
		if (s->zreg[v].present && (!a || !a->sent || s->zreg[v].id != a->id))
			breaks("WI1: zebra holds a registration no living association sent");
		if (a && a->sent && a->zacc && (!s->zreg[v].present || s->zreg[v].id != a->id))
			breaks("WI1: zebra lost a registration it accepted and kept");
	}
	/* WI5, the eventual answer */
	for (int n = 0; n < NI; n++) {
		const struct minst *in = &s->inst[n];

		if (!in->exists || in->state != BGP_ZEBRA_ASSOC_LIVING || s->dh[in->num])
			continue;
		for (int j = 0; j < NE; j++) {
			const struct ment *e = &in->e[j];

			if ((e->kind == EK_ORD || e->kind == EK_IMP || e->kind == EK_COL) &&
			    e->reg_id == in->id && e->acc && !e->answered)
				breaks("WI5: an entry without the answer to its own register");
		}
	}
}

static int ent_cmp(const void *a, const void *b)
{
	return memcmp(a, b, sizeof(struct ment));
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
	uint8_t map[256] = {}, next = 1;

	for (int k = 0; k < 2 * NI; k++) {
		struct minst *in = k < NI ? &s->inst[k] : &s->ghost[k - NI];

		if (in->state != BGP_ZEBRA_ASSOC_LIVING) {
			in->rec_num = NUM_NONE;
			in->rec_cur = 0;
			in->zacc = 0;
		}
		for (int j = 0; j < NE; j++) {
			struct ment *e = &in->e[j];

			if (!e->kind || !e->reg_id) {
				uint8_t kind = e->kind, flag = e->flag, marked = e->marked;

				memset(e, 0, sizeof(*e));
				e->kind = kind;
				e->flag = flag;
				e->marked = marked;
				e->reg_num = NUM_NONE;
			}
		}
		qsort(in->e, NE, sizeof(in->e[0]), ent_cmp);
	}
	for (int n = 0; n < NI; n++) {
		bool refs = false, ents = false;

		for (int o = 0; o < NI; o++)
			if (s->obj[o].exists && s->obj[o].info == INFO_GHOST(n))
				refs = true;
		for (int j = 0; j < NE; j++)
			if (s->ghost[n].e[j].kind)
				ents = true;
		if (!refs && !ents)
			memset(&s->ghost[n], 0, sizeof(s->ghost[n]));
		else
			s->ghost[n].exists = 1;
	}

	for (int k = 0; k < 2 * NI; k++) {
		struct minst *in = k < NI ? &s->inst[k] : &s->ghost[k - NI];

		rename_id(map, &next, &in->id);
		for (int j = 0; j < NE; j++)
			rename_id(map, &next, &in->e[j].reg_id);
	}
	for (int i = 0; i < s->ntz; i++)
		rename_id(map, &next, &s->tz[i].id);
	for (int i = 0; i < s->ntb; i++)
		rename_id(map, &next, &s->tb[i].id);
	for (int v = 0; v < NN; v++)
		rename_id(map, &next, &s->zreg[v].id);
	s->next_id = next;
	assert(next < 32);
}

/* ------------------------------------------------------------------ */
/* the packed state, the visited set and the search                   */
/* ------------------------------------------------------------------ */

#define KEYLEN 48

struct bits {
	uint8_t *buf;
	unsigned int pos;
	bool write;
};

static void field(struct bits *b, uint8_t *v, unsigned int width)
{
	for (unsigned int i = 0; i < width; i++, b->pos++) {
		uint8_t *byte = &b->buf[b->pos / 8];
		uint8_t bit = 1U << (b->pos % 8);

		if (b->write) {
			if (*v & (1U << i))
				*byte |= bit;
		} else if (*byte & bit)
			*v |= 1U << i;
	}
}

/* one walk over every field, to pack and to unpack */
static void codec(struct mstate *s, struct bits *b)
{
	for (int k = 0; k < 2 * NI; k++) {
		struct minst *in = k < NI ? &s->inst[k] : &s->ghost[k - NI];

		field(b, &in->exists, 1);
		field(b, &in->num, 2);
		field(b, &in->state, 2);
		field(b, &in->id, 5);
		field(b, &in->rec_num, 2);
		field(b, &in->rec_cur, 1);
		field(b, &in->sent, 1);
		field(b, &in->zacc, 1);
		for (int j = 0; j < NE; j++) {
			struct ment *e = &in->e[j];

			field(b, &e->kind, 3);
			field(b, &e->flag, 1);
			field(b, &e->marked, 1);
			field(b, &e->reg_id, 5);
			field(b, &e->reg_num, 2);
			field(b, &e->acc, 1);
			field(b, &e->answered, 1);
		}
	}
	for (int n = 0; n < NI; n++) {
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
		field(b, &s->zreg[v].present, 1);
		field(b, &s->zreg[v].flag, 1);
		field(b, &s->zreg[v].id, 5);
		field(b, &s->dh[v], 1);
	}
	field(b, &s->ntz, 3);
	for (int i = 0; i < s->ntz; i++) {
		field(b, &s->tz[i].type, 1);
		field(b, &s->tz[i].num, 1);
		field(b, &s->tz[i].flag, 1);
		field(b, &s->tz[i].id, 5);
	}
	field(b, &s->ntb, 3);
	for (int i = 0; i < s->ntb; i++) {
		field(b, &s->tb[i].type, 2);
		field(b, &s->tb[i].num, 1);
		field(b, &s->tb[i].id, 5);
		field(b, &s->tb[i].color, 4);
		field(b, &s->tb[i].name, 1);
	}
	field(b, &s->conn, 2);
	field(b, &s->next_id, 5);
	assert(b->pos <= KEYLEN * 8);
}

static uint8_t *keys;
static uint32_t *parent, *via;
static unsigned int nstates, keys_alloc;
static uint32_t *table;
static unsigned int table_size;

static void pack(struct mstate *s, uint8_t *key)
{
	struct bits b = { key, 0, true };

	memset(key, 0, KEYLEN);
	codec(s, &b);
}

static void unpack(const uint8_t *key, struct mstate *s)
{
	struct bits b = { (uint8_t *)key, 0, false };

	memset(s, 0, sizeof(*s));
	codec(s, &b);
}

static uint32_t key_hash(const uint8_t *key)
{
	uint32_t h = 2166136261U;

	for (int i = 0; i < KEYLEN; i++)
		h = (h ^ key[i]) * 16777619U;
	return h;
}

/* add a state; false when it was known */
static bool visit(const uint8_t *key, uint32_t from, uint32_t ev)
{
	uint32_t i = key_hash(key) & (table_size - 1);

	while (table[i]) {
		if (!memcmp(&keys[(size_t)(table[i] - 1) * KEYLEN], key, KEYLEN))
			return false;
		i = (i + 1) & (table_size - 1);
	}
	if (nstates == keys_alloc) {
		keys_alloc = keys_alloc ? keys_alloc * 2 : 1 << 16;
		keys = realloc(keys, (size_t)keys_alloc * KEYLEN);
		parent = realloc(parent, keys_alloc * sizeof(*parent));
		via = realloc(via, keys_alloc * sizeof(*via));
		assert(keys && parent && via);
	}
	memcpy(&keys[(size_t)nstates * KEYLEN], key, KEYLEN);
	parent[nstates] = from;
	via[nstates] = ev;
	table[i] = ++nstates;
	return true;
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
	while (n--) {
		uint32_t c = path[n];

		printf("    %s %u %u %u, fail at %d\n", ev_names[c & 0xff], (c >> 8) & 0xf,
		       (c >> 12) & 0xf, (c >> 16) & 0xf, (int)(c >> 24) - 1);
	}
}

static struct mstate initial(int kept)
{
	struct mstate s = {};

	s.conn = CONN_UP;
	s.next_id = 1;
	for (int n = 0; n < NI; n++) {
		s.inst[n].num = s.inst[n].rec_num = NUM_NONE;
		s.ghost[n].num = s.ghost[n].rec_num = NUM_NONE;
		for (int j = 0; j < NE; j++)
			s.inst[n].e[j].reg_num = s.ghost[n].e[j].reg_num = NUM_NONE;
		s.obj[n].num = NUM_NONE;
		/* a configured VRF exists in lib without a number and stays */
		if (kept & (1 << n)) {
			s.obj[n].exists = 1;
			s.obj[n].kept = 1;
		}
	}
	return s;
}

/* one breadth-first search from the starts; false when an invariant broke or the cap passed */
static bool search(int entries, unsigned int max_depth)
{
	uint8_t key[KEYLEN];
	unsigned int depth_start = 0, depth_end, depth;
	unsigned long pruned = 0;
	bool failed = false, capped = false;

	max_entries = entries;
	nstates = 0;
	memset(table, 0, table_size * sizeof(*table));

	/* the starts: connected, zebra without VRFs, each name configured or not */
	for (int kept = 0; kept < 4; kept++) {
		struct mstate s = initial(kept);

		normalize(&s);
		pack(&s, key);
		visit(key, UINT32_MAX, 0);
	}
	depth_end = nstates;
	printf("%d entries, depth 0: %u states\n", entries, nstates);

	for (depth = 1; depth <= max_depth && !failed && !capped; depth++) {
		for (unsigned int i = depth_start; i < depth_end && !failed && !capped; i++) {
			struct mstate from;

			unpack(&keys[(size_t)i * KEYLEN], &from);
			for (unsigned int c = 0; c < ncodes && !failed; c++) {
				int sends = 1;

				for (int f = -1; f < sends && !failed; f++) {
					struct mstate s = from;
					uint32_t ev = codes[c] | (uint32_t)(f + 1) << 24;

					send_idx = 0;
					fail_at = f;
					overflow = broken = false;
					if (!run(&s, codes[c]))
						break;
					if (f < 0)
						sends = send_idx;
					if (overflow) {
						pruned++;
						continue;
					}
					invariants(&s);
					if (broken) {
						printf("invariant broken at depth %u: %s\n", depth,
						       broken_why);
						print_trace(i, ev);
						failed = true;
						break;
					}
					normalize(&s);
					pack(&s, key);
					visit(key, i, ev);
					if (nstates > MODEL_CAP)
						capped = true;
				}
			}
		}
		depth_start = depth_end;
		depth_end = nstates;
		printf("%d entries, depth %u: %u states, %u new\n", entries, depth, nstates,
		       depth_end - depth_start);
	}
	printf("%d entries: %lu successors cut at the queue bound of %d\n", entries, pruned, QMAX);
	if (capped)
		printf("more than %u states\n", MODEL_CAP);
	return !failed && !capped;
}

int main(int argc, char **argv)
{
	bool ok, all;

	make_codes();
	table_size = 1U << 25;
	table = calloc(table_size, sizeof(*table));
	assert(table);

	if (argc > 2) {
		/* a search of its own: depth, entries per instance */
		ok = search(atoi(argv[2]), (unsigned int)atoi(argv[1]));
		all = ok;
		printf("the search asked for: %s\n", ok ? "OK" : "failed");
	} else {
		ok = search(1, MODEL_DEPTH_ONE);
		printf("one entry per instance, every history of at most %d events keeps the invariants: %s\n",
		       MODEL_DEPTH_ONE, ok ? "OK" : "failed");
		all = ok;
		ok = search(2, MODEL_DEPTH_TWO);
		all = all && ok;
		printf("two entries per instance, every history of at most %d events keeps the invariants: %s\n",
		       MODEL_DEPTH_TWO, ok ? "OK" : "failed");
	}
	printf("end.\n");
	free(table);
	free(keys);
	free(parent);
	free(via);
	return !all || failed_any;
}
