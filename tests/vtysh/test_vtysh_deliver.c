// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What vtysh writes to each connection of a daemon, what follows from the
 * answer, how a load or a configuration stops, and the node context of
 * mgmtd's share of the text (vtysh/vtysh_deliver.c), enumerated.
 *
 * Sends: inside or outside a load and a configuration, every state of a
 * connection (excluded, open when the load began, recipient of the
 * configuration, connected again since, armed by a marker, open, lost
 * and reconnectable, held by a session or a request of its own), every
 * kind of send and every result of a write (taken, warning, refused,
 * another instance's, nothing written, written in part, the answer broke
 * off), first write and retry, against the table written here
 * (predict_send()) and the invariants.
 *
 * Lines: three daemons, every mask, every sequence of what their
 * connection did with the line, both executors and every kind. The stop:
 * every connection state, the load ending or not, every answer to its
 * end; the executor after a stopped command in every node; the bounded
 * retry of configure; the save. Then named sequences of loads.
 *
 * Node context: five tables of registered parents (flat, groups of four,
 * one chain through all nodes, and two broken ones), every node by every
 * match node by every node effect, with every entered node. Then named
 * sequences.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <time.h>

#include "vtysh/vtysh_deliver.h"
#include "vtysh/vtysh_load.h"

static double seconds(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec + ts.tv_nsec / 1e9;
}

static bool lost_result(enum vtysh_send_result r)
{
	return r == VTYSH_SENT_NOTHING || r == VTYSH_SENT_PART || r == VTYSH_SENT_ANSWER_LOST;
}

/* ------------------------------------------------------------------ */
/* Sends                                                               */
/* ------------------------------------------------------------------ */

#define CONN_BITS 8

static struct vtysh_conn conn_of(unsigned int v)
{
	struct vtysh_conn c = {
		.excluded = v & 1,
		.load_member = v & 2,
		.cfg_member = v & 4,
		.remade = v & 8,
		.armed = v & 16,
		.open = v & 32,
		.can_reconnect = v & 64,
		.held = v & 128,
	};

	return c;
}

/* The table: what a write to c finds and leaves */
static void predict_send(const struct vtysh_scope *sc, const struct vtysh_conn *c,
			 enum vtysh_send_kind kind, bool retried, enum vtysh_send_result r,
			 struct vtysh_send_plan *p, struct vtysh_send_done *d)
{
	bool bound = sc->load || sc->config;
	bool member = (sc->config && c->cfg_member) || (sc->load && c->load_member);

	memset(p, 0, sizeof(*p));
	memset(d, 0, sizeof(*d));
	if (c->excluded)
		p->action = VTYSH_SEND_SKIP_EXCLUDED;
	else if (bound && !member)
		p->action = VTYSH_SEND_SKIP_ABSENT;
	else if (bound)
		p->action = c->open && !c->remade ? VTYSH_SEND_WRITE : VTYSH_SEND_STOP;
	else if (!c->open && (!c->can_reconnect || c->held))
		p->action = VTYSH_SEND_SKIP_ABSENT;
	else {
		p->action = VTYSH_SEND_WRITE;
		p->connect = !c->open;
		p->retry = !c->held;
	}

	d->cfg_member = c->cfg_member;
	d->armed = c->armed;
	if (lost_result(r)) {
		d->cfg_member = d->armed = false;
		if (bound)
			d->outcome = VTYSH_SENT_ENDS;
		else if (r == VTYSH_SENT_NOTHING) {
			d->outcome = VTYSH_SENT_GONE;
			d->retry = p->retry && !retried;
		} else
			d->outcome = VTYSH_SENT_BROKE;
		return;
	}
	d->outcome = r == VTYSH_SENT_TAKEN	      ? VTYSH_SENT_TOOK
		     : r == VTYSH_SENT_OTHER_INSTANCE ? VTYSH_SENT_NOT_ITS
						      : VTYSH_SENT_DID_NOT_TAKE;
	if (kind == VTYSH_SEND_CONFIGURE && r == VTYSH_SENT_TAKEN)
		d->cfg_member = true;
	if (kind == VTYSH_SEND_END)
		d->cfg_member = false;
	if (kind == VTYSH_SEND_MARKER)
		d->armed = true;
	if (kind == VTYSH_SEND_MARKER_END)
		d->armed = false;
}

enum scheck {
	S_TABLE,
	S_EXCLUDED,
	S_NO_CONNECT_INSIDE,
	S_LOST_STOPS,
	S_NOT_MEMBER_ABSENT,
	S_RECONNECT_OUTSIDE,
	S_HELD_NOT_REMADE,
	S_RETRY_NOTHING_WRITTEN,
	S_RETRY_ONCE,
	S_BROKE_FAILS,
	S_CLOSED_HOLDS_NOTHING,
	S_MEMBERSHIP,
	S_COUNT,
};

static const char *const scheck_names[S_COUNT] = {
	"the plan and the outcome as the table says",
	"an excluded daemon gets no write and no connect",
	"inside a load or a configuration nobody is connected or written again",
	"a recipient lost or connected again stops the load and the configuration",
	"a connection that is not a recipient of the running load or configuration gets nothing",
	"outside them a lost connection is made again quietly",
	"a held connection is never made again, a write on it never written again",
	"a command is written again only when nothing of it was written",
	"a command is written again at most once",
	"outside them an answer that broke off fails the command",
	"a closed connection holds no configuration and nothing of a load",
	"configure taken makes a recipient, end leaves, a marker arms, the end marker disarms",
};

static unsigned long shits[S_COUNT];
static struct {
	struct vtysh_scope sc;
	unsigned int c;
	int kind, r, retried;
} sfirst[S_COUNT];

static void shit(enum scheck k, const struct vtysh_scope *sc, unsigned int c, int kind, int r,
		 int retried)
{
	if (!shits[k]++) {
		sfirst[k].sc = *sc;
		sfirst[k].c = c;
		sfirst[k].kind = kind;
		sfirst[k].r = r;
		sfirst[k].retried = retried;
	}
}

static void check_send(const struct vtysh_scope *sc, unsigned int cv, enum vtysh_send_kind kind,
		       bool retried, enum vtysh_send_result r)
{
	struct vtysh_conn c = conn_of(cv);
	struct vtysh_send_plan p, pp;
	struct vtysh_send_done d, pd;
	bool bound = sc->load || sc->config;
#define SHIT(k) shit(k, sc, cv, kind, r, retried)

	memset(&p, 0x5a, sizeof(p));
	memset(&d, 0x5a, sizeof(d));
	vtysh_send_plan(sc, &c, kind, &p);
	predict_send(sc, &c, kind, retried, r, &pp, &pd);
	if (memcmp(&p, &pp, sizeof(p)))
		SHIT(S_TABLE);
	if (c.excluded && (p.action != VTYSH_SEND_SKIP_EXCLUDED || p.connect))
		SHIT(S_EXCLUDED);
	if (bound && (p.connect || p.retry))
		SHIT(S_NO_CONNECT_INSIDE);
	if (bound && !c.excluded && vtysh_conn_member(sc, &c) && (!c.open || c.remade) &&
	    p.action != VTYSH_SEND_STOP)
		SHIT(S_LOST_STOPS);
	if (bound && !c.excluded && !vtysh_conn_member(sc, &c) &&
	    p.action != VTYSH_SEND_SKIP_ABSENT)
		SHIT(S_NOT_MEMBER_ABSENT);
	if (!bound && !c.excluded && !c.open && c.can_reconnect && !c.held &&
	    (p.action != VTYSH_SEND_WRITE || !p.connect))
		SHIT(S_RECONNECT_OUTSIDE);
	if (c.held && (p.connect || p.retry))
		SHIT(S_HELD_NOT_REMADE);
	if (p.action != VTYSH_SEND_WRITE)
		return;

	vtysh_send_done(sc, &c, kind, &p, retried, r, &d);
	if (memcmp(&d, &pd, sizeof(d)))
		SHIT(S_TABLE);
	if (d.retry && r != VTYSH_SENT_NOTHING)
		SHIT(S_RETRY_NOTHING_WRITTEN);
	if (d.retry && retried)
		SHIT(S_RETRY_ONCE);
	if (bound && lost_result(r) && d.outcome != VTYSH_SENT_ENDS)
		SHIT(S_LOST_STOPS);
	if (bound && d.retry)
		SHIT(S_NO_CONNECT_INSIDE);
	if (!bound && (r == VTYSH_SENT_PART || r == VTYSH_SENT_ANSWER_LOST) &&
	    (d.outcome != VTYSH_SENT_BROKE || d.retry))
		SHIT(S_BROKE_FAILS);
	if (lost_result(r) && (d.cfg_member || d.armed))
		SHIT(S_CLOSED_HOLDS_NOTHING);
	if (!lost_result(r) &&
	    ((kind == VTYSH_SEND_CONFIGURE && r == VTYSH_SENT_TAKEN && !d.cfg_member) ||
	     (kind == VTYSH_SEND_END && d.cfg_member) || (kind == VTYSH_SEND_MARKER && !d.armed) ||
	     (kind == VTYSH_SEND_MARKER_END && d.armed) ||
	     (kind == VTYSH_SEND_LINE && (d.cfg_member != c.cfg_member || d.armed != c.armed))))
		SHIT(S_MEMBERSHIP);
#undef SHIT
}

static bool walk_sends(void)
{
	unsigned long cases = 0;
	double t0 = seconds();
	bool bad = false;

	for (unsigned int s = 0; s < 4; s++) {
		struct vtysh_scope sc = { .load = s & 1, .config = s & 2 };

		for (unsigned int cv = 0; cv < (1u << CONN_BITS); cv++)
			for (int k = 0; k < VTYSH_SEND_KIND_COUNT; k++)
				for (int r = 0; r < VTYSH_SENT_RESULT_COUNT; r++)
					for (int retried = 0; retried < 2; retried++) {
						check_send(&sc, cv, k, retried, r);
						cases++;
					}
	}
	printf("send: %lu cases, %.2f s\n", cases, seconds() - t0);
	for (int k = 0; k < S_COUNT; k++) {
		if (shits[k]) {
			printf("  %s, broken %lu times, first: load %d config %d conn 0x%x kind %d result %d retried %d\n",
			       scheck_names[k], shits[k], sfirst[k].sc.load, sfirst[k].sc.config,
			       sfirst[k].c, sfirst[k].kind, sfirst[k].r, sfirst[k].retried);
			bad = true;
		}
		printf("send, %s: %s\n", scheck_names[k], shits[k] ? "failed" : "OK");
	}
	return !bad;
}

/* ------------------------------------------------------------------ */
/* Lines                                                               */
/* ------------------------------------------------------------------ */

#define DAEMONS 3

/* What the one connection of a daemon did with the line */
enum line_event {
	EV_EXCLUDED,
	EV_ABSENT,
	EV_STOP,
	EV_TOOK,
	EV_WARNING,
	EV_REFUSED,
	EV_OTHER,
	EV_GONE,
	EV_BROKE,
	EV_ENDS,
	EV_COUNT,
};

static void event_of(enum line_event e, struct vtysh_send_plan *p, enum vtysh_send_outcome *o,
		     enum vtysh_send_result *r)
{
	memset(p, 0, sizeof(*p));
	p->action = VTYSH_SEND_WRITE;
	*r = VTYSH_SENT_TAKEN;
	*o = VTYSH_SENT_TOOK;
	switch (e) {
	case EV_EXCLUDED:
		p->action = VTYSH_SEND_SKIP_EXCLUDED;
		break;
	case EV_ABSENT:
		p->action = VTYSH_SEND_SKIP_ABSENT;
		break;
	case EV_STOP:
		p->action = VTYSH_SEND_STOP;
		break;
	case EV_TOOK:
	case EV_COUNT:
		break;
	case EV_WARNING:
		*r = VTYSH_SENT_WARNING;
		*o = VTYSH_SENT_DID_NOT_TAKE;
		break;
	case EV_REFUSED:
		*r = VTYSH_SENT_REFUSED;
		*o = VTYSH_SENT_DID_NOT_TAKE;
		break;
	case EV_OTHER:
		*r = VTYSH_SENT_OTHER_INSTANCE;
		*o = VTYSH_SENT_NOT_ITS;
		break;
	case EV_GONE:
		*r = VTYSH_SENT_NOTHING;
		*o = VTYSH_SENT_GONE;
		break;
	case EV_BROKE:
		*r = VTYSH_SENT_ANSWER_LOST;
		*o = VTYSH_SENT_BROKE;
		break;
	case EV_ENDS:
		*r = VTYSH_SENT_ANSWER_LOST;
		*o = VTYSH_SENT_ENDS;
		break;
	}
}

enum lcheck {
	L_TABLE,
	L_NEXT,
	L_ENDS,
	L_BROKE,
	L_NO_DAEMON,
	L_EXCLUDED_ONLY,
	L_LEAVES,
	L_ABSENT_NAMED,
	L_HANDLER,
	L_UNDO,
	L_COUNT,
};

static const char *const lcheck_names[L_COUNT] = {
	"the verdict as the table says",
	"a line goes on to the next daemon as upstream's executor does",
	"a line a recipient was lost at stops the load and the configuration",
	"an answer that broke off fails the line",
	"-c fails a command none of whose daemons has a connection",
	"a line only excluded daemons take succeeds",
	"vtysh leaves a node none of whose daemons has a connection",
	"an absent daemon is named, it never fails the line on its own",
	"vtysh's own handler runs as upstream's executor says",
	"a configure not taken by all is taken back",
};

static unsigned long lhits[L_COUNT];
static unsigned long lfirst[L_COUNT];

static void lhit(enum lcheck k, unsigned long id)
{
	if (!lhits[k]++)
		lfirst[k] = id;
}

/* upstream's rule of going on after one daemon */
static bool predict_next(enum vtysh_deliver_executor x, enum vtysh_send_kind kind,
			 enum line_event e)
{
	if (kind == VTYSH_SEND_END)
		return true;
	if (e == EV_ENDS || e == EV_STOP)
		return false;
	if (kind == VTYSH_SEND_MARKER || kind == VTYSH_SEND_MARKER_END || kind == VTYSH_SEND_QUERY)
		return true;
	if (e == EV_WARNING)
		return kind == VTYSH_SEND_LINE && x == VTYSH_DELIVER_FILE;
	return e != EV_REFUSED && e != EV_BROKE;
}

static void check_line(unsigned int mask, const enum line_event *ev, enum vtysh_deliver_executor x,
		       enum vtysh_send_kind kind, bool leaves, unsigned long id)
{
	struct vtysh_line_in in = {
		.executor = x,
		.kind = kind,
		.leaves = leaves,
		.mask = mask,
	};
	struct vtysh_line_out out;
	unsigned int took = 0, refused = 0, warned = 0, other = 0, broke = 0, ends = 0;
	unsigned int absent = 0, excluded = 0, written = 0;
	bool last_answered = false, go = true, plain = true;
	enum vtysh_line_verdict v;
	bool handler = false;

	for (unsigned int b = 0; b < DAEMONS && go; b++) {
		struct vtysh_send_plan p;
		enum vtysh_send_outcome o;
		enum vtysh_send_result r;
		unsigned int bit = 1u << b;

		if (!(mask & bit))
			continue;
		event_of(ev[b], &p, &o, &r);
		vtysh_line_add(&in, bit, &p, o, r);
		if (ev[b] != EV_EXCLUDED && ev[b] != EV_ABSENT && ev[b] != EV_GONE &&
		    ev[b] != EV_TOOK)
			plain = false;
		switch (ev[b]) {
		case EV_EXCLUDED:
			excluded |= bit;
			break;
		case EV_ABSENT:
		case EV_GONE:
			absent |= bit;
			break;
		case EV_STOP:
		case EV_ENDS:
			ends |= bit;
			break;
		case EV_TOOK:
			took |= bit, written |= bit, last_answered = false;
			break;
		case EV_WARNING:
			warned |= bit, written |= bit, last_answered = true;
			break;
		case EV_REFUSED:
			refused |= bit, written |= bit, last_answered = true;
			break;
		case EV_OTHER:
			other |= bit, written |= bit;
			break;
		case EV_BROKE:
			broke |= bit, written |= bit, last_answered = true;
			break;
		case EV_COUNT:
			break;
		}
		if (p.action == VTYSH_SEND_WRITE || p.action == VTYSH_SEND_STOP) {
			bool n = vtysh_send_next(x, kind, o, r);
			bool want = predict_next(x, kind, ev[b]);

			if (p.action == VTYSH_SEND_STOP)
				n = false;
			if (p.action == VTYSH_SEND_WRITE && n != want)
				lhit(L_NEXT, id);
			go = want;
		}
	}
	memset(&out, 0x5a, sizeof(out));
	vtysh_line_decide(&in, &out);

	{
		unsigned int eligible = mask & ~excluded;
		unsigned int answered = took | refused | warned | broke;
		unsigned int pabsent = eligible & absent & ~written & ~ends;
		unsigned int pother = eligible & other & ~answered & ~ends;

		if (mask & ends)
			v = VTYSH_LINE_ENDS;
		else if (x == VTYSH_DELIVER_COMMAND && kind == VTYSH_SEND_LINE && !leaves &&
			 !(mask & excluded) && eligible && !(eligible & ~pabsent))
			v = VTYSH_LINE_NO_DAEMON;
		else if (eligible & broke)
			v = VTYSH_LINE_BROKE;
		else if (eligible & refused)
			v = VTYSH_LINE_REFUSED;
		else if (pother)
			v = VTYSH_LINE_NO_INSTANCE;
		else if (eligible & warned)
			v = VTYSH_LINE_WARNING;
		else
			v = VTYSH_LINE_OK;
		if (out.verdict != v || out.absent != pabsent || out.no_instance != pother ||
		    out.failed != (v != VTYSH_LINE_OK && v != VTYSH_LINE_WARNING))
			lhit(L_TABLE, id);
		if ((mask & ends) && (out.verdict != VTYSH_LINE_ENDS || !out.failed))
			lhit(L_ENDS, id);
		if (!(mask & ends) && (eligible & broke) && !out.failed)
			lhit(L_BROKE, id);
		if (x == VTYSH_DELIVER_COMMAND && kind == VTYSH_SEND_LINE && !leaves && eligible &&
		    !(mask & excluded) && pabsent == eligible && !(mask & ends) &&
		    out.verdict != VTYSH_LINE_NO_DAEMON)
			lhit(L_NO_DAEMON, id);
		if (!eligible && mask && !(mask & ends) &&
		    (out.verdict != VTYSH_LINE_OK || out.absent))
			lhit(L_EXCLUDED_ONLY, id);
		if (leaves && eligible && pabsent == eligible && x == VTYSH_DELIVER_COMMAND &&
		    kind == VTYSH_SEND_LINE && (out.verdict != VTYSH_LINE_OK || !out.handler))
			lhit(L_LEAVES, id);
		if (plain && pabsent && !(x == VTYSH_DELIVER_COMMAND && kind == VTYSH_SEND_LINE) &&
		    (out.verdict != VTYSH_LINE_OK || out.failed))
			lhit(L_ABSENT_NAMED, id);

		switch (kind) {
		case VTYSH_SEND_END:
			handler = v != VTYSH_LINE_ENDS;
			break;
		case VTYSH_SEND_CONFIGURE:
			handler = v == VTYSH_LINE_OK;
			break;
		case VTYSH_SEND_LINE:
			if (x == VTYSH_DELIVER_COMMAND)
				handler = v == VTYSH_LINE_OK || v == VTYSH_LINE_NO_DAEMON;
			else
				handler = (v == VTYSH_LINE_OK || v == VTYSH_LINE_WARNING) &&
					  !last_answered;
			break;
		case VTYSH_SEND_MARKER:
		case VTYSH_SEND_MARKER_END:
		case VTYSH_SEND_QUERY:
		case VTYSH_SEND_KIND_COUNT:
			handler = false;
			break;
		}
		if (out.handler != handler)
			lhit(L_HANDLER, id);
		if (out.undo != (kind == VTYSH_SEND_CONFIGURE && v != VTYSH_LINE_OK))
			lhit(L_UNDO, id);
	}
}

static bool walk_lines(void)
{
	unsigned long cases = 0, id = 0;
	double t0 = seconds();
	bool bad = false;
	unsigned int seqs = EV_COUNT * EV_COUNT * EV_COUNT;

	for (unsigned int mask = 0; mask < (1u << DAEMONS); mask++)
		for (unsigned int s = 0; s < seqs; s++)
			for (int x = 0; x < VTYSH_DELIVER_EXECUTOR_COUNT; x++)
				for (int k = 0; k < VTYSH_SEND_KIND_COUNT; k++, id++) {
					enum line_event ev[DAEMONS] = { s % EV_COUNT,
									s / EV_COUNT % EV_COUNT,
									s / EV_COUNT / EV_COUNT };

					check_line(mask, ev, x, k, false, id);
					check_line(mask, ev, x, k, true, id);
					cases += 2;
				}
	printf("line: %lu cases, %.2f s\n", cases, seconds() - t0);
	for (int k = 0; k < L_COUNT; k++) {
		if (lhits[k]) {
			unsigned long f = lfirst[k];
			unsigned int kind = f % VTYSH_SEND_KIND_COUNT;
			unsigned int x = f / VTYSH_SEND_KIND_COUNT % VTYSH_DELIVER_EXECUTOR_COUNT;
			unsigned int s = f / VTYSH_SEND_KIND_COUNT / VTYSH_DELIVER_EXECUTOR_COUNT %
					 seqs;
			unsigned int mask = f / VTYSH_SEND_KIND_COUNT /
					    VTYSH_DELIVER_EXECUTOR_COUNT / seqs;

			printf("  %s, broken %lu times, first: mask 0x%x events %u,%u,%u executor %u kind %u\n",
			       lcheck_names[k], lhits[k], mask, s % EV_COUNT,
			       s / EV_COUNT % EV_COUNT, s / EV_COUNT / EV_COUNT, x, kind);
			bad = true;
		}
		printf("line, %s: %s\n", lcheck_names[k], lhits[k] ? "failed" : "OK");
	}
	return !bad;
}

/* ------------------------------------------------------------------ */
/* The stop, the executor after it, configure's retry, the save         */
/* ------------------------------------------------------------------ */

enum tcheck {
	T_ABANDON_ARMED,
	T_END_MEMBER,
	T_END_REFUSED,
	T_CLOSED_NOTHING,
	T_OUTSIDE_NOTHING,
	T_KEEP_ARMED,
	T_STATUS,
	T_NODE,
	T_UNSTOPPED,
	T_SAVE,
	T_SAVE_BROKE,
	T_SAVE_LOST,
	T_COUNT,
};

static const char *const tcheck_names[T_COUNT] = {
	"a connection the load armed is closed when the load ends",
	"a recipient of the configuration gets end",
	"a recipient that does not take the end is closed",
	"a closed or remade connection gets nothing",
	"a connection outside the configuration and the load's state gets nothing",
	"a configure taken back while the load goes on leaves its markers",
	"a stopped command fails, whatever its handler returned",
	"after a stop vtysh is out of the configuration, also after a do",
	"a command without a stop keeps its status and node",
	"a save is whole only when no daemon is left out",
	"a save ends for each daemon asked that did not give its configuration",
	"a line is lost for its daemons when none of them gave a configuration",
};

static unsigned long thits[T_COUNT];

static bool walk_stop(void)
{
	unsigned long cases = 0;
	double t0 = seconds();
	bool bad = false;

	for (unsigned int cv = 0; cv < (1u << CONN_BITS); cv++) {
		struct vtysh_conn c = conn_of(cv);
		bool live = c.open && !c.remade;

		for (int le = 0; le < 2; le++) {
			enum vtysh_stop_action a = vtysh_stop_conn(&c, le);

			cases++;
			if (live && le && c.armed && a != VTYSH_STOP_ABANDON)
				thits[T_ABANDON_ARMED]++;
			if (live && c.cfg_member && !(le && c.armed) && a != VTYSH_STOP_END)
				thits[T_END_MEMBER]++;
			if (!live && a != VTYSH_STOP_KEEP)
				thits[T_CLOSED_NOTHING]++;
			if (live && !c.cfg_member && !(le && c.armed) && a != VTYSH_STOP_KEEP)
				thits[T_OUTSIDE_NOTHING]++;
			if (!le && a == VTYSH_STOP_ABANDON)
				thits[T_KEEP_ARMED]++;
		}
	}
	for (int r = 0; r < VTYSH_SENT_RESULT_COUNT; r++) {
		cases++;
		if (vtysh_stop_end_done(r) !=
		    (r == VTYSH_SENT_TAKEN ? VTYSH_STOP_KEEP : VTYSH_STOP_ABANDON))
			thits[T_END_REFUSED]++;
	}
	for (int status = -1; status <= CMD_NOT_MY_INSTANCE + 1; status++)
		for (int n = 0; n < NODE_TYPE_MAX; n++)
			for (int stopped = 0; stopped < 2; stopped++) {
				int node = n;
				int ret = vtysh_command_stopped(status, stopped, &node);

				cases++;
				if (!stopped && (ret != status || node != n))
					thits[T_UNSTOPPED]++;
				if (stopped && ret != CMD_WARNING_CONFIG_FAILED)
					thits[T_STATUS]++;
				if (stopped && n >= CONFIG_NODE && node != ENABLE_NODE)
					thits[T_NODE]++;
				if (stopped && n < CONFIG_NODE && node != n)
					thits[T_NODE]++;
			}
	for (unsigned int e = 0; e < 8; e++)
		for (unsigned int u = 0; u < 8; u++) {
			cases++;
			if (vtysh_save_whole(e, u) != (!e && !u))
				thits[T_SAVE]++;
		}
	/* three daemons, each asked or not and with an answer or without */
	for (unsigned int asked = 0; asked < 8; asked++)
		for (unsigned int gave = 0; gave < 8; gave++) {
			unsigned int broke = 0;

			cases++;
			for (unsigned int d = 1; d < 8; d <<= 1)
				if ((asked & d) && !(gave & d))
					broke |= d;
			if (vtysh_save_broke(asked, gave) != broke)
				thits[T_SAVE_BROKE]++;
		}
	/* a line of any of three daemons, of several or of none */
	for (unsigned int mask = 0; mask < 8; mask++)
		for (unsigned int gave = 0; gave < 8; gave++) {
			bool kept = false;

			cases++;
			for (unsigned int d = 1; d < 8; d <<= 1)
				kept |= (mask & d) && (gave & d);
			if (vtysh_save_line_lost(mask, gave) != (kept ? 0 : mask))
				thits[T_SAVE_LOST]++;
		}
	printf("stop: %lu cases, %.2f s\n", cases, seconds() - t0);
	for (int k = 0; k < T_COUNT; k++) {
		if (thits[k]) {
			printf("  %s, broken %lu times\n", tcheck_names[k], thits[k]);
			bad = true;
		}
		printf("stop, %s: %s\n", tcheck_names[k], thits[k] ? "failed" : "OK");
	}
	return !bad;
}

/* ------------------------------------------------------------------ */
/* Sequences of a load over connections                                */
/* ------------------------------------------------------------------ */

#define NCONN 3

struct model {
	struct vtysh_scope sc;
	struct vtysh_conn c[NCONN];
	unsigned int writes[NCONN]; /* what each daemon got written */
	unsigned int answers;	    /* answers a collecting callback saw */
	bool stopped;
};

static void model_begin_load(struct model *m)
{
	m->sc.load = true;
	for (int i = 0; i < NCONN; i++) {
		m->c[i].load_member = m->c[i].open && !m->c[i].excluded;
		m->c[i].armed = false;
		m->c[i].remade = false;
	}
}

static void model_stop(struct model *m, bool load_ends)
{
	for (int i = 0; i < NCONN; i++) {
		enum vtysh_stop_action a = vtysh_stop_conn(&m->c[i], load_ends);

		if (a == VTYSH_STOP_END) {
			m->writes[i]++;
			a = vtysh_stop_end_done(VTYSH_SENT_TAKEN);
		}
		if (a == VTYSH_STOP_ABANDON)
			m->c[i].open = false;
		if (!m->c[i].open || a != VTYSH_STOP_KEEP || load_ends)
			m->c[i].armed = false;
		m->c[i].cfg_member = false;
	}
	m->sc.config = false;
	if (load_ends) {
		m->sc.load = false;
		m->stopped = true;
	}
}

/* kind to every connection, results[i] when it is written; false: it stopped */
static bool model_send(struct model *m, enum vtysh_send_kind kind,
		       const enum vtysh_send_result *results)
{
	for (int i = 0; i < NCONN; i++) {
		struct vtysh_send_plan p;
		struct vtysh_send_done d;
		bool retried = false;

		vtysh_send_plan(&m->sc, &m->c[i], kind, &p);
		if (p.action == VTYSH_SEND_STOP) {
			model_stop(m, true);
			return false;
		}
		if (p.action != VTYSH_SEND_WRITE)
			continue;
		for (;;) {
			enum vtysh_send_result r = results[i];

			if (p.connect || retried)
				m->c[i].open = true;
			if (r != VTYSH_SENT_NOTHING) {
				m->writes[i]++;
				if (r != VTYSH_SENT_PART)
					m->answers++;
			}
			if (lost_result(r))
				m->c[i].open = false;
			vtysh_send_done(&m->sc, &m->c[i], kind, &p, retried, r, &d);
			m->c[i].cfg_member = d.cfg_member;
			m->c[i].armed = d.armed;
			if (!d.retry)
				break;
			retried = true;
		}
		if (d.outcome == VTYSH_SENT_ENDS) {
			model_stop(m, true);
			return false;
		}
	}
	return true;
}

static const enum vtysh_send_result all_taken[NCONN] = { VTYSH_SENT_TAKEN, VTYSH_SENT_TAKEN,
							 VTYSH_SENT_TAKEN };

static void model_init(struct model *m)
{
	memset(m, 0, sizeof(*m));
	for (int i = 0; i < NCONN; i++)
		m->c[i].open = true;
}

static bool nobody_armed(const struct model *m)
{
	for (int i = 0; i < NCONN; i++)
		if (m->c[i].open && m->c[i].armed)
			return false;
	return true;
}

/* a daemon lost at configure in a copy: the others' markers are abandoned */
static bool seq_lost_in_copy(void)
{
	struct model m;
	enum vtysh_send_result r[NCONN] = { VTYSH_SENT_TAKEN, VTYSH_SENT_ANSWER_LOST,
					    VTYSH_SENT_TAKEN };

	model_init(&m);
	model_begin_load(&m);
	if (!model_send(&m, VTYSH_SEND_MARKER, all_taken))
		return false;
	if (model_send(&m, VTYSH_SEND_CONFIGURE, r))
		return false;
	/* the shell lives on: nobody holds the load's state, nothing more goes out */
	return m.stopped && nobody_armed(&m) && !m.c[0].open && !m.sc.load && !m.sc.config;
}

/* a configure refused: the load fails, its markers are abandoned */
static bool seq_configure_refused(void)
{
	struct model m;
	enum vtysh_send_result r[NCONN] = { VTYSH_SENT_REFUSED, VTYSH_SENT_TAKEN,
					    VTYSH_SENT_TAKEN };

	model_init(&m);
	model_begin_load(&m);
	model_send(&m, VTYSH_SEND_MARKER, all_taken);
	model_send(&m, VTYSH_SEND_CONFIGURE, r);
	model_stop(&m, true);
	return nobody_armed(&m);
}

/* a daemon open at the load's start and lost before configure is lost, not absent */
static bool seq_lost_before_configure(void)
{
	struct model m;

	model_init(&m);
	model_begin_load(&m);
	model_send(&m, VTYSH_SEND_MARKER, all_taken);
	m.c[2].open = false;
	m.c[2].can_reconnect = true;
	return !model_send(&m, VTYSH_SEND_CONFIGURE, all_taken) && m.stopped && m.writes[2] == 1;
}

/* a daemon not running when the load began is absent, the load goes on */
static bool seq_absent_at_start(void)
{
	struct model m;

	model_init(&m);
	m.c[2].open = false;
	m.c[2].can_reconnect = true;
	model_begin_load(&m);
	return model_send(&m, VTYSH_SEND_MARKER, all_taken) &&
	       model_send(&m, VTYSH_SEND_CONFIGURE, all_taken) && !m.stopped && m.writes[2] == 0 &&
	       !m.c[2].open;
}

/* outside a configuration an answer that broke off is not asked again */
static bool seq_broken_answer(void)
{
	struct model m;
	enum vtysh_send_result r[NCONN] = { VTYSH_SENT_ANSWER_LOST, VTYSH_SENT_PART,
					    VTYSH_SENT_NOTHING };

	model_init(&m);
	m.c[2].can_reconnect = true;
	model_send(&m, VTYSH_SEND_QUERY, r);
	/* one answer at most per daemon, nothing written twice */
	return m.writes[0] == 1 && m.writes[1] == 1 && m.writes[2] == 0 && m.answers == 1;
}

/* outside a configuration a command nothing of which was written goes once more */
static bool seq_not_written_retried(void)
{
	struct model m;
	struct vtysh_send_plan p;
	struct vtysh_send_done d;

	model_init(&m);
	vtysh_send_plan(&m.sc, &m.c[0], VTYSH_SEND_LINE, &p);
	vtysh_send_done(&m.sc, &m.c[0], VTYSH_SEND_LINE, &p, false, VTYSH_SENT_NOTHING, &d);
	if (!d.retry)
		return false;
	vtysh_send_done(&m.sc, &m.c[0], VTYSH_SEND_LINE, &p, true, VTYSH_SENT_NOTHING, &d);
	return !d.retry && d.outcome == VTYSH_SENT_GONE;
}

/* a loss during a do in a configuration: the stop stays a stop */
static bool seq_stop_in_do(void)
{
	struct model m;
	enum vtysh_send_result r[NCONN] = { VTYSH_SENT_TAKEN, VTYSH_SENT_ANSWER_LOST,
					    VTYSH_SENT_TAKEN };
	int node = CONFIG_NODE;

	model_init(&m);
	model_send(&m, VTYSH_SEND_CONFIGURE, all_taken);
	m.sc.config = true;
	model_send(&m, VTYSH_SEND_QUERY, r);
	/* nothing after the loss; the do put CONFIG_NODE back, the show said success */
	return m.stopped && !m.sc.config &&
	       vtysh_command_stopped(CMD_SUCCESS, m.stopped, &node) != CMD_SUCCESS &&
	       node == ENABLE_NODE && !m.c[1].open && m.writes[0] == 3 && m.writes[2] == 2;
}

/* the normal end of a load: the end marker disarms, nobody is closed */
static bool seq_normal_end(void)
{
	struct model m;

	model_init(&m);
	model_begin_load(&m);
	model_send(&m, VTYSH_SEND_MARKER, all_taken);
	model_send(&m, VTYSH_SEND_CONFIGURE, all_taken);
	m.sc.config = true;
	model_send(&m, VTYSH_SEND_LINE, all_taken);
	model_send(&m, VTYSH_SEND_MARKER_END, all_taken);
	model_send(&m, VTYSH_SEND_END, all_taken);
	for (int i = 0; i < NCONN; i++)
		if (!m.c[i].open || m.c[i].armed || m.c[i].cfg_member)
			return false;
	return !m.stopped;
}

static const struct {
	const char *name;
	bool (*run)(void);
} loads[] = {
	{ "a daemon lost at configure in a copy leaves no daemon armed", seq_lost_in_copy },
	{ "a configure refused up to the bound fails the load and leaves no daemon armed",
	  seq_configure_refused },
	{ "a daemon lost between the load's start and configure stops it",
	  seq_lost_before_configure },
	{ "a daemon not running when the load began is absent", seq_absent_at_start },
	{ "an answer that broke off is not asked again", seq_broken_answer },
	{ "a command nothing of which was written goes once more", seq_not_written_retried },
	{ "a loss in a do inside a configuration stays a stop", seq_stop_in_do },
	{ "the end of a load disarms and closes nobody", seq_normal_end },
};

/* ------------------------------------------------------------------ */
/* Node context                                                        */
/* ------------------------------------------------------------------ */

static bool config_node(int n)
{
	return n > CONFIG_NODE && n < NODE_TYPE_MAX;
}

/* The number of exits from n to CONFIG_NODE, -1 when its parents do not end there */
static int depth(const enum node_type *parent, int n)
{
	int d = 0;

	if (n == CONFIG_NODE)
		return 0;
	while (config_node(n) && d <= NODE_TYPE_MAX) {
		n = parent[n];
		d++;
		if (n == CONFIG_NODE)
			return d;
	}
	return -1;
}

/* The exits from at to match, -1 when match is not at or above at */
static int distance(const enum node_type *parent, int at, int match)
{
	int d = depth(parent, at);

	if (d < 0)
		return -1;
	for (int k = 0; k <= d; k++) {
		if (at == match)
			return k;
		if (at == CONFIG_NODE)
			break;
		at = parent[at];
	}
	return -1;
}

enum xcheck {
	X_IN_MATCH,
	X_NO_UNENTERED_EXIT,
	X_REFUSE,
	X_AFTER,
	X_END,
	X_REPLACE,
	X_COUNT,
};

static const char *const xcheck_names[X_COUNT] = {
	"after the exits the recipient is in the match node",
	"no exit past CONFIG_NODE",
	"a match not above the node, an exit from CONFIG_NODE or a bad entry refuses",
	"the node after the line follows its node effect",
	"the end exits back to CONFIG_NODE",
	"an entered node's exits follow its parents, not where it was entered",
};

static unsigned long xhits[X_COUNT];
static struct xfirst {
	unsigned int table;
	int at, match, effect, entered;
} xfirst[X_COUNT];
static unsigned int xtable;

static void xhit(enum xcheck c, int at, int match, int effect, int entered)
{
	if (!xhits[c]++)
		xfirst[c] = (struct xfirst){ xtable, at, match, effect, entered };
}

static void check_context(const enum node_type *parent, int at, int match, int eff, int entered)
{
	enum node_type after = 0xa5a5;
	unsigned int exits = 0xa5a5, end;
	int dist = distance(parent, at, match);
	bool ok, want;

	ok = vtysh_deliver_context(parent, at, match, eff, entered, &exits, &after);

	want = dist >= 0 && !(eff == VTYSH_NODE_LEAVES && match == CONFIG_NODE) &&
	       !(eff == VTYSH_NODE_ENTERS && (!config_node(entered) || depth(parent, entered) < 0));
	if (ok != want)
		xhit(X_REFUSE, at, match, eff, entered);
	if (!ok)
		return;

	{
		int n = at;

		for (unsigned int k = 0; k < exits && config_node(n); k++)
			n = parent[n];
		if ((int)exits != dist || n != match)
			xhit(X_IN_MATCH, at, match, eff, entered);
	}
	if ((int)exits > depth(parent, at))
		xhit(X_NO_UNENTERED_EXIT, at, match, eff, entered);

	if ((eff == VTYSH_NODE_STAYS && after != (enum node_type)match) ||
	    (eff == VTYSH_NODE_LEAVES && after != parent[match]) ||
	    (eff == VTYSH_NODE_ENTERS && after != (enum node_type)entered))
		xhit(X_AFTER, at, match, eff, entered);

	if (eff == VTYSH_NODE_ENTERS && (!vtysh_deliver_context_end(parent, after, &end) ||
					 (int)end != depth(parent, entered)))
		xhit(X_REPLACE, at, match, eff, entered);
}

static void table_flat(enum node_type *parent)
{
	for (int n = 0; n < NODE_TYPE_MAX; n++)
		parent[n] = CONFIG_NODE;
}

/* groups of four nodes, each the child of the one before it */
static void table_groups(enum node_type *parent)
{
	for (int n = 0; n < NODE_TYPE_MAX; n++)
		parent[n] = (n - CONFIG_NODE - 1) % 4 ? n - 1 : CONFIG_NODE;
}

static void table_chain(enum node_type *parent)
{
	for (int n = 0; n < NODE_TYPE_MAX; n++)
		parent[n] = n > CONFIG_NODE + 1 ? n - 1 : CONFIG_NODE;
}

/* two nodes each other's parent, one node below a node of the view */
static void table_cycle(enum node_type *parent)
{
	table_groups(parent);
	parent[CONFIG_NODE + 1] = CONFIG_NODE + 2;
	parent[CONFIG_NODE + 2] = CONFIG_NODE + 1;
}

static void table_view(enum node_type *parent)
{
	table_groups(parent);
	parent[CONFIG_NODE + 5] = VIEW_NODE;
}

static const struct {
	const char *name;
	void (*make)(enum node_type *parent);
} tables[] = {
	{ "flat", table_flat },	  { "groups", table_groups }, { "chain", table_chain },
	{ "cycle", table_cycle }, { "view", table_view },
};

static bool walk_context(void)
{
	unsigned long cases = 0;
	double t0 = seconds();
	bool bad = false;

	for (xtable = 0; xtable < array_size(tables); xtable++) {
		enum node_type parent[NODE_TYPE_MAX];

		tables[xtable].make(parent);
		for (int at = CONFIG_NODE; at < NODE_TYPE_MAX; at++) {
			unsigned int end = 0xa5a5;
			bool ok = vtysh_deliver_context_end(parent, at, &end);
			int d = depth(parent, at);

			if (ok != (d >= 0) || (ok && (int)end != d))
				xhit(X_END, at, 0, 0, 0);
			for (int m = 0; m < NODE_TYPE_MAX; m++)
				for (int e = 0; e < VTYSH_NODE_EFFECT_COUNT; e++) {
					if (e != VTYSH_NODE_ENTERS) {
						check_context(parent, at, m, e, CONFIG_NODE);
						cases++;
						continue;
					}
					for (int n = 0; n < NODE_TYPE_MAX; n++) {
						check_context(parent, at, m, e, n);
						cases++;
					}
				}
		}
	}

	printf("node context: %d node types, %zu tables of parents, %lu cases, %.2f s\n",
	       NODE_TYPE_MAX, array_size(tables), cases, seconds() - t0);
	for (int c = 0; c < X_COUNT; c++) {
		if (xhits[c]) {
			const struct xfirst *f = &xfirst[c];

			printf("  %s, broken %lu times, first: table %s, at %d, match %d, effect %d, entered %d\n",
			       xcheck_names[c], xhits[c], tables[f->table].name, f->at, f->match,
			       f->effect, f->entered);
			bad = true;
		}
		printf("node context, %s: %s\n", xcheck_names[c], xhits[c] ? "failed" : "OK");
	}
	return !bad;
}

/* ------------------------------------------------------------------ */
/* Named sequences                                                     */
/* ------------------------------------------------------------------ */

struct line {
	const char *text;
	enum node_type match;
	enum vtysh_node_effect effect;
	enum node_type entered;
};

/* The registered parents the sequences use: flat but for these */
static void table_named(enum node_type *parent)
{
	table_flat(parent);
	parent[BGP_IPV4_NODE] = BGP_NODE;
	parent[KEYCHAIN_KEY_NODE] = KEYCHAIN_NODE;
}

/* Append word to out, joined by "|" */
static void join(char *out, size_t len, const char *word)
{
	size_t o = strlen(out), w = strlen(word);

	if (o && o + 1 < len)
		out[o++] = '|';
	if (o + w >= len)
		w = len - o - 1;
	memcpy(out + o, word, w);
	out[o + w] = '\0';
}

/* mgmtd's stream with the exits vtysh writes, joined by "|" */
static bool stream(const struct line *lines, unsigned int n, char *out, size_t len)
{
	enum node_type parent[NODE_TYPE_MAX];
	enum node_type at = CONFIG_NODE;
	unsigned int exits;

	table_named(parent);
	out[0] = '\0';
	for (unsigned int i = 0; i < n; i++) {
		enum node_type after;

		if (!vtysh_deliver_context(parent, at, lines[i].match, lines[i].effect,
					   lines[i].entered, &exits, &after))
			return false;
		while (exits--)
			join(out, len, "exit");
		join(out, len, lines[i].text);
		at = after;
	}
	if (!vtysh_deliver_context_end(parent, at, &exits))
		return false;
	while (exits--)
		join(out, len, "exit");
	return true;
}

/*
 * vrf red, then router ospf (ospfd's alone: vtysh leaves the vrf for it),
 * its exit (ospfd's alone), then vni 100 at the top. mgmtd has to leave
 * vrf red before vni 100, or the vni goes to red.
 */
static bool seq_vrf_then_vni(void)
{
	static const struct line lines[] = {
		{ "vrf red", CONFIG_NODE, VTYSH_NODE_ENTERS, VRF_NODE },
		{ "vni 100", CONFIG_NODE, VTYSH_NODE_STAYS, CONFIG_NODE },
	};
	char out[256];

	return stream(lines, 2, out, sizeof(out)) && !strcmp(out, "vrf red|exit|vni 100");
}

static bool seq_nested(void)
{
	static const struct line lines[] = {
		{ "router bgp 1", CONFIG_NODE, VTYSH_NODE_ENTERS, BGP_NODE },
		{ "address-family ipv4 unicast", BGP_NODE, VTYSH_NODE_ENTERS, BGP_IPV4_NODE },
		{ "network 10.0.0.0/8", BGP_IPV4_NODE, VTYSH_NODE_STAYS, CONFIG_NODE },
		{ "neighbor 10.0.0.1 remote-as 2", BGP_NODE, VTYSH_NODE_STAYS, CONFIG_NODE },
		{ "interface eth0", CONFIG_NODE, VTYSH_NODE_ENTERS, INTERFACE_NODE },
	};
	char out[512];

	return stream(lines, 5, out, sizeof(out)) &&
	       !strcmp(out,
		       "router bgp 1|address-family ipv4 unicast|network 10.0.0.0/8|exit|neighbor 10.0.0.1 remote-as 2|exit|interface eth0|exit");
}

static bool seq_explicit_exit(void)
{
	static const struct line lines[] = {
		{ "interface eth0", CONFIG_NODE, VTYSH_NODE_ENTERS, INTERFACE_NODE },
		{ "exit", INTERFACE_NODE, VTYSH_NODE_LEAVES, CONFIG_NODE },
		{ "vrf red", CONFIG_NODE, VTYSH_NODE_ENTERS, VRF_NODE },
	};
	char out[256];

	return stream(lines, 3, out, sizeof(out)) &&
	       !strcmp(out, "interface eth0|exit|vrf red|exit");
}

static bool seq_off_path(void)
{
	static const struct line lines[] = {
		{ "interface eth0", CONFIG_NODE, VTYSH_NODE_ENTERS, INTERFACE_NODE },
		{ "vni 100", VRF_NODE, VTYSH_NODE_STAYS, CONFIG_NODE },
	};
	char out[256];

	return !stream(lines, 2, out, sizeof(out));
}

/* key chain B is installed in the key node too and enters the chain node */
static bool seq_key_chain_in_key(void)
{
	static const struct line lines[] = {
		{ "key chain A", CONFIG_NODE, VTYSH_NODE_ENTERS, KEYCHAIN_NODE },
		{ "key 1", KEYCHAIN_NODE, VTYSH_NODE_ENTERS, KEYCHAIN_KEY_NODE },
		{ "key chain B", KEYCHAIN_KEY_NODE, VTYSH_NODE_ENTERS, KEYCHAIN_NODE },
		{ "ip route 10.0.0.0/8 null0", CONFIG_NODE, VTYSH_NODE_STAYS, CONFIG_NODE },
	};
	char out[256];

	return stream(lines, 4, out, sizeof(out)) &&
	       !strcmp(out, "key chain A|key 1|key chain B|exit|ip route 10.0.0.0/8 null0");
}

static bool seq_key_chain_twice(void)
{
	static const struct line lines[] = {
		{ "key chain A", CONFIG_NODE, VTYSH_NODE_ENTERS, KEYCHAIN_NODE },
		{ "key chain B", KEYCHAIN_NODE, VTYSH_NODE_ENTERS, KEYCHAIN_NODE },
	};
	char out[256];

	return stream(lines, 2, out, sizeof(out)) && !strcmp(out, "key chain A|key chain B|exit");
}

static const struct {
	const char *name;
	bool (*run)(void);
} seqs[] = {
	{ "a vni after a vrf and another daemon's node", seq_vrf_then_vni },
	{ "nested nodes and a line of the parent", seq_nested },
	{ "an exit in the stream", seq_explicit_exit },
	{ "a match node the recipient never entered", seq_off_path },
	{ "a key chain entered from a key", seq_key_chain_in_key },
	{ "a key chain entered from a key chain", seq_key_chain_twice },
};


int main(void)
{
	bool bad = false;

	setvbuf(stdout, NULL, _IOLBF, 0);
	bad |= !walk_sends();
	bad |= !walk_lines();
	bad |= !walk_stop();
	for (unsigned int i = 0; i < array_size(loads); i++) {
		bool ok = loads[i].run();

		printf("load %s: %s\n", loads[i].name, ok ? "OK" : "failed");
		bad |= !ok;
	}
	bad |= !walk_context();
	for (unsigned int i = 0; i < array_size(seqs); i++) {
		bool ok = seqs[i].run();

		printf("sequence %s: %s\n", seqs[i].name, ok ? "OK" : "failed");
		bad |= !ok;
	}
	return bad ? 1 : 0;
}
