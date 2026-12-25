// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The owner of mgmtd's datastores (mgmtd/mgmt_owner.c), walked breadth
 * first through every state it reaches from mgmtd's start, over every event
 * with every parameter, two datastores of two engines each: three sessions
 * without file loads and backends, then two sessions with both and up to
 * two backends reading running (struct part).
 *
 * After every step, apart from the owner's code:
 * - its answer is compared with the table of admission, written here
 *   (predict()),
 * - a model of the data applies its effects: per engine the changes staged
 *   and not in running, those of the op's own edit, and those admitted
 *   after the op's admission (struct wstate),
 * - the invariants are checked (enum check), among them the owner's mark
 *   of the engines whose candidate may differ from running against the
 *   model's staged changes.
 * A failure is printed with the shortest sequence of events that reaches
 * it. Then fixed sequences replay named cases, each with the answers and
 * effects it expects.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <inttypes.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "mgmtd/mgmt_owner.h"

#define NSLOT 3
#define TXN   5001

static const uint64_t ids[NSLOT + 1] = { 1001, 1002, 1003, 1004 };
/* a session that never acted: the one that must get every cell at the end */
#define FRESH ids[NSLOT]

static const struct mgmt_owner_domain domain = { ids, NSLOT + 1, TXN };

#define ENG_L	MGMT_OWNER_ENGINE_BIT(MGMT_OWNER_LEGACY)
#define ENG_M	MGMT_OWNER_ENGINE_BIT(MGMT_OWNER_MD)
#define ENG_ALL MGMT_OWNER_ENGINES_ALL
#define CAND	MGMT_OWNER_CANDIDATE
#define RUN	MGMT_OWNER_RUNNING
#define LEG	MGMT_OWNER_LEGACY
#define MD	MGMT_OWNER_MD
#define CBIT(c) (1u << (c))

/* ------------------------------------------------------------------ */
/* The origins: the cells, engines and put-back of each                */
/* ------------------------------------------------------------------ */

enum op_kind {
	K_NONE,
	K_EDIT,
	K_APPLY,
	K_VALIDATE,
	K_ABORT,
};

/* what a failure before the apply puts back */
enum fail_policy {
	FP_KEEP,
	FP_BACKUP,
	FP_RUNNING,
	FP_RUNNING_IF_UNLOCK,
};

static const struct spec {
	const char *name;
	bool by_edit;
	enum op_kind kind;
	unsigned int engines; /* 0: the event's */
	bool takes;	      /* the free cells it needs are taken for it */
	bool must_hold;	      /* the session holds the cells it needs */
	enum fail_policy fail;
	bool load_part;
} specs[MGMT_OWNER_ORIGIN_COUNT] = {
	[MGMT_OWNER_ORIGIN_NONE] = { "none", false, K_NONE, 0, false, false, FP_KEEP, false },
	[MGMT_OWNER_NATIVE_EDIT] = { "native-edit", true, K_EDIT, 0, true, false, FP_KEEP, false },
	[MGMT_OWNER_NATIVE_EDIT_COMMIT] = { "native-edit-commit", true, K_APPLY, 0, true, false,
					    FP_BACKUP, false },
	[MGMT_OWNER_VTY_ONE] = { "vty-one", true, K_APPLY, ENG_L, true, false, FP_RUNNING, false },
	[MGMT_OWNER_VTY_BATCH_EDIT] = { "vty-batch", true, K_EDIT, ENG_L, false, true, FP_KEEP,
					false },
	[MGMT_OWNER_MDCLI_EDIT] = { "mdcli-edit", true, K_EDIT, ENG_M, false, false, FP_KEEP,
				    false },
	[MGMT_OWNER_MDCLI_REPLACE] = { "mdcli-replace", true, K_EDIT, ENG_M, false, false, FP_KEEP,
				       false },
	[MGMT_OWNER_LOAD_SECTION] = { "load-section", true, K_APPLY, ENG_M, false, false,
				      FP_RUNNING, true },
	[MGMT_OWNER_NATIVE_APPLY] = { "native-apply", false, K_APPLY, 0, false, true,
				      FP_RUNNING_IF_UNLOCK, false },
	[MGMT_OWNER_NATIVE_VALIDATE] = { "native-validate", false, K_VALIDATE, 0, false, true,
					 FP_KEEP, false },
	[MGMT_OWNER_NATIVE_ABORT] = { "native-abort", false, K_ABORT, 0, false, true, FP_KEEP,
				      false },
	[MGMT_OWNER_MDCLI_COMMIT] = { "mdcli-commit", false, K_APPLY, ENG_M, true, false, FP_KEEP,
				      false },
	[MGMT_OWNER_MDCLI_VALIDATE] = { "mdcli-validate", false, K_VALIDATE, ENG_M, true, false,
					FP_KEEP, false },
	[MGMT_OWNER_LOAD_TEXT] = { "load-text", false, K_APPLY, ENG_L, false, false, FP_RUNNING,
				   true },
};

/* ------------------------------------------------------------------ */
/* Names, for the sequences printed                                    */
/* ------------------------------------------------------------------ */

static const char *const event_names[MGMT_OWNER_EVENT_COUNT] = {
	[MGMT_OWNER_LOCK] = "LOCK",
	[MGMT_OWNER_UNLOCK] = "UNLOCK",
	[MGMT_OWNER_EDIT] = "EDIT",
	[MGMT_OWNER_EDIT_DONE] = "EDIT_DONE",
	[MGMT_OWNER_COMMIT] = "COMMIT",
	[MGMT_OWNER_PREPARED] = "PREPARED",
	[MGMT_OWNER_END] = "END",
	[MGMT_OWNER_LOAD_BEGIN] = "LOAD_BEGIN",
	[MGMT_OWNER_TEXT_EMPTY] = "TEXT_EMPTY",
	[MGMT_OWNER_LOAD_EXIT] = "LOAD_EXIT",
	[MGMT_OWNER_SESSION_END] = "SESSION_END",
	[MGMT_OWNER_INIT_BEGIN] = "INIT_BEGIN",
	[MGMT_OWNER_INIT_END] = "INIT_END",
	[MGMT_OWNER_READ_DONE] = "READ_DONE",
	[MGMT_OWNER_TERMINATE] = "TERMINATE",
	[MGMT_OWNER_CLEAN] = "CLEAN",
};

/* no "OK" and no "failed" here: the pytest file reads those words */
static const char *const result_names[] = { "none", "ok", "no-change", "fail" };
static const char *const verdict_names[] = { "admit", "busy", "refused" };
static const char *const holder_names[] = { "-", "session", "op", "init", "load", "read" };
static const char *const reason_names[] = {
	"-",	       "terminating", "protocol",    "not-held",  "not-holder",
	"own-op",      "in-load",     "no-load",     "load-fail", "load-phase",
	"load-exists", "dirty",	      "out-of-mask", "no-txn",
};
static const char *const engines_names[] = { "none", "legacy", "md", "all" };
static const char *const ds_names[] = { "candidate", "running" };

/* an event of the walk: the session is a slot, the caller's dirty mask is the model's */
struct wev {
	struct mgmt_owner_event ev;
	int slot;
};

/* printf into buf at its end */
static void addf(char *buf, size_t len, const char *fmt, ...) __attribute__((format(printf, 3, 4)));

static void addf(char *buf, size_t len, const char *fmt, ...)
{
	size_t n = strlen(buf);
	va_list ap;

	if (n >= len)
		return;
	va_start(ap, fmt);
	vsnprintf(buf + n, len - n, fmt, ap);
	va_end(ap);
}

static void event_text(const struct wev *w, char *buf, size_t len)
{
	const struct mgmt_owner_event *ev = &w->ev;

	buf[0] = '\0';
	addf(buf, len, "%s(", event_names[ev->type]);

	if (w->slot >= 0)
		addf(buf, len, "s%d", w->slot + 1);
	switch (ev->type) {
	case MGMT_OWNER_LOCK:
	case MGMT_OWNER_UNLOCK:
		addf(buf, len, ", %s %s)", ds_names[ev->ds],
		     engines_names[MGMT_OWNER_ENGINE_BIT(ev->engine)]);
		break;
	case MGMT_OWNER_EDIT:
		addf(buf, len, ", %s %s%s)", specs[ev->origin].name, engines_names[ev->engines],
		     ev->destructive ? " destructive" : "");
		break;
	case MGMT_OWNER_EDIT_DONE:
		addf(buf, len, ", changed %s, %s%s)", engines_names[ev->changed],
		     ev->ok ? "done" : "not done", ev->txn ? ", txn" : ", no txn");
		break;
	case MGMT_OWNER_COMMIT:
		/* the event names the engine of a native commit, the origin the others' */
		addf(buf, len, ", %s %s%s%s)", specs[ev->origin].name,
		     engines_names[specs[ev->origin].engines ?: MGMT_OWNER_ENGINE_BIT(ev->engine)],
		     ev->unlock ? " unlock" : "", ev->txn ? ", txn" : ", no txn");
		break;
	case MGMT_OWNER_END:
		addf(buf, len, "%s)", result_names[ev->result]);
		break;
	case MGMT_OWNER_LOAD_EXIT:
		addf(buf, len, "%s%s)", ev->complete ? ", complete" : "",
		     ev->text_pending ? ", text pending" : "");
		break;
	case MGMT_OWNER_CLEAN:
		addf(buf, len, "%s)", engines_names[ev->engines & ENG_ALL]);
		break;
	case MGMT_OWNER_PREPARED:
	case MGMT_OWNER_LOAD_BEGIN:
	case MGMT_OWNER_TEXT_EMPTY:
	case MGMT_OWNER_SESSION_END:
	case MGMT_OWNER_INIT_BEGIN:
	case MGMT_OWNER_INIT_END:
	case MGMT_OWNER_READ_DONE:
	case MGMT_OWNER_TERMINATE:
	case MGMT_OWNER_EVENT_COUNT:
		addf(buf, len, ")");
		break;
	}
}

/* ------------------------------------------------------------------ */
/* The walk's state: the owner, the sessions there, the data           */
/* ------------------------------------------------------------------ */

struct wstate {
	struct mgmt_owner o;
	unsigned int live;  /* the slots whose session is there */
	unsigned int dirty; /* engines: changes staged in the candidate, not in running */
	unsigned int own;   /* engines: the running op's own edit */
	unsigned int after; /* engines: changes admitted after the op's admission */
	bool destructive;   /* the open edit replaces what it changes */
};

static int slot_of(uint64_t id)
{
	for (int i = 0; i < NSLOT; i++)
		if (ids[i] == id)
			return i;
	return -1;
}

static bool live_id(const struct wstate *ws, uint64_t id)
{
	int slot = slot_of(id);

	return slot >= 0 && (ws->live & (1u << slot));
}

/* what differs from running in the candidate: the caller's D */
static unsigned int staged(const struct wstate *ws)
{
	return ws->dirty | ws->own | ws->after;
}

/* ------------------------------------------------------------------ */
/* The checks                                                          */
/* ------------------------------------------------------------------ */

enum check {
	CHK_ADMISSION, /* the answer is the table's */
	CHK_HOLDERS,   /* a cell names one holder, a holder is there */
	CHK_LATER,     /* no effect erases a later change, others' only by name */
	CHK_END,       /* one end per op, its effects its row's */
	CHK_INIT,      /* no op while backends read running */
	CHK_RELEASE,   /* an end releases exactly its own */
	CHK_BUSY,      /* busy names a holder there, a refusal a reason */
	CHK_REFUSAL,   /* a refusal changes nothing but its put-back */
	CHK_BACKUP,    /* an edit's end puts back from its backup what it changed */
	CHK_LOAD,      /* nothing of another session during a load */
	CHK_PROGRESS,  /* every state cleans up, nobody waits on itself */
	CHK_DIFFER,    /* the mark covers what is staged, what makes running clears it */
	CHK_COUNT,
};

static const char *const check_names[CHK_COUNT] = {
	[CHK_ADMISSION] = "admission as the table says",
	[CHK_HOLDERS] = "one holder per cell",
	[CHK_LATER] = "no later change erased",
	[CHK_END] = "one end per op with its row's effects",
	[CHK_INIT] = "no op while backends read running",
	[CHK_RELEASE] = "an end releases exactly its own",
	[CHK_BUSY] = "busy names a present holder",
	[CHK_REFUSAL] = "a refusal changes nothing",
	[CHK_BACKUP] = "a failed edit puts back what it changed",
	[CHK_LOAD] = "nothing of another session during a load",
	[CHK_PROGRESS] = "progress after cleanup",
	[CHK_DIFFER] = "the mark of a candidate that may differ",
};

struct report {
	bool hit[CHK_COUNT];
	char msg[CHK_COUNT][256];
};

static void fail(struct report *rep, enum check chk, const char *fmt, ...)
	__attribute__((format(printf, 3, 4)));

static void fail(struct report *rep, enum check chk, const char *fmt, ...)
{
	va_list ap;

	if (rep->hit[chk])
		return;
	rep->hit[chk] = true;
	va_start(ap, fmt);
	vsnprintf(rep->msg[chk], sizeof(rep->msg[chk]), fmt, ap);
	va_end(ap);
}

/* ------------------------------------------------------------------ */
/* The table of admission, apart from the owner                       */
/* ------------------------------------------------------------------ */

struct expect {
	enum mgmt_owner_verdict verdict;
	enum mgmt_owner_holder holder;
	uint64_t id;
	enum mgmt_owner_reason reason;
};

static struct expect admitted(void)
{
	return (struct expect){ MGMT_OWNER_ADMIT, MGMT_OWNER_HOLDER_NONE, 0,
				MGMT_OWNER_REASON_NONE };
}

static struct expect busy_on(enum mgmt_owner_holder holder, uint64_t id)
{
	return (struct expect){ MGMT_OWNER_BUSY, holder, id, MGMT_OWNER_REASON_NONE };
}

static struct expect refused(enum mgmt_owner_reason reason)
{
	return (struct expect){ MGMT_OWNER_REFUSED, MGMT_OWNER_HOLDER_NONE, 0, reason };
}

static struct expect refused_naming(enum mgmt_owner_reason reason, enum mgmt_owner_holder holder,
				    uint64_t id)
{
	return (struct expect){ MGMT_OWNER_REFUSED, holder, id, reason };
}

static bool is_running_cell(unsigned int c)
{
	return c >= MGMT_OWNER_CELL(RUN, 0);
}

/* a load that is not FAILED reserves every cell */
static bool reserving(const struct mgmt_owner *o)
{
	return o->load.phase != MGMT_OWNER_LOAD_NONE && o->load.phase != MGMT_OWNER_LOAD_FAILED;
}

static bool loader(const struct mgmt_owner *o, uint64_t s)
{
	return o->load.phase != MGMT_OWNER_LOAD_NONE && o->load.session == s;
}

/*
 * Who stands between session s and cell c, in the table's order: a session
 * holding it, the readers of running, another session's load.
 */
static bool blocked(const struct mgmt_owner *o, uint64_t s, unsigned int c, struct expect *x)
{
	if (o->cell[c] != 0 && o->cell[c] != s)
		*x = busy_on(MGMT_OWNER_HOLDER_SESSION, o->cell[c]);
	else if (is_running_cell(c) && o->init_readers > 0)
		*x = busy_on(MGMT_OWNER_HOLDER_INIT, 0);
	else if (reserving(o) && o->load.session != s)
		*x = busy_on(MGMT_OWNER_HOLDER_LOAD, o->load.session);
	else
		return false;
	return true;
}

/* the op as an obstacle: refused for its own session, busy for others */
static struct expect op_obstacle(const struct mgmt_owner *o, uint64_t s)
{
	if (o->op.session == s && !o->op.gone)
		return refused_naming(MGMT_OWNER_OWN_OP, MGMT_OWNER_HOLDER_OP, o->op.txn);
	return busy_on(MGMT_OWNER_HOLDER_OP, o->op.txn);
}

static unsigned int needed_cells(bool candidate, bool running, unsigned int engines)
{
	unsigned int cells = 0;

	if (engines & ENG_L) {
		if (candidate)
			cells |= CBIT(MGMT_OWNER_CELL(CAND, LEG));
		if (running)
			cells |= CBIT(MGMT_OWNER_CELL(RUN, LEG));
	}
	if (engines & ENG_M) {
		if (candidate)
			cells |= CBIT(MGMT_OWNER_CELL(CAND, MD));
		if (running)
			cells |= CBIT(MGMT_OWNER_CELL(RUN, MD));
	}
	return cells;
}

static struct expect predict_edit(const struct mgmt_owner *o, const struct mgmt_owner_event *ev)
{
	const struct spec *sp;
	bool commits;
	struct expect x;
	unsigned int cells;

	if (ev->origin <= MGMT_OWNER_ORIGIN_NONE || ev->origin >= MGMT_OWNER_ORIGIN_COUNT ||
	    !specs[ev->origin].by_edit || ev->engines == 0 || ev->engines > ENG_ALL ||
	    (specs[ev->origin].engines != 0 && ev->engines != specs[ev->origin].engines))
		return refused(MGMT_OWNER_PROTOCOL);
	sp = &specs[ev->origin];
	commits = sp->kind == K_APPLY;
	if (o->terminating)
		return refused(MGMT_OWNER_TERMINATING);
	if (o->reading)
		return busy_on(MGMT_OWNER_HOLDER_READ, 0);

	/* the section: a part of the session's load, on a clean candidate */
	if (sp->load_part) {
		if (!loader(o, ev->session))
			return refused(MGMT_OWNER_NO_LOAD);
		if (o->load.phase == MGMT_OWNER_LOAD_FAILED)
			return refused(MGMT_OWNER_FAILED_LOAD);
		if (o->load.phase != MGMT_OWNER_LOAD_SECTION_READY)
			return refused(MGMT_OWNER_LOAD_PHASE);
		if (ev->dirty & ENG_M)
			return refused(MGMT_OWNER_DIRTY);
		if (o->init_readers)
			return busy_on(MGMT_OWNER_HOLDER_INIT, 0);
		if (o->op.txn)
			return op_obstacle(o, ev->session);
		return admitted();
	}
	/* a loader edits only the lines of its text */
	if (loader(o, ev->session)) {
		if (ev->origin != MGMT_OWNER_VTY_BATCH_EDIT)
			return refused(MGMT_OWNER_IN_LOAD);
		if (o->load.phase == MGMT_OWNER_LOAD_FAILED)
			return refused(MGMT_OWNER_FAILED_LOAD);
		if (o->load.phase != MGMT_OWNER_LOAD_OPEN)
			return refused(MGMT_OWNER_LOAD_PHASE);
		if (o->op.txn)
			return op_obstacle(o, ev->session);
		return admitted();
	}
	if (ev->destructive && (ev->dirty & ENG_M))
		return refused(MGMT_OWNER_DIRTY);
	if (commits && o->init_readers)
		return busy_on(MGMT_OWNER_HOLDER_INIT, 0);
	if (commits && o->op.txn)
		return op_obstacle(o, ev->session);

	cells = needed_cells(true, commits, ev->engines);
	for (unsigned int c = 0; c < MGMT_OWNER_CELLS; c++) {
		if (!(cells & CBIT(c)) || o->cell[c] == ev->session)
			continue;
		if (blocked(o, ev->session, c, &x))
			return x;
		if (sp->must_hold)
			return refused(MGMT_OWNER_NOT_HELD);
	}
	if (!commits && o->op.txn && (o->op.engines & ev->engines))
		return op_obstacle(o, ev->session);
	return admitted();
}

static struct expect predict_commit(const struct mgmt_owner *o, const struct mgmt_owner_event *ev)
{
	const struct spec *sp;
	unsigned int engines, cells;
	struct expect x;

	if (ev->origin <= MGMT_OWNER_ORIGIN_NONE || ev->origin >= MGMT_OWNER_ORIGIN_COUNT ||
	    specs[ev->origin].by_edit || ev->engine >= MGMT_OWNER_ENGINE_COUNT)
		return refused(MGMT_OWNER_PROTOCOL);
	sp = &specs[ev->origin];
	engines = sp->engines ? sp->engines : MGMT_OWNER_ENGINE_BIT(ev->engine);
	if (o->terminating)
		return refused(MGMT_OWNER_TERMINATING);
	if (o->reading)
		return busy_on(MGMT_OWNER_HOLDER_READ, 0);
	if (sp->load_part) {
		if (!loader(o, ev->session))
			return refused(MGMT_OWNER_NO_LOAD);
		if (o->load.phase == MGMT_OWNER_LOAD_FAILED)
			return refused(MGMT_OWNER_FAILED_LOAD);
		if (o->load.phase != MGMT_OWNER_LOAD_OPEN)
			return refused(MGMT_OWNER_LOAD_PHASE);
	} else if (loader(o, ev->session)) {
		return refused(MGMT_OWNER_IN_LOAD);
	}
	if (o->init_readers)
		return busy_on(MGMT_OWNER_HOLDER_INIT, 0);
	if (o->op.txn)
		return op_obstacle(o, ev->session);
	if (sp->must_hold)
		cells = needed_cells(true, sp->kind != K_VALIDATE, engines);
	else if (sp->takes)
		cells = needed_cells(true, true, engines);
	else
		cells = 0;
	for (unsigned int c = 0; c < MGMT_OWNER_CELLS; c++) {
		if (!(cells & CBIT(c)) || o->cell[c] == ev->session)
			continue;
		if (sp->must_hold)
			return refused(MGMT_OWNER_NOT_HELD);
		if (blocked(o, ev->session, c, &x))
			return x;
	}
	if (!ev->txn)
		return refused(MGMT_OWNER_NO_TXN);
	return admitted();
}

static struct expect predict(const struct mgmt_owner *o, const struct mgmt_owner_event *ev)
{
	unsigned int c;
	struct expect x;
	bool with_session = ev->type != MGMT_OWNER_PREPARED && ev->type != MGMT_OWNER_END &&
			    ev->type != MGMT_OWNER_INIT_BEGIN && ev->type != MGMT_OWNER_INIT_END &&
			    ev->type != MGMT_OWNER_READ_DONE && ev->type != MGMT_OWNER_TERMINATE &&
			    ev->type != MGMT_OWNER_CLEAN;

	if (o->edit.session && ev->type != MGMT_OWNER_EDIT_DONE)
		return refused(MGMT_OWNER_PROTOCOL);
	if (with_session && !ev->session)
		return refused(MGMT_OWNER_PROTOCOL);

	switch (ev->type) {
	case MGMT_OWNER_LOCK:
		c = MGMT_OWNER_CELL(ev->ds, ev->engine);
		if (o->terminating)
			return refused(MGMT_OWNER_TERMINATING);
		if (o->reading)
			return busy_on(MGMT_OWNER_HOLDER_READ, 0);
		if (o->cell[c] == ev->session)
			return admitted();
		if (blocked(o, ev->session, c, &x))
			return x;
		if (o->op.txn)
			return op_obstacle(o, ev->session);
		return admitted();
	case MGMT_OWNER_UNLOCK:
		c = MGMT_OWNER_CELL(ev->ds, ev->engine);
		if (o->cell[c] == ev->session)
			return admitted();
		if (o->cell[c])
			return refused_naming(MGMT_OWNER_NOT_HOLDER, MGMT_OWNER_HOLDER_SESSION,
					      o->cell[c]);
		if (is_running_cell(c) && o->init_readers)
			return refused_naming(MGMT_OWNER_NOT_HOLDER, MGMT_OWNER_HOLDER_INIT, 0);
		if (reserving(o) && o->load.session != ev->session)
			return refused_naming(MGMT_OWNER_NOT_HOLDER, MGMT_OWNER_HOLDER_LOAD,
					      o->load.session);
		return admitted();
	case MGMT_OWNER_EDIT:
		return predict_edit(o, ev);
	case MGMT_OWNER_EDIT_DONE:
		if (!o->edit.session || o->edit.session != ev->session)
			return refused(MGMT_OWNER_PROTOCOL);
		if (!ev->ok)
			return admitted();
		if (ev->changed & ~o->edit.engines)
			return refused(MGMT_OWNER_OUT_OF_MASK);
		if (specs[o->edit.origin].kind == K_APPLY && !ev->txn)
			return refused(MGMT_OWNER_NO_TXN);
		return admitted();
	case MGMT_OWNER_COMMIT:
		return predict_commit(o, ev);
	case MGMT_OWNER_PREPARED:
		if (o->op.txn && specs[o->op.origin].kind == K_APPLY && !o->op.applying)
			return admitted();
		return refused(MGMT_OWNER_PROTOCOL);
	case MGMT_OWNER_END:
		if (!o->op.txn || ev->result < MGMT_OWNER_OK || ev->result > MGMT_OWNER_FAILED)
			return refused(MGMT_OWNER_PROTOCOL);
		/* an apply ends well only after its apply started */
		if (specs[o->op.origin].kind == K_APPLY && !o->op.applying &&
		    ev->result == MGMT_OWNER_OK)
			return refused(MGMT_OWNER_PROTOCOL);
		return admitted();
	case MGMT_OWNER_LOAD_BEGIN:
		if (o->terminating)
			return refused(MGMT_OWNER_TERMINATING);
		if (o->reading)
			return busy_on(MGMT_OWNER_HOLDER_READ, 0);
		if (loader(o, ev->session))
			return refused(MGMT_OWNER_LOAD_EXISTS);
		if (o->op.txn && o->op.session == ev->session && !o->op.gone)
			return op_obstacle(o, ev->session);
		for (c = 0; c < MGMT_OWNER_CELLS; c++)
			if (blocked(o, ev->session, c, &x))
				return x;
		if (o->op.txn)
			return busy_on(MGMT_OWNER_HOLDER_OP, o->op.txn);
		return admitted();
	case MGMT_OWNER_TEXT_EMPTY:
		if (o->terminating)
			return refused(MGMT_OWNER_TERMINATING);
		if (!loader(o, ev->session))
			return refused(MGMT_OWNER_NO_LOAD);
		if (o->load.phase == MGMT_OWNER_LOAD_FAILED)
			return refused(MGMT_OWNER_FAILED_LOAD);
		if (o->load.phase != MGMT_OWNER_LOAD_OPEN)
			return refused(MGMT_OWNER_LOAD_PHASE);
		return admitted();
	case MGMT_OWNER_LOAD_EXIT:
		if (!loader(o, ev->session))
			return refused(MGMT_OWNER_NO_LOAD);
		if (o->load.orphan)
			return refused(MGMT_OWNER_PROTOCOL);
		return admitted();
	case MGMT_OWNER_SESSION_END:
		return admitted();
	case MGMT_OWNER_INIT_BEGIN:
		if (o->terminating)
			return refused(MGMT_OWNER_TERMINATING);
		if (o->reading)
			return busy_on(MGMT_OWNER_HOLDER_READ, 0);
		if (o->init_readers)
			return admitted();
		for (c = MGMT_OWNER_CELL(RUN, 0); c < MGMT_OWNER_CELLS; c++)
			if (o->cell[c])
				return busy_on(MGMT_OWNER_HOLDER_SESSION, o->cell[c]);
		if (reserving(o))
			return busy_on(MGMT_OWNER_HOLDER_LOAD, o->load.session);
		if (o->op.txn)
			return busy_on(MGMT_OWNER_HOLDER_OP, o->op.txn);
		return admitted();
	case MGMT_OWNER_INIT_END:
		return o->init_readers ? admitted() : refused(MGMT_OWNER_PROTOCOL);
	case MGMT_OWNER_READ_DONE:
	case MGMT_OWNER_TERMINATE:
	case MGMT_OWNER_CLEAN:
		return admitted();
	case MGMT_OWNER_EVENT_COUNT:
		break;
	}
	return refused(MGMT_OWNER_PROTOCOL);
}

/* ------------------------------------------------------------------ */
/* The completion effects of an op's end, by origin, result and phase */
/* ------------------------------------------------------------------ */

static unsigned int cells_naming(const struct mgmt_owner *o, uint64_t s)
{
	unsigned int cells = 0;

	for (unsigned int c = 0; c < MGMT_OWNER_CELLS; c++)
		if (s && o->cell[c] == s)
			cells |= CBIT(c);
	return cells;
}

static struct mgmt_owner_effects end_row(const struct mgmt_owner *pre,
					 enum mgmt_owner_result result)
{
	const struct mgmt_owner_op *op = &pre->op;
	const struct spec *sp = &specs[op->origin];
	struct mgmt_owner_effects fx;

	memset(&fx, 0, sizeof(fx));
	if (!pre->terminating) {
		if (sp->kind == K_APPLY && op->applying) {
			fx.accept = op->engines;
			fx.set_running = true;
		} else if (sp->kind == K_APPLY && result == MGMT_OWNER_FAILED) {
			if (sp->fail == FP_BACKUP)
				fx.restore_backup = op->engines;
			else if (sp->fail == FP_RUNNING ||
				 (sp->fail == FP_RUNNING_IF_UNLOCK && op->unlock))
				fx.restore_running = op->engines;
		} else if (sp->kind == K_ABORT && result == MGMT_OWNER_OK) {
			fx.discard = op->engines;
		}
	}
	fx.released = op->take & cells_naming(pre, op->session);
	fx.tell = op->gone ? MGMT_OWNER_TELL_LOG : MGMT_OWNER_TELL_REPLY;
	fx.result = result;
	fx.tell_session = op->session;
	fx.tell_txn = op->txn;
	if (sp->load_part && loader(pre, op->session)) {
		if (result == MGMT_OWNER_FAILED)
			fx.load_failed = true;
		if (pre->load.orphan) {
			fx.load_ended = true;
			fx.load_session = op->session;
		}
	}
	return fx;
}

/* ------------------------------------------------------------------ */
/* The model of the data                                               */
/* ------------------------------------------------------------------ */

/* the erasures of staged changes an origin is allowed, counted */
enum erasure {
	ER_PUT_BACK,	 /* running back over the candidate after a failure of its origin */
	ER_ABORT,	 /* an abort */
	ER_LOAD_EXIT,	 /* a load that leaves with its text not committed */
	ER_DISCARD,	 /* an MD-CLI discard, leave or close */
	ER_ROOT_REPLACE, /* a native replace of the root, on the legacy part */
	ER_COUNT,
};

static const char *const erasure_names[ER_COUNT] = {
	"put back after a failure",
	"abort",
	"load left with its text staged",
	"MD-CLI discard, leave or close",
	"native replace of the root (legacy part)",
};

static unsigned long erasures[ER_COUNT];

/* the edit as the caller does it */
enum shape {
	SHAPE_ADD,     /* adds its changes */
	SHAPE_RESET,   /* puts running back over what it changes */
	SHAPE_REPLACE, /* replaces what the candidate holds */
};

static enum shape edit_shape(enum mgmt_owner_origin origin, bool destructive, bool ok)
{
	if (!ok)
		return SHAPE_ADD;
	if (origin == MGMT_OWNER_MDCLI_REPLACE && !destructive)
		return SHAPE_RESET;
	if (destructive || origin == MGMT_OWNER_LOAD_SECTION)
		return SHAPE_REPLACE;
	return SHAPE_ADD;
}

static void model_edit(const struct wstate *pre, const struct mgmt_owner_event *ev,
		       const struct mgmt_owner_answer *ans, const struct mgmt_owner_effects *fx,
		       struct wstate *post, struct report *rep)
{
	enum mgmt_owner_origin origin = pre->o.edit.origin;
	enum shape shape = edit_shape(origin, pre->destructive, ev->ok);
	unsigned int changed = ev->changed & ENG_ALL;
	unsigned int dirty = pre->dirty, own = pre->own, after = pre->after;
	unsigned int made = 0, gone = 0, gone_own = 0, rb, rr;
	bool op_before = pre->o.op.txn != 0;

	if (shape != SHAPE_ADD) {
		gone = (dirty | after) & changed;
		gone_own = own & changed;
		dirty &= ~changed;
		own &= ~changed;
		after &= ~changed;
	}
	if (shape == SHAPE_RESET) {
		/* the reset is itself a change */
		if (op_before)
			after |= changed;
	} else {
		made = changed;
	}

	/* the backup taken right before the edit */
	rb = fx->restore_backup & ENG_ALL;
	dirty = (dirty & ~rb) | (pre->dirty & rb);
	own = (own & ~rb) | (pre->own & rb);
	after = (after & ~rb) | (pre->after & rb);
	made &= ~rb;
	gone &= ~rb;
	gone_own &= ~rb;

	/* running over the candidate: the edit's commit could not start */
	rr = (fx->restore_running | fx->discard) & ENG_ALL;
	if (after & rr)
		fail(rep, CHK_LATER, "a put-back after an edit erased a change made after the op");
	if (dirty & rr) {
		if (specs[origin].fail == FP_RUNNING)
			erasures[ER_PUT_BACK]++;
		else
			fail(rep, CHK_LATER, "%s put running back over staged changes",
			     specs[origin].name);
	}
	dirty &= ~rr;
	own &= ~rr;
	after &= ~rr;
	made &= ~rr;
	if (fx->accept)
		after &= ~fx->accept;

	if (gone_own)
		fail(rep, CHK_LATER, "an edit erased the running op's own change");
	if (gone & ENG_M && shape == SHAPE_REPLACE)
		fail(rep, CHK_LATER, "%s replaced a model-driven candidate with pending changes",
		     specs[origin].name);
	if (gone & ENG_L && shape == SHAPE_REPLACE) {
		if (origin == MGMT_OWNER_NATIVE_EDIT || origin == MGMT_OWNER_NATIVE_EDIT_COMMIT)
			erasures[ER_ROOT_REPLACE]++;
		else
			fail(rep, CHK_LATER, "%s replaced pending legacy changes",
			     specs[origin].name);
	}
	if (gone && shape == SHAPE_RESET)
		erasures[ER_DISCARD]++;

	/* what stays of the edit */
	if (made && (ans->verdict != MGMT_OWNER_ADMIT || !ev->ok))
		fail(rep, CHK_REFUSAL, "a refused or failed edit left its change in the candidate");
	else if (made && post->o.op.txn && !op_before)
		own |= made;
	else if (made && op_before)
		after |= made;
	else
		dirty |= made;
	post->dirty = dirty;
	post->own = own;
	post->after = after;
}

static void model_effects(const struct wstate *pre, const struct mgmt_owner_event *ev,
			  const struct mgmt_owner_answer *ans, const struct mgmt_owner_effects *fx,
			  struct wstate *post, struct report *rep)
{
	unsigned int dirty = pre->dirty, own = pre->own, after = pre->after;
	unsigned int acc = fx->accept & ENG_ALL, rb = fx->restore_backup & ENG_ALL;
	unsigned int rr = (fx->restore_running | fx->discard) & ENG_ALL;
	unsigned int gone_dirty, gone_own = 0;
	bool end = ev->type == MGMT_OWNER_END && ans->verdict == MGMT_OWNER_ADMIT;
	const struct spec *sp = &specs[pre->o.op.origin];

	/* the target is what was staged at the admission, with the op's own edit */
	if (after & acc)
		fail(rep, CHK_LATER, "the accept erased a change admitted after the op");
	dirty &= ~acc;
	own &= ~acc;
	after &= ~acc;

	/* the op's backup: the candidate before its own edit */
	if (after & rb)
		fail(rep, CHK_LATER, "the backup erased a change admitted after the op");
	gone_own |= own & rb;
	own &= ~rb;
	after &= ~rb;

	/*
	 * Running over the candidate: at the op's end no later change may go,
	 * apart from it (a refused commit, a load's exit) nothing of the op's
	 * engines, and staged changes only by the origins that put back.
	 */
	if (end && (after & rr))
		fail(rep, CHK_LATER, "running over the candidate erased a change after the op");
	if (!end && pre->o.op.txn && (rr & pre->o.op.engines))
		fail(rep, CHK_LATER, "%s put running back over the running op's engines",
		     event_names[ev->type]);
	if (!end)
		dirty |= after & rr;
	gone_dirty = dirty & rr;
	gone_own |= own & rr;
	dirty &= ~rr;
	own &= ~rr;
	after &= ~rr;

	if (gone_dirty) {
		if (end && (fx->discard & gone_dirty) && sp->kind == K_ABORT)
			erasures[ER_ABORT]++;
		else if (end && (sp->fail == FP_RUNNING || sp->fail == FP_RUNNING_IF_UNLOCK))
			erasures[ER_PUT_BACK]++;
		else if (ev->type == MGMT_OWNER_COMMIT && ans->verdict != MGMT_OWNER_ADMIT &&
			 (specs[ev->origin].fail == FP_RUNNING ||
			  specs[ev->origin].fail == FP_RUNNING_IF_UNLOCK))
			erasures[ER_PUT_BACK]++;
		else if (ev->type == MGMT_OWNER_LOAD_EXIT)
			erasures[ER_LOAD_EXIT]++;
		else
			fail(rep, CHK_LATER, "%s erased staged changes", event_names[ev->type]);
	}
	if (gone_own && !(end && ev->result == MGMT_OWNER_FAILED))
		fail(rep, CHK_LATER, "the op's own change was erased by %s", event_names[ev->type]);

	/* after the end, what is left is staged */
	if (end) {
		dirty |= own | after;
		own = after = 0;
	}
	post->dirty = dirty;
	post->own = own;
	post->after = after;
}

static void model(const struct wstate *pre, const struct mgmt_owner_event *ev,
		  const struct mgmt_owner_answer *ans, const struct mgmt_owner_effects *fx,
		  struct wstate *post, struct report *rep)
{
	if (ev->type == MGMT_OWNER_EDIT_DONE && pre->o.edit.session &&
	    pre->o.edit.session == ev->session)
		model_edit(pre, ev, ans, fx, post, rep);
	else
		model_effects(pre, ev, ans, fx, post, rep);

	/*
	 * The caller found the trees equal: nothing is staged. During an op the
	 * model keeps what it counts as changed after it, the owner its mark.
	 */
	if (ev->type == MGMT_OWNER_CLEAN && ans->verdict == MGMT_OWNER_ADMIT && !pre->o.op.txn)
		post->dirty &= ~(ev->engines & ENG_ALL);

	if (ev->type == MGMT_OWNER_EDIT && ans->verdict == MGMT_OWNER_ADMIT)
		post->destructive = ev->destructive;
	else if (!post->o.edit.session)
		post->destructive = false;
	if (ev->type == MGMT_OWNER_SESSION_END && ans->verdict == MGMT_OWNER_ADMIT &&
	    slot_of(ev->session) >= 0)
		post->live &= ~(1u << slot_of(ev->session));
}

/* ------------------------------------------------------------------ */
/* The invariants                                                      */
/* ------------------------------------------------------------------ */

static bool load_part_op(const struct mgmt_owner *o)
{
	return o->op.txn && specs[o->op.origin].load_part;
}

/* A cell names one holder, every holder is there */
static void check_holders(const struct wstate *ws, struct report *rep)
{
	const struct mgmt_owner *o = &ws->o;

	for (unsigned int c = 0; c < MGMT_OWNER_CELLS; c++) {
		uint64_t h = o->cell[c];

		if (h && !live_id(ws, h))
			fail(rep, CHK_HOLDERS, "cell %u names %" PRIu64 ", a session not there", c,
			     h);
		if (reserving(o) && h && h != o->load.session)
			fail(rep, CHK_HOLDERS,
			     "cell %u held by %" PRIu64 " inside %" PRIu64 "'s load", c, h,
			     o->load.session);
		if (is_running_cell(c) && o->init_readers && h)
			fail(rep, CHK_HOLDERS, "running cell %u held by %" PRIu64 " during init",
			     c, h);
	}
	if (o->init_readers && reserving(o))
		fail(rep, CHK_HOLDERS, "running reserved by a load and by init at once");
	if (o->load.phase != MGMT_OWNER_LOAD_NONE && !live_id(ws, o->load.session) &&
	    !(o->load.orphan && load_part_op(o) && o->op.session == o->load.session))
		fail(rep, CHK_HOLDERS, "the load of %" PRIu64 " outlives its session",
		     o->load.session);
	if (o->load.orphan && !(load_part_op(o) && o->op.session == o->load.session))
		fail(rep, CHK_HOLDERS, "an orphan load without its part's commit");
	if (o->op.txn && o->op.gone == live_id(ws, o->op.session))
		fail(rep, CHK_HOLDERS, "the op's session is %s but the op says %s",
		     live_id(ws, o->op.session) ? "there" : "gone", o->op.gone ? "gone" : "there");
	if (o->edit.session && !live_id(ws, o->edit.session))
		fail(rep, CHK_HOLDERS, "an edit open for a session not there");
}

static bool fx_data(const struct mgmt_owner_effects *fx)
{
	return fx->accept || fx->set_running || fx->discard || fx->restore_backup ||
	       fx->restore_running;
}

static bool committing_origin(enum mgmt_owner_origin origin)
{
	return origin > MGMT_OWNER_ORIGIN_NONE && origin < MGMT_OWNER_ORIGIN_COUNT &&
	       specs[origin].kind != K_EDIT;
}

/* One end per op, its effects exactly its row's */
static void check_end(const struct wstate *pre, const struct mgmt_owner_event *ev,
		      const struct mgmt_owner_answer *ans, const struct mgmt_owner_effects *fx,
		      const struct wstate *post, struct report *rep)
{
	bool end = ev->type == MGMT_OWNER_END && ans->verdict == MGMT_OWNER_ADMIT;
	bool ended = pre->o.op.txn && !post->o.op.txn;
	bool started = !pre->o.op.txn && post->o.op.txn;

	if (pre->o.terminating && fx_data(fx))
		fail(rep, CHK_END, "a data effect after terminate");
	if (fx->set_running && pre->o.init_readers)
		fail(rep, CHK_END, "running set while backends read it");
	if ((fx->accept || fx->set_running || fx->discard || fx->tell) && !end)
		fail(rep, CHK_END, "an accept, discard or reply outside an op's end");
	if (ended != end)
		fail(rep, CHK_END, ended ? "the op went without its END" : "END left the op");
	if (started &&
	    !(ans->verdict == MGMT_OWNER_ADMIT &&
	      (ev->type == MGMT_OWNER_COMMIT ||
	       (ev->type == MGMT_OWNER_EDIT_DONE && committing_origin(pre->o.edit.origin)))))
		fail(rep, CHK_END, "an op began by %s", event_names[ev->type]);
	if (pre->o.op.txn && post->o.op.txn &&
	    (pre->o.op.origin != post->o.op.origin || pre->o.op.engines != post->o.op.engines ||
	     pre->o.op.session != post->o.op.session || pre->o.op.take != post->o.op.take))
		fail(rep, CHK_END, "the op changed while it ran");
	if (end) {
		struct mgmt_owner_effects want = end_row(&pre->o, ev->result);

		if (want.accept != fx->accept || want.set_running != fx->set_running ||
		    want.discard != fx->discard || want.restore_backup != fx->restore_backup ||
		    want.restore_running != fx->restore_running)
			fail(rep, CHK_END,
			     "%s ending %s in %s: accept, running, discard, backup, put-back %u %u %u %u %u, the row says %u %u %u %u %u",
			     specs[pre->o.op.origin].name, result_names[ev->result],
			     pre->o.op.applying ? "apply" : "prepare", fx->accept, fx->set_running,
			     fx->discard, fx->restore_backup, fx->restore_running, want.accept,
			     want.set_running, want.discard, want.restore_backup,
			     want.restore_running);
		if (want.tell != fx->tell || want.result != fx->result ||
		    want.tell_session != fx->tell_session || want.tell_txn != fx->tell_txn)
			fail(rep, CHK_END, "the end's answer goes to the wrong place");
		if (want.load_failed != fx->load_failed || want.load_ended != fx->load_ended ||
		    want.load_complete != fx->load_complete ||
		    want.load_session != fx->load_session)
			fail(rep, CHK_END, "the end of a load's part does not do its row");
	}
}

static void check_init(const struct wstate *post, struct report *rep)
{
	if (post->o.op.txn && post->o.init_readers)
		fail(rep, CHK_INIT, "an op while %u backends read running", post->o.init_readers);
}

/* Each end releases exactly its own */
static void check_release(const struct wstate *pre, const struct mgmt_owner_event *ev,
			  const struct mgmt_owner_answer *ans, const struct mgmt_owner_effects *fx,
			  const struct wstate *post, struct report *rep)
{
	const struct mgmt_owner *a = &pre->o, *b = &post->o;
	bool had_load = a->load.phase != MGMT_OWNER_LOAD_NONE;
	bool load_went = had_load && (b->load.phase == MGMT_OWNER_LOAD_NONE ||
				      b->load.session != a->load.session);

	for (unsigned int c = 0; c < MGMT_OWNER_CELLS; c++) {
		bool freed = a->cell[c] && !b->cell[c];
		bool took = !a->cell[c] && b->cell[c];

		if (a->cell[c] && b->cell[c] && a->cell[c] != b->cell[c])
			fail(rep, CHK_RELEASE, "cell %u went from %" PRIu64 " to %" PRIu64, c,
			     a->cell[c], b->cell[c]);
		if (freed != !!(fx->released & CBIT(c)) || took != !!(fx->taken & CBIT(c)))
			fail(rep, CHK_RELEASE, "cell %u changed apart from what the answer says",
			     c);
	}
	if (ev->type == MGMT_OWNER_END && ans->verdict == MGMT_OWNER_ADMIT &&
	    fx->released != (a->op.take & cells_naming(a, a->op.session)))
		fail(rep, CHK_RELEASE, "the end released %#x, its cells are %#x", fx->released,
		     a->op.take & cells_naming(a, a->op.session));
	if (ev->type == MGMT_OWNER_SESSION_END && ans->verdict == MGMT_OWNER_ADMIT &&
	    (fx->released != cells_naming(a, ev->session) || cells_naming(b, ev->session)))
		fail(rep, CHK_RELEASE, "the session's end did not free exactly its cells");
	if (ev->type == MGMT_OWNER_EDIT_DONE && a->edit.session == ev->session && ev->session) {
		bool started = !a->op.txn && b->op.txn;

		if (started && (b->op.take != a->edit.take || fx->released))
			fail(rep, CHK_RELEASE, "the commit of an edit did not keep its cells");
		if (!started && fx->released != (a->edit.take & cells_naming(a, ev->session)))
			fail(rep, CHK_RELEASE, "the end of an edit did not release its cells");
	}
	if (load_went != fx->load_ended || (fx->load_ended && fx->load_session != a->load.session))
		fail(rep, CHK_RELEASE, "a load %s without its one end to the startup gate",
		     load_went ? "went" : "stayed");
	if (fx->load_complete &&
	    (!fx->load_ended || a->load.phase == MGMT_OWNER_LOAD_FAILED || a->load.orphan ||
	     ev->type != MGMT_OWNER_LOAD_EXIT || !ev->complete))
		fail(rep, CHK_RELEASE, "a load ended complete that was not");
}

/* A busy names a holder there, a refusal a reason */
static bool holder_present(const struct mgmt_owner *o, enum mgmt_owner_holder holder, uint64_t id)
{
	switch (holder) {
	case MGMT_OWNER_HOLDER_SESSION:
		return id && cells_naming(o, id);
	case MGMT_OWNER_HOLDER_OP:
		return o->op.txn && o->op.txn == id;
	case MGMT_OWNER_HOLDER_INIT:
		return o->init_readers > 0;
	case MGMT_OWNER_HOLDER_LOAD:
		return reserving(o) && o->load.session == id;
	case MGMT_OWNER_HOLDER_READ:
		return o->reading;
	case MGMT_OWNER_HOLDER_NONE:
		break;
	}
	return false;
}

static void check_busy(const struct wstate *pre, const struct mgmt_owner_event *ev,
		       const struct mgmt_owner_answer *ans, struct report *rep)
{
	switch (ans->verdict) {
	case MGMT_OWNER_ADMIT:
		if (ans->holder || ans->reason)
			fail(rep, CHK_BUSY, "an admission names a holder or a reason");
		break;
	case MGMT_OWNER_BUSY:
		if (ans->reason || !holder_present(&pre->o, ans->holder, ans->holder_id))
			fail(rep, CHK_BUSY, "busy on %s %" PRIu64 ", not there",
			     holder_names[ans->holder], ans->holder_id);
		break;
	case MGMT_OWNER_REFUSED:
		if (!ans->reason)
			fail(rep, CHK_BUSY, "a refusal without a reason");
		else if (ans->reason == MGMT_OWNER_NOT_HOLDER || ans->reason == MGMT_OWNER_OWN_OP) {
			if (!holder_present(&pre->o, ans->holder, ans->holder_id) ||
			    (ans->reason == MGMT_OWNER_OWN_OP && pre->o.op.session != ev->session))
				fail(rep, CHK_BUSY, "%s names %s %" PRIu64 ", not there",
				     reason_names[ans->reason], holder_names[ans->holder],
				     ans->holder_id);
		} else if (ans->holder) {
			fail(rep, CHK_BUSY, "a refusal for %s names a holder",
			     reason_names[ans->reason]);
		}
		break;
	}
}

/* The engines whose candidate session s holds, its load reserves, or its edit took */
static unsigned int candidate_of(const struct mgmt_owner *o, uint64_t s)
{
	unsigned int engines = 0;

	if (o->cell[MGMT_OWNER_CELL(CAND, LEG)] == s)
		engines |= ENG_L;
	if (o->cell[MGMT_OWNER_CELL(CAND, MD)] == s)
		engines |= ENG_M;
	if (reserving(o) && o->load.session == s)
		engines |= ENG_ALL;
	return engines;
}

/* A refusal changes nothing but what it puts back, on what the session holds */
static void check_refusal(const struct wstate *pre, const struct mgmt_owner_event *ev,
			  const struct mgmt_owner_answer *ans, const struct mgmt_owner_effects *fx,
			  const struct wstate *post, struct report *rep)
{
	struct mgmt_owner want = pre->o;
	uint64_t k1, k2;
	unsigned int changed, held;

	if (ans->verdict == MGMT_OWNER_ADMIT)
		return;
	/* what a refusal may change: the open edit closes, the load fails */
	if (ev->type == MGMT_OWNER_EDIT_DONE && want.edit.session == ev->session) {
		for (unsigned int c = 0; c < MGMT_OWNER_CELLS; c++)
			if (fx->released & CBIT(c))
				want.cell[c] = 0;
		memset(&want.edit, 0, sizeof(want.edit));
	}
	if (fx->load_failed) {
		want.load.phase = MGMT_OWNER_LOAD_FAILED;
		want.load.orphan = false;
	}
	/* running over the candidate makes it running's */
	want.differ &= ~((fx->restore_running | fx->discard) & ENG_ALL);
	if (!mgmt_owner_encode(&want, &domain, &k1) ||
	    !mgmt_owner_encode(&post->o, &domain, &k2) || k1 != k2)
		fail(rep, CHK_REFUSAL, "the refused %s changed the owner's state",
		     event_names[ev->type]);
	if (fx->taken || fx->accept || fx->set_running || fx->discard || fx->tell || fx->load_ended)
		fail(rep, CHK_REFUSAL, "the refused %s has effects of an admission",
		     event_names[ev->type]);

	changed = (pre->dirty ^ post->dirty) | (pre->own ^ post->own) | (pre->after ^ post->after);
	held = candidate_of(&pre->o, ev->session);
	if (ev->type == MGMT_OWNER_EDIT_DONE && pre->o.edit.session == ev->session) {
		if (pre->o.edit.take & CBIT(MGMT_OWNER_CELL(CAND, LEG)))
			held |= ENG_L;
		if (pre->o.edit.take & CBIT(MGMT_OWNER_CELL(CAND, MD)))
			held |= ENG_M;
	}
	if (changed & ~fx->restore_running)
		fail(rep, CHK_REFUSAL, "the refused %s changed the data", event_names[ev->type]);
	if (fx->restore_running & ~held)
		fail(rep, CHK_REFUSAL, "the refused %s put back engines the session does not hold",
		     event_names[ev->type]);
}

/*
 * Only the end of an edit and the end of an op put a backup back. The end
 * of an edit puts back exactly the engines it changed when it failed or
 * changed more than it was admitted for: a caller whose failed edit undid
 * itself (it reports no engine changed) keeps no backup. An edit whose
 * commit cannot start puts back what its origin's policy says of the
 * engines it was to commit. The end of an op is checked by its row
 * (check_end()).
 */
static void check_backup(const struct wstate *pre, const struct mgmt_owner_event *ev,
			 const struct mgmt_owner_effects *fx, struct report *rep)
{
	const struct mgmt_owner_edit *edit = &pre->o.edit;
	const struct spec *sp = &specs[edit->origin];
	unsigned int want = 0;

	if (ev->type == MGMT_OWNER_END)
		return;
	if (ev->type == MGMT_OWNER_EDIT_DONE && edit->session && edit->session == ev->session) {
		if (!ev->ok || (ev->changed & ~edit->engines))
			want = ev->changed & ENG_ALL;
		else if (sp->kind == K_APPLY && !ev->txn && sp->fail == FP_BACKUP)
			want = edit->engines == ENG_ALL ? ev->changed & ENG_ALL : edit->engines;
	}
	if (fx->restore_backup != want)
		fail(rep, CHK_BACKUP, "%s puts back %s from the backup, the edit changed %s",
		     event_names[ev->type], engines_names[fx->restore_backup & ENG_ALL],
		     engines_names[want]);
}

/* From a load's begin to its end or failure nothing of another session */
static void check_load(const struct wstate *pre, const struct mgmt_owner_event *ev,
		       const struct mgmt_owner_answer *ans, const struct mgmt_owner_effects *fx,
		       struct report *rep)
{
	const struct mgmt_owner *o = &pre->o;
	bool part;

	if (ans->verdict != MGMT_OWNER_ADMIT)
		return;
	if (reserving(o) && ev->session != o->load.session &&
	    (ev->type == MGMT_OWNER_LOCK || ev->type == MGMT_OWNER_EDIT ||
	     ev->type == MGMT_OWNER_COMMIT || ev->type == MGMT_OWNER_LOAD_BEGIN ||
	     ev->type == MGMT_OWNER_INIT_BEGIN))
		fail(rep, CHK_LOAD, "%s of another session admitted during the load of %" PRIu64,
		     event_names[ev->type], o->load.session);
	if (o->load.phase != MGMT_OWNER_LOAD_FAILED || ev->session != o->load.session)
		return;
	part = ev->type == MGMT_OWNER_TEXT_EMPTY ||
	       (ev->type == MGMT_OWNER_COMMIT && ev->origin == MGMT_OWNER_LOAD_TEXT) ||
	       (ev->type == MGMT_OWNER_EDIT && (ev->origin == MGMT_OWNER_LOAD_SECTION ||
						ev->origin == MGMT_OWNER_VTY_BATCH_EDIT));
	if (part)
		fail(rep, CHK_LOAD, "a failed load admitted %s", event_names[ev->type]);
	if (ev->type == MGMT_OWNER_LOAD_EXIT && fx->load_complete)
		fail(rep, CHK_LOAD, "a failed load ended complete");
}

/* Nobody is busy on itself or on its own load */
/*
 * The owner's mark of the engines whose candidate may differ from running:
 * set on every engine the model holds a staged change of, cleared by what
 * makes the candidate running's (an accept, a discard, a put-back of
 * running, a reset of the model-driven part outside an op, a comparison
 * that found the trees equal outside an op), and set by nothing but an
 * edit that changed the engine.
 */
static void check_differ(const struct wstate *pre, const struct mgmt_owner_event *ev,
			 const struct mgmt_owner_answer *ans, const struct mgmt_owner_effects *fx,
			 const struct wstate *post, struct report *rep)
{
	unsigned int mark = post->o.differ, cleared, grown;
	bool admitted = ans->verdict == MGMT_OWNER_ADMIT;
	bool edit_end = ev->type == MGMT_OWNER_EDIT_DONE && pre->o.edit.session &&
			pre->o.edit.session == ev->session;

	if (mark & ~ENG_ALL)
		fail(rep, CHK_DIFFER, "the mark names engines that do not exist: 0x%x", mark);
	if (staged(post) & ~mark)
		fail(rep, CHK_DIFFER, "the mark is clear on %s, which holds a staged change",
		     engines_names[staged(post) & ~mark & ENG_ALL]);

	cleared = (fx->accept | fx->discard | fx->restore_running) & ENG_ALL;
	if (admitted && !pre->o.op.txn && ev->type == MGMT_OWNER_CLEAN)
		cleared |= ev->engines & ENG_ALL;
	if (admitted && edit_end && ev->ok && !pre->o.op.txn &&
	    pre->o.edit.origin == MGMT_OWNER_MDCLI_REPLACE && !pre->destructive)
		cleared |= ev->changed & ENG_ALL;
	if (mark & cleared)
		fail(rep, CHK_DIFFER, "%s made the candidate running's, the mark stays on %s",
		     event_names[ev->type], engines_names[mark & cleared]);

	grown = mark & ~pre->o.differ;
	if (grown & ~(edit_end && admitted && ev->ok ? ev->changed : 0))
		fail(rep, CHK_DIFFER, "%s set the mark on %s, which it did not change",
		     event_names[ev->type], engines_names[grown & ENG_ALL]);
}

static void check_self(const struct wstate *pre, const struct mgmt_owner_event *ev,
		       const struct mgmt_owner_answer *ans, struct report *rep)
{
	if (ans->verdict != MGMT_OWNER_BUSY || !ev->session)
		return;
	if ((ans->holder == MGMT_OWNER_HOLDER_SESSION && ans->holder_id == ev->session) ||
	    (ans->holder == MGMT_OWNER_HOLDER_LOAD && ans->holder_id == ev->session) ||
	    (ans->holder == MGMT_OWNER_HOLDER_OP && pre->o.op.session == ev->session &&
	     !pre->o.op.gone))
		fail(rep, CHK_PROGRESS, "session %" PRIu64 " is busy on itself (%s)", ev->session,
		     holder_names[ans->holder]);
}

/* ------------------------------------------------------------------ */
/* One step                                                            */
/* ------------------------------------------------------------------ */

static void walk_step(const struct wstate *pre, const struct wev *w, struct wstate *post,
		      struct mgmt_owner_answer *ans, struct mgmt_owner_effects *fx,
		      struct report *rep)
{
	struct mgmt_owner_event ev = w->ev;
	struct expect x;

	if (w->slot >= 0)
		ev.session = ids[w->slot];
	if (ev.type == MGMT_OWNER_EDIT)
		ev.dirty = staged(pre);
	*post = *pre;
	mgmt_owner_step(&post->o, &ev, ans, fx);

	x = predict(&pre->o, &ev);
	if (x.verdict != ans->verdict || x.holder != ans->holder || x.id != ans->holder_id ||
	    x.reason != ans->reason)
		fail(rep, CHK_ADMISSION,
		     "answer %s %s %" PRIu64 " %s, the table says %s %s %" PRIu64 " %s",
		     verdict_names[ans->verdict], holder_names[ans->holder], ans->holder_id,
		     reason_names[ans->reason], verdict_names[x.verdict], holder_names[x.holder],
		     x.id, reason_names[x.reason]);

	model(pre, &ev, ans, fx, post, rep);
	check_holders(post, rep);
	check_end(pre, &ev, ans, fx, post, rep);
	check_init(post, rep);
	check_release(pre, &ev, ans, fx, post, rep);
	check_busy(pre, &ev, ans, rep);
	check_refusal(pre, &ev, ans, fx, post, rep);
	check_backup(pre, &ev, fx, rep);
	check_load(pre, &ev, ans, fx, rep);
	check_self(pre, &ev, ans, rep);
	check_differ(pre, &ev, ans, fx, post, rep);
}

/* ------------------------------------------------------------------ */
/* Progress: from every state the ends lead to the empty state         */
/* ------------------------------------------------------------------ */

static bool drive_step(struct mgmt_owner *o, enum mgmt_owner_event_type type, uint64_t session,
		       char *why, size_t len)
{
	struct mgmt_owner_event ev = { .type = type, .session = session };
	struct mgmt_owner_answer ans;
	struct mgmt_owner_effects fx;

	mgmt_owner_step(o, &ev, &ans, &fx);
	if (ans.verdict == MGMT_OWNER_ADMIT)
		return true;
	why[0] = '\0';
	addf(why, len, "%s is %s (%s) on the way to the empty state", event_names[ev.type],
	     verdict_names[ans.verdict], reason_names[ans.reason]);
	return false;
}

static bool drive_end_op(struct mgmt_owner *o, enum mgmt_owner_result result, char *why, size_t len)
{
	struct mgmt_owner_event ev = { .type = MGMT_OWNER_END, .result = result };
	struct mgmt_owner_answer ans;
	struct mgmt_owner_effects fx;
	bool prepare;

	if (!o->op.txn)
		return true;
	prepare = specs[o->op.origin].kind == K_APPLY && !o->op.applying && result == MGMT_OWNER_OK;
	if (prepare && !drive_step(o, MGMT_OWNER_PREPARED, 0, why, len))
		return false;
	mgmt_owner_step(o, &ev, &ans, &fx);
	if (ans.verdict == MGMT_OWNER_ADMIT)
		return true;
	why[0] = '\0';
	addf(why, len, "END is %s (%s)", verdict_names[ans.verdict], reason_names[ans.reason]);
	return false;
}

static bool drive(const struct wstate *start, bool ops_first, enum mgmt_owner_result result,
		  char *why, size_t len)
{
	struct mgmt_owner o = start->o;
	struct mgmt_owner_answer ans;
	struct mgmt_owner_effects fx;
	struct mgmt_owner_event ev;

	if (o.edit.session && !drive_step(&o, MGMT_OWNER_EDIT_DONE, o.edit.session, why, len))
		return false;
	if (ops_first && !drive_end_op(&o, result, why, len))
		return false;
	for (int slot = 0; slot < NSLOT; slot++) {
		if (!(start->live & (1u << slot)))
			continue;
		if (!drive_step(&o, MGMT_OWNER_SESSION_END, ids[slot], why, len))
			return false;
	}
	if (!ops_first && !drive_end_op(&o, result, why, len))
		return false;
	while (o.init_readers)
		if (!drive_step(&o, MGMT_OWNER_INIT_END, 0, why, len))
			return false;
	if (!drive_step(&o, MGMT_OWNER_READ_DONE, 0, why, len))
		return false;

	if (cells_naming(&o, ids[0]) | cells_naming(&o, ids[1]) | cells_naming(&o, ids[2]) ||
	    o.load.phase != MGMT_OWNER_LOAD_NONE || o.op.txn || o.edit.session || o.init_readers ||
	    o.reading) {
		why[0] = '\0';
		addf(why, len, "after every end something is still held");
		return false;
	}
	if (o.terminating)
		return true;
	/* a fresh session gets every cell */
	for (unsigned int ds = 0; ds < MGMT_OWNER_DS_COUNT; ds++)
		for (unsigned int e = 0; e < MGMT_OWNER_ENGINE_COUNT; e++) {
			ev = (struct mgmt_owner_event){
				.type = MGMT_OWNER_LOCK, .session = FRESH, .ds = ds, .engine = e
			};
			mgmt_owner_step(&o, &ev, &ans, &fx);
			if (ans.verdict != MGMT_OWNER_ADMIT) {
				why[0] = '\0';
				addf(why, len, "a fresh session's LOCK is %s",
				     verdict_names[ans.verdict]);
				return false;
			}
		}
	return true;
}

static void check_progress(const struct wstate *ws, struct report *rep)
{
	static const enum mgmt_owner_result results[] = { MGMT_OWNER_OK, MGMT_OWNER_NO_CHANGE,
							  MGMT_OWNER_FAILED };
	char why[200];

	for (int order = 0; order < 2; order++)
		for (unsigned int r = 0; r < sizeof(results) / sizeof(results[0]); r++)
			if (!drive(ws, order == 0, results[r], why, sizeof(why))) {
				fail(rep, CHK_PROGRESS, "ending the op with %s %s the sessions: %s",
				     result_names[results[r]], order == 0 ? "before" : "after",
				     why);
				return;
			}
}

/* ------------------------------------------------------------------ */
/* The events of the walk                                              */
/* ------------------------------------------------------------------ */

static struct wev *events;
static unsigned int nevents;

/*
 * The ends of an edit. An edit and its end are one event of the caller:
 * the walk takes an admitted EDIT together with each of them, and keeps no
 * state with an edit open (a fixed sequence tries the events in between).
 */
#define NDONE 16
static struct mgmt_owner_event dones[NDONE];
#define VIA(e, d)    ((uint16_t)((e) | ((d) + 1) << 10))
#define VIA_EVENT(v) ((v) & 1023)
#define VIA_DONE(v)  (((v) >> 10) - 1)

static void add_event(struct mgmt_owner_event ev, int slot)
{
	events = realloc(events, (nevents + 1) * sizeof(*events));
	if (!events) {
		fprintf(stderr, "out of memory\n");
		exit(2);
	}
	events[nevents].ev = ev;
	events[nevents].slot = slot;
	nevents++;
}

static void make_events(void)
{
	static const struct {
		enum mgmt_owner_origin origin;
		unsigned int engines;
		bool destructive;
	} edits[] = {
		{ MGMT_OWNER_NATIVE_EDIT, ENG_L, false },
		{ MGMT_OWNER_NATIVE_EDIT, ENG_M, false },
		{ MGMT_OWNER_NATIVE_EDIT, ENG_ALL, false },
		{ MGMT_OWNER_NATIVE_EDIT, ENG_ALL, true },
		{ MGMT_OWNER_NATIVE_EDIT_COMMIT, ENG_L, false },
		{ MGMT_OWNER_NATIVE_EDIT_COMMIT, ENG_M, false },
		{ MGMT_OWNER_NATIVE_EDIT_COMMIT, ENG_ALL, false },
		{ MGMT_OWNER_NATIVE_EDIT_COMMIT, ENG_ALL, true },
		{ MGMT_OWNER_VTY_ONE, ENG_L, false },
		{ MGMT_OWNER_VTY_BATCH_EDIT, ENG_L, false },
		{ MGMT_OWNER_MDCLI_EDIT, ENG_M, false },
		{ MGMT_OWNER_MDCLI_REPLACE, ENG_M, false },
		{ MGMT_OWNER_MDCLI_REPLACE, ENG_M, true },
		{ MGMT_OWNER_LOAD_SECTION, ENG_M, false },
	};
	static const enum mgmt_owner_origin natives[] = { MGMT_OWNER_NATIVE_APPLY,
							  MGMT_OWNER_NATIVE_VALIDATE,
							  MGMT_OWNER_NATIVE_ABORT };
	static const enum mgmt_owner_origin others[] = { MGMT_OWNER_MDCLI_COMMIT,
							 MGMT_OWNER_MDCLI_VALIDATE,
							 MGMT_OWNER_LOAD_TEXT };
	struct mgmt_owner_event ev;

	for (unsigned int changed = 0, d = 0; changed <= ENG_ALL; changed++)
		for (int ok = 0; ok < 2; ok++)
			for (int txn = 0; txn < 2; txn++)
				dones[d++] =
					(struct mgmt_owner_event){ .type = MGMT_OWNER_EDIT_DONE,
								   .changed = changed,
								   .ok = ok,
								   .txn = txn ? TXN : 0 };

	for (int s = 0; s < NSLOT; s++) {
		for (unsigned int ds = 0; ds < MGMT_OWNER_DS_COUNT; ds++)
			for (unsigned int e = 0; e < MGMT_OWNER_ENGINE_COUNT; e++) {
				add_event((struct mgmt_owner_event){ .type = MGMT_OWNER_LOCK,
								     .ds = ds,
								     .engine = e },
					  s);
				add_event((struct mgmt_owner_event){ .type = MGMT_OWNER_UNLOCK,
								     .ds = ds,
								     .engine = e },
					  s);
			}
		for (unsigned int i = 0; i < sizeof(edits) / sizeof(edits[0]); i++)
			add_event((struct mgmt_owner_event){ .type = MGMT_OWNER_EDIT,
							     .origin = edits[i].origin,
							     .engines = edits[i].engines,
							     .destructive = edits[i].destructive },
				  s);
		/* alone, with no edit open */
		for (int d = 0; d < NDONE; d++)
			add_event(dones[d], s);
		/* the unlock flag only on the native apply */
		for (unsigned int v = 0; v < 4 * MGMT_OWNER_ENGINE_COUNT * 3; v++) {
			ev = (struct mgmt_owner_event){ .type = MGMT_OWNER_COMMIT,
							.origin = natives[v / 8],
							.engine = (v / 4) % 2,
							.unlock = (v / 2) % 2,
							.txn = v % 2 ? TXN : 0 };
			if (!ev.unlock || ev.origin == MGMT_OWNER_NATIVE_APPLY)
				add_event(ev, s);
		}
		for (unsigned int i = 0; i < sizeof(others) / sizeof(others[0]); i++)
			for (int txn = 0; txn < 2; txn++)
				add_event((struct mgmt_owner_event){ .type = MGMT_OWNER_COMMIT,
								     .origin = others[i],
								     .txn = txn ? TXN : 0 },
					  s);
		add_event((struct mgmt_owner_event){ .type = MGMT_OWNER_LOAD_BEGIN }, s);
		add_event((struct mgmt_owner_event){ .type = MGMT_OWNER_TEXT_EMPTY }, s);
		for (int complete = 0; complete < 2; complete++)
			for (int pending = 0; pending < 2; pending++)
				add_event((struct mgmt_owner_event){ .type = MGMT_OWNER_LOAD_EXIT,
								     .complete = complete,
								     .text_pending = pending },
					  s);
		add_event((struct mgmt_owner_event){ .type = MGMT_OWNER_SESSION_END }, s);
	}
	add_event((struct mgmt_owner_event){ .type = MGMT_OWNER_PREPARED }, -1);
	for (int r = MGMT_OWNER_OK; r <= MGMT_OWNER_FAILED; r++)
		add_event((struct mgmt_owner_event){ .type = MGMT_OWNER_END, .result = r }, -1);
	add_event((struct mgmt_owner_event){ .type = MGMT_OWNER_INIT_BEGIN }, -1);
	add_event((struct mgmt_owner_event){ .type = MGMT_OWNER_INIT_END }, -1);
	add_event((struct mgmt_owner_event){ .type = MGMT_OWNER_READ_DONE }, -1);
	add_event((struct mgmt_owner_event){ .type = MGMT_OWNER_TERMINATE }, -1);
	for (unsigned int e = ENG_L; e <= ENG_ALL; e++)
		add_event((struct mgmt_owner_event){ .type = MGMT_OWNER_CLEAN, .engines = e }, -1);
}

/*
 * A part of the walk: the sessions that act, whether a load and the first
 * configurations of backends take part.
 */
struct part {
	const char *name;
	int nslot;
	bool loads;
	bool init;
};

static const struct part *part;

/* Bounds of the walk: dead sessions say nothing, at most two backends read running */
static bool applies(const struct wstate *ws, const struct wev *w)
{
	if (w->slot >= part->nslot || (w->slot >= 0 && !(ws->live & (1u << w->slot))))
		return false;
	if (w->ev.type == MGMT_OWNER_INIT_BEGIN && (!part->init || ws->o.init_readers >= 2))
		return false;
	if (w->ev.type == MGMT_OWNER_LOAD_BEGIN && !part->loads)
		return false;
	return true;
}

/* ------------------------------------------------------------------ */
/* The breadth-first walk                                              */
/* ------------------------------------------------------------------ */

struct key {
	uint64_t owner;
	uint64_t rest;
};

static struct key *keys;
static uint32_t *parent;
static uint16_t *via;
static uint8_t *renamed;
static size_t nstates, cap;
static uint32_t *table;
static size_t tsize;

static uint64_t mix(uint64_t x)
{
	x ^= x >> 33;
	x *= 0xff51afd7ed558ccdULL;
	x ^= x >> 33;
	x *= 0xc4ceb9fe1a85ec53ULL;
	x ^= x >> 33;
	return x;
}

static bool encode(const struct wstate *ws, struct key *k)
{
	k->rest = ws->live | ws->dirty << 3 | ws->own << 5 | ws->after << 7 |
		  (uint64_t)ws->destructive << 9;
	return mgmt_owner_encode(&ws->o, &domain, &k->owner);
}

static void decode(const struct key *k, struct wstate *ws)
{
	memset(ws, 0, sizeof(*ws));
	mgmt_owner_decode(k->owner, &domain, &ws->o);
	ws->live = k->rest & 7;
	ws->dirty = (k->rest >> 3) & 3;
	ws->own = (k->rest >> 5) & 3;
	ws->after = (k->rest >> 7) & 3;
	ws->destructive = (k->rest >> 9) & 1;
}

/*
 * The sessions are alike: a state and its copy with the sessions renamed
 * behave alike. The walk keeps one state of each such set, the one with
 * the least key, and the renaming that led to it, so that a sequence it
 * prints is the one that happened.
 */
#define NPERM 6
static const unsigned char perms[NPERM][NSLOT] = {
	{ 0, 1, 2 }, { 0, 2, 1 }, { 1, 0, 2 }, { 1, 2, 0 }, { 2, 0, 1 }, { 2, 1, 0 },
};

static uint64_t rename_id(uint64_t id, const unsigned char *p)
{
	int slot = slot_of(id);

	return slot < 0 ? id : ids[p[slot]];
}

static void rename_state(const struct wstate *in, const unsigned char *p, struct wstate *out)
{
	*out = *in;
	for (unsigned int c = 0; c < MGMT_OWNER_CELLS; c++)
		out->o.cell[c] = rename_id(in->o.cell[c], p);
	out->o.load.session = rename_id(in->o.load.session, p);
	out->o.op.session = rename_id(in->o.op.session, p);
	out->o.edit.session = rename_id(in->o.edit.session, p);
	out->live = 0;
	for (int slot = 0; slot < NSLOT; slot++)
		if (in->live & (1u << slot))
			out->live |= 1u << p[slot];
}

static bool key_less(const struct key *a, const struct key *b)
{
	return a->owner < b->owner || (a->owner == b->owner && a->rest < b->rest);
}

static bool canonical(const struct wstate *ws, struct key *k, unsigned int *perm)
{
	struct wstate r;
	struct key c;
	bool fits = true, first = true;

	for (unsigned int i = 0; i < NPERM; i++) {
		/* only the sessions of the walk's part trade names */
		if (part->nslot < NSLOT && perms[i][NSLOT - 1] != NSLOT - 1)
			continue;
		rename_state(ws, perms[i], &r);
		fits &= encode(&r, &c);
		if (first || key_less(&c, k)) {
			first = false;
			*k = c;
			*perm = i;
		}
	}
	return fits;
}

static void *grow(void *p, size_t n, size_t size)
{
	p = realloc(p, n * size);
	if (!p) {
		fprintf(stderr, "out of memory\n");
		exit(2);
	}
	return p;
}

static void table_put(uint32_t index)
{
	size_t h = mix(keys[index].owner ^ mix(keys[index].rest)) & (tsize - 1);

	while (table[h])
		h = (h + 1) & (tsize - 1);
	table[h] = index + 1;
}

/* a state not seen yet is added after the last */
static void intern(const struct key *k, uint32_t from, unsigned int event, unsigned int perm)
{
	size_t h = mix(k->owner ^ mix(k->rest)) & (tsize - 1);

	while (table[h]) {
		uint32_t i = table[h] - 1;

		if (keys[i].owner == k->owner && keys[i].rest == k->rest)
			return;
		h = (h + 1) & (tsize - 1);
	}
	if (nstates == cap) {
		cap = cap ? cap * 2 : 1 << 16;
		keys = grow(keys, cap, sizeof(*keys));
		parent = grow(parent, cap, sizeof(*parent));
		via = grow(via, cap, sizeof(*via));
		renamed = grow(renamed, cap, sizeof(*renamed));
	}
	keys[nstates] = *k;
	parent[nstates] = from;
	via[nstates] = event;
	renamed[nstates] = perm;
	table[h] = nstates + 1;
	nstates++;
	if (nstates * 2 > tsize) {
		tsize *= 2;
		free(table);
		table = calloc(tsize, sizeof(*table));
		if (!table) {
			fprintf(stderr, "out of memory\n");
			exit(2);
		}
		for (uint32_t i = 0; i < nstates; i++)
			table_put(i);
	}
}

static void start_state(struct wstate *ws)
{
	memset(ws, 0, sizeof(*ws));
	mgmt_owner_init(&ws->o);
	ws->live = (1u << part->nslot) - 1;
}

struct first {
	bool hit;
	uint32_t state;
	int event; /* a VIA() of the walk, -1: the progress check of the state */
	unsigned long count;
};

/*
 * The sequence to a state, replayed from mgmtd's start with the renamings
 * undone, and what the check says at its end.
 */
static void print_path(uint32_t state, int event, enum check chk)
{
	static uint32_t chain[4096];
	unsigned char sigma[NSLOT] = { 0, 1, 2 }, inverse[NSLOT], next[NSLOT];
	struct mgmt_owner_answer ans;
	struct mgmt_owner_effects fx;
	struct wstate ws, post;
	struct report rep;
	unsigned int n = 0;
	struct wev w;
	char buf[160];

	for (uint32_t i = state; i != 0 && n < 4096; i = parent[i])
		chain[n++] = i;
	start_state(&ws);
	printf("    from mgmtd's start:\n");
	while (n--) {
		uint16_t v = via[chain[n]];

		w = events[VIA_EVENT(v)];
		if (w.slot >= 0)
			w.slot = sigma[w.slot];
		event_text(&w, buf, sizeof(buf));
		printf("      %s\n", buf);
		memset(&rep, 0, sizeof(rep));
		walk_step(&ws, &w, &post, &ans, &fx, &rep);
		ws = post;
		if (VIA_DONE(v) >= 0) {
			w.ev = dones[VIA_DONE(v)];
			event_text(&w, buf, sizeof(buf));
			printf("      %s\n", buf);
			walk_step(&ws, &w, &post, &ans, &fx, &rep);
			ws = post;
		}
		for (int s = 0; s < NSLOT; s++)
			inverse[perms[renamed[chain[n]]][s]] = s;
		for (int x = 0; x < NSLOT; x++)
			next[x] = sigma[inverse[x]];
		memcpy(sigma, next, sizeof(sigma));
	}
	memset(&rep, 0, sizeof(rep));
	if (event >= 0) {
		w = events[VIA_EVENT(event)];
		if (w.slot >= 0)
			w.slot = sigma[w.slot];
		if (VIA_DONE(event) >= 0) {
			event_text(&w, buf, sizeof(buf));
			printf("      %s\n", buf);
			walk_step(&ws, &w, &post, &ans, &fx, &rep);
			ws = post;
			memset(&rep, 0, sizeof(rep));
			w.ev = dones[VIA_DONE(event)];
		}
		event_text(&w, buf, sizeof(buf));
		printf("      %s  <- here: answer ", buf);
		walk_step(&ws, &w, &post, &ans, &fx, &rep);
		printf("%s %s %" PRIu64 " %s\n", verdict_names[ans.verdict],
		       holder_names[ans.holder], ans.holder_id, reason_names[ans.reason]);
	} else {
		check_progress(&ws, &rep);
	}
	printf("    %s\n", rep.hit[chk] ? rep.msg[chk] : "(the replay does not show it)");
}

static double seconds(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec + ts.tv_nsec / 1e9;
}

static void note_first(struct first *first, const struct report *rep, uint32_t state, int event)
{
	for (int c = 0; c < CHK_COUNT; c++) {
		if (!rep->hit[c])
			continue;
		first[c].count++;
		if (first[c].hit)
			continue;
		first[c].hit = true;
		first[c].state = state;
		first[c].event = event;
	}
}

/* a state reached from state from by via, kept unless seen */
static void admit_state(const struct wstate *ws, uint32_t from, uint16_t v)
{
	unsigned int perm;
	struct key k;

	if (!canonical(ws, &k, &perm)) {
		printf("  a state outside the walk's domain\n");
		print_path(from, v, CHK_HOLDERS);
		printf("%s, states inside the domain: failed\n", part->name);
		exit(1);
	}
	intern(&k, from, v, perm);
}

static void walk(const struct part *p)
{
	struct first firsts[CHK_COUNT];
	struct wstate ws, mid, post;
	struct mgmt_owner_answer ans;
	struct mgmt_owner_effects fx;
	struct report rep;
	unsigned long steps = 0, admitted_steps = 0;
	unsigned int depth = 0, perm;
	struct key k;
	double t0 = seconds();

	part = p;
	nstates = cap = 0;
	keys = NULL;
	parent = NULL;
	via = NULL;
	renamed = NULL;
	memset(erasures, 0, sizeof(erasures));
	memset(firsts, 0, sizeof(firsts));
	tsize = 1 << 20;
	table = calloc(tsize, sizeof(*table));
	if (!table) {
		fprintf(stderr, "out of memory\n");
		exit(2);
	}

	start_state(&ws);
	canonical(&ws, &k, &perm);
	intern(&k, 0, 0, perm);

	for (uint32_t i = 0; i < nstates; i++) {
		if (i && !(i & 0x3ffff))
			fprintf(stderr, "%s: %u states done, %zu seen, %.0f s\n", p->name, i,
				nstates, seconds() - t0);
		decode(&keys[i], &ws);

		memset(&rep, 0, sizeof(rep));
		check_progress(&ws, &rep);
		note_first(firsts, &rep, i, -1);

		for (unsigned int e = 0; e < nevents; e++) {
			if (!applies(&ws, &events[e]))
				continue;
			memset(&rep, 0, sizeof(rep));
			walk_step(&ws, &events[e], &mid, &ans, &fx, &rep);
			steps++;
			if (ans.verdict == MGMT_OWNER_ADMIT)
				admitted_steps++;
			note_first(firsts, &rep, i, VIA(e, -1));
			if (events[e].ev.type != MGMT_OWNER_EDIT ||
			    ans.verdict != MGMT_OWNER_ADMIT) {
				admit_state(&mid, i, VIA(e, -1));
				continue;
			}
			for (int d = 0; d < NDONE; d++) {
				struct wev w = { dones[d], events[e].slot };

				memset(&rep, 0, sizeof(rep));
				walk_step(&mid, &w, &post, &ans, &fx, &rep);
				steps++;
				if (ans.verdict == MGMT_OWNER_ADMIT)
					admitted_steps++;
				note_first(firsts, &rep, i, VIA(e, d));
				admit_state(&post, i, VIA(e, d));
			}
		}
	}
	for (uint32_t i = nstates - 1; i != 0; i = parent[i])
		depth++;

	printf("%s: %zu reachable states (sessions renamed alike counted once), ", p->name,
	       nstates);
	printf("%lu steps (%lu admitted), the last state %u steps deep, %.1f s\n", steps,
	       admitted_steps, depth, seconds() - t0);
	for (int e = 0; e < ER_COUNT; e++)
		printf("%s: staged changes erased by %s: %lu steps\n", p->name, erasure_names[e],
		       erasures[e]);
	for (int c = 0; c < CHK_COUNT; c++) {
		if (firsts[c].hit) {
			printf("  %s, broken in %lu steps, first:\n", check_names[c],
			       firsts[c].count);
			print_path(firsts[c].state, firsts[c].event, c);
		}
		printf("%s, %s: %s\n", p->name, check_names[c], firsts[c].hit ? "failed" : "OK");
	}
	free(table);
	free(keys);
	free(parent);
	free(via);
	free(renamed);
}

/* ------------------------------------------------------------------ */
/* Fixed sequences                                                     */
/* ------------------------------------------------------------------ */

struct seq {
	struct wstate ws;
	struct mgmt_owner_answer ans;
	struct mgmt_owner_effects fx;
	bool bad;
	int step;
};

static void seq_fail(struct seq *q, int line, const char *what)
{
	if (!q->bad)
		printf("  step %d, line %d: %s\n", q->step, line, what);
	q->bad = true;
}

#define EXPECT(q, cond)                                                                           \
	do {                                                                                      \
		if (!(cond))                                                                      \
			seq_fail(q, __LINE__, #cond);                                             \
	} while (0)

static void seq_start(struct seq *q)
{
	memset(q, 0, sizeof(*q));
	mgmt_owner_init(&q->ws.o);
	q->ws.live = (1u << NSLOT) - 1;
}

/* one step, with every check of the walk */
static void seq_do(struct seq *q, struct mgmt_owner_event ev, int slot, int line)
{
	struct wev w = { ev, slot };
	struct wstate post;
	struct report rep;
	char buf[160];

	memset(&rep, 0, sizeof(rep));
	q->step++;
	walk_step(&q->ws, &w, &post, &q->ans, &q->fx, &rep);
	for (int c = 0; c < CHK_COUNT; c++)
		if (rep.hit[c]) {
			event_text(&w, buf, sizeof(buf));
			if (!q->bad)
				printf("  step %d (%s), line %d: %s: %s\n", q->step, buf, line,
				       check_names[c], rep.msg[c]);
			q->bad = true;
		}
	q->ws = post;
}

static void seq_want(struct seq *q, struct mgmt_owner_event ev, int slot,
		     enum mgmt_owner_verdict verdict, enum mgmt_owner_holder holder,
		     enum mgmt_owner_reason reason, int line)
{
	char buf[200];

	seq_do(q, ev, slot, line);
	if (q->ans.verdict != verdict || q->ans.holder != holder || q->ans.reason != reason) {
		buf[0] = '\0';
		addf(buf, sizeof(buf), "answer %s %s %s, wanted %s %s %s",
		     verdict_names[q->ans.verdict], holder_names[q->ans.holder],
		     reason_names[q->ans.reason], verdict_names[verdict], holder_names[holder],
		     reason_names[reason]);
		seq_fail(q, line, buf);
	}
}

static struct mgmt_owner_event e_lock(unsigned int ds, unsigned int engine)
{
	return (struct mgmt_owner_event){ .type = MGMT_OWNER_LOCK, .ds = ds, .engine = engine };
}

static struct mgmt_owner_event e_unlock(unsigned int ds, unsigned int engine)
{
	return (struct mgmt_owner_event){ .type = MGMT_OWNER_UNLOCK, .ds = ds, .engine = engine };
}

static struct mgmt_owner_event e_edit(enum mgmt_owner_origin origin, unsigned int engines,
				      bool destructive)
{
	return (struct mgmt_owner_event){ .type = MGMT_OWNER_EDIT,
					  .origin = origin,
					  .engines = engines,
					  .destructive = destructive };
}

static struct mgmt_owner_event e_done(unsigned int changed, bool ok, bool txn)
{
	return (struct mgmt_owner_event){
		.type = MGMT_OWNER_EDIT_DONE, .changed = changed, .ok = ok, .txn = txn ? TXN : 0
	};
}

static struct mgmt_owner_event e_commit(enum mgmt_owner_origin origin, unsigned int engine,
					bool unlock)
{
	return (struct mgmt_owner_event){ .type = MGMT_OWNER_COMMIT,
					  .origin = origin,
					  .engine = engine,
					  .unlock = unlock,
					  .txn = TXN };
}

static struct mgmt_owner_event e_type(enum mgmt_owner_event_type type)
{
	return (struct mgmt_owner_event){ .type = type };
}

static struct mgmt_owner_event e_end(enum mgmt_owner_result result)
{
	return (struct mgmt_owner_event){ .type = MGMT_OWNER_END, .result = result };
}

static struct mgmt_owner_event e_clean(unsigned int engines)
{
	return (struct mgmt_owner_event){ .type = MGMT_OWNER_CLEAN, .engines = engines };
}

static struct mgmt_owner_event e_exit(bool complete, bool pending)
{
	return (struct mgmt_owner_event){ .type = MGMT_OWNER_LOAD_EXIT,
					  .complete = complete,
					  .text_pending = pending };
}

#define S1  0
#define S2  1
#define S3  2
#define NOS (-1)

#define ADMIT(q, ev, slot)                                                                        \
	seq_want(q, ev, slot, MGMT_OWNER_ADMIT, MGMT_OWNER_HOLDER_NONE, MGMT_OWNER_REASON_NONE,   \
		 __LINE__)
#define BUSY(q, ev, slot, holder)                                                                 \
	seq_want(q, ev, slot, MGMT_OWNER_BUSY, MGMT_OWNER_HOLDER_##holder,                        \
		 MGMT_OWNER_REASON_NONE, __LINE__)
#define REFUSE(q, ev, slot, reason)                                                               \
	seq_want(q, ev, slot, MGMT_OWNER_REFUSED, MGMT_OWNER_HOLDER_NONE, MGMT_OWNER_##reason,    \
		 __LINE__)
#define REFUSE_NAMING(q, ev, slot, reason, holder)                                                \
	seq_want(q, ev, slot, MGMT_OWNER_REFUSED, MGMT_OWNER_HOLDER_##holder,                     \
		 MGMT_OWNER_##reason, __LINE__)

static void ready(struct seq *q)
{
	ADMIT(q, e_type(MGMT_OWNER_READ_DONE), NOS);
}

/* a native session holds candidate and running of engine e */
static void native_locks(struct seq *q, int slot, unsigned int e)
{
	ADMIT(q, e_lock(CAND, e), slot);
	ADMIT(q, e_lock(RUN, e), slot);
}

static void stage(struct seq *q, int slot, enum mgmt_owner_origin origin, unsigned int engines)
{
	ADMIT(q, e_edit(origin, engines, false), slot);
	ADMIT(q, e_done(engines, true, false), slot);
}

static bool seq_holder_edit_during_commit(struct seq *q)
{
	ready(q);
	native_locks(q, S1, MD);
	stage(q, S1, MGMT_OWNER_NATIVE_EDIT, ENG_M);
	ADMIT(q, e_commit(MGMT_OWNER_NATIVE_APPLY, MD, false), S1);
	/* the holder's own edit of what its commit writes waits for the end */
	REFUSE_NAMING(q, e_edit(MGMT_OWNER_NATIVE_EDIT, ENG_M, false), S1, OWN_OP, OP);
	EXPECT(q, q->ans.holder_id == TXN);
	/* the other engine is free to edit */
	stage(q, S1, MGMT_OWNER_NATIVE_EDIT, ENG_L);
	ADMIT(q, e_type(MGMT_OWNER_PREPARED), NOS);
	ADMIT(q, e_end(MGMT_OWNER_OK), NOS);
	EXPECT(q, q->fx.accept == ENG_M && q->fx.set_running && !q->fx.released);
	EXPECT(q, q->fx.tell == MGMT_OWNER_TELL_REPLY);
	EXPECT(q, q->ws.dirty == ENG_L);
	return !q->bad;
}

static bool seq_native_session_ends(struct seq *q)
{
	ready(q);
	native_locks(q, S1, MD);
	stage(q, S1, MGMT_OWNER_NATIVE_EDIT, ENG_M);
	ADMIT(q, e_commit(MGMT_OWNER_NATIVE_APPLY, MD, false), S1);
	ADMIT(q, e_type(MGMT_OWNER_SESSION_END), S1);
	EXPECT(q, q->fx.released ==
			  (CBIT(MGMT_OWNER_CELL(CAND, MD)) | CBIT(MGMT_OWNER_CELL(RUN, MD))));
	EXPECT(q, q->ws.o.op.txn && q->ws.o.op.gone);
	/* a global MD-CLI edit finds the cells free, the op still writes MD */
	BUSY(q, e_edit(MGMT_OWNER_MDCLI_EDIT, ENG_M, false), S2, OP);
	EXPECT(q, q->ans.holder_id == TXN);
	BUSY(q, e_lock(CAND, MD), S2, OP);
	ADMIT(q, e_type(MGMT_OWNER_PREPARED), NOS);
	ADMIT(q, e_end(MGMT_OWNER_OK), NOS);
	EXPECT(q, q->fx.accept == ENG_M && q->fx.tell == MGMT_OWNER_TELL_LOG);
	EXPECT(q, q->fx.tell_session == ids[S1] && !q->fx.released);
	stage(q, S2, MGMT_OWNER_MDCLI_EDIT, ENG_M);

	/* and refused: the put-back is that of the origin, kept here */
	native_locks(q, S3, MD);
	ADMIT(q, e_commit(MGMT_OWNER_NATIVE_APPLY, MD, false), S3);
	ADMIT(q, e_type(MGMT_OWNER_SESSION_END), S3);
	BUSY(q, e_edit(MGMT_OWNER_MDCLI_EDIT, ENG_M, false), S2, OP);
	ADMIT(q, e_end(MGMT_OWNER_FAILED), NOS);
	EXPECT(q, !fx_data(&q->fx) && q->fx.tell == MGMT_OWNER_TELL_LOG);
	EXPECT(q, q->ws.dirty == ENG_M);
	return !q->bad;
}

static bool seq_native_unlock_during_commit(struct seq *q)
{
	ready(q);
	native_locks(q, S1, MD);
	stage(q, S1, MGMT_OWNER_NATIVE_EDIT, ENG_M);
	ADMIT(q, e_commit(MGMT_OWNER_NATIVE_APPLY, MD, false), S1);
	ADMIT(q, e_unlock(CAND, MD), S1);
	ADMIT(q, e_unlock(RUN, MD), S1);
	BUSY(q, e_edit(MGMT_OWNER_MDCLI_EDIT, ENG_M, false), S2, OP);
	BUSY(q, e_lock(CAND, MD), S2, OP);
	ADMIT(q, e_type(MGMT_OWNER_PREPARED), NOS);
	ADMIT(q, e_end(MGMT_OWNER_OK), NOS);
	EXPECT(q, q->fx.accept == ENG_M && q->fx.tell == MGMT_OWNER_TELL_REPLY);
	ADMIT(q, e_lock(CAND, MD), S2);
	return !q->bad;
}

static bool seq_backup_keeps_others(struct seq *q)
{
	ready(q);
	/* a global MD-CLI session stages, holding no cell */
	stage(q, S2, MGMT_OWNER_MDCLI_EDIT, ENG_M);
	/* a native edit with its commit takes the free cells */
	ADMIT(q, e_edit(MGMT_OWNER_NATIVE_EDIT_COMMIT, ENG_M, false), S1);
	EXPECT(q,
	       q->fx.taken == (CBIT(MGMT_OWNER_CELL(CAND, MD)) | CBIT(MGMT_OWNER_CELL(RUN, MD))));
	ADMIT(q, e_done(ENG_M, true, true), S1);
	EXPECT(q, q->ws.o.op.txn == TXN && q->ws.own == ENG_M && q->ws.dirty == ENG_M);
	/* a backend refuses it: the backup goes back, with the staged change in it */
	ADMIT(q, e_end(MGMT_OWNER_FAILED), NOS);
	EXPECT(q, q->fx.restore_backup == ENG_M && !q->fx.restore_running);
	EXPECT(q, q->fx.released == q->ws.o.op.take || !q->ws.o.op.txn);
	EXPECT(q, q->ws.dirty == ENG_M && !q->ws.own && !cells_naming(&q->ws.o, ids[S1]));
	return !q->bad;
}

static bool seq_abort(struct seq *q)
{
	ready(q);
	native_locks(q, S1, LEG);
	stage(q, S1, MGMT_OWNER_NATIVE_EDIT, ENG_L);
	ADMIT(q, e_commit(MGMT_OWNER_NATIVE_ABORT, LEG, false), S1);
	/* an abort has no apply */
	REFUSE(q, e_type(MGMT_OWNER_PREPARED), NOS, PROTOCOL);
	ADMIT(q, e_end(MGMT_OWNER_OK), NOS);
	EXPECT(q, q->fx.discard == ENG_L && !q->fx.accept && !q->fx.set_running);
	EXPECT(q, !q->ws.dirty);
	/* the locks are the client's, they stay */
	EXPECT(q, cells_naming(&q->ws.o, ids[S1]) ==
			  (CBIT(MGMT_OWNER_CELL(CAND, LEG)) | CBIT(MGMT_OWNER_CELL(RUN, LEG))));
	/* a failed abort keeps the candidate */
	stage(q, S1, MGMT_OWNER_NATIVE_EDIT, ENG_L);
	ADMIT(q, e_commit(MGMT_OWNER_NATIVE_ABORT, LEG, false), S1);
	ADMIT(q, e_end(MGMT_OWNER_FAILED), NOS);
	EXPECT(q, !fx_data(&q->fx) && q->ws.dirty == ENG_L);
	return !q->bad;
}

static bool seq_no_change(struct seq *q)
{
	ready(q);
	ADMIT(q, e_edit(MGMT_OWNER_VTY_ONE, ENG_L, false), S1);
	ADMIT(q, e_done(0, true, true), S1);
	ADMIT(q, e_end(MGMT_OWNER_NO_CHANGE), NOS);
	EXPECT(q, !fx_data(&q->fx) && q->fx.result == MGMT_OWNER_NO_CHANGE);
	EXPECT(q, q->fx.released ==
			  (CBIT(MGMT_OWNER_CELL(CAND, LEG)) | CBIT(MGMT_OWNER_CELL(RUN, LEG))));
	/* a validation is no change either way */
	ADMIT(q, e_commit(MGMT_OWNER_MDCLI_VALIDATE, 0, false), S2);
	ADMIT(q, e_end(MGMT_OWNER_OK), NOS);
	EXPECT(q, !fx_data(&q->fx) && !cells_naming(&q->ws.o, ids[S2]));
	ADMIT(q, e_commit(MGMT_OWNER_MDCLI_VALIDATE, 0, false), S2);
	ADMIT(q, e_end(MGMT_OWNER_FAILED), NOS);
	EXPECT(q, !fx_data(&q->fx));
	return !q->bad;
}

static bool seq_init_both_ways(struct seq *q)
{
	ready(q);
	ADMIT(q, e_type(MGMT_OWNER_INIT_BEGIN), NOS);
	ADMIT(q, e_type(MGMT_OWNER_INIT_BEGIN), NOS);
	EXPECT(q, q->ws.o.init_readers == 2);
	/* every commit kind waits, candidate edits and locks go on */
	BUSY(q, e_type(MGMT_OWNER_LOAD_BEGIN), S3, INIT);
	ADMIT(q, e_lock(CAND, LEG), S1);
	BUSY(q, e_lock(RUN, LEG), S1, INIT);
	BUSY(q, e_commit(MGMT_OWNER_NATIVE_VALIDATE, LEG, false), S1, INIT);
	BUSY(q, e_edit(MGMT_OWNER_NATIVE_EDIT_COMMIT, ENG_L, false), S1, INIT);
	BUSY(q, e_edit(MGMT_OWNER_VTY_ONE, ENG_L, false), S2, INIT);
	BUSY(q, e_commit(MGMT_OWNER_MDCLI_COMMIT, 0, false), S2, INIT);
	BUSY(q, e_type(MGMT_OWNER_LOAD_BEGIN), S3, SESSION);
	REFUSE_NAMING(q, e_unlock(RUN, MD), S2, NOT_HOLDER, INIT);
	stage(q, S2, MGMT_OWNER_MDCLI_EDIT, ENG_M);
	stage(q, S1, MGMT_OWNER_NATIVE_EDIT, ENG_L);
	/* the first reader's end leaves the second's hold */
	ADMIT(q, e_type(MGMT_OWNER_INIT_END), NOS);
	BUSY(q, e_commit(MGMT_OWNER_NATIVE_VALIDATE, LEG, false), S1, INIT);
	ADMIT(q, e_type(MGMT_OWNER_INIT_END), NOS);
	ADMIT(q, e_commit(MGMT_OWNER_NATIVE_VALIDATE, LEG, false), S1);
	/* the other way: no first configuration while a commit runs */
	BUSY(q, e_type(MGMT_OWNER_INIT_BEGIN), NOS, OP);
	ADMIT(q, e_end(MGMT_OWNER_OK), NOS);
	/* nor while a session holds running */
	ADMIT(q, e_lock(RUN, LEG), S1);
	BUSY(q, e_type(MGMT_OWNER_INIT_BEGIN), NOS, SESSION);
	EXPECT(q, q->ans.holder_id == ids[S1]);
	ADMIT(q, e_unlock(RUN, LEG), S1);
	ADMIT(q, e_type(MGMT_OWNER_INIT_BEGIN), NOS);
	REFUSE(q, e_type(MGMT_OWNER_PREPARED), NOS, PROTOCOL);
	ADMIT(q, e_type(MGMT_OWNER_INIT_END), NOS);
	REFUSE(q, e_type(MGMT_OWNER_INIT_END), NOS, PROTOCOL);
	return !q->bad;
}

static bool seq_empty_init(struct seq *q)
{
	ready(q);
	/* a backend whose configuration is empty begins and ends in one event */
	ADMIT(q, e_type(MGMT_OWNER_INIT_BEGIN), NOS);
	ADMIT(q, e_type(MGMT_OWNER_INIT_END), NOS);
	ADMIT(q, e_lock(RUN, LEG), S1);
	ADMIT(q, e_lock(RUN, MD), S1);
	return !q->bad;
}

static bool seq_refusal_loss_timer(struct seq *q)
{
	/* refused by a backend in the prepare: the classic command goes back */
	ready(q);
	ADMIT(q, e_edit(MGMT_OWNER_VTY_ONE, ENG_L, false), S1);
	ADMIT(q, e_done(ENG_L, true, true), S1);
	ADMIT(q, e_end(MGMT_OWNER_FAILED), NOS);
	EXPECT(q, q->fx.restore_running == ENG_L && !q->fx.accept);
	EXPECT(q, !q->ws.dirty && !cells_naming(&q->ws.o, ids[S1]));
	/* a backend lost, or the timer, once the apply started: running takes it */
	ADMIT(q, e_edit(MGMT_OWNER_VTY_ONE, ENG_L, false), S1);
	ADMIT(q, e_done(ENG_L, true, true), S1);
	ADMIT(q, e_type(MGMT_OWNER_PREPARED), NOS);
	ADMIT(q, e_end(MGMT_OWNER_FAILED), NOS);
	EXPECT(q, q->fx.accept == ENG_L && q->fx.set_running && !q->fx.restore_running);
	EXPECT(q, q->fx.result == MGMT_OWNER_FAILED && !q->ws.dirty);
	/* the timer before the apply: as a refusal, the MD-CLI keeps its candidate */
	stage(q, S2, MGMT_OWNER_MDCLI_EDIT, ENG_M);
	ADMIT(q, e_commit(MGMT_OWNER_MDCLI_COMMIT, 0, false), S2);
	ADMIT(q, e_end(MGMT_OWNER_FAILED), NOS);
	EXPECT(q, !fx_data(&q->fx) && q->ws.dirty == ENG_M);
	/* the native apply with its unlock flag puts running back */
	native_locks(q, S3, MD);
	ADMIT(q, e_commit(MGMT_OWNER_NATIVE_APPLY, MD, true), S3);
	ADMIT(q, e_end(MGMT_OWNER_FAILED), NOS);
	EXPECT(q, q->fx.restore_running == ENG_M && !q->ws.dirty);
	return !q->bad;
}

static void load_open(struct seq *q, int slot)
{
	ADMIT(q, e_type(MGMT_OWNER_LOAD_BEGIN), slot);
	EXPECT(q, q->ws.o.load.phase == MGMT_OWNER_LOAD_OPEN);
}

static bool seq_dirty_section(struct seq *q)
{
	ready(q);
	stage(q, S2, MGMT_OWNER_MDCLI_EDIT, ENG_M);
	load_open(q, S1);
	stage(q, S1, MGMT_OWNER_VTY_BATCH_EDIT, ENG_L);
	ADMIT(q, e_commit(MGMT_OWNER_LOAD_TEXT, 0, false), S1);
	ADMIT(q, e_type(MGMT_OWNER_PREPARED), NOS);
	ADMIT(q, e_end(MGMT_OWNER_OK), NOS);
	EXPECT(q, q->fx.accept == ENG_L && q->ws.o.load.phase == MGMT_OWNER_LOAD_SECTION_READY);
	/* refused before it replaces anything: the staged change stays */
	REFUSE(q, e_edit(MGMT_OWNER_LOAD_SECTION, ENG_M, false), S1, DIRTY);
	EXPECT(q, q->fx.load_failed && !fx_data(&q->fx) && q->ws.dirty == ENG_M);
	/* the failed load holds nothing */
	ADMIT(q, e_lock(CAND, MD), S3);
	ADMIT(q, e_unlock(CAND, MD), S3);
	ADMIT(q, e_exit(true, false), S1);
	EXPECT(q, q->fx.load_ended && !q->fx.load_complete && q->fx.load_session == ids[S1]);
	return !q->bad;
}

static bool seq_failed_text(struct seq *q)
{
	ready(q);
	load_open(q, S1);
	stage(q, S1, MGMT_OWNER_VTY_BATCH_EDIT, ENG_L);
	ADMIT(q, e_commit(MGMT_OWNER_LOAD_TEXT, 0, false), S1);
	ADMIT(q, e_end(MGMT_OWNER_FAILED), NOS);
	EXPECT(q, q->fx.restore_running == ENG_L && q->fx.load_failed && !q->ws.dirty);
	/* no further part */
	REFUSE(q, e_edit(MGMT_OWNER_LOAD_SECTION, ENG_M, false), S1, FAILED_LOAD);
	REFUSE(q, e_type(MGMT_OWNER_TEXT_EMPTY), S1, FAILED_LOAD);
	REFUSE(q, e_edit(MGMT_OWNER_VTY_BATCH_EDIT, ENG_L, false), S1, FAILED_LOAD);
	/* another session's command right away */
	ADMIT(q, e_edit(MGMT_OWNER_VTY_ONE, ENG_L, false), S2);
	ADMIT(q, e_done(ENG_L, true, true), S2);
	ADMIT(q, e_type(MGMT_OWNER_PREPARED), NOS);
	ADMIT(q, e_end(MGMT_OWNER_OK), NOS);
	ADMIT(q, e_exit(true, false), S1);
	EXPECT(q, q->fx.load_ended && !q->fx.load_complete);
	return !q->bad;
}

static bool seq_empty_text(struct seq *q)
{
	ready(q);
	load_open(q, S1);
	/* the section before the text ended is out of order */
	REFUSE(q, e_edit(MGMT_OWNER_LOAD_SECTION, ENG_M, false), S1, LOAD_PHASE);
	ADMIT(q, e_type(MGMT_OWNER_TEXT_EMPTY), S1);
	ADMIT(q, e_edit(MGMT_OWNER_LOAD_SECTION, ENG_M, false), S1);
	ADMIT(q, e_done(ENG_M, true, true), S1);
	EXPECT(q, q->ws.o.load.phase == MGMT_OWNER_LOAD_SECTION_COMMIT);
	BUSY(q, e_edit(MGMT_OWNER_MDCLI_EDIT, ENG_M, false), S2, LOAD);
	ADMIT(q, e_type(MGMT_OWNER_PREPARED), NOS);
	ADMIT(q, e_end(MGMT_OWNER_OK), NOS);
	EXPECT(q, q->fx.accept == ENG_M && q->ws.o.load.phase == MGMT_OWNER_LOAD_DONE);
	REFUSE(q, e_edit(MGMT_OWNER_LOAD_SECTION, ENG_M, false), S1, LOAD_PHASE);
	ADMIT(q, e_exit(true, false), S1);
	EXPECT(q, q->fx.load_ended && q->fx.load_complete);
	/* a section outside a load */
	REFUSE(q, e_edit(MGMT_OWNER_LOAD_SECTION, ENG_M, false), S1, NO_LOAD);
	return !q->bad;
}

static bool seq_session_ends_in_section(struct seq *q)
{
	ready(q);
	load_open(q, S1);
	ADMIT(q, e_type(MGMT_OWNER_TEXT_EMPTY), S1);
	ADMIT(q, e_edit(MGMT_OWNER_LOAD_SECTION, ENG_M, false), S1);
	ADMIT(q, e_done(ENG_M, true, true), S1);
	ADMIT(q, e_type(MGMT_OWNER_PREPARED), NOS);
	ADMIT(q, e_type(MGMT_OWNER_SESSION_END), S1);
	EXPECT(q, !q->fx.load_ended && q->ws.o.load.orphan);
	BUSY(q, e_type(MGMT_OWNER_LOAD_BEGIN), S2, LOAD);
	ADMIT(q, e_end(MGMT_OWNER_OK), NOS);
	EXPECT(q, q->fx.accept == ENG_M && q->fx.tell == MGMT_OWNER_TELL_LOG);
	EXPECT(q, q->fx.load_ended && !q->fx.load_complete && q->fx.load_session == ids[S1]);
	load_open(q, S2);
	/* the loader leaves while its text's commit runs: the load ends with it */
	stage(q, S2, MGMT_OWNER_VTY_BATCH_EDIT, ENG_L);
	ADMIT(q, e_commit(MGMT_OWNER_LOAD_TEXT, 0, false), S2);
	ADMIT(q, e_exit(true, false), S2);
	EXPECT(q, !q->fx.load_ended && q->ws.o.load.orphan);
	REFUSE(q, e_exit(true, false), S2, PROTOCOL);
	ADMIT(q, e_end(MGMT_OWNER_FAILED), NOS);
	EXPECT(q, q->fx.load_ended && !q->fx.load_complete && q->fx.restore_running == ENG_L);
	EXPECT(q, q->ws.o.load.phase == MGMT_OWNER_LOAD_NONE);
	return !q->bad;
}

static bool seq_commit_during_load(struct seq *q)
{
	ready(q);
	load_open(q, S1);
	BUSY(q, e_commit(MGMT_OWNER_MDCLI_COMMIT, 0, false), S2, LOAD);
	BUSY(q, e_edit(MGMT_OWNER_MDCLI_EDIT, ENG_M, false), S2, LOAD);
	BUSY(q, e_edit(MGMT_OWNER_VTY_ONE, ENG_L, false), S2, LOAD);
	BUSY(q, e_lock(CAND, MD), S3, LOAD);
	BUSY(q, e_type(MGMT_OWNER_INIT_BEGIN), NOS, LOAD);
	REFUSE_NAMING(q, e_unlock(CAND, LEG), S3, NOT_HOLDER, LOAD);
	/* the loader is no MD-CLI session */
	REFUSE(q, e_commit(MGMT_OWNER_MDCLI_COMMIT, 0, false), S1, IN_LOAD);
	REFUSE(q, e_type(MGMT_OWNER_LOAD_BEGIN), S1, LOAD_EXISTS);
	/* a text with lines staged and left: running goes back */
	stage(q, S1, MGMT_OWNER_VTY_BATCH_EDIT, ENG_L);
	ADMIT(q, e_exit(true, true), S1);
	EXPECT(q, q->fx.restore_running == ENG_L && q->fx.load_ended && !q->fx.load_complete);
	ADMIT(q, e_commit(MGMT_OWNER_MDCLI_VALIDATE, 0, false), S2);
	return !q->bad;
}

static bool seq_terminate(struct seq *q)
{
	static const enum mgmt_owner_origin origins[] = {
		MGMT_OWNER_NATIVE_APPLY, MGMT_OWNER_NATIVE_VALIDATE, MGMT_OWNER_NATIVE_ABORT,
		MGMT_OWNER_MDCLI_COMMIT, MGMT_OWNER_MDCLI_VALIDATE,
	};

	for (unsigned int i = 0; i < sizeof(origins) / sizeof(origins[0]); i++)
		for (int applying = 0; applying < 2; applying++)
			for (int r = MGMT_OWNER_OK; r <= MGMT_OWNER_FAILED; r++) {
				struct seq one;
				bool apply = specs[origins[i]].kind == K_APPLY;

				if ((applying && !apply) ||
				    (apply && !applying && r == MGMT_OWNER_OK))
					continue;
				seq_start(&one);
				ready(&one);
				native_locks(&one, S1, MD);
				stage(&one, S1, MGMT_OWNER_NATIVE_EDIT, ENG_M);
				ADMIT(&one, e_commit(origins[i], MD, true), S1);
				if (applying)
					ADMIT(&one, e_type(MGMT_OWNER_PREPARED), NOS);
				ADMIT(&one, e_type(MGMT_OWNER_TERMINATE), NOS);
				REFUSE(&one, e_lock(CAND, LEG), S2, TERMINATING);
				REFUSE(&one, e_type(MGMT_OWNER_INIT_BEGIN), NOS, TERMINATING);
				/* the close of an exclusive session asks before its reset */
				REFUSE(&one, e_edit(MGMT_OWNER_MDCLI_REPLACE, ENG_M, false), S2,
				       TERMINATING);
				ADMIT(&one, e_end(r), NOS);
				EXPECT(&one, !fx_data(&one.fx));
				ADMIT(&one, e_type(MGMT_OWNER_SESSION_END), S1);
				EXPECT(&one, !cells_naming(&one.ws.o, ids[S1]));
				if (one.bad) {
					printf("  with %s, %s, ended %s\n", specs[origins[i]].name,
					       applying ? "applying" : "preparing",
					       result_names[r]);
					q->bad = true;
				}
			}
	/* the load's parts and the edits with commit */
	ready(q);
	load_open(q, S1);
	stage(q, S1, MGMT_OWNER_VTY_BATCH_EDIT, ENG_L);
	ADMIT(q, e_commit(MGMT_OWNER_LOAD_TEXT, 0, false), S1);
	ADMIT(q, e_type(MGMT_OWNER_TERMINATE), NOS);
	REFUSE(q, e_type(MGMT_OWNER_TEXT_EMPTY), S1, TERMINATING);
	ADMIT(q, e_end(MGMT_OWNER_FAILED), NOS);
	EXPECT(q, !fx_data(&q->fx) && q->fx.load_failed);
	ADMIT(q, e_exit(false, true), S1);
	EXPECT(q, !fx_data(&q->fx) && q->fx.load_ended);
	return !q->bad;
}

static bool seq_unlock_foreign(struct seq *q)
{
	ready(q);
	ADMIT(q, e_lock(CAND, LEG), S1);
	REFUSE_NAMING(q, e_unlock(CAND, LEG), S2, NOT_HOLDER, SESSION);
	EXPECT(q,
	       q->ans.holder_id == ids[S1] && q->ws.o.cell[MGMT_OWNER_CELL(CAND, LEG)] == ids[S1]);
	BUSY(q, e_lock(CAND, LEG), S2, SESSION);
	ADMIT(q, e_type(MGMT_OWNER_INIT_BEGIN), NOS);
	REFUSE_NAMING(q, e_unlock(RUN, LEG), S2, NOT_HOLDER, INIT);
	BUSY(q, e_lock(RUN, LEG), S2, INIT);
	return !q->bad;
}

static bool seq_exclusive_on_dirty(struct seq *q)
{
	ready(q);
	stage(q, S2, MGMT_OWNER_MDCLI_EDIT, ENG_M);
	ADMIT(q, e_lock(CAND, MD), S1);
	/* entry, load replace, rollback: refused, the change stays */
	REFUSE(q, e_edit(MGMT_OWNER_MDCLI_REPLACE, ENG_M, true), S1, DIRTY);
	EXPECT(q, q->ws.dirty == ENG_M);
	/* a native replace of the root too */
	REFUSE(q, e_edit(MGMT_OWNER_NATIVE_EDIT, ENG_ALL, true), S3, DIRTY);
	ADMIT(q, e_unlock(CAND, MD), S1);
	/* the whole discard is the way out of it */
	ADMIT(q, e_edit(MGMT_OWNER_MDCLI_REPLACE, ENG_M, false), S2);
	ADMIT(q, e_done(ENG_M, true, false), S2);
	EXPECT(q, !q->ws.dirty);
	ADMIT(q, e_lock(CAND, MD), S1);
	ADMIT(q, e_edit(MGMT_OWNER_MDCLI_REPLACE, ENG_M, true), S1);
	ADMIT(q, e_done(0, true, false), S1);
	/* the exclusive session's own edits, then its leave resets them */
	stage(q, S1, MGMT_OWNER_MDCLI_EDIT, ENG_M);
	BUSY(q, e_edit(MGMT_OWNER_MDCLI_EDIT, ENG_M, false), S2, SESSION);
	ADMIT(q, e_edit(MGMT_OWNER_MDCLI_REPLACE, ENG_M, false), S1);
	ADMIT(q, e_done(ENG_M, true, false), S1);
	EXPECT(q, !q->ws.dirty);
	return !q->bad;
}

static bool seq_batch_without_lock(struct seq *q)
{
	ready(q);
	REFUSE(q, e_edit(MGMT_OWNER_VTY_BATCH_EDIT, ENG_L, false), S2, NOT_HELD);
	ADMIT(q, e_lock(CAND, LEG), S1);
	BUSY(q, e_edit(MGMT_OWNER_VTY_BATCH_EDIT, ENG_L, false), S2, SESSION);
	EXPECT(q, q->ans.holder_id == ids[S1] && !q->ws.dirty);
	stage(q, S1, MGMT_OWNER_VTY_BATCH_EDIT, ENG_L);
	EXPECT(q, q->ws.dirty == ENG_L);
	/* a commit of the batch outside a load is no load's text */
	REFUSE(q, e_commit(MGMT_OWNER_LOAD_TEXT, 0, false), S1, NO_LOAD);
	return !q->bad;
}

static bool seq_edit_out_of_mask(struct seq *q)
{
	ready(q);
	stage(q, S2, MGMT_OWNER_MDCLI_EDIT, ENG_M);
	ADMIT(q, e_edit(MGMT_OWNER_NATIVE_EDIT, ENG_L, false), S1);
	REFUSE(q, e_done(ENG_ALL, true, false), S1, OUT_OF_MASK);
	EXPECT(q, q->fx.restore_backup == ENG_ALL && q->ws.dirty == ENG_M);
	EXPECT(q, q->fx.released == CBIT(MGMT_OWNER_CELL(CAND, LEG)));
	/* with its commit: no op, the cells back */
	ADMIT(q, e_edit(MGMT_OWNER_NATIVE_EDIT_COMMIT, ENG_L, false), S1);
	REFUSE(q, e_done(ENG_M, true, true), S1, OUT_OF_MASK);
	EXPECT(q, !q->ws.o.op.txn && !cells_naming(&q->ws.o, ids[S1]));
	/* a failed edit is undone the same way */
	ADMIT(q, e_edit(MGMT_OWNER_NATIVE_EDIT, ENG_L, false), S1);
	ADMIT(q, e_done(ENG_L, false, false), S1);
	EXPECT(q, q->fx.restore_backup == ENG_L && q->ws.dirty == ENG_M);
	/* one that undid itself puts nothing back: its caller keeps no backup */
	ADMIT(q, e_edit(MGMT_OWNER_VTY_ONE, ENG_L, false), S1);
	ADMIT(q, e_done(0, false, false), S1);
	EXPECT(q, !q->fx.restore_backup && !q->fx.restore_running && !q->ws.o.op.txn);
	EXPECT(q, !cells_naming(&q->ws.o, ids[S1]) && q->ws.dirty == ENG_M);
	ADMIT(q, e_edit(MGMT_OWNER_MDCLI_EDIT, ENG_M, false), S2);
	ADMIT(q, e_done(0, false, false), S2);
	EXPECT(q, !q->fx.restore_backup && q->ws.dirty == ENG_M);
	return !q->bad;
}

/*
 * An implicit command whose commit request cannot be sent: its op ends
 * failed before its apply, running goes back over the legacy candidate and
 * the cells the command took are free.
 */
static bool seq_implicit_not_sent(struct seq *q)
{
	ready(q);
	stage(q, S2, MGMT_OWNER_MDCLI_EDIT, ENG_M);
	ADMIT(q, e_edit(MGMT_OWNER_VTY_ONE, ENG_L, false), S1);
	EXPECT(q, q->fx.taken ==
			  (CBIT(MGMT_OWNER_CELL(CAND, LEG)) | CBIT(MGMT_OWNER_CELL(RUN, LEG))));
	ADMIT(q, e_done(ENG_L, true, true), S1);
	EXPECT(q, q->ws.o.op.txn == TXN && q->ws.o.op.engines == ENG_L);
	ADMIT(q, e_end(MGMT_OWNER_FAILED), NOS);
	EXPECT(q, q->fx.restore_running == ENG_L && !q->fx.restore_backup && !q->fx.accept);
	EXPECT(q, q->fx.tell == MGMT_OWNER_TELL_REPLY && q->fx.tell_session == ids[S1]);
	EXPECT(q, !cells_naming(&q->ws.o, ids[S1]) && !q->ws.o.op.txn);
	/* the model-driven change staged by another session stays */
	EXPECT(q, q->ws.dirty == ENG_M);
	return !q->bad;
}

static bool seq_commit_cannot_start(struct seq *q)
{
	ready(q);
	ADMIT(q, e_edit(MGMT_OWNER_VTY_ONE, ENG_L, false), S1);
	REFUSE(q, e_done(ENG_L, true, false), S1, NO_TXN);
	EXPECT(q, q->fx.restore_running == ENG_L && !q->ws.dirty);
	EXPECT(q, !cells_naming(&q->ws.o, ids[S1]) && !q->ws.o.op.txn);
	/* a native commit without its transaction, with its unlock flag */
	stage(q, S3, MGMT_OWNER_MDCLI_EDIT, ENG_M);
	native_locks(q, S2, LEG);
	stage(q, S2, MGMT_OWNER_NATIVE_EDIT, ENG_L);
	seq_want(q,
		 (struct mgmt_owner_event){ .type = MGMT_OWNER_COMMIT,
					    .origin = MGMT_OWNER_NATIVE_APPLY,
					    .engine = LEG,
					    .unlock = true },
		 S2, MGMT_OWNER_REFUSED, MGMT_OWNER_HOLDER_NONE, MGMT_OWNER_NO_TXN, __LINE__);
	EXPECT(q, q->fx.restore_running == ENG_L && q->ws.dirty == ENG_M);
	/* a refusal before the transaction puts back only what the session holds */
	REFUSE(q, e_commit(MGMT_OWNER_NATIVE_APPLY, MD, true), S3, NOT_HELD);
	EXPECT(q, !q->fx.restore_running && q->ws.dirty == ENG_M);
	return !q->bad;
}

static bool seq_read_guard(struct seq *q)
{
	BUSY(q, e_lock(CAND, LEG), S1, READ);
	BUSY(q, e_edit(MGMT_OWNER_MDCLI_EDIT, ENG_M, false), S1, READ);
	BUSY(q, e_type(MGMT_OWNER_LOAD_BEGIN), S1, READ);
	BUSY(q, e_type(MGMT_OWNER_INIT_BEGIN), NOS, READ);
	ADMIT(q, e_unlock(CAND, LEG), S1);
	ready(q);
	ADMIT(q, e_lock(CAND, LEG), S1);
	return !q->bad;
}

static bool seq_lock_twice(struct seq *q)
{
	ready(q);
	ADMIT(q, e_lock(CAND, LEG), S1);
	ADMIT(q, e_lock(CAND, LEG), S1);
	EXPECT(q, !q->fx.taken);
	ADMIT(q, e_unlock(CAND, LEG), S1);
	ADMIT(q, e_unlock(CAND, LEG), S1);
	EXPECT(q, !q->fx.released);
	return !q->bad;
}

static bool seq_failed_load_gives_way(struct seq *q)
{
	ready(q);
	load_open(q, S1);
	stage(q, S1, MGMT_OWNER_VTY_BATCH_EDIT, ENG_L);
	ADMIT(q, e_commit(MGMT_OWNER_LOAD_TEXT, 0, false), S1);
	ADMIT(q, e_end(MGMT_OWNER_FAILED), NOS);
	load_open(q, S2);
	EXPECT(q, q->fx.load_ended && q->fx.load_session == ids[S1] && !q->fx.load_complete);
	REFUSE(q, e_edit(MGMT_OWNER_LOAD_SECTION, ENG_M, false), S1, NO_LOAD);
	REFUSE(q, e_exit(true, false), S1, NO_LOAD);
	EXPECT(q, !q->fx.load_ended);
	return !q->bad;
}

static bool seq_nothing_inside_an_edit(struct seq *q)
{
	struct wstate before;
	uint64_t k1, k2;

	ready(q);
	ADMIT(q, e_type(MGMT_OWNER_INIT_BEGIN), NOS);
	ADMIT(q, e_type(MGMT_OWNER_INIT_END), NOS);
	ADMIT(q, e_edit(MGMT_OWNER_NATIVE_EDIT_COMMIT, ENG_ALL, false), S1);
	before = q->ws;
	REFUSE(q, e_lock(CAND, LEG), S2, PROTOCOL);
	REFUSE(q, e_unlock(CAND, LEG), S1, PROTOCOL);
	REFUSE(q, e_edit(MGMT_OWNER_MDCLI_EDIT, ENG_M, false), S2, PROTOCOL);
	REFUSE(q, e_commit(MGMT_OWNER_MDCLI_COMMIT, 0, false), S2, PROTOCOL);
	REFUSE(q, e_type(MGMT_OWNER_PREPARED), NOS, PROTOCOL);
	REFUSE(q, e_end(MGMT_OWNER_OK), NOS, PROTOCOL);
	REFUSE(q, e_type(MGMT_OWNER_LOAD_BEGIN), S2, PROTOCOL);
	REFUSE(q, e_type(MGMT_OWNER_TEXT_EMPTY), S2, PROTOCOL);
	REFUSE(q, e_exit(true, false), S2, PROTOCOL);
	REFUSE(q, e_type(MGMT_OWNER_SESSION_END), S1, PROTOCOL);
	REFUSE(q, e_type(MGMT_OWNER_INIT_BEGIN), NOS, PROTOCOL);
	REFUSE(q, e_type(MGMT_OWNER_INIT_END), NOS, PROTOCOL);
	REFUSE(q, e_type(MGMT_OWNER_READ_DONE), NOS, PROTOCOL);
	REFUSE(q, e_type(MGMT_OWNER_TERMINATE), NOS, PROTOCOL);
	/* an end from another session is none */
	REFUSE(q, e_done(ENG_L, true, true), S2, PROTOCOL);
	EXPECT(q, mgmt_owner_encode(&before.o, &domain, &k1) &&
			  mgmt_owner_encode(&q->ws.o, &domain, &k2) && k1 == k2);
	ADMIT(q, e_done(ENG_ALL, true, true), S1);
	EXPECT(q, q->ws.o.op.txn == TXN && q->ws.o.op.engines == ENG_ALL);
	/* no end without its edit */
	REFUSE(q, e_done(ENG_L, true, true), S1, PROTOCOL);
	return !q->bad;
}

static bool seq_mark_commit_reset(struct seq *q)
{
	ready(q);
	EXPECT(q, !q->ws.o.differ);
	stage(q, S1, MGMT_OWNER_MDCLI_EDIT, ENG_M);
	EXPECT(q, q->ws.o.differ == ENG_M);
	ADMIT(q, e_commit(MGMT_OWNER_MDCLI_COMMIT, 0, false), S1);
	EXPECT(q, q->ws.o.differ == ENG_M);
	ADMIT(q, e_type(MGMT_OWNER_PREPARED), NOS);
	ADMIT(q, e_end(MGMT_OWNER_OK), NOS);
	EXPECT(q, q->fx.accept == ENG_M && !q->ws.o.differ);
	/* the model-driven part back to running */
	stage(q, S1, MGMT_OWNER_MDCLI_EDIT, ENG_M);
	ADMIT(q, e_edit(MGMT_OWNER_MDCLI_REPLACE, ENG_M, false), S1);
	ADMIT(q, e_done(ENG_M, true, false), S1);
	EXPECT(q, !q->ws.o.differ);
	/* a replace by other data is a change */
	ADMIT(q, e_edit(MGMT_OWNER_MDCLI_REPLACE, ENG_M, true), S1);
	ADMIT(q, e_done(ENG_M, true, false), S1);
	EXPECT(q, q->ws.o.differ == ENG_M);
	return !q->bad;
}

static bool seq_mark_failed_edit(struct seq *q)
{
	ready(q);
	ADMIT(q, e_edit(MGMT_OWNER_MDCLI_EDIT, ENG_M, false), S1);
	ADMIT(q, e_done(ENG_M, false, false), S1);
	EXPECT(q, q->fx.restore_backup == ENG_M && !q->ws.o.differ);
	stage(q, S1, MGMT_OWNER_MDCLI_EDIT, ENG_M);
	ADMIT(q, e_edit(MGMT_OWNER_MDCLI_EDIT, ENG_M, false), S1);
	ADMIT(q, e_done(ENG_M, false, false), S1);
	EXPECT(q, q->ws.o.differ == ENG_M);
	/* undone from its backup, the legacy part is as it was */
	ADMIT(q, e_edit(MGMT_OWNER_MDCLI_EDIT, ENG_M, false), S1);
	REFUSE(q, e_done(ENG_ALL, true, false), S1, OUT_OF_MASK);
	EXPECT(q, q->ws.o.differ == ENG_M);
	/* a classic command whose commit cannot start: running over the candidate */
	ADMIT(q, e_edit(MGMT_OWNER_VTY_ONE, ENG_L, false), S2);
	REFUSE(q, e_done(ENG_L, true, false), S2, NO_TXN);
	EXPECT(q, q->fx.restore_running == ENG_L && q->ws.o.differ == ENG_M);
	return !q->bad;
}

static bool seq_mark_equal(struct seq *q)
{
	ready(q);
	stage(q, S1, MGMT_OWNER_MDCLI_EDIT, ENG_M);
	ADMIT(q, e_clean(ENG_M), NOS);
	EXPECT(q, !q->ws.o.differ);
	/* during an op the mark stays: the op's end may change running */
	stage(q, S1, MGMT_OWNER_MDCLI_EDIT, ENG_M);
	native_locks(q, S2, LEG);
	stage(q, S2, MGMT_OWNER_NATIVE_EDIT, ENG_L);
	EXPECT(q, q->ws.o.differ == ENG_ALL);
	ADMIT(q, e_commit(MGMT_OWNER_NATIVE_APPLY, LEG, false), S2);
	ADMIT(q, e_clean(ENG_ALL), NOS);
	EXPECT(q, q->ws.o.differ == ENG_ALL);
	ADMIT(q, e_type(MGMT_OWNER_PREPARED), NOS);
	ADMIT(q, e_end(MGMT_OWNER_OK), NOS);
	EXPECT(q, q->ws.o.differ == ENG_M);
	ADMIT(q, e_clean(ENG_M), NOS);
	EXPECT(q, !q->ws.o.differ);
	/* nothing comes between an edit and its end */
	ADMIT(q, e_edit(MGMT_OWNER_MDCLI_EDIT, ENG_M, false), S1);
	REFUSE(q, e_clean(ENG_M), NOS, PROTOCOL);
	ADMIT(q, e_done(ENG_M, true, false), S1);
	EXPECT(q, q->ws.o.differ == ENG_M);
	return !q->bad;
}

static bool seq_mark_no_change_abort(struct seq *q)
{
	ready(q);
	stage(q, S1, MGMT_OWNER_MDCLI_EDIT, ENG_M);
	ADMIT(q, e_commit(MGMT_OWNER_MDCLI_COMMIT, 0, false), S1);
	ADMIT(q, e_end(MGMT_OWNER_NO_CHANGE), NOS);
	/* the commit compared what validation made of the candidate, not the candidate */
	EXPECT(q, q->ws.o.differ == ENG_M);
	ADMIT(q, e_clean(ENG_M), NOS);
	native_locks(q, S2, MD);
	stage(q, S2, MGMT_OWNER_NATIVE_EDIT, ENG_M);
	EXPECT(q, q->ws.o.differ == ENG_M);
	ADMIT(q, e_commit(MGMT_OWNER_NATIVE_ABORT, MD, false), S2);
	ADMIT(q, e_end(MGMT_OWNER_OK), NOS);
	EXPECT(q, q->fx.discard == ENG_M && !q->ws.o.differ);
	return !q->bad;
}

static const struct {
	const char *name;
	bool (*run)(struct seq *q);
} seqs[] = {
	{ "nothing comes between an edit and its end", seq_nothing_inside_an_edit },
	{ "the holder edits during its own commit", seq_holder_edit_during_commit },
	{ "a native session ends during its commit", seq_native_session_ends },
	{ "a native session unlocks during its commit", seq_native_unlock_during_commit },
	{ "a refused edit with commit keeps what others staged", seq_backup_keeps_others },
	{ "an abort puts running back", seq_abort },
	{ "a commit without change", seq_no_change },
	{ "init and commits exclude each other with two readers", seq_init_both_ways },
	{ "an empty first configuration", seq_empty_init },
	{ "a refusal, a lost backend and the timer", seq_refusal_loss_timer },
	{ "a dirty section is refused before its replace", seq_dirty_section },
	{ "a failed text refuses the section", seq_failed_text },
	{ "an empty text then the section", seq_empty_text },
	{ "the loader ends during its part's commit", seq_session_ends_in_section },
	{ "commits and edits wait for a file load", seq_commit_during_load },
	{ "terminate with every op outstanding", seq_terminate },
	{ "an unlock of another's cell is refused", seq_unlock_foreign },
	{ "an exclusive entry on a dirty candidate", seq_exclusive_on_dirty },
	{ "a classic batch without the candidate lock", seq_batch_without_lock },
	{ "an edit that changed another engine", seq_edit_out_of_mask },
	{ "a commit that cannot start", seq_commit_cannot_start },
	{ "an implicit command whose commit is not sent", seq_implicit_not_sent },
	{ "nothing before mgmtd's files are read", seq_read_guard },
	{ "a second lock and an unlock of a free cell", seq_lock_twice },
	{ "a failed load gives way to another load", seq_failed_load_gives_way },
	{ "the mark of an MD-CLI edit, its commit and a reset", seq_mark_commit_reset },
	{ "a failed edit leaves the mark as it was", seq_mark_failed_edit },
	{ "an equal candidate clears the mark outside an op", seq_mark_equal },
	{ "a commit without change keeps the mark, an abort clears it", seq_mark_no_change_abort },
};

/*
 * All three sessions with loads and first configurations together are too
 * many states for a unit program: the walk is split. Three sessions of the
 * native protocol and the MD-CLI without a load and without first
 * configurations, and two sessions with both.
 */
static const struct part parts[] = {
	{ "walk of three sessions without loads and init", NSLOT, false, false },
	{ "walk of two sessions with loads and init", 2, true, true },
};

int main(void)
{
	bool bad = false;

	setvbuf(stdout, NULL, _IOLBF, 0);
	make_events();
	for (unsigned int i = 0; i < sizeof(parts) / sizeof(parts[0]); i++)
		walk(&parts[i]);
	for (unsigned int i = 0; i < sizeof(seqs) / sizeof(seqs[0]); i++) {
		struct seq q;
		bool ok;

		seq_start(&q);
		ok = seqs[i].run(&q);
		printf("sequence %s: %s\n", seqs[i].name, ok ? "OK" : "failed");
		bad |= !ok;
	}
	return bad ? 1 : 0;
}
