// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Who may write what now in mgmtd's datastores, see mgmt_owner.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <limits.h>
#include <string.h>

#include "mgmtd/mgmt_owner.h"

#define ENG_L	    MGMT_OWNER_ENGINE_BIT(MGMT_OWNER_LEGACY)
#define ENG_M	    MGMT_OWNER_ENGINE_BIT(MGMT_OWNER_MD)
#define DS_CAND	    (1u << MGMT_OWNER_CANDIDATE)
#define DS_RUN	    (1u << MGMT_OWNER_RUNNING)
#define CELL_BIT(c) (1u << (c))
#define ALL_CELLS   (CELL_BIT(MGMT_OWNER_CELLS) - 1)

enum kind {
	KIND_NONE,
	KIND_EDIT,     /* changes the candidate, commits nothing */
	KIND_APPLY,    /* commits into running */
	KIND_VALIDATE, /* checks the candidate */
	KIND_ABORT,    /* puts running back over the candidate */
};

/* What a failure before the apply puts back */
enum restore {
	RESTORE_KEEP,	   /* nothing: the candidate keeps what it staged */
	RESTORE_BACKUP,	   /* the candidate as it was before the operation's edit */
	RESTORE_RUNNING,   /* running over the candidate */
	RESTORE_IF_UNLOCK, /* running over the candidate when the commit asks for it */
};

struct origin_rule {
	enum kind kind;
	bool asked_by_edit;
	bool native;
	unsigned int engines; /* 0: the event names them */
	unsigned int takes;   /* the datastores whose free cells it takes */
	enum restore restore;
	bool clean; /* refused while the candidate holds changes that are not committed */
};

static const struct origin_rule rules[MGMT_OWNER_ORIGIN_COUNT] = {
	[MGMT_OWNER_NATIVE_EDIT] = { KIND_EDIT, true, true, 0, DS_CAND, RESTORE_KEEP, false },
	[MGMT_OWNER_NATIVE_EDIT_COMMIT] = { KIND_APPLY, true, true, 0, DS_CAND | DS_RUN,
					    RESTORE_BACKUP, false },
	[MGMT_OWNER_VTY_ONE] = { KIND_APPLY, true, false, ENG_L, DS_CAND | DS_RUN, RESTORE_RUNNING,
				 false },
	[MGMT_OWNER_VTY_BATCH_EDIT] = { KIND_EDIT, true, false, ENG_L, 0, RESTORE_KEEP, false },
	[MGMT_OWNER_MDCLI_EDIT] = { KIND_EDIT, true, false, ENG_M, 0, RESTORE_KEEP, false },
	[MGMT_OWNER_MDCLI_REPLACE] = { KIND_EDIT, true, false, ENG_M, 0, RESTORE_KEEP, false },
	[MGMT_OWNER_NATIVE_APPLY] = { KIND_APPLY, false, true, 0, 0, RESTORE_IF_UNLOCK, false },
	[MGMT_OWNER_NATIVE_VALIDATE] = { KIND_VALIDATE, false, true, 0, 0, RESTORE_KEEP, false },
	[MGMT_OWNER_NATIVE_ABORT] = { KIND_ABORT, false, true, 0, 0, RESTORE_KEEP, false },
	[MGMT_OWNER_MDCLI_COMMIT] = { KIND_APPLY, false, false, ENG_M, DS_CAND | DS_RUN,
				      RESTORE_KEEP, false },
	[MGMT_OWNER_MDCLI_VALIDATE] = { KIND_VALIDATE, false, false, ENG_M, DS_CAND | DS_RUN,
					RESTORE_KEEP, false },
	/* its target is its own: a failure puts nothing back */
	[MGMT_OWNER_LOAD] = { KIND_APPLY, false, false, ENG_L | ENG_M, DS_CAND | DS_RUN,
			      RESTORE_KEEP, true },
};

static bool origin_valid(enum mgmt_owner_origin origin)
{
	return origin > MGMT_OWNER_ORIGIN_NONE && origin < MGMT_OWNER_ORIGIN_COUNT;
}

static unsigned int cells_of(unsigned int datastores, unsigned int engines)
{
	unsigned int cells = 0;

	for (unsigned int ds = 0; ds < MGMT_OWNER_DS_COUNT; ds++)
		for (unsigned int e = 0; e < MGMT_OWNER_ENGINE_COUNT; e++)
			if ((datastores & (1u << ds)) && (engines & MGMT_OWNER_ENGINE_BIT(e)))
				cells |= MGMT_OWNER_CELL_BIT(ds, e);
	return cells;
}

static bool cell_is_running(unsigned int c)
{
	return c / MGMT_OWNER_ENGINE_COUNT == MGMT_OWNER_RUNNING;
}

static unsigned int engine_count(unsigned int engines)
{
	return !!(engines & ENG_L) + !!(engines & ENG_M);
}

static bool op_of(const struct mgmt_owner *o, uint64_t session)
{
	return o->op.txn && !o->op.gone && o->op.session == session;
}

/* The holder that keeps a step out, named from the record: cell is the one found held */
static void name_holder(const struct mgmt_owner *o, struct mgmt_owner_answer *ans,
			enum mgmt_owner_holder holder, uint64_t id, unsigned int cell)
{
	ans->holder = holder;
	ans->holder_id = id;
	ans->holder_cell = cell;
	switch (holder) {
	case MGMT_OWNER_HOLDER_SESSION:
		ans->holder_session = id;
		break;
	case MGMT_OWNER_HOLDER_OP:
		ans->holder_session = o->op.gone ? 0 : o->op.session;
		ans->holder_origin = o->op.origin;
		break;
	case MGMT_OWNER_HOLDER_NONE:
	case MGMT_OWNER_HOLDER_INIT:
	case MGMT_OWNER_HOLDER_READ:
		break;
	}
}

static void busy(const struct mgmt_owner *o, struct mgmt_owner_answer *ans,
		 enum mgmt_owner_holder holder, uint64_t id, unsigned int cell)
{
	ans->verdict = MGMT_OWNER_BUSY;
	name_holder(o, ans, holder, id, cell);
}

static void refuse(struct mgmt_owner_answer *ans, enum mgmt_owner_reason reason)
{
	ans->verdict = MGMT_OWNER_REFUSED;
	ans->reason = reason;
}

static void refuse_naming(const struct mgmt_owner *o, struct mgmt_owner_answer *ans,
			  enum mgmt_owner_reason reason, enum mgmt_owner_holder holder,
			  uint64_t id, unsigned int cell)
{
	refuse(ans, reason);
	name_holder(o, ans, holder, id, cell);
}

/* Who keeps session from cell c, but the op: false when nobody does */
static bool cell_contended(const struct mgmt_owner *o, uint64_t session, unsigned int c,
			   struct mgmt_owner_answer *ans)
{
	if (o->cell[c] && o->cell[c] != session) {
		busy(o, ans, MGMT_OWNER_HOLDER_SESSION, o->cell[c], c);
		return true;
	}
	if (cell_is_running(c) && o->init_readers) {
		busy(o, ans, MGMT_OWNER_HOLDER_INIT, 0, c);
		return true;
	}
	return false;
}

/* The op keeps session out: busy on another's op, refused on its own */
static void op_contended(const struct mgmt_owner *o, uint64_t session,
			 struct mgmt_owner_answer *ans)
{
	if (op_of(o, session))
		refuse_naming(o, ans, MGMT_OWNER_OWN_OP, MGMT_OWNER_HOLDER_OP, o->op.txn,
			      MGMT_OWNER_NO_CELL);
	else
		busy(o, ans, MGMT_OWNER_HOLDER_OP, o->op.txn, MGMT_OWNER_NO_CELL);
}

static void take_cells(struct mgmt_owner *o, uint64_t session, unsigned int cells,
		       struct mgmt_owner_effects *fx)
{
	for (unsigned int c = 0; c < MGMT_OWNER_CELLS; c++)
		if (cells & CELL_BIT(c))
			o->cell[c] = session;
	fx->taken |= cells;
}

/* Of cells, those session still holds become free */
static void release_cells(struct mgmt_owner *o, uint64_t session, unsigned int cells,
			  struct mgmt_owner_effects *fx)
{
	for (unsigned int c = 0; c < MGMT_OWNER_CELLS; c++)
		if ((cells & CELL_BIT(c)) && o->cell[c] == session) {
			o->cell[c] = 0;
			fx->released |= CELL_BIT(c);
		}
}

/* What a failure before the apply of an operation of origin puts back */
static void restore_by_policy(enum mgmt_owner_origin origin, unsigned int engines, bool unlock,
			      struct mgmt_owner_effects *fx)
{
	switch (rules[origin].restore) {
	case RESTORE_BACKUP:
		fx->restore_backup |= engines;
		break;
	case RESTORE_RUNNING:
		fx->restore_running |= engines;
		break;
	case RESTORE_IF_UNLOCK:
		if (unlock)
			fx->restore_running |= engines;
		break;
	case RESTORE_KEEP:
		break;
	}
}

/* The engines whose candidate cell session holds */
static unsigned int candidate_held(const struct mgmt_owner *o, uint64_t session,
				   unsigned int engines)
{
	unsigned int held = 0;

	for (unsigned int e = 0; e < MGMT_OWNER_ENGINE_COUNT; e++) {
		if (!(engines & MGMT_OWNER_ENGINE_BIT(e)))
			continue;
		if (o->cell[MGMT_OWNER_CELL(MGMT_OWNER_CANDIDATE, e)] == session)
			held |= MGMT_OWNER_ENGINE_BIT(e);
	}
	return held;
}

static void step_lock(struct mgmt_owner *o, const struct mgmt_owner_event *ev,
		      struct mgmt_owner_answer *ans, struct mgmt_owner_effects *fx)
{
	unsigned int c = MGMT_OWNER_CELL(ev->ds, ev->engine);

	if (o->terminating) {
		refuse(ans, MGMT_OWNER_TERMINATING);
		return;
	}
	if (o->reading) {
		busy(o, ans, MGMT_OWNER_HOLDER_READ, 0, MGMT_OWNER_NO_CELL);
		return;
	}
	/* a second LOCK by the holder succeeds and changes nothing */
	if (o->cell[c] == ev->session)
		return;
	if (cell_contended(o, ev->session, c, ans))
		return;
	if (o->op.txn) {
		op_contended(o, ev->session, ans);
		return;
	}
	take_cells(o, ev->session, CELL_BIT(c), fx);
}

static void step_unlock(struct mgmt_owner *o, const struct mgmt_owner_event *ev,
			struct mgmt_owner_answer *ans, struct mgmt_owner_effects *fx)
{
	unsigned int c = MGMT_OWNER_CELL(ev->ds, ev->engine);

	if (o->cell[c] == ev->session) {
		release_cells(o, ev->session, CELL_BIT(c), fx);
		return;
	}
	if (o->cell[c])
		refuse_naming(o, ans, MGMT_OWNER_NOT_HOLDER, MGMT_OWNER_HOLDER_SESSION, o->cell[c],
			      c);
	else if (cell_is_running(c) && o->init_readers)
		refuse_naming(o, ans, MGMT_OWNER_NOT_HOLDER, MGMT_OWNER_HOLDER_INIT, 0, c);
	/* a free cell: nothing changes */
}

static void open_edit(struct mgmt_owner *o, const struct mgmt_owner_event *ev,
		      unsigned int engines, unsigned int take, struct mgmt_owner_effects *fx)
{
	take_cells(o, ev->session, take, fx);
	o->edit.session = ev->session;
	o->edit.origin = ev->origin;
	o->edit.engines = engines;
	o->edit.take = take;
	o->edit.destructive = ev->destructive;
}

static void step_edit(struct mgmt_owner *o, const struct mgmt_owner_event *ev,
		      struct mgmt_owner_answer *ans, struct mgmt_owner_effects *fx)
{
	const struct origin_rule *r;
	unsigned int need, take = 0;
	bool commits;

	if (!origin_valid(ev->origin) || !rules[ev->origin].asked_by_edit || !ev->engines ||
	    (ev->engines & ~MGMT_OWNER_ENGINES_ALL) ||
	    (rules[ev->origin].engines && ev->engines != rules[ev->origin].engines)) {
		refuse(ans, MGMT_OWNER_PROTOCOL);
		return;
	}
	r = &rules[ev->origin];
	commits = r->kind == KIND_APPLY;

	if (o->terminating) {
		refuse(ans, MGMT_OWNER_TERMINATING);
		return;
	}
	if (o->reading) {
		busy(o, ans, MGMT_OWNER_HOLDER_READ, 0, MGMT_OWNER_NO_CELL);
		return;
	}
	if (ev->destructive && (ev->dirty & ENG_M)) {
		refuse(ans, MGMT_OWNER_DIRTY);
		ans->engines = ENG_M;
		return;
	}
	if (commits && o->init_readers) {
		busy(o, ans, MGMT_OWNER_HOLDER_INIT, 0, MGMT_OWNER_NO_CELL);
		return;
	}
	if (commits && o->op.txn) {
		op_contended(o, ev->session, ans);
		return;
	}

	need = cells_of(DS_CAND | (commits ? DS_RUN : 0), ev->engines);
	for (unsigned int c = 0; c < MGMT_OWNER_CELLS; c++) {
		if (!(need & CELL_BIT(c)) || o->cell[c] == ev->session)
			continue;
		if (cell_contended(o, ev->session, c, ans))
			return;
		/* a staged classic line needs the lock its commit needs */
		if (ev->origin == MGMT_OWNER_VTY_BATCH_EDIT) {
			refuse(ans, MGMT_OWNER_NOT_HELD);
			return;
		}
		take |= CELL_BIT(c);
	}
	/* the running op's engines take no edit until its end */
	if (!commits && o->op.txn && (o->op.engines & ev->engines)) {
		op_contended(o, ev->session, ans);
		return;
	}
	/* the MD-CLI changes the shared candidate without its cell */
	open_edit(o, ev, ev->engines, (r->takes & DS_CAND) ? take : 0, fx);
}

static void start_op(struct mgmt_owner *o, uint64_t session, uint64_t txn,
		     enum mgmt_owner_origin origin, unsigned int engines, unsigned int take,
		     bool unlock)
{
	o->op.txn = txn;
	o->op.session = session;
	o->op.origin = origin;
	o->op.engines = engines;
	o->op.take = take;
	o->op.applying = false;
	o->op.gone = false;
	o->op.unlock = unlock;
}

static void step_edit_done(struct mgmt_owner *o, const struct mgmt_owner_event *ev,
			   struct mgmt_owner_answer *ans, struct mgmt_owner_effects *fx)
{
	struct mgmt_owner_edit edit = o->edit;
	const struct origin_rule *r;
	unsigned int engines;

	if (!edit.session || edit.session != ev->session) {
		refuse(ans, MGMT_OWNER_PROTOCOL);
		return;
	}
	memset(&o->edit, 0, sizeof(o->edit));
	r = &rules[edit.origin];

	/*
	 * A failed edit, and one that changed more than it was admitted for,
	 * is undone from the backup taken right before it: the engines it
	 * changed. A failed edit that undid itself changed none, its caller
	 * needs no backup.
	 */
	if (!ev->ok || (ev->changed & ~edit.engines)) {
		if (ev->ok)
			refuse(ans, MGMT_OWNER_OUT_OF_MASK);
		fx->restore_backup = ev->changed & MGMT_OWNER_ENGINES_ALL;
		release_cells(o, edit.session, edit.take, fx);
		return;
	}
	if (r->kind != KIND_APPLY) {
		release_cells(o, edit.session, edit.take, fx);
		return;
	}

	/* an edit of the root commits the engines it changed */
	engines = engine_count(edit.engines) == 1 ? edit.engines : ev->changed;
	if (!ev->txn) {
		refuse(ans, MGMT_OWNER_NO_TXN);
		restore_by_policy(edit.origin, engines, false, fx);
		release_cells(o, edit.session, edit.take, fx);
		return;
	}
	start_op(o, edit.session, ev->txn, edit.origin, engines, edit.take, false);
}

/*
 * A refused commit puts back by its origin what the session's candidate
 * cells hold, but nothing the running op writes: that waits for its end.
 */
static void refuse_commit(const struct mgmt_owner *o, const struct mgmt_owner_event *ev,
			  unsigned int engines, struct mgmt_owner_effects *fx)
{
	if (o->op.txn)
		engines &= ~o->op.engines;
	restore_by_policy(ev->origin, candidate_held(o, ev->session, engines), ev->unlock, fx);
}

static void step_commit(struct mgmt_owner *o, const struct mgmt_owner_event *ev,
			struct mgmt_owner_answer *ans, struct mgmt_owner_effects *fx)
{
	const struct origin_rule *r;
	unsigned int engines, need, datastores, take = 0;

	if (!origin_valid(ev->origin) || rules[ev->origin].asked_by_edit ||
	    ev->engine >= MGMT_OWNER_ENGINE_COUNT) {
		refuse(ans, MGMT_OWNER_PROTOCOL);
		return;
	}
	r = &rules[ev->origin];
	engines = r->engines ? r->engines : MGMT_OWNER_ENGINE_BIT(ev->engine);

	if (o->terminating) {
		refuse(ans, MGMT_OWNER_TERMINATING);
		return;
	}
	if (o->reading) {
		busy(o, ans, MGMT_OWNER_HOLDER_READ, 0, MGMT_OWNER_NO_CELL);
		refuse_commit(o, ev, engines, fx);
		return;
	}
	if (o->init_readers) {
		busy(o, ans, MGMT_OWNER_HOLDER_INIT, 0, MGMT_OWNER_NO_CELL);
		refuse_commit(o, ev, engines, fx);
		return;
	}
	if (o->op.txn) {
		op_contended(o, ev->session, ans);
		refuse_commit(o, ev, engines, fx);
		return;
	}

	/* a native commit needs the session's own locks, the MD-CLI takes free ones */
	if (r->native)
		datastores = DS_CAND | (r->kind == KIND_VALIDATE ? 0 : DS_RUN);
	else
		datastores = r->takes;
	need = cells_of(datastores, engines);
	for (unsigned int c = 0; c < MGMT_OWNER_CELLS; c++) {
		if (!(need & CELL_BIT(c)) || o->cell[c] == ev->session)
			continue;
		if (r->native) {
			refuse(ans, MGMT_OWNER_NOT_HELD);
			refuse_commit(o, ev, engines, fx);
			return;
		}
		if (cell_contended(o, ev->session, c, ans)) {
			refuse_commit(o, ev, engines, fx);
			return;
		}
		take |= CELL_BIT(c);
	}
	/*
	 * A load commits its own target over the candidate's engines: changes
	 * staged there and not committed would be lost. It holds nothing, so
	 * nobody is named but the engines.
	 */
	if (r->clean && (ev->dirty & engines)) {
		refuse(ans, MGMT_OWNER_DIRTY);
		ans->engines = ev->dirty & engines;
		return;
	}
	if (!ev->txn) {
		refuse(ans, MGMT_OWNER_NO_TXN);
		refuse_commit(o, ev, engines, fx);
		return;
	}
	take_cells(o, ev->session, take, fx);
	start_op(o, ev->session, ev->txn, ev->origin, engines, take,
		 ev->origin == MGMT_OWNER_NATIVE_APPLY && ev->unlock);
}

static void step_prepared(struct mgmt_owner *o, struct mgmt_owner_answer *ans)
{
	if (!o->op.txn || rules[o->op.origin].kind != KIND_APPLY || o->op.applying) {
		refuse(ans, MGMT_OWNER_PROTOCOL);
		return;
	}
	o->op.applying = true;
}

/* The data effects of the op's end, by its origin, result and phase */
static void end_data(const struct mgmt_owner_op *op, enum mgmt_owner_result result,
		     struct mgmt_owner_effects *fx)
{
	switch (rules[op->origin].kind) {
	case KIND_APPLY:
		/* once the apply started, its target is what running is */
		if (op->applying) {
			fx->accept = op->engines;
			fx->set_running = true;
		} else if (result == MGMT_OWNER_FAILED) {
			restore_by_policy(op->origin, op->engines, op->unlock, fx);
		} else if (result == MGMT_OWNER_NO_CHANGE) {
			/* running over the candidate: no flag or default left to differ */
			fx->discard = op->engines;
		}
		break;
	case KIND_ABORT:
		if (result == MGMT_OWNER_OK)
			fx->discard = op->engines;
		break;
	case KIND_VALIDATE:
	case KIND_EDIT:
	case KIND_NONE:
		break;
	}
}

static void step_end(struct mgmt_owner *o, const struct mgmt_owner_event *ev,
		     struct mgmt_owner_answer *ans, struct mgmt_owner_effects *fx)
{
	struct mgmt_owner_op op = o->op;

	if (!op.txn || ev->result < MGMT_OWNER_OK || ev->result > MGMT_OWNER_FAILED ||
	    (rules[op.origin].kind == KIND_APPLY && !op.applying && ev->result == MGMT_OWNER_OK)) {
		refuse(ans, MGMT_OWNER_PROTOCOL);
		return;
	}
	memset(&o->op, 0, sizeof(o->op));

	if (!o->terminating)
		end_data(&op, ev->result, fx);
	release_cells(o, op.session, op.take, fx);
	fx->tell = op.gone ? MGMT_OWNER_TELL_LOG : MGMT_OWNER_TELL_REPLY;
	fx->result = ev->result;
	fx->tell_session = op.session;
	fx->tell_txn = op.txn;
}

static void step_session_end(struct mgmt_owner *o, const struct mgmt_owner_event *ev,
			     struct mgmt_owner_effects *fx)
{
	release_cells(o, ev->session, ALL_CELLS, fx);
	/* its op goes on, its result goes to the log */
	if (o->op.txn && o->op.session == ev->session)
		o->op.gone = true;
}

static void step_init_begin(struct mgmt_owner *o, struct mgmt_owner_answer *ans)
{
	if (o->terminating) {
		refuse(ans, MGMT_OWNER_TERMINATING);
		return;
	}
	if (o->reading) {
		busy(o, ans, MGMT_OWNER_HOLDER_READ, 0, MGMT_OWNER_NO_CELL);
		return;
	}
	/* another first configuration joins the readers */
	if (o->init_readers) {
		if (o->init_readers == UINT_MAX)
			refuse(ans, MGMT_OWNER_PROTOCOL);
		else
			o->init_readers++;
		return;
	}
	for (unsigned int e = 0; e < MGMT_OWNER_ENGINE_COUNT; e++) {
		uint64_t holder = o->cell[MGMT_OWNER_CELL(MGMT_OWNER_RUNNING, e)];

		if (holder) {
			busy(o, ans, MGMT_OWNER_HOLDER_SESSION, holder,
			     MGMT_OWNER_CELL(MGMT_OWNER_RUNNING, e));
			return;
		}
	}
	if (o->op.txn) {
		busy(o, ans, MGMT_OWNER_HOLDER_OP, o->op.txn, MGMT_OWNER_NO_CELL);
		return;
	}
	o->init_readers = 1;
}

static bool needs_session(enum mgmt_owner_event_type type)
{
	switch (type) {
	case MGMT_OWNER_LOCK:
	case MGMT_OWNER_UNLOCK:
	case MGMT_OWNER_EDIT:
	case MGMT_OWNER_EDIT_DONE:
	case MGMT_OWNER_COMMIT:
	case MGMT_OWNER_SESSION_END:
		return true;
	case MGMT_OWNER_PREPARED:
	case MGMT_OWNER_END:
	case MGMT_OWNER_INIT_BEGIN:
	case MGMT_OWNER_INIT_END:
	case MGMT_OWNER_READ_DONE:
	case MGMT_OWNER_TERMINATE:
	case MGMT_OWNER_CLEAN:
	case MGMT_OWNER_EVENT_COUNT:
		break;
	}
	return false;
}

/*
 * The engines whose candidate may differ from running after the step. An
 * edit's end marks what it changed; a reset of the model-driven part
 * outside an op makes it running's. Outside an op a comparison that found
 * the trees equal clears; during one the op's end may still change
 * running, so the mark waits for it. Every effect that copies running or
 * the op's target over the candidate clears; a backup put back leaves the
 * mark as it was before the edit, which no step between them changed.
 */
static void keep_mark(struct mgmt_owner *o, const struct mgmt_owner_edit *edit, bool op_before,
		      const struct mgmt_owner_event *ev, const struct mgmt_owner_answer *ans,
		      const struct mgmt_owner_effects *fx)
{
	unsigned int mark = o->differ;
	unsigned int changed = ev->changed & MGMT_OWNER_ENGINES_ALL;

	if (ev->type == MGMT_OWNER_EDIT_DONE && edit->session == ev->session &&
	    ans->verdict == MGMT_OWNER_ADMIT && ev->ok) {
		if (edit->origin == MGMT_OWNER_MDCLI_REPLACE && !edit->destructive && !op_before)
			mark &= ~changed;
		else
			mark |= changed;
	}
	if (ev->type == MGMT_OWNER_CLEAN && !op_before)
		mark &= ~ev->engines;
	mark &= ~(fx->accept | fx->discard | fx->restore_running);
	o->differ = mark & MGMT_OWNER_ENGINES_ALL;
}

void mgmt_owner_init(struct mgmt_owner *o)
{
	memset(o, 0, sizeof(*o));
	o->reading = true;
}

void mgmt_owner_step(struct mgmt_owner *o, const struct mgmt_owner_event *ev,
		     struct mgmt_owner_answer *ans, struct mgmt_owner_effects *fx)
{
	struct mgmt_owner_edit edit = o->edit;
	bool op_before = o->op.txn != 0;

	memset(ans, 0, sizeof(*ans));
	ans->holder_cell = MGMT_OWNER_NO_CELL;
	memset(fx, 0, sizeof(*fx));

	/* an edit and its end are one event of the caller: nothing comes between */
	if ((o->edit.session && ev->type != MGMT_OWNER_EDIT_DONE) ||
	    (needs_session(ev->type) && !ev->session) ||
	    ((ev->type == MGMT_OWNER_LOCK || ev->type == MGMT_OWNER_UNLOCK) &&
	     (ev->ds >= MGMT_OWNER_DS_COUNT || ev->engine >= MGMT_OWNER_ENGINE_COUNT))) {
		refuse(ans, MGMT_OWNER_PROTOCOL);
		return;
	}

	switch (ev->type) {
	case MGMT_OWNER_LOCK:
		step_lock(o, ev, ans, fx);
		break;
	case MGMT_OWNER_UNLOCK:
		step_unlock(o, ev, ans, fx);
		break;
	case MGMT_OWNER_EDIT:
		step_edit(o, ev, ans, fx);
		break;
	case MGMT_OWNER_EDIT_DONE:
		step_edit_done(o, ev, ans, fx);
		break;
	case MGMT_OWNER_COMMIT:
		step_commit(o, ev, ans, fx);
		break;
	case MGMT_OWNER_PREPARED:
		step_prepared(o, ans);
		break;
	case MGMT_OWNER_END:
		step_end(o, ev, ans, fx);
		break;
	case MGMT_OWNER_SESSION_END:
		step_session_end(o, ev, fx);
		break;
	case MGMT_OWNER_INIT_BEGIN:
		step_init_begin(o, ans);
		break;
	case MGMT_OWNER_INIT_END:
		if (o->init_readers)
			o->init_readers--;
		else
			refuse(ans, MGMT_OWNER_PROTOCOL);
		break;
	case MGMT_OWNER_READ_DONE:
		o->reading = false;
		break;
	case MGMT_OWNER_TERMINATE:
		o->terminating = true;
		break;
	case MGMT_OWNER_CLEAN:
		break;
	case MGMT_OWNER_EVENT_COUNT:
	default:
		refuse(ans, MGMT_OWNER_PROTOCOL);
		return;
	}
	keep_mark(o, &edit, op_before, ev, ans, fx);
}

/*
 * The key: every field at a fixed place, the ids as their place in the
 * domain (0 for none), so that no padding and no id outside it reach it.
 */
struct packer {
	uint64_t key;
	unsigned int at;
	bool fits;
};

static void put(struct packer *p, uint64_t value, unsigned int width)
{
	if (value >= (1ull << width) || p->at + width > 64) {
		p->fits = false;
		return;
	}
	p->key |= value << p->at;
	p->at += width;
}

static uint64_t get(struct packer *p, unsigned int width)
{
	uint64_t value = (p->key >> p->at) & ((1ull << width) - 1);

	p->at += width;
	return value;
}

#define ID_BITS 3

static uint64_t id_place(uint64_t id, const struct mgmt_owner_domain *d, struct packer *p)
{
	if (!id)
		return 0;
	for (unsigned int i = 0; i < d->nsessions; i++)
		if (d->sessions[i] == id)
			return i + 1;
	p->fits = false;
	return 0;
}

static bool id_at(uint64_t place, const struct mgmt_owner_domain *d, uint64_t *id)
{
	if (place > d->nsessions)
		return false;
	*id = place ? d->sessions[place - 1] : 0;
	return true;
}

bool mgmt_owner_encode(const struct mgmt_owner *o, const struct mgmt_owner_domain *d, uint64_t *key)
{
	struct packer p = { .fits = d->nsessions < (1u << ID_BITS) };

	for (unsigned int c = 0; c < MGMT_OWNER_CELLS; c++)
		put(&p, id_place(o->cell[c], d, &p), ID_BITS);
	if (o->op.txn && o->op.txn != d->txn)
		p.fits = false;
	put(&p, !!o->op.txn, 1);
	put(&p, id_place(o->op.session, d, &p), ID_BITS);
	put(&p, o->op.origin, 4);
	put(&p, o->op.engines, 2);
	put(&p, o->op.take, 4);
	put(&p, o->op.applying, 1);
	put(&p, o->op.gone, 1);
	put(&p, o->op.unlock, 1);
	put(&p, id_place(o->edit.session, d, &p), ID_BITS);
	put(&p, o->edit.origin, 4);
	put(&p, o->edit.engines, 2);
	put(&p, o->edit.take, 4);
	put(&p, o->edit.destructive, 1);
	put(&p, o->init_readers, 2);
	put(&p, o->reading, 1);
	put(&p, o->terminating, 1);
	put(&p, o->differ, 2);
	*key = p.key;
	return p.fits;
}

bool mgmt_owner_decode(uint64_t key, const struct mgmt_owner_domain *d, struct mgmt_owner *o)
{
	struct packer p = { .key = key };
	bool fits = d->nsessions < (1u << ID_BITS);

	memset(o, 0, sizeof(*o));
	for (unsigned int c = 0; c < MGMT_OWNER_CELLS; c++)
		fits &= id_at(get(&p, ID_BITS), d, &o->cell[c]);
	o->op.txn = get(&p, 1) ? d->txn : 0;
	fits &= id_at(get(&p, ID_BITS), d, &o->op.session);
	o->op.origin = get(&p, 4);
	o->op.engines = get(&p, 2);
	o->op.take = get(&p, 4);
	o->op.applying = get(&p, 1);
	o->op.gone = get(&p, 1);
	o->op.unlock = get(&p, 1);
	fits &= id_at(get(&p, ID_BITS), d, &o->edit.session);
	o->edit.origin = get(&p, 4);
	o->edit.engines = get(&p, 2);
	o->edit.take = get(&p, 4);
	o->edit.destructive = get(&p, 1);
	o->init_readers = get(&p, 2);
	o->reading = get(&p, 1);
	o->terminating = get(&p, 1);
	o->differ = get(&p, 2);
	return fits && o->op.origin < MGMT_OWNER_ORIGIN_COUNT &&
	       o->edit.origin < MGMT_OWNER_ORIGIN_COUNT;
}
