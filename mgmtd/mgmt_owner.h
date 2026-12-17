// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Who may write what now in mgmtd's datastores.
 *
 * The owner decides two things for every operation on the candidate and
 * running: whether it is admitted, and which effects its end is entitled
 * to. Every writer asks it before it changes a datastore, tells it the end
 * of what it started, and does the effects of the answer, in their order.
 *
 * A cell is one engine's part of one datastore. A session holds a cell by
 * its LOCK or for the length of one operation. One commit runs at a time
 * (an "op"): no edit, lock or other commit is admitted on what it will
 * write until its end. The load of a configuration file reserves every
 * cell for its session from its begin to its exit. The first
 * configurations of backends hold running together while one of them reads
 * it ("init"). Until mgmtd's own files are read, nothing is admitted.
 *
 * The owner also keeps, per engine, whether the candidate may differ from
 * running: an edit that changed the engine sets it, what makes the
 * candidate running's (a commit's accept, an abort, a put-back of running,
 * a reset of the model-driven part) clears it, and so does CLEAN, which a
 * caller sends when an exact comparison found the trees equal. It is never
 * clear while the candidate holds a change, it may be set while it holds
 * none (an edit undone by the next one): a decision that needs the real
 * difference compares the trees when it is set.
 *
 * mgmt_owner_step() is the one transition: no allocation, no I/O, no
 * global state. The state has a fixed size, mgmt_owner_encode() packs it
 * into one key by its fields, so equal states have equal keys.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_MGMT_OWNER_H_
#define _FRR_MGMT_OWNER_H_

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum mgmt_owner_ds {
	MGMT_OWNER_CANDIDATE,
	MGMT_OWNER_RUNNING,
	MGMT_OWNER_DS_COUNT,
};

enum mgmt_owner_engine {
	MGMT_OWNER_LEGACY,
	MGMT_OWNER_MD,
	MGMT_OWNER_ENGINE_COUNT,
};

/* A set of engines */
#define MGMT_OWNER_ENGINE_BIT(e) (1u << (e))
#define MGMT_OWNER_ENGINES_ALL                                                                    \
	(MGMT_OWNER_ENGINE_BIT(MGMT_OWNER_LEGACY) | MGMT_OWNER_ENGINE_BIT(MGMT_OWNER_MD))

/* The cells, and a set of them */
#define MGMT_OWNER_CELLS	   (MGMT_OWNER_DS_COUNT * MGMT_OWNER_ENGINE_COUNT)
#define MGMT_OWNER_CELL(ds, e)	   ((ds) * MGMT_OWNER_ENGINE_COUNT + (e))
#define MGMT_OWNER_CELL_BIT(ds, e) (1u << MGMT_OWNER_CELL(ds, e))

/*
 * Where an operation comes from. The origin fixes the cells it needs, the
 * engines it writes and what a failure before its apply puts back.
 */
enum mgmt_owner_origin {
	MGMT_OWNER_ORIGIN_NONE,
	/* edits */
	MGMT_OWNER_NATIVE_EDIT,	       /* a native EDIT of the candidate */
	MGMT_OWNER_NATIVE_EDIT_COMMIT, /* a native EDIT with its commit, or of running */
	MGMT_OWNER_VTY_ONE,	       /* one classic command, committed at once */
	MGMT_OWNER_VTY_BATCH_EDIT,     /* a classic command staged for a later commit */
	MGMT_OWNER_MDCLI_EDIT,	       /* set, delete, merge, a discard of a path */
	MGMT_OWNER_MDCLI_REPLACE,      /* the whole model-driven part replaced or reset */
	/* commits */
	MGMT_OWNER_NATIVE_APPLY,
	MGMT_OWNER_NATIVE_VALIDATE,
	MGMT_OWNER_NATIVE_ABORT,
	MGMT_OWNER_MDCLI_COMMIT,
	MGMT_OWNER_MDCLI_VALIDATE,
	MGMT_OWNER_LOAD,	 /* a configuration load: both engines from a target of its own */
	MGMT_OWNER_LOAD_TEXT,	 /* the commit of the classic text of a load */
	MGMT_OWNER_LOAD_SECTION, /* the YANG section of a load, committed at once */
	MGMT_OWNER_ORIGIN_COUNT,
};

enum mgmt_owner_event_type {
	MGMT_OWNER_LOCK,
	MGMT_OWNER_UNLOCK,
	MGMT_OWNER_EDIT,      /* before an edit changes the candidate */
	MGMT_OWNER_EDIT_DONE, /* right after it, in the same event */
	MGMT_OWNER_COMMIT,    /* before a commit's transaction starts */
	MGMT_OWNER_PREPARED,  /* every reply due in the prepare came, the apply starts */
	MGMT_OWNER_END,	      /* the op ended */
	MGMT_OWNER_SESSION_END,
	MGMT_OWNER_INIT_BEGIN, /* a backend's first configuration reads running */
	MGMT_OWNER_INIT_END,
	MGMT_OWNER_READ_DONE, /* mgmtd's own files are read */
	MGMT_OWNER_TERMINATE,
	MGMT_OWNER_CLEAN,      /* an exact comparison found candidate and running equal */
	MGMT_OWNER_LOAD_BEGIN, /* a file load enters the configuration mode */
	MGMT_OWNER_TEXT_EMPTY, /* the load's text ended without a line to commit */
	MGMT_OWNER_LOAD_EXIT,  /* the load leaves the configuration mode */
	MGMT_OWNER_EVENT_COUNT,
};

enum mgmt_owner_result {
	MGMT_OWNER_RESULT_NONE,
	MGMT_OWNER_OK,
	MGMT_OWNER_NO_CHANGE,
	MGMT_OWNER_FAILED,
};

enum mgmt_owner_verdict {
	MGMT_OWNER_ADMIT,
	MGMT_OWNER_BUSY,    /* contention: holder says who has it */
	MGMT_OWNER_REFUSED, /* policy or a missing prerequisite: reason says which */
};

enum mgmt_owner_holder {
	MGMT_OWNER_HOLDER_NONE,
	MGMT_OWNER_HOLDER_SESSION, /* holder_id is the session */
	MGMT_OWNER_HOLDER_OP,	   /* holder_id is the op's transaction */
	MGMT_OWNER_HOLDER_INIT,	   /* the first configurations of backends */
	MGMT_OWNER_HOLDER_READ,	   /* mgmtd's own files are not read yet */
	MGMT_OWNER_HOLDER_LOAD,	   /* holder_id is the load's session */
};

enum mgmt_owner_reason {
	MGMT_OWNER_REASON_NONE,
	MGMT_OWNER_TERMINATING,
	MGMT_OWNER_PROTOCOL,	/* the event does not fit the state: a caller's fault */
	MGMT_OWNER_NOT_HELD,	/* the session does not hold a cell the operation needs */
	MGMT_OWNER_NOT_HOLDER,	/* UNLOCK of a cell another holds: the holder is named */
	MGMT_OWNER_OWN_OP,	/* the session's own commit runs: the op is named */
	MGMT_OWNER_DIRTY,	/* the candidate holds changes that are not committed */
	MGMT_OWNER_OUT_OF_MASK, /* the edit changed engines it was not admitted for */
	MGMT_OWNER_NO_TXN,	/* the commit has no transaction */
	MGMT_OWNER_IN_LOAD,	/* the session is a load, which admits only its parts */
	MGMT_OWNER_NO_LOAD,	/* a part of a load from a session without one */
	MGMT_OWNER_FAILED_LOAD, /* a part of a load that failed */
	MGMT_OWNER_LOAD_PHASE,	/* a part of a load out of its order */
	MGMT_OWNER_LOAD_EXISTS, /* a second load of the same session */
};

enum mgmt_owner_tell {
	MGMT_OWNER_TELL_NONE,
	MGMT_OWNER_TELL_REPLY, /* the result to the op's session */
	MGMT_OWNER_TELL_LOG,   /* the session is gone: the result to the log */
};

enum mgmt_owner_load_phase {
	MGMT_OWNER_LOAD_NONE,
	MGMT_OWNER_LOAD_OPEN,		/* the text's lines are staged */
	MGMT_OWNER_LOAD_TEXT_COMMIT,	/* the text's commit runs */
	MGMT_OWNER_LOAD_SECTION_READY,	/* the text is done, the section may come */
	MGMT_OWNER_LOAD_SECTION_COMMIT, /* the section's commit runs */
	MGMT_OWNER_LOAD_DONE,		/* both parts are done */
	MGMT_OWNER_LOAD_FAILED,		/* a part failed: no cell, no further part */
	MGMT_OWNER_LOAD_PHASE_COUNT,
};

struct mgmt_owner_event {
	enum mgmt_owner_event_type type;
	uint64_t session;
	/* COMMIT, EDIT_DONE of an edit with commit: 0 when none could be made */
	uint64_t txn;
	enum mgmt_owner_origin origin; /* EDIT, COMMIT */
	enum mgmt_owner_ds ds;	       /* LOCK, UNLOCK */
	enum mgmt_owner_engine engine; /* LOCK, UNLOCK, a native COMMIT */
	unsigned int engines;	       /* EDIT: the engines it may change, CLEAN: found equal */
	unsigned int dirty;	       /* EDIT: the engines whose candidate differs from running */
	/*
	 * EDIT_DONE: the engines whose candidate the edit changed, compared
	 * with the backup taken right before it. A failed edit that undid
	 * itself changed none.
	 */
	unsigned int changed;
	enum mgmt_owner_result result; /* END */
	bool destructive;	       /* EDIT: it replaces what the candidate holds */
	bool ok;		       /* EDIT_DONE: the edit succeeded */
	bool unlock;		       /* COMMIT of a native apply: a failure puts running back */
	bool complete;		       /* LOAD_EXIT: the loader declared the load complete */
	bool text_pending;	       /* LOAD_EXIT: lines of the text are staged, not committed */
};

/* No cell: an op or a state of mgmtd keeps the step out */
#define MGMT_OWNER_NO_CELL MGMT_OWNER_CELLS

struct mgmt_owner_answer {
	enum mgmt_owner_verdict verdict;
	/*
	 * Who keeps the step out, from the owner's record: on BUSY and on a
	 * refusal that names a holder. holder_id is the session or the op's
	 * transaction. holder_session is the session behind the holder (an
	 * op's own, 0 for mgmtd itself and for an op whose session is gone),
	 * holder_origin the op's origin, holder_cell the cell the step found
	 * held (MGMT_OWNER_NO_CELL when no cell keeps it out).
	 */
	enum mgmt_owner_holder holder;
	uint64_t holder_id;
	uint64_t holder_session;
	enum mgmt_owner_origin holder_origin;
	unsigned int holder_cell;
	enum mgmt_owner_reason reason;
	unsigned int engines; /* DIRTY: the engines of the candidate that differ from running */
};

/*
 * What the caller does, in this order. The data effects name engines: the
 * op's target into the candidate, the target becomes running, running over
 * the candidate after an abort, the edit's backup over the candidate,
 * running over the candidate after a failure. The cells are those the step
 * took and released (the owner's state has them already).
 */
struct mgmt_owner_effects {
	unsigned int accept;
	bool set_running;
	unsigned int discard;
	unsigned int restore_backup;
	unsigned int restore_running;
	unsigned int taken;
	unsigned int released;
	enum mgmt_owner_tell tell;
	enum mgmt_owner_result result;
	uint64_t tell_session;
	uint64_t tell_txn;
	bool load_failed; /* the load's reservation is released, its parts refused */
	bool load_ended;  /* to the startup gate, once per load */
	bool load_complete;
	uint64_t load_session;
};

struct mgmt_owner_op {
	uint64_t txn; /* 0: no op */
	uint64_t session;
	enum mgmt_owner_origin origin;
	unsigned int engines;
	unsigned int take; /* the cells taken for it, released at its end */
	bool applying;
	bool gone; /* its session ended: the result goes to the log */
	bool unlock;
};

struct mgmt_owner_edit {
	uint64_t session; /* 0: no edit open */
	enum mgmt_owner_origin origin;
	unsigned int engines;
	unsigned int take;
	bool destructive;
};

struct mgmt_owner_load {
	enum mgmt_owner_load_phase phase;
	uint64_t session;
	bool orphan; /* it ends when its part's commit ends */
};

struct mgmt_owner {
	uint64_t cell[MGMT_OWNER_CELLS]; /* the holding session, 0 free */
	struct mgmt_owner_load load;
	struct mgmt_owner_op op;
	struct mgmt_owner_edit edit;
	unsigned int init_readers;
	bool reading;
	bool terminating;
	unsigned int differ; /* engines whose candidate may differ from running */
};

/* The session ids and the transaction id a key can name */
struct mgmt_owner_domain {
	const uint64_t *sessions;
	unsigned int nsessions; /* at most 7 */
	uint64_t txn;
};

/* Nothing held, mgmtd's own files not read yet */
extern void mgmt_owner_init(struct mgmt_owner *owner);

extern void mgmt_owner_step(struct mgmt_owner *owner, const struct mgmt_owner_event *event,
			    struct mgmt_owner_answer *answer, struct mgmt_owner_effects *effects);

/* false when the state names an id outside the domain */
extern bool mgmt_owner_encode(const struct mgmt_owner *owner,
			      const struct mgmt_owner_domain *domain, uint64_t *key);
extern bool mgmt_owner_decode(uint64_t key, const struct mgmt_owner_domain *domain,
			      struct mgmt_owner *owner);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_MGMT_OWNER_H_ */
