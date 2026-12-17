// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What mgmtd does with a backend's reply to a configuration transaction:
 * the decision alone, without I/O, over what mgmtd knows of the
 * transaction when the reply is read (mgmtd/mgmt_txn_cfg.c gathers it and
 * acts on the answer).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_MGMTD_BE_REPLY_H_
#define _FRR_MGMTD_BE_REPLY_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* The messages a backend sends about a configuration transaction. */
enum mgmt_be_reply_kind {
	/* CFG_REPLY: it validated and prepared the CFG_REQ */
	MGMT_BE_REPLY_CFG,
	/* ERROR without a request id: it refused the CFG_REQ */
	MGMT_BE_REPLY_CFG_ERROR,
	/* CFG_APPLY_REPLY: it applied the CFG_APPLY_REQ */
	MGMT_BE_REPLY_APPLY,
};

/* What mgmtd holds under the reply's transaction id, for this backend. */
enum mgmt_be_reply_txn {
	/* no transaction */
	MGMT_BE_REPLY_TXN_NONE,
	/* a transaction that is no commit, or a commit without the backend */
	MGMT_BE_REPLY_TXN_OTHER,
	/* a commit that validates, the backend's answer awaited */
	MGMT_BE_REPLY_TXN_VALIDATE_WAIT,
	/* a commit that validates, the backend answered */
	MGMT_BE_REPLY_TXN_VALIDATE_DONE,
	/* a commit that applies, the backend's answer awaited */
	MGMT_BE_REPLY_TXN_APPLY_WAIT,
	/* a commit that applies, the backend answered */
	MGMT_BE_REPLY_TXN_APPLY_DONE,
};

enum mgmt_be_reply_verdict {
	/* the commit takes the reply */
	MGMT_BE_REPLY_TAKE,
	/* a reply to a commit mgmtd ended: expected, dropped */
	MGMT_BE_REPLY_LATE,
	/* the backend broke the protocol: its connection is reset */
	MGMT_BE_REPLY_RESET,
	/* an error mgmtd cannot place: logged and dropped */
	MGMT_BE_REPLY_STRAY,
};

struct mgmt_be_reply_answer {
	enum mgmt_be_reply_verdict verdict;
	/* how many of the oldest ended commits the backend acknowledged */
	size_t acked;
};

/*
 * The decision over a reply of @kind for the transaction @txn_id in state
 * @state. @ended lists the @n_ended commits that mgmtd remembers for this
 * backend (mgmt_be_reply_end_remembers()), oldest first.
 */
extern struct mgmt_be_reply_answer mgmt_be_reply_decide(enum mgmt_be_reply_kind kind,
							enum mgmt_be_reply_txn state,
							uint64_t txn_id, const uint64_t *ended,
							size_t n_ended);

/*
 * A commit ends while the backend is in state @state: true when mgmtd
 * remembers the commit for the backend's reply. It is remembered until the
 * backend acknowledges the end (struct mgmt_be_reply_answer, acked) or its
 * connection goes.
 */
extern bool mgmt_be_reply_end_remembers(enum mgmt_be_reply_txn state);

extern const char *mgmt_be_reply_kind_name(enum mgmt_be_reply_kind kind);
extern const char *mgmt_be_reply_txn_name(enum mgmt_be_reply_txn state);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_MGMTD_BE_REPLY_H_ */
