// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What mgmtd does with a backend's reply to a configuration transaction,
 * see mgmt_be_reply.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <string.h>

#include "mgmtd/mgmt_be_reply.h"

const char *mgmt_be_reply_kind_name(enum mgmt_be_reply_kind kind)
{
	switch (kind) {
	case MGMT_BE_REPLY_CFG:
		return "CFG_REPLY";
	case MGMT_BE_REPLY_CFG_ERROR:
		return "ERROR";
	case MGMT_BE_REPLY_APPLY:
		return "CFG_APPLY_REPLY";
	}
	return "unknown";
}

const char *mgmt_be_reply_txn_name(enum mgmt_be_reply_txn state)
{
	switch (state) {
	case MGMT_BE_REPLY_TXN_NONE:
		return "no transaction";
	case MGMT_BE_REPLY_TXN_OTHER:
		return "no commit it is part of";
	case MGMT_BE_REPLY_TXN_VALIDATE_WAIT:
		return "validating, its answer awaited";
	case MGMT_BE_REPLY_TXN_VALIDATE_DONE:
		return "validating, it answered";
	case MGMT_BE_REPLY_TXN_APPLY_WAIT:
		return "applying, its answer awaited";
	case MGMT_BE_REPLY_TXN_APPLY_DONE:
		return "applying, it answered";
	}
	return "unknown";
}

/*
 * The verdict without the ended commits: a commit takes the answer it
 * waits for in its phase, a validation for the request, an apply reply for
 * the apply. Anything else for a commit the backend is in is an answer it
 * was not asked for. An error mgmtd has no transaction for may be one of
 * another request, it is only logged.
 */
static enum mgmt_be_reply_verdict reply_verdict(enum mgmt_be_reply_kind kind,
						enum mgmt_be_reply_txn state)
{
	switch (state) {
	case MGMT_BE_REPLY_TXN_NONE:
		return kind == MGMT_BE_REPLY_CFG_ERROR ? MGMT_BE_REPLY_STRAY : MGMT_BE_REPLY_RESET;
	case MGMT_BE_REPLY_TXN_OTHER:
	case MGMT_BE_REPLY_TXN_VALIDATE_DONE:
	case MGMT_BE_REPLY_TXN_APPLY_DONE:
		return MGMT_BE_REPLY_RESET;
	case MGMT_BE_REPLY_TXN_VALIDATE_WAIT:
		return kind == MGMT_BE_REPLY_APPLY ? MGMT_BE_REPLY_RESET : MGMT_BE_REPLY_TAKE;
	case MGMT_BE_REPLY_TXN_APPLY_WAIT:
		return kind == MGMT_BE_REPLY_APPLY ? MGMT_BE_REPLY_TAKE : MGMT_BE_REPLY_RESET;
	}
	return MGMT_BE_REPLY_RESET;
}

/*
 * A backend handles its messages in order and one configuration
 * transaction at a time, and mgmtd sends a commit's request only after the
 * TXN_DELETE of every commit that ended before it. TXN_DELETE has no reply,
 * so mgmtd sees it taken by what the backend sends after it: a reply to a
 * commit that runs shows every end taken, the late reply to an ended
 * commit every end sent before that commit's request. That reply is the
 * backend's one answer to it, so it is acknowledged with it.
 */
struct mgmt_be_reply_answer mgmt_be_reply_decide(enum mgmt_be_reply_kind kind,
						 enum mgmt_be_reply_txn state, uint64_t txn_id,
						 const uint64_t *ended, size_t n_ended)
{
	struct mgmt_be_reply_answer answer = { .verdict = reply_verdict(kind, state) };
	size_t i;

	if (state != MGMT_BE_REPLY_TXN_NONE && state != MGMT_BE_REPLY_TXN_OTHER) {
		answer.acked = n_ended;
		return answer;
	}
	/* an apply was never asked of a commit that ended while it validated */
	if (kind == MGMT_BE_REPLY_APPLY)
		return answer;
	for (i = 0; i < n_ended; i++)
		if (ended[i] == txn_id)
			break;
	if (i == n_ended)
		return answer;
	answer.verdict = MGMT_BE_REPLY_LATE;
	answer.acked = i + 1;
	return answer;
}

/*
 * Only a commit that ends while it waits for the backend's validation can
 * get a reply after its end: mgmtd resets a backend it waits for in the
 * apply, and a backend that answered sends nothing more for the commit.
 * The remembered commits are moved to the front of the array only when the
 * next one would not fit behind them, so each moves at most once per pass
 * through the array.
 */
enum mgmt_be_reply_end mgmt_be_reply_end(struct mgmt_be_reply_ended *ended,
					 enum mgmt_be_reply_txn state, uint64_t txn_id)
{
	if (state != MGMT_BE_REPLY_TXN_VALIDATE_WAIT)
		return MGMT_BE_REPLY_END_FORGET;
	if (ended->count == MGMT_BE_REPLY_ENDED_MAX) {
		ended->first = 0;
		ended->count = 0;
		return MGMT_BE_REPLY_END_CLOSE;
	}
	if (ended->first + ended->count == MGMT_BE_REPLY_ENDED_MAX) {
		memmove(ended->ids, ended->ids + ended->first,
			ended->count * sizeof(ended->ids[0]));
		ended->first = 0;
	}
	ended->ids[ended->first + ended->count++] = txn_id;
	return MGMT_BE_REPLY_END_REMEMBER;
}

void mgmt_be_reply_ended_ack(struct mgmt_be_reply_ended *ended, size_t n)
{
	if (n > ended->count)
		n = ended->count;
	ended->first += n;
	ended->count -= n;
	if (!ended->count)
		ended->first = 0;
}
