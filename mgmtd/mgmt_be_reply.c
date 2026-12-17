// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What mgmtd does with a backend's reply to a configuration transaction,
 * see mgmt_be_reply.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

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

static enum mgmt_be_reply_verdict reply_verdict(enum mgmt_be_reply_kind kind,
						enum mgmt_be_reply_txn state)
{
	switch (state) {
	case MGMT_BE_REPLY_TXN_NONE:
		return kind == MGMT_BE_REPLY_CFG_ERROR ? MGMT_BE_REPLY_STRAY : MGMT_BE_REPLY_RESET;
	case MGMT_BE_REPLY_TXN_OTHER:
		return MGMT_BE_REPLY_RESET;
	case MGMT_BE_REPLY_TXN_VALIDATE_WAIT:
		return MGMT_BE_REPLY_TAKE;
	case MGMT_BE_REPLY_TXN_APPLY_WAIT:
		return kind == MGMT_BE_REPLY_CFG_ERROR ? MGMT_BE_REPLY_RESET : MGMT_BE_REPLY_TAKE;
	case MGMT_BE_REPLY_TXN_VALIDATE_DONE:
	case MGMT_BE_REPLY_TXN_APPLY_DONE:
		return kind == MGMT_BE_REPLY_APPLY ? MGMT_BE_REPLY_TAKE : MGMT_BE_REPLY_RESET;
	}
	return MGMT_BE_REPLY_RESET;
}

struct mgmt_be_reply_answer mgmt_be_reply_decide(enum mgmt_be_reply_kind kind,
						 enum mgmt_be_reply_txn state, uint64_t txn_id,
						 const uint64_t *ended, size_t n_ended)
{
	struct mgmt_be_reply_answer answer = { .verdict = reply_verdict(kind, state) };

	(void)txn_id;
	(void)ended;
	(void)n_ended;
	return answer;
}

bool mgmt_be_reply_end_remembers(enum mgmt_be_reply_txn state)
{
	(void)state;
	return false;
}
