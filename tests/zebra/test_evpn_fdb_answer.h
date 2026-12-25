// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * A kernel that takes every row zebra asks for, for the programs that link
 * all of zebra and have no dataplane thread.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _TEST_EVPN_FDB_ANSWER_H
#define _TEST_EVPN_FDB_ANSWER_H

#include "zebra/zebra_dplane.h"
#include "zebra/zebra_evpn_adapter.h"

static inline bool fdb_asked(const struct zebra_dplane_ctx *ctx)
{
	return dplane_ctx_get_op(ctx) == DPLANE_OP_FDB_DEV_SET ||
	       dplane_ctx_get_op(ctx) == DPLANE_OP_FDB_BR_SET;
}

/* The bridge has a row of zebra behind the operation */
static inline bool fdb_br_has_row(const struct zfdb_br_wish *wish)
{
	return wish->want == ZFDB_BR_NET || wish->want == ZFDB_BR_ACCESS ||
	       wish->want == ZFDB_BR_HOST;
}

/* The answer to one operation goes to the table that sent it, and *ctx ends */
static inline void fdb_answer(struct zebra_dplane_ctx **ctx)
{
	struct dplane_fdb_dev *dev;
	struct dplane_fdb_br *br;

	if (dplane_ctx_get_op(*ctx) == DPLANE_OP_FDB_BR_SET) {
		br = dplane_ctx_get_fdb_br(*ctx);
		br->op.result = (struct zfdb_br_result){
			.outcome = fdb_br_has_row(&br->op.wish) ? ZFDB_BR_STANDS : ZFDB_BR_NO_ROW,
			.inactive = br->op.wish.inactive,
		};
	} else {
		dev = dplane_ctx_get_fdb_dev(*ctx);
		dev->result.outcome = dev->wish.to == ZFDB_DEV_TO_NONE ? ZFDB_DEV_NO_ROW
								       : ZFDB_DEV_STANDS;
	}
	zevpn_req_route(*ctx);
	dplane_ctx_fini(ctx);
}

#endif /* _TEST_EVPN_FDB_ANSWER_H */
