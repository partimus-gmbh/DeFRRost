// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * A kernel that takes every row zebra asks for and tells of neighbors, for
 * the programs that link all of zebra and have no dataplane thread.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _TEST_EVPN_FDB_ANSWER_H
#define _TEST_EVPN_FDB_ANSWER_H

#include "zebra/zebra_dplane.h"
#include "zebra/zebra_evpn_adapter.h"
#include "zebra/zebra_evpn_neigh_wire.h"

/* The kernel tells of a device in the default VRF */
static inline void device_told(struct interface *ifp)
{
	struct zebra_dplane_ctx *ctx = dplane_ctx_alloc();

	dplane_ctx_set_op(ctx, DPLANE_OP_INTF_INSTALL);
	dplane_ctx_set_status(ctx, ZEBRA_DPLANE_REQUEST_QUEUED);
	dplane_ctx_set_ifname(ctx, ifp->name);
	dplane_ctx_set_ifindex(ctx, ifp->ifindex);
	dplane_ctx_set_ifp_vrf_id(ctx, VRF_DEFAULT);
	dplane_ctx_set_ifp_family(ctx, AF_UNSPEC);
	dplane_ctx_set_ifp_zif_type(ctx, ((struct zebra_if *)ifp->info)->zif_type);
	dplane_ctx_set_ifp_flags(ctx, ifp->flags);
	zevpn_dev_intake(ctx);
	dplane_ctx_fini(&ctx);
}

static inline bool fdb_asked(const struct zebra_dplane_ctx *ctx)
{
	return dplane_ctx_get_op(ctx) == DPLANE_OP_FDB_DEV_SET ||
	       dplane_ctx_get_op(ctx) == DPLANE_OP_FDB_BR_SET ||
	       dplane_ctx_get_op(ctx) == DPLANE_OP_NEIGH_SET;
}

/* An operation on a flood entry. The kernel has it behind one that adds */
static inline bool flood_asked(const struct zebra_dplane_ctx *ctx)
{
	return dplane_ctx_get_op(ctx) == DPLANE_OP_VTEP_ADD ||
	       dplane_ctx_get_op(ctx) == DPLANE_OP_VTEP_DELETE;
}

/* The bridge has a row of zebra behind the operation */
static inline bool fdb_br_has_row(const struct zfdb_br_wish *wish)
{
	return wish->want == ZFDB_BR_NET || wish->want == ZFDB_BR_ACCESS ||
	       wish->want == ZFDB_BR_HOST;
}

/* An SVI has a row of zebra for the address behind the operation */
static inline bool neigh_has_row(const struct zneigh_wish *wish)
{
	return wish->want == ZNEIGH_WANT_REMOTE || wish->want == ZNEIGH_WANT_SYNC;
}

/* The kernel tells of the row of an address on an SVI */
static inline void neigh_row_told(struct interface *svi, const struct ipaddr *ip,
				  enum zneigh_whose whose, const struct ethaddr *mac)
{
	const struct zneigh_row row = {
		.whose = whose,
		.state = whose == ZNEIGH_REMOTE ? NUD_NOARP : NUD_REACHABLE,
		.mac = *mac,
	};

	zneigh_row_heard(svi, ip, &row);
}

static inline void neigh_row_gone(struct interface *svi, const struct ipaddr *ip)
{
	static const struct zneigh_row none;

	zneigh_row_heard(svi, ip, &none);
}

/* The answer to one operation goes to the table that sent it, and *ctx ends */
static inline void fdb_answer(struct zebra_dplane_ctx **ctx)
{
	struct dplane_neigh_set *neigh;
	struct dplane_fdb_dev *dev;
	struct dplane_fdb_br *br;

	if (dplane_ctx_get_op(*ctx) == DPLANE_OP_FDB_BR_SET) {
		br = dplane_ctx_get_fdb_br(*ctx);
		br->op.result = (struct zfdb_br_result){
			.outcome = fdb_br_has_row(&br->op.wish) ? ZFDB_BR_STANDS : ZFDB_BR_NO_ROW,
			.inactive = br->op.wish.inactive,
		};
	} else if (dplane_ctx_get_op(*ctx) == DPLANE_OP_NEIGH_SET) {
		neigh = dplane_ctx_get_neigh_set(*ctx);
		neigh->result.outcome = neigh_has_row(&neigh->wish) ? ZFDB_DEV_STANDS
								    : ZFDB_DEV_NO_ROW;
	} else if (!flood_asked(*ctx)) {
		dev = dplane_ctx_get_fdb_dev(*ctx);
		dev->result.outcome = dev->wish.to == ZFDB_DEV_TO_NONE ? ZFDB_DEV_NO_ROW
								       : ZFDB_DEV_STANDS;
	}
	zevpn_req_route(*ctx);
	dplane_ctx_fini(ctx);
}

#endif /* _TEST_EVPN_FDB_ANSWER_H */
