// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * A client's registration of a BFD session as zebra relays it to bfdd
 * (ZEBRA_BFD_DEST_REGISTER, _UPDATE, _DEREGISTER), and what the client
 * sets with it. Pure, no I/O: the caller logs and looks up the VRF.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_PTM_MSG_H_
#define _FRR_PTM_MSG_H_

#include "lib/stream.h"

#include "bfdd/bfd.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Why a registration is refused, or PTM_MSG_OK. */
enum ptm_msg_result {
	PTM_MSG_OK,
	/* the message ends before a field */
	PTM_MSG_TRUNCATED,
	/* the interface name does not fit bfdd's */
	PTM_MSG_IFNAME_LONG,
	/* a local address of another family than the peer's */
	PTM_MSG_FAMILY_MIXED,
};

/*
 * Read the registration in msg, from the client's pid on (the relay's
 * command already read), into pid and bpc. Not filled: bpc's VRF name.
 */
extern enum ptm_msg_result ptm_msg_decode(struct stream *msg, uint32_t *pid,
					  struct bfd_peer_cfg *bpc);

/* What a result means, for a log line. */
extern const char *ptm_msg_result_str(enum ptm_msg_result result);

/* The layer of what the registration bpc sets: each value it holds as set. */
extern void ptm_msg_layer(const struct bfd_peer_cfg *bpc, struct bfd_layer *l);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_PTM_MSG_H_ */
