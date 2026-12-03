// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The soft clear of every peer of an instance for callers without a vty.
 * The functions live in bgp_vty.c with the clear of the classic CLI, which
 * they share. This header has their declarations alone, so that a caller
 * gets none of the CLI's with them.
 */

#ifndef _FRR_BGP_CLEAR_H
#define _FRR_BGP_CLEAR_H

#include "bgpd/bgp_cfg.h"

struct bgp;

/*
 * The soft clear that a setter ends with, inbound or outbound. The caller
 * has stored the value that the clear is to apply.
 *
 * The instance is the one the caller gives. The classic commands found
 * it again by its name (bgp_clear_vty()), and that lookup returns no
 * instance that EVPN made itself (BGP_VRF_AUTO) and, of two instances of
 * one name, the first. So these functions do what the classic commands
 * did only for an instance that the lookup by name returns for its own
 * name, which holds for the instance of a `router bgp` session. A caller
 * that walks all instances of the process cannot rely on it and does the
 * lookup itself (the graceful shutdown of all instances).
 *
 * For each address family, in the order of FOREACH_AFI_SAFI, and in it for
 * each peer of bgp in the order of its list: bgp_peer_gr_flags_update(),
 * and peer_clear_soft() when the peer is activated in that address family.
 * What such a call does, and whether it does anything, is
 * peer_clear_soft()'s and not said here. After the peers of each address
 * family
 * bgp_zebra_send_capabilities() is called when what zebra was told last
 * about graceful restart differs from what the peers say. Its result is
 * not looked at.
 *
 * out gets a text for every call of peer_clear_soft() that answers
 * BGP_ERR_SOFT_RECONFIG_UNCONFIGURED or BGP_ERR_AF_UNCONFIGURED, when the
 * call has answered and before the next one, as the bytes the classic CLI
 * prints. The walk goes on, so a text is a note of an accepted change and
 * no refusal. A call that answers anything else adds no text. In the code
 * of today only the inbound clear can answer with one of the two (the
 * first). The outbound form takes an output all the same: what a caller
 * shows then does not rest on that. Without an output (NULL) such a text
 * goes to the log.
 */
extern void bgp_clear_all_soft_in(struct bgp *bgp, struct bgp_cfg_out *out);
extern void bgp_clear_all_soft_out(struct bgp *bgp, struct bgp_cfg_out *out);

#endif /* _FRR_BGP_CLEAR_H */
