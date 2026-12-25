// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The VPN export copies of one source path, as a pure step: from what the
 * source should export (the outcome) and the copies its record lists (the
 * have list), the ops that make the second the first. No table, lock, log
 * or I/O: the pass in bgp_mplsvpn.c computes the outcome, reads the have
 * list from the source's record and applies the ops in their order.
 *
 * A copy is keyed by (RD of its destination, transport). The transports of
 * one export never include both MPLS and NULL_LABEL: a label value or no
 * label.
 */

#ifndef _FRR_BGP_VPN_EXPORT_H
#define _FRR_BGP_VPN_EXPORT_H

#include "prefix.h"

/* How a copy forwards, its key at one RD. 0 is no transport. */
enum bgp_vpn_export_transport {
	/* a label value */
	BGP_VPN_EXPORT_MPLS = 1,
	/* an SRv6 SID */
	BGP_VPN_EXPORT_SRV6,
	/* no label (MPLS_LABEL_NONE): the implicit null, no SID */
	BGP_VPN_EXPORT_NULL_LABEL,
};
#define BGP_VPN_EXPORT_TRANSPORTS 3
#define BGP_VPN_EXPORT_BIT(t)	  (1u << ((t) - 1))

/* What the source should export. */
enum bgp_vpn_export_verdict {
	/* nothing: its copies go, it leaves its per-next-hop label entry */
	BGP_VPN_EXPORT_OUT = 1,
	/* nothing until its label is usable: its copies go, it waits */
	BGP_VPN_EXPORT_WAIT,
	/*
	 * one copy per transport of keys at rd, none where keys is 0 (a
	 * source being removed, kept as history, suppressed by dampening or
	 * without a valid next hop: it keeps its label entry)
	 */
	BGP_VPN_EXPORT_EXPORT,
};

struct bgp_vpn_export_outcome {
	uint8_t verdict;
	/* WAIT: why, an enum bgp_vpn_label_wait other than none */
	uint8_t wait;
	/* EXPORT: the wanted transports, BGP_VPN_EXPORT_BIT() of each */
	uint8_t keys;
	/* EXPORT: the exporter's RD */
	const struct prefix_rd *rd;
};

/* A copy the source's record lists. */
struct bgp_vpn_export_have {
	/* the RD of the copy's destination */
	const struct prefix_rd *rd;
	uint8_t transport;
	/* the copy is flagged removed */
	bool removed;
};

enum bgp_vpn_export_op_kind {
	/* withdraw the copy have[] */
	BGP_VPN_EXPORT_OP_REMOVE = 1,
	/* the copy have[] becomes a copy of transport */
	BGP_VPN_EXPORT_OP_RETAG,
	/* rewrite the copy have[] for transport */
	BGP_VPN_EXPORT_OP_WRITE,
	/* rewrite the removed copy have[] for transport and take it back */
	BGP_VPN_EXPORT_OP_RESTORE,
	/* make a copy of transport at the outcome's RD */
	BGP_VPN_EXPORT_OP_ADD,
	/* the source's wait becomes wait (0: none) */
	BGP_VPN_EXPORT_OP_WAIT,
	/* the source leaves its per-next-hop label entry */
	BGP_VPN_EXPORT_OP_LABEL_GO,
};

struct bgp_vpn_export_op {
	uint8_t kind;
	/* RETAG, WRITE, RESTORE, ADD: the key's transport */
	uint8_t transport;
	/* WAIT: an enum bgp_vpn_label_wait */
	uint8_t wait;
	/* REMOVE: an earlier copy not removed has the same key */
	bool duplicate;
	/* REMOVE, RETAG, WRITE, RESTORE: the index into the have list */
	unsigned int have;
};

/* The most ops a plan of n copies returns. */
#define BGP_VPN_EXPORT_OPS_MAX(n) ((n) + 4)

/*
 * The plan. Each wanted transport K, in the order MPLS, SRV6, NULL_LABEL,
 * chooses one copy at the outcome's RD that no earlier K chose: a copy of K
 * not removed, else a removed copy of K, else a copy of a transport that is
 * not wanted and that K takes over (MPLS and SRV6 take NULL_LABEL,
 * NULL_LABEL takes MPLS), one not removed first. The ops: REMOVE of each
 * copy not removed that no K chose, then per K a RETAG of a chosen copy of
 * another transport, a WRITE of the chosen copy not removed, a RESTORE of
 * a removed one, an ADD where none was chosen, then the WAIT (set for
 * WAIT, cleared else), then LABEL_GO for OUT. A removed copy no K chose is
 * left to its reap. ops holds BGP_VPN_EXPORT_OPS_MAX(n). Returns the
 * number of ops.
 */
extern unsigned int bgp_vpn_export_plan(const struct bgp_vpn_export_outcome *outcome,
					const struct bgp_vpn_export_have *have, unsigned int n,
					struct bgp_vpn_export_op *ops);

#endif /* _FRR_BGP_VPN_EXPORT_H */
