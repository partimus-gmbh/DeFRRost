// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The tc filters that open and close single VLANs on the port of an Ethernet
 * segment: which are wanted, and which of them one pass may write. No I/O and
 * no memory: it is asked anew behind each look at the kernel.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_EVPN_MH_ROWS_H
#define _ZEBRA_EVPN_MH_ROWS_H

#include <zebra.h>

#include "lib/vlan.h"

#include "zebra/zebra_tc_ident.h"

#ifdef __cplusplus
extern "C" {
#endif

/* The rows of one place, by enum zebra_tc_vlan_place. */
struct zevpn_rows {
	/* by the VLAN of the tag. An untagged frame meets none */
	struct zebra_tc_vlans accept;
	bool tagged;
	bool all;
};

/* What the last look showed at a place. */
struct zevpn_rows_seen {
	/* with the content zebra writes */
	struct zevpn_rows right;
	/* with another content: what they do nobody knows */
	struct zevpn_rows other;
	/* one of right has an attribute zebra does not know */
	bool unknown;
	/* the hook can be neither read nor written: a shared block, a plain ingress */
	bool unread;
	/* CHAIN: the drop of an index has another content */
	bool other_index;
	/*
	 * A filter of somebody else stands in front of the last row, or behind
	 * it. CHAIN: foreign is for both
	 */
	bool foreign;
	bool foreign_behind;
};

/* A VTEP whose frames are told apart: a peer, or one an index is left of. */
struct zevpn_rows_vtep {
	/*
	 * A node of the segment: the overlay's broadcast it sent is not for the port.
	 * One without an index stands for all when there are too many to filter
	 */
	bool peer;
	/* 0: it has none */
	uint8_t index;
	/* it has none yet and will get one. Else it cannot be told apart */
	bool waits;
	/* the drop of its index was seen with the right content */
	bool drop;
};

#define ZEVPN_ROWS_INDEX_WORDS ((ZEBRA_TC_INDEX_MAX + 1) / 32)

/* A VXLAN device of the port's bridge that marks what it decapsulates. */
struct zevpn_rows_dev {
	/* a good look showed no filter whose mark nobody knows */
	bool known;
	/* the rows seen right, and those of them somebody still wants */
	bool marker;
	bool marker_wanted;
	uint32_t marks[ZEVPN_ROWS_INDEX_WORDS];
	uint32_t marks_wanted[ZEVPN_ROWS_INDEX_WORDS];
};

enum zevpn_rows_doubt {
	/* what is known of the port's VLANs is what the kernel last said */
	ZEVPN_ROWS_DOUBT_NONE,
	/* something changed since, the question is out */
	ZEVPN_ROWS_DOUBT_ASKED,
	/* and it failed */
	ZEVPN_ROWS_DOUBT_FAILED,
};

enum zevpn_rows_peers {
	/* a port that shows a row of a closed one: until they are there */
	ZEVPN_ROWS_PEERS_CLOSED,
	/* every port */
	ZEVPN_ROWS_PEERS_EVERY,
	/* none. Only asked, never done: what waits for them is the difference */
	ZEVPN_ROWS_PEERS_NONE,
};

struct zevpn_rows_facts {
	struct zevpn_rows_seen seen[ZEBRA_TC_VLANS_PLACES];
	/* the jump was seen right. jump_other: with another content */
	bool jump;
	bool jump_other;
	const struct zevpn_rows_dev *devs;
	unsigned int dev_count;
	const struct zevpn_rows_vtep *vteps;
	unsigned int vtep_count;

	/* the port is that of a segment of the configuration */
	bool segment;
	/*
	 * The wish of what an earlier run left is known: the start of the node is over,
	 * or this run has heard all it needs for this port
	 */
	bool start_over;
	/*
	 * Rows an earlier run left can stand at the port, and their wish may not
	 * be known yet. Those this run has written wait for no start.
	 */
	bool left;
	/* the form: each VLAN is closed both ways unless it is opened. Else all-active */
	bool closed;
	/*
	 * Closed: the port's bridge does not filter VLANs, so it is one bridge
	 * domain with one EVI, and the answer of that is "forwarder". Each frame
	 * passes both ways, and no VLAN is told.
	 */
	bool whole_open;
	/* all-active: the answer for the segment as a whole is "forwarder" */
	bool forwards;
	/*
	 * All-active: what opens behind the filters for what a peer sent. Nobody can
	 * tell here whether they will ever be there.
	 */
	enum zevpn_rows_peers peers_hold;
	/*
	 * The VLANs whose EVI has the answer "forwarder", and those with an EVI.
	 * All-active: none, if each EVI has the answer of the segment.
	 */
	struct zebra_tc_vlans answers;
	struct zebra_tc_vlans evis;

	/*
	 * The kernel said which VLANs leave the port untagged, and its PVID, 0:
	 * none. Until then, and in doubt, nothing opens at a closed port or one
	 * that shows a row of it. At another all-active one only what leaves
	 * untagged waits, where the answers differ.
	 */
	bool port_seen;
	enum zevpn_rows_doubt doubt;
	vlanid_t pvid;
	struct zebra_tc_vlans untagged;
};

struct zevpn_rows_plan {
	struct zevpn_rows want[ZEBRA_TC_VLANS_PLACES];
	/* all-active: the jump is wanted */
	bool want_jump;
	/* what this pass writes */
	struct zevpn_rows put[ZEBRA_TC_VLANS_PLACES];
	struct zevpn_rows del[ZEBRA_TC_VLANS_PLACES];
	/*
	 * The jump, the drops by index and the markers that nobody wants may go
	 * in this pass. False: each of them still stops something.
	 */
	bool path_goes;
	/*
	 * The words, for a port whose form is closed: no frame of these VLANs
	 * passes, or each does. They hold until the next plan, but not beyond a
	 * change of the port's VLANs or of its filters by somebody else.
	 */
	struct zebra_tc_vlans closed;
	struct zebra_tc_vlans open;
};

/*
 * The put of an accept and the delete of a drop or of a row of the path open.
 * They are in the plan only if each frame that has to stay stopped does so when
 * all of them arrive and nothing else of the pass. So the messages need no
 * order, each can be refused, and those that were not sent when a fact changes
 * are left out: only the others can still go.
 *
 * One delete is outside of this, that of a row whose content somebody else has
 * changed: it goes at once, whatever the row did.
 *
 * In doubt a row stays, but for an all-active port with one answer for all that shows no
 * row of another time. There only what is known to stop something waits: beside a filter
 * of somebody else, or one with an attribute that is new, it would wait for good and keep
 * its index from the next node.
 *
 * What a peer sent holds back an all-active port that shows a row of a closed one,
 * and any other as long as the caller says so (peers_hold). The filters for it can
 * be missing for good. Then no other node lets the VLAN's broadcast in, and its echo
 * is the smaller harm. But a port that was closed can be a loop: it waits also for a
 * peer that nothing can filter.
 */
extern void zevpn_rows_decide(struct zevpn_rows_plan *plan, const struct zevpn_rows_facts *facts);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_EVPN_MH_ROWS_H */
