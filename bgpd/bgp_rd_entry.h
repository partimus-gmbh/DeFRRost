// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The lifetime of the table of one RD in a two-level RIB (VPN, ENCAP, EVPN)
 * or in the static networks of one, as decisions without I/O: the caller
 * keeps the state, tells what happened and does what the answer says.
 *
 * The root (the RIB or the static table) owns its entries: one reference
 * each while an entry is in it. Every other reference is a hold: a leaked
 * path's parent, a walker, a sync position, queued work, the maker of a new
 * entry until it is done. The owner's list of emptied entries owns nothing:
 * a listed entry is always in its root, and leaves the list before it
 * leaves the root. One decision lists an entry: in its root, owner live, no
 * route node, no hold. The release event pops entries, counted whether they
 * go or stay, and lets go only of one that is still that way. The end of the
 * owner empties the list and takes every entry out of its root: an entry
 * with holds stays readable to them and goes with the last.
 */

#ifndef _FRR_BGP_RD_ENTRY_H
#define _FRR_BGP_RD_ENTRY_H

#include <stdbool.h>
#include <stdint.h>

enum bgp_rd_entry_phase {
	/* made by a get, not in its root yet: the maker holds it */
	BGP_RD_ENTRY_NEW = 0,
	/* in its root: lookups and walks find it, its root numbers its versions */
	BGP_RD_ENTRY_ATTACHED,
	/* out of its root, kept by its holds: its RD stays, it reaches no root */
	BGP_RD_ENTRY_DETACHED,
	BGP_RD_ENTRY_DESTROYED,
};

enum bgp_rd_owner_phase {
	BGP_RD_OWNER_LIVE = 0,
	/*
	 * the instance is deleted: nothing is listed, the teardown detaches,
	 * a get still makes the entry it does not find
	 */
	BGP_RD_OWNER_ENDING,
	/* the roots are gone */
	BGP_RD_OWNER_ENDED,
};

struct bgp_rd_entry_state {
	enum bgp_rd_entry_phase phase;
	/* on the owner's list of emptied entries */
	bool listed;
	/* route nodes of the entry's table, with or without paths */
	uint32_t nodes;
	/* references beyond the root's */
	uint32_t holds;
};

enum bgp_rd_entry_event {
	/* a get made the entry, with the maker's hold */
	BGP_RD_ENTRY_EV_MADE = 0,
	/* the get put it into its root */
	BGP_RD_ENTRY_EV_LINK,
	BGP_RD_ENTRY_EV_NODE_ADD,
	BGP_RD_ENTRY_EV_NODE_GONE,
	BGP_RD_ENTRY_EV_HOLD,
	BGP_RD_ENTRY_EV_RELEASE,
	/* the release event took it off the owner's list */
	BGP_RD_ENTRY_EV_POP,
	/* the owner empties its list at its end */
	BGP_RD_ENTRY_EV_UNLIST,
	/* the end of the owner takes it out of its root */
	BGP_RD_ENTRY_EV_TEARDOWN,
};

#define BGP_RD_ENTRY_EVENTS (BGP_RD_ENTRY_EV_TEARDOWN + 1)

/* What the caller does, after the state is updated. */
/* put it on the owner's list and schedule the release event */
#define BGP_RD_ENTRY_LIST 0x01u
/* take it off the owner's list */
#define BGP_RD_ENTRY_UNLIST 0x02u
/* take it out of its root, with the root's reference */
#define BGP_RD_ENTRY_DETACH 0x04u
/* free it */
#define BGP_RD_ENTRY_DESTROY 0x08u
/* the event cannot happen in this state: a caller's mistake, state unchanged */
#define BGP_RD_ENTRY_INVALID 0x10u

/* The release event pops at most this many entries, gone or not, then schedules itself again. */
#define BGP_RD_ENTRY_RELEASE_BUDGET 100u

/* Whether the entry is to go: in its root, owner live, no route node, no hold. */
extern bool bgp_rd_entry_releasable(const struct bgp_rd_entry_state *state,
				    enum bgp_rd_owner_phase owner);

/* Apply event to state, return the actions (BGP_RD_ENTRY_*). */
extern unsigned int bgp_rd_entry_step(struct bgp_rd_entry_state *state,
				      enum bgp_rd_owner_phase owner, enum bgp_rd_entry_event event);

/* Whether the release event may pop one more entry after popped ones. */
extern bool bgp_rd_entry_release_may_pop(unsigned int popped, unsigned int budget);

/*
 * How a walk that saved its key goes on: at the saved key if it is still
 * there, for a position inside a destination not finished, or strictly
 * after it, for a destination already done.
 */
enum bgp_rib_resume {
	BGP_RIB_RESUME_AT = 0,
	BGP_RIB_RESUME_AFTER,
};

/*
 * Whether a walk going on in mode takes a key that compares cmp to the
 * saved one (below 0 before it, 0 the same, above 0 after it).
 */
extern bool bgp_rib_resume_takes(enum bgp_rib_resume mode, int cmp);

#endif /* _FRR_BGP_RD_ENTRY_H */
