// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What dense mode decides for one (S,G), RFC 3973 section 4.4 and 4.5.
 *
 * A flow has one record: whether it is dense, what its RPF neighbor was told
 * last and until when, and for each interface why it is an output or not. One
 * function takes the record, what is there around the flow and what happened,
 * and gives the outputs, the message to the RPF neighbor and the next time that
 * it wants to be asked. It sends nothing, sets no timer and reads no clock.
 *
 * Register, Assert, the SPT bit, MSDP and the joins of sparse mode are decided
 * elsewhere. What of them matters here comes in with the surroundings.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _PIM_DM_FLOW_H
#define _PIM_DM_FLOW_H

#include "pimd/pim_addr.h"

/* At least as many as there are interfaces for multicast (MAXVIFS). */
#define PIM_DM_VIFS   256
#define PIM_DM_NO_VIF (-1)

enum pim_dm_kind {
	PIM_DM_SPARSE = 0,
	PIM_DM_DENSE,
};

/*
 * What the RPF neighbor was told last, the upstream states of RFC 3973 4.4.1:
 * NOTHING is Forwarding, or Pruned without a Prune in force. PRUNE is Pruned,
 * GRAFT is AckPending.
 */
enum pim_dm_told {
	PIM_DM_TOLD_NOTHING = 0,
	PIM_DM_TOLD_PRUNE,
	PIM_DM_TOLD_GRAFT,
};

/* Why an interface is an output, or why not. */
enum pim_dm_why {
	/* nobody is there */
	PIM_DM_NOBODY = 0,
	/* the flow comes from there */
	PIM_DM_RPF,
	/* its neighbors sent a Prune */
	PIM_DM_PRUNED,
	/* another router of the LAN won the Assert */
	PIM_DM_LOST,
	/* outputs from here on: a neighbor in dense mode */
	PIM_DM_FLOOD,
	/* a join on an interface that is sparse for the group */
	PIM_DM_JOIN,
	/* a member */
	PIM_DM_MEMBER,
};

static inline bool pim_dm_why_output(enum pim_dm_why why)
{
	return why >= PIM_DM_FLOOD;
}

/*
 * The downstream states of RFC 3973 4.4.2: NoInfo without a Prune, PrunePending
 * while it waits for the Join of another router of the LAN, then Pruned.
 */
struct pim_dm_if {
	/* the end of the wait, 0 for none: the interface is an output meanwhile */
	int64_t pending_until;
	/* the router whose Prune waits, all zero without one */
	pim_addr pending_from;
	/* the end of the Prune, 0 for none */
	int64_t pruned_until;
	/* what that Prune asked for, in milliseconds */
	int64_t holdtime;
	enum pim_dm_why why;
};

/* A Prune is in force: nobody took it back while it waited. */
static inline bool pim_dm_if_pruned(const struct pim_dm_if *dif)
{
	return dif->pruned_until && !dif->pending_until;
}

/* The record. One that is not dense is all zero. Times are in milliseconds. */
struct pim_dm_flow {
	enum pim_dm_kind kind;

	/* the RPF neighbor that the next four are about */
	int iif;
	pim_addr rpf;
	enum pim_dm_told told;
	/* PRUNE and GRAFT: how long the neighbor may keep the Prune in force */
	int64_t told_until;
	/* GRAFT: when it is sent again */
	int64_t graft_again;
	/* when a Join goes out against the Prune of another router, 0 for none */
	int64_t join_at;

	/* the next State Refresh of the router at the source, 0 for another one */
	int64_t refresh_at;

	/* those from here on are all zero */
	int n_ifs;
	struct pim_dm_if ifs[PIM_DM_VIFS];
};

struct pim_dm_if_facts {
	/* the group is dense there, and it has a neighbor */
	bool flood : 1;
	/* the group is sparse there, and a join or a member is in force */
	bool join : 1;
	/* the group is dense there, and it has a member */
	bool member : 1;
	/* another router won the Assert */
	bool lost : 1;
	/*
	 * How long a Prune waits for the Join of another router, in milliseconds.
	 * 0 when there is no other one.
	 */
	int64_t override;
	/* the only neighbor there, all zero for none and for more than one */
	pim_addr only;
};

/* What is there around the flow. It is read anew for each step. */
struct pim_dm_facts {
	/* the group is dense where the flow comes from */
	bool dense;
	/* packets came within the keep alive time */
	bool alive;
	/* the source is on the interface itself: nobody is told anything */
	bool connected;
	/* PIM_DM_NO_VIF without a route to the source */
	int iif;
	pim_addr rpf;

	/* the hold time of a Prune of ours, and two periods, in milliseconds */
	int64_t holdtime;
	int64_t graft_period;
	int64_t refresh_period;
	/* and how long a Join waits for that of another router, a random time */
	int64_t join_delay;

	/* interfaces from here on are not there */
	int n_ifs;
	struct pim_dm_if_facts ifs[PIM_DM_VIFS];
};

enum pim_dm_event_type {
	/* the surroundings are other ones, or the time has come */
	PIM_DM_EV_LOOK = 0,
	/* packets of the flow arrived from the RPF interface */
	PIM_DM_EV_PACKET,
	/* a new neighbor, or one that started again, on vif */
	PIM_DM_EV_NEIGHBOR,
	/* messages for this router that arrived on vif from an address */
	PIM_DM_EV_PRUNE,
	PIM_DM_EV_JOIN,
	PIM_DM_EV_GRAFT,
	PIM_DM_EV_GRAFT_ACK,
	PIM_DM_EV_REFRESH,
	/* messages for another router that were seen on vif */
	PIM_DM_EV_SEE_PRUNE,
	PIM_DM_EV_SEE_JOIN,
};

struct pim_dm_event {
	enum pim_dm_event_type type;
	int vif;
	pim_addr from;
	/* SEE_PRUNE and SEE_JOIN: the router that it is for */
	pim_addr to;
	/* PRUNE and SEE_PRUNE: its hold time in milliseconds */
	int64_t holdtime;
	/* REFRESH: the Prune Indicator, and whether it has hops left to go on */
	bool prune_indicator;
	bool goes_on;
};

enum pim_dm_msg {
	PIM_DM_MSG_NONE = 0,
	PIM_DM_MSG_PRUNE,
	PIM_DM_MSG_GRAFT,
	PIM_DM_MSG_JOIN,
};

struct pim_dm_actions {
	/* an output or the kind is another one */
	bool changed;
	/* for the RPF neighbor */
	enum pim_dm_msg msg;
	/* a State Refresh goes out of each interface that is not the RPF one */
	bool refresh;
	/* the wait of a Prune is over there: the routers of the LAN hear it again */
	bool echo[PIM_DM_VIFS];
	/* no packets, and no Prune in force, neither ours nor that of a neighbor */
	bool forget;
	/* when to look again, 0 for not at all */
	int64_t next;
};

extern void pim_dm_flow_step(struct pim_dm_flow *flow, const struct pim_dm_facts *facts,
			     const struct pim_dm_event *ev, int64_t now,
			     struct pim_dm_actions *act);

extern bool pim_dm_flow_has_output(const struct pim_dm_flow *flow);
extern const char *pim_dm_why2str(enum pim_dm_why why);

#endif /* _PIM_DM_FLOW_H */
