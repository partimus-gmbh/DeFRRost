// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What zebra does with the stale state of a restarted client in one VRF:
 * which event sweeps which families, and when the stale time runs.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_GR_RECORD_H
#define _ZEBRA_GR_RECORD_H

#include <stdbool.h>
#include <stdint.h>

/* the families a client says complete one by one */
enum zebra_gr_family {
	ZEBRA_GR_IPV4,
	ZEBRA_GR_IPV6,
	ZEBRA_GR_EVPN,
	ZEBRA_GR_NFAMILIES,
};

/* in a sweep: what belongs to no single family and is over with the restart as a whole */
#define ZEBRA_GR_WHOLE ZEBRA_GR_NFAMILIES

/*
 * The record of a client with graceful restart in one VRF. It guards what the
 * client's ended sessions said there: IPv4 and IPv6 routes, and in the record
 * of the EVPN VRF the EVPN state. All of a family is swept once the client is
 * complete in it, or when the stale time is over. The record of a session goes on
 * for the next one, until that end: it stays then if that session asked for it as
 * well, for a restart of its own.
 */
struct zebra_gr_record {
	/* the client is away: its session ended and no other one has taken over */
	bool away;
	/* the stale time runs */
	bool timer;
	/* it is over, and the end of it waits in zebra's queue behind its sweeps */
	bool over;
	/* the session that is there asked for the record, not only the one before it */
	bool asked;
	/* the session that has the record said that the family is complete */
	bool complete[ZEBRA_GR_NFAMILIES];
};

enum zebra_gr_event {
	/* the client will say that a family is complete, or it says so */
	ZEBRA_GR_PENDING,
	ZEBRA_GR_COMPLETE,
	/* the client asks for a record in the VRF */
	ZEBRA_GR_ENABLED,
	/* the client gives graceful restart up in the VRF */
	ZEBRA_GR_DISABLED,
	/*
	 * The session that has the record ends, the next one takes the record over.
	 * It can have given graceful restart up in the VRF before that: then nothing
	 * is kept for it.
	 */
	ZEBRA_GR_SESSION_ENDS,
	ZEBRA_GR_SESSION_BACK,
	ZEBRA_GR_SESSION_BACK_WITHOUT,
	/* the stale time is over, zebra's queue comes to the end of it */
	ZEBRA_GR_TIME_OVER,
	ZEBRA_GR_END_DUE,
	ZEBRA_GR_NEVENTS,
};

/* what zebra has to do, in the order of the fields */
struct zebra_gr_todo {
	/* a bit for each family to sweep, and for the whole, behind all that waits in the queue */
	uint8_t sweep;
	/* all of the stale time from now on */
	bool timer_starts;
	/* what is left of that of the older session's record, in place of an own one */
	bool timer_taken;
	bool timer_stops;
	/* ZEBRA_GR_END_DUE goes into the queue */
	bool end_waits;
	/* the record ends */
	bool ends;
};

/*
 * family is that of ZEBRA_GR_PENDING and ZEBRA_GR_COMPLETE, evpn whether the
 * VRF of the record is the one whose record guards the EVPN state now.
 */
extern struct zebra_gr_todo zebra_gr_record_step(struct zebra_gr_record *record,
						 enum zebra_gr_event event,
						 enum zebra_gr_family family, bool evpn);

/*
 * An older session of the client ends behind the one that has the record. older
 * is its own record of the VRF: what it said there is stale from now on too.
 * Without one (NULL) nothing of it was kept there. The older record is over
 * with this. older_first: the stale time of both runs, and that of the older
 * record is over before the other one: what it guards does not get more time.
 */
extern struct zebra_gr_todo zebra_gr_record_older_ends(struct zebra_gr_record *record,
						       const struct zebra_gr_record *older,
						       bool older_first, bool evpn);

/* the numbers of sessions, first to last */
struct zebra_gr_sessions {
	uint32_t first;
	uint32_t last;
};

/*
 * Whose words go when a session of a daemon ends: what these sessions said and
 * no record keeps. synchronous, session_id and number are those of the session.
 *
 * The main session of a daemon, asynchronous and with the id 0, takes what it said
 * and what the ones before it said. One beside it takes what it said itself and
 * no more: zebra ends all sessions of a daemon together, one by one.
 */
extern struct zebra_gr_sessions zebra_gr_session_ends(bool synchronous, uint32_t session_id,
						      uint32_t number);

#endif /* _ZEBRA_GR_RECORD_H */
