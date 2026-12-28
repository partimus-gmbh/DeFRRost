// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Whether zebra kept anything of an earlier bgpd, and what follows from that for
 * the restart of this one.
 *
 * zebra says it once for each connection, in front of the end of its VRF
 * inventory (ZEBRA_GR_KEPT). A bgpd whose zebra is new as well, as on a machine
 * that boots, has nothing to protect: it does not say that forwarding was
 * preserved, and its tables wait for nobody.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_BGP_GR_KEPT_H
#define _FRR_BGP_GR_KEPT_H

#include <stdbool.h>

#include "zclient.h"

struct bgp;
struct peer;

/* How long a session waits for the word of zebra, from the start of bgpd on. */
#define BGP_GR_KEPT_WAIT_MS 2000

enum bgp_gr_told {
	/* no inventory of zebra has ended yet */
	BGP_GR_TOLD_NOT_YET,
	/* the last one had no word in it: a zebra that does not know it */
	BGP_GR_TOLD_NO_WORD,
	BGP_GR_TOLD_WORD,
};

/*
 * What bgpd knows of zebra. The word stands until that of a later connection takes its
 * place. That is only while something restarts: zebra can start again under a bgpd that
 * runs, and the restart of bgpd was before that.
 */
struct bgp_gr_told_state {
	enum bgp_gr_told told;
	/* a word has begun on the connection that is there */
	bool begun;
	/* the time that a session waits for it runs */
	bool waits;
};

enum bgp_gr_told_event {
	/* bgpd starts, with a zebra to connect to or without one */
	BGP_GR_TOLD_START,
	BGP_GR_TOLD_START_ALONE,
	/* a message of the word, and the end of the inventory, which ends the word */
	BGP_GR_TOLD_MESSAGE,
	BGP_GR_TOLD_INVENTORY_OVER,
	/* that end when no instance restarts any more */
	BGP_GR_TOLD_INVENTORY_LATE,
	/* the connection is lost */
	BGP_GR_TOLD_LOST,
	/* the time is over */
	BGP_GR_TOLD_TIME_OVER,
	BGP_GR_TOLD_NEVENTS,
};

struct bgp_gr_told_todo {
	bool timer_starts;
	bool timer_stops;
	/* what is left of a word that never ended goes, the message begins another one */
	bool word_begins;
	/* the word counts from now on: a table that waits looks for whom */
	bool word_counts;
	/* the sessions that waited start */
	bool sessions_start;
};

extern struct bgp_gr_told_todo bgp_gr_told_step(struct bgp_gr_told_state *state,
						enum bgp_gr_told_event event);

/* Whether a session waits for the word before it starts. */
extern bool bgp_gr_told_awaited(const struct bgp_gr_told_state *state);

/* What decides whether anything of a family was kept. */
struct bgp_gr_kept_facts {
	enum bgp_gr_told told;
	/* by the word zebra keeps the family in the VRF */
	bool kept;
	/* bgpd installs no route, in no VRF or not for this instance (a view) */
	bool installs_nothing;
	/* the family has clients of a route reflector or a route server */
	bool clients;
	/* it is L2VPN EVPN, and an EVPN domain runs on this node */
	bool evpn;
	bool evpn_domain;
};

/*
 * Whether this node only passes the routes of the family on. What is forwarded by
 * them is forwarded elsewhere, and a restart of this node takes nothing from it. A
 * node with clients can forward by the family as well: nobody can say it of the
 * family as a whole then, so it counts as one that passes on.
 */
extern bool bgp_gr_passes_on(const struct bgp_gr_kept_facts *facts);

/* Whether the family has nothing that a restart could take: zebra said so. */
extern bool bgp_gr_kept_nothing(const struct bgp_gr_kept_facts *facts);

/*
 * The Forwarding State bit of a family. restarts: the restart of the instance is
 * under way. configured: the configuration, or the way bgpd was started, says that
 * forwarding goes on over it.
 */
extern bool bgp_gr_forwarding_kept(bool restarts, bool configured, bool kept_nothing);
/*
 * The same bit of the long-lived capability (RFC 9494). It goes out with a session that
 * only flapped as well: what was not kept at the start of bgpd says nothing of that.
 */
extern bool bgp_gr_forwarding_kept_long(bool restarts, bool kept_nothing);

/* ---- the word as it is now ---- */

/* bgpd starts, in front of its first connection to zebra. And it ends. */
extern void bgp_gr_kept_start(void);
extern void bgp_gr_kept_finish(void);
/* ZEBRA_GR_KEPT, ZEBRA_VRF_INVENTORY_DONE, and the end of the connection */
extern int bgp_gr_kept_message(ZAPI_CALLBACK_ARGS);
extern int bgp_gr_kept_inventory_over(ZAPI_CALLBACK_ARGS);
extern void bgp_gr_kept_zebra_lost(void);

/*
 * Whether a table has nothing that this start of bgpd could take from anybody: it
 * waits for no neighbor then (bgp_gr_awaited()).
 */
extern bool bgp_gr_table_kept_nothing(const struct bgp *bgp, afi_t afi, safi_t safi);
/* The Forwarding State bit that a neighbor gets for a family. */
extern bool bgp_gr_says_forwarding(const struct bgp *bgp, afi_t afi, safi_t safi);
/* The one in the long-lived capability. */
extern bool bgp_gr_says_forwarding_long(const struct bgp *bgp, afi_t afi, safi_t safi);
/*
 * Whether the session of a neighbor, to which that bit would go, waits for the word:
 * for BGP_GR_KEPT_WAIT_MS from the start of bgpd on at most. Declared in bgpd.h, for
 * BGP_PEER_START_SUPPRESSED().
 */

#endif /* _FRR_BGP_GR_KEPT_H */
