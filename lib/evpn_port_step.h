// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Whether the port of a local Ethernet segment is closed, for both daemons.
 *
 * The port of a single-active or disabled segment is closed: no frame of a VLAN
 * goes in or out there, but for those that bgpd's word opens. The port of an
 * all-active segment is not, unless it is locked: it is one of two nodes that do
 * not say the same mode, or it was closed and nobody has said yet that it may
 * open. Known unicast needs no word there, so the question has one answer for all
 * its EVIs, and only bgpd knows when it has heard enough for each of them. It says
 * so in one word for the port, beside the words of the EVIs (lib/evpn_df_word.h).
 *
 * A port that was closed opens by that word and never by time. The word carries
 * the newest number that bgpd has read of the segment, and one that was made
 * before the last thing zebra told opens nothing.
 *
 * All functions here ask nothing but their arguments.
 */

#ifndef _FRR_EVPN_PORT_STEP_H
#define _FRR_EVPN_PORT_STEP_H

#include <stdbool.h>
#include <stdint.h>

#include "lib/evpn_df_word.h"

#ifdef __cplusplus
extern "C" {
#endif

extern enum evpn_es_entry evpn_es_entry(bool single_active, bool disabled);

/* The numbers in the message. */
enum evpn_port_word {
	/* bgpd has not heard enough. What was said stands */
	EVPN_PORT_WAIT = 0,
	EVPN_PORT_SHUT = 1,
	EVPN_PORT_FREE = 2,
};

extern const char *evpn_port_word_text(enum evpn_port_word word);

/*
 * What is known of the first routes of the neighbors. One state: who moves it wakes
 * all that read it.
 */
enum evpn_first_routes {
	/* no session is up that gave its own */
	EVPN_FIRST_ROUTES_NONE = 0,
	/* they were in, and of those that are waited for each is new. What is open stays */
	EVPN_FIRST_ROUTES_HEARD,
	EVPN_FIRST_ROUTES_IN,
};

/* What bgpd's word for the port stands on. */
struct evpn_port_facts {
	enum evpn_es_entry entry;
	/* zebra has told all that it had when its session began, each EVI among them */
	bool replayed;
	/* the time in which the others hear of a changed segment runs */
	bool waits;
	enum evpn_first_routes first_routes;
	/* local EVIs whose word waits, or whose bridge domain does not have all routes yet */
	unsigned int undecided;
	/* local EVIs that a node of the other mode has too */
	unsigned int differ;
};

/* What closes comes first and waits for nothing. */
extern enum evpn_port_word evpn_port_say(const struct evpn_port_facts *facts);

struct evpn_port_lock {
	bool locked;
	/*
	 * EVPN_PORT_FREE counted since the segment is at the port: what an earlier
	 * zebra left there says nothing any more.
	 */
	bool freed;
};

/* The segment comes to the port. */
extern void evpn_port_attach(struct evpn_port_lock *lock, enum evpn_es_entry entry);
/* These return whether the port was not locked before and is now, or the other way. */
extern bool evpn_port_entry(struct evpn_port_lock *lock, enum evpn_es_entry entry);
/* newest: with the last number that zebra drew for the segment or for one of its EVIs */
extern bool evpn_port_hear(struct evpn_port_lock *lock, enum evpn_es_entry entry,
			   enum evpn_port_word word, bool newest);
/*
 * Whether a word for the port is for the segment as it is there now. told: the number that
 * zebra drew when it told bgpd of the segment, or 0 without that. A word that bgpd made
 * before is for nothing that is left, whatever it says. newest: the number of the word.
 */
extern bool evpn_port_word_counts(uint64_t told, uint64_t newest);
/* The port has rows that only a closed one has, and this zebra did not write them. */
extern bool evpn_port_found_closed(struct evpn_port_lock *lock);

/* No VLAN is open but by its word. */
extern bool evpn_port_closed(const struct evpn_port_lock *lock, enum evpn_es_entry entry);

/*
 * Whether word makes this node the forwarder of an EVI. The word names the mode:
 * the forwarder of an all-active segment may have an open port beside it, that of
 * a single-active one may not. So one that was made for the other mode is none. At
 * a locked port nobody forwards.
 */
extern bool evpn_port_forwards(const struct evpn_port_lock *lock, enum evpn_es_entry entry,
			       enum evpn_df_word word);

/* What bgpd's word for an EVI stands on, but for the time it waits. */
struct evpn_port_evi_facts {
	enum evpn_es_entry entry;
	/* this node is the forwarder by the election */
	bool elected;
	/* a node of the other mode has the EVI too */
	bool differs;
	/* an all-active segment does not ask for them */
	enum evpn_first_routes first_routes;
	/* the EVI is open, so they were in */
	bool open;
	/* a single-active one: evpn_lease_may_open() of lib/evpn_lease.h */
	bool held;
};

/* Enough is known of the peers for an open EVI of a single-active segment. */
extern bool evpn_port_evi_heard(const struct evpn_port_evi_facts *facts);
/* The word for an EVI once nothing holds it back (evpn_df_hold()). */
extern enum evpn_df_word evpn_port_evi_word(const struct evpn_port_evi_facts *facts);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_EVPN_PORT_STEP_H */
