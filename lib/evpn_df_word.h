// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The word that takes the election of the forwarder from bgpd to zebra
 * (ZEBRA_EVPN_ES_ROLE): for one EVI of a local Ethernet segment, whether this
 * node lets broadcast out at the segment's port.
 *
 * A word is made for one life of the EVI at the segment. zebra ends a life when
 * the port goes down, the segment is attached anew, the EVI is ready no more or
 * has another VLAN, and forgets the word in the same step. It numbers the lives
 * and says the number in what it tells bgpd. bgpd returns it with the word, and
 * a word with another number is not heard: that of the new life is on its way.
 *
 * All functions here ask nothing but their arguments.
 */

#ifndef _FRR_EVPN_DF_WORD_H
#define _FRR_EVPN_DF_WORD_H

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* The numbers in the message. */
enum evpn_df_word {
	/* nothing is said. As a message: what was said is over */
	EVPN_DF_WORD_NONE = 0,
	EVPN_DF_WORD_NOT = 1,
	EVPN_DF_WORD_FORWARDER = 2,
};

/*
 * The segment and each of its EVIs have a number, drawn from one count of
 * zebra's process that begins with 1. The later one names the life.
 */
static inline uint64_t evpn_df_life(uint64_t of_segment, uint64_t of_evi)
{
	return of_segment > of_evi ? of_segment : of_evi;
}

/* ------------------------------------------------------------------ */
/* zebra: the word is heard and kept at the EVI of the segment        */
/* ------------------------------------------------------------------ */

struct evpn_df_said {
	/* of the EVI. Drawn anew when a new life of it is told to bgpd */
	uint64_t number;
	enum evpn_df_word word;
	/* the session that said it, 0: no word */
	uint32_t session;
};

/* Whether there is another word than before, for all three. */
extern bool evpn_df_forget(struct evpn_df_said *said);
/* of_segment: the number of the segment. number and word are the message's. */
extern bool evpn_df_hear(struct evpn_df_said *said, uint64_t of_segment, uint64_t number,
			 enum evpn_df_word word, uint32_t session);
/* stale: the session of the word was replaced, and said what it had to say again */
extern bool evpn_df_sweep(struct evpn_df_said *said, bool stale);

/* What an add to session says beside the number: an earlier session's word is kept. */
extern bool evpn_df_held(const struct evpn_df_said *said, uint32_t session);

enum evpn_df_role_reason {
	EVPN_DF_ROLE_NOT_LOCAL,
	EVPN_DF_ROLE_BYPASS,
	EVPN_DF_ROLE_PORT_DOWN,
	/* bgpd does not know of the EVI, so nobody sends to this node for it */
	EVPN_DF_ROLE_NOT_ANNOUNCED,
	EVPN_DF_ROLE_NO_WORD,
	EVPN_DF_ROLE_SAID,
};

struct evpn_df_role {
	bool forwards;
	enum evpn_df_role_reason reason;
};

/* What a role stands on. */
struct evpn_df_role_facts {
	bool local;
	/* LACP bypass: the port is one of its own and lets everything out */
	bool bypass;
	bool port_up;
	/* bgpd was told of the EVI */
	bool announced;
	enum evpn_df_word word;
};

/* The first reason that applies decides, in the order of the enum. */
extern struct evpn_df_role evpn_df_role(const struct evpn_df_role_facts *facts);
extern const char *evpn_df_role_reason_text(enum evpn_df_role_reason reason);

/* For how many of the EVIs that bgpd was told of this node forwards. */
enum evpn_df_extent {
	/* there is no EVI: nobody to forward for */
	EVPN_DF_NO_EVI,
	EVPN_DF_FOR_NONE,
	EVPN_DF_FOR_SOME,
	EVPN_DF_FOR_ALL,
};

extern enum evpn_df_extent evpn_df_extent(bool bypass, unsigned int evis, unsigned int forwarding);

/* ------------------------------------------------------------------ */
/* bgpd: when the word is said                                        */
/* ------------------------------------------------------------------ */

/*
 * A segment waits 3 s for the ES routes of the others (RFC 7432 section 8.5),
 * once, from the moment this node's own route is out and may leave.
 */
enum evpn_df_wait {
	EVPN_DF_WAIT_BEFORE = 0,
	EVPN_DF_WAIT_RUNS,
	EVPN_DF_WAIT_OVER,
};

/* out: the route is in the table. may_leave: the instance sends its updates. */
extern bool evpn_df_wait_begins(enum evpn_df_wait wait, bool out, bool may_leave);

/* What bgpd keeps at a local EVI of a segment. */
struct evpn_df_teller {
	/* of zebra's last add */
	uint64_t number;
	/* zebra has the word of an earlier session for this life */
	bool held;
	/* what was said for this life, EVPN_DF_WORD_NONE: nothing yet */
	enum evpn_df_word told;
	/* the first word behind the hold was said: this life waits no more */
	bool released;
};

/*
 * zebra told of the segment. same: with the number bgpd had, and bgpd had it
 * from this zebra. Otherwise all lives of before are over.
 */
extern void evpn_df_teller_segment(struct evpn_df_teller *teller, bool same);
/* zebra told of the EVI. known: bgpd had it from this zebra. */
extern void evpn_df_teller_add(struct evpn_df_teller *teller, uint64_t number, bool held,
			       bool known);

struct evpn_df_tell_facts {
	/* the segment or the EVI is one of an earlier zebra, not told again yet */
	bool stale;
	/* the segment has no RD, and the pass that gives them is due */
	bool rd_awaited;
	/* bgpd's own table still waits for the routes of the peers after a restart */
	bool table_waits;
	enum evpn_df_wait wait;
};

/* What keeps a word from being said */
enum evpn_df_hold {
	EVPN_DF_HOLD_NONE = 0,
	EVPN_DF_HOLD_STALE,
	EVPN_DF_HOLD_RD,
	EVPN_DF_HOLD_TABLE,
	EVPN_DF_HOLD_WAIT,
};

/*
 * What word waits for. EVPN_DF_WORD_NOT opens nothing and waits for no time. But
 * where zebra holds a word, that one is right until bgpd knows as much as its
 * predecessor did.
 */
extern enum evpn_df_hold evpn_df_hold(const struct evpn_df_teller *teller,
				      const struct evpn_df_tell_facts *facts,
				      enum evpn_df_word word);
/* Whether word can be said now. */
extern bool evpn_df_may_tell(const struct evpn_df_teller *teller,
			     const struct evpn_df_tell_facts *facts, enum evpn_df_word word);
/* The message with word was sent. */
extern void evpn_df_teller_told(struct evpn_df_teller *teller, enum evpn_df_word word);
/*
 * zebra has a word that it would take away at the end of bgpd's restart, since
 * this bgpd has not said its own.
 */
extern bool evpn_df_unsaid(const struct evpn_df_teller *teller);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_EVPN_DF_WORD_H */
