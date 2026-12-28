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
	/* of an all-active segment: broadcast may leave */
	EVPN_DF_WORD_FORWARDER = 2,
	/*
	 * Forwarder, and bgpd is sure that no other node is at the segment. It is the only
	 * word that outlives a session which zebra does not keep: nobody else forwards then.
	 * Never said of a single-active segment.
	 */
	EVPN_DF_WORD_ALONE = 3,
	/* of a single-active segment: this node's port alone serves the VLAN */
	EVPN_DF_WORD_OPEN = 4,
};

/* What the configuration says of a segment (lib/evpn_port_step.h). */
enum evpn_es_entry {
	EVPN_ES_ENTRY_ALL_ACTIVE = 0,
	EVPN_ES_ENTRY_SINGLE_ACTIVE,
	/* in either mode */
	EVPN_ES_ENTRY_DISABLED,
};

static inline bool evpn_df_opens(enum evpn_df_word word)
{
	return word == EVPN_DF_WORD_FORWARDER || word == EVPN_DF_WORD_ALONE ||
	       word == EVPN_DF_WORD_OPEN;
}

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
	/* bgpd's count of its words for the EVI, 0: it does not count */
	uint32_t count;
	/* that session is over and was not kept, and the word was EVPN_DF_WORD_ALONE */
	bool kept;
};

/* Whether there is another word than before, for all three. One with another count is another one. */
extern bool evpn_df_forget(struct evpn_df_said *said);
/* of_segment: the number of the segment. number and word are the message's. */
/* over: that session has ended, and what it said is read behind its end. */
extern bool evpn_df_hear(struct evpn_df_said *said, uint64_t of_segment, uint64_t number,
			 enum evpn_df_word word, uint32_t count, uint32_t session, bool over);
/*
 * stale: the session of the word was replaced, and said what it had to say again. A
 * kept word is not taken here, it has an end of its own.
 */
extern bool evpn_df_sweep(struct evpn_df_said *said, bool stale);

/* A session is over. */
struct evpn_df_end {
	uint32_t session;
	/* it restarts gracefully, and what it said stands, but for a word that opens a VLAN */
	bool held;
	/*
	 * It knew another node at the segment, or may have: zebra was told of one, an EVI of
	 * the segment has another word of it, or it said something that nobody read.
	 */
	bool other;
};

/*
 * EVPN_DF_WORD_OPEN always ends with its session. While nobody hears the other nodes, one
 * of them can have forgotten this one and open too, which is a loop.
 *
 * The word of a node that was alone is kept, if this very session said it. One that was
 * kept before goes, however this session ends: it did not get to say what it knew.
 */
extern bool evpn_df_session_ends(struct evpn_df_said *said, const struct evpn_df_end *end);
/* The time for which a word is kept is over. No other word goes. */
extern bool evpn_df_kept_ends(struct evpn_df_said *said);

/*
 * The most seconds for which a word is kept, from the end of the session. Nobody hears
 * of a peer that comes meanwhile, which then forwards beside this node.
 */
#define EVPN_DF_KEEP_SEC 120

/* What an add to session says beside the number: the word of an earlier session is there. */
enum evpn_df_older {
	EVPN_DF_OLDER_NONE = 0,
	/* the session was kept, so the word stands until the new one knows as much */
	EVPN_DF_OLDER_HELD,
	/* it was not kept, and its node was alone */
	EVPN_DF_OLDER_KEPT,
};

extern enum evpn_df_older evpn_df_older(const struct evpn_df_said *said, uint32_t session);

enum evpn_df_role_reason {
	EVPN_DF_ROLE_NOT_LOCAL,
	EVPN_DF_ROLE_BYPASS,
	EVPN_DF_ROLE_PORT_DOWN,
	/* bgpd does not know of the EVI, so nobody sends to this node for it */
	EVPN_DF_ROLE_NOT_ANNOUNCED,
	/* the entry is disabled */
	EVPN_DF_ROLE_DISABLED,
	/* the port of an all-active segment is closed until bgpd frees it */
	EVPN_DF_ROLE_LOCKED,
	EVPN_DF_ROLE_NO_WORD,
	/* bgpd's word opens the VLAN, and the lease of open ports does not hold (lib/evpn_lease.h) */
	EVPN_DF_ROLE_NOT_HELD,
	EVPN_DF_ROLE_KEPT,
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
	enum evpn_es_entry entry;
	/* struct evpn_port_lock */
	bool locked;
	enum evpn_df_word word;
	bool kept;
	/* no VLAN of a single-active segment may be open now, whatever the word */
	bool lapsed;
};

/* The first reason that applies decides, in the order of the enum. */
extern struct evpn_df_role evpn_df_role(const struct evpn_df_role_facts *facts);
extern const char *evpn_df_role_reason_text(enum evpn_df_role_reason reason);

/* For how many of the EVIs at the port this node forwards. */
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
 * An EVI waits 3 s for the routes of the others (RFC 7432 section 8.5), and until
 * the others have the routes by which this node stands for it. So no two nodes open
 * while each route arrives within that time.
 *
 * On a single-active segment it does so each time this node comes to stand for it:
 * two open ports are a loop there. What zebra has of an earlier session stays open
 * meanwhile. And it does so behind the end of the node that forwarded: one that has
 * lost its neighbors, or whose bgpd is dead, closes a moment behind the loss of its
 * routes here, and not before it.
 *
 * On an all-active one it does so only at the beginning of a segment, when the routes of all its EVIs
 * are under way. The beginning is over when each EVI that is known has had its wait,
 * so EVIs that come one behind the other are all part of it, and 60 s behind the
 * first ES route at the latest: one that never gets its routes holds nobody up. An
 * EVI that comes to stand later, since it is new or its port came back, opens at
 * once: two nodes let its broadcast out for as long as its routes are under way.
 */
#define EVPN_DF_WAIT_MS	 3000
#define EVPN_DF_FIRST_MS 60000

enum evpn_df_wait {
	EVPN_DF_WAIT_BEFORE = 0,
	EVPN_DF_WAIT_RUNS,
	/* its 3 s are over, and a route that was received by then can still come to count */
	EVPN_DF_WAIT_WORK,
	EVPN_DF_WAIT_OVER,
};

/* Who ends that work tells nobody: the ms until the next look. */
#define EVPN_DF_WORK_LOOK_MS 100

/* Zeroed: EVPN_DF_WAIT_BEFORE. The times are in ms, of any clock that never goes back. */
struct evpn_df_timer {
	enum evpn_df_wait wait;
	/* EVPN_DF_WAIT_RUNS: when it began */
	uint64_t since;
	/*
	 * EVPN_DF_WAIT_WORK of an EVI: the first look at which all that was read within its
	 * 3 s was parsed, 0: none was yet
	 */
	uint64_t parsed;
};

/*
 * One look at the beginning of a segment. out: this node's ES route is in the table.
 * may_leave: the instance sends its updates. It begins once, and ends here by its time.
 */
extern void evpn_df_first_look(struct evpn_df_timer *first, bool out, bool may_leave, uint64_t now);
/*
 * Behind the looks at the EVIs. evis: those that are known, none is no reason to end.
 * served: those of them that had their wait, and whose bridge domains have the routes
 * that came before them. started: more of them are not on their way from a zebra that
 * still tells what it has, nor does this process still start.
 */
extern void evpn_df_first_end(struct evpn_df_timer *first, unsigned int evis, unsigned int served,
			      bool started);
/* The ms until a beginning that runs is over by its time, else 0. */
extern unsigned int evpn_df_first_rest(const struct evpn_df_timer *first, uint64_t now);
/*
 * How far the packets of one neighbor are parsed, by the time at which they were read. They
 * are parsed in that order, so a mark behind those that wait at one look is passed when as
 * many were taken. One that goes on sending holds nobody up by that. Zeroed: no mark.
 *
 * A packet is read when the queue has it. Not known at a look is what is still in the
 * kernel's socket, and what the I/O thread has taken from there and not put into the queue
 * yet, which takes a median of 12.5 microseconds with 20,000 routes. Its routes are as good
 * as routes that come behind the look.
 */
struct evpn_df_read {
	/* what was read up to then is parsed */
	uint64_t until;
	/* the number of packets taken when the mark is passed, and when it was put, 0: none is */
	uint64_t mark;
	uint64_t since;
};

/*
 * taken: the packets that were taken from the queue ever. left: those in it now. Returns
 * until. The caller looks again while it needs a later one.
 */
extern uint64_t evpn_df_read_look(struct evpn_df_read *read, uint64_t taken, uint64_t left,
				  uint64_t now);

/* What was received and may not count yet, at one moment. */
struct evpn_df_received {
	/*
	 * since when a route that the election goes by waits for zebra's answer about its next
	 * hop, of the one that waits longest, 0: none does
	 */
	uint64_t owed;
	/* evpn_df_read_look() of the neighbor that is behind the others */
	uint64_t until;
};

/*
 * One look at the wait of an EVI, behind the one at its segment. stands: this node
 * stands for the EVI, by its own routes. One that does no more has no wait. left: the
 * node that forwarded, another one, stands for it no more since the last look.
 *
 * The end of a time and an End-of-RIB say that a route was received, and not that the
 * election knows it. So behind its 3 s an EVI waits until what was read by then is parsed,
 * then until zebra has answered about the next hops that were asked for by then. An all-active
 * one waits so until the beginning of the segment is over by its time at the latest, a
 * single-active one for the same time from its own beginning. A route that asks behind that
 * look was not among those of the 3 s. received can be from before now: what was read since
 * is no reason to wait.
 */
extern void evpn_df_wait_look(struct evpn_df_timer *wait, const struct evpn_df_timer *first,
			      bool single_active, bool stands, bool left,
			      const struct evpn_df_received *received, uint64_t now);
/* The ms until the next look at a wait that is not over, else 0. */
extern unsigned int evpn_df_wait_rest(const struct evpn_df_timer *wait, uint64_t now);
/* evpn_df_wait_look() can take it a step on for the time alone */
extern bool evpn_df_wait_due(const struct evpn_df_timer *wait, uint64_t now);
/*
 * Whether a neighbor has told all it has, and the election knows it. told: the answer of
 * the look before in this session. marker: its End-of-RIB is parsed, and so is what came in
 * front of it. open: zebra owes an answer about the next hop of a route that the election
 * goes by.
 */
extern bool evpn_df_neighbor_told(bool told, bool marker, bool open);

/* What bgpd keeps at a local EVI of a segment. */
struct evpn_df_teller {
	/* of zebra's last add */
	uint64_t number;
	/* what zebra has of an earlier session for this life */
	enum evpn_df_older older;
	/* what was said for this life, EVPN_DF_WORD_NONE: nothing yet */
	enum evpn_df_word told;
	/* the first word behind the hold was said: this life waits no more */
	bool released;
	/*
	 * This session said a word for this life. An add that says EVPN_DF_OLDER_KEPT can have
	 * been on its way then, and no kept word is left for its time to end.
	 */
	bool said;
};

/*
 * zebra told of the segment. same: with the number bgpd had, and bgpd had it
 * from this zebra. Otherwise all lives of before are over.
 */
extern void evpn_df_teller_segment(struct evpn_df_teller *teller, bool same);
/*
 * zebra told of the EVI. known: bgpd had it from this zebra. With the number bgpd had it is
 * the same life, and zebra has what was said for it: told again nothing begins.
 */
extern void evpn_df_teller_add(struct evpn_df_teller *teller, uint64_t number,
			       enum evpn_df_older older, bool known);

struct evpn_df_tell_facts {
	bool single_active;
	/* the segment or the EVI is one of an earlier zebra, not told again yet */
	bool stale;
	/* the segment has no RD, and the pass that gives them is due */
	bool rd_awaited;
	/* bgpd's own table still waits for the routes of the peers after a restart */
	bool table_waits;
	/* the routes that came before the bridge domain are not all in its table yet */
	bool import_waits;
	/* of the EVI */
	enum evpn_df_wait wait;
	/* another node is known at the segment, by whichever route */
	bool other;
	/* there is none: the neighbors have told all they have, and the segment is all-active */
	bool sure;
	/*
	 * This node's ES route could be out, and waits until it is known who is in charge
	 * (lib/evpn_df_own.h). So this node is not elected. The segment is all-active: a
	 * single-active port stays closed until this node had its wait
	 */
	bool returns;
};

/*
 * The word that is due. word: by the election alone (evpn_port_evi_word()). Only
 * EVPN_DF_WORD_FORWARDER becomes another one.
 *
 * A kept word opened the EVI for a node that was alone. Once another one is known it is
 * closed until this node has had its wait, as one that starts.
 *
 * A node that returns to a segment where it knows nobody is EVPN_DF_WORD_FORWARDER for a
 * life that had a held word: bgpd restarted gracefully, and nobody else would forward. It
 * is not EVPN_DF_WORD_ALONE before its route is out, for the others do not see it.
 */
extern enum evpn_df_word evpn_df_due(const struct evpn_df_teller *teller,
				     const struct evpn_df_tell_facts *facts,
				     enum evpn_df_word word);

/* What keeps a word from being said */
enum evpn_df_hold {
	EVPN_DF_HOLD_NONE = 0,
	EVPN_DF_HOLD_STALE,
	EVPN_DF_HOLD_RD,
	EVPN_DF_HOLD_IMPORT,
	EVPN_DF_HOLD_TABLE,
	EVPN_DF_HOLD_WAIT,
	EVPN_DF_HOLD_OWN,
};

/*
 * What word waits for. At a single-active segment a word that opens nothing waits for
 * nothing but a stale number. At an all-active one EVPN_DF_WORD_NOT waits for no time, but
 * where zebra holds a word, that one is right until bgpd knows as much as its
 * predecessor did.
 *
 * That a word was held frees the life from the wait on an all-active segment only.
 *
 * The import holds a life that was released too: new route targets bring a new walk,
 * and until its end this node may see nobody else.
 *
 * Nothing but a new zebra holds what takes EVPN_DF_WORD_ALONE back when another node is
 * known. And a kept word stands while this node knows nobody, itself included.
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

/* What stands between a segment and its ES route, for one that has none out. */
struct evpn_df_old_facts {
	bool connected;
	/* zebra did not name all that it has, so another word can be there */
	bool replay_open;
	/* evpn_df_unsaid() of one of its EVIs */
	bool unsaid;
	/* a word of it was given to the connection and did not get into the socket */
	bool buffered;
};

/*
 * bgpd restarted gracefully, and zebra still has roles that this bgpd did not replace. With
 * a new ES route another node can take the role while zebra goes on by the one of before:
 * the route is held until the last word is replaced. Nothing but that ends the hold, no
 * time and no table: a word that could not be sent is not replaced, and what zebra has not
 * named is not known to be. Without zebra it stays, as nobody forwards for this node then
 * whom it could speak for.
 *
 * The End-of-RIB is held as long: it takes the ES route of before away at the neighbors,
 * which does what a new one does. They keep that route for their stale time at most, and
 * not through a second restart: there the promise ends.
 *
 * Each fact has its end, and whoever ends one asks for the next look.
 */
extern bool evpn_df_old_stands(const struct evpn_df_old_facts *facts);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_EVPN_DF_WORD_H */
