// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The rules of a restarting table: one family of one instance.
 *
 * After a restart a table waits for its neighbors before it selects, and two
 * others wait for the table. zebra keeps the entries of the life before until
 * it hears COMPLETE, a neighbor keeps the routes until it gets End-of-RIB. Who
 * hears such a word throws away what was not said again, so a word may go only
 * behind every route of the table, those included that bgpd makes from the
 * routes of another table: a leaked route, a type 5 route.
 *
 * - The wait of a table opens and ends, and it is complete when its routes are
 *   selected (bgp_gr_wait_opens(), bgp_gr_table_hold()).
 * - The routes of a table can also wait for zebra: for an answer about a next
 *   hop, for its replay of the EVPN state. That work holds the table for a
 *   time (bgp_gr_answers_over()) and COMPLETE as long as it is open. Nobody
 *   says when it closes, it is looked at again (bgp_gr_look_again()).
 * - Its own wait has ended when also the copies that its routes make in other
 *   tables are in the queues of those (bgp_gr_own_ended()).
 * - A wait can open in the window of its instance (bgp_gr_window_open()). When
 *   all of bgpd restarts, that is over when no table waits (bgp_gr_restart_over()).
 * - A word is due when the table and the tables that feed it have ended
 *   (bgp_gr_word_due()). A due word goes the way of the routes, through the
 *   selection queue and the queue to zebra (bgp_gr_word_step()).
 *
 * Nothing here reads or changes anything but its arguments.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_BGP_GR_TABLE_H
#define _FRR_BGP_GR_TABLE_H

#include <stdbool.h>
#include <stdint.h>
#include <time.h>

/*
 * What decides whether zebra keeps the routes of an instance over a restart of
 * bgpd. Then the instance has a record at zebra, and its tables wait.
 */
struct bgp_gr_retention_facts {
	/* the mode in effect is restarter, of the instance or of all instances */
	bool mode_restarter;
	/* the instance has a mode of its own written, whatever it says */
	bool mode_written;
	/* it has neighbors, and graceful restart is in effect at one */
	bool neighbors;
	bool neighbor_restarter;
	/* the configuration makes its VRF an IP-VRF of EVPN */
	bool evpn_tenant;
	/* the EVPN instance keeps its state: that one never follows another */
	bool evpn_retains;
};

enum bgp_gr_retention {
	BGP_GR_RETAINS_NOTHING,
	/* by its mode or a neighbor */
	BGP_GR_RETAINS_BY_ITSELF,
	/* as a tenant of an EVPN instance that does */
	BGP_GR_RETAINS_BY_EVPN,
};

/*
 * By itself an instance goes by what is in effect at its neighbors, and by the
 * mode while it has none. With every neighbor disabled it restarts for nobody.
 *
 * The routes a tenant imports from EVPN come from the neighbors of the EVPN
 * instance, so it follows that one unless its own mode is written. The mode of
 * all instances or of a neighbor is no word of the tenant about that.
 */
extern enum bgp_gr_retention bgp_gr_retention(const struct bgp_gr_retention_facts *facts);

/*
 * What decides whether zebra is told that nothing is kept in a VRF. It can have
 * a record of the bgpd before, which only a word of this one ends before the
 * stale time does.
 */
struct bgp_gr_vrf_facts {
	/* the configuration is read: before that no VRF has its instance */
	bool loaded;
	/* there is a connection to zebra, which has told the VRF */
	bool connected;
	bool known;
	/* the VRF has an instance, and its routes are kept (bgp_gr_retention()) */
	bool retained;
	/* bgpd ends: the records are for the next one */
	bool terminating;
};

/*
 * Whether zebra is told now that it has nothing to keep in the VRF. To be asked
 * when one of the first three facts becomes true. For the end of what is
 * retained its instance speaks.
 */
extern bool bgp_gr_vrf_keeps_nothing(const struct bgp_gr_vrf_facts *facts);

/* Who asks whether the wait of a table opens. */
enum bgp_gr_opener {
	/* the end of a load of the configuration, with or without neighbors */
	BGP_GR_OPENER_LOAD,
	/* a neighbor with the family that comes up */
	BGP_GR_OPENER_NEIGHBOR,
	/* the end of the EVPN wait, for a table with deferred imports */
	BGP_GR_OPENER_EVPN_WAIT,
	/* the end of the first tier, for the wait for multihop neighbors */
	BGP_GR_OPENER_SECOND_TIER,
	/* these for the L2VPN EVPN table of the EVPN instance: each look at the tables */
	BGP_GR_OPENER_EVPN_ROLE,
	/* and the commit that gave it the role, or its first neighbor with the family */
	BGP_GR_OPENER_EVPN_MOVE,
};

/* What lets a wait of an instance open. */
struct bgp_gr_window {
	/* the startup time of the instance runs */
	bool startup;
	/* all of bgpd restarts, and has not read its configuration yet */
	bool loading;
	/* it restarts, and a table of the instance waits for neighbors */
	bool neighbors_awaited;
};

/*
 * Whether a wait of the instance can open. That the rest of bgpd still restarts
 * is no reason: the restart waits for the tables that are open. If they could
 * wait for one that can open because of the restart, nothing would end the two.
 */
extern bool bgp_gr_window_open(const struct bgp_gr_window *window);

/*
 * Whether the restart of all of bgpd is over: the configuration is read, or the
 * time for that is up, and no table of an instance that stays is open. Nobody
 * has to say that one of the two became true, it is looked at again
 * (bgp_gr_look_again()).
 */
extern bool bgp_gr_restart_over(bool load_over, bool table_open);

struct bgp_gr_wait {
	/* the wait has opened in this life of bgpd */
	bool opened;
	/* a tier has ended, its timer runs */
	bool first_tier_over;
	bool first_timer_runs;
	bool second_tier_over;
	bool second_timer_runs;
	/* the table is complete */
	bool complete;
	/* the table waits for its own neighbors later: the load has not ended */
	bool own_wait_to_come;
	/* these for the EVPN instance: the load has ended, and the wait counts as one to come */
	bool can_open;
	/* a neighbor owes End-of-RIB */
	bool owing;
	/* zebra has not heard that the table is complete */
	bool unsaid;
	/* a table with imports of EVPN routes is not complete */
	bool imports_wait;
};

/*
 * Whether the wait opens, for the second tier whether its timer starts: that one
 * is a part of a wait that opened. A tier
 * that has ended does not open again: no neighbor sends another End-of-RIB
 * that would end it. A table that ended without a wait can still open one.
 *
 * The EVPN wait is that of the instance that has the role now. The tenants wait
 * for it also while it can still open. Behind the load that has to have an end,
 * and no neighbor may come that brings it: so a table that never opened does it
 * at the next look, with its timer. Without a neighbor to wait for it ends then.
 *
 * Its table can have ended with nobody to wait for, before a commit gave it the
 * role or its first neighbor with the family. That one owes what the imports
 * wait for, so the wait opens again. Not when the table has given its word, when
 * no import waits, or behind a commit that moved neither.
 */
extern bool bgp_gr_wait_opens(enum bgp_gr_opener opener, const struct bgp_gr_wait *wait);

/*
 * How far away a neighbor is. Of another AS its configuration says it, of this
 * AS its session does. Of one that had no session yet nobody knows.
 */
enum bgp_gr_distance {
	BGP_GR_DIRECT,
	BGP_GR_DISTANCE_UNKNOWN,
	BGP_GR_MULTIHOP,
};

struct bgp_gr_distance_facts {
	/* of another AS */
	bool external;
	bool multihop_configured;
	/* it has had a session, and that was over a link */
	bool session_known;
	bool session_direct;
};

extern enum bgp_gr_distance bgp_gr_distance(const struct bgp_gr_distance_facts *facts);

/* The neighbors that a table waits for, by how far away they are. */
struct bgp_gr_awaited {
	bool direct;
	bool unknown;
	bool multihop;
	/* one with a session has nothing left to say to this table */
	bool heard;
};

enum bgp_gr_wait_end {
	BGP_GR_WAIT_GOES_ON,
	/* only multihop neighbors are left: the second tier waits for them */
	BGP_GR_FIRST_TIER_ENDS,
	/* nobody is left */
	BGP_GR_WAIT_ENDS,
};

/*
 * What ends when those neighbors are left. In the second tier a neighbor is
 * waited for whatever its distance: a session can show that it is near.
 *
 * One of unknown distance stays in the first tier while no neighbor was heard:
 * it can be direct, and the routes of a direct one are not to wait for the
 * multihop ones. When one was, its routes can be those that the session of the
 * unknown one needs, and they are not selected before the tier ends.
 */
extern enum bgp_gr_wait_end bgp_gr_wait_end(bool first_tier_over,
					    const struct bgp_gr_awaited *awaited);

/*
 * Whether the timer of a tier gives a neighbor up: that of the first one the
 * direct ones, that of the second one all. The second tier is for sessions that
 * need the routes of others, so without any session in the instance there is no
 * reason for it: then the first timer gives all up.
 */
extern bool bgp_gr_timer_gives_up(bool second_tier, bool session_seen,
				  enum bgp_gr_distance distance);

/*
 * Whether a next hop waits for zebra: a path uses it, zebra was asked, and the
 * last answer is not of this connection. Connections are numbered from 1 on,
 * 0: no answer. A zebra that is new was asked again, and what the one before
 * it said can be out of date. What was not sent has no answer to come.
 */
extern bool bgp_gr_question_open(bool asked, uint32_t answered_conn, uint32_t conn, bool used);

/*
 * Whether a table has waited for the answers of zebra as long as it may: limit
 * seconds from since on, when it began to wait for them alone. 0: it did not.
 */
extern bool bgp_gr_answers_over(time_t since, time_t now, uint32_t limit);

/*
 * The pause in ms before the next look, 0: none is needed. Behind the pause
 * previous a look that came by itself doubles it, one that was asked for by an
 * event does not.
 */
#define BGP_GR_LOOK_FIRST_MS 100
#define BGP_GR_LOOK_MAX_MS   1000
extern uint32_t bgp_gr_look_again(uint32_t previous, bool by_itself, bool needed);

/* What a table of a restarting instance still has open. */
struct bgp_gr_table {
	/* zebra heard that the table is complete */
	bool complete;
	/* the wait for the directly connected neighbors ended, and that for all */
	bool first_tier_over;
	bool tiers_over;
	/* zebra has not answered for every route yet, and is still waited for */
	bool installing;
	/* deferred destinations are left */
	bool deferred;
	/* the wait has opened: a table that never waited waits for no answer */
	bool opened;
	/* zebra, or a walk of ours, can still make a route of the table valid */
	bool work_open;
	/* and it has been waited for long enough (bgp_gr_answers_over()) */
	bool answers_over;
	/* the EVPN wait is open, and the table is held by it */
	bool evpn_wait;
};

/* What keeps a table open. Each has its own end, in brackets. */
enum bgp_gr_table_hold {
	/* the End-of-RIBs (or the timers of the two tiers) */
	BGP_GR_HOLD_NEIGHBORS,
	/* the answers of zebra (or t_fib_install) */
	BGP_GR_HOLD_INSTALLATION,
	/* the selection (t_route_select, or the end of what defers) */
	BGP_GR_HOLD_SELECTION,
	/* the work that is open (nobody says so, or bgp_gr_answers_over()) */
	BGP_GR_HOLD_ANSWERS,
	/* the EVPN wait (its End-of-RIBs or timers) */
	BGP_GR_HOLD_EVPN,
	/* nothing: zebra is told that the table is complete */
	BGP_GR_HOLD_NONE,
	/* nothing, and zebra knows */
	BGP_GR_COMPLETE,
};

extern enum bgp_gr_table_hold bgp_gr_table_hold(const struct bgp_gr_table *table);

struct bgp_gr_own {
	bool opened;
	bool complete;
	/* what the table put behind its last selections had its turn */
	bool mark_served;
	/* a neighbor that comes up, or the end of the load, can open the wait */
	bool can_open;
	/* it holds imports of EVPN routes, and the EVPN wait has not ended */
	bool waits_for_evpn;
	/* one of its timers of the wait or of the selection runs */
	bool timer_runs;
};

/* Whether every route of the wait is handed over, copies in other tables too. */
extern bool bgp_gr_own_ended(const struct bgp_gr_own *own);

/* Who hears a word: COMPLETE for zebra, End-of-RIB for the neighbors. */
enum bgp_gr_hearer {
	BGP_GR_ZEBRA,
	BGP_GR_NEIGHBORS,
};

struct bgp_gr_due {
	enum bgp_gr_hearer hearer;
	/* bgp_gr_own_ended() of the table */
	bool own_ended;
	/* of the tables that feed it: whose own wait has not ended */
	unsigned int feeds_open;
	/* and whose word for the neighbors is not given (for the neighbors) */
	unsigned int feeds_owing;
	/*
	 * the neighbors only: zebra has not answered for every selected route, and
	 * is still waited for. The updates of those routes go behind the answer.
	 */
	bool installing;
	/* zebra only: work is open for the table, or for one that feeds it */
	bool work_open;
	/* zebra only: the instance holds its routes back from zebra */
	bool held_back;
	/*
	 * zebra keeps a word on who forwards at a segment that this process has not
	 * replaced. COMPLETE would take it away. The End-of-RIB would take the ES
	 * route of before away while that word stands: another node takes the role
	 */
	bool words_unsaid;
	/* zebra only: it was told of the wait, or can be told of it now */
	bool told;
	bool pending_can_go;
	/* zebra only: there is a connection, and COMPLETE is for this table */
	bool complete_can_go;
};

extern bool bgp_gr_word_due(const struct bgp_gr_due *due);
/* Whether nothing but the answers of zebra is left. That wait has a time. */
extern bool bgp_gr_word_waits_for_install(const struct bgp_gr_due *due);

/* Where a word is. */
enum bgp_gr_word_state {
	/* nothing is held back: given, or never owed */
	BGP_GR_WORD_NONE = 0,
	BGP_GR_WORD_OWED,
	/* its mark is in the selection queue of the instance */
	BGP_GR_WORD_MARKED,
	/* zebra only: its entry is in the queue to zebra */
	BGP_GR_WORD_QUEUED,
};

struct bgp_gr_word {
	enum bgp_gr_word_state state;
	/* zebra only: it was told of the wait in this connection */
	bool told;
};

enum bgp_gr_word_event {
	/* the table's wait opens */
	BGP_GR_WORD_OPENS,
	/* the table completed without a wait: zebra hears COMPLETE alone */
	BGP_GR_WORD_COMPLETED_UNOPENED,
	/* the pass, or a neighbor's question, finds the word not due */
	BGP_GR_WORD_NOT_YET,
	/*
	 * A commit ended. It can have added a feed, or routes of one that ended
	 * long ago, and they stand in a queue behind a word on its way: that one
	 * is owed again. One that was given is not.
	 */
	BGP_GR_WORD_GOES_BEHIND,
	/* zebra can be told that the table waits */
	BGP_GR_WORD_PENDING_CAN_GO,
	/* what the last action sent failed */
	BGP_GR_WORD_SEND_FAILED,
	/* the pass found the word due */
	BGP_GR_WORD_DUE,
	/* the mark, or the entry, has its turn */
	BGP_GR_WORD_MARK_TURN,
	BGP_GR_WORD_ENTRY_TURN,
	/* the connection to zebra, the VRF at zebra or the record there ends */
	BGP_GR_WORD_RELATION_ENDS,
	BGP_GR_WORD_INSTANCE_ENDS,
	BGP_GR_WORD_EVENT_MAX,
};

/* What the caller does behind a step, the word has its new state then. */
enum bgp_gr_word_action {
	BGP_GR_ACT_NONE = 0,
	/* tell zebra that the table waits, or that it is complete */
	BGP_GR_ACT_SEND_PENDING,
	BGP_GR_ACT_SEND_COMPLETE,
	/* put a mark, or an entry, at the end of the queue */
	BGP_GR_ACT_PUT_MARK,
	BGP_GR_ACT_PUT_ENTRY,
	/* the mark or the entry in a queue belongs to nobody any more */
	BGP_GR_ACT_LET_GO,
	/* the neighbors of the instance are asked for their End-of-RIB */
	BGP_GR_ACT_ASK_NEIGHBORS,
};

/*
 * The one place where a word changes. due: bgp_gr_word_due() at this moment,
 * looked at in the turn of a mark or an entry, for the facts can have changed
 * since the word was found due.
 */
extern enum bgp_gr_word_action bgp_gr_word_step(struct bgp_gr_word *word, enum bgp_gr_hearer hearer,
						enum bgp_gr_word_event event, bool due);

#endif /* _FRR_BGP_GR_TABLE_H */
