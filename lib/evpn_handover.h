// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * What a node of a single-active Ethernet segment says about itself in one
 * bridge domain, by the extended communities of its Ethernet A-D per EVI route,
 * and how a bridge domain goes from one node of the segment to another.
 *
 * The node that takes it over asks. The one that has it open closes, looks, and
 * answers. Only then the first one opens. No node opens beside another one because
 * that one had enough time to close: one that says it is open is waited for without
 * a limit. Time decides about those alone that say nothing of it: one whose routes
 * went, one that does not know these questions, and one that says it is closed and
 * never answers.
 *
 * All functions here ask nothing but their arguments. Times are in ms, of any clock
 * that never goes back and does not begin at 0.
 */

#ifndef _FRR_EVPN_HANDOVER_H
#define _FRR_EVPN_HANDOVER_H

#ifdef __cplusplus
extern "C" {
#endif

/* The Control Flags of the EVPN Layer 2 Attributes (RFC 8214 section 3.1). */
#define EVPN_L2_ATTR_FLAG_BACKUP       0x0001
#define EVPN_L2_ATTR_FLAG_PRIMARY      0x0002
#define EVPN_L2_ATTR_FLAG_CONTROL_WORD 0x0004

/* How many of these communities the route has. */
enum evpn_ho_l2 {
	EVPN_HO_L2_NONE,
	/* one, or the same one again */
	EVPN_HO_L2_ONE,
	/* they differ, so none of them counts */
	EVPN_HO_L2_SEVERAL,
};

struct evpn_ho_said {
	enum evpn_ho_l2 l2;
	/* "I forward here" and "I am the backup", both false unless l2 is one */
	bool p;
	bool b;
};

/* values: the extended communities as they came, 8 octets each. A last one that is cut is no one. */
extern struct evpn_ho_said evpn_ho_said_decode(const uint8_t *values, size_t octets);

/*
 * The question and the answer: a transitive extended community of a type that is kept for
 * experiments (RFC 7153), and in its last six octets a number (evpn_ho_number()). The goodbye
 * has zeros there: the question beside it has a number.
 */
#define EVPN_HO_COMMUNITY_TYPE	   0x8d
#define EVPN_HO_COMMUNITY_QUESTION 0x01
#define EVPN_HO_COMMUNITY_ANSWER   0x02
#define EVPN_HO_COMMUNITY_GOODBYE  0x03

/* What a member of the segment says of itself in its Ethernet A-D per EVI route. */
struct evpn_ho_wire {
	struct evpn_ho_said said;
	/* it has the question community, also one that asks nothing. question is 0 without */
	bool mark;
	uint64_t question;
	/* 0: none that counts */
	uint64_t answer;
	/* the goodbye */
	bool bye;
};

/*
 * values as in evpn_ho_said_decode(). ignored: a question, an answer or a goodbye is there
 * that does not count. Such are both of two of one kind, whatever they say, an answer or a
 * goodbye without a question or of a node that says it is open, an answer with a number that
 * asks nothing, and all of them where the Layer 2 Attributes do not say whether it is.
 */
extern struct evpn_ho_wire evpn_ho_wire_decode(const uint8_t *values, size_t octets, bool *ignored);

/* The Layer 2 Attributes, the question, the answer and the goodbye */
#define EVPN_HO_WIRE_OCTETS (4 * 8)

/*
 * The communities of a node that is open (said.p) or the backup (said.b): the attributes with
 * no other flag and no MTU, the question, an answer and a goodbye if they would count.
 * Returns the octets written, 8 for each community. mark and said.l2 are not read: a node that
 * says something has both.
 */
extern size_t evpn_ho_wire_encode(const struct evpn_ho_wire *wire,
				  uint8_t out[EVPN_HO_WIRE_OCTETS]);

/* ------------------------------------------------------------------ */
/* the number of a question                                           */
/* ------------------------------------------------------------------ */

/*
 * 48 bits: the number that the EVI has in the election (evpn_df_elect()), and below it a
 * count. So a question and its answer name the EVI they are for, also where the route
 * targets of two EVIs are the same. A count of 0 asks nothing, but names the EVI.
 *
 * The count goes up with each question by 1 to 8191, at random, and begins at random:
 * two nodes that ask at the same time do not have the same number.
 */
#define EVPN_HO_COUNT_BITS 24
#define EVPN_HO_COUNT_MASK ((UINT64_C(1) << EVPN_HO_COUNT_BITS) - 1)

static inline uint64_t evpn_ho_number(uint32_t v, uint32_t count)
{
	return (uint64_t)v << EVPN_HO_COUNT_BITS | (count & EVPN_HO_COUNT_MASK);
}

static inline bool evpn_ho_asks(uint64_t number)
{
	return number & EVPN_HO_COUNT_MASK;
}

static inline uint32_t evpn_ho_names(uint64_t number)
{
	return number >> EVPN_HO_COUNT_BITS;
}

/* The next number behind last, for the same EVI. */
extern uint64_t evpn_ho_next(uint64_t last, uint32_t random);

/* Whether a was drawn behind b, two numbers of one node and EVI. */
extern bool evpn_ho_later(uint64_t a, uint64_t b);

/* ------------------------------------------------------------------ */
/* what another member says                                           */
/* ------------------------------------------------------------------ */

/* One accepted path of an Ethernet A-D per EVI route, whether its next hop resolves or not. */
struct evpn_ho_path {
	/* it has the question community, also one that asks nothing */
	bool mark;
	/* it says that it is open */
	bool p;
	/*
	 * with the mark. The number of an answer is one that asks (evpn_ho_asks()), or there is
	 * no answer. Beside an answer question is the last one of that node, and asks nothing
	 */
	uint64_t question;
	uint64_t answer;
	/*
	 * the goodbye, with the mark: that node is closed and gives the EVI up. question is its
	 * last one here too, and asks nothing
	 */
	bool bye;
};

/*
 * Whether path is a word about the EVI with the number v. other_here: the EVI it names is at
 * the same segment here and takes the path too. If not, the path counts for each EVI that
 * takes it by its route targets: it may be the same one, with another number there.
 */
extern bool evpn_ho_wanted(const struct evpn_ho_path *path, uint32_t v, bool other_here);

/*
 * What the paths of a member that ended leave behind, for as long as its record. The end of a
 * path tells nothing about that node: what the path said last stands until a word that is
 * certainly younger. No order of numbers is used, a node that started anew has others.
 * Zeroed: nothing.
 */
struct evpn_ho_left {
	/* one said goodbye, with this last question */
	bool bye;
	uint64_t last;
	/* one said that it asks or is open, with this question. 0: it had none, or there were two */
	bool open;
	uint64_t question;
};

/*
 * Before the path number i is written, or ends (now is NULL). paths are all of the member,
 * with that one as it was. i is count for a new one.
 */
extern void evpn_ho_leaves_behind(struct evpn_ho_left *left, const struct evpn_ho_path *paths,
				  unsigned int count, unsigned int i,
				  const struct evpn_ho_path *now, uint32_t v);

struct evpn_ho_member {
	/* a path of it is here */
	bool here;
	/* it was, and its record is not over: here, or EVPN_HO_WAIT_MS did not pass since */
	bool heard;
	/*
	 * a path has the mark, with this node's number of the EVI. One that numbers it
	 * differently, by its VLAN ID, does not hear the question, and is one without
	 */
	bool mark;
	/* it has the mark with the number other of the EVI, and by no path with this node's */
	bool differs;
	uint32_t other;
	bool p;
	/* it gave the EVI up, and nothing says that it may be back: it does not stand for it */
	bool bye;
	/* its address is lower than this node's */
	bool lower;
	/* that it asks with, 0: nothing */
	uint64_t question;
	/* this node's number, if it answered that one and says nothing else */
	uint64_t answer;
	/* a path of it was written or ended last */
	int64_t changed_at;
};

/*
 * What a member says by all its paths, and whether it is here.
 * One path can be behind another. So what holds a node back counts on any of them, but for
 * what an answer with the number this node asks with, ours, shows to be over. The answer
 * counts only if nothing holds back.
 *
 * A goodbye counts if each word of being open or asking, on a path or in left, has the number
 * that a goodbye names: that question is over. Any other number can be older or younger, and
 * the goodbye counts for nothing then: the waits by time run.
 */
extern void evpn_ho_hear(struct evpn_ho_member *member, const struct evpn_ho_path *paths,
			 unsigned int count, const struct evpn_ho_left *left, uint32_t v,
			 uint64_t ours);

/* ------------------------------------------------------------------ */
/* the machine of a node for one EVI of a segment                     */
/* ------------------------------------------------------------------ */

#define EVPN_HO_WAIT_MS 3000
/* for a member that says it is closed and does not answer: it stands, or its words get lost */
#define EVPN_HO_SILENT_MS 30000

enum evpn_ho_where {
	/* zebra was told to close it, and nothing shows yet that it is closed */
	EVPN_HO_CLOSING = 0,
	EVPN_HO_CLOSED,
	EVPN_HO_ASKING,
	EVPN_HO_OPEN,
};

struct evpn_ho_state {
	enum evpn_ho_where where;
	/* no report came for the last word "not" */
	bool due;
	/* EVPN_HO_ASKING: it was not seen closed */
	bool unseen;
	/* the number of the last word to zebra */
	uint32_t word;
	int64_t said_at;
	uint64_t question;
	/* the last one it asked with, also when that is over, 0: it never did */
	uint64_t last;
	int64_t asked_at;
	uint64_t answer;
	/* 0: this node is not elected */
	int64_t won_at;
};

/* In place of an index of a member */
#define EVPN_HO_SELF   (-1)
#define EVPN_HO_NOBODY (-2)

struct evpn_ho_facts {
	int64_t now;
	/* the later one of: the first routes were in, the ES route or this one was sent anew */
	int64_t own_since;
	/*
	 * the first routes are in, a session carries, zebra is there, the modes agree, and
	 * the segment gives nothing up (evpn_ho_es_step())
	 */
	bool may;
	/*
	 * The number of the EVI decides who is elected. Beside a member with another number each
	 * of the two can elect itself, for good: the EVI is kept closed
	 */
	bool by_number;
	/* zebra dropped the word: it closed the EVI and waits for a new one */
	bool forgot;
	/* zebra saw the EVI closed behind the word with the number report */
	bool reported;
	uint32_t report;
	/* evpn_ho_winner() */
	int winner;
	/* the number to ask with, if this step asks */
	uint64_t fresh;
	const struct evpn_ho_member *members;
	unsigned int count;
};

enum evpn_ho_word {
	EVPN_HO_SAY_NOTHING = 0,
	EVPN_HO_SAY_NOT,
	EVPN_HO_SAY_OPEN,
};

struct evpn_ho_out {
	/* to zebra, with the number of the state */
	enum evpn_ho_word word;
	/* of the route */
	bool p;
	uint64_t question;
	uint64_t answer;
	/* when to step again if nothing happens, 0: never */
	int64_t wake;
	/* EVPN_HO_ASKING: a member it waits for, else EVPN_HO_NOBODY */
	int waits_for;
	/* evpn_ho_facts.by_number: the first member with another number, else EVPN_HO_NOBODY */
	int differs;
	/*
	 * It closes for a member that was open already and is not the winner by the election
	 * here: the two did not hear each other, or do not elect alike
	 */
	bool gives_way;
};

/* Why this node needs not wait for a member. */
enum evpn_ho_clear {
	EVPN_HO_WAITS = 0,
	/* it was not here, or its record is over */
	EVPN_HO_UNHEARD,
	EVPN_HO_ANSWERED,
	/* it said goodbye, here or gone */
	EVPN_HO_LEFT,
	/* these by time */
	EVPN_HO_GONE,
	EVPN_HO_NO_MARK,
	EVPN_HO_SILENT,
};

/* due: with EVPN_HO_WAITS the time at which the wait ends by itself, 0: it does not */
extern enum evpn_ho_clear evpn_ho_clear(const struct evpn_ho_state *state,
					const struct evpn_ho_facts *facts, unsigned int member,
					int64_t *due);

/* zebra has just told of the EVI: the word "not" is to be said, with the number of the state. */
extern void evpn_ho_start(struct evpn_ho_state *state, int64_t now);

extern void evpn_ho_step(struct evpn_ho_state *state, const struct evpn_ho_facts *facts,
			 struct evpn_ho_out *out);

/*
 * The EVI has the number v in the election from now on. A question that is out is for the
 * EVI of before, and so is an answer: it asks anew. The counts go on.
 */
extern void evpn_ho_renumber(struct evpn_ho_state *state, uint32_t v);

/*
 * Whether the first route of the EVI waits, whose state began at since: with the first report
 * it says that this node is closed. One that said "open" would close the port of a member
 * that waits for this node's question.
 */
static inline bool evpn_ho_first_waits(const struct evpn_ho_state *state, int64_t since,
				       int64_t now)
{
	return state->where == EVPN_HO_CLOSING && now < since + EVPN_HO_WAIT_MS;
}

/* An operator is told of an EVI that asks for longer than that. */
#define EVPN_HO_LONG_MS 10000

static inline bool evpn_ho_asks_long(const struct evpn_ho_state *state, int64_t now)
{
	return state->where == EVPN_HO_ASKING && now >= state->asked_at + EVPN_HO_LONG_MS;
}

/* ------------------------------------------------------------------ */
/* what a segment gives up                                            */
/* ------------------------------------------------------------------ */

/*
 * A node says what it wants to say in its ES route later than its settings do. wished is
 * who the settings elect, announced who the route that is out does. This node forwards
 * only if both elect it.
 */
static inline int evpn_ho_winner(int wished, int announced)
{
	return wished == EVPN_HO_SELF ? announced : wished;
}

/* Nobody can have a frame for the EVI here: it was closed, and zebra saw it. */
static inline bool evpn_ho_is_closed(const struct evpn_ho_state *state)
{
	return state->where == EVPN_HO_CLOSED && !state->due;
}

/*
 * Whether the EVI holds back an ES route with other settings: they elect a member that
 * does not ask, and that may open as soon as it has the route.
 */
static inline bool evpn_ho_holds(const struct evpn_ho_state *state, int wished, bool wished_marked)
{
	return wished >= 0 && !wished_marked && !evpn_ho_is_closed(state);
}

enum evpn_ho_port {
	/* there is no zebra, or it still tells what it has */
	EVPN_HO_PORT_UNKNOWN = 0,
	EVPN_HO_PORT_DOWN,
	EVPN_HO_PORT_UP,
};

struct evpn_ho_es {
	/* the routes of the segment are out */
	bool out;
	/* with this mode */
	bool single_active;
	/* the zebra that is there says so since, 0: it does not */
	int64_t down_since;
};

struct evpn_ho_es_facts {
	int64_t now;
	enum evpn_ho_port port;
	/* the settings */
	bool disabled;
	bool single_active;
	/* the ES route is to say something else than it does */
	bool changed;
	/* evpn_ho_holds() for one of the EVIs */
	bool held;
	/*
	 * evpn_ho_is_closed() for each EVI that is at the port. One that a new zebra did not
	 * tell of again is at the port until this zebra has looked at the whole of it
	 */
	bool closed;
};

enum evpn_ho_es_does {
	EVPN_HO_ES_KEEPS = 0,
	/* the ES route, and all A-D routes of the segment */
	EVPN_HO_ES_WITHDRAWS,
	/* the same, with the mode of the settings. The waits of its EVIs begin */
	EVPN_HO_ES_ANNOUNCES,
	/* the ES route alone */
	EVPN_HO_ES_CHANGES,
};

/* The port is given up, whatever its EVIs do. */
static inline bool evpn_ho_es_leaves(const struct evpn_ho_es_facts *facts)
{
	return facts->port == EVPN_HO_PORT_DOWN || facts->disabled;
}

struct evpn_ho_es_out {
	enum evpn_ho_es_does does;
	/* the EVIs may be open */
	bool may;
	/* something is not announced before the EVIs are closed */
	bool waits;
	int64_t wake;
};

/*
 * There is no phase: what is done follows from all that holds now. So a reason that ends
 * takes no other one away.
 */
extern void evpn_ho_es_step(struct evpn_ho_es *es, const struct evpn_ho_es_facts *facts,
			    struct evpn_ho_es_out *out);

/* ------------------------------------------------------------------ */
/* the farewell of one EVI                                            */
/* ------------------------------------------------------------------ */

/*
 * The goodbye takes the place of the EVI's route, and the withdrawal comes behind it, or BGP
 * would send the withdrawal first. One for each EVI, whatever the others of the segment do
 * and whether the ES route is still out. Whoever holds the farewell owns the route.
 */
#define EVPN_HO_FAREWELL_MS 1000

/* Where an EVI of the segment is, by the zebra that is there. */
enum evpn_ho_evi {
	/* a zebra before it had the EVI at the port, and this one has not said so */
	EVPN_HO_EVI_UNKNOWN = 0,
	/* it is not at the port */
	EVPN_HO_EVI_GONE,
	EVPN_HO_EVI_AT_PORT,
};

/* What this node has with an EVI, by what it knows now. */
enum evpn_ho_use {
	/* nobody knows: there is no zebra, it still tells what it has, or it left the EVI out */
	EVPN_HO_USE_UNKNOWN = 0,
	/* the port is down or the segment disabled, or the EVI is not at the port */
	EVPN_HO_USE_GIVEN_UP,
	/* it is at a port that is known to be up, of a segment that is enabled */
	EVPN_HO_USE_KEPT,
};

/* Whether both are known is asked first: no setting says anything of what nobody knows. */
static inline enum evpn_ho_use evpn_ho_use(enum evpn_ho_evi evi,
					   const struct evpn_ho_es_facts *facts)
{
	if (facts->port == EVPN_HO_PORT_UNKNOWN || evi == EVPN_HO_EVI_UNKNOWN)
		return EVPN_HO_USE_UNKNOWN;
	if (evi == EVPN_HO_EVI_GONE || evpn_ho_es_leaves(facts))
		return EVPN_HO_USE_GIVEN_UP;
	return EVPN_HO_USE_KEPT;
}

struct evpn_ho_farewell {
	/* the goodbye is out since, 0: it is not */
	int64_t since;
};

struct evpn_ho_farewell_facts {
	int64_t now;
	enum evpn_ho_use use;
	/* evpn_ho_is_closed() */
	bool closed;
	/* its route is out, a goodbye or not */
	bool out;
	/* a route that is no goodbye may go out: the segment's are, and this EVI's own wait is over */
	bool ready;
};

enum evpn_ho_farewell_does {
	EVPN_HO_FAREWELL_KEEPS = 0,
	/* the route says goodbye, with evpn_ho_state.last */
	EVPN_HO_FAREWELL_SAYS,
	EVPN_HO_FAREWELL_WITHDRAWS,
	/* the EVI's own word takes the place of the goodbye, and its waits begin */
	EVPN_HO_FAREWELL_ENDS,
};

/* wake: when to step again if nothing happens, 0: never */
extern enum evpn_ho_farewell_does evpn_ho_farewell_step(struct evpn_ho_farewell *farewell,
							const struct evpn_ho_farewell_facts *facts,
							int64_t *wake);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_EVPN_HANDOVER_H */
