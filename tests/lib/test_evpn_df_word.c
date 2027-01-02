// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The word that says whether this node forwards for an EVI of a segment
 * (lib/evpn_df_word.h), between a small bgpd and a small zebra that are built of
 * its functions. Two queues lie between them, and everything that has an event
 * of its own in the daemons is a step here: a message read, the pass, the pass of
 * the RDs, a timer, a replay.
 *
 * From a node that has settled, from one that starts and from one whose bgpd is back
 * from a graceful restart, every event is tried in
 * every state, and every second event in every state behind it, with all orders of
 * the steps between them. After each step no word may open a life it was not made
 * for, and a graceful restart of bgpd alone may not move the role. From each state
 * the queues run dry, and zebra has to do then what the facts of the end want,
 * computed from nothing.
 *
 * All of that takes minutes, so each mode and each way the node came to its role is a
 * program of its own of this source, with WALK_SINGLE_ACTIVE and a bit in WALK_KINDS for each
 * kind of explore_from(). The program without them has the cases by hand and goes through
 * the walks once for each planted fault, up to where it is found.
 */

#include <zebra.h>

#include "evpn_df_election.h"
#include "evpn_df_word.h"
#include "evpn_port_step.h"
#include "jhash.h"
#include "memory.h"
#include "printfrr.h"

#ifndef WALK_KINDS
#define WALK_SINGLE_ACTIVE false
#define WALK_KINDS	   0
#endif

DEFINE_MGROUP(TEST_DF_WORD, "test of the word of the election");
DEFINE_MTYPE_STATIC(TEST_DF_WORD, STATES, "states");

enum fault {
	NO_FAULT,
	NUMBER_NOT_ASKED,
	WORD_KEPT_AT_DOWN,
	NUMBER_KEPT_AT_ADD,
	SAME_EVI_NOT_ASKED,
	NO_HOLD,
	HOLD_WITHOUT_RD,
	COMPLETE_EARLY,
	NOTHING_TAKEN_BACK,
	TAKEN_BACK_IF_TOLD,
	TOLD_WHILE_STALE,
	TOLD_KEPT,
	RELEASED_ONCE_ONLY,
	REPLAY_BEFORE_QUEUE,
	PEER_NOT_IN_FRONT,
	WAIT_BEFORE_LEAVE,
	NO_IMPORT_HOLD,
	RELEASED_FROM_IMPORT,
	MARK_LOST,
	UNSEEN_NOT_COUNTED,
	SEEN_NOT_ASKED,
	KEPT_BESIDE_PEER,
	UNREAD_NOT_ASKED,
	ALONE_UNSURE,
	ALONE_NOT_TAKEN_BACK,
	KEPT_OF_ANOTHER,
	KEPT_AS_HELD,
	KEPT_BEHIND_PEER,
	KEPT_FOR_GOOD,
	KEPT_IS_LATE,
	LONE_ONE_RETURNS,
	RETURNS_BESIDE_PEER,
	RETURNS_TO_NEW_LIFE,
	RETURN_CUT_UNSEEN,
	OPENS_AT_ITS_TIME,
	ALONE_AT_THE_MARKER,
	OPEN_FOR_GOOD,
	/* of a single-active segment */
	RELEASED_FROM_WAIT,
	WAIT_ONCE,
	BEFORE_FIRST_ROUTES,
	CLOSES_WAIT,
	OPEN_OUTLIVES,
	LATE_OPEN_COUNTS,
	FAULTS,
};

static const char *const fault_text[] = {
	[NUMBER_NOT_ASKED] = "the number of a word is not asked for",
	[WORD_KEPT_AT_DOWN] = "a port that goes down keeps the words",
	[NUMBER_KEPT_AT_ADD] = "an EVI that is ready again keeps its number",
	[SAME_EVI_NOT_ASKED] = "an EVI that bgpd was not told of takes a word",
	[NO_HOLD] = "a held word is replaced before bgpd's table is complete",
	[HOLD_WITHOUT_RD] = "a word is said while the pass of the RDs is due",
	[COMPLETE_EARLY] = "the end of the restart does not wait for the held words",
	[NOTHING_TAKEN_BACK] = "bgpd's half ends and the word stays",
	[TAKEN_BACK_IF_TOLD] = "only a word of this bgpd is taken back",
	[TOLD_WHILE_STALE] = "a word is said of what the new zebra has not told",
	[TOLD_KEPT] = "a new life counts as told",
	[RELEASED_ONCE_ONLY] = "each word waits for the hold and the 3 s again",
	[REPLAY_BEFORE_QUEUE] = "zebra tells what it holds before it has read what waits",
	[PEER_NOT_IN_FRONT] = "a new zebra gets the word without the peer in front",
	[WAIT_BEFORE_LEAVE] = "the 3 s begin before the own route may leave",
	[NO_IMPORT_HOLD] = "this node opens before the routes of the peers are imported",
	[RELEASED_FROM_IMPORT] = "a life that waited for the hold waits for no import",
	[MARK_LOST] = "the pass forgets an EVI it could not tell",
	[UNSEEN_NOT_COUNTED] = "a peer whose routes are not selected yet does not count",
	[SEEN_NOT_ASKED] = "the end of the hold asks for no pass",
	[KEPT_BESIDE_PEER] = "a forwarder with a peer is kept too",
	[UNREAD_NOT_ASKED] = "what zebra did not read of the session does not count",
	[ALONE_UNSURE] = "bgpd says alone before it heard its neighbors",
	[ALONE_NOT_TAKEN_BACK] = "a word that waits leaves the one before, alone, at zebra",
	[KEPT_OF_ANOTHER] = "a kept word outlives a second session that said nothing",
	[KEPT_AS_HELD] = "a kept word is replaced by the first answer of a new bgpd",
	[KEPT_BEHIND_PEER] = "a kept word stays when the new bgpd knows a peer",
	[KEPT_FOR_GOOD] = "a kept word has no end of its own",
	[KEPT_IS_LATE] = "bgpd takes a word for kept that its own replaced",
	[LONE_ONE_RETURNS] = "a node that is alone closes until its route is out again",
	[RETURNS_BESIDE_PEER] = "a node that returns goes on beside a peer that it knows",
	[RETURNS_TO_NEW_LIFE] = "a node that returns opens a life that had no word",
	[RETURN_CUT_UNSEEN] = "a return that ends without the route asks for no pass",
	[OPENS_AT_ITS_TIME] = "an EVI opens when its 3 s are over, whatever was received",
	[ALONE_AT_THE_MARKER] = "bgpd says alone when the End-of-RIB is read",
	[OPEN_FOR_GOOD] = "work that does not end keeps an EVI closed for good",
	[RELEASED_FROM_WAIT] = "single-active: a life that waited for the hold opens at once",
	[WAIT_ONCE] = "single-active: only the beginning of the segment has a wait",
	[BEFORE_FIRST_ROUTES] = "single-active: this node opens before the first routes",
	[CLOSES_WAIT] = "single-active: what closes waits as what opens does",
	[OPEN_OUTLIVES] = "single-active: what opened stays over a graceful restart of bgpd",
	[LATE_OPEN_COUNTS] = "single-active: a word of a session that ended opens",
};

static enum fault fault;
/* the mode of the segment, for the whole walk */
static bool single_active;

enum msg_kind {
	/* zebra to bgpd */
	ES_ADD,
	ES_DEL,
	EVI_ADD,
	EVI_DEL,
	REPLAY_DONE,
	/* bgpd to zebra */
	PEER,
	WORD,
	COMPLETE,
};

struct msg {
	uint8_t kind;
	/* up, there or the word */
	uint8_t value;
	uint8_t number;
	uint8_t ours;
	/* enum evpn_df_older */
	uint8_t older;
	/* of a word: the life it was made for, and that it was made with a peer */
	uint8_t life;
	uint8_t peer;
	uint8_t session;
};

#define QUEUE 14

/*
 * Octets alone, so that equal states are equal in memory. The numbers of the lives
 * and of the sessions are made small again in canon().
 */
struct state {
	/*
	 * the configuration and the network. ours: we win the EVI against the peer.
	 * peer_ad: the peer has its A-D routes for the EVI, without them it does not count
	 */
	uint8_t attached, up, ready, ours, entry, rd_free, bound, peer, peer_ad;
	/*
	 * non-revertive. decided: what its ES route says, before that it is not out. taken:
	 * it says the preference of the peer, which was in charge, and leaves it the role
	 */
	uint8_t stays, decided, taken;
	/* it waits for that, and its route could be out */
	uint8_t back;

	/* zebra. evpn: it takes messages of bgpd. told: bgpd knows of the EVI */
	uint8_t evpn, replay_due, count, es_number, evi_number, word, word_session, told, told_ours;
	/* the word is kept */
	uint8_t kept;
	uint8_t session, z_peer, z_peer_session;

	/* bgpd. hold: its table waits. held_back: its updates may not leave yet */
	uint8_t alive, sessions, hold, held_back, replay_open, complete_owed, rd_pass, rd, marked;
	/*
	 * What the peer sent is received (es_here, ad_here), and known behind the work of it:
	 * zebra answers about the next hop, and the domain of the EVI imports the A-D routes.
	 * Behind the hold those are selected. heard: the neighbors have told all that they have
	 */
	uint8_t es_here, ad_here, peer_known, ad_known, heard, peers_to_all, peers_to_es;
	/* the same, and all of it is known (evpn_df_neighbor_told()) */
	uint8_t told_all;
	uint8_t es, es_up, es_stale, b_es_number, first, wait, out;
	/* the peers have sent what they had */
	uint8_t first_routes;
	/* importing: the bridge domain has no routes of the peers yet */
	uint8_t importing, evi, evi_stale, b_ours, t_number, t_older, t_told, t_released, t_said;

	/*
	 * For the checks: the life now, the one the word was made for, the role that
	 * is kept. served: this bgpd has said its word behind the hold in this life.
	 * let_go: bgpd had the EVI and has it no more. wait_owes: a route of the peer was
	 * received when the 3 s ended, and is not known yet. told_owes: the same at the
	 * End-of-RIB.
	 */
	uint8_t lives, life, word_life, graceful, quiet, role, served, let_go;
	uint8_t wait_owes, told_owes;
	/* a wait was over since this node stands for the EVI */
	uint8_t waited;

	uint8_t n_z, n_b;
	struct msg to_bgpd[QUEUE], to_zebra[QUEUE];
};

static const char *found;

static void bad(const char *what)
{
	if (!found)
		found = what;
}

/* ------------------------------------------------------------------ */
/* zebra                                                              */
/* ------------------------------------------------------------------ */

static void z_say(struct state *s, struct msg msg)
{
	if (!s->alive || !s->evpn)
		return;
	assert(s->n_z < QUEUE);
	s->to_bgpd[s->n_z++] = msg;
}

static struct evpn_df_said said_get(const struct state *s)
{
	return (struct evpn_df_said){
		.number = s->evi_number,
		.word = s->word,
		.session = s->word_session,
		.kept = s->kept,
	};
}

static void said_put(struct state *s, const struct evpn_df_said *said)
{
	s->word = said->word;
	s->word_session = said->session;
	s->kept = said->kept;
	if (said->word == EVPN_DF_WORD_NONE)
		s->word_life = 0;
}

static bool z_ready(const struct state *s)
{
	return s->attached && s->ready;
}

static bool z_opens(const struct state *s)
{
	const struct evpn_df_role_facts facts = {
		.local = s->attached,
		.port_up = s->up,
		.announced = s->told,
		.entry = evpn_es_entry(single_active, false),
		.locked = single_active,
		.word = s->word,
		.kept = s->kept,
	};

	return evpn_df_role(&facts).forwards;
}

static void z_life_ends(struct state *s, bool keep)
{
	struct evpn_df_said said = said_get(s);

	s->life = ++s->lives;
	if (keep)
		return;
	evpn_df_forget(&said);
	said_put(s, &said);
}

static void z_say_es(struct state *s)
{
	z_say(s, (struct msg){ .kind = ES_ADD, .value = s->up, .number = s->es_number });
}

static void z_say_evi(struct state *s)
{
	const struct evpn_df_said said = said_get(s);

	uint8_t older = evpn_df_older(&said, s->session);

	if (fault == KEPT_AS_HELD && older == EVPN_DF_OLDER_KEPT)
		older = EVPN_DF_OLDER_HELD;
	s->told_ours = s->ours;
	z_say(s,
	      (struct msg){
		      .kind = EVI_ADD, .number = s->evi_number, .ours = s->ours, .older = older });
}

/* behind each change of the EVI, of its VLAN and of the segment */
static void z_evi_look(struct state *s)
{
	if (z_ready(s) == s->told && (!s->told || s->told_ours == s->ours))
		return;
	z_life_ends(s, false);
	s->told = z_ready(s);
	if (!s->told) {
		z_say(s, (struct msg){ .kind = EVI_DEL });
		return;
	}
	if (fault != NUMBER_KEPT_AT_ADD || !s->evi_number)
		s->evi_number = ++s->count;
	z_say_evi(s);
}

static void z_replay(struct state *s)
{
	if (s->attached) {
		z_say_es(s);
		if (s->told)
			z_say_evi(s);
	}
	z_say(s, (struct msg){ .kind = REPLAY_DONE });
}

/* The words go with the sessions in front of cut. timed_out: bgpd did not say that it is complete. */
static void z_sweep(struct state *s, uint8_t cut, bool timed_out)
{
	struct evpn_df_said said = said_get(s);

	if (!timed_out && s->word && s->word_session < cut && !s->kept && s->graceful && s->told &&
	    s->bound && s->entry)
		bad("the end of the restart takes a word that bgpd did not say again");
	evpn_df_sweep(&said, s->word && s->word_session < cut);
	said_put(s, &said);
	if (s->z_peer_session < cut)
		s->z_peer = s->z_peer_session = 0;
}

static void z_hear(struct state *s, const struct msg *msg)
{
	const uint64_t life = evpn_df_life(s->es_number, s->evi_number);
	struct evpn_df_said said = said_get(s);
	const uint32_t was = said.session;

	if (!s->told && fault != SAME_EVI_NOT_ASKED)
		return;
	evpn_df_hear(&said, s->es_number, fault == NUMBER_NOT_ASKED ? life : msg->number,
		     msg->value, 0, msg->session,
		     msg->session != s->session && fault != LATE_OPEN_COUNTS);
	if (said.word == s->word && said.session == was)
		return;
	if (evpn_df_opens(msg->value)) {
		if (msg->life != s->life)
			bad("a word opens a life it was not made for");
		if (msg->peer && !s->z_peer)
			bad("a word opens before zebra knows the peer");
	}
	said_put(s, &said);
	s->word_life = said.word ? s->life : 0;
}

static bool step_zebra_reads(struct state *s)
{
	struct msg msg;

	if (!s->n_b)
		return false;
	msg = s->to_zebra[0];
	s->n_b--;
	memmove(s->to_zebra, s->to_zebra + 1, s->n_b * sizeof(msg));
	memset(&s->to_zebra[s->n_b], 0, sizeof(msg));
	switch (msg.kind) {
	case PEER:
		if (msg.value) {
			s->z_peer = true;
			s->z_peer_session = msg.session;
		} else if (s->z_peer_session == msg.session) {
			s->z_peer = s->z_peer_session = 0;
		}
		break;
	case WORD:
		z_hear(s, &msg);
		break;
	case COMPLETE:
		z_sweep(s, msg.session, msg.value);
		break;
	}
	return true;
}

static bool step_replay(struct state *s)
{
	if (!s->alive || !s->replay_due)
		return false;
	/* what an earlier session said and nobody has read yet */
	for (unsigned int i = 0; i < s->n_b; i++)
		if (s->to_zebra[i].kind == WORD && s->to_zebra[i].session != s->session &&
		    fault != REPLAY_BEFORE_QUEUE)
			return false;
	s->replay_due = false;
	z_replay(s);
	return true;
}

static bool step_evpn_runs(struct state *s)
{
	if (s->evpn)
		return false;
	s->evpn = true;
	s->replay_due = s->alive;
	return true;
}

/* ------------------------------------------------------------------ */
/* bgpd                                                               */
/* ------------------------------------------------------------------ */

static void b_say(struct state *s, struct msg msg)
{
	if (!s->evpn)
		return;
	assert(s->n_b < QUEUE);
	msg.session = s->session;
	s->to_zebra[s->n_b++] = msg;
}

static struct evpn_df_teller teller_get(const struct state *s)
{
	return (struct evpn_df_teller){ s->t_number, s->t_older, s->t_told, s->t_released,
					s->t_said };
}

static void teller_put(struct state *s, const struct evpn_df_teller *teller)
{
	s->t_number = teller->number;
	s->t_older = teller->older;
	s->t_told = teller->told;
	s->t_released = teller->released;
	s->t_said = teller->said;
}

/* Something is received and not known yet. */
static bool b_open(const struct state *s)
{
	return s->es_here != s->peer_known || s->ad_here != s->ad_known;
}

/* The looks at the two times. Each began at 0, now is the time that went by since. */
static void b_look(struct state *s, uint64_t now)
{
	struct evpn_df_timer first = { .wait = s->first }, wait = { .wait = s->wait };
	const struct evpn_df_timer runs = { .wait = EVPN_DF_WAIT_RUNS };
	/* test_read() is about what is not parsed */
	const struct evpn_df_received received = {
		.owed = b_open(s) && fault != OPENS_AT_ITS_TIME ? 1 : 0,
		.until = UINT64_MAX,
	};

	evpn_df_first_look(&first, s->out, !s->held_back || fault == WAIT_BEFORE_LEAVE, now);
	evpn_df_wait_look(&wait,
			  fault == OPEN_FOR_GOOD && wait.wait == EVPN_DF_WAIT_WORK ? &runs : &first,
			  single_active && fault != WAIT_ONCE,
			  s->evi && s->out &&
				  (!single_active || s->first_routes ||
				   fault == BEFORE_FIRST_ROUTES),
			  &received, now);
	evpn_df_first_end(&first, s->evi, wait.wait == EVPN_DF_WAIT_OVER && !s->importing,
			  !s->hold && !s->replay_open);
	s->first = first.wait;
	s->wait = wait.wait;
	/* one that begins again, or opens at once, is no more the one that had to wait */
	s->wait_owes &= wait.wait != EVPN_DF_WAIT_BEFORE;
}

static void b_route_settle(struct state *s)
{
	const bool may = s->es && s->es_up && s->entry && s->rd;
	const bool out = may && (!s->stays || s->decided);

	if (s->back != (may && !out) && (may || fault != RETURN_CUT_UNSEEN))
		s->marked = true;
	s->back = may && !out;
	s->decided = out;
	if (!out)
		s->taken = false;
	if (out != s->out)
		s->marked = true;
	if (!out)
		s->waited = false;
	s->out = out;
	b_look(s, 0);
}

static enum evpn_df_word b_elect(const struct state *s)
{
	const bool here = s->ad_known && !s->hold && !s->importing;
	const enum evpn_df_seen seen = evpn_df_seen(here, here,
						    s->hold && fault != UNSEEN_NOT_COUNTED);
	const bool counts = s->peer_known && seen != EVPN_DF_SEEN_NOT;

	if (!s->out || (counts && (!s->b_ours || s->taken)))
		return EVPN_DF_WORD_NOT;
	if (!single_active)
		return EVPN_DF_WORD_FORWARDER;
	return s->first_routes || fault == BEFORE_FIRST_ROUTES ? EVPN_DF_WORD_OPEN
							       : EVPN_DF_WORD_NOT;
}

static struct evpn_df_tell_facts b_facts(const struct state *s, const struct evpn_df_teller *teller)
{
	return (struct evpn_df_tell_facts){
		.single_active = single_active &&
				 (!teller->released || fault != RELEASED_FROM_WAIT),
		.stale = (s->es_stale || s->evi_stale) && fault != TOLD_WHILE_STALE,
		.rd_awaited = s->rd_pass && !s->rd && fault != HOLD_WITHOUT_RD,
		.table_waits = s->hold && fault != NO_HOLD,
		.import_waits = s->importing && fault != NO_IMPORT_HOLD &&
				(!teller->released || fault != RELEASED_FROM_IMPORT),
		.wait = s->wait,
		.other = (s->peer_known || s->ad_known) &&
			 (fault != KEPT_BEHIND_PEER || !s->kept) &&
			 (fault != RETURNS_BESIDE_PEER || s->out),
		.sure = s->told_all || fault == ALONE_UNSURE,
		.returns = s->back && !single_active && fault != LONE_ONE_RETURNS,
	};
}

static bool b_may_tell(const struct evpn_df_teller *teller, const struct evpn_df_tell_facts *facts,
		       uint8_t word)
{
	struct evpn_df_tell_facts known = *facts;
	struct evpn_df_teller seen = *teller;

	known.single_active &= fault != CLOSES_WAIT || word != EVPN_DF_WORD_NOT;
	if (fault == ALONE_NOT_TAKEN_BACK && seen.told == EVPN_DF_WORD_ALONE)
		seen.told = EVPN_DF_WORD_FORWARDER;
	return evpn_df_may_tell(&seen, &known, word);
}

/* bgpd's half of the EVI ends, whatever ends it */
static void b_evi_ends(struct state *s)
{
	const struct evpn_df_teller none = {};

	if (!s->evi)
		return;
	if (fault != NOTHING_TAKEN_BACK && (fault != TAKEN_BACK_IF_TOLD || s->t_told))
		b_say(s, (struct msg){ .kind = WORD,
				       .value = EVPN_DF_WORD_NONE,
				       .number = evpn_df_life(s->b_es_number, s->t_number) });
	teller_put(s, &none);
	s->evi = s->evi_stale = s->b_ours = s->served = s->wait = s->importing = s->waited = 0;
	s->wait_owes = 0;
}

static void b_es_ends(struct state *s)
{
	s->es = s->es_up = s->es_stale = s->rd = 0;
	b_route_settle(s);
	b_evi_ends(s);
	s->first = EVPN_DF_WAIT_BEFORE;
	s->b_es_number = s->peers_to_es = 0;
}

static void b_es_add(struct state *s, const struct msg *msg)
{
	const bool same = s->b_es_number == msg->number && !s->es_stale;
	struct evpn_df_teller teller = teller_get(s);

	if (!s->es || s->es_stale)
		s->peers_to_es = fault != PEER_NOT_IN_FRONT;
	if (!same)
		s->served = false;
	if (!s->es) {
		s->es = s->rd_pass = true;
		s->first = EVPN_DF_WAIT_BEFORE;
	}
	evpn_df_teller_segment(&teller, same || fault == TOLD_KEPT);
	teller_put(s, &teller);
	s->es_stale = false;
	s->b_es_number = msg->number;
	s->es_up = msg->value;
	s->marked = true;
	b_route_settle(s);
}

static void b_evi_add(struct state *s, const struct msg *msg)
{
	struct evpn_df_teller teller = teller_get(s);
	const uint8_t told = s->t_told;

	if (!s->es || !s->bound)
		return;
	if (s->t_number != msg->number || s->evi_stale)
		s->served = false;
	evpn_df_teller_add(&teller, msg->number, msg->older, s->evi && !s->evi_stale);
	teller_put(s, &teller);
	if (fault == TOLD_KEPT)
		s->t_told = told;
	s->importing |= !s->evi;
	s->evi = s->marked = true;
	s->evi_stale = false;
	s->b_ours = msg->ours;
	b_look(s, 0);
}

static bool step_bgpd_reads(struct state *s)
{
	struct msg msg;

	if (!s->n_z)
		return false;
	msg = s->to_bgpd[0];
	s->n_z--;
	memmove(s->to_bgpd, s->to_bgpd + 1, s->n_z * sizeof(msg));
	memset(&s->to_bgpd[s->n_z], 0, sizeof(msg));
	switch (msg.kind) {
	case ES_ADD:
		b_es_add(s, &msg);
		break;
	case ES_DEL:
		b_es_ends(s);
		break;
	case EVI_ADD:
		b_evi_add(s, &msg);
		break;
	case EVI_DEL:
		b_evi_ends(s);
		break;
	case REPLAY_DONE:
		s->replay_open = false;
		if (s->evi_stale)
			b_evi_ends(s);
		if (s->es_stale)
			b_es_ends(s);
		if (s->peers_to_all && s->peer_known)
			b_say(s, (struct msg){ .kind = PEER, .value = true });
		s->peers_to_all = false;
		break;
	}
	return true;
}

/* The one in charge went. */
static bool step_left(struct state *s)
{
	if (!s->taken || s->peer_known)
		return false;
	s->taken = false;
	s->marked = true;
	return true;
}

static bool step_pass(struct state *s)
{
	struct evpn_df_tell_facts facts;
	struct evpn_df_teller teller, seen;
	uint8_t word;
	bool held;

	if (!s->marked || !s->evpn)
		return false;
	/* what this node says of itself comes first in the same look */
	(void)step_left(s);
	teller = seen = teller_get(s);
	facts = b_facts(s, &teller);
	if (fault == RETURNS_TO_NEW_LIFE && facts.returns)
		seen.released = true;
	word = evpn_df_due(&seen, &facts, b_elect(s));
	held = teller.older == EVPN_DF_OLDER_HELD;
	if (s->evi && evpn_df_opens(word) && !s->out && !held && !teller.released)
		bad("this node has a life open that had no word, and its route is not out");
	if (s->evi && evpn_df_opens(word) && !s->out && s->peer_known)
		bad("this node forwards beside a peer that does not know of it");
	if (word == EVPN_DF_WORD_ALONE && !s->out)
		bad("this node says alone while its route is not out");
	if (!s->evi || teller.told == word) {
		s->marked = false;
		return true;
	}
	if (!b_may_tell(&teller, &facts, word)) {
		if (single_active && word == EVPN_DF_WORD_NOT && !facts.stale)
			bad("what bgpd knows does not close a single-active port");
		/* what ends the reason asks for the pass again */
		if (fault == MARK_LOST)
			s->marked = false;
		return fault == MARK_LOST;
	}
	if (evpn_df_opens(word) && !held && !teller.released && s->held_back)
		bad("this node forwards before its own route can leave");
	if (evpn_df_opens(word) && !held && !teller.released && !evpn_df_opens(teller.told) &&
	    s->wait_owes)
		bad("this node opens beside a peer whose routes it has received");
	if (word == EVPN_DF_WORD_ALONE && s->told_owes)
		bad("this node says alone beside a peer whose routes it has received");
	if (evpn_df_opens(word) && s->importing && teller.told != EVPN_DF_WORD_ALONE)
		bad("this node forwards before it can see the others");
	if (word == EVPN_DF_WORD_OPEN && !s->waited)
		bad("a single-active port opens before the others had their time");
	if (word == EVPN_DF_WORD_OPEN && !s->first_routes)
		bad("a single-active port opens before the first routes");
	if (s->peers_to_es && s->peer_known)
		b_say(s, (struct msg){ .kind = PEER, .value = true });
	s->peers_to_es = false;
	b_say(s, (struct msg){ .kind = WORD,
			       .value = word,
			       .number = evpn_df_life(s->b_es_number, teller.number),
			       /* 0: zebra has begun another life meanwhile */
			       .life = s->b_es_number == s->es_number &&
						       teller.number == s->evi_number
					       ? s->life
					       : 0,
			       .peer = s->peer_known });
	evpn_df_teller_told(&teller, word);
	s->served |= held;
	if (fault == RELEASED_ONCE_ONLY)
		teller.released = false;
	if (fault == KEPT_IS_LATE)
		teller.said = false;
	teller_put(s, &teller);
	/* closed for its wait alone: the end of that asks again */
	s->marked = word == EVPN_DF_WORD_NOT && evpn_df_opens(b_elect(s));
	return true;
}

static bool step_rd_pass(struct state *s)
{
	if (!s->rd_pass)
		return false;
	s->rd_pass = false;
	s->rd = s->es && s->rd_free;
	b_route_settle(s);
	return true;
}

/* A route of the peer is received, and nothing goes by it yet. */
static bool work_left(const struct state *s)
{
	return s->es_here && (!s->peer_known || (s->ad_here && !s->ad_known));
}

static void owed_look(struct state *s)
{
	s->wait_owes &= work_left(s);
	s->told_owes &= work_left(s);
}

/* bgpd looks again and again while something is open. */
static void open_look(struct state *s)
{
	const uint8_t told = s->told_all, wait = s->wait;

	s->told_all = evpn_df_neighbor_told(told, s->heard,
					    b_open(s) && fault != ALONE_AT_THE_MARKER);
	b_look(s, 0);
	s->marked |= s->told_all != told || s->wait != wait;
}

static bool step_received(struct state *s)
{
	if (!s->alive || (s->es_here == s->peer && s->ad_here == s->peer_ad))
		return false;
	s->es_here = s->peer;
	s->ad_here = s->peer_ad;
	owed_look(s);
	open_look(s);
	return true;
}

/* zebra answered about the next hop. */
static bool step_peer_route(struct state *s)
{
	if (!s->alive || s->peer_known == s->es_here)
		return false;
	s->peer_known = s->es_here;
	s->marked = true;
	owed_look(s);
	b_say(s, (struct msg){ .kind = PEER, .value = s->peer_known });
	open_look(s);
	return true;
}

/* They are imported, behind the answer about the same next hop. */
static bool step_peer_ad(struct state *s)
{
	if (!s->alive || s->ad_known == s->ad_here || s->peer_known != s->es_here)
		return false;
	s->ad_known = s->ad_here;
	owed_look(s);
	/* what is not selected asks for nothing */
	s->marked |= !s->hold;
	open_look(s);
	return true;
}

/* The last End-of-RIB: what the neighbors had is received. */
static bool step_neighbors_told(struct state *s)
{
	/* nor is one of those ever said to be alone */
	if (single_active || !s->alive || s->heard || s->es_here != s->peer ||
	    s->ad_here != s->peer_ad)
		return false;
	s->heard = true;
	s->told_owes = work_left(s);
	open_look(s);
	return true;
}

static bool step_bgpd_starts(struct state *s)
{
	if (s->alive)
		return false;
	s->alive = s->hold = s->held_back = s->replay_open = s->complete_owed = true;
	s->peers_to_all = true;
	s->session = ++s->sessions;
	s->replay_due = s->evpn;
	return true;
}

static bool step_updates_leave(struct state *s)
{
	if (!s->held_back)
		return false;
	s->held_back = false;
	b_route_settle(s);
	return true;
}

/* The times are long enough: the peer's routes are received when they end. */
static bool step_wait_over(struct state *s)
{
	if (s->wait != EVPN_DF_WAIT_RUNS || s->es_here != s->peer || s->ad_here != s->peer_ad)
		return false;
	s->wait_owes = work_left(s);
	b_look(s, EVPN_DF_WAIT_MS);
	s->waited = single_active;
	return true;
}

/*
 * By its time, which is longer than the 3 s of an EVI that began with it, and ends a wait
 * for work that does not end.
 */
static bool step_first_over(struct state *s)
{
	const bool gives_up = single_active && s->wait == EVPN_DF_WAIT_WORK;

	if ((s->first != EVPN_DF_WAIT_RUNS && !gives_up) || s->wait == EVPN_DF_WAIT_RUNS)
		return false;
	s->wait_owes = false;
	b_look(s, EVPN_DF_FIRST_MS);
	return true;
}

/* Of itself: that it comes behind the peer's route is what the first routes are. */
static bool step_first_routes(struct state *s)
{
	/* only a single-active segment asks for them */
	if (!single_active || !s->alive || s->first_routes || s->peer_known != s->peer)
		return false;
	s->first_routes = s->marked = true;
	b_look(s, 0);
	return true;
}

static bool step_hold_over(struct state *s)
{
	if (!s->hold || s->es_here != s->peer || s->ad_here != s->peer_ad || work_left(s))
		return false;
	s->hold = false;
	s->marked |= fault != SEEN_NOT_ASKED;
	return true;
}

static bool step_import_over(struct state *s)
{
	if (!s->importing)
		return false;
	s->importing = false;
	s->marked = true;
	return true;
}

/* It came back, and had the time to hear who is in charge. */
static bool step_decides(struct state *s)
{
	/* a single-active segment asks for the first routes alone, see step_neighbors_told() */
	if (!s->back || !(single_active ? s->first_routes : s->told_all))
		return false;
	s->decided = true;
	b_route_settle(s);
	s->taken = s->peer_known && s->ours;
	return true;
}

/* The time for a kept word. In a drain it is the last step of all. */
static bool step_kept_over(struct state *s)
{
	struct evpn_df_said said = said_get(s);

	if (!s->kept || fault == KEPT_FOR_GOOD)
		return false;
	evpn_df_kept_ends(&said);
	said_put(s, &said);
	s->quiet = 0;
	return true;
}

static bool step_complete(struct state *s)
{
	const struct evpn_df_teller teller = teller_get(s);

	if (!s->complete_owed || s->hold || s->replay_open || !s->evpn ||
	    (s->evi && evpn_df_unsaid(&teller) && fault != COMPLETE_EARLY))
		return false;
	s->complete_owed = false;
	b_say(s, (struct msg){ .kind = COMPLETE });
	return true;
}

typedef bool (*step_fn)(struct state *s);

static const step_fn steps[] = {
	step_bgpd_reads,     step_zebra_reads, step_peer_route, step_rd_pass,
	step_pass,	     step_bgpd_starts, step_evpn_runs,	step_replay,
	step_updates_leave,  step_complete,    step_received,	step_wait_over,
	step_peer_ad,	     step_first_over,  step_hold_over,	step_import_over,
	step_neighbors_told, step_decides,     step_left,	step_kept_over,
	step_first_routes,
};

/* ------------------------------------------------------------------ */
/* the events                                                         */
/* ------------------------------------------------------------------ */

static bool settled(const struct state *s)
{
	struct state t;

	for (unsigned int i = 0; i < array_size(steps); i++) {
		t = *s;
		if (steps[i](&t))
			return false;
	}
	return true;
}

/* The pass is due, and has something to say. */
static bool pass_says(const struct state *s)
{
	struct state t = *s;

	return step_pass(&t) && t.n_b != s->n_b;
}

/* The session ends. If it is not held, what is still in the queue goes unread. */
static void z_session_ends(struct state *s, bool held)
{
	struct evpn_df_said said = said_get(s);
	struct evpn_df_end end = { .session = s->session, .held = held, .other = s->z_peer };

	for (unsigned int i = 0; i < s->n_b && fault != UNREAD_NOT_ASKED; i++)
		if (s->to_zebra[i].session == s->session &&
		    ((s->to_zebra[i].kind == PEER && s->to_zebra[i].value) ||
		     (s->to_zebra[i].kind == WORD && s->to_zebra[i].value != EVPN_DF_WORD_ALONE)))
			end.other = true;
	if (fault == KEPT_BESIDE_PEER && !held) {
		end.other = false;
		if (said.word == EVPN_DF_WORD_FORWARDER)
			said.word = EVPN_DF_WORD_ALONE;
	}
	if (fault == KEPT_OF_ANOTHER && said.kept)
		return;
	if (fault == OPEN_OUTLIVES && held && said.word == EVPN_DF_WORD_OPEN)
		return;
	evpn_df_session_ends(&said, &end);
	said_put(s, &said);
}

static void bgpd_ends(struct state *s, bool graceful)
{
	const bool alone = !s->peer && !s->peer_ad;
	/*
	 * Alone: its role stays without a graceful restart too, for the time of a kept word.
	 * One that comes back leaves its role to a peer
	 */
	const bool quiet = settled(s) && (graceful ? alone || !s->stays
						   : s->word == EVPN_DF_WORD_ALONE && alone);

	/*
	 * This bgpd knew a peer that is there, or had not heard its neighbors. One that ends
	 * in the turn between the route and the pass that says so did not know it yet.
	 */
	const bool knew = (s->peer || s->peer_ad) &&
			  (((s->peer_known || s->ad_known) && !pass_says(s)) || !s->told_all);

	const bool opened = z_opens(s);

	z_session_ends(s, graceful);
	if (s->kept && knew)
		bad("a word is kept for a node that was not alone");

	s->alive = s->hold = s->held_back = s->replay_open = s->complete_owed = 0;
	s->rd_pass = s->rd = s->marked = s->peers_to_all = s->peers_to_es = 0;
	s->es_here = s->ad_here = s->peer_known = s->ad_known = s->heard = 0;
	s->wait_owes = s->told_owes = s->told_all = 0;
	s->es = s->es_up = s->es_stale = s->b_es_number = s->first = s->wait = s->out =
		s->importing = 0;
	s->evi = s->evi_stale = s->b_ours = s->served = s->let_go = 0;
	s->t_number = s->t_older = s->t_told = s->t_released = s->t_said = 0;
	s->decided = s->taken = s->back = 0;
	s->first_routes = s->waited = 0;
	s->session = s->replay_due = 0;
	memset(s->to_bgpd, 0, sizeof(s->to_bgpd));
	s->n_z = 0;
	s->graceful = graceful;
	s->quiet = quiet;
	s->role = graceful ? z_opens(s) : quiet;
	/* one that was open closes, and opens by the next bgpd */
	if (single_active && opened)
		s->quiet = s->role = 0;
	if (graceful)
		return;
	/* zebra keeps nothing of a session that has not asked for it */
	memset(s->to_zebra, 0, sizeof(s->to_zebra));
	s->n_b = 0;
	s->z_peer = s->z_peer_session = 0;
}

static void zebra_starts(struct state *s)
{
	memset(s->to_bgpd, 0, sizeof(s->to_bgpd));
	memset(s->to_zebra, 0, sizeof(s->to_zebra));
	s->n_z = s->n_b = 0;
	s->evpn = s->replay_due = s->told = s->told_ours = 0;
	s->word = s->word_session = s->word_life = s->kept = s->z_peer = s->z_peer_session = 0;
	s->count = s->es_number = s->evi_number = 0;
	s->life = ++s->lives;
	if (s->attached)
		s->es_number = ++s->count;
	z_evi_look(s);
	if (!s->alive)
		return;
	s->session = ++s->sessions;
	s->replay_open = s->peers_to_all = true;
	s->es_stale = s->es;
	s->evi_stale = s->evi;
}

enum event {
	EV_PORT,
	EV_ATTACH,
	EV_READY,
	EV_VLAN,
	EV_ENTRY,
	EV_RD,
	EV_BINDING,
	/* the route targets are others: the table of the bridge domain is filled anew */
	EV_IMPORT,
	EV_REPLAY,
	EV_PEER,
	EV_PEER_AD,
	EV_BGPD_ENDS_GRACEFULLY,
	EV_BGPD_ENDS,
	EV_ZEBRA_STARTS,
	EV_STALE_TIME,
	EVENTS,
};

static void port_changes(struct state *s)
{
	s->up = !s->up;
	if (!s->up) {
		if (fault != WORD_KEPT_AT_DOWN)
			s->es_number = ++s->count;
		z_life_ends(s, fault == WORD_KEPT_AT_DOWN);
	}
	z_say_es(s);
}

static void attachment_changes(struct state *s)
{
	s->attached = !s->attached;
	if (s->attached) {
		s->up = true;
		s->es_number = ++s->count;
		z_say_es(s);
		z_evi_look(s);
		return;
	}
	z_evi_look(s);
	z_say(s, (struct msg){ .kind = ES_DEL });
	s->es_number = 0;
}

static void binding_changes(struct state *s)
{
	s->bound = !s->bound;
	s->let_go = !s->bound && s->evi;
	if (!s->alive)
		return;
	if (!s->bound)
		b_evi_ends(s);
	else if (s->told)
		z_say_evi(s);
}

static bool event_do(struct state *s, enum event event)
{
	if (event != EV_BGPD_ENDS_GRACEFULLY)
		s->quiet = s->graceful = 0;
	if (event == EV_ZEBRA_STARTS)
		s->let_go = 0;
	switch (event) {
	case EV_PORT:
		if (!s->attached)
			return false;
		port_changes(s);
		return true;
	case EV_ATTACH:
		attachment_changes(s);
		return true;
	case EV_READY:
		s->ready = !s->ready;
		z_evi_look(s);
		return true;
	case EV_VLAN:
		s->ours = !s->ours;
		z_evi_look(s);
		return true;
	case EV_ENTRY:
		s->entry = !s->entry;
		if (s->alive)
			b_route_settle(s);
		return true;
	case EV_RD:
		s->rd_free = !s->rd_free;
		if (s->alive && s->rd_free)
			s->rd_pass = true;
		if (!s->rd_free)
			s->rd = false;
		if (s->alive)
			b_route_settle(s);
		return true;
	case EV_BINDING:
		binding_changes(s);
		return true;
	case EV_IMPORT:
		if (!s->evi || s->importing)
			return false;
		s->importing = s->marked = true;
		return true;
	case EV_REPLAY:
		if (!s->told)
			return false;
		z_say_evi(s);
		return true;
	case EV_PEER:
		s->peer = !s->peer;
		return true;
	case EV_PEER_AD:
		s->peer_ad = !s->peer_ad;
		return true;
	case EV_BGPD_ENDS_GRACEFULLY:
	case EV_BGPD_ENDS:
		if (!s->alive)
			return false;
		bgpd_ends(s, event == EV_BGPD_ENDS_GRACEFULLY);
		return true;
	case EV_ZEBRA_STARTS:
		zebra_starts(s);
		return true;
	case EV_STALE_TIME:
		if (s->n_b == QUEUE)
			return false;
		s->to_zebra[s->n_b++] = (struct msg){ .kind = COMPLETE,
						      .value = true,
						      .session = s->session ? s->session
									    : s->sessions + 1 };
		return true;
	case EVENTS:
		break;
	}
	return false;
}

/* ------------------------------------------------------------------ */
/* the checks                                                         */
/* ------------------------------------------------------------------ */

static void check_step(const struct state *s)
{
	if (z_opens(s) && s->word_life != s->life)
		bad("an EVI is open by the word of an earlier life");
	if (single_active && !s->alive && z_opens(s))
		bad("a single-active port is open without bgpd");
	if (s->quiet && z_opens(s) != s->role)
		bad(s->graceful ? "a graceful restart of bgpd moves the role"
				: "a node that is alone closes while bgpd is away");
}

/*
 * The first step of all that can be taken, but the ends that are left out: of the 3 s, of the
 * hold, of a kept word, and of the work that a received route makes. False: there is none.
 */
static bool drain_step(struct state *s, bool wait_ends, bool hold_ends, bool kept_ends,
		       bool work_ends)
{
	for (unsigned int i = 0; i < array_size(steps); i++) {
		if (((steps[i] == step_wait_over || steps[i] == step_decides) && !wait_ends) ||
		    (steps[i] == step_hold_over && !hold_ends) ||
		    (steps[i] == step_kept_over && !kept_ends) ||
		    ((steps[i] == step_peer_route || steps[i] == step_peer_ad) && !work_ends))
			continue;
		if (steps[i](s))
			return true;
	}
	return false;
}

#define DRAIN_MAX 300

/* All steps until none is left, but without the end of the 3 s, of the hold, or of a kept word. */
static void drain(struct state *s, bool wait_ends, bool hold_ends, bool kept_ends)
{
	for (unsigned int n = 0; n < DRAIN_MAX; n++) {
		if (!drain_step(s, wait_ends, hold_ends, kept_ends, true))
			return;
		check_step(s);
	}
	bad("the steps do not end");
}

/*
 * By hash the states that drain_new() went through, per kind of drain and walk. A table
 * that is half full begins anew, which costs time alone.
 */
#define PASSED_BITS 25
static uint64_t *passed;
static unsigned int passed_count, passed_walk;

static void canon(struct state *s);

static bool passed_put(const struct state *s, unsigned int kind, uint64_t *key)
{
	const uint32_t mask = (1U << PASSED_BITS) - 1, salt = 16 * passed_walk + kind;
	struct state known = *s;
	uint32_t at;

	canon(&known);
	*key = (uint64_t)jhash(&known, sizeof(known), salt) << 32 |
	       jhash(&known, sizeof(known), ~salt) | 1;
	if (!passed || passed_count > mask / 2) {
		XFREE(MTYPE_STATES, passed);
		passed = XCALLOC(MTYPE_STATES, ((size_t)mask + 1) * sizeof(*passed));
		passed_count = 0;
	}
	for (at = *key >> (64 - PASSED_BITS); passed[at]; at = (at + 1) & mask)
		if (passed[at] == *key)
			return false;
	passed[at] = *key;
	passed_count++;
	return true;
}

/*
 * The same drain up to a state that one went through before: from there it ends as that
 * one did, which was judged. Whether s is the end, and nobody judged it yet.
 */
static bool drain_new(struct state *s, bool wait_ends, bool hold_ends, bool kept_ends,
		      bool work_ends)
{
	const unsigned int kind = wait_ends | hold_ends << 1 | kept_ends << 2 | work_ends << 3;
	uint64_t path[DRAIN_MAX];

	for (unsigned int n = 0; n < DRAIN_MAX; n++) {
		if (!passed_put(s, kind, &path[n])) {
			for (unsigned int i = 0; i < n; i++)
				if (path[i] == path[n])
					bad("the steps go round");
			return false;
		}
		if (!drain_step(s, wait_ends, hold_ends, kept_ends, work_ends))
			return true;
		check_step(s);
	}
	bad("the steps do not end");
	return false;
}

/*
 * What zebra is to do at the end, by the facts of the world alone. In the hold bgpd cannot
 * see whether the peer has its A-D routes, and leaves the EVI to it.
 */
static bool wanted(const struct state *s)
{
	return s->attached && s->up && s->ready && s->entry && s->rd_free && s->bound &&
	       (!s->peer || (s->ours && !s->taken) || (!s->peer_ad && !s->hold));
}

static void check_end(const struct state *from)
{
	struct state s = *from;

	/* a peer that is known closes a kept word before its time is over */
	if (drain_new(&s, true, false, false, true)) {
		if (s.kept && s.evi && s.peer_known)
			bad("a kept word stays beside a peer that bgpd knows");
		/* in the hold: what zebra has no older word for is served */
		if (drain_new(&s, true, false, true, true)) {
			if (s.evi && s.t_older != EVPN_DF_OLDER_HELD && z_opens(&s) != wanted(&s))
				bad(z_opens(&s)
					    ? "this node forwards beside a peer it has not seen all routes of"
					    : "an EVI without an older word waits for the end of the hold");
			if (s.let_go && s.alive && z_opens(&s))
				bad("an EVI is open that bgpd serves no more");
		}
	}
	s = *from;
	/* neither the hold nor the wait ends: who was served waits for neither */
	if (drain_new(&s, false, false, true, true) && !single_active && s.evi && s.served &&
	    s.out && z_opens(&s) != wanted(&s))
		bad("an EVI waits twice in one life");
	s = *from;
	if (drain_new(&s, true, true, true, false) && s.wait == EVPN_DF_WAIT_WORK)
		bad("an EVI waits for good for work that does not end");
	s = *from;
	if (!drain_new(&s, true, true, true, true))
		return;
	if (s.kept)
		bad("a kept word never ends");
	if (z_opens(&s) != wanted(&s))
		bad(wanted(&s) ? "an EVI stays closed" : "an EVI stays open");
	if (s.z_peer != s.peer)
		bad("zebra has another peer than there is");
	if (s.complete_owed)
		bad("the end of the restart is never said");
}

/* ------------------------------------------------------------------ */
/* the states                                                         */
/* ------------------------------------------------------------------ */

/* The numbers in use become 1, 2, 3, in their order. The next one is behind them. */
static void renumber(uint8_t *const *numbers, unsigned int count, uint8_t *last)
{
	uint8_t to[UINT8_MAX + 1] = {}, next = 0, top = 0;

	for (unsigned int i = 0; i < count; i++) {
		to[*numbers[i]] = 1;
		top = MAX(top, *numbers[i]);
	}
	to[0] = 0;
	for (unsigned int i = 1; i <= top; i++)
		if (to[i])
			to[i] = ++next;
	for (unsigned int i = 0; i < count; i++)
		*numbers[i] = to[*numbers[i]];
	*last = next;
}

static void canon(struct state *s)
{
	uint8_t *numbers[3 * QUEUE + 4], *lives[QUEUE + 2], *sessions[QUEUE + 3];
	unsigned int n = 0, l = 0, e = 0;

	numbers[n++] = &s->es_number;
	numbers[n++] = &s->evi_number;
	numbers[n++] = &s->b_es_number;
	numbers[n++] = &s->t_number;
	lives[l++] = &s->life;
	lives[l++] = &s->word_life;
	sessions[e++] = &s->session;
	sessions[e++] = &s->word_session;
	sessions[e++] = &s->z_peer_session;
	for (unsigned int i = 0; i < s->n_z; i++)
		numbers[n++] = &s->to_bgpd[i].number;
	for (unsigned int i = 0; i < s->n_b; i++) {
		numbers[n++] = &s->to_zebra[i].number;
		lives[l++] = &s->to_zebra[i].life;
		sessions[e++] = &s->to_zebra[i].session;
	}
	renumber(numbers, n, &s->count);
	renumber(lives, l, &s->lives);
	renumber(sessions, e, &s->sessions);
}

struct seen {
	struct state *states;
	/* the events that led to each */
	uint8_t *events;
	unsigned int count, room;
	/* by hash, the place in states + 1 */
	uint32_t *slots;
	unsigned int mask;
};

static void seen_put(struct seen *seen, struct state *s, uint8_t events)
{
	uint32_t at;

	canon(s);
	at = jhash(s, sizeof(*s), 0) & seen->mask;
	while (seen->slots[at]) {
		if (!memcmp(&seen->states[seen->slots[at] - 1], s, sizeof(*s)))
			return;
		at = (at + 1) & seen->mask;
	}
	if (seen->count == seen->room) {
		seen->room = seen->room ? 2 * seen->room : 1 << 16;
		seen->states = XREALLOC(MTYPE_STATES, seen->states,
					seen->room * sizeof(*seen->states));
		seen->events = XREALLOC(MTYPE_STATES, seen->events, seen->room);
	}
	assert(seen->count < seen->mask / 2);
	seen->states[seen->count] = *s;
	seen->events[seen->count] = events;
	seen->slots[at] = ++seen->count;
}

#define KINDS 5

static const char *const kind_text[KINDS] = {
	"the peer wins",
	"this node wins",
	"there is no peer",
	"this node leaves the role to the peer in charge when it comes back",
	"this node comes back and there is no peer",
};

/*
 * kind: the peer wins the EVI, or this node does, or there is no peer. The last two once more
 * for a node that leaves the role to who is in charge when it comes back.
 *
 * Those with fewer events are looked at first, so a state is met by its shortest way.
 */
static unsigned int explore_from(unsigned int kind, unsigned int events)
{
	struct seen now = { .mask = (1 << 24) - 1 }, next;
	const struct state node = { .attached = 1,
				    .up = 1,
				    .ready = 1,
				    .entry = 1,
				    .rd_free = 1,
				    .bound = 1,
				    .peer = 1,
				    .peer_ad = 1 };
	unsigned int count = 0;
	struct state s;

	assert(kind < KINDS);
	passed_walk++;
	now.slots = XCALLOC(MTYPE_STATES, ((size_t)now.mask + 1) * sizeof(*now.slots));
	s = node;
	s.ours = kind == 1 || kind >= 3;
	s.peer = s.peer_ad = kind < 2 || kind == 3;
	s.stays = kind >= 3;
	zebra_starts(&s);
	seen_put(&now, &s, 0);
	drain(&s, true, true, true);
	seen_put(&now, &s, 0);
	/* and in the walk of an import */
	event_do(&s, EV_IMPORT);
	seen_put(&now, &s, 0);
	drain(&s, true, true, true);
	/* bgpd is away, and a word is kept if it was alone */
	event_do(&s, EV_BGPD_ENDS);
	seen_put(&now, &s, 0);
	drain(&s, true, true, true);
	/* a new bgpd whose hold is over and whose 3 s are not */
	event_do(&s, EV_BGPD_ENDS_GRACEFULLY);
	drain(&s, false, true, true);
	seen_put(&now, &s, 0);
	for (unsigned int round = 0; round <= events && !found; round++) {
		next = (struct seen){ .mask = now.mask };
		next.slots = XCALLOC(MTYPE_STATES, ((size_t)next.mask + 1) * sizeof(*next.slots));
		for (unsigned int i = 0; i < now.count && !found; i++) {
			check_step(&now.states[i]);
			check_end(&now.states[i]);
			for (unsigned int k = 0; k < array_size(steps); k++) {
				s = now.states[i];
				if (steps[k](&s))
					seen_put(&now, &s, round);
			}
			for (unsigned int e = 0; e < EVENTS && round < events; e++) {
				s = now.states[i];
				if (event_do(&s, e))
					seen_put(&next, &s, round + 1);
			}
		}
		count += now.count;
		XFREE(MTYPE_STATES, now.states);
		XFREE(MTYPE_STATES, now.events);
		XFREE(MTYPE_STATES, now.slots);
		now = next;
	}
	XFREE(MTYPE_STATES, now.states);
	XFREE(MTYPE_STATES, now.events);
	XFREE(MTYPE_STATES, now.slots);
	return count;
}

/* Each kind is walked by itself, first of all the one that the planted fault is about. */
static void explore_fault(unsigned int events)
{
	const unsigned int first = fault >= OPEN_OUTLIVES	  ? 1
				   : fault >= RELEASED_FROM_WAIT  ? 0
				   : fault == RETURNS_BESIDE_PEER ? 3
				   : fault >= LONE_ONE_RETURNS	  ? 4
				   : fault >= KEPT_BESIDE_PEER	  ? 2
				   : fault == HOLD_WITHOUT_RD	  ? 2
								  : 0;

	for (unsigned int i = 0; i < KINDS && !found; i++)
		explore_from((first + i) % KINDS, events);
}

/* ------------------------------------------------------------------ */

static bool all_ok = true;

static void result(const char *what, bool ok)
{
	printf("%s: %s\n", what, ok ? "OK" : "failed");
	fflush(stdout);
	if (!ok)
		all_ok = false;
}

/* ------------------------------------------------------------------ */
/* the packets that are read and not parsed                           */
/* ------------------------------------------------------------------ */

/*
 * In each ms a packet is read, or one is taken, or bgpd looks, or nothing happens: every
 * sequence of READ_EVENTS. And in one that reads a packet with each that it takes a time is
 * reached all the same.
 */
#define READ_EVENTS 12

enum read_fault {
	READ_RIGHT,
	READ_BY_THE_LAST_LOOK,
	READ_ONE_IS_ENOUGH,
	READ_UNTIL_EMPTY,
	READ_FAULTS,
};

static const char *const read_fault_text[READ_FAULTS] = {
	[READ_BY_THE_LAST_LOOK] = "all that is read counts as parsed",
	[READ_ONE_IS_ENOUGH] = "the mark is passed with the first packet",
	[READ_UNTIL_EMPTY] = "only an empty queue is parsed",
};

static enum read_fault read_fault;

struct read_world {
	struct evpn_df_read read;
	uint64_t now, taken, came;
	/* when each packet was read */
	uint64_t at[2 * READ_EVENTS];
};

static uint64_t read_look(struct read_world *w)
{
	const uint64_t left = w->came - w->taken;

	switch (read_fault) {
	case READ_BY_THE_LAST_LOOK:
		return w->now;
	case READ_ONE_IS_ENOUGH:
		return evpn_df_read_look(&w->read, w->taken, left ? 1 : 0, w->now);
	case READ_UNTIL_EMPTY:
		if (left)
			return w->read.until;
		break;
	case READ_RIGHT:
	case READ_FAULTS:
		break;
	}
	return evpn_df_read_look(&w->read, w->taken, left, w->now);
}

static void read_walk(const struct read_world *from, unsigned int events)
{
	struct read_world w;

	for (unsigned int event = 0; events && event < 4 && !found; event++) {
		w = *from;
		w.now++;
		if (event == 0)
			w.at[w.came++] = w.now;
		else if (event == 1 && w.taken < w.came)
			w.taken++;
		else if (event == 2 && w.taken < w.came && read_look(&w) >= w.at[w.taken])
			bad("a packet that waits counts as parsed");
		else if (event == 3 && read_look(&w) > w.now)
			bad("what is not read yet counts as parsed");
		read_walk(&w, events - 1);
	}
}

/* queue packets wait at each look, and as many are read as are taken. */
static void read_steadily(unsigned int queue)
{
	struct read_world w = { .came = queue };

	for (w.now = 1; w.now < 1000; w.now++) {
		if (w.now % 10 == 0 && read_look(&w) >= 100)
			break;
		w.taken++;
		w.came++;
	}
	/* the mark in front of that time, the one behind it, and the steps of the looks */
	if (w.now > 100 + 2 * queue + 30)
		bad("a neighbor that goes on sending is never parsed");
}

static void test_read(void)
{
	const struct read_world nothing = {};
	char line[128];

	for (read_fault = READ_RIGHT; read_fault < READ_FAULTS; read_fault++) {
		found = NULL;
		read_walk(&nothing, READ_EVENTS);
		for (unsigned int queue = 1; queue < 50; queue++)
			read_steadily(queue);
		if (read_fault == READ_RIGHT) {
			if (found)
				printf("%s\n", found);
			result("read: a packet that waits is not parsed, and a time is reached",
			       !found);
			continue;
		}
		snprintfrr(line, sizeof(line), "planted: %s", read_fault_text[read_fault]);
		result(line, found);
	}
	found = NULL;
}

/* ------------------------------------------------------------------ */
/* the routes that wait for an answer about their next hop            */
/* ------------------------------------------------------------------ */

/*
 * In each ms around the end of the 3 s a route is read, or parsed, which asks zebra, or zebra
 * answers about one of them, or bgpd looks, or nothing happens: every sequence of WORK_EVENTS.
 */
#define WORK_EVENTS 8
#define WORK_ROUTES 3
#define WORK_END    (1 + EVPN_DF_WAIT_MS)

enum work_fault {
	WORK_RIGHT,
	WORK_WHATEVER_IS_ASKED,
	WORK_ASKED_WITHIN_THE_TIME,
	WORK_NO_ANSWER,
	WORK_FAULTS,
};

static const char *const work_fault_text[WORK_FAULTS] = {
	[WORK_WHATEVER_IS_ASKED] = "each question without an answer keeps an EVI closed",
	[WORK_ASKED_WITHIN_THE_TIME] =
		"a question that was asked behind the 3 s is a later route's",
	[WORK_NO_ANSWER] = "a route counts when it is parsed",
};

static enum work_fault work_fault;

struct work_world {
	struct evpn_df_timer wait;
	struct evpn_df_read read;
	uint64_t now, taken, came;
	/* of each route: when it was read and when it asked. answered: a bit each */
	uint64_t at[WORK_ROUTES], asked[WORK_ROUTES];
	unsigned int answered;
	/* the first look behind the 3 s that found all parsed */
	uint64_t clear;
};

/* When the oldest question without an answer was asked, 0: there is none. */
static uint64_t work_owed(const struct work_world *w)
{
	for (unsigned int i = 0; i < w->taken; i++)
		if (!(w->answered & (1U << i)))
			return w->asked[i];
	return 0;
}

static uint64_t work_owed_by_fault(const struct work_world *w)
{
	const uint64_t owed = work_owed(w);

	switch (work_fault) {
	case WORK_WHATEVER_IS_ASKED:
		return !!owed;
	case WORK_ASKED_WITHIN_THE_TIME:
		return owed < WORK_END ? owed : 0;
	case WORK_NO_ANSWER:
		return 0;
	case WORK_RIGHT:
	case WORK_FAULTS:
		break;
	}
	return owed;
}

static void work_look(struct work_world *w)
{
	/* a single-active segment has such a wait long behind its beginning too */
	const struct evpn_df_timer first = { .wait = single_active ? EVPN_DF_WAIT_OVER
								   : EVPN_DF_WAIT_RUNS,
					     .since = 1 };
	const uint64_t left = w->came - w->taken;
	const struct evpn_df_received received = {
		.owed = work_owed_by_fault(w),
		.until = evpn_df_read_look(&w->read, w->taken, left, w->now),
	};

	if (w->now >= WORK_END && !left && !w->clear)
		w->clear = w->now;
	evpn_df_wait_look(&w->wait, &first, single_active, true, &received, w->now);
	if (w->wait.wait == EVPN_DF_WAIT_OVER) {
		for (unsigned int i = 0; i < w->came; i++)
			if (w->at[i] < WORK_END && (i >= w->taken || !(w->answered & (1U << i))))
				bad("an EVI opens in front of a route that was read within its 3 s");
	} else if (w->clear && (!work_owed(w) || work_owed(w) > w->clear)) {
		bad("a route that came behind the 3 s of an EVI keeps it closed");
	}
}

static void work_walk(const struct work_world *from, unsigned int events)
{
	struct work_world w;

	for (unsigned int event = 0; events && event < 4 + WORK_ROUTES && !found; event++) {
		w = *from;
		w.now++;
		if (event == 0 && w.came < WORK_ROUTES)
			w.at[w.came++] = w.now;
		else if (event == 1 && w.taken < w.came)
			w.asked[w.taken++] = w.now;
		else if (event == 2)
			work_look(&w);
		else if (event > 3 && event - 4 < w.taken)
			w.answered |= 1U << (event - 4);
		else if (event != 3)
			continue;
		if (w.wait.wait != EVPN_DF_WAIT_OVER)
			work_walk(&w, events - 1);
	}
}

static void test_work(void)
{
	const struct work_world begun = {
		.wait = { .wait = EVPN_DF_WAIT_RUNS, .since = 1 },
		.now = WORK_END - 4,
	};

	char line[128];

	for (work_fault = WORK_RIGHT; work_fault < WORK_FAULTS; work_fault++) {
		found = NULL;
		work_walk(&begun, WORK_EVENTS);
		if (work_fault == WORK_RIGHT) {
			if (found)
				printf("%s\n", found);
			result("work: an EVI waits for the routes of its 3 s, and for no later one",
			       !found);
			continue;
		}
		snprintfrr(line, sizeof(line), "planted: %s", work_fault_text[work_fault]);
		result(line, found);
	}
	found = NULL;
	work_fault = WORK_RIGHT;
	single_active = true;
	work_walk(&begun, WORK_EVENTS);
	if (found)
		printf("%s\n", found);
	result("work: so does one of a single-active segment", !found);
	single_active = false;
	found = NULL;
}

/* Every role by every fact, and who has the EVIs of a segment. */
static void test_role(void)
{
	bool ok = true;

	for (unsigned int bits = 0; bits < 192; bits++)
		for (enum evpn_df_word word = 0; word <= EVPN_DF_WORD_OPEN; word++) {
			const struct evpn_df_role_facts facts = {
				.local = bits & 1,
				.bypass = bits & 2,
				.port_up = bits & 4,
				.announced = bits & 8,
				.locked = bits & 16,
				.lapsed = bits & 32,
				.entry = bits / 64,
				.word = word,
			};
			const struct evpn_df_role role = evpn_df_role(&facts);
			const bool single = facts.entry == EVPN_ES_ENTRY_SINGLE_ACTIVE;
			const bool by_word = facts.local && !facts.bypass && facts.port_up &&
					     facts.announced && word &&
					     (single || (!facts.entry && !facts.locked));
			/* a VLAN beside other ports of the segment asks nobody who holds this node */
			const bool lapsed = by_word && facts.lapsed && word == EVPN_DF_WORD_OPEN;

			ok = ok &&
			     role.forwards == (facts.local &&
					       (facts.bypass ||
						(by_word && !(single && lapsed) &&
						 (single ? word == EVPN_DF_WORD_OPEN
							 : word == EVPN_DF_WORD_FORWARDER ||
								   word == EVPN_DF_WORD_ALONE))));
			ok = ok && (role.reason == EVPN_DF_ROLE_SAID) == (by_word && !lapsed);
			ok = ok && (role.reason == EVPN_DF_ROLE_NOT_HELD) == lapsed;
			ok = ok && (role.reason == EVPN_DF_ROLE_NOT_LOCAL) == !facts.local;
		}
	result("role: without a word nothing is let out but in LACP bypass", ok);

	ok = evpn_df_extent(false, 0, 0) == EVPN_DF_NO_EVI;
	ok = ok && evpn_df_extent(true, 0, 0) == EVPN_DF_FOR_ALL;
	for (unsigned int evis = 1; evis < 5; evis++)
		for (unsigned int forwarding = 0; forwarding <= evis; forwarding++)
			ok = ok && evpn_df_extent(false, evis, forwarding) ==
					   (!forwarding		 ? EVPN_DF_FOR_NONE
					    : forwarding == evis ? EVPN_DF_FOR_ALL
								 : EVPN_DF_FOR_SOME);
	result("extent: no EVI, none, some and all are four answers", ok);
}

/* A segment changes its mode while this node was said to be alone, or was kept as that. */
static void test_other_mode(void)
{
	struct evpn_df_tell_facts facts = {
		.single_active = true,
		.wait = EVPN_DF_WAIT_RUNS,
		.other = true,
		.sure = true,
	};
	struct evpn_df_teller alone = {}, kept = {};
	bool ok;

	evpn_df_teller_add(&alone, 1, EVPN_DF_OLDER_NONE, false);
	evpn_df_teller_told(&alone, EVPN_DF_WORD_ALONE);
	evpn_df_teller_add(&kept, 1, EVPN_DF_OLDER_KEPT, false);
	for (unsigned int other = 0; other < 2; other++) {
		facts.other = other;
		ok = evpn_df_due(&alone, &facts, EVPN_DF_WORD_OPEN) == EVPN_DF_WORD_OPEN &&
		     evpn_df_due(&kept, &facts, EVPN_DF_WORD_OPEN) == EVPN_DF_WORD_OPEN &&
		     evpn_df_hold(&alone, &facts, EVPN_DF_WORD_OPEN) == EVPN_DF_HOLD_WAIT &&
		     evpn_df_hold(&kept, &facts, EVPN_DF_WORD_OPEN) == EVPN_DF_HOLD_WAIT;
		result(other ? "other mode: open waits beside another node"
			     : "other mode: open waits where no other node is known",
		       ok);
	}
	ok = true;
	for (unsigned int other = 0; other < 2; other++) {
		facts.other = other;
		ok = ok && evpn_df_may_tell(&alone, &facts, EVPN_DF_WORD_NOT) &&
		     evpn_df_may_tell(&kept, &facts, EVPN_DF_WORD_NOT);
	}
	result("other mode: what closes is said at once", ok);
}

/* All that can be unsettled, and what a single-active EVI has said before. */
static void test_closing(void)
{
	bool closes = true, stale = true, opens = true;

	for (unsigned int bits = 0; bits < 256; bits++) {
		const struct evpn_df_tell_facts facts = {
			.single_active = true,
			.stale = bits & 1,
			.rd_awaited = bits & 2,
			.table_waits = bits & 4,
			.import_waits = bits & 8,
			.other = bits & 16,
			.wait = bits & 32 ? EVPN_DF_WAIT_RUNS : EVPN_DF_WAIT_OVER,
		};
		const bool settled = !(bits & (2 | 8 | 32)) && !(bits & 4 && bits / 64 == 1);
		struct evpn_df_teller teller = {};

		evpn_df_teller_add(&teller, 1,
				   bits / 64 == 1   ? EVPN_DF_OLDER_HELD
				   : bits / 64 == 2 ? EVPN_DF_OLDER_KEPT
						    : EVPN_DF_OLDER_NONE,
				   false);
		if (bits / 64 == 3)
			evpn_df_teller_told(&teller, EVPN_DF_WORD_OPEN);
		if (facts.stale) {
			stale = stale && !evpn_df_may_tell(&teller, &facts, EVPN_DF_WORD_NOT) &&
				!evpn_df_may_tell(&teller, &facts, EVPN_DF_WORD_OPEN);
			continue;
		}
		closes = closes && evpn_df_may_tell(&teller, &facts, EVPN_DF_WORD_NOT);
		opens = opens && evpn_df_may_tell(&teller, &facts, EVPN_DF_WORD_OPEN) == settled;
	}
	result("single-active: what closes waits for nothing", closes);
	result("single-active: what opens waits for all", opens);
	result("single-active: nothing is said of what the new zebra has not told", stale);
}

/* zebra tells an EVI, for each word that was said for it, as the same life and as another one. */
static void test_told_again(void)
{
	struct evpn_df_teller teller;
	bool kept = true, gone = true;

	for (enum evpn_df_word word = EVPN_DF_WORD_NOT; word <= EVPN_DF_WORD_OPEN; word++)
		for (enum evpn_df_older older = EVPN_DF_OLDER_NONE; older <= EVPN_DF_OLDER_KEPT;
		     older++)
			for (unsigned int bits = 0; bits < 4; bits++) {
				const bool same = bits & 1, known = bits & 2;

				teller = (struct evpn_df_teller){};
				evpn_df_teller_add(&teller, 1, EVPN_DF_OLDER_NONE, false);
				evpn_df_teller_told(&teller, word);
				evpn_df_teller_add(&teller, same ? 1 : 2, older, known);
				if (same && known)
					kept = kept && teller.told == word &&
					       !evpn_df_unsaid(&teller);
				else
					gone = gone && teller.told == EVPN_DF_WORD_NONE &&
					       !teller.said && !teller.released;
			}
	result("told again: the same life has the word that was said", kept);
	result("told again: another life has none", gone);
}

/* What zebra takes for another word than before: all that a report to bgpd is made for. */
static void test_hear(void)
{
	struct evpn_df_said said = { .number = 2 };
	const uint64_t life = evpn_df_life(1, 2);
	bool right;

	right = evpn_df_hear(&said, 1, life, EVPN_DF_WORD_NOT, 1, 5, false) &&
		!evpn_df_hear(&said, 1, life, EVPN_DF_WORD_NOT, 1, 5, false);
	result("a word is another one once", right);
	right = evpn_df_hear(&said, 1, life, EVPN_DF_WORD_NOT, 2, 5, false) && said.count == 2;
	result("the next count is another word", right);
	/* the new bgpd counts anew, and the old session ends behind its first words */
	right = evpn_df_hear(&said, 1, life, EVPN_DF_WORD_NOT, 2, 6, false) && said.session == 6 &&
		!evpn_df_hear(&said, 1, life, EVPN_DF_WORD_NOT, 3, 5, true) &&
		!evpn_df_sweep(&said, false) && said.count == 2 && said.session == 6;
	result("the same count of another session is another word", right);
}

static void test_walk(void)
{
	single_active = WALK_SINGLE_ACTIVE;
	for (unsigned int kind = 0; kind < KINDS; kind++) {
		unsigned int states;
		char line[128];

		if (!CHECK_FLAG(WALK_KINDS, 1 << kind))
			continue;
		states = explore_from(kind, 2);
		if (found)
			printf("%s\n", found);
		printf("%u states\n", states);
		snprintfrr(line, sizeof(line), "%s: every event and every second event",
			   kind_text[kind]);
		result(line, !found && states > 10000);
		found = NULL;
	}
}

static void test_faults(void)
{
	char line[128];

	for (fault = NO_FAULT + 1; fault < FAULTS; fault++) {
		single_active = fault >= RELEASED_FROM_WAIT;
		found = NULL;
		explore_fault(2);
		printf("seen as: %s\n", found ? found : "nothing");
		snprintfrr(line, sizeof(line), "planted: %s", fault_text[fault]);
		result(line, found);
	}
}

int main(int argc, char **argv)
{
	if (WALK_KINDS) {
		test_walk();
		XFREE(MTYPE_STATES, passed);
		return all_ok ? 0 : 1;
	}
	test_role();
	test_read();
	test_work();
	test_other_mode();
	test_closing();
	test_told_again();
	test_hear();

	test_faults();
	XFREE(MTYPE_STATES, passed);
	return all_ok ? 0 : 1;
}
