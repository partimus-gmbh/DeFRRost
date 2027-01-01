// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The heartbeat by which bgpd says for how long a VLAN of a single-active
 * segment may be open (lib/evpn_lease.h), without a daemon: bgpd's end, zebra's
 * end, the two connections between them and the neighbor that holds this node.
 * Each state that some faults can lead to is gone through, with each order in
 * which the two connections and the threads can come.
 *
 * A step of the time is a second. What is in a connection is read within one,
 * unless the one who reads stands.
 *
 * Copyright (c) 2027 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/evpn_df_word.h"
#include "lib/evpn_lease.h"
#include "lib/printfrr.h"

#include "zebra/zebra_evpn_lease_fsm.h"
#include "zebra/zebra_evpn_mh_rise.h"
#include "zebra/zebra_evpn_mh_yield.h"

static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	fflush(stdout);
	if (!ok)
		failed = 1;
}

/* ---- the world ---- */

/* all times are relative to it, a step of the time takes one from each of them */
#define NOW 100
/* the hold time of the neighbor, and how long the other node waits behind its last path */
#define HOLD	5
#define WAIT	3
#define NO_PATH 255
#define MS	1000

#define QUEUE	   8
#define NO_SESSION 0
#define PORT_GONE  255

enum entry_kind {
	ENTRY_HELLO = 1,
	ENTRY_SIGN,
	ENTRY_OPEN,
	ENTRY_NOT,
};

struct entry {
	uint8_t kind : 3;
	/* it is there since an earlier second */
	bool aged : 1;
	/* zebra's reading thread has put it into zebra's own queue */
	bool in : 1;
	/* not all of it is written */
	bool part : 1;
	uint8_t breaks;
	/* the sign: when it ends, 0: nobody holds. A word: the number it is for */
	uint8_t value;
};

struct wire {
	/* as zebra numbers it, NO_SESSION: bgpd has no socket */
	uint8_t session;
	/* zebra has closed its end */
	bool dead;
	/* bgpd has closed its end, and that is not read yet */
	bool over, over_aged;
	/* zebra: the life that it was given with its HELLO, 0: that is not read yet */
	uint8_t life;
	/* zebra: what it said last */
	bool spoke;
	uint8_t breaks, until;
	uint8_t count;
	struct entry entries[QUEUE];
};

enum runs {
	/* there is none */
	RUNS_NOT = 0,
	RUNS,
	/* the main thread stands, the others go on */
	RUNS_HELD,
	RUNS_STOPPED,
	/* bgpd: it is dead, and the kernel writes its core: its sockets are still open */
	RUNS_CORE,
	/* bgpd: an ordered stop, the last sign is out */
	RUNS_ENDS,
};

struct daemon {
	uint8_t runs;
	uint8_t life;
	/* the session with the neighbor, and that its end was seen by the I/O thread */
	bool counts, ended;
	uint8_t has;
	uint8_t breaks, until;
	bool final;
	struct evpn_lease_beat beat;
	/* the socket did not take the last sign */
	bool owed;
	/* the sign of this second is not said yet */
	bool beats_now;
	struct wire beats, words;
	/* what zebra told last and is not read yet, 0: nothing, PORT_GONE: the port is given away */
	uint8_t add;
	bool add_aged;
	uint8_t number;
	uint8_t wait;
	bool decided;
	uint8_t decided_breaks;
	bool told;
	/* the routes of the port are taken back */
	bool withdrawn;
};

struct world {
	struct daemon bgpd[2];
	struct {
		uint8_t runs;
		/* its reading threads stand */
		bool stuck;
		bool look_due;
		uint8_t sessions, lives;
		struct evpn_lease_heard heard;
		uint8_t answer;
		uint8_t number;
		uint8_t word, word_number, word_session;
		/* only for the checks: what the word was made under */
		uint8_t word_breaks, word_life;
		/* taken from the connection, and still in the queue of all work */
		bool queued;
		uint8_t queued_number, queued_session, queued_breaks, queued_life;
		/* the role is given to the other node when LACP with the host is lost */
		struct {
			/* now, and for how many seconds */
			bool hears;
			uint8_t since;
			bool heard, closes, gave;
			/* the kernel showed the port closed behind the word to close it */
			bool seen_shut;
			/* a fact is another one: to be asked as the next thing */
			bool bell;
		} yield;
		/* the port counts as up, and bgpd announces it */
		bool up;
		bool open;
	} zebra;
	/* the neighbor: which bgpd it holds, 0: none, and the seconds left */
	uint8_t holder, hold;
	/* the seconds since its path went, as the other node sees it */
	uint8_t lost;
	/* for how many seconds there is a break that zebra has not heard of */
	uint8_t late;
	bool cut;
	/* bgpd gets no connection for the heartbeat */
	bool refused;
	uint8_t lives;
	uint8_t faults;
};

/* What is broken in the code on purpose, to see that the checks find it. */
enum plant {
	PLANT_NONE,
	PLANT_WORD_WITHOUT_COUNT,
	PLANT_WORD_OF_ANOTHER_LIFE,
	PLANT_OLDER_CONNECTION_COUNTS,
	PLANT_END_IS_NOT_SEEN,
	PLANT_DEADLINE_IGNORED,
	PLANT_WAITING_IS_ALIVE,
	PLANT_WAITING_NOT_HEARD,
	PLANT_WORDS_STAY,
	PLANT_CHANGE_NOT_SAID,
	PLANT_BREAK_NOT_COUNTED,
	PLANT_NO_NEW_CONNECTION,
	PLANT_SLEEP_NOT_COUNTED,
	PLANT_LAST_WORD_MISSING,
	PLANT_REST_FORGOTTEN,
	PLANT_LEASE_OPENS_GIVEN,
	PLANT_GIVEN_KEEPS_WORD,
	PLANTS,
};

/* What a fault leads to, and the faults that show it. */
enum mode {
	/* what has to hold in each state */
	MODE_SAFE,
	/* and no port closes */
	MODE_BUSY,
	/* the same while an older bgpd lives on beside the newer one */
	MODE_BESIDE,
	/* and there is a way back from each state */
	MODE_BACK,
};

static enum plant plant;
/* what was found in the state that is looked at */
static const char *wrong;
static unsigned int room;
/* zebra's main thread is never busy for longer than its queue has room */
static bool room_is_enough;
/* else a second one ends at once: the first has the lock of the pid file, also while it stands */
static bool two_may_live;

static void found(const char *what)
{
	if (!wrong)
		wrong = what;
}

/* ---- the other node ---- */

/* The last path to this node is gone for the neighbors, or there is one again. */
static void path_goes(struct world *w, uint8_t ago)
{
	if (w->lost == NO_PATH)
		w->lost = MIN(ago, WAIT);
}

static void path_comes(struct world *w)
{
	if (!w->bgpd[w->holder - 1].withdrawn)
		w->lost = NO_PATH;
}

/* ---- the connections ---- */

static bool wire_put(struct wire *w, struct entry entry)
{
	if (w->count >= room)
		return false;
	w->entries[w->count++] = entry;
	return true;
}

static struct entry wire_take(struct wire *w)
{
	const struct entry first = w->entries[0];

	w->count--;
	memmove(w->entries, w->entries + 1, w->count * sizeof(first));
	memset(w->entries + w->count, 0, sizeof(first));
	return first;
}

static void wire_drop(struct wire *w)
{
	memset(w, 0, sizeof(*w));
}

/* zebra has closed it, and bgpd does not know yet */
static void wire_dies(struct wire *w)
{
	const uint8_t session = w->session;
	const bool over = w->over;

	wire_drop(w);
	if (!over && session) {
		w->session = session;
		w->dead = true;
	}
}

/* The connections of both bgpd in zebra's list: those with the words, then the other ones. */
static struct wire *wire_at(struct world *w, unsigned int i)
{
	return i < 2 ? &w->bgpd[i].words : &w->bgpd[i - 2].beats;
}

/*
 * A HELLO is read: zserv_client_identified(). The connection belongs to the life of the one
 * that came before it, or else behind it, if that life has none of its kind yet.
 */
static void wire_identified(struct world *w, unsigned int of)
{
	struct wire *wire = wire_at(w, of);
	uint8_t before = 0, behind = 0, last = 0, next = UINT8_MAX;
	bool has_before = false, has_behind = false;

	for (unsigned int i = 0; i < 4; i++) {
		const struct wire *other = wire_at(w, i);

		if (i == of || !other->life)
			continue;
		if (other->session < wire->session && other->session > last) {
			last = other->session;
			before = other->life;
		} else if (other->session > wire->session && other->session < next) {
			next = other->session;
			behind = other->life;
		}
	}
	for (unsigned int i = of & 2; i < (of & 2) + 2; i++) {
		has_before |= wire_at(w, i)->life && wire_at(w, i)->life == before;
		has_behind |= wire_at(w, i)->life && wire_at(w, i)->life == behind;
	}
	if (before && !has_before)
		wire->life = before;
	else if (behind && !has_behind)
		wire->life = behind;
	else
		wire->life = ++w->zebra.lives;
}

/* The bgpd whose words zebra takes: that of the newest connection with words. 2: none */
static unsigned int zebra_owner(const struct world *w)
{
	const struct wire *a = &w->bgpd[0].words, *b = &w->bgpd[1].words;

	if (!a->life && !b->life)
		return 2;
	return (b->life ? b->session : 0) > (a->life ? a->session : 0);
}

/* The bgpd whose sign counts: that of the same life. 2: none */
static unsigned int zebra_beat(const struct world *w)
{
	const unsigned int owner = zebra_owner(w);
	const struct wire *a = &w->bgpd[0].beats, *b = &w->bgpd[1].beats;

	if (plant == PLANT_WORD_OF_ANOTHER_LIFE && (a->spoke || b->spoke))
		return (b->spoke ? b->session : 0) > (a->spoke ? a->session : 0);
	if (plant == PLANT_OLDER_CONNECTION_COUNTS && a->spoke && b->spoke)
		return b->session < a->session;
	if (owner == 2)
		return 2;
	for (unsigned int i = 0; i < 2; i++)
		if (w->bgpd[i].beats.life && w->bgpd[i].beats.life == w->bgpd[owner].words.life)
			return i;
	return 2;
}

/* ---- bgpd ---- */

static bool bgpd_lives(const struct daemon *d)
{
	return d->runs == RUNS || d->runs == RUNS_HELD || d->runs == RUNS_STOPPED;
}

static bool bgpd_io(const struct daemon *d)
{
	return d->runs == RUNS || d->runs == RUNS_HELD;
}

/* The functions of bgpd on its lease, with one neighbor. */
static void bgpd_lease(struct daemon *d, bool final)
{
	struct evpn_lease_conn conn = {
		.counts = d->counts,
		.ended = d->ended,
		.hold = HOLD * MS,
		.has = d->has * MS,
	};
	struct evpn_lease lease = {
		.breaks = d->breaks,
		.until = d->until * MS,
		.final = d->final,
	};

	evpn_lease_conns_init(&lease.conns);
	evpn_lease_conns_add_tail(&lease.conns, &conn);
	if (final)
		evpn_lease_break(&lease, true);
	else
		evpn_lease_step(&lease, NOW * MS);
	evpn_lease_conns_del(&lease.conns, &conn);
	evpn_lease_conns_fini(&lease.conns);
	d->breaks = lease.breaks;
	d->until = lease.until / MS;
	d->final = lease.final;
}

/* part: the next sign goes into the socket in two pieces */
static void bgpd_beat(struct world *w, struct daemon *d, bool part)
{
	enum evpn_lease_beat_result result;
	enum evpn_lease_beat_todo what;

	const bool owed = d->owed;

	evpn_lease_beat_due(&d->beat);
	while ((what = evpn_lease_beat_next(&d->beat)) != EVPN_LEASE_BEAT_NOTHING) {
		result = EVPN_LEASE_BEAT_WHOLE;
		switch (what) {
		case EVPN_LEASE_BEAT_CONNECT:
			if (!w->zebra.runs || w->refused ||
			    (plant == PLANT_NO_NEW_CONNECTION && d->beats.dead)) {
				result = EVPN_LEASE_BEAT_LOST;
				break;
			}
			wire_drop(&d->beats);
			d->beats.session = ++w->zebra.sessions;
			break;
		case EVPN_LEASE_BEAT_HELLO:
			if (d->beats.dead)
				result = EVPN_LEASE_BEAT_LOST;
			else if (!wire_put(&d->beats, (struct entry){ .kind = ENTRY_HELLO }))
				result = EVPN_LEASE_BEAT_LATER;
			break;
		case EVPN_LEASE_BEAT_REST:
			if (d->beats.dead)
				result = EVPN_LEASE_BEAT_LOST;
			else if (part || plant == PLANT_REST_FORGOTTEN)
				result = EVPN_LEASE_BEAT_LATER;
			else
				d->beats.entries[d->beats.count - 1].part = false;
			break;
		case EVPN_LEASE_BEAT_SAY:
			if (d->beats.dead)
				result = EVPN_LEASE_BEAT_LOST;
			else if (!wire_put(&d->beats, (struct entry){ .kind = ENTRY_SIGN,
								      .part = part,
								      .breaks = d->breaks,
								      .value = d->until }))
				result = EVPN_LEASE_BEAT_LATER;
			else if (part)
				result = EVPN_LEASE_BEAT_PART;
			break;
		case EVPN_LEASE_BEAT_NOTHING:
			break;
		}
		evpn_lease_beat_done(&d->beat, what, result);
	}
	d->owed = !d->beat.said && d->beat.connected && !d->beat.rest;
	/* it found room again, which is no later than half a second behind that */
	if (owed && !d->owed && d->beats.count)
		d->beats.entries[d->beats.count - 1].aged = true;
}

/* Twice in a second the sign is said, so one that found no room comes soon behind it. */
static bool bgpd_owes(const struct world *w, const struct daemon *d)
{
	return (d->runs == RUNS || d->runs == RUNS_HELD || d->runs == RUNS_ENDS) && d->owed &&
	       w->zebra.runs == RUNS && !w->zebra.stuck && d->beats.count < room &&
	       !(d->beats.count && d->beats.entries[d->beats.count - 1].part);
}

static void bgpd_change(struct world *w, struct daemon *d)
{
	bgpd_lease(d, false);
	if (plant != PLANT_CHANGE_NOT_SAID)
		bgpd_beat(w, d, false);
}

static void bgpd_connect_words(struct world *w, struct daemon *d)
{
	wire_drop(&d->words);
	d->words.session = ++w->zebra.sessions;
	wire_put(&d->words, (struct entry){ .kind = ENTRY_HELLO });
	d->add = 0;
	d->add_aged = false;
	d->number = 0;
	d->told = d->decided = false;
}

static void bgpd_wait_anew(struct daemon *d)
{
	d->told = d->decided = false;
	d->wait = WAIT;
}

/* The process is gone, and the kernel closes what it had. */
static void bgpd_gone(struct world *w, struct daemon *d)
{
	struct wire beats = d->beats, words = d->words;
	const bool owed = d->owed;

	if (w->holder && &w->bgpd[w->holder - 1] == d) {
		w->holder = 0;
		w->hold = 0;
		path_goes(w, 0);
	}
	memset(d, 0, sizeof(*d));
	if (beats.session && !beats.dead) {
		d->beats = beats;
		d->beats.over = true;
		/* the end says what the last sign would have, so it is as late at most */
		d->beats.over_aged = owed;
		/* a message in part is none */
		if (beats.count && beats.entries[beats.count - 1].part) {
			d->beats.count--;
			memset(&d->beats.entries[d->beats.count], 0, sizeof(struct entry));
		}
	}
	if (words.session && !words.dead) {
		d->words = words;
		d->words.over = true;
	}
}

static void bgpd_starts(struct world *w, struct daemon *d)
{
	memset(d, 0, sizeof(*d));
	d->runs = RUNS;
	d->life = ++w->lives;
	d->wait = WAIT;
	if (w->zebra.runs)
		bgpd_connect_words(w, d);
	bgpd_change(w, d);
}

/* ---- zebra ---- */

static bool session_is_open(const struct world *w, uint8_t session)
{
	for (unsigned int i = 0; i < 2; i++)
		if (session && w->bgpd[i].words.life && w->bgpd[i].words.session == session)
			return true;
	return false;
}

static void zebra_decide(struct world *w)
{
	const struct zevpn_lease lease = { .wanted = true, .answer = w->zebra.answer };

	w->zebra.open = w->zebra.word == EVPN_DF_WORD_OPEN &&
			w->zebra.word_number == w->zebra.number && zevpn_lease_holds(&lease) &&
			w->zebra.up && !w->zebra.yield.closes;
	if (w->zebra.open)
		w->zebra.yield.seen_shut = false;
}

static void zebra_forgets(struct world *w)
{
	w->zebra.word = EVPN_DF_WORD_NONE;
	w->zebra.word_number = w->zebra.word_session = 0;
	w->zebra.word_breaks = w->zebra.word_life = 0;
}

/* The port has another life, or none. */
static void zebra_tells(struct world *w)
{
	const unsigned int owner = zebra_owner(w);

	w->zebra.number++;
	if (owner < 2 && !w->bgpd[owner].words.over) {
		w->bgpd[owner].add = w->zebra.up ? w->zebra.number : PORT_GONE;
		w->bgpd[owner].add_aged = false;
	}
}

static void zebra_yields(struct world *w)
{
	struct zevpn_yield yield = {
		.heard_since = w->zebra.yield.hears ? (NOW - w->zebra.yield.since) * MS : 0,
		.heard = w->zebra.yield.heard,
		.closes = w->zebra.yield.closes,
		.gave = w->zebra.yield.gave,
	};
	const struct zevpn_yield_facts facts = {
		.whole = true,
		.link = true,
		.up = w->zebra.up,
		.elected = w->zebra.word == EVPN_DF_WORD_OPEN,
		/* without a bgpd nobody tells it */
		.other = zebra_owner(w) < 2,
		.lacp = true,
		.hear_each_other = w->zebra.yield.hears,
		.shut = w->zebra.yield.seen_shut && !w->zebra.open,
	};
	const bool closed = yield.closes;
	int64_t look_at;

	w->zebra.yield.bell = false;
	if (zevpn_yield_step(&yield, &facts, NOW * MS, &look_at) == ZEVPN_YIELD_GOES &&
	    plant != PLANT_GIVEN_KEEPS_WORD) {
		w->zebra.up = false;
		zebra_forgets(w);
		zebra_tells(w);
	} else if (!w->zebra.up && w->zebra.yield.hears && yield.heard && !yield.gave) {
		w->zebra.up = true;
		zebra_tells(w);
	}
	if (plant == PLANT_GIVEN_KEEPS_WORD && yield.gave && !w->zebra.yield.gave) {
		if (zebra_owner(w) < 2)
			w->bgpd[zebra_owner(w)].add = PORT_GONE;
	}
	w->zebra.yield.heard = yield.heard;
	w->zebra.yield.closes = yield.closes;
	w->zebra.yield.gave = yield.gave;
	if (closed != yield.closes)
		w->zebra.yield.seen_shut = false;
	zebra_decide(w);
}

static void zebra_hears(struct wire *wire, struct entry entry)
{
	wire->spoke = true;
	wire->breaks = entry.breaks;
	wire->until = entry.value;
}

/* hear: what waits in zebra's own queue is heard first */
static void zebra_look(struct world *w, bool hear)
{
	struct evpn_lease_heard *heard = &w->zebra.heard;
	struct zevpn_lease lease = { .wanted = true, .answer = w->zebra.answer };
	struct zevpn_lease_event event = { .kind = ZEVPN_LEASE_LOOKED, .now = NOW * MS };
	const unsigned int from = zebra_beat(w);
	struct wire *wire = from < 2 ? &w->bgpd[from].beats : NULL;
	struct evpn_lease_said said = {};
	struct zevpn_lease_todo todo;
	bool waits = false, ended;

	if (hear && wire && plant != PLANT_WAITING_NOT_HEARD && plant != PLANT_WAITING_IS_ALIVE)
		while (wire->count && wire->entries[0].in && wire->entries[0].kind == ENTRY_SIGN)
			zebra_hears(wire, wire_take(wire));
	if (wire && wire->spoke) {
		said.session = wire->session;
		said.life = wire->life;
		said.sign = evpn_lease_sign_of(wire->breaks, wire->until * MS);
	}
	if (plant == PLANT_BREAK_NOT_COUNTED && said.session && wire->breaks == heard->breaks)
		*heard = (struct evpn_lease_heard){ true, said.session, heard->breaks };

	event.answer = evpn_lease_heard_ask(heard, said.session ? &said : NULL, NOW * MS);
	event.until = evpn_lease_sign_until(said.sign);
	ended = event.answer == EVPN_LEASE_WAITS && event.until;
	for (unsigned int i = 0; wire && i < wire->count; i++)
		waits |= !wire->entries[i].part;
	if (ended &&
	    (plant == PLANT_DEADLINE_IGNORED || (plant == PLANT_WAITING_IS_ALIVE && waits)))
		event.answer = EVPN_LEASE_HOLDS;
	zevpn_lease_step(&lease, &event, &todo);
	w->zebra.answer = lease.answer;
	if (todo.forget && plant != PLANT_WORDS_STAY) {
		zebra_forgets(w);
		zebra_tells(w);
	}
	zebra_decide(w);
	if (plant == PLANT_LEASE_OPENS_GIVEN && todo.moved && zevpn_lease_holds(&lease))
		w->zebra.open = w->zebra.word == EVPN_DF_WORD_OPEN;
}

static bool zebra_takes(const struct world *w, uint8_t breaks)
{
	const unsigned int from = zebra_beat(w);
	struct evpn_lease_said said = {};

	if (from == 2 || !w->bgpd[from].beats.spoke)
		return false;
	said.session = w->bgpd[from].beats.session;
	return evpn_lease_takes(&w->zebra.heard, &said,
				plant == PLANT_WORD_WITHOUT_COUNT ? w->zebra.heard.breaks : breaks);
}

static void zebra_word(struct world *w, unsigned int of)
{
	struct daemon *d = &w->bgpd[of];
	const struct entry entry = wire_take(&d->words);

	if (entry.kind == ENTRY_HELLO) {
		wire_identified(w, of);
		/* zebra names what it has to each new connection */
		d->add = w->zebra.up ? w->zebra.number : PORT_GONE;
		d->add_aged = false;
		return;
	}
	if (of != zebra_owner(w))
		return;
	if (entry.kind == ENTRY_NOT) {
		if (entry.value == w->zebra.number) {
			w->zebra.word = EVPN_DF_WORD_NOT;
			w->zebra.word_number = entry.value;
			w->zebra.word_session = d->words.session;
			w->zebra.word_breaks = w->zebra.word_life = 0;
			zebra_decide(w);
		}
		return;
	}
	zebra_look(w, true);
	if (!zebra_takes(w, entry.breaks))
		return;
	w->zebra.queued = true;
	w->zebra.queued_number = entry.value;
	w->zebra.queued_session = d->words.session;
	w->zebra.queued_breaks = entry.breaks;
	w->zebra.queued_life = of + 1;
}

/* The bgpd whose sign zebra had at its last look. 2: it is gone, or none */
static unsigned int zebra_heard(const struct world *w)
{
	for (unsigned int i = 0; i < 2; i++)
		if (w->bgpd[i].beats.life && w->bgpd[i].beats.session == w->zebra.heard.session)
			return i;
	return 2;
}

/* A break of that bgpd is on its way to zebra. */
static bool break_on_its_way(const struct world *w)
{
	const unsigned int from = zebra_heard(w);
	const struct wire *wire = from < 2 ? &w->bgpd[from].beats : NULL;

	if (!wire || !wire->spoke)
		return false;
	for (unsigned int i = 0; i < wire->count; i++)
		if (wire->entries[i].breaks != wire->breaks)
			return true;
	return wire->over || (w->bgpd[from].owed && w->bgpd[from].breaks != wire->breaks);
}

/* How often a word opened the VLAN behind such a break */
static unsigned long opened_behind_break;

static void zebra_word_said(struct world *w)
{
	struct evpn_df_said said = {
		.word = w->zebra.word,
		.session = w->zebra.word_session,
	};
	const bool was_open = w->zebra.open;

	w->zebra.queued = false;
	zebra_look(w, true);
	said.word = w->zebra.word;
	said.session = w->zebra.word_session;
	if (evpn_df_hear(&said, w->zebra.number, w->zebra.queued_number, EVPN_DF_WORD_OPEN, 0,
			 w->zebra.queued_session, !session_is_open(w, w->zebra.queued_session)) &&
	    said.word == EVPN_DF_WORD_OPEN) {
		w->zebra.word = said.word;
		w->zebra.word_number = w->zebra.queued_number;
		w->zebra.word_session = said.session;
		w->zebra.word_breaks = w->zebra.queued_breaks;
		w->zebra.word_life = w->zebra.queued_life;
		w->zebra.yield.bell = true;
	}
	w->zebra.queued_number = w->zebra.queued_session = 0;
	w->zebra.queued_breaks = w->zebra.queued_life = 0;
	zebra_decide(w);
	opened_behind_break += !was_open && w->zebra.open && break_on_its_way(w);
}

/* One connection of a life ends, and zebra closes all of it. */
static void zebra_life_ends(struct world *w, struct wire *wire)
{
	const uint8_t life = wire->life;

	if (!life) {
		wire_dies(wire);
		return;
	}
	for (unsigned int i = 0; i < 4; i++) {
		struct wire *one = wire_at(w, i);
		struct evpn_df_said said = {
			.word = w->zebra.word,
			.session = w->zebra.word_session,
		};
		const struct evpn_df_end end = { .session = one->session, .other = true };

		if (one->life != life)
			continue;
		wire_dies(one);
		if (i >= 2 || plant == PLANT_END_IS_NOT_SEEN)
			continue;
		evpn_df_session_ends(&said, &end);
		if (said.word == EVPN_DF_WORD_NONE && w->zebra.word != EVPN_DF_WORD_NONE)
			zebra_forgets(w);
	}
	if (plant == PLANT_END_IS_NOT_SEEN)
		return;
	zebra_look(w, false);
}

static void zebra_starts(struct world *w)
{
	memset(&w->zebra, 0, sizeof(w->zebra));
	w->zebra.runs = RUNS;
	w->zebra.number = 1;
	w->zebra.answer = EVPN_LEASE_WAITS;
	w->zebra.look_due = true;
	w->zebra.yield.hears = w->zebra.yield.heard = w->zebra.up = true;
	w->zebra.yield.since = 1;
	for (unsigned int i = 0; i < 2; i++) {
		wire_dies(&w->bgpd[i].beats);
		wire_dies(&w->bgpd[i].words);
		w->bgpd[i].add = 0;
		w->bgpd[i].add_aged = false;
	}
}

/* ---- the time ---- */

static uint8_t older(uint8_t time, unsigned int by, uint8_t floor)
{
	if (!time)
		return 0;
	return time > floor + by ? time - by : floor;
}

static void time_passes(struct world *w, unsigned int by)
{
	for (unsigned int i = 0; i < 2; i++) {
		struct daemon *d = &w->bgpd[i];

		/* what is over is over, however long */
		d->has = older(d->has, by, NOW - HOLD);
		d->until = older(d->until, by, NOW - 1);
		d->beats.until = older(d->beats.until, by, NOW - 1);
		for (unsigned int k = 0; k < d->beats.count; k++)
			if (d->beats.entries[k].kind == ENTRY_SIGN)
				d->beats.entries[k].value = older(d->beats.entries[k].value, by,
								  NOW - 1);
	}
	if (w->lost != NO_PATH)
		w->lost = MIN(w->lost + by, WAIT);
	if (w->holder) {
		if (w->hold <= by) {
			/* the neighbor gives it up, and the other node counts from then on */
			path_goes(w, by - w->hold);
			w->holder = 0;
			w->hold = 0;
		} else {
			w->hold -= by;
		}
	}
}

/* Something has to happen in this second still. */
static bool urgent(const struct world *w)
{
	const bool main_runs = w->zebra.runs == RUNS;
	const bool reads = (main_runs || w->zebra.runs == RUNS_HELD) && !w->zebra.stuck;

	if (main_runs && (w->zebra.look_due || w->zebra.queued || w->zebra.yield.bell))
		return true;
	for (unsigned int i = 0; i < 2; i++) {
		const struct daemon *d = &w->bgpd[i];

		for (unsigned int k = 0; k < d->beats.count; k++) {
			const struct entry *e = &d->beats.entries[k];

			if (e->aged && ((reads && !e->in && !e->part) || (main_runs && e->in)))
				return true;
		}
		if (main_runs && !w->zebra.stuck &&
		    ((d->words.count && d->words.entries[0].aged) ||
		     (d->words.over && d->words.over_aged) ||
		     (d->beats.over && d->beats.over_aged)))
			return true;
		if (bgpd_owes(w, d) || (d->beats_now && bgpd_io(d)))
			return true;
		if (bgpd_io(d) && d->counts && !d->ended && w->holder != i + 1 && !w->cut)
			return true;
		if (d->runs != RUNS)
			continue;
		if (d->ended || d->decided || (d->add && d->add_aged) ||
		    (d->words.dead && w->zebra.runs) || (!d->counts && d->told) ||
		    (d->counts && d->number && !d->wait && !d->told && !d->words.dead))
			return true;
	}
	return false;
}

/* What is in the connections was there before this second. */
static void all_waited(struct daemon *d)
{
	for (unsigned int i = 0; i < d->beats.count; i++)
		d->beats.entries[i].aged = true;
	for (unsigned int i = 0; i < d->words.count; i++)
		d->words.entries[i].aged = true;
	d->beats.over_aged = d->beats.over;
	d->words.over_aged = d->words.over;
	d->add_aged = !!d->add;
}

/* part: the sign of this second goes in two pieces */
static void second_passes(struct world *w, bool part)
{
	w->late = break_on_its_way(w) ? MIN(w->late + 1, WAIT) : 0;
	time_passes(w, 1);
	if (w->zebra.runs == RUNS)
		w->zebra.look_due = true;
	w->zebra.yield.since = w->zebra.yield.hears;
	/* zebra looks at the links once in a second, where there is something to see */
	w->zebra.yield.bell |= w->zebra.yield.closes || !w->zebra.yield.hears ||
			       !w->zebra.yield.heard || w->zebra.yield.gave || !w->zebra.up;
	for (unsigned int i = 0; i < 2; i++) {
		struct daemon *d = &w->bgpd[i];

		all_waited(d);
		if (d->runs == RUNS_ENDS && plant != PLANT_LAST_WORD_MISSING)
			bgpd_beat(w, d, part);
		if (!bgpd_io(d))
			continue;
		if (d->counts && !d->ended && !w->cut && w->holder == i + 1) {
			w->hold = HOLD;
			d->has = NOW;
		}
		bgpd_lease(d, false);
		/* of two that live either one can be the first */
		if (bgpd_io(&w->bgpd[!i]))
			d->beats_now = true;
		else
			bgpd_beat(w, d, part);
		if (d->runs == RUNS) {
			if (!d->counts)
				d->wait = WAIT;
			else if (d->number && d->wait)
				d->wait--;
		}
	}
}

/* ---- what can happen ---- */

enum action_kind {
	/* faults first: each costs one of those that a run may have */
	A_STOP,
	A_HOLD,
	A_CORE,
	A_KILL,
	A_ORDERED,
	A_RESET,
	A_START,
	A_CUT,
	A_REFUSED,
	A_ZEBRA_STOP,
	A_ZEBRA_HOLD,
	A_ZEBRA_STUCK,
	A_ZEBRA_RESTART,
	A_SLEEP_SHORT,
	A_SLEEP_LONG,
	A_SECOND_PART,
	A_LACP_LOST,
	A_FAULTS,
	/* and they end */
	A_CONTINUE = A_FAULTS,
	A_EXIT,
	A_LINE_BACK,
	A_NOT_REFUSED,
	A_ZEBRA_CONTINUE,
	A_ZEBRA_UNSTUCK,
	A_LACP_BACK,
	/* and what goes on without them */
	A_SAY_AGAIN,
	A_BEAT,
	A_SEES_END,
	A_MAIN_SEES_END,
	A_CONNECT_WORDS,
	A_HEARS_ADD,
	A_UNSAY,
	A_DECIDE,
	A_SAY,
	A_ESTABLISH,
	A_READ,
	A_HEAR_BEAT,
	A_HEAR_WORD,
	A_WORD_SAID,
	A_HEAR_OVER,
	A_LOOK,
	A_YIELD,
	A_SEEN_SHUT,
	A_SECOND,
	A_KINDS,
};

/* who: which bgpd. Of A_HEAR_OVER 2 and 3 are their connections with the words. False: it cannot be */
static bool act(struct world *w, enum action_kind kind, unsigned int who)
{
	struct daemon *d = &w->bgpd[who % 2];
	const bool each = who < 2, once = !who;
	const bool zebra_reads = (w->zebra.runs == RUNS || w->zebra.runs == RUNS_HELD) &&
				 !w->zebra.stuck;
	const bool zebra_runs = w->zebra.runs == RUNS;
	unsigned int i;

	switch (kind) {
	case A_STOP:
	case A_HOLD:
		if (!each || d->runs != RUNS)
			return false;
		d->runs = kind == A_STOP ? RUNS_STOPPED : RUNS_HELD;
		return true;
	case A_CORE:
		if (!each || !bgpd_lives(d))
			return false;
		d->runs = RUNS_CORE;
		return true;
	case A_KILL:
		if (!each || !bgpd_lives(d))
			return false;
		bgpd_gone(w, d);
		return true;
	case A_ORDERED:
		if (!each || d->runs != RUNS)
			return false;
		bgpd_lease(d, true);
		if (plant != PLANT_LAST_WORD_MISSING)
			bgpd_beat(w, d, false);
		d->runs = RUNS_ENDS;
		if (w->holder == who + 1) {
			w->holder = 0;
			w->hold = 0;
			path_goes(w, 0);
		}
		return true;
	case A_RESET:
		/* one that stands, or is cut off, cannot tell. That is not in the promise */
		if (!each || w->holder != who + 1 || !bgpd_io(d) || d->ended || w->cut)
			return false;
		w->holder = 0;
		w->hold = 0;
		path_goes(w, 0);
		d->ended = true;
		bgpd_change(w, d);
		return true;
	case A_START:
		if (!each || d->runs != RUNS_NOT || d->beats.session || d->words.session ||
		    w->bgpd[!who].runs == RUNS || w->bgpd[!who].runs == RUNS_HELD ||
		    (w->bgpd[!who].runs != RUNS_NOT && !two_may_live))
			return false;
		bgpd_starts(w, d);
		return true;
	case A_CUT:
		if (!once || w->cut)
			return false;
		w->cut = true;
		return true;
	case A_REFUSED:
	case A_NOT_REFUSED:
		if (!once || w->refused == (kind == A_REFUSED))
			return false;
		w->refused = kind == A_REFUSED;
		return true;
	case A_ZEBRA_STOP:
	case A_ZEBRA_HOLD:
		if (!once || !zebra_runs)
			return false;
		w->zebra.runs = kind == A_ZEBRA_STOP ? RUNS_STOPPED : RUNS_HELD;
		return true;
	case A_ZEBRA_STUCK:
		if (!once || !zebra_runs || w->zebra.stuck)
			return false;
		w->zebra.stuck = true;
		return true;
	case A_ZEBRA_RESTART:
		if (!once)
			return false;
		zebra_starts(w);
		return true;
	case A_SLEEP_SHORT:
	case A_SLEEP_LONG:
		if (!once || !zebra_runs)
			return false;
		if (plant == PLANT_SLEEP_NOT_COUNTED) {
			/* the neighbor's clock goes on all the same */
			struct daemon before[2];

			memcpy(before, w->bgpd, sizeof(before));
			time_passes(w, HOLD + WAIT);
			memcpy(w->bgpd, before, sizeof(before));
		} else {
			const unsigned int by = kind == A_SLEEP_SHORT ? WAIT - 1 : HOLD + WAIT;

			w->late = break_on_its_way(w) ? MIN(w->late + by, WAIT) : 0;
			time_passes(w, by);
		}
		all_waited(&w->bgpd[0]);
		all_waited(&w->bgpd[1]);
		w->zebra.look_due = true;
		return true;
	case A_SECOND_PART:
	case A_SECOND:
		if (!once || urgent(w) ||
		    (room_is_enough && MAX(w->bgpd[0].beats.count, w->bgpd[1].beats.count) >= room))
			return false;
		second_passes(w, kind == A_SECOND_PART);
		return true;
	case A_FAULTS:
		if (!each || (d->runs != RUNS_HELD && d->runs != RUNS_STOPPED))
			return false;
		d->runs = RUNS;
		return true;
	case A_EXIT:
		if (!each || (d->runs != RUNS_CORE && d->runs != RUNS_ENDS))
			return false;
		bgpd_gone(w, d);
		return true;
	case A_LINE_BACK:
		if (!once || !w->cut)
			return false;
		w->cut = false;
		return true;
	case A_ZEBRA_CONTINUE:
		if (!once || (w->zebra.runs != RUNS_STOPPED && w->zebra.runs != RUNS_HELD))
			return false;
		w->zebra.runs = RUNS;
		w->zebra.look_due = true;
		all_waited(&w->bgpd[0]);
		all_waited(&w->bgpd[1]);
		return true;
	case A_ZEBRA_UNSTUCK:
		if (!once || !w->zebra.stuck)
			return false;
		w->zebra.stuck = false;
		return true;
	case A_BEAT:
		if (!each || !d->beats_now || !bgpd_io(d))
			return false;
		d->beats_now = false;
		bgpd_beat(w, d, false);
		return true;
	case A_SAY_AGAIN:
		if (!each || !bgpd_owes(w, d))
			return false;
		bgpd_beat(w, d, false);
		return true;
	case A_SEES_END:
		if (!each || !bgpd_io(d) || !d->counts || d->ended || w->holder == who + 1 ||
		    w->cut)
			return false;
		d->ended = true;
		bgpd_change(w, d);
		return true;
	case A_MAIN_SEES_END:
		if (!each || d->runs != RUNS || !d->ended)
			return false;
		d->ended = d->counts = d->decided = false;
		d->has = 0;
		bgpd_change(w, d);
		return true;
	case A_CONNECT_WORDS:
		if (!each || d->runs != RUNS || !d->words.dead || !w->zebra.runs)
			return false;
		bgpd_connect_words(w, d);
		return true;
	case A_HEARS_ADD:
		if (!each || d->runs != RUNS || !d->add || d->words.dead)
			return false;
		d->withdrawn = d->add == PORT_GONE;
		d->number = d->withdrawn ? 0 : d->add;
		d->add = 0;
		d->add_aged = false;
		bgpd_wait_anew(d);
		if (w->holder == who + 1 && d->withdrawn)
			path_goes(w, 0);
		else if (w->holder == who + 1)
			path_comes(w);
		return true;
	case A_UNSAY:
		if (!each || d->runs != RUNS || d->counts || !d->told || d->words.dead ||
		    !wire_put(&d->words, (struct entry){ .kind = ENTRY_NOT, .value = d->number }))
			return false;
		bgpd_wait_anew(d);
		return true;
	case A_DECIDE:
		if (!each || d->runs != RUNS || !d->counts || !d->number || d->wait || d->told ||
		    d->decided || d->words.dead)
			return false;
		d->decided = true;
		d->decided_breaks = d->breaks;
		return true;
	case A_SAY:
		if (!each || d->runs != RUNS || !d->decided || d->words.dead ||
		    !wire_put(&d->words, (struct entry){ .kind = ENTRY_OPEN,
							 .breaks = d->decided_breaks,
							 .value = d->number }))
			return false;
		d->decided = false;
		d->decided_breaks = 0;
		d->told = true;
		return true;
	case A_ESTABLISH:
		/* a new session takes the place of the one before */
		if (!each || d->runs != RUNS || d->counts || w->cut || w->holder == who + 1 ||
		    (w->holder && bgpd_io(&w->bgpd[!who])))
			return false;
		w->holder = who + 1;
		w->hold = HOLD;
		path_comes(w);
		d->counts = true;
		d->has = NOW;
		d->wait = WAIT;
		bgpd_change(w, d);
		return true;
	case A_READ:
		if (!each || !zebra_reads)
			return false;
		for (i = 0; i < d->beats.count && d->beats.entries[i].in; i++)
			;
		if (i == d->beats.count || d->beats.entries[i].part)
			return false;
		d->beats.entries[i].in = true;
		return true;
	case A_HEAR_BEAT:
		if (!each || !zebra_runs || !d->beats.count || !d->beats.entries[0].in ||
		    d->beats.dead)
			return false;
		{
			const struct entry entry = wire_take(&d->beats);

			if (entry.kind == ENTRY_HELLO) {
				wire_identified(w, who + 2);
				return true;
			}
			/* others can wait behind it: the look comes behind all of them */
			zebra_hears(&d->beats, entry);
			w->zebra.look_due = true;
		}
		return true;
	case A_HEAR_WORD:
		if (!each || !zebra_runs || w->zebra.stuck || !d->words.count || d->words.dead ||
		    w->zebra.queued)
			return false;
		zebra_word(w, who);
		return true;
	case A_WORD_SAID:
		if (!once || !zebra_runs || !w->zebra.queued)
			return false;
		zebra_word_said(w);
		return true;
	case A_HEAR_OVER:
		/* also in front of what came on it before: nobody reads that any more */
		if (who > 3 || !zebra_runs || w->zebra.stuck ||
		    !(who < 2 ? d->beats.over : d->words.over))
			return false;
		zebra_life_ends(w, who < 2 ? &d->beats : &d->words);
		return true;
	case A_LACP_LOST:
	case A_LACP_BACK:
		if (!once || w->zebra.yield.hears == (kind == A_LACP_BACK))
			return false;
		w->zebra.yield.hears = kind == A_LACP_BACK;
		w->zebra.yield.since = 0;
		w->zebra.yield.bell = true;
		return true;
	case A_YIELD:
		if (!once || !zebra_runs || !w->zebra.yield.bell)
			return false;
		zebra_yields(w);
		return true;
	case A_SEEN_SHUT:
		if (!once || !zebra_runs || w->zebra.open || !w->zebra.yield.closes ||
		    w->zebra.yield.seen_shut)
			return false;
		w->zebra.yield.seen_shut = w->zebra.yield.bell = true;
		return true;
	case A_LOOK:
		if (!once || !zebra_runs || !w->zebra.look_due)
			return false;
		w->zebra.look_due = false;
		zebra_look(w, true);
		return true;
	case A_KINDS:
		break;
	}
	return false;
}

/* ---- what has to hold ---- */

/*
 * A break that cannot come to zebra: its reading threads stand, or it stood until the socket
 * was full, and then bgpd stands too.
 */
static bool break_unread(const struct world *w)
{
	const unsigned int from = zebra_heard(w);

	return from < 2 &&
	       (w->zebra.stuck || (w->bgpd[from].owed && (w->bgpd[from].runs == RUNS_STOPPED ||
							  w->bgpd[from].runs == RUNS_CORE)));
}

static void look_at(const struct world *w)
{
	const unsigned int from = zebra_heard(w);
	const struct wire *wire = from < 2 ? &w->bgpd[from].beats : NULL;

	/* a port that was open before is so only while zebra has this answer too */
	if (w->zebra.open && w->zebra.answer != EVPN_LEASE_HOLDS)
		found("a VLAN is open for longer than one that was open before");
	/* a look that is due is the next thing that zebra does */
	if (!w->zebra.open || w->zebra.look_due)
		return;
	if (!wire || !wire->spoke || !w->zebra.heard.told ||
	    w->zebra.heard.session != wire->session || wire->breaks != w->zebra.word_breaks) {
		found("a VLAN is open under another count than that of its word");
		return;
	}
	if (from + 1 != w->zebra.word_life)
		found("a VLAN is open by the heartbeat of another bgpd");
	if (w->zebra.yield.closes)
		found("a VLAN is open and the role is on its way to the other node");
	if (!w->zebra.up)
		found("a VLAN is open at a port that was given away");
	if (w->zebra.runs != RUNS || urgent(w))
		return;

	/* the second is at its end, and zebra had its turn */
	if (wire->until <= NOW)
		found("a VLAN is open behind the end time");
	for (unsigned int i = 0; i < wire->count; i++) {
		const struct entry *e = &wire->entries[i];

		if (e->in && e->kind == ENTRY_SIGN && e->value <= NOW && e->aged)
			found("a VLAN is open beside a heartbeat in zebra's queue that ends it");
	}
	if (!w->zebra.yield.hears && w->zebra.yield.heard && !w->zebra.yield.gave)
		found("a VLAN is open without LACP, and the other node is there");
	/*
	 * Such a port closes at the end time. Both are open if the break is late by as much as
	 * the other node waits, and not before.
	 */
	if (w->lost == WAIT && !(break_unread(w) && break_on_its_way(w) && w->late == WAIT))
		found("two nodes are open");
}

/* ---- all states ---- */

struct node {
	struct world world;
	uint32_t from;
	uint8_t kind, who;
};

static struct node *nodes;
static uint32_t *slots;
static uint32_t n_nodes, n_slots;

static uint32_t hash_of(const struct world *w)
{
	const uint8_t *at = (const uint8_t *)w;
	uint64_t h = UINT64_C(14695981039346656037);

	for (size_t i = 0; i < sizeof(*w); i++)
		h = (h ^ at[i]) * UINT64_C(1099511628211);
	return h ^ (h >> 32);
}

static void nodes_double(void)
{
	n_slots *= 2;
	slots = realloc(slots, n_slots * sizeof(*slots));
	nodes = realloc(nodes, n_slots / 2 * sizeof(*nodes));
	assert(slots && nodes);
	memset(slots, 0, n_slots * sizeof(*slots));
	for (uint32_t i = 0; i < n_nodes; i++) {
		uint32_t at = hash_of(&nodes[i].world) & (n_slots - 1);

		while (slots[at])
			at = (at + 1) & (n_slots - 1);
		slots[at] = i + 1;
	}
}

static void node_add(const struct world *w, uint32_t from, uint8_t kind, uint8_t who)
{
	uint32_t at;

	if (n_nodes >= n_slots / 2)
		nodes_double();
	at = hash_of(w) & (n_slots - 1);
	while (slots[at]) {
		if (!memcmp(&nodes[slots[at] - 1].world, w, sizeof(*w)))
			return;
		at = (at + 1) & (n_slots - 1);
	}
	memcpy(&nodes[n_nodes].world, w, sizeof(*w));
	nodes[n_nodes].from = from;
	nodes[n_nodes].kind = kind;
	nodes[n_nodes].who = who;
	slots[at] = ++n_nodes;
}

static const char *const action_names[A_KINDS] = {
	[A_STOP] = "bgpd stands",
	[A_HOLD] = "bgpd's main thread stands",
	[A_CORE] = "bgpd writes a core",
	[A_KILL] = "bgpd is killed",
	[A_ORDERED] = "bgpd is told to end",
	[A_RESET] = "the neighbor ends the session",
	[A_START] = "bgpd starts",
	[A_CUT] = "the line is cut",
	[A_REFUSED] = "no connection for a heartbeat is taken",
	[A_ZEBRA_STOP] = "zebra stands",
	[A_ZEBRA_HOLD] = "zebra's main thread stands",
	[A_ZEBRA_STUCK] = "zebra's reading threads stand",
	[A_ZEBRA_RESTART] = "zebra starts anew",
	[A_SLEEP_SHORT] = "a short sleep",
	[A_SLEEP_LONG] = "a long sleep",
	[A_SECOND_PART] = "a second, a heartbeat in part",
	[A_CONTINUE] = "bgpd goes on",
	[A_EXIT] = "bgpd is gone",
	[A_LINE_BACK] = "the line is back",
	[A_NOT_REFUSED] = "one is taken again",
	[A_ZEBRA_CONTINUE] = "zebra goes on",
	[A_ZEBRA_UNSTUCK] = "zebra's reading threads go on",
	[A_SAY_AGAIN] = "bgpd says the sign again",
	[A_BEAT] = "bgpd says its sign",
	[A_SEES_END] = "bgpd sees the end of the session",
	[A_MAIN_SEES_END] = "and its main thread",
	[A_CONNECT_WORDS] = "bgpd connects again",
	[A_HEARS_ADD] = "bgpd hears the number",
	[A_UNSAY] = "bgpd says not",
	[A_DECIDE] = "bgpd decides to open",
	[A_SAY] = "and says it",
	[A_ESTABLISH] = "the session is there",
	[A_READ] = "a heartbeat is read",
	[A_HEAR_BEAT] = "and heard",
	[A_HEAR_WORD] = "the word is read",
	[A_WORD_SAID] = "and heard",
	[A_HEAR_OVER] = "zebra sees the end of a connection",
	[A_LOOK] = "zebra looks",
	[A_LACP_LOST] = "LACP is lost",
	[A_LACP_BACK] = "LACP is back",
	[A_YIELD] = "zebra asks whether the role goes",
	[A_SEEN_SHUT] = "the port is seen closed",
	[A_SECOND] = "a second",
};

static void tell_way(uint32_t at)
{
	uint32_t way[256];
	unsigned int n = 0;

	while (at && n < array_size(way)) {
		way[n++] = at;
		at = nodes[at].from;
	}
	while (n--)
		printf("    %s %c\n", action_names[nodes[way[n]].kind], 'A' + nodes[way[n]].who);
}

/* ---- from each state a port opens again ---- */

static void settle(struct world *w)
{
	static const enum action_kind order[] = {
		A_HEAR_OVER,	 A_BEAT,      A_SAY_AGAIN, A_SEES_END,	A_MAIN_SEES_END,
		A_CONNECT_WORDS, A_UNSAY,     A_READ,	   A_HEAR_BEAT, A_HEAR_WORD,
		A_WORD_SAID,	 A_HEARS_ADD, A_YIELD,	   A_SEEN_SHUT, A_DECIDE,
		A_SAY,		 A_LOOK,
	};
	bool any = true;

	for (unsigned int guard = 0; any && guard < 500; guard++) {
		any = false;
		for (unsigned int i = 0; i < array_size(order) && !any; i++)
			for (unsigned int who = 0; who < 4 && !any; who++)
				any = act(w, order[i], who);
	}
	if (any)
		found("it comes to no rest");
}

static bool comes_back(const struct world *from)
{
	struct world w;

	memcpy(&w, from, sizeof(w));
	act(&w, A_LACP_BACK, 0);
	w.cut = w.refused = false;
	w.zebra.stuck = false;
	act(&w, A_ZEBRA_CONTINUE, 0);
	for (unsigned int i = 0; i < 2; i++) {
		act(&w, A_CONTINUE, i);
		act(&w, A_EXIT, i);
	}
	/* somebody stops the older one of two */
	if (w.bgpd[0].runs && w.bgpd[1].runs)
		bgpd_gone(&w, &w.bgpd[w.bgpd[0].life > w.bgpd[1].life]);
	settle(&w);
	if (!w.bgpd[0].runs && !w.bgpd[1].runs)
		act(&w, A_START, 0);
	for (unsigned int i = 0; i < 3 * (HOLD + WAIT); i++) {
		settle(&w);
		for (unsigned int k = 0; k < 2; k++)
			act(&w, A_ESTABLISH, k);
		settle(&w);
		look_at(&w);
		act(&w, A_SECOND, 0);
	}
	settle(&w);
	return w.zebra.open;
}

/* ---- the runs ---- */

static void healthy_world(struct world *w)
{
	memset(w, 0, sizeof(*w));
	w->lost = WAIT;
	zebra_starts(w);
	bgpd_starts(w, &w->bgpd[0]);
	act(w, A_ESTABLISH, 0);
	for (unsigned int i = 0; i < 2 * WAIT; i++) {
		settle(w);
		act(w, A_SECOND, 0);
	}
	settle(w);
}

/* An older bgpd stands, a newer one has taken its place, and its port is open. */
static void two_lives(struct world *w)
{
	healthy_world(w);
	act(w, A_STOP, 0);
	act(w, A_START, 1);
	settle(w);
	act(w, A_ESTABLISH, 1);
	for (unsigned int i = 0; i < 2 * WAIT; i++) {
		settle(w);
		act(w, A_SECOND, 0);
	}
	settle(w);
}

/*
 * Zebra has read nothing yet: of a bgpd that was killed the messages and the ends wait, and
 * the next one connects.
 */
static void next_begins(struct world *w)
{
	memset(w, 0, sizeof(*w));
	w->lost = WAIT;
	zebra_starts(w);
	bgpd_starts(w, &w->bgpd[0]);
	act(w, A_ESTABLISH, 0);
	bgpd_gone(w, &w->bgpd[0]);
	w->refused = true;
	w->zebra.runs = RUNS_NOT;
	bgpd_starts(w, &w->bgpd[1]);
	w->zebra.runs = RUNS;
	w->refused = false;
	w->bgpd[1].words.dead = w->bgpd[1].beats.dead = true;
	w->bgpd[1].beats_now = true;
}

/* Two bgpd live, and zebra has taken the heartbeats of each for those of the other one. */
static void two_begin(struct world *w)
{
	memset(w, 0, sizeof(*w));
	w->lost = WAIT;
	bgpd_starts(w, &w->bgpd[0]);
	bgpd_starts(w, &w->bgpd[1]);
	zebra_starts(w);
	for (unsigned int i = 0; i < 2; i++) {
		w->bgpd[i].words.dead = w->bgpd[i].beats.dead = true;
		w->bgpd[i].beats_now = true;
	}
	settle(w);
}

struct run {
	enum mode mode;
	/* a bit for each kind of fault */
	uint32_t kinds;
	unsigned int faults;
	bool from_nothing;
	/* a bgpd is dead, zebra has read nothing of it yet, and the next one is there */
	bool next;
	/* two bgpd live, and zebra has the heartbeats of each for those of the other one */
	bool crossed;
	/* a second bgpd starts beside one that stands */
	bool two;
	/* no time passes, but in the way back */
	bool still;
	/* no fault ends */
	bool lasting;
};

/* What was found, NULL: nothing. Ends at the first one. */
static const char *go_through(const struct run *run, bool tell)
{
	struct world w;
	uint32_t at;

	/* zebra's queue has room for all that comes while its main thread is busy */
	two_may_live = run->two || run->crossed || run->mode == MODE_BESIDE;
	room_is_enough = run->mode == MODE_BUSY;
	room = room_is_enough ? QUEUE : 3;
	wrong = NULL;
	n_nodes = 0;
	memset(slots, 0, n_slots * sizeof(*slots));
	if (run->from_nothing) {
		memset(&w, 0, sizeof(w));
		w.lost = WAIT;
		zebra_starts(&w);
		bgpd_starts(&w, &w.bgpd[0]);
	} else if (run->next) {
		next_begins(&w);
	} else if (run->crossed) {
		two_begin(&w);
	} else {
		if (run->mode == MODE_BESIDE)
			two_lives(&w);
		else
			healthy_world(&w);
		if (!w.zebra.open)
			return "a healthy port is not open";
	}
	node_add(&w, 0, A_SECOND, 0);
	for (at = 0; at < n_nodes && !wrong; at++) {
		if (run->mode == MODE_BACK && !comes_back(&nodes[at].world))
			found("a port never opens again");
		for (unsigned int kind = 0; kind < A_KINDS && !wrong; kind++) {
			if (kind < A_FAULTS && (!CHECK_FLAG(run->kinds, 1U << kind) ||
						nodes[at].world.faults >= run->faults))
				continue;
			if (run->still && kind >= A_SECOND)
				continue;
			if (run->lasting && kind >= A_CONTINUE && kind <= A_ZEBRA_UNSTUCK)
				continue;
			for (unsigned int who = 0; who < 4 && !wrong; who++) {
				memcpy(&w, &nodes[at].world, sizeof(w));
				if (!act(&w, kind, who))
					continue;
				w.faults += kind < A_FAULTS;
				look_at(&w);
				if ((run->mode == MODE_BUSY || run->mode == MODE_BESIDE) &&
				    !w.zebra.open)
					found("a healthy port closes");
				if (wrong && tell)
					printf("  the last step: %s %c\n", action_names[kind],
					       'A' + who);
				node_add(&w, at, kind, who);
			}
		}
	}
	if (wrong && tell) {
		printf("  %s, behind\n", wrong);
		tell_way(at - 1);
	}
	return wrong;
}

#define ALL_FAULTS ((1U << A_LACP_LOST) - 1)
#define BUSY	   (1U << A_HOLD | 1U << A_ZEBRA_HOLD | 1U << A_SECOND_PART)
#define BIT(kind)  (1U << A_##kind)

static const struct {
	const char *text;
	/* the faults that show it */
	struct run run;
} plants[PLANTS] = {
	[PLANT_WORD_WITHOUT_COUNT] = { "a word is taken under another count",
				       { MODE_SAFE, BIT(RESET) | BIT(ZEBRA_STOP), 2 } },
	[PLANT_WORD_OF_ANOTHER_LIFE] = { "the newest connection decides, whichever bgpd has it",
					 { MODE_SAFE, BIT(STOP) | BIT(START) | BIT(REFUSED), 3,
					   .lasting = true, .two = true } },
	[PLANT_OLDER_CONNECTION_COUNTS] = { "the older one of two bgpd decides", { MODE_BESIDE } },
	[PLANT_END_IS_NOT_SEEN] = { "the end of bgpd's connections says nothing",
				    { MODE_SAFE, BIT(KILL), 1 } },
	[PLANT_DEADLINE_IGNORED] = { "the end time is not looked at", { MODE_SAFE, BIT(STOP), 1 } },
	[PLANT_WAITING_IS_ALIVE] = { "a heartbeat that waits unread counts as one that holds",
				     { MODE_SAFE, BIT(ZEBRA_STUCK), 1 } },
	[PLANT_WAITING_NOT_HEARD] = { "an old heartbeat decides beside one that waits",
				      { MODE_BUSY, BUSY, 1 } },
	[PLANT_WORDS_STAY] = { "a break leaves the words", { MODE_SAFE, BIT(RESET), 1 } },
	[PLANT_CHANGE_NOT_SAID] = { "a change is said by the next heartbeat alone",
				    { MODE_SAFE, BIT(RESET) | BIT(STOP), 2 } },
	[PLANT_BREAK_NOT_COUNTED] = { "a new connection is no break",
				      { MODE_BACK, BIT(KILL) | BIT(START) | BIT(ZEBRA_STOP), 3 } },
	[PLANT_NO_NEW_CONNECTION] = { "a lost connection is not made again",
				      { MODE_BACK, BIT(ZEBRA_RESTART), 1 } },
	[PLANT_SLEEP_NOT_COUNTED] = { "the clock stands while the machine sleeps",
				      { MODE_SAFE, BIT(STOP) | BIT(SLEEP_LONG), 2 } },
	[PLANT_LAST_WORD_MISSING] = { "bgpd takes leave without a last heartbeat",
				      { MODE_SAFE, BIT(ORDERED), 1 } },
	[PLANT_LEASE_OPENS_GIVEN] = { "the lease comes back and opens a port that is given away",
				      { MODE_SAFE, BIT(LACP_LOST) | BIT(STOP), 2 } },
	[PLANT_GIVEN_KEEPS_WORD] = { "a port that was given away keeps its word",
				     { MODE_SAFE, BIT(LACP_LOST), 1 } },
	[PLANT_REST_FORGOTTEN] = { "the rest of a message is never written",
				   { MODE_BACK, BIT(SECOND_PART), 1 } },
};

int main(int argc, char **argv)
{
	/* more faults: by hand, it takes minutes and gigabytes */
	const unsigned int faults = argc > 1 ? atoi(argv[1]) : 2;
	const struct {
		const char *text;
		struct run run;
	} runs[] = {
		{ "a VLAN is open only beside a heartbeat that holds, and never with the other node",
		  { MODE_SAFE, ALL_FAULTS, faults } },
		{ "nor while bgpd and zebra begin", { MODE_SAFE, ALL_FAULTS, faults - 1, true } },
		{ "no port closes while a main thread is busy", { MODE_BUSY, BUSY, 2 } },
		{ "nor while an older bgpd goes on beside a newer one, and ends", { MODE_BESIDE } },
		{ "nor one that the lease or the loss of LACP holds closed when the other one ends",
		  { MODE_SAFE, ALL_FAULTS | BIT(LACP_LOST), faults } },
		{ "nor while what a dead bgpd said waits beside the next one, and that one opens",
		  { MODE_BACK, 0, 0, .next = true, .still = faults < 3 } },
		{ "and two that live at once never open the port beside the other node",
		  { MODE_SAFE, BIT(RESET), faults - 1, .crossed = true } },
		{ "from each state the port opens again",
		  { MODE_BACK, ALL_FAULTS | BIT(LACP_LOST), faults - 1 } },
	};
	bool behind = false;
	char text[128];

	n_slots = 1 << 20;
	slots = calloc(n_slots, sizeof(*slots));
	nodes = calloc(n_slots / 2, sizeof(*nodes));
	assert(slots && nodes);

	for (unsigned int i = 0; i < array_size(runs); i++) {
		check(runs[i].text, !go_through(&runs[i].run, true));
		if (argc > 1)
			printf("  %u states, a word opened %lu times behind a break on its way\n",
			       n_nodes, opened_behind_break);
		behind |= !!opened_behind_break;
		opened_behind_break = 0;
	}
	check("a word that opens behind a break on its way is in them", behind);
	for (plant = PLANT_NONE + 1; plant < PLANTS; plant++) {
		const char *what = go_through(&plants[plant].run, argc > 2);

		snprintfrr(text, sizeof(text), "it is seen when %s", plants[plant].text);
		check(text, what);
		if (argc > 1)
			printf("  %u states\n", n_nodes);
	}

	free(slots);
	free(nodes);
	return failed;
}
