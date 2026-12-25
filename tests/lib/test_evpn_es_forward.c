// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * How a remote node reaches the hosts of an Ethernet segment
 * (lib/evpn_es_forward.h).
 *
 * The answer is compared with a table written down here. Then a model of the
 * two daemons around the functions: bgpd with the routes of up to four members,
 * the segment's own group, a forwarder with its group for each reporter and
 * hosts, and zebra with what bgpd tells it of the members. From every state
 * every event, and with three members every sequence of two: a member comes,
 * goes, becomes active or not, says another mode, a host comes, moves to
 * another reporter, goes, and a group message that is refused. After each the
 * rules of rule_names[] hold. What the state has to be is worked out from the
 * members and hosts alone by the same table, and compared with a model that
 * starts in the end state.
 *
 * Last each fault that the callers could make is planted once: the rule that
 * is there for it has to break.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/evpn_es_forward.h"
#include "lib/printfrr.h"

#define MEMBERS 4
/* the last reporter is none of the members */
#define REPORTERS (MEMBERS + 1)
#define HOSTS	  2

static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* What bgpd has of a member: the A-D per ES route with its flag, and whether it is active. */
enum member_state {
	ABSENT,
	IDLE,
	IDLE_SINGLE,
	ACTIVE,
	ACTIVE_SINGLE,
	MEMBER_STATES,
};

static bool is_active(enum member_state state)
{
	return state == ACTIVE || state == ACTIVE_SINGLE;
}

static bool is_single(enum member_state state)
{
	return state == IDLE_SINGLE || state == ACTIVE_SINGLE;
}

/* Their order is not that of their numbers. */
static struct ipaddr addresses[REPORTERS];
/* No node says anything about an EVI: the way of a host is its reporter alone. */
static struct evpn_es_way ways[REPORTERS];

static void addresses_make(void)
{
	static const char *const texts[REPORTERS] = { "192.0.2.9", "2001:db8::2", "192.0.2.3",
						      "2001:db8::1", "::ffff:192.0.2.9" };

	for (size_t i = 0; i < REPORTERS; i++) {
		assert(!str2ipaddr(texts[i], &addresses[i]));
		ways[i] = evpn_es_way(&addresses[i], NULL);
	}
}

/* The table. */

/* by the mode, whether the reporter is active, and 0, 1 or more others that are */
static const enum evpn_es_answer answers[2][2][3] = {
	[EVPN_ES_ALL_ACTIVE] = {
		{ EVPN_ES_TO_NONE, EVPN_ES_TO_ALL, EVPN_ES_TO_ALL },
		{ EVPN_ES_TO_ALL, EVPN_ES_TO_ALL, EVPN_ES_TO_ALL },
	},
	[EVPN_ES_SINGLE_ACTIVE] = {
		{ EVPN_ES_TO_NONE, EVPN_ES_TO_ONLY_OTHER, EVPN_ES_TO_NONE },
		{ EVPN_ES_TO_FIRST, EVPN_ES_TO_FIRST, EVPN_ES_TO_FIRST },
	},
};

/* The answer for a host of reporter, and the member it goes to, -1: none or not one. */
static enum evpn_es_answer due(const enum member_state *members, int reporter, int *to)
{
	unsigned int others = 0;
	bool single = false, active = reporter < MEMBERS && is_active(members[reporter]);
	enum evpn_es_answer answer;
	int other = -1;

	for (int i = 0; i < MEMBERS; i++) {
		single |= is_single(members[i]);
		if (i != reporter && is_active(members[i])) {
			others++;
			other = i;
		}
	}
	answer = answers[single][active][MIN(others, 2U)];
	*to = answer == EVPN_ES_TO_FIRST ? reporter : answer == EVPN_ES_TO_ONLY_OTHER ? other : -1;
	return answer;
}

/* The faults of a caller. */
enum fault {
	NO_FAULT,
	/* the mode is what the first member says */
	FIRST_MEMBER_ONLY,
	/* only an active member's flag counts */
	ACTIVE_MEMBERS_ONLY,
	/* the hosts keep what they use when the mode changes */
	MODE_LEAVES_HOSTS,
	/* a flag alone is no reason to look */
	FLAG_MISSED,
	/* the forwarders are gone through before the new member's flag is written */
	FLAG_WRITTEN_LATE,
	/* the reporter returns and its hosts stay with the backup */
	BACKUP_KEPT,
	/* a forwarder ends with its reporter, not with its last host */
	ENDS_WITH_REPORTER,
	/* the group is deleted while its hosts name it */
	DELETED_FIRST,
	/* a host names the group before it is sent */
	SENT_LATE,
	/* a forwarder in an all-active segment too */
	ALWAYS_FORWARDER,
	/* a host moves and the forwarder it was with is not told */
	MOVE_UNTOLD,
	/* a message for each host of a group */
	SENT_PER_HOST,
	/* zebra keeps the flag it was told first */
	ZEBRA_FLAG_KEPT,
	/* bgpd tells the new mode with the member that changed only */
	TOLD_ONCE,
	FAULTS,
};

static enum fault fault;

/* The model. */

enum named { NOTHING, SEGMENT, FORWARDER };

struct model {
	/* bgpd */
	enum member_state members[MEMBERS];
	bool says[MEMBERS];
	unsigned int said;
	/* the segment's own group, the same in both modes */
	unsigned int active;
	struct forwarder {
		unsigned int hosts;
		/* the member its group has, NULL: none */
		const struct ipaddr *has;
		/* the group as its receiver has it, and whether it refused the last message */
		const struct ipaddr *received;
		bool refused;
	} forwarders[REPORTERS];
	struct host {
		/* -1: no such host */
		int reporter;
		/* the forwarder it is counted with, -1: none */
		int with;
		enum named names;
	} hosts[HOSTS];

	/* zebra, by the messages of bgpd */
	struct {
		bool here;
		bool says;
	} told[MEMBERS];
	unsigned int told_said;

	/* the event in hand */
	bool refuse;
	unsigned int group_messages[REPORTERS];
	unsigned int member_messages[MEMBERS];
	/* a host named a group its receiver did not have */
	bool named_absent;
};

/* The group's new member, NULL: the group is deleted, which nobody refuses. */
static void group_sent(struct model *m, int r, const struct ipaddr *to)
{
	struct forwarder *f = &m->forwarders[r];

	m->group_messages[r]++;
	f->has = to;
	f->refused = to && m->refuse;
	if (f->refused)
		m->refuse = false;
	else
		f->received = to;
}

/* A host names a group that is not there, and not because its receiver refused it. */
static void group_named(struct model *m)
{
	for (size_t h = 0; h < HOSTS; h++) {
		const struct host *host = &m->hosts[h];

		if (host->names == FORWARDER && !m->forwarders[host->with].received &&
		    !m->forwarders[host->with].refused)
			m->named_absent = true;
	}
}

static enum evpn_es_answer answer_of(const struct model *m, int r, const struct ipaddr **to)
{
	struct evpn_es_seen seen = {};
	enum evpn_es_answer answer;

	for (size_t i = 0; i < MEMBERS; i++)
		if (is_active(m->members[i]))
			evpn_es_see(&seen, &ways[r], &addresses[i]);
	answer = evpn_es_forward(evpn_es_mode(m->said), &seen);
	*to = evpn_es_forward_to(answer, &ways[r], &seen);
	return answer;
}

/* The host leaves its forwarder, which ends with the last one. */
static void host_leaves(struct model *m, struct host *host)
{
	int r = host->with;

	host->with = -1;
	if (r < 0 || --m->forwarders[r].hosts)
		return;
	if (m->forwarders[r].has)
		group_sent(m, r, NULL);
	group_named(m);
}

/* The host asks for its answer: with its forwarder first, then off the one before. */
static void host_asks(struct model *m, struct host *host)
{
	const struct ipaddr *to;
	enum evpn_es_answer answer;
	struct host before = *host;
	int r = host->reporter;

	if (r < 0) {
		host->names = NOTHING;
		host_leaves(m, host);
		return;
	}

	answer = answer_of(m, r, &to);
	if (evpn_es_mode(m->said) == EVPN_ES_ALL_ACTIVE && fault != ALWAYS_FORWARDER) {
		host->names = answer == EVPN_ES_TO_ALL ? SEGMENT : NOTHING;
		host_leaves(m, host);
		return;
	}
	if (fault == ALWAYS_FORWARDER && answer == EVPN_ES_TO_ALL)
		to = &ways[r].to;

	if (before.with != r) {
		host->with = r;
		if (!m->forwarders[r].hosts++ && to) {
			if (fault == SENT_LATE) {
				host->names = FORWARDER;
				group_named(m);
			}
			group_sent(m, r, to);
		}
	}
	host->names = to ? FORWARDER : NOTHING;
	if (before.with != r) {
		if (fault != MOVE_UNTOLD)
			host_leaves(m, &before);
	}
	group_named(m);
}

static void hosts_ask(struct model *m, int r)
{
	for (size_t h = 0; h < HOSTS; h++)
		if (m->hosts[h].reporter >= 0 && (r < 0 || m->hosts[h].reporter == r))
			host_asks(m, &m->hosts[h]);
}

/* The one pass over the forwarders of the segment behind a change of its members. */
static void pass(struct model *m, bool mode_changed, bool active_changed)
{
	enum evpn_es_mode mode = evpn_es_mode(m->said);

	for (int r = 0; r < REPORTERS; r++) {
		struct forwarder *f = &m->forwarders[r];
		const struct ipaddr *to;
		uint8_t steps;

		if (!f->hosts)
			continue;
		answer_of(m, r, &to);
		steps = evpn_es_forward_step(mode, f->has, to);
		if (fault == BACKUP_KEPT && f->has && to == &ways[r].to)
			steps = 0;
		if (fault == ENDS_WITH_REPORTER && f->has && r < MEMBERS &&
		    !is_active(m->members[r])) {
			group_sent(m, r, NULL);
			group_named(m);
			continue;
		}
		if (fault == DELETED_FIRST && CHECK_FLAG(steps, EVPN_ES_STEP_DELETE)) {
			group_sent(m, r, NULL);
			group_named(m);
			UNSET_FLAG(steps, EVPN_ES_STEP_DELETE);
		}
		if (CHECK_FLAG(steps, EVPN_ES_STEP_SEND))
			for (unsigned int n = fault == SENT_PER_HOST ? f->hosts : 1; n; n--)
				group_sent(m, r, to);
		if (CHECK_FLAG(steps, EVPN_ES_STEP_HOSTS) && !mode_changed)
			hosts_ask(m, r);
		if (CHECK_FLAG(steps, EVPN_ES_STEP_DELETE)) {
			group_sent(m, r, NULL);
			group_named(m);
		}
	}
	/* those of the segment's own group are asked when it gets or loses its last member too */
	if ((mode_changed && fault != MODE_LEAVES_HOSTS) ||
	    (active_changed && mode == EVPN_ES_ALL_ACTIVE))
		hosts_ask(m, -1);
}

/* bgpd's message of a member, taken in by zebra */
static void member_told(struct model *m, size_t i)
{
	bool here = is_active(m->members[i]);
	bool single = here && evpn_es_mode(m->said) == EVPN_ES_SINGLE_ACTIVE;

	m->member_messages[i]++;
	if (fault == ZEBRA_FLAG_KEPT && here && m->told[i].here)
		return;
	m->told[i].here = here;
	evpn_es_say(&m->told_said, &m->told[i].says, single);
}

static void member_becomes(struct model *m, size_t i, enum member_state state)
{
	enum member_state before = m->members[i];
	bool single = is_single(state), was_active = m->active, mode_changed;

	if (fault == FIRST_MEMBER_ONLY && i)
		single = false;
	if (fault == ACTIVE_MEMBERS_ONLY && !is_active(state))
		single = false;

	m->members[i] = state;
	m->active += is_active(state) - is_active(before);
	if (fault == FLAG_WRITTEN_LATE) {
		pass(m, false, !was_active != !m->active);
		evpn_es_say(&m->said, &m->says[i], single);
		mode_changed = false;
	} else
		mode_changed = evpn_es_say(&m->said, &m->says[i], single);

	for (size_t j = 0; j < MEMBERS; j++)
		if ((j == i && is_active(state) != is_active(before)) ||
		    (mode_changed && is_active(m->members[j]) && (j == i || fault != TOLD_ONCE)))
			member_told(m, j);

	if (fault == FLAG_MISSED && is_active(state) == is_active(before))
		return;
	if (is_active(state) != is_active(before) || mode_changed)
		pass(m, mode_changed, !was_active != !m->active);
}

static void host_becomes(struct model *m, size_t h, int reporter)
{
	m->hosts[h].reporter = reporter;
	host_asks(m, &m->hosts[h]);
}

/* The events: a member or a host gets another state, with the first group message refused or not. */
#define EVENTS ((MEMBERS * MEMBER_STATES + HOSTS * (REPORTERS + 1)) * 2)

static void event_text(unsigned int event, char *buf, size_t size)
{
	static const char *const states[] = { "absent", "idle", "idle, single-active", "active",
					      "active, single-active" };
	const char *refused = event % 2 ? ", refused" : "";
	unsigned int n = event / 2;

	if (n < MEMBERS * MEMBER_STATES)
		snprintfrr(buf, size, "member %u %s%s", n / MEMBER_STATES,
			   states[n % MEMBER_STATES], refused);
	else
		snprintfrr(buf, size, "host %u by %d%s",
			   (n - MEMBERS * MEMBER_STATES) / (REPORTERS + 1),
			   (int)((n - MEMBERS * MEMBER_STATES) % (REPORTERS + 1)) - 1, refused);
}

/* false: the event is none in this state or not for this many members */
static bool event_run(struct model *m, unsigned int event, unsigned int members)
{
	unsigned int n = event / 2;

	m->refuse = event % 2;
	memset(m->group_messages, 0, sizeof(m->group_messages));
	memset(m->member_messages, 0, sizeof(m->member_messages));
	if (n < MEMBERS * MEMBER_STATES) {
		size_t i = n / MEMBER_STATES;
		enum member_state state = n % MEMBER_STATES;

		if (i >= members || m->members[i] == state)
			return false;
		member_becomes(m, i, state);
	} else {
		size_t h = (n - MEMBERS * MEMBER_STATES) / (REPORTERS + 1);
		int reporter = (int)((n - MEMBERS * MEMBER_STATES) % (REPORTERS + 1)) - 1;

		if (m->hosts[h].reporter == reporter ||
		    (reporter >= (int)members && reporter != MEMBERS))
			return false;
		host_becomes(m, h, reporter);
	}
	/* nothing was sent that could be refused: the same as the event without it */
	if (event % 2 && m->refuse)
		return false;
	m->refuse = false;
	return true;
}

/* The rules. */

enum rule {
	ONE_MEMBER,
	END_STATE,
	SENT_FIRST,
	ALL_ACTIVE_AS_EVER,
	SAME_ANSWER,
	HOSTS_COUNTED,
	ONE_MESSAGE,
	RULES,
};

static const char *const rule_names[] = {
	[ONE_MEMBER] = "single-active: no host names a group with two members",
	[END_STATE] = "hosts and groups are those of a start in the end state",
	[SENT_FIRST] = "no host names a group that was not sent or is deleted",
	[ALL_ACTIVE_AS_EVER] = "no member says single-active: no forwarder, no flag",
	[SAME_ANSWER] = "bgpd and zebra give the same answer",
	[HOSTS_COUNTED] = "a forwarder counts its hosts and is there while it has one",
	[ONE_MESSAGE] = "one message for a group and for a member at most, none if nothing changed",
};

static bool broken[RULES];

static void rule(enum rule which, bool holds, const char *trace)
{
	if (holds)
		return;
	if (!broken[which] && trace && fault == NO_FAULT)
		printf("  %s: %s\n", rule_names[which], trace);
	broken[which] = true;
}

static bool same_group(const struct forwarder *a, const struct forwarder *b)
{
	return a->hosts == b->hosts && a->has == b->has &&
	       (a->refused || b->refused || a->received == b->received);
}

/* What m has to be, by its members and hosts alone. */
static void rules_check(const struct model *before, const struct model *m,
			const struct model *fresh, const char *trace)
{
	unsigned int counted[REPORTERS] = {};
	struct evpn_es_seen seen;
	bool single = false;

	for (size_t i = 0; i < MEMBERS; i++)
		single |= is_single(m->members[i]);

	for (size_t h = 0; h < HOSTS; h++) {
		const struct host *host = &m->hosts[h];
		const struct forwarder *f;
		enum evpn_es_answer answer;
		int to;

		rule(ONE_MEMBER, !single || host->names != SEGMENT, trace);
		if (host->reporter < 0) {
			rule(END_STATE, host->names == NOTHING && host->with < 0, trace);
			continue;
		}
		answer = due(m->members, host->reporter, &to);
		if (host->with >= 0)
			counted[host->with]++;
		rule(END_STATE,
		     host->names == (answer == EVPN_ES_TO_NONE	? NOTHING
				     : answer == EVPN_ES_TO_ALL ? SEGMENT
								: FORWARDER),
		     trace);
		if (host->names != FORWARDER)
			continue;
		f = &m->forwarders[host->with];
		rule(END_STATE,
		     f->has == (to < 0		   ? NULL
				: to == host->with ? &ways[to].to
						   : &addresses[to]),
		     trace);
		rule(END_STATE, f->refused || f->received == f->has, trace);
	}
	rule(SENT_FIRST, !m->named_absent, trace);
	rule(SAME_ANSWER, !m->active || single == !!m->told_said, trace);

	for (int r = 0; r < REPORTERS; r++) {
		const struct forwarder *f = &m->forwarders[r];
		const struct forwarder *was = &before->forwarders[r];
		const struct ipaddr *to;
		enum evpn_es_answer bgpd, zebra;

		memset(&seen, 0, sizeof(seen));
		for (size_t i = 0; i < MEMBERS; i++) {
			rule(SAME_ANSWER, m->told[i].here == is_active(m->members[i]), trace);
			if (m->told[i].here)
				evpn_es_see(&seen, &ways[r], &addresses[i]);
		}
		zebra = evpn_es_forward(evpn_es_mode(m->told_said), &seen);
		bgpd = answer_of(m, r, &to);
		rule(SAME_ANSWER,
		     zebra == bgpd && to == evpn_es_forward_to(zebra, &ways[r], &seen), trace);

		rule(HOSTS_COUNTED, f->hosts == counted[r], trace);
		rule(HOSTS_COUNTED, f->hosts || (!f->has && !f->received), trace);
		rule(ALL_ACTIVE_AS_EVER, single || (!f->hosts && !f->has), trace);
		rule(ONE_MESSAGE, m->group_messages[r] <= (f->has != was->has), trace);
		if (fresh)
			rule(END_STATE, same_group(f, &fresh->forwarders[r]), trace);
	}
	for (size_t i = 0; i < MEMBERS; i++) {
		rule(ALL_ACTIVE_AS_EVER, single || !m->told[i].says, trace);
		rule(ONE_MESSAGE,
		     m->member_messages[i] <=
			     (m->told[i].here != before->told[i].here ||
			      (m->told[i].here && m->told[i].says != before->told[i].says)),
		     trace);
	}
}

/* The states: each member and each host on its own. */

static unsigned int states_of(unsigned int members)
{
	unsigned int n = 1;

	for (unsigned int i = 0; i < members; i++)
		n *= MEMBER_STATES;
	for (unsigned int h = 0; h < HOSTS; h++)
		n *= members + 2;
	return n;
}

static void state_make(struct model *m, const enum member_state *members, const int *reporters)
{
	memset(m, 0, sizeof(*m));
	for (size_t h = 0; h < HOSTS; h++)
		m->hosts[h] = (struct host){ .reporter = -1, .with = -1 };
	for (size_t i = 0; i < MEMBERS; i++)
		if (members[i] != ABSENT)
			member_becomes(m, i, members[i]);
	for (size_t h = 0; h < HOSTS; h++)
		if (reporters[h] >= 0)
			host_becomes(m, h, reporters[h]);
	memset(m->group_messages, 0, sizeof(m->group_messages));
	memset(m->member_messages, 0, sizeof(m->member_messages));
}

static void state_nth(struct model *m, unsigned int n, unsigned int members)
{
	enum member_state states[MEMBERS] = {};
	int reporters[HOSTS];

	for (unsigned int i = 0; i < members; i++) {
		states[i] = n % MEMBER_STATES;
		n /= MEMBER_STATES;
	}
	for (unsigned int h = 0; h < HOSTS; h++) {
		int reporter = (int)(n % (members + 2)) - 1;

		reporters[h] = reporter == (int)members ? MEMBERS : reporter;
		n /= members + 2;
	}
	state_make(m, states, reporters);
}

static void event_check(const struct model *before, const struct model *m, const char *trace)
{
	int reporters[HOSTS];
	struct model fresh;

	for (size_t h = 0; h < HOSTS; h++)
		reporters[h] = m->hosts[h].reporter;
	state_make(&fresh, m->members, reporters);
	rules_check(before, m, &fresh, trace);
}

static unsigned long every_state(unsigned int members, bool pairs)
{
	unsigned long run = 0;
	char trace[160] = "", first_text[64], second_text[64];

	for (unsigned int n = 0; n < states_of(members); n++) {
		struct model start;

		state_nth(&start, n, members);
		rules_check(&start, &start, NULL, "a start");
		for (unsigned int first = 0; first < EVENTS; first++) {
			struct model one = start;

			if (!event_run(&one, first, members))
				continue;
			run++;
			event_text(first, first_text, sizeof(first_text));
			snprintfrr(trace, sizeof(trace), "state %u, %s", n, first_text);
			event_check(&start, &one, trace);
			for (unsigned int second = 0; pairs && second < EVENTS; second++) {
				struct model two = one;

				if (!event_run(&two, second, members))
					continue;
				run++;
				event_text(second, second_text, sizeof(second_text));
				snprintfrr(trace, sizeof(trace), "state %u, %s, %s", n, first_text,
					   second_text);
				event_check(&one, &two, trace);
			}
		}
	}
	return run;
}

/* The functions alone. */

static void table_check(void)
{
	bool answer_ok = true, to_ok = true;

	for (unsigned int n = 0; n < 1U << MEMBERS; n++) {
		for (int r = 0; r < REPORTERS; r++) {
			for (int mode = EVPN_ES_ALL_ACTIVE; mode <= EVPN_ES_SINGLE_ACTIVE; mode++) {
				struct evpn_es_seen seen = {};
				unsigned int others = 0;
				bool active = false;
				int other = -1;
				enum evpn_es_answer answer, want;
				const struct ipaddr *to;

				for (int i = MEMBERS - 1; i >= 0; i--) {
					if (!CHECK_FLAG(n, 1U << i))
						continue;
					evpn_es_see(&seen, &ways[r], &addresses[i]);
					if (i == r)
						active = true;
					else {
						others++;
						other = i;
					}
				}
				want = answers[mode][active][MIN(others, 2U)];
				answer = evpn_es_forward(mode, &seen);
				answer_ok &= answer == want;
				to = evpn_es_forward_to(answer, &ways[r], &seen);
				if (want == EVPN_ES_TO_FIRST)
					to_ok &= to == &ways[r].to;
				else if (want == EVPN_ES_TO_ONLY_OTHER)
					to_ok &= to == &addresses[other];
				else
					to_ok &= !to;
			}
		}
	}
	check("the answer for every set of active members", answer_ok);
	check("the member of the group for every set of active members", to_ok);
}

/* The backup of a primary is the second name of a way, a third node an other member. */
static void second_check(void)
{
	const struct evpn_es_way way = { .to = addresses[0], .then = addresses[1] };
	struct evpn_es_seen seen = {};
	bool ok = true;

	evpn_es_see(&seen, &way, &addresses[1]);
	ok &= !seen.to && seen.then && !seen.others && !seen.other;
	check("the second name alone is no other member", ok);
	ok = evpn_es_forward(EVPN_ES_ALL_ACTIVE, &seen) == EVPN_ES_TO_ALL;
	ok &= evpn_es_forward(EVPN_ES_SINGLE_ACTIVE, &seen) == EVPN_ES_TO_SECOND;
	check("the second name alone: all of an all-active segment, else that one", ok);

	evpn_es_see(&seen, &way, &addresses[2]);
	ok = !seen.to && seen.then && seen.others == 1 && seen.other == &addresses[2];
	check("a third node beside the second name is the one other member", ok);

	/* this node is a member itself: who is left may be as closed as it is */
	seen = (struct evpn_es_seen){ .member = true };
	ok = evpn_es_forward(EVPN_ES_SINGLE_ACTIVE, &seen) == EVPN_ES_TO_NONE;
	evpn_es_see(&seen, &way, &addresses[2]);
	ok &= evpn_es_forward(EVPN_ES_SINGLE_ACTIVE, &seen) == EVPN_ES_TO_NONE;
	ok &= evpn_es_forward(EVPN_ES_ALL_ACTIVE, &seen) == EVPN_ES_TO_ALL;
	/* one that names itself is another matter */
	evpn_es_see(&seen, &way, &addresses[1]);
	ok &= evpn_es_forward(EVPN_ES_SINGLE_ACTIVE, &seen) == EVPN_ES_TO_SECOND;
	evpn_es_see(&seen, &way, &addresses[0]);
	ok &= evpn_es_forward(EVPN_ES_SINGLE_ACTIVE, &seen) == EVPN_ES_TO_FIRST;
	check("a member sends to no only other node that says nothing", ok);
}

static void say_check(void)
{
	unsigned int said = 0;
	bool says[2] = {};
	bool ok = true;

	ok &= !evpn_es_say(&said, &says[0], false) && evpn_es_mode(said) == EVPN_ES_ALL_ACTIVE;
	ok &= evpn_es_say(&said, &says[0], true) && evpn_es_mode(said) == EVPN_ES_SINGLE_ACTIVE;
	ok &= !evpn_es_say(&said, &says[0], true) && said == 1;
	ok &= !evpn_es_say(&said, &says[1], true) && said == 2;
	ok &= !evpn_es_say(&said, &says[0], false) && evpn_es_mode(said) == EVPN_ES_SINGLE_ACTIVE;
	ok &= evpn_es_say(&said, &says[1], false) && evpn_es_mode(said) == EVPN_ES_ALL_ACTIVE;
	check("one that says single-active is enough, and the last one ends it", ok && !said);
}

static void step_check(void)
{
	const struct ipaddr *a = &addresses[0], *b = &addresses[1];
	struct ipaddr copy = *a;
	const enum evpn_es_mode single = EVPN_ES_SINGLE_ACTIVE, all = EVPN_ES_ALL_ACTIVE;
	bool ok = true;

	ok &= evpn_es_forward_step(single, NULL, NULL) == 0;
	ok &= evpn_es_forward_step(single, a, &copy) == 0;
	ok &= evpn_es_forward_step(single, a, b) == EVPN_ES_STEP_SEND;
	ok &= evpn_es_forward_step(single, NULL, a) == (EVPN_ES_STEP_SEND | EVPN_ES_STEP_HOSTS);
	ok &= evpn_es_forward_step(single, a, NULL) == (EVPN_ES_STEP_HOSTS | EVPN_ES_STEP_DELETE);
	ok &= evpn_es_forward_step(all, NULL, NULL) == EVPN_ES_STEP_HOSTS;
	ok &= evpn_es_forward_step(all, a, NULL) == EVPN_ES_STEP_HOSTS;
	check("the steps from one member to another", ok);
}

/* The faults and the rule that is there for each. */
static const struct {
	enum fault fault;
	enum rule rule;
	const char *name;
} planted[] = {
	{ FIRST_MEMBER_ONLY, ONE_MEMBER, "the mode is what the first member says" },
	{ ACTIVE_MEMBERS_ONLY, ONE_MEMBER, "only an active member's flag counts" },
	{ MODE_LEAVES_HOSTS, ONE_MEMBER, "the hosts are not asked when the mode changes" },
	{ FLAG_MISSED, END_STATE, "a changed flag alone is missed" },
	{ FLAG_WRITTEN_LATE, END_STATE, "a new member's flag is written behind the pass" },
	{ BACKUP_KEPT, END_STATE, "the backup is not taken back when the reporter returns" },
	{ ENDS_WITH_REPORTER, SENT_FIRST, "a group is deleted at its reporter's end" },
	{ DELETED_FIRST, SENT_FIRST, "a group is deleted before its hosts leave it" },
	{ SENT_LATE, SENT_FIRST, "a group is sent behind its first host" },
	{ ALWAYS_FORWARDER, ALL_ACTIVE_AS_EVER, "a forwarder in an all-active segment" },
	{ ZEBRA_FLAG_KEPT, SAME_ANSWER, "zebra keeps the flag it was told first" },
	{ TOLD_ONCE, SAME_ANSWER, "the new mode is told with the changed member only" },
	{ MOVE_UNTOLD, HOSTS_COUNTED, "a host moves and its forwarder is not told" },
	{ SENT_PER_HOST, ONE_MESSAGE, "a group is sent for each of its hosts" },
};

static void faults_check(void)
{
	char name[128];

	for (size_t i = 0; i < array_size(planted); i++) {
		memset(broken, 0, sizeof(broken));
		fault = planted[i].fault;
		every_state(3, false);
		snprintfrr(name, sizeof(name), "planted: %s", planted[i].name);
		check(name, broken[planted[i].rule]);
	}
	fault = NO_FAULT;
}

int main(int argc, char **argv)
{
	unsigned long run;

	addresses_make();
	table_check();
	second_check();
	say_check();
	step_check();

	run = every_state(4, false);
	run += every_state(3, true);
	for (size_t i = 0; i < RULES; i++)
		check(rule_names[i], !broken[i]);
	printf("%lu events\n", run);

	faults_check();
	return failed;
}
