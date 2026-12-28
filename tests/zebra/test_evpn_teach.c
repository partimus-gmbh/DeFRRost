// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * zebra_evpn_teach.c with a switch below: two VLANs that open and close, and one whose
 * hosts and whose bridge domain change as well, every state that the events below can
 * lead to, and every event in each of them. And the single questions, with each set of
 * what they are asked with.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#define ZEVPN_TEACH_BURST 2
#define ZEVPN_TEACH_LOOKS 1
#define ZEVPN_TEACH_SHARE share

#include <zebra.h>

static unsigned int share = 1;

#include "zebra/zebra_evpn_teach.c"

enum { VLANS = 2, MACS = 3, LEAD = MACS };

/* where a MAC is: nobody knows it, behind the network (or at this node), behind the switch */
enum place { NOWHERE, AWAY, BEHIND };
/* where the switch sends what is for it */
enum port { FLOODS, OLD, HERE, OWN };

enum fault {
	NONE,
	NO_SECOND_ROUND,
	NOT_ASKED_AGAIN,
	SENT_THOUGH_FULL,
	PORT_NOT_ASKED,
	DOMAIN_NOT_COMPARED,
	LOOK_BEGINS_ANEW,
	NO_PACE,
	HOSTS_FIRST,
	NO_SHARE,
	FAULTS,
};
static const char *const fault_names[FAULTS] = {
	"none",
	"no second round",
	"a MAC of the list is not asked for again",
	"a frame that did not go out counts",
	"nobody asks whether the port still serves the VLAN",
	"another bridge domain is taken for the one before",
	"a look begins anew",
	"no pace",
	"a host before a gateway",
	"nothing is left for the hosts",
};
static enum fault fault;

struct vlan {
	struct zevpn_teach teach;
	/* the hosts of the list, and how far it is */
	uint8_t list[MACS - 1], len, cursor;
	uint8_t place[MACS], at[MACS + 1];
	/* away without a break since the VLAN opened, or since its domain is this one */
	bool since[MACS];
	/* to be open, open in the kernel, and which domain has the VLAN */
	bool wish, open;
	uint8_t domain;
};

struct world {
	struct vlan v[VLANS];
	struct zevpn_teach_pace pace;
	uint8_t losses; /* frames that the wire may still lose */
	uint8_t full;	/* times that the socket may still be full */
	bool lose, is_full;
	/* of the slot: frames, those of hosts, lists of gateways, entries */
	uint32_t in_slot, hosts, asks, looks;
};

enum {
	OPENS,
	CLOSES,
	LOOK,
	REPLACED,
	H1_AWAY,
	H1_BEHIND,
	H1_GOES,
	ACTS_VLAN,
	LOSES = ACTS_VLAN * VLANS,
	FULL,
	WORK,
	TIME,
	ACTS
};

/* the scene: one VLAN with changes of who is where, else two without */
static bool changes;
static int64_t now;
static unsigned long failures;
static uint32_t steps_from[1 << 24];
static uint8_t steps_act[1 << 24];
static uint32_t at_from;
static int at_act;

static const char *act_name(int a)
{
	static const char *const names[] = { "is to open",     "is to close",
					     "is looked at",   "has another domain",
					     "host is away",   "host is behind the switch",
					     "host is unknown" };
	static char buf[64];

	if (a >= LOSES)
		return a == LOSES  ? "a frame is lost"
		       : a == FULL ? "socket full"
		       : a == WORK ? "work"
				   : "time";
	snprintfrr(buf, sizeof(buf), "VLAN %d %s", a / ACTS_VLAN, names[a % ACTS_VLAN]);
	return buf;
}

static void path(uint32_t from, int act)
{
	if (!from)
		return;
	if (from > 1)
		path(steps_from[from - 1], steps_act[from - 1]);
	printf("  %s\n", act_name(act));
}

static void say(const char *what)
{
	if (failures++ || fault != NONE)
		return;
	printf("FAIL %s\n", what);
	path(at_from, at_act);
}

static struct zevpn_teach_evi evi_of(const struct vlan *v, int i)
{
	return (struct zevpn_teach_evi){
		.vid = 1 + i,
		.forwards = v->wish,
		.domain = { .port = 1, .bridge = 1, .vni = 10 + i, .instance = 1 + v->domain }
	};
}

static int number_of(const struct world *w, const struct zevpn_teach *t)
{
	return t == &w->v[0].teach ? 0 : 1;
}

static bool serves(const struct zevpn_teach *teach, void *arg)
{
	const struct world *w = arg;
	const int i = number_of(w, teach);
	const struct zevpn_teach_evi evi = evi_of(&w->v[i], i);

	return fault == PORT_NOT_ASKED || zevpn_teach_serves(teach, &evi);
}

/* A frame leaves with this MAC as its source. false: the socket is full */
static bool frame(struct world *w, struct vlan *v, int mac)
{
	if (w->is_full) {
		w->is_full = false;
		return false;
	}
	if (++w->in_slot > ZEVPN_TEACH_BURST)
		say("more frames than the pace");
	if (mac < MACS && v->place[mac] != AWAY)
		say("a MAC is taught that is not away");
	if (!v->wish)
		say("a frame though the VLAN is to be closed");
	if (v->teach.domain.instance != 1u + v->domain)
		say("a frame of the domain that had the VLAN before");
	/* a filter of the port holds what leaves in a VLAN that is closed */
	if (!v->open)
		return true;
	if (w->lose) {
		w->lose = false;
		return true;
	}
	v->at[mac] = HERE;
	return true;
}

static void list(struct world *w, struct vlan *v, const struct zevpn_teach_job *job)
{
	uint32_t looked = 0;

	if (!v->cursor)
		v->len = 0;
	for (; looked < job->count && v->cursor < MACS - 1; looked++, v->cursor++)
		if (v->place[1 + v->cursor] == AWAY)
			v->list[v->len++] = 1 + v->cursor;
	w->looks += looked;
	if (w->looks > ZEVPN_TEACH_LOOKS)
		say("more entries are looked at than the pace allows");
	zevpn_teach_listed(job, &w->pace, looked, v->cursor == MACS - 1, v->len, now);
	if (v->cursor == MACS - 1)
		v->cursor = 0;
}

static bool urgent(const struct zevpn_teach *teach)
{
	return teach->round && teach->due <= now && teach_urgent(teach);
}

/* One job. false: there is none now */
static bool work(struct world *w, int64_t *look_at)
{
	struct zevpn_teach *const all[] = { &w->v[0].teach, &w->v[1].teach };
	const int64_t slot = w->pace.slot;
	struct zevpn_teach_job job;
	struct vlan *v;
	uint32_t done = 0, sent = 0;

	if (fault == NO_PACE)
		w->pace.sent = w->pace.hosts = w->pace.looked = 0;
	if (fault == HOSTS_FIRST && w->v[1].teach.round && !teach_urgent(&w->v[1].teach) &&
	    w->v[1].teach.due <= now)
		job = zevpn_teach_next(all + 1, 1, &w->pace, now, serves, w);
	else
		job = zevpn_teach_next(all, VLANS, &w->pace, now, serves, w);
	for (int i = 0; i < VLANS; i++)
		if (!w->v[i].teach.open)
			w->v[i].cursor = 0;
	if (w->pace.slot != slot)
		w->in_slot = w->hosts = w->asks = w->looks = 0;
	*look_at = job.look_at;
	if (job.what == ZEVPN_TEACH_NOTHING)
		return false;
	v = &w->v[number_of(w, job.teach)];
	/* a gateway waits only behind what its kind had of the slot, the share of the hosts is theirs */
	for (int i = 0; i < VLANS; i++)
		if ((job.what == ZEVPN_TEACH_LIST || job.hosts) && urgent(&w->v[i].teach) &&
		    w->v[i].wish && w->in_slot - w->hosts < ZEVPN_TEACH_BURST - share &&
		    /* or the socket is full, which ends the slot for each frame */
		    w->pace.sent < ZEVPN_TEACH_BURST && w->asks < ZEVPN_TEACH_BURST)
			say("a host before a gateway");
	if (job.hosts)
		w->hosts += job.count;
	w->asks += job.what == ZEVPN_TEACH_GATEWAYS;
	if (job.what != ZEVPN_TEACH_NOTHING && w->asks > ZEVPN_TEACH_BURST)
		say("more lists of gateways than the pace");
	if (job.what == ZEVPN_TEACH_GATEWAYS) {
		zevpn_teach_gateways(&job, v->place[0] == AWAY);
		return true;
	}
	if (job.what == ZEVPN_TEACH_LIST) {
		list(w, v, &job);
		return true;
	}
	if (job.what == ZEVPN_TEACH_LEAD) {
		done = sent = frame(w, v, LEAD);
		if (fault == SENT_THOUGH_FULL)
			done = 1;
	}
	for (; job.what == ZEVPN_TEACH_SEND && done < job.count; done++) {
		int mac = job.hosts ? v->list[job.from + done] : 0;

		if (fault != NOT_ASKED_AGAIN && v->place[mac] != AWAY)
			continue;
		if (!frame(w, v, mac)) {
			if (fault == SENT_THOUGH_FULL)
				continue;
			break;
		}
		sent++;
	}
	zevpn_teach_sent(&job, &w->pace, done, sent, now);
	if (fault == NO_SECOND_ROUND && v->teach.round == 2)
		v->teach.round = 0;
	return true;
}

/* The switch has all at the old port, and a host behind it at that host's own */
static void unlearned(struct vlan *v)
{
	for (int m = 0; m <= MACS; m++) {
		v->at[m] = m == MACS || v->place[m] == NOWHERE ? FLOODS
			   : v->place[m] == AWAY	       ? OLD
							       : OWN;
		if (m < MACS)
			v->since[m] = v->place[m] == AWAY;
	}
}

/* A pass: what it shows is decided upon, and then the filters are written */
static void look(struct vlan *v, int i)
{
	struct zevpn_teach_evi evi = evi_of(v, i);
	const struct zevpn_teach before = v->teach;

	if (fault == LOOK_BEGINS_ANEW)
		zevpn_teach_closed(&v->teach);
	if (fault == DOMAIN_NOT_COMPARED && v->teach.open)
		evi.domain = v->teach.domain;
	zevpn_teach_look(&v->teach, &evi, v->open);
	if (before.open && v->wish && before.domain.instance == 1u + v->domain &&
	    (v->teach.round != before.round || v->teach.next != before.next ||
	     v->teach.at != before.at))
		say("a look changes what runs");
	if (!v->teach.open || v->teach.next == ZEVPN_TEACH_GATEWAYS)
		v->cursor = 0;
	if (v->wish && !v->open)
		unlearned(v);
	v->open = v->wish;
}

static bool act(struct world *w, int a)
{
	struct vlan *v = &w->v[a / ACTS_VLAN % VLANS];
	int64_t look_at;

	if (a == LOSES || a == FULL) {
		bool *flag = a == LOSES ? &w->lose : &w->is_full;
		uint8_t *left = a == LOSES ? &w->losses : &w->full;

		if (!*left || *flag)
			return false;
		(*left)--;
		*flag = true;
		return true;
	}
	if (a == WORK)
		return work(w, &look_at);
	if (a < LOSES && (changes ? a >= ACTS_VLAN : a % ACTS_VLAN >= REPLACED))
		return false;
	if (a == TIME) {
		struct world copy = *w;

		/* the jobs of now come first, a timer fires behind them */
		if (work(&copy, &look_at) || !look_at)
			return false;
		assert(look_at > now);
		now = look_at;
		return true;
	}
	switch (a % ACTS_VLAN) {
	case OPENS:
	case CLOSES:
		if (v->wish == (a % ACTS_VLAN == OPENS))
			return false;
		v->wish = !v->wish;
		return true;
	case LOOK:
		look(v, a / ACTS_VLAN);
		return true;
	case REPLACED:
		/* no number comes twice */
		if (v->domain == 2)
			return false;
		v->domain++;
		unlearned(v);
		return true;
	case H1_AWAY:
		if (v->place[1] == AWAY)
			return false;
		v->place[1] = AWAY;
		return true;
	case H1_BEHIND:
		if (v->place[1] == BEHIND)
			return false;
		/* it is known from its own frame, which the switch saw first */
		v->place[1] = BEHIND;
		v->at[1] = OWN;
		v->since[1] = false;
		return true;
	case H1_GOES:
		if (v->place[1] == NOWHERE)
			return false;
		v->place[1] = NOWHERE;
		v->since[1] = false;
		return true;
	}
	return false;
}

static void settle(struct world w)
{
	int64_t before = now, look_at = 0;
	unsigned int n = 0;

	/* what was decided is written, and what was written is seen */
	for (int i = 0; i < 2 * VLANS; i++)
		look(&w.v[i % VLANS], i % VLANS);
	while (n++ < 200) {
		if (work(&w, &look_at))
			continue;
		if (!look_at)
			break;
		now = look_at;
	}
	if (n >= 200)
		say("no end");
	for (int i = 0; i < VLANS; i++) {
		struct vlan *v = &w.v[i];

		if (v->teach.round)
			say("a round is left");
		if (!v->open)
			continue;
		for (int m = 0; m < MACS; m++) {
			if (v->since[m] && v->at[m] != HERE)
				say("the switch still sends to the old port");
			if (v->place[m] == BEHIND && v->at[m] != OWN)
				say("the switch was told that its own host is here");
		}
	}
	now = before;
}

/* -- the search -- */

static struct world *states;
static uint32_t table[1 << 25];
static size_t count;

static int64_t since_now(int64_t at)
{
	return at ? at - now + 100000 : 0;
}

/* A state without its times, and nothing between the fields */
static struct world plain(const struct world *w)
{
	struct world p;

	memset(&p, 0, sizeof(p));
	for (int i = 0; i < VLANS; i++) {
		const struct vlan *v = &w->v[i];
		struct vlan *q = &p.v[i];

		q->teach.open = v->teach.open;
		q->teach.domain.port = v->teach.domain.port;
		q->teach.domain.bridge = v->teach.domain.bridge;
		q->teach.domain.vni = v->teach.domain.vni;
		q->teach.domain.instance = v->teach.domain.instance;
		q->teach.round = v->teach.round;
		q->teach.next = v->teach.next;
		q->teach.hosts = v->teach.hosts;
		q->teach.count = v->teach.count;
		q->teach.at = v->teach.at;
		q->teach.due = since_now(v->teach.due);
		q->wish = v->wish;
		q->open = v->open;
		q->domain = v->domain;
		memcpy(q->place, v->place, sizeof(q->place));
		if (v->open) {
			memcpy(q->at, v->at, sizeof(q->at));
			memcpy(q->since, v->since, sizeof(q->since));
		}
		if (!v->cursor && !(v->teach.round && v->teach.hosts))
			continue;
		q->cursor = v->cursor;
		q->len = v->len;
		memcpy(q->list, v->list, v->len);
	}
	if (w->pace.slot && now - w->pace.slot < ZEVPN_TEACH_SLOT) {
		p.pace.slot = since_now(w->pace.slot);
		p.pace.sent = w->pace.sent;
		p.pace.asked = w->pace.asked;
		p.pace.looked = w->pace.looked;
		p.pace.hosts = w->pace.hosts;
		p.in_slot = w->in_slot;
		p.hosts = w->hosts;
		p.asks = w->asks;
		p.looks = w->looks;
	}
	p.pace.turn = w->pace.turn % VLANS;
	p.losses = w->losses;
	p.full = w->full;
	p.lose = w->lose;
	p.is_full = w->is_full;
	return p;
}

static bool add(const struct world *w)
{
	struct world p = plain(w);
	uint32_t h = 2166136261u;

	for (size_t i = 0; i < sizeof(p); i++)
		h = (h ^ ((const uint8_t *)&p)[i]) * 16777619u;
	for (h &= (1 << 25) - 1; table[h]; h = (h + 1) & ((1 << 25) - 1))
		if (!memcmp(&states[table[h] - 1], &p, sizeof(p)))
			return false;
	assert(count < (1 << 24));
	if (!(count & (count - 1)) || !states)
		states = realloc(states, (count ? count * 2 : 1) * sizeof(*states));
	assert(states);
	steps_from[count] = at_from;
	steps_act[count] = at_act;
	memcpy(&states[count++], &p, sizeof(p));
	table[h] = count;
	return true;
}

static unsigned long search(void)
{
	unsigned long steps = 0;
	struct world w;

	count = 0;
	failures = 0;
	memset(table, 0, sizeof(table));
	memset(&w, 0, sizeof(w));
	w.losses = w.full = 1;
	w.v[0].place[0] = w.v[0].place[1] = w.v[0].place[2] = AWAY;
	w.v[1].place[0] = AWAY;
	at_from = 0;
	add(&w);
	for (size_t i = 0; i < count && (fault == NONE || !failures); i++)
		for (int a = 0; a < ACTS; a++) {
			memcpy(&w, &states[i], sizeof(w));
			now = 100000;
			at_from = i + 1;
			at_act = a;
			if (!act(&w, a))
				continue;
			steps++;
			if (add(&w))
				settle(w);
		}
	return steps;
}

/* -- the rows of the single questions -- */

/* Which jobs a look at the port asks for: a bridge that filters, and one that does not */
static bool seen_rows(void)
{
	enum { NO_VLAN, EACH, ALL_BUT_ONE, THIS_ONE, OPEN_SETS };

	for (int filters = 0; filters < 2; filters++)
		for (vlanid_t vid = 0; vid < 200; vid += 100)
			for (int set = 0; set < OPEN_SETS; set++) {
				const struct zevpn_teach_evi evi = { .vid = vid, .forwards = true };
				struct zebra_tc_vlans open = {};
				bool want;

				if (set == EACH || set == ALL_BUT_ONE)
					memset(&open, 0xff, sizeof(open));
				if (set == ALL_BUT_ONE)
					zebra_tc_vlans_unset(&open, 70);
				if (set == THIS_ONE)
					zebra_tc_vlans_set(&open, vid);
				/* one without a tag, and only when nothing stops any frame */
				want = filters ? vid && set != NO_VLAN : !vid && set == EACH;
				if (zevpn_teach_seen(&evi, filters, &open) != want)
					return false;
			}
	return true;
}

/* Each set of what is known of a MAC: one word that it is behind the switch is enough */
static bool mac_rows(void)
{
	for (unsigned int i = 0; i < 128; i++) {
		const struct zevpn_teach_mac mac = {
			.gateway = i & 1,
			.local = i & 2,
			.remote = i & 4,
			.at_segment = i & 8,
			.at_port = i & 16,
			.route_segment = i & 32,
			.frozen = i & 64,
		};

		if (zevpn_teach_mac_due(&mac) != (i > 0 && i < 8))
			return false;
	}
	return true;
}

/* Each part of whose a VLAN is, and each state, wish and look */
static bool look_rows(void)
{
	for (unsigned int i = 0; i < 8 * 7; i++) {
		const bool was = i & 1, wished = i & 2, shown = i & 4;
		const unsigned int other = i / 8;
		const struct zevpn_teach_domain first = { 1, 2, 3, 4, true };
		struct zevpn_teach_evi evi = { .vid = 7, .forwards = wished, .domain = first };
		struct zevpn_teach teach = {};
		bool same = other == 0, open;

		evi.domain.port += other == 1;
		evi.domain.bridge += other == 2;
		evi.domain.vni += other == 3;
		evi.domain.instance += other == 4;
		evi.domain.tagged = other != 6;
		/* a round that is through */
		if (was)
			teach = (struct zevpn_teach){ .open = true, .domain = first };
		/* the EVI is gone */
		if (other == 5) {
			if (zevpn_teach_serves(&teach, NULL))
				return false;
			if (zevpn_teach_look(&teach, NULL, shown) != was || teach.open ||
			    teach.round)
				return false;
			continue;
		}
		if (zevpn_teach_serves(&teach, &evi) != (was && wished && same))
			return false;
		open = wished && ((was && same) || shown);
		if (zevpn_teach_look(&teach, &evi, shown) != (was ? !(wished && same) : open))
			return false;
		if (teach.open != open || !!teach.round != (open && !(was && same)) ||
		    (open && !same_domain(&teach.domain, &evi.domain)))
			return false;
	}
	return true;
}

static bool always(const struct zevpn_teach *teach, void *arg)
{
	return true;
}

/*
 * VLANs open one behind the other without an end, more than a slot has frames for. A list
 * of hosts that waits comes to its end all the same, by the share alone
 */
static bool openings_go_on(void)
{
	enum { OTHERS = 6, HOSTS = 8, SLOTS = 400 };
	const struct zevpn_teach_evi evi = { .vid = 1, .forwards = true };
	struct zevpn_teach teach[1 + OTHERS] = {};
	struct zevpn_teach *all[1 + OTHERS];
	struct zevpn_teach_pace pace = {};
	int64_t time = 1000;

	for (int i = 0; i <= OTHERS; i++) {
		all[i] = &teach[i];
		zevpn_teach_look(&teach[i], &evi, true);
	}
	for (int slot = 0; slot < SLOTS && teach[0].round; time += ZEVPN_TEACH_SLOT, slot++)
		for (;;) {
			struct zevpn_teach_job job;

			/* each one that is through with its gateways is another one that opens */
			for (int i = 1; i <= OTHERS; i++)
				if (!teach_urgent(&teach[i]) || !teach[i].round || teach[i].due) {
					zevpn_teach_closed(&teach[i]);
					zevpn_teach_look(&teach[i], &evi, true);
				}
			job = zevpn_teach_next(all, 1 + OTHERS, &pace, time, always, NULL);
			if (job.what == ZEVPN_TEACH_NOTHING)
				break;
			if (job.what == ZEVPN_TEACH_GATEWAYS)
				zevpn_teach_gateways(&job, 1);
			else if (job.what == ZEVPN_TEACH_LIST)
				zevpn_teach_listed(&job, &pace, 1, true, HOSTS, time);
			else
				zevpn_teach_sent(&job, &pace, job.count, job.count, time);
		}
	return !teach[0].round;
}

static bool row(const char *name, bool good)
{
	printf("%s: %s\n", name, good ? "OK" : "failed");
	return good;
}

int main(void)
{
	int bad = 0;

	for (int scene = 0; scene < 2; scene++) {
		unsigned long steps;

		changes = scene;
		steps = search();
		bad |= failures != 0;
		fflush(stdout);
		printf("%zu states, %lu steps, %lu failures\n", count, steps, failures);
	}
	printf("every state and event: %s\n", bad ? "failed" : "OK");
	bad |= !row("the jobs of a look", seen_rows());
	bad |= !row("a MAC when its frame is due", mac_rows());
	bad |= !row("whose a VLAN is", look_rows());
	bad |= !row("a list that waits while VLANs open", openings_go_on());
	for (fault = NONE + 1; fault < FAULTS; fault++) {
		unsigned long found = 0;

		if (fault == NO_SHARE) {
			share = 0;
			found = !openings_go_on();
			share = 1;
		}

		for (int scene = 0; scene < 2 && !found; scene++) {
			changes = scene;
			(void)search();
			found = failures;
		}
		printf("fault: %s: %s\n", fault_names[fault], found ? "OK" : "NOT FOUND");
		bad |= !found;
	}
	printf("end.\n");
	return bad;
}
