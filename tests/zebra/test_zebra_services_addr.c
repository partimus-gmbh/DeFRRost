// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Who has an address of a gateway set, without I/O: a pass of zebra's over a few
 * devices and addresses, against a kernel that obeys, refuses, or does not
 * answer. From every state that can be reached, every event. The kernel's own
 * table says who has what, not zebra's objects.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "zebra/zebra_services_addr.h"

#define DEVS	3
#define ADDRS	2
#define SVIS	2
#define DOMAINS 2
#define NOBODY	3 /* no device is the home */
#define NOWHERE 2 /* no bridge domain */

/* whose a device is */
enum { VRRP, NO_SET, OTHER_KIND, KINDS };
enum { NONE, ADD, DEL };
enum { K_OUT, K_IN, K_UNKNOWN };

/* one address on one device */
struct cell {
	uint8_t has : 1;  /* the kernel's truth */
	uint8_t hand : 1; /* put there by hand, where it is not for zebra to take it */
	uint8_t claimed : 1, late : 1;
	uint8_t want : 1;
	uint8_t contradicted : 1; /* a message said otherwise than the request that is out */
	uint8_t seen : 2;
	uint8_t req : 2;
};

struct state {
	struct cell c[DEVS][ADDRS];
	uint8_t kind[DEVS];
	uint8_t at[SVIS];   /* the bridge domain that has the SVI */
	uint8_t left[DEVS]; /* a bridge domain left it with its SVI, and still ends there */
	uint8_t home[DOMAINS][ADDRS];
	uint8_t wanted[DOMAINS][ADDRS]; /* a vrrp set has it, with a device or without */
	uint8_t serving;
	uint8_t excused; /* by hand or over a restart an address got onto two devices */
};

static int devs, addrs, kinds, svis, failures;
static bool others; /* somebody else changes addresses, zebra starts again */
/* what went wrong in the last walk, a bit for each rule */
enum {
	TWO_SENT = 1,
	TWO_THERE = 2,
	TAKEN = 4,
	NOT_SETTLED = 8,
	STANDBY_HAS = 16,
	WRONG_PLACE = 32,
	NEVER_ENDS = 64,
};
static unsigned int broken;

static void check(const char *what, bool ok)
{
	printf("%s: %s\n", what, ok ? "OK" : "failed");
	if (!ok)
		failures++;
}

/* With two SVIs the last device is on the second one: a macvlan stays on its SVI */
static int svi_of(int d)
{
	return svis > 1 && d == devs - 1;
}

/* The bridge domain a device is in now */
static int domain_of(const struct state *s, int d)
{
	return s->at[svi_of(d)];
}

/* Whether a set decides the device, and whether that is a vrrp set */
static bool decided(const struct state *s, int d)
{
	return s->kind[d] != NO_SET && domain_of(s, d) != NOWHERE;
}

static bool of_vrrp(const struct state *s, int d)
{
	return s->kind[d] == VRRP && domain_of(s, d) != NOWHERE;
}

static bool is_home(const struct state *s, int d, int a)
{
	return domain_of(s, d) != NOWHERE && s->home[domain_of(s, d)][a] == d;
}

static bool wanted(const struct state *s, int d, int a)
{
	return of_vrrp(s, d) && s->wanted[domain_of(s, d)][a];
}

static struct zsvc_addr_on on(const struct state *s, int d, int a)
{
	const struct cell *c = &s->c[d][a];

	return (struct zsvc_addr_on){
		.claimed = c->claimed,
		.in = c->seen == K_IN,
		.gone = c->seen == K_OUT,
		.out = c->req != NONE,
		.add = c->req == ADD,
		.late = c->late,
		.other = s->kind[d] == OTHER_KIND && decided(s, d),
	};
}

/* zebra sends its request, the kernel has not looked at it yet */
static void send_req(struct state *s, int d, int a, int req)
{
	struct cell *c = &s->c[d][a];

	for (int o = 0; req == ADD && o < devs; o++)
		if (o != d && (s->c[o][a].has || s->c[o][a].req == ADD) &&
		    (of_vrrp(s, o) || s->c[o][a].claimed) && !on(s, o, a).other &&
		    (svi_of(o) == svi_of(d) || (s->left[o] == domain_of(s, d) && !decided(s, o))))
			broken |= TWO_SENT;
	if (req == DEL && c->hand)
		broken |= TAKEN;
	c->req = req;
	c->contradicted = 0;
}

/* What zebra does after each event, in the order it does it */
static void pass(struct state *s)
{
	bool asked[DEVS][ADDRS] = {};

	for (int d = 0; d < devs; d++)
		for (int a = 0; a < addrs; a++) {
			struct zsvc_addr_on x = on(s, d, a);

			if (wanted(s, d, a) && !is_home(s, d, a) && zsvc_addr_is_stray(&x))
				s->c[d][a].claimed = 1;
			if (decided(s, d))
				s->left[d] = NOWHERE;
			else if (s->left[d] != NOWHERE && !x.gone)
				s->c[d][a].claimed = 1;
		}
	for (int i = 0; i < DOMAINS * addrs; i++) {
		int dom = i / addrs, a = i % addrs, h = s->home[dom][a];
		struct zsvc_addr_on x;
		enum zsvc_word word;
		bool elsewhere = false;
		struct cell *c;

		if (h == NOBODY)
			continue;
		for (int d = 0; d < devs; d++) {
			struct zsvc_addr_place place = {
				.same_svi = svi_of(d) == svi_of(h),
				.left = s->left[d] == dom,
				.decided = decided(s, d),
			};

			x = on(s, d, a);
			elsewhere |= d != h && zsvc_addr_may_stay(&x) &&
				     zsvc_addr_same_place(&place);
		}
		c = &s->c[h][a];
		x = on(s, h, a);
		word = zsvc_addr_word(s->serving ? ZSVC_WORD_IN : ZSVC_WORD_OUT, &x, elsewhere);
		asked[h][a] = true;
		if (word == ZSVC_WORD_WAIT)
			continue;
		c->claimed = 1;
		c->late = 0;
		c->want = word == ZSVC_WORD_IN;
		if (c->req == NONE && c->seen != (c->want ? K_IN : K_OUT))
			send_req(s, h, a, c->want ? ADD : DEL);
	}
	for (int d = 0; d < devs; d++)
		for (int a = 0; a < addrs; a++) {
			struct zsvc_addr_on x = on(s, d, a);

			if (asked[d][a] || !x.claimed)
				continue;
			switch (zsvc_addr_release(&x)) {
			case ZSVC_RELEASE_WAIT:
				break;
			case ZSVC_RELEASE_TAKE:
				s->c[d][a].want = 0;
				send_req(s, d, a, DEL);
				break;
			case ZSVC_RELEASE_DONE:
				s->c[d][a].claimed = 0;
				break;
			}
			s->c[d][a].late = x.late;
		}
	/* what a bridge domain left it has ended once the address is out */
	for (int d = 0; d < devs; d++) {
		bool ended = true;

		for (int a = 0; a < addrs; a++)
			ended &= s->c[d][a].req == NONE && s->c[d][a].seen == K_OUT;
		if (ended)
			s->left[d] = NOWHERE;
	}
}

/* What holds after every event */
static void rules(struct state *s)
{
	bool two = false;

	for (int i = 0; i < svis * addrs; i++) {
		int n = 0, soon = 0, a = i % addrs;

		for (int d = 0; d < devs; d++) {
			const struct cell *c = &s->c[d][a];

			if (svi_of(d) != i / addrs || on(s, d, a).other ||
			    (!of_vrrp(s, d) && !c->claimed))
				continue;
			n += c->has;
			soon += !c->has && c->req == ADD;
		}
		if (n > 1 && !s->excused)
			broken |= TWO_THERE;
		two |= n + soon > 1;
	}
	s->excused &= two;
}

/* A message of the kernel's about an address that somebody else changed */
static void hear(struct cell *c)
{
	if (c->req != NONE && c->has != (c->req == ADD))
		c->contradicted = 1;
	c->seen = c->has ? K_IN : K_OUT;
}

enum answer { OBEYS, REFUSES, SAYS_NOTHING, SAYS_NOTHING_BUT_DOES, ANSWERS };

static void answer(struct cell *c, enum answer how)
{
	bool add = c->req == ADD, was = c->has;

	if (how == OBEYS || how == SAYS_NOTHING_BUT_DOES)
		c->has = add;
	c->req = NONE;
	switch (how) {
	case OBEYS:
		/* an address that was there already is not this add's */
		if (!add || was)
			c->late = 0;
		c->seen = c->contradicted ? K_UNKNOWN : add ? K_IN : K_OUT;
		break;
	case REFUSES:
		if (add)
			c->late = 0;
		break;
	case SAYS_NOTHING:
	case SAYS_NOTHING_BUT_DOES:
	case ANSWERS:
		c->seen = K_UNKNOWN;
		break;
	}
}

/* The kernel obeys from now on and nothing else happens: where does it end? */
static void settle(struct state s)
{
	for (int n = 0;; n++) {
		bool quiet = true;

		for (int d = 0; d < devs; d++)
			for (int a = 0; a < addrs; a++)
				if (s.c[d][a].req != NONE) {
					answer(&s.c[d][a], OBEYS);
					quiet = false;
					pass(&s);
				}
		if (quiet)
			break;
		if (n == 20) {
			broken |= NEVER_ENDS;
			return;
		}
	}
	for (int a = 0; a < addrs; a++)
		for (int d = 0; d < devs; d++) {
			bool has = s.c[d][a].has;

			if (is_home(&s, d, a)) {
				if (s.serving && !has)
					broken |= NOT_SETTLED;
				if (!s.serving && has)
					broken |= STANDBY_HAS;
			} else if (has && wanted(&s, d, a)) {
				broken |= WRONG_PLACE;
			} else if (has && s.c[d][a].claimed) {
				broken |= WRONG_PLACE;
			}
		}
}

/* ---- every state ---- */

static struct state *states;
static size_t n_states, max_states;
static uint32_t *table;
static size_t table_size;

static uint64_t hash(const struct state *s)
{
	const uint8_t *p = (const uint8_t *)s;
	uint64_t h = 1469598103934665603ull;

	for (size_t i = 0; i < sizeof(*s); i++)
		h = (h ^ p[i]) * 1099511628211ull;
	return h ^ (h >> 32);
}

/*
 * States that differ in nothing that matters are one: a remark about a request that
 * is not out, and which device has which number, its home apart.
 */
static void plain(struct state *s)
{
	for (int d = 0; d < devs; d++)
		for (int a = 0; a < addrs; a++) {
			struct cell *c = &s->c[d][a];

			c->want = 0;
			c->contradicted &= c->req != NONE;
			c->late &= c->claimed;
		}
	for (int i = 0; i < devs; i++)
		for (int d = 0; d + 1 < devs; d++) {
			struct state t = *s;

			if (svi_of(d) != svi_of(d + 1))
				continue;
			memcpy(t.c[d], s->c[d + 1], sizeof(t.c[d]));
			memcpy(t.c[d + 1], s->c[d], sizeof(t.c[d]));
			t.kind[d] = s->kind[d + 1];
			t.kind[d + 1] = s->kind[d];
			t.left[d] = s->left[d + 1];
			t.left[d + 1] = s->left[d];
			for (int k = 0; k < DOMAINS * ADDRS; k++) {
				int h = s->home[k / ADDRS][k % ADDRS];

				if (h == d || h == d + 1)
					t.home[k / ADDRS][k % ADDRS] = 2 * d + 1 - h;
			}
			if (memcmp(&t, s, sizeof(t)) < 0)
				*s = t;
		}
}

static void found(const struct state *state)
{
	struct state plain_state = *state, *s = &plain_state;
	size_t at;

	plain(s);
	at = hash(s) & (table_size - 1);

	for (; table[at]; at = (at + 1) & (table_size - 1))
		if (!memcmp(&states[table[at] - 1], s, sizeof(*s)))
			return;
	if (n_states == max_states) {
		printf("too many states\n");
		exit(1);
	}
	states[n_states++] = *s;
	table[at] = n_states;
}

/* an event has changed s: zebra's pass, the rules, the end, and a state to go on from */
static void after(struct state s)
{
	/* by hand means: on a device or with an address that is not for zebra to clean */
	for (int d = 0; d < devs; d++)
		for (int a = 0; a < addrs; a++)
			if (!s.c[d][a].has || wanted(&s, d, a))
				s.c[d][a].hand = 0;
	pass(&s);
	rules(&s);
	settle(s);
	found(&s);
}

/*
 * One commit gives the SVIs, with the devices that are on them, to bridge domains
 * anew, and each of these a home for the address or none. A bridge domain whose
 * MAC stays still has to end at the device it leaves (keeps_mac).
 */
static void every_commit(const struct state *from)
{
	for (int n = 0; n < 3 * 3 * 4 * 4 * 4 * 2; n++) {
		int at[SVIS] = { n % 3, n / 3 % 3 }, home[DOMAINS] = { n / 9 % 4, n / 36 % 4 };
		int want = n / 144 % 4;
		bool keeps_mac = n / 576, ok = at[0] != at[1] || at[0] == NOWHERE;
		struct state s = *from;

		memcpy(s.at, (uint8_t[]){ at[0], at[1] }, sizeof(s.at));
		for (int d = 0; d < devs; d++)
			s.excused |= s.c[d][0].has && !s.c[d][0].claimed && !of_vrrp(from, d);
		for (int dom = 0; dom < DOMAINS; dom++) {
			int h = home[dom], old = from->home[dom][0];

			s.wanted[dom][0] = want >> dom & 1;
			s.home[dom][0] = h;
			ok &= h == NOBODY ||
			      (s.wanted[dom][0] && of_vrrp(&s, h) && domain_of(&s, h) == dom);
			if (keeps_mac && old != NOBODY && domain_of(&s, old) != dom)
				s.left[old] = dom;
		}
		if (ok)
			after(s);
	}
}

static void every_event(const struct state *from)
{
	struct state s;

	if (svis > 1)
		every_commit(from);
	for (int a = 0; svis == 1 && a < addrs; a++) {
		/* the set gets the address with another device, without one, or loses it */
		for (int h = 0; h <= devs; h++) {
			if (h < devs && from->kind[h] != VRRP)
				continue;
			s = *from;
			s.home[0][a] = h < devs ? h : NOBODY;
			s.wanted[0][a] = 1;
			after(s);
		}
		s = *from;
		s.home[0][a] = NOBODY;
		s.wanted[0][a] = 0;
		after(s);
	}
	if (addrs == 2 && from->home[0][0] != from->home[0][1]) {
		s = *from;
		s.home[0][0] = from->home[0][1];
		s.home[0][1] = from->home[0][0];
		s.wanted[0][0] = from->wanted[0][1];
		s.wanted[0][1] = from->wanted[0][0];
		after(s);
	}
	s = *from;
	s.serving = !s.serving;
	after(s);
	/* zebra starts again: what it asked has come to the kernel, or never will */
	for (int done = 0; others && done < 2; done++) {
		s = *from;
		s.excused = 1;
		for (int d = 0; d < devs; d++)
			for (int a = 0; a < addrs; a++) {
				struct cell *c = &s.c[d][a];

				if (c->req != NONE && done)
					c->has = c->req == ADD;
				*c = (struct cell){ .has = c->has,
						    .hand = c->has && !of_vrrp(&s, d),
						    .seen = c->has ? K_IN : K_OUT };
				s.left[d] = NOWHERE;
			}
		after(s);
	}
	for (int d = 0; d < devs; d++) {
		for (int k = 0; k < kinds; k++) {
			if (k == from->kind[d])
				continue;
			s = *from;
			s.kind[d] = k;
			/* what another set's device had, two can have when it is a vrrp set's */
			s.excused |= from->kind[d] != VRRP;
			for (int i = 0; i < DOMAINS * addrs; i++)
				if (s.home[i / addrs][i % addrs] == d)
					s.home[i / addrs][i % addrs] = NOBODY;
			after(s);
		}
		/* it goes with all that is on it, and one with its MAC comes */
		s = *from;
		memset(s.c[d], 0, sizeof(s.c[d]));
		s.left[d] = NOWHERE;
		after(s);
		for (int a = 0; a < addrs; a++) {
			struct cell *c = &s.c[d][a];

			if (others) {
				s = *from;
				c->has = !c->has;
				if (c->has) {
					s.excused = 1;
					/* what is zebra's to take off it takes, also when it comes twice */
					c->hand = !c->claimed;
				}
				hear(c);
				after(s);
			}
			for (enum answer how = OBEYS; from->c[d][a].req != NONE && how < ANSWERS;
			     how++) {
				s = *from;
				answer(c, how);
				after(s);
			}
		}
	}
}

static void rule(const char *walked, unsigned int bit, const char *what)
{
	bool ok = !(broken & bit);

	printf("%s: %s: %s\n", walked, what, ok ? "OK" : "failed");
	if (!ok)
		failures++;
}

static void walk(const char *what, int with_devs, int with_addrs, int with_kinds, int with_svis,
		 bool with_others)
{
	struct state start = {};

	devs = with_devs;
	addrs = with_addrs;
	kinds = with_kinds;
	svis = with_svis;
	others = with_others;
	broken = 0;
	n_states = 0;
	memset(table, 0, table_size * sizeof(*table));
	memset(start.home, NOBODY, sizeof(start.home));
	memset(start.left, NOWHERE, sizeof(start.left));
	start.at[1] = NOWHERE;
	found(&start);
	for (size_t i = 0; i < n_states; i++) {
		struct state s = states[i];

		every_event(&s);
	}
	printf("# %s: %zu states\n", what, n_states);
	rule(what, TWO_SENT, "no add while another device may have the address");
	rule(what, TWO_THERE, "one device at most has it");
	rule(what, TAKEN, "what is not zebra's stays");
	rule(what, NEVER_ENDS, "it comes to an end");
	rule(what, NOT_SETTLED, "the home of a node that serves gets it");
	rule(what, STANDBY_HAS, "a standby has none");
	rule(what, WRONG_PLACE, "no other device keeps it");
}

/* ---- the functions alone ---- */

static void every_value(void)
{
	bool place = true;
	bool stray = true, word = true, waits = true, takes = true, stays = true;

	for (unsigned int b = 0; b < 128; b++) {
		struct zsvc_addr_on a = {
			.claimed = b & 1,
			.in = b & 2,
			.gone = b & 4,
			.out = b & 8,
			.add = b & 16,
			.late = b & 32,
			.other = b & 64,
		};
		struct zsvc_addr_on r = a;
		enum zsvc_release next;

		if (a.in && a.gone)
			continue;
		stray &= zsvc_addr_is_stray(&a) == (!a.claimed && !a.gone && !a.other);
		for (enum zsvc_word w = ZSVC_WORD_WAIT; w <= ZSVC_WORD_IN; w++) {
			word &= zsvc_addr_word(w, &a, false) == w;
			word &= zsvc_addr_word(w, &a, true) ==
				(w == ZSVC_WORD_IN && !a.in ? ZSVC_WORD_WAIT : w);
		}
		next = zsvc_addr_release(&r);
		waits &= (next == ZSVC_RELEASE_WAIT) == a.out;
		takes &= (next == ZSVC_RELEASE_TAKE) == (!a.out && !a.gone && (!a.other || a.late));
		/* only an add that is out when another owner comes is remembered */
		takes &= r.late == (a.out ? a.late || (a.other && a.add)
					  : next == ZSVC_RELEASE_TAKE && a.late);
		stays &= zsvc_addr_may_stay(&a) == (a.claimed && next != ZSVC_RELEASE_DONE);
	}
	for (unsigned int b = 0; b < 8; b++) {
		struct zsvc_addr_place p = { .same_svi = b & 1, .left = b & 2, .decided = b & 4 };

		place &= zsvc_addr_same_place(&p) == (p.same_svi || (p.left && !p.decided));
	}
	check("a device is in the way on the same SVI, or where the bridge domain still ends",
	      place);
	check("a stray is there, not claimed, and no other's", stray);
	check("only an add waits, and not where the address is", word);
	check("a release waits for the answer", waits);
	check("a release takes what is zebra's", takes);
	check("what is not released may stay", stays);
}

int main(int argc, char **argv)
{
	max_states = 1 << 22;
	table_size = max_states * 2;
	states = malloc(max_states * sizeof(*states));
	table = malloc(table_size * sizeof(*table));
	if (!states || !table)
		return 1;
	every_value();
	walk("two devices", 2, 1, KINDS, 1, true);
	walk("three devices", 3, 1, NO_SET + 1, 1, true);
	walk("two addresses", 2, 2, VRRP + 1, 1, false);
	walk("two bridge domains", 3, 1, VRRP + 1, 2, false);
	free(states);
	free(table);
	return failures ? 1 : 0;
}
