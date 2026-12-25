// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The reads of a bridge's forwarding table for the bridge domains that start
 * on it (zebra/zebra_evpn_fdb_read.c): which VLANs share a read, and which wait
 * for the next. Every order of up to DEPTH events is run against a model that
 * notes who asked and since when.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "zebra/zebra_evpn_fdb_read.h"

static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* ---- the VLAN set ---- */

static void vlan_set(void)
{
	struct zebra_vlan_set a = {}, b = {};
	bool ok = zebra_vlan_set_empty(&a);

	for (unsigned int vid = 0; vid <= VLANID_MAX; vid++) {
		struct zebra_vlan_set one = {};

		zebra_vlan_set_add(&one, vid);
		for (unsigned int other = 0; other <= VLANID_MAX; other++)
			ok = ok && zebra_vlan_set_has(&one, other) == (other == vid);
		ok = ok && !zebra_vlan_set_empty(&one);
	}
	check("a VLAN set holds each VLAN by itself, 0 and 4095 too", ok);

	zebra_vlan_set_add(&a, VLANID_MAX + 1);
	check("a VLAN set takes no number above 4095",
	      zebra_vlan_set_empty(&a) && !zebra_vlan_set_has(&a, VLANID_MAX + 1));

	zebra_vlan_set_add(&a, 63);
	zebra_vlan_set_add(&b, 64);
	zebra_vlan_set_join(&a, &b);
	check("a VLAN set joins another one", zebra_vlan_set_has(&a, 63) &&
						      zebra_vlan_set_has(&a, 64) &&
						      !zebra_vlan_set_has(&b, 63));
}

/* ---- a commit ---- */

static void one_read_for_all(void)
{
	struct zfdb_read r = {};
	struct zebra_vlan_set vlans;
	bool ok = true;

	for (vlanid_t vid = 2; vid < 1002; vid++)
		ok = zfdb_read_ask(&r, vid) == ZFDB_READ_BEGIN && ok;
	ok = zfdb_read_begin(&r, 1, &vlans) && ok;
	for (unsigned int vid = 0; vid <= VLANID_MAX; vid++)
		ok = ok && zebra_vlan_set_has(&vlans, vid) == (vid >= 2 && vid < 1002);
	check("one read serves a thousand VLANs that ask before it begins", ok);

	for (vlanid_t vid = 500; vid < 1500; vid++)
		ok = zfdb_read_ask(&r, vid) == ZFDB_READ_WAIT && ok;
	ok = !zfdb_read_begin(&r, 2, &vlans) && ok;
	ok = zfdb_read_done(&r, 1) == ZFDB_READ_BEGIN && ok;
	ok = zfdb_read_begin(&r, 2, &vlans) && ok;
	for (unsigned int vid = 0; vid <= VLANID_MAX; vid++)
		ok = ok && zebra_vlan_set_has(&vlans, vid) == (vid >= 500 && vid < 1500);
	ok = zfdb_read_done(&r, 2) == ZFDB_READ_WAIT && ok;
	check("one more read serves all that ask while it is under way", ok && zfdb_read_idle(&r));
}

/* ---- every order ---- */

#define VLANS 2
/* 0 asks for the rows of every VLAN, it is a member like another */
static const vlanid_t vids[VLANS] = { 0, 4095 };

enum ev {
	EV_ASK_0,
	EV_ASK_1,
	/* the event that begins a read fires, and the read goes out or does not */
	EV_BEGIN,
	EV_UNSENT,
	/* the read under way ends */
	EV_DONE,
	/* the bridge goes, or a read of everything is to begin */
	EV_FORGET,
	/* the end of a read before, or of none */
	EV_OLD_DONE,
	EVS,
};

enum rule {
	/* the read that begins has all that asked since the last one began, and no other */
	RULE_SERVES,
	/* no read begins while one is under way or when nobody asked */
	RULE_ONE,
	/* whoever waits while no read is under way has the event to begin one */
	RULE_WAKES,
	/* the end of another read ends nothing */
	RULE_OWN_END,
	/* idle is: nobody waits and nothing is under way */
	RULE_IDLE,
	/* at rest everybody was served, by two reads at most */
	RULE_REST,
	RULES,
};

static const char *const rule_names[RULES] = {
	[RULE_SERVES] =
		"every order: a read serves whoever asked since the one before it began, and no other",
	[RULE_ONE] = "every order: a read begins only when somebody waits and none is under way",
	[RULE_WAKES] = "every order: whoever waits with no read under way has one begun",
	[RULE_OWN_END] = "every order: the end of a read that is not under way changes nothing",
	[RULE_IDLE] = "every order: idle is nobody waiting and nothing under way",
	[RULE_REST] = "every order: two reads at most serve all that wait",
};

struct world {
	struct zfdb_read r;
	/* the number of the last read, and that of the read under way, 0: none */
	uint32_t last, under_way;
	/* who asked since the last read began */
	bool waits[VLANS];
	/* the event that begins a read is scheduled */
	bool armed;
};

static bool broken[RULES];

static bool anybody(const struct world *w)
{
	return w->waits[0] || w->waits[1];
}

static void arm(struct world *w, enum zfdb_read_next next)
{
	if (next == ZFDB_READ_BEGIN)
		w->armed = true;
}

static void begin(struct world *w, bool goes_out)
{
	struct zebra_vlan_set vlans = {};
	bool due = anybody(w) && !w->under_way;
	uint32_t number = w->last + 1;

	w->armed = false;
	if (zfdb_read_begin(&w->r, number, &vlans) != due)
		broken[RULE_ONE] = true;
	if (!due)
		return;
	for (unsigned int i = 0; i < VLANS; i++)
		if (zebra_vlan_set_has(&vlans, vids[i]) != w->waits[i])
			broken[RULE_SERVES] = true;
	w->last = number;
	if (!goes_out) {
		zfdb_read_unsent(&w->r, &vlans);
		w->armed = true;
		return;
	}
	w->under_way = number;
	memset(w->waits, 0, sizeof(w->waits));
}

static void ends(struct world *w)
{
	uint32_t number = w->under_way;

	w->under_way = 0;
	arm(w, zfdb_read_done(&w->r, number));
}

/* false: the event cannot happen now */
static bool step(struct world *w, enum ev ev)
{
	struct zfdb_read before;

	switch (ev) {
	case EV_ASK_0:
	case EV_ASK_1:
		w->waits[ev - EV_ASK_0] = true;
		arm(w, zfdb_read_ask(&w->r, vids[ev - EV_ASK_0]));
		break;
	case EV_BEGIN:
	case EV_UNSENT:
		if (!w->armed)
			return false;
		begin(w, ev == EV_BEGIN);
		break;
	case EV_DONE:
		if (!w->under_way)
			return false;
		ends(w);
		break;
	case EV_FORGET:
		zfdb_read_forget(&w->r);
		memset(w->waits, 0, sizeof(w->waits));
		break;
	case EV_OLD_DONE:
		before = w->r;
		for (uint32_t number = 0; number <= w->last; number++)
			if ((!number || number != w->under_way) &&
			    (zfdb_read_done(&w->r, number) != ZFDB_READ_WAIT ||
			     memcmp(&before, &w->r, sizeof(before))))
				broken[RULE_OWN_END] = true;
		break;
	case EVS:
		return false;
	}
	if (anybody(w) && !w->under_way && !w->armed)
		broken[RULE_WAKES] = true;
	if (zfdb_read_idle(&w->r) != (!anybody(w) && !w->under_way))
		broken[RULE_IDLE] = true;
	return true;
}

static void rest(struct world w)
{
	if (w.under_way)
		ends(&w);
	if (w.armed)
		begin(&w, true);
	if (w.under_way)
		ends(&w);
	if (anybody(&w) || !zfdb_read_idle(&w.r))
		broken[RULE_REST] = true;
}

#define DEPTH 8

static unsigned long orders(struct world w, unsigned int depth)
{
	unsigned long n = 1;

	rest(w);
	if (depth == DEPTH)
		return n;
	for (enum ev ev = 0; ev < EVS; ev++) {
		struct world then = w;

		if (step(&then, ev))
			n += orders(then, depth + 1);
	}
	return n;
}

int main(int argc, char **argv)
{
	unsigned long n;

	vlan_set();
	one_read_for_all();
	n = orders((struct world){}, 0);
	printf("%lu orders\n", n);
	for (enum rule rule = 0; rule < RULES; rule++)
		check(rule_names[rule], !broken[rule]);
	return failed;
}
