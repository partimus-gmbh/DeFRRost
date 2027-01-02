// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The gateway of an EVPN IP prefix route: what is decided of it, and what
 * becomes of a change.
 *
 * The tables: the functions over all their inputs, against rules that are
 * worked out here a second time.
 *
 * The circle: a tenant with two gateways, its connected prefixes, every set of
 * up to three routes through the gateways, an aggregate, and two tenants that
 * leak to each other. A path is judged, a prefix is selected and a gateway is
 * answered in every order, from every state of the paths and verdicts. A walk
 * that comes back to a state on its way fails, and so does a second end.
 *
 * The delivery: one gateway with two paths, the host route that bgpd sends,
 * zebra's answers in their queue, and the judgment that comes later. Every
 * sequence of four events from outside, with what they start in every order
 * between them.
 *
 * Then the same with one fault at a time: each has to break the rule named
 * with it.
 */

#include <zebra.h>

#include "jhash.h"
#include "memory.h"
#include "printfrr.h"

#include "bgpd/bgp_evpn_gateway_judge.h"

enum rule {
	NO_CIRCLE = 0,
	ONE_END,
	HOST_ROUTE_AS_SENT,
	NEVER_VALID_UNJUDGED,
	PATHS_BY_ONE_RULE,
	VERDICT_FROM_NOTHING,
	KEPT_OVER_RESTART,
	TOLD_THE_LAST,
	RESTART_ENDS_JUDGED,
	KEYS_OF_LIVING_ONES,
	RULES,
};

static const char *const rule_names[RULES] = {
	[NO_CIRCLE] = "no change comes back to itself",
	[ONE_END] = "the end does not depend on the order or on where it began",
	[HOST_ROUTE_AS_SENT] = "a host route that is sent again is the one that was sent",
	[NEVER_VALID_UNJUDGED] = "no path is valid that was not judged so",
	[PATHS_BY_ONE_RULE] = "a path is valid by the verdict and by what it hides",
	[VERDICT_FROM_NOTHING] = "a verdict is what a judgment from nothing gives",
	[KEPT_OVER_RESTART] = "a restart of zebra that keeps its routes takes no path away",
	[TOLD_THE_LAST] = "the paths know the last answer",
	[RESTART_ENDS_JUDGED] = "a restart of bgpd ends with every gateway judged",
	[KEYS_OF_LIVING_ONES] = "a key is of a gateway that is there",
};

enum fault {
	FAULT_NONE = 0,
	NOTHING_HIDES,
	AGGREGATE_LEFT_OUT,
	LEAKED_LEFT_OUT,
	REPLAY_ASKS_BEST,
	MADE_VALID,
	RESTORED_VALID,
	WALK_LOOKS_ITSELF,
	NEW_PATH_TAKES_ANSWER,
	CONNECTED_COUNTED,
	CONNECTED_TELLS_NOBODY,
	UNKNOWN_IS_NO_SOURCE,
	UNKNOWN_HIDES_DOMAIN,
	EVIDENCE_GOES_WITH_DEVICE,
	DEVICES_NOT_LOOKED_AT,
	COMPARED_WITH_STORED,
	HIDING_TELLS_NOBODY,
	RESTART_COUNTS_NO_KEY,
	COUNT_STARTS_AGAIN,
	DRAIN_ASKS_TABLE,
	ENDED_STAYS_LISTED,
	MODE_JUDGES_NOBODY,
	MODE_SENDS_NOTHING,
	MARK_WITHOUT_MODE,
	FAULTS,
};

static const struct {
	const char *name;
	enum rule breaks;
} faults[FAULTS] = {
	[NOTHING_HIDES] = { "a route that hides a gateway is used", NO_CIRCLE },
	[AGGREGATE_LEFT_OUT] = { "an aggregate stands in front of a gateway", NO_CIRCLE },
	[LEAKED_LEFT_OUT] = { "a leaked copy stands in front of a gateway", NO_CIRCLE },
	[REPLAY_ASKS_BEST] = { "a replay asks the table map about the best path only",
			       HOST_ROUTE_AS_SENT },
	[MADE_VALID] = { "a path is made valid", NEVER_VALID_UNJUDGED },
	[RESTORED_VALID] = { "a path that comes back is valid", NEVER_VALID_UNJUDGED },
	[WALK_LOOKS_ITSELF] = { "the walk looks at the address itself", PATHS_BY_ONE_RULE },
	[NEW_PATH_TAKES_ANSWER] = { "a new path takes the verdict and not what it hides",
				    NEVER_VALID_UNJUDGED },
	[CONNECTED_COUNTED] = { "a connected prefix that is said twice counts twice",
				PATHS_BY_ONE_RULE },
	[CONNECTED_TELLS_NOBODY] = { "a connected prefix that comes later is not looked at",
				     PATHS_BY_ONE_RULE },
	[UNKNOWN_IS_NO_SOURCE] = { "a route that is not known yet is no source",
				   KEPT_OVER_RESTART },
	[UNKNOWN_HIDES_DOMAIN] = { "a lost domain waits for what zebra does not know",
				   VERDICT_FROM_NOTHING },
	[EVIDENCE_GOES_WITH_DEVICE] = { "the answer goes with its device", VERDICT_FROM_NOTHING },
	[DEVICES_NOT_LOOKED_AT] = { "the devices of two next hops are not looked at",
				    VERDICT_FROM_NOTHING },
	[COMPARED_WITH_STORED] = { "an answer is compared with the one before it", TOLD_THE_LAST },
	[HIDING_TELLS_NOBODY] = { "a path that hides from now on is not looked at",
				  PATHS_BY_ONE_RULE },
	[RESTART_COUNTS_NO_KEY] = { "the end of a restart does not count what waits",
				    RESTART_ENDS_JUDGED },
	[COUNT_STARTS_AGAIN] = { "the count of answers starts again with a question",
				 TOLD_THE_LAST },
	[DRAIN_ASKS_TABLE] = { "a drained domain looks for its gateways in its table",
			       VERDICT_FROM_NOTHING },
	[ENDED_STAYS_LISTED] = { "a gateway that ends in a run stays on its list",
				 KEYS_OF_LIVING_ONES },
	[MODE_JUDGES_NOBODY] = { "a change of the mode judges no gateway", VERDICT_FROM_NOTHING },
	[MODE_SENDS_NOTHING] = { "a change of the mode sends no host route again",
				 VERDICT_FROM_NOTHING },
	[MARK_WITHOUT_MODE] = { "a host route is marked as if every mode was strict",
				VERDICT_FROM_NOTHING },
};

static enum fault fault;
static bool broken[RULES];
static unsigned long states;

static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* The tables */

static bool judge_table(void)
{
	bool ok = true;

	for (unsigned int i = 0; i < 3 * EVPN_GW_VERDICTS * 5 * 2 * 5 * 2 * 3 * 3 * 2; i++) {
		unsigned int n = i;
		enum evpn_gw_mode mode = n % 3;
		struct evpn_gw_held held;
		struct evpn_gw_evidence e;
		enum evpn_gw_verdict verdict;
		bool known, may;

		n /= 3;
		held.verdict = n % EVPN_GW_VERDICTS;
		n /= EVPN_GW_VERDICTS;
		held.by = n % 5;
		n /= 5;
		held.stands = n % 2;
		n /= 2;
		e.answer = n % 5;
		n /= 5;
		e.usable = n % 2;
		n /= 2;
		e.source = n % 3;
		n /= 3;
		e.place = n % 3;
		n /= 3;
		e.bound = n % 2;

		verdict = evpn_gw_judge(mode, &held, &e);
		may = (e.answer == EVPN_GW_ANSWER_HOST && e.source == ZAPI_NHT_SOURCE_YES) ||
		      (e.answer == EVPN_GW_ANSWER_CONNECTED && e.place == EVPN_GW_PLACE_LINKED &&
		       e.bound);
		known = !(e.answer == EVPN_GW_ANSWER_HOST && e.source == ZAPI_NHT_SOURCE_UNKNOWN) &&
			!(e.answer == EVPN_GW_ANSWER_CONNECTED && e.place == EVPN_GW_PLACE_UNKNOWN);
		if (!known)
			may = held.verdict == EVPN_GW_RESOLVED && held.by == e.answer &&
			      (held.stands || e.answer == EVPN_GW_ANSWER_HOST);
		may = may && e.usable && mode != EVPN_GW_MODE_DISABLED;
		ok = ok && (verdict == EVPN_GW_RESOLVED) == may;
		ok = ok && (verdict == EVPN_GW_OFF) == (mode == EVPN_GW_MODE_DISABLED);
		ok = ok && (verdict != EVPN_GW_WAITING || !known);
		if (mode != EVPN_GW_MODE_DISABLED)
			ok = ok && (verdict == EVPN_GW_NO_ROUTE) ==
					   (!e.usable || e.answer == EVPN_GW_ANSWER_NONE);
	}
	return ok;
}

static bool source_table(void)
{
	bool ok = !evpn_gw_route_is_source(EVPN_GW_MODE_EXTENDED, NULL, 0);

	for (unsigned int i = 0; i < 8 * 8 * 8; i++) {
		const uint8_t from[3] = { i % 8, i / 8 % 8, i / 64 };
		bool strict = true, extended = true;

		for (unsigned int n = 1; n <= 3; n++) {
			strict = strict && (from[n - 1] & EVPN_GW_FROM_MACIP);
			extended = extended &&
				   (from[n - 1] & (EVPN_GW_FROM_MACIP | EVPN_GW_FROM_PREFIX));
			ok = ok &&
			     evpn_gw_route_is_source(EVPN_GW_MODE_STRICT, from, n) == strict &&
			     evpn_gw_route_is_source(EVPN_GW_MODE_EXTENDED, from, n) == extended &&
			     evpn_gw_route_is_source(EVPN_GW_MODE_DISABLED, from, n) == extended;
		}
	}
	return ok;
}

static bool step_table(void)
{
	bool ok = true;

	for (unsigned int i = 0; i < 2 * 3 * 3 * EVPN_GW_VERDICTS * 3 * 3 * 2; i++) {
		unsigned int n = i;
		struct evpn_gw_told told = {}, before;
		enum evpn_gw_verdict verdict;
		uint32_t number, metric;
		enum evpn_gw_tell tell;
		bool hiding, same;

		told.resolved = n % 2;
		n /= 2;
		if (told.resolved) {
			told.change = n % 3;
			told.metric = n / 3 % 3;
		}
		n /= 9;
		verdict = n % EVPN_GW_VERDICTS;
		n /= EVPN_GW_VERDICTS;
		number = n % 3;
		n /= 3;
		metric = n % 3;
		n /= 3;
		hiding = n;
		before = told;

		tell = evpn_gw_step(&told, verdict, number, metric, hiding);
		same = verdict == EVPN_GW_RESOLVED ? before.resolved && before.change == number &&
							     before.metric == metric
						   : !before.resolved;
		ok = ok && told.resolved == (verdict == EVPN_GW_RESOLVED) &&
		     (!told.resolved || (told.change == number && told.metric == metric));
		ok = ok && tell == (!same    ? EVPN_GW_TELL_ALL
				    : hiding ? EVPN_GW_TELL_HIDING
					     : EVPN_GW_TELL_NOBODY);
		/* the same a second time is no news */
		ok = ok &&
		     evpn_gw_step(&told, verdict, number, metric, false) == EVPN_GW_TELL_NOBODY;
	}
	return ok;
}

/* The circle */

/* The prefixes, longest first. A connected /26 is between the /28 and the /25. */
enum {
	PFX_HOST0 = 0,
	PFX_HOST1,
	PFX_28,
	PFX_OTHER_26,
	PFX_25,
	PFX_24,
	PFX_DEFAULT,
	PFXS,
};

static const uint8_t pfx_len[PFXS] = { 32, 32, 28, 26, 25, 24, 0 };
/* which of the two gateways it covers */
static const uint8_t pfx_covers[PFXS] = { 1, 2, 3, 0, 3, 3, 3 };

#define CONNECTED_24 1
#define CONNECTED_26 2

enum { AGG_NONE = 0, AGG_BY_OTHERS, AGG_BY_ITS_OWN };

/* What zebra has for a prefix */
enum { HAS_NOTHING = 0, HAS_DIRECT, HAS_THROUGH, HAS_DISCARD };

static struct tenant {
	unsigned int count;
	struct {
		uint8_t pfx;
		uint8_t gw;
	} path[3];
	uint8_t connected;
	uint8_t direct;
	bool better;
	uint8_t aggregate;
	/* a summary of another protocol, made of what is redistributed to it */
	bool summary;
	/* worked out */
	uint8_t asked;
	bool path_hides[3];
	bool aggregate_hides;
} tn;

/* valid: 3 bits, resolved: 2, what zebra has: 7 times 2, the summary: 1 */
#define ST_VALID(i)    (1u << (i))
#define ST_RESOLVED(g) (1u << (3 + (g)))
#define ST_HAS_AT(p)   (5 + 2 * (p))
#define ST_HAS(st, p)  (((st) >> ST_HAS_AT(p)) & 3)
#define ST_SUMMARY     (1u << 19)
#define ST_STATES      (1u << 20)

enum { NEW = 0, ON_WAY, DONE };
static uint8_t seen[ST_STATES];
static uint32_t seen_list[ST_STATES];
static unsigned int seen_count;
static uint32_t the_end;
static bool has_end;

static int connected_len(uint8_t connected)
{
	return connected & CONNECTED_26 ? 26 : connected & CONNECTED_24 ? 24 : -1;
}

static bool route_hides(uint8_t pfx, uint8_t asked, uint8_t connected)
{
	return (pfx_covers[pfx] & asked) &&
	       evpn_gw_hides(pfx_len[pfx], 32, connected_len(connected));
}

static uint32_t select_prefix(uint32_t st, unsigned int p)
{
	unsigned int has = HAS_NOTHING;
	bool contributes = tn.aggregate == AGG_BY_ITS_OWN || tn.direct;

	if (p <= PFX_HOST1 && (tn.direct & (1 << p)))
		has = HAS_DIRECT;
	for (unsigned int i = 0; i < tn.count; i++) {
		if (!(st & ST_VALID(i)))
			continue;
		if (tn.path[i].pfx < PFX_25)
			contributes = true;
		if (tn.path[i].pfx == p && (has != HAS_DIRECT || tn.better))
			has = HAS_THROUGH;
	}
	if (p == PFX_25 && tn.aggregate != AGG_NONE && contributes)
		has = tn.aggregate_hides ? HAS_NOTHING : HAS_DISCARD;
	return (st & ~(3u << ST_HAS_AT(p))) | (has << ST_HAS_AT(p));
}

static enum evpn_gw_verdict judge_known(enum evpn_gw_mode mode, const struct evpn_gw_evidence *e)
{
	const struct evpn_gw_held none = {};

	return evpn_gw_judge(mode, &none, e);
}

static bool answer_gateway(uint32_t st, unsigned int g)
{
	struct evpn_gw_evidence e = { .usable = true,
				      .answer = EVPN_GW_ANSWER_OTHER,
				      .place = EVPN_GW_PLACE_LINKED,
				      .bound = true };
	unsigned int host = ST_HAS(st, g);

	if (host != HAS_NOTHING) {
		e.answer = EVPN_GW_ANSWER_HOST;
		e.source = host == HAS_DIRECT ? ZAPI_NHT_SOURCE_YES : ZAPI_NHT_SOURCE_NO;
	} else if (ST_HAS(st, PFX_28)) {
		;
	} else if (tn.connected & CONNECTED_26) {
		e.answer = EVPN_GW_ANSWER_CONNECTED;
	} else if (ST_HAS(st, PFX_25) || (st & ST_SUMMARY)) {
		;
	} else if (tn.connected & CONNECTED_24) {
		e.answer = EVPN_GW_ANSWER_CONNECTED;
	} else if (!ST_HAS(st, PFX_24) && !ST_HAS(st, PFX_DEFAULT)) {
		e.answer = EVPN_GW_ANSWER_NONE;
	}
	return judge_known(EVPN_GW_MODE_STRICT, &e) == EVPN_GW_RESOLVED;
}

static void circle_walk(uint32_t st, unsigned int steps, uint32_t (*step)(uint32_t, unsigned int))
{
	bool end = true;

	if (seen[st] == ON_WAY)
		broken[NO_CIRCLE] = true;
	if (seen[st] != NEW)
		return;
	seen[st] = ON_WAY;
	seen_list[seen_count++] = st;
	for (unsigned int i = 0; i < steps; i++) {
		uint32_t next = step(st, i);

		if (next == st)
			continue;
		end = false;
		circle_walk(next, steps, step);
	}
	seen[st] = DONE;
	if (!end)
		return;
	if (has_end && the_end != st)
		broken[ONE_END] = true;
	has_end = true;
	the_end = st;
}

static void circle_forget(void)
{
	states += seen_count;
	while (seen_count)
		seen[seen_list[--seen_count]] = NEW;
	has_end = false;
}

#define TENANT_STEPS (3 + 2 + PFXS + 1)

static uint32_t tenant_step(uint32_t st, unsigned int i)
{
	bool on;

	if (i < 3) {
		if (i >= tn.count)
			return st;
		on = evpn_gw_path_valid(st & ST_RESOLVED(tn.path[i].gw) ? EVPN_GW_RESOLVED
									: EVPN_GW_NO_SOURCE,
					tn.path_hides[i]);
		return on ? st | ST_VALID(i) : st & ~ST_VALID(i);
	}
	i -= 3;
	if (i < 2) {
		if (!(tn.asked & (1 << i)))
			return st;
		return answer_gateway(st, i) ? st | ST_RESOLVED(i) : st & ~ST_RESOLVED(i);
	}
	i -= 2;
	if (i < PFXS)
		return select_prefix(st, i);
	on = tn.summary && ST_HAS(st, PFX_OTHER_26) == HAS_THROUGH;
	return on ? st | ST_SUMMARY : st & ~ST_SUMMARY;
}

static void tenant_run(void)
{
	tn.asked = 0;
	for (unsigned int i = 0; i < tn.count; i++)
		tn.asked |= 1 << tn.path[i].gw;
	for (unsigned int i = 0; i < tn.count; i++)
		tn.path_hides[i] = fault != NOTHING_HIDES &&
				   route_hides(tn.path[i].pfx, tn.asked, tn.connected);
	tn.aggregate_hides = fault != AGGREGATE_LEFT_OUT && fault != NOTHING_HIDES &&
			     route_hides(PFX_25, tn.asked, tn.connected);

	for (uint32_t st = 0; st < 1u << 5; st++) {
		uint32_t from = st;

		bool stale = false;

		/* what hides is judged once and for good, and its key does not wait for ever */
		for (unsigned int i = 0; i < 3; i++)
			stale = stale ||
				((st & ST_VALID(i)) && (i >= tn.count || tn.path_hides[i]));
		for (unsigned int g = 0; g < 2; g++)
			stale = stale || ((st & ST_RESOLVED(g)) && !(tn.asked & (1 << g)));
		if (stale)
			continue;
		for (unsigned int p = 0; p < PFXS; p++)
			from = select_prefix(from, p);
		circle_walk(from, TENANT_STEPS, tenant_step);
	}
	circle_forget();
}

static void tenant_paths(unsigned int first)
{
	if (fault != FAULT_NONE && broken[faults[fault].breaks])
		return;
	for (unsigned int facts = 0; facts < 4 * 4 * 2 * 3; facts++) {
		tn.connected = facts % 4;
		tn.direct = facts / 4 % 4;
		tn.better = facts / 16 % 2;
		tn.aggregate = facts / 32;
		tenant_run();
	}
	if (tn.count == array_size(tn.path))
		return;
	for (unsigned int next = first; next < PFXS * 2; next++) {
		tn.path[tn.count].pfx = next / 2;
		tn.path[tn.count++].gw = next % 2;
		tenant_paths(next + 1);
		tn.count--;
	}
}

/*
 * Two tenants that leak to each other. Each has a gateway in a subnet of its
 * own, connected or with a host route, and one route through it: for the other
 * one's gateway, for a part of the other one's subnet, or for a part of its own
 * subnet, which the other tenant aggregates and leaks back.
 */
static struct leaking {
	bool host_route[2];
	uint8_t pfx[2];
	bool own_subnet[2];
	bool aggregates[2];
	bool better;
} lk;

#define LK_PATH(t)     (1u << (t))
#define LK_RESOLVED(t) (1u << (2 + (t)))
/* what the tenant has from the other one */
#define LK_COPY(t)	(1u << (4 + (t)))
#define LK_AGGREGATE(t) (1u << (6 + (t)))
#define LK_BACK(t)	(1u << (8 + (t)))
#define LK_STATES	(1u << 10)

static bool leaked_hides(unsigned int t, uint8_t pfx)
{
	return fault != LEAKED_LEFT_OUT && route_hides(pfx, 1, lk.host_route[t] ? 0 : CONNECTED_24);
}

static uint32_t leaking_step(uint32_t st, unsigned int i)
{
	struct evpn_gw_evidence e = { .usable = true, .place = EVPN_GW_PLACE_LINKED, .bound = true };
	unsigned int t = i % 2, other = !t;
	bool copy_covers = (st & LK_COPY(t)) && !lk.own_subnet[other];
	uint32_t bit;
	bool on;

	switch (i / 2) {
	case 0:
		bit = LK_PATH(t);
		on = st & LK_RESOLVED(t);
		break;
	case 1:
		bit = LK_RESOLVED(t);
		e.source = ZAPI_NHT_SOURCE_YES;
		e.answer = lk.host_route[t] ? EVPN_GW_ANSWER_HOST : EVPN_GW_ANSWER_CONNECTED;
		if (copy_covers && lk.pfx[other] == PFX_HOST0 && (!lk.host_route[t] || lk.better)) {
			e.answer = EVPN_GW_ANSWER_HOST;
			e.source = ZAPI_NHT_SOURCE_NO;
		} else if (!lk.host_route[t] && (copy_covers || (st & LK_BACK(t)))) {
			e.answer = EVPN_GW_ANSWER_OTHER;
		}
		on = judge_known(EVPN_GW_MODE_STRICT, &e) == EVPN_GW_RESOLVED;
		break;
	case 2:
		bit = LK_COPY(t);
		on = (st & LK_PATH(other)) &&
		     (lk.own_subnet[other] || !leaked_hides(t, lk.pfx[other]));
		break;
	case 3:
		bit = LK_AGGREGATE(t);
		on = lk.aggregates[t] && lk.own_subnet[other] && (st & LK_COPY(t));
		break;
	default:
		bit = LK_BACK(t);
		on = (st & LK_AGGREGATE(other)) && !leaked_hides(t, PFX_25);
		break;
	}
	return on ? st | bit : st & ~bit;
}

static void leaking_run(void)
{
	static const uint8_t pfx[3] = { PFX_HOST0, PFX_28, PFX_OTHER_26 };

	for (unsigned int facts = 0; facts < 4 * 9 * 4 * 2; facts++) {
		unsigned int n = facts;

		lk.host_route[0] = n % 2;
		lk.host_route[1] = n / 2 % 2;
		n /= 4;
		lk.pfx[0] = pfx[n % 3];
		lk.pfx[1] = pfx[n / 3 % 3];
		n /= 9;
		lk.aggregates[0] = n % 2;
		lk.aggregates[1] = n / 2 % 2;
		lk.better = n / 4;
		lk.own_subnet[0] = lk.pfx[0] == PFX_OTHER_26;
		lk.own_subnet[1] = lk.pfx[1] == PFX_OTHER_26;
		for (uint32_t st = 0; st < LK_STATES; st++)
			circle_walk(st, 10, leaking_step);
		circle_forget();
	}
}

static void circles(void)
{
	memset(&tn, 0, sizeof(tn));
	tenant_paths(0);
	leaking_run();
}

/* A summary of another protocol is the one thing that nobody here can see */
static bool summary_circles(void)
{
	bool found;

	memset(&tn, 0, sizeof(tn));
	tn.count = 1;
	tn.path[0].pfx = PFX_OTHER_26;
	tn.connected = CONNECTED_24;
	tn.summary = true;
	tenant_run();
	found = broken[NO_CIRCLE];
	memset(broken, 0, sizeof(broken));
	return found;
}

/* Two modes give a route another mark: for some next hop, and then the function says so */
static bool depends_table(void)
{
	bool ok = true;

	for (unsigned int n = 0; n < 9; n++) {
		bool differs = false;

		for (uint8_t from = 0; from < 8; from++)
			differs |= evpn_gw_route_is_source(n % 3, &from, 1) !=
				   evpn_gw_route_is_source(n / 3, &from, 1);
		ok &= evpn_gw_mark_depends(n % 3, n / 3) == differs;
	}
	return ok;
}

/* The delivery */

struct answer {
	uint8_t kind;
	uint8_t source;
	uint8_t place;
	/* what the next hops are, which a filter can keep from bgpd, and zebra's count */
	uint8_t hops;
	uint8_t count;
};

enum { OUT = 0, ATTACHED, REMOVED };

#define QUEUE 3

struct world {
	/* the operator's: enum evpn_gw_mode */
	uint8_t mode;
	/* the host route: of a MAC/IP route the best path, of an IP prefix route the other one */
	uint8_t best, other, best_denied;
	/* zebra: what it has and what it said last */
	uint8_t host, host_hops, place_known, count, resend;
	struct answer said;
	uint8_t queued;
	struct answer queue[QUEUE];
	/* the tenant */
	uint8_t linked, bound, connected, connected_seen, asks_other, own_address;
	uint8_t device_up[2];
	/* the gateway, there as long as a path is attached */
	uint8_t there, answered;
	struct answer evidence;
	uint8_t verdict, by, key, hiding;
	uint8_t told, told_count, told_hops, stored_changed;
	/* a path that hides nothing and one that can hide the other gateway */
	uint8_t path, path_valid, hider, hider_valid;
	uint8_t restarting, kept, left;
};

#define EVENTS 4

static struct world *worlds;
static uint32_t worlds_count, worlds_size;
static uint32_t *slots;
static uint32_t slots_size;

static uint32_t world_slot(const struct world *w)
{
	uint32_t at = jhash(w, sizeof(*w), 0) & (slots_size - 1);

	while (slots[at] && memcmp(&worlds[slots[at] - 1], w, sizeof(*w)))
		at = (at + 1) & (slots_size - 1);
	return at;
}

static void reach(const struct world *w)
{
	uint32_t at = world_slot(w);

	if (slots[at])
		return;
	if (worlds_count == worlds_size) {
		worlds_size *= 2;
		worlds = XREALLOC(MTYPE_TMP, worlds, worlds_size * sizeof(*worlds));
	}
	worlds[worlds_count++] = *w;
	slots[at] = worlds_count;
	if (worlds_count < slots_size / 2)
		return;
	slots_size *= 2;
	XFREE(MTYPE_TMP, slots);
	slots = XCALLOC(MTYPE_TMP, slots_size * sizeof(*slots));
	for (uint32_t i = 0; i < worlds_count; i++)
		slots[world_slot(&worlds[i])] = i + 1;
}

enum { HOST_NONE = 0, HOST_SOURCE, HOST_NO_SOURCE, HOST_UNKNOWN };

/* The route that the paths give, with a next hop for each that the table map admits */
static uint8_t host_built(const struct world *w)
{
	uint8_t from[2];
	unsigned int n = 0;

	if (w->best && !w->best_denied)
		from[n++] = EVPN_GW_FROM_MACIP;
	if (w->other)
		from[n++] = EVPN_GW_FROM_PREFIX;
	if (!n)
		return HOST_NONE;
	return evpn_gw_route_is_source(fault == MARK_WITHOUT_MODE ? EVPN_GW_MODE_STRICT : w->mode,
				       from, n)
		       ? HOST_SOURCE
		       : HOST_NO_SOURCE;
}

static uint8_t host_replayed(const struct world *w)
{
	if (fault == REPLAY_ASKS_BEST && w->best && w->best_denied)
		return HOST_NONE;
	return host_built(w);
}

static struct answer zebra_answer(const struct world *w)
{
	struct answer a = {};

	if (w->host != HOST_NONE) {
		a.kind = EVPN_GW_ANSWER_HOST;
		a.source = w->host == HOST_SOURCE      ? ZAPI_NHT_SOURCE_YES
			   : w->host == HOST_NO_SOURCE ? ZAPI_NHT_SOURCE_NO
						       : ZAPI_NHT_SOURCE_UNKNOWN;
		a.hops = w->host_hops;
	} else if (w->connected) {
		a.kind = EVPN_GW_ANSWER_CONNECTED;
		a.place = !w->place_known ? EVPN_GW_PLACE_UNKNOWN
			  : w->linked	  ? EVPN_GW_PLACE_LINKED
					  : EVPN_GW_PLACE_FOREIGN;
	}
	return a;
}

/* zebra looks at the question, if it is asked. False: the queue is full, not walked. */
static bool zebra_looks(struct world *w, bool register_)
{
	struct answer a = zebra_answer(w);

	if (!w->there)
		return true;
	a.count = w->said.count;
	if (!register_ && !memcmp(&a, &w->said, sizeof(a)))
		return true;
	/* a stored answer has a count of its own */
	if (register_ && fault == COUNT_STARTS_AGAIN)
		a.count = 1;
	else if (fault == COUNT_STARTS_AGAIN)
		a.count++;
	else
		a.count = w->count = (w->count + 1) % 16;
	w->said = a;
	if (w->queued == QUEUE)
		return false;
	w->queue[w->queued++] = a;
	return true;
}

static bool hides(const struct world *w)
{
	return w->asks_other && evpn_gw_hides(28, 32, w->connected_seen ? 24 : -1);
}

static bool path_rule(const struct world *w, bool hider)
{
	return evpn_gw_path_valid(w->told ? EVPN_GW_RESOLVED : EVPN_GW_NO_SOURCE,
				  hider && hides(w));
}

/* A path is attached: the first one brings the gateway */
static bool attach(struct world *w)
{
	if (w->there)
		return true;
	w->there = 1;
	w->verdict = w->mode == EVPN_GW_MODE_DISABLED ? EVPN_GW_OFF : EVPN_GW_NO_ROUTE;
	return zebra_looks(w, true);
}

/* The last path goes */
static void leave(struct world *w)
{
	if (w->path != OUT || w->hider != OUT)
		return;
	w->there = w->answered = w->verdict = w->by = w->key = w->hiding = 0;
	w->told = w->told_count = w->told_hops = w->stored_changed = 0;
	memset(&w->evidence, 0, sizeof(w->evidence));
	memset(&w->said, 0, sizeof(w->said));
}

static void hiding_changed(struct world *w)
{
	if (w->there)
		w->hiding = 1;
}

static void connected_said(struct world *w, bool there)
{
	uint8_t was = w->connected_seen;

	if (fault == CONNECTED_COUNTED)
		w->connected_seen += there ? 1 : -1;
	else
		w->connected_seen = there;
	if (!was != !w->connected_seen && fault != CONNECTED_TELLS_NOBODY)
		hiding_changed(w);
}

static void domain_lost(struct world *w, bool drained)
{
	/* the table is empty by then */
	if (fault == DRAIN_ASKS_TABLE && drained)
		return;
	if (w->there)
		w->key = 1;
}

static struct evpn_gw_evidence evidence_of(const struct world *w, const struct answer *a)
{
	return (struct evpn_gw_evidence){
		.answer = a->kind,
		.usable = w->device_up[0] || w->device_up[1],
		.source = a->source,
		.place = a->place == EVPN_GW_PLACE_LINKED && !w->linked ? EVPN_GW_PLACE_FOREIGN
									: a->place,
		.bound = w->bound,
	};
}

static enum evpn_gw_verdict judge(const struct world *w)
{
	const struct evpn_gw_held held = {
		.verdict = w->verdict,
		.by = w->by,
		.stands = (w->linked && w->bound) || fault == UNKNOWN_HIDES_DOMAIN,
	};
	struct evpn_gw_evidence e = evidence_of(w, &w->evidence);

	if (fault == UNKNOWN_IS_NO_SOURCE) {
		if (e.source == ZAPI_NHT_SOURCE_UNKNOWN)
			e.source = ZAPI_NHT_SOURCE_NO;
		if (e.place == EVPN_GW_PLACE_UNKNOWN)
			e.place = EVPN_GW_PLACE_FOREIGN;
	}
	return evpn_gw_judge(w->mode, &held, &e);
}

static void judgment(struct world *w)
{
	struct evpn_gw_told told = { .resolved = w->told, .change = w->told_count };
	bool hiding = w->hiding && fault != HIDING_TELLS_NOBODY;
	uint32_t count = w->evidence.count;
	enum evpn_gw_tell tell;

	if (fault == COMPARED_WITH_STORED && w->told && !w->stored_changed)
		count = w->told_count;
	w->verdict = judge(w);
	if (w->verdict == EVPN_GW_RESOLVED)
		w->by = w->evidence.kind;
	else
		w->by = 0;
	tell = evpn_gw_step(&told, w->verdict, count, 0, hiding);
	w->told = told.resolved;
	w->told_count = told.change;
	w->key = w->hiding = 0;
	if (tell == EVPN_GW_TELL_ALL)
		w->told_hops = w->told ? w->evidence.hops : 0;
	if (tell == EVPN_GW_TELL_NOBODY)
		return;
	if (w->path == ATTACHED)
		w->path_valid = path_rule(w, false) &&
				!(fault == WALK_LOOKS_ITSELF && w->own_address);
	if (w->hider == ATTACHED)
		w->hider_valid = path_rule(w, true) &&
				 !(fault == WALK_LOOKS_ITSELF && w->own_address);
}

static uint8_t new_path_valid(const struct world *w, bool hider, enum fault by)
{
	if (fault == by)
		return true;
	return path_rule(w, hider && fault != NEW_PATH_TAKES_ANSWER);
}

enum inner {
	BGPD_READS = 0,
	BGPD_JUDGES,
	HOST_ROUTE_SENT_AGAIN,
	ZEBRA_KNOWS_PLACES,
	RESTART_ENDS,
	HIDER_REAPED,
	INNERS,
};

/* What goes on by itself. False: nothing to do. */
static bool inner_step(struct world *w, enum inner step)
{
	switch (step) {
	case BGPD_READS:
		if (!w->queued)
			return false;
		if (w->there) {
			/* what a comparison of the next hops sees */
			w->stored_changed = w->evidence.kind != w->queue[0].kind ||
					    w->evidence.hops != w->queue[0].hops;
			w->evidence = w->queue[0];
			w->answered = w->key = 1;
		}
		w->queued--;
		memmove(&w->queue[0], &w->queue[1], w->queued * sizeof(w->queue[0]));
		memset(&w->queue[w->queued], 0, sizeof(w->queue[0]));
		return true;
	case BGPD_JUDGES:
		if (!w->key && !w->hiding)
			return false;
		judgment(w);
		return true;
	case HOST_ROUTE_SENT_AGAIN:
		if (!w->resend)
			return false;
		w->resend = 0;
		w->host = host_replayed(w);
		if (w->host != host_built(w))
			broken[HOST_ROUTE_AS_SENT] = true;
		return zebra_looks(w, false);
	case ZEBRA_KNOWS_PLACES:
		if (w->place_known)
			return false;
		w->place_known = 1;
		return zebra_looks(w, false);
	case RESTART_ENDS:
		if (!w->restarting || w->queued || (w->there && !w->answered))
			return false;
		if ((w->key || w->hiding) && fault != RESTART_COUNTS_NO_KEY)
			return false;
		if (w->key || w->hiding)
			broken[RESTART_ENDS_JUDGED] = true;
		w->restarting = 0;
		return true;
	case HIDER_REAPED:
		if (w->hider != REMOVED)
			return false;
		w->hider = OUT;
		leave(w);
		return true;
	case INNERS:
		break;
	}
	return false;
}

enum outer {
	BEST_COMES = 0,
	BEST_GOES,
	OTHER_COMES,
	OTHER_GOES,
	TABLE_MAP_CHANGES,
	ROUTES_SENT_AGAIN,
	HOPS_CHANGE,
	ZEBRA_RESTARTS,
	DOMAIN_LINKED,
	DOMAIN_UNLINKED,
	BINDING_COMES,
	BINDING_GOES,
	DOMAIN_DRAINED,
	SUBNET_COMES,
	SUBNET_GOES,
	SUBNET_SAID_AGAIN,
	OTHER_GATEWAY_ASKED,
	OTHER_GATEWAY_LEFT,
	OWN_ADDRESS_CHANGES,
	DEVICE_0,
	DEVICE_1,
	ASKED_AGAIN,
	PATH_COMES,
	PATH_GOES,
	HIDER_COMES,
	HIDER_WITHDRAWN,
	HIDER_BACK,
	MODE_DISABLED,
	MODE_STRICT,
	MODE_EXTENDED,
	OUTERS,
};

static bool toggled(uint8_t *field, bool to)
{
	if (*field == to)
		return false;
	*field = to;
	return true;
}

static bool host_changes(struct world *w)
{
	if (!w->resend)
		w->host = host_built(w);
	return zebra_looks(w, false);
}

static bool binding_changes(struct world *w, bool to, bool drained)
{
	if (!toggled(&w->bound, to))
		return false;
	domain_lost(w, drained);
	return true;
}

static bool link_changes(struct world *w, bool to)
{
	if (!toggled(&w->linked, to))
		return false;
	if (w->there)
		w->key = 1;
	return zebra_looks(w, false);
}

static bool device_changes(struct world *w, unsigned int i)
{
	w->device_up[i] = !w->device_up[i];
	if (!w->there || fault == DEVICES_NOT_LOOKED_AT)
		return true;
	if (fault == EVIDENCE_GOES_WITH_DEVICE && !w->device_up[0] && !w->device_up[1])
		memset(&w->evidence, 0, sizeof(w->evidence));
	w->key = 1;
	return true;
}

static bool mode_changes(struct world *w, enum evpn_gw_mode mode)
{
	const enum evpn_gw_mode was = w->mode;

	if (was == mode)
		return false;
	w->mode = mode;
	if (w->there && fault != MODE_JUDGES_NOBODY)
		w->key = 1;
	if (evpn_gw_mark_depends(was, mode) && fault != MODE_SENDS_NOTHING)
		w->resend = 1;
	return true;
}

/* An event from outside. False: it cannot happen now. */
static bool outer_step(struct world *w, enum outer event)
{
	switch (event) {
	case BEST_COMES:
	case BEST_GOES:
		return toggled(&w->best, event == BEST_COMES) && host_changes(w);
	case OTHER_COMES:
	case OTHER_GOES:
		return toggled(&w->other, event == OTHER_COMES) && host_changes(w);
	case TABLE_MAP_CHANGES:
		w->best_denied = !w->best_denied;
		return host_changes(w);
	case ROUTES_SENT_AGAIN:
		if (w->resend)
			return false;
		w->resend = 1;
		return true;
	case HOPS_CHANGE:
		w->host_hops = !w->host_hops;
		return zebra_looks(w, false);
	case ZEBRA_RESTARTS:
		/* the path is there by an answer that says what is true */
		w->kept = w->path_valid && !w->queued && !w->key && !w->resend && w->place_known;
		w->queued = 0;
		memset(w->queue, 0, sizeof(w->queue));
		w->host = w->host == HOST_NONE ? HOST_NONE : HOST_UNKNOWN;
		w->place_known = 0;
		w->resend = 1;
		return zebra_looks(w, true);
	case DOMAIN_LINKED:
	case DOMAIN_UNLINKED:
		return link_changes(w, event == DOMAIN_LINKED);
	case BINDING_COMES:
	case BINDING_GOES:
		return binding_changes(w, event == BINDING_COMES, false);
	case DOMAIN_DRAINED:
		return binding_changes(w, false, true);
	case SUBNET_COMES:
	case SUBNET_GOES:
		if (!toggled(&w->connected, event == SUBNET_COMES))
			return false;
		connected_said(w, w->connected);
		return zebra_looks(w, false);
	case SUBNET_SAID_AGAIN:
		if (!w->connected)
			return false;
		connected_said(w, true);
		return true;
	case OTHER_GATEWAY_ASKED:
	case OTHER_GATEWAY_LEFT:
		if (!toggled(&w->asks_other, event == OTHER_GATEWAY_ASKED))
			return false;
		hiding_changed(w);
		return true;
	case OWN_ADDRESS_CHANGES:
		w->own_address = !w->own_address;
		return true;
	case DEVICE_0:
	case DEVICE_1:
		return device_changes(w, event == DEVICE_1);
	case ASKED_AGAIN:
		return w->there && zebra_looks(w, true);
	case PATH_COMES:
		if (!toggled(&w->path, ATTACHED))
			return false;
		w->path_valid = new_path_valid(w, false, MADE_VALID);
		return attach(w);
	case PATH_GOES:
		if (!toggled(&w->path, OUT))
			return false;
		w->path_valid = 0;
		leave(w);
		return true;
	case HIDER_COMES:
		if (w->hider != OUT)
			return false;
		w->hider = ATTACHED;
		w->hider_valid = new_path_valid(w, true, MADE_VALID);
		return attach(w);
	case HIDER_WITHDRAWN:
		if (w->hider != ATTACHED)
			return false;
		w->hider = REMOVED;
		w->hider_valid = 0;
		return true;
	case HIDER_BACK:
		if (w->hider != REMOVED)
			return false;
		w->hider = ATTACHED;
		w->hider_valid = new_path_valid(w, true, RESTORED_VALID);
		return true;
	case MODE_DISABLED:
		return mode_changes(w, EVPN_GW_MODE_DISABLED);
	case MODE_STRICT:
		return mode_changes(w, EVPN_GW_MODE_STRICT);
	case MODE_EXTENDED:
		return mode_changes(w, EVPN_GW_MODE_EXTENDED);
	case OUTERS:
		break;
	}
	return false;
}

static void rules_always(const struct world *w)
{
	if ((w->path_valid || w->hider_valid) && !w->told)
		broken[NEVER_VALID_UNJUDGED] = true;
	if (w->hider_valid && hides(w) && !w->hiding && fault != HIDING_TELLS_NOBODY &&
	    fault != CONNECTED_TELLS_NOBODY)
		broken[NEVER_VALID_UNJUDGED] = true;
	/* a domain that is lost counts at once, whatever zebra knows */
	if (w->verdict == EVPN_GW_RESOLVED && w->by == EVPN_GW_ANSWER_CONNECTED && !w->key &&
	    !(w->linked && w->bound))
		broken[VERDICT_FROM_NOTHING] = true;
	if (w->kept && w->path == ATTACHED && !w->path_valid)
		broken[KEPT_OVER_RESTART] = true;
}

/* Nothing goes on by itself */
static void rules_at_rest(const struct world *w)
{
	const struct answer now = zebra_answer(w);
	struct evpn_gw_evidence e = evidence_of(w, &now);
	const uint8_t from[] = { EVPN_GW_FROM_PREFIX };
	bool resolved;
	bool hidden = w->asks_other && w->connected;

	if (!w->there)
		return;
	/* the mark that the paths give under the mode of now, whatever was sent */
	if (w->host != HOST_NONE)
		e.source = (w->best && !w->best_denied && !w->other) ||
					   evpn_gw_route_is_source(w->mode, from, 1)
				   ? ZAPI_NHT_SOURCE_YES
				   : ZAPI_NHT_SOURCE_NO;
	resolved = judge_known(w->mode, &e) == EVPN_GW_RESOLVED;
	if ((w->verdict == EVPN_GW_RESOLVED) != resolved)
		broken[VERDICT_FROM_NOTHING] = true;
	if (resolved && w->told && w->told_hops != now.hops)
		broken[TOLD_THE_LAST] = true;
	if ((w->path == ATTACHED && !w->path_valid != !w->told) ||
	    (w->hider == ATTACHED && !w->hider_valid != !(w->told && !hidden)))
		broken[PATHS_BY_ONE_RULE] = true;
}

static void deliveries(void)
{
	struct world w = {
		.mode = EVPN_GW_MODE_STRICT,
		.best = 1,
		.place_known = 1,
		.linked = 1,
		.bound = 1,
		.connected = 1,
		.connected_seen = 1,
		.host = HOST_SOURCE,
		.device_up = { 1, 1 },
		.path = ATTACHED,
		.restarting = 1,
		.left = EVENTS,
	};

	worlds_count = 0;
	memset(slots, 0, slots_size * sizeof(*slots));
	/* bgpd has just come up with the paths, once with a host route and once without */
	attach(&w);
	reach(&w);
	w.best = w.queued = 0;
	w.host = HOST_NONE;
	memset(&w.queue, 0, sizeof(w.queue));
	zebra_looks(&w, true);
	reach(&w);

	for (uint32_t i = 0; i < worlds_count; i++) {
		bool rest = true;

		rules_always(&worlds[i]);
		for (unsigned int s = 0; s < INNERS; s++) {
			w = worlds[i];
			if (!inner_step(&w, s))
				continue;
			rest = false;
			reach(&w);
		}
		if (rest)
			rules_at_rest(&worlds[i]);
		for (unsigned int s = 0; s < OUTERS && worlds[i].left; s++) {
			w = worlds[i];
			w.left--;
			w.kept = 0;
			if (outer_step(&w, s))
				reach(&w);
		}
		if (fault != FAULT_NONE && broken[faults[fault].breaks])
			break;
	}
	states += worlds_count;
}

/*
 * A run takes the keys that wait. While it delivers one, any gateway can end
 * and any can get a key again, which is for the next run.
 */
static bool ran[8][8][8][3];

static void run_keys(unsigned int there, unsigned int wait, unsigned int run, unsigned int left)
{
	unsigned int first;

	if (ran[there][wait][run][left])
		return;
	ran[there][wait][run][left] = true;
	states++;
	if ((run | wait) & ~there) {
		broken[KEYS_OF_LIVING_ONES] = true;
		return;
	}
	if (!run) {
		if (wait && left)
			run_keys(there, 0, wait, left - 1);
		return;
	}
	first = run & -run;
	for (unsigned int i = 0; i < 16; i++) {
		unsigned int ends = i / 4 ? 1u << (i / 4 - 1) : 0;
		unsigned int marks = i % 4 ? 1u << (i % 4 - 1) : 0;
		unsigned int still = fault == ENDED_STAYS_LISTED ? ~0u : ~ends;

		run_keys(there & ~ends, (wait | (marks & there)) & ~ends, run & ~first & still,
			 left);
	}
}

static void walks(void)
{
	bool circle = fault == FAULT_NONE || faults[fault].breaks == NO_CIRCLE;

	memset(broken, 0, sizeof(broken));
	if (circle)
		circles();
	if (fault == FAULT_NONE || (!circle && fault != ENDED_STAYS_LISTED))
		deliveries();
	memset(ran, 0, sizeof(ran));
	if (fault == FAULT_NONE || fault == ENDED_STAYS_LISTED)
		for (unsigned int wait = 1; wait < 8; wait++)
			run_keys(7, wait, 0, 2);
}

int main(int argc, char **argv)
{
	char name[128];

	check("the verdict over all it is made of", judge_table());
	check("what a host route is made of", source_table());
	check("what the paths are told", step_table());
	check("a change of the mode gives other marks", depends_table());
	check("a summary of another protocol can circle, by its known limit", summary_circles());

	worlds_size = 1 << 16;
	worlds = XCALLOC(MTYPE_TMP, worlds_size * sizeof(*worlds));
	slots_size = 1 << 18;
	slots = XCALLOC(MTYPE_TMP, slots_size * sizeof(*slots));

	walks();
	printf("%lu states\n", states);
	for (unsigned int r = 0; r < RULES; r++)
		check(rule_names[r], !broken[r]);

	for (fault = FAULT_NONE + 1; fault < FAULTS; fault++) {
		walks();
		snprintfrr(name, sizeof(name), "fault found: %s", faults[fault].name);
		check(name, broken[faults[fault].breaks]);
		for (unsigned int r = 0; r < RULES; r++)
			if (broken[r])
				printf("  breaks: %s\n", rule_names[r]);
	}
	XFREE(MTYPE_TMP, slots);
	XFREE(MTYPE_TMP, worlds);
	return failed;
}
