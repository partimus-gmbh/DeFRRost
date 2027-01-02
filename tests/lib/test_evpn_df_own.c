// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * What a node says of its preference (lib/evpn_df_own.h), over two and three
 * nodes of a segment whose ES routes are under way one by one between each pair
 * of them. Every event in every state that a start leads to, every second event
 * at any moment behind it, and every order in which the routes arrive. A port that is
 * open floods to the others, so the program asks at each moment that its route is out,
 * and that no role is given to a node that waits.
 *
 * by_the_text() is the step once more, written from its table. With one planted
 * fault each it shows that the rules below would find it.
 */

#include <zebra.h>

#include "lib/evpn_df_own.h"

enum fault {
	NO_FAULT,
	OTHER_END,
	SAYS_D,
	ASKS_AGAIN,
	OTHER_ALGORITHM,
	FLAP_UNSEEN,
	MOVE_UNSEEN,
	NOT_AWAITED,
	PORT_AT_ONCE,
	COMMIT_WAITS,
	NEVER_ENDS,
	COMMIT_UNSEEN,
	NO_D_NEEDED,
	WORSE_TOO,
	ONE_END,
	WITHHELD,
	WAITS_AS_IT_IS,
	WAITS_BEHIND_HIGH,
	WAITS_TO_STAY,
	WAITS_ANYWAY,
	WAITS_ON_ITS_OWN,
	WAITS_IN_MODULO,
	NEW_BESIDE_OLD,
	WAITS_BEHIND_EQUAL,
	TAKES_A_ROLE_SHUT,
	OUT_IN_MODULO_SHUT,
	CUT_UNSEEN,
	FAULTS,
};

static const char *const planted[FAULTS] = {
	[OTHER_END] = "taken ends by the end it was taken from alone",
	[SAYS_D] = "a preference that was taken is not to be preempted",
	[ASKS_AGAIN] = "what is configured is given up at each look",
	[OTHER_ALGORITHM] = "a node that says another algorithm is in charge",
	[FLAP_UNSEEN] = "a withdrawal leaves what is said as it was",
	[MOVE_UNSEEN] = "a route that went for another RD is no return",
	[NOT_AWAITED] = "the first routes of the others are not awaited",
	[PORT_AT_ONCE] = "a port that comes back waits for nothing",
	[COMMIT_WAITS] = "a commit takes a route back that has to know the others",
	[NEVER_ENDS] = "taken stays when the node in charge went",
	[COMMIT_UNSEEN] = "a commit does not end taken",
	[NO_D_NEEDED] = "a node that wants to be preempted is in charge",
	[WORSE_TOO] = "a preference is taken that would win anyway",
	[ONE_END] = "with ranges only the highest is looked at",
	[WITHHELD] = "the route is not out while a node waits",
	[WAITS_AS_IT_IS] = "a node that waits says what is configured",
	[WAITS_BEHIND_HIGH] = "a node that waits says 0 with the lowest preference too",
	[WAITS_TO_STAY] = "a node that waits is not to be preempted",
	[WAITS_ANYWAY] = "a node that waits stays out where it would win",
	[WAITS_ON_ITS_OWN] = "with ranges a node that knows nobody is out at once",
	[WAITS_IN_MODULO] = "a node waits though the preferences do not count",
	[NEW_BESIDE_OLD] = "a new route goes out while the roles of before stand",
	[WAITS_BEHIND_EQUAL] = "a node waits beside one that says the last preference too",
	[TAKES_A_ROLE_SHUT] = "a node whose ports may not open yet takes a role",
	[OUT_IN_MODULO_SHUT] = "the same where the preferences do not count",
	[CUT_UNSEEN] = "a node that nobody heard for a time still has its role",
};

static enum fault fault;
static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	failed |= !ok;
}

/* ------------------------------------------------------------------ */
/* the step by its table                                              */
/* ------------------------------------------------------------------ */

/* how a preference ranks at an end, D and the address behind it */
static int text_rank(uint16_t pref, bool lowest)
{
	return lowest ? -(int)pref : pref;
}

static bool text_before(const struct evpn_df_member *a, const struct evpn_df_member *b, bool lowest)
{
	const bool a_stays = a->say.caps & EVPN_DF_CAP_DONT_PREEMPT;
	const bool b_stays = b->say.caps & EVPN_DF_CAP_DONT_PREEMPT;

	if (a->say.pref != b->say.pref)
		return text_rank(a->say.pref, lowest) > text_rank(b->say.pref, lowest);
	if (a_stays != b_stays)
		return a_stays;
	return ipaddr_cmp(&a->originator, &b->originator) < 0;
}

static const struct evpn_df_member *text_best(const struct evpn_df_own_facts *facts, uint8_t alg,
					      bool lowest)
{
	const struct evpn_df_member *best = NULL;

	for (unsigned int i = 0; i < facts->count; i++)
		if ((facts->others[i].say.alg == alg || fault == OTHER_ALGORITHM) &&
		    (!best || text_before(&facts->others[i], best, lowest)))
			best = &facts->others[i];
	return best;
}

static struct evpn_df_say text_say(const struct evpn_df_own *own,
				   const struct evpn_df_own_conf *conf)
{
	const bool waits = own->state == EVPN_DF_OWN_WAITS;
	const bool taken = own->state == EVPN_DF_OWN_TAKEN || waits;
	const bool stays = conf->non_revertive && (!taken || (fault == SAYS_D && !waits) ||
						   (fault == WAITS_TO_STAY && waits));

	if (conf->alg != 2 && conf->alg != 3)
		return (struct evpn_df_say){ .alg = conf->alg };
	return (struct evpn_df_say){
		.alg = conf->alg,
		.pref = taken ? own->pref : conf->pref,
		.caps = stays ? EVPN_DF_CAP_DONT_PREEMPT : 0,
	};
}

/* The ends that decide for some EVI: the highest is the first. */
static bool text_end(const struct evpn_df_own_conf *conf, int lowest)
{
	if (conf->alg == 2)
		return !lowest || conf->both_ends;
	return conf->alg == 3 && lowest;
}

static struct evpn_df_own text_return(const struct evpn_df_own_conf *conf,
				      const struct evpn_df_own_facts *facts)
{
	const struct evpn_df_member *best;

	for (int lowest = 0; conf->non_revertive && lowest < 2; lowest++) {
		if (!text_end(conf, lowest) || (fault == ONE_END && lowest && conf->alg == 2))
			continue;
		best = text_best(facts, conf->alg, lowest);
		if (best && (best->say.caps & EVPN_DF_CAP_DONT_PREEMPT || fault == NO_D_NEEDED) &&
		    (text_rank(conf->pref, lowest) >= text_rank(best->say.pref, lowest) ||
		     fault == WORSE_TOO))
			return (struct evpn_df_own){ .state = EVPN_DF_OWN_TAKEN,
						     .pref = best->say.pref };
	}
	return (struct evpn_df_own){ .state = EVPN_DF_OWN_CONFIGURED };
}

/* Out with a preference that wins nowhere: its end has one, with both ends another node. */
static struct evpn_df_own text_waits(const struct evpn_df_own *was,
				     const struct evpn_df_own_conf *conf,
				     const struct evpn_df_own_facts *facts)
{
	struct evpn_df_own own = { .state = EVPN_DF_OWN_WAITS };
	const bool both = text_end(conf, 0) && text_end(conf, 1);
	struct evpn_df_member self = { .originator = facts->originator, .say.alg = conf->alg };
	const struct evpn_df_member *best;

	if (fault == WITHHELD)
		return (struct evpn_df_own){};
	if (fault == WAITS_AS_IT_IS)
		own.pref = conf->pref;
	else if (!both && conf->alg == 3 && fault != WAITS_BEHIND_HIGH)
		own.pref = 65535;
	if (fault == WAITS_AS_IT_IS || (fault == WAITS_ON_ITS_OWN && both && !facts->count))
		return own;
	if (!both) {
		best = text_best(facts, conf->alg, conf->alg == 3);
		self.say.pref = own.pref;
		if (best && text_before(&self, best, conf->alg == 3) &&
		    fault != WAITS_BEHIND_EQUAL && fault != WAITS_BEHIND_HIGH)
			own = (struct evpn_df_own){};
		return own;
	}
	/* the one it has comes first */
	for (int i = was->state == EVPN_DF_OWN_WAITS ? -1 : 0; i < (int)facts->count; i++) {
		own.pref = self.say.pref = i < 0 ? was->pref : facts->others[i].say.pref;
		if (!facts->count)
			break;
		if (fault == WAITS_ANYWAY ||
		    (!text_before(&self, text_best(facts, 2, false), false) &&
		     !text_before(&self, text_best(facts, 2, true), true)))
			return own;
	}
	return (struct evpn_df_own){};
}

/* All that are known say the same, and it is a preference. */
static bool text_counts(const struct evpn_df_own_conf *conf, const struct evpn_df_own_facts *facts)
{
	unsigned int same = 0;

	for (unsigned int i = 0; i < facts->count; i++)
		same += facts->others[i].say.alg == conf->alg;
	return same == facts->count && (conf->alg == 2 || conf->alg == 3);
}

static struct evpn_df_own by_the_text(const struct evpn_df_own *own,
				      const struct evpn_df_own_conf *conf,
				      const struct evpn_df_own_facts *facts)
{
	const struct evpn_df_own configured = { .state = EVPN_DF_OWN_CONFIGURED };
	const struct evpn_df_member *best;
	struct evpn_df_member self;

	if (!facts->may_be_out)
		return (struct evpn_df_own){};
	if (own->state == EVPN_DF_OWN_AWAY && conf->non_revertive && facts->old_stands &&
	    fault != NEW_BESIDE_OLD)
		return (struct evpn_df_own){};
	if (fault == COMMIT_WAITS && conf->non_revertive && !facts->knows_others &&
	    own->state != EVPN_DF_OWN_AWAY && own->state != EVPN_DF_OWN_WAITS)
		return (struct evpn_df_own){};
	if (own->state == EVPN_DF_OWN_AWAY || own->state == EVPN_DF_OWN_WAITS ||
	    (conf->single_active && facts->cut && fault != CUT_UNSEEN)) {
		const bool shut = conf->single_active && fault != TAKES_A_ROLE_SHUT;

		if ((conf->non_revertive || shut) && !facts->knows_others &&
		    (text_counts(conf, facts) || fault == WAITS_IN_MODULO))
			return text_waits(own, conf, facts);
		if (shut && !facts->knows_others && fault != OUT_IN_MODULO_SHUT)
			return (struct evpn_df_own){};
		return text_return(conf, facts);
	}
	if (facts->conf_changed && fault != COMMIT_UNSEEN)
		return configured;
	if (own->state == EVPN_DF_OWN_CONFIGURED)
		return fault == ASKS_AGAIN ? text_return(conf, facts) : *own;

	self = (struct evpn_df_member){ .originator = facts->originator,
					.say = text_say(own, conf) };
	for (int lowest = 0; fault != NEVER_ENDS && lowest < 2; lowest++) {
		if (!text_end(conf, lowest))
			continue;
		/* from which end it took it the planted one knows by its own preference */
		if (fault == OTHER_END && conf->both_ends && (conf->pref < own->pref) != lowest)
			continue;
		best = text_best(facts, conf->alg, lowest);
		if (!best || text_before(&self, best, lowest))
			return configured;
	}
	return *own;
}

static bool by_text;

static struct evpn_df_own step(const struct evpn_df_own *own, const struct evpn_df_own_conf *conf,
			       const struct evpn_df_own_facts *facts)
{
	return by_text ? by_the_text(own, conf, facts) : evpn_df_own_step(own, conf, facts);
}

static struct evpn_df_say says(const struct evpn_df_own *own, const struct evpn_df_own_conf *conf)
{
	return by_text ? text_say(own, conf) : evpn_df_own_say(own, conf);
}

static bool same_own(const struct evpn_df_own *a, const struct evpn_df_own *b)
{
	return a->state == b->state && a->pref == b->pref;
}

static struct ipaddr addresses[3];

/* ------------------------------------------------------------------ */
/* one step: every state by every fact                                */
/* ------------------------------------------------------------------ */

/*
 * A node of a single-active segment is elected by its ES route only when its ports may
 * open: a node beside it that goes by the election alone closes as soon as it hears.
 */
static bool role_right(const struct evpn_df_own *was, const struct evpn_df_own *now,
		       const struct evpn_df_own_conf *conf, const struct evpn_df_own_facts *facts)
{
	const bool begins = was->state == EVPN_DF_OWN_AWAY || was->state == EVPN_DF_OWN_WAITS ||
			    facts->cut;

	if (!conf->single_active || !begins || facts->knows_others)
		return true;
	return now->state == EVPN_DF_OWN_AWAY ||
	       (now->state == EVPN_DF_OWN_WAITS && text_counts(conf, facts));
}

/* The function is the table, for every state, setting and say of two others. */
static bool every_step(void)
{
	/* the ends, and with the one beside it all that lie between */
	static const uint16_t prefs[] = { 0, 200, 65535 };
	static const uint8_t algs[] = { 0, 1, 2, 3 };
	struct evpn_df_member others[2];
	struct evpn_df_own_conf conf;
	struct evpn_df_own_facts facts;
	struct evpn_df_own own, one, two;
	struct evpn_df_say say_one, say_two;

	/* n has one digit for each of them */
	for (unsigned int n = 0; n < 3 * 8 * 4 * 3 * 2 * 2 * 2 * 2 * 2 * 2 * 3 * 13 * 13; n++) {
		unsigned int r = n;
		unsigned int state;

		/* what it adds goes by the algorithm of each: a few says of the last one do */
		if (r % 3 && n / (3 * 8 * 4 * 3 * 2 * 2 * 2 * 2 * 2 * 2 * 3 * 13) % 6 > 1)
			continue;
		/* sessions come and go in all-active too, and change nothing there */
		conf.single_active = r % 3 != 0;
		facts.cut = r % 3 == 2;
		r /= 3;
		state = r % 8;
		r /= 8;
		conf.alg = algs[r % 4];
		r /= 4;
		conf.pref = prefs[r % 3];
		r /= 3;
		conf.non_revertive = r % 2;
		r /= 2;
		conf.both_ends = r % 2;
		r /= 2;
		facts.may_be_out = r % 2;
		r /= 2;
		facts.conf_changed = r % 2;
		r /= 2;
		facts.knows_others = r % 2;
		r /= 2;
		facts.old_stands = r % 2;
		r /= 2;
		/* below, between and above the others */
		facts.originator = addresses[r % 3];
		others[0].originator = addresses[r % 3 == 0];
		others[1].originator = addresses[r % 3 == 2 ? 1 : 2];
		r /= 3;
		facts.count = 0;
		facts.others = others;
		for (int i = 0; i < 2; i++, r /= 13) {
			const unsigned int say = r % 13;

			if (!say)
				continue;
			others[facts.count].originator = others[i].originator;
			others[facts.count++].say = (struct evpn_df_say){
				.alg = (say - 1) / 6 ? 3 : 2,
				.pref = prefs[(say - 1) % 3],
				.caps = (say - 1) / 3 % 2 ? EVPN_DF_CAP_DONT_PREEMPT : 0,
			};
		}
		own = (struct evpn_df_own){
			.state = state == 0   ? EVPN_DF_OWN_AWAY
				 : state == 1 ? EVPN_DF_OWN_CONFIGURED
				 : state < 5  ? EVPN_DF_OWN_TAKEN
					      : EVPN_DF_OWN_WAITS,
		};
		if (state >= 2)
			own.pref = prefs[(state - 2) % 3];

		one = evpn_df_own_step(&own, &conf, &facts);
		two = by_the_text(&own, &conf, &facts);
		if (!same_own(&one, &two) || !role_right(&own, &one, &conf, &facts))
			return false;
		say_one = evpn_df_own_say(&one, &conf);
		say_two = text_say(&two, &conf);
		if (say_one.alg != say_two.alg || say_one.caps != say_two.caps ||
		    say_one.pref != say_two.pref)
			return false;
		facts.conf_changed = false;
		two = evpn_df_own_step(&one, &conf, &facts);
		if (!same_own(&one, &two))
			return false;
	}
	return true;
}

/* ------------------------------------------------------------------ */
/* the walk                                                           */
/* ------------------------------------------------------------------ */

#define NODES 3

enum way {
	/* nothing is there, or nothing is under way */
	NOTHING,
	WITHDRAWN,
	ROUTE,
};

/* without a gap, so that two of them can be compared as memory */
struct said {
	uint16_t pref;
	uint8_t way;
	uint8_t alg;
	uint16_t stays;
};

struct node {
	uint8_t runs;
	uint8_t up;
	uint8_t rd;
	/* the first routes of all others are here */
	uint8_t first;
	/*
	 * it came back, and the time it waits is not over. The routes that were under way
	 * to it at that moment, a bit for each node, arrive within that time
	 */
	uint8_t waits;
	uint8_t awaited;
	uint8_t state;
	uint8_t alg;
	uint16_t taken;
	uint16_t pref;
	uint8_t non_revertive;
	/*
	 * bgpd restarted gracefully, and until the first routes are here zebra goes on with
	 * the roles of before. The others go by the route that is in own
	 */
	uint8_t goes_on;
	uint8_t none;
	/* how often its route changed since the last event */
	uint8_t sent;
	struct said own;
	struct said heard[NODES];
};

struct world {
	struct node node[NODES];
	/* the newest route from one to the other: it takes the place of an older one */
	struct said under_way[NODES][NODES];
	/* events that may still come */
	uint8_t events;
	/* a return from rest is being served: who forwarded before it, else 0xff */
	uint8_t before[2];
	/* a node restarts gracefully, and nothing else happened: who forwards on, else 0xff */
	uint8_t stays[2];
	/* who came back while the best of the others wanted to stay, else 0xff */
	uint8_t returned[2];
	/* fills the gap */
	uint8_t none;
};

struct shape {
	unsigned int nodes;
	/* the last node says modulo, or the last preference of the end and may be preempted */
	bool modulo, last;
	bool ranges;
	/* events of the settings too */
	bool commits;
};

static struct shape shape;
/* each step twice, bounded messages */
static bool sound;

/* The forwarder for an EVI outside of the ranges or in one, by what node i has. */
static uint8_t forwarder(const struct world *world, unsigned int i, bool range)
{
	const struct node *node = &world->node[i];
	struct evpn_df_member members[NODES];
	struct evpn_df_answer answer;
	unsigned int who[NODES], count = 0;
	const esi_t esi = {};

	for (unsigned int j = 0; j < shape.nodes; j++) {
		const struct said *said = i == j ? &node->own : &node->heard[j];

		if (said->way != ROUTE)
			continue;
		who[count] = j;
		members[count++] = (struct evpn_df_member){
			.originator = addresses[j],
			.say = { .alg = said->alg,
				 .pref = said->pref,
				 .caps = said->stays ? EVPN_DF_CAP_DONT_PREEMPT : 0 },
		};
	}
	evpn_df_elect(members, count, &esi, 0, range, &answer);
	return answer.forwarder == EVPN_DF_NONE ? 0xff : who[answer.forwarder];
}

static void goes_out(struct world *world, unsigned int i, struct said said)
{
	world->node[i].own = said;
	/*
	 * A port that goes and comes sends the end of the old route, the one that waits, the
	 * one that it takes, and its own when that one is gone. The one that waits
	 * can go, where it would take a role, and be back.
	 */
	sound &= ++world->node[i].sent <= 6;
	for (unsigned int j = 0; j < shape.nodes; j++)
		if (j != i && world->node[j].runs) {
			/* one that takes the place of another may arrive later than that one */
			world->node[j].awaited &= ~(1U << i);
			world->under_way[i][j] = said;
		}
}

/* One look at the segment on node i, as the pass has it. */
static void look(struct world *world, unsigned int i, bool changed)
{
	struct node *node = &world->node[i];
	struct evpn_df_member others[NODES];
	const struct evpn_df_own_conf conf = {
		.alg = node->alg,
		.pref = node->pref,
		.non_revertive = node->non_revertive,
		.both_ends = shape.ranges,
	};
	struct evpn_df_own_facts facts = {
		.may_be_out = node->runs && node->up && node->rd,
		.knows_others = (node->first || fault == NOT_AWAITED) &&
				(!node->waits || fault == PORT_AT_ONCE),
		.conf_changed = changed,
		.old_stands = node->goes_on,
		.originator = addresses[i],
		.others = others,
	};
	struct evpn_df_own own = { .state = node->state, .pref = node->taken }, again;
	struct said said = { .way = WITHDRAWN };
	struct evpn_df_say say;

	for (unsigned int j = 0; j < shape.nodes; j++)
		if (node->heard[j].way == ROUTE)
			others[facts.count++] = (struct evpn_df_member){
				.originator = addresses[j],
				.say = { .alg = node->heard[j].alg,
					 .pref = node->heard[j].pref,
					 .caps = node->heard[j].stays ? EVPN_DF_CAP_DONT_PREEMPT
								      : 0 },
			};
	own = step(&own, &conf, &facts);
	facts.conf_changed = false;
	again = step(&own, &conf, &facts);
	sound &= same_own(&own, &again);
	node->state = own.state;
	node->taken = own.pref;
	if (own.state != EVPN_DF_OWN_AWAY) {
		say = says(&own, &conf);
		said = (struct said){ .way = ROUTE,
				      .alg = say.alg,
				      .pref = say.pref,
				      .stays = !!(say.caps & EVPN_DF_CAP_DONT_PREEMPT) };
	}
	/* the old one stands for as long as nothing is said */
	if (said.way == WITHDRAWN && node->goes_on)
		return;
	if (!memcmp(&said, &node->own, sizeof(said)) ||
	    (said.way == WITHDRAWN && node->own.way != ROUTE))
		return;
	goes_out(world, i, said);
}

/*
 * Whether a preference takes no role from those that are known: the last one of its end, or
 * with both ends one that is said. With one end a node that knows nobody has the last one.
 */
static bool could_wait(const struct world *world, unsigned int i)
{
	const struct node *node = &world->node[i];
	struct world asked = *world;
	bool alone = true;

	for (unsigned int j = 0; j < shape.nodes; j++) {
		if (node->heard[j].way != ROUTE)
			continue;
		alone = false;
		asked.node[i].own = node->heard[j];
		asked.node[i].own.stays = 0;
		if (!shape.ranges)
			asked.node[i].own.pref = node->alg == EVPN_DF_ALG_LOWEST ? 65535 : 0;
		if (forwarder(&asked, i, false) != i && forwarder(&asked, i, true) != i)
			return true;
	}
	return alone && !shape.ranges;
}

/* A route is under way to node i. */
static bool to_come(const struct world *world, unsigned int i)
{
	for (unsigned int j = 0; j < shape.nodes; j++)
		if (world->under_way[j][i].way)
			return true;
	return false;
}

/* A node whose port is open is known, and one that waits takes no role. */
static bool known(const struct world *world)
{
	for (unsigned int i = 0; i < shape.nodes; i++) {
		const struct node *node = &world->node[i];

		/* while its zebra forwards on nobody is given its role */
		for (int range = 0; node->goes_on && range <= shape.ranges; range++)
			for (unsigned int j = 0; j < shape.nodes; j++)
				if (j != i && world->node[j].runs && world->stays[range] != 0xff &&
				    forwarder(world, j, range) != world->stays[range])
					return false;
		if (node->runs && node->up && node->rd && node->own.way != ROUTE &&
		    could_wait(world, i))
			return false;
		/*
		 * All that is on its way to it is here, and what it says is there: another
		 * node with another algorithm is not known before its route is
		 */
		for (unsigned int j = 0; !to_come(world, i) && j < shape.nodes; j++)
			for (int range = 0; range <= shape.ranges; range++)
				if (j != i && node->state == EVPN_DF_OWN_WAITS &&
				    world->node[j].own.way == ROUTE &&
				    world->node[j].state != EVPN_DF_OWN_WAITS &&
				    !to_come(world, j) && forwarder(world, j, range) == i)
					return false;
	}
	return true;
}

static bool at_rest(const struct world *world)
{
	for (unsigned int i = 0; i < shape.nodes; i++) {
		if (world->node[i].runs && (!world->node[i].first || world->node[i].waits))
			return false;
		for (unsigned int j = 0; j < shape.nodes; j++)
			if (world->under_way[i][j].way)
				return false;
	}
	return true;
}

/* What holds when nothing is under way. */
static bool rest_right(const struct world *world)
{
	bool one = true, member = false, configured = false, stay = true;
	uint8_t alg = 0xff;

	for (unsigned int i = 0; i < shape.nodes; i++) {
		if (world->node[i].own.way != ROUTE)
			continue;
		member = true;
		configured |= world->node[i].state == EVPN_DF_OWN_CONFIGURED;
		stay &= world->node[i].non_revertive;
		one &= alg == 0xff || alg == world->node[i].alg;
		alg = world->node[i].alg;
	}
	if (!member)
		return true;
	/* somebody says its own, so a node is in charge */
	if (one && !configured)
		return false;
	for (int range = 0; range <= shape.ranges; range++) {
		uint8_t all = 0xff;

		for (unsigned int i = 0; i < shape.nodes; i++) {
			const uint8_t by_it = forwarder(world, i, range);

			if (world->node[i].own.way != ROUTE)
				continue;
			if (by_it == 0xff || (all != 0xff && by_it != all))
				return false;
			all = by_it;
		}
		/* one that came back has taken the role from nobody who wants to stay */
		if (one && stay && world->returned[range] != 0xff && world->returned[range] == all)
			return false;
		/* a return has moved nothing */
		if (one && stay && world->before[range] != 0xff && world->before[range] != all)
			return false;
	}
	return true;
}

/* The worlds that were seen, by their octets. */
#define SEEN_BITS 20
static struct world *seen;
static uint8_t *used;
static unsigned int seen_count, *stack, stacked, limit;

static void see_none(void)
{
	memset(used, 0, 1U << SEEN_BITS);
	seen_count = 0;
}

static bool see(const struct world *world)
{
	const uint8_t *octet = (const uint8_t *)world;
	uint32_t at = 2166136261U;

	for (size_t i = 0; i < sizeof(*world); i++)
		at = (at ^ octet[i]) * 16777619U;
	for (at ^= at >> 15;; at++) {
		at &= (1U << SEEN_BITS) - 1;
		if (!used[at])
			break;
		if (!memcmp(&seen[at], world, sizeof(*world)))
			return true;
	}
	if (seen_count == limit)
		return false;
	used[at] = 1;
	seen[at] = *world;
	seen_count++;
	stack[stacked++] = at;
	return true;
}

/* The routes that node i has from before, or gets anew, and those to it end. */
static void sessions_end(struct world *world, unsigned int i)
{
	for (unsigned int j = 0; j < shape.nodes; j++) {
		memset(&world->under_way[j][i], 0, sizeof(struct said));
		memset(&world->under_way[i][j], 0, sizeof(struct said));
		if (j != i && world->node[j].runs)
			world->under_way[i][j].way = WITHDRAWN;
	}
	memset(world->node[i].heard, 0, sizeof(world->node[i].heard));
	memset(&world->node[i].own, 0, sizeof(struct said));
	world->node[i].state = world->node[i].taken = 0;
	world->node[i].first = world->node[i].waits = world->node[i].awaited = 0;
	world->node[i].goes_on = 0;
}

/*
 * Who is the best of the others by what they said last, if it wants to stay, else 0xff.
 * While another one is on its way back nobody is: what that one takes over, or from whom,
 * is not known yet.
 */
static uint8_t in_charge(const struct world *world, unsigned int i, bool range)
{
	struct world others = *world;
	uint8_t best;

	for (unsigned int j = 0; j < shape.nodes; j++) {
		if (j != i && (world->node[j].waits || world->node[j].goes_on ||
			       world->node[j].state == EVPN_DF_OWN_WAITS))
			return 0xff;
		others.node[i].heard[j] = world->node[j].own;
	}
	memset(&others.node[i].own, 0, sizeof(struct said));
	best = forwarder(&others, i, range);
	return best != 0xff && world->node[best].own.stays ? best : 0xff;
}

/* The ES route of node i could be out again. What is under way to it arrives while it waits. */
static void comes_back(struct world *world, unsigned int i)
{
	struct node *node = &world->node[i];

	if (!node->runs || !node->up || !node->rd)
		return;
	node->waits = 1;
	node->awaited = 0;
	/* a start: its sessions are not up yet, so nothing of theirs has a time */
	for (unsigned int j = 0; node->first && j < shape.nodes; j++)
		if (world->under_way[j][i].way)
			node->awaited |= 1U << j;
	for (int range = 0; range <= shape.ranges; range++)
		world->returned[range] = in_charge(world, i, range) == 0xff ? 0xff : i;
}

/* It is no more: so is the wait. unseen: the state is not told. */
static void goes_away(struct world *world, unsigned int i, bool unseen)
{
	struct node *node = &world->node[i];

	node->waits = node->awaited = node->goes_on = 0;
	if (!unseen)
		look(world, i, false);
	else if (node->own.way == ROUTE)
		goes_out(world, i, (struct said){ .way = WITHDRAWN });
}

enum happening {
	PORT_DOWN,
	PORT_UP,
	PORT_FLAPS,
	/* its RD is another one, or its address: the old route goes, the new one comes later */
	RD_GONE,
	RD_BACK,
	NODE_GONE,
	NODE_BACK,
	/* bgpd alone, gracefully: the routes to the others stand until it says its own */
	RESTART,
	PREFERENCE_1,
	PREFERENCE_2,
	PREFERENCE_3,
	NON_REVERTIVE,
	ALGORITHM,
	HAPPENINGS,
};

/* False: it cannot happen to node i now. */
static bool happens(struct world *world, unsigned int i, enum happening what)
{
	struct node *node = &world->node[i];
	const bool rest = at_rest(world);
	bool changed = false;

	if (what >= PREFERENCE_1 && !shape.commits)
		return false;
	for (int range = 0; range < 2; range++) {
		const uint8_t before = rest && node->runs && range <= shape.ranges
					       ? forwarder(world, i, range)
					       : 0xff;
		world->before[range] = world->returned[range] = 0xff;
		/*
		 * Its own role goes with a port that flaps. With ranges the others can move
		 * too when it goes: one that took its preference says its own again.
		 */
		if (rest && (what == PORT_UP || what == RD_BACK ||
			     (what == PORT_FLAPS && before != i && !shape.ranges)))
			world->before[range] = before;
		if (rest && what == NODE_BACK && range <= shape.ranges)
			world->before[range] = forwarder(world, (i + 1) % shape.nodes, range);
	}
	/* one that does not run knows no forwarder */
	if (what == NODE_BACK && !world->node[(i + 1) % shape.nodes].runs)
		world->before[0] = world->before[1] = 0xff;
	world->stays[0] = world->stays[1] = 0xff;
	for (unsigned int j = 0; j < shape.nodes; j++)
		world->node[j].sent = 0;

	switch (what) {
	case PORT_DOWN:
	case PORT_FLAPS:
		if (!node->runs || !node->up)
			return false;
		node->up = 0;
		goes_away(world, i, fault == FLAP_UNSEEN);
		if (what == PORT_DOWN)
			return true;
		node->up = 1;
		break;
	case PORT_UP:
		if (!node->runs || node->up)
			return false;
		node->up = 1;
		break;
	case RD_GONE:
		if (!node->runs || !node->rd)
			return false;
		node->rd = 0;
		goes_away(world, i, fault == MOVE_UNSEEN);
		return true;
	case RD_BACK:
		if (!node->runs || node->rd)
			return false;
		node->rd = 1;
		break;
	case NODE_GONE:
		if (!node->runs)
			return false;
		sessions_end(world, i);
		node->runs = 0;
		return true;
	case NODE_BACK:
		if (node->runs)
			return false;
		node->runs = 1;
		for (unsigned int j = 0; j < shape.nodes; j++)
			if (j != i && world->node[j].runs && world->node[j].own.way == ROUTE)
				world->under_way[j][i] = world->node[j].own;
		break;
	case RESTART:
		/* only what the others have for sure */
		if (!node->runs || node->goes_on || node->own.way != ROUTE)
			return false;
		for (unsigned int j = 0; j < shape.nodes; j++)
			if (world->under_way[i][j].way)
				return false;
		for (int range = 0; rest && range <= shape.ranges; range++)
			world->stays[range] = forwarder(world, i, range);
		node->goes_on = node->waits = 1;
		node->state = node->taken = node->first = node->awaited = 0;
		memset(node->heard, 0, sizeof(node->heard));
		for (unsigned int j = 0; j < shape.nodes; j++)
			if (j != i && world->node[j].runs && world->node[j].own.way == ROUTE)
				world->under_way[j][i] = world->node[j].own;
		look(world, i, false);
		return true;
	case PREFERENCE_1:
	case PREFERENCE_2:
	case PREFERENCE_3:
		if (node->pref == (what - PREFERENCE_1 + 1) * 100)
			return false;
		node->pref = (what - PREFERENCE_1 + 1) * 100;
		changed = true;
		break;
	case NON_REVERTIVE:
		if (node->alg != 2 && node->alg != 3)
			return false;
		node->non_revertive = !node->non_revertive;
		changed = true;
		break;
	case ALGORITHM:
		/* to modulo and back, which has no preference to keep */
		node->non_revertive = node->alg == 0;
		node->alg = node->alg ? 0 : 2;
		changed = true;
		break;
	case HAPPENINGS:
		return false;
	}
	if (!changed)
		comes_back(world, i);
	look(world, i, changed);
	return true;
}

/* A route arrives, the first ones have, or node to has waited long enough. False: none does. */
static bool arrives(struct world *world, unsigned int from, unsigned int to)
{
	struct said *said = &world->under_way[from][to];

	if (from == to) {
		if (!world->node[to].runs)
			return false;
		if (world->node[to].waits && !world->node[to].awaited) {
			world->node[to].waits = 0;
		} else {
			if (world->node[to].first)
				return false;
			for (unsigned int i = 0; i < shape.nodes; i++)
				if (world->under_way[i][to].way)
					return false;
			world->node[to].first = 1;
			world->node[to].goes_on = 0;
		}
	} else {
		if (!said->way)
			return false;
		world->node[to].awaited &= ~(1U << from);
		world->node[to].heard[from] = *said;
		if (said->way == WITHDRAWN)
			memset(&world->node[to].heard[from], 0, sizeof(*said));
		memset(said, 0, sizeof(*said));
	}
	look(world, to, false);
	return true;
}

/*
 * Everything that can follow start, with up to two more events. False: a rule does not hold. What
 * follows a world that was seen behind another start of the shape was looked at there.
 */
static bool walk(const struct world *start)
{
	bool right = true;

	if (seen_count > limit / 2)
		see_none();
	stacked = 0;
	sound = true;
	right = see(start);
	while (right && stacked) {
		const struct world world = seen[stack[--stacked]];
		struct world next;

		if (!known(&world) || (at_rest(&world) && !rest_right(&world)))
			return false;
		for (unsigned int i = 0; right && i < shape.nodes; i++) {
			for (unsigned int j = 0; right && j < shape.nodes; j++) {
				memcpy(&next, &world, sizeof(next));
				if (arrives(&next, i, j))
					right = see(&next);
			}
			for (enum happening what = 0; right && world.events && what < HAPPENINGS;
			     what++) {
				memcpy(&next, &world, sizeof(next));
				next.events--;
				if (happens(&next, i, what))
					right = see(&next);
			}
		}
		right &= sound;
	}
	if (seen_count == limit)
		printf("(too many worlds) ");
	return right;
}

/* Let all that is under way arrive, in one order. */
static void settle(struct world *world)
{
	for (bool more = true; more;) {
		more = false;
		for (unsigned int i = 0; i < shape.nodes; i++)
			for (unsigned int j = 0; j < shape.nodes; j++)
				more |= arrives(world, i, j);
	}
}

/*
 * Every start: the nodes come one behind the other, in every order, with every
 * preference of three. Most of them are non-revertive.
 */
static bool every_start_of(struct shape of, uint8_t alg, unsigned int events)
{
	static const uint8_t orders[6][NODES] = {
		{ 0, 1, 2 }, { 1, 0, 2 }, { 0, 2, 1 }, { 1, 2, 0 }, { 2, 0, 1 }, { 2, 1, 0 },
	};
	const unsigned int nodes = of.nodes;
	/* that of a last node of its own kind is given */
	const unsigned int prefs = nodes == 2 || of.modulo || of.last ? 9 : 27;

	shape = of;
	see_none();
	for (unsigned int n = 0; n < prefs; n++)
		for (unsigned int order = 0; order < (nodes == 2 ? 2 : 6); order++)
			/* all are non-revertive, or all but one, or none */
			for (unsigned int apart = 0; apart <= nodes + 1; apart++) {
				struct world world;

				memset(&world, 0, sizeof(world));
				world.before[0] = world.before[1] = 0xff;
				world.returned[0] = world.returned[1] = 0xff;
				for (unsigned int i = 0, r = n; i < nodes; i++, r /= 3) {
					world.node[i].up = world.node[i].rd = 1;
					world.node[i].alg = alg;
					world.node[i].pref = (r % 3 + 1) * 100;
					world.node[i].non_revertive = apart <= nodes &&
								      apart != i + 1;
				}
				if (of.modulo || of.last)
					world.node[nodes - 1].non_revertive = 0;
				if (of.modulo)
					world.node[nodes - 1].alg = 0;
				if (of.last)
					world.node[nodes - 1].pref = alg == EVPN_DF_ALG_LOWEST
									     ? 65535
									     : 0;
				for (unsigned int i = 0; i < nodes; i++) {
					happens(&world, orders[order][i], NODE_BACK);
					settle(&world);
				}
				world.events = events;
				world.before[0] = world.before[1] = 0xff;
				world.returned[0] = world.returned[1] = 0xff;
				if (!walk(&world))
					return false;
			}
	return true;
}

static bool every_start(unsigned int nodes, uint8_t alg, bool ranges, bool commits,
			unsigned int events)
{
	return every_start_of((struct shape){ .nodes = nodes, .ranges = ranges, .commits = commits },
			      alg, events);
}

/* A node that says the last preference, or modulo, beside one and beside two that return. */
static bool one_apart(bool modulo)
{
	for (unsigned int nodes = 2; nodes <= 3; nodes++)
		for (uint8_t alg = EVPN_DF_ALG_HIGHEST; alg <= EVPN_DF_ALG_LOWEST; alg++)
			for (int ranges = 0; ranges < 2; ranges++) {
				const struct shape of = {
					.nodes = nodes,
					.ranges = ranges,
					.modulo = modulo,
					.last = !modulo,
				};

				if (ranges && alg == EVPN_DF_ALG_LOWEST)
					continue;
				if (!every_start_of(of, alg, 2))
					return false;
			}
	return true;
}

static bool two_nodes(void)
{
	return every_start(2, EVPN_DF_ALG_HIGHEST, false, true, 2) &&
	       every_start(2, EVPN_DF_ALG_LOWEST, false, true, 2) &&
	       every_start(2, EVPN_DF_ALG_HIGHEST, true, true, 2);
}

static bool three_nodes(unsigned int events)
{
	return every_start(3, EVPN_DF_ALG_HIGHEST, false, events < 2, events) &&
	       every_start(3, EVPN_DF_ALG_HIGHEST, true, events < 2, events) &&
	       every_start(3, EVPN_DF_ALG_LOWEST, false, events < 2, events);
}

int main(int argc, char **argv)
{
	limit = (1U << SEEN_BITS) / 2;
	seen = calloc(1U << SEEN_BITS, sizeof(*seen));
	used = calloc(1U << SEEN_BITS, 1);
	stack = calloc(1U << SEEN_BITS, sizeof(*stack));
	assert(seen && used && stack);
	str2ipaddr("10.0.0.1", &addresses[0]);
	str2ipaddr("192.0.2.1", &addresses[1]);
	str2ipaddr("2001:db8::1", &addresses[2]);

	check("every state by every fact", every_step());
	check("two nodes, two events", two_nodes());
	check("three nodes, one event", three_nodes(1));
	check("three nodes, two events", three_nodes(2));
	check("one that says the last preference", one_apart(false));
	check("one that says modulo", one_apart(true));

	by_text = true;
	check("the text", two_nodes() && three_nodes(1));
	for (fault = NO_FAULT + 1; fault < FAULTS; fault++) {
		/* the nodes of the walk have a segment with several forwarders */
		bool walked = fault >= TAKES_A_ROLE_SHUT ||
			      (two_nodes() && three_nodes(1) && one_apart(false) &&
			       one_apart(true) && three_nodes(2));

		if (walked && !every_step())
			printf("(by the step alone) ");
		printf("planted: ");
		check(planted[fault], !walked || !every_step());
	}
	free(stack);
	free(used);
	free(seen);
	return failed;
}
