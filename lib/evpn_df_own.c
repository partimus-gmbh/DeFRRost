// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/evpn_df_own.h"

static bool has_preference(uint8_t alg)
{
	return alg == EVPN_DF_ALG_HIGHEST || alg == EVPN_DF_ALG_LOWEST;
}

/* By preference, do not preempt and the lower address, as the election has it. */
static bool beats(const struct evpn_df_say *say, const struct ipaddr *address,
		  const struct evpn_df_say *other, const struct ipaddr *other_address, bool lowest)
{
	const uint16_t stays = say->caps & EVPN_DF_CAP_DONT_PREEMPT;

	if (say->pref != other->pref)
		return (say->pref < other->pref) == lowest;
	if (stays != (other->caps & EVPN_DF_CAP_DONT_PREEMPT))
		return stays;
	return ipaddr_cmp(address, other_address) < 0;
}

/* The best of the others that say alg, NULL: none does. */
static const struct evpn_df_member *best_other(const struct evpn_df_own_facts *facts, uint8_t alg,
					       bool lowest)
{
	const struct evpn_df_member *best = NULL, *member;

	for (unsigned int i = 0; i < facts->count; i++) {
		member = &facts->others[i];
		if (member->say.alg == alg &&
		    (!best || beats(&member->say, &member->originator, &best->say,
				    &best->originator, lowest)))
			best = member;
	}
	return best;
}

/* Take over from the node in charge at one end, if there is one that this node would beat. */
static bool take(struct evpn_df_own *own, const struct evpn_df_own_conf *conf,
		 const struct evpn_df_own_facts *facts, bool lowest)
{
	const struct evpn_df_member *best = best_other(facts, conf->alg, lowest);

	if (!best || !CHECK_FLAG(best->say.caps, EVPN_DF_CAP_DONT_PREEMPT))
		return false;
	if (conf->pref != best->say.pref && (conf->pref < best->say.pref) != lowest)
		return false;
	*own = (struct evpn_df_own){
		.state = EVPN_DF_OWN_TAKEN,
		.pref = best->say.pref,
	};
	return true;
}

/* Whether an end decides for some EVI. */
static bool end_counts(const struct evpn_df_own_conf *conf, bool lowest)
{
	return lowest ? conf->alg == EVPN_DF_ALG_LOWEST ||
				(conf->alg == EVPN_DF_ALG_HIGHEST && conf->both_ends)
		      : conf->alg == EVPN_DF_ALG_HIGHEST;
}

static struct evpn_df_own comes_back(const struct evpn_df_own_conf *conf,
				     const struct evpn_df_own_facts *facts)
{
	struct evpn_df_own own = { .state = EVPN_DF_OWN_CONFIGURED };

	if (conf->non_revertive && !(end_counts(conf, false) && take(&own, conf, facts, false)) &&
	    end_counts(conf, true))
		(void)take(&own, conf, facts, true);
	return own;
}

/* With this preference, and free to be preempted, this node is the best at an end. */
static bool is_best(uint16_t pref, const struct evpn_df_own_conf *conf,
		    const struct evpn_df_own_facts *facts)
{
	const struct evpn_df_say say = { .alg = conf->alg, .pref = pref };
	const struct evpn_df_member *best;

	for (int lowest = 0; lowest < 2; lowest++) {
		if (!end_counts(conf, lowest))
			continue;
		best = best_other(facts, conf->alg, lowest);
		if (!best || beats(&say, &facts->originator, &best->say, &best->originator, lowest))
			return true;
	}
	return false;
}

/* The segment is elected by a preference, by all that is known. */
static bool preference_counts(const struct evpn_df_own_conf *conf,
			      const struct evpn_df_own_facts *facts)
{
	for (unsigned int i = 0; i < facts->count; i++)
		if (facts->others[i].say.alg != conf->alg)
			return false;
	return has_preference(conf->alg);
}

/*
 * Out, and behind another node at each end that counts. One end has a preference for that.
 * With both it is one that another node says, and stays while it is behind. Never one beside
 * it: two nodes that wait would go below each other step by step.
 */
static struct evpn_df_own waits(const struct evpn_df_own *was, const struct evpn_df_own_conf *conf,
				const struct evpn_df_own_facts *facts)
{
	struct evpn_df_own own = { .state = EVPN_DF_OWN_WAITS };

	if (!end_counts(conf, true) || !end_counts(conf, false)) {
		own.pref = end_counts(conf, true) ? UINT16_MAX : 0;
		if (facts->count && is_best(own.pref, conf, facts))
			own = (struct evpn_df_own){};
		return own;
	}
	if (was->state == EVPN_DF_OWN_WAITS && !is_best(was->pref, conf, facts))
		return *was;
	for (unsigned int i = 0; i < facts->count; i++) {
		own.pref = facts->others[i].say.pref;
		if (!is_best(own.pref, conf, facts))
			return own;
	}
	return (struct evpn_df_own){};
}

/* It is back, or its wait goes on. */
static struct evpn_df_own returns(const struct evpn_df_own *was,
				  const struct evpn_df_own_conf *conf,
				  const struct evpn_df_own_facts *facts)
{
	if (facts->knows_others || (!conf->non_revertive && !conf->single_active))
		return comes_back(conf, facts);
	/*
	 * Without an election by the preference any route takes a role. That is no matter where
	 * the wait is for a preference alone
	 */
	if (preference_counts(conf, facts))
		return waits(was, conf, facts);
	return conf->single_active ? (struct evpn_df_own){} : comes_back(conf, facts);
}

struct evpn_df_own evpn_df_own_step(const struct evpn_df_own *own,
				    const struct evpn_df_own_conf *conf,
				    const struct evpn_df_own_facts *facts)
{
	const struct evpn_df_own away = { .state = EVPN_DF_OWN_AWAY };
	const struct evpn_df_own configured = { .state = EVPN_DF_OWN_CONFIGURED };

	if (!facts->may_be_out)
		return away;

	if (conf->single_active && facts->cut && own->state != EVPN_DF_OWN_AWAY)
		return returns(own, conf, facts);

	switch (own->state) {
	case EVPN_DF_OWN_AWAY:
		if (conf->non_revertive && facts->old_stands)
			return away;
		fallthrough;
	case EVPN_DF_OWN_WAITS:
		return returns(own, conf, facts);
	case EVPN_DF_OWN_CONFIGURED:
		return configured;
	case EVPN_DF_OWN_TAKEN:
		return facts->conf_changed || is_best(own->pref, conf, facts) ? configured : *own;
	}
	return away;
}

struct evpn_df_say evpn_df_own_say(const struct evpn_df_own *own,
				   const struct evpn_df_own_conf *conf)
{
	struct evpn_df_say say = { .alg = conf->alg };

	if (!has_preference(conf->alg))
		return say;
	if (own->state == EVPN_DF_OWN_TAKEN || own->state == EVPN_DF_OWN_WAITS) {
		say.pref = own->pref;
		return say;
	}
	say.pref = conf->pref;
	if (conf->non_revertive)
		say.caps = EVPN_DF_CAP_DONT_PREEMPT;
	return say;
}
