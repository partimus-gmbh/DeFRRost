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

/* With what it took this node is the best at an end: nobody is in charge there. */
static bool is_left(const struct evpn_df_own *own, const struct evpn_df_own_conf *conf,
		    const struct evpn_df_own_facts *facts)
{
	const struct evpn_df_say say = evpn_df_own_say(own, conf);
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

struct evpn_df_own evpn_df_own_step(const struct evpn_df_own *own,
				    const struct evpn_df_own_conf *conf,
				    const struct evpn_df_own_facts *facts)
{
	const struct evpn_df_own away = { .state = EVPN_DF_OWN_AWAY };
	const struct evpn_df_own configured = { .state = EVPN_DF_OWN_CONFIGURED };

	if (!facts->may_be_out)
		return away;

	switch (own->state) {
	case EVPN_DF_OWN_AWAY:
		return conf->non_revertive && !facts->knows_others ? away : comes_back(conf, facts);
	case EVPN_DF_OWN_CONFIGURED:
		return configured;
	case EVPN_DF_OWN_TAKEN:
		return facts->conf_changed || is_left(own, conf, facts) ? configured : *own;
	}
	return away;
}

struct evpn_df_say evpn_df_own_say(const struct evpn_df_own *own,
				   const struct evpn_df_own_conf *conf)
{
	struct evpn_df_say say = { .alg = conf->alg };

	if (!has_preference(conf->alg))
		return say;
	if (own->state == EVPN_DF_OWN_TAKEN) {
		say.pref = own->pref;
		return say;
	}
	say.pref = conf->pref;
	if (conf->non_revertive)
		say.caps = EVPN_DF_CAP_DONT_PREEMPT;
	return say;
}
