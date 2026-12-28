// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Which router MAC a tunnel endpoint has, decided without I/O.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "zebra/zebra_evpn_nh_mac.h"

/* The first one counts */
static int word_cmp(const struct evpn_nh_word *a, const struct evpn_nh_word *b)
{
	return numcmp(b->session, a->session) ?: numcmp(b->said, a->said);
}

DECLARE_HEAP(evpn_nh_naming, struct evpn_nh_word, item, word_cmp);

void evpn_nh_words_init(struct evpn_nh_words *words)
{
	evpn_nh_naming_init(words->naming);
	words->said = 0;
}

void evpn_nh_words_fini(struct evpn_nh_words *words)
{
	evpn_nh_naming_fini(words->naming);
}

void evpn_nh_word_end(struct evpn_nh_words *words, struct evpn_nh_word *word)
{
	if (!is_zero_mac(&word->mac))
		evpn_nh_naming_del(words->naming, word);
	word->mac = (struct ethaddr){};
}

void evpn_nh_word_say(struct evpn_nh_words *words, struct evpn_nh_word *word,
		      const struct ethaddr *mac, uint32_t session)
{
	const bool same = !memcmp(&word->mac, mac, ETH_ALEN);

	if (same && word->session == session)
		return;
	/* its place in the heap is by what changes here */
	evpn_nh_word_end(words, word);
	word->session = session;
	if (!same)
		word->said = ++words->said;
	word->mac = *mac;
	if (!is_zero_mac(mac))
		evpn_nh_naming_add(words->naming, word);
}

const struct evpn_nh_word *evpn_nh_words_first(const struct evpn_nh_words *words)
{
	return evpn_nh_naming_const_first(words->naming);
}

struct ethaddr svd_nh_mac_wish(const struct svd_nh_claims_head *claims, const struct ethaddr *now)
{
	const struct svd_nh_claim *claim, *first = NULL;

	frr_each (svd_nh_claims_const, claims, claim) {
		if (!claim->up)
			continue;
		if (!memcmp(&claim->mac, now, ETH_ALEN))
			return *now;
		if (!first || claim->tenant < first->tenant)
			first = claim;
	}
	return first ? first->mac : *now;
}

bool svd_nh_claim_loses(const struct svd_nh_claim *claim, const struct ethaddr *now)
{
	return claim->up && memcmp(&claim->mac, now, ETH_ALEN);
}
