// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Which router MAC a tunnel endpoint has, decided without I/O: in a tenant by
 * what the holders of its next hop say, and on a single VXLAN device, which has
 * one neighbor for each endpoint, by what the tenants there say.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_EVPN_NH_MAC_H
#define _ZEBRA_EVPN_NH_MAC_H

#include <stdbool.h>
#include <stdint.h>

#include "lib/prefix.h"
#include "lib/typesafe.h"
#include "lib/vrf.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ---- a tenant's next hop ---- */

PREDECL_HEAP(evpn_nh_naming);

/* What one holder of the next hop says */
struct evpn_nh_word {
	/* in evpn_nh_words.naming while it names a router MAC */
	struct evpn_nh_naming_item item;
	/* all zero: it names none, which says nothing against that of another one */
	struct ethaddr mac;
	/* the session that said it last, see rib_session_is_stale() */
	uint32_t session;
	/* evpn_nh_words.said when it became another one */
	uint64_t said;
};

/* What all holders say. A router MAC is there as long as one of them names it. */
struct evpn_nh_words {
	struct evpn_nh_naming_head naming[1];
	uint64_t said;
};

extern void evpn_nh_words_init(struct evpn_nh_words *words);
/* Each of its words has ended */
extern void evpn_nh_words_fini(struct evpn_nh_words *words);

/* A new word is all zero. The same said again is no news and overrides nobody. */
extern void evpn_nh_word_say(struct evpn_nh_words *words, struct evpn_nh_word *word,
			     const struct ethaddr *mac, uint32_t session);
extern void evpn_nh_word_end(struct evpn_nh_words *words, struct evpn_nh_word *word);

/* The one that counts: of the newest session, there the newest. NULL: no router MAC is named */
extern const struct evpn_nh_word *evpn_nh_words_first(const struct evpn_nh_words *words);

/* ---- the neighbor on a single VXLAN device ---- */

PREDECL_DLIST(svd_nh_claims);

/* A tenant's next hop that names a router MAC, and has the neighbor of its endpoint */
struct svd_nh_claim {
	struct svd_nh_claims_item item;
	vrf_id_t tenant;
	struct ethaddr mac;
	/* one that is down still has the neighbor, but not a say in its MAC */
	bool up;
	/* the log has it that this router MAC is not the neighbor's */
	bool told;
};

DECLARE_DLIST(svd_nh_claims, struct svd_nh_claim, item);

/*
 * The MAC of the neighbor that has now. The kernel has room for one: it stays while a
 * tenant that is up names it, so that nobody takes it from a tenant that works. Then
 * it is that of the first one that is up, by the number of its VRF. Without any it
 * stays too, routes in the kernel can go by it.
 */
extern struct ethaddr svd_nh_mac_wish(const struct svd_nh_claims_head *claims,
				      const struct ethaddr *now);

/* The tenant is up, and its router MAC is not the one that the neighbor has */
extern bool svd_nh_claim_loses(const struct svd_nh_claim *claim, const struct ethaddr *now);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_EVPN_NH_MAC_H */
