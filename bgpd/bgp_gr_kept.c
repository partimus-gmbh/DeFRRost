// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Whether zebra kept anything of an earlier bgpd, see bgp_gr_kept.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "frrevent.h"
#include "jhash.h"
#include "memory.h"
#include "typesafe.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_debug.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_fsm.h"
#include "bgpd/bgp_gr_kept.h"
#include "bgpd/bgp_gr_words.h"

DEFINE_MTYPE_STATIC(BGPD, BGP_GR_KEPT, "BGP graceful restart kept VRF");

bool bgp_gr_told_awaited(const struct bgp_gr_told_state *state)
{
	return state->waits;
}

/* What the sessions waited for is there, or nobody waits for it any more. */
static void wait_ends(struct bgp_gr_told_state *state, struct bgp_gr_told_todo *todo)
{
	if (!state->waits)
		return;
	state->waits = false;
	todo->sessions_start = true;
}

struct bgp_gr_told_todo bgp_gr_told_step(struct bgp_gr_told_state *state,
					 enum bgp_gr_told_event event)
{
	struct bgp_gr_told_todo todo = {};

	switch (event) {
	case BGP_GR_TOLD_START:
		state->waits = true;
		todo.timer_starts = true;
		break;
	case BGP_GR_TOLD_START_ALONE:
		break;
	case BGP_GR_TOLD_MESSAGE:
		todo.word_begins = !state->begun;
		state->begun = true;
		break;
	case BGP_GR_TOLD_INVENTORY_LATE:
		/* the first one counts whenever it comes */
		if (state->told != BGP_GR_TOLD_NOT_YET) {
			state->begun = false;
			break;
		}
		fallthrough;
	case BGP_GR_TOLD_INVENTORY_OVER:
		state->told = state->begun ? BGP_GR_TOLD_WORD : BGP_GR_TOLD_NO_WORD;
		todo.word_counts = state->begun;
		state->begun = false;
		todo.timer_stops = state->waits;
		wait_ends(state, &todo);
		break;
	case BGP_GR_TOLD_LOST:
		/* what the next zebra has kept it says itself */
		state->begun = false;
		break;
	case BGP_GR_TOLD_TIME_OVER:
		wait_ends(state, &todo);
		break;
	case BGP_GR_TOLD_NEVENTS:
		break;
	}

	return todo;
}

bool bgp_gr_passes_on(const struct bgp_gr_kept_facts *facts)
{
	return facts->installs_nothing || facts->clients || (facts->evpn && !facts->evpn_domain);
}

bool bgp_gr_kept_nothing(const struct bgp_gr_kept_facts *facts)
{
	return facts->told == BGP_GR_TOLD_WORD && !facts->kept && !bgp_gr_passes_on(facts);
}

bool bgp_gr_forwarding_kept(bool restarts, bool configured, bool kept_nothing)
{
	return restarts && configured && !kept_nothing;
}

bool bgp_gr_forwarding_kept_long(bool restarts, bool kept_nothing)
{
	return !restarts || !kept_nothing;
}

/* ---- the word as it is now ---- */

PREDECL_HASH(kept_vrfs);

/* What zebra kept in a VRF: ZAPI_GR_KEPT_* */
struct kept_vrf {
	struct kept_vrfs_item item;
	vrf_id_t vrf_id;
	uint8_t families;
};

static int kept_vrf_cmp(const struct kept_vrf *a, const struct kept_vrf *b)
{
	return numcmp(a->vrf_id, b->vrf_id);
}

static uint32_t kept_vrf_hash(const struct kept_vrf *vrf)
{
	return jhash_1word(vrf->vrf_id, 0);
}

DECLARE_HASH(kept_vrfs, struct kept_vrf, item, kept_vrf_cmp, kept_vrf_hash);

struct kept_word {
	struct kept_vrfs_head vrfs;
	/* of all VRFs together: the EVPN state is in one of them */
	uint8_t families;
};

static struct {
	struct bgp_gr_told_state state;
	/* the one that counts, and the one whose end has not come */
	struct kept_word word, coming;
	struct event *t_wait;
} zebra_told = {
	.word.vrfs = INIT_HASH(zebra_told.word.vrfs),
	.coming.vrfs = INIT_HASH(zebra_told.coming.vrfs),
};

static void word_clear(struct kept_word *word)
{
	struct kept_vrf *vrf;

	while ((vrf = kept_vrfs_pop(&word->vrfs)))
		XFREE(MTYPE_BGP_GR_KEPT, vrf);
	word->families = 0;
}

static void word_add(struct kept_word *word, vrf_id_t vrf_id, uint8_t families)
{
	const struct kept_vrf ref = { .vrf_id = vrf_id };
	struct kept_vrf *vrf;

	word->families |= families;
	if (!families)
		return;
	vrf = kept_vrfs_find(&word->vrfs, &ref);
	if (!vrf) {
		vrf = XCALLOC(MTYPE_BGP_GR_KEPT, sizeof(*vrf));
		vrf->vrf_id = vrf_id;
		kept_vrfs_add(&word->vrfs, vrf);
	}
	vrf->families |= families;
}

static void word_takes_its_place(void)
{
	struct kept_vrf *vrf;

	word_clear(&zebra_told.word);
	while ((vrf = kept_vrfs_pop(&zebra_told.coming.vrfs)))
		kept_vrfs_add(&zebra_told.word.vrfs, vrf);
	zebra_told.word.families = zebra_told.coming.families;
	zebra_told.coming.families = 0;
}

/* The sessions that were not started because of the wait. */
static void sessions_start(void)
{
	struct listnode *node, *pnode;
	struct peer *peer;
	struct bgp *bgp;

	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp))
		for (ALL_LIST_ELEMENTS_RO(bgp->peer, pnode, peer))
			if (CHECK_FLAG(peer->flags, PEER_FLAG_GRACEFUL_RESTART) &&
			    peer->connection->status == Idle && !BGP_PEER_START_SUPPRESSED(peer) &&
			    peer_active(peer->connection) == BGP_PEER_ACTIVE)
				BGP_EVENT_ADD(peer->connection, BGP_Start);
}

static void told_event(enum bgp_gr_told_event event);

static void wait_over(struct event *event)
{
	if (BGP_DEBUG(graceful_restart, GRACEFUL_RESTART))
		zlog_debug(
			"Graceful restart: zebra has not said what it kept, the sessions start without that");
	told_event(BGP_GR_TOLD_TIME_OVER);
}

static void told_event(enum bgp_gr_told_event event)
{
	const struct bgp_gr_told_todo todo = bgp_gr_told_step(&zebra_told.state, event);

	if (todo.timer_starts)
		event_add_timer_msec(bm->master, wait_over, NULL, BGP_GR_KEPT_WAIT_MS,
				     &zebra_told.t_wait);
	if (todo.timer_stops)
		event_cancel(&zebra_told.t_wait);
	if (todo.word_begins)
		word_clear(&zebra_told.coming);
	if (todo.word_counts) {
		word_takes_its_place();
		if (BGP_DEBUG(graceful_restart, GRACEFUL_RESTART))
			zlog_debug("Graceful restart: zebra kept something in %zu VRFs, %s",
				   kept_vrfs_count(&zebra_told.word.vrfs),
				   CHECK_FLAG(zebra_told.word.families, ZAPI_GR_KEPT_EVPN)
					   ? "and the EVPN state"
					   : "no EVPN state");
		bgp_gr_ask();
	}
	if (todo.sessions_start)
		sessions_start();
}

void bgp_gr_kept_start(void)
{
	told_event(bgp_option_check(BGP_OPT_NO_ZEBRA) ? BGP_GR_TOLD_START_ALONE
						      : BGP_GR_TOLD_START);
}

void bgp_gr_kept_finish(void)
{
	event_cancel(&zebra_told.t_wait);
	word_clear(&zebra_told.word);
	word_clear(&zebra_told.coming);
}

int bgp_gr_kept_message(ZAPI_CALLBACK_ARGS)
{
	uint8_t families;

	/* without a whole message nobody knows what it would have said: no word */
	if (!zapi_gr_kept_decode(zclient->ibuf, &families))
		return -1;
	told_event(BGP_GR_TOLD_MESSAGE);
	word_add(&zebra_told.coming, vrf_id, families);
	return 0;
}

int bgp_gr_kept_inventory_over(ZAPI_CALLBACK_ARGS)
{
	const struct listnode *node;
	const struct bgp *bgp;
	bool restarts = false;

	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp))
		restarts |= bgp_gr_window(bgp);
	told_event(restarts ? BGP_GR_TOLD_INVENTORY_OVER : BGP_GR_TOLD_INVENTORY_LATE);
	return 0;
}

void bgp_gr_kept_zebra_lost(void)
{
	told_event(BGP_GR_TOLD_LOST);
}

bool bgp_gr_kept_awaited(const struct peer *peer)
{
	return bgp_gr_told_awaited(&zebra_told.state) &&
	       CHECK_FLAG(peer->flags, PEER_FLAG_GRACEFUL_RESTART);
}

static bool has_clients(const struct bgp *bgp, afi_t afi, safi_t safi)
{
	const struct listnode *node;
	const struct peer *peer;

	for (ALL_LIST_ELEMENTS_RO(bgp->peer, node, peer))
		if (CHECK_FLAG(peer->af_flags[afi][safi],
			       PEER_FLAG_REFLECTOR_CLIENT | PEER_FLAG_RSERVER_CLIENT))
			return true;
	return false;
}

/* The routes of every family of an address family are in the table of the unicast one. */
static bool zebra_kept(const struct bgp *bgp, afi_t afi)
{
	const struct kept_vrf ref = { .vrf_id = bgp->vrf_id };
	const struct kept_vrf *vrf;

	if (afi == AFI_L2VPN)
		return CHECK_FLAG(zebra_told.word.families, ZAPI_GR_KEPT_EVPN);
	vrf = kept_vrfs_const_find(&zebra_told.word.vrfs, &ref);
	return vrf &&
	       CHECK_FLAG(vrf->families, afi == AFI_IP6 ? ZAPI_GR_KEPT_IPV6 : ZAPI_GR_KEPT_IPV4);
}

bool bgp_gr_table_kept_nothing(const struct bgp *bgp, afi_t afi, safi_t safi)
{
	struct bgp_gr_kept_facts facts = { .told = zebra_told.state.told };

	/* the rest is asked where it counts: it can be a walk over the neighbors */
	if (facts.told != BGP_GR_TOLD_WORD)
		return false;
	facts.kept = zebra_kept(bgp, afi);
	if (facts.kept)
		return false;
	facts.installs_nothing = bgp->inst_type == BGP_INSTANCE_TYPE_VIEW ||
				 bgp_option_check(BGP_OPT_NO_FIB);
	facts.evpn = afi == AFI_L2VPN && safi == SAFI_EVPN;
	facts.evpn_domain = facts.evpn && bgp_evpn_enabled(bgp);
	facts.clients = has_clients(bgp, afi, safi);
	return bgp_gr_kept_nothing(&facts);
}

static bool start_runs(const struct bgp *bgp)
{
	return event_is_scheduled(bgp->t_startup) || bgp_in_graceful_restart();
}

bool bgp_gr_says_forwarding(const struct bgp *bgp, afi_t afi, safi_t safi)
{
	/* unreachability is of the control plane alone, there is nothing to forward by */
	if (safi == SAFI_UNREACH)
		return false;
	/*
	 * Without a restart, as behind a flap of the session, the bit is not set whatever
	 * the configuration says: as the Restart State bit.
	 */
	return bgp_gr_forwarding_kept(start_runs(bgp),
				      CHECK_FLAG(bm->flags, BM_FLAG_GRACEFUL_RESTART) ||
					      CHECK_FLAG(bgp->flags, BGP_FLAG_GR_PRESERVE_FWD),
				      bgp_gr_table_kept_nothing(bgp, afi, safi));
}

bool bgp_gr_says_forwarding_long(const struct bgp *bgp, afi_t afi, safi_t safi)
{
	return bgp_gr_forwarding_kept_long(start_runs(bgp),
					   bgp_gr_table_kept_nothing(bgp, afi, safi));
}
