// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/* An IP-VRF's binding to zebra, see bgp_evpn_link_bind.h. */

#include "bgpd/bgp_evpn_link_bind.h"

/* The publication of a value: none, or one of this connection to zebra or an earlier one. */
enum bgp_evpn_link_pub {
	LINK_PUB_NO = 0,
	LINK_PUB_YES,
	LINK_PUB_OLD,
};

bool bgp_evpn_link_bind_observed(enum bgp_evpn_link_bind bind)
{
	return bind == BGP_EVPN_LINK_HELD || bind == BGP_EVPN_LINK_PRESENT ||
	       bind == BGP_EVPN_LINK_STALE_BOUND;
}

static enum bgp_evpn_link_pub bgp_evpn_link_pub(enum bgp_evpn_link_bind bind)
{
	switch (bind) {
	case BGP_EVPN_LINK_PRESENT:
	case BGP_EVPN_LINK_UNBOUND:
		return LINK_PUB_YES;
	case BGP_EVPN_LINK_STALE:
	case BGP_EVPN_LINK_STALE_BOUND:
		return LINK_PUB_OLD;
	case BGP_EVPN_LINK_UNMADE:
	case BGP_EVPN_LINK_ABSENT:
	case BGP_EVPN_LINK_HELD:
	case BGP_EVPN_LINK_ENDED:
		break;
	}
	return LINK_PUB_NO;
}

/* The active value of an observation and a publication. */
static enum bgp_evpn_link_bind bgp_evpn_link_of(bool observed, enum bgp_evpn_link_pub pub)
{
	switch (pub) {
	case LINK_PUB_YES:
		return observed ? BGP_EVPN_LINK_PRESENT : BGP_EVPN_LINK_UNBOUND;
	case LINK_PUB_OLD:
		return observed ? BGP_EVPN_LINK_STALE_BOUND : BGP_EVPN_LINK_STALE;
	case LINK_PUB_NO:
		break;
	}
	return observed ? BGP_EVPN_LINK_HELD : BGP_EVPN_LINK_ABSENT;
}

/* Whether input cannot come in state. */
static bool bgp_evpn_link_refuses(struct bgp_evpn_link_bind_state state,
				  enum bgp_evpn_link_bind_input input)
{
	if (state.bind == BGP_EVPN_LINK_ENDED)
		return true;
	if ((state.bind == BGP_EVPN_LINK_UNMADE) != (input == BGP_EVPN_LINK_IN_MADE))
		return true;
	if (input == BGP_EVPN_LINK_IN_REVALIDATE_FIT || input == BGP_EVPN_LINK_IN_PUBLISHED)
		return !bgp_evpn_link_bind_observed(state.bind);
	/* every unpublish leaves stale_bound before its outcome is known */
	if (input == BGP_EVPN_LINK_IN_WITHDRAWN)
		return bgp_evpn_link_pub(state.bind) == LINK_PUB_NO ||
		       state.bind == BGP_EVPN_LINK_STALE_BOUND;
	return false;
}

static void bgp_evpn_link_do(struct bgp_evpn_link_bind_out *out, enum bgp_evpn_link_action action)
{
	out->actions[out->n++] = action;
}

struct bgp_evpn_link_bind_out bgp_evpn_link_bind_step(struct bgp_evpn_link_bind_state state,
						      enum bgp_evpn_link_bind_input input)
{
	struct bgp_evpn_link_bind_out out = { .next = state };
	bool observed = bgp_evpn_link_bind_observed(state.bind);
	enum bgp_evpn_link_pub pub = bgp_evpn_link_pub(state.bind);

	if (bgp_evpn_link_refuses(state, input)) {
		out.refused = true;
		return out;
	}
	switch (input) {
	case BGP_EVPN_LINK_IN_MADE:
		/* zebra's add came before it and was dropped */
		bgp_evpn_link_do(&out, BGP_EVPN_LINK_DO_WANT);
		break;
	case BGP_EVPN_LINK_IN_ADD_FIT:
		/* published, or published again with what changed */
		bgp_evpn_link_do(&out, BGP_EVPN_LINK_DO_PUBLISH);
		observed = true;
		out.next.missing = false;
		break;
	case BGP_EVPN_LINK_IN_ADD_UNFIT:
		observed = true;
		out.next.missing = false;
		break;
	case BGP_EVPN_LINK_IN_DEL_FIT:
	case BGP_EVPN_LINK_IN_AWAY:
		if (pub != LINK_PUB_NO)
			bgp_evpn_link_do(&out, BGP_EVPN_LINK_DO_UNPUBLISH);
		observed = false;
		break;
	case BGP_EVPN_LINK_IN_DEL_UNFIT:
		/* the L3VNI of another VRF id: the instance keeps what it holds */
		observed = false;
		break;
	case BGP_EVPN_LINK_IN_REVALIDATE_FIT:
		if (pub == LINK_PUB_NO)
			bgp_evpn_link_do(&out, BGP_EVPN_LINK_DO_PUBLISH);
		break;
	case BGP_EVPN_LINK_IN_REVALIDATE_UNFIT:
		if (pub == LINK_PUB_NO && !state.missing)
			bgp_evpn_link_do(&out, BGP_EVPN_LINK_DO_WANT);
		break;
	case BGP_EVPN_LINK_IN_ZEBRA_UP:
		/*
		 * An observation is the word of the zebra that gave it. A
		 * publication stays until the new zebra adds the L3VNI or its
		 * echo shows it did not.
		 */
		observed = false;
		if (pub != LINK_PUB_NO)
			pub = LINK_PUB_OLD;
		out.next.missing = false;
		break;
	case BGP_EVPN_LINK_IN_SYNC:
		if (pub != LINK_PUB_OLD)
			break;
		bgp_evpn_link_do(&out, BGP_EVPN_LINK_DO_GONE);
		bgp_evpn_link_do(&out, BGP_EVPN_LINK_DO_UNPUBLISH);
		pub = LINK_PUB_YES;
		break;
	case BGP_EVPN_LINK_IN_NONE:
		/* the add of an L3VNI zebra has precedes the end of the replay */
		if (observed)
			break;
		bgp_evpn_link_do(&out, BGP_EVPN_LINK_DO_NO_DEVICE);
		out.next.missing = true;
		break;
	case BGP_EVPN_LINK_IN_NEW_INCARNATION:
		/* the publication went with the instance it lived in: nothing to withdraw */
		pub = LINK_PUB_NO;
		break;
	case BGP_EVPN_LINK_IN_RETIRE:
		if (pub != LINK_PUB_NO)
			bgp_evpn_link_do(&out, BGP_EVPN_LINK_DO_UNPUBLISH);
		bgp_evpn_link_do(&out, BGP_EVPN_LINK_DO_FREE);
		out.next.bind = BGP_EVPN_LINK_ENDED;
		out.next.missing = false;
		return out;
	case BGP_EVPN_LINK_IN_PUBLISHED:
		pub = LINK_PUB_YES;
		break;
	case BGP_EVPN_LINK_IN_WITHDRAWN:
		pub = LINK_PUB_NO;
		break;
	}
	out.next.bind = bgp_evpn_link_of(observed, pub);
	return out;
}
