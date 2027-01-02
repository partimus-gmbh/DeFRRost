// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/* A bridge domain's binding to zebra, see bgp_evpn_bd_bind.h. */

#include <zebra.h>

#include "bgpd/bgp_evpn_bd_bind.h"

/*
 * The kernel puts an SVI into the default VRF when its VRF goes, and an
 * operator who moves it there leaves the same picture: what tells them
 * apart is whether the bridge domain's VRF is there. A number no VRF has
 * is one that went or one bgpd does not know yet. No number at all is
 * zebra's word that two VRFs share one: whose the SVI is, nobody can say.
 */
enum bgp_evpn_bd_svi bgp_evpn_bd_svi_judge(const struct bgp_evpn_bd_svi_in *in)
{
	if (!in->svi)
		return BGP_EVPN_BD_SVI_FITS;
	if (in->vrf_id == VRF_UNKNOWN)
		return BGP_EVPN_BD_SVI_WRONG;
	if (in->vrf && !strcmp(in->vrf, in->own))
		return BGP_EVPN_BD_SVI_FITS;
	if (in->vrf && in->vrf_id != VRF_DEFAULT)
		return BGP_EVPN_BD_SVI_WRONG;
	return in->own_there ? BGP_EVPN_BD_SVI_DOUBT : BGP_EVPN_BD_SVI_AWAY;
}

enum bgp_evpn_bd_bind_input bgp_evpn_bd_svi_input(enum bgp_evpn_bd_svi svi, bool add)
{
	switch (svi) {
	case BGP_EVPN_BD_SVI_FITS:
	case BGP_EVPN_BD_SVI_AWAY:
		return add ? BGP_EVPN_BD_IN_ADD_COMPATIBLE : BGP_EVPN_BD_IN_REVALIDATE_COMPATIBLE;
	case BGP_EVPN_BD_SVI_DOUBT:
		return add ? BGP_EVPN_BD_IN_ADD_DOUBT : BGP_EVPN_BD_IN_REVALIDATE_DOUBT;
	case BGP_EVPN_BD_SVI_WRONG:
		break;
	}
	return add ? BGP_EVPN_BD_IN_ADD_INCOMPATIBLE : BGP_EVPN_BD_IN_REVALIDATE_INCOMPATIBLE;
}

enum bgp_evpn_bd_time bgp_evpn_bd_bind_time(enum bgp_evpn_bd_bind was, enum bgp_evpn_bd_bind now)
{
	if (was == now)
		return BGP_EVPN_BD_TIME_KEEP;
	if (now == BGP_EVPN_BD_HELD)
		return BGP_EVPN_BD_TIME_START;
	return was == BGP_EVPN_BD_HELD ? BGP_EVPN_BD_TIME_STOP : BGP_EVPN_BD_TIME_KEEP;
}

bool bgp_evpn_bd_bind_published(enum bgp_evpn_bd_bind bind)
{
	return bind == BGP_EVPN_BD_PRESENT || bind == BGP_EVPN_BD_HELD || bind == BGP_EVPN_BD_STALE;
}

static void bgp_evpn_bd_do(struct bgp_evpn_bd_bind_out *out, enum bgp_evpn_bd_action action)
{
	out->actions[out->n++] = action;
}

/*
 * Into bind; a publication that goes with it is withdrawn, and what zebra
 * was told in it is recalled behind that. Zebra saying that it does not
 * have the VNI is no exception: an install can be on its way and land in
 * the VNI when zebra makes it again.
 */
static void bgp_evpn_bd_leave(struct bgp_evpn_bd_bind_out *out, enum bgp_evpn_bd_bind from,
			      enum bgp_evpn_bd_bind bind)
{
	if (bgp_evpn_bd_bind_published(from) && !bgp_evpn_bd_bind_published(bind)) {
		bgp_evpn_bd_do(out, BGP_EVPN_BD_DO_UNPUBLISH);
		bgp_evpn_bd_do(out, BGP_EVPN_BD_DO_RECALL);
	}
	out->next.bind = bind;
}

/*
 * zebra's add. A compatible one publishes: from stale, after the remote
 * routes went to the new zebra again, which holds none of them. One that
 * makes the VNI present from a state without a publication asks its
 * replay where bgpd may have dropped what zebra sent of it. One in doubt
 * starts no publication, and holds the one there is: it is published too,
 * so that the VNI has the SVI's VRF and loses its link. An incompatible
 * one is kept and drops what follows it.
 */
static void bgp_evpn_bd_add(struct bgp_evpn_bd_bind_out *out, struct bgp_evpn_bd_bind_state state,
			    enum bgp_evpn_bd_bind_input input)
{
	bool hold = input == BGP_EVPN_BD_IN_ADD_DOUBT && bgp_evpn_bd_bind_published(state.bind);

	if (input != BGP_EVPN_BD_IN_ADD_COMPATIBLE && !hold) {
		bgp_evpn_bd_leave(out, state.bind, BGP_EVPN_BD_INCOMPATIBLE);
		out->next.dropped = true;
		return;
	}
	if (state.bind == BGP_EVPN_BD_STALE)
		bgp_evpn_bd_do(out, BGP_EVPN_BD_DO_REINSTALL);
	bgp_evpn_bd_do(out, BGP_EVPN_BD_DO_PUBLISH);
	if ((state.bind == BGP_EVPN_BD_ABSENT || state.bind == BGP_EVPN_BD_INCOMPATIBLE) &&
	    state.dropped)
		bgp_evpn_bd_do(out, BGP_EVPN_BD_DO_ASK);
	out->next.bind = hold ? BGP_EVPN_BD_HELD : BGP_EVPN_BD_PRESENT;
}

/*
 * The observation checked again. Only present, held and incompatible have
 * one: an incompatible one that turned compatible wants its replay, so that
 * zebra's add comes again, a published one in doubt is held, one that
 * turned incompatible is withdrawn and drops what follows it.
 */
static void bgp_evpn_bd_revalidate(struct bgp_evpn_bd_bind_out *out,
				   struct bgp_evpn_bd_bind_state state,
				   enum bgp_evpn_bd_bind_input input)
{
	bool published = state.bind == BGP_EVPN_BD_PRESENT || state.bind == BGP_EVPN_BD_HELD;

	if (!published && state.bind != BGP_EVPN_BD_INCOMPATIBLE)
		return;
	if (published && input != BGP_EVPN_BD_IN_REVALIDATE_INCOMPATIBLE) {
		out->next.bind = input == BGP_EVPN_BD_IN_REVALIDATE_DOUBT ? BGP_EVPN_BD_HELD
									  : BGP_EVPN_BD_PRESENT;
		return;
	}
	if (input != BGP_EVPN_BD_IN_REVALIDATE_COMPATIBLE) {
		bgp_evpn_bd_leave(out, state.bind, BGP_EVPN_BD_INCOMPATIBLE);
		out->next.dropped = true;
		return;
	}
	out->next.bind = BGP_EVPN_BD_ABSENT;
	bgp_evpn_bd_do(out, BGP_EVPN_BD_DO_WANT);
}

/*
 * The echo of the full replay: a present or held VNI's subordinates the replay
 * left out go, a stale one the replay did not add is gone with the old
 * zebra.
 */
static void bgp_evpn_bd_sync(struct bgp_evpn_bd_bind_out *out, struct bgp_evpn_bd_bind_state state,
			     bool complete)
{
	if (state.bind == BGP_EVPN_BD_PRESENT || state.bind == BGP_EVPN_BD_HELD)
		bgp_evpn_bd_do(out, complete ? BGP_EVPN_BD_DO_SWEEP_COMPLETE
					     : BGP_EVPN_BD_DO_SWEEP_INCOMPLETE);
	else if (state.bind == BGP_EVPN_BD_STALE)
		bgp_evpn_bd_leave(out, state.bind, BGP_EVPN_BD_ABSENT);
}

struct bgp_evpn_bd_bind_out bgp_evpn_bd_bind_step(struct bgp_evpn_bd_bind_state state,
						  enum bgp_evpn_bd_bind_input input)
{
	struct bgp_evpn_bd_bind_out out = { .next = state };

	if (state.bind == BGP_EVPN_BD_ENDED ||
	    (input == BGP_EVPN_BD_IN_MADE && (state.bind != BGP_EVPN_BD_ABSENT || state.dropped))) {
		out.refused = true;
		return out;
	}
	switch (input) {
	case BGP_EVPN_BD_IN_MADE:
		/* zebra's add came before it and was dropped */
		out.next.dropped = true;
		bgp_evpn_bd_do(&out, BGP_EVPN_BD_DO_WANT);
		break;
	case BGP_EVPN_BD_IN_ADD_COMPATIBLE:
	case BGP_EVPN_BD_IN_ADD_DOUBT:
	case BGP_EVPN_BD_IN_ADD_INCOMPATIBLE:
		bgp_evpn_bd_add(&out, state, input);
		break;
	case BGP_EVPN_BD_IN_DEL:
		/* zebra sends nothing of a VNI it does not have: dropped stays */
		bgp_evpn_bd_leave(&out, state.bind, BGP_EVPN_BD_ABSENT);
		break;
	case BGP_EVPN_BD_IN_REVALIDATE_COMPATIBLE:
	case BGP_EVPN_BD_IN_REVALIDATE_DOUBT:
	case BGP_EVPN_BD_IN_REVALIDATE_INCOMPATIBLE:
		bgp_evpn_bd_revalidate(&out, state, input);
		break;
	case BGP_EVPN_BD_IN_TIME_OVER:
		if (state.bind != BGP_EVPN_BD_HELD)
			break;
		bgp_evpn_bd_leave(&out, state.bind, BGP_EVPN_BD_INCOMPATIBLE);
		out.next.dropped = true;
		break;
	case BGP_EVPN_BD_IN_ZEBRA_UP:
		/*
		 * A binding is the word of the zebra that gave it. A
		 * publication stays until the new zebra adds the VNI or its
		 * echo shows it does not have it.
		 */
		out.next.bind = bgp_evpn_bd_bind_published(state.bind) ? BGP_EVPN_BD_STALE
								       : BGP_EVPN_BD_ABSENT;
		out.next.dropped = true;
		break;
	case BGP_EVPN_BD_IN_SYNC_COMPLETE:
	case BGP_EVPN_BD_IN_SYNC_INCOMPLETE:
		bgp_evpn_bd_sync(&out, state, input == BGP_EVPN_BD_IN_SYNC_COMPLETE);
		break;
	case BGP_EVPN_BD_IN_SENT:
	case BGP_EVPN_BD_IN_COVERED:
		out.next.dropped = false;
		break;
	case BGP_EVPN_BD_IN_NEW_INCARNATION:
		/*
		 * The publication went with the VNI it lived in: nothing to
		 * withdraw. What zebra was told in it did not.
		 */
		if (bgp_evpn_bd_bind_published(state.bind))
			bgp_evpn_bd_do(&out, BGP_EVPN_BD_DO_RECALL);
		out.next.bind = BGP_EVPN_BD_ABSENT;
		break;
	case BGP_EVPN_BD_IN_RETIRE:
		bgp_evpn_bd_leave(&out, state.bind, BGP_EVPN_BD_ENDED);
		bgp_evpn_bd_do(&out, BGP_EVPN_BD_DO_FREE);
		break;
	}
	return out;
}
