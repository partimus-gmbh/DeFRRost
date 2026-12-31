// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * What the policies beside allow-own-as said of a received route, and which AS
 * of this router may stand in its path because of it, at every way that the
 * route takes into this router and into a VRF. Functions without I/O and
 * without state.
 *
 * The policies are asked at the receipt of a route, about what the neighbor
 * sent. Their answer is kept with the received path, and every later question
 * reads it there: the import policy may have changed what the policies would
 * look at. The setting of the neighbor is read as it is now.
 */

#ifndef _FRR_BGP_OWN_AS_ANSWER_H
#define _FRR_BGP_OWN_AS_ANSWER_H

#include "asn.h"

#include "bgpd/bgp_own_as.h"

struct policy_number_set;

#ifdef __cplusplus
extern "C" {
#endif

/* What the action of an entry allows the routes that the entry accepts. It never changes. */
struct own_as_grant {
	struct own_as_allowance allowance;
	/* for the ASes of the set alone, NULL: a set without any. Else for every AS */
	bool names_ases;
	const struct policy_number_set *ases;
};

enum own_as_answer_kind {
	/* no policy was asked, or it accepted and allowed nothing itself: the setting holds */
	OWN_AS_ANSWER_SETTING = 0,
	/* it rejected the route: no AS of this router may stand in the path */
	OWN_AS_ANSWER_DENIED,
	OWN_AS_ANSWER_GRANT,
};

/* All zero: the setting holds. */
struct own_as_answer {
	enum own_as_answer_kind kind;
	/* of OWN_AS_ANSWER_GRANT, borrowed */
	const struct own_as_grant *grant;
};

/* The ways of a received route into this router and into its VRFs */
enum own_as_door {
	/* the receipt: the ASes of the instance and of the session */
	OWN_AS_DOOR_RECEIPT,
	/* a VRF imports a path of the VPN table */
	OWN_AS_DOOR_VPN,
	/*
	 * The same for a route that came by EVPN, into a VRF with another AS than the
	 * instance with the neighbor: that AS may not stand in the path at all. The setting
	 * and the grants are about the AS of the fabric. Tenants that import from each other
	 * on two leaves could hand a route round for ever, with a number as well.
	 */
	OWN_AS_DOOR_VPN_FROM_EVPN,
	/*
	 * A tenant takes an EVPN route by its own route targets. It does not ask: its AS
	 * is what the other leaves of the tenant put in front of each route. A route that
	 * comes in here is not announced by EVPN again, and a VRF that imports it from the
	 * tenant asks.
	 */
	OWN_AS_DOOR_TENANT,
};

/* The answer of an evaluation that ended with accept, grant: of the last action, NULL: none */
extern struct own_as_answer own_as_answer_of(bool accept, const struct own_as_grant *grant);

/* Both allow the same to every AS at every door, whichever objects say it. */
extern bool own_as_answer_same(const struct own_as_answer *a, const struct own_as_answer *b);

/*
 * as may stand in the path that has facts of it. setting is the neighbor's now,
 * has_policy: there is a policy beside it now. Without one the answer is not
 * read, for a receipt would not ask either.
 */
extern bool own_as_door_admits(enum own_as_door door, as_t as, const struct aspath_as_facts *facts,
			       const struct own_as_allowance *setting, bool has_policy,
			       const struct own_as_answer *answer);

/*
 * A changed setting is asked of the paths that are stored. Whose imports of one
 * it concerns. receipt_admits: a receipt with the setting of now would take the
 * path. held: since its receipt a VRF was refused it because one would not.
 */
extern enum own_as_ask own_as_stored_asks(bool receipt_admits, bool held);

/*
 * A receipt has accepted a route that is stored already. The VRFs are asked
 * about it if what they read has changed, and also if it is the same route:
 * held, or with an answer that differs from the one before.
 */
extern bool own_as_receipt_asks(bool changed, bool held, const struct own_as_answer *before,
				const struct own_as_answer *now);

/*
 * An external neighbor is told the routes that came from it. Not where its own AS
 * may come back without a limit, by the setting or by an action of the policy:
 * two routers that both allow that would hand a withdrawn route to and fro.
 */
extern bool own_as_tells_back(const struct own_as_allowance *setting, bool policy_can_unlimited);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_BGP_OWN_AS_ANSWER_H */
