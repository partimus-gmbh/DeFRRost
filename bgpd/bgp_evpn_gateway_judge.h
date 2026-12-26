// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The gateway IP of an EVPN IP prefix route, as far as it is decided and not
 * done: which routes may lead to a gateway, which route takes a gateway away
 * from what leads to it, and whether a path through a gateway is valid.
 * Functions without I/O.
 *
 * A route that this router made out of other routes never stands between a
 * gateway and its subnet. So what is said of a gateway depends on no path that
 * goes through one, and a change ends.
 */

#ifndef _FRR_BGP_EVPN_GATEWAY_JUDGE_H
#define _FRR_BGP_EVPN_GATEWAY_JUDGE_H

#include "zclient.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Which routes may lead to a gateway in a tenant */
enum evpn_gw_mode {
	EVPN_GW_MODE_DISABLED = 0,
	/* the subnet of a bridge domain that knows the address, and a host route of a MAC/IP route */
	EVPN_GW_MODE_STRICT,
	/* also a host route of an IP prefix route that names no gateway itself */
	EVPN_GW_MODE_EXTENDED,
};

/* What a path of a host route was imported from, one bit each */
#define EVPN_GW_FROM_MACIP  (1 << 0)
#define EVPN_GW_FROM_PREFIX (1 << 1)
#define EVPN_GW_FROM_OTHER  (1 << 2)

/*
 * Whether a host route with these next hops may lead to a gateway: each one
 * has a path that may. from: for each next hop that is sent, what the paths
 * that were merged into it are from.
 */
extern bool evpn_gw_route_is_source(enum evpn_gw_mode mode, const uint8_t *from,
				    unsigned int count);

/* Whether a host route can have another mark under one mode than under the other */
extern bool evpn_gw_mark_depends(enum evpn_gw_mode one, enum evpn_gw_mode other);

/*
 * Whether a route that this router made, a path through a gateway, a copy of
 * one or an aggregate, takes a gateway that its prefix covers away from what
 * leads to it. connected_len: the longest connected prefix of the tenant that
 * covers the gateway, -1 without one.
 */
extern bool evpn_gw_hides(uint8_t prefix_len, uint8_t host_len, int connected_len);

/* The route by which zebra forwards the gateway */
enum evpn_gw_answer {
	/* none, or nothing was said yet */
	EVPN_GW_ANSWER_NONE = 0,
	EVPN_GW_ANSWER_HOST,
	EVPN_GW_ANSWER_CONNECTED,
	/* the address is one of this router */
	EVPN_GW_ANSWER_LOCAL,
	/* a covering route, or one of another protocol */
	EVPN_GW_ANSWER_OTHER,
};

/* Of a connected route: the bridge domain that it is the subnet of */
enum evpn_gw_place {
	EVPN_GW_PLACE_UNKNOWN = 0,
	/* none, or one of another tenant */
	EVPN_GW_PLACE_FOREIGN,
	EVPN_GW_PLACE_LINKED,
};

struct evpn_gw_evidence {
	enum evpn_gw_answer answer;
	/* a next hop of it has a device that is up */
	bool usable;
	/* of a host route: evpn_gw_route_is_source() of the one that is installed */
	enum zapi_nht_source source;
	/* of a connected route, bound: the domain has a selected binding of the address */
	enum evpn_gw_place place;
	bool bound;
};

enum evpn_gw_verdict {
	EVPN_GW_OFF = 0,
	EVPN_GW_NO_ROUTE,
	/* there is a route, and zebra does not know yet what it is */
	EVPN_GW_WAITING,
	EVPN_GW_OWN_ADDRESS,
	/* the route may not lead to a gateway, or the domain does not know the address */
	EVPN_GW_NO_SOURCE,
	/* the route is no host route and no subnet of the tenant's domains */
	EVPN_GW_NOT_BOUND,
	EVPN_GW_RESOLVED,
};
#define EVPN_GW_VERDICTS (EVPN_GW_RESOLVED + 1)

/* What the verdict that is held stands on */
struct evpn_gw_held {
	enum evpn_gw_verdict verdict;
	/* by which answer it was RESOLVED */
	enum evpn_gw_answer by;
	/* of a connected route: that domain is linked still and knows the address */
	bool stands;
};

extern enum evpn_gw_verdict evpn_gw_judge(enum evpn_gw_mode mode, const struct evpn_gw_held *held,
					  const struct evpn_gw_evidence *evidence);

/* The one rule of the valid flag of a path through a gateway */
extern bool evpn_gw_path_valid(enum evpn_gw_verdict verdict, bool hides);

/* What the paths of a gateway were told last */
struct evpn_gw_told {
	bool resolved;
	/* the count of zebra's answer and its metric, 0 when it is not resolved */
	uint32_t change;
	uint32_t metric;
};

enum evpn_gw_tell {
	EVPN_GW_TELL_NOBODY = 0,
	/* each path compares what it is with what it was: one of them can hide a gateway now */
	EVPN_GW_TELL_HIDING,
	/* all are decided and sent again */
	EVPN_GW_TELL_ALL,
};

/*
 * Compare a judgment with what the paths know, which is what counts when
 * several answers came since. told is what they know from here on.
 */
extern enum evpn_gw_tell evpn_gw_step(struct evpn_gw_told *told, enum evpn_gw_verdict verdict,
				      uint32_t change, uint32_t metric, bool hiding);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_BGP_EVPN_GATEWAY_JUDGE_H */
