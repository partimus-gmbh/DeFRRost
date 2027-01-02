// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Which of the other nodes of an Ethernet segment are there, for the time for which the word
 * of a silent host is held (zask_hold_until()).
 *
 * A node is there while bgpd has its Ethernet Segment route. That says nothing more: graceful
 * restart keeps the route of a node whose bgpd is away, and nobody tells zebra of it.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_EVPN_ES_OTHERS_H
#define _ZEBRA_EVPN_ES_OTHERS_H

#include <stdbool.h>
#include <stdint.h>

#include "lib/ipaddr.h"

#include "zebra/zebra_evpn_neigh_ask.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Of a segment: two darrs, an entry of the one is for that of the other at the same place */
struct zevpn_es_others {
	struct zask_other *nodes;
	struct ipaddr *vtep_ips;
};

/*
 * The segment is new. Nobody is known yet, which is not to say that nobody is there: until the
 * first one comes it is as if a node without a name had gone now
 */
extern void zevpn_es_others_begin(struct zevpn_es_others *others, int64_t now_msec);
extern void zevpn_es_others_end(struct zevpn_es_others *others);

/*
 * The node at vtep_ip is there or not. True: it has come or gone by that. Who went more than
 * long_msec ago counts for nothing any more, and is forgotten
 */
extern bool zevpn_es_others_hear(struct zevpn_es_others *others, const struct ipaddr *vtep_ip,
				 bool there, int64_t now_msec, int64_t long_msec);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_EVPN_ES_OTHERS_H */
