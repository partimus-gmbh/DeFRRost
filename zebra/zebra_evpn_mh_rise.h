// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * When the port of a segment counts as up behind a link that came
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_EVPN_MH_RISE_H
#define _ZEBRA_EVPN_MH_RISE_H

#include <stdbool.h>
#include <stdint.h>

#include "lib/zapi_evpn.h"

#include "zebra/zebra_evpn_mh_signal.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * The other nodes send to the hosts of an all-active segment by this node as soon as
 * it is announced. A bond with LACP has a carrier 2 to 3 s before the host takes a
 * frame from the link: both have to agree on it first. So such a port counts as up
 * when the host takes frames from one of its links.
 *
 * That holds back a port that comes up and no other: one that counts as up stays so for as
 * long as it has a link and this node does not keep the host off it, whatever becomes of LACP
 * and of the other nodes. A host that speaks none is waited for as long as for its answer to
 * the sign of a port-active segment.
 *
 * The function asks nothing but its arguments. Times are monotonic, in ms and never 0.
 */
#define ZEVPN_RISE_WAIT ZEVPN_SIGNAL_SILENT
/* The kernel did not answer: it is asked again after this */
#define ZEVPN_RISE_ASK 500
/* What the host says of the link is no event: it is looked at as often as the bond does */
#define ZEVPN_RISE_LOOK 100

struct zevpn_rise_facts {
	/* the port has a link */
	bool link;
	/*
	 * It is a bond with LACP, and the segment is all-active. In the other modes the
	 * port is announced to be elected, and a node that is not can have told the host
	 * by LACP to keep off: that would be waited for in vain. So it would with bypass.
	 */
	bool waits;
	/*
	 * Hosts are reached by another node of the segment. With none there is nobody to
	 * send by meanwhile, and the bond of a host uses its only link before LACP agrees.
	 * One whose own port waits is none, so two that come up together do not wait.
	 */
	bool other;
	/*
	 * The bond gives frames to one of its links, and the host says that it takes them. The
	 * bond does so as soon as the host is synchronized, also while a filter of this node
	 * tells the host to keep off the link.
	 */
	bool host_takes;
	/* the kernel did not say whether it is one with LACP, the two are false */
	bool unknown;
	/*
	 * This node keeps the host off the port (zebra_evpn_mh_hold.h), also where the link stays
	 * up. The host has to come back behind that as behind a link that was down.
	 */
	bool held;
};

/* All zeros at first: the segment came to the port */
struct zevpn_rise {
	bool up;
	/* since when the host could use it and it does not count as up, 0: neither */
	int64_t since;
};

/*
 * Whether the port counts as up. Behind each change of a fact, and at *look_at: 0 with the
 * next fact alone.
 */
extern bool zevpn_rise_step(struct zevpn_rise *rise, const struct zevpn_rise_facts *facts,
			    int64_t now, int64_t *look_at);

/*
 * What bgpd hears of the port. serves: the segment is announced by it, which can end while
 * it is up. bgpd has the ES route out while LACP is awaited too: the host sends by the link
 * as soon as its own side agrees, and the others give each frame back to it that they do
 * not know to be from the segment.
 */
extern enum zapi_evpn_es_link zevpn_rise_says(const struct zevpn_rise *rise, bool serves);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_EVPN_MH_RISE_H */
