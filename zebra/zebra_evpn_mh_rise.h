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
 * and of the other nodes. Only where one node serves the whole port can that one give it to
 * another node when LACP is lost (zebra_evpn_mh_yield.h). A host that speaks none is waited for as long as for its answer to
 * the sign of a port-active segment.
 *
 * Where one node serves the whole port (RFC 9786) the one that serves gives it away as soon as a
 * better one is announced. So a node whose port comes up is announced, and can be elected, when
 * the host and it hear each other by LACP. The host never takes a frame from a node that does
 * not serve, which tells it to keep off. But it hears that one, and is heard. Meanwhile the port
 * is closed, its link stays up, and the other node serves: there is no limit in time.
 *
 * The function asks nothing but its arguments. Times are monotonic, in ms and never 0.
 */
#define ZEVPN_RISE_WAIT ZEVPN_SIGNAL_SILENT
/* The kernel did not answer: it is asked again after this */
#define ZEVPN_RISE_ASK 500
/* What the host says of the link is no event: it is looked at as often as the bond does */
#define ZEVPN_RISE_LOOK 100
/* and behind ZEVPN_RISE_WAIT, where the wait has no end, as often as this */
#define ZEVPN_RISE_LOOK_LATER 1000
/*
 * For up to 200 ms behind a new link the kernel still has what the two said on the old one. So
 * they hear each other when that is said for longer than this.
 */
#define ZEVPN_RISE_SETTLES 500

struct zevpn_rise_facts {
	/* the port has a link */
	bool link;
	/*
	 * It is a bond with LACP, and the segment is all-active without bypass, or whole is set.
	 * In the other modes each node has a bond of its own at the other end, which uses its
	 * only link before LACP agrees.
	 */
	bool waits;
	/* one node serves the whole port: hear_each_other is waited for, and not host_takes */
	bool whole;
	/*
	 * Hosts are reached by another node of the segment. With none there is nobody to
	 * send by meanwhile, and the bond of a host uses its only link before LACP agrees.
	 * With whole: another node can take the segment (zevpn_es_vtep_can_take()).
	 * One whose own port waits is none, so two that come up together do not wait. With whole
	 * also true while the other nodes are not known: nobody opens the port before they are.
	 */
	bool other;
	/*
	 * The bond gives frames to one of its links, and the host says that it takes them. The
	 * bond does so as soon as the host is synchronized, also while a filter of this node
	 * tells the host to keep off the link.
	 */
	bool host_takes;
	/* on one of its links the host hears this node and this node the host */
	bool hear_each_other;
	/*
	 * With whole: the segment is announced by this port, without a link too, where the sign to
	 * the host holds that down (zebra_evpn_mh_signal.h). The link comes up because this node
	 * was elected, so nothing is waited for.
	 */
	bool announced;
	/*
	 * The kernel did not say whether it is one with LACP, or what is heard there. The facts of
	 * LACP are false
	 */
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
	/*
	 * The two below are of a wait with whole and end with it, also when the mode changes. Since
	 * when each look has found that they hear each other
	 */
	int64_t heard_since;
	/* since when the kernel does not answer */
	int64_t unknown_since;
};

/*
 * Whether the two ends of a link hear each other, by the states that the bond has for the link in
 * LACP: its own one, and the last one of the host. A bond that hears nobody says so of itself
 * with the two bits, and so does the host.
 */
extern bool zevpn_rise_hear_each_other(uint8_t own, uint8_t host);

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
 * not know to be from the segment. Not so where one node serves the whole port: by that route
 * it would be elected, and until then its port is closed.
 */
extern enum zapi_evpn_es_link zevpn_rise_says(const struct zevpn_rise *rise, bool serves,
					      bool whole);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_EVPN_MH_RISE_H */
