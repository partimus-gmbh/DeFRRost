// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * When the node that serves a port-active segment gives it to another one
 *
 * Copyright (c) 2027 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_EVPN_MH_YIELD_H
#define _ZEBRA_EVPN_MH_YIELD_H

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Where one node serves the whole port (RFC 9786), the host can lose LACP with that one while
 * the link stays up. Its bond does not use such a link, so nobody serves it, though another node
 * may hear it well. So the node that serves closes its port, and when it was seen closed takes
 * its ES route back. Then the next one is elected.
 *
 * LACP is lost when the kernel says "expired" or "defaulted", of itself or of what the host said
 * last (zevpn_rise_hear_each_other()). Its times are the only ones that count here.
 *
 * No route says whether another node hears the host. What keeps the role from going round where
 * nobody does:
 *
 * - It is given to a node that is announced, and never to nobody.
 * - Who has given it away is announced again when it hears the host, or when no other node is
 *   there (zebra_evpn_mh_rise.h). So the last one keeps it.
 * - Two can give it away at the same moment, each to the other, and both are back then. They do
 *   not do so again before one hears the host or one more node comes: that one may hear it.
 * - A host that was never heard on this link has not lost LACP. It may speak none, and has no way
 *   to hear which node serves it: that one stays.
 *
 * The functions ask nothing but their arguments. Times are monotonic, in ms and never 0.
 */

/*
 * The kernel sends a message when its bond ends to give frames to a link, which is when this node
 * hears the host no more, and none when the host says that it does not hear this node. So a port is
 * looked at as often as this while it could be given to another node, and no other one is.
 */
#define ZEVPN_YIELD_LOOK 1000

struct zevpn_yield_facts {
	/* one node serves the whole port */
	bool whole;
	/*
	 * The port has a link, and this node does not keep the host off it. Also while the sign to a
	 * silent host holds the link down (zebra_evpn_mh_signal.h)
	 */
	bool link;
	/* the port counts as up */
	bool up;
	/* bgpd says that this node serves, whether the port is open or not */
	bool elected;
	/*
	 * Another node has its ES route out, and hosts are reached by it. Not before zebra has done
	 * all that bgpd has said in front of its word: that one can be gone by it
	 */
	bool other;
	/* the port is a bond with LACP */
	bool lacp;
	/* on one of its links the host hears this node and this node the host */
	bool hear_each_other;
	/* the kernel did not say the two above. They are false then */
	bool unknown;
	/* each VLAN of the port was seen closed behind the last answer, which was CLOSES */
	bool shut;
	/*
	 * Another node came since the last call, and behind the word that elected this one. One
	 * that came in front of it can be back for the same reason as this one
	 */
	bool came;
};

/* All zeros at first: the segment came to the port */
struct zevpn_yield {
	/* since when each look has found that they hear each other, 0: the last one did not */
	int64_t heard_since;
	/* the host was heard on this link, longer than the kernel shows what was said on an old one */
	bool heard;
	/* the last answer was CLOSES */
	bool closes;
	/*
	 * It has given the port away, has not heard the host since, and no node came later than it
	 * was elected: it keeps the role now
	 */
	bool gave;
};

enum zevpn_yield_does {
	ZEVPN_YIELD_STAYS,
	/* the port is to be closed, and stays announced: another node opens its own behind that */
	ZEVPN_YIELD_CLOSES,
	/* it does not count as up any more, and comes back as behind a new link */
	ZEVPN_YIELD_GOES,
};

/* Behind each change of a fact, and at *look_at: 0 with the next fact alone. */
extern enum zevpn_yield_does zevpn_yield_step(struct zevpn_yield *yield,
					      const struct zevpn_yield_facts *facts, int64_t now,
					      int64_t *look_at);

/*
 * The sign to a silent host holds the link down, and a node that is announced all the same would be
 * elected without LACP. So one that has given the port away is not, for as long as another
 * node is there (other as above, but what is not known yet counts as one).
 */
extern bool zevpn_yield_stays_away(const struct zevpn_yield *yield, bool other);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_EVPN_MH_YIELD_H */
