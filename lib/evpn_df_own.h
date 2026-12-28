// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What a node says of its preference for an Ethernet segment (RFC 9785 section
 * 4.3, do not preempt).
 *
 * A node that comes back to a segment takes over the preference of the node in
 * charge and leaves it the role. It says its own again when it is the best with
 * the one it took: the other went. Who is in charge is read from the routes of
 * the others: the best of them, if it says that it does not want to be preempted.
 * No node keeps that it is the forwarder.
 *
 * Where the lowest preference forwards for some EVIs there are two ends, and a
 * node can be in charge at each of them. One that is the best at an end with a
 * preference it took would let the next one that comes back take the role, so
 * it says its own then.
 *
 * A segment with one forwarder has it without that setting too: another node can go
 * by the election alone, and closes as soon as this one is elected. So a node that is
 * back, or that nobody heard for a time, is elected only when its ports may open.
 *
 * The state belongs to a local segment. Nothing here reads a table, sends or
 * sets a timer.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_EVPN_DF_OWN_H
#define _FRR_EVPN_DF_OWN_H

#include "lib/evpn_df_election.h"

#ifdef __cplusplus
extern "C" {
#endif

enum evpn_df_own_state {
	/* no ES route of this node is out */
	EVPN_DF_OWN_AWAY = 0,
	/*
	 * its ES route is out and it does not take part in the election: it does not know the
	 * others yet, and says a preference that takes no role from them
	 */
	EVPN_DF_OWN_WAITS,
	/* it says what is configured */
	EVPN_DF_OWN_CONFIGURED,
	/* it says the preference of the node that was in charge, and may be preempted */
	EVPN_DF_OWN_TAKEN,
};

/* Zeroed: EVPN_DF_OWN_AWAY. */
struct evpn_df_own {
	enum evpn_df_own_state state;
	/* EVPN_DF_OWN_WAITS and EVPN_DF_OWN_TAKEN: the preference */
	uint16_t pref;
};

struct evpn_df_own_conf {
	uint8_t alg;
	uint16_t pref;
	/* counts with the two algorithms that have a preference */
	bool non_revertive;
	/* the lowest preference forwards for some EVIs, though alg is the highest */
	bool both_ends;
	/*
	 * One node forwards. Another one may go by the election alone, and closes as soon as
	 * this one is elected: it takes a role only when its ports may open
	 */
	bool single_active;
};

/* What a step stands on beside the settings. */
struct evpn_df_own_facts {
	/* the ES route may be out: the port is up, and it has its RD */
	bool may_be_out;
	/*
	 * the ES routes that the others sent before this one came back are here: a time
	 * went by since, and the first routes of the sessions are in. With single_active:
	 * all that a port has to wait for beside the time in which the others hear of it.
	 * Counts for EVPN_DF_OWN_AWAY and EVPN_DF_OWN_WAITS with non_revertive or
	 * single_active alone, so that no commit takes a route back
	 */
	bool knows_others;
	/* no session is there: another node has the role by now. For single_active alone */
	bool cut;
	/*
	 * bgpd restarts gracefully: the others go by the ES route from before, and zebra by
	 * the roles of that time. A new route in between would move the role to another node
	 * while this one still forwards. Counts for EVPN_DF_OWN_AWAY with non_revertive alone
	 */
	bool old_stands;
	/* a commit changed the algorithm, the preference or non_revertive since the last step */
	bool conf_changed;
	/* the address in this node's ES route */
	struct ipaddr originator;
	/* what the ES routes of the others say, without this node's */
	const struct evpn_df_member *others;
	unsigned int count;
};

/*
 * The next state. The ES route is how the others know a node of their segment: what the
 * site sends into this one they let out at the site again as long as it is not out. So it
 * is withheld only while the others still have an older one, and where each preference
 * could take a role by what is known: the other one says the last one of the end and may be
 * preempted, or both ends count and nobody is known.
 *
 * A second step with the same facts, conf_changed aside, changes
 * nothing. The withdrawal of the ES route has a step of its own at once, whatever took
 * the route back: another member may have the role by the time it is out again, also
 * where only its RD or its address is another one.
 */
extern struct evpn_df_own evpn_df_own_step(const struct evpn_df_own *own,
					   const struct evpn_df_own_conf *conf,
					   const struct evpn_df_own_facts *facts);

/* What the ES route says, but for the bit AC influenced. Not for EVPN_DF_OWN_AWAY. */
extern struct evpn_df_say evpn_df_own_say(const struct evpn_df_own *own,
					  const struct evpn_df_own_conf *conf);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_EVPN_DF_OWN_H */
