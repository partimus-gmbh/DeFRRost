// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What the sessions of bgpd said of a remote VTEP of an Ethernet segment.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_EVPN_ES_VTEP_SAID_H
#define _ZEBRA_EVPN_ES_VTEP_SAID_H

/*
 * bgpd says two facts of a VTEP: its ES route is there, so it sends for the
 * segment, and it is a next hop of it. A restarted bgpd knows the ES route long
 * before it can know the next hop. A word without a fact
 * means "none" from the session that said the fact, and from a later one "not
 * known yet": the fact stays until the stale sweep takes what that session did
 * not say again.
 */
struct zevpn_es_vtep_facts {
	/* the last session that said something, whose predecessors are not heard */
	uint32_t session;

	bool es_route;
	uint32_t es_route_session;

	bool next_hop;
	uint32_t next_hop_session;

	/*
	 * Whether the segment is single-active, as the session says it that gave the next
	 * hop. Without a next hop as the last word has it, which is kept beside it.
	 */
	bool single_active;
	bool single_active_said;
};

/* One word of bgpd, all that its session has of the VTEP. Neither fact: it is none any more */
struct zevpn_es_vtep_word {
	uint32_t session;

	bool es_route;

	bool next_hop;
	bool single_active;
};

/* Without either fact zebra has no such VTEP. */
static inline bool zevpn_es_vtep_there(const struct zevpn_es_vtep_facts *facts)
{
	return facts->es_route || facts->next_hop;
}

/*
 * The VTEP can take the segment from this node: it stands in the election by its ES route, and hosts
 * are reached by it. Both as session has said, the one of the bgpd that is connected, 0: none is.
 * What is left of an earlier one can be of a node that is gone.
 */
extern bool zevpn_es_vtep_can_take(const struct zevpn_es_vtep_facts *facts, uint32_t session);

extern void zevpn_es_vtep_hear(struct zevpn_es_vtep_facts *facts,
			       const struct zevpn_es_vtep_word *word);

/*
 * The facts that no session behind cut said end (rib_session_is_stale()).
 * Returns whether there was one.
 */
extern bool zevpn_es_vtep_sweep(struct zevpn_es_vtep_facts *facts, int64_t cut);

#endif /* _ZEBRA_EVPN_ES_VTEP_SAID_H */
