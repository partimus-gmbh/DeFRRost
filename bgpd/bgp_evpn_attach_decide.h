// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Which BGP instance an EVPN domain runs over.
 *
 * bgp_evpn_attach_decide() says what happens to the attachment of a domain,
 * without I/O. It is asked twice in a commit, before instances end and after
 * they were made, when an instance is deleted outside of one, and when bgpd
 * stops. It remembers nothing: what is attached is compared with what the tree
 * wants.
 */

#ifndef _FRR_BGP_EVPN_ATTACH_DECIDE_H
#define _FRR_BGP_EVPN_ATTACH_DECIDE_H

#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

struct bgp_evpn_attach_facts {
	/* the domain is attached to an instance */
	bool attached;
	/* that instance ends now, by a commit or by itself */
	bool holder_ends;
	/* the final tree has that same domain, by its name, enabled */
	bool domain_stays;
	/* and its underlay is that same instance */
	bool underlay_stays;
	/* the instances of the final tree are made: one can be taken */
	bool made;
	/* the final tree has a domain, enabled, and its instance is there */
	bool wanted_runs;
	/* bgpd ends */
	bool stops;
};

enum bgp_evpn_attach_act {
	BGP_EVPN_ATTACH_NONE = 0,
	/* it is where it should be */
	BGP_EVPN_ATTACH_KEEP,
	/* all is withdrawn, the instance goes on without the domain and its settings */
	BGP_EVPN_ATTACH_LEAVE_STAYING,
	/* all ends with the instance, no setting is written to it */
	BGP_EVPN_ATTACH_LEAVE_ENDING,
	/* all is freed and nobody is told */
	BGP_EVPN_ATTACH_LEAVE_SILENT,
	/* the reference is taken, zebra is asked for all it has */
	BGP_EVPN_ATTACH_TAKE,
};

extern enum bgp_evpn_attach_act bgp_evpn_attach_decide(const struct bgp_evpn_attach_facts *facts);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_BGP_EVPN_ATTACH_DECIDE_H */
