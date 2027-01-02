// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The state of a declared EVPN domain, told from the facts read when it is
 * asked: a pure function, without I/O and without state of its own.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _BGP_EVPN_DOMAIN_STATUS_H
#define _BGP_EVPN_DOMAIN_STATUS_H

#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Why EVPN does not run for a domain, in the order evpn_domain_status() tells them. */
enum evpn_domain_reason {
	/* EVPN runs for the domain */
	EVPN_DOMAIN_REASON_NONE = 0,
	/* the tree disables the domain's transport (transport/vxlan/admin-state) */
	EVPN_DOMAIN_REASON_TRANSPORT_DISABLED,
	/* no BGP instance runs in the VRF of the domain's underlay */
	EVPN_DOMAIN_REASON_NO_UNDERLAY_BGP,
	/* the underlay's instance runs, EVPN is not on in it */
	EVPN_DOMAIN_REASON_NOT_ON_IN_BGP,
};

/* The facts of one domain at the call. */
struct evpn_domain_facts {
	/* the tree disables the domain's transport */
	bool transport_disabled;
	/* a BGP instance runs in the VRF of the domain's underlay */
	bool underlay_bgp_runs;
	/* that instance holds the EVPN role and EVPN is on in it */
	bool on_in_bgp;
	/* bgpd knows the underlay's VRF as active */
	bool vrf_active;
};

struct evpn_domain_status {
	/* EVPN runs for the domain */
	bool on;
	/* EVPN_DOMAIN_REASON_NONE exactly when on */
	enum evpn_domain_reason reason;
	/* the fact of the same name, beside the state: it never changes on or reason */
	bool vrf_active;
};

/*
 * The state of a domain with facts: on where its transport is not disabled,
 * its underlay's BGP runs and EVPN is on in it. Off with the first reason
 * of enum evpn_domain_reason that holds.
 */
extern struct evpn_domain_status evpn_domain_status(const struct evpn_domain_facts *facts);

/* reason for the shows: a fixed string, "" for EVPN_DOMAIN_REASON_NONE. */
extern const char *evpn_domain_reason_str(enum evpn_domain_reason reason);

#ifdef __cplusplus
}
#endif

#endif /* _BGP_EVPN_DOMAIN_STATUS_H */
