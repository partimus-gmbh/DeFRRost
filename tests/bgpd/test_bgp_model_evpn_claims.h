// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The stand-in of the unit program of the RD index claims of the model's
 * bridge domains (test_bgp_model_evpn_claims.c), linked in place of
 * _event_add_event (--wrap, tests/bgpd/subdir.am): an event bgpd adds
 * while the program says so runs at once.
 */

#ifndef _FRR_TEST_BGP_MODEL_EVPN_CLAIMS_H
#define _FRR_TEST_BGP_MODEL_EVPN_CLAIMS_H

#include "frrevent.h"

extern void __wrap__event_add_event(const struct xref_eventsched *xref, struct event_loop *m,
				    void (*fn)(struct event *), void *arg, int val,
				    struct event **tref);
extern void __real__event_add_event(const struct xref_eventsched *xref, struct event_loop *m,
				    void (*fn)(struct event *), void *arg, int val,
				    struct event **tref);

#endif /* _FRR_TEST_BGP_MODEL_EVPN_CLAIMS_H */
