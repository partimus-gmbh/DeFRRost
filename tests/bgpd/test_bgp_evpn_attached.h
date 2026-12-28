// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * An EVPN domain that runs over an instance a test made by hand, without a
 * commit (bgpd/bgp_evpn_attach.h). Each program includes this once.
 */

#ifndef _TESTS_BGPD_EVPN_ATTACHED_H
#define _TESTS_BGPD_EVPN_ATTACHED_H

#include <zebra.h>

#include "bgpd/bgpd.h"
#include "bgpd/bgp_evpn_attach.h"
#include "bgpd/bgp_evpn_domain.h"

static struct bgp_evpn_attachment test_attachment;

static inline void test_evpn_detached(void)
{
	bm->bgp_evpn = NULL;
	if (!test_attachment.transport)
		return;
	test_attachment.transport->evpn_attachment = NULL;
	test_attachment.domain->attachment = NULL;
	test_attachment.transport = NULL;
}

static inline void test_evpn_attached(struct bgp *bgp)
{
	test_evpn_detached();
	if (!bgp_evpn_domain_first()) {
		bgp_evpn_domain_update_begin();
		bgp_evpn_domain_declare("test", "test", "test", false);
		bgp_evpn_domain_update_end();
	}
	test_attachment.domain = bgp_evpn_domain_find("test");
	test_attachment.transport = bgp;
	test_attachment.domain->attachment = &test_attachment;
	bgp->evpn_attachment = &test_attachment;
	bm->bgp_evpn = bgp;
}

#endif /* _TESTS_BGPD_EVPN_ATTACHED_H */
