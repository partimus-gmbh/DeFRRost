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
#include "bgpd/bgp_evpn_mh.h"

static struct bgp_evpn_attachment *test_attachment;

static inline void test_evpn_detached(void)
{
	struct bgp *bgp = test_attachment ? test_attachment->transport : NULL;

	if (!bgp)
		return;
	bgp_evpn_attachment_free(test_attachment);
	test_attachment = NULL;
	/* that of test_evpn_attached(): the instance is the test's to free */
	bgp->lock--;
}

static inline void test_evpn_attached(struct bgp *bgp)
{
	test_evpn_detached();
	if (!bgp_evpn_domain_first()) {
		bgp_evpn_domain_update_begin();
		bgp_evpn_domain_declare("test", "test", "test", false);
		bgp_evpn_domain_update_end();
	}
	/* a test made it, and it does not end with the last lock */
	bgp_lock(bgp);
	test_attachment = bgp_evpn_attachment_new(bgp_evpn_domain_find("test"), bgp);
}

/* The segment esi in the domain that has it, NULL without one. */
static inline struct bgp_evpn_es *test_evpn_segment(const esi_t *esi)
{
	struct bgp_evpn_attachment *att = NULL;
	struct bgp_evpn_es *es = NULL;

	while (!es && (att = bgp_evpn_attachment_next(att)))
		es = bgp_evpn_es_find(att->transport, esi);
	return es;
}

#endif /* _TESTS_BGPD_EVPN_ATTACHED_H */
