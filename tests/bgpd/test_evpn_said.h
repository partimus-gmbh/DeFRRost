// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * What zebra says of a bridge domain in its add, for a test that knows the
 * number of the SVI's VRF: the judgment that zebra makes by the VRFs there are.
 */

#ifndef _TESTS_BGPD_TEST_EVPN_SAID_H
#define _TESTS_BGPD_TEST_EVPN_SAID_H

#include "vrf.h"
#include "zapi_evpn.h"

/* name NULL or without a tenant: layer 2 only. svi 0: no SVI. linux_vrf: the VRF of the tenant. */
static inline const struct zapi_evpn_l2_said *
l2_said_in(const struct zapi_evpn_name *name, const char *linux_vrf, const struct ipaddr *source,
	   vrf_id_t vrf_id, struct in_addr group, ifindex_t svi)
{
	static struct zapi_evpn_l2_said said;
	struct vrf *vrf;

	said = (struct zapi_evpn_l2_said){ .source = *source, .group = group };
	if (!name || !name->tenant[0])
		return &said;
	strlcpy(said.linux_vrf, linux_vrf, sizeof(said.linux_vrf));
	vrf = vrf_lookup_by_name(said.linux_vrf);
	if (!svi)
		said.svi = ZAPI_EVPN_SVI_NONE;
	else if (!vrf || !vrf_is_enabled(vrf))
		said.svi = ZAPI_EVPN_SVI_NO_VRF;
	else
		said.svi = vrf->vrf_id == vrf_id ? ZAPI_EVPN_SVI_ROUTED : ZAPI_EVPN_SVI_OUTSIDE;
	return &said;
}

/* The same for a tenant whose VRF has its name */
static inline const struct zapi_evpn_l2_said *l2_said(const struct zapi_evpn_name *name,
						      const struct ipaddr *source, vrf_id_t vrf_id,
						      struct in_addr group, ifindex_t svi)
{
	return l2_said_in(name, name ? name->tenant : "", source, vrf_id, group, svi);
}

#endif /* _TESTS_BGPD_TEST_EVPN_SAID_H */
