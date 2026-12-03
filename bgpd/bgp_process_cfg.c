// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Configuration API of what is not of one BGP instance, see
 * bgp_process_cfg.h. The bodies of the setters are the ones of the
 * classic CLI handlers: the same order of side effects, the same result
 * when the value is already set.
 */

#include <zebra.h>

#include "linklist.h"
#include "vrf.h"

#include "ipaddr.h"
#include "prefix.h"
#include "zclient.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_instance_cfg.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_evpn_mh.h"
#include "bgpd/bgp_process_cfg.h"

/*
 * Options of the process and the BGP knobs of an interface.
 */

/* The local MAC of a VNI of the default instance. */

enum bgp_cfg_result bgp_default_instance_rule(bool usable, struct bgp_cfg_out *out)
{
	if (!usable) {
		bgp_cfg_out_add(out, "Default BGP instance is not there\n");
		return BGP_CFG_WARNED;
	}

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_process_local_mac_check(const struct bgp *bgp, struct bgp_cfg_out *out)
{
	return bgp_default_instance_rule(bgp && !IS_BGP_INSTANCE_HIDDEN(bgp), out);
}

enum bgp_cfg_result bgp_process_local_mac_set(struct bgp *bgp, vni_t vni, struct ethaddr mac,
					      uint32_t seq, struct bgp_cfg_out *out)
{
	struct ipaddr ip;
	int rv;

	memset(&ip, 0, sizeof(ip));

	rv = bgp_evpn_local_macip_add(bgp, vni, &mac, &ip, 0 /* flags */, 0 /* arp_nd */, seq,
				      zero_esi);
	if (rv < 0) {
		bgp_cfg_out_add(out, "Internal error\n");
		return BGP_CFG_WARNED;
	}

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_process_local_mac_unset(struct bgp *bgp, vni_t vni, struct ethaddr mac,
						struct bgp_cfg_out *out)
{
	struct ipaddr ip;
	int rv;

	memset(&ip, 0, sizeof(ip));

	rv = bgp_evpn_local_macip_del(bgp, vni, &mac, &ip, ZEBRA_NEIGH_ACTIVE);
	if (rv < 0) {
		bgp_cfg_out_add(out, "Internal error\n");
		return BGP_CFG_WARNED;
	}

	return BGP_CFG_OK;
}

/*
 * Graceful restart and graceful shutdown as given outside an instance:
 * they write the state of the process and then walk every instance. The
 * forms of one instance are in bgp_instance_cfg.c.
 */

/*
 * Update delay and the router advertisements for IPv6 as given outside an
 * instance: they write the state of the process and then walk every
 * instance. The forms of one instance are in bgp_instance_cfg.c.
 */

enum bgp_cfg_result bgp_global_update_delay_instance_rule(uint16_t global_update_delay,
							  uint16_t instance_update_delay,
							  const char *vrf_name,
							  struct bgp_cfg_out *out)
{
	if (global_update_delay == BGP_UPDATE_DELAY_DEFAULT &&
	    instance_update_delay != BGP_UPDATE_DELAY_DEFAULT) {
		bgp_cfg_out_add(out, "%% update-delay configuration found in vrf %s\n", vrf_name);
		return BGP_CFG_WARNED;
	}

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_global_update_delay_set_rule(bool instance_conflict, uint16_t update_delay,
						     uint16_t establish_wait,
						     struct bgp_cfg_out *out)
{
	if (instance_conflict) {
		bgp_cfg_out_add(out, "%%Failed: global update-delay config not permitted\n");
		return BGP_CFG_WARNED;
	}

	return bgp_update_delay_wait_rule(update_delay, establish_wait, out);
}

enum bgp_cfg_result bgp_global_update_delay_set_check(uint16_t update_delay,
						      uint16_t establish_wait,
						      struct bgp_cfg_out *out)
{
	struct listnode *node;
	struct bgp *bgp;
	bool vrf_cfg = false;

	/*
	 * See if update-delay is set per-vrf and warn user to delete it
	 * Note that we only need to check this if this is the first time
	 * setting the global config.
	 */
	if (bm->v_update_delay == BGP_UPDATE_DELAY_DEFAULT) {
		for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp)) {
			const char *vrf_name = bgp->name;

			if (bgp->inst_type == BGP_INSTANCE_TYPE_DEFAULT)
				vrf_name = VRF_DEFAULT_NAME;
			if (bgp_global_update_delay_instance_rule(bm->v_update_delay,
								  bgp->v_update_delay, vrf_name,
								  out) != BGP_CFG_OK)
				vrf_cfg = true;
		}
	}

	return bgp_global_update_delay_set_rule(vrf_cfg, update_delay, establish_wait, out);
}

enum bgp_cfg_result bgp_global_update_delay_set(uint16_t update_delay, uint16_t establish_wait)
{
	struct listnode *node, *nnode;
	struct bgp *bgp;

	bm->v_update_delay = update_delay;
	bm->v_establish_wait = establish_wait;

	for (ALL_LIST_ELEMENTS(bm->bgp, node, nnode, bgp)) {
		bgp->v_update_delay = bm->v_update_delay;
		bgp->v_establish_wait = bm->v_establish_wait;
	}

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_global_update_delay_unset(void)
{
	struct listnode *node, *nnode;
	struct bgp *bgp;

	bm->v_update_delay = BGP_UPDATE_DELAY_DEFAULT;
	bm->v_establish_wait = bm->v_update_delay;

	for (ALL_LIST_ELEMENTS(bm->bgp, node, nnode, bgp)) {
		bgp->v_update_delay = bm->v_update_delay;
		bgp->v_establish_wait = bm->v_establish_wait;
	}

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_global_ipv6_auto_ra_set(void)
{
	struct listnode *node, *nnode;
	struct bgp *bgp;

	UNSET_FLAG(bm->flags, BM_FLAG_IPV6_NO_AUTO_RA);
	for (ALL_LIST_ELEMENTS(bm->bgp, node, nnode, bgp))
		UNSET_FLAG(bgp->flags, BGP_FLAG_IPV6_NO_AUTO_RA);

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_global_ipv6_auto_ra_unset(void)
{
	struct listnode *node, *nnode;
	struct bgp *bgp;

	SET_FLAG(bm->flags, BM_FLAG_IPV6_NO_AUTO_RA);
	for (ALL_LIST_ELEMENTS(bm->bgp, node, nnode, bgp))
		SET_FLAG(bgp->flags, BGP_FLAG_IPV6_NO_AUTO_RA);

	return BGP_CFG_OK;
}
