// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The stand-ins of test_bgp_policy_step.c and what they stand for.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_TEST_BGP_POLICY_STEP_H
#define _FRR_TEST_BGP_POLICY_STEP_H

#include "bgpd/bgpd.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_updgrp.h"

extern bool __real_bgp_session_record_af(struct peer *peer, afi_t afi, safi_t safi,
					 unsigned int acts);
extern bool __wrap_bgp_session_record_af(struct peer *peer, afi_t afi, safi_t safi,
					 unsigned int acts);
extern void __real_bgp_conditional_adv_config_changed(struct peer *peer, afi_t afi, safi_t safi);
extern void __wrap_bgp_conditional_adv_config_changed(struct peer *peer, afi_t afi, safi_t safi);
extern void __real_bgp_route_refresh_send(struct peer_connection *connection, afi_t afi,
					  safi_t safi, uint8_t orf_type, uint8_t when_to_refresh,
					  int remove, uint8_t subtype);
extern void __wrap_bgp_route_refresh_send(struct peer_connection *connection, afi_t afi,
					  safi_t safi, uint8_t orf_type, uint8_t when_to_refresh,
					  int remove, uint8_t subtype);
extern void __real_subgroup_announce_route(struct update_subgroup *subgrp, bool all_routes);
extern void __wrap_subgroup_announce_route(struct update_subgroup *subgrp, bool all_routes);
extern void __real_subgroup_default_originate(struct update_subgroup *subgrp);
extern void __wrap_subgroup_default_originate(struct update_subgroup *subgrp);
extern void __real_bgp_static_update(struct bgp *bgp, const struct prefix *p, struct bgp_static *s,
				     afi_t afi, safi_t safi);
extern void __wrap_bgp_static_update(struct bgp *bgp, const struct prefix *p, struct bgp_static *s,
				     afi_t afi, safi_t safi);
extern bool __real_bgp_aggregate_route(struct bgp *bgp, const struct prefix *p, afi_t afi,
				       safi_t safi, struct bgp_aggregate *aggregate);
extern bool __wrap_bgp_aggregate_route(struct bgp *bgp, const struct prefix *p, afi_t afi,
				       safi_t safi, struct bgp_aggregate *aggregate);
extern void __real_bgp_aggregate_toggle_suppressed(struct bgp_aggregate *aggregate,
						   struct bgp *bgp, const struct prefix *p,
						   afi_t afi, safi_t safi, bool suppress);
extern void __wrap_bgp_aggregate_toggle_suppressed(struct bgp_aggregate *aggregate,
						   struct bgp *bgp, const struct prefix *p,
						   afi_t afi, safi_t safi, bool suppress);
extern void __real_bgp_zebra_announce_table(struct bgp *bgp, afi_t afi, safi_t safi);
extern void __wrap_bgp_zebra_announce_table(struct bgp *bgp, afi_t afi, safi_t safi);
extern int __real_bgp_redistribute_resend(struct bgp *bgp, afi_t afi, int type,
					  unsigned short instance);
extern int __wrap_bgp_redistribute_resend(struct bgp *bgp, afi_t afi, int type,
					  unsigned short instance);
extern int __real_bgp_redistribute_set(struct bgp *bgp, afi_t afi, int type,
				       unsigned short instance, bool changed);
extern int __wrap_bgp_redistribute_set(struct bgp *bgp, afi_t afi, int type,
				       unsigned short instance, bool changed);

extern void __real_vpn_leak_hold_note(struct bgp *bgp, afi_t afi, enum vpn_policy_direction dir,
				      bool install, bool shrinks);
extern void __wrap_vpn_leak_hold_note(struct bgp *bgp, afi_t afi, enum vpn_policy_direction dir,
				      bool install, bool shrinks);
extern void __real_bgp_evpn_type5_vrf_pass(struct bgp *bgp_vrf);
extern void __wrap_bgp_evpn_type5_vrf_pass(struct bgp *bgp_vrf);

#endif /* _FRR_TEST_BGP_POLICY_STEP_H */
