// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What bgpd asks a chain of policies: one function for each place that has one.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "bgpd/bgp_policy_ask.h"

bool bgp_policy_ask_import(const struct policy_chain *chain, afi_t afi, safi_t safi,
			   struct peer *peer, struct bgp_dest *dest, struct bgp_labels *labels,
			   struct attr *attr, uint32_t *color)
{
	return false;
}

bool bgp_policy_ask_own_as(const struct policy_chain *chain, afi_t afi, safi_t safi,
			   struct peer *peer, struct bgp_dest *dest, struct bgp_labels *labels,
			   const struct attr *attr)
{
	return false;
}

bool bgp_policy_ask_export(const struct policy_chain *chain, afi_t afi, safi_t safi,
			   struct peer *to, struct peer *from, struct bgp_dest *dest,
			   const struct bgp_path_info *path, bool decide_only, struct attr *attr)
{
	return false;
}

bool bgp_policy_ask_advertise(const struct policy_chain *chain, afi_t afi, safi_t safi,
			      struct peer *to, struct peer *from, struct bgp_dest *dest,
			      const struct bgp_path_info *path, struct attr *attr)
{
	return false;
}

bool bgp_policy_ask_shown(const struct policy_chain *chain, afi_t afi, safi_t safi,
			  struct peer *to, const struct prefix *p, struct attr *attr)
{
	return false;
}

bool bgp_policy_ask_path(const struct policy_chain *chain, afi_t afi, safi_t safi,
			 struct bgp_dest *dest, const struct bgp_path_info *path)
{
	return false;
}

bool bgp_policy_ask_rib(const struct policy_chain *chain, afi_t afi, safi_t safi,
			const struct bgp_path_info *path, struct attr *told)
{
	return false;
}

bool bgp_policy_ask_made(const struct policy_chain *chain, afi_t afi, safi_t safi,
			 const struct bgp *instance, const struct prefix *p, uint8_t type,
			 struct attr *attr, uint32_t *color)
{
	return false;
}

bool bgp_policy_ask_default(const struct policy_chain *chain, afi_t afi, safi_t safi,
			    const struct bgp *instance, struct bgp_dest *dest,
			    const struct bgp_path_info *path, const struct attr *attr,
			    struct attr *made, struct policy_result *result)
{
	return false;
}

bool bgp_policy_ask_suppress(const struct policy_chain *chain, afi_t afi, safi_t safi,
			     const struct bgp *instance, const struct bgp_path_info *path)
{
	return false;
}

bool bgp_policy_ask_srv6_sid(const struct policy_chain *chain, afi_t afi, safi_t safi,
			     const struct bgp *instance, struct bgp_dest *dest,
			     const struct bgp_path_info *path)
{
	return false;
}

bool bgp_policy_ask_leak(const struct policy_chain *chain, afi_t afi, safi_t safi,
			 struct peer *peer, const struct bgp_path_info *path, struct attr *attr,
			 struct prefix *hop, uint32_t *color)
{
	return false;
}

bool bgp_policy_ask_tenant_export(const struct policy_chain *chain, afi_t afi, safi_t safi,
				  const struct bgp *tenant, const struct prefix *p,
				  struct bgp_dest *dest, const struct bgp_path_info *path,
				  const struct attr *attr, struct attr **mapped)
{
	return false;
}

bool bgp_policy_answers(const struct policy_chain *chain, enum policy_question question, afi_t afi,
			safi_t safi)
{
	return false;
}
