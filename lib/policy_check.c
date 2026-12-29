// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What a place that names a policy cannot apply.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "policy_check.h"
#include "printfrr.h"

static const char *const place_names[POLICY_PLACE_END] = {
	[POLICY_PLACE_IMPORT] = "import-policy",
	[POLICY_PLACE_EXPORT] = "export-policy",
	[POLICY_PLACE_UNSUPPRESS] = "unsuppress-policy",
	[POLICY_PLACE_ALLOW_OWN_AS] = "allow-own-as-policy",
	[POLICY_PLACE_ADVERTISE] = "advertise-policy",
	[POLICY_PLACE_CONDITION] = "condition-policy",
	[POLICY_PLACE_DEFAULT_ORIGINATE] = "default-originate",
	[POLICY_PLACE_RIB] = "rib-policy",
	[POLICY_PLACE_NETWORK] = "network",
	[POLICY_PLACE_VPN_STATIC] = "static-route",
	[POLICY_PLACE_AGGREGATE] = "aggregate",
	[POLICY_PLACE_SUPPRESS] = "suppress-policy",
	[POLICY_PLACE_REDISTRIBUTE] = "redistribute",
	[POLICY_PLACE_LEAK_IMPORT] = "vpn-leaking-import",
	[POLICY_PLACE_LEAK_EXPORT] = "vpn-leaking-export",
	[POLICY_PLACE_SRV6_SID] = "srv6-sid-export",
	[POLICY_PLACE_TENANT_EXPORT] = "ip-prefix-routes",
	[POLICY_PLACE_INSTALL_FILTER] = "install-filter",
	[POLICY_PLACE_NEXT_HOP_FILTER] = "next-hop-filter",
	[POLICY_PLACE_KERNEL_IMPORT] = "kernel-table-import",
};

static const char *const family_names[POLICY_FAMILY_END] = {
	[POLICY_FAMILY_IPV4_UNICAST] = "ipv4-unicast",
	[POLICY_FAMILY_IPV6_UNICAST] = "ipv6-unicast",
	[POLICY_FAMILY_IPV4_MULTICAST] = "ipv4-multicast",
	[POLICY_FAMILY_IPV6_MULTICAST] = "ipv6-multicast",
	[POLICY_FAMILY_IPV4_LABELED] = "ipv4-labeled-unicast",
	[POLICY_FAMILY_IPV6_LABELED] = "ipv6-labeled-unicast",
	[POLICY_FAMILY_IPV4_VPN] = "ipv4-vpn",
	[POLICY_FAMILY_IPV6_VPN] = "ipv6-vpn",
	[POLICY_FAMILY_EVPN] = "l2vpn-evpn",
};

const char *policy_place_name(enum policy_place place)
{
	return place < POLICY_PLACE_END ? place_names[place] : NULL;
}

const char *policy_family_name(enum policy_family family)
{
	return family < POLICY_FAMILY_END ? family_names[family] : NULL;
}

bool policy_place_has_family(enum policy_place place, enum policy_family family)
{
	return place < POLICY_PLACE_END && family < POLICY_FAMILY_END;
}

const char *policy_check_leaf(const struct policy_binding *binding, const char *path)
{
	return NULL;
}

bool policy_check_chain(const struct lyd_node *policy, const struct policy_binding *binding,
			const char *const *chain, size_t count, char *errmsg, size_t errmsg_len)
{
	return true;
}
