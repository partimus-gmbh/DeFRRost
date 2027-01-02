// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "bgpd/bgp_vpn_export.h"

#define NO_PICK UINT_MAX

static bool rd_same(const struct prefix_rd *a, const struct prefix_rd *b)
{
	if (!a || !b)
		return a == b;
	return !memcmp(a->val, b->val, sizeof(a->val));
}

/* A wanted k takes over a copy of t, a transport that is not wanted. */
static bool takes_over(uint8_t k, uint8_t t)
{
	switch (k) {
	case BGP_VPN_EXPORT_MPLS:
	case BGP_VPN_EXPORT_SRV6:
		return t == BGP_VPN_EXPORT_NULL_LABEL;
	case BGP_VPN_EXPORT_NULL_LABEL:
		return t == BGP_VPN_EXPORT_MPLS;
	}
	return false;
}

static bool picked(const unsigned int *pick, unsigned int i)
{
	for (unsigned int k = 0; k < BGP_VPN_EXPORT_TRANSPORTS; k++)
		if (pick[k] == i)
			return true;
	return false;
}

/*
 * The first copy at rd not chosen yet whose transport matches: t itself
 * (takeover false) or one k takes over and keys does not want, not removed
 * (removed false) or removed.
 */
static unsigned int find(const struct bgp_vpn_export_have *have, unsigned int n,
			 const struct prefix_rd *rd, uint8_t keys, uint8_t k, bool takeover,
			 bool removed, const unsigned int *pick)
{
	for (unsigned int i = 0; i < n; i++) {
		if (have[i].removed != removed || !rd_same(have[i].rd, rd) || picked(pick, i))
			continue;
		if (takeover ? (takes_over(k, have[i].transport) &&
				!(keys & BGP_VPN_EXPORT_BIT(have[i].transport)))
			     : have[i].transport == k)
			return i;
	}
	return NO_PICK;
}

static bool duplicate(const struct bgp_vpn_export_have *have, unsigned int i)
{
	for (unsigned int j = 0; j < i; j++)
		if (!have[j].removed && have[j].transport == have[i].transport &&
		    rd_same(have[j].rd, have[i].rd))
			return true;
	return false;
}

unsigned int bgp_vpn_export_plan(const struct bgp_vpn_export_outcome *outcome,
				 const struct bgp_vpn_export_have *have, unsigned int n,
				 struct bgp_vpn_export_op *ops)
{
	unsigned int pick[BGP_VPN_EXPORT_TRANSPORTS];
	uint8_t keys = 0;
	unsigned int count = 0;

	if (outcome->verdict == BGP_VPN_EXPORT_EXPORT)
		keys = outcome->keys;

	for (unsigned int k = 0; k < BGP_VPN_EXPORT_TRANSPORTS; k++)
		pick[k] = NO_PICK;
	for (uint8_t t = BGP_VPN_EXPORT_MPLS; t <= BGP_VPN_EXPORT_TRANSPORTS; t++) {
		unsigned int *p = &pick[t - 1];

		if (!(keys & BGP_VPN_EXPORT_BIT(t)))
			continue;
		*p = find(have, n, outcome->rd, keys, t, false, false, pick);
		if (*p == NO_PICK)
			*p = find(have, n, outcome->rd, keys, t, false, true, pick);
		if (*p == NO_PICK)
			*p = find(have, n, outcome->rd, keys, t, true, false, pick);
		if (*p == NO_PICK)
			*p = find(have, n, outcome->rd, keys, t, true, true, pick);
	}

	for (unsigned int i = 0; i < n; i++) {
		if (have[i].removed || picked(pick, i))
			continue;
		ops[count++] = (struct bgp_vpn_export_op){
			.kind = BGP_VPN_EXPORT_OP_REMOVE,
			.have = i,
			.duplicate = duplicate(have, i),
		};
	}

	for (uint8_t t = BGP_VPN_EXPORT_MPLS; t <= BGP_VPN_EXPORT_TRANSPORTS; t++) {
		unsigned int i = pick[t - 1];

		if (!(keys & BGP_VPN_EXPORT_BIT(t)))
			continue;
		if (i == NO_PICK) {
			ops[count++] = (struct bgp_vpn_export_op){
				.kind = BGP_VPN_EXPORT_OP_ADD,
				.transport = t,
			};
			continue;
		}
		if (have[i].transport != t)
			ops[count++] = (struct bgp_vpn_export_op){
				.kind = BGP_VPN_EXPORT_OP_RETAG,
				.transport = t,
				.have = i,
			};
		ops[count++] = (struct bgp_vpn_export_op){
			.kind = have[i].removed ? BGP_VPN_EXPORT_OP_RESTORE
						: BGP_VPN_EXPORT_OP_WRITE,
			.transport = t,
			.have = i,
		};
	}

	ops[count++] = (struct bgp_vpn_export_op){
		.kind = BGP_VPN_EXPORT_OP_WAIT,
		.wait = outcome->verdict == BGP_VPN_EXPORT_WAIT ? outcome->wait : 0,
	};
	if (outcome->verdict == BGP_VPN_EXPORT_OUT)
		ops[count++] = (struct bgp_vpn_export_op){
			.kind = BGP_VPN_EXPORT_OP_LABEL_GO,
		};
	return count;
}
