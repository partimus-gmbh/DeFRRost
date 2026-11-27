// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * frr-services: derived values and checks across the whole candidate.
 *
 * mgmtd and zebra compile this file. The candidate validation and zebra's
 * objects use the same derivation, so a value that validation accepts as
 * unique is the value zebra uses.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include <zebra.h>

#include "darr.h"
#include "northbound.h"
#include "yang.h"
#include "yang_wrappers.h"

#include "zebra/zebra_services.h"

const char *zsvc_l3vpn_vrf(const struct lyd_node *l3vpn, bool *configured)
{
	bool has_vrf = yang_dnode_exists(l3vpn, "vrf");

	if (configured)
		*configured = has_vrf;
	return yang_dnode_get_string(l3vpn, has_vrf ? "vrf" : "name");
}

bool zsvc_gateway_mac(const struct lyd_node *gw, bool ipv6, struct ethaddr *mac)
{
	const char *value = yang_dnode_get_string(gw, "mac");

	if (!strmatch(value, "auto")) {
		yang_str2mac(value, mac);
		return true;
	}

	/* The VRRP virtual MAC: 00:00:5e:00:01:<id> (IPv4), :02:<id> (IPv6). */
	*mac = (struct ethaddr){
		.octet = { 0x00, 0x00, 0x5e, 0x00, ipv6 ? 0x02 : 0x01,
			   yang_dnode_get_uint8(gw, "id") },
	};
	return false;
}

/* ------------------------------------------------------------------ */
/* checks                                                              */
/* ------------------------------------------------------------------ */

/* One use of a value that must be unique. Strings are copied, not shared. */
struct svc_use {
	char key[80];	/* compared first */
	uint32_t num;	/* compared second */
	char what[144]; /* names the user, for the error message */
};

static int svc_use_cmp(const void *a, const void *b)
{
	const struct svc_use *x = a, *y = b;
	int r = strcmp(x->key, y->key);

	if (r)
		return r;
	return (x->num > y->num) - (x->num < y->num);
}

static struct svc_use *svc_use_add(struct svc_use **uses, const char *key, uint32_t num,
				   const char *what)
{
	struct svc_use *u = darr_append(*uses);

	strlcpy(u->key, key, sizeof(u->key));
	u->num = num;
	strlcpy(u->what, what, sizeof(u->what));
	return u;
}

/*
 * Sort the uses and find the first duplicate. Sorting finds duplicates
 * without comparing every pair. Returns the index of the second use of a
 * duplicate, or -1.
 */
static int svc_find_duplicate(struct svc_use *uses)
{
	uint i;

	if (darr_len(uses) > 1)
		qsort(uses, darr_len(uses), sizeof(*uses), svc_use_cmp);
	for (i = 1; i < darr_len(uses); i++)
		if (!svc_use_cmp(&uses[i - 1], &uses[i]))
			return i;
	return -1;
}

/*
 * Within an IRB a virtual MAC belongs to one gateway: the bridge sees one
 * Ethernet address, whatever the address family. A dual-stack gateway may
 * use its MAC for both families, another gateway ID may not claim it.
 */
static int svc_check_irb(const char *vpls_name, const struct lyd_node *vpls, char *errmsg,
			 size_t errmsg_len)
{
	const struct lyd_node *irb = yang_dnode_get(vpls, "irb");
	const struct lyd_node *gw;
	struct svc_use *uses = NULL;
	int ret = NB_OK;
	uint i;

	if (!irb)
		return NB_OK;

	LY_LIST_FOR (lyd_child(irb), gw) {
		bool af[2];
		char id[8];

		if (strcmp(gw->schema->name, "gateway"))
			continue;
		af[0] = yang_dnode_exists(gw, "ipv4");
		af[1] = yang_dnode_exists(gw, "ipv6/link-local");
		snprintfrr(id, sizeof(id), "%u", yang_dnode_get_uint8(gw, "id"));

		for (int ipv6 = 0; ipv6 < 2; ipv6++) {
			char macstr[ETHER_ADDR_STRLEN];
			struct ethaddr mac;

			if (!af[ipv6])
				continue;
			zsvc_gateway_mac(gw, ipv6, &mac);
			prefix_mac2str(&mac, macstr, sizeof(macstr));
			svc_use_add(&uses, macstr, yang_dnode_get_uint8(gw, "id"), id);
		}
	}

	/* Sorted by (MAC, ID): the same MAC with another ID is a collision. */
	if (darr_len(uses) > 1)
		qsort(uses, darr_len(uses), sizeof(*uses), svc_use_cmp);
	for (i = 1; i < darr_len(uses); i++) {
		if (strcmp(uses[i - 1].key, uses[i].key) || uses[i - 1].num == uses[i].num)
			continue;
		snprintfrr(errmsg, errmsg_len, "Gateways %s and %s of %s both use virtual MAC %s",
			   uses[i - 1].what, uses[i].what, vpls_name, uses[i].key);
		ret = NB_ERR_VALIDATION;
		break;
	}

	darr_free(uses);
	return ret;
}

int zebra_services_validate_candidate(const struct nb_config *candidate,
				      const struct nb_config_cbs *changes, char *errmsg,
				      size_t errmsg_len)
{
	const struct lyd_node *services, *l3vpn, *vpls, *dom;
	struct svc_use *vrfs = NULL, *vnis = NULL;
	int dup, ret = NB_OK;

	services = yang_dnode_get(candidate->dnode, "/frr-services:services");
	if (!services)
		return NB_OK;

	LY_LIST_FOR (lyd_child(services), l3vpn) {
		if (strcmp(l3vpn->schema->name, "l3vpn"))
			continue;

		svc_use_add(&vrfs, zsvc_l3vpn_vrf(l3vpn, NULL), 0,
			    yang_dnode_get_string(l3vpn, "name"));

		LY_LIST_FOR (lyd_child(l3vpn), vpls) {
			char name[144];

			if (strcmp(vpls->schema->name, "vpls"))
				continue;
			snprintfrr(name, sizeof(name), "l3vpn %s vpls %s",
				   yang_dnode_get_string(l3vpn, "name"),
				   yang_dnode_get_string(vpls, "name"));

			ret = svc_check_irb(name, vpls, errmsg, errmsg_len);
			if (ret != NB_OK)
				goto done;

			LY_LIST_FOR (lyd_child(vpls), dom) {
				if (strcmp(dom->schema->name, "domain") ||
				    !yang_dnode_exists(dom, "evpn/vni"))
					continue;
				svc_use_add(&vnis, yang_dnode_get_string(dom, "name"),
					    yang_dnode_get_uint32(dom, "evpn/vni"), name);
			}
		}
	}

	/* The VRF name in use, configured or the l3vpn name, names one tenant. */
	dup = svc_find_duplicate(vrfs);
	if (dup >= 0) {
		snprintfrr(errmsg, errmsg_len, "VRF %s is used by l3vpn %s and l3vpn %s",
			   vrfs[dup].key, vrfs[dup - 1].what, vrfs[dup].what);
		ret = NB_ERR_VALIDATION;
		goto done;
	}

	/* A VNI names one bridge domain per domain. */
	dup = svc_find_duplicate(vnis);
	if (dup >= 0) {
		snprintfrr(errmsg, errmsg_len, "VNI %u is used twice in domain %s: %s and %s",
			   vnis[dup].num, vnis[dup].key, vnis[dup - 1].what, vnis[dup].what);
		ret = NB_ERR_VALIDATION;
	}

done:
	darr_free(vrfs);
	darr_free(vnis);
	return ret;
}

/* mgmtd's view of the module: no config callbacks, only the checks. */
const struct frr_yang_module_info frr_services_cli_info = {
	.name = "frr-services",
	.ignore_cfg_cbs = true,
	.validate_candidate = zebra_services_validate_candidate,
	.nodes = { { .xpath = NULL } },
};
