// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * frr-services: the value of an EVPN setting over the levels of the tree,
 * see zebra_services_resolve.h. mgmtd, zebra and bgpd compile this file.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include <zebra.h>

#include "printfrr.h"
#include "yang.h"
#include "yang_wrappers.h"

#include "zebra/zebra_services_resolve.h"

/*
 * The value of the leaf at path below node as the tree writes it, NULL
 * where node is NULL or has no such leaf. The leaves of the chains have no
 * schema default except those of services/evpn/rt2-irb-model, the bottom
 * of their chains, whose defaults are their unset values: a leaf that is
 * there has the value to take.
 */
static const char *svc_value(const struct lyd_node *node, const char *path)
{
	const struct lyd_node *leaf = node ? yang_dnode_get(node, path) : NULL;

	return leaf ? lyd_get_value(leaf) : NULL;
}

/* /frr-services:services of the tree of node, NULL if none. */
static const struct lyd_node *svc_top(const struct lyd_node *node)
{
	const struct lyd_node *top;

	while (node && lyd_parent(node))
		node = lyd_parent(node);
	for (top = node ? lyd_first_sibling(node) : NULL; top; top = top->next)
		if (!strcmp(top->schema->name, "services") &&
		    !strcmp(top->schema->module->name, "frr-services"))
			return top;
	return NULL;
}

/* The l3vpn block of a tenant: tenant itself, or the block of a vrf entry. */
static const struct lyd_node *svc_tenant_block(const struct lyd_node *tenant)
{
	if (tenant && tenant->schema->nodetype == LYS_LIST)
		return yang_dnode_get(tenant, "frr-services:l3vpn");
	return tenant;
}

static bool svc_is(const struct lyd_node *node, const char *name)
{
	return node && !strcmp(node->schema->name, name);
}

const struct lyd_node *zsvc_domain_named(const struct lyd_node *node, const char *name)
{
	const struct lyd_node *services = svc_top(node), *child;

	if (!services || !name)
		return NULL;
	LY_LIST_FOR (lyd_child(services), child)
		if (svc_is(child, "domain") && !strcmp(yang_dnode_get_string(child, "name"), name))
			return child;
	return NULL;
}

/* The domain entry of an IP-VRF or a BD (entry), NULL if its name names none. */
static const struct lyd_node *svc_domain_of(const struct lyd_node *entry)
{
	return entry ? zsvc_domain_named(entry, yang_dnode_get_string(entry, "name")) : NULL;
}

/* The IP-VRF entry of l3vpn in the domain named domain, NULL if none. */
static const struct lyd_node *svc_ipvrf(const struct lyd_node *l3vpn, const char *domain)
{
	const struct lyd_node *child;

	if (!domain)
		return NULL;
	LY_LIST_FOR (l3vpn ? lyd_child(l3vpn) : NULL, child)
		if (svc_is(child, "domain") &&
		    !strcmp(yang_dnode_get_string(child, "name"), domain))
			return child;
	return NULL;
}

/* An enable-disable leaf: its value, else unset. */
static bool svc_enabled(const struct lyd_node *node, const char *path, bool unset)
{
	const char *value = svc_value(node, path);

	return value ? !strcmp(value, "enable") : unset;
}

/*
 * The value of rt2-irb-model's leaf for tenant in the domain named domain,
 * NULL where no level has one: every leaf of the container comes
 * from the same levels, the most specific first.
 */
static const char *svc_rt2_value(const struct lyd_node *tenant, const char *domain,
				 const char *leaf)
{
	const struct lyd_node *l3vpn = svc_tenant_block(tenant);
	const char *value;
	char path[64];

	snprintfrr(path, sizeof(path), "evpn/rt2-irb-model/%s", leaf);
	value = svc_value(svc_ipvrf(l3vpn, domain), path);
	if (!value)
		value = svc_value(l3vpn, path);
	if (!value)
		value = svc_value(zsvc_domain_named(tenant, domain), path);
	if (!value)
		value = svc_value(svc_top(tenant), path);
	return value;
}

enum zsvc_rt2_send zsvc_resolve_rt2_send(const struct lyd_node *tenant, const char *domain)
{
	const char *value = svc_rt2_value(tenant, domain, "send");

	if (value && !strcmp(value, "asymmetric-only"))
		return ZSVC_RT2_ASYMMETRIC_ONLY;
	return ZSVC_RT2_PREFER_SYMMETRIC;
}

enum zsvc_rt2_receive zsvc_resolve_rt2_receive(const struct lyd_node *tenant, const char *domain)
{
	const char *value = svc_rt2_value(tenant, domain, "receive");

	if (value && !strcmp(value, "strip-symmetric"))
		return ZSVC_RT2_STRIP_SYMMETRIC;
	return ZSVC_RT2_ACCEPT_SYMMETRIC;
}

enum zsvc_flooding zsvc_resolve_flooding(const struct lyd_node *bd)
{
	const char *value = svc_value(bd, "evpn/flooding");

	if (!value)
		value = svc_value(svc_domain_of(bd), "evpn/flooding");
	if (value && !strcmp(value, "disable"))
		return ZSVC_FLOOD_DISABLE;
	return ZSVC_FLOOD_HEAD_END_REPLICATION;
}

bool zsvc_resolve_honor_immutable(const struct lyd_node *bd)
{
	static const char path[] = "evpn/arp-nd-community/receive-immutable-flag";
	const char *value = svc_value(bd, path);

	if (!value)
		value = svc_value(svc_domain_of(bd), path);
	if (!value)
		value = svc_value(bd ? svc_top(bd) : NULL, path);
	return !value || strcmp(value, "ignore");
}

static const char *svc_rt_dir(enum zsvc_rt_dir dir)
{
	return dir == ZSVC_RT_IMPORT ? "import" : "export";
}

enum zsvc_autort_format zsvc_resolve_autort_format(const struct lyd_node *entry,
						   enum zsvc_rt_dir dir)
{
	char path[64];
	const char *value;

	snprintfrr(path, sizeof(path), "evpn/route-target/%s/auto-route-target-format",
		   svc_rt_dir(dir));
	value = svc_value(entry, path);
	if (!value)
		value = svc_value(svc_domain_of(entry), "evpn/auto-route-target-format");
	if (value && !strcmp(value, "rfc8365"))
		return ZSVC_AUTORT_FORMAT_RFC8365;
	return ZSVC_AUTORT_FORMAT_AS_VNI;
}

enum zsvc_autort zsvc_resolve_autort(const struct lyd_node *entry, enum zsvc_rt_dir dir)
{
	char path[64];
	const char *value;

	snprintfrr(path, sizeof(path), "evpn/route-target/%s/auto-route-target", svc_rt_dir(dir));
	value = svc_value(entry, path);
	if (!value)
		return ZSVC_AUTORT_UNSET;
	if (!strcmp(value, "always"))
		return ZSVC_AUTORT_ALWAYS;
	if (!strcmp(value, "never"))
		return ZSVC_AUTORT_NEVER;
	return ZSVC_AUTORT_IF_NO_MANUAL;
}

void zsvc_resolve_dad(const struct lyd_node *domain, struct zsvc_dad *dad)
{
	const struct lyd_node *set =
		domain ? yang_dnode_get(domain, "evpn/duplicate-address-detection") : NULL;
	const char *freeze = svc_value(set, "freeze");
	const char *value;

	*dad = (struct zsvc_dad){
		.detect = svc_enabled(set, "detect", true),
		.max_moves = ZSVC_DAD_MAX_MOVES,
		.detection_time = ZSVC_DAD_DETECTION_TIME,
	};
	value = svc_value(set, "max-moves");
	if (value)
		dad->max_moves = yang_str2uint16(value);
	value = svc_value(set, "detection-time");
	if (value)
		dad->detection_time = yang_str2uint16(value);
	if (freeze) {
		dad->freeze = true;
		dad->freeze_permanent = !strcmp(freeze, "permanent");
		if (!dad->freeze_permanent)
			dad->freeze_time = yang_str2uint16(freeze);
	}
}

void zsvc_resolve_mh(const struct lyd_node *domain, struct zsvc_mh *mh)
{
	const struct lyd_node *node = domain ? yang_dnode_get(domain, "evpn/multihoming") : NULL;
	const char *limit = svc_value(node, "ead-es-route-evi-limit");

	*mh = (struct zsvc_mh){
		.ead_es_route_evi_limit = limit ? yang_str2uint16(limit) : ZSVC_MH_EAD_ES_EVI_LIMIT,
		.es_host_routes_use_nhg = svc_enabled(node, "es-host-routes-use-nexthop-group",
						      true),
		.ead_evi_receive = svc_enabled(node, "ead-evi-receive", true),
		.ead_evi_send = svc_enabled(node, "ead-evi-send", true),
	};
}

enum zsvc_gateway_mode zsvc_resolve_gateway_mode(const struct lyd_node *tenant, const char *domain,
						 const char **from)
{
	const char *value = svc_value(svc_ipvrf(svc_tenant_block(tenant), domain),
				      "evpn/ip-prefix-routes/gateway-ip-resolution/mode");
	const char *level = ZSVC_FROM_TENANT;

	if (!value) {
		level = ZSVC_FROM_DOMAIN;
		value = svc_value(zsvc_domain_named(tenant, domain),
				  "evpn/gateway-ip-resolution/mode");
	}
	if (from)
		*from = value ? level : ZSVC_FROM_DEFAULT;
	if (value && !strcmp(value, "disabled"))
		return ZSVC_GATEWAY_DISABLED;
	if (value && !strcmp(value, "strict"))
		return ZSVC_GATEWAY_STRICT;
	return ZSVC_GATEWAY_EXTENDED;
}

const struct lyd_node *zsvc_resolve_macvrf_soo(const struct lyd_node *domain)
{
	const struct lyd_node *soo = domain ? yang_dnode_get(domain, "evpn/mac-vrf-site-of-origin")
					    : NULL;

	/* the container is there without a value too: unset is no case written */
	return soo && lyd_child(soo) ? soo : NULL;
}

bool zsvc_resolve_advertise_subnet(const struct lyd_node *bd)
{
	return svc_enabled(bd, "evpn/advertise-subnet-prefix-route", false);
}

const struct lyd_node *zsvc_endpoint_of(const struct lyd_node *entry)
{
	const struct lyd_node *domain = svc_domain_of(entry), *child;
	const struct lyd_node *vxlan = domain ? yang_dnode_get(domain, "transport/vxlan") : NULL;
	const char *name = svc_value(entry, "endpoint"), *want = name ? name : "default";

	LY_LIST_FOR (vxlan ? lyd_child(vxlan) : NULL, child)
		if (svc_is(child, "endpoint") &&
		    !strcmp(yang_dnode_get_string(child, "name"), want))
			return child;
	return NULL;
}
