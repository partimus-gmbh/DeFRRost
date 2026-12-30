// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The EVPN settings of frr-services that bgpd alone applies, each as the JSON
 * of its evpn container or beside it, and the tree that holds one of them: the domain dc
 * over vrf default, the bridge domain bd100 (VNI 100) of the tenant RED, and
 * RED's IP-VRF with the L3VNI 4001.
 */

#ifndef _FRR_TEST_BGP_MODEL_EVPN_SETTINGS_H
#define _FRR_TEST_BGP_MODEL_EVPN_SETTINGS_H

#include "printfrr.h"

/* The evpn container a setting is in */
enum setting_at {
	/* of the node (services/evpn) */
	AT_NODE,
	/* of the domain dc */
	AT_DOMAIN,
	/* of RED (l3vpn/evpn) */
	AT_TENANT,
	/* of RED's IP-VRF in dc (l3vpn/domain/evpn) */
	AT_IPVRF,
	/* of bd100 in dc (vpls/domain/evpn) */
	AT_BD,
	/* beside the evpn container of the domain, and of RED's IP-VRF */
	AT_DOMAIN_ITSELF,
	AT_IPVRF_ITSELF,
	AT_COUNT,
};

struct setting {
	enum setting_at at;
	/* the row of zsvc_evpn_rows it is of */
	const char *row;
	/* with ' for each " */
	const char *json;
	/* how many nodes of rows of bgpd alone json writes */
	unsigned int nodes;
};

static const struct setting settings[] = {
	{ AT_NODE, "evpn/rt2-irb-model/send", "'rt2-irb-model':{'send':'asymmetric-only'}", 1 },
	{ AT_NODE, "evpn/rt2-irb-model/receive", "'rt2-irb-model':{'receive':'strip-symmetric'}",
	  1 },
	{ AT_DOMAIN, "domain/evpn/rt2-irb-model/send",
	  "'rt2-irb-model':{'send':'asymmetric-only'}", 1 },
	{ AT_DOMAIN, "domain/evpn/rt2-irb-model/receive",
	  "'rt2-irb-model':{'receive':'strip-symmetric'}", 1 },
	{ AT_DOMAIN, "domain/evpn/auto-route-target-format",
	  "'auto-route-target-format':'rfc8365'", 1 },
	{ AT_DOMAIN, "domain/evpn/mac-vrf-site-of-origin",
	  "'mac-vrf-site-of-origin':{'as2':{'global-admin':65000,'local-admin':77}}", 2 },
	{ AT_DOMAIN, "domain/evpn/mac-vrf-site-of-origin",
	  "'mac-vrf-site-of-origin':{'ipv4':{'global-admin':'192.0.2.77','local-admin':77}}", 2 },
	{ AT_DOMAIN, "domain/evpn/mac-vrf-site-of-origin",
	  "'mac-vrf-site-of-origin':{'as4':{'global-admin':70000,'local-admin':77}}", 2 },
	{ AT_DOMAIN, "domain/evpn/gateway-ip-resolution/mode",
	  "'gateway-ip-resolution':{'mode':'strict'}", 1 },
	{ AT_DOMAIN, "domain/evpn/multihoming", "'multihoming':{'ead-es-route-evi-limit':7}", 1 },
	{ AT_DOMAIN, "domain/evpn/multihoming",
	  "'multihoming':{'ead-es-route-target':{'as2':[{'global-admin':65000,'local-admin':77}]}}",
	  1 },
	{ AT_DOMAIN, "domain/evpn/multihoming",
	  "'multihoming':{'es-host-routes-use-nexthop-group':'disable'}", 1 },
	{ AT_DOMAIN, "domain/evpn/multihoming", "'multihoming':{'ead-evi-receive':'disable'}", 1 },
	{ AT_DOMAIN, "domain/evpn/multihoming", "'multihoming':{'ead-evi-send':'disable'}", 1 },
	{ AT_DOMAIN_ITSELF, "domain/auto-domain-path-id",
	  "'auto-domain-path-id':{'from-l3vni':{'local-admin':1}}", 1 },
	{ AT_IPVRF_ITSELF, "l3vpn/domain/domain-path-id",
	  "'domain-path-id':{'global-admin':65000,'local-admin':77}", 2 },
	{ AT_TENANT, "l3vpn/evpn/rt2-irb-model/send", "'rt2-irb-model':{'send':'asymmetric-only'}",
	  1 },
	{ AT_TENANT, "l3vpn/evpn/rt2-irb-model/receive",
	  "'rt2-irb-model':{'receive':'strip-symmetric'}", 1 },
	{ AT_IPVRF, "l3vpn/domain/evpn/rt2-irb-model/send",
	  "'rt2-irb-model':{'send':'asymmetric-only'}", 1 },
	{ AT_IPVRF, "l3vpn/domain/evpn/rt2-irb-model/receive",
	  "'rt2-irb-model':{'receive':'strip-symmetric'}", 1 },
	{ AT_IPVRF, "l3vpn/domain/evpn/rd",
	  "'rd':{'as2':{'administrator':65000,'assigned-number':77}}", 2 },
	{ AT_IPVRF, "l3vpn/domain/evpn/rd",
	  "'rd':{'ipv4':{'administrator':'192.0.2.77','assigned-number':77}}", 2 },
	{ AT_IPVRF, "l3vpn/domain/evpn/rd",
	  "'rd':{'as4':{'administrator':70000,'assigned-number':77}}", 2 },
	{ AT_IPVRF, "l3vpn/domain/evpn/rd", "'rd':{'auto-index':77}", 1 },
	{ AT_IPVRF, "l3vpn/domain/evpn/route-target",
	  "'route-target':{'import':{'as2':[{'global-admin':65000,'local-admin':77}]}}", 1 },
	{ AT_IPVRF, "l3vpn/domain/evpn/route-target",
	  "'route-target':{'import':{'ipv4':[{'global-admin':'192.0.2.77','local-admin':77}]}}",
	  1 },
	{ AT_IPVRF, "l3vpn/domain/evpn/route-target",
	  "'route-target':{'import':{'as4':[{'global-admin':70000,'local-admin':77}]}}", 1 },
	{ AT_IPVRF, "l3vpn/domain/evpn/route-target",
	  "'route-target':{'import':{'any-global-admin':[{'local-admin':77}]}}", 1 },
	{ AT_IPVRF, "l3vpn/domain/evpn/route-target",
	  "'route-target':{'import':{'auto-route-target':'never'}}", 1 },
	{ AT_IPVRF, "l3vpn/domain/evpn/route-target",
	  "'route-target':{'import':{'auto-route-target-format':'rfc8365'}}", 1 },
	{ AT_IPVRF, "l3vpn/domain/evpn/route-target",
	  "'route-target':{'export':{'as2':[{'global-admin':65000,'local-admin':77}]}}", 1 },
	{ AT_IPVRF, "l3vpn/domain/evpn/route-target",
	  "'route-target':{'export':{'auto-route-target':'never'}}", 1 },
	{ AT_IPVRF, "l3vpn/domain/evpn/route-target",
	  "'route-target':{'export':{'auto-route-target-format':'rfc8365'}}", 1 },
	{ AT_IPVRF, "l3vpn/domain/evpn/ip-prefix-routes/ipv4/advertise",
	  "'ip-prefix-routes':{'ipv4':{'advertise':'enable'}}", 1 },
	{ AT_IPVRF, "l3vpn/domain/evpn/ip-prefix-routes/ipv4/export-policy",
	  "'ip-prefix-routes':{'ipv4':{'advertise':'enable','export-policy':['rm1']}}", 2 },
	{ AT_IPVRF, "l3vpn/domain/evpn/ip-prefix-routes/ipv4/gateway-ip",
	  "'ip-prefix-routes':{'ipv4':{'advertise':'enable','gateway-ip':'enable'}}", 2 },
	{ AT_IPVRF, "l3vpn/domain/evpn/ip-prefix-routes/ipv4/readvertise-evpn-routes",
	  "'ip-prefix-routes':{'ipv4':{'advertise':'enable','readvertise-evpn-routes':'disable'}}",
	  2 },
	{ AT_IPVRF, "l3vpn/domain/evpn/ip-prefix-routes/ipv4/originate-default-route",
	  "'ip-prefix-routes':{'ipv4':{'originate-default-route':'enable'}}", 1 },
	{ AT_IPVRF, "l3vpn/domain/evpn/ip-prefix-routes/ipv6/advertise",
	  "'ip-prefix-routes':{'ipv6':{'advertise':'enable'}}", 1 },
	{ AT_IPVRF, "l3vpn/domain/evpn/ip-prefix-routes/ipv6/export-policy",
	  "'ip-prefix-routes':{'ipv6':{'advertise':'enable','export-policy':['rm1']}}", 2 },
	{ AT_IPVRF, "l3vpn/domain/evpn/ip-prefix-routes/ipv6/gateway-ip",
	  "'ip-prefix-routes':{'ipv6':{'advertise':'enable','gateway-ip':'enable'}}", 2 },
	{ AT_IPVRF, "l3vpn/domain/evpn/ip-prefix-routes/ipv6/readvertise-evpn-routes",
	  "'ip-prefix-routes':{'ipv6':{'advertise':'enable','readvertise-evpn-routes':'disable'}}",
	  2 },
	{ AT_IPVRF, "l3vpn/domain/evpn/ip-prefix-routes/ipv6/originate-default-route",
	  "'ip-prefix-routes':{'ipv6':{'originate-default-route':'enable'}}", 1 },
	{ AT_IPVRF, "l3vpn/domain/evpn/ip-prefix-routes/gateway-ip-resolution/mode",
	  "'ip-prefix-routes':{'gateway-ip-resolution':{'mode':'strict'}}", 1 },
	{ AT_IPVRF, "l3vpn/domain/evpn/advertise-primary-ip",
	  "'advertise-primary-ip':{'advertise':'disable'}", 1 },
	{ AT_IPVRF, "l3vpn/domain/evpn/advertise-primary-ip",
	  "'advertise-primary-ip':{'address':'192.0.2.77'}", 1 },
	{ AT_IPVRF, "l3vpn/domain/evpn/advertise-primary-ip",
	  "'advertise-primary-ip':{'address':'192.0.2.77','mac':'00:00:5e:00:53:77'}", 2 },
	{ AT_BD, "vpls/domain/evpn/evi", "'evi':77", 1 },
	{ AT_BD, "vpls/domain/evpn/rd",
	  "'rd':{'as2':{'administrator':65000,'assigned-number':77}}", 2 },
	{ AT_BD, "vpls/domain/evpn/rd",
	  "'rd':{'ipv4':{'administrator':'192.0.2.77','assigned-number':77}}", 2 },
	{ AT_BD, "vpls/domain/evpn/rd",
	  "'rd':{'as4':{'administrator':70000,'assigned-number':77}}", 2 },
	{ AT_BD, "vpls/domain/evpn/rd", "'rd':{'auto-index':77}", 1 },
	{ AT_BD, "vpls/domain/evpn/route-target",
	  "'route-target':{'import':{'as2':[{'global-admin':65000,'local-admin':77}]}}", 1 },
	{ AT_BD, "vpls/domain/evpn/route-target",
	  "'route-target':{'import':{'ipv4':[{'global-admin':'192.0.2.77','local-admin':77}]}}",
	  1 },
	{ AT_BD, "vpls/domain/evpn/route-target",
	  "'route-target':{'import':{'as4':[{'global-admin':70000,'local-admin':77}]}}", 1 },
	{ AT_BD, "vpls/domain/evpn/route-target",
	  "'route-target':{'import':{'any-global-admin':[{'local-admin':77}]}}", 1 },
	{ AT_BD, "vpls/domain/evpn/route-target",
	  "'route-target':{'import':{'auto-route-target':'never'}}", 1 },
	{ AT_BD, "vpls/domain/evpn/route-target",
	  "'route-target':{'import':{'auto-route-target-format':'rfc8365'}}", 1 },
	{ AT_BD, "vpls/domain/evpn/route-target",
	  "'route-target':{'export':{'as2':[{'global-admin':65000,'local-admin':77}]}}", 1 },
	{ AT_BD, "vpls/domain/evpn/route-target",
	  "'route-target':{'export':{'auto-route-target':'never'}}", 1 },
	{ AT_BD, "vpls/domain/evpn/route-target",
	  "'route-target':{'export':{'auto-route-target-format':'rfc8365'}}", 1 },
};

/* The domain of a tree */
enum tree_domain {
	/* none, and so neither bd100 nor an entry of RED in it */
	DOMAIN_NONE,
	DOMAIN_ON,
	/* its transport disabled */
	DOMAIN_DISABLED,
};

/* RED's entry in the domain */
enum tree_entry {
	ENTRY_L3VNI,
	/* without an l3vni */
	ENTRY_BARE,
	ENTRY_NONE,
};

struct tree {
	/* the AS of the BGP of vrf default, 0: it has no BGP */
	uint32_t as;
	enum tree_domain domain;
	/* the setting it writes, NULL: none */
	const struct setting *set;
	/* the AS of RED's BGP, 0: it has none */
	uint32_t red_as;
	enum tree_entry entry;
};

/*
 * Whether t can write its setting: without a domain only the node's and RED's
 * are there, without RED's entry none of that entry.
 */
static inline bool tree_writes(const struct tree *t)
{
	if (!t->set || t->set->at == AT_NODE || t->set->at == AT_TENANT)
		return t->set;
	if (t->set->at == AT_IPVRF || t->set->at == AT_IPVRF_ITSELF)
		return t->domain != DOMAIN_NONE && t->entry != ENTRY_NONE;
	return t->domain != DOMAIN_NONE;
}

/* The setting of t if it is in the container where, behind before, else "". */
static inline const char *tree_setting(const struct tree *t, enum setting_at where,
				       const char *before)
{
	static char text[AT_COUNT][512];

	text[where][0] = '\0';
	if (tree_writes(t) && t->set->at == where)
		snprintfrr(text[where], sizeof(text[where]), "%s%s", before, t->set->json);
	return text[where];
}

/* The JSON of t in text. Every line of a string but the last ends with an opening brace. */
static inline void tree_json(const struct tree *t, char *text, size_t size)
{
	char domain[1024] = "", red_bgp[128] = "", base_bgp[128] = "", entry[1024] = "";

	if (t->as)
		snprintfrr(base_bgp, sizeof(base_bgp),
			   ",'frr-bgp:bgp':{'autonomous-system':%u,'router-id':'10.0.0.1'}", t->as);
	if (t->red_as)
		snprintfrr(red_bgp, sizeof(red_bgp), ",'frr-bgp:bgp':{'autonomous-system':%u}",
			   t->red_as);
	if (t->domain != DOMAIN_NONE)
		snprintfrr(domain, sizeof(domain),
			   ",'domain':[{"
			   "'name':'dc','underlay-vrf':'default','transport':{"
			   "'vxlan':{'admin-state':'%s'}},'evpn':{%s}%s}],'vpls':[{"
			   "'name':'bd100','vrf':'RED','domain':[{"
			   "'name':'dc','evpn':{'vni':100%s}}]}]",
			   t->domain == DOMAIN_ON ? "enable" : "disable",
			   tree_setting(t, AT_DOMAIN, ""), tree_setting(t, AT_DOMAIN_ITSELF, ","),
			   tree_setting(t, AT_BD, ","));
	if (t->domain != DOMAIN_NONE && t->entry == ENTRY_L3VNI)
		snprintfrr(entry, sizeof(entry),
			   ",'domain':[{'name':'dc','evpn':{'l3vni':4001%s}%s}]",
			   tree_setting(t, AT_IPVRF, ","), tree_setting(t, AT_IPVRF_ITSELF, ","));
	else if (t->domain != DOMAIN_NONE && t->entry == ENTRY_BARE)
		snprintfrr(entry, sizeof(entry), ",'domain':[{'name':'dc','evpn':{%s}%s}]",
			   tree_setting(t, AT_IPVRF, ""), tree_setting(t, AT_IPVRF_ITSELF, ","));
	snprintfrr(text, size,
		   "{'frr-policy:policy':{'policy-statement':[{'name':'rm1','entry':["
		   "{'name':'1','action':{'type':'accept'}}]}]},'frr-services:services':{"
		   "'evpn':{%s}%s},'frr-vrf:vrf':[{"
		   "'name':'default','type':'underlay'%s},{"
		   "'name':'RED','type':'tenant'%s,'frr-services:l3vpn':{"
		   "'evpn':{%s}%s}}]}",
		   tree_setting(t, AT_NODE, ""), domain, base_bgp, red_bgp,
		   tree_setting(t, AT_TENANT, ""), entry);
	for (; *text; text++)
		if (*text == '\'')
			*text = '"';
}

#endif /* _FRR_TEST_BGP_MODEL_EVPN_SETTINGS_H */
