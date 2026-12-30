// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The policies that each protocol of a VRF has: those of the install filter and
 * those of the next hop filter (zebra_policy_bind.h).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "command.h"
#include "json.h"
#include "policy_chain.h"
#include "vrf.h"

#include "zebra/zebra_policy_bind.h"
#include "zebra/zebra_vrf.h"

#include "zebra/zebra_policy_vty_clippy.c"

/* The names of the binding of the protocol type, in the order in which they are asked. */
typedef const char *(*names_of)(const struct zebra_vrf *zvrf, afi_t afi, int type);

static const char *chain_names(const struct policy_chain *chain)
{
	return chain ? chain->text : "none";
}

static const char *install_names(const struct zebra_vrf *zvrf, afi_t afi, int type)
{
	return chain_names(zvrf->proto_rm[afi][type].chain);
}

/* The binding of all protocols has a place behind them. */
static const char *next_hop_names(const struct zebra_vrf *zvrf, afi_t afi, int type)
{
	return chain_names(
		zvrf->nht_rm[afi][type == ZEBRA_ROUTE_ALL ? ZEBRA_ROUTE_MAX : type].chain);
}

/* A row for each protocol, or a key of protocols. */
static void vrf_show(struct vty *vty, const struct zebra_vrf *zvrf, afi_t afi, names_of names,
		     json_object *protocols)
{
	if (!protocols) {
		vty_out(vty, "VRF: %s\n", zvrf->vrf->name);
		vty_out(vty, "Protocol                  : policies\n");
		vty_out(vty, "-------------------------------------\n");
	}
	for (int type = 0; type < ZEBRA_ROUTE_MAX; type++) {
		if (!zebra_route_type_valid(type))
			continue;
		if (protocols)
			json_object_string_add(protocols, zebra_route_string(type),
					       names(zvrf, afi, type));
		else
			vty_out(vty, "%-24s  : %-10s\n", zebra_route_string(type),
				names(zvrf, afi, type));
	}
}

/* vrfs is NULL for the text. */
static void vrf_add(struct vty *vty, const struct zebra_vrf *zvrf, afi_t afi, names_of names,
		    json_object *vrfs)
{
	json_object *entry, *protocols = NULL;

	if (vrfs) {
		entry = json_object_new_object();
		protocols = json_object_new_object();
		json_object_object_add(entry, "protocols", protocols);
		json_object_object_add(vrfs, zvrf->vrf->name, entry);
	}
	vrf_show(vty, zvrf, afi, names, protocols);
}

/* All VRFs, the one of the name, or without a name the default VRF. */
static int filters_show(struct vty *vty, afi_t afi, names_of names, bool all, const char *vrf_name,
			bool json)
{
	const char *name = vrf_name ? vrf_name : VRF_DEFAULT_NAME;
	json_object *top = NULL, *vrfs = NULL;
	struct vrf *vrf;

	if (!all && !vrf_lookup_by_name(name)) {
		vty_out(vty, "%% VRF %s not found\n", name);
		return CMD_WARNING;
	}
	if (json) {
		top = json_object_new_object();
		vrfs = json_object_new_object();
		json_object_string_add(top, "afi", afi == AFI_IP ? "ipv4" : "ipv6");
		json_object_object_add(top, "vrfs", vrfs);
	}
	RB_FOREACH (vrf, vrf_name_head, &vrfs_by_name)
		if (vrf->info && (all || strmatch(vrf->name, name)))
			vrf_add(vty, vrf->info, afi, names, vrfs);
	if (json)
		vty_json(vty, top);
	return CMD_SUCCESS;
}

DEFPY (show_ip_protocol,
       show_ip_protocol_cmd,
       "show ip protocol [vrf <NAME$vrf_name|all$vrf_all>]",
       SHOW_STR
       IP_STR
       "IP protocol filtering status\n"
       VRF_FULL_CMD_HELP_STR)
{
	return filters_show(vty, AFI_IP, install_names, !!vrf_all, vrf_name, false);
}

DEFPY (show_ipv6_protocol,
       show_ipv6_protocol_cmd,
       "show ipv6 protocol [vrf <NAME$vrf_name|all$vrf_all>]",
       SHOW_STR
       IP6_STR
       "IPv6 protocol filtering status\n"
       VRF_FULL_CMD_HELP_STR)
{
	return filters_show(vty, AFI_IP6, install_names, !!vrf_all, vrf_name, false);
}

DEFPY (show_ip_protocol_nht,
       show_ip_protocol_nht_cmd,
       "show ip nht route-map [vrf <NAME$vrf_name|all$vrf_all>] [json]$json",
       SHOW_STR
       IP_STR
       "IPv4 nexthop tracking table\n"
       "IPv4 Next Hop tracking filtering status\n"
       VRF_CMD_HELP_STR
       "All VRFs\n"
       JSON_STR)
{
	return filters_show(vty, AFI_IP, next_hop_names, !!vrf_all, vrf_name, !!json);
}

DEFPY (show_ipv6_protocol_nht,
       show_ipv6_protocol_nht_cmd,
       "show ipv6 nht route-map [vrf <NAME$vrf_name|all$vrf_all>] [json]$json",
       SHOW_STR
       IP6_STR
       "IPv6 nexthop tracking table\n"
       "IPv6 Next Hop tracking filtering status\n"
       VRF_CMD_HELP_STR
       "All VRFs\n"
       JSON_STR)
{
	return filters_show(vty, AFI_IP6, next_hop_names, !!vrf_all, vrf_name, !!json);
}

void zebra_policy_vty_init(void)
{
	install_element(VIEW_NODE, &show_ip_protocol_cmd);
	install_element(VIEW_NODE, &show_ipv6_protocol_cmd);
	install_element(VIEW_NODE, &show_ip_protocol_nht_cmd);
	install_element(VIEW_NODE, &show_ipv6_protocol_nht_cmd);
}
