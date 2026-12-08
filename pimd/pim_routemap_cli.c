// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The commands of the route-map clauses of PIM (frr-pim-route-map).
 *
 * mgmtd owns the route-maps and sends them to pimd and pim6d: these
 * commands are compiled into mgmtd (mgmtd/subdir.am), not into the
 * daemons.
 *
 * Copyright (C) 2021  David Lamparter for NetDEF, Inc.
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "command.h"
#include "northbound.h"
#include "northbound_cli.h"
#include "printfrr.h"
#include "routemap.h"

#include "pimd/pim_routemap_cli.h"
#include "pimd/pim_routemap_cli_clippy.c"

DEFPY_YANG(route_map_match_address, route_map_match_address_cmd,
           "[no] match ip <multicast-source$do_src A.B.C.D$addr|multicast-group$do_grp A.B.C.D$addr>",
           NO_STR
           MATCH_STR
           IP_STR
           "Multicast source address\n"
           "Multicast source address\n"
           "Multicast group address\n"
           "Multicast group address\n")
{
	const char *xpath, *xpval;
	char xpath_value[XPATH_MAXLEN];

	if (do_src) {
		xpath = "./match-condition[condition='frr-pim-route-map:ipv4-multicast-source']";
		xpval = "/rmap-match-condition/frr-pim-route-map:ipv4-multicast-source-address";
	} else {
		xpath = "./match-condition[condition='frr-pim-route-map:ipv4-multicast-group']";
		xpval = "/rmap-match-condition/frr-pim-route-map:ipv4-multicast-group-address";
	}

	if (no)
		nb_cli_enqueue_change(vty, xpath, NB_OP_DESTROY, NULL);
	else {
		nb_cli_enqueue_change(vty, xpath, NB_OP_CREATE, NULL);
		snprintfrr(xpath_value, sizeof(xpath_value), "%s%s", xpath, xpval);
		nb_cli_enqueue_change(vty, xpath_value, NB_OP_MODIFY, addr_str);
	}

	return nb_cli_apply_changes(vty, NULL);
}

ALIAS_YANG(route_map_match_address, no_route_map_match_address_cmd,
           "no match ip <multicast-source$do_src|multicast-group$do_grp>",
           NO_STR
           MATCH_STR
           IP_STR
           "Multicast source address\n"
           "Multicast group address\n")

DEFPY_YANG(route_map_match_address_v6, route_map_match_address_v6_cmd,
           "[no] match ipv6 <multicast-source$do_src X:X::X:X$addr|multicast-group$do_grp X:X::X:X$addr>",
           NO_STR
           MATCH_STR
           IPV6_STR
           "Multicast source address\n"
           "Multicast source address\n"
           "Multicast group address\n"
           "Multicast group address\n")
{
	const char *xpath, *xpval;
	char xpath_value[XPATH_MAXLEN];

	if (do_src) {
		xpath = "./match-condition[condition='frr-pim-route-map:ipv6-multicast-source']";
		xpval = "/rmap-match-condition/frr-pim-route-map:ipv6-multicast-source-address";
	} else {
		xpath = "./match-condition[condition='frr-pim-route-map:ipv6-multicast-group']";
		xpval = "/rmap-match-condition/frr-pim-route-map:ipv6-multicast-group-address";
	}

	if (no)
		nb_cli_enqueue_change(vty, xpath, NB_OP_DESTROY, NULL);
	else {
		nb_cli_enqueue_change(vty, xpath, NB_OP_CREATE, NULL);
		snprintfrr(xpath_value, sizeof(xpath_value), "%s%s", xpath, xpval);
		nb_cli_enqueue_change(vty, xpath_value, NB_OP_MODIFY, addr_str);
	}

	return nb_cli_apply_changes(vty, NULL);
}

ALIAS_YANG(route_map_match_address_v6, no_route_map_match_address_v6_cmd,
           "no match ipv6 <multicast-source$do_src|multicast-group$do_grp>",
           NO_STR
           MATCH_STR
           IPV6_STR
           "Multicast source address\n"
           "Multicast group address\n")

DEFPY_YANG(route_map_match_prefix_list,
           route_map_match_prefix_list_cmd,
           "[no] match ip <multicast-source$do_src|multicast-group$do_grp> prefix-list PREFIXLIST4_NAME$prefix_list",
           NO_STR
           MATCH_STR
           IP_STR
           "Multicast source address\n"
           "Multicast group address\n"
           "Match against IPv4 prefix list\n"
           "Prefix list name\n")
{
	const char *xpath, *xpval;
	char xpath_value[XPATH_MAXLEN];

	if (do_src)
		xpath = "./match-condition[condition='frr-pim-route-map:ipv4-multicast-source-prefix-list']";
	else
		xpath = "./match-condition[condition='frr-pim-route-map:ipv4-multicast-group-prefix-list']";

	xpval = "/rmap-match-condition/frr-pim-route-map:list-name";

	if (no)
		nb_cli_enqueue_change(vty, xpath, NB_OP_DESTROY, NULL);
	else {
		nb_cli_enqueue_change(vty, xpath, NB_OP_CREATE, NULL);
		snprintfrr(xpath_value, sizeof(xpath_value), "%s%s", xpath, xpval);
		nb_cli_enqueue_change(vty, xpath_value, NB_OP_MODIFY, prefix_list);
	}

	return nb_cli_apply_changes(vty, NULL);
}

ALIAS_YANG(route_map_match_prefix_list,
           no_route_map_match_prefix_list_cmd,
           "no match ip <multicast-source$do_src|multicast-group$do_grp> prefix-list",
           NO_STR
           MATCH_STR
           IP_STR
           "Multicast source address\n"
           "Multicast group address\n"
           "Match against IPv4 prefix list\n")

DEFPY_YANG(route_map_match_prefix_list_v6,
           route_map_match_prefix_list_v6_cmd,
           "[no] match ipv6 <multicast-source$do_src|multicast-group$do_grp> prefix-list PREFIXLIST6_NAME$prefix_list",
           NO_STR
           MATCH_STR
           IPV6_STR
           "Multicast source address\n"
           "Multicast group address\n"
           "Match against IPv6 prefix list\n"
           "Prefix list name\n")
{
	const char *xpath, *xpval;
	char xpath_value[XPATH_MAXLEN];

	if (do_src)
		xpath = "./match-condition[condition='frr-pim-route-map:ipv6-multicast-source-prefix-list']";
	else
		xpath = "./match-condition[condition='frr-pim-route-map:ipv6-multicast-group-prefix-list']";

	xpval = "/rmap-match-condition/frr-pim-route-map:list-name";

	if (no)
		nb_cli_enqueue_change(vty, xpath, NB_OP_DESTROY, NULL);
	else {
		nb_cli_enqueue_change(vty, xpath, NB_OP_CREATE, NULL);
		snprintfrr(xpath_value, sizeof(xpath_value), "%s%s", xpath, xpval);
		nb_cli_enqueue_change(vty, xpath_value, NB_OP_MODIFY, prefix_list);
	}

	return nb_cli_apply_changes(vty, NULL);
}

ALIAS_YANG(route_map_match_prefix_list_v6,
           no_route_map_match_prefix_list_v6_cmd,
           "no match ipv6 <multicast-source$do_src|multicast-group$do_grp> prefix-list",
           NO_STR
           MATCH_STR
           IPV6_STR
           "Multicast source address\n"
           "Multicast group address\n"
           "Match against IPv6 prefix list\n")

DEFPY_YANG(route_map_match_interface,
           route_map_match_interface_cmd,
           "[no] match multicast-interface IFNAME",
           NO_STR
           MATCH_STR
           "Multicast data interface\n"
           "Interface name\n")
{
	const char *xpath, *xpval;
	char xpath_value[XPATH_MAXLEN];

	xpath = "./match-condition[condition='frr-pim-route-map:multicast-interface']";
	xpval = "/rmap-match-condition/frr-pim-route-map:multicast-interface";

	if (no)
		nb_cli_enqueue_change(vty, xpath, NB_OP_DESTROY, NULL);
	else {
		nb_cli_enqueue_change(vty, xpath, NB_OP_CREATE, NULL);
		snprintfrr(xpath_value, sizeof(xpath_value), "%s%s", xpath, xpval);
		nb_cli_enqueue_change(vty, xpath_value, NB_OP_MODIFY, ifname);
	}

	return nb_cli_apply_changes(vty, NULL);
}

ALIAS_YANG(route_map_match_interface,
           no_route_map_match_interface_cmd,
           "no match multicast-interface",
           NO_STR
           MATCH_STR
           "Multicast data interface\n")

DEFPY_YANG(route_map_match_source_interface,
	   route_map_match_source_interface_cmd,
	   "[no] match multicast-source-interface IFNAME",
	   NO_STR
	   MATCH_STR
	   "Multicast source interface for this route-map evaluation\n"
	   "Interface name\n")
{
	const char *xpath, *xpval;
	char xpath_value[XPATH_MAXLEN];

	xpath = "./match-condition[condition='frr-pim-route-map:multicast-source-interface']";
	xpval = "/rmap-match-condition/frr-pim-route-map:multicast-source-interface";

	if (no)
		nb_cli_enqueue_change(vty, xpath, NB_OP_DESTROY, NULL);
	else {
		nb_cli_enqueue_change(vty, xpath, NB_OP_CREATE, NULL);
		snprintfrr(xpath_value, sizeof(xpath_value), "%s%s", xpath, xpval);
		nb_cli_enqueue_change(vty, xpath_value, NB_OP_MODIFY, ifname);
	}

	return nb_cli_apply_changes(vty, NULL);
}

ALIAS_YANG(route_map_match_source_interface,
	   no_route_map_match_source_interface_cmd,
	   "no match multicast-source-interface",
	   NO_STR
	   MATCH_STR
	   "Multicast source interface for this route-map evaluation\n")

void pim_route_map_cli_init(void)
{
	install_element(RMAP_NODE, &route_map_match_address_cmd);
	install_element(RMAP_NODE, &no_route_map_match_address_cmd);
	install_element(RMAP_NODE, &route_map_match_address_v6_cmd);
	install_element(RMAP_NODE, &no_route_map_match_address_v6_cmd);
	install_element(RMAP_NODE, &route_map_match_prefix_list_cmd);
	install_element(RMAP_NODE, &no_route_map_match_prefix_list_cmd);
	install_element(RMAP_NODE, &route_map_match_prefix_list_v6_cmd);
	install_element(RMAP_NODE, &no_route_map_match_prefix_list_v6_cmd);
	install_element(RMAP_NODE, &route_map_match_interface_cmd);
	install_element(RMAP_NODE, &no_route_map_match_interface_cmd);
	install_element(RMAP_NODE, &route_map_match_source_interface_cmd);
	install_element(RMAP_NODE, &no_route_map_match_source_interface_cmd);
}
