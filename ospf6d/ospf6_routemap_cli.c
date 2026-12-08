// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The commands of the route-map clauses of OSPFv3 (frr-ospf6-route-map).
 *
 * mgmtd owns the route-maps and sends them to ospf6d: these commands are
 * compiled into mgmtd (mgmtd/subdir.am), not into ospf6d. `set metric-type`
 * is the command of frr-ospf-route-map (ospfd/ospf_routemap_cli.c), whose
 * leaf ospf6d applies as well.
 *
 * Copyright (C) 2020        Vmware
 *                           Sarita Patra
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "command.h"
#include "northbound.h"
#include "northbound_cli.h"
#include "printfrr.h"
#include "routemap.h"

#include "ospf6d/ospf6_routemap_cli.h"

DEFUN_YANG (ospf6_routemap_set_forwarding,
	    ospf6_routemap_set_forwarding_cmd,
	    "set forwarding-address X:X::X:X",
	    "Set value\n"
	    "Forwarding Address\n"
	    "IPv6 Address\n")
{
	int idx_ipv6 = 2;
	const char *xpath = "./set-action[action='frr-ospf6-route-map:forwarding-address']";
	char xpath_value[XPATH_MAXLEN];

	nb_cli_enqueue_change(vty, xpath, NB_OP_CREATE, NULL);
	snprintfrr(xpath_value, sizeof(xpath_value),
		   "%s/rmap-set-action/frr-ospf6-route-map:ipv6-address", xpath);
	nb_cli_enqueue_change(vty, xpath_value, NB_OP_MODIFY, argv[idx_ipv6]->arg);
	return nb_cli_apply_changes(vty, NULL);
}

DEFUN_YANG (ospf6_routemap_no_set_forwarding,
	    ospf6_routemap_no_set_forwarding_cmd,
	    "no set forwarding-address [X:X::X:X]",
	    NO_STR
	    "Set value\n"
	    "Forwarding Address\n"
	    "IPv6 Address\n")
{
	const char *xpath = "./set-action[action='frr-ospf6-route-map:forwarding-address']";

	nb_cli_enqueue_change(vty, xpath, NB_OP_DESTROY, NULL);
	return nb_cli_apply_changes(vty, NULL);
}

void ospf6_route_map_cli_init(void)
{
	install_element(RMAP_NODE, &ospf6_routemap_set_forwarding_cmd);
	install_element(RMAP_NODE, &ospf6_routemap_no_set_forwarding_cmd);
}
