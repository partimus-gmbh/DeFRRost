// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The commands of the route-map clauses of OSPF (frr-ospf-route-map).
 *
 * mgmtd owns the route-maps and sends them to ospfd: these commands are
 * compiled into mgmtd (mgmtd/subdir.am), not into ospfd.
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

#include "ospfd/ospf_routemap_cli.h"

DEFUN_YANG (set_metric_type,
       set_metric_type_cmd,
       "set metric-type <type-1|type-2>",
       SET_STR
       "Type of metric for destination routing protocol\n"
       "OSPF[6] external type 1 metric\n"
       "OSPF[6] external type 2 metric\n")
{
	char *ext = argv[2]->text;

	const char *xpath = "./set-action[action='frr-ospf-route-map:metric-type']";
	char xpath_value[XPATH_MAXLEN];

	nb_cli_enqueue_change(vty, xpath, NB_OP_CREATE, NULL);
	snprintfrr(xpath_value, sizeof(xpath_value),
		   "%s/rmap-set-action/frr-ospf-route-map:metric-type", xpath);
	nb_cli_enqueue_change(vty, xpath_value, NB_OP_MODIFY, ext);
	return nb_cli_apply_changes(vty, NULL);
}

DEFUN_YANG (no_set_metric_type,
       no_set_metric_type_cmd,
       "no set metric-type [<type-1|type-2>]",
       NO_STR
       SET_STR
       "Type of metric for destination routing protocol\n"
       "OSPF[6] external type 1 metric\n"
       "OSPF[6] external type 2 metric\n")
{
	const char *xpath = "./set-action[action='frr-ospf-route-map:metric-type']";

	nb_cli_enqueue_change(vty, xpath, NB_OP_DESTROY, NULL);
	return nb_cli_apply_changes(vty, NULL);
}

/* The schema in mgmtd, without callbacks: ospfd applies the clause. */
const struct frr_yang_module_info frr_ospf_route_map_cli_info = {
	.name = "frr-ospf-route-map",
	.ignore_cfg_cbs = true,
	.nodes = { { .xpath = NULL } },
};

void ospf_route_map_cli_init(void)
{
	install_element(RMAP_NODE, &set_metric_type_cmd);
	install_element(RMAP_NODE, &no_set_metric_type_cmd);
}
