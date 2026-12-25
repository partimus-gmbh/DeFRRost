// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The commands of zebra's FPM (frr-zebra-fpm), which mgmtd serves and
 * writes. zebra takes the settings with its module dplane_fpm_nl, which
 * keeps its show and clear commands.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "command.h"
#include "libfrr.h"
#include "northbound_cli.h"
#include "yang.h"

#include "zebra/dplane_fpm_nl_cli.h"
#include "zebra/dplane_fpm_nl_cli_clippy.c"

#define FPM_STR	  "Forwarding Plane Manager configuration\n"
#define FPM_XPATH "/frr-zebra:zebra/frr-zebra-fpm:fpm"

DEFPY_YANG (fpm_set_address,
	    fpm_set_address_cmd,
	    "fpm address <A.B.C.D|X:X::X:X>$addr [port (1-65535)$port]",
	    FPM_STR
	    "FPM remote listening server address\n"
	    "Remote IPv4 FPM server\n"
	    "Remote IPv6 FPM server\n"
	    "FPM remote listening server port\n"
	    "Remote FPM server port\n")
{
	nb_cli_enqueue_change(vty, FPM_XPATH "/server", NB_OP_CREATE, NULL);
	nb_cli_enqueue_change(vty, FPM_XPATH "/server/address", NB_OP_MODIFY, addr_str);
	if (port_str)
		nb_cli_enqueue_change(vty, FPM_XPATH "/server/port", NB_OP_MODIFY, port_str);
	else
		nb_cli_enqueue_change(vty, FPM_XPATH "/server/port", NB_OP_DESTROY, NULL);

	return nb_cli_apply_changes(vty, NULL);
}

DEFPY_YANG (no_fpm_set_address,
	    no_fpm_set_address_cmd,
	    "no fpm address [<A.B.C.D|X:X::X:X> [port (1-65535)]]",
	    NO_STR
	    FPM_STR
	    "FPM remote listening server address\n"
	    "Remote IPv4 FPM server\n"
	    "Remote IPv6 FPM server\n"
	    "FPM remote listening server port\n"
	    "Remote FPM server port\n")
{
	nb_cli_enqueue_change(vty, FPM_XPATH "/server", NB_OP_DESTROY, NULL);

	return nb_cli_apply_changes(vty, NULL);
}

static void fpm_server_cli_write(struct vty *vty, const struct lyd_node *dnode, bool show_defaults)
{
	uint16_t port = yang_dnode_get_uint16(dnode, "port");

	vty_out(vty, "fpm address %s", yang_dnode_get_string(dnode, "address"));
	if (port != FPM_DEFAULT_PORT || show_defaults)
		vty_out(vty, " port %u", port);
	vty_out(vty, "\n");
}

DEFPY_YANG (fpm_use_nhg,
	    fpm_use_nhg_cmd,
	    "[no] fpm use-next-hop-groups",
	    NO_STR
	    FPM_STR
	    "Use netlink next hop groups feature.\n")
{
	nb_cli_enqueue_change(vty, FPM_XPATH "/use-next-hop-groups", NB_OP_MODIFY,
			      no ? "false" : "true");

	return nb_cli_apply_changes(vty, NULL);
}

static void fpm_use_nhg_cli_write(struct vty *vty, const struct lyd_node *dnode, bool show_defaults)
{
	if (!yang_dnode_get_bool(dnode, NULL))
		vty_out(vty, "no fpm use-next-hop-groups\n");
	else if (show_defaults)
		vty_out(vty, "fpm use-next-hop-groups\n");
}

DEFPY_YANG (fpm_use_route_replace,
	    fpm_use_route_replace_cmd,
	    "[no] fpm use-route-replace",
	    NO_STR
	    FPM_STR
	    "Use netlink route replace semantics\n")
{
	nb_cli_enqueue_change(vty, FPM_XPATH "/use-route-replace", NB_OP_MODIFY,
			      no ? "false" : "true");

	return nb_cli_apply_changes(vty, NULL);
}

static void fpm_use_route_replace_cli_write(struct vty *vty, const struct lyd_node *dnode,
					    bool show_defaults)
{
	if (!yang_dnode_get_bool(dnode, NULL))
		vty_out(vty, "no fpm use-route-replace\n");
	else if (show_defaults)
		vty_out(vty, "fpm use-route-replace\n");
}

const struct frr_yang_module_info frr_zebra_fpm_cli_info = {
	.name = "frr-zebra-fpm",
	.ignore_cfg_cbs = true,
	.nodes = {
		{
			.xpath = FPM_XPATH "/server",
			.cbs.cli_show = fpm_server_cli_write,
		},
		{
			.xpath = FPM_XPATH "/use-next-hop-groups",
			.cbs.cli_show = fpm_use_nhg_cli_write,
		},
		{
			.xpath = FPM_XPATH "/use-route-replace",
			.cbs.cli_show = fpm_use_route_replace_cli_write,
		},
		{
			.xpath = NULL,
		},
	},
};

void zebra_fpm_cli_init(void)
{
	install_element(CONFIG_NODE, &fpm_set_address_cmd);
	install_element(CONFIG_NODE, &no_fpm_set_address_cmd);
	install_element(CONFIG_NODE, &fpm_use_nhg_cmd);
	install_element(CONFIG_NODE, &fpm_use_route_replace_cmd);
}
