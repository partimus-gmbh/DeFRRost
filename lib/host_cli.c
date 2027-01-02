// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * June 12 2025, Christian Hopps <chopps@labn.net>
 *
 * Copyright (c) 2025, LabN Consulting, L.L.C.
 *
 */
#include <zebra.h>
#include "command.h"
#include "host_nb.h"
#include "northbound.h"
#include "northbound_cli.h"
#include "vty.h"

#include "lib/host_cli_clippy.c"

DEFPY(allow_reserved_ranges,
      allow_reserved_ranges_cmd,
      "[no] allow-reserved-ranges",
      NO_STR
      "Allow using IPv4 (Class E) reserved IP space\n")
{
	nb_cli_enqueue_change(vty, "/frr-host:host/allow-reserved-ranges", NB_OP_MODIFY,
			      no ? "false" : "true");
	nb_cli_apply_changes(vty, NULL);

	return CMD_SUCCESS;
}

DEFPY(hostname,
      hostname_cmd,
      "hostname WORD$name",
      "Set system's network name\n"
      "This system's network name\n")
{
	if (!isalnum((unsigned char)name[0])) {
		vty_out(vty, "Please specify string starting with alphabet or number\n");
		return CMD_WARNING_CONFIG_FAILED;
	}

	/* With reference to RFC 1123 Section 2.1 */
	if (strlen(name) > HOSTNAME_LEN) {
		vty_out(vty, "Hostname length should be less than %d chars\n", HOSTNAME_LEN);
		return CMD_WARNING_CONFIG_FAILED;
	}

	nb_cli_enqueue_change(vty, "/frr-host:host/hostname", NB_OP_MODIFY, name);
	return nb_cli_apply_changes(vty, NULL);
}

DEFPY(no_hostname,
      no_hostname_cmd,
      "no hostname [HOSTNAME]",
      NO_STR
      "Reset system's network name\n"
      "Host name of this router\n")
{
	nb_cli_enqueue_change(vty, "/frr-host:host/hostname", NB_OP_DESTROY, NULL);
	return nb_cli_apply_changes(vty, NULL);
}

DEFPY(domainname,
      domainname_cmd,
      "domainname WORD$name",
      "Set system's domain name\n"
      "This system's domain name\n")
{
	if (!isalpha((unsigned char)name[0])) {
		vty_out(vty, "Please specify string starting with alphabet\n");
		return CMD_WARNING_CONFIG_FAILED;
	}

	nb_cli_enqueue_change(vty, "/frr-host:host/domainname", NB_OP_MODIFY, name);
	return nb_cli_apply_changes(vty, NULL);
}

DEFPY(no_domainname,
      no_domainname_cmd,
      "no domainname [DOMAINNAME]",
      NO_STR
      "Reset system's domain name\n"
      "domain name of this router\n")
{
	nb_cli_enqueue_change(vty, "/frr-host:host/domainname", NB_OP_DESTROY, NULL);
	return nb_cli_apply_changes(vty, NULL);
}

static void host_hostname_cli_write(struct vty *vty, const struct lyd_node *dnode,
				    bool show_defaults)
{
	vty_out(vty, "hostname %s\n", yang_dnode_get_string(dnode, NULL));
}

static void host_domainname_cli_write(struct vty *vty, const struct lyd_node *dnode,
				      bool show_defaults)
{
	vty_out(vty, "domainname %s\n", yang_dnode_get_string(dnode, NULL));
}

static void host_allow_reserved_ranges_cli_write(struct vty *vty, const struct lyd_node *dnode,
						 bool show_defaults)
{
	bool enable = yang_dnode_get_bool(dnode, NULL);

	if (enable)
		vty_out(vty, "allow-reserved-ranges\n");
	else if (show_defaults)
		vty_out(vty, "no allow-reserved-ranges\n");
}

/* clang-format off */
static const struct frr_yang_module_info frr_host_cli_info = {
	.name = "frr-host",
	.ignore_cfg_cbs = true,
	.nodes = {
		{ .xpath = "/frr-host:host/allow-reserved-ranges",
		  .cbs.cli_show = host_allow_reserved_ranges_cli_write
		},
		{ .xpath = "/frr-host:host/hostname",
		  .cbs.cli_show = host_hostname_cli_write
		},
		{ .xpath = "/frr-host:host/domainname",
		  .cbs.cli_show = host_domainname_cli_write
		},
		{ .xpath = NULL },
	}
};
/* clang-format on */

void frr_host_merge_cli_to_nb_info(void)
{
	int i, j;

	for (i = 0; frr_host_cli_info.nodes[i].xpath != NULL; i++) {
		for (j = 0; frr_host_nb_info.nodes[j].xpath != NULL; j++) {
			if (!strcmp(frr_host_cli_info.nodes[i].xpath,
				    frr_host_nb_info.nodes[j].xpath)) {
				frr_host_nb_info.nodes[j].cbs.cli_show =
					frr_host_cli_info.nodes[i].cbs.cli_show;
				break;
			}
		}
		/* Make sure we found one */
		assert(frr_host_nb_info.nodes[j].xpath != NULL);
	}
}

void host_cli_init(void)
{
	install_element(CONFIG_NODE, &hostname_cmd);
	install_element(CONFIG_NODE, &no_hostname_cmd);
	install_element(CONFIG_NODE, &domainname_cmd);
	install_element(CONFIG_NODE, &no_domainname_cmd);
	install_element(CONFIG_NODE, &allow_reserved_ranges_cmd);
}
