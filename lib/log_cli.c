// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * June 8 2025, Christian Hopps <chopps@labn.net>
 *
 * Copyright (c) 2025, LabN Consulting, L.L.C.
 */
#include <zebra.h>
#include <pwd.h>
#include <grp.h>
#include "command.h"
#include "log.h"
#include "log_vty.h"
#include "northbound.h"
#include "northbound_cli.h"
#include "lib/vtysh_daemons.h"

#include "lib/log_cli_clippy.c"

/* ======================= */
/* Basic logging CLI code. */
/* ======================= */

DEFPY_HIDDEN (config_log_monitor,
       config_log_monitor_cmd,
       "[no] log monitor [<emergencies|alerts|critical|errors|warnings|notifications|informational|debugging>]",
       NO_STR
       LOG_STR
       "Set terminal line (monitor) logging level\n"
       LOG_LEVEL_DESC)
{
	vty_out(vty, "%% \"log monitor\" is deprecated and does nothing.\n");
	return CMD_SUCCESS;
}

DEFPY_YANG (clear_log_cmdline,
	    clear_log_cmdline_cmd,
	    "clear log cmdline-targets",
	    CLEAR_STR
	    LOG_STR
	    "Disable log targets specified at startup by --log option\n")
{
	return nb_cli_rpc(vty, "/frr-logging:clear-cmdline-targets", NULL);
}

void log_cli_init(void)
{
	install_element(CONFIG_NODE, &config_log_monitor_cmd);
	install_element(ENABLE_NODE, &clear_log_cmdline_cmd);
}
