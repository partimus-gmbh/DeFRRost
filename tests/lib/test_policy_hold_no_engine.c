// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The policy hold in a process that loads frr-filter and frr-route-map
 * without their callbacks and runs no engine of route-maps or lists, as
 * mgmtd: transactions that make, edit and delete route-maps, access-lists
 * and prefix-lists apply, and the process has no map or list afterwards.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "command.h"
#include "debug.h"
#include "filter.h"
#include "frrevent.h"
#include "lib_vty.h"
#include "northbound.h"
#include "routemap.h"
#include "vty.h"
#include "yang.h"

static struct event_loop *master;

static const struct frr_yang_module_info *const modules[] = {
	&frr_filter_cli_info,
	&frr_route_map_cli_info,
};

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
}

static void edit(struct nb_config *candidate, enum nb_operation op, const char *xpath,
		 const char *value)
{
	if (nb_candidate_edit_config_change(candidate, op, xpath, value, false) != NB_CHANGE_OK)
		printf("   failed: %s\n", xpath);
}

static bool commit(struct nb_config *candidate)
{
	struct nb_context context = { .client = NB_CLIENT_NONE };
	char errmsg[BUFSIZ] = "";
	int ret;

	ret = nb_candidate_commit(context, candidate, errmsg, sizeof(errmsg));
	if (ret != NB_OK)
		printf("   refused (%d): %s\n", ret, errmsg);
	nb_config_free(candidate);
	return ret == NB_OK;
}

#define PL    "/frr-filter:lib/prefix-list[type='ipv4'][name='P']"
#define AL    "/frr-filter:lib/access-list[type='ipv4'][name='A']"
#define MAP_M "/frr-route-map:lib/route-map[name='M']"
#define MAP_C "/frr-route-map:lib/route-map[name='C']"

int main(int argc, char **argv)
{
	struct nb_config *candidate;
	bool made, edited, deleted;

	master = event_master_create(NULL);
	cmd_init(1);
	cmd_hostname_set("test");
	vty_init(master, false);
	lib_cmd_init();
	debug_init();
	nb_init(master, modules, array_size(modules), false);

	candidate = nb_config_dup(running_config);
	edit(candidate, NB_OP_MODIFY, PL "/entry[sequence='5']/action", "permit");
	edit(candidate, NB_OP_MODIFY, PL "/entry[sequence='5']/ipv4-prefix", "10.0.1.0/24");
	edit(candidate, NB_OP_MODIFY, AL "/entry[sequence='5']/action", "permit");
	edit(candidate, NB_OP_MODIFY, AL "/entry[sequence='5']/ipv4-prefix", "10.0.1.0/24");
	edit(candidate, NB_OP_MODIFY, MAP_M "/entry[sequence='10']/action", "permit");
	edit(candidate, NB_OP_MODIFY,
	     MAP_M
	     "/entry[sequence='10']/match-condition[condition='frr-route-map:ipv4-prefix-list']/rmap-match-condition/list-name",
	     "P");
	edit(candidate, NB_OP_MODIFY, MAP_C "/entry[sequence='10']/action", "permit");
	edit(candidate, NB_OP_MODIFY, MAP_C "/entry[sequence='10']/call", "M");
	made = commit(candidate);

	candidate = nb_config_dup(running_config);
	edit(candidate, NB_OP_MODIFY, PL "/entry[sequence='5']/ipv4-prefix", "10.0.2.0/24");
	edit(candidate, NB_OP_MODIFY, AL "/entry[sequence='5']/ipv4-prefix", "10.0.2.0/24");
	edit(candidate, NB_OP_MODIFY, MAP_M "/entry[sequence='10']/action", "deny");
	edited = commit(candidate);

	candidate = nb_config_dup(running_config);
	edit(candidate, NB_OP_DESTROY, PL, NULL);
	edit(candidate, NB_OP_DESTROY, AL, NULL);
	edit(candidate, NB_OP_DESTROY, MAP_M, NULL);
	edit(candidate, NB_OP_DESTROY, MAP_C, NULL);
	deleted = commit(candidate);

	check("no engine: maps and lists made in one transaction apply", made);
	check("no engine: the lists and a map they name edited together apply", edited);
	check("no engine: the maps and lists deleted apply", deleted);
	printf("end.\n");

	cmd_terminate();
	vty_terminate();
	nb_terminate();
	yang_terminate();
	event_master_free(master);
	return !(made && edited && deleted);
}
