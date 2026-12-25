// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The policy hold in a process that keeps prefix-lists through the
 * callbacks of frr-filter but never calls prefix_list_init(), as nhrpd and
 * pbrd (they call access_list_init() alone): a prefix-list deleted in a
 * transaction reaches the delete hook once and is freed, a prefix-list
 * made again reaches the add hook.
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
#include "plist.h"
#include "vty.h"
#include "yang.h"

static struct event_loop *master;

static const struct frr_yang_module_info *const modules[] = {
	&frr_filter_info,
};

static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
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

static unsigned int add_calls, delete_calls;
static bool deleted_found;

static void plist_add(struct prefix_list *plist)
{
	add_calls++;
}

static void plist_delete(struct prefix_list *plist)
{
	delete_calls++;
	deleted_found = prefix_list_lookup(AFI_IP, prefix_list_name(plist)) != NULL;
}

#define PL "/frr-filter:lib/prefix-list[type='ipv4'][name='NOPE']"

int main(int argc, char **argv)
{
	struct nb_config *candidate;
	bool ok;

	master = event_master_create(NULL);
	cmd_init(1);
	cmd_hostname_set("test");
	vty_init(master, false);
	lib_cmd_init();
	debug_init();
	nb_init(master, modules, array_size(modules), false);
	/* as nhrpd and pbrd: the access-lists' init, none of the prefix-lists */
	access_list_init();
	prefix_list_add_hook(plist_add);
	prefix_list_delete_hook(plist_delete);

	candidate = nb_config_dup(running_config);
	edit(candidate, NB_OP_MODIFY, PL "/entry[sequence='5']/action", "permit");
	edit(candidate, NB_OP_MODIFY, PL "/entry[sequence='5']/ipv4-prefix", "3.3.3.1/32");
	ok = commit(candidate);
	check("lists only: a prefix-list made reaches the add hook once",
	      ok && add_calls == 1 && delete_calls == 0 && prefix_list_lookup(AFI_IP, "NOPE"));

	add_calls = delete_calls = 0;
	candidate = nb_config_dup(running_config);
	edit(candidate, NB_OP_DESTROY, PL, NULL);
	ok = commit(candidate);
	check("lists only: a prefix-list deleted reaches the delete hook once, not found by lookup",
	      ok && delete_calls == 1 && add_calls == 0 && !deleted_found);

	add_calls = delete_calls = 0;
	candidate = nb_config_dup(running_config);
	edit(candidate, NB_OP_MODIFY, PL "/entry[sequence='5']/action", "deny");
	edit(candidate, NB_OP_MODIFY, PL "/entry[sequence='5']/ipv4-prefix", "3.3.3.2/32");
	ok = commit(candidate);
	check("lists only: the prefix-list made again reaches the add hook once",
	      ok && add_calls == 1 && delete_calls == 0);

	candidate = nb_config_dup(running_config);
	edit(candidate, NB_OP_DESTROY, PL, NULL);
	commit(candidate);
	printf("end.\n");

	cmd_terminate();
	vty_terminate();
	nb_terminate();
	yang_terminate();
	event_master_free(master);
	return failed;
}
