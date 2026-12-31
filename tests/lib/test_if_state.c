// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What a daemon keeps to tell mgmtd of an interface that changes (ifp->state): it
 * is made by a path with the name of the interface, and the kernel takes a name
 * with quotes. An interface whose name no path can hold, one with ' and ", has no
 * such state. It is an interface as every other one.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "command.h"
#include "if.h"
#include "printfrr.h"
#include "vrf.h"
#include "yang.h"

static int failed;

static void check(const char *name, const char *what, bool ok)
{
	printf("%s: %s: %s\n", name, what, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

static bool has_number(const struct interface *ifp, const char *leaf, uint32_t number)
{
	char want[16];
	const struct lyd_node *node;

	if (!ifp->state)
		return false;
	node = yang_dnode_get(ifp->state, leaf);
	snprintfrr(want, sizeof(want), "%u", number);
	return node && strmatch(lyd_get_value(node), want);
}

static void interface_lives(const char *name, bool has_state)
{
	struct interface *ifp = if_get_by_name(name, VRF_DEFAULT, VRF_DEFAULT_NAME);
	char path[XPATH_MAXLEN], want[XPATH_MAXLEN];

	check(name, "it is there", ifp && if_lookup_by_name(name, VRF_DEFAULT) == ifp);
	snprintfrr(want, sizeof(want), "/frr-interface:lib/interface[name=%pSX]/state", name);
	check(name, "its state",
	      has_state ? ifp->state && yang_dnode_get_path(ifp->state, path, sizeof(path)) &&
				  strmatch(path, want)
			: !ifp->state);
	check(name, "a number",
	      !if_set_index(ifp, 7) && has_number(ifp, "if-index", 7) == has_state);
	if_update_state_mtu(ifp, 1400);
	check(name, "an MTU", ifp->mtu == 1400 && has_number(ifp, "mtu", 1400) == has_state);
	if_update_to_new_vrf(ifp, 1);
	check(name, "another VRF",
	      if_lookup_by_name(name, 1) == ifp && has_number(ifp, "mtu", 1400) == has_state);
	if_delete(&ifp);
	check(name, "it goes", !if_lookup_by_name(name, 1));
}

int main(int argc, char **argv)
{
	setvbuf(stdout, NULL, _IONBF, 0);
	qobj_init();
	cmd_init(1);
	yang_init(true, false, false);
	yang_module_load("frr-interface", NULL);
	vrf_init(NULL, NULL, NULL, NULL);
	vrf_get(1, "red");
	if_notify_oper_changes = true;

	interface_lives("eth0", true);
	interface_lives("o'neil", true);
	interface_lives("say\"hi\"", true);
	interface_lives("it's\"x\"", false);

	vrf_terminate();
	yang_terminate();
	return failed;
}
