// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */
/*
 * lib's callback table of frr-vrf. A process that applies the root list
 * vrf has a table of its own: lib's nodes of the classic list
 * (FRR_VRF_LIB_NODES) and its own entries. Every other process loads lib's
 * table, in which the root list is an object that applies nothing.
 */
#include <zebra.h>

#include "northbound.h"
#include "vrf.h"

static int fail;

static void result(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		fail = 1;
}

static void own_finish(struct nb_cb_apply_finish_args *args)
{
}

/* the shape of a daemon's own table */
static const struct frr_yang_module_info own_info = {
	.name = "frr-vrf",
	.nodes = {
		FRR_VRF_LIB_NODES,
		{
			.xpath = "/frr-vrf:vrf",
			.cbs.apply_finish = own_finish,
			.cbs.flags = F_NB_CB_FINISH_OBJECT,
		},
		{
			.xpath = NULL,
		},
	},
};

static const struct frr_yang_module_info *const lib_infos[] = {
	&frr_vrf_info,
};

static size_t count(const struct frr_yang_module_info *info)
{
	size_t n = 0;

	while (info->nodes[n].xpath)
		n++;
	return n;
}

static const struct nb_callbacks *find(const struct frr_yang_module_info *info, const char *xpath)
{
	for (size_t i = 0; info->nodes[i].xpath; i++)
		if (!strcmp(info->nodes[i].xpath, xpath))
			return &info->nodes[i].cbs;
	return NULL;
}

static bool same_entry(const struct frr_yang_module_info *a, const struct frr_yang_module_info *b,
		       size_t i)
{
	return !strcmp(a->nodes[i].xpath, b->nodes[i].xpath) &&
	       a->nodes[i].priority == b->nodes[i].priority &&
	       !memcmp(&a->nodes[i].cbs, &b->nodes[i].cbs, sizeof(a->nodes[i].cbs));
}

int main(int argc, char **argv)
{
	const struct frr_yang_module_info *lib = lib_infos[0];
	const struct nb_callbacks *cbs;
	size_t own_n = count(&own_info), lib_n = count(lib);
	bool same = own_n == lib_n;

	/* the classic nodes come first in both, as the macro gives them */
	for (size_t i = 0; same && i + 1 < own_n; i++)
		same = same_entry(lib, &own_info, i);
	result("lib: the classic nodes of lib's table are FRR_VRF_LIB_NODES", same);

	cbs = find(lib, "/frr-vrf:lib/vrf");
	result("lib: the classic list keeps its life cycle and its state",
	       cbs && cbs->create && cbs->destroy && cbs->get_next && cbs->get_keys &&
		       cbs->lookup_entry && CHECK_FLAG(cbs->flags, F_NB_CB_DESTROY_RECURSE));

	cbs = find(lib, "/frr-vrf:vrf");
	result("lib: the root list is an object",
	       cbs && CHECK_FLAG(cbs->flags, F_NB_CB_FINISH_OBJECT) && cbs->apply_finish);
	result("lib: the root list has no configuration callback of its own",
	       cbs && !cbs->create && !cbs->modify && !cbs->destroy && !cbs->move &&
		       !cbs->pre_validate);
	result("lib: the root list gives no state",
	       cbs && !cbs->get_next && !cbs->get_keys && !cbs->lookup_entry &&
		       !cbs->lookup_next && !cbs->get_elem && !cbs->get);
	result("lib: the root list says another process answers its state",
	       cbs && CHECK_FLAG(cbs->flags, F_NB_CB_STATE_ELSEWHERE));
	result("lib: nothing below the root list has an entry",
	       !find(lib, "/frr-vrf:vrf/oper-vrf") && !find(lib, "/frr-vrf:vrf/vrf-origin") &&
		       !find(lib, "/frr-vrf:vrf/type") && !find(lib, "/frr-vrf:vrf/linux-vrf"));
	return fail;
}
