// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The P-spaces of a TI-LFA computation where the root advertises one of its
 * links with the maximum link metric. The root's SPF leaves that link out
 * (RFC 5305, section 3), so the neighbor behind it is none of its adjacent
 * nodes. The neighbor's own direction has a normal metric, and other routers
 * reach the root through it.
 *
 *            10          10
 *     rt2 -------- rt3 -------- rt1 -------- rt4 (rt1-rt4 10)
 *      |                       / |
 *      +-----------------------+ rt6
 *          rt1 to rt2 10, rt2 to rt1 100
 *
 * rt2 goes to rt1, and to all behind it, by rt3.
 */

#include <zebra.h>

#include "frrevent.h"
#include "vty.h"
#include "yang.h"

#include "isisd/isisd.h"
#include "isisd/isis_lfa.h"
#include "isisd/isis_misc.h"
#include "isisd/isis_route.h"
#include "isisd/isis_spf.h"
#include "isisd/isis_spf_private.h"

#include "test_common.h"

#define NODE(name, id, ...)                                                                       \
	{                                                                                         \
		.hostname = name,                                                                 \
		.sysid = { 0, 0, 0, 0, 0, id },                                                   \
		.level = IS_LEVEL_1,                                                              \
		.protocols = { .ipv4 = true },                                                    \
		.router_id = name "",                                                             \
		.srgb = { SRGB_DFTL_LOWER_BOUND, SRGB_DFTL_RANGE_SIZE },                          \
		.adjacencies = { __VA_ARGS__ },                                                   \
		.flags = F_ISIS_TEST_NODE_SR,                                                     \
	}

/* rt1's metric toward rt3 is the parameter */
#define TOPOLOGY(to_rt3)                                                                          \
	{                                                                                          \
		.nodes = {                                                                         \
			NODE("rt1", 1, { "rt2", 0, 10 }, { "rt3", 0, to_rt3 }, { "rt4", 0, 10 },   \
			     { "rt6", 0, 10 }),                                                    \
			NODE("rt2", 2, { "rt1", 0, 100 }, { "rt3", 0, 10 }),                       \
			NODE("rt3", 3, { "rt2", 0, 10 }, { "rt1", 0, 10 }),                        \
			NODE("rt4", 4, { "rt1", 0, 10 }),                                          \
			NODE("rt6", 6, { "rt1", 0, 10 }),                                          \
		},                                                                                 \
	}

static const struct isis_topology topologies[] = {
	TOPOLOGY(1000),
	TOPOLOGY(MAX_WIDE_LINK_METRIC),
};

static int failed;

static void check(const char *name, bool ok, const char *got)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (ok)
		return;
	printf("  %s\n", got);
	failed = 1;
}

/*
 * The last octets of the system IDs in the P-space of rt2 when the link of rt1
 * to the node protect fails, "none" if rt2 has no P-space.
 */
static const char *p_space_of_rt2(const struct isis_topology *topology, uint8_t protect)
{
	static char buf[64];
	struct lfa_protected_resource resource = { .type = LFA_LINK_PROTECTION };
	const struct isis_test_node *root = &topology->nodes[0];
	struct isis_spftree *self, *reverse, *pc;
	struct isis_spf_node *node, *rt2;
	struct isis_area *area;

	area = isis_area_create("1", NULL);
	memcpy(area->isis->sysid, root->sysid, sizeof(area->isis->sysid));
	area->is_type = IS_LEVEL_1_AND_2;
	area->srdb.enabled = true;
	if (test_topology_load(topology, area, area->lspdb) != 0)
		exit(1);

	resource.adjacency[ISIS_SYS_ID_LEN - 1] = protect;
	self = isis_spftree_new(area, &area->lspdb[0], root->sysid, ISIS_LEVEL1, SPFTREE_IPV4,
				SPF_TYPE_FORWARD, F_SPFTREE_NO_ADJACENCIES, SR_ALGORITHM_SPF);
	isis_run_spf(self);
	reverse = isis_spf_reverse_run(self);
	isis_spf_run_neighbors(self);
	pc = isis_tilfa_compute(area, self, reverse, &resource);

	strlcpy(buf, "none", sizeof(buf));
	rt2 = isis_spf_node_find(&self->adj_nodes, topology->nodes[1].sysid);
	if (rt2 && !RB_EMPTY(isis_spf_nodes, &rt2->lfa.p_space)) {
		buf[0] = '\0';
		RB_FOREACH (node, isis_spf_nodes, &rt2->lfa.p_space)
			snprintfrr(buf + strlen(buf), sizeof(buf) - strlen(buf), " %u",
				   node->sysid[ISIS_SYS_ID_LEN - 1]);
	}

	isis_spftree_del(self);
	isis_spftree_del(reverse);
	isis_spftree_del(pc);
	isis_area_destroy(area);
	return buf;
}

int main(void)
{
	const char *got;

	setvbuf(stdout, NULL, _IONBF, 0);
	master = event_master_create(NULL);
	isis_master_init(master);
	cmd_init(1);
	zlog_aux_init("NONE: ", ZLOG_DISABLED);
	yang_init(true, false, false);
	yang_module_load("frr-isisd", NULL);
	SET_FLAG(im->options, F_ISIS_UNIT_TEST);

	/* rt3 is an adjacent node: every path that comes back to rt1 is left out */
	got = p_space_of_rt2(&topologies[0], 4);
	check("metric 1000 to rt3, the link to rt4 fails", !strcmp(got, " 2 3"), got);

	/* rt3 is none: rt6 is reached by rt3 and rt1, off the link that fails, rt4 is not */
	got = p_space_of_rt2(&topologies[1], 4);
	check("maximum metric to rt3, the link to rt4 fails", !strcmp(got, " 2 3 6"), got);

	/* the link by which rt2 gets to rt1 fails itself: nothing behind it */
	got = p_space_of_rt2(&topologies[1], 3);
	check("maximum metric to rt3, the link to rt3 fails", !strcmp(got, " 2 3"), got);
	return failed;
}
