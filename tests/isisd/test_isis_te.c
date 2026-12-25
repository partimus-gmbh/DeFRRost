// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The Traffic Engineering Database and an LSP from system ID 0000.0000.0000:
 * the database has no key for such a node. LSPs reach it as the database of
 * LSPs reports them (isis_te_lsp_event()).
 */

#include <zebra.h>

#include "link_state.h"
#include "yang.h"

#include "isisd/isisd.h"
#include "isisd/isis_lsp.h"
#include "isisd/isis_te.h"
#include "isisd/isis_tlvs.h"

#include "test_common.h"

static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* An LSP from the system with last octet id; whether the database has it. */
static bool in_ted(struct isis_area *area, uint8_t id)
{
	uint8_t lspid[ISIS_SYS_ID_LEN + 2] = {};
	struct ls_node_id adv = { .origin = ISIS_L1 };
	struct isis_lsp *lsp;

	lspid[ISIS_SYS_ID_LEN - 1] = id;
	memcpy(adv.id.iso.sys_id, lspid, ISIS_SYS_ID_LEN);
	lsp = lsp_new(area, lspid, 6000, 1, 0, 0, NULL, ISIS_LEVEL1);
	lsp->tlvs = isis_alloc_tlvs();
	lsp_insert(&area->lspdb[0], lsp);
	return !!ls_find_vertex_by_id(area->mta->ted, adv);
}

/* The number of nodes behind the end of the LSP from that system. */
static size_t nodes_without(struct isis_area *area, uint8_t id)
{
	uint8_t lspid[ISIS_SYS_ID_LEN + 2] = {};

	lspid[ISIS_SYS_ID_LEN - 1] = id;
	lsp_search_and_destroy(&area->lspdb[0], lspid);
	return vertices_count(&area->mta->ted->vertices);
}

int main(void)
{
	struct isis_area *area;

	setvbuf(stdout, NULL, _IONBF, 0);
	master = event_master_create(NULL);
	isis_master_init(master);
	yang_init(true, false, false);
	yang_module_load("frr-isisd", NULL);
	SET_FLAG(im->options, F_ISIS_UNIT_TEST);
	area = isis_area_create("1", NULL);
	area->is_type = IS_LEVEL_1_AND_2;
	isis_mpls_te_create(area);

	check("an LSP of a system makes its node", in_ted(area, 1));
	check("an LSP of system ID 0 makes none",
	      !in_ted(area, 0) && vertices_count(&area->mta->ted->vertices) == 1);
	check("the end of the LSP of system ID 0 takes no node", nodes_without(area, 0) == 1);
	check("the end of an LSP of a system takes its node", nodes_without(area, 1) == 0);

	isis_area_destroy(area);
	return failed;
}
