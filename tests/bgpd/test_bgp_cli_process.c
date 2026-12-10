// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The start and the end of bgpd inside a unit program of the classic CLI,
 * see test_bgp_cli_process.h. test_bgp_instance_cli.c and
 * test_bgp_instance_life.c share it.
 */

#include <zebra.h>

#include "command.h"
#include "debug.h"
#include "filter.h"
#include "frr_pthread.h"
#include "linklist.h"
#include "memory.h"
#include "northbound.h"
#include "plist.h"
#include "privs.h"
#include "vrf.h"
#include "vty.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_clist.h"
#include "bgpd/bgp_dump.h"
#include "bgpd/bgp_evpn_mh.h"
#include "bgpd/bgp_filter.h"
#include "bgpd/bgp_label.h"
#include "bgpd/bgp_labelpool.h"
#include "bgpd/bgp_model.h"
#include "bgpd/bgp_network.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_vty.h"
#include "bgpd/bgp_zebra.h"
#include "bgpd/bgp_rd_index.h"

#include "tests/bgpd/test_bgp_cli_process.h"

struct zebra_privs_t bgpd_privs = {};
struct event_loop *master;

/* frr-bgp: bgpd reads its profile defaults from it */
static const struct frr_yang_module_info *const modules[] = {
	&frr_bgp_cli_info,
	&frr_bgp_policy_cli_info,
};

void cli_process_startup(void)
{
	cmd_init(1);
	debug_init();
	zlog_aux_init("NONE: ", LOG_DEBUG);
	zprivs_preinit(&bgpd_privs);
	zprivs_init(&bgpd_privs);

	master = event_master_create(NULL);
	nb_init(master, modules, array_size(modules), false);
	bgp_master_init(master, BGP_SOCKET_SNDBUF_SIZE, list_new());
	bgp_option_set(BGP_OPT_NO_LISTEN);
	vrf_init(NULL, NULL, NULL, NULL);
	frr_pthread_init();
	bgp_init();
	bgp_pthreads_run();
}

void cli_process_shutdown(void)
{
	struct bgp *bgp;
	struct listnode *node, *nnode;

	bgp_terminate();
	bgp_close();
	for (ALL_LIST_ELEMENTS(bm->bgp, node, nnode, bgp))
		bgp_delete(bgp);
	bgp_dump_finish();
	bgp_route_finish();
	bgp_route_map_terminate();
	bgp_attr_finish();
	bgp_labels_finish();
	bgp_lp_finish();
	bgp_evpn_mh_finish();
	bgp_pthreads_finish();
	access_list_add_hook(NULL);
	access_list_delete_hook(NULL);
	access_list_reset();
	as_list_add_hook(NULL);
	as_list_delete_hook(NULL);
	bgp_filter_reset();
	prefix_list_add_hook(NULL);
	prefix_list_delete_hook(NULL);
	prefix_list_reset();
	community_list_terminate(bgp_clist);
	vrf_terminate();
	bgp_zebra_destroy();

	bgp_rd_index_finish();
	list_delete(&bm->bgp);
	list_delete(&bm->addresses);
	memset(bm, 0, sizeof(*bm));

	vty_terminate();
	cmd_terminate();
	nb_terminate();
	yang_terminate();
	zprivs_terminate(&bgpd_privs);
	event_master_free(master);
	master = NULL;
}
