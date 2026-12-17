// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * FRR Management Daemon (MGMTD) program
 *
 * Copyright (C) 2021  Vmware, Inc.
 *		       Pushpasis Sarkar
 */

#include <zebra.h>
#include "debug.h"
#include "keychain.h"
#include "mgmtd/mgmt.h"
#include "mgmtd/mgmt_be_adapter.h"
#include "mgmtd/mgmt_ds.h"
#include "mgmtd/mgmt_fe_adapter.h"
#include "mgmtd/mgmt_history.h"
#include "mgmtd/mgmt_load_rx.h"
#include "mgmtd/mgmt_memory.h"
#include "mgmtd/mgmt_stage_class.h"
#include "mgmtd/mgmt_startup.h"

struct debug mgmt_debug_be = { .conf = "debug mgmt backend",
			       .desc = "Management backend adapter" };
struct debug mgmt_debug_ds = { .conf = "debug mgmt datastore",
			       .desc = "Management datastore" };
struct debug mgmt_debug_fe = { .conf = "debug mgmt frontend",
			       .desc = "Management frontend adapter" };
struct debug mgmt_debug_txn = { .conf = "debug mgmt transaction",
				.desc = "Management transaction" };

/* MGMTD process wide configuration.  */
static struct mgmt_master mgmt_master;

/* MGMTD process wide configuration pointer to export.  */
struct mgmt_master *mm;

struct mgmt_be_client *mgmt_be_client;

void mgmt_master_init(struct event_loop *master, const int buffer_size)
{
	memset(&mgmt_master, 0, sizeof(struct mgmt_master));

	mm = &mgmt_master;
	mm->master = master;
	mm->terminating = false;
	mm->socket_buffer = buffer_size;
	mm->perf_stats_en = true;
}

void mgmt_init(void)
{
	debug_install(&mgmt_debug_be);
	debug_install(&mgmt_debug_ds);
	debug_install(&mgmt_debug_fe);
	debug_install(&mgmt_debug_txn);

	/* Initialize datastores */
	mgmt_ds_init(mm);

	/* Initialize history */
	mgmt_history_init();

	/* Initialize MGMTD Transaction module */
	mgmt_txn_init();

	/* Initialize the MGMTD Frontend Adapter Module */
	mgmt_fe_adapter_init(mm->master);

	/*
	 * Initialize the CLI frontend client -- this queues an event for the
	 * client to short-circuit connect to the server (ourselves).
	 */
	vty_mgmt_init();

	/*
	 * MGMTD VTY commands installation -- the frr lib code will queue an
	 * event to read the config files which needs to happen after the
	 * connect from above is made.
	 */
	mgmt_vty_init();

	/*
	 * Initialize the MGMTD Backend Adapter Module
	 *
	 * We do this after the FE stuff so that we have read our config file
	 * prior to any BE connection. Setting up the server will queue a
	 * "socket read" event to accept BE connections. So the code is counting
	 * on the above 2 events to run prior to any `accept` event from here.
	 * A backend gets no configuration before the startup configuration is
	 * complete though (mgmt_startup.h).
	 */
	mgmt_startup_init(mm->master);
	mgmt_be_adapter_init(mm->master);

	mgmt_be_client = mgmt_be_client_create("mgmtd", NULL, 0, mm->master);
}

void mgmt_terminate(void)
{
	struct mgmt_owner_event event = { .type = MGMT_OWNER_TERMINATE };
	struct mgmt_owner_answer answer;

	/* a load or commit that ends below no longer completes it */
	mgmt_startup_terminate();
	/*
	 * Each load ends once, its sender still there to hear it: refused up
	 * to its commit's apply decision, accepted after it, its apply ended at
	 * once. Every other commit past the decision ends the same way. Both
	 * before mgmt_owner hears the end: what was decided is published.
	 */
	mgmt_load_rx_terminate();
	mgmt_txn_end_applies();
	/* nothing is admitted any more, the ends that come free what they held */
	mgmt_ds_owner_step(&event, &answer, NULL);
	/*
	 * The vtys close first, while the datastores, the frontend adapter of
	 * their client and the transactions are there: a closing session puts
	 * back and unlocks what it holds.
	 */
	vty_terminate();
	mgmt_be_client_destroy(mgmt_be_client);
	mgmt_txn_destroy();
	mgmt_fe_adapter_destroy();
	mgmt_be_adapter_destroy();
	mgmt_history_destroy();
	mgmt_ds_destroy();
	mgmt_stage_class_fini();
	keychain_terminate();
}
