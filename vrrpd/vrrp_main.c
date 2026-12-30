// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * VRRP entry point.
 * Copyright (C) 2018-2019 Cumulus Networks, Inc.
 * Quentin Young
 */
#include <zebra.h>

#include <getopt.h>

#include <lib/version.h>

#include "lib/command.h"
#include "lib/filter.h"
#include "lib/if.h"
#include "lib/libfrr.h"
#include "lib/log.h"
#include "lib/memory.h"
#include "lib/mgmt_be_client.h"
#include "lib/nexthop.h"
#include "lib/privs.h"
#include "lib/sigevent.h"
#include "lib/frrevent.h"
#include "lib/vrf.h"
#include "lib/vty.h"

#include "vrrp.h"
#include "vrrp_backend.h"
#include "vrrp_words.h"
#include "vrrp_debug.h"
#include "vrrp_vty.h"
#include "vrrp_zebra.h"

DEFINE_MGROUP(VRRPD, "vrrpd");

zebra_capabilities_t _caps_p[] = {
	ZCAP_NET_RAW,
};

struct zebra_privs_t vrrp_privs = {
#if defined(FRR_USER) && defined(FRR_GROUP)
	.user = FRR_USER,
	.group = FRR_GROUP,
#endif
#if defined(VTY_GROUP)
	.vty_group = VTY_GROUP,
#endif
	.caps_p = _caps_p,
	.cap_num_p = array_size(_caps_p),
	.cap_num_i = 0};

struct option longopts[] = { {0} };

/* Master of threads. */
struct event_loop *master;

static struct frr_daemon_info vrrpd_di;

/* vrrpd's configuration is mgmtd's, it has no file of its own to read again. */
static void sighup(void)
{
	zlog_info("SIGHUP received and ignored");
}

/* Each run has its last word, or there is no zebra to say one */
static void vrrp_ends(void)
{
	vrrp_fini();
	vrrp_zebra_terminate();
	vrf_terminate();

	frr_fini();

	exit(0);
}

/* SIGINT / SIGTERM handler. zebra closes the devices before vrrpd says goodbye */
static void sigint(void)
{
	zlog_notice("Terminating on signal");

	vrrp_words_end(vrrp_ends);
}

/* SIGUSR1 handler. */
static void sigusr1(void)
{
	zlog_rotate();
}

struct frr_signal_t vrrp_signals[] = {
	{
		.signal = SIGHUP,
		.handler = &sighup,
	},
	{
		.signal = SIGUSR1,
		.handler = &sigusr1,
	},
	{
		.signal = SIGINT,
		.handler = &sigint,
	},
	{
		.signal = SIGTERM,
		.handler = &sigint,
	},
};

static const struct frr_yang_module_info *const vrrp_yang_modules[] = { VRRP_YANG_MODULES };

static const char *const vrrp_oper_xpaths[] = { "/frr-vrrp:vrrp" };

/*
 * Of the configuration the policy roots alone: the virtual routers are zebra's, which says what
 * to run. Of the state of the groups what the protocol knows
 */
static const struct mgmt_be_client_cbs vrrp_mgmt_backend = {
	.oper_xpaths = vrrp_oper_xpaths,
	.noper_xpaths = array_size(vrrp_oper_xpaths),
};

/* clang-format off */
FRR_DAEMON_INFO(vrrpd, VRRP,
	.vty_port = VRRP_VTY_PORT,
	.proghelp = "Virtual Router Redundancy Protocol",

	.signals = vrrp_signals,
	.n_signals = array_size(vrrp_signals),

	.privs = &vrrp_privs,

	.yang_modules = vrrp_yang_modules,
	.n_yang_modules = array_size(vrrp_yang_modules),

	/* mgmtd reads vrrpd's file (python/mgmt_backends.py, "owned") */
	.flags = FRR_NO_SPLIT_CONFIG,

	/* the access- and prefix-lists come from mgmtd */
	.mgmt_backend = &vrrp_mgmt_backend,
);
/* clang-format on */

int main(int argc, char **argv, char **envp)
{
	frr_preinit(&vrrpd_di, argc, argv);
	frr_opt_add("", longopts, "");

	while (1) {
		int opt;

		opt = frr_getopt(argc, argv, NULL);

		if (opt == EOF)
			break;

		switch (opt) {
		case 0:
			break;
		default:
			frr_help_exit(1);
		}
	}

	master = frr_init();

	/*
	 * mgmtd owns the lists: no commands of their own
	 * (a backend of mgmtd). vrrpd applies none, a vty's access-class names
	 * one.
	 */
	access_list_init_new(true);
	vrrp_debug_init();
	vrrp_zebra_init();
	vrrp_vty_init();
	vrrp_init();

	frr_config_fork();
	frr_run(master);

	/* Not reached. */
	return 0;
}
