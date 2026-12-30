// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * IS-IS Rout(e)ing protocol - isis_main.c
 *
 * Copyright (C) 2001,2002   Sampo Saaristo
 *                           Tampere University of Technology
 *                           Institute of Communications Engineering
 * Copyright (C) 2003        Ofer Wald, Hannes Gredler
 */

#include <zebra.h>

#include "getopt.h"
#include "frrevent.h"
#include "log.h"
#include <lib/version.h>
#include "command.h"
#include "vty.h"
#include "memory.h"
#include "stream.h"
#include "if.h"
#include "privs.h"
#include "sigevent.h"
#include "filter.h"
#include "policy_config.h"
#include "policy_hold.h"
#include "policy_module.h"
#include "zclient.h"
#include "vrf.h"
#include "qobj.h"
#include "libfrr.h"
#include "affinitymap.h"
#include "keychain.h"
#include "libagentx.h"
#include "mgmt_be_client.h"
#include "mgmt_be_daemon.h"

#include "isisd/isis_affinitymap.h"
#include "isisd/isis_constants.h"
#include "isisd/isis_common.h"
#include "isisd/isis_flags.h"
#include "isisd/isis_circuit.h"
#include "isisd/isisd.h"
#include "isisd/isis_dynhn.h"
#include "isisd/isis_spf.h"
#include "isisd/isis_route.h"
#include "isisd/isis_policy_bind.h"
#include "isisd/isis_policy_clauses.h"
#include "isisd/isis_zebra.h"
#include "isisd/isis_te.h"
#include "isisd/isis_errors.h"
#include "isisd/isis_bfd.h"
#include "isisd/isis_lsp.h"
#include "isisd/isis_mt.h"
#include "isisd/isis_tlvs.h"
#include "isisd/fabricd.h"
#include "isisd/isis_nb.h"
#include "isisd/isis_ldp_sync.h"

/* Default configuration file name */
#define ISISD_DEFAULT_CONFIG "isisd.conf"

#define FABRICD_STATE_NAME "%s/fabricd.json", frr_libstatedir
#define ISISD_STATE_NAME   "%s/isisd.json", frr_libstatedir

/* The typo was there before.  Do not fix it!  The point is to load mis-saved
 * state files from older versions.
 *
 * Also fabricd was using the same file.  Sigh.
 */
#define ISISD_COMPAT_STATE_NAME "%s/isid-restart.json", frr_runstatedir

/* isisd privileges */
zebra_capabilities_t _caps_p[] = {ZCAP_NET_RAW, ZCAP_BIND, ZCAP_SYS_ADMIN};

struct zebra_privs_t isisd_privs = {
#if defined(FRR_USER)
	.user = FRR_USER,
#endif
#if defined FRR_GROUP
	.group = FRR_GROUP,
#endif
#ifdef VTY_GROUP
	.vty_group = VTY_GROUP,
#endif
	.caps_p = _caps_p,
	.cap_num_p = array_size(_caps_p),
	.cap_num_i = 0};

#define OPTION_DUMMY_AS_LOOPBACK 2000

/* isisd options */
static const struct option longopts[] = {
	{"int_num", required_argument, NULL, 'I'},
	{"dummy_as_loopback", no_argument, NULL, OPTION_DUMMY_AS_LOOPBACK},
	{0}};

/* Master of threads. */
struct event_loop *master;

/*
 * Prototypes.
 */
void sighup(void);
void sigint(void);
void sigterm(void);
void sigusr1(void);


static FRR_NORETURN void terminate(int i)
{
	/*
	 * The client of mgmtd ends an open commit while the instances, the
	 * circuits and the policy objects its callbacks act on still exist.
	 */
	mgmt_be_daemon_client_destroy();

	isis_terminate();
	isis_sr_term();
	isis_srv6_term();
	mt_fini();
	isis_zebra_stop();

	/*
	 * Must call vrf_terminate before isis_master_terminate, because its
	 * callback isis_vrf_disable iterates over im->isis which is finalized
	 * by isis_master_terminate.
	 */
	policy_hold_step_set(NULL);
	policy_config_end();
	vrf_terminate();

#ifndef FABRICD
	isis_affinity_map_terminate();
	keychain_terminate();
#endif
	isis_master_terminate();
	isis_tlvs_terminate();

	frr_fini();
	exit(i);
}

/*
 * Signal handlers
 */
#ifdef FABRICD
void sighup(void)
{
	zlog_notice("SIGHUP/reload is not implemented for fabricd");
	return;
}
#else
/* isisd's configuration is mgmtd's, it has no file of its own to read again. */
void sighup(void)
{
	zlog_info("SIGHUP received and ignored");
}

#endif

FRR_NORETURN void sigint(void)
{
	zlog_notice("Terminating on signal SIGINT");
	terminate(0);
}

FRR_NORETURN void sigterm(void)
{
	zlog_notice("Terminating on signal SIGTERM");
	terminate(0);
}

void sigusr1(void)
{
	zlog_debug("SIGUSR1 received");
	zlog_rotate();
}

struct frr_signal_t isisd_signals[] = {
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
		.handler = &sigterm,
	},
};


/* clang-format off */
static const struct frr_yang_module_info *const isisd_yang_modules[] = {
	&frr_filter_info,
	&frr_interface_info,
#ifndef FABRICD
	&frr_key_chain_nb_info,
	&frr_isisd_info,
#endif /* ifndef FABRICD */
	&frr_policy_info,
	&frr_affinity_map_info,
	&frr_vrf_info,
};
/* clang-format on */


/* A load of configuration on a vty holds the generation of LSPs back. */
static void isis_config_start(struct vty *vty)
{
	isis_cfg_hold_event(ISIS_CFG_HOLD_LOAD_BEGIN);
}

static void isis_config_end(struct vty *vty)
{
	isis_cfg_hold_event(ISIS_CFG_HOLD_LOAD_END);
}

/* actual paths filled in main() */
static char state_path[512];
static char state_compat_path[512];
static char *state_paths[] = {
	state_path,
	state_compat_path,
	NULL,
};

#ifndef FABRICD
static const char *const isisd_config_xpaths[] = {
	"/frr-isisd:isis",
	"/frr-interface:lib",
	"/frr-affinity-map:lib",
};

static const char *const isisd_oper_xpaths[] = {
	"/frr-isisd:isis",
	"/frr-interface:lib/interface/state/frr-isisd:isis",
};

/*
 * isisd as a backend of mgmtd, besides the policy roots (lib/mgmt_be_daemon.h):
 * its instances, the interfaces with their IS-IS settings, and the key chains
 * and affinity maps they use. It waits for this configuration before it reads
 * anything else. fabricd stays a backend for the policy roots alone, with its
 * own commands.
 */
/* The first configuration of each connection holds the generation of LSPs back. */
static void isisd_mgmt_connected(struct mgmt_be_client *client, uintptr_t usr_data, bool connected)
{
	isis_cfg_hold_event(connected ? ISIS_CFG_HOLD_CONNECTED : ISIS_CFG_HOLD_LOST);
}

static void isisd_mgmt_config_init_done(struct mgmt_be_client *client, uintptr_t usr_data)
{
	isis_cfg_hold_event(ISIS_CFG_HOLD_FIRST_DONE);
}

static const struct mgmt_be_client_cbs isisd_mgmt_backend = {
	.client_connect_notify = isisd_mgmt_connected,
	.config_init_done = isisd_mgmt_config_init_done,
	.config_first = true,
	.config_xpaths = isisd_config_xpaths,
	.nconfig_xpaths = array_size(isisd_config_xpaths),
	.oper_xpaths = isisd_oper_xpaths,
	.noper_xpaths = array_size(isisd_oper_xpaths),
};
#endif /* ifndef FABRICD */

/* clang-format off */
FRR_DAEMON_INFO(
#ifdef FABRICD
		fabricd, OPEN_FABRIC,

	.vty_port = FABRICD_VTY_PORT,
	.proghelp = "Implementation of the OpenFabric routing protocol.",
#else
		isisd, ISIS,

	.vty_port = ISISD_VTY_PORT,
	.proghelp = "Implementation of the IS-IS routing protocol.",
#endif
	.copyright = "Copyright (c) 2001-2002 Sampo Saaristo, Ofer Wald and Hannes Gredler",

#ifdef FABRICD
	/* the policies and the access lists come from mgmtd */
	.flags = FRR_POLICY_BACKEND,
#else
	/* mgmtd reads isisd's file (python/mgmt_backends.py, "owned") */
	.flags = FRR_NO_SPLIT_CONFIG,

	.mgmt_backend = &isisd_mgmt_backend,
#endif

	.signals = isisd_signals,
	.n_signals = array_size(isisd_signals),

	.privs = &isisd_privs,

	.yang_modules = isisd_yang_modules,
	.n_yang_modules = array_size(isisd_yang_modules),

	.state_paths = state_paths,
);
/* clang-format on */

/*
 * Main routine of isisd. Parse arguments and handle IS-IS state machine.
 */
int main(int argc, char **argv, char **envp)
{
	int opt;
	int instance = 1;
	bool dummy_as_loopback = false;

#ifdef FABRICD
	frr_preinit(&fabricd_di, argc, argv);
#else
	frr_preinit(&isisd_di, argc, argv);
#endif
	frr_opt_add("I:", longopts,
		"  -I, --int_num		Set instance number (label-manager).\n"
		"      --dummy_as_loopback      Treat dummy interfaces like loopback interfaces.\n");

	/* Command line argument treatment. */
	while (1) {
		opt = frr_getopt(argc, argv, NULL);

		if (opt == EOF)
			break;

		switch (opt) {
		case 0:
			break;
		case 'I':
			instance = atoi(optarg);
			if (instance < 1 || instance > (unsigned short)-1)
				zlog_err("Instance %i out of range (1..%u)",
					 instance, (unsigned short)-1);
			break;
		case OPTION_DUMMY_AS_LOOPBACK:
			dummy_as_loopback = true;
			break;
		default:
			frr_help_exit(1);
		}
	}

#ifdef FABRICD
	snprintf(state_path, sizeof(state_path), FABRICD_STATE_NAME);
#else
	snprintf(state_path, sizeof(state_path), ISISD_STATE_NAME);
#endif
	snprintf(state_compat_path, sizeof(state_compat_path),
		 ISISD_COMPAT_STATE_NAME);

#ifdef FABRICD
	policy_module_start(&isis_policy_daemon, isis_policy_vote);
#else
	/* mgmtd has the bindings of isisd and checks them */
	policy_module_start(&isis_policy_daemon, NULL);
#endif /* ifdef FABRICD */

	/* thread master */
	isis_master_init(frr_init());
	master = im->master;
	if (dummy_as_loopback)
		isis_option_set(ISIS_OPT_DUMMY_AS_LOOPBACK);

	/*
	 *  initializations
	 */
	libagentx_init();
	cmd_init_config_callbacks(isis_config_start, isis_config_end, isis_config_end);
#ifndef FABRICD
	/* fabricd's first configuration holds the policy lists alone */
	if (mgmt_be_client_config_awaited(NULL))
		isis_cfg_hold_event(ISIS_CFG_HOLD_START);
#endif /* ifndef FABRICD */
	isis_error_init();
	/* mgmtd owns the lists: no commands of their own (FRR_POLICY_BACKEND) */
	access_list_init_new(true);
	isis_vrf_init();
	isis_init();
	isis_circuit_init();
#ifdef FABRICD
	isis_vty_daemon_init();
#endif /* FABRICD */
#ifndef FABRICD
	/* mgmtd owns the key chains */
	keychain_init();
#endif /* ifndef FABRICD */
	isis_spf_init();
	isis_redist_init();
	isis_mpls_te_init();
	isis_sr_init();
	isis_srv6_init();
	lsp_init();
	mt_init();

#ifndef FABRICD
	isis_affinity_map_init();
#endif /* ifndef FABRICD */

	isis_zebra_init(master, instance);
	isis_bfd_init(master);
	isis_ldp_sync_init();
	fabricd_init();

	frr_config_fork();
	frr_run(master);

	/* Not reached. */
	exit(0);
}
