// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Main routine of mgmt.
 *
 * Copyright (C) 2021  Vmware, Inc.
 *		       Pushpasis Sarkar
 */

#include <zebra.h>
#include "affinitymap.h"
#include "filter.h"
#include "frr_pthread.h"
#include "keychain.h"
#include "lib/version.h"
#include "host_nb.h"
#include "libfrr.h"
#include "model_driven.h"
#include "log_vty.h"
#include "mgmtd/mgmt.h"
#include "mgmtd/mgmt_ds.h"
#include "routemap.h"
#include "routing_nb.h"
#include "srv6.h"
#include "bgpd/bgp_model.h"
#include "bgpd/bgp_model_bmp.h"
#include "bgpd/bgp_model_rpki.h"
#include "zebra/zebra_cli.h"
#include "zebra/zebra_router_model.h"
#include "bfdd/bfd_model.h"
#include "zebra/dplane_fpm_nl_cli.h"
#include "vrrpd/vrrp_vty.h"
#include "isisd/isis_nb.h"
#include "zebra/zebra_services.h"

/* mgmt options, we use GNU getopt library. */
static const struct option longopts[] = { { "skip_runas", no_argument, NULL, 'S' },
					  { "no_zebra", no_argument, NULL, 'Z' },
					  { "socket_size", required_argument, NULL, 's' },
					  { 0 } };

static void mgmt_exit(int);

/* privileges */
static zebra_capabilities_t _caps_p[] = {ZCAP_BIND, ZCAP_NET_RAW,
					 ZCAP_NET_ADMIN, ZCAP_SYS_ADMIN};

struct zebra_privs_t mgmt_privs = {
#if defined(FRR_USER) && defined(FRR_GROUP)
	.user = FRR_USER,
	.group = FRR_GROUP,
#endif
#ifdef VTY_GROUP
	.vty_group = VTY_GROUP,
#endif
	.caps_p = _caps_p,
	.cap_num_p = array_size(_caps_p),
	.cap_num_i = 0,
};

static struct frr_daemon_info mgmtd_di;

/* SIGHUP handler. */
static void sighup(void)
{
	zlog_info("SIGHUP received, ignoring");
}

/* SIGINT handler. */
static FRR_NORETURN void sigint(void)
{
	zlog_notice("Terminating on signal");
	assert(mm->terminating == false);
	mm->terminating = true; /* global flag that shutting down */

	mgmt_terminate();

	mgmt_exit(0);

	exit(0);
}

/* SIGUSR1 handler. */
static void sigusr1(void)
{
	zlog_rotate();
}

/*
 * Try to free up allocations we know about so that diagnostic tools such as
 * valgrind are able to better illuminate leaks.
 *
 * Zebra route removal and protocol teardown are not meant to be done here.
 * For example, "retain_mode" may be set.
 */
static FRR_NORETURN void mgmt_exit(int status)
{
	/* it only makes sense for this to be called on a clean exit */
	assert(status == 0);

	/* the vtys closed in mgmt_terminate(), before their client goes here */
	vty_mgmt_terminate();

	frr_early_fini();

	/* stop pthreads (if any) */
	frr_pthread_stop_all();

	frr_fini();
	exit(status);
}

static struct frr_signal_t mgmt_signals[] = {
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

#ifdef HAVE_STATICD
extern const struct frr_yang_module_info frr_staticd_cli_info;
#endif

/*
 * These are modules that are only needed by mgmtd and hence not included into
 * the lib and backend daemons.
 */
const struct frr_yang_module_info ietf_netconf_with_defaults_info = {
	.name = "ietf-netconf-with-defaults",
	.ignore_cfg_cbs = true,
	.nodes = { { .xpath = NULL } },
};

#ifdef HAVE_MGMTD_TESTC
/*
 * Test check for the candidate validation hook: test-object values must
 * be unique. A quadratic scan is fine for a test module.
 */
static int test_config_validate_candidate(const struct nb_config *candidate,
					  const struct nb_config_cbs *changes, char *errmsg,
					  size_t errmsg_len)
{
	const struct lyd_node *root, *a, *b;

	root = yang_dnode_get(candidate->dnode, "/frr-test-config:frr-test-config");
	if (!root)
		return NB_OK;

	LY_LIST_FOR (lyd_child(root), a) {
		if (strcmp(a->schema->name, "test-object") || !yang_dnode_exists(a, "value"))
			continue;
		for (b = a->next; b; b = b->next) {
			if (strcmp(b->schema->name, "test-object") ||
			    !yang_dnode_exists(b, "value"))
				continue;
			if (strmatch(yang_dnode_get_string(a, "value"),
				     yang_dnode_get_string(b, "value"))) {
				snprintfrr(errmsg, errmsg_len,
					   "test-object value \"%s\" is used by \"%s\" and \"%s\"",
					   yang_dnode_get_string(a, "value"),
					   yang_dnode_get_string(a, "name"),
					   yang_dnode_get_string(b, "name"));
				return NB_ERR_VALIDATION;
			}
		}
	}
	return NB_OK;
}

static const struct frr_yang_module_info frr_test_config_info = {
	.name = "frr-test-config",
	.ignore_cfg_cbs = true,
	.validate_candidate = test_config_validate_candidate,
	.nodes = { { .xpath = NULL } },
};
#endif

/*
 * List of YANG modules to be loaded in the process context of
 * MGMTd.
 */
/*
 * The BGP model. Its backend is a bgpd in model mode (bgpd --model), mgmtd
 * holds the configuration and has no callback of it. The rules of
 * frr-bgp and frr-bgp-policy that read only the candidate run here too
 * (frr_bgp_cli_info and frr_bgp_policy_cli_info, bgpd/bgp_model_rules.c).
 */
static const struct frr_yang_module_info *const mgmt_yang_modules[] = {
	&frr_backend_info,
	&frr_cli_info,
	&frr_filter_cli_info,
	&frr_host_nb_info,
	&frr_interface_cli_info,
	&frr_logging_nb_info,
	&frr_route_map_cli_info,
	&frr_routing_cli_info,
	&frr_vrf_cli_info,
	&frr_affinity_map_cli_info,

	/* mgmtd-only modules */
	&ietf_netconf_with_defaults_info,

	/*
	 * YANG module info used by backend clients get added here.
	 */

	&frr_zebra_cli_info,
	&frr_router_cli_info,
	&frr_bfd_cli_info,
	/* the FPM of zebra, which zebra takes with its dplane_fpm_nl module */
	&frr_zebra_fpm_cli_info,
	&frr_vrrpd_cli_info,
	&frr_isisd_cli_info,
	&frr_services_cli_info,
	&frr_bgp_cli_info,
	&frr_bgp_policy_cli_info,
	/* the BMP of the instances, which bgpd takes with its bmp module */
	&frr_bgp_bmp_cli_info,
	/* the RPKI of the l3vpns, which bgpd takes with its rpki module */
	&frr_bgp_rpki_cli_info,
	/*
	 * The other augments of the route-maps and the lists, BGP's clauses
	 * and community-lists among them, are loaded without callbacks by
	 * nb_init().
	 */
	&ietf_key_chain_cli_info,
	&ietf_key_chain_deviation_info,
	&ietf_srv6_types_info,

#ifdef HAVE_STATICD
	&frr_staticd_cli_info,
#endif
#ifdef HAVE_MGMTD_TESTC
	&frr_test_config_info,
#endif
};

/* clang-format off */
FRR_DAEMON_INFO(mgmtd, MGMTD,
		.vty_port = MGMTD_VTY_PORT,
		.proghelp = "FRR Management Daemon.",

		.signals = mgmt_signals,
		.n_signals = array_size(mgmt_signals),

		.privs = &mgmt_privs,

		.yang_modules = mgmt_yang_modules,
		.n_yang_modules = array_size(mgmt_yang_modules),

		/* avoid libfrr trying to read our config file for us */
		.flags = FRR_MANUAL_VTY_START | FRR_NO_SPLIT_CONFIG | FRR_LOAD_YANG_LIBRARY,
	);
/* clang-format on */

#define DEPRECATED_OPTIONS ""

struct frr_daemon_info *mgmt_daemon_info = &mgmtd_di;

/* Main routine of mgmt. Treatment of argument and start mgmt finite
 * state machine is handled at here.
 */
int main(int argc, char **argv)
{
	int opt;
	int buffer_size = MGMTD_SOCKET_BUF_SIZE;

	frr_logging_merge_cli_to_nb_info();
	frr_host_merge_cli_to_nb_info();

	frr_preinit(&mgmtd_di, argc, argv);
	frr_opt_add("s:" DEPRECATED_OPTIONS, longopts,
		    "  -s, --socket_size  Set MGMTD peer socket send buffer size\n");

	/* Command line argument treatment. */
	while (1) {
		opt = frr_getopt(argc, argv, 0);

		if (opt && opt < 128 && strchr(DEPRECATED_OPTIONS, opt)) {
			fprintf(stderr,
				"The -%c option no longer exists.\nPlease refer to the manual.\n",
				opt);
			continue;
		}

		if (opt == EOF)
			break;

		switch (opt) {
		case 0:
			break;
		case 's':
			buffer_size = atoi(optarg);
			break;
		default:
			frr_help_exit(1);
			break;
		}
	}

	/* MGMTD master init. */
	mgmt_master_init(frr_init(), buffer_size);

	/* VRF commands initialization. */
	vrf_cmd_init(NULL);

	/* Interface commands initialization. */
	if_cmd_init(NULL);

	/* MGMTD related initialization.  */
	mgmt_init();

	frr_config_fork();

	frr_run(mm->master);

	/* Not reached. */
	return 0;
}
