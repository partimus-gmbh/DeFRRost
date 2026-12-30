// SPDX-License-Identifier: GPL-2.0-or-later
/* zebra daemon main routine.
 * Copyright (C) 1997, 98 Kunihiro Ishiguro
 */

#include <zebra.h>

#include <linux/rtnetlink.h>

#include <lib/version.h>
#include "getopt.h"
#include "command.h"
#include "frrevent.h"
#include "filter.h"
#include "memory.h"
#include "prefix.h"
#include "log.h"
#include "privs.h"
#include "sigevent.h"
#include "vrf.h"
#include "libfrr.h"
#include "affinitymap.h"
#include "policy_config.h"
#include "routing_nb.h"
#include "mgmt_be_client.h"
#include "mgmt_be_daemon.h"
#include "libagentx.h"

#include "zebra/zebra_backend.h"
#include "zebra/zapi_msg.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_errors.h"
#include "zebra/rib.h"
#include "zebra/zserv.h"
#include "zebra/debug.h"
#include "zebra/router-id.h"
#include "zebra/rtadv.h"
#include "zebra/zebra_ptm.h"
#include "zebra/zebra_ns.h"
#include "zebra/redistribute.h"
#include "zebra/zebra_mpls.h"
#include "zebra/label_manager.h"
#include "zebra/zebra_rnh.h"
#include "zebra/zebra_pbr.h"
#include "zebra/zebra_vxlan.h"
#include "zebra/zebra_policy_bind.h"
#include "zebra/zebra_nb.h"
#include "zebra/zebra_opaque.h"
#include "zebra/zebra_srte.h"
#include "zebra/zebra_srv6.h"
#include "zebra/zebra_srv6_vty.h"
#include "zebra/zebra_services.h"
#include "zebra/zebra_vown_wire.h"
#include "zebra/zebra_router_model.h"
#include "zebra/zebra_evpn_adv.h"
#include "zebra/zebra_evpn_fdb_wire.h"
#include "zebra/zebra_evpn_flood_wire.h"
#include "zebra/zebra_evpn_lease.h"
#include "zebra/zebra_evpn_mh_dp.h"
#include "zebra/zebra_evpn_mh_leave_if.h"
#include "zebra/zebra_evpn_undeclared_wire.h"

#define ZEBRA_PTM_SUPPORT

char *zserv_path;

/* process id. */
pid_t zebra_pid;

/* Pacify zclient.o in libfrr, which expects this variable. */
struct event_loop *master;

/* Route retain mode flag. */
int retain_mode = 0;

/*
 * Receive buffer size for kernel control sockets. A burst of kernel events
 * that overruns it ends zebra (kernel_dplane_read()), so the default is large.
 * The kernel charges the memory only for messages that wait.
 */
#define RCVBUFSIZE_DEFAULT 90000000
/* zebra warns about a smaller one */
#define RCVBUFSIZE_RECOMMENDED_MIN 4194304
uint32_t rcvbufsize = RCVBUFSIZE_DEFAULT;

uint32_t rt_table_main_id = RT_TABLE_MAIN;

#define OPTION_V6_RR_SEMANTICS 2000
#define OPTION_ASIC_OFFLOAD    2001
#define OPTION_V6_WITH_V4_NEXTHOP 2002
#define OPTION_NEXTHOP_WEIGHT_16_BIT 2003

/* Command line options. */
const struct option longopts[] = {
	{ "batch", no_argument, NULL, 'b' },
	{ "allow_delete", no_argument, NULL, 'a' },
	{ "socket", required_argument, NULL, 'z' },
	{ "ecmp", required_argument, NULL, 'e' },
	{ "retain", no_argument, NULL, 'r' },
	{ "asic-offload", optional_argument, NULL, OPTION_ASIC_OFFLOAD },
	{ "v6-with-v4-nexthops", no_argument, NULL, OPTION_V6_WITH_V4_NEXTHOP },
	{ "nexthop-weight-16-bit", no_argument, NULL, OPTION_NEXTHOP_WEIGHT_16_BIT },
	{ "nl-bufsize", required_argument, NULL, 's' },
	{ "v6-rr-semantics", no_argument, NULL, OPTION_V6_RR_SEMANTICS },
	{ "routing-table", required_argument, NULL, 'R' },
	{ 0 }
};

zebra_capabilities_t _caps_p[] = {ZCAP_NET_ADMIN, ZCAP_SYS_ADMIN,
				  ZCAP_NET_RAW,
#ifdef HAVE_DPDK
				  ZCAP_IPC_LOCK,  ZCAP_READ_SEARCH,
				  ZCAP_SYS_RAWIO
#endif
};

/* zebra privileges to run with */
struct zebra_privs_t zserv_privs = {
#if defined(FRR_USER) && defined(FRR_GROUP)
	.user = FRR_USER,
	.group = FRR_GROUP,
#endif
#ifdef VTY_GROUP
	.vty_group = VTY_GROUP,
#endif
	.caps_p = _caps_p,
	.cap_num_p = array_size(_caps_p),
	.cap_num_i = 0};

/* SIGHUP handler. */
static void sighup(void)
{
	zlog_info("SIGHUP received");

	/* Reload of config file. */
	;
}

/* With -r the routes stay, those of a client that ends too */
static void zebra_vrfs_retain(void)
{
	struct zebra_vrf *zvrf;
	struct vrf *vrf;

	RB_FOREACH (vrf, vrf_name_head, &vrfs_by_name) {
		zvrf = vrf->info;
		if (zvrf)
			SET_FLAG(zvrf->flags, ZEBRA_VRF_RETAIN);
	}
}

/* The end, once each device of a virtual router is closed, or was waited for long enough */
static void zebra_ends(bool closed)
{
	struct zserv *client;

	atomic_store_explicit(&zrouter.in_shutdown, true,
			      memory_order_relaxed);

	/* send RA lifetime of 0 before stopping. rfc4861/6.2.5 */
	rtadv_stop_ra_all();

	frr_early_fini();

	/* Stop the opaque module pthread */
	zebra_opaque_stop();

	/* the filters of the segments stay, whatever ends from here on */
	zebra_evpn_mh_dp_stop();
	zebra_evpn_lease_fini();

	zebra_dplane_pre_finish();

	/* before the clients: the end of a session takes its routes and groups */
	if (retain_mode) {
		zebra_nhg_mark_keep();
		zebra_vrfs_retain();
	}

	/* Clean up GR related info. */
	zebra_gr_stale_client_cleanup();

	/* Clean up zapi clients and server module */
	frr_each_safe (zserv_client_list, &zrouter.client_list, client)
		zserv_close_client(client);

	zserv_close();

	/* Once all the zclients are cleaned up, clean up the opaque module */
	zebra_opaque_finish();

	zebra_ptm_finish();

	if (zrouter.lsp_process_q)
		work_queue_free_and_null(&zrouter.lsp_process_q);

	zebra_policy_bind_finish();

	rib_update_finish();

	/* EVPN of all tenants at once, while their VRFs, devices and segments are there */
	zebra_evpn_stop();

	/*
	 * Besides other clean-ups zebra's vrf_disable() also enqueues installed
	 * routes for removal from the kernel, unless ZEBRA_VRF_RETAIN is set.
	 */
	vrf_iterate(vrf_disable);

	/*
	 * The answers of the dataplane are not read any more: what the VXLAN
	 * devices have of remote MACs is written once more, retain mode or not.
	 */
	zfdb_dev_stop();

	/* Indicate that all new dplane work has been enqueued. When that
	 * work is complete, the dataplane will enqueue an event
	 * with the 'finalize' function.
	 */
	zebra_dplane_finish();

	/* Clean up if any stale NHGs present */
	zebra_nhg_sweep_table(zrouter.nhgs_id, true);
}

/*
 * Once no port of a single-active Ethernet segment is open: nothing is configured any more, and
 * the devices of the virtual routers are closed. The sessions go on meanwhile: vrrpd hears of it
 * and says goodbye, at which another node takes over at once.
 */
static void zebra_closes_devices(void)
{
	nb_oper_cancel_all_walks();
	mgmt_be_daemon_client_destroy();
	zvown_ends(zebra_ends);
}

/* SIGINT handler. */
static void sigint(void)
{
	static bool sigint_done;

	if (sigint_done)
		return;

	sigint_done = true;

	zlog_notice("Terminating on signal");

	/* a client can end while zebra still waits */
	if (retain_mode)
		zebra_vrfs_retain();
	/* from here on no port opens again because a stop did not come */
	zebra_evpn_mh_leave_ends();
	if (!zebra_evpn_lease_end(zebra_closes_devices))
		zebra_closes_devices();
}

/*
 * Final shutdown step for the zebra main thread. This is run after all
 * async update processing has completed.
 */
void zebra_finalize(struct event *dummy)
{
	zlog_info("Zebra final shutdown");

	/* No reconcile from here on: the EVPN VRF and its EVPNs go first. */
	zebra_evpn_adv_terminate();

	vrf_terminate();
	/* the last binding went with its VRF */
	policy_config_end();

	/*
	 * Stop dplane thread and finish any cleanup
	 * This is before the zebra_ns_early_shutdown call
	 * because sockets that the dplane depends on are closed
	 * in those functions
	 */
	zebra_dplane_shutdown();

	zebra_ns_early_shutdown();

	/* Close the remaining kernel sockets */
	zebra_ns_kernel_shutdown();

	zebra_rib_terminate();
	zebra_router_terminate();

	zebra_router_vrf_terminate();

	zebra_mpls_terminate();

	zebra_pw_terminate();

	zebra_srv6_terminate();

	zebra_services_terminate();

	label_manager_terminate();

	affinity_map_terminate();

	zebra_ns_final_shutdown();

	zserv_client_list_fini(&zrouter.client_list);
	zserv_stale_client_list_fini(&zrouter.stale_client_list);

	frr_fini();
	exit(0);
}

/* SIGUSR1 handler. */
static void sigusr1(void)
{
	zlog_rotate();
}

/* SIGUSR2 handler. */
static void sigusr2(void)
{
	zebra_evpn_mh_leave_asked();
}

struct frr_signal_t zebra_signals[] = {
	{
		.signal = SIGHUP,
		.handler = &sighup,
	},
	{
		.signal = SIGUSR1,
		.handler = &sigusr1,
	},
	{
		.signal = SIGUSR2,
		.handler = &sigusr2,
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

/* clang-format off */
static const struct frr_yang_module_info *const zebra_yang_modules[] = { ZEBRA_YANG_MODULES };

static const char *const zebra_config_xpaths[] = { ZEBRA_CONFIG_XPATHS };

static const char *const zebra_oper_xpaths[] = { ZEBRA_OPER_XPATHS };

/* mgmtd applied the initial configuration: what depends on it is complete */
static void zebra_mgmt_config_init_done(struct mgmt_be_client *client, uintptr_t usr_data)
{
	/* it has the keep-time that inherited neighbors wait for */
	if (!zrouter.mgmt_config_ready)
		zebra_vxlan_svd_nh_config_read();
	zrouter.mgmt_config_ready = true;
	zebra_vxlan_evpn_replay_sync_flush();
	zebra_services_config_ready();
	zevpn_undeclared_bell();
	zebra_evpn_mh_dp_start_bell();
	zflood_configured();
	zebra_if_pd_start(false, true);
	/* a subnet without a bridge domain is known to have none */
	zebra_rib_queue_nht_look();
}

/* zebra as a backend of mgmtd, besides the policy roots (lib/mgmt_be_daemon.h) */
static const struct mgmt_be_client_cbs zebra_mgmt_backend = {
	.config_init_done = zebra_mgmt_config_init_done,
	.config_xpaths = zebra_config_xpaths,
	.nconfig_xpaths = array_size(zebra_config_xpaths),
	.oper_xpaths = zebra_oper_xpaths,
	.noper_xpaths = array_size(zebra_oper_xpaths),
};

FRR_DAEMON_INFO(zebra, ZEBRA,
	.vty_port = ZEBRA_VTY_PORT,
	.proghelp =
		"Daemon which manages kernel routing table management and\nredistribution between different routing protocols.",

	.flags = FRR_NO_ZCLIENT | FRR_NO_SPLIT_CONFIG,

	.signals = zebra_signals,
	.n_signals = array_size(zebra_signals),

	.privs = &zserv_privs,

	.yang_modules = zebra_yang_modules,
	.n_yang_modules = array_size(zebra_yang_modules),

	.mgmt_backend = &zebra_mgmt_backend,
);
/* clang-format on */

void zebra_main_router_started(void)
{
	/*
	 * Clean up zebra-originated routes. The requests will be sent to OS
	 * immediately, so originating PID in notifications from kernel
	 * will be equal to the current getpid(). To know about such routes,
	 * we have to have route_read() called before.
	 * If FRR is gracefully restarting, we either wait for clients
	 * (e.g., BGP) to signal GR is complete else we wait for specified
	 * duration.
	 */
	zrouter.startup_time = monotime(NULL);
	zrouter.rib_sweep_time = 0;
	zrouter.graceful_restart = zebra_di.graceful_restart;
	if (!zrouter.graceful_restart) {
		event_add_timer(zrouter.master, rib_sweep_route, NULL, 0, &zrouter.t_rib_sweep);
		/* the rows of MACs have to wait for bgpd: nothing in them says whose they are */
		zfdb_look_start(ZFDB_START_SEC);
	} else {
		int gr_cleanup_time;

		gr_cleanup_time = zebra_di.gr_cleanup_time ? zebra_di.gr_cleanup_time
							   : ZEBRA_GR_DEFAULT_RIB_SWEEP_TIME;
		event_add_timer(zrouter.master, rib_sweep_route, NULL, gr_cleanup_time,
				&zrouter.t_rib_sweep);
		zfdb_look_start(gr_cleanup_time);
	}

	zsend_redistribute_ends_start();

	/* before a client can connect, behind the flag that says what a row of the kernel is */
	zebra_evpn_start();
	/* zebra knows the devices, and which routes and filters of them were there before it */
	zebra_evpn_mh_dp_start();
	zebra_if_pd_start(true, false);
	zvown_start();

	zserv_start(zserv_path);
}

/*
 * The argument of -s: bytes, as setsockopt() takes them in an int. 0 leaves
 * the sockets the kernel's own default size.
 */
static bool rcvbufsize_parse(const char *arg, uint32_t *size)
{
	long long value;
	char *end;

	errno = 0;
	value = strtoll(arg, &end, 10);
	if (end == arg || *end != '\0' || errno || value < 0 || value > INT_MAX)
		return false;

	*size = value;
	return true;
}

/* Main startup routine. */
int main(int argc, char **argv)
{
	// int batch_mode = 0;
	struct sockaddr_storage dummy;
	socklen_t dummylen;
	bool asic_offload = false;
	bool v6_with_v4_nexthop = false;
	bool notify_on_ack = true;
	bool nexthop_weight_16_bit = false;

	zserv_path = NULL;

	if_notify_oper_changes = true;
	vrf_notify_oper_changes = true;

	frr_preinit(&zebra_di, argc, argv);

	frr_opt_add("baz:e:rK:s:R:", longopts,
		    "  -b, --batch                 Runs in batch mode\n"
		    "  -a, --allow_delete          Allow other processes to delete zebra routes\n"
		    "  -z, --socket                Set path of zebra socket\n"
		    "  -e, --ecmp                  Specify ECMP to use.\n"
		    "  -r, --retain                When program terminates, retain added route by zebra.\n"
		    "      --asic-offload          FRR is interacting with an asic underneath the linux kernel\n"
		    "      --v6-with-v4-nexthops   Underlying dataplane supports v6 routes with v4 nexthops\n"
		    "      --nexthop-weight-16-bit Use 16 bit nexthop weights instead of 8\n"
		    "  -s, --nl-bufsize            Set netlink receive buffer size\n"
		    "      --v6-rr-semantics       Use v6 RR semantics\n"
		    "  -R, --routing-table         Set kernel routing table\n");

	while (1) {
		int opt = frr_getopt(argc, argv, NULL);

		if (opt == EOF)
			break;

		switch (opt) {
		case 0:
			break;
		case 'b':
			// batch_mode = 1;
			break;
		case 'a':
			zrouter.allow_delete_option = true;
			break;
		case 'e': {
			unsigned long int parsed_multipath =
				strtoul(optarg, NULL, 10);
			if (parsed_multipath == 0
			    || parsed_multipath > MULTIPATH_NUM
			    || parsed_multipath > UINT32_MAX) {
				flog_err(
					EC_ZEBRA_BAD_MULTIPATH_NUM,
					"Multipath Number specified must be less than %u and greater than 0",
					MULTIPATH_NUM);
				return 1;
			}
			zrouter.zav.multipath_num = parsed_multipath;
			break;
		}
		case 'z':
			zserv_path = optarg;
			if (!frr_zclient_addr(&dummy, &dummylen, optarg)) {
				fprintf(stderr,
					"Invalid zserv socket path: %s\n",
					optarg);
				exit(1);
			}
			break;
		case 'r':
			retain_mode = 1;
			break;
		case 's':
			if (!rcvbufsize_parse(optarg, &rcvbufsize)) {
				fprintf(stderr,
					"Invalid netlink receive buffer size: %s (0 to %d bytes)\n",
					optarg, INT_MAX);
				exit(1);
			}
			if (rcvbufsize < RCVBUFSIZE_RECOMMENDED_MIN)
				fprintf(stderr,
					"Rcvbufsize is smaller than recommended value: %d\n",
					RCVBUFSIZE_RECOMMENDED_MIN);
			break;
		case 'R':
			rt_table_main_id = atoi(optarg);
			break;
		case OPTION_V6_RR_SEMANTICS:
			zrouter.zav.v6_rr_semantics = true;
			break;
		case OPTION_ASIC_OFFLOAD:
			if (optarg && !strcmp(optarg, "notify_on_offload"))
				notify_on_ack = false;
			if (optarg && !strcmp(optarg, "notify_on_ack"))
				notify_on_ack = true;
			asic_offload = true;
			break;
		case OPTION_V6_WITH_V4_NEXTHOP:
			v6_with_v4_nexthop = true;
			break;
		case OPTION_NEXTHOP_WEIGHT_16_BIT:
			nexthop_weight_16_bit = true;
			break;
		default:
			frr_help_exit(1);
		}
	}

	zebra_policy_bind_init();
	zrouter.master = frr_init();

	/* Zebra related initialize. */
	libagentx_init();
	zebra_router_init(asic_offload, notify_on_ack, v6_with_v4_nexthop, nexthop_weight_16_bit);
	zserv_init();
	zebra_rib_init();
	zebra_if_init();
	zebra_debug_init();

	/* Open Zebra API server socket */
	zserv_open(zserv_path);

	/* the first read of the kernel's qdiscs tells it of its devices */
	zebra_evpn_mh_dp_init();
	zebra_evpn_lease_init();
	zebra_evpn_mh_leave_init();

	/*
	 * Initialize the namespace (and implicitly the VRF module), and make
	 * kernel routing socket. */
	zebra_ns_init();
	router_id_cmd_init();
	zebra_vty_init();
	access_list_init_new(true);

	rtadv_init();
	rtadv_cmd_init();
/* PTM socket */
#ifdef ZEBRA_PTM_SUPPORT
	zebra_ptm_init();
#endif

	zebra_mpls_init();
	zebra_mpls_vty_init();
	zebra_pw_vty_init();
	zebra_pbr_init();
	zebra_opaque_init();
	zebra_srte_init();
	zebra_srv6_init();
	zebra_srv6_vty_init();

	/* For debug purpose. */
	/* SET_FLAG (zebra_debug_event, ZEBRA_DEBUG_EVENT); */

	/* Process the configuration file. Among other configuration
	*  directives we can meet those installing static routes. Such
	*  requests will not be executed immediately, but queued in
	*  zebra->ribq structure until we enter the main execution loop.
	*  The notifications from kernel will show originating PID equal
	*  to that after daemon() completes (if ever called).
	*/
	frr_config_fork();

	/*
	 * After we have successfully acquired the pidfile, we can be sure
	 * about being the only copy of zebra process, which is submitting
	 * changes to the FIB.
	 */

	/* Needed for the FPM netlink messages. */
	zebra_pid = getpid();

	/* Start dataplane system */
	zebra_dplane_start();

	/* Start the ted module, before zserv */
	zebra_opaque_start();

	/* Init label manager */
	label_manager_init();

	/* RNH init */
	zebra_rnh_init();

	/* Config handler Init */
	zebra_evpn_init();

	/* Error init */
	zebra_error_init();

	frr_run(zrouter.master);

	/* Not reached... */
	return 0;
}
