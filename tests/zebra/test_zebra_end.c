// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What zebra waits for when it is told to end, and in which order: the handlers of its main()
 * with everything that they call written down in place of done
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */
#include <zebra.h>

#include <linux/rtnetlink.h>
#include <sys/wait.h>

#include "affinitymap.h"
#include "libagentx.h"
#include "libfrr.h"
#include "mgmt_be_daemon.h"
#include "northbound.h"
#include "policy_config.h"
#include "routing_nb.h"
#include "vrf.h"
#include "workqueue.h"

#include "zebra/debug.h"
#include "zebra/rib.h"
#include "zebra/rtadv.h"
#include "zebra/zebra_backend.h"
#include "zebra/zebra_dplane.h"
#include "zebra/zebra_evpn_fdb_wire.h"
#include "zebra/zebra_evpn_lease.h"
#include "zebra/zebra_evpn_mh_dp.h"
#include "zebra/zebra_evpn_mh_leave_if.h"
#include "zebra/zebra_nhg.h"
#include "zebra/zebra_opaque.h"
#include "zebra/zebra_policy_bind.h"
#include "zebra/zebra_ptm.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_vown_wire.h"
#include "zebra/zebra_vrf.h"
#include "zebra/zebra_vxlan.h"
#include "zebra/zserv.h"

int zebra_main(int argc, char **argv);
__typeof__(rib_sweep_client) __wrap_rib_sweep_client;
__typeof__(rib_sweep_client_queued) __wrap_rib_sweep_client_queued;

static char done[1024];

static void does(const char *what)
{
	strlcat(done, what, sizeof(done));
	strlcat(done, " ", sizeof(done));
}

/* a port of a single-active segment is open: zebra waits for it */
static bool port_is_open;
static void (*behind_ports)(void);
static void (*behind_devices)(bool closed);

static bool ports_end(void (*then)(void))
{
	does("ports");
	behind_ports = then;
	return port_is_open;
}

void devices_end(void (*then)(bool closed));

void devices_end(void (*then)(bool closed))
{
	does("devices");
	behind_devices = then;
}

#define zebra_evpn_mh_leave_ends()	 does("leave")
#define zebra_evpn_lease_end(then)	 ports_end(then)
#define zvown_ends(then)		 devices_end(then)
#define nb_oper_cancel_all_walks()	 ((void)0)
#define mgmt_be_daemon_client_destroy()	 does("configuration")
#define rtadv_stop_ra_all()		 does("ra")
#define frr_early_fini()		 ((void)0)
#define zebra_opaque_stop()		 ((void)0)
#define zebra_evpn_mh_dp_stop()		 ((void)0)
#define zebra_evpn_lease_fini()		 ((void)0)
#define zebra_dplane_pre_finish()	 ((void)0)
#define zebra_nhg_mark_keep()		 does("groups-kept")
#define zebra_gr_stale_client_cleanup()	 ((void)0)
#define zserv_close_client(client)	 ((void)(client))
#define zserv_close()			 does("clients")
#define zebra_opaque_finish()		 ((void)0)
#define zebra_ptm_finish()		 ((void)0)
#define zebra_policy_bind_finish()	 ((void)0)
#define policy_config_end()		 ((void)0)
#define rib_update_finish()		 ((void)0)
#define zebra_evpn_stop()		 ((void)0)
#define vrf_iterate(f)			 does("vrfs")
#define zfdb_dev_stop()			 ((void)0)
#define zebra_dplane_finish()		 does("dataplane")
#define zebra_nhg_sweep_table(hash, all) ((void)0)
#define main				 zebra_main

#include "zebra/main.c"

#undef main

/* that of before the signal, and one that is made while zebra waits */
static struct vrf vrf = { .name = "default", .vrf_id = VRF_DEFAULT };
static struct vrf late = { .name = "late", .vrf_id = 5 };
static struct zebra_vrf zvrf, zvrf_late;

static void vrf_comes(struct vrf *is, struct zebra_vrf *with)
{
	is->info = with;
	with->vrf = is;
	RB_INSERT(vrf_name_head, &vrfs_by_name, is);
	RB_INSERT(vrf_id_head, &vrfs_by_id, is);
}

/* The sweep of the routes of a client that ends: whether those of the VRF are among them */
static vrf_id_t asked;
static bool swept;

unsigned long __wrap_rib_sweep_client(const struct rib_sweep *sweep, unsigned long max)
{
	swept = swept || sweep->of_vrf(sweep, asked);
	return 0;
}

void __wrap_rib_sweep_client_queued(const struct rib_sweep *sweep)
{
}

static bool stay(const struct vrf *of)
{
	const struct zebra_client_end end = { .proto = ZEBRA_ROUTE_SHARP };
	struct zserv client = { .proto = ZEBRA_ROUTE_SHARP };

	asked = of->vrf_id;
	swept = false;
	(void)zebra_client_end_unicast_routes(&client, &end);
	return !swept;
}

static void gets(int signal)
{
	for (unsigned int i = 0; i < array_size(zebra_signals); i++)
		if (zebra_signals[i].signal == signal)
			zebra_signals[i].handler();
}

static bool did(const char *what)
{
	bool ok = !strcmp(done, what);

	if (!ok)
		printf("  it was: %s\n", done);
	done[0] = '\0';
	return ok;
}

/* One end of zebra, in a process of its own: a second signal is nothing for the rest of it */
static bool ends(int signal, bool open, bool closed, bool retain)
{
	const char *const last = retain ? "ra groups-kept clients vrfs dataplane "
					: "ra clients vrfs dataplane ";
	bool ok;

	port_is_open = open;
	retain_mode = retain;
	vrf_comes(&vrf, &zvrf);
	zserv_client_list_init(&zrouter.client_list);

	ok = !stay(&vrf);
	gets(signal);
	ok = ok && stay(&vrf) == retain && !zebra_router_in_shutdown();
	vrf_comes(&late, &zvrf_late);
	if (stay(&late) != retain) {
		printf("  the routes of a VRF that is made while zebra waits: %s\n",
		       retain ? "swept" : "kept");
		ok = false;
	}
	if (open) {
		ok = did("leave ports ") && ok;
		gets(SIGINT);
		gets(SIGTERM);
		ok = did("") && ok;
		behind_ports();
		ok = did("configuration devices ") && ok;
	} else
		ok = did("leave ports configuration devices ") && ok;
	/* the sessions go on: vrrpd says goodbye when it hears that its devices are closed */
	gets(SIGINT);
	gets(SIGTERM);
	ok = did("") && ok && !zebra_router_in_shutdown();
	if (!behind_devices)
		return false;
	behind_devices(closed);
	ok = did(last) && ok && zebra_router_in_shutdown() && stay(&vrf) == retain &&
	     stay(&late) == retain;
	gets(SIGTERM);
	return did("") && ok;
}

int main(int argc, char **argv)
{
	static const int signals[] = { SIGINT, SIGTERM };
	int failed = 0;

	setvbuf(stdout, NULL, _IOLBF, 0);
	for (unsigned int i = 0; i < 16; i++) {
		const bool open = i & 2, closed = i & 4, retain = i & 8;
		int status = 0;
		pid_t pid = fork();

		if (!pid)
			_exit(!ends(signals[i & 1], open, closed, retain));
		status = pid < 0 || waitpid(pid, &status, 0) != pid || status;
		printf("%s, a port %s, the devices %s%s: %s\n", i & 1 ? "SIGTERM" : "SIGINT",
		       open ? "open" : "closed", closed ? "closed" : "not closed in time",
		       retain ? ", -r" : "", status ? "failed" : "OK");
		failed |= status;
	}
	printf("end.\n");
	return failed;
}
