// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * BFD daemon code
 * Copyright (C) 2018 Network Device Education Foundation, Inc. ("NetDEF")
 */

#include <zebra.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

#include "filter.h"
#include "if.h"
#include "mgmt_be_client.h"
#include "mgmt_be_daemon.h"
#include "vrf.h"

#include "bfd.h"
#include "bfd_model.h"
#include "bfd_trace.h"
#include "bfddp_packet.h"
#include "lib/version.h"
#include "lib/command.h"
#include "lib/plist.h"
#include "lib/hook.h"
#include "lib/keychain.h"
#include "lib/network.h"


/*
 * FRR related code.
 */
DEFINE_MGROUP(BFDD, "Bidirectional Forwarding Detection Daemon");
DEFINE_MTYPE(BFDD, BFDD_CLIENT, "BFD client data");
DEFINE_MTYPE(BFDD, BFDD_CLIENT_NOTIFICATION, "BFD client notification data");

/* Master of threads. */
struct event_loop *master;

/* BFDd privileges */
static zebra_capabilities_t _caps_p[] = {ZCAP_BIND, ZCAP_SYS_ADMIN, ZCAP_NET_RAW};

/* BFD daemon information. */
static struct frr_daemon_info bfdd_di;
static int bfd_process_keychain_remove(const char *keychain_name);
static int bfd_process_keychain_update(const char *keychain_name);

void socket_close(int *s)
{
	if (*s <= 0)
		return;

	if (close(*s) != 0) {
		frrtrace(3, frr_bfd, socket_error, 5, 0, errno);
		zlog_err("%s: close(%d): (%d) %s", __func__, *s, errno,
			 strerror(errno));
	}

	*s = -1;
}

static void sigusr1_handler(void)
{
	zlog_rotate();
}

static FRR_NORETURN void sigterm_handler(void)
{
	bglobal.bg_shutdown = true;

	/* Signalize shutdown. */
	frr_early_fini();

	/*
	 * The client of mgmtd ends an open commit while the sessions and the
	 * tables its callbacks act on still exist.
	 */
	mgmt_be_daemon_client_destroy();

	/* Stop receiving message from zebra. */
	bfdd_zclient_stop();

	bfd_model_terminate();

	/* Shutdown and free all protocol related memory. */
	bfd_shutdown();

	/*
	 * The key chains end after the sessions: a key chain's end resolves
	 * the sessions that name it, which would tell a data plane once more
	 * of each such session, without its keys, before it goes. No session
	 * or profile is left to tell of it.
	 */
	hook_unregister(keychain_removed, bfd_process_keychain_remove);
	hook_unregister(keychain_updated, bfd_process_keychain_update);
	keychain_terminate();

	bfd_vrf_terminate();

	/* the sessions and profiles that named a key chain are gone */
	bfd_key_chain_names_fini();

	bfdd_zclient_terminate();

	/* Terminate and free() FRR related memory. */
	frr_fini();

	exit(0);
}

/* bfdd's configuration is mgmtd's, it has no file of its own to read again. */
static void sighup_handler(void)
{
	zlog_info("SIGHUP received and ignored");
}

static struct frr_signal_t bfd_signals[] = {
	{
		.signal = SIGUSR1,
		.handler = &sigusr1_handler,
	},
	{
		.signal = SIGTERM,
		.handler = &sigterm_handler,
	},
	{
		.signal = SIGINT,
		.handler = &sigterm_handler,
	},
	{
		.signal = SIGHUP,
		.handler = &sighup_handler,
	},
};

/* clang-format off */

static const struct frr_yang_module_info *const bfdd_yang_modules[] = {
	&frr_filter_info,
	&frr_interface_info,
	&frr_bfd_info,
	&frr_services_bfdd_info,
	&frr_vrf_info,
	&ietf_key_chain_info,
	&ietf_key_chain_deviation_info,
};

/*
 * Of an l3vpn entry bfdd takes the vrf leaf and frr-bfd's sessions: mgmtd
 * sends the entry itself with them, not its other nodes.
 */
static const char *const bfdd_config_xpaths[] = {
	BFD_MODEL_TOP,
	BFD_MODEL_L3VPN "/vrf",
	BFD_MODEL_SESSIONS,
	"/ietf-key-chain:key-chains",
};

static const char *const bfdd_oper_xpaths[] = {
	BFD_MODEL_TOP,
	BFD_MODEL_SESSIONS,
};

/*
 * bfdd as a backend of mgmtd, besides the policy roots (lib/mgmt_be_daemon.h):
 * its sessions, profiles and sbfd reflectors and the key chains they use.
 * The sessions that clients ask for over zebra are not configuration.
 */
static const struct mgmt_be_client_cbs bfdd_mgmt_backend = {
	.config_xpaths = bfdd_config_xpaths,
	.nconfig_xpaths = array_size(bfdd_config_xpaths),
	.oper_xpaths = bfdd_oper_xpaths,
	.noper_xpaths = array_size(bfdd_oper_xpaths),
};

FRR_DAEMON_INFO(bfdd, BFD,
	.vty_port = BFDD_VTY_PORT,
	.proghelp = "Implementation of the BFD protocol.",

	.signals = bfd_signals,
	.n_signals = array_size(bfd_signals),

	.privs = &bglobal.bfdd_privs,

	.yang_modules = bfdd_yang_modules,
	.n_yang_modules = array_size(bfdd_yang_modules),

	/* mgmtd reads bfdd's file (python/mgmt_backends.py, "owned") */
	.flags = FRR_NO_SPLIT_CONFIG,

	.mgmt_backend = &bfdd_mgmt_backend,
);

#define OPTION_DPLANEADDR 2000
#define OPTION_VRF_LIST	  20001
static const struct option longopts[] = {
	{ "dplaneaddr", required_argument, NULL, OPTION_DPLANEADDR },
	{ "vrfs", required_argument, NULL, OPTION_VRF_LIST },
	{ 0 }
};
/* clang-format on */

/*
 * BFD daemon related code.
 */
struct bfd_global bglobal;

const struct bfd_diag_str_list diag_list[] = {
	{.str = "control-expired", .type = BD_CONTROL_EXPIRED},
	{.str = "echo-failed", .type = BD_ECHO_FAILED},
	{.str = "neighbor-down", .type = BD_NEIGHBOR_DOWN},
	{.str = "forwarding-reset", .type = BD_FORWARDING_RESET},
	{.str = "path-down", .type = BD_PATH_DOWN},
	{.str = "concatenated-path-down", .type = BD_CONCATPATH_DOWN},
	{.str = "administratively-down", .type = BD_ADMIN_DOWN},
	{.str = "reverse-concat-path-down", .type = BD_REVCONCATPATH_DOWN},
	{.str = NULL},
};

const struct bfd_state_str_list state_list[] = {
	{.str = "admin-down", .type = PTM_BFD_ADM_DOWN},
	{.str = "down", .type = PTM_BFD_DOWN},
	{.str = "init", .type = PTM_BFD_INIT},
	{.str = "up", .type = PTM_BFD_UP},
	{.str = NULL},
};

static void
distributed_bfd_init(const char *arg)
{
	struct network_address address;
	bool is_client;

	if (!network_address_parse(arg, &address, BFD_DATA_PLANE_DEFAULT_PORT)) {
		zlog_err("%s: failed to parse address: %s", __func__, address.error);
		exit(1);
	}

	is_client = !address.listen;

	/* Initialize BFD data plane listening socket. */
	bfd_dplane_init((struct sockaddr *)&address.address, address.address_size, is_client);
}

/* Whether the session authenticates with the key chain, or names it. */
static bool bfd_session_uses_keychain(const struct bfd_session *bs, const char *name)
{
	return (bs->kc && strmatch(bs->kc->name, name)) ||
	       (bs->key_chain && strmatch(bs->key_chain, name)) ||
	       strmatch(bs->peer_profile.auth_config.key_chain_name, name);
}

struct keychain_event {
	const char *name;
	bool removed;
};

static void bfd_keychain_session(struct hash_bucket *hb, void *arg)
{
	struct keychain_event *ev = arg;
	struct bfd_session *bs = hb->data;

	if (!bfd_session_uses_keychain(bs, ev->name))
		return;

	zlog_info("BFD: session [%s], keychain %s %s", bs_to_string(bs), ev->name,
		  ev->removed ? "removed" : "updated");

	/* lib frees the key chain after this: the session keeps no pointer to it */
	if (ev->removed && bs->kc && strmatch(bs->kc->name, ev->name))
		bs->kc = NULL;
	bfd_session_keys_changed(bs);
}

static int _bfd_process_keychain_updated(const char *keychain_name, bool remove_event)
{
	struct keychain_event ev = { .name = keychain_name, .removed = remove_event };
	struct bfd_profile *bp;

	if (!keychain_name)
		return 0;

	TAILQ_FOREACH (bp, &bplist, entry) {
		if (bp->auth_config.key_chain_name[0] == '\0' ||
		    strcmp(keychain_name, bp->auth_config.key_chain_name) != 0)
			/* profile keychain name does not match */
			continue;

		zlog_info("BFD: profile %s, keychain %s %s", bp->name, keychain_name,
			  remove_event ? "removed" : "updated");

		bfd_profile_update(bp);
	}

	bfd_key_iterate(bfd_keychain_session, &ev);
	return 0;
}

static int bfd_process_keychain_remove(const char *keychain_name)
{
	return _bfd_process_keychain_updated(keychain_name, true);
}

static int bfd_process_keychain_update(const char *keychain_name)
{
	return _bfd_process_keychain_updated(keychain_name, false);
}

/* A configuration transaction's apply is one batch of changes to sessions. */
static int bfd_transaction_apply_begin(void)
{
	bfd_batch_open();
	return 0;
}

static int bfd_transaction_apply_end(void)
{
	bfd_batch_close();
	return 0;
}

static void bg_init(void)
{
	struct zebra_privs_t bfdd_privs = {
#if defined(FRR_USER) && defined(FRR_GROUP)
		.user = FRR_USER,
		.group = FRR_GROUP,
#endif
#if defined(VTY_GROUP)
		.vty_group = VTY_GROUP,
#endif
		.caps_p = _caps_p,
		.cap_num_p = array_size(_caps_p),
		.cap_num_i = 0,
	};

	TAILQ_INIT(&bglobal.bg_obslist);

	memcpy(&bglobal.bfdd_privs, &bfdd_privs,
	       sizeof(bfdd_privs));
}

int main(int argc, char *argv[])
{
	char dplane_addr[512];
	char *perm_vrfs = NULL;
	int opt;

	bglobal.bg_use_dplane = false;

	/* Initialize system sockets. */
	bg_init();

	frr_preinit(&bfdd_di, argc, argv);
	frr_opt_add("", longopts,
		    "      --dplaneaddr   Specify BFD data plane address\n"
		    "      ---vrfs <vrf-list>  Comma-separated VRFs to monitor\n");

	while (true) {
		opt = frr_getopt(argc, argv, NULL);
		if (opt == EOF)
			break;

		switch (opt) {
		case OPTION_DPLANEADDR:
			strlcpy(dplane_addr, optarg, sizeof(dplane_addr));
			bglobal.bg_use_dplane = true;
			break;

		case OPTION_VRF_LIST:
			perm_vrfs = XSTRDUP(MTYPE_TMP, optarg);
			break;

		default:
			frr_help_exit(1);
		}
	}

	/* Initialize FRR infrastructure. */
	master = frr_init();

	/* mgmtd owns the lists, the access-class of the vty reads them */
	access_list_init_new(true);
	prefix_list_init();

	/* mgmtd owns the key chains */
	keychain_init_new(true);

	/* Initialize BFD data structures. */
	bfd_initialize();

	bfd_vrf_init(perm_vrfs);

	/* Initialize zebra connection. */
	bfdd_zclient_init(&bglobal.bfdd_privs);

	/* Install commands. */
	bfdd_vty_init();

	hook_register(nb_transaction_apply_begin, bfd_transaction_apply_begin);
	hook_register(nb_transaction_apply_end, bfd_transaction_apply_end);
	hook_register(keychain_removed, bfd_process_keychain_remove);
	hook_register(keychain_updated, bfd_process_keychain_update);

	/* read configuration file and daemonize  */
	frr_config_fork();

	/* Initialize BFD data plane listening socket. */
	if (bglobal.bg_use_dplane)
		distributed_bfd_init(dplane_addr);

	if (perm_vrfs)
		free(perm_vrfs);

	frr_run(master);
	/* NOTREACHED */

	return 0;
}
