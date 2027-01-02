// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The start, the end and the commits of a model bgpd inside a unit
 * program, see test_bgp_model_process.h.
 */

#include <zebra.h>

#include "command.h"
#include "debug.h"
#include "filter.h"
#include "frr_pthread.h"
#include "lib_vty.h"
#include "linklist.h"
#include "northbound.h"
#include "policy_hold.h"
#include "privs.h"
#include "qobj.h"
#include "policy_module.h"
#include "vrf.h"
#include "vty.h"
#include "yang.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_dump.h"
#include "bgpd/bgp_evpn_attach.h"
#include "bgpd/bgp_evpn_mh.h"
#include "bgpd/bgp_filter.h"
#include "bgpd/bgp_label.h"
#include "bgpd/bgp_labelpool.h"
#include "bgpd/bgp_model.h"
#include "bgpd/bgp_model_evpn.h"
#include "bgpd/bgp_network.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_zebra.h"

/*
 * The mutex of the keepalive thread, in place of the object of the library.
 * bgpd has a macro of the same name as lib/debug.h.
 */
#undef DEBUG_ON
#include "bgpd/bgp_keepalives.c"

#include "tests/bgpd/test_bgp_model_process.h"
#include "tests/helpers/c/fork_alone.h"

/* weak: a program that has its own, or links another harness that has them, keeps those */
__attribute__((weak)) struct zebra_privs_t bgpd_privs = {};
__attribute__((weak)) struct event_loop *master;

/*
 * bgpd's rules, whose callbacks the commit runs by hand (model_applied()),
 * and the policies, whose callbacks of the library the northbound runs as in
 * bgpd.
 */
static const struct frr_yang_module_info *const modules[] = {
	&frr_policy_info,
	&frr_bgp_cli_info,
};

static const struct frr_yang_module_info *const *modules_run = modules;
static size_t modules_count = array_size(modules);

static char refusal[1024];

/* bgpd's two threads run in this process */
static bool with_threads;

void model_process_modules_set(const struct frr_yang_module_info *const with[], size_t count)
{
	modules_run = with;
	modules_count = count;
}

/*
 * The end of a commit: after the callbacks of the libraries, inside the
 * policy hold of the transaction, bgpd's finish with the running tree as
 * the old one and the applied step that ends bgpd's commit.
 */
static int model_applied(const struct nb_transaction_applied_args *applied)
{
	struct nb_cb_apply_finish_args args = {};
	char errmsg[1024] = "";

	args.tree = applied->new_tree;
	args.dnode = applied->new_tree ? applied->new_tree : applied->old_tree;
	args.deleted = !applied->new_tree;
	args.errmsg = errmsg;
	args.errmsg_len = sizeof(errmsg);
	if (args.dnode)
		frr_bgp_info.nodes[0].cbs.apply_finish(&args);
	return bgp_model_transaction_applied(applied);
}

void model_process_startup(void)
{
	setvbuf(stdout, NULL, _IONBF, 0);
	qobj_init();
	cmd_init(1);
	zlog_aux_init("NONE: ", LOG_ERR);
	zprivs_preinit(&bgpd_privs);
	zprivs_init(&bgpd_privs);
	master = event_master_create(NULL);
	vty_init(master, false);
	lib_cmd_init();
	debug_init();
	nb_init(master, modules_run, modules_count, false);
	bgp_master_init(master, BGP_SOCKET_SNDBUF_SIZE, list_new());
	bgp_option_set(BGP_OPT_NO_LISTEN);
	bgp_option_set(BGP_OPT_NO_ZEBRA);
	vrf_init(NULL, NULL, NULL, NULL);
	frr_pthread_init();
	bgp_init();
	bgp_pthreads_run();
	with_threads = true;
	hook_register(nb_transaction_applied, model_applied);
}

/*
 * The I/O thread stands in an event of its loop. The keepalive thread has
 * its mutex but while it waits, so whoever has it knows that the thread
 * holds nothing.
 */
pid_t model_process_fork(void)
{
	pid_t pid;

	if (!with_threads)
		return fork_alone();
	pthread_mutex_lock(peerhash_mtx);
	pid = fork_beside(bgp_pth_io->master, 1);
	pthread_mutex_unlock(peerhash_mtx);
	if (!pid)
		with_threads = false;
	return pid;
}

void model_process_shutdown(void)
{
	struct bgp *bgp;
	struct listnode *node, *nnode;

	bm->terminating = true;
	bgp_model_evpn_terminate();
	bgp_terminate();
	bgp_close();
	for (ALL_LIST_ELEMENTS(bm->bgp, node, nnode, bgp))
		bgp_delete(bgp);
	bgp_dump_finish();
	bgp_route_finish();
	bgp_attr_finish();
	bgp_labels_finish();
	bgp_lp_finish();
	bgp_evpn_mh_finish();
	bgp_pthreads_finish();
	with_threads = false;
	access_list_reset();
	bgp_filter_reset();
	prefix_list_reset();
	vrf_terminate();
	bgp_zebra_destroy();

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

struct lyd_node *model_parsed(const char *json)
{
	struct lyd_node *dnode = NULL;

	if (lyd_parse_data_mem(ly_native_ctx, json, LYD_JSON, LYD_PARSE_STRICT,
			       LYD_VALIDATE_NO_STATE, &dnode)) {
		printf("cannot parse %s: %s\n", json, ly_last_errmsg());
		lyd_free_all(dnode);
		return NULL;
	}
	return dnode;
}

bool model_committed(const char *json)
{
	struct lyd_node *new = json ? model_parsed(json) : NULL;
	struct nb_context context = { .client = NB_CLIENT_NONE };
	struct nb_transaction *transaction = NULL;
	struct nb_config *candidate;
	char errmsg[1024] = "";

	refusal[0] = '\0';
	if (json && !new) {
		strlcpy(refusal, "does not parse", sizeof(refusal));
		return false;
	}
	candidate = nb_config_new(new);
	if (frr_bgp_info.validate_candidate(candidate, NULL, errmsg, sizeof(errmsg)) != NB_OK) {
		strlcpy(refusal, errmsg, sizeof(refusal));
		nb_config_free(candidate);
		return false;
	}
	/* validated above; a commit without a change still ends bgpd's commit */
	if (nb_candidate_commit_prepare(context, candidate, &transaction, true, true, errmsg,
					sizeof(errmsg)) != NB_OK) {
		strlcpy(refusal, errmsg, sizeof(refusal));
		nb_config_free(candidate);
		return false;
	}
	nb_candidate_commit_apply(transaction, errmsg, sizeof(errmsg));
	nb_config_free(candidate);
	return true;
}

const char *model_refusal(void)
{
	return refusal;
}

struct bgp *model_evpn_instance(void)
{
	const struct bgp_evpn_attachment *att = bgp_evpn_attachment_next(NULL);

	return att ? att->transport : NULL;
}
