// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What a model bgpd refuses of a candidate that ends the default instance
 * (the BGP of vrf default), on trees of the real schema, with a default
 * instance of AS 65001 that holds the L3VNI 4000 of the IP-VRF of
 * vrf default, as while that IP-VRF is published:
 * - the BGP and the IP-VRF of vrf default removed in one commit, its
 *   bridge domain kept: taken. The apply unpublishes every IP-VRF before
 *   the default instance ends, so the L3VNI the instance holds before the
 *   commit refuses nothing;
 * - the AS of vrf default changed: refused, the default instance stays.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "command.h"
#include "debug.h"
#include "frr_pthread.h"
#include "frrevent.h"
#include "lib_vty.h"
#include "linklist.h"
#include "northbound.h"
#include "printfrr.h"
#include "privs.h"
#include "vrf.h"
#include "vty.h"
#include "yang.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_model.h"
#include "bgpd/bgp_model_evpn.h"
#include "bgpd/bgp_network.h"

struct zebra_privs_t bgpd_privs = {};
struct event_loop *master;

static const struct frr_yang_module_info *const modules[] = {
	&frr_bgp_cli_info,
	&frr_bgp_policy_cli_info,
};

static struct bgp *base;
static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* the domain dc over vrf default with the bridge domains vpls, and the vrf entries vrfs */
#define SVC(vpls, vrfs)                                                                           \
	"{\"frr-services:services\":{\"domain\":[{\"name\":\"dc\",\"underlay-vrf\":\"default\","  \
	"\"transport\":{\"vxlan\":{}}}]" vpls "},\"frr-vrf:vrf\":[" vrfs "]}"
/* the BGP of vrf default with the AS as */
#define BGP(as) ",\"frr-bgp:bgp\":{\"autonomous-system\":" as "}"
/* the IP-VRF of vrf default in dc with the L3VNI 4000 */
#define IPVRF ",\"frr-services:l3vpn\":{\"domain\":[{\"name\":\"dc\",\"evpn\":{\"l3vni\":4000}}]}"
/* the bridge domain bd100 in dc */
#define BD100                                                                                     \
	",\"vpls\":[{\"name\":\"bd100\",\"domain\":[{\"name\":\"dc\",\"evpn\":{\"vni\":100}}]}]"
/* vrf default, the underlay and a tenant, with body */
#define DEFAULT(body) "{\"name\":\"default\",\"type\":\"shared\"" body "}"

/* The tree of json with implicit defaults, NULL where libyang refuses it. */
static struct lyd_node *parsed(const char *json)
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

/*
 * bgpd's check of the candidate new against the running tree old, with
 * the default instance holding the L3VNI 4000: its answer, errmsg its
 * text. NB_ERR where a tree does not parse.
 */
static int validated(const char *old, const char *new, char *errmsg, size_t size)
{
	struct lyd_node *old_dnode = parsed(old);
	struct lyd_node *new_dnode = parsed(new);
	struct nb_config *candidate;
	int ret;

	errmsg[0] = '\0';
	if (!old_dnode || !new_dnode) {
		lyd_free_all(old_dnode);
		lyd_free_all(new_dnode);
		return NB_ERR;
	}
	nb_config_replace(running_config, nb_config_new(old_dnode), false);
	candidate = nb_config_new(new_dnode);
	base->l3vni = 4000;
	ret = frr_bgp_info.validate_candidate(candidate, NULL, errmsg, size);
	base->l3vni = 0;
	nb_config_free(candidate);
	nb_config_replace(running_config, nb_config_new(NULL), false);
	return ret;
}

#define RUNNING SVC(BD100, DEFAULT(BGP("65001") IPVRF))

static void end_cases(void)
{
	char errmsg[1024];
	int ret;

	ret = validated(RUNNING, SVC(BD100, DEFAULT("")), errmsg, sizeof(errmsg));
	if (ret != NB_OK)
		printf("refused: %s\n", errmsg);
	check("the BGP and the IP-VRF of vrf default end in one commit while the L3VNI is held",
	      ret == NB_OK);

	ret = validated(RUNNING, SVC(BD100, DEFAULT(BGP("65002") IPVRF)), errmsg, sizeof(errmsg));
	if (ret != NB_ERR_VALIDATION)
		printf("got %d: '%s'\n", ret, errmsg);
	check("the AS of vrf default changed while the instance runs is refused",
	      ret == NB_ERR_VALIDATION &&
		      !strcmp(errmsg,
			      "vrf default: its BGP runs with AS 65001: remove it before giving it AS 65002"));
}

int main(int argc, char **argv)
{
	as_t asn = 65001;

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
	nb_init(master, modules, array_size(modules), false);
	bgp_master_init(master, BGP_SOCKET_SNDBUF_SIZE, list_new());
	bgp_option_set(BGP_OPT_NO_LISTEN);
	vrf_init(NULL, NULL, NULL, NULL);
	frr_pthread_init();
	bgp_init();
	bgp_pthreads_run();

	if (bgp_get(&base, &asn, NULL, BGP_INSTANCE_TYPE_DEFAULT, NULL, ASNOTATION_PLAIN) < 0) {
		printf("no default instance\n");
		return 1;
	}

	end_cases();

	printf("end.\n");
	bm->terminating = true;
	bgp_model_evpn_terminate();
	bgp_delete(base);
	bgp_pthreads_finish();
	zprivs_terminate(&bgpd_privs);
	return failed;
}
