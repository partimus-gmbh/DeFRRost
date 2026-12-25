// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * bgpd's callback tables and the configuration paths it takes from mgmtd,
 * loaded as bgpd loads them (BGP_MODEL_YANG_MODULES, bgp_model_backend):
 *
 * - The tables fit the modules: no missing callback, no path given twice,
 *   no state below the root list vrf that bgpd would have to answer
 *   (nb_validate_callbacks_count()).
 * - An entry of the root list vrf, a bridge domain (services/vpls), a
 *   domain and the node's EVPN settings are objects whose finish is
 *   bgpd's apply of the tree, so a commit that changes only one of them is
 *   applied. The state below the list is answered by other processes.
 * - Every configuration path bgpd takes and every path its rules validate
 *   on names a node of the schema.
 * - Those paths, with the roots every client takes where its process
 *   loads their module, are closed under their required references, musts
 *   and whens (mgmt_be_roots_unreached()): bgpd validates what mgmtd sends
 *   it as mgmtd does.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "command.h"
#include "darr.h"
#include "debug.h"
#include "filter.h"
#include "frrevent.h"
#include "if.h"
#include "keychain.h"
#include "lib_vty.h"
#include "lib/mgmt_backends.h"
#include "mgmt_be_client.h"
#include "mgmt_be_daemon.h"
#include "northbound.h"
#include "privs.h"
#include "routemap.h"
#include "vrf.h"
#include "yang.h"

#include "bgpd/bgp_model.h"
#include "bgpd/bgp_model_bmp.h"
#include "bgpd/bgp_model_rpki.h"
#include "bgpd/bgp_routemap_nb.h"

/* bgpd's objects need it, the unit opens no socket */
struct zebra_privs_t bgpd_privs = {};

static struct event_loop *master;

static const struct frr_yang_module_info *const modules[] = { BGP_MODEL_YANG_MODULES };

/* the roots every client takes where its process loads their module */
static const struct {
	const char *module;
	const char *xpath;
} client_config[] = { MGMT_CLIENT_CONFIG };

static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

static bool schema_has(const char *xpath)
{
	uint32_t quiet = 0;
	const struct lysc_node *found;

	ly_temp_log_options(&quiet);
	found = lys_find_path(ly_native_ctx, NULL, xpath, 0);
	ly_temp_log_options(NULL);
	if (!found)
		printf("   no node of the schema: %s\n", xpath);
	return found != NULL;
}

/* Whether the node at xpath is an object whose finish is the one of /frr-bgp:bgp. */
static bool bgpd_object(const char *xpath)
{
	const struct nb_node *top = nb_node_find(BGP_MODEL_TOP);
	const struct nb_node *nn = nb_node_find(xpath);

	if (!nn || !CHECK_FLAG(nn->cbs.flags, F_NB_CB_FINISH_OBJECT) ||
	    nn->cbs.apply_finish != top->cbs.apply_finish) {
		printf("   not an object of bgpd's apply: %s\n", xpath);
		return false;
	}
	return true;
}

static void tables_cases(void)
{
	const struct nb_node *vrf = nb_node_find("/frr-vrf:vrf");

	check("tables: bgpd's callback tables fit its modules", nb_validate_callbacks_count() == 0);
	check("tables: an entry of the root list vrf is an object of bgpd's apply",
	      bgpd_object("/frr-vrf:vrf"));
	check("tables: bgpd answers no state below the root list vrf",
	      vrf && CHECK_FLAG(vrf->cbs.flags, F_NB_CB_STATE_ELSEWHERE));
	check("tables: a bridge domain, a domain and the node's EVPN are objects of bgpd's apply",
	      bgpd_object("/frr-services:services/vpls") &
		      bgpd_object("/frr-services:services/domain") &
		      bgpd_object("/frr-services:services/evpn"));
	check("tables: the classic VRFs keep lib's callbacks",
	      nb_node_find("/frr-vrf:lib/vrf") &&
		      nb_node_find("/frr-vrf:lib/vrf")->cbs.create == lib_vrf_create);
}

static void unreached(const char *from, const char *target, void *arg)
{
	printf("   %s refers to %s, which bgpd does not take\n", from, target);
}

static void paths_cases(void)
{
	const char **xpaths = NULL;
	const char *const *on;
	bool ok = true;
	size_t i;

	for (i = 0; i < bgp_model_backend.nconfig_xpaths; i++)
		ok &= schema_has(bgp_model_backend.config_xpaths[i]);
	check("paths: every configuration path of bgpd names a node of the schema", ok);

	ok = true;
	for (on = bgp_model_validate_on; *on; on++)
		ok &= schema_has(*on);
	check("paths: every path bgpd's rules validate on names a node of the schema", ok);
	ok = false;
	for (on = bgp_model_validate_on; *on; on++)
		ok |= !strcmp(*on, "/frr-vrf:vrf");
	check("paths: bgpd's rules validate on the root list vrf", ok);
	ok = false;
	for (on = bgp_model_validate_on; *on; on++)
		ok |= !strcmp(*on, "/frr-services:services/vpls");
	check("paths: bgpd's rules validate on the bridge domains", ok);

	for (i = 0; i < array_size(client_config); i++)
		if (yang_module_find(client_config[i].module))
			darr_push(xpaths, client_config[i].xpath);
	for (i = 0; i < bgp_model_backend.nconfig_xpaths; i++)
		darr_push(xpaths, bgp_model_backend.config_xpaths[i]);
	check("paths: the paths bgpd takes hold every node their references, musts and whens read",
	      mgmt_be_roots_unreached(xpaths, darr_len(xpaths), unreached, NULL) == 0);
	darr_free(xpaths);
}

int main(int argc, char **argv)
{
	master = event_master_create(NULL);
	cmd_init(1);
	cmd_hostname_set("test");
	vty_init(master, false);
	lib_cmd_init();
	debug_init();
	nb_load_modules(modules, array_size(modules), false);

	tables_cases();
	paths_cases();

	printf("end.\n");

	nb_nodes_delete();
	cmd_terminate();
	vty_terminate();
	yang_terminate();
	event_master_free(master);
	return failed;
}
