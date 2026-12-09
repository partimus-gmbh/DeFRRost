// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The RPKI model (frr-bgp-rpki) in bgpd's rpki module: the rpki container
 * of the BGP of each l3vpn is applied onto the RPKI of the l3vpn's VRF
 * through the setters the classic commands use (bgp_rpki_cfg.h).
 *
 * The apply compares the tree with what the VRF's RPKI holds and calls a
 * setter where they differ, so a commit that leaves RPKI alone touches no
 * connection, and a bgpd started with the tree gets what the same tree
 * committed live gives. A change of a timer restarts a connection that
 * runs, so that it runs with the committed timers. A cache whose settings
 * change is deleted and added again. A VRF whose l3vpn has no rpki, or no
 * BGP, or that no l3vpn names, gets no rpki. Every node below rpki is
 * applied here (bgp_model_rpki_leaves).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "northbound.h"
#include "vrf.h"
#include "yang.h"
#include "yang_wrappers.h"

#include "bgpd/bgp_model.h"
#include "bgpd/bgp_model_rpki.h"
#include "bgpd/bgp_rpki_cfg.h"

/* The VRF of the RPKI of l3vpn as the setters name it: NULL for the default VRF. */
static const char *vrf_of(const struct lyd_node *l3vpn)
{
	if (!strcmp(yang_dnode_get_string(l3vpn, "name"), BGP_MODEL_L3VPN_DEFAULT))
		return NULL;
	return bgp_model_tenant_vrf(l3vpn);
}

/* The written rpki container of the VRF vrf (NULL: default) in tree, NULL where none. */
static const struct lyd_node *rpki_of_vrf(const struct lyd_node *tree, const char *vrf)
{
	const struct lyd_node *l3vpn;

	for (l3vpn = bgp_model_tenant_next_bgp(tree, NULL); l3vpn;
	     l3vpn = bgp_model_tenant_next_bgp(tree, l3vpn)) {
		const char *name = vrf_of(l3vpn);

		if (name == vrf || (name && vrf && !strcmp(name, vrf)))
			return bgp_model_rpki_of(bgp_model_tenant_bgp(l3vpn));
	}
	return NULL;
}

/* A string leaf below node, NULL where the tree does not write it. */
static const char *text(const struct lyd_node *node, const char *path)
{
	return yang_dnode_exists(node, path) ? yang_dnode_get_string(node, "%s", path) : NULL;
}

/* The settings of the cache entry, the port written into port. */
static void cache_cfg(const struct lyd_node *entry, struct rpki_cache_cfg *cfg, char *port,
		      size_t size)
{
	const struct lyd_node *ssh = yang_dnode_get(entry, "ssh");

	memset(cfg, 0, sizeof(*cfg));
	cfg->preference = yang_dnode_get_uint8(entry, "preference");
	cfg->host = yang_dnode_get_string(entry, "host");
	cfg->source = text(entry, "source-address");
	snprintfrr(port, size, "%u", yang_dnode_get_uint16(entry, ssh ? "ssh/port" : "tcp/port"));
	cfg->port = port;
	if (ssh) {
		cfg->user = yang_dnode_get_string(ssh, "user");
		cfg->private_key = yang_dnode_get_string(ssh, "private-key-file");
		cfg->known_hosts = text(ssh, "known-hosts-file");
	}
}

/* keep of the sweep: the preferences of the rpki container (arg). */
static bool cache_kept(uint8_t preference, void *arg)
{
	return yang_dnode_existsf(arg, "cache[preference='%u']", preference);
}

static void timers_apply(struct rpki_vrf *rpki_vrf, const struct lyd_node *rpki)
{
	unsigned int polling = yang_dnode_get_uint32(rpki, "polling-period");
	unsigned int retry = yang_dnode_get_uint16(rpki, "retry-interval");
	unsigned int expire = yang_dnode_get_uint32(rpki, "expire-interval");

	if (rpki_polling_period_get(rpki_vrf) == polling &&
	    rpki_retry_interval_get(rpki_vrf) == retry &&
	    rpki_expire_interval_get(rpki_vrf) == expire)
		return;
	rpki_polling_period_set(rpki_vrf, polling);
	rpki_retry_interval_set(rpki_vrf, retry);
	/* the schema holds expire >= polling */
	if (!rpki_expire_interval_set(rpki_vrf, expire))
		zlog_err("RPKI model: VRF %s: expire interval %u refused under polling period %u",
			 rpki_vrf_name(rpki_vrf) ?: VRF_DEFAULT_NAME, expire, polling);
	/* a connection that runs takes timers at its start only */
	if (rpki_vrf_running(rpki_vrf) && !rpki_vrf_restart(rpki_vrf))
		zlog_warn("RPKI model: VRF %s: the connection did not start again with its new timers",
			  rpki_vrf_name(rpki_vrf) ?: VRF_DEFAULT_NAME);
}

static void caches_apply(struct rpki_vrf *rpki_vrf, const struct lyd_node *rpki)
{
	const struct lyd_node *entry;
	struct rpki_cache_cfg cfg;
	enum rpki_cache_result ret;
	char port[8];

	rpki_cache_sweep(rpki_vrf, cache_kept, (void *)rpki);
	LY_LIST_FOR (lyd_child(rpki), entry) {
		if (strcmp(entry->schema->name, "cache"))
			continue;
		cache_cfg(entry, &cfg, port, sizeof(port));
		if (rpki_cache_same(rpki_vrf, &cfg))
			continue;
		rpki_cache_del(rpki_vrf, cfg.preference);
		ret = rpki_cache_add(rpki_vrf, &cfg);
		/* the rules refuse an ssh cache where rtrlib has no SSH */
		if (ret != RPKI_CACHE_OK)
			zlog_err("RPKI model: VRF %s: the cache of preference %u is not added (%d)",
				 rpki_vrf_name(rpki_vrf) ?: VRF_DEFAULT_NAME, cfg.preference, ret);
	}
}

/* The RPKI of every VRF (bgp_model_rpki_apply). */
static int rpki_model_apply(const struct lyd_node *tree)
{
	const struct lyd_node *l3vpn, *rpki;
	struct rpki_vrf *rpki_vrf;

	/* what no l3vpn holds ends */
	for (rpki_vrf = rpki_vrf_next(NULL); rpki_vrf; rpki_vrf = rpki_vrf_next(rpki_vrf))
		if (!rpki_of_vrf(tree, rpki_vrf_name(rpki_vrf)))
			rpki_vrf_unset(rpki_vrf);
	for (l3vpn = bgp_model_tenant_next_bgp(tree, NULL); l3vpn;
	     l3vpn = bgp_model_tenant_next_bgp(tree, l3vpn)) {
		rpki = bgp_model_rpki_of(bgp_model_tenant_bgp(l3vpn));
		if (!rpki)
			continue;
		rpki_vrf = rpki_vrf_get(vrf_of(l3vpn));
		timers_apply(rpki_vrf, rpki);
		caches_apply(rpki_vrf, rpki);
	}
	return 0;
}

void rpki_model_init(void)
{
	hook_register(bgp_model_rpki_apply, rpki_model_apply);
}
