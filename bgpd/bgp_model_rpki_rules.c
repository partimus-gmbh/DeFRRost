// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The rules of the RPKI model (frr-bgp-rpki) that read nothing but the
 * candidate tree. mgmtd and bgpd compile this file: mgmtd refuses at the
 * commit what bgpd would refuse, also while bgpd is away.
 *
 * The schema says the rest: the ranges of the timers, the expire interval
 * not shorter than the polling period, one cache per preference.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "northbound.h"
#include "printfrr.h"
#include "yang.h"
#include "yang_wrappers.h"

#include "bgpd/bgp_model.h"
#include "bgpd/bgp_model_rpki.h"

#define RPKI_MODULE "frr-bgp-rpki"

/*
 * Every row is applied by bgpd/bgp_rpki_model.c, through the setter of the
 * classic command named beside it (bgpd/bgp_rpki_cfg.h).
 */
const char *const bgp_model_rpki_leaves[] = {
	/* rpki polling_period */
	"polling-period",
	/* rpki retry_interval */
	"retry-interval",
	/* rpki expire_interval */
	"expire-interval",
	/* rpki cache tcp|ssh ... preference */
	"cache",
	"cache/host",
	"cache/source-address",
	"cache/tcp/port",
	"cache/ssh/port",
	"cache/ssh/user",
	"cache/ssh/private-key-file",
	"cache/ssh/known-hosts-file",
};

const size_t bgp_model_rpki_leaves_count = array_size(bgp_model_rpki_leaves);

static bool is_rpki(const struct lysc_node *snode)
{
	return snode && !strcmp(snode->name, "rpki") && !strcmp(snode->module->name, RPKI_MODULE);
}

/* A node the tree writes itself: a list entry, or a leaf that is no key and no default. */
static bool written_node(const struct lyd_node *node)
{
	if (node->schema->nodetype == LYS_LIST)
		return true;
	return CHECK_FLAG(node->schema->nodetype, LYS_LEAF) &&
	       !CHECK_FLAG(node->flags, LYD_DEFAULT) && !lysc_is_key(node->schema);
}

/* The first node below rpki that the tree writes itself, NULL where none. */
static const struct lyd_node *first_written(const struct lyd_node *rpki)
{
	struct lyd_node *at;

	LYD_TREE_DFS_BEGIN (rpki, at) {
		if (at != rpki && written_node(at))
			return at;
		LYD_TREE_DFS_END(rpki, at);
	}
	return NULL;
}

/* The rpki container of bgp, written or not. */
static const struct lyd_node *rpki_node(const struct lyd_node *bgp)
{
	const struct lyd_node *child;

	if (!bgp)
		return NULL;
	LY_LIST_FOR (lyd_child(bgp), child)
		if (is_rpki(child->schema))
			return child;
	return NULL;
}

const struct lyd_node *bgp_model_rpki_of(const struct lyd_node *bgp)
{
	const struct lyd_node *rpki = rpki_node(bgp);

	return rpki && first_written(rpki) ? rpki : NULL;
}

const struct lyd_node *bgp_model_rpki_first(const struct lyd_node *root)
{
	const struct lyd_node *l3vpn, *node;

	for (l3vpn = bgp_model_tenant_next(root, NULL); l3vpn;
	     l3vpn = bgp_model_tenant_next(root, l3vpn)) {
		node = rpki_node(yang_dnode_get(l3vpn, "frr-bgp:bgp"));
		node = node ? first_written(node) : NULL;
		if (node)
			return node;
	}
	return NULL;
}

/* The address family of text where it is an IP address (a zone aside), else AF_UNSPEC. */
static int address_family(const char *text)
{
	char buf[INET6_ADDRSTRLEN + 1];
	struct in6_addr addr;

	strlcpy(buf, text, sizeof(buf));
	buf[strcspn(buf, "%")] = '\0';
	if (inet_pton(AF_INET, buf, &addr) == 1)
		return AF_INET;
	if (inet_pton(AF_INET6, buf, &addr) == 1)
		return AF_INET6;
	return AF_UNSPEC;
}

/*
 * Why the socket of the cache (rpki_create_socket()) cannot use a value
 * the schema takes, NULL where it can: getaddrinfo() takes a zone on an
 * IPv6 address only, an ssh host must be numeric, and no connection goes
 * to port 0.
 */
static const char *unusable(const struct lyd_node *cache, bool ssh)
{
	const char *host = yang_dnode_get_string(cache, "host");
	int family = address_family(host);

	if (strchr(host, '%') && family == AF_INET)
		return BGP_MODEL_RPKI_ZONE;
	if (ssh && family == AF_UNSPEC)
		return BGP_MODEL_RPKI_SSH_NAME;
	if (yang_dnode_get_uint16(cache, ssh ? "ssh/port" : "tcp/port") == 0)
		return BGP_MODEL_RPKI_PORT;
	return NULL;
}

int bgp_model_rpki_cache_rules(const struct lyd_node *cache, bool ssh_built, char *errmsg,
			       size_t errmsg_len)
{
	const char *host = yang_dnode_get_string(cache, "host");
	bool ssh = yang_dnode_exists(cache, "ssh");
	const char *why = NULL;
	char xpath[XPATH_MAXLEN];
	int family;

	if (ssh && !ssh_built)
		why = BGP_MODEL_RPKI_NO_SSH;
	else
		why = unusable(cache, ssh);
	if (!why && yang_dnode_exists(cache, "source-address")) {
		family = address_family(host);
		if (family != AF_UNSPEC &&
		    family != address_family(yang_dnode_get_string(cache, "source-address")))
			why = BGP_MODEL_RPKI_SOURCE_FAMILY;
	}
	if (!why)
		return NB_OK;
	yang_dnode_get_path(cache, xpath, sizeof(xpath));
	snprintfrr(errmsg, errmsg_len, "%s: %s", xpath, why);
	return NB_ERR_VALIDATION;
}

#if defined(FOUND_SSH)
#define SSH_BUILT true
#else
#define SSH_BUILT false
#endif

int bgp_model_rpki_rules(const struct nb_config *candidate, const struct nb_config_cbs *changes,
			 char *errmsg, size_t errmsg_len)
{
	const struct lyd_node *l3vpn, *rpki, *cache;

	for (l3vpn = bgp_model_tenant_next(candidate->dnode, NULL); l3vpn;
	     l3vpn = bgp_model_tenant_next(candidate->dnode, l3vpn)) {
		rpki = rpki_node(yang_dnode_get(l3vpn, "frr-bgp:bgp"));
		if (!rpki)
			continue;
		LY_LIST_FOR (lyd_child(rpki), cache)
			if (!strcmp(cache->schema->name, "cache") &&
			    bgp_model_rpki_cache_rules(cache, SSH_BUILT, errmsg, errmsg_len) !=
				    NB_OK)
				return NB_ERR_VALIDATION;
	}
	return NB_OK;
}

const struct frr_yang_module_info frr_bgp_rpki_cli_info = {
	.name = RPKI_MODULE,
	.ignore_cfg_cbs = true,
	.validate_candidate = bgp_model_rpki_rules,
	.nodes = { { .xpath = NULL } },
};
