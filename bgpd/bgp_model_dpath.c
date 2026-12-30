// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The domain ids of D-PATH in a tree: see bgp_model_dpath.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "darr.h"
#include "northbound.h"
#include "printfrr.h"

#include "bgpd/bgp_model.h"
#include "bgpd/bgp_model_dpath.h"

enum bgp_model_dpath_source bgp_model_dpath_tenant(const struct lyd_node *vrf,
						   struct bgp_dpath_tenant *tenant)
{
	const struct lyd_node *entry, *domain, *local;

	*tenant = (struct bgp_dpath_tenant){};
	for (entry = bgp_model_ipvrf_next(vrf, NULL); entry;
	     entry = bgp_model_ipvrf_next(vrf, entry)) {
		if (yang_dnode_exists(entry, "domain-path-id/global-admin") &&
		    yang_dnode_exists(entry, "domain-path-id/local-admin")) {
			tenant->has_id = true;
			tenant->id.global_admin =
				yang_dnode_get_uint32(entry, "domain-path-id/global-admin");
			tenant->id.local_admin =
				yang_dnode_get_uint16(entry, "domain-path-id/local-admin");
			return BGP_MODEL_DPATH_WRITTEN;
		}
		if (!yang_dnode_exists(entry, "evpn/l3vni"))
			continue;
		domain = yang_dnode_getf(entry, BGP_MODEL_SERVICES "/domain[name=%pSX]",
					 yang_dnode_get_string(entry, "name"));
		local = domain ? yang_dnode_get(domain,
						"auto-domain-path-id/from-l3vni/local-admin")
			       : NULL;
		if (!local)
			continue;
		tenant->has_id = true;
		tenant->id.global_admin = yang_dnode_get_uint32(entry, "evpn/l3vni");
		tenant->id.local_admin = yang_dnode_get_uint16(local, NULL);
		return BGP_MODEL_DPATH_FROM_L3VNI;
	}
	return BGP_MODEL_DPATH_NONE;
}

static const char *const dpath_families[] = { "ipv4-unicast", "ipv6-unicast" };

/* A vrf entry as a tenant */
struct dpath_user {
	const struct lyd_node *vrf;
	const char *name;
	struct bgp_dpath_facts facts;
	enum bgp_model_dpath_source source;
	/* its first switch that leaks with the VPN table, NULL: none */
	const struct lyd_node *vpn_switch;
};

static int dpath_user_name_cmp(const void *a, const void *b)
{
	return strcmp(((const struct dpath_user *)a)->name, ((const struct dpath_user *)b)->name);
}

/* By the id, those without one last. One id twice is refused with the names in order. */
static int dpath_user_id_cmp(const void *a, const void *b)
{
	const struct dpath_user *one = *(const struct dpath_user *const *)a;
	const struct dpath_user *two = *(const struct dpath_user *const *)b;
	const struct bgp_dpath_tenant *x = &one->facts.tenant, *y = &two->facts.tenant;

	return numcmp(y->has_id, x->has_id) ?: numcmp(x->id.global_admin, y->id.global_admin)
		?: numcmp(x->id.local_admin, y->id.local_admin)
		?: strcmp(one->name, two->name);
}

static const struct lyd_node *dpath_leaking(const struct dpath_user *user, const char *family)
{
	const struct lyd_node *bgp = bgp_model_tenant_bgp(user->vrf);

	return bgp ? yang_dnode_getf(bgp, "address-family/%s/vpn-leaking", family) : NULL;
}

static const struct lyd_node *dpath_vpn_switch(const struct dpath_user *user)
{
	static const char *const switches[] = { "export-to-vpn", "import-from-vpn" };
	const struct lyd_node *vpn;

	for (size_t f = 0; f < array_size(dpath_families); f++) {
		vpn = dpath_leaking(user, dpath_families[f]);
		for (size_t s = 0; vpn && s < array_size(switches); s++)
			if (yang_dnode_exists(vpn, switches[s]) &&
			    yang_dnode_get_bool(vpn, "%s", switches[s]))
				return yang_dnode_get(vpn, switches[s]);
	}
	return NULL;
}

static void dpath_id_text(const struct dpath_user *user, char *text, size_t size)
{
	snprintfrr(text, size, "%u:%u%s", user->facts.tenant.id.global_admin,
		   user->facts.tenant.id.local_admin,
		   user->source == BGP_MODEL_DPATH_FROM_L3VNI ? " (from its l3vni)" : "");
}

/* What bgp_dpath_refuses() says about one and other. import: the entry that leaks, or NULL. */
static int dpath_pair_validate(const struct dpath_user *one, const struct dpath_user *other,
			       const struct lyd_node *import, char *errmsg, size_t errmsg_len)
{
	const struct dpath_user *with = one->facts.tenant.has_id ? one : other;
	char path[XPATH_MAXLEN], id[64];

	switch (bgp_dpath_refuses(&one->facts, &other->facts, import != NULL)) {
	case BGP_DPATH_ACCEPTED:
	case BGP_DPATH_REFUSALS:
		return NB_OK;
	case BGP_DPATH_ID_ZERO:
		with = one->facts.tenant.has_id && !one->facts.tenant.id.global_admin &&
				       !one->facts.tenant.id.local_admin
			       ? one
			       : other;
		dpath_id_text(with, id, sizeof(id));
		snprintfrr(errmsg, errmsg_len, "domain-path-id %s of vrf %s: %s", id, with->name,
			   BGP_MODEL_DPATH_ZERO);
		break;
	case BGP_DPATH_ID_TWICE:
		snprintfrr(errmsg, errmsg_len,
			   "domain-path-id %u:%u is in vrf %s%s and in vrf %s%s: %s",
			   one->facts.tenant.id.global_admin, one->facts.tenant.id.local_admin,
			   one->name,
			   one->source == BGP_MODEL_DPATH_FROM_L3VNI ? " (from its l3vni)" : "",
			   other->name,
			   other->source == BGP_MODEL_DPATH_FROM_L3VNI ? " (from its l3vni)" : "",
			   BGP_MODEL_DPATH_TWICE);
		break;
	case BGP_DPATH_ID_ON_ONE_SIDE:
		yang_dnode_get_path(import, path, sizeof(path));
		dpath_id_text(with, id, sizeof(id));
		snprintfrr(errmsg, errmsg_len,
			   "%s: vrf %s has the domain-path-id %s and vrf %s has none: %s", path,
			   with->name, id, (with == one ? other : one)->name,
			   BGP_MODEL_DPATH_ONE_SIDE);
		break;
	case BGP_DPATH_ID_AND_VPN:
		if (!one->facts.vpn || !one->facts.tenant.has_id)
			with = other;
		yang_dnode_get_path(with->vpn_switch, path, sizeof(path));
		dpath_id_text(with, id, sizeof(id));
		snprintfrr(errmsg, errmsg_len, "%s: vrf %s has the domain-path-id %s: %s", path,
			   with->name, id, BGP_MODEL_DPATH_VPN);
		break;
	}
	return NB_ERR_VALIDATION;
}

/* Vrf default is a tenant like every other once it has an id */
static bool dpath_no_tenant(const struct dpath_user *user)
{
	return !user->facts.tenant.has_id && !strcmp(user->name, BGP_MODEL_VRF_DEFAULT);
}

static bool dpath_leak_counts(const struct dpath_user *one, const struct dpath_user *other)
{
	return !dpath_no_tenant(one) && !dpath_no_tenant(other);
}

/* The imports of user, each with its source out of users (sorted by name) */
static int dpath_imports_validate(const struct dpath_user *users, const struct dpath_user *user,
				  char *errmsg, size_t errmsg_len)
{
	const struct lyd_node *vpn, *entry;
	const struct dpath_user *source;
	int ret = NB_OK;

	for (size_t f = 0; f < array_size(dpath_families); f++) {
		vpn = dpath_leaking(user, dpath_families[f]);
		if (!vpn)
			continue;
		LY_LIST_FOR (lyd_child(vpn), entry) {
			struct dpath_user key;

			if (strcmp(entry->schema->name, "import-from-instance"))
				continue;
			key.name = yang_dnode_get_string(entry, "instance");
			source = bsearch(&key, users, darr_len(users), sizeof(*users),
					 dpath_user_name_cmp);
			if (!source || source == user || !dpath_leak_counts(user, source))
				continue;
			ret = dpath_pair_validate(user, source, entry, errmsg, errmsg_len);
			if (ret != NB_OK)
				return ret;
		}
	}
	return ret;
}

int bgp_model_dpath_rules(const struct lyd_node *root, char *errmsg, size_t errmsg_len)
{
	static const struct dpath_user nobody;
	struct dpath_user *users = NULL, *user;
	const struct dpath_user **by_id = NULL;
	const struct lyd_node *vrf;
	int ret = NB_OK;
	size_t i;

	if (!root)
		return NB_OK;
	for (vrf = bgp_model_tenant_next(root, NULL); vrf; vrf = bgp_model_tenant_next(root, vrf)) {
		user = darr_appendz(users);
		user->vrf = vrf;
		user->name = yang_dnode_get_string(vrf, "name");
		user->source = bgp_model_dpath_tenant(vrf, &user->facts.tenant);
		if (user->facts.tenant.has_id)
			user->vpn_switch = dpath_vpn_switch(user);
		user->facts.vpn = user->vpn_switch != NULL;
	}
	if (!users)
		return NB_OK;
	qsort(users, darr_len(users), sizeof(*users), dpath_user_name_cmp);
	darr_foreach_p (users, user)
		*darr_append(by_id) = user;
	qsort(by_id, darr_len(by_id), sizeof(*by_id), dpath_user_id_cmp);

	/* two with one id stand beside each other */
	for (i = 0; ret == NB_OK && i < darr_len(by_id) && by_id[i]->facts.tenant.has_id; i++)
		ret = dpath_pair_validate(by_id[i],
					  i + 1 < darr_len(by_id) ? by_id[i + 1] : &nobody, NULL,
					  errmsg, errmsg_len);
	darr_foreach_p (users, user) {
		if (ret != NB_OK)
			break;
		ret = dpath_imports_validate(users, user, errmsg, errmsg_len);
	}
	darr_free(by_id);
	darr_free(users);
	return ret;
}
