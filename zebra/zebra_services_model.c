// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * frr-services: derived values and checks across the whole candidate.
 *
 * mgmtd and zebra compile this file. The candidate validation and zebra's
 * objects use the same derivation, so a value that validation accepts as
 * unique is the value zebra uses.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include <zebra.h>

#include "darr.h"
#include "northbound.h"
#include "yang.h"
#include "yang_wrappers.h"

#include "zebra/zebra_services.h"

const char *zsvc_l3vpn_vrf(const struct lyd_node *l3vpn, bool *configured)
{
	bool has_vrf = yang_dnode_exists(l3vpn, "vrf");

	if (configured)
		*configured = has_vrf;
	return yang_dnode_get_string(l3vpn, has_vrf ? "vrf" : "name");
}

bool zsvc_anycast_mac(const struct lyd_node *anycast, bool ipv6, struct ethaddr *mac)
{
	const char *value = yang_dnode_get_string(anycast, "mac");

	if (!strmatch(value, "auto")) {
		yang_str2mac(value, mac);
		return true;
	}

	/* RFC 9135 section 4.1: 00:00:5e:00:01:<id> (IPv4), :02:<id> (IPv6). */
	*mac = (struct ethaddr){
		.octet = { 0x00, 0x00, 0x5e, 0x00, ipv6 ? 0x02 : 0x01,
			   yang_dnode_get_uint8(anycast, "auto-mac-id") },
	};
	return false;
}

bool zsvc_link_local(const struct lyd_node *af, struct in6_addr *ll, bool *is_auto)
{
	const char *val = "auto";

	if (af && yang_dnode_exists(af, "link-local"))
		val = yang_dnode_get_string(af, "link-local");
	*is_auto = strmatch(val, "auto");
	if (*is_auto || strmatch(val, "none"))
		return false;
	if (ll)
		yang_dnode_get_ipv6(ll, af, "link-local");
	return true;
}

bool zsvc_anycast_has_af(const struct lyd_node *anycast, bool ipv6)
{
	bool is_auto;

	if (!ipv6)
		return yang_dnode_exists(anycast, "ipv4");
	return yang_dnode_exists(anycast, "ipv6/address") ||
	       zsvc_link_local(yang_dnode_get(anycast, "ipv6"), NULL, &is_auto);
}

const struct lyd_node *zsvc_irb_svi_anycast(const struct lyd_node *irb)
{
	const char *name = NULL;
	const struct lyd_node *child;

	if (yang_dnode_get_enum(irb, "dataplane/linux/unique-on-interface") !=
	    ZSVC_UNIQUE_ON_MACVLAN)
		return NULL;
	if (yang_dnode_exists(irb, "dataplane/linux/anycast-on-svi"))
		name = yang_dnode_get_string(irb, "dataplane/linux/anycast-on-svi");

	/* Without anycast-on-svi there is at most one set (YANG must). */
	LY_LIST_FOR (lyd_child(irb), child) {
		if (strcmp(child->schema->name, "anycast"))
			continue;
		if (!name || strmatch(yang_dnode_get_string(child, "name"), name))
			return child;
	}
	return NULL;
}

/* ------------------------------------------------------------------ */
/* checks                                                              */
/* ------------------------------------------------------------------ */

/* One use of a value that must be unique. Strings are copied, not shared. */
struct svc_use {
	char key[80];	/* compared first */
	uint32_t num;	/* compared second */
	char what[144]; /* names the user, for the error message */
};

static int svc_use_cmp(const void *a, const void *b)
{
	const struct svc_use *x = a, *y = b;
	int r = strcmp(x->key, y->key);

	if (r)
		return r;
	return (x->num > y->num) - (x->num < y->num);
}

static struct svc_use *svc_use_add(struct svc_use **uses, const char *key, uint32_t num,
				   const char *what)
{
	struct svc_use *u = darr_append(*uses);

	strlcpy(u->key, key, sizeof(u->key));
	u->num = num;
	strlcpy(u->what, what, sizeof(u->what));
	return u;
}

/*
 * Sort the uses and find the first duplicate. Sorting finds duplicates
 * without comparing every pair. Returns the index of the second use of a
 * duplicate, or -1.
 */
static int svc_find_duplicate(struct svc_use *uses)
{
	uint i;

	if (darr_len(uses) > 1)
		qsort(uses, darr_len(uses), sizeof(*uses), svc_use_cmp);
	for (i = 1; i < darr_len(uses); i++)
		if (!svc_use_cmp(&uses[i - 1], &uses[i]))
			return i;
	return -1;
}

/* The address of an address leaf (with or without prefix length), canonical. */
static void svc_addr_use(struct svc_use **uses, const char *value, const char *what)
{
	struct prefix p;
	char buf[INET6_ADDRSTRLEN];

	if (!str2prefix(value, &p) || !inet_ntop(p.family, &p.u.prefix, buf, sizeof(buf)))
		return;
	svc_use_add(uses, buf, 0, what);
}

static void svc_addr_uses(struct svc_use **uses, const struct lyd_node *parent, const char *leaf,
			  const char *what)
{
	const struct lyd_node *child;

	if (!parent)
		return;
	LY_LIST_FOR (lyd_child(parent), child)
		if (strmatch(child->schema->name, leaf))
			svc_addr_use(uses, lyd_get_value(child), what);
}

/* The IPv6 addresses of an ipv6 container, its explicit link-local included. */
static void svc_addr6_uses(struct svc_use **uses, const struct lyd_node *af, const char *what)
{
	struct in6_addr ll;
	char buf[INET6_ADDRSTRLEN];
	bool is_auto;

	svc_addr_uses(uses, af, "address", what);
	if (af && zsvc_link_local(af, &ll, &is_auto))
		svc_addr_use(uses, inet_ntop(AF_INET6, &ll, buf, sizeof(buf)), what);
}

/*
 * Within an IRB an address belongs to one set: EVPN advertises one MAC
 * per address, and the address can live on one device only.
 */
static int svc_check_irb_addresses(const char *vpls_name, const struct lyd_node *irb, char *errmsg,
				   size_t errmsg_len)
{
	struct svc_use *uses = NULL;
	const struct lyd_node *set;
	int dup, ret = NB_OK;

	svc_addr_uses(&uses, yang_dnode_get(irb, "unique/ipv4"), "address", "the unique set");
	svc_addr6_uses(&uses, yang_dnode_get(irb, "unique/ipv6"), "the unique set");
	LY_LIST_FOR (lyd_child(irb), set) {
		char what[96]; /* "anycast set " and a name of up to 64 */

		if (strcmp(set->schema->name, "anycast"))
			continue;
		snprintfrr(what, sizeof(what), "anycast set %s",
			   yang_dnode_get_string(set, "name"));
		svc_addr_uses(&uses, set, "ipv4", what);
		svc_addr6_uses(&uses, yang_dnode_get(set, "ipv6"), what);
	}

	dup = svc_find_duplicate(uses);
	if (dup >= 0) {
		if (strmatch(uses[dup - 1].what, uses[dup].what))
			snprintfrr(errmsg, errmsg_len, "Address %s appears twice in %s of %s",
				   uses[dup].key, uses[dup].what, vpls_name);
		else {
			/* qsort leaves the order of equal keys open */
			const char *a = uses[dup - 1].what, *b = uses[dup].what;
			bool swap = strcmp(a, b) > 0;

			snprintfrr(errmsg, errmsg_len, "Address %s is in %s and %s of %s",
				   uses[dup].key, swap ? b : a, swap ? a : b, vpls_name);
		}
		ret = NB_ERR_VALIDATION;
	}
	darr_free(uses);
	return ret;
}

/* One more prefix information option, unless prefixes has the prefix. */
static void svc_ra_prefix(struct prefix_ipv6 **prefixes, const struct lyd_node *dnode,
			  const char *leaf, bool unique_address)
{
	struct prefix_ipv6 p, *have;

	if (leaf)
		yang_dnode_get_ipv6p(&p, dnode, "%s", leaf);
	else
		yang_dnode_get_ipv6p(&p, dnode, NULL);
	/* a host address and a link-local have no prefix to advertise */
	if (unique_address && (p.prefixlen == IPV6_MAX_BITLEN || IN6_IS_ADDR_LINKLOCAL(&p.prefix)))
		return;
	apply_mask_ipv6(&p);
	darr_foreach_p (*prefixes, have) {
		if (prefix_same((struct prefix *)have, (struct prefix *)&p))
			return;
	}
	*darr_append(*prefixes) = p;
}

/*
 * The options of an IRB's router advertisement must fit one packet on any
 * link: the smallest IPv6 MTU less the IPv6 header. zebra sends what fits
 * and would leave the rest out of every advertisement, so more is refused
 * here. The sizes are those of zebra's encoder (zebra/rtadv.c): the header,
 * an Ethernet source link-layer address and one option per entry.
 */
#define SVC_RA_OCTETS (1280 - 40)

static int svc_check_ra_size(const char *vpls_name, const struct lyd_node *irb, char *errmsg,
			     size_t errmsg_len)
{
	const struct lyd_node *ra = yang_dnode_get(irb, "router-advertisement");
	const struct lyd_node *child, *sub;
	struct prefix_ipv6 *prefixes = NULL, p;
	size_t size = 16 + 8;

	if (!ra)
		return NB_OK;

	if (!yang_dnode_exists(ra, "auto-prefixes") ||
	    strmatch(yang_dnode_get_string(ra, "auto-prefixes"), "enable")) {
		sub = yang_dnode_get(irb, "unique/ipv6");
		LY_LIST_FOR (sub ? lyd_child(sub) : NULL, child) {
			if (strmatch(child->schema->name, "address"))
				svc_ra_prefix(&prefixes, child, NULL, true);
		}
	}
	if (yang_dnode_exists(ra, "mtu"))
		size += 8;

	LY_LIST_FOR (lyd_child(ra), child) {
		if (strmatch(child->schema->name, "prefix")) {
			svc_ra_prefix(&prefixes, child, "prefix", false);
		} else if (strmatch(child->schema->name, "route")) {
			yang_dnode_get_ipv6p(&p, child, "prefix");
			size += p.prefixlen > 64 ? 24 : p.prefixlen ? 16 : 8;
		}
	}
	size += 32 * darr_len(prefixes);
	darr_free(prefixes);

	sub = yang_dnode_get(ra, "dns");
	LY_LIST_FOR (sub ? lyd_child(sub) : NULL, child) {
		if (strmatch(child->schema->name, "server")) {
			size += 8 + 16;
		} else if (strmatch(child->schema->name, "search-domain")) {
			const char *name = yang_dnode_get_string(child, NULL);
			size_t len = strlen(name);
			const struct lyd_node *other;

			/*
			 * A DNS name has no case and its final dot is optional:
			 * two spellings of one name are one search domain, which
			 * hosts would get twice.
			 */
			LY_LIST_FOR (lyd_child(sub), other) {
				const char *o;
				size_t olen, nlen = len;

				if (other == child)
					break;
				if (!strmatch(other->schema->name, "search-domain"))
					continue;
				o = yang_dnode_get_string(other, NULL);
				olen = strlen(o);
				if (olen && o[olen - 1] == '.')
					olen--;
				if (nlen && name[nlen - 1] == '.')
					nlen--;
				if (olen == nlen && !strncasecmp(o, name, nlen)) {
					snprintfrr(errmsg, errmsg_len,
						   "The router advertisement of %s has the search domain %s twice: %s is the same name",
						   vpls_name, name, o);
					return NB_ERR_VALIDATION;
				}
			}

			/*
			 * A length octet per label and the root: the name and
			 * 2 octets, or 1 with a final dot.
			 */
			len += len && name[len - 1] == '.' ? 1 : 2;
			size += 8 + ((len + 7) & ~(size_t)7);
		}
	}

	if (size <= SVC_RA_OCTETS)
		return NB_OK;
	snprintfrr(errmsg, errmsg_len,
		   "The router advertisement of %s needs %zu octets, %d fit the smallest IPv6 MTU: take out prefixes, routes or DNS entries",
		   vpls_name, size, SVC_RA_OCTETS);
	return NB_ERR_VALIDATION;
}

/*
 * Within an IRB a MAC belongs to one address set: the bridge sees one
 * Ethernet address, whatever the address family. A dual-stack anycast set
 * may use its MAC for both families, another set may not claim it, and an
 * explicit unique MAC must differ from every shared one. The set on the SVI
 * has exactly one MAC, so a dual-stack anycast set on the SVI needs an
 * explicit one: the auto MACs differ per family.
 */
static int svc_check_irb(const char *vpls_name, const struct lyd_node *vpls, char *errmsg,
			 size_t errmsg_len)
{
	const struct lyd_node *irb = yang_dnode_get(vpls, "irb");
	const struct lyd_node *set, *on_svi;
	struct svc_use *uses = NULL;
	struct ethaddr umac;
	bool unique_mac = false;
	int ret = NB_OK;
	uint i;

	if (!irb)
		return NB_OK;

	if (!strmatch(yang_dnode_get_string(irb, "unique/mac"), "auto")) {
		yang_str2mac(yang_dnode_get_string(irb, "unique/mac"), &umac);
		unique_mac = true;
	}

	on_svi = zsvc_irb_svi_anycast(irb);
	if (on_svi && zsvc_anycast_has_af(on_svi, false) && zsvc_anycast_has_af(on_svi, true) &&
	    strmatch(yang_dnode_get_string(on_svi, "mac"), "auto")) {
		snprintfrr(errmsg, errmsg_len,
			   "Anycast set %s of %s is on the SVI, which has one MAC: set its mac, the auto MACs differ per address family",
			   yang_dnode_get_string(on_svi, "name"), vpls_name);
		return NB_ERR_VALIDATION;
	}

	LY_LIST_FOR (lyd_child(irb), set) {
		const char *name;

		if (strcmp(set->schema->name, "anycast"))
			continue;
		name = yang_dnode_get_string(set, "name");

		for (int ipv6 = 0; ipv6 < 2 && ret == NB_OK; ipv6++) {
			char macstr[ETHER_ADDR_STRLEN];
			struct ethaddr mac;

			if (!zsvc_anycast_has_af(set, ipv6))
				continue;
			zsvc_anycast_mac(set, ipv6, &mac);
			prefix_mac2str(&mac, macstr, sizeof(macstr));
			if (unique_mac && !memcmp(&mac, &umac, sizeof(mac))) {
				snprintfrr(errmsg, errmsg_len,
					   "Anycast set %s of %s uses the unique MAC %s", name,
					   vpls_name, macstr);
				ret = NB_ERR_VALIDATION;
				break;
			}
			svc_use_add(&uses, macstr, 0, name);
		}
		if (ret != NB_OK)
			break;
	}

	/* Sorted by (MAC, set): the same MAC in another set is a collision. */
	if (ret == NB_OK && darr_len(uses) > 1)
		qsort(uses, darr_len(uses), sizeof(*uses), svc_use_cmp);
	for (i = 1; ret == NB_OK && i < darr_len(uses); i++) {
		if (strcmp(uses[i - 1].key, uses[i].key) ||
		    strmatch(uses[i - 1].what, uses[i].what))
			continue;
		snprintfrr(errmsg, errmsg_len, "Anycast sets %s and %s of %s both use MAC %s",
			   uses[i - 1].what, uses[i].what, vpls_name, uses[i].key);
		ret = NB_ERR_VALIDATION;
	}

	darr_free(uses);
	if (ret == NB_OK)
		ret = svc_check_irb_addresses(vpls_name, irb, errmsg, errmsg_len);
	if (ret == NB_OK)
		ret = svc_check_ra_size(vpls_name, irb, errmsg, errmsg_len);
	return ret;
}

int zebra_services_validate_candidate(const struct nb_config *candidate,
				      const struct nb_config_cbs *changes, char *errmsg,
				      size_t errmsg_len)
{
	const struct lyd_node *services, *l3vpn, *vpls, *dom;
	struct svc_use *vrfs = NULL, *vnis = NULL;
	int dup, ret = NB_OK;

	services = yang_dnode_get(candidate->dnode, "/frr-services:services");
	if (!services)
		return NB_OK;

	LY_LIST_FOR (lyd_child(services), l3vpn) {
		if (ret != NB_OK)
			break;
		if (strcmp(l3vpn->schema->name, "l3vpn"))
			continue;

		svc_use_add(&vrfs, zsvc_l3vpn_vrf(l3vpn, NULL), 0,
			    yang_dnode_get_string(l3vpn, "name"));

		LY_LIST_FOR (lyd_child(l3vpn), vpls) {
			char name[144];

			if (strcmp(vpls->schema->name, "vpls"))
				continue;
			snprintfrr(name, sizeof(name), "l3vpn %s vpls %s",
				   yang_dnode_get_string(l3vpn, "name"),
				   yang_dnode_get_string(vpls, "name"));

			ret = svc_check_irb(name, vpls, errmsg, errmsg_len);
			if (ret != NB_OK)
				break;

			LY_LIST_FOR (lyd_child(vpls), dom) {
				if (strcmp(dom->schema->name, "domain") ||
				    !yang_dnode_exists(dom, "evpn/vni"))
					continue;
				svc_use_add(&vnis, yang_dnode_get_string(dom, "name"),
					    yang_dnode_get_uint32(dom, "evpn/vni"), name);
			}
		}
	}

	/* The VRF name in use, configured or the l3vpn name, names one tenant. */
	dup = ret == NB_OK ? svc_find_duplicate(vrfs) : -1;
	if (dup >= 0) {
		snprintfrr(errmsg, errmsg_len, "VRF %s is used by l3vpn %s and l3vpn %s",
			   vrfs[dup].key, vrfs[dup - 1].what, vrfs[dup].what);
		ret = NB_ERR_VALIDATION;
	}

	/* A VNI names one bridge domain per domain. */
	dup = ret == NB_OK ? svc_find_duplicate(vnis) : -1;
	if (dup >= 0) {
		snprintfrr(errmsg, errmsg_len, "VNI %u is used twice in domain %s: %s and %s",
			   vnis[dup].num, vnis[dup].key, vnis[dup - 1].what, vnis[dup].what);
		ret = NB_ERR_VALIDATION;
	}

	darr_free(vrfs);
	darr_free(vnis);
	return ret;
}

/* mgmtd's view of the module: no config callbacks, only the checks. */
const struct frr_yang_module_info frr_services_cli_info = {
	.name = "frr-services",
	.ignore_cfg_cbs = true,
	.validate_candidate = zebra_services_validate_candidate,
	.nodes = { { .xpath = NULL } },
};
