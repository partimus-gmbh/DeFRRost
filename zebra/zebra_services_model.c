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

bool zsvc_is_vrf_entry(const struct lyd_node *dnode)
{
	return dnode && dnode->schema->nodetype == LYS_LIST &&
	       !strcmp(dnode->schema->name, "vrf") &&
	       !strcmp(dnode->schema->module->name, "frr-vrf");
}

const struct lyd_node *zsvc_vrf_first(const struct lyd_node *tree)
{
	const struct lyd_node *top;

	while (tree && lyd_parent(tree))
		tree = lyd_parent(tree);
	for (top = tree ? lyd_first_sibling(tree) : NULL; top; top = top->next)
		if (zsvc_is_vrf_entry(top))
			return top;
	return NULL;
}

const struct lyd_node *zsvc_vrf_next(const struct lyd_node *vrf)
{
	for (vrf = vrf->next; vrf; vrf = vrf->next)
		if (zsvc_is_vrf_entry(vrf))
			return vrf;
	return NULL;
}

const struct lyd_node *zsvc_vrf_named(const struct lyd_node *tree, const char *name)
{
	const struct lyd_node *vrf;

	for (vrf = zsvc_vrf_first(tree); vrf && name; vrf = zsvc_vrf_next(vrf))
		if (!strcmp(yang_dnode_get_string(vrf, "name"), name))
			return vrf;
	return NULL;
}

const struct lyd_node *zsvc_services_of(const struct lyd_node *tree)
{
	const struct lyd_node *top;

	while (tree && lyd_parent(tree))
		tree = lyd_parent(tree);
	for (top = tree ? lyd_first_sibling(tree) : NULL; top; top = top->next)
		if (!strcmp(top->schema->name, "services") &&
		    !strcmp(top->schema->module->name, "frr-services"))
			return top;
	return NULL;
}

/* The children of node, none for NULL */
static const struct lyd_node *svc_children(const struct lyd_node *node)
{
	return node ? lyd_child(node) : NULL;
}

/* The children of the l3vpn block of a vrf entry, none without it */
static const struct lyd_node *svc_l3vpn_child(const struct lyd_node *vrf)
{
	return svc_children(yang_dnode_get(vrf, "frr-services:l3vpn"));
}

const char *zsvc_vrf_linux(const struct lyd_node *vrf, bool *configured)
{
	return vrf_model_linux_vrf(vrf, configured);
}

const char *zsvc_vpls_tenant_linux(const struct lyd_node *vpls)
{
	const struct lyd_node *vrf;

	if (!yang_dnode_exists(vpls, "vrf"))
		return VRF_DEFAULT_NAME;
	vrf = zsvc_vrf_named(vpls, yang_dnode_get_string(vpls, "vrf"));
	return vrf ? zsvc_vrf_linux(vrf, NULL) : NULL;
}

void zsvc_underlay_vrf(const struct lyd_node *domain, char *vrf, size_t size)
{
	const struct lyd_node *entry = NULL;

	if (domain && yang_dnode_exists(domain, "underlay-vrf"))
		entry = zsvc_vrf_named(domain, yang_dnode_get_string(domain, "underlay-vrf"));
	strlcpy(vrf, entry ? zsvc_vrf_linux(entry, NULL) : VRF_DEFAULT_NAME, size);
}

bool zsvc_anycast_mac(const struct lyd_node *anycast, bool ipv6, struct ethaddr *mac)
{
	const char *value = yang_dnode_get_string(anycast, "mac");
	uint8_t id;

	if (!strmatch(value, "auto")) {
		yang_str2mac(value, mac);
		return true;
	}

	/*
	 * RFC 9135 section 4.1: 00:00:5e:00:01:<id> (IPv4), :02:<id> (IPv6).
	 * A vrrp set has the VRRP MACs of its group-id (RFC 9568 section 7.3),
	 * also with ipv4/advertisement-family ipv6: its IPv4 addresses keep
	 * their MAC whichever instance elects for them.
	 */
	if (strmatch(yang_dnode_get_string(anycast, "redundancy-mode"), "vrrp"))
		id = yang_dnode_get_uint8(anycast, "vrrp/group-id");
	else
		id = yang_dnode_get_uint8(anycast, "auto-mac-id");
	*mac = (struct ethaddr){
		.octet = { 0x00, 0x00, 0x5e, 0x00, ipv6 ? 0x02 : 0x01, id },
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

/* The value of a use: key, then num. Equal values are a collision. */
static int svc_use_value_cmp(const struct svc_use *x, const struct svc_use *y)
{
	int r = strcmp(x->key, y->key);

	if (r)
		return r;
	return (x->num > y->num) - (x->num < y->num);
}

/*
 * The order of the uses: by value, then by the user's name. qsort leaves
 * the order of equal elements open, so without the name a refusal of three
 * users of one value could name any two of them; with it, it names the
 * first two in the order of their names.
 */
static int svc_use_cmp(const void *a, const void *b)
{
	const struct svc_use *x = a, *y = b;
	int r = svc_use_value_cmp(x, y);

	return r ? r : strcmp(x->what, y->what);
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
		/* the same value, whoever uses it */
		if (!svc_use_value_cmp(&uses[i - 1], &uses[i]))
			return i;
	return -1;
}

bool zsvc_duplicate_pair(const char *const *keys, const char *const *whats, unsigned int n,
			 char *first, char *second, size_t size)
{
	struct svc_use *uses = NULL;
	int i;
	unsigned int j;

	for (j = 0; j < n; j++)
		svc_use_add(&uses, keys[j], 0, whats[j]);
	i = svc_find_duplicate(uses);
	if (i > 0) {
		strlcpy(first, uses[i - 1].what, size);
		strlcpy(second, uses[i].what, size);
	}
	darr_free(uses);
	return i > 0;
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
/*
 * Two vrrp sets of one IRB with one group-id: vrrpd keys a virtual router
 * by its parent, the SVI here, and its VRID. Sets of other families have
 * other MACs, so the MAC check does not see it.
 */
static int svc_check_irb_vrrp(const char *vpls_name, const struct lyd_node *irb, char *errmsg,
			      size_t errmsg_len)
{
	struct svc_use *uses = NULL;
	const struct lyd_node *set;
	int dup, ret = NB_OK;

	LY_LIST_FOR (lyd_child(irb), set) {
		if (strcmp(set->schema->name, "anycast") ||
		    !strmatch(yang_dnode_get_string(set, "redundancy-mode"), "vrrp"))
			continue;
		svc_use_add(&uses, "", yang_dnode_get_uint8(set, "vrrp/group-id"),
			    yang_dnode_get_string(set, "name"));
	}
	dup = svc_find_duplicate(uses);
	if (dup > 0) {
		snprintfrr(errmsg, errmsg_len,
			   "Anycast sets %s and %s of %s both use VRRP group-id %u",
			   uses[dup - 1].what, uses[dup].what, vpls_name, uses[dup].num);
		ret = NB_ERR_VALIDATION;
	}
	darr_free(uses);
	return ret;
}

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

	ret = svc_check_irb_vrrp(vpls_name, irb, errmsg, errmsg_len);
	if (ret != NB_OK)
		return ret;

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
		/*
		 * An IPv4-only vrrp set that advertises over IPv6 has the
		 * IPv6 macvlan without IPv6 addresses, as the carrier of its
		 * advertisements: its MAC is the set's all the same.
		 */
		if (strmatch(yang_dnode_get_string(set, "redundancy-mode"), "vrrp") &&
		    !zsvc_anycast_has_af(set, true) &&
		    strmatch(yang_dnode_get_string(set, "vrrp/ipv4/advertisement-family"), "ipv6")) {
			char macstr[ETHER_ADDR_STRLEN];
			struct ethaddr mac;

			zsvc_anycast_mac(set, true, &mac);
			prefix_mac2str(&mac, macstr, sizeof(macstr));
			svc_use_add(&uses, macstr, 0, name);
		}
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

/* ------------------------------------------------------------------ */
/* the EVPN service leaves                                            */
/* ------------------------------------------------------------------ */

/*
 * The parts of the tree the table covers: below /frr-services:services, and
 * below each /frr-vrf:vrf entry for its l3vpn block.
 */
const char *const zsvc_evpn_roots[] = {
	"evpn", "domain", "l3vpn/evpn", "l3vpn/domain", "vpls/domain", NULL,
};

#define SVC_Z ZSVC_OWNER_ZEBRA
#define SVC_B ZSVC_OWNER_BGPD

/*
 * The owners of each row. A row is built (step NULL) once every owner
 * applies it; a row that is not built names the part that will build it,
 * and a written node of it is refused. A row
 * with below covers every node below its container: the leaves of a route
 * distinguisher, a route target set or a group of settings that one step
 * builds as a whole.
 */
const struct zsvc_evpn_row zsvc_evpn_rows[] = {
	/* the node */
	{ "evpn/default-gateway-community/receive", SVC_Z },
	{ "evpn/arp-nd-community/send", SVC_Z },
	{ "evpn/arp-nd-community/default-router-flag", SVC_Z },
	{ "evpn/arp-nd-community/receive-immutable-flag", SVC_Z },
	{ "evpn/arp-nd-community/anycast-override-flag", SVC_Z },
	{ "evpn/rt2-irb-model/send", SVC_B },

	/* a domain */
	{ "domain", SVC_Z | SVC_B },
	{ "domain/transport/vxlan/admin-state", SVC_Z },
	{ "domain/underlay-vrf", SVC_Z | SVC_B },
	{ "domain/evpn/default-gateway-community/receive", SVC_Z },
	{ "domain/evpn/arp-nd-community/send", SVC_Z },
	{ "domain/evpn/arp-nd-community/default-router-flag", SVC_Z },
	{ "domain/evpn/arp-nd-community/receive-immutable-flag", SVC_Z },
	{ "domain/evpn/arp-nd-community/anycast-override-flag", SVC_Z },
	{ "domain/evpn/rt2-irb-model/send", SVC_B },
	{ "domain/evpn/flooding", SVC_Z | SVC_B },
	{ "domain/evpn/auto-route-target-format", SVC_B },
	{ "domain/evpn/mac-vrf-site-of-origin", SVC_B, .below = true },
	{ "domain/evpn/resolve-gateway-ip", SVC_B },
	{ "domain/evpn/duplicate-address-detection", SVC_Z, .below = true },
	{ "domain/evpn/multihoming", SVC_B, .below = true },

	/* a tenant, and its IP-VRF in a domain */
	{ "l3vpn/evpn/rt2-irb-model/send", SVC_B },
	{ "l3vpn/domain", SVC_Z | SVC_B },
	{ "l3vpn/domain/evpn/l3vni", SVC_Z | SVC_B },
	{ "l3vpn/domain/evpn/rd", SVC_B, .below = true },
	{ "l3vpn/domain/evpn/route-target", SVC_B, .below = true },
	{ "l3vpn/domain/evpn/ip-prefix-routes/ipv4/advertise", SVC_B },
	{ "l3vpn/domain/evpn/ip-prefix-routes/ipv4/export-route-map", SVC_B },
	{ "l3vpn/domain/evpn/ip-prefix-routes/ipv4/gateway-ip", SVC_B },
	{ "l3vpn/domain/evpn/ip-prefix-routes/ipv4/readvertise-evpn-routes", SVC_B },
	{ "l3vpn/domain/evpn/ip-prefix-routes/ipv4/originate-default-route", SVC_B },
	{ "l3vpn/domain/evpn/ip-prefix-routes/ipv6/advertise", SVC_B },
	{ "l3vpn/domain/evpn/ip-prefix-routes/ipv6/export-route-map", SVC_B },
	{ "l3vpn/domain/evpn/ip-prefix-routes/ipv6/gateway-ip", SVC_B },
	{ "l3vpn/domain/evpn/ip-prefix-routes/ipv6/readvertise-evpn-routes", SVC_B },
	{ "l3vpn/domain/evpn/ip-prefix-routes/ipv6/originate-default-route", SVC_B },
	{ "l3vpn/domain/evpn/advertise-primary-ip", SVC_B, .below = true },
	{ "l3vpn/domain/evpn/rt2-irb-model/send", SVC_B },

	/* a bridge domain in a domain */
	{ "vpls/domain", SVC_Z },
	{ "vpls/domain/evpn/vni", SVC_Z | SVC_B },
	{ "vpls/domain/evpn/mac-ip/advertise", SVC_Z },
	{ "vpls/domain/evpn/default-gateway-community/receive", SVC_Z },
	{ "vpls/domain/evpn/arp-nd-community/send", SVC_Z },
	{ "vpls/domain/evpn/arp-nd-community/default-router-flag", SVC_Z },
	{ "vpls/domain/evpn/arp-nd-community/receive-immutable-flag", SVC_Z },
	{ "vpls/domain/evpn/arp-nd-community/anycast-override-flag", SVC_Z },
	{ "vpls/domain/evpn/rd", SVC_B, .below = true },
	{ "vpls/domain/evpn/route-target", SVC_B, .below = true },
	{ "vpls/domain/evpn/flooding", SVC_Z | SVC_B },
	{ "vpls/domain/evpn/advertise-subnet-prefix-route", SVC_Z },

	{ NULL },
};

#undef SVC_Z
#undef SVC_B

bool zsvc_evpn_row_has(const struct zsvc_evpn_row *row, const char *path)
{
	size_t len = strlen(row->path);

	if (!row->below)
		return strmatch(row->path, path);
	return !strncmp(row->path, path, len) && path[len] == '/';
}

bool zsvc_evpn_in_scope(const char *path)
{
	const char *const *root;
	size_t len;

	for (root = zsvc_evpn_roots; *root; root++) {
		len = strlen(*root);
		if (!strncmp(*root, path, len) && (path[len] == '\0' || path[len] == '/'))
			return true;
	}
	return false;
}

const struct zsvc_evpn_row *zsvc_evpn_row_of(const char *path)
{
	const struct zsvc_evpn_row *row;

	for (row = zsvc_evpn_rows; row->path; row++)
		if (zsvc_evpn_row_has(row, path))
			return row;
	return NULL;
}

/*
 * The data path of node below top (services, or a vrf entry), without keys:
 * "domain/evpn/flooding", "l3vpn/domain/evpn/l3vni".
 */
static void svc_evpn_path(const struct lyd_node *services, const struct lyd_node *node, char *path,
			  size_t size)
{
	char below[XPATH_MAXLEN];
	const struct lyd_node *at;

	path[0] = '\0';
	for (at = node; at && at != services; at = lyd_parent(at)) {
		strlcpy(below, path, sizeof(below));
		snprintfrr(path, size, "%s%s%s", at->schema->name, below[0] ? "/" : "", below);
	}
}

/*
 * A node from top on (top included) that the tree writes and no daemon
 * applies: a leaf the tree writes itself (not a default libyang added) or
 * an entry of a list, whose row is not built or that has no row. The first
 * such leaf, so that the refusal names the setting and not the entry that
 * holds it; else the first such entry (an entry that writes nothing but its
 * keys); NULL if there is none.
 */
static const struct lyd_node *svc_evpn_not_built(const struct lyd_node *services,
						 const struct lyd_node *top)
/* services: the node the paths are relative to, services or a vrf entry */
{
	const struct zsvc_evpn_row *row;
	const struct lyd_node *first_entry = NULL;
	char path[XPATH_MAXLEN];
	struct lyd_node *at;
	bool entry, written;

	LYD_TREE_DFS_BEGIN (top, at) {
		entry = at->schema->nodetype == LYS_LIST;
		written = CHECK_FLAG(at->schema->nodetype, LYS_LEAF | LYS_LEAFLIST) &&
			  !CHECK_FLAG(at->flags, LYD_DEFAULT) && !lysc_is_key(at->schema);
		if ((entry || written) && !CHECK_FLAG(at->schema->flags, LYS_CONFIG_R) &&
		    (written || !first_entry)) {
			svc_evpn_path(services, at, path, sizeof(path));
			row = zsvc_evpn_row_of(path);
			if (!row || row->not_built) {
				if (written)
					return at;
				first_entry = at;
			}
		}
		LYD_TREE_DFS_END(top, at);
	}
	return first_entry;
}

/* The first node below the children of top in roots that no daemon applies. */
static const struct lyd_node *svc_evpn_first_below(const struct lyd_node *top,
						   const char *const *roots)
{
	const struct lyd_node *child, *bd, *found;

	LY_LIST_FOR (top ? lyd_child(top) : NULL, child) {
		for (const char *const *root = roots; *root; root++) {
			if (strcmp(child->schema->name, *root))
				continue;
			found = svc_evpn_not_built(top, child);
			if (found)
				return found;
		}
		if (top->schema->nodetype == LYS_LIST || strcmp(child->schema->name, "vpls"))
			continue;
		LY_LIST_FOR (lyd_child(child), bd) {
			if (strcmp(bd->schema->name, "domain"))
				continue;
			found = svc_evpn_not_built(top, bd);
			if (found)
				return found;
		}
	}
	return NULL;
}

/*
 * The first node of the parts of zsvc_evpn_roots that no daemon applies:
 * the node's evpn, the domains and the bridge domains' domains, then the
 * evpn and the domains of each vrf entry's l3vpn block.
 */
static const struct lyd_node *svc_evpn_first_not_built(const struct lyd_node *tree)
{
	static const char *const services_roots[] = { "evpn", "domain", NULL };
	const struct lyd_node *vrf, *l3vpn, *found, *at;

	found = svc_evpn_first_below(zsvc_services_of(tree), services_roots);
	for (vrf = zsvc_vrf_first(tree); vrf && !found; vrf = zsvc_vrf_next(vrf)) {
		l3vpn = yang_dnode_get(vrf, "frr-services:l3vpn");
		LY_LIST_FOR (l3vpn ? lyd_child(l3vpn) : NULL, at) {
			if (strmatch(at->schema->name, "evpn") ||
			    strmatch(at->schema->name, "domain"))
				found = svc_evpn_not_built(vrf, at);
			if (found)
				break;
		}
	}
	return found;
}

/*
 * One domain: there are no per domain EVPN instances, bgpd has one EVPN
 * instance and zebra one VTEP for all.
 */
static int svc_check_one_domain(const struct lyd_node *services, char *errmsg, size_t errmsg_len)
{
	const struct lyd_node *child, *first = NULL;

	LY_LIST_FOR (lyd_child(services), child) {
		if (strcmp(child->schema->name, "domain"))
			continue;
		if (!first) {
			first = child;
			continue;
		}
		snprintfrr(errmsg, errmsg_len, ZSVC_ONE_DOMAIN ": domain %s and domain %s",
			   yang_dnode_get_string(first, "name"),
			   yang_dnode_get_string(child, "name"));
		return NB_ERR_VALIDATION;
	}
	return NB_OK;
}

/*
 * The legacy L3VNIs of the tree of root: every /frr-vrf:lib/vrf with
 * frr-zebra:zebra/l3vni-id, owner ZSVC_L3_LEGACY, with prefix-only. A walk
 * of the data, not an xpath: a context without frr-vrf (a unit program)
 * has none. A darr the caller frees.
 */
static struct zsvc_l3vni *svc_legacy_l3vnis(const struct lyd_node *root)
{
	const struct lyd_node *top, *vrf, *zebra, *leaf;
	struct zsvc_l3vni *legacy = NULL, *l3;

	for (top = root ? lyd_first_sibling(root) : NULL; top; top = top->next) {
		if (strcmp(top->schema->module->name, "frr-vrf") ||
		    strcmp(top->schema->name, "lib"))
			continue;
		LY_LIST_FOR (lyd_child(top), vrf) {
			if (strcmp(vrf->schema->name, "vrf"))
				continue;
			LY_LIST_FOR (lyd_child(vrf), zebra) {
				if (strcmp(zebra->schema->name, "zebra"))
					continue;
				LY_LIST_FOR (lyd_child(zebra), leaf) {
					if (strcmp(leaf->schema->name, "l3vni-id"))
						continue;
					l3 = darr_append(legacy);
					memset(l3, 0, sizeof(*l3));
					strlcpy(l3->vrf, yang_dnode_get_string(vrf, "name"),
						sizeof(l3->vrf));
					l3->vni = yang_dnode_get_uint32(leaf, NULL);
					l3->owner = ZSVC_L3_LEGACY;
				}
			}
		}
	}
	return legacy;
}

/* The legacy L3VNI of legacy with vni, or of the VRF vrf (vni 0), NULL if none. */
static const struct zsvc_l3vni *svc_legacy_find(const struct zsvc_l3vni *legacy, vni_t vni,
						const char *vrf)
{
	const struct zsvc_l3vni *l3;

	darr_foreach_p (legacy, l3)
		if (vni ? l3->vni == vni : strmatch(l3->vrf, vrf))
			return l3;
	return NULL;
}

int zsvc_check_legacy_l3vnis(const struct lyd_node *tree, const struct zsvc_l3vni *legacy,
			     char *errmsg, size_t errmsg_len)
{
	const struct lyd_node *vrf, *vpls, *dom;
	const struct zsvc_l3vni *l3;
	const char *name, *linux_vrf;

	for (vrf = zsvc_vrf_first(tree); vrf; vrf = zsvc_vrf_next(vrf)) {
		name = yang_dnode_get_string(vrf, "name");
		linux_vrf = zsvc_vrf_linux(vrf, NULL);
		/* the L3VNI of the tenant: its VNI and its VRF */
		LY_LIST_FOR (svc_l3vpn_child(vrf), dom) {
			vni_t vni;

			if (strcmp(dom->schema->name, "domain") ||
			    !yang_dnode_exists(dom, "evpn/l3vni"))
				continue;
			vni = yang_dnode_get_uint32(dom, "evpn/l3vni");
			l3 = svc_legacy_find(legacy, vni, NULL);
			if (l3) {
				snprintfrr(errmsg, errmsg_len,
					   "VNI %u is the L3VNI of vrf %s and the l3vni-id of VRF %s: remove one first, a VNI has one owner",
					   vni, name, l3->vrf);
				return NB_ERR_VALIDATION;
			}
			l3 = svc_legacy_find(legacy, 0, linux_vrf);
			if (l3) {
				snprintfrr(errmsg, errmsg_len,
					   "VRF %s has the l3vni-id %u and the L3VNI %u of vrf %s: remove one first, a VRF has one L3VNI",
					   linux_vrf, l3->vni, vni, name);
				return NB_ERR_VALIDATION;
			}
		}
	}
	/* the VNI of each bridge domain */
	LY_LIST_FOR (svc_children(zsvc_services_of(tree)), vpls) {
		if (strcmp(vpls->schema->name, "vpls"))
			continue;
		LY_LIST_FOR (lyd_child(vpls), dom) {
			vni_t vni;

			if (strcmp(dom->schema->name, "domain") ||
			    !yang_dnode_exists(dom, "evpn/vni"))
				continue;
			vni = yang_dnode_get_uint32(dom, "evpn/vni");
			l3 = svc_legacy_find(legacy, vni, NULL);
			if (l3) {
				snprintfrr(errmsg, errmsg_len,
					   "VNI %u of vpls %s is the l3vni-id of VRF %s: remove one first, a VNI has one owner",
					   vni, yang_dnode_get_string(vpls, "name"), l3->vrf);
				return NB_ERR_VALIDATION;
			}
		}
	}
	return NB_OK;
}

/*
 * A services VNI equal to a legacy l3vni-id of frr-zebra, and a vrf entry
 * with an l3vni whose VRF has a legacy l3vni-id, are refused;
 * zsvc_validate_on runs it for a change of a legacy l3vni-id alone, so the
 * conflict is refused whichever module's edit makes it.
 */
static int svc_check_legacy_vnis(const struct lyd_node *root, char *errmsg, size_t errmsg_len)
{
	struct zsvc_l3vni *legacy = svc_legacy_l3vnis(root);
	int ret = zsvc_check_legacy_l3vnis(root, legacy, errmsg, errmsg_len);

	darr_free(legacy);
	return ret;
}

struct zsvc_l3vni *zsvc_l3vni_declared(const struct lyd_node *tree)
{
	const struct lyd_node *vrf, *dom;
	struct zsvc_l3vni *declared = NULL, *l3;

	for (vrf = zsvc_vrf_first(tree); vrf; vrf = zsvc_vrf_next(vrf)) {
		LY_LIST_FOR (svc_l3vpn_child(vrf), dom) {
			if (strcmp(dom->schema->name, "domain") ||
			    !yang_dnode_exists(dom, "evpn/l3vni"))
				continue;
			l3 = darr_append(declared);
			memset(l3, 0, sizeof(*l3));
			strlcpy(l3->vrf, zsvc_vrf_linux(vrf, NULL), sizeof(l3->vrf));
			l3->vni = yang_dnode_get_uint32(dom, "evpn/l3vni");
			l3->owner = ZSVC_L3_SERVICE;
		}
	}
	return declared;
}

static struct zevpn_inst_entry *svc_inventory_add(struct zevpn_inst_entry **inv,
						  enum zevpn_inst_kind kind,
						  const struct lyd_node *dom, const char *entry,
						  vni_t vni, const char *linux_vrf)
{
	struct zevpn_inst_entry *e = darr_append(*inv);

	memset(e, 0, sizeof(*e));
	e->key.kind = kind;
	strlcpy(e->key.domain, yang_dnode_get_string(dom, "name"), sizeof(e->key.domain));
	strlcpy(e->key.entry, entry, sizeof(e->key.entry));
	e->vni = vni;
	strlcpy(e->linux_vrf, linux_vrf, sizeof(e->linux_vrf));
	return e;
}

struct zevpn_inst_entry *zsvc_inventory_build(const struct lyd_node *tree)
{
	const struct lyd_node *services = zsvc_services_of(tree), *vpls, *vrf, *dom;
	struct zevpn_inst_entry *inv = NULL, *e;
	const char *linux_vrf, *name;

	LY_LIST_FOR (svc_children(services), vpls) {
		if (strcmp(vpls->schema->name, "vpls"))
			continue;
		/* a tenant without its vrf entry declares nothing, as the services' declaration */
		linux_vrf = zsvc_vpls_tenant_linux(vpls);
		if (!linux_vrf)
			continue;
		name = yang_dnode_get_string(vpls, "name");
		LY_LIST_FOR (lyd_child(vpls), dom) {
			if (strcmp(dom->schema->name, "domain") ||
			    !yang_dnode_exists(dom, "evpn/vni"))
				continue;
			e = svc_inventory_add(&inv, ZEVPN_INST_L2, dom, name,
					      yang_dnode_get_uint32(dom, "evpn/vni"), linux_vrf);
			if (yang_dnode_exists(vpls, "vrf"))
				strlcpy(e->tenant, yang_dnode_get_string(vpls, "vrf"),
					sizeof(e->tenant));
		}
	}
	for (vrf = zsvc_vrf_first(tree); vrf; vrf = zsvc_vrf_next(vrf)) {
		name = yang_dnode_get_string(vrf, "name");
		LY_LIST_FOR (svc_l3vpn_child(vrf), dom) {
			if (strcmp(dom->schema->name, "domain") ||
			    !yang_dnode_exists(dom, "evpn/l3vni"))
				continue;
			svc_inventory_add(&inv, ZEVPN_INST_L3, dom, name,
					  yang_dnode_get_uint32(dom, "evpn/l3vni"),
					  zsvc_vrf_linux(vrf, NULL));
		}
	}
	return inv;
}

/* The entry of l3s that is l3 (VRF name, VNI, owner), NULL if none. */
static const struct zsvc_l3vni *svc_l3vni_find(const struct zsvc_l3vni *l3s,
					       const struct zsvc_l3vni *l3)
{
	const struct zsvc_l3vni *at;

	darr_foreach_p (l3s, at)
		if (at->vni == l3->vni && at->owner == l3->owner && strmatch(at->vrf, l3->vrf))
			return at;
	return NULL;
}

static void svc_l3op_add(struct zsvc_l3op **ops, enum zsvc_l3op_kind kind,
			 const struct zsvc_l3vni *l3)
{
	struct zsvc_l3op *op = darr_append(*ops);

	op->kind = kind;
	op->l3 = *l3;
}

void zsvc_l3vni_plan(const struct zsvc_l3vni *realized, const struct zsvc_l3vni *wanted,
		     struct zsvc_l3op **ops)
{
	const struct zsvc_l3vni *l3, *other;

	darr_foreach_p (realized, l3)
		if (!svc_l3vni_find(wanted, l3))
			svc_l3op_add(ops, ZSVC_L3OP_REMOVE, l3);
	darr_foreach_p (wanted, l3) {
		other = svc_l3vni_find(realized, l3);
		if (other && other->prefix_only != l3->prefix_only)
			svc_l3op_add(ops, ZSVC_L3OP_FILTER, l3);
	}
	darr_foreach_p (wanted, l3)
		if (!svc_l3vni_find(realized, l3))
			svc_l3op_add(ops, ZSVC_L3OP_ADD, l3);
}

/* The rows zebra applies from the tree in model mode only, besides bgpd's. */
static const char *const svc_by_mode[] = {
	"domain/underlay-vrf",
	"domain/evpn/flooding",
	"domain/evpn/duplicate-address-detection",
	"l3vpn/domain/evpn/l3vni",
	"vpls/domain/evpn/flooding",
	"vpls/domain/evpn/advertise-subnet-prefix-route",
	NULL,
};

static bool svc_mode_owned_row(const struct zsvc_evpn_row *row)
{
	const char *const *path;

	if (!row)
		return false;
	if (row->owners == ZSVC_OWNER_BGPD)
		return true;
	for (path = svc_by_mode; *path; path++)
		if (strmatch(*path, row->path))
			return true;
	return false;
}

/*
 * Whether leaf (at the data path rel) is the mandatory underlay-vrf of a
 * domain that names the default VRF: what every mode does without it.
 */
static bool svc_underlay_default(const char *rel, const struct lyd_node *leaf)
{
	char vrf[VRF_NAMSIZ];

	if (!strmatch(rel, "domain/underlay-vrf"))
		return false;
	zsvc_underlay_vrf(lyd_parent(leaf), vrf, sizeof(vrf));
	return strmatch(vrf, VRF_DEFAULT_NAME);
}

/* The first leaf below top, with paths relative to it, see zsvc_evpn_mode_owned(). */
static bool svc_mode_owned_below(const struct lyd_node *top, char *path, size_t size)
{
	char rel[XPATH_MAXLEN];
	struct lyd_node *at;

	if (!top)
		return false;
	LYD_TREE_DFS_BEGIN (top, at) {
		if (CHECK_FLAG(at->schema->nodetype, LYS_LEAF | LYS_LEAFLIST) &&
		    !CHECK_FLAG(at->flags, LYD_DEFAULT) && !lysc_is_key(at->schema) &&
		    !CHECK_FLAG(at->schema->flags, LYS_CONFIG_R)) {
			svc_evpn_path(top, at, rel, sizeof(rel));
			if (zsvc_evpn_in_scope(rel) && svc_mode_owned_row(zsvc_evpn_row_of(rel)) &&
			    !svc_underlay_default(rel, at)) {
				yang_dnode_get_path(at, path, size);
				return true;
			}
		}
		LYD_TREE_DFS_END(top, at);
	}
	return false;
}

bool zsvc_evpn_mode_owned(const struct lyd_node *tree, char *path, size_t size)
{
	const struct lyd_node *vrf;

	if (svc_mode_owned_below(zsvc_services_of(tree), path, size))
		return true;
	for (vrf = zsvc_vrf_first(tree); vrf; vrf = zsvc_vrf_next(vrf))
		if (svc_l3vpn_child(vrf) && svc_mode_owned_below(vrf, path, size))
			return true;
	return false;
}

int zebra_services_validate_candidate(const struct nb_config *candidate,
				      const struct nb_config_cbs *changes, char *errmsg,
				      size_t errmsg_len)
{
	const struct lyd_node *tree = candidate->dnode, *services, *vrf, *vpls, *dom, *not_built;
	struct svc_use *vnis = NULL;
	char xpath[XPATH_MAXLEN];
	int dup, ret = NB_OK;

	services = zsvc_services_of(tree);
	if (services)
		ret = svc_check_one_domain(services, errmsg, errmsg_len);

	/* one VNI: the L3VNI of the tenant in a domain takes the VNI there too */
	for (vrf = zsvc_vrf_first(tree); vrf && ret == NB_OK; vrf = zsvc_vrf_next(vrf)) {
		LY_LIST_FOR (svc_l3vpn_child(vrf), dom) {
			char name[144];

			if (strcmp(dom->schema->name, "domain") ||
			    !yang_dnode_exists(dom, "evpn/l3vni"))
				continue;
			snprintfrr(name, sizeof(name), "the L3VNI of vrf %s",
				   yang_dnode_get_string(vrf, "name"));
			svc_use_add(&vnis, yang_dnode_get_string(dom, "name"),
				    yang_dnode_get_uint32(dom, "evpn/l3vni"), name);
		}
	}

	LY_LIST_FOR (svc_children(services), vpls) {
		char name[144];

		if (ret != NB_OK)
			break;
		if (strcmp(vpls->schema->name, "vpls"))
			continue;
		snprintfrr(name, sizeof(name), "vpls %s", yang_dnode_get_string(vpls, "name"));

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

	/*
	 * A VNI names one bridge domain or one tenant's L3VNI per domain.
	 * The two users in the order of their names: qsort leaves the order of
	 * equal keys open.
	 */
	dup = ret == NB_OK ? svc_find_duplicate(vnis) : -1;
	if (dup >= 0) {
		const char *a = vnis[dup - 1].what, *b = vnis[dup].what;
		bool swap = strcmp(a, b) > 0;

		snprintfrr(errmsg, errmsg_len, "VNI %u is used twice in domain %s: %s and %s",
			   vnis[dup].num, vnis[dup].key, swap ? b : a, swap ? a : b);
		ret = NB_ERR_VALIDATION;
	}

	darr_free(vnis);

	/* the VNIs of frr-services against frr-zebra's legacy L3VNIs */
	if (ret == NB_OK)
		ret = svc_check_legacy_vnis(tree, errmsg, errmsg_len);

	/* last: a rule above names the conflict of nodes that are not built yet */
	not_built = ret == NB_OK ? svc_evpn_first_not_built(tree) : NULL;
	if (not_built) {
		yang_dnode_get_path(not_built, xpath, sizeof(xpath));
		snprintfrr(errmsg, errmsg_len, "%s: " ZSVC_NOT_BUILT, xpath);
		ret = NB_ERR_VALIDATION;
	}
	return ret;
}

/*
 * The nodes of other modules the rules read (frr_yang_module_info.
 * validate_on): the check of the services VNIs reads the legacy L3VNI of
 * every VRF, and the entries of the root list with their Linux VRF, so a
 * change of only such a node runs the rules of frr-services.
 */
const char *const zsvc_validate_on[] = {
	"/frr-vrf:lib/vrf/frr-zebra:zebra/l3vni-id",
	"/frr-vrf:vrf",
	NULL,
};

/* mgmtd's view of the module: no config callbacks, only the checks. */
const struct frr_yang_module_info frr_services_cli_info = {
	.name = "frr-services",
	.ignore_cfg_cbs = true,
	.validate_candidate = zebra_services_validate_candidate,
	/* the legacy L3VNIs, which validation compares with the services VNIs */
	.validate_on = zsvc_validate_on,
	.nodes = { { .xpath = NULL } },
};
