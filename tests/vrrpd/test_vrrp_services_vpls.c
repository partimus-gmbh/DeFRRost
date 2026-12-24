// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The vrrp sets of a bridge domain from its entry in the running
 * configuration to the one of a commit (vrrp_services_vpls_sets()), on
 * trees of vrrpd's schema: a set whose configuration is unchanged is left
 * alone, a changed one applied again in place, a bridge domain that
 * changes its tenant has other sets (it is a new bridge domain), a deleted
 * one unconfigures them.
 *
 * Then the commits and zebra's bindings (vrrp_services_binding()) in every
 * order: a tenant change, the tenant and the irb removed, an irb added,
 * the bridge domain deleted and created again, the tenant's entry made
 * again (zebra binds anew, the bridge domain is unchanged). After every
 * event a set runs only on a binding zebra sent for it, of its own tenant,
 * and only the set of the tenant vrrpd has configured runs.
 *
 * Then what a set runs on: every pair of bindings, each of the configured
 * or of another group-id, for an instance per family or for one that
 * elects for both, on one device or two, in every order with the
 * configuration.
 *
 * Then what a master announces, at once from a device that is up, else when
 * the device comes up, and then only what waited for that device: whatever
 * MAC the binding gave the device, but nothing while the device has another.
 *
 * Then a classic router of the group-id a set's custom MAC names: the
 * device is the set's alone while zebra holds it for the set, whichever came
 * first and whether the set is bound or not. vrrpd tells zebra that it has
 * nothing to do any more with a device its classic router no longer has, and
 * the classic router takes the device again once zebra let it go.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "command.h"
#include "darr.h"
#include "debug.h"
#include "frrevent.h"
#include "lib_vty.h"
#include "memory.h"
#include "network.h"
#include "northbound.h"
#include "printfrr.h"
#include "privs.h"
#include "yang.h"
#include "zclient.h"
#include "zlog.h"

#include "vrrpd/vrrp.h"
#include "vrrpd/vrrp_backend.h"
#include "vrrpd/vrrp_zebra.h"

/* what vrrpd/vrrp_main.c has for the rest of vrrpd */
DEFINE_MGROUP(VRRPD, "vrrpd");
struct zebra_privs_t vrrp_privs;
struct event_loop *master;

static const struct frr_yang_module_info *const modules[] = { VRRP_YANG_MODULES };

static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* the entries default, T and U, and the bridge domain bd with the members vpls */
#define TREE(vpls)                                                                                \
	"{\"frr-vrf:vrf\":[{\"name\":\"default\",\"type\":\"shared\"},"                           \
	"{\"name\":\"T\",\"type\":\"tenant\"},{\"name\":\"U\",\"type\":\"tenant\"}],"             \
	"\"frr-services:services\":{\"vpls\":[{\"name\":\"bd\"" vpls "}]}}"
#define IRB(prio)                                                                                 \
	",\"irb\":{\"dataplane\":{\"linux\":{\"unique-on-interface\":\"svi\"}},"                  \
	"\"unique\":{\"ipv4\":{\"address\":[\"10.0.0.2/24\"]}},"                                  \
	"\"anycast\":[{\"name\":\"gw\",\"redundancy-mode\":\"vrrp\",\"vrrp\":{\"group-id\":2,"    \
	"\"priority\":" prio "},\"ipv4\":[\"10.0.0.1\"]}]}"
/* a dual-stack set with group-id 2 whose IPv4 addresses are advertised by v4_family */
#define DUAL(v4_family)                                                                             \
	TREE(",\"vrf\":\"T\",\"irb\":{\"dataplane\":{\"linux\":{\"unique-on-interface\":\"svi\"}}," \
	     "\"unique\":{\"ipv4\":{\"address\":[\"10.0.0.2/24\"]},"                                \
	     "\"ipv6\":{\"address\":[\"2001:db8::2/64\"]}},"                                        \
	     "\"anycast\":[{\"name\":\"gw\",\"redundancy-mode\":\"vrrp\",\"vrrp\":{\"group-id\":2," \
	     "\"ipv4\":{\"advertisement-family\":\"" v4_family "\"}},\"ipv4\":[\"10.0.0.1\"],"      \
	     "\"ipv6\":{\"link-local\":\"fe80::1\",\"address\":[\"2001:db8::1\"]}}]}")
#define ON_T(prio)	 TREE(",\"vrf\":\"T\"" IRB(prio))
#define ON_U(prio)	 TREE(",\"vrf\":\"U\"" IRB(prio))
#define ON_DEFAULT(prio) TREE(",\"vrf\":\"default\"" IRB(prio))

static struct lyd_node *parsed(const char *json)
{
	struct lyd_node *dnode = NULL;

	if (lyd_parse_data_mem(ly_native_ctx, json, LYD_JSON, LYD_PARSE_STRICT,
			       LYD_VALIDATE_NO_STATE, &dnode)) {
		fprintf(stderr, "cannot parse: %s\n", ly_last_errmsg());
		lyd_free_all(dnode);
		return NULL;
	}
	return dnode;
}

static const struct lyd_node *bd_of(const struct lyd_node *tree)
{
	return tree ? yang_dnode_get(tree, "/frr-services:services/vpls[name='bd']") : NULL;
}

/*
 * The commit from the tree of from (NULL: no entry) to the tree of to
 * (NULL: deleted): how many times tenant's set gw is among the changed
 * sets, and whether it is configured after.
 */
static void commit(const char *name, const char *from, const char *to, const char *tenant,
		   unsigned int want_times, bool want_configured)
{
	struct lyd_node *a = from ? parsed(from) : NULL, *b = to ? parsed(to) : NULL;
	struct vrrp_svc_set **changed = NULL, **i;
	unsigned int times = 0;
	bool configured = false, ok;

	/* the running configuration's sets first: none, then those of from */
	vrrp_services_vpls_sets("bd", NULL, &changed);
	vrrp_services_vpls_sets("bd", bd_of(a), &changed);
	darr_reset(changed);

	vrrp_services_vpls_sets("bd", bd_of(b), &changed);
	darr_foreach_p (changed, i) {
		const struct zapi_svc_vrrp_key *key = vrrp_svc_set_key(*i);

		if (!strcmp(key->vpls, "bd") && !strcmp(key->tenant, tenant) &&
		    !strcmp(key->set, "gw")) {
			times++;
			configured = vrrp_svc_set_configured(*i);
		}
	}
	ok = (!from || a) && (!to || b) && times == want_times &&
	     (!times || configured == want_configured);
	if (!ok)
		fprintf(stderr, "%s: %u times, configured %d\n", name, times, configured);
	check(name, ok);
	darr_free(changed);
	lyd_free_all(a);
	lyd_free_all(b);
}

/* ------------------------------------------------------------------ */
/* the configuration and zebra's bindings in every order               */
/* ------------------------------------------------------------------ */

/*
 * An event vrrpd receives: a commit of the bridge domain's entry (tree,
 * NULL for its deletion) or a binding of zebra for the set gw of a tenant,
 * bound to dev on SVI 10 (dev 0: not bound).
 */
struct event_in {
	const char *tree; /* a commit when tenant is NULL */
	const char *tenant;
	uint32_t gen;
	ifindex_t dev;
};

#define COMMIT(t)     { .tree = (t) }
#define BIND(t, g, d) { .tenant = (t), .gen = (g), .dev = (d) }
#define MAX_EVENTS    4

static const char *const tenants[] = { "T", "U", "" };
/* the tenant of the bridge domain as vrrpd has it configured, NULL for no set */
static const char *configured_tenant;

static const char *tenant_of_tree(const char *tree)
{
	if (!tree || !strstr(tree, "\"anycast\""))
		return NULL;
	return strstr(tree, "\"vrf\":\"U\"") ? "U" : "T";
}

static void deliver(const struct event_in *e)
{
	if (!e->tenant) {
		struct lyd_node *t = e->tree ? parsed(e->tree) : NULL;

		vrrp_services_vpls_apply("bd", bd_of(t));
		lyd_free_all(t);
		configured_tenant = tenant_of_tree(e->tree);
		return;
	}

	struct zapi_svc_vrrp_binding b = { .generation = e->gen, .bound = e->dev != 0 };

	strlcpy(b.key.vpls, "bd", sizeof(b.key.vpls));
	strlcpy(b.key.tenant, e->tenant, sizeof(b.key.tenant));
	strlcpy(b.key.set, "gw", sizeof(b.key.set));
	b.key.family = AF_INET;
	if (b.bound) {
		b.parent = 10;
		b.device = e->dev;
		b.vrid = 2;
	}
	vrrp_services_binding(&b);
}

/*
 * After each event: a set runs only on the binding zebra sent for it, of
 * its own tenant, and only the set of the tenant vrrpd has configured for
 * the bridge domain runs.
 */
static bool consistent(void)
{
	for (unsigned int t = 0; t < array_size(tenants); t++) {
		const struct vrrp_svc_set *s = vrrp_services_set_find("bd", tenants[t], "gw");
		const struct zapi_svc_vrrp_binding *b = s ? vrrp_services_runs_on(s, 0) : NULL;

		if (!b)
			continue;
		if (strcmp(b->key.tenant, tenants[t]) || !vrrp_svc_set_configured(s) ||
		    !configured_tenant || strcmp(configured_tenant, tenants[t]))
			return false;
	}
	return true;
}

/* At the end: the configured tenant's set runs on want (0: it does not run), no other set is left. */
static bool settled(uint32_t want)
{
	for (unsigned int t = 0; t < array_size(tenants); t++) {
		const struct vrrp_svc_set *s = vrrp_services_set_find("bd", tenants[t], "gw");
		const struct zapi_svc_vrrp_binding *b = s ? vrrp_services_runs_on(s, 0) : NULL;
		bool mine = configured_tenant && !strcmp(configured_tenant, tenants[t]);

		if (mine && (b ? b->generation : 0) != want)
			return false;
		if (!mine && s)
			return false;
	}
	return true;
}

/* nothing left: the entry deleted, every binding withdrawn */
static void clean(void)
{
	static const struct event_in gone[] = {
		COMMIT(NULL),
		BIND("T", 99, 0),
		BIND("U", 99, 0),
		BIND("", 99, 0),
	};

	for (unsigned int i = 0; i < array_size(gone); i++)
		deliver(&gone[i]);
}

/*
 * From the start events, every interleaving of the commits cfg and the
 * bindings zb, each in its own order: consistent after every event,
 * settled on want at the end.
 */
static void every_order(const char *name, const struct event_in *start, unsigned int n_start,
			const struct event_in *cfg, unsigned int n_cfg, const struct event_in *zb,
			unsigned int n_zb, uint32_t want)
{
	unsigned int n = n_cfg + n_zb, runs = 0, bad = 0;

	assert(n <= MAX_EVENTS);
	/* bit i of mask set: the i-th event is the next commit */
	for (unsigned int mask = 0; mask < (1u << n); mask++) {
		unsigned int ci = 0, zi = 0;
		bool ok = true;

		if ((unsigned int)__builtin_popcount(mask) != n_cfg)
			continue;
		runs++;
		clean();
		for (unsigned int i = 0; i < n_start; i++)
			deliver(&start[i]);
		for (unsigned int i = 0; i < n; i++) {
			deliver(mask & (1u << i) ? &cfg[ci++] : &zb[zi++]);
			ok = ok && consistent();
		}
		ok = ok && settled(want);
		if (!ok) {
			bad++;
			fprintf(stderr, "%s: order %#x\n", name, mask);
		}
	}
	clean();
	if (bad)
		fprintf(stderr, "%s: %u of %u orders failed\n", name, bad, runs);
	check(name, !bad && runs);
}

static void sequences(void)
{
	const struct event_in on_t[] = { COMMIT(ON_T("100")), BIND("T", 1, 11) };
	const struct event_in no_irb[] = { COMMIT(TREE("")) };

	/* zebra sends the new set's binding, then withdraws the old one */
	every_order("tenant T to U, the configuration and the bindings in every order", on_t, 2,
		    (struct event_in[]){ COMMIT(ON_U("100")) }, 1,
		    (struct event_in[]){ BIND("U", 2, 21), BIND("T", 3, 0) }, 2, 2);
	every_order("tenant T to U on the same devices", on_t, 2,
		    (struct event_in[]){ COMMIT(ON_U("100")) }, 1,
		    (struct event_in[]){ BIND("U", 2, 11), BIND("T", 3, 0) }, 2, 2);
	every_order("tenant T to U, the old binding withdrawn first", on_t, 2,
		    (struct event_in[]){ COMMIT(ON_U("100")) }, 1,
		    (struct event_in[]){ BIND("T", 2, 0), BIND("U", 3, 11) }, 2, 3);
	every_order("tenant T to U before zebra binds U", on_t, 2,
		    (struct event_in[]){ COMMIT(ON_U("100")) }, 1,
		    (struct event_in[]){ BIND("T", 2, 0) }, 1, 0);
	every_order("tenant T and the irb removed", on_t, 2,
		    (struct event_in[]){ COMMIT(TREE("")) }, 1,
		    (struct event_in[]){ BIND("T", 2, 0) }, 1, 0);
	every_order("an irb in tenant T added", no_irb, 1,
		    (struct event_in[]){ COMMIT(ON_T("100")) }, 1,
		    (struct event_in[]){ BIND("T", 1, 11) }, 1, 1);
	every_order("the bridge domain deleted and created again in two commits", on_t, 2,
		    (struct event_in[]){ COMMIT(NULL), COMMIT(ON_T("100")) }, 2,
		    (struct event_in[]){ BIND("T", 2, 0), BIND("T", 3, 11) }, 2, 3);
	every_order("the bridge domain committed again unchanged", on_t, 2,
		    (struct event_in[]){ COMMIT(ON_T("100")) }, 1, NULL, 0, 1);
	every_order("the tenant's entry made again: zebra binds anew", on_t, 2, NULL, 0,
		    (struct event_in[]){ BIND("T", 2, 12) }, 1, 2);
	every_order("tenant T to U and back before zebra's pass", on_t, 2,
		    (struct event_in[]){ COMMIT(ON_U("100")), COMMIT(ON_T("100")) }, 2, NULL, 0, 1);
}

/* ------------------------------------------------------------------ */
/* the bindings a set runs on                                         */
/* ------------------------------------------------------------------ */

/* A binding of the set gw in T for a family. */
struct offer {
	bool bound;
	uint8_t vrid;
	ifindex_t parent;
	ifindex_t device4;
};

static const struct offer offers4[] = {
	{ false },
	{ true, 2, 10, 0 },
	{ true, 3, 10, 0 },
	{ true, 2, 11, 0 },
};

/* device 12 alone, with a second one for the IPv4 addresses, for both */
static const struct offer offers6[] = {
	{ false },	    { true, 2, 10, 0 },	 { true, 2, 10, 13 }, { true, 2, 10, 12 },
	{ true, 3, 10, 0 }, { true, 3, 10, 13 }, { true, 3, 10, 12 }, { true, 2, 11, 13 },
};

static void offer(const struct offer *o, int family, uint32_t gen)
{
	struct zapi_svc_vrrp_binding b = { .generation = gen, .bound = o->bound };

	strlcpy(b.key.vpls, "bd", sizeof(b.key.vpls));
	strlcpy(b.key.tenant, "T", sizeof(b.key.tenant));
	strlcpy(b.key.set, "gw", sizeof(b.key.set));
	b.key.family = family;
	if (o->bound) {
		b.vrid = o->vrid;
		b.parent = o->parent;
		b.device = family == AF_INET ? 13 : 12;
		b.device4 = o->device4;
	}
	vrrp_services_binding(&b);
}

/* What the set may run: the bindings that arrived agree with the configuration. */
static bool may_run(bool combined, const struct offer *o4, const struct offer *o6)
{
	if (o4 && o4->bound && o4->vrid != 2)
		return false;
	if (o6 && o6->bound && (o6->vrid != 2 || !!o6->device4 != combined))
		return false;
	return !(o4 && o4->bound && o6 && o6->bound && o4->parent != o6->parent);
}

static bool runs_as_told(bool configured, bool combined, const struct offer *o4,
			 const struct offer *o6)
{
	const struct vrrp_svc_set *set = vrrp_services_set_find("bd", "T", "gw");
	bool may = configured && may_run(combined, o4, o6);
	bool want4 = may && o4 && o4->bound, want6 = may && o6 && o6->bound;

	return (set && vrrp_services_runs_on(set, 0)) == want4 &&
	       (set && vrrp_services_runs_on(set, 1)) == want6;
}

/*
 * The configuration (c), the IPv4 (4) and the IPv6 (6) binding arrive as order
 * says: after each the set runs what it may.
 */
static bool agreement_one(bool combined, const struct offer *bind4, const struct offer *bind6,
			  const char *order)
{
	const struct offer *o4 = NULL, *o6 = NULL;
	bool configured = false, ok = true;

	clean();
	offer(&offers6[0], AF_INET6, 99);
	for (const char *e = order; *e; e++) {
		if (*e == 'c') {
			deliver(&(struct event_in)COMMIT(combined ? DUAL("ipv6") : DUAL("ipv4")));
			configured = true;
		} else if (*e == '4') {
			o4 = bind4;
			offer(o4, AF_INET, 1);
		} else {
			o6 = bind6;
			offer(o6, AF_INET6, 2);
		}
		ok = ok && runs_as_told(configured, combined, o4, o6);
	}
	return ok;
}

static void agreement(void)
{
	static const char *const orders[] = { "c46", "c64", "4c6", "46c", "6c4", "64c" };
	const unsigned int n4 = array_size(offers4), n6 = array_size(offers6);
	const unsigned int n = 2 * n4 * n6 * array_size(orders);
	unsigned int runs = 0, bad = 0;

	/* every family split, IPv4 offer, IPv6 offer and order, one by one */
	for (; runs < n; runs++) {
		unsigned int left = runs / array_size(orders);
		const char *order = orders[runs % array_size(orders)];
		const struct offer *o6 = &offers6[left % n6];
		const struct offer *o4 = &offers4[left / n6 % n4];
		bool combined = left / n6 / n4;

		if (agreement_one(combined, o4, o6, order))
			continue;
		bad++;
		fprintf(stderr, "%s: IPv4 binding %td, IPv6 %td, order %s\n",
			combined ? "combined" : "per family", o4 - offers4, o6 - offers6, order);
	}
	clean();
	offer(&offers6[0], AF_INET6, 99);
	printf("%u runs, %u failed\n", runs, bad);
	check("a set runs exactly on bindings that agree with its configuration", !bad && runs);
}

/* ------------------------------------------------------------------ */
/* a device that comes up                                             */
/* ------------------------------------------------------------------ */

#define MAC(...) ((struct ethaddr){ .octet = { __VA_ARGS__ } })
#define AUTO4	 MAC(0x00, 0x00, 0x5e, 0x00, 0x01, 0x02)
#define AUTO6	 MAC(0x00, 0x00, 0x5e, 0x00, 0x02, 0x02)
#define MAC_M	 MAC(0x02, 0xaa, 0x00, 0x00, 0x01, 0x01)
#define MAC_N	 MAC(0x02, 0xaa, 0x00, 0x00, 0x01, 0x02)
/* in the VRRP range, of the group-id of no router */
#define OTHER4 MAC(0x00, 0x00, 0x5e, 0x00, 0x01, 0x63)

static struct interface *device(const char *name, ifindex_t ifindex, ifindex_t link,
				struct ethaddr mac)
{
	struct interface *ifp = if_get_by_name(name, VRF_DEFAULT, VRF_DEFAULT_NAME);

	if (ifp->ifindex != ifindex)
		if_set_index(ifp, ifindex);
	ifp->link_ifindex = link;
	memcpy(ifp->hw_addr, mac.octet, ETH_ALEN);
	ifp->hw_addr_len = ETH_ALEN;
	ifp->flags = IFF_UP;
	UNSET_FLAG(ifp->status, ZEBRA_INTERFACE_LINKDETECTION);
	return ifp;
}

/* Everything waits, as on a router that became master while its devices are down. */
static void all_waits(struct vrrp_vrouter *vr)
{
	vr->v4->advert_pending = vr->v4->garp_pending = !vr->v4_on_v6;
	vr->v6->advert_pending = vr->v6->ndisc_pending = true;
	vr->v6->garp_pending = vr->v4_on_v6;
}

/* What still waits: a advertisement, g gratuitous ARP, n neighbor advertisement. */
static const char *waits(const struct vrrp_vrouter *vr, char *buf, size_t len)
{
	snprintfrr(buf, len, "4%s%s 6%s%s%s", vr->v4->advert_pending ? "a" : "",
		   vr->v4->garp_pending ? "g" : "", vr->v6->advert_pending ? "a" : "",
		   vr->v6->garp_pending ? "g" : "", vr->v6->ndisc_pending ? "n" : "");
	return buf;
}

/* The devices up one after the other, dev4 first: what waits after each. */
static void up_in_turn(const char *name, struct vrrp_vrouter *vr, struct interface *dev4,
		       struct interface *dev6, const char *after4, const char *after6)
{
	char got4[16] = "", got6[16] = "";
	bool ok = false;

	if (vr) {
		all_waits(vr);
		vrrp_if_up(dev4);
		waits(vr, got4, sizeof(got4));
		vrrp_if_up(dev6);
		waits(vr, got6, sizeof(got6));
		ok = !strcmp(got4, after4) && !strcmp(got6, after6);
	}
	if (!ok)
		fprintf(stderr, "%s: \"%s\" then \"%s\", expected \"%s\" then \"%s\"\n", name,
			got4, got6, after4, after6);
	check(name, ok);
}

/* zebra holds dev for b's set */
static void hold(struct zapi_svc_vrrp_binding *b, const struct interface *dev)
{
	if (dev)
		b->held[b->n_held++] = dev->ifindex;
}

/* A binding of the set gw in T on SVI 10. */
static void bind_macs(int family, const struct interface *dev, const struct interface *dev4)
{
	struct zapi_svc_vrrp_binding b = {
		.generation = 5,
		.bound = true,
		.vrid = 2,
		.parent = 10,
		.device = dev->ifindex,
	};

	strlcpy(b.key.vpls, "bd", sizeof(b.key.vpls));
	strlcpy(b.key.tenant, "T", sizeof(b.key.tenant));
	strlcpy(b.key.set, "gw", sizeof(b.key.set));
	b.key.family = family;
	memcpy(b.mac.octet, dev->hw_addr, ETH_ALEN);
	if (dev4) {
		b.device4 = dev4->ifindex;
		memcpy(b.mac4.octet, dev4->hw_addr, ETH_ALEN);
	}
	hold(&b, dev);
	hold(&b, dev4 == dev ? NULL : dev4);
	vrrp_services_binding(&b);
}

/* The set gw in T is not bound, zebra holds dev and other for it (NULL: none). */
static void not_bound(int family, const struct interface *dev, const struct interface *other)
{
	struct zapi_svc_vrrp_binding b = { .generation = 6, .reason = "a device is missing" };

	strlcpy(b.key.vpls, "bd", sizeof(b.key.vpls));
	strlcpy(b.key.tenant, "T", sizeof(b.key.tenant));
	strlcpy(b.key.set, "gw", sizeof(b.key.set));
	b.key.family = family;
	hold(&b, dev);
	hold(&b, other);
	vrrp_services_binding(&b);
}

/* The dual-stack set on devices with these MACs, one device when they are equal. */
static void set_comes_up(const char *name, bool combined, struct ethaddr mac4, struct ethaddr mac6)
{
	bool one = !memcmp(&mac4, &mac6, sizeof(mac4));
	struct interface *svi = device("svi", 10, 0, MAC(0x02, 0, 0, 0, 0, 0x10));
	struct interface *dev6 = device("vr6", 12, 10, mac6);
	struct interface *dev4 = one ? dev6 : device("vr4", 13, 10, mac4);

	clean();
	deliver(&(struct event_in)COMMIT(combined ? DUAL("ipv6") : DUAL("ipv4")));
	if (!combined)
		bind_macs(AF_INET, dev4, NULL);
	bind_macs(AF_INET6, dev6, combined ? dev4 : NULL);
	if (one)
		up_in_turn(name, vrrp_lookup(svi, 2), dev4, dev6, "4 6", "4 6");
	else
		up_in_turn(name, vrrp_lookup(svi, 2), dev4, dev6, "4 6an", "4 6");
	clean();
	offer(&offers6[0], AF_INET6, 99);
	if (vrrp_lookup(svi, 2))
		check("the set left its router behind", false);
}

static void devices_up(void)
{
	struct interface *svi, *dev4, *dev6;
	struct vrrp_vrouter *vr;

	set_comes_up("up: a set with the automatic MACs", false, AUTO4, AUTO6);
	set_comes_up("up: a set with custom MACs", false, MAC_M, MAC_N);
	set_comes_up("up: a set with a MAC of another group-id", false, OTHER4, MAC_N);
	set_comes_up("up: a set with one master and the automatic MACs", true, AUTO4, AUTO6);
	set_comes_up("up: a set with one master and custom MACs", true, MAC_M, MAC_N);
	set_comes_up("up: a set with one master and one custom MAC", true, MAC_M, MAC_M);

	svi = device("svi", 10, 0, MAC(0x02, 0, 0, 0, 0, 0x10));
	dev4 = device("vr4", 13, 10, AUTO4);
	dev6 = device("vr6", 12, 10, AUTO6);
	vr = vrrp_vrouter_create(svi, 2, 3);
	if (vr) {
		vr->v4->mvl_ifp = dev4;
		vr->v6->mvl_ifp = dev6;
	}
	up_in_turn("up: a classic router", vr, dev4, dev6, "4 6an", "4 6");
	if (vr)
		vrrp_vrouter_destroy(vr);
}

/*
 * The MACs of a set's devices change in place, vrrpd learns it before the
 * binding of the new ones: nothing goes out with the old ones, also not
 * when the devices come up.
 */
static void mac_changes(void)
{
	struct interface *svi = device("svi", 10, 0, MAC(0x02, 0, 0, 0, 0, 0x10));
	struct interface *dev4 = device("vr4", 13, 10, MAC_M);
	struct interface *dev6 = device("vr6", 12, 10, MAC_N);

	for (int combined = 0; combined < 2; combined++) {
		clean();
		deliver(&(struct event_in)COMMIT(combined ? DUAL("ipv6") : DUAL("ipv4")));
		device("vr4", 13, 10, MAC_M);
		device("vr6", 12, 10, MAC_N);
		if (!combined)
			bind_macs(AF_INET, dev4, NULL);
		bind_macs(AF_INET6, dev6, combined ? dev4 : NULL);
		device("vr4", 13, 10, OTHER4);
		device("vr6", 12, 10, AUTO6);
		up_in_turn(combined ? "up: a set with one master whose devices changed their MACs"
				    : "up: a set whose devices changed their MACs",
			   vrrp_lookup(svi, 2), dev4, dev6, combined ? "4 6agn" : "4ag 6an",
			   combined ? "4 6agn" : "4ag 6an");
		clean();
		offer(&offers6[0], AF_INET6, 99);
	}
}

/* r is master as soon as it starts, on sockets that lead nowhere. */
static void start_as_master(struct vrrp_router *r)
{
	int fds[2];

	vrrp_event(r, VRRP_EVENT_SHUTDOWN);
	if (socketpair(AF_UNIX, SOCK_DGRAM, 0, fds))
		return;
	r->sock_rx = fds[0];
	r->sock_tx = fds[1];
	r->priority = VRRP_PRIO_MASTER;
	vrrp_event(r, VRRP_EVENT_STARTUP);
}

/*
 * An instance becomes master while its devices are up, and gets one more
 * address of each family: it announces both at once from a device that has
 * its MAC. While a device has another one, all of it waits.
 */
static void announce_at_once(bool combined, bool changed)
{
	struct interface *svi = device("svi", 10, 0, MAC(0x02, 0, 0, 0, 0, 0x10));
	struct interface *dev4 = device("vr4", 13, 10, MAC_M);
	struct interface *dev6 = device("vr6", 12, 10, MAC_N);
	struct ipaddr ip4 = { .ipa_type = IPADDR_V4 }, ip6 = { .ipa_type = IPADDR_V6 };
	const char *started = changed ? (combined ? "4 6agn" : "4ag 6an") : "4 6";
	const char *added = changed ? (combined ? "4 6gn" : "4g 6n") : "4 6";
	char name[128], got[16] = "", got_added[16] = "";
	struct vrrp_vrouter *vr;

	clean();
	deliver(&(struct event_in)COMMIT(combined ? DUAL("ipv6") : DUAL("ipv4")));
	if (!combined)
		bind_macs(AF_INET, dev4, NULL);
	bind_macs(AF_INET6, dev6, combined ? dev4 : NULL);
	vr = vrrp_lookup(svi, 2);
	if (changed) {
		device("vr4", 13, 10, OTHER4);
		device("vr6", 12, 10, AUTO6);
	}
	if (vr) {
		if (!combined)
			start_as_master(vr->v4);
		start_as_master(vr->v6);
		waits(vr, got, sizeof(got));
		vr->v4->garp_pending = vr->v4->advert_pending = false;
		vr->v6->garp_pending = vr->v6->advert_pending = vr->v6->ndisc_pending = false;
		inet_pton(AF_INET, "10.0.0.77", &ip4.ipaddr_v4);
		inet_pton(AF_INET6, "2001:db8::77", &ip6.ipaddr_v6);
		vrrp_add_ip(vr, &ip4);
		vrrp_add_ip(vr, &ip6);
		waits(vr, got_added, sizeof(got_added));
	}
	snprintfrr(name, sizeof(name), "at once: a new master, %s, %s",
		   combined ? "one for both families" : "one per family",
		   changed ? "its devices changed their MACs" : "its devices have its MACs");
	if (strcmp(got, started))
		fprintf(stderr, "%s: \"%s\", expected \"%s\"\n", name, got, started);
	check(name, !strcmp(got, started));
	snprintfrr(name, sizeof(name), "at once: a new address, %s, %s",
		   combined ? "one for both families" : "one per family",
		   changed ? "its devices changed their MACs" : "its devices have its MACs");
	if (strcmp(got_added, added))
		fprintf(stderr, "%s: \"%s\", expected \"%s\"\n", name, got_added, added);
	check(name, !strcmp(got_added, added));
	clean();
	offer(&offers6[0], AF_INET6, 99);
}

static unsigned int shutdowns;

static void count_shutdowns(struct zlog_target *zt, struct zlog_msg *msgs[], size_t nmsgs)
{
	for (size_t i = 0; i < nmsgs; i++)
		if (strstr(zlog_msg_text(msgs[i], NULL), "'Shutdown' event"))
			shutdowns++;
}

/* The one device of both families goes: the instance on it stops once. */
static void shared_device_goes(void)
{
	static struct zlog_target counter = { .prio_min = LOG_DEBUG, .logfn = count_shutdowns };
	struct interface *svi = device("svi", 10, 0, MAC(0x02, 0, 0, 0, 0, 0x10));
	struct interface *dev = device("vr6", 12, 10, MAC_M);
	const struct vrrp_vrouter *vr;

	clean();
	deliver(&(struct event_in)COMMIT(DUAL("ipv6")));
	bind_macs(AF_INET6, dev, dev);
	vr = vrrp_lookup(svi, 2);
	zlog_target_replace(NULL, &counter);
	shutdowns = 0;
	vrrp_if_del(dev);
	zlog_target_replace(&counter, NULL);
	if (shutdowns != 1)
		fprintf(stderr, "%u shutdowns\n", shutdowns);
	check("gone: a device of both families stops its instance once",
	      vr && shutdowns == 1 && !vr->v6->mvl_ifp && !vr->v6->mvl_ifp4);
	clean();
	offer(&offers6[0], AF_INET6, 99);
}

/* ------------------------------------------------------------------ */
/* a set and a classic router that could use the same device          */
/* ------------------------------------------------------------------ */

static int zebra = -1; /* the zebra side of the session */

/* vrrpd in a session with a zebra that takes everything and says nothing */
static bool zebra_session(void)
{
	char dir[] = "/tmp/test_vrrp_services_vpls.XXXXXX", path[64];
	struct event ev;
	bool ok;
	int fd;

	if (!mkdtemp(dir))
		return false;
	snprintfrr(path, sizeof(path), "%s/zserv.api", dir);
	frr_zclient_addr(&zclient_addr, &zclient_addr_len, path);
	fd = socket(zclient_addr.ss_family, SOCK_STREAM, 0);
	ok = fd >= 0 && !bind(fd, (struct sockaddr *)&zclient_addr, zclient_addr_len) &&
	     !listen(fd, 1) && !set_nonblocking(fd);
	if (ok) {
		vrrp_zebra_init();
		while ((zebra = accept(fd, NULL, NULL)) < 0 && event_fetch(master, &ev))
			event_call(&ev);
	}
	unlink(path);
	rmdir(dir);
	return ok;
}

/*
 * What vrrpd said last of dev's protodown since the call before: an enum
 * zapi_protodown, -1 nothing.
 */
static int asked(const struct interface *dev)
{
	static uint8_t buf[65536];
	size_t have = 0;
	ssize_t n;
	int says = -1;

	while ((n = recv(zebra, buf + have, sizeof(buf) - have, MSG_DONTWAIT)) > 0)
		have += n;
	for (size_t at = 0; at + ZEBRA_HEADER_SIZE <= have;) {
		uint16_t len, cmd;
		uint32_t ifindex;

		memcpy(&len, buf + at, sizeof(len));
		memcpy(&cmd, buf + at + ZEBRA_HEADER_SIZE - sizeof(cmd), sizeof(cmd));
		if (ntohs(cmd) == ZEBRA_INTERFACE_SET_PROTODOWN) {
			memcpy(&ifindex, buf + at + ZEBRA_HEADER_SIZE, sizeof(ifindex));
			if ((ifindex_t)ntohl(ifindex) == dev->ifindex)
				says = buf[at + ZEBRA_HEADER_SIZE + sizeof(ifindex)];
		}
		at += ntohs(len);
	}
	return says;
}

static void set_flag(struct event *ev)
{
	*(bool *)EVENT_ARG(ev) = true;
}

/* The events vrrpd has queued run, no interface event comes. */
static void run_queued(void)
{
	struct event ev;
	bool done = false;

	event_add_event(master, set_flag, &done, 0, NULL);
	while (!done && event_fetch(master, &ev))
		event_call(&ev);
}

/* The classic router's IPv4 instance runs as backup: no socket is needed for it. */
static void as_backup(struct vrrp_vrouter *vr)
{
	vr->v4->fsm.state = VRRP_STATE_BACKUP;
	vr->v4->is_active = true;
}

/* The dual-stack set on these devices of SVI 10, an instance per family. */
static void set_on(const struct interface *dev4, const struct interface *dev6)
{
	deliver(&(struct event_in)COMMIT(DUAL("ipv4")));
	bind_macs(AF_INET, dev4, NULL);
	bind_macs(AF_INET6, dev6, NULL);
}

static void set_off(void)
{
	clean();
	offer(&offers6[0], AF_INET6, 99);
}

/* Who holds dev for IPv4: s the set (group-id 2), c the classic router. */
static const char *holders(const struct interface *svi, const struct interface *dev)
{
	const struct vrrp_vrouter *set = vrrp_lookup(svi, 2);
	const struct vrrp_vrouter *classic = vrrp_lookup(svi, OTHER4.octet[5]);
	bool s = set && set->v4->mvl_ifp == dev, c = classic && classic->v4->mvl_ifp == dev;

	return s && c ? "sc" : s ? "s" : c ? "c" : "";
}

static void check_holder(const char *name, const struct interface *svi,
			 const struct interface *dev, const char *want)
{
	const char *got = holders(svi, dev);

	if (strcmp(got, want))
		fprintf(stderr, "%s: held by \"%s\", expected \"%s\"\n", name, got, want);
	check(name, !strcmp(got, want));
}

static void set_and_classic(void)
{
	struct interface *svi = device("svi", 10, 0, MAC(0x02, 0, 0, 0, 0, 0x10));
	struct interface *dev4 = device("vr4", 13, 10, OTHER4);
	struct interface *dev6 = device("vr6", 12, 10, MAC_N);
	struct vrrp_vrouter *classic;
	struct interface *other;

	set_off();
	if (!zebra_session()) {
		check("no zebra session", false);
		return;
	}
	vrrp_ifp_create(svi);
	vrrp_ifp_create(dev4);
	vrrp_ifp_create(dev6);

	classic = vrrp_vrouter_create(svi, OTHER4.octet[5], 3);
	check_holder("held: a classic router takes a device of its MAC", svi, dev4, "c");
	set_on(dev4, dev6);
	check_holder("held: a set takes the device of a classic router", svi, dev4, "s");
	vrrp_ifp_up(dev4);
	check_holder("held: a classic router leaves a set's device that comes up", svi, dev4, "s");

	vrrp_vrouter_destroy(classic);
	classic = vrrp_vrouter_create(svi, OTHER4.octet[5], 3);
	check_holder("held: a new classic router leaves a set's device", svi, dev4, "s");

	set_off();
	run_queued();
	check_holder("held: a classic router takes the device a set let go", svi, dev4, "c");

	/* zebra holds the device for a set that has no router in vrrpd */
	as_backup(classic);
	asked(dev4);
	deliver(&(struct event_in)COMMIT(DUAL("ipv4")));
	not_bound(AF_INET, dev4, NULL);
	check_holder("held: a classic router leaves the device of a set that is not bound", svi,
		     dev4, "");
	check("held: vrrpd leaves that device", asked(dev4) == ZAPI_PROTODOWN_LEAVE);
	vrrp_ifp_up(dev4);
	check_holder("held: and does not take it when it comes up", svi, dev4, "");
	vrrp_vrouter_destroy(classic);
	classic = vrrp_vrouter_create(svi, OTHER4.octet[5], 3);
	check_holder("held: nor does a new classic router", svi, dev4, "");
	not_bound(AF_INET, NULL, NULL);
	run_queued();
	check_holder("held: the device of a set that was never bound let go", svi, dev4, "c");

	set_on(dev4, dev6);
	not_bound(AF_INET, dev4, NULL);
	run_queued();
	check_holder("held: a set that loses one of its bindings keeps the device", svi, dev4, "");
	not_bound(AF_INET6, dev6, dev4);
	not_bound(AF_INET, NULL, NULL);
	run_queued();
	check_holder("held: a device zebra holds for the other instance", svi, dev4, "");
	set_off();
	run_queued();
	check_holder("held: let go by both", svi, dev4, "c");
	vrrp_vrouter_destroy(classic);

	/* the classic router of the set's VRID on a device the set does not have */
	other = device("vr4c", 14, 10, AUTO4);
	vrrp_ifp_create(other);
	classic = vrrp_vrouter_create(svi, 2, 3);
	as_backup(classic);
	asked(other);
	set_on(dev4, dev6);
	check("given up: the classic router of the set's VRID stops",
	      classic->held && !classic->v4->mvl_ifp && !classic->v4->is_active);
	check("given up: vrrpd leaves its device, which the set does not have",
	      asked(other) == ZAPI_PROTODOWN_LEAVE);
	set_off();
	run_queued();
	check("given up: it stays inactive when the set goes", classic->held);
	vrrp_vrouter_destroy(classic);

	/* the same with the set on the classic router's own device */
	classic = vrrp_vrouter_create(svi, 2, 3);
	as_backup(classic);
	asked(other);
	set_on(other, dev6);
	check("given up: vrrpd leaves a device the set takes",
	      classic->held && asked(other) == ZAPI_PROTODOWN_LEAVE);
	set_off();
	run_queued();
	check("given up: and asks for none when the set goes",
	      !classic->v4->mvl_ifp && asked(other) != ZAPI_PROTODOWN_DOWN);
	vrrp_vrouter_destroy(classic);
	vrrp_zebra_terminate();
}

int main(int argc, char **argv)
{
	master = event_master_create("test");
	zprivs_preinit(&vrrp_privs);
	cmd_init(1);
	cmd_hostname_set("test");
	vty_init(master, false);
	lib_cmd_init();
	debug_init();
	nb_load_modules(modules, array_size(modules), false);
	vrrp_init();

	commit("a new bridge domain configures its set", NULL, ON_T("100"), "T", 1, true);
	commit("the same configuration changes nothing", ON_T("100"), ON_T("100"), "T", 0, false);
	commit("a changed priority applies the set again", ON_T("100"), ON_T("200"), "T", 1, true);
	commit("a tenant change configures the new tenant's set", ON_T("100"), ON_U("100"), "U", 1,
	       true);
	commit("a tenant change unconfigures the old tenant's set", ON_T("100"), ON_U("100"), "T",
	       1, false);
	commit("the default VRF as tenant changed to T configures T's set", ON_DEFAULT("100"),
	       ON_T("100"), "T", 1, true);
	commit("the default VRF as tenant changed to T unconfigures its set", ON_DEFAULT("100"),
	       ON_T("100"), "default", 1, false);
	commit("the tenant and the irb removed unconfigure the set", ON_T("100"), TREE(""), "T", 1,
	       false);
	commit("the irb removed unconfigures the set", ON_T("100"), TREE(",\"vrf\":\"T\""), "T", 1,
	       false);
	commit("the bridge domain deleted unconfigures the set", ON_T("100"), NULL, "T", 1, false);
	vrrp_services_vpls_apply("bd", NULL);
	sequences();
	agreement();
	devices_up();
	mac_changes();
	for (int i = 0; i < 4; i++)
		announce_at_once(i & 1, i & 2);
	shared_device_goes();
	set_and_classic();

	vrrp_fini();
	zprivs_terminate(&vrrp_privs);
	printf("end.\n");
	return failed;
}
