// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The groups of frr-vrrp as zebra takes them out of the configuration, and the elections
 * that they are on an interface: by examples, and for every group with every state of its
 * interface against a second statement of what lets one run.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "darr.h"
#include "printfrr.h"
#include "yang.h"

#include "zebra/zebra_vrrp_group.h"

#include "tests/lib/vrrp_cases.h"

static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

static struct zvgrp *groups_of(const char *json)
{
	char reason[4096];
	struct lyd_node *tree = vrrp_tree(json, NULL, reason, sizeof(reason));
	struct zvgrp *groups;

	if (!tree) {
		printf("  refused: %s\n", reason);
		exit(1);
	}
	groups = zvgrp_read(tree);
	lyd_free_all(tree);
	return groups;
}

static bool same(const char *what, const char *is, const char *want)
{
	if (strmatch(is ?: "", want))
		return true;
	printf("  %s:\n%s  and not:\n%s", what, is ?: "", want);
	return false;
}

/* ---- the groups ---- */

static void addrs_text(char **text, const char *word, const struct prefix *addrs)
{
	for (size_t i = 0; i < darr_len(addrs); i++)
		darr_in_strcatf(*text, "%s%pFX", i ? "," : word, &addrs[i]);
}

static char *groups_text(const struct zvgrp *groups)
{
	const struct zvgrp *g;
	char *text = NULL;

	darr_foreach_p (groups, g) {
		darr_in_strcatf(text, "%s %u v%u priority %u interval %u %pEA %pEA", g->interface,
				g->shape.vrid, g->version4, g->priority, g->interval,
				&g->shape.mac4, &g->shape.mac6);
		addrs_text(&text, " ipv4 ", g->addrs4);
		addrs_text(&text, " ipv6 ", g->addrs6);
		darr_in_strcatf(text, "%s%s%s%s%s%s%s\n", g->shape.ipv4 ? " 4" : "",
				g->shape.ipv6 ? " 6" : "", g->shape.ipv4_over_ipv6 ? " over" : "",
				g->enabled ? "" : " disabled", g->preempt ? "" : " no-preempt",
				g->checksum_pseudo ? "" : " no-pseudo",
				g->advertises_router ? " ra" : "");
	}
	return text;
}

static void reads(void)
{
	static const struct {
		const char *name, *json, *want;
	} cases[] = {
		{ "the defaults of a group",
		  "{\"interface\":\"eth0\",\"group-id\":5,\"ipv4\":{\"address\":[{\"ip\":\"10.0.2.1\"}]}}",
		  "eth0 5 v3 priority 100 interval 100 00:00:5e:00:01:05 00:00:5e:00:02:05 ipv4 10.0.2.1/0 4\n" },
		{ "each setting of a group",
		  "{\"interface\":\"eth0\",\"group-id\":255,\"admin-state\":\"disable\",\"priority\":254,"
		  "\"preempt\":false,\"advertisement-interval\":4095,\"checksum-ipv4-pseudo-header\":false,"
		  "\"ipv4\":{\"address\":[{\"ip\":\"10.0.2.1\",\"prefix-length\":24}],\"mac\":\"02:00:00:00:04:05\"},"
		  "\"ipv6\":{\"link-local\":\"fe80::5\",\"address\":[{\"ip\":\"2001:db8:2::1\",\"prefix-length\":64}],"
		  "\"mac\":\"02:00:00:00:06:05\",\"router-advertisement\":{}}}",
		  "eth0 255 v3 priority 254 interval 4095 02:00:00:00:04:05 02:00:00:00:06:05 ipv4 10.0.2.1/24 ipv6 fe80::5/0,2001:db8:2::1/64 4 6 disabled no-preempt no-pseudo ra\n" },
		{ "version 2 and its longest interval",
		  "{\"interface\":\"eth0\",\"group-id\":5,\"advertisement-interval\":25500,"
		  "\"ipv4\":{\"address\":[{\"ip\":\"10.0.2.1\"}],\"version\":\"2\"}}",
		  "eth0 5 v2 priority 100 interval 25500 00:00:5e:00:01:05 00:00:5e:00:02:05 ipv4 10.0.2.1/0 4\n" },
		{ "ipv4 over ipv6 on one MAC",
		  "{\"interface\":\"eth1\",\"group-id\":7,\"ipv4\":{\"address\":[{\"ip\":\"10.0.7.1\","
		  "\"prefix-length\":24}],\"advertisement-family\":\"ipv6\",\"mac\":\"ipv6\"}}",
		  "eth1 7 v3 priority 100 interval 100 00:00:5e:00:02:07 00:00:5e:00:02:07 ipv4 10.0.7.1/24 4 over\n" },
		{ "router advertisements that are switched off",
		  "{\"interface\":\"eth0\",\"group-id\":5,\"ipv6\":{\"link-local\":\"fe80::5\","
		  "\"router-advertisement\":{\"admin-state\":\"disable\"}}}",
		  "eth0 5 v3 priority 100 interval 100 00:00:5e:00:01:05 00:00:5e:00:02:05 ipv6 fe80::5/0 6\n" },
		{ "the order of the groups",
		  "{\"interface\":\"eth1\",\"group-id\":3,\"ipv6\":{\"link-local\":\"fe80::3\"}},"
		  "{\"interface\":\"eth0\",\"group-id\":20,\"ipv6\":{\"link-local\":\"fe80::14\"}},"
		  "{\"interface\":\"eth0\",\"group-id\":3,\"ipv6\":{\"link-local\":\"fe80::3\"}}",
		  "eth0 3 v3 priority 100 interval 100 00:00:5e:00:01:03 00:00:5e:00:02:03 ipv6 fe80::3/0 6\n"
		  "eth0 20 v3 priority 100 interval 100 00:00:5e:00:01:14 00:00:5e:00:02:14 ipv6 fe80::14/0 6\n"
		  "eth1 3 v3 priority 100 interval 100 00:00:5e:00:01:03 00:00:5e:00:02:03 ipv6 fe80::3/0 6\n" },
		{ "no group", "", "" },
	};

	for (size_t i = 0; i < array_size(cases); i++) {
		struct zvgrp *groups = groups_of(cases[i].json);
		char *text = groups_text(groups);

		check(cases[i].name, same(cases[i].name, text, cases[i].want));
		darr_free(text);
		zvgrp_free(groups);
	}
	check("no configuration", !zvgrp_read(NULL));
}

/* ---- what is known of an interface ---- */

struct facts {
	struct zvgrp_addr addrs[4];
	struct zvgrp_dev devs[4];
	struct vrrp_use *uses; /* darr */
	struct zvgrp_if on;
};

static const char *const set_names[] = { "the set gw of vpls web" };

static struct prefix prefix_of(const char *text)
{
	struct prefix p;

	if (!str2prefix(text, &p))
		exit(1);
	return p;
}

static void facts_addr(struct facts *f, const char *text, bool usable)
{
	f->addrs[f->on.n_addrs++] = (struct zvgrp_addr){ prefix_of(text), usable };
}

static struct zvgrp_dev *facts_dev(struct facts *f, const char *name, const struct ethaddr *mac)
{
	struct zvgrp_dev *dev = &f->devs[f->on.n_devs++];

	*dev = (struct zvgrp_dev){ .mac = *mac, .up = true, .vrf = f->on.vrf };
	strlcpy(dev->name, name, sizeof(dev->name));
	return dev;
}

static void facts_init(struct facts *f)
{
	*f = (struct facts){ .on = { .there = true, .up = true, .vrf = 7 } };
	f->on.addrs = f->addrs;
	f->on.devs = f->devs;
	f->on.sets = set_names;
}

static struct zvgrp_elect *decide(struct facts *f, const struct zvgrp *groups)
{
	f->on.uses = f->uses;
	f->on.n_uses = darr_len(f->uses);
	return zvgrp_decide(groups, darr_len(groups), &f->on);
}

/* ---- the elections ---- */

static char *elects_text(const struct zvgrp_elect *elects)
{
	const struct zvgrp_elect *e;
	char *text = NULL;

	darr_foreach_p (elects, e) {
		darr_in_strcatf(text, "%s v%u%s", e->name, e->version, e->ipv6 ? " over ipv6" : "");
		for (uint8_t l = 0; l < e->n; l++) {
			darr_in_strcatf(text, " [%pEA", &e->leg[l].mac);
			addrs_text(&text, " ", e->leg[l].addrs);
			darr_in_strcat(text, "]");
		}
		darr_in_strcatf(text, e->able ? "%s\n" : ": %s\n", e->why);
	}
	return text;
}

#define V4_ADDR	 "\"ipv4\":{\"address\":[{\"ip\":\"10.0.2.1\"}]"
#define V6_ADDRS "\"ipv6\":{\"link-local\":\"fe80::5\",\"address\":[{\"ip\":\"2001:db8:2::1\"}]}"
#define GROUP	 "{\"interface\":\"eth0\",\"group-id\":5,"

static bool elects_are(const char *name, struct facts *f, const char *json, const char *want)
{
	struct zvgrp *groups = groups_of(json);
	struct zvgrp_elect *elects = decide(f, groups);
	char *text = elects_text(elects);
	bool good = same(name, text, want);

	darr_free(text);
	zvgrp_elects_free(elects);
	zvgrp_free(groups);
	return good;
}

static void decides(void)
{
	static const struct ethaddr mac4 = { { 0x00, 0x00, 0x5e, 0x00, 0x01, 0x05 } };
	struct zvgrp_dev *dev;
	struct facts f;

	facts_init(&f);
	facts_addr(&f, "10.0.0.2/16", true);
	facts_addr(&f, "10.0.2.2/24", true);
	facts_addr(&f, "2001:db8:2::2/64", true);
	facts_addr(&f, "fe80::2/64", true);
	check("two elections with the lengths of the interface's subnets",
	      elects_are("both", &f, GROUP V4_ADDR "}," V6_ADDRS "}",
			 "/eth0/5/ipv4 v3 [00:00:5e:00:01:05 10.0.2.1/24]\n"
			 "/eth0/5/ipv6 v3 over ipv6 [00:00:5e:00:02:05 fe80::5/64,2001:db8:2::1/64]\n"));
	check("a length of its own and an address in no subnet",
	      elects_are("lengths", &f,
			 GROUP "\"ipv4\":{\"version\":\"2\",\"address\":[{\"ip\":\"10.0.2.1\","
			       "\"prefix-length\":32},{\"ip\":\"192.0.2.1\"}]}}",
			 "/eth0/5/ipv4 v2 [00:00:5e:00:01:05 10.0.2.1/32,192.0.2.1/32]\n"));
	check("ipv4 over ipv6 with two MACs advertises from the ipv6 one",
	      elects_are("two devices", &f, GROUP V4_ADDR ",\"advertisement-family\":\"ipv6\"}}",
			 "/eth0/5/ipv6 v3 over ipv6 [00:00:5e:00:02:05] [00:00:5e:00:01:05 10.0.2.1/24]\n"));
	check("ipv4 over ipv6 with one MAC has one device",
	      elects_are("one device", &f,
			 GROUP V4_ADDR
			 ",\"advertisement-family\":\"ipv6\",\"mac\":\"ipv6\"}," V6_ADDRS "}",
			 "/eth0/5/ipv6 v3 over ipv6 [00:00:5e:00:02:05 fe80::5/64,2001:db8:2::1/64,10.0.2.1/24]\n"));
	check("the broadcast address of the interface's subnet waits",
	      elects_are("broadcast", &f, GROUP "\"ipv4\":{\"address\":[{\"ip\":\"10.0.2.255\"}]}}",
			 "/eth0/5/ipv4 v3 [00:00:5e:00:01:05 10.0.2.255/24]: 10.0.2.255 is the broadcast address of 10.0.2.0/24, no host can have it as its gateway\n"));
	check("an address of the interface itself waits",
	      elects_are("own", &f, GROUP "\"ipv4\":{\"address\":[{\"ip\":\"10.0.2.2\"}]}}",
			 "/eth0/5/ipv4 v3 [00:00:5e:00:01:05 10.0.2.2/24]: eth0 itself has address 10.0.2.2\n"));

	dev = facts_dev(&f, "mv0", &mac4);
	dev->vrf = 8;
	check("a device of the operator in another VRF waits",
	      elects_are("VRF", &f, GROUP V4_ADDR "}}",
			 "/eth0/5/ipv4 v3 [00:00:5e:00:01:05 10.0.2.1/24]: mv0 is not in the VRF of eth0\n"));
	dev->vrf = f.on.vrf;
	dev->up = false;
	check("a device of the operator that is down waits",
	      elects_are("down", &f, GROUP V4_ADDR "}}",
			 "/eth0/5/ipv4 v3 [00:00:5e:00:01:05 10.0.2.1/24]: mv0 is administratively down\n"));
	(void)facts_dev(&f, "mv1", &mac4);
	check("of two devices with the MAC the one that is up counts",
	      elects_are("two", &f, GROUP V4_ADDR "}}",
			 "/eth0/5/ipv4 v3 [00:00:5e:00:01:05 10.0.2.1/24]\n"));

	facts_init(&f);
	f.on.there = f.on.up = false;
	check("an interface that is not there waits",
	      elects_are("no interface", &f, GROUP V4_ADDR "}}",
			 "/eth0/5/ipv4 v3 [00:00:5e:00:01:05 10.0.2.1/32]: there is no interface eth0\n"));
}

/* ---- every group with every state of its interface ---- */

enum clash { NO_CLASH, SAME_NUMBER, SAME_MAC, SAME_ADDRESS, CLASHES };
enum own4 { NO4, OTHER4, SELF4, ENDS4, OWN4S };	     /* the interface's IPv4 address */
enum own6 { NO6, OTHER6, TENTATIVE6, SELF6, OWN6S }; /* and its link-local one */
enum device { NO_DEV, MADE, GOOD, DOWN, ELSEWHERE, PRIVATE, DEVICES };

struct world {
	bool enabled, there, up, dev_of_6;
	enum clash clash;
	enum own4 own4;
	enum own6 own6;
	enum device device;
};

/* The group has 10.0.2.255, which ends 10.0.2.0/24 and not 10.0.2.0/23 */
#define ADDR4 "\"ipv4\":{\"address\":[{\"ip\":\"10.0.2.255\"}]"
#define LL    ",\"ipv6\":{\"link-local\":\"fe80::5\"}"
static const char *const shapes[] = {
	GROUP ADDR4 "}}",
	GROUP "\"ipv6\":{\"link-local\":\"fe80::5\"}}",
	GROUP ADDR4 "}" LL "}",
	GROUP ADDR4 ",\"advertisement-family\":\"ipv6\"}}",
	GROUP ADDR4 ",\"advertisement-family\":\"ipv6\"}" LL "}",
	GROUP ADDR4 ",\"advertisement-family\":\"ipv6\",\"mac\":\"ipv6\"}" LL "}",
};

static void world_facts(const struct world *w, const struct zvgrp *g, struct facts *f)
{
	/* a set with a number, a MAC and an address of its own, but for what clashes */
	struct vrrp_shape set = {
		.ipv4 = true,
		.ipv6 = true,
		.vrid = w->clash == SAME_NUMBER ? 5 : 9,
		.mac4 = { { 0x02, 0, 0, 0, 0x04, 0x09 } },
		.mac6 = { { 0x02, 0, 0, 0, 0x06, 0x09 } },
	};
	const struct ethaddr *mac = w->dev_of_6 ? &g->shape.mac6 : &g->shape.mac4;
	struct ipaddr addr;
	struct zvgrp_dev *dev;

	facts_init(f);
	f->on.there = w->there;
	f->on.up = w->up;
	if (w->own4 != NO4)
		facts_addr(f,
			   w->own4 == OTHER4  ? "10.0.2.2/23"
			   : w->own4 == SELF4 ? "10.0.2.255/23"
					      : "10.0.2.2/24",
			   true);
	if (w->own6 != NO6)
		facts_addr(f, w->own6 == SELF6 ? "fe80::5/64" : "fe80::2/64",
			   w->own6 != TENTATIVE6);
	if (w->device != NO_DEV) {
		dev = facts_dev(f, "mv0", mac);
		dev->made = w->device == MADE;
		dev->up = w->device != MADE && w->device != DOWN;
		dev->vrf += w->device == MADE || w->device == ELSEWHERE;
		dev->isolated = w->device == PRIVATE;
	}
	/* the two elections of a set never have one MAC */
	if (w->clash == SAME_MAC) {
		set.mac6 = g->shape.mac6;
		if (memcmp(&g->shape.mac4, &g->shape.mac6, ETH_ALEN))
			set.mac4 = g->shape.mac4;
	}
	f->on.n_sets = 1;
	vrrp_uses_add_shape(&f->uses, 0, "eth0", &set);
	if (w->clash == SAME_ADDRESS) {
		(void)str2ipaddr(g->shape.ipv4 ? "10.0.2.255" : "fe80::5", &addr);
		vrrp_uses_add_address(&f->uses, 0, "eth0", &addr);
	}
}

/* Why the election waits: a part of the text, NULL: it runs */
static const char *world_reason(const struct world *w, const struct zvgrp *g, bool ipv6)
{
	const bool has4 = g->shape.ipv4 && (!ipv6 || g->shape.ipv4_over_ipv6);
	const bool has6 = g->shape.ipv6 && ipv6;
	const bool one_mac = !memcmp(&g->shape.mac4, &g->shape.mac6, ETH_ALEN);
	const bool its_dev = one_mac || (w->dev_of_6 ? ipv6 : has4);

	if (!w->enabled)
		return "admin-state disable";
	if (!w->there)
		return "there is no interface eth0";
	if (w->clash != NO_CLASH)
		return "on eth0 is that of the set gw of vpls web";
	if (!w->up)
		return "eth0 is administratively down";
	/* the MAC that it advertises from comes first */
	if (has6 && w->own6 == SELF6)
		return "eth0 itself has address fe80::5";
	if (has4 && one_mac && w->own4 == ENDS4)
		return "the broadcast address of 10.0.2.0/24";
	if (has4 && one_mac && w->own4 == SELF4)
		return "eth0 itself has address 10.0.2.255";
	if (its_dev && ipv6 && (one_mac || w->dev_of_6)) {
		if (w->device == ELSEWHERE)
			return "mv0 is not in the VRF of eth0";
		if (w->device == PRIVATE)
			return "mv0 is a macvlan in mode private or source";
		if (w->device == DOWN)
			return "mv0 is administratively down";
	}
	if (has4 && w->own4 == ENDS4)
		return "the broadcast address of 10.0.2.0/24";
	if (has4 && w->own4 == SELF4)
		return "eth0 itself has address 10.0.2.255";
	if (its_dev && w->device == ELSEWHERE)
		return "mv0 is not in the VRF of eth0";
	if (its_dev && w->device == PRIVATE)
		return "mv0 is a macvlan in mode private or source";
	if (its_dev && w->device == DOWN)
		return "mv0 is administratively down";
	if (ipv6 && (w->own6 == NO6 || w->own6 == TENTATIVE6))
		return "eth0 has no IPv6 link-local";
	if (!ipv6 && w->own4 == NO4)
		return "eth0 has no IPv4 address";
	return NULL;
}

/* What is wrong with the elections of the group, NULL: nothing */
static const char *world_fault(const struct world *w, const struct zvgrp *g,
			       const struct zvgrp_elect *elects)
{
	const bool one = !g->shape.ipv4 || !g->shape.ipv6 || g->shape.ipv4_over_ipv6;
	const struct zvgrp_elect *e;
	size_t addrs = 0;

	if (darr_len(elects) != (one ? 1 : 2))
		return "the number of elections";
	darr_foreach_p (elects, e) {
		const char *reason = world_reason(w, g, e->ipv6);

		if (e->group != g)
			return "the group";
		if (e->able != !reason || e->able != !e->why[0])
			return "whether it runs";
		if (reason && !strstr(e->why, reason))
			return "the reason";
		if (memcmp(&e->leg[0].mac, e->ipv6 ? &g->shape.mac6 : &g->shape.mac4, ETH_ALEN))
			return "the MAC that it advertises from";
		for (uint8_t l = 0; l < e->n; l++) {
			const struct prefix *p;

			addrs += darr_len(e->leg[l].addrs);
			darr_foreach_p (e->leg[l].addrs, p) {
				if (memcmp(&e->leg[l].mac,
					   p->family == AF_INET ? &g->shape.mac4 : &g->shape.mac6,
					   ETH_ALEN))
					return "the MAC of an address";
				if (!p->prefixlen)
					return "the length of an address";
			}
		}
	}
	if (addrs != darr_len(g->addrs4) + darr_len(g->addrs6))
		return "an address that is lost or there twice";
	return NULL;
}

static void worlds(void)
{
	unsigned int seen = 0, runs = 0, wrong = 0;

	for (size_t s = 0; s < array_size(shapes); s++) {
		struct zvgrp *g = groups_of(shapes[s]);

		if (darr_len(g) != 1) {
			wrong++;
			continue;
		}

		for (unsigned int i = 0; i < 16U * CLASHES * OWN4S * OWN6S * DEVICES; i++) {
			unsigned int rest = i / 16;
			struct world w = {
				.enabled = i & 1,
				.there = i & 2,
				.up = i & 4,
				.dev_of_6 = i & 8,
				.clash = rest % CLASHES,
				.own4 = rest / CLASHES % OWN4S,
				.own6 = rest / CLASHES / OWN4S % OWN6S,
				.device = rest / CLASHES / OWN4S / OWN6S,
			};
			struct zvgrp_elect *elects;
			struct facts f;
			const char *fault;
			char *text;

			g[0].enabled = w.enabled;
			world_facts(&w, g, &f);
			elects = decide(&f, g);
			fault = world_fault(&w, g, elects);
			seen++;
			for (size_t e = 0; e < darr_len(elects); e++)
				runs += elects[e].able;
			if (fault && !wrong++) {
				text = elects_text(elects);
				printf("  shape %zu, state %u: %s\n%s", s, i, fault, text ?: "");
				darr_free(text);
			}
			zvgrp_elects_free(elects);
			darr_free(f.uses);
		}
		zvgrp_free(g);
	}
	printf("%u states, %u elections run, %u wrong\n", seen, runs, wrong);
	check("every group in every state of its interface", runs && !wrong);
}

/* ---- the state of a device ---- */

static bool schema_has(const char *state)
{
	static const char path[] = "/frr-vrrp:vrrp/group/ipv4/device/state";
	const struct lysc_node *leaf = lys_find_path(ly_native_ctx, NULL, path, 1);
	const struct lysc_type_enum *type;
	LYA_COUNT_T i;

	if (!leaf || leaf->nodetype != LYS_LEAF)
		return false;
	type = (const struct lysc_type_enum *)((const struct lysc_node_leaf *)leaf)->type;
	for (i = 0; type->basetype == LY_TYPE_ENUM && i < LYA_COUNT(type->enums); i++)
		if (strmatch(type->enums[i].name, state))
			return true;
	return false;
}

static void device_states(void)
{
	/* one row for each state of the device, one word for each of whose it is */
	static const struct {
		struct zvgrp_shown shown;
		const char *runs, *waits, *nobodys;
	} rows[] = {
		{ { .there = false }, "preparing", "waiting", "none" },
		{ { .there = true }, "preparing", "preparing", "leaving" },
		{ { .there = true, .held = true }, "preparing", "preparing", "leaving" },
		{ { .there = true, .up = true, .held = true }, "held", "held", "leaving" },
		{ { .there = true, .up = true }, "not-held", "not-held", "not-held" },
		{ { .there = true, .up = true, .whole = true }, "not-held", "not-held", "not-held" },
		{ { .there = true, .up = true, .held = true, .serves = true },
		  "preparing",
		  "preparing",
		  "leaving" },
		{ { .there = true, .up = true, .serves = true }, "not-held", "not-held", "not-held" },
		{ { .there = true, .up = true, .whole = true, .serves = true },
		  "serving",
		  "not-held",
		  "not-held" },
	};
	const struct zvgrp_elect runs = { .able = true }, waits = { .why = "a reason" };
	bool good = true;

	for (size_t i = 0; i < array_size(rows); i++) {
		const struct {
			const char *is, *want;
		} words[] = {
			{ zvgrp_device_state(&runs, &rows[i].shown), rows[i].runs },
			{ zvgrp_device_state(&waits, &rows[i].shown), rows[i].waits },
			{ zvgrp_device_state(NULL, &rows[i].shown), rows[i].nobodys },
		};

		for (size_t w = 0; w < array_size(words); w++) {
			if (strmatch(words[w].is, words[w].want) && schema_has(words[w].is))
				continue;
			printf("  row %zu, %zu: %s and not %s\n", i, w, words[w].is, words[w].want);
			good = false;
		}
	}
	check("the state of a device is a word of the schema", good);
}

/* A group that waits for a set is in the way of no other group */
static void neighbours(void)
{
	static const char json[] = GROUP V4_ADDR "}},{\"interface\":\"eth0\",\"group-id\":6,"
						 "\"ipv4\":{\"address\":[{\"ip\":\"10.0.2.6\"}]}}";
	const struct vrrp_shape set = { .ipv4 = true, .vrid = 5 };
	struct facts f;

	facts_init(&f);
	facts_addr(&f, "10.0.2.2/24", true);
	f.on.n_sets = 1;
	vrrp_uses_add_shape(&f.uses, 0, "eth0", &set);
	check("one group waits for a set, the next one runs",
	      elects_are("two groups", &f, json,
			 "/eth0/5/ipv4 v3 [00:00:5e:00:01:05 10.0.2.1/24]: number 5 on eth0 is that of the set gw of vpls web\n"
			 "/eth0/6/ipv4 v3 [00:00:5e:00:01:06 10.0.2.6/24]\n"));
	darr_free(f.uses);
}

int main(int argc, char **argv)
{
	setvbuf(stdout, NULL, _IOLBF, 0);
	check("the module loads", vrrp_schema_load());
	ly_log_options(LY_LOSTORE);
	reads();
	decides();
	neighbours();
	device_states();
	worlds();
	yang_terminate();
	return failed;
}
