// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Settings of the kernel that are the operator's and can spoil what a virtual router does
 *
 * Copyright (c) 2027 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/typesafe.h"

#include "zebra/interface.h"
#include "zebra/zebra_dplane.h"
#include "zebra/zebra_errors.h"
#include "zebra/zebra_host_setting.h"
#include "zebra/zebra_ns.h"
#include "zebra/zebra_vown_wire.h"

static const char *const knobs[] = {
	[ZHOST_ARP_ANSWERS] = "arp_ignore",
	[ZHOST_RPF_STRICT] = "rp_filter",
};

/* ---- what a value means, and when that is news ---- */

/* For its own addresses alone with 1 and 2, for none with 8 */
static bool arp_answers(int value)
{
	return value != 1 && value != 2 && value != 8;
}

/* The kernel takes the higher one of the interface's and that of all */
static struct zhost_state judge(enum zhost_rule rule, int all, int own)
{
	const int value = MAX(all, own);
	struct zhost_state is = {};

	switch (rule) {
	case ZHOST_ARP_ANSWERS:
		if (!arp_answers(value))
			return is;
		/* without a value the interface needs one, any other has to come down */
		is.of_all = all > 0 && arp_answers(all);
		is.of_own = value <= 0 || (own > 0 && arp_answers(own));
		break;
	case ZHOST_RPF_STRICT:
		/* 2 for the interface is enough, whichever has the 1 */
		is.of_own = value == 1 && own == 1;
		is.of_all = value == 1 && own != 1;
		break;
	}
	is.all = is.of_all ? all : 0;
	is.own = is.of_own ? own : 0;
	return is;
}

bool zhost_bad(const struct zhost_state *s)
{
	return s->of_all || s->of_own;
}

enum zhost_news zhost_step(struct zhost_state *s, enum zhost_rule rule, int error, int all, int own)
{
	const struct zhost_state was = *s;

	if (error)
		return ZHOST_NO_NEWS;
	*s = judge(rule, all, own);
	if (!zhost_bad(s))
		return zhost_bad(&was) ? ZHOST_GOOD : ZHOST_NO_NEWS;
	return was.of_all == s->of_all && was.of_own == s->of_own && was.all == s->all &&
			       was.own == s->own
		       ? ZHOST_NO_NEWS
		       : ZHOST_BAD;
}

void zhost_text(const struct zhost_state *s, enum zhost_rule rule, const char *ifname, char *buf,
		size_t len)
{
	const char *const of = s->of_own ? ifname : "all";
	const int value = s->of_own ? s->own : s->all;

	switch (rule) {
	case ZHOST_ARP_ANSWERS:
		if (s->of_all && s->of_own)
			snprintfrr(buf, len,
				   "%s answers ARP with its own MAC for the addresses of other interfaces too: net.ipv4.conf.all.arp_ignore is %d and net.ipv4.conf.%s.arp_ignore is %d, set both to 1",
				   ifname, s->all, ifname, s->own);
		else
			snprintfrr(buf, len,
				   "%s answers ARP with its own MAC for the addresses of other interfaces too: net.ipv4.conf.%s.arp_ignore is %d, set it to 1",
				   ifname, of, value);
		break;
	case ZHOST_RPF_STRICT:
		snprintfrr(buf, len,
			   "%s drops IPv4 packets whose way back is another interface, such as those of a router that is reached over the L3VNI: net.ipv4.conf.%s.rp_filter is %d, set net.ipv4.conf.%s.rp_filter to 2",
			   ifname, of, value, ifname);
		break;
	}
}

/* ---- the interfaces that are looked at ---- */

PREDECL_RBTREE_UNIQ(zhost_items);

struct zhost_item {
	struct zhost_items_item item;
	ifindex_t parent;
	enum zhost_rule rule;
	ifindex_t ifindex;
	bool wanted; /* in this pass */
	struct zhost_state state;
};

static int item_cmp(const struct zhost_item *a, const struct zhost_item *b)
{
	return numcmp(a->parent, b->parent) ?: numcmp(a->rule, b->rule) ?:
	       numcmp(a->ifindex, b->ifindex);
}
DECLARE_RBTREE_UNIQ(zhost_items, struct zhost_item, item, item_cmp);
DEFINE_MTYPE_STATIC(ZEBRA, HOST_SETTING, "Zebra setting of the kernel");

static struct zhost_items_head items = INIT_RBTREE_UNIQ(items);

static void item_look(struct zhost_item *it)
{
	const struct interface *ifp = if_lookup_by_index_per_ns(zebra_ns_get(), it->ifindex);
	const char *const knob = knobs[it->rule];
	int error, all = 0, own = 0;
	char text[400];

	if (!ifp)
		return;
	error = zvown_sysctl_get("all", knob, &all) ?: zvown_sysctl_get(ifp->name, knob, &own);
	switch (zhost_step(&it->state, it->rule, error, all, own)) {
	case ZHOST_NO_NEWS:
		break;
	case ZHOST_BAD:
		zhost_text(&it->state, it->rule, ifp->name, text, sizeof(text));
		flog_warn(EC_ZEBRA_HOST_SETTING, "virtual router: %s", text);
		break;
	case ZHOST_GOOD:
		zlog_info("virtual router: %s of %s is no longer in the way", knob, ifp->name);
		break;
	}
}

/* The items of the parent and the rule, one behind the other. NULL: the first one */
static struct zhost_item *item_next(ifindex_t parent, enum zhost_rule rule, struct zhost_item *it)
{
	const struct zhost_item first = { .parent = parent, .rule = rule, .ifindex = 0 };

	it = it ? zhost_items_next(&items, it) : zhost_items_find_gteq(&items, &first);
	return it && it->parent == parent && it->rule == rule ? it : NULL;
}

void zhost_want(ifindex_t parent, ifindex_t ifindex, enum zhost_rule rule)
{
	const struct zhost_item key = { .parent = parent, .rule = rule, .ifindex = ifindex };
	struct zhost_item *it = zhost_items_find(&items, &key);

	if (!it) {
		it = XCALLOC(MTYPE_HOST_SETTING, sizeof(*it));
		it->parent = parent;
		it->rule = rule;
		it->ifindex = ifindex;
		zhost_items_add(&items, it);
		item_look(it);
	}
	it->wanted = true;
}

void zhost_wanted(void)
{
	struct zhost_item *it;

	frr_each_safe (zhost_items, &items, it) {
		if (!it->wanted) {
			zhost_items_del(&items, it);
			XFREE(MTYPE_HOST_SETTING, it);
			continue;
		}
		it->wanted = false;
	}
}

bool zhost_any(void)
{
	return zhost_items_count(&items) != 0;
}

void zhost_look(ifindex_t parent, enum zhost_rule rule)
{
	for (struct zhost_item *it = item_next(parent, rule, NULL); it;
	     it = item_next(parent, rule, it))
		item_look(it);
}

void zhost_rp_filter_told(ifindex_t ifindex)
{
	struct zhost_item *it;

	frr_each (zhost_items, &items, it)
		if (it->rule == ZHOST_RPF_STRICT &&
		    (ifindex == DPLANE_NETCONF_IFINDEX_ALL || ifindex == it->ifindex))
			item_look(it);
}

bool zhost_detail(ifindex_t parent, enum zhost_rule rule, char *buf, size_t len)
{
	/* room for the count of those that are left out */
	const size_t room = sizeof("; and 4294967295 more");
	unsigned int more = 0;
	char text[400];
	size_t n = 0;

	buf[0] = '\0';
	zhost_look(parent, rule);
	for (struct zhost_item *it = item_next(parent, rule, NULL); it;
	     it = item_next(parent, rule, it)) {
		const struct interface *ifp = if_lookup_by_index_per_ns(zebra_ns_get(),
									it->ifindex);

		if (!zhost_bad(&it->state) || !ifp)
			continue;
		zhost_text(&it->state, rule, ifp->name, text, sizeof(text));
		if (more || n + 2 + strlen(text) + room > len)
			more++;
		else
			n += snprintfrr(buf + n, len - n, "%s%s", n ? "; " : "", text);
	}
	if (more)
		snprintfrr(buf + n, len - n, "%s%u more", n ? "; and " : "", more);
	return buf[0] != '\0';
}

void zhost_gone(ifindex_t ifindex)
{
	struct zhost_item *it;

	frr_each_safe (zhost_items, &items, it)
		if (it->ifindex == ifindex || it->parent == ifindex) {
			zhost_items_del(&items, it);
			XFREE(MTYPE_HOST_SETTING, it);
		}
}

void zhost_fini(void)
{
	struct zhost_item *it;

	while ((it = zhost_items_pop(&items)))
		XFREE(MTYPE_HOST_SETTING, it);
}
