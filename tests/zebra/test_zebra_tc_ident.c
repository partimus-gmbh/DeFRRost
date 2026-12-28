// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * zebra's own tc filters: the table of their keys, the messages that put,
 * delete and look at them, and what is told of the answers. The kernel's
 * answers are recorded (test_zebra_tc_ident.h), nothing is sent.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <linux/gen_stats.h>
#include <linux/pkt_cls.h>
#include <linux/pkt_sched.h>
#include <linux/rtnetlink.h>
#include <linux/tc_act/tc_gact.h>
#include <linux/tc_act/tc_skbedit.h>

#include "lib/darr.h"
#include "lib/netlink_parser.h"
#include "lib/privs.h"

#include "zebra/tc_netlink.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_tc_ident.h"

#include "tests/zebra/test_zebra_tc_ident.h"

/* what zebra/main.c has for the rest of zebra */
struct zebra_privs_t zserv_privs;
uint32_t rt_table_main_id = RT_TABLE_MAIN;
uint32_t rcvbufsize = 128 * 1024;

void zebra_main_router_started(void)
{
}

void zebra_finalize(struct event *event)
{
	_exit(1);
}

#define INGRESS TC_FILTER_PARENT_CLSACT_INGRESS
#define EGRESS	TC_FILTER_PARENT_CLSACT_EGRESS
#define DEV	7

static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* every filter zebra can write but the accepts, with a VTEP of each family per index */
static struct zebra_tc_own *all;

static struct ipaddr vtep(bool v6, uint8_t i)
{
	struct ipaddr a = { .ipa_type = v6 ? IPADDR_V6 : IPADDR_V4 };

	if (v6) {
		a.ipaddr_v6.s6_addr[0] = 0xfd;
		a.ipaddr_v6.s6_addr[15] = i;
	} else
		a.ipaddr_v4.s_addr = htonl(0x0a000100 | i);
	return a;
}

static void make_all(void)
{
	static const enum zebra_tc_row plain[] = {
		ZEBRA_TC_ROW_MARKER,
		ZEBRA_TC_ROW_JUMP,
		ZEBRA_TC_ROW_JUMP_MISS,
		ZEBRA_TC_ROW_NON_DF_DROP,
		ZEBRA_TC_ROW_CLEAR,
		ZEBRA_TC_ROW_OVERLAY_TAGGED_DROP,
		ZEBRA_TC_ROW_TAGGED_DROP,
		ZEBRA_TC_ROW_ALL_DROP,
		ZEBRA_TC_ROW_LACP_OUT_OF_SYNC,
		ZEBRA_TC_ROW_LACP_SHORT_TIMEOUT,
	};
	struct zebra_tc_own own;

	for (size_t i = 0; i < array_size(plain); i++)
		for (int hook = INGRESS; hook <= EGRESS; hook++)
			if (zebra_tc_own_make(&own, plain[i], hook, 0, NULL))
				*darr_append(all) = own;
	for (int i = 1; i <= ZEBRA_TC_INDEX_MAX; i++) {
		struct ipaddr v4 = vtep(false, i), v6 = vtep(true, i);

		assert(zebra_tc_own_make(&own, ZEBRA_TC_ROW_PEER_MARKER, INGRESS, i, &v4));
		*darr_append(all) = own;
		assert(zebra_tc_own_make(&own, ZEBRA_TC_ROW_PEER_MARKER, INGRESS, i, &v6));
		*darr_append(all) = own;
		assert(zebra_tc_own_make(&own, ZEBRA_TC_ROW_BIAS_DROP, EGRESS, i, NULL));
		*darr_append(all) = own;
	}
}

static bool same_key(const struct zebra_tc_key *a, const struct zebra_tc_key *b)
{
	return a->parent == b->parent && a->chain == b->chain && a->pref == b->pref &&
	       a->protocol == b->protocol && a->handle == b->handle;
}

static enum zebra_tc_row row_at(struct zebra_tc_key key, enum zebra_tc_kind kind)
{
	enum tc_filter_parent hook;

	return zebra_tc_row_of(&key, kind, false, &hook).row;
}

static void test_table(void)
{
	bool ok = darr_len(all) == 13 + 3 * ZEBRA_TC_INDEX_MAX;
	struct ipaddr v4 = vtep(false, 1), none = {};
	enum tc_filter_parent hook;
	struct zebra_tc_row_id id;
	struct zebra_tc_own own, *f;

	darr_foreach_p (all, f) {
		id = zebra_tc_row_of(&f->key, f->kind, false, &hook);
		ok &= id.row != ZEBRA_TC_ROW_NONE && hook == f->key.parent;
		ok &= !!id.index ==
		      (id.row == ZEBRA_TC_ROW_PEER_MARKER || id.row == ZEBRA_TC_ROW_BIAS_DROP);
		ok &= zebra_tc_own_make(&own, id.row, hook, id.index,
					id.row == ZEBRA_TC_ROW_PEER_MARKER ? &f->content.tunnel_src
									   : NULL) &&
		      !memcmp(&own, f, sizeof(own));
	}
	check("table: every filter zebra makes is found again by its key and kind, with its index",
	      ok);

	ok = true;
	for (uint i = 0; i < darr_len(all); i++) {
		for (uint j = 0; j < i; j++)
			ok &= !same_key(&all[i].key, &all[j].key);
		ok &= all[i].key.pref >= ZEBRA_TC_MH_PREF_MIN &&
		      all[i].key.pref <= ZEBRA_TC_MH_PREF_MAX;
	}
	check("table: no two filters have one key, and none has the key of a gateway drop", ok);

	ok = !zebra_tc_own_make(&own, ZEBRA_TC_ROW_PEER_MARKER, INGRESS, 0, &v4) &&
	     !zebra_tc_own_make(&own, ZEBRA_TC_ROW_PEER_MARKER, INGRESS, 128, &v4) &&
	     !zebra_tc_own_make(&own, ZEBRA_TC_ROW_PEER_MARKER, INGRESS, 1, NULL) &&
	     !zebra_tc_own_make(&own, ZEBRA_TC_ROW_PEER_MARKER, INGRESS, 1, &none) &&
	     !zebra_tc_own_make(&own, ZEBRA_TC_ROW_PEER_MARKER, EGRESS, 1, &v4) &&
	     !zebra_tc_own_make(&own, ZEBRA_TC_ROW_BIAS_DROP, EGRESS, 0, NULL) &&
	     !zebra_tc_own_make(&own, ZEBRA_TC_ROW_BIAS_DROP, INGRESS, 1, NULL) &&
	     !zebra_tc_own_make(&own, ZEBRA_TC_ROW_MARKER, INGRESS, 1, NULL) &&
	     !zebra_tc_own_make(&own, ZEBRA_TC_ROW_MARKER, TC_FILTER_PARENT_OTHER, 0, NULL) &&
	     !zebra_tc_own_make(&own, ZEBRA_TC_ROW_SVC_DROP, INGRESS, 0, NULL) &&
	     !zebra_tc_own_make(&own, ZEBRA_TC_ROW_NONE, INGRESS, 0, NULL);
	check("table: no filter without a VTEP of the family, an index in range and the right hook",
	      ok);

	ok = true;
	darr_foreach_p (all, f) {
		struct zebra_tc_key k = f->key;

		k.chain++;
		ok &= !row_at(k, f->kind);
		k = f->key;
		k.pref += 100;
		ok &= !row_at(k, f->kind);
		k = f->key;
		k.protocol = ETH_P_IP;
		ok &= !row_at(k, f->kind);
		k.protocol = 0;
		ok &= !row_at(k, f->kind);
		k = f->key;
		ok &= !row_at(k, ZEBRA_TC_KIND_OTHER) &&
		      !row_at(k, f->kind == ZEBRA_TC_KIND_FW ? ZEBRA_TC_KIND_FLOWER
							     : ZEBRA_TC_KIND_FW);
		k.parent = TC_FILTER_PARENT_OTHER;
		ok &= !row_at(k, f->kind);
		k = f->key;
		k.handle += 0x800;
		ok &= !row_at(k, f->kind);
		k.handle = 0;
		ok &= !row_at(k, f->kind);
	}
	check("table: another chain, preference, protocol, kind or handle is somebody else's", ok);

	ok = true;
	darr_foreach_p (all, f) {
		id = zebra_tc_row_of(&f->key, f->kind, false, &hook);
		for (int at = INGRESS; at <= EGRESS; at++) {
			struct zebra_tc_key k = f->key;
			struct zebra_tc_row_id one;

			k.parent = at;
			one = zebra_tc_row_of(&k, f->kind, true, &hook);
			ok &= one.row == id.row && one.index == id.index;
			/* some have a row at each hook, one place holds one */
			ok &= hook == (id.row == ZEBRA_TC_ROW_CLEAR ||
						       id.row == ZEBRA_TC_ROW_TAGGED_DROP ||
						       id.row == ZEBRA_TC_ROW_ALL_DROP
					       ? INGRESS
					       : f->key.parent);
		}
	}
	check("table: a plain ingress qdisc holds the rows of both hooks, each told with its own",
	      ok);
}

/* ---- messages ---- */

static union {
	struct nlmsghdr n;
	char data[4096];
} buf;

static const struct rtattr *attr_of(const struct nlmsghdr *n, int type)
{
	const struct tcmsg *t = NLMSG_DATA(n);
	struct rtattr *rta = TCA_RTA(t);
	int len = TCA_PAYLOAD(n);

	for (; RTA_OK(rta, len); rta = RTA_NEXT(rta, len))
		if ((rta->rta_type & NLA_TYPE_MASK) == type)
			return rta;
	return NULL;
}

static void test_requests(void)
{
	bool ok = true, small = true;
	struct zebra_tc_own *f;

	darr_foreach_p (all, f) {
		size_t (*const encode[])(const struct zebra_tc_own *, ifindex_t, void *,
					 size_t) = { netlink_tc_own_put, netlink_tc_own_delete };
		const char *kind = f->kind == ZEBRA_TC_KIND_FW ? "fw" : "flower";

		for (size_t i = 0; i < array_size(encode); i++) {
			const struct tcmsg *t = NLMSG_DATA(&buf.n);
			size_t len = encode[i](f, DEV, &buf, sizeof(buf));
			const struct rtattr *k = attr_of(&buf.n, TCA_KIND);
			const struct rtattr *c = attr_of(&buf.n, TCA_CHAIN);

			ok &= len && len == NLMSG_ALIGN(buf.n.nlmsg_len) && k && c &&
			      !strcmp(RTA_DATA(k), kind) &&
			      *(uint32_t *)RTA_DATA(c) == f->key.chain;
			ok &= t->tcm_ifindex == DEV && t->tcm_handle == f->key.handle &&
			      t->tcm_handle && t->tcm_info >> 16 == f->key.pref &&
			      (t->tcm_info & 0xffff) == htons(f->key.protocol) &&
			      t->tcm_parent == (f->key.parent == INGRESS ? 0xfffffff2 : 0xfffffff3);
			ok &= buf.n.nlmsg_type == (i ? RTM_DELTFILTER : RTM_NEWTFILTER) &&
			      buf.n.nlmsg_flags ==
				      (i ? NLM_F_REQUEST
					 : NLM_F_REQUEST | NLM_F_CREATE | NLM_F_EXCL) &&
			      !!attr_of(&buf.n, TCA_OPTIONS) == !i;
			for (size_t size = 0; size < len; size++)
				small &= !encode[i](f, DEV, &buf, size);
			small &= encode[i](f, DEV, &buf, len) == len;
		}
	}
	check("requests: each names the chain and the kind, and no key with a 0", ok);
	check("requests: a buffer that is too small gives no message, whatever its size", small);
}

/* ---- answers ---- */

static struct zebra_tc_look look;
static struct tc_look_read rd;

static void look_begin(enum zebra_tc_place place, ifindex_t ifindex)
{
	zebra_tc_look_fini(&look);
	memset(&look, 0, sizeof(look));
	memset(&rd, 0, sizeof(rd));
	look.ifindex = ifindex;
	look.place = place;
	rd.look = &look;
}

/* The key for flooded frames in buf becomes the one for the others. */
static bool miss_asks_not(struct nlmsghdr *h)
{
	struct rtattr *opts = TCA_RTA(NLMSG_DATA(h)), *a;
	int len = TCA_PAYLOAD(h);

	while ((opts->rta_type & NLA_TYPE_MASK) != TCA_OPTIONS)
		opts = RTA_NEXT(opts, len);
	len = RTA_PAYLOAD(opts);
	for (a = RTA_DATA(opts); RTA_OK(a, len); a = RTA_NEXT(a, len))
		if (a->rta_type == TCA_FLOWER_L2_MISS) {
			*(uint8_t *)RTA_DATA(a) = 0;
			return true;
		}
	return false;
}

/* Take the attribute out of the options of the filter in buf. */
static void options_without(uint16_t type)
{
	struct rtattr *opts = TCA_RTA(NLMSG_DATA(&buf.n)), *a;
	int len = TCA_PAYLOAD(&buf.n);
	char *end = (char *)&buf.n + buf.n.nlmsg_len;
	size_t size;

	while ((opts->rta_type & NLA_TYPE_MASK) != TCA_OPTIONS)
		opts = RTA_NEXT(opts, len);
	len = RTA_PAYLOAD(opts);
	for (a = RTA_DATA(opts); RTA_OK(a, len); a = RTA_NEXT(a, len)) {
		if (a->rta_type != type)
			continue;
		size = RTA_ALIGN(a->rta_len);
		memmove(a, (char *)a + size, end - (char *)a - size);
		opts->rta_len -= size;
		buf.n.nlmsg_len -= size;
		return;
	}
}

/*
 * The put in buf as the kernel tells the filter: the same attributes, but for
 * the type of the tag of a VLAN match (test_zebra_tc_kernel.c).
 */
static struct nlmsghdr *told(const struct zebra_tc_own *f)
{
	assert(netlink_tc_own_put(f, DEV, &buf, sizeof(buf)));
	if (f->content.match == ZEBRA_TC_MATCH_VLAN)
		options_without(TCA_FLOWER_KEY_ETH_TYPE);
	buf.n.nlmsg_flags = NLM_F_MULTI;
	return &buf.n;
}

/* The one filter of a message, as a look at its hook tells it. */
static const struct zebra_tc_seen *seen_of(struct nlmsghdr *h, enum tc_filter_parent hook)
{
	look_begin(ZEBRA_TC_PLACE_CLSACT, DEV);
	netlink_tc_look_hook(&rd, hook);
	netlink_tc_look_filter(h, 0, &rd);
	netlink_tc_look_hook_end(&rd);
	if (look.error || darr_len(look.own) + look.others_count != 1)
		return NULL;
	return darr_len(look.own) ? &look.own[0] : &look.others[0];
}

static enum zebra_tc_fit fit_of(const struct zebra_tc_own *want, const struct zebra_tc_own *is)
{
	const struct zebra_tc_seen *s = seen_of(told(is), is->key.parent);

	return s ? zebra_tc_fits(want, s) : ZEBRA_TC_FIT_OTHER;
}

static struct nlmsghdr *recorded(const char *hex, uint16_t type)
{
	size_t len = strlen(hex) / 2;

	memset(&buf, 0, sizeof(buf));
	for (size_t i = 0; i < len; i++)
		assert(sscanf(hex + 2 * i, "%2hhx", (unsigned char *)NLMSG_DATA(&buf.n) + i) == 1);
	buf.n.nlmsg_type = type;
	buf.n.nlmsg_len = NLMSG_LENGTH(len);
	return &buf.n;
}

static ifindex_t recorded_dev(const char *hex)
{
	return ((struct tcmsg *)NLMSG_DATA(recorded(hex, RTM_NEWTFILTER)))->tcm_ifindex;
}

static void look_recorded(enum tc_filter_parent hook, const char *const *msgs, size_t n)
{
	netlink_tc_look_hook(&rd, hook);
	for (size_t i = 0; i < n; i++)
		netlink_tc_look_filter(recorded(msgs[i], RTM_NEWTFILTER), 0, &rd);
	netlink_tc_look_hook_end(&rd);
}

static bool own_told(enum zebra_tc_row row, enum tc_filter_parent hook, uint8_t index,
		     const struct ipaddr *addr)
{
	struct zebra_tc_seen *s;
	struct zebra_tc_own own;

	assert(zebra_tc_own_make(&own, row, hook, index, addr));
	darr_foreach_p (look.own, s)
		if (s->id.row == row && s->id.index == index &&
		    zebra_tc_fits(&own, s) == ZEBRA_TC_FIT_RIGHT)
			return true;
	return false;
}

static void answers_own(void)
{
	struct zebra_tc_own *f, vlan, other;
	const struct zebra_tc_vlan_rows *rows;
	bool ok = true;

	darr_foreach_p (all, f) {
		ok &= fit_of(f, f) == ZEBRA_TC_FIT_RIGHT;
		ok &= darr_len(look.own) == 1 &&
		      look.own[0].marks == (f->content.act == ZEBRA_TC_ACT_MARK
						    ? ZEBRA_TC_MARKS_BYTE
						    : ZEBRA_TC_MARKS_NOT) &&
		      look.own[0].content.mark == f->content.mark;
	}
	check("answers: what zebra writes reads back as right", ok);

	vlan = (struct zebra_tc_own){
		.key = { EGRESS, 18, 17, ETH_P_8021Q, 0x60030065 },
		.kind = ZEBRA_TC_KIND_FLOWER,
		.content = { .match = ZEBRA_TC_MATCH_VLAN, .vid = 100, .act = ZEBRA_TC_ACT_DROP },
	};
	ok = fit_of(&vlan, &vlan) == ZEBRA_TC_FIT_RIGHT;
	other = vlan;
	other.content.vid = 101;
	ok &= fit_of(&vlan, &other) == ZEBRA_TC_FIT_OTHER;
	/* as the kernel tells a drop at the place of an accept */
	look_begin(ZEBRA_TC_PLACE_CLSACT, recorded_dev(told_egress[0]));
	look_recorded(EGRESS, told_egress, array_size(told_egress));
	rows = look.vlans ? &look.vlans[ZEBRA_TC_VLANS_OUT] : NULL;
	ok &= rows && zebra_tc_vlans_has(&rows->other, 100) && zebra_tc_vlans_none(&rows->right);
	check("answers: a VLAN match reads back with its ID", ok);

	/* the same key asks for what the bridge does not flood */
	assert(zebra_tc_own_make(&other, ZEBRA_TC_ROW_JUMP_MISS, EGRESS, 0, NULL));
	ok = fit_of(&other, &other) == ZEBRA_TC_FIT_RIGHT && miss_asks_not(told(&other)) &&
	     seen_of(&buf.n, EGRESS) &&
	     zebra_tc_fits(&other, seen_of(&buf.n, EGRESS)) == ZEBRA_TC_FIT_OTHER;
	check("answers: a filter for what is not flooded is another one", ok);

	ok = true;
	darr_foreach_p (all, f) {
		struct zebra_tc_content *c = &other.content;

		if (f->content.match == ZEBRA_TC_MATCH_TUNNEL_SRC) {
			other = *f;
			c->tunnel_src.ip.addrbytes[0] ^= 1;
			ok &= fit_of(f, &other) == ZEBRA_TC_FIT_OTHER;
		}
		if (f->kind == ZEBRA_TC_KIND_FW) {
			other = *f;
			c->fw_mask ^= 0x01000000;
			ok &= fit_of(f, &other) == ZEBRA_TC_FIT_OTHER;
		} else {
			other = *f;
			memset(&c->tunnel_src, 0, sizeof(c->tunnel_src));
			c->match = ZEBRA_TC_MATCH_MAC;
			ok &= fit_of(f, &other) == ZEBRA_TC_FIT_OTHER;
		}
		other = *f;
		if (c->act == ZEBRA_TC_ACT_MARK) {
			c->mark ^= 0x01000000;
			ok &= fit_of(f, &other) == ZEBRA_TC_FIT_OTHER;
			other = *f;
			c->mark_mask = UINT32_MAX;
			ok &= fit_of(f, &other) == ZEBRA_TC_FIT_OTHER;
			other = *f;
			c->act = ZEBRA_TC_ACT_DROP;
		} else if (c->act == ZEBRA_TC_ACT_EDIT) {
			c->edit_at++;
			ok &= fit_of(f, &other) == ZEBRA_TC_FIT_OTHER;
			/* the first byte of the next word */
			c->edit_at++;
			ok &= fit_of(f, &other) == ZEBRA_TC_FIT_OTHER;
			other = *f;
			c->edit ^= 0x08;
			c->edit_mask |= 0x08;
			ok &= fit_of(f, &other) == ZEBRA_TC_FIT_OTHER;
			other = *f;
			c->edit_mask |= 0x80;
			ok &= fit_of(f, &other) == ZEBRA_TC_FIT_OTHER;
			other = *f;
			c->act = ZEBRA_TC_ACT_DROP;
		} else if (c->act == ZEBRA_TC_ACT_JUMP) {
			c->chain++;
			ok &= fit_of(f, &other) == ZEBRA_TC_FIT_OTHER;
			c->act = ZEBRA_TC_ACT_DROP;
		} else {
			c->act = ZEBRA_TC_ACT_JUMP;
			c->chain = 5;
		}
		ok &= fit_of(f, &other) == ZEBRA_TC_FIT_OTHER;
		/* at zebra's key and of its kind it stays a filter of zebra's */
		ok &= darr_len(look.own) == 1;
	}
	check("answers: any change of one field is another content", ok);
}

static void answers_recorded(void)
{
	struct ipaddr v4, v6;
	bool ok;

	look_begin(ZEBRA_TC_PLACE_UNKNOWN, recorded_dev(told_clsact[0]));
	ok = !netlink_tc_look_place(recorded(told_clsact[0], RTM_NEWQDISC), 0, &rd) &&
	     look.place == ZEBRA_TC_PLACE_CLSACT && !look.shared_ingress && !look.shared_egress;
	look_recorded(INGRESS, told_ingress, array_size(told_ingress));
	look_recorded(EGRESS, told_egress, array_size(told_egress));
	str2ipaddr("10.0.1.1", &v4);
	str2ipaddr("fd00::1:2", &v6);
	ok &= !look.error && darr_len(look.own) == 8 &&
	      own_told(ZEBRA_TC_ROW_MARKER, INGRESS, 0, NULL) &&
	      own_told(ZEBRA_TC_ROW_PEER_MARKER, INGRESS, 1, &v4) &&
	      own_told(ZEBRA_TC_ROW_PEER_MARKER, INGRESS, 2, &v6) &&
	      own_told(ZEBRA_TC_ROW_CLEAR, INGRESS, 0, NULL) &&
	      own_told(ZEBRA_TC_ROW_JUMP, EGRESS, 0, NULL) &&
	      own_told(ZEBRA_TC_ROW_BIAS_DROP, EGRESS, 1, NULL) &&
	      own_told(ZEBRA_TC_ROW_NON_DF_DROP, EGRESS, 0, NULL);
	ok &= look.own[0].id.row == ZEBRA_TC_ROW_SVC_DROP &&
	      zebra_tc_svc_fits(&look.own[0]) == ZEBRA_TC_FIT_RIGHT;
	/* matchall for IPv4 */
	ok &= look.others_count == 1 && look.others[0].key.pref == 5 &&
	      look.others[0].key.protocol == ETH_P_IP && look.others[0].key.handle == 1 &&
	      look.others[0].marks == ZEBRA_TC_MARKS_NOT;
	check("answers: the recorded filters of a clsact are all told, zebra's as right", ok);

	look_begin(ZEBRA_TC_PLACE_UNKNOWN, recorded_dev(told_plain[0]));
	ok = !netlink_tc_look_place(recorded(told_plain[0], RTM_NEWQDISC), 0, &rd) &&
	     look.place == ZEBRA_TC_PLACE_INGRESS;
	look_recorded(INGRESS, told_plain_filters, array_size(told_plain_filters));
	check("answers: a filter for the egress on a plain ingress qdisc is told as the egress row",
	      !look.error && !look.others_count && darr_len(look.own) == 1 &&
		      look.own[0].key.parent == EGRESS &&
		      own_told(ZEBRA_TC_ROW_JUMP, EGRESS, 0, NULL));

	look_begin(ZEBRA_TC_PLACE_UNKNOWN, recorded_dev(told_shared[0]));
	ok &= !netlink_tc_look_place(recorded(told_shared[0], RTM_NEWQDISC), 0, &rd) &&
	      look.place == ZEBRA_TC_PLACE_CLSACT && look.shared_ingress && !look.shared_egress;
	check("answers: a plain ingress qdisc and a shared block are told from a clsact", ok);
}

/* A number of the type at the end of the nest that is last in the message. */
static void add_to(struct rtattr *const *nests, int n, int type)
{
	nl_attr_put32(&buf.n, sizeof(buf), type, 1);
	for (int i = 0; i < n; i++)
		nests[i]->rta_len = (char *)&buf + buf.n.nlmsg_len - (char *)nests[i];
}

static struct rtattr *find_in(struct rtattr *nest, int type)
{
	struct rtattr *rta = RTA_DATA(nest);
	int len = RTA_PAYLOAD(nest);

	for (; RTA_OK(rta, len); rta = RTA_NEXT(rta, len))
		if ((rta->rta_type & NLA_TYPE_MASK) == type)
			return rta;
	return NULL;
}

static void answers_odd(void)
{
	struct zebra_tc_own *f, own;
	const struct zebra_tc_seen *s;
	bool ok = true, cut = true;
	struct tcmsg *t = NLMSG_DATA(&buf.n);
	struct ethaddr group = { { 0x01, 0, 0x5e, 0, 0, 5 } }, zero = {};

	darr_foreach_p (all, f) {
		for (int depth = 0; depth <= 4; depth++) {
			struct rtattr *nests[4];

			told(f);
			nests[0] = (struct rtattr *)attr_of(&buf.n, TCA_OPTIONS);
			nests[1] = find_in(nests[0], f->kind == ZEBRA_TC_KIND_FW ? TCA_FW_ACT
										 : TCA_FLOWER_ACT);
			nests[2] = find_in(nests[1], 1);
			nests[3] = find_in(nests[2], TCA_ACT_OPTIONS);
			/* the list of actions has no attributes but its numbers */
			if (depth == 2)
				continue;
			add_to(nests, depth, 900);
			s = seen_of(&buf.n, f->key.parent);
			ok &= s && s->unknown && zebra_tc_fits(f, s) == ZEBRA_TC_FIT_AS_KNOWN;
		}
		if (f->key.handle & 0x70)
			continue;
		told(f);
		for (size_t len = buf.n.nlmsg_len - 1; len > NLMSG_HDRLEN; len--) {
			buf.n.nlmsg_len = len;
			s = seen_of(&buf.n, f->key.parent);
			cut &= !s || zebra_tc_fits(f, s) == ZEBRA_TC_FIT_OTHER;
		}
	}
	check("answers: an attribute nobody knows leaves a filter right as far as known", ok);
	check("answers: a message cut anywhere is an error or not zebra's content", cut);

	told(&all[0]);
	t->tcm_ifindex = DEV + 1;
	ok = !seen_of(&buf.n, all[0].key.parent) && look.error == EBADMSG;
	t->tcm_ifindex = TCM_IFINDEX_MAGIC_BLOCK;
	ok &= !seen_of(&buf.n, all[0].key.parent) && look.error == EBADMSG;
	told(&all[0]);
	ok &= !seen_of(&buf.n, all[0].key.parent == INGRESS ? EGRESS : INGRESS) &&
	      look.error == EBADMSG;
	told(&all[0])->nlmsg_type = RTM_DELTFILTER;
	ok &= !seen_of(&buf.n, all[0].key.parent) && look.error == EBADMSG;
	look_begin(ZEBRA_TC_PLACE_UNKNOWN, recorded_dev(told_clsact[0]) + 1);
	ok &= netlink_tc_look_place(recorded(told_clsact[0], RTM_NEWQDISC), 0, &rd) &&
	      look.error == EBADMSG && look.place == ZEBRA_TC_PLACE_UNKNOWN;
	/* what comes behind it does not make the look good again */
	look_begin(ZEBRA_TC_PLACE_CLSACT, DEV);
	netlink_tc_look_hook(&rd, all[0].key.parent);
	told(&all[0]);
	t->tcm_ifindex = DEV + 1;
	netlink_tc_look_filter(&buf.n, 0, &rd);
	netlink_tc_look_filter(told(&all[0]), 0, &rd);
	ok &= look.error == EBADMSG;
	check("answers: another device, hook or type of message is an error", ok);

	own = (struct zebra_tc_own){
		.key = { INGRESS, 0, ZEBRA_TC_SVC_PREF, TC_PROTOCOL_ALL, ZEBRA_TC_SVC_HANDLE_MIN },
		.kind = ZEBRA_TC_KIND_FLOWER,
		.content = { .match = ZEBRA_TC_MATCH_MAC,
			     .mac = { { 0, 0, 0x5e, 0, 1, 5 } },
			     .act = ZEBRA_TC_ACT_DROP },
	};
	s = seen_of(told(&own), INGRESS);
	ok = s && zebra_tc_svc_fits(s) == ZEBRA_TC_FIT_RIGHT;
	own.content.mac = group;
	s = seen_of(told(&own), INGRESS);
	ok &= s && s->id.row == ZEBRA_TC_ROW_SVC_DROP && !zebra_tc_svc_fits(s);
	own.content.mac = zero;
	s = seen_of(told(&own), INGRESS);
	ok &= s && !zebra_tc_svc_fits(s);
	own.content.mac.octet[5] = 5;
	own.content.act = ZEBRA_TC_ACT_JUMP;
	own.content.chain = 3;
	s = seen_of(told(&own), INGRESS);
	ok &= s && !zebra_tc_svc_fits(s);
	own.content.act = ZEBRA_TC_ACT_DROP;
	own.content.chain = 0;
	own.key.chain = 1;
	s = seen_of(told(&own), INGRESS);
	ok &= s && s->id.row == ZEBRA_TC_ROW_NONE && !zebra_tc_svc_fits(s);
	own.key.chain = 0;
	own.key.parent = EGRESS;
	s = seen_of(told(&own), EGRESS);
	ok &= s && s->id.row == ZEBRA_TC_ROW_NONE && !zebra_tc_svc_fits(s);
	check("answers: the drop of one unicast MAC is a gateway drop, of a group MAC not", ok);
}

/* What an action has counted, as the kernel tells it: 64 bits only where 32 are too few. */
static void counted_put(uint64_t frames)
{
	const uint32_t low = frames;
	uint8_t basic[sizeof(uint64_t) + sizeof(low)] = {};
	struct rtattr *stats = nl_attr_nest(&buf.n, sizeof(buf), TCA_ACT_STATS);

	memcpy(&basic[sizeof(uint64_t)], &low, sizeof(low));
	nl_attr_put(&buf.n, sizeof(buf), TCA_STATS_BASIC, basic, sizeof(basic));
	if (frames != low)
		nl_attr_put64(&buf.n, sizeof(buf), 8 /* TCA_STATS_PKT64 */, frames);
	nl_attr_nest_end(&buf.n, stats);
}

/* for the first action of actions(), 0: it tells of none */
static uint64_t counted;

/*
 * A filter of KIND with the actions, each skbedit with a mark of its own, or
 * gact with a jump when mask is 0.
 */
static struct nlmsghdr *actions(const char *kind, int act_type, const char *first,
				const uint32_t *masks, int n)
{
	struct tcmsg *t = NLMSG_DATA(&buf.n);
	struct rtattr *o, *l, *a, *p;
	struct tc_skbedit s = { .action = TC_ACT_UNSPEC };
	struct tc_gact g = { .action = TC_ACT_GOTO_CHAIN | 3 };

	memset(&buf, 0, sizeof(buf));
	buf.n.nlmsg_len = NLMSG_LENGTH(sizeof(*t));
	buf.n.nlmsg_type = RTM_NEWTFILTER;
	t->tcm_ifindex = DEV;
	t->tcm_parent = 0xfffffff2;
	t->tcm_handle = 1;
	t->tcm_info = 40u << 16 | htons(ETH_P_ALL);
	nl_attr_put(&buf.n, sizeof(buf), TCA_KIND, kind, strlen(kind) + 1);
	nl_attr_put32(&buf.n, sizeof(buf), TCA_CHAIN, 0);
	o = nl_attr_nest(&buf.n, sizeof(buf), TCA_OPTIONS);
	l = nl_attr_nest(&buf.n, sizeof(buf), act_type);
	for (int i = 0; i < n; i++) {
		const char *k = i || !first ? (masks[i] ? "skbedit" : "gact") : first;

		a = nl_attr_nest(&buf.n, sizeof(buf), i + 1);
		nl_attr_put(&buf.n, sizeof(buf), TCA_ACT_KIND, k, strlen(k) + 1);
		p = nl_attr_nest(&buf.n, sizeof(buf), TCA_ACT_OPTIONS);
		if (masks[i]) {
			nl_attr_put(&buf.n, sizeof(buf), TCA_SKBEDIT_PARMS, &s, sizeof(s));
			nl_attr_put32(&buf.n, sizeof(buf), TCA_SKBEDIT_MARK, 0x81000000 + i);
			if (masks[i] != UINT32_MAX)
				nl_attr_put32(&buf.n, sizeof(buf), TCA_SKBEDIT_MASK, masks[i]);
		} else
			nl_attr_put(&buf.n, sizeof(buf), TCA_GACT_PARMS, &g, sizeof(g));
		nl_attr_nest_end(&buf.n, p);
		if (counted && !i)
			counted_put(counted);
		nl_attr_nest_end(&buf.n, a);
	}
	nl_attr_nest_end(&buf.n, l);
	nl_attr_nest_end(&buf.n, o);
	return &buf.n;
}

static enum zebra_tc_marks marks_of(struct nlmsghdr *h)
{
	const struct zebra_tc_seen *s = seen_of(h, INGRESS);

	assert(s);
	return s->marks;
}

/* What is told of the mark, the masks being those of actions(). */
#define marks_told(kind, act, other, ...)                                                         \
	marks_of(actions(kind, act, other, (const uint32_t[]){ __VA_ARGS__ },                     \
			 array_size(((const uint32_t[]){ __VA_ARGS__ }))))

/*
 * What is told of a filter with several actions, the masks being those of
 * actions(): one that zebra does not write, with this mark under this mask.
 */
static bool several_told(const char *first, const uint32_t *masks, int n,
			 enum zebra_tc_marks marks, uint32_t mark, uint32_t mask)
{
	const struct zebra_tc_seen *s = seen_of(actions("flower", TCA_FLOWER_ACT, first, masks, n),
						INGRESS);

	return s && s->content.act == ZEBRA_TC_ACT_OTHER && !s->content.chain &&
	       s->marks == marks && s->content.mark == mark && s->content.mark_mask == mask;
}

static void test_counted(void)
{
	static const uint64_t frames[] = { 0, 1, UINT32_MAX, UINT32_MAX + UINT64_C(1),
					   UINT64_C(0x500000007) };
	const uint32_t mask = 0;
	bool ok = true;

	for (unsigned int i = 0; i < array_size(frames); i++) {
		const struct zebra_tc_seen *s;

		counted = frames[i];
		s = seen_of(actions("flower", TCA_FLOWER_ACT, NULL, &mask, 1), INGRESS);
		ok &= s && s->frames == frames[i];
	}
	counted = 0;
	check("answers: the frames an action counted, also more than 32 bits hold", ok);
}

static void test_marks_several(void)
{
	static const struct {
		const char *first;
		uint32_t masks[3];
		int n;
		enum zebra_tc_marks marks;
		uint32_t mark;
		uint32_t mask;
	} one[] = {
		{ NULL, { 0xff000000, 0 }, 2, ZEBRA_TC_MARKS_BYTE, 0x81000000, 0xff000000 },
		{ NULL, { 0, 0xff000000 }, 2, ZEBRA_TC_MARKS_BYTE, 0x81000001, 0xff000000 },
		{ NULL, { 0, 0xffff, 0 }, 3, ZEBRA_TC_MARKS_NOT, 0x81000001, 0xffff },
		{ NULL, { 0, 0 }, 2, ZEBRA_TC_MARKS_NOT, 0, 0 },
	}, more[] = {
		{ NULL, { 0xff000000, 0xffff }, 2, ZEBRA_TC_MARKS_UNREADABLE },
		{ NULL, { 0xffff, 0xff000000 }, 2, ZEBRA_TC_MARKS_UNREADABLE },
		{ NULL, { 0xff000000, 0xff000000 }, 2, ZEBRA_TC_MARKS_UNREADABLE },
		{ NULL, { 0xff000000, 0, 0xffff }, 3, ZEBRA_TC_MARKS_UNREADABLE },
		{ NULL, { 0xffff, 0xff0000, 0xff000000 }, 3, ZEBRA_TC_MARKS_UNREADABLE },
		{ "connmark", { 0, 0xff000000 }, 2, ZEBRA_TC_MARKS_UNREADABLE },
		{ "connmark", { 0, 0xffff }, 2, ZEBRA_TC_MARKS_UNREADABLE },
		{ NULL, { 0xffff, 0xff0000 }, 2, ZEBRA_TC_MARKS_NOT },
	};
	bool ok = true;

	for (size_t i = 0; i < array_size(one); i++)
		ok &= several_told(one[i].first, one[i].masks, one[i].n, one[i].marks, one[i].mark,
				   one[i].mask);
	check("marks: the one action that writes the mark is told beside others", ok);

	ok = true;
	for (size_t i = 0; i < array_size(more); i++)
		ok &= several_told(more[i].first, more[i].masks, more[i].n, more[i].marks, 0, 0);
	check("marks: a mark that two actions write is told as that of neither", ok);
}

static void test_marks(void)
{
	bool ok;

	ok = marks_told("flower", TCA_FLOWER_ACT, NULL, 0xff000000) == ZEBRA_TC_MARKS_BYTE &&
	     marks_told("flower", TCA_FLOWER_ACT, NULL, UINT32_MAX) == ZEBRA_TC_MARKS_BYTE &&
	     marks_told("flower", TCA_FLOWER_ACT, NULL, 0x0f000000) == ZEBRA_TC_MARKS_UNREADABLE &&
	     marks_told("flower", TCA_FLOWER_ACT, NULL, 0x80000001) == ZEBRA_TC_MARKS_UNREADABLE &&
	     marks_told("flower", TCA_FLOWER_ACT, NULL, 0x00ffffff) == ZEBRA_TC_MARKS_NOT &&
	     marks_told("matchall", TCA_MATCHALL_ACT, NULL, 0xff000000) == ZEBRA_TC_MARKS_BYTE &&
	     marks_told("u32", TCA_U32_ACT, NULL, 0xff000000) == ZEBRA_TC_MARKS_BYTE &&
	     marks_told("basic", TCA_BASIC_ACT, NULL, 0) == ZEBRA_TC_MARKS_NOT;
	check("marks: a mask of the whole byte, of a part of it and of none", ok);

	ok = marks_told("flower", TCA_FLOWER_ACT, "connmark", 0) == ZEBRA_TC_MARKS_UNREADABLE &&
	     marks_told("flower", TCA_FLOWER_ACT, "bpf", 0) == ZEBRA_TC_MARKS_UNREADABLE &&
	     marks_told("flower", TCA_FLOWER_ACT, "mirred", 0) == ZEBRA_TC_MARKS_NOT &&
	     marks_told("bpf", TCA_BPF_ACT, NULL, 0) == ZEBRA_TC_MARKS_UNREADABLE &&
	     marks_told("flower", TCA_FLOWER_ACT, NULL, 0, 0) == ZEBRA_TC_MARKS_NOT &&
	     marks_told("flower", TCA_FLOWER_ACT, NULL, 0, 0xff000000) == ZEBRA_TC_MARKS_BYTE &&
	     marks_told("flower", TCA_FLOWER_ACT, NULL, 0xff000000, 0xff000000) ==
		     ZEBRA_TC_MARKS_UNREADABLE &&
	     look.others[0].content.act == ZEBRA_TC_ACT_OTHER;
	check("marks: what cannot be read, two writes and a program are told as unreadable", ok);
}

static struct nlmsghdr *head_of(uint32_t chain, uint16_t pref, const char *kind, uint16_t protocol)
{
	struct tcmsg *t = NLMSG_DATA(&buf.n);

	memset(&buf, 0, sizeof(buf));
	buf.n.nlmsg_len = NLMSG_LENGTH(sizeof(*t));
	buf.n.nlmsg_type = RTM_NEWTFILTER;
	t->tcm_ifindex = DEV;
	t->tcm_parent = 0xfffffff3;
	t->tcm_info = (uint32_t)pref << 16 | htons(protocol);
	nl_attr_put(&buf.n, sizeof(buf), TCA_KIND, kind, strlen(kind) + 1);
	nl_attr_put32(&buf.n, sizeof(buf), TCA_CHAIN, chain);
	return &buf.n;
}

static struct nlmsghdr *head(uint32_t chain, uint16_t pref)
{
	return head_of(chain, pref, chain ? "fw" : "flower", ETH_P_ALL);
}

/*
 * A preference went and came back for another protocol or kind while the
 * kernel told its filters: the head is not that of the filter behind it.
 */
static void heads_of_another_group(void)
{
	static const struct {
		const char *kind;
		uint16_t protocol;
	} heads[] = { { "flower", ETH_P_IP }, { "fw", ETH_P_ALL } };
	struct zebra_tc_own jump;
	bool ok = true;

	zebra_tc_own_make(&jump, ZEBRA_TC_ROW_JUMP, EGRESS, 0, NULL);
	for (size_t i = 0; i < array_size(heads); i++)
		for (int behind = 0; behind < 2; behind++) {
			look_begin(ZEBRA_TC_PLACE_CLSACT, DEV);
			netlink_tc_look_hook(&rd, EGRESS);
			if (behind)
				netlink_tc_look_filter(told(&jump), 0, &rd);
			netlink_tc_look_filter(head_of(0, 20, heads[i].kind, heads[i].protocol), 0,
					       &rd);
			if (!behind)
				netlink_tc_look_filter(told(&jump), 0, &rd);
			netlink_tc_look_hook_end(&rd);
			ok &= !look.error && darr_len(look.own) == 1 && look.others_count == 1 &&
			      !look.others[0].key.handle &&
			      look.others[0].key.protocol == heads[i].protocol;
		}
	check("heads: one of another protocol or kind is none of the filter's", ok);
}

static void heads_and_others(void)
{
	struct zebra_tc_own bias, jump;
	bool ok;

	zebra_tc_own_make(&bias, ZEBRA_TC_ROW_BIAS_DROP, EGRESS, 1, NULL);
	zebra_tc_own_make(&jump, ZEBRA_TC_ROW_JUMP, EGRESS, 0, NULL);
	look_begin(ZEBRA_TC_PLACE_CLSACT, DEV);
	netlink_tc_look_hook(&rd, EGRESS);
	netlink_tc_look_filter(head(0, 20), 0, &rd);
	netlink_tc_look_filter(told(&jump), 0, &rd);
	/* another chain is another group, though the preference is the same */
	netlink_tc_look_filter(head(17, 20), 0, &rd);
	netlink_tc_look_filter(told(&bias), 0, &rd);
	netlink_tc_look_filter(head(17, 20), 0, &rd);
	netlink_tc_look_hook_end(&rd);
	ok = !look.error && darr_len(look.own) == 2 && !look.others_count;

	look_begin(ZEBRA_TC_PLACE_CLSACT, DEV);
	netlink_tc_look_hook(&rd, EGRESS);
	netlink_tc_look_filter(head(0, 20), 0, &rd);
	netlink_tc_look_filter(head(17, 20), 0, &rd);
	netlink_tc_look_filter(told(&bias), 0, &rd);
	netlink_tc_look_filter(head(17, 21), 0, &rd);
	netlink_tc_look_hook_end(&rd);
	ok &= !look.error && darr_len(look.own) == 1 && look.others_count == 2 &&
	      !look.others[0].key.chain && look.others[0].key.pref == 20 &&
	      !look.others[0].key.handle && look.others[1].key.pref == 21;
	/* the end is one end, and the next hook starts anew */
	netlink_tc_look_hook_end(&rd);
	netlink_tc_look_hook(&rd, INGRESS);
	netlink_tc_look_hook_end(&rd);
	ok &= look.others_count == 2;
	check("heads: one before its filters is none, one alone is somebody else's filter", ok);

	look_begin(ZEBRA_TC_PLACE_CLSACT, DEV);
	netlink_tc_look_hook(&rd, INGRESS);
	for (int i = 0; i < 40; i++) {
		struct nlmsghdr *h = actions("matchall", TCA_MATCHALL_ACT, NULL,
					     i % 4 ? (const uint32_t[]){ 0 }
						   : (const uint32_t[]){ 0xff000000 },
					     1);

		((struct tcmsg *)NLMSG_DATA(h))->tcm_info = (uint32_t)(100 + i) << 16;
		netlink_tc_look_filter(h, 0, &rd);
	}
	netlink_tc_look_hook_end(&rd);
	ok = !look.error && look.others_count == 40 && look.others_marking == 6 &&
	     look.others[15].key.pref == 115 && look.others[12].marks == ZEBRA_TC_MARKS_BYTE;
	check("others: the first 16 are told, the rest counted with those that can mark", ok);
}

/* the accepts, at each place they have */
static const struct {
	enum zebra_tc_row row;
	enum tc_filter_parent hook;
	enum zebra_tc_vlan_place place;
} accepts[] = {
	{ ZEBRA_TC_ROW_ACCEPT, INGRESS, ZEBRA_TC_VLANS_IN },
	{ ZEBRA_TC_ROW_ACCEPT, EGRESS, ZEBRA_TC_VLANS_OUT },
	{ ZEBRA_TC_ROW_OVERLAY_ACCEPT, EGRESS, ZEBRA_TC_VLANS_CHAIN },
};

/* The VLANs of a, and no other, are in vlans. */
static bool vlans_are(const struct zebra_tc_vlans *vlans, const vlanid_t *a, size_t n)
{
	unsigned int found = 0, in = 0;

	for (unsigned int vid = 0; vid <= VLANID_MAX; vid++)
		in += zebra_tc_vlans_has(vlans, vid);
	for (size_t i = 0; i < n; i++)
		found += zebra_tc_vlans_has(vlans, a[i]);
	return in == n && found == n;
}

/* Take a filter into the look that is there. */
static void look_more(const struct zebra_tc_own *f)
{
	rd.hook = f->key.parent;
	assert(!netlink_tc_look_filter(told(f), 0, &rd));
}

static void test_vlans(void)
{
	static const vlanid_t some[] = { 0, 1, 63, 64, 2047, 4094 };
	struct zebra_tc_own own, back, other;
	const struct zebra_tc_vlan_rows *rows;
	enum tc_filter_parent hook;
	struct zebra_tc_row_id id;
	bool ok = true;

	for (size_t a = 0; a < array_size(accepts); a++)
		for (vlanid_t vid = 0; vid < VLANID_MAX; vid++) {
			ok &= zebra_tc_own_make_vlan(&own, accepts[a].row, accepts[a].hook, vid);
			id = zebra_tc_row_of(&own.key, own.kind, false, &hook);
			ok &= id.row == accepts[a].row && id.vid == vid && !id.index &&
			      hook == accepts[a].hook &&
			      zebra_tc_own_make_vlan(&back, id.row, hook, id.vid) &&
			      !memcmp(&own, &back, sizeof(own));
			for (uint i = 0; i < 10; i++)
				ok &= !same_key(&own.key, &all[i].key);
		}
	check("vlans: every accept is found again by its key and kind, with its VLAN ID", ok);

	/* a drop is one filter, 4095 is no VLAN ID, and no mark arrives at the port */
	ok = !zebra_tc_own_make_vlan(&own, ZEBRA_TC_ROW_ACCEPT, INGRESS, VLANID_MAX) &&
	     !zebra_tc_own_make_vlan(&own, ZEBRA_TC_ROW_TAGGED_DROP, INGRESS, 0) &&
	     !zebra_tc_own_make_vlan(&own, ZEBRA_TC_ROW_OVERLAY_ACCEPT, INGRESS, 1) &&
	     !zebra_tc_own_make(&own, ZEBRA_TC_ROW_ACCEPT, INGRESS, 0, NULL) &&
	     !zebra_tc_own_make(&own, ZEBRA_TC_ROW_ACCEPT, INGRESS, 1, NULL);
	check("vlans: no accept without a VLAN ID in range and the right hook", ok);

	ok = true;
	for (size_t a = 0; a < array_size(accepts); a++) {
		look_begin(ZEBRA_TC_PLACE_CLSACT, DEV);
		for (size_t i = 0; i < array_size(some); i++) {
			zebra_tc_own_make_vlan(&own, accepts[a].row, accepts[a].hook, some[i]);
			look_more(&own);
		}
		ok &= !look.error && !darr_len(look.own) && !look.others_count && look.vlans;
		for (int p = 0; ok && p < ZEBRA_TC_VLANS_PLACES; p++) {
			bool here = p == (int)accepts[a].place;

			rows = &look.vlans[p];
			ok = vlans_are(&rows->right, some, here ? array_size(some) : 0) &&
			     zebra_tc_vlans_none(&rows->other) && !rows->unknown;
		}
	}
	check("vlans: what zebra writes reads back as right, in the set of its place", ok);

	ok = true;
	for (size_t a = 0; a < array_size(accepts); a++) {
		zebra_tc_own_make_vlan(&own, accepts[a].row, accepts[a].hook, 64);
		for (int change = 0; change < 4; change++) {
			other = own;
			if (change == 0)
				other.content.act = ZEBRA_TC_ACT_DROP;
			else if (change == 1)
				other.content.vid = 65;
			else if (change == 2) {
				other.content.act = ZEBRA_TC_ACT_MARK;
				other.content.mark_mask = ZEBRA_TC_MARK_FIELD;
			} else
				other.content.match = ZEBRA_TC_MATCH_ALL;
			look_begin(ZEBRA_TC_PLACE_CLSACT, DEV);
			look_more(&other);
			rows = &look.vlans[accepts[a].place];
			ok &= vlans_are(&rows->other, &(vlanid_t){ 64 }, 1) &&
			      zebra_tc_vlans_none(&rows->right);
			/* told twice, before the right one and behind it */
			look_more(&own);
			ok &= zebra_tc_vlans_none(&rows->right);
			look_begin(ZEBRA_TC_PLACE_CLSACT, DEV);
			look_more(&own);
			look_more(&other);
			rows = &look.vlans[accepts[a].place];
			ok &= vlans_are(&rows->other, &(vlanid_t){ 64 }, 1) &&
			      zebra_tc_vlans_none(&rows->right);
		}
	}
	check("vlans: an accept with another content is told apart, also when it is told twice",
	      ok);
}

static void test_clients(void)
{
	static const uint32_t prefs[] = { 0, 1, 15, 16, 17, 18, 19, 20, 22, 31, 32, 40, 65535 };
	static const uint32_t handles[] = { 0,		1,	    0x5e000000, 0x5fffffff,
					    0x60000000, 0x60000001, 0x60030001, 0x60040001,
					    0x60ffffff, 0x61000000 };
	static const uint16_t protocols[] = { 0, TC_PROTOCOL_ALL, ETH_P_IP, ETH_P_8021Q };
	bool ok = true;

	for (int parent = TC_FILTER_PARENT_ZEBRA_HTB; parent <= INGRESS; parent++)
		for (size_t p = 0; p < array_size(prefs); p++)
			for (size_t h = 0; h < array_size(handles); h++)
				for (size_t e = 0; e < array_size(protocols); e++) {
					struct tc_filter f = { .parent = parent,
							       .priority = prefs[p],
							       .handle = handles[h],
							       .protocol = protocols[e] };
					bool pref = prefs[p] >= 17 && prefs[p] <= 31;
					bool handle = handles[h] >> 24 == 0x60;
					bool at = parent == INGRESS;

					ok &= zebra_tc_mh_reserved(&f, false) ==
					      (at && (pref || handle));
					ok &= zebra_tc_mh_reserved(&f, true) ==
					      (at && (pref || !prefs[p]) &&
					       (handle || !handles[h]) && protocols[e] != ETH_P_IP);
				}
	/* each filter of zebra's at the one hook a client has */
	for (uint i = 0; i < darr_len(all); i++) {
		struct tc_filter f = { .parent = INGRESS,
				       .priority = all[i].key.pref,
				       .handle = all[i].key.handle,
				       .protocol = all[i].key.protocol };

		/* a client's requests are for chain 0 */
		if (all[i].key.chain)
			continue;
		ok &= zebra_tc_mh_reserved(&f, true) && zebra_tc_mh_reserved(&f, false);
		f.protocol = ETH_P_IP;
		ok &= !zebra_tc_mh_reserved(&f, true) && zebra_tc_mh_reserved(&f, false);
	}
	check("clients: an add is refused in the ranges, a delete where it can name a row", ok);
}

int main(void)
{
	make_all();
	test_table();
	test_requests();
	answers_own();
	answers_recorded();
	answers_odd();
	test_counted();
	test_marks();
	test_marks_several();
	heads_and_others();
	heads_of_another_group();
	test_vlans();
	test_clients();
	zebra_tc_look_fini(&look);
	darr_free(all);
	return failed;
}
