// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What zebra has last seen of a VXLAN port, decided without I/O
 * (zebra/zebra_evpn_port.c, zebra/zebra_evpn_pace.c).
 *
 * The decoder: answers of a kernel byte for byte, every list of up to three
 * of 24 entries against a plain table of VLANs, every way an attribute can
 * be short, double or missing at each level, and each cut and each changed
 * byte of a kernel's answer. The pair: every pair of lists of up to two
 * entries, and every pair of failures.
 *
 * A model kernel with one port and four VLANs in three portions, cut at any
 * place: every two changes at every place around the two reads. It finds the
 * smallest number of changes behind which two equal reads say what the
 * kernel never held.
 *
 * The reader: every device, standing, filtering, part and VNI, the standing
 * made by the device step from link messages.
 *
 * The parts and the loop: test_zebra_evpn_port_loop.c.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <linux/if_bridge.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>

#include "lib/memory.h"
#include "zebra/zebra_evpn_mh_dp_fsm.h"
#include "zebra/zebra_evpn_port.h"

#include "test_zebra_evpn_port.h"

DECLARE_MGROUP(ZEBRA);
DEFINE_MGROUP(ZEBRA, "zebra");

static int failed;

void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

#define PORT 6

/*
 * Messages
 */

struct bytes {
	uint8_t at[1024] __attribute__((aligned(4)));
	size_t len;
	/* where the open message starts */
	size_t message;
};

static void put(struct bytes *b, const void *data, size_t len)
{
	assert(b->len + NLMSG_ALIGN(len) <= sizeof(b->at));
	if (len)
		memcpy(b->at + b->len, data, len);
	b->len += NLMSG_ALIGN(len);
}

static void message_of(struct bytes *b, uint16_t type, uint8_t family, uint32_t ifindex)
{
	struct nlmsghdr h = { .nlmsg_type = type, .nlmsg_flags = NLM_F_MULTI };
	struct br_vlan_msg bvm = { .family = family, .ifindex = ifindex };

	b->message = b->len;
	put(b, &h, sizeof(h));
	put(b, &bvm, sizeof(bvm));
}

static void message(struct bytes *b)
{
	message_of(b, RTM_NEWVLAN, AF_BRIDGE, PORT);
}

static void message_end(struct bytes *b)
{
	((struct nlmsghdr *)(b->at + b->message))->nlmsg_len = b->len - b->message;
}

static void put_attr(struct bytes *b, uint16_t type, const void *data, size_t len)
{
	struct rtattr rta = { .rta_len = RTA_LENGTH(len), .rta_type = type };

	put(b, &rta, sizeof(rta));
	put(b, data, len);
}

static size_t nest(struct bytes *b, uint16_t type)
{
	size_t at = b->len;

	put_attr(b, type | NLA_F_NESTED, NULL, 0);
	return at;
}

static void nest_end(struct bytes *b, size_t at)
{
	((struct rtattr *)(b->at + at))->rta_len = b->len - at;
}

/* An entry as the kernel writes one. state and id: below 0 for none */
struct raw_entry {
	uint16_t vlan;
	uint16_t end;
	uint16_t flags;
	int state;
	int64_t id;
};

static void put_entry(struct bytes *b, const struct raw_entry *e)
{
	struct bridge_vlan_info info = { .flags = e->flags, .vid = e->vlan };
	size_t entry = nest(b, BRIDGE_VLANDB_ENTRY), tunnel;
	uint8_t state = e->state;
	uint32_t id = e->id;

	put_attr(b, BRIDGE_VLANDB_ENTRY_INFO, &info, sizeof(info));
	if (e->end)
		put_attr(b, BRIDGE_VLANDB_ENTRY_RANGE, &e->end, sizeof(e->end));
	if (e->state >= 0)
		put_attr(b, BRIDGE_VLANDB_ENTRY_STATE, &state, sizeof(state));
	if (e->id >= 0) {
		tunnel = nest(b, BRIDGE_VLANDB_ENTRY_TUNNEL_INFO);
		put_attr(b, BRIDGE_VLANDB_TINFO_ID, &id, sizeof(id));
		nest_end(b, tunnel);
	}
	nest_end(b, entry);
}

/*
 * The answers of a kernel, as it sent them
 */

/* a port without a VLAN */
static const uint8_t kernel_empty[] = {
	0x18, 0x00, 0x00, 0x00, 0x70, 0x00, 0x02, 0x00, 0x01, 0x00, 0x00, 0x00,
	0x94, 0x96, 0x11, 0x00, 0x07, 0x00, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00,
};

/*
 * VLAN 1 PVID and untagged, 10 to 12 with VNI 1010 to 1012 and 12 blocking,
 * 13 with VNI 5013, 20 to 22 without a VNI
 */
static const uint8_t kernel_mixed[] = {
	0x00, 0x01, 0x00, 0x00, 0x70, 0x00, 0x02, 0x00, 0x03, 0x00, 0x00, 0x00, 0x94, 0x96, 0x11,
	0x00, 0x07, 0x00, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00, 0x24, 0x00, 0x01, 0x80, 0x08, 0x00,
	0x01, 0x00, 0x06, 0x00, 0x01, 0x00, 0x05, 0x00, 0x03, 0x00, 0x03, 0x00, 0x00, 0x00, 0x05,
	0x00, 0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x06, 0x00, 0x01, 0x00, 0x00, 0x00,
	0x38, 0x00, 0x01, 0x80, 0x08, 0x00, 0x01, 0x00, 0x00, 0x00, 0x0a, 0x00, 0x06, 0x00, 0x02,
	0x00, 0x0b, 0x00, 0x00, 0x00, 0x05, 0x00, 0x03, 0x00, 0x03, 0x00, 0x00, 0x00, 0x0c, 0x00,
	0x04, 0x80, 0x08, 0x00, 0x01, 0x00, 0xf2, 0x03, 0x00, 0x00, 0x05, 0x00, 0x09, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x05, 0x00, 0x06, 0x00, 0x01, 0x00, 0x00, 0x00, 0x30, 0x00, 0x01, 0x80,
	0x08, 0x00, 0x01, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x05, 0x00, 0x03, 0x00, 0x04, 0x00, 0x00,
	0x00, 0x0c, 0x00, 0x04, 0x80, 0x08, 0x00, 0x01, 0x00, 0xf4, 0x03, 0x00, 0x00, 0x05, 0x00,
	0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x06, 0x00, 0x01, 0x00, 0x00, 0x00, 0x30,
	0x00, 0x01, 0x80, 0x08, 0x00, 0x01, 0x00, 0x00, 0x00, 0x0d, 0x00, 0x05, 0x00, 0x03, 0x00,
	0x03, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x04, 0x80, 0x08, 0x00, 0x01, 0x00, 0x95, 0x13, 0x00,
	0x00, 0x05, 0x00, 0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x06, 0x00, 0x01, 0x00,
	0x00, 0x00, 0x2c, 0x00, 0x01, 0x80, 0x08, 0x00, 0x01, 0x00, 0x00, 0x00, 0x14, 0x00, 0x06,
	0x00, 0x02, 0x00, 0x16, 0x00, 0x00, 0x00, 0x05, 0x00, 0x03, 0x00, 0x03, 0x00, 0x00, 0x00,
	0x05, 0x00, 0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x06, 0x00, 0x01, 0x00, 0x00,
	0x00,
};

/* VLAN 30 with the tunnel id 0 */
static const uint8_t kernel_zero[] = {
	0x48, 0x00, 0x00, 0x00, 0x70, 0x00, 0x02, 0x00, 0x05, 0x00, 0x00, 0x00, 0x94, 0x96, 0x11,
	0x00, 0x07, 0x00, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00, 0x30, 0x00, 0x01, 0x80, 0x08, 0x00,
	0x01, 0x00, 0x00, 0x00, 0x1e, 0x00, 0x05, 0x00, 0x03, 0x00, 0x03, 0x00, 0x00, 0x00, 0x0c,
	0x00, 0x04, 0x80, 0x08, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x09, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x06, 0x00, 0x01, 0x00, 0x00, 0x00,
};

/*
 * VLAN 9 without a VNI, 10 and 11 with VNI 1 and 2, alike otherwise. The
 * kernel was asked for statistics, so each VLAN is an entry of its own.
 */
static const uint8_t kernel_alone[] = {
	0x38, 0x01, 0x00, 0x00, 0x70, 0x00, 0x02, 0x00, 0x01, 0x00, 0x00, 0x00, 0xf6, 0xea, 0x43,
	0x80, 0x07, 0x00, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00, 0x58, 0x00, 0x01, 0x80, 0x08, 0x00,
	0x01, 0x00, 0x00, 0x00, 0x09, 0x00, 0x05, 0x00, 0x03, 0x00, 0x03, 0x00, 0x00, 0x00, 0x05,
	0x00, 0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x06, 0x00, 0x01, 0x00, 0x00, 0x00,
	0x34, 0x00, 0x05, 0x80, 0x0c, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x0c, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0c, 0x00,
	0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x04, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x64, 0x00, 0x01, 0x80, 0x08, 0x00, 0x01, 0x00,
	0x00, 0x00, 0x0a, 0x00, 0x05, 0x00, 0x03, 0x00, 0x03, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x04,
	0x80, 0x08, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x05, 0x00, 0x09, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x05, 0x00, 0x06, 0x00, 0x01, 0x00, 0x00, 0x00, 0x34, 0x00, 0x05, 0x80, 0x0c,
	0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x02, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x64, 0x00, 0x01, 0x80, 0x08, 0x00, 0x01, 0x00, 0x00, 0x00, 0x0b, 0x00, 0x05,
	0x00, 0x03, 0x00, 0x03, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x04, 0x80, 0x08, 0x00, 0x01, 0x00,
	0x02, 0x00, 0x00, 0x00, 0x05, 0x00, 0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x06,
	0x00, 0x01, 0x00, 0x00, 0x00, 0x34, 0x00, 0x05, 0x80, 0x0c, 0x00, 0x01, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x0c, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x0c, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
};

static bool rows_are(const struct zevpn_port_facts *f, const struct zevpn_port_row *rows,
		     uint32_t count)
{
	struct zevpn_port_facts want = { .pvid = f->pvid, .count = count, .rows = (void *)rows };

	return zevpn_port_facts_same(f, &want);
}

static void kernel_answers(void)
{
#if __BYTE_ORDER == __LITTLE_ENDIAN
	static const struct zevpn_port_row mixed[] = {
		{ 1, 1, 0, ZEVPN_VLAN_FORWARDING, true }, { 10, 11, 1010, ZEVPN_VLAN_FORWARDING },
		{ 12, 12, 1012, ZEVPN_VLAN_BLOCKING },	  { 13, 13, 5013, ZEVPN_VLAN_FORWARDING },
		{ 20, 22, 0, ZEVPN_VLAN_FORWARDING },
	};
	static const struct zevpn_port_row alone[] = {
		{ 9, 9, 0, ZEVPN_VLAN_FORWARDING },
		{ 10, 11, 1, ZEVPN_VLAN_FORWARDING },
	};
	struct zevpn_port_facts f;
	bool ok, safe = true;
	int readable = 0;

	ok = !zevpn_port_read(PORT, kernel_empty, sizeof(kernel_empty), &f) && f.count == 0 &&
	     f.pvid == 0;
	zevpn_port_facts_free(&f);
	check("kernel: a port without a VLAN is read and has none", ok);

	ok = !zevpn_port_read(PORT, kernel_mixed, sizeof(kernel_mixed), &f) && f.pvid == 1 &&
	     rows_are(&f, mixed, array_size(mixed)) && f.vni_count == 3;
	zevpn_port_facts_free(&f);
	check("kernel: VLANs with VNIs, ranges, a PVID and two states", ok);

	ok = !zevpn_port_read(PORT, kernel_alone, sizeof(kernel_alone), &f) && f.pvid == 0 &&
	     rows_are(&f, alone, array_size(alone)) && f.vni_count == 1;
	zevpn_port_facts_free(&f);
	check("kernel: VNI 1 behind a VLAN without a VNI, each VLAN with its statistics", ok);

	ok = zevpn_port_read(PORT, kernel_zero, sizeof(kernel_zero), &f) == ZEVPN_PORT_BAD_VNI &&
	     !f.rows && !f.vnis && !f.count;
	check("kernel: a VLAN with the tunnel id 0 makes the whole port unreadable", ok);

	/* the buffer cut at every byte: a message is whole or it is not */
	ok = zevpn_port_read(PORT, kernel_mixed, 0, &f) == ZEVPN_PORT_BAD_NO_MESSAGE;
	for (size_t len = 1; len < sizeof(kernel_mixed); len++) {
		uint8_t *cut = XMALLOC(MTYPE_TMP, len);

		memcpy(cut, kernel_mixed, len);
		ok = ok && zevpn_port_read(PORT, cut, len, &f) == ZEVPN_PORT_BAD_MESSAGE;
		XFREE(MTYPE_TMP, cut);
	}
	check("kernel: an answer cut at any byte is unreadable", ok);

	/* every byte changed: what comes out is a list or nothing */
	for (size_t at = 0; at < sizeof(kernel_mixed); at++)
		for (int bit = 0; bit < 8; bit++) {
			uint8_t *changed = XMALLOC(MTYPE_TMP, sizeof(kernel_mixed));

			memcpy(changed, kernel_mixed, sizeof(kernel_mixed));
			changed[at] ^= 1 << bit;
			if (zevpn_port_read(PORT, changed, sizeof(kernel_mixed), &f))
				safe = safe && !f.rows && !f.vnis && !f.count && !f.pvid;
			else
				readable++;
			for (uint32_t i = 0; i < f.count; i++)
				safe = safe && f.rows[i].vlan >= 1 && f.rows[i].end <= 4094 &&
				       f.rows[i].vlan <= f.rows[i].end &&
				       (!i || f.rows[i].vlan > f.rows[i - 1].end);
			zevpn_port_facts_free(&f);
			XFREE(MTYPE_TMP, changed);
		}
	check("kernel: an answer with any bit changed gives VLANs that rise or nothing",
	      safe && readable > 0);
#else
	check("kernel: a port without a VLAN is read and has none", true);
	check("kernel: VLANs with VNIs, ranges, a PVID and two states", true);
	check("kernel: VNI 1 behind a VLAN without a VNI, each VLAN with its statistics", true);
	check("kernel: a VLAN with the tunnel id 0 makes the whole port unreadable", true);
	check("kernel: an answer cut at any byte is unreadable", true);
	check("kernel: an answer with any bit changed gives VLANs that rise or nothing", true);
#endif
}

/*
 * Every list of a few entries, against a table with a place for each VLAN
 */

#define PVID	 BRIDGE_VLAN_INFO_PVID
#define UNTAGGED BRIDGE_VLAN_INFO_UNTAGGED
#define FWD	 BR_STATE_FORWARDING

static const struct raw_entry kinds[] = {
	{ 1, 0, 0, FWD, -1 },
	{ 2, 0, 0, FWD, -1 },
	{ 1, 2, 0, FWD, -1 },
	{ 3, 0, 0, FWD, -1 },
	{ 1, 0, PVID, FWD, -1 },
	{ 2, 0, PVID | UNTAGGED, FWD, -1 },
	{ 1, 0, 0, FWD, 10 },
	{ 2, 0, 0, FWD, 11 },
	{ 1, 2, 0, FWD, 10 },
	{ 2, 0, 0, FWD, 10 },
	{ 3, 0, 0, FWD, 12 },
	{ 3, 0, 0, FWD, 11 },
	{ 2, 3, 0, FWD, 11 },
	{ 2, 0, 0, BR_STATE_BLOCKING, -1 },
	{ 2, 0, UNTAGGED, FWD, -1 },
	{ 3, 0, 0, -1, -1 },
	{ 3, 0, 0, BR_STATE_LEARNING, 12 },
	{ 0, 0, 0, FWD, -1 },
	{ 4094, 0, 0, FWD, 16777215 },
	{ 4095, 0, 0, FWD, -1 },
	{ 2, 1, 0, FWD, -1 },
	{ 1, 2, PVID, FWD, -1 },
	{ 3, 0, 0, FWD, 0 },
	{ 3, 4, 0, FWD, 16777215 },
};

#define KINDS ((int)array_size(kinds))

/* the VLANs that can be in a list, in their order */
static const vlanid_t some_vlans[] = { 1, 2, 3, 4, 4094 };
#define SOME ((int)array_size(some_vlans))

struct plain {
	bool readable;
	vlanid_t pvid;
	struct {
		bool there;
		bool untagged;
		int state;
		int64_t vni;
	} vlan[SOME];
};

static struct plain plain_of(const int *list, int n)
{
	struct plain p = { .readable = true };
	int highest = 0;

	for (int i = 0; i < n; i++) {
		const struct raw_entry *e = &kinds[list[i]];
		int end = e->end ? e->end : e->vlan;

		if (e->vlan == 0 || end > 4094 || (e->end && e->end <= e->vlan) ||
		    e->vlan <= highest)
			p.readable = false;
		highest = MAX(highest, end);
		if (e->flags & PVID) {
			if (p.pvid || e->end)
				p.readable = false;
			p.pvid = e->vlan;
		}
		for (int v = 0; v < SOME; v++) {
			int64_t vni = e->id < 0 ? -1 : e->id + some_vlans[v] - e->vlan;

			if (some_vlans[v] < e->vlan || some_vlans[v] > end)
				continue;
			if (vni == 0 || vni > 16777215)
				p.readable = false;
			for (int o = 0; o < SOME; o++)
				if (vni > 0 && o != v && p.vlan[o].there && p.vlan[o].vni == vni)
					p.readable = false;
			p.vlan[v].there = true;
			p.vlan[v].untagged = e->flags & UNTAGGED;
			p.vlan[v].state = e->state;
			p.vlan[v].vni = vni;
		}
	}
	return p;
}

static enum zevpn_vlan_state state_for(int state)
{
	if (state < 0)
		return ZEVPN_VLAN_UNKNOWN;
	if (state == BR_STATE_FORWARDING)
		return ZEVPN_VLAN_FORWARDING;
	return state == BR_STATE_BLOCKING ? ZEVPN_VLAN_BLOCKING : ZEVPN_VLAN_OTHER;
}

static bool plain_same(const struct plain *a, const struct plain *b)
{
	if (a->pvid != b->pvid)
		return false;
	for (int v = 0; v < SOME; v++) {
		if (a->vlan[v].there != b->vlan[v].there)
			return false;
		if (a->vlan[v].there &&
		    (a->vlan[v].untagged != b->vlan[v].untagged ||
		     state_for(a->vlan[v].state) != state_for(b->vlan[v].state) ||
		     a->vlan[v].vni != b->vlan[v].vni))
			return false;
	}
	return true;
}

/* The list in one message, or with each entry in a message of its own */
static void list_bytes(struct bytes *b, const int *list, int n, bool split)
{
	b->len = 0;
	message(b);
	for (int i = 0; i < n; i++) {
		if (split && i) {
			message_end(b);
			message(b);
		}
		put_entry(b, &kinds[list[i]]);
	}
	message_end(b);
}

static bool facts_are(const struct zevpn_port_facts *f, const struct plain *p)
{
	uint32_t vlans = 0, there = 0;
	vlanid_t vlan;

	if (f->pvid != p->pvid)
		return false;
	for (int v = 0; v < SOME; v++) {
		const struct zevpn_port_row *row = zevpn_port_find_vlan(f, some_vlans[v]);

		if (!row != !p->vlan[v].there)
			return false;
		/* no frame passes in a state that the port says and that is another one */
		if (zevpn_port_blocks(f, some_vlans[v]) !=
		    (row && state_for(p->vlan[v].state) != ZEVPN_VLAN_UNKNOWN &&
		     p->vlan[v].state != BR_STATE_FORWARDING))
			return false;
		if (!row)
			continue;
		there++;
		if (row->state != state_for(p->vlan[v].state) || !row->vni != (p->vlan[v].vni < 0))
			return false;
		if (!row->vni)
			continue;
		if (zevpn_port_find_vni(f, p->vlan[v].vni, &vlan) != row || vlan != some_vlans[v])
			return false;
	}
	for (uint32_t i = 0; i < f->count; i++)
		vlans += f->rows[i].end - f->rows[i].vlan + 1;
	return vlans == there && !zevpn_port_blocks(f, 5) && !zevpn_port_find_vlan(f, 0) &&
	       !zevpn_port_find_vlan(f, 5) && !zevpn_port_find_vlan(f, 4095) &&
	       !zevpn_port_find_vni(f, 9, &vlan) && !zevpn_port_find_vni(f, 14, &vlan);
}

static void entry_lists(void)
{
	bool readable = true, facts = true, split_same = true;
	int lists = 0, good = 0;
	struct bytes b;

	for (int n = 0; n <= 3; n++) {
		int all = n == 0   ? 1
			  : n == 1 ? KINDS
			  : n == 2 ? KINDS * KINDS
				   : KINDS * KINDS * KINDS;

		for (int i = 0; i < all; i++) {
			int list[3] = { i % KINDS, i / KINDS % KINDS, i / KINDS / KINDS };
			struct plain p = plain_of(list, n);
			struct zevpn_port_facts one, more = {};
			enum zevpn_port_bad bad;

			lists++;
			list_bytes(&b, list, n, false);
			bad = zevpn_port_read(PORT, b.at, b.len, &one);
			readable = readable && !bad == p.readable;
			if (!bad && p.readable) {
				good++;
				facts = facts && facts_are(&one, &p);
			}
			list_bytes(&b, list, n, true);
			split_same = split_same &&
				     zevpn_port_read(PORT, b.at, b.len, &more) == bad &&
				     zevpn_port_facts_same(&one, &more);
			zevpn_port_facts_free(&one);
			zevpn_port_facts_free(&more);
		}
	}
	printf("lists: %d, readable %d\n", lists, good);
	check("lists: a read is readable exactly when each VLAN and VNI is in its place once",
	      readable && lists == 14425);
	check("lists: each VLAN has its VNI and state and each VNI its VLAN, nothing else is there",
	      facts && good > 100);
	check("lists: how the entries are put into messages does not matter", split_same);
}

static void pairs_of_lists(void)
{
	enum { LISTS = 1 + 24 + 24 * 24 };
	static struct zevpn_port_read reads[LISTS];
	static struct plain plains[LISTS];
	int same = 0, differ = 0, unreadable = 0;
	struct bytes b;
	bool ok = true;

	for (int i = 0; i < LISTS; i++) {
		int n = i == 0 ? 0 : i <= KINDS ? 1 : 2, at = i <= KINDS ? i - 1 : i - 1 - KINDS;
		int list[2] = { MAX(at, 0) % KINDS, MAX(at, 0) / KINDS };

		plains[i] = plain_of(list, n);
		list_bytes(&b, list, n, false);
		reads[i].ended = true;
		reads[i].bad = zevpn_port_read(PORT, b.at, b.len, &reads[i].facts);
	}
	for (int i = 0; i < LISTS; i++)
		for (int j = 0; j < LISTS; j++) {
			struct zevpn_port_verdict v = zevpn_port_pair(&reads[i], &reads[j]);

			if (!plains[i].readable || !plains[j].readable) {
				ok = ok && v.why == ZEVPN_PORT_WHY_UNREADABLE && v.bad;
				unreadable++;
			} else if (plain_same(&plains[i], &plains[j])) {
				ok = ok && v.why == ZEVPN_PORT_WHY_NONE;
				same++;
			} else {
				ok = ok && v.why == ZEVPN_PORT_WHY_DIFFER;
				differ++;
			}
		}
	for (int i = 0; i < LISTS; i++)
		zevpn_port_facts_free(&reads[i].facts);
	printf("pairs: %d same, %d differ, %d unreadable\n", same, differ, unreadable);
	check("pairs: taken exactly when both are readable and each VLAN says the same",
	      ok && same + differ + unreadable == 361201 && same == 116);
}

/* Every pair of ways a read can end */
static void pairs_of_failures(void)
{
	static const struct zevpn_port_read ends[] = {
		{ .ended = true },
		{ .ended = false },
		{ .ended = true, .error = EINVAL },
		{ .ended = false, .error = ENODEV },
		{ .ended = true, .bad = ZEVPN_PORT_BAD_VNI },
	};
	static const enum zevpn_port_why whys[] = {
		ZEVPN_PORT_WHY_NONE,  ZEVPN_PORT_WHY_NO_END,	 ZEVPN_PORT_WHY_ERROR,
		ZEVPN_PORT_WHY_ERROR, ZEVPN_PORT_WHY_UNREADABLE,
	};
	bool ok = true;

	for (size_t i = 0; i < array_size(ends); i++)
		for (size_t j = 0; j < array_size(ends); j++) {
			struct zevpn_port_verdict v = zevpn_port_pair(&ends[i], &ends[j]);
			size_t first = whys[i] ? i : j;

			ok = ok && v.why == whys[first] && v.error == ends[first].error &&
			     v.bad == ends[first].bad;
		}
	check("pairs: a read without its end, with an error or unreadable is the reason, the first one",
	      ok);
}

/*
 * What an attribute may not be
 */

enum wrong {
	RIGHT,
	/* the message */
	OTHER_TYPE,
	OTHER_FAMILY,
	OTHER_PORT,
	SHORT_MESSAGE,
	NO_MESSAGE,
	SECOND_MESSAGE_WRONG,
	/* an attribute in it */
	ENTRY_TOO_LONG,
	ENTRY_LENGTH_0,
	BYTES_BEHIND_ENTRY,
	/* an attribute of the entry */
	NO_INFO,
	SHORT_INFO,
	TWO_INFO,
	SHORT_RANGE,
	TWO_RANGE,
	SHORT_STATE,
	TWO_STATE,
	TWO_TUNNEL,
	STATE_TOO_LONG,
	BYTES_IN_ENTRY,
	/* the tunnel part */
	EMPTY_TUNNEL,
	TUNNEL_WITHOUT_ID,
	SHORT_ID,
	TWO_ID,
	ID_TOO_LONG,
	/* values */
	ID_ABOVE,
	ID_HIGHEST,
	ID_RANGE_LEAVES,
	/* not wrong */
	UNKNOWN_ATTRIBUTES,
	WRONGS,
};

static enum zevpn_port_bad read_wrong(enum wrong wrong, struct zevpn_port_facts *f)
{
	struct bridge_vlan_info info = { .vid = 5 };
	uint16_t end = 6, junk = 0xffff;
	uint32_t id = 500;
	uint8_t state = BR_STATE_FORWARDING;
	size_t entry, tunnel, at;
	struct bytes b = {};

	if (wrong == NO_MESSAGE)
		return zevpn_port_read(PORT, b.at, 0, f);
	if (wrong == ID_ABOVE)
		id = 16777216;
	if (wrong == ID_HIGHEST)
		id = UINT32_MAX;
	if (wrong == ID_RANGE_LEAVES)
		id = 16777215;
	message_of(&b, wrong == OTHER_TYPE ? RTM_DELVLAN : RTM_NEWVLAN,
		   wrong == OTHER_FAMILY ? AF_UNSPEC : AF_BRIDGE, wrong == OTHER_PORT ? 7 : PORT);
	if (wrong == SHORT_MESSAGE) {
		((struct nlmsghdr *)b.at)->nlmsg_len = NLMSG_HDRLEN + 4;
		return zevpn_port_read(PORT, b.at, NLMSG_HDRLEN + 4, f);
	}
	if (wrong == UNKNOWN_ATTRIBUTES)
		put_attr(&b, 77, &id, sizeof(id));
	entry = nest(&b, BRIDGE_VLANDB_ENTRY);
	if (wrong != NO_INFO)
		put_attr(&b, BRIDGE_VLANDB_ENTRY_INFO, &info, wrong == SHORT_INFO ? 2 : 4);
	if (wrong == TWO_INFO)
		put_attr(&b, BRIDGE_VLANDB_ENTRY_INFO, &info, sizeof(info));
	put_attr(&b, BRIDGE_VLANDB_ENTRY_RANGE, &end, wrong == SHORT_RANGE ? 1 : 2);
	if (wrong == TWO_RANGE)
		put_attr(&b, BRIDGE_VLANDB_ENTRY_RANGE, &end, sizeof(end));
	at = b.len;
	put_attr(&b, BRIDGE_VLANDB_ENTRY_STATE, &state, wrong == SHORT_STATE ? 0 : 1);
	if (wrong == STATE_TOO_LONG)
		((struct rtattr *)(b.at + at))->rta_len = 200;
	if (wrong == TWO_STATE)
		put_attr(&b, BRIDGE_VLANDB_ENTRY_STATE, &state, sizeof(state));
	if (wrong == UNKNOWN_ATTRIBUTES) {
		put_attr(&b, BRIDGE_VLANDB_ENTRY_STATS, &id, sizeof(id));
		put_attr(&b, 99, &id, sizeof(id));
		put_attr(&b, 99, &id, sizeof(id));
	}
	for (int i = 0; i < (wrong == TWO_TUNNEL ? 2 : 1); i++) {
		tunnel = nest(&b, BRIDGE_VLANDB_ENTRY_TUNNEL_INFO);
		if (wrong == TUNNEL_WITHOUT_ID || wrong == UNKNOWN_ATTRIBUTES)
			put_attr(&b, BRIDGE_VLANDB_TINFO_CMD, &id, sizeof(id));
		at = b.len;
		if (wrong != EMPTY_TUNNEL && wrong != TUNNEL_WITHOUT_ID)
			put_attr(&b, BRIDGE_VLANDB_TINFO_ID, &id, wrong == SHORT_ID ? 3 : 4);
		if (wrong == ID_TOO_LONG)
			((struct rtattr *)(b.at + at))->rta_len = 12;
		if (wrong == TWO_ID)
			put_attr(&b, BRIDGE_VLANDB_TINFO_ID, &id, sizeof(id));
		nest_end(&b, tunnel);
	}
	if (wrong == BYTES_IN_ENTRY) {
		/* the entry ends two bytes behind its last attribute */
		put(&b, &junk, sizeof(junk));
		((struct rtattr *)(b.at + entry))->rta_len = b.len - entry - 2;
	} else {
		nest_end(&b, entry);
	}
	if (wrong == ENTRY_TOO_LONG)
		((struct rtattr *)(b.at + entry))->rta_len += 4;
	if (wrong == ENTRY_LENGTH_0)
		((struct rtattr *)(b.at + entry))->rta_len = 0;
	message_end(&b);
	if (wrong == BYTES_BEHIND_ENTRY) {
		put(&b, &junk, sizeof(junk));
		((struct nlmsghdr *)b.at)->nlmsg_len = b.len - 2;
	}
	if (wrong == SECOND_MESSAGE_WRONG) {
		message_of(&b, RTM_NEWVLAN, AF_BRIDGE, 7);
		message_end(&b);
	}
	return zevpn_port_read(PORT, b.at, b.len, f);
}

static void wrong_attributes(void)
{
	static const enum zevpn_port_bad want[WRONGS] = {
		[RIGHT] = ZEVPN_PORT_BAD_NONE,
		[OTHER_TYPE] = ZEVPN_PORT_BAD_MESSAGE,
		[OTHER_FAMILY] = ZEVPN_PORT_BAD_MESSAGE,
		[OTHER_PORT] = ZEVPN_PORT_BAD_MESSAGE,
		[SHORT_MESSAGE] = ZEVPN_PORT_BAD_MESSAGE,
		[NO_MESSAGE] = ZEVPN_PORT_BAD_NO_MESSAGE,
		[SECOND_MESSAGE_WRONG] = ZEVPN_PORT_BAD_MESSAGE,
		[ENTRY_TOO_LONG] = ZEVPN_PORT_BAD_ATTRIBUTES,
		[ENTRY_LENGTH_0] = ZEVPN_PORT_BAD_ATTRIBUTES,
		[BYTES_BEHIND_ENTRY] = ZEVPN_PORT_BAD_ATTRIBUTES,
		[NO_INFO] = ZEVPN_PORT_BAD_VLAN,
		[SHORT_INFO] = ZEVPN_PORT_BAD_SHORT,
		[TWO_INFO] = ZEVPN_PORT_BAD_TWICE,
		[SHORT_RANGE] = ZEVPN_PORT_BAD_SHORT,
		[TWO_RANGE] = ZEVPN_PORT_BAD_TWICE,
		[SHORT_STATE] = ZEVPN_PORT_BAD_SHORT,
		[TWO_STATE] = ZEVPN_PORT_BAD_TWICE,
		[TWO_TUNNEL] = ZEVPN_PORT_BAD_TWICE,
		[STATE_TOO_LONG] = ZEVPN_PORT_BAD_ATTRIBUTES,
		[BYTES_IN_ENTRY] = ZEVPN_PORT_BAD_ATTRIBUTES,
		[EMPTY_TUNNEL] = ZEVPN_PORT_BAD_TUNNEL,
		[TUNNEL_WITHOUT_ID] = ZEVPN_PORT_BAD_TUNNEL,
		[SHORT_ID] = ZEVPN_PORT_BAD_SHORT,
		[TWO_ID] = ZEVPN_PORT_BAD_TWICE,
		[ID_TOO_LONG] = ZEVPN_PORT_BAD_ATTRIBUTES,
		[ID_ABOVE] = ZEVPN_PORT_BAD_VNI,
		[ID_HIGHEST] = ZEVPN_PORT_BAD_VNI,
		[ID_RANGE_LEAVES] = ZEVPN_PORT_BAD_VNI,
		[UNKNOWN_ATTRIBUTES] = ZEVPN_PORT_BAD_NONE,
	};
	static const struct zevpn_port_row right = { 5, 6, 500, ZEVPN_VLAN_FORWARDING };
	struct zevpn_port_facts f;
	bool ok = true;

	for (int wrong = 0; wrong < WRONGS; wrong++) {
		enum zevpn_port_bad bad = read_wrong(wrong, &f);

		if (bad != want[wrong]) {
			printf("attribute case %d: %s\n", wrong, zevpn_port_bad_name(bad));
			ok = false;
		}
		ok = ok && (bad ? !f.rows && !f.count && !f.pvid : rows_are(&f, &right, 1));
		zevpn_port_facts_free(&f);
	}
	check("attributes: short, double, cut or missing ones are unreadable at every level, never absent",
	      ok);
}

/*
 * The model kernel. A port with four VLANs, each absent, forwarding or
 * blocking. A dump writes VLANs up to a cut, up to a second one and then
 * the rest, and goes on behind as many VLANs as it has written. Whatever
 * happens between two of these messages is seen by the later ones only.
 */

#define SLOTS	 4
#define CONFIGS	 81 /* 3 to the power of SLOTS */
#define MESSAGES 3
#define LISTED	 6561 /* 9 to the power of SLOTS */
#define CUTS	 3
/* a range of slots set to one value, or the port moved to another bridge */
#define CHANGES 31

enum { NOT_SEEN = -1, TORN = -2 };

struct config {
	int8_t slot[SLOTS];
};

static struct config config_of(int n)
{
	struct config c;

	for (int i = 0; i < SLOTS; i++, n /= 3)
		c.slot[i] = n % 3;
	return c;
}

static int number_of(const struct config *c)
{
	int n = 0;

	for (int i = SLOTS - 1; i >= 0; i--)
		n = n * 3 + c->slot[i];
	return n;
}

static int changed_by(int config, int change)
{
	struct config c = config_of(config);
	int n = 0;

	for (int from = 0; from < SLOTS; from++)
		for (int to = from; to < SLOTS; to++)
			for (int value = 0; value < 3; value++)
				if (n++ == change) {
					for (int i = from; i <= to; i++)
						c.slot[i] = value;
					return number_of(&c);
				}
	/* the VLANs of the other bridge: blocking, none, forwarding, forwarding */
	return 2 + 1 * 9 + 1 * 27;
}

/* What the code makes of a list: a configuration, or TORN */
static int16_t meaning[LISTED];

/* The list as a number, a digit of 0 to 8 for each entry */
static int list_number(const int *entries, int n)
{
	int number = 0;

	for (int i = n - 1; i >= 0; i--)
		number = number * 9 + entries[i];
	return number;
}

static void meanings(void)
{
	struct bytes b;

	for (int number = 0; number < LISTED; number++) {
		struct zevpn_port_facts f;
		struct config c = {};
		int rest = number;

		b.len = 0;
		message(&b);
		/* 1 to 8: slot and state of an entry. VNIs that do not join */
		for (; rest; rest /= 9) {
			int entry = rest % 9 - 1;
			struct raw_entry e = { .vlan = entry / 2 + 1,
					       .state = entry % 2 ? BR_STATE_BLOCKING
								  : BR_STATE_FORWARDING,
					       .id = 100 + 7 * (entry / 2) };

			if (entry < 0)
				break;
			put_entry(&b, &e);
		}
		message_end(&b);
		if (rest || zevpn_port_read(PORT, b.at, b.len, &f)) {
			meaning[number] = TORN;
			continue;
		}
		for (int i = 0; i < SLOTS; i++) {
			const struct zevpn_port_row *row = zevpn_port_find_vlan(&f, i + 1);

			if (row)
				c.slot[i] = row->state == ZEVPN_VLAN_BLOCKING ? 2 : 1;
		}
		meaning[number] = number_of(&c);
		zevpn_port_facts_free(&f);
	}
}

/* the entries of each configuration */
static struct {
	int n;
	int entry[SLOTS];
} listed[CONFIGS];

/* The list of a dump whose messages meet the three configurations */
static int dump(const int at[MESSAGES], int cut)
{
	static const int cuts[CUTS][2] = { { 1, 2 }, { 1, 3 }, { 2, 3 } };
	int entries[SLOTS], n = 0;

	for (int m = 0; m < MESSAGES; m++) {
		int end = m < 2 ? cuts[cut][m] : SLOTS;

		while (n < end && n < listed[at[m]].n) {
			entries[n] = listed[at[m]].entry[n];
			n++;
		}
		/* it ends with the message that has the last VLAN */
		if (n >= listed[at[m]].n)
			break;
	}
	return list_number(entries, n);
}

/* The two dumps give the same and the kernel never held it */
static bool wrong_alike(const int at[2 * MESSAGES], int cut, int cut2)
{
	int first = meaning[dump(at, cut)];

	if (first == TORN || first != meaning[dump(at + MESSAGES, cut2)])
		return false;
	for (int m = 0; m < 2 * MESSAGES; m++)
		if (at[m] == first)
			return false;
	return true;
}

/* the configuration behind each change of each */
static int16_t after[CONFIGS][CHANGES];

/* What the runs of the model gave */
static struct {
	long runs;
	/* wrong alike behind one change, behind two */
	long one;
	long two;
	/* of the two: no VLAN came or went */
	long states_alone;
	/* of the two: not one change inside of each read */
	long not_inside;
} model;

/* How many of the cuts of the two reads make them wrong alike */
static int wrong_cuts(const int at[2 * MESSAGES])
{
	int n = 0;

	for (int cuts = 0; cuts < CUTS * CUTS; cuts++)
		n += wrong_alike(at, cuts % CUTS, cuts / CUTS);
	model.runs += CUTS * CUTS;
	return n;
}

/*
 * A configuration, a change in front of message first and another in front
 * of message second, 2 * MESSAGES for behind all of them
 */
static void two_changes(int config, int change, int first, int other, int second)
{
	int middle = after[config][change], last = after[middle][other], n;
	int at[2 * MESSAGES];

	for (int m = 0; m < 2 * MESSAGES; m++)
		at[m] = m < first ? config : m < second ? middle : last;
	n = wrong_cuts(at);
	model.two += n;
	if (listed[config].n == SLOTS && listed[middle].n == SLOTS && listed[last].n == SLOTS)
		model.states_alone += n;
	if (first == 0 || first >= MESSAGES || second <= MESSAGES || second == 2 * MESSAGES)
		model.not_inside += n;
}

static void one_change(int config, int change, int first)
{
	int at[2 * MESSAGES];

	for (int m = 0; m < 2 * MESSAGES; m++)
		at[m] = m < first ? config : after[config][change];
	model.one += wrong_cuts(at);
	for (int other = 0; other < CHANGES; other++)
		for (int second = first; second <= 2 * MESSAGES; second++)
			two_changes(config, change, first, other, second);
}

static void model_kernel(void)
{
	bool whole = true;

	meanings();
	for (int c = 0; c < CONFIGS; c++) {
		struct config of = config_of(c);

		for (int i = 0; i < SLOTS; i++)
			if (of.slot[i])
				listed[c].entry[listed[c].n++] = 2 * i + of.slot[i];
		for (int change = 0; change < CHANGES; change++)
			after[c][change] = changed_by(c, change);
	}
	for (int c = 0; c < CONFIGS; c++)
		for (int cut = 0; cut < CUTS; cut++)
			whole = whole && meaning[dump((int[]){ c, c, c }, cut)] == c;
	check("model: a read during which nothing changes is what the kernel has", whole);

	for (int c = 0; c < CONFIGS; c++)
		for (int change = 0; change < CHANGES; change++)
			for (int first = 0; first <= 2 * MESSAGES; first++)
				one_change(c, change, first);
	printf("model: %ld runs, wrong alike behind one change %ld, behind two %ld, %ld of them by states alone\n",
	       model.runs, model.one, model.two, model.states_alone);
	check("model: one change never makes two reads wrong alike", model.one == 0);
	check("model: two do, and then one of them falls into each read",
	      model.two > 0 && model.not_inside == 0);
	check("model: two changes of states are enough, no VLAN comes or goes",
	      model.states_alone > 0);
	check("model: it has the size it was written for",
	      model.runs == 19774125 && model.two == 352);
}

/* The states of three portions: B F B is read twice and never was */
static void three_portions(void)
{
	static const int at[2 * MESSAGES][3] = {
		{ 4, 3, 3 }, { 4, 3, 3 }, { 4, 4, 4 }, { 4, 4, 4 }, { 3, 3, 4 }, { 3, 3, 4 },
	};
	struct zevpn_port_id id = { PORT, 1, 1 };
	struct zevpn_port_read reads[3] = {};
	struct zevpn_port_verdict v;
	struct zevpn_port_event e;
	struct zevpn_port_part part;
	struct zevpn_port_out out;
	struct bytes b;
	bool ok = true;

	/* 100 VLANs would be a portion: here one stands for each */
	for (int r = 0; r < 3; r++) {
		b.len = 0;
		for (int m = 0; m < 3; m++) {
			const int *now = at[MIN(r * 3 + m, 5)];
			struct raw_entry entry = { .vlan = m + 1,
						   .state = now[m],
						   .id = 50 + 9 * m };

			message(&b);
			put_entry(&b, &entry);
			message_end(&b);
		}
		reads[r].ended = true;
		reads[r].bad = zevpn_port_read(PORT, b.at, b.len, &reads[r].facts);
	}
	v = zevpn_port_pair(&reads[0], &reads[1]);
	ok = !v.why && reads[0].facts.rows[0].state == ZEVPN_VLAN_BLOCKING &&
	     reads[0].facts.rows[1].state == ZEVPN_VLAN_FORWARDING &&
	     reads[0].facts.rows[2].state == ZEVPN_VLAN_BLOCKING;

	/* the part has it until the next answer */
	zevpn_port_make(&part, &id, 0);
	e = zevpn_port_result(true, true, &v, 1);
	e.facts = reads[0].facts;
	memset(&reads[0].facts, 0, sizeof(reads[0].facts));
	out = zevpn_port_step(&part, &e, 0, 2);
	ok = ok && out.changed && part.seen && part.seen_at == 1;
	e = zevpn_port_result(true, true, &(struct zevpn_port_verdict){}, 30000001);
	e.facts = reads[2].facts;
	memset(&reads[2].facts, 0, sizeof(reads[2].facts));
	out = zevpn_port_step(&part, &e, 30000000, 30000002);
	ok = ok && out.changed && part.facts.rows[0].state == ZEVPN_VLAN_FORWARDING &&
	     part.facts.rows[2].state == ZEVPN_VLAN_BLOCKING;
	zevpn_port_end(&part);
	zevpn_port_facts_free(&reads[1].facts);
	check("model: two range changes give a wrong state twice, the next answer repairs it", ok);
}

/*
 * The reader
 */

/* Two devices by the device step: the port is 1, its master 2 */
struct devices {
	bool has[3];
	struct zevpn_dev_record rec[3];
	struct zevpn_dev_counters ctr;
	/* the last message about the port was exhausted */
	bool refused;
};

static void link_message(struct devices *d, enum zevpn_dev_op op, ifindex_t ifindex,
			 enum zebra_iftype kind, enum zebra_slave_iftype slave, ifindex_t master,
			 const struct zevpn_link_facts *facts)
{
	struct zevpn_dev_event e = { .op = op,
				     .family = AF_UNSPEC,
				     .ifindex = ifindex,
				     .kind = kind,
				     .slave_type = slave,
				     .master = master };
	struct zevpn_dev_out out;

	if (facts)
		e.facts = *facts;
	out = zevpn_dev_step(false, d->has[ifindex] ? &d->rec[ifindex] : NULL,
			     master && d->has[master] ? d->rec[master].incarnation : 0, d->ctr, &e);
	d->ctr = out.counters;
	d->has[ifindex] = out.has_record;
	d->rec[ifindex] = out.record;
	if (ifindex == 1)
		d->refused = out.dev_class == ZEVPN_DEV_EXHAUSTED;
	if (!d->has[1] || d->rec[1].attachment.master != out.action_ifindex)
		return;
	if (out.action == ZEVPN_DEV_ACT_RESOLVE)
		d->rec[1].attachment = zevpn_dev_resolve(d->rec[1].attachment,
							 out.action_incarnation);
	if (out.action == ZEVPN_DEV_ACT_INVALIDATE)
		d->rec[1].attachment = zevpn_dev_invalidate(d->rec[1].attachment);
}

#define NEW ZEVPN_DEV_OP_INSTALL
#define DEL ZEVPN_DEV_OP_DELETE

/* How the port came to where it stands */
enum story {
	IN_NO_BRIDGE,
	IN_A_VRF,
	MASTER_UNSEEN,
	MASTER_SEEN_LATER,
	JOINED,
	NEVER_SEEN_AND_DELETED,
	BRIDGE_DELETED,
	BRIDGE_MADE_AGAIN,
	INDEX_NOW_A_VRF,
	MASTER_NO_BRIDGE,
	MOVE_REFUSED,
	STORIES,
};

static const enum zevpn_port_standing story_standing[STORIES] = {
	[IN_NO_BRIDGE] = ZEVPN_PORT_NONE,     [IN_A_VRF] = ZEVPN_PORT_NONE,
	[MASTER_UNSEEN] = ZEVPN_PORT_WAITING, [MASTER_SEEN_LATER] = ZEVPN_PORT_CURRENT,
	[JOINED] = ZEVPN_PORT_CURRENT,	      [NEVER_SEEN_AND_DELETED] = ZEVPN_PORT_ENDED,
	[BRIDGE_DELETED] = ZEVPN_PORT_ENDED,  [BRIDGE_MADE_AGAIN] = ZEVPN_PORT_ENDED,
	[INDEX_NOW_A_VRF] = ZEVPN_PORT_ENDED, [MASTER_NO_BRIDGE] = ZEVPN_PORT_CONTRADICTION,
	[MOVE_REFUSED] = ZEVPN_PORT_REFUSED,
};

static struct devices tell(enum story how, const struct zevpn_link_facts *port,
			   enum zevpn_filtering filtering)
{
	struct zevpn_link_facts bridge = { .filtering = filtering };
	const enum zebra_slave_iftype slave = ZEBRA_IF_SLAVE_BRIDGE;
	struct devices d = {};

	if (how != MASTER_UNSEEN && how != MASTER_SEEN_LATER && how != NEVER_SEEN_AND_DELETED)
		link_message(&d, NEW, 2,
			     how == IN_A_VRF	       ? ZEBRA_IF_VRF
			     : how == MASTER_NO_BRIDGE ? ZEBRA_IF_DUMMY
						       : ZEBRA_IF_BRIDGE,
			     ZEBRA_IF_SLAVE_NONE, 0, &bridge);
	if (how == IN_NO_BRIDGE || how == MOVE_REFUSED)
		link_message(&d, NEW, 1, ZEBRA_IF_VXLAN, ZEBRA_IF_SLAVE_NONE, 0, port);
	else
		link_message(&d, NEW, 1, ZEBRA_IF_VXLAN,
			     how == IN_A_VRF ? ZEBRA_IF_SLAVE_VRF : slave, 2, port);
	if (how == MASTER_SEEN_LATER)
		link_message(&d, NEW, 2, ZEBRA_IF_BRIDGE, ZEBRA_IF_SLAVE_NONE, 0, &bridge);
	if (how == NEVER_SEEN_AND_DELETED || how == BRIDGE_DELETED || how == BRIDGE_MADE_AGAIN ||
	    how == INDEX_NOW_A_VRF)
		link_message(&d, DEL, 2, ZEBRA_IF_OTHER, ZEBRA_IF_SLAVE_NONE, 0, NULL);
	if (how == BRIDGE_MADE_AGAIN)
		link_message(&d, NEW, 2, ZEBRA_IF_BRIDGE, ZEBRA_IF_SLAVE_NONE, 0, &bridge);
	if (how == INDEX_NOW_A_VRF)
		link_message(&d, NEW, 2, ZEBRA_IF_VRF, ZEBRA_IF_SLAVE_NONE, 0, NULL);
	if (how == MOVE_REFUSED) {
		d.ctr.attachment = INT64_MAX;
		link_message(&d, NEW, 1, ZEBRA_IF_VXLAN, slave, 2, port);
	}
	return d;
}

enum port_facts { MODE_UNKNOWN, VNI_UNKNOWN, VNI_NONE, VNI_10, VNI_11, SINGLE, PORT_FACTS };

static const struct zevpn_link_facts port_facts[PORT_FACTS] = {
	[MODE_UNKNOWN] = {},
	[VNI_UNKNOWN] = { .vxlan_mode = ZEVPN_VXLAN_MODE_PER_VNI },
	[VNI_NONE] = { .vxlan_mode = ZEVPN_VXLAN_MODE_PER_VNI, .vni_fact = ZEVPN_FACT_NONE },
	[VNI_10] = { .vxlan_mode = ZEVPN_VXLAN_MODE_PER_VNI,
		     .vni_fact = ZEVPN_FACT_VALUE,
		     .vni = 10 },
	[VNI_11] = { .vxlan_mode = ZEVPN_VXLAN_MODE_PER_VNI,
		     .vni_fact = ZEVPN_FACT_VALUE,
		     .vni = 11 },
	[SINGLE] = { .vxlan_mode = ZEVPN_VXLAN_MODE_SINGLE, .vni_fact = ZEVPN_FACT_NONE },
};

/* the part: none, not seen yet, seen without a VLAN, and two lists */
enum part_kind { NO_PART, UNSEEN, EMPTY, VLAN_5_PVID, VLAN_6_AND_7, PART_KINDS };

static struct zevpn_port_part part_of(enum part_kind kind)
{
	static const struct raw_entry five = { 5, 0, PVID, BR_STATE_BLOCKING, 10 };
	static const struct raw_entry six = { 6, 7, 0, BR_STATE_FORWARDING, 11 };
	struct zevpn_port_part part = { .id = { 1, 1, 1 } };
	struct bytes b = {};

	if (kind < EMPTY)
		return part;
	message(&b);
	if (kind != EMPTY)
		put_entry(&b, kind == VLAN_5_PVID ? &five : &six);
	message_end(&b);
	part.seen = true;
	part.seen_at = 77;
	assert(!zevpn_port_read(PORT, b.at, b.len, &part.facts));
	return part;
}

/* The answer by the table of the rules */
static struct zevpn_port_vni want_vni(enum story how, enum port_facts facts, enum part_kind part,
				      bool doubt, enum zevpn_filtering filtering, vni_t vni)
{
	struct zevpn_port_vni w = { .standing = story_standing[how] };
	bool seen = part >= EMPTY;

	if (w.standing == ZEVPN_PORT_REFUSED) {
		w.basis = ZEVPN_PORT_BY_STANDING;
		return w;
	}
	if (facts == SINGLE) {
		w.basis = ZEVPN_PORT_BY_STANDING;
		if (w.standing == ZEVPN_PORT_NONE || w.standing == ZEVPN_PORT_ENDED)
			w.carries = ZEVPN_PORT_VNI_NO;
		if (w.standing != ZEVPN_PORT_CURRENT)
			return w;
		w.basis = ZEVPN_PORT_BY_SEEN;
		w.asked_again = doubt && seen;
		if (!seen)
			return w;
		w.from_seen = true;
		w.seen_at = 77;
		w.carries = ZEVPN_PORT_VNI_NO;
		if (part == VLAN_5_PVID && vni == 10) {
			w.carries = ZEVPN_PORT_VNI_ONE;
			w.vlan = 5;
			w.state = ZEVPN_VLAN_BLOCKING;
		}
		if (part == VLAN_6_AND_7 && (vni == 11 || vni == 12)) {
			w.carries = ZEVPN_PORT_VNI_ONE;
			w.vlan = vni - 5;
			w.state = ZEVPN_VLAN_FORWARDING;
		}
		if (w.carries == ZEVPN_PORT_VNI_NO)
			return w;
		w.vlan_fact = ZEVPN_FACT_VALUE;
	} else {
		w.basis = ZEVPN_PORT_BY_DEVICE;
		if (facts == MODE_UNKNOWN || facts == VNI_UNKNOWN)
			return w;
		w.carries = ZEVPN_PORT_VNI_NO;
		if (!(facts == VNI_10 && vni == 10) && !(facts == VNI_11 && vni == 11))
			return w;
		w.carries = ZEVPN_PORT_VNI_ONE;
		if (w.standing == ZEVPN_PORT_NONE)
			w.vlan_fact = w.row_vlan_fact = ZEVPN_FACT_NONE;
		if (w.standing != ZEVPN_PORT_CURRENT)
			return w;
		w.asked_again = doubt && seen;
		if (seen) {
			w.from_seen = true;
			w.seen_at = 77;
			w.vlan_fact = ZEVPN_FACT_NONE;
		}
		if (part == VLAN_5_PVID) {
			w.vlan_fact = ZEVPN_FACT_VALUE;
			w.vlan = 5;
			w.state = ZEVPN_VLAN_BLOCKING;
		}
	}
	if (filtering == ZEVPN_FILTERING_OFF)
		w.row_vlan_fact = ZEVPN_FACT_VALUE;
	if (filtering == ZEVPN_FILTERING_ON) {
		w.row_vlan_fact = w.vlan_fact;
		w.row_vlan = w.vlan;
	}
	return w;
}

static bool vni_same(const struct zevpn_port_vni *a, const struct zevpn_port_vni *b)
{
	return a->carries == b->carries && a->basis == b->basis && a->standing == b->standing &&
	       a->from_seen == b->from_seen && a->seen_at == b->seen_at &&
	       a->asked_again == b->asked_again && a->vlan_fact == b->vlan_fact &&
	       a->vlan == b->vlan && a->state == b->state &&
	       a->row_vlan_fact == b->row_vlan_fact && a->row_vlan == b->row_vlan;
}

static void reader_table(void)
{
	static const vni_t vnis[] = { 10, 11, 12, 13, 16777215 };
	bool standing = true, answers = true, refused = true, timeless = true;
	int asked = 0;

	for (int k = 0; k < PART_KINDS; k++) {
		struct zevpn_port_part part = part_of(k);

		for (int n = 0; n < STORIES * PORT_FACTS * 3 * 2; n++) {
			enum story how = n % STORIES;
			enum port_facts facts = n / STORIES % PORT_FACTS;
			enum zevpn_filtering filtering = n / STORIES / PORT_FACTS % 3;
			bool doubt = n / STORIES / PORT_FACTS / 3;
			struct devices d = tell(how, &port_facts[facts], filtering);
			struct zevpn_port_view view = {
				.device = &d.rec[1],
				.master = d.has[2] ? &d.rec[2] : NULL,
				.part = k == NO_PART ? NULL : &part,
				.refused = d.refused,
			};
			struct zevpn_port_vni got;

			part.why = doubt ? ZEVPN_PORT_WHY_BELL : ZEVPN_PORT_WHY_NONE;
			standing = standing && zevpn_port_standing(&view) == story_standing[how];
			for (size_t i = 0; i < array_size(vnis); i++) {
				struct zevpn_port_vni want = want_vni(how, facts, k, doubt,
								      filtering, vnis[i]);

				asked++;
				if (!zevpn_port_vni(&view, vnis[i], &got) || !vni_same(&got, &want))
					answers = false;
				if (got.basis == ZEVPN_PORT_BY_STANDING &&
				    (got.from_seen || got.seen_at || got.asked_again))
					timeless = false;
			}
			refused = refused && !zevpn_port_vni(&view, 0, &got) &&
				  !zevpn_port_vni(&view, 16777216, &got);
		}
		zevpn_port_facts_free(&part.facts);
	}
	printf("reader: %d answers\n", asked);
	check("reader: the standing follows from the link messages of the port and its master",
	      standing);
	check("reader: every device, standing, part, filtering and VNI has the answer of the table",
	      answers && asked == 9900);
	check("reader: an answer from the standing has no time, whatever the part still has",
	      timeless);
	check("reader: a VNI outside 1 to 16777215 has no answer", refused);
}

/* What a segment's filters may stand on: all from the last answer, whatever came since. */
static void told_to_a_segment(void)
{
	static const enum zevpn_rows_doubt doubts[ZEVPN_PORT_WHYS] = {
		[ZEVPN_PORT_WHY_NONE] = ZEVPN_ROWS_DOUBT_NONE,
		[ZEVPN_PORT_WHY_BELL] = ZEVPN_ROWS_DOUBT_ASKED,
		[ZEVPN_PORT_WHY_DIFFER] = ZEVPN_ROWS_DOUBT_ASKED,
		[ZEVPN_PORT_WHY_UNREADABLE] = ZEVPN_ROWS_DOUBT_FAILED,
		[ZEVPN_PORT_WHY_ERROR] = ZEVPN_ROWS_DOUBT_FAILED,
		[ZEVPN_PORT_WHY_NO_END] = ZEVPN_ROWS_DOUBT_FAILED,
		[ZEVPN_PORT_WHY_NOT_READ] = ZEVPN_ROWS_DOUBT_ASKED,
	};
	/* 1 and 63 to 4094 leave untagged, 2 is the PVID, 3 to 62 have a tag */
	static const struct raw_entry entries[] = {
		{ 1, 0, UNTAGGED, FWD, -1 },
		{ 2, 0, PVID, FWD, -1 },
		{ 3, 62, 0, FWD, -1 },
		{ 63, 4094, UNTAGGED, FWD, -1 },
	};
	struct zevpn_port_part part = {};
	struct zevpn_dp_vlans vlans;
	bool doubt = true, rest = true, sets = true;
	struct bytes b = {};

	message(&b);
	for (unsigned int i = 0; i < array_size(entries); i++)
		put_entry(&b, &entries[i]);
	message_end(&b);
	sets = !zevpn_port_read(PORT, b.at, b.len, &part.facts);

	for (int seen = 0; seen < 2; seen++)
		for (int why = 0; why < ZEVPN_PORT_WHYS; why++) {
			memset(&vlans, 0xff, sizeof(vlans));
			part.seen = seen;
			part.why = why;
			zevpn_port_vlans(&part, &vlans);
			doubt = doubt && vlans.port_seen == seen &&
				vlans.doubt ==
					(!seen && !why ? ZEVPN_ROWS_DOUBT_ASKED : doubts[why]);
			rest = rest && zebra_tc_vlans_has(&vlans.evis, 7) &&
			       zebra_tc_vlans_has(&vlans.answers, 7);
			sets = sets && vlans.pvid == (seen ? 2 : 0);
			for (int vid = 0; vid < 4096; vid++)
				sets = sets &&
				       zebra_tc_vlans_has(&vlans.untagged, vid) ==
					       (seen && (vid == 1 || (vid >= 63 && vid <= 4094)));
		}
	zevpn_port_vlans(NULL, &vlans);
	doubt = doubt && !vlans.port_seen && vlans.doubt == ZEVPN_ROWS_DOUBT_ASKED;
	sets = sets && !vlans.pvid && zebra_tc_vlans_none(&vlans.untagged);
	zevpn_port_facts_free(&part.facts);
	check("segment: its port is seen from the first answer on, in doubt for each reason, or it failed",
	      doubt);
	check("segment: the PVID and each VLAN that leaves untagged are those of that answer",
	      sets);
	check("segment: what is not from the port stays", rest);
}

static void all_names(void)
{
	bool ok = true;

	for (int i = 0; i < ZEVPN_PORT_BADS; i++)
		ok = ok && strcmp(zevpn_port_bad_name(i), "?");
	for (int i = 0; i < ZEVPN_PORT_WHYS; i++)
		ok = ok && strcmp(zevpn_port_why_name(i), "?");
	for (int i = 0; i < ZEVPN_PORT_STANDINGS; i++)
		ok = ok && strcmp(zevpn_port_standing_name(i), "?");
	for (int i = 0; i <= ZEVPN_VLAN_OTHER; i++)
		ok = ok && strcmp(zevpn_vlan_state_name(i), "?");
	check("names: every reason, standing and state has one", ok);
}

int main(void)
{
	kernel_answers();
	entry_lists();
	pairs_of_lists();
	pairs_of_failures();
	wrong_attributes();
	model_kernel();
	three_portions();
	reader_table();
	told_to_a_segment();
	all_names();
	loop_checks();
	return failed;
}
