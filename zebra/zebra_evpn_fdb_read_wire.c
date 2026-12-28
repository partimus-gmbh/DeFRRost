// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The reads of the bridges' forwarding tables for the bridge domains that
 * start. See zebra_evpn_fdb_read_wire.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "frrevent.h"
#include "json.h"
#include "memory.h"
#include "typesafe.h"
#include "vty.h"

#include "zebra/debug.h"
#include "zebra/interface.h"
#include "zebra/zebra_dplane.h"
#include "zebra/zebra_evpn.h"
#include "zebra/zebra_evpn_fdb_read.h"
#include "zebra/zebra_evpn_fdb_read_wire.h"
#include "zebra/zebra_evpn_l2.h"
#include "zebra/zebra_evpn_mh_hosts_wire.h"
#include "zebra/zebra_l2.h"
#include "zebra/zebra_ns.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_vxlan.h"

DEFINE_MTYPE_STATIC(ZEBRA, ZFDB_READ, "EVPN bridge reads");

/* The dataplane took no read: how long until it is asked again */
#define ZFDB_READ_UNSENT_MSEC 1000
/* A read failed */
#define ZFDB_READ_AGAIN_SEC 30

PREDECL_RBTREE_UNIQ(read_bridges);

/* A bridge somebody waits for, or whose read is under way: freed when neither is */
struct read_bridge {
	struct read_bridges_item item;
	ifindex_t ifindex;
	struct zfdb_read read;
	/* the last one that ended has failed */
	bool failed;
};

static int read_bridge_cmp(const struct read_bridge *a, const struct read_bridge *b)
{
	return numcmp(a->ifindex, b->ifindex);
}

DECLARE_RBTREE_UNIQ(read_bridges, struct read_bridge, item, read_bridge_cmp);

static struct {
	struct read_bridges_head bridges;
	/* begins what is due on every bridge */
	struct event *begins;
	struct event *again;
	/* the number of the last read: no two have the same */
	uint32_t number;
	/* since zebra started: who asked, and the reads that took */
	unsigned int asked, sent;
} reads = {
	.bridges = INIT_RBTREE_UNIQ(reads.bridges),
};

static void read_bridge_rests(struct read_bridge *bridge)
{
	/* one that failed is open until it was read */
	if (!zfdb_read_idle(&bridge->read) || bridge->failed)
		return;
	read_bridges_del(&reads.bridges, bridge);
	XFREE(MTYPE_ZFDB_READ, bridge);
}

/* False: the dataplane did not take the read */
static bool read_bridge_begins(struct read_bridge *bridge)
{
	const struct interface *br_if = if_lookup_by_index_per_ns(zebra_ns_get(), bridge->ifindex);
	struct zebra_vlan_set vlans;
	uint32_t number;

	/* the full read brings the hosts of every instance, without EVPN there is none */
	if (!br_if || !IS_ZEBRA_IF_BRIDGE(br_if) || !zebra_evpn_on() ||
	    zebra_evpn_full_read_ahead()) {
		zfdb_read_forget(&bridge->read);
		return true;
	}
	/* 0 is no read's number */
	number = reads.number + 1 ? reads.number + 1 : 1;
	if (!zfdb_read_begin(&bridge->read, number, &vlans))
		return true;
	reads.number = number;
	if (dplane_fdb_read_for_bridge(zebra_ns_get(), br_if, &vlans, number) ==
	    ZEBRA_DPLANE_REQUEST_FAILURE) {
		zfdb_read_unsent(&bridge->read, &vlans);
		return false;
	}
	reads.sent++;
	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("Reading the MACs of bridge %s(%u), read %u", br_if->name,
			   br_if->ifindex, number);
	return true;
}

static void read_bridges_begin(struct event *event)
{
	struct read_bridge *bridge;
	bool all = true;

	frr_each_safe (read_bridges, &reads.bridges, bridge) {
		all = read_bridge_begins(bridge) && all;
		read_bridge_rests(bridge);
	}
	if (!all)
		event_add_timer_msec(zrouter.master, read_bridges_begin, NULL,
				     ZFDB_READ_UNSENT_MSEC, &reads.begins);
}

static void read_bridges_wake(enum zfdb_read_next next)
{
	if (next == ZFDB_READ_BEGIN)
		event_add_event(zrouter.master, read_bridges_begin, NULL, 0, &reads.begins);
}

static struct read_bridge *read_bridge_get(ifindex_t ifindex)
{
	const struct read_bridge key = { .ifindex = ifindex };
	struct read_bridge *bridge = read_bridges_find(&reads.bridges, &key);

	if (bridge)
		return bridge;
	bridge = XCALLOC(MTYPE_ZFDB_READ, sizeof(*bridge));
	bridge->ifindex = ifindex;
	read_bridges_add(&reads.bridges, bridge);
	return bridge;
}

/* Nobody knows which rows a read that failed has left out: all of them are read */
static void read_bridges_again(struct event *event)
{
	struct read_bridge *bridge;

	frr_each (read_bridges, &reads.bridges, bridge) {
		if (!bridge->failed)
			continue;
		bridge->failed = false;
		reads.asked++;
		read_bridges_wake(zfdb_read_ask(&bridge->read, 0));
	}
}

static void read_bridge_failed(struct read_bridge *bridge)
{
	bridge->failed = true;
	event_add_timer(zrouter.master, read_bridges_again, NULL, ZFDB_READ_AGAIN_SEC,
			&reads.again);
}

static void read_failed_at(struct zebra_evpn *zevpn, void *arg)
{
	const struct interface *br_if = zevpn->binding ? zevpn->binding->bridge_if : NULL;

	if (br_if)
		read_bridge_failed(read_bridge_get(br_if->ifindex));
}

void zfdb_read_all_failed(void)
{
	zevpn_l2_walk(read_failed_at, NULL);
}

void zfdb_read_hosts(const struct interface *br_if, vlanid_t vid)
{
	struct read_bridge *bridge = read_bridge_get(br_if->ifindex);

	reads.asked++;
	read_bridges_wake(zfdb_read_ask(&bridge->read, vid));
}

bool zfdb_read_open(const struct interface *br_if)
{
	const struct read_bridge key = { .ifindex = br_if->ifindex };

	return read_bridges_const_find(&reads.bridges, &key);
}

void zfdb_read_ended(const struct zebra_dplane_ctx *ctx)
{
	struct read_bridge key = {}, *bridge;
	uint32_t number;

	if (dplane_ctx_get_op(ctx) != DPLANE_OP_FDB_READ)
		return;
	number = dplane_ctx_get_macfdb_read_number(ctx);
	key.ifindex = dplane_ctx_get_macfdb_read_ifindex(ctx);
	bridge = number ? read_bridges_find(&reads.bridges, &key) : NULL;
	if (!bridge)
		return;
	if (dplane_ctx_get_status(ctx) != ZEBRA_DPLANE_REQUEST_SUCCESS &&
	    number == bridge->read.number)
		read_bridge_failed(bridge);
	read_bridges_wake(zfdb_read_done(&bridge->read, number));
	read_bridge_rests(bridge);
	zevpn_hosts_read();
}

void zfdb_read_show(struct vty *vty, struct json_object *json)
{
	struct json_object *json_reads;

	if (!json) {
		vty_out(vty, "Bridge reads for the hosts of new VNIs: %u, asked for %u times\n",
			reads.sent, reads.asked);
		return;
	}
	json_reads = json_object_new_object();
	json_object_int_add(json_reads, "asked", reads.asked);
	json_object_int_add(json_reads, "bridgeReads", reads.sent);
	json_object_int_add(json_reads, "bridgesWaiting", read_bridges_count(&reads.bridges));
	json_object_object_add(json, "hostReads", json_reads);
}

void zfdb_read_terminate(void)
{
	struct read_bridge *bridge;

	event_cancel(&reads.begins);
	event_cancel(&reads.again);
	while ((bridge = read_bridges_pop(&reads.bridges)))
		XFREE(MTYPE_ZFDB_READ, bridge);
}
