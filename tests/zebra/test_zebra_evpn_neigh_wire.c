// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What zebra's neighbor table makes of the kernel's messages about an SVI.
 *
 * All of zebra but its main(). There is no kernel: the messages are written
 * down as it sends them, go through zebra's own parser, and are read when the
 * case says so. So one can be read late, behind the route that made the row
 * it tells of an old one.
 *
 * The SVI is a bridge without VLAN filtering, with a VXLAN device and a bond
 * that is a segment of this node and of a peer. Each case is run with an IPv4
 * and an IPv6 address.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <sys/wait.h>

#include <linux/if.h>
#include <linux/neighbour.h>
#include <linux/rtnetlink.h>

#include "lib/command.h"
#include "lib/debug.h"
#include "lib/frrevent.h"
#include "lib/if.h"
#include "lib/lib_vty.h"
#include "lib/netlink_parser.h"
#include "lib/northbound.h"
#include "lib/printfrr.h"
#include "lib/privs.h"
#include "lib/vrf.h"
#include "lib/vty.h"
#include "lib/zapi_evpn.h"

#include "zebra/debug.h"
#include "zebra/interface.h"
#include "zebra/kernel_netlink.h"
#include "zebra/rib.h"
#include "zebra/rt_netlink.h"
#include "zebra/table_manager.h"
#include "zebra/zebra_admin_if.h"
#include "zebra/zebra_backend.h"
#include "zebra/zebra_dplane.h"
#include "zebra/zebra_evpn.h"
#include "zebra/zebra_evpn_adapter.h"
#include "zebra/zebra_evpn_adapter_dev.h"
#include "zebra/zebra_evpn_adv.h"
#include "zebra/zebra_evpn_domain.h"
#include "zebra/zebra_evpn_fdb_wire.h"
#include "zebra/zebra_evpn_mac.h"
#include "zebra/zebra_evpn_mh.h"
#include "zebra/zebra_evpn_neigh.h"
#include "zebra/zebra_evpn_neigh_row.h"
#include "zebra/zebra_evpn_req.h"
#include "zebra/zebra_evpn_vxlan.h"
#include "zebra/zebra_l2.h"
#include "zebra/zebra_l2_bridge_if.h"
#include "zebra/zebra_neigh.h"
#include "zebra/zebra_ns.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_services.h"
#include "zebra/zebra_vrf.h"
#include "zebra/zebra_vxlan.h"
#include "zebra/zebra_vxlan_if.h"
#include "zebra/zebra_vxlan_private.h"
#include "zebra/zserv.h"

#include "tests/zebra/test_evpn_fdb_answer.h"
#include "tests/zebra/test_evpn_l3_place.h"
#include "tests/helpers/c/fork_alone.h"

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

static int failed;

static struct interface *br, *vx, *bond;
static struct zebra_evpn *evpn;

static const struct ethaddr mac_a = { { 0x00, 0x00, 0x5e, 0x00, 0x53, 0x0a } };
static const struct ethaddr mac_b = { { 0x00, 0x00, 0x5e, 0x00, 0x53, 0x0b } };
static const struct ethaddr mac_c = { { 0x00, 0x00, 0x5e, 0x00, 0x53, 0x0c } };

/* the address of the case that runs */
static struct ipaddr ip;

/* ---- in place of the dataplane ---- */

__typeof__(dplane_tagged_enqueue) __wrap_dplane_tagged_enqueue;
__typeof__(dplane_provider_enqueue_to_zebra) __wrap_dplane_provider_enqueue_to_zebra;
__typeof__(zsvc_vni_default_gateway_as_static) __wrap_zsvc_vni_default_gateway_as_static;

/* the MAC of a peer's default gateway counts as static in the bridge domain */
static bool gateway_static;

bool __wrap_zsvc_vni_default_gateway_as_static(vni_t vni)
{
	return gateway_static;
}

/* There is no kernel to ask for the bond: it speaks no LACP */
__typeof__(zebra_if_bond_lacp) __wrap_zebra_if_bond_lacp;

struct zebra_if_lacp __wrap_zebra_if_bond_lacp(const struct zebra_if *bond_port)
{
	return (struct zebra_if_lacp){};
}

/* What is asked for a row, until the kernel answers */
static struct zebra_dplane_ctx *asked[2 * ZFDB_OUT_MAX];
static unsigned int n_asked;

void __wrap_dplane_tagged_enqueue(struct zebra_dplane_ctx **ctx)
{
	assert(n_asked < array_size(asked));
	asked[n_asked++] = *ctx;
	*ctx = NULL;
}

/* The rows come from a read of the table and not by messages */
static bool rows_are_read;

/* What the parser made of a message is read at once */
void __wrap_dplane_provider_enqueue_to_zebra(struct zebra_dplane_ctx *ctx)
{
	struct zneigh_row row;

	if (rows_are_read && dplane_ctx_get_op(ctx) == DPLANE_OP_NEIGH_IP_INSTALL) {
		row = *dplane_ctx_neigh_get_row(ctx);
		row.of_read = true;
		dplane_ctx_neigh_set_row(ctx, &row);
	}
	zebra_neigh_dplane_update(ctx);
	dplane_ctx_fini(&ctx);
}

static int no_results(struct dplane_ctx_list_head *ctxs)
{
	return 0;
}

/* ---- the world ---- */

static struct interface *dev_new(const char *name, enum zebra_iftype type)
{
	static ifindex_t next_index = 100;
	struct interface *ifp = if_get_by_name(name, VRF_DEFAULT, VRF_DEFAULT_NAME);
	struct zebra_if *zif = ifp->info;

	if_set_index(ifp, next_index++);
	zebra_ns_link_ifp(zebra_ns_get(), ifp);
	zif->zif_type = type;
	SET_FLAG(ifp->status, ZEBRA_INTERFACE_ACTIVE);
	ifp->flags = IFF_UP | IFF_RUNNING | IFF_LOWER_UP;
	return ifp;
}

static void port_in(struct interface *port)
{
	struct zebra_if *zif = port->info;

	zif->zif_slave_type = ZEBRA_IF_SLAVE_BRIDGE;
	zif->brslave_info.bridge_ifindex = br->ifindex;
	zebra_l2_port_bridge_set(zif, br);
	device_told(port);
}

static const esi_t own = { { 0x00, 9, 8, 7, 6, 5, 4, 3, 2, 1 } };

static struct ipaddr vtep(uint8_t last)
{
	struct ipaddr addr = { .ipa_type = IPADDR_V4 };

	addr.ipaddr_v4.s_addr = htonl(0xc0000200 | last);
	return addr;
}

static void segment_new(void)
{
	struct zebra_if *zif = bond->info;
	struct ipaddr peer = vtep(7);
	esi_t mine = own;

	zebra_evpn_if_init(zif);
	zebra_evpn_es_attach(zif, &mine);
	zebra_evpn_remote_es_add(&own, &peer, ZAPI_ES_VTEP_FLAG_NEXT_HOP, 1);
}

static uint32_t sequence;

/* The peer of the segment says that a host with the MAC has the address */
static void peer_says(const struct ethaddr *mac, uint8_t flags)
{
	const struct zebra_if *zif = bond->info;
	struct ipaddr peer = vtep(7), none = {};

	SET_FLAG(zif->es_info.es->flags, ZEBRA_EVPNES_READY_FOR_BGP);
	SET_FLAG(flags, ZEBRA_MACIP_TYPE_SYNC_PATH);
	zebra_evpn_rem_macip_add(evpn->vni, mac, 0, NULL, flags, 0, ++sequence, &none, &own, &peer,
				 1);
	zebra_evpn_rem_macip_add(evpn->vni, mac, IPADDRSZ(&ip), &ip, flags, 0, ++sequence, &none,
				 &own, &peer, 1);
}

/* and speaks there */
static void peer_route(const struct ethaddr *mac)
{
	peer_says(mac, 0);
}

/* and takes back that it has the address */
static void peer_lets_go(const struct ethaddr *mac)
{
	struct ipaddr none = {};

	zebra_evpn_rem_macip_del(evpn->vni, mac, IPADDRSZ(&ip), &ip, &none, 1);
}

/* A node that is not on the segment says that a host with the MAC has the address */
static void route(const struct ethaddr *mac)
{
	struct ipaddr node = vtep(8);

	zebra_evpn_rem_macip_add(evpn->vni, mac, 0, NULL, 0, 0, ++sequence, &node, zero_esi, &node,
				 1);
	zebra_evpn_rem_macip_add(evpn->vni, mac, IPADDRSZ(&ip), &ip, 0, 0, ++sequence, &node,
				 zero_esi, &node, 1);
}

/* ---- the kernel's rows ---- */

struct kernel_row {
	bool there;
	const struct interface *ifp;
	struct ipaddr ip;
	struct zneigh_row row;
};

static struct kernel_row kernel[200];

static struct kernel_row *kernel_find(ifindex_t ifindex, const struct ipaddr *addr)
{
	for (unsigned int i = 0; i < array_size(kernel); i++)
		if (kernel[i].there && kernel[i].ifp->ifindex == ifindex &&
		    ipaddr_is_same(&kernel[i].ip, addr))
			return &kernel[i];
	return NULL;
}

static void kernel_put(ifindex_t ifindex, const struct ipaddr *addr, struct zneigh_row row)
{
	struct kernel_row *at = kernel_find(ifindex, addr);

	for (unsigned int i = 0; !at && i < array_size(kernel); i++)
		if (!kernel[i].there)
			at = &kernel[i];
	assert(at);
	*at = (struct kernel_row){
		.there = true,
		.ifp = if_lookup_by_index_per_ns(zebra_ns_get(), ifindex),
		.ip = *addr,
		.row = row,
	};
	assert(at->ifp);
}

/* zebra reads a message about the row of the address */
static void row_told(const struct interface *ifp, const struct ipaddr *addr,
		     const struct zneigh_row *row, bool there)
{
	bool zebras = row->whose == ZNEIGH_REMOTE || row->whose == ZNEIGH_SYNC;
	uint8_t protocol = zebras ? RTPROT_ZEBRA : RTPROT_KERNEL;
	uint32_t marks = row->synced ? NTF_E_MH_PEER_SYNC : 0;
	struct {
		struct nlmsghdr n;
		struct ndmsg ndm;
		char attributes[128];
	} msg = {
		.n.nlmsg_len = NLMSG_LENGTH(sizeof(struct ndmsg)),
		.n.nlmsg_type = there ? RTM_NEWNEIGH : RTM_DELNEIGH,
		.ndm.ndm_family = IS_IPADDR_V4(addr) ? AF_INET : AF_INET6,
		.ndm.ndm_ifindex = ifp->ifindex,
		.ndm.ndm_state = row->state,
		.ndm.ndm_flags = (row->whose == ZNEIGH_REMOTE ? NTF_EXT_LEARNED : 0) |
				 (row->router ? NTF_ROUTER : 0),
		.ndm.ndm_type = RTN_UNICAST,
	};

	nl_attr_put(&msg.n, sizeof(msg), NDA_DST, &addr->ip.addr, IPADDRSZ(addr));
	nl_attr_put(&msg.n, sizeof(msg), NDA_LLADDR, &row->mac, sizeof(row->mac));
	nl_attr_put(&msg.n, sizeof(msg), NDA_PROTOCOL, &protocol, sizeof(protocol));
	nl_attr_put(&msg.n, sizeof(msg), NDA_EXT_FLAGS, &marks, sizeof(marks));
	netlink_neigh_change(&msg.n);
}

/* The rows of a device are read again: how often, and whether the kernel answers */
static unsigned int reads;
static bool reads_are_answered;

__typeof__(dplane_neigh_read_for_vlan) __wrap_dplane_neigh_read_for_vlan;

enum zebra_dplane_result __wrap_dplane_neigh_read_for_vlan(struct zebra_ns *zns,
							   const struct interface *ifp)
{
	reads++;
	for (unsigned int i = 0; reads_are_answered && i < array_size(kernel); i++)
		if (kernel[i].there && kernel[i].ifp == ifp)
			row_told(ifp, &kernel[i].ip, &kernel[i].row, true);
	return ZEBRA_DPLANE_REQUEST_QUEUED;
}

/* A row goes, whoever takes it: zebra hears it */
static void kernel_drop(struct kernel_row *at)
{
	struct kernel_row was = *at;

	at->there = false;
	row_told(was.ifp, &was.ip, &was.row, false);
}

/* What the kernel says to each row that is put, 0: it takes it */
static int kernel_refuses;
/* and to each that is deleted */
static int kernel_keeps;

/*
 * So many looks do not find a row that is there: the kernel moves its rows when their
 * table grows, and a look goes through it without a lock
 */
static unsigned int kernel_misses;

/* An operation on a neighbor writes nothing if the row is there as wished */
static unsigned int neigh_operations, neigh_writes;
/* questions for a row that the kernel has given up */
static unsigned int neigh_uses;

/* The one message of an operation, and what the kernel says to it */
static struct zneigh_answer kernel_does(const struct zfdb_key *key, enum zfdb_dev_msg msg,
					const struct zneigh_write *write)
{
	struct kernel_row *at = kernel_find(key->ifindex, &key->ip);
	struct zneigh_row row = {
		.whose = write->learned	 ? ZNEIGH_REMOTE
			 : write->synced ? ZNEIGH_SYNC
					 : ZNEIGH_HOSTS,
		.synced = write->synced,
		.router = write->router,
		.state = write->state,
		.mac = write->mac,
	};

	if (msg == ZFDB_DEV_MSG_LOOK && at && kernel_misses) {
		kernel_misses--;
		return (struct zneigh_answer){ .kind = ZFDB_DEV_ANSWER_ERROR, .err = ENOENT };
	}
	if (msg == ZFDB_DEV_MSG_LOOK && at)
		return (struct zneigh_answer){ .kind = ZFDB_DEV_ANSWER_ROW, .row = at->row };
	if (msg == ZFDB_DEV_MSG_CREATE && at)
		return (struct zneigh_answer){ .kind = ZFDB_DEV_ANSWER_ERROR, .err = EEXIST };
	if (msg == ZFDB_DEV_MSG_LOOK || (msg == ZFDB_DEV_MSG_DELETE && !at))
		return (struct zneigh_answer){ .kind = ZFDB_DEV_ANSWER_ERROR, .err = ENOENT };
	if (msg != ZFDB_DEV_MSG_DELETE && kernel_refuses)
		return (struct zneigh_answer){ .kind = ZFDB_DEV_ANSWER_ERROR,
					       .err = kernel_refuses };
	if (msg == ZFDB_DEV_MSG_DELETE && kernel_keeps)
		return (struct zneigh_answer){ .kind = ZFDB_DEV_ANSWER_ERROR, .err = kernel_keeps };
	if (write->use) {
		if (!at)
			return (struct zneigh_answer){ .kind = ZFDB_DEV_ANSWER_ERROR,
						       .err = ENOENT };
		neigh_uses++;
		at->row.state = NUD_INCOMPLETE;
		return (struct zneigh_answer){ .kind = ZFDB_DEV_ANSWER_TAKEN };
	}
	neigh_writes++;
	if (msg == ZFDB_DEV_MSG_DELETE)
		kernel_drop(at);
	else
		kernel_put(key->ifindex, &key->ip, row);
	return (struct zneigh_answer){ .kind = ZFDB_DEV_ANSWER_TAKEN };
}

static void answer_neigh(struct dplane_neigh_set *set, bool withdrawn)
{
	struct zneigh_operation op = { .wish = set->wish };
	struct zneigh_answer answer;
	enum zfdb_dev_msg msg;

	/* the dataplane ends it without the kernel */
	if (withdrawn)
		return;
	neigh_operations++;
	for (msg = zneigh_next(&op, NULL); msg != ZFDB_DEV_MSG_END; msg = zneigh_next(&op, &answer))
		answer = kernel_does(&set->key, msg, &op.write);
	set->result = op.result;
}

/* The kernel has done what was asked, and zebra has not read what came of it */
static bool kernel_is_done;

static void kernel_does_all(void)
{
	for (unsigned int i = 0; i < n_asked; i++)
		if (dplane_ctx_get_op(asked[i]) == DPLANE_OP_NEIGH_SET)
			answer_neigh(dplane_ctx_get_neigh_set(asked[i]),
				     dplane_ctx_is_withdrawn(asked[i]));
	kernel_is_done = true;
}

/* All that was asked is answered. The rows of a MAC are as wished */
static void answer_all(void)
{
	struct zebra_dplane_ctx *now[array_size(asked)];
	unsigned int i, n = n_asked;
	const bool done = kernel_is_done;
	enum zfdb_br_want want;

	kernel_is_done = false;
	/* an answer can bring the next operation at once */
	memcpy(now, asked, n * sizeof(now[0]));
	n_asked = 0;
	for (i = 0; i < n; i++) {
		if (dplane_ctx_get_op(now[i]) == DPLANE_OP_NEIGH_SET) {
			if (!done)
				answer_neigh(dplane_ctx_get_neigh_set(now[i]),
					     dplane_ctx_is_withdrawn(now[i]));
		} else if (dplane_ctx_get_op(now[i]) == DPLANE_OP_FDB_DEV_SET) {
			struct dplane_fdb_dev *dev = dplane_ctx_get_fdb_dev(now[i]);

			dev->result.outcome = dev->wish.to == ZFDB_DEV_TO_NONE ? ZFDB_DEV_NO_ROW
									       : ZFDB_DEV_STANDS;
		} else if (dplane_ctx_get_op(now[i]) == DPLANE_OP_FDB_BR_SET) {
			want = dplane_ctx_get_fdb_br(now[i])->op.wish.want;
			dplane_ctx_get_fdb_br(now[i])->op.result = (struct zfdb_br_result){
				.outcome = want == ZFDB_BR_NET || want == ZFDB_BR_ACCESS ||
							   want == ZFDB_BR_HOST
						   ? ZFDB_BR_STANDS
						   : ZFDB_BR_NO_ROW,
			};
		}
		zevpn_req_route(now[i]);
		dplane_ctx_fini(&now[i]);
	}
}

static void work_done(struct event *event)
{
	*(bool *)EVENT_ARG(event) = true;
}

/* What zebra has queued for itself so far is done: the operations are out behind it */
static void work(void)
{
	struct event *t = NULL;
	struct event event;
	bool done = false;

	event_add_event(zrouter.master, work_done, &done, 0, &t);
	while (!done && event_fetch(zrouter.master, &event))
		event_call(&event);
}

static void settle(void)
{
	/* a turn is behind the work that asks for it, an answer can ask for one more */
	for (unsigned int i = 0; i < 6; i++) {
		work();
		answer_all();
	}
}

/* The pause behind a refused operation is over */
static void pause_over(void)
{
	struct event *t = NULL;
	struct event event;
	bool done = false;

	event_add_timer_msec(zrouter.master, work_done, &done, 500, &t);
	while (!done && event_fetch(zrouter.master, &event))
		event_call(&event);
	settle();
}

/* ---- the writes of single callers ---- */

__typeof__(dplane_local_neigh_add) __wrap_dplane_local_neigh_add;
__typeof__(dplane_rem_neigh_delete) __wrap_dplane_rem_neigh_delete;

enum zebra_dplane_result __wrap_dplane_local_neigh_add(const struct interface *ifp,
						       const struct ipaddr *addr,
						       const struct ethaddr *mac, bool set_router,
						       bool set_static, bool set_inactive)
{
	kernel_put(ifp->ifindex, addr,
		   (struct zneigh_row){ .whose = set_static ? ZNEIGH_SYNC : ZNEIGH_HOSTS,
					.synced = set_static,
					.router = set_router,
					.state = set_inactive ? NUD_STALE : NUD_REACHABLE,
					.mac = *mac });
	return ZEBRA_DPLANE_REQUEST_QUEUED;
}

enum zebra_dplane_result __wrap_dplane_rem_neigh_delete(const struct interface *ifp,
							const struct ipaddr *addr)
{
	struct kernel_row *at = kernel_find(ifp->ifindex, addr);

	if (at && !kernel_keeps)
		at->there = false;
	return ZEBRA_DPLANE_REQUEST_QUEUED;
}

/* The kernel tells of the row zebra wrote for a host of the segment, in the state it has now */
static void synchronized_row_told(const struct ethaddr *mac, uint16_t state)
{
	const struct zneigh_row row = {
		.whose = ZNEIGH_SYNC,
		.synced = true,
		.state = state,
		.mac = *mac,
	};

	row_told(br, &ip, &row, true);
}

/* ---- what the table has ---- */

static const char *entry(void)
{
	struct zebra_neigh *n = zebra_evpn_neigh_lookup(evpn, &ip);
	static char buf[64];

	if (!n)
		return "none";
	snprintfrr(buf, sizeof(buf), "%s %c%s%s",
		   zebra_evpn_neigh_is_remote(n) ? "remote" : "local",
		   'a' + n->emac.octet[5] - 0x0a,
		   zebra_evpn_neigh_is_static(n) ? " by the peer" : "",
		   zebra_evpn_neigh_is_silent(n) ? " not active" : "");
	return buf;
}

static void check(const char *name, const char *want)
{
	bool ok = !strcmp(entry(), want);

	printf("%s, %s: %s\n", IS_IPADDR_V4(&ip) ? "IPv4" : "IPv6", name, ok ? "OK" : "failed");
	if (!ok) {
		printf("  entry: %s\n  wanted: %s\n", entry(), want);
		failed = 1;
	}
}

static void clean(void)
{
	const struct ethaddr *macs[] = { &mac_a, &mac_b, &mac_c };
	struct zebra_neigh *n;
	struct zebra_mac *mac;

	zebra_evpn_rcv_flush(evpn);
	n = zebra_evpn_neigh_lookup(evpn, &ip);
	if (n)
		zebra_evpn_neigh_del(evpn, n);
	for (unsigned int i = 0; i < array_size(macs); i++) {
		mac = zebra_evpn_mac_lookup(evpn, macs[i]);
		if (mac)
			zebra_evpn_mac_del(evpn, mac);
	}
}

/* ---- the cases ---- */

static void host_of_the_segment(void)
{
	peer_route(&mac_a);
	check("a host of the segment", "local a by the peer not active");
	synchronized_row_told(&mac_a, NUD_STALE);
	check("its row is told as zebra wrote it", "local a by the peer not active");
	synchronized_row_told(&mac_a, NUD_REACHABLE);
	check("the host answers here too", "local a by the peer");
	synchronized_row_told(&mac_a, NUD_STALE);
	check("and has not for a while", "local a by the peer not active");
}

/*
 * The kernel asks a synchronized host by itself and tells of each step of the
 * row zebra wrote. What it told before the route was there is read behind it.
 */
static void old_row_told_late(void)
{
	static const struct {
		uint16_t state;
		const char *name;
	} states[] = {
		{ NUD_STALE, "stale" },
		{ NUD_DELAY, "before its probe" },
		{ NUD_PROBE, "in its probe" },
	};
	char name[128];

	for (unsigned int i = 0; i < array_size(states); i++) {
		clean();
		peer_route(&mac_a);
		settle();
		route(&mac_b);
		snprintfrr(name, sizeof(name),
			   "the address is a remote host's, the old row is told %s",
			   states[i].name);
		synchronized_row_told(&mac_a, states[i].state);
		check(name, "remote b");

		clean();
		peer_route(&mac_a);
		settle();
		route(&mac_a);
		snprintfrr(name, sizeof(name), "the host is remote now, its old row is told %s",
			   states[i].name);
		synchronized_row_told(&mac_a, states[i].state);
		check(name, "remote a");

		clean();
		peer_route(&mac_a);
		settle();
		peer_route(&mac_c);
		snprintfrr(name, sizeof(name),
			   "another host of the segment has it, the old row is told %s",
			   states[i].name);
		synchronized_row_told(&mac_a, states[i].state);
		check(name, "local c by the peer not active");
	}
}

/*
 * That is no old word: the host has answered this node. The kernel tells of its question
 * before. Without one its timer has counted an older confirmation, whoever lives.
 */
static void host_answers_here(void)
{
	clean();
	peer_route(&mac_a);
	settle();
	route(&mac_b);
	synchronized_row_told(&mac_a, NUD_REACHABLE);
	check("the address is a remote host's, the kernel's timer keeps the old row", "remote b");
	synchronized_row_told(&mac_a, NUD_PROBE);
	check("the address is a remote host's, the kernel asks the old one", "remote b");
	synchronized_row_told(&mac_a, NUD_REACHABLE);
	check("the address is a remote host's, a host here answers for it", "local a");
}

/* ---- which states say that a host answers ---- */

static bool state_answers(uint16_t state)
{
	return state == NUD_REACHABLE || state == NUD_NOARP || state == NUD_PERMANENT;
}

/* The kernel asks the host. It has said nothing new so far */
static bool state_asks(uint16_t state)
{
	return state == NUD_DELAY || state == NUD_PROBE;
}

/* A port in the bridge that has no segment */
static struct interface *plain_port(void)
{
	struct interface *port = if_lookup_by_name("port1", VRF_DEFAULT);

	if (!port) {
		port = dev_new("port1", ZEBRA_IF_OTHER);
		port_in(port);
	}
	return port;
}

/* The bridge has learned the MAC there */
static void mac_learned(struct interface *port, const struct ethaddr *mac)
{
	zebra_evpn_add_update_local_mac(evpn, port, mac, 10, false, false, false,
					zebra_evpn_mac_lookup(evpn, mac));
}

/* Where the host is. The node has a segment in any case */
enum where {
	/* the bridge has not told of its MAC */
	NOWHERE,
	BESIDE_THE_SEGMENT,
	AT_THE_SEGMENT,
};

static const char *const where_names[] = {
	[NOWHERE] = "a MAC without a port",
	[BESIDE_THE_SEGMENT] = "a port beside the segment",
	[AT_THE_SEGMENT] = "a port of the segment",
};

/*
 * Every state behind every other one, 0: no row before. At a segment a host whose row is
 * stale is what it was: it is asked before this node takes back that it answers, and
 * somebody who has never answered here is not here. At any other port it is. One that is
 * asked is what it was, and one that is asked before anything was heard of it has not
 * answered: at a port without a segment nothing is known of it until then.
 */
static void states_of_a_host(enum where where, bool synchronized)
{
	static const uint16_t states[] = {
		NUD_REACHABLE, NUD_NOARP, NUD_PERMANENT, NUD_STALE, NUD_DELAY, NUD_PROBE, 0
	};
	static const char *const names[] = { "reachable",    "noarp",	       "permanent",
					     "stale",	     "before a probe", "in its probe",
					     "without a row" };
	const bool segment = where == AT_THE_SEGMENT;
	char name[128];
	bool here, asked_alone;

	for (unsigned int before = 0; before < array_size(states); before++)
		for (unsigned int now = 0; now < array_size(states) - 1; now++) {
			struct zneigh_row row = {
				.whose = synchronized ? ZNEIGH_SYNC : ZNEIGH_HOSTS,
				.synced = synchronized,
				.state = states[before],
				.mac = mac_a,
			};

			/* zebra writes no other state into a synchronized row */
			if (synchronized &&
			    (states[before] == NUD_NOARP || states[before] == NUD_PERMANENT ||
			     states[now] == NUD_NOARP || states[now] == NUD_PERMANENT))
				continue;
			clean();
			if (synchronized)
				peer_route(&mac_a);
			else if (where != NOWHERE)
				mac_learned(segment ? bond : plain_port(), &mac_a);
			if (states[before])
				row_told(br, &ip, &row, true);
			row.state = states[now];
			row_told(br, &ip, &row, true);
			/* where the MAC has no port nobody can be heard */
			here = where != NOWHERE &&
			       (!segment || state_answers(states[now]) ||
				(!synchronized && states[now] == NUD_STALE &&
				 state_answers(states[before])) ||
				(state_asks(states[now]) && state_answers(states[before])));
			asked_alone = !segment && !synchronized && states[now] == NUD_PROBE &&
				      (!states[before] || states[before] == NUD_PROBE);
			snprintfrr(name, sizeof(name), "%s%s, %s behind %s", where_names[where],
				   synchronized ? ", a synchronized row" : "", names[now],
				   names[before]);
			check(name, synchronized  ? here ? "local a by the peer"
							 : "local a by the peer not active"
				    : asked_alone ? "none"
				    : here	  ? "local a"
						  : "local a not active");
		}

	/* another host has the address now, what was heard is not of it */
	if (segment && !synchronized) {
		struct zneigh_row row = { .whose = ZNEIGH_HOSTS,
					  .state = NUD_REACHABLE,
					  .mac = mac_b };

		clean();
		mac_learned(bond, &mac_b);
		mac_learned(bond, &mac_a);
		row_told(br, &ip, &row, true);
		row.mac = mac_a;
		row.state = NUD_PROBE;
		row_told(br, &ip, &row, true);
		check("the probe is for another MAC", "local a not active");
	}
}

/* ---- more than one address, more than one device ---- */

static struct zebra_evpn *evpn2;
static struct zebra_l3vni *tenant;
static struct interface *vx2, *vx3, *svi10, *svi20, *svi30;
static bool ipv6;

static struct ipaddr host(uint8_t last)
{
	struct ipaddr addr = {};

	assert(!str2ipaddr(ipv6 ? "2001:db8::" : "198.51.100.0", &addr));
	if (ipv6)
		addr.ipaddr_v6.s6_addr[15] = last;
	else
		addr.ipaddr_v4.s_addr |= htonl(last);
	return addr;
}

static uint8_t last_of(const struct ipaddr *addr)
{
	return IS_IPADDR_V4(addr) ? ntohl(addr->ipaddr_v4.s_addr) & 0xff
				  : addr->ipaddr_v6.s6_addr[15];
}

static int row_cmp(const void *a, const void *b)
{
	const struct kernel_row *x = a, *y = b;
	int ret = numcmp(y->there, x->there);

	if (!ret && x->there)
		ret = numcmp(x->ifp->ifindex, y->ifp->ifindex);
	return ret ? ret : numcmp(last_of(&x->ip), last_of(&y->ip));
}

/* All rows the kernel has are the ones wanted: device, last part of the address, whose, MAC */
static void rows(const char *name, const char *want)
{
	static const char *const whose[] = { "nobody", "host", "remote", "sync" };
	char buf[512] = "";
	bool ok;

	qsort(kernel, array_size(kernel), sizeof(kernel[0]), row_cmp);
	for (unsigned int i = 0; i < array_size(kernel) && kernel[i].there; i++)
		csnprintfrr(buf, sizeof(buf), "%s%s %u %s %c%s", i ? ", " : "",
			    kernel[i].ifp->name, last_of(&kernel[i].ip),
			    whose[kernel[i].row.whose], 'a' + kernel[i].row.mac.octet[5] - 0x0a,
			    kernel[i].row.router ? " router" : "");
	/* a remote row in which the kernel hears a host is told from one that keeps its MAC */
	for (unsigned int i = 0; i < array_size(kernel) && kernel[i].there; i++)
		if (kernel[i].row.whose == ZNEIGH_REMOTE && kernel[i].row.synced)
			csnprintfrr(buf, sizeof(buf), ", %u heard", last_of(&kernel[i].ip));
	ok = !strcmp(buf, want);
	printf("%s, %s: %s\n", ipv6 ? "IPv6" : "IPv4", name, ok ? "OK" : "failed");
	if (!ok) {
		printf("  kernel: %s\n  wanted: %s\n", buf, want);
		failed = 1;
	}
}

static void route_with(struct zebra_evpn *zevpn, uint8_t last, const struct ethaddr *mac,
		       uint8_t flags, uint8_t arp_nd, uint32_t seq)
{
	const struct ipaddr addr = host(last);
	struct ipaddr node = vtep(8);

	zebra_evpn_rem_macip_add(zevpn->vni, mac, IPADDRSZ(&addr), &addr, flags, arp_nd, seq,
				 &node, zero_esi, &node, 1);
}

static void route_in(struct zebra_evpn *zevpn, uint8_t last, const struct ethaddr *mac,
		     uint8_t flags)
{
	route_with(zevpn, last, mac, flags, 0, ++sequence);
}

/* The same node says that it has the MAC, of no address */
static void mac_route_with(struct zebra_evpn *zevpn, const struct ethaddr *mac, uint8_t flags)
{
	struct ipaddr node = vtep(8);

	zebra_evpn_rem_macip_add(zevpn->vni, mac, 0, NULL, flags, 0, ++sequence, &node, zero_esi,
				 &node, 1);
}

static void mac_route_in(struct zebra_evpn *zevpn, const struct ethaddr *mac)
{
	mac_route_with(zevpn, mac, 0);
}

static void mac_route_ends(struct zebra_evpn *zevpn, const struct ethaddr *mac)
{
	struct ipaddr node = vtep(8);

	zebra_evpn_rem_macip_del(zevpn->vni, mac, 0, NULL, &node, 1);
}

static void route_ends(struct zebra_evpn *zevpn, uint8_t last, const struct ethaddr *mac)
{
	const struct ipaddr addr = host(last);
	struct ipaddr node = vtep(8);

	zebra_evpn_rem_macip_del(zevpn->vni, mac, IPADDRSZ(&addr), &addr, &node, 1);
}

/* A route of the tenant's has the next hop, or no more */
static void next_hop(uint8_t last, const struct ethaddr *mac, bool there)
{
	struct evpn_nh_holder holder = { .vrf_id = VRF_DEFAULT };
	const struct ipaddr addr = host(last);

	str2prefix("10.9.0.0/24", &holder.p);
	if (there)
		zebra_vxlan_evpn_vrf_route_add(VRF_DEFAULT, mac, &addr, &holder, 1);
	else
		zebra_vxlan_evpn_vrf_route_del(VRF_DEFAULT, &addr, &holder);
}

static void peer_has(uint8_t last, const struct ethaddr *mac)
{
	ip = host(last);
	peer_route(mac);
}

/* The port of the segment is in the VLAN of the VNI */
static void segment_in_vlan(void)
{
	struct zebra_if *zif = bond->info;

	if (zebra_evpn_es_evi_find(zif->es_info.es, evpn))
		return;
	zebra_evpn_acc_bd_follow(evpn, br, 10);
	zebra_evpn_vl_mbr_ref(10, zif);
}

/* The kernel has a row that zebra did not ask for, and tells of it */
static void kernel_has(const struct interface *ifp, uint8_t last, enum zneigh_whose whose,
		       const struct ethaddr *mac, uint16_t state)
{
	const struct zneigh_row row = {
		.whose = whose,
		.synced = whose == ZNEIGH_SYNC,
		.state = state,
		.mac = *mac,
	};
	const struct ipaddr addr = host(last);

	kernel_put(ifp->ifindex, &addr, row);
	row_told(ifp, &addr, &row, true);
}

static void filtering(bool on)
{
	struct zebra_l2info_bridge info = { .bridge = { .vlan_aware = on } };

	/* the handler alone, the instances are where the cases put them */
	(zebra_l2_bridge_add_update)(br, &info);
	device_moved(vx);
	device_moved(vx2);
	device_moved(vx3);
}

static void vlan_of(struct interface *vxlan, vni_t vni, vlanid_t vlan)
{
	struct zebra_if *zif = vxlan->info;
	struct zebra_vxlan_vni *vnip = zebra_vxlan_if_vni_find(zif, vni);

	vnip->access_vlan = vlan;
	zebra_vxlan_if_vni_written(zif, vnip);
	device_moved(vxlan);
	zfdb_dev_kick_device(vxlan);
}

static struct interface *vxlan_new(const char *name, vni_t vni)
{
	struct interface *ifp = dev_new(name, ZEBRA_IF_VXLAN);
	struct zebra_if *zif = ifp->info;

	zif->l2info.vxl.vni_info.iftype = ZEBRA_VXLAN_IF_VNI;
	zif->l2info.vxl.vni_info.vni.vni = vni;
	zebra_vxlan_if_vni_written(zif, &zif->l2info.vxl.vni_info.vni);
	port_in(ifp);
	return ifp;
}

static struct interface *svi_new(const char *name, vlanid_t vlan)
{
	struct interface *ifp = dev_new(name, ZEBRA_IF_VLAN);
	struct zebra_if *zif = ifp->info;

	zebra_if_link_set(zif, br);
	zif->link_ifindex = br->ifindex;
	zif->l2info.vl.vid = vlan;
	zebra_l2_upper_set(zif);
	device_told(ifp);
	return ifp;
}

/* How often all instances were looked through */
static unsigned int walks;

__typeof__(hash_iterate) __real_hash_iterate, __wrap_hash_iterate;

void __wrap_hash_iterate(struct hash *hash, void (*fn)(struct hash_bucket *bucket, void *arg),
			 void *arg)
{
	if (hash == zrouter.l3vni_table)
		walks++;
	__real_hash_iterate(hash, fn, arg);
}

static void time_is_over(void)
{
	zfdb_look_start(0);
	settle();
}

/* Two L2 instances and a tenant, each in a VLAN of its own. The bridge filters */
static void world(void)
{
	zrouter.nhg_keep = ZEBRA_DEFAULT_NHG_KEEP_TIMER;
	vx2 = vxlan_new("vx2", 200);
	vx3 = vxlan_new("vx3", 301);
	svi10 = svi_new("svi10", 10);
	svi20 = svi_new("svi20", 20);
	svi30 = svi_new("svi30", 30);
	evpn2 = zebra_evpn_add(200);
	evpn2->key = (struct zevpn_inst_key){ ZEVPN_INST_L2, "dc", "bd200" };
	l2_on_vxlan(evpn2, vx2);
	tenant = zl3vni_add(&(struct zevpn_inst_key){ .kind = ZEVPN_INST_L3 }, 301);
	tenant->vrf_id = VRF_DEFAULT;
	zebra_vrf_lookup_by_id(VRF_DEFAULT)->l3vni = tenant->vni;
	l3_on_vxlan(tenant, vx3);
	filtering(true);
	vlan_of(vx, 100, 10);
	vlan_of(vx2, 200, 20);
	vlan_of(vx3, 301, 30);
	l2_on_svi(evpn, svi10);
	l2_on_svi(evpn2, svi20);
	l3_on_svi(tenant, svi30);
	/* its address is known */
	tenant->pair.held = true;
	assert(zl3vni_oper_up(tenant));
	settle();
	memset(kernel, 0, sizeof(kernel));
}

/* The tenant's instance goes to the VLAN and the SVI of the first bridge domain */
static void tenant_on_svi10(void)
{
	vlan_of(vx3, 301, 10);
	l3_on_svi(tenant, svi10);
	assert(zl3vni_oper_up(tenant));
}

/* No device changes its state when the bridge begins or ends to filter */
static void filtering_switches(void)
{
	static const char *const on =
		"svi10 1 remote a, svi10 4 sync c, svi20 2 remote b, svi30 3 remote c";
	/* of two L2 instances in one bridge domain the first one has it */
	static const char *const off = "br 1 remote a, br 3 remote c, br 4 sync c, svi10 4 host c";
	static const char *const back =
		"br 4 host c, svi10 1 remote a, svi10 4 sync c, svi20 2 remote b, svi30 3 remote c";

	route_in(evpn, 1, &mac_a, 0);
	route_in(evpn2, 2, &mac_b, 0);
	next_hop(3, &mac_c, true);
	peer_has(4, &mac_c);
	settle();
	rows("three VLANs", on);
	/* the tenant's instance has the bridge as its SVI then */
	l3_on_svi(tenant, br);
	filtering(false);
	settle();
	rows("the bridge ends to filter", off);
	l3_on_svi(tenant, svi30);
	filtering(true);
	settle();
	/* what a peer told of a host on the SVI that is left is asked */
	rows("the bridge begins to filter", back);
}

/* The VNI goes to another VLAN: nobody speaks for the old one, or another VNI does */
static void another_vlan(void)
{
	struct interface *svi40 = svi_new("svi40", 40);

	route_in(evpn, 1, &mac_a, 0);
	route_in(evpn2, 2, &mac_b, 0);
	settle();
	vlan_of(vx, 100, 40);
	l2_on_svi(evpn, svi40);
	zfdb_dev_kick_instance(evpn->binding, vx);
	settle();
	rows("the VNI gets another VLAN", "svi20 2 remote b, svi40 1 remote a");
	vlan_of(vx2, 200, 10);
	l2_on_svi(evpn2, svi10);
	zfdb_dev_kick_instance(evpn2->binding, vx2);
	settle();
	rows("another VNI gets the VLAN it had", "svi10 2 remote b, svi40 1 remote a");
}

/* The kernel asks the host of a row, and the host is there or not */
static void host_is_asked(const char *name, struct interface *svi, uint8_t last, bool there)
{
	const struct ipaddr addr = host(last);
	struct kernel_row *at = kernel_find(svi->ifindex, &addr);
	bool ok = at && at->row.state == NUD_PROBE;

	printf("%s, %s: %s\n", ipv6 ? "IPv6" : "IPv4", name, ok ? "OK" : "failed");
	failed |= !ok;
	if (!at)
		return;
	if (there)
		kernel_has(svi, last, ZNEIGH_HOSTS, &at->row.mac, NUD_REACHABLE);
	else
		kernel_drop(at);
	settle();
}

static void other_has(const char *name, uint8_t last, bool want)
{
	const struct ipaddr addr = host(last);
	const struct zebra_neigh *n = zebra_evpn_neigh_lookup(evpn2, &addr);
	bool ok = (n && zebra_evpn_neigh_is_local(n)) == want;

	printf("%s, %s: %s\n", ipv6 ? "IPv6" : "IPv4", name, ok ? "OK" : "failed");
	failed |= !ok;
}

/*
 * A peer told of two hosts, then the VNI goes to another VLAN and another VNI
 * gets the one it had. Who still answers in the VLAN is a host of the other VNI
 */
static void asked_for_another(void)
{
	struct interface *svi40 = svi_new("svi40", 40);

	peer_has(1, &mac_a);
	peer_has(2, &mac_b);
	settle();
	rows("a peer has two hosts", "svi10 1 sync a, svi10 2 sync b");
	zebra_evpn_neigh_del_all(evpn, 1, DEL_ALL_NEIGH, NULL);
	vlan_of(vx, 100, 40);
	l2_on_svi(evpn, svi40);
	zneigh_kick_vlan(br, 10);
	settle();
	rows("nobody knows of them any more", "svi10 1 host a, svi10 2 host b");
	vlan_of(vx2, 200, 10);
	l2_on_svi(evpn2, svi10);
	host_is_asked("the kernel asks the one that is there", svi10, 1, true);
	host_is_asked("the kernel asks the one that is away", svi10, 2, false);
	rows("the one that is away has no row", "svi10 1 host a");
	other_has("the one that answers is a host of the other VNI", 1, true);
	other_has("the one that is away is not", 2, false);
}

/* One address is a host's and a next hop's, on an SVI that both instances have */
static void shared_svi(void)
{
	tenant_on_svi10();
	route_in(evpn, 1, &mac_a, 0);
	next_hop(1, &mac_c, true);
	settle();
	rows("a host's address becomes a next hop", "svi10 1 remote c");
	next_hop(1, &mac_c, false);
	settle();
	rows("the next hop goes, the host stays", "svi10 1 remote a");
	route_ends(evpn, 1, &mac_a);
	next_hop(1, &mac_c, true);
	route_in(evpn, 1, &mac_a, 0);
	settle();
	rows("a next hop's address becomes a host's", "svi10 1 remote c");
	route_ends(evpn, 1, &mac_a);
	settle();
	rows("the host goes, the next hop stays", "svi10 1 remote c");
	mac_learned(plain_port(), &mac_b);
	kernel_has(svi10, 2, ZNEIGH_HOSTS, &mac_b, NUD_REACHABLE);
	ip = host(2);
	check("a host is heard on a shared SVI", "local b");
}

static void gateway_takes(bool lets_go_first)
{
	struct zebra_mac *mac;

	kernel_has(svi10, 1, ZNEIGH_HOSTS, &mac_a, NUD_REACHABLE);
	peer_has(2, &mac_a);
	settle();
	rows(lets_go_first ? "two hosts have a MAC again" : "two hosts have a MAC",
	     "svi10 1 host a, svi10 2 sync a");
	mac = zebra_evpn_mac_lookup(evpn, &mac_a);
	zebra_evpn_rcv_owner_taking(evpn, &mac_a, NULL);
	zebra_evpn_neigh_release_mac(evpn, mac);
	mac->own.gateway = true;
	if (lets_go_first) {
		mac->own.gateway = false;
		settle();
		rows("a gateway set lets go of it at once", "svi10 1 host a");
		return;
	}
	settle();
	rows("a gateway set takes it", "");
	mac->own.gateway = false;
	settle();
	rows("the set lets go", "");
}

static void gateway_lets_go_late(void)
{
	gateway_takes(false);
}

static void gateway_lets_go_first(void)
{
	gateway_takes(true);
}

/* zebra and bgpd start again: hosts' routes, "complete", the tenant's routes, the time */
static char order[5];

static void both_restart(void)
{
	char name[128];
	struct ipaddr addr = host(3);
	bool kept = true, over = false;

	zrouter.graceful_restart = true;
	kernel_has(svi10, 1, ZNEIGH_REMOTE, &mac_a, NUD_NOARP);
	kernel_has(svi10, 9, ZNEIGH_REMOTE, &mac_b, NUD_NOARP);
	kernel_has(svi30, 3, ZNEIGH_REMOTE, &mac_c, NUD_NOARP);
	settle();
	for (const char *at = order; *at; at++) {
		if (*at == 'H')
			route_in(evpn, 1, &mac_a, 0);
		else if (*at == 'C')
			zebra_evpn_stale_entries_cleanup(RIB_CUT_ZEBRA_START);
		else if (*at == 'T')
			next_hop(3, &mac_c, true);
		else
			time_is_over();
		over |= *at == 'O';
		settle();
		if (!over && !kernel_find(svi30->ifindex, &addr))
			kept = false;
	}
	snprintfrr(name, sizeof(name), "both start again, %s, the next hop", order);
	printf("%s, %s: %s\n", ipv6 ? "IPv6" : "IPv4", name, kept ? "OK" : "failed");
	if (!kept) {
		printf("  its row was deleted before the time\n");
		failed = 1;
	}
	snprintfrr(name, sizeof(name), "both start again, %s", order);
	rows(name, "svi10 1 remote a, svi30 3 remote c");
}

/* The kernel takes all rows of the device */
static void rows_go(const struct interface *ifp)
{
	for (unsigned int i = 0; i < array_size(kernel); i++)
		if (kernel[i].there && kernel[i].ifp == ifp)
			kernel_drop(&kernel[i]);
}

static void svi_in_vrf(struct vrf *vrf, bool deletes_first)
{
	if (deletes_first)
		rows_go(svi10);
	else
		for (unsigned int i = 0; i < array_size(kernel); i++)
			if (kernel[i].there && kernel[i].ifp == svi10)
				kernel[i].there = false;
	svi10->vrf = vrf;
	zebra_vxlan_svi_vrf_changed(svi10);
	for (uint8_t last = 1; !deletes_first && last <= 3; last++) {
		const struct zneigh_row row = {
			.whose = ZNEIGH_REMOTE,
			.state = NUD_NOARP,
			.mac = last == 1 ? mac_a : mac_c,
		};
		const struct ipaddr addr = host(last);

		row_told(svi10, &addr, &row, false);
	}
	settle();
}

static void svi_moves(void)
{
	struct vrf *red = vrf_get(7, "red"), *home = svi10->vrf;

	tenant_on_svi10();
	route_in(evpn, 1, &mac_a, 0);
	next_hop(3, &mac_c, true);
	settle();
	rows("an SVI of both", "svi10 1 remote a, svi10 3 remote c");
	for (unsigned int i = 0; i < 2; i++) {
		svi_in_vrf(red, !i);
		rows(i ? "another VRF, heard before the deletes"
		       : "another VRF, heard behind the deletes",
		     "svi10 1 remote a");
		svi_in_vrf(home, !i);
		rows(i ? "back again, heard before the deletes" : "back, heard behind the deletes",
		     "svi10 1 remote a, svi10 3 remote c");
	}
}

static void device_ends(const struct interface *ifp)
{
	struct zebra_dplane_ctx *ctx = dplane_ctx_alloc();

	dplane_ctx_set_op(ctx, DPLANE_OP_INTF_DELETE);
	dplane_ctx_set_status(ctx, ZEBRA_DPLANE_REQUEST_QUEUED);
	dplane_ctx_set_ifname(ctx, ifp->name);
	dplane_ctx_set_ifindex(ctx, ifp->ifindex);
	dplane_ctx_set_ifp_family(ctx, AF_UNSPEC);
	zevpn_dev_intake(ctx);
	dplane_ctx_fini(&ctx);
}

/* The SVI is deleted and made again: no row of the old device is one of the new one's */
static void svi_anew(void)
{
	size_t kept;

	tenant_on_svi10();
	route_in(evpn, 1, &mac_a, 0);
	next_hop(3, &mac_c, true);
	settle();
	device_ends(svi10);
	kept = zfdb_table_count(zneigh_table());
	printf("%s, nothing is kept of a device that has ended: %s\n", ipv6 ? "IPv6" : "IPv4",
	       kept ? "failed" : "OK");
	if (kept)
		failed = 1;
	memset(kernel, 0, sizeof(kernel));
	device_told(svi10);
	settle();
	zebra_vxlan_svi_up(svi10);
	settle();
	rows("an SVI of both is made again", "svi10 1 remote a, svi10 3 remote c");
}

/* The device ends with a write out, and another one gets its number */
static void index_again(void)
{
	unsigned int before;

	route_in(evpn, 1, &mac_a, 0);
	work();
	svi10->flags = 0;
	l2_on_svi(evpn, NULL);
	device_ends(svi10);
	((struct zebra_if *)svi10->info)->l2info.vl.vid = 40;
	zebra_l2_upper_set(svi10->info);
	device_told(svi10);
	answer_all();
	memset(kernel, 0, sizeof(kernel));
	before = neigh_operations;
	settle();
	printf("%s, a late answer for a device that ended asks for nothing: %s\n",
	       ipv6 ? "IPv6" : "IPv4", before == neigh_operations ? "OK" : "failed");
	if (before != neigh_operations)
		failed = 1;
	rows("the new device has the number of the old one", "");
}

/* The rows of the devices and of the bridge are out too, and nothing is answered */
static void all_is_asked(void)
{
	for (unsigned int i = 0; i < 3; i++)
		work();
}

/* What was asked for a row of the kind and is taken back, of all that was */
static void taken_back(const char *name, enum dplane_op_e op, unsigned int want)
{
	unsigned int back = 0, all = 0;

	for (unsigned int i = 0; i < n_asked; i++) {
		all += dplane_ctx_get_op(asked[i]) == op;
		back += dplane_ctx_get_op(asked[i]) == op && dplane_ctx_is_withdrawn(asked[i]);
	}
	printf("%s, %s: %s\n", ipv6 ? "IPv6" : "IPv4", name, all && back == want ? "OK" : "failed");
	if (!all || back != want) {
		printf("  %u of %u, wanted %u\n", back, all, want);
		failed = 1;
	}
}

/*
 * A write names its device by the index, and it can wait in the dataplane's
 * queue. When the device ends it is taken back: the next device with the index
 * gets no row of the old one. That of another device goes on.
 */
static void queued_when_the_device_ends(void)
{
	mac_route_in(evpn, &mac_a);
	mac_route_in(evpn2, &mac_b);
	route_in(evpn, 1, &mac_a, 0);
	route_in(evpn2, 2, &mac_b, 0);
	all_is_asked();
	taken_back("the writes are queued", DPLANE_OP_NEIGH_SET, 0);
	svi10->flags = 0;
	l2_on_svi(evpn, NULL);
	device_ends(svi10);
	taken_back("that of the SVI that ended is taken back", DPLANE_OP_NEIGH_SET, 1);
	taken_back("no row of a VXLAN device is", DPLANE_OP_FDB_DEV_SET, 0);
	taken_back("no row of the bridge is", DPLANE_OP_FDB_BR_SET, 0);
	((struct zebra_if *)svi10->info)->l2info.vl.vid = 40;
	zebra_l2_upper_set(svi10->info);
	device_told(svi10);
	settle();
	rows("a new SVI has the index, in another VLAN", "svi20 2 remote b");
}

static void queued_when_a_vxlan_device_ends(void)
{
	mac_route_in(evpn, &mac_a);
	mac_route_in(evpn2, &mac_b);
	route_in(evpn, 1, &mac_a, 0);
	route_in(evpn2, 2, &mac_b, 0);
	all_is_asked();
	device_ends(vx2);
	taken_back("the row of the VXLAN device that ended is taken back", DPLANE_OP_FDB_DEV_SET,
		   1);
	taken_back("the row of an SVI is not", DPLANE_OP_NEIGH_SET, 0);
	device_ends(br);
	taken_back("the rows of the bridge that ended are taken back", DPLANE_OP_FDB_BR_SET, 2);
}

/* The MAC leaves in front of any answer: the first write is not waited for any more */
static void forgotten_when_the_device_ends(const struct interface *ifp, enum dplane_op_e op,
					   const char *name, unsigned int want)
{
	mac_route_in(evpn, &mac_a);
	mac_route_in(evpn2, &mac_b);
	all_is_asked();
	mac_route_ends(evpn, &mac_a);
	all_is_asked();
	taken_back("a write goes on when another one follows it", op, 0);
	device_ends(ifp);
	taken_back(name, op, want);
}

static void forgotten_when_a_vxlan_device_ends(void)
{
	forgotten_when_the_device_ends(vx, DPLANE_OP_FDB_DEV_SET,
				       "both writes for a row of the VXLAN device are taken back",
				       2);
	taken_back("no row of the bridge is, with its port", DPLANE_OP_FDB_BR_SET, 0);
}

static void forgotten_when_the_bridge_ends(void)
{
	forgotten_when_the_device_ends(br, DPLANE_OP_FDB_BR_SET,
				       "all writes for rows of the bridge are taken back", 3);
}

static void nobody_reads(uint32_t id, struct zebra_dplane_ctx *ctx, void *arg)
{
}

/* The tc filters of a device are asked for by its index as well */
static void filters_queued_when_their_device_ends(void)
{
	const uint8_t cls = zevpn_req_register(nobody_reads, NULL);
	struct zebra_tc_vlans_write vlans[ZEBRA_TC_VLANS_PLACES] = {};
	const struct zebra_tc_own filter = {};

	assert(cls != ZEVPN_REQ_CLASS_NONE);
	zebra_tc_vlans_set(&vlans[ZEBRA_TC_VLANS_IN].put, 7);
	for (unsigned int i = 0; i < 2; i++) {
		const ifindex_t ifindex = i ? vx2->ifindex : vx->ifindex;

		zevpn_req_tc(cls, DPLANE_TC_OWN_CLSACT, ifindex, NULL);
		zevpn_req_tc(cls, DPLANE_TC_OWN_PUT, ifindex, &filter);
		zevpn_req_tc(cls, DPLANE_TC_OWN_DELETE, ifindex, &filter);
		zevpn_req_tc(cls, DPLANE_TC_OWN_LOOK, ifindex, NULL);
		zevpn_req_tc_vlans(cls, ifindex, vlans);
	}
	taken_back("the filters are asked for", DPLANE_OP_TC_OWN, 0);
	device_ends(vx2);
	taken_back("those of the device that ended are taken back", DPLANE_OP_TC_OWN, 5);
	device_told(vx2);
	zevpn_req_tc(cls, DPLANE_TC_OWN_PUT, vx2->ifindex, &filter);
	taken_back("the next device with the index gets its own", DPLANE_OP_TC_OWN, 5);
	device_ends(vx2);
	taken_back("until it ends", DPLANE_OP_TC_OWN, 6);
}

/* A write that a newer one replaces is not taken back: the kernel may have it */
static void queued_when_the_wish_changes(void)
{
	route_in(evpn, 1, &mac_a, 0);
	work();
	route_in(evpn, 1, &mac_b, 0);
	work();
	taken_back("a write that another one follows goes on", DPLANE_OP_NEIGH_SET, 0);
	settle();
	rows("the last route has the row", "svi10 1 remote b");
}

/* A synchronized row is told while the route of a remote host is on its way to the kernel */
static void old_row_and_route(void)
{
	static const char *const names[] = { "before the write is sent", "while it is out",
					     "behind it" };
	char name[128];

	for (unsigned int i = 0; i < array_size(names); i++) {
		const struct zneigh_row old = {
			.whose = ZNEIGH_SYNC,
			.synced = true,
			.state = NUD_PROBE,
			.mac = mac_a,
		};
		const struct ipaddr addr = host(i + 1);

		peer_has(i + 1, &mac_a);
		settle();
		route_in(evpn, i + 1, &mac_b, 0);
		if (i > 0)
			work();
		if (i > 1)
			answer_all();
		row_told(svi10, &addr, &old, true);
		settle();
		snprintfrr(name, sizeof(name), "the old row is told %s", names[i]);
		check(name, "remote b");
	}
	rows("the kernel has the remote host",
	     "svi10 1 remote b, svi10 2 remote b, svi10 3 remote b");
}

/* What the kernel says of a synchronized row is a word of its host's only if it is a new one */
static void row_of_an_earlier_zebra(void)
{
	/* the row was there before this zebra has started */
	mac_learned(bond, &mac_a);
	mac_learned(bond, &mac_c);
	peer_has(1, &mac_b);
	kernel_has(svi10, 1, ZNEIGH_SYNC, &mac_a, NUD_STALE);
	check("an earlier zebra's row, read behind the peer's word",
	      "local b by the peer not active");

	kernel_has(svi10, 2, ZNEIGH_SYNC, &mac_a, NUD_STALE);
	peer_has(2, &mac_b);
	kernel_has(svi10, 2, ZNEIGH_SYNC, &mac_a, NUD_PROBE);
	check("an earlier zebra's row, told again behind the peer's word",
	      "local b by the peer not active");

	kernel_has(svi10, 3, ZNEIGH_SYNC, &mac_a, NUD_REACHABLE);
	ip = host(3);
	check("an earlier zebra's row, its host answers", "local a");
	peer_has(3, &mac_b);
	kernel_has(svi10, 3, ZNEIGH_SYNC, &mac_a, NUD_STALE);
	check("an earlier zebra's row, its host does not answer behind the peer's word",
	      "local b by the peer not active");

	kernel_has(svi10, 4, ZNEIGH_SYNC, &mac_a, NUD_STALE);
	peer_has(4, &mac_b);
	work();
	kernel_has(svi10, 4, ZNEIGH_SYNC, &mac_a, NUD_PROBE);
	check("an earlier zebra's row, told while the write is out",
	      "local b by the peer not active");

	settle();
	rows("the kernel has what the peer says",
	     "svi10 1 sync b, svi10 2 sync b, svi10 3 sync b, svi10 4 sync b");

	/* the kernel has had the new MAC, so any other is newer */
	ip = host(1);
	kernel_has(svi10, 1, ZNEIGH_SYNC, &mac_c, NUD_STALE);
	check("the host says a new MAC", "local c not active");
	ip = host(2);
	kernel_has(svi10, 2, ZNEIGH_SYNC, &mac_a, NUD_STALE);
	check("the host says the MAC from before the start", "local a not active");
	ip = host(3);
	row_told(svi10, &ip, &(struct zneigh_row){ .state = NUD_FAILED }, true);
	peer_has(3, &mac_b);
	kernel_has(svi10, 3, ZNEIGH_SYNC, &mac_c, NUD_STALE);
	check("the host says a new MAC behind a time without an answer", "local c not active");

	/* the MAC that it said is the row's by then */
	peer_has(1, &mac_b);
	kernel_has(svi10, 1, ZNEIGH_SYNC, &mac_c, NUD_PROBE);
	check("a step of the row with the host's MAC, behind the peer's word",
	      "local b by the peer not active");

	/* nothing was written for this one */
	kernel_has(svi10, 5, ZNEIGH_SYNC, &mac_a, NUD_REACHABLE);
	kernel_has(svi10, 5, ZNEIGH_SYNC, &mac_c, NUD_STALE);
	ip = host(5);
	check("the host of an earlier zebra's row says a new MAC", "local c not active");
}

static void active(const char *name, bool want)
{
	const struct ipaddr addr = host(1);
	const struct zebra_neigh *n = zebra_evpn_neigh_lookup(evpn2, &addr);
	bool ok = n && IS_ZEBRA_NEIGH_ACTIVE(n) == want;

	printf("%s, %s: %s\n", ipv6 ? "IPv6" : "IPv4", name, ok ? "OK" : "failed");
	failed |= !ok;
}

/* A remote host is active once the kernel can have its row */
static void before_its_svi(void)
{
	const struct ipaddr addr = host(1);
	struct interface *svi40;
	struct zebra_neigh *n;

	vlan_of(vx2, 200, 40);
	route_in(evpn2, 1, &mac_a, 0);
	active("a remote host without an SVI is not active", false);
	n = zebra_evpn_neigh_lookup(evpn2, &addr);
	zebra_vrf_get_evpn()->dad_freeze = true;
	n->dad_duplicate = true;
	zebra_evpn_neigh_dad_policy(evpn2, n, false);
	zebra_evpn_neigh_dad_release(evpn2, n);
	active("nor when it is held and let go", false);
	svi40 = svi_new("svi40", 40);
	device_moved(vx2);
	zebra_vxlan_svi_up(svi40);
	active("it is when the SVI comes", true);
	settle();
	rows("the SVI comes behind the route", "svi40 1 remote a");
	route_in(evpn2, 1, &mac_b, 0);
	active("and stays so with a new MAC", true);
}

/* Each change of one entry brings the row to it, whatever the kernel had */
static void one_entry(void)
{
	const struct ipaddr addr = host(1);
	struct zebra_neigh *n;

	kernel_has(svi10, 1, ZNEIGH_HOSTS, &mac_b, NUD_STALE);
	settle();
	rows("a host of the kernel's own", "svi10 1 host b");
	peer_has(1, &mac_b);
	settle();
	rows("a peer of the segment has it", "svi10 1 sync b");
	route_in(evpn, 1, &mac_a, 0);
	settle();
	rows("it moves to another node", "svi10 1 remote a");
	n = zebra_evpn_neigh_lookup(evpn, &addr);
	rows_go(svi10);
	settle();
	rows("somebody deletes the row", "svi10 1 remote a");
	zebra_vrf_get_evpn()->dad_freeze = true;
	n->dad_duplicate = true;
	zebra_evpn_neigh_dad_policy(evpn, n, false);
	settle();
	rows("it is frozen", "");
	zebra_evpn_neigh_dad_release(evpn, n);
	settle();
	rows("it is let go", "svi10 1 remote a");
	mac_learned(plain_port(), &mac_c);
	kernel_has(svi10, 1, ZNEIGH_HOSTS, &mac_c, NUD_REACHABLE);
	settle();
	check("a host here has the address", "local c");
	rows("the host's row is the kernel's", "svi10 1 host c");
}

/* The peer knows the host from others alone, and a host that is a router */
static void proxy_and_router(void)
{
	ip = host(1);
	peer_says(&mac_a, ZEBRA_MACIP_TYPE_PROXY_ADVERT);
	route_in(evpn, 2, &mac_b, ZEBRA_MACIP_TYPE_GW);
	settle();
	rows("a peer has it by proxy, another host is a router",
	     ipv6 ? "svi10 1 sync a, svi10 2 remote b router" : "svi10 1 sync a, svi10 2 remote b");
	route_in(evpn, 2, &mac_b, 0);
	settle();
	rows("it is no router any more", "svi10 1 sync a, svi10 2 remote b");
}

/* Zebra puts its mark on the row of a host that has become a router, and has not heard of that */
static void router_not_heard(void)
{
	const struct ipaddr addr = host(1);

	mac_learned(bond, &mac_a);
	kernel_has(svi10, 1, ZNEIGH_HOSTS, &mac_a, NUD_REACHABLE);
	settle();
	peer_has(1, &mac_a);
	kernel_find(svi10->ifindex, &addr)->row.router = true;
	settle();
	rows("a peer has the host too, which is a router by now", "svi10 1 sync a router");
}

/* A peer that knew the host from others alone lets go: the row is the kernel's own again */
static void proxy_lets_go(void)
{
	kernel_has(svi10, 1, ZNEIGH_HOSTS, &mac_a, NUD_REACHABLE);
	settle();
	ip = host(1);
	peer_says(&mac_a, ZEBRA_MACIP_TYPE_PROXY_ADVERT);
	settle();
	rows("a peer has a host of this node by proxy", "svi10 1 sync a");
	peer_lets_go(&mac_a);
	settle();
	rows("the peer lets go", "svi10 1 host a");
}

/*
 * A peer has a host of this node for a moment: the route ends before zebra has
 * written the row. The kernel tells of a host's row when it changes, so zebra
 * would not hear of the host again while the old row is there.
 */
static void moves_for_a_moment(void)
{
	kernel_has(svi10, 1, ZNEIGH_HOSTS, &mac_a, NUD_REACHABLE);
	kernel_has(svi10, 2, ZNEIGH_HOSTS, &mac_b, NUD_REACHABLE);
	kernel_has(svi10, 3, ZNEIGH_HOSTS, &mac_c, NUD_REACHABLE);
	settle();
	rows("three hosts of this node", "svi10 1 host a, svi10 2 host b, svi10 3 host c");

	route_in(evpn, 1, &mac_a, 0);
	route_ends(evpn, 1, &mac_a);
	settle();
	rows("a peer has one for a moment", "svi10 2 host b, svi10 3 host c");
	kernel_has(svi10, 1, ZNEIGH_HOSTS, &mac_a, NUD_REACHABLE);
	settle();
	rows("it speaks here again", "svi10 1 host a, svi10 2 host b, svi10 3 host c");

	/* the kernel has told of it once more before the row is written */
	route_in(evpn, 2, &mac_b, 0);
	route_ends(evpn, 2, &mac_b);
	kernel_has(svi10, 2, ZNEIGH_HOSTS, &mac_b, NUD_STALE);
	settle();
	rows("the next one speaks at once", "svi10 1 host a, svi10 2 host b, svi10 3 host c");

	/* with another MAC there */
	route_in(evpn, 3, &mac_a, 0);
	route_ends(evpn, 3, &mac_a);
	settle();
	rows("a peer has the last one's address for a moment", "svi10 1 host a, svi10 2 host b");
}

/* A duplicate that is held gives nothing up: the host keeps its row until zebra lets the address go */
static void held_beside_a_host(void)
{
	const struct ipaddr addr = host(1);
	struct zebra_neigh *n;

	kernel_has(svi10, 1, ZNEIGH_HOSTS, &mac_a, NUD_REACHABLE);
	settle();
	n = zebra_evpn_neigh_lookup(evpn, &addr);
	zebra_vrf_get_evpn()->dad_freeze = true;
	n->dad_duplicate = true;
	zebra_evpn_neigh_dad_policy(evpn, n, false);
	settle();
	rows("a host's address is held", "svi10 1 host a");
	route_in(evpn, 1, &mac_b, 0);
	settle();
	rows("a peer has the address that is held", "svi10 1 host a");
	zebra_evpn_neigh_dad_release(evpn, n);
	settle();
	rows("the peer's address is let go", "svi10 1 remote b");
}

/* The same with a route that ends before zebra has looked at the row */
static void held_for_a_moment(void)
{
	const struct ipaddr addr = host(1);
	struct zebra_neigh *n;

	kernel_has(svi10, 1, ZNEIGH_HOSTS, &mac_a, NUD_REACHABLE);
	settle();
	n = zebra_evpn_neigh_lookup(evpn, &addr);
	zebra_vrf_get_evpn()->dad_freeze = true;
	n->dad_duplicate = true;
	zebra_evpn_neigh_dad_policy(evpn, n, false);
	route_in(evpn, 1, &mac_a, 0);
	route_ends(evpn, 1, &mac_a);
	settle();
	rows("a peer has it for a moment while it is held", "svi10 1 host a");
}

/* The last route of a host ends, and a gateway set takes the address of another one */
static void hosts_go(void)
{
	const struct ipaddr addr = host(2);
	struct zebra_mac *mac;

	route_in(evpn, 1, &mac_a, 0);
	route_in(evpn, 2, &mac_b, 0);
	settle();
	rows("two hosts of another node", "svi10 1 remote a, svi10 2 remote b");
	route_ends(evpn, 1, &mac_a);
	settle();
	rows("the route of one ends", "svi10 2 remote b");
	mac = zebra_evpn_mac_add(evpn, &mac_c);
	mac->own.gateway = true;
	zebra_evpn_neigh_irb_set(evpn, &addr, mac, svi10->ifindex, ZEBRA_NEIGH_IRB, 0);
	settle();
	rows("a gateway set takes the address of the other one", "");
}

/* What the show of the address says of its row */
static void shown(const char *name, uint8_t last, const char *want)
{
	struct json_object *json = json_object_new_object(), *row = NULL, *value = NULL;
	const struct ipaddr addr = host(last);
	const struct zebra_neigh *n = zebra_evpn_neigh_lookup(evpn, &addr);
	char buf[64] = "nothing";
	bool ok;

	if (n)
		zebra_evpn_print_neigh(n, NULL, json);
	if (json_object_object_get_ex(json, "kernelRow", &row)) {
		json_object_object_get_ex(row, "state", &value);
		snprintfrr(buf, sizeof(buf), "%s%s", json_object_get_string(value),
			   json_object_object_get_ex(row, "nextTryMsecs", NULL) ? ", again" : "");
		if (json_object_object_get_ex(row, "errno", &value))
			csnprintfrr(buf, sizeof(buf), " %d", json_object_get_int(value));
	}
	json_object_free(json);
	ok = !strcmp(buf, want);
	printf("%s, the show, %s: %s\n", ipv6 ? "IPv6" : "IPv4", name, ok ? "OK" : "failed");
	if (!ok) {
		printf("  got: %s\n  wanted: %s\n", buf, want);
		failed = 1;
	}
}

static void the_show(void)
{
	const struct ipaddr addr = host(1);
	struct zebra_neigh *n;
	char refused[64];

	route_in(evpn, 1, &mac_a, 0);
	work();
	shown("the kernel has not answered", 1, "waiting");
	settle();
	shown("a host of another node", 1, "stands");
	n = zebra_evpn_neigh_lookup(evpn, &addr);
	zebra_vrf_get_evpn()->dad_freeze = true;
	n->dad_duplicate = true;
	zebra_evpn_neigh_dad_policy(evpn, n, false);
	settle();
	shown("it is frozen", 1, "none");
	kernel_refuses = EINVAL;
	zebra_evpn_neigh_dad_release(evpn, n);
	settle();
	snprintfrr(refused, sizeof(refused), "refused, again %d", EINVAL);
	shown("the kernel refuses it", 1, refused);
	kernel_refuses = 0;
	kernel_has(svi10, 2, ZNEIGH_HOSTS, &mac_b, NUD_REACHABLE);
	settle();
	shown("a host here", 2, "none");
	kernel_has(svi10, 3, ZNEIGH_SYNC, &mac_c, NUD_REACHABLE);
	settle();
	shown("a row from before the start", 3, "asleep");
	vlan_of(vx, 100, 0);
	settle();
	shown("the VNI has no VLAN", 1, "none");
}

/* The kernel tells of a neighbor, a route changes it: that costs the same with any number of tenants */
static void no_walk(const char *name, const struct interface *svi, uint8_t last,
		    const struct ethaddr *mac)
{
	const struct ipaddr addr = host(last);

	walks = 0;
	kernel_has(svi, last, ZNEIGH_HOSTS, mac, NUD_REACHABLE);
	zneigh_kick_on(svi, &addr);
	printf("%s, no look through all instances, %s: %s\n", ipv6 ? "IPv6" : "IPv4", name,
	       walks ? "failed" : "OK");
	if (walks) {
		printf("  %u\n", walks);
		failed = 1;
	}
}

static void asks_no_instance(void)
{
	struct interface *svi40 = svi_new("svi40", 40);

	next_hop(3, &mac_c, true);
	settle();
	no_walk("a host", svi10, 1, &mac_a);
	no_walk("a next hop", svi30, 3, &mac_c);
	/* the first neighbor there can look, not each one */
	kernel_has(svi40, 2, ZNEIGH_HOSTS, &mac_b, NUD_REACHABLE);
	no_walk("an SVI of no instance", svi40, 1, &mac_b);
}

/* ---- a VLAN that has had two VNIs ---- */

/* The table of the bridge's VLANs names the VNI that was there first, and none once that has gone */
static void rows_of_the_second(const char *devices)
{
	const struct ipaddr addr = host(1);
	char name[128];

	l2_on_svi(evpn2, svi10);
	zfdb_dev_kick_instance(evpn2->binding, evpn2->binding->vxlan_if);
	route_in(evpn2, 1, &mac_a, 0);
	settle();
	snprintfrr(name, sizeof(name), "the first VNI of a VLAN has gone, %s", devices);
	rows(name, "svi10 1 remote a");
	zebra_evpn_add_update_local_mac(evpn2, plain_port(), &mac_b, 10, false, false, false,
					zebra_evpn_mac_lookup(evpn2, &mac_b));
	kernel_has(svi10, 1, ZNEIGH_HOSTS, &mac_b, NUD_REACHABLE);
	kernel_has(svi10, 2, ZNEIGH_HOSTS, &mac_c, NUD_REACHABLE);
	settle();
	snprintfrr(name, sizeof(name), "a host is heard there, %s", devices);
	rows(name, "svi10 1 host b, svi10 2 host c");
	snprintfrr(name, sizeof(name), "there, %s", devices);
	no_walk(name, svi10, 3, &mac_c);
	zebra_evpn_neigh_del(evpn2, zebra_evpn_neigh_lookup(evpn2, &addr));
	route_in(evpn2, 1, &mac_a, 0);
	settle();
	route_ends(evpn2, 1, &mac_a);
	settle();
	snprintfrr(name, sizeof(name), "a route ends there, %s", devices);
	rows(name, "svi10 2 host c, svi10 3 host c");
}

static void two_in_a_vlan(void)
{
	const struct ipaddr addr = host(9);

	l2_on_vxlan(evpn2, NULL);
	vlan_of(vx2, 200, 10);
	vlan_of(vx, 100, 0);
	vlan_of(vx, 100, 10);
	vlan_of(vx, 100, 0);
	/* no instance yet has the device: nobody has this neighbor */
	kernel_has(svi10, 9, ZNEIGH_HOSTS, &mac_c, NUD_REACHABLE);
	kernel_drop(kernel_find(svi10->ifindex, &addr));
	l2_on_vxlan(evpn2, vx2);
	rows_of_the_second("a device for each");
}

/* A device with both VNIs. The kernel is asked for its rows as for those of the others */
static struct interface *single_new(const char *name, vni_t first, vni_t second)
{
	struct zebra_vxlan_vni vnis[] = { { .vni = first }, { .vni = second } };
	struct interface *single = dev_new(name, ZEBRA_IF_VXLAN);
	struct hash *table = zebra_vxlan_vni_table_create();
	struct zebra_if *zif = single->info;

	for (unsigned int i = 0; i < array_size(vnis); i++) {
		(void)hash_get(table, &vnis[i], zebra_vxlan_vni_alloc);
		zebra_vxlan_if_vni_written(zif, &vnis[i]);
	}
	zif->l2info.vxl.vni_info.iftype = ZEBRA_VXLAN_IF_SVD;
	zif->l2info.vxl.vni_info.vni_table = table;
	port_in(single);
	return single;
}

static struct interface *tenant_on_a_single_one(void)
{
	struct interface *single = single_new("vxs", 301, 302);

	vlan_of(vx3, 301, 0);
	l3_on_vxlan(tenant, single);
	vlan_of(single, 301, 30);
	assert(zl3vni_oper_up(tenant));
	next_hop(3, &mac_c, true);
	settle();
	rows("a next hop on a single VXLAN device", "svi30 3 remote c, vxs 3 remote c");
	return single;
}

/*
 * The next hops of all tenants on a single VXLAN device are neighbors of the
 * device too. A row of theirs that the kernel does not let go is not forgotten.
 */
static void next_hop_of_a_single_device_is_kept(void)
{
	const struct interface *single = tenant_on_a_single_one();

	kernel_keeps = EBUSY;
	next_hop(3, &mac_c, false);
	settle();
	/* as behind its time */
	zebra_vxlan_svd_nh_device_ends(single);
	settle();
	rows("the kernel refuses to delete the row", "svi30 3 remote c, vxs 3 remote c");
	kernel_keeps = 0;
	pause_over();
	rows("the next try is taken", "");
}

static void next_hop_of_a_single_device_is_refused(void)
{
	struct interface *single = tenant_on_a_single_one();
	struct ipaddr addr = host(3);

	next_hop(3, &mac_c, false);
	settle();
	rows("the route is gone, the time of the row is not over", "vxs 3 remote c");
	zebra_vxlan_svd_nh_device_ends(single);
	settle();
	rows("the route is gone", "");
	kernel_refuses = ENOBUFS;
	next_hop(3, &mac_a, true);
	settle();
	rows("the kernel refuses the row", "");
	kernel_refuses = 0;
	pause_over();
	rows("the next try to write it is taken", "svi30 3 remote a, vxs 3 remote a");
	next_hop(3, &mac_b, true);
	settle();
	rows("its router has another MAC", "svi30 3 remote b, vxs 3 remote b");
	kernel_drop(kernel_find(single->ifindex, &addr));
	settle();
	rows("the row on the device goes, not by zebra", "svi30 3 remote b, vxs 3 remote b");
	kernel_has(single, 3, ZNEIGH_HOSTS, &mac_c, NUD_REACHABLE);
	settle();
	rows("somebody writes another MAC into it", "svi30 3 remote b, vxs 3 remote b");
	zl3vni_svd_hold(tenant, true);
	settle();
	rows("it is up again", "svi30 3 remote b, vxs 3 remote b");
}

/* A row that is nobody's next hop: an earlier zebra's goes, somebody else's stays */
static void other_rows_of_a_single_device(void)
{
	struct interface *single = tenant_on_a_single_one();

	kernel_has(single, 4, ZNEIGH_REMOTE, &mac_a, NUD_NOARP);
	kernel_has(single, 5, ZNEIGH_HOSTS, &mac_b, NUD_REACHABLE);
	settle();
	time_is_over();
	settle();
	rows("an earlier zebra's row is inherited",
	     "svi30 3 remote c, vxs 3 remote c, vxs 4 remote a, vxs 5 host b");
	/* as behind its time */
	zebra_vxlan_svd_nh_device_ends(single);
	settle();
	rows("rows of a single VXLAN device for no next hop",
	     "svi30 3 remote c, vxs 3 remote c, vxs 5 host b");
}

static void host_is(const char *name, uint8_t last, const char *want)
{
	ip = host(last);
	check(name, want);
}

/* The state of the kernel's row for the address of the case */
static void state_is(const char *name, uint16_t want)
{
	const struct kernel_row *row = kernel_find(svi10->ifindex, &ip);
	bool ok = row && row->row.state == want;

	printf("%s, %s: %s\n", ipv6 ? "IPv6" : "IPv4", name, ok ? "OK" : "failed");
	failed |= !ok;
}

/* What bgpd was told of the host: it has the address, as this node's own or for a peer */
static void told_is(const char *name, uint8_t last, bool want)
{
	const struct ipaddr addr = host(last);
	struct zebra_neigh *n = zebra_evpn_neigh_lookup(evpn, &addr);
	bool told = n && n->now.said;

	printf("%s, %s, bgpd %s: %s\n", ipv6 ? "IPv6" : "IPv4", name,
	       want ? "has it" : "does not have it", told == want ? "OK" : "failed");
	failed |= told != want;
}

static void bond_macs_learned(void)
{
	mac_learned(bond, &mac_a);
	mac_learned(bond, &mac_b);
	settle();
}

/*
 * The bond gets a segment and loses it. A host there is here while it answers, as
 * long as the bond has one. The kernel says nothing by itself of a host that has not
 * answered for a while, and the rows are not read again. A host at another port has
 * nothing to do with it.
 */
static void segment_comes_and_goes(void)
{
	struct zebra_if *zif = bond->info;
	esi_t mine = own;

	zebra_evpn_es_detach(zif->es_info.es);
	mac_learned(plain_port(), &mac_c);
	bond_macs_learned();
	kernel_has(svi10, 1, ZNEIGH_HOSTS, &mac_a, NUD_STALE);
	kernel_has(svi10, 2, ZNEIGH_HOSTS, &mac_b, NUD_REACHABLE);
	kernel_has(svi10, 3, ZNEIGH_HOSTS, &mac_c, NUD_STALE);
	settle();
	host_is("without a segment a host counts that has not answered for a while", 1, "local a");
	told_is("without a segment", 1, true);

	reads = 0;
	zebra_evpn_es_attach(zif, &mine);
	settle();
	told_is("the port has a segment, it learns its MACs anew", 1, false);
	bond_macs_learned();
	host_is("the first segment comes, it does not", 1, "local a not active");
	told_is("the first segment comes", 1, false);
	host_is("one that answers does", 2, "local b");
	told_is("one that answers", 2, true);
	host_is("one at another port does", 3, "local c");
	told_is("one at another port", 3, true);

	zebra_evpn_es_detach(zif->es_info.es);
	settle();
	bond_macs_learned();
	host_is("the last segment has gone, a host has not spoken for a while", 1, "local a");
	told_is("the last segment has gone", 1, true);
	told_is("one at another port, all the time", 3, true);
	printf("%s, no row is read again: %s\n", ipv6 ? "IPv6" : "IPv4", reads ? "failed" : "OK");
	failed |= !!reads;
}

/* The bridge alone tells of a host that moves between two ports of this node */
static void moves_to_the_segment(void)
{
	const struct ipaddr gone = host(1);

	mac_learned(plain_port(), &mac_a);
	mac_learned(plain_port(), &mac_b);
	kernel_has(svi10, 1, ZNEIGH_HOSTS, &mac_a, NUD_REACHABLE);
	kernel_has(svi10, 1, ZNEIGH_HOSTS, &mac_a, NUD_STALE);
	kernel_has(svi10, 2, ZNEIGH_HOSTS, &mac_b, NUD_REACHABLE);
	settle();
	told_is("a silent host beside the segment", 1, true);
	bond_macs_learned();
	host_is("it moves to the segment", 1, "local a not active");
	told_is("it moves to the segment", 1, false);
	told_is("a host that answers moves with it", 2, true);
	mac_learned(plain_port(), &mac_a);
	mac_learned(plain_port(), &mac_b);
	settle();
	host_is("it moves back", 1, "local a");
	told_is("it moves back", 1, true);
	told_is("the other one moves back", 2, true);
	bond_macs_learned();
	kernel_has(svi10, 1, ZNEIGH_HOSTS, &mac_a, NUD_REACHABLE);
	settle();
	told_is("it answers at the segment", 1, true);
	kernel_has(svi10, 1, ZNEIGH_HOSTS, &mac_a, NUD_STALE);
	kernel_drop(kernel_find(svi10->ifindex, &gone));
	settle();
	mac_learned(plain_port(), &mac_a);
	settle();
	told_is("the kernel gives it up, and its MAC moves", 1, false);
}

/* A peer of the segment has the host too: this node speaks for it, wherever it was */
static void peer_and_place(void)
{
	mac_learned(plain_port(), &mac_a);
	kernel_has(svi10, 1, ZNEIGH_HOSTS, &mac_a, NUD_STALE);
	settle();
	ip = host(1);
	peer_says(&mac_a, 0);
	settle();
	check("a silent host, a peer of the segment has it", "local a by the peer not active");
	told_is("for the peer", 1, true);
	peer_says(&mac_a, ZEBRA_MACIP_TYPE_PROXY_ADVERT);
	settle();
	check("the peer speaks for it alone", "local a by the peer not active");
	kernel_has(svi10, 1, ZNEIGH_SYNC, &mac_a, NUD_REACHABLE);
	settle();
	check("the host answers here", "local a by the peer");
	kernel_has(svi10, 1, ZNEIGH_SYNC, &mac_a, NUD_STALE);
	settle();
	check("it is silent again, the peer has not heard it", "local a by the peer");
	pause_over();
	state_is("it is silent again, the kernel asks", NUD_PROBE);
	kernel_has(svi10, 1, ZNEIGH_SYNC, &mac_a, NUD_STALE);
	settle();
	check("it is silent again and does not answer", "local a by the peer not active");
	told_is("it is silent again and does not answer", 1, true);
}

/* The node of the segment says, or takes back, that it has the MAC, or an address with it */
static void segment_peer(const struct ipaddr *addr, const struct ethaddr *mac, uint8_t flags,
			 uint32_t seq)
{
	struct ipaddr peer = vtep(7), none = {};

	SET_FLAG(flags, ZEBRA_MACIP_TYPE_SYNC_PATH);
	zebra_evpn_rem_macip_add(evpn->vni, mac, addr ? IPADDRSZ(addr) : 0, addr, flags, 0, seq,
				 &none, &own, &peer, 1);
}

static void segment_peer_ends(const struct ipaddr *addr, const struct ethaddr *mac)
{
	struct ipaddr none = {};

	zebra_evpn_rem_macip_del(evpn->vni, mac, addr ? IPADDRSZ(addr) : 0, addr, &none, 1);
}

/* Of a word that is held, whether the other nodes of the segment are there or not */
static void hold_times(uint32_t seconds)
{
	zmh_info->neigh_hold_time = seconds;
	zmh_info->unanswered_hold_time = seconds;
}

/* The same, set by the operator: the words that are held already hear of it */
static void hold_times_set(uint32_t seconds)
{
	zebra_evpn_mh_neigh_holdtime_update(NULL, seconds, false);
	zebra_evpn_mh_unanswered_hold_set(seconds);
}

/* It says a host with this address, and is believed for no time when it has ended */
static void segment_peer_has(uint8_t last, const struct ethaddr *mac)
{
	const struct ipaddr addr = host(last);

	struct zebra_if *zif = bond->info;

	SET_FLAG(zif->es_info.es->flags, ZEBRA_EVPNES_READY_FOR_BGP);
	segment_in_vlan();
	hold_times(0);
	zmh_info->mac_hold_time = 0;
	segment_peer(NULL, mac, 0, ++sequence);
	segment_peer(&addr, mac, 0, sequence);
	settle();
}

/* An entry is there for those who want the address, and goes with the last of them */
static void last_word_ends(void)
{
	const struct ipaddr addr = host(4);

	segment_peer_has(4, &mac_a);
	host_is("an address by the peer's word alone", 4, "local a by the peer not active");
	segment_peer_ends(&addr, &mac_a);
	segment_peer_ends(NULL, &mac_a);
	pause_over();
	ip = addr;
	host_is("the peer's word has ended, and the time for it", 4,
		"local a by the peer not active");
	state_is("the peer's word has ended, the kernel asks", NUD_PROBE);
	kernel_has(svi10, 4, ZNEIGH_SYNC, &mac_a, NUD_STALE);
	settle();
	host_is("the peer's word has ended, nobody answers", 4, "none");
}

static void wrote(const char *name, unsigned int before, unsigned int want)
{
	unsigned int count = neigh_writes - before;

	printf("%s, %s, writes: %s\n", ipv6 ? "IPv6" : "IPv4", name,
	       count == want ? "OK" : "failed");
	if (count != want)
		printf("  writes: %u, wanted: %u\n", count, want);
	failed |= count != want;
}

/* zebra's clock, ahead of the real one: what zebra reads, not the event loop */
static time_t clock_ahead;
static struct event **late_timer;

__typeof__(clock_gettime) __real_clock_gettime, __wrap_clock_gettime;
__typeof__(_event_add_timer_msec) __real__event_add_timer_msec, __wrap__event_add_timer_msec;

int __wrap_clock_gettime(clockid_t id, struct timespec *now)
{
	int ret = __real_clock_gettime(id, now);

	now->tv_sec += clock_ahead;
	return ret;
}

void __wrap__event_add_timer_msec(const struct xref_eventsched *xref, struct event_loop *master,
				  void (*fn)(struct event *), void *arg, long msec,
				  struct event **tref)
{
	if (strmatch(xref->funcname, "ask_late"))
		late_timer = tref;
	__real__event_add_timer_msec(xref, master, fn, arg, msec, tref);
}

/* So much time goes by, and with it the limit of a question that is out */
static void question_is_late(void)
{
	struct event event;

	clock_ahead += ZASK_LATE_MSEC / 1000 + 1;
	if (late_timer && event_is_scheduled(*late_timer)) {
		event = **late_timer;
		event_cancel(late_timer);
		event_call(&event);
	}
	pause_over();
}

/* What the kernel tells of a question is lost: nobody waits for it for ever */
static void nothing_comes_of_a_question(void)
{
	const struct zneigh_row stale = {
		.whose = ZNEIGH_SYNC, .synced = true, .state = NUD_STALE, .mac = mac_a
	};
	const struct ipaddr addr = host(4);
	unsigned int writes;

	segment_peer_has(4, &mac_a);
	segment_peer_ends(&addr, &mac_a);
	segment_peer_ends(NULL, &mac_a);
	pause_over();
	ip = addr;
	state_is("the hold time is over, the kernel asks", NUD_PROBE);
	kernel_put(svi10->ifindex, &ip, stale);
	pause_over();
	writes = neigh_writes;
	question_is_late();
	wrote("nothing has come of the question, one more", writes, 1);
	state_is("nothing has come of the question, the kernel asks", NUD_PROBE);
	host_is("nothing has come of the question", 4, "local a by the peer not active");
	kernel_has(svi10, 4, ZNEIGH_SYNC, &mac_a, NUD_STALE);
	settle();
	host_is("nobody answers the second question", 4, "none");
}

/* A longer time is set while the question is out that ends the word without an answer */
static void longer_time_behind_the_question(void)
{
	const struct ipaddr addr = host(4);

	segment_peer_has(4, &mac_a);
	segment_peer_ends(&addr, &mac_a);
	segment_peer_ends(NULL, &mac_a);
	pause_over();
	ip = addr;
	state_is("a longer time is to be set, the kernel asks", NUD_PROBE);
	hold_times_set(1000);
	kernel_has(svi10, 4, ZNEIGH_SYNC, &mac_a, NUD_STALE);
	settle();
	host_is("a longer time is set, nobody answers", 4, "local a by the peer not active");
	hold_times_set(0);
	pause_over();
	state_is("a shorter time is set, the kernel asks", NUD_PROBE);
	kernel_has(svi10, 4, ZNEIGH_SYNC, &mac_a, NUD_STALE);
	settle();
	host_is("a shorter time is set, nobody answers", 4, "none");
}

/* A shorter time is set while nobody has the MAC of a word that is held */
static void shorter_time_without_the_mac(void)
{
	const struct ipaddr addr = host(4);

	segment_peer_has(4, &mac_a);
	mac_learned(bond, &mac_a);
	hold_times(1000);
	segment_peer_ends(&addr, &mac_a);
	segment_peer_ends(NULL, &mac_a);
	settle();
	zebra_evpn_del_local_mac(evpn, zebra_evpn_mac_lookup(evpn, &mac_a), true);
	settle();
	told_is("nobody has the MAC of a word that is held", 4, false);
	hold_times_set(0);
	mac_learned(bond, &mac_a);
	pause_over();
	ip = addr;
	told_is("the MAC of a word that is held is back", 4, true);
	state_is("the MAC of a word that is held is back, the kernel asks", NUD_PROBE);
	kernel_has(svi10, 4, ZNEIGH_SYNC, &mac_a, NUD_STALE);
	settle();
	told_is("the MAC of a word that is held is back, nobody answers", 4, false);
}

/* The kernel asks the host by itself when the question comes, and that is lost too */
static void nothing_comes_of_what_the_kernel_asks(void)
{
	struct zneigh_row row = { .whose = ZNEIGH_HOSTS, .state = NUD_PROBE, .mac = mac_a };
	unsigned int writes;

	ip = host(4);
	zneigh_start_ends();
	segment_in_vlan();
	mac_learned(bond, &mac_a);
	kernel_has(svi10, 4, ZNEIGH_HOSTS, &mac_a, NUD_REACHABLE);
	settle();
	kernel_has(svi10, 4, ZNEIGH_HOSTS, &mac_a, NUD_STALE);
	kernel_put(svi10->ifindex, &ip, row);
	writes = neigh_writes;
	pause_over();
	wrote("the kernel asks already", writes, 0);
	row.state = NUD_STALE;
	kernel_put(svi10->ifindex, &ip, row);
	pause_over();
	wrote("nothing has come of what the kernel asks, zebra waits", writes, 0);
	question_is_late();
	wrote("nothing has come of what the kernel asks, zebra asks", writes, 1);
	state_is("nothing has come of what the kernel asks, the kernel asks again", NUD_PROBE);
	told_is("nothing has come of what the kernel asks", 4, true);
}

static struct ipaddr one_of_many(unsigned int number)
{
	struct ipaddr addr = host(0);

	if (ipv6) {
		addr.ipaddr_v6.s6_addr[14] = number & 0xff;
		addr.ipaddr_v6.s6_addr[13] = number >> 8;
	} else {
		addr.ipaddr_v4.s_addr = htonl(0x0a000000 + number);
	}
	return addr;
}

/* The operations with a question that the dataplane has not answered */
static unsigned int questions_out(void)
{
	unsigned int count = 0;

	for (unsigned int i = 0; i < n_asked; i++)
		count += dplane_ctx_get_op(asked[i]) == DPLANE_OP_NEIGH_SET &&
			 dplane_ctx_get_neigh_set(asked[i])->wish.question;
	return count;
}

/* zebra starts, and reads the row that a quiet host has since before */
static void row_is_found(enum zneigh_whose whose, const struct ethaddr *mac, uint16_t state)
{
	rows_are_read = true;
	kernel_has(svi10, 4, whose, mac, state);
	rows_are_read = false;
	settle();
}

static void number_is(const char *name, uint32_t want)
{
	const struct zebra_neigh *n = zebra_evpn_neigh_lookup(evpn, &ip);
	const bool ok = n && n->loc_seq == want && n->mac && n->mac->own.seq == want;

	printf("%s, %s, its number: %s\n", ipv6 ? "IPv6" : "IPv4", name, ok ? "OK" : "failed");
	failed |= !ok;
}

static void kernel_hears_nobody(void)
{
	const struct zneigh_row row = { .there = true, .state = NUD_FAILED };

	kernel_put(svi10->ifindex, &ip, row);
	row_told(svi10, &ip, &row, true);
	settle();
}

/* Asked once in the start, by a question that has its turn. An earlier zebra may have marked it */
static void found_and_asked(enum zneigh_whose whose, const char *how)
{
	unsigned int writes = neigh_writes;
	char name[128];

	ip = host(4);
	segment_in_vlan();
	mac_learned(bond, &mac_a);
	row_is_found(whose, &mac_a, NUD_STALE);
	pause_over();
	snprintfrr(name, sizeof(name), "found at the start%s", how);
	check(name, "local a not active");
	told_is(name, 4, false);
	wrote(name, writes, 1);
	state_is(name, NUD_PROBE);
	/* the table is read more than once in a start */
	row_is_found(ZNEIGH_HOSTS, &mac_a, NUD_PROBE);
	pause_over();
	snprintfrr(name, sizeof(name), "found at the start%s, read again", how);
	wrote(name, writes, 1);
	kernel_has(svi10, 4, ZNEIGH_HOSTS, &mac_a, NUD_REACHABLE);
	settle();
	snprintfrr(name, sizeof(name), "found at the start%s, it answers", how);
	check(name, "local a");
	told_is(name, 4, true);
}

static void found_with_its_own_row(void)
{
	found_and_asked(ZNEIGH_HOSTS, "");
}

static void found_with_a_mark(void)
{
	found_and_asked(ZNEIGH_SYNC, " with a mark");
}

static void found_and_dead(void)
{
	unsigned int writes = neigh_writes;

	ip = host(4);
	segment_in_vlan();
	mac_learned(bond, &mac_a);
	row_is_found(ZNEIGH_SYNC, &mac_a, NUD_STALE);
	pause_over();
	kernel_hears_nobody();
	check("found at the start, nobody answers", "none");
	zneigh_start_ends();
	pause_over();
	wrote("found at the start, nobody answers and the start is over", writes, 1);
}

/* The bridge tells of the MAC later, or the port comes later */
static void found_in_front_of_its_mac(void)
{
	struct zebra_if *zif = bond->info;
	unsigned int writes = neigh_writes;

	ip = host(4);
	segment_in_vlan();
	UNSET_FLAG(bond->flags, IFF_RUNNING | IFF_LOWER_UP);
	zebra_evpn_es_if_oper_state_change(zif, false);
	row_is_found(ZNEIGH_SYNC, &mac_a, NUD_STALE);
	pause_over();
	wrote("found in front of its MAC", writes, 0);
	mac_learned(bond, &mac_a);
	pause_over();
	wrote("found, its port is down", writes, 0);
	told_is("found, its port is down", 4, false);
	SET_FLAG(bond->flags, IFF_RUNNING | IFF_LOWER_UP);
	zebra_evpn_es_if_oper_state_change(zif, true);
	pause_over();
	wrote("found, its port comes", writes, 1);
	state_is("found, its port comes, the kernel asks", NUD_PROBE);
	told_is("found, its port comes", 4, false);
}

/* Only the bridge's word on the MAC is missing, and nothing more is told of the row */
static void found_until_its_mac_comes(void)
{
	unsigned int writes = neigh_writes;

	ip = host(4);
	segment_in_vlan();
	row_is_found(ZNEIGH_SYNC, &mac_a, NUD_STALE);
	pause_over();
	wrote("found, its MAC is at no port", writes, 0);
	mac_learned(bond, &mac_a);
	pause_over();
	wrote("found, its MAC comes", writes, 1);
	state_is("found, its MAC comes, the kernel asks", NUD_PROBE);
	told_is("found, its MAC comes", 4, false);
}

/* The route of another leaf of the segment comes in front of the turn */
static void found_and_heard_by_a_peer(void)
{
	ip = host(4);
	segment_in_vlan();
	mac_learned(bond, &mac_a);
	rows_are_read = true;
	kernel_has(svi10, 4, ZNEIGH_SYNC, &mac_a, NUD_STALE);
	rows_are_read = false;
	segment_peer_has(4, &mac_a);
	pause_over();
	check("found, a peer has heard it", "local a by the peer not active");
	state_is("found, a peer has heard it, nobody asks", NUD_STALE);
}

/*
 * A node elsewhere says the address with another MAC and the number that the host has: the
 * host is asked, and goes above it when it answers, not before
 */
static void found_in_front_of_a_route(bool answers)
{
	ip = host(4);
	segment_in_vlan();
	mac_learned(bond, &mac_a);
	row_is_found(ZNEIGH_HOSTS, &mac_a, NUD_STALE);
	route_with(evpn, 4, &mac_c, 0, 0, 0);
	pause_over();
	check("found in front of a route", "local a not active");
	told_is("found in front of a route", 4, false);
	number_is("found in front of a route", 0);
	state_is("found in front of a route, the kernel asks", NUD_PROBE);
	if (answers) {
		kernel_has(svi10, 4, ZNEIGH_HOSTS, &mac_a, NUD_REACHABLE);
		settle();
		check("found in front of a route, it answers", "local a");
		told_is("found in front of a route, it answers", 4, true);
		number_is("found in front of a route, it answers", 1);
		return;
	}
	kernel_hears_nobody();
	pause_over();
	check("found in front of a route, nobody answers", "remote c");
	rows("found in front of a route, nobody answers", "svi10 4 remote c");
}

static void found_in_front_of_a_route_and_answers(void)
{
	found_in_front_of_a_route(true);
}

static void found_in_front_of_a_route_and_dead(void)
{
	found_in_front_of_a_route(false);
}

/* The write for the route is on its way when the row is read: it is the one from before */
static void found_behind_a_route(void)
{
	ip = host(4);
	segment_in_vlan();
	mac_learned(bond, &mac_a);
	kernel_put(svi10->ifindex, &ip,
		   (struct zneigh_row){ .whose = ZNEIGH_HOSTS, .state = NUD_STALE, .mac = mac_a });
	route_with(evpn, 4, &mac_c, 0, 0, 0);
	row_is_found(ZNEIGH_HOSTS, &mac_a, NUD_STALE);
	pause_over();
	check("found behind a route", "remote c");
	rows("found behind a route", "svi10 4 remote c");
}

/* The route has the higher number: what the host would answer changes nothing */
static void found_beside_a_newer_route(void)
{
	ip = host(4);
	segment_in_vlan();
	mac_learned(bond, &mac_a);
	row_is_found(ZNEIGH_HOSTS, &mac_a, NUD_STALE);
	route_with(evpn, 4, &mac_c, 0, 0, 5);
	pause_over();
	check("found beside a newer route", "remote c");
	rows("found beside a newer route", "svi10 4 remote c");
}

/* Several turns of the questions, and the dataplane stands still */
static void turns_in_a_stall(void)
{
	struct event *t = NULL;
	struct event event;
	bool done = false;

	event_add_timer_msec(zrouter.master, work_done, &done, 5 * ZASK_TURN_MSEC, &t);
	while (!done && event_fetch(zrouter.master, &event))
		event_call(&event);
	work();
}

static void out_is(const char *name, unsigned int least)
{
	const unsigned int count = questions_out();
	const bool ok = count >= least && count <= ZASK_AT_ONCE;

	printf("%s, %s: %s\n", ipv6 ? "IPv6" : "IPv4", name, ok ? "OK" : "failed");
	if (!ok)
		printf("  %u questions are out, wanted: %u to %u\n", count, least, ZASK_AT_ONCE);
	failed |= !ok;
}

/* Many hosts have answered and grow old. The place of a question is that of its operation */
static void many_grow_old_in_a_stall(bool heard)
{
	const char *how = heard ? "the kernel tells of them" : "their time is over";
	struct zneigh_row row = { .whose = ZNEIGH_HOSTS, .mac = mac_a };
	struct ipaddr addr, out[ZASK_AT_ONCE];
	unsigned int count = 0, asked_all = 0, left = 0;
	char name[128];

	zneigh_start_ends();
	segment_in_vlan();
	mac_learned(bond, &mac_a);
	settle();
	for (unsigned int i = 1; i <= 3 * ZASK_AT_ONCE; i++) {
		addr = one_of_many(i);
		row.state = NUD_REACHABLE;
		kernel_put(svi10->ifindex, &addr, row);
		row_told(svi10, &addr, &row, true);
	}
	settle();
	row.state = NUD_STALE;
	for (unsigned int i = 1; i <= 3 * ZASK_AT_ONCE; i++) {
		addr = one_of_many(i);
		kernel_put(svi10->ifindex, &addr, row);
		row_told(svi10, &addr, &row, true);
	}
	turns_in_a_stall();
	snprintfrr(name, sizeof(name), "the dataplane stands still, %s", how);
	out_is(name, ZASK_AT_ONCE - 1);
	for (unsigned int i = 0; i < n_asked && count < array_size(out); i++)
		if (dplane_ctx_get_op(asked[i]) == DPLANE_OP_NEIGH_SET &&
		    dplane_ctx_get_neigh_set(asked[i])->wish.question)
			out[count++] = dplane_ctx_get_neigh_set(asked[i])->key.ip;
	row.state = NUD_PROBE;
	for (unsigned int i = 0; heard && i < count; i++)
		row_told(svi10, &out[i], &row, true);
	if (!heard)
		clock_ahead += ZASK_LATE_MSEC / 1000 + 1;
	turns_in_a_stall();
	snprintfrr(name, sizeof(name), "the dataplane stands still, %s, no more are out", how);
	out_is(name, ZASK_AT_ONCE - 1);

	/* and goes on */
	for (unsigned int i = 0; i < 12; i++) {
		asked_all += questions_out();
		answer_all();
		turns_in_a_stall();
	}
	for (unsigned int i = 1; i <= 3 * ZASK_AT_ONCE; i++) {
		addr = one_of_many(i);
		if (zebra_evpn_neigh_lookup(evpn, &addr))
			left += zebra_evpn_neigh_lookup(evpn, &addr)->ask.state == ZASK_DUE;
	}
	snprintfrr(name, sizeof(name), "the dataplane goes on, %s, the others are asked", how);
	printf("%s, %s: %s\n", ipv6 ? "IPv6" : "IPv4", name,
	       !left && asked_all >= 3 * ZASK_AT_ONCE ? "OK" : "failed");
	if (left || asked_all < 3 * ZASK_AT_ONCE)
		printf("  %u asked, %u wait\n", asked_all, left);
	failed |= left || asked_all < 3 * ZASK_AT_ONCE;
}

static void many_grow_old_and_are_late(void)
{
	many_grow_old_in_a_stall(false);
}

static void many_grow_old_and_are_heard(void)
{
	many_grow_old_in_a_stall(true);
}

/* Nobody has answered the kernel, and the row stays until the kernel clears it away */
static void question_ends(const struct ipaddr *addr)
{
	const struct zneigh_row row = { .there = true, .state = NUD_FAILED };
	struct kernel_row *at = kernel_find(svi10->ifindex, addr);

	at->row = row;
	row_told(svi10, addr, &row, true);
	settle();
}

/* The host answers while its node's own word is held: that ends with the answer */
static void answers_while_its_word_is_held(void)
{
	ip = host(4);
	zneigh_start_ends();
	segment_in_vlan();
	mac_learned(bond, &mac_a);
	kernel_has(svi10, 4, ZNEIGH_HOSTS, &mac_a, NUD_REACHABLE);
	settle();
	kernel_has(svi10, 4, ZNEIGH_HOSTS, &mac_a, NUD_STALE);
	pause_over();
	question_ends(&ip);
	check("it does not answer, its word is held", "local a by the peer not active");
	rows("it does not answer, its row", "svi10 4 sync a");
	kernel_has(svi10, 4, ZNEIGH_SYNC, &mac_a, NUD_REACHABLE);
	check("it answers while its word is held", "local a");
	told_is("it answers while its word is held", 4, true);
	settle();
	rows("it answers, its row is the kernel's", "svi10 4 host a");
	state_is("it answers, its row stays fresh", NUD_REACHABLE);
	told_is("it has answered", 4, true);
}

/* The host answers while the word of a peer is held whose route has ended: that ends too */
static void answers_while_a_peers_word_is_held(void)
{
	const struct ipaddr addr = host(4);

	segment_peer_has(4, &mac_a);
	mac_learned(bond, &mac_a);
	hold_times(1000);
	segment_peer_ends(&addr, &mac_a);
	settle();
	host_is("the word of a peer is held", 4, "local a by the peer not active");
	rows("the word of a peer is held, its row", "svi10 4 sync a");
	kernel_has(svi10, 4, ZNEIGH_SYNC, &mac_a, NUD_REACHABLE);
	check("it answers while the word of a peer is held", "local a");
	told_is("it answers while the word of a peer is held", 4, true);
	settle();
	rows("it has answered over the word of a peer, its row", "svi10 4 host a");
	told_is("it has answered over the word of a peer", 4, true);
}

/* A peer of a segment speaks for the hosts there. One that is somewhere else has to be heard */
static void leaves_the_segment(void)
{
	segment_peer_has(4, &mac_a);
	segment_peer_has(5, &mac_a);
	told_is("two addresses of a MAC by the peer's word", 4, true);
	told_is("the second one", 5, true);
	mac_learned(plain_port(), &mac_a);
	settle();
	told_is("the MAC is at another port, nobody was heard there", 4, false);
	told_is("nor the second one", 5, false);
	mac_learned(bond, &mac_a);
	settle();
	kernel_has(svi10, 4, ZNEIGH_HOSTS, &mac_a, NUD_REACHABLE);
	settle();
	told_is("it is heard", 4, true);
}

/* The same the other way round: the peer's word is read when the MAC has left */
static void word_behind_the_move(void)
{
	const struct ipaddr addr = host(4);

	segment_peer_has(5, &mac_b);
	mac_learned(plain_port(), &mac_a);
	settle();
	segment_peer(&addr, &mac_a, 0, 0);
	settle();
	told_is("a peer says an address of a MAC that is at another port", 4, false);
}

/* The time that an active peer is believed for is that of one host */
static void believed_for_another_mac(void)
{
	const struct ipaddr addr = host(4);

	segment_peer_has(4, &mac_a);
	hold_times(1000);
	segment_peer(NULL, &mac_b, ZEBRA_MACIP_TYPE_PROXY_ADVERT, ++sequence);
	segment_peer(&addr, &mac_b, ZEBRA_MACIP_TYPE_PROXY_ADVERT, sequence);
	settle();
	host_is("the peer says another MAC, for somebody else", 4,
		"local b by the peer not active");
	told_is("nobody is active with it", 4, false);
}

static void bgpd_has_the_segment(bool has)
{
	((struct zevpn_binding *)evpn->binding)->held.place.has = has;
	((struct zevpn_binding *)evpn2->binding)->held.place.has = has;
	zebra_evpn_es_base_settle();
	settle();
}

/* This node takes a peer's word on a segment that bgpd has from it. It hears it all the time */
static void waits_for_the_segment(void)
{
	const struct ipaddr addr = host(4), held = host(5);

	segment_in_vlan();
	hold_times(1000);
	zmh_info->mac_hold_time = 1000;
	bgpd_has_the_segment(true);
	bgpd_has_the_segment(false);
	segment_peer(NULL, &mac_a, 0, ++sequence);
	segment_peer(&addr, &mac_a, 0, sequence);
	settle();
	host_is("a peer's address on a segment that bgpd does not have", 4, "none");
	bgpd_has_the_segment(true);
	told_is("bgpd has the segment", 4, true);
	segment_peer(&held, &mac_a, 0, sequence);
	segment_peer_ends(&held, &mac_a);
	settle();
	told_is("an address that the peer has taken back", 5, true);
	bgpd_has_the_segment(false);
	told_is("bgpd loses the segment", 4, false);
	host_is("bgpd loses the segment", 4, "none");
	told_is("bgpd loses the segment, the address that is held", 5, false);
	bgpd_has_the_segment(true);
	told_is("bgpd has the segment again", 4, true);
	told_is("bgpd has the segment again, the address that is held", 5, true);
}

/* A host is heard where its port is up */
static void port_goes_and_comes(void)
{
	struct zebra_if *zif = bond->info;

	segment_peer_has(4, &mac_a);
	mac_learned(bond, &mac_a);
	kernel_has(svi10, 4, ZNEIGH_SYNC, &mac_a, NUD_REACHABLE);
	settle();
	host_is("a host that both nodes hear", 4, "local a by the peer");
	UNSET_FLAG(bond->flags, IFF_RUNNING | IFF_LOWER_UP);
	zebra_evpn_es_if_oper_state_change(zif, false);
	settle();
	host_is("the port goes", 4, "local a by the peer not active");
	told_is("for the peer, the port has gone", 4, true);
	kernel_has(svi10, 4, ZNEIGH_SYNC, &mac_a, NUD_PROBE);
	kernel_has(svi10, 4, ZNEIGH_SYNC, &mac_a, NUD_REACHABLE);
	settle();
	host_is("it answers by the network", 4, "local a by the peer not active");
	/* an answer that comes that way does not count, so it is not asked for the next one */
	state_is("it answers by the network, it is not asked again", NUD_STALE);
	SET_FLAG(bond->flags, IFF_RUNNING | IFF_LOWER_UP);
	zebra_evpn_es_if_oper_state_change(zif, true);
	settle();
	host_is("the port is back, nobody was heard", 4, "local a by the peer not active");
	kernel_has(svi10, 4, ZNEIGH_SYNC, &mac_a, NUD_PROBE);
	kernel_has(svi10, 4, ZNEIGH_SYNC, &mac_a, NUD_REACHABLE);
	settle();
	host_is("it answers at the port", 4, "local a by the peer");
}

/* A route that lost against what is only believed is said again when that has ended */
static void route_behind_a_belief(void)
{
	const struct ipaddr addr = host(4);

	segment_peer_has(4, &mac_a);
	sequence += 5;
	segment_peer(&addr, &mac_a, 0, sequence);
	segment_peer_ends(&addr, &mac_a);
	mac_route_with(evpn, &mac_b, 0);
	route_with(evpn, 4, &mac_b, 0, 0, 0);
	pause_over();
	route_with(evpn, 4, &mac_b, 0, 0, 0);
	settle();
	host_is("a host elsewhere, bgpd says it behind the peer's end", 4, "remote b");
}

/* A route that lost against a duplicate that is held has the address when that one goes */
static void route_behind_a_held_one(void)
{
	const struct ipaddr addr = host(4);
	struct zebra_neigh *n;

	mac_learned(plain_port(), &mac_a);
	kernel_has(svi10, 4, ZNEIGH_HOSTS, &mac_a, NUD_REACHABLE);
	settle();
	n = zebra_evpn_neigh_lookup(evpn, &addr);
	n->loc_seq = 9;
	zebra_vrf_get_evpn()->dad_freeze = true;
	n->dad_duplicate = true;
	zebra_evpn_neigh_dad_policy(evpn, n, false);
	mac_route_with(evpn, &mac_b, 0);
	route_with(evpn, 4, &mac_b, 0, 0, 1);
	settle();
	host_is("a host that is held, another one elsewhere with a lower number", 4, "local a");
	zneigh_svi_deleted(svi10);
	host_is("the SVI ends, and the one here with it", 4, "remote b");
}

/* What the show says under the word, "-" for nothing */
static void shown_is(const char *name, uint8_t last, const char *word, const char *want)
{
	struct json_object *json = json_object_new_object(), *value = NULL;
	const struct ipaddr addr = host(last);
	const struct zebra_neigh *n = zebra_evpn_neigh_lookup(evpn, &addr);
	const char *got = "-";
	bool ok;

	if (n)
		zebra_evpn_print_neigh(n, NULL, json);
	if (json_object_object_get_ex(json, word, &value))
		got = json_object_get_string(value);
	ok = !strcmp(got, want);
	printf("%s, %s, %s: %s\n", ipv6 ? "IPv6" : "IPv4", name, word, ok ? "OK" : "failed");
	if (!ok)
		printf("  shown: %s\n  wanted: %s\n", got, want);
	failed |= !ok;
	json_object_free(json);
}

static void segment_peer_with(uint8_t last, const struct ethaddr *mac, uint8_t flags,
			      uint8_t arp_nd)
{
	const struct ipaddr addr = host(last);
	struct ipaddr peer = vtep(7), none = {};

	zebra_evpn_rem_macip_add(evpn->vni, mac, IPADDRSZ(&addr), &addr,
				 flags | ZEBRA_MACIP_TYPE_SYNC_PATH, arp_nd, ++sequence, &none,
				 &own, &peer, 1);
}

/* A router that a peer hears stays one while the word on it is believed behind its end */
static void router_that_is_held(void)
{
	const struct ipaddr addr = host(4);
	const char *router = ipv6 ? "svi10 4 sync a router" : "svi10 4 sync a";

	segment_peer_has(4, &mac_a);
	hold_times(1000);
	segment_peer_with(4, &mac_a, 0, ZEBRA_MACIP_ARP_ND_SEND | ZEBRA_MACIP_ARP_ND_ROUTER);
	settle();
	rows("a peer hears a router", router);
	shown_is("a peer hears a router", 4, "arpNdCommunity", "true");
	segment_peer_ends(&addr, &mac_a);
	settle();
	rows("a router, its peer's word is held", router);
	shown_is("a router, its peer's word is held", 4, "arpNdCommunity", "true");
	segment_peer_with(4, &mac_a, ZEBRA_MACIP_TYPE_PROXY_ADVERT, 0);
	settle();
	rows("held, and by proxy it is no router", "svi10 4 sync a");
	shown_is("held, and by proxy it is no router", 4, "arpNdCommunity", "false");
	segment_peer_ends(&addr, &mac_a);
	settle();
	/* what is held is the word of the peer that heard it, whatever was said by proxy since */
	rows("held, the word by proxy ends", router);
	shown_is("held, the word by proxy ends", 4, "arpNdCommunity", "true");
}

/* The MAC of a host elsewhere is a duplicate: the address is one with the next number */
static void number_of_a_route(void)
{
	mac_route_with(evpn, &mac_b, 0);
	route_with(evpn, 4, &mac_b, 0, 0, 7);
	settle();
	shown_is("a route has the address", 4, "remoteSequence", "7");
	zebra_vrf_get_evpn()->dup_addr_detect = true;
	UNSET_FLAG(zmh_info->flags, ZEBRA_EVPN_MH_DUP_ADDR_DETECT_OFF);
	zebra_evpn_mac_lookup(evpn, &mac_b)->dad_duplicate = true;
	route_with(evpn, 4, &mac_b, 0, 0, 7);
	shown_is("its MAC is a duplicate, the same route", 4, "isDuplicate", "false");
	route_with(evpn, 4, &mac_b, 0, 0, 8);
	shown_is("its MAC is a duplicate, the next number", 4, "isDuplicate", "true");
	shown_is("its MAC is a duplicate, the next number", 4, "remoteSequence", "8");
}

/* The show keeps the number of the route from which the address came to a host here */
static void number_that_is_left(void)
{
	mac_learned(plain_port(), &mac_c);
	mac_route_with(evpn, &mac_b, 0);
	route_with(evpn, 4, &mac_b, 0, 0, 7007);
	settle();
	kernel_has(svi10, 4, ZNEIGH_HOSTS, &mac_c, NUD_REACHABLE);
	settle();
	host_is("the host answers here", 4, "local c");
	shown_is("the host answers here", 4, "remoteSequence", "7007");
	shown_is("the host answers here", 4, "localSequence", "7008");
	route_ends(evpn, 4, &mac_b);
	settle();
	shown_is("the route of before ends", 4, "remoteSequence", "7007");
}

/* A peer says an address by proxy and at once as active, while its MAC goes to another port */
static void words_around_a_move(unsigned int move)
{
	static const char *const when[] = { "in front of", "between", "behind" };
	const struct ipaddr addr = host(4);
	char name[96];

	segment_peer_has(4, &mac_a);
	for (unsigned int i = 0; i < 3; i++) {
		if (i == move)
			mac_learned(plain_port(), &mac_a);
		if (i < 2)
			segment_peer(&addr, &mac_a, i ? 0 : ZEBRA_MACIP_TYPE_PROXY_ADVERT,
				     ++sequence);
	}
	settle();
	snprintfrr(name, sizeof(name), "the MAC leaves the segment %s two words of the peer",
		   when[move]);
	told_is(name, 4, false);
}

static void move_in_front(void)
{
	words_around_a_move(0);
}

static void move_between(void)
{
	words_around_a_move(1);
}

static void move_behind(void)
{
	words_around_a_move(2);
}

/*
 * The kernel drops the rows of a device that goes down or gets another MAC,
 * the permanent ones too. Of those the one that zebra has for the next hops of
 * RFC 5549 is written again, and it is the only one that nobody hears of.
 */
static void permanent_row_goes(void)
{
	const struct ipaddr addr = host(1);
	const uint64_t *writes = &((struct zebra_vrf *)svi10->vrf->info)->neigh_updates;
	struct ipaddr next_hop = { .ipa_type = IPADDR_V4 };
	const struct zneigh_row row = {
		.whose = ZNEIGH_HOSTS,
		.state = NUD_PERMANENT,
		.mac = mac_c,
	};
	struct zebra_if *zif = svi10->info;
	uint64_t before;

	mac_learned(plain_port(), &mac_a);
	kernel_has(svi10, 1, ZNEIGH_HOSTS, &mac_a, NUD_PERMANENT);
	settle();
	host_is("a host with a permanent row", 1, "local a");
	inet_pton(AF_INET, "169.254.0.1", &next_hop.ipaddr_v4);
	zif->v6_2_v4_ll_neigh_entry = true;
	before = *writes;
	kernel_drop(kernel_find(svi10->ifindex, &addr));
	settle();
	host_is("its row goes", 1, "none");
	printf("%s, the row of RFC 5549 is not written for that: %s\n", ipv6 ? "IPv6" : "IPv4",
	       *writes == before ? "OK" : "failed");
	failed |= *writes != before;
	row_told(svi10, &next_hop, &row, false);
	printf("%s, the row of RFC 5549 goes and is written again: %s\n", ipv6 ? "IPv6" : "IPv4",
	       *writes == before + 1 ? "OK" : "failed");
	failed |= *writes != before + 1;
}

static void two_in_a_vlan_single(void)
{
	struct interface *single = single_new("vxs", 100, 200);

	vlan_of(vx, 100, 0);
	vlan_of(vx2, 200, 0);
	l2_on_vxlan(evpn, single);
	l2_on_vxlan(evpn2, single);
	vlan_of(single, 100, 10);
	vlan_of(single, 200, 10);
	vlan_of(single, 100, 40);
	vlan_of(single, 100, 10);
	vlan_of(single, 100, 40);
	rows_of_the_second("a single one");
}

/* zebra stops in the time of its start: no route comes any more for the rows that wait */
static void stops_early(void)
{
	/* at no port here: the row of a host that can be here would be the kernel's */
	static const struct ethaddr mac_d = { { 0x00, 0x00, 0x5e, 0x00, 0x53, 0x0d } };

	kernel_has(svi10, 1, ZNEIGH_REMOTE, &mac_d, NUD_NOARP);
	kernel_has(svi10, 2, ZNEIGH_REMOTE, &mac_b, NUD_NOARP);
	kernel_has(svi10, 3, ZNEIGH_HOSTS, &mac_c, NUD_REACHABLE);
	route_in(evpn, 2, &mac_b, 0);
	settle();
	rows("rows from before the start", "svi10 1 remote d, svi10 2 remote b, svi10 3 host c");
	zfdb_dev_stop();
	answer_all();
	rows("a stop before the start is over", "svi10 2 remote b, svi10 3 host c");
}

/* A tenant's next hop is one on the SVI of the tenant's VNI, not on others in its VRF */
static void another_svi(void)
{
	next_hop(3, &mac_c, true);
	settle();
	time_is_over();
	kernel_has(svi20, 3, ZNEIGH_REMOTE, &mac_c, NUD_NOARP);
	settle();
	rows("a next hop's address on an SVI of another VLAN", "svi30 3 remote c");
}

/* The VLAN has the tenant's VNI first, then the bridge domain comes to it */
static void behind_the_tenant(void)
{
	struct interface *svi40 = svi_new("svi40", 40);

	vlan_of(vx3, 301, 40);
	l3_on_svi(tenant, svi40);
	assert(zl3vni_oper_up(tenant));
	vlan_of(vx, 100, 40);
	l2_on_svi(evpn, svi40);
	zfdb_dev_kick_instance(evpn->binding, vx);
	route_in(evpn, 1, &mac_a, 0);
	next_hop(3, &mac_c, true);
	settle();
	rows("a bridge domain behind its tenant in a VLAN", "svi40 1 remote a, svi40 3 remote c");
}

/* A host with a gateway's MAC is refused each time the kernel tells it */
static void refused_host(void)
{
	struct zebra_mac *mac = zebra_evpn_mac_add(evpn, &mac_c);

	mac->own.gateway = true;
	kernel_has(svi10, 1, ZNEIGH_HOSTS, &mac_c, NUD_REACHABLE);
	settle();
	rows("a host says a gateway's MAC", "");
	kernel_has(svi10, 1, ZNEIGH_HOSTS, &mac_a, NUD_REACHABLE);
	settle();
	rows("it says its own", "svi10 1 host a");
}

/* A host of another node moves here, and back with a newer route */
static void moves_and_returns(void)
{
	route_in(evpn, 1, &mac_a, 0);
	settle();
	rows("a host of another node", "svi10 1 remote a");
	mac_learned(plain_port(), &mac_a);
	kernel_has(svi10, 1, ZNEIGH_HOSTS, &mac_a, NUD_REACHABLE);
	settle();
	rows("it moves here", "svi10 1 host a");
	shown("a host that has moved here", 1, "none");
	mac_route_in(evpn, &mac_a);
	route_in(evpn, 1, &mac_a, 0);
	settle();
	rows("it moves back", "svi10 1 remote a");
}

/* The kernel asks a remote host, or somebody has put another MAC into the row it has for it */
static void remote_row_told(uint8_t last, const struct ethaddr *mac, uint16_t state)
{
	const struct zneigh_row row = {
		.whose = ZNEIGH_REMOTE,
		.synced = true,
		.state = state,
		.mac = *mac,
	};
	const struct ipaddr addr = host(last);

	kernel_put(svi10->ifindex, &addr, row);
	row_told(svi10, &addr, &row, true);
	settle();
}

/* The host is at a port here, the kernel has its row in the bridge */
static struct zebra_mac *mac_at_port(const struct ethaddr *addr)
{
	struct zebra_mac *mac = zebra_evpn_mac_add(evpn, addr);

	mac->own.host = ZEVPN_MAC_HOST_HEARD;
	mac->fwd_info.local.ifindex = bond->ifindex;
	return mac;
}

/* The kernel hears the hosts of other nodes */
static void comes_with_the_address(void)
{
	const struct ipaddr addr = host(1);
	unsigned int before;
	struct zebra_mac *mac;

	ip = addr;
	clean();
	zrouter.zav.neigh_mark = true;
	route_in(evpn, 1, &mac_a, 0);
	mac_route_in(evpn, &mac_a);
	next_hop(3, &mac_c, true);
	settle();
	rows("a host that is heard, a next hop", "svi10 1 remote a, svi30 3 remote c, 1 heard");

	before = neigh_operations;
	remote_row_told(1, &mac_a, NUD_DELAY);
	remote_row_told(1, &mac_a, NUD_PROBE);
	remote_row_told(1, &mac_a, NUD_STALE);
	check("the kernel asks a remote host", "remote a");
	printf("%s, nothing is written for that: %s\n", ipv6 ? "IPv6" : "IPv4",
	       neigh_operations == before ? "OK" : "failed");
	failed |= neigh_operations != before;

	remote_row_told(1, &mac_b, NUD_STALE);
	check("another node's host says that it has the address", "remote a");
	rows("the row is as before", "svi10 1 remote a, svi30 3 remote c, 1 heard");

	mac = mac_at_port(&mac_b);
	remote_row_told(1, &mac_b, NUD_STALE);
	check("a host here says it", "local b not active");
	rows("the row is the kernel's", "svi10 1 host b, svi30 3 remote c");
	kernel_has(svi10, 1, ZNEIGH_HOSTS, &mac_b, NUD_REACHABLE);
	check("it answers the kernel", "local b");
	printf("%s, its number is above the route's: %s\n", ipv6 ? "IPv6" : "IPv4",
	       mac->own.seq == sequence + 1 ? "OK" : "failed");
	failed |= mac->own.seq != sequence + 1;

	kernel_drop(kernel_find(svi10->ifindex, &addr));
	settle();
	check("it does not answer, the route has the address again", "remote a");
	rows("so does its row", "svi10 1 remote a, svi30 3 remote c, 1 heard");
	next_hop(3, &mac_c, false);
	route_ends(evpn, 1, &mac_a);
	settle();
	check("the route ends", "none");
	rows("nothing is left", "");
}

/* The MAC of the route comes to a port here, or leaves it. Nobody has said the address */
static void mac_comes_here(void)
{
	struct zebra_mac *mac = zebra_evpn_mac_lookup(evpn, &mac_a);

	mac->own.host = ZEVPN_MAC_HOST_HEARD;
	mac->own.remote = ZEVPN_MAC_REMOTE_NONE;
	mac->fwd_info.local.ifindex = bond->ifindex;
	zebra_evpn_mac_fwd_changed(mac);
}

static void mac_goes(bool here)
{
	struct zebra_mac *mac = zebra_evpn_mac_lookup(evpn, &mac_a);

	mac->own.host = here ? ZEVPN_MAC_HOST_HEARD : ZEVPN_MAC_HOST_NONE;
	mac->own.remote = here ? ZEVPN_MAC_REMOTE_NONE : ZEVPN_MAC_REMOTE_SAID;
	if (here)
		mac->fwd_info.local.ifindex = bond->ifindex;
	zebra_evpn_mac_fwd_changed(mac);
	settle();
}

/* Behind the marks: the operations there were, and none has changed a row */
static void nothing_written(const char *name, unsigned int operations, unsigned int before,
			    unsigned int writes)
{
	bool ok = neigh_operations == before + operations && neigh_writes == writes;

	printf("%s, %s, nothing is written: %s\n", ipv6 ? "IPv6" : "IPv4", name,
	       ok ? "OK" : "failed");
	if (!ok)
		printf("  %u operations, %u writes\n", neigh_operations - before,
		       neigh_writes - writes);
	failed |= !ok;
}

/*
 * A host comes from another node with the MAC and the address it had there. Its
 * request changes nothing in the row of the route, so the row is made the
 * kernel's, which asks.
 */
static void comes_with_its_mac(bool mark)
{
	const char *remote = mark ? "svi10 1 remote a, 1 heard" : "svi10 1 remote a";
	unsigned int before, writes;

	ip = host(1);
	clean();
	zrouter.zav.neigh_mark = mark;
	route_in(evpn, 1, &mac_a, 0);
	settle();
	zneigh_start_ends();
	settle();
	rows("a host of another node", remote);

	mac_goes(true);
	check("its MAC comes here", "remote a");
	rows("the row is the kernel's while the route stands", "svi10 1 host a");
	state_is("the kernel asks the host", NUD_PROBE);
	before = neigh_operations;
	writes = neigh_writes;
	zneigh_kick(evpn->binding, &ip);
	settle();
	nothing_written("the MAC is told again while the kernel asks", 1, before, writes);
	state_is("the kernel still asks the host", NUD_PROBE);

	mac_goes(false);
	rows("the MAC leaves, the row is the route's", remote);

	mac_goes(true);
	kernel_drop(kernel_find(svi10->ifindex, &ip));
	settle();
	check("nobody answers", "remote a");
	rows("nothing is written while the MAC is here", "");
	mac_goes(false);
	rows("the MAC leaves again, the route has its row", remote);

	mac_goes(true);
	route_ends(evpn, 1, &mac_a);
	settle();
	check("the route ends", "none");
	rows("the row stays", "svi10 1 host a");
	kernel_has(svi10, 1, ZNEIGH_HOSTS, &mac_a, NUD_REACHABLE);
	settle();
	check("the host answers behind the route", "local a");
	clean();
}

/* A port here hears the MAC, by the way that the bridge's message takes */
static void asked_again(const char *name, unsigned int before, unsigned int want)
{
	unsigned int count = neigh_uses - before;

	printf("%s, %s, asked once more: %s\n", ipv6 ? "IPv6" : "IPv4", name,
	       count == want ? "OK" : "failed");
	if (count != want)
		printf("  questions: %u, wanted: %u\n", count, want);
	failed |= count != want;
}

/*
 * A host comes with its MAC alone and gets its address later. The kernel tells nobody of
 * a request that meets a row with the MAC, so what has asked in vain is asked again, once.
 */
static void gets_its_address_late(bool route_goes)
{
	const char *entry = route_goes ? "none" : "remote a";
	unsigned int uses = neigh_uses;
	char name[128];

	ip = host(1);
	clean();
	route_in(evpn, 1, &mac_a, 0);
	settle();
	zneigh_start_ends();
	settle();
	mac_goes(true);
	if (route_goes) {
		route_ends(evpn, 1, &mac_a);
		settle();
	}
	snprintfrr(name, sizeof(name), "a late address, the route %s",
		   route_goes ? "goes" : "stays");
	check(name, entry);
	state_is(name, NUD_PROBE);
	asked_again(name, uses, 0);
	question_ends(&ip);
	snprintfrr(name, sizeof(name), "a late address, the route %s, no answer",
		   route_goes ? "goes" : "stays");
	asked_again(name, uses, 1);
	state_is(name, NUD_INCOMPLETE);
	question_ends(&ip);
	snprintfrr(name, sizeof(name), "a late address, the route %s, no answer again",
		   route_goes ? "goes" : "stays");
	asked_again(name, uses, 1);
	check(name, entry);
	kernel_has(svi10, 1, ZNEIGH_HOSTS, &mac_a, NUD_STALE);
	settle();
	snprintfrr(name, sizeof(name), "a late address, the route %s, the host asks",
		   route_goes ? "goes" : "stays");
	kernel_has(svi10, 1, ZNEIGH_HOSTS, &mac_a, NUD_REACHABLE);
	settle();
	check(name, "local a");
	asked_again(name, uses, 1);
}

static void late_address_and_route(void)
{
	gets_its_address_late(false);
}

static void late_address_alone(void)
{
	gets_its_address_late(true);
}

/* Its MAC has gone when the question ends, or it has answered and ends long after */
/*
 * The question ends in front of its own result. A row in FAILED comes without a MAC, so a
 * read tells the end as well as a message, and the two together tell of one end
 */
static void question_ends_early(void)
{
	static const char *const words[] = { "a message", "a read", "a message and a read",
					     "a read and a message" };
	const struct zneigh_row row = { .there = true, .state = NUD_FAILED };
	unsigned int uses;
	char name[128];

	for (unsigned int i = 0; i < array_size(words); i++) {
		ip = host(1);
		clean();
		route_in(evpn, 1, &mac_a, 0);
		zneigh_start_ends();
		settle();
		uses = neigh_uses;
		mac_comes_here();
		work();
		kernel_does_all();
		kernel_find(svi10->ifindex, &ip)->row = row;
		rows_are_read = i & 1;
		row_told(svi10, &ip, &row, true);
		rows_are_read = !rows_are_read;
		if (i > 1)
			row_told(svi10, &ip, &row, true);
		rows_are_read = false;
		answer_all();
		settle();
		snprintfrr(name, sizeof(name), "the end in front of the result, by %s", words[i]);
		asked_again(name, uses, 1);
		check(name, "remote a");
		state_is(name, NUD_INCOMPLETE);
	}
}

/* The hold time is over at once here. The kernel tells of zebra's question by its outcome alone */
static void question_behind_the_hold_time(const char *name)
{
	const struct zneigh_row row = {
		.whose = ZNEIGH_SYNC,
		.synced = true,
		.state = NUD_STALE,
		.mac = mac_a,
	};
	char text[128];

	pause_over();
	snprintfrr(text, sizeof(text), "%s, the kernel asks behind the hold time", name);
	state_is(text, NUD_PROBE);
	kernel_put(svi10->ifindex, &ip, row);
	row_told(svi10, &ip, &row, true);
	settle();
}

/*
 * The port of a segment goes and comes with a learned MAC and no peer. The bridge has the
 * row of the MAC all the time
 */
static void port_goes_with_a_learned_mac(void)
{
	struct zebra_if *zif = bond->info;

	ip = host(4);
	zneigh_start_ends();
	segment_in_vlan();
	mac_learned(bond, &mac_a);
	kernel_has(svi10, 4, ZNEIGH_HOSTS, &mac_a, NUD_REACHABLE);
	settle();
	told_is("a learned MAC, its host answers at the segment", 4, true);
	UNSET_FLAG(bond->flags, IFF_RUNNING | IFF_LOWER_UP);
	zebra_evpn_es_if_oper_state_change(zif, false);
	settle();
	told_is("a learned MAC, the port of the segment goes", 4, false);
	SET_FLAG(bond->flags, IFF_RUNNING | IFF_LOWER_UP);
	zebra_evpn_es_if_oper_state_change(zif, true);
	settle();
	told_is("a learned MAC, the port is back", 4, true);
	state_is("a learned MAC, the port is back, the kernel asks", NUD_PROBE);
	hold_times(0);
	question_ends(&ip);
	told_is("a learned MAC, the port is back and nobody answers", 4, true);
	question_behind_the_hold_time("a learned MAC, the port is back");
	told_is("a learned MAC, nobody answers behind the hold time", 4, false);
}

static void row_is_read(enum zneigh_whose whose, const struct ethaddr *mac, uint16_t state)
{
	const struct zneigh_row row = {
		.whose = whose,
		.synced = whose == ZNEIGH_SYNC,
		.state = state,
		.mac = *mac,
	};

	rows_are_read = true;
	row_told(svi10, &ip, &row, true);
	rows_are_read = false;
}

/*
 * A read of the table says how a row is, not since when. The kernel leaves the row as it is
 * when the MAC moves, so an answer is only what it tells by a message
 */
static void old_answer_is_read(void)
{
	segment_peer_has(4, &mac_a);
	ip = host(4);
	mac_learned(bond, &mac_a);
	kernel_has(svi10, 4, ZNEIGH_SYNC, &mac_a, NUD_REACHABLE);
	settle();
	check("a host that a peer hears too answers", "local a by the peer");
	mac_learned(plain_port(), &mac_a);
	mac_learned(bond, &mac_a);
	row_is_read(ZNEIGH_SYNC, &mac_a, NUD_REACHABLE);
	check("its MAC has moved, the row is read as it was", "local a by the peer not active");
	settle();
	check("its MAC has moved, the row is written", "local a by the peer not active");
	state_is("its MAC has moved, the kernel asks", NUD_PROBE);
	kernel_has(svi10, 4, ZNEIGH_SYNC, &mac_a, NUD_PROBE);
	kernel_has(svi10, 4, ZNEIGH_SYNC, &mac_a, NUD_REACHABLE);
	settle();
	check("it answers where its MAC is", "local a by the peer");
	row_is_read(ZNEIGH_SYNC, &mac_a, NUD_REACHABLE);
	settle();
	check("the row of the answer is read", "local a by the peer");
	state_is("the row of the answer is read", NUD_REACHABLE);
}

/* The same with a row of the host alone, which the kernel is to ask */
static void old_answer_is_read_without_a_peer(void)
{
	ip = host(4);
	zneigh_start_ends();
	segment_in_vlan();
	mac_learned(plain_port(), &mac_a);
	kernel_has(svi10, 4, ZNEIGH_HOSTS, &mac_a, NUD_REACHABLE);
	settle();
	mac_learned(bond, &mac_a);
	row_is_read(ZNEIGH_HOSTS, &mac_a, NUD_REACHABLE);
	settle();
	state_is("the row is read in front of the question, the kernel asks", NUD_PROBE);
	hold_times(0);
	question_ends(&ip);
	told_is("the row is read in front of the question, nobody answers", 4, true);
	question_behind_the_hold_time("the row is read in front of the question");
	told_is("the row was read, nobody answers behind the hold time", 4, false);
}

/*
 * The host was elsewhere and has answered there, over the network. Then a peer of the segment
 * hears it. Whether it answers here says its next answer, so the kernel is to ask for one: it
 * tells of that only if the row does not say yet that it does
 */
static void old_answer_from_elsewhere(void)
{
	zrouter.zav.neigh_mark = true;
	segment_in_vlan();
	ip = host(4);
	route(&mac_a);
	settle();
	remote_row_told(4, &mac_a, NUD_REACHABLE);
	check("a host elsewhere has answered", "remote a");
	state_is("a host elsewhere has answered, its row", NUD_REACHABLE);
	segment_peer_has(4, &mac_a);
	check("then a peer hears it", "local a by the peer not active");
	state_is("then a peer hears it, its row", NUD_PROBE);
	told_is("then a peer hears it", 4, true);
	kernel_has(svi10, 4, ZNEIGH_SYNC, &mac_a, NUD_PROBE);
	kernel_has(svi10, 4, ZNEIGH_SYNC, &mac_a, NUD_REACHABLE);
	settle();
	check("then it answers here", "local a by the peer");
	state_is("then it answers here, its row", NUD_REACHABLE);
}

/* A peer hears a host at one segment and then at another, and says so before the MAC moves */
static void peer_says_another_segment(void)
{
	static const esi_t other = { { 0x00, 1, 1, 1, 1, 1, 1, 1, 1, 2 } };
	const struct ipaddr addr = host(4);
	struct zebra_if *zif = plain_port()->info;
	struct ipaddr peer = vtep(7), none = {};
	esi_t mine = other;

	zebra_evpn_if_init(zif);
	zebra_evpn_es_attach(zif, &mine);
	zebra_evpn_remote_es_add(&other, &peer, ZAPI_ES_VTEP_FLAG_NEXT_HOP, 1);
	SET_FLAG(zif->es_info.es->flags, ZEBRA_EVPNES_READY_FOR_BGP);
	zebra_evpn_vl_mbr_ref(10, zif);
	segment_peer_has(4, &mac_a);
	mac_learned(bond, &mac_a);
	hold_times(1000);
	settle();
	host_is("a peer hears a host at a segment", 4, "local a by the peer not active");
	zebra_evpn_rem_macip_add(evpn->vni, &mac_a, IPADDRSZ(&addr), &addr,
				 ZEBRA_MACIP_TYPE_SYNC_PATH, 0, ++sequence, &none, &other, &peer,
				 1);
	settle();
	host_is("it hears it at another one, the MAC is still here", 4,
		"local a by the peer not active");
	told_is("it hears it at another one", 4, true);
	mac_learned(plain_port(), &mac_a);
	settle();
	host_is("the MAC is there too", 4, "local a by the peer not active");
	told_is("the MAC is there too", 4, true);
	segment_peer_ends(&addr, &mac_a);
	settle();
	told_is("the peer's word has ended, it is held", 4, true);
}

/* The port of the segment is closed for its peers' hosts now, or shares them again */
static void form_is(bool closed)
{
	struct zebra_evpn_es *es = ((struct zebra_if *)bond->info)->es_info.es;

	es->port_lock.locked = closed;
	zevpn_hosts_form_changed(es);
}

static void mac_is(const char *name, const struct ethaddr *mac, bool want)
{
	const bool there = !!zebra_evpn_mac_lookup(evpn, mac);

	printf("%s, %s, zebra %s: %s\n", ipv6 ? "IPv6" : "IPv4", name,
	       want ? "has the MAC" : "does not have the MAC", there == want ? "OK" : "failed");
	failed |= there != want;
}

/* A host that a peer hears is quiet: the kernel asks, the question ends, and the peer's word stands */
static void nobody_answers_a_peers_row(void)
{
	unsigned int uses;

	zrouter.zav.neigh_mark = true;
	segment_in_vlan();
	ip = host(4);
	route(&mac_a);
	settle();
	remote_row_told(4, &mac_a, NUD_REACHABLE);
	segment_peer_has(4, &mac_a);
	uses = neigh_uses;
	for (unsigned int i = 0; i < 3; i++) {
		kernel_has(svi10, 4, ZNEIGH_SYNC, &mac_a, NUD_DELAY);
		kernel_has(svi10, 4, ZNEIGH_SYNC, &mac_a, NUD_PROBE);
		settle();
		kernel_has(svi10, 4, ZNEIGH_SYNC, &mac_a, NUD_STALE);
		settle();
	}
	check("a peer hears a quiet host", "local a by the peer not active");
	state_is("a peer hears a quiet host, its row", NUD_STALE);
	told_is("a peer hears a quiet host", 4, true);
	asked_again("a peer hears a quiet host, zebra asks", uses, 0);

	/* where the port is closed the row is that of the route, and it is not asked */
	form_is(true);
	route(&mac_a);
	settle();
	remote_row_told(4, &mac_a, NUD_REACHABLE);
	check("the port is closed", "remote a");
	state_is("the port is closed, the row", NUD_REACHABLE);
	told_is("the port is closed", 4, false);
}

/* The peer's word has ended and is believed for a time, which a closed port does not wait for */
static void form_closes_over_a_held_word(void)
{
	const struct ipaddr addr = host(4);

	segment_peer_has(4, &mac_a);
	hold_times(1000);
	zmh_info->mac_hold_time = 1000;
	segment_peer_ends(&addr, &mac_a);
	segment_peer_ends(NULL, &mac_a);
	settle();
	told_is("a peer's word has ended, it is held", 4, true);
	form_is(true);
	host_is("held, the form closes", 4, "none");
	mac_is("held, the form closes", &mac_a, false);
	form_is(false);
	settle();
	host_is("held, the form closed and is open again", 4, "none");
}

/* The bridge has learned the MAC here, and the host has not said the address here */
static void form_closes_over_a_held_address(void)
{
	const struct ipaddr addr = host(4);

	segment_peer_has(4, &mac_a);
	mac_learned(bond, &mac_a);
	hold_times(1000);
	segment_peer_ends(&addr, &mac_a);
	settle();
	told_is("a MAC is here too, a peer's word on its address is held", 4, true);
	form_is(true);
	host_is("a MAC is here too, a held address, the form closes", 4, "none");
	mac_is("a MAC is here too, a held address, the form closes", &mac_a, true);
}

/* The MAC is nowhere while the form closes: what is held for it is not said when it is back */
static void form_closes_while_the_mac_is_away(void)
{
	const struct ipaddr addr = host(4);

	segment_peer_has(4, &mac_a);
	hold_times(1000);
	segment_peer_ends(NULL, &mac_a);
	mac_learned(bond, &mac_a);
	settle();
	segment_peer_ends(&addr, &mac_a);
	zebra_evpn_del_local_mac(evpn, zebra_evpn_mac_lookup(evpn, &mac_a), true);
	settle();
	told_is("held, the bridge has forgotten the MAC", 4, false);
	form_is(true);
	mac_learned(bond, &mac_a);
	settle();
	told_is("held, the MAC comes back to a closed form", 4, false);
}

static void form_closes_over_a_host(void)
{
	segment_peer_has(4, &mac_a);
	mac_learned(bond, &mac_a);
	kernel_has(svi10, 4, ZNEIGH_SYNC, &mac_a, NUD_REACHABLE);
	settle();
	host_is("a host answers, a peer hears it too", 4, "local a by the peer");
	form_is(true);
	host_is("a host answers, the form closes", 4, "local a");
	told_is("a host answers, the form closes", 4, true);
	settle();
	host_is("a host answers, the form has closed", 4, "local a");
	told_is("a host answers, the form has closed", 4, true);
	form_is(false);
	settle();
	host_is("a host answers, the form is open again", 4, "local a by the peer");
}

/* The host has spoken here once, and a peer hears it: at a closed port nobody does */
static void form_closes_over_an_old_word(void)
{
	segment_peer_has(4, &mac_a);
	mac_learned(bond, &mac_a);
	kernel_has(svi10, 4, ZNEIGH_SYNC, &mac_a, NUD_REACHABLE);
	settle();
	kernel_has(svi10, 4, ZNEIGH_SYNC, &mac_a, NUD_STALE);
	settle();
	told_is("a host is silent here, a peer hears it", 4, true);
	form_is(true);
	settle();
	host_is("a host has only sent frames here, the form closes", 4, "local a");
	told_is("a host has only sent frames here, the form closes", 4, true);
	kernel_has(svi10, 4, ZNEIGH_HOSTS, &mac_a, NUD_REACHABLE);
	settle();
	told_is("it answers at the closed form", 4, true);
}

/* The same where another node of the segment forwards for the VLAN */
static void form_closes_where_another_serves(void)
{
	struct zebra_evpn_es_evi *es_evi;

	segment_peer_has(4, &mac_a);
	es_evi = zebra_evpn_es_evi_find(((struct zebra_if *)bond->info)->es_info.es, evpn);
	mac_learned(bond, &mac_a);
	kernel_has(svi10, 4, ZNEIGH_SYNC, &mac_a, NUD_REACHABLE);
	settle();
	kernel_has(svi10, 4, ZNEIGH_SYNC, &mac_a, NUD_STALE);
	settle();
	es_evi->hosts.state = ZEVPN_HOSTS_SHUT;
	form_is(true);
	told_is("the form closes, another node serves the VLAN", 4, false);
	settle();
	told_is("the form has closed, another node serves the VLAN", 4, false);
}

static void mac_silent(const struct ethaddr *mac)
{
	zebra_evpn_add_update_local_mac(evpn, bond, mac, 10, false, true, false,
					zebra_evpn_mac_lookup(evpn, mac));
}

/* Its frames arrive and it answers nobody: no other node can say its address */
static void quiet_host_at_a_closed_form(void)
{
	struct zebra_evpn_es_evi *es_evi;

	segment_in_vlan();
	es_evi = zebra_evpn_es_evi_find(((struct zebra_if *)bond->info)->es_info.es, evpn);
	form_is(true);
	mac_learned(bond, &mac_a);
	kernel_has(svi10, 4, ZNEIGH_HOSTS, &mac_a, NUD_REACHABLE);
	settle();
	told_is("a host answers at a closed form", 4, true);
	kernel_has(svi10, 4, ZNEIGH_HOSTS, &mac_a, NUD_STALE);
	settle();
	told_is("it only sends frames", 4, true);
	zebra_evpn_del_local_mac(evpn, zebra_evpn_mac_lookup(evpn, &mac_a), true);
	settle();
	told_is("the kernel has aged its MAC", 4, false);
	mac_silent(&mac_a);
	settle();
	told_is("a row that nobody has used is there", 4, false);
	mac_learned(bond, &mac_a);
	settle();
	told_is("it sends frames again", 4, true);

	/* no route says the address, so nothing but the form asks for a look */
	form_is(false);
	settle();
	told_is("it only sends frames, the form opens", 4, false);
	form_is(true);
	settle();
	told_is("it only sends frames, the form closes again", 4, true);

	/* the MAC goes in a turn of its own behind this */
	es_evi->hosts.state = ZEVPN_HOSTS_SHUT;
	form_is(false);
	form_is(true);
	settle();
	told_is("it only sends frames, and another node serves the VLAN", 4, false);
	es_evi->hosts.state = ZEVPN_HOSTS_OPEN;
	form_is(false);
	form_is(true);
	settle();
	told_is("this node serves the VLAN again", 4, true);
}

/* While this node alone can speak for the hosts a frame is enough, and then it is not */
static void found_until_the_form_opens(void)
{
	unsigned int writes = neigh_writes;

	ip = host(4);
	segment_in_vlan();
	form_is(true);
	mac_learned(bond, &mac_a);
	row_is_found(ZNEIGH_HOSTS, &mac_a, NUD_STALE);
	pause_over();
	told_is("found at a closed form", 4, true);
	wrote("found at a closed form", writes, 0);
	form_is(false);
	pause_over();
	told_is("found, the form opens", 4, false);
	wrote("found, the form opens", writes, 1);
	state_is("found, the form opens, the kernel asks", NUD_PROBE);
}

/* Its addresses are noted for a turn when the form closes, for another place of the MAC */
static void form_closes_in_front_of_a_turn(void)
{
	segment_peer_has(4, &mac_a);
	segment_peer_has(5, &mac_a);
	mac_learned(plain_port(), &mac_a);
	mac_learned(bond, &mac_a);
	form_is(true);
	host_is("a turn is ahead, the form closes", 4, "none");
	host_is("a turn is ahead, the form closes, the second address", 5, "none");
	settle();
	host_is("the turn is over, the form has closed", 4, "none");
}

/* An address that ends takes the MAC along that was there for it alone */
static void form_closes_over_a_last_neighbor(void)
{
	const struct ipaddr first = host(4), second = host(5);

	segment_peer_has(6, &mac_b);
	hold_times(1000);
	segment_peer(&first, &mac_a, 0, ++sequence);
	segment_peer(&second, &mac_a, 0, sequence);
	settle();
	told_is("a MAC by its addresses alone", 4, true);
	segment_peer_ends(&second, &mac_a);
	settle();
	told_is("a MAC by its addresses alone, one is held", 5, true);
	form_is(true);
	host_is("a MAC by its addresses alone, the form closes", 4, "none");
	host_is("a MAC by its addresses alone, the form closes, the held one", 5, "none");
	mac_is("a MAC by its addresses alone, the form closes", &mac_a, false);
	host_is("a MAC by its addresses alone, the form closes, another MAC", 6, "none");
	mac_is("another MAC, the form closes", &mac_b, false);
}

/* What a peer says to a closed form waits until it is open, that of a MAC too */
static void form_is_closed_for_a_route(void)
{
	form_is(true);
	segment_peer_has(4, &mac_a);
	host_is("a peer's address at a closed form", 4, "none");
	mac_is("a peer's address at a closed form", &mac_a, false);
	form_is(false);
	settle();
	host_is("the form is open for the peer's address", 4, "local a by the peer not active");
	told_is("the form is open for the peer's address", 4, true);
}

/* A segment that bgpd loses still reaches a peer's MAC, one that is closed does not */
static void form_closes_behind_bgpd(void)
{
	const struct ipaddr addr = host(4);

	segment_in_vlan();
	hold_times(1000);
	zmh_info->mac_hold_time = 1000;
	bgpd_has_the_segment(true);
	segment_peer(NULL, &mac_a, 0, ++sequence);
	segment_peer(&addr, &mac_a, 0, sequence);
	segment_peer(NULL, &mac_b, 0, sequence);
	settle();
	bgpd_has_the_segment(false);
	told_is("bgpd has lost the segment", 4, false);
	mac_is("bgpd has lost the segment", &mac_a, true);
	form_is(true);
	mac_is("bgpd has lost the segment, the form closes", &mac_a, false);
	mac_is("bgpd has lost the segment, the form closes, a MAC without an address", &mac_b,
	       false);
	host_is("bgpd has lost the segment, the form closes", 4, "none");
	bgpd_has_the_segment(true);
	mac_is("bgpd has the segment, the form is closed", &mac_a, false);
	form_is(false);
	settle();
	mac_is("bgpd has the segment, the form is open", &mac_a, true);
	mac_is("bgpd has the segment, the form is open, a MAC without an address", &mac_b, true);
	told_is("bgpd has the segment, the form is open", 4, true);
}

/*
 * What a host has said at another place says nothing here: a peer of the segment can hear
 * it now. It is asked once, and an answer is told
 */
static void asked_where_it_is_now(void)
{
	const struct ipaddr addr = host(4);

	/* zebra has heard the host itself, so it does not wait for bgpd at its start */
	ip = host(5);
	segment_in_vlan();
	mac_learned(plain_port(), &mac_b);
	kernel_has(svi10, 5, ZNEIGH_HOSTS, &mac_b, NUD_REACHABLE);
	settle();
	mac_learned(bond, &mac_b);
	settle();
	state_is("the MAC of a host comes to the segment in the start, the kernel asks", NUD_PROBE);
	zneigh_start_ends();
	settle();

	ip = addr;
	mac_learned(plain_port(), &mac_a);
	kernel_has(svi10, 4, ZNEIGH_HOSTS, &mac_a, NUD_REACHABLE);
	settle();
	told_is("a host answers at an ordinary port", 4, true);
	mac_learned(bond, &mac_a);
	settle();
	told_is("its MAC comes to the segment, it goes with it", 4, true);
	state_is("its MAC comes to the segment, the kernel asks", NUD_PROBE);
	kernel_has(svi10, 4, ZNEIGH_HOSTS, &mac_a, NUD_REACHABLE);
	settle();
	told_is("it answers there", 4, true);

	zebra_evpn_del_local_mac(evpn, zebra_evpn_mac_lookup(evpn, &mac_a), true);
	settle();
	told_is("the bridge has forgotten the MAC", 4, false);
	mac_learned(bond, &mac_a);
	settle();
	told_is("the bridge has learned the MAC again, nobody was heard since", 4, true);
	state_is("the bridge has learned the MAC again, the kernel asks", NUD_PROBE);
	kernel_has(svi10, 4, ZNEIGH_HOSTS, &mac_a, NUD_REACHABLE);
	settle();
	told_is("it answers once more", 4, true);

	/* the question that takes the mark of the peer's row away is not the next one */
	peer_has(4, &mac_a);
	settle();
	/* the bridge moves the row that zebra has written, and says no more than that */
	zebra_evpn_add_update_local_mac(evpn, plain_port(), &mac_a, 10, false, false, true,
					zebra_evpn_mac_lookup(evpn, &mac_a));
	peer_lets_go(&mac_a);
	settle();
	state_is("a host that a peer has too moves to an ordinary port, the kernel asks",
		 NUD_PROBE);
	kernel_has(svi10, 4, ZNEIGH_HOSTS, &mac_a, NUD_REACHABLE);
	settle();
	told_is("it answers at the port", 4, true);
	mac_learned(bond, &mac_a);
	settle();
	told_is("it moves back, it goes with its MAC", 4, true);
	state_is("it moves back, the kernel asks", NUD_PROBE);
}

/* One MAC with two addresses comes to the segment, and one of them has stayed behind */
static void address_stays_behind(void)
{
	const struct ipaddr left = host(5);
	struct ipaddr node = vtep(8);

	ip = host(4);
	segment_in_vlan();
	mac_learned(plain_port(), &mac_a);
	kernel_has(svi10, 4, ZNEIGH_HOSTS, &mac_a, NUD_REACHABLE);
	kernel_has(svi10, 5, ZNEIGH_HOSTS, &mac_a, NUD_REACHABLE);
	settle();
	mac_learned(bond, &mac_a);
	settle();
	told_is("two addresses go with their MAC, the first", 4, true);
	told_is("two addresses go with their MAC, the second", 5, true);
	kernel_has(svi10, 4, ZNEIGH_HOSTS, &mac_a, NUD_REACHABLE);
	question_ends(&left);
	told_is("the first answers at the segment", 4, true);
	told_is("nobody answers for the second, a peer can hear it", 5, true);
	host_is("the second is not heard here", 5, "local a by the peer not active");

	/* to another node it is not this one that says anything */
	zebra_evpn_rem_macip_add(evpn->vni, &mac_a, 0, NULL, 0, 0, 1000, &node, zero_esi, &node, 1);
	settle();
	told_is("the MAC goes to another node", 4, false);
}

/*
 * An operator has written the row, and says so of the host wherever its MAC is at a port
 * here. The kernel asks no such host, so an answer would never come
 */
static void a_permanent_row(void)
{
	const struct ipaddr addr = host(4);

	ip = addr;
	zneigh_start_ends();
	segment_in_vlan();
	mac_learned(plain_port(), &mac_a);
	kernel_has(svi10, 4, ZNEIGH_HOSTS, &mac_a, NUD_PERMANENT);
	settle();
	told_is("a permanent row, its MAC at an ordinary port", 4, true);
	zebra_evpn_del_local_mac(evpn, zebra_evpn_mac_lookup(evpn, &mac_a), true);
	settle();
	told_is("a permanent row, its MAC is nowhere", 4, false);
	zebra_evpn_add_update_local_mac(evpn, plain_port(), &mac_a, 10, false, false, true,
					zebra_evpn_mac_lookup(evpn, &mac_a));
	settle();
	told_is("a permanent row, its MAC is there again", 4, true);
	mac_learned(bond, &mac_a);
	settle();
	told_is("a permanent row, its MAC comes to the segment", 4, true);
	state_is("a permanent row, nobody asks", NUD_PERMANENT);
	/* another one writes there: that is a host, and it has to be heard */
	kernel_has(svi10, 4, ZNEIGH_HOSTS, &mac_a, NUD_REACHABLE);
	settle();
	mac_learned(plain_port(), &mac_a);
	mac_learned(bond, &mac_a);
	settle();
	state_is("no permanent row any more, its MAC moves, the kernel asks", NUD_PROBE);
}

static void operator_binds(struct interface *port, const struct ethaddr *mac)
{
	zebra_evpn_add_update_local_mac(evpn, port, mac, 10, false, false, true,
					zebra_evpn_mac_lookup(evpn, mac));
}

static void has_asked(const char *name, unsigned int before, unsigned int want)
{
	unsigned int count = neigh_operations - before;

	printf("%s, %s: %s\n", ipv6 ? "IPv6" : "IPv4", name, count == want ? "OK" : "failed");
	if (count != want)
		printf("  operations: %u, wanted: %u\n", count, want);
	failed |= count != want;
}

/*
 * The neighbor is told in front of its MAC: nobody knows where it is yet, and that is no
 * other place than the one that comes
 */
static void neighbor_in_front_of_its_mac(void)
{
	ip = host(4);
	kernel_has(svi10, 4, ZNEIGH_HOSTS, &mac_a, NUD_STALE);
	settle();
	told_is("a neighbor in front of its MAC", 4, false);
	operator_binds(plain_port(), &mac_a);
	settle();
	told_is("its MAC comes, bound to an ordinary port", 4, true);
	state_is("its MAC comes, bound to an ordinary port, nobody asks", NUD_STALE);
}

static void neighbor_in_front_at_the_segment(void)
{
	ip = host(4);
	segment_in_vlan();
	kernel_has(svi10, 4, ZNEIGH_HOSTS, &mac_a, NUD_REACHABLE);
	settle();
	mac_learned(bond, &mac_a);
	settle();
	told_is("a neighbor in front of its MAC at the segment", 4, true);
	state_is("a neighbor in front of its MAC at the segment, the kernel asks", NUD_PROBE);
	kernel_has(svi10, 4, ZNEIGH_HOSTS, &mac_a, NUD_REACHABLE);
	settle();
	told_is("a neighbor in front of its MAC at the segment, it answers", 4, true);
}

/* The same, and a route from another node had the address */
static void neighbor_in_front_of_its_mac_beside_a_route(void)
{
	zneigh_start_ends();
	ip = host(4);
	route(&mac_b);
	settle();
	check("a route has the address", "remote b");
	kernel_has(svi10, 4, ZNEIGH_HOSTS, &mac_a, NUD_STALE);
	settle();
	check("a host beside the route in front of its MAC", "local a not active");
	state_is("a host beside the route in front of its MAC, the kernel asks", NUD_PROBE);
	mac_learned(plain_port(), &mac_a);
	settle();
	check("its MAC comes, it has not answered", "local a not active");
	kernel_has(svi10, 4, ZNEIGH_HOSTS, &mac_a, NUD_REACHABLE);
	settle();
	check("its MAC has come and it answers", "local a");
	told_is("its MAC has come and it answers", 4, true);
}

/*
 * A host with its MAC and address comes from another node, and the neighbor is told in front
 * of the MAC. Until then it is no word against the route, which says the same MAC
 */
static void whole_host_in_front_of_its_mac(void)
{
	zneigh_start_ends();
	ip = host(4);
	route(&mac_a);
	settle();
	kernel_has(svi10, 4, ZNEIGH_HOSTS, &mac_a, NUD_STALE);
	settle();
	check("the MAC of the route in the row", "remote a");
	rows("the MAC of the route in the row, the row is the route's", "svi10 4 remote a");
	mac_learned(plain_port(), &mac_a);
	settle();
	state_is("the MAC comes too, the kernel asks", NUD_PROBE);
	kernel_has(svi10, 4, ZNEIGH_HOSTS, &mac_a, NUD_REACHABLE);
	settle();
	check("the MAC has come too, and the host answers", "local a");
	told_is("the MAC has come too, and the host answers", 4, true);
}

/* The bridge has forgotten the MAC, the kernel still has the neighbor */
static void route_beside_an_aged_mac(void)
{
	zneigh_start_ends();
	ip = host(4);
	mac_learned(plain_port(), &mac_a);
	kernel_has(svi10, 4, ZNEIGH_HOSTS, &mac_a, NUD_REACHABLE);
	settle();
	told_is("a host at an ordinary port", 4, true);
	zebra_evpn_del_local_mac(evpn, zebra_evpn_mac_lookup(evpn, &mac_a), true);
	settle();
	state_is("its MAC has aged out, nobody asks", NUD_REACHABLE);
	route(&mac_b);
	settle();
	check("its MAC has aged out and a route comes", "remote b");
	rows("its MAC has aged out and a route comes, the row", "svi10 4 remote b");
}

/* The same with a route that is not newer than the host: the host is asked */
static void old_route_beside_an_aged_mac(void)
{
	struct ipaddr node = vtep(8);

	zneigh_start_ends();
	for (unsigned int answers = 0; answers < 2; answers++) {
		ip = host(4);
		clean();
		mac_learned(plain_port(), &mac_a);
		kernel_has(svi10, 4, ZNEIGH_HOSTS, &mac_a, NUD_REACHABLE);
		settle();
		zebra_evpn_del_local_mac(evpn, zebra_evpn_mac_lookup(evpn, &mac_a), true);
		settle();
		zebra_evpn_rem_macip_add(evpn->vni, &mac_b, IPADDRSZ(&ip), &ip, 0, 0, 0, &node,
					 zero_esi, &node, 1);
		settle();
		check("its MAC has aged out, a route that is no newer", "local a not active");
		state_is("its MAC has aged out, a route that is no newer, the kernel asks",
			 NUD_PROBE);
		if (answers) {
			mac_learned(plain_port(), &mac_a);
			kernel_has(svi10, 4, ZNEIGH_HOSTS, &mac_a, NUD_REACHABLE);
			settle();
			told_is("the host with the aged MAC answers", 4, true);
			continue;
		}
		for (unsigned int i = 0; i < 3; i++)
			if (kernel_find(svi10->ifindex, &ip) &&
			    kernel_find(svi10->ifindex, &ip)->row.whose != ZNEIGH_REMOTE)
				question_ends(&ip);
		pause_over();
		check("the host with the aged MAC is silent", "remote b");
	}
}

/* The bridge learns nothing at the port: it never tells of the MAC */
static void host_without_a_mac(void)
{
	unsigned int uses;

	zneigh_start_ends();
	ip = host(4);
	route(&mac_b);
	settle();
	kernel_has(svi10, 4, ZNEIGH_HOSTS, &mac_a, NUD_STALE);
	settle();
	state_is("a host that the bridge never tells of, the kernel asks", NUD_PROBE);
	kernel_has(svi10, 4, ZNEIGH_HOSTS, &mac_a, NUD_REACHABLE);
	settle();
	check("the host has answered, and has the address here", "local a not active");
	told_is("the host has answered, its MAC is not known", 4, false);
	uses = neigh_operations;
	zaddr_look(evpn, &ip);
	pause_over();
	has_asked("the host has answered, no other question", uses, 0);
	route_ends(evpn, 4, &mac_b);
	settle();
	check("the route of that address ends", "local a not active");

	/* and one that does not answer */
	clean();
	settle();
	route(&mac_b);
	settle();
	kernel_has(svi10, 4, ZNEIGH_HOSTS, &mac_a, NUD_STALE);
	settle();
	for (unsigned int i = 0; i < 3 && kernel_find(svi10->ifindex, &ip); i++)
		question_ends(&ip);
	pause_over();
	check("a host that the bridge never tells of is silent", "remote b");
}

/* An operator has bound the MAC to the port */
static void route_beside_a_bound_mac(void)
{
	zneigh_start_ends();
	ip = host(4);
	operator_binds(plain_port(), &mac_a);
	kernel_has(svi10, 4, ZNEIGH_HOSTS, &mac_a, NUD_REACHABLE);
	settle();
	told_is("a host whose MAC an operator has bound", 4, true);
	route(&mac_b);
	settle();
	told_is("a host whose MAC an operator has bound, a newer route", 4, false);
	kernel_has(svi10, 4, ZNEIGH_HOSTS, &mac_a, NUD_REACHABLE);
	settle();
	check("it answers again behind the route", "local a");
	told_is("it answers again behind the route", 4, true);
}

static void nobody_is_late(void)
{
	unsigned int uses = neigh_uses;

	ip = host(1);
	clean();
	route_in(evpn, 1, &mac_a, 0);
	settle();
	zneigh_start_ends();
	mac_goes(true);
	mac_goes(false);
	mac_goes(true);
	kernel_has(svi10, 1, ZNEIGH_HOSTS, &mac_a, NUD_REACHABLE);
	settle();
	check("it has answered", "local a");
	kernel_has(svi10, 1, ZNEIGH_HOSTS, &mac_a, NUD_PROBE);
	question_ends(&ip);
	asked_again("it has answered, and ends long after", uses, 0);
	check("it has answered, and ends long after", "remote a");
}

static void mac_heard_here(void)
{
	mac_learned(plain_port(), &mac_a);
	settle();
}

/* The peer's MAC is no host's that could have moved, or the address is held still */
static void is_no_move(void)
{
	const struct {
		const char *name;
		uint8_t flags;
		bool frozen;
		/* the route of the MAC has not come yet, that of the address has */
		bool address_alone;
		const char *rows;
	} cases[] = {
		{ "a peer's gateway that is static", ZEBRA_MACIP_TYPE_GW, false, false,
		  ipv6 ? "svi10 1 remote a router" : "svi10 1 remote a" },
		{ "a peer's static MAC", ZEBRA_MACIP_TYPE_STICKY, false, false,
		  "svi10 1 remote a" },
		{ "a peer's static MAC, the route of the address alone", ZEBRA_MACIP_TYPE_STICKY,
		  false, true, "svi10 1 remote a" },
		{ "a duplicate that is held still", 0, true, false, "" },
	};
	unsigned int before, writes;

	gateway_static = true;
	for (unsigned int i = 0; i < array_size(cases); i++) {
		ip = host(1);
		clean();
		zrouter.zav.neigh_mark = true;
		route_in(evpn, 1, &mac_a, cases[i].flags);
		if (!cases[i].address_alone)
			mac_route_with(evpn, &mac_a, cases[i].flags);
		settle();
		if (cases[i].frozen) {
			zebra_vrf_get_evpn()->dad_freeze = true;
			zebra_evpn_neigh_lookup(evpn, &ip)->dad_duplicate = true;
			zneigh_kick(evpn->binding, &ip);
			settle();
		}
		rows(cases[i].name, cases[i].rows);
		before = neigh_operations;
		writes = neigh_writes;
		mac_heard_here();
		check("its MAC is heard at a port here", "remote a");
		rows("the rows are as before", cases[i].rows);
		/* a MAC that nothing is known of is this node's: its row is looked at once */
		nothing_written(cases[i].name, cases[i].address_alone, before, writes);
	}

	/* a port here has the MAC, and the address with it once the peer lets go of it */
	clean();
	route_with(evpn, 1, &mac_a, ZEBRA_MACIP_TYPE_STICKY, 0, 7);
	settle();
	mac_heard_here();
	rows("a static MAC that is seen here", "svi10 1 remote a");
	route_with(evpn, 1, &mac_a, 0, 0, 7);
	settle();
	rows("it is static no longer", "svi10 1 host a");
	state_is("the kernel asks the host", NUD_PROBE);
	route_with(evpn, 1, &mac_a, ZEBRA_MACIP_TYPE_STICKY, 0, 7);
	settle();
	rows("it is static again", "svi10 1 remote a");

	/* where it is not static its MAC moves as any other */
	gateway_static = false;
	clean();
	route_in(evpn, 1, &mac_a, ZEBRA_MACIP_TYPE_GW);
	mac_route_with(evpn, &mac_a, ZEBRA_MACIP_TYPE_GW);
	settle();
	mac_heard_here();
	rows("a peer's gateway that is not static, its MAC comes here",
	     ipv6 ? "svi10 1 host a router" : "svi10 1 host a");
	state_is("the kernel asks it", NUD_PROBE);
	clean();
}

/*
 * A peer's static MAC takes the address from a host here, and its route ends. The
 * host is not asked for then: the row goes, and its next request brings it back.
 */
static void static_mac_takes_a_host(void)
{
	static const char *const names[] = {
		"the MAC and the address, written",
		"the MAC and the address, at once",
		"the address alone, at once",
		"the address alone, and static no longer, at once",
	};
	char name[128];

	for (unsigned int i = 0; i < array_size(names); i++) {
		ip = host(1);
		clean();
		mac_heard_here();
		kernel_has(svi10, 1, ZNEIGH_HOSTS, &mac_a, NUD_REACHABLE);
		settle();
		snprintfrr(name, sizeof(name), "a host here, a peer's static route: %s", names[i]);
		check(name, "local a");
		if (i < 2)
			mac_route_with(evpn, &mac_a, ZEBRA_MACIP_TYPE_STICKY);
		route_in(evpn, 1, &mac_a, ZEBRA_MACIP_TYPE_STICKY);
		check("the address is the peer's", "remote a");
		if (i == 0) {
			settle();
			rows("the row is the route's", "svi10 1 remote a");
		}
		if (i == 3)
			route_in(evpn, 1, &mac_a, 0);
		route_ends(evpn, 1, &mac_a);
		if (i < 2)
			mac_route_ends(evpn, &mac_a);
		settle();
		check("the static route has ended", "none");
		rows("the row has gone with it", "");
		mac_heard_here();
		kernel_has(svi10, 1, ZNEIGH_HOSTS, &mac_a, NUD_REACHABLE);
		settle();
		check("the next request of the host", "local a");
	}
	clean();
}

/*
 * zebra has asked for a host that does not answer, and reads the row meanwhile:
 * the table is read, or another program has changed the row. That is no host.
 */
static void asked_and_heard(void)
{
	static const char *const names[] = {
		"the table is read while the kernel asks",
		"another program changes the row while the kernel asks",
		"the route has ended, the table is read while the kernel asks",
		"the start reads a row that the kernel asks for",
	};
	struct kernel_row *row;
	const char *entry;

	for (unsigned int i = 0; i < 2 * array_size(names); i++) {
		unsigned int way = i / 2;
		bool answers = i % 2;

		ip = host(1);
		clean();
		entry = way < 2 ? "remote a" : "none";
		if (way < 3) {
			route_in(evpn, 1, &mac_a, 0);
			settle();
			mac_goes(true);
			state_is("the kernel asks the host", NUD_PROBE);
		} else {
			mac_heard_here();
			kernel_has(svi10, 1, ZNEIGH_HOSTS, &mac_a, NUD_PROBE);
			settle();
		}
		if (way == 2) {
			route_ends(evpn, 1, &mac_a);
			settle();
		}
		row = kernel_find(svi10->ifindex, &ip);
		if (way == 1)
			row->row.router = !row->row.router;
		row_told(svi10, &ip, &row->row, true);
		settle();
		check(names[way], entry);
		state_is("the kernel still asks", NUD_PROBE);
		if (answers) {
			kernel_has(svi10, 1, ZNEIGH_HOSTS, &mac_a, NUD_REACHABLE);
			settle();
			check("the host answers", "local a");
			continue;
		}
		kernel_drop(kernel_find(svi10->ifindex, &ip));
		settle();
		check("the host does not answer", entry);
		rows("nobody has the address", "");
	}
	clean();
}

/* The MAC is a static one of a port here, and no peer has said that */
static void comes_with_a_static_mac(void)
{
	ip = host(1);
	clean();
	mac_heard_here();
	clean();
	route_in(evpn, 1, &mac_a, 0);
	settle();
	zebra_evpn_add_update_local_mac(evpn, if_lookup_by_name("port1", VRF_DEFAULT), &mac_a, 10,
					true, false, false, zebra_evpn_mac_lookup(evpn, &mac_a));
	settle();
	check("a static MAC of a port here, a peer's route", "remote a");
	rows("the row of its address is the kernel's", "svi10 1 host a");
	state_is("the kernel asks for it", NUD_PROBE);
	kernel_has(svi10, 1, ZNEIGH_HOSTS, &mac_a, NUD_REACHABLE);
	settle();
	check("the host with the static MAC answers", "local a");
	clean();
}

/* No route has named the addresses when their instance ends: the rows go without it */
static void instance_ends_in_the_start(void)
{
	clean();
	kernel_has(svi10, 1, ZNEIGH_REMOTE, &mac_a, NUD_NOARP);
	kernel_has(svi10, 2, ZNEIGH_SYNC, &mac_b, NUD_STALE);
	settle();
	zebra_evpn_neigh_del_all(evpn, 1, DEL_ALL_NEIGH, NULL);
	zebra_evpn_mac_del_all(evpn, 1, 0, DEL_ALL_MAC, NULL);
	l2_freed(evpn);
	settle();
	rows("an instance ends in the start, its old rows wait",
	     "svi10 1 remote a, svi10 2 sync b");
	zneigh_start_ends();
	settle();
	rows("the start is over, they are nobody's", "svi10 2 host b");
}

static void comes_with_its_mac_and_is_heard(void)
{
	comes_with_its_mac(true);
}

static void comes_with_its_mac_unheard(void)
{
	comes_with_its_mac(false);
}

/* The kernel tells more of the row than the answer: that is none, at a segment or beside it */
static void claims_the_address(enum where place)
{
	static const uint16_t states[] = { NUD_PROBE, NUD_DELAY, NUD_STALE, NUD_PROBE };
	const bool segment = place == AT_THE_SEGMENT;
	const char *where = where_names[place];
	const struct ipaddr addr = host(1);
	struct kernel_row *row;
	char name[128];

	ip = addr;
	clean();
	zrouter.zav.neigh_mark = true;
	route_in(evpn, 1, &mac_a, 0);
	mac_route_in(evpn, &mac_a);
	settle();
	zneigh_start_ends();
	mac_learned(segment ? bond : plain_port(), &mac_b);
	remote_row_told(1, &mac_b, NUD_STALE);
	for (unsigned int i = 0; i < array_size(states); i++) {
		kernel_has(svi10, 1, ZNEIGH_HOSTS, &mac_b, states[i]);
		settle();
		snprintfrr(name, sizeof(name), "%s, a claim, message %u", where, i);
		check(name, "local b not active");
	}
	row = kernel_find(svi10->ifindex, &addr);
	kernel_has(svi10, 1, ZNEIGH_HOSTS, &mac_b, NUD_STALE);
	settle();
	printf("%s, %s, the kernel is asked to probe: %s\n", ipv6 ? "IPv6" : "IPv4", where,
	       row && row->row.state == NUD_PROBE ? "OK" : "failed");
	failed |= !row || row->row.state != NUD_PROBE;
	kernel_has(svi10, 1, ZNEIGH_HOSTS, &mac_b, NUD_REACHABLE);
	settle();
	snprintfrr(name, sizeof(name), "%s, the claim is answered", where);
	check(name, "local b");
	kernel_has(svi10, 1, ZNEIGH_HOSTS, &mac_b, NUD_STALE);
	settle();
	snprintfrr(name, sizeof(name), "%s, a host that had answered is silent", where);
	/* at a segment it is asked before this node lets go of it */
	check(name, "local b");
	if (!segment)
		return;
	pause_over();
	question_ends(&ip);
	snprintfrr(name, sizeof(name), "%s, nobody answers for it, the route is what is left",
		   where);
	check(name, "remote a");
}

static void claims_with_a_segment(void)
{
	claims_the_address(AT_THE_SEGMENT);
}

static void claims_without_one(void)
{
	claims_the_address(BESIDE_THE_SEGMENT);
}

/* A peer of the segment has the MAC, it is at no port here that can have it */
static void mac_of_a_peer(void)
{
	struct zebra_mac *mac;
	bool ok;

	clean();
	zrouter.zav.neigh_mark = true;
	peer_has(9, &mac_b);
	route_in(evpn, 1, &mac_a, 0);
	mac_route_in(evpn, &mac_a);
	settle();
	mac = zebra_evpn_mac_lookup(evpn, &mac_b);
	ok = mac && zevpn_mac_at_node(&mac->own) &&
	     zebra_evpn_mac_place(mac).at == ZFDB_PLACE_NETWORK;
	printf("%s, the MAC of a peer is local without a port: %s\n", ipv6 ? "IPv6" : "IPv4",
	       ok ? "OK" : "failed");
	failed |= !ok;
	ip = host(1);
	remote_row_told(1, &mac_b, NUD_STALE);
	check("a host with the MAC of a peer says it", "remote a");
	remote_row_told(1, &mac_b, NUD_REACHABLE);
	check("the kernel hears it again", "remote a");
}

/* A binding that no host here can take is not up for one: the kernel keeps the MAC */
static void bound_address(void)
{
	ip = host(1);
	clean();
	zrouter.zav.neigh_mark = true;
	route_in(evpn, 1, &mac_a, 0);
	settle();
	mac_route_with(evpn, &mac_a, ZEBRA_MACIP_TYPE_STICKY);
	settle();
	rows("the MAC of an address is static", "svi10 1 remote a");
	mac_route_in(evpn, &mac_a);
	settle();
	rows("its MAC is not static any more", "svi10 1 remote a, 1 heard");
	route_with(evpn, 1, &mac_a, 0, ZEBRA_MACIP_ARP_ND_SEND | ZEBRA_MACIP_ARP_ND_IMMUTABLE,
		   sequence);
	settle();
	rows("the address is immutable", "svi10 1 remote a");
	route_with(evpn, 1, &mac_a, 0, 0, sequence);
	settle();
	rows("the address is not immutable any more", "svi10 1 remote a, 1 heard");
}

/* The kernel does not know the mark: it would refuse the row as a whole */
static void kernel_without_the_mark(void)
{
	ip = host(1);
	clean();
	route_in(evpn, 1, &mac_a, 0);
	settle();
	rows("a kernel without the mark", "svi10 1 remote a");
	printf("%s, the row keeps its MAC: %s\n", ipv6 ? "IPv6" : "IPv4",
	       kernel[0].row.state == NUD_NOARP ? "OK" : "failed");
	failed |= kernel[0].row.state != NUD_NOARP;
}

/*
 * More rows than are out at a time: neighbor rows count with those of MACs, so
 * that the contexts of all kinds together have a bound.
 */
static void more_than_are_out(void)
{
	struct ipaddr node = vtep(8);

	for (unsigned int i = 0; i < ZFDB_OUT_MAX + ZFDB_OUT_MAX / 2; i++) {
		struct ipaddr addr = host(0);

		if (ipv6) {
			addr.ipaddr_v6.s6_addr[14] = i / 256;
			addr.ipaddr_v6.s6_addr[15] = i % 256;
		} else {
			addr.ipaddr_v4.s_addr = htonl(ntohl(addr.ipaddr_v4.s_addr) + i);
		}
		zebra_evpn_rem_macip_add(evpn->vni, &mac_a, IPADDRSZ(&addr), &addr, 0, 0,
					 ++sequence, &node, zero_esi, &node, 1);
	}
	for (unsigned int i = 0; i < 6; i++)
		work();
	printf("%s, more rows than are out at a time: %s\n", ipv6 ? "IPv6" : "IPv4",
	       n_asked && n_asked <= ZFDB_OUT_MAX ? "OK" : "failed");
	if (!n_asked || n_asked > ZFDB_OUT_MAX) {
		printf("  %u\n", n_asked);
		failed = 1;
	}
}

/* What one case leaves is not there for the next one */
/* So many hosts, each has its row in the kernel when zebra starts */
#define MANY_HOSTS 20000
#define MANY_CLAIMS 4000
#define MANY_ADDRESSES 100000

/* A host that nobody else has is here by its row. zebra asks none of them at its start */
static void start_with_many_hosts(void)
{
	static const uint16_t states[] = { NUD_REACHABLE, NUD_STALE, NUD_DELAY };
	unsigned int here = 0, before = neigh_operations;
	struct zneigh_row row = { .whose = ZNEIGH_HOSTS, .mac = mac_a };
	const struct zebra_neigh *n;
	struct ipaddr addr;

	mac_learned(plain_port(), &mac_a);
	settle();
	for (unsigned int i = 0; i < MANY_HOSTS; i++) {
		addr = one_of_many(i);
		row.state = states[i % array_size(states)];
		row_told(svi10, &addr, &row, true);
	}
	settle();
	zneigh_start_ends();
	settle();
	for (unsigned int i = 0; i < MANY_HOSTS; i++) {
		addr = one_of_many(i);
		n = zebra_evpn_neigh_lookup(evpn, &addr);
		here += n && zebra_evpn_neigh_is_local(n) && !zebra_evpn_neigh_is_silent(n);
	}
	printf("%s, a start with many hosts, each is here: %s\n", ipv6 ? "IPv6" : "IPv4",
	       here == MANY_HOSTS ? "OK" : "failed");
	failed |= here != MANY_HOSTS;
	has_asked("a start with many hosts, none is asked", before, 0);
}

static unsigned int many_said(unsigned int many, bool question)
{
	const struct zebra_neigh *n;
	unsigned int said = 0;
	struct ipaddr addr;

	for (unsigned int i = 0; i < many; i++) {
		addr = one_of_many(i);
		n = zebra_evpn_neigh_lookup(evpn, &addr);
		said += n && n->now.said && (!question || n->asked > n->mac->stay.since);
	}
	return said;
}

/* The MAC of very many addresses moves: each is looked at once, in turns behind the news */
static void many_addresses_move(void)
{
	const struct zneigh_row row = { .whose = ZNEIGH_HOSTS,
					.state = NUD_REACHABLE,
					.mac = mac_a };
	const unsigned int many = ipv6 ? MANY_HOSTS : MANY_ADDRESSES;
	unsigned int before, at_once, behind;
	struct ipaddr addr;

	mac_learned(plain_port(), &mac_a);
	settle();
	for (unsigned int i = 0; i < many; i++) {
		addr = one_of_many(i);
		row_told(svi10, &addr, &row, true);
	}
	settle();
	before = many_said(many, false);
	mac_learned(bond, &mac_a);
	at_once = many_said(many, true);
	do
		settle();
	while (evpn->addr_notes.turn);
	behind = many_said(many, true);
	printf("%s, the MAC of many addresses moves, each is said on and asked: %s\n",
	       ipv6 ? "IPv6" : "IPv4",
	       before == many && !at_once && behind == many ? "OK" : "failed");
	if (before != many || at_once || behind != many) {
		printf("  said: %u, asked: %u in the news, %u behind them\n", before, at_once,
		       behind);
		failed = 1;
	}
	zebra_evpn_mac_fwd_changed(zebra_evpn_mac_lookup(evpn, &mac_a));
	printf("%s, no other place, nothing is noted: %s\n", ipv6 ? "IPv6" : "IPv4",
	       evpn->addr_notes.turn ? "failed" : "OK");
	failed |= !!evpn->addr_notes.turn;
}

/* Nobody has told of the row, and a host elsewhere has the address: the row is asked */
static void row_nobody_knows(bool answers)
{
	const struct ipaddr addr = host(1);

	ip = addr;
	clean();
	zrouter.zav.neigh_mark = true;
	zneigh_start_ends();
	mac_learned(plain_port(), &mac_a);
	settle();
	route_in(evpn, 1, &mac_b, 0);
	mac_route_in(evpn, &mac_b);
	/* in front of zebra's write */
	kernel_has(svi10, 1, ZNEIGH_HOSTS, &mac_a, NUD_REACHABLE);
	check(answers ? "a row that nobody knows, its host is there"
		      : "a row that nobody knows, its host has gone",
	      "local a not active");
	settle();
	state_is(answers ? "its host is there, the kernel asks it"
			 : "its host has gone, the kernel asks it",
		 NUD_PROBE);
	if (answers) {
		kernel_has(svi10, 1, ZNEIGH_HOSTS, &mac_a, NUD_REACHABLE);
		settle();
		check("its host is there, it answers", "local a");
		return;
	}
	kernel_drop(kernel_find(svi10->ifindex, &addr));
	settle();
	check("its host has gone, the route has the address", "remote b");
	rows("its host has gone, the row is the route's", "svi10 1 remote b, 1 heard");
}

static void unknown_row_answers(void)
{
	row_nobody_knows(true);
}

static void unknown_row_ends(void)
{
	row_nobody_knows(false);
}

/*
 * A peer told of the host and has let go: zebra has taken its mark off the row, and no
 * message has told of the row at all. What the kernel's timer says of it then is no word
 * of the host: another one's route that has come meanwhile stands.
 */
static void row_that_was_a_peers(void)
{
	ip = host(1);
	clean();
	zrouter.zav.neigh_mark = true;
	zneigh_start_ends();
	segment_in_vlan();
	mac_learned(bond, &mac_a);
	peer_says(&mac_a, ZEBRA_MACIP_TYPE_PROXY_ADVERT);
	settle();
	peer_lets_go(&mac_a);
	settle();
	rows("the peer has let go of its host", "svi10 1 host a");
	route_in(evpn, 1, &mac_b, 0);
	mac_route_in(evpn, &mac_b);
	kernel_has(svi10, 1, ZNEIGH_HOSTS, &mac_a, NUD_REACHABLE);
	check("a host of a peer that has let go, the kernel's timer tells of it", "remote b");
}

/*
 * A host of the segment says that it has the address. The kernel changes the MAC of the
 * row, says STALE and asks nobody. zebra asks, once, and the host is advertised when it
 * has answered.
 */
static void claimed_over(enum zneigh_whose over)
{
	static const char *const overs[] = {
		[ZNEIGH_NOBODYS] = "an address that nobody had",
		[ZNEIGH_HOSTS] = "over the row of another host",
		[ZNEIGH_SYNC] = "over the row of a peer's host",
	};
	unsigned int writes;
	char name[128];

	ip = host(1);
	clean();
	zneigh_start_ends();
	bond_macs_learned();
	if (over == ZNEIGH_HOSTS)
		kernel_has(svi10, 1, ZNEIGH_HOSTS, &mac_a, NUD_REACHABLE);
	if (over == ZNEIGH_SYNC)
		peer_has(1, &mac_a);
	settle();
	writes = neigh_writes;
	kernel_has(svi10, 1, over == ZNEIGH_SYNC ? over : ZNEIGH_HOSTS, &mac_b, NUD_STALE);
	snprintfrr(name, sizeof(name), "announced %s", overs[over]);
	check(name, "local b not active");
	settle();
	told_is(name, 1, false);
	wrote(name, writes, 1);
	snprintfrr(name, sizeof(name), "announced %s, the kernel asks", overs[over]);
	state_is(name, NUD_PROBE);
	snprintfrr(name, sizeof(name), "announced %s, the row", overs[over]);
	rows(name, "svi10 1 host b");
	snprintfrr(name, sizeof(name), "announced %s, and answered", overs[over]);
	kernel_has(svi10, 1, ZNEIGH_HOSTS, &mac_b, NUD_REACHABLE);
	settle();
	check(name, "local b");
	told_is(name, 1, true);
	kernel_has(svi10, 1, ZNEIGH_HOSTS, &mac_b, NUD_STALE);
	settle();
	snprintfrr(name, sizeof(name), "announced %s, and silent later", overs[over]);
	check(name, "local b");
	told_is(name, 1, true);
	pause_over();
	snprintfrr(name, sizeof(name), "announced %s, and silent later, the kernel asks",
		   overs[over]);
	state_is(name, NUD_PROBE);
	wrote(name, writes, 2);
	question_ends(&ip);
	snprintfrr(name, sizeof(name), "announced %s, and does not answer later", overs[over]);
	/* a peer that still says the host before is believed again */
	check(name, over == ZNEIGH_SYNC ? "local a by the peer not active"
					: "local b by the peer not active");
}

static void announced_first(void)
{
	claimed_over(ZNEIGH_NOBODYS);
}

static void announced_over_a_host(void)
{
	claimed_over(ZNEIGH_HOSTS);
}

static void announced_over_a_peers_host(void)
{
	claimed_over(ZNEIGH_SYNC);
}

/* The bridge tells of the MAC behind the kernel's word of the row */
static void announced_before_its_mac(void)
{
	unsigned int writes = neigh_writes;

	ip = host(1);
	clean();
	zneigh_start_ends();
	kernel_has(svi10, 1, ZNEIGH_HOSTS, &mac_b, NUD_STALE);
	settle();
	wrote("announced, its MAC is at no port yet", writes, 0);
	mac_learned(bond, &mac_b);
	settle();
	check("announced, its MAC comes to the segment", "local b not active");
	state_is("announced, its MAC comes to the segment, the kernel asks", NUD_PROBE);
	wrote("announced, its MAC comes to the segment", writes, 1);
}

/* A claim is asked once, and whoever has it goes back to the route or to nobody */
static void announced_in_vain(void)
{
	unsigned int uses = neigh_uses;

	ip = host(1);
	clean();
	zneigh_start_ends();
	bond_macs_learned();
	kernel_has(svi10, 1, ZNEIGH_HOSTS, &mac_b, NUD_STALE);
	settle();
	state_is("announced, nobody answers", NUD_PROBE);
	question_ends(&ip);
	asked_again("announced, nobody answers", uses, 0);
	check("announced, nobody answers", "none");
}

/*
 * The same at the node that hears the host over the overlay: no port of it learns the MAC,
 * the peer's route of the MAC brings it.
 */
static void announced_before_the_peers_mac(void)
{
	const struct zneigh_row row = { .whose = ZNEIGH_HOSTS, .state = NUD_STALE, .mac = mac_b };
	struct ipaddr peer = vtep(7), addr;
	unsigned int writes = neigh_writes;

	ip = host(1);
	clean();
	zneigh_start_ends();
	kernel_has(svi10, 1, ZNEIGH_HOSTS, &mac_b, NUD_STALE);
	addr = host(2);
	kernel_put(svi10->ifindex, &addr, row);
	row_told(svi10, &addr, &row, true);
	settle();
	wrote("two announced, nobody knows their MAC yet", writes, 0);
	zebra_evpn_rcv_remote_add(evpn, &mac_b, NULL, ZEBRA_MACIP_TYPE_SYNC_PATH, 0, 1, &peer,
				  &own, &peer, 1);
	settle();
	check("two announced, the peer has their MAC", "local b not active");
	wrote("two announced, the peer has their MAC", writes, 2);
	state_is("two announced, the peer has their MAC, the kernel asks", NUD_PROBE);
}

/*
 * A packet makes the kernel ask it meanwhile. At a port the word alone has counted, and at
 * the segment that is no answer
 */
static void announced_and_asked_before_its_mac(void)
{
	ip = host(1);
	clean();
	zneigh_start_ends();
	kernel_has(svi10, 1, ZNEIGH_HOSTS, &mac_b, NUD_STALE);
	kernel_has(svi10, 1, ZNEIGH_HOSTS, &mac_b, NUD_PROBE);
	settle();
	mac_learned(bond, &mac_b);
	settle();
	check("announced and asked, its MAC comes to the segment", "local b not active");
	told_is("announced and asked, its MAC comes to the segment", 1, false);
	kernel_has(svi10, 1, ZNEIGH_HOSTS, &mac_b, NUD_REACHABLE);
	settle();
	check("announced and asked, it answers at the segment", "local b");
	told_is("announced and asked, it answers at the segment", 1, true);
}

/* The kernel has told of the row and not of its end, whatever one look says */
static void announced_and_missed(void)
{
	unsigned int writes = neigh_writes;

	ip = host(1);
	clean();
	zneigh_start_ends();
	bond_macs_learned();
	kernel_misses = 1;
	kernel_has(svi10, 1, ZNEIGH_HOSTS, &mac_b, NUD_STALE);
	settle();
	wrote("announced, a look misses the row", writes, 0);
	pause_over();
	state_is("announced, a look misses the row, the kernel asks", NUD_PROBE);
	wrote("announced, a look misses the row, tried again", writes, 1);
}

/*
 * A peer has the address with another MAC now. A read of the table shows the row from
 * before while the write is out, and then the host from before takes its address back.
 */
static void announced_behind_an_old_read(void)
{
	struct zneigh_row old = {
		.whose = ZNEIGH_SYNC,
		.there = true,
		.synced = true,
		.of_read = true,
		.state = NUD_STALE,
		.mac = mac_a,
	};

	ip = host(1);
	clean();
	zneigh_start_ends();
	bond_macs_learned();
	peer_has(1, &mac_a);
	settle();
	peer_has(1, &mac_b);
	work();
	zneigh_row_heard(svi10, &ip, &old);
	check("an old row is read while the write is out", "local b by the peer not active");
	answer_all();
	kernel_has(svi10, 1, ZNEIGH_SYNC, &mac_a, NUD_STALE);
	check("announced behind an old read", "local a not active");
	settle();
	state_is("announced behind an old read, the kernel asks", NUD_PROBE);
}

static void leftover_and_missed(void)
{
	zneigh_start_ends();
	route_in(evpn, 1, &mac_a, 0);
	settle();
	rows("a host elsewhere", "svi10 1 remote a");
	kernel_misses = 1;
	route_ends(evpn, 1, &mac_a);
	settle();
	rows("the host has gone, a look misses the row", "svi10 1 remote a");
	pause_over();
	rows("the host has gone, a look misses the row, tried again", "");
}

/* A row that has ended, and nobody has read of it yet: the second look is believed */
static void announced_and_gone(void)
{
	const struct ipaddr addr = host(1);
	unsigned int before, writes = neigh_writes;

	ip = addr;
	clean();
	zneigh_start_ends();
	bond_macs_learned();
	kernel_has(svi10, 1, ZNEIGH_HOSTS, &mac_b, NUD_STALE);
	kernel_find(svi10->ifindex, &addr)->there = false;
	settle();
	before = neigh_operations;
	pause_over();
	nothing_written("announced, its row has gone unread, one look more", 1, before, writes);
	pause_over();
	nothing_written("announced, its row has gone unread, no third look", 1, before, writes);
}

/* The peer has the answer already, and when its word has gone the host is asked here */
static void announced_and_heard_by_a_peer(void)
{
	ip = host(1);
	clean();
	zneigh_start_ends();
	hold_times(0);
	bond_macs_learned();
	kernel_has(svi10, 1, ZNEIGH_HOSTS, &mac_b, NUD_STALE);
	peer_has(1, &mac_b);
	settle();
	check("announced, a peer has heard it", "local b by the peer not active");
	state_is("announced, a peer has heard it, nobody asks", NUD_STALE);
	peer_lets_go(&mac_b);
	pause_over();
	check("the word of the peer is over", "local b by the peer not active");
	state_is("the word of the peer is over, the kernel asks", NUD_PROBE);
	kernel_has(svi10, 1, ZNEIGH_SYNC, &mac_b, NUD_STALE);
	settle();
	check("the word of the peer is over, nobody answers", "local b not active");
	told_is("the word of the peer is over, nobody answers", 1, false);
}

static void peer_route_with(const struct ethaddr *mac, uint32_t seq)
{
	struct ipaddr peer = vtep(7);

	zebra_evpn_rcv_remote_add(evpn, mac, NULL, ZEBRA_MACIP_TYPE_SYNC_PATH, 0, seq, &peer, &own,
				  &peer, 1);
	zebra_evpn_rcv_remote_add(evpn, mac, &ip, ZEBRA_MACIP_TYPE_SYNC_PATH, 0, seq, &peer, &own,
				  &peer, 1);
}

/*
 * The peer has not heard yet that the address has moved, and its route has the MAC of
 * the old host. It has the address again when the new one does not answer.
 */
static void announced_against_a_route(bool higher)
{
	const struct ipaddr addr = host(1);
	uint32_t seq;

	ip = addr;
	clean();
	zneigh_start_ends();
	bond_macs_learned();
	peer_route_with(&mac_a, 20);
	settle();
	kernel_has(svi10, 1, ZNEIGH_SYNC, &mac_b, NUD_STALE);
	seq = zebra_evpn_neigh_lookup(evpn, &ip)->loc_seq;
	assert(seq > 20);
	peer_route_with(&mac_a, 20);
	if (!higher) {
		check("the old route comes over the claim", "local b not active");
		settle();
		state_is("the old route comes over the claim, the kernel asks", NUD_PROBE);
	}
	if (higher) {
		peer_route_with(&mac_a, seq + 1);
		check("a route with a higher number has the address",
		      "local a by the peer not active");
		return;
	}
	kernel_drop(kernel_find(svi10->ifindex, &addr));
	settle();
	check("nobody answers, the old route has the address", "local a by the peer not active");
	rows("nobody answers, the row is the route's", "svi10 1 sync a");
}

static void old_route_over_a_claim(void)
{
	announced_against_a_route(false);
}

static void new_route_over_a_claim(void)
{
	announced_against_a_route(true);
}

/* One question for each claim, however many there are, and none at an ordinary port */
static void many_announced(enum where place)
{
	const bool segment = place == AT_THE_SEGMENT;
	const struct zneigh_row row = { .whose = ZNEIGH_HOSTS, .state = NUD_STALE, .mac = mac_b };
	unsigned int writes;
	struct ipaddr addr;
	char name[128];

	zneigh_start_ends();
	mac_learned(segment ? bond : plain_port(), &mac_b);
	settle();
	writes = neigh_writes;
	for (unsigned int i = 0; i < MANY_CLAIMS; i++) {
		addr = one_of_many(i);
		kernel_put(svi10->ifindex, &addr, row);
		row_told(svi10, &addr, &row, true);
		/* the kernel of this program has room for a few rows at a time */
		if (i % 16 && i < MANY_CLAIMS - 1)
			continue;
		settle();
		memset(kernel, 0, sizeof(kernel));
	}
	snprintfrr(name, sizeof(name), "many claims, %s", where_names[place]);
	wrote(name, writes, segment ? MANY_CLAIMS : 0);
}

/* One question more for each host that has not answered, and that is the end of it */
static void many_silent(void)
{
	struct ipaddr addr[16], node = vtep(8);
	unsigned int uses = neigh_uses, operations;

	zneigh_start_ends();
	ip = one_of_many(0);
	for (unsigned int i = 0; i < MANY_CLAIMS; i += array_size(addr)) {
		for (unsigned int j = 0; j < array_size(addr); j++) {
			addr[j] = one_of_many(i + j);
			zebra_evpn_rem_macip_add(evpn->vni, &mac_a, IPADDRSZ(&addr[j]), &addr[j],
						 0, 0, ++sequence, &node, zero_esi, &node, 1);
		}
		if (i)
			mac_goes(false);
		settle();
		mac_goes(true);
		operations = neigh_operations;
		for (unsigned int round = 0; round < 3; round++)
			for (unsigned int j = 0; j < array_size(addr); j++)
				question_ends(&addr[j]);
		if (neigh_operations - operations != array_size(addr))
			break;
		for (unsigned int j = 0; j < array_size(addr); j++)
			zebra_evpn_rem_macip_del(evpn->vni, &mac_a, IPADDRSZ(&addr[j]), &addr[j],
						 &node, 1);
		settle();
		memset(kernel, 0, sizeof(kernel));
	}
	asked_again("many hosts that never answer", uses, MANY_CLAIMS);
}

static void many_at_the_segment(void)
{
	many_announced(AT_THE_SEGMENT);
}

static void many_beside_the_segment(void)
{
	many_announced(BESIDE_THE_SEGMENT);
}

static void alone(void (*walk)(void))
{
	pid_t pid = fork_alone();
	int status = 0;

	assert(pid >= 0);
	if (!pid) {
		failed = 0;
		world();
		walk();
		_exit(failed);
	}
	assert(waitpid(pid, &status, 0) == pid);
	if (!WIFEXITED(status)) {
		printf("%s, a case ends early: failed\n", ipv6 ? "IPv6" : "IPv4");
		failed = 1;
	} else if (WEXITSTATUS(status)) {
		failed = 1;
	}
}

/* Every order of the letters that are left, behind the n there are */
static void orders(const char *letters, unsigned int n)
{
	if (n == strlen(letters)) {
		alone(both_restart);
		return;
	}
	order[n + 1] = 0;
	for (const char *at = letters; *at; at++) {
		order[n] = 0;
		if (strchr(order, *at))
			continue;
		order[n] = *at;
		orders(letters, n + 1);
	}
}

static const struct frr_yang_module_info *const modules[] = { ZEBRA_YANG_MODULES };

/* A device has changed: whose addresses are looked at again */
static void device_asks(const char *name, struct interface *ifp, const char *want)
{
	const char *got;

	settle();
	assert(!evpn->adv.pending && !evpn2->adv.pending);
	zebra_evpn_adv_schedule_if(ifp);
	got = evpn->adv.pending && evpn2->adv.pending ? "both"
	      : evpn->adv.pending		      ? "bd100"
	      : evpn2->adv.pending		      ? "bd200"
						      : "none";
	printf("a device changes, %s: %s\n", name, strmatch(got, want) ? "OK" : "failed");
	if (!strmatch(got, want)) {
		printf("  got: %s\n  want: %s\n", got, want);
		failed = 1;
	}
}

/* An SVI is the device of a VLAN over a bridge that filters, or a bridge that does not */
static void svi_changes(void)
{
	struct interface *above = dev_new("macvlan10", ZEBRA_IF_MACVLAN);

	zebra_if_link_set(above->info, svi10);
	device_asks("the SVI of a bridge domain", svi10, "bd100");
	device_asks("the SVI of another one", svi20, "bd200");
	device_asks("a macvlan on the SVI", above, "bd100");
	device_asks("the SVI of a tenant alone", svi30, "none");
	device_asks("a bridge that filters", br, "none");
	filtering(false);
	device_asks("a bridge that does not filter", br, "bd100");
	device_asks("a VLAN device on it", svi20, "none");
}

/* ---- the bridge domain that a subnet is of ---- */

/* no full read runs in a case, it says itself whether one is ahead */
static bool look_said, look_ahead;

__typeof__(zebra_evpn_full_read_ahead) __real_zebra_evpn_full_read_ahead;
__typeof__(zebra_evpn_full_read_ahead) __wrap_zebra_evpn_full_read_ahead;

bool __wrap_zebra_evpn_full_read_ahead(void)
{
	return look_said ? look_ahead : __real_zebra_evpn_full_read_ahead();
}

struct subnet {
	const char *name;
	const struct interface *ifp;
	/* NULL: none */
	const struct zebra_evpn *of;
};

/*
 * Each subnet while zebra has its configuration or not, EVPN is on or off and a full
 * read is ahead or not. What serves is named in any case, "none" is said when it is sure.
 */
static void subnets(const char *when, const struct subnet *subnet, unsigned int n)
{
	struct zebra_vrf *zvrf = zebra_vrf_get_evpn();

	for (unsigned int i = 0; i < n; i++) {
		bool ok = true;

		for (unsigned int state = 0; state < 8; state++) {
			const bool ready = state & 1, on = state & 2, ahead = state & 4;
			const bool sure = ready && !(on && ahead);
			struct zapi_nht_place place, want = {
				.kind = subnet[i].of ? ZAPI_NHT_PLACE_BD
					: sure	     ? ZAPI_NHT_PLACE_NONE
						     : ZAPI_NHT_PLACE_UNKNOWN,
			};

			/* what serves ends with EVPN, before anybody asks */
			if (!on && subnet[i].of)
				continue;
			if (subnet[i].of)
				zapi_evpn_name_l2(&want.bd, "dc",
						  subnet[i].of == evpn ? "bd100" : "bd200",
						  subnet[i].of->tenant, subnet[i].of->vni);
			memset(&place, 0xff, sizeof(place));
			look_said = true;
			look_ahead = ahead;
			zrouter.mgmt_config_ready = ready;
			if (!on)
				zevpn_domain_select(NULL);
			zneigh_place_of(subnet[i].ifp, &place);
			if (!on)
				zevpn_domain_select(zvrf);
			ok = ok && zapi_nht_place_same(&place, &want);
		}
		look_said = false;
		zrouter.mgmt_config_ready = false;
		printf("a subnet, %s, on %s: %s\n", when, subnet[i].name, ok ? "OK" : "failed");
		if (!ok)
			failed = 1;
	}
}

static void place_of_a_subnet(void)
{
	struct interface *above = dev_new("mv10", ZEBRA_IF_MACVLAN);
	struct interface *alone_mv = dev_new("mv0", ZEBRA_IF_MACVLAN);
	struct interface *second = svi_new("svi10b", 10);
	struct interface *no_vlan = svi_new("svi40", 40);

	zebra_if_link_set(above->info, svi10);
	subnets("each VLAN has its VNI",
		(struct subnet[]){
			{ "the SVI of a bridge domain", svi10, evpn },
			{ "the SVI of another one", svi20, evpn2 },
			{ "a MAC-VLAN above the SVI", above, evpn },
			{ "a MAC-VLAN above nothing", alone_mv, NULL },
			{ "a second VLAN device of the VLAN", second, NULL },
			{ "the SVI of a tenant alone", svi30, NULL },
			{ "a VLAN without a VNI", no_vlan, NULL },
			{ "a bridge that filters", br, NULL },
			{ "a port", bond, NULL },
		},
		9);

	vlan_of(vx, 100, 0);
	vlan_of(vx2, 200, 10);
	vlan_of(vx, 100, 20);
	l2_on_svi(evpn, svi20);
	l2_on_svi(evpn2, svi10);
	subnets("two VLANs exchange their VNIs",
		(struct subnet[]){
			{ "the SVI of a bridge domain", svi10, evpn2 },
			{ "the SVI of another one", svi20, evpn },
			{ "a MAC-VLAN above the SVI", above, evpn2 },
		},
		3);

	l2_on_svi(evpn2, NULL);
	subnets("the SVI is down",
		(struct subnet[]){
			{ "the SVI of a bridge domain", svi10, NULL },
			{ "a MAC-VLAN above the SVI", above, NULL },
		},
		2);
	l2_on_svi(evpn2, svi10);
	l2_on_vxlan(evpn2, NULL);
	subnets("the bridge domain has no VXLAN device",
		(struct subnet[]){
			{ "the SVI of a bridge domain", svi10, NULL },
			{ "a MAC-VLAN above the SVI", above, NULL },
		},
		2);
}

int main(int argc, char **argv)
{
	static const char *const addresses[] = { "198.51.100.1", "2001:db8::1" };
	struct zebra_vrf *zvrf;
	struct zebra_if *zif;
	struct vrf *vrf;

	setvbuf(stdout, NULL, _IOLBF, 0);
	zrouter.master = event_master_create("test");
	zserv_client_list_init(&zrouter.client_list);
	zserv_stale_client_list_init(&zrouter.stale_client_list);
	cmd_init(1);
	cmd_hostname_set("test");
	vty_init(zrouter.master, false);
	lib_cmd_init();
	debug_init();
	nb_init(zrouter.master, modules, array_size(modules), false);
	zebra_if_init();
	zebra_dplane_init(no_results);
	zebra_rib_init();
	dplane_set_in_queue_limit(UINT32_MAX, true);
	zebra_vxlan_init();
	zebra_neigh_init();
	vrf = vrf_get(VRF_DEFAULT, VRF_DEFAULT_NAME);
	zvrf = zebra_vrf_alloc(vrf);
	table_manager_enable(zvrf);
	vrf_enable(vrf);

	zebra_vxlan_evpn_declared_set(true, VRF_DEFAULT_NAME);
	zevpn_domain_select(zvrf);
	br = dev_new("br", ZEBRA_IF_BRIDGE);
	zebra_l2_bridge_if_add(br);
	device_told(br);
	bond = dev_new("bond1", ZEBRA_IF_BOND);
	port_in(bond);
	vx = dev_new("vx", ZEBRA_IF_VXLAN);
	zif = vx->info;
	zif->l2info.vxl.vni_info.iftype = ZEBRA_VXLAN_IF_VNI;
	zif->l2info.vxl.vni_info.vni.vni = 100;
	zebra_vxlan_if_vni_written(zif, &zif->l2info.vxl.vni_info.vni);
	port_in(vx);
	evpn = zebra_evpn_add(100);
	evpn->key = (struct zevpn_inst_key){ ZEVPN_INST_L2, "dc", "bd100" };
	l2_on_vxlan(evpn, vx);
	segment_new();

	for (unsigned int i = 0; i < array_size(addresses); i++) {
		if (str2ipaddr(addresses[i], &ip))
			return 2;
		states_of_a_host(NOWHERE, false);
		states_of_a_host(BESIDE_THE_SEGMENT, false);
		states_of_a_host(AT_THE_SEGMENT, false);
		states_of_a_host(AT_THE_SEGMENT, true);
		clean();
		host_of_the_segment();
		old_row_told_late();
		host_answers_here();
		/* what is left here is one more in each of the cases below */
		clean();
		settle();
	}
	memset(kernel, 0, sizeof(kernel));

	for (unsigned int i = 0; i < 2; i++) {
		ipv6 = i;
		alone(one_entry);
		alone(proxy_and_router);
		alone(router_not_heard);
		alone(proxy_lets_go);
		alone(moves_for_a_moment);
		alone(held_beside_a_host);
		alone(held_for_a_moment);
		alone(hosts_go);
		alone(the_show);
		alone(asks_no_instance);
		alone(stops_early);
		alone(filtering_switches);
		alone(another_vlan);
		alone(asked_for_another);
		alone(shared_svi);
		alone(another_svi);
		alone(behind_the_tenant);
		alone(refused_host);
		alone(moves_and_returns);
		alone(comes_with_the_address);
		alone(comes_with_its_mac_and_is_heard);
		alone(comes_with_its_mac_unheard);
		alone(is_no_move);
		alone(static_mac_takes_a_host);
		alone(asked_and_heard);
		alone(comes_with_a_static_mac);
		alone(claims_with_a_segment);
		alone(claims_without_one);
		alone(start_with_many_hosts);
		alone(many_addresses_move);
		alone(unknown_row_answers);
		alone(unknown_row_ends);
		alone(row_that_was_a_peers);
		alone(announced_first);
		alone(announced_over_a_host);
		alone(announced_over_a_peers_host);
		alone(announced_before_its_mac);
		alone(announced_before_the_peers_mac);
		alone(announced_and_asked_before_its_mac);
		alone(announced_and_missed);
		alone(announced_behind_an_old_read);
		alone(leftover_and_missed);
		alone(announced_and_gone);
		alone(announced_in_vain);
		alone(late_address_and_route);
		alone(late_address_alone);
		alone(question_ends_early);
		alone(nobody_is_late);
		alone(many_silent);
		alone(announced_and_heard_by_a_peer);
		alone(old_route_over_a_claim);
		alone(new_route_over_a_claim);
		alone(many_at_the_segment);
		alone(many_beside_the_segment);
		alone(mac_of_a_peer);
		alone(bound_address);
		alone(kernel_without_the_mark);
		alone(gateway_lets_go_late);
		alone(gateway_lets_go_first);
		alone(svi_moves);
		alone(svi_anew);
		alone(index_again);
		alone(queued_when_the_device_ends);
		alone(queued_when_a_vxlan_device_ends);
		alone(forgotten_when_a_vxlan_device_ends);
		alone(forgotten_when_the_bridge_ends);
		alone(filters_queued_when_their_device_ends);
		alone(queued_when_the_wish_changes);
		alone(old_row_and_route);
		alone(row_of_an_earlier_zebra);
		alone(instance_ends_in_the_start);
		alone(before_its_svi);
		alone(two_in_a_vlan);
		alone(two_in_a_vlan_single);
		alone(next_hop_of_a_single_device_is_kept);
		alone(next_hop_of_a_single_device_is_refused);
		alone(other_rows_of_a_single_device);
		alone(segment_comes_and_goes);
		alone(moves_to_the_segment);
		alone(peer_and_place);
		alone(last_word_ends);
		alone(nothing_comes_of_a_question);
		alone(longer_time_behind_the_question);
		alone(shorter_time_without_the_mac);
		alone(nothing_comes_of_what_the_kernel_asks);
		alone(found_with_its_own_row);
		alone(found_with_a_mark);
		alone(found_and_dead);
		alone(found_in_front_of_its_mac);
		alone(found_until_its_mac_comes);
		alone(found_until_the_form_opens);
		alone(found_and_heard_by_a_peer);
		alone(found_in_front_of_a_route_and_answers);
		alone(found_in_front_of_a_route_and_dead);
		alone(found_behind_a_route);
		alone(found_beside_a_newer_route);
		alone(many_grow_old_and_are_late);
		alone(many_grow_old_and_are_heard);
		alone(answers_while_its_word_is_held);
		alone(answers_while_a_peers_word_is_held);
		alone(leaves_the_segment);
		alone(word_behind_the_move);
		alone(believed_for_another_mac);
		alone(port_goes_and_comes);
		alone(port_goes_with_a_learned_mac);
		alone(old_answer_is_read);
		alone(old_answer_is_read_without_a_peer);
		alone(old_answer_from_elsewhere);
		alone(nobody_answers_a_peers_row);
		alone(peer_says_another_segment);
		alone(form_closes_over_a_held_word);
		alone(form_closes_over_a_held_address);
		alone(form_closes_while_the_mac_is_away);
		alone(form_closes_over_a_host);
		alone(form_closes_over_an_old_word);
		alone(form_closes_where_another_serves);
		alone(quiet_host_at_a_closed_form);
		alone(form_closes_in_front_of_a_turn);
		alone(form_closes_over_a_last_neighbor);
		alone(form_is_closed_for_a_route);
		alone(form_closes_behind_bgpd);
		alone(asked_where_it_is_now);
		alone(address_stays_behind);
		alone(a_permanent_row);
		alone(neighbor_in_front_of_its_mac);
		alone(neighbor_in_front_at_the_segment);
		alone(neighbor_in_front_of_its_mac_beside_a_route);
		alone(whole_host_in_front_of_its_mac);
		alone(route_beside_an_aged_mac);
		alone(old_route_beside_an_aged_mac);
		alone(host_without_a_mac);
		alone(route_beside_a_bound_mac);
		alone(waits_for_the_segment);
		alone(route_behind_a_belief);
		alone(route_behind_a_held_one);
		alone(router_that_is_held);
		alone(number_of_a_route);
		alone(number_that_is_left);
		alone(move_in_front);
		alone(move_between);
		alone(move_behind);
		alone(permanent_row_goes);
		alone(more_than_are_out);
		orders("HCTO", 0);
	}

	ipv6 = false;
	alone(svi_changes);
	alone(place_of_a_subnet);

	/* the dataplane's provider and the requests it queued stay: no thread runs it */
	_exit(failed);
}
