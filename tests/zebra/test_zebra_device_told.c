// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * What zebra and its clients have of a device behind one message of the kernel that
 * says several things at once.
 *
 * A message that moves a device to another VRF has all other fields as well: zebra and
 * a client must have the same behind it as behind two messages, the move and then the
 * rest.
 *
 * A device that is held protodown is down for every client, also for one that asks while
 * the kernel says that it has a carrier.
 *
 * An address whose request the dataplane refuses is asked for again.
 */

#include <zebra.h>

#include <linux/if.h>
#include <linux/rtnetlink.h>

#include "lib/command.h"
#include "lib/debug.h"
#include "lib/frrevent.h"
#include "lib/lib_vty.h"
#include "lib/northbound.h"
#include "lib/printfrr.h"
#include "lib/privs.h"
#include "lib/stream.h"
#include "lib/wheel.h"
#include "lib/zclient.h"

#include "zebra/interface.h"
#include "zebra/rib.h"
#include "zebra/table_manager.h"
#include "zebra/zapi_msg.h"
#include "zebra/zebra_backend.h"
#include "zebra/zebra_dplane.h"
#include "zebra/zebra_evpn_mh_dp.h"
#include "zebra/zebra_neigh.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_vrf.h"
#include "zebra/zebra_vxlan.h"
#include "zebra/zserv.h"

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

#define RED_ID 10
#define LOWER  20

static bool all_ok = true;

static void result(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		all_ok = false;
}

/* What a client has of the device the case is about, by the messages it gets. */
static struct zserv client, late;
static const struct zserv *listens = &client;
static ifindex_t about;
static struct {
	bool there;
	/* it was told that the interface came up, and not that it went down since */
	bool up;
	/* by the flags it was told last */
	bool shut, operative;
	vrf_id_t vrf_id;
	uint32_t mtu;
	ifindex_t link;
	uint8_t mac;
} has;

__typeof__(zserv_send_message) __wrap_zserv_send_message;

int __wrap_zserv_send_message(struct zserv *to, struct stream *s)
{
	struct zmsghdr hdr;
	uint8_t mac[INTERFACE_HWADDR_MAX] = {};
	uint64_t flags;
	uint32_t mac_len;

	stream_set_getp(s, 0);
	zapi_parse_header(s, &hdr);
	if (to != listens)
		hdr.command = ZEBRA_ERROR;
	switch (hdr.command) {
	case ZEBRA_INTERFACE_ADD:
	case ZEBRA_INTERFACE_DELETE:
	case ZEBRA_INTERFACE_UP:
	case ZEBRA_INTERFACE_DOWN:
		stream_forward_getp(s, IFNAMSIZ);
		if ((ifindex_t)stream_getl(s) != about)
			break;
		stream_getc(s); /* status */
		flags = stream_getq(s);
		stream_getw(s); /* PTM */
		stream_getl(s); /* metric */
		stream_getl(s); /* speed */
		stream_getl(s); /* txqlen */
		has.mtu = stream_getl(s);
		stream_getl(s); /* MTU of IPv6 */
		stream_getl(s); /* bandwidth */
		has.link = stream_getl(s);
		stream_getl(s); /* kind */
		stream_getl(s); /* link type */
		mac_len = stream_getl(s);
		stream_get(mac, s, MIN(mac_len, sizeof(mac)));
		has.mac = mac[ETH_ALEN - 1];
		has.vrf_id = hdr.vrf_id;
		has.shut = !CHECK_FLAG(flags, IFF_UP);
		has.operative = CHECK_FLAG(flags, IFF_UP | IFF_RUNNING | IFF_LOWER_UP) ==
				(IFF_UP | IFF_RUNNING | IFF_LOWER_UP);
		if (hdr.command == ZEBRA_INTERFACE_ADD)
			has.there = true;
		if (hdr.command == ZEBRA_INTERFACE_DELETE)
			has.there = false;
		if (hdr.command == ZEBRA_INTERFACE_UP)
			has.up = true;
		if (hdr.command == ZEBRA_INTERFACE_DOWN || hdr.command == ZEBRA_INTERFACE_DELETE)
			has.up = false;
		break;
	default:
		break;
	}
	stream_free(s);
	return 0;
}

/* A message of the kernel about a device. */
struct says {
	vrf_id_t vrf_id;
	uint64_t flags;
	uint32_t mtu;
	ifindex_t link;
	uint8_t mac;
	bool protodown;
};

static void device_says(const char *name, ifindex_t ifindex, enum zebra_iftype kind,
			const struct says *says)
{
	struct zebra_dplane_ctx *ctx = dplane_ctx_alloc();
	uint8_t mac[ETH_ALEN] = { 2, 0, 0, 0, ifindex, says->mac };

	dplane_ctx_set_op(ctx, DPLANE_OP_INTF_INSTALL);
	dplane_ctx_set_status(ctx, ZEBRA_DPLANE_REQUEST_QUEUED);
	dplane_ctx_set_ifname(ctx, name);
	dplane_ctx_set_ifindex(ctx, ifindex);
	dplane_ctx_set_ifp_vrf_id(ctx, says->vrf_id);
	dplane_ctx_set_ifp_table_id(ctx, says->vrf_id);
	dplane_ctx_set_ifp_family(ctx, AF_UNSPEC);
	dplane_ctx_set_ifp_flags(ctx, says->flags);
	dplane_ctx_set_ifp_mtu(ctx, says->mtu);
	dplane_ctx_set_ifp_link_ifindex(ctx, says->link);
	dplane_ctx_set_ifp_hw_addr(ctx, ETH_ALEN, mac);
	dplane_ctx_set_ifp_protodown_set(ctx, true);
	dplane_ctx_set_ifp_protodown(ctx, says->protodown);
	dplane_ctx_set_ifp_zif_type(ctx, kind);
	dplane_ctx_set_ifp_zif_slave_type(ctx, ZEBRA_IF_SLAVE_NONE);
	zebra_if_dplane_result(ctx);
	dplane_ctx_fini(&ctx);
}

/* What zebra has of the device and what the client has, in one line. */
static void state_of(const char *name, char *buf, size_t size)
{
	const struct interface *ifp = if_lookup_by_name_per_ns(zebra_ns_get(), name);
	const struct zebra_if *zif = ifp->info;

	snprintfrr(buf, size,
		   "zebra: VRF %u flags %llx MTU %u/%u lower %d MAC %u protodown %d; client: %s VRF %u %s%s MTU %u lower %d MAC %u",
		   ifp->vrf->vrf_id, (unsigned long long)ifp->flags, ifp->mtu, ifp->mtu6,
		   zif->link_ifindex, ifp->hw_addr[ETH_ALEN - 1], !!ZEBRA_IF_IS_PROTODOWN(zif),
		   has.there ? "there" : "gone", has.vrf_id, has.up ? "up" : "down",
		   has.operative ? " operative" : "", has.mtu, has.link, has.mac);
}

/* The flags of a link: up, without a carrier, shut. */
static const uint64_t links[] = { IFF_UP | IFF_RUNNING | IFF_LOWER_UP, IFF_UP, 0 };

/* One device goes by one message, its twin by two. */
static bool move_with(const struct says *before, const struct says *after)
{
	static ifindex_t next = 100;
	struct says moved = *before;
	char one[512], two[512], name[IFNAMSIZ];

	snprintfrr(name, sizeof(name), "dev%d", next);
	memset(&has, 0, sizeof(has));
	about = next++;
	device_says(name, about, ZEBRA_IF_OTHER, before);
	device_says(name, about, ZEBRA_IF_OTHER, after);
	state_of(name, one, sizeof(one));

	/* the MAC of the message has the index in it, not compared */
	snprintfrr(name, sizeof(name), "dev%d", next);
	memset(&has, 0, sizeof(has));
	about = next++;
	moved.vrf_id = after->vrf_id;
	device_says(name, about, ZEBRA_IF_OTHER, before);
	device_says(name, about, ZEBRA_IF_OTHER, &moved);
	device_says(name, about, ZEBRA_IF_OTHER, after);
	state_of(name, two, sizeof(two));

	if (strmatch(one, two))
		return true;
	printf("  one message:  %s\n  two messages: %s\n", one, two);
	return false;
}

static bool every_move(void)
{
	bool ok = true;

	for (int bits = 0; bits < 1 << 6; bits++) {
		for (size_t was = 0; was < array_size(links); was++) {
			for (size_t is = 0; is < array_size(links); is++) {
				struct says before = {
					.vrf_id = bits & 1 ? RED_ID : VRF_DEFAULT,
					.flags = links[was],
					.mtu = 1500,
					.mac = 1,
					.protodown = bits & 2,
				};
				struct says after = {
					.vrf_id = bits & 1 ? VRF_DEFAULT : RED_ID,
					.flags = links[is],
					.mtu = bits & 4 ? 1400 : 1500,
					.mac = bits & 8 ? 2 : 1,
					.link = bits & 16 ? LOWER : 0,
					.protodown = bits & 32,
				};

				ok &= move_with(&before, &after);
			}
		}
	}
	return ok;
}

/* What a client that comes now has of the device. */
static void asks_late(void)
{
	struct stream *s = stream_new(ZEBRA_SMALL_PACKET_SIZE);
	struct stream_fifo fifo;

	memset(&has, 0, sizeof(has));
	listens = &late;
	zclient_create_header(s, ZEBRA_INTERFACE_ADD, VRF_DEFAULT);
	stream_putw_at(s, 0, stream_get_endp(s));
	stream_fifo_init(&fifo);
	stream_fifo_push(&fifo, s);
	zserv_handle_commands(&late, &fifo);
	stream_fifo_deinit(&fifo);
	listens = &client;
}

/* From every state of a device to every other one, each with a client that asks then. */
static bool held_is_down(void)
{
	const int states = array_size(links) * 2;
	bool ok = true;

	about = 30;
	for (int step = 0; step < states * states * 2; step++) {
		int state = step & 1 ? step / 2 % states : step / 2 / states;
		struct says now = {
			.flags = links[state / 2],
			.mtu = 1500,
			.protodown = state & 1,
		};
		bool usable = state == 0, shut = state / 2 == 2;

		device_says("held", about, ZEBRA_IF_OTHER, &now);
		if (has.up != usable || has.operative != usable || has.shut != shut) {
			printf("  state %d: the client has it %s%s\n", state,
			       has.up ? "up" : "down", has.operative ? ", operative" : "");
			ok = false;
		}
		asks_late();
		if (!has.there || has.operative != usable || has.shut != shut) {
			printf("  state %d: a late client has it%s\n", state,
			       has.operative ? " operative" : " down");
			ok = false;
		}
		/* the first one goes on from here */
		has.up = usable;
	}
	return ok;
}

/* The dataplane's answer to a request for an address. */
static bool refuses;
static unsigned int asked;

__typeof__(dplane_intf_addr_set) __wrap_dplane_intf_addr_set;

enum zebra_dplane_result __wrap_dplane_intf_addr_set(const struct interface *ifp,
						     const struct connected *ifc)
{
	asked++;
	return refuses ? ZEBRA_DPLANE_REQUEST_FAILURE : ZEBRA_DPLANE_REQUEST_QUEUED;
}

/* An address by the configuration, refused by the dataplane for so many times. */
static bool refused_is_asked_again(ifindex_t ifindex, const char *address, unsigned int times)
{
	const struct says plain = { .flags = links[0], .mtu = 1500 };
	struct interface *ifp;
	struct prefix p;

	device_says(address, ifindex, ZEBRA_IF_OTHER, &plain);
	ifp = if_lookup_by_index_per_ns(zebra_ns_get(), ifindex);
	asked = 0;
	refuses = times > 0;
	str2prefix(address, &p);
	if (p.family == AF_INET)
		if_ip_address_install(ifp, &p, NULL, NULL);
	else
		if_ipv6_address_install(ifp, &p);
	for (unsigned int i = 0; i < times; i++) {
		if (asked != i + 1)
			return false;
		refuses = i + 1 < times;
		if_addr_wakeup(ifp);
	}
	/* it is on its way */
	if_addr_wakeup(ifp);
	return asked == times + 1;
}

static int no_results(struct dplane_ctx_list_head *ctxs)
{
	return 0;
}

/* the router advertisement wheel an interface's down stops, never run */
static unsigned int ra_key(const void *arg)
{
	return 0;
}

static void ra_run(void *arg)
{
}

/* zebra's modules with its callbacks, as zebra/main.c has them */
static const struct frr_yang_module_info *const modules[] = { ZEBRA_YANG_MODULES };

int main(int argc, char **argv)
{
	const struct says plain = { .flags = links[0], .mtu = 1500 };
	const struct says red = { .vrf_id = RED_ID, .flags = links[0], .mtu = 65536 };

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
	zrouter.ra_wheel = wheel_init(zrouter.master, 1000, 1, ra_key, ra_run, NULL);
	zrouter.nhgs = hash_create_size(8, zebra_nhg_hash_key, zebra_nhg_hash_equal, "groups");
	zrouter.nhgs_id = hash_create_size(8, zebra_nhg_id_key, zebra_nhg_hash_id_equal,
					   "groups by id");
	zebra_rib_init();
	zebra_evpn_init();
	zebra_evpn_mh_dp_init();
	zebra_vxlan_init();
	zebra_neigh_init();
	{
		struct vrf *vrf = vrf_get(VRF_DEFAULT, VRF_DEFAULT_NAME);

		table_manager_enable(zebra_vrf_alloc(vrf));
		vrf_enable(vrf);
		zebra_vrf_init();
	}
	zebra_vty_init();
	zrouter.mgmt_config_ready = true;

	client.sock = late.sock = -1;
	TAILQ_INIT(&client.gr_info_queue);
	TAILQ_INIT(&late.gr_info_queue);
	zserv_client_connected(&client);
	zserv_client_connected(&late);
	device_says("RED", RED_ID, ZEBRA_IF_VRF, &red);
	device_says("lower", LOWER, ZEBRA_IF_OTHER, &plain);

	result("a message that moves a device says the rest too", every_move());
	result("a device that is held protodown is down for every client", held_is_down());
	result("an IPv4 address is asked for until the dataplane takes it",
	       refused_is_asked_again(40, "192.0.2.1/24", 0) &&
		       refused_is_asked_again(41, "192.0.2.2/24", 1) &&
		       refused_is_asked_again(42, "192.0.2.3/24", 2));
	result("an IPv6 address is asked for until the dataplane takes it",
	       refused_is_asked_again(50, "2001:db8::1/64", 0) &&
		       refused_is_asked_again(51, "2001:db8::2/64", 1) &&
		       refused_is_asked_again(52, "2001:db8::3/64", 2));

	printf("end.\n");
	/* the dataplane's provider and the requests it queued stay: no thread runs it */
	_exit(!all_ok);
}
