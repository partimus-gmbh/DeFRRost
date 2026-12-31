// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * A router advertisement whose options do not fit into one packet goes out in several,
 * each with a part of them (RFC 4861 6.2.3).
 *
 * All of zebra but its main(). There is no socket: what zebra sends is taken apart here.
 * Whatever the configuration and the link's MTU, each packet fits into the link, has the
 * same header and whole options, and each option of the configuration is in one of them,
 * once. An option that fits into no packet is left out, and no other one with it.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <netinet/icmp6.h>
#include <netinet/ip6.h>

#include <linux/if.h>
#include <linux/rtnetlink.h>

#include "lib/command.h"
#include "lib/darr.h"
#include "lib/debug.h"
#include "lib/frrevent.h"
#include "lib/if.h"
#include "lib/lib_vty.h"
#include "lib/northbound.h"
#include "lib/printfrr.h"
#include "lib/privs.h"
#include "lib/vrf.h"
#include "lib/vty.h"
#include "lib/wheel.h"

#include "zebra/interface.h"
#include "zebra/rtadv.h"
#include "zebra/zebra_backend.h"
#include "zebra/zebra_dplane.h"
#include "zebra/zebra_evpn.h"
#include "zebra/zebra_ns.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_vrf.h"
#include "zebra/zebra_vxlan.h"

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

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* ---- in place of the socket ---- */

#define SOCK	    1000
#define PACKETS_MAX 64
#define NONE_FAILS  PACKETS_MAX

struct packet {
	uint8_t data[9000];
	size_t len;
};

static struct packet packets[PACKETS_MAX];
static unsigned int n_packets, n_calls;
/* the call that the kernel refuses */
static unsigned int fails_at = NONE_FAILS;

__typeof__(sendmsg) __real_sendmsg, __wrap_sendmsg;

ssize_t __wrap_sendmsg(int fd, const struct msghdr *msg, int flags)
{
	struct packet *packet = &packets[n_packets];

	if (fd != SOCK)
		return __real_sendmsg(fd, msg, flags);
	if (n_calls++ == fails_at) {
		errno = ENOBUFS;
		return -1;
	}
	assert(n_packets < PACKETS_MAX && msg->msg_iovlen == 1);
	assert(msg->msg_iov[0].iov_len <= sizeof(packet->data));
	packet->len = msg->msg_iov[0].iov_len;
	memcpy(packet->data, msg->msg_iov[0].iov_base, packet->len);
	n_packets++;
	return packet->len;
}

static void forget(void)
{
	n_packets = n_calls = 0;
	fails_at = NONE_FAILS;
}

/* ---- the link ---- */

static struct interface *link_new(const char *name, uint32_t mtu)
{
	static ifindex_t next_index = 100;
	struct interface *ifp = if_get_by_name(name, VRF_DEFAULT, VRF_DEFAULT_NAME);

	if_set_index(ifp, next_index++);
	zebra_ns_link_ifp(zebra_ns_get(), ifp);
	SET_FLAG(ifp->status, ZEBRA_INTERFACE_ACTIVE);
	ifp->flags = IFF_UP | IFF_RUNNING | IFF_LOWER_UP;
	ifp->mtu = ifp->mtu6 = mtu;
	ifp->hw_addr_len = ETH_ALEN;
	memcpy(ifp->hw_addr, (uint8_t[]){ 0x02, 0, 0x5e, 0, 0x53, 0x01 }, ETH_ALEN);
	return ifp;
}

static struct prefix_ipv6 prefix_of(unsigned int number)
{
	struct prefix_ipv6 p = { .family = AF_INET6, .prefixlen = 64 };

	inet_pton(AF_INET6, "2001:db8::", &p.prefix);
	p.prefix.s6_addr[6] = number >> 8;
	p.prefix.s6_addr[7] = number;
	return p;
}

/* What the configuration has, and with it what is to be sent */
struct has {
	unsigned int prefixes, servers, names, routes, nat64;
	bool mtu;
	/* the encoded length of the names, 0: a short one */
	unsigned int name_len;
};

static void configure(struct rtadvconf *conf, const struct has *has)
{
	char name[256];

	for (unsigned int i = 0; i < has->prefixes; i++) {
		struct rtadv_prefix rp = {
			.prefix = prefix_of(i),
			.AdvPrefixCreate = PREFIX_SRC_MANUAL,
			.AdvValidLifetime = 1000,
			.AdvPreferredLifetime = 500,
			.AdvLifetimeSet = true,
			.AdvOnLinkFlag = 1,
			.AdvAutonomousFlag = 1,
		};

		rtadv_conf_add_prefix(conf, &rp);
	}
	for (unsigned int i = 0; i < has->servers; i++) {
		struct rtadv_rdnss rdnss = { .addr = prefix_of(i).prefix };

		rdnss.addr.s6_addr[15] = 0x53;
		rtadv_conf_add_rdnss(conf, &rdnss);
	}
	for (unsigned int i = 0; i < has->names; i++) {
		snprintfrr(name, sizeof(name), "n%u%s.example", i,
			   has->name_len ? ".a-label-that-makes-the-name-a-long-one" : "");
		assert(rtadv_conf_add_dnssl(conf, name, false, 0));
	}
	for (unsigned int i = 0; i < has->routes; i++)
		*darr_append(conf->AdvRoutes) = (struct rtadv_route){ .prefix = prefix_of(i) };
	if (has->mtu)
		conf->AdvLinkMTU = 1280;
}

/* ---- what was sent ---- */

/* How often each is in the packets */
struct seen {
	unsigned int prefixes[1024], servers[64], names, routes[1024], macs, mtus, others;
};

static unsigned int number_of(const uint8_t *addr)
{
	return addr[6] << 8 | addr[7];
}

/* Whether each packet is a good one for the link */
static bool take_apart(const struct interface *ifp, struct seen *seen, bool goodbye)
{
	const size_t header = sizeof(struct nd_router_advert);

	memset(seen, 0, sizeof(*seen));
	for (unsigned int i = 0; i < n_packets; i++) {
		const struct packet *packet = &packets[i];
		const struct nd_router_advert *ra = (const void *)packet->data;
		size_t at = header;

		if (packet->len < header || packet->len > ifp->mtu6 - sizeof(struct ip6_hdr) ||
		    memcmp(packet->data, packets[0].data, header) ||
		    ra->nd_ra_type != ND_ROUTER_ADVERT || !ra->nd_ra_router_lifetime != goodbye)
			return false;
		while (at < packet->len) {
			const uint8_t *opt = packet->data + at;
			const size_t len = 8 * opt[1];

			if (!len || at + len > packet->len)
				return false;
			switch (opt[0]) {
			case ND_OPT_PREFIX_INFORMATION:
				seen->prefixes[number_of(opt + 16)]++;
				break;
			case ND_OPT_RDNSS:
				seen->servers[number_of(opt + 8)]++;
				break;
			case ND_OPT_DNSSL:
				seen->names++;
				break;
			case ND_OPT_ROUTE_INFORMATION:
				seen->routes[number_of(opt + 8)]++;
				break;
			case ND_OPT_SOURCE_LINKADDR:
				seen->macs++;
				break;
			case ND_OPT_MTU:
				seen->mtus++;
				break;
			default:
				seen->others++;
				break;
			}
			at += len;
		}
	}
	return true;
}

/* Each of the first n is there once, and no other one */
static bool once(const unsigned int *seen, size_t size, unsigned int n)
{
	for (size_t i = 0; i < size; i++)
		if (seen[i] != (i < n))
			return false;
	return true;
}

static bool all_is_sent(const struct interface *ifp, const struct has *has, bool goodbye)
{
	struct seen seen;

	return take_apart(ifp, &seen, goodbye) &&
	       once(seen.prefixes, array_size(seen.prefixes), has->prefixes) &&
	       once(seen.servers, array_size(seen.servers), has->servers) &&
	       once(seen.routes, array_size(seen.routes), has->routes) &&
	       seen.names == has->names && seen.macs == 1 && seen.mtus == has->mtu && !seen.others;
}

/* ---- the cases ---- */

/* The interface's own configuration: its first advertisement and its last one */
static void own(const char *name, uint32_t mtu, const struct has *has, unsigned int want)
{
	struct interface *ifp = link_new(name, mtu);
	struct zebra_if *zif = ifp->info;
	char text[128];

	configure(&zif->rtadv, has);
	forget();
	ipv6_nd_suppress_ra_set(ifp, RA_ENABLE);
	snprintfrr(text, sizeof(text), "%s: all is sent", name);
	check(text, all_is_sent(ifp, has, false));
	snprintfrr(text, sizeof(text), "%s: in as many packets as it takes", name);
	check(text, n_packets == want);
	if (n_packets != want)
		printf("  packets: %u, wanted: %u\n", n_packets, want);
	snprintfrr(text, sizeof(text), "%s: each packet is counted", name);
	check(text, zif->ra_sent == n_packets);

	forget();
	ipv6_nd_suppress_ra_set(ifp, RA_SUPPRESS);
	snprintfrr(text, sizeof(text), "%s: all is sent when it stops", name);
	check(text, all_is_sent(ifp, has, true));
}

/* The name fits into no packet: the servers and the routes behind it are sent */
static void no_room_at_all(void)
{
	struct has has = { .prefixes = 3, .servers = 3, .names = 1, .routes = 3, .name_len = 1 };
	struct interface *ifp =
		link_new("narrow", sizeof(struct ip6_hdr) + sizeof(struct nd_router_advert) + 32);
	struct zebra_if *zif = ifp->info;

	configure(&zif->rtadv, &has);
	forget();
	ipv6_nd_suppress_ra_set(ifp, RA_ENABLE);
	has.names = 0;
	check("an option that fits into no packet is left out alone",
	      all_is_sent(ifp, &has, false));
	ipv6_nd_suppress_ra_set(ifp, RA_SUPPRESS);
}

/* Until the sender has advertised */
static void turn(struct rtadv_sender *sender)
{
	const uint32_t calls = n_calls;
	struct event event;

	while (n_calls == calls && event_fetch(zrouter.master, &event))
		event_call(&event);
}

/* The router of an IRB: with what its hosts are to drop, and one packet that does not go out */
static void of_a_sender(void)
{
	const struct in6_addr src = { .s6_addr = { 0xfe, 0x80, [15] = 1 } };
	const struct has many = { .prefixes = 100, .servers = 2 }, none = {};
	struct interface *ifp = link_new("irb", 1280);
	static struct rtadv_sender sender;
	struct rtadvconf conf;
	struct seen seen;

	rtadv_sender_init(&sender);
	rtadv_conf_init(&conf);
	configure(&conf, &many);
	rtadv_sender_set_conf(&sender, &conf);
	rtadv_sender_claim(&sender, ifp, &src, ifp->ifindex, false);

	forget();
	fails_at = 1;
	turn(&sender);
	check("the router of an IRB: behind a packet that does not go out there is no other one",
	      n_packets == 1 && n_calls == 2 && sender.sent == 1);
	check("and what the first one had is not forgotten", darr_len(sender.holds.held) >= 100);

	forget();
	memset(&sender.last_multicast, 0, sizeof(sender.last_multicast));
	rtadv_conf_init(&conf);
	configure(&conf, &many);
	conf.AdvReachableTime = 1;
	rtadv_sender_set_conf(&sender, &conf);
	turn(&sender);
	check("the router of an IRB: all is sent", all_is_sent(ifp, &many, false));
	check("the router of an IRB: each packet is counted", sender.sent == 1 + n_packets);
	check("the router of an IRB: that is one advertisement", sender.multicasts == 2);

	forget();
	memset(&sender.last_multicast, 0, sizeof(sender.last_multicast));
	rtadv_conf_init(&conf);
	configure(&conf, &none);
	rtadv_sender_set_conf(&sender, &conf);
	turn(&sender);
	check("the router of an IRB: hosts are told to drop all of it",
	      take_apart(ifp, &seen, false) && seen.prefixes[0] == 2 && seen.prefixes[99] == 2 &&
		      seen.servers[1] == 1);
	/* the sender stays: its goodbye takes a socket of its own */
}

static const struct frr_yang_module_info *const modules[] = { ZEBRA_YANG_MODULES };

static int no_results(struct dplane_ctx_list_head *ctxs)
{
	return 0;
}

static void wheel_turns(void *item)
{
}

static unsigned int wheel_slot(const void *item)
{
	return 0;
}

int main(int argc, char **argv)
{
	struct zebra_vrf *zvrf;

	setvbuf(stdout, NULL, _IOLBF, 0);
	zrouter.master = event_master_create("test");
	zrouter.ra_wheel = wheel_init(zrouter.master, 100000, 1, wheel_slot, wheel_turns, "test");
	cmd_init(1);
	cmd_hostname_set("test");
	vty_init(zrouter.master, false);
	lib_cmd_init();
	debug_init();
	nb_init(zrouter.master, modules, array_size(modules), false);
	zebra_if_init();
	zebra_dplane_init(no_results);
	zebra_rib_init();
	zebra_evpn_init();
	zebra_vxlan_init();
	zvrf = zebra_vrf_alloc(vrf_get(VRF_DEFAULT, VRF_DEFAULT_NAME));
	zvrf->rtadv.sock = SOCK;

	own("few options", 1500, &(struct has){ .prefixes = 3, .servers = 2, .mtu = true }, 1);
	own("many prefixes", 1280, &(struct has){ .prefixes = 100 }, 3);
	own("many prefixes and others", 1280,
	    &(struct has){ .prefixes = 100, .servers = 5, .names = 5, .routes = 5, .mtu = true },
	    3);
	own("many routes", 1500, &(struct has){ .prefixes = 2, .routes = 300, .servers = 40 }, 5);
	own("a link that takes long packets", 9000,
	    &(struct has){ .prefixes = 200, .servers = 5, .mtu = true }, 2);
	no_room_at_all();
	of_a_sender();

	/* the dataplane's provider stays: no thread runs it */
	_exit(failed);
}
