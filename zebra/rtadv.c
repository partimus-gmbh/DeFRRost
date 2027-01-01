// SPDX-License-Identifier: GPL-2.0-or-later
/* Router advertisement
 * Copyright (C) 2016 Cumulus Networks
 * Copyright (C) 2005 6WIND <jean-mickael.guerin@6wind.com>
 * Copyright (C) 1999 Kunihiro Ishiguro
 */

#include <zebra.h>
#include <netinet/icmp6.h>

#include "memory.h"
#include "sockopt.h"
#include "frrevent.h"
#include "if.h"
#include "stream.h"
#include "log.h"
#include "prefix.h"
#include "linklist.h"
#include "command.h"
#include "privs.h"
#include "vrf.h"
#include "lib_errors.h"
#include "wheel.h"
#include "network.h"
#include "darr.h"

#include "zebra/interface.h"
#include "zebra/rtadv.h"
#include "zebra/debug.h"
#include "zebra/rib.h"
#include "zebra/zapi_msg.h"
#include "zebra/zebra_vrf.h"
#include "zebra/zebra_errors.h"
#include "zebra/zebra_router.h"
#include "zebra/zserv.h"

extern struct zebra_privs_t zserv_privs;

#define RTADV_ADATA_SIZE 1024

#define PROC_IGMP6 "/proc/net/igmp6"

/* 32 hex chars 
 * say for 2001:db8:85a3::8a2e:370:7334
 * hex string is 20010db885a3000000008a2e03707334, 
 * which is 32 chars long
*/
#define MAX_V6ADDR_LEN 32

#define MAX_INTERFACE_NAME_LEN 25

#define MAX_CHARS_PER_LINE 1024

#include "zebra/rtadv_clippy.c"

DEFINE_MTYPE_STATIC(ZEBRA, RTADV_PREFIX, "Router Advertisement Prefix");
DEFINE_MTYPE_STATIC(ZEBRA, ADV_IF, "Advertised Interface");

#define ALLNODE   "ff02::1"
#define ALLROUTER "ff02::2"

static bool is_interface_in_group(const char *ifname_in, const char *mcast_addr_in);

static bool v6_addr_hex_str_to_in6_addr(const char *hex_str, struct in6_addr *addr);

/* adv list node */
struct adv_if {
	char name[IFNAMSIZ];
	struct adv_if_list_item list_item;
};

static int adv_if_cmp(const struct adv_if *a, const struct adv_if *b)
{
	return if_cmp_name_func(a->name, b->name);
}

DECLARE_SORTLIST_UNIQ(adv_if_list, struct adv_if, list_item, adv_if_cmp);

static int rtadv_prefix_cmp(const struct rtadv_prefix *a,
			    const struct rtadv_prefix *b)
{
	return prefix_cmp(&a->prefix, &b->prefix);
}

DECLARE_RBTREE_UNIQ(rtadv_prefixes, struct rtadv_prefix, item,
		    rtadv_prefix_cmp);

DEFINE_MTYPE_STATIC(ZEBRA, RTADV_RDNSS, "Router Advertisement RDNSS");
DEFINE_MTYPE_STATIC(ZEBRA, RTADV_DNSSL, "Router Advertisement DNSSL");
DEFINE_MTYPE_STATIC(ZEBRA, RTADV_PREF64, "Router Advertisement NAT64 Prefix");

static int pref64_cmp(const struct pref64_adv *a, const struct pref64_adv *b)
{
	return prefix_cmp(&a->p, &b->p);
}

DECLARE_SORTLIST_UNIQ(pref64_advs, struct pref64_adv, itm, pref64_cmp);

/* Order is intentional.  Matches RFC4191.  This array is also used for
   command matching, so only modify with care. */
static const char *const rtadv_pref_strs[] = {
	"medium", "high", "INVALID", "low", 0
};

enum rtadv_event {
	RTADV_START,
	RTADV_STOP,
	RTADV_TIMER,
	RTADV_TIMER_MSEC,
	RTADV_READ
};

#define PREF64_INVALID_PREFIXLEN 0xff

/* RFC8781 NAT64 prefix can encode /96, /64, /56, /48, /40 and /32 only. */
static uint8_t pref64_get_plc(const struct prefix_ipv6 *p)
{
	switch (p->prefixlen) {
	case 96:
		return 0;
	case 64:
		return 1;
	case 56:
		return 2;
	case 48:
		return 3;
	case 40:
		return 4;
	case 32:
		return 5;
	default:
		return PREF64_INVALID_PREFIXLEN;
	}
}

static void rtadv_event(struct zebra_vrf *, enum rtadv_event, int);

static int if_join_all_router(int, struct interface *);
static int if_leave_all_router(int, struct interface *);
static void rtadv_sender_rx(struct rtadv_sender *sender, uint8_t type, const struct in6_addr *from);
static void rtadv_sender_depart(struct rtadv_sender *sender, uint times);
static int rtadv_conf_holds(const struct rtadvconf *conf, const struct rtadv_held *held);

/* zebra stops: no sender takes a device any more. */
static bool rtadv_stopping;

/* Every sender there is (darr), see rtadv_if_rests() and rtadv_if_gone(). */
static struct rtadv_sender **rtadv_senders;

/*
 * Whether the hosts of link hear ifp: it is the interface that names the
 * link, or a macvlan on it. A tunnel that uses the link as its transport
 * also has it as link_ifindex, and has hosts of its own.
 */
static bool rtadv_if_on_link(const struct interface *ifp, ifindex_t link)
{
	const struct zebra_if *zif = ifp->info;

	return ifp->ifindex == link ||
	       (zif->zif_type == ZEBRA_IF_MACVLAN && zif->link_ifindex == link);
}

/*
 * A link has one router configuration. While a sender is bound to a link,
 * or holds this very device, the "ipv6 nd" configuration of the link's
 * own interface and of every macvlan on it rests: it advertises nothing,
 * whether the sender sends or not.
 */
static bool rtadv_if_rests(const struct interface *ifp)
{
	const struct zebra_if *zif = ifp->info;
	struct rtadv_sender **sender;

	if (zif->ra_sender)
		return true;
	darr_foreach_p (rtadv_senders, sender) {
		if ((*sender)->link && rtadv_if_on_link(ifp, (*sender)->link))
			return true;
	}
	return false;
}

static struct zebra_vrf *rtadv_interface_get_zvrf(const struct interface *ifp)
{
	/* The default VRF handles rtadv for all interfaces */
	return vrf_info_lookup(VRF_DEFAULT);
}

static int rtadv_increment_received(struct zebra_vrf *zvrf, ifindex_t *ifindex)
{
	int ret = -1;
	struct interface *iface;
	struct zebra_if *zif;

	iface = if_lookup_by_index(*ifindex, zvrf->vrf->vrf_id);
	if (iface && iface->info) {
		zif = iface->info;
		zif->ra_rcvd++;
		ret = 0;
	}
	return ret;
}

static int rtadv_recv_packet(struct zebra_vrf *zvrf, int sock, uint8_t *buf,
			     int buflen, struct sockaddr_in6 *from,
			     ifindex_t *ifindex, int *hoplimit)
{
	int ret;
	struct msghdr msg;
	struct iovec iov;
	struct cmsghdr *cmsgptr;
	struct in6_addr dst;

	char adata[1024];

	/* Fill in message and iovec. */
	memset(&msg, 0, sizeof(msg));
	msg.msg_name = (void *)from;
	msg.msg_namelen = sizeof(struct sockaddr_in6);
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;
	msg.msg_control = (void *)adata;
	msg.msg_controllen = sizeof(adata);
	iov.iov_base = buf;
	iov.iov_len = buflen;

	/* If recvmsg fail return minus value. */
	ret = recvmsg(sock, &msg, 0);
	if (ret < 0)
		return ret;

	for (cmsgptr = CMSG_FIRSTHDR(&msg); cmsgptr != NULL;
	     cmsgptr = CMSG_NXTHDR(&msg, cmsgptr)) {
		/* I want interface index which this packet comes from. */
		if (cmsgptr->cmsg_level == IPPROTO_IPV6
		    && cmsgptr->cmsg_type == IPV6_PKTINFO) {
			struct in6_pktinfo *ptr;

			ptr = (struct in6_pktinfo *)CMSG_DATA(cmsgptr);
			*ifindex = ptr->ipi6_ifindex;
			memcpy(&dst, &ptr->ipi6_addr, sizeof(ptr->ipi6_addr));
		}

		/* Incoming packet's hop limit. */
		if (cmsgptr->cmsg_level == IPPROTO_IPV6
		    && cmsgptr->cmsg_type == IPV6_HOPLIMIT) {
			int *hoptr = (int *)CMSG_DATA(cmsgptr);
			*hoplimit = *hoptr;
		}
	}

	rtadv_increment_received(zvrf, ifindex);
	return ret;
}

#define RTADV_MSG_SIZE 4096

/*
 * Find the flush entry for a prefix, or NULL.  prefix_cmp() masks both sides,
 * so a caller need not pre-mask the lookup key.
 */
static struct rtadv_flush *rtadv_flush_find(struct zebra_if *zif, const struct prefix_ipv6 *p)
{
	uint8_t i;

	for (i = 0; i < zif->rtadv.flush_count; i++)
		if (prefix_cmp(&zif->rtadv.flush[i].prefix, p) == 0)
			return &zif->rtadv.flush[i];

	return NULL;
}

/*
 * One bit per flush slot, so the cap cannot grow past the width of the
 * bitmask without the extra entries being silently dropped from it.
 */
_Static_assert(RTADV_MAX_FLUSH_PREFIXES <= 16,
	       "flush bitmask is uint16_t; widen it before raising the cap");

/*
 * Charge one of a burst's RAs against the flush entries whose option it
 * carried, then drop the ones that are finished.  A failed send reports none,
 * so a transient sendmsg() failure cannot burn a prefix's remaining RAs.
 */
static void rtadv_flush_consume(struct zebra_if *zif, uint16_t sent)
{
	uint8_t i, keep = 0;

	for (i = 0; i < zif->rtadv.flush_count; i++)
		if ((sent & (1U << i)) && zif->rtadv.flush[i].remaining)
			zif->rtadv.flush[i].remaining--;

	/* Compact in a second pass: indices in @sent must stay valid above. */
	for (i = 0; i < zif->rtadv.flush_count; i++) {
		if (!zif->rtadv.flush[i].remaining)
			continue;
		if (keep != i)
			zif->rtadv.flush[keep] = zif->rtadv.flush[i];
		keep++;
	}

	zif->rtadv.flush_count = keep;
}

/* The length of a route's information option [RFC 4191 2.3]. */
static size_t rtadv_route_opt_len(uint8_t prefixlen)
{
	if (prefixlen > 64)
		return 24;
	return prefixlen ? 16 : 8;
}

/* The L, A and R bits of a prefix's information option. */
static uint8_t rtadv_prefix_flags(const struct rtadv_prefix *rprefix)
{
	uint8_t flags = 0;

	if (rprefix->AdvOnLinkFlag)
		flags |= ND_OPT_PI_FLAG_ONLINK;
	if (rprefix->AdvAutonomousFlag)
		flags |= ND_OPT_PI_FLAG_AUTO;
	if (rprefix->AdvRouterAddressFlag)
		flags |= ND_OPT_PI_FLAG_RADDR;

	return flags;
}

/*
 * Write the option that tells hosts to drop held: the same option with
 * lifetime 0. Returns its length, 0 if it does not fit in room. The
 * default route has no option, the header ends it.
 */
static size_t rtadv_put_held(uint8_t *buf, size_t room, const struct rtadv_held *held)
{
	struct nd_opt_prefix_info *pinfo;
	struct nd_opt_rdnss *rdnss;
	struct nd_opt_dnssl *dnssl;
	size_t len;

	switch (held->kind) {
	case RTADV_HELD_ROUTER:
		return 0;
	case RTADV_HELD_PREFIX_ONLINK:
	case RTADV_HELD_PREFIX_AUTO:
		len = sizeof(*pinfo);
		if (len > room)
			return 0;
		pinfo = (struct nd_opt_prefix_info *)buf;
		memset(pinfo, 0, len);
		pinfo->nd_opt_pi_type = ND_OPT_PREFIX_INFORMATION;
		pinfo->nd_opt_pi_len = 4;
		pinfo->nd_opt_pi_prefix_len = held->prefixlen;
		/* each of the two on its own: a host takes them apart anyway */
		pinfo->nd_opt_pi_flags_reserved = held->kind == RTADV_HELD_PREFIX_ONLINK
							  ? ND_OPT_PI_FLAG_ONLINK
							  : ND_OPT_PI_FLAG_AUTO;
		IPV6_ADDR_COPY(&pinfo->nd_opt_pi_prefix, &held->addr);
		return len;
	case RTADV_HELD_ROUTE:
		len = rtadv_route_opt_len(held->prefixlen);
		if (len > room)
			return 0;
		memset(buf, 0, len);
		buf[0] = ND_OPT_ROUTE_INFORMATION;
		buf[1] = len / 8;
		buf[2] = held->prefixlen;
		memcpy(buf + 8, &held->addr, len - 8);
		return len;
	case RTADV_HELD_RDNSS:
		len = sizeof(*rdnss) + sizeof(struct in6_addr);
		if (len > room)
			return 0;
		rdnss = (struct nd_opt_rdnss *)buf;
		memset(rdnss, 0, sizeof(*rdnss));
		rdnss->nd_opt_rdnss_type = ND_OPT_RDNSS;
		rdnss->nd_opt_rdnss_len = len / 8;
		IPV6_ADDR_COPY(buf + sizeof(*rdnss), &held->addr);
		return len;
	case RTADV_HELD_DNSSL:
		len = sizeof(*dnssl) + ((held->encoded_len + 7) & ~7);
		if (len > room)
			return 0;
		memset(buf, 0, len);
		dnssl = (struct nd_opt_dnssl *)buf;
		dnssl->nd_opt_dnssl_type = ND_OPT_DNSSL;
		dnssl->nd_opt_dnssl_len = len / 8;
		memcpy(buf + sizeof(*dnssl), held->encoded_name, held->encoded_len);
		return len;
	}
	return 0;
}

/* The routes through a router, which end when it leaves. */
static bool rtadv_held_of_router(const struct rtadv_held *held)
{
	return held->kind == RTADV_HELD_ROUTER || held->kind == RTADV_HELD_ROUTE;
}

/* What an advertisement is made of. All but the first are a sender's. */
enum rtadv_part {
	/* What the configuration has. */
	RTADV_PART_CONF,
	/* That, and of what hosts are to drop as much as fits behind it. */
	RTADV_PART_ALL,
	/* The header, and of what hosts are to drop as much as fits. */
	RTADV_PART_WITHDRAWN,
};

/*
 * Write the options that tell hosts to drop what is due and no packet of
 * this advertisement said yet, as many as fit in room, and mark what the
 * packet says in_packet. The header speaks for the default route. said:
 * the configuration whose own options the packet has, some of which may
 * say lifetime 0 themselves. Returns the octets written.
 */
static size_t rtadv_put_due(uint8_t *buf, size_t room, struct rtadv_held *all,
			    const struct rtadvconf *said)
{
	struct rtadv_held *held;
	size_t len = 0;
	size_t put;

	darr_foreach_p (all, held) {
		if (!held->due || held->told)
			continue;
		if (held->kind != RTADV_HELD_ROUTER &&
		    !(said && rtadv_conf_holds(said, held) == 0)) {
			put = rtadv_put_held(buf + len, room - len, held);
			if (!put)
				continue;
			len += put;
		}
		held->in_packet = true;
	}
	return len;
}

/*
 * The packet in the making went out, or did not. Returns how many of all
 * it told hosts to drop.
 */
static uint rtadv_held_packet_done(struct rtadv_held *all, bool sent)
{
	struct rtadv_held *held;
	uint told = 0;

	darr_foreach_p (all, held) {
		if (held->in_packet && sent) {
			held->told = true;
			told++;
		}
		held->in_packet = false;
	}
	return told;
}

/*
 * Send the router advertisement in buf out of ifp: to dst or to all nodes,
 * from src or from the link-local the kernel picks.
 */
static bool rtadv_tx(int sock, struct interface *ifp, const struct in6_addr *src,
		     const struct in6_addr *dst, uint8_t *buf, size_t len)
{
	const uint8_t all_nodes_addr[] = { 0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
	struct zebra_if *zif = ifp->info;
	struct sockaddr_in6 addr = { 0 };
	char adata[RTADV_ADATA_SIZE] = { 0 };
	struct msghdr msg = { 0 };
	struct iovec iov = { 0 };
	struct cmsghdr *cmsgptr;
	struct in6_pktinfo *pkt;

	addr.sin6_family = AF_INET6;
	addr.sin6_port = htons(IPPROTO_ICMPV6);
	if (dst)
		IPV6_ADDR_COPY(&addr.sin6_addr, dst);
	else
		IPV6_ADDR_COPY(&addr.sin6_addr, all_nodes_addr);

	msg.msg_name = (void *)&addr;
	msg.msg_namelen = sizeof(struct sockaddr_in6);
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;
	msg.msg_control = (void *)adata;
	msg.msg_controllen = CMSG_SPACE(sizeof(struct in6_pktinfo));
	msg.msg_flags = 0;
	iov.iov_base = buf;
	iov.iov_len = len;

	cmsgptr = CMSG_FIRSTHDR(&msg);
	cmsgptr->cmsg_len = CMSG_LEN(sizeof(struct in6_pktinfo));
	cmsgptr->cmsg_level = IPPROTO_IPV6;
	cmsgptr->cmsg_type = IPV6_PKTINFO;

	pkt = (struct in6_pktinfo *)CMSG_DATA(cmsgptr);
	if (src)
		IPV6_ADDR_COPY(&pkt->ipi6_addr, src);
	else
		memset(&pkt->ipi6_addr, 0, sizeof(struct in6_addr));
	pkt->ipi6_ifindex = ifp->ifindex;

	if (sendmsg(sock, &msg, 0) < 0) {
		flog_err_sys(EC_LIB_SOCKET, "%s(%u): Tx RA failed, socket %u error %d (%s)",
			     ifp->name, ifp->ifindex, sock, errno, safe_strerror(errno));
		return false;
	}
	zif->ra_sent++;
	return true;
}

/*
 * An advertisement in the making: as many packets as its options take, each
 * with the same header and some of them [RFC 4861 6.2.3].
 */
struct rtadv_packets {
	int sock;
	struct interface *ifp;
	const struct in6_addr *src;
	const struct in6_addr *dst;
	/* of the packet in the making, which is all zero behind len */
	uint8_t buf[RTADV_MSG_SIZE];
	size_t len;
	size_t max_len;
	uint sent;
	/* one did not go out, and none follows it */
	bool failed;
	/* The flush entries whose option the packet in the making has, and those that went out. */
	uint16_t flush_in_packet;
	uint16_t flushed;
};

static void rtadv_packet_ends(struct rtadv_packets *out)
{
	if (out->failed)
		return;
	if (!rtadv_tx(out->sock, out->ifp, out->src, out->dst, out->buf, out->len)) {
		out->failed = true;
		return;
	}
	out->sent++;
	out->flushed |= out->flush_in_packet;
}

/*
 * The place for an option of opt_len octets, all zero: in the packet in the
 * making, or in the next one when that is full. NULL when no packet has room
 * for it, or when none goes out any more. what names the option in the log.
 */
static uint8_t *rtadv_option(struct rtadv_packets *out, size_t opt_len, const char *what)
{
	const size_t header = sizeof(struct nd_router_advert);
	const struct interface *ifp = out->ifp;
	uint8_t *opt;

	if (header + opt_len > out->max_len) {
		zlog_warn("%s(%s:%u): Tx RA: the MTU leaves no room for a %s option, omitting it",
			  ifp->name, ifp->vrf->name, ifp->ifindex, what);
		return NULL;
	}
	if (out->len + opt_len > out->max_len) {
		rtadv_packet_ends(out);
		memset(out->buf + header, 0, out->len - header);
		out->len = header;
		out->flush_in_packet = 0;
	}
	if (out->failed)
		return NULL;
	opt = out->buf + out->len;
	out->len += opt_len;
	return opt;
}

/*
 * Send a router advertisement of ra from ifp: to dst or to all nodes, from
 * src or from the link-local the kernel picks, in as many packets as it
 * takes. Returns whether all of it went out, in packets how many did, and in
 * flushed the flush entries whose option they carried. The flush and
 * retract state belongs to the interface's own configuration and only
 * goes into its advertisements.
 *
 * holds (NULL: the interface's own configuration) and part: see enum
 * rtadv_part. What the last packet tells hosts to drop of holds is
 * marked in_packet there.
 */
static bool rtadv_send(int sock, struct interface *ifp, struct rtadvconf *ra,
		       const struct in6_addr *src, const struct in6_addr *dst,
		       enum ipv6_nd_suppress_ra_status stop, uint16_t *flushed,
		       struct rtadv_holding *holds, enum rtadv_part part, uint *packets)
{
	struct rtadv_packets out = { .sock = sock, .ifp = ifp, .src = src, .dst = dst };
	struct nd_router_advert *rtadv;
	struct zebra_if *zif;
	struct rtadv_prefix *rprefix;
	struct listnode *node;
	uint16_t pkt_RouterLifetime, out_RouterLifetime;
	uint8_t fidx;
	uint8_t *room;
	bool own;
	/* the options of the configuration, as opposed to what hosts are to drop */
	bool live = part <= RTADV_PART_ALL;

	/* Logging of packet. */
	if (IS_ZEBRA_DEBUG_PACKET)
		zlog_debug("%s(%s:%u): Tx RA, socket %u", ifp->name,
			   ifp->vrf->name, ifp->ifindex, sock);

	/* Fetch interface information. */
	zif = ifp->info;
	own = ra == &zif->rtadv;

	/* Flush a deferred LL retraction (link is up now). */
	if (own && !IN6_IS_ADDR_UNSPECIFIED(&zif->rtadv.retract_ll)) {
		struct in6_addr ll = zif->rtadv.retract_ll;

		memset(&zif->rtadv.retract_ll, 0, sizeof(ll));
		rtadv_retract_router(zif, &ll);
	}

	/* Make router advertisement message. */
	rtadv = (struct nd_router_advert *)out.buf;

	rtadv->nd_ra_type = ND_ROUTER_ADVERT;
	rtadv->nd_ra_code = 0;
	rtadv->nd_ra_cksum = 0;

	rtadv->nd_ra_curhoplimit = ra->AdvCurHopLimit;
	/* Note that according to Neighbor Discovery (RFC 4861 [18]),
	 * AdvDefaultLifetime is by default based on the value of
	 * MaxRtrAdvInterval.  AdvDefaultLifetime is used in the Router Lifetime
	 * field of Router Advertisements.  Given that this field is expressed
	 * in seconds, a small MaxRtrAdvInterval value can result in a zero
	 * value for this field.  To prevent this, routers SHOULD keep
	 * AdvDefaultLifetime in at least one second, even if the use of
	 * MaxRtrAdvInterval would result in a smaller value. -- RFC6275, 7.5 */
	pkt_RouterLifetime = ra->AdvDefaultLifetime != -1 ? ra->AdvDefaultLifetime
							  : MAX(1, 0.003 * ra->MaxRtrAdvInterval);

	/* send RA lifetime of 0 before stopping. rfc4861/6.2.5 */
	out_RouterLifetime = (stop == RA_SUPPRESS) ? 0 : pkt_RouterLifetime;
	rtadv->nd_ra_router_lifetime = htons(out_RouterLifetime);

	/*
	 * RFC4191: Default Router Preference is 0 if Router Lifetime is 0,
	 * the one that goes out.
	 */
	rtadv->nd_ra_flags_reserved = out_RouterLifetime == 0 ? 0 : ra->DefaultPreference;
	rtadv->nd_ra_flags_reserved <<= 3;

	if (ra->AdvManagedFlag)
		rtadv->nd_ra_flags_reserved |= ND_RA_FLAG_MANAGED;
	if (ra->AdvOtherConfigFlag)
		rtadv->nd_ra_flags_reserved |= ND_RA_FLAG_OTHER;
	if (ra->AdvHomeAgentFlag)
		rtadv->nd_ra_flags_reserved |= ND_RA_FLAG_HOME_AGENT;
	rtadv->nd_ra_reachable = htonl(ra->AdvReachableTime);
	rtadv->nd_ra_retransmit = htonl(ra->AdvRetransTimer);

	out.len = sizeof(struct nd_router_advert);
	/*
	 * There is no limit on the number of configurable prefixes, routes,
	 * recursive DNS servers or search list entries, and flushed prefixes
	 * add options of their own. A packet must neither exceed the link's
	 * MTU (risking fragmentation) nor its buffer.
	 */
	out.max_len = MIN(ifp->mtu6 - 40, sizeof(out.buf));

	/* If both the Home Agent Preference and Home Agent Lifetime are set to
	 * their default values specified above, this option SHOULD NOT be
	 * included in the Router Advertisement messages sent by this home
	 * agent. -- RFC6275, 7.4 */
	struct nd_opt_homeagent_info *ndopt_hai = NULL;

	if (ra->AdvHomeAgentFlag && (ra->HomeAgentPreference || ra->HomeAgentLifetime != -1))
		ndopt_hai = (struct nd_opt_homeagent_info *)rtadv_option(&out, sizeof(*ndopt_hai),
									 "home agent");
	if (ndopt_hai) {
		ndopt_hai->nd_opt_hai_type = ND_OPT_HA_INFORMATION;
		ndopt_hai->nd_opt_hai_len = 1;
		ndopt_hai->nd_opt_hai_reserved = 0;
		ndopt_hai->nd_opt_hai_preference = htons(ra->HomeAgentPreference);
		/* 16-bit unsigned integer.  The lifetime associated with the
		 * home
		 * agent in units of seconds.  The default value is the same as
		 * the
		 * Router Lifetime, as specified in the main body of the Router
		 * Advertisement.  The maximum value corresponds to 18.2 hours.
		 * A
		 * value of 0 MUST NOT be used. -- RFC6275, 7.5 */
		/* 0 is OK for the router lifetime, but not for this one */
		ndopt_hai->nd_opt_hai_lifetime = htons(ra->HomeAgentLifetime != -1
							       ? ra->HomeAgentLifetime
							       : MAX(1, pkt_RouterLifetime));
	}

	struct nd_opt_adv_interval *ndopt_adv = NULL;

	if (ra->AdvIntervalOption)
		ndopt_adv = (struct nd_opt_adv_interval *)rtadv_option(&out, sizeof(*ndopt_adv),
								       "interval");
	if (ndopt_adv) {
		ndopt_adv->nd_opt_ai_type = ND_OPT_ADV_INTERVAL;
		ndopt_adv->nd_opt_ai_len = 1;
		ndopt_adv->nd_opt_ai_reserved = 0;
		ndopt_adv->nd_opt_ai_interval = htonl(ra->MaxRtrAdvInterval);
	}

	/*
	 * Every pending flush goes in ahead of the advertised prefixes, so that
	 * no packet of them can fail in front of it.  The prefix loop below
	 * skips the ones that went in here.
	 *
	 * A flushed prefix this interface advertises keeps its own flags.  One
	 * it does not advertise is the mis-cabling case: a host moved to a new
	 * port still holds the old port's prefix, so the RA that retires it has
	 * to go out here, on the link the host is actually attached to.  That
	 * option needs the Autonomous flag or hosts ignore it for address
	 * autoconfiguration and the deprecation accomplishes nothing.
	 *
	 * The flush lifetimes go on the wire without touching the configured
	 * values, so the config stays authoritative and there is nothing to
	 * restore afterwards.
	 */
	for (fidx = 0; own && live && fidx < zif->rtadv.flush_count; fidx++) {
		struct rtadv_flush *flush = &zif->rtadv.flush[fidx];
		struct rtadv_prefix ref = {};
		struct nd_opt_prefix_info *pinfo;

		room = rtadv_option(&out, sizeof(*pinfo), "prefix information");
		if (!room)
			break;
		out.flush_in_packet |= 1U << fidx;

		ref.prefix = flush->prefix;
		rprefix = rtadv_prefixes_find(zif->rtadv.prefixes, &ref);

		pinfo = (struct nd_opt_prefix_info *)room;

		pinfo->nd_opt_pi_type = ND_OPT_PREFIX_INFORMATION;
		pinfo->nd_opt_pi_len = 4;
		pinfo->nd_opt_pi_prefix_len = flush->prefix.prefixlen;
		pinfo->nd_opt_pi_flags_reserved = ND_OPT_PI_FLAG_ONLINK | ND_OPT_PI_FLAG_AUTO;
		if (rprefix)
			pinfo->nd_opt_pi_flags_reserved = rtadv_prefix_flags(rprefix);
		pinfo->nd_opt_pi_valid_time = htonl(flush->AdvValidLifetime);
		pinfo->nd_opt_pi_preferred_time = htonl(flush->AdvPreferredLifetime);
		pinfo->nd_opt_pi_reserved2 = 0;

		IPV6_ADDR_COPY(&pinfo->nd_opt_pi_prefix, &flush->prefix.prefix);

		if (IS_ZEBRA_DEBUG_SEND)
			zlog_debug("%s(%s:%u): Tx RA: flushing %s %pFX, valid %u preferred %u",
				   ifp->name, ifp->vrf->name, ifp->ifindex,
				   rprefix ? "advertised" : "unadvertised",
				   (const struct prefix *)&flush->prefix, flush->AdvValidLifetime,
				   flush->AdvPreferredLifetime);
	}

	/* Fill in prefix. */
	frr_each (rtadv_prefixes, ra->prefixes, rprefix) {
		struct nd_opt_prefix_info *pinfo;

		if (!live)
			break;

		/* Already went in above, with the flush lifetimes. */
		if (own && rtadv_flush_find(zif, &rprefix->prefix))
			continue;

		room = rtadv_option(&out, sizeof(*pinfo), "prefix information");
		if (!room)
			break;

		pinfo = (struct nd_opt_prefix_info *)room;

		pinfo->nd_opt_pi_type = ND_OPT_PREFIX_INFORMATION;
		pinfo->nd_opt_pi_len = 4;
		pinfo->nd_opt_pi_prefix_len = rprefix->prefix.prefixlen;

		pinfo->nd_opt_pi_flags_reserved = rtadv_prefix_flags(rprefix);

		pinfo->nd_opt_pi_valid_time = htonl(rprefix->AdvValidLifetime);
		pinfo->nd_opt_pi_preferred_time =
			htonl(rprefix->AdvPreferredLifetime);
		pinfo->nd_opt_pi_reserved2 = 0;

		IPV6_ADDR_COPY(&pinfo->nd_opt_pi_prefix, &rprefix->prefix.prefix);
	}

	/* Hardware address */
	if (ifp->hw_addr_len != 0) {
		/* Option length should be rounded up to next octet if
		   the link address does not end on an octet boundary. */
		size_t opt_len = ((ifp->hw_addr_len + 9) >> 3) << 3;

		room = rtadv_option(&out, opt_len, "link-layer address");
		if (room) {
			room[0] = ND_OPT_SOURCE_LINKADDR;
			room[1] = opt_len / 8;
			memcpy(room + 2, ifp->hw_addr, ifp->hw_addr_len);
		}
	}

	/* MTU */
	struct nd_opt_mtu *mtu = NULL;

	if (live && ra->AdvLinkMTU)
		mtu = (struct nd_opt_mtu *)rtadv_option(&out, sizeof(*mtu), "MTU");
	if (mtu) {
		mtu->nd_opt_mtu_type = ND_OPT_MTU;
		mtu->nd_opt_mtu_len = 1;
		mtu->nd_opt_mtu_reserved = 0;
		mtu->nd_opt_mtu_mtu = htonl(ra->AdvLinkMTU);
	}

	/* Recursive DNS servers */
	struct rtadv_rdnss *rdnss;

	for (ALL_LIST_ELEMENTS_RO(ra->AdvRDNSSList, node, rdnss)) {
		size_t opt_len =
			sizeof(struct nd_opt_rdnss) + sizeof(struct in6_addr);

		if (!live)
			break;

		room = rtadv_option(&out, opt_len, "RDNSS");
		if (!room)
			break;
		struct nd_opt_rdnss *opt = (struct nd_opt_rdnss *)room;

		opt->nd_opt_rdnss_type = ND_OPT_RDNSS;
		opt->nd_opt_rdnss_len = opt_len / 8;
		opt->nd_opt_rdnss_reserved = 0;
		opt->nd_opt_rdnss_lifetime =
			htonl(rdnss->lifetime_set ? rdnss->lifetime
						  : MAX(1, 0.003 * ra->MaxRtrAdvInterval));

		IPV6_ADDR_COPY(room + sizeof(*opt), &rdnss->addr);
	}

	/* DNS search list */
	struct rtadv_dnssl *dnssl;

	for (ALL_LIST_ELEMENTS_RO(ra->AdvDNSSLList, node, dnssl)) {
		size_t opt_len = sizeof(struct nd_opt_dnssl)
				 + ((dnssl->encoded_len + 7) & ~7);

		if (!live)
			break;

		room = rtadv_option(&out, opt_len, "DNSSL");
		/* a shorter one can have room */
		if (!room)
			continue;
		struct nd_opt_dnssl *opt = (struct nd_opt_dnssl *)room;

		opt->nd_opt_dnssl_type = ND_OPT_DNSSL;
		opt->nd_opt_dnssl_len = opt_len / 8;
		opt->nd_opt_dnssl_reserved = 0;
		opt->nd_opt_dnssl_lifetime =
			htonl(dnssl->lifetime_set ? dnssl->lifetime
						  : MAX(1, 0.003 * ra->MaxRtrAdvInterval));

		/* zero-padded to an 8-octet boundary */
		memcpy(room + sizeof(*opt), dnssl->encoded_name, dnssl->encoded_len);
	}

	/* Routes through this router [RFC 4191 2.3] */
	struct rtadv_route *route;

	darr_foreach_p (ra->AdvRoutes, route) {
		size_t opt_len = rtadv_route_opt_len(route->prefix.prefixlen);
		uint32_t lifetime;

		if (!live)
			break;

		room = rtadv_option(&out, opt_len, "route information");
		if (!room)
			continue;

		/* a router that leaves takes its routes along */
		if (stop == RA_SUPPRESS)
			lifetime = 0;
		else if (route->lifetime_set)
			lifetime = route->lifetime;
		else
			lifetime = MAX(1, 0.003 * ra->MaxRtrAdvInterval);

		room[0] = ND_OPT_ROUTE_INFORMATION;
		room[1] = opt_len / 8;
		room[2] = route->prefix.prefixlen;
		room[3] = (route->preference & 0x3) << 3;
		lifetime = htonl(lifetime);
		memcpy(room + 4, &lifetime, sizeof(lifetime));
		memcpy(room + 8, &route->prefix.prefix, opt_len - 8);
	}

	struct pref64_adv *pref64_adv;

	frr_each (pref64_advs, ra->pref64_advs, pref64_adv) {
		struct nd_opt_pref64__frr *opt;
		size_t opt_len = sizeof(*opt);
		uint16_t lifetime_plc;

		if (!live)
			break;

		room = rtadv_option(&out, opt_len, "PREF64");
		if (!room)
			break;

		if (pref64_adv->lifetime == PREF64_LIFETIME_AUTO) {
			/* starting in msec, so won't fit in 16bit */
			unsigned lifetime;

			lifetime = ra->MaxRtrAdvInterval * 3;
			lifetime += 999;
			lifetime /= 1000;

			if (lifetime > 65535)
				lifetime = 65535;

			lifetime_plc = lifetime;
		} else
			lifetime_plc = pref64_adv->lifetime;

		/* rounding up to 8 sec, cap at 16 bits, and clear PLC */
		lifetime_plc = MIN(lifetime_plc + 0x7, 0xffffU) & ~0x7U;
		lifetime_plc |= pref64_get_plc(&pref64_adv->p);

		opt = (struct nd_opt_pref64__frr *)room;
		opt->nd_opt_pref64_type = ND_OPT_PREF64;
		opt->nd_opt_pref64_len = opt_len / 8;
		opt->nd_opt_pref64_lifetime_plc = htons(lifetime_plc);
		memcpy(opt->nd_opt_pref64_prefix, &pref64_adv->p.prefix,
		       sizeof(opt->nd_opt_pref64_prefix));
	}

	/* What hosts are to drop, with lifetime 0. */
	if (holds && part != RTADV_PART_CONF && !out.failed)
		out.len += rtadv_put_due(out.buf + out.len, out.max_len - out.len, holds->held,
					 live ? ra : NULL);

	rtadv_packet_ends(&out);
	if (flushed)
		*flushed = out.flushed;
	if (packets)
		*packets = out.sent;
	return !out.failed;
}

/*
 * An advertisement of the interface's own configuration. A device a sender
 * claimed sends none. Every path of that configuration ends here, but for
 * the retraction of a link-local that left, which sends by itself and asks
 * the same question (rtadv_retract_router()).
 */
static uint16_t rtadv_send_packet(int sock, struct interface *ifp,
				  enum ipv6_nd_suppress_ra_status stop)
{
	struct zebra_if *zif = ifp->info;
	uint16_t flushed = 0;

	if (rtadv_if_rests(ifp))
		return 0;
	rtadv_send(sock, ifp, &zif->rtadv, NULL, NULL, stop, &flushed, NULL, RTADV_PART_CONF, NULL);
	return flushed;
}

static void rtadv_flush_timer(struct event *event);

/*
 * Schedule the next RA of a flush burst.  event_add_timer_msec() no-ops when
 * the timer is already pending, so a burst that is running simply picks up any
 * newly queued prefix on its next tick.
 */
static void rtadv_flush_arm(struct zebra_if *zif)
{
	event_add_timer_msec(zrouter.master, rtadv_flush_timer, zif->ifp, RTADV_FLUSH_PERIOD_MS,
			     &zif->rtadv.flush_timer);
}

/* Emit one RA now, if the interface is in a state to carry it. */
static void rtadv_flush_send_now(struct zebra_if *zif)
{
	struct zebra_vrf *zvrf;
	uint16_t sent;

	if (!if_is_operative(zif->ifp))
		return;

	zvrf = rtadv_interface_get_zvrf(zif->ifp);
	if (!zvrf || zvrf->rtadv.sock < 0)
		return;

	/*
	 * Never put a live Router Lifetime on a link whose RAs the operator
	 * has turned off.  RA_SUPPRESS still carries the prefix options that
	 * do the deprecating, with Router Lifetime 0.
	 */
	sent = rtadv_send_packet(zvrf->rtadv.sock, zif->ifp,
				 zif->rtadv.AdvSendAdvertisements ? RA_ENABLE : RA_SUPPRESS);

	/*
	 * Only the burst's own RAs count against it.  Periodic, fast-retransmit
	 * and solicited RAs carry the flush options as well, but charging them
	 * would let them use the burst up well inside the pacing.
	 */
	rtadv_flush_consume(zif, sent);
}

static void rtadv_flush_timer(struct event *event)
{
	struct interface *ifp = EVENT_ARG(event);
	struct zebra_if *zif = ifp->info;
	time_t now = monotime(NULL);
	uint8_t i, keep = 0;

	if (!zif)
		return;

	/*
	 * Drop entries past their backstop.  An entry is only charged once its
	 * prefix option reaches the wire, so one whose sends keep failing would
	 * hold its slot indefinitely and emit stale zero-lifetime RAs if the
	 * prefix were later re-added.  Interface down and RA suppression clear
	 * the queue outright, so they do not rely on this.
	 */
	for (i = 0; i < zif->rtadv.flush_count; i++) {
		struct rtadv_flush *flush = &zif->rtadv.flush[i];

		if (flush->deadline <= now) {
			zlog_warn("%s(%s:%u): flush of %pFX expired with %u RA(s) unsent",
				  ifp->name, ifp->vrf->name, ifp->ifindex,
				  (const struct prefix *)&flush->prefix, flush->remaining);
			continue;
		}

		if (keep != i)
			zif->rtadv.flush[keep] = *flush;
		keep++;
	}
	zif->rtadv.flush_count = keep;

	if (!zif->rtadv.flush_count)
		return;

	rtadv_flush_send_now(zif);

	/* The send above may have retired the last entry. */
	if (zif->rtadv.flush_count)
		rtadv_flush_arm(zif);
}

/*
 * Queue a prefix to be flushed and start the burst.  Re-queueing a prefix that
 * is already in flight refreshes it instead of adding a duplicate, so repeated
 * invocations are idempotent.
 *
 * Returns false when this interface already has RTADV_MAX_FLUSH_PREFIXES in
 * flight.
 */
static bool rtadv_flush_enqueue(struct zebra_if *zif, const struct prefix_ipv6 *p, uint32_t valid,
				uint32_t preferred, uint8_t count, bool on_delete)
{
	struct rtadv_flush *flush;

	flush = rtadv_flush_find(zif, p);
	if (!flush) {
		if (zif->rtadv.flush_count >= RTADV_MAX_FLUSH_PREFIXES)
			return false;

		flush = &zif->rtadv.flush[zif->rtadv.flush_count++];
		flush->prefix = *p;
		/*
		 * str2prefix_ipv6() does not mask host bits and the option is
		 * copied verbatim onto the wire, so mask here.
		 */
		apply_mask_ipv6(&flush->prefix);
		flush->on_delete = true;
	}

	/* Once the operator has cleared it, keep going even if the prefix comes back. */
	if (!on_delete)
		flush->on_delete = false;

	flush->AdvValidLifetime = valid;
	flush->AdvPreferredLifetime = preferred;
	flush->remaining = count;
	flush->deadline = monotime(NULL) + RTADV_FLUSH_DEADLINE_SECS;

	/* Send the first RA now, unless a running burst will pick this one up. */
	if (!event_is_scheduled(zif->rtadv.flush_timer))
		rtadv_flush_send_now(zif);

	if (zif->rtadv.flush_count)
		rtadv_flush_arm(zif);

	return true;
}

/* Abandon any in-flight flush on this interface. */
static void rtadv_flush_clear(struct zebra_if *zif)
{
	event_cancel(&zif->rtadv.flush_timer);
	zif->rtadv.flush_count = 0;
}

/* Stop deprecating a removed prefix that has been added back. */
static void rtadv_flush_cancel(struct zebra_if *zif, const struct prefix_ipv6 *p)
{
	struct rtadv_flush *flush = rtadv_flush_find(zif, p);
	uint8_t i;

	if (!flush || !flush->on_delete)
		return;

	i = flush - zif->rtadv.flush;
	zif->rtadv.flush_count--;
	memmove(flush, flush + 1, (zif->rtadv.flush_count - i) * sizeof(*flush));
	if (!zif->rtadv.flush_count)
		event_cancel(&zif->rtadv.flush_timer);

	/* Hosts may already have seen zero lifetimes for it, so resend the real ones. */
	if (zif->rtadv.AdvSendAdvertisements && zif->rtadv.MaxRtrAdvInterval >= 1000 &&
	    zif->rtadv.UseFastRexmit) {
		zif->rtadv.inFastRexmit = 1;
		zif->rtadv.NumFastReXmitsRemain = RTADV_NUM_FAST_REXMITS;
	}
}

/* RFC 4861 6.2.5: send up to MAX_FINAL_RTR_ADVERTISEMENTS (3) final RAs. */
#define RTADV_MAX_FINAL_RTR_ADVERTS 3

/*
 * A socket that sends from an address ifp no longer has: FREEBIND and a
 * bind to the device, on a throwaway socket so that neither disturbs the
 * shared RA socket. -1: none.
 */
static int rtadv_retract_socket(const struct interface *ifp)
{
	int sock = -1;
	int err = 0;

	frr_with_privs (&zserv_privs) {
		sock = socket(AF_INET6, SOCK_RAW, IPPROTO_ICMPV6);
		err = errno;
		if (sock >= 0) {
			setsockopt_ipv6_multicast_hops(sock, 255);
			setsockopt_ipv6_multicast_loop(sock, 0);
			setsockopt_ipv6_freebind(sock, 1);
			setsockopt_so_bindtodevice(sock, ifp->name);
		}
	}
	if (sock < 0)
		flog_err_sys(EC_LIB_SOCKET, "%s(%u): retract RA socket: %s", ifp->name,
			     ifp->ifindex, safe_strerror(err));
	return sock;
}

/*
 * Withdraw the default router we advertised from a just-removed link-local
 * (e.g. MAC changed to the anycast gateway): send final Router-Lifetime-0 RAs
 * sourced from the old LL (RFC 4861 6.2.5). The LL is already gone, so the send
 * needs FREEBIND + a bind to the egress interface, done on a throwaway socket
 * so it cannot disturb the shared RA socket / normal RAs on other ports.
 */
void rtadv_retract_router(struct zebra_if *zif, const struct in6_addr *lladdr)
{
	struct interface *ifp = zif->ifp;
	struct nd_router_advert ra = {};
	struct sockaddr_in6 addr = {};
	struct in6_pktinfo *pkt;
	struct msghdr msg = {};
	struct cmsghdr *cmsgptr;
	struct iovec iov;
	char adata[RTADV_ADATA_SIZE] = { 0 };
	uint8_t all_nodes_addr[] = { 0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
	struct rtadv_sender *sender = zif->ra_sender;
	struct zebra_vrf *zvrf;
	int sock;
	int txerr = 0;
	int sent = 0;
	int i;

	if (sender) {
		/*
		 * The router of a sender leaves with its address, unless
		 * other nodes serve it too. The interface's own configuration
		 * rests, whatever address goes.
		 */
		if (!sender->shared && IPV6_ADDR_SAME(&sender->src, lladdr))
			rtadv_sender_depart(sender, RTADV_MAX_FINAL_RTR_ADVERTS);
		return;
	}

	/* Only interfaces advertising a router send RAs (RFC 4861 6). */
	if (!zif->rtadv.AdvSendAdvertisements || rtadv_if_rests(ifp))
		return;

	/* Link down (mid MAC-flip): defer to the next RA once it is up. */
	if (!if_is_operative(ifp)) {
		zif->rtadv.retract_ll = *lladdr;
		return;
	}

	zvrf = rtadv_interface_get_zvrf(ifp);
	if (!zvrf)
		return;

	sock = rtadv_retract_socket(ifp);
	if (sock < 0)
		return;

	ra.nd_ra_type = ND_ROUTER_ADVERT;
	ra.nd_ra_curhoplimit = zif->rtadv.AdvCurHopLimit;
	ra.nd_ra_router_lifetime = htons(0);

	addr.sin6_family = AF_INET6;
	addr.sin6_port = htons(IPPROTO_ICMPV6);
	IPV6_ADDR_COPY(&addr.sin6_addr, all_nodes_addr);

	iov.iov_base = &ra;
	iov.iov_len = sizeof(ra);
	msg.msg_name = &addr;
	msg.msg_namelen = sizeof(addr);
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;
	msg.msg_control = adata;
	msg.msg_controllen = CMSG_SPACE(sizeof(struct in6_pktinfo));

	cmsgptr = CMSG_FIRSTHDR(&msg);
	cmsgptr->cmsg_len = CMSG_LEN(sizeof(struct in6_pktinfo));
	cmsgptr->cmsg_level = IPPROTO_IPV6;
	cmsgptr->cmsg_type = IPV6_PKTINFO;
	pkt = (struct in6_pktinfo *)CMSG_DATA(cmsgptr);
	IPV6_ADDR_COPY(&pkt->ipi6_addr, lladdr); /* source = the removed LL */
	pkt->ipi6_ifindex = ifp->ifindex;

	/*
	 * The three finals are independent (RFC 4861 6.2.5), so a failed send
	 * is no reason to skip the ones after it.
	 */
	for (i = 0; i < RTADV_MAX_FINAL_RTR_ADVERTS; i++) {
		if (sendmsg(sock, &msg, 0) < 0)
			txerr = errno;
		else
			sent++;
	}
	if (sent == 0) {
		/*
		 * Retry anything transient. Abandoning a retraction is only
		 * right for a programming error, and that set is closed.
		 */
		if (txerr != EINVAL && txerr != EBADF && txerr != EAFNOSUPPORT) {
			zif->rtadv.retract_ll = *lladdr;
			if (IS_ZEBRA_DEBUG_PACKET)
				zlog_debug("%s(%u): retract RA deferred (%s), will retry",
					   ifp->name, ifp->ifindex, safe_strerror(txerr));
		} else
			flog_err_sys(EC_LIB_SOCKET,
				     "%s(%u): Tx retract RA (lifetime 0) src %pI6 failed: %s",
				     ifp->name, ifp->ifindex, lladdr, safe_strerror(txerr));
	} else if (IS_ZEBRA_DEBUG_PACKET)
		zlog_debug("%s(%u): Tx %d retract RA (lifetime 0) src %pI6", ifp->name,
			   ifp->ifindex, sent, lladdr);

	close(sock);
}

static void start_icmpv6_join_timer(struct event *event)
{
	struct interface *ifp = EVENT_ARG(event);
	struct zebra_if *zif = ifp->info;
	struct zebra_vrf *zvrf = rtadv_interface_get_zvrf(ifp);

	if (if_join_all_router(zvrf->rtadv.sock, ifp)) {
		/*Wait random amount of time between 1 ms to ICMPV6_JOIN_TIMER_EXP_MS ms*/
		int random_ms = (frr_weak_random() % ICMPV6_JOIN_TIMER_EXP_MS) + 1;
		event_add_timer_msec(zrouter.master, start_icmpv6_join_timer, ifp, random_ms,
				     &zif->icmpv6_join_timer);
	}

	if (IS_ZEBRA_DEBUG_EVENT)
		zlog_debug("Processing ICMPv6 join on interface %s(%s:%u)", ifp->name,
			   ifp->vrf->name, ifp->ifindex);
}

void process_rtadv(void *arg)
{
	struct interface *ifp = arg;
	struct zebra_if *zif = ifp->info;
	struct zebra_vrf *zvrf = rtadv_interface_get_zvrf(ifp);

	if (zif->rtadv.inFastRexmit && zif->rtadv.UseFastRexmit) {
		if (--zif->rtadv.NumFastReXmitsRemain <= 0)
			zif->rtadv.inFastRexmit = 0;

		if (IS_ZEBRA_DEBUG_SEND)
			zlog_debug("Doing fast RA Rexmit on interface %s(%s:%u)", ifp->name,
				   ifp->vrf->name, ifp->ifindex);

		rtadv_send_packet(zvrf->rtadv.sock, ifp, RA_ENABLE);
	} else {
		zif->rtadv.AdvIntervalTimer -= RTADV_TIMER_WHEEL_PERIOD_MS;
		/* Wait at least AdvIntervalTimer time before sending next RA
		 * AdvIntervalTimer can go negative, when ra_wheel timer expiry
		 * interval is not a multiple of AdvIntervalTimer. Say ra_wheel
		 * expiry time is 10 ms and, AdvIntervalTimer == 1005 ms. Allowing 
		 * AdvIntervalTimer to go negative and checking, guarantees that
		 * we have waited Wait at least AdvIntervalTimer, so RA can be
		 * sent now.
		*/
		if (zif->rtadv.AdvIntervalTimer <= 0) {
			zif->rtadv.AdvIntervalTimer = zif->rtadv.MaxRtrAdvInterval;
			if (IS_ZEBRA_DEBUG_SEND)
				zlog_debug("Doing regular RA Rexmit on interface %s(%s:%u)",
					   ifp->name, ifp->vrf->name, ifp->ifindex);

			rtadv_send_packet(zvrf->rtadv.sock, ifp, RA_ENABLE);
		}
	}
}

static void rtadv_timer(struct event *event)
{
	struct zebra_vrf *zvrf = EVENT_ARG(event);
	struct vrf *vrf;
	struct interface *ifp;
	struct zebra_if *zif;
	int period;

	zvrf->rtadv.ra_timer = NULL;
	if (adv_if_list_count(&zvrf->rtadv.adv_msec_if) == 0) {
		period = 1000; /* 1 s */
		rtadv_event(zvrf, RTADV_TIMER, 1 /* 1 s */);
	} else {
		period = 10; /* 10 ms */
		rtadv_event(zvrf, RTADV_TIMER_MSEC, 10 /* 10 ms */);
	}

	RB_FOREACH (vrf, vrf_id_head, &vrfs_by_id)
		FOR_ALL_INTERFACES (vrf, ifp) {
			if (if_is_loopback(ifp) || !if_is_operative(ifp) ||
			    IS_ZEBRA_IF_BRIDGE_SLAVE(ifp) || !connected_get_linklocal(ifp))
				continue;

			zif = ifp->info;

			if (zif->rtadv.AdvSendAdvertisements) {
				if (zif->rtadv.inFastRexmit
				    && zif->rtadv.UseFastRexmit) {
					/* We assume we fast rexmit every sec so
					 * no
					 * additional vars */
					if (--zif->rtadv.NumFastReXmitsRemain
					    <= 0)
						zif->rtadv.inFastRexmit = 0;

					if (IS_ZEBRA_DEBUG_SEND)
						zlog_debug(
							"Fast RA Rexmit on interface %s(%s:%u)",
							ifp->name,
							ifp->vrf->name,
							ifp->ifindex);

					rtadv_send_packet(zvrf->rtadv.sock, ifp,
							  RA_ENABLE);
				} else {
					zif->rtadv.AdvIntervalTimer -= period;
					if (zif->rtadv.AdvIntervalTimer <= 0) {
						/* FIXME: using
						   MaxRtrAdvInterval each
						   time isn't what section
						   6.2.4 of RFC4861 tells to do.
						   */
						zif->rtadv.AdvIntervalTimer =
							zif->rtadv
								.MaxRtrAdvInterval;
						rtadv_send_packet(
							zvrf->rtadv.sock, ifp,
							RA_ENABLE);
					}
				}
			}
		}
}

static void rtsolicit_increment_received(struct zebra_if *zif)
{
	if (zif)
		zif->rs_rcvd++;
}

static void rtadv_process_solicit(struct interface *ifp)
{
	struct zebra_vrf *zvrf;
	struct zebra_if *zif;

	zvrf = rtadv_interface_get_zvrf(ifp);
	assert(zvrf);
	zif = ifp->info;

	rtsolicit_increment_received(zif);
	/*
	 * If FastRetransmit is enabled, send the RA immediately.
	 * If not enabled but it has been more than MIN_DELAY_BETWEEN_RAS
	 * (3 seconds) since the last RA was sent, send it now and reset
	 * the timer to start at the max (configured) again.
	 * If not enabled and it is less than 3 seconds since the last
	 * RA packet was sent, set the timer for 3 seconds so the next
	 * one will be sent with a minimum of 3 seconds between RAs.
	 * RFC4861 sec 6.2.6
	 */
	if ((zif->rtadv.UseFastRexmit)
	    || (zif->rtadv.AdvIntervalTimer <=
		(zif->rtadv.MaxRtrAdvInterval - MIN_DELAY_BETWEEN_RAS))) {
		rtadv_send_packet(zvrf->rtadv.sock, ifp, RA_ENABLE);
		zif->rtadv.AdvIntervalTimer = zif->rtadv.MaxRtrAdvInterval;
	} else
		zif->rtadv.AdvIntervalTimer = MIN_DELAY_BETWEEN_RAS;
}

static const char *rtadv_optionalhdr2str(uint8_t opt_type)
{
	switch (opt_type) {
	case ND_OPT_SOURCE_LINKADDR:
		return "Optional Source Link Address";
	case ND_OPT_TARGET_LINKADDR:
		return "Optional Target Link Address";
	case ND_OPT_PREFIX_INFORMATION:
		return "Optional Prefix Information";
	case ND_OPT_REDIRECTED_HEADER:
		return "Optional Redirected Header";
	case ND_OPT_MTU:
		return "Optional MTU";
	case ND_OPT_RTR_ADV_INTERVAL:
		return "Optional Advertisement Interval";
	case ND_OPT_HOME_AGENT_INFO:
		return "Optional Home Agent Information";
	}

	return "Unknown Optional Type";
}

/*
 * This function processes optional attributes off of
 * end of a RA packet received.  At this point in
 * time we only care about this in one situation
 * which is when a interface does not have a LL
 * v6 address.  We still need to be able to install
 * the mac address for v4 to v6 resolution
 *
 * Returns false when an option is malformed, in which case RFC 4861 4.6
 * says the whole message is invalid and the caller should drop it.
 */
static bool rtadv_process_optional(uint8_t *optional, unsigned int len,
				   struct interface *ifp,
				   struct sockaddr_in6 *addr)
{
	char *mac;

	while (len >= sizeof(struct nd_opt_hdr)) {
		struct nd_opt_hdr *opt_hdr = (struct nd_opt_hdr *)optional;
		unsigned int opt_len = 8 * opt_hdr->nd_opt_len;

		/*
		 * RFC 4861 4.6 options are a multiple of 8 octets and never
		 * zero. A zero length would spin here forever, and a length
		 * past the bytes we received would wrap the unsigned counter
		 * below and keep reading off the end of the packet buffer.
		 * Either way the option framing is broken, so report the
		 * message as invalid.
		 */
		if (opt_len == 0 || opt_len > len)
			return false;

		switch(opt_hdr->nd_opt_type) {
		case ND_OPT_SOURCE_LINKADDR:
			mac = (char *)(optional+2);
			if_nbr_mac_to_ipv4ll_neigh_update(ifp, mac,
							  &addr->sin6_addr, 1);
			break;
		default:
			if (IS_ZEBRA_DEBUG_PACKET)
				zlog_debug(
					"%s:Received Packet with optional Header type %s(%u) that is being ignored",
					__func__,
					rtadv_optionalhdr2str(
						opt_hdr->nd_opt_type),
					opt_hdr->nd_opt_type);
			break;
		}

		len -= opt_len;
		optional += opt_len;
	}

	return true;
}

static void rtadv_process_advert(uint8_t *msg, unsigned int len,
				 struct interface *ifp,
				 struct sockaddr_in6 *addr)
{
	struct nd_router_advert *radvert;
	char addr_str[INET6_ADDRSTRLEN];
	struct zebra_if *zif;
	struct prefix p;

	zif = ifp->info;

	inet_ntop(AF_INET6, &addr->sin6_addr, addr_str, INET6_ADDRSTRLEN);

	if (len < sizeof(struct nd_router_advert)) {
		if (IS_ZEBRA_DEBUG_PACKET)
			zlog_debug(
				"%s(%s:%u): Rx RA with invalid length %d from %s",
				ifp->name, ifp->vrf->name, ifp->ifindex, len,
				addr_str);
		return;
	}

	if (!IN6_IS_ADDR_LINKLOCAL(&addr->sin6_addr)) {
		if (!rtadv_process_optional(msg + sizeof(struct nd_router_advert),
					    len - sizeof(struct nd_router_advert),
					    ifp, addr)) {
			if (IS_ZEBRA_DEBUG_PACKET)
				zlog_debug(
					"%s(%s:%u): Rx RA with invalid option, dropping message from %s",
					ifp->name, ifp->vrf->name, ifp->ifindex,
					addr_str);
			return;
		}
		if (IS_ZEBRA_DEBUG_PACKET)
			zlog_debug(
				"%s(%s:%u): Rx RA with non-linklocal source address from %s",
				ifp->name, ifp->vrf->name, ifp->ifindex,
				addr_str);
		return;
	}

	radvert = (struct nd_router_advert *)msg;

#define SIXHOUR2USEC (int64_t)6 * 60 * 60 * 1000000

	if ((radvert->nd_ra_curhoplimit && zif->rtadv.AdvCurHopLimit) &&
	    (radvert->nd_ra_curhoplimit != zif->rtadv.AdvCurHopLimit) &&
	    (monotime_since(&zif->rtadv.lastadvcurhoplimit, NULL) >
		     SIXHOUR2USEC ||
	     zif->rtadv.lastadvcurhoplimit.tv_sec == 0)) {
		flog_warn(
			EC_ZEBRA_RA_PARAM_MISMATCH,
			"%s(%u): Rx RA - our AdvCurHopLimit (%u) doesn't agree with %s (%u)",
			ifp->name, ifp->ifindex, zif->rtadv.AdvCurHopLimit,
			addr_str, radvert->nd_ra_curhoplimit);
		monotime(&zif->rtadv.lastadvcurhoplimit);
	}

	if ((radvert->nd_ra_flags_reserved & ND_RA_FLAG_MANAGED) &&
	    !zif->rtadv.AdvManagedFlag &&
	    (monotime_since(&zif->rtadv.lastadvmanagedflag, NULL) >
		     SIXHOUR2USEC ||
	     zif->rtadv.lastadvmanagedflag.tv_sec == 0)) {
		flog_warn(
			EC_ZEBRA_RA_PARAM_MISMATCH,
			"%s(%u): Rx RA - our AdvManagedFlag (%u) doesn't agree with %s (%u)",
			ifp->name, ifp->ifindex, zif->rtadv.AdvManagedFlag,
			addr_str,
			!!CHECK_FLAG(radvert->nd_ra_flags_reserved,
				     ND_RA_FLAG_MANAGED));
		monotime(&zif->rtadv.lastadvmanagedflag);
	}

	if ((radvert->nd_ra_flags_reserved & ND_RA_FLAG_OTHER) &&
	    !zif->rtadv.AdvOtherConfigFlag &&
	    (monotime_since(&zif->rtadv.lastadvotherconfigflag, NULL) >
		     SIXHOUR2USEC ||
	     zif->rtadv.lastadvotherconfigflag.tv_sec == 0)) {
		flog_warn(
			EC_ZEBRA_RA_PARAM_MISMATCH,
			"%s(%u): Rx RA - our AdvOtherConfigFlag (%u) doesn't agree with %s (%u)",
			ifp->name, ifp->ifindex, zif->rtadv.AdvOtherConfigFlag,
			addr_str,
			!!CHECK_FLAG(radvert->nd_ra_flags_reserved,
				     ND_RA_FLAG_OTHER));
		monotime(&zif->rtadv.lastadvotherconfigflag);
	}

	if ((radvert->nd_ra_reachable && zif->rtadv.AdvReachableTime) &&
	    (ntohl(radvert->nd_ra_reachable) != zif->rtadv.AdvReachableTime) &&
	    (monotime_since(&zif->rtadv.lastadvreachabletime, NULL) >
		     SIXHOUR2USEC ||
	     zif->rtadv.lastadvreachabletime.tv_sec == 0)) {
		flog_warn(
			EC_ZEBRA_RA_PARAM_MISMATCH,
			"%s(%u): Rx RA - our AdvReachableTime (%u) doesn't agree with %s (%u)",
			ifp->name, ifp->ifindex, zif->rtadv.AdvReachableTime,
			addr_str, ntohl(radvert->nd_ra_reachable));
		monotime(&zif->rtadv.lastadvreachabletime);
	}

	if ((radvert->nd_ra_retransmit && zif->rtadv.AdvRetransTimer) &&
	    (ntohl(radvert->nd_ra_retransmit) !=
	     (unsigned int)zif->rtadv.AdvRetransTimer) &&
	    (monotime_since(&zif->rtadv.lastadvretranstimer, NULL) >
		     SIXHOUR2USEC ||
	     zif->rtadv.lastadvretranstimer.tv_sec == 0)) {
		flog_warn(
			EC_ZEBRA_RA_PARAM_MISMATCH,
			"%s(%u): Rx RA - our AdvRetransTimer (%u) doesn't agree with %s (%u)",
			ifp->name, ifp->ifindex, zif->rtadv.AdvRetransTimer,
			addr_str, ntohl(radvert->nd_ra_retransmit));
		monotime(&zif->rtadv.lastadvretranstimer);
	}

	/* Create entry for neighbor if not known. */
	p.family = AF_INET6;
	IPV6_ADDR_COPY(&p.u.prefix6, &addr->sin6_addr);
	p.prefixlen = IPV6_MAX_BITLEN;

	if (!nbr_connected_check(ifp, &p))
		nbr_connected_add_ipv6(ifp, &addr->sin6_addr);
}


static void rtadv_process_packet(uint8_t *buf, unsigned int len,
				 ifindex_t ifindex, int hoplimit,
				 struct sockaddr_in6 *from,
				 struct zebra_vrf *zvrf)
{
	struct icmp6_hdr *icmph;
	struct interface *ifp;
	struct zebra_if *zif;
	char addr_str[INET6_ADDRSTRLEN];

	inet_ntop(AF_INET6, &from->sin6_addr, addr_str, INET6_ADDRSTRLEN);

	/* Interface search. */
	ifp = if_lookup_by_index(ifindex, zvrf->vrf->vrf_id);
	if (ifp == NULL) {
		flog_warn(EC_ZEBRA_UNKNOWN_INTERFACE,
			  "RA/RS received on unknown IF %u from %s", ifindex,
			  addr_str);
		return;
	}

	if (IS_ZEBRA_DEBUG_PACKET)
		zlog_debug("%s(%s:%u): Rx RA/RS len %d from %s", ifp->name,
			   ifp->vrf->name, ifp->ifindex, len, addr_str);

	if (if_is_loopback(ifp))
		return;

	/* Check interface configuration. */
	zif = ifp->info;
	if (!zif->rtadv.AdvSendAdvertisements && !zif->ra_sender)
		return;

	/* ICMP message length check. */
	if (len < sizeof(struct icmp6_hdr)) {
		zlog_debug(
			"%s(%s:%u): Rx RA with Invalid ICMPV6 packet length %d",
			ifp->name, ifp->vrf->name, ifp->ifindex, len);
		return;
	}

	icmph = (struct icmp6_hdr *)buf;

	/* ICMP message type check. */
	if (icmph->icmp6_type != ND_ROUTER_SOLICIT
	    && icmph->icmp6_type != ND_ROUTER_ADVERT) {
		zlog_debug("%s(%s:%u): Rx RA - Unwanted ICMPV6 message type %d",
			   ifp->name, ifp->vrf->name, ifp->ifindex,
			   icmph->icmp6_type);
		return;
	}

	/* Hoplimit check. */
	if (hoplimit >= 0 && hoplimit != 255) {
		zlog_debug("%s(%s:%u): Rx RA - Invalid hoplimit %d", ifp->name,
			   ifp->vrf->name, ifp->ifindex, hoplimit);
		return;
	}

	if (zif->ra_sender) {
		rtadv_sender_rx(zif->ra_sender, icmph->icmp6_type, &from->sin6_addr);
		return;
	}

	/* Check ICMP message type. */
	if (icmph->icmp6_type == ND_ROUTER_SOLICIT)
		rtadv_process_solicit(ifp);
	else if (icmph->icmp6_type == ND_ROUTER_ADVERT)
		rtadv_process_advert(buf, len, ifp, from);

	return;
}

static void rtadv_read(struct event *event)
{
	int sock;
	int len;
	uint8_t buf[RTADV_MSG_SIZE];
	struct sockaddr_in6 from;
	ifindex_t ifindex = 0;
	int hoplimit = -1;
	struct zebra_vrf *zvrf = EVENT_ARG(event);

	sock = EVENT_FD(event);
	zvrf->rtadv.ra_read = NULL;

	/* Register myself. */
	rtadv_event(zvrf, RTADV_READ, 0);

	len = rtadv_recv_packet(zvrf, sock, buf, sizeof(buf), &from, &ifindex,
				&hoplimit);

	if (len < 0) {
		flog_err_sys(EC_LIB_SOCKET,
			     "RA/RS recv failed, socket %u error %s", sock,
			     safe_strerror(errno));
		return;
	}

	rtadv_process_packet(buf, (unsigned)len, ifindex, hoplimit, &from, zvrf);
}

static int rtadv_make_socket(void)
{
	int sock = -1;
	int ret = 0;
	struct icmp6_filter filter;
	int error;

/* Limit receive buffer size to avoid unbounded growth under abnormal load */
/* 20MB provides enough headroom for RS/RA bursts while capping memory usage */
#define RTADV_RCVBUF_SIZE (20 * 1024 * 1024)

	frr_with_privs(&zserv_privs) {
		sock = socket(AF_INET6, SOCK_RAW, IPPROTO_ICMPV6);
		/*
		 * with privs might set errno too if it fails save
		 * to the side
		 */
		error = errno;
	}

	if (sock < 0) {
		zlog_warn("RTADV socket failure to create: %s(%u)", safe_strerror(error), error);
		return -1;
	}

	/* Limit RTADV socket receive buffer */
	setsockopt_so_recvbuf(sock, RTADV_RCVBUF_SIZE);

	ret = setsockopt_ipv6_pktinfo(sock, 1);
	if (ret < 0) {
		zlog_warn("RTADV failure to set Packet Information");
		close(sock);
		return ret;
	}
	ret = setsockopt_ipv6_multicast_loop(sock, 0);
	if (ret < 0) {
		zlog_warn("RTADV failure to set multicast Loop detection");
		close(sock);
		return ret;
	}
	ret = setsockopt_ipv6_unicast_hops(sock, 255);
	if (ret < 0) {
		zlog_warn("RTADV failure to set maximum unicast hops");
		close(sock);
		return ret;
	}
	ret = setsockopt_ipv6_multicast_hops(sock, 255);
	if (ret < 0) {
		zlog_warn("RTADV failure to set maximum multicast hops");
		close(sock);
		return ret;
	}
	ret = setsockopt_ipv6_hoplimit(sock, 1);
	if (ret < 0) {
		zlog_warn("RTADV failure to set maximum incoming hop limit");
		close(sock);
		return ret;
	}

	ICMP6_FILTER_SETBLOCKALL(&filter);
	ICMP6_FILTER_SETPASS(ND_ROUTER_SOLICIT, &filter);
	ICMP6_FILTER_SETPASS(ND_ROUTER_ADVERT, &filter);

	ret = setsockopt(sock, IPPROTO_ICMPV6, ICMP6_FILTER, &filter,
			 sizeof(struct icmp6_filter));
	if (ret < 0) {
		zlog_info("ICMP6_FILTER set fail: %s", safe_strerror(errno));
		close(sock);
		return ret;
	}

	return sock;
}

static struct adv_if *adv_if_new(const char *name)
{
	struct adv_if *new;

	new = XCALLOC(MTYPE_ADV_IF, sizeof(struct adv_if));

	strlcpy(new->name, name, sizeof(new->name));

	return new;
}

static void adv_if_free(struct adv_if *adv_if)
{
	XFREE(MTYPE_ADV_IF, adv_if);
}

static bool adv_if_is_empty_internal(const struct adv_if_list_head *adv_if_head)
{
	return adv_if_list_count(adv_if_head) ? false : true;
}

static struct adv_if *adv_if_add_internal(struct adv_if_list_head *adv_if_head,
					  const char *name)
{
	struct adv_if adv_if_lookup = {};
	struct adv_if *adv_if = NULL;

	strlcpy(adv_if_lookup.name, name, sizeof(adv_if_lookup.name));
	adv_if = adv_if_list_find(adv_if_head, &adv_if_lookup);

	if (adv_if != NULL)
		return adv_if;

	adv_if = adv_if_new(adv_if_lookup.name);
	adv_if_list_add(adv_if_head, adv_if);

	return NULL;
}

static struct adv_if *adv_if_del_internal(struct adv_if_list_head *adv_if_head,
					  const char *name)
{
	struct adv_if adv_if_lookup = {};
	struct adv_if *adv_if = NULL;

	strlcpy(adv_if_lookup.name, name, sizeof(adv_if_lookup.name));
	adv_if = adv_if_list_find(adv_if_head, &adv_if_lookup);

	if (adv_if == NULL)
		return NULL;

	adv_if_list_del(adv_if_head, adv_if);

	return adv_if;
}

static void adv_if_clean_internal(struct adv_if_list_head *adv_if_head)
{
	struct adv_if *node = NULL;

	if (!adv_if_is_empty_internal(adv_if_head)) {
		frr_each_safe (adv_if_list, adv_if_head, node) {
			adv_if_list_del(adv_if_head, node);
			adv_if_free(node);
		}
	}

	adv_if_list_fini(adv_if_head);
}


/*
 * Add to list. On Success, return NULL, otherwise return already existing
 * adv_if.
 */
static struct adv_if *adv_if_add(struct zebra_vrf *zvrf, const char *name)
{
	struct adv_if *adv_if = NULL;

	adv_if = adv_if_add_internal(&zvrf->rtadv.adv_if, name);

	if (adv_if != NULL)
		return adv_if;

	if (IS_ZEBRA_DEBUG_EVENT) {
		struct vrf *vrf = zvrf->vrf;

		zlog_debug("%s: %s:%u IF %s count: %zu", __func__,
			   VRF_LOGNAME(vrf), zvrf_id(zvrf), name,
			   adv_if_list_count(&zvrf->rtadv.adv_if));
	}

	return NULL;
}

/*
 * Del from list. On Success, return the adv_if, otherwise return NULL. Caller
 * frees.
 */
static struct adv_if *adv_if_del(struct zebra_vrf *zvrf, const char *name)
{
	struct adv_if *adv_if = NULL;

	adv_if = adv_if_del_internal(&zvrf->rtadv.adv_if, name);

	if (adv_if == NULL)
		return NULL;

	if (IS_ZEBRA_DEBUG_EVENT) {
		struct vrf *vrf = zvrf->vrf;

		zlog_debug("%s: %s:%u IF %s count: %zu", __func__,
			   VRF_LOGNAME(vrf), zvrf_id(zvrf), name,
			   adv_if_list_count(&zvrf->rtadv.adv_if));
	}

	return adv_if;
}

/*
 * Add to list. On Success, return NULL, otherwise return already existing
 * adv_if.
 */
static struct adv_if *adv_msec_if_add(struct zebra_vrf *zvrf, const char *name)
{
	struct adv_if *adv_if = NULL;

	adv_if = adv_if_add_internal(&zvrf->rtadv.adv_msec_if, name);

	if (adv_if != NULL)
		return adv_if;

	if (IS_ZEBRA_DEBUG_EVENT) {
		struct vrf *vrf = zvrf->vrf;

		zlog_debug("%s: %s:%u IF %s count: %zu", __func__,
			   VRF_LOGNAME(vrf), zvrf_id(zvrf), name,
			   adv_if_list_count(&zvrf->rtadv.adv_msec_if));
	}

	return NULL;
}

/*
 * Del from list. On Success, return the adv_if, otherwise return NULL. Caller
 * frees.
 */
static struct adv_if *adv_msec_if_del(struct zebra_vrf *zvrf, const char *name)
{
	struct adv_if *adv_if = NULL;

	adv_if = adv_if_del_internal(&zvrf->rtadv.adv_msec_if, name);

	if (adv_if == NULL)
		return NULL;

	if (IS_ZEBRA_DEBUG_EVENT) {
		struct vrf *vrf = zvrf->vrf;

		zlog_debug("%s: %s:%u IF %s count: %zu", __func__,
			   VRF_LOGNAME(vrf), zvrf_id(zvrf), name,
			   adv_if_list_count(&zvrf->rtadv.adv_msec_if));
	}

	return adv_if;
}

/* Clean adv_if list, called on vrf terminate */
static void adv_if_clean(struct zebra_vrf *zvrf)
{
	if (IS_ZEBRA_DEBUG_EVENT) {
		struct vrf *vrf = zvrf->vrf;

		zlog_debug("%s: %s:%u count: %zu -> 0", __func__,
			   VRF_LOGNAME(vrf), zvrf_id(zvrf),
			   adv_if_list_count(&zvrf->rtadv.adv_if));
	}

	adv_if_clean_internal(&zvrf->rtadv.adv_if);
}

/* Clean adv_msec_if list, called on vrf terminate */
static void adv_msec_if_clean(struct zebra_vrf *zvrf)
{
	if (IS_ZEBRA_DEBUG_EVENT) {
		struct vrf *vrf = zvrf->vrf;

		zlog_debug("%s: %s:%u count: %zu -> 0", __func__,
			   VRF_LOGNAME(vrf), zvrf_id(zvrf),
			   adv_if_list_count(&zvrf->rtadv.adv_msec_if));
	}

	adv_if_clean_internal(&zvrf->rtadv.adv_msec_if);
}

static struct rtadv_prefix *rtadv_prefix_new(void)
{
	return XCALLOC(MTYPE_RTADV_PREFIX, sizeof(struct rtadv_prefix));
}

static void rtadv_prefix_free(struct rtadv_prefix *rtadv_prefix)
{
	XFREE(MTYPE_RTADV_PREFIX, rtadv_prefix);
}

static struct rtadv_prefix *rtadv_prefix_get(struct rtadv_prefixes_head *list,
					     struct prefix_ipv6 *p)
{
	struct rtadv_prefix *rprefix, ref;

	ref.prefix = *p;

	rprefix = rtadv_prefixes_find(list, &ref);
	if (rprefix)
		return rprefix;

	rprefix = rtadv_prefix_new();
	memcpy(&rprefix->prefix, p, sizeof(struct prefix_ipv6));
	rtadv_prefixes_add(list, rprefix);

	return rprefix;
}

/*
 * Lifetimes for a prefix that named none of its own: "ipv6 nd prefix-lifetime"
 * when the interface has it, otherwise the RFC 4861 defaults.  Every path that
 * leaves a prefix unqualified comes through here, so the precedence rule lives
 * in one place.  An operator can therefore shorten a whole link without naming
 * each prefix, which is the mis-cabling case: the wrong prefix a host picked up
 * ages out on its own once it stops being advertised at that host.
 */
static void rtadv_prefix_inherit_lifetimes(struct zebra_if *zif, struct rtadv_prefix *rp)
{
	if (zif->rtadv.AdvPrefixLifetimeSet) {
		rp->AdvPreferredLifetime = zif->rtadv.AdvPrefixPreferredLifetime;
		rp->AdvValidLifetime = zif->rtadv.AdvPrefixValidLifetime;
	} else {
		rp->AdvPreferredLifetime = RTADV_PREFERRED_LIFETIME;
		rp->AdvValidLifetime = RTADV_VALID_LIFETIME;
	}
}

/*
 * A per-prefix lifetime leaf changed.  When the prefix no longer names its own
 * the interface-wide default has to be put back, otherwise removing an explicit
 * pair would silently leave the RFC values behind until the next re-stamp.
 */
void rtadv_prefix_lifetime_reeval(struct interface *ifp, struct rtadv_prefix *rprefix, bool named)
{
	struct zebra_if *zif = ifp->info;

	rprefix->AdvLifetimeSet = named;

	if (!named)
		rtadv_prefix_inherit_lifetimes(zif, rprefix);
}

/* Reset a prefix to what an address on the interface alone would give it. */
static void rtadv_prefix_set_defaults(struct zebra_if *zif, struct rtadv_prefix *rp)
{
	rp->AdvAutonomousFlag = 1;
	rp->AdvOnLinkFlag = 1;
	rp->AdvRouterAddressFlag = 0;
	rp->AdvLifetimeSet = false;

	rtadv_prefix_inherit_lifetimes(zif, rp);
}

static struct rtadv_prefix *rtadv_prefix_set(struct zebra_if *zif,
					     struct rtadv_prefix *rp)
{
	struct rtadv_prefix *rprefix;

	/* A prefix added back after removal must not keep being deprecated. */
	if (!rtadv_prefixes_find(zif->rtadv.prefixes, rp))
		rtadv_flush_cancel(zif, &rp->prefix);

	rprefix = rtadv_prefix_get(zif->rtadv.prefixes, &rp->prefix);

	/*
	 * Set parameters based on where the prefix is created.
	 * If auto-created based on kernel address addition, set the
	 * default values.  If created from a manual "ipv6 nd prefix"
	 * command, take the parameters from the manual command. Note
	 * that if the manual command exists, the default values will
	 * not overwrite the manual values.
	 */
	if (rp->AdvPrefixCreate == PREFIX_SRC_MANUAL) {
		if (rprefix->AdvPrefixCreate == PREFIX_SRC_AUTO)
			rprefix->AdvPrefixCreate = PREFIX_SRC_BOTH;
		else if (rprefix->AdvPrefixCreate != PREFIX_SRC_BOTH)
			rprefix->AdvPrefixCreate = PREFIX_SRC_MANUAL;

		rprefix->AdvAutonomousFlag = rp->AdvAutonomousFlag;
		rprefix->AdvOnLinkFlag = rp->AdvOnLinkFlag;
		rprefix->AdvRouterAddressFlag = rp->AdvRouterAddressFlag;
		rprefix->AdvLifetimeSet = rp->AdvLifetimeSet;
		if (rp->AdvLifetimeSet) {
			rprefix->AdvPreferredLifetime = rp->AdvPreferredLifetime;
			rprefix->AdvValidLifetime = rp->AdvValidLifetime;
		} else
			rtadv_prefix_inherit_lifetimes(zif, rprefix);
	} else if (rp->AdvPrefixCreate == PREFIX_SRC_AUTO) {
		if (rprefix->AdvPrefixCreate == PREFIX_SRC_MANUAL)
			rprefix->AdvPrefixCreate = PREFIX_SRC_BOTH;
		else if (rprefix->AdvPrefixCreate != PREFIX_SRC_BOTH) {
			rprefix->AdvPrefixCreate = PREFIX_SRC_AUTO;
			rtadv_prefix_set_defaults(zif, rprefix);
		}
	}

	return rprefix;
}

static void rtadv_prefix_reset(struct zebra_if *zif, struct rtadv_prefix *rp,
			       struct rtadv_prefix *rprefix, bool deprecate)
{
	if (!rprefix)
		rprefix = rtadv_prefixes_find(zif->rtadv.prefixes, rp);

	if (rprefix != NULL) {

		/*
		 * When deleting an address from the list, need to take care
		 * it wasn't defined both automatically via kernel
		 * address addition as well as manually by vtysh cli. If both,
		 * we don't actually delete but may change the parameters
		 * back to default if a manually defined entry is deleted.
		 */
		if (rp->AdvPrefixCreate == PREFIX_SRC_MANUAL) {
			if (rprefix->AdvPrefixCreate == PREFIX_SRC_BOTH) {
				rprefix->AdvPrefixCreate = PREFIX_SRC_AUTO;
				rtadv_prefix_set_defaults(zif, rprefix);
				return;
			} else if (rprefix->AdvPrefixCreate == PREFIX_SRC_AUTO)
				return;
		} else if (rp->AdvPrefixCreate == PREFIX_SRC_AUTO) {
			if (rprefix->AdvPrefixCreate == PREFIX_SRC_BOTH) {
				rprefix->AdvPrefixCreate = PREFIX_SRC_MANUAL;
				return;
			} else if (rprefix->AdvPrefixCreate == PREFIX_SRC_MANUAL) {
				/*
				 * The address might not be added, so jump
				 * out here.
				 */
				return;
			}
		}

		/*
		 * Before dropping a SLAAC prefix, tell hosts to stop using it:
		 * re-announce it with zero lifetimes for up to
		 * MAX_FINAL_RTR_ADVERTISEMENTS RAs (RFC 4861 6.2.5).  RA is
		 * unacknowledged multicast, so one packet is not enough -- a
		 * host that misses it keeps the address for the whole
		 * AdvValidLifetime, 30 days by default.
		 *
		 * The flush entry holds the prefix by value, so the burst
		 * carries on via the synthetic prefix-option path once the
		 * entry below has been freed.
		 *
		 * Only on a link that is advertising and operationally up,
		 * and whose own configuration does not rest for an IRB,
		 * since nothing else can carry the burst.  Skipped on global
		 * RA cease (deprecate=false), which already signals
		 * router-lifetime 0 per RFC 4861 6.2.5.
		 */
		if (deprecate && zif->rtadv.AdvSendAdvertisements && if_is_operative(zif->ifp) &&
		    !rtadv_if_rests(zif->ifp) && rprefix->AdvAutonomousFlag &&
		    !rtadv_flush_enqueue(zif, &rprefix->prefix, 0, 0, RTADV_MAX_FINAL_RTR_ADVERTS,
					 true))
			zlog_warn("%s(%s:%u): no room to deprecate %pFX before removal",
				  zif->ifp->name, zif->ifp->vrf->name, zif->ifp->ifindex,
				  (const struct prefix *)&rprefix->prefix);

		rtadv_prefixes_del(zif->rtadv.prefixes, rprefix);
		rtadv_prefix_free(rprefix);
	}
}

struct rtadv_prefix *rtadv_add_prefix_manual(struct zebra_if *zif,
					     struct rtadv_prefix *rp)
{
	rp->AdvPrefixCreate = PREFIX_SRC_MANUAL;
	return rtadv_prefix_set(zif, rp);
}

void rtadv_delete_prefix_manual(struct zebra_if *zif,
				struct rtadv_prefix *rprefix)
{
	struct rtadv_prefix rp;

	rp.AdvPrefixCreate = PREFIX_SRC_MANUAL;

	rtadv_prefix_reset(zif, &rp, rprefix, true);
}

/*
 * Apply the interface-wide lifetimes to the prefixes already in the list.
 *
 * PREFIX_SRC_AUTO only.  A PREFIX_SRC_BOTH entry holds the values the operator
 * typed into "ipv6 nd prefix", and those are kept live by the per-leaf
 * northbound callbacks; re-stamping one here would put a lifetime on the wire
 * that running-config does not mention, with nothing able to explain the
 * difference.  An AUTO entry has no configuration to contradict.
 */
static void rtadv_prefix_lifetime_restamp(struct zebra_if *zif)
{
	struct rtadv_prefix *rprefix;

	frr_each (rtadv_prefixes, zif->rtadv.prefixes, rprefix) {
		/*
		 * A prefix that named its own lifetimes keeps them.  Everything
		 * else follows the interface, whether it came from an address
		 * on the link or from an "ipv6 nd prefix" line that left the
		 * lifetimes out: an operator setting an interface-wide default
		 * means it to cover the prefixes they did not qualify, and on a
		 * link where every prefix is configured explicitly the knob
		 * would otherwise reach nothing at all.
		 */
		if (rprefix->AdvLifetimeSet)
			continue;

		rtadv_prefix_inherit_lifetimes(zif, rprefix);
	}

	/*
	 * Nudge the next RA out rather than sending one from here.  frr-reload
	 * replays a value change as a delete followed by an add, so an inline
	 * send would put the RFC defaults on the wire in between the two.  The
	 * existing fast-retransmit counter is wheel-driven and coalesces the
	 * pair.  When fast retransmit is off the change simply appears on the
	 * next periodic RA, which is fine: nothing here is time critical.
	 */
	if (zif->rtadv.AdvSendAdvertisements && zif->rtadv.MaxRtrAdvInterval >= 1000 &&
	    zif->rtadv.UseFastRexmit) {
		zif->rtadv.inFastRexmit = 1;
		zif->rtadv.NumFastReXmitsRemain = RTADV_NUM_FAST_REXMITS;
	}
}

void rtadv_prefix_lifetime_set(struct interface *ifp, uint32_t valid, uint32_t preferred)
{
	struct zebra_if *zif = ifp->info;

	/*
	 * RFC 4861 6.2.1 wants a prefix to outlive a few advertisement
	 * intervals so a host that misses one does not drop the address.  Warn
	 * rather than reject: aggressively short lifetimes are the whole point
	 * of this knob, and 0 is legitimate for retiring a prefix outright.
	 */
	if (valid != 0 && valid < (uint32_t)(3 * (zif->rtadv.MaxRtrAdvInterval / 1000)))
		zlog_warn("%s: valid lifetime %u is under three ra-intervals (%d ms); a host missing two RAs will lose its address",
			  ifp->name, valid, zif->rtadv.MaxRtrAdvInterval);

	/*
	 * RFC 4862 5.5.3 floors the stored valid lifetime at two hours for an
	 * address a host already holds, so a shorter value only takes full
	 * effect for addresses formed after this point.
	 */
	if (valid != 0 && valid < 7200)
		zlog_warn("%s: valid lifetime %u is under two hours; hosts already holding an address will retain it for up to 7200 seconds (RFC 4862 5.5.3)",
			  ifp->name, valid);

	zif->rtadv.AdvPrefixValidLifetime = valid;
	zif->rtadv.AdvPrefixPreferredLifetime = preferred;
	zif->rtadv.AdvPrefixLifetimeSet = true;

	rtadv_prefix_lifetime_restamp(zif);
}

void rtadv_prefix_lifetime_reset(struct interface *ifp)
{
	struct zebra_if *zif = ifp->info;

	zif->rtadv.AdvPrefixLifetimeSet = false;
	zif->rtadv.AdvPrefixValidLifetime = RTADV_VALID_LIFETIME;
	zif->rtadv.AdvPrefixPreferredLifetime = RTADV_PREFERRED_LIFETIME;

	rtadv_prefix_lifetime_restamp(zif);
}

/* Add IPv6 prefixes learned from the kernel to the RA prefix list */
void rtadv_add_prefix(struct zebra_if *zif, const struct prefix_ipv6 *p)
{
	struct rtadv_prefix rp;

	rp.prefix = *p;
	apply_mask_ipv6(&rp.prefix);
	rp.AdvPrefixCreate = PREFIX_SRC_AUTO;
	rtadv_prefix_set(zif, &rp);
}

/* Delete IPv6 prefixes removed by the kernel from the RA prefix list */
void rtadv_delete_prefix(struct zebra_if *zif, const struct prefix *p)
{
	struct rtadv_prefix rp;
	struct connected *ifc;

	/*
	 * Another address on the interface may still be in this prefix.  The
	 * link still serves it then, so it stays advertised, and retiring it
	 * would deprecate the addresses hosts formed from it.  The address
	 * being deleted is still on the list at this point.
	 */
	frr_each (if_connected, zif->ifp->connected, ifc) {
		if (CHECK_FLAG(ifc->conf, ZEBRA_IFC_REAL) && prefix_cmp(ifc->address, p) == 0 &&
		    !prefix_same(ifc->address, p))
			return;
	}

	rp.prefix = *((struct prefix_ipv6 *)p);
	apply_mask_ipv6(&rp.prefix);
	rp.AdvPrefixCreate = PREFIX_SRC_AUTO;
	rtadv_prefix_reset(zif, &rp, NULL, true);
}

/*
 * Both the interface's configuration and a sender want to advertise. The
 * interface sends nothing from here on, so a withdrawal burst of its own
 * cannot make progress: it would sit in "show interface" until it expires.
 */
static void rtadv_rests_warn(const struct interface *ifp)
{
	zlog_warn("%s(%s:%u): an IRB or a virtual router has the router advertisements of this link, the interface's own \"ipv6 nd\" configuration rests",
		  ifp->name, ifp->vrf->name, ifp->ifindex);
	rtadv_flush_clear(ifp->info);
}

/*
 * Receive the solicitations on an interface, for its own configuration or
 * for a sender. Both may ask, in any order.
 */
static void rtadv_listen(struct zebra_vrf *zvrf, struct zebra_if *zif)
{
	if (adv_if_add(zvrf, zif->ifp->name))
		return; /* Already added */

	if (if_join_all_router(zvrf->rtadv.sock, zif->ifp)) {
		/*Failed to join on 1st attempt, wait random amount of time between 1 ms 
		 to ICMPV6_JOIN_TIMER_EXP_MS ms*/
		int random_ms = (frr_weak_random() % ICMPV6_JOIN_TIMER_EXP_MS) + 1;
		event_add_timer_msec(zrouter.master, start_icmpv6_join_timer, zif->ifp, random_ms,
				     &zif->icmpv6_join_timer);
	}

	if (adv_if_list_count(&zvrf->rtadv.adv_if) == 1)
		rtadv_event(zvrf, RTADV_START, 0);
}

/* Stop receiving them. The caller knows that nothing needs them any more. */
static void rtadv_unlisten(struct zebra_vrf *zvrf, struct zebra_if *zif)
{
	struct adv_if *adv_if = adv_if_del(zvrf, zif->ifp->name);

	if (adv_if == NULL)
		return; /* Nothing to delete */

	adv_if_free(adv_if);
	event_cancel(&zif->icmpv6_join_timer);
	if_leave_all_router(zvrf->rtadv.sock, zif->ifp);

	if (adv_if_list_count(&zvrf->rtadv.adv_if) == 0)
		rtadv_event(zvrf, RTADV_STOP, 0);
}

static void rtadv_start_interface_events(struct zebra_vrf *zvrf, struct zebra_if *zif)
{
	if (zif->ifp->ifindex == IFINDEX_INTERNAL) {
		if (IS_ZEBRA_DEBUG_EVENT)
			zlog_debug("%s(%s) has not configured an ifindex yet, delaying until we have one",
				   zif->ifp->name, zvrf->vrf->name);
		return;
	}

	rtadv_listen(zvrf, zif);
	rtadv_send_packet(zvrf->rtadv.sock, zif->ifp, RA_ENABLE);
	if (!zif->rtadv.in_wheel) {
		wheel_add_item(zrouter.ra_wheel, zif->ifp);
		zif->rtadv.in_wheel = true;
	}
}

void ipv6_nd_suppress_ra_set(struct interface *ifp,
			     enum ipv6_nd_suppress_ra_status status)
{
	struct zebra_if *zif;
	struct zebra_vrf *zvrf;

	zif = ifp->info;

	zvrf = rtadv_interface_get_zvrf(ifp);

	if (status == RA_SUPPRESS) {
		/* RA is currently enabled */
		if (zif->rtadv.AdvSendAdvertisements) {
			/* Try to delete from the ra wheel */
			wheel_remove_item(zrouter.ra_wheel, ifp);
			zif->rtadv.in_wheel = false;
			rtadv_send_packet(zvrf->rtadv.sock, ifp, RA_SUPPRESS);
			/*
			 * Cleared after the suppress RA, which still carries
			 * prefix options and so can do the deprecating for us.
			 * Nothing further goes out on this interface, so an
			 * in-flight flush cannot make progress from here.
			 */
			rtadv_flush_clear(zif);
			zif->rtadv.AdvSendAdvertisements = 0;
			zif->rtadv.AdvIntervalTimer = 0;

			/* a sender still answers the solicitations */
			if (!zif->ra_sender)
				rtadv_unlisten(zvrf, zif);
		}
	} else {
		if (!zif->rtadv.AdvSendAdvertisements) {
			zif->rtadv.AdvSendAdvertisements = 1;
			zif->rtadv.AdvIntervalTimer = 0;
			if ((zif->rtadv.MaxRtrAdvInterval >= 1000)
			    && zif->rtadv.UseFastRexmit) {
				/*
				 * Enable Fast RA only when RA interval is in
				 * secs and Fast RA retransmit is enabled
				 */
				zif->rtadv.inFastRexmit = 1;
				zif->rtadv.NumFastReXmitsRemain =
					RTADV_NUM_FAST_REXMITS;
			}

			if (rtadv_if_rests(ifp))
				rtadv_rests_warn(ifp);
			rtadv_start_interface_events(zvrf, zif);
		}
	}
}

void ipv6_nd_interval_set(struct interface *ifp, uint32_t interval)
{
	struct zebra_if *zif = ifp->info;
	struct zebra_vrf *zvrf = rtadv_interface_get_zvrf(ifp);
	struct adv_if *adv_if;

	if (zif->rtadv.MaxRtrAdvInterval % 1000) {
		adv_if = adv_msec_if_del(zvrf, ifp->name);
		if (adv_if != NULL)
			adv_if_free(adv_if);
	}

	if (interval % 1000)
		(void)adv_msec_if_add(zvrf, ifp->name);

	zif->rtadv.MaxRtrAdvInterval = interval;
	zif->rtadv.MinRtrAdvInterval = 0.33 * interval;

	if (interval != RTADV_MAX_RTR_ADV_INTERVAL) {
		SET_FLAG(zif->rtadv.ra_configured, VTY_RA_INTERVAL_CONFIGURED);
		zif->rtadv.AdvIntervalTimer = 0;
	} else {
		if (CHECK_FLAG(zif->rtadv.ra_configured, CLIENT_RA_CONFIGURED))
			zif->rtadv.MaxRtrAdvInterval = 10000;

		UNSET_FLAG(zif->rtadv.ra_configured, VTY_RA_INTERVAL_CONFIGURED);
		zif->rtadv.AdvIntervalTimer = zif->rtadv.MaxRtrAdvInterval;
	}
}

/* The bit in ra_configured of a client that asks for RAs: bgpd or vrrpd */
static uint8_t rtadv_client_mark(uint8_t proto)
{
	return proto == ZEBRA_ROUTE_VRRP ? VRRP_RA_CONFIGURED : BGP_RA_CONFIGURED;
}

static struct rtadv_asked *rtadv_asked_by(struct zebra_if *zif, uint8_t mark)
{
	return mark == VRRP_RA_CONFIGURED ? &zif->rtadv.vrrp_asked : &zif->rtadv.bgp_asked;
}

/* The client of that mark asks for RAs on ifp no more. */
static void rtadv_client_stops(struct interface *ifp, uint8_t mark)
{
	struct zebra_if *zif = ifp->info;

	if (!CHECK_FLAG(zif->rtadv.ra_configured, mark))
		return;
	UNSET_FLAG(zif->rtadv.ra_configured, mark);
	if (CHECK_FLAG(zif->rtadv.ra_configured, CLIENT_RA_CONFIGURED))
		return;
	if (!CHECK_FLAG(zif->rtadv.ra_configured, VTY_RA_INTERVAL_CONFIGURED))
		zif->rtadv.MaxRtrAdvInterval = RTADV_MAX_RTR_ADV_INTERVAL;
	if (!CHECK_FLAG(zif->rtadv.ra_configured, VTY_RA_CONFIGURED))
		ipv6_nd_suppress_ra_set(ifp, RA_SUPPRESS);
}

/*
 * End what these sessions of the client of proto and instance asked for, in vrf_id or
 * with VRF_UNKNOWN in every VRF, but for where a graceful restart of keeper keeps its
 * state. NULL: none does. What a later session asked for is its own.
 */
static void rtadv_sessions_end(uint8_t proto, uint16_t instance, struct zebra_gr_sessions said,
			       vrf_id_t vrf_id, const struct zserv *keeper)
{
	uint8_t mark = rtadv_client_mark(proto);
	struct interface *ifp;
	struct vrf *vrf;

	/* zebra ends: rtadv_stop_ra_all() has told the hosts */
	if (rtadv_stopping || zebra_router_in_shutdown())
		return;
	if (proto != ZEBRA_ROUTE_BGP && proto != ZEBRA_ROUTE_VRRP)
		return;

	RB_FOREACH (vrf, vrf_name_head, &vrfs_by_name) {
		if (vrf_id != VRF_UNKNOWN && vrf->vrf_id != vrf_id)
			continue;
		if (keeper && zebra_gr_keeps_vrf_state(keeper, vrf->vrf_id))
			continue;
		FOR_ALL_INTERFACES (vrf, ifp) {
			const struct rtadv_asked *asked;

			if (!ifp->info)
				continue;
			asked = rtadv_asked_by(ifp->info, mark);
			if (asked->instance == instance && asked->session >= said.first &&
			    asked->session <= said.last)
				rtadv_client_stops(ifp, mark);
		}
	}
}

unsigned long zebra_client_end_router_advertisements(struct zserv *client,
						     const struct zebra_client_end *end)
{
	rtadv_sessions_end(end->proto, end->instance, end->said, VRF_UNKNOWN, client);
	return 0;
}

void rtadv_restart_over(uint8_t proto, uint16_t instance, int64_t stale_up_to, vrf_id_t vrf_id)
{
	/* no session of it ended */
	if (stale_up_to == RIB_CUT_NONE)
		return;
	rtadv_sessions_end(proto, instance, (struct zebra_gr_sessions){ .last = stale_up_to },
			   vrf_id, NULL);
}

void rtadv_client_over(struct zserv *client)
{
	rtadv_sessions_end(client->proto, client->instance,
			   (struct zebra_gr_sessions){ .last = client->stale_up_to }, VRF_UNKNOWN,
			   NULL);
}

/*
 * Handle client (BGP, VRRP) message to enable or disable IPv6 RA on an
 * interface. Note that while the client could request RA on an interface on
 * which the operator has not enabled RA, RA won't be disabled upon client
 * request if the operator has explicitly enabled RA, or while another client
 * asks for it. The enable request can also specify a RA interval (in seconds).
 */
static void zebra_interface_radv_set(ZAPI_HANDLER_ARGS, int enable)
{
	struct stream *s;
	ifindex_t ifindex;
	struct interface *ifp;
	struct zebra_if *zif;
	uint32_t ra_interval;
	uint8_t mark = rtadv_client_mark(client->proto);

	s = msg;

	/* Get interface index and RA interval. */
	STREAM_GETL(s, ifindex);
	STREAM_GETL(s, ra_interval);

	if (IS_ZEBRA_DEBUG_EVENT) {
		struct vrf *vrf = zvrf->vrf;

		zlog_debug("%s:%u: IF %u RA %s from client %s, interval %ums",
			   VRF_LOGNAME(vrf), zvrf_id(zvrf), ifindex,
			   enable ? "enable" : "disable",
			   zebra_route_string(client->proto), ra_interval);
	}

	/* Locate interface and check VRF match. */
	ifp = if_lookup_by_index(ifindex, zvrf->vrf->vrf_id);
	if (!ifp) {
		struct vrf *vrf = zvrf->vrf;

		flog_warn(EC_ZEBRA_UNKNOWN_INTERFACE,
			  "%s:%u: IF %u RA %s client %s - interface unknown",
			  VRF_LOGNAME(vrf), zvrf_id(zvrf), ifindex,
			  enable ? "enable" : "disable",
			  zebra_route_string(client->proto));
		return;
	}
	zif = ifp->info;
	if (enable) {
		SET_FLAG(zif->rtadv.ra_configured, mark);
		*rtadv_asked_by(zif, mark) = (struct rtadv_asked){
			.session = zserv_client_number(client),
			.instance = client->instance,
		};
		ipv6_nd_suppress_ra_set(ifp, RA_ENABLE);
		if (ra_interval
		    && (ra_interval * 1000) < (unsigned int) zif->rtadv.MaxRtrAdvInterval
		    && !CHECK_FLAG(zif->rtadv.ra_configured,
				   VTY_RA_INTERVAL_CONFIGURED))
			zif->rtadv.MaxRtrAdvInterval = ra_interval * 1000;
	} else
		rtadv_client_stops(ifp, mark);
stream_failure:
	return;
}

/*
 * send router lifetime value of zero in RAs on this interface since we're
 * ceasing to advertise and want to let our neighbors know.
 * RFC 4861 section 6.2.5
 */
void rtadv_stop_ra(struct interface *ifp, bool if_down_event)
{
	struct zebra_if *zif;
	struct zebra_vrf *zvrf;
	struct adv_if *adv_if = NULL;

	/*Try to delete from ra wheels */
	wheel_remove_item(zrouter.ra_wheel, ifp);

	zif = ifp->info;
	zif->rtadv.in_wheel = false;
	zvrf = rtadv_interface_get_zvrf(ifp);
	adv_if = adv_if_del(zvrf, ifp->name);
	if (adv_if != NULL)
		adv_if_free(adv_if);

	/*Turn off event for ICMPv6 join*/
	event_cancel(&zif->icmpv6_join_timer);

	/*
	 * The device stops by configuration or with zebra, and can still
	 * send: whoever advertises from it says so, once. A sender keeps its
	 * claim, so the interface's own configuration below stays silent.
	 */
	if (zif->ra_sender && !if_down_event)
		rtadv_sender_depart(zif->ra_sender, 1);

	if (if_down_event) {
		/* No further RA can go out, so abandon any in-flight flush. */
		rtadv_flush_clear(zif);
		/* Nothing to do more, return */
		return;
	}

	if (zif->rtadv.AdvSendAdvertisements)
		rtadv_send_packet(zvrf->rtadv.sock, ifp, RA_SUPPRESS);

	/*
	 * Cleared after the send, not before.  The suppress RA is the last
	 * packet this link will see and it still carries prefix options, so it
	 * is the ideal vehicle for a zero-lifetime one.  Clearing first would
	 * have it re-advertise the configured 30-day lifetime and undo the
	 * flush we just performed.
	 */
	rtadv_flush_clear(zif);
}

/*
 * Send router lifetime value of zero in RAs on all interfaces since we're
 * ceasing to advertise globally and want to let all of our neighbors know
 * RFC 4861 section 6.2.5
 *
 * Delete all ipv6 global prefixes added to the router advertisement prefix
 * lists prior to ceasing.
 */
void rtadv_stop_ra_all(void)
{
	struct vrf *vrf;
	struct interface *ifp;
	struct zebra_if *zif;
	struct rtadv_prefix *rprefix;

	rtadv_stopping = true;

	RB_FOREACH (vrf, vrf_name_head, &vrfs_by_name)
		FOR_ALL_INTERFACES (vrf, ifp) {
			zif = ifp->info;

			frr_each_safe (rtadv_prefixes, zif->rtadv.prefixes,
				       rprefix)
				rtadv_prefix_reset(zif, rprefix, rprefix, false);

			rtadv_stop_ra(ifp, false);
		}
}

void zebra_interface_radv_disable(ZAPI_HANDLER_ARGS)
{
	zebra_interface_radv_set(client, hdr, msg, zvrf, 0);
}
void zebra_interface_radv_enable(ZAPI_HANDLER_ARGS)
{
	zebra_interface_radv_set(client, hdr, msg, zvrf, 1);
}

static void show_zvrf_rtadv_adv_if_helper(struct vty *vty,
					  struct adv_if_list_head *adv_if_head)
{
	struct adv_if *node = NULL;

	if (!adv_if_is_empty_internal(adv_if_head)) {
		frr_each (adv_if_list, adv_if_head, node) {
			vty_out(vty, "    %s\n", node->name);
		}
	}

	vty_out(vty, "\n");
}

static void show_zvrf_rtadv_helper(struct vty *vty, struct zebra_vrf *zvrf)
{
	vty_out(vty, "VRF: %s\n", zvrf_name(zvrf));
	vty_out(vty, "  Interfaces:\n");
	show_zvrf_rtadv_adv_if_helper(vty, &zvrf->rtadv.adv_if);

	vty_out(vty, "  Interfaces(msec):\n");
	show_zvrf_rtadv_adv_if_helper(vty, &zvrf->rtadv.adv_msec_if);
}

DEFPY(show_ipv6_nd_ra_if, show_ipv6_nd_ra_if_cmd,
      "show ipv6 nd ra-interfaces",
      SHOW_STR IP6_STR
      "Neighbor discovery\n"
      "Route Advertisement Interfaces\n")
{
	/* The default VRF handles rtadv for all interfaces */
	show_zvrf_rtadv_helper(vty, vrf_info_lookup(VRF_DEFAULT));

	return CMD_SUCCESS;
}

static struct rtadv_rdnss *rtadv_rdnss_new(void)
{
	return XCALLOC(MTYPE_RTADV_RDNSS, sizeof(struct rtadv_rdnss));
}

static void rtadv_rdnss_free(struct rtadv_rdnss *rdnss)
{
	XFREE(MTYPE_RTADV_RDNSS, rdnss);
}

struct rtadv_rdnss *rtadv_rdnss_set(struct zebra_if *zif,
				    struct rtadv_rdnss *rdnss)
{
	struct rtadv_rdnss *p;

	p = rtadv_rdnss_new();
	memcpy(p, rdnss, sizeof(struct rtadv_rdnss));
	listnode_add(zif->rtadv.AdvRDNSSList, p);

	return p;
}

void rtadv_rdnss_reset(struct zebra_if *zif, struct rtadv_rdnss *p)
{
	listnode_delete(zif->rtadv.AdvRDNSSList, p);
	rtadv_rdnss_free(p);
}

static struct rtadv_dnssl *rtadv_dnssl_new(void)
{
	return XCALLOC(MTYPE_RTADV_DNSSL, sizeof(struct rtadv_dnssl));
}

static void rtadv_dnssl_free(struct rtadv_dnssl *dnssl)
{
	XFREE(MTYPE_RTADV_DNSSL, dnssl);
}

struct rtadv_dnssl *rtadv_dnssl_set(struct zebra_if *zif,
				    struct rtadv_dnssl *dnssl)
{
	struct rtadv_dnssl *p;

	p = rtadv_dnssl_new();
	memcpy(p, dnssl, sizeof(struct rtadv_dnssl));
	listnode_add(zif->rtadv.AdvDNSSLList, p);

	return p;
}

void rtadv_dnssl_reset(struct zebra_if *zif, struct rtadv_dnssl *p)
{
	listnode_delete(zif->rtadv.AdvDNSSLList, p);
	rtadv_dnssl_free(p);
}

/*
 * Convert dotted domain name (with or without trailing root zone dot) to
 * sequence of length-prefixed labels, as described in [RFC1035 3.1]. Write up
 * to strlen(in) + 2 octets to out.
 *
 * Returns the number of octets written to out or -1 if in does not constitute
 * a valid domain name.
 */
int rtadv_dnssl_encode(uint8_t *out, const char *in)
{
	const char *label_start, *label_end;
	size_t outp;

	outp = 0;
	label_start = in;

	while (*label_start) {
		size_t label_len;

		label_end = strchr(label_start, '.');
		if (label_end == NULL)
			label_end = label_start + strlen(label_start);

		label_len = label_end - label_start;
		if (label_len >= 64)
			return -1; /* labels must be 63 octets or less */

		out[outp++] = (uint8_t)label_len;
		memcpy(out + outp, label_start, label_len);
		outp += label_len;
		label_start += label_len;
		if (*label_start == '.')
			label_start++;
	}

	out[outp++] = '\0';
	return outp;
}

struct pref64_adv *rtadv_pref64_set(struct zebra_if *zif, struct prefix_ipv6 *p, uint32_t lifetime)
{
	struct pref64_adv *item, dummy = {};

	prefix_copy(&dummy.p, p);
	apply_mask_ipv6(&dummy.p);

	item = pref64_advs_find(zif->rtadv.pref64_advs, &dummy);
	if (!item) {
		item = XCALLOC(MTYPE_RTADV_PREF64, sizeof(*item));
		prefix_copy(&item->p, &dummy.p);

		pref64_advs_add(zif->rtadv.pref64_advs, item);
	}

	item->lifetime = lifetime;
	return item;
}

static void rtadv_pref64_free(struct pref64_adv *item)
{
	XFREE(MTYPE_RTADV_PREF64, item);
}

void rtadv_pref64_update(struct zebra_if *zif, struct pref64_adv *item, uint32_t lifetime)
{
	item->lifetime = lifetime;
}

void rtadv_pref64_reset(struct zebra_if *zif, struct pref64_adv *item)
{
	pref64_advs_del(zif->rtadv.pref64_advs, item);
	rtadv_pref64_free(item);
}

/* Dump interface ND information to vty. */
static int nd_dump_vty(struct vty *vty, json_object *json_if, struct interface *ifp)
{
	struct zebra_if *zif;
	struct rtadvconf *rtadv;
	int interval;
	uint8_t fidx;

	zif = (struct zebra_if *)ifp->info;
	rtadv = &zif->rtadv;

	if (zif->ra_sender) {
		if (json_if)
			json_object_string_addf(json_if, "ndRouterAdvertisementsOfIrbFrom", "%pI6",
						&zif->ra_sender->src);
		else
			vty_out(vty,
				"  ND router advertisements are sent for an IRB or a virtual router, from %pI6. The interface's own settings rest.\n",
				&zif->ra_sender->src);
	} else if (!json_if && rtadv_if_rests(ifp)) {
		/* with settings of its own, what follows reads as if it advertised */
		vty_out(vty, "  ND router advertisements of this link are an IRB's.%s\n",
			rtadv->AdvSendAdvertisements ? " The interface's own settings rest." : "");
	}
	if (json_if && rtadv_if_rests(ifp))
		json_object_boolean_true_add(json_if, "ndRouterAdvertisementsOfIrb");

	if (!json_if && rtadv->AdvSendAdvertisements) {
		vty_out(vty,
			"  ND advertised reachable time is %d milliseconds\n",
			rtadv->AdvReachableTime);
		vty_out(vty,
			"  ND advertised retransmit interval is %u milliseconds\n",
			rtadv->AdvRetransTimer);
		vty_out(vty, "  ND advertised hop-count limit is %d hops\n",
			rtadv->AdvCurHopLimit);
		vty_out(vty, "  ND router solicit rcvd: %d\n", zif->rs_rcvd);
		vty_out(vty, "  ND router advertisements sent: %d rcvd: %d\n",
			zif->ra_sent, zif->ra_rcvd);
		interval = rtadv->MaxRtrAdvInterval;
		if (interval % 1000)
			vty_out(vty,
				"  ND router advertisements are sent every %d milliseconds\n",
				interval);
		else
			vty_out(vty,
				"  ND router advertisements are sent every %d seconds\n",
				interval / 1000);
		if (!rtadv->UseFastRexmit)
			vty_out(vty,
				"  ND router advertisements do not use fast retransmit\n");

		if (rtadv->AdvDefaultLifetime != -1)
			vty_out(vty,
				"  ND router advertisements live for %d seconds\n",
				rtadv->AdvDefaultLifetime);
		else
			vty_out(vty,
				"  ND router advertisements lifetime tracks ra-interval\n");
		if (rtadv->AdvPrefixLifetimeSet)
			vty_out(vty,
				"  ND derived prefixes advertised with valid %u preferred %u seconds\n",
				rtadv->AdvPrefixValidLifetime, rtadv->AdvPrefixPreferredLifetime);
		vty_out(vty,
			"  ND router advertisement default router preference is %s\n",
			rtadv_pref_strs[rtadv->DefaultPreference]);
		if (rtadv->AdvManagedFlag)
			vty_out(vty,
				"  Hosts use DHCP to obtain routable addresses.\n");
		else
			vty_out(vty,
				"  Hosts use stateless autoconfig for addresses.\n");
		if (rtadv->AdvHomeAgentFlag) {
			vty_out(vty,
				"  ND router advertisements with Home Agent flag bit set.\n");
			if (rtadv->HomeAgentLifetime != -1)
				vty_out(vty,
					"  Home Agent lifetime is %u seconds\n",
					rtadv->HomeAgentLifetime);
			else
				vty_out(vty,
					"  Home Agent lifetime tracks ra-lifetime\n");
			vty_out(vty, "  Home Agent preference is %u\n",
				rtadv->HomeAgentPreference);
		}
		if (rtadv->AdvIntervalOption)
			vty_out(vty,
				"  ND router advertisements with Adv. Interval option.\n");
	}

	/*
	 * Without this, the configured lifetimes shown above would contradict
	 * what is actually on the wire while a flush is in flight.
	 */
	if (!json_if)
		for (fidx = 0; fidx < rtadv->flush_count; fidx++)
			vty_out(vty,
				"  ND flushing %pFX with valid %u preferred %u, %u RA(s) left\n",
				(const struct prefix *)&rtadv->flush[fidx].prefix,
				rtadv->flush[fidx].AdvValidLifetime,
				rtadv->flush[fidx].AdvPreferredLifetime,
				rtadv->flush[fidx].remaining);

	if (json_if && rtadv->AdvSendAdvertisements) {
		json_object_int_add(json_if, "ndAdvertisedReachableTimeMsecs",
				    rtadv->AdvReachableTime);
		json_object_int_add(json_if, "ndAdvertisedRetransmitIntervalMsecs",
				    rtadv->AdvRetransTimer);
		json_object_int_add(json_if, "ndAdvertisedHopCountLimitHops", rtadv->AdvCurHopLimit);
		json_object_int_add(json_if, "ndRouterSolicitsRcvd", zif->rs_rcvd);
		json_object_int_add(json_if, "ndRouterAdvertisementsSent", zif->ra_sent);
		json_object_int_add(json_if, "ndRouterAdvertisementsRcvd", zif->ra_rcvd);

		interval = rtadv->MaxRtrAdvInterval;
		if (interval % 1000)
			json_object_int_add(json_if, "ndRouterAdvertisementsIntervalMsecs",
					    interval);
		else
			json_object_int_add(json_if, "ndRouterAdvertisementsIntervalSecs",
					    interval / 1000);

		json_object_boolean_add(json_if, "ndRouterAdvertisementsDoNotUseFastRetransmit",
					!rtadv->UseFastRexmit);

		if (rtadv->AdvDefaultLifetime != -1)
			json_object_int_add(json_if, "ndRouterAdvertisementsLiveForSecs",
					    rtadv->AdvDefaultLifetime);
		else
			json_object_boolean_add(json_if,
						"ndRouterAdvertisementsLifetimeTracksRaInterval",
						true);

		if (rtadv->AdvPrefixLifetimeSet) {
			json_object_int_add(json_if, "ndDerivedPrefixValidLifetimeSecs",
					    rtadv->AdvPrefixValidLifetime);
			json_object_int_add(json_if, "ndDerivedPrefixPreferredLifetimeSecs",
					    rtadv->AdvPrefixPreferredLifetime);
		}

		json_object_string_add(json_if, "ndRouterAdvertisementDefaultRouterPreference",
				       rtadv_pref_strs[rtadv->DefaultPreference]);

		if (rtadv->AdvManagedFlag)
			json_object_boolean_add(json_if, "hostsUseDhcpToObtainRoutableAddresses",
						true);
		else
			json_object_boolean_add(json_if, "hostsUseStatelessAutoconfigForAddresses",
						true);

		if (rtadv->AdvHomeAgentFlag) {
			json_object_boolean_add(json_if,
						"ndRouterAdvertisementsWithHomeAgentFlagBit", true);
			if (rtadv->HomeAgentLifetime != -1)
				json_object_int_add(json_if, "homeAgentLifetimeSecs",
						    rtadv->HomeAgentLifetime);
			else
				json_object_boolean_add(json_if,
							"homeAgentLifetimeTracksRaLifetime", true);

			json_object_int_add(json_if, "homeAgentPreference",
					    rtadv->HomeAgentLifetime);
		}
		if (rtadv->AdvIntervalOption)
			json_object_boolean_add(json_if,
						"ndRouterAdvertisementsWithAdvIntervalOption", true);
	}

	if (json_if && rtadv->flush_count) {
		json_object *json_flushes;

		json_flushes = json_object_new_array();
		json_object_object_add(json_if, "ndFlush", json_flushes);

		for (fidx = 0; fidx < rtadv->flush_count; fidx++) {
			json_object *json_flush = json_object_new_object();
			char buf[PREFIX_STRLEN];

			prefix2str(&rtadv->flush[fidx].prefix, buf, sizeof(buf));
			json_object_string_add(json_flush, "prefix", buf);
			json_object_int_add(json_flush, "validLifetime",
					    rtadv->flush[fidx].AdvValidLifetime);
			json_object_int_add(json_flush, "preferredLifetime",
					    rtadv->flush[fidx].AdvPreferredLifetime);
			json_object_int_add(json_flush, "raRemaining",
					    rtadv->flush[fidx].remaining);
			json_object_array_add(json_flushes, json_flush);
		}
	}

	return 0;
}

static void rtadv_event(struct zebra_vrf *zvrf, enum rtadv_event event, int val)
{
	struct rtadv *rtadv;

	if (IS_ZEBRA_DEBUG_EVENT) {
		struct vrf *vrf = zvrf->vrf;

		zlog_debug("%s(%s) with event: %d and val: %d", __func__,
			   VRF_LOGNAME(vrf), event, val);
	}

	rtadv = &zvrf->rtadv;

	switch (event) {
	case RTADV_START:
		event_add_read(zrouter.master, rtadv_read, zvrf, rtadv->sock,
			       &rtadv->ra_read);

		break;
	case RTADV_STOP:
		event_cancel(&rtadv->ra_timer);
		event_cancel(&rtadv->ra_read);
		break;
	case RTADV_TIMER:
		event_add_timer(zrouter.master, rtadv_timer, zvrf, val,
				&rtadv->ra_timer);
		break;
	case RTADV_TIMER_MSEC:
		event_add_timer_msec(zrouter.master, rtadv_timer, zvrf, val,
				     &rtadv->ra_timer);
		break;
	case RTADV_READ:
		event_add_read(zrouter.master, rtadv_read, zvrf, rtadv->sock,
			       &rtadv->ra_read);
		break;
	default:
		break;
	}
	return;
}

void rtadv_if_up(struct zebra_if *zif)
{
	struct zebra_vrf *zvrf = rtadv_interface_get_zvrf(zif->ifp);

	/* Enable fast tx of RA if enabled && RA interval is not in msecs */
	if (zif->rtadv.AdvSendAdvertisements &&
	    (zif->rtadv.MaxRtrAdvInterval >= 1000) &&
	    zif->rtadv.UseFastRexmit) {
		zif->rtadv.inFastRexmit = 1;
		zif->rtadv.NumFastReXmitsRemain = RTADV_NUM_FAST_REXMITS;
	}

	/*
	 * startup the state machine, if it hasn't been already
	 * due to a delayed ifindex on startup ordering
	 */
	if (zif->rtadv.AdvSendAdvertisements)
		rtadv_start_interface_events(zvrf, zif);
	else if (zif->ra_sender)
		rtadv_listen(zvrf, zif); /* the way down forgot it, the claim stayed */
}

static void rtadv_rdnss_del(void *rdnss)
{
	rtadv_rdnss_free(rdnss);
}

static void rtadv_dnssl_del(void *dnssl)
{
	rtadv_dnssl_free(dnssl);
}

void rtadv_conf_init(struct rtadvconf *rtadv)
{
	/* Set default router advertise values. */
	rtadv->AdvSendAdvertisements = 0;
	rtadv->MaxRtrAdvInterval = RTADV_MAX_RTR_ADV_INTERVAL;
	rtadv->MinRtrAdvInterval = RTADV_MIN_RTR_ADV_INTERVAL;
	rtadv->AdvIntervalTimer = 0;
	rtadv->AdvManagedFlag = 0;
	rtadv->AdvOtherConfigFlag = 0;
	rtadv->AdvHomeAgentFlag = 0;
	rtadv->AdvLinkMTU = 0;
	rtadv->AdvReachableTime = 0;
	rtadv->AdvRetransTimer = 0;
	rtadv->AdvCurHopLimit = RTADV_DEFAULT_HOPLIMIT;
	memset(&rtadv->lastadvcurhoplimit, 0,
	       sizeof(rtadv->lastadvcurhoplimit));
	memset(&rtadv->lastadvmanagedflag, 0,
	       sizeof(rtadv->lastadvmanagedflag));
	memset(&rtadv->lastadvotherconfigflag, 0,
	       sizeof(rtadv->lastadvotherconfigflag));
	memset(&rtadv->lastadvreachabletime, 0,
	       sizeof(rtadv->lastadvreachabletime));
	memset(&rtadv->lastadvretranstimer, 0,
	       sizeof(rtadv->lastadvretranstimer));
	rtadv->AdvDefaultLifetime = -1; /* derive from MaxRtrAdvInterval */
	rtadv->HomeAgentPreference = 0;
	rtadv->HomeAgentLifetime = -1; /* derive from AdvDefaultLifetime */
	rtadv->AdvIntervalOption = 0;
	rtadv->UseFastRexmit = true;
	rtadv->DefaultPreference = RTADV_PREF_MEDIUM;
	rtadv->AdvPrefixLifetimeSet = false;
	rtadv->AdvPrefixValidLifetime = RTADV_VALID_LIFETIME;
	rtadv->AdvPrefixPreferredLifetime = RTADV_PREFERRED_LIFETIME;

	rtadv_prefixes_init(rtadv->prefixes);

	rtadv->AdvRDNSSList = list_new();
	rtadv->AdvRDNSSList->del = rtadv_rdnss_del;
	rtadv->AdvDNSSLList = list_new();
	rtadv->AdvDNSSLList->del = rtadv_dnssl_del;
	rtadv->AdvRoutes = NULL;
}

void rtadv_conf_fini(struct rtadvconf *rtadv)
{
	struct rtadv_prefix *rp;
	struct pref64_adv *pref64_adv;

	while ((rp = rtadv_prefixes_pop(rtadv->prefixes)))
		rtadv_prefix_free(rp);

	while ((pref64_adv = pref64_advs_pop(rtadv->pref64_advs)))
		rtadv_pref64_free(pref64_adv);

	list_delete(&rtadv->AdvRDNSSList);
	list_delete(&rtadv->AdvDNSSLList);
	darr_free(rtadv->AdvRoutes);
}

void rtadv_conf_add_prefix(struct rtadvconf *conf, const struct rtadv_prefix *rp)
{
	struct prefix_ipv6 p = rp->prefix;
	struct rtadv_prefix *rprefix;

	apply_mask_ipv6(&p);
	rprefix = rtadv_prefix_get(conf->prefixes, &p);
	rprefix->AdvPrefixCreate = PREFIX_SRC_MANUAL;
	rprefix->AdvOnLinkFlag = rp->AdvOnLinkFlag;
	rprefix->AdvAutonomousFlag = rp->AdvAutonomousFlag;
	rprefix->AdvRouterAddressFlag = rp->AdvRouterAddressFlag;
	rprefix->AdvValidLifetime = rp->AdvValidLifetime;
	rprefix->AdvPreferredLifetime = rp->AdvPreferredLifetime;
	rprefix->AdvLifetimeSet = true;
}

void rtadv_conf_add_rdnss(struct rtadvconf *conf, const struct rtadv_rdnss *rdnss)
{
	struct rtadv_rdnss *p = rtadv_rdnss_new();

	*p = *rdnss;
	listnode_add(conf->AdvRDNSSList, p);
}

bool rtadv_conf_add_dnssl(struct rtadvconf *conf, const char *name, bool lifetime_set,
			  uint32_t lifetime)
{
	struct rtadv_dnssl dnssl = {}, *p;
	int len;

	if (strlcpy(dnssl.name, name, sizeof(dnssl.name)) >= sizeof(dnssl.name))
		return false;
	len = rtadv_dnssl_encode(dnssl.encoded_name, dnssl.name);
	if (len < 0)
		return false;
	dnssl.encoded_len = len;
	dnssl.lifetime = lifetime;
	dnssl.lifetime_set = lifetime_set;

	p = rtadv_dnssl_new();
	*p = dnssl;
	listnode_add(conf->AdvDNSSLList, p);
	return true;
}

/* The same search domain: DNS names compare without case (RFC 4343). */
static bool rtadv_dnssl_same(const uint8_t *a, size_t alen, const uint8_t *b, size_t blen)
{
	if (alen != blen)
		return false;
	/* a length octet is below 64 and has no other case */
	for (size_t i = 0; i < alen; i++) {
		if (tolower(a[i]) != tolower(b[i]))
			return false;
	}
	return true;
}

/* The Router Lifetime the advertisements of conf carry. */
static uint16_t rtadv_conf_router_lifetime(const struct rtadvconf *conf)
{
	if (conf->AdvDefaultLifetime != -1)
		return conf->AdvDefaultLifetime;
	return MAX(1, 0.003 * conf->MaxRtrAdvInterval);
}

/*
 * What conf says about something hosts hold: 1 it advertises it, 0 it
 * advertises it with lifetime 0, -1 it does not name it.
 */
static int rtadv_conf_holds(const struct rtadvconf *conf, const struct rtadv_held *held)
{
	struct rtadv_prefix ref = {};
	const struct rtadv_prefix *rprefix;
	const struct rtadv_route *route;
	struct rtadv_rdnss *rdnss;
	struct rtadv_dnssl *dnssl;
	struct listnode *node;

	switch (held->kind) {
	case RTADV_HELD_ROUTER:
		return rtadv_conf_router_lifetime(conf) ? 1 : 0;
	case RTADV_HELD_ROUTE:
		darr_foreach_p (conf->AdvRoutes, route) {
			if (route->prefix.prefixlen == held->prefixlen &&
			    IPV6_ADDR_SAME(&route->prefix.prefix, &held->addr))
				return !route->lifetime_set || route->lifetime;
		}
		return -1;
	case RTADV_HELD_PREFIX_ONLINK:
	case RTADV_HELD_PREFIX_AUTO:
		ref.prefix.family = AF_INET6;
		ref.prefix.prefixlen = held->prefixlen;
		ref.prefix.prefix = held->addr;
		rprefix = rtadv_prefixes_const_find(conf->prefixes, &ref);
		if (!rprefix ||
		    !(held->kind == RTADV_HELD_PREFIX_ONLINK ? rprefix->AdvOnLinkFlag
							     : rprefix->AdvAutonomousFlag))
			return -1;
		return rprefix->AdvValidLifetime ? 1 : 0;
	case RTADV_HELD_RDNSS:
		for (ALL_LIST_ELEMENTS_RO(conf->AdvRDNSSList, node, rdnss)) {
			if (IPV6_ADDR_SAME(&rdnss->addr, &held->addr))
				return !rdnss->lifetime_set || rdnss->lifetime;
		}
		return -1;
	case RTADV_HELD_DNSSL:
		for (ALL_LIST_ELEMENTS_RO(conf->AdvDNSSLList, node, dnssl)) {
			if (rtadv_dnssl_same(dnssl->encoded_name, dnssl->encoded_len,
					     held->encoded_name, held->encoded_len))
				return !dnssl->lifetime_set || dnssl->lifetime;
		}
		return -1;
	}
	return -1;
}

void rtadv_if_init(struct zebra_if *zif)
{
	rtadv_conf_init(&zif->rtadv);
}

void rtadv_if_fini(struct zebra_if *zif)
{
	struct rtadv_sender *sender = zif->ra_sender;

	/* The claim ends with the interface: its sender has no device again. */
	if (sender) {
		event_cancel(&sender->t_send);
		sender->ifp = NULL;
		zif->ra_sender = NULL;
	}

	/*
	 * Must come first: the flush timer holds this interface as its argument
	 * and rtadv_if_fini() runs from the interface-delete hook, just before
	 * the interface is freed.
	 */
	rtadv_flush_clear(zif);

	rtadv_conf_fini(&zif->rtadv);
}

/*
 * Senders: a router advertised from a device its owner claimed, see struct
 * rtadv_sender.
 */

/* RFC 4861 10: MAX_INITIAL_RTR_ADVERTISEMENTS and their longest interval. */
#define RTADV_MAX_INITIAL_RTR_ADVERTS	      3
#define RTADV_MAX_INITIAL_RTR_ADVERT_INTERVAL 16000
/* RFC 4861 10: MAX_RA_DELAY_TIME */
#define RTADV_MAX_RA_DELAY_TIME 500

/*
 * Whether two entries are the same thing to a host. Each kind is named by
 * its own part of the entry, see struct rtadv_held.
 */
static bool rtadv_held_same(const struct rtadv_held *a, const struct rtadv_held *b)
{
	if (a->kind != b->kind)
		return false;
	switch (a->kind) {
	case RTADV_HELD_ROUTER:
		/* a router is one default route */
		return true;
	case RTADV_HELD_ROUTE:
	case RTADV_HELD_PREFIX_ONLINK:
	case RTADV_HELD_PREFIX_AUTO:
		return a->prefixlen == b->prefixlen && IPV6_ADDR_SAME(&a->addr, &b->addr);
	case RTADV_HELD_RDNSS:
		return IPV6_ADDR_SAME(&a->addr, &b->addr);
	case RTADV_HELD_DNSSL:
		return rtadv_dnssl_same(a->encoded_name, a->encoded_len, b->encoded_name,
					b->encoded_len);
	}
	return false;
}

/* The one entry of holds for what key names, made from key if hosts held none. */
static struct rtadv_held *rtadv_holding_get(struct rtadv_holding *holds,
					    const struct rtadv_held *key)
{
	struct rtadv_held *held;

	darr_foreach_p (holds->held, held) {
		if (rtadv_held_same(held, key))
			return held;
	}
	held = darr_append(holds->held);
	*held = *key;
	held->due = held->in_packet = held->told = false;
	return held;
}

static bool rtadv_holding_is(const struct rtadv_holding *holds, ifindex_t link,
			     const struct in6_addr *src)
{
	return holds->link == link && IPV6_ADDR_SAME(&holds->src, src);
}

/*
 * The devices the hosts of holds hear: the one they last heard the router
 * through, then the link's own. Returns the one after *at (start with
 * NULL) that looks able to send, NULL: no more.
 */
static struct interface *rtadv_holding_device(const struct rtadv_holding *holds,
					      const struct interface *at)
{
	const ifindex_t through[] = { holds->ifindex, holds->link };
	struct interface *ifp;
	uint i = 0;

	if (at)
		i = at->ifindex == holds->ifindex ? 1 : array_size(through);
	for (; i < array_size(through); i++) {
		if (i && through[i] == through[0])
			continue;
		ifp = if_lookup_by_index_per_ns(zebra_ns_get(), through[i]);
		if (ifp && ifp->info && if_is_operative(ifp))
			return ifp;
	}
	return NULL;
}

/*
 * One packet of a final advertisement of the router of holds [RFC 4861
 * 6.2.5]: its default route ends, and what else is due, as far as it fits.
 * It teaches hosts nothing: no numbers and no link-layer address, the two
 * flags as they last heard them, and nothing of any configuration, which
 * may be that of another router by now.
 */
static bool rtadv_send_final(int sock, struct interface *ifp, struct rtadv_holding *holds)
{
	uint8_t buf[RTADV_MSG_SIZE] = { 0 };
	struct nd_router_advert *rtadv = (struct nd_router_advert *)buf;
	size_t max_len = MIN(ifp->mtu6 - 40, sizeof(buf));
	size_t len = sizeof(*rtadv);

	rtadv->nd_ra_type = ND_ROUTER_ADVERT;
	rtadv->nd_ra_flags_reserved = holds->flags;
	len += rtadv_put_due(buf + len, max_len - len, holds->held, NULL);

	return rtadv_tx(sock, ifp, &holds->src, NULL, buf, len);
}

/*
 * Say goodbye for the router of holds: times final advertisements, each as
 * many packets as it takes to end everything in holds that is marked due.
 * They go out through a device the hosts hear, from the router's address,
 * whether that device has the address or not. The first device that
 * carries one whole does: zebra may not have heard yet that a device went
 * down. They are not paced: the device or the address may be gone a moment
 * later. Returns whether one advertisement went out whole, and in packets
 * how many packets went out.
 */
static bool rtadv_holding_tell(struct rtadv_holding *holds, uint times, uint *packets)
{
	struct interface *ifp = NULL;
	struct rtadv_held *held;
	bool whole = false;
	bool sent;
	uint left, told;
	int sock;

	*packets = 0;
	while (!whole && (ifp = rtadv_holding_device(holds, ifp))) {
		sock = rtadv_retract_socket(ifp);
		if (sock < 0)
			continue;

		for (uint i = 0; i < times; i++) {
			left = 0;
			darr_foreach_p (holds->held, held) {
				held->told = false;
				left += held->due;
			}
			do {
				sent = rtadv_send_final(sock, ifp, holds);
				told = rtadv_held_packet_done(holds->held, sent);
				*packets += sent;
				left -= told;
			} while (told && left);
			if (left)
				break;
			whole = true;
		}
		close(sock);
	}
	return whole;
}

void rtadv_sender_init(struct rtadv_sender *sender)
{
	memset(sender, 0, sizeof(*sender));
	rtadv_conf_init(&sender->conf);
	sender->conf.AdvSendAdvertisements = 1;
	*darr_append(rtadv_senders) = sender;
}

/*
 * Who advertises on link changed: the own configuration of its interface
 * and of the macvlans on it rests from now, which is logged, or is its own
 * again and advertises without delay.
 */
static void rtadv_link_rests_changed(ifindex_t link)
{
	struct interface *ifp;
	struct zebra_if *zif;
	struct vrf *vrf;

	if (!link)
		return;
	RB_FOREACH (vrf, vrf_name_head, &vrfs_by_name) {
		FOR_ALL_INTERFACES (vrf, ifp) {
			zif = ifp->info;
			if (!zif || !zif->rtadv.AdvSendAdvertisements ||
			    !rtadv_if_on_link(ifp, link))
				continue;
			if (rtadv_if_rests(ifp))
				rtadv_rests_warn(ifp);
			else
				zif->rtadv.AdvIntervalTimer = 0;
		}
	}
}

void rtadv_sender_bind(struct rtadv_sender *sender, ifindex_t link)
{
	ifindex_t old = sender->link;

	if (old == link)
		return;
	sender->link = link;
	rtadv_link_rests_changed(old);
	rtadv_link_rests_changed(link);
}

void rtadv_if_gone(const struct interface *ifp)
{
	struct rtadv_sender **at;
	struct rtadv_sender *sender;

	darr_foreach_p (rtadv_senders, at) {
		sender = *at;
		/* the hosts of a link that is gone hear nobody: nothing is owed them */
		if (sender->holds.link == ifp->ifindex) {
			darr_free(sender->holds.held);
			sender->holds.link = 0;
			sender->recorded = false;
		}
		if (sender->link == ifp->ifindex)
			sender->link = 0;
	}
}

/* Hosts hold it, and the configuration no longer teaches it to them. */
static bool rtadv_sender_owes(const struct rtadv_sender *sender, const struct rtadv_held *held)
{
	return held->remaining && rtadv_conf_holds(&sender->conf, held) != 1;
}

/* The advertisements that taught hosts these are no more: they are to drop them. */
static void rtadv_sender_mark(struct rtadv_sender *sender)
{
	struct rtadv_held *held;

	darr_foreach_p (sender->holds.held, held) {
		if (!held->remaining && rtadv_conf_holds(&sender->conf, held) != 1)
			held->remaining = RTADV_MAX_FINAL_RTR_ADVERTS;
	}
}

/* An advertisement taught hosts what key names: they hold it now. */
static void rtadv_sender_taught(struct rtadv_sender *sender, const struct rtadv_held *key)
{
	if (rtadv_conf_holds(&sender->conf, key) == 1)
		rtadv_holding_get(&sender->holds, key)->remaining = 0;
}

/*
 * An advertisement with what the configuration has went out: hosts hold
 * all of it that has a lifetime.
 */
static void rtadv_sender_record(struct rtadv_sender *sender)
{
	const struct rtadvconf *conf = &sender->conf;
	const struct rtadv_prefix *rprefix;
	const struct rtadv_route *route;
	struct rtadv_rdnss *rdnss;
	struct rtadv_dnssl *dnssl;
	struct listnode *node;
	struct rtadv_held key = {};

	if (sender->recorded)
		return;
	sender->recorded = true;
	sender->holds.flags = (conf->AdvManagedFlag ? ND_RA_FLAG_MANAGED : 0) |
			      (conf->AdvOtherConfigFlag ? ND_RA_FLAG_OTHER : 0);

	key.kind = RTADV_HELD_ROUTER;
	rtadv_sender_taught(sender, &key);

	frr_each (rtadv_prefixes_const, conf->prefixes, rprefix) {
		key.prefixlen = rprefix->prefix.prefixlen;
		key.addr = rprefix->prefix.prefix;
		key.kind = RTADV_HELD_PREFIX_ONLINK;
		rtadv_sender_taught(sender, &key);
		key.kind = RTADV_HELD_PREFIX_AUTO;
		rtadv_sender_taught(sender, &key);
	}

	key.kind = RTADV_HELD_ROUTE;
	darr_foreach_p (conf->AdvRoutes, route) {
		key.prefixlen = route->prefix.prefixlen;
		key.addr = route->prefix.prefix;
		rtadv_sender_taught(sender, &key);
	}

	key.kind = RTADV_HELD_RDNSS;
	key.prefixlen = 0;
	for (ALL_LIST_ELEMENTS_RO(conf->AdvRDNSSList, node, rdnss)) {
		key.addr = rdnss->addr;
		rtadv_sender_taught(sender, &key);
	}

	key.kind = RTADV_HELD_DNSSL;
	memset(&key.addr, 0, sizeof(key.addr));
	for (ALL_LIST_ELEMENTS_RO(conf->AdvDNSSLList, node, dnssl)) {
		memcpy(key.encoded_name, dnssl->encoded_name, dnssl->encoded_len);
		key.encoded_len = dnssl->encoded_len;
		rtadv_sender_taught(sender, &key);
	}
}

uint rtadv_sender_pending(const struct rtadv_sender *sender)
{
	const struct rtadv_held *held;
	uint pending = 0;

	darr_foreach_p (sender->holds.held, held) {
		if (rtadv_sender_owes(sender, held))
			pending++;
	}
	return pending;
}

static void rtadv_sender_multicast_soon(struct rtadv_sender *sender, uint32_t wait);

void rtadv_sender_set_conf(struct rtadv_sender *sender, struct rtadvconf *conf)
{
	rtadv_conf_fini(&sender->conf);
	sender->conf = *conf;
	sender->recorded = false;
	rtadv_sender_mark(sender);

	if (sender->ifp && !sender->departed)
		rtadv_sender_multicast_soon(sender, 0);
}

/*
 * The packets of the claimed router with part: to dst or to all nodes. Returns
 * whether all of them went out, and in any whether one did.
 */
static bool rtadv_sender_tx(struct rtadv_sender *sender, int sock, const struct in6_addr *dst,
			    enum rtadv_part part, bool *any)
{
	uint packets;
	bool whole;

	whole = rtadv_send(sock, sender->ifp, &sender->conf, &sender->src, dst, RA_ENABLE, NULL,
			   &sender->holds, part, &packets);
	sender->sent += packets;
	if (packets)
		sender->last_sent = time(NULL);
	*any = packets != 0;
	return whole;
}

/*
 * The advertisement to all nodes of a turn. Its first packets have what the
 * configuration has, in every turn: nothing hosts are to keep waits for
 * what they are to drop. That follows behind it as far as it fits and in
 * packets of its own for the rest, in the same turn: an advertisement is
 * as many packets as its options take [RFC 4861 6.2.3]. What a packet that
 * went out told hosts to drop is counted, and forgotten once
 * RTADV_MAX_FINAL_RTR_ADVERTS turns said so. Turns are
 * MIN_DELAY_BETWEEN_RAS apart at least, see rtadv_sender_multicast_soon().
 */
static void rtadv_sender_multicast(struct rtadv_sender *sender)
{
	struct zebra_vrf *zvrf = rtadv_interface_get_zvrf(sender->ifp);
	enum rtadv_part part = RTADV_PART_ALL;
	struct rtadv_held *held;
	bool taught = false;
	bool sent, any;
	uint left = 0;
	uint told;

	if (!zvrf || zvrf->rtadv.sock < 0 || !if_is_operative(sender->ifp))
		return;

	darr_foreach_p (sender->holds.held, held) {
		held->told = false;
		held->due = rtadv_sender_owes(sender, held);
		left += held->due;
	}

	for (;;) {
		sent = rtadv_sender_tx(sender, zvrf->rtadv.sock, NULL, part, &any);
		told = rtadv_held_packet_done(sender->holds.held, sent);
		left -= told;
		/*
		 * Hosts hold what any packet had. Which options those were is not kept: all
		 * are recorded, and to tell hosts to drop one they never had does no harm.
		 */
		if (part == RTADV_PART_ALL)
			taught = any;
		/* the last packet may be full of the configuration, a later one is not */
		if (!sent || !left || (part == RTADV_PART_WITHDRAWN && !told))
			break;
		part = RTADV_PART_WITHDRAWN;
	}

	for (uint i = 0; i < darr_len(sender->holds.held);) {
		held = &sender->holds.held[i];
		if (held->told && !--held->remaining) {
			darr_remove(sender->holds.held, i);
			continue;
		}
		held->due = held->told = false;
		i++;
	}

	if (taught) {
		/* the pace is that of a router that runs, see rtadv_sender_multicast_soon() */
		monotime(&sender->last_multicast);
		sender->multicasts++;
		rtadv_sender_record(sender);
	}
}

/*
 * The router hosts know of the sender stops [RFC 4861 6.2.5]. They are
 * told now, times over, if a device can carry it now: the default route
 * and the routes they hold through the router end, and so does what else
 * they were still to drop. Then hosts hold none of that any more. If no
 * device can carry it, nothing is said, now or later, and holds stays as
 * it is: a sender only speaks to hosts while it advertises on their link.
 * Should it advertise this router again it goes on where it stopped, and
 * should it advertise another one on this link the old one ends first, see
 * rtadv_sender_move(). What hosts hold otherwise is the link's: it stays
 * theirs for its lifetime, and stays in holds for the next router the
 * sender advertises there.
 *
 * Nothing is said for a shared router, which other nodes still serve.
 * Nobody else on this node advertises the router's address on its link:
 * a link has one sender, and the interfaces' own configuration rests
 * there, see rtadv_if_rests(). Returns whether hosts hold nothing of the
 * router any more.
 */
static bool rtadv_sender_leave(struct rtadv_sender *sender, uint times)
{
	struct rtadv_held *held;
	uint packets = 0;
	uint due = 0;
	bool whole;

	if (sender->shared || !sender->holds.link)
		return false;

	darr_foreach_p (sender->holds.held, held) {
		held->due = rtadv_held_of_router(held) || rtadv_sender_owes(sender, held);
		due += held->due;
	}
	if (!due)
		return true;

	whole = rtadv_holding_tell(&sender->holds, times, &packets);
	if (packets) {
		sender->sent += packets;
		sender->last_sent = time(NULL);
	}
	for (uint i = 0; i < darr_len(sender->holds.held);) {
		held = &sender->holds.held[i];
		if (whole && held->due) {
			darr_remove(sender->holds.held, i);
			continue;
		}
		held->due = held->told = false;
		i++;
	}
	if (whole)
		sender->recorded = false;
	return whole;
}

/*
 * The sender is about to advertise another router than the one hosts know
 * of it: at another address, or on the link named (0: nowhere, it ends).
 * The old one is gone for good. On the same link, where the sender is
 * about to speak, a router that could not say goodbye when it stopped
 * does so first, and hosts go on holding what is the link's. Hosts of
 * another link keep what they hold for its lifetime: they hear the sender
 * no more.
 */
static void rtadv_sender_move(struct rtadv_sender *sender, ifindex_t link)
{
	if (!sender->holds.link)
		return;

	if (link == sender->holds.link)
		rtadv_sender_leave(sender, 1);
	for (uint i = 0; i < darr_len(sender->holds.held);) {
		if (link != sender->holds.link || rtadv_held_of_router(&sender->holds.held[i]))
			darr_remove(sender->holds.held, i);
		else
			i++;
	}
	sender->recorded = false;
	sender->holds.link = 0;
}

void rtadv_sender_fini(struct rtadv_sender *sender)
{
	rtadv_sender_release(sender);
	rtadv_sender_bind(sender, 0);
	for (uint i = 0; i < darr_len(rtadv_senders); i++) {
		if (rtadv_senders[i] == sender) {
			darr_remove(rtadv_senders, i);
			break;
		}
	}
	if (!darr_len(rtadv_senders))
		darr_free(rtadv_senders);
	darr_free(sender->holds.held);
	rtadv_conf_fini(&sender->conf);
}

static void rtadv_sender_timer(struct event *event);

/*
 * The next unsolicited advertisement: after a random time between the two
 * intervals, and no later than 16 seconds for the first ones (RFC 4861
 * 6.2.4).
 */
static void rtadv_sender_schedule(struct rtadv_sender *sender)
{
	uint32_t min = sender->conf.MinRtrAdvInterval;
	uint32_t max = sender->conf.MaxRtrAdvInterval;
	uint32_t delay = max;

	if (min < max)
		delay = min + frr_weak_random() % (max - min + 1);
	if (sender->initial) {
		sender->initial--;
		delay = MIN(delay, RTADV_MAX_INITIAL_RTR_ADVERT_INTERVAL);
	}
	/* hosts drop what the configuration no longer has without delay */
	if (rtadv_sender_pending(sender))
		delay = MIN(delay, MIN_DELAY_BETWEEN_RAS);
	event_cancel(&sender->t_send);
	event_add_timer_msec(zrouter.master, rtadv_sender_timer, sender, delay, &sender->t_send);
}

static void rtadv_sender_timer(struct event *event)
{
	struct rtadv_sender *sender = EVENT_ARG(event);

	rtadv_sender_multicast(sender);
	rtadv_sender_schedule(sender);
}

/*
 * An advertisement to all nodes ahead of the schedule, at least wait ms
 * from now and MIN_DELAY_BETWEEN_RAS after the last one of this router
 * (RFC 4861 6.2.6). Every advertisement to all nodes comes from the timer
 * this arms, a final one aside.
 */
static void rtadv_sender_multicast_soon(struct rtadv_sender *sender, uint32_t wait)
{
	int64_t since;

	if (sender->last_multicast.tv_sec || sender->last_multicast.tv_usec) {
		since = monotime_since(&sender->last_multicast, NULL) / 1000;
		if (since < MIN_DELAY_BETWEEN_RAS)
			wait = MAX(wait, MIN_DELAY_BETWEEN_RAS - since);
	}
	if (event_is_scheduled(sender->t_send) && event_timer_remain_msec(sender->t_send) <= wait)
		return;
	event_cancel(&sender->t_send);
	event_add_timer_msec(zrouter.master, rtadv_sender_timer, sender, wait, &sender->t_send);
}

/*
 * A solicitation or an advertisement arrived on the claimed device. A host
 * that names its address gets the answer alone. The advertisements are
 * those of the other nodes of a shared router, or of another router.
 */
static void rtadv_sender_rx(struct rtadv_sender *sender, uint8_t type, const struct in6_addr *from)
{
	struct zebra_vrf *zvrf;
	bool any;

	if (type == ND_ROUTER_ADVERT) {
		sender->adverts_rcvd++;
		return;
	}

	sender->solicits_rcvd++;
	if (sender->departed)
		return;
	if (IN6_IS_ADDR_UNSPECIFIED(from)) {
		rtadv_sender_multicast_soon(sender, frr_weak_random() % RTADV_MAX_RA_DELAY_TIME);
		return;
	}
	zvrf = rtadv_interface_get_zvrf(sender->ifp);
	if (!zvrf || zvrf->rtadv.sock < 0 || !if_is_operative(sender->ifp))
		return;
	rtadv_sender_tx(sender, zvrf->rtadv.sock, from, RTADV_PART_CONF, &any);
	if (any)
		rtadv_sender_record(sender);
}

/* The claim ends: the device is its own again. */
static void rtadv_sender_unclaim(struct rtadv_sender *sender)
{
	struct interface *ifp = sender->ifp;
	struct zebra_if *zif;
	struct zebra_vrf *zvrf;

	if (!ifp)
		return;
	zif = ifp->info;
	zvrf = rtadv_interface_get_zvrf(ifp);

	event_cancel(&sender->t_send);
	sender->departed = false;
	sender->ifp = NULL;
	memset(&sender->src, 0, sizeof(sender->src));
	zif->ra_sender = NULL;

	if (zif->rtadv.AdvSendAdvertisements)
		zif->rtadv.AdvIntervalTimer = 0; /* the interface's own again, now */
	else if (zvrf)
		rtadv_unlisten(zvrf, zif);
}

void rtadv_sender_claim(struct rtadv_sender *sender, struct interface *ifp,
			const struct in6_addr *src, ifindex_t link, bool shared)
{
	struct zebra_if *zif = ifp->info;
	struct zebra_vrf *zvrf = rtadv_interface_get_zvrf(ifp);
	bool known;

	if (rtadv_stopping || !zif || !zvrf)
		return;

	/* hosts know a router by its link and its address */
	known = rtadv_holding_is(&sender->holds, link, src);
	if (known && sender->ifp == ifp && IPV6_ADDR_SAME(&sender->src, src)) {
		sender->shared = shared;
		if (!sender->departed)
			return;
		/* the router is back where it stopped */
	} else {
		/* the same router from another device goes on, any other one leaves */
		if (known)
			rtadv_sender_unclaim(sender);
		else
			rtadv_sender_release(sender);
		/* one device has one sender */
		if (zif->ra_sender)
			rtadv_sender_release(zif->ra_sender);
		/* shared is still what the router hosts hold was */
		if (!known)
			rtadv_sender_move(sender, link);
		sender->shared = shared;

		sender->ifp = ifp;
		sender->src = *src;
		zif->ra_sender = sender;
		sender->holds.link = link;
		sender->holds.ifindex = ifp->ifindex;
		sender->holds.src = *src;
		/* a router hosts never heard of owes them no pause */
		if (!known)
			memset(&sender->last_multicast, 0, sizeof(sender->last_multicast));

		if (zif->rtadv.AdvSendAdvertisements)
			rtadv_rests_warn(ifp);
	}

	rtadv_listen(zvrf, zif);

	sender->departed = false;
	/* the first comes from the timer too, and counts */
	sender->initial = RTADV_MAX_INITIAL_RTR_ADVERTS - 1;
	rtadv_sender_multicast_soon(sender, 0);
}

/*
 * The router at the claimed address stops, the claim stays. Hosts are
 * told, see rtadv_sender_leave().
 */
static void rtadv_sender_depart(struct rtadv_sender *sender, uint times)
{
	if (sender->departed)
		return;
	rtadv_sender_leave(sender, times);
	sender->departed = true;
	event_cancel(&sender->t_send);
}

void rtadv_sender_release(struct rtadv_sender *sender)
{
	if (!sender->ifp)
		return;
	rtadv_sender_depart(sender, 1);
	rtadv_sender_unclaim(sender);
}

void rtadv_vrf_init(struct zebra_vrf *zvrf)
{
	if (zvrf_id(zvrf) != VRF_DEFAULT)
		return;

	zvrf->rtadv.sock = rtadv_make_socket();
}

void rtadv_vrf_terminate(struct zebra_vrf *zvrf)
{
	if (zvrf_id(zvrf) != VRF_DEFAULT)
		return;

	rtadv_event(zvrf, RTADV_STOP, 0);
	if (zvrf->rtadv.sock >= 0) {
		close(zvrf->rtadv.sock);
		zvrf->rtadv.sock = -1;
	}

	adv_if_clean(zvrf);
	adv_msec_if_clean(zvrf);
}

DEFPY(clear_ipv6_nd_prefix, clear_ipv6_nd_prefix_cmd,
      "clear ipv6 nd prefix X:X::X:X/M$prefix interface IFNAME$ifname [count (1-3)$count] [valid-lifetime (0-4294967295)$valid_lifetime] [preferred-lifetime (0-4294967295)$preferred_lifetime]",
      CLEAR_STR IP6_STR "Neighbor discovery\n"
			"Prefix advertised to hosts\n"
			"IPv6 prefix to stop hosts using\n"
			"Interface to advertise on\n"
			"Interface name\n"
			"Router Advertisements to send\n"
			"Count, default 2\n"
			"Valid lifetime to advertise\n"
			"Seconds, default 0\n"
			"Preferred lifetime to advertise\n"
			"Seconds, default 0\n")
{
	struct interface *ifp = NULL;
	struct zebra_if *zif;
	struct zebra_vrf *zvrf;
	struct rtadv_prefix ref = {}, *rprefix;
	struct prefix_ipv6 p;
	uint32_t valid = valid_lifetime_str ? (uint32_t)valid_lifetime : 0;
	uint32_t preferred = preferred_lifetime_str ? (uint32_t)preferred_lifetime : 0;
	uint8_t ra_count = count_str ? (uint8_t)count : RTADV_FLUSH_DEFAULT_COUNT;

	/*
	 * RFC 4861 4.6.2: hosts discard a prefix option whose preferred
	 * lifetime exceeds its valid lifetime, so this would silently do
	 * nothing.
	 */
	if (preferred > valid) {
		vty_out(vty,
			"%% preferred-lifetime %u exceeds valid-lifetime %u; hosts would ignore the advertisement\n",
			preferred, valid);
		return CMD_WARNING;
	}

	/* Interface names are unique across VRFs. */
	ifp = if_lookup_by_name_all_vrf(ifname);

	if (!ifp) {
		vty_out(vty, "%% Interface %s not found\n", ifname);
		return CMD_WARNING;
	}

	zif = ifp->info;
	if (!zif) {
		vty_out(vty, "%% Interface %s is not ready\n", ifp->name);
		return CMD_WARNING;
	}

	/*
	 * Everything below has to hold or the entry would sit in the list
	 * without any RA to carry it out.
	 */
	if (ifp->ifindex == IFINDEX_INTERNAL || !if_is_operative(ifp)) {
		vty_out(vty, "%% Interface %s is not operationally up\n", ifp->name);
		return CMD_WARNING;
	}

	/* asked first: the link has advertisements, they are not the interface's */
	if (rtadv_if_rests(ifp)) {
		vty_out(vty,
			"%% An IRB has the router advertisements of %s, retire the prefix in its router-advertisement configuration\n",
			ifp->name);
		return CMD_WARNING;
	}

	if (!zif->rtadv.AdvSendAdvertisements) {
		vty_out(vty, "%% Router advertisements are not enabled on %s\n", ifp->name);
		return CMD_WARNING;
	}

	/* Validate before rtadv_interface_get_zvrf(), which asserts in netns. */
	zvrf = rtadv_interface_get_zvrf(ifp);
	if (!zvrf || zvrf->rtadv.sock < 0) {
		vty_out(vty, "%% No router advertisement socket for %s\n", ifp->name);
		return CMD_WARNING;
	}

	p = *prefix;
	apply_mask_ipv6(&p);

	ref.prefix = p;
	rprefix = rtadv_prefixes_find(zif->rtadv.prefixes, &ref);
	if (rprefix && !rprefix->AdvAutonomousFlag)
		zlog_warn("%s(%s:%u): %pFX is advertised with autoconfiguration off, so no host address derives from it",
			  ifp->name, ifp->vrf->name, ifp->ifindex, (const struct prefix *)&p);

	/*
	 * A prefix this interface does not advertise goes out as a synthetic
	 * option carrying the Autonomous flag, so a non-zero valid lifetime
	 * would tell hosts to form an address from a prefix this link does not
	 * serve, which is the opposite of retiring one.
	 */
	if (!rprefix && valid != 0) {
		vty_out(vty,
			"%% %s does not advertise %pFX, so only valid-lifetime 0 can retire it\n",
			ifp->name, (const struct prefix *)&p);
		return CMD_WARNING;
	}

	if (!rtadv_flush_enqueue(zif, &p, valid, preferred, ra_count, false)) {
		vty_out(vty, "%% %s is already flushing %d prefixes\n", ifp->name,
			RTADV_MAX_FLUSH_PREFIXES);
		return CMD_WARNING;
	}

	/*
	 * Silent on success, like every other clear command: any output here is
	 * read as an error by callers that wrap this in an API, and "show
	 * interface" already reports the in-flight flush.  The audit trail goes
	 * to the log instead.
	 *
	 * Note for whoever reads that log: the host deprecates the derived
	 * address at once, but RFC 4862 5.5.3(e) floors the valid lifetime it
	 * stores at two hours, so the address stays present-but-deprecated for
	 * that long.
	 */
	zlog_info("%s(%s:%u): flushing %pFX, valid %u preferred %u in %u RA(s)", ifp->name,
		  ifp->vrf->name, ifp->ifindex, (const struct prefix *)&p, valid, preferred,
		  ra_count);

	return CMD_SUCCESS;
}

void rtadv_cmd_init(void)
{
	hook_register(zebra_if_extra_info, nd_dump_vty);

	install_element(VIEW_NODE, &show_ipv6_nd_ra_if_cmd);
	install_element(ENABLE_NODE, &clear_ipv6_nd_prefix_cmd);
}

static bool v6_addr_hex_str_to_in6_addr(const char *hex_str, struct in6_addr *addr)
{
	size_t str_len = strlen(hex_str);

	if (str_len != MAX_V6ADDR_LEN) {
		flog_err_sys(EC_LIB_SYSTEM_CALL, "Invalid V6 addr hex len %zu", str_len);
		return false;
	}

	for (int i = 0; i < 16; i++) {
		char byte_str[3] = { hex_str[i * 2], hex_str[i * 2 + 1], '\0' };
		addr->s6_addr[i] = (uint8_t)strtol(byte_str, NULL, 16);
	}

	return true;
}

/* Checks if an interface is part of a multicast group, no null check for input strings */
static bool is_interface_in_group(const char *ifname_in, const char *mcast_addr_in)
{
	char line[MAX_CHARS_PER_LINE];
	char ifname_found[MAX_INTERFACE_NAME_LEN];
	char mcast_addr_found_hex_str[MAX_V6ADDR_LEN + 5];
	struct in6_addr mcast_addr_in_bin;
	struct in6_addr mcast_addr_found_bin;
	int if_index = -1;
	int ifname_in_len = 0;
	int ifname_found_len = 0;

	FILE *fp = fopen(PROC_IGMP6, "r");

	if (!fp) {
		flog_err_sys(EC_LIB_SYSTEM_CALL, "Failed to open %s", PROC_IGMP6);
		return false;
	}

	/* Convert input IPv6 address to binary */
	if (inet_pton(AF_INET6, mcast_addr_in, &mcast_addr_in_bin) != 1) {
		flog_err_sys(EC_LIB_SYSTEM_CALL, "Invalid IPv6 address format %s", mcast_addr_in);
		fclose(fp);
		return false;
	}

	/* Convert binary to hex format */
	while (fgets(line, sizeof(line), fp)) {
		if (sscanf(line, "%d %s %s", &if_index, ifname_found, mcast_addr_found_hex_str) !=
		    3) {
			flog_err_sys(EC_LIB_SYSTEM_CALL, "sscanf failed to properly scan: %s",
				     line);
			continue;
		}

		ifname_in_len = strlen(ifname_in);
		ifname_found_len = strlen(ifname_found);
		if (ifname_in_len != ifname_found_len)
			continue;

		/* Locate 'x' if "0x" is present or not, if present go past that */
		const char *clean_mcast_addr_hex_str = strchr(mcast_addr_found_hex_str, 'x');
		if (clean_mcast_addr_hex_str) {
			clean_mcast_addr_hex_str++;
		} else {
			clean_mcast_addr_hex_str = mcast_addr_found_hex_str;
		}

		if (!v6_addr_hex_str_to_in6_addr(clean_mcast_addr_hex_str, &mcast_addr_found_bin))
			continue;

		if ((!strncmp(ifname_in, ifname_found, ifname_in_len)) &&
		    (!IPV6_ADDR_CMP(&mcast_addr_in_bin, &mcast_addr_found_bin))) {
			fclose(fp);
			/* Already joined */
			return true;
		}
	}

	fclose(fp);

	/* Not joined */
	return false;
}

static int if_join_all_router(int sock, struct interface *ifp)
{
	int ret;

	struct ipv6_mreq mreq;

	if (is_interface_in_group(ifp->name, ALLROUTER))
		/* Interface is already part of the group, so return success */
		return 0;

	memset(&mreq, 0, sizeof(mreq));
	inet_pton(AF_INET6, ALLROUTER, &mreq.ipv6mr_multiaddr);
	mreq.ipv6mr_interface = ifp->ifindex;

	ret = setsockopt(sock, IPPROTO_IPV6, IPV6_JOIN_GROUP, (char *)&mreq,
			 sizeof(mreq));

	if (ret < 0) {
		flog_err_sys(EC_LIB_SOCKET,
			     "%s(%u): Failed to join group, socket %u error %s",
			     ifp->name, ifp->ifindex, sock,
			     safe_strerror(errno));

		return ret;
	}

	if (IS_ZEBRA_DEBUG_EVENT)
		zlog_debug(
			"%s(%s:%u): Join All-Routers multicast group, socket %u",
			ifp->name, ifp->vrf->name, ifp->ifindex, sock);

	return 0;
}

static int if_leave_all_router(int sock, struct interface *ifp)
{
	int ret;

	struct ipv6_mreq mreq;

	memset(&mreq, 0, sizeof(mreq));
	inet_pton(AF_INET6, ALLROUTER, &mreq.ipv6mr_multiaddr);
	mreq.ipv6mr_interface = ifp->ifindex;

	ret = setsockopt(sock, IPPROTO_IPV6, IPV6_LEAVE_GROUP, (char *)&mreq,
			 sizeof(mreq));
	if (ret < 0)
		flog_err_sys(
			EC_LIB_SOCKET,
			"%s(%s:%u): Failed to leave group, socket %u error %s",
			ifp->name, ifp->vrf->name, ifp->ifindex, sock,
			safe_strerror(errno));

	if (IS_ZEBRA_DEBUG_EVENT)
		zlog_debug(
			"%s(%s:%u): Leave All-Routers multicast group, socket %u",
			ifp->name, ifp->vrf->name, ifp->ifindex, sock);

	return 0;
}

bool rtadv_compiled_in(void)
{
	return true;
}

uint32_t rtadv_get_interfaces_configured_from_bgp(void)
{
	const struct zebra_if *zif;
	struct interface *ifp;
	uint32_t count = 0;
	struct vrf *vrf;

	RB_FOREACH (vrf, vrf_name_head, &vrfs_by_name)
		FOR_ALL_INTERFACES (vrf, ifp) {
			zif = ifp->info;
			if (zif && CHECK_FLAG(ifp->status, ZEBRA_INTERFACE_ACTIVE) &&
			    CHECK_FLAG(zif->rtadv.ra_configured, BGP_RA_CONFIGURED))
				count++;
		}
	return count;
}

void rtadv_init(void)
{
	if (CMSG_SPACE(sizeof(struct in6_pktinfo)) > RTADV_ADATA_SIZE) {
		zlog_debug("%s: RTADV_ADATA_SIZE chosen will not work on this platform, please use a larger size",
			   __func__);

		frr_exit_with_buffer_flush(-1);
	}
}
