// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * VRRP global definitions and state machine.
 * Copyright (C) 2018-2019 Cumulus Networks, Inc.
 * Quentin Young
 */
#include <zebra.h>

#include <linux/if_packet.h>
#include <net/ethernet.h>
#include <netinet/ip.h>
#include <netinet/ip6.h>

#include "lib/checksum.h"
#include "lib/darr.h"
#include "lib/hash.h"
#include "lib/hook.h"
#include "lib/if.h"
#include "lib/jhash.h"
#include "lib/linklist.h"
#include "lib/memory.h"
#include "lib/network.h"
#include "lib/prefix.h"
#include "lib/sockopt.h"
#include "lib/sockunion.h"
#include "lib/vrf.h"
#include "lib/vty.h"
#include "lib/zclient.h"

#include "vrrp.h"
#include "vrrp_arp.h"
#include "vrrp_debug.h"
#include "vrrp_ndisc.h"
#include "vrrp_packet.h"
#include "vrrp_words.h"
#include "vrrp_zebra.h"

#define VRRP_LOGPFX "[CORE] "

DEFINE_MTYPE_STATIC(VRRPD, VRRP_IP, "VRRP IP address");
DEFINE_MTYPE_STATIC(VRRPD, VRRP_RTR, "VRRP Router");

/* statics */
struct hash *vrrp_vrouters_hash;

const char *const vrrp_state_names[3] = {
	[VRRP_STATE_INITIALIZE] = "Initialize",
	[VRRP_STATE_MASTER] = "Master",
	[VRRP_STATE_BACKUP] = "Backup",
};

/* Utility functions ------------------------------------------------------- */

/*
 * Recalculates and sets skew_time and master_down_interval based
 * values.
 *
 * r
 *   VRRP Router to operate on
 */
static void vrrp_recalculate_timers(struct vrrp_router *r)
{
	uint16_t mdiadv = r->version == 3 ? r->master_adver_interval
					  : r->vr->advertisement_interval;
	uint16_t skm = (r->version == 3) ? r->master_adver_interval : 100;

	r->skew_time = ((256 - r->vr->priority) * skm) / 256;
	r->master_down_interval = 3 * mdiadv;
	r->master_down_interval += r->skew_time;
}

static void vrrp_master_down_timer_expire(struct event *event);

/* It counts from the last word of the master on, whatever has changed since */
static void vrrp_master_down_arm(struct vrrp_router *r)
{
	int64_t left = -monotime_since(&r->waits_since, NULL) / 1000;

	left += (r->master_left ? r->skew_time : r->master_down_interval) * CS2MS;
	event_cancel(&r->t_master_down_timer);
	event_add_timer_msec(master, vrrp_master_down_timer_expire, r, MAX(left, 0),
			     &r->t_master_down_timer);
}

/* The master has said something, or begins to be waited for. left: it leaves */
static void vrrp_master_waits(struct vrrp_router *r, bool left)
{
	monotime(&r->waits_since);
	r->master_left = left;
	vrrp_master_down_arm(r);
}

/* The interface, while zebra has told of it in this session */
static struct interface *vrrp_if_of(ifindex_t ifindex)
{
	struct interface *ifp = ifindex ? if_lookup_by_index(ifindex, VRF_UNKNOWN) : NULL;

	return vrrp_if_known(ifp) ? ifp : NULL;
}

struct interface *vrrp_if_parent(const struct vrrp_vrouter *vr)
{
	return vrrp_if_of(vr->parent);
}

struct interface *vrrp_if_mvl(const struct vrrp_router *r)
{
	return r->number ? vrrp_if_of(r->what.leg[0].ifindex) : NULL;
}

struct interface *vrrp_if_ip4(const struct vrrp_router *r)
{
	if (r->family == AF_INET)
		return vrrp_if_mvl(r);
	return r->number && r->addrs4->count ? vrrp_if_of(r->what.leg[r->what.n - 1].ifindex)
					     : NULL;
}

const char *vrrp_if_name(const struct vrrp_vrouter *vr)
{
	const struct interface *ifp = vr->interface[0] ? NULL : vrrp_if_parent(vr);

	return ifp ? ifp->name : vr->interface;
}

/* ---- the groups ---- */

static int vrrp_group_cmp(const struct vrrp_vrouter *a, const struct vrrp_vrouter *b)
{
	return strcmp(a->interface, b->interface) ?: numcmp(a->vrid, b->vrid) ?: numcmp(b->made, a->made);
}

DECLARE_RBTREE_UNIQ(vrrp_groups, struct vrrp_vrouter, group, vrrp_group_cmp);
static struct vrrp_groups_head vrrp_groups = INIT_RBTREE_UNIQ(vrrp_groups);

bool vrrp_run_group(const struct zapi_vrrp_run *what, char interface[IFNAMSIZ])
{
	const char *end = !what->vpls[0] && what->name[0] == '/' ? strchr(what->name + 1, '/')
								 : NULL;

	if (!end || end - what->name - 1 >= IFNAMSIZ)
		return false;
	strlcpy(interface, what->name + 1, end - what->name);
	return true;
}

static const struct vrrp_vrouter *group_from(const char *interface, uint32_t vrid, uint64_t made)
{
	struct vrrp_vrouter key = { .vrid = vrid, .made = made };

	strlcpy(key.interface, interface, sizeof(key.interface));
	return vrrp_groups_const_find_gteq(&vrrp_groups, &key);
}

const struct vrrp_vrouter *vrrp_group_find(const char *interface, uint32_t vrid)
{
	const struct vrrp_vrouter *vr = group_from(interface, vrid, UINT64_MAX);

	return vr && vr->vrid == vrid && strmatch(vr->interface, interface) ? vr : NULL;
}

const struct vrrp_vrouter *vrrp_group_next(const struct vrrp_vrouter *vr)
{
	return vr ? group_from(vr->interface, vr->vrid + 1, UINT64_MAX)
		  : vrrp_groups_const_first(&vrrp_groups);
}

const struct vrrp_router *vrrp_ip4_router(const struct vrrp_vrouter *vr)
{
	return !vr->v4->number && vr->v6->addrs4->count ? vr->v6 : vr->v4;
}

/* Creation and destruction ------------------------------------------------ */

static void vrrp_router_addr_list_del_cb(void *val)
{
	struct ipaddr *ip = val;

	XFREE(MTYPE_VRRP_IP, ip);
}

static struct vrrp_router *vrrp_router_create(struct vrrp_vrouter *vr,
					      int family)
{
	struct vrrp_router *r =
		XCALLOC(MTYPE_VRRP_RTR, sizeof(struct vrrp_router));

	r->family = family;
	r->sock_rx = -1;
	r->sock_tx = -1;
	r->vr = vr;
	r->addrs = list_new();
	r->addrs->del = vrrp_router_addr_list_del_cb;
	r->addrs4 = list_new();
	r->addrs4->del = vrrp_router_addr_list_del_cb;
	r->naddr_told = -1;
	r->version = 3;
	r->fsm.state = VRRP_STATE_INITIALIZE;

	return r;
}

/* Network ----------------------------------------------------------------- */

static void vrrp_adver_timer_expire(struct event *event);
static void vrrp_router_stops(struct vrrp_router *r, const char *why);

/*
 * Finds the first connected address of the appropriate family on a VRRP
 * router's interface and binds the Tx socket of the VRRP router to that
 * address.
 *
 * Sets the src field of vrrp_router once the socket is bound: after a
 * failure it stays unset, the next advertisement tries again.
 *
 * r
 *    VRRP router to operate on
 *
 * Returns:
 *     0 on success
 *    -1 on failure
 */
static int vrrp_bind_to_primary_connected(struct vrrp_router *r)
{
	struct interface *ifp = vrrp_if_parent(r->vr), *mvl = vrrp_if_mvl(r);
	/* the IPv6 packets leave through the macvlan, which does not have the address */
	bool foreign = r->family == AF_INET6;

	/*
	 * A slight quirk: the RFC specifies that advertisements under IPv6 must
	 * be transmitted using the link local address of the source interface.
	 *
	 * They go from the parent's link-local through the macvlan: the macvlans
	 * of all nodes of a set carry the same addresses, the set's, so only the
	 * parents' link-locals tell the nodes apart when equal priorities elect
	 * by the source address.
	 */
	struct connected *c = NULL;

	if (!ifp || !mvl)
		return -1;
	frr_each (if_connected, ifp->connected, c)
		if (c->address->family == r->family) {
			if (r->family == AF_INET6
			    && IN6_IS_ADDR_LINKLOCAL(&c->address->u.prefix6))
				break;
			else if (r->family == AF_INET)
				break;
		}

	if (c == NULL) {
		zlog_err(VRRP_LOGPFX VRRP_LOGPFX_VRID VRRP_LOGPFX_FAM
			 "Failed to find address to bind on %s",
			 r->vr->vrid, family2str(r->family), ifp->name);
		return -1;
	}

	union sockunion su;
	struct ipaddr src = {};

	memset(&su, 0x00, sizeof(su));

	switch (r->family) {
	case AF_INET:
		src.ipa_type = IPADDR_V4;
		src.ipaddr_v4 = c->address->u.prefix4;
		su.sin.sin_family = AF_INET;
		su.sin.sin_addr = c->address->u.prefix4;
		break;
	case AF_INET6:
		src.ipa_type = IPADDR_V6;
		src.ipaddr_v6 = c->address->u.prefix6;
		su.sin6.sin6_family = AF_INET6;
		/* the packets leave through the macvlan, with its MAC */
		su.sin6.sin6_scope_id = mvl->ifindex;
		su.sin6.sin6_addr = c->address->u.prefix6;
		break;
	}

	int ret = 0;
	int on = 1;

	sockopt_reuseaddr(r->sock_tx);
	if (foreign && setsockopt(r->sock_tx, IPPROTO_IPV6, IPV6_FREEBIND, &on, sizeof(on)) < 0) {
		zlog_err(VRRP_LOGPFX VRRP_LOGPFX_VRID VRRP_LOGPFX_FAM
			 "Failed to let the Tx socket bind to %pFX of %s: %s",
			 r->vr->vrid, family2str(r->family), c->address, ifp->name,
			 safe_strerror(errno));
		return -1;
	}
	if (bind(r->sock_tx, (const struct sockaddr *)&su, sizeof(su)) < 0) {
		zlog_err(
			VRRP_LOGPFX VRRP_LOGPFX_VRID VRRP_LOGPFX_FAM
			"Failed to bind Tx socket to primary IP address %pFX: %s",
			r->vr->vrid, family2str(r->family), c->address,
			safe_strerror(errno));
		ret = -1;
	} else {
		DEBUGD(&vrrp_dbg_sock,
		       VRRP_LOGPFX VRRP_LOGPFX_VRID VRRP_LOGPFX_FAM
		       "Bound Tx socket to primary IP address %pFX",
		       r->vr->vrid, family2str(r->family), c->address);
		/* the source only once the socket is bound to it */
		r->src = src;
	}

	return ret;
}


static ssize_t vrrp_adver_build(const struct vrrp_router *r, uint8_t priority,
				struct vrrp_pkt **pkt)
{
	/* an instance may list no address: no array of size 0 */
	struct ipaddr *addrs[MAX(r->addrs->count, 1U)];
	struct ipaddr src = r->src;

	list_to_array(r->addrs, (void **)addrs, r->addrs->count);
	return vrrp_pkt_adver_build(pkt, &src, r->version, r->vr->vrid, priority,
				    r->vr->advertisement_interval, r->addrs->count,
				    (struct ipaddr **)&addrs,
				    r->vr->checksum_with_ipv4_pseudoheader);
}

/* One advertisement, out of the device with the virtual MAC, while r is on the air */
static void vrrp_send_advertisement(struct vrrp_router *r)
{
	struct vrrp_pkt *pkt;
	union sockunion dest;
	ssize_t pktsz, sent;

	if (!r->run.on_air || r->sock_tx < 0)
		return;
	if (r->src.ipa_type == IPADDR_NONE && vrrp_bind_to_primary_connected(r) < 0)
		return;
	pktsz = vrrp_adver_build(r, r->priority, &pkt);
	if (DEBUG_MODE_CHECK(&vrrp_dbg_pkt, DEBUG_MODE_ALL))
		zlog_hexdump(pkt, (size_t)pktsz);
	(void)str2sockunion(r->family == AF_INET ? VRRP_MCASTV4_GROUP_STR : VRRP_MCASTV6_GROUP_STR,
			    &dest);
	sent = sendto(r->sock_tx, pkt, (size_t)pktsz, 0, &dest.sa, sockunion_sizeof(&dest));
	vrrp_pkt_free(pkt);
	if (sent < 0) {
		zlog_warn(VRRP_LOGPFX VRRP_LOGPFX_VRID VRRP_LOGPFX_FAM
			  "Failed to send VRRP Advertisement: %s",
			  r->vr->vrid, family2str(r->family), safe_strerror(errno));
		return;
	}
	++r->stats.adver_tx_cnt;
	vrrp_words_renew(r);
}

/*
 * The advertisement with priority 0. The device is held or gone by then and lets nothing out:
 * it leaves by the parent, as a whole frame with the virtual MAC and the source address that
 * the others know.
 */
static void vrrp_send_goodbye(struct vrrp_router *r)
{
	struct {
		struct ether_header eth;
		union {
			struct ip ip4;
			struct ip6_hdr ip6;
		};
	} __attribute__((packed)) head = {};
	const size_t iplen = r->family == AF_INET ? sizeof(head.ip4) : sizeof(head.ip6);
	struct sockaddr_ll to = {
		.sll_family = AF_PACKET,
		.sll_ifindex = r->parent,
		.sll_halen = ETH_ALEN,
	};
	struct vrrp_pkt *pkt;
	struct iovec iov[2];
	struct msghdr msg = {
		.msg_name = &to,
		.msg_namelen = sizeof(to),
		.msg_iov = iov,
		.msg_iovlen = array_size(iov),
	};
	ssize_t len, sent = -1;
	int sock, error;

	/* it has never sent anything */
	if (r->src.ipa_type == IPADDR_NONE)
		return;
	len = vrrp_adver_build(r, 0, &pkt);
	memcpy(head.eth.ether_shost, r->vmac.octet, ETH_ALEN);
	if (r->family == AF_INET) {
		static const uint8_t group[ETH_ALEN] = { 0x01, 0, 0x5e, 0, 0, 0x12 };
		struct ip ip4 = {
			.ip_v = IPVERSION,
			.ip_hl = sizeof(ip4) >> 2,
			.ip_tos = IPTOS_PREC_INTERNETCONTROL,
			.ip_len = htons(sizeof(ip4) + len),
			.ip_ttl = 255,
			.ip_p = IPPROTO_VRRP,
			.ip_src = r->src.ipaddr_v4,
			.ip_dst.s_addr = htonl(VRRP_MCASTV4_GROUP),
		};

		ip4.ip_sum = in_cksum(&ip4, sizeof(ip4));
		head.ip4 = ip4;
		head.eth.ether_type = htons(ETHERTYPE_IP);
		memcpy(head.eth.ether_dhost, group, ETH_ALEN);
	} else {
		static const uint8_t group[ETH_ALEN] = { 0x33, 0x33, 0, 0, 0, 0x12 };
		struct ip6_hdr ip6 = {
			.ip6_flow = htonl((6U << 28) | (IPTOS_PREC_INTERNETCONTROL << 20)),
			.ip6_plen = htons(len),
			.ip6_nxt = IPPROTO_VRRP,
			.ip6_hlim = 255,
			.ip6_src = r->src.ipaddr_v6,
		};

		inet_pton(AF_INET6, VRRP_MCASTV6_GROUP_STR, &ip6.ip6_dst);
		head.ip6 = ip6;
		head.eth.ether_type = htons(ETHERTYPE_IPV6);
		memcpy(head.eth.ether_dhost, group, ETH_ALEN);
	}
	memcpy(to.sll_addr, head.eth.ether_dhost, ETH_ALEN);
	to.sll_protocol = head.eth.ether_type;
	iov[0] = (struct iovec){ .iov_base = &head, .iov_len = sizeof(head.eth) + iplen };
	iov[1] = (struct iovec){ .iov_base = pkt, .iov_len = len };
	/* protocol 0: it receives nothing */
	frr_with_privs (&vrrp_privs) {
		sock = socket(AF_PACKET, SOCK_RAW, 0);
		if (sock >= 0)
			sent = sendmsg(sock, &msg, 0);
		error = errno;
	}
	if (sock >= 0)
		close(sock);
	vrrp_pkt_free(pkt);
	if (sent < 0)
		zlog_warn(VRRP_LOGPFX VRRP_LOGPFX_VRID VRRP_LOGPFX_FAM
			  "Failed to say goodbye on ifindex %u: %s",
			  r->vr->vrid, family2str(r->family), r->parent, safe_strerror(error));
	else
		++r->stats.adver_tx_cnt;
}

/*
 * Receive and parse VRRP advertisement.
 *
 * By the time we get here all fields have been validated for basic correctness
 * and the packet is a valid VRRP packet.
 *
 * However, we have not validated whether the VRID is correct for this virtual
 * router, nor whether the priority is correct (i.e. is not 255 when we are the
 * address owner), nor whether the advertisement interval equals our own
 * configured value (this check is only performed in VRRPv2).
 *
 * r
 *    VRRP Router associated with the socket this advertisement was received on
 *
 * src
 *    Source address of sender
 *
 * pkt
 *    The advertisement they sent
 *
 * pktsize
 *    Size of advertisement
 *
 * Returns:
 *    -1 if advertisement is invalid
 *     0 otherwise
 */
static int vrrp_recv_advertisement(struct vrrp_router *r, struct ipaddr *src,
				   struct vrrp_pkt *pkt, size_t pktsize)
{
	char sipstr[INET6_ADDRSTRLEN];
	char dipstr[INET6_ADDRSTRLEN];

	ipaddr2str(src, sipstr, sizeof(sipstr));
	ipaddr2str(&r->src, dipstr, sizeof(dipstr));

	char dumpbuf[BUFSIZ];

	vrrp_pkt_adver_dump(dumpbuf, sizeof(dumpbuf), pkt);
	DEBUGD(&vrrp_dbg_proto,
	       VRRP_LOGPFX VRRP_LOGPFX_VRID VRRP_LOGPFX_FAM
	       "Received VRRP Advertisement from %s: %s",
	       r->vr->vrid, family2str(r->family), sipstr, dumpbuf);

	/* Check that VRID matches our configured VRID */
	if (pkt->hdr.vrid != r->vr->vrid) {
		DEBUGD(&vrrp_dbg_proto,
		       VRRP_LOGPFX VRRP_LOGPFX_VRID VRRP_LOGPFX_FAM
		       "Datagram invalid: Advertisement contains VRID %hhu which does not match our instance",
		       r->vr->vrid, family2str(r->family), pkt->hdr.vrid);
		return -1;
	}

	/* Verify that we are not the IPvX address owner */
	if (r->is_owner) {
		DEBUGD(&vrrp_dbg_proto,
		       VRRP_LOGPFX VRRP_LOGPFX_VRID VRRP_LOGPFX_FAM
		       "Datagram invalid: Received advertisement but we are the address owner",
		       r->vr->vrid, family2str(r->family));
		return -1;
	}

	/* If v2, verify that adver time matches ours */
	bool adveq = (pkt->hdr.v2.adver_int
		      == MAX(r->vr->advertisement_interval / 100, 1));
	if (r->version == 2 && !adveq) {
		DEBUGD(&vrrp_dbg_proto,
		       VRRP_LOGPFX VRRP_LOGPFX_VRID VRRP_LOGPFX_FAM
		       "Datagram invalid: Received advertisement with advertisement interval %hhu unequal to our configured value %u",
		       r->vr->vrid, family2str(r->family),
		       pkt->hdr.v2.adver_int,
		       MAX(r->vr->advertisement_interval / 100, 1));
		return -1;
	}


	/*
	 * Another number of addresses than here. RFC 3768 section 7.1: dropped, but for
	 * that of the owner of the addresses. RFC 5798 section 7.1 has the check and
	 * no drop: nodes that get a new address one after the other elect one master.
	 */
	if (pkt->hdr.naddr != r->addrs->count) {
		bool drop = r->version == 2 && pkt->hdr.priority != VRRP_PRIO_MASTER;

		if (r->naddr_told != pkt->hdr.naddr)
			zlog_warn(VRRP_LOGPFX VRRP_LOGPFX_VRID VRRP_LOGPFX_FAM
				  "Advertisement from %s has %hhu addresses, but this VRRP instance has %u%s",
				  r->vr->vrid, family2str(r->family), sipstr, pkt->hdr.naddr,
				  r->addrs->count, drop ? ": dropped" : "");
		r->naddr_told = pkt->hdr.naddr;
		if (drop)
			return -1;
	} else
		r->naddr_told = -1;

	++r->stats.adver_rx_cnt;

	int addrcmp;

	switch (r->fsm.state) {
	case VRRP_STATE_MASTER:
		addrcmp = ipaddr_cmp(src, &r->src);

		if (pkt->hdr.priority == 0) {
			vrrp_send_advertisement(r);
			event_cancel(&r->t_adver_timer);
			event_add_timer_msec(master, vrrp_adver_timer_expire, r,
					     r->vr->advertisement_interval *
						     CS2MS,
					     &r->t_adver_timer);
		} else if (pkt->hdr.priority > r->priority
			   || ((pkt->hdr.priority == r->priority)
			       && addrcmp > 0)) {
			zlog_info(VRRP_LOGPFX VRRP_LOGPFX_VRID VRRP_LOGPFX_FAM
				  "Received advertisement from %s w/ priority %hhu; switching to Backup",
				  r->vr->vrid, family2str(r->family), sipstr, pkt->hdr.priority);
			if (r->version == 3) {
				r->master_adver_interval = ntohs(pkt->hdr.v3.adver_int);
				/* Limit to 12 bits */
				r->master_adver_interval &= 0x0FFF;
			}
			r->master_heard = true;
			vrrp_recalculate_timers(r);
			vrrp_master_waits(r, false);
			vrrp_router_event(r, VRRP_RUN_EV_BETTER);
		} else {
			/* Discard advertisement */
			DEBUGD(&vrrp_dbg_proto,
			       VRRP_LOGPFX VRRP_LOGPFX_VRID VRRP_LOGPFX_FAM
			       "Discarding advertisement from %s (%hhu <= %hhu & %s <= %s)",
			       r->vr->vrid, family2str(r->family), sipstr,
			       pkt->hdr.priority, r->priority, sipstr, dipstr);
			/*
			 * RFC 9568 section 6.4.3: one of its own at once, so that the sender
			 * goes back to Backup and bridges learn the way to this node again.
			 * There is one for each that was heard, and the timer goes on. The
			 * version 2 of RFC 3768 only discards.
			 */
			if (r->version == 3)
				vrrp_send_advertisement(r);
		}
		break;
	case VRRP_STATE_BACKUP:
		if (pkt->hdr.priority == 0) {
			vrrp_master_waits(r, true);
		} else if (!r->vr->preempt_mode
			   || pkt->hdr.priority >= r->priority) {
			if (r->version == 3) {
				r->master_adver_interval =
					ntohs(pkt->hdr.v3.adver_int);
				/* Limit to 12 bits */
				r->master_adver_interval &= 0x0FFF;
			}
			r->master_heard = true;
			vrrp_recalculate_timers(r);
			vrrp_master_waits(r, false);
		} else if (r->vr->preempt_mode
			   && pkt->hdr.priority < r->priority) {
			/* Discard advertisement */
			DEBUGD(&vrrp_dbg_proto,
			       VRRP_LOGPFX VRRP_LOGPFX_VRID VRRP_LOGPFX_FAM
			       "Discarding advertisement from %s (%hhu < %hhu & preempt = true)",
			       r->vr->vrid, family2str(r->family), sipstr,
			       pkt->hdr.priority, r->priority);
		}
		break;
	case VRRP_STATE_INITIALIZE:
		zlog_err(VRRP_LOGPFX VRRP_LOGPFX_VRID VRRP_LOGPFX_FAM
			 "Received ADVERTISEMENT in state %s; this is a bug",
			 r->vr->vrid, family2str(r->family),
			 vrrp_state_names[r->fsm.state]);
		break;
	}

	return 0;
}

/*
 * Read and process next IPvX datagram.
 */
static void vrrp_read(struct event *event)
{
	struct vrrp_router *r = EVENT_ARG(event);

	struct vrrp_pkt *pkt;
	ssize_t pktsize;
	ssize_t nbytes;
	bool resched;
	char errbuf[BUFSIZ];
	struct sockaddr_storage sa;
	uint8_t control[64];
	struct ipaddr src = {};

	struct msghdr m = {};
	struct iovec iov;

	iov.iov_base = r->ibuf;
	iov.iov_len = sizeof(r->ibuf);
	m.msg_name = &sa;
	m.msg_namelen = sizeof(sa);
	m.msg_iov = &iov;
	m.msg_iovlen = 1;
	m.msg_control = control;
	m.msg_controllen = sizeof(control);

	nbytes = recvmsg(r->sock_rx, &m, MSG_DONTWAIT);

	if ((nbytes < 0 && ERRNO_IO_RETRY(errno))) {
		resched = true;
		goto done;
	} else if (nbytes <= 0) {
		vrrp_router_stops(r, "The socket to receive on failed");
		resched = false;
		goto done;
	}

	if (DEBUG_MODE_CHECK(&vrrp_dbg_pkt, DEBUG_MODE_ALL)) {
		DEBUGD(&vrrp_dbg_pkt,
		       VRRP_LOGPFX VRRP_LOGPFX_VRID VRRP_LOGPFX_FAM
		       "Datagram rx: ",
		       r->vr->vrid, family2str(r->family));
		zlog_hexdump(r->ibuf, nbytes);
	}

	pktsize = vrrp_pkt_parse_datagram(r->family, r->version,
					  r->vr->checksum_with_ipv4_pseudoheader,
					  r->addrs->count == 0, &m, nbytes, &src, &pkt, errbuf,
					  sizeof(errbuf));

	if (pktsize < 0)
		DEBUGD(&vrrp_dbg_pkt,
		       VRRP_LOGPFX VRRP_LOGPFX_VRID VRRP_LOGPFX_FAM
		       "Datagram invalid: %s",
		       r->vr->vrid, family2str(r->family), errbuf);
	else
		vrrp_recv_advertisement(r, &src, pkt, pktsize);

	resched = true;

done:
	memset(r->ibuf, 0x00, sizeof(r->ibuf));

	if (resched)
		event_add_read(master, vrrp_read, r, r->sock_rx, &r->t_read);
}

/*
 * Creates and configures VRRP router sockets.
 *
 * This function:
 * - Creates two sockets, one for Tx, one for Rx
 * - Binds the Tx socket to the macvlan device, if necessary (VRF case)
 * - Binds the Rx socket to the base interface
 * - Joins the Rx socket to the appropriate VRRP multicast group
 * - Sets the Tx socket to set the TTL (v4) or Hop Limit (v6) field to 255 for
 *   all transmitted IPvX packets
 * - Requests the kernel to deliver IPv6 header values needed to validate VRRP
 *   packets
 *
 * If any of the above fail, the sockets are closed. The only exception is if
 * the TTL / Hop Limit settings fail; these are logged, but configuration
 * proceeds.
 *
 * The first connected address on the Virtual Router's interface is used as the
 * interface address.
 *
 * r
 *    VRRP Router for which to create listen socket
 *
 * Returns:
 *     0 on success
 *    -1 on failure
 */
static int vrrp_socket(struct vrrp_router *r)
{
	/* the caller has looked for both */
	struct interface *parent = vrrp_if_parent(r->vr), *mvl = vrrp_if_mvl(r);
	int ret;
	bool failed = false;

	frr_with_privs(&vrrp_privs) {
		r->sock_rx = vrf_socket(r->family, SOCK_RAW, IPPROTO_VRRP, parent->vrf->vrf_id,
					NULL);
		r->sock_tx = vrf_socket(r->family, SOCK_RAW, IPPROTO_VRRP, parent->vrf->vrf_id,
					NULL);
	}

	if (r->sock_rx < 0 || r->sock_tx < 0) {
		const char *rxtx = r->sock_rx < 0 ? "Rx" : "Tx";

		zlog_warn(VRRP_LOGPFX VRRP_LOGPFX_VRID VRRP_LOGPFX_FAM
			  "Can't create VRRP %s socket",
			  r->vr->vrid, family2str(r->family), rxtx);
		failed = true;
		goto done;
	}

	/*
	 * Bind Tx socket to macvlan device - necessary for VRF support,
	 * otherwise the kernel will select the vrf device
	 */
	if (parent->vrf->vrf_id != VRF_DEFAULT) {
		frr_with_privs (&vrrp_privs) {
			ret = setsockopt(r->sock_tx, SOL_SOCKET, SO_BINDTODEVICE, mvl->name,
					 strlen(mvl->name));
		}

		if (ret < 0) {
			zlog_warn(VRRP_LOGPFX VRRP_LOGPFX_VRID VRRP_LOGPFX_FAM
				  "Failed to bind Tx socket to macvlan device '%s'",
				  r->vr->vrid, family2str(r->family), mvl->name);
			failed = true;
			goto done;
		}
	}
	/* Configure sockets */
	if (r->family == AF_INET) {
		/* Set Tx socket to always Tx with TTL set to 255 */
		int ttl = 255;

		ret = setsockopt(r->sock_tx, IPPROTO_IP, IP_MULTICAST_TTL, &ttl,
				 sizeof(ttl));
		if (ret < 0) {
			zlog_warn(
				VRRP_LOGPFX VRRP_LOGPFX_VRID VRRP_LOGPFX_FAM
				"Failed to set outgoing multicast TTL count to 255; RFC 5798 compliant implementations will drop our packets",
				r->vr->vrid, family2str(r->family));
		}

		/* Set Tx socket DSCP byte */
		setsockopt_ipv4_tos(r->sock_tx, IPTOS_PREC_INTERNETCONTROL);

		/* Turn off multicast loop on Tx */
		setsockopt_ipv4_multicast_loop(r->sock_tx, 0);

		/* Bind Rx socket to exact interface */
		frr_with_privs(&vrrp_privs) {
			ret = setsockopt(r->sock_rx, SOL_SOCKET, SO_BINDTODEVICE, parent->name,
					 strlen(parent->name));
		}
		if (ret) {
			zlog_warn(VRRP_LOGPFX VRRP_LOGPFX_VRID VRRP_LOGPFX_FAM
				  "Failed to bind Rx socket to %s: %s",
				  r->vr->vrid, family2str(r->family), parent->name,
				  safe_strerror(errno));
			failed = true;
			goto done;
		}
		DEBUGD(&vrrp_dbg_sock,
		       VRRP_LOGPFX VRRP_LOGPFX_VRID VRRP_LOGPFX_FAM "Bound Rx socket to %s",
		       r->vr->vrid, family2str(r->family), parent->name);

		/* Bind Rx socket to v4 multicast address */
		struct sockaddr_in sa = {0};

		sa.sin_family = AF_INET;
		sa.sin_addr.s_addr = htonl(VRRP_MCASTV4_GROUP);
		if (bind(r->sock_rx, (struct sockaddr *)&sa, sizeof(sa))) {
			zlog_err(
				VRRP_LOGPFX VRRP_LOGPFX_VRID VRRP_LOGPFX_FAM
				"Failed to bind Rx socket to VRRP multicast group: %s",
				r->vr->vrid, family2str(r->family),
				safe_strerror(errno));
			failed = true;
			goto done;
		}
		DEBUGD(&vrrp_dbg_sock,
		       VRRP_LOGPFX VRRP_LOGPFX_VRID VRRP_LOGPFX_FAM
		       "Bound Rx socket to VRRP multicast group",
		       r->vr->vrid, family2str(r->family));

		/* Join Rx socket to VRRP IPv4 multicast group */
		struct connected *c;
		struct in_addr v4;

		frr_each (if_connected, parent->connected, c)
			if (c->address->family == AF_INET)
				break;

		if (c == NULL) {
			zlog_err(VRRP_LOGPFX VRRP_LOGPFX_VRID VRRP_LOGPFX_FAM
				 "Failed to find valid INET address for interface %s",
				 r->vr->vrid, family2str(r->family), parent->name);
			failed = true;
			goto done;
		}

		v4 = c->address->u.prefix4;

		ret = setsockopt_ipv4_multicast(r->sock_rx, IP_ADD_MEMBERSHIP, v4,
						htonl(VRRP_MCASTV4_GROUP), parent->ifindex);
		if (ret < 0) {
			zlog_warn(VRRP_LOGPFX VRRP_LOGPFX_VRID
				  "Failed to join VRRP %s multicast group",
				  r->vr->vrid, family2str(r->family));
			failed = true;
			goto done;
		}
		DEBUGD(&vrrp_dbg_sock,
		       VRRP_LOGPFX VRRP_LOGPFX_VRID VRRP_LOGPFX_FAM
		       "Joined VRRP multicast group",
		       r->vr->vrid, family2str(r->family));

		/* Set outgoing interface for advertisements */
		struct ip_mreqn mreqn = {};

		mreqn.imr_ifindex = mvl->ifindex;
		ret = setsockopt(r->sock_tx, IPPROTO_IP, IP_MULTICAST_IF,
				 (void *)&mreqn, sizeof(mreqn));
		if (ret < 0) {
			zlog_warn(VRRP_LOGPFX VRRP_LOGPFX_VRID VRRP_LOGPFX_FAM
				  "Could not set %s as outgoing multicast interface",
				  r->vr->vrid, family2str(r->family), mvl->name);
			failed = true;
			goto done;
		}
		DEBUGD(&vrrp_dbg_sock,
		       VRRP_LOGPFX VRRP_LOGPFX_VRID VRRP_LOGPFX_FAM
		       "Set %s as outgoing multicast interface",
		       r->vr->vrid, family2str(r->family), mvl->name);

		/* Select and bind source address */
		if (vrrp_bind_to_primary_connected(r) < 0) {
			failed = true;
			goto done;
		}

	} else if (r->family == AF_INET6) {
		/* Always transmit IPv6 packets with hop limit set to 255 */
		ret = setsockopt_ipv6_multicast_hops(r->sock_tx, 255);
		if (ret < 0) {
			zlog_warn(
				VRRP_LOGPFX VRRP_LOGPFX_VRID VRRP_LOGPFX_FAM
				"Failed to set outgoing multicast hop count to 255; RFC 5798 compliant implementations will drop our packets",
				r->vr->vrid, family2str(r->family));
		}

		/* Set Tx socket DSCP byte */
		ret = setsockopt_ipv6_tclass(r->sock_tx, IPTOS_PREC_INTERNETCONTROL);
		if (ret < 0) {
			zlog_warn(VRRP_LOGPFX VRRP_LOGPFX_VRID VRRP_LOGPFX_FAM
				  "Failed to set DSCP value on socket %d",
				  r->vr->vrid, family2str(r->family), r->sock_tx);
			failed = true;
			goto done;
		}

		/* Request hop limit delivery */
		ret = setsockopt_ipv6_hoplimit(r->sock_rx, 1);
		if (ret < 0) {
			zlog_warn(VRRP_LOGPFX VRRP_LOGPFX_VRID VRRP_LOGPFX_FAM
				  "Failed to request IPv6 Hop Limit delivery",
				  r->vr->vrid, family2str(r->family));
			failed = true;
			goto done;
		}

		/* Turn off multicast loop on Tx */
		if (setsockopt_ipv6_multicast_loop(r->sock_tx, 0) < 0) {
			zlog_warn(VRRP_LOGPFX VRRP_LOGPFX_VRID VRRP_LOGPFX_FAM
				  "Failed to turn off IPv6 multicast",
				  r->vr->vrid, family2str(r->family));
			failed = true;
			goto done;
		}

		/* Bind Rx socket to exact interface */
		frr_with_privs(&vrrp_privs) {
			ret = setsockopt(r->sock_rx, SOL_SOCKET, SO_BINDTODEVICE, parent->name,
					 strlen(parent->name));
		}
		if (ret) {
			zlog_warn(VRRP_LOGPFX VRRP_LOGPFX_VRID VRRP_LOGPFX_FAM
				  "Failed to bind Rx socket to %s: %s",
				  r->vr->vrid, family2str(r->family), parent->name,
				  safe_strerror(errno));
			failed = true;
			goto done;
		}
		DEBUGD(&vrrp_dbg_sock,
		       VRRP_LOGPFX VRRP_LOGPFX_VRID VRRP_LOGPFX_FAM "Bound Rx socket to %s",
		       r->vr->vrid, family2str(r->family), parent->name);

		/* Bind Rx socket to v6 multicast address */
		struct sockaddr_in6 sa = {0};

		sa.sin6_family = AF_INET6;
		inet_pton(AF_INET6, VRRP_MCASTV6_GROUP_STR, &sa.sin6_addr);
		if (bind(r->sock_rx, (struct sockaddr *)&sa, sizeof(sa))) {
			zlog_err(
				VRRP_LOGPFX VRRP_LOGPFX_VRID VRRP_LOGPFX_FAM
				"Failed to bind Rx socket to VRRP multicast group: %s",
				r->vr->vrid, family2str(r->family),
				safe_strerror(errno));
			failed = true;
			goto done;
		}
		DEBUGD(&vrrp_dbg_sock,
		       VRRP_LOGPFX VRRP_LOGPFX_VRID VRRP_LOGPFX_FAM
		       "Bound Rx socket to VRRP multicast group",
		       r->vr->vrid, family2str(r->family));

		/* Join VRRP IPv6 multicast group */
		struct ipv6_mreq mreq;

		inet_pton(AF_INET6, VRRP_MCASTV6_GROUP_STR,
			  &mreq.ipv6mr_multiaddr);
		mreq.ipv6mr_interface = parent->ifindex;
		ret = setsockopt(r->sock_rx, IPPROTO_IPV6, IPV6_JOIN_GROUP,
				 &mreq, sizeof(mreq));
		if (ret < 0) {
			zlog_warn(VRRP_LOGPFX VRRP_LOGPFX_VRID VRRP_LOGPFX_FAM
				  "Failed to join VRRP multicast group",
				  r->vr->vrid, family2str(r->family));
			failed = true;
			goto done;
		}
		DEBUGD(&vrrp_dbg_sock,
		       VRRP_LOGPFX VRRP_LOGPFX_VRID VRRP_LOGPFX_FAM
		       "Joined VRRP multicast group",
		       r->vr->vrid, family2str(r->family));

		/* Set outgoing interface for advertisements */
		ret = setsockopt(r->sock_tx, IPPROTO_IPV6, IPV6_MULTICAST_IF, &mvl->ifindex,
				 sizeof(ifindex_t));
		if (ret < 0) {
			zlog_warn(VRRP_LOGPFX VRRP_LOGPFX_VRID VRRP_LOGPFX_FAM
				  "Could not set %s as outgoing multicast interface",
				  r->vr->vrid, family2str(r->family), mvl->name);
			failed = true;
			goto done;
		}
		DEBUGD(&vrrp_dbg_sock,
		       VRRP_LOGPFX VRRP_LOGPFX_VRID VRRP_LOGPFX_FAM
		       "Set %s as outgoing multicast interface",
		       r->vr->vrid, family2str(r->family), mvl->name);
	}

done:
	ret = 0;
	if (failed) {
		zlog_warn(VRRP_LOGPFX VRRP_LOGPFX_VRID VRRP_LOGPFX_FAM
			  "Failed to initialize VRRP router",
			  r->vr->vrid, family2str(r->family));
		if (r->sock_rx >= 0) {
			close(r->sock_rx);
			r->sock_rx = -1;
		}
		if (r->sock_tx >= 0) {
			close(r->sock_tx);
			r->sock_tx = -1;
		}
		ret = -1;
	}

	return ret;
}


/* The runs ---------------------------------------------------------------- */

/* what a run that can not begin waits for is looked for again after this, beside each message */
#define VRRP_LOOK_MS 1000

static void vrrp_close_sockets(struct vrrp_router *r)
{
	event_cancel(&r->t_read);
	if (r->sock_rx >= 0)
		close(r->sock_rx);
	if (r->sock_tx >= 0)
		close(r->sock_tx);
	r->sock_rx = r->sock_tx = -1;
}

/* An address of the parent that r can send from, or the one that it does */
static bool vrrp_has_source(const struct vrrp_router *r, const struct interface *parent,
			    const struct ipaddr *src)
{
	const struct connected *c;

	frr_each (if_connected_const, parent->connected, c) {
		const struct prefix *p = c->address;

		if (p->family != r->family)
			continue;
		if (src ? !memcmp(&p->u.prefix, &src->ip, family2addrsize(p->family))
			: p->family == AF_INET || IN6_IS_ADDR_LINKLOCAL(&p->u.prefix6))
			return true;
	}
	return false;
}

/* What r lacks to run, NULL: nothing */
static const char *vrrp_router_lacks(const struct vrrp_router *r)
{
	const struct interface *parent = vrrp_if_parent(r->vr);

	if (!parent)
		return "zebra has not told of the parent interface";
	if (!vrrp_if_mvl(r) || (r->addrs4->count && !vrrp_if_ip4(r)))
		return "zebra has not told of the device with the virtual MAC";
	if (!vrrp_has_source(r, parent, NULL))
		return r->family == AF_INET ? "No primary IPv4 address"
					    : "No IPv6 link-local on the base interface";
	return NULL;
}

static void vrrp_look_run(struct event *event);

/*
 * What r needs has changed. A router on the air goes on until zebra's word: it can not say
 * goodbye before its devices are closed, and zebra has heard of the same.
 */
static void vrrp_router_look(struct vrrp_router *r)
{
	const char *why, *was = r->idle_reason;

	if (!r->number)
		return;
	why = vrrp_router_lacks(r);
	if (r->run.on_air) {
		/* the next advertisement chooses another source, if there is one */
		if (!why && r->src.ipa_type != IPADDR_NONE &&
		    !vrrp_has_source(r, vrrp_if_parent(r->vr), &r->src))
			memset(&r->src, 0, sizeof(r->src));
		return;
	}
	if (!why && r->run.role == VRRP_RUN_IDLE) {
		if (vrrp_if_ip4(r) && !vrrp_garp_is_init())
			vrrp_garp_init();
		if (r->family == AF_INET6 && !vrrp_ndisc_is_init())
			vrrp_ndisc_init();
		if (vrrp_socket(r) < 0)
			why = "A socket can not be made";
	}
	r->idle_reason = why;
	if (!why) {
		event_cancel(&r->t_look);
		vrrp_router_event(r, VRRP_RUN_EV_CAN);
		return;
	}
	if (r->run.role != VRRP_RUN_IDLE)
		vrrp_router_event(r, VRRP_RUN_EV_CANNOT);
	else if (!was || strcmp(was, why)) {
		zlog_warn(VRRP_LOGPFX VRRP_LOGPFX_VRID VRRP_LOGPFX_FAM
			  "Refusing to start Virtual Router: %s",
			  r->vr->vrid, family2str(r->family), why);
		vrrp_words_tell(r, false);
	}
	event_add_timer_msec(master, vrrp_look_run, r, VRRP_LOOK_MS, &r->t_look);
}

static void vrrp_look_run(struct event *event)
{
	vrrp_router_look(EVENT_ARG(event));
}

static void vrrp_router_stops(struct vrrp_router *r, const char *why)
{
	r->idle_reason = why;
	vrrp_router_event(r, VRRP_RUN_EV_CANNOT);
	event_add_timer_msec(master, vrrp_look_run, r, VRRP_LOOK_MS, &r->t_look);
}

static void vrrp_adver_timer_expire(struct event *event)
{
	struct vrrp_router *r = EVENT_ARG(event);

	vrrp_send_advertisement(r);
	event_add_timer_msec(master, vrrp_adver_timer_expire, r,
			     r->vr->advertisement_interval * CS2MS, &r->t_adver_timer);
}

static void vrrp_master_down_timer_expire(struct event *event)
{
	struct vrrp_router *r = EVENT_ARG(event);

	zlog_info(VRRP_LOGPFX VRRP_LOGPFX_VRID VRRP_LOGPFX_FAM "Master_Down_Timer expired",
		  r->vr->vrid, family2str(r->family));
	vrrp_router_event(r, VRRP_RUN_EV_ALONE);
}

/* The devices serve: the advertisement, and the addresses, each from its own device */
static void vrrp_announce(struct vrrp_router *r)
{
	struct interface *ip4 = vrrp_if_ip4(r);

	event_add_timer_msec(master, vrrp_adver_timer_expire, r,
			     r->vr->advertisement_interval * CS2MS, &r->t_adver_timer);
	vrrp_send_advertisement(r);
	if (r->family == AF_INET6 && vrrp_if_mvl(r))
		vrrp_ndisc_una_send_all(r);
	if (ip4)
		vrrp_garp_send_all(r, ip4, r->family == AF_INET ? r->addrs : r->addrs4);
}

/* Nothing of what it was made of is left. The virtual router goes with the last of the two */
static void vrrp_router_over(struct vrrp_router *r)
{
	struct vrrp_vrouter *vr = r->vr;

	event_cancel(&r->t_look);
	r->number = 0;
	r->idle_reason = NULL;
	r->shut[0] = '\0';
	zapi_vrrp_run_fini(&r->what);
	list_delete_all_node(r->addrs);
	list_delete_all_node(r->addrs4);
	if (vr->v4->number || vr->v6->number || vr->v4->shut[0] || vr->v6->shut[0])
		return;
	hash_release(vrrp_vrouters_hash, vr);
	if (vr->interface[0])
		vrrp_groups_del(&vrrp_groups, vr);
	list_delete(&vr->v4->addrs);
	list_delete(&vr->v4->addrs4);
	list_delete(&vr->v6->addrs);
	list_delete(&vr->v6->addrs4);
	XFREE(MTYPE_VRRP_RTR, vr->v4);
	XFREE(MTYPE_VRRP_RTR, vr->v6);
	XFREE(MTYPE_VRRP_RTR, vr);
}

void vrrp_router_event(struct vrrp_router *r, enum vrrp_run_event ev)
{
	static const int states[] = {
		[VRRP_RUN_IDLE] = VRRP_STATE_INITIALIZE,
		[VRRP_RUN_BACKUP] = VRRP_STATE_BACKUP,
		[VRRP_RUN_MASTER] = VRRP_STATE_MASTER,
	};
	const enum vrrp_run_role was = r->run.role;
	const struct vrrp_run_act act = vrrp_run_step(&r->run, ev);
	const enum vrrp_run_role is = r->run.role;

	if (act.goodbye)
		vrrp_send_goodbye(r);
	if (!r->run.on_air) {
		event_cancel(&r->t_adver_timer);
		memset(&r->src, 0, sizeof(r->src));
	}
	if (is != was) {
		zlog_info(VRRP_LOGPFX VRRP_LOGPFX_VRID VRRP_LOGPFX_FAM "%s -> %s", r->vr->vrid,
			  family2str(r->family), vrrp_state_names[r->fsm.state],
			  vrrp_state_names[states[is]]);
		r->fsm.state = states[is];
		++r->stats.trans_cnt;
	}
	if (is != VRRP_RUN_BACKUP)
		event_cancel(&r->t_master_down_timer);
	else if (!r->t_master_down_timer) {
		if (was == VRRP_RUN_IDLE) {
			r->master_heard = false;
			r->master_adver_interval = r->vr->advertisement_interval;
		}
		vrrp_recalculate_timers(r);
		vrrp_master_waits(r, false);
	}
	if (is == VRRP_RUN_IDLE)
		vrrp_close_sockets(r);
	else if (!r->t_read)
		event_add_read(master, vrrp_read, r, r->sock_rx, &r->t_read);
	if (act.announce)
		vrrp_announce(r);
	if (act.tell)
		vrrp_words_tell(r, false);
	if (act.end) {
		vrrp_words_tell(r, true);
		vrrp_router_over(r);
		return;
	}
	/* one that owns the addresses waits for nobody */
	if (is == VRRP_RUN_BACKUP && was == VRRP_RUN_IDLE && r->priority == VRRP_PRIO_MASTER)
		vrrp_router_event(r, VRRP_RUN_EV_ALONE);
	/* what went while it was on the air counts now */
	else if (is == VRRP_RUN_BACKUP && was == VRRP_RUN_MASTER)
		event_add_timer_msec(master, vrrp_look_run, r, 0, &r->t_look);
}

/* What can change while it runs */
static void vrrp_router_soft(struct vrrp_router *r, const struct zapi_vrrp_run *what)
{
	struct vrrp_vrouter *vr = r->vr;

	vr->priority = r->priority = what->priority;
	vr->preempt_mode = what->preempt;
	vr->checksum_with_ipv4_pseudoheader = what->checksum_pseudo;
	vr->advertisement_interval = what->interval;
	/* a master that speaks the other version is not heard any more */
	if (r->version != what->version)
		r->master_heard = false;
	r->version = what->version;
	if (r->family == AF_INET || !vr->v4->number)
		vr->version = what->version;
	r->what.priority = what->priority;
	r->what.preempt = what->preempt;
	r->what.checksum_pseudo = what->checksum_pseudo;
	r->what.interval = what->interval;
	r->what.version = what->version;
	/*
	 * Until a master was heard its interval is taken for this node's. In version 2 it always
	 * is: one with another interval is not listened to.
	 */
	if (r->version == 2 || !r->master_heard)
		r->master_adver_interval = what->interval;
	vrrp_recalculate_timers(r);
	if (r->t_master_down_timer)
		vrrp_master_down_arm(r);
	/* the others wait by the interval that they have by now */
	if (r->t_adver_timer && event_timer_remain_msec(r->t_adver_timer) > what->interval * CS2MS) {
		event_cancel(&r->t_adver_timer);
		event_add_timer_msec(master, vrrp_adver_timer_expire, r, what->interval * CS2MS,
				     &r->t_adver_timer);
	}
}

void vrrp_router_changes(struct vrrp_router *r, const struct zapi_vrrp_run *what)
{
	vrrp_router_soft(r, what);
}

/* It is made of that, which stays the caller's */
static void vrrp_router_takes(struct vrrp_router *r, const struct zapi_vrrp_run *what)
{
	struct vrrp_vrouter *vr = r->vr;

	zapi_vrrp_run_fini(&r->what);
	list_delete_all_node(r->addrs);
	list_delete_all_node(r->addrs4);
	r->naddr_told = -1;
	r->parent = vr->parent;
	r->what = *what;
	r->vmac = what->leg[0].mac;
	for (uint l = 0; l < what->n; l++) {
		r->what.leg[l].addrs = NULL;
		for (uint i = 0; i < darr_len(what->leg[l].addrs); i++) {
			const struct prefix *p = &what->leg[l].addrs[i];
			struct ipaddr *ip = XCALLOC(MTYPE_VRRP_IP, sizeof(*ip));

			*darr_append(r->what.leg[l].addrs) = *p;
			ip->ipa_type = p->family == AF_INET ? IPADDR_V4 : IPADDR_V6;
			memcpy(&ip->ip, &p->u.prefix, family2addrsize(p->family));
			if (p->family != r->family)
				r->vmac4 = what->leg[l].mac;
			listnode_add(p->family == r->family ? r->addrs : r->addrs4, ip);
		}
	}
	vrrp_router_soft(r, what);
}

void vrrp_router_shut(struct vrrp_router *r, const struct zapi_vrrp_run *what, const char *why)
{
	if (!what) {
		vrrp_router_over(r);
		return;
	}
	vrrp_router_takes(r, what);
	strlcpy(r->shut, why, sizeof(r->shut));
}

void vrrp_router_runs(struct vrrp_router *r, const struct zapi_vrrp_run *what)
{
	r->run = (struct vrrp_run_state){};
	r->shut[0] = '\0';
	vrrp_router_takes(r, what);
	DEBUGD(&vrrp_dbg_proto, VRRP_LOGPFX VRRP_LOGPFX_VRID VRRP_LOGPFX_FAM "run %u of %s",
	       r->vr->vrid, family2str(r->family), r->number, what->name);
	vrrp_router_look(r);
}

struct vrrp_vrouter *vrrp_vrouter_create(ifindex_t parent, const struct zapi_vrrp_run *of)
{
	struct vrrp_vrouter *vr = XCALLOC(MTYPE_VRRP_RTR, sizeof(*vr));
	static uint64_t made;

	vr->parent = parent;
	vr->vrid = of->vrid;
	strlcpy(vr->of.vpls, of->vpls, sizeof(vr->of.vpls));
	strlcpy(vr->of.tenant, of->tenant, sizeof(vr->of.tenant));
	strlcpy(vr->of.set, of->set, sizeof(vr->of.set));
	vr->accept_mode = true;
	vr->v4 = vrrp_router_create(vr, AF_INET);
	vr->v6 = vrrp_router_create(vr, AF_INET6);
	(void)hash_get(vrrp_vrouters_hash, vr, hash_alloc_intern);
	vr->made = ++made;
	if (vrrp_run_group(of, vr->interface))
		vrrp_groups_add(&vrrp_groups, vr);
	return vr;
}

void vrrp_if_change(struct interface *ifp)
{
	struct list *vrs;
	struct vrrp_vrouter *vr;
	struct listnode *ln;

	/* vrrp_fini() went before */
	if (!vrrp_vrouters_hash)
		return;
	vrs = hash_to_list(vrrp_vrouters_hash);
	for (ALL_LIST_ELEMENTS_RO(vrs, ln, vr)) {
		struct vrrp_router *rs[] = { vr->v4, vr->v6 };

		for (uint i = 0; i < array_size(rs); i++) {
			struct vrrp_router *r = rs[i];
			bool uses = r->parent == ifp->ifindex;

			for (uint l = 0; r->number && l < r->what.n; l++)
				uses = uses || r->what.leg[l].ifindex == ifp->ifindex;
			if (r->number && uses)
				vrrp_router_look(r);
		}
	}
	list_delete(&vrs);
}

/* Other ------------------------------------------------------------------- */

static unsigned int vrrp_hash_key(const void *arg)
{
	return jhash(&arg, sizeof(arg), 0);
}

static bool vrrp_hash_cmp(const void *arg1, const void *arg2)
{
	return arg1 == arg2;
}

void vrrp_init(void)
{
	vrrp_vrouters_hash = hash_create(&vrrp_hash_key, vrrp_hash_cmp,
					 "VRRP virtual router hash");
	vrf_init(NULL, NULL, NULL, NULL);
}

static void vrrp_router_fini(struct vrrp_router *r)
{
	if (r->number)
		vrrp_router_event(r, VRRP_RUN_EV_SHUT_ENDS);
	else if (r->shut[0])
		vrrp_router_shut(r, NULL, NULL);
}

/* Behind vrrp_words_end(): what still runs ends without a word */
void vrrp_fini(void)
{
	struct list *vrs = hash_to_list(vrrp_vrouters_hash);
	struct vrrp_vrouter *vr;
	struct listnode *ln;

	for (ALL_LIST_ELEMENTS_RO(vrs, ln, vr)) {
		/* the virtual router goes with the last of the two */
		struct vrrp_router *v6 = vr->v6->number || vr->v6->shut[0] ? vr->v6 : NULL;

		vrrp_router_fini(vr->v4);
		if (v6)
			vrrp_router_fini(v6);
	}
	list_delete(&vrs);
	hash_clean_and_free(&vrrp_vrouters_hash, NULL);
}
