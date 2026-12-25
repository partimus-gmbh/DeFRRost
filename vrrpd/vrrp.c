// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * VRRP global definitions and state machine.
 * Copyright (C) 2018-2019 Cumulus Networks, Inc.
 * Quentin Young
 */
#include <zebra.h>

#include "lib/darr.h"
#include "lib/hash.h"
#include "lib/hook.h"
#include "lib/if.h"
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
#include "vrrp_services.h"
#include "vrrp_vrid.h"
#include "vrrp_ndisc.h"
#include "vrrp_packet.h"
#include "vrrp_zebra.h"

#define VRRP_LOGPFX "[CORE] "

DEFINE_MTYPE_STATIC(VRRPD, VRRP_IP, "VRRP IP address");
DEFINE_MTYPE_STATIC(VRRPD, VRRP_RTR, "VRRP Router");

/* statics */
struct hash *vrrp_vrouters_hash;
/* the classic virtual routers that wait while a set holds their VRID */
static struct vrrp_vrouter **vrrp_held_vrouters; /* darr */

struct vrrp_defaults vd;

const char *const vrrp_state_names[3] = {
	[VRRP_STATE_INITIALIZE] = "Initialize",
	[VRRP_STATE_MASTER] = "Master",
	[VRRP_STATE_BACKUP] = "Backup",
};

static const char *const vrrp_event_names[2] = {
	[VRRP_EVENT_STARTUP] = "Startup",
	[VRRP_EVENT_SHUTDOWN] = "Shutdown",
};


/* Utility functions ------------------------------------------------------- */

/*
 * Sets an ethaddr to RFC-defined Virtual Router MAC address.
 *
 * mac
 *    ethaddr to set
 *
 * v6
 *    Whether this is a V6 or V4 Virtual Router MAC
 *
 * vrid
 *    Virtual Router Identifier
 */
static void vrrp_mac_set(struct ethaddr *mac, bool v6, uint8_t vrid)
{
	/*
	 * V4: 00-00-5E-00-01-{VRID}
	 * V6: 00-00-5E-00-02-{VRID}
	 */
	mac->octet[0] = 0x00;
	mac->octet[1] = 0x00;
	mac->octet[2] = 0x5E;
	mac->octet[3] = 0x00;
	mac->octet[4] = v6 ? 0x02 : 0x01;
	mac->octet[5] = vrid;
}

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

/*
 * Determines if a VRRP router is the owner of the specified address.
 *
 * The determining factor for whether an interface is the address owner is
 * simply whether the address is assigned to the VRRP base interface by someone
 * other than vrrpd.
 *
 * This function should always return the correct answer regardless of
 * master/backup status.
 *
 * ifp
 *    The interface to check ownership of. This should be the base interface of
 *    a VRRP router.
 *
 * vr
 *    Virtual Router
 *
 * Returns:
 *    whether or not vr owns the specified address
 */
static bool vrrp_is_owner(struct interface *ifp, struct ipaddr *addr)
{
	/*
	 * This code sanity checks implicit ownership configuration. Ideally,
	 * the way we determine address ownership status for this VRRP router
	 * is by looking at whether our VIPs are also assigned to the base
	 * interface, and therefore count as "real" addresses. This frees the
	 * user from having to manually configure priority 255 to indicate
	 * address ownership. However, this means one of the VIPs will be used
	 * as the source address for VRRP advertisements, which in turn means
	 * that other VRRP routers will be receiving packets with a source
	 * address they themselves have. This causes lots of different issues
	 * so for now we're disabling this and forcing the user to configure
	 * priority 255 to indicate ownership.
	 */

	return false;

#if 0
	struct prefix p;

	p.family = IS_IPADDR_V4(addr) ? AF_INET : AF_INET6;
	p.prefixlen = IS_IPADDR_V4(addr) ? IPV4_MAX_BITLEN : IPV6_MAX_BITLEN;
	memcpy(&p.u, &addr->ip, sizeof(addr->ip));

	return !!connected_lookup_prefix_exact(ifp, &p);
#endif
}

/*
 * Whether an interface has a MAC address that matches the VRRP RFC.
 *
 * ifp
 *    Interface to check
 *
 * Returns:
 *    Whether the interface has a VRRP mac or not
 */
static bool vrrp_ifp_has_vrrp_mac(struct interface *ifp)
{
	struct ethaddr vmac4;
	struct ethaddr vmac6;

	vrrp_mac_set(&vmac4, 0, 0x00);
	vrrp_mac_set(&vmac6, 1, 0x00);

	return !memcmp(ifp->hw_addr, vmac4.octet, sizeof(vmac4.octet) - 1)
	       || !memcmp(ifp->hw_addr, vmac6.octet, sizeof(vmac6.octet) - 1);
}

/*
 * Lookup the Virtual Router instance that could use a macvlan subinterface
 * which no router holds.
 *
 * The VRID is extracted from the interface MAC and the 2-tuple (iface, vrid)
 * is used to look up any existing instances that match the interface. It does
 * not matter whether the instance is already bound to the interface or not.
 *
 * Note that the interface linkages must be correct for this to work. In other
 * words, the macvlan must have a valid VRRP MAC, and its link_ifindex must be
 * be equal to the ifindex of another interface in the interface RB trees (its
 * parent). If these conditions aren't satisfied we won't find the VR.
 *
 * mvl_ifp
 *    Interface pointer to use to lookup. Should be a macvlan device.
 *
 * Returns:
 *    Virtual Router, if found
 *    NULL otherwise
 */
static struct vrrp_vrouter *vrrp_lookup_by_if_mvl(struct interface *mvl_ifp)
{
	struct interface *p;

	if (!mvl_ifp || mvl_ifp->link_ifindex == 0
	    || !vrrp_ifp_has_vrrp_mac(mvl_ifp)) {
		if (mvl_ifp && mvl_ifp->link_ifindex == 0)
			DEBUGD(&vrrp_dbg_zebra,
			       VRRP_LOGPFX
			       "Interface %s has no parent ifindex; disregarding",
			       mvl_ifp->name);
		if (mvl_ifp && !vrrp_ifp_has_vrrp_mac(mvl_ifp))
			DEBUGD(&vrrp_dbg_zebra,
			       VRRP_LOGPFX
			       "Interface %s has a non-VRRP MAC; disregarding",
			       mvl_ifp->name);
		return NULL;
	}

	p = if_lookup_by_index(mvl_ifp->link_ifindex, mvl_ifp->vrf->vrf_id);

	if (!p) {
		DEBUGD(&vrrp_dbg_zebra,
		       VRRP_LOGPFX
		       "Tried to lookup interface %d, parent of %s, but it doesn't exist",
		       mvl_ifp->link_ifindex, mvl_ifp->name);
		return NULL;
	}

	uint8_t vrid = mvl_ifp->hw_addr[5];

	return vrrp_lookup(p, vrid);
}

/*
 * Lookup the Virtual Router instances an interface belongs to: the ones
 * configured on it and the ones that hold it as a macvlan device of an
 * instance.
 *
 * The device's MAC says nothing here: a vrrp set can have any MAC, also one
 * with the VRID of another router. Which classic router a device no router
 * holds could go to is vrrp_bind_pending()'s question.
 *
 * ifp
 *    Interface pointer to use to lookup. Can be any interface.
 *
 * Returns:
 *    List of virtual routers found, each once
 */
static struct list *vrrp_lookup_by_if_any(struct interface *ifp)
{
	struct list *l = hash_to_list(vrrp_vrouters_hash);
	struct listnode *ln, *nn;
	struct vrrp_vrouter *vr;

	for (ALL_LIST_ELEMENTS(l, ln, nn, vr))
		if (vr->ifp != ifp && vr->v4->mvl_ifp != ifp && vr->v6->mvl_ifp != ifp &&
		    vr->v6->mvl_ifp4 != ifp)
			list_delete_node(l, ln);

	return l;
}

bool vrrp_device_has_classic(ifindex_t ifindex)
{
	struct list *l = hash_to_list(vrrp_vrouters_hash);
	struct vrrp_vrouter *vr;
	struct listnode *ln;
	bool has = false;

	/* a router that waits for its VRID is not in the table and has no device */
	for (ALL_LIST_ELEMENTS_RO(l, ln, vr)) {
		const struct interface *dev4 = vr->v4->mvl_ifp, *dev6 = vr->v6->mvl_ifp;

		if (!vr->services)
			has = has || (dev4 && dev4->ifindex == ifindex) ||
			      (dev6 && dev6->ifindex == ifindex);
	}
	list_delete(&l);
	return has;
}

/* Configuration controllers ----------------------------------------------- */

#define VRRP_NOT_REPORTED "An interface zebra has not reported since it connected"

void vrrp_check_start(struct vrrp_vrouter *vr)
{
	struct vrrp_router *r;
	bool start;
	const char *whynot = NULL;

	if (vr->shutdown || vr->ifp == NULL || vr->held)
		return;

	r = vr->v4;
	/* Must not already be started */
	start = r->fsm.state == VRRP_STATE_INITIALIZE;
	if (!start)
		r->idle_reason = NULL;
	whynot = (!start && !whynot) ? "Already running" : whynot;
	/* The IPv6 instance may elect for the IPv4 addresses */
	start = start && !vr->v4_on_v6;
	whynot = (!start && !whynot) ? "The IPv6 instance elects for the IPv4 addresses" : whynot;
	/* Must have a parent interface */
	start = start && (vr->ifp != NULL);
	whynot = (!start && !whynot) ? "No base interface" : whynot;
#if 0
	/* Parent interface must be up */
	start = start && if_is_operative(vr->ifp);
	start = (!start && !whynot) ? "Base interface inoperative" : whynot;
#endif
	/* Parent interface must have at least one v4 */
	start = start && connected_count_by_family(vr->ifp, AF_INET) > 0;
	whynot = (!start && !whynot) ? "No primary IPv4 address" : whynot;
	/* Must have a macvlan interface */
	start = start && (r->mvl_ifp != NULL);
	whynot = (!start && !whynot) ? "No VRRP interface" : whynot;
#if 0
	/* Macvlan interface must be admin up */
	start = start && CHECK_FLAG(r->mvl_ifp->flags, IFF_UP);
	start = (!start && !whynot) ? "Macvlan device admin down" : whynot;
#endif
	/* The devices must be ones the current zebra reported */
	start = start && vrrp_if_known(vr->ifp) && vrrp_if_known(r->mvl_ifp);
	whynot = (!start && !whynot) ? VRRP_NOT_REPORTED : whynot;
	/* Must have at least one VIP configured */
	start = start && r->addrs->count > 0;
	whynot = (!start && !whynot) ? "No Virtual IP address configured"
				     : whynot;
	r->idle_reason = start ? NULL : whynot;
	if (start)
		vrrp_event(r, VRRP_EVENT_STARTUP);
	else if (whynot && !vr->v4_on_v6)
		zlog_warn(VRRP_LOGPFX VRRP_LOGPFX_VRID VRRP_LOGPFX_FAM
			  "Refusing to start Virtual Router: %s",
			  vr->vrid, family2str(r->family), whynot);

	whynot = NULL;

	r = vr->v6;
	/* Must not already be started */
	start = r->fsm.state == VRRP_STATE_INITIALIZE;
	if (!start)
		r->idle_reason = NULL;
	whynot = (!start && !whynot) ? "Already running" : whynot;
	/* Must not be v2 */
	start = start && r->version != 2;
	whynot = (!start && !whynot) ? "VRRPv2 does not support v6" : whynot;
	/* Must have a parent interface */
	start = start && (vr->ifp != NULL);
	whynot = (!start && !whynot) ? "No base interface" : whynot;
#if 0
	/* Parent interface must be up */
	start = start && if_is_operative(vr->ifp);
	start = (!start && !whynot) ? "Base interface inoperative" : whynot;
#endif
	/* Must have a macvlan interface */
	start = start && (r->mvl_ifp != NULL);
	whynot = (!start && !whynot) ? "No VRRP interface" : whynot;
	/* A services router sends from the base interface's link-local */
	start = start && (!vr->services || connected_get_linklocal(vr->ifp));
	whynot = (!start && !whynot) ? "No IPv6 link-local on the base interface" : whynot;
#if 0
	/* Macvlan interface must be admin up */
	start = start && CHECK_FLAG(r->mvl_ifp->flags, IFF_UP);
	start = (!start && !whynot) ? "Macvlan device admin down" : whynot;
	/* Macvlan interface must have a link local */
	start = start && connected_get_linklocal(r->mvl_ifp);
	whynot =
		(!start && !whynot) ? "No link local address configured" : whynot;
	/* Macvlan interface must have a v6 IP besides the link local */
	start = start && (connected_count_by_family(r->mvl_ifp, AF_INET6) > 1);
	whynot = (!start && !whynot)
			 ? "No Virtual IPv6 address configured on macvlan device"
			 : whynot;
#endif
	/* The IPv4 addresses it elects for need their macvlan */
	start = start && (!vr->v4_on_v6 || r->mvl_ifp4 != NULL);
	whynot = (!start && !whynot) ? "No VRRP interface for the IPv4 addresses" : whynot;
	/* The devices must be ones the current zebra reported */
	start = start && vrrp_if_known(vr->ifp) && vrrp_if_known(r->mvl_ifp) &&
		(!vr->v4_on_v6 || vrrp_if_known(r->mvl_ifp4));
	whynot = (!start && !whynot) ? VRRP_NOT_REPORTED : whynot;
	/* Must have at least one VIP configured, of either family */
	start = start && (r->addrs->count > 0 || (vr->v4_on_v6 && vr->v4->addrs->count > 0));
	whynot =
		(!start && !whynot) ? "No Virtual IP address configured" : whynot;
	r->idle_reason = start ? NULL : whynot;
	if (start)
		vrrp_event(r, VRRP_EVENT_STARTUP);
	else if (whynot)
		zlog_warn(VRRP_LOGPFX VRRP_LOGPFX_VRID VRRP_LOGPFX_FAM
			  "Refusing to start Virtual Router: %s",
			  vr->vrid, family2str(r->family), whynot);
}

void vrrp_set_version(struct vrrp_vrouter *vr, uint8_t version)
{
	vr->version = version;
	vr->v4->version = version;
	vr->v6->version = version;
}

void vrrp_set_priority(struct vrrp_vrouter *vr, uint8_t priority)
{
	vr->priority = priority;
	vr->v4->priority = priority;
	vr->v6->priority = priority;
}

void vrrp_set_advertisement_interval(struct vrrp_vrouter *vr,
				     uint16_t advertisement_interval)
{
	if (vr->advertisement_interval == advertisement_interval)
		return;

	vr->advertisement_interval = advertisement_interval;
	vrrp_recalculate_timers(vr->v4);
	vrrp_recalculate_timers(vr->v6);
}

/*
 * The macvlan that holds the IPv4 addresses r elects for, the device of its
 * gratuitous ARP. NULL for a router that elects for none.
 */
static struct interface *vrrp_arp_ifp(const struct vrrp_router *r)
{
	if (r->family == AF_INET)
		return r->vr->v4_on_v6 ? NULL : r->mvl_ifp;
	return r->vr->v4_on_v6 ? r->mvl_ifp4 : NULL;
}

/* The IPv4 addresses r elects for: the IPv4 router holds them for either. */
static struct list *vrrp_arp_addrs(const struct vrrp_router *r)
{
	return r->vr->v4->addrs;
}

/*
 * A router can announce mac from ifp: ifp is up and has mac. The MAC of a
 * set's device can change in place before zebra's binding names the new one:
 * nothing goes out with the old one, the new binding restarts the instance.
 */
static bool vrrp_can_announce(const struct interface *ifp, const struct ethaddr *mac)
{
	return if_is_operative(ifp) && ifp->hw_addr_len == ETH_ALEN &&
	       !memcmp(ifp->hw_addr, mac->octet, ETH_ALEN);
}

static bool vrrp_has_ip(struct vrrp_vrouter *vr, struct ipaddr *ip)
{
	struct vrrp_router *r = ip->ipa_type == IPADDR_V4 ? vr->v4 : vr->v6;
	struct listnode *ln;
	struct ipaddr *iter;

	for (ALL_LIST_ELEMENTS_RO(r->addrs, ln, iter))
		if (!ipaddr_cmp(iter, ip))
			return true;

	return false;
}

int vrrp_add_ip(struct vrrp_vrouter *vr, struct ipaddr *ip)
{
	struct vrrp_router *r = IS_IPADDR_V4(ip) ? vr->v4 : vr->v6;
	int af = r->family;

	assert(r->family == af);
	assert(!(r->version == 2 && ip->ipa_type == IPADDR_V6));

	if (vrrp_has_ip(r->vr, ip))
		return 0;

	if (!vrrp_is_owner(r->vr->ifp, ip) && r->is_owner) {
		char ipbuf[INET6_ADDRSTRLEN];

		inet_ntop(r->family, &ip->ip, ipbuf, sizeof(ipbuf));
		zlog_err(
			VRRP_LOGPFX VRRP_LOGPFX_VRID VRRP_LOGPFX_FAM
			"This VRRP router is not the address owner of %s, but is the address owner of other addresses; this config is unsupported.",
			r->vr->vrid, family2str(r->family), ipbuf);
		return -1;
	}

	struct ipaddr *new = XCALLOC(MTYPE_VRRP_IP, sizeof(struct ipaddr));

	*new = *ip;
	listnode_add(r->addrs, new);

	/* the router that elects for the address announces it, or it waits */
	struct vrrp_router *e = (r->family == AF_INET && vr->v4_on_v6) ? vr->v6 : r;
	struct interface *arp_ifp = vrrp_arp_ifp(e);

	if (e->fsm.state == VRRP_STATE_MASTER) {
		switch (r->family) {
		case AF_INET:
			if (!arp_ifp)
				break;
			if (vrrp_can_announce(arp_ifp, &vr->v4->vmac))
				vrrp_garp_send(e, arp_ifp, &new->ipaddr_v4);
			else
				e->garp_pending = true;
			break;
		case AF_INET6:
			if (vrrp_can_announce(r->mvl_ifp, &r->vmac))
				vrrp_ndisc_una_send(r, new);
			else
				r->ndisc_pending = true;
			break;
		}
	}

	return 0;
}

int vrrp_add_ipv4(struct vrrp_vrouter *vr, struct in_addr v4)
{
	struct ipaddr ip;

	ip.ipa_type = IPADDR_V4;
	ip.ipaddr_v4 = v4;
	return vrrp_add_ip(vr, &ip);
}

int vrrp_add_ipv6(struct vrrp_vrouter *vr, struct in6_addr v6)
{
	assert(vr->v6->version != 2);

	struct ipaddr ip;

	ip.ipa_type = IPADDR_V6;
	ip.ipaddr_v6 = v6;
	return vrrp_add_ip(vr, &ip);
}

int vrrp_del_ip(struct vrrp_vrouter *vr, struct ipaddr *ip)
{
	struct listnode *ln, *nn;
	struct ipaddr *iter;
	int ret = 0;

	struct vrrp_router *r = IS_IPADDR_V4(ip) ? vr->v4 : vr->v6;

	if (!vrrp_has_ip(r->vr, ip))
		return 0;

	for (ALL_LIST_ELEMENTS(r->addrs, ln, nn, iter))
		if (!ipaddr_cmp(iter, ip)) {
			list_delete_node(r->addrs, ln);
			XFREE(MTYPE_VRRP_IP, iter);
		}

	/*
	 * NB: Deleting the last address and then issuing a shutdown will cause
	 * transmission of a priority 0 VRRP Advertisement - as per the RFC -
	 * but it will have no addresses. This is not forbidden in the RFC but
	 * might confuse other implementations.
	 */
	if (r->addrs->count == 0 && r->fsm.state != VRRP_STATE_INITIALIZE)
		ret = vrrp_event(r, VRRP_EVENT_SHUTDOWN);

	return ret;
}

int vrrp_del_ipv6(struct vrrp_vrouter *vr, struct in6_addr v6)
{
	struct ipaddr ip;

	ip.ipa_type = IPADDR_V6;
	ip.ipaddr_v6 = v6;
	return vrrp_del_ip(vr, &ip);
}

int vrrp_del_ipv4(struct vrrp_vrouter *vr, struct in_addr v4)
{
	struct ipaddr ip;

	ip.ipa_type = IPADDR_V4;
	ip.ipaddr_v4 = v4;
	return vrrp_del_ip(vr, &ip);
}


/* Creation and destruction ------------------------------------------------ */

static void vrrp_router_addr_list_del_cb(void *val)
{
	struct ipaddr *ip = val;

	XFREE(MTYPE_VRRP_IP, ip);
}

/*
 * Search for a suitable macvlan subinterface we can attach to, and if found,
 * attach to it. One that zebra holds for a vrrp set is none: a set can have
 * the MAC this router looks for, also with another VRID.
 *
 * r
 *    Router to attach to interface
 *
 * Returns:
 *    Whether an interface was successfully attached
 */
static bool vrrp_attach_interface(struct vrrp_router *r)
{
	/* Search for existing interface with computed MAC address */
	struct interface **ifps;

	/* zebra's binding names the macvlan of a services instance */
	if (r->vr->services)
		return !!r->mvl_ifp;

	size_t ifps_cnt =
		if_lookup_by_hwaddr(r->vmac.octet, sizeof(r->vmac.octet), &ifps,
				    r->vr->ifp->vrf->vrf_id);

	/*
	 * Filter to only those macvlan interfaces whose parent is the base
	 * interface this VRRP router is configured on.
	 *
	 * If there are still multiple interfaces we just select the first one,
	 * as it should be functionally identical to the others.
	 */
	unsigned int candidates = 0;
	struct interface *selection = NULL;

	/* an interface object whose device is gone is no candidate */
	for (unsigned int i = 0; i < ifps_cnt; i++) {
		struct vrrp_dev_use use = {
			.known = vrrp_if_known(ifps[i]),
			.held = vrrp_services_holds(ifps[i]),
			.runs = true,
		};

		if (ifps[i]->link_ifindex != r->vr->ifp->ifindex ||
		    !vrrp_dev_step(&use).classic_take)
			ifps[i] = NULL;
		else {
			selection = selection ? selection : ifps[i];
			candidates++;
		}
	}

	if (ifps_cnt)
		XFREE(MTYPE_TMP, ifps);

	char ethstr[ETHER_ADDR_STRLEN];

	prefix_mac2str(&r->vmac, ethstr, sizeof(ethstr));

	assert(!!selection == !!candidates);

	if (candidates == 0)
		zlog_warn(VRRP_LOGPFX VRRP_LOGPFX_VRID VRRP_LOGPFX_FAM
			  "Interface: None (no interface found w/ MAC %s)",
			  r->vr->vrid, family2str(r->family), ethstr);
	else if (candidates > 1)
		zlog_warn(VRRP_LOGPFX VRRP_LOGPFX_VRID VRRP_LOGPFX_FAM
			  "Interface: Multiple interfaces found; using %s",
			  r->vr->vrid, family2str(r->family), selection->name);
	else
		zlog_info(VRRP_LOGPFX VRRP_LOGPFX_VRID VRRP_LOGPFX_FAM
			  "Interface: %s",
			  r->vr->vrid, family2str(r->family), selection->name);

	r->mvl_ifp = selection;

	return !!r->mvl_ifp;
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
	r->priority = vr->priority;
	r->version = vr->version;
	r->fsm.state = VRRP_STATE_INITIALIZE;
	vrrp_mac_set(&r->vmac, family == AF_INET6, vr->vrid);

	return r;
}

static void vrrp_router_destroy(struct vrrp_router *r)
{
	if (r->is_active)
		vrrp_event(r, VRRP_EVENT_SHUTDOWN);

	if (r->sock_rx >= 0)
		close(r->sock_rx);
	if (r->sock_tx >= 0)
		close(r->sock_tx);

	/* FIXME: also delete list elements */
	list_delete(&r->addrs);
	XFREE(MTYPE_VRRP_RTR, r);
}

/* A virtual router with its two instances, in no table and with no device. */
static struct vrrp_vrouter *vrrp_vrouter_new(struct interface *ifp, uint8_t vrid, uint8_t version,
					     struct vrrp_svc_set *set)
{
	struct vrrp_vrouter *vr;

	if (version != 2 && version != 3)
		return NULL;

	vr = XCALLOC(MTYPE_VRRP_RTR, sizeof(struct vrrp_vrouter));

	vr->services = set;
	vr->ifp = ifp;
	vr->version = version;
	vr->vrid = vrid;
	vr->priority = vd.priority;
	vr->preempt_mode = vd.preempt_mode;
	vr->accept_mode = vd.accept_mode;
	vr->checksum_with_ipv4_pseudoheader =
		vd.checksum_with_ipv4_pseudoheader;
	vr->shutdown = vd.shutdown;

	vr->v4 = vrrp_router_create(vr, AF_INET);
	vr->v6 = vrrp_router_create(vr, AF_INET6);

	vrrp_set_advertisement_interval(vr, vd.advertisement_interval);

	return vr;
}

/* The classic router of ifp's vrid that waits, NULL without one. */
static struct vrrp_vrouter *vrrp_held_find(const struct interface *ifp, uint8_t vrid)
{
	struct vrrp_vrouter **i;

	darr_foreach_p (vrrp_held_vrouters, i)
		if ((*i)->vrid == vrid && strmatch((*i)->ifp->name, ifp->name))
			return *i;
	return NULL;
}

/* What holds ifp's vrid, for vrrp_vrid_step(). */
static struct vrrp_vrid_holders vrrp_vrid_holders(const struct interface *ifp, uint8_t vrid)
{
	struct vrrp_vrouter *vr = vrrp_lookup(ifp, vrid);
	struct vrrp_vrouter *classic = vrrp_lookup_classic(ifp, vrid);

	return (struct vrrp_vrid_holders){
		.classic = classic != NULL,
		.set = vr && vr->services,
		.taken = classic && classic->taken,
	};
}

/* The classic router of ifp's vrid keeps what vrrp_vrid_step() left in h. */
static void vrrp_vrid_keep(const struct interface *ifp, uint8_t vrid,
			   const struct vrrp_vrid_holders *h)
{
	struct vrrp_vrouter *classic = vrrp_lookup_classic(ifp, vrid);

	if (classic)
		classic->taken = h->taken;
}

/* vr holds its VRID: it is in the table and takes its devices. */
static void vrrp_vrouter_take(struct vrrp_vrouter *vr)
{
	vr->held = false;
	(void)hash_get(vrrp_vrouters_hash, vr, hash_alloc_intern);
	vrrp_attach_interface(vr->v4);
	vrrp_attach_interface(vr->v6);
}

/*
 * The instance r of a classic router stops and lets go of its device, which
 * stays protodown: the router's addresses can be on it.
 */
static void vrrp_router_yield(struct vrrp_router *r)
{
	vrrp_event(r, VRRP_EVENT_SHUTDOWN);
	r->mvl_ifp = NULL;
}

void vrrp_device_taken(struct interface *dev)
{
	struct list *vrs = vrrp_lookup_by_if_any(dev);
	struct vrrp_dev_use use = {
		.known = vrrp_if_known(dev),
		.held = true,
		.taken = true,
	};
	struct vrrp_vrouter *vr;
	struct listnode *ln;

	for (ALL_LIST_ELEMENTS_RO(vrs, ln, vr)) {
		if (vr->services || vr->ifp == dev)
			continue;
		zlog_info(VRRP_LOGPFX VRRP_LOGPFX_VRID
			  "A vrrp set takes the device %s, the classic router stops on it",
			  vr->vrid, dev->name);
		if (vr->v4->mvl_ifp == dev)
			vrrp_router_yield(vr->v4);
		if (vr->v6->mvl_ifp == dev)
			vrrp_router_yield(vr->v6);
		/* it says that it has no device */
		vrrp_check_start(vr);
	}
	list_delete(&vrs);
	/*
	 * zebra holds the device protodown by itself and keeps what a client
	 * asks for until it lets the device go. What a classic router asked
	 * for, one that waits for its VRID included, ends here.
	 */
	if (vrrp_dev_step(&use).withdraw)
		vrrp_zebra_protodown_leave();
}

/* The classic router vr waits: it stops, lets go of its devices and leaves the table. */
static void vrrp_vrouter_hold(struct vrrp_vrouter *vr)
{
	zlog_info(VRRP_LOGPFX VRRP_LOGPFX_VRID
		  "A vrrp set holds the VRID on %s, the classic router waits",
		  vr->vrid, vr->ifp->name);
	vrrp_router_yield(vr->v4);
	vrrp_router_yield(vr->v6);
	hash_release(vrrp_vrouters_hash, vr);
	vr->held = true;
	*darr_append(vrrp_held_vrouters) = vr;
	vrrp_zebra_protodown_leave();
}

/* The classic router vr that was inactive holds its VRID again and may start. */
static void vrrp_vrouter_unhold(struct vrrp_vrouter *vr)
{
	struct vrrp_vrouter **i;

	darr_foreach_p (vrrp_held_vrouters, i)
		if (*i == vr) {
			darr_remove(vrrp_held_vrouters, i - vrrp_held_vrouters);
			break;
		}
	zlog_info(VRRP_LOGPFX VRRP_LOGPFX_VRID
		  "A commit of the classic group on %s, its router holds the VRID again",
		  vr->vrid, vr->ifp->name);
	vrrp_vrouter_take(vr);
	vrrp_check_start(vr);
}

struct vrrp_vrouter *vrrp_vrouter_create(struct interface *ifp, uint8_t vrid, uint8_t version)
{
	struct vrrp_vrid_holders h = vrrp_vrid_holders(ifp, vrid);
	struct vrrp_vrid_actions a;
	struct vrrp_vrouter *vr;

	/*
	 * One classic group per VRID and interface name (frr-vrrpd's keys):
	 * lib refuses a name the interface object cannot hold, and one name
	 * is one interface object in every VRF, so no configuration reaches
	 * a second group here.
	 */
	assert(!h.classic);
	a = vrrp_vrid_step(&h, VRRP_VRID_CLASSIC_ADD);
	vr = vrrp_vrouter_new(ifp, vrid, version, NULL);
	if (!vr)
		return NULL;
	vr->taken = h.taken;
	if (a.classic_start)
		vrrp_vrouter_take(vr);
	else {
		vr->held = true;
		*darr_append(vrrp_held_vrouters) = vr;
	}
	return vr;
}

struct vrrp_vrouter *vrrp_vrouter_create_services(struct interface *ifp, uint8_t vrid,
						  uint8_t version, struct vrrp_svc_set *set)
{
	struct vrrp_vrid_holders h = vrrp_vrid_holders(ifp, vrid);
	struct vrrp_vrouter *classic = vrrp_lookup_classic(ifp, vrid);
	struct vrrp_vrid_actions a = vrrp_vrid_step(&h, VRRP_VRID_SET_TAKE);
	struct vrrp_vrouter *vr;

	if (!a.set_make)
		return NULL;
	vrrp_vrid_keep(ifp, vrid, &h);
	if (a.classic_stop)
		vrrp_vrouter_hold(classic);
	vr = vrrp_vrouter_new(ifp, vrid, version, set);
	if (!vr) {
		a = vrrp_vrid_step(&h, VRRP_VRID_SET_FAIL);
		vrrp_vrid_keep(ifp, vrid, &h);
		if (a.classic_start)
			vrrp_vrouter_unhold(classic);
		return NULL;
	}
	/* version is the IPv4 instance's: VRRP for IPv6 exists as version 3 only */
	vr->v6->version = 3;
	vrrp_vrouter_take(vr);
	return vr;
}

void vrrp_vrouter_destroy(struct vrrp_vrouter *vr)
{
	struct interface *ifp = vr->ifp;
	uint8_t vrid = vr->vrid;
	bool set = vr->services != NULL;
	struct vrrp_vrid_holders h = vrrp_vrid_holders(ifp, vrid);
	struct vrrp_vrid_actions a;
	struct vrrp_vrouter **i;

	vrrp_router_destroy(vr->v4);
	vrrp_router_destroy(vr->v6);
	if (vr->held) {
		darr_foreach_p (vrrp_held_vrouters, i)
			if (*i == vr) {
				darr_remove(vrrp_held_vrouters, i - vrrp_held_vrouters);
				break;
			}
	} else
		hash_release(vrrp_vrouters_hash, vr);
	XFREE(MTYPE_VRRP_RTR, vr);

	a = vrrp_vrid_step(&h, set ? VRRP_VRID_SET_GO : VRRP_VRID_CLASSIC_DEL);
	vrrp_vrid_keep(ifp, vrid, &h);
	if (vrrp_vrid_classic_inactive(&h))
		zlog_info(VRRP_LOGPFX VRRP_LOGPFX_VRID
			  "The vrrp set that held the VRID on %s went, the classic router stays inactive until a commit of its group",
			  vrid, ifp->name);
	if (a.classic_start)
		vrrp_vrouter_unhold(vrrp_held_find(ifp, vrid));
	/* a set may wait for the VRID */
	vrrp_services_vrid_released();
	vrrp_zebra_protodown_leave();
}

void vrrp_vrouter_apply(struct vrrp_vrouter *vr)
{
	struct vrrp_vrid_holders h = vrrp_vrid_holders(vr->ifp, vr->vrid);
	struct vrrp_vrid_actions a = vrrp_vrid_step(&h, VRRP_VRID_CLASSIC_APPLY);

	vr->taken = h.taken;
	if (a.classic_start)
		vrrp_vrouter_unhold(vr);
}

struct vrrp_vrouter *vrrp_lookup(const struct interface *ifp, uint8_t vrid)
{
	if (!ifp)
		return NULL;

	struct vrrp_vrouter vr;

	vr.vrid = vrid;
	vr.ifp = (struct interface *)ifp;

	return hash_lookup(vrrp_vrouters_hash, &vr);
}

struct vrrp_vrouter *vrrp_lookup_classic(const struct interface *ifp, uint8_t vrid)
{
	struct vrrp_vrouter *vr = vrrp_lookup(ifp, vrid);

	if (vr && !vr->services)
		return vr;
	return ifp ? vrrp_held_find(ifp, vrid) : NULL;
}

struct list *vrrp_vrouters_list(void)
{
	struct list *l = hash_to_list(vrrp_vrouters_hash);
	struct vrrp_vrouter **i;

	darr_foreach_p (vrrp_held_vrouters, i)
		listnode_add(l, *i);
	return l;
}

const char *vrrp_vrouter_held_reason(const struct vrrp_vrouter *vr, char *buf, size_t size)
{
	const struct vrrp_vrouter *holder;
	const struct zapi_svc_vrrp_key *key;

	if (!vr->held)
		return NULL;
	holder = vrrp_lookup(vr->ifp, vr->vrid);
	key = holder ? vrrp_services_key(holder) : NULL;
	if (key)
		snprintfrr(buf, size, "held by the vrrp set vpls %s%s%s anycast %s", key->vpls,
			   key->tenant[0] ? " vrf " : "", key->tenant, key->set);
	else
		strlcpy(buf, VRRP_INACTIVE_REASON, size);
	return buf;
}

/* Network ----------------------------------------------------------------- */

/* Forward decls */
static void vrrp_change_state(struct vrrp_router *r, int to);
static void vrrp_adver_timer_expire(struct event *event);
static void vrrp_master_down_timer_expire(struct event *event);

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
	struct interface *ifp;
	/* the address is on the macvlan, else the kernel takes it as foreign */
	bool foreign = false;

	/*
	 * A slight quirk: the RFC specifies that advertisements under IPv6 must
	 * be transmitted using the link local address of the source interface.
	 *
	 * A services router sends them from the parent's link-local through the
	 * macvlan: the macvlans of all nodes of a set carry the same addresses,
	 * the set's, so only the parents' link-locals tell the nodes apart when
	 * equal priorities elect by the source address.
	 */
	if (r->family == AF_INET)
		ifp = r->vr->ifp;
	else if (r->vr->services) {
		ifp = r->vr->ifp;
		foreign = true;
	} else
		ifp = r->mvl_ifp;

	struct connected *c = NULL;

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
		su.sin6.sin6_scope_id = r->mvl_ifp->ifindex;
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


/*
 * Create and multicast a VRRP ADVERTISEMENT message.
 *
 * r
 *    VRRP Router for which to send ADVERTISEMENT
 */
static void vrrp_send_advertisement(struct vrrp_router *r)
{
	struct vrrp_pkt *pkt;
	ssize_t pktsz;
	/* an instance may list no address: no array of size 0 */
	struct ipaddr *addrs[MAX(r->addrs->count, 1U)];
	union sockunion dest;

	if (r->src.ipa_type == IPADDR_NONE
	    && vrrp_bind_to_primary_connected(r) < 0)
		return;

	list_to_array(r->addrs, (void **)addrs, r->addrs->count);

	pktsz = vrrp_pkt_adver_build(&pkt, &r->src, r->version, r->vr->vrid, r->priority,
				     r->vr->advertisement_interval, r->addrs->count,
				     (struct ipaddr **)&addrs,
				     r->vr->checksum_with_ipv4_pseudoheader);

	if (DEBUG_MODE_CHECK(&vrrp_dbg_pkt, DEBUG_MODE_ALL))
		zlog_hexdump(pkt, (size_t)pktsz);

	const char *group = r->family == AF_INET ? VRRP_MCASTV4_GROUP_STR
						 : VRRP_MCASTV6_GROUP_STR;
	(void)str2sockunion(group, &dest);

	ssize_t sent = sendto(r->sock_tx, pkt, (size_t)pktsz, 0, &dest.sa,
			      sockunion_sizeof(&dest));

	vrrp_pkt_free(pkt);

	if (sent < 0) {
		zlog_warn(VRRP_LOGPFX VRRP_LOGPFX_VRID VRRP_LOGPFX_FAM
			  "Failed to send VRRP Advertisement: %s",
			  r->vr->vrid, family2str(r->family),
			  safe_strerror(errno));
	} else {
		++r->stats.adver_tx_cnt;
	}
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


	/* Check that # IPs received matches our # configured IPs */
	if (pkt->hdr.naddr != r->addrs->count)
		DEBUGD(&vrrp_dbg_proto,
		       VRRP_LOGPFX VRRP_LOGPFX_VRID VRRP_LOGPFX_FAM
		       "Datagram has %hhu addresses, but this VRRP instance has %u",
		       r->vr->vrid, family2str(r->family), pkt->hdr.naddr,
		       r->addrs->count);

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
			zlog_info(
				VRRP_LOGPFX VRRP_LOGPFX_VRID VRRP_LOGPFX_FAM
				"Received advertisement from %s w/ priority %hhu; switching to Backup",
				r->vr->vrid, family2str(r->family), sipstr,
				pkt->hdr.priority);
			event_cancel(&r->t_adver_timer);
			if (r->version == 3) {
				r->master_adver_interval =
					htons(pkt->hdr.v3.adver_int);
				/* Limit to 12 bits */
				r->master_adver_interval &= 0x0FFF;
			}
			vrrp_recalculate_timers(r);
			event_cancel(&r->t_master_down_timer);
			event_add_timer_msec(master,
					     vrrp_master_down_timer_expire, r,
					     r->master_down_interval * CS2MS,
					     &r->t_master_down_timer);
			vrrp_change_state(r, VRRP_STATE_BACKUP);
		} else {
			/* Discard advertisement */
			DEBUGD(&vrrp_dbg_proto,
			       VRRP_LOGPFX VRRP_LOGPFX_VRID VRRP_LOGPFX_FAM
			       "Discarding advertisement from %s (%hhu <= %hhu & %s <= %s)",
			       r->vr->vrid, family2str(r->family), sipstr,
			       pkt->hdr.priority, r->priority, sipstr, dipstr);
		}
		break;
	case VRRP_STATE_BACKUP:
		if (pkt->hdr.priority == 0) {
			event_cancel(&r->t_master_down_timer);
			event_add_timer_msec(
				master, vrrp_master_down_timer_expire, r,
				r->skew_time * CS2MS, &r->t_master_down_timer);
		} else if (!r->vr->preempt_mode
			   || pkt->hdr.priority >= r->priority) {
			if (r->version == 3) {
				r->master_adver_interval =
					ntohs(pkt->hdr.v3.adver_int);
				/* Limit to 12 bits */
				r->master_adver_interval &= 0x0FFF;
			}
			vrrp_recalculate_timers(r);
			event_cancel(&r->t_master_down_timer);
			event_add_timer_msec(master,
					     vrrp_master_down_timer_expire, r,
					     r->master_down_interval * CS2MS,
					     &r->t_master_down_timer);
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
		vrrp_event(r, VRRP_EVENT_SHUTDOWN);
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
	int ret;
	bool failed = false;

	frr_with_privs(&vrrp_privs) {
		r->sock_rx = vrf_socket(r->family, SOCK_RAW, IPPROTO_VRRP,
					r->vr->ifp->vrf->vrf_id, NULL);
		r->sock_tx = vrf_socket(r->family, SOCK_RAW, IPPROTO_VRRP,
					r->vr->ifp->vrf->vrf_id, NULL);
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
	if (r->vr->ifp->vrf->vrf_id != VRF_DEFAULT) {
		frr_with_privs (&vrrp_privs) {
			ret = setsockopt(r->sock_tx, SOL_SOCKET,
					 SO_BINDTODEVICE, r->mvl_ifp->name,
					 strlen(r->mvl_ifp->name));
		}

		if (ret < 0) {
			zlog_warn(
				VRRP_LOGPFX VRRP_LOGPFX_VRID VRRP_LOGPFX_FAM
				"Failed to bind Tx socket to macvlan device '%s'",
				r->vr->vrid, family2str(r->family),
				r->mvl_ifp->name);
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
			ret = setsockopt(r->sock_rx, SOL_SOCKET,
					 SO_BINDTODEVICE, r->vr->ifp->name,
					 strlen(r->vr->ifp->name));
		}
		if (ret) {
			zlog_warn(VRRP_LOGPFX VRRP_LOGPFX_VRID VRRP_LOGPFX_FAM
				  "Failed to bind Rx socket to %s: %s",
				  r->vr->vrid, family2str(r->family),
				  r->vr->ifp->name, safe_strerror(errno));
			failed = true;
			goto done;
		}
		DEBUGD(&vrrp_dbg_sock,
		       VRRP_LOGPFX VRRP_LOGPFX_VRID VRRP_LOGPFX_FAM
		       "Bound Rx socket to %s",
		       r->vr->vrid, family2str(r->family), r->vr->ifp->name);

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

		frr_each (if_connected, r->vr->ifp->connected, c)
			if (c->address->family == AF_INET)
				break;

		if (c == NULL) {
			zlog_err(VRRP_LOGPFX VRRP_LOGPFX_VRID VRRP_LOGPFX_FAM
				 "Failed to find valid INET address for interface %s",
				 r->vr->vrid, family2str(r->family),
				 r->vr->ifp->name);
			failed = true;
			goto done;
		}

		v4 = c->address->u.prefix4;

		ret = setsockopt_ipv4_multicast(r->sock_rx, IP_ADD_MEMBERSHIP,
						v4, htonl(VRRP_MCASTV4_GROUP),
						r->vr->ifp->ifindex);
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

		mreqn.imr_ifindex = r->mvl_ifp->ifindex;
		ret = setsockopt(r->sock_tx, IPPROTO_IP, IP_MULTICAST_IF,
				 (void *)&mreqn, sizeof(mreqn));
		if (ret < 0) {
			zlog_warn(
				VRRP_LOGPFX VRRP_LOGPFX_VRID VRRP_LOGPFX_FAM
				"Could not set %s as outgoing multicast interface",
				r->vr->vrid, family2str(r->family),
				r->mvl_ifp->name);
			failed = true;
			goto done;
		}
		DEBUGD(&vrrp_dbg_sock,
		       VRRP_LOGPFX VRRP_LOGPFX_VRID VRRP_LOGPFX_FAM
		       "Set %s as outgoing multicast interface",
		       r->vr->vrid, family2str(r->family), r->mvl_ifp->name);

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
			ret = setsockopt(r->sock_rx, SOL_SOCKET,
					 SO_BINDTODEVICE, r->vr->ifp->name,
					 strlen(r->vr->ifp->name));
		}
		if (ret) {
			zlog_warn(VRRP_LOGPFX VRRP_LOGPFX_VRID VRRP_LOGPFX_FAM
				  "Failed to bind Rx socket to %s: %s",
				  r->vr->vrid, family2str(r->family),
				  r->vr->ifp->name, safe_strerror(errno));
			failed = true;
			goto done;
		}
		DEBUGD(&vrrp_dbg_sock,
		       VRRP_LOGPFX VRRP_LOGPFX_VRID VRRP_LOGPFX_FAM
		       "Bound Rx socket to %s",
		       r->vr->vrid, family2str(r->family), r->vr->ifp->name);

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
		mreq.ipv6mr_interface = r->vr->ifp->ifindex;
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
		ret = setsockopt(r->sock_tx, IPPROTO_IPV6, IPV6_MULTICAST_IF,
				 &r->mvl_ifp->ifindex, sizeof(ifindex_t));
		if (ret < 0) {
			zlog_warn(
				VRRP_LOGPFX VRRP_LOGPFX_VRID VRRP_LOGPFX_FAM
				"Could not set %s as outgoing multicast interface",
				r->vr->vrid, family2str(r->family),
				r->mvl_ifp->name);
			failed = true;
			goto done;
		}
		DEBUGD(&vrrp_dbg_sock,
		       VRRP_LOGPFX VRRP_LOGPFX_VRID VRRP_LOGPFX_FAM
		       "Set %s as outgoing multicast interface",
		       r->vr->vrid, family2str(r->family), r->mvl_ifp->name);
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


/* State machine ----------------------------------------------------------- */

/*
 * The announcements of a router that became master, each from its own
 * device: the advertisement and the unsolicited neighbor advertisements
 * from mvl_ifp, the gratuitous ARP from the IPv4 addresses' macvlan. One
 * whose device is not up yet (protodown is still on), or has another MAC,
 * waits for that device, vrrp_announce_pending() sends it.
 */
static void vrrp_announce(struct vrrp_router *r)
{
	struct interface *arp_ifp = vrrp_arp_ifp(r);

	if (vrrp_can_announce(r->mvl_ifp, &r->vmac)) {
		vrrp_send_advertisement(r);
		if (r->family == AF_INET6)
			vrrp_ndisc_una_send_all(r);
	} else {
		DEBUGD(&vrrp_dbg_proto,
		       VRRP_LOGPFX VRRP_LOGPFX_VRID VRRP_LOGPFX_FAM
		       "Delaying VRRP advertisement%s until %s is up",
		       r->vr->vrid, family2str(r->family),
		       r->family == AF_INET6 ? " and unsolicited neighbor advertisement" : "",
		       r->mvl_ifp->name);
		r->advert_pending = true;
		r->ndisc_pending = r->family == AF_INET6;
	}

	if (!arp_ifp)
		return;
	if (vrrp_can_announce(arp_ifp, &r->vr->v4->vmac))
		vrrp_garp_send_all(r, arp_ifp, vrrp_arp_addrs(r));
	else {
		DEBUGD(&vrrp_dbg_proto,
		       VRRP_LOGPFX VRRP_LOGPFX_VRID VRRP_LOGPFX_FAM
		       "Delaying VRRP gratuitous ARPs until %s is up",
		       r->vr->vrid, family2str(r->family), arp_ifp->name);
		r->garp_pending = true;
	}
}

/* ifp is up: send what of r's announcements waited for ifp. */
static void vrrp_announce_pending(struct vrrp_router *r, struct interface *ifp)
{
	bool own = ifp == r->mvl_ifp && vrrp_can_announce(ifp, &r->vmac);

	if (own && r->advert_pending) {
		DEBUGD(&vrrp_dbg_proto,
		       VRRP_LOGPFX VRRP_LOGPFX_VRID VRRP_LOGPFX_FAM
		       "Interface %s up; sending pending advertisement",
		       r->vr->vrid, family2str(r->family), ifp->name);
		vrrp_send_advertisement(r);
		r->advert_pending = false;
	}
	if (own && r->ndisc_pending) {
		DEBUGD(&vrrp_dbg_proto,
		       VRRP_LOGPFX VRRP_LOGPFX_VRID VRRP_LOGPFX_FAM
		       "Interface %s up; sending pending Unsolicited Neighbor Advertisement",
		       r->vr->vrid, family2str(r->family), ifp->name);
		vrrp_ndisc_una_send_all(r);
		r->ndisc_pending = false;
	}
	if (ifp == vrrp_arp_ifp(r) && r->garp_pending && vrrp_can_announce(ifp, &r->vr->v4->vmac)) {
		DEBUGD(&vrrp_dbg_proto,
		       VRRP_LOGPFX VRRP_LOGPFX_VRID VRRP_LOGPFX_FAM
		       "Interface %s up; sending pending gratuitous ARP",
		       r->vr->vrid, family2str(r->family), ifp->name);
		vrrp_garp_send_all(r, ifp, vrrp_arp_addrs(r));
		r->garp_pending = false;
	}
}

DEFINE_HOOK(vrrp_change_state_hook, (struct vrrp_router *r, int to), (r, to));

/*
 * Handle any necessary actions during state change to MASTER state.
 *
 * r
 *    VRRP Router to operate on
 */
static void vrrp_change_state_master(struct vrrp_router *r)
{
	/* zebra holds a services router's devices by its state reports */
	if (!r->vr->services) {
		/* Enable ND Router Advertisements */
		if (r->family == AF_INET6)
			vrrp_zebra_radv_set(r, true);

		/* Set protodown off */
		vrrp_zclient_send_interface_protodown(r->mvl_ifp, false);
	}

	vrrp_announce(r);
}

/*
 * Handle any necessary actions during state change to BACKUP state.
 *
 * r
 *    Virtual Router to operate on
 */
static void vrrp_change_state_backup(struct vrrp_router *r)
{
	/* Disable ND Router Advertisements */
	if (r->family == AF_INET6 && !r->vr->services)
		vrrp_zebra_radv_set(r, false);

	/* Disable Adver_Timer */
	event_cancel(&r->t_adver_timer);

	r->advert_pending = false;
	r->garp_pending = false;
	r->ndisc_pending = false;
	memset(&r->src, 0x00, sizeof(r->src));

	if (!r->vr->services)
		vrrp_zclient_send_interface_protodown(r->mvl_ifp, true);
}

/*
 * Handle any necessary actions during state change to INITIALIZE state.
 *
 * This is not called for initial startup, only when transitioning from MASTER
 * or BACKUP.
 *
 * r
 *    VRRP Router to operate on
 */
static void vrrp_change_state_initialize(struct vrrp_router *r)
{
	r->master_adver_interval = 0;
	vrrp_recalculate_timers(r);

	r->advert_pending = false;
	r->garp_pending = false;
	r->ndisc_pending = false;

	/* Disable ND Router Advertisements */
	if (r->family == AF_INET6 && r->mvl_ifp && !r->vr->services)
		vrrp_zebra_radv_set(r, false);
}

void (*const vrrp_change_state_handlers[])(struct vrrp_router *vr) = {
	[VRRP_STATE_MASTER] = vrrp_change_state_master,
	[VRRP_STATE_BACKUP] = vrrp_change_state_backup,
	[VRRP_STATE_INITIALIZE] = vrrp_change_state_initialize,
};

/*
 * Change Virtual Router FSM position. Handles transitional actions and calls
 * any subscribers to the state change hook.
 *
 * r
 *    Virtual Router for which to change state
 *
 * to
 *    State to change to
 */
static void vrrp_change_state(struct vrrp_router *r, int to)
{
	if (r->fsm.state == to)
		return;

	/* Call our handlers, then any subscribers */
	vrrp_change_state_handlers[to](r);
	hook_call(vrrp_change_state_hook, r, to);
	zlog_info(VRRP_LOGPFX VRRP_LOGPFX_VRID VRRP_LOGPFX_FAM "%s -> %s",
		  r->vr->vrid, family2str(r->family),
		  vrrp_state_names[r->fsm.state], vrrp_state_names[to]);
	r->fsm.state = to;

	++r->stats.trans_cnt;

	vrrp_services_state_changed(r);
}

/*
 * Called when Adver_Timer expires.
 */
static void vrrp_adver_timer_expire(struct event *event)
{
	struct vrrp_router *r = EVENT_ARG(event);

	DEBUGD(&vrrp_dbg_proto,
	       VRRP_LOGPFX VRRP_LOGPFX_VRID VRRP_LOGPFX_FAM
	       "Adver_Timer expired",
	       r->vr->vrid, family2str(r->family));

	if (r->fsm.state == VRRP_STATE_MASTER) {
		/* Send an ADVERTISEMENT */
		vrrp_send_advertisement(r);

		/* Reset the Adver_Timer to Advertisement_Interval */
		event_add_timer_msec(master, vrrp_adver_timer_expire, r,
				     r->vr->advertisement_interval * CS2MS,
				     &r->t_adver_timer);
	} else {
		zlog_err(VRRP_LOGPFX VRRP_LOGPFX_VRID VRRP_LOGPFX_FAM
			 "Adver_Timer expired in state '%s'; this is a bug",
			 r->vr->vrid, family2str(r->family),
			 vrrp_state_names[r->fsm.state]);
	}
}

/*
 * Called when Master_Down_Timer expires.
 */
static void vrrp_master_down_timer_expire(struct event *event)
{
	struct vrrp_router *r = EVENT_ARG(event);

	zlog_info(VRRP_LOGPFX VRRP_LOGPFX_VRID VRRP_LOGPFX_FAM
		  "Master_Down_Timer expired",
		  r->vr->vrid, family2str(r->family));

	event_add_timer_msec(master, vrrp_adver_timer_expire, r,
			     r->vr->advertisement_interval * CS2MS,
			     &r->t_adver_timer);
	vrrp_change_state(r, VRRP_STATE_MASTER);
}

/*
 * Event handler for Startup event.
 *
 * Creates sockets, sends advertisements and ARP requests, starts timers,
 * and transitions the Virtual Router to either Master or Backup states.
 *
 * This function will also initialize the program's global ARP subsystem if it
 * has not yet been initialized.
 *
 * r
 *    VRRP Router on which to apply Startup event
 *
 * Returns:
 *    < 0 if the session socket could not be created, or the state is not
 *        Initialize
 *      0 on success
 */
static int vrrp_startup(struct vrrp_router *r)
{
	/* May only be called when the state is Initialize */
	if (r->fsm.state != VRRP_STATE_INITIALIZE)
		return -1;

	/* Must have a valid macvlan interface available */
	if (r->mvl_ifp == NULL && !vrrp_attach_interface(r)) {
		zlog_warn(VRRP_LOGPFX VRRP_LOGPFX_VRID VRRP_LOGPFX_FAM
			  "No appropriate interface found",
			  r->vr->vrid, family2str(r->family));
		return -1;
	}

	/* Initialize global gratuitous ARP socket if necessary */
	if (vrrp_arp_ifp(r) && !vrrp_garp_is_init())
		vrrp_garp_init();
	if (r->family == AF_INET6 && !vrrp_ndisc_is_init())
		vrrp_ndisc_init();

	/* Create socket */
	if (r->sock_rx < 0 || r->sock_tx < 0) {
		int ret = vrrp_socket(r);

		if (ret < 0 || r->sock_tx < 0 || r->sock_rx < 0)
			return ret;
	}

	/* Schedule listener */
	event_add_read(master, vrrp_read, r, r->sock_rx, &r->t_read);

	/* Configure effective priority; an instance may list no address */
	struct ipaddr *primary = listhead(r->addrs) ? listhead(r->addrs)->data : NULL;
	char ipbuf[INET6_ADDRSTRLEN] = "-";

	if (primary)
		inet_ntop(r->family, &primary->ip.addr, ipbuf, sizeof(ipbuf));

	if (r->vr->priority == VRRP_PRIO_MASTER ||
	    (primary && vrrp_is_owner(r->vr->ifp, primary))) {
		r->priority = VRRP_PRIO_MASTER;
		vrrp_recalculate_timers(r);

		zlog_info(
			VRRP_LOGPFX VRRP_LOGPFX_VRID VRRP_LOGPFX_FAM
			"%s has priority set to 255 or owns primary Virtual Router IP %s; electing self as Master",
			r->vr->vrid, family2str(r->family), r->vr->ifp->name,
			ipbuf);
	}

	if (r->priority == VRRP_PRIO_MASTER) {
		event_add_timer_msec(master, vrrp_adver_timer_expire, r,
				     r->vr->advertisement_interval * CS2MS,
				     &r->t_adver_timer);
		vrrp_change_state(r, VRRP_STATE_MASTER);
	} else {
		r->master_adver_interval = r->vr->advertisement_interval;
		vrrp_recalculate_timers(r);
		event_add_timer_msec(master, vrrp_master_down_timer_expire, r,
				     r->master_down_interval * CS2MS,
				     &r->t_master_down_timer);
		vrrp_change_state(r, VRRP_STATE_BACKUP);
	}

	r->is_active = true;

	return 0;
}

/*
 * Shuts down a Virtual Router and transitions it to Initialize.
 *
 * This call must be idempotent; it is safe to call multiple times on the same
 * VRRP Router.
 */
static int vrrp_shutdown(struct vrrp_router *r)
{
	uint8_t saved_prio;

	switch (r->fsm.state) {
	case VRRP_STATE_MASTER:
		/* Send an ADVERTISEMENT with Priority = 0 */
		saved_prio = r->priority;
		r->priority = 0;
		vrrp_send_advertisement(r);
		r->priority = saved_prio;
		break;
	case VRRP_STATE_BACKUP:
		break;
	case VRRP_STATE_INITIALIZE:
		DEBUGD(&vrrp_dbg_proto,
		       VRRP_LOGPFX VRRP_LOGPFX_VRID VRRP_LOGPFX_FAM
		       "Received '%s' event in '%s' state; ignoring",
		       r->vr->vrid, family2str(r->family),
		       vrrp_event_names[VRRP_EVENT_SHUTDOWN],
		       vrrp_state_names[VRRP_STATE_INITIALIZE]);
		return 0;
	}

	/* Cancel all timers */
	event_cancel(&r->t_adver_timer);
	event_cancel(&r->t_master_down_timer);
	event_cancel(&r->t_read);
	event_cancel(&r->t_write);

	/* Protodown macvlan */
	if (r->mvl_ifp && !r->vr->services)
		vrrp_zclient_send_interface_protodown(r->mvl_ifp, true);

	/* Throw away our source address */
	memset(&r->src, 0x00, sizeof(r->src));

	if (r->sock_rx > 0) {
		close(r->sock_rx);
		r->sock_rx = -1;
	}
	if (r->sock_tx > 0) {
		close(r->sock_tx);
		r->sock_tx = -1;
	}

	vrrp_change_state(r, VRRP_STATE_INITIALIZE);

	r->is_active = false;

	return 0;
}

static int (*const vrrp_event_handlers[])(struct vrrp_router *r) = {
	[VRRP_EVENT_STARTUP] = vrrp_startup,
	[VRRP_EVENT_SHUTDOWN] = vrrp_shutdown,
};

/*
 * Spawn a VRRP FSM event on a VRRP Router.
 *
 * vr
 *    VRRP Router on which to spawn event
 *
 * event
 *    The event to spawn
 *
 * Returns:
 *    -1 on failure
 *     0 otherwise
 */
int vrrp_event(struct vrrp_router *r, int event)
{
	zlog_info(VRRP_LOGPFX VRRP_LOGPFX_VRID VRRP_LOGPFX_FAM "'%s' event",
		  r->vr->vrid, family2str(r->family), vrrp_event_names[event]);
	return vrrp_event_handlers[event](r);
}


/* Interface tracking ------------------------------------------------------ */

/*
 * Bind any pending interfaces.
 *
 * A classic router and its macvlan are a pair of two interfaces, the macvlan
 * and its base, which zebra reports in either order and one without the other:
 * an event of each of them can be the one that completes the pair.
 *
 * ifp
 *    interface with an event: a macvlan that a router might want to bind to,
 *    or the base interface of routers without a macvlan
 */
static void vrrp_bind_pending(struct interface *ifp)
{
	struct vrrp_vrouter *vr;
	struct listnode *ln;
	struct list *vrs;

	DEBUGD(&vrrp_dbg_zebra, VRRP_LOGPFX "Searching for instances that could use interface %s",
	       ifp->name);

	vr = vrrp_lookup_by_if_mvl(ifp);

	if (vr) {
		DEBUGD(&vrrp_dbg_zebra,
		       VRRP_LOGPFX VRRP_LOGPFX_VRID
		       "<-- This instance can probably use interface %s",
		       vr->vrid, ifp->name);

		if (ifp->hw_addr[4] == 0x01 && !vr->v4->mvl_ifp)
			vrrp_attach_interface(vr->v4);
		else if (ifp->hw_addr[4] == 0x02 && !vr->v6->mvl_ifp)
			vrrp_attach_interface(vr->v6);
	}

	/* a base zebra does not report has no macvlan */
	if (!vrrp_if_known(ifp))
		return;

	vrs = vrrp_lookup_by_if_any(ifp);
	for (ALL_LIST_ELEMENTS_RO(vrs, ln, vr)) {
		if (vr->ifp != ifp)
			continue;
		if (!vr->v4->mvl_ifp)
			vrrp_attach_interface(vr->v4);
		if (!vr->v6->mvl_ifp)
			vrrp_attach_interface(vr->v6);
	}
	list_delete(&vrs);
}

void vrrp_device_released(struct interface *dev)
{
	struct list *vrs;
	struct vrrp_vrouter *vr;
	struct listnode *ln;

	vrrp_bind_pending(dev);
	vrs = vrrp_lookup_by_if_any(dev);
	for (ALL_LIST_ELEMENTS_RO(vrs, ln, vr))
		if (!vr->services && vr->ifp != dev)
			vrrp_check_start(vr);
	list_delete(&vrs);
}

void vrrp_if_up(struct interface *ifp)
{
	struct vrrp_vrouter *vr;
	struct listnode *ln;
	struct list *vrs;

	vrrp_bind_pending(ifp);

	vrs = vrrp_lookup_by_if_any(ifp);

	for (ALL_LIST_ELEMENTS_RO(vrs, ln, vr)) {
		vrrp_check_start(vr);

		if (!if_is_operative(ifp))
			continue;

		/*
		 * A state transition of a router that had to wait for one of
		 * its devices to come up
		 */
		vrrp_announce_pending(vr->v4, ifp);
		vrrp_announce_pending(vr->v6, ifp);
	}

	list_delete(&vrs);
}

void vrrp_if_down(struct interface *ifp)
{
	struct vrrp_vrouter *vr;
	struct listnode *ln;
	struct list *vrs;

	vrrp_bind_pending(ifp);

	vrs = vrrp_lookup_by_if_any(ifp);

	for (ALL_LIST_ELEMENTS_RO(vrs, ln, vr)) {
		vrrp_check_start(vr);

		if (vr->ifp == ifp || vr->v4->mvl_ifp == ifp
		    || vr->v6->mvl_ifp == ifp) {
			DEBUGD(&vrrp_dbg_zebra, VRRP_LOGPFX VRRP_LOGPFX_VRID "Interface %s down",
			       vr->vrid, ifp->name);
		}
	}

	list_delete(&vrs);
}

/*
 * What the running classic router r asks zebra for its macvlan in its
 * state, once more: a request while zebra was away, or before it reported
 * the device, did not go out.
 */
static void vrrp_zebra_state_again(struct vrrp_router *r)
{
	if (r->vr->services || !r->is_active)
		return;
	switch (r->fsm.state) {
	case VRRP_STATE_MASTER:
		if (r->family == AF_INET6)
			vrrp_zebra_radv_set(r, true);
		vrrp_zclient_send_interface_protodown(r->mvl_ifp, false);
		break;
	case VRRP_STATE_BACKUP:
		if (r->family == AF_INET6)
			vrrp_zebra_radv_set(r, false);
		vrrp_zclient_send_interface_protodown(r->mvl_ifp, true);
		break;
	case VRRP_STATE_INITIALIZE:
		break;
	}
}

void vrrp_if_add(struct interface *ifp)
{
	struct listnode *ln;
	struct vrrp_vrouter *vr;
	struct list *vrs;

	vrrp_bind_pending(ifp);

	/* thanks, zebra */
	if (CHECK_FLAG(ifp->flags, IFF_UP))
		vrrp_if_up(ifp);

	/* zebra reported the device anew: the routers on it say their state */
	vrs = hash_to_list(vrrp_vrouters_hash);
	for (ALL_LIST_ELEMENTS_RO(vrs, ln, vr)) {
		if (vr->v4->mvl_ifp == ifp)
			vrrp_zebra_state_again(vr->v4);
		if (vr->v6->mvl_ifp == ifp)
			vrrp_zebra_state_again(vr->v6);
	}
	list_delete(&vrs);

	vrrp_services_if_change();
}

/*
 * No router keeps a pointer to ifp: its device went, or lib frees it. A
 * set's router on it goes, a router whose macvlan it was stops.
 */
static void vrrp_if_drop(struct interface *ifp)
{
	struct listnode *ln;
	struct vrrp_vrouter *vr;

	/*
	 * There are no ordering guarantees about what interfaces are deleted
	 * when. Maybe this is a macvlan and its parent was already deleted, so
	 * its routers are found by their pointers to it, never by its
	 * link_ifindex or MAC.
	 *
	 * Since we need to actually NULL out pointers in this function to
	 * avoid a UAF - since the caller will (might) free ifp after we return
	 * - every router that holds it is visited.
	 *
	 * A services set's parent is learned from zebra, not configured: its
	 * virtual router goes with it.
	 */
	vrrp_services_if_deleted(ifp);

	/* the routers that wait or are inactive hold no device */
	struct list *vrs = vrrp_lookup_by_if_any(ifp);

	for (ALL_LIST_ELEMENTS_RO(vrs, ln, vr)) {
		if (ifp == vr->ifp) {
			vrrp_event(vr->v4, VRRP_EVENT_SHUTDOWN);
			vrrp_event(vr->v6, VRRP_EVENT_SHUTDOWN);
			/*
			 * Stands to reason if the base was deleted, so were
			 * (or will be) its children
			 */
			vr->v4->mvl_ifp = NULL;
			vr->v6->mvl_ifp = NULL;
			/*
			 * We shouldn't need to lose the reference if it's the
			 * primary interface of a classic router, because that
			 * was configured explicitly in our config, and thus
			 * will be kept as a stub; to avoid stupid bugs, double
			 * check that
			 */
			assert(ifp->configured);
			continue;
		}
		/*
		 * If this is a macvlan, then it wasn't explicitly configured
		 * and will be deleted when we return from this function, so we
		 * need to lose the reference
		 */
		if (ifp == vr->v4->mvl_ifp) {
			vrrp_event(vr->v4, VRRP_EVENT_SHUTDOWN);
			vr->v4->mvl_ifp = NULL;
		}
		/* one macvlan can have both roles of an IPv6 router that elects for IPv4 */
		if (ifp == vr->v6->mvl_ifp || ifp == vr->v6->mvl_ifp4) {
			vrrp_event(vr->v6, VRRP_EVENT_SHUTDOWN);
			if (ifp == vr->v6->mvl_ifp)
				vr->v6->mvl_ifp = NULL;
			if (ifp == vr->v6->mvl_ifp4)
				vr->v6->mvl_ifp4 = NULL;
		}
	}

	list_delete(&vrs);
}

void vrrp_if_del(struct interface *ifp)
{
	vrrp_if_down(ifp);
	vrrp_if_drop(ifp);
	/* a device that moves to another VRF is reported as one that goes */
	vrrp_zebra_protodown_leave();
}

void vrrp_if_freed(struct interface *ifp)
{
	/* vrrp_fini() went before */
	if (!vrrp_vrouters_hash)
		return;
	vrrp_if_drop(ifp);
}

/* addr is an address of ifp. */
static bool vrrp_if_has_addr(struct interface *ifp, const struct ipaddr *addr)
{
	struct connected *c;

	frr_each (if_connected, ifp->connected, c) {
		if (addr->ipa_type == IPADDR_V4 && c->address->family == AF_INET &&
		    IPV4_ADDR_SAME(&c->address->u.prefix4, &addr->ipaddr_v4))
			return true;
		if (addr->ipa_type == IPADDR_V6 && c->address->family == AF_INET6 &&
		    IPV6_ADDR_SAME(&c->address->u.prefix6, &addr->ipaddr_v6))
			return true;
	}
	return false;
}

/*
 * The base interface still has r's source: the address r chose, or before
 * r has sent, an address it can choose (vrrp_bind_to_primary_connected()).
 */
static bool vrrp_has_source(struct vrrp_router *r)
{
	struct interface *ifp = r->vr->ifp;

	if (r->src.ipa_type != IPADDR_NONE)
		return vrrp_if_has_addr(ifp, &r->src);
	if (r->family == AF_INET)
		return connected_count_by_family(ifp, AF_INET) > 0;
	return connected_get_linklocal(ifp) != NULL;
}

/*
 * An address of ifp came or went. An instance of a services router on ifp
 * runs only while its source address is on ifp: one whose source went
 * shuts down, and starts again once ifp has a source for it. A
 * classic router keeps its source until it restarts.
 */
static void vrrp_services_check_sources(struct interface *ifp)
{
	struct list *vrs = hash_to_list(vrrp_vrouters_hash);
	struct vrrp_vrouter *vr;
	struct listnode *ln;

	for (ALL_LIST_ELEMENTS_RO(vrs, ln, vr)) {
		struct vrrp_router *rs[] = { vr->v4, vr->v6 };

		if (!vr->services || vr->ifp != ifp)
			continue;
		for (uint i = 0; i < array_size(rs); i++) {
			struct vrrp_router *r = rs[i];

			if (!r->is_active || vrrp_has_source(r))
				continue;
			zlog_info(VRRP_LOGPFX VRRP_LOGPFX_VRID VRRP_LOGPFX_FAM
				  "No source address on %s any longer",
				  vr->vrid, family2str(r->family), ifp->name);
			vrrp_event(r, VRRP_EVENT_SHUTDOWN);
		}
		vrrp_check_start(vr);
		/* the reason an instance did not start again, for the report */
		vrrp_services_state_changed(vr->v4);
		vrrp_services_state_changed(vr->v6);
	}
	list_delete(&vrs);
}

void vrrp_if_address_add(struct interface *ifp)
{
	struct vrrp_vrouter *vr;
	struct listnode *ln;
	struct list *vrs;

	/*
	 * We have to do a wide search here, because we need to know when a v6
	 * macvlan device gets a new address. This is because the macvlan link
	 * local is used as the source address for v6 advertisements, and hence
	 * "do I have a link local" constitutes an activation condition for v6
	 * virtual routers.
	 */
	vrs = vrrp_lookup_by_if_any(ifp);

	for (ALL_LIST_ELEMENTS_RO(vrs, ln, vr))
		vrrp_check_start(vr);

	list_delete(&vrs);

	vrrp_services_check_sources(ifp);
}

void vrrp_if_address_del(struct interface *ifp)
{
	vrrp_services_check_sources(ifp);
}

/* Other ------------------------------------------------------------------- */

static unsigned int vrrp_hash_key(const void *arg)
{
	const struct vrrp_vrouter *vr = arg;
	char key[IFNAMSIZ + 64];

	snprintf(key, sizeof(key), "%s@%u", vr->ifp->name, vr->vrid);

	return string_hash_make(key);
}

static bool vrrp_hash_cmp(const void *arg1, const void *arg2)
{
	const struct vrrp_vrouter *vr1 = arg1;
	const struct vrrp_vrouter *vr2 = arg2;

	/* the VRID of an interface name, as frr-vrrpd keys a classic group */
	if (vr1->vrid != vr2->vrid)
		return false;
	if (!strmatch(vr1->ifp->name, vr2->ifp->name))
		return false;

	return true;
}

void vrrp_init(void)
{
	/* Set default defaults */
	vd.version = yang_get_default_uint8("%s/version", VRRP_XPATH_FULL);
	vd.priority = yang_get_default_uint8("%s/priority", VRRP_XPATH_FULL);
	vd.advertisement_interval = yang_get_default_uint16(
		"%s/advertisement-interval", VRRP_XPATH_FULL);
	vd.preempt_mode = yang_get_default_bool("%s/preempt", VRRP_XPATH_FULL);
	vd.accept_mode =
		yang_get_default_bool("%s/accept-mode", VRRP_XPATH_FULL);
	vd.checksum_with_ipv4_pseudoheader = yang_get_default_bool(
		"%s/checksum-with-ipv4-pseudoheader", VRRP_XPATH_FULL);
	vd.shutdown = VRRP_DEFAULT_SHUTDOWN;

	vrrp_vrouters_hash = hash_create(&vrrp_hash_key, vrrp_hash_cmp,
					 "VRRP virtual router hash");
	vrf_init(NULL, NULL, NULL, NULL);
}

void vrrp_fini(void)
{
	/* the classic routers that wait go first: the end of a set starts none */
	while (darr_len(vrrp_held_vrouters))
		vrrp_vrouter_destroy(vrrp_held_vrouters[0]);
	darr_free(vrrp_held_vrouters);

	vrrp_services_fini();

	/* Destroy all instances */
	struct list *vrs = hash_to_list(vrrp_vrouters_hash);

	struct listnode *ln;
	struct vrrp_vrouter *vr;

	for (ALL_LIST_ELEMENTS_RO(vrs, ln, vr))
		vrrp_vrouter_destroy(vr);

	list_delete(&vrs);

	hash_clean_and_free(&vrrp_vrouters_hash, NULL);
}
