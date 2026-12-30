// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Interface looking up by netlink.
 * Copyright (C) 1998 Kunihiro Ishiguro
 */

#include <zebra.h>

/* The following definition is to workaround an issue in the Linux kernel
 * header files with redefinition of 'struct in6_addr' in both
 * netinet/in.h and linux/in6.h.
 * Reference - https://sourceware.org/ml/libc-alpha/2013-01/msg00599.html
 */
#define _LINUX_IN6_H
#define _LINUX_IF_H
#define _LINUX_IP_H

#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <netinet/if_ether.h>
#include <linux/if_bridge.h>
#include <linux/if_link.h>
#include <linux/if_tunnel.h>
#include <net/if_arp.h>
#include <linux/sockios.h>
#include <linux/ethtool.h>

#include "linklist.h"
#include "if.h"
#include "log.h"
#include "prefix.h"
#include "connected.h"
#include "table.h"
#include "memory.h"
#include "rib.h"
#include "frrevent.h"
#include "privs.h"
#include "nexthop.h"
#include "vrf.h"
#include "vrf_int.h"
#include "mpls.h"
#include "lib_errors.h"

#include "vty.h"
#include "zebra/zserv.h"
#include "zebra/zebra_ns.h"
#include "zebra/zebra_vrf.h"
#include "zebra/rt.h"
#include "zebra/redistribute.h"
#include "zebra/interface.h"
#include "zebra/debug.h"
#include "zebra/rtadv.h"
#include "zebra/zebra_ptm.h"
#include "zebra/zebra_mpls.h"
#include "zebra/kernel_netlink.h"
#include "zebra/rt_netlink.h"
#include "zebra/if_netlink.h"
#include "zebra/zebra_errors.h"
#include "zebra/zebra_vxlan.h"
#include "zebra/zebra_evpn_mh.h"
#include "zebra/zebra_evpn_device.h"
#include "zebra/zebra_l2.h"
#include "zebra/netconf_netlink.h"
#include "zebra/zebra_trace.h"
#include "lib/netlink_parser.h"

extern struct zebra_privs_t zserv_privs;

/* Utility function to parse hardware link-layer address and update ifp */
static void netlink_interface_update_hw_addr(struct rtattr **tb,
					     struct zebra_dplane_ctx *ctx)
{
	if (tb[IFLA_ADDRESS]) {
		int hw_addr_len;

		hw_addr_len = RTA_PAYLOAD(tb[IFLA_ADDRESS]);

		if (hw_addr_len > INTERFACE_HWADDR_MAX)
			zlog_warn("Hardware address is too large: %d",
				  hw_addr_len);
		else
			dplane_ctx_set_ifp_hw_addr(ctx, hw_addr_len,
						   RTA_DATA(tb[IFLA_ADDRESS]));
	}
}

static enum zebra_link_type netlink_to_zebra_link_type(unsigned int hwt)
{
	switch (hwt) {
	case ARPHRD_ETHER:
		return ZEBRA_LLT_ETHER;
	case ARPHRD_EETHER:
		return ZEBRA_LLT_EETHER;
	case ARPHRD_AX25:
		return ZEBRA_LLT_AX25;
	case ARPHRD_PRONET:
		return ZEBRA_LLT_PRONET;
	case ARPHRD_IEEE802:
		return ZEBRA_LLT_IEEE802;
	case ARPHRD_ARCNET:
		return ZEBRA_LLT_ARCNET;
	case ARPHRD_APPLETLK:
		return ZEBRA_LLT_APPLETLK;
	case ARPHRD_DLCI:
		return ZEBRA_LLT_DLCI;
	case ARPHRD_ATM:
		return ZEBRA_LLT_ATM;
	case ARPHRD_METRICOM:
		return ZEBRA_LLT_METRICOM;
	case ARPHRD_IEEE1394:
		return ZEBRA_LLT_IEEE1394;
	case ARPHRD_EUI64:
		return ZEBRA_LLT_EUI64;
	case ARPHRD_INFINIBAND:
		return ZEBRA_LLT_INFINIBAND;
	case ARPHRD_SLIP:
		return ZEBRA_LLT_SLIP;
	case ARPHRD_CSLIP:
		return ZEBRA_LLT_CSLIP;
	case ARPHRD_SLIP6:
		return ZEBRA_LLT_SLIP6;
	case ARPHRD_CSLIP6:
		return ZEBRA_LLT_CSLIP6;
	case ARPHRD_RSRVD:
		return ZEBRA_LLT_RSRVD;
	case ARPHRD_ADAPT:
		return ZEBRA_LLT_ADAPT;
	case ARPHRD_ROSE:
		return ZEBRA_LLT_ROSE;
	case ARPHRD_X25:
		return ZEBRA_LLT_X25;
	case ARPHRD_PPP:
		return ZEBRA_LLT_PPP;
	case ARPHRD_CISCO:
		return ZEBRA_LLT_CHDLC;
	case ARPHRD_LAPB:
		return ZEBRA_LLT_LAPB;
	case ARPHRD_RAWHDLC:
		return ZEBRA_LLT_RAWHDLC;
	case ARPHRD_TUNNEL:
		return ZEBRA_LLT_IPIP;
	case ARPHRD_TUNNEL6:
		return ZEBRA_LLT_IPIP6;
	case ARPHRD_FRAD:
		return ZEBRA_LLT_FRAD;
	case ARPHRD_SKIP:
		return ZEBRA_LLT_SKIP;
	case ARPHRD_LOOPBACK:
		return ZEBRA_LLT_LOOPBACK;
	case ARPHRD_LOCALTLK:
		return ZEBRA_LLT_LOCALTLK;
	case ARPHRD_FDDI:
		return ZEBRA_LLT_FDDI;
	case ARPHRD_SIT:
		return ZEBRA_LLT_SIT;
	case ARPHRD_IPDDP:
		return ZEBRA_LLT_IPDDP;
	case ARPHRD_IPGRE:
		return ZEBRA_LLT_IPGRE;
	case ARPHRD_PIMREG:
		return ZEBRA_LLT_PIMREG;
	case ARPHRD_HIPPI:
		return ZEBRA_LLT_HIPPI;
	case ARPHRD_ECONET:
		return ZEBRA_LLT_ECONET;
	case ARPHRD_IRDA:
		return ZEBRA_LLT_IRDA;
	case ARPHRD_FCPP:
		return ZEBRA_LLT_FCPP;
	case ARPHRD_FCAL:
		return ZEBRA_LLT_FCAL;
	case ARPHRD_FCPL:
		return ZEBRA_LLT_FCPL;
	case ARPHRD_FCFABRIC:
		return ZEBRA_LLT_FCFABRIC;
	case ARPHRD_IEEE802_TR:
		return ZEBRA_LLT_IEEE802_TR;
	case ARPHRD_IEEE80211:
		return ZEBRA_LLT_IEEE80211;
#ifdef ARPHRD_IEEE802154
	case ARPHRD_IEEE802154:
		return ZEBRA_LLT_IEEE802154;
#endif
#ifdef ARPHRD_IP6GRE
	case ARPHRD_IP6GRE:
		return ZEBRA_LLT_IP6GRE;
#endif
#ifdef ARPHRD_IEEE802154_PHY
	case ARPHRD_IEEE802154_PHY:
		return ZEBRA_LLT_IEEE802154_PHY;
#endif

	default:
		return ZEBRA_LLT_UNKNOWN;
	}
}

static void netlink_determine_zebra_iftype(const char *kind,
					   enum zebra_iftype *zif_type)
{
	*zif_type = ZEBRA_IF_OTHER;

	if (!kind)
		return;

	if (strcmp(kind, "vrf") == 0)
		*zif_type = ZEBRA_IF_VRF;
	else if (strcmp(kind, "bridge") == 0)
		*zif_type = ZEBRA_IF_BRIDGE;
	else if (strcmp(kind, "vlan") == 0)
		*zif_type = ZEBRA_IF_VLAN;
	else if (strcmp(kind, "vxlan") == 0)
		*zif_type = ZEBRA_IF_VXLAN;
	else if (strcmp(kind, "macvlan") == 0)
		*zif_type = ZEBRA_IF_MACVLAN;
	else if (strcmp(kind, "veth") == 0)
		*zif_type = ZEBRA_IF_VETH;
	else if (strcmp(kind, "bond") == 0)
		*zif_type = ZEBRA_IF_BOND;
	else if (strcmp(kind, "team") == 0)
		*zif_type = ZEBRA_IF_BOND;
	else if (strcmp(kind, "gretap") == 0)
		*zif_type = ZEBRA_IF_GRETAP;
	else if (strcmp(kind, "ip6gretap") == 0)
		*zif_type = ZEBRA_IF_IP6GRETAP;
	else if (strcmp(kind, "gre") == 0)
		*zif_type = ZEBRA_IF_GRE;
	else if (strcmp(kind, "ip6gre") == 0)
		*zif_type = ZEBRA_IF_IP6GRE;
	else if (strcmp(kind, "dummy") == 0)
		*zif_type = ZEBRA_IF_DUMMY;
}

static void netlink_vrf_change(struct nlmsghdr *h, struct rtattr *tb, const char *name,
			       struct zebra_dplane_ctx *ctx)
{
	struct rtattr *linkinfo[IFLA_INFO_MAX + 1];
	struct rtattr *attr[IFLA_VRF_MAX + 1];

	netlink_parse_rtattr_nested(linkinfo, IFLA_INFO_MAX, tb);

	if (!linkinfo[IFLA_INFO_DATA]) {
		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug(
				"%s: IFLA_INFO_DATA missing from VRF message: %s",
				__func__, name);

		frrtrace(2, frr_zebra, netlink_vrf_change, name, 1);

		return;
	}

	netlink_parse_rtattr_nested(attr, IFLA_VRF_MAX,
				    linkinfo[IFLA_INFO_DATA]);
	if (!attr[IFLA_VRF_TABLE]) {
		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug(
				"%s: IFLA_VRF_TABLE missing from VRF message: %s",
				__func__, name);

		frrtrace(2, frr_zebra, netlink_vrf_change, name, 2);

		return;
	}

	dplane_ctx_set_ifp_table_id(
		ctx, *(uint32_t *)RTA_DATA(attr[IFLA_VRF_TABLE]));
}

void kernel_read_intf_speed(struct zebra_dplane_ctx *ctx)
{
	const char *ifname = dplane_ctx_get_ifname(ctx);
	struct zebra_ns *zns = zebra_ns_get();
	uint32_t speed;
	int error = 0;
	int err_errno = 0;

	speed = netlink_get_interface_speed(zns, ifname, &error, &err_errno);
	if (err_errno)
		dplane_ctx_set_errno(ctx, err_errno);

	switch (error) {
	case 0:
		dplane_ctx_set_status(ctx, ZEBRA_DPLANE_REQUEST_SUCCESS);
		dplane_ctx_set_ifp_speed(ctx, speed);
		dplane_ctx_set_ifp_speed_set(ctx, true);
		break;
	case INTERFACE_SPEED_ERROR_UNKNOWN:
		dplane_ctx_set_status(ctx, ZEBRA_DPLANE_REQUEST_SUCCESS);
		dplane_ctx_set_ifp_speed_set(ctx, false);
		break;
	case INTERFACE_SPEED_ERROR_READ:
		dplane_ctx_set_status(ctx, ZEBRA_DPLANE_REQUEST_FAILURE);
		dplane_ctx_set_ifp_speed_set(ctx, false);
		break;
	default:
		dplane_ctx_set_status(ctx, ZEBRA_DPLANE_REQUEST_FAILURE);
		dplane_ctx_set_ifp_speed_set(ctx, false);
		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug("netlink_get_interface_speed returned an unknown error %d",
				   error);
		break;
	}
}

static int netlink_extract_bridge_info(struct rtattr *link_data,
				       struct zebra_l2info_bridge *bridge_info)
{
	struct rtattr *attr[IFLA_BR_MAX + 1];

	memset(bridge_info, 0, sizeof(*bridge_info));
	netlink_parse_rtattr_nested(attr, IFLA_BR_MAX, link_data);
	if (attr[IFLA_BR_VLAN_FILTERING])
		bridge_info->bridge.vlan_aware =
			*(uint8_t *)RTA_DATA(attr[IFLA_BR_VLAN_FILTERING]);
	return 0;
}

static int netlink_extract_vlan_info(struct rtattr *link_data,
				     struct zebra_l2info_vlan *vlan_info)
{
	struct rtattr *attr[IFLA_VLAN_MAX + 1];
	vlanid_t vid_in_msg;

	memset(vlan_info, 0, sizeof(*vlan_info));
	netlink_parse_rtattr_nested(attr, IFLA_VLAN_MAX, link_data);
	if (!attr[IFLA_VLAN_ID]) {
		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug("IFLA_VLAN_ID missing from VLAN IF message");

		frrtrace(1, frr_zebra, if_netlink_parse_error, 1);

		return -1;
	}

	vid_in_msg = *(vlanid_t *)RTA_DATA(attr[IFLA_VLAN_ID]);
	vlan_info->vid = vid_in_msg;
	return 0;
}

static void netlink_extract_macvlan_info(struct rtattr *link_data,
					 struct zebra_l2info_macvlan *info)
{
	struct rtattr *attr[IFLA_MACVLAN_MAX + 1];

	memset(info, 0, sizeof(*info));
	netlink_parse_rtattr_nested(attr, IFLA_MACVLAN_MAX, link_data);
	if (!attr[IFLA_MACVLAN_MODE])
		return;
	switch (*(uint32_t *)RTA_DATA(attr[IFLA_MACVLAN_MODE])) {
	case MACVLAN_MODE_PRIVATE:
		info->mode = ZEBRA_MACVLAN_MODE_PRIVATE;
		break;
	case MACVLAN_MODE_VEPA:
		info->mode = ZEBRA_MACVLAN_MODE_VEPA;
		break;
	case MACVLAN_MODE_BRIDGE:
		info->mode = ZEBRA_MACVLAN_MODE_BRIDGE;
		break;
	case MACVLAN_MODE_PASSTHRU:
		info->mode = ZEBRA_MACVLAN_MODE_PASSTHRU;
		break;
	case MACVLAN_MODE_SOURCE:
		info->mode = ZEBRA_MACVLAN_MODE_SOURCE;
		break;
	}
}

static int netlink_extract_gre_info(struct rtattr *link_data, struct zebra_l2info_gre *gre_info,
				    bool ipv6)
{
	struct rtattr *attr[IFLA_GRE_MAX + 1];

	memset(gre_info, 0, sizeof(*gre_info));
	memset(attr, 0, sizeof(attr));
	netlink_parse_rtattr_nested(attr, IFLA_GRE_MAX, link_data);

	if (!attr[IFLA_GRE_LOCAL]) {
		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug(
				"IFLA_GRE_LOCAL missing from GRE IF message");

		frrtrace(1, frr_zebra, if_netlink_parse_error, 2);
	} else {
		netlink_attr_ipaddr(attr[IFLA_GRE_LOCAL], ipv6 ? AF_INET6 : AF_INET,
				    &gre_info->vtep_ip);
	}
	if (!attr[IFLA_GRE_REMOTE]) {
		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug(
				"IFLA_GRE_REMOTE missing from GRE IF message");

		frrtrace(1, frr_zebra, if_netlink_parse_error, 3);
	} else {
		netlink_attr_ipaddr(attr[IFLA_GRE_REMOTE], ipv6 ? AF_INET6 : AF_INET,
				    &gre_info->vtep_ip_remote);
	}

	if (!attr[IFLA_GRE_LINK]) {
		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug("IFLA_GRE_LINK missing from GRE IF message");

		frrtrace(1, frr_zebra, if_netlink_parse_error, 4);
	} else {
		gre_info->ifindex_link =
			*(ifindex_t *)RTA_DATA(attr[IFLA_GRE_LINK]);
		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug("IFLA_GRE_LINK obtained is %u",
				   gre_info->ifindex_link);
	}
	if (attr[IFLA_GRE_IKEY])
		gre_info->ikey = *(uint32_t *)RTA_DATA(attr[IFLA_GRE_IKEY]);
	if (attr[IFLA_GRE_OKEY])
		gre_info->okey = *(uint32_t *)RTA_DATA(attr[IFLA_GRE_OKEY]);
	if (attr[IFLA_GRE_ENCAP_FLAGS])
		gre_info->encap_flags = *(uint16_t *)RTA_DATA(attr[IFLA_GRE_ENCAP_FLAGS]);
	return 0;
}

static int netlink_extract_vxlan_info(struct rtattr *link_data,
				      struct zebra_l2info_vxlan *vxl_info)
{
	uint8_t svd = 0;
	struct rtattr *attr[IFLA_VXLAN_MAX + 1];
	struct ipaddr group;
	vni_t vni_in_msg;
	ifindex_t ifindex_link;

	memset(vxl_info, 0, sizeof(*vxl_info));
	netlink_parse_rtattr_nested(attr, IFLA_VXLAN_MAX, link_data);
	if (attr[IFLA_VXLAN_COLLECT_METADATA]) {
		svd = *(uint8_t *)RTA_DATA(attr[IFLA_VXLAN_COLLECT_METADATA]);
		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug(
				"IFLA_VXLAN_COLLECT_METADATA=%u in VXLAN IF message",
				svd);
	}

	if (!svd) {
		/*
		 * In case of svd we will not get vni info directly from the
		 * device
		 */
		if (!attr[IFLA_VXLAN_ID]) {
			if (IS_ZEBRA_DEBUG_KERNEL)
				zlog_debug(
					"IFLA_VXLAN_ID missing from VXLAN IF message");

			frrtrace(1, frr_zebra, if_netlink_parse_error, 5);

			return -1;
		}

		vxl_info->vni_info.iftype = ZEBRA_VXLAN_IF_VNI;
		vni_in_msg = *(vni_t *)RTA_DATA(attr[IFLA_VXLAN_ID]);
		vxl_info->vni_info.vni.vni = vni_in_msg;
	} else {
		vxl_info->vni_info.iftype = ZEBRA_VXLAN_IF_SVD;
	}


	if (attr[IFLA_VXLAN_LOCAL]) {
		netlink_attr_ipaddr(attr[IFLA_VXLAN_LOCAL], AF_INET, &vxl_info->vtep_ip);
		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug("IFLA_VXLAN_LOCAL VXLAN IF message, local address V4: %pIA",
				   &vxl_info->vtep_ip);
	} else if (attr[IFLA_VXLAN_LOCAL6]) {
		netlink_attr_ipaddr(attr[IFLA_VXLAN_LOCAL6], AF_INET6, &vxl_info->vtep_ip);
		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug("IFLA_VXLAN_LOCAL VXLAN IF message, local address V6: %pIA",
				   &vxl_info->vtep_ip);
	} else {
		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug(
				"IFLA_VXLAN_LOCAL missing from VXLAN IF message");

		frrtrace(1, frr_zebra, if_netlink_parse_error, 6);
	}

	if (!svd && netlink_attr_ipaddr(attr[IFLA_VXLAN_GROUP], AF_INET, &group))
		vxl_info->vni_info.vni.mcast_grp = group.ipaddr_v4;

	if (!attr[IFLA_VXLAN_LINK]) {
		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug("IFLA_VXLAN_LINK missing from VXLAN IF message");

		frrtrace(1, frr_zebra, if_netlink_parse_error, 7);
	} else {
		ifindex_link =
			*(ifindex_t *)RTA_DATA(attr[IFLA_VXLAN_LINK]);
		vxl_info->ifindex_link = ifindex_link;
	}
	return 0;
}

/*
 * Extract and save L2 params (of interest) for an interface. When a
 * bridge interface is added or updated, take further actions to map
 * its members. Likewise, for VxLAN interface.
 */
static void netlink_interface_update_l2info(struct zebra_dplane_ctx *ctx,
					    enum zebra_iftype zif_type, struct rtattr *link_data,
					    int add, bool link_other_ns)
{
	struct zebra_l2info_bridge bridge_info;
	struct zebra_l2info_vlan vlan_info;
	struct zebra_l2info_vxlan vxlan_info;
	struct zebra_l2info_gre gre_info;
	struct zebra_l2info_macvlan macvlan_info;

	if (!link_data)
		return;

	switch (zif_type) {
	case ZEBRA_IF_BRIDGE:
		netlink_extract_bridge_info(link_data, &bridge_info);
		dplane_ctx_set_ifp_bridge_info(ctx, &bridge_info);
		break;
	case ZEBRA_IF_VLAN:
		netlink_extract_vlan_info(link_data, &vlan_info);
		dplane_ctx_set_ifp_vlan_info(ctx, &vlan_info);
		break;
	case ZEBRA_IF_VXLAN:
		/* the link is read only when the data parsed in full */
		if (netlink_extract_vxlan_info(link_data, &vxlan_info) == 0)
			dplane_ctx_set_ifp_typed_link_read(ctx, true);
		if (link_other_ns)
			vxlan_info.ifindex_link = IFINDEX_INTERNAL;
		dplane_ctx_set_ifp_vxlan_info(ctx, &vxlan_info);
		break;
	case ZEBRA_IF_GRE:
	case ZEBRA_IF_GRETAP:
		if (netlink_extract_gre_info(link_data, &gre_info, false) == 0)
			dplane_ctx_set_ifp_typed_link_read(ctx, true);
		if (link_other_ns)
			gre_info.ifindex_link = IFINDEX_INTERNAL;
		dplane_ctx_set_ifp_gre_info(ctx, &gre_info);
		break;
	case ZEBRA_IF_IP6GRE:
	case ZEBRA_IF_IP6GRETAP:
		if (netlink_extract_gre_info(link_data, &gre_info, true) == 0)
			dplane_ctx_set_ifp_typed_link_read(ctx, true);
		if (link_other_ns)
			gre_info.ifindex_link = IFINDEX_INTERNAL;
		dplane_ctx_set_ifp_gre_info(ctx, &gre_info);
		break;
	case ZEBRA_IF_MACVLAN:
		netlink_extract_macvlan_info(link_data, &macvlan_info);
		dplane_ctx_set_ifp_macvlan_info(ctx, &macvlan_info);
		break;
	case ZEBRA_IF_OTHER:
	case ZEBRA_IF_VRF:
	case ZEBRA_IF_VETH:
	case ZEBRA_IF_BOND:
	case ZEBRA_IF_DUMMY:
		break;
	}
}

/*
 * The attributes of a nest by type. True if the nest was read to its end:
 * the walk stops at the first malformed attribute, so only then is an
 * attribute that was not found one that the message does not have.
 */
static bool netlink_parse_whole_nest(struct rtattr **tb, int max, struct rtattr *nest)
{
	struct rtattr *rta = RTA_DATA(nest);
	int len = RTA_PAYLOAD(nest);

	netlink_parse_rtattr_nested(tb, max, nest);
	while (RTA_OK(rta, len))
		rta = RTA_NEXT(rta, len);
	return len <= 0;
}

static bool rta_holds(const struct rtattr *rta, size_t len)
{
	return rta && RTA_PAYLOAD(rta) >= len;
}

/* The Ethernet address. Another kind of link has none in an address of another length */
static void netlink_mac_fact(const struct rtattr *address, unsigned short hw_type,
			     struct zevpn_link_facts *facts)
{
	if (!address)
		return;
	if (RTA_PAYLOAD(address) != ETH_ALEN) {
		if (hw_type != ARPHRD_ETHER)
			facts->mac_fact = ZEVPN_FACT_NONE;
		return;
	}
	memcpy(&facts->mac, RTA_DATA(address), ETH_ALEN);
	facts->mac_fact = is_zero_mac(&facts->mac) ? ZEVPN_FACT_NONE : ZEVPN_FACT_VALUE;
}

static void netlink_bridge_facts(struct rtattr *link_data, struct zevpn_link_facts *facts)
{
	struct rtattr *attr[IFLA_BR_MAX + 1];
	uint8_t filtering;

	netlink_parse_rtattr_nested(attr, IFLA_BR_MAX, link_data);
	if (!rta_holds(attr[IFLA_BR_VLAN_FILTERING], sizeof(filtering)))
		return;
	filtering = *(uint8_t *)RTA_DATA(attr[IFLA_BR_VLAN_FILTERING]);
	if (filtering == 0)
		facts->filtering = ZEVPN_FILTERING_OFF;
	else if (filtering == 1)
		facts->filtering = ZEVPN_FILTERING_ON;
}

static void netlink_vlan_facts(struct rtattr *link_data, struct zevpn_link_facts *facts)
{
	struct rtattr *attr[IFLA_VLAN_MAX + 1];
	vlanid_t vid;

	netlink_parse_rtattr_nested(attr, IFLA_VLAN_MAX, link_data);
	if (!rta_holds(attr[IFLA_VLAN_ID], sizeof(vid)))
		return;
	vid = *(vlanid_t *)RTA_DATA(attr[IFLA_VLAN_ID]);
	/* the last id is reserved */
	if (vid >= VLANID_MAX)
		return;
	facts->vlan_id_fact = ZEVPN_FACT_VALUE;
	facts->vlan_id = vid;
}

/*
 * The source: of LOCAL and LOCAL6 the first that is there answers alone,
 * also with a zero address or a wrong length.
 */
static void netlink_vxlan_source_fact(struct rtattr *const *attr, bool whole,
				      struct zevpn_link_facts *facts)
{
	const struct rtattr *local = attr[IFLA_VXLAN_LOCAL], *local6 = attr[IFLA_VXLAN_LOCAL6];

	if (local) {
		if (RTA_PAYLOAD(local) != sizeof(struct in_addr))
			return;
		ipaddr_set_v4(&facts->source, *(struct in_addr *)RTA_DATA(local));
	} else if (!whole) {
		/* a LOCAL may be behind the malformed attribute */
		return;
	} else if (local6) {
		if (RTA_PAYLOAD(local6) != sizeof(struct in6_addr))
			return;
		ipaddr_set_v6(&facts->source, (struct in6_addr *)RTA_DATA(local6));
	}
	if (ipaddr_is_zero(&facts->source)) {
		memset(&facts->source, 0, sizeof(facts->source));
		facts->source_fact = ZEVPN_FACT_NONE;
	} else
		facts->source_fact = ZEVPN_FACT_VALUE;
}

/* The VNI and the remote of a device that carries one VNI */
static void netlink_vxlan_vni_facts(struct rtattr *const *attr, bool whole,
				    struct zevpn_link_facts *facts)
{
	const struct rtattr *group = attr[IFLA_VXLAN_GROUP];
	vni_t vni;

	if (rta_holds(attr[IFLA_VXLAN_ID], sizeof(vni))) {
		vni = *(vni_t *)RTA_DATA(attr[IFLA_VXLAN_ID]);
		if (vni == 0)
			facts->vni_fact = ZEVPN_FACT_NONE;
		else if (vni <= VNI_MAX) {
			facts->vni_fact = ZEVPN_FACT_VALUE;
			facts->vni = vni;
		}
	}
	if (group) {
		if (RTA_PAYLOAD(group) != sizeof(facts->remote))
			return;
		facts->remote = *(struct in_addr *)RTA_DATA(group);
		facts->remote_fact = facts->remote.s_addr == INADDR_ANY ? ZEVPN_FACT_NONE
									: ZEVPN_FACT_VALUE;
	} else if (whole)
		facts->remote_fact = ZEVPN_FACT_NONE;
}

static void netlink_vxlan_facts(struct rtattr *link_data, struct zevpn_link_facts *facts)
{
	struct rtattr *attr[IFLA_VXLAN_MAX + 1];
	bool whole = netlink_parse_whole_nest(attr, IFLA_VXLAN_MAX, link_data);
	uint16_t port;

	if (rta_holds(attr[IFLA_VXLAN_COLLECT_METADATA], sizeof(uint8_t)))
		facts->vxlan_mode = *(uint8_t *)RTA_DATA(attr[IFLA_VXLAN_COLLECT_METADATA])
					    ? ZEVPN_VXLAN_MODE_SINGLE
					    : ZEVPN_VXLAN_MODE_PER_VNI;
	switch (facts->vxlan_mode) {
	case ZEVPN_VXLAN_MODE_PER_VNI:
		netlink_vxlan_vni_facts(attr, whole, facts);
		break;
	case ZEVPN_VXLAN_MODE_SINGLE:
		facts->vni_fact = ZEVPN_FACT_NONE;
		facts->remote_fact = ZEVPN_FACT_NONE;
		break;
	case ZEVPN_VXLAN_MODE_UNKNOWN:
		break;
	}
	netlink_vxlan_source_fact(attr, whole, facts);
	if (rta_holds(attr[IFLA_VXLAN_PORT], sizeof(port))) {
		port = ntohs(*(uint16_t *)RTA_DATA(attr[IFLA_VXLAN_PORT]));
		facts->udp_port_fact = port ? ZEVPN_FACT_VALUE : ZEVPN_FACT_NONE;
		facts->udp_port = port;
	}
}

/*
 * What the message says of the device's address and its kind's own data,
 * each fact by itself. The L2 info of the context cannot say "unknown".
 */
static void netlink_interface_link_facts(struct zebra_dplane_ctx *ctx, enum zebra_iftype zif_type,
					 unsigned short hw_type, const struct rtattr *address,
					 struct rtattr *link_data)
{
	struct zevpn_link_facts facts = {};

	netlink_mac_fact(address, hw_type, &facts);
	if (link_data && zif_type == ZEBRA_IF_BRIDGE)
		netlink_bridge_facts(link_data, &facts);
	else if (link_data && zif_type == ZEBRA_IF_VLAN)
		netlink_vlan_facts(link_data, &facts);
	else if (link_data && zif_type == ZEBRA_IF_VXLAN)
		netlink_vxlan_facts(link_data, &facts);
	dplane_ctx_set_ifp_link_facts(ctx, &facts);
}

static int
netlink_bridge_vxlan_vlan_vni_map_update(struct zebra_dplane_ctx *ctx,
					 struct rtattr *af_spec)
{
	int rem;
	uint16_t flags;
	struct rtattr *i;
	struct zebra_vxlan_vni_array *vniarray = NULL;
	struct zebra_vxlan_vni vni_end;
	struct zebra_vxlan_vni vni_start;
	struct rtattr *aftb[IFLA_BRIDGE_VLAN_TUNNEL_MAX + 1];
	int32_t count = 0;

	memset(&vni_start, 0, sizeof(vni_start));
	memset(&vni_end, 0, sizeof(vni_end));

	for (i = RTA_DATA(af_spec), rem = RTA_PAYLOAD(af_spec); RTA_OK(i, rem);
	     i = RTA_NEXT(i, rem)) {

		if (i->rta_type != IFLA_BRIDGE_VLAN_TUNNEL_INFO)
			continue;

		memset(aftb, 0, sizeof(aftb));
		netlink_parse_rtattr_nested(aftb, IFLA_BRIDGE_VLAN_TUNNEL_MAX,
					    i);
		if (!aftb[IFLA_BRIDGE_VLAN_TUNNEL_ID] ||
		    !aftb[IFLA_BRIDGE_VLAN_TUNNEL_VID])
			/* vlan-vni info missing */
			return 0;

		count++;
		flags = 0;
		vniarray = XREALLOC(
			MTYPE_TMP, vniarray,
			sizeof(struct zebra_vxlan_vni_array) +
				count * sizeof(struct zebra_vxlan_vni));

		memset(&vniarray->vnis[count - 1], 0,
		       sizeof(struct zebra_vxlan_vni));

		vniarray->vnis[count - 1].vni =
			*(vni_t *)RTA_DATA(aftb[IFLA_BRIDGE_VLAN_TUNNEL_ID]);
		vniarray->vnis[count - 1].access_vlan = *(vlanid_t *)RTA_DATA(
			aftb[IFLA_BRIDGE_VLAN_TUNNEL_VID]);

		if (aftb[IFLA_BRIDGE_VLAN_TUNNEL_FLAGS])
			flags = *(uint16_t *)RTA_DATA(
				aftb[IFLA_BRIDGE_VLAN_TUNNEL_FLAGS]);

		vniarray->vnis[count - 1].flags = flags;
	}

	if (count) {
		vniarray->count = count;
		dplane_ctx_set_ifp_vxlan_vni_array(ctx, vniarray);
	} else if (vniarray) {
		/* Free allocated memory if count is 0 */
		XFREE(MTYPE_TMP, vniarray);
	}
	return 0;
}

static void netlink_bridge_vlan_update(struct zebra_dplane_ctx *ctx,
				       struct rtattr *af_spec)
{
	struct rtattr *i;
	int rem;
	struct bridge_vlan_info *vinfo;
	struct zebra_dplane_bridge_vlan_info_array *bvarray = NULL;
	int32_t count = 0;

	if (af_spec) {
		for (i = RTA_DATA(af_spec), rem = RTA_PAYLOAD(af_spec);
		     RTA_OK(i, rem); i = RTA_NEXT(i, rem)) {
			if (i->rta_type != IFLA_BRIDGE_VLAN_INFO)
				continue;

			count++;
			bvarray = XREALLOC(
				MTYPE_TMP, bvarray,
				sizeof(struct
				       zebra_dplane_bridge_vlan_info_array) +
					count * sizeof(struct
						       zebra_dplane_bridge_vlan_info));

			vinfo = RTA_DATA(i);
			bvarray->array[count - 1].flags = vinfo->flags;
			bvarray->array[count - 1].vid = vinfo->vid;
		}
	}

	if (count) {
		bvarray->count = count;
		dplane_ctx_set_ifp_bridge_vlan_info_array(ctx, bvarray);
	} else if (bvarray) {
		/* Free allocated memory if count is 0 */
		XFREE(MTYPE_TMP, bvarray);
	}
}

/*
 * An AF_BRIDGE link message carries the port's complete VLAN state. The
 * kernel leaves out IFLA_AF_SPEC once the port has no VLAN left, so a
 * missing attribute is the empty state, not a message to skip.
 */
static int netlink_bridge_interface(struct zebra_dplane_ctx *ctx,
				    struct rtattr *af_spec, int startup)
{
	if (af_spec)
		netlink_bridge_vxlan_vlan_vni_map_update(ctx, af_spec);
	netlink_bridge_vlan_update(ctx, af_spec);

	dplane_provider_enqueue_to_zebra(ctx);
	return 0;
}

/* Whether len bytes from a on are attributes and nothing else. */
static bool netlink_attrs_whole(const struct rtattr *a, int len)
{
	while (RTA_OK(a, len))
		a = RTA_NEXT(a, len);
	return len <= 0;
}

/*
 * A link's protodown and the reasons the kernel has for it, from its
 * attributes. No reason attribute: no reason. False if they do not tell all
 * of it.
 */
static bool netlink_protodown_parse(struct rtattr **tb, bool *protodown, uint32_t *reasons)
{
	struct rtattr *value, *nest = tb[IFLA_PROTO_DOWN_REASON];
	struct rtattr *info[IFLA_PROTO_DOWN_REASON_MAX + 1];

	*protodown = false;
	*reasons = 0;
	if (!tb[IFLA_PROTO_DOWN] || RTA_PAYLOAD(tb[IFLA_PROTO_DOWN]) < sizeof(uint8_t))
		return false;
	*protodown = !!*(uint8_t *)RTA_DATA(tb[IFLA_PROTO_DOWN]);
	if (!nest)
		return true;

	netlink_parse_rtattr_nested(info, IFLA_PROTO_DOWN_REASON_MAX, nest);
	value = info[IFLA_PROTO_DOWN_REASON_VALUE];
	if (!value || RTA_PAYLOAD(value) < sizeof(*reasons))
		return false;
	memcpy(reasons, RTA_DATA(value), sizeof(*reasons));
	return netlink_attrs_whole(RTA_DATA(nest), RTA_PAYLOAD(nest));
}

/* What a link message tells of the link's protodown, as far as it does. */
static void netlink_proc_dplane_if_protodown(struct zebra_dplane_ctx *ctx,
					     struct rtattr **tb)
{
	bool protodown;
	uint32_t rc_bitfield;

	(void)netlink_protodown_parse(tb, &protodown, &rc_bitfield);
	dplane_ctx_set_ifp_rc_bitfield(ctx, rc_bitfield);
	dplane_ctx_set_ifp_protodown(ctx, protodown);
	dplane_ctx_set_ifp_protodown_set(ctx, true);
}

/* The answer of a look at a device's protodown: ctx has a reading or none. */
static int netlink_protodown_answer(struct nlmsghdr *h, int startup, void *arg)
{
	struct zebra_dplane_ctx *ctx = arg;
	struct ifinfomsg *ifi = NLMSG_DATA(h);
	struct rtattr *tb[IFLA_MAX + 1];
	int len = h->nlmsg_len - NLMSG_LENGTH(sizeof(*ifi));
	uint32_t reasons;
	bool protodown;

	if (h->nlmsg_type != RTM_NEWLINK || len < 0 ||
	    ifi->ifi_index != dplane_ctx_get_ifindex(ctx))
		return 0;
	netlink_parse_rtattr(tb, IFLA_MAX, IFLA_RTA(ifi), len);
	if (!netlink_attrs_whole(IFLA_RTA(ifi), len) ||
	    !netlink_protodown_parse(tb, &protodown, &reasons))
		return 0;
	dplane_ctx_set_ifp_flags(ctx, ifi->ifi_flags);
	dplane_ctx_set_ifp_rc_bitfield(ctx, reasons);
	dplane_ctx_set_ifp_protodown(ctx, protodown);
	dplane_ctx_set_ifp_protodown_set(ctx, true);
	return 0;
}

void kernel_read_intf_protodown(struct zebra_dplane_ctx *ctx)
{
	const struct zebra_dplane_info *dp_info = dplane_ctx_get_ns(ctx);
	struct nlsock *nl = kernel_netlink_nlsock_lookup(dplane_ctx_get_ns_sock(ctx));
	struct netlink_read rd = netlink_read_reserved(dp_info, NETLINK_EXPECT_ONE);
	struct {
		struct nlmsghdr n;
		struct ifinfomsg ifi;
	} req = {
		.n.nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg)),
		.n.nlmsg_type = RTM_GETLINK,
		.n.nlmsg_flags = NLM_F_REQUEST,
		.ifi.ifi_index = dplane_ctx_get_ifindex(ctx),
	};
	int err = 0;

	dplane_ctx_set_ifp_protodown_set(ctx, false);
	if (!nl)
		return;
	/* a device can go before it is looked at */
	rd.errors_told = true;
	if (netlink_request(nl, &req, &rd) < 0 ||
	    netlink_parse_read(netlink_protodown_answer, nl, dp_info, &rd, false, ctx, &err) < 0 ||
	    err)
		dplane_ctx_set_ifp_protodown_set(ctx, false);
}

static uint8_t netlink_parse_lacp_bypass(struct rtattr **linkinfo)
{
	uint8_t bypass = 0;
	struct rtattr *mbrinfo[IFLA_BOND_SLAVE_MAX + 1];

	netlink_parse_rtattr_nested(mbrinfo, IFLA_BOND_SLAVE_MAX,
				    linkinfo[IFLA_INFO_SLAVE_DATA]);
	if (mbrinfo[IFLA_BOND_SLAVE_AD_RX_BYPASS])
		bypass = *(uint8_t *)RTA_DATA(
			mbrinfo[IFLA_BOND_SLAVE_AD_RX_BYPASS]);

	return bypass;
}

/* Request for specific interface or address information from the kernel */
static int netlink_request_intf_addr(const struct netlink_table *t, struct netlink_read *rd)
{
	struct nlsock *netlink_cmd = t->nl;
	int family = t->family, type = t->type;
	uint32_t filter_mask = t->arg;
	struct {
		struct nlmsghdr n;
		struct ifinfomsg ifm;
		char buf[256];
	} req;

	frrtrace(4, frr_zebra, netlink_request_intf_addr, netlink_cmd, family,
		 type, filter_mask);

	/* Form the request, specifying filter (rtattr) if needed. */
	memset(&req, 0, sizeof(req));
	req.n.nlmsg_type = type;
	req.n.nlmsg_flags = NLM_F_ROOT | NLM_F_MATCH | NLM_F_REQUEST;
	req.n.nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg));
	req.ifm.ifi_family = family;

	/* Include filter, if specified. */
	if (filter_mask && !nl_attr_put32(&req.n, sizeof(req), IFLA_EXT_MASK, filter_mask))
		return -1;

	return netlink_request(netlink_cmd, &req, rd);
}

/* The interfaces and their bridge attributes: zebra starts with both. */
void interface_lookup_netlink(struct zebra_ns *zns)
{
	/* before the dplane pthread starts (zebra_dplane_start()) */
	const struct netlink_table links = {
		.what = "interfaces",
		.nl = &zns->netlink_dplane_out,
		.request = netlink_request_intf_addr,
		.family = AF_PACKET,
		.type = RTM_GETLINK,
		.filter = netlink_link_change,
	};
	const struct netlink_table bridges = {
		.what = "bridge interfaces",
		.nl = &zns->netlink_dplane_out,
		.request = netlink_request_intf_addr,
		.family = AF_BRIDGE,
		.type = RTM_GETLINK,
		.arg = RTEXT_FILTER_BRVLAN,
		.filter = netlink_link_change,
	};

	netlink_startup_table(zns, &links, NULL);
	netlink_startup_table(zns, &bridges, NULL);
}

/*
 * The tunnels of the VXLAN devices are not read: nothing takes the VNIs
 * from such a read. The stage is kept for the order of the startup.
 */
void interface_list_tunneldump(struct zebra_ns *zns)
{
	zebra_dplane_startup_stage(ZEBRA_DPLANE_TUNNELS_READ);
}


/* The addresses of the interfaces: zebra starts with those of both families. */
static void interface_addr_lookup_netlink(struct zebra_ns *zns)
{
	struct netlink_table t = {
		.what = "IPv4 addresses",
		.nl = &zns->netlink_cmd,
		.request = netlink_request_intf_addr,
		.family = AF_INET,
		.type = RTM_GETADDR,
		.filter = netlink_interface_addr_dplane,
	};

	netlink_startup_table(zns, &t, NULL);
	t.what = "IPv6 addresses";
	t.family = AF_INET6;
	netlink_startup_table(zns, &t, NULL);
}

int kernel_interface_set_master(struct interface *master,
				struct interface *slave)
{
	struct zebra_ns *zns = zebra_ns_get();

	struct {
		struct nlmsghdr n;
		struct ifinfomsg ifa;
		char buf[NL_PKT_BUF_SIZE];
	} req;

	memset(&req, 0, sizeof(req));

	req.n.nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg));
	req.n.nlmsg_flags = NLM_F_REQUEST;
	req.n.nlmsg_type = RTM_SETLINK;
	req.n.nlmsg_pid = zns->netlink_cmd.snl.nl_pid;

	req.ifa.ifi_index = slave->ifindex;

	if (!nl_attr_put32(&req.n, sizeof(req), IFLA_MASTER, master->ifindex)) {
		zlog_err("%s: failed to encode IFLA_MASTER nl attribute", __func__);
		return -1;
	}
	if (!nl_attr_put32(&req.n, sizeof(req), IFLA_LINK, slave->ifindex)) {
		zlog_err("%s: failed to encode IFLA_LINK nl attribute", __func__);
		return -1;
	}

	return netlink_talk(netlink_talk_filter, &req.n, NETLINK_EXPECT_ERRORS, &zns->netlink_cmd,
			    zns, false, NULL, NULL);
}

/* Interface address modification. */
static ssize_t netlink_address_msg_encoder(struct zebra_dplane_ctx *ctx,
					   void *buf, size_t buflen)
{
	int bytelen;
	const struct prefix *p;
	int cmd;
	const char *label;

	struct {
		struct nlmsghdr n;
		struct ifaddrmsg ifa;
		char buf[0];
	} *req = buf;

	if (buflen < sizeof(*req))
		return 0;

	p = dplane_ctx_get_intf_addr(ctx);
	memset(req, 0, sizeof(*req));

	bytelen = (p->family == AF_INET ? 4 : 16);

	req->n.nlmsg_len = NLMSG_LENGTH(sizeof(struct ifaddrmsg));
	req->n.nlmsg_flags = NLM_F_REQUEST;

	if (dplane_ctx_get_op(ctx) == DPLANE_OP_ADDR_INSTALL)
		cmd = RTM_NEWADDR;
	else
		cmd = RTM_DELADDR;

	req->n.nlmsg_type = cmd;
	req->ifa.ifa_family = p->family;

	req->ifa.ifa_index = dplane_ctx_get_ifindex(ctx);

	if (!nl_attr_put(&req->n, buflen, IFA_LOCAL, &p->u.prefix, bytelen))
		return 0;

	if (p->family == AF_INET) {
		if (dplane_ctx_intf_is_connected(ctx)) {
			p = dplane_ctx_get_intf_dest(ctx);
			if (!nl_attr_put(&req->n, buflen, IFA_ADDRESS,
					 &p->u.prefix, bytelen))
				return 0;
		} else if (cmd == RTM_NEWADDR) {
			struct in_addr broad = {
				.s_addr = ipv4_broadcast_addr(p->u.prefix4.s_addr,
							p->prefixlen)
			};
			if (!nl_attr_put(&req->n, buflen, IFA_BROADCAST, &broad,
					 bytelen))
				return 0;
		} else {
			/*
			 * Linux matches the prefix length of a delete only
			 * with IFA_ADDRESS: without it, the first address with
			 * the same local one goes, whatever its length.
			 */
			if (!nl_attr_put(&req->n, buflen, IFA_ADDRESS, &p->u.prefix, bytelen))
				return 0;
		}
	}

	/* p is now either address or destination/bcast addr */
	req->ifa.ifa_prefixlen = p->prefixlen;

	if (dplane_ctx_intf_is_secondary(ctx))
		SET_FLAG(req->ifa.ifa_flags, IFA_F_SECONDARY);

	if (cmd == RTM_NEWADDR && p->family == AF_INET6 && dplane_ctx_intf_is_nodad(ctx))
		SET_FLAG(req->ifa.ifa_flags, IFA_F_NODAD);

	if (dplane_ctx_intf_has_label(ctx)) {
		label = dplane_ctx_get_intf_label(ctx);
		if (!nl_attr_put(&req->n, buflen, IFA_LABEL, label,
				 strlen(label) + 1))
			return 0;
	}

	return NLMSG_ALIGN(req->n.nlmsg_len);
}

enum netlink_msg_status
netlink_put_address_update_msg(struct nl_batch *bth,
			       struct zebra_dplane_ctx *ctx)
{
	return netlink_batch_add_msg(bth, ctx, netlink_address_msg_encoder,
				     false);
}

static ssize_t netlink_intf_msg_encoder(struct zebra_dplane_ctx *ctx, void *buf,
					size_t buflen)
{
	enum dplane_op_e op;
	int cmd = 0;

	op = dplane_ctx_get_op(ctx);

	if (op == DPLANE_OP_INTF_UPDATE)
		cmd = RTM_SETLINK;
	else if (op == DPLANE_OP_INTF_INSTALL)
		cmd = RTM_NEWLINK;
	else if (op == DPLANE_OP_INTF_DELETE)
		cmd = RTM_DELLINK;
	else {
		flog_err(
			EC_ZEBRA_NHG_FIB_UPDATE,
			"Context received for kernel interface update with incorrect OP code (%u)",
			op);
		return -1;
	}

	return netlink_intf_msg_encode(cmd, ctx, buf, buflen);
}

enum netlink_msg_status
netlink_put_intf_update_msg(struct nl_batch *bth, struct zebra_dplane_ctx *ctx)
{
	return netlink_batch_add_msg(bth, ctx, netlink_intf_msg_encoder, false);
}

static ssize_t netlink_macvlan_msg_encoder(struct zebra_dplane_ctx *ctx, void *buf, size_t buflen)
{
	const struct dplane_macvlan_ask *ask = dplane_ctx_get_macvlan(ctx);
	const uint32_t mode = MACVLAN_MODE_BRIDGE;
	struct {
		struct nlmsghdr n;
		struct ifinfomsg ifi;
		char buf[];
	} *req = buf;
	struct rtattr *outer, *inner;

	if (buflen < sizeof(*req))
		return 0;
	memset(req, 0, sizeof(*req));
	req->n.nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg));
	req->n.nlmsg_flags = NLM_F_REQUEST;

	/*
	 * One that is there is told by its name, which is zebra's own. By the time that the
	 * kernel reads this another device can have the ifindex.
	 */
	if (!nl_attr_put(&req->n, buflen, IFLA_IFNAME, ask->name, strlen(ask->name) + 1))
		return 0;

	switch (ask->act) {
	case DPLANE_MACVLAN_DELETE:
		req->n.nlmsg_type = RTM_DELLINK;
		break;
	case DPLANE_MACVLAN_UP:
		req->n.nlmsg_type = RTM_SETLINK;
		req->ifi.ifi_flags = req->ifi.ifi_change = IFF_UP;
		outer = nl_attr_nest(&req->n, buflen, IFLA_AF_SPEC);
		inner = outer ? nl_attr_nest(&req->n, buflen, AF_INET6) : NULL;
		if (!inner || !nl_attr_put8(&req->n, buflen, IFLA_INET6_ADDR_GEN_MODE,
					    IN6_ADDR_GEN_MODE_NONE))
			return 0;
		nl_attr_nest_end(&req->n, inner);
		nl_attr_nest_end(&req->n, outer);
		break;
	case DPLANE_MACVLAN_MAKE:
		req->n.nlmsg_type = RTM_NEWLINK;
		req->n.nlmsg_flags |= NLM_F_CREATE | NLM_F_EXCL;
		if (!nl_attr_put32(&req->n, buflen, IFLA_LINK, ask->parent) ||
		    !nl_attr_put(&req->n, buflen, IFLA_ADDRESS, &ask->mac, sizeof(ask->mac)) ||
		    (ask->master && !nl_attr_put32(&req->n, buflen, IFLA_MASTER, ask->master)))
			return 0;
		outer = nl_attr_nest(&req->n, buflen, IFLA_LINKINFO);
		if (!outer ||
		    !nl_attr_put(&req->n, buflen, IFLA_INFO_KIND, "macvlan", sizeof("macvlan")))
			return 0;
		inner = nl_attr_nest(&req->n, buflen, IFLA_INFO_DATA);
		if (!inner || !nl_attr_put32(&req->n, buflen, IFLA_MACVLAN_MODE, mode))
			return 0;
		nl_attr_nest_end(&req->n, inner);
		nl_attr_nest_end(&req->n, outer);
		break;
	}
	return NLMSG_ALIGN(req->n.nlmsg_len);
}

enum netlink_msg_status netlink_put_macvlan_msg(struct nl_batch *bth, struct zebra_dplane_ctx *ctx)
{
	return netlink_batch_add_msg(bth, ctx, netlink_macvlan_msg_encoder, false);
}

/*
 * Parse and validate an incoming interface address change message,
 * generating a dplane context object.
 * This runs in the dplane pthread; the context is enqueued to the
 * main pthread for processing.
 */
int netlink_interface_addr_dplane(struct nlmsghdr *h, int startup /*ignored*/, void *arg)
{
	static const int addresses[] = { IFA_LOCAL, IFA_ADDRESS, IFA_BROADCAST };
	int len;
	struct ifaddrmsg *ifa;
	struct rtattr *tb[IFA_MAX + 1];
	void *addr;
	void *broad;
	char *label = NULL;
	uint32_t metric = METRIC_MAX;
	uint32_t kernel_flags = 0;
	struct zebra_dplane_ctx *ctx;
	struct ipaddr ip;
	struct prefix p;

	ifa = NLMSG_DATA(h);

	/* Validate message types */
	if (h->nlmsg_type != RTM_NEWADDR && h->nlmsg_type != RTM_DELADDR)
		return 0;

	if (ifa->ifa_family != AF_INET && ifa->ifa_family != AF_INET6) {
		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug("%s: %s: Invalid address family: %u",
				   __func__, nl_msg_type_to_str(h->nlmsg_type),
				   ifa->ifa_family);

		frrtrace(3, frr_zebra, netlink_msg_err, nl_msg_type_to_str(h->nlmsg_type),
			 ifa->ifa_family, 1);

		return 0;
	}

	len = h->nlmsg_len - NLMSG_LENGTH(sizeof(struct ifaddrmsg));
	if (len < 0) {
		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug("%s: %s: netlink msg bad size: %d %zu",
				   __func__, nl_msg_type_to_str(h->nlmsg_type),
				   h->nlmsg_len,
				   (size_t)NLMSG_LENGTH(
					   sizeof(struct ifaddrmsg)));

		frrtrace(3, frr_zebra, netlink_msg_err, nl_msg_type_to_str(h->nlmsg_type),
			 h->nlmsg_len, 2);

		return -1;
	}

	netlink_parse_rtattr(tb, IFA_MAX, IFA_RTA(ifa), len);

	/* Flags passed through */
	if (tb[IFA_FLAGS])
		kernel_flags = *(int *)RTA_DATA(tb[IFA_FLAGS]);
	else
		kernel_flags = ifa->ifa_flags;

	for (size_t i = 0; i < array_size(addresses); i++) {
		if (!tb[addresses[i]] ||
		    netlink_attr_ipaddr(tb[addresses[i]], ifa->ifa_family, &ip))
			continue;
		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug("%s: %s: IFA attribute %d is no address, len %zu", __func__,
				   nl_msg_type_to_str(h->nlmsg_type), addresses[i],
				   (size_t)RTA_PAYLOAD(tb[addresses[i]]));
		return 0;
	}

	if (IS_ZEBRA_DEBUG_KERNEL) { /* remove this line to see initial ifcfg */
		char buf[PREFIX_STRLEN];

		zlog_debug("%s: %s ifindex %u flags 0x%x:", __func__,
			   nl_msg_type_to_str(h->nlmsg_type), ifa->ifa_index, kernel_flags);
		if (tb[IFA_LOCAL])
			zlog_debug("  IFA_LOCAL     %s/%d",
				   inet_ntop(ifa->ifa_family,
					     RTA_DATA(tb[IFA_LOCAL]), buf,
					     sizeof(buf)),
				   ifa->ifa_prefixlen);
		if (tb[IFA_ADDRESS])
			zlog_debug("  IFA_ADDRESS   %s/%d",
				   inet_ntop(ifa->ifa_family,
					     RTA_DATA(tb[IFA_ADDRESS]), buf,
					     sizeof(buf)),
				   ifa->ifa_prefixlen);
		if (tb[IFA_BROADCAST])
			zlog_debug("  IFA_BROADCAST %s/%d",
				   inet_ntop(ifa->ifa_family,
					     RTA_DATA(tb[IFA_BROADCAST]), buf,
					     sizeof(buf)),
				   ifa->ifa_prefixlen);
		if (tb[IFA_LABEL])
			zlog_debug("  IFA_LABEL     %s",
				   (const char *)RTA_DATA(tb[IFA_LABEL]));

		if (tb[IFA_CACHEINFO]) {
			struct ifa_cacheinfo *ci = RTA_DATA(tb[IFA_CACHEINFO]);

			zlog_debug("  IFA_CACHEINFO pref %d, valid %d",
				   ci->ifa_prefered, ci->ifa_valid);
		}
	}

	/* Validate prefix length */

	if (ifa->ifa_family == AF_INET
	    && ifa->ifa_prefixlen > IPV4_MAX_BITLEN) {
		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug("%s: %s: Invalid prefix length: %u",
				   __func__, nl_msg_type_to_str(h->nlmsg_type),
				   ifa->ifa_prefixlen);

		frrtrace(3, frr_zebra, netlink_msg_err, nl_msg_type_to_str(h->nlmsg_type),
			 ifa->ifa_prefixlen, 3);

		return -1;
	}

	if (ifa->ifa_family == AF_INET6) {
		if (ifa->ifa_prefixlen > IPV6_MAX_BITLEN) {
			if (IS_ZEBRA_DEBUG_KERNEL)
				zlog_debug("%s: %s: Invalid prefix length: %u",
					   __func__,
					   nl_msg_type_to_str(h->nlmsg_type),
					   ifa->ifa_prefixlen);

			frrtrace(3, frr_zebra, netlink_msg_err, nl_msg_type_to_str(h->nlmsg_type),
				 ifa->ifa_prefixlen, 4);

			return -1;
		}
	}

	/* logic copied from iproute2/ip/ipaddress.c:print_addrinfo() */
	if (tb[IFA_LOCAL] == NULL)
		tb[IFA_LOCAL] = tb[IFA_ADDRESS];
	if (tb[IFA_ADDRESS] == NULL)
		tb[IFA_ADDRESS] = tb[IFA_LOCAL];

	/* local interface address */
	addr = (tb[IFA_LOCAL] ? RTA_DATA(tb[IFA_LOCAL]) : NULL);

	/* addr is primary key, SOL if we don't have one */
	if (addr == NULL) {
		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug("%s: %s: No local interface address",
				   __func__, nl_msg_type_to_str(h->nlmsg_type));

		frrtrace(3, frr_zebra, netlink_msg_err, nl_msg_type_to_str(h->nlmsg_type),
			 ifa->ifa_index, 6);

		return -1;
	}

	/* Allocate a context object, now that validation is done. */
	ctx = dplane_ctx_alloc();
	if (h->nlmsg_type == RTM_NEWADDR)
		dplane_ctx_set_op(ctx, DPLANE_OP_INTF_ADDR_ADD);
	else
		dplane_ctx_set_op(ctx, DPLANE_OP_INTF_ADDR_DEL);

	dplane_ctx_set_ifindex(ctx, ifa->ifa_index);

	/* Convert addr to prefix */
	memset(&p, 0, sizeof(p));
	p.family = ifa->ifa_family;
	p.prefixlen = ifa->ifa_prefixlen;
	if (p.family == AF_INET)
		p.u.prefix4 = *(struct in_addr *)addr;
	else
		p.u.prefix6 = *(struct in6_addr *)addr;

	dplane_ctx_set_intf_addr(ctx, &p);

	/* is there a peer address? */
	if (tb[IFA_ADDRESS]
	    && memcmp(RTA_DATA(tb[IFA_ADDRESS]), RTA_DATA(tb[IFA_LOCAL]),
		      RTA_PAYLOAD(tb[IFA_ADDRESS]))) {
		broad = RTA_DATA(tb[IFA_ADDRESS]);
		dplane_ctx_intf_set_connected(ctx);
	} else if (tb[IFA_BROADCAST]) {
		/* seeking a broadcast address */
		broad = RTA_DATA(tb[IFA_BROADCAST]);
		dplane_ctx_intf_set_broadcast(ctx);
	} else
		broad = NULL;

	if (broad) {
		/* Convert addr to prefix */
		memset(&p, 0, sizeof(p));
		p.family = ifa->ifa_family;
		p.prefixlen = ifa->ifa_prefixlen;
		if (p.family == AF_INET)
			p.u.prefix4 = *(struct in_addr *)broad;
		else
			p.u.prefix6 = *(struct in6_addr *)broad;

		dplane_ctx_set_intf_dest(ctx, &p);
	}

	/* Flags. */
	if (kernel_flags & IFA_F_SECONDARY)
		dplane_ctx_intf_set_secondary(ctx);

	if (kernel_flags & IFA_F_NOPREFIXROUTE)
		dplane_ctx_intf_set_noprefixroute(ctx);

	if (kernel_flags & IFA_F_TENTATIVE)
		dplane_ctx_intf_set_tentative(ctx);

	if (kernel_flags & IFA_F_DADFAILED)
		dplane_ctx_intf_set_dadfailed(ctx);

	if (kernel_flags & IFA_F_NODAD)
		dplane_ctx_intf_set_nodad(ctx);

	/* Label */
	if (tb[IFA_LABEL]) {
		label = (char *)RTA_DATA(tb[IFA_LABEL]);
		dplane_ctx_set_intf_label(ctx, label);
	}

	if (tb[IFA_RT_PRIORITY])
		metric = *(uint32_t *)RTA_DATA(tb[IFA_RT_PRIORITY]);

	dplane_ctx_set_intf_metric(ctx, metric);

	/* Enqueue ctx for main pthread to process */
	dplane_provider_enqueue_to_zebra(ctx);
	return 0;
}

int netlink_link_change(struct nlmsghdr *h, int startup, void *arg)
{
	int len;
	struct ifinfomsg *ifi;
	struct rtattr *tb[IFLA_MAX + 1];
	struct rtattr *linkinfo[IFLA_MAX + 1];
	char *name = NULL;
	char *kind = NULL;
	char *slave_kind = NULL;
	vrf_id_t vrf_id = VRF_DEFAULT;
	enum zebra_iftype zif_type = ZEBRA_IF_OTHER;
	enum zebra_slave_iftype zif_slave_type = ZEBRA_IF_SLAVE_NONE;
	ifindex_t bridge_ifindex = IFINDEX_INTERNAL;
	ifindex_t bond_ifindex = IFINDEX_INTERNAL;
	ifindex_t link_ifindex = IFINDEX_INTERNAL;
	bool link_other_ns = false;
	ifindex_t master_infindex = IFINDEX_INTERNAL;
	uint8_t bypass = 0;
	uint32_t txqlen = 0;
	uint32_t cchanges = 0;
	int speed_err = 0;
	uint32_t speed = 0;

	frrtrace(2, frr_zebra, netlink_interface, h, startup);

	ifi = NLMSG_DATA(h);

	if (!(h->nlmsg_type == RTM_NEWLINK || h->nlmsg_type == RTM_DELLINK)) {
		/* If this is not link add/delete message so print warning. */
		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug("%s: wrong kernel message %s", __func__,
				   nl_msg_type_to_str(h->nlmsg_type));

		frrtrace(3, frr_zebra, netlink_msg_err, nl_msg_type_to_str(h->nlmsg_type), 0, 7);

		return 0;
	}

	if (!(ifi->ifi_family == AF_UNSPEC || ifi->ifi_family == AF_BRIDGE
	      || ifi->ifi_family == AF_INET6)) {
		flog_warn(
			EC_ZEBRA_UNKNOWN_FAMILY,
			"Invalid address family: %u received from kernel link change: %s",
			ifi->ifi_family, nl_msg_type_to_str(h->nlmsg_type));
		return 0;
	}

	len = h->nlmsg_len - NLMSG_LENGTH(sizeof(struct ifinfomsg));
	if (len < 0) {
		flog_err(EC_ZEBRA_NETLINK_LENGTH_ERROR,
			 "%s: Message received from netlink is of a broken size %d %zu", __func__,
			 h->nlmsg_len, (size_t)NLMSG_LENGTH(sizeof(struct ifinfomsg)));
		return -1;
	}

	/* Looking up interface name. */
	memset(linkinfo, 0, sizeof(linkinfo));
	netlink_parse_rtattr_flags(tb, IFLA_MAX, IFLA_RTA(ifi), len,
				   NLA_F_NESTED);

	/* check for wireless messages to ignore */
	if ((tb[IFLA_WIRELESS] != NULL) && (ifi->ifi_change == 0)) {
		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug("%s: ignoring IFLA_WIRELESS message",
				   __func__);

		frrtrace(1, frr_zebra, if_netlink_parse_error, 8);

		return 0;
	}

	if (tb[IFLA_IFNAME] == NULL)
		return -1;
	name = (char *)RTA_DATA(tb[IFLA_IFNAME]);

	/* Must be valid string. */
	len = RTA_PAYLOAD(tb[IFLA_IFNAME]);
	if (len < 2 || name[len - 1] != '\0') {
		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug("%s: invalid intf name", __func__);

		frrtrace(1, frr_zebra, if_netlink_parse_error, 9);

		return -1;
	}

	if (tb[IFLA_LINKINFO]) {
		netlink_parse_rtattr_nested(linkinfo, IFLA_INFO_MAX,
					    tb[IFLA_LINKINFO]);

		if (linkinfo[IFLA_INFO_KIND])
			kind = RTA_DATA(linkinfo[IFLA_INFO_KIND]);

		if (linkinfo[IFLA_INFO_SLAVE_KIND])
			slave_kind = RTA_DATA(linkinfo[IFLA_INFO_SLAVE_KIND]);

		netlink_determine_zebra_iftype(kind, &zif_type);
	}

	/*
	 * The name of the default VRF is not a kernel VRF device's: taken as
	 * one, the device would replace the default VRF. Such a device and
	 * its removal are ignored.
	 */
	if (zif_type == ZEBRA_IF_VRF && strmatch(name, VRF_DEFAULT_NAME)) {
		if (h->nlmsg_type == RTM_NEWLINK)
			flog_err(EC_ZEBRA_VRF_MISCONFIGURED,
				 "Kernel VRF device %s(%u) has the default VRF's name: ignored",
				 name, ifi->ifi_index);
		return 0;
	}

	/* If linking to another interface, note it. */
	if (tb[IFLA_LINK])
		link_ifindex = *(ifindex_t *)RTA_DATA(tb[IFLA_LINK]);

	/*
	 * The kernel sends IFLA_LINK_NETNSID only if the link is in another
	 * network namespace. Its ifindexes mean nothing here: keep no link,
	 * so that no lookup can match an unrelated local interface.
	 */
	link_other_ns = (tb[IFLA_LINK_NETNSID] != NULL);
	if (link_other_ns)
		link_ifindex = IFINDEX_INTERNAL;

	if (tb[IFLA_TXQLEN])
		txqlen = *(uint32_t *)RTA_DATA(tb[IFLA_TXQLEN]);

	if (tb[IFLA_CARRIER_CHANGES])
		cchanges = *(uint32_t *)RTA_DATA(tb[IFLA_CARRIER_CHANGES]);

	struct zebra_dplane_ctx *ctx = dplane_ctx_alloc();
	dplane_ctx_set_ifp_zif_type(ctx, zif_type);
	dplane_ctx_set_ifindex(ctx, ifi->ifi_index);
	dplane_ctx_set_ifname(ctx, name);
	dplane_ctx_set_startup(ctx, startup);
	dplane_ctx_set_ifp_family(ctx, ifi->ifi_family);
	dplane_ctx_set_intf_txqlen(ctx, txqlen);
	dplane_ctx_set_intf_carrier_changes(ctx, cchanges);

	/* We are interested in some AF_BRIDGE notifications. */
#ifndef AF_BRIDGE
#define AF_BRIDGE 7
#endif
	if (ifi->ifi_family == AF_BRIDGE) {
		dplane_ctx_set_op(ctx, DPLANE_OP_INTF_INSTALL);
		dplane_ctx_set_status(ctx, ZEBRA_DPLANE_REQUEST_QUEUED);
		return netlink_bridge_interface(ctx, tb[IFLA_AF_SPEC], startup);
	}

	if (h->nlmsg_type == RTM_NEWLINK) {
		dplane_ctx_set_ifp_link_ifindex(ctx, link_ifindex);
		dplane_ctx_set_ifp_link_other_ns(ctx, link_other_ns);
		dplane_ctx_set_op(ctx, DPLANE_OP_INTF_INSTALL);
		dplane_ctx_set_status(ctx, ZEBRA_DPLANE_REQUEST_QUEUED);
		if (tb[IFLA_IFALIAS]) {
			dplane_ctx_set_ifp_desc(ctx,
						RTA_DATA(tb[IFLA_IFALIAS]));
		}
		if (!tb[IFLA_MTU]) {
			if (IS_ZEBRA_DEBUG_KERNEL)
				zlog_debug(
					"RTM_NEWLINK for interface %s(%u) without MTU set",
					name, ifi->ifi_index);

			frrtrace(3, frr_zebra, netlink_intf_err, name, ifi->ifi_index, 2);

			dplane_ctx_fini(&ctx);
			return 0;
		}
		dplane_ctx_set_ifp_mtu(ctx, *(int *)RTA_DATA(tb[IFLA_MTU]));

		/* If VRF, create or update the VRF structure itself. */
		if (zif_type == ZEBRA_IF_VRF) {
			netlink_vrf_change(h, tb[IFLA_LINKINFO], name, ctx);
			vrf_id = ifi->ifi_index;
		}

		/* the kernel's master, whatever its kind */
		if (tb[IFLA_MASTER]) {
			/* without a readable master the message tells nothing of the port */
			if (RTA_PAYLOAD(tb[IFLA_MASTER]) < sizeof(master_infindex)) {
				if (IS_ZEBRA_DEBUG_KERNEL)
					zlog_debug("RTM_NEWLINK for interface %s(%u) with a master attribute of %zu bytes",
						   name, ifi->ifi_index,
						   (size_t)RTA_PAYLOAD(tb[IFLA_MASTER]));

				frrtrace(3, frr_zebra, netlink_intf_err, name, ifi->ifi_index, 6);

				dplane_ctx_fini(&ctx);
				return 0;
			}
			master_infindex = *(ifindex_t *)RTA_DATA(tb[IFLA_MASTER]);
			if (slave_kind && (strcmp(slave_kind, "vrf") == 0)) {
				zif_slave_type = ZEBRA_IF_SLAVE_VRF;
				vrf_id = master_infindex;
			} else if (slave_kind && (strcmp(slave_kind, "bridge") == 0)) {
				zif_slave_type = ZEBRA_IF_SLAVE_BRIDGE;
				bridge_ifindex = master_infindex;
			} else if (slave_kind && (strcmp(slave_kind, "bond") == 0)) {
				zif_slave_type = ZEBRA_IF_SLAVE_BOND;
				bond_ifindex = master_infindex;
				bypass = netlink_parse_lacp_bypass(linkinfo);
			} else
				zif_slave_type = ZEBRA_IF_SLAVE_OTHER;
		}

		/* A PPP link has no speed, see dplane_intf_speed_get() */
		if (startup && ifi->ifi_type != ARPHRD_PPP) {
			speed = netlink_get_interface_speed(zebra_ns_get(), name, &speed_err, NULL);
			if (speed_err == 0) {
				dplane_ctx_set_ifp_speed(ctx, speed);
				dplane_ctx_set_ifp_speed_set(ctx, true);
			} else
				dplane_ctx_set_ifp_speed_set(ctx, false);
		} else
			dplane_ctx_set_ifp_speed_set(ctx, false);

		dplane_ctx_set_ifp_zif_slave_type(ctx, zif_slave_type);
		dplane_ctx_set_ifp_vrf_id(ctx, vrf_id);
		dplane_ctx_set_ifp_master_ifindex(ctx, master_infindex);
		dplane_ctx_set_ifp_bridge_ifindex(ctx, bridge_ifindex);
		dplane_ctx_set_ifp_bond_ifindex(ctx, bond_ifindex);
		dplane_ctx_set_ifp_bypass(ctx, bypass);
		dplane_ctx_set_ifp_zltype(
			ctx, netlink_to_zebra_link_type(ifi->ifi_type));

		dplane_ctx_set_ifp_flags(ctx, ifi->ifi_flags & 0x0000fffff);
		dplane_ctx_set_ifp_change_flags(ctx, ifi->ifi_change & 0x0000fffff);

		if (tb[IFLA_PROTO_DOWN]) {
			dplane_ctx_set_ifp_protodown_set(ctx, true);
			netlink_proc_dplane_if_protodown(ctx, tb);
		} else
			dplane_ctx_set_ifp_protodown_set(ctx, false);

		netlink_interface_update_hw_addr(tb, ctx);

		/* Extract and save L2 interface information, take
		 * additional actions. */
		netlink_interface_update_l2info(ctx, zif_type, linkinfo[IFLA_INFO_DATA], 1,
						link_other_ns);
		netlink_interface_link_facts(ctx, zif_type, ifi->ifi_type, tb[IFLA_ADDRESS],
					     linkinfo[IFLA_INFO_DATA]);
	} else {
		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug("RTM_DELLINK for %s(%u), enqueuing to zebra",
				   name, ifi->ifi_index);

		dplane_ctx_set_op(ctx, DPLANE_OP_INTF_DELETE);
		dplane_ctx_set_status(ctx, ZEBRA_DPLANE_REQUEST_QUEUED);

		dplane_ctx_set_ifp_bond_ifindex(ctx, bond_ifindex);
	}

	dplane_provider_enqueue_to_zebra(ctx);

	return 0;
}

/**
 * Interface encoding helper function.
 *
 * \param[in] cmd netlink command.
 * \param[in] ctx dataplane context (information snapshot).
 * \param[out] buf buffer to hold the packet.
 * \param[in] buflen amount of buffer bytes.
 */

ssize_t netlink_intf_msg_encode(uint16_t cmd,
				const struct zebra_dplane_ctx *ctx, void *buf,
				size_t buflen)
{
	struct {
		struct nlmsghdr n;
		struct ifinfomsg ifa;
		char buf[];
	} *req = buf;

	struct rtattr *nest_protodown_reason;
	ifindex_t ifindex = dplane_ctx_get_ifindex(ctx);
	bool down = dplane_ctx_intf_is_protodown(ctx);
	bool pd_reason_val = dplane_ctx_get_intf_pd_reason_val(ctx);
	uint32_t value, mask = dplane_ctx_get_intf_pd_reasons(ctx, &value);
	struct nlsock *nl =
		kernel_netlink_nlsock_lookup(dplane_ctx_get_ns_sock(ctx));

	if (buflen < sizeof(*req))
		return 0;

	memset(req, 0, sizeof(*req));

	if (cmd != RTM_SETLINK)
		flog_err(
			EC_ZEBRA_INTF_UPDATE_FAILURE,
			"Only RTM_SETLINK message type currently supported in dplane pthread");

	req->n.nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg));
	req->n.nlmsg_flags = NLM_F_REQUEST;
	req->n.nlmsg_type = cmd;
	req->n.nlmsg_pid = nl->snl.nl_pid;

	req->ifa.ifi_index = ifindex;

	if (!nl_attr_put8(&req->n, buflen, IFLA_PROTO_DOWN, down))
		return 0;
	if (!nl_attr_put32(&req->n, buflen, IFLA_LINK, ifindex))
		return 0;

	if (!mask) {
		mask = 1u << if_netlink_get_frr_protodown_r_bit();
		value = pd_reason_val ? mask : 0;
	}

	/* Reason info nest */
	nest_protodown_reason =
		nl_attr_nest(&req->n, buflen, IFLA_PROTO_DOWN_REASON);

	if (!nest_protodown_reason)
		return 0;

	if (!nl_attr_put32(&req->n, buflen, IFLA_PROTO_DOWN_REASON_MASK, mask))
		return 0;
	if (!nl_attr_put32(&req->n, buflen, IFLA_PROTO_DOWN_REASON_VALUE, value))
		return 0;

	nl_attr_nest_end(&req->n, nest_protodown_reason);

	if (IS_ZEBRA_DEBUG_KERNEL)
		zlog_debug("%s: %s, protodown=%d reason_val=%d ifindex=%u",
			   __func__, nl_msg_type_to_str(cmd), down,
			   pd_reason_val, ifindex);

	return NLMSG_ALIGN(req->n.nlmsg_len);
}

/* Interface information read by netlink. */
void interface_list(struct zebra_ns *zns)
{
	interface_lookup_netlink(zns);

	zebra_dplane_startup_stage(ZEBRA_DPLANE_INTERFACES_READ);
}

void interface_list_second(struct zebra_ns *zns)
{
	zebra_if_update_all_links(zns);

	interface_addr_lookup_netlink(zns);

	zebra_dplane_startup_stage(ZEBRA_DPLANE_ADDRESSES_READ);
}

/*
 * netlink_tunnel_change() - Decode an incoming RTM_NEWTUNNEL/RTM_DELTUNNEL
 * (and RTM_GETTUNNEL dump replies) into typed dplane contexts.
 *
 * Each VXLAN_VNIFILTER_ENTRY becomes one DPLANE_OP_TUNNEL_NOTIFY context
 * enqueued to the zebra master pthread. Interface lookup and policy live
 * there; this function is only the decoder.
 *
 * There is no startup dump of the tunnels; this parser is for live dplane
 * inbound events.
 */
int netlink_tunnel_change(struct nlmsghdr *h, int startup, void *arg)
{
	struct tunnel_msg *tnlm;
	struct rtattr *attr;
	int len;
	enum dplane_tunnel_notify_e notify_type;

	if (h->nlmsg_type != RTM_NEWTUNNEL && h->nlmsg_type != RTM_DELTUNNEL &&
	    h->nlmsg_type != RTM_GETTUNNEL)
		return 0;

	len = h->nlmsg_len - NLMSG_LENGTH(sizeof(struct tunnel_msg));
	if (len < 0) {
		flog_err(EC_ZEBRA_NETLINK_LENGTH_ERROR,
			 "%s: Message received from netlink is of a broken size %d %zu", __func__,
			 h->nlmsg_len, (size_t)NLMSG_LENGTH(sizeof(struct tunnel_msg)));
		return -1;
	}

	tnlm = NLMSG_DATA(h);
	notify_type = (h->nlmsg_type == RTM_DELTUNNEL) ? DPLANE_TUNNEL_NOTIFY_DEL
						       : DPLANE_TUNNEL_NOTIFY_NEW;

	if (IS_ZEBRA_DEBUG_KERNEL || IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("%s: %s family %u ifindex %u startup %d", __func__,
			   nl_msg_type_to_str(h->nlmsg_type), tnlm->family, tnlm->ifindex, startup);

	for (attr = TUNNEL_RTA(tnlm); RTA_OK(attr, len); attr = RTA_NEXT(attr, len)) {
		struct rtattr *ttb[VXLAN_VNIFILTER_ENTRY_MAX + 1];
		uint8_t rta_type;
		vni_t vni_start = 0, vni_end = 0;
		struct in_addr *mcast_grp = NULL;
		struct in6_addr *mcast_grp6 = NULL;

		rta_type = attr->rta_type & NLA_TYPE_MASK;
		if (rta_type != VXLAN_VNIFILTER_ENTRY)
			continue;

		memset(ttb, 0, sizeof(ttb));
		netlink_parse_rtattr_flags(ttb, VXLAN_VNIFILTER_ENTRY_MAX, RTA_DATA(attr),
					   RTA_PAYLOAD(attr), NLA_F_NESTED);

		if (!ttb[VXLAN_VNIFILTER_ENTRY_START])
			continue;

		vni_start = *(uint32_t *)RTA_DATA(ttb[VXLAN_VNIFILTER_ENTRY_START]);
		if (ttb[VXLAN_VNIFILTER_ENTRY_END])
			vni_end = *(uint32_t *)RTA_DATA(ttb[VXLAN_VNIFILTER_ENTRY_END]);

		if (ttb[VXLAN_VNIFILTER_ENTRY_GROUP] &&
		    RTA_PAYLOAD(ttb[VXLAN_VNIFILTER_ENTRY_GROUP]) >= sizeof(struct in_addr))
			mcast_grp = (struct in_addr *)RTA_DATA(ttb[VXLAN_VNIFILTER_ENTRY_GROUP]);

		if (ttb[VXLAN_VNIFILTER_ENTRY_GROUP6] &&
		    RTA_PAYLOAD(ttb[VXLAN_VNIFILTER_ENTRY_GROUP6]) >= sizeof(struct in6_addr))
			mcast_grp6 = (struct in6_addr *)RTA_DATA(ttb[VXLAN_VNIFILTER_ENTRY_GROUP6]);

		dplane_tunnel_notify_enqueue(notify_type, !!startup, tnlm->family, tnlm->ifindex,
					     vni_start, vni_end, mcast_grp, mcast_grp6);
	}

	return 0;
}

static uint8_t netlink_get_dplane_vlan_state(uint8_t state)
{
	if (state == BR_STATE_LISTENING)
		return ZEBRA_DPLANE_BR_STATE_LISTENING;
	else if (state == BR_STATE_LEARNING)
		return ZEBRA_DPLANE_BR_STATE_LEARNING;
	else if (state == BR_STATE_FORWARDING)
		return ZEBRA_DPLANE_BR_STATE_FORWARDING;
	else if (state == BR_STATE_BLOCKING)
		return ZEBRA_DPLANE_BR_STATE_BLOCKING;

	return ZEBRA_DPLANE_BR_STATE_DISABLED;
}

/**
 * netlink_vlan_change() - Read in change about vlans from the kernel
 *
 * @h:		Netlink message header
 * @startup:	Are we reading under startup conditions?
 *
 * Return:	Result status
 */
int netlink_vlan_change(struct nlmsghdr *h, int startup, void *arg)
{
	int len, rem;
	struct br_vlan_msg *bvm;
	struct bridge_vlan_info *vinfo;
	struct rtattr *vtb[BRIDGE_VLANDB_ENTRY_MAX + 1] = {};
	struct rtattr *attr;
	uint8_t state;
	vlanid_t vrange;
	int type;
	uint32_t count = 0;
	struct zebra_dplane_ctx *ctx = NULL;
	struct zebra_vxlan_vlan_array *vlan_array = NULL;
	bool deleted;

	/*
	 * RTM_NEWVLAN: VLAN state (STP) changes. RTM_DELVLAN: VLANs that left
	 * the port. The port's link notification after the last one carries
	 * no VLAN information, so this is how zebra learns that.
	 */
	if (h->nlmsg_type != RTM_NEWVLAN && h->nlmsg_type != RTM_DELVLAN)
		return 0;
	deleted = h->nlmsg_type == RTM_DELVLAN;

	len = h->nlmsg_len - NLMSG_LENGTH(sizeof(struct br_vlan_msg));
	if (len < 0) {
		zlog_warn(
			"%s: Message received from netlink is of a broken size %d %zu",
			__func__, h->nlmsg_len,
			(size_t)NLMSG_LENGTH(sizeof(struct br_vlan_msg)));
		return -1;
	}

	bvm = NLMSG_DATA(h);

	if (bvm->family != AF_BRIDGE)
		return 0;

	ctx = dplane_ctx_alloc();
	dplane_ctx_set_op(ctx, deleted ? DPLANE_OP_VLAN_DELETE : DPLANE_OP_VLAN_INSTALL);
	dplane_ctx_set_vlan_ifindex(ctx, bvm->ifindex);

	/* Loop over "ALL" BRIDGE_VLANDB_ENTRY */
	rem = len;
	for (attr = BRVLAN_RTA(bvm); RTA_OK(attr, rem);
	     attr = RTA_NEXT(attr, rem)) {
		vinfo = NULL;
		vrange = 0;

		type = attr->rta_type & NLA_TYPE_MASK;

		if (type != BRIDGE_VLANDB_ENTRY)
			continue;

		/* Parse nested entry data */
		netlink_parse_rtattr_nested(vtb, BRIDGE_VLANDB_ENTRY_MAX, attr);

		/* It must have info for the ID */
		if (!vtb[BRIDGE_VLANDB_ENTRY_INFO])
			continue;

		vinfo = (struct bridge_vlan_info *)RTA_DATA(
			vtb[BRIDGE_VLANDB_ENTRY_INFO]);

		/* A state change needs the state, a delete only the VLANs */
		if (!deleted && !vtb[BRIDGE_VLANDB_ENTRY_STATE])
			continue;

		count++;
		vlan_array =
			XREALLOC(MTYPE_VLAN_CHANGE_ARR, vlan_array,
				 sizeof(struct zebra_vxlan_vlan_array) +
					 count * sizeof(struct zebra_vxlan_vlan));

		memset(&vlan_array->vlans[count - 1], 0,
		       sizeof(struct zebra_vxlan_vlan));

		state = vtb[BRIDGE_VLANDB_ENTRY_STATE]
				? *(uint8_t *)RTA_DATA(vtb[BRIDGE_VLANDB_ENTRY_STATE])
				: 0;

		/* the kernel puts the range end as a u16 VID */
		if (vtb[BRIDGE_VLANDB_ENTRY_RANGE])
			vrange = *(uint16_t *)RTA_DATA(vtb[BRIDGE_VLANDB_ENTRY_RANGE]);

		vlan_array->vlans[count - 1].state =
			netlink_get_dplane_vlan_state(state);
		vlan_array->vlans[count - 1].vid = vinfo->vid;
		vlan_array->vlans[count - 1].vrange = vrange;
	}

	if (count) {
		vlan_array->count = count;
		dplane_ctx_set_vxlan_vlan_array(ctx, vlan_array);
		if (IS_ZEBRA_DEBUG_KERNEL || IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("%s for ifindex %u, enqueuing for zebra main",
				   nl_msg_type_to_str(h->nlmsg_type), bvm->ifindex);

		dplane_provider_enqueue_to_zebra(ctx);
	} else {
		if (vlan_array) {
			/* Free allocated memory if count is 0 */
			XFREE(MTYPE_VLAN_CHANGE_ARR, vlan_array);
		}
		dplane_ctx_fini(&ctx);
	}


	return 0;
}

/*
 * The VLANs of the bridge port t->arg, or those of every device if it is 0.
 * The attribute asks for statistics, which zebra does not read. Without them
 * the kernel tells VLANs that are alike as one range, and for that it takes a
 * VLAN without a tunnel id as one with 0: VNI 1 behind it is then lost, and 2,
 * 3 and so on behind that. With them each VLAN is told alone.
 */
static int netlink_request_vlan(const struct netlink_table *t, struct netlink_read *rd)
{
	struct {
		struct nlmsghdr n;
		struct br_vlan_msg bvm;
		char buf[256];
	} req;

	/* Form the request, specifying filter (rtattr) if needed. */
	memset(&req, 0, sizeof(req));
	req.n.nlmsg_type = t->type;
	req.n.nlmsg_flags = NLM_F_ROOT | NLM_F_MATCH | NLM_F_REQUEST;
	req.n.nlmsg_len = NLMSG_LENGTH(sizeof(struct br_vlan_msg));
	req.bvm.family = t->family;
	req.bvm.ifindex = t->arg;

	if (!nl_attr_put32(&req.n, sizeof(req), BRIDGE_VLANDB_DUMP_FLAGS,
			   BRIDGE_VLANDB_DUMPF_STATS)) {
		zlog_err("%s: Failed to put BRIDGE_VLANDB_DUMP_FLAGS nl attribute",
			__func__);
		return -1;
	}

	return netlink_request(t->nl, &req, rd);
}

/* Only copies: what the messages say is for the main pthread to judge. */
static int netlink_port_vlans_keep(struct nlmsghdr *h, int startup, void *arg)
{
	dplane_port_vlan_dump_add(arg, h);
	return 0;
}

/* No other port is started once the reads of a context took this long. */
#define PORT_VLAN_READ_USEC 3000

void kernel_read_port_vlans(struct zebra_dplane_ctx *ctx)
{
	const struct zebra_dplane_info *dp_info = dplane_ctx_get_ns(ctx);
	struct netlink_table t = {
		.what = "a port's VLANs",
		.nl = kernel_netlink_nlsock_lookup(dplane_ctx_get_ns_sock(ctx)),
		.dp_info = dp_info,
		.seq = dp_info->seq,
		.request = netlink_request_vlan,
		.family = AF_BRIDGE,
		.type = RTM_GETVLAN,
		.filter = netlink_port_vlans_keep,
		.once = true,
	};
	struct dplane_port_vlan *ports;
	struct timeval began, now;
	unsigned int count;

	/* no socket: no port is reached */
	if (!t.nl)
		return;

	ports = dplane_ctx_get_port_vlans(ctx, &count);
	monotime(&began);
	for (unsigned int i = 0; i < count; i++) {
		monotime(&now);
		if (i && timeval_elapsed(now, began) >= PORT_VLAN_READ_USEC)
			break;
		ports[i].began = now;
		t.arg = ports[i].ask.ifindex;
		for (int n = 0; n < DPLANE_PORT_VLAN_READS; n++) {
			struct dplane_port_vlan_dump *dump = &ports[i].reads[n];

			t.seq = dp_info->seq + i * DPLANE_PORT_VLAN_READS + n;
			t.filter_arg = dump;
			t.answered = &dump->answered;
			dump->asked = true;
			dump->err = netlink_table_read(&t);
			/* one failed read fails the pair */
			if (dump->err)
				break;
		}
	}
	dplane_ctx_set_port_vlan_read_usec(ctx, monotime_since(&began, NULL));
}

/*
 * The VLANs of the bridge ports, read at startup only. A kernel without
 * the request (before 5.6) or without the bridge module has none.
 */
void netlink_vlan_read(struct zebra_ns *zns)
{
	static const int no_vlans[] = { EOPNOTSUPP, 0 };
	const struct netlink_table t = {
		.what = "bridge VLANs",
		.nl = &zns->netlink_cmd,
		.request = netlink_request_vlan,
		.family = PF_BRIDGE,
		.type = RTM_GETVLAN,
		.filter = netlink_vlan_change,
	};

	netlink_startup_table(zns, &t, no_vlans);
}
