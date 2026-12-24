// SPDX-License-Identifier: GPL-2.0-or-later
/* Header file exported by rt_netlink.c to zebra.
 * Copyright (C) 1997, 98, 99 Kunihiro Ishiguro
 */

#ifndef _ZEBRA_RT_NETLINK_H
#define _ZEBRA_RT_NETLINK_H

#include "zebra/zebra_mpls.h"
#include "zebra/zebra_dplane.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Additional protocol strings to push into routes
 * If we add anything new here please make sure
 * to update:
 * zebra2proto                 Function
 * proto2zebra                 Function
 * is_selfroute                Function
 *
 * Finally update this file to allow iproute2 to
 * know about this new route.
 * tools/etc/iproute2/rt_protos.d
 */
#define RTPROT_BGP         186
#define RTPROT_ISIS        187
#define RTPROT_OSPF        188
/* 189 belonged to RIP: retired, never reuse it */
/* 190 belonged to RIPng: retired, never reuse it */
/* 191 belonged to NHRP: retired, never reuse it */
/* 192 belonged to EIGRP: retired, never reuse it */
#define RTPROT_LDP         193
#define RTPROT_SHARP       194
#define RTPROT_PBR         195
#define RTPROT_ZSTATIC     196
#define RTPROT_OPENFABRIC  197
#define RTPROT_SRTE        198

void rt_netlink_init(void);

/* MPLS label forwarding table change, using dataplane context information. */
extern ssize_t netlink_mpls_multipath_msg_encode(int cmd,
						 struct zebra_dplane_ctx *ctx,
						 void *buf, size_t buflen);

extern ssize_t netlink_route_multipath_msg_encode(int cmd,
						  struct zebra_dplane_ctx *ctx,
						  uint8_t *data, size_t datalen,
						  bool fpm, bool force_nhg,
						  bool force_rr);
/* Which of a remote MAC's two rows a message is for */
enum netlink_macfdb_rows {
	/* the bridge's and the VXLAN device's: FPM, which has one entry for both */
	NETLINK_MACFDB_BOTH = 0,
	/* the bridge's alone: the kernel */
	NETLINK_MACFDB_BRIDGE,
};

extern ssize_t netlink_macfdb_update_ctx(struct zebra_dplane_ctx *ctx,
					 enum netlink_macfdb_rows rows, void *data, size_t datalen);

/* One word for a remote FIB about a row in a bridge, as the MAC operations say it. 0: no space */
extern ssize_t netlink_fdb_br_say_encode(const struct dplane_fdb_br *br,
					 const struct zfdb_br_say *say, void *data, size_t datalen);

extern int netlink_route_change(struct nlmsghdr *h, int startup, void *arg);
extern void netlink_route_read(struct zebra_ns *zns);

/*
 * Public api for parsing a route notification message: this notification
 * only parses the top-level route attributes, and doesn't include nexthops.
 * FPM, for example, is a user.
 * Returns <0 if the message should be ignored/skipped.
 */
int netlink_route_notify_read_ctx(struct nlmsghdr *h, struct zebra_dplane_ctx *ctx);

extern int netlink_nexthop_change(struct nlmsghdr *h, int startup, void *arg);
extern void netlink_nexthop_read(struct zebra_ns *zns);
extern ssize_t netlink_nexthop_msg_encode(uint16_t cmd,
					  const struct zebra_dplane_ctx *ctx,
					  void *buf, size_t buflen, bool fpm);

extern ssize_t netlink_lsp_msg_encoder(struct zebra_dplane_ctx *ctx, void *buf,
				       size_t buflen);

extern int netlink_neigh_change(struct nlmsghdr *h);

struct nl_batch;
extern enum netlink_msg_status
netlink_put_route_update_msg(struct nl_batch *bth,
			     struct zebra_dplane_ctx *ctx);
extern enum netlink_msg_status
netlink_put_nexthop_update_msg(struct nl_batch *bth,
			       struct zebra_dplane_ctx *ctx);
extern enum netlink_msg_status
netlink_put_mac_update_msg(struct nl_batch *bth, struct zebra_dplane_ctx *ctx);
extern enum netlink_msg_status netlink_put_nh_fdb_update_msg(struct nl_batch *bth,
							     struct zebra_dplane_ctx *ctx);
extern enum netlink_msg_status netlink_put_neigh_update_msg(struct nl_batch *bth,
							    struct zebra_dplane_ctx *ctx);
extern enum netlink_msg_status
netlink_put_lsp_update_msg(struct nl_batch *bth, struct zebra_dplane_ctx *ctx);
extern enum netlink_msg_status
netlink_put_pw_update_msg(struct nl_batch *bth, struct zebra_dplane_ctx *ctx);

#ifdef NETLINK_DEBUG
const char *nlmsg_type2str(uint16_t type);
const char *af_type2str(int type);
const char *ifi_type2str(int type);
const char *rta_type2str(int type);
const char *rtm_type2str(int type);
const char *ifla_pdr_type2str(int type);
const char *ifla_info_type2str(int type);
const char *rtm_protocol2str(int type);
const char *rtm_scope2str(int type);
const char *rtm_rta2str(int type);
const char *neigh_rta2str(int type);
const char *ifa_rta2str(int type);
const char *nhm_rta2str(int type);
const char *frh_rta2str(int type);
const char *frh_action2str(uint8_t action);
const char *nlmsg_flags2str(uint16_t flags, char *buf, size_t buflen);
const char *if_flags2str(uint32_t flags, char *buf, size_t buflen);
const char *rtm_flags2str(uint32_t flags, char *buf, size_t buflen);
const char *neigh_state2str(uint32_t flags, char *buf, size_t buflen);
const char *neigh_flags2str(uint32_t flags, char *buf, size_t buflen);
const char *ifa_flags2str(uint32_t flags, char *buf, size_t buflen);
const char *nh_flags2str(uint32_t flags, char *buf, size_t buflen);

void nl_dump(const struct nlsock *nl, void *msg, size_t msglen);

extern int zebra2proto(int proto);

#endif /* NETLINK_DEBUG */

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_RT_NETLINK_H */
