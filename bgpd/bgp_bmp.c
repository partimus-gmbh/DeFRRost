// SPDX-License-Identifier: GPL-2.0-or-later
/* BMP support.
 * Copyright (C) 2018 Yasuhiro Ohara
 * Copyright (C) 2019 David Lamparter for NetDEF, Inc.
 */

#include <zebra.h>

#include "log.h"
#include "stream.h"
#include "sockopt.h"
#include "command.h"
#include "prefix.h"
#include "frrevent.h"
#include "linklist.h"
#include "queue.h"
#include "pullwr.h"
#include "memory.h"
#include "network.h"
#include "filter.h"
#include "lib_errors.h"
#include "stream.h"
#include "libfrr.h"
#include "lib/version.h"
#include "jhash.h"
#include "termtable.h"

#include "bgpd/bgp_table.h"
#include "bgpd/bgpd.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_nht.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_dump.h"
#include "bgpd/bgp_errors.h"
#include "bgpd/bgp_packet.h"
#include "bgpd/bgp_bmp.h"
#include "bgpd/bgp_fsm.h"
#include "bgpd/bgp_updgrp.h"
#include "bgpd/bgp_vty.h"
#include "bgpd/bgp_trace.h"
#include "bgpd/bgp_network.h"
#include "bgpd/bgp_label.h"
#include "bgpd/bgp_open.h"
#include "bgpd/bgp_aspath.h"
#include "bgpd/bgp_model.h"

extern struct zebra_privs_t bgpd_privs;

static void bmp_close(struct bmp *bmp);
static struct bmp_bgp *bmp_bgp_find(struct bgp *bgp);
static void bmp_sync_requests_prune(struct bmp_targets *bt, afi_t afi, safi_t safi);
static struct bmp_bgp_peer *bmp_bgp_peer_find(struct peer *peer);
static struct bmp_bgp_peer *bmp_bgp_peer_get(struct peer *peer);
static bool bmp_bgp_peer_addr_in_use(struct peer *peer);
static void bmp_active_disconnected(struct bmp_active *ba);
static int bmp_route_update_bgpbmp(struct bmp_targets *bt, afi_t afi, safi_t safi,
				   struct bgp_dest *bn, struct bgp_path_info *old_route,
				   struct bgp_path_info *new_route);
static void bmp_send_all_bgp(struct peer *peer, bool down);
static struct bmp_imported_bgp *bmp_imported_bgp_find(struct bmp_targets *bt, char *name);
static bool bmp_bgp_deleted(struct bgp *bgp);
static bool bmp_targets_monitors(struct bmp_targets *bt, struct bgp *bgp);
static struct bgp *bmp_imported_bgp_instance(const struct bmp_imported_bgp *bib);
static void bmp_stats_per_instance(struct bgp *bgp, struct bmp_targets *bt);
static void bmp_bgp_peer_vrf(struct bmp_bgp_peer *bbpeer, struct bgp *bgp);

DEFINE_MGROUP(BMP, "BMP (BGP Monitoring Protocol)");

DEFINE_MTYPE_STATIC(BMP, BMP_CONN,	"BMP connection state");
DEFINE_MTYPE_STATIC(BMP, BMP_TARGETS,	"BMP targets");
DEFINE_MTYPE_STATIC(BMP, BMP_TARGETSNAME, "BMP targets name");
DEFINE_MTYPE_STATIC(BMP, BMP_LISTENER,	"BMP listener");
DEFINE_MTYPE_STATIC(BMP, BMP_ACTIVE,	"BMP active connection config");
DEFINE_MTYPE_STATIC(BMP, BMP_ACLNAME,	"BMP access-list name");
DEFINE_MTYPE_STATIC(BMP, BMP_INITIATION, "BMP initiation information");
DEFINE_MTYPE_STATIC(BMP, BMP_QUEUE,	"BMP update queue item");
DEFINE_MTYPE_STATIC(BMP, BMP,		"BMP instance state");
DEFINE_MTYPE_STATIC(BMP, BMP_MIRRORQ,	"BMP route mirroring buffer");
DEFINE_MTYPE_STATIC(BMP, BMP_PEER,	"BMP per BGP peer data");
DEFINE_MTYPE_STATIC(BMP, BMP_OPEN,	"BMP stored BGP OPEN message");
DEFINE_MTYPE_STATIC(BMP, BMP_IMPORTED_BGP, "BMP imported BGP instance");

DEFINE_QOBJ_TYPE(bmp_targets);

static int bmp_bgp_cmp(const struct bmp_bgp *a, const struct bmp_bgp *b)
{
	if (a->bgp < b->bgp)
		return -1;
	if (a->bgp > b->bgp)
		return 1;
	return 0;
}

static uint32_t bmp_bgp_hash(const struct bmp_bgp *e)
{
	return jhash(&e->bgp, sizeof(e->bgp), 0x55aa5a5a);
}

DECLARE_HASH(bmp_bgph, struct bmp_bgp, bbi, bmp_bgp_cmp, bmp_bgp_hash);

struct bmp_bgph_head bmp_bgph;

static int bmp_bgp_peer_cmp(const struct bmp_bgp_peer *a,
		const struct bmp_bgp_peer *b)
{
	if (a->vrf_id < b->vrf_id)
		return -1;
	if (a->vrf_id > b->vrf_id)
		return 1;

	return sockunion_cmp(&a->remote, &b->remote);
}

static uint32_t bmp_bgp_peer_hash(const struct bmp_bgp_peer *e)
{
	return jhash_1word(sockunion_hash(&e->remote), e->vrf_id);
}

DECLARE_HASH(bmp_peerh, struct bmp_bgp_peer, bpi,
		bmp_bgp_peer_cmp, bmp_bgp_peer_hash);

struct bmp_peerh_head bmp_peerh;

/* listener management */

static int bmp_listener_cmp(const struct bmp_listener *a,
		const struct bmp_listener *b)
{
	int c;

	c = sockunion_cmp(&a->addr, &b->addr);
	if (c)
		return c;
	if (a->port < b->port)
		return -1;
	if (a->port > b->port)
		return 1;
	return 0;
}

DECLARE_SORTLIST_UNIQ(bmp_listeners, struct bmp_listener, bli,
		      bmp_listener_cmp);

static void bmp_listener_stop(struct bmp_listener *bl);

/* The one teardown of a listener: its socket and accept event go with it. */
static void bmp_listener_put(struct bmp_listener *bl)
{
	bmp_listener_stop(bl);
	bmp_listeners_del(&bl->targets->listeners, bl);
	XFREE(MTYPE_BMP_LISTENER, bl);
}

static int bmp_targets_cmp(const struct bmp_targets *a,
			   const struct bmp_targets *b)
{
	return strcmp(a->name, b->name);
}

DECLARE_SORTLIST_UNIQ(bmp_targets, struct bmp_targets, bti, bmp_targets_cmp);

/* An order: the default instance (no name) first, then the names. */
static int bmp_imported_bgps_cmp(const struct bmp_imported_bgp *a, const struct bmp_imported_bgp *b)
{
	if (a->name == NULL || b->name == NULL)
		return (a->name != NULL) - (b->name != NULL);
	return strcmp(a->name, b->name);
}

DECLARE_SORTLIST_UNIQ(bmp_imported_bgps, struct bmp_imported_bgp, bib, bmp_imported_bgps_cmp);

DECLARE_LIST(bmp_session, struct bmp, bsi);

static int bmp_rbtree_cmp(const struct bmp_queue_entry *a,
			  const struct bmp_queue_entry *b)
{
	int ret;
	if (a->afi == AFI_L2VPN && a->safi == SAFI_EVPN && b->afi == AFI_L2VPN
	    && b->safi == SAFI_EVPN) {
		ret = prefix_cmp(&a->rd, &b->rd);
		if (ret)
			return ret;
	} else if (a->afi == AFI_L2VPN && a->safi == SAFI_EVPN)
		return 1;
	else if (b->afi == AFI_L2VPN && b->safi == SAFI_EVPN)
		return -1;

	if (a->afi == b->afi && a->safi == SAFI_MPLS_VPN &&
	    b->safi == SAFI_MPLS_VPN) {
		ret = prefix_cmp(&a->rd, &b->rd);
		if (ret)
			return ret;
	} else if (a->safi == SAFI_MPLS_VPN)
		return 1;
	else if (b->safi == SAFI_MPLS_VPN)
		return -1;

	ret = prefix_cmp(&a->p, &b->p);
	if (ret)
		return ret;
	ret = numcmp(a->peerid, b->peerid);
	if (ret)
		return ret;
	ret = numcmp(a->afi, b->afi);
	if (ret)
		return ret;
	return numcmp(a->safi, b->safi);
}

DECLARE_RBTREE_UNIQ(bmp_rbtree, struct bmp_queue_entry, bhi, bmp_rbtree_cmp);

/* the fan-out queue's item is the entry's first member */
_Static_assert(offsetof(struct bmp_queue_entry, fqi_entry) == 0,
	       "struct bmp_fanq_item first in struct bmp_queue_entry");

static inline struct bmp_queue_entry *bmp_queue_entry_of(struct bmp_fanq_item *item)
{
	return (struct bmp_queue_entry *)item;
}

static inline struct bmp_fanq_item *bmp_queue_entry_item(struct bmp_queue_entry *bqe)
{
	return (struct bmp_fanq_item *)bqe;
}

/* q->arg is the queue's lookup tree */
static void bmp_queue_entry_unlinked(struct bmp_fanq *q, struct bmp_fanq_item *item)
{
	bmp_rbtree_del(q->arg, bmp_queue_entry_of(item));
}

static void bmp_queue_entry_free(struct bmp_fanq *q, struct bmp_fanq_item *item)
{
	struct bmp_queue_entry *bqe = bmp_queue_entry_of(item);

	XFREE(MTYPE_BMP_QUEUE, bqe);
}

static const struct bmp_fanq_ops bmp_queue_ops = {
	.unlinked = bmp_queue_entry_unlinked,
	.free = bmp_queue_entry_free,
};

static int bmp_active_cmp(const struct bmp_active *a,
		const struct bmp_active *b)
{
	int c;

	c = strcmp(a->hostname, b->hostname);
	if (c)
		return c;
	if (a->port < b->port)
		return -1;
	if (a->port > b->port)
		return 1;
	return 0;
}

DECLARE_SORTLIST_UNIQ(bmp_actives, struct bmp_active, bai, bmp_active_cmp);

static struct bmp *bmp_new(struct bmp_targets *bt, int bmp_sock)
{
	struct bmp *new = XCALLOC(MTYPE_BMP_CONN, sizeof(struct bmp));
	afi_t afi;
	safi_t safi;

	monotime(&new->t_up);
	new->targets = bt;
	new->socket = bmp_sock;
	new->syncafi = AFI_MAX;
	new->sync_bgp = NULL;

	FOREACH_AFI_SAFI (afi, safi) {
		new->afistate[afi][safi] = bt->afimon[afi][safi]
			? BMP_AFI_NEEDSYNC : BMP_AFI_INACTIVE;
	}

	bmp_session_add_tail(&bt->sessions, new);
	bmp_fanq_cursor_attach(&bt->updlist, &new->queuepos);
	bmp_fanq_cursor_attach(&bt->locupdlist, &new->locrib_queuepos);
	bmp_fanq_cursor_attach(&bt->mirrorq, &new->mirrorpos);
	return new;
}

static void bmp_free(struct bmp *bmp)
{
	struct bmp_targets *bt = bmp->targets;
	afi_t afi;
	safi_t safi;

	bmp_session_del(&bt->sessions, bmp);
	XFREE(MTYPE_BMP_CONN, bmp);

	/* the walks it had still to make are not made */
	FOREACH_AFI_SAFI (afi, safi)
		bmp_sync_requests_prune(bt, afi, safi);
}

#define BMP_PEER_TYPE_GLOBAL_INSTANCE 0
#define BMP_PEER_TYPE_RD_INSTANCE 1
#define BMP_PEER_TYPE_LOCAL_INSTANCE 2
#define BMP_PEER_TYPE_LOC_RIB_INSTANCE 3

/* determine the peer type for per-peer headers from a vrf_id
 * for non loc-rib peer type only
 */
static inline int bmp_get_peer_type_vrf(vrf_id_t vrf_id)
{
	switch (vrf_id) {
	case VRF_DEFAULT:
		return BMP_PEER_TYPE_GLOBAL_INSTANCE;
	case VRF_UNKNOWN:
		/* when the VRF is unknown consider it a local instance */
		return BMP_PEER_TYPE_LOCAL_INSTANCE;
	default:
		return BMP_PEER_TYPE_RD_INSTANCE;
	}
}

/* determine the peer type for per-peer headers from a struct peer
 * provide a bgp->peer_self for loc-rib
 */
static inline int bmp_get_peer_type(struct peer *peer)
{
	if (peer->bgp->peer_self == peer)
		return BMP_PEER_TYPE_LOC_RIB_INSTANCE;

	return bmp_get_peer_type_vrf(peer->bgp->vrf_id);
}

static inline int bmp_get_peer_distinguisher(struct bgp *bgp, afi_t afi, uint8_t peer_type,
					     uint64_t *result_ref)
{
	/* use RD if set in VRF config */
	struct prefix_rd *prd;

	/* sending vrf_id or rd could be turned into an option at some point */
	if (peer_type == BMP_PEER_TYPE_LOCAL_INSTANCE || bgp->vrf_id == VRF_UNKNOWN)
		return 1;

	/* vrf default => ok, distinguisher 0 */
	if (bgp->inst_type == VRF_DEFAULT)
		return (*result_ref = 0);

	prd = &bgp->vpn_policy[AFI_IP].tovpn_rd;
	if ((afi == AFI_IP || afi == AFI_UNSPEC) &&
	    CHECK_FLAG(bgp->vpn_policy[AFI_IP].flags, BGP_VPN_POLICY_TOVPN_RD_SET)) {
		memcpy(result_ref, prd->val, sizeof(prd->val));
		return 0;
	}

	prd = &bgp->vpn_policy[AFI_IP6].tovpn_rd;
	if ((afi == AFI_IP6 || afi == AFI_UNSPEC) &&
	    CHECK_FLAG(bgp->vpn_policy[AFI_IP6].flags, BGP_VPN_POLICY_TOVPN_RD_SET)) {
		memcpy(result_ref, prd->val, sizeof(prd->val));
		return 0;
	}

	/* use VRF id converted to ::vrf_id 64bits format */
	*result_ref = ((uint64_t)htonl(bgp->vrf_id)) << 32;
	return 0;
}

static void bmp_common_hdr(struct stream *s, uint8_t ver, uint8_t type)
{
	stream_putc(s, ver);
	stream_putl(s, 0); /* dummy message length. will be set later. */
	stream_putc(s, type);
}

static void bmp_per_peer_hdr(struct stream *s, struct bgp *bgp,
			     struct peer *peer, uint8_t flags,
			     uint8_t peer_type_flag,
			     uint64_t peer_distinguisher,
			     const struct timeval *tv)
{
#define BMP_PEER_FLAG_V (1 << 7)
#define BMP_PEER_FLAG_L (1 << 6)
#define BMP_PEER_FLAG_A (1 << 5)

	bool is_locrib = peer_type_flag == BMP_PEER_TYPE_LOC_RIB_INSTANCE;

	/* Peer Type */
	stream_putc(s, peer_type_flag);

	/* Peer Flags */
	if (!is_locrib && peer->connection->su.sa.sa_family == AF_INET6)
		SET_FLAG(flags, BMP_PEER_FLAG_V);
	else
		UNSET_FLAG(flags, BMP_PEER_FLAG_V);
	stream_putc(s, flags);

	/* Peer Distinguisher */
	stream_put(s, (uint8_t *)&peer_distinguisher, 8);

	/* Peer Address */
	/* Set to 0 if it's a LOC-RIB INSTANCE (RFC 9069) or if it's not an
	 * IPv4/6 address
	 */
	if (is_locrib || (peer->connection->su.sa.sa_family != AF_INET6 &&
			  peer->connection->su.sa.sa_family != AF_INET)) {
		stream_putl(s, 0);
		stream_putl(s, 0);
		stream_putl(s, 0);
		stream_putl(s, 0);
	} else if (peer->connection->su.sa.sa_family == AF_INET6)
		stream_put(s, &peer->connection->su.sin6.sin6_addr, IPV6_MAX_BYTELEN);
	else if (peer->connection->su.sa.sa_family == AF_INET) {
		stream_putl(s, 0);
		stream_putl(s, 0);
		stream_putl(s, 0);
		stream_put_in_addr(s, &peer->connection->su.sin.sin_addr);
	}

	/* Peer AS */
	/* set peer ASN but for LOC-RIB INSTANCE (RFC 9069) put the local bgp
	 * ASN
	 */
	as_t asn = !is_locrib ? peer->as : bgp->as;

	stream_putl(s, asn);

	/* Peer BGP ID */
	/* set router-id but for LOC-RIB INSTANCE (RFC 9069) put the instance
	 * router-id
	 */
	struct in_addr *bgp_id =
		!is_locrib ? &peer->remote_id : &bgp->router_id;

	stream_put_in_addr(s, bgp_id);

	/* Timestamp */
	if (tv) {
		stream_putl(s, tv->tv_sec);
		stream_putl(s, tv->tv_usec);
	} else {
		stream_putl(s, 0);
		stream_putl(s, 0);
	}
}

#define BMP_INIT_INFO_TYPE_SYSDESCR 1
#define BMP_INIT_INFO_TYPE_SYSNAME  2
/* RFC 1213: sysDescr and sysName are DisplayString (SIZE (0..255)) */
#define BMP_INIT_INFO_SYS_MAX_LEN 255

static void bmp_put_info_tlv(struct stream *s, uint16_t type,
		const char *string)
{
	int len = strlen (string);

	if ((type == BMP_INIT_INFO_TYPE_SYSDESCR || type == BMP_INIT_INFO_TYPE_SYSNAME) &&
	    len > BMP_INIT_INFO_SYS_MAX_LEN)
		len = BMP_INIT_INFO_SYS_MAX_LEN;
	stream_putw(s, type);
	stream_putw(s, len);
	stream_put(s, string, len);
}

/* put the vrf table name of the bgp instance bmp is bound to in a tlv on the
 * stream
 */
static void bmp_put_vrftablename_info_tlv(struct stream *s, struct peer *peer)
{
	const char *vrftablename = "global";
	struct vrf *vrf;

#define BMP_INFO_TYPE_VRFTABLENAME 3

	if (peer->bgp->inst_type != BGP_INSTANCE_TYPE_DEFAULT) {
		vrf = vrf_lookup_by_id(peer->bgp->vrf_id);
		vrftablename = vrf ? vrf->name : NULL;
	}

	if (vrftablename != NULL)
		bmp_put_info_tlv(s, BMP_INFO_TYPE_VRFTABLENAME, vrftablename);
}

static int bmp_send_initiation(struct bmp *bmp)
{
	struct bmp_targets *bt = bmp->targets;
	int len;
	struct stream *s = stream_new(BGP_MAX_PACKET_SIZE);

	bmp_common_hdr(s, BMP_VERSION_3, BMP_TYPE_INITIATION);

	bmp_put_info_tlv(s, BMP_INIT_INFO_TYPE_SYSDESCR,
			 bt->sysdescr ? bt->sysdescr : FRR_FULL_NAME " " FRR_VER_SHORT);
	bmp_put_info_tlv(s, BMP_INIT_INFO_TYPE_SYSNAME,
			 bt->sysname ? bt->sysname : cmd_hostname_get());

	len = stream_get_endp(s);
	stream_putl_at(s, BMP_LENGTH_POS, len); /* message length is set. */

	pullwr_write_stream(bmp->pullwr, s);
	stream_free(s);
	return 0;
}

static void bmp_notify_put(struct stream *s, struct bgp_notify *nfy)
{
	size_t len_pos;
	uint8_t marker[16] = {
		0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff,
	};

	stream_put(s, marker, sizeof(marker));
	len_pos = stream_get_endp(s);
	stream_putw(s, 0);
	stream_putc(s, BGP_MSG_NOTIFY);
	stream_putc(s, nfy->code);
	stream_putc(s, nfy->subcode);
	stream_put(s, nfy->data, nfy->length);

	stream_putw_at(s, len_pos, stream_get_endp(s) - len_pos
			+ sizeof(marker));
}

static struct bmp_saved_open *bmp_open_slot(struct bmp_saved_open *opens,
					    enum connection_direction dir)
{
	switch (dir) {
	case UNKNOWN:
	case CONNECTION_INCOMING:
	case CONNECTION_OUTGOING:
		return &opens[dir];
	case ESTABLISHED:
		assert(!"DEV ESCAPE: Established should not be used as a direction to store an open message");
		return NULL;
	}

	assert(!"DEV ESCAPE: Unknown connection direction received");
	return NULL;
}

static void bmp_open_clear(struct bmp_saved_open *msg)
{
	if (!msg)
		return;

	XFREE(MTYPE_BMP_OPEN, msg->data);
	msg->len = 0;
}

static void bmp_open_save(struct bmp_saved_open *msg, struct stream *packet, size_t size)
{
	bmp_open_clear(msg);
	msg->len = size;
	msg->data = XMALLOC(MTYPE_BMP_OPEN, size);
	memcpy(msg->data, packet->data, size);
}

static void bmp_bgp_peer_clear_opens(struct bmp_bgp_peer *bbpeer)
{
	int i;

	for (i = 0; i < BMP_PEER_OPEN_MAX; i++) {
		bmp_open_clear(&bbpeer->open_rx[i]);
		bmp_open_clear(&bbpeer->open_tx[i]);
	}
	bbpeer->established_dir = UNKNOWN;
}

/*
 * Drop the OPENs for the session that just went down. Another direction may
 * already hold OPENs for a connection that is still coming up.
 */
static void bmp_bgp_peer_clear_established(struct bmp_bgp_peer *bbpeer)
{
	enum connection_direction dir = bbpeer->established_dir;

	bmp_open_clear(bmp_open_slot(bbpeer->open_rx, dir));
	bmp_open_clear(bmp_open_slot(bbpeer->open_tx, dir));
	bbpeer->established_dir = UNKNOWN;
}

static void bmp_open_save_dir(struct bmp_saved_open *opens, struct peer *peer,
			      struct peer_connection *connection, struct stream *packet,
			      size_t size, const char *which)
{
	struct bmp_saved_open *msg = bmp_open_slot(opens, connection->dir);

	if (!msg) {
		zlog_warn("bmp: not saving %s OPEN for peer %s (%s)", which, peer->host,
			  bgp_peer_get_connection_direction_string(connection));
		return;
	}

	bmp_open_save(msg, packet, size);
}

/*
 * Direction whose saved OPENs belong in a Peer Up for this peer.
 * Loc-RIB uses the unknown slot. A session that is already Established
 * reports ESTABLISHED, so use the direction recorded when it came up.
 */
static enum connection_direction bmp_peer_open_dir(struct peer *peer, bool is_locrib,
						   struct bmp_bgp_peer *bbpeer)
{
	enum connection_direction dir;

	if (is_locrib)
		return UNKNOWN;

	dir = bgp_peer_get_connection_direction(peer->connection);
	if (dir == ESTABLISHED && bbpeer)
		return bbpeer->established_dir;
	if (dir == ESTABLISHED)
		return UNKNOWN;

	return dir;
}

/*
 * The event a Peer Down of a neighbor reports. Written when bgpd took the
 * session down, it reports that change of state: the reason of the peer's
 * last reset, at the time of its last change of state. Written by BMP for a
 * neighbor whose session is still up, because the collector gets nothing
 * more of it, it reports the end of monitoring (RFC 7854 section 4.9,
 * reason 5) at the time it is written.
 */
enum bmp_down_event {
	BMP_DOWN_PEER_RESET,
	BMP_DOWN_MONITORING_ENDS,
};

/* send peer up/down for peer based on down boolean value, a down for the
 * event given; returns the message to send or NULL if the
 * peer_distinguisher is not available
 */
static struct stream *bmp_peerstate_event(struct peer *peer, bool down, enum bmp_down_event event)
{
	struct stream *s;
	size_t len;
	struct timeval uptime, uptime_real;
	struct timeval *uptime_tv = NULL;
	uint8_t peer_type;
	bool is_locrib = false;
	uint64_t peer_distinguisher = 0;

	/* peer->uptime is monotonic and is 0 when the session has never
	 * established; converting 0 to realtime would yield the machine's
	 * boot time.  RFC 7854 says a zero timestamp means the time is
	 * unavailable, which bmp_per_peer_hdr emits for a NULL timeval.
	 */
	if (down && event == BMP_DOWN_MONITORING_ENDS) {
		monotime(&uptime);
		monotime_to_realtime(&uptime, &uptime_real);
		uptime_tv = &uptime_real;
	} else if (peer->uptime) {
		uptime.tv_sec = peer->uptime;
		uptime.tv_usec = 0;
		monotime_to_realtime(&uptime, &uptime_real);
		uptime_tv = &uptime_real;
	}

	peer_type = bmp_get_peer_type(peer);
	if (peer_type == BMP_PEER_TYPE_LOC_RIB_INSTANCE)
		is_locrib = true;

	if (bmp_get_peer_distinguisher(peer->bgp, AFI_UNSPEC, peer_type, &peer_distinguisher)) {
		zlog_warn("skipping bmp message for peer %s: can't get peer distinguisher",
			  peer->host);
		return NULL;
	}

#define BGP_BMP_MAX_PACKET_SIZE	1024
#define BMP_PEERUP_INFO_TYPE_STRING 0
	s = stream_new(BGP_MAX_PACKET_SIZE);

	if ((peer_established(peer->connection) || is_locrib) && !down) {
		struct bmp_bgp_peer *bbpeer;

		bmp_common_hdr(s, BMP_VERSION_3,
				BMP_TYPE_PEER_UP_NOTIFICATION);
		bmp_per_peer_hdr(s, peer->bgp, peer, 0, peer_type, peer_distinguisher, uptime_tv);

		/* Local Address (16 bytes) */
		if (is_locrib)
			stream_put(s, 0, 16);
		else if (peer->connection->su_local->sa.sa_family == AF_INET6)
			stream_put(s, &peer->connection->su_local->sin6.sin6_addr, 16);
		else if (peer->connection->su_local->sa.sa_family == AF_INET) {
			stream_putl(s, 0);
			stream_putl(s, 0);
			stream_putl(s, 0);
			stream_put_in_addr(s, &peer->connection->su_local->sin.sin_addr);
		}

		/* Local Port, Remote Port */
		if (!peer->connection->su_local || is_locrib)
			stream_putw(s, 0);
		else if (peer->connection->su_local->sa.sa_family == AF_INET6)
			stream_putw(s, htons(peer->connection->su_local->sin6.sin6_port));
		else if (peer->connection->su_local->sa.sa_family == AF_INET)
			stream_putw(s, htons(peer->connection->su_local->sin.sin_port));

		if (!peer->connection->su_remote || is_locrib)
			stream_putw(s, 0);
		else if (peer->connection->su_remote->sa.sa_family == AF_INET6)
			stream_putw(s, htons(peer->connection->su_remote->sin6.sin6_port));
		else if (peer->connection->su_remote->sa.sa_family == AF_INET)
			stream_putw(s, htons(peer->connection->su_remote->sin.sin_port));

		/* TODO craft message with fields & capabilities for loc-rib */
		static const uint8_t dummy_open[] = {
			0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
			0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
			0x00, 0x13, 0x01,
		};

		enum connection_direction dir;
		struct bmp_saved_open *tx = NULL, *rx = NULL;

		bbpeer = bmp_bgp_peer_find(peer);
		if (is_locrib && bbpeer && bbpeer->open_tx[UNKNOWN].data) {
			/* update bgp id each time peer up LOC-RIB message is to be sent */
			bmp_bgp_peer_vrf(bbpeer, peer->bgp);
		}

		dir = bmp_peer_open_dir(peer, is_locrib, bbpeer);
		if (bbpeer) {
			tx = bmp_open_slot(bbpeer->open_tx, dir);
			rx = bmp_open_slot(bbpeer->open_rx, dir);
		}

		if (tx && tx->data)
			stream_put(s, tx->data, tx->len);
		else {
			stream_put(s, dummy_open, sizeof(dummy_open));
			zlog_warn("bmp: missing TX OPEN message for peer %s", peer->host);
		}
		if (rx && rx->data)
			stream_put(s, rx->data, rx->len);
		else {
			stream_put(s, dummy_open, sizeof(dummy_open));
			zlog_warn("bmp: missing RX OPEN message for peer %s", peer->host);
		}

		if (peer->desc)
			bmp_put_info_tlv(s, BMP_PEERUP_INFO_TYPE_STRING,
					 peer->desc);
	} else {
		uint8_t type;
		size_t type_pos;

		bmp_common_hdr(s, BMP_VERSION_3,
				BMP_TYPE_PEER_DOWN_NOTIFICATION);
		bmp_per_peer_hdr(s, peer->bgp, peer, 0, peer_type, peer_distinguisher, uptime_tv);

		type_pos = stream_get_endp(s);
		stream_putc(s, 0);	/* placeholder for down reason */

		if (is_locrib) {
			type = BMP_PEERDOWN_LOCAL_TLV;
		} else if (event == BMP_DOWN_MONITORING_ENDS) {
			type = BMP_PEERDOWN_ENDMONITOR;
		} else {
			switch (peer->last_reset) {
			case PEER_DOWN_NOTIFY_RECEIVED:
				type = BMP_PEERDOWN_REMOTE_NOTIFY;
				bmp_notify_put(s, &peer->notify);
				break;
			case PEER_DOWN_CLOSE_SESSION:
				type = BMP_PEERDOWN_REMOTE_CLOSE;
				break;
			case PEER_DOWN_WAITING_NHT:
				type = BMP_PEERDOWN_LOCAL_FSM;
				stream_putw(s, BGP_FSM_TcpConnectionFails);
				break;
			/*
			 * TODO: Map remaining PEER_DOWN_* reasons to RFC event
			 * codes.
			 * TODO: Implement BMP_PEERDOWN_LOCAL_NOTIFY.
			 *
			 * See RFC7854 ss. 4.9
			 */
			default:
				type = BMP_PEERDOWN_LOCAL_FSM;
				stream_putw(s, BMP_PEER_DOWN_NO_RELEVANT_EVENT_CODE);
				break;
			}
		}
		stream_putc_at(s, type_pos, type);
	}

	if (is_locrib)
		bmp_put_vrftablename_info_tlv(s, peer);

	len = stream_get_endp(s);
	stream_putl_at(s, BMP_LENGTH_POS, len); /* message length is set. */
	return s;
}

static struct stream *bmp_peerstate(struct peer *peer, bool down)
{
	return bmp_peerstate_event(peer, down, BMP_DOWN_PEER_RESET);
}

static int bmp_send_peerup_per_instance(struct bmp *bmp, struct bgp *bgp)
{
	struct peer *peer;
	struct listnode *node;
	struct stream *s;

	/* Walk down all peers */
	for (ALL_LIST_ELEMENTS_RO(bgp->peer, node, peer)) {
		s = bmp_peerstate(peer, false);
		if (s) {
			pullwr_write_stream(bmp->pullwr, s);
			stream_free(s);
		}
	}
	return 0;
}

static int bmp_send_peerup(struct bmp *bmp)
{
	struct bmp_imported_bgp *bib;
	struct bgp *bgp;

	bmp_send_peerup_per_instance(bmp, bmp->targets->bgp);
	frr_each (bmp_imported_bgps, &bmp->targets->imported_bgps, bib) {
		bgp = bmp_imported_bgp_instance(bib);
		if (bgp)
			bmp_send_peerup_per_instance(bmp, bgp);
	}

	return 0;
}

static void bmp_send_peerup_vrf_per_instance(struct bmp *bmp, enum bmp_vrf_state *vrf_state,
					     struct bgp *bgp)
{
	struct stream *s;

	/* send unconditionally because state may has been set before the
	 * session was up. and in this case the peer up has not been sent.
	 */
	bmp_bgp_update_vrf_status(vrf_state, bgp, vrf_state_unknown);

	s = bmp_peerstate(bgp->peer_self, *vrf_state == vrf_state_down);
	if (s) {
		pullwr_write_stream(bmp->pullwr, s);
		stream_free(s);
	}
}

static int bmp_send_peerup_vrf(struct bmp *bmp)
{
	struct bgp *bgp;
	struct bmp_imported_bgp *bib;
	struct bmp_bgp *bmpbgp = bmp->targets->bmpbgp;
	struct bmp_targets *bt;

	bmp_send_peerup_vrf_per_instance(bmp, &bmpbgp->vrf_state, bmpbgp->bgp);

	frr_each (bmp_targets, &bmpbgp->targets, bt) {
		frr_each (bmp_imported_bgps, &bt->imported_bgps, bib) {
			bgp = bmp_imported_bgp_instance(bib);
			if (!bgp)
				continue;
			bmp_send_peerup_vrf_per_instance(bmp, &bib->vrf_state, bgp);
		}
	}
	return 0;
}

static void bmp_send_bt(struct bmp_targets *bt, struct stream *s)
{
	struct bmp *bmp;

	frr_each (bmp_session, &bt->sessions, bmp)
		pullwr_write_stream(bmp->pullwr, s);
}

static void bmp_send_bt_safe(struct bmp_targets *bt, struct stream *s)
{
	if (!s)
		return;

	bmp_send_bt(bt, s);

	stream_free(s);
}

static void bmp_send_peerdown_vrf_per_instance(struct bmp_targets *bt, struct bgp *bgp)
{
	struct stream *s;

	s = bmp_peerstate(bgp->peer_self, true);
	if (!s)
		return;
	bmp_send_bt(bt, s);
	stream_free(s);
}

/* send a stream to all bmp sessions configured in a bgp instance */
/* XXX: kludge - filling the pullwr's buffer */
static void bmp_send_all(struct bmp_bgp *bmpbgp, struct stream *s)
{
	struct bmp_targets *bt;

	if (!s)
		return;

	frr_each(bmp_targets, &bmpbgp->targets, bt)
		bmp_send_bt(bt, s);

	stream_free(s);
}

static void bmp_send_all_safe(struct bmp_bgp *bmpbgp, struct stream *s)
{
	if (!s)
		return;

	if (!bmpbgp) {
		stream_free(s);
		return;
	}

	bmp_send_all(bmpbgp, s);
}

/*
 * Route Mirroring
 */

#define BMP_MIRROR_TLV_TYPE_BGP_MESSAGE 0
#define BMP_MIRROR_TLV_TYPE_INFO        1

#define BMP_MIRROR_INFO_CODE_ERRORPDU   0
#define BMP_MIRROR_INFO_CODE_LOSTMSGS   1

_Static_assert(offsetof(struct bmp_mirrorq, fqi_entry) == 0,
	       "struct bmp_fanq_item first in struct bmp_mirrorq");

static inline struct bmp_mirrorq *bmp_mirrorq_of(struct bmp_fanq_item *item)
{
	return (struct bmp_mirrorq *)item;
}

static inline struct bmp_fanq_item *bmp_mirrorq_item(struct bmp_mirrorq *bmq)
{
	return (struct bmp_fanq_item *)bmq;
}

static void bmp_mirrorq_free(struct bmp_fanq *q, struct bmp_fanq_item *item)
{
	struct bmp_mirrorq *bmq = bmp_mirrorq_of(item);

	XFREE(MTYPE_BMP_MIRRORQ, bmq);
}

static const struct bmp_fanq_ops bmp_mirrorq_ops = {
	.free = bmp_mirrorq_free,
};

/* the session's next mirrored packet; at refcount 0 it has left the queue
 * and the caller frees it
 */
static struct bmp_mirrorq *bmp_pull_mirror(struct bmp *bmp)
{
	struct bmp_fanq_item *item = bmp_fanq_pull(&bmp->mirrorpos);

	return item ? bmp_mirrorq_of(item) : NULL;
}

/* bytes and packets in the mirror queues of the instance's targets */
static size_t bmp_mirror_qsize(struct bmp_bgp *bmpbgp)
{
	struct bmp_targets *bt;
	size_t size = 0;

	frr_each (bmp_targets, &bmpbgp->targets, bt)
		size += bmp_fanq_bytes(&bt->mirrorq);
	return size;
}

static size_t bmp_mirror_qcount(struct bmp_bgp *bmpbgp)
{
	struct bmp_targets *bt;
	size_t count = 0;

	frr_each (bmp_targets, &bmpbgp->targets, bt)
		count += bmp_fanq_count(&bt->mirrorq);
	return count;
}

static void bmp_mirror_dropped(struct bmp_fanq_cursor *cursor)
{
	struct bmp *bmp = container_of(cursor, struct bmp, mirrorpos);

	zlog_warn("bmp[%s] lost mirror messages due to buffer size limit", bmp->remote);
	bmp->mirror_lost = true;
	pullwr_bump(bmp->pullwr);
}

/*
 * Over the instance's limit, the oldest packet of all its targets' queues
 * goes, and with it the whole backlog of each session that has not read it.
 * Those sessions send Messages Lost next (bmp_wrmirror_lost()).
 */
static void bmp_mirror_cull(struct bmp_bgp *bmpbgp)
{
	while (bmp_mirror_qsize(bmpbgp) > bmpbgp->mirror_qsizelimit) {
		struct bmp_targets *bt, *oldest_bt = NULL;
		struct bmp_mirrorq *oldest = NULL;

		frr_each (bmp_targets, &bmpbgp->targets, bt) {
			struct bmp_fanq_item *first = bmp_fanq_first(&bt->mirrorq);

			if (!first)
				continue;
			if (!oldest || bmp_mirrorq_of(first)->seq < oldest->seq) {
				oldest = bmp_mirrorq_of(first);
				oldest_bt = bt;
			}
		}
		if (!oldest)
			break;

		bmp_fanq_drop_first(&oldest_bt->mirrorq, bmp_mirror_dropped);
	}
}

static int bmp_mirror_packet(struct peer_connection *connection, uint8_t type, bgp_size_t size,
			     struct stream *packet)
{
	struct peer *peer = connection->peer;
	struct bmp_bgp *bmpbgp;
	struct timeval tv;
	struct bmp_targets *bt;
	struct bmp *bmp;
	struct bgp *bgp_vrf;
	struct listnode *node;

	frrtrace(3, frr_bgp, bmp_mirror_packet, peer, type, packet);

	gettimeofday(&tv, NULL);

	if (type == BGP_MSG_OPEN) {
		struct bmp_bgp_peer *bbpeer = bmp_bgp_peer_get(peer);

		if (bbpeer)
			bmp_open_save_dir(bbpeer->open_rx, peer, connection, packet, size,
					  "received");
	}

	if (bmp_bgp_deleted(peer->bgp))
		return 0;

	/*
	 * Each mirroring target of any instance that monitors the peer's
	 * instance queues its own copy, read by all its sessions.
	 */
	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp_vrf)) {
		bool queued = false;

		bmpbgp = bmp_bgp_find(bgp_vrf);
		if (!bmpbgp)
			continue;

		frr_each (bmp_targets, &bmpbgp->targets, bt) {
			struct bmp_mirrorq *qitem;

			if (!bt->mirror || !bmp_fanq_cursor_count(&bt->mirrorq))
				continue;
			if (!bmp_targets_monitors(bt, peer->bgp))
				continue;

			qitem = XCALLOC(MTYPE_BMP_MIRRORQ, sizeof(*qitem) + size);
			qitem->seq = bmpbgp->mirror_seq++;
			qitem->peerid = peer->qobj_node.nid;
			qitem->tv = tv;
			qitem->len = size;
			qitem->size = sizeof(*qitem) + size;
			memcpy(qitem->data, packet->data, size);
			bmp_fanq_push(&bt->mirrorq, bmp_mirrorq_item(qitem));
			queued = true;

			frr_each (bmp_session, &bt->sessions, bmp)
				pullwr_bump(bmp->pullwr);
		}

		if (!queued)
			continue;

		bmp_mirror_cull(bmpbgp);

		bmpbgp->mirror_qsizemax = MAX(bmpbgp->mirror_qsizemax, bmp_mirror_qsize(bmpbgp));
	}
	return 0;
}

static void bmp_wrmirror_lost(struct bmp *bmp, struct pullwr *pullwr)
{
	struct stream *s;
	struct timeval tv;
	uint8_t peer_type_flag;
	uint64_t peer_distinguisher = 0;

	gettimeofday(&tv, NULL);

	peer_type_flag = bmp_get_peer_type_vrf(bmp->targets->bgp->vrf_id);

	if (bmp_get_peer_distinguisher(bmp->targets->bgp, AFI_UNSPEC, peer_type_flag,
				       &peer_distinguisher)) {
		zlog_warn("skipping bmp message for reason: can't get peer distinguisher");
		return;
	}

	s = stream_new(BGP_MAX_PACKET_SIZE);

	bmp_common_hdr(s, BMP_VERSION_3, BMP_TYPE_ROUTE_MIRRORING);
	bmp_per_peer_hdr(s, bmp->targets->bgp, bmp->targets->bgp->peer_self, 0, peer_type_flag,
			 peer_distinguisher, &tv);

	stream_putw(s, BMP_MIRROR_TLV_TYPE_INFO);
	stream_putw(s, 2);
	stream_putw(s, BMP_MIRROR_INFO_CODE_LOSTMSGS);
	stream_putl_at(s, BMP_LENGTH_POS, stream_get_endp(s));

	bmp->cnt_mirror_overruns++;
	pullwr_write_stream(bmp->pullwr, s);
	stream_free(s);
}

static bool bmp_wrmirror(struct bmp *bmp, struct pullwr *pullwr)
{
	struct bmp_mirrorq *bmq;
	struct peer *peer;
	uint8_t peer_type_flag;
	uint64_t peer_distinguisher = 0;

	if (bmp->mirror_lost) {
		bmp_wrmirror_lost(bmp, pullwr);
		bmp->mirror_lost = false;
		return true;
	}

	bmq = bmp_pull_mirror(bmp);
	if (!bmq)
		return false;

	peer = QOBJ_GET_TYPESAFE(bmq->peerid, peer);
	if (!peer) {
		zlog_info("bmp: skipping mirror message for deleted peer");
		goto out;
	}
	/* the target stopped monitoring the peer's instance after the packet
	 * was queued: its Peer Down is out
	 */
	if (!bmp_targets_monitors(bmp->targets, peer->bgp))
		goto out;

	peer_type_flag = bmp_get_peer_type_vrf(bmp->targets->bgp->vrf_id);

	if (bmp_get_peer_distinguisher(peer->bgp, AFI_UNSPEC, peer_type_flag, &peer_distinguisher)) {
		zlog_warn("skipping bmp message for peer %s: can't get peer distinguisher",
			  peer->host);
		goto out;
	}

	struct stream *s;
	s = stream_new(BGP_MAX_PACKET_SIZE);

	bmp_common_hdr(s, BMP_VERSION_3, BMP_TYPE_ROUTE_MIRRORING);
	bmp_per_peer_hdr(s, peer->bgp, peer, 0, peer_type_flag, peer_distinguisher, &bmq->tv);

	/* BMP Mirror TLV. */
	stream_putw(s, BMP_MIRROR_TLV_TYPE_BGP_MESSAGE);
	stream_putw(s, bmq->len);
	stream_putl_at(s, BMP_LENGTH_POS, stream_get_endp(s) + bmq->len);

	bmp->cnt_mirror++;
	pullwr_write_stream(bmp->pullwr, s);
	pullwr_write(bmp->pullwr, bmq->data, bmq->len);

	stream_free(s);

out:
	if (!bmq->refcount)
		XFREE(MTYPE_BMP_MIRRORQ, bmq);
	return true;
}

static int bmp_outgoing_packet(struct peer_connection *connection, uint8_t type, bgp_size_t size,
			       struct stream *packet)
{
	struct peer *peer = connection->peer;
	struct bmp_bgp_peer *bbpeer;

	if (type != BGP_MSG_OPEN || !peer)
		return 0;

	frrtrace(2, frr_bgp, bmp_update_saved_open, peer, packet);

	bbpeer = bmp_bgp_peer_get(peer);
	if (bbpeer)
		bmp_open_save_dir(bbpeer->open_tx, peer, connection, packet, size, "sent");
	return 0;
}

/* true if any bmp_targets performs pre-policy monitoring of the given bgp
 * instance for afi/safi, either directly or through bmp import-vrf-view.
 * "skip" excludes one bmp_targets from consideration (used while its own
 * configuration is being changed); pass NULL to consider all.
 */
static bool bmp_prepolicy_covers(struct bgp *bgp, afi_t afi, safi_t safi, struct bmp_targets *skip)
{
	struct bgp *bgp_vrf;
	struct listnode *node;
	struct bmp_bgp *bmpbgp;
	struct bmp_targets *bt;

	/* cheap early-out for the common case of no BMP configuration */
	if (!bmp_bgph_count(&bmp_bgph))
		return false;

	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp_vrf)) {
		bmpbgp = bmp_bgp_find(bgp_vrf);
		if (!bmpbgp)
			continue;
		frr_each (bmp_targets, &bmpbgp->targets, bt) {
			if (bt == skip)
				continue;
			if (!CHECK_FLAG(bt->afimon[afi][safi], BMP_MON_PREPOLICY))
				continue;
			if (bgp_vrf != bgp && !bmp_imported_bgp_find(bt, bgp->name))
				continue;
			return true;
		}
	}
	return false;
}

/* bgp_adj_in_needed hook: pre-policy monitoring reads from Adj-RIB-In, so
 * bgpd must maintain it for every peer the monitoring covers.
 */
static int bmp_adj_in_needed(struct peer *peer, afi_t afi, safi_t safi)
{
	/* the routes of the family are in its RIB */
	return bmp_prepolicy_covers(peer->bgp, afi, bgp_rib_safi(safi), NULL);
}

/* enable path: peers newly covered by pre-policy monitoring have their
 * Adj-RIB-In repopulated through a route refresh (or a session reset for
 * peers without the refresh capability), like enabling soft-reconfiguration
 * inbound does.
 */
static void bmp_adj_in_refresh_bgp(struct bgp *bgp, afi_t afi, safi_t safi)
{
	struct listnode *node;
	struct peer *peer;

	for (ALL_LIST_ELEMENTS_RO(bgp->peer, node, peer)) {
		if (peer->afc_nego[afi][safi] &&
		    !CHECK_FLAG(peer->af_flags[afi][safi], PEER_FLAG_SOFT_RECONFIG))
			peer_change_action(peer, afi, safi, peer_change_reset_in);

		/* labeled-unicast routes live in the unicast table */
		if (safi == SAFI_UNICAST && peer->afc_nego[afi][SAFI_LABELED_UNICAST] &&
		    !CHECK_FLAG(peer->af_flags[afi][SAFI_LABELED_UNICAST], PEER_FLAG_SOFT_RECONFIG))
			peer_change_action(peer, afi, SAFI_LABELED_UNICAST, peer_change_reset_in);
	}
}

/* disable path: free the Adj-RIB-In of peers no consumer needs it for */
static void bmp_adj_in_release_bgp(struct bgp *bgp, afi_t afi, safi_t safi)
{
	struct listnode *node;
	struct peer *peer;

	for (ALL_LIST_ELEMENTS_RO(bgp->peer, node, peer)) {
		/* the wire family the peer has in the RIB decides (bgp_adj_in_kept()) */
		if (bgp_adj_in_kept(peer, afi, safi))
			continue;
		bgp_clear_adj_in(peer, afi, safi);
	}
}

static void bmp_adj_in_ensure(struct bmp_targets *bt, afi_t afi, safi_t safi)
{
	struct bmp_imported_bgp *bib;
	struct bgp *bgp;

	if (bt->bgp && !bmp_prepolicy_covers(bt->bgp, afi, safi, bt))
		bmp_adj_in_refresh_bgp(bt->bgp, afi, safi);

	frr_each (bmp_imported_bgps, &bt->imported_bgps, bib) {
		bgp = bmp_imported_bgp_instance(bib);
		if (!bgp)
			continue;
		if (!bmp_prepolicy_covers(bgp, afi, safi, bt))
			bmp_adj_in_refresh_bgp(bgp, afi, safi);
	}
}

static void bmp_adj_in_release(struct bmp_targets *bt, afi_t afi, safi_t safi)
{
	struct bmp_imported_bgp *bib;
	struct bgp *bgp;

	if (bt->bgp)
		bmp_adj_in_release_bgp(bt->bgp, afi, safi);

	frr_each (bmp_imported_bgps, &bt->imported_bgps, bib) {
		bgp = bmp_imported_bgp_instance(bib);
		if (!bgp)
			continue;
		bmp_adj_in_release_bgp(bgp, afi, safi);
	}
}

static int bmp_peer_status_changed(struct peer_connection *connection)
{
	struct peer *peer = connection->peer;
	struct bmp_bgp_peer *bbpeer;
	enum connection_direction dir;

	frrtrace(1, frr_bgp, bmp_peer_status_changed, peer);

	if (connection->status == Deleted) {
		if (connection->peer != peer)
			return 0;

		bbpeer = bmp_bgp_peer_find(peer);
		/* Incoming and outgoing sockets for one neighbor share this
		 * entry. Drop it only when the last of those peers is gone.
		 */
		if (bbpeer && !bmp_bgp_peer_addr_in_use(peer)) {
			bmp_bgp_peer_clear_opens(bbpeer);
			bmp_peerh_del(&bmp_peerh, bbpeer);
			XFREE(MTYPE_BMP_PEER, bbpeer);
		}
		return 0;
	}

	/* Check if this connection just went to Established */
	if (connection->ostatus != OpenConfirm || !peer_established(connection))
		return 0;

	/* OPENs were stored under the direction of the socket that carried
	 * them. Remember which socket won so later Peer Up notifications can
	 * find them after dir becomes ESTABLISHED.
	 */
	dir = bgp_peer_get_connection_direction(connection);
	if (dir == CONNECTION_INCOMING || dir == CONNECTION_OUTGOING) {
		bbpeer = bmp_bgp_peer_get(peer);
		if (bbpeer)
			bbpeer->established_dir = dir;
	}

	bmp_send_all_bgp(peer, false);
	return 0;
}

static int bmp_peer_backward(struct peer *peer)
{
	struct bmp_bgp_peer *bbpeer;

	frrtrace(1, frr_bgp, bmp_peer_backward_transition, peer);

	bbpeer = bmp_bgp_peer_find(peer);
	if (bbpeer)
		bmp_bgp_peer_clear_established(bbpeer);

	bmp_send_all_bgp(peer, true);
	return 0;
}

/* write one EoR route monitoring message (pre-built update in s) for peer */
static void bmp_eor_write(struct bmp *bmp, struct stream *s, struct peer *peer, afi_t afi,
			  uint8_t flags, uint8_t peer_type_flag)
{
	struct bgp *bgp = peer->bgp;
	struct stream *s2;
	uint64_t peer_distinguisher = 0;

	/* skip this message if peer distinguisher is not available */
	if (bmp_get_peer_distinguisher(bgp, afi, peer_type_flag, &peer_distinguisher)) {
		zlog_warn("skipping bmp message for reason: can't get peer distinguisher");
		return;
	}

	s2 = stream_new(BGP_MAX_PACKET_SIZE);

	bmp_common_hdr(s2, BMP_VERSION_3, BMP_TYPE_ROUTE_MONITORING);

	bmp_per_peer_hdr(s2, bgp, peer, flags, peer_type_flag, peer_distinguisher, NULL);

	stream_putl_at(s2, BMP_LENGTH_POS, stream_get_endp(s) + stream_get_endp(s2));

	bmp->cnt_update++;
	pullwr_write_stream(bmp->pullwr, s2);
	pullwr_write_stream(bmp->pullwr, s);
	stream_free(s2);
}

static void bmp_eor(struct bmp *bmp, afi_t afi, safi_t safi, uint8_t flags, uint8_t peer_type_flag,
		    struct bgp *bgp)
{
	struct peer *peer;
	struct listnode *node;
	struct stream *s;
	iana_afi_t pkt_afi = IANA_AFI_IPV4;
	iana_safi_t pkt_safi = IANA_SAFI_UNICAST;

	frrtrace(5, frr_bgp, bmp_eor, afi, safi, flags, peer_type_flag, bgp);

	s = stream_new(BGP_MAX_PACKET_SIZE);

	/* Make BGP update packet. */
	bgp_packet_set_marker(s, BGP_MSG_UPDATE);

	/* Unfeasible Routes Length */
	stream_putw(s, 0);

	if (afi == AFI_IP && safi == SAFI_UNICAST) {
		/* Total Path Attribute Length */
		stream_putw(s, 0);
	} else {
		/* Convert AFI, SAFI to values for packet. */
		bgp_map_afi_safi_int2iana(afi, safi, &pkt_afi, &pkt_safi);

		/* Total Path Attribute Length */
		stream_putw(s, 6);
		stream_putc(s, BGP_ATTR_FLAG_OPTIONAL);
		stream_putc(s, BGP_ATTR_MP_UNREACH_NLRI);
		stream_putc(s, 3);
		stream_putw(s, pkt_afi);
		stream_putc(s, pkt_safi);
	}

	bgp_packet_set_size(s);

	/* Loc-RIB is a single instance: one EoR, not one per negotiated peer */
	if (peer_type_flag == BMP_PEER_TYPE_LOC_RIB_INSTANCE) {
		bmp_eor_write(bmp, s, bgp->peer_self, afi, flags, peer_type_flag);
		stream_free(s);
		return;
	}

	for (ALL_LIST_ELEMENTS_RO(bgp->peer, node, peer)) {
		if (!peer->afc_nego[afi][safi])
			continue;

		bmp_eor_write(bmp, s, peer, afi, flags, peer_type_flag);
	}
	stream_free(s);
}

static struct stream *bmp_update(const struct prefix *p, struct prefix_rd *prd,
				 struct peer *peer, struct attr *attr,
				 struct bgp_path_info *path, afi_t afi,
				 safi_t safi, mpls_label_t *label,
				 uint32_t num_labels)
{
	struct bpacket_attr_vec_arr vecarr;
	struct stream *s;
	size_t attrlen_pos = 0, mpattrlen_pos = 0;
	bgp_size_t total_attr_len = 0;

	bpacket_attr_vec_arr_reset(&vecarr);

	/*
	 * Use an expandable stream so that an oversized re-encoded UPDATE
	 * (large unknown-transitive attribute plus route-map additions) does
	 * not silently truncate via CHECK_SIZE or assert in stream_put_prefix.
	 * The on-wire UPDATE inside a BMP Route-Monitoring message must still
	 * fit BGP's 16-bit length field, so we drop the route if the encoded
	 * size exceeds BGP_MAX_PACKET_SIZE.
	 */
	s = stream_new_expandable(BGP_MAX_PACKET_SIZE);
	bgp_packet_set_marker(s, BGP_MSG_UPDATE);

	/* 2: withdrawn routes length */
	stream_putw(s, 0);

	/* 3: total attributes length - attrlen_pos stores the position */
	attrlen_pos = stream_get_endp(s);
	stream_putw(s, 0);

	/* 5: Encode all the attributes, except MP_REACH_NLRI attr.
	 * Pass for_bmp=true to bgp_packet_attribute() so it skips outbound
	 * peer-specific AS_PATH transformations and emits attr->aspath as
	 * stored — BMP is a reporting channel, not a BGP peer session.
	 */
	total_attr_len = bgp_packet_attribute(NULL, peer, s, attr, &vecarr, NULL, afi, safi, peer,
					      NULL, NULL, 0, 0, 0, 0, NULL, NULL, true);

	/*
	 * With extended next-hop negotiated (RFC 8950), bgp_packet_attribute()
	 * leaves out the legacy NEXT_HOP attribute, so IPv4 unicast must be
	 * encoded in MP_REACH_NLRI with its IPv6 next hop, as
	 * subgroup_update_packet() does. Add-path is not handled here.
	 */
	if (afi == AFI_IP && safi == SAFI_UNICAST && !peer_cap_enhe(peer, afi, safi))
		stream_put_prefix(s, p);
	else {
		size_t p1 = stream_get_endp(s);

		/* MPLS removed for now */

		mpattrlen_pos = bgp_packet_mpattr_start(s, peer, afi, safi,
				&vecarr, attr);
		bgp_packet_mpattr_prefix(s, afi, safi, p, prd, label,
					 num_labels, 0, 0, attr, NULL,
					 path);
		bgp_packet_mpattr_end(s, mpattrlen_pos);
		total_attr_len += stream_get_endp(s) - p1;
	}

	if (stream_get_endp(s) > BGP_MAX_PACKET_SIZE) {
		zlog_warn("bmp: skipping route-monitoring for %pFX: re-encoded UPDATE exceeds %u bytes",
			  p, BGP_MAX_PACKET_SIZE);
		stream_free(s);
		return NULL;
	}

	/* set the total attribute length correctly */
	stream_putw_at(s, attrlen_pos, total_attr_len);
	bgp_packet_set_size(s);
	return s;
}

static struct stream *bmp_withdraw(const struct prefix *p,
				   struct prefix_rd *prd, afi_t afi,
				   safi_t safi)
{
	struct stream *s;
	size_t attrlen_pos = 0, mp_start, mplen_pos;
	bgp_size_t total_attr_len = 0;
	bgp_size_t unfeasible_len;

	s = stream_new_expandable(BGP_MAX_PACKET_SIZE);

	bgp_packet_set_marker(s, BGP_MSG_UPDATE);
	stream_putw(s, 0);

	if (afi == AFI_IP && safi == SAFI_UNICAST) {
		stream_put_prefix(s, p);
		unfeasible_len = stream_get_endp(s) - BGP_HEADER_SIZE
				 - BGP_UNFEASIBLE_LEN;
		stream_putw_at(s, BGP_HEADER_SIZE, unfeasible_len);
		stream_putw(s, 0);
	} else {
		attrlen_pos = stream_get_endp(s);
		/* total attr length = 0 for now. reevaluate later */
		stream_putw(s, 0);
		mp_start = stream_get_endp(s);
		mplen_pos = bgp_packet_mpunreach_start(s, afi, safi);

		bgp_packet_mpunreach_prefix(s, p, afi, safi, prd, NULL, 0, 0, 0, NULL, NULL);
		/* Set the mp_unreach attr's length */
		bgp_packet_mpunreach_end(s, mplen_pos);

		/* Set total path attribute length. */
		total_attr_len = stream_get_endp(s) - mp_start;
		stream_putw_at(s, attrlen_pos, total_attr_len);
	}

	if (stream_get_endp(s) > BGP_MAX_PACKET_SIZE) {
		zlog_warn("bmp: skipping route-monitoring withdraw for %pFX: encoded UPDATE exceeds %u bytes",
			  p, BGP_MAX_PACKET_SIZE);
		stream_free(s);
		return NULL;
	}

	bgp_packet_set_size(s);
	return s;
}

static void bmp_monitor(struct bmp *bmp, struct peer *peer, uint8_t flags,
			uint8_t peer_type_flag, const struct prefix *p,
			struct prefix_rd *prd, struct attr *attr,
			struct bgp_path_info *path, afi_t afi,
			safi_t safi, time_t uptime, mpls_label_t *label,
			uint32_t num_labels)
{
	struct stream *hdr, *msg;
	struct timeval tv = { .tv_sec = uptime, .tv_usec = 0 };
	struct timeval uptime_real;

	uint64_t peer_distinguisher = 0;
	/* skip this message if peer distinguisher is not available */
	if (bmp_get_peer_distinguisher(peer->bgp, afi, peer_type_flag, &peer_distinguisher)) {
		zlog_warn(
			"skipping bmp message for reason: can't get peer distinguisher");
		return;
	}

	monotime_to_realtime(&tv, &uptime_real);
	if (attr)
		msg = bmp_update(p, prd, peer, attr, path, afi, safi, label,
				 num_labels);
	else
		msg = bmp_withdraw(p, prd, afi, safi);

	if (!msg)
		return;

	hdr = stream_new(BGP_MAX_PACKET_SIZE);
	bmp_common_hdr(hdr, BMP_VERSION_3, BMP_TYPE_ROUTE_MONITORING);
	bmp_per_peer_hdr(hdr, peer->bgp, peer, flags, peer_type_flag, peer_distinguisher,
			 uptime == (time_t)(-1L) ? NULL : &uptime_real);

	stream_putl_at(hdr, BMP_LENGTH_POS,
			stream_get_endp(hdr) + stream_get_endp(msg));

	bmp->cnt_update++;
	pullwr_write_stream(bmp->pullwr, hdr);
	pullwr_write_stream(bmp->pullwr, msg);
	stream_free(hdr);
	stream_free(msg);
}

static struct bgp *bmp_get_next_bgp(struct bmp_targets *bt, struct bgp *bgp, afi_t afi, safi_t safi)
{
	struct bmp_imported_bgp *bib;
	struct bgp *bgp_inst;
	bool get_first = false;

	if (bgp == NULL && bt->bgp_request_sync[afi][safi])
		return bt->bgp;
	if (bgp == NULL || bgp == bt->bgp)
		get_first = true;
	frr_each (bmp_imported_bgps, &bt->imported_bgps, bib) {
		bgp_inst = bmp_imported_bgp_instance(bib);
		if (get_first && bgp_inst && bib->bgp_request_sync[afi][safi])
			return bgp_inst;
		if (bgp_inst == bgp)
			get_first = true;
	}
	return NULL;
}

/* Prefix and peer of the position start over, at the top of a table */
static void bmp_syncpos_prefix_reset(struct bmp *bmp, afi_t afi)
{
	memset(&bmp->syncpos, 0, sizeof(bmp->syncpos));
	bmp->syncpos.family = afi2family(afi);
	bmp->syncpeerid = 0;
}

/*
 * The session's position in its table sync.  syncpos is a copy of the last
 * prefix sent and holds nothing.  syncrdpos is the RD's node in the top table
 * of a two-level table (VPN, EVPN) and holds a lock on that node, taken by
 * bgp_table_top() or bgp_route_next(), which keeps the node and the RD's
 * table under it.  Every end or restart of a sync walk, and the end of the
 * session, gives the position back here, a move to the next RD gives back the
 * node it leaves in bmp_syncpos_next_rd().
 */
static void bmp_syncpos_reset(struct bmp *bmp, afi_t afi)
{
	if (bmp->syncrdpos) {
		bgp_rd_dest_unlock_node(bmp->syncrdpos);
		bmp->syncrdpos = NULL;
	}
	bmp_syncpos_prefix_reset(bmp, afi);
}

/*
 * Move the position to the next RD of a two-level table that has a table
 * under it.  Prefix and peer start over there; the lock moves with the node,
 * bgp_route_next() takes the next one.  The node left is given back through
 * bgp_rd_dest_unlock_node(), as bmp_syncpos_reset() does: its table may have
 * emptied while the position held it.  False at the end of the top table,
 * where the position holds no lock any more.
 */
static bool bmp_syncpos_next_rd(struct bmp *bmp, afi_t afi)
{
	struct bgp_dest *left = bgp_dest_lock_node(bmp->syncrdpos);

	bmp_syncpos_prefix_reset(bmp, afi);
	do {
		bmp->syncrdpos = bgp_route_next(bmp->syncrdpos);
	} while (bmp->syncrdpos && !bgp_dest_get_bgp_table_info(bmp->syncrdpos));
	bgp_rd_dest_unlock_node(left);

	return bmp->syncrdpos != NULL;
}

static void bmp_update_syncro(struct bmp *bmp, afi_t afi, safi_t safi, struct bgp *bgp)
{
	struct bmp_imported_bgp *bib;

	if (bgp && bmp_bgp_deleted(bgp))
		return;

	if (bmp->syncafi == afi && bmp->syncsafi == safi) {
		bmp_syncpos_reset(bmp, afi);
		bmp->syncafi = AFI_MAX;
		bmp->syncsafi = SAFI_MAX;
		bmp->sync_bgp = NULL;
	}

	if (!bmp->targets->afimon[afi][safi]) {
		bmp->afistate[afi][safi] = BMP_AFI_INACTIVE;
		bmp_sync_requests_prune(bmp->targets, afi, safi);
		return;
	}

	bmp->afistate[afi][safi] = BMP_AFI_NEEDSYNC;

	if (bgp == NULL || bmp->targets->bgp == bgp)
		bmp->targets->bgp_request_sync[afi][safi] = true;

	frr_each (bmp_imported_bgps, &bmp->targets->imported_bgps, bib) {
		if (bgp != NULL && bmp_imported_bgp_instance(bib) != bgp)
			continue;
		bib->bgp_request_sync[afi][safi] = true;
	}
}

/*
 * Whether the session's walk of afi/safi still has to reach the instance of
 * bib, or the target's own instance where bib is NULL. A walk that waits to
 * start walks every instance whose sync is asked for. A walk under way goes
 * through the own instance first, then the imports in their order: it still
 * reaches the instance it is in and the ones after it.
 */
static bool bmp_sync_reaches(const struct bmp *bmp, const struct bmp_imported_bgp *bib, afi_t afi,
			     safi_t safi)
{
	struct bmp_targets *bt = bmp->targets;
	struct bmp_imported_bgp *iter;

	switch (bmp->afistate[afi][safi]) {
	case BMP_AFI_NEEDSYNC:
		return true;
	case BMP_AFI_SYNC:
		break;
	default:
		return false;
	}

	if (bmp->syncafi != afi || bmp->syncsafi != safi || !bmp->sync_bgp ||
	    bmp->sync_bgp == bt->bgp)
		return true;
	if (!bib)
		return false;

	frr_each (bmp_imported_bgps, &bt->imported_bgps, iter) {
		if (bmp_imported_bgp_instance(iter) == bmp->sync_bgp)
			return true;
		if (iter == bib)
			return false;
	}
	return true;
}

static bool bmp_targets_sync_reaches(struct bmp_targets *bt, const struct bmp_imported_bgp *bib,
				     afi_t afi, safi_t safi)
{
	struct bmp *bmp;

	frr_each (bmp_session, &bt->sessions, bmp)
		if (bmp_sync_reaches(bmp, bib, afi, safi))
			return true;
	return false;
}

/*
 * The sync of an instance is asked for until every walk that has to send it
 * is past it. The flags are shared by the target's sessions, and each
 * session walks on its own: a flag that outlived the walks would make the
 * next sync walk the instance again, and its live withdrawals would be
 * dropped as sent by a walk that only sends the routes left. So this runs
 * wherever a walk leaves an instance, ends, or goes away with its session.
 */
static void bmp_sync_requests_prune(struct bmp_targets *bt, afi_t afi, safi_t safi)
{
	struct bmp_imported_bgp *bib;

	if (bt->bgp_request_sync[afi][safi] && !bmp_targets_sync_reaches(bt, NULL, afi, safi))
		bt->bgp_request_sync[afi][safi] = false;

	frr_each (bmp_imported_bgps, &bt->imported_bgps, bib)
		if (bib->bgp_request_sync[afi][safi] &&
		    !bmp_targets_sync_reaches(bt, bib, afi, safi))
			bib->bgp_request_sync[afi][safi] = false;
}

static void bmp_update_syncro_set(struct bmp *bmp, afi_t afi, safi_t safi, enum bmp_afi_state state)
{
	bmp_syncpos_reset(bmp, afi);
	bmp->afistate[afi][safi] = state;
	bmp->syncafi = AFI_MAX;
	bmp->syncsafi = SAFI_MAX;
	bmp_sync_requests_prune(bmp->targets, afi, safi);
}

static void bmp_eor_afi_safi(struct bmp *bmp, afi_t afi, safi_t safi, uint8_t peer_type_flag)
{
	struct bgp *sync_bgp;

	zlog_info("bmp[%s] %s %s table completed (EoR) (BGP %s)", bmp->remote, afi2str(afi),
		  safi2str(safi), bmp->sync_bgp->name_pretty);

	if (CHECK_FLAG(bmp->targets->afimon[afi][safi], BMP_MON_PREPOLICY))
		bmp_eor(bmp, afi, safi, 0, peer_type_flag, bmp->sync_bgp);
	if (CHECK_FLAG(bmp->targets->afimon[afi][safi], BMP_MON_POSTPOLICY))
		bmp_eor(bmp, afi, safi, BMP_PEER_FLAG_L, peer_type_flag, bmp->sync_bgp);
	if (CHECK_FLAG(bmp->targets->afimon[afi][safi], BMP_MON_LOC_RIB))
		bmp_eor(bmp, afi, safi, 0, BMP_PEER_TYPE_LOC_RIB_INSTANCE, bmp->sync_bgp);

	sync_bgp = bmp_get_next_bgp(bmp->targets, bmp->sync_bgp, afi, safi);
	if (sync_bgp)
		bmp_syncpos_reset(bmp, afi);
	else
		bmp_update_syncro_set(bmp, afi, safi, BMP_AFI_LIVE);
	bmp->sync_bgp = sync_bgp;
	if (sync_bgp)
		bmp_sync_requests_prune(bmp->targets, afi, safi);
}

static bool bmp_wrsync(struct bmp *bmp, struct pullwr *pullwr)
{
	uint8_t bpi_num_labels, adjin_num_labels;
	afi_t afi;
	safi_t safi;
	uint8_t peer_type_flag;

	if (bmp->syncafi == AFI_MAX) {
		FOREACH_AFI_SAFI (afi, safi) {
			if (bmp->afistate[afi][safi] != BMP_AFI_NEEDSYNC)
				continue;

			bmp->sync_bgp = bmp_get_next_bgp(bmp->targets, NULL, afi, safi);
			if (bmp->sync_bgp == NULL) {
				/* none of the instances this afi/safi waits for
				 * is there: nothing to walk, its updates go out
				 * as they come
				 */
				bmp_update_syncro_set(bmp, afi, safi, BMP_AFI_LIVE);
				continue;
			}

			bmp->afistate[afi][safi] = BMP_AFI_SYNC;

			bmp->syncafi = afi;
			bmp->syncsafi = safi;
			bmp_syncpos_reset(bmp, afi);
			zlog_info("bmp[%s] %s %s sending table (BGP %s)", bmp->remote,
				  afi2str(bmp->syncafi), safi2str(bmp->syncsafi),
				  bmp->sync_bgp->name_pretty);
			/* break does not work here, 2 loops... */
			goto afibreak;
		}
		if (bmp->syncafi == AFI_MAX)
			return false;
	}

afibreak:
	afi = bmp->syncafi;
	safi = bmp->syncsafi;

	if (!bmp->targets->afimon[afi][safi]) {
		/* shouldn't happen */
		bmp_update_syncro_set(bmp, afi, safi, BMP_AFI_INACTIVE);
		bmp->sync_bgp = NULL;
		return true;
	}
	if (bmp->sync_bgp == NULL) {
		bmp->sync_bgp = bmp_get_next_bgp(bmp->targets, NULL, afi, safi);
		if (bmp->sync_bgp == NULL) {
			/* nothing left to walk: live, and on to the next
			 * afi/safi that waits
			 */
			bmp_update_syncro_set(bmp, afi, safi, BMP_AFI_LIVE);
			return true;
		}
	}

	struct bgp_table *table = bmp->sync_bgp->rib[afi][safi];
	struct bgp_dest *bn = NULL;
	struct bgp_path_info *bpi = NULL, *bpiter;
	struct bgp_adj_in *adjin = NULL, *adjiter;

	peer_type_flag = bmp_get_peer_type_vrf(bmp->sync_bgp->vrf_id);

	if ((afi == AFI_L2VPN && safi == SAFI_EVPN) ||
	    (safi == SAFI_MPLS_VPN)) {
		/* initialize syncrdpos to the first
		 * mid-layer table entry
		 */
		if (!bmp->syncrdpos) {
			bmp->syncrdpos = bgp_table_top(table);
			if (!bmp->syncrdpos)
				goto eor;
		}

		/* look for a valid mid-layer table, or declare the mid-layer
		 * table completed
		 */
		if (!bgp_dest_get_bgp_table_info(bmp->syncrdpos) && !bmp_syncpos_next_rd(bmp, afi))
			goto eor;
		table = bgp_dest_get_bgp_table_info(bmp->syncrdpos);
	}

	bn = bgp_node_lookup(table, &bmp->syncpos);
	do {
		if (!bn) {
			bn = bgp_table_get_next(table, &bmp->syncpos);
			if (!bn) {
				/* the RD's table is done: go on with the next
				 * one, or declare the table completed (eor)
				 */
				if (((afi == AFI_L2VPN && safi == SAFI_EVPN) ||
				     (safi == SAFI_MPLS_VPN)) &&
				    bmp_syncpos_next_rd(bmp, afi))
					return true;
			eor:
							bmp_eor_afi_safi(bmp, afi, safi,
									 peer_type_flag);
							return true;
			}
			bmp->syncpeerid = 0;
			prefix_copy(&bmp->syncpos, bgp_dest_get_prefix(bn));
		}

		if (CHECK_FLAG(bmp->targets->afimon[afi][safi],
			       BMP_MON_POSTPOLICY) ||
		    CHECK_FLAG(bmp->targets->afimon[afi][safi],
			       BMP_MON_LOC_RIB)) {
			for (bpiter = bgp_dest_get_bgp_path_info(bn); bpiter;
			     bpiter = bpiter->next) {
				if (!CHECK_FLAG(bpiter->flags,
						BGP_PATH_VALID) &&
				    !CHECK_FLAG(bpiter->flags,
						BGP_PATH_SELECTED))
					continue;
				if (bpiter->peer->qobj_node.nid
				    <= bmp->syncpeerid)
					continue;
				if (bpi && bpiter->peer->qobj_node.nid
						> bpi->peer->qobj_node.nid)
					continue;
				bpi = bpiter;
			}
		}
		if (CHECK_FLAG(bmp->targets->afimon[afi][safi],
			       BMP_MON_PREPOLICY)) {
			for (adjiter = bn->adj_in; adjiter;
			     adjiter = adjiter->next) {
				if (adjiter->peer->qobj_node.nid
				    <= bmp->syncpeerid)
					continue;
				if (adjin && adjiter->peer->qobj_node.nid
						> adjin->peer->qobj_node.nid)
					continue;
				adjin = adjiter;
			}
		}
		if (bpi || adjin)
			break;

		/* nothing left to send for this prefix: release the lookup's
		 * lock before moving on to the next one
		 */
		bgp_dest_unlock_node(bn);
		bn = NULL;
	} while (1);

	if (adjin && bpi
	    && adjin->peer->qobj_node.nid < bpi->peer->qobj_node.nid) {
		bpi = NULL;
		bmp->syncpeerid = adjin->peer->qobj_node.nid;
	} else if (adjin && bpi
		   && adjin->peer->qobj_node.nid > bpi->peer->qobj_node.nid) {
		adjin = NULL;
		bmp->syncpeerid = bpi->peer->qobj_node.nid;
	} else if (bpi) {
		bmp->syncpeerid = bpi->peer->qobj_node.nid;
	} else if (adjin) {
		bmp->syncpeerid = adjin->peer->qobj_node.nid;
	}

	const struct prefix *bn_p = bgp_dest_get_prefix(bn);
	struct prefix_rd *prd = NULL;
	if (((afi == AFI_L2VPN) && (safi == SAFI_EVPN)) ||
	    (safi == SAFI_MPLS_VPN))
		prd = (struct prefix_rd *)bgp_dest_get_prefix(bmp->syncrdpos);

	bpi_num_labels = BGP_PATH_INFO_NUM_LABELS(bpi);

	if (bpi && CHECK_FLAG(bpi->flags, BGP_PATH_SELECTED) &&
	    CHECK_FLAG(bmp->targets->afimon[afi][safi], BMP_MON_LOC_RIB)) {
		bmp_monitor(bmp, bpi->peer, 0, BMP_PEER_TYPE_LOC_RIB_INSTANCE,
			    bn_p, prd, bpi->attr, bpi, afi, safi,
			    bpi && bpi->extra ? bpi->extra->bgp_rib_uptime
					      : (time_t)(-1L),
			    bpi_num_labels ? bpi->extra->labels->label : NULL,
			    bpi_num_labels);
	}

	if (bpi)
		peer_type_flag = bmp_get_peer_type(bpi->peer);

	if (bpi && CHECK_FLAG(bpi->flags, BGP_PATH_VALID) &&
	    CHECK_FLAG(bmp->targets->afimon[afi][safi], BMP_MON_POSTPOLICY))
		bmp_monitor(bmp, bpi->peer, BMP_PEER_FLAG_L, peer_type_flag, bn_p, prd, bpi->attr,
			    bpi, afi, safi, bpi->uptime,
			    bpi_num_labels ? bpi->extra->labels->label : NULL, bpi_num_labels);

	if (adjin) {
		adjin_num_labels = adjin->labels ? adjin->labels->num_labels : 0;
		bmp_monitor(bmp, adjin->peer, 0, peer_type_flag, bn_p, prd, adjin->attr, NULL, afi,
			    safi, adjin->uptime,
			    adjin_num_labels ? &adjin->labels->label[0] : NULL,
			    adjin_num_labels);
	}

	if (bn)
		bgp_dest_unlock_node(bn);

	return true;
}

/* the session's next entry of a queue; at refcount 0 the entry has left the
 * queue and its lookup tree, and the caller frees it
 */
static struct bmp_queue_entry *bmp_pull_from_queue(struct bmp_fanq_cursor *cursor)
{
	struct bmp_fanq_item *item = bmp_fanq_pull(cursor);

	return item ? bmp_queue_entry_of(item) : NULL;
}

static inline struct bmp_queue_entry *bmp_pull(struct bmp *bmp)
{
	return bmp_pull_from_queue(&bmp->queuepos);
}

static inline struct bmp_queue_entry *bmp_pull_locrib(struct bmp *bmp)
{
	return bmp_pull_from_queue(&bmp->locrib_queuepos);
}

/* the target monitors the instance: its own one or one it imports, until
 * the instance's delete hook ran (bmp_bgp_deleted())
 */
static bool bmp_targets_monitors(struct bmp_targets *bt, struct bgp *bgp)
{
	if (bmp_bgp_deleted(bgp))
		return false;
	return bgp == bt->bgp || bmp_imported_bgp_find(bt, bgp->name);
}

/*
 * The table sync the target asks for afi/safi walks bgp: the target's own
 * instance or an import, while its sync is asked for (bmp_get_next_bgp()).
 * A session whose afi/safi waits for its sync gets bgp's routes from that
 * walk. The routes of an instance it does not walk were synced before, and
 * their updates go out as they come.
 */
static bool bmp_sync_walks(struct bmp_targets *bt, struct bgp *bgp, afi_t afi, safi_t safi)
{
	struct bmp_imported_bgp *bib;

	if (bgp == bt->bgp)
		return bt->bgp_request_sync[afi][safi];
	bib = bmp_imported_bgp_find(bt, bgp->name);
	return bib && bib->bgp_request_sync[afi][safi];
}

/* TODO BMP_MON_LOCRIB find a way to merge properly this function with
 * bmp_wrqueue or abstract it if possible
 */
static bool bmp_wrqueue_locrib(struct bmp *bmp, struct pullwr *pullwr)
{

	struct bmp_queue_entry *bqe;
	struct peer *peer;
	struct bgp_dest *bn = NULL;
	uint8_t bpi_num_labels;

	bqe = bmp_pull_locrib(bmp);
	if (!bqe)
		return false;

	afi_t afi = bqe->afi;
	safi_t safi = bqe->safi;

	if (!CHECK_FLAG(bmp->targets->afimon[afi][safi], BMP_MON_LOC_RIB))
		goto out;

	switch (bmp->afistate[afi][safi]) {
	case BMP_AFI_INACTIVE:
		goto out;
	case BMP_AFI_NEEDSYNC:
		/* the walk to come sends it, if it walks the instance */
		peer = QOBJ_GET_TYPESAFE(bqe->peerid, peer);
		if (!peer || bmp_sync_walks(bmp->targets, peer->bgp, afi, safi))
			goto out;
		break;
	case BMP_AFI_SYNC:
		if (prefix_cmp(&bqe->p, &bmp->syncpos) <= 0)
			/* currently syncing but have already passed this
			 * prefix => send it.
			 */
			break;

		/* currently syncing & haven't reached this prefix yet
		 * => it'll be sent as part of the table sync, no need here
		 */
		goto out;
	case BMP_AFI_LIVE:
		break;
	}

	/* skip a queued item of a peer deleted since, or of an instance the
	 * target stopped importing after it was queued: its Peer Down is out
	 */
	peer = QOBJ_GET_TYPESAFE(bqe->peerid, peer);
	if (!peer || !bmp_targets_monitors(bmp->targets, peer->bgp))
		goto out;

	bool is_vpn = (bqe->afi == AFI_L2VPN && bqe->safi == SAFI_EVPN) ||
		      (bqe->safi == SAFI_MPLS_VPN);

	struct prefix_rd *prd = is_vpn ? &bqe->rd : NULL;

	bn = bgp_safi_node_lookup(peer->bgp->rib[afi][safi], safi, &bqe->p, prd);

	struct bgp_path_info *bpi;

	for (bpi = bgp_dest_get_bgp_path_info(bn); bpi; bpi = bpi->next) {
		if (CHECK_FLAG(bpi->flags, BGP_PATH_SELECTED))
			break;
	}

	bpi_num_labels = BGP_PATH_INFO_NUM_LABELS(bpi);

	bmp_monitor(bmp, bpi ? bpi->peer : peer, 0, BMP_PEER_TYPE_LOC_RIB_INSTANCE, &bqe->p, prd,
		    bpi ? bpi->attr : NULL, bpi, afi, safi,
		    bpi && bpi->extra ? bpi->extra->bgp_rib_uptime : (time_t)(-1L),
		    bpi_num_labels ? bpi->extra->labels->label : NULL, bpi_num_labels);

out:
	if (!bqe->refcount)
		XFREE(MTYPE_BMP_QUEUE, bqe);

	if (bn)
		bgp_dest_unlock_node(bn);

	return true;
}

static bool bmp_wrqueue(struct bmp *bmp, struct pullwr *pullwr)
{
	struct bmp_queue_entry *bqe;
	struct peer *peer;
	struct bgp_dest *bn = NULL;
	uint8_t bpi_num_labels, adjin_num_labels;
	uint8_t peer_type_flag;

	bqe = bmp_pull(bmp);
	if (!bqe)
		return false;

	afi_t afi = bqe->afi;
	safi_t safi = bqe->safi;

	switch (bmp->afistate[afi][safi]) {
	case BMP_AFI_INACTIVE:
		goto out;
	case BMP_AFI_NEEDSYNC:
		/* the walk to come sends it, if it walks the instance */
		peer = QOBJ_GET_TYPESAFE(bqe->peerid, peer);
		if (!peer || bmp_sync_walks(bmp->targets, peer->bgp, afi, safi))
			goto out;
		break;
	case BMP_AFI_SYNC:
		if (prefix_cmp(&bqe->p, &bmp->syncpos) <= 0)
			/* currently syncing but have already passed this
			 * prefix => send it. */
			break;

		/* currently syncing & haven't reached this prefix yet
		 * => it'll be sent as part of the table sync, no need here */
		goto out;
	case BMP_AFI_LIVE:
		break;
	}

	peer = QOBJ_GET_TYPESAFE(bqe->peerid, peer);
	if (!peer) {
		zlog_info("bmp: skipping queued item for deleted peer");
		goto out;
	}
	/* an instance the target stopped importing after this was queued:
	 * its Peer Down is out
	 */
	if (!peer_established(peer->connection) || !bmp_targets_monitors(bmp->targets, peer->bgp))
		goto out;

	bool is_vpn = (bqe->afi == AFI_L2VPN && bqe->safi == SAFI_EVPN) ||
		      (bqe->safi == SAFI_MPLS_VPN);

	struct prefix_rd *prd = is_vpn ? &bqe->rd : NULL;
	bn = bgp_safi_node_lookup(peer->bgp->rib[afi][safi], safi, &bqe->p, prd);

	peer_type_flag = bmp_get_peer_type(peer);

	if (CHECK_FLAG(bmp->targets->afimon[afi][safi], BMP_MON_POSTPOLICY)) {
		struct bgp_path_info *bpi;

		for (bpi = bgp_dest_get_bgp_path_info(bn); bpi;
		     bpi = bpi->next) {
			if (!CHECK_FLAG(bpi->flags, BGP_PATH_VALID))
				continue;
			if (bpi->peer == peer)
				break;
		}

		bpi_num_labels = BGP_PATH_INFO_NUM_LABELS(bpi);

		bmp_monitor(bmp, peer, BMP_PEER_FLAG_L, peer_type_flag, &bqe->p, prd,
			    bpi ? bpi->attr : NULL, bpi, afi, safi,
			    bpi ? bpi->uptime : monotime(NULL),
			    bpi_num_labels ? bpi->extra->labels->label : NULL, bpi_num_labels);
	}

	if (CHECK_FLAG(bmp->targets->afimon[afi][safi], BMP_MON_PREPOLICY) &&
	    bgp_adj_in_needed(peer, afi, safi)) {
		struct bgp_adj_in *adjin;

		for (adjin = bn ? bn->adj_in : NULL; adjin;
		     adjin = adjin->next) {
			if (adjin->peer == peer)
				break;
		}
		adjin_num_labels = adjin && adjin->labels ? adjin->labels->num_labels : 0;
		bmp_monitor(bmp, peer, 0, peer_type_flag, &bqe->p, prd, adjin ? adjin->attr : NULL,
			    NULL, afi, safi, adjin ? adjin->uptime : monotime(NULL),
			    adjin_num_labels ? &adjin->labels->label[0] : NULL, adjin_num_labels);
	}

out:
	if (!bqe->refcount)
		XFREE(MTYPE_BMP_QUEUE, bqe);

	if (bn)
		bgp_dest_unlock_node(bn);

	return true;
}

static void bmp_wrfill(struct bmp *bmp, struct pullwr *pullwr)
{
	afi_t afi;
	safi_t safi;

	/*
	 * Each call takes one step: the Peer Ups, an item of a queue, or a move
	 * of the table walk. pullwr calls again only while a call adds bytes,
	 * and a step can move on without any: an item that is skipped, an RD or
	 * an instance the walk leaves with nothing to send. So a step that moved
	 * on asks for the next call itself.
	 */
	switch(bmp->state) {
	case BMP_PeerUp:
		bmp_send_peerup_vrf(bmp);
		bmp_send_peerup(bmp);
		bmp->state = BMP_Run;
		FOREACH_AFI_SAFI (afi, safi)
			bmp_update_syncro(bmp, afi, safi, NULL);
		pullwr_bump(pullwr);
		break;

	case BMP_Run:
		if (bmp_wrmirror(bmp, pullwr) || bmp_wrqueue(bmp, pullwr) ||
		    bmp_wrqueue_locrib(bmp, pullwr) || bmp_wrsync(bmp, pullwr))
			pullwr_bump(pullwr);
		break;
	}
}

static void bmp_wrerr(struct bmp *bmp, struct pullwr *pullwr, bool eof)
{
	if (eof)
		zlog_info("bmp[%s] disconnected", bmp->remote);
	else
		flog_warn(EC_LIB_SYSTEM_CALL, "bmp[%s] connection error: %s",
				bmp->remote, strerror(errno));

	bmp_close(bmp);
	bmp_free(bmp);
}

/*
 * Queues the change of a prefix for every session of the target, and wakes
 * the sessions. A prefix already queued moves to the tail if a session read
 * it, so every session reads its final state and none skips the entries
 * after it (bmp_fanq_requeue()). Returns the entry, or NULL when nothing was
 * queued.
 */
static struct bmp_queue_entry *
bmp_process_one(struct bmp_targets *bt, struct bmp_rbtree_head *updhash, struct bmp_fanq *updlist,
		struct bgp *bgp, afi_t afi, safi_t safi, struct bgp_dest *bn, struct peer *peer)
{
	struct bmp_queue_entry *bqe, bqeref;
	struct bmp *bmp;

	if (!bmp_fanq_cursor_count(updlist))
		return NULL;

	memset(&bqeref, 0, sizeof(bqeref));
	prefix_copy(&bqeref.p, bgp_dest_get_prefix(bn));
	bqeref.peerid = peer->qobj_node.nid;
	bqeref.afi = afi;
	bqeref.safi = safi;

	if ((afi == AFI_L2VPN && safi == SAFI_EVPN && bn->pdest) ||
	    (safi == SAFI_MPLS_VPN))
		prefix_copy(&bqeref.rd,
			    (struct prefix_rd *)bgp_dest_get_prefix(bn->pdest));

	bqe = bmp_rbtree_find(updhash, &bqeref);
	if (bqe) {
		/* every session still reaches it and reads the new state */
		if (!bmp_fanq_requeue(updlist, bmp_queue_entry_item(bqe)))
			return NULL;
	} else {
		bqe = XMALLOC(MTYPE_BMP_QUEUE, sizeof(*bqe));
		memcpy(bqe, &bqeref, sizeof(*bqe));

		bmp_fanq_push(updlist, bmp_queue_entry_item(bqe));
		bmp_rbtree_add(updhash, bqe);
	}

	frr_each (bmp_session, &bt->sessions, bmp)
		pullwr_bump(bmp->pullwr);

	return bqe;
}

static int bmp_process(struct bgp *bgp, afi_t afi, safi_t safi,
		       struct bgp_dest *bn, struct peer *peer, bool withdraw)
{
	struct bmp_bgp *bmpbgp;
	struct bmp_targets *bt;
	struct bgp *bgp_vrf;
	struct listnode *node;

	if (frrtrace_enabled(frr_bgp, bmp_process)) {
		char pfxprint[PREFIX2STR_BUFFER];

		prefix2str(&bn->rn->p, pfxprint, sizeof(pfxprint));
		frrtrace(5, frr_bgp, bmp_process, peer, pfxprint, afi, safi,
			 withdraw);
	}

	if (bmp_bgp_deleted(peer->bgp))
		return 0;

	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp_vrf)) {
		bmpbgp = bmp_bgp_find(bgp_vrf);
		if (!bmpbgp)
			continue;
		frr_each (bmp_targets, &bmpbgp->targets, bt) {
			/* check if any monitoring is enabled (ignoring loc-rib since it
			 * uses another hook & queue
			 */
			if (!CHECK_FLAG(bt->afimon[afi][safi], ~BMP_MON_LOC_RIB))
				continue;

			if (bgp_vrf != peer->bgp && !bmp_imported_bgp_find(bt, peer->bgp->name))
				continue;

			bmp_process_one(bt, &bt->updhash, &bt->updlist, bgp, afi, safi, bn, peer);
		}
	}
	return 0;
}

static int bmp_nht_path_valid(struct bgp *bgp, struct bgp_path_info *path, bool valid)
{
	struct bgp_dest *dest = path->net;
	struct bgp_table *table;

	if (frrtrace_enabled(frr_bgp, bmp_nht_path_valid)) {
		char pfxprint[PREFIX2STR_BUFFER];

		prefix2str(&dest->rn->p, pfxprint, sizeof(pfxprint));
		frrtrace(4, frr_bgp, bmp_nht_path_valid, bgp, pfxprint, path, valid);
	}
	if (bgp->peer_self == path->peer)
		/* self declared networks or redistributed networks are not relevant for bmp */
		return 0;

	table = bgp_dest_table(dest);

	return bmp_process(bgp, table->afi, table->safi, dest, path->peer, !valid);
}

static void bmp_stat_put_u32(struct stream *s, size_t *cnt, uint16_t type,
		uint32_t value)
{
	stream_putw(s, type);
	stream_putw(s, 4);
	stream_putl(s, value);
	(*cnt)++;
}

static void bmp_stat_put_u64(struct stream *s, size_t *cnt, uint16_t type,
			     uint64_t value)
{
	stream_putw(s, type);
	stream_putw(s, 8);
	stream_putq(s, value);
	(*cnt)++;
}

static void bmp_stats_peer(struct peer *peer, struct bmp_targets *bt)
{
	size_t count = 0, count_pos, len;
	uint64_t peer_distinguisher = 0;
	uint8_t peer_type_flag;
	struct stream *s;
	struct timeval tv;

	peer_type_flag = bmp_get_peer_type(peer);
	if (bmp_get_peer_distinguisher(peer->bgp, AFI_UNSPEC, peer_type_flag, &peer_distinguisher)) {
		zlog_warn("skipping bmp message for peer %s: can't get peer distinguisher",
			  peer->host);
		return;
	}

	s = stream_new(BGP_MAX_PACKET_SIZE);
	bmp_common_hdr(s, BMP_VERSION_3, BMP_TYPE_STATISTICS_REPORT);
	gettimeofday(&tv, NULL);
	bmp_per_peer_hdr(s, bt->bgp, peer, 0, peer_type_flag, peer_distinguisher, &tv);

	count_pos = stream_get_endp(s);
	stream_putl(s, 0);

	bmp_stat_put_u32(s, &count, BMP_STATS_PFX_REJECTED, peer->stat_pfx_filter);
	bmp_stat_put_u32(s, &count, BMP_STATS_UPD_LOOP_ASPATH, peer->stat_pfx_aspath_loop);
	bmp_stat_put_u32(s, &count, BMP_STATS_UPD_LOOP_ORIGINATOR, peer->stat_pfx_originator_loop);
	bmp_stat_put_u32(s, &count, BMP_STATS_UPD_LOOP_CLUSTER, peer->stat_pfx_cluster_loop);
	bmp_stat_put_u32(s, &count, BMP_STATS_PFX_DUP_WITHDRAW, peer->stat_pfx_dup_withdraw);
	bmp_stat_put_u32(s, &count, BMP_STATS_UPD_7606_WITHDRAW, peer->stat_pfx_withdraw);
	if (bt->stats_send_experimental)
		bmp_stat_put_u32(s, &count, BMP_STATS_FRR_NH_INVALID, peer->stat_pfx_nh_invalid);
	bmp_stat_put_u64(s, &count, BMP_STATS_SIZE_ADJ_RIB_IN, peer->stat_pfx_adj_rib_in);
	bmp_stat_put_u64(s, &count, BMP_STATS_SIZE_LOC_RIB, peer->stat_pfx_loc_rib);

	stream_putl_at(s, count_pos, count);

	len = stream_get_endp(s);
	stream_putl_at(s, BMP_LENGTH_POS, len);

	bmp_send_all(bt->bmpbgp, s);
}

static void bmp_stats(struct event *event)
{
	struct bmp_targets *bt = EVENT_ARG(event);
	struct bmp_imported_bgp *bib;
	struct bgp *bgp;

	if (bt->stat_msec)
		event_add_timer_msec(bm->master, bmp_stats, bt, bt->stat_msec, &bt->t_stats);

	bmp_stats_peer(bt->bgp->peer_self, bt);
	bmp_stats_per_instance(bt->bgp, bt);
	frr_each (bmp_imported_bgps, &bt->imported_bgps, bib) {
		bgp = bmp_imported_bgp_instance(bib);
		if (bgp)
			bmp_stats_per_instance(bgp, bt);
	}
}

static void bmp_stats_per_instance(struct bgp *bgp, struct bmp_targets *bt)
{
	struct peer *peer;
	struct listnode *node;

	/* Walk down all peers */
	for (ALL_LIST_ELEMENTS_RO(bgp->peer, node, peer)) {

		if (!peer_established(peer->connection))
			continue;

		bmp_stats_peer(peer, bt);
	}
}

/* read from the BMP socket to detect session termination */
static void bmp_read(struct event *t)
{
	struct bmp *bmp = EVENT_ARG(t);
	char buf[1024];
	ssize_t n;

	n = read(bmp->socket, buf, sizeof(buf));
	if (n >= 1) {
		zlog_info("bmp[%s]: unexpectedly received %zu bytes", bmp->remote, n);
	} else if (n == 0) {
		/* the TCP session was terminated by the far end */
		bmp_wrerr(bmp, NULL, true);
		return;
	} else if (!(errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
		/* the TCP session experienced a fatal error, likely a timeout */
		bmp_wrerr(bmp, NULL, false);
		return;
	}

	event_add_read(bm->master, bmp_read, bmp, bmp->socket, &bmp->t_read);
}

static struct bmp *bmp_open(struct bmp_targets *bt, int bmp_sock)
{
	union sockunion su, *sumem;
	struct prefix p;
	int on = 1;
	struct access_list *acl = NULL;
	enum filter_type ret;
	char buf[SU_ADDRSTRLEN + 6]; /* "address:port", as bmp->remote */
	unsigned int port;
	struct bmp *bmp;

	sumem = sockunion_getpeername(bmp_sock);
	if (!sumem) {
		close(bmp_sock);
		return NULL;
	}
	memcpy(&su, sumem, sizeof(su));
	sockunion_free(sumem);

	set_nonblocking(bmp_sock);
	set_cloexec(bmp_sock);

	if (!sockunion2hostprefix(&su, &p)) {
		close(bmp_sock);
		return NULL;
	}

	acl = NULL;
	switch (p.family) {
	case AF_INET:
		acl = access_list_lookup(AFI_IP, bt->acl_name);
		break;
	case AF_INET6:
		acl = access_list_lookup(AFI_IP6, bt->acl6_name);
		break;
	default:
		break;
	}

	ret = FILTER_PERMIT;
	if (acl) {
		ret = access_list_apply(acl, &p);
	}

	port = ntohs(su.sa.sa_family == AF_INET ? su.sin.sin_port : su.sin6.sin6_port);
	snprintfrr(buf, sizeof(buf), "%pSU:%u", &su, port);

	if (ret == FILTER_DENY) {
		bt->cnt_aclrefused++;
		zlog_info("bmp[%s] connection refused by access-list", buf);
		close(bmp_sock);
		return NULL;
	}
	bt->cnt_accept++;

	if (setsockopt(bmp_sock, SOL_SOCKET, SO_KEEPALIVE, &on, sizeof(on)) < 0)
		flog_err(EC_LIB_SOCKET, "bmp: %d can't setsockopt SO_KEEPALIVE: %s(%d)",
			 bmp_sock, safe_strerror(errno), errno);
	if (setsockopt(bmp_sock, IPPROTO_TCP, TCP_NODELAY, &on, sizeof(on)) < 0)
		flog_err(EC_LIB_SOCKET, "bmp: %d can't setsockopt TCP_NODELAY: %s(%d)",
			 bmp_sock, safe_strerror(errno), errno);

	zlog_info("bmp[%s] connection established", buf);

	/* Allocate new BMP structure and set up default values. */
	bmp = bmp_new(bt, bmp_sock);
	strlcpy(bmp->remote, buf, sizeof(bmp->remote));

	bmp->state = BMP_PeerUp;
	bmp->pullwr = pullwr_new(bm->master, bmp_sock, bmp, bmp_wrfill,
			bmp_wrerr);
	event_add_read(bm->master, bmp_read, bmp, bmp_sock, &bmp->t_read);
	bmp_send_initiation(bmp);

	return bmp;
}

/* Accept BMP connection. */
static void bmp_accept(struct event *event)
{
	union sockunion su;
	struct bmp_listener *bl = EVENT_ARG(event);
	int bmp_sock;

	/* We continue hearing BMP socket. */
	event_add_read(bm->master, bmp_accept, bl, bl->sock, &bl->t_accept);

	memset(&su, 0, sizeof(union sockunion));

	/* We can handle IPv4 or IPv6 socket. */
	bmp_sock = sockunion_accept(bl->sock, &su);
	if (bmp_sock < 0) {
		zlog_info("bmp: accept_sock failed: %s", safe_strerror(errno));
		return;
	}
	bmp_open(bl->targets, bmp_sock);
}

static void bmp_close(struct bmp *bmp)
{
	event_cancel(&bmp->t_read);

	if (bmp->active)
		bmp_active_disconnected(bmp->active);

	/* gives back what the session did not read */
	bmp_fanq_cursor_detach(&bmp->mirrorpos);
	bmp_fanq_cursor_detach(&bmp->queuepos);
	bmp_fanq_cursor_detach(&bmp->locrib_queuepos);

	bmp_syncpos_reset(bmp, bmp->syncafi);

	event_cancel(&bmp->t_read);
	pullwr_del(bmp->pullwr);
	close(bmp->socket);
}

static struct bmp_bgp *bmp_bgp_find(struct bgp *bgp)
{
	struct bmp_bgp dummy = { .bgp = bgp };
	return bmp_bgph_find(&bmp_bgph, &dummy);
}

/*
 * BMP's record of an instance says whether the instance's delete hook ran
 * (bmp_bgp_del()). From then on BMP sends nothing of it. bgpd still runs the
 * instance for a while after the hook: its peers go down, a router ID that
 * waited for them is applied, its routes are cleared. Every way an instance
 * reaches BMP asks here: a hook that names the instance or one of its peers,
 * a sync request, and an import, which finds it by name
 * (bmp_imported_bgp_instance()). The record keeps the mark until the
 * instance is freed (bmp_bgp_inst_free()).
 */
static bool bmp_bgp_deleted(struct bgp *bgp)
{
	struct bmp_bgp *bmpbgp = bmp_bgp_find(bgp);

	return bmpbgp && bmpbgp->deleted;
}

/* the instance an import names: none while there is none of that name, or
 * once the delete hook of the one there ran
 */
static struct bgp *bmp_imported_bgp_instance(const struct bmp_imported_bgp *bib)
{
	struct bgp *bgp = bgp_lookup_by_name(bib->name);

	return bgp && !bmp_bgp_deleted(bgp) ? bgp : NULL;
}

static struct bmp_bgp *bmp_bgp_get(struct bgp *bgp)
{
	struct bmp_bgp *bmpbgp;

	bmpbgp = bmp_bgp_find(bgp);
	if (bmpbgp) {
		/* configured: a hidden default instance deleted before is back */
		bmpbgp->deleted = false;
		return bmpbgp;
	}

	bmpbgp = XCALLOC(MTYPE_BMP, sizeof(*bmpbgp));
	bmpbgp->bgp = bgp;
	bmpbgp->vrf_state = vrf_state_unknown;
	bmpbgp->mirror_qsizelimit = ~0UL;
	bmp_targets_init(&bmpbgp->targets);
	bmp_bgph_add(&bmp_bgph, bmpbgp);

	return bmpbgp;
}

static void bmp_bgp_put(struct bmp_bgp *bmpbgp)
{
	struct bmp_targets *bt;

	bmp_bgph_del(&bmp_bgph, bmpbgp);

	frr_each_safe (bmp_targets, &bmpbgp->targets, bt)
		bmp_targets_put(bt);

	XFREE(MTYPE_BMP, bmpbgp);
}

/*
 * An instance leaves the set the session syncs: it is deleted, or the target
 * no longer imports it.  The session owes nothing more of it.  A walk through
 * its tables gives its position back before they are freed and goes on with
 * the instance after it, found by the place of the instance in the imports;
 * so this runs while the import is still listed.  An afi/safi that still
 * waits for a sync of the instance finds the instances it waits for when its
 * walk starts, and goes live where none is left (bmp_wrsync()).
 */
static void bmp_sync_instance_leaves(struct bmp *bmp, struct bgp *bgp)
{
	afi_t afi = bmp->syncafi;
	safi_t safi = bmp->syncsafi;
	struct bgp *next;

	if (afi == AFI_MAX || bmp->sync_bgp != bgp)
		return;

	bmp_syncpos_reset(bmp, afi);
	next = bmp_get_next_bgp(bmp->targets, bgp, afi, safi);
	if (!next)
		bmp_update_syncro_set(bmp, afi, safi, BMP_AFI_LIVE);
	bmp->sync_bgp = next;
	if (next)
		bmp_sync_requests_prune(bmp->targets, afi, safi);
	/* nothing was written: start the next instance or afi/safi now */
	pullwr_bump(bmp->pullwr);
}

/*
 * An imported instance leaves the target: the import is removed, or the
 * instance is deleted.  The target's sessions get its Peer Down, unless the
 * last state they got of it is down already (its VRF went down), and their
 * syncs go on without it.  The state stays down: a VRF instance that comes
 * back under the same import is up again through bmp_bgp_update_vrf_status().
 * Runs while the import is still listed (bmp_sync_instance_leaves()).
 */
static void bmp_imported_bgp_leaves(struct bmp_targets *bt, struct bmp_imported_bgp *bib,
				    struct bgp *bgp)
{
	struct bmp *bmp;

	if (bib->vrf_state != vrf_state_down)
		bmp_send_peerdown_vrf_per_instance(bt, bgp);
	bib->vrf_state = vrf_state_down;
	frr_each (bmp_session, &bt->sessions, bmp)
		bmp_sync_instance_leaves(bmp, bgp);
}

/*
 * An imported instance is deleted. Its established neighbors go down after
 * the delete hook, when nothing of the instance reaches a collector any more:
 * their Peer Downs go out here, before the Peer Down of its Loc-RIB. They
 * report the end of monitoring, now: the sessions are still up, the reason
 * and time of their last change of state are those of an earlier event.
 */
static void bmp_imported_bgp_deleted(struct bmp_targets *bt, struct bmp_imported_bgp *bib,
				     struct bgp *bgp)
{
	struct listnode *node;
	struct peer *peer;
	struct stream *s;

	for (ALL_LIST_ELEMENTS_RO(bgp->peer, node, peer)) {
		if (!peer_established(peer->connection))
			continue;
		s = bmp_peerstate_event(peer, true, BMP_DOWN_MONITORING_ENDS);
		if (!s)
			continue;
		bmp_send_bt(bt, s);
		stream_free(s);
	}
	bmp_imported_bgp_leaves(bt, bib, bgp);
}

/*
 * The delete hook, called from bgp_delete() while the instance is whole: it
 * has its RD, its peers and its tables. The collectors get the last of the
 * instance now. The targets that import it send the Peer Downs of its
 * neighbors and of its Loc-RIB, its own targets end their sessions. Then a
 * new record of the instance marks it deleted (bmp_bgp_deleted()).
 */
static int bmp_bgp_del(struct bgp *bgp)
{
	struct bmp_bgp *bmpbgp = bmp_bgp_find(bgp);
	struct bmp_bgp *importer;
	struct bmp_imported_bgp *bib;
	struct bmp_targets *bt;

	/* a hidden instance is deleted once more when bgpd ends */
	if (bmpbgp && bmpbgp->deleted)
		return 0;

	/* targets of other instances that import this one */
	frr_each (bmp_bgph, &bmp_bgph, importer)
		frr_each (bmp_targets, &importer->targets, bt) {
			bib = bmp_imported_bgp_find(bt, bgp->name);
			if (bib)
				bmp_imported_bgp_deleted(bt, bib, bgp);
		}

	/* the record of its configuration goes, a record of the deletion stays */
	if (bmpbgp)
		bmp_bgp_put(bmpbgp);
	bmpbgp = bmp_bgp_get(bgp);
	bmpbgp->deleted = true;
	return 0;
}

/* the instance is freed: an instance made later at its address is another */
static int bmp_bgp_inst_free(struct bgp *bgp)
{
	struct bmp_bgp *bmpbgp = bmp_bgp_find(bgp);

	if (bmpbgp)
		bmp_bgp_put(bmpbgp);
	return 0;
}

static void bmp_bgp_peer_vrf(struct bmp_bgp_peer *bbpeer, struct bgp *bgp)
{
	struct peer *peer = bgp->peer_self;
	uint16_t send_holdtime;
	as_t local_as;
	struct stream *s;
	size_t open_len;

	send_holdtime = peer_cfg_holdtime(peer);

	/* local-as Change */
	if (peer->change_local_as)
		local_as = peer->change_local_as;
	else
		local_as = peer->local_as;

	s = bgp_open_make(peer->connection, send_holdtime, local_as, &peer->local_id);
	open_len = stream_get_endp(s);
	bmp_open_save(&bbpeer->open_rx[UNKNOWN], s, open_len);
	stream_free(s);

	/* rfc9069#section-5.2 : Received OPEN Message: Repeat of the same sent OPEN message */
	s = bgp_open_make(peer->connection, send_holdtime, local_as, &peer->local_id);
	open_len = stream_get_endp(s);
	bmp_open_save(&bbpeer->open_tx[UNKNOWN], s, open_len);
	stream_free(s);
}

/* update the vrf status of the bmpbgp struct for vrf peer up/down
 *
 * A view has no VRF: its Loc-RIB is up while the instance exists.
 * Otherwise force sets the state, and if force is unknown, zebra's vrf
 * state does.
 *
 * returns true if state has changed
 */
bool bmp_bgp_update_vrf_status(enum bmp_vrf_state *vrf_state, struct bgp *bgp,
			       enum bmp_vrf_state force)
{
	enum bmp_vrf_state old_state;
	struct bmp_bgp_peer *bbpeer;
	struct peer *peer;
	struct vrf *vrf;
	bool changed;

	if (!vrf_state || !bgp)
		return false;

	old_state = *vrf_state;

	vrf = bgp_vrf_lookup_by_instance_type(bgp);
	if (bgp->inst_type == BGP_INSTANCE_TYPE_VIEW)
		*vrf_state = vrf_state_up;
	else
		*vrf_state = force != vrf_state_unknown ? force
			     : vrf_is_enabled(vrf)	? vrf_state_up
							: vrf_state_down;

	changed = old_state != *vrf_state;
	if (changed) {
		peer = bgp->peer_self;
		if (*vrf_state == vrf_state_up) {
			bbpeer = bmp_bgp_peer_get(peer);
			if (bbpeer)
				bmp_bgp_peer_vrf(bbpeer, bgp);
		} else {
			bbpeer = bmp_bgp_peer_find(peer);
			if (bbpeer) {
				bmp_bgp_peer_clear_opens(bbpeer);
				bmp_peerh_del(&bmp_peerh, bbpeer);
				XFREE(MTYPE_BMP_PEER, bbpeer);
			}
		}
	}

	return changed;
}

/* Copy the neighbor address and leave the port zero. The port is not a
 * BMP peer discriminator: incoming and outgoing sockets differ only there.
 */
static void bmp_remote_addr(union sockunion *dst, const union sockunion *src)
{
	memset(dst, 0, sizeof(*dst));
	if (!src)
		return;

	switch (src->sa.sa_family) {
	case AF_INET:
		dst->sa.sa_family = AF_INET;
		dst->sin.sin_addr = src->sin.sin_addr;
		break;
	case AF_INET6:
		dst->sa.sa_family = AF_INET6;
		dst->sin6.sin6_addr = src->sin6.sin6_addr;
		dst->sin6.sin6_scope_id = src->sin6.sin6_scope_id;
		break;
	default:
		break;
	}
}

/* Key is the BGP instance's vrf_id plus the neighbor address in su_remote,
 * without the port. Loc-RIB has no su_remote, so its address stays zero.
 * Returns false when a real neighbor has no su_remote yet.
 */
static bool bmp_bgp_peer_set_key(struct bmp_bgp_peer *bbpeer, struct peer *peer)
{
	memset(bbpeer, 0, sizeof(*bbpeer));
	bbpeer->vrf_id = peer->bgp->vrf_id;

	if (peer->bgp->peer_self == peer)
		return true;

	if (!peer->connection->su_remote)
		return false;

	bmp_remote_addr(&bbpeer->remote, peer->connection->su_remote);

	return true;
}

static struct bmp_bgp_peer *bmp_bgp_peer_find(struct peer *peer)
{
	struct bmp_bgp_peer dummy;

	if (!bmp_bgp_peer_set_key(&dummy, peer))
		return NULL;

	return bmp_peerh_find(&bmp_peerh, &dummy);
}

static struct bmp_bgp_peer *bmp_bgp_peer_get(struct peer *peer)
{
	struct bmp_bgp_peer *bbpeer, dummy;

	if (!bmp_bgp_peer_set_key(&dummy, peer))
		return NULL;

	bbpeer = bmp_peerh_find(&bmp_peerh, &dummy);
	if (bbpeer)
		return bbpeer;

	bbpeer = XCALLOC(MTYPE_BMP_PEER, sizeof(*bbpeer));
	bbpeer->vrf_id = dummy.vrf_id;
	bbpeer->remote = dummy.remote;
	bmp_peerh_add(&bmp_peerh, bbpeer);

	return bbpeer;
}

/* True when some other still-live peer in this VRF has the same neighbor
 * address. Dual TCP connections (the config peer and its doppelganger)
 * share one bmp_bgp_peer and must not free it while either remains.
 */
static bool bmp_bgp_peer_addr_in_use(struct peer *peer)
{
	struct listnode *bnode, *node;
	struct bgp *bgp;
	struct peer *other;
	union sockunion want, got;

	if (peer->bgp->peer_self == peer)
		return false;

	if (!peer->connection->su_remote)
		return false;

	bmp_remote_addr(&want, peer->connection->su_remote);
	for (ALL_LIST_ELEMENTS_RO(bm->bgp, bnode, bgp)) {
		if (bgp->vrf_id != peer->bgp->vrf_id)
			continue;

		for (ALL_LIST_ELEMENTS_RO(bgp->peer, node, other)) {
			if (other == peer || !other->connection ||
			    other->connection->status == Deleted)
				continue;
			if (!other->connection->su_remote)
				continue;

			bmp_remote_addr(&got, other->connection->su_remote);
			if (sockunion_cmp(&want, &got) == 0)
				return true;
		}
	}

	return false;
}

struct bmp_targets *bmp_targets_find1(struct bgp *bgp, const char *name)
{
	struct bmp_bgp *bmpbgp = bmp_bgp_find(bgp);
	struct bmp_targets dummy;

	if (!bmpbgp)
		return NULL;
	dummy.name = (char *)name;
	return bmp_targets_find(&bmpbgp->targets, &dummy);
}

struct bmp_targets *bmp_targets_get(struct bgp *bgp, const char *name)
{
	struct bmp_targets *bt;
	afi_t afi;
	safi_t safi;

	bt = bmp_targets_find1(bgp, name);
	if (bt)
		return bt;

	bt = XCALLOC(MTYPE_BMP_TARGETS, sizeof(*bt));
	bt->name = XSTRDUP(MTYPE_BMP_TARGETSNAME, name);
	bt->bgp = bgp;
	bt->bmpbgp = bmp_bgp_get(bgp);
	bt->stats_send_experimental = true;
	FOREACH_AFI_SAFI (afi, safi)
		bt->bgp_request_sync[afi][safi] = false;
	bmp_session_init(&bt->sessions);
	bmp_rbtree_init(&bt->updhash);
	bmp_fanq_init(&bt->updlist, &bmp_queue_ops, &bt->updhash);
	bmp_rbtree_init(&bt->locupdhash);
	bmp_fanq_init(&bt->locupdlist, &bmp_queue_ops, &bt->locupdhash);
	bmp_fanq_init(&bt->mirrorq, &bmp_mirrorq_ops, NULL);
	bmp_actives_init(&bt->actives);
	bmp_listeners_init(&bt->listeners);
	bmp_imported_bgps_init(&bt->imported_bgps);

	QOBJ_REG(bt, bmp_targets);
	bmp_targets_add(&bt->bmpbgp->targets, bt);
	return bt;
}

static void bmp_imported_bgp_free(struct bmp_imported_bgp *bib)
{
	if (bib->name)
		XFREE(MTYPE_BMP_IMPORTED_BGP, bib->name);
	XFREE(MTYPE_BMP_IMPORTED_BGP, bib);
}

void bmp_targets_put(struct bmp_targets *bt)
{
	struct bmp *bmp;
	struct bmp_active *ba;
	struct bmp_listener *bl;
	struct bmp_imported_bgp *bib;
	afi_t afi;
	safi_t safi;

	event_cancel(&bt->t_stats);

	frr_each_safe (bmp_listeners, &bt->listeners, bl)
		bmp_listener_put(bl);
	frr_each_safe (bmp_actives, &bt->actives, ba)
		bmp_active_put(ba);

	frr_each_safe(bmp_session, &bt->sessions, bmp) {
		bmp_close(bmp);
		bmp_free(bmp);
	}

	bmp_targets_del(&bt->bmpbgp->targets, bt);
	QOBJ_UNREG(bt);

	/* this target no longer drives Adj-RIB-In maintenance; free what no
	 * other consumer needs
	 */
	FOREACH_AFI_SAFI (afi, safi) {
		if (CHECK_FLAG(bt->afimon[afi][safi], BMP_MON_PREPOLICY))
			bmp_adj_in_release(bt, afi, safi);
	}

	frr_each_safe (bmp_imported_bgps, &bt->imported_bgps, bib)
		bmp_imported_bgp_free(bib);

	bmp_imported_bgps_fini(&bt->imported_bgps);
	bmp_listeners_fini(&bt->listeners);
	bmp_actives_fini(&bt->actives);
	/* the sessions are closed: the queues are empty */
	bmp_fanq_fini(&bt->updlist);
	bmp_rbtree_fini(&bt->updhash);
	bmp_fanq_fini(&bt->locupdlist);
	bmp_rbtree_fini(&bt->locupdhash);
	bmp_fanq_fini(&bt->mirrorq);

	XFREE(MTYPE_BMP_ACLNAME, bt->acl_name);
	XFREE(MTYPE_BMP_ACLNAME, bt->acl6_name);
	XFREE(MTYPE_BMP_INITIATION, bt->sysdescr);
	XFREE(MTYPE_BMP_INITIATION, bt->sysname);
	bmp_session_fini(&bt->sessions);

	XFREE(MTYPE_BMP_TARGETSNAME, bt->name);
	XFREE(MTYPE_BMP_TARGETS, bt);
}

static struct bmp_listener *bmp_listener_find(struct bmp_targets *bt,
					      const union sockunion *su,
					      int port)
{
	struct bmp_listener dummy;
	dummy.addr = *su;
	dummy.port = port;
	return bmp_listeners_find(&bt->listeners, &dummy);
}

static struct bmp_listener *bmp_listener_get(struct bmp_targets *bt,
					     const union sockunion *su,
					     int port)
{
	struct bmp_listener *bl = bmp_listener_find(bt, su, port);

	if (bl)
		return bl;

	bl = XCALLOC(MTYPE_BMP_LISTENER, sizeof(*bl));
	bl->targets = bt;
	bl->addr = *su;
	bl->port = port;
	bl->sock = -1;

	bmp_listeners_add(&bt->listeners, bl);
	return bl;
}

static struct bmp_imported_bgp *bmp_imported_bgp_find(struct bmp_targets *bt, char *name)
{
	struct bmp_imported_bgp dummy;

	dummy.name = name;
	return bmp_imported_bgps_find(&bt->imported_bgps, &dummy);
}

static void bmp_send_all_bgp(struct peer *peer, bool down)
{
	struct bmp_bgp *bmpbgp = bmp_bgp_find(peer->bgp);
	struct bgp *bgp_vrf;
	struct listnode *node;
	struct stream *s = NULL;
	struct bmp_targets *bt;

	if (bmp_bgp_deleted(peer->bgp))
		return;

	s = bmp_peerstate(peer, down);
	if (!s)
		return;

	if (bmpbgp) {
		frr_each (bmp_targets, &bmpbgp->targets, bt)
			bmp_send_bt(bt, s);
	}
	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp_vrf)) {
		bmpbgp = bmp_bgp_find(bgp_vrf);
		if (!bmpbgp)
			continue;
		frr_each (bmp_targets, &bmpbgp->targets, bt) {
			if (bgp_vrf == peer->bgp || !bmp_imported_bgp_find(bt, peer->bgp->name))
				continue;
			bmp_send_bt(bt, s);
		}
	}
	stream_free(s);
}

static void bmp_imported_bgp_put(struct bmp_targets *bt, struct bmp_imported_bgp *bib)
{
	bmp_imported_bgps_del(&bt->imported_bgps, bib);
	bmp_imported_bgp_free(bib);
}

static struct bmp_imported_bgp *bmp_imported_bgp_get(struct bmp_targets *bt, char *name)
{
	struct bmp_imported_bgp *bib = bmp_imported_bgp_find(bt, name);
	afi_t afi;
	safi_t safi;

	if (bib)
		return bib;

	bib = XCALLOC(MTYPE_BMP_IMPORTED_BGP, sizeof(*bib));
	if (name)
		bib->name = XSTRDUP(MTYPE_BMP_IMPORTED_BGP, name);
	bib->vrf_state = vrf_state_unknown;
	FOREACH_AFI_SAFI (afi, safi)
		bib->bgp_request_sync[afi][safi] = false;

	bib->targets = bt;
	bmp_imported_bgps_add(&bt->imported_bgps, bib);

	return bib;
}

static void bmp_listener_start(struct bmp_listener *bl)
{
	int sock, ret;

	sock = socket(bl->addr.sa.sa_family, SOCK_STREAM, 0);
	if (sock < 0)
		return;

	sockopt_reuseaddr(sock);
	sockopt_reuseport(sock);
	sockopt_v6only(bl->addr.sa.sa_family, sock);
	set_cloexec(sock);

	ret = sockunion_bind(sock, &bl->addr, bl->port, &bl->addr);
	if (ret < 0)
		goto out_sock;

	ret = listen(sock, 3);
	if (ret < 0)
		goto out_sock;

	bl->sock = sock;
	event_add_read(bm->master, bmp_accept, bl, sock, &bl->t_accept);
	return;
out_sock:
	close(sock);
}

static void bmp_listener_stop(struct bmp_listener *bl)
{
	event_cancel(&bl->t_accept);

	if (bl->sock != -1)
		close(bl->sock);
	bl->sock = -1;
}

struct bmp_active *bmp_active_find(struct bmp_targets *bt, const char *hostname, int port)
{
	struct bmp_active dummy;
	dummy.hostname = (char *)hostname;
	dummy.port = port;
	return bmp_actives_find(&bt->actives, &dummy);
}

struct bmp_active *bmp_active_get(struct bmp_targets *bt, const char *hostname, int port)
{
	struct bmp_active *ba;

	ba = bmp_active_find(bt, hostname, port);
	if (ba)
		return ba;

	ba = XCALLOC(MTYPE_BMP_ACTIVE, sizeof(*ba));
	ba->targets = bt;
	ba->hostname = XSTRDUP(MTYPE_TMP, hostname);
	ba->port = port;
	ba->minretry = BMP_DFLT_MINRETRY;
	ba->maxretry = BMP_DFLT_MAXRETRY;
	ba->socket = -1;

	bmp_actives_add(&bt->actives, ba);
	return ba;
}

void bmp_active_put(struct bmp_active *ba)
{
	/* a lookup still out would answer into the freed connection */
	resolver_cancel(&ba->resq);
	event_cancel(&ba->t_timer);
	event_cancel(&ba->t_read);
	event_cancel(&ba->t_write);

	bmp_actives_del(&ba->targets->actives, ba);

	if (ba->bmp) {
		ba->bmp->active = NULL;
		bmp_close(ba->bmp);
		bmp_free(ba->bmp);
	}
	if (ba->socket != -1)
		close(ba->socket);

	XFREE(MTYPE_TMP, ba->ifsrc);
	XFREE(MTYPE_TMP, ba->hostname);
	XFREE(MTYPE_BMP_ACTIVE, ba);
}

static void bmp_active_setup(struct bmp_active *ba);

static void bmp_active_connect(struct bmp_active *ba)
{
	enum connect_result res;
	struct interface *ifp;
	vrf_id_t vrf_id = VRF_DEFAULT;
	int res_bind;

	for (; ba->addrpos < ba->addrtotal; ba->addrpos++) {
		if (ba->ifsrc) {
			if (ba->targets && ba->targets->bgp)
				vrf_id = ba->targets->bgp->vrf_id;

			/* find interface and related */
			/* address with same family   */
			ifp = if_lookup_by_name(ba->ifsrc, vrf_id);
			if (!ifp) {
				zlog_warn("bmp[%s]: failed to find interface",
					  ba->ifsrc);
				continue;
			}

			if (bgp_update_address(ifp, &ba->addrs[ba->addrpos],
					       &ba->addrsrc)){
				zlog_warn("bmp[%s]: failed to find matching address",
					  ba->ifsrc);
				continue;
			}
			zlog_info("bmp[%s]: selected source address : %pSU",
				  ba->ifsrc, &ba->addrsrc);
		}

		ba->socket = sockunion_socket(&ba->addrs[ba->addrpos]);
		if (ba->socket < 0) {
			zlog_warn("bmp[%s]: failed to create socket",
				  ba->hostname);
			continue;
		}

		set_nonblocking(ba->socket);

		if (!sockunion_is_null(&ba->addrsrc)) {
			res_bind = sockunion_bind(ba->socket, &ba->addrsrc, 0,
						  &ba->addrsrc);
			if (res_bind < 0) {
				zlog_warn(
					"bmp[%s]: no bind currently to source address %pSU:%d",
					ba->hostname, &ba->addrsrc, ba->port);
				close(ba->socket);
				ba->socket = -1;
				sockunion_init(&ba->addrsrc);
				continue;
			}
		}


		res = sockunion_connect(ba->socket, &ba->addrs[ba->addrpos], htons(ba->port));
		switch (res) {
		case connect_error:
			zlog_warn("bmp[%s]: failed to connect to %pSU:%d",
				  ba->hostname, &ba->addrs[ba->addrpos],
				  ba->port);
			close(ba->socket);
			ba->socket = -1;
			sockunion_init(&ba->addrsrc);
			continue;
		case connect_success:
			zlog_info("bmp[%s]: connected to  %pSU:%d",
				  ba->hostname, &ba->addrs[ba->addrpos],
				  ba->port);
			break;
		case connect_in_progress:
			zlog_warn("bmp[%s]: connect in progress  %pSU:%d",
				  ba->hostname, &ba->addrs[ba->addrpos],
				  ba->port);
			bmp_active_setup(ba);
			return;
		}
	}

	/* exhausted all addresses */
	ba->curretry += ba->curretry / 2;
	bmp_active_setup(ba);
}

static void bmp_active_resolved(struct resolver_query *resq, const char *errstr,
				int numaddrs, union sockunion *addr)
{
	struct bmp_active *ba = container_of(resq, struct bmp_active, resq);
	unsigned i;

	if (numaddrs <= 0) {
		zlog_warn("bmp[%s]: hostname resolution failed: %s",
			  ba->hostname, errstr);
		ba->last_err = errstr;
		ba->curretry += ba->curretry / 2;
		ba->addrpos = 0;
		ba->addrtotal = 0;
		bmp_active_setup(ba);
		return;
	}

	if (numaddrs > (int)array_size(ba->addrs))
		numaddrs = array_size(ba->addrs);

	ba->addrpos = 0;
	ba->addrtotal = numaddrs;
	for (i = 0; i < ba->addrtotal; i++)
		memcpy(&ba->addrs[i], &addr[i], sizeof(ba->addrs[0]));

	bmp_active_connect(ba);
}

static void bmp_active_thread(struct event *t)
{
	struct bmp_active *ba = EVENT_ARG(t);
	socklen_t slen;
	int status, ret;

	/* all 3 end up here, though only timer or read+write are active
	 * at a time */
	event_cancel(&ba->t_timer);
	event_cancel(&ba->t_read);
	event_cancel(&ba->t_write);

	ba->last_err = NULL;

	if (ba->socket == -1) {
		resolver_resolve(&ba->resq, AF_UNSPEC, ba->hostname, bmp_active_resolved);
		return;
	}

	slen = sizeof(status);
	ret = getsockopt(ba->socket, SOL_SOCKET, SO_ERROR, (void *)&status,
			 &slen);

	if (ret < 0 || status != 0) {
		ba->last_err = strerror(status);
		zlog_warn("bmp[%s]: failed to connect to %pSU:%d: %s",
			  ba->hostname, &ba->addrs[ba->addrpos], ba->port,
			  ba->last_err);
		goto out_next;
	}

	zlog_warn("bmp[%s]: outbound connection to %pSU:%d", ba->hostname,
		  &ba->addrs[ba->addrpos], ba->port);

	ba->bmp = bmp_open(ba->targets, ba->socket);
	if (!ba->bmp)
		goto out_next;

	ba->bmp->active = ba;
	ba->socket = -1;
	ba->curretry = ba->minretry;
	return;

out_next:
	close(ba->socket);
	ba->socket = -1;
	ba->addrpos++;
	bmp_active_connect(ba);
}

static void bmp_active_disconnected(struct bmp_active *ba)
{
	ba->bmp = NULL;
	bmp_active_setup(ba);
}

static void bmp_active_setup(struct bmp_active *ba)
{
	event_cancel(&ba->t_timer);
	event_cancel(&ba->t_read);
	event_cancel(&ba->t_write);

	if (ba->bmp)
		return;
	if (ba->resq.callback)
		return;

	if (ba->curretry > ba->maxretry)
		ba->curretry = ba->maxretry;

	if (ba->socket == -1)
		event_add_timer_msec(bm->master, bmp_active_thread, ba,
				     ba->curretry, &ba->t_timer);
	else {
		event_add_read(bm->master, bmp_active_thread, ba, ba->socket,
			       &ba->t_read);
		event_add_write(bm->master, bmp_active_thread, ba, ba->socket,
				&ba->t_write);
	}
}

/*
 * The configuration of BMP: one setter per setting, called by the classic
 * commands below and by the model (bgpd/bgp_bmp_model.c). A sweep ends
 * every object of its kind that keep does not keep.
 */

void bmp_mirror_limit_set(struct bgp *bgp, size_t limit)
{
	struct bmp_bgp *bmpbgp = bmp_bgp_get(bgp);

	bmpbgp->mirror_qsizelimit = limit;
}

size_t bmp_mirror_limit(struct bgp *bgp)
{
	struct bmp_bgp *bmpbgp = bmp_bgp_find(bgp);

	return bmpbgp ? bmpbgp->mirror_qsizelimit : BMP_MIRROR_UNLIMITED;
}

void bmp_targets_sweep(struct bgp *bgp, bool (*keep)(const char *name, void *arg), void *arg)
{
	struct bmp_bgp *bmpbgp = bmp_bgp_find(bgp);
	struct bmp_targets *bt;

	if (!bmpbgp)
		return;
	frr_each_safe (bmp_targets, &bmpbgp->targets, bt)
		if (!keep(bt->name, arg))
			bmp_targets_put(bt);
}

void bmp_targets_acl_set(struct bmp_targets *bt, bool ipv6, const char *name)
{
	char **what = ipv6 ? &bt->acl6_name : &bt->acl_name;

	XFREE(MTYPE_BMP_ACLNAME, *what);
	if (name)
		*what = XSTRDUP(MTYPE_BMP_ACLNAME, name);
}

bool bmp_targets_initiation_set(struct bmp_targets *bt, bool sysname, const char *text)
{
	char **what = sysname ? &bt->sysname : &bt->sysdescr;

	if (text && strlen(text) > BMP_INIT_INFO_SYS_MAX_LEN)
		return false;
	XFREE(MTYPE_BMP_INITIATION, *what);
	if (text)
		*what = XSTRDUP(MTYPE_BMP_INITIATION, text);
	return true;
}

void bmp_targets_stats_set(struct bmp_targets *bt, uint32_t msec)
{
	event_cancel(&bt->t_stats);
	bt->stat_msec = msec;
	if (bt->stat_msec)
		event_add_timer_msec(bm->master, bmp_stats, bt, bt->stat_msec, &bt->t_stats);
}

void bmp_targets_stats_experimental_set(struct bmp_targets *bt, bool on)
{
	bt->stats_send_experimental = on;
}

void bmp_targets_monitor_set(struct bmp_targets *bt, afi_t afi, safi_t safi, uint8_t flag, bool on)
{
	uint8_t prev = bt->afimon[afi][safi];
	struct bmp *bmp;

	if (on)
		SET_FLAG(bt->afimon[afi][safi], flag);
	else
		UNSET_FLAG(bt->afimon[afi][safi], flag);

	if (prev == bt->afimon[afi][safi])
		return;

	if (flag == BMP_MON_PREPOLICY) {
		if (on)
			bmp_adj_in_ensure(bt, afi, safi);
		else
			bmp_adj_in_release(bt, afi, safi);
	}

	frr_each (bmp_session, &bt->sessions, bmp) {
		bmp_update_syncro(bmp, afi, safi, NULL);
		/* wake the session's write loop, otherwise the requested
		 * table sync only starts when unrelated traffic does it
		 */
		pullwr_bump(bmp->pullwr);
	}
}

void bmp_targets_mirror_set(struct bmp_targets *bt, bool on)
{
	struct bmp *bmp;

	if (bt->mirror == on)
		return;

	bt->mirror = on;
	if (bt->mirror)
		return;

	frr_each (bmp_session, &bt->sessions, bmp) {
		struct bmp_mirrorq *bmq;

		while ((bmq = bmp_pull_mirror(bmp)))
			if (!bmq->refcount)
				XFREE(MTYPE_BMP_MIRRORQ, bmq);
	}
}

void bmp_targets_import_set(struct bmp_targets *bt, const char *name)
{
	struct bmp_imported_bgp *bib;
	struct bgp *bgp;
	struct bmp *bmp;
	afi_t afi;
	safi_t safi;

	bib = bmp_imported_bgp_find(bt, (char *)name);
	if (bib)
		return;

	bib = bmp_imported_bgp_get(bt, (char *)name);
	bgp = bmp_imported_bgp_instance(bib);
	if (!bgp)
		return;

	FOREACH_AFI_SAFI (afi, safi) {
		if (!CHECK_FLAG(bt->afimon[afi][safi], BMP_MON_PREPOLICY))
			continue;
		if (!bmp_prepolicy_covers(bgp, afi, safi, bt))
			bmp_adj_in_refresh_bgp(bgp, afi, safi);
	}

	frr_each (bmp_session, &bt->sessions, bmp) {
		if (bmp->state != BMP_PeerUp && bmp->state != BMP_Run)
			continue;
		bmp_send_peerup_per_instance(bmp, bgp);
		bmp_send_peerup_vrf_per_instance(bmp, &bib->vrf_state, bgp);
		FOREACH_AFI_SAFI (afi, safi)
			bmp_update_syncro(bmp, afi, safi, bgp);
		/* wake the session's write loop, otherwise the requested
		 * table sync only starts when unrelated traffic does it
		 */
		pullwr_bump(bmp->pullwr);
	}
}

bool bmp_targets_import_unset(struct bmp_targets *bt, const char *name)
{
	struct bmp_imported_bgp *bib;
	struct bgp *bgp;
	afi_t afi;
	safi_t safi;

	bib = bmp_imported_bgp_find(bt, (char *)name);
	if (!bib)
		return false;
	/* an instance that is gone has left the sessions' walks and
	 * has nothing to say Peer Down for: only the import goes
	 */
	bgp = bmp_imported_bgp_instance(bib);
	if (bgp)
		bmp_imported_bgp_leaves(bt, bib, bgp);
	bmp_imported_bgp_put(bt, bib);
	if (!bgp)
		return true;
	FOREACH_AFI_SAFI (afi, safi) {
		if (CHECK_FLAG(bt->afimon[afi][safi], BMP_MON_PREPOLICY))
			bmp_adj_in_release_bgp(bgp, afi, safi);
	}
	return true;
}

void bmp_targets_imports_sweep(struct bmp_targets *bt, bool (*keep)(const char *name, void *arg),
			       void *arg)
{
	struct bmp_imported_bgp *bib, *next;

	/* an unset frees the entry: the next one is taken before */
	for (bib = bmp_imported_bgps_first(&bt->imported_bgps); bib; bib = next) {
		next = bmp_imported_bgps_next(&bt->imported_bgps, bib);
		if (!keep(bib->name, arg))
			bmp_targets_import_unset(bt, bib->name);
	}
}

void bmp_targets_listener_set(struct bmp_targets *bt, const union sockunion *su, int port)
{
	struct bmp_listener *bl = bmp_listener_get(bt, su, port);

	if (bl->sock == -1)
		bmp_listener_start(bl);
}

bool bmp_targets_listener_unset(struct bmp_targets *bt, const union sockunion *su, int port)
{
	struct bmp_listener *bl = bmp_listener_find(bt, su, port);

	if (!bl)
		return false;
	bmp_listener_put(bl);
	return true;
}

void bmp_targets_listeners_sweep(struct bmp_targets *bt,
				 bool (*keep)(const union sockunion *su, int port, void *arg),
				 void *arg)
{
	struct bmp_listener *bl;

	frr_each_safe (bmp_listeners, &bt->listeners, bl)
		if (!keep(&bl->addr, bl->port, arg))
			bmp_listener_put(bl);
}

void bmp_active_config_set(struct bmp_active *ba, unsigned int minretry, unsigned int maxretry,
			   const char *ifsrc)
{
	if (!ifsrc != !ba->ifsrc || (ifsrc && strcmp(ifsrc, ba->ifsrc))) {
		XFREE(MTYPE_TMP, ba->ifsrc);
		if (ifsrc)
			ba->ifsrc = XSTRDUP(MTYPE_TMP, ifsrc);
		/* the address of the old source binds no further connection */
		sockunion_init(&ba->addrsrc);
	}
	ba->minretry = minretry;
	ba->maxretry = maxretry;
	ba->curretry = ba->minretry;
	bmp_active_setup(ba);
}

void bmp_targets_actives_sweep(struct bmp_targets *bt,
			       bool (*keep)(const char *hostname, int port, void *arg), void *arg)
{
	struct bmp_active *ba;

	frr_each_safe (bmp_actives, &bt->actives, ba)
		if (!keep(ba->hostname, ba->port, arg))
			bmp_active_put(ba);
}

static struct cmd_node bmp_node = {
	.name = "bmp",
	.node = BMP_NODE,
	.parent_node = BGP_NODE,
	.prompt = "%s(config-bgp-bmp)# "
};

static void bmp_targets_autocomplete(vector comps, struct cmd_token *token)
{
	struct bgp *bgp;
	struct bmp_targets *target;
	struct listnode *node;

	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp)) {
		struct bmp_bgp *bmpbgp = bmp_bgp_find(bgp);

		if (!bmpbgp)
			continue;

		frr_each_safe (bmp_targets, &bmpbgp->targets, target)
			vector_set(comps,
				   XSTRDUP(MTYPE_COMPLETION, target->name));
	}
}

static const struct cmd_variable_handler bmp_targets_var_handlers[] = {
	{.tokenname = "BMPTARGETS", .completions = bmp_targets_autocomplete},
	{.completions = NULL}};

#define BMP_STR "BGP Monitoring Protocol\n"

#include "bgpd/bgp_bmp_clippy.c"

DEFPY_NOSH(bmp_targets_main,
      bmp_targets_cmd,
      "bmp targets BMPTARGETS",
      BMP_STR
      "Create BMP target group\n"
      "Name of the BMP target group\n")
{
	VTY_DECLVAR_CONTEXT(bgp, bgp);
	struct bmp_targets *bt;

	bt = bmp_targets_get(bgp, bmptargets);

	VTY_PUSH_CONTEXT_SUB(BMP_NODE, bt);
	return CMD_SUCCESS;
}

DEFPY(no_bmp_targets_main,
      no_bmp_targets_cmd,
      "no bmp targets BMPTARGETS",
      NO_STR
      BMP_STR
      "Delete BMP target group\n"
      "Name of the BMP target group\n")
{
	VTY_DECLVAR_CONTEXT(bgp, bgp);
	struct bmp_targets *bt;

	bt = bmp_targets_find1(bgp, bmptargets);
	if (!bt) {
		vty_out(vty, "%% BMP target group not found\n");
		return CMD_WARNING;
	}
	bmp_targets_put(bt);
	return CMD_SUCCESS;
}

DEFPY(bmp_import_vrf,
      bmp_import_vrf_cmd,
      "[no] bmp import-vrf-view VRFNAME$vrfname",
      NO_STR
      BMP_STR
      "Import BMP information from another VRF\n"
      "Specify the VRF or view instance name\n")
{
	VTY_DECLVAR_CONTEXT_SUB(bmp_targets, bt);

	if (!bt->bgp) {
		vty_out(vty, "%% BMP target, BGP instance not found\n");
		return CMD_WARNING;
	}
	if ((bt->bgp->name == NULL && vrfname == NULL) ||
	    (bt->bgp->name && vrfname && strmatch(vrfname, bt->bgp->name))) {
		vty_out(vty, "%% BMP target, can not import our own BGP instance\n");
		return CMD_WARNING;
	}
	if (no) {
		if (!bmp_targets_import_unset(bt, vrfname)) {
			vty_out(vty, "%% BMP imported BGP instance not found\n");
			return CMD_WARNING;
		}
		return CMD_SUCCESS;
	}
	bmp_targets_import_set(bt, vrfname);
	return CMD_SUCCESS;
}

DEFPY(bmp_listener_main,
      bmp_listener_cmd,
      "bmp listener <X:X::X:X|A.B.C.D> port (1-65535)",
      BMP_STR
      "Listen for inbound BMP connections\n"
      "IPv6 address to listen on\n"
      "IPv4 address to listen on\n"
      "TCP Port number\n"
      "TCP Port number\n")
{
	VTY_DECLVAR_CONTEXT_SUB(bmp_targets, bt);

	bmp_targets_listener_set(bt, listener, port);
	return CMD_SUCCESS;
}

DEFPY(no_bmp_listener_main,
      no_bmp_listener_cmd,
      "no bmp listener <X:X::X:X|A.B.C.D> port (1-65535)",
      NO_STR
      BMP_STR
      "Create BMP listener\n"
      "IPv6 address to listen on\n"
      "IPv4 address to listen on\n"
      "TCP Port number\n"
      "TCP Port number\n")
{
	VTY_DECLVAR_CONTEXT_SUB(bmp_targets, bt);

	if (!bmp_targets_listener_unset(bt, listener, port)) {
		vty_out(vty, "%% BMP listener not found\n");
		return CMD_WARNING;
	}
	return CMD_SUCCESS;
}

DEFPY(bmp_connect,
      bmp_connect_cmd,
      "[no] bmp connect HOSTNAME port (1-65535) {min-retry (100-86400000)|max-retry (100-86400000)} [source-interface <WORD$srcif>]",
      NO_STR
      BMP_STR
      "Actively establish connection to monitoring station\n"
      "Monitoring station hostname or address\n"
      "TCP port\n"
      "TCP port\n"
      "Minimum connection retry interval\n"
      "Minimum connection retry interval (milliseconds)\n"
      "Maximum connection retry interval\n"
      "Maximum connection retry interval (milliseconds)\n"
      "Source interface to use\n"
      "Define an interface\n")
{
	VTY_DECLVAR_CONTEXT_SUB(bmp_targets, bt);
	struct bmp_active *ba;

	if (no) {
		ba = bmp_active_find(bt, hostname, port);
		if (!ba) {
			vty_out(vty, "%% No such active connection found\n");
			return CMD_WARNING;
		}
		/* connection deletion need same hostname port and interface */
		if (ba->ifsrc || srcif)
			if ((!ba->ifsrc) || (!srcif) || !strmatch(ba->ifsrc, srcif)) {
				vty_out(vty,
					"%% No such active connection found\n");
				return CMD_WARNING;
			}
		bmp_active_put(ba);
		return CMD_SUCCESS;
	}

	ba = bmp_active_get(bt, hostname, port);
	bmp_active_config_set(ba, min_retry_str ? min_retry : ba->minretry,
			      max_retry_str ? max_retry : ba->maxretry, srcif ? srcif : ba->ifsrc);
	return CMD_SUCCESS;
}

DEFPY(bmp_acl,
      bmp_acl_cmd,
      "[no] <ip|ipv6>$af access-list ACCESSLIST_NAME$access_list",
      NO_STR
      IP_STR
      IPV6_STR
      "Access list to restrict BMP sessions\n"
      "Access list name\n")
{
	VTY_DECLVAR_CONTEXT_SUB(bmp_targets, bt);

	bmp_targets_acl_set(bt, !strcmp(af, "ipv6"), no ? NULL : access_list);
	return CMD_SUCCESS;
}

DEFPY(bmp_initiation_cfg,
      bmp_initiation_cmd,
      "bmp initiation <sysDescr|sysName>$info LINE...",
      BMP_STR
      "BMP Initiation message\n"
      "System description, by default the FRR version\n"
      "System name, by default the hostname\n"
      "String to send\n")
{
	VTY_DECLVAR_CONTEXT_SUB(bmp_targets, bt);
	int idx = 0;
	char *str;
	bool ok;

	argv_find(argv, argc, "LINE", &idx);
	str = argv_concat(argv, argc, idx);
	ok = bmp_targets_initiation_set(bt, !strcmp(info, "sysName"), str);
	XFREE(MTYPE_TMP, str);
	if (!ok) {
		vty_out(vty, "%% %s length should be at most %d chars\n", info,
			BMP_INIT_INFO_SYS_MAX_LEN);
		return CMD_WARNING_CONFIG_FAILED;
	}
	return CMD_SUCCESS;
}

DEFPY(no_bmp_initiation_cfg,
      no_bmp_initiation_cmd,
      "no bmp initiation <sysDescr|sysName>$info",
      NO_STR
      BMP_STR
      "BMP Initiation message\n"
      "System description, by default the FRR version\n"
      "System name, by default the hostname\n")
{
	VTY_DECLVAR_CONTEXT_SUB(bmp_targets, bt);

	bmp_targets_initiation_set(bt, !strcmp(info, "sysName"), NULL);
	return CMD_SUCCESS;
}

ALIAS(no_bmp_initiation_cfg,
      no_bmp_initiation_line_cmd,
      "no bmp initiation <sysDescr|sysName>$info LINE...",
      NO_STR
      BMP_STR
      "BMP Initiation message\n"
      "System description, by default the FRR version\n"
      "System name, by default the hostname\n"
      "String to send\n")

DEFPY(bmp_stats_cfg,
      bmp_stats_cmd,
      "[no] bmp stats [interval (100-86400000)]",
      NO_STR
      BMP_STR
      "Send BMP statistics messages\n"
      "Specify BMP stats interval\n"
      "Interval (milliseconds) to send BMP Stats in\n")
{
	VTY_DECLVAR_CONTEXT_SUB(bmp_targets, bt);

	bmp_targets_stats_set(bt, no ? 0 : interval_str ? interval : BMP_STAT_DEFAULT_TIMER);
	return CMD_SUCCESS;
}

DEFPY(bmp_stats_send_experimental,
      bmp_stats_send_experimental_cmd,
      "[no] bmp stats send-experimental",
      NO_STR
      BMP_STR
      "Send BMP statistics messages\n"
      "Send experimental BMP stats [65531-65534]\n")
{
	VTY_DECLVAR_CONTEXT_SUB(bmp_targets, bt);

	bmp_targets_stats_experimental_set(bt, !no);
	return CMD_SUCCESS;
}

#define BMP_POLICY_IS_LOCRIB(str) ((str)[0] == 'l') /* __l__oc-rib */
#define BMP_POLICY_IS_PRE(str) ((str)[1] == 'r')    /* p__r__e-policy */

DEFPY(bmp_monitor_cfg, bmp_monitor_cmd,
      "[no] bmp monitor <ipv4|ipv6|l2vpn> <unicast|multicast|evpn|vpn> <pre-policy|post-policy|loc-rib>$policy",
      NO_STR BMP_STR
      "Send BMP route monitoring messages\n" BGP_AF_STR BGP_AF_STR BGP_AF_STR
	      BGP_AF_STR BGP_AF_STR BGP_AF_STR BGP_AF_STR
      "Send state before policy and filter processing\n"
      "Send state with policy and filters applied\n"
      "Send state after decision process is applied\n")
{
	int index = 0;
	uint8_t flag;
	afi_t afi;
	safi_t safi;

	VTY_DECLVAR_CONTEXT_SUB(bmp_targets, bt);

	argv_find_and_parse_afi(argv, argc, &index, &afi);
	argv_find_and_parse_safi(argv, argc, &index, &safi);

	if (BMP_POLICY_IS_LOCRIB(policy))
		flag = BMP_MON_LOC_RIB;
	else if (BMP_POLICY_IS_PRE(policy))
		flag = BMP_MON_PREPOLICY;
	else
		flag = BMP_MON_POSTPOLICY;

	bmp_targets_monitor_set(bt, afi, safi, flag, !no);
	return CMD_SUCCESS;
}

DEFPY(bmp_mirror_cfg,
      bmp_mirror_cmd,
      "[no] bmp mirror",
      NO_STR
      BMP_STR
      "Send BMP route mirroring messages\n")
{
	VTY_DECLVAR_CONTEXT_SUB(bmp_targets, bt);

	bmp_targets_mirror_set(bt, !no);
	return CMD_SUCCESS;
}

DEFPY(bmp_mirror_limit_cfg,
      bmp_mirror_limit_cmd,
      "bmp mirror buffer-limit (0-4294967294)",
      BMP_STR
      "Route Mirroring settings\n"
      "Configure maximum memory used for buffered mirroring messages\n"
      "Limit in bytes\n")
{
	VTY_DECLVAR_CONTEXT(bgp, bgp);

	bmp_mirror_limit_set(bgp, buffer_limit);
	return CMD_SUCCESS;
}

DEFPY(no_bmp_mirror_limit_cfg,
      no_bmp_mirror_limit_cmd,
      "no bmp mirror buffer-limit [(0-4294967294)]",
      NO_STR
      BMP_STR
      "Route Mirroring settings\n"
      "Configure maximum memory used for buffered mirroring messages\n"
      "Limit in bytes\n")
{
	VTY_DECLVAR_CONTEXT(bgp, bgp);

	bmp_mirror_limit_set(bgp, BMP_MIRROR_UNLIMITED);
	return CMD_SUCCESS;
}


DEFPY(show_bmp,
      show_bmp_cmd,
      "show bmp",
      SHOW_STR
      BMP_STR)
{
	struct bmp_bgp *bmpbgp;
	struct bmp_targets *bt;
	struct bmp_listener *bl;
	struct bmp_active *ba;
	struct bmp *bmp;
	struct ttable *tt;
	char uptime[BGP_UPTIME_LEN];
	char *out;

	frr_each(bmp_bgph, &bmp_bgph, bmpbgp) {
		/* deleted: no target left, kept until the instance is freed */
		if (bmpbgp->deleted)
			continue;
		vty_out(vty, "BMP state for BGP %s:\n\n",
				bmpbgp->bgp->name_pretty);
		vty_out(vty, "  Route Mirroring %9zu bytes (%zu messages) pending\n",
			bmp_mirror_qsize(bmpbgp), bmp_mirror_qcount(bmpbgp));
		vty_out(vty, "                  %9zu bytes maximum buffer used\n",
				bmpbgp->mirror_qsizemax);
		if (bmpbgp->mirror_qsizelimit != ~0UL)
			vty_out(vty, "                  %9zu bytes buffer size limit\n",
					bmpbgp->mirror_qsizelimit);
		vty_out(vty, "\n");

		frr_each(bmp_targets, &bmpbgp->targets, bt) {
			vty_out(vty, "  Targets \"%s\":\n", bt->name);
			vty_out(vty, "    Route Mirroring %sabled\n",
				bt->mirror ? "en" : "dis");

			afi_t afi;
			safi_t safi;

			FOREACH_AFI_SAFI (afi, safi) {

				uint8_t afimon_flag = bt->afimon[afi][safi];

				if (!afimon_flag)
					continue;

				const char *pre_str =
					CHECK_FLAG(afimon_flag,
						   BMP_MON_PREPOLICY)
						? "pre-policy "
						: "";
				const char *post_str =
					CHECK_FLAG(afimon_flag,
						   BMP_MON_POSTPOLICY)
						? "post-policy "
						: "";
				const char *locrib_str =
					CHECK_FLAG(afimon_flag, BMP_MON_LOC_RIB)
						? "loc-rib"
						: "";

				vty_out(vty,
					"    Route Monitoring %s %s %s%s%s\n",
					afi2str(afi), safi2str(safi), pre_str,
					post_str, locrib_str);
			}

			vty_out(vty, "    Listeners:\n");
			frr_each (bmp_listeners, &bt->listeners, bl)
				vty_out(vty, "      %pSU:%d\n", &bl->addr,
					bl->port);

			vty_out(vty, "\n    Outbound connections:\n");
			tt = ttable_new(&ttable_styles[TTSTYLE_BLANK]);
			ttable_add_row(tt, "remote|state||timer|local");
			ttable_rowseps(tt, 0, BOTTOM, true, '-');
			frr_each (bmp_actives, &bt->actives, ba) {
				const char *state_str = "?";

				if (ba->bmp) {
					peer_uptime(ba->bmp->t_up.tv_sec,
						    uptime, sizeof(uptime),
						    false, NULL);
					ttable_add_row(tt,
						       "%s:%d|Up|%s|%s|%pSU",
						       ba->hostname, ba->port,
						       ba->bmp->remote, uptime,
						       &ba->addrsrc);
					continue;
				}

				uptime[0] = '\0';

				if (event_is_scheduled(ba->t_timer)) {
					long trem = event_timer_remain_second(
						ba->t_timer);

					peer_uptime(monotime(NULL) - trem,
						    uptime, sizeof(uptime),
						    false, NULL);
					state_str = "RetryWait";
				} else if (event_is_scheduled(ba->t_read)) {
					state_str = "Connecting";
				} else if (ba->resq.callback) {
					state_str = "Resolving";
				}

				ttable_add_row(tt, "%s:%d|%s|%s|%s|%pSU",
					       ba->hostname, ba->port,
					       state_str,
					       ba->last_err ? ba->last_err : "",
					       uptime, &ba->addrsrc);
			}
			out = ttable_dump(tt, "\n");
			vty_out(vty, "%s", out);
			XFREE(MTYPE_TMP_TTABLE, out);
			ttable_del(tt);

			vty_out(vty, "\n    %zu connected clients:\n",
					bmp_session_count(&bt->sessions));
			tt = ttable_new(&ttable_styles[TTSTYLE_BLANK]);
			ttable_add_row(tt, "remote|uptime|MonSent|MirrSent|MirrLost|ByteSent|ByteQ|ByteQKernel");
			ttable_rowseps(tt, 0, BOTTOM, true, '-');

			frr_each (bmp_session, &bt->sessions, bmp) {
				uint64_t total;
				size_t q, kq;

				pullwr_stats(bmp->pullwr, &total, &q, &kq);

				peer_uptime(bmp->t_up.tv_sec, uptime,
					    sizeof(uptime), false, NULL);

				ttable_add_row(tt,
					       "%s|%s|%" PRIu64 "|%" PRIu64 "|%" PRIu64 "|%" PRIu64
					       "|%zu|%zu",
					       bmp->remote, uptime, bmp->cnt_update,
					       bmp->cnt_mirror, bmp->cnt_mirror_overruns, total, q,
					       kq);
			}
			out = ttable_dump(tt, "\n");
			vty_out(vty, "%s", out);
			XFREE(MTYPE_TMP_TTABLE, out);
			ttable_del(tt);
			vty_out(vty, "\n");
		}
	}

	return CMD_SUCCESS;
}

static int bmp_config_write(struct bgp *bgp, struct vty *vty)
{
	struct bmp_bgp *bmpbgp = bmp_bgp_find(bgp);
	struct bmp_targets *bt;
	struct bmp_listener *bl;
	struct bmp_active *ba;
	struct bmp_imported_bgp *bib;
	afi_t afi;
	safi_t safi;

	if (!bmpbgp)
		return 0;

	if (bmpbgp->mirror_qsizelimit != ~0UL)
		vty_out(vty, " !\n bmp mirror buffer-limit %zu\n",
			bmpbgp->mirror_qsizelimit);

	frr_each(bmp_targets, &bmpbgp->targets, bt) {
		vty_out(vty, " !\n bmp targets %s\n", bt->name);

		if (bt->acl6_name)
			vty_out(vty, "  ipv6 access-list %s\n", bt->acl6_name);
		if (bt->acl_name)
			vty_out(vty, "  ip access-list %s\n", bt->acl_name);
		if (bt->sysdescr)
			vty_out(vty, "  bmp initiation sysDescr %s\n", bt->sysdescr);
		if (bt->sysname)
			vty_out(vty, "  bmp initiation sysName %s\n", bt->sysname);

		if (!bt->stats_send_experimental)
			vty_out(vty, "  no bmp stats send-experimental\n");

		if (bt->stat_msec)
			vty_out(vty, "  bmp stats interval %d\n",
					bt->stat_msec);

		if (bt->mirror)
			vty_out(vty, "  bmp mirror\n");

		FOREACH_AFI_SAFI (afi, safi) {
			if (CHECK_FLAG(bt->afimon[afi][safi],
				       BMP_MON_PREPOLICY))
				vty_out(vty, "  bmp monitor %s %s pre-policy\n",
					afi2str_lower(afi), safi2str(safi));
			if (CHECK_FLAG(bt->afimon[afi][safi],
				       BMP_MON_POSTPOLICY))
				vty_out(vty,
					"  bmp monitor %s %s post-policy\n",
					afi2str_lower(afi), safi2str(safi));
			if (CHECK_FLAG(bt->afimon[afi][safi], BMP_MON_LOC_RIB))
				vty_out(vty, "  bmp monitor %s %s loc-rib\n",
					afi2str_lower(afi), safi2str(safi));
		}

		frr_each (bmp_imported_bgps, &bt->imported_bgps, bib)
			vty_out(vty, "  bmp import-vrf-view %s\n",
				bib->name ? bib->name : VRF_DEFAULT_NAME);

		frr_each (bmp_listeners, &bt->listeners, bl)
			vty_out(vty, "   bmp listener %pSU port %d\n", &bl->addr, bl->port);

		frr_each (bmp_actives, &bt->actives, ba) {
			vty_out(vty, "  bmp connect %s port %u min-retry %u max-retry %u",
				ba->hostname, ba->port,
				ba->minretry, ba->maxretry);

			if (ba->ifsrc)
				vty_out(vty, " source-interface %s\n", ba->ifsrc);
			else
				vty_out(vty, "\n");
		}
		vty_out(vty, " exit\n");
	}

	return 0;
}

static int bgp_bmp_init(struct event_loop *tm)
{
	install_node(&bmp_node);
	install_default(BMP_NODE);

	cmd_variable_handler_register(bmp_targets_var_handlers);

	install_element(VIEW_NODE, &show_bmp_cmd);
	resolver_init(tm);

	/* the model holds the BMP configuration in model mode (bgpd/bgp_bmp_model.c) */
	if (bgp_model_mode())
		return 0;

	install_element(BGP_NODE, &bmp_targets_cmd);
	install_element(BGP_NODE, &no_bmp_targets_cmd);

	install_element(BMP_NODE, &bmp_listener_cmd);
	install_element(BMP_NODE, &no_bmp_listener_cmd);
	install_element(BMP_NODE, &bmp_connect_cmd);
	install_element(BMP_NODE, &bmp_acl_cmd);
	install_element(BMP_NODE, &bmp_initiation_cmd);
	install_element(BMP_NODE, &no_bmp_initiation_cmd);
	install_element(BMP_NODE, &no_bmp_initiation_line_cmd);
	install_element(BMP_NODE, &bmp_stats_send_experimental_cmd);
	install_element(BMP_NODE, &bmp_stats_cmd);
	install_element(BMP_NODE, &bmp_monitor_cmd);
	install_element(BMP_NODE, &bmp_mirror_cmd);
	install_element(BMP_NODE, &bmp_import_vrf_cmd);

	install_element(BGP_NODE, &bmp_mirror_limit_cmd);
	install_element(BGP_NODE, &no_bmp_mirror_limit_cmd);
	return 0;
}

static int bmp_route_update(struct bgp *bgp, afi_t afi, safi_t safi,
			    struct bgp_dest *bn,
			    struct bgp_path_info *old_route,
			    struct bgp_path_info *new_route)
{
	bool is_withdraw = old_route && !new_route;
	struct bgp_path_info *updated_route =
		is_withdraw ? old_route : new_route;
	struct bmp_bgp *bmpbgp;
	struct bmp_targets *bt;
	int ret = 0;
	struct bgp *bgp_vrf;
	struct listnode *node;

	/* this should never happen */
	if (!updated_route) {
		zlog_warn("%s: no updated route found!", __func__);
		return 0;
	}

	if (bmp_bgp_deleted(bgp))
		return 0;

	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp_vrf)) {
		bmpbgp = bmp_bgp_find(bgp_vrf);
		if (!bmpbgp)
			continue;
		frr_each (bmp_targets, &bmpbgp->targets, bt) {
			if (!CHECK_FLAG(bt->afimon[afi][safi], BMP_MON_LOC_RIB))
				continue;
			if (!bmp_targets_monitors(bt, bgp))
				continue;
			ret = bmp_route_update_bgpbmp(bt, afi, safi, bn, old_route, new_route);
		}
	}
	return ret;
}

static int bmp_route_update_bgpbmp(struct bmp_targets *bt, afi_t afi, safi_t safi,
				   struct bgp_dest *bn, struct bgp_path_info *old_route,
				   struct bgp_path_info *new_route)
{
	bool is_withdraw = old_route && !new_route;
	struct bgp_path_info *updated_route = is_withdraw ? old_route : new_route;
	/* The Loc-RIB holds one path per prefix, so its queue items are keyed
	 * by the instance and not by a peer that can go down or be deleted
	 * before the queue is written.
	 */
	struct peer *peer = updated_route->peer->bgp->peer_self;

	/* route is not installed in locrib anymore and rib uptime was saved */
	if (old_route && old_route->extra)
		bgp_path_info_extra_get(old_route)->bgp_rib_uptime =
			(time_t)(-1L);

	/* route is installed in locrib from now on so
	 * save rib uptime in bgp_path_info_extra
	 */
	if (new_route)
		bgp_path_info_extra_get(new_route)->bgp_rib_uptime =
			monotime(NULL);

	bmp_process_one(bt, &bt->locupdhash, &bt->locupdlist, bt->bgp, afi, safi, bn, peer);

	return 0;
}

static int bgp_bmp_early_fini(void)
{
	resolver_terminate();

	return 0;
}

static int bmp_bgp_attribute_updated_instance(struct bmp_targets *bt, enum bmp_vrf_state *vrf_state,
					      struct bgp *bgp, bool withdraw, struct stream *s)
{
	bmp_bgp_update_vrf_status(vrf_state, bgp, vrf_state_unknown);
	if (*vrf_state == vrf_state_down)
		/* do not send peer events, router id will not be enough to set state to up
		 */
		return 0;

	/* vrf_state is up: trigger a peer event
	 */
	bmp_send_bt(bt, s);
	return 1;
}

/* called when the routerid of an instance changes */
static int bmp_bgp_attribute_updated(struct bgp *bgp, bool withdraw)
{
	struct bmp_bgp *bmpbgp = bmp_bgp_find(bgp);
	struct bgp *bgp_vrf;
	struct bmp_targets *bt;
	struct listnode *node;
	struct bmp_imported_bgp *bib;
	struct stream *s;
	struct bmp *bmp;
	afi_t afi;
	safi_t safi;

	if (bmp_bgp_deleted(bgp))
		return 0;

	/* update peer_self->router_id */
	if (withdraw == false)
		bgp->peer_self->local_id = bgp->router_id;

	s = bmp_peerstate(bgp->peer_self, withdraw);
	if (!s)
		return 0;

	if (bmpbgp) {
		frr_each (bmp_targets, &bmpbgp->targets, bt) {
			bmp_bgp_attribute_updated_instance(bt, &bmpbgp->vrf_state, bgp,
							   withdraw, s);
			if (withdraw)
				continue;
			frr_each (bmp_session, &bt->sessions, bmp) {
				bmp_send_peerup_per_instance(bmp, bgp);
				FOREACH_AFI_SAFI (afi, safi)
					bmp_update_syncro(bmp, afi, safi, bgp);
			}
		}
	}

	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp_vrf)) {
		if (bgp == bgp_vrf)
			continue;
		bmpbgp = bmp_bgp_find(bgp_vrf);
		if (!bmpbgp)
			continue;
		frr_each (bmp_targets, &bmpbgp->targets, bt) {
			frr_each (bmp_imported_bgps, &bt->imported_bgps, bib) {
				if (bmp_imported_bgp_instance(bib) != bgp)
					continue;
				bmp_bgp_attribute_updated_instance(bt, &bib->vrf_state, bgp,
								   withdraw, s);
				if (withdraw)
					continue;
				frr_each (bmp_session, &bt->sessions, bmp) {
					bmp_send_peerup_per_instance(bmp, bgp);
					FOREACH_AFI_SAFI (afi, safi) {
						bmp_update_syncro(bmp, afi, safi, bgp);
					}
				}
			}
		}
	}
	stream_free(s);
	return 1;
}

static int bmp_routerid_update(struct bgp *bgp, bool withdraw)
{
	return bmp_bgp_attribute_updated(bgp, withdraw);
}

static int bmp_route_distinguisher_update(struct bgp *bgp, afi_t afi, bool preconfig)
{
	return bmp_bgp_attribute_updated(bgp, preconfig);
}

static void _bmp_vrf_state_changed_internal(struct bgp *bgp, enum bmp_vrf_state vrf_state)
{
	struct bmp_bgp *bmpbgp = bmp_bgp_find(bgp);
	struct bgp *bgp_vrf;
	struct bmp_targets *bt;
	struct listnode *node;
	struct bmp_imported_bgp *bib;
	struct bmp *bmp;
	afi_t afi;
	safi_t safi;

	if (bmp_bgp_deleted(bgp))
		return;

	if (bmpbgp && bmp_bgp_update_vrf_status(&bmpbgp->vrf_state, bgp, vrf_state)) {
		bmp_send_all_safe(bmpbgp, bmp_peerstate(bgp->peer_self,
							bmpbgp->vrf_state == vrf_state_down));
		if (vrf_state == vrf_state_up && bmpbgp->vrf_state == vrf_state_up) {
			frr_each (bmp_targets, &bmpbgp->targets, bt) {
				frr_each (bmp_session, &bt->sessions, bmp) {
					bmp_send_peerup_per_instance(bmp, bgp);
					FOREACH_AFI_SAFI (afi, safi)
						bmp_update_syncro(bmp, afi, safi, bgp);
				}
			}
		}
	}

	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp_vrf)) {
		bmpbgp = bmp_bgp_find(bgp_vrf);
		if (!bmpbgp)
			continue;
		if (bgp_vrf == bgp)
			continue;
		frr_each (bmp_targets, &bmpbgp->targets, bt) {
			frr_each (bmp_imported_bgps, &bt->imported_bgps, bib) {
				if (bmp_imported_bgp_instance(bib) != bgp)
					continue;
				if (bmp_bgp_update_vrf_status(&bib->vrf_state, bgp, vrf_state)) {
					bmp_send_bt_safe(bt, bmp_peerstate(bgp->peer_self,
									   bib->vrf_state ==
										   vrf_state_down));
					if (vrf_state == vrf_state_up &&
					    bib->vrf_state == vrf_state_up) {
						frr_each (bmp_session, &bt->sessions, bmp) {
							bmp_send_peerup_per_instance(bmp, bgp);
							FOREACH_AFI_SAFI (afi, safi)
								bmp_update_syncro(bmp, afi, safi,
										  bgp);
						}
					}
					break;
				}
			}
		}
	}
}

/* called when a bgp instance goes up/down, implying that the underlying VRF
 * has been created or deleted in zebra
 */
static int bmp_vrf_state_changed(struct bgp *bgp)
{
	_bmp_vrf_state_changed_internal(bgp, vrf_state_unknown);
	return 0;
}

/* called when an interface goes up/down in a vrf, this may signal that the
 * VRF changed state and is how bgp_snmp detects vrf state changes
 */
static int bmp_vrf_itf_state_changed(struct bgp *bgp, struct interface *itf)
{
	enum bmp_vrf_state new_state;

	/* if the update is not about the vrf device double-check
	 * the zebra status of the vrf
	 */
	if (!itf || !if_is_vrf(itf))
		return bmp_vrf_state_changed(bgp);

	new_state = if_is_up(itf) ? vrf_state_up : vrf_state_down;
	_bmp_vrf_state_changed_internal(bgp, new_state);

	return 0;
}

static int bgp_bmp_module_init(void)
{
	hook_register(bgp_packet_dump, bmp_mirror_packet);
	hook_register(bgp_packet_send, bmp_outgoing_packet);
	hook_register(peer_status_changed, bmp_peer_status_changed);
	hook_register(peer_backward_transition, bmp_peer_backward);
	hook_register(bgp_process, bmp_process);
	hook_register(bgp_adj_in_needed, bmp_adj_in_needed);
	hook_register(bgp_nht_path_update, bmp_nht_path_valid);
	hook_register(bgp_inst_config_write, bmp_config_write);
	hook_register(bgp_inst_delete, bmp_bgp_del);
	hook_register(bgp_inst_free, bmp_bgp_inst_free);
	hook_register(frr_late_init, bgp_bmp_init);
	hook_register(bgp_route_update, bmp_route_update);
	hook_register(frr_early_fini, bgp_bmp_early_fini);
	hook_register(bgp_instance_state, bmp_vrf_state_changed);
	hook_register(bgp_vrf_status_changed, bmp_vrf_itf_state_changed);
	hook_register(bgp_routerid_update, bmp_routerid_update);
	hook_register(bgp_route_distinguisher_update, bmp_route_distinguisher_update);
	bmp_model_init();
	return 0;
}

FRR_MODULE_SETUP(.name = "bgpd_bmp", .version = FRR_VERSION,
		 .description = "bgpd BMP module",
		 .init = bgp_bmp_module_init,
);
