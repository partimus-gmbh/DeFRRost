// SPDX-License-Identifier: GPL-2.0-or-later
/* Zebra's client header.
 * Copyright (C) 1999 Kunihiro Ishiguro
 */

#ifndef _ZEBRA_ZCLIENT_H
#define _ZEBRA_ZCLIENT_H

struct zclient;

/* For struct zapi_route. */
#include "prefix.h"
#include "ipaddr.h"

/* For struct interface and struct connected. */
#include "if.h"

/* For vrf_bitmap_t. */
#include "vrf.h"
#include "vrf_zapi.h"
#include "redist_zapi.h"

/* For union g_addr */
#include "nexthop.h"
/* For resilience */
#include "nexthop_group.h"
#include "nhg_numbers.h"

/* For union pw_protocol_fields */
#include "pw.h"

#include "srte.h"
#include "srv6.h"
#include "zapi_evpn.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Zebra types. Used in Zserv message header. */
typedef uint16_t zebra_size_t;

/* Marker value used in new Zserv, in the byte location corresponding
 * the command value in the old zserv header. To allow old and new
 * Zserv headers to be distinguished from each other.
 */
#define ZEBRA_HEADER_MARKER              254

/*
 * The longest message, by the 16 bits that say its length. The buffer that a client
 * fills and the one that zebra reads into have room for it, so whatever can be sent can
 * be taken. ZEBRA_MAX_PACKET_SIZ is room enough for one that is known to be short, and
 * what a buffer that grows begins with.
 */
#define ZAPI_MESSAGE_MAX	      UINT16_MAX
#define ZEBRA_MAX_PACKET_SIZ          16384U
#define ZEBRA_SMALL_PACKET_SIZE       200U

/* Zebra header size. */
#define ZEBRA_HEADER_SIZE             10

/*
 * The header of a next-hop answer, after its two prefixes: the answered
 * registration's flags (1 byte), its id (8 bytes), the producer (1 byte), the
 * count of the change (4 bytes), whether the route may lead to a gateway
 * (1 byte) and where the address is (1 byte). The name of a bridge domain
 * that it is in follows the header.
 */
#define ZAPI_NHT_ANSWER_HEADER_SIZE 16U
/* what the stream of a policy's answer, which grows, begins with */
#define ZEBRA_NHT_POLICY_PACKET_SIZE (ZEBRA_MAX_PACKET_SIZ + ZAPI_NHT_ANSWER_HEADER_SIZE)

/* a registration's flags in the answer header, zebra's values */
#define ZAPI_NHT_CONNECTED	     0x01
#define ZAPI_NHT_RESOLVE_VIA_DEFAULT 0x04

/* what made an answer */
enum zapi_nht_producer {
	ZAPI_NHT_PRODUCER_RIB = 0,
	/* the policy's next hops */
	ZAPI_NHT_PRODUCER_POLICY_UP = 1,
	/* the policy is down: the colored fallback to the shortest path */
	ZAPI_NHT_PRODUCER_POLICY_DOWN = 2,
};

/*
 * Whether the route that answers may lead to the gateway of an EVPN IP prefix
 * route. Its owner says so with the route. zebra does not know it of a route of
 * bgpd that it read from the kernel, until bgpd sends the route again.
 */
enum zapi_nht_source {
	ZAPI_NHT_SOURCE_NO = 0,
	ZAPI_NHT_SOURCE_YES = 1,
	ZAPI_NHT_SOURCE_UNKNOWN = 2,
};

struct zapi_nht_answer {
	uint8_t flags;
	/* the answered registration's lifetime id, 0 for a client that sends none */
	uint64_t id;
	uint8_t producer;
	/*
	 * Another number than in the answer before: the route or its next hops are
	 * others, also where a route-map keeps the difference from the client. One
	 * count for all registrations of a zebra, 0 before the first route.
	 */
	uint32_t change;
	uint8_t source; /* enum zapi_nht_source */
	/* of a connected route. Another one alone is no change of the count above */
	struct zapi_nht_place place;
};

/* special socket path name to use TCP
 * @ is used as first character because that's abstract socket names on Linux
 */
#define ZAPI_TCP_PATHNAME             "@tcp"

/* IPset size name stands for the name of the ipset entry
 * that can be created by using some zapi interfaces
 */
#define ZEBRA_IPSET_NAME_SIZE   32

/* IPTable action is defined by two values: either
 * forward or drop
 */
#define ZEBRA_IPTABLES_FORWARD 0
#define ZEBRA_IPTABLES_DROP    1

/* Zebra FEC register command flags. */
#define ZEBRA_FEC_REGISTER_LABEL          0x1
#define ZEBRA_FEC_REGISTER_LABEL_INDEX    0x2

/* Client capabilities */
enum zserv_client_capabilities {
	ZEBRA_CLIENT_GR_CAPABILITIES = 1,
	ZEBRA_CLIENT_ROUTE_UPDATE_COMPLETE = 2,
	ZEBRA_CLIENT_ROUTE_UPDATE_PENDING = 3,
	ZEBRA_CLIENT_GR_DISABLE = 4,
	ZEBRA_CLIENT_RIB_STALE_TIME
};

/* Macro to check if there GR enabled. */
#define ZEBRA_CLIENT_GR_ENABLED(X) (X == ZEBRA_CLIENT_GR_CAPABILITIES)

#define ZEBRA_SR_POLICY_NAME_MAX_LENGTH 100

extern struct sockaddr_storage zclient_addr;
extern socklen_t zclient_addr_len;

/* Zebra message types. Please update the corresponding
 * command_types array with any changes!
 */
typedef enum {
	ZEBRA_INTERFACE_ADD,
	ZEBRA_INTERFACE_DELETE,
	ZEBRA_INTERFACE_ADDRESS_ADD,
	ZEBRA_INTERFACE_ADDRESS_DELETE,
	ZEBRA_INTERFACE_UP,
	ZEBRA_INTERFACE_DOWN,
	ZEBRA_INTERFACE_SET_MASTER,
	ZEBRA_INTERFACE_SET_ARP,
	ZEBRA_INTERFACE_SET_PROTODOWN,
	ZEBRA_ROUTE_ADD,
	ZEBRA_ROUTE_DELETE,
	ZEBRA_ROUTE_NOTIFY_OWNER,
	ZEBRA_REDISTRIBUTE_ADD,
	ZEBRA_REDISTRIBUTE_DELETE,
	ZEBRA_REDISTRIBUTE_DEFAULT_ADD,
	ZEBRA_REDISTRIBUTE_DEFAULT_DELETE,
	ZEBRA_ROUTER_ID_ADD,
	ZEBRA_ROUTER_ID_DELETE,
	ZEBRA_ROUTER_ID_UPDATE,
	ZEBRA_HELLO,
	ZEBRA_CAPABILITIES,
	ZEBRA_NEXTHOP_REGISTER,
	ZEBRA_NEXTHOP_UNREGISTER,
	ZEBRA_NEXTHOP_UPDATE,
	ZEBRA_INTERFACE_NBR_ADDRESS_ADD,
	ZEBRA_INTERFACE_NBR_ADDRESS_DELETE,
	ZEBRA_INTERFACE_BFD_DEST_UPDATE,
	ZEBRA_BFD_DEST_REGISTER,
	ZEBRA_BFD_DEST_DEREGISTER,
	ZEBRA_BFD_DEST_UPDATE,
	ZEBRA_BFD_DEST_REPLAY,
	ZEBRA_REDISTRIBUTE_ROUTE_ADD,
	ZEBRA_REDISTRIBUTE_ROUTE_DEL,
	ZEBRA_VRF_ADD,
	ZEBRA_VRF_DELETE,
	ZEBRA_VRF_LABEL,
	ZEBRA_BFD_CLIENT_REGISTER,
	ZEBRA_BFD_CLIENT_DEREGISTER,
	ZEBRA_INTERFACE_ENABLE_RADV,
	ZEBRA_INTERFACE_DISABLE_RADV,
	ZEBRA_NEXTHOP_LOOKUP,
	ZEBRA_INTERFACE_LINK_PARAMS,
	ZEBRA_MPLS_LABELS_ADD,
	ZEBRA_MPLS_LABELS_DELETE,
	ZEBRA_MPLS_LABELS_REPLACE,
	ZEBRA_SR_POLICY_SET,
	ZEBRA_SR_POLICY_DELETE,
	ZEBRA_SR_POLICY_NOTIFY_STATUS,
	ZEBRA_IPMR_ROUTE_STATS,
	ZEBRA_LABEL_MANAGER_CONNECT,
	ZEBRA_LABEL_MANAGER_CONNECT_ASYNC,
	ZEBRA_GET_LABEL_CHUNK,
	ZEBRA_RELEASE_LABEL_CHUNK,
	ZEBRA_FEC_REGISTER,
	ZEBRA_FEC_UNREGISTER,
	ZEBRA_FEC_UPDATE,
	/*
	 * 56 and 57 were ADVERTISE_SUBNET and ADVERTISE_ALL_VNI of the classic
	 * EVPN mode, which was removed: retired, never reuse them.
	 */
	ZEBRA_LOCAL_ES_ADD = 58,
	ZEBRA_LOCAL_ES_DEL,
	ZEBRA_REMOTE_ES_VTEP_ADD,
	ZEBRA_REMOTE_ES_VTEP_DEL,
	ZEBRA_LOCAL_ES_EVI_ADD,
	ZEBRA_LOCAL_ES_EVI_DEL,
	/*
	 * Body: the name of the instance (zapi_evpn.h) and nothing else in the
	 * delete. Then what zebra says of the bridge domain (struct
	 * zapi_evpn_l2_said).
	 */
	ZEBRA_VNI_ADD,
	ZEBRA_VNI_DEL,
	/*
	 * Body: the name of the instance (zapi_evpn.h), as in each message
	 * of zebra about a bridge domain or an L3VNI, and nothing else in
	 * the delete. Then what the devices of the instance have (struct
	 * zapi_evpn_l3_said).
	 */
	ZEBRA_L3VNI_ADD,
	ZEBRA_L3VNI_DEL,
	ZEBRA_REMOTE_VTEP_ADD,
	ZEBRA_REMOTE_VTEP_DEL,
	ZEBRA_MACIP_ADD,
	ZEBRA_MACIP_DEL,
	ZEBRA_IP_PREFIX_ROUTE_ADD,
	ZEBRA_IP_PREFIX_ROUTE_DEL,
	ZEBRA_REMOTE_MACIP_ADD,
	ZEBRA_REMOTE_MACIP_DEL,
	/*
	 * 76 was DUPLICATE_ADDR_DETECTION of the classic EVPN mode, which was
	 * removed: retired, never reuse it.
	 */
	ZEBRA_PW_ADD = 77,
	ZEBRA_PW_DELETE,
	ZEBRA_PW_SET,
	ZEBRA_PW_UNSET,
	ZEBRA_PW_STATUS_UPDATE,
	ZEBRA_RULE_ADD,
	ZEBRA_RULE_DELETE,
	ZEBRA_RULE_NOTIFY_OWNER,
	ZEBRA_TABLE_MANAGER_CONNECT,
	ZEBRA_GET_TABLE_CHUNK,
	ZEBRA_RELEASE_TABLE_CHUNK,
	ZEBRA_IPSET_CREATE,
	ZEBRA_IPSET_DESTROY,
	ZEBRA_IPSET_ENTRY_ADD,
	ZEBRA_IPSET_ENTRY_DELETE,
	ZEBRA_IPSET_NOTIFY_OWNER,
	ZEBRA_IPSET_ENTRY_NOTIFY_OWNER,
	ZEBRA_IPTABLE_ADD,
	ZEBRA_IPTABLE_DELETE,
	ZEBRA_IPTABLE_NOTIFY_OWNER,
	/*
	 * 97 was VXLAN_FLOOD_CONTROL of the classic EVPN mode, which was
	 * removed: retired, never reuse it.
	 */
	ZEBRA_VXLAN_SG_ADD = 98,
	ZEBRA_VXLAN_SG_DEL,
	ZEBRA_VXLAN_SG_REPLAY,
	/*
	 * 101 to 105 were MLAG_PROCESS_UP, MLAG_PROCESS_DOWN,
	 * MLAG_CLIENT_REGISTER, MLAG_CLIENT_UNREGISTER and MLAG_FORWARD_MSG of
	 * the MLAG relay, which was removed: retired, never reuse them.
	 */
	ZEBRA_NHG_ADD = 106,
	ZEBRA_NHG_DEL,
	ZEBRA_NHG_NOTIFY_OWNER,
	ZEBRA_EVPN_REMOTE_NH_ADD,
	ZEBRA_EVPN_REMOTE_NH_DEL,
	ZEBRA_SRV6_LOCATOR_ADD,
	ZEBRA_SRV6_LOCATOR_DELETE,
	ZEBRA_SRV6_MANAGER_GET_LOCATOR_CHUNK,
	ZEBRA_SRV6_MANAGER_RELEASE_LOCATOR_CHUNK,
	ZEBRA_SRV6_MANAGER_GET_LOCATOR,
	ZEBRA_SRV6_MANAGER_GET_SRV6_SID,
	ZEBRA_SRV6_MANAGER_RELEASE_SRV6_SID,
	ZEBRA_ERROR,
	ZEBRA_CLIENT_CAPABILITIES,
	ZEBRA_OPAQUE_MESSAGE,
	ZEBRA_OPAQUE_REGISTER,
	ZEBRA_OPAQUE_UNREGISTER,
	ZEBRA_NEIGH_DISCOVER,
	ZEBRA_ROUTE_NOTIFY_REQUEST,
	ZEBRA_CLIENT_CLOSE_NOTIFY,
	ZEBRA_NEIGH_ADDED,
	ZEBRA_NEIGH_REMOVED,
	ZEBRA_NEIGH_GET,
	ZEBRA_NEIGH_REGISTER,
	ZEBRA_NEIGH_UNREGISTER,
	/*
	 * 131 to 136 were NEIGH_IP_ADD, NEIGH_IP_DEL, CONFIGURE_ARP, GRE_GET,
	 * GRE_UPDATE and GRE_SOURCE_SET of nhrpd, which was removed: retired,
	 * never reuse them.
	 */
	ZEBRA_TC_QDISC_INSTALL = 137,
	ZEBRA_TC_QDISC_UNINSTALL,
	ZEBRA_TC_CLASS_ADD,
	ZEBRA_TC_CLASS_DELETE,
	ZEBRA_TC_FILTER_ADD,
	ZEBRA_TC_FILTER_DELETE,
	ZEBRA_OPAQUE_NOTIFY,
	ZEBRA_SRV6_SID_NOTIFY,
	ZEBRA_EVPN_REPLAY_DONE,
	ZEBRA_EVPN_REPLAY_SYNC,
	ZEBRA_REMOTE_MACIP_PEERS,
	ZEBRA_EVPN_IRB_HOLD,
	/*
	 * bgpd asks for zebra's EVPN state, all of it or that of one
	 * instance (struct zapi_evpn_replay, zapi_evpn.h). zebra answers
	 * once it has read its configuration: the state, then
	 * ZEBRA_EVPN_REPLAY_DONE.
	 */
	ZEBRA_EVPN_REPLAY,
	/*
	 * 150 was the EVPN mode of bgpd, which was removed: retired, never
	 * reuse it.
	 *
	 * zebra has sent the routes of a registration's snapshot
	 * (ZEBRA_REDISTRIBUTE_ADD): every route it has for that VRF, family,
	 * type and instance came before this message. A zebra that starts
	 * holds it until the owners of routes had their time to add them back
	 * (zebra_redist_ends.h). Body as in
	 * zapi_redistribute_snapshot_done_encode().
	 */
	ZEBRA_REDISTRIBUTE_SNAPSHOT_DONE = 151,
	/*
	 * The VRRP instances of the redundancy-mode vrrp sets of frr-services
	 * (struct zapi_svc_vrrp_key). vrrpd asks for the bindings with
	 * ZEBRA_SVC_VRRP_SUBSCRIBE (no body) at every connect. zebra answers
	 * with a ZEBRA_SVC_VRRP_BINDING of every instance it has, then one for
	 * each change. vrrpd sends ZEBRA_SVC_VRRP_STATE at every state change
	 * of an instance it knows from mgmtd.
	 */
	ZEBRA_SVC_VRRP_SUBSCRIBE,
	ZEBRA_SVC_VRRP_BINDING,
	ZEBRA_SVC_VRRP_STATE,
	/*
	 * What zebra lets vrrpd run and what vrrpd says of it: struct zapi_vrrp_word and
	 * struct zapi_vrrp_report
	 */
	ZEBRA_VRRP_WORD,
	ZEBRA_VRRP_REPORT,
	/*
	 * The result of a client's tc request (struct zapi_tc_notify). New
	 * commands go here, at the end: a command's number never moves, so a
	 * daemon of another build reads every command it knows as sent.
	 */
	ZEBRA_TC_NOTIFY_OWNER,
	/*
	 * The end of the VRF inventory (no body, header VRF_DEFAULT). zebra
	 * answers an asynchronous client's hello with ZEBRA_CAPABILITIES,
	 * then the ZEBRA_VRF_ADDs of its inventory, then this. It ends the
	 * list of VRF adds zebra sends in answer to the hello: a VRF add
	 * after it is a live change. It says nothing of interfaces, see
	 * ZEBRA_INTERFACE_INVENTORY_DONE. A VRF that an earlier zebra told and
	 * that has no add in front of it is gone.
	 */
	ZEBRA_VRF_INVENTORY_DONE,
	/*
	 * bgpd's word that all it told of a bridge domain before this message
	 * is over (body: its name (lib/zapi_evpn.h), header VRF_DEFAULT): the
	 * remote MACs, neighbors and VTEPs, the peers' marks on local MACs and
	 * neighbors, the peers' paths for an IRB MAC, the words of its Ethernet
	 * segments. What it tells of it behind the message stands.
	 */
	ZEBRA_EVPN_REMOTE_END,
	/*
	 * bgpd's words of Ethernet segments in a bridge domain: which nodes say
	 * that they forward there (zapi_evpn_es_word_encode() in lib/zapi_evpn.h,
	 * header VRF: the EVPN underlay's), and their end.
	 */
	ZEBRA_EVPN_ES_FORWARDERS_ADD,
	ZEBRA_EVPN_ES_FORWARDERS_DEL,
	/*
	 * bgpd's words for the EVIs of a local Ethernet segment: whether this
	 * node forwards broadcast to it (lib/evpn_df_word.h, body:
	 * zapi_evpn_es_role_encode() in lib/zapi_evpn.h, header VRF: the EVPN
	 * underlay's).
	 */
	ZEBRA_EVPN_ES_ROLE,
	/*
	 * The end of the interface inventory (no body, header VRF_DEFAULT):
	 * behind the interfaces of all VRFs and their addresses, the answer to
	 * a ZEBRA_INTERFACE_ADD for VRF_DEFAULT, which every client sends right
	 * behind its hello. An interface or an address that an earlier zebra
	 * told and that is not in front of it is gone.
	 */
	ZEBRA_INTERFACE_INVENTORY_DONE,
	/*
	 * bgpd's word for the port of a local Ethernet segment, for all its EVIs at
	 * once (lib/evpn_port_step.h, body: the ESI and zapi_evpn_es_port_encode() in
	 * lib/zapi_evpn.h, header VRF: the EVPN underlay's). In the order of the words
	 * for the EVIs.
	 */
	ZEBRA_EVPN_ES_PORT,
	/*
	 * zebra to bgpd: EVIs of a local Ethernet segment that are closed at its port, as a
	 * look at the kernel's filters showed, and whose hosts are withdrawn, each for one
	 * word of ZEBRA_EVPN_ES_ROLE (body: the ESI, a count of 16 bits and as many of
	 * zapi_evpn_es_closed_encode() in lib/zapi_evpn.h, header VRF: the EVPN underlay's).
	 */
	ZEBRA_EVPN_ES_CLOSED,
	/*
	 * bgpd's word whether it has the first routes of its EVPN neighbors (body:
	 * zapi_evpn_first_routes_encode() in lib/zapi_evpn.h, header VRF_DEFAULT): at
	 * each connect and with each change. The routes come in front of it.
	 */
	ZEBRA_EVPN_FIRST_ROUTES,
	/*
	 * zebra's word at the hello which families of a VRF it still has of an earlier
	 * session of the client, for a restart of it (body: one octet of ZAPI_GR_KEPT_*,
	 * header VRF: that VRF). One for VRF_DEFAULT, whatever it says, and one or more
	 * for each VRF with something kept. All come in front of
	 * ZEBRA_VRF_INVENTORY_DONE, which ends the word: without one zebra does not know it.
	 */
	ZEBRA_GR_KEPT,
	/*
	 * zebra's "evpn mh startup-delay" for bgpd, which waits as long for the first routes
	 * of its neighbors as zebra holds the ports for them (body: 4 octets, seconds, header
	 * VRF_DEFAULT): behind the first ZEBRA_EVPN_FIRST_ROUTES of a session, once zebra has
	 * read its configuration, and with each change.
	 */
	ZEBRA_EVPN_STARTUP_DELAY,
} zebra_message_types_t;

/* The families of ZEBRA_GR_KEPT. The EVPN state is one for all VRFs, that of the EVPN VRF. */
#define ZAPI_GR_KEPT_IPV4 (1U << 0)
#define ZAPI_GR_KEPT_IPV6 (1U << 1)
#define ZAPI_GR_KEPT_EVPN (1U << 2)

/*
 * ZEBRA_EVPN_REPLAY and ZEBRA_EVPN_REPLAY_DONE (struct
 * zapi_evpn_replay_done, zapi_evpn.h). The DONE's VRF is the EVPN VRF it
 * answers for: that of zebra's read, which may be an underlay EVPN has
 * left since.
 *
 * A request of one instance always gets its DONE, also where zebra has no
 * instance of that name: one that starts later announces itself with all
 * it has. A request for all is done after a full read that is eligible.
 * Without the VRF of the underlay it is answered "not ready" and stays
 * open for as long as that VRF is missing.
 */
enum zapi_evpn_replay_scope {
	ZAPI_EVPN_REPLAY_ALL = 0,
	ZAPI_EVPN_REPLAY_INSTANCE = 1,
};

/*
 * ZEBRA_EVPN_IRB_HOLD: what the IRB sets hold with one MAC, a list in one
 * or more messages of at most ZEBRA_EVPN_IRB_HOLD_CHUNK addresses, applied
 * once the last is there.
 */
#define ZEBRA_EVPN_IRB_HOLD_HELD  0x01 /* held, else released (no addresses) */
#define ZEBRA_EVPN_IRB_HOLD_FIRST 0x02 /* the list starts with this message */
#define ZEBRA_EVPN_IRB_HOLD_LAST  0x04 /* the list ends with this message */
#define ZEBRA_EVPN_IRB_HOLD_CHUNK 256
/* Zebra message types. Please update the corresponding
 * command_types array with any changes!
 */

enum zebra_error_types {
	ZEBRA_UNKNOWN_ERROR,    /* Error of unknown type */
	ZEBRA_NO_VRF,		/* Vrf in header was not found */
	ZEBRA_INVALID_MSG_TYPE, /* No handler found for msg type */
};

static inline const char *zebra_error_type2str(enum zebra_error_types type)
{
	switch (type) {
	case ZEBRA_UNKNOWN_ERROR:
		return "ZEBRA_UNKNOWN_ERROR";
	case ZEBRA_NO_VRF:
		return "ZEBRA_NO_VRF";
	case ZEBRA_INVALID_MSG_TYPE:
		return "ZEBRA_INVALID_MSG_TYPE";
	}

	return "UNKNOWN";
}

struct redist_proto {
	uint8_t enabled;
	struct list *instances;
};

/**
 * Redistribute table direct instance data structure: keeps the VRF
 * that subscribed to the table ID.
 *
 * **NOTE**
 * `table_id` is an integer because that is what the netlink interface
 * uses for route attribute RTA_TABLE (32bit int), however the whole
 * zclient API uses `unsigned short` (and CLI commands) so it will be
 * limited to the range 1 to 65535.
 */
struct redist_table_direct {
	vrf_id_t vrf_id;
	int table_id;
};

/*
 * A registration of a numbered instance of a protocol: the VRF it was made
 * for and the number. The list of a type holds entries of one kind only:
 * struct redist_table_direct for ZEBRA_ROUTE_TABLE_DIRECT, this one for
 * every other type.
 */
struct redist_instance {
	vrf_id_t vrf_id;
	unsigned short instance;
};

struct zclient_capabilities {
	uint32_t ecmp;
	bool mpls_enabled;
	bool v6_with_v4_nexthop;
	/*
	 * Numbers of the daemon's range (zclient_get_nhg_start()) that zebra had
	 * no next-hop group of when it answered the hello, see nhg_window(). None
	 * in a message that is no answer to one, and when it has all.
	 */
	struct nhg_window nhg_window;
};

/* Graceful Restart Capabilities message */
struct zapi_cap {
	enum zserv_client_capabilities cap;
	uint32_t stale_removal_time;
	afi_t afi;
	safi_t safi;
	vrf_id_t vrf_id;
};

/* clang-format off */
#define ZAPI_CALLBACK_ARGS                                                     \
	int cmd, struct zclient *zclient, uint16_t length, vrf_id_t vrf_id

/* function-type typedef (pointer not included) */
typedef int (zclient_handler)(ZAPI_CALLBACK_ARGS);
/* clang-format on */

struct zapi_route;

/* Structure for the zebra client. */
struct zclient {
	/* The thread master we schedule ourselves on */
	struct event_loop *master;

	/* Privileges to change socket values */
	struct zebra_privs_t *privs;

	/* Is this a synchronous client? */
	bool synchronous;

	/* Auxiliary clients don't execute standard library handlers
	 * (which otherwise would duplicate VRF/interface add/delete/etc.
	 */
	bool auxiliary;

	/*
	 * What a VRF add of zebra is compared with, on the main session of a
	 * daemon alone: whether a contradiction ends the process, whether the
	 * first inventory is over, and whether the line has been written.
	 */
	bool vrf_ends;
	enum zclient_vrf_state vrf_state;
	bool vrf_logged;

	/* BFD enabled with bfd_protocol_integration_init() */
	bool bfd_integration;

	/* Session id (optional) to support clients with multiple sessions */
	uint32_t session_id;

	/*
	 * A daemon's ordinary session and its synchronous label manager
	 * session share fate (zclient_share_fate()): sync is the latter, of
	 * the ordinary session; owner the former, of the synchronous one.
	 */
	struct zclient *sync;
	struct zclient *owner;

	/* Socket to zebra daemon. */
	int sock;

	/* Connection failure count. */
	int fail;

	/* Input buffer for zebra message. */
	struct stream *ibuf;

	/* Output buffer for zebra message. */
	struct stream *obuf;

	/* Buffer of data waiting to be written to zebra. */
	struct buffer *wb;

	/* Read and connect thread. */
	struct event *t_read;
	struct event *t_connect;

	/* Thread to write buffered data to zebra. */
	struct event *t_write;

	/* Thread to notify the daemon that the connection to zebra is lost. */
	struct event *t_disconnected;

	/*
	 * Redistribute information. What the daemon asked for stays over an
	 * outage of zebra, zclient_send_reg_requests() asks the next one.
	 */
	uint8_t redist_default; /* clients protocol */
	unsigned short instance;
	struct redist_proto mi_redist[AFI_MAX][ZEBRA_ROUTE_MAX];
	vrf_bitmap_t redist[AFI_MAX][ZEBRA_ROUTE_MAX];

	/* Redistribute default. */
	vrf_bitmap_t default_information[AFI_MAX];
	/* What of it zebra has not given again yet. */
	struct zapi_redist_waits redist_waits;

	/* Pointer to the callback functions. */
	void (*zebra_connected)(struct zclient *);
	void (*zebra_disconnected)(struct zclient *client);
	void (*zebra_capabilities)(struct zclient_capabilities *cap);
	/*
	 * zebra has given again all that the daemon asked for in the VRF and
	 * the family. A route that it gave last in an earlier session
	 * (zclient_told_before()) is gone.
	 */
	void (*redistribute_given)(vrf_id_t vrf_id, afi_t afi);

	/*
	 * match -> is the prefix that the calling daemon asked to be matched
	 * against.
	 * nhr->prefix -> is the actual prefix that was matched against in the
	 * rib itself.
	 *
	 * This distinction is made because a LPM can be made if there is a
	 * covering route.  This way the upper level protocol can make a
	 * decision point about whether or not it wants to use the match or not.
	 */
	void (*nexthop_update)(struct vrf *vrf, struct prefix *match, struct zapi_route *nhr,
			       const struct zapi_nht_answer *answer);

	int (*handle_error)(enum zebra_error_types error);

	/*
	 * When the zclient attempts to write the stream data to
	 * it's named pipe to/from zebra, we may have a situation
	 * where the other daemon has not fully drained the data
	 * from the socket.  In this case provide a mechanism
	 * where we will *still* buffer the data to be sent
	 * and also provide a callback mechanism to the appropriate
	 * place where we can signal that we're ready to receive
	 * more data.
	 */
	void (*zebra_buffer_write_ready)(void);

	/*
	 * Called with begin true before lib's handler and the daemon's
	 * handler of a message from zebra run, and with begin false after
	 * them: what the callbacks of one message do is one event.
	 */
	void (*message_hold)(bool begin);

	zclient_handler *const *handlers;
	size_t n_handlers;
};

/* lib handlers added in bfd.c */
extern int zclient_bfd_session_replay(ZAPI_CALLBACK_ARGS);
extern int zclient_bfd_session_update(ZAPI_CALLBACK_ARGS);

/* Zebra API message flag. */
#define ZAPI_MESSAGE_NEXTHOP  0x01
#define ZAPI_MESSAGE_DISTANCE 0x02
#define ZAPI_MESSAGE_METRIC   0x04
#define ZAPI_MESSAGE_TAG      0x08
#define ZAPI_MESSAGE_MTU      0x10
#define ZAPI_MESSAGE_SRCPFX   0x20
/* Backup nexthops are present */
#define ZAPI_MESSAGE_BACKUP_NEXTHOPS 0x40
#define ZAPI_MESSAGE_NHG 0x80
/*
 * This should only be used by a DAEMON that needs to communicate
 * the table being used is not in the VRF.  You must pass the
 * default vrf, else this will be ignored.
 */
#define ZAPI_MESSAGE_TABLEID 0x0100
#define ZAPI_MESSAGE_SRTE 0x0200
#define ZAPI_MESSAGE_OPAQUE 0x0400

#define ZSERV_VERSION 14
/* Zserv protocol message header */
struct zmsghdr {
	uint16_t length;
	/* Always set to 255 in new zserv */
	uint8_t marker;
	uint8_t version;
	vrf_id_t vrf_id;
	uint16_t command;
} __attribute__((packed));
#define ZAPI_HEADER_CMD_LOCATION offsetof(struct zmsghdr, command)

/*
 * ZAPI nexthop. Note that these are sorted when associated with ZAPI routes,
 * and that sorting must be aligned with the sorting of nexthops in
 * lib/nexthop.c. Any new fields must be accounted for in zapi_nexthop_cmp().
 */
struct zapi_nexthop {
	enum nexthop_types_t type;
	vrf_id_t vrf_id;
	ifindex_t ifindex;
	uint8_t flags;
	union {
		union g_addr gate;
		enum blackhole_type bh_type;
	};

	/* MPLS labels for BGP-LU or Segment Routing */
	uint8_t label_num;
	enum lsp_types_t label_type;
	mpls_label_t labels[MPLS_MAX_LABELS];

	struct ethaddr rmac;

	/* the L3 instance it belongs to and its target, with ZAPI_NEXTHOP_FLAG_EVPN_NAMED */
	struct zapi_evpn_hop evpn;

	uint64_t weight;

	/* Backup nexthops, for IP-FRR, TI-LFA, etc */
	uint8_t backup_num;
	uint8_t backup_idx[NEXTHOP_MAX_BACKUPS];

	/* SR-TE color. */
	uint32_t srte_color;

	/* SRv6 localsid info for Endpoint-behaviour */
	uint32_t seg6local_action;
	struct seg6local_context seg6local_ctx;

	/* SRv6 Headend-behaviour */
	int seg_num;
	struct in6_addr seg6_segs[SRV6_MAX_SEGS];
	enum srv6_headend_behavior srv6_encap_behavior;
	struct in6_addr srv6_encap_source;
};

/*
 * ZAPI nexthop flags values - we're encoding a single octet
 * initially, so ensure that the on-the-wire encoding continues
 * to match the number of valid flags.
 */

#define ZAPI_NEXTHOP_FLAG_ONLINK	0x01
#define ZAPI_NEXTHOP_FLAG_LABEL		0x02
#define ZAPI_NEXTHOP_FLAG_WEIGHT	0x04
#define ZAPI_NEXTHOP_FLAG_HAS_BACKUP	0x08 /* Nexthop has a backup */
#define ZAPI_NEXTHOP_FLAG_SEG6		0x10
#define ZAPI_NEXTHOP_FLAG_SEG6LOCAL	0x20
#define ZAPI_NEXTHOP_FLAG_EVPN		0x40
/*
 * An EVPN next hop names the L3 instance of its tenant, zebra finds the interface
 * from that, so its own index is 0. The VNI of the packet is in the name, so it has
 * no label. bgpd alone says it: an answer of zebra has an interface and no name. A
 * route says it with ZAPI_NEXTHOP_FLAG_EVPN and a router MAC. The member of a group
 * says it without: its router MAC is that of the VTEP in the instance.
 */
#define ZAPI_NEXTHOP_FLAG_EVPN_NAMED 0x80

/*
 * ZAPI Nexthop Group. For use with protocol creation of nexthop groups.
 */
struct zapi_nhg {
	uint16_t proto;
	uint32_t id;

	struct nhg_resilience resilience;

	uint16_t nexthop_num;
	struct zapi_nexthop nexthops[MULTIPATH_NUM];

	uint16_t backup_nexthop_num;
	struct zapi_nexthop backup_nexthops[MULTIPATH_NUM];
};

/*
 * Some of these data structures do not map easily to
 * a actual data structure size giving different compilers
 * and systems.  For those data structures we need
 * to use the smallest available stream_getX/putX functions
 * to encode/decode.
 */
struct zapi_route {
	uint8_t type;
	unsigned short instance;

	/* If you add flags, update zclient_dump_route_flags */
	uint32_t flags;
/*
 * Cause Zebra to consider this routes nexthops recursively
 */
#define ZEBRA_FLAG_ALLOW_RECURSION    0x01
/*
 * This is a route that is read in on startup that was left around
 * from a previous run of FRR
 */
#define ZEBRA_FLAG_SELFROUTE          0x02
/*
 * This flag is used to tell Zebra that the BGP route being passed
 * down is a IBGP route
 */
#define ZEBRA_FLAG_IBGP               0x04
/*
 * This is a route that has been selected for FIB installation.
 * This flag is set in zebra and can be passed up to routing daemons
 */
#define ZEBRA_FLAG_SELECTED           0x08
/*
 * This is a route that we are telling Zebra that this route *must*
 * win and will be installed even over ZEBRA_FLAG_SELECTED
 */
#define ZEBRA_FLAG_FIB_OVERRIDE       0x10
/*
 * This flag tells Zebra that the route is a EVPN route and should
 * be treated specially
 */
#define ZEBRA_FLAG_EVPN_ROUTE         0x20
/*
 * This flag tells Zebra that it should treat the distance passed
 * down as an additional discriminator for route selection of the
 * route entry.  This mainly is used for backup static routes.
 */
#define ZEBRA_FLAG_RR_USE_DISTANCE    0x40
/*
 * This flag tells everyone that the route was intentionally
 * not offloaded and the route will be sent to the cpu for
 * forwarding.  This flag makes no sense unless you are in
 * an asic offload situation
 */
#define ZEBRA_FLAG_TRAPPED            0x80
/*
 * This flag tells everyone that the route has been
 * successfully offloaded to an asic for forwarding.
 * This flag makes no sense unless you are in an asic
 * offload situation.
 */
#define ZEBRA_FLAG_OFFLOADED          0x100
/*
 * This flag tells everyone that the route has
 * failed offloading.
 * This flag makes no sense unless you are in an asic
 * offload situation.
 */
#define ZEBRA_FLAG_OFFLOAD_FAILED     0x200

/*
 * This flag lets us know that we think the route entry
 * received has caused us to be out of sync with the
 * kernel (NLM_F_APPEND at the very least )
 */
#define ZEBRA_FLAG_OUTOFSYNC          0x400
/*
 * This flag lets us know that the route entry is
 * associated to the table ID and must remain when the
 * table ID is de-associated from a VRF.
 */
#define ZEBRA_FLAG_TABLEID 0x800

#define ZEBRA_FLAG_USE_RECURSIVE_WEIGHT 0x1000
/*
 * The route may lead to the gateway of an EVPN IP prefix route of its VRF, says
 * its owner. zebra gives it back with the answers about a next hop.
 */
#define ZEBRA_FLAG_GATEWAY_SOURCE 0x2000

	/* The older XXX_MESSAGE flags live here */
	uint32_t message;

	/*
	 * This is an enum but we are going to treat it as a uint8_t
	 * for purpose of encoding/decoding
	 */
	safi_t safi;

	struct prefix prefix;
	struct prefix_ipv6 src_prefix;

	uint32_t nhgid;

	uint8_t distance;

	uint32_t metric;

	route_tag_t tag;

	uint32_t mtu;

	vrf_id_t vrf_id;

	uint32_t tableid;

	/* SR-TE color (used for nexthop updates only). */
	uint32_t srte_color;

	/*
	 * Note well: this field marks the end of the part of the struct
	 * that is memset to zero to initialize. We avoid memset of the entire
	 * struct because that can be very expensive if we have a large ecmp
	 * scale. We hand-init the counters associated with the large
	 * embedded fields.
	 * If you add an attribute before this one, it will be memset;
	 * if you add a very large field, everyone will suffer.
	 */

	uint16_t nexthop_num;
	struct zapi_nexthop nexthops[MULTIPATH_NUM];

	/* Support backup routes for IP FRR, TI-LFA, traffic engineering */
	uint16_t backup_nexthop_num;
	struct zapi_nexthop backup_nexthops[MULTIPATH_NUM];

#define ZAPI_MESSAGE_OPAQUE_LENGTH 1024
	struct {
		uint16_t length;
		uint8_t data[ZAPI_MESSAGE_OPAQUE_LENGTH];
	} opaque;
};

extern char *zclient_dump_route_flags(uint32_t flags, char *buf, size_t len);

struct zapi_labels {
	uint8_t message;
#define ZAPI_LABELS_FTN           0x01
#define ZAPI_LABELS_HAS_BACKUPS   0x02
	enum lsp_types_t type;
	mpls_label_t local_label;
	struct {
		struct prefix prefix;
		uint8_t type;
		unsigned short instance;
	} route;

	uint16_t nexthop_num;
	struct zapi_nexthop nexthops[MULTIPATH_NUM];

	/* Backup nexthops, if present */
	uint16_t backup_nexthop_num;
	struct zapi_nexthop backup_nexthops[MULTIPATH_NUM];
};

struct zapi_srte_tunnel {
	enum lsp_types_t type;
	mpls_label_t local_label;
	uint8_t label_num;
	mpls_label_t labels[MPLS_MAX_LABELS];
};

struct zapi_sr_policy {
	uint32_t color;
	struct ipaddr endpoint;
	char name[SRTE_POLICY_NAME_MAX_LENGTH];
	struct zapi_srte_tunnel segment_list;
	int status;
};

struct zapi_pw {
	char ifname[IFNAMSIZ];
	ifindex_t ifindex;
	int type;
	int af;
	union g_addr nexthop;
	uint32_t local_label;
	uint32_t remote_label;
	uint8_t flags;
	union pw_protocol_fields data;
	uint8_t protocol;
};

struct zapi_pw_status {
	char ifname[IFNAMSIZ];
	ifindex_t ifindex;
	uint32_t status;
};

/* IGP instance data associated to a RLFA. */
struct zapi_rlfa_igp {
	vrf_id_t vrf_id;
	int protocol;
	union {
		struct {
			char area_tag[32];
			struct {
				int tree_id;
				int level;
				unsigned int run_id;
			} spf;
		} isis;
	};
};

/* IGP -> LDP RLFA (un)registration message. */
struct zapi_rlfa_request {
	/* IGP instance data. */
	struct zapi_rlfa_igp igp;

	/* Destination prefix. */
	struct prefix destination;

	/* PQ node address. */
	struct in_addr pq_address;
};

/* LDP -> IGP RLFA label update. */
struct zapi_rlfa_response {
	/* IGP instance data. */
	struct zapi_rlfa_igp igp;

	/* Destination prefix. */
	struct prefix destination;

	/* Resolved LDP labels. */
	mpls_label_t pq_label;
	uint16_t nexthop_num;
	struct {
		int family;
		union g_addr gate;
		mpls_label_t label;
	} nexthops[MULTIPATH_NUM];
};

enum zapi_route_notify_owner {
	ZAPI_ROUTE_FAIL_INSTALL,
	ZAPI_ROUTE_BETTER_ADMIN_WON,
	ZAPI_ROUTE_INSTALLED,
	ZAPI_ROUTE_REMOVED,
	ZAPI_ROUTE_REMOVE_FAIL,
};

enum zapi_nhg_notify_owner {
	ZAPI_NHG_FAIL_INSTALL,
	ZAPI_NHG_INSTALLED,
	ZAPI_NHG_REMOVED,
	ZAPI_NHG_REMOVE_FAIL,
};

enum zapi_rule_notify_owner {
	ZAPI_RULE_FAIL_INSTALL,
	ZAPI_RULE_INSTALLED,
	ZAPI_RULE_REMOVED,
	ZAPI_RULE_FAIL_REMOVE,
};

enum ipset_type {
	IPSET_NET_NET = 1,
	IPSET_NET_PORT_NET,
	IPSET_NET_PORT,
	IPSET_NET
};

enum zapi_ipset_notify_owner {
	ZAPI_IPSET_FAIL_INSTALL = 0,
	ZAPI_IPSET_INSTALLED,
	ZAPI_IPSET_REMOVED,
	ZAPI_IPSET_FAIL_REMOVE,
};

enum zapi_ipset_entry_notify_owner {
	ZAPI_IPSET_ENTRY_FAIL_INSTALL = 0,
	ZAPI_IPSET_ENTRY_INSTALLED,
	ZAPI_IPSET_ENTRY_REMOVED,
	ZAPI_IPSET_ENTRY_FAIL_REMOVE,
};

enum zapi_iptable_notify_owner {
	ZAPI_IPTABLE_FAIL_INSTALL = 0,
	ZAPI_IPTABLE_INSTALLED,
	ZAPI_IPTABLE_REMOVED,
	ZAPI_IPTABLE_FAIL_REMOVE,
};

enum zapi_srv6_sid_notify {
	ZAPI_SRV6_SID_FAIL_ALLOC = 0,
	ZAPI_SRV6_SID_ALLOCATED,
	ZAPI_SRV6_SID_RELEASED,
	ZAPI_SRV6_SID_FAIL_RELEASE,
};

enum zclient_send_status {
	ZCLIENT_SEND_FAILURE = -1,
	ZCLIENT_SEND_SUCCESS = 0,
	ZCLIENT_SEND_BUFFERED = 1
};

static inline const char *
zapi_nhg_notify_owner2str(enum zapi_nhg_notify_owner note)
{
	switch (note) {
	case ZAPI_NHG_FAIL_INSTALL:
		return "ZAPI_NHG_FAIL_INSTALL";
	case ZAPI_NHG_INSTALLED:
		return "ZAPI_NHG_INSTALLED";
	case ZAPI_NHG_REMOVE_FAIL:
		return "ZAPI_NHG_REMOVE_FAIL";
	case ZAPI_NHG_REMOVED:
		return "ZAPI_NHG_REMOVED";
	}

	return "UNKNOWN";
}

static inline const char *
zapi_rule_notify_owner2str(enum zapi_rule_notify_owner note)
{
	switch (note) {
	case ZAPI_RULE_FAIL_INSTALL:
		return "ZAPI_RULE_FAIL_INSTALL";
	case ZAPI_RULE_INSTALLED:
		return "ZAPI_RULE_INSTALLED";
	case ZAPI_RULE_FAIL_REMOVE:
		return "ZAPI_RULE_FAIL_REMOVE";
	case ZAPI_RULE_REMOVED:
		return "ZAPI_RULE_REMOVED";
	}

	return "UNKNOWN";
}

static inline const char *zapi_srv6_sid_notify2str(enum zapi_srv6_sid_notify note)
{
	switch (note) {
	case ZAPI_SRV6_SID_FAIL_ALLOC:
		return "ZAPI_SRV6_SID_FAIL_ALLOC";
	case ZAPI_SRV6_SID_ALLOCATED:
		return "ZAPI_SRV6_SID_ALLOCATED";
	case ZAPI_SRV6_SID_FAIL_RELEASE:
		return "ZAPI_SRV6_SID_FAIL_RELEASE";
	case ZAPI_SRV6_SID_RELEASED:
		return "ZAPI_SRV6_SID_RELEASED";
	}

	return "UNKNOWN";
}

/* Zebra MAC types */
#define ZEBRA_MACIP_TYPE_STICKY                0x01 /* Sticky MAC*/
#define ZEBRA_MACIP_TYPE_GW                    0x02 /* gateway (SVI) mac*/
/* 0x04 and 0x08 are free: R and O travel in the ARP/ND byte below */
#define ZEBRA_MACIP_TYPE_SVI_IP                0x10 /* SVI MAC-IP */
#define ZEBRA_MACIP_TYPE_PROXY_ADVERT          0x20 /* Not locally active */
#define ZEBRA_MACIP_TYPE_SYNC_PATH             0x40 /* sync path */
#define ZEBRA_MACIP_TYPE_IRB		       0x80 /* local IRB set entry */
/* XXX - flags is an u8; that needs to be changed to u32 if you need
 * to allocate past 0x80.  Additionally touch zclient_evpn_dump_macip_flags
 */

/*
 * The ARP/ND extended community (RFC 9047) of a MAC/IP route, one byte
 * after the ESI. ZEBRA_MACIP_ADD: zebra decides whether bgpd's route
 * carries one and its flags. ZEBRA_REMOTE_MACIP_ADD: whether the peer's
 * route carried one (for a sync path: the ES peer's route) and its R and O,
 * zebra decides what the neighbor is. I is about the binding, also without
 * the community: a route binds the address to this MAC immutably. ZEBRA_REMOTE_MACIP_ADD continues
 * with the VTEP of the peer whose route it is (the ES peer's for a sync
 * path), for zebra's reports: the VTEP before the flags is the forwarding
 * next hop, zero when the ESI is.
 */
#define ZEBRA_MACIP_ARP_ND_SEND	     0x01 /* the route carries the community */
#define ZEBRA_MACIP_ARP_ND_ROUTER    0x02 /* R */
#define ZEBRA_MACIP_ARP_ND_OVERRIDE  0x04 /* O */
#define ZEBRA_MACIP_ARP_ND_IMMUTABLE 0x08 /* I */
#define MACIP_BUF_SIZE 128
extern char *zclient_evpn_dump_macip_flags(uint8_t flags, char *buf,
					   size_t len);

/* Zebra ES VTEP flags (ZEBRA_REMOTE_ES_VTEP_ADD) */
/* ESR has been rxed from the VTEP. Only VTEPs that have advertised the
 * Type-4 route can participate in DF election.
 */
#define ZAPI_ES_VTEP_FLAG_ESR_RXED (1 << 0)
/*
 * The segment is single-active (RFC 7432 section 14.1.1): said of the segment,
 * in the message of each of its VTEPs, whichever node says so.
 */
#define ZAPI_ES_VTEP_FLAG_SINGLE_ACTIVE (1 << 1)
/* The VTEP is a next hop for the MACs of the segment: its Type-1 routes say so.
 * One without the flag is in no nexthop group.
 */
#define ZAPI_ES_VTEP_FLAG_NEXT_HOP (1 << 2)

enum zebra_neigh_state {
	ZEBRA_NEIGH_INACTIVE = 0,
	ZEBRA_NEIGH_ACTIVE = 1,
	/*
	 * In ZEBRA_MACIP_DEL alone: a route of a peer that bgpd told has the
	 * host now. ACTIVE there: the host is gone.
	 */
	ZEBRA_NEIGH_TAKEN = 2,
};

struct zclient_options {
	bool synchronous;

	/* auxiliary = don't call common lib/ handlers that manage bits.
	 * Those should only run once, on the "main" zclient, which this is
	 * not.  (This is also set for synchronous clients.)
	 */
	bool auxiliary;

	/*
	 * The daemon keeps state per VRF, so a VRF add of zebra that
	 * contradicts what the session knows ends the process (vrf_zapi.h).
	 * The main session of such a daemon asks for it by
	 * zclient_options_vrf_state, zclient_options_default does not have it.
	 */
	bool vrf_ends;
};

extern const struct zclient_options zclient_options_default;
extern const struct zclient_options zclient_options_vrf_state;
extern const struct zclient_options zclient_options_sync;
extern const struct zclient_options zclient_options_auxiliary;

/* link layer representation for GRE like interfaces
 * ip_in is the underlay IP, ip_out is the tunnel dest
 * index stands for the index of the interface
 * ndm state stands for the NDM value in netlink
 * (see linux/neighbour.h)
 */
#define ZEBRA_NEIGH_STATE_INCOMPLETE (0x01)
#define ZEBRA_NEIGH_STATE_REACHABLE (0x02)
#define ZEBRA_NEIGH_STATE_STALE (0x04)
#define ZEBRA_NEIGH_STATE_DELAY (0x08)
#define ZEBRA_NEIGH_STATE_PROBE (0x10)
#define ZEBRA_NEIGH_STATE_FAILED (0x20)
#define ZEBRA_NEIGH_STATE_NOARP (0x40)
#define ZEBRA_NEIGH_STATE_PERMANENT (0x80)
#define ZEBRA_NEIGH_STATE_NONE (0x00)

struct zapi_neigh_ip {
	int cmd;
	int ip_len;
	struct ipaddr ip_in;
	struct ipaddr ip_out;
	ifindex_t index;
	uint32_t ndm_state;
};
int zclient_neigh_ip_decode(struct stream *s, struct zapi_neigh_ip *api);
int zclient_neigh_ip_encode(struct stream *s, uint16_t cmd, union sockunion *in,
			    union sockunion *out, struct interface *ifp,
			    int ndm_state, int ip_len);

/*
 * We reserve the top 4 bits for l2-NHG, everything else
 * is for zebra/proto l3-NHG.
 *
 * Each client is going to get it's own nexthop group space
 * and we'll separate them, we'll figure out where to start based upon
 * the route_types.h
 */
#define ZEBRA_NHG_PROTO_UPPER                                                  \
	((uint32_t)250000000) /* Bottom 28 bits then rounded down */
#define ZEBRA_NHG_PROTO_SPACING (ZEBRA_NHG_PROTO_UPPER / ZEBRA_ROUTE_MAX)
#define ZEBRA_NHG_PROTO_LOWER                                                  \
	(ZEBRA_NHG_PROTO_SPACING * (ZEBRA_ROUTE_LOCAL + 1))

extern uint32_t zclient_get_nhg_start(uint32_t proto);

extern struct zclient *zclient_new(struct event_loop *m,
				   const struct zclient_options *opt,
				   zclient_handler *const *handlers,
				   size_t n_handlers);

extern void zclient_init(struct zclient *zc, int redist_default, unsigned short instance,
			 struct zebra_privs_t *privs);
extern int zclient_start(struct zclient *zclient);
extern void zclient_stop(struct zclient *zclient);

/*
 * zclient, a daemon's ordinary session to zebra, and sync, its
 * synchronous session to the label manager (redist_default, instance and
 * a session id of its own set), share fate, as zebra closes both when one
 * closes. A failed read or write on either resets both: the daemon hears
 * of it once, by zclient's zebra_disconnected, and drops what zebra held
 * for it. Both connect again, the label manager session first (its HELLO
 * and its label manager connect), then zclient, whose zebra_connected
 * runs with both up: the daemon asks for its labels and replays there.
 * Called before zclient connects.
 */
extern void zclient_share_fate(struct zclient *zclient, struct zclient *sync);
extern void zclient_reset(struct zclient *zclient);
extern void zclient_free(struct zclient *zclient);

extern int zclient_socket_connect(struct zclient *zclient);

/*
 * The registrations of numbered instances (an OSPF instance, a kernel table
 * of `redistribute table`) are kept per VRF, as zebra keeps them: one VRF's
 * registration is neither found, nor replaced, nor taken away by another
 * VRF's of the same number. add keeps one entry per key.
 */
extern struct redist_instance *redist_check_instance(struct redist_proto *red, vrf_id_t vrf_id,
						     unsigned short instance);
extern void redist_add_instance(struct redist_proto *red, vrf_id_t vrf_id, unsigned short instance);
extern void redist_del_instance(struct redist_proto *red, vrf_id_t vrf_id, unsigned short instance);
/* Takes away every numbered instance and table-direct entry of one VRF. */
extern void redist_del_vrf(struct redist_proto *red, vrf_id_t vrf_id);
extern void redist_del_all_instances(struct redist_proto *red);

extern struct redist_table_direct *
redist_lookup_table_direct(const struct redist_proto *red, const struct redist_table_direct *table);
extern bool redist_table_direct_has_id(const struct redist_proto *red, int table_id);
extern void redist_add_table_direct(struct redist_proto *red,
				    const struct redist_table_direct *table);
extern void redist_del_table_direct(struct redist_proto *red,
				    const struct redist_table_direct *table);


/*
 * Send to zebra that the specified vrf is using label to resolve
 * itself for L3VPN's.  Repeated calls of this function with
 * different labels will cause an effective update of the
 * label for lookup.  If you pass in MPLS_LABEL_NONE
 * we will cause a delete action and remove this label pop
 * operation.
 *
 * The underlying AF_MPLS doesn't care about afi's
 * but we can make the zebra_vrf keep track of what
 * we have installed and play some special games
 * to get them both installed.
 */
extern enum zclient_send_status
zclient_send_vrf_label(struct zclient *zclient, vrf_id_t vrf_id, afi_t afi,
		       mpls_label_t label, enum lsp_types_t ltype);

extern enum zclient_send_status zclient_send_localsid(struct zclient *zclient, uint8_t cmd,
						      const struct in6_addr *sid,
						      uint16_t prefixlen, ifindex_t oif,
						      enum seg6local_action_t action,
						      const struct seg6local_context *context);

extern void zclient_send_reg_requests(struct zclient *zclient, vrf_id_t vrf_id);
extern void zclient_send_dereg_requests(struct zclient *zclient, vrf_id_t vrf_id);
extern enum zclient_send_status
zclient_send_router_id_update(struct zclient *zclient,
			      zebra_message_types_t type, afi_t afi,
			      vrf_id_t vrf_id);

extern enum zclient_send_status zclient_send_interface_radv_req(struct zclient *zclient,
								vrf_id_t vrf_id,
								struct interface *ifp, int enable,
								uint32_t ra_interval);
extern enum zclient_send_status zclient_send_interface_protodown(struct zclient *zclient,
								 vrf_id_t vrf_id,
								 struct interface *ifp, bool down);

/* Send redistribute command to zebra daemon. Do not update zclient state. */
extern enum zclient_send_status
zebra_redistribute_send(int command, struct zclient *, afi_t, int type,
			unsigned short instance, vrf_id_t vrf_id);

extern enum zclient_send_status
zebra_redistribute_default_send(int command, struct zclient *zclient, afi_t afi,
				vrf_id_t vrf_id);

/* Send route notify request to zebra */
extern int zebra_route_notify_send(int command, struct zclient *zclient,
				   bool set);

/*
 * The number of the session with zebra, which a daemon writes to each route that it is
 * given for redistribution, and whether a route with that number was given last by a zebra
 * before the one of now. ZAPI_SESSION_NONE is for a route that is not from zebra.
 */
extern uint32_t zclient_told_now(void);
extern bool zclient_told_before(uint32_t told);

/*
 * ZEBRA_REDISTRIBUTE_SNAPSHOT_DONE of the registration of afi, type, instance in vrf_id, or
 * of type ZAPI_REDIST_DEFAULT.
 */
extern int zapi_redistribute_snapshot_done_encode(struct stream *s, vrf_id_t vrf_id, afi_t afi,
						  int type, unsigned short instance);
extern int zapi_redistribute_snapshot_done_decode(struct stream *s, afi_t *afi, int *type,
						  unsigned short *instance);

/* frr-services name-type: 64 characters */
#define ZAPI_SVC_NAMSIZ	     65
#define ZAPI_SVC_REASON_SIZE 160

/*
 * A VRRP instance of a redundancy-mode vrrp set: the set by its model key,
 * the tenant its bridge domain names and the address family of the
 * instance (AF_INET, AF_INET6), which is not always the family of the
 * addresses it carries. The tenant is a fixed value of a bridge domain: a
 * bridge domain that names another one is another bridge domain, and its
 * sets are other sets, with other bindings and other states.
 */
struct zapi_svc_vrrp_key {
	char vpls[ZAPI_SVC_NAMSIZ];
	char tenant[ZAPI_SVC_NAMSIZ]; /* vpls/vrf, "" for none */
	char set[ZAPI_SVC_NAMSIZ];
	uint8_t family;
};

/*
 * ZEBRA_SVC_VRRP_BINDING: where an instance runs. bound: parent is the
 * SVI (the VRRP parent), device the macvlan the instance advertises from,
 * device4 0 or the macvlan of the set's IPv4 addresses that an IPv6
 * instance carries. vrid is the group-id zebra bound for, mac and mac4 are
 * the virtual MACs it found device and device4 by: an interface keeps its
 * index when its MAC changes. Not bound: the instance cannot run, reason
 * says why.
 */
struct zapi_svc_vrrp_binding {
	struct zapi_svc_vrrp_key key;
	/*
	 * zebra's number of this binding, new for every change of it and for
	 * every new subscriber. vrrpd echoes it in its state reports: zebra
	 * takes a report only for the binding it sent last.
	 */
	uint32_t generation;
	bool bound;
	ifindex_t parent;
	ifindex_t device;
	ifindex_t device4;
	uint8_t vrid;
	struct ethaddr mac;
	struct ethaddr mac4;
	char reason[ZAPI_SVC_REASON_SIZE];
};

/* ZEBRA_SVC_VRRP_STATE: the RFC 5798 state of an instance */
enum zapi_svc_vrrp_fsm {
	ZAPI_SVC_VRRP_INITIALIZE = 0,
	ZAPI_SVC_VRRP_BACKUP = 1,
	ZAPI_SVC_VRRP_MASTER = 2,
};

struct zapi_svc_vrrp_state {
	struct zapi_svc_vrrp_key key;
	uint32_t generation; /* of the binding the instance runs on */
	enum zapi_svc_vrrp_fsm state;
	/* why the instance is in initialize, "" otherwise */
	char reason[ZAPI_SVC_REASON_SIZE];
};

extern bool zapi_svc_vrrp_key_same(const struct zapi_svc_vrrp_key *a,
				   const struct zapi_svc_vrrp_key *b);
extern enum zclient_send_status zapi_svc_vrrp_subscribe_send(struct zclient *zclient);
extern int zapi_svc_vrrp_binding_encode(struct stream *s, const struct zapi_svc_vrrp_binding *b);
extern int zapi_svc_vrrp_binding_decode(struct stream *s, struct zapi_svc_vrrp_binding *b);
extern enum zclient_send_status zapi_svc_vrrp_state_send(struct zclient *zclient,
							 const struct zapi_svc_vrrp_state *st);
extern int zapi_svc_vrrp_state_decode(struct stream *s, struct zapi_svc_vrrp_state *st);

#define ZAPI_VRRP_NAMSIZ 256
/* An IPv6 election can elect for IPv4 too, with another MAC */
#define ZAPI_VRRP_LEGS 2

/* What a run of an election is made of */
struct zapi_vrrp_run {
	char name[ZAPI_VRRP_NAMSIZ]; /* zebra's, vrrpd says it again at a new session */
	/* for the show: the bridge domain, its tenant and the gateway, "": none */
	char vpls[ZAPI_SVC_NAMSIZ];
	char tenant[ZAPI_SVC_NAMSIZ];
	char set[ZAPI_SVC_NAMSIZ];
	uint8_t family; /* of the advertisements, AF_INET or AF_INET6 */
	uint8_t vrid;
	uint8_t n;
	struct {
		struct ethaddr mac;
		ifindex_t ifindex;
		struct prefix *addrs; /* darr, as zebra puts them on the device */
	} leg[ZAPI_VRRP_LEGS];	      /* it advertises from the first one */
	/* these can change while it runs */
	uint8_t version;
	uint8_t priority;
	uint16_t interval; /* centiseconds */
	bool preempt;
	bool checksum_pseudo; /* VRRPv3 over IPv4 with the pseudo-header */
};

enum zapi_vrrp_word_kind {
	ZAPI_VRRP_RUN,	/* take part in the election. Of a run that goes on: what can change has */
	ZAPI_VRRP_OPEN, /* the devices serve: advertise from now on */
	ZAPI_VRRP_HELD, /* the devices are held or gone: say goodbye */
	ZAPI_VRRP_SHUT, /* they do not serve, but they are not held: say nothing any more */
	/*
	 * For the show alone, of no run (0): what is configured and does not run, with the
	 * reason. ends: no more, by the name
	 */
	ZAPI_VRRP_IDLE,
};

struct zapi_vrrp_word {
	enum zapi_vrrp_word_kind kind;
	ifindex_t parent;
	uint32_t run; /* its number, never the same one again in the life of a zebra */
	bool ends;    /* HELD, SHUT: the run is over with that, else this node is backup */
	struct zapi_vrrp_run what;	   /* RUN, IDLE */
	char reason[ZAPI_SVC_REASON_SIZE]; /* IDLE */
};

enum zapi_vrrp_report_kind {
	ZAPI_VRRP_RUNS,	 /* role, what: it runs that, of a session before */
	ZAPI_VRRP_ROLE,	 /* role, reason: it is that now */
	ZAPI_VRRP_RENEW, /* a master goes on advertising */
	ZAPI_VRRP_ENDED, /* the run is over */
	ZAPI_VRRP_ENDS,	 /* vrrpd is told to end, it waits for the last word of each run */
};

struct zapi_vrrp_report {
	enum zapi_vrrp_report_kind kind;
	ifindex_t parent;
	uint32_t run;
	enum zapi_svc_vrrp_fsm role;
	char reason[ZAPI_SVC_REASON_SIZE]; /* of ZAPI_SVC_VRRP_INITIALIZE */
	struct zapi_vrrp_run what;	   /* RUNS */
};

extern void zapi_vrrp_run_fini(struct zapi_vrrp_run *run);
extern void zapi_vrrp_word_encode(struct stream *s, const struct zapi_vrrp_word *word);
/* 0, or -1 with nothing left to free. What a run has goes with zapi_vrrp_run_fini() */
extern int zapi_vrrp_word_decode(struct stream *s, struct zapi_vrrp_word *word);
extern void zapi_vrrp_report_encode(struct stream *s, const struct zapi_vrrp_report *report);
extern int zapi_vrrp_report_decode(struct stream *s, struct zapi_vrrp_report *report);

/* If state has changed, update state and call zebra_redistribute_send. */
extern void zclient_redistribute(int command, struct zclient *zclient, afi_t afi, int type,
				 unsigned short instance, vrf_id_t vrf_id);

/* If state has changed, update state and send the command to zebra. */
extern void zclient_redistribute_default(int command, struct zclient *zclient, afi_t afi,
					 vrf_id_t vrf_id);

/*
 * Send the message in zclient->obuf to the zebra daemon (or enqueue it).
 * Returns:
 * -1 on a I/O error
 *  0 data was successfully sent
 *  1 data was buffered for future usage
 */
extern enum zclient_send_status zclient_send_message(struct zclient *zclient);

/* create header for command, length to be filled in by user later */
extern void zclient_create_header(struct stream *s, uint16_t command, vrf_id_t vrf_id);
/*
 * Read sizeof(struct zmsghdr) bytes from the provided socket and parse the
 * received data into the specified fields. If this is successful, read the
 * rest of the packet into the provided stream.
 *
 * s
 *    The stream to read into
 *
 * sock
 *    The socket to read from
 *
 * size
 *    Parsed message size will be placed in the pointed-at integer
 *
 * marker
 *    Parsed marker will be placed in the pointed-at byte
 *
 * version
 *    Parsed version will be placed in the pointed-at byte
 *
 * vrf_id
 *    Parsed VRF ID will be placed in the pointed-at vrf_id_t
 *
 * cmd
 *    Parsed command number will be placed in the pointed-at integer
 *
 * Returns:
 *    -1 if:
 *    - insufficient data for header was read
 *    - a version mismatch was detected
 *    - a marker mismatch was detected
 *    - header size field specified more data than could be read
 */
extern int zclient_read_header(struct stream *s, int sock, uint16_t *size,
			       uint8_t *marker, uint8_t *version,
			       vrf_id_t *vrf_id, uint16_t *cmd);
/*
 * Parse header from ZAPI message stream into struct zmsghdr.
 * This function assumes the stream getp points at the first byte of the header.
 * If the function is successful then the stream getp will point to the byte
 * immediately after the last byte of the header.
 *
 * zmsg
 *    The stream containing the header
 *
 * hdr
 *    The header struct to parse into.
 *
 * Returns:
 *    true if parsing succeeded, false otherwise
 */
extern bool zapi_parse_header(struct stream *zmsg, struct zmsghdr *hdr);

extern enum zclient_send_status zclient_interface_set_arp(struct zclient *client,
							  struct interface *ifp,
							  bool arp_enable);
extern enum zclient_send_status
zclient_interface_set_master(struct zclient *client, struct interface *master,
			     struct interface *slave);
extern struct interface *zebra_interface_state_read(struct stream *s, vrf_id_t);
extern struct connected *zebra_interface_address_read(int type, struct stream *s,
						      vrf_id_t vrf_id);
extern struct nbr_connected *
zebra_interface_nbr_address_read(int, struct stream *, vrf_id_t);
extern int zebra_router_id_update_read(struct stream *s, struct prefix *rid);

extern struct interface *zebra_interface_link_params_read(struct stream *s,
							  vrf_id_t vrf_id,
							  bool *changed);
extern size_t zebra_interface_link_params_write(struct stream *s, struct interface *ifp);
extern enum zclient_send_status
zclient_send_get_label_chunk(struct zclient *zclient, uint8_t keep,
			     uint32_t chunk_size, uint32_t base);

extern int lm_label_manager_connect(struct zclient *zclient, int async);
extern int lm_get_label_chunk(struct zclient *zclient, uint8_t keep,
			      uint32_t base, uint32_t chunk_size,
			      uint32_t *start, uint32_t *end);
extern int lm_release_label_chunk(struct zclient *zclient, uint32_t start,
				  uint32_t end);
extern int tm_table_manager_connect(struct zclient *zclient);
extern int tm_get_table_chunk(struct zclient *zclient, uint32_t chunk_size,
			      uint32_t *start, uint32_t *end);
extern int tm_release_table_chunk(struct zclient *zclient, uint32_t start,
				  uint32_t end);

/* Zebra SRv6 Manager flags */
#define ZAPI_SRV6_MANAGER_SID_FLAG_HAS_SID_VALUE 0x01
#define ZAPI_SRV6_MANAGER_SID_FLAG_HAS_LOCATOR	 0x02
#define ZAPI_SRV6_MANAGER_SID_FLAG_IS_LOCALONLY	 0x04

extern int srv6_manager_get_locator_chunk(struct zclient *zclient,
					  const char *locator_name);
extern int srv6_manager_release_locator_chunk(struct zclient *zclient,
					      const char *locator_name);
extern int srv6_manager_get_locator(struct zclient *zclient,
				    const char *locator_name);
extern int srv6_manager_get_sid(struct zclient *zclient, const struct srv6_sid_ctx *ctx,
				struct in6_addr *sid_value, const char *locator_name,
				uint32_t *sid_func, bool is_localonly);
extern int srv6_manager_release_sid(struct zclient *zclient, const struct srv6_sid_ctx *ctx,
				    const char *locator_name, bool is_localonly);

extern enum zclient_send_status zebra_send_sr_policy(struct zclient *zclient,
						     int cmd,
						     struct zapi_sr_policy *zp);
extern int zapi_sr_policy_encode(struct stream *s, int cmd,
				 struct zapi_sr_policy *zp);
extern int zapi_sr_policy_decode(struct stream *s, struct zapi_sr_policy *zp);
extern int zapi_sr_policy_notify_status_decode(struct stream *s,
					       struct zapi_sr_policy *zp);

extern enum zclient_send_status zebra_send_mpls_labels(struct zclient *zclient,
						       int cmd,
						       struct zapi_labels *zl);
extern int zapi_labels_encode(struct stream *s, int cmd,
			      struct zapi_labels *zl);
extern int zapi_labels_decode(struct stream *s, struct zapi_labels *zl);

extern int zapi_srv6_locator_encode(struct stream *s,
				    const struct srv6_locator *l);
extern int zapi_srv6_locator_decode(struct stream *s, struct srv6_locator *l);
extern int zapi_srv6_locator_chunk_encode(struct stream *s,
					  const struct srv6_locator_chunk *c);
extern int zapi_srv6_locator_chunk_decode(struct stream *s,
					  struct srv6_locator_chunk *c);
extern bool zapi_srv6_locname_decode(struct stream *s, char *buf, size_t bufsize,
				     const char *caller);
extern void zapi_srv6_locname_encode(struct stream *s, const char *name, const char *caller);

#define ZAPI_GET_SRV6_LOCNAME(BUF, S)                                                             \
	do {                                                                                      \
		if (!zapi_srv6_locname_decode((S), (BUF), sizeof(BUF), __func__))                 \
			goto stream_failure;                                                      \
	} while (0)

extern enum zclient_send_status zebra_send_pw(struct zclient *zclient,
					      int command, struct zapi_pw *pw);
extern int zebra_read_pw_status_update(ZAPI_CALLBACK_ARGS,
				       struct zapi_pw_status *pw);

extern enum zclient_send_status zclient_route_send(uint8_t cmd, struct zclient *zclient,
						   struct zapi_route *api);
extern enum zclient_send_status
zclient_send_rnh(struct zclient *zclient, int command, const struct prefix *p,
		 safi_t safi, bool connected, bool resolve_via_default,
		 vrf_id_t vrf_id);
/* a register or unregister of one prefix with the registration's lifetime id */
extern enum zclient_send_status zclient_send_rnh_id(struct zclient *zclient, int command,
						    const struct prefix *p, safi_t safi,
						    bool connected, bool resolve_via_default,
						    vrf_id_t vrf_id, uint64_t id);
extern void zapi_rnh_encode(struct stream *s, int command, const struct prefix *p, safi_t safi,
			    bool connected, bool resolve_via_default, vrf_id_t vrf_id, uint64_t id);
extern void zapi_nht_answer_header_encode(struct stream *s, const struct zapi_nht_answer *answer);
extern const char *zapi_nht_source_str(enum zapi_nht_source source);
extern bool zapi_nexthop_update_decode(struct stream *s, struct prefix *match,
				       struct zapi_route *nhr, struct zapi_nht_answer *answer);
int zapi_nexthop_encode(struct stream *s, const struct zapi_nexthop *api_nh,
			uint32_t api_flags, uint32_t api_message);

/* Init apis for the route and nexthop: these are more efficient than
 * blind memset, so ... use them.
 */
void zapi_route_init(struct zapi_route *zr);
void zapi_nexthop_init(struct zapi_nexthop *znh);
/*
 * The order of two zapi nexthops (struct zapi_nexthop *) in a route: 0 for
 * the same nexthop.
 */
extern int zapi_nexthop_cmp(const void *item1, const void *item2);

extern int zapi_route_encode(uint8_t cmd, struct stream *s, struct zapi_route *api);
extern int zapi_route_decode(struct stream *s, struct zapi_route *api);
extern int zapi_nexthop_decode(struct stream *s, struct zapi_nexthop *api_nh,
			       uint32_t api_flags, uint32_t api_message);
bool zapi_nhg_notify_decode(struct stream *s, uint32_t *id,
			    enum zapi_nhg_notify_owner *note);
bool zapi_route_notify_decode(struct stream *s, struct prefix *p,
			      uint32_t *tableid,
			      enum zapi_route_notify_owner *note,
			      afi_t *afi, safi_t *safi);
bool zapi_route_notify_decode_srcdest(struct stream *s, struct prefix *p, struct prefix *src_p,
				      uint32_t *tableid, enum zapi_route_notify_owner *note,
				      afi_t *afi, safi_t *safi);
bool zapi_rule_notify_decode(struct stream *s, uint32_t *seqno,
			     uint32_t *priority, uint32_t *unique, char *ifname,
			     enum zapi_rule_notify_owner *note);
bool zapi_ipset_notify_decode(struct stream *s,
			      uint32_t *unique,
			     enum zapi_ipset_notify_owner *note);

/* Normally use SRV6_LOCNAME_SIZE for the locator name buffer */
bool zapi_srv6_sid_notify_decode(struct stream *s, struct srv6_sid_ctx *ctx,
				 struct in6_addr *sid_value, uint32_t *func,
				 uint32_t *wide_func, enum zapi_srv6_sid_notify *note,
				 char *locator_name, size_t loc_size);

/* Nexthop-group message apis */
extern enum zclient_send_status
zclient_nhg_send(struct zclient *zclient, int cmd, struct zapi_nhg *api_nhg);

#define ZEBRA_IPSET_NAME_SIZE   32

bool zapi_ipset_entry_notify_decode(struct stream *s,
	    uint32_t *unique,
	    char *ipset_name,
	    enum zapi_ipset_entry_notify_owner *note);
bool zapi_iptable_notify_decode(struct stream *s,
		uint32_t *unique,
		enum zapi_iptable_notify_owner *note);

extern struct nexthop *
nexthop_from_zapi_nexthop(const struct zapi_nexthop *znh);
int zapi_nexthop_from_nexthop(struct zapi_nexthop *znh,
			      const struct nexthop *nh);
int zapi_backup_nexthop_from_nexthop(struct zapi_nexthop *znh,
				     const struct nexthop *nh);
const char *zapi_nexthop2str(const struct zapi_nexthop *znh, char *buf,
			     int bufsize);

/* Decode the zebra error message */
extern bool zapi_error_decode(struct stream *s, enum zebra_error_types *error);

/* Encode and decode restart capabilities */
extern enum zclient_send_status
zclient_capabilities_send(uint32_t cmd, struct zclient *zclient,
			  struct zapi_cap *api);
extern int32_t zapi_capabilities_decode(struct stream *s, struct zapi_cap *api);
/* ZEBRA_GR_KEPT, the whole message and its body */
extern void zapi_gr_kept_encode(struct stream *s, vrf_id_t vrf_id, uint8_t families);
extern bool zapi_gr_kept_decode(struct stream *s, uint8_t *families);
/* ZEBRA_EVPN_STARTUP_DELAY, the whole message and its body */
extern void zapi_evpn_startup_delay_encode(struct stream *s, uint32_t seconds);
extern bool zapi_evpn_startup_delay_decode(struct stream *s, uint32_t *seconds);

static inline void zapi_route_set_blackhole(struct zapi_route *api,
					    enum blackhole_type bh_type)
{
	api->nexthop_num = 1;
	zapi_nexthop_init(&api->nexthops[0]);
	api->nexthops[0].type = NEXTHOP_TYPE_BLACKHOLE;
	api->nexthops[0].vrf_id = VRF_DEFAULT;
	api->nexthops[0].bh_type = bh_type;
	SET_FLAG(api->message, ZAPI_MESSAGE_NEXTHOP);
};

static inline void zapi_route_set_nhg_id(struct zapi_route *api,
					 uint32_t *nhg_id)
{
	api->nexthop_num = 0;
	api->nhgid = *nhg_id;
	if (api->nhgid)
		SET_FLAG(api->message, ZAPI_MESSAGE_NHG);
};

/*
 * Send an OPAQUE message, contents opaque to zebra - but note that
 * the length of the payload is restricted by the zclient's
 * outgoing message buffer.
 * The message header is a message subtype; please use the registry
 * below to avoid sub-type collisions. Clients use the registration
 * apis to manage the specific opaque subtypes they want to receive.
 */
enum zclient_send_status zclient_send_opaque(struct zclient *zclient,
					     uint32_t type, const uint8_t *data,
					     size_t datasize);

enum zclient_send_status
zclient_send_opaque_unicast(struct zclient *zclient, uint32_t type,
			    uint8_t proto, uint16_t instance,
			    uint32_t session_id, const uint8_t *data,
			    size_t datasize);

/* Init functions also provided for clients who want to encode their
 * data inline into the zclient's stream buffer. Please use these instead
 * of hand-encoding the header info, since that may change over time.
 * Note that these will reset the zclient's outbound stream before encoding.
 */
enum zclient_send_status zapi_opaque_init(struct zclient *zclient,
					  uint32_t type, uint16_t flags);

enum zclient_send_status
zapi_opaque_unicast_init(struct zclient *zclient, uint32_t type, uint16_t flags,
			 uint8_t proto, uint16_t instance, uint32_t session_id);

/* Struct representing the decoded opaque header info */
struct zapi_opaque_msg {
	uint32_t type; /* Subtype */
	uint16_t len;  /* len after zapi header and this info */
	uint16_t flags;

	/* Sending client info */
	uint8_t src_proto;
	uint16_t src_instance;
	uint32_t src_session_id;

	/* Destination client info - *if* UNICAST flag is set */
	uint8_t dest_proto;
	uint16_t dest_instance;
	uint32_t dest_session_id;
};

#define ZAPI_OPAQUE_FLAG_UNICAST   0x01

/* Simple struct to convey registration/unreg requests */
struct zapi_opaque_reg_info {
	/* Message subtype */
	uint32_t type;

	/* Client session tuple */
	uint8_t proto;
	uint16_t instance;
	uint32_t session_id;
};

/* Simple struct conveying information about opaque notifications.
 * Daemons can request notifications about the status of registration for
 * opaque message types. For example, a client daemon can request notification
 * when a server registers to receive a certain message code. Or a server can
 * request notification when a subscriber registers for its output.
 */
struct zapi_opaque_notif_info {
	bool request;	   /* Request to register, or notification from zebra */
	bool reg;	   /* Register or unregister */
	uint32_t msg_type; /* Target message code */

	/* For notif registration, zapi info for the client.
	 * For notifications, zapi info for the message's server/registrant.
	 * For notification that there is no server/registrant, not present.
	 */
	uint8_t proto;
	uint16_t instance;
	uint32_t session_id;
};

/* The same ZAPI message is used for daemon->zebra requests, and for
 * zebra->daemon notifications.
 * Daemons send 'request' true, and 'reg' true or false.
 * Zebra sends 'request' false, 'reg' set if the notification is a
 * server/receiver registration for the message type, and false if the event
 * is the end of registrations.
 */

/* Decode incoming opaque */
int zclient_opaque_decode(struct stream *msg, struct zapi_opaque_msg *info);

enum zclient_send_status zclient_register_opaque(struct zclient *zclient,
						 uint32_t type);
enum zclient_send_status zclient_unregister_opaque(struct zclient *zclient,
						   uint32_t type);
int zapi_opaque_reg_decode(struct stream *msg,
			   struct zapi_opaque_reg_info *info);

/* Opaque notification features */
enum zclient_send_status zclient_opaque_request_notify(struct zclient *zclient,
						       uint32_t msgtype);
enum zclient_send_status zclient_opaque_drop_notify(struct zclient *zclient,
						    uint32_t msgtype);

/* Encode, decode an incoming zapi opaque notification */
int zclient_opaque_notif_encode(struct stream *s, uint32_t msg_type,
				bool reg /* register or unreg*/, uint8_t proto,
				uint16_t instance, uint32_t session_id);
int zclient_opaque_notif_decode(struct stream *s,
				struct zapi_opaque_notif_info *info);

/*
 * Registry of opaque message types. Please do not reuse an in-use
 * type code; some daemons are likely relying on it.
 */
enum zapi_opaque_registry {
	/* Request link-state database dump, at restart for example */
	LINK_STATE_SYNC = 1,
	/* Update containing link-state db info */
	LINK_STATE_UPDATE = 2,
	/* Request LDP-SYNC state from LDP */
	LDP_IGP_SYNC_IF_STATE_REQUEST = 3,
	/* Update containing LDP IGP Sync State info */
	LDP_IGP_SYNC_IF_STATE_UPDATE = 4,
	/* Announce that LDP is up  */
	LDP_IGP_SYNC_ANNOUNCE_UPDATE = 5,
	/* Register RLFA with LDP */
	LDP_RLFA_REGISTER = 7,
	/* Unregister all RLFAs with LDP */
	LDP_RLFA_UNREGISTER_ALL = 8,
	/* Announce LDP labels associated to a previously registered RLFA */
	LDP_RLFA_LABELS = 9,
};

/* Send the hello message.
 * Returns 0 for success or -1 on an I/O error.
 */
extern enum zclient_send_status zclient_send_hello(struct zclient *client);

extern void zclient_register_neigh(struct zclient *zclient, vrf_id_t vrf_id,
				   afi_t afi, bool reg);

extern void zclient_neigh_get(struct zclient *zclient, struct interface *ifp, afi_t afi);

extern enum zclient_send_status
zclient_send_neigh_discovery_req(struct zclient *zclient,
				 const struct interface *ifp,
				 const struct prefix *p);

struct zapi_client_close_info {
	/* Client session tuple */
	uint8_t proto;
	uint16_t instance;
	uint32_t session_id;
};

/* Decode incoming client close notify */
extern int zapi_client_close_notify_decode(struct stream *s,
					   struct zapi_client_close_info *info);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_ZCLIENT_H */
