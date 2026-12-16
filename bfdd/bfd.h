// SPDX-License-Identifier: GPL-2.0-or-later
/*********************************************************************
 * Copyright 2014,2015,2016,2017 Cumulus Networks, Inc.  All rights reserved.
 *
 * bfd.h: implements the BFD protocol.
 */

#ifndef _BFD_H_
#define _BFD_H_

#include <netinet/in.h>

#include <stdbool.h>
#include <stdarg.h>
#include <stdint.h>

#include "lib/hash.h"
#include "lib/typesafe.h"
#include "lib/libfrr.h"
#include "lib/frrstr.h"
#include "lib/qobj.h"
#include "lib/queue.h"

#include "bfdd/bfd_hold.h"
#include "bfdd/bfd_settings.h"
#include "bfdd/bfd_state.h"
#include "lib/vrf.h"
#include "lib/keychain.h"
#include "lib/bfd.h"
#include "bfdd/bfd_timer.h"

#ifdef BFD_DEBUG
#define BFDD_JSON_CONV_OPTIONS (JSON_C_TO_STRING_PRETTY)
#else
#define BFDD_JSON_CONV_OPTIONS (0)
#endif

#ifndef MAXNAMELEN
#define MAXNAMELEN 32
#endif

#define BFD_PACKET_SIZE 1516

#define BPC_DEF_DETECTMULTIPLIER     3
#define BPC_DEF_RECEIVEINTERVAL	     300 /* milliseconds */
#define BPC_DEF_TRANSMITINTERVAL     300 /* milliseconds */
#define BPC_DEF_ECHORECEIVEINTERVAL  50	 /* milliseconds */
#define BPC_DEF_ECHOTRANSMITINTERVAL 50	 /* milliseconds */

#define BFD_AUTH_SIMPLE_PASSWD_MIN_LEN 1
#define BFD_AUTH_SIMPLE_PASSWD_MAX_LEN 16
/* RFC 5880 Section 6.7.4: the keyed SHA1 key is up to 20 bytes. */
#define BFD_AUTH_SHA1_KEY_MAX_LEN      20

DECLARE_MGROUP(BFDD);
DECLARE_MTYPE(BFDD_CLIENT);
DECLARE_MTYPE(BFDD_CLIENT_NOTIFICATION);

struct sockaddr_any {
	union {
		struct sockaddr_in sa_sin;
		struct sockaddr_in6 sa_sin6;
	};
};

struct bfd_peer_cfg {
	bool bpc_mhop;
	bool bpc_ipv4;
	struct sockaddr_any bpc_peer;
	struct sockaddr_any bpc_local;

	bool bpc_has_localif;
	/* as the kernel holds an interface name */
	char bpc_localif[IFNAMSIZ];

	bool bpc_has_vrfname;
	char bpc_vrfname[MAXNAMELEN + 1];

	bool bpc_has_detectmultiplier;
	uint8_t bpc_detectmultiplier;

	bool bpc_has_recvinterval;
	uint64_t bpc_recvinterval;

	bool bpc_has_txinterval;
	uint64_t bpc_txinterval;

	bool bpc_has_echorecvinterval;
	uint64_t bpc_echorecvinterval;

	bool bpc_has_echotxinterval;
	uint64_t bpc_echotxinterval;

	bool bpc_has_minimum_ttl;
	uint8_t bpc_minimum_ttl;

	bool bpc_echo;
	bool bpc_createonly;
	bool bpc_shutdown;

	bool bpc_cbit;
	bool bpc_passive;
	bool bpc_log_session_changes;

	bool bpc_has_profile;
	char bpc_profile[64];

	vrf_id_t vrf_id;
	char bfd_name[BFD_NAME_SIZE + 1];
	uint8_t bfd_name_len;
};

/* BFD Authentication Types from RFC 5880 */
enum bfd_auth_type {
	BFD_AUTH_TYPE_RESERVED = 0, /* Reserved */
	BFD_AUTH_TYPE_SIMPLE_PASSWORD = 1,
	BFD_AUTH_TYPE_KEYED_MD5 = 2,
	BFD_AUTH_TYPE_METICULOUS_KEYED_MD5 = 3,
	BFD_AUTH_TYPE_KEYED_SHA1 = 4,
	BFD_AUTH_TYPE_METICULOUS_KEYED_SHA1 = 5,
};

struct bfd_timers {
	uint32_t desired_min_tx;
	uint32_t required_min_rx;
	uint32_t required_min_echo;
};

struct bfd_discrs {
	uint32_t my_discr;
	uint32_t remote_discr;
};

/*
 * Format of control packet.  From section 4)
 */
struct bfd_pkt {
	union {
		uint32_t byteFields;
		struct {
			uint8_t diag;
			uint8_t flags;
			uint8_t detect_mult;
			uint8_t len;
		};
	};
	struct bfd_discrs discrs;
	struct bfd_timers timers;
};

/*
 * Format of authentication.
 */
struct bfd_auth {
	uint8_t type;
	uint8_t length;
};

/*
 * Format of payload of bfd authenticated packets - follows bfd_auth
 */
struct bfd_auth_sub {
	uint8_t key_id;
	uint8_t password[16];
	uint8_t reserved;
};


/*
 * Format of Echo packet.
 */
struct bfd_echo_pkt {
	union {
		uint32_t byteFields;
		struct {
			uint8_t ver;
			uint8_t len;
			uint16_t reserved;
		};
	};
	uint32_t my_discr;
	uint64_t time_sent_sec;
	uint64_t time_sent_usec;
};

/* Macros for manipulating control packets */
#define BFD_VERMASK 0x07
#define BFD_DIAGMASK 0x1F
#define BFD_GETVER(diag) (CHECK_FLAG((diag >> 5), BFD_VERMASK))
#define BFD_SETVER(diag, val)                                                  \
	SET_FLAG((diag), CHECK_FLAG(val, BFD_VERMASK) << 5)
#define BFD_VERSION 1
#define BFD_PBIT 0x20
#define BFD_FBIT 0x10
#define BFD_CBIT 0x08
#define BFD_ABIT 0x04
#define BFD_DEMANDBIT 0x02
#define BFD_MBIT	      0x01
#define BFD_GETMBIT(flags)    (CHECK_FLAG(flags, BFD_MBIT))
#define BFD_GETDEMANDBIT(flags) (CHECK_FLAG(flags, BFD_DEMANDBIT))
#define BFD_SETDEMANDBIT(flags, val)                                           \
	{                                                                      \
		if ((val))                                                     \
			SET_FLAG(flags, BFD_DEMANDBIT);                        \
	}
#define BFD_SETPBIT(flags, val)                                                \
	{                                                                      \
		if ((val))                                                     \
			SET_FLAG(flags, BFD_PBIT);                             \
	}
#define BFD_GETPBIT(flags) (CHECK_FLAG(flags, BFD_PBIT))
#define BFD_SETFBIT(flags, val)                                                \
	{                                                                      \
		if ((val))                                                     \
			SET_FLAG(flags, BFD_FBIT);                             \
	}
#define BFD_GETFBIT(flags) (CHECK_FLAG(flags, BFD_FBIT))
#define BFD_SETSTATE(flags, val)                                               \
	{                                                                      \
		if ((val))                                                     \
			SET_FLAG(flags, (CHECK_FLAG(val, 0x3) << 6));          \
	}
#define BFD_GETSTATE(flags) (CHECK_FLAG((flags >> 6), 0x3))
#define BFD_SETCBIT(flags, val)                                                \
	{                                                                      \
		if ((val))                                                     \
			SET_FLAG(flags, val);                                  \
	}
#define BFD_GETCBIT(flags) (CHECK_FLAG(flags, BFD_CBIT))
#define BFD_ECHO_VERSION 1
#define BFD_ECHO_PKT_LEN sizeof(struct bfd_echo_pkt)

#define RTH_BASE_HEADER_LEN   8
#define GET_RTH_HDR_LEN(size) (((size) >> 3) - 1)
enum bfd_diagnosticis {
	BD_OK = 0,
	/* Control Detection Time Expired. */
	BD_CONTROL_EXPIRED = 1,
	/* Echo Function Failed. */
	BD_ECHO_FAILED = 2,
	/* Neighbor Signaled Session Down. */
	BD_NEIGHBOR_DOWN = 3,
	/* Forwarding Plane Reset. */
	BD_FORWARDING_RESET = 4,
	/* Path Down. */
	BD_PATH_DOWN = 5,
	/* Concatenated Path Down. */
	BD_CONCATPATH_DOWN = 6,
	/* Administratively Down. */
	BD_ADMIN_DOWN = 7,
	/* Reverse Concatenated Path Down. */
	BD_REVCONCATPATH_DOWN = 8,
	/* 9..31: reserved. */
};

/* BFD session flags */
enum bfd_session_flags {
	BFD_SESS_FLAG_NONE = 0,
	BFD_SESS_FLAG_ECHO = 1 << 0,		     /* BFD Echo functionality */
	BFD_SESS_FLAG_ECHO_ACTIVE = 1 << 1,	     /* BFD Echo Packets are being sent
					     * actively
					     */
	BFD_SESS_FLAG_MH = 1 << 2,		     /* BFD Multi-hop session */
	BFD_SESS_FLAG_DEMAND = 1 << 3,		     /* Demand mode configured */
	BFD_SESS_FLAG_IPV6 = 1 << 4,		     /* BFD IPv6 session */
	BFD_SESS_FLAG_SEND_EVT_ACTIVE = 1 << 5,	     /* send event timer active */
	BFD_SESS_FLAG_SEND_EVT_IGNORE = 1 << 6,	     /* ignore send event when timer
						 * expires
						 */
	BFD_SESS_FLAG_SHUTDOWN = 1 << 7,	     /* disable BGP peer function */
	BFD_SESS_FLAG_CONFIG = 1 << 8,		     /* Session configured with bfd NB API */
	BFD_SESS_FLAG_CBIT = 1 << 9,		     /* CBIT is set */
	BFD_SESS_FLAG_PASSIVE = 1 << 10,	     /* Passive mode */
	BFD_SESS_FLAG_MAC_SET = 1 << 11,	     /* MAC of peer known */
	BFD_SESS_FLAG_LOG_SESSION_CHANGES = 1 << 12, /* Log session changes */
};

enum bfd_mode_type {
	BFD_MODE_TYPE_BFD = 0,
	BFD_MODE_TYPE_SBFD_ECHO = 1,
	BFD_MODE_TYPE_SBFD_INIT = 2,
};

/*
 * BFD session hash key.
 *
 * This structure must not have any padding bytes because their value is
 * unspecified after the struct assignment. Even when all fields of two keys
 * are the same, if the padding bytes are different, then the calculated hash
 * value is different, and the hash lookup will fail.
 *
 * Currently, the structure fields are correctly aligned, and the "packed"
 * attribute is added as a precaution. "family" and "mhop" fields are two-bytes
 * to eliminate unaligned memory access to "peer" and "local".
 */
struct bfd_key {
	uint16_t family;
	uint16_t mhop;
	struct in6_addr peer;
	struct in6_addr local;
	char ifname[IFNAMSIZ];
	char vrfname[VRF_NAMSIZ];
	char bfdname[BFD_NAME_SIZE + 1];
} __attribute__((packed));

struct bfd_session_stats {
	uint64_t rx_bad_ctrl_pkt;
	uint64_t rx_ctrl_pkt;
	uint64_t tx_ctrl_pkt;
	uint64_t rx_echo_pkt;
	uint64_t tx_echo_pkt;
	uint64_t session_up;
	uint64_t session_down;
	uint64_t znotification;
	/* S-BFD packets that failed to go out since the last one that went */
	uint64_t tx_fail_run;
	/* every control and echo packet that failed to go out */
	uint64_t send_failures;
	uint64_t rx_pkt_authentication_failure;
	uint64_t rx_pkt_authentication_type_mismatch;
	uint64_t rx_pkt_authentication_simple_password_mismatch;
	uint64_t rx_pkt_authentication_keyed_sha1_mismatch;
	uint64_t rx_pkt_authentication_keyed_sha1_sequence_error;
	uint64_t rx_pkt_authentication_keyed_sha1_sequence_meticulous_error;
};

/**
 * BFD session profile to override default configurations.
 */
struct bfd_profile {
	/** Profile name. */
	char name[64];

	/** Session detection multiplier. */
	uint8_t detection_multiplier;
	/** Desired transmission interval (in microseconds). */
	uint32_t min_tx;
	/** Minimum required receive interval (in microseconds). */
	uint32_t min_rx;
	/** Administrative state. */
	bool admin_shutdown;
	/** Passive mode. */
	bool passive;
	/** Log session changes. */
	bool log_session_changes;
	/** Minimum expected TTL value. */
	uint8_t minimum_ttl;

	/** Echo mode (only applies to single hop). */
	bool echo_mode;
	bool demand_mode;
	/** Desired echo transmission interval (in microseconds). */
	uint32_t min_echo_tx;
	/** Minimum required echo receive interval (in microseconds). */
	uint32_t min_echo_rx;

	struct keychain *kc; /* Currently active keychain for this session */
	struct {
		/* the key chain's name, whole (bfd_key_chain_name()), "" for none */
		const char *key_chain_name;
		bool meticulous;
	} auth_config;

	/*
	 * A profile of frr-bfd: layer holds what it sets, the fields above
	 * are those settings with the defaults where it sets none.
	 */
	bool model;
	struct bfd_layer layer;

	/** Profile list entry. */
	TAILQ_ENTRY(bfd_profile) entry;
};

/** Profile list type. */
TAILQ_HEAD(bfdproflist, bfd_profile);

struct bfd_config_timers {
	uint32_t desired_min_tx;
	uint32_t required_min_rx;
	uint32_t desired_min_echo_tx;
	uint32_t required_min_echo_rx;
};

/** BFD profiles list. */
extern struct bfdproflist bplist;

#define BFD_RTT_SAMPLE 8

/*
 * Session state information
 */
PREDECL_RBTREE_UNIQ(bfd_discrs);
PREDECL_DLIST(bfd_marks);

struct bfd_session {

	/* protocol state per RFC 5880*/
	/* changed by bfd_session_state_set() alone, once the session is made */
	uint8_t ses_state;
	struct bfd_discrs discrs;
	uint8_t local_diag;
	uint8_t detect_mult;
	uint8_t remote_detect_mult;
	uint8_t mh_ttl;
	uint8_t remote_cbit;
	uint8_t remote_ses_state;
	uint8_t remote_demand_mode;

	/** The profile in use (bfd_session_apply()), also one that does not exist. */
	char *profile_name;
	/** The profile in use, NULL where none or where it does not exist. */
	struct bfd_profile *profile;
	/** The configured entry's settings, the defaults without an entry. */
	struct bfd_profile peer_profile;
	/** The profile the configured entry names, NULL for none. */
	char *config_profile;
	/*
	 * The settings of the frr-bfd entry that configures the session, NULL
	 * where none does. peer_profile then holds them with the defaults.
	 */
	const struct bfd_layer *model_layer;

	/* Timers */
	struct bfd_config_timers timers;
	struct bfd_timers cur_timers;
	uint64_t detect_TO;
	struct event *echo_recvtimer_ev;
	struct event *recvtimer_ev;
	uint64_t xmt_TO;
	uint64_t xmt_TO_actual; /* Actual transmit timeout with jitter applied */
	uint64_t echo_xmt_TO;
	uint64_t echo_xmt_TO_actual; /* Actual echo transmit timeout with jitter applied */
	struct event *xmttimer_ev;
	struct event *echo_xmttimer_ev;
	uint64_t echo_detect_TO;

	/* software object state */
	uint8_t polling;

	/*
	 * AdminDown transmit budget: number of slow-rate AdminDown Control
	 * packets still to send after administrative shutdown. Seeded on
	 * entering shutdown, decremented after each send, and reset to 0 on
	 * no-shutdown so a rapid shut/no-shut cannot leak stale state.
	 */
	uint32_t admindown_tx_left;

	/* This and the localDiscr are the keys to state info */
	struct bfd_key key;
	struct peer_label *pl;

	struct bfd_dplane_ctx *bdc;
	struct sockaddr_any local_address;
	uint8_t peer_hw_addr[ETH_ALEN];
	struct interface *ifp;
	struct vrf *vrf;

	int sock;

	/* BFD session flags */
	enum bfd_session_flags flags;

	struct bfd_session_stats stats;

	struct timeval uptime;   /* last up time */
	struct timeval downtime; /* last down time */

	/* Remote peer data (for debugging mostly) */
	uint8_t remote_diag;
	struct bfd_timers remote_timers;

	uint64_t refcount; /* number of pointers referencing this. */

	uint8_t rtt_valid;	    /* number of valid samples */
	uint8_t rtt_index;	    /* last index added */
	uint64_t rtt[BFD_RTT_SAMPLE]; /* RRT in usec for echo to be looped */
	char bfd_name[BFD_NAME_SIZE + 1];

	uint32_t bfd_mode;
	uint8_t segnum;
	struct in6_addr out_sip6;
	struct in6_addr seg_list[SRV6_MAX_SEGS];
	struct keychain *kc; /* Currently active keychain for this session */
	uint32_t auth_seq_num;
	uint32_t auth_last_rx_seq_num;
	/*
	 * RFC 5880 Section 6.8.1 bfd.AuthSeqKnown, with the time the
	 * sequence number was last accepted so that it can be aged out.
	 */
	bool auth_seq_known;
	struct timeval auth_last_rx_time;
	bool auth_meticulous;
	/* in the sessions by local discriminator */
	struct bfd_discrs_item discr_item;

	/*
	 * What the session runs with, as its last resolve left it: the old
	 * facts of the next resolve, held by value.
	 */
	struct bfd_settings run;
	bool run_cbit;
	/* its first resolve started it: socket, timers, the data plane */
	bool started;
	/* BFD_MARK_* while it waits in a batch for its resolve */
	uint8_t marks;
	struct bfd_marks_item mark_item;
};

/* The session waits for its resolve. */
#define BFD_MARK_RESOLVE 0x01
/* The keys of its key chain changed, or the key chain was made or removed. */
#define BFD_MARK_KEYS 0x02

struct bfd_diag_str_list {
	const char *str;
	int type;
};

struct bfd_state_str_list {
	const char *str;
	int type;
};

struct bfd_session_observer {
	struct bfd_session *bso_bs;
	char bso_entryname[MAXNAMELEN];
	struct prefix bso_addr;

	TAILQ_ENTRY(bfd_session_observer) bso_entry;
};
TAILQ_HEAD(obslist, bfd_session_observer);

PREDECL_RBTREE_UNIQ(sbfd_reflectors);

/*
 * An sbfd reflector entry: it answers for the discriminators first to last
 * from the source address local.
 */
struct sbfd_reflector {
	uint32_t first;
	uint32_t last;
	struct in6_addr local;
	/* an entry of frr-bfd, else of frr-bfdd */
	bool model;
	struct sbfd_reflectors_item item;
};

/* States defined per 4.1 */
#define PTM_BFD_ADM_DOWN 0
#define PTM_BFD_DOWN 1
#define PTM_BFD_INIT 2
#define PTM_BFD_UP 3


/* Various constants */
/* Retrieved from ptm_timer.h from Cumulus PTM sources. */
#define BFD_DEFDETECTMULT 3
#define BFD_DEFDESIREDMINTX (300 * 1000) /* microseconds. */
#define BFD_DEFREQUIREDMINRX (300 * 1000) /* microseconds. */
#define BFD_DEF_DES_MIN_ECHO_TX (50 * 1000) /* microseconds. */
#define BFD_DEF_REQ_MIN_ECHO_RX (50 * 1000) /* microseconds. */
#define BFD_DEF_SLOWTX (1000 * 1000) /* microseconds. */
#define SBFD_ECHO_DEF_SLOWTX	(1000 * 1000) /* microseconds. */
/*
 * Minimum number of AdminDown control packets to transmit at slow rate
 * after administrative shutdown. The actual budget is:
 *
 *     max(BFD_ADMIN_DOWN_TX_MIN,
 *         ceil(pre_slow_detect_TO / BFD_DEF_SLOWTX))
 *
 * so RFC 5880 Section 6.8.16 ("SHOULD be transmitted for at least a
 * Detection Time") holds for any negotiated timers, while aggressive-
 * timer sessions still get this floor as a loss-tolerance safety margin.
 * Once the budget is spent the transmit timer stops, so a shut session
 * no longer burns a packet-per-second forever.
 */
#define BFD_ADMIN_DOWN_TX_MIN 5
/** Minimum multi hop TTL. */
#define BFD_DEF_MHOP_TTL 254
#define BFD_PKT_LEN 24 /* Length of control packet */
#define BFD_TTL_VAL 255
#define BFD_RCV_TTL_VAL 1
#define BFD_TOS_VAL 0xC0
#define BFD_PKT_INFO_VAL 1
#define BFD_IPV6_PKT_INFO_VAL 1
#define BFD_IPV6_ONLY_VAL 1
#define BFD_SRCPORTINIT 49152
#define BFD_SRCPORTMAX 65535
#define BFD_DEFDESTPORT 3784
#define BFD_DEF_ECHO_PORT 3785
#define BFD_DEF_MHOP_DEST_PORT 4784
#define BFD_DEF_SBFD_DEST_PORT 7784

#define BFD_SBFD_INITIATOR_DEMAND 1

/*
 * bfdd.c
 *
 * Daemon specific code.
 */
struct bfd_vrf_global {
	int bg_shop;
	int bg_mhop;
	int bg_shop6;
	int bg_mhop6;
	int bg_echo;
	int bg_echov6;
	int bg_initv6;
	struct vrf *vrf;

	struct event *bg_ev[7];

	/** Number of active BFD sessions using this VRF's sockets. */
	unsigned int bg_session_count;

	/** Number of SBFD reflectors using this VRF's sockets. */
	int bg_reflector_count;
};

/* Forward declaration of data plane context struct. */
struct bfd_dplane_ctx;
TAILQ_HEAD(dplane_queue, bfd_dplane_ctx);

struct bfd_global {
	int bg_csock;
	struct event *bg_csockev;

	struct obslist bg_obslist;

	struct zebra_privs_t bfdd_privs;

	/**
	 * Daemon is exit()ing? Use this to avoid actions that expect a
	 * running system or to avoid unnecessary operations when quitting.
	 */
	bool bg_shutdown;

	/* Distributed BFD items. */
	bool bg_use_dplane;
	int bg_dplane_sock;
	struct event *bg_dplane_sockev;
	struct dplane_queue bg_dplaneq;

	/* Debug options. */
	/* Show distributed BFD debug messages. */
	bool debug_dplane;
	/* Show all peer state changes events. */
	bool debug_peer_event;
	/*
	 * Show zebra message exchanges:
	 * - Interface add/delete.
	 * - Local address add/delete.
	 * - VRF add/delete.
	 */
	bool debug_zebra;
	/*
	 * Show network level debug information:
	 * - Echo packets without session.
	 * - Unavailable peer sessions.
	 * - Network system call failures.
	 */
	bool debug_network;
};

extern struct bfd_global bglobal;
extern const struct bfd_diag_str_list diag_list[];
extern const struct bfd_state_str_list state_list[];

void socket_close(int *s);


/*
 * bfd_packet.c
 *
 * Contains the code related with receiving/sending, packing/unpacking BFD data.
 */
int bp_set_ttlv6(int sd, uint8_t value);
int bp_set_ttl(int sd, uint8_t value);
int bp_set_tosv6(int sd, uint8_t value);
int bp_set_tos(int sd, uint8_t value);
int bp_bind_dev(int sd, const char *dev);
void bp_set_prio(int sd, int value);

int bp_udp_shop(const struct vrf *vrf);
int bp_udp_mhop(const struct vrf *vrf);
int bp_udp6_shop(const struct vrf *vrf);
int bp_udp6_mhop(const struct vrf *vrf);
int bp_peer_socket(const struct bfd_session *bs);
int bp_peer_socketv6(const struct bfd_session *bs);
int bp_echo_socket(const struct vrf *vrf);
int bp_echov6_socket(const struct vrf *vrf);
int bp_peer_srh_socketv6(struct bfd_session *bs);
int bp_sbfd_socket(const struct vrf *vrf);
int bp_initv6_socket(const struct vrf *vrf);

void ptm_bfd_snd(struct bfd_session *bfd, int fbit);
void ptm_bfd_echo_snd(struct bfd_session *bfd);
void ptm_bfd_echo_fp_snd(struct bfd_session *bfd);
void ptm_sbfd_echo_snd(struct bfd_session *bfd);
void ptm_sbfd_initiator_snd(struct bfd_session *bfd, int fbit);

void bfd_recv_cb(struct event *t);


/*
 * event.c
 *
 * Contains the code related with event loop.
 */
typedef void (*bfd_ev_cb)(struct event *t);

void bfd_recvtimer_update(struct bfd_session *bs);
void bfd_echo_recvtimer_update(struct bfd_session *bs);
void sbfd_init_recvtimer_update(struct bfd_session *bs);
void sbfd_echo_recvtimer_update(struct bfd_session *bs);
void bfd_xmttimer_update(struct bfd_session *bs, uint64_t jitter);
void bfd_echo_xmttimer_update(struct bfd_session *bs, uint64_t jitter);
void sbfd_init_xmttimer_update(struct bfd_session *bs, uint64_t jitter);
void sbfd_echo_xmttimer_update(struct bfd_session *bs, uint64_t jitter);

void bfd_xmttimer_delete(struct bfd_session *bs);
void bfd_echo_xmttimer_delete(struct bfd_session *bs);
void sbfd_init_xmttimer_delete(struct bfd_session *bs);
void sbfd_echo_xmttimer_delete(struct bfd_session *bs);
void bfd_recvtimer_delete(struct bfd_session *bs);
void bfd_echo_recvtimer_delete(struct bfd_session *bs);
void sbfd_init_recvtimer_delete(struct bfd_session *bs);
void sbfd_echo_recvtimer_delete(struct bfd_session *bs);

void bfd_recvtimer_assign(struct bfd_session *bs, bfd_ev_cb cb, int sd);
void bfd_echo_recvtimer_assign(struct bfd_session *bs, bfd_ev_cb cb, int sd);
void bfd_xmttimer_assign(struct bfd_session *bs, bfd_ev_cb cb);
void bfd_echo_xmttimer_assign(struct bfd_session *bs, bfd_ev_cb cb);


/*
 * bfd.c
 *
 * BFD protocol specific code.
 */
int bfd_session_enable(struct bfd_session *bs);
void bfd_session_disable(struct bfd_session *bs);
struct bfd_session *ptm_bfd_sess_new(struct bfd_peer_cfg *bpc);
int ptm_bfd_sess_del(struct bfd_peer_cfg *bpc);
void ptm_bfd_sess_dn(struct bfd_session *bfd, uint8_t diag, bool notify_admin_down);
void ptm_bfd_sess_up(struct bfd_session *bfd);
void ptm_bfd_echo_stop(struct bfd_session *bfd);
void ptm_bfd_echo_start(struct bfd_session *bfd);
void ptm_bfd_xmt_TO(struct bfd_session *bfd, int fbit);
void ptm_bfd_start_xmt_timer(struct bfd_session *bfd, bool is_echo);
void ptm_sbfd_init_xmt_TO(struct bfd_session *bfd, int fbit);
void ptm_sbfd_init_reset(struct bfd_session *bfd);
void ptm_sbfd_echo_reset(struct bfd_session *bfd);
struct bfd_session *ptm_bfd_sess_find(struct bfd_pkt *cp,
				      struct sockaddr_any *peer,
				      struct sockaddr_any *local,
				      struct interface *ifp,
				      vrf_id_t vrfid,
				      bool is_mhop);

struct bfd_session *bs_peer_find(struct bfd_peer_cfg *bpc);
void bfd_set_polling(struct bfd_session *bs);
void bs_state_handler(struct bfd_session *bs, int nstate);
void bs_echo_timer_handler(struct bfd_session *bs);
void bs_final_handler(struct bfd_session *bs);
void bs_set_slow_timers(struct bfd_session *bs);
const char *satostr(const struct sockaddr_any *sa);
const char *diag2str(uint8_t diag);
int strtosa(const char *addr, struct sockaddr_any *sa);
void integer2timestr(uint64_t time, char *buf, size_t buflen);
const char *bs_to_string(const struct bfd_session *bs);

int bs_observer_add(struct bfd_session *bs);
void bs_observer_del(struct bfd_session_observer *bso);

void bs_to_bpc(struct bfd_session *bs, struct bfd_peer_cfg *bpc);

void gen_bfd_key(struct bfd_key *key, struct sockaddr_any *peer, struct sockaddr_any *local,
		 bool mhop, const char *ifname, const char *vrfname, const char *bfdname);
struct bfd_session *bfd_session_new(enum bfd_mode_type mode);
struct bfd_session *bs_registrate(struct bfd_session *bs);
void bfd_session_free(struct bfd_session *bs);
const struct bfd_session *bfd_session_next(const struct bfd_session *bs, bool mhop,
					   uint32_t bfd_mode);
/* The sessions, profiles of one model's configuration go (frr-bfd's or frr-bfdd's). */
void bfd_sessions_remove_manual(bool model);
void bfd_profiles_remove(bool model);
/*
 * Key chain algorithms that give keyed SHA1. "sha-1" is the construction of
 * RFC 5880 Section 6.7.4; "hmac-sha-1" is an HMAC-SHA1 over the packet,
 * which earlier releases used and which only interoperates with them.
 */
static inline bool bfd_auth_algo_is_sha1(enum keychain_hash_algo algo)
{
	return algo == KEYCHAIN_ALGO_SHA1 || algo == KEYCHAIN_ALGO_HMAC_SHA1;
}

extern enum bfd_auth_type map_keychain_algo_to_bfd_auth_type(enum keychain_hash_algo kc_algo,
							     bool meticulous);
extern const char *bfd_auth_type_get_description(enum bfd_auth_type auth_type);
extern struct key *bfd_keychain_key_find_active(const struct keychain *keychain, bool meticulous);
void bs_sbfd_echo_timer_handler(struct bfd_session *bs);
void bfd_rtt_init(struct bfd_session *bfd);
int bfd_session_update(struct bfd_session *bs, struct bfd_peer_cfg *bpc);

extern void bfd_vrf_toggle_echo(struct bfd_vrf_global *bfd_vrf);

/**
 * Set the BFD session echo state.
 *
 * \param bs the BFD session.
 * \param echo the echo operational state.
 */
void bfd_set_echo(struct bfd_session *bs, bool echo);

/**
 * Set the BFD session functional state.
 *
 * \param bs the BFD session.
 * \param shutdown the operational value.
 */
void bfd_set_shutdown(struct bfd_session *bs, bool shutdown);

/**
 * Set the BFD session passive mode.
 *
 * \param bs the BFD session.
 * \param passive the passive mode.
 */
void bfd_set_passive_mode(struct bfd_session *bs, bool passive);
void bfd_set_demand(struct bfd_session *bs, bool demand);

/**
 * Set the BFD session to log or not log session changes.
 *
 * \param bs the BFD session.
 * \param log_session indicates whether or not to log session changes.
 */
void bfd_set_log_session_changes(struct bfd_session *bs, bool log_session);

/**
 * Run the session with the settings its facts give: the configured entry's
 * settings, the registrations of its clients (ptm_bfd_client_regs()) and
 * the profile in use (bfd_owner_resolve(), then bfd_settings_resolve()).
 * Called after every change of one of them. Inside a batch the session is
 * marked and resolved once when the batch ends, else at once.
 *
 * \param bs the BFD session.
 */
void bfd_session_apply(struct bfd_session *bs);

/* As bfd_session_apply(): the keys of the session's key chain changed. */
void bfd_session_keys_changed(struct bfd_session *bs);

/*
 * A batch of changes to sessions: the apply of a configuration transaction
 * (nb_transaction_apply_begin to nb_transaction_apply_end), a client's
 * registration or its end. Batches nest: the end of the outermost resolves
 * each marked session once from its final facts. A session freed meanwhile
 * leaves the batch, and a profile or key chain freed meanwhile is detached
 * from the sessions that point to it before it goes.
 */
void bfd_batch_open(void);
void bfd_batch_close(void);

/**
 * The configured entry names profname (NULL: none) as its profile.
 *
 * \param bs the BFD session.
 * \param profname the profile name.
 */
void bfd_session_config_profile(struct bfd_session *bs, const char *profname);

/* BFD hash data structures interface */
void bfd_initialize(void);
void bfd_shutdown(void);
void bfd_vrf_init(const char *context);
void bfd_vrf_terminate(void);
int bfd_vrf_start_sockets(struct bfd_vrf_global *bvrf);
void bfd_vrf_stop_sockets(struct bfd_vrf_global *bvrf);
struct bfd_vrf_global *bfd_vrf_look_by_session(struct bfd_session *bfd);
/* The index of the sessions by their local discriminator (bfd_discr.c). */
void bfd_id_init(void);
void bfd_id_fini(void);
struct bfd_session *bfd_id_lookup(uint32_t id);
struct bfd_session *bfd_key_lookup(struct bfd_key *key);
/* The sbfd reflector entry that answers for discr. */
struct sbfd_reflector *sbfd_discr_lookup(uint32_t discr);
/* The sbfd reflector entry that starts at first. */
struct sbfd_reflector *sbfd_reflector_get(uint32_t first);
struct bfd_session *bfd_id_delete(uint32_t id);
struct bfd_session *bfd_key_delete(struct bfd_key *key);

bool bfd_id_insert(struct bfd_session *bs);
bool bfd_key_insert(struct bfd_session *bs);

/* The session with the lowest local discriminator above id, NULL for none. */
struct bfd_session *bfd_id_next(uint32_t id);

typedef void (*hash_iter_func)(struct hash_bucket *hb, void *arg);
/* Each session in the order of its local discriminator. func may free it. */
void bfd_id_iterate(void (*func)(struct bfd_session *bs, void *arg), void *arg);
void bfd_key_iterate(hash_iter_func hif, void *arg);
void sbfd_reflector_iterate(void (*func)(const struct sbfd_reflector *sr, void *arg), void *arg);

unsigned long bfd_get_session_count(void);

/* Export callback functions for `event.c`. */
extern struct event_loop *master;

void bfd_recvtimer_cb(struct event *t);
void bfd_echo_recvtimer_cb(struct event *t);
void bfd_xmt_cb(struct event *t);
void bfd_echo_xmt_cb(struct event *t);

void sbfd_init_recvtimer_cb(struct event *t);
void sbfd_echo_recvtimer_cb(struct event *t);
void sbfd_init_xmt_cb(struct event *t);
void sbfd_echo_xmt_cb(struct event *t);

extern struct in6_addr zero_addr;

/**
 * Creates a new profile entry and insert into the global list.
 *
 * \param name the BFD profile name.
 *
 * \returns `NULL` if it already exists otherwise the new entry.
 */
struct bfd_profile *bfd_profile_new(const char *name);

/**
 * Search for configured BFD profiles (profile name is case insensitive).
 *
 * \param name the BFD profile name.
 *
 * \returns `NULL` if it doesn't exist otherwise the entry.
 */
struct bfd_profile *bfd_profile_lookup(const char *name);

/**
 * Removes profile from list and free memory. The sessions that use it keep
 * its name and run without it until a profile of that name exists again.
 *
 * \param bp the BFD profile.
 */
void bfd_profile_free(struct bfd_profile *bp);

/**
 * Remove the configuration a `peer` node set on a session that clients still
 * use: the session runs with what its clients give.
 *
 * \param bs the BFD session.
 */
void bfd_session_unconfigure(struct bfd_session *bs);
/*
 * The holders of bs as bfd_hold_step() takes them, from its configuration
 * flag and its references: none for no session.
 */
struct bfd_hold bfd_session_hold(const struct bfd_session *bs);

/*
 * A session's state entry and the texts it points to: what frr-bfd's list
 * session and the classic show commands give of the session, read at one
 * instant (bfd_session_snapshot()). Not to be copied: the entry points into
 * the texts.
 */
struct bfd_session_snapshot {
	char vrf[VRF_NAMSIZ];
	char l3vpn[65];
	char peer[INET6_ADDRSTRLEN];
	char local[INET6_ADDRSTRLEN];
	char ifname[IFNAMSIZ];
	char name[BFD_NAME_SIZE + 1];
	char profile[64];
	/* held by bfd_key_chain_name(), NULL for none */
	const char *key_chain;
	struct bfd_state_entry entry;
};

/*
 * The local state of bs becomes state. The one place it changes once the
 * session is made: a change sends session-state-change.
 */
void bfd_session_state_set(struct bfd_session *bs, uint8_t state);

/* The state of bs now into st. */
void bfd_session_snapshot(const struct bfd_session *bs, struct bfd_session_snapshot *st);
/*
 * The configuration gives bs up (bfd_hold_step(), BFD_HOLD_DESTROY_APPLY):
 * with clients left the session is theirs again (unconfigured), without
 * any BFD_HOLD_FREE is returned and the caller frees it.
 */
enum bfd_hold_action bfd_session_config_release(struct bfd_session *bs);

/*
 * The key of a configured BFD session (not S-BFD) to peer from local, NULL
 * for none: then a single hop session on ifname takes that interface's first
 * address of the family that is not link-local.
 */
void bfd_config_key(struct bfd_key *bk, bool mhop, const char *peer, const char *local,
		    const char *ifname, const char *vrf);

/* What a configured entry makes a session of, read from either model. */
struct bfd_session_spec {
	enum bfd_mode_type mode;
	struct bfd_key key;
	/* S-BFD: the name, the initiator's remote discriminator, SRv6 */
	char bfd_name[BFD_NAME_SIZE + 1];
	uint32_t remote_discr;
	uint8_t segnum;
	struct in6_addr out_sip6;
	struct in6_addr seg_list[SRV6_MAX_SEGS];
};

/*
 * The session of a configured entry, at the apply of its creation: the one
 * the clients hold with its key taken, else one made from spec
 * (bfd_hold_step(), BFD_HOLD_CREATE_APPLY). NULL when a new one could not
 * be enabled. The caller applies the entry's settings.
 */
struct bfd_session *bfd_session_config_take(const struct bfd_session_spec *spec);

/*
 * The configuration gives bs back at the apply of its entry's deletion:
 * the clients keep it, or it goes.
 */
void bfd_session_config_give_back(struct bfd_session *bs);

/*
 * The one copy bfdd holds of the key chain called name, whole: the same
 * pointer for the same name, "" for NULL or "". The copies stay until
 * bfd_key_chain_names_fini().
 */
const char *bfd_key_chain_name(const char *name);
void bfd_key_chain_names_fini(void);

/*
 * frr-bfd's layer l as the fields of a profile of frr-bfdd, the defaults
 * where l sets nothing: what the shows and the key chain hooks read.
 */
void bfd_layer_to_profile(const struct bfd_layer *l, struct bfd_profile *bp);

/**
 * Apply new profile values to the sessions that run with it and to the
 * sessions a client names it for.
 *
 * \param[in] bp the BFD profile that got updated.
 */
void bfd_profile_update(struct bfd_profile *bp);

/*
 * bfdd_vty.c
 *
 * BFD daemon vty shell commands.
 */
void bfdd_vty_init(void);


/*
 * ptm_adapter.c
 */
void bfdd_zclient_init(struct zebra_privs_t *bfdd_priv);
void bfdd_zclient_stop(void);
void bfdd_zclient_terminate(void);
void bfdd_zclient_unregister(vrf_id_t vrf_id);
void bfdd_zclient_register(vrf_id_t vrf_id);
void bfdd_sessions_enable_vrf(struct vrf *vrf);
void bfdd_sessions_disable_vrf(struct vrf *vrf);

int ptm_bfd_notify(struct bfd_session *bs, uint8_t notify_state);

/**
 * The registrations of the clients that hold bs, as facts of
 * bfd_owner_resolve(): a darr the caller frees with darr_free(). Its
 * profile names point into the registrations.
 *
 * \param bs the BFD session.
 */
struct bfd_client_reg *ptm_bfd_client_regs(const struct bfd_session *bs);

/**
 * Apply again each session a client names profile name for, other than
 * the sessions that run with that profile: what such a client asks for
 * comes from the profile (bfd_owner_resolve()).
 *
 * \param name the profile's name.
 */
void ptm_bfd_client_profile_update(const char *name);

/*
 * dplane.c
 */

/**
 * Initialize BFD data plane infrastructure for distributed BFD implementation.
 *
 * \param sa socket address.
 * \param salen socket address structure length.
 * \param client `true` means connecting socket, `false` listening socket.
 */
void bfd_dplane_init(const struct sockaddr *sa, socklen_t salen, bool client);

/**
 * Attempts to delegate the BFD session liveness detection to hardware.
 *
 * \param bs the BFD session data structure.
 *
 * \returns
 * `0` on success and BFD daemon should do nothing or `-1` on failure
 * and we should fallback to software implementation.
 */
int bfd_dplane_add_session(struct bfd_session *bs);
bool bfd_dplane_declared(void);
bool bfd_vrf_listens(void);
void bfd_vrfs_listen_update(void);

/**
 * Send new session settings to data plane.
 *
 * \param bs the BFD session to update.
 */
int bfd_dplane_update_session(struct bfd_session *bs);
void bfd_dplane_echo_negotiate(struct bfd_session *bs);

/**
 * Deletes session from data plane.
 *
 * \param bs the BFD session to delete.
 *
 * \returns `0` on success otherwise `-1`.
 */
int bfd_dplane_delete_session(struct bfd_session *bs);

/**
 * Asks the data plane for updated counters and update the session data
 * structure.
 *
 * \param bs the BFD session that needs updating.
 *
 * \returns `0` on success otherwise `-1` on failure.
 */
int bfd_dplane_update_session_counters(struct bfd_session *bs);

void bfd_dplane_show_counters(struct vty *vty);

/* sbfd reflector entries: a new one, or new values of the one at first, of frr-bfd (model) or frr-bfdd */
void sbfd_reflector_new(uint32_t first, uint32_t last, const struct in6_addr *sip, bool model);
void sbfd_reflector_free(uint32_t first);
void sbfd_reflector_flush(void);
/* The reflector entries of one model's configuration go. */
void sbfd_reflectors_remove(bool model);

/*sbfd*/
void ptm_sbfd_echo_sess_dn(struct bfd_session *bfd, uint8_t diag);
void ptm_sbfd_init_sess_dn(struct bfd_session *bfd, uint8_t diag);
void ptm_sbfd_sess_up(struct bfd_session *bfd);
void sbfd_echo_state_handler(struct bfd_session *bs, int nstate);
void sbfd_initiator_state_handler(struct bfd_session *bs, int nstate);

struct bfd_session *bfd_session_get_by_name(const char *name);

/*
 * Permitted VRF Configuration for BFD Sessions.
 */
PREDECL_HASH(bfd_perm_vrfs);
struct bfd_perm_vrf {
	struct bfd_perm_vrfs_item itm;
	char *vrf_name;
};
#endif /* _BFD_H_ */
