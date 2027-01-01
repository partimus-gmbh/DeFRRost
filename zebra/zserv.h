// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra API server.
 * Portions:
 *   Copyright (C) 1997-1999  Kunihiro Ishiguro
 *   Copyright (C) 2015-2018  Cumulus Networks, Inc.
 *   et al.
 */

#ifndef _ZEBRA_ZSERV_H
#define _ZEBRA_ZSERV_H

/* clang-format off */
#include <stdint.h>           /* for uint32_t, uint8_t */
#include <time.h>             /* for time_t */

#include "lib/route_types.h"  /* for ZEBRA_ROUTE_MAX */
#include "lib/zebra.h"        /* for AFI_MAX */
#include "lib/vrf.h"          /* for vrf_bitmap_t */
#include "lib/zclient.h"      /* for redist_proto */
#include "lib/stream.h"       /* for stream, stream_fifo */
#include "frrevent.h"            /* for thread, thread_master */
#include "lib/linklist.h"     /* for list */
#include "lib/workqueue.h"    /* for work_queue */
#include "lib/hook.h"         /* for DECLARE_HOOK, DECLARE_KOOH */
/* clang-format on */
#include "zebra/zebra_client_kind.h"
#include "zebra/zebra_gr_record.h"

#ifdef __cplusplus
extern "C" {
#endif

struct zebra_vrf;

/* Default configuration filename. */
#define DEFAULT_CONFIG_FILE "zebra.conf"

#define ZEBRA_RMAP_DEFAULT_UPDATE_TIMER 5 /* disabled by default */


/* Stale route marker timer */
#define ZEBRA_DEFAULT_STALE_UPDATE_DELAY 1

/* Count of stale routes processed in timer context */
#define ZEBRA_MAX_STALE_ROUTE_COUNT 50000

/* Graceful Restart information */
struct client_gr_info {
	/* VRF for which GR enabled */
	vrf_id_t vrf_id;

	/* Stale time and GR cap */
	uint32_t stale_removal_time;
	enum zserv_client_capabilities capabilities;

	/* what is stale of the client in the VRF, and what ends that */
	struct zebra_gr_record record;
	/* the families the client said it will be complete in, for the show */
	bool af_enabled[AFI_MAX];

	/* the session that has the record, or what is left of the client */
	struct zserv *client;
	struct event *t_stale_removal;
	/*
	 * The stale time that is over, whose end waits in the meta queue. No two
	 * have one number, 0: none since the timer was started last.
	 */
	uint64_t stale_over;
	time_t route_sync_done_time;

	TAILQ_ENTRY(client_gr_info) gr_info;
};

/* For managing client list */
PREDECL_LIST(zserv_client_list);
PREDECL_LIST(zserv_stale_client_list);
PREDECL_DLIST(zserv_waiting_list);
PREDECL_RBTREE_UNIQ(zebra_gr_given_up);

/* Client structure. */
struct zserv {
	/* Client pthread */
	struct frr_pthread *pthread;

	/* Client file descriptor. */
	int sock;

	/* Attributes used to permit access to zapi clients from
	 * other pthreads: the client has a busy counter, and a
	 * 'closed' flag. These attributes are managed using a
	 * lock, via the acquire_client() and release_client() apis.
	 */
	int busy_count;
	bool is_closed;

	/*
	 * The session ended (zserv_close_client()): what it set up in zebra
	 * is gone and it is no longer listed, whatever user still holds the
	 * object. released: the object's buffers are freed. gr_stale: the
	 * stale client list holds it, graceful restart deletes it.
	 * delete_pending: deleted while a user held it, freed at the release.
	 * Main pthread only.
	 */
	bool ended;
	/*
	 * The socket was read up to its end, so ibuf_fifo has all that was not looked at.
	 * Written by the client's pthread before it tells of the end.
	 */
	bool read_to_end;
	bool released;
	bool gr_stale;
	bool delete_pending;

	/*
	 * The place of the session in the order of the connections: a later
	 * one has a higher number, whenever the HELLOs are handled. It marks
	 * what the session says (rib_session_is_stale()). Given when the
	 * session is listed (zserv_client_connected()), 0 before that.
	 */
	uint32_t number;

	/*
	 * The seconds for which bgpd lets a word of this session be kept behind its end
	 * (EVPN_DF_WORD_ALONE), 0: it said none.
	 */
	uint16_t evpn_df_keep_sec;

	/*
	 * The name of the daemon's life the session is of. The sessions of one
	 * life (its ordinary session, its label manager session) share fate, the
	 * close of one closes the others (zserv_close_client()). Given at the
	 * HELLO (zserv_client_identified()), 0 for a session that names no
	 * protocol. A name only: a life with a lower one can be the later one.
	 * Main pthread only.
	 */
	uint32_t generation;

	/*
	 * A later session of the same protocol, instance and session id said
	 * HELLO: the daemon went on without this one. Nothing it says is
	 * heard from then on, also when the later one is gone
	 * (zserv_client_is_newest()). Main pthread only.
	 */
	bool followed;

	/* The warning is out that this one is not heard and its daemon lives on. */
	bool older_warned;

	/* For managing this node in the client list */
	struct zserv_client_list_item client_list_entry;

	/* For managing this node in the stale client list */
	struct zserv_stale_client_list_item stale_client_list_entry;

	/* Input/output buffer to the client. */
	pthread_mutex_t ibuf_mtx;
	struct stream_fifo *ibuf_fifo;
	pthread_mutex_t obuf_mtx;
	struct stream_fifo *obuf_fifo;

	/* Private I/O buffers */
	struct stream *ibuf_work;
	struct stream *obuf_work;

	/* Buffer of data waiting to be written to client. */
	struct buffer *wb;

	/* Threads for read/write. */
	struct event *t_read;
	struct event *t_write;

	/* Event for message processing, for the main pthread */
	struct event *t_process;

	/* in line for room in the meta queue, for the main pthread */
	struct zserv_waiting_list_item waiting_item;

	/* Event for the main pthread */
	struct event *t_cleanup;

	/* This client's redistribute flag. */
	struct redist_proto mi_redist[AFI_MAX][ZEBRA_ROUTE_MAX];
	vrf_bitmap_t redist[AFI_MAX][ZEBRA_ROUTE_MAX];

	/* Redistribute default route flag. */
	vrf_bitmap_t redist_default[AFI_MAX];

	/*
	 * The ends of snapshots of registrations that wait until the owners of
	 * routes had their time (zsend_redistribute_snapshot_done()).
	 */
	struct stream_fifo *redist_snapshot_ends;

	/* Router-id information. */
	vrf_bitmap_t ridinfo[AFI_MAX];

	/* Router-id information. */
	vrf_bitmap_t neighinfo[AFI_MAX];

	bool notify_owner;

	/* it asked for the multicast groups of the VXLAN devices: told every change */
	bool vxlan_sg_asked;

	/* the log has why its EVPN next hops are refused (zapi_evpn_hops_named()) */
	bool evpn_unnamed_told;

	/* Indicates if client is synchronous. */
	bool synchronous;

	/* client's protocol and session info */
	uint8_t proto;
	uint16_t instance;
	uint32_t session_id;

	/* Statistics */
	uint32_t redist_v4_add_cnt;
	uint32_t redist_v4_del_cnt;
	uint32_t redist_v6_add_cnt;
	uint32_t redist_v6_del_cnt;
	uint32_t v4_route_add_cnt;
	uint32_t v4_route_upd8_cnt;
	uint32_t v4_route_del_cnt;
	uint32_t v6_route_add_cnt;
	uint32_t v6_route_del_cnt;
	uint32_t v6_route_upd8_cnt;
	uint32_t connected_rt_add_cnt;
	uint32_t connected_rt_del_cnt;
	uint32_t ifup_cnt;
	uint32_t ifdown_cnt;
	uint32_t ifadd_cnt;
	uint32_t ifdel_cnt;
	uint32_t if_bfd_cnt;
	uint32_t bfd_peer_add_cnt;
	uint32_t bfd_peer_upd8_cnt;
	uint32_t bfd_peer_del_cnt;
	uint32_t bfd_peer_replay_cnt;
	uint32_t vrfadd_cnt;
	uint32_t vrfdel_cnt;
	uint32_t if_vrfchg_cnt;
	uint32_t bfd_client_reg_cnt;
	uint32_t vniadd_cnt;
	uint32_t vnidel_cnt;
	uint32_t l3vniadd_cnt;
	uint32_t l3vnidel_cnt;
	uint32_t macipadd_cnt;
	uint32_t macipdel_cnt;
	/* the MAC/IP routes of peers that the client told */
	uint32_t remote_macipadd_cnt;
	uint32_t remote_macipdel_cnt;
	uint32_t prefixadd_cnt;
	uint32_t prefixdel_cnt;
	/* the EVPN replay requests taken, by scope */
	uint32_t evpn_replay_all_cnt;
	uint32_t evpn_replay_l2vni_cnt;
	uint32_t evpn_replay_ipvrf_cnt;
	uint32_t v4_nh_watch_add_cnt;
	uint32_t v4_nh_watch_rem_cnt;
	uint32_t v6_nh_watch_add_cnt;
	uint32_t v6_nh_watch_rem_cnt;
	uint32_t vxlan_sg_add_cnt;
	uint32_t vxlan_sg_del_cnt;
	uint32_t local_es_add_cnt;
	uint32_t local_es_del_cnt;
	uint32_t local_es_evi_add_cnt;
	uint32_t local_es_evi_del_cnt;
	uint32_t error_cnt;
	uint32_t nhg_add_cnt;
	uint32_t nhg_upd8_cnt;
	uint32_t nhg_del_cnt;

	time_t nh_reg_time;
	time_t nh_dereg_time;
	time_t nh_last_upd_time;

	/*
	 * Session information.
	 *
	 * These are not synchronous with respect to each other. For instance,
	 * last_read_cmd may contain a value that has been read in the future
	 * relative to last_read_time.
	 */

	pthread_mutex_t stats_mtx;
	/* BEGIN covered by stats_mtx */

	/* monotime of client creation */
	uint64_t connect_time;
	/* monotime of last message received */
	uint64_t last_read_time;
	/* monotime of last message sent */
	uint64_t last_write_time;
	/* command code of last message read */
	uint64_t last_read_cmd;
	/* command code of last message written */
	uint64_t last_write_cmd;

	/* END covered by stats_mtx */

	/*
	 * Number of instances configured with
	 * graceful restart
	 */
	uint32_t gr_instance_count;
	time_t restart_time;
	/*
	 * The number of the client's last session that ended, this one or one
	 * before it: a route sent by it or by an earlier one is stale
	 * (rib_session_is_stale()). RIB_CUT_NONE for none.
	 */
	int64_t stale_up_to;
	/*
	 * Graceful restart information for
	 * each instance
	 */
	TAILQ_HEAD(info_list, client_gr_info) gr_info_queue;
	/*
	 * The VRFs in which the session gave graceful restart up and did not ask
	 * for it since, with a record there or without. The record of an older
	 * session, whose end zebra sees later, does not stay there.
	 */
	struct zebra_gr_given_up_head gr_given_up;
};

/* Declare the list operations */
DECLARE_LIST(zserv_client_list, struct zserv, client_list_entry);
DECLARE_LIST(zserv_stale_client_list, struct zserv, stale_client_list_entry);
DECLARE_DLIST(zserv_waiting_list, struct zserv, waiting_item);

#define ZAPI_HANDLER_ARGS                                                      \
	struct zserv *client, struct zmsghdr *hdr, struct stream *msg,         \
		struct zebra_vrf *zvrf

/*
 * A session said who it is (zserv_client_identified()): proto, instance
 * and synchronous are known. Once per session. Its close is
 * zserv_client_close.
 */
DECLARE_HOOK(zserv_client_hello, (struct zserv *client), (client));
DECLARE_KOOH(zserv_client_close, (struct zserv *client), (client));

#define DYNAMIC_CLIENT_GR_DISABLED(_client)                                    \
	((_client->proto <= ZEBRA_ROUTE_LOCAL) || !(_client->gr_instance_count))

/*
 * Initialize Zebra API server.
 *
 * Installs CLI commands and creates the client list.
 */
extern void zserv_init(void);

/*
 * Stop the Zebra API server.
 *
 * closes the socket
 */
extern void zserv_close(void);

/*
 * Open Zebra API server socket.
 *
 * Create and open the server socket.
 *
 * path
 *    where to place the Unix domain socket
 *
 * This function *should* only ever be called from
 * main() and only every from 1 pthread.
 */
extern void zserv_open(const char *path);

/*
 * Start Zebra API server.
 *
 * Allocates resources and begins listening on the server socket.
 *
 * path
 *    where to place the Unix domain socket
 */
extern void zserv_start(const char *path);

/*
 * Send a message to a connected Zebra API client.
 *
 * client
 *    the client to send to
 *
 * msg
 *    the message to send
 */
extern int zserv_send_message(struct zserv *client, struct stream *msg);

/*
 * Send a batch of messages to a connected Zebra API client.
 *
 * client
 *    the client to send to
 *
 * fifo
 *    the list of messages to send
 */
extern int zserv_send_batch(struct zserv *client, struct stream_fifo *fifo);

/*
 * Retrieve a client by its protocol and instance number.
 *
 * proto
 *    protocol number
 *
 * instance
 *    instance number
 *
 * Returns:
 *    The Zebra API client.
 */
extern struct zserv *zserv_find_client(uint8_t proto, unsigned short instance);

/*
 * Retrieve a client by its protocol, instance number, and session id.
 *
 * proto
 *    protocol number
 *
 * instance
 *    instance number
 *
 * session_id
 *    session id
 *
 * Returns:
 *    The Zebra API client.
 */
struct zserv *zserv_find_client_session(uint8_t proto, unsigned short instance,
					uint32_t session_id);

/*
 * Retrieve a client object by the complete tuple of
 * {protocol, instance, session}. This version supports use
 * from a different pthread: the object will be returned marked
 * in-use. The caller *must* release the client object with the
 * release_client() api, to ensure that the in-use marker is cleared properly.
 *
 * Returns:
 *    The Zebra API client.
 */
extern struct zserv *zserv_acquire_client(uint8_t proto,
					  unsigned short instance,
					  uint32_t session_id);

/*
 * The same by the number of the session (zserv_client_number()). NULL when that
 * session is closed.
 */
extern struct zserv *zserv_acquire_client_of_number(uint32_t number);

/*
 * The meta queue got shorter: the client that waits longest for room in it
 * goes on. For the main pthread.
 */
extern void zserv_wake_waiting(void);

/*
 * Release a client object that was acquired with the acquire_client() api.
 * After this has been called, the pointer must not be used - it may be freed
 * in another pthread if the client has closed.
 */
extern void zserv_release_client(struct zserv *client);

/*
 * Close a client.
 *
 * Kills a client's thread and ends its session: the client leaves the client
 * list and what it set up in zebra is cleaned up now. Its memory is freed
 * once no other pthread holds it (zserv_acquire_client()). The other
 * sessions of the daemon's life end with it, the asynchronous ones first.
 *
 * client
 *    the client to close
 */
extern void zserv_close_client(struct zserv *client);

/*
 * At the end of the session: whether client said something that nobody acts on any more
 * and that asks for, by its command. Also true where its socket was not read to the end.
 */
extern bool zserv_client_left_unread(struct zserv *client, bool (*asks)(uint16_t command));

/*
 * The next message of client, if it is command and waits for its turn. The caller acts on it
 * in front of that turn, and frees it. NULL: nothing waits, or something else does. Not from
 * a handler of client's own messages: others of the same turn are older.
 */
extern struct stream *zserv_client_take(struct zserv *client, uint16_t command);

/*
 * A session is there: its daemon connected. It gets its number and is the last
 * of the client list from now on, which is in the order of the numbers.
 */
extern void zserv_client_connected(struct zserv *client);

/*
 * The number that what the session client says is marked with
 * (rib_session_is_stale()).
 */
static inline uint32_t zserv_client_number(const struct zserv *client)
{
	return client->number;
}

/* Who says it, for a piece of state of the kind, which has its row in ZEBRA_CLIENT_KINDS() */
#define zserv_sayer(client, of_kind)                                                              \
	((struct zebra_sayer){ .number = zserv_client_number(client),                             \
			       .instance = (client)->instance,                                    \
			       .proto = (client)->proto,                                          \
			       .kind = ZEBRA_KIND_##of_kind })

/*
 * The session with that number while it is there, NULL behind its end: an answer goes
 * to the one that asked and to none that came later. For the main pthread.
 */
extern struct zserv *zserv_client_of_number(uint32_t number);

/* Whether the session with that number is still there. */
extern bool zserv_session_is_open(uint32_t number);

/*
 * Whether none of its daemon connected behind the session client and said
 * HELLO: neither one that is or was listed beside it (followed), nor one that
 * ended before its own HELLO and is kept for its restart.
 */
extern bool zserv_client_is_newest(const struct zserv *client);

/*
 * Warn, once for a session, when a session that is not heard any more has a daemon that
 * lives on: two of one protocol and instance run, which zebra cannot serve.
 */
extern void zserv_client_older_check(struct zserv *client);

/*
 * The session said who it is (its HELLO named a protocol): it joins the life
 * of the session of its protocol and instance that connected last before it,
 * or if that life has a session of its session id already (the daemon
 * restarted while the old sessions are listed), the life of the first one
 * behind it. If that one has too, it starts a life. The HELLOs can be handled
 * in another order than the connections came. Calls zserv_client_hello.
 */
extern void zserv_client_identified(struct zserv *client);

/*
 * Free memory for a zserv client object - note that this does not
 * clean up the internal allocations associated with the zserv client,
 * this just free the struct's memory. An ended session that another
 * pthread still holds is freed when it is released.
 */
void zserv_client_delete(struct zserv *client);

/*
 * Log a ZAPI message hexdump.
 *
 * errmsg
 *    Error message to include with packet hexdump
 *
 * msg
 *    Message to log
 *
 * hdr
 *    Message header
 */
void zserv_log_message(const char *errmsg, struct stream *msg,
		       struct zmsghdr *hdr);

/* TODO */
FRR_NORETURN void zebra_finalize(struct event *event);

/*
 * Graceful restart functions.
 */
extern void zebra_gr_client_final_shutdown(struct zserv *client);
/* The object goes: what the session gave up is forgotten. */
extern void zebra_gr_given_up_free(struct zserv *client);
extern bool zebra_gr_client_disconnect(struct zserv *client);
/*
 * The session ends: what it said and the ones before it goes, kind by kind, but for
 * what a restart of the client keeps, before zebra_gr_client_disconnect() hands the
 * records on. removed has ZEBRA_NKINDS counts.
 */
extern void zebra_client_state_ends(struct zserv *client, unsigned long *removed);
/* zebra ends, and the routes of the client are left to the next zebra */
extern bool zebra_gr_ends_with_zebra(const struct zserv *client);
/* Whether what the session said of a VRF stays for a restart, asked before that as well. */
extern bool zebra_gr_keeps_vrf_state(const struct zserv *client, vrf_id_t vrf_id);
/* Whether a restart of the client goes on in the VRF: its end will sweep there. */
extern bool zebra_gr_restart_runs(uint8_t proto, uint16_t instance, vrf_id_t vrf_id);
/* Whether the EVPN state that the session said stays for a restart, asked before that as well. */
extern bool zebra_gr_keeps_evpn_state(const struct zserv *client);
extern void zebra_gr_client_reconnect(struct zserv *client);
/* The hello of a client is answered, behind that: what is there of its earlier sessions. */
extern void zebra_gr_kept_send(struct zserv *client);
/* zebra ends: no client that is away and no sweep outlives it. */
extern void zebra_gr_stale_client_cleanup(void);
/* Whether zebra keeps the state of a session of the client that connected behind this one. */
extern bool zebra_gr_is_older_than_stale(const struct zserv *client);
/* Whether the session that has the record said that the family is complete. */
extern bool zebra_gr_is_complete(const struct client_gr_info *info, afi_t afi);
extern void zread_client_capabilities(struct zserv *client, struct zmsghdr *hdr,
				      struct stream *msg,
				      struct zebra_vrf *zvrf);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_ZEBRA_H */
