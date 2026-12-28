// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * How long the neighbors of bgpd are certain to hold this node.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <netinet/tcp.h>
#include <sys/ioctl.h>
#include <linux/sockios.h>

#include "lib/command.h"
#include "lib/evpn_lease_file.h"
#include "lib/frr_pthread.h"
#include "lib/json.h"
#include "lib/libfrr.h"
#include "lib/vty.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_evpn_df.h"
#include "bgpd/bgp_evpn_first_routes.h"
#include "bgpd/bgp_evpn_lease.h"
#include "bgpd/bgp_evpn_vty.h"
#include "bgpd/bgp_fsm.h"
#include "bgpd/bgp_nht.h"
#include "bgpd/bgp_packet.h"
#include "bgpd/bgp_vty.h"

#include "bgpd/bgp_evpn_lease_clippy.c"

static struct {
	/* also read without the mutex, by a write that has nothing to note */
	_Atomic bool wanted;

	pthread_mutex_t mtx;
	struct evpn_lease lease;
	struct evpn_lease_writer writer;
	/* the last failure to make the file, 0: none */
	int error;
	/* the cause of the last break */
	const char *cause;

	/* the main thread's: a session counts, and one hears the other nodes */
	bool counts;
	bool hears;

	/* the I/O thread's */
	struct event *t_renew;
} lm = {
	.mtx = PTHREAD_MUTEX_INITIALIZER,
	.writer = { .fd = -1 },
	.lease = { .conns = INIT_DLIST(lm.lease.conns) },
};

static bool lease_wanted(void)
{
	return atomic_load_explicit(&lm.wanted, memory_order_relaxed);
}

/* Under the mutex. A file that could not be made is tried again each time. */
static void lease_publish(void)
{
	uint64_t sign = evpn_lease_sign(&lm.lease);
	char path[MAXPATHLEN];
	int error;

	if (lm.writer.sign) {
		evpn_lease_writer_store(&lm.writer, sign);
		return;
	}

	snprintfrr(path, sizeof(path), "%s/%s", frr_runstatedir, EVPN_LEASE_FILE);
	error = -evpn_lease_writer_open(&lm.writer, path, sign);
	if (error && error != lm.error)
		zlog_warn("EVPN: cannot make %s, no port of a single-active segment opens: %s",
			  path, safe_strerror(error));
	lm.error = error;
}

/* Under the mutex. */
static void lease_told_break(uint32_t breaks, const char *cause)
{
	if (lm.lease.breaks == breaks)
		return;
	lm.cause = cause;
	zlog_info("EVPN: no neighbor is certain to hold this node any more, the ports of single-active segments close: %s",
		  cause);
}

/* Under the mutex, behind each change. */
static void lease_step(const char *cause)
{
	uint32_t breaks = lm.lease.breaks;

	evpn_lease_step(&lm.lease, evpn_lease_now());
	lease_publish();
	lease_told_break(breaks, cause);
}

/* Under the mutex. */
static void lease_break(const char *cause, bool final)
{
	uint32_t breaks = lm.lease.breaks;

	evpn_lease_break(&lm.lease, final);
	lease_publish();
	lease_told_break(breaks, cause);
}

/*
 * Under the mutex. A socket that has ended is seen here also when nobody reads
 * it, because the input queue is full.
 */
static void lease_socket_ask(struct peer_connection *connection)
{
	struct evpn_lease_conn *conn = &connection->evpn_lease;
	struct tcp_info info = {};
	socklen_t len = sizeof(info);
	int waiting;

	if (getsockopt(connection->fd, IPPROTO_TCP, TCP_INFO, &info, &len) < 0 ||
	    info.tcpi_state != TCP_ESTABLISHED) {
		conn->ended = true;
		return;
	}

	/* the octets that the neighbor's TCP has not acknowledged */
	if (ioctl(connection->fd, SIOCOUTQ, &waiting) < 0)
		return;

	/* more than was counted: from before the count began, and still on their way */
	if ((uint64_t)waiting <= connection->evpn_lease_octets)
		evpn_lease_acked(conn, connection->evpn_lease_octets - waiting);
}

/* The I/O thread */
static void lease_renew(struct event *event)
{
	struct evpn_lease_conn *conn;

	frr_with_mutex (&lm.mtx) {
		if (!lease_wanted())
			return;
		frr_each (evpn_lease_conns, &lm.lease.conns, conn)
			if (!conn->ended)
				lease_socket_ask(
					container_of(conn, struct peer_connection, evpn_lease));
		lease_step(
			"a hold time is over since a neighbor had the last message of this node");
	}
	event_add_timer_msec(bgp_pth_io->master, lease_renew, NULL, EVPN_LEASE_LOOK_MS,
			     &lm.t_renew);
}

void bgp_evpn_lease_written(struct peer_connection *connection,
			    const struct bgp_evpn_lease_write *write)
{
	if (!lease_wanted())
		return;

	frr_with_mutex (&lm.mtx) {
		connection->evpn_lease_octets += write->octets;
		if (write->whole &&
		    evpn_lease_conns_member(&lm.lease.conns, &connection->evpn_lease))
			evpn_lease_written(&connection->evpn_lease, write->before,
					   connection->evpn_lease_octets - write->behind);
	}
}

void bgp_evpn_lease_socket_ended(struct peer_connection *connection)
{
	if (!lease_wanted())
		return;

	frr_with_mutex (&lm.mtx) {
		if (!evpn_lease_conns_member(&lm.lease.conns, &connection->evpn_lease))
			return;
		connection->evpn_lease.ended = true;
		lease_step("the last session has ended");
	}
}

static struct evpn_lease_session lease_session_facts(const struct peer *peer)
{
	const struct bgp *bgp = peer->bgp;

	return (struct evpn_lease_session){
		.established = peer_established(peer->connection),
		.evpn = peer->afc_nego[AFI_L2VPN][SAFI_EVPN],
		.evpn_instance = bgp->evpn_attachment,
		.routes_out = peer->connection->evpn_routes_out,
		.address_down = bgp_nht_peer_known(peer) == BGP_NHT_DOWN,
		.deaf = peer_af_rx_disabled(peer, AFI_L2VPN, SAFI_EVPN),
	};
}

/* Main thread, behind each change of the sessions that count */
static void lease_words_look(void)
{
	const struct bgp_evpn_attachment *att = bgp_evpn_attachment_next(NULL);
	bool counts = false, hears = false;
	const struct listnode *node;
	const struct peer *peer;

	if (att && lease_wanted())
		for (ALL_LIST_ELEMENTS_RO(att->transport->peer, node, peer)) {
			const struct evpn_lease_session session = lease_session_facts(peer);

			counts |= peer->connection->evpn_lease.counts;
			hears |= peer->connection->evpn_lease.counts && evpn_lease_hears(&session);
		}
	if (counts == lm.counts && hears == lm.hears)
		return;
	lm.counts = counts;
	lm.hears = hears;
	bgp_evpn_df_mark_all();
}

void bgp_evpn_lease_socket_closes(struct peer_connection *connection)
{
	struct evpn_lease_conn *conn = &connection->evpn_lease;
	const bool counted = conn->counts;

	connection->evpn_routes_out = false;
	frr_with_mutex (&lm.mtx) {
		if (evpn_lease_conns_member(&lm.lease.conns, conn)) {
			evpn_lease_conns_del(&lm.lease.conns, conn);
			lease_step("the last session has ended");
		}
		memset(conn, 0, sizeof(*conn));
		connection->evpn_lease_octets = 0;
	}
	if (counted)
		lease_words_look();
}

bool bgp_evpn_lease_may_open(bool is_open)
{
	return evpn_lease_may_open(lm.counts, lm.hears, is_open);
}

void bgp_evpn_lease_deaf(void)
{
	lease_words_look();
}

void bgp_evpn_lease_session(struct peer *peer)
{
	struct peer_connection *connection = peer->connection;
	struct evpn_lease_conn *conn = &connection->evpn_lease;
	struct evpn_lease_session session;
	bool counts;

	/* zebra is told whether a neighbor can be reached, with or without a lease */
	bgp_evpn_first_routes_mark();
	if (!lease_wanted() || !CHECK_FLAG(peer->flags, PEER_FLAG_CONFIG_NODE))
		return;

	/* the main thread alone adds and removes one */
	session = lease_session_facts(peer);
	counts = evpn_lease_counts(&session);
	if (counts == conn->counts)
		return;

	frr_with_mutex (&lm.mtx) {
		evpn_lease_set_counts(conn, counts);
		if (counts) {
			conn->hold = peer->v_holdtime * 1000;
			evpn_lease_conns_add_tail(&lm.lease.conns, conn);
		} else {
			evpn_lease_conns_del(&lm.lease.conns, conn);
			lease_step("the last session does not count any more");
		}
	}

	/* its proof, now and not at the next turn of the keepalive timer */
	if (counts)
		bgp_keepalive_send(connection);
	lease_words_look();
}

/* Under the mutex: no session counts, until it is asked for again. */
static void lease_sessions_leave(void)
{
	struct evpn_lease_conn *conn;

	frr_each_safe (evpn_lease_conns, &lm.lease.conns, conn) {
		evpn_lease_conns_del(&lm.lease.conns, conn);
		evpn_lease_set_counts(conn, false);
	}
}

static void lease_sessions(void)
{
	struct listnode *node, *peer_node;
	struct peer *peer;
	struct bgp *bgp;

	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp))
		for (ALL_LIST_ELEMENTS_RO(bgp->peer, peer_node, peer))
			bgp_evpn_lease_session(peer);
}

void bgp_evpn_lease_want(bool want)
{
	if (want == lease_wanted())
		return;

	if (want) {
		atomic_store_explicit(&lm.wanted, true, memory_order_relaxed);
		frr_with_mutex (&lm.mtx) {
			lease_publish();
		}
		lease_sessions();
		event_add_event(bgp_pth_io->master, lease_renew, NULL, 0, &lm.t_renew);
		return;
	}

	frr_with_mutex (&lm.mtx) {
		lease_sessions_leave();
		lease_step("no segment is single-active any more");
		atomic_store_explicit(&lm.wanted, false, memory_order_relaxed);
	}
	lease_words_look();
}

void bgp_evpn_lease_routes_out(struct peer_af *paf)
{
	struct peer_connection *connection = paf->peer->connection;

	if (paf->afi != AFI_L2VPN || paf->safi != SAFI_EVPN || connection->evpn_routes_out)
		return;
	connection->evpn_routes_out = true;
	bgp_evpn_lease_session(paf->peer);
}

void bgp_evpn_lease_instance_leaves(void)
{
	if (!lease_wanted())
		return;
	frr_with_mutex (&lm.mtx) {
		lease_break("EVPN leaves its instance", false);
		lease_sessions_leave();
	}
	lease_words_look();
}

void bgp_evpn_lease_instance_changed(void)
{
	const struct bgp_evpn_attachment *att = bgp_evpn_attachment_next(NULL);
	struct listnode *node;
	struct peer *peer;

	if (att)
		for (ALL_LIST_ELEMENTS_RO(att->transport->peer, node, peer)) {
			peer->connection->evpn_routes_out = false;
			if (peer_established(peer->connection))
				/* asks for the packets of each family, and comes to an end */
				event_add_timer_msec(bm->master, bgp_generate_updgrp_packets,
						     peer->connection, 0,
						     &peer->connection->t_generate_updgrp_packets);
		}
	lease_sessions();
}

void bgp_evpn_lease_end(void)
{
	if (!lease_wanted())
		return;
	frr_with_mutex (&lm.mtx) {
		lease_break("bgpd ends", true);
	}
}

DEFPY(show_bgp_evpn_es_lease, show_bgp_evpn_es_lease_cmd,
      "show bgp l2vpn evpn es-lease [json$uj]",
      SHOW_STR
      BGP_STR
      L2VPN_HELP_STR
      EVPN_HELP_STR
      "How long the ports of single-active Ethernet segments may stay open\n"
      JSON_STR)
{
	json_object *json = json_object_new_object();
	json_object *json_peers = json_object_new_object();
	struct evpn_lease_conn *conn;
	uint64_t now = evpn_lease_now(), until;
	const char *cause;
	uint32_t breaks;
	int error;

	frr_with_mutex (&lm.mtx) {
		until = lm.lease.until;
		breaks = lm.lease.breaks;
		cause = lm.cause;
		error = lm.error;
		frr_each (evpn_lease_conns, &lm.lease.conns, conn) {
			const struct peer *peer =
				container_of(conn, struct peer_connection, evpn_lease)->peer;
			json_object *json_peer = json_object_new_object();

			json_object_int_add(json_peer, "holdTimeMsecs", conn->hold);
			json_object_boolean_add(json_peer, "hasMessage", conn->has != 0);
			if (conn->has)
				json_object_int_add(json_peer, "messageAgeMsecs", now - conn->has);
			json_object_boolean_add(json_peer, "ended", conn->ended);
			json_object_boolean_add(json_peer, "deaf",
						peer_af_rx_disabled(peer, AFI_L2VPN, SAFI_EVPN));
			json_object_object_add(json_peers, peer->host, json_peer);
		}
	}

	json_object_boolean_add(json, "running", lease_wanted());
	json_object_boolean_add(json, "held", until > now);
	if (until == EVPN_LEASE_FOREVER)
		json_object_boolean_true_add(json, "heldWithoutEnd");
	else if (until > now)
		json_object_int_add(json, "heldForMsecs", until - now);
	json_object_int_add(json, "breaks", breaks);
	if (cause)
		json_object_string_add(json, "lastBreak", cause);
	if (error)
		json_object_string_add(json, "fileError", safe_strerror(error));
	json_object_object_add(json, "neighbors", json_peers);

	if (uj) {
		vty_json(vty, json);
		return CMD_SUCCESS;
	}

	if (!lease_wanted())
		vty_out(vty, "No local Ethernet segment is single-active\n");
	else if (until == EVPN_LEASE_FOREVER)
		vty_out(vty, "A neighbor holds this node, without an end\n");
	else if (until > now)
		vty_out(vty, "A neighbor holds this node for %" PRIu64 " ms more at least\n",
			until - now);
	else
		vty_out(vty, "No neighbor is certain to hold this node, the ports are closed\n");
	vty_out(vty, "Breaks: %u%s%s\n", breaks, cause ? ", the last one: " : "", cause ?: "");
	if (error)
		vty_out(vty, "No file for zebra: %s\n", safe_strerror(error));
	json_object_object_foreach(json_peers, host, json_one)
	{
		json_object *age = NULL;

		if (json_object_object_get_ex(json_one, "messageAgeMsecs", &age))
			vty_out(vty, "  %s has a message of %" PRId64 " ms ago\n", host,
				json_object_get_int64(age));
		else
			vty_out(vty, "  %s has not confirmed a message yet\n", host);
	}
	json_object_free(json);
	return CMD_SUCCESS;
}

void bgp_evpn_lease_init(void)
{
	install_element(VIEW_NODE, &show_bgp_evpn_es_lease_cmd);
}
