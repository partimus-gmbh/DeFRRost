// SPDX-License-Identifier: GPL-2.0-or-later
/* BGP network related functions
 * Copyright (C) 1999 Kunihiro Ishiguro
 */

#include <zebra.h>

#include "frrevent.h"
#include "sockunion.h"
#include "sockopt.h"
#include "memory.h"
#include "log.h"
#include "if.h"
#include "prefix.h"
#include "command.h"
#include "privs.h"
#include "linklist.h"
#include "network.h"
#include "queue.h"
#include "hash.h"
#include "filter.h"
#include "lib_errors.h"
#include "nexthop.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_accept_decide.h"
#include "bgpd/bgp_bfd.h"
#include "bgpd/bgp_open.h"
#include "bgpd/bgp_fsm.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_debug.h"
#include "bgpd/bgp_errors.h"
#include "bgpd/bgp_gr_words.h"
#include "bgpd/bgp_network.h"
#include "bgpd/bgp_packet.h"
#include "bgpd/bgp_listen_range.h"
#include "bgpd/bgp_zebra.h"
#include "bgpd/bgp_nht.h"
#include "bgpd/bgp_trace.h"
#include "bgpd/bgp_vty.h"

DEFINE_MTYPE_STATIC(BGPD, BGP_MD5_KEY, "BGP listener TCP MD5 keys");

extern struct zebra_privs_t bgpd_privs;

static char *bgp_get_bound_name(struct peer_connection *connection);

void bgp_dump_listener_info(struct vty *vty)
{
	struct listnode *node;
	struct bgp_listener *listener;

	vty_out(vty, "Name             fd Address\n");
	vty_out(vty, "---------------------------\n");
	for (ALL_LIST_ELEMENTS_RO(bm->listen_sockets, node, listener))
		vty_out(vty, "%-16s %d %pSU\n",
			listener->name ? listener->name : VRF_DEFAULT_NAME,
			listener->fd, &listener->su);
}

/*
 * Set MD5 key for the socket, for the given IPv4 peer address.
 * If the password is NULL or zero-length, the option will be disabled.
 */
static int bgp_md5_set_socket(int socket, union sockunion *su,
			      uint16_t prefixlen, const char *password)
{
	int ret = -1;
	int en = ENOSYS;
#if HAVE_DECL_TCP_MD5SIG
	union sockunion su2;
#endif /* HAVE_TCP_MD5SIG */

	assert(socket >= 0);

#if HAVE_DECL_TCP_MD5SIG
	/* Ensure there is no extraneous port information. */
	memcpy(&su2, su, sizeof(union sockunion));
	if (su2.sa.sa_family == AF_INET)
		su2.sin.sin_port = 0;
	else
		su2.sin6.sin6_port = 0;

	/* For addresses, use the non-extended signature functionality */
	if ((su2.sa.sa_family == AF_INET && prefixlen == IPV4_MAX_BITLEN)
	    || (su2.sa.sa_family == AF_INET6 && prefixlen == IPV6_MAX_BITLEN))
		ret = sockopt_tcp_signature(socket, &su2, password);
	else
		ret = sockopt_tcp_signature_ext(socket, &su2, prefixlen,
						password);
	en = errno;
#endif /* HAVE_TCP_MD5SIG */

	if (ret < 0) {
		switch (ret) {
		case -2:
			flog_warn(
				EC_BGP_NO_TCP_MD5,
				"Unable to set TCP MD5 option on socket for peer %pSU (sock=%d): This platform does not support MD5 auth for prefixes",
				su, socket);
			break;
		default:
			flog_warn(
				EC_BGP_NO_TCP_MD5,
				"Unable to set TCP MD5 option on socket for peer %pSU (sock=%d): %s",
				su, socket, safe_strerror(en));
		}
	}

	return ret;
}

/* Helper for bgp_connect */
static int bgp_md5_set_connect(int socket, union sockunion *su,
			       uint16_t prefixlen, const char *password)
{
	int ret = -1;

#if HAVE_DECL_TCP_MD5SIG
	frr_with_privs(&bgpd_privs) {
		ret = bgp_md5_set_socket(socket, su, prefixlen, password);
	}
#endif /* HAVE_TCP_MD5SIG */

	return ret;
}

/*
 * Whether listener takes the keys of the peers of bgp: a listener that
 * stores a BGP vrf instance takes those of that instance, one without
 * takes those of every instance in the default VRF (the default instance
 * and the views).
 */
static bool bgp_listener_serves(const struct bgp_listener *listener, const struct bgp *bgp)
{
	if (!listener->bgp)
		return bgp->vrf_id == VRF_DEFAULT;
	return listener->bgp == bgp;
}

/*
 * The key at the address of connection is another peer's: a neighbor on an
 * interface whose derived address a configured peer holds, from the claim
 * of an address neighbor (peer_address_claim()) until its stop gives the
 * address up. Neither its set nor its unset touches that key, from
 * whichever caller (the password setters, the model's install, a delete).
 */
static bool bgp_md5_key_held(struct peer_connection *connection)
{
	struct peer *peer = connection->peer;

	return peer->conf_if && peer_is_config_node(peer) &&
	       !BGP_CONNECTION_SU_UNSPEC(connection) && peer_address_held(connection);
}

/* A TCP MD5 key of a listener, wanted or set (bgp_listener::md5_keys). */
struct bgp_md5_key {
	struct prefix prefix;
	/* the owner's while wanted, a copy of its own once set */
	char *password;
	/* the rank of the owner among those that want prefix: the first wins */
	unsigned int rank;
};

static int bgp_md5_key_cmp(const void *a, const void *b)
{
	const struct bgp_md5_key *ka = a, *kb = b;
	int ret = prefix_cmp(&ka->prefix, &kb->prefix);

	if (ret)
		return ret;
	return numcmp(ka->rank, kb->rank);
}

static void bgp_md5_key_want(struct bgp_md5_key **keys, size_t *count, size_t *size,
			     const struct prefix *prefix, char *password)
{
	if (*count == *size) {
		*size = *size ? *size * 2 : 16;
		*keys = XREALLOC(MTYPE_BGP_MD5_KEY, *keys, *size * sizeof(**keys));
	}
	prefix_copy(&(*keys)[*count].prefix, prefix);
	(*keys)[*count].password = password;
	(*keys)[*count].rank = *count;
	(*count)++;
}

/*
 * The keys the owners want on listener, sorted, one per prefix: the
 * configured neighbors with a password at their address (not one whose
 * key another peer holds), then the listen ranges with a password, of
 * every instance listener serves. Where two owners want one prefix the
 * first wins: a configured neighbor before a range.
 */
static struct bgp_md5_key *bgp_listener_md5_wanted(const struct bgp_listener *listener,
						   size_t *count)
{
	struct bgp_md5_key *keys = NULL;
	struct listnode *bnode, *node;
	struct bgp_listen_range *range;
	struct prefix prefix;
	size_t size = 0, i, n;
	struct peer *peer;
	struct bgp *bgp;

	*count = 0;
	for (ALL_LIST_ELEMENTS_RO(bm->bgp, bnode, bgp)) {
		if (!bgp_listener_serves(listener, bgp))
			continue;
		for (ALL_LIST_ELEMENTS_RO(bgp->peer, node, peer)) {
			if (!peer->password || !peer_is_config_node(peer) ||
			    peer_dynamic_neighbor(peer) || peer->connection->status == Deleted ||
			    BGP_CONNECTION_SU_UNSPEC(peer->connection) ||
			    peer->connection->su.sa.sa_family != listener->su.sa.sa_family ||
			    bgp_md5_key_held(peer->connection))
				continue;
			sockunion2hostprefix(&peer->connection->su, &prefix);
			bgp_md5_key_want(&keys, count, &size, &prefix, peer->password);
		}
	}
	for (ALL_LIST_ELEMENTS_RO(bm->bgp, bnode, bgp)) {
		if (!bgp_listener_serves(listener, bgp))
			continue;
		for (BGP_LISTEN_RANGES(bgp, node, range))
			if (range->password && range->prefix.family == listener->su.sa.sa_family)
				bgp_md5_key_want(&keys, count, &size, &range->prefix,
						 range->password);
	}
	if (!*count)
		return keys;
	qsort(keys, *count, sizeof(*keys), bgp_md5_key_cmp);
	for (i = 1, n = 1; i < *count; i++)
		if (prefix_cmp(&keys[i].prefix, &keys[n - 1].prefix))
			keys[n++] = keys[i];
	*count = n;
	return keys;
}

/* Set (password NULL: remove) the key of prefix on listener. */
static int bgp_listener_md5_write(const struct bgp_listener *listener, const struct prefix *prefix,
				  const char *password)
{
	union sockunion su;
	int ret;

	prefix2sockunion(prefix, &su);
	frr_with_privs (&bgpd_privs) {
		ret = bgp_md5_set_socket(listener->fd, &su, prefix->prefixlen, password);
	}
	return ret;
}

/*
 * The keys of listener become the ones its owners want: a key no owner
 * wants goes, a wanted one that is missing or has another password is set.
 * A key the socket refuses is not recorded (a refused removal stays), so
 * the next call tries again. -1 where the socket refused one.
 */
static int bgp_listener_md5_sync(struct bgp_listener *listener)
{
	struct bgp_md5_key *set = listener->md5_keys, *want, *now;
	size_t set_count = listener->md5_key_count, want_count, count = 0;
	size_t i = 0, j = 0;
	int cmp, ret = 0;

	want = bgp_listener_md5_wanted(listener, &want_count);
	now = XCALLOC(MTYPE_BGP_MD5_KEY, (set_count + want_count + 1) * sizeof(*now));
	while (i < set_count || j < want_count) {
		if (i == set_count)
			cmp = 1;
		else if (j == want_count)
			cmp = -1;
		else
			cmp = prefix_cmp(&set[i].prefix, &want[j].prefix);

		if (cmp < 0) {
			if (bgp_listener_md5_write(listener, &set[i].prefix, NULL) < 0) {
				now[count++] = set[i];
				ret = -1;
			} else
				XFREE(MTYPE_BGP_MD5_KEY, set[i].password);
			i++;
			continue;
		}
		if (cmp == 0 && strcmp(set[i].password, want[j].password) == 0) {
			now[count++] = set[i];
		} else if (bgp_listener_md5_write(listener, &want[j].prefix, want[j].password) < 0) {
			if (cmp == 0)
				now[count++] = set[i];
			ret = -1;
		} else {
			if (cmp == 0)
				XFREE(MTYPE_BGP_MD5_KEY, set[i].password);
			now[count] = want[j];
			now[count++].password = XSTRDUP(MTYPE_BGP_MD5_KEY, want[j].password);
		}
		if (cmp == 0)
			i++;
		j++;
	}
	XFREE(MTYPE_BGP_MD5_KEY, want);
	XFREE(MTYPE_BGP_MD5_KEY, set);
	listener->md5_keys = now;
	listener->md5_key_count = count;
	return ret;
}

static void bgp_listener_free(struct bgp_listener *listener)
{
	size_t i;

	for (i = 0; i < listener->md5_key_count; i++)
		XFREE(MTYPE_BGP_MD5_KEY, listener->md5_keys[i].password);
	XFREE(MTYPE_BGP_MD5_KEY, listener->md5_keys);
	XFREE(MTYPE_BGP_LISTENER, listener->name);
	XFREE(MTYPE_BGP_LISTENER, listener);
}

/*
 * Whether the key the kernel takes for su on listener (the longest prefix
 * that holds it) has password.
 */
static bool bgp_listener_md5_covers(const struct bgp_listener *listener, const union sockunion *su,
				    const char *password)
{
	const struct bgp_md5_key *best = NULL;
	struct prefix host;
	size_t i;

	sockunion2hostprefix(su, &host);
	for (i = 0; i < listener->md5_key_count; i++) {
		const struct bgp_md5_key *key = &listener->md5_keys[i];

		if (key->prefix.family == host.family && prefix_match(&key->prefix, &host) &&
		    (!best || key->prefix.prefixlen > best->prefix.prefixlen))
			best = key;
	}
	return best && password && strcmp(best->password, password) == 0;
}

int bgp_md5_sync(struct bgp *bgp)
{
	struct bgp_listener *listener;
	struct listnode *node;
	int ret = 0;

	for (ALL_LIST_ELEMENTS_RO(bm->listen_sockets, node, listener))
		if (bgp_listener_serves(listener, bgp) && bgp_listener_md5_sync(listener) < 0)
			ret = -1;
	return ret;
}

/*
 * The keys of the listeners of the instance of connection's peer from all
 * their owners, and whether the peer's own key is in place: md5_installed
 * where a listener of its family serves it and on each such listener the
 * key the kernel takes for its address is its password (its own, or for a
 * dynamic neighbor its range's). -1 where a listener does not have it.
 */
static int bgp_md5_peer_sync(struct peer_connection *connection)
{
	struct peer *peer = connection->peer;
	struct bgp_listener *listener;
	struct listnode *node;
	bool taken = false, covered = true;

	(void)bgp_md5_sync(peer->bgp);
	peer->md5_installed = false;
	if (!peer->password || BGP_CONNECTION_SU_UNSPEC(connection) || bgp_md5_key_held(connection))
		return 0;
	for (ALL_LIST_ELEMENTS_RO(bm->listen_sockets, node, listener)) {
		if (listener->su.sa.sa_family != connection->su.sa.sa_family ||
		    !bgp_listener_serves(listener, peer->bgp))
			continue;
		taken = true;
		if (!bgp_listener_md5_covers(listener, &connection->su, peer->password))
			covered = false;
	}
	/* without a listener (its VRF is not there yet) the one made later sets it */
	peer->md5_installed = taken && covered;
	return taken && !covered ? -1 : 0;
}

int bgp_md5_set(struct peer_connection *connection)
{
	return bgp_md5_peer_sync(connection);
}

static void bgp_update_setsockopt_tcp_keepalive(struct bgp *bgp, int fd)
{
	if (!bgp)
		return;
	if (bgp->tcp_keepalive_idle != 0) {
		int ret;

		ret = setsockopt_tcp_keepalive(fd, bgp->tcp_keepalive_idle,
					       bgp->tcp_keepalive_intvl,
					       bgp->tcp_keepalive_probes);
		if (ret < 0)
			flog_err(EC_LIB_SOCKET,
				 "Can't set TCP keepalive on socket %d, idle %u intvl %u probes %u",
				 fd, bgp->tcp_keepalive_idle, bgp->tcp_keepalive_intvl,
				 bgp->tcp_keepalive_probes);
	}
}

/*
 * The caller took the peer's key away (its password, its address, its
 * claim): the listeners keep what the other owners want.
 */
int bgp_md5_unset(struct peer_connection *connection)
{
	(void)bgp_md5_peer_sync(connection);
	connection->peer->md5_installed = false;
	return 0;
}

int bgp_set_socket_ttl(struct peer_connection *connection)
{
	int ret = 0;
	struct peer *peer = connection->peer;

	if (!peer->gtsm_hops) {
		ret = sockopt_ttl(connection->su.sa.sa_family, connection->fd,
				  peer->ttl);
		if (ret) {
			flog_err(
				EC_LIB_SOCKET,
				"%s: Can't set TxTTL on peer (rtrid %pI4) socket, err = %d",
				__func__, &peer->remote_id, errno);
			return ret;
		}
	} else {
		/* On Linux, setting minttl without setting ttl seems to mess
		   with the
		   outgoing ttl. Therefore setting both.
		*/
		ret = sockopt_ttl(connection->su.sa.sa_family, connection->fd,
				  MAXTTL);
		if (ret) {
			flog_err(
				EC_LIB_SOCKET,
				"%s: Can't set TxTTL on peer (rtrid %pI4) socket, err = %d",
				__func__, &peer->remote_id, errno);
			return ret;
		}
		ret = sockopt_minttl(connection->su.sa.sa_family, connection->fd,
				     MAXTTL + 1 - peer->gtsm_hops);
		if (ret) {
			flog_err(
				EC_LIB_SOCKET,
				"%s: Can't set MinTTL on peer (rtrid %pI4) socket, err = %d",
				__func__, &peer->remote_id, errno);
			return ret;
		}
	}

	return ret;
}

/*
 * Obtain the BGP instance that the incoming connection should be processed
 * against. This is important because more than one VRF could be using the
 * same IP address space. The instance is got by obtaining the device to
 * which the incoming connection is bound to. This could either be a VRF
 * or it could be an interface, which in turn determines the VRF.
 */
static int bgp_get_instance_for_inc_conn(int sock, struct bgp **bgp_inst)
{
#ifndef SO_BINDTODEVICE
	/* only Linux has SO_BINDTODEVICE, but we're in Linux-specific code here
	 * anyway since the assumption is that the interface name returned by
	 * getsockopt() is useful in identifying the VRF, particularly with
	 * Linux's
	 * VRF l3master device.  The whole mechanism is specific to Linux, so...
	 * when other platforms add VRF support, this will need handling here as
	 * well.  (or, some restructuring) */
	*bgp_inst = bgp_get_default();
	return !*bgp_inst;

#else
	char name[VRF_NAMSIZ + 1];
	socklen_t name_len = VRF_NAMSIZ;
	struct bgp *bgp;
	int rc;
	struct listnode *node, *nnode;

	*bgp_inst = NULL;
	name[0] = '\0';
	rc = getsockopt(sock, SOL_SOCKET, SO_BINDTODEVICE, name, &name_len);
	if (rc != 0) {
#if defined(HAVE_CUMULUS)
		flog_err(EC_LIB_SOCKET,
			 "[Error] BGP SO_BINDTODEVICE get failed (%s), sock %d",
			 safe_strerror(errno), sock);
		return -1;
#endif
	}

	if (!strlen(name)) {
		*bgp_inst = bgp_get_default();
		return 0; /* default instance. */
	}

	/* First try match to instance; if that fails, check for interfaces. */
	bgp = bgp_lookup_by_name(name);
	if (bgp) {
		if (!bgp->vrf_id) // unexpected
			return -1;
		*bgp_inst = bgp;
		return 0;
	}

	/* TODO - This will be optimized once interfaces move into the NS */
	for (ALL_LIST_ELEMENTS(bm->bgp, node, nnode, bgp)) {
		struct interface *ifp;

		if (bgp->inst_type == BGP_INSTANCE_TYPE_VIEW)
			continue;

		ifp = if_lookup_by_name(name, bgp->vrf_id);
		if (ifp) {
			*bgp_inst = bgp;
			return 0;
		}
	}

	/* We didn't match to either an instance or an interface. */
	return -1;
#endif
}

/*
 * The TCP MSS a listen socket carries, from the configuration alone: the
 * smallest MSS of the configured peers of its address family (the family
 * of the peer's address, none while an interface peer has derived none)
 * of the instances it serves that have one, when one of those is passive
 * (the connection of a passive peer always comes in through a listener of
 * its family; a peer that connects itself gets its MSS on its own socket
 * in bgp_connect()). 0, the kernel's own, otherwise. Every listener
 * serving the instances carries it, the one made later included
 * (bgp_listener()), so neither the order of the commands nor the time the
 * listener is made changes what an incoming connection sees. An instance
 * that ends counts no more (bgp_listeners_tcp_mss_update()).
 */
static uint32_t bgp_listener_tcp_mss(const struct bgp_listener *listener)
{
	struct listnode *bnode, *node;
	uint32_t min_mss = 0;
	bool passive = false;
	struct peer *p;
	struct bgp *bgp;

	for (ALL_LIST_ELEMENTS_RO(bm->bgp, bnode, bgp)) {
		if (!bgp_listener_serves(listener, bgp) ||
		    CHECK_FLAG(bgp->flags, BGP_FLAG_DELETE_IN_PROGRESS))
			continue;
		for (ALL_LIST_ELEMENTS_RO(bgp->peer, node, p)) {
			if (!CHECK_FLAG(p->flags, PEER_FLAG_TCP_MSS) || !p->tcp_mss ||
			    peer_dynamic_neighbor(p) ||
			    p->connection->su.sa.sa_family != listener->su.sa.sa_family)
				continue;
			min_mss = min_mss ? MIN(min_mss, p->tcp_mss) : p->tcp_mss;
			if (CHECK_FLAG(p->flags, PEER_FLAG_PASSIVE))
				passive = true;
		}
	}

	return passive ? min_mss : 0;
}

/*
 * The MSS of listener from the configuration, on its socket when it differs
 * from the one there. TCP_MAXSEG takes no privileges (bgp_connect() sets
 * it on a connection's socket without them).
 */
static void bgp_listener_tcp_mss_apply(struct bgp_listener *listener)
{
	uint32_t mss = bgp_listener_tcp_mss(listener);

	if (mss == listener->tcp_mss)
		return;
	if (sockopt_tcp_mss_set(listener->fd, mss) == 0)
		listener->tcp_mss = mss;
}

/*
 * The MSS of every listen socket that serves the instance bgp, after a
 * change of the peers it counts there: the one routine for each of them.
 * A listener of the default VRF is shared by the default instance and the
 * views: an instance that ends (BGP_FLAG_DELETE_IN_PROGRESS) calls it once
 * its peers are gone, the others' MSS stays on the socket.
 */
void bgp_listeners_tcp_mss_update(const struct bgp *bgp)
{
	struct listnode *node;
	struct bgp_listener *listener;

	for (ALL_LIST_ELEMENTS_RO(bm->listen_sockets, node, listener))
		if (bgp_listener_serves(listener, bgp))
			bgp_listener_tcp_mss_apply(listener);
}

/*
 * The MSS of the listen sockets of the instance of peer, after a change of
 * the MSS, of the passive flag or of the address family of a peer, or a
 * peer that went.
 */
int bgp_tcp_mss_set(struct peer *peer)
{
	bgp_listeners_tcp_mss_update(peer->bgp);
	return 0;
}

static void bgp_socket_set_buffer_size(const int fd)
{
	if (getsockopt_so_sendbuf(fd) < (int)bm->socket_buffer)
		setsockopt_so_sendbuf(fd, bm->socket_buffer);
	if (getsockopt_so_recvbuf(fd) < (int)bm->socket_buffer)
		setsockopt_so_recvbuf(fd, bm->socket_buffer);
}

static const char *bgp_peer_active2str(enum bgp_peer_active active)
{
	switch (active) {
	case BGP_PEER_ACTIVE:
		return "active";
	case BGP_PEER_CONNECTION_UNSPECIFIED:
		return "unspecified connection";
	case BGP_PEER_BFD_DOWN:
		return "BFD down";
	case BGP_PEER_BFD_ADMIN_DOWN:
		return "BFD administrative shutdown";
	case BGP_PEER_AF_UNCONFIGURED:
		return "no AF activated";
	}

	assert(!"We should never get here this is a dev escape");
	return "ERROR";
}

/*
 * The socket settings of the instance that owns peer, on the socket fd of a
 * connection accepted for it: as bgp_connect() gives them to its own. In
 * the default VRF that instance is known only with the peer (a view shares
 * the listener of the base instance), so this runs once the peer is found,
 * never with the instance of the listener.
 */
static void bgp_accepted_socket_owner(struct peer *peer, int fd)
{
	bgp_update_setsockopt_tcp_keepalive(peer->bgp, fd);
}

static void bgp_accepted_open(struct peer_connection *incoming)
{
	if (peer_active(incoming) != BGP_PEER_ACTIVE)
		return;

	if (CHECK_FLAG(incoming->peer->flags, PEER_FLAG_TIMER_DELAYOPEN))
		BGP_EVENT_ADD(incoming, TCP_connection_open_w_delay);
	else
		BGP_EVENT_ADD(incoming, TCP_connection_open);
}

void bgp_accepted_open_waiting(struct peer *peer)
{
	struct peer *accepted = peer->doppelganger;

	if (!accepted || !accepted->connection->open_waits)
		return;

	accepted->connection->open_waits = false;
	bgp_accepted_open(accepted->connection);
}

/* Accept bgp connection. */
static void bgp_accept(struct event *event)
{
	int bgp_sock;
	int accept_sock;
	union sockunion su;
	struct bgp_listener *listener = EVENT_ARG(event);
	struct peer *doppelganger, *peer;
	struct peer_connection *connection, *incoming;
	char buf[SU_ADDRSTRLEN];
	struct bgp *bgp = NULL;
	struct bgp_accept_facts facts;
	enum bgp_accept_action action;
	enum bgp_peer_active active;
	int bound;

	sockunion_init(&su);

	bgp = bgp_lookup_by_name(listener->name);

	/* Register accept event. */
	accept_sock = EVENT_FD(event);
	if (accept_sock < 0) {
		flog_err_sys(EC_LIB_SOCKET,
			     "[Error] BGP accept socket fd is negative: %d",
			     accept_sock);
		return;
	}

	event_add_read(bm->master, bgp_accept, listener, accept_sock,
		       &listener->event);

	/* Accept client connection. */
	bgp_sock = sockunion_accept(accept_sock, &su);
	int save_errno = errno;
	if (bgp_sock < 0) {
		if (save_errno == EINVAL) {
			struct vrf *vrf =
				bgp ? vrf_lookup_by_id(bgp->vrf_id) : NULL;

			/*
			 * It appears that sometimes, when VRFs are deleted on
			 * the system, it takes a little while for us to get
			 * notified about that. In the meantime we endlessly
			 * loop on accept(), because the socket, having been
			 * bound to a now-deleted VRF device, is in some weird
			 * state which causes accept() to fail.
			 *
			 * To avoid this, if we see accept() fail with EINVAL,
			 * we cancel ourselves and trust that when the VRF
			 * deletion notification comes in the event handler for
			 * that will take care of cleaning us up.
			 */
			flog_err_sys(
				EC_LIB_SOCKET,
				"[Error] accept() failed with error \"%s\" on BGP listener socket %d for BGP instance in VRF \"%s\"; refreshing socket",
				safe_strerror(save_errno), accept_sock,
				VRF_LOGNAME(vrf));
			event_cancel(&listener->event);
		} else {
			flog_err_sys(
				EC_LIB_SOCKET,
				"[Error] BGP socket accept failed (%s); retrying",
				safe_strerror(save_errno));
		}
		return;
	}
	set_nonblocking(bgp_sock);

	/* Obtain BGP instance this connection is meant for.
	 * - if it is a VRF netns sock, then BGP is in listener structure
	 * - otherwise, the bgp instance need to be demultiplexed
	 */
	if (listener->bgp)
		bgp = listener->bgp;
	else if (bgp_get_instance_for_inc_conn(bgp_sock, &bgp)) {
		if (bgp_debug_neighbor_events(NULL))
			zlog_debug(
				"[Event] Could not get instance for incoming conn from %s",
				inet_sutop(&su, buf));
		close(bgp_sock);
		return;
	}

	bgp_socket_set_buffer_size(bgp_sock);

	/*
	 * Check remote IP address
	 * A connection of the default VRF (bgp the base
	 * instance, NULL without one) is taken by the instance of the default
	 * VRF that holds its address, a view too, and by no instance of a VRF.
	 */
	peer = peer_lookup_shared(bgp, &su);

	if (!peer) {
		struct peer *dynamic_peer = peer_lookup_dynamic_shared(bgp, &su);

		if (dynamic_peer) {
			if (peergroup_flag_check(dynamic_peer, PEER_FLAG_RPKI_STRICT) &&
			    !bgp_rpki_cache_connected(dynamic_peer->bgp)) {
				if (bgp_debug_neighbor_events(dynamic_peer))
					zlog_debug("[Event] Incoming BGP connection rejected from %s due to RPKI cache not connected (strict mode)",
						   dynamic_peer->host);
				peer_delete(dynamic_peer);
				close(bgp_sock);
				return;
			}

			/*
			 * Made shut down by bgp default shutdown
			 * (peer_defaults_apply()); a shut down group made none
			 * (peer_lookup_dynamic_neighbor()).
			 */
			if (CHECK_FLAG(dynamic_peer->flags, PEER_FLAG_SHUTDOWN)) {
				if (bgp_debug_neighbor_events(dynamic_peer))
					zlog_debug("[Event] Incoming BGP connection rejected from %s due to admin shutdown",
						   dynamic_peer->host);
				peer_delete(dynamic_peer);
				close(bgp_sock);
				return;
			}

			incoming = dynamic_peer->connection;

			atomic_store_explicit(&incoming->last_sendq_ok, monotime(NULL),
					      memory_order_relaxed);

			/* Dynamic neighbor has been created, let it proceed */
			incoming->fd = bgp_sock;
			bgp_accepted_socket_owner(dynamic_peer, bgp_sock);

			incoming->su_local = sockunion_getsockname(incoming->fd);
			incoming->su_remote = sockunion_dup(&su);

			if (bgp_set_socket_ttl(incoming) < 0) {
				peer_set_last_reset(dynamic_peer, PEER_DOWN_SOCKET_ERROR);
				flog_err(EC_BGP_TTL_SECURITY_FAIL,
					 "%s: Unable to set min/max TTL on peer %s (dynamic), error received: %s(%d)",
					 __func__, dynamic_peer->host, safe_strerror(errno), errno);
				frrtrace(3, frr_bgp, bgp_err_str, dynamic_peer->host,
					 dynamic_peer->flags, 1);

				incoming->fd = -1;
				close(bgp_sock);
				peer_delete(dynamic_peer);
				return;
			}

			/* Set the user configured MSS to TCP socket */
			if (CHECK_FLAG(dynamic_peer->flags, PEER_FLAG_TCP_MSS))
				sockopt_tcp_mss_set(bgp_sock, dynamic_peer->tcp_mss);

			frr_with_privs (&bgpd_privs) {
				bound = vrf_bind(dynamic_peer->bgp->vrf_id, bgp_sock,
						 bgp_get_bound_name(incoming));
			}
			/* as bgp_connect(): no session off the instance's VRF or the bind interface */
			if (bound < 0) {
				zlog_warn("[Event] Incoming BGP connection rejected from %s: the socket cannot be bound to %s",
					  dynamic_peer->host,
					  bgp_get_bound_name(incoming)
						  ?: dynamic_peer->bgp->name_pretty);
				incoming->fd = -1;
				close(bgp_sock);
				peer_delete(dynamic_peer);
				return;
			}
			/* what is known now is only remembered */
			bgp_peer_nht_sync(dynamic_peer, BGP_PEER_NHT_ATTACHED);
			bgp_fsm_change_status(incoming, Active);
			event_cancel(&incoming->t_start);

			/* Rejecting would delete the peer (because it's dynamic) and
			 * deregister BFD, hold instead.
			 */
			if (!bgp_bfd_strict_hold_start(dynamic_peer) &&
			    peer_active(incoming) == BGP_PEER_ACTIVE) {
				if (CHECK_FLAG(dynamic_peer->flags, PEER_FLAG_TIMER_DELAYOPEN))
					BGP_EVENT_ADD(incoming, TCP_connection_open_w_delay);
				else
					BGP_EVENT_ADD(incoming, TCP_connection_open);
			}

			return;
		}
	} else if (CHECK_FLAG(peer->flags, PEER_FLAG_DYNAMIC_NEIGHBOR) &&
		   !CHECK_FLAG(peer->sflags, PEER_STATUS_NSF_WAIT)) {
		/*
		 * A dynamic neighbor that waits for the graceful restart of
		 * its remote takes the new connection as a configured one does
		 * (below): the session comes back with the stale routes kept.
		 */
		zlog_debug("Received an open connection for a peering %s that we have not fully closed down yet",
			   peer->host);
		close(bgp_sock);

		return;
	}

	if (!peer) {
		/* in the default VRF without a base instance bgp is NULL */
		if (bgp_debug_neighbor_events(NULL)) {
			zlog_debug("[Event] %s connection rejected(%s:%u:%s) - not configured and not valid for dynamic",
				   inet_sutop(&su, buf),
				   bgp ? bgp->name_pretty : "no base instance", bgp ? bgp->as : 0,
				   VRF_LOGNAME(vrf_lookup_by_id(bgp ? bgp->vrf_id : VRF_DEFAULT)));
		}
		close(bgp_sock);
		return;
	}

	/* bgp pointer may be null, but since we have a peer data structure we know we have it */
	bgp = peer->bgp;
	connection = peer->connection;
	if (CHECK_FLAG(peer->flags, PEER_FLAG_SHUTDOWN) ||
	    CHECK_FLAG(peer->bgp->flags, BGP_FLAG_SHUTDOWN)) {
		if (bgp_debug_neighbor_events(peer))
			zlog_debug(
				"[Event] connection from %s rejected(%s:%u:%s) due to admin shutdown",
				inet_sutop(&su, buf), bgp->name_pretty, bgp->as,
				VRF_LOGNAME(vrf_lookup_by_id(bgp->vrf_id)));
		close(bgp_sock);
		return;
	}

	/*
	 * Do not accept incoming connections in Clearing state. This can result
	 * in incorrect state transitions - e.g., the connection goes back to
	 * Established and then the Clearing_Completed event is generated. Also,
	 * block incoming connection in Deleted state.
	 */
	if (connection->status == Clearing || connection->status == Deleted) {
		if (bgp_debug_neighbor_events(peer))
			zlog_debug("[Event] Closing incoming conn for %s (%p) state %d", peer->host,
				   peer, connection->status);
		close(bgp_sock);
		return;
	}

	/* Check that at least one AF is activated for the peer. */
	active = peer_active(connection);
	if (active != BGP_PEER_ACTIVE) {
		if (bgp_debug_neighbor_events(peer))
			zlog_debug("%s - incoming conn rejected - %s", peer->host,
				   bgp_peer_active2str(active));
		close(bgp_sock);
		return;
	}

	/* Do not try to reconnect if the peer reached maximum
	 * prefixes, restart timer is still running or the peer
	 * is shutdown, or BGP identifier is not set (0.0.0.0).
	 */
	if (BGP_PEER_START_SUPPRESSED(peer)) {
		if (bgp_debug_neighbor_events(peer)) {
			if (peer->shut_during_cfg)
				zlog_debug("[Event] Incoming BGP connection rejected from %s due to configuration being currently read in",
					   peer->host);
			else
				zlog_debug("[Event] Incoming BGP connection rejected from %s due to maximum-prefix or shutdown",
					   peer->host);
		}
		close(bgp_sock);
		return;
	}

	if (peer->bgp->router_id.s_addr == INADDR_ANY) {
		zlog_warn("[Event] Incoming BGP connection rejected from %s due missing BGP identifier, set it with `bgp router-id`",
			  peer->host);
		peer_set_last_reset(peer, PEER_DOWN_ROUTER_ID_ZERO);
		close(bgp_sock);
		return;
	}

	if (peergroup_flag_check(peer, PEER_FLAG_RPKI_STRICT) &&
	    !bgp_rpki_cache_connected(peer->bgp)) {
		if (bgp_debug_neighbor_events(peer))
			zlog_debug("[Event] Incoming BGP connection rejected from %s due to RPKI cache not connected (strict mode)",
				   peer->host);
		peer_set_last_reset(peer, PEER_DOWN_RPKI_DOWN);
		close(bgp_sock);
		return;
	}

	if (bgp_debug_neighbor_events(peer))
		zlog_debug("[Event] connection from %s fd %d, active peer status %d fd %d",
			   inet_sutop(&su, buf), bgp_sock, connection->status, connection->fd);

	facts = (struct bgp_accept_facts){
		.own = connection->status,
		.accepted = peer->doppelganger ? peer->doppelganger->connection->status : Idle,
		.graceful = CHECK_FLAG(peer->sflags, PEER_STATUS_NSF_MODE),
		.closed = sockopt_tcp_peer_closed(bgp_sock),
	};
	action = bgp_accept_decide(&facts);
	if (action == BGP_ACCEPT_DROP) {
		if (bgp_debug_neighbor_events(peer))
			zlog_debug("[Event] connection from %s fd %d dropped: the peer has closed it",
				   inet_sutop(&su, buf), bgp_sock);
		close(bgp_sock);
		return;
	}

	/*
	 * The socket goes into the instance's VRF and onto the neighbor's bind
	 * interface (bgp_get_bound_name()), as an outgoing one does
	 * (bgp_connect()). Where that fails, as for a bind interface in
	 * another VRF, no session comes up, before anything of the connection
	 * is made.
	 */
	frr_with_privs (&bgpd_privs) {
		bound = vrf_bind(bgp->vrf_id, bgp_sock, bgp_get_bound_name(connection));
	}
	if (bound < 0) {
		zlog_warn("[Event] Incoming BGP connection rejected from %s: the socket cannot be bound to %s",
			  peer->host, bgp_get_bound_name(connection) ?: bgp->name_pretty);
		close(bgp_sock);
		return;
	}

	if (peer->doppelganger) {
		/* We have an existing connection. Kill the existing one and run
		   with this one.
		*/
		if (bgp_debug_neighbor_events(peer))
			zlog_debug("[Event] New active connection from peer %s, Killing previous active connection",
				   peer->host);
		peer_delete(peer->doppelganger);
	}

	/*
	 * Without the defaults of the instance (peer_defaults_apply()): the
	 * doppelganger takes the configured peer's values. A default shutdown
	 * on it would queue a stop that deletes it in Active.
	 */
	doppelganger = peer_create(&su, peer->conf_if, bgp, peer->as, peer->as_type, NULL, false,
				   NULL, CONNECTION_INCOMING);

	incoming = doppelganger->connection;

	peer_xfer_config(doppelganger, peer);
	/* peer is the dynamic neighbor, the peer of its connection is none */
	UNSET_FLAG(doppelganger->flags, PEER_FLAG_DYNAMIC_NEIGHBOR);
	bgp_peer_gr_flags_update(doppelganger);

	bgp_gr_ask();

	if (bgp_peer_gr_mode_get(doppelganger) == PEER_DISABLE) {
		UNSET_FLAG(doppelganger->sflags, PEER_STATUS_NSF_MODE);

		if (CHECK_FLAG(doppelganger->sflags, PEER_STATUS_NSF_WAIT)) {
			peer_nsf_stop(doppelganger);
		}
	}

	doppelganger->doppelganger = peer;
	peer->doppelganger = doppelganger;

	incoming->fd = bgp_sock;
	bgp_accepted_socket_owner(peer, bgp_sock);
	incoming->su_local = sockunion_getsockname(incoming->fd);
	incoming->su_remote = sockunion_dup(&su);
	atomic_store_explicit(&incoming->last_sendq_ok, monotime(NULL), memory_order_relaxed);

	if (bgp_set_socket_ttl(incoming) < 0)
		if (bgp_debug_neighbor_events(doppelganger))
			zlog_debug("[Event] Unable to set min/max TTL on peer %s, Continuing",
				   doppelganger->host);

	bgp_fsm_change_status(incoming, Active);
	event_cancel(&incoming->t_start); /* no start timer for an incoming connection */

	/* The peer restarted: its session ends without a NOTIFICATION. */
	if (action == BGP_ACCEPT_RESTART) {
		peer_set_last_reset(peer, PEER_DOWN_NSF_CLOSE_SESSION);

		if ((CHECK_FLAG(peer->flags, PEER_FLAG_GRACEFUL_RESTART) ||
		     CHECK_FLAG(peer->flags, PEER_FLAG_GRACEFUL_RESTART_HELPER)) &&
		    !peer->notify.hard_reset && !bgp_connection_notified(connection))
			SET_FLAG(peer->sflags, PEER_STATUS_NSF_WAIT);

		bgp_event_update(connection, TCP_connection_closed);
	}

	incoming->open_waits = bgp_accept_waits(connection->status);
	if (!incoming->open_waits)
		bgp_accepted_open(incoming);
}

/* BGP socket bind. */
static char *bgp_get_bound_name(struct peer_connection *connection)
{
	struct peer *peer = connection->peer;
	struct connected *c;

	if (connection->su.sa.sa_family != AF_INET &&
	    connection->su.sa.sa_family != AF_INET6)
		return NULL; // unexpected

	/* For IPv6 peering, interface (unnumbered or link-local with interface)
	 * takes precedence over VRF. For IPv4 peering, explicit interface or
	 * VRF are the situations to bind.
	 */
	if (connection->su.sa.sa_family == AF_INET6 && peer->conf_if)
		return peer->conf_if;

	if (peer->ifname)
		return peer->ifname;

	/*
	 * If a v6 neighbors address is covered by an interfaces connected prefix,
	 * then let's use that interfaces name as the bind point.  This will prevent
	 * 'fun' situations with DAD not fully saying an address is usable and causing
	 * some random source address to be chosen.
	 * Skip link-local neighbors: they match every interface.
	 */
	if (connection->su.sa.sa_family == AF_INET6 &&
	    !IN6_IS_ADDR_LINKLOCAL(&connection->su.sin6.sin6_addr)) {
		c = if_lookup_address(&connection->su.sin6.sin6_addr, connection->su.sa.sa_family,
				      peer->bgp->vrf_id);
		if (c)
			return c->ifp->name;
	}

	if (peer->bgp->inst_type == BGP_INSTANCE_TYPE_VIEW || peer->bgp->vrf_id == VRF_DEFAULT)
		return NULL;

	return peer->bgp->name;
}

int bgp_update_address(struct interface *ifp, const union sockunion *dst,
			      union sockunion *addr)
{
	struct prefix *p, *sel, d;
	struct connected *connected;
	int common;

	if (!sockunion2hostprefix(dst, &d))
		return 1;

	sel = NULL;
	common = -1;

	frr_each (if_connected, ifp->connected, connected) {
		p = connected->address;
		if (p->family != d.family)
			continue;
		if (prefix_common_bits(p, &d) > common) {
			sel = p;
			common = prefix_common_bits(sel, &d);
		}
	}

	if (!sel)
		return 1;

	prefix2sockunion(sel, addr);
	return 0;
}

/* Update source selection.  */
static int bgp_update_source(struct peer_connection *connection)
{
	struct interface *ifp;
	union sockunion addr;
	int ret = 0;
	struct peer *peer = connection->peer;

	sockunion_init(&addr);

	/* Source is specified with interface name.  */
	if (peer->update_if) {
		ifp = if_lookup_by_name(peer->update_if, peer->bgp->vrf_id);
		if (!ifp)
			return -1;

		if (bgp_update_address(ifp, &connection->su, &addr))
			return -1;

		ret = sockunion_bind(connection->fd, &addr, 0, &addr);
	}

	/* Source is specified with IP address.  */
	if (peer->update_source)
		ret = sockunion_bind(connection->fd, peer->update_source, 0,
				     peer->update_source);

	return ret;
}

/* BGP try to connect to the peer.  */
enum connect_result bgp_connect(struct peer_connection *connection)
{
	struct peer *peer = connection->peer;

	assert(!CHECK_FLAG(connection->thread_flags, PEER_THREAD_WRITES_ON));
	assert(!CHECK_FLAG(connection->thread_flags, PEER_THREAD_READS_ON));

	atomic_store_explicit(&connection->last_sendq_ok, monotime(NULL), memory_order_relaxed);

	if (peer->bgp->router_id.s_addr == INADDR_ANY) {
		peer_set_last_reset(peer, PEER_DOWN_ROUTER_ID_ZERO);
		zlog_warn("%s: BGP identifier is missing for peer %s, set it with `bgp router-id`",
			  __func__, peer->host);
		return connect_error;
	}

	if (peer->conf_if && BGP_CONNECTION_SU_UNSPEC(connection)) {
		if (bgp_debug_neighbor_events(peer))
			zlog_debug("Peer address not learnt: Returning from connect");
		return connect_error;
	}
	frr_with_privs(&bgpd_privs) {
		/* Make socket for the peer. */
		connection->fd =
			vrf_sockunion_socket(&connection->su, peer->bgp->vrf_id,
					     bgp_get_bound_name(connection));
		connection->dir = CONNECTION_OUTGOING;
	}
	if (connection->fd < 0) {
		peer_set_last_reset(peer, PEER_DOWN_SOCKET_ERROR);
		if (bgp_debug_neighbor_events(peer))
			zlog_debug("%s: Failure to create socket for connection to %s, error received: %s(%d)",
				   __func__, peer->host, safe_strerror(errno),
				   errno);
		frrtrace(3, frr_bgp, bgp_err_str, peer->host, peer->flags, 2);
		return connect_error;
	}

	set_nonblocking(connection->fd);

	/* Set the user configured MSS to TCP socket */
	if (CHECK_FLAG(peer->flags, PEER_FLAG_TCP_MSS))
		sockopt_tcp_mss_set(connection->fd, peer->tcp_mss);

	/* Neighbor's bind() as a source address when ip transparent is used */
	if (CHECK_FLAG(peer->flags, PEER_FLAG_IP_TRANSPARENT) &&
	    CHECK_FLAG(peer->flags, PEER_FLAG_UPDATE_SOURCE)) {
		frr_with_privs (&bgpd_privs) {
			sockopt_ip_transparent(connection->fd);
		}
	}

	bgp_socket_set_buffer_size(connection->fd);

	/* Set TCP keepalive when TCP keepalive is enabled */
	bgp_update_setsockopt_tcp_keepalive(peer->bgp, connection->fd);

	if (bgp_set_socket_ttl(peer->connection) < 0) {
		peer_set_last_reset(peer, PEER_DOWN_SOCKET_ERROR);
		if (bgp_debug_neighbor_events(peer))
			zlog_debug("%s: Failure to set socket ttl for connection to %s, error received: %s(%d)",
				   __func__, peer->host, safe_strerror(errno),
				   errno);

		return connect_error;
	}

	sockopt_reuseaddr(connection->fd);
	sockopt_reuseport(connection->fd);

#ifdef IPTOS_PREC_INTERNETCONTROL
	frr_with_privs(&bgpd_privs) {
		if (sockunion_family(&connection->su) == AF_INET)
			setsockopt_ipv4_tos(connection->fd, bm->ip_tos);
		else if (sockunion_family(&connection->su) == AF_INET6)
			setsockopt_ipv6_tclass(connection->fd, bm->ip_tos);
	}
#endif

	if (peer->password) {
		uint16_t prefixlen = peer->connection->su.sa.sa_family == AF_INET
					     ? IPV4_MAX_BITLEN
					     : IPV6_MAX_BITLEN;

		if (!BGP_CONNECTION_SU_UNSPEC(connection))
			bgp_md5_set(connection);

		/* Don't connect unauthenticated if the configured TCP MD5 key
		 * could not be installed on the socket.
		 */
		if (bgp_md5_set_connect(connection->fd, &connection->su, prefixlen,
					peer->password) < 0) {
			peer_set_last_reset(peer, PEER_DOWN_SOCKET_ERROR);
			return connect_error;
		}
	}

	/* Update source bind. */
	if (bgp_update_source(connection) < 0) {
		peer_set_last_reset(peer, PEER_DOWN_SOCKET_ERROR);
		return connect_error;
	}

	/*
	 * If the peer is passive mode, force to move to Active mode: the
	 * caller (bgp_start()) raises the one TCP_connection_open_failed.
	 */
	if (CHECK_FLAG(peer->flags, PEER_FLAG_PASSIVE))
		return connect_error;

	if (bgp_debug_neighbor_events(peer))
		zlog_debug("%s [Event] Connect start to %s fd %d", peer->host,
			   peer->host, connection->fd);

	/* Connect to the remote peer. */
	enum connect_result res;

	res = sockunion_connect(connection->fd, &connection->su, htons(peer->port));

	if (connection->su_remote)
		sockunion_free(connection->su_remote);

	connection->su_remote = sockunion_dup(&connection->su);
	switch (connection->su.sa.sa_family) {
	case AF_INET:
		connection->su_remote->sin.sin_port = htons(peer->port);
		break;
	case AF_INET6:
		connection->su_remote->sin6.sin6_port = htons(peer->port);
		break;
	}

	if (connection->su_local)
		sockunion_free(connection->su_local);
	connection->su_local = sockunion_getsockname(connection->fd);

	return res;
}

/* After TCP connection is established.  Get local address and port. */
int bgp_getsockname(struct peer_connection *connection)
{
	struct peer *peer = connection->peer;
	const struct bgp_nexthop old = peer->nexthop;
	struct bgp_nexthop nexthop;

	/*
	 * A new connection: its next hops owe nothing to the last one's. Without
	 * a usable one an ip-transparent mode with a source address set by the
	 * admin is honored. A connection that is refused leaves the next hops:
	 * routes that a restart keeps are reached as before.
	 */
	if (!bgp_nexthop_derive(peer, connection->su_local, connection->su_remote, NULL, &nexthop) &&
	    !(CHECK_FLAG(peer->flags, PEER_FLAG_IP_TRANSPARENT) &&
	      CHECK_FLAG(peer->flags, PEER_FLAG_UPDATE_SOURCE))) {
		flog_err(EC_BGP_NH_UPD,
			 "%s: nexthop_set failed, local: %pSUp remote: %pSUp update_if: %s resetting connection - intf %s",
			 peer->host, connection->su_local, connection->su_remote,
			 peer->update_if ? peer->update_if : "(None)",
			 nexthop.ifp ? nexthop.ifp->name : "(Unknown)");
		return -1;
	}

	peer->nexthop = nexthop;
	/* The hop mode of BFD follows the link the peer is on. */
	if (old.link_ifp != peer->nexthop.link_ifp)
		bgp_peer_bfd_update_source(peer);
	/* the routes that a restart keeps follow the connection, before it is Established */
	bgp_peer_nexthop_changed(peer, &old);
	return 0;
}

/*
 * A listen socket that closes takes its keys with it: the peers it served
 * have none installed until a listener takes them again.
 */
static void bgp_listener_peer_keys_gone(const struct bgp_listener *listener)
{
	struct listnode *bnode, *node;
	struct peer *peer;
	struct bgp *bgp;

	for (ALL_LIST_ELEMENTS_RO(bm->bgp, bnode, bgp)) {
		if (!bgp_listener_serves(listener, bgp))
			continue;
		for (ALL_LIST_ELEMENTS_RO(bgp->peer, node, peer))
			if (peer->connection->su.sa.sa_family == listener->su.sa.sa_family)
				peer->md5_installed = false;
	}
}

static int bgp_listener(int sock, struct sockaddr *sa, socklen_t salen,
			struct bgp *bgp)
{
	struct bgp_listener *listener;
	int ret, en;

	sockopt_reuseaddr(sock);
	sockopt_reuseport(sock);

	frr_with_privs(&bgpd_privs) {

#ifdef IPTOS_PREC_INTERNETCONTROL
		if (sa->sa_family == AF_INET)
			setsockopt_ipv4_tos(sock, bm->ip_tos);
		else if (sa->sa_family == AF_INET6)
			setsockopt_ipv6_tclass(sock, bm->ip_tos);
#endif

		sockopt_v6only(sa->sa_family, sock);

		ret = bind(sock, sa, salen);
		en = errno;
	}

	if (ret < 0) {
		flog_err_sys(EC_LIB_SOCKET, "bind: %s", safe_strerror(en));
		return ret;
	}

	ret = listen(sock, SOMAXCONN);
	if (ret < 0) {
		flog_err_sys(EC_LIB_SOCKET, "listen: %s", safe_strerror(errno));
		return ret;
	}

	listener = XCALLOC(MTYPE_BGP_LISTENER, sizeof(*listener));
	listener->fd = sock;
	listener->name = XSTRDUP(MTYPE_BGP_LISTENER, bgp->name);

	/* this socket is in a vrf record bgp back pointer */
	if (bgp->vrf_id != VRF_DEFAULT)
		listener->bgp = bgp;

	memcpy(&listener->su, sa, salen);

	/*
	 * The keys of the owners it serves, set while no listener of theirs was
	 * there (the VRF was not there yet, or its device went and came back).
	 * A key the socket refuses is logged and tried again at the next sync.
	 * The listener of a VRF instance is refused then, before it is
	 * registered: its owners are its instance's alone.
	 */
	if (bgp_listener_md5_sync(listener) < 0 && bgp->vrf_id != VRF_DEFAULT) {
		flog_err(EC_BGP_NO_TCP_MD5,
			 "%s: TCP MD5 keys not applied on the listen socket (fd %d), not listening",
			 listener->name ? listener->name : VRF_DEFAULT_NAME, listener->fd);
		bgp_listener_free(listener);
		return -1;
	}
	bgp_listener_tcp_mss_apply(listener);

	event_add_read(bm->master, bgp_accept, listener, sock, &listener->event);
	listnode_add(bm->listen_sockets, listener);
	return 0;
}

/*
 * Whether the listeners of bgp's VRF have one on the address of sa: one
 * of bgp, an instance of a VRF, or one of the default VRF, which the base
 * instance and the views share.
 */
static bool bgp_listens_on_sockaddr(const struct bgp *bgp, const struct sockaddr *sa)
{
	const struct bgp *owner = bgp->vrf_id != VRF_DEFAULT ? bgp : NULL;
	struct bgp_listener *listener;
	struct listnode *node;

	for (ALL_LIST_ELEMENTS_RO(bm->listen_sockets, node, listener))
		if (listener->bgp == owner &&
		    sockunion_same(&listener->su, (const union sockunion *)sa))
			return true;
	return false;
}

/*
 * The listen sockets of bgp's VRF on address (NULL: the wildcard of each
 * family), on port. A socket that is open stays and none is made beside
 * it: a demand opens what is missing. Answers 0 where at least one socket
 * listens on the address afterwards, -1 where none does. The caller
 * decides what a failure means (bgp_main_socket_open_on()), the process
 * goes on here.
 */
int bgp_socket(struct bgp *bgp, unsigned short port, const char *address)
{
	struct addrinfo *ainfo;
	struct addrinfo *ainfo_save;
	static const struct addrinfo req = {
		.ai_family = AF_UNSPEC,
		.ai_flags = AI_PASSIVE,
		.ai_socktype = SOCK_STREAM,
	};
	int ret, count;
	char port_str[BUFSIZ];

	snprintf(port_str, sizeof(port_str), "%d", port);
	port_str[sizeof(port_str) - 1] = '\0';

	ret = getaddrinfo(address, port_str, &req, &ainfo_save);
	if (ret != 0) {
		flog_err_sys(EC_LIB_SOCKET, "getaddrinfo: %s",
			     gai_strerror(ret));
		return -1;
	}
	if (bgp_option_check(BGP_OPT_NO_ZEBRA) &&
	    bgp->vrf_id != VRF_DEFAULT) {
		freeaddrinfo(ainfo_save);
		return -1;
	}
	count = 0;
	for (ainfo = ainfo_save; ainfo; ainfo = ainfo->ai_next) {
		int sock;

		if (ainfo->ai_family != AF_INET && ainfo->ai_family != AF_INET6)
			continue;

		if (bgp_listens_on_sockaddr(bgp, ainfo->ai_addr)) {
			++count;
			continue;
		}

		frr_with_privs(&bgpd_privs) {
			sock = vrf_socket(ainfo->ai_family,
					  ainfo->ai_socktype,
					  ainfo->ai_protocol,
					  bgp->vrf_id,
					  (bgp->inst_type
					   == BGP_INSTANCE_TYPE_VRF
					   ? bgp->name : NULL));
		}
		if (sock < 0) {
			flog_err_sys(EC_LIB_SOCKET, "socket: %s",
				     safe_strerror(errno));
			continue;
		}

		/* if we intend to implement ttl-security, this socket needs
		 * ttl=255 */
		ret = sockopt_ttl(ainfo->ai_family, sock, MAXTTL);
		if (ret < 0) {
			flog_err_sys(EC_LIB_SOCKET, "%s: Can't set TTL on socket %d err = %s",
				     __func__, sock, safe_strerror(errno));
			close(sock);
			continue;
		}

		ret = bgp_listener(sock, ainfo->ai_addr, ainfo->ai_addrlen,
				   bgp);
		if (ret == 0)
			++count;
		else
			close(sock);
	}
	freeaddrinfo(ainfo_save);

	return count ? 0 : -1;
}

/*
 * Whether bgp has a listen socket of its own (one of a VRF instance) on
 * address, one of the -l addresses; NULL: on any address.
 */
static bool bgp_vrf_listens_on(const struct bgp *bgp, const char *address)
{
	struct bgp_listener *listener;
	struct listnode *node;
	union sockunion su = {};

	if (address && str2sockunion(address, &su) < 0)
		return false;
	for (ALL_LIST_ELEMENTS_RO(bm->listen_sockets, node, listener))
		if (listener->bgp == bgp && (!address || sockunion_same(&listener->su, &su)))
			return true;
	return false;
}

/*
 * Whether bgp has every listen socket of its own that it asks for: one on
 * each -l address, or one at least where bgpd was given none (the
 * wildcard). The need is per address: a VRF that lacked an address when
 * its sockets were made (the bind failed, the others were made) still
 * needs that one. Never for the default VRF, whose listeners are of no
 * instance (bgp_handle_socket() makes the missing ones at each demand).
 */
bool bgp_vrf_listens_everywhere(const struct bgp *bgp)
{
	struct listnode *node;
	char *address;

	if (list_isempty(bm->addresses))
		return bgp_vrf_listens_on(bgp, NULL);
	for (ALL_LIST_ELEMENTS_RO(bm->addresses, node, address))
		if (!bgp_vrf_listens_on(bgp, address))
			return false;
	return true;
}

/*
 * The address p appeared in the VRF of bgp, whose listeners are wanted
 * (the caller's part, bgp_listen_address_add()): where it is a -l address
 * that has no socket (its bind failed while the VRF lacked the address),
 * the socket is made now.
 */
void bgp_listen_address_open(struct bgp *bgp, const struct prefix *p)
{
	union sockunion su, added;
	struct listnode *node;
	char *address;

	if (p->family != AF_INET && p->family != AF_INET6)
		return;
	prefix2sockunion(p, &added);
	for (ALL_LIST_ELEMENTS_RO(bm->addresses, node, address)) {
		if (str2sockunion(address, &su) < 0 || !sockunion_same(&su, &added))
			continue;
		bgp_socket(bgp, bm->port, address);
	}
}

/* this function closes vrf socket
 * this should be called only for vrf socket with netns backend
 */
void bgp_close_vrf_socket(struct bgp *bgp)
{
	struct listnode *node, *next;
	struct bgp_listener *listener;

	if (!bgp)
		return;

	if (bm->listen_sockets == NULL)
		return;

	for (ALL_LIST_ELEMENTS(bm->listen_sockets, node, next, listener)) {
		if (listener->bgp == bgp) {
			bgp_listener_peer_keys_gone(listener);
			event_cancel(&listener->event);
			close(listener->fd);
			listnode_delete(bm->listen_sockets, listener);
			bgp_listener_free(listener);
		}
	}
}

/* this function closes main socket
 */
void bgp_close(void)
{
	struct listnode *node, *next;
	struct bgp_listener *listener;

	if (bm->listen_sockets == NULL)
		return;

	for (ALL_LIST_ELEMENTS(bm->listen_sockets, node, next, listener)) {
		if (listener->bgp)
			continue;
		bgp_listener_peer_keys_gone(listener);
		event_cancel(&listener->event);
		close(listener->fd);
		listnode_delete(bm->listen_sockets, listener);
		bgp_listener_free(listener);
	}
}
