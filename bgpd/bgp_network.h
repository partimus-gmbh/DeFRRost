// SPDX-License-Identifier: GPL-2.0-or-later
/* BGP network related header
 * Copyright (C) 1999 Kunihiro Ishiguro
 */

#ifndef _QUAGGA_BGP_NETWORK_H
#define _QUAGGA_BGP_NETWORK_H

#define BGP_SOCKET_SNDBUF_SIZE 65536

struct bgp_listener {
	int fd;
	union sockunion su;
	struct event *event;
	struct bgp *bgp;
	char *name;
	/* the TCP MSS set on fd, 0 while it has the kernel's own */
	uint32_t tcp_mss;
	/*
	 * The TCP MD5 keys set on fd, by prefix (prefix_cmp()): written by
	 * bgp_listener_md5_sync() alone.
	 */
	struct bgp_md5_key *md5_keys;
	size_t md5_key_count;
};

extern void bgp_dump_listener_info(struct vty *vty);
extern int bgp_socket(struct bgp *bgp, unsigned short port,
		      const char *address);
extern void bgp_close_vrf_socket(struct bgp *bgp);
extern void bgp_close(void);
extern enum connect_result bgp_connect(struct peer_connection *connection);
extern int bgp_getsockname(struct peer_connection *connection);

/*
 * The own connection of the configured neighbor peer has left Clearing: the
 * one that was accepted from it meanwhile begins its OPEN exchange.
 */
extern void bgp_accepted_open_waiting(struct peer *peer);

/*
 * The TCP MD5 keys of every listener that serves bgp become what their
 * owners want (the listen ranges, the configured neighbors): -1 where a
 * socket refused one, which the next call tries again.
 */
extern int bgp_md5_sync(struct bgp *bgp);
extern int bgp_md5_set(struct peer_connection *connection);
extern int bgp_md5_unset(struct peer_connection *connection);
extern int bgp_set_socket_ttl(struct peer_connection *connection);
extern int bgp_tcp_mss_set(struct peer *peer);
extern void bgp_listeners_tcp_mss_update(const struct bgp *bgp);
extern bool bgp_vrf_listens_everywhere(const struct bgp *bgp);
extern void bgp_listen_address_open(struct bgp *bgp, const struct prefix *p);
extern int bgp_update_address(struct interface *ifp, const union sockunion *dst,
			      union sockunion *addr);

#endif /* _QUAGGA_BGP_NETWORK_H */
