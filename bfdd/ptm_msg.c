// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * A client's registration of a BFD session as zebra relays it to bfdd,
 * and what the client sets with it. Pure, no I/O.
 *
 * The registration, after the relay's command (lib/bfd.c writes it):
 * - l: pid
 * - w: family, then the peer's address (l: IPv4, 16 bytes: IPv6)
 * - l: receive interval, l: transmit interval (milliseconds)
 * - c: detect multiplier
 * - c: multi hop
 * - w: family, then the local address
 * - c: hops a multi hop session may take, 0: unset
 * - c: interface name length, then the name
 * - c: control plane independent (C bit)
 * - c: profile name length, then the name
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "bfdd/ptm_msg.h"

/* An address: false where the message ends before it. */
static bool read_address(struct stream *msg, struct sockaddr_any *sa)
{
	uint16_t family;

	memset(sa, 0, sizeof(*sa));
	if (!stream_getw2(msg, &family))
		return false;

	switch (family) {
	case AF_INET:
		sa->sa_sin.sin_family = family;
		return stream_get2(&sa->sa_sin.sin_addr, msg, sizeof(sa->sa_sin.sin_addr));
	case AF_INET6:
		sa->sa_sin6.sin6_family = family;
		return stream_get2(&sa->sa_sin6.sin6_addr, msg, sizeof(sa->sa_sin6.sin6_addr));
	default:
		/* no address of a known family: none */
		return true;
	}
}

/* A length-prefixed name into buf of size bytes: false where it ends early. */
static bool read_name(struct stream *msg, char *buf, uint8_t len)
{
	if (!stream_get2(buf, msg, len))
		return false;
	buf[len] = 0;
	return true;
}

enum ptm_msg_result ptm_msg_decode(struct stream *msg, uint32_t *pid, struct bfd_peer_cfg *bpc)
{
	uint32_t rx, tx;
	uint8_t mult, mhop, ttl, len, cbit;

	memset(bpc, 0, sizeof(*bpc));
	*pid = 0;

	if (!stream_getl2(msg, pid) || !read_address(msg, &bpc->bpc_peer))
		return PTM_MSG_TRUNCATED;
	bpc->bpc_ipv4 = (bpc->bpc_peer.sa_sin.sin_family == AF_INET);

	if (!stream_getl2(msg, &rx) || !stream_getl2(msg, &tx) || !stream_getc2(msg, &mult) ||
	    !stream_getc2(msg, &mhop) || !read_address(msg, &bpc->bpc_local) ||
	    !stream_getc2(msg, &ttl) || !stream_getc2(msg, &len))
		return PTM_MSG_TRUNCATED;

	/* a value equal to bfdd's default is unset */
	bpc->bpc_recvinterval = rx;
	bpc->bpc_has_recvinterval = rx != BPC_DEF_RECEIVEINTERVAL;
	bpc->bpc_txinterval = tx;
	bpc->bpc_has_txinterval = tx != BPC_DEF_TRANSMITINTERVAL;
	bpc->bpc_detectmultiplier = mult;
	bpc->bpc_has_detectmultiplier = mult != BPC_DEF_DETECTMULTIPLIER;
	bpc->bpc_mhop = mhop;

	/* the hops a multi hop session may take: its minimum TTL */
	if (ttl == 0) {
		bpc->bpc_minimum_ttl = BFD_DEF_MHOP_TTL;
		bpc->bpc_has_minimum_ttl = false;
	} else {
		bpc->bpc_minimum_ttl = (BFD_TTL_VAL + 1) - ttl;
		bpc->bpc_has_minimum_ttl = true;
	}

	if (len >= sizeof(bpc->bpc_localif))
		return PTM_MSG_IFNAME_LONG;
	bpc->bpc_has_localif = len > 0;
	if (!read_name(msg, bpc->bpc_localif, len))
		return PTM_MSG_TRUNCATED;

	if (!stream_getc2(msg, &cbit) || !stream_getc2(msg, &len))
		return PTM_MSG_TRUNCATED;
	bpc->bpc_cbit = cbit;
	bpc->bpc_has_profile = len > 0;
	if (!read_name(msg, bpc->bpc_profile, len))
		return PTM_MSG_TRUNCATED;

	if (bpc->bpc_local.sa_sin.sin_family != AF_UNSPEC &&
	    bpc->bpc_local.sa_sin.sin_family != bpc->bpc_peer.sa_sin.sin_family)
		return PTM_MSG_FAMILY_MIXED;

	return PTM_MSG_OK;
}

const char *ptm_msg_result_str(enum ptm_msg_result result)
{
	switch (result) {
	case PTM_MSG_OK:
		return "ok";
	case PTM_MSG_TRUNCATED:
		return "the message ends early";
	case PTM_MSG_IFNAME_LONG:
		return "interface name is too big";
	case PTM_MSG_FAMILY_MIXED:
		return "peer family doesn't match local type";
	}
	return "unknown";
}

void ptm_msg_layer(const struct bfd_peer_cfg *bpc, struct bfd_layer *l)
{
	memset(l, 0, sizeof(*l));
	if (bpc->bpc_has_detectmultiplier) {
		l->set |= BFD_SET_BIT(BFD_SET_DETECT_MULT);
		l->detect_mult = bpc->bpc_detectmultiplier;
	}
	if (bpc->bpc_has_txinterval) {
		l->set |= BFD_SET_BIT(BFD_SET_MIN_TX);
		l->min_tx = bpc->bpc_txinterval * 1000;
	}
	if (bpc->bpc_has_recvinterval) {
		l->set |= BFD_SET_BIT(BFD_SET_MIN_RX);
		l->min_rx = bpc->bpc_recvinterval * 1000;
	}
	if (bpc->bpc_has_echotxinterval) {
		l->set |= BFD_SET_BIT(BFD_SET_ECHO_TX);
		l->echo_tx = bpc->bpc_echotxinterval * 1000;
	}
	if (bpc->bpc_has_echorecvinterval) {
		l->set |= BFD_SET_BIT(BFD_SET_ECHO_RX);
		l->echo_rx = bpc->bpc_echorecvinterval * 1000;
	}
	if (bpc->bpc_has_minimum_ttl) {
		l->set |= BFD_SET_BIT(BFD_SET_MIN_TTL);
		l->min_ttl = bpc->bpc_minimum_ttl;
	}
}
