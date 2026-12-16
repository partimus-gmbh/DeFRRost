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
 * - optional, the presence flags: c: their version (1), c: the flags
 *
 * The end of the message is the end of the ZAPI packet zebra relays. The
 * flags are read where exactly a trailer of a known version and known
 * flags follows the profile name. Other bytes there are ignored and the
 * message is read without flags, as a reader that knows no flags reads
 * every message.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "bfdd/ptm_msg.h"

/* An address of a known family. */
static enum ptm_msg_result read_address(struct stream *msg, struct sockaddr_any *sa)
{
	uint16_t family;
	bool ok;

	memset(sa, 0, sizeof(*sa));
	if (!stream_getw2(msg, &family))
		return PTM_MSG_TRUNCATED;

	switch (family) {
	case AF_INET:
		sa->sa_sin.sin_family = family;
		ok = stream_get2(&sa->sa_sin.sin_addr, msg, sizeof(sa->sa_sin.sin_addr));
		break;
	case AF_INET6:
		sa->sa_sin6.sin6_family = family;
		ok = stream_get2(&sa->sa_sin6.sin6_addr, msg, sizeof(sa->sa_sin6.sin6_addr));
		break;
	default:
		return PTM_MSG_FAMILY;
	}
	return ok ? PTM_MSG_OK : PTM_MSG_TRUNCATED;
}

/* A name of len bytes into buf of size bytes, terminated. */
static enum ptm_msg_result read_name(struct stream *msg, char *buf, size_t size, uint8_t len,
				     enum ptm_msg_result too_long)
{
	if (len >= size)
		return too_long;
	if (!stream_get2(buf, msg, len))
		return PTM_MSG_TRUNCATED;
	buf[len] = 0;
	return PTM_MSG_OK;
}

/*
 * The presence flags after the profile name into flags, *stated true where
 * the message ends with a trailer bfdd knows. Else *stated is false and
 * the bytes there are ignored.
 */
static void read_flags(struct stream *msg, bool *stated, uint8_t *flags)
{
	uint8_t version, read;

	*stated = false;
	*flags = 0;
	if (STREAM_READABLE(msg) != 2)
		return;
	version = stream_getc(msg);
	read = stream_getc(msg);
	if (version != BFD_REG_FLAGS_V1 || (read & ~BFD_REG_SET_ALL))
		return;
	*flags = read;
	*stated = true;
}

/* Whether a value is set: by its flag, else by differing from the default. */
static bool value_set(bool stated, uint8_t flags, uint8_t flag, uint32_t value, uint32_t dflt)
{
	return stated ? (flags & flag) : value != dflt;
}

/*
 * Whether the set values of bpc are in the range of the message's kind:
 * frr-bfd's with presence flags. Without them, as a reader before the
 * flags, all a session can run: a multiplier of 0 makes every peer drop
 * the packets (RFC 5880 section 6.8.6), a transmit interval of 0 is
 * reserved (section 4.1), and an interval past BFD_MAX_INTERVAL does not
 * fit the microseconds of 32 bits.
 */
static bool values_in_range(const struct bfd_peer_cfg *bpc, bool stated)
{
	uint32_t min_interval = stated ? BFD_MIN_INTERVAL : 0;
	uint32_t min_tx = stated ? BFD_MIN_INTERVAL : 1;

	if (bpc->bpc_has_detectmultiplier && bpc->bpc_detectmultiplier < BFD_MIN_DETECT_MULT)
		return false;
	if (bpc->bpc_has_recvinterval &&
	    (bpc->bpc_recvinterval < min_interval || bpc->bpc_recvinterval > BFD_MAX_INTERVAL))
		return false;
	if (bpc->bpc_has_txinterval &&
	    (bpc->bpc_txinterval < min_tx || bpc->bpc_txinterval > BFD_MAX_INTERVAL))
		return false;
	return true;
}

enum ptm_msg_result ptm_msg_decode(struct stream *msg, uint32_t *pid, struct bfd_peer_cfg *bpc)
{
	enum ptm_msg_result r;
	uint32_t rx, tx;
	uint8_t mult, mhop, ttl, len, cbit, flags;
	bool stated;

	memset(bpc, 0, sizeof(*bpc));
	*pid = 0;

	if (!stream_getl2(msg, pid))
		return PTM_MSG_TRUNCATED;
	r = read_address(msg, &bpc->bpc_peer);
	if (r != PTM_MSG_OK)
		return r;
	bpc->bpc_ipv4 = (bpc->bpc_peer.sa_sin.sin_family == AF_INET);

	if (!stream_getl2(msg, &rx) || !stream_getl2(msg, &tx) || !stream_getc2(msg, &mult) ||
	    !stream_getc2(msg, &mhop))
		return PTM_MSG_TRUNCATED;
	r = read_address(msg, &bpc->bpc_local);
	if (r != PTM_MSG_OK)
		return r;
	if (!stream_getc2(msg, &ttl) || !stream_getc2(msg, &len))
		return PTM_MSG_TRUNCATED;
	r = read_name(msg, bpc->bpc_localif, sizeof(bpc->bpc_localif), len, PTM_MSG_IFNAME_LONG);
	if (r != PTM_MSG_OK)
		return r;
	bpc->bpc_has_localif = len > 0;
	if (!stream_getc2(msg, &cbit) || !stream_getc2(msg, &len))
		return PTM_MSG_TRUNCATED;
	r = read_name(msg, bpc->bpc_profile, sizeof(bpc->bpc_profile), len, PTM_MSG_PROFILE_LONG);
	if (r != PTM_MSG_OK)
		return r;
	bpc->bpc_has_profile = len > 0;
	read_flags(msg, &stated, &flags);

	if (bpc->bpc_local.sa_sin.sin_family != bpc->bpc_peer.sa_sin.sin_family)
		return PTM_MSG_FAMILY_MIXED;

	bpc->bpc_recvinterval = rx;
	bpc->bpc_has_recvinterval = value_set(stated, flags, BFD_REG_SET_MIN_RX, rx,
					      BPC_DEF_RECEIVEINTERVAL);
	bpc->bpc_txinterval = tx;
	bpc->bpc_has_txinterval = value_set(stated, flags, BFD_REG_SET_MIN_TX, tx,
					    BPC_DEF_TRANSMITINTERVAL);
	bpc->bpc_detectmultiplier = mult;
	bpc->bpc_has_detectmultiplier = value_set(stated, flags, BFD_REG_SET_DETECT_MULT, mult,
						  BPC_DEF_DETECTMULTIPLIER);
	if (!values_in_range(bpc, stated))
		return PTM_MSG_RANGE;

	bpc->bpc_mhop = mhop;
	bpc->bpc_cbit = cbit;

	/* the hops a multi hop session may take: its minimum TTL */
	if (ttl == 0) {
		bpc->bpc_minimum_ttl = BFD_DEF_MHOP_TTL;
		bpc->bpc_has_minimum_ttl = false;
	} else {
		bpc->bpc_minimum_ttl = (BFD_TTL_VAL + 1) - ttl;
		bpc->bpc_has_minimum_ttl = true;
	}

	return PTM_MSG_OK;
}

const char *ptm_msg_result_str(enum ptm_msg_result result)
{
	switch (result) {
	case PTM_MSG_OK:
		return "ok";
	case PTM_MSG_TRUNCATED:
		return "the message ends early";
	case PTM_MSG_FAMILY:
		return "an address of no known family";
	case PTM_MSG_FAMILY_MIXED:
		return "peer family doesn't match local type";
	case PTM_MSG_IFNAME_LONG:
		return "interface name is too big";
	case PTM_MSG_PROFILE_LONG:
		return "profile name is too big";
	case PTM_MSG_RANGE:
		return "a set value outside bfdd's range";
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
