// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What a client's registration of a BFD session sets (ptm_msg_decode(),
 * ptm_msg_layer()), the whole space:
 *
 * - each of the values a profile can also set (detect multiplier, receive
 *   interval, transmit interval) unset, set to bfdd's default and set to
 *   another value, in a message without presence flags and in one with
 *   them, against two backgrounds (the other values unset, the other
 *   values set), so that one value never moves another;
 * - with the flags, a value whose flag is clear is unset whatever value
 *   the message carries;
 * - every message cut short, bytes after its end, a trailer of another
 *   version or with flags it does not define, names too long for bfdd,
 *   addresses of no or of mixed families, set values outside bfdd's
 *   ranges;
 * - lib's encoder against the decoder, without and with the flags.
 *
 * The bytes are written here from the format, not by lib: a message
 * without flags ends after the profile name, a message with flags carries
 * a trailer there: the version 1, then one byte of flags.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "printfrr.h"
#include "stream.h"

#include "lib/bfd.h"
#include "bfdd/ptm_msg.h"

/* The trailer as the format states it. */
#define TRAILER_V1	   1
#define FLAG_DETECT_MULT   0x01
#define FLAG_RECV_INTERVAL 0x02
#define FLAG_TX_INTERVAL   0x04

/* A registration to write: the fields of the message. */
struct spec {
	uint32_t pid;
	uint16_t family;
	uint8_t peer[16];
	uint16_t local_family;
	uint8_t local[16];
	uint32_t rx, tx;
	uint8_t mult;
	uint8_t mhop;
	uint8_t hops;
	uint8_t ifnamelen;
	char ifname[256];
	uint8_t cbit;
	uint8_t profilelen;
	char profile[256];
	/* the bytes after the profile name */
	size_t extra_len;
	uint8_t extra[8];
};

static int failures;

static void report(const char *name, bool bad)
{
	printf("%s: %s\n", name, bad ? "failed" : "OK");
	if (bad)
		failures++;
}

static size_t addr_len(uint16_t family)
{
	return family == AF_INET ? 4 : 16;
}

/* An IPv4 single hop registration of 192.0.2.2 from 192.0.2.1 on eth0. */
static void spec_base(struct spec *m)
{
	memset(m, 0, sizeof(*m));
	m->pid = 4242;
	m->family = AF_INET;
	m->peer[0] = 192, m->peer[2] = 2, m->peer[3] = 2;
	m->local_family = AF_INET;
	m->local[0] = 192, m->local[2] = 2, m->local[3] = 1;
	m->rx = BPC_DEF_RECEIVEINTERVAL;
	m->tx = BPC_DEF_TRANSMITINTERVAL;
	m->mult = BPC_DEF_DETECTMULTIPLIER;
	m->hops = 1;
	m->ifnamelen = 4;
	memcpy(m->ifname, "eth0", 4);
	m->profilelen = 4;
	memcpy(m->profile, "fast", 4);
}

static void spec_flags(struct spec *m, uint8_t flags)
{
	m->extra_len = 2;
	m->extra[0] = TRAILER_V1;
	m->extra[1] = flags;
}

/* The message of m, its first len bytes (all: SIZE_MAX), in a new stream. */
static struct stream *spec_write(const struct spec *m, size_t len)
{
	struct stream *full = stream_new(4096);
	struct stream *s;
	size_t n;

	stream_putl(full, m->pid);
	stream_putw(full, m->family);
	stream_put(full, m->peer,
		   m->family == AF_INET || m->family == AF_INET6 ? addr_len(m->family) : 0);
	stream_putl(full, m->rx);
	stream_putl(full, m->tx);
	stream_putc(full, m->mult);
	stream_putc(full, m->mhop);
	stream_putw(full, m->local_family);
	stream_put(full, m->local, addr_len(m->local_family));
	stream_putc(full, m->hops);
	stream_putc(full, m->ifnamelen);
	stream_put(full, m->ifname, m->ifnamelen);
	stream_putc(full, m->cbit);
	stream_putc(full, m->profilelen);
	stream_put(full, m->profile, m->profilelen);
	stream_put(full, m->extra, m->extra_len);

	n = MIN(len, stream_get_endp(full));
	s = stream_new(4096);
	stream_put(s, STREAM_DATA(full), n);
	stream_free(full);
	return s;
}

static size_t spec_size(const struct spec *m)
{
	struct stream *s = spec_write(m, SIZE_MAX);
	size_t n = stream_get_endp(s);

	stream_free(s);
	return n;
}

static enum ptm_msg_result decode(const struct spec *m, size_t len, uint32_t *pid,
				  struct bfd_peer_cfg *bpc)
{
	struct stream *s = spec_write(m, len);
	enum ptm_msg_result r = ptm_msg_decode(s, pid, bpc);

	stream_free(s);
	return r;
}

/* The decoded layer of m, false where it is refused. */
static bool layer_of(const struct spec *m, struct bfd_layer *l)
{
	struct bfd_peer_cfg bpc;
	uint32_t pid;

	if (decode(m, SIZE_MAX, &pid, &bpc) != PTM_MSG_OK)
		return false;
	ptm_msg_layer(&bpc, l);
	return true;
}

/*
 * The values: each with its flag, its setting in the layer, bfdd's default,
 * another value, and where it is written.
 */
enum value { V_MULT, V_RX, V_TX, V_COUNT };

static const char *const value_names[V_COUNT] = {
	[V_MULT] = "detect-multiplier",
	[V_RX] = "receive-interval",
	[V_TX] = "transmit-interval",
};
static const uint8_t value_flags[V_COUNT] = {
	[V_MULT] = FLAG_DETECT_MULT,
	[V_RX] = FLAG_RECV_INTERVAL,
	[V_TX] = FLAG_TX_INTERVAL,
};
static const enum bfd_setting value_settings[V_COUNT] = {
	[V_MULT] = BFD_SET_DETECT_MULT,
	[V_RX] = BFD_SET_MIN_RX,
	[V_TX] = BFD_SET_MIN_TX,
};
static const uint32_t value_defaults[V_COUNT] = {
	[V_MULT] = BPC_DEF_DETECTMULTIPLIER,
	[V_RX] = BPC_DEF_RECEIVEINTERVAL,
	[V_TX] = BPC_DEF_TRANSMITINTERVAL,
};
/* the other values: a different one per value, the background's another */
static const uint32_t value_others[V_COUNT] = { [V_MULT] = 7, [V_RX] = 700, [V_TX] = 900 };
static const uint32_t value_background[V_COUNT] = { [V_MULT] = 5, [V_RX] = 500, [V_TX] = 600 };

static void spec_value(struct spec *m, enum value v, uint32_t value)
{
	switch (v) {
	case V_MULT:
		m->mult = value;
		break;
	case V_RX:
		m->rx = value;
		break;
	case V_TX:
		m->tx = value;
		break;
	case V_COUNT:
		break;
	}
}

/* The layer's value of v in the message's unit (milliseconds for intervals). */
static uint32_t layer_value(const struct bfd_layer *l, enum value v)
{
	switch (v) {
	case V_MULT:
		return l->detect_mult;
	case V_RX:
		return l->min_rx / 1000;
	case V_TX:
		return l->min_tx / 1000;
	case V_COUNT:
		break;
	}
	return 0;
}

/* A cell: what the client sends for the value. */
enum cell {
	/* the default, without a flag: how a client says unset */
	C_UNSET,
	/* with flags: a value other than the default, its flag clear */
	C_UNSET_OTHER,
	/* the default, as set */
	C_DEFAULT,
	/* another value, as set */
	C_OTHER,
	C_COUNT,
};

static const char *const cell_names[C_COUNT] = {
	[C_UNSET] = "unset",
	[C_UNSET_OTHER] = "unset carrying another value",
	[C_DEFAULT] = "set to the default",
	[C_OTHER] = "set to another value",
};

/*
 * One value in one cell, against one background (the other values unset,
 * or set to their background value): whether the layer has each value as
 * the table says. The table: with flags, set is the flag. Without, a value
 * other than the default is set, so set to the default reads as unset and
 * C_UNSET_OTHER does not exist.
 */
static bool cell_bad(enum value v, enum cell c, bool flags, bool background, const char *name)
{
	struct spec m;
	struct bfd_layer l;
	uint8_t set_flags = 0;
	bool bad = false;

	spec_base(&m);
	for (enum value o = 0; o < V_COUNT; o++) {
		if (o == v || !background)
			continue;
		spec_value(&m, o, value_background[o]);
		set_flags |= value_flags[o];
	}
	switch (c) {
	case C_UNSET:
		spec_value(&m, v, value_defaults[v]);
		break;
	case C_UNSET_OTHER:
		spec_value(&m, v, value_others[v]);
		break;
	case C_DEFAULT:
		spec_value(&m, v, value_defaults[v]);
		set_flags |= value_flags[v];
		break;
	case C_OTHER:
		spec_value(&m, v, value_others[v]);
		set_flags |= value_flags[v];
		break;
	case C_COUNT:
		break;
	}
	if (flags)
		spec_flags(&m, set_flags);

	if (!layer_of(&m, &l)) {
		printf("%s: refused\n", name);
		return true;
	}
	for (enum value o = 0; o < V_COUNT; o++) {
		bool want_set;
		uint32_t want = 0;
		bool got_set = l.set & BFD_SET_BIT(value_settings[o]);

		if (o != v) {
			want_set = background;
			want = value_background[o];
		} else if (flags) {
			want_set = c == C_DEFAULT || c == C_OTHER;
			want = c == C_DEFAULT ? value_defaults[v] : value_others[v];
		} else {
			want_set = c == C_OTHER;
			want = value_others[v];
		}
		if (got_set != want_set || (want_set && layer_value(&l, o) != want)) {
			printf("%s, background %s: %s %s %u, want %s %u\n", name,
			       background ? "set" : "unset", value_names[o],
			       got_set ? "set" : "unset", layer_value(&l, o),
			       want_set ? "set" : "unset", want);
			bad = true;
		}
	}
	return bad;
}

static void values(void)
{
	char name[160];

	for (int flags = 0; flags <= 1; flags++)
		for (enum value v = 0; v < V_COUNT; v++)
			for (enum cell c = 0; c < C_COUNT; c++) {
				if (c == C_UNSET_OTHER && !flags)
					continue;
				snprintfrr(name, sizeof(name), "%s %s, %s flags", value_names[v],
					   cell_names[c], flags ? "with" : "without");
				report(name, cell_bad(v, c, flags, false, name) |
						     cell_bad(v, c, flags, true, name));
			}
}

/*
 * Every message m cut short is refused as truncated, but at the length ok
 * (SIZE_MAX: none), which is read. Then m whole is read.
 */
/* Every part of m shorter than ok is refused as truncated, the longer ones are read. */
static bool prefixes_bad(const struct spec *m, size_t ok, const char *name)
{
	size_t size = spec_size(m);
	struct bfd_peer_cfg bpc;
	uint32_t pid;
	bool bad = false;

	for (size_t len = 0; len < size; len++) {
		enum ptm_msg_result want = len >= ok ? PTM_MSG_OK : PTM_MSG_TRUNCATED;
		enum ptm_msg_result got = decode(m, len, &pid, &bpc);

		if (got != want) {
			printf("%s: the first %zu of %zu bytes: %s, want %s\n", name, len, size,
			       ptm_msg_result_str(got), ptm_msg_result_str(want));
			bad = true;
		}
	}
	if (decode(m, SIZE_MAX, &pid, &bpc) != PTM_MSG_OK) {
		printf("%s: the whole message refused\n", name);
		bad = true;
	}
	return bad;
}

static void truncated(void)
{
	struct spec m;
	size_t classic;
	const char *name;

	name = "every part of a message without flags is refused";
	spec_base(&m);
	report(name, prefixes_bad(&m, SIZE_MAX, name));

	name = "every part of an IPv6 multi hop message without names is refused";
	spec_base(&m);
	m.family = m.local_family = AF_INET6;
	m.mhop = 1;
	m.hops = 2;
	m.ifnamelen = m.profilelen = 0;
	report(name, prefixes_bad(&m, SIZE_MAX, name));

	/*
	 * the part that ends at the profile name is a message without flags,
	 * a part of the trailer is read as a reader without flags reads it
	 */
	name = "every part of a message with flags is refused up to the profile name";
	spec_base(&m);
	classic = spec_size(&m);
	spec_flags(&m, FLAG_DETECT_MULT);
	report(name, prefixes_bad(&m, classic, name));
}

/* m is refused, for a reason other than a truncation. */
static bool refused_bad(const struct spec *m, const char *name)
{
	struct bfd_peer_cfg bpc;
	uint32_t pid;
	enum ptm_msg_result got = decode(m, SIZE_MAX, &pid, &bpc);

	if (got != PTM_MSG_OK && got != PTM_MSG_TRUNCATED) {
		printf("%s: %s\n", name, ptm_msg_result_str(got));
		return false;
	}
	printf("%s: %s, want refused\n", name, ptm_msg_result_str(got));
	return true;
}

/*
 * m, whose bytes after the profile name are no trailer bfdd knows, is read
 * as a reader without flags reads it: a value at bfdd's default is unset,
 * another one set, the flags do not count.
 */
static bool old_rule_bad(struct spec *m, const char *name)
{
	struct bfd_layer l;
	bool bad = false;

	/* the flags state the multiplier set, it holds the default */
	m->mult = BPC_DEF_DETECTMULTIPLIER;
	m->rx = 5;
	if (!layer_of(m, &l)) {
		printf("%s: refused\n", name);
		return true;
	}
	if (l.set & BFD_SET_BIT(BFD_SET_DETECT_MULT)) {
		printf("%s: the multiplier at its default read as set\n", name);
		bad = true;
	}
	if (!(l.set & BFD_SET_BIT(BFD_SET_MIN_RX)) || l.min_rx != 5000) {
		printf("%s: receive interval 5 ms not read as set\n", name);
		bad = true;
	}
	return bad;
}

static void trailers(void)
{
	struct spec m;
	const char *name;

	name = "a trailer of another version is read without flags";
	spec_base(&m);
	spec_flags(&m, FLAG_DETECT_MULT);
	m.extra[0] = TRAILER_V1 + 1;
	report(name, old_rule_bad(&m, name));

	name = "a trailer with a flag it does not define is read without flags";
	spec_base(&m);
	spec_flags(&m, FLAG_DETECT_MULT | 0x08);
	report(name, old_rule_bad(&m, name));

	name = "a trailer with a byte after it is read without flags";
	spec_base(&m);
	spec_flags(&m, FLAG_DETECT_MULT);
	m.extra[m.extra_len++] = 0;
	report(name, old_rule_bad(&m, name));

	name = "the version byte alone is read without flags";
	spec_base(&m);
	spec_flags(&m, FLAG_DETECT_MULT);
	m.extra_len = 1;
	report(name, old_rule_bad(&m, name));
}

static void names(void)
{
	struct spec m;
	struct bfd_peer_cfg bpc;
	uint32_t pid;
	const char *name;
	bool bad;

	/* the kernel's interface names: at most IFNAMSIZ - 1 bytes */
	name = "an interface name of 15 bytes is read";
	spec_base(&m);
	m.ifnamelen = 15;
	memset(m.ifname, 'i', 15);
	bad = decode(&m, SIZE_MAX, &pid, &bpc) != PTM_MSG_OK || strlen(bpc.bpc_localif) != 15 ||
	      !bpc.bpc_has_localif;
	report(name, bad);

	name = "an interface name of 16 bytes is refused";
	m.ifnamelen = 16;
	memset(m.ifname, 'i', 16);
	report(name, refused_bad(&m, name));

	name = "a profile name of 63 bytes is read";
	spec_base(&m);
	m.profilelen = 63;
	memset(m.profile, 'p', 63);
	bad = decode(&m, SIZE_MAX, &pid, &bpc) != PTM_MSG_OK || strlen(bpc.bpc_profile) != 63 ||
	      !bpc.bpc_has_profile;
	report(name, bad);

	name = "no profile name is no profile";
	spec_base(&m);
	m.profilelen = 0;
	bad = decode(&m, SIZE_MAX, &pid, &bpc) != PTM_MSG_OK || bpc.bpc_has_profile;
	report(name, bad);
}

/* After every other case: on a decoder that writes past its buffer it stops the program. */
static void long_profile(void)
{
	struct spec m;
	const char *name;

	for (unsigned int len = 64; len <= 255; len += 191) {
		char text[64];

		snprintfrr(text, sizeof(text), "a profile name of %u bytes is refused", len);
		name = text;
		spec_base(&m);
		m.profilelen = len;
		memset(m.profile, 'p', len);
		report(name, refused_bad(&m, name));
	}
}

static void addresses(void)
{
	struct spec m;
	const char *name;

	name = "a local address of the other family is refused";
	spec_base(&m);
	m.local_family = AF_INET6;
	report(name, refused_bad(&m, name));

	name = "a peer address of no known family is refused";
	spec_base(&m);
	m.family = 99;
	report(name, refused_bad(&m, name));

	name = "a local address of no known family is refused";
	spec_base(&m);
	m.local_family = 0;
	report(name, refused_bad(&m, name));
}

/* m with v at value: refused as out of range (want_refused) or read. */
static bool range_bad(enum value v, uint32_t value, bool flags, bool want_refused, const char *name)
{
	struct spec m;
	struct bfd_peer_cfg bpc;
	uint32_t pid;
	enum ptm_msg_result got;

	spec_base(&m);
	spec_value(&m, v, value);
	if (flags)
		spec_flags(&m, value_flags[v]);
	got = decode(&m, SIZE_MAX, &pid, &bpc);
	if (want_refused ? got != PTM_MSG_OK && got != PTM_MSG_TRUNCATED : got == PTM_MSG_OK)
		return false;
	printf("%s: %s %u %s flags: %s\n", name, value_names[v], value, flags ? "with" : "without",
	       ptm_msg_result_str(got));
	return true;
}

struct range_case {
	enum value v;
	uint32_t value;
	bool refused;
};

static void value_ranges(void)
{
	/* with flags, frr-bfd's ranges: detect multiplier 1..255, intervals 10..4294967 ms */
	static const struct range_case with_flags[] = {
		{ V_MULT, 0, true },	  { V_MULT, 1, false },	   { V_MULT, 255, false },
		{ V_RX, 9, true },	  { V_RX, 10, false },	   { V_RX, 4294967, false },
		{ V_RX, 4294968, true },  { V_TX, 9, true },	   { V_TX, 10, false },
		{ V_TX, 4294967, false }, { V_TX, 4294968, true },
	};
	/*
	 * Without flags, what a classic client sends (pimd: intervals from
	 * 1 ms). Refused only what no session can run: a multiplier of 0
	 * (RFC 5880 section 6.8.6), a transmit interval of 0 (reserved,
	 * section 4.1), an interval past the microseconds of 32 bits.
	 */
	static const struct range_case without_flags[] = {
		{ V_MULT, 0, true },	  { V_MULT, 1, false },	   { V_MULT, 255, false },
		{ V_RX, 0, false },	  { V_RX, 1, false },	   { V_RX, 9, false },
		{ V_RX, 4294967, false }, { V_RX, 4294968, true }, { V_TX, 0, true },
		{ V_TX, 1, false },	  { V_TX, 9, false },	   { V_TX, 4294967, false },
		{ V_TX, 4294968, true },
	};
	const char *name = "a set value outside bfdd's ranges is refused";
	bool bad = false;

	for (size_t i = 0; i < array_size(with_flags); i++)
		bad |= range_bad(with_flags[i].v, with_flags[i].value, true, with_flags[i].refused,
				 name);
	report(name, bad);

	name = "a message without flags is refused only for a value no session runs";
	bad = false;
	for (size_t i = 0; i < array_size(without_flags); i++)
		bad |= range_bad(without_flags[i].v, without_flags[i].value, false,
				 without_flags[i].refused, name);
	report(name, bad);

	/* a value whose flag is clear is not read: whatever it holds */
	name = "an unset value outside bfdd's ranges is read as unset";
	bad = false;
	for (enum value v = 0; v < V_COUNT; v++) {
		struct spec m;
		struct bfd_layer l;

		spec_base(&m);
		spec_value(&m, v, 0);
		spec_flags(&m, 0);
		if (!layer_of(&m, &l) || (l.set & BFD_SET_BIT(value_settings[v]))) {
			printf("%s: %s 0 without its flag\n", name, value_names[v]);
			bad = true;
		}
	}
	report(name, bad);
}

static void minimum_ttl(void)
{
	struct spec m;
	struct bfd_layer l;
	bool bad;

	spec_base(&m);
	m.mhop = 1;
	m.hops = 0;
	bad = !layer_of(&m, &l) || (l.set & BFD_SET_BIT(BFD_SET_MIN_TTL));
	m.hops = 2;
	bad |= !layer_of(&m, &l) || !(l.set & BFD_SET_BIT(BFD_SET_MIN_TTL)) || l.min_ttl != 254;
	report("hops: 0 leave the minimum TTL unset, 2 set it to 254", bad);
}

/* What lib writes for args, read back: the fields and the layer as written. */
static void encoder(void)
{
	struct bfd_session_arg args = {};
	struct bfd_peer_cfg bpc;
	struct bfd_layer l;
	struct stream *s = stream_new(4096);
	uint32_t pid;
	bool bad;

	args.command = ZEBRA_BFD_DEST_REGISTER;
	args.family = AF_INET6;
	inet_pton(AF_INET6, "2001:db8::2", &args.dst);
	inet_pton(AF_INET6, "2001:db8::1", &args.src);
	args.ifnamelen = strlen("eth1");
	strlcpy(args.ifname, "eth1", sizeof(args.ifname));
	args.profilelen = strlen("slow");
	strlcpy(args.profile, "slow", sizeof(args.profile));
	args.hops = 1;
	args.cbit = 1;
	args.detection_multiplier = 4;
	args.min_rx = BFD_DEF_MIN_RX;
	args.min_tx = 1200;

	bfd_session_arg_encode(s, 77, &args);
	bad = ptm_msg_decode(s, &pid, &bpc) != PTM_MSG_OK || pid != 77 ||
	      bpc.bpc_peer.sa_sin6.sin6_family != AF_INET6 ||
	      memcmp(&bpc.bpc_peer.sa_sin6.sin6_addr, &args.dst, 16) ||
	      memcmp(&bpc.bpc_local.sa_sin6.sin6_addr, &args.src, 16) ||
	      strcmp(bpc.bpc_localif, "eth1") || strcmp(bpc.bpc_profile, "slow") ||
	      !bpc.bpc_cbit || bpc.bpc_mhop;
	ptm_msg_layer(&bpc, &l);
	bad |= l.set != (BFD_SET_BIT(BFD_SET_DETECT_MULT) | BFD_SET_BIT(BFD_SET_MIN_TX) |
			 BFD_SET_BIT(BFD_SET_MIN_TTL)) ||
	       l.detect_mult != 4 || l.min_tx != 1200 * 1000;
	report("lib's message without flags reads back", bad);

	/* the default as set, another value as unset */
	args.detection_multiplier = BFD_DEF_DETECT_MULT;
	args.min_rx = 900;
	args.min_tx = BFD_DEF_MIN_TX;
	args.set_stated = true;
	args.set = BFD_REG_SET_DETECT_MULT | BFD_REG_SET_MIN_TX;
	stream_reset(s);
	bfd_session_arg_encode(s, 78, &args);
	bad = ptm_msg_decode(s, &pid, &bpc) != PTM_MSG_OK || pid != 78 ||
	      strcmp(bpc.bpc_profile, "slow");
	ptm_msg_layer(&bpc, &l);
	bad |= l.set != (BFD_SET_BIT(BFD_SET_DETECT_MULT) | BFD_SET_BIT(BFD_SET_MIN_TX) |
			 BFD_SET_BIT(BFD_SET_MIN_TTL)) ||
	       l.detect_mult != BFD_DEF_DETECT_MULT || l.min_tx != BFD_DEF_MIN_TX * 1000;
	report("lib's message with flags reads back", bad);
	stream_free(s);
}

int main(int argc, char **argv)
{
	values();
	truncated();
	trailers();
	names();
	addresses();
	value_ranges();
	minimum_ttl();
	encoder();
	long_profile();
	return failures ? 1 : 0;
}
