// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The FEC TLV of a Label Mapping as a neighbor sends it (RFC 5036, section
 * 3.4.1): recv_labelmessage() of ldpd/labelmapping.c on messages of one
 * Prefix FEC Element and a Generic Label. A message is in an allocation of
 * its size, so a read behind it is an error of AddressSanitizer. What the
 * code calls out to has a stand-in here that records it.
 */

#include <zebra.h>

#include "ldpd/ldpd.h"
#include "ldpd/ldpe.h"
#include "ldpd/lde.h"
#include "ldpd/log.h"
#include "ldpd/ldp_debug.h"

struct ldp_debug ldp_debug;
const char *log_procname = "test";

static int failed;

/* What one message led to. */
static struct {
	unsigned int shutdowns;
	uint32_t shutdown_code;
	unsigned int notifications;
	unsigned int mappings;
	struct map map;
} seen;

void session_shutdown(struct nbr *nbr, uint32_t status_code, uint32_t msg_id, uint32_t msg_type)
{
	seen.shutdowns++;
	seen.shutdown_code = status_code;
}

void send_notification(struct tcp_conn *tcp, uint32_t status_code, uint32_t msg_id,
		       uint16_t msg_type)
{
	seen.notifications++;
}

void send_notification_rtlvs(struct nbr *nbr, uint32_t status_code, uint32_t msg_id,
			     uint16_t msg_type, uint16_t tlv_type, uint16_t tlv_len, char *tlv_data)
{
	seen.notifications++;
}

int ldpe_imsg_compose_lde(int type, uint32_t peerid, pid_t pid, void *data, uint16_t datalen)
{
	assert(type == IMSG_LABEL_MAPPING && datalen == sizeof(seen.map));
	seen.mappings++;
	memcpy(&seen.map, data, sizeof(seen.map));
	return 0;
}

void mapping_list_add(struct mapping_head *mh, struct map *map)
{
	struct mapping_entry *me = calloc(1, sizeof(*me));

	assert(me);
	me->map = *map;
	TAILQ_INSERT_TAIL(mh, me, entry);
}

void mapping_list_clr(struct mapping_head *mh)
{
	struct mapping_entry *me;

	while ((me = TAILQ_FIRST(mh)) != NULL) {
		TAILQ_REMOVE(mh, me, entry);
		free(me);
	}
}

/* The sending half of the file is not run. */
struct ibuf *ibuf_open(size_t size)
{
	abort();
}

int ibuf_add(struct ibuf *buf, const void *data, size_t len)
{
	abort();
}

void *ibuf_seek(struct ibuf *buf, size_t pos, size_t len)
{
	abort();
}

void ibuf_free(struct ibuf *buf)
{
	abort();
}

void evbuf_enqueue(struct evbuf *eb, struct ibuf *buf)
{
	abort();
}

int gen_ldp_hdr(struct ibuf *buf, uint16_t size)
{
	abort();
}

int gen_msg_hdr(struct ibuf *buf, uint16_t type, uint16_t size)
{
	abort();
}

int gen_status_tlv(struct ibuf *buf, uint32_t status_code, uint32_t msg_id, uint16_t msg_type)
{
	abort();
}

int nbr_fsm(struct nbr *nbr, enum nbr_event event)
{
	abort();
}

static size_t put16(uint8_t *to, uint16_t value)
{
	value = htons(value);
	memcpy(to, &value, sizeof(value));
	return sizeof(value);
}

/*
 * A Label Mapping with the prefix element of family, prefixlen and noctets
 * octets of octets, then label 100. Returns what recv_labelmessage() does.
 */
static int receive(uint16_t family, uint8_t prefixlen, const uint8_t *octets, size_t noctets)
{
	struct nbr nbr = { .v4_enabled = 1, .v6_enabled = 1 };
	size_t len = LDP_MSG_SIZE + TLV_HDR_SIZE + FEC_ELM_PREFIX_MIN_LEN + noctets +
		     TLV_HDR_SIZE + LABEL_TLV_LEN;
	uint8_t *msg = calloc(1, len), *at = msg;
	int ret;

	assert(msg);
	at += put16(at, MSG_TYPE_LABELMAPPING);
	at += put16(at, len - 4);
	at += put16(at, 0);
	at += put16(at, 1);
	at += put16(at, TLV_TYPE_FEC);
	at += put16(at, FEC_ELM_PREFIX_MIN_LEN + noctets);
	*at++ = MAP_TYPE_PREFIX;
	at += put16(at, family);
	*at++ = prefixlen;
	memcpy(at, octets, noctets);
	at += noctets;
	at += put16(at, TLV_TYPE_GENERICLABEL);
	at += put16(at, LABEL_TLV_LEN);
	at += put16(at, 0);
	at += put16(at, 100);
	assert(at == msg + len);

	memset(&seen, 0, sizeof(seen));
	ret = recv_labelmessage(&nbr, (char *)msg, len, MSG_TYPE_LABELMAPPING);
	free(msg);
	return ret;
}

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* The label of text/prefixlen arrives, with the prefix masked to that length. */
static void taken(const char *name, int af, const char *text, uint8_t prefixlen, const char *masked)
{
	uint8_t octets[16];
	union ldpd_addr want = {};

	if (inet_pton(af, text, octets) != 1 || inet_pton(af, masked, &want) != 1)
		abort();
	check(name, receive(af == AF_INET ? AF_IPV4 : AF_IPV6, prefixlen, octets,
			    PREFIX_SIZE(prefixlen)) == 0 &&
			    !seen.shutdowns && !seen.notifications && seen.mappings == 1 &&
			    seen.map.label == 100 && seen.map.fec.prefix.af == af &&
			    seen.map.fec.prefix.prefixlen == prefixlen &&
			    !memcmp(&seen.map.fec.prefix.prefix, &want, sizeof(want)));
}

/* A prefix length of noctets octets is refused with code, nothing is learned. */
static void refused(const char *name, uint16_t family, uint8_t prefixlen, size_t noctets,
		    uint8_t last, uint32_t code)
{
	uint8_t octets[32];

	memset(octets, 0xff, sizeof(octets));
	octets[noctets - 1] = last;
	check(name, receive(family, prefixlen, octets, noctets) == -1 && seen.shutdowns == 1 &&
			    seen.shutdown_code == code && !seen.mappings && !seen.notifications);
}

int main(void)
{
	setvbuf(stdout, NULL, _IONBF, 0);

	taken("IPv4 /0", AF_INET, "0.0.0.0", 0, "0.0.0.0");
	taken("IPv4 /23", AF_INET, "10.9.9.7", 23, "10.9.8.0");
	taken("IPv4 /32", AF_INET, "10.9.8.7", 32, "10.9.8.7");
	taken("IPv6 /0", AF_INET6, "::", 0, "::");
	taken("IPv6 /33", AF_INET6, "2001:db8:ffff::", 33, "2001:db8:8000::");
	taken("IPv6 /128", AF_INET6, "2001:db8::1", 128, "2001:db8::1");
	refused("IPv4 /32 in three octets", AF_IPV4, 32, 3, 0xff, S_BAD_TLV_LEN);
	refused("IPv6 /128 in 15 octets", AF_IPV6, 128, 15, 0xff, S_BAD_TLV_LEN);
	refused("IPv4 /33", AF_IPV4, 33, 5, 0xff, S_BAD_TLV_VAL);
	refused("IPv4 /128", AF_IPV4, 128, 16, 0xff, S_BAD_TLV_VAL);
	refused("IPv4 /129", AF_IPV4, 129, 17, 0xff, S_BAD_TLV_VAL);
	refused("IPv6 /129", AF_IPV6, 129, 17, 0x80, S_BAD_TLV_VAL);
	/* the 17th octet lies where the length is stored: one octet more than there is */
	refused("IPv6 /136 that names itself /144", AF_IPV6, 136, 17, 144, S_BAD_TLV_VAL);
	refused("IPv6 /255", AF_IPV6, 255, 32, 0xff, S_BAD_TLV_VAL);
	return failed;
}
