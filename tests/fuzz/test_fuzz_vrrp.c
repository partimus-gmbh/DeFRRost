// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Fuzzing harness: the VRRPv2 and VRRPv3 datagram parser.
 *
 * Input: one octet of options, then the datagram as the raw socket gives
 * it, with the IPv4 header in front for IPv4 and without one for IPv6.
 *
 * What the kernel guarantees holds here too: an IPv4 header is complete,
 * and its length field is not smaller than 20 octets and not larger than
 * the datagram. The harness puts the total length, the TTL and the VRRP
 * checksum in place unless an option keeps those of the input: a fuzzer
 * does not find a checksum by trying.
 */
#include <zebra.h>

#include <netinet/ip.h>

#include "checksum.h"
#include "ipaddr.h"
#include "memory.h"

#include "vrrpd/vrrp.h"
#include "vrrpd/vrrp_packet.h"

#include "tests/fuzz/fuzz.h"

DEFINE_MGROUP(VRRPD, "vrrpd");

#define OPT_IPV6	  0x01
#define OPT_VERSION_3	  0x02
#define OPT_IPV4_PH	  0x04 /* the checksum covers the IPv4 pseudo header */
#define OPT_NO_ADDRS	  0x08 /* the virtual router has no address */
#define OPT_KEEP_IP	  0x10 /* the total length and the TTL of the input */
#define OPT_KEEP_CHECKSUM 0x20
#define OPT_NO_HOPLIMIT	  0x40 /* the kernel gave no Hop Limit */

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
	fuzz_init();
	return 0;
}

static void checksum_set(uint8_t *data, size_t size, uint8_t options, const struct ipaddr *src)
{
	struct vrrp_hdr *hdr = (struct vrrp_hdr *)data;

	if (size < sizeof(*hdr))
		return;

	hdr->chksum = 0;
	if (CHECK_FLAG(options, OPT_IPV6)) {
		struct ipv6_ph ph = {
			.src = src->ipaddr_v6,
			.ulpl = htonl(size),
			.next_hdr = IPPROTO_VRRP,
		};

		inet_pton(AF_INET6, VRRP_MCASTV6_GROUP_STR, &ph.dst);
		hdr->chksum = in_cksum_with_ph6(&ph, data, size);
	} else if (hdr->vertype >> 4 == 3 && CHECK_FLAG(options, OPT_IPV4_PH)) {
		struct ipv4_ph ph = {
			.src = src->ipaddr_v4,
			.proto = IPPROTO_VRRP,
			.len = htons(size),
		};

		inet_pton(AF_INET, VRRP_MCASTV4_GROUP_STR, &ph.dst);
		hdr->chksum = in_cksum_with_ph4(&ph, data, size);
	} else {
		hdr->chksum = in_cksum(data, size);
	}
}

static void parse(uint8_t *data, size_t size, uint8_t options)
{
	int family = CHECK_FLAG(options, OPT_IPV6) ? AF_INET6 : AF_INET;
	union {
		struct sockaddr_in v4;
		struct sockaddr_in6 v6;
	} from = {};
	union {
		struct cmsghdr align;
		uint8_t buf[CMSG_SPACE(sizeof(int))];
	} control = {};
	struct iovec iov = { .iov_base = data, .iov_len = size };
	struct msghdr m = { .msg_name = &from, .msg_iov = &iov, .msg_iovlen = 1 };
	struct ipaddr src = {}, sender = {};
	struct vrrp_pkt *pkt = NULL;
	char errmsg[1024], text[256];
	size_t header = 0;
	ssize_t length;

	if (family == AF_INET6) {
		inet_pton(AF_INET6, "fe80::200:5eff:fe00:5301", &from.v6.sin6_addr);
		ipaddr_set_v6(&sender, &from.v6.sin6_addr);
		m.msg_namelen = sizeof(from.v6);
		if (!CHECK_FLAG(options, OPT_NO_HOPLIMIT)) {
			struct cmsghdr *c;
			int hoplimit = 255;

			m.msg_control = control.buf;
			m.msg_controllen = sizeof(control.buf);
			c = CMSG_FIRSTHDR(&m);
			c->cmsg_level = IPPROTO_IPV6;
			c->cmsg_type = IPV6_HOPLIMIT;
			c->cmsg_len = CMSG_LEN(sizeof(hoplimit));
			memcpy(CMSG_DATA(c), &hoplimit, sizeof(hoplimit));
		}
	} else {
		struct ip *ip = (struct ip *)data;

		if (size < sizeof(*ip))
			return;
		header = ip->ip_hl << 2;
		if (header < sizeof(*ip) || header > size)
			return;
		if (!CHECK_FLAG(options, OPT_KEEP_IP)) {
			ip->ip_len = htons(size);
			ip->ip_ttl = 255;
		}
		inet_pton(AF_INET, "192.0.2.1", &from.v4.sin_addr);
		ipaddr_set_v4(&sender, from.v4.sin_addr);
		m.msg_namelen = sizeof(from.v4);
	}

	if (!CHECK_FLAG(options, OPT_KEEP_CHECKSUM))
		checksum_set(data + header, size - header, options, &sender);

	length = vrrp_pkt_parse_datagram(family, CHECK_FLAG(options, OPT_VERSION_3) ? 3 : 2,
					 !!CHECK_FLAG(options, OPT_IPV4_PH),
					 !!CHECK_FLAG(options, OPT_NO_ADDRS), &m, size, &src, &pkt,
					 errmsg, sizeof(errmsg));
	if (length < 0)
		return;

	/* what a receiver relies on: the datagram holds the header and every address */
	if ((uint8_t *)pkt != data + header || (size_t)length != size - header)
		abort();
	if (sizeof(struct vrrp_hdr) + pkt->hdr.naddr * (family == AF_INET ? 4 : 16) >
	    (size_t)length)
		abort();
	vrrp_pkt_adver_dump(text, sizeof(text), pkt);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	uint8_t *datagram;
	uint8_t options;

	if (size < 2 || size > IP_MAXPACKET)
		return 0;

	options = data[0];
	size--;
	datagram = malloc(size);
	memcpy(datagram, data + 1, size);

	fuzz_mem_mark();
	parse(datagram, size, options);
	fuzz_mem_check();

	free(datagram);
	return 0;
}
