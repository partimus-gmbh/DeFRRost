// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Fuzzing harness for the packets bfdd receives: control packets with their
 * authentication section, echo packets, and what an S-BFD reflector and an
 * S-BFD initiator are sent.
 *
 * An input is a configuration byte, a session state byte, and up to
 * MAX_PACKETS packets, each
 *   socket (1)  low three bits: which socket of enum fuzz_socket,
 *               FUZZ_STRANGER: from an address no session has,
 *               FUZZ_REPAIR: checksums and SHA1 digest made right
 *   ttl (1)
 *   length (2, network byte order)
 *   the bytes of the datagram, for the IPv4 echo socket those of the frame
 * The program is linked with recvmsg(), sendto(), sendmsg() and ioctl()
 * wrapped: no socket exists. Every input starts from the same sessions and
 * frees them.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <linux/if_packet.h>
#include <net/ethernet.h>
#include <netinet/ip.h>
#include <netinet/udp.h>
#ifdef CRYPTO_OPENSSL
#include <openssl/evp.h>
#endif

#include "checksum.h"
#include "frrevent.h"
#include "if.h"
#include "keychain.h"
#include "memory.h"
#include "network.h"
#include "vrf.h"

#include "bfdd/bfd.h"

#include "tests/fuzz/fuzz.h"
#include "tests/fuzz/test_fuzz_bfdd_packet.h"

#define MAX_PACKETS 6

/* the daemon's event loop, which its library reads */
struct event_loop *master;

enum fuzz_socket {
	FUZZ_SHOP,
	FUZZ_MHOP,
	FUZZ_SHOP6,
	FUZZ_MHOP6,
	FUZZ_ECHO,
	FUZZ_ECHO6,
	FUZZ_INIT6,
	FUZZ_SOCKETS,
};
#define FUZZ_SOCKET_MASK 0x07
#define FUZZ_STRANGER	 0x08
#define FUZZ_REPAIR	 0x10

/* the bits of the configuration byte above the algorithm of the first key */
#define FUZZ_ALGO_MASK	0x07
#define FUZZ_AUTH	0x08
#define FUZZ_METICULOUS 0x10
#define FUZZ_DEMAND	0x20
#define FUZZ_POLLING	0x40

/* no descriptor of the process: nothing but the wrapped calls sees them */
#define FUZZ_FD_BASE 200

#define FUZZ_IFINDEX   7
#define FUZZ_PASSWORD  "fuzzfuzz"
#define FUZZ_REFLECTOR 100

/* The packet the next recvmsg() gives. */
static struct {
	enum fuzz_socket socket;
	uint8_t ttl;
	bool stranger;
	const uint8_t *data;
	size_t len;
} rx;

static struct vrf *vrf;
static struct interface *ifp;
static struct keychain *keychain;
static struct in_addr local4, peer4, stranger4;
static struct in6_addr local6, peer6, stranger6;

static size_t put_cmsg(struct msghdr *msg, size_t at, int level, int type, const void *data,
		       size_t len)
{
	struct cmsghdr cm = { .cmsg_len = CMSG_LEN(len), .cmsg_level = level, .cmsg_type = type };
	uint8_t *p = (uint8_t *)msg->msg_control + at;

	assert(at + CMSG_SPACE(len) <= msg->msg_controllen);
	memset(p, 0, CMSG_SPACE(len));
	memcpy(p, &cm, sizeof(cm));
	memcpy(p + CMSG_LEN(0), data, len);
	return at + CMSG_SPACE(len);
}

/* What the kernel hands over for rx: source, hop limit, destination, data. */
ssize_t __wrap_recvmsg(int fd, struct msghdr *msg, int flags)
{
	size_t len = MIN(rx.len, msg->msg_iov[0].iov_len);
	int ttl = rx.ttl;
	size_t at = 0;

	memcpy(msg->msg_iov[0].iov_base, rx.data, len);

	if (rx.socket == FUZZ_ECHO) {
		struct sockaddr_ll sll = {
			.sll_family = AF_PACKET,
			.sll_protocol = htons(ETH_P_IP),
			.sll_ifindex = FUZZ_IFINDEX,
		};

		memcpy(msg->msg_name, &sll, sizeof(sll));
		msg->msg_namelen = sizeof(sll);
	} else if (rx.socket == FUZZ_SHOP || rx.socket == FUZZ_MHOP) {
		struct sockaddr_in sin = {
			.sin_family = AF_INET,
			.sin_port = htons(BFD_SRCPORTINIT),
			.sin_addr = rx.stranger ? stranger4 : peer4,
		};
		struct in_pktinfo pi = {
			.ipi_ifindex = FUZZ_IFINDEX,
			.ipi_addr = local4,
			.ipi_spec_dst = local4,
		};

		memcpy(msg->msg_name, &sin, sizeof(sin));
		msg->msg_namelen = sizeof(sin);
		at = put_cmsg(msg, at, IPPROTO_IP, IP_TTL, &ttl, sizeof(ttl));
		at = put_cmsg(msg, at, IPPROTO_IP, IP_PKTINFO, &pi, sizeof(pi));
	} else {
		struct sockaddr_in6 sin6 = {
			.sin6_family = AF_INET6,
			.sin6_port = htons(BFD_SRCPORTINIT),
			.sin6_addr = rx.stranger ? stranger6 : peer6,
		};
		struct in6_pktinfo pi6 = {
			.ipi6_ifindex = FUZZ_IFINDEX,
			.ipi6_addr = local6,
		};

		memcpy(msg->msg_name, &sin6, sizeof(sin6));
		msg->msg_namelen = sizeof(sin6);
		at = put_cmsg(msg, at, IPPROTO_IPV6, IPV6_HOPLIMIT, &ttl, sizeof(ttl));
		at = put_cmsg(msg, at, IPPROTO_IPV6, IPV6_PKTINFO, &pi6, sizeof(pi6));
	}
	msg->msg_controllen = at;
	msg->msg_flags = 0;
	return len;
}

/* what swallow() read, so that no compiler drops the read */
extern uint8_t sent;
uint8_t sent;

/* Reads what is sent, so that a sanitizer sees a length that is too large. */
static ssize_t swallow(const void *buf, size_t len)
{
	const uint8_t *p = buf;

	for (size_t i = 0; i < len; i++)
		sent ^= p[i];
	return len;
}

ssize_t __wrap_sendto(int fd, const void *buf, size_t len, int flags, const struct sockaddr *to,
		      socklen_t tolen)
{
	return swallow(buf, len);
}

ssize_t __wrap_sendmsg(int fd, const struct msghdr *msg, int flags)
{
	ssize_t total = 0;

	for (size_t i = 0; i < msg->msg_iovlen; i++)
		total += swallow(msg->msg_iov[i].iov_base, msg->msg_iov[i].iov_len);
	return total;
}

int __wrap_ioctl(int fd, unsigned long request, ...)
{
	errno = ENXIO;
	return -1;
}

static void add_session(enum bfd_mode_type mode, uint32_t discr, sa_family_t family, bool mhop,
			uint8_t config, uint8_t state)
{
	struct bfd_session *bs = bfd_session_new(mode);

	bs->key.family = family;
	bs->key.mhop = mhop;
	if (family == AF_INET) {
		memcpy(&bs->key.peer, &peer4, sizeof(peer4));
		memcpy(&bs->key.local, &local4, sizeof(local4));
	} else {
		memcpy(&bs->key.peer, &peer6, sizeof(peer6));
		memcpy(&bs->key.local, &local6, sizeof(local6));
		SET_FLAG(bs->flags, BFD_SESS_FLAG_IPV6);
	}
	if (mode == BFD_MODE_TYPE_SBFD_ECHO)
		memcpy(&bs->key.peer, &local6, sizeof(local6));
	if (mode != BFD_MODE_TYPE_BFD) {
		strlcpy(bs->bfd_name, "fuzz", sizeof(bs->bfd_name));
		strlcpy(bs->key.bfdname, "fuzz", sizeof(bs->key.bfdname));
		bs->discrs.remote_discr = FUZZ_REFLECTOR;
	}
	strlcpy(bs->key.vrfname, VRF_DEFAULT_NAME, sizeof(bs->key.vrfname));
	if (mhop)
		SET_FLAG(bs->flags, BFD_SESS_FLAG_MH);
	SET_FLAG(bs->flags, BFD_SESS_FLAG_ECHO_ACTIVE);
	if (CHECK_FLAG(config, FUZZ_DEMAND))
		SET_FLAG(bs->flags, BFD_SESS_FLAG_DEMAND);

	bs->vrf = vrf;
	bs->ses_state = state & 0x03;
	bs->remote_ses_state = (state >> 2) & 0x03;
	bs->polling = !!CHECK_FLAG(config, FUZZ_POLLING);
	if (CHECK_FLAG(config, FUZZ_AUTH)) {
		bs->kc = keychain;
		bs->auth_meticulous = !!CHECK_FLAG(config, FUZZ_METICULOUS);
	}
	bs->discrs.my_discr = discr;
	assert(bfd_key_insert(bs) && bfd_id_insert(bs));
}

/* Makes right what an input can hardly guess. */
static void repair(uint8_t *p, size_t len)
{
	if (rx.socket == FUZZ_ECHO) {
		struct ipv4_ph ph = { .proto = IPPROTO_UDP };
		struct iphdr ip;
		struct udphdr uh;
		uint8_t *l3 = p + sizeof(struct ethhdr);
		uint8_t *l4 = l3 + sizeof(ip);
		uint16_t aligned[(BFD_PACKET_SIZE + 1) / 2];
		size_t ulen;

		if (len < sizeof(struct ethhdr) + sizeof(ip) + sizeof(uh))
			return;
		memcpy(&ip, l3, sizeof(ip));
		ip.check = 0;
		ip.check = in_cksum(&ip, sizeof(ip));
		memcpy(l3, &ip, sizeof(ip));

		memcpy(&uh, l4, sizeof(uh));
		ulen = ntohs(uh.len);
		if (ulen < sizeof(uh) || ulen > len - (l4 - p))
			return;
		uh.check = 0;
		memcpy(l4, &uh, sizeof(uh));
		memcpy(aligned, l4, ulen);
		/* bfdd takes the source for both addresses, as it sends them */
		memcpy(&ph.src, &ip.saddr, sizeof(ph.src));
		memcpy(&ph.dst, &ip.saddr, sizeof(ph.dst));
		ph.len = uh.len;
		uh.check = in_cksum_with_ph4(&ph, aligned, ulen);
		memcpy(l4, &uh, sizeof(uh));
		return;
	}
#ifdef CRYPTO_OPENSSL
	if (len >= BFD_PKT_LEN + 28 && p[3] >= BFD_PKT_LEN + 28 && p[3] <= len) {
		uint8_t *digest = p + BFD_PKT_LEN + 8;
		uint8_t result[EVP_MAX_MD_SIZE];

		memset(digest, 0, 20);
		memcpy(digest, FUZZ_PASSWORD, strlen(FUZZ_PASSWORD));
		EVP_Digest(p, p[3], result, NULL, EVP_sha1(), NULL);
		memcpy(digest, result, 20);
	}
#endif /* CRYPTO_OPENSSL */
}

static void receive(int fd)
{
	struct bfd_vrf_global *bvrf = vrf->info;
	struct event t = { .arg = bvrf };

	t.u.fd = fd;
	bfd_recv_cb(&t);
}

/* bfdd forgets a socket it closes, for example that of the echo packets */
static void open_sockets(void)
{
	struct bfd_vrf_global *bvrf = vrf->info;

	bvrf->bg_shop = FUZZ_FD_BASE + FUZZ_SHOP;
	bvrf->bg_mhop = FUZZ_FD_BASE + FUZZ_MHOP;
	bvrf->bg_shop6 = FUZZ_FD_BASE + FUZZ_SHOP6;
	bvrf->bg_mhop6 = FUZZ_FD_BASE + FUZZ_MHOP6;
	bvrf->bg_echo = FUZZ_FD_BASE + FUZZ_ECHO;
	bvrf->bg_echov6 = FUZZ_FD_BASE + FUZZ_ECHO6;
	bvrf->bg_initv6 = FUZZ_FD_BASE + FUZZ_INIT6;
}

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
	fuzz_init();
	master = event_master_create(NULL);
	TAILQ_INIT(&bglobal.bg_obslist);
	/* the debug lines format what was received */
	bglobal.debug_network = true;
	bglobal.debug_peer_event = true;

	keychain_init();
	bfd_initialize();
	bfd_vrf_init(NULL);
	bfdd_zclient_init(&bglobal.bfdd_privs);

	inet_pton(AF_INET, "192.0.2.1", &local4);
	inet_pton(AF_INET, "192.0.2.2", &peer4);
	inet_pton(AF_INET, "192.0.2.3", &stranger4);
	inet_pton(AF_INET6, "2001:db8::1", &local6);
	inet_pton(AF_INET6, "2001:db8::2", &peer6);
	inet_pton(AF_INET6, "2001:db8::3", &stranger6);

	vrf = vrf_lookup_by_id(VRF_DEFAULT);

	ifp = if_get_by_name("fuzz0", VRF_DEFAULT, VRF_DEFAULT_NAME);
	if_set_index(ifp, FUZZ_IFINDEX);

	/* the event loop keeps freed events, and one read event stays for a socket */
	fuzz_mem_ignore("Thread");
	fuzz_mem_ignore("Thread epoll events");
	fuzz_mem_ignore("Thread stats");

	open_sockets();
	sbfd_reflector_new(FUZZ_REFLECTOR, FUZZ_REFLECTOR);
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	const uint8_t *end = data + size;
	struct bfd_session *bs;
	uint8_t config, state;
	struct key *key;

	if (size < 2)
		return 0;
	config = *data++;
	state = *data++;

	fuzz_mem_mark();

	open_sockets();

	/* a chain that changes its algorithm: the peer may name either key */
	keychain = keychain_get("fuzz");
	key = key_get(keychain, 1);
	key->string = XSTRDUP(MTYPE_KEY, FUZZ_PASSWORD);
	key->hash_algo = config & FUZZ_ALGO_MASK;
	key = key_get(keychain, 2);
	key->string = XSTRDUP(MTYPE_KEY, FUZZ_PASSWORD);
	key->hash_algo = KEYCHAIN_ALGO_HMAC_SHA512;

	add_session(BFD_MODE_TYPE_BFD, 1, AF_INET, false, config, state);
	add_session(BFD_MODE_TYPE_BFD, 2, AF_INET, true, config, state);
	add_session(BFD_MODE_TYPE_BFD, 3, AF_INET6, false, config, state);
	add_session(BFD_MODE_TYPE_BFD, 4, AF_INET6, true, config, state);
	add_session(BFD_MODE_TYPE_SBFD_INIT, 5, AF_INET6, false, config, state);
	add_session(BFD_MODE_TYPE_SBFD_ECHO, 6, AF_INET6, false, config, state);

	for (size_t n = 0; n < MAX_PACKETS && end - data >= 4; n++) {
		uint8_t what = data[0];
		size_t len = MIN((size_t)(data[2] << 8 | data[3]), (size_t)(end - data - 4));
		uint8_t *packet;

		rx.socket = (what & FUZZ_SOCKET_MASK) % FUZZ_SOCKETS;
		rx.stranger = !!CHECK_FLAG(what, FUZZ_STRANGER);
		rx.ttl = data[1];
		data += 4;

		packet = XMALLOC(MTYPE_TMP, len + 1);
		memcpy(packet, data, len);
		data += len;
		if (CHECK_FLAG(what, FUZZ_REPAIR))
			repair(packet, MIN(len, (size_t)BFD_PACKET_SIZE));
		rx.data = packet;
		rx.len = len;
		receive(FUZZ_FD_BASE + rx.socket);
		XFREE(MTYPE_TMP, packet);
	}

	/* the echo frame of the single-hop session, as its timer sends it */
	bs = bfd_id_lookup(1);
	if (bs) {
		bs->ifp = ifp;
		bs->local_address.sa_sin.sin_family = AF_INET;
		bs->local_address.sa_sin.sin_addr = local4;
		SET_FLAG(bs->flags, BFD_SESS_FLAG_MAC_SET);
		ptm_bfd_echo_fp_snd(bs);
		bs->ifp = NULL;
	}

	while ((bs = bfd_id_next(0))) {
		bs->kc = NULL;
		bfd_session_free(bs);
	}
	keychain_delete(keychain);
	fuzz_mem_check();
	return 0;
}
