// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Fuzzing harness for the PDUs an IS-IS circuit receives: hellos, LSPs, CSNPs
 * and PSNPs, from the fixed header through the TLVs and the authentication
 * into the adjacencies and the link state database.
 *
 * An input is a configuration byte (FUZZ_P2P and the masks below) and up to
 * MAX_PDUS PDUs, each with its length before it (2 bytes, network byte order;
 * the highest bit, FUZZ_REPAIR, asks for the right checksum of an LSP). A PDU
 * meets what the ones before it left: an LSP is taken from a neighbor whose
 * hello came first. Every input has an area and a circuit of its own.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <net/ethernet.h>

#include "checksum.h"
#include "command.h"
#include "if.h"
#include "json.h"
#include "keychain.h"
#include "memory.h"
#include "stream.h"
#include "vrf.h"
#include "vty.h"
#include "yang.h"

#include "isisd/isisd.h"
#include "isisd/isis_adjacency.h"
#include "isisd/isis_circuit.h"
#include "isisd/isis_constants.h"
#include "isisd/isis_lsp.h"
#include "isisd/isis_mt.h"
#include "isisd/isis_network.h"
#include "isisd/isis_pdu.h"
#include "isisd/isis_sr.h"
#include "isisd/isis_tlvs.h"
#include "isisd/isis_zebra.h"

#include "tests/fuzz/fuzz.h"
#include "tests/fuzz/test_fuzz_isisd_pdu.h"

#define MAX_PDUS 8

/* the configuration byte */
#define FUZZ_P2P	0x01
#define FUZZ_AUTH_SHIFT 1 /* two bits, enum fuzz_auth */
#define FUZZ_ESN	0x08
#define FUZZ_LEVEL_MASK 0x30 /* the is-type of the area, 0: both levels */
#define FUZZ_SNP_AUTH	0x40
/* the highest bit of a length */
#define FUZZ_REPAIR 0x8000

enum fuzz_auth {
	FUZZ_AUTH_NONE,
	FUZZ_AUTH_CLEARTEXT,
	FUZZ_AUTH_MD5,
	FUZZ_AUTH_CRYPTO,
};

#define FUZZ_PASSWORD "fuzz"
#define FUZZ_IFINDEX  7
/* no descriptor of the process: nothing polls it */
#define FUZZ_FD 200

/* the daemon's globals, which its library reads */
struct event_loop *master;
struct zebra_privs_t isisd_privs;

static struct interface *ifp;
static struct connected *address4, *address6;
static const uint8_t own_mac[ETH_ALEN] = { 0x02, 0, 0, 0, 0, 0x01 };
static const uint8_t peer_mac[ETH_ALEN] = { 0x02, 0, 0, 0, 0, 0x02 };

/* the daemon opens the socket of a circuit here */
int isis_sock_init(struct isis_circuit *circuit)
{
	circuit->fd = FUZZ_FD;
	return ISIS_OK;
}

struct json_object *__wrap_frr_daemon_state_load(void)
{
	return json_object_new_object();
}

void __wrap_frr_daemon_state_save(struct json_object **statep)
{
	json_object_free(*statep);
	*statep = NULL;
}

static int transmit(struct isis_circuit *circuit, int level)
{
	return ISIS_OK;
}

static struct isis_area *area_new(uint8_t config)
{
	static const uint8_t net[] = { 0x49, 0x00, 0x01 };
	static const uint8_t sysid[ISIS_SYS_ID_LEN] = { 0, 0, 0, 0, 0, 0x01 };
	uint8_t level = (config & FUZZ_LEVEL_MASK) >> 4;
	struct isis_area *area = isis_area_create("fuzz", VRF_DEFAULT_NAME);
	struct iso_address *addr = XCALLOC(MTYPE_ISIS_AREA_ADDR, sizeof(*addr));

	if (level && level != IS_LEVEL_1_AND_2)
		isis_area_is_type_set(area, level);
	memcpy(addr->area_addr, net, sizeof(net));
	addr->addr_len = sizeof(net);
	iso_address_list_add_tail(&area->area_addrs, addr);
	memcpy(area->isis->sysid, sysid, sizeof(sysid));
	area->isis->sysid_set = 1;
	return area;
}

static void set_auth(struct isis_area *area, struct isis_circuit *circuit, uint8_t config)
{
	uint8_t snp = CHECK_FLAG(config, FUZZ_SNP_AUTH) ? SNP_AUTH_SEND | SNP_AUTH_RECV : 0;
	struct isis_passwd *const all[] = { &area->area_passwd, &area->domain_passwd,
					    &circuit->passwd };
	uint8_t type = ISIS_PASSWD_TYPE_UNUSED;

	switch ((enum fuzz_auth)((config >> FUZZ_AUTH_SHIFT) & 0x03)) {
	case FUZZ_AUTH_NONE:
		return;
	case FUZZ_AUTH_CLEARTEXT:
		type = ISIS_PASSWD_TYPE_CLEARTXT;
		break;
	case FUZZ_AUTH_MD5:
		type = ISIS_PASSWD_TYPE_HMAC_MD5;
		break;
	case FUZZ_AUTH_CRYPTO:
		type = ISIS_PASSWD_TYPE_CRYPTO_AUTH;
		break;
	}
	for (size_t i = 0; i < array_size(all); i++) {
		all[i]->type = type;
		all[i]->len = strlen(FUZZ_PASSWORD);
		memcpy(all[i]->passwd, FUZZ_PASSWORD, sizeof(FUZZ_PASSWORD));
		all[i]->snp_auth = snp;
	}
}

static struct connected *address_new(const char *str)
{
	struct connected *c = connected_new();
	struct prefix p;

	str2prefix(str, &p);
	c->address = prefix_new();
	prefix_copy(c->address, &p);
	c->ifp = ifp;
	return c;
}

static struct isis_circuit *circuit_new(struct isis_area *area, uint8_t config)
{
	struct isis_circuit *circuit = isis_circuit_new(ifp, "fuzz");

	circuit->circ_type = CHECK_FLAG(config, FUZZ_P2P) ? CIRCUIT_T_P2P : CIRCUIT_T_BROADCAST;
	circuit->tx = transmit;
	circuit->ip_router = true;
	circuit->ipv6_router = true;
	if (!circuit->area)
		isis_circuit_configure(circuit, area);
	set_auth(area, circuit, config);
	circuit->esn_mode = CHECK_FLAG(config, FUZZ_ESN) ? ISIS_ESN_VERIFY : ISIS_ESN_OFF;
	isis_circuit_add_addr(circuit, address4);
	isis_circuit_add_addr(circuit, address6);

	circuit->state = C_STATE_CONF;
	if (isis_circuit_up(circuit) == ISIS_OK)
		circuit->state = C_STATE_UP;
	return circuit;
}

/* The checksum of an LSP, which an input can hardly guess. */
static void repair(uint8_t *pdu, size_t len)
{
	uint8_t type;
	size_t pdu_len;

	if (len < ISIS_FIXED_HDR_LEN + ISIS_LSP_HDR_LEN)
		return;
	type = pdu[4] & 0x1f;
	if (type != L1_LINK_STATE && type != L2_LINK_STATE)
		return;
	pdu_len = pdu[8] << 8 | pdu[9];
	if (pdu_len < ISIS_FIXED_HDR_LEN + ISIS_LSP_HDR_LEN || pdu_len > len)
		return;
	/* from the LSP ID on, the checksum itself 12 bytes behind it */
	fletcher_checksum(pdu + 12, pdu_len - 12, 12);
}

static void show(struct isis_area *area)
{
	struct isis_lsp *lsp;

	for (int level = 0; level < ISIS_LEVELS; level++)
		frr_each (lspdb, &area->lspdb[level], lsp) {
			struct json_object *json;

			if (!lsp->tlvs)
				continue;
			json = json_object_new_object();
			isis_format_tlvs(lsp->tlvs, NULL);
			isis_format_tlvs(lsp->tlvs, json);
			json_object_free(json);
		}
}

static void receive(const uint8_t *data, size_t size)
{
	const uint8_t *end = data + size;
	struct isis_circuit *circuit;
	struct isis_area *area;
	struct isis *isis;

	area = area_new(*data);
	circuit = circuit_new(area, *data);
	data++;

	for (size_t n = 0; n < MAX_PDUS && end - data >= 2; n++) {
		size_t head = data[0] << 8 | data[1];
		size_t len = MIN(head & ~(size_t)FUZZ_REPAIR, (size_t)(end - data - 2));
		uint8_t snpa[ETH_ALEN];

		data += 2;
		len = MIN(len, isis_circuit_pdu_size(circuit));
		/* isis_recv_pdu_bcast() and _p2p() pass on no empty PDU */
		if (!len)
			continue;

		isis_circuit_stream(circuit, &circuit->rcv_stream);
		stream_put(circuit->rcv_stream, data, len);
		data += len;
		if (CHECK_FLAG(head, FUZZ_REPAIR))
			repair(STREAM_DATA(circuit->rcv_stream), len);
		memcpy(snpa, peer_mac, sizeof(snpa));
		isis_handle_pdu(circuit, snpa);
	}
	show(area);

	isis = area->isis;
	isis_circuit_down(circuit);
	isis_circuit_del_addr(circuit, address4);
	isis_circuit_del_addr(circuit, address6);
	isis_circuit_deconfigure(circuit, area);
	isis_circuit_del(circuit);
	isis_area_destroy(area);
	isis_finish(isis);
}

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
	/* a hello on a broadcast circuit */
	static const uint8_t first[] = {
		0, 0,  33, 0x83, 27, 1, 0, 15, 1, 0, 0, 3, 0, 0, 0, 0,	  0, 2,
		0, 30, 0,  33,	 64, 0, 0, 0,  0, 0, 2, 1, 1, 4, 3, 0x49, 0, 1,
	};
	struct keychain *keychain;
	struct isis_tlvs *tlvs;
	struct key *key;

	fuzz_init();
	master = event_master_create(NULL);
	isis_master_init(master);
	SET_FLAG(im->options, F_ISIS_UNIT_TEST);
	cmd_init(1);
	vty_init(master, false);
	yang_init(true, false, false);
	yang_module_load("frr-isisd", NULL);

	keychain_init();
	keychain = keychain_get(FUZZ_PASSWORD);
	key = key_get(keychain, 1);
	key->string = XSTRDUP(MTYPE_KEY, FUZZ_PASSWORD);
	key->hash_algo = KEYCHAIN_ALGO_HMAC_SHA256;
	key = key_get(keychain, 2);
	key->string = XSTRDUP(MTYPE_KEY, FUZZ_PASSWORD);
	key->hash_algo = KEYCHAIN_ALGO_HMAC_SHA512;

	vrf_init(NULL, NULL, NULL, NULL);
	isis_sr_init();
	lsp_init();
	mt_init();
	isis_zebra_init(master, 1);

	ifp = if_get_by_name("fuzz0", VRF_DEFAULT, VRF_DEFAULT_NAME);
	if_set_index(ifp, FUZZ_IFINDEX);
	ifp->mtu = ifp->mtu6 = 1500;
	ifp->flags = IFF_UP | IFF_RUNNING | IFF_BROADCAST;
	ifp->hw_addr_len = ETH_ALEN;
	memcpy(ifp->hw_addr, own_mac, ETH_ALEN);
	address4 = address_new("192.0.2.1/24");
	address6 = address_new("fe80::1/64");

	/* the event loop keeps the events that were freed */
	fuzz_mem_ignore("Thread");
	fuzz_mem_ignore("Thread stats");
	/* isisd keeps some buffers once they exist */
	receive(first, sizeof(first));
	tlvs = isis_alloc_tlvs();
	isis_format_tlvs(tlvs, NULL);
	isis_free_tlvs(tlvs);
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (size < 3)
		return 0;
	fuzz_mem_mark();
	receive(data, size);
	fuzz_mem_check();
	return 0;
}
