// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Fuzzing harness for the TLVs of an IS-IS PDU: isis_unpack_tlvs() with all
 * nested sub-TLVs, and what isisd does with the result: print it as text and
 * as JSON, copy it, pack the copy, split it into fragments.
 *
 * An input is the TLVs of one PDU, of at most FUZZ_PDU_SIZE bytes.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "json.h"
#include "linklist.h"
#include "memory.h"
#include "stream.h"

#include "isisd/isis_circuit.h"
#include "isisd/isis_constants.h"
#include "isisd/isis_network.h"
#include "isisd/isis_tlvs.h"
#include "isisd/isisd.h"

#include "tests/fuzz/fuzz.h"

/* what a circuit with jumbo frames can receive */
#define FUZZ_PDU_SIZE 9000

/* the daemon's globals, which its library reads */
struct event_loop *master;
struct zebra_privs_t isisd_privs;

/* the daemon opens the socket of a circuit here */
int isis_sock_init(struct isis_circuit *circuit)
{
	return ISIS_OK;
}

static void format(struct isis_tlvs *tlvs)
{
	struct json_object *json = json_object_new_object();

	isis_format_tlvs(tlvs, NULL);
	isis_format_tlvs(tlvs, json);
	json_object_free(json);
}

static void fragment(struct isis_tlvs *tlvs, size_t size)
{
	struct list *fragments = isis_fragment_tlvs(tlvs, size);
	struct isis_tlvs *part;
	struct listnode *node;
	struct stream *s;

	if (!fragments)
		return;
	for (ALL_LIST_ELEMENTS_RO(fragments, node, part)) {
		s = stream_new(size);
		isis_pack_tlvs(part, s, (size_t)-1, false, false);
		stream_free(s);
		isis_free_tlvs(part);
	}
	list_delete(&fragments);
}

/* The unpack log and the text of isis_format_tlvs() stay once they exist. */
static void first_use(void)
{
	struct stream *s = stream_new(1);
	struct isis_tlvs *tlvs;
	const char *log;

	isis_unpack_tlvs(0, s, &tlvs, &log);
	isis_format_tlvs(tlvs, NULL);
	isis_free_tlvs(tlvs);
	stream_free(s);
}

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
	fuzz_init();
	master = event_master_create(NULL);
	isis_master_init(master);
	first_use();
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	struct isis_tlvs *tlvs = NULL, *copy, *again = NULL;
	struct stream *s, *packed;
	struct isis_item *auth;
	const char *log;

	if (!size || size > FUZZ_PDU_SIZE)
		return 0;

	fuzz_mem_mark();

	s = stream_new(size);
	stream_put(s, data, size);
	if (isis_unpack_tlvs(STREAM_READABLE(s), s, &tlvs, &log)) {
		isis_free_tlvs(tlvs);
		stream_free(s);
		fuzz_mem_check();
		return 0;
	}
	stream_free(s);

	format(tlvs);
	/* isisd packs an authentication TLV of its own keys, no received one */
	auth = tlvs->isis_auth.head;
	tlvs->isis_auth.head = NULL;
	copy = isis_copy_tlvs(tlvs);
	tlvs->isis_auth.head = auth;
	isis_free_tlvs(tlvs);

	/* the text of the packed form can be longer than what was received */
	packed = stream_new(4 * FUZZ_PDU_SIZE);
	if (!isis_pack_tlvs(copy, packed, (size_t)-1, false, false)) {
		if (!isis_unpack_tlvs(STREAM_READABLE(packed), packed, &again, &log))
			format(again);
		isis_free_tlvs(again);
	}
	stream_free(packed);

	fragment(copy, 550);
	isis_free_tlvs(copy);

	fuzz_mem_check();
	return 0;
}
