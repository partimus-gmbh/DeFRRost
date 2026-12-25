// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * An LSA whose LS type has the function code of a known LSA and other U or
 * scope bits (RFC 5340, section A.4.2.1) is of a type ospf6d does not know.
 * The check of a received LSA accepts it without a look at its body, so
 * nothing may read that body as the one of the known type. Each LSA is in an
 * allocation of its size: a read behind it, or a copy of a prefix that is
 * longer than an address, is an error of AddressSanitizer.
 *
 * ospf6_message.c is included for its check of a received LSA.
 */

#include "ospf6d/ospf6_message.c"

#include "ospf6d/ospf6_abr.h"

struct event_loop *master;
struct zebra_privs_t ospf6d_privs;

static int failures;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failures = 1;
}

/* An Inter-Area-Prefix-LSA body of prefixlen and noctets octets, under type. */
static void lsa_make(struct ospf6_lsa *lsa, uint16_t type, uint8_t prefixlen, size_t noctets)
{
	size_t size = OSPF6_LSA_HEADER_SIZE + OSPF6_INTER_PREFIX_LSA_MIN_SIZE +
		      OSPF6_PREFIX_MIN_SIZE + noctets;
	struct ospf6_inter_prefix_lsa *body;

	memset(lsa, 0, sizeof(*lsa));
	lsa->header = calloc(1, size);
	assert(lsa->header);
	lsa->header->type = htons(type);
	lsa->header->length = htons(size);
	body = lsa_after_header(lsa->header);
	body->prefix.prefix_length = prefixlen;
	memset(OSPF6_PREFIX_BODY(&body->prefix), 0x20, noctets);
}

static bool received(uint16_t type, uint8_t prefixlen, size_t noctets)
{
	struct ospf6_lsa lsa;
	bool ok;

	lsa_make(&lsa, type, prefixlen, noctets);
	ok = ospf6_lsa_examin(lsa.header, ntohs(lsa.header->length), 0) == MSG_OK;
	free(lsa.header);
	return ok;
}

/* An LSA that is its header alone is received. */
static bool received_empty(uint16_t type)
{
	struct ospf6_lsa_header *header = calloc(1, OSPF6_LSA_HEADER_SIZE);
	bool ok;

	assert(header);
	header->type = htons(type);
	header->length = htons(OSPF6_LSA_HEADER_SIZE);
	ok = ospf6_lsa_examin(header, OSPF6_LSA_HEADER_SIZE, 0) == MSG_OK;
	free(header);
	return ok;
}

/* The list of the database has one line for an LSA of the type. */
static bool listed(uint16_t type)
{
	json_object *list = json_object_new_array();
	struct ospf6_lsa lsa;
	bool ok;

	lsa_make(&lsa, type, 33, 8);
	ospf6_lsa_show_summary(NULL, &lsa, list, true);
	ok = json_object_array_length(list) == 1;
	json_object_free(list);
	free(lsa.header);
	return ok;
}

/* The prefix the handler of the type of the LSA reads out of it, "" for none. */
static const char *prefix_of(uint16_t type, uint8_t prefixlen, size_t noctets)
{
	static char buf[128];
	const struct ospf6_lsa_handler *handler = ospf6_get_lsa_handler(htons(type));
	struct ospf6_lsa lsa;

	buf[0] = '\0';
	lsa_make(&lsa, type, prefixlen, noctets);
	if (handler->lh_get_prefix_str)
		handler->lh_get_prefix_str(&lsa, buf, sizeof(buf), 0);
	free(lsa.header);
	return buf;
}

int main(void)
{
	static const struct {
		const char *name;
		uint16_t type;
	} unknown[] = {
		{ "the U bit", 0x8000 | OSPF6_LSTYPE_INTER_PREFIX },
		{ "AS scope", 0x4003 },
		{ "link scope", 0x0003 },
	};
	char name[128];

	setvbuf(stdout, NULL, _IONBF, 0);
	master = event_master_create(NULL);
	ospf6_abr_init();

	check("inter prefix, /128 is received", received(OSPF6_LSTYPE_INTER_PREFIX, 128, 16));
	check("inter prefix, /128 is read", !strcmp(prefix_of(OSPF6_LSTYPE_INTER_PREFIX, 128, 16),
						    "2020:2020:2020:2020:2020:2020:2020:2020/128"));
	check("inter prefix, /33 is read",
	      !strcmp(prefix_of(OSPF6_LSTYPE_INTER_PREFIX, 33, 8), "2020:2020:2020:2020::/33"));
	check("inter prefix, /129 is refused", !received(OSPF6_LSTYPE_INTER_PREFIX, 129, 20));
	check("inter prefix, /128 without its octets is refused",
	      !received(OSPF6_LSTYPE_INTER_PREFIX, 128, 0));

	for (size_t i = 0; i < array_size(unknown); i++) {
		snprintfrr(name, sizeof(name), "inter prefix with %s, any body is received",
			   unknown[i].name);
		check(name,
		      received(unknown[i].type, 255, 32) && received(unknown[i].type, 128, 0));
		snprintfrr(name, sizeof(name), "inter prefix with %s, is an unknown type",
			   unknown[i].name);
		check(name, !OSPF6_LSA_IS_KNOWN(htons(unknown[i].type)));
	}
	for (size_t i = 0; i < array_size(unknown); i++) {
		snprintfrr(name, sizeof(name), "inter prefix with %s, no prefix is read",
			   unknown[i].name);
		check(name, !prefix_of(unknown[i].type, 128, 0)[0] &&
				    !prefix_of(unknown[i].type, 255, 32)[0]);
	}

	check("inter prefix, no body is refused", !received_empty(OSPF6_LSTYPE_INTER_PREFIX));
	check("inter prefix with the U bit, no body is received",
	      received_empty(0x8000 | OSPF6_LSTYPE_INTER_PREFIX));
	check("function code 0x103, no body is received", received_empty(0x2103));

	check("inter prefix, is listed", listed(OSPF6_LSTYPE_INTER_PREFIX));
	check("function code 0x103, is listed", listed(0x2103));
	check("group membership, is listed", listed(OSPF6_LSTYPE_GROUP_MEMBERSHIP));

	event_master_free(master);
	return failures;
}
