// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (C) 2007 Sun Microsystems, Inc.
 */
#include <zebra.h>

#include "vty.h"
#include "stream.h"
#include "privs.h"
#include "memory.h"
#include "queue.h"
#include "filter.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_ecommunity.h"

#include "lib/evpn_handover.h"

/* need these to link in libbgp */
struct zebra_privs_t bgpd_privs = {};
struct event_loop *master = NULL;

static int failed = 0;

/* specification for a test - what the results should be */
struct test_spec {
	const char *shouldbe; /* the string the path should parse to */
};


/* test segments to parse and validate, and use for other tests */
static struct test_segment {
	const char *name;
	const char *desc;
	const uint8_t data[1024];
	int len;
	struct test_spec sp;
} test_segments[] = {{/* 0 */
		      "ipaddr",
		      "rt 1.2.3.4:257",
		      {ECOMMUNITY_ENCODE_IP, ECOMMUNITY_ROUTE_TARGET, 0x1, 0x2,
		       0x3, 0x4, 0x1, 0x1},
		      8,
		      {"rt 1.2.3.4:257"}},
		     {/* 1 */
		      "ipaddr-so",
		      "soo 1.2.3.4:257",
		      {ECOMMUNITY_ENCODE_IP, ECOMMUNITY_SITE_ORIGIN, 0x1, 0x2,
		       0x3, 0x4, 0x1, 0x1},
		      8,
		      {"soo 1.2.3.4:257"}},
		     {/* 2 */
		      "asn",
		      "rt 23456:987654321",
		      {ECOMMUNITY_ENCODE_AS, ECOMMUNITY_SITE_ORIGIN, 0x5b, 0xa0,
		       0x3a, 0xde, 0x68, 0xb1},
		      8,
		      {"soo 23456:987654321"}},
		     {/* 3 */
		      "asn4",
		      "rt 168450976:4321",
		      {ECOMMUNITY_ENCODE_AS4, ECOMMUNITY_SITE_ORIGIN, 0xa, 0xa,
		       0x5b, 0xa0, 0x10, 0xe1},
		      8,
		      {"soo 168450976:4321"}},
		     {NULL, NULL, {0}, 0, {NULL}}};


/* validate the given aspath */
static int validate(struct ecommunity *ecom, const struct test_spec *sp)
{
	int fails = 0;
	struct ecommunity *etmp;
	char *str1, *str2;

	printf("got:\n  %s\n", ecommunity_str(ecom));
	str1 = ecommunity_ecom2str(ecom, ECOMMUNITY_FORMAT_COMMUNITY_LIST, 0);
	etmp = ecommunity_str2com(str1, 0, 1);
	if (etmp)
		str2 = ecommunity_ecom2str(etmp,
					   ECOMMUNITY_FORMAT_COMMUNITY_LIST, 0);
	else
		str2 = NULL;

	if (strcmp(sp->shouldbe, str1)) {
		failed++;
		fails++;
		printf("shouldbe: %s\n%s\n", str1, sp->shouldbe);
	}
	if (!etmp || strcmp(str1, str2)) {
		failed++;
		fails++;
		printf("dogfood: in %s\n"
		       "    in->out %s\n",
		       str1, (etmp && str2) ? str2 : "NULL");
	}
	ecommunity_free(&etmp);
	XFREE(MTYPE_ECOMMUNITY_STR, str1);
	XFREE(MTYPE_ECOMMUNITY_STR, str2);

	return fails;
}

/* basic parsing test */
static void parse_test(struct test_segment *t)
{
	struct ecommunity *ecom;

	printf("%s: %s\n", t->name, t->desc);

	ecom = ecommunity_parse((uint8_t *)t->data, t->len, 0);

	printf("ecom: %s\nvalidating...:\n", ecommunity_str(ecom));

	if (!validate(ecom, &t->sp))
		printf("OK\n");
	else
		printf("failed\n");

	printf("\n");
	ecommunity_unintern(&ecom);
}

/*
 * Link-bandwidth display: a rate that is not a whole number of Gbps / Mbps
 * must keep its fraction. The IPv4 values are raw (not IEEE floating point)
 * bytes per second; 187500000 is 1.5 Gbps and 312500 is 2.5 Mbps.
 */
static struct lb_segment {
	const char *name;
	const char *desc;
	bool ipv6;
	const uint8_t data[IPV6_ECOMMUNITY_SIZE];
	int len;
	const char *shouldbe;
} lb_segments[] = {
	{ "lb-gbps",
	  "LB 65000, 1.5 Gbps",
	  false,
	  { ECOMMUNITY_ENCODE_AS, ECOMMUNITY_LINK_BANDWIDTH, 0xfd, 0xe8, 0x0b, 0x2d, 0x05, 0xe0 },
	  ECOMMUNITY_SIZE,
	  "LB:65000:187500000 (1.500 Gbps)" },
	{ "lb-mbps",
	  "LB 65000, 2.5 Mbps",
	  false,
	  { ECOMMUNITY_ENCODE_AS, ECOMMUNITY_LINK_BANDWIDTH, 0xfd, 0xe8, 0x00, 0x04, 0xc4, 0xb4 },
	  ECOMMUNITY_SIZE,
	  "LB:65000:312500 (2.500 Mbps)" },
	{ "lb-ipv6-gbps",
	  "extended LB 65000, 1.5 Gbps",
	  true,
	  { ECOMMUNITY_ENCODE_AS4, ECOMMUNITY_EXTENDED_LINK_BANDWIDTH, 0x00, 0x00, /* reserved */
	    0x00, 0x00, 0x00, 0x00, 0x0b, 0x2d, 0x05, 0xe0,			   /* bandwidth */
	    0x00, 0x00, 0xfd, 0xe8 },						   /* AS */
	  IPV6_ECOMMUNITY_SIZE,
	  "LB:65000:187500000 (1.500 Gbps)" },
	{ NULL, NULL, false, { 0 }, 0, NULL }
};

static void lb_display_test(struct lb_segment *t)
{
	struct ecommunity *ecom;
	char *str = NULL;

	printf("%s: %s\n", t->name, t->desc);

	if (t->ipv6)
		ecom = ecommunity_parse_ipv6((uint8_t *)t->data, t->len);
	else
		ecom = ecommunity_parse((uint8_t *)t->data, t->len, true);
	if (ecom)
		str = ecommunity_ecom2str(ecom, ECOMMUNITY_FORMAT_DISPLAY, 0);

	printf("got: %s\n", str ? str : "NULL");
	if (!str || strcmp(str, t->shouldbe)) {
		failed++;
		printf("shouldbe: %s\nfailed\n\n", t->shouldbe);
	} else {
		printf("OK\n\n");
	}

	XFREE(MTYPE_ECOMMUNITY_STR, str);
	if (ecom)
		ecommunity_unintern(&ecom);
}


/* Color extended-community formatting.
 *
 * COMMUNITY_LIST and ROUTE_MAP render config that has to parse again, so both
 * must emit "color CC:VALUE"; DISPLAY stays human-readable as "Color:CC:VALUE".
 * The CO field is two binary digits, hence 11 == 3.
 */
static struct color_segment {
	const char *name;
	const char *str;     /* input, extcommunity-list syntax */
	const char *reparse; /* expected COMMUNITY_LIST and ROUTE_MAP output */
	const char *display; /* expected DISPLAY output */
} color_segments[] = {
	{"color-format", "color 00:100", "color 00:100", "Color:00:100"},
	{"color-format-co", "color 11:55555", "color 11:55555",
	 "Color:11:55555"},
	{"color-format-max", "color 11:4294967295", "color 11:4294967295",
	 "Color:11:4294967295"},
	{NULL, NULL, NULL, NULL}};

static int check_format(const char *what, struct ecommunity *ecom, int format,
			const char *shouldbe)
{
	char *str = ecommunity_ecom2str(ecom, format, 0);
	int fails = 0;

	printf("  %-14s %s\n", what, str ? str : "NULL");
	if (!str || strcmp(str, shouldbe)) {
		printf("shouldbe: %s\n", shouldbe);
		fails++;
	}
	XFREE(MTYPE_ECOMMUNITY_STR, str);

	return fails;
}

static void color_test(struct color_segment *t)
{
	struct ecommunity *ecom, *etmp;
	char *str1, *str2;
	int fails = 0;

	printf("%s: %s\n", t->name, t->str);

	ecom = ecommunity_str2com(t->str, 0, 1);
	if (!ecom) {
		printf("shouldbe: %s\nparse returned NULL\n", t->reparse);
		failed++;
		printf("failed\n\n");
		return;
	}

	fails += check_format("COMMUNITY_LIST", ecom,
			      ECOMMUNITY_FORMAT_COMMUNITY_LIST, t->reparse);
	fails += check_format("ROUTE_MAP", ecom, ECOMMUNITY_FORMAT_ROUTE_MAP,
			      t->reparse);
	fails += check_format("DISPLAY", ecom, ECOMMUNITY_FORMAT_DISPLAY,
			      t->display);

	/* the re-parseable form must survive a round trip */
	str1 = ecommunity_ecom2str(ecom, ECOMMUNITY_FORMAT_COMMUNITY_LIST, 0);
	etmp = str1 ? ecommunity_str2com(str1, 0, 1) : NULL;
	if (etmp)
		str2 = ecommunity_ecom2str(etmp,
					   ECOMMUNITY_FORMAT_COMMUNITY_LIST, 0);
	else
		str2 = NULL;

	if (!str2 || strcmp(str1, str2)) {
		printf("dogfood: in %s\n"
		       "    in->out %s\n",
		       str1 ? str1 : "NULL", str2 ? str2 : "NULL");
		fails++;
	}

	ecommunity_free(&etmp);
	ecommunity_free(&ecom);
	XFREE(MTYPE_ECOMMUNITY_STR, str1);
	XFREE(MTYPE_ECOMMUNITY_STR, str2);

	failed += fails;
	printf(fails ? "failed\n\n" : "OK\n\n");
}

/* String parsing (extcommunity-list syntax). A NULL shouldbe means the input
 * must be rejected rather than silently turned into something else.
 */
static struct str_segment {
	const char *str;
	const char *shouldbe;
} str_segments[] = { { "rt 65001:100", "rt 65001:100" },
		     { "rt 192.168.1.1:100", "rt 192.168.1.1:100" },
		     { "soo 192.168.1.1:100", "soo 192.168.1.1:100" },
		     { "nt 192.168.1.1:0", "nt 192.168.1.1:0" },
		     { "nt 192.168.1.1:0 nt 10.0.0.1:0", "nt 10.0.0.1:0 nt 192.168.1.1:0" },
		     /* Node Target is only A.B.C.D:0 */
		     { "nt 65001:100", NULL },
		     { "nt 65001:192.168.1.1", NULL },
		     { "nt 1.2:3", NULL },
		     { "nt 4200000000:1", NULL },
		     { "nt 192.168.1.1:5", NULL },
		     /* ':' separator is mandatory (except for color) */
		     { "nt 192.168.1.1", NULL },
		     { "rt 192.168.1.1", NULL },
		     { "rt 100", NULL },
		     { "rt 100:", NULL },
		     { NULL, NULL } };

static void str_test(struct str_segment *t)
{
	struct ecommunity *ecom;
	char *str = NULL;

	printf("str: %s\n", t->str);

	ecom = ecommunity_str2com(t->str, 0, 1);
	if (ecom)
		str = ecommunity_ecom2str(ecom, ECOMMUNITY_FORMAT_COMMUNITY_LIST, 0);

	printf("got: %s\n", str ? str : "NULL");
	if ((!str && t->shouldbe) || (str && !t->shouldbe) || (str && strcmp(str, t->shouldbe))) {
		failed++;
		printf("shouldbe: %s\nfailed\n\n", t->shouldbe ? t->shouldbe : "NULL");
	} else {
		printf("OK\n\n");
	}

	XFREE(MTYPE_ECOMMUNITY_STR, str);
	ecommunity_free(&ecom);
}

/*
 * Flowspec redirect-to-VRF display: the route target must be shown in full,
 * for every encoding, in every output format and up to its longest value.
 */
#define TRANS_EXP ECOMMUNITY_ENCODE_TRANS_EXP
#define PART_2	  ECOMMUNITY_EXTENDED_COMMUNITY_PART_2
#define PART_3	  ECOMMUNITY_EXTENDED_COMMUNITY_PART_3
#define REDIRECT  ECOMMUNITY_REDIRECT_VRF
#define REDIRECT6 ECOMMUNITY_FLOWSPEC_REDIRECT_IPV6

static struct redirect_vrf_case {
	const char *description;
	enum { POSITIVE, NEGATIVE, BOUNDARY, CORNER } kind;
	const char *ip6; /* 20-octet IPv6 community: route target address */
	uint16_t ip6_value;
	enum { DISPLAY, COMMUNITY_LIST, ROUTE_MAP } format;
	uint8_t data[IPV6_ECOMMUNITY_SIZE];
	int len;
	const char *expected; /* NULL: not parsed */
} redirect_vrf_cases[] = {
	/* one of each encoding */
	{ .description = "redirect VRF 2-octet AS route target",
	  .kind = POSITIVE,
	  .data = { TRANS_EXP, REDIRECT, 0xfd, 0xe8, 0, 0, 0, 100 },
	  .len = ECOMMUNITY_SIZE,
	  .expected = "FS:redirect VRF RT:65000:100" },
	{ .description = "redirect VRF IPv4 route target",
	  .kind = POSITIVE,
	  .data = { PART_2, REDIRECT, 10, 0, 0, 1, 0, 100 },
	  .len = ECOMMUNITY_SIZE,
	  .expected = "FS:redirect VRF RT:10.0.0.1:100" },
	{ .description = "redirect VRF 4-octet AS route target",
	  .kind = POSITIVE,
	  .data = { PART_3, REDIRECT, 0xfa, 0x56, 0xea, 0x00, 0, 100 },
	  .len = ECOMMUNITY_SIZE,
	  .expected = "FS:redirect VRF RT:4200000000:100" },
	{ .description = "redirect VRF IPv6 route target",
	  .kind = POSITIVE,
	  .data = { TRANS_EXP, REDIRECT6 },
	  .ip6 = "2001:db8::1",
	  .ip6_value = 100,
	  .len = IPV6_ECOMMUNITY_SIZE,
	  .expected = "FS:redirect VRF RT:2001:db8::1:100" },
	{ .description = "redirect VRF after a route target",
	  .kind = POSITIVE,
	  .data = { 0x00, ECOMMUNITY_ROUTE_TARGET, 0xfd, 0xe8, 0, 0, 0, 1, PART_3, REDIRECT, 0xfa,
		    0x56, 0xea, 0x00, 0, 100 },
	  .len = 2 * ECOMMUNITY_SIZE,
	  .expected = "RT:65000:1 FS:redirect VRF RT:4200000000:100" },
	{ .description = "redirect VRF in community-list format",
	  .kind = POSITIVE,
	  .format = COMMUNITY_LIST,
	  .data = { PART_3, REDIRECT, 0xfa, 0x56, 0xea, 0x00, 0, 100 },
	  .len = ECOMMUNITY_SIZE,
	  .expected = "FS:redirect VRF RT:4200000000:100" },
	{ .description = "redirect VRF in route-map format",
	  .kind = POSITIVE,
	  .format = ROUTE_MAP,
	  .data = { PART_3, REDIRECT, 0xfa, 0x56, 0xea, 0x00, 0, 100 },
	  .len = ECOMMUNITY_SIZE,
	  .expected = "FS:redirect VRF RT:4200000000:100" },

	/* not a whole community, or not a redirect VRF */
	{ .description = "redirect VRF of 7 octets is not parsed",
	  .kind = NEGATIVE,
	  .data = { TRANS_EXP, REDIRECT, 0xfd, 0xe8, 0, 0, 0 },
	  .len = ECOMMUNITY_SIZE - 1,
	  .expected = NULL },
	{ .description = "redirect VRF of 9 octets is not parsed",
	  .kind = NEGATIVE,
	  .data = { TRANS_EXP, REDIRECT, 0xfd, 0xe8, 0, 0, 0, 100, 0 },
	  .len = ECOMMUNITY_SIZE + 1,
	  .expected = NULL },
	{ .description = "IPv6 redirect VRF of 19 octets is not parsed",
	  .kind = NEGATIVE,
	  .data = { TRANS_EXP, REDIRECT6 },
	  .ip6 = "::",
	  .len = IPV6_ECOMMUNITY_SIZE - 1,
	  .expected = NULL },
	{ .description = "sub-type 0x08 with type 0x83 is unknown",
	  .kind = NEGATIVE,
	  .data = { 0x83, REDIRECT, 0xfd, 0xe8, 0, 0, 0, 100 },
	  .len = ECOMMUNITY_SIZE,
	  .expected = "UNK:131, 8" },
	{ .description = "sub-type 0x09 with type 0x81 is unknown",
	  .kind = NEGATIVE,
	  .data = { PART_2, 0x09, 10, 0, 0, 1, 0, 100 },
	  .len = ECOMMUNITY_SIZE,
	  .expected = "UNK:129, 9" },

	/* either side of the old 16-byte buffer, and the shortest values */
	{ .description = "redirect VRF route target of 15 characters",
	  .kind = BOUNDARY,
	  .data = { TRANS_EXP, REDIRECT, 0xfd, 0xe8, 0x00, 0x0f, 0x42, 0x3f },
	  .len = ECOMMUNITY_SIZE,
	  .expected = "FS:redirect VRF RT:65000:999999" },
	{ .description = "redirect VRF route target of 16 characters",
	  .kind = BOUNDARY,
	  .data = { TRANS_EXP, REDIRECT, 0xfd, 0xe8, 0x00, 0x0f, 0x42, 0x40 },
	  .len = ECOMMUNITY_SIZE,
	  .expected = "FS:redirect VRF RT:65000:1000000" },
	{ .description = "redirect VRF shortest 2-octet AS route target",
	  .kind = BOUNDARY,
	  .data = { TRANS_EXP, REDIRECT },
	  .len = ECOMMUNITY_SIZE,
	  .expected = "FS:redirect VRF RT:0:0" },
	{ .description = "redirect VRF shortest IPv4 route target",
	  .kind = BOUNDARY,
	  .data = { PART_2, REDIRECT },
	  .len = ECOMMUNITY_SIZE,
	  .expected = "FS:redirect VRF RT:0.0.0.0:0" },
	{ .description = "redirect VRF shortest 4-octet AS route target",
	  .kind = BOUNDARY,
	  .data = { PART_3, REDIRECT },
	  .len = ECOMMUNITY_SIZE,
	  .expected = "FS:redirect VRF RT:0:0" },
	{ .description = "redirect VRF shortest IPv6 route target",
	  .kind = BOUNDARY,
	  .data = { TRANS_EXP, REDIRECT6 },
	  .ip6 = "::",
	  .len = IPV6_ECOMMUNITY_SIZE,
	  .expected = "FS:redirect VRF RT::::0" },

	/* the longest values, alone and together */
	{ .description = "redirect VRF longest 2-octet AS route target",
	  .kind = CORNER,
	  .data = { TRANS_EXP, REDIRECT, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff },
	  .len = ECOMMUNITY_SIZE,
	  .expected = "FS:redirect VRF RT:65535:4294967295" },
	{ .description = "redirect VRF longest IPv4 route target",
	  .kind = CORNER,
	  .data = { PART_2, REDIRECT, 255, 255, 255, 255, 0xff, 0xff },
	  .len = ECOMMUNITY_SIZE,
	  .expected = "FS:redirect VRF RT:255.255.255.255:65535" },
	{ .description = "redirect VRF longest 4-octet AS route target",
	  .kind = CORNER,
	  .data = { PART_3, REDIRECT, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff },
	  .len = ECOMMUNITY_SIZE,
	  .expected = "FS:redirect VRF RT:4294967295:65535" },
	/* the longest redirect VRF text (64 characters) */
	{ .description = "redirect VRF longest IPv6 route target",
	  .kind = CORNER,
	  .data = { TRANS_EXP, REDIRECT6 },
	  .ip6 = "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
	  .ip6_value = 65535,
	  .len = IPV6_ECOMMUNITY_SIZE,
	  .expected = "FS:redirect VRF RT:ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff:65535" },
	{ .description = "redirect VRF IPv4-mapped IPv6 route target",
	  .kind = CORNER,
	  .data = { TRANS_EXP, REDIRECT6 },
	  .ip6 = "::ffff:10.0.0.1",
	  .ip6_value = 100,
	  .len = IPV6_ECOMMUNITY_SIZE,
	  .expected = "FS:redirect VRF RT:::ffff:10.0.0.1:100" },
	{ .description = "two longest redirect VRF route targets together",
	  .kind = CORNER,
	  .data = { TRANS_EXP, REDIRECT, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, PART_3, REDIRECT,
		    0xff, 0xff, 0xff, 0xff, 0xff, 0xff },
	  .len = 2 * ECOMMUNITY_SIZE,
	  .expected = "FS:redirect VRF RT:65535:4294967295 FS:redirect VRF RT:4294967295:65535" },
	{ .description = NULL }
};

#undef TRANS_EXP
#undef PART_2
#undef PART_3
#undef REDIRECT
#undef REDIRECT6

static void redirect_vrf_test(const struct redirect_vrf_case *t)
{
	static const char *const kinds[] = { "positive", "negative", "boundary", "corner" };
	static const int formats[] = { ECOMMUNITY_FORMAT_DISPLAY, ECOMMUNITY_FORMAT_COMMUNITY_LIST,
				       ECOMMUNITY_FORMAT_ROUTE_MAP };
	uint8_t data[sizeof(t->data)];
	struct ecommunity *ecom;
	char *str = NULL;

	memcpy(data, t->data, sizeof(data));
	if (t->ip6) {
		if (inet_pton(AF_INET6, t->ip6, data + 2) != 1) {
			failed++;
			printf("[%-8s] %s ... failed (table: bad address \"%s\")\n",
			       kinds[t->kind], t->description, t->ip6);
			return;
		}
		data[18] = t->ip6_value >> 8;
		data[19] = t->ip6_value & 0xff;
		ecom = ecommunity_parse_ipv6(data, t->len);
	} else {
		ecom = ecommunity_parse(data, t->len, true);
	}
	if (ecom)
		str = ecommunity_ecom2str(ecom, formats[t->format], 0);

	printf("    got \"%s\"\n", str ? str : "NULL");
	if ((!str && !t->expected) || (str && t->expected && !strcmp(str, t->expected))) {
		printf("[%-8s] %s ... OK\n", kinds[t->kind], t->description);
	} else {
		failed++;
		printf("    expected \"%s\"\n", t->expected ? t->expected : "NULL");
		printf("[%-8s] %s ... failed\n", kinds[t->kind], t->description);
	}

	XFREE(MTYPE_ECOMMUNITY_STR, str);
	if (ecom)
		ecommunity_unintern(&ecom);
}

/*
 * A received attribute keeps repeated DF Election communities, RFC 8584
 * 2.2 gives their number a meaning: two equal ones stay two through
 * ecommunity_parse() and through bgp_upa_extcom_filter() of the attribute
 * as received, two equal Route Targets become one.
 */
#define DF_PREF_300                                                                               \
	ECOMMUNITY_ENCODE_EVPN, ECOMMUNITY_EVPN_SUBTYPE_DF_ELECTION, 2, 0, 0, 0, 0x01, 0x2c
#define RT_65000_100 ECOMMUNITY_ENCODE_AS, ECOMMUNITY_ROUTE_TARGET, 0xfd, 0xe8, 0, 0, 0, 100
#define UPA	     ECOMMUNITY_ENCODE_OPAQUE, ECOMMUNITY_OPAQUE_SUBTYPE_UPA, 0, 0, 0, 0, 0, 0

static void count_kinds(const struct ecommunity *ecom, int *df, int *rt, int *upa)
{
	*df = *rt = *upa = 0;
	for (uint32_t i = 0; ecom && i < ecom->size; i++) {
		const uint8_t *p = ecom->val + i * ECOMMUNITY_SIZE;

		*df += p[0] == ECOMMUNITY_ENCODE_EVPN &&
		       p[1] == ECOMMUNITY_EVPN_SUBTYPE_DF_ELECTION;
		*rt += p[0] == ECOMMUNITY_ENCODE_AS && p[1] == ECOMMUNITY_ROUTE_TARGET;
		*upa += p[0] == ECOMMUNITY_ENCODE_OPAQUE && p[1] == ECOMMUNITY_OPAQUE_SUBTYPE_UPA;
	}
}

static void repeated_df_election_test(void)
{
	uint8_t data[] = { DF_PREF_300, RT_65000_100, UPA, DF_PREF_300, RT_65000_100 };
	/* as received, before the parse: the filter must not merge either */
	struct ecommunity raw = { .size = sizeof(data) / ECOMMUNITY_SIZE,
				  .unit_size = ECOMMUNITY_SIZE,
				  .val = data };
	struct ecommunity *ecom, *filtered;
	int df, rt, upa;

	ecom = ecommunity_parse(data, sizeof(data), false);
	count_kinds(ecom, &df, &rt, &upa);
	printf("parsed: %d DF Election, %d Route Target, %d UPA\n", df, rt, upa);
	if (df == 2 && rt == 1 && upa == 1) {
		printf("repeated DF Election parsed ... OK\n");
	} else {
		failed++;
		printf("repeated DF Election parsed ... failed\n");
	}

	filtered = bgp_upa_extcom_filter(&raw);
	count_kinds(filtered, &df, &rt, &upa);
	printf("filtered: %d DF Election, %d Route Target, %d UPA\n", df, rt, upa);
	if (df == 2 && rt == 1 && upa == 0) {
		printf("repeated DF Election without UPA ... OK\n");
	} else {
		failed++;
		printf("repeated DF Election without UPA ... failed\n");
	}
	ecommunity_free(&filtered);
	ecommunity_unintern(&ecom);
}

/*
 * A multipath route's attribute (bgp_path_info_mpath_aggregate_update())
 * takes the DF Election communities of the selected path, as many as it
 * has: neither the merge of equal ones nor a sum across the paths.
 */
#define DF_PREF_100                                                                               \
	ECOMMUNITY_ENCODE_EVPN, ECOMMUNITY_EVPN_SUBTYPE_DF_ELECTION, 2, 0, 0, 0, 0, 0x64

static struct ecommunity *ecom_with_dfs(int n, bool pref_300)
{
	uint8_t data[3 * ECOMMUNITY_SIZE] = { RT_65000_100 };
	uint8_t df300[] = { DF_PREF_300 };
	uint8_t df100[] = { DF_PREF_100 };

	for (int i = 0; i < n; i++)
		memcpy(data + (i + 1) * ECOMMUNITY_SIZE, pref_300 ? df300 : df100, ECOMMUNITY_SIZE);
	return ecommunity_parse(data, (n + 1) * ECOMMUNITY_SIZE, false);
}

static void multipath_df_election_test(void)
{
	static const struct {
		const char *name;
		int selected, other;
	} cases[] = {
		{ "multipath DF Election pair and pair", 2, 2 },
		{ "multipath DF Election one and one", 1, 1 },
		{ "multipath DF Election pair and one", 2, 1 },
		{ "multipath DF Election one and pair", 1, 2 },
		{ "multipath DF Election none and pair", 0, 2 },
	};

	for (size_t c = 0; c < array_size(cases); c++) {
		/* the selected path's with preference 300, the other's with 100 */
		struct ecommunity *selected = ecom_with_dfs(cases[c].selected, true);
		struct ecommunity *other = ecom_with_dfs(cases[c].other, false);
		struct ecommunity *merged, *mp;
		int df, rt, upa, df300 = 0;

		merged = ecommunity_merge(ecommunity_dup(selected), other);
		mp = ecommunity_uniq_sort(merged);
		ecommunity_free(&merged);
		mp = ecommunity_once_from_selected(mp, selected);
		count_kinds(mp, &df, &rt, &upa);
		for (uint32_t i = 0; mp && i < mp->size; i++)
			df300 += mp->val[i * ECOMMUNITY_SIZE + 7] == 0x2c;
		printf("%s: %d DF Election, %d of preference 300, %d Route Target\n",
		       cases[c].name, df, df300, rt);
		if (df == cases[c].selected && df300 == df && rt == 1) {
			printf("%s ... OK\n", cases[c].name);
		} else {
			failed++;
			printf("%s ... failed\n", cases[c].name);
		}
		ecommunity_free(&mp);
		ecommunity_unintern(&selected);
		ecommunity_unintern(&other);
	}
}

/*
 * A received attribute keeps two of these also when they are equal: a route with two says
 * something else than one with one. Any other community is there once.
 */
#define QUESTION EVPN_HO_COMMUNITY_TYPE, EVPN_HO_COMMUNITY_QUESTION, 0, 0, 10, 0, 0, 7
#define ANSWER	 EVPN_HO_COMMUNITY_TYPE, EVPN_HO_COMMUNITY_ANSWER, 0, 0, 10, 0, 0, 8
#define GOODBYE	 EVPN_HO_COMMUNITY_TYPE, EVPN_HO_COMMUNITY_GOODBYE, 0, 0, 0, 0, 0, 0
#define L2_NONE	 ECOMMUNITY_ENCODE_EVPN, ECOMMUNITY_EVPN_SUBTYPE_LAYER2_ATTR, 0, 0, 0, 0, 0, 0
#define L2_P	 ECOMMUNITY_ENCODE_EVPN, ECOMMUNITY_EVPN_SUBTYPE_LAYER2_ATTR, 0, 2, 0, 0, 0, 0

static bool is_counted(uint8_t type, uint8_t sub_type)
{
	return (type == ECOMMUNITY_ENCODE_EVPN &&
		(sub_type == ECOMMUNITY_EVPN_SUBTYPE_DF_ELECTION ||
		 sub_type == ECOMMUNITY_EVPN_SUBTYPE_LAYER2_ATTR)) ||
	       (type == EVPN_HO_COMMUNITY_TYPE &&
		(sub_type == EVPN_HO_COMMUNITY_QUESTION || sub_type == EVPN_HO_COMMUNITY_ANSWER ||
		 sub_type == EVPN_HO_COMMUNITY_GOODBYE));
}

static void counted_result(const char *name, bool ok)
{
	printf("%s ... %s\n", name, ok ? "OK" : "failed");
	failed += !ok;
}

/* What a show of the route names them. */
static void handover_str_test(void)
{
	uint8_t data[] = { QUESTION, ANSWER, GOODBYE, EVPN_HO_COMMUNITY_TYPE, 9, 0, 0, 0, 0, 0, 0 };
	struct ecommunity *ecom = ecommunity_parse(data, sizeof(data), false);
	char *str = ecommunity_ecom2str(ecom, ECOMMUNITY_FORMAT_ROUTE_MAP, 0);

	printf("handover: %s\n", str);
	counted_result("the words of a handover as text",
		       !strcmp(str,
			       "handover-question:0000.0a00.0007 handover-answer:0000.0a00.0008 handover-goodbye UNK:141, 9"));
	XFREE(MTYPE_ECOMMUNITY_STR, str);
	ecommunity_unintern(&ecom);
}

static void counted_test(void)
{
	bool two = true, one = true;

	for (unsigned int kind = 0; kind <= UINT16_MAX; kind++) {
		uint8_t data[2 * ECOMMUNITY_SIZE] = { kind >> 8, kind & 0xff, 0, 0, 10, 0, 0, 7 };
		struct ecommunity *ecom;

		memcpy(data + ECOMMUNITY_SIZE, data, ECOMMUNITY_SIZE);
		ecom = ecommunity_parse(data, sizeof(data), false);
		if (is_counted(kind >> 8, kind & 0xff))
			two &= ecom && ecom->size == 2;
		else
			one &= ecom && ecom->size == 1;
		ecommunity_unintern(&ecom);
	}
	counted_result("two equal ones of what is counted stay two", two);
	counted_result("two equal ones of any other type and sub-type are one", one);
}

/* The words of the selected path stay together, whatever the other path says. */
static void multipath_handover_test(void)
{
	uint8_t asks[] = { RT_65000_100, L2_NONE, QUESTION };
	uint8_t twice[] = { RT_65000_100, L2_NONE, QUESTION, QUESTION, ANSWER, ANSWER };
	uint8_t open[] = { RT_65000_100, L2_P };
	uint8_t none[] = { RT_65000_100 };
	const struct {
		const char *name;
		uint8_t *selected, *other;
		size_t selected_len, other_len;
	} cases[] = {
		{ "multipath handover asks beside open", asks, open, sizeof(asks), sizeof(open) },
		{ "multipath handover open beside asks", open, asks, sizeof(open), sizeof(asks) },
		{ "multipath handover pairs beside one", twice, asks, sizeof(twice), sizeof(asks) },
		{ "multipath handover one beside pairs", asks, twice, sizeof(asks), sizeof(twice) },
		{ "multipath handover nothing beside pairs", none, twice, sizeof(none),
		  sizeof(twice) },
	};

	for (size_t c = 0; c < array_size(cases); c++) {
		struct ecommunity *selected = ecommunity_parse(cases[c].selected,
							       cases[c].selected_len, false);
		struct ecommunity *other = ecommunity_parse(cases[c].other, cases[c].other_len,
							    false);
		struct ecommunity *merged, *mp;

		merged = ecommunity_merge(ecommunity_dup(selected), other);
		mp = ecommunity_uniq_sort(merged);
		ecommunity_free(&merged);
		mp = ecommunity_once_from_selected(mp, selected);
		counted_result(cases[c].name, mp && ecommunity_cmp(mp, selected));
		ecommunity_free(&mp);
		ecommunity_unintern(&selected);
		ecommunity_unintern(&other);
	}
}

/*
 * The same for the communities a receiver reads the first of: the
 * multipath route's attribute has the selected path's ARP/ND, Router's MAC
 * and MAC Mobility community alone, whichever way the two paths' sort, and
 * none when the selected path has none. Route targets stay the union.
 */
#define RT_65000_200 ECOMMUNITY_ENCODE_AS, ECOMMUNITY_ROUTE_TARGET, 0xfd, 0xe8, 0, 0, 0, 200
#define ND_O	     ECOMMUNITY_ENCODE_EVPN, ECOMMUNITY_EVPN_SUBTYPE_ND, 0x02, 0, 0, 0, 0, 0
#define ND_RO	     ECOMMUNITY_ENCODE_EVPN, ECOMMUNITY_EVPN_SUBTYPE_ND, 0x03, 0, 0, 0, 0, 0
#define RMAC_1	     ECOMMUNITY_ENCODE_EVPN, ECOMMUNITY_EVPN_SUBTYPE_ROUTERMAC, 2, 0, 0, 0, 0, 1
#define RMAC_9	     ECOMMUNITY_ENCODE_EVPN, ECOMMUNITY_EVPN_SUBTYPE_ROUTERMAC, 2, 0, 0, 0, 0, 9
#define MM_5	     ECOMMUNITY_ENCODE_EVPN, ECOMMUNITY_EVPN_SUBTYPE_MACMOBILITY, 0, 0, 0, 0, 0, 5
#define MM_7	     ECOMMUNITY_ENCODE_EVPN, ECOMMUNITY_EVPN_SUBTYPE_MACMOBILITY, 0, 0, 0, 0, 0, 7

static void multipath_first_only_test(void)
{
	uint8_t low[] = { RT_65000_100, ND_O, RMAC_1, MM_5 };
	uint8_t high[] = { RT_65000_200, ND_RO, RMAC_9, MM_7 };
	uint8_t none[] = { RT_65000_100 };
	static const struct {
		const char *name;
		int selected, other; /* 0 low, 1 high, 2 none */
		int rts;
	} cases[] = {
		{ "multipath first-only selected sorts first", 0, 1, 2 },
		{ "multipath first-only selected sorts last", 1, 0, 2 },
		{ "multipath first-only selected has none", 2, 0, 1 },
		{ "multipath first-only other has none", 1, 2, 2 },
	};
	struct {
		uint8_t *data;
		size_t len;
	} in[] = { { low, sizeof(low) }, { high, sizeof(high) }, { none, sizeof(none) } };

	for (size_t c = 0; c < array_size(cases); c++) {
		struct ecommunity *selected = ecommunity_parse(in[cases[c].selected].data,
							       in[cases[c].selected].len, false);
		struct ecommunity *other = ecommunity_parse(in[cases[c].other].data,
							    in[cases[c].other].len, false);
		struct ecommunity *merged, *mp;
		int once = 0, own = 0, rt = 0, want = 3;

		if (cases[c].selected == 2)
			want = 0;
		merged = ecommunity_merge(ecommunity_dup(selected), other);
		mp = ecommunity_uniq_sort(merged);
		ecommunity_free(&merged);
		mp = ecommunity_once_from_selected(mp, selected);
		for (uint32_t i = 0; mp && i < mp->size; i++) {
			const uint8_t *p = mp->val + i * ECOMMUNITY_SIZE;

			if (p[0] != ECOMMUNITY_ENCODE_EVPN) {
				rt += p[1] == ECOMMUNITY_ROUTE_TARGET;
				continue;
			}
			once++;
			for (uint32_t k = 0; k < selected->size; k++)
				own += !memcmp(p, selected->val + k * ECOMMUNITY_SIZE,
					       ECOMMUNITY_SIZE);
		}
		printf("%s: %d single-instance communities, %d of the selected path, %d Route Targets\n",
		       cases[c].name, once, own, rt);
		if (once == want && own == want && rt == cases[c].rts) {
			printf("%s ... OK\n", cases[c].name);
		} else {
			failed++;
			printf("%s ... failed\n", cases[c].name);
		}
		ecommunity_free(&mp);
		ecommunity_unintern(&selected);
		ecommunity_unintern(&other);
	}
}

/*
 * Two attributes merge into what a peer's attribute with the values of both
 * parses to, whichever is merged into the other: sorted, a value of both
 * once, and as many DF Election communities as there were. So a list or a
 * route with the same values compares equal and matches.
 */
#define RT_AS4_65536_1	ECOMMUNITY_ENCODE_AS4, ECOMMUNITY_ROUTE_TARGET, 0, 1, 0, 0, 0, 1
#define SOO_AS_65000_2	ECOMMUNITY_ENCODE_AS, ECOMMUNITY_SITE_ORIGIN, 0xfd, 0xe8, 0, 0, 0, 2
#define SOO_AS4_65536_2 ECOMMUNITY_ENCODE_AS4, ECOMMUNITY_SITE_ORIGIN, 0, 1, 0, 0, 0, 2
#define COLOR_100	ECOMMUNITY_ENCODE_OPAQUE, ECOMMUNITY_COLOR, 0, 0, 0, 0, 0, 100
#define ENCAP_VXLAN	ECOMMUNITY_ENCODE_OPAQUE, ECOMMUNITY_OPAQUE_SUBTYPE_ENCAP, 0, 0, 0, 0, 0, 8
#define MERGE_MAX	4

struct merge_case {
	const char *name;
	int first_size, second_size;
	uint8_t first[MERGE_MAX * ECOMMUNITY_SIZE];
	uint8_t second[MERGE_MAX * ECOMMUNITY_SIZE];
};

static const struct merge_case merge_cases[] = {
	{ "merge a four-octet and a two-octet AS value",
	  1,
	  1,
	  { RT_AS4_65536_1 },
	  { SOO_AS_65000_2 } },
	{ "merge a two-octet and a four-octet AS value", 1, 1, { RT_65000_100 }, { SOO_AS4_65536_2 } },
	{ "merge interleaved values",
	  2,
	  2,
	  { RT_65000_100, COLOR_100 },
	  { SOO_AS_65000_2, RT_AS4_65536_1 } },
	{ "merge a value both have",
	  2,
	  2,
	  { RT_65000_100, SOO_AS_65000_2 },
	  { SOO_AS_65000_2, COLOR_100 } },
	{ "merge into values in no order", 2, 1, { ENCAP_VXLAN, RT_65000_100 }, { SOO_AS_65000_2 } },
	{ "merge keeps a pair of DF Elections", 2, 1, { DF_PREF_100, DF_PREF_100 }, { RT_65000_100 } },
	{ "merge with an attribute without values", 2, 0, { RT_65000_100, COLOR_100 }, { 0 } },
};

/* An attribute with the values in the order given. */
static struct ecommunity *ecom_unsorted(const uint8_t *data, int n)
{
	struct ecommunity *ecom = ecommunity_new();
	struct ecommunity_val eval;

	for (int i = 0; i < n; i++) {
		memcpy(eval.val, data + i * ECOMMUNITY_SIZE, ECOMMUNITY_SIZE);
		ecommunity_append_val_unchecked(ecom, &eval);
	}
	return ecom;
}

static bool merges_to(const struct merge_case *c, bool swap, const struct ecommunity *want)
{
	struct ecommunity *first = ecom_unsorted(c->first, c->first_size);
	struct ecommunity *second = ecom_unsorted(c->second, c->second_size);
	struct ecommunity *into = swap ? second : first, *merged;
	bool ok;

	merged = ecommunity_merge(into, swap ? first : second);
	ok = merged == into && ecommunity_cmp(merged, want) && ecommunity_match(merged, want);
	if (!ok)
		printf("%s%s: %s, expected %s\n", c->name, swap ? ", swapped" : "",
		       ecommunity_str(merged), ecommunity_str((struct ecommunity *)want));
	ecommunity_free(&first);
	ecommunity_free(&second);
	return ok;
}

static void merge_test(const struct merge_case *c)
{
	uint8_t both[2 * MERGE_MAX * ECOMMUNITY_SIZE];
	size_t first_len = c->first_size * ECOMMUNITY_SIZE;
	size_t second_len = c->second_size * ECOMMUNITY_SIZE;
	struct ecommunity *want;
	bool ok, ok_swapped;

	memcpy(both, c->first, first_len);
	memcpy(both + first_len, c->second, second_len);
	want = ecommunity_parse(both, first_len + second_len, false);
	ok = merges_to(c, false, want);
	ok_swapped = merges_to(c, true, want);
	if (ok && ok_swapped) {
		printf("%s ... OK\n", c->name);
	} else {
		failed++;
		printf("%s ... failed\n", c->name);
	}
	ecommunity_unintern(&want);
}

/* The same for the IPv6 address specific extended communities. */
static void merge_ipv6_test(void)
{
	uint8_t both[2 * IPV6_ECOMMUNITY_SIZE] = {
		0x40, ECOMMUNITY_ROUTE_TARGET, 0x20, 0x01, [IPV6_ECOMMUNITY_SIZE - 1] = 1,
		0x00, ECOMMUNITY_ROUTE_TARGET, 0x20, 0x01, [2 * IPV6_ECOMMUNITY_SIZE - 1] = 2,
	};
	struct ecommunity *want = ecommunity_parse_ipv6(both, sizeof(both));
	struct ecommunity *a = ecommunity_parse_ipv6(both, IPV6_ECOMMUNITY_SIZE);
	struct ecommunity *b = ecommunity_parse_ipv6(both + IPV6_ECOMMUNITY_SIZE,
						     IPV6_ECOMMUNITY_SIZE);
	struct ecommunity *ab = ecommunity_merge(ecommunity_dup(a), b);
	struct ecommunity *ba = ecommunity_merge(ecommunity_dup(b), a);

	if (want->size == 2 && ecommunity_cmp(ab, want) && ecommunity_cmp(ba, want)) {
		printf("merge IPv6 values ... OK\n");
	} else {
		failed++;
		printf("merge IPv6 values ... failed\n");
	}
	ecommunity_free(&ab);
	ecommunity_free(&ba);
	ecommunity_unintern(&a);
	ecommunity_unintern(&b);
	ecommunity_unintern(&want);
}

/*
 * The Control Flags of the EVPN Layer 2 Attributes: the lowest bit is B, the
 * one above it P (RFC 8214 section 3.1). The first two values are the ones a
 * VPWS of SR OS sends.
 */
static const struct l2_attr_case {
	const char *name;
	uint8_t data[ECOMMUNITY_SIZE];
	const char *shown;
} l2_attr_cases[] = {
	{
		"primary",
		{ 0x06, 0x04, 0x00, 0x02, 0x05, 0xea, 0x00, 0x00 },
		"L2: Cflags P, MTU 1514",
	},
	{
		"backup",
		{ 0x06, 0x04, 0x00, 0x01, 0x05, 0xea, 0x00, 0x00 },
		"L2: Cflags B, MTU 1514",
	},
	{
		"neither",
		{ 0x06, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 },
		"L2: Cflags none, MTU 0",
	},
	{
		"both",
		{ 0x06, 0x04, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00 },
		"L2: Cflags PB, MTU 0",
	},
	{
		"primary with a control word",
		{ 0x06, 0x04, 0x00, 0x06, 0x00, 0x00, 0x00, 0x00 },
		"L2: Cflags PC, MTU 0",
	},
};

static void l2_attr_test(const struct l2_attr_case *t)
{
	struct ecommunity *ecom = ecommunity_parse((uint8_t *)t->data, sizeof(t->data), false);
	char *shown = ecommunity_ecom2str(ecom, ECOMMUNITY_FORMAT_DISPLAY, 0);

	if (strcmp(shown, t->shown) == 0) {
		printf("L2 attributes %s ... OK\n", t->name);
	} else {
		failed++;
		printf("L2 attributes %s ... failed: %s\n", t->name, shown);
	}
	XFREE(MTYPE_ECOMMUNITY_STR, shown);
	ecommunity_unintern(&ecom);
}

#undef MERGE_MAX
#undef ENCAP_VXLAN
#undef COLOR_100
#undef SOO_AS4_65536_2
#undef SOO_AS_65000_2
#undef RT_AS4_65536_1
#undef MM_7
#undef MM_5
#undef RMAC_9
#undef RMAC_1
#undef ND_RO
#undef ND_O
#undef RT_65000_200
#undef DF_PREF_100
#undef DF_PREF_300
#undef RT_65000_100
#undef UPA

int main(void)
{
	int i = 0;
	ecommunity_init();
	while (test_segments[i].name)
		parse_test(&test_segments[i++]);
	for (i = 0; lb_segments[i].name; i++)
		lb_display_test(&lb_segments[i]);

	i = 0;
	while (color_segments[i].name)
		color_test(&color_segments[i++]);

	for (i = 0; redirect_vrf_cases[i].description; i++)
		redirect_vrf_test(&redirect_vrf_cases[i]);

	for (i = 0; str_segments[i].str; i++)
		str_test(&str_segments[i]);

	repeated_df_election_test();
	multipath_df_election_test();
	multipath_first_only_test();
	counted_test();
	multipath_handover_test();
	handover_str_test();
	for (size_t c = 0; c < array_size(merge_cases); c++)
		merge_test(&merge_cases[c]);
	merge_ipv6_test();
	for (size_t c = 0; c < array_size(l2_attr_cases); c++)
		l2_attr_test(&l2_attr_cases[c]);

	printf("failures: %d\n", failed);
	// printf ("aspath count: %ld\n", aspath_count());
	return failed;
	// return (failed + aspath_count());
}
