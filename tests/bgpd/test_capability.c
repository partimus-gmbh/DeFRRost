// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (C) 2007 Sun Microsystems, Inc.
 */

#include <zebra.h>

#include "qobj.h"
#include "vty.h"
#include "stream.h"
#include "privs.h"
#include "memory.h"
#include "queue.h"
#include "filter.h"
#include "frr_pthread.h"

#include "bgpd/bgpd.c"
#include "bgpd/bgp_open.h"
#include "bgpd/bgp_debug.h"
#include "bgpd/bgp_gr_kept.h"
#include "bgpd/bgp_packet.h"
#include "tests/bgpd/test_bgp_schema.h"

#define VT100_RESET "\x1b[0m"
#define VT100_RED "\x1b[31m"
#define VT100_GREEN "\x1b[32m"
#define VT100_YELLOW "\x1b[33m"

#define CAPABILITY 0
#define DYNCAP     1
#define OPT_PARAM  2

/* need these to link in libbgp */
struct zebra_privs_t bgpd_privs = {};
struct event_loop *master = NULL;

static int failed = 0;
static int tty = 0;

/* test segments to parse and validate, and use for other tests */
static struct test_segment {
	const char *name;
	const char *desc;
	const uint8_t data[1024];
	int len;
#define SHOULD_PARSE	0
#define SHOULD_ERR	-1
	int parses;    /* whether it should parse or not */
	as_t peek_for; /* what peek_for_as4_capability should say */

	/* AFI/SAFI validation */
	int validate_afi;
	iana_afi_t afi;
	iana_safi_t safi;
#define VALID_AFI 1
#define INVALID_AFI 0
	int afi_valid;

	/* Paths-Limit validation */
	int validate_paths_limit;
	uint16_t paths_limit_ipv4;
	uint16_t paths_limit_ipv6;
} test_segments[] = {
	/* 0 */
	{
		"caphdr",
		"capability header, and no more",
		{CAPABILITY_CODE_REFRESH, 0x0},
		2,
		SHOULD_PARSE,
	},
	/* 1 */
	{
		"nodata",
		"header, no data but length says there is",
		{0x1, 0xa},
		2,
		SHOULD_ERR,
	},
	/* 2 */
	{
		"padded",
		"valid, with padding",
		{CAPABILITY_CODE_REFRESH, 0x2, 0x0, 0x0},
		4,
		SHOULD_PARSE,
	},
	/* 3 */
	{
		"minsize",
		"violates minsize requirement",
		{CAPABILITY_CODE_ORF, 0x2, 0x0, 0x0},
		4,
		SHOULD_ERR,
	},
	{NULL, NULL, {0}, 0, 0},
};

static struct test_segment mp_segments[] = {
	{
		"MP4",
		"MP IP/Uni",
		{0x1, 0x4, 0x0, 0x1, 0x0, 0x1},
		6,
		SHOULD_PARSE,
		0,
		1,
		IANA_AFI_IPV4,
		IANA_SAFI_UNICAST,
		VALID_AFI,
	},
	{
		"MPv6",
		"MP IPv6/Uni",
		{0x1, 0x4, 0x0, 0x2, 0x0, 0x1},
		6,
		SHOULD_PARSE,
		0,
		1,
		IANA_AFI_IPV6,
		IANA_SAFI_UNICAST,
		VALID_AFI,
	},
	/* 5 */
	{
		"MP2",
		"MP IP/Multicast",
		{CAPABILITY_CODE_MP, 0x4, 0x0, 0x1, 0x0, 0x2},
		6,
		SHOULD_PARSE,
		0,
		1,
		IANA_AFI_IPV4,
		IANA_SAFI_MULTICAST,
		VALID_AFI,
	},
	/* 6 */
	{
		"MP3",
		"MP IP6/MPLS-labeled VPN",
		{CAPABILITY_CODE_MP, 0x4, 0x0, 0x2, 0x0, 0x80},
		6,
		SHOULD_PARSE,
		0,
		1,
		IANA_AFI_IPV6,
		IANA_SAFI_MPLS_VPN,
		VALID_AFI,
	},
	/* 7 */
	{
		"MP5",
		"MP IP6/MPLS-VPN",
		{CAPABILITY_CODE_MP, 0x4, 0x0, 0x2, 0x0, 0x4},
		6,
		SHOULD_PARSE,
		0,
		1,
		IANA_AFI_IPV6,
		IANA_SAFI_MPLS_VPN,
		VALID_AFI,
	},
	/* 8 */
	{
		"MP6",
		"MP IP4/MPLS-labeled VPN",
		{CAPABILITY_CODE_MP, 0x4, 0x0, 0x1, 0x0, 0x80},
		6,
		SHOULD_PARSE,
		0,
		1,
		IANA_AFI_IPV4,
		IANA_SAFI_MPLS_VPN,
		VALID_AFI,
	},
	/* 10 */
	{
		"MP8",
		"MP unknown AFI/SAFI",
		{CAPABILITY_CODE_MP, 0x4, 0x0, 0xa, 0x0, 0x81},
		6,
		SHOULD_PARSE,
		0,
		1,
		0xa,
		0x81,
		INVALID_AFI, /* parses, but unknown */
	},
	/* 11 */
	{
		"MP-short",
		"MP IP4/Unicast, length too short (< minimum)",
		{CAPABILITY_CODE_MP, 0x2, 0x0, 0x1, 0x0, 0x1},
		6,
		SHOULD_ERR,
	},
	/* 12 */
	{
		"MP-overflow",
		"MP IP4/Unicast, length too long",
		{CAPABILITY_CODE_MP, 0x6, 0x0, 0x1, 0x0, 0x1},
		6,
		SHOULD_ERR,
		0,
		1,
		IANA_AFI_IPV4,
		IANA_SAFI_UNICAST,
		VALID_AFI,
	},
	{NULL, NULL, {0}, 0, 0}};

static struct test_segment misc_segments[] =
	{
		/* 13 */
		{
			"ORF",
			"ORF, simple, single entry, single tuple",
			{/* hdr */ CAPABILITY_CODE_ORF, 0x7,
			 /* mpc */ 0x0, 0x1, 0x0, 0x1,
			 /* num */ 0x1,
			 /* tuples */ 0x40, 0x3},
			9,
			SHOULD_PARSE,
		},
		/* 14 */
		{
			"ORF-many",
			"ORF, multi entry/tuple",
			{
				/* hdr */ CAPABILITY_CODE_ORF,
				0x21,
				/* mpc */ 0x0,
				0x1,
				0x0,
				0x1,
				/* num */ 0x3,
				/* tuples */ 0x40,
				ORF_MODE_BOTH,
				0x80,
				ORF_MODE_RECEIVE,
				0x80,
				ORF_MODE_SEND,
				/* mpc */ 0x0,
				0x2,
				0x0,
				0x1,
				/* num */ 0x3,
				/* tuples */ 0x40,
				ORF_MODE_BOTH,
				0x80,
				ORF_MODE_RECEIVE,
				0x80,
				ORF_MODE_SEND,
				/* mpc */ 0x0,
				0x2,
				0x0,
				0x2,
				/* num */ 0x3,
				/* tuples */ 0x40,
				ORF_MODE_RECEIVE,
				0x80,
				ORF_MODE_SEND,
				0x80,
				ORF_MODE_BOTH,
			},
			35,
			SHOULD_PARSE,
		},
		/* 15 */
		{
			"ORFlo",
			"ORF, multi entry/tuple, hdr length too short",
			{
				/* hdr */ CAPABILITY_CODE_ORF,
				0x15,
				/* mpc */ 0x0,
				0x1,
				0x0,
				0x1,
				/* num */ 0x3,
				/* tuples */ 0x40,
				0x3,
				0x80,
				0x1,
				0x80,
				0x2,
				/* mpc */ 0x0,
				0x1,
				0x0,
				0x1,
				/* num */ 0x3,
				/* tuples */ 0x40,
				0x3,
				0x80,
				0x1,
				0x80,
				0x2,
				/* mpc */ 0x0,
				0x2,
				0x0,
				0x2,
				/* num */ 0x3,
				/* tuples */ 0x40,
				0x3,
				0x80,
				0x1,
				0x80,
				0x2,
			},
			35,
			SHOULD_ERR, /* It should error on invalid
				       Route-Refresh.. */
		},
		/* 16 */
		{"ORFlu",
		 "ORF, multi entry/tuple, length too long",
		 {
			 /* hdr */ 0x3,
			 0x22,
			 /* mpc */ 0x0,
			 0x1,
			 0x0,
			 0x1,
			 /* num */ 0x3,
			 /* tuples */ 0x40,
			 0x3,
			 0x80,
			 0x1,
			 0x80,
			 0x2,
			 /* mpc */ 0x0,
			 0x2,
			 0x0,
			 0x1,
			 /* num */ 0x3,
			 /* tuples */ 0x40,
			 0x3,
			 0x80,
			 0x1,
			 0x80,
			 0x2,
			 /* mpc */ 0x0,
			 0x2,
			 0x0,
			 0x2,
			 /* num */ 0x3,
			 /* tuples */ 0x40,
			 0x3,
			 0x80,
			 0x1,
			 0x80,
			 0x2,
		 },
		 35,
		 SHOULD_ERR},
		/* 17 */
		{
			"ORFnu",
			"ORF, multi entry/tuple, entry number too long",
			{
				/* hdr */ 0x3,
				0x21,
				/* mpc */ 0x0,
				0x1,
				0x0,
				0x1,
				/* num */ 0x3,
				/* tuples */ 0x40,
				0x3,
				0x80,
				0x1,
				0x80,
				0x2,
				/* mpc */ 0x0,
				0x2,
				0x0,
				0x1,
				/* num */ 0x4,
				/* tuples */ 0x40,
				0x3,
				0x80,
				0x1,
				0x80,
				0x2,
				/* mpc */ 0x0,
				0x2,
				0x0,
				0x2,
				/* num */ 0x3,
				/* tuples */ 0x40,
				0x3,
				0x80,
				0x1,
				0x80,
				0x2,
			},
			35,
			SHOULD_PARSE, /* parses, but last few tuples should be
					 gibberish */
		},
		/* 18 */
		{
			"ORFno",
			"ORF, multi entry/tuple, entry number too short",
			{
				/* hdr */ 0x3,
				0x21,
				/* mpc */ 0x0,
				0x1,
				0x0,
				0x1,
				/* num */ 0x3,
				/* tuples */ 0x40,
				0x3,
				0x80,
				0x1,
				0x80,
				0x2,
				/* mpc */ 0x0,
				0x2,
				0x0,
				0x1,
				/* num */ 0x1,
				/* tuples */ 0x40,
				0x3,
				0x80,
				0x1,
				0x80,
				0x2,
				/* mpc */ 0x0,
				0x2,
				0x0,
				0x2,
				/* num */ 0x3,
				/* tuples */ 0x40,
				0x3,
				0x80,
				0x1,
				0x80,
				0x2,
			},
			35,
			SHOULD_PARSE, /* Parses, but should get gibberish
					 afi/safis */
		},
		/* 17 */
		{
			"ORFpad",
			"ORF, multi entry/tuple, padded to align",
			{
				/* hdr */ 0x3,
				0x22,
				/* mpc */ 0x0,
				0x1,
				0x0,
				0x1,
				/* num */ 0x3,
				/* tuples */ 0x40,
				0x3,
				0x80,
				0x1,
				0x80,
				0x2,
				/* mpc */ 0x0,
				0x2,
				0x0,
				0x1,
				/* num */ 0x3,
				/* tuples */ 0x40,
				0x3,
				0x80,
				0x1,
				0x80,
				0x2,
				/* mpc */ 0x0,
				0x2,
				0x0,
				0x2,
				/* num */ 0x3,
				/* tuples */ 0x40,
				0x3,
				0x80,
				0x1,
				0x80,
				0x2,
				0x00,
			},
			36,
			SHOULD_PARSE,
		},
		/* 19 */
		{
			"AS4",
			"AS4 capability",
			{0x41, 0x4, 0xab, 0xcd, 0xef,
			 0x12}, /* AS: 2882400018 */
			6,
			SHOULD_PARSE,
			2882400018,
		},
		{
			"AS4",
			"AS4 capability: short",
			{0x41, 0x4, 0xab, 0xcd, 0xef}, /* AS: 2882400018 */
			5,
			SHOULD_ERR,
		},
		{
			"AS4",
			"AS4 capability: long",
			{0x41, 0x4, 0xab, 0xcd, 0xef, 0x12, 0x12},
			7,
			SHOULD_ERR,
			2882400018,
		},
		{
			"GR",
			"GR capability",
			{
				/* hdr */ CAPABILITY_CODE_RESTART, 0xe,
				/* R-bit, time */ 0xf1, 0x12,
				/* afi */ 0x0, 0x1,
				/* safi */ 0x1,
				/* flags */ 0xf,
				/* afi */ 0x0, 0x2,
				/* safi */ 0x1,
				/* flags */ 0x0,
				/* afi */ 0x0, 0x2,
				/* safi */ 0x2,
				/* flags */ 0x1,
			},
			16,
			SHOULD_PARSE,
		},
		{
			"GR-short",
			"GR capability, but header length too short",
			{
				/* hdr */ 0x40, 0xa,
				/* R-bit, time */ 0xf1, 0x12,
				/* afi */ 0x0, 0x1,
				/* safi */ 0x1,
				/* flags */ 0xf,
				/* afi */ 0x0, 0x2,
				/* safi */ 0x1,
				/* flags */ 0x0,
				/* afi */ 0x0, 0x2,
				/* safi */ 0x2,
				/* flags */ 0x1,
			},
			15 /* array is 16 though */,
			SHOULD_ERR,
		},
		{
			"GR-long",
			"GR capability, but header length too long",
			{
				/* hdr */ 0x40, 0xf,
				/* R-bit, time */ 0xf1, 0x12,
				/* afi */ 0x0, 0x1,
				/* safi */ 0x1,
				/* flags */ 0xf,
				/* afi */ 0x0, 0x2,
				/* safi */ 0x1,
				/* flags */ 0x0,
				/* afi */ 0x0, 0x2,
				/* safi */ 0x2,
				/* flags */ 0x01,
			},
			16,
			SHOULD_ERR,
		},
		{
			"GR-trunc",
			"GR capability, but truncated",
			{
				/* hdr */ 0x40, 0xf,
				/* R-bit, time */ 0xf1, 0x12,
				/* afi */ 0x0, 0x1,
				/* safi */ 0x1,
				/* flags */ 0xf,
				/* afi */ 0x0, 0x2,
				/* safi */ 0x1,
				/* flags */ 0x0,
				/* afi */ 0x0, 0x2,
				/* safi */ 0x2,
				/* flags */ 0x1,
			},
			15,
			SHOULD_ERR,
		},
		{
			"GR-empty",
			"GR capability, but empty.",
			{
				/* hdr */ 0x40, 0x0,
			},
			2,
			SHOULD_ERR,
		},
		{
			"MP-empty",
			"MP capability, but empty.",
			{
				/* hdr */ 0x1, 0x0,
			},
			2,
			SHOULD_ERR,
		},
		{
			"ORF-empty",
			"ORF capability, but empty.",
			{
				/* hdr */ 0x3, 0x0,
			},
			2,
			SHOULD_ERR,
		},
		{
			"AS4-empty",
			"AS4 capability, but empty.",
			{
				/* hdr */ 0x41, 0x0,
			},
			2,
			SHOULD_ERR,
		},
		{
			"dyn-empty",
			"Dynamic capability, but empty.",
			{
				/* hdr */ 0x42, 0x0,
			},
			2,
			SHOULD_PARSE,
		},
		{
			"dyn-old",
			"Dynamic capability (deprecated version)",
			{CAPABILITY_CODE_DYNAMIC, 0x0},
			2,
			SHOULD_PARSE,
		},
		{
			"Role",
			"Role capability",
			{
				/* hdr */ 0x9, 0x1,
				0x1,
			},
			3,
			SHOULD_PARSE,
		},
		{
			"Role-long",
			"Role capability, but too long",
			{
				/* hdr */ 0x9, 0x4,
				0x0, 0x0, 0x0, 0x1,
			},
			6,
			SHOULD_ERR,
		},
		{
			"Role-empty",
			"Role capability, but empty.",
			{
				/* hdr */ 0x9, 0x0,
			},
			2,
			SHOULD_ERR,
		},
		{NULL, NULL, {0}, 0, 0}};

/* DYNAMIC message */
struct test_segment dynamic_cap_msgs[] = {
	/* an MP action resets the session: the families are the OPEN's */
	{
		"DynCap",
		"Dynamic Capability Message, IP/Multicast",
		{ 0x0, 0x1, 0x4, 0x0, 0x1, 0x0, 0x2 },
		7,
		SHOULD_ERR,
	},
	{
		"DynCapLong",
		"Dynamic Capability Message, IP/Multicast, truncated",
		{ 0x0, 0x1, 0x4, 0x0, 0x1, 0x0, 0x2 },
		5,
		SHOULD_ERR,
	},
	{
		"DynCapPadded",
		"Dynamic Capability Message, IP/Multicast, padded",
		{ 0x0, 0x1, 0x4, 0x0, 0x1, 0x0, 0x2, 0x0 },
		8,
		SHOULD_ERR, /* No way to tell padding from data.. */
	},
	{
		"DynCapMPCpadded",
		"Dynamic Capability Message, IP/Multicast, cap data padded",
		{ 0x0, 0x1, 0x5, 0x0, 0x1, 0x0, 0x2, 0x0 },
		8,
		SHOULD_PARSE, /* the length check ignores it before the MP action */
	},
	{
		"DynCapMPCoverflow",
		"Dynamic Capability Message, IP/Multicast, cap data != length",
		{ 0x0, 0x1, 0x3, 0x0, 0x1, 0x0, 0x2, 0x0 },
		8,
		SHOULD_ERR,
	},
	{ NULL, NULL, { 0 }, 0, 0 }
};

/* Paths-Limit capability with more than one tuple for the same AFI/SAFI */
static struct test_segment paths_limit_dup_msgs[] = {
	{
		.name = "PathsLimit-dup",
		.desc = "Paths-Limit capability, same AFI/SAFI twice",
		.data = {
			0x02, 0x0a, CAPABILITY_CODE_ADDPATH, 0x08,
			0x00, 0x01, 0x01, 0x03, /* IPv4/Uni, send/receive */
			0x00, 0x02, 0x01, 0x03, /* IPv6/Uni, send/receive */
			0x02, 0x11, CAPABILITY_CODE_PATHS_LIMIT, 0x0f,
			0x00, 0x01, 0x01, 0x00, 0x05, /* IPv4/Uni, 5 */
			0x00, 0x01, 0x01, 0x00, 0x09, /* IPv4/Uni, 9 */
			0x00, 0x02, 0x01, 0x00, 0x07, /* IPv6/Uni, 7 */
		},
		.len = 31,
		.parses = SHOULD_PARSE,
	},
	{
		.name = "PathsLimit-dup-caps",
		.desc = "Two Paths-Limit capabilities, same AFI/SAFI in both",
		.data = {
			0x02, 0x0a, CAPABILITY_CODE_ADDPATH, 0x08,
			0x00, 0x01, 0x01, 0x03, /* IPv4/Uni, send/receive */
			0x00, 0x02, 0x01, 0x03, /* IPv6/Uni, send/receive */
			0x02, 0x07, CAPABILITY_CODE_PATHS_LIMIT, 0x05,
			0x00, 0x01, 0x01, 0x00, 0x05, /* IPv4/Uni, 5 */
			0x02, 0x0c, CAPABILITY_CODE_PATHS_LIMIT, 0x0a,
			0x00, 0x01, 0x01, 0x00, 0x09, /* IPv4/Uni, 9 */
			0x00, 0x02, 0x01, 0x00, 0x07, /* IPv6/Uni, 7 */
		},
		.len = 35,
		.parses = SHOULD_PARSE,
	},
	{
		.name = "DynCapPathsLimit-dup",
		.desc = "Dynamic Capability Message, Paths-Limit, same AFI/SAFI twice",
		.data = {
			CAPABILITY_ACTION_SET, CAPABILITY_CODE_PATHS_LIMIT, 0x0a,
			0x00, 0x01, 0x01, 0x00, 0x05, /* IPv4/Uni, 5 */
			0x00, 0x01, 0x01, 0x00, 0x09, /* IPv4/Uni, 9 */
		},
		.len = 13,
		.parses = SHOULD_PARSE,
	},
	{
		.name = "DynCapPathsLimit-update",
		.desc = "Dynamic Capability Message, Paths-Limit, update AFI/SAFI from previous message",
		.data = {
			CAPABILITY_ACTION_SET, CAPABILITY_CODE_PATHS_LIMIT, 0x05,
			0x00, 0x01, 0x01, 0x00, 0x09, /* IPv4/Uni, 9 */
		},
		.len = 8,
		.parses = SHOULD_PARSE,
	},
	{
		.name = "PathsLimit-zero",
		.desc = "Paths-Limit capability, zero limit, then same AFI/SAFI again",
		.data = {
			0x02, 0x06, CAPABILITY_CODE_ADDPATH, 0x04,
			0x00, 0x01, 0x01, 0x03, /* IPv4/Uni, send/receive */
			0x02, 0x0c, CAPABILITY_CODE_PATHS_LIMIT, 0x0a,
			0x00, 0x01, 0x01, 0x00, 0x00, /* IPv4/Uni, 0 */
			0x00, 0x01, 0x01, 0x00, 0x0a, /* IPv4/Uni, 10 */
		},
		.len = 22,
		.parses = SHOULD_PARSE,
	},
	{
		.name = "DynCapPathsLimit-zero",
		.desc = "Dynamic Capability Message, Paths-Limit, zero limit, then same AFI/SAFI again",
		.data = {
			CAPABILITY_ACTION_SET, CAPABILITY_CODE_PATHS_LIMIT, 0x0a,
			0x00, 0x01, 0x01, 0x00, 0x00, /* IPv4/Uni, 0 */
			0x00, 0x01, 0x01, 0x00, 0x0a, /* IPv4/Uni, 10 */
		},
		.len = 13,
		.parses = SHOULD_PARSE,
	},
	{
		.name = "DynCapPathsLimit-dup-caps",
		.desc = "Dynamic Capability Message, two Paths-Limit capabilities, same AFI/SAFI in both",
		.data = {
			CAPABILITY_ACTION_SET, CAPABILITY_CODE_PATHS_LIMIT, 0x05,
			0x00, 0x01, 0x01, 0x00, 0x01, /* IPv4/Uni, 1 */
			CAPABILITY_ACTION_SET, CAPABILITY_CODE_PATHS_LIMIT, 0x05,
			0x00, 0x01, 0x01, 0x00, 0x05, /* IPv4/Uni, 5 */
		},
		.len = 16,
		.parses = SHOULD_PARSE,
	},
	{
		.name = "DynCapPathsLimit-unset-set",
		.desc = "Dynamic Capability Message, Paths-Limit SET, UNSET and SET again",
		.data = {
			CAPABILITY_ACTION_SET, CAPABILITY_CODE_PATHS_LIMIT, 0x05,
			0x00, 0x01, 0x01, 0x00, 0x01, /* IPv4/Uni, 1 */
			CAPABILITY_ACTION_UNSET, CAPABILITY_CODE_PATHS_LIMIT, 0x05,
			0x00, 0x01, 0x01, 0x00, 0x01, /* IPv4/Uni, 1 */
			CAPABILITY_ACTION_SET, CAPABILITY_CODE_PATHS_LIMIT, 0x05,
			0x00, 0x01, 0x01, 0x00, 0x05, /* IPv4/Uni, 5 */
		},
		.len = 24,
		.parses = SHOULD_PARSE,
	},
	{
		.name = "DynCapPathsLimit-zero-keep",
		.desc = "Dynamic Capability Message, Paths-Limit SET with zero limit keeps the old limit",
		.data = {
			CAPABILITY_ACTION_SET, CAPABILITY_CODE_PATHS_LIMIT, 0x05,
			0x00, 0x01, 0x01, 0x00, 0x00, /* IPv4/Uni, 0 */
		},
		.len = 8,
		.parses = SHOULD_PARSE,
	},
	{
		.name = "DynCapPathsLimit-remove-unset",
		.desc = "Dynamic Capability Message, Paths-Limit removed, UNSET",
		.data = {
			CAPABILITY_ACTION_UNSET, CAPABILITY_CODE_PATHS_LIMIT, 0x05,
			0x00, 0x01, 0x01, 0x00, 0x05, /* IPv4/Uni, 5 */
		},
		.len = 8,
		.parses = SHOULD_PARSE,
	},
	{
		.name = "DynCapPathsLimit-remove-set",
		.desc = "Dynamic Capability Message, Paths-Limit removed, SET with zero limit",
		.data = {
			CAPABILITY_ACTION_SET, CAPABILITY_CODE_PATHS_LIMIT, 0x05,
			0x00, 0x01, 0x01, 0x00, 0x00, /* IPv4/Uni, 0 */
		},
		.len = 8,
		.parses = SHOULD_PARSE,
	},
};

/*
 * SAFI in Dynamic Capability Messages is an IANA value. Wire SAFI 4 is
 * labeled-unicast (SAFI_ENCAP internally), 128 is MPLS VPN, and 70 is EVPN
 * (not internal values at all).
 */
static struct test_segment dyncap_safi_msg = {
	.name = "DynCap-SAFI",
	.desc = "Dynamic Capability Message, GR, LLGR and Paths-Limit with IANA SAFIs",
	.data = {
		CAPABILITY_ACTION_SET, CAPABILITY_CODE_RESTART, 0x0a,
		0x00, 0x78, /* restart time 120 */
		0x00, 0x01, 0x04, 0x80, /* IPv4/LU, F-bit */
		0x00, 0x01, 0x80, 0x80, /* IPv4/VPN, F-bit */
		CAPABILITY_ACTION_SET, CAPABILITY_CODE_LLGR, 0x0e,
		0x00, 0x01, 0x04, 0x80, 0x00, 0x00, 0x3c, /* IPv4/LU, 60 */
		0x00, 0x01, 0x80, 0x80, 0x00, 0x00, 0x3c, /* IPv4/VPN, 60 */
		CAPABILITY_ACTION_SET, CAPABILITY_CODE_PATHS_LIMIT, 0x0f,
		0x00, 0x01, 0x04, 0x00, 0x03, /* IPv4/LU, 3 */
		0x00, 0x01, 0x80, 0x00, 0x04, /* IPv4/VPN, 4 */
		0x00, 0x19, 0x46, 0x00, 0x06, /* L2VPN/EVPN, 6 */
	},
	.len = 48,
	.parses = SHOULD_PARSE,
};

static void dyncap_safi_test(struct peer *peer, struct test_segment *t)
{
	struct {
		afi_t afi;
		safi_t safi;
		bool gr;
		uint16_t limit;
	} checks[] = {
		{ AFI_IP, SAFI_LABELED_UNICAST, true, 3 },
		{ AFI_IP, SAFI_MPLS_VPN, true, 4 },
		{ AFI_L2VPN, SAFI_EVPN, false, 6 },
		{ AFI_IP, SAFI_ENCAP, false, 0 },
	};
	uint32_t gr_flags = PEER_CAP_RESTART_AF_RCV | PEER_CAP_LLGR_AF_RCV;
	int oldfailed = failed;
	afi_t afi;
	safi_t safi;
	int ret;

	SET_FLAG(peer->cap, PEER_CAP_ADDPATH_RCV);
	FOREACH_AFI_SAFI (afi, safi) {
		UNSET_FLAG(peer->af_cap[afi][safi], gr_flags | PEER_CAP_PATHS_LIMIT_AF_RCV);
		peer->addpath_paths_limit[afi][safi].receive = 0;
	}
	/* the families the OPEN negotiated, each with its ADD-PATH */
	for (size_t i = 0; i < array_size(checks); i++) {
		peer->afc_nego[checks[i].afi][checks[i].safi] = 1;
		SET_FLAG(peer->af_cap[checks[i].afi][checks[i].safi], PEER_CAP_ADDPATH_AF_RX_RCV);
	}

	stream_reset(peer->connection->curr);
	stream_write(peer->connection->curr, t->data, t->len);

	printf("%s: %s\n", t->name, t->desc);

	ret = bgp_capability_receive(peer->connection, t->len);
	ret = (ret == BGP_Stop) ? SHOULD_ERR : SHOULD_PARSE;
	printf("parsed?: %s\n", ret ? "no" : "yes");
	if (ret != t->parses)
		failed++;

	for (size_t i = 0; i < array_size(checks); i++) {
		bool gr = (peer->af_cap[checks[i].afi][checks[i].safi] & gr_flags) == gr_flags;
		uint16_t limit = peer->addpath_paths_limit[checks[i].afi][checks[i].safi].receive;

		printf("%s/%s: GR/LLGR %s (expected %s), Paths-Limit %u (expected %u)\n",
		       afi2str(checks[i].afi), safi2str(checks[i].safi), gr ? "yes" : "no",
		       checks[i].gr ? "yes" : "no", limit, checks[i].limit);

		if (gr != checks[i].gr || limit != checks[i].limit)
			failed++;
	}

	if (tty)
		printf("%s", (failed > oldfailed) ? VT100_RED "failed!" VT100_RESET
						  : VT100_GREEN "OK" VT100_RESET);
	else
		printf("%s", (failed > oldfailed) ? "failed!" : "OK");

	if (failed)
		printf(" (%u)", failed);

	printf("\n\n");
}

static void paths_limit_dup_test(struct peer *peer, struct test_segment *t, int type, bool reset,
				 uint16_t expected_ipv4, uint16_t expected_ipv6)
{
	struct {
		afi_t afi;
		safi_t safi;
		uint16_t expected;
	} checks[] = {
		{ AFI_IP, SAFI_UNICAST, expected_ipv4 },
		{ AFI_IP6, SAFI_UNICAST, expected_ipv6 },
	};
	int oldfailed = failed;
	int capability = 0;
	afi_t afi;
	safi_t safi;
	int ret;

	/* Forget Add-Path and Paths-Limit capabilities from previous tests */
	if (reset) {
		UNSET_FLAG(peer->cap, PEER_CAP_ADDPATH_RCV | PEER_CAP_PATHS_LIMIT_RCV);
		FOREACH_AFI_SAFI (afi, safi) {
			UNSET_FLAG(peer->af_cap[afi][safi], PEER_CAP_ADDPATH_AF_RX_RCV |
								    PEER_CAP_ADDPATH_AF_TX_RCV |
								    PEER_CAP_PATHS_LIMIT_AF_RCV);
			peer->addpath_paths_limit[afi][safi].receive = 0;
		}
	}

	stream_reset(peer->connection->curr);
	stream_write(peer->connection->curr, t->data, t->len);

	printf("%s: %s\n", t->name, t->desc);

	if (type == OPT_PARAM) {
		ret = bgp_open_option_parse(peer->connection, t->len, &capability);
	} else {
		/* Add-Path capability of both families is received in OPEN */
		SET_FLAG(peer->cap, PEER_CAP_ADDPATH_RCV);
		for (size_t i = 0; i < array_size(checks); i++) {
			peer->afc_nego[checks[i].afi][checks[i].safi] = 1;
			SET_FLAG(peer->af_cap[checks[i].afi][checks[i].safi],
				 PEER_CAP_ADDPATH_AF_RX_RCV | PEER_CAP_ADDPATH_AF_TX_RCV);
		}
		ret = bgp_capability_receive(peer->connection, t->len);
	}

	if (ret != -1)
		ret = (ret == BGP_Stop) ? -1 : 0;

	printf("parsed?: %s\n", ret ? "no" : "yes");
	if (ret != t->parses)
		failed++;

	for (size_t i = 0; i < array_size(checks); i++) {
		uint16_t limit = peer->addpath_paths_limit[checks[i].afi][checks[i].safi].receive;

		printf("Paths-Limit: %s/%s: limit %u (expected %u)\n", afi2str(checks[i].afi),
		       safi2str(checks[i].safi), limit, checks[i].expected);

		if (limit != checks[i].expected)
			failed++;
	}

	if (tty)
		printf("%s", (failed > oldfailed) ? VT100_RED "failed!" VT100_RESET
						  : VT100_GREEN "OK" VT100_RESET);
	else
		printf("%s", (failed > oldfailed) ? "failed!" : "OK");

	if (failed)
		printf(" (%u)", failed);

	printf("\n\n");
}

/* Entire Optional-Parameters block */
struct test_segment opt_params[] = {
	{
		"Cap-singlets",
		"One capability per Optional-Param",
		{
			0x02, 0x06, 0x01, 0x04,
			0x00, 0x01, 0x00, 0x01, /* MP IPv4/Uni */
			0x02, 0x06, 0x01, 0x04,
			0x00, 0x02, 0x00, 0x01, /* MP IPv6/Uni */
			0x02, 0x02, 0x80, 0x00, /* RR (old) */
			0x02, 0x02, 0x02, 0x00, /* RR */
		},
		24,
		SHOULD_PARSE,
	},
	{
		"Cap-series",
		"Series of capability, one Optional-Param",
		{
			0x02, 0x10, 0x01, 0x04, 0x00, 0x01, 0x00,
			0x01,				    /* MP IPv4/Uni */
			0x01, 0x04, 0x00, 0x02, 0x00, 0x01, /* MP IPv6/Uni */
			0x80, 0x00,			    /* RR (old) */
			0x02, 0x00,			    /* RR */
		},
		18,
		SHOULD_PARSE,
	},
	{
		"AS4more",
		"AS4 capability after other caps (singlets)",
		{
			0x02, 0x06, 0x01, 0x04,
			0x00, 0x01, 0x00, 0x01, /* MP IPv4/Uni */
			0x02, 0x06, 0x01, 0x04,
			0x00, 0x02, 0x00, 0x01, /* MP IPv6/Uni */
			0x02, 0x02, 0x80, 0x00, /* RR (old) */
			0x02, 0x02, 0x02, 0x00, /* RR */
			0x02, 0x06, 0x41, 0x04,
			0x00, 0x03, 0x00, 0x06 /* AS4: 1996614 */
		},
		32,
		SHOULD_PARSE,
		196614,
	},
	{
		"AS4series",
		"AS4 capability, in series of capabilities",
		{
			0x02, 0x16, 0x01, 0x04, 0x00, 0x01,
			0x00, 0x01,			    /* MP IPv4/Uni */
			0x01, 0x04, 0x00, 0x02, 0x00, 0x01, /* MP IPv6/Uni */
			0x80, 0x00,			    /* RR (old) */
			0x02, 0x00,			    /* RR */
			0x41, 0x04, 0x00, 0x03, 0x00, 0x06  /* AS4: 1996614 */
		},
		24,
		SHOULD_PARSE,
		196614,
	},
	{
		"AS4real",
		"AS4 capability, in series of capabilities",
		{
			0x02, 0x06, 0x01, 0x04,
			0x00, 0x01, 0x00, 0x01, /* MP IPv4/uni */
			0x02, 0x06, 0x01, 0x04,
			0x00, 0x02, 0x00, 0x01, /* MP IPv6/uni */
			0x02, 0x02, 0x80, 0x00, /* RR old */
			0x02, 0x02, 0x02, 0x00, /* RR */
			0x02, 0x06, 0x41, 0x04,
			0x00, 0x03, 0x00, 0x06, /* AS4 */
		},
		32,
		SHOULD_PARSE,
		196614,
	},
	{
		"AS4real2",
		"AS4 capability, in series of capabilities",
		{
			0x02, 0x06, 0x01, 0x04, 0x00, 0x01, 0x00, 0x01, 0x02,
			0x06, 0x01, 0x04, 0x00, 0x02, 0x00, 0x01, 0x02, 0x02,
			0x80, 0x00, 0x02, 0x02, 0x02, 0x00, 0x02, 0x06, 0x41,
			0x04, 0x00, 0x00, 0xfc, 0x03, 0x02, 0x09, 0x82, 0x07,
			0x00, 0x01, 0x00, 0x01, 0x01, 0x80, 0x03, 0x02, 0x09,
			0x03, 0x07, 0x00, 0x01, 0x00, 0x01, 0x01, 0x40, 0x03,
			0x02, 0x02, 0x42, 0x00,
		},
		58,
		SHOULD_PARSE,
		64515,
	},

	{NULL, NULL, {0}, 0, 0}};

/* Paths-Limit with and without Add-Path, as entire Optional-Parameters block */
struct test_segment paths_limit_opt_params[] = {
	{
		.name = "PathsLimit-noAddPath",
		.desc = "Paths-Limit capability without Add-Path capability",
		.data = {
			0x02, 0x07, CAPABILITY_CODE_PATHS_LIMIT, 0x05,
			0x00, 0x01, 0x01, 0x00, 0x05, /* IPv4/Uni, 5 */
		},
		.len = 9,
		.parses = SHOULD_PARSE,
		.validate_paths_limit = 1,
		.paths_limit_ipv4 = 0,
		.paths_limit_ipv6 = 0,
	},
	{
		.name = "PathsLimit-first",
		.desc = "Paths-Limit capability before Add-Path capability",
		.data = {
			0x02, 0x07, CAPABILITY_CODE_PATHS_LIMIT, 0x05,
			0x00, 0x01, 0x01, 0x00, 0x05, /* IPv4/Uni, 5 */
			0x02, 0x06, CAPABILITY_CODE_ADDPATH, 0x04,
			0x00, 0x01, 0x01, 0x03, /* IPv4/Uni, send/receive */
		},
		.len = 17,
		.parses = SHOULD_PARSE,
		.validate_paths_limit = 1,
		.paths_limit_ipv4 = 5,
		.paths_limit_ipv6 = 0,
	},
	{
		.name = "PathsLimit-after",
		.desc = "Paths-Limit capability after Add-Path capability",
		.data = {
			0x02, 0x0a, CAPABILITY_CODE_ADDPATH, 0x08,
			0x00, 0x01, 0x01, 0x03, /* IPv4/Uni, send/receive */
			0x00, 0x02, 0x01, 0x03, /* IPv6/Uni, send/receive */
			0x02, 0x0c, CAPABILITY_CODE_PATHS_LIMIT, 0x0a,
			0x00, 0x01, 0x01, 0x00, 0x05, /* IPv4/Uni, 5 */
			0x00, 0x02, 0x01, 0x00, 0x07, /* IPv6/Uni, 7 */
		},
		.len = 26,
		.parses = SHOULD_PARSE,
		.validate_paths_limit = 1,
		.paths_limit_ipv4 = 5,
		.paths_limit_ipv6 = 7,
	},
	{
		.name = "PathsLimit-AFI",
		.desc = "Paths-Limit capability with AFI/SAFI not in Add-Path capability",
		.data = {
			0x02, 0x06, CAPABILITY_CODE_ADDPATH, 0x04,
			0x00, 0x01, 0x01, 0x03, /* IPv4/Uni, send/receive */
			0x02, 0x0c, CAPABILITY_CODE_PATHS_LIMIT, 0x0a,
			0x00, 0x01, 0x01, 0x00, 0x05, /* IPv4/Uni, 5 */
			0x00, 0x02, 0x01, 0x00, 0x07, /* IPv6/Uni, 7 */
		},
		.len = 22,
		.parses = SHOULD_PARSE,
		.validate_paths_limit = 1,
		.paths_limit_ipv4 = 5,
		.paths_limit_ipv6 = 0,
	},
	{NULL, NULL, {0}, 0, 0}};

/* Forget Add-Path and Paths-Limit capabilities received by previous tests */
static void paths_limit_reset(struct peer *peer)
{
	afi_t afi;
	safi_t safi;

	UNSET_FLAG(peer->cap, PEER_CAP_ADDPATH_RCV | PEER_CAP_PATHS_LIMIT_RCV);

	FOREACH_AFI_SAFI (afi, safi) {
		UNSET_FLAG(peer->af_cap[afi][safi], PEER_CAP_ADDPATH_AF_RX_RCV |
							    PEER_CAP_ADDPATH_AF_TX_RCV |
							    PEER_CAP_PATHS_LIMIT_AF_RCV);
		peer->addpath_paths_limit[afi][safi].receive = 0;
	}
}

static void paths_limit_validate(struct peer *peer, afi_t afi, safi_t safi, uint16_t expected)
{
	uint16_t limit = peer->addpath_paths_limit[afi][safi].receive;
	bool rcv = !!CHECK_FLAG(peer->af_cap[afi][safi], PEER_CAP_PATHS_LIMIT_AF_RCV);

	printf("Paths-Limit: %s/%s: limit %u (expected %u), received %s\n", afi2str(afi),
	       safi2str(safi), limit, expected, rcv ? "yes" : "no");

	if (limit != expected || rcv != !!expected)
		failed++;
}

/* basic parsing test */
static void parse_test(struct peer *peer, struct test_segment *t, int type)
{
	int ret;
	int capability = 0;
	as_t as4 = 0;
	int oldfailed = failed;
	int len = t->len;
#define RANDOM_FUZZ 35

	stream_reset(peer->connection->curr);
	stream_put(peer->connection->curr, NULL, RANDOM_FUZZ);
	stream_set_getp(peer->connection->curr, RANDOM_FUZZ);

	switch (type) {
	case CAPABILITY:
		stream_putc(peer->connection->curr, BGP_OPEN_OPT_CAP);
		stream_putc(peer->connection->curr, t->len);
		break;
	case DYNCAP:
		/*        for (i = 0; i < BGP_MARKER_SIZE; i++)
			  stream_putc (peer->, 0xff);
			stream_putw (s, 0);
			stream_putc (s, BGP_MSG_CAPABILITY);*/
		break;
	}
	stream_write(peer->connection->curr, t->data, t->len);

	printf("%s: %s\n", t->name, t->desc);

	switch (type) {
	case CAPABILITY:
		len += 2; /* to cover the OPT-Param header */
		fallthrough;
	case OPT_PARAM:
		printf("len: %u\n", len);
		/* peek_for_as4 wants getp at capibility*/
		as4 = peek_for_as4_capability(peer->connection, len);
		printf("peek_for_as4: as4 is %u\n", as4);
		/* and it should leave getp as it found it */
		assert(stream_get_getp(peer->connection->curr) == RANDOM_FUZZ);

		ret = bgp_open_option_parse(peer->connection, len, &capability);
		break;
	case DYNCAP:
		ret = bgp_capability_receive(peer->connection, t->len);
		break;
	default:
		printf("unknown type %u\n", type);
		exit(1);
	}

	if (ret != BGP_Stop && t->validate_afi) {
		afi_t afi;
		safi_t safi;

		/* Convert AFI, SAFI to internal values, check. */
		if (bgp_map_afi_safi_iana2int(t->afi, t->safi, &afi, &safi)) {
			printf("MP: %u/%u: unsupported AFI/SAFI\n", t->afi, t->safi);
			if (t->afi_valid == VALID_AFI)
				failed++;
		} else {
			printf("MP: %u(%u)/%u(%u): recv %u, nego %u\n", t->afi, afi, t->safi, safi,
			       peer->afc_recv[afi][safi], peer->afc_nego[afi][safi]);

			if (t->afi_valid == VALID_AFI) {
				if (!peer->afc_recv[afi][safi])
					failed++;
				if (!peer->afc_nego[afi][safi])
					failed++;
			}
		}
	}

	if (t->validate_paths_limit) {
		paths_limit_validate(peer, AFI_IP, SAFI_UNICAST, t->paths_limit_ipv4);
		paths_limit_validate(peer, AFI_IP6, SAFI_UNICAST, t->paths_limit_ipv6);
	}

	if (as4 != t->peek_for) {
		printf("as4 %u != %u\n", as4, t->peek_for);
		failed++;
	}

	/*
	 * Some of the functions used return BGP_Stop on error and some return
	 * -1. If we have -1, keep it; if we have BGP_Stop, transform it to the
	 * correct pass/fail code
	 */
	if (ret != -1)
		ret = (ret == BGP_Stop) ? -1 : 0;

	printf("parsed?: %s\n", ret ? "no" : "yes");

	if (ret != t->parses) {
		printf("t->parses: %d\nret: %d\n", t->parses, ret);
		failed++;
	}

	if (tty)
		printf("%s",
		       (failed > oldfailed) ? VT100_RED "failed!" VT100_RESET
					    : VT100_GREEN "OK" VT100_RESET);
	else
		printf("%s", (failed > oldfailed) ? "failed!" : "OK");

	if (failed)
		printf(" (%u)", failed);

	printf("\n\n");
}

static struct bgp *bgp;
static as_t asn = 100;

static void result_print(int oldfailed)
{
	if (tty)
		printf("%s", (failed > oldfailed) ? VT100_RED "failed!" VT100_RESET
						  : VT100_GREEN "OK" VT100_RESET);
	else
		printf("%s", (failed > oldfailed) ? "failed!" : "OK");

	if (failed)
		printf(" (%u)", failed);

	printf("\n\n");
}

/*
 * A peer for the cases of one Dynamic Capability Message: Established
 * with the dynamic capability, IPv4 and IPv6 unicast negotiated, IPv4
 * multicast and IPv4 labeled unicast configured but not negotiated (the
 * peer's OPEN did not list them).
 */
static struct peer *dyncap_peer(const char *host)
{
	struct peer *p = peer_create_accept(bgp, NULL);

	p->host = (char *)host;
	SET_FLAG(p->cap, PEER_CAP_DYNAMIC_ADV | PEER_CAP_DYNAMIC_RCV);
	p->connection->status = Established;
	p->connection->curr = stream_new(BGP_MAX_PACKET_SIZE);
	p->afc[AFI_IP][SAFI_UNICAST] = 1;
	p->afc_recv[AFI_IP][SAFI_UNICAST] = 1;
	p->afc_nego[AFI_IP][SAFI_UNICAST] = 1;
	p->afc[AFI_IP6][SAFI_UNICAST] = 1;
	p->afc_recv[AFI_IP6][SAFI_UNICAST] = 1;
	p->afc_nego[AFI_IP6][SAFI_UNICAST] = 1;
	p->afc[AFI_IP][SAFI_MULTICAST] = 1;
	p->afc[AFI_IP][SAFI_LABELED_UNICAST] = 1;
	return p;
}

/*
 * A Dynamic Capability Message that adds (MP SET) or removes (MP UNSET) a
 * family: the families of a session are negotiated by its OPEN alone, so
 * the receiver resets the session with the Cease "configuration change"
 * and changes nothing of the family before. The cases: a SET of a family
 * configured but not negotiated, a SET of one negotiated, an UNSET of one
 * negotiated (its stored route stays for the reset to clear), an UNSET
 * of one never negotiated.
 */
static void mp_action_test(const char *name, const char *desc, uint8_t action, afi_t afi,
			   safi_t safi)
{
	struct peer *p = dyncap_peer("mp-action");
	iana_afi_t pkt_afi;
	iana_safi_t pkt_safi;
	uint8_t msg[7];
	struct prefix pfx;
	struct bgp_dest *dest;
	struct attr attr;
	uint8_t recv, nego;
	int oldfailed = failed;
	int ret;

	bgp_map_afi_safi_int2iana(afi, safi, &pkt_afi, &pkt_safi);
	msg[0] = action;
	msg[1] = CAPABILITY_CODE_MP;
	msg[2] = CAPABILITY_CODE_MP_LEN;
	msg[3] = pkt_afi >> 8;
	msg[4] = pkt_afi & 0xff;
	msg[5] = 0;
	msg[6] = pkt_safi;
	recv = p->afc_recv[afi][safi];
	nego = p->afc_nego[afi][safi];

	/* one route stored as received in IPv6 unicast */
	str2prefix("2001:db8::/32", &pfx);
	dest = bgp_node_get(bgp->rib[AFI_IP6][SAFI_UNICAST], &pfx);
	bgp_attr_default_set(&attr, bgp, BGP_ORIGIN_IGP);
	bgp_adj_in_set(dest, p, &attr, 0, NULL);
	bgp_dest_unlock_node(dest);

	stream_write(p->connection->curr, msg, sizeof(msg));

	printf("%s: %s\n", name, desc);

	ret = bgp_capability_receive(p->connection, sizeof(msg));
	printf("parsed?: %s\n", ret == BGP_Stop ? "no" : "yes");
	printf("NOTIFICATION %u/%u (expected %u/%u)\n", p->notify.code, p->notify.subcode,
	       BGP_NOTIFY_CEASE, BGP_NOTIFY_CEASE_CONFIG_CHANGE);
	printf("%s/%s recv %u nego %u (expected %u %u), stored routes %u (expected 1)\n",
	       afi2str(afi), safi2str(safi), p->afc_recv[afi][safi], p->afc_nego[afi][safi], recv,
	       nego, p->stat_pfx_adj_rib_in);
	if (ret != BGP_Stop || p->notify.code != BGP_NOTIFY_CEASE ||
	    p->notify.subcode != BGP_NOTIFY_CEASE_CONFIG_CHANGE)
		failed++;
	if (p->afc_recv[afi][safi] != recv || p->afc_nego[afi][safi] != nego ||
	    p->stat_pfx_adj_rib_in != 1)
		failed++;

	result_print(oldfailed);
}

static struct test_segment dyncap_af_msg = {
	.name = "DynCap-af",
	.desc = "Dynamic Capability Message, per-family capabilities of negotiated families only",
	.data = {
		CAPABILITY_ACTION_SET, CAPABILITY_CODE_RESTART, 0x0a,
		0x00, 0x78, /* restart time 120 */
		0x00, 0x01, 0x01, 0x80, /* IPv4/Uni, F-bit */
		0x00, 0x01, 0x02, 0x80, /* IPv4/Multicast, F-bit */
		CAPABILITY_ACTION_SET, CAPABILITY_CODE_PATHS_LIMIT, 0x0f,
		0x00, 0x01, 0x01, 0x00, 0x05, /* IPv4/Uni, 5 */
		0x00, 0x02, 0x01, 0x00, 0x07, /* IPv6/Uni, 7 */
		0x00, 0x01, 0x02, 0x00, 0x09, /* IPv4/Multicast, 9 */
		CAPABILITY_ACTION_SET, CAPABILITY_CODE_ORF, 0x07,
		0x00, 0x01, 0x00, 0x01, 0x01, ORF_TYPE_PREFIX, ORF_MODE_BOTH, /* IPv4/Uni */
		CAPABILITY_ACTION_SET, CAPABILITY_CODE_ORF, 0x07,
		0x00, 0x01, 0x00, 0x02, 0x01, ORF_TYPE_PREFIX, ORF_MODE_BOTH, /* IPv4/Multicast */
		CAPABILITY_ACTION_SET, CAPABILITY_CODE_ENHE, 0x0c,
		0x00, 0x01, 0x00, 0x01, 0x00, 0x02, /* IPv4/Uni over IPv6 */
		0x00, 0x01, 0x00, 0x04, 0x00, 0x02, /* IPv4/LU over IPv6 */
	},
	.len = 66,
	.parses = SHOULD_PARSE,
};

/*
 * The capabilities whose content is per family, in one Dynamic Capability
 * Message on the peer of dyncap_peer(): graceful restart, paths limit,
 * prefix ORF and the extended next hop are taken for the families the
 * session negotiated in its OPEN, by the validation the OPEN's receiver
 * uses. A paths limit needs the family's ADD-PATH from the OPEN: IPv4
 * unicast has it, IPv6 unicast has none. IPv4 multicast has an ADD-PATH
 * tuple from the OPEN but was not negotiated.
 */
static void dyncap_af_test(void)
{
	struct peer *p = dyncap_peer("dyncap-af");
	uint32_t orf = PEER_CAP_ORF_PREFIX_SM_RCV | PEER_CAP_ORF_PREFIX_RM_RCV;
	struct {
		afi_t afi;
		safi_t safi;
		bool gr;
		uint16_t limit;
		bool orf;
		bool enhe;
	} checks[] = {
		{ AFI_IP, SAFI_UNICAST, true, 5, true, true },
		{ AFI_IP6, SAFI_UNICAST, false, 0, false, false },
		{ AFI_IP, SAFI_MULTICAST, false, 0, false, false },
		{ AFI_IP, SAFI_LABELED_UNICAST, false, 0, false, false },
	};
	int oldfailed = failed;
	int ret;

	/* what the OPEN gave: ADD-PATH of IPv4 unicast and of IPv4 multicast */
	SET_FLAG(p->cap, PEER_CAP_ADDPATH_RCV);
	SET_FLAG(p->af_cap[AFI_IP][SAFI_UNICAST], PEER_CAP_ADDPATH_AF_RX_RCV);
	SET_FLAG(p->af_cap[AFI_IP][SAFI_MULTICAST], PEER_CAP_ADDPATH_AF_RX_RCV);

	stream_write(p->connection->curr, dyncap_af_msg.data, dyncap_af_msg.len);

	printf("%s: %s\n", dyncap_af_msg.name, dyncap_af_msg.desc);

	ret = bgp_capability_receive(p->connection, dyncap_af_msg.len);
	printf("parsed?: %s\n", ret == BGP_Stop ? "no" : "yes");
	if (ret == BGP_Stop)
		failed++;

	for (size_t i = 0; i < array_size(checks); i++) {
		uint32_t cap = p->af_cap[checks[i].afi][checks[i].safi];
		bool gr = CHECK_FLAG(cap, PEER_CAP_RESTART_AF_RCV);
		uint16_t limit = p->addpath_paths_limit[checks[i].afi][checks[i].safi].receive;
		bool got_orf = (cap & orf) == orf;
		bool enhe = CHECK_FLAG(cap, PEER_CAP_ENHE_AF_RCV);

		printf("%s/%s: GR %u (expected %u), Paths-Limit %u (expected %u), ORF %u (expected %u), ENHE %u (expected %u)\n",
		       afi2str(checks[i].afi), safi2str(checks[i].safi), gr, checks[i].gr, limit,
		       checks[i].limit, got_orf, checks[i].orf, enhe, checks[i].enhe);
		if (gr != checks[i].gr || limit != checks[i].limit || got_orf != checks[i].orf ||
		    enhe != checks[i].enhe)
			failed++;
	}

	result_print(oldfailed);
}

/* What a case of open_send_test() configures besides its family. */
#define OPEN_ORF   (1 << 0) /* prefix ORF both ways in the family */
#define OPEN_NO_RX (1 << 1) /* addpath receive disabled, no send: no direction */
#define OPEN_NEW   (1 << 2) /* zebra kept nothing of an earlier bgpd */

__typeof__(bgp_gr_says_forwarding_long) __wrap_bgp_gr_says_forwarding_long;

static bool nothing_kept;

bool __wrap_bgp_gr_says_forwarding_long(const struct bgp *instance, afi_t afi, safi_t safi)
{
	return !nothing_kept;
}

/*
 * The sending side: build the capabilities of an OPEN for a neighbor with
 * the given family (AFI_UNSPEC: none, as a neighbor whose families are not
 * activated yet), graceful restart and the Role provider, in both
 * option-length modes. Every option must hold exactly its capability
 * (RFC 9072 section 2 where extended) and every capability must pass the
 * receiver's own minimum length (cap_minsizes). ADD-PATH and Paths-Limit
 * carry one or more tuples (RFC 7911 section 4) and so go out only with a
 * family; an ADD-PATH tuple has a direction (1, 2 or 3), so a family with
 * none has no tuple. GR and LLGR may carry none (RFC 4724 section 3,
 * RFC 9494 section 3.1) and go out in either case. Role goes out with its
 * value (RFC 9234 section 4.1).
 */
static void open_send_test(const char *name, const char *desc, afi_t afi, safi_t safi,
			   bool ext_opt_params, int options)
{
	struct peer *p = peer_create_accept(bgp, NULL);
	struct stream *s = stream_new(BGP_MAX_PACKET_SIZE);
	bool with_family = afi != AFI_UNSPEC;
	bool want_addpath = with_family && !(options & OPEN_NO_RX);
	bool want_orf = with_family && (options & OPEN_ORF);
	bool addpath = false, paths_limit = false, gr = false, llgr = false;
	bool orf = false, role = false;
	int oldfailed = failed;
	size_t pos, end, at;
	iana_afi_t pkt_afi = IANA_AFI_RESERVED;
	iana_safi_t pkt_safi = IANA_SAFI_RESERVED;
	int tuples = 0;

	p->host = (char *)"bar";
	SET_FLAG(p->sflags, PEER_STATUS_CAPABILITY_OPEN);
	SET_FLAG(p->flags, PEER_FLAG_GRACEFUL_RESTART);
	/* a fixed-size capability, its option length in both modes */
	SET_FLAG(p->flags, PEER_FLAG_ROLE);
	p->local_role = ROLE_PROVIDER;
	if (with_family) {
		p->afc[afi][safi] = 1;
		if (options & OPEN_ORF)
			SET_FLAG(p->af_flags[afi][safi],
				 PEER_FLAG_ORF_PREFIX_SM | PEER_FLAG_ORF_PREFIX_RM);
		if (options & OPEN_NO_RX)
			SET_FLAG(p->af_flags[afi][safi], PEER_FLAG_DISABLE_ADDPATH_RX);
		bgp_map_afi_safi_int2iana(afi, safi, &pkt_afi, &pkt_safi);
	}

	printf("%s: %s\n", name, desc);

	nothing_kept = options & OPEN_NEW;
	bgp_open_capability(s, p->connection, ext_opt_params);
	nothing_kept = false;

	/* Non-Ext OP Len, or its marker, Type and the 2-octet length */
	pos = ext_opt_params ? 4 : 1;
	end = stream_get_endp(s);
	while (pos < end) {
		size_t hdr = ext_opt_params ? 3 : 2;
		size_t opt_len = ext_opt_params ? stream_getw_from(s, pos + 1)
						: stream_getc_from(s, pos + 1);
		uint8_t code = stream_getc_from(s, pos + hdr);
		uint8_t cap_len = stream_getc_from(s, pos + hdr + 1);
		size_t value = pos + hdr + 2;

		printf("capability %u (%s), length %u\n", code,
		       lookup_msg(capcode_str, code, "unknown"), cap_len);

		if (stream_getc_from(s, pos) != BGP_OPEN_OPT_CAP || opt_len != cap_len + 2u ||
		    pos + hdr + opt_len > end) {
			printf("option length %zu does not hold the capability\n", opt_len);
			failed++;
			break;
		}
		if (code < cap_minsizes_count && cap_len < cap_minsizes[code]) {
			printf("length %u below the receiver's minimum %zu\n", cap_len,
			       cap_minsizes[code]);
			failed++;
		}
		/*
		 * the one family, receive only (receive is on, no send type):
		 * exactly its tuple with the mode receive
		 */
		if (code == CAPABILITY_CODE_ADDPATH)
			for (at = value; at + 4 <= value + cap_len; at += 4) {
				uint16_t t_afi = stream_getw_from(s, at);
				uint8_t t_safi = stream_getc_from(s, at + 2);
				uint8_t mode = stream_getc_from(s, at + 3);

				tuples++;
				if (t_afi != pkt_afi || t_safi != pkt_safi ||
				    mode != BGP_ADDPATH_RX) {
					printf("ADD-PATH tuple %u/%u with direction %u, not %u/%u with %u\n",
					       t_afi, t_safi, mode, pkt_afi, pkt_safi,
					       BGP_ADDPATH_RX);
					failed++;
				}
			}
		if (code == CAPABILITY_CODE_ROLE) {
			role = true;
			if (cap_len != CAPABILITY_CODE_ROLE_LEN ||
			    stream_getc_from(s, value) != ROLE_PROVIDER) {
				printf("Role is not the provider\n");
				failed++;
			}
		}

		/* AFI, SAFI, the flags, the time: forwarding was preserved, or it was not */
		if (code == CAPABILITY_CODE_LLGR && with_family &&
		    CHECK_FLAG(stream_getc_from(s, value + 3), LLGR_F_BIT) !=
			    (options & OPEN_NEW ? 0 : LLGR_F_BIT)) {
			printf("LLGR with a wrong Forwarding State bit\n");
			failed++;
		}

		addpath |= code == CAPABILITY_CODE_ADDPATH;
		paths_limit |= code == CAPABILITY_CODE_PATHS_LIMIT;
		gr |= code == CAPABILITY_CODE_RESTART;
		llgr |= code == CAPABILITY_CODE_LLGR;
		orf |= code == CAPABILITY_CODE_ORF;
		pos += hdr + opt_len;
	}

	printf("ADD-PATH %s (expected %s), Paths-Limit %s (expected %s), GR %s, LLGR %s, Role %s (expected yes), ORF %s (expected %s)\n",
	       addpath ? "yes" : "no", want_addpath ? "yes" : "no", paths_limit ? "yes" : "no",
	       with_family ? "yes" : "no", gr ? "yes" : "no", llgr ? "yes" : "no",
	       role ? "yes" : "no", orf ? "yes" : "no", want_orf ? "yes" : "no");
	if (addpath != want_addpath || paths_limit != with_family || !gr || !llgr || !role ||
	    orf != want_orf || tuples != (want_addpath ? 1 : 0))
		failed++;
	/* the flags say what went out */
	if (!!CHECK_FLAG(p->cap, PEER_CAP_ADDPATH_ADV) != addpath ||
	    !!CHECK_FLAG(p->cap, PEER_CAP_PATHS_LIMIT_ADV) != paths_limit) {
		printf("advertised flags differ from the OPEN\n");
		failed++;
	}

	stream_free(s);

	result_print(oldfailed);
}

int main(void)
{
	struct peer *peer;
	int i, j;

	conf_bgp_debug_neighbor_events = -1UL;
	conf_bgp_debug_packet = -1UL;
	conf_bgp_debug_as4 = -1UL;
	term_bgp_debug_neighbor_events = -1UL;
	term_bgp_debug_packet = -1UL;
	term_bgp_debug_as4 = -1UL;

	qobj_init();
	master = event_master_create(NULL);
	bgp_test_schema_load();
	bgp_master_init(master, BGP_SOCKET_SNDBUF_SIZE, list_new());
	vrf_init(NULL, NULL, NULL, NULL);
	bgp_option_set(BGP_OPT_NO_LISTEN);
	/* the routes the MP UNSET cases store intern their attributes */
	bgp_attr_init();

	frr_pthread_init();
	bgp_pthreads_init();
	bgp_pth_ka->running = true;

	if (fileno(stdout) >= 0)
		tty = isatty(fileno(stdout));

	if (bgp_get(&bgp, &asn, NULL, BGP_INSTANCE_TYPE_DEFAULT, NULL,
		    ASNOTATION_PLAIN) < 0)
		return -1;

	peer = peer_create_accept(bgp, NULL);
	peer->host = (char *)"foo";

	for (i = AFI_IP; i < AFI_MAX; i++)
		for (j = SAFI_UNICAST; j < SAFI_MAX; j++) {
			peer->afc[i][j] = 1;
			peer->afc_adv[i][j] = 1;
		}

	peer->connection->curr = stream_new(BGP_MAX_PACKET_SIZE);

	i = 0;
	while (mp_segments[i].name)
		parse_test(peer, &mp_segments[i++], CAPABILITY);

	/* These tests assume mp_segments tests set at least
	 * one of the afc_nego's
	 */
	i = 0;
	while (test_segments[i].name)
		parse_test(peer, &test_segments[i++], CAPABILITY);

	i = 0;
	while (misc_segments[i].name)
		parse_test(peer, &misc_segments[i++], CAPABILITY);

	i = 0;
	while (opt_params[i].name)
		parse_test(peer, &opt_params[i++], OPT_PARAM);

	i = 0;
	while (paths_limit_opt_params[i].name) {
		paths_limit_reset(peer);
		parse_test(peer, &paths_limit_opt_params[i++], OPT_PARAM);
	}

	SET_FLAG(peer->cap, PEER_CAP_DYNAMIC_ADV);
	peer->connection->status = Established;

	i = 0;
	while (dynamic_cap_msgs[i].name)
		parse_test(peer, &dynamic_cap_msgs[i++], DYNCAP);

	paths_limit_dup_test(peer, &paths_limit_dup_msgs[0], OPT_PARAM, true, 5, 7);
	paths_limit_dup_test(peer, &paths_limit_dup_msgs[1], OPT_PARAM, true, 5, 7);
	paths_limit_dup_test(peer, &paths_limit_dup_msgs[2], DYNCAP, true, 5, 0);
	/* Not reset, IPv4/Uni 5 is received in the previous message */
	paths_limit_dup_test(peer, &paths_limit_dup_msgs[3], DYNCAP, false, 9, 0);
	paths_limit_dup_test(peer, &paths_limit_dup_msgs[4], OPT_PARAM, true, 10, 0);
	paths_limit_dup_test(peer, &paths_limit_dup_msgs[5], DYNCAP, true, 10, 0);
	paths_limit_dup_test(peer, &paths_limit_dup_msgs[6], DYNCAP, true, 1, 0);
	/* Not reset, IPv4/Uni 1 is received in the previous message */
	paths_limit_dup_test(peer, &paths_limit_dup_msgs[7], DYNCAP, false, 5, 0);
	/* Not reset, IPv4/Uni 5 from the previous message stays */
	paths_limit_dup_test(peer, &paths_limit_dup_msgs[8], DYNCAP, false, 5, 0);
	/* Removing the limit: UNSET, then SET with zero, as two messages */
	paths_limit_dup_test(peer, &paths_limit_dup_msgs[9], DYNCAP, false, 0, 0);
	paths_limit_dup_test(peer, &paths_limit_dup_msgs[10], DYNCAP, false, 0, 0);

	dyncap_safi_test(peer, &dyncap_safi_msg);

	mp_action_test("DynCapMP-set",
		       "Dynamic Capability Message, MP SET of IPv4 multicast, configured, not negotiated",
		       CAPABILITY_ACTION_SET, AFI_IP, SAFI_MULTICAST);
	mp_action_test("DynCapMP-set-nego",
		       "Dynamic Capability Message, MP SET of IPv6 unicast, negotiated",
		       CAPABILITY_ACTION_SET, AFI_IP6, SAFI_UNICAST);
	mp_action_test("DynCapMP-unset",
		       "Dynamic Capability Message, MP UNSET of IPv6 unicast, negotiated",
		       CAPABILITY_ACTION_UNSET, AFI_IP6, SAFI_UNICAST);
	mp_action_test("DynCapMP-unset-lu",
		       "Dynamic Capability Message, MP UNSET of IPv4 labeled unicast, never negotiated",
		       CAPABILITY_ACTION_UNSET, AFI_IP, SAFI_LABELED_UNICAST);
	dyncap_af_test();

	open_send_test("OPEN-nofamily", "OPEN of a neighbor with no family", AFI_UNSPEC,
		       SAFI_UNSPEC, false, 0);
	open_send_test("OPEN-nofamily-ext",
		       "OPEN of a neighbor with no family, extended optional parameters",
		       AFI_UNSPEC, SAFI_UNSPEC, true, 0);
	open_send_test("OPEN-evpn", "OPEN of a neighbor with L2VPN/EVPN", AFI_L2VPN, SAFI_EVPN,
		       false, 0);
	open_send_test("OPEN-evpn-ext",
		       "OPEN of a neighbor with L2VPN/EVPN, extended optional parameters",
		       AFI_L2VPN, SAFI_EVPN, true, 0);
	open_send_test("OPEN-orf", "OPEN of a neighbor with IPv4 unicast and prefix ORF", AFI_IP,
		       SAFI_UNICAST, false, OPEN_ORF);
	open_send_test("OPEN-orf-ext",
		       "OPEN of a neighbor with IPv4 unicast and prefix ORF, extended optional parameters",
		       AFI_IP, SAFI_UNICAST, true, OPEN_ORF);
	open_send_test("OPEN-addpath-none",
		       "OPEN of a neighbor with IPv4 unicast and no ADD-PATH direction", AFI_IP,
		       SAFI_UNICAST, false, OPEN_NO_RX);
	open_send_test("OPEN-new", "OPEN of a node whose zebra kept nothing", AFI_IP, SAFI_UNICAST,
		       false, OPEN_NEW);

	printf("failures: %d\n", failed);
	return failed;
}
