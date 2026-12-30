// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * bgp_attr_parse() malformed-attribute handling tests (RFC 7606).
 *
 * Covers the malformations that cannot be driven through ExaBGP:
 *
 *  - framing errors, which need an attribute length field that disagrees with
 *    the actual data: truncated attribute header, extended-length underflow,
 *    and an attribute length overrunning the Total Attribute Length;
 *  - NEXT_HOP, which ExaBGP either drops or crashes on depending on token
 *    order, because Attributes.add() is first-wins and its NEXT_HOP skip
 *    lambda calls a method GenericAttribute does not have;
 *  - LOCAL_PREF from an external peer, which ExaBGP drops whenever local-as
 *    differs from peer-as.
 */

#include <zebra.h>

#include "qobj.h"
#include "vty.h"
#include "stream.h"
#include "printfrr.h"
#include "privs.h"
#include "memory.h"
#include "filter.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_aspath.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_community_alias.h"
#include "bgpd/bgp_debug.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_packet.h"
#include "bgpd/bgp_vty.h"
#include "bgpd/bgp_network.h"
#include "bgpd/bgp_label.h"
#include "tests/bgpd/test_bgp_schema.h"

#define VT100_RESET "\x1b[0m"
#define VT100_RED   "\x1b[31m"
#define VT100_GREEN "\x1b[32m"

/* need these to link in libbgp */
struct zebra_privs_t bgpd_privs = {};
struct event_loop *master;

static int failed;
static int tty;

struct attr_test {
	const char *name;
	const char *desc;
	/* peer sort this case is parsed as */
	enum bgp_peer_sort sort;
	/* peer sub-sort; 0 for none, as bgpd itself spells "not OAD" */
	enum bgp_peer_sub_sort sub_sort;
	/* whether the UPDATE also carries NLRI in the NLRI field */
	bool has_nlri;
	/* raw path-attribute bytes, exactly as they appear on the wire */
	const uint8_t *data;
	/* octet count of .data -- set by ATTR_DATA(), never written by hand */
	size_t len;
	/* expected bgp_attr_parse() return */
	enum bgp_attr_parse_ret expect;
	/* expected attr->transit octets after parse; NULL to skip the check */
	const uint8_t *transit;
	/* octet count of .transit -- set by TRANSIT_DATA(), never by hand */
	size_t transit_len;
	/* attribute whose re-advertised flags octet is checked; 0 to skip */
	uint8_t out_type;
	/* expected flags octet of .out_type in bgp_packet_attribute() output */
	uint8_t out_flags;
	/* received from a two-octet-AS peer, re-advertised to a four-octet one */
	bool as2;
};

/*
 * Supply the wire bytes of a case and derive its length from them.
 *
 * The length must never be hand-written.  bgp_attr_parse() is told how many
 * octets to read and the harness feeds it exactly that many, so a mistyped
 * length cannot be caught by disagreeing with the stream -- it just quietly
 * parses a different message.  The usual result is BGP_ATTR_PARSE_WITHDRAW,
 * which is also the expected result of most RFC 7606 cases, so the typo
 * would surface as a passing test that exercises nothing.
 *
 * The file-scope compound literal has static storage duration, and sizeof
 * does not evaluate its operand, so this is a valid static initialiser.
 */
#define ATTR_DATA(...)                                                                            \
	.data = (const uint8_t[]){ __VA_ARGS__ }, .len = sizeof((const uint8_t[]){ __VA_ARGS__ })

/* As ATTR_DATA(), for the attribute octets kept for re-advertisement. */
#define TRANSIT_DATA(...)                                                                         \
	.transit = (const uint8_t[]){ __VA_ARGS__ },                                              \
	.transit_len = sizeof((const uint8_t[]){ __VA_ARGS__ })

/*
 * Well-formed baseline: ORIGIN(igp) + AS_PATH(65001) + NEXT_HOP(10.0.0.2).
 * Used to prove the harness itself accepts a valid attribute block.
 */
static const struct attr_test attr_tests[] = {
	{
		.name = "baseline-ebgp",
		.desc = "well-formed ORIGIN + AS_PATH + NEXT_HOP, eBGP",
		.sort = BGP_PEER_EBGP,
		.sub_sort = 0,
		.has_nlri = true,
		ATTR_DATA(0x40, 0x01, 0x01, 0x00,		     /* ORIGIN igp */
			  0x40, 0x02, 0x06,			     /* AS_PATH */
			  0x02, 0x01, 0x00, 0x00, 0xfd, 0xe9,	     /* AS_SEQ 65001 */
			  0x40, 0x03, 0x04, 0x0a, 0x00, 0x00, 0x02), /* NEXT_HOP */
		.expect = BGP_ATTR_PARSE_PROCEED,
	},
	{
		.name = "short-attr-header-ebgp",
		.desc = "two trailing octets, too few for an attribute header, eBGP",
		.sort = BGP_PEER_EBGP,
		.sub_sort = 0,
		.has_nlri = true,
		ATTR_DATA(0x40, 0x01, 0x01, 0x00,		    /* ORIGIN igp */
			  0x40, 0x02, 0x06,			    /* AS_PATH */
			  0x02, 0x01, 0x00, 0x00, 0xfd, 0xe9,	    /* AS_SEQ 65001 */
			  0x40, 0x03, 0x04, 0x0a, 0x00, 0x00, 0x02, /* NEXT_HOP */
			  0x40, 0x01),				    /* truncated header */
		.expect = BGP_ATTR_PARSE_WITHDRAW,
	},
	{
		.name = "short-attr-header-ibgp",
		.desc = "two trailing octets, too few for an attribute header, iBGP",
		.sort = BGP_PEER_IBGP,
		.sub_sort = 0,
		.has_nlri = true,
		ATTR_DATA(0x40, 0x01, 0x01, 0x00,		    /* ORIGIN igp */
			  0x40, 0x02, 0x06,			    /* AS_PATH */
			  0x02, 0x01, 0x00, 0x00, 0xfd, 0xe8,	    /* AS_SEQ 65000 */
			  0x40, 0x03, 0x04, 0x0a, 0x00, 0x00, 0x02, /* NEXT_HOP */
			  0x40, 0x05, 0x04, 0x00, 0x00, 0x00, 0x64, /* LOCAL_PREF */
			  0x40, 0x01),				    /* truncated header */
		.expect = BGP_ATTR_PARSE_WITHDRAW,
	},
	{
		.name = "extlen-underflow-ebgp",
		.desc = "three trailing octets with Extended Length set, eBGP",
		.sort = BGP_PEER_EBGP,
		.sub_sort = 0,
		.has_nlri = true,
		ATTR_DATA(0x40, 0x01, 0x01, 0x00,		    /* ORIGIN igp */
			  0x40, 0x02, 0x06,			    /* AS_PATH */
			  0x02, 0x01, 0x00, 0x00, 0xfd, 0xe9,	    /* AS_SEQ 65001 */
			  0x40, 0x03, 0x04, 0x0a, 0x00, 0x00, 0x02, /* NEXT_HOP */
			  0x50, 0x08, 0x00),			    /* extlen COMMUNITIES */
		.expect = BGP_ATTR_PARSE_WITHDRAW,
	},
	{
		.name = "extlen-underflow-ibgp",
		.desc = "three trailing octets with Extended Length set, iBGP",
		.sort = BGP_PEER_IBGP,
		.sub_sort = 0,
		.has_nlri = true,
		ATTR_DATA(0x40, 0x01, 0x01, 0x00,		    /* ORIGIN igp */
			  0x40, 0x02, 0x06,			    /* AS_PATH */
			  0x02, 0x01, 0x00, 0x00, 0xfd, 0xe8,	    /* AS_SEQ 65000 */
			  0x40, 0x03, 0x04, 0x0a, 0x00, 0x00, 0x02, /* NEXT_HOP */
			  0x40, 0x05, 0x04, 0x00, 0x00, 0x00, 0x64, /* LOCAL_PREF */
			  0x50, 0x08, 0x00),			    /* extlen COMMUNITIES */
		.expect = BGP_ATTR_PARSE_WITHDRAW,
	},
	{
		.name = "repeated-attr-ebgp",
		.desc = "MULTI_EXIT_DISC twice, eBGP",
		.sort = BGP_PEER_EBGP,
		.sub_sort = 0,
		.has_nlri = true,
		ATTR_DATA(0x40, 0x01, 0x01, 0x00,		     /* ORIGIN igp */
			  0x40, 0x02, 0x06,			     /* AS_PATH */
			  0x02, 0x01, 0x00, 0x00, 0xfd, 0xe9,	     /* AS_SEQ 65001 */
			  0x40, 0x03, 0x04, 0x0a, 0x00, 0x00, 0x02,  /* NEXT_HOP */
			  0x80, 0x04, 0x04, 0x00, 0x00, 0x00, 0x0a,  /* MED 10 */
			  0x80, 0x04, 0x04, 0x00, 0x00, 0x00, 0x14), /* MED 20, repeat */
		.expect = BGP_ATTR_PARSE_PROCEED,
	},
	{
		.name = "repeated-attr-ibgp",
		.desc = "MULTI_EXIT_DISC twice, iBGP",
		.sort = BGP_PEER_IBGP,
		.sub_sort = 0,
		.has_nlri = true,
		ATTR_DATA(0x40, 0x01, 0x01, 0x00,		     /* ORIGIN igp */
			  0x40, 0x02, 0x06,			     /* AS_PATH */
			  0x02, 0x01, 0x00, 0x00, 0xfd, 0xe8,	     /* AS_SEQ 65000 */
			  0x40, 0x03, 0x04, 0x0a, 0x00, 0x00, 0x02,  /* NEXT_HOP */
			  0x40, 0x05, 0x04, 0x00, 0x00, 0x00, 0x64,  /* LOCAL_PREF */
			  0x80, 0x04, 0x04, 0x00, 0x00, 0x00, 0x0a,  /* MED 10 */
			  0x80, 0x04, 0x04, 0x00, 0x00, 0x00, 0x14), /* MED 20, repeat */
		.expect = BGP_ATTR_PARSE_PROCEED,
	},
	{
		.name = "repeated-mp-reach-ibgp",
		.desc = "MP_REACH_NLRI twice must still notify, iBGP",
		.sort = BGP_PEER_IBGP,
		.sub_sort = 0,
		.has_nlri = false,
		/*
		 * Each MP_REACH is 30 octets of value: AFI(2) + SAFI(1)
		 * + nhlen(1) + nexthop(16) + reserved(1) + NLRI(9).
		 */
		ATTR_DATA(0x40, 0x01, 0x01, 0x00,				 /* ORIGIN igp */
			  0x40, 0x02, 0x06,					 /* AS_PATH */
			  0x02, 0x01, 0x00, 0x00, 0xfd, 0xe8,			 /* AS_SEQ 65000 */
			  0x40, 0x05, 0x04, 0x00, 0x00, 0x00, 0x64,		 /* LOCAL_PREF */
			  0x80, 0x0e, 0x1e, 0x00, 0x02, 0x01, 0x10,		 /* MP_REACH #1 */
			  0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00,	 /* nexthop */
			  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00,	 /* reserved */
			  0x40, 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x01, 0x00, 0x00,	 /* NLRI */
			  0x80, 0x0e, 0x1e, 0x00, 0x02, 0x01, 0x10,		 /* MP_REACH #2 */
			  0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00,	 /* nexthop */
			  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00,	 /* reserved */
			  0x40, 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x02, 0x00, 0x00), /* NLRI */
		.expect = BGP_ATTR_PARSE_ERROR,
	},
	/*
	 * RFC 8669 section 6: a speaker receiving a malformed BGP Prefix-SID
	 * attribute "MUST ignore the received BGP Prefix-SID attribute and not
	 * advertise it to other BGP peers", which it states is equivalent to
	 * the "attribute discard" action of RFC 7606 -- so the UPDATE itself is
	 * still processed and bgp_attr_parse() answers PROCEED.
	 *
	 * The PREFIX_SID value below is six octets:
	 *   01 00 00   Label-Index TLV, declared length 0 (must be 7)
	 *              -> bgp_attr_psid_sub() calls bgp_attr_malformed()
	 *   00 00 00   never read, because the walk stops on the first
	 *              malformed TLV
	 *
	 * The trailing 80 00 00 is an unrecognized, optional, non-transitive
	 * attribute, and it is what makes this blob worth keeping: those three
	 * octets are exactly the ones bgp_attr_prefix_sid() used to consume as
	 * a further TLV header, walking past the end of its own attribute,
	 * back when bgp_attr_malformed() answered PROCEED for PREFIX_SID and
	 * the TLV walk carried on from a getp it had already repositioned.
	 */
	{
		.name = "prefix-sid-bad-label-index-ebgp",
		.desc = "PREFIX_SID with a malformed Label-Index TLV, eBGP",
		.sort = BGP_PEER_EBGP,
		.sub_sort = 0,
		.has_nlri = true,
		ATTR_DATA(0x40, 0x01, 0x01, 0x00,		    /* ORIGIN igp */
			  0x40, 0x02, 0x06,			    /* AS_PATH */
			  0x02, 0x01, 0x00, 0x00, 0xfd, 0xe9,	    /* AS_SEQ 65001 */
			  0x40, 0x03, 0x04, 0x0a, 0x00, 0x00, 0x02, /* NEXT_HOP */
			  0xc0, 0x28, 0x06,			    /* PREFIX_SID, len 6 */
			  0x01, 0x00, 0x00,			    /* Label-Index, len 0 */
			  0x00, 0x00, 0x00,			    /* never read */
			  0x80, 0x00, 0x00),			    /* unknown optional */
		.expect = BGP_ATTR_PARSE_PROCEED,
	},
	{
		.name = "aigp-bad-flags-ibgp",
		.desc = "AIGP with the transitive bit set, iBGP",
		.sort = BGP_PEER_IBGP,
		.sub_sort = 0,
		.has_nlri = true,
		ATTR_DATA(0x40, 0x01, 0x01, 0x00,		    /* ORIGIN igp */
			  0x40, 0x02, 0x06,			    /* AS_PATH */
			  0x02, 0x01, 0x00, 0x00, 0xfd, 0xe8,	    /* AS_SEQ 65000 */
			  0x40, 0x03, 0x04, 0x0a, 0x00, 0x00, 0x02, /* NEXT_HOP */
			  0x40, 0x05, 0x04, 0x00, 0x00, 0x00, 0x64, /* LOCAL_PREF */
			  0xc0, 0x1a, 0x0b,			    /* AIGP, optional+trans */
			  0x01, 0x00, 0x0b,			    /* AIGP TLV, len 11 */
			  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0a), /* metric 10 */
		.expect = BGP_ATTR_PARSE_PROCEED,
	},
	/*
	 * RFC 4271 4.3: the lower-order four bits of the Attribute Flags
	 * octet are unused, and MUST be zero when sent.  bgp_attr_unknown()
	 * keeps an unrecognized transitive attribute's octets verbatim for
	 * re-advertisement, so the flags octet it stores is the one that goes
	 * back on the wire and has to be normalized: Partial set, because the
	 * attribute is passed along unrecognized, and the unused nibble
	 * cleared, whatever the sender happened to leave in it.
	 *
	 * 0xc5 is optional + transitive with 0x05 in the unused nibble, so a
	 * missing normalization stores 0xe5 rather than 0xe0.  Type 0xfa is
	 * unassigned, which is what makes the attribute unrecognized.
	 */
	{
		.name = "unknown-transitive-unused-bits-ebgp",
		.desc = "unknown transitive attribute with a nonzero unused nibble, eBGP",
		.sort = BGP_PEER_EBGP,
		.sub_sort = 0,
		.has_nlri = true,
		ATTR_DATA(0x40, 0x01, 0x01, 0x00,		    /* ORIGIN igp */
			  0x40, 0x02, 0x06,			    /* AS_PATH */
			  0x02, 0x01, 0x00, 0x00, 0xfd, 0xe9,	    /* AS_SEQ 65001 */
			  0x40, 0x03, 0x04, 0x0a, 0x00, 0x00, 0x02, /* NEXT_HOP */
			  0xc5, 0xfa, 0x01, 0x99),		    /* unknown opt-trans */
		.expect = BGP_ATTR_PARSE_PROCEED,
		TRANSIT_DATA(0xe0, 0xfa, 0x01, 0x99),
	},
	/*
	 * RFC 4271 section 5: "If a path with a recognized, transitive
	 * optional attribute is accepted and passed along to other BGP peers
	 * and the Partial bit in the Attribute Flags octet is set to 1 by some
	 * previous AS, it MUST NOT be set back to 0 by the current AS."
	 *
	 * COMMUNITIES is recognized, so unlike the case above it is not kept
	 * verbatim but re-encoded by bgp_packet_attribute(); the received
	 * Partial bit has to survive that.  The second case guards against
	 * setting Partial on an attribute that was received complete.
	 */
	{
		.name = "community-partial-ebgp",
		.desc = "COMMUNITIES received with Partial is re-advertised with Partial, eBGP",
		.sort = BGP_PEER_EBGP,
		.sub_sort = 0,
		.has_nlri = true,
		ATTR_DATA(0x40, 0x01, 0x01, 0x00,			  /* ORIGIN igp */
			  0x40, 0x02, 0x06,				  /* AS_PATH */
			  0x02, 0x01, 0x00, 0x00, 0xfd, 0xe9,		  /* AS_SEQ 65001 */
			  0x40, 0x03, 0x04, 0x0a, 0x00, 0x00, 0x02,	  /* NEXT_HOP */
			  0xe0, 0x08, 0x04, 0xfc, 0x00, 0x00, 0x7b),	  /* COMMUNITIES, partial */
		.expect = BGP_ATTR_PARSE_PROCEED,
		.out_type = BGP_ATTR_COMMUNITIES,
		.out_flags = BGP_ATTR_FLAG_OPTIONAL | BGP_ATTR_FLAG_TRANS | BGP_ATTR_FLAG_PARTIAL,
	},
	{
		.name = "community-complete-ebgp",
		.desc = "COMMUNITIES received without Partial is re-advertised without it, eBGP",
		.sort = BGP_PEER_EBGP,
		.sub_sort = 0,
		.has_nlri = true,
		ATTR_DATA(0x40, 0x01, 0x01, 0x00,			  /* ORIGIN igp */
			  0x40, 0x02, 0x06,				  /* AS_PATH */
			  0x02, 0x01, 0x00, 0x00, 0xfd, 0xe9,		  /* AS_SEQ 65001 */
			  0x40, 0x03, 0x04, 0x0a, 0x00, 0x00, 0x02,	  /* NEXT_HOP */
			  0xc0, 0x08, 0x04, 0xfc, 0x00, 0x00, 0x7b),	  /* COMMUNITIES */
		.expect = BGP_ATTR_PARSE_PROCEED,
		.out_type = BGP_ATTR_COMMUNITIES,
		.out_flags = BGP_ATTR_FLAG_OPTIONAL | BGP_ATTR_FLAG_TRANS,
	},
	/*
	 * RFC 6793: a two-octet-AS speaker carries a four-octet aggregator AS
	 * as AS_TRANS in AGGREGATOR plus the real one in AS4_AGGREGATOR, and
	 * bgp_attr_munge_as4_attrs() folds the latter into AGGREGATOR.  Here
	 * only AS4_AGGREGATOR is partial, so the AGGREGATOR re-advertised to
	 * a four-octet-AS peer carries partial information and must say so.
	 */
	{
		.name = "as4-aggregator-partial-ebgp",
		.desc = "partial AS4_AGGREGATOR re-advertised as a partial AGGREGATOR, eBGP",
		.sort = BGP_PEER_EBGP,
		.sub_sort = 0,
		.has_nlri = true,
		ATTR_DATA(0x40, 0x01, 0x01, 0x00,			  /* ORIGIN igp */
			  0x40, 0x02, 0x04,				  /* AS_PATH */
			  0x02, 0x01, 0xfd, 0xe9,			  /* AS_SEQ 65001 */
			  0x40, 0x03, 0x04, 0x0a, 0x00, 0x00, 0x02,	  /* NEXT_HOP */
			  0xc0, 0x07, 0x06, 0x5b, 0xa0,			  /* AGGREGATOR AS_TRANS */
			  0x0a, 0x00, 0x00, 0x01,			  /* 10.0.0.1 */
			  0xe0, 0x12, 0x08, 0x00, 0x01, 0x00, 0x00,	  /* AS4_AGGREGATOR 65536 */
			  0x0a, 0x00, 0x00, 0x01),			  /* 10.0.0.1, partial */
		.expect = BGP_ATTR_PARSE_PROCEED,
		.out_type = BGP_ATTR_AGGREGATOR,
		.out_flags = BGP_ATTR_FLAG_OPTIONAL | BGP_ATTR_FLAG_TRANS | BGP_ATTR_FLAG_PARTIAL,
		.as2 = true,
	},
	/*
	 * NEXT_HOP.  ExaBGP cannot put any of these on the wire: a raw
	 * attribute [0x03 ...] after the next-hop keyword is dropped by the
	 * first-wins Attributes.add(), one placed before it makes
	 * Attributes.pack() call GenericAttribute.ipv4(), which does not
	 * exist, and omitting next-hop is a configuration syntax error.
	 *
	 * The three length cases below declare a NEXT_HOP length that
	 * deliberately disagrees with the octets that follow it -- that
	 * disagreement is the malformation under test.
	 */
	{
		.name = "nexthop-flag-optional-ebgp",
		.desc = "NEXT_HOP with the optional bit set, eBGP",
		.sort = BGP_PEER_EBGP,
		.sub_sort = 0,
		.has_nlri = true,
		ATTR_DATA(0x40, 0x01, 0x01, 0x00,		     /* ORIGIN igp */
			  0x40, 0x02, 0x06,			     /* AS_PATH */
			  0x02, 0x01, 0x00, 0x00, 0xfd, 0xe9,	     /* AS_SEQ 65001 */
			  0xc0, 0x03, 0x04, 0x0a, 0x00, 0x00, 0x02), /* NEXT_HOP, optional */
		.expect = BGP_ATTR_PARSE_WITHDRAW,
	},
	{
		.name = "nexthop-len-3-ebgp",
		.desc = "NEXT_HOP with length 3, eBGP",
		.sort = BGP_PEER_EBGP,
		.sub_sort = 0,
		.has_nlri = true,
		ATTR_DATA(0x40, 0x01, 0x01, 0x00,	       /* ORIGIN igp */
			  0x40, 0x02, 0x06,		       /* AS_PATH */
			  0x02, 0x01, 0x00, 0x00, 0xfd, 0xe9,  /* AS_SEQ 65001 */
			  0x40, 0x03, 0x03, 0x0a, 0x00, 0x00), /* NEXT_HOP, len 3 */
		.expect = BGP_ATTR_PARSE_WITHDRAW,
	},
	{
		.name = "nexthop-len-5-ebgp",
		.desc = "NEXT_HOP with length 5, eBGP",
		.sort = BGP_PEER_EBGP,
		.sub_sort = 0,
		.has_nlri = true,
		ATTR_DATA(0x40, 0x01, 0x01, 0x00,			   /* ORIGIN igp */
			  0x40, 0x02, 0x06,				   /* AS_PATH */
			  0x02, 0x01, 0x00, 0x00, 0xfd, 0xe9,		   /* AS_SEQ 65001 */
			  0x40, 0x03, 0x05, 0x0a, 0x00, 0x00, 0x02, 0x00), /* NEXT_HOP, len 5 */
		.expect = BGP_ATTR_PARSE_WITHDRAW,
	},
	{
		.name = "nexthop-len-0-ebgp",
		.desc = "NEXT_HOP with length 0, eBGP",
		.sort = BGP_PEER_EBGP,
		.sub_sort = 0,
		.has_nlri = true,
		ATTR_DATA(0x40, 0x01, 0x01, 0x00,	      /* ORIGIN igp */
			  0x40, 0x02, 0x06,		      /* AS_PATH */
			  0x02, 0x01, 0x00, 0x00, 0xfd, 0xe9, /* AS_SEQ 65001 */
			  0x40, 0x03, 0x00),		      /* NEXT_HOP, len 0 */
		.expect = BGP_ATTR_PARSE_WITHDRAW,
	},
	/*
	 * LOCAL_PREF.  ExaBGP's Attributes.pack() skips LOCAL_PREF whenever
	 * local-as differs from peer-as, so no external peer it configures can
	 * ever emit one -- these three cases are unreachable from a topotest.
	 *
	 * RFC 7606 section 7.5 makes a malformed LOCAL_PREF an "attribute
	 * discard" from an external neighbour and "treat-as-withdraw" from an
	 * internal one; draft-uttaro-idr-bgp-oad makes an OAD session behave
	 * like an internal one for this attribute.
	 */
	{
		.name = "local-pref-len-3-ebgp",
		.desc = "LOCAL_PREF length 3 from a plain eBGP peer is discarded",
		.sort = BGP_PEER_EBGP,
		.sub_sort = 0,
		.has_nlri = true,
		ATTR_DATA(0x40, 0x01, 0x01, 0x00,		    /* ORIGIN igp */
			  0x40, 0x02, 0x06,			    /* AS_PATH */
			  0x02, 0x01, 0x00, 0x00, 0xfd, 0xe9,	    /* AS_SEQ 65001 */
			  0x40, 0x03, 0x04, 0x0a, 0x00, 0x00, 0x02, /* NEXT_HOP */
			  0x40, 0x05, 0x03, 0x00, 0x00, 0x00),	    /* LOCAL_PREF, len 3 */
		.expect = BGP_ATTR_PARSE_PROCEED,
	},
	{
		.name = "local-pref-len-3-ebgp-oad",
		.desc = "LOCAL_PREF length 3 over an OAD session is treat-as-withdraw",
		.sort = BGP_PEER_EBGP,
		.sub_sort = BGP_PEER_EBGP_OAD,
		.has_nlri = true,
		ATTR_DATA(0x40, 0x01, 0x01, 0x00,		    /* ORIGIN igp */
			  0x40, 0x02, 0x06,			    /* AS_PATH */
			  0x02, 0x01, 0x00, 0x00, 0xfd, 0xe9,	    /* AS_SEQ 65001 */
			  0x40, 0x03, 0x04, 0x0a, 0x00, 0x00, 0x02, /* NEXT_HOP */
			  0x40, 0x05, 0x03, 0x00, 0x00, 0x00),	    /* LOCAL_PREF, len 3 */
		.expect = BGP_ATTR_PARSE_WITHDRAW,
	},
	{
		.name = "local-pref-len-0-ebgp-oad",
		.desc = "LOCAL_PREF length 0 over an OAD session is treat-as-withdraw",
		.sort = BGP_PEER_EBGP,
		.sub_sort = BGP_PEER_EBGP_OAD,
		.has_nlri = true,
		ATTR_DATA(0x40, 0x01, 0x01, 0x00,		    /* ORIGIN igp */
			  0x40, 0x02, 0x06,			    /* AS_PATH */
			  0x02, 0x01, 0x00, 0x00, 0xfd, 0xe9,	    /* AS_SEQ 65001 */
			  0x40, 0x03, 0x04, 0x0a, 0x00, 0x00, 0x02, /* NEXT_HOP */
			  0x40, 0x05, 0x00),			    /* LOCAL_PREF, len 0 */
		.expect = BGP_ATTR_PARSE_WITHDRAW,
	},
};

static const char *parse_ret_str(enum bgp_attr_parse_ret ret)
{
	switch (ret) {
	case BGP_ATTR_PARSE_PROCEED:
		return "PROCEED";
	case BGP_ATTR_PARSE_ERROR:
		return "ERROR";
	case BGP_ATTR_PARSE_WITHDRAW:
		return "WITHDRAW";
	case BGP_ATTR_PARSE_ERROR_NOTIFYPLS:
		return "ERROR_NOTIFYPLS";
	case BGP_ATTR_PARSE_MISSING_MANDATORY:
		return "MISSING_MANDATORY";
	case BGP_ATTR_PARSE_WITHDRAW_IGNORE:
		return "WITHDRAW_IGNORE";
	}
	return "UNKNOWN";
}

static void print_hex(const char *label, const uint8_t *data, size_t len)
{
	size_t i;

	printf("  %-9s", label);
	for (i = 0; i < len; i++) {
		if (i && !(i % 16))
			printf("\n           ");
		printf(" %02x", data[i]);
	}
	printf("\n");
}

/* Print the octets bgp_attr_parse() is about to be handed, and how many. */
static void print_data(const uint8_t *data, size_t len)
{
	printf("  len:      %zu\n", len);
	print_hex("data:", data, len);
}

/*
 * Re-advertise attr to peer the way an UPDATE would, and return the flags
 * octet bgp_packet_attribute() wrote for attribute type, or -1 if absent.
 */
static size_t encoded_attr(struct peer *peer, struct attr *attr, uint8_t type, uint8_t *out,
			   size_t size)
{
	struct stream *s = stream_new(BGP_MAX_PACKET_SIZE);
	size_t len, i = 0, found = 0;

	len = bgp_packet_attribute(NULL, peer, s, attr, NULL, NULL, AFI_IP, SAFI_UNICAST, NULL,
				   NULL, NULL, 0, NULL, false, 0, NULL, NULL, false);

	while (i + 3 <= len) {
		size_t total;

		if (CHECK_FLAG(stream_getc_from(s, i), BGP_ATTR_FLAG_EXTLEN))
			total = 4 + stream_getw_from(s, i + 2);
		else
			total = 3 + stream_getc_from(s, i + 2);

		if (stream_getc_from(s, i + 1) == type) {
			found = MIN(total, size);
			memcpy(out, STREAM_DATA(s) + i, found);
			break;
		}
		i += total;
	}

	stream_free(s);
	return found;
}

static int encoded_flags(struct peer *peer, struct attr *attr, uint8_t type)
{
	uint8_t flags;

	return encoded_attr(peer, attr, type, &flags, sizeof(flags)) ? flags : -1;
}

static void parse_test(struct peer *peer, const struct attr_test *t)
{
	struct attr attr = {};
	struct bgp_nlri mp_update = {};
	struct bgp_nlri mp_withdraw = {};
	enum bgp_attr_parse_ret ret;
	int oldfailed = failed;

	printf("%s: %s\n", t->name, t->desc);

	peer->sort = t->sort;
	peer->sub_sort = t->sub_sort;
	peer->as = (t->sort == BGP_PEER_EBGP) ? 65001 : 65000;

	/*
	 * bgp_attr_aspath_check() calls peer_sort(), which *recomputes*
	 * peer->sort from local_as/as_type rather than reading it back.
	 * Without these two fields peer_calc_sort() takes its "local_as == 0"
	 * branch and forces BGP_PEER_INTERNAL, quietly discarding the sort
	 * the case asked for and skipping the eBGP-only AS_PATH checks.
	 */
	peer->local_as = 65000;
	peer->as_type = AS_SPECIFIED;
	assert(peer_sort(peer) == t->sort);

	stream_reset(peer->connection->curr);
	stream_write(peer->connection->curr, t->data, t->len);
	stream_set_getp(peer->connection->curr, 0);

	print_data(t->data, t->len);

	if (t->as2)
		UNSET_FLAG(peer->cap, PEER_CAP_AS4_RCV | PEER_CAP_AS4_ADV);

	ret = bgp_attr_parse(peer->connection, &attr, t->len, &mp_update, &mp_withdraw,
			     t->has_nlri);

	SET_FLAG(peer->cap, PEER_CAP_AS4_RCV | PEER_CAP_AS4_ADV);

	printf("  got:      %s\n", parse_ret_str(ret));
	printf("  expected: %s\n", parse_ret_str(t->expect));

	if (ret != t->expect)
		failed++;

	if (t->transit) {
		struct transit *transit = bgp_attr_get_transit(&attr);

		print_hex("transit:", transit ? transit->val : NULL,
			  transit ? (size_t)transit->length : 0);
		print_hex("expected:", t->transit, t->transit_len);

		if (!transit || (size_t)transit->length != t->transit_len ||
		    memcmp(transit->val, t->transit, t->transit_len))
			failed++;
	}

	if (t->out_type) {
		int flags = encoded_flags(peer, &attr, t->out_type);

		printf("  flags:    0x%02x\n", flags);
		printf("  expected: 0x%02x\n", t->out_flags);

		if (flags != t->out_flags)
			failed++;
	}

	if (tty)
		printf("%s", (failed > oldfailed) ? VT100_RED "failed!" VT100_RESET
						  : VT100_GREEN "OK" VT100_RESET);
	else
		printf("%s", (failed > oldfailed) ? "failed!" : "OK");
	printf("\n\n");

	bgp_attr_unintern_sub(&attr);
}

/*
 * AS 0 (RFC 7607 section 2) in each attribute that carries AS numbers, by each
 * sort of neighbor, from a speaker with four-octet AS numbers and from one
 * without.
 */
#define NEIGHBOR_AS   65001
#define CONFED_ID     64999
#define CONFED_PEER   65010
#define NO_AGGREGATOR 0
#define WITHDRAWN     NULL
/* an AS that a two-octet speaker writes as it is */
#define TRANSIT 64500
#define FAR_AS	70000
/* a member of the neighbor's confederation */
#define OTHER_MEMBER 70100

static const struct as_zero_neighbor {
	const char *name;
	enum bgp_peer_sort sort;
	enum bgp_peer_sub_sort sub_sort;
	as_t as;
} as_zero_neighbors[] = {
	{ "internal", BGP_PEER_IBGP, 0, 65000 },
	{ "external", BGP_PEER_EBGP, 0, NEIGHBOR_AS },
	{ "OAD", BGP_PEER_EBGP, BGP_PEER_EBGP_OAD, NEIGHBOR_AS },
	{ "confederation", BGP_PEER_CONFED, 0, CONFED_PEER },
};

#define AS_ZERO_PATH_MAX 3

static const struct as_zero_test {
	const char *name;
	/* from a speaker with two-octet AS numbers */
	bool as2;
	/* behind the AS of the neighbor */
	int path_len;
	as_t path[AS_ZERO_PATH_MAX];
	/* AS4_PATH, 0 long for none */
	int as4_len;
	as_t as4[AS_ZERO_PATH_MAX];
	/* a segment for each AS of AS4_PATH, one AS_SEQUENCE for all where it is unset */
	uint8_t as4_segment[AS_ZERO_PATH_MAX];
	bool aggregator;
	as_t aggregator_as;
	bool as4_aggregator;
	as_t as4_aggregator_as;
	/* without reject-as-sets, which is on where nobody says otherwise */
	bool takes_sets;
	/* the path behind the AS of the neighbor, WITHDRAWN for a withdrawal */
	const char *want_path;
	as_t want_aggregator;
} as_zero_tests[] = {
	{ .name = "no AS 0", .path_len = 1, .path = { TRANSIT }, .want_path = "64500" },
	{ .name = "AS_PATH", .path_len = 1, .path = { 0 }, .want_path = WITHDRAWN },
	{ .name = "AS_PATH in the middle",
	  .path_len = 3,
	  .path = { TRANSIT, 0, TRANSIT },
	  .want_path = WITHDRAWN },
	{ .name = "AGGREGATOR",
	  .path_len = 1,
	  .path = { TRANSIT },
	  .aggregator = true,
	  .want_path = "64500" },
	{ .name = "two octets, no AS 0",
	  .as2 = true,
	  .path_len = 2,
	  .path = { TRANSIT, BGP_AS_TRANS },
	  .as4_len = 1,
	  .as4 = { FAR_AS },
	  .aggregator = true,
	  .aggregator_as = BGP_AS_TRANS,
	  .as4_aggregator = true,
	  .as4_aggregator_as = FAR_AS,
	  .want_path = "64500 70000",
	  .want_aggregator = FAR_AS },
	{ .name = "two octets, AS_PATH",
	  .as2 = true,
	  .path_len = 1,
	  .path = { 0 },
	  .want_path = WITHDRAWN },
	{ .name = "two octets, AS_PATH where AS4_PATH takes its place",
	  .as2 = true,
	  .path_len = 2,
	  .path = { TRANSIT, 0 },
	  .as4_len = 1,
	  .as4 = { FAR_AS },
	  .want_path = WITHDRAWN },
	{ .name = "two octets, AGGREGATOR",
	  .as2 = true,
	  .path_len = 1,
	  .path = { TRANSIT },
	  .aggregator = true,
	  .want_path = "64500" },
	{ .name = "two octets, AS4_PATH",
	  .as2 = true,
	  .path_len = 2,
	  .path = { TRANSIT, BGP_AS_TRANS },
	  .as4_len = 1,
	  .as4 = { 0 },
	  .want_path = "64500 23456" },
	{ .name = "two octets, AS4_AGGREGATOR",
	  .as2 = true,
	  .path_len = 1,
	  .path = { TRANSIT },
	  .aggregator = true,
	  .aggregator_as = BGP_AS_TRANS,
	  .as4_aggregator = true,
	  .want_path = "64500",
	  .want_aggregator = BGP_AS_TRANS },
};

/*
 * A neighbor with two octets for an AS number passes on an AS4_PATH that has
 * segments of a confederation: they are left out, the others count.
 */
static const struct as_zero_test as4_confed_tests[] = {
	{ .name = "AS_CONFED_SEQUENCE in front",
	  .as2 = true,
	  .path_len = 2,
	  .path = { TRANSIT, BGP_AS_TRANS },
	  .as4_len = 2,
	  .as4 = { OTHER_MEMBER, FAR_AS },
	  .as4_segment = { AS_CONFED_SEQUENCE, AS_SEQUENCE },
	  .want_path = "64500 70000" },
	{ .name = "AS_CONFED_SET in front",
	  .as2 = true,
	  .path_len = 2,
	  .path = { TRANSIT, BGP_AS_TRANS },
	  .as4_len = 2,
	  .as4 = { OTHER_MEMBER, FAR_AS },
	  .as4_segment = { AS_CONFED_SET, AS_SEQUENCE },
	  .takes_sets = true,
	  .want_path = "64500 70000" },
	{ .name = "AS_CONFED_SEQUENCE in the middle",
	  .as2 = true,
	  .path_len = 3,
	  .path = { TRANSIT, BGP_AS_TRANS, BGP_AS_TRANS },
	  .as4_len = 3,
	  .as4 = { FAR_AS, OTHER_MEMBER, FAR_AS + 1 },
	  .as4_segment = { AS_SEQUENCE, AS_CONFED_SEQUENCE, AS_SEQUENCE },
	  .want_path = "64500 70000 70001" },
	{ .name = "AS_CONFED_SET at the end",
	  .as2 = true,
	  .path_len = 2,
	  .path = { TRANSIT, BGP_AS_TRANS },
	  .as4_len = 2,
	  .as4 = { FAR_AS, OTHER_MEMBER },
	  .as4_segment = { AS_SEQUENCE, AS_CONFED_SET },
	  .takes_sets = true,
	  .want_path = "64500 70000" },
	{ .name = "AS_CONFED_SET with reject-as-sets",
	  .as2 = true,
	  .path_len = 2,
	  .path = { TRANSIT, BGP_AS_TRANS },
	  .as4_len = 2,
	  .as4 = { OTHER_MEMBER, FAR_AS },
	  .as4_segment = { AS_CONFED_SET, AS_SEQUENCE },
	  .want_path = WITHDRAWN },
	{ .name = "nothing but AS_CONFED_SEQUENCE",
	  .as2 = true,
	  .path_len = 2,
	  .path = { TRANSIT, BGP_AS_TRANS },
	  .as4_len = 1,
	  .as4 = { OTHER_MEMBER },
	  .as4_segment = { AS_CONFED_SEQUENCE },
	  .want_path = "64500 23456" },
	{ .name = "AS_CONFED_SEQUENCE with AS 0",
	  .as2 = true,
	  .path_len = 2,
	  .path = { TRANSIT, BGP_AS_TRANS },
	  .as4_len = 2,
	  .as4 = { 0, FAR_AS },
	  .as4_segment = { AS_CONFED_SEQUENCE, AS_SEQUENCE },
	  .want_path = "64500 23456" },
};

static void put_as(struct stream *s, bool as2, as_t as)
{
	if (as2)
		stream_putw(s, as);
	else
		stream_putl(s, as);
}

/* The path attributes of t as this neighbor sends them. */
static size_t as_zero_put(struct stream *s, const struct as_zero_neighbor *from,
			  const struct as_zero_test *t)
{
	bool confed = from->sort == BGP_PEER_CONFED;
	size_t width = t->as2 ? 2 : 4;

	stream_put(s, (const uint8_t[]){ 0x40, BGP_ATTR_ORIGIN, 1, 0 }, 4);

	/* the neighbor in a segment of its own, for a confederation in one of that kind */
	stream_putc(s, BGP_ATTR_FLAG_TRANS);
	stream_putc(s, BGP_ATTR_AS_PATH);
	stream_putc(s, 2 + width + 2 + t->path_len * width);
	stream_putc(s, confed ? AS_CONFED_SEQUENCE : AS_SEQUENCE);
	stream_putc(s, 1);
	put_as(s, t->as2, from->as);
	stream_putc(s, AS_SEQUENCE);
	stream_putc(s, t->path_len);
	for (int i = 0; i < t->path_len; i++)
		put_as(s, t->as2, t->path[i]);

	stream_put(s, (const uint8_t[]){ 0x40, BGP_ATTR_NEXT_HOP, 4, 10, 0, 0, 2 }, 7);
	if (from->sort != BGP_PEER_EBGP)
		stream_put(s, (const uint8_t[]){ 0x40, BGP_ATTR_LOCAL_PREF, 4, 0, 0, 0, 100 }, 7);

	if (t->aggregator) {
		stream_putc(s, BGP_ATTR_FLAG_OPTIONAL | BGP_ATTR_FLAG_TRANS);
		stream_putc(s, BGP_ATTR_AGGREGATOR);
		stream_putc(s, width + 4);
		put_as(s, t->as2, t->aggregator_as);
		stream_putl(s, 0x0a000001);
	}
	if (t->as4_len && t->as4_segment[0]) {
		stream_putc(s, BGP_ATTR_FLAG_OPTIONAL | BGP_ATTR_FLAG_TRANS);
		stream_putc(s, BGP_ATTR_AS4_PATH);
		stream_putc(s, t->as4_len * 6);
		for (int i = 0; i < t->as4_len; i++) {
			stream_putc(s, t->as4_segment[i]);
			stream_putc(s, 1);
			stream_putl(s, t->as4[i]);
		}
	} else if (t->as4_len) {
		stream_putc(s, BGP_ATTR_FLAG_OPTIONAL | BGP_ATTR_FLAG_TRANS);
		stream_putc(s, BGP_ATTR_AS4_PATH);
		stream_putc(s, 2 + t->as4_len * 4);
		stream_putc(s, AS_SEQUENCE);
		stream_putc(s, t->as4_len);
		for (int i = 0; i < t->as4_len; i++)
			stream_putl(s, t->as4[i]);
	}
	if (t->as4_aggregator) {
		stream_putc(s, BGP_ATTR_FLAG_OPTIONAL | BGP_ATTR_FLAG_TRANS);
		stream_putc(s, BGP_ATTR_AS4_AGGREGATOR);
		stream_putc(s, 8);
		stream_putl(s, t->as4_aggregator_as);
		stream_putl(s, 0x0a000001);
	}
	return stream_get_endp(s);
}

static bool as_zero_test(struct peer *peer, const struct as_zero_neighbor *from,
			 const struct as_zero_test *t)
{
	struct bgp_nlri mp_update = {}, mp_withdraw = {};
	struct attr attr = {};
	enum bgp_attr_parse_ret ret;
	const char *path = "";
	char want[64];
	size_t len;
	as_t aggregator;
	bool ok;

	peer->sort = from->sort;
	peer->sub_sort = from->sub_sort;
	peer->as = from->as;
	peer->local_as = 65000;
	peer->as_type = AS_SPECIFIED;
	assert(peer_sort(peer) == from->sort);

	stream_reset(peer->connection->curr);
	len = as_zero_put(peer->connection->curr, from, t);
	if (t->as2)
		UNSET_FLAG(peer->cap, PEER_CAP_AS4_RCV | PEER_CAP_AS4_ADV);
	peer->bgp->reject_as_sets = !t->takes_sets;
	ret = bgp_attr_parse(peer->connection, &attr, len, &mp_update, &mp_withdraw, true);
	peer->bgp->reject_as_sets = true;
	SET_FLAG(peer->cap, PEER_CAP_AS4_RCV | PEER_CAP_AS4_ADV);

	if (attr.aspath)
		path = aspath_print(attr.aspath);
	aggregator = bgp_attr_exists(&attr, BGP_ATTR_AGGREGATOR) ? attr.aggregator_as
								 : NO_AGGREGATOR;
	if (t->want_path) {
		snprintfrr(want, sizeof(want), from->sort == BGP_PEER_CONFED ? "(%u) %s" : "%u %s",
			   from->as, t->want_path);
		ok = ret == BGP_ATTR_PARSE_PROCEED && strmatch(path, want) &&
		     aggregator == t->want_aggregator;
	} else {
		ok = ret == BGP_ATTR_PARSE_WITHDRAW;
	}
	printf("  %s, path \"%s\", aggregator %u\n", parse_ret_str(ret), path, aggregator);
	bgp_attr_unintern_sub(&attr);
	return ok;
}

static void as_zero_run(struct bgp *bgp, struct peer *peer)
{
	bgp_confederation_id_set(bgp, CONFED_ID, "64999");
	bgp_confederation_peers_add(bgp, CONFED_PEER, "65010");
	for (size_t n = 0; n < array_size(as_zero_neighbors); n++) {
		for (size_t i = 0; i < array_size(as_zero_tests); i++) {
			bool ok = as_zero_test(peer, &as_zero_neighbors[n], &as_zero_tests[i]);

			printf("AS 0, %s neighbor, %s: %s\n", as_zero_neighbors[n].name,
			       as_zero_tests[i].name, ok ? "OK" : "failed!");
			failed += !ok;
		}
		for (size_t i = 0; i < array_size(as4_confed_tests); i++) {
			bool ok = as_zero_test(peer, &as_zero_neighbors[n], &as4_confed_tests[i]);

			printf("AS4_PATH, %s neighbor, %s: %s\n", as_zero_neighbors[n].name,
			       as4_confed_tests[i].name, ok ? "OK" : "failed!");
			failed += !ok;
		}
	}
}

/*
 * An attribute that is discarded is one that was not there: the UPDATE gives the
 * same attributes as without it.
 */
enum psid_tlv {
	PSID_TLV_NONE,
	PSID_TLV_LABEL_INDEX,
	PSID_TLV_SHORT_LABEL_INDEX,
	PSID_TLV_CUT_OFF,
	PSID_TLV_VPN,
	PSID_TLV_L3_SERVICE,
	PSID_TLV_L2_SERVICE,
};

static const struct {
	const uint8_t *data;
	size_t len;
} psid_tlvs[] = {
	[PSID_TLV_LABEL_INDEX] = { ATTR_DATA(0x01, 0x00, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
					     0x05) },
	/* one octet less than a label index has */
	[PSID_TLV_SHORT_LABEL_INDEX] = { ATTR_DATA(0x01, 0x00, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00,
						   0x05) },
	/* the attribute ends behind the length */
	[PSID_TLV_CUT_OFF] = { ATTR_DATA(0x01, 0x00, 0x07) },
	/* 2001:db8:1::1 */
	[PSID_TLV_VPN] = { ATTR_DATA(0x04, 0x00, 0x13, 0x00, 0x00, 0x00, 0x20, 0x01, 0x0d, 0xb8,
				     0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
				     0x00, 0x01) },
	/* the SID 2001:db8:2::1, End.DT46 */
	[PSID_TLV_L3_SERVICE] = { ATTR_DATA(0x05, 0x00, 0x19, 0x00, 0x01, 0x00, 0x15, 0x00, 0x20,
					    0x01, 0x0d, 0xb8, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00,
					    0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x14,
					    0x00) },
	/* the SID 2001:db8:2::1, End.DT2U */
	[PSID_TLV_L2_SERVICE] = { ATTR_DATA(0x06, 0x00, 0x19, 0x00, 0x01, 0x00, 0x15, 0x00, 0x20,
					    0x01, 0x0d, 0xb8, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00,
					    0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x17,
					    0x00) },
};

static const struct discard_test {
	const char *name;
	/* a neighbor with two octets for an AS number */
	bool as2;
	/* the attribute, or the TLVs of a PREFIX_SID */
	const uint8_t *data;
	size_t len;
	enum psid_tlv psid[2];
} discard_tests[] = {
	{ .name = "AGGREGATOR with AS 0",
	  ATTR_DATA(0xc0, 0x07, 0x08, 0x00, 0x00, 0x00, 0x00, 0x0a, 0x00, 0x00, 0x09) },
	{ .name = "AGGREGATOR with AS 0 in two octets",
	  .as2 = true,
	  ATTR_DATA(0xc0, 0x07, 0x06, 0x00, 0x00, 0x0a, 0x00, 0x00, 0x09) },
	{ .name = "AS4_AGGREGATOR with AS 0",
	  .as2 = true,
	  ATTR_DATA(0xc0, 0x12, 0x08, 0x00, 0x00, 0x00, 0x00, 0x0a, 0x00, 0x00, 0x09) },
	{ .name = "AGGREGATOR with a wrong length",
	  ATTR_DATA(0xc0, 0x07, 0x07, 0x00, 0x00, 0xfd, 0xe9, 0x0a, 0x00, 0x00) },
	{ .name = "ATOMIC_AGGREGATE with a value", ATTR_DATA(0x40, 0x06, 0x01, 0x00) },
	{ .name = "PREFIX_SID with one malformed TLV", .psid = { PSID_TLV_SHORT_LABEL_INDEX } },
	{ .name = "PREFIX_SID, malformed behind a label index",
	  .psid = { PSID_TLV_LABEL_INDEX, PSID_TLV_SHORT_LABEL_INDEX } },
	{ .name = "PREFIX_SID, malformed in front of a label index",
	  .psid = { PSID_TLV_SHORT_LABEL_INDEX, PSID_TLV_LABEL_INDEX } },
	{ .name = "PREFIX_SID, cut off behind a label index",
	  .psid = { PSID_TLV_LABEL_INDEX, PSID_TLV_CUT_OFF } },
	{ .name = "PREFIX_SID with two VPN SIDs", .psid = { PSID_TLV_VPN, PSID_TLV_VPN } },
	{ .name = "PREFIX_SID, malformed behind an L3 service",
	  .psid = { PSID_TLV_L3_SERVICE, PSID_TLV_SHORT_LABEL_INDEX } },
	{ .name = "PREFIX_SID, malformed behind an L2 service",
	  .psid = { PSID_TLV_L2_SERVICE, PSID_TLV_SHORT_LABEL_INDEX } },
	/* IPv4 unicast, 10.0.0.9, one good TLV, one that is longer than the rest */
	{ .name = "NHC, malformed behind a good TLV",
	  ATTR_DATA(0xc0, 0x27, 0x14, 0x00, 0x01, 0x01, 0x04, 0x0a, 0x00, 0x00, 0x09, 0x00, 0x03,
		    0x00, 0x04, 0x0a, 0x00, 0x00, 0x09, 0x00, 0x63, 0x00, 0x09) },
	{ .name = "AIGP with a wrong length",
	  ATTR_DATA(0x80, 0x1a, 0x05, 0x01, 0x00, 0x0b, 0x00, 0x00) },
	{ .name = "LINK_STATE, malformed behind a good TLV",
	  ATTR_DATA(0x80, 0x1d, 0x0c, 0x04, 0x47, 0x00, 0x03, 0x00, 0x00, 0x0a, 0x04, 0x47, 0x00,
		    0x09, 0x00) },
};

static enum bgp_attr_parse_ret discard_parse(struct peer *peer, const struct discard_test *t,
					     bool with, struct attr *attr)
{
	static const uint8_t before[] = {
		0x40,
		0x01,
		0x01,
		0x00, /* ORIGIN igp */
		0x40,
		0x05,
		0x04,
		0x00,
		0x00,
		0x00,
		0x64, /* LOCAL_PREF */
		/* MP_REACH_NLRI: IPv4 labeled unicast, 10.0.0.2, 198.51.100.0/24 label 16 */
		0x80,
		0x0e,
		0x10,
		0x00,
		0x01,
		0x04,
		0x04,
		0x0a,
		0x00,
		0x00,
		0x02,
		0x00,
		0x30,
		0x00,
		0x01,
		0x01,
		0xc6,
		0x33,
		0x64,
	};
	struct bgp_nlri mp_update = {}, mp_withdraw = {};
	struct stream *s = peer->connection->curr;
	enum bgp_attr_parse_ret ret;

	stream_reset(s);
	stream_put(s, before, sizeof(before));
	stream_putc(s, BGP_ATTR_FLAG_TRANS);
	stream_putc(s, BGP_ATTR_AS_PATH);
	stream_putc(s, t->as2 ? 4 : 6);
	stream_putc(s, AS_SEQUENCE);
	stream_putc(s, 1);
	put_as(s, t->as2, 65001);
	if (with && t->psid[0]) {
		stream_putc(s, BGP_ATTR_FLAG_OPTIONAL | BGP_ATTR_FLAG_TRANS);
		stream_putc(s, BGP_ATTR_PREFIX_SID);
		stream_putc(s, psid_tlvs[t->psid[0]].len + psid_tlvs[t->psid[1]].len);
		for (size_t i = 0; i < array_size(t->psid) && t->psid[i]; i++)
			stream_put(s, psid_tlvs[t->psid[i]].data, psid_tlvs[t->psid[i]].len);
	} else if (with) {
		stream_put(s, t->data, t->len);
	}

	if (t->as2)
		UNSET_FLAG(peer->cap, PEER_CAP_AS4_RCV | PEER_CAP_AS4_ADV);
	ret = bgp_attr_parse(peer->connection, attr, stream_get_endp(s), &mp_update, &mp_withdraw,
			     false);
	SET_FLAG(peer->cap, PEER_CAP_AS4_RCV | PEER_CAP_AS4_ADV);
	return ret;
}

static void discard_run(struct peer *peer)
{
	peer->sort = BGP_PEER_IBGP;
	peer->sub_sort = 0;
	peer->as = 65000;
	peer->local_as = 65000;
	peer->as_type = AS_SPECIFIED;

	for (size_t i = 0; i < array_size(discard_tests); i++) {
		const struct discard_test *t = &discard_tests[i];
		/* as an UPDATE begins in bgpd */
		struct attr without = { .label_index = BGP_INVALID_LABEL_INDEX };
		struct attr with = { .label_index = BGP_INVALID_LABEL_INDEX };
		enum bgp_attr_parse_ret ret_without = discard_parse(peer, t, false, &without);
		enum bgp_attr_parse_ret ret_with = discard_parse(peer, t, true, &with);
		bool ok = ret_without == BGP_ATTR_PARSE_PROCEED &&
			  ret_with == BGP_ATTR_PARSE_PROCEED && attrhash_cmp(&without, &with);

		printf("  %s, flags %" PRIx64 " and %" PRIx64 "\n", parse_ret_str(ret_with),
		       without.flag, with.flag);
		printf("discarded, %s: %s\n", t->name, ok ? "OK" : "failed!");
		failed += !ok;
		bgp_attr_unintern_sub(&without);
		bgp_attr_unintern_sub(&with);
	}
}

/*
 * A neighbor with two octets for an AS number sends an AS4_AGGREGATOR and no
 * AGGREGATOR that counts: the AS4_AGGREGATOR is the information about the
 * aggregating node, the AS and the address (RFC 6793 section 4.2.3).
 */
static const struct as4_aggregator_test {
	const char *name;
	const uint8_t *data;
	size_t len;
} as4_aggregator_tests[] = {
	{ .name = "alone",
	  ATTR_DATA(0xc0, 0x12, 0x08, 0x00, 0x01, 0x00, 0x10, 0x0a, 0x00, 0x00, 0x09) },
	{ .name = "beside an AGGREGATOR with AS 0",
	  ATTR_DATA(0xc0, 0x07, 0x06, 0x00, 0x00, 0x0a, 0x00, 0x00, 0x08, 0xc0, 0x12, 0x08, 0x00,
		    0x01, 0x00, 0x10, 0x0a, 0x00, 0x00, 0x09) },
};

static bool encoded_is(struct peer *peer, struct attr *attr, uint8_t type, const uint8_t *want,
		       size_t want_len)
{
	uint8_t got[32];
	size_t len = encoded_attr(peer, attr, type, got, sizeof(got));

	print_hex("sent:", got, len);
	print_hex("expected:", want, want_len);
	return len == want_len && !memcmp(got, want, len);
}

static bool as4_aggregator_test(struct peer *peer, const struct as4_aggregator_test *t)
{
	static const uint8_t before[] = {
		0x40, 0x01, 0x01, 0x00,			  /* ORIGIN igp */
		0x40, 0x02, 0x04, 0x02, 0x01, 0xfd, 0xe9, /* AS_PATH 65001 */
		0x40, 0x03, 0x04, 0x0a, 0x00, 0x00, 0x02, /* NEXT_HOP */
	};
	/* AS 65552, 10.0.0.9 */
	static const uint8_t four[] = { 0xc0, 0x07, 0x08, 0x00, 0x01, 0x00,
					0x10, 0x0a, 0x00, 0x00, 0x09 };
	static const uint8_t two[] = { 0xc0, 0x07, 0x06, 0x5b, 0xa0, 0x0a, 0x00, 0x00, 0x09 };
	static const uint8_t two_as4[] = { 0xc0, 0x12, 0x08, 0x00, 0x01, 0x00,
					   0x10, 0x0a, 0x00, 0x00, 0x09 };
	struct attr attr = { .label_index = BGP_INVALID_LABEL_INDEX };
	struct bgp_nlri mp_update = {}, mp_withdraw = {};
	struct stream *s = peer->connection->curr;
	bool ok;

	stream_reset(s);
	stream_put(s, before, sizeof(before));
	stream_put(s, t->data, t->len);

	UNSET_FLAG(peer->cap, PEER_CAP_AS4_RCV | PEER_CAP_AS4_ADV);
	ok = bgp_attr_parse(peer->connection, &attr, stream_get_endp(s), &mp_update, &mp_withdraw,
			    true) == BGP_ATTR_PARSE_PROCEED;
	ok = ok && encoded_is(peer, &attr, BGP_ATTR_AGGREGATOR, two, sizeof(two));
	ok = ok && encoded_is(peer, &attr, BGP_ATTR_AS4_AGGREGATOR, two_as4, sizeof(two_as4));
	SET_FLAG(peer->cap, PEER_CAP_AS4_RCV | PEER_CAP_AS4_ADV);
	ok = ok && encoded_is(peer, &attr, BGP_ATTR_AGGREGATOR, four, sizeof(four));
	bgp_attr_unintern_sub(&attr);
	return ok;
}

static void as4_aggregator_run(struct peer *peer)
{
	peer->sort = BGP_PEER_EBGP;
	peer->sub_sort = 0;
	peer->as = 65001;
	peer->local_as = 65000;
	peer->as_type = AS_SPECIFIED;

	for (size_t i = 0; i < array_size(as4_aggregator_tests); i++) {
		bool ok = as4_aggregator_test(peer, &as4_aggregator_tests[i]);

		printf("AS4_AGGREGATOR %s: %s\n", as4_aggregator_tests[i].name,
		       ok ? "OK" : "failed!");
		failed += !ok;
	}
}

static struct bgp *bgp;
static as_t asn = 65000;

int main(void)
{
	struct peer *peer;
	size_t i;
	int afi, safi;

	qobj_init();
	cmd_init(0);
	bgp_vty_init();
	master = event_master_create("test attr parse");
	bgp_test_schema_load();
	bgp_master_init(master, BGP_SOCKET_SNDBUF_SIZE, list_new());
	vrf_init(NULL, NULL, NULL, NULL);
	bgp_option_set(BGP_OPT_NO_LISTEN);
	bgp_attr_init();
	bgp_labels_init();
	/*
	 * community_parse() looks every community up in the alias hash, so a
	 * case carrying a well-formed COMMUNITIES attribute crashes on a NULL
	 * hash without this -- exactly as bgp_init() sets it up in bgpd.
	 */
	bgp_community_alias_init();

	if (fileno(stdout) >= 0)
		tty = isatty(fileno(stdout));

	if (bgp_get(&bgp, &asn, NULL, BGP_INSTANCE_TYPE_DEFAULT, NULL, ASNOTATION_PLAIN) < 0)
		return -1;

	peer = peer_create_accept(bgp, NULL);
	peer->host = (char *)"foo";
	peer->connection = bgp_peer_connection_new(peer, NULL, UNKNOWN);
	peer->connection->status = Established;
	peer->connection->curr = stream_new(BGP_MAX_PACKET_SIZE);

	/* AS_PATH blobs carry 4-octet ASNs */
	SET_FLAG(peer->cap, PEER_CAP_AS4_RCV);
	SET_FLAG(peer->cap, PEER_CAP_AS4_ADV);

	/* re-advertised COMMUNITIES are only encoded with send-community */
	SET_FLAG(peer->af_flags[AFI_IP][SAFI_UNICAST], PEER_FLAG_SEND_COMMUNITY);

	for (afi = AFI_IP; afi < AFI_MAX; afi++)
		for (safi = SAFI_UNICAST; safi < SAFI_MAX; safi++) {
			peer->afc[afi][safi] = 1;
			peer->afc_adv[afi][safi] = 1;
		}

	for (i = 0; i < array_size(attr_tests); i++)
		parse_test(peer, &attr_tests[i]);
	as_zero_run(bgp, peer);
	discard_run(peer);
	as4_aggregator_run(peer);

	printf("failures: %d\n", failed);
	return failed;
}
