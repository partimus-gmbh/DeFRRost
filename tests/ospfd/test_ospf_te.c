// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * OSPF MPLS-TE: Traffic Engineering Database update from received LSAs.
 *
 * With "mpls-te on", ospf_mpls_te_lsa_update() is the new-LSA hook for every
 * installed LSA: ospf_opaque_lsa_update_hook() runs the type-10 funclist for
 * all LSA types, so AS-scope (type 11) opaque LSAs reach it as well. Those
 * have lsa->area == NULL (ospf_packet.c, ospf_ls_upd), and an LSA advertised
 * by router 0.0.0.0, or an Inter-AS LSA without a Remote ASBR ID, has no
 * valid Link State vertex key (ls_vertex_add() returns NULL). The
 * parse/delete functions must reject or handle these without dereferencing
 * NULL.
 *
 * Each case runs a short sequence of LSA updates and deletes, then checks
 * the TED contents (vertices, subnets, node flags and area, prefix SID and
 * owner, Adj-SID). It then frees the TED and checks that no Link State Database
 * memory is left, so a leaked node fails the case without LeakSanitizer.
 *
 * An edge, a subnet or a remote ASBR of the TED can come from more than one
 * LSA. The withdrawal cases install their LSAs in the LSDB as ospfd does and
 * compare the whole TED, and what was exported as deleted, after one LSA goes.
 *
 * ospf_te.c is included so the static hooks can be called directly. Each
 * case runs in a child process so that a crash fails only that case.
 */

#include <zebra.h>

#include <sys/wait.h>

#include "frrevent.h"
#include "lib/command.h"
#include "lib/link_state.h"
#include "lib/log.h"
#include "lib/memory.h"
#include "lib/privs.h"
#include "lib/vrf.h"

/* What the last step exported as deleted, by the names a consumer finds it with */
static char exported[256];

static int export_msg(const struct ls_message *msg);
#define ls_send_msg(zclient, msg, dst) export_msg(msg)

#include "ospfd/ospf_te.c"

#include "tests/helpers/c/fork_alone.h"

struct event_loop *master;

/* Referenced by ospfd objects that are linked in but not exercised here. */
struct zebra_privs_t ospfd_privs;

enum kind { POSITIVE, NEGATIVE, BOUNDARY, CORNER };
static const char *const kind2str[] = { "positive", "negative", "boundary", "corner" };

/*
 * Result of the last step. Child exit codes are distinct from ASan/UBSan's
 * error exit code (1) so that a sanitizer report is never mistaken for one.
 */
enum result {
	HANDLED = 10,  /* hook returns 0 */
	REJECTED = 11, /* hook returns non-zero, no crash */
	MISMATCH = 12, /* TED contents or memory differ from the row */
};

static const char *result2str(int code)
{
	switch (code) {
	case HANDLED:
		return "handled";
	case REJECTED:
		return "rejected";
	case MISMATCH:
		return "mismatch";
	}
	return "abnormal exit";
}

enum lsa_body {
	BODY_ROUTER,	       /* Router LSA, no links */
	BODY_RI_CAPS,	       /* RI: Router Informational Capabilities TLV (RFC 7770) */
	BODY_RI_SR,	       /* RI: SR-Algorithm TLV, SPF */
	BODY_EXT_PREFIX,       /* Extended Prefix 10.1.0.0/24, Prefix-SID index 10 */
	BODY_EXT_LINK,	       /* Extended Link, p2p to 10.0.0.2, Adj-SID index 20 */
	BODY_INTER_AS,	       /* TE Link 10.8.0.1, Remote AS 65001, no Remote ASBR ID */
	BODY_HDR_ONLY,	       /* LSA header, no body */
	BODY_EXT_PREFIX_SHORT, /* Extended Prefix TLV header and 4 octets, no address */
	BODY_EXT_PREFIX_32,    /* as BODY_EXT_PREFIX, with prefix length 32 */
	BODY_EXT_PREFIX_33,    /* the same with 33 */
	BODY_EXT_PREFIX_255,   /* the same with 255 */
	BODY_EXT_PREFIX_LONG,  /* as BODY_EXT_PREFIX, the TLV claims 4 octets more */
	BODY_INTER_AS_ASBR,    /* as BODY_INTER_AS, with Remote ASBR ID 10.0.0.9 */
	BODY_INTER_AS_SELF,    /* the same with 10.0.0.1, the router that advertises it */
	BODY_INTER_AS_LOOP,    /* as BODY_INTER_AS, with Remote Interface IP 10.8.0.1, its own */
	BODY_INTER_AS_LAST,    /* as BODY_INTER_AS, the Local Interface IP is the last sub-TLV */
	BODY_INTER_AS_LONG,    /* TE Link TLV that claims 256 octets, one unknown sub-TLV */
	BODY_TE_ROUTER,	       /* TE Router Address TLV alone */
	BODY_TE_ROUTER_LONG,   /* the same, the TLV claims 256 octets */
	BODY_TE_ROUTER_LINK,   /* TE Router Address TLV, then BODY_INTER_AS */
};

enum op {
	OP_NONE,
	OP_UPDATE,	  /* ospf_mpls_te_lsa_update() */
	OP_DELETE,	  /* ospf_mpls_te_lsa_delete() */
	OP_LS_SUBNET_ADD, /* ls_subnet_add() for 10.1.0.0/24 directly */
};

struct step {
	enum op op;
	uint8_t lsa_type; /* OSPF_ROUTER_LSA / OSPF_OPAQUE_AREA_LSA / OSPF_OPAQUE_AS_LSA */
	uint8_t opaque_type;
	enum lsa_body body;
	const char *adv_router;
	const char *area; /* NULL: lsa->area = NULL, as for received AS-scope LSAs */
};

/* TED contents after the last step */
struct want {
	enum result result; /* of the last step */
	size_t vertices;
	size_t subnets;
	uint16_t node_flags;   /* LS_NODE_TYPE | LS_NODE_SR on the advertising router */
	const char *node_area; /* its node's area ID; NULL: no vertex expected */
	int sid;	       /* SR SID on 10.1.0.0/24; -1: none */
	int adj_sid;	       /* Adj-SID on edge 10.9.0.1; -1: none */
	/* of the advertising router, NONE: not looked at */
	enum ls_node_type node_type;
};

#define MAX_STEPS 3

struct tcase {
	const char *description;
	enum kind kind;
	struct step steps[MAX_STEPS];
	struct want expected;
};

#define NODE_FLAGS (LS_NODE_TYPE | LS_NODE_SR)

/* Steps */
#define UPD(t, o, b, adv, a)   { OP_UPDATE, t, o, b, adv, a }
#define DEL(t, o, b, adv, a)   { OP_DELETE, t, o, b, adv, a }
#define ROUTER(adv, a)	       UPD(OSPF_ROUTER_LSA, 0, BODY_ROUTER, adv, a)
#define RI(sc, b, adv, a)      UPD(sc, OPAQUE_TYPE_ROUTER_INFORMATION_LSA, b, adv, a)
#define EXT_PREFIX(sc, adv, a) UPD(sc, OPAQUE_TYPE_EXTENDED_PREFIX_LSA, BODY_EXT_PREFIX, adv, a)
#define EXT_LINK(sc, adv, a)   UPD(sc, OPAQUE_TYPE_EXTENDED_LINK_LSA, BODY_EXT_LINK, adv, a)
#define INTER_AS_LSA(op, b)    op(SC_AS, OPAQUE_TYPE_INTER_AS_LSA, b, "10.0.0.1", NULL)
#define SUBNET_ADD(adv)	       { OP_LS_SUBNET_ADD, 0, 0, 0, adv, NULL }

/* Opaque LSA flooding scope */
#define SC_AREA OSPF_OPAQUE_AREA_LSA
#define SC_AS	OSPF_OPAQUE_AS_LSA

static const struct tcase tcases[] = {
	{ "area router LSA from 10.0.0.1 updates the TED",
	  POSITIVE,
	  { ROUTER("10.0.0.1", "0.0.0.1") },
	  { HANDLED, 1, 0, LS_NODE_TYPE, "0.0.0.1", -1, -1 } },
	{ "area RI LSA from 10.0.0.1 updates the TED",
	  POSITIVE,
	  { RI(SC_AREA, BODY_RI_SR, "10.0.0.1", "0.0.0.1") },
	  { HANDLED, 1, 0, LS_NODE_SR, "0.0.0.1", -1, -1 } },
	{ "area Ext-Prefix LSA from 10.0.0.1 updates the TED",
	  POSITIVE,
	  { EXT_PREFIX(SC_AREA, "10.0.0.1", "0.0.0.1") },
	  { HANDLED, 1, 1, 0, "0.0.0.1", 10, -1 } },
	{ "area Ext-Link LSA from 10.0.0.1 sets the Adj-SID",
	  POSITIVE,
	  { EXT_LINK(SC_AREA, "10.0.0.1", "0.0.0.1") },
	  { HANDLED, 1, 0, 0, "0.0.0.1", -1, 20 } },
	{ "ls_subnet_add() from 10.0.0.1 adds the subnet and its vertex",
	  POSITIVE,
	  { SUBNET_ADD("10.0.0.1") },
	  { HANDLED, 1, 1, 0, "0.0.0.0", -1, -1 } },
	{ "AS-scope RI LSA with only a capabilities TLV is ignored",
	  NEGATIVE,
	  { RI(SC_AS, BODY_RI_CAPS, "10.0.0.1", NULL) },
	  { REJECTED, 0, 0, 0, NULL, -1, -1 } },
	{ "AS-scope RI LSA with SR-Algorithm is ignored",
	  NEGATIVE,
	  { RI(SC_AS, BODY_RI_SR, "10.0.0.1", NULL) },
	  { REJECTED, 0, 0, 0, NULL, -1, -1 } },
	{ "AS-scope Ext-Prefix LSA is ignored",
	  NEGATIVE,
	  { EXT_PREFIX(SC_AS, "10.0.0.1", NULL) },
	  { HANDLED, 0, 0, 0, NULL, -1, -1 } },
	{ "AS-scope Ext-Link LSA is ignored",
	  NEGATIVE,
	  { EXT_LINK(SC_AS, "10.0.0.1", NULL) },
	  { HANDLED, 0, 0, 0, NULL, -1, -1 } },
	{ "router LSA from 0.0.0.0 is rejected",
	  BOUNDARY,
	  { ROUTER("0.0.0.0", "0.0.0.1") },
	  { REJECTED, 0, 0, 0, NULL, -1, -1 } },
	{ "area RI LSA from 0.0.0.0 is rejected",
	  BOUNDARY,
	  { RI(SC_AREA, BODY_RI_SR, "0.0.0.0", "0.0.0.1") },
	  { REJECTED, 0, 0, 0, NULL, -1, -1 } },
	{ "area Ext-Prefix LSA from 0.0.0.0 is rejected",
	  BOUNDARY,
	  { EXT_PREFIX(SC_AREA, "0.0.0.0", "0.0.0.1") },
	  { REJECTED, 0, 0, 0, NULL, -1, -1 } },
	{ "ls_subnet_add() from 0.0.0.0 returns NULL",
	  BOUNDARY,
	  { SUBNET_ADD("0.0.0.0") },
	  { REJECTED, 0, 0, 0, NULL, -1, -1 } },
	{ "area Ext-Prefix LSA too short for its prefix is rejected",
	  BOUNDARY,
	  { UPD(SC_AREA, OPAQUE_TYPE_EXTENDED_PREFIX_LSA, BODY_EXT_PREFIX_SHORT, "10.0.0.1",
		"0.0.0.1") },
	  { REJECTED, 0, 0, 0, NULL, -1, -1 } },
	{ "AS-scope RI LSA with header only is rejected, no vertex",
	  BOUNDARY,
	  { RI(SC_AS, BODY_HDR_ONLY, "10.0.0.1", NULL) },
	  { REJECTED, 0, 0, 0, NULL, -1, -1 } },
	{ "Inter-AS LSA without a Remote ASBR ID adds no remote vertex",
	  BOUNDARY,
	  { UPD(SC_AS, OPAQUE_TYPE_INTER_AS_LSA, BODY_INTER_AS, "10.0.0.1", NULL) },
	  { HANDLED, 1, 1, LS_NODE_TYPE, "0.0.0.0", -1, -1 } },
	{ "AS-scope RI LSA from an area router leaves its vertex unchanged",
	  CORNER,
	  { ROUTER("10.0.0.1", "0.0.0.1"), RI(SC_AS, BODY_RI_SR, "10.0.0.1", NULL) },
	  { REJECTED, 1, 0, LS_NODE_TYPE, "0.0.0.1", -1, -1 } },
	{ "deleting an AS-scope RI LSA keeps area SR information",
	  CORNER,
	  { RI(SC_AREA, BODY_RI_SR, "10.0.0.1", "0.0.0.1"),
	    RI(SC_AS, BODY_RI_CAPS, "10.0.0.1", NULL),
	    DEL(SC_AS, OPAQUE_TYPE_ROUTER_INFORMATION_LSA, BODY_RI_CAPS, "10.0.0.1", NULL) },
	  { REJECTED, 1, 0, LS_NODE_SR, "0.0.0.1", -1, -1 } },
	{ "deleting an AS-scope Ext-Prefix LSA keeps the area prefix SID",
	  CORNER,
	  { EXT_PREFIX(SC_AREA, "10.0.0.1", "0.0.0.1"),
	    DEL(SC_AS, OPAQUE_TYPE_EXTENDED_PREFIX_LSA, BODY_EXT_PREFIX, "10.0.0.1", NULL) },
	  { HANDLED, 1, 1, 0, "0.0.0.1", 10, -1 } },
	{ "deleting an AS-scope Ext-Link LSA keeps the area Adj-SID",
	  CORNER,
	  { EXT_LINK(SC_AREA, "10.0.0.1", "0.0.0.1"),
	    DEL(SC_AS, OPAQUE_TYPE_EXTENDED_LINK_LSA, BODY_EXT_LINK, "10.0.0.1", NULL) },
	  { HANDLED, 1, 0, 0, "0.0.0.1", -1, 20 } },
	{ "deleting an area Ext-Link LSA clears its Adj-SID",
	  CORNER,
	  { EXT_LINK(SC_AREA, "10.0.0.1", "0.0.0.1"),
	    DEL(SC_AREA, OPAQUE_TYPE_EXTENDED_LINK_LSA, BODY_EXT_LINK, "10.0.0.1", "0.0.0.1") },
	  { HANDLED, 1, 0, 0, "0.0.0.1", -1, -1 } },
	{ "deleting an unknown AS-scope RI LSA is rejected",
	  CORNER,
	  { DEL(SC_AS, OPAQUE_TYPE_ROUTER_INFORMATION_LSA, BODY_RI_SR, "10.0.0.1", NULL) },
	  { REJECTED, 0, 0, 0, NULL, -1, -1 } },
	{ "deleting an unknown area RI LSA is rejected",
	  CORNER,
	  { DEL(SC_AREA, OPAQUE_TYPE_ROUTER_INFORMATION_LSA, BODY_RI_SR, "10.0.0.1", "0.0.0.1") },
	  { REJECTED, 0, 0, 0, NULL, -1, -1 } },
	{ "Ext-Prefix LSA of a prefix length 32 updates the TED",
	  POSITIVE,
	  { UPD(SC_AREA, OPAQUE_TYPE_EXTENDED_PREFIX_LSA, BODY_EXT_PREFIX_32, "10.0.0.1",
		"0.0.0.1") },
	  { HANDLED, 1, 1, 0, "0.0.0.1", -1, -1 } },
	{ "Ext-Prefix LSA of a prefix length 33 is rejected",
	  BOUNDARY,
	  { UPD(SC_AREA, OPAQUE_TYPE_EXTENDED_PREFIX_LSA, BODY_EXT_PREFIX_33, "10.0.0.1",
		"0.0.0.1") },
	  { REJECTED, 0, 0, 0, NULL, -1, -1 } },
	{ "Ext-Prefix LSA of a prefix length 255 is rejected",
	  BOUNDARY,
	  { UPD(SC_AREA, OPAQUE_TYPE_EXTENDED_PREFIX_LSA, BODY_EXT_PREFIX_255, "10.0.0.1",
		"0.0.0.1") },
	  { REJECTED, 0, 0, 0, NULL, -1, -1 } },
	{ "deleting an Ext-Prefix LSA of a prefix length 255 keeps the area prefix SID",
	  BOUNDARY,
	  { EXT_PREFIX(SC_AREA, "10.0.0.1", "0.0.0.1"),
	    DEL(SC_AREA, OPAQUE_TYPE_EXTENDED_PREFIX_LSA, BODY_EXT_PREFIX_255, "10.0.0.1",
		"0.0.0.1") },
	  { REJECTED, 1, 1, 0, "0.0.0.1", 10, -1 } },
	{ "Ext-Prefix TLV longer than its LSA adds no subnet",
	  BOUNDARY,
	  { UPD(SC_AREA, OPAQUE_TYPE_EXTENDED_PREFIX_LSA, BODY_EXT_PREFIX_LONG, "10.0.0.1",
		"0.0.0.1") },
	  { REJECTED, 0, 0, 0, NULL, -1, -1 } },
	{ "Inter-AS LSA with a Remote ASBR ID adds both ASBRs",
	  POSITIVE,
	  { UPD(SC_AS, OPAQUE_TYPE_INTER_AS_LSA, BODY_INTER_AS_ASBR, "10.0.0.1", NULL) },
	  { HANDLED, 2, 2, LS_NODE_TYPE, "0.0.0.0", -1, -1 } },
	{ "Inter-AS LSA whose Remote ASBR ID is its own router adds no remote vertex",
	  BOUNDARY,
	  { INTER_AS_LSA(UPD, BODY_INTER_AS_SELF) },
	  { HANDLED, 1, 1, LS_NODE_TYPE, "0.0.0.0", -1, -1, ASBR } },
	{ "deleting an Inter-AS LSA whose Remote ASBR ID is its own router keeps the ASBR",
	  BOUNDARY,
	  { INTER_AS_LSA(UPD, BODY_INTER_AS_SELF), INTER_AS_LSA(DEL, BODY_INTER_AS_SELF) },
	  { HANDLED, 1, 0, LS_NODE_TYPE, "0.0.0.0", -1, -1, ASBR } },
	{ "deleting an Inter-AS LSA whose remote interface is its own keeps the ASBR",
	  BOUNDARY,
	  { INTER_AS_LSA(UPD, BODY_INTER_AS_LOOP), INTER_AS_LSA(DEL, BODY_INTER_AS_LOOP) },
	  { HANDLED, 1, 0, LS_NODE_TYPE, "0.0.0.0", -1, -1, ASBR } },
	{ "deleting an Inter-AS LSA with a Remote ASBR ID removes the remote ASBR",
	  POSITIVE,
	  { INTER_AS_LSA(UPD, BODY_INTER_AS_ASBR), INTER_AS_LSA(DEL, BODY_INTER_AS_ASBR) },
	  { HANDLED, 1, 0, LS_NODE_TYPE, "0.0.0.0", -1, -1, ASBR } },
	{ "deleting an Inter-AS LSA behind a Router Address TLV removes its subnet",
	  POSITIVE,
	  { INTER_AS_LSA(UPD, BODY_TE_ROUTER_LINK), INTER_AS_LSA(DEL, BODY_TE_ROUTER_LINK) },
	  { HANDLED, 1, 0, LS_NODE_TYPE, "0.0.0.0", -1, -1, ASBR } },
	{ "deleting an Inter-AS LSA with the local address last removes its subnet",
	  BOUNDARY,
	  { INTER_AS_LSA(UPD, BODY_INTER_AS_LAST), INTER_AS_LSA(DEL, BODY_INTER_AS_LAST) },
	  { HANDLED, 1, 0, LS_NODE_TYPE, "0.0.0.0", -1, -1, ASBR } },
	{ "deleting a TE LSA with header only is rejected",
	  BOUNDARY,
	  { INTER_AS_LSA(UPD, BODY_INTER_AS), INTER_AS_LSA(DEL, BODY_HDR_ONLY) },
	  { REJECTED, 1, 1, LS_NODE_TYPE, "0.0.0.0", -1, -1, ASBR } },
	{ "deleting a TE LSA with a Router Address TLV alone changes nothing",
	  BOUNDARY,
	  { INTER_AS_LSA(UPD, BODY_INTER_AS), INTER_AS_LSA(DEL, BODY_TE_ROUTER) },
	  { HANDLED, 1, 1, LS_NODE_TYPE, "0.0.0.0", -1, -1, ASBR } },
	{ "deleting a TE LSA with a Router Address TLV longer than it is rejected",
	  BOUNDARY,
	  { INTER_AS_LSA(UPD, BODY_INTER_AS), INTER_AS_LSA(DEL, BODY_TE_ROUTER_LONG) },
	  { REJECTED, 1, 1, LS_NODE_TYPE, "0.0.0.0", -1, -1, ASBR } },
	{ "deleting a TE LSA with a Link TLV longer than it changes nothing",
	  BOUNDARY,
	  { INTER_AS_LSA(UPD, BODY_INTER_AS), INTER_AS_LSA(DEL, BODY_INTER_AS_LONG) },
	  { HANDLED, 1, 1, LS_NODE_TYPE, "0.0.0.0", -1, -1, ASBR } },
};

/* The LSAs the withdrawal cases are made of */
enum lsa_kind {
	L_NONE,
	L_ROUTER,     /* a point-to-point link at .local, a stub /32 .stub, each if set */
	L_RI,	      /* SR-Algorithm */
	L_TE,	      /* TE Link .local, with .remote if set, a TE metric and a delay */
	L_INTER_AS,   /* the same in an AS-scope LSA, Remote AS 65001 and .asbr if set */
	L_EXT_LINK,   /* Adj-SID index 20 of the link .local */
	L_EXT_PREFIX, /* Prefix-SID index 10 of .local/32 */
};

struct lsa_step {
	enum op op;
	enum lsa_kind kind;
	const char *adv_router;
	const char *local;
	const char *remote;
	const char *asbr;
	const char *stub;
	const char *area; /* NULL: 0.0.0.0 */
};

#define MAX_LSA_STEPS 6

struct wcase {
	const char *description;
	enum kind kind;
	struct lsa_step steps[MAX_LSA_STEPS];
	/*
	 * The TED after the last step, each list in the order of its keys:
	 * vertices "ID:type", with "/AS" and "+sr", edges
	 * "local(source>destination ...)", subnets "prefix@vertex", with "+sid".
	 */
	const char *vertices;
	const char *edges;
	const char *subnets;
	const char *deleted; /* exported as deleted by the last step, NULL: not looked at */
};

#define ADD(k, adv, ...) { OP_UPDATE, k, adv, __VA_ARGS__ }
#define GO(k, adv, ...)	 { OP_DELETE, k, adv, __VA_ARGS__ }

static const struct wcase wcases[] = {
	{ "withdrawing a TE LSA keeps the edge of a Router LSA and an Adj-SID",
	  POSITIVE,
	  { ADD(L_ROUTER, "10.0.0.1", .local = "10.9.0.1"),
	    ADD(L_EXT_LINK, "10.0.0.1", .local = "10.9.0.1"),
	    ADD(L_TE, "10.0.0.1", .local = "10.9.0.1", .remote = "10.9.0.2"),
	    GO(L_TE, "10.0.0.1", .local = "10.9.0.1", .remote = "10.9.0.2") },
	  "10.0.0.1:standard",
	  "10.9.0.1(10.0.0.1>- ~10.9.0.2 metric sid)",
	  "10.9.0.1/32@10.0.0.1",
	  "" },
	{ "withdrawing a TE LSA keeps the edge of an Adj-SID alone",
	  POSITIVE,
	  { ADD(L_EXT_LINK, "10.0.0.1", .local = "10.9.0.1"),
	    ADD(L_TE, "10.0.0.1", .local = "10.9.0.1", .remote = "10.9.0.2"),
	    GO(L_TE, "10.0.0.1", .local = "10.9.0.1", .remote = "10.9.0.2") },
	  "10.0.0.1:none",
	  "10.9.0.1(10.0.0.1>- ~10.9.0.2 sid)",
	  "",
	  "" },
	{ "withdrawing a TE LSA keeps the edge and the subnet of a Router LSA",
	  POSITIVE,
	  { ADD(L_ROUTER, "10.0.0.1", .local = "10.9.0.1"),
	    ADD(L_TE, "10.0.0.1", .local = "10.9.0.1"), GO(L_TE, "10.0.0.1", .local = "10.9.0.1") },
	  "10.0.0.1:standard",
	  "10.9.0.1(10.0.0.1>- metric)",
	  "10.9.0.1/32@10.0.0.1",
	  "" },
	{ "withdrawing a TE LSA keeps the subnet of a stub link",
	  CORNER,
	  { ADD(L_ROUTER, "10.0.0.1", .stub = "10.9.0.1"),
	    ADD(L_TE, "10.0.0.1", .local = "10.9.0.1"), GO(L_TE, "10.0.0.1", .local = "10.9.0.1") },
	  "10.0.0.1:standard",
	  "",
	  "10.9.0.1/32@10.0.0.1",
	  NULL },
	{ "withdrawing a TE LSA keeps the subnet of a Prefix-SID",
	  CORNER,
	  { ADD(L_EXT_PREFIX, "10.0.0.1", .local = "10.9.0.1"),
	    ADD(L_TE, "10.0.0.1", .local = "10.9.0.1"), GO(L_TE, "10.0.0.1", .local = "10.9.0.1") },
	  "10.0.0.1:none",
	  "",
	  "10.9.0.1/32@10.0.0.1+sid",
	  NULL },
	{ "withdrawing a TE LSA alone removes its edge",
	  POSITIVE,
	  { ADD(L_TE, "10.0.0.1", .local = "10.9.0.1"), GO(L_TE, "10.0.0.1", .local = "10.9.0.1") },
	  "10.0.0.1:none",
	  "",
	  "",
	  NULL },
	{ "the exported deletion of an edge names it",
	  POSITIVE,
	  { ADD(L_TE, "10.0.0.1", .local = "10.9.0.1"), GO(L_TE, "10.0.0.1", .local = "10.9.0.1") },
	  "10.0.0.1:none",
	  "",
	  "",
	  "edge 10.9.0.1" },
	{ "withdrawing a TE LSA after the link left the Router LSA keeps the Adj-SID alone",
	  CORNER,
	  { ADD(L_ROUTER, "10.0.0.1", .local = "10.9.0.1"),
	    ADD(L_EXT_LINK, "10.0.0.1", .local = "10.9.0.1"),
	    ADD(L_TE, "10.0.0.1", .local = "10.9.0.1"), ADD(L_ROUTER, "10.0.0.1"),
	    GO(L_TE, "10.0.0.1", .local = "10.9.0.1") },
	  "10.0.0.1:standard",
	  "10.9.0.1(10.0.0.1>- sid)",
	  "",
	  NULL },
	{ "a link that leaves the TE LSA first, then the Router LSA, is removed",
	  CORNER,
	  { ADD(L_ROUTER, "10.0.0.1", .local = "10.9.0.1"),
	    ADD(L_TE, "10.0.0.1", .local = "10.9.0.1"), GO(L_TE, "10.0.0.1", .local = "10.9.0.1"),
	    ADD(L_ROUTER, "10.0.0.1") },
	  "10.0.0.1:standard",
	  "",
	  "",
	  NULL },
	{ "a link that leaves the Router LSA first, then the TE LSA, is removed",
	  CORNER,
	  { ADD(L_ROUTER, "10.0.0.1", .local = "10.9.0.1"),
	    ADD(L_TE, "10.0.0.1", .local = "10.9.0.1"), ADD(L_ROUTER, "10.0.0.1"),
	    GO(L_TE, "10.0.0.1", .local = "10.9.0.1") },
	  "10.0.0.1:standard",
	  "",
	  "",
	  NULL },
	{ "a link whose Adj-SID goes last is removed",
	  CORNER,
	  { ADD(L_ROUTER, "10.0.0.1", .local = "10.9.0.1"),
	    ADD(L_EXT_LINK, "10.0.0.1", .local = "10.9.0.1"),
	    ADD(L_TE, "10.0.0.1", .local = "10.9.0.1"), GO(L_TE, "10.0.0.1", .local = "10.9.0.1"),
	    ADD(L_ROUTER, "10.0.0.1"), GO(L_EXT_LINK, "10.0.0.1", .local = "10.9.0.1") },
	  "10.0.0.1:standard",
	  "",
	  "",
	  NULL },
	{ "a link that leaves the Router LSA behind its Adj-SID is removed",
	  CORNER,
	  { ADD(L_ROUTER, "10.0.0.1", .local = "10.9.0.1"),
	    ADD(L_EXT_LINK, "10.0.0.1", .local = "10.9.0.1"),
	    ADD(L_TE, "10.0.0.1", .local = "10.9.0.1"), GO(L_TE, "10.0.0.1", .local = "10.9.0.1"),
	    GO(L_EXT_LINK, "10.0.0.1", .local = "10.9.0.1"), ADD(L_ROUTER, "10.0.0.1") },
	  "10.0.0.1:standard",
	  "",
	  "",
	  NULL },
	{ "a link of the Router LSA alone is removed when it leaves it",
	  POSITIVE,
	  { ADD(L_ROUTER, "10.0.0.1", .local = "10.9.0.1"), ADD(L_ROUTER, "10.0.0.1") },
	  "10.0.0.1:standard",
	  "",
	  "",
	  "subnet 10.9.0.1/32 edge 10.9.0.1" },
	{ "the Router LSA of another area keeps the link",
	  CORNER,
	  { ADD(L_ROUTER, "10.0.0.1", .local = "10.9.0.1"),
	    ADD(L_ROUTER, "10.0.0.1", .area = "0.0.0.1") },
	  "10.0.0.1:standard",
	  "10.9.0.1(10.0.0.1>- metric)",
	  "10.9.0.1/32@10.0.0.1",
	  "" },
	{ "a link that leaves the Router LSA keeps the edge of its TE LSA alone",
	  CORNER,
	  { ADD(L_ROUTER, "10.0.0.1", .local = "10.9.0.1"),
	    ADD(L_TE, "10.0.0.1", .local = "10.9.0.1"), ADD(L_ROUTER, "10.0.0.1") },
	  "10.0.0.1:standard",
	  "10.9.0.1(10.0.0.1>- te)",
	  "",
	  "subnet 10.9.0.1/32" },
	{ "withdrawing an Adj-SID keeps the edge of its TE LSA",
	  POSITIVE,
	  { ADD(L_EXT_LINK, "10.0.0.1", .local = "10.9.0.1"),
	    ADD(L_TE, "10.0.0.1", .local = "10.9.0.1"),
	    GO(L_EXT_LINK, "10.0.0.1", .local = "10.9.0.1") },
	  "10.0.0.1:none",
	  "10.9.0.1(10.0.0.1>- te)",
	  "",
	  "" },
	{ "withdrawing an Inter-AS link that names itself keeps the router at its other end",
	  POSITIVE,
	  { ADD(L_ROUTER, "10.0.0.9", .local = "10.8.0.9"),
	    ADD(L_INTER_AS, "10.0.0.1", .local = "10.8.0.1", .remote = "10.8.0.9",
		.asbr = "10.0.0.1"),
	    GO(L_INTER_AS, "10.0.0.1", .local = "10.8.0.1", .remote = "10.8.0.9",
	       .asbr = "10.0.0.1") },
	  "10.0.0.1:asbr 10.0.0.9:standard",
	  "10.8.0.9(10.0.0.9>10.0.0.1 metric)",
	  "10.8.0.9/32@10.0.0.9",
	  "subnet 10.8.0.1/32 edge 10.8.0.1" },
	{ "withdrawing an Inter-AS link that names no ASBR keeps the router at its other end",
	  BOUNDARY,
	  { ADD(L_ROUTER, "10.0.0.9", .local = "10.8.0.9"),
	    ADD(L_INTER_AS, "10.0.0.1", .local = "10.8.0.1", .remote = "10.8.0.9"),
	    GO(L_INTER_AS, "10.0.0.1", .local = "10.8.0.1", .remote = "10.8.0.9") },
	  "10.0.0.1:asbr 10.0.0.9:standard",
	  "10.8.0.9(10.0.0.9>10.0.0.1 metric)",
	  "10.8.0.9/32@10.0.0.9",
	  NULL },
	{ "withdrawing an Inter-AS link gives a router of the area its own type back",
	  CORNER,
	  { ADD(L_ROUTER, "10.0.0.9", .local = "10.8.0.9"),
	    ADD(L_INTER_AS, "10.0.0.1", .local = "10.8.0.1", .asbr = "10.0.0.9"),
	    GO(L_INTER_AS, "10.0.0.1", .local = "10.8.0.1", .asbr = "10.0.0.9") },
	  "10.0.0.1:asbr 10.0.0.9:standard",
	  "10.8.0.9(10.0.0.9>- metric)",
	  "10.8.0.9/32@10.0.0.9",
	  NULL },
	{ "withdrawing an Inter-AS link keeps the subnet of its remote router's own LSA",
	  CORNER,
	  { ADD(L_ROUTER, "10.0.0.9", .stub = "10.0.0.9"),
	    ADD(L_INTER_AS, "10.0.0.1", .local = "10.8.0.1", .asbr = "10.0.0.9"),
	    GO(L_INTER_AS, "10.0.0.1", .local = "10.8.0.1", .asbr = "10.0.0.9") },
	  "10.0.0.1:asbr 10.0.0.9:standard",
	  "",
	  "10.0.0.9/32@10.0.0.9",
	  NULL },
	{ "withdrawing an Inter-AS link keeps a remote router known by Router Information",
	  CORNER,
	  { ADD(L_RI, "10.0.0.9"),
	    ADD(L_INTER_AS, "10.0.0.1", .local = "10.8.0.1", .asbr = "10.0.0.9"),
	    GO(L_INTER_AS, "10.0.0.1", .local = "10.8.0.1", .asbr = "10.0.0.9") },
	  "10.0.0.1:asbr 10.0.0.9:none+sr",
	  "",
	  "",
	  NULL },
	{ "withdrawing one of two Inter-AS links keeps their remote ASBR",
	  POSITIVE,
	  { ADD(L_INTER_AS, "10.0.0.1", .local = "10.8.0.1", .asbr = "10.0.0.9"),
	    ADD(L_INTER_AS, "10.0.0.1", .local = "10.8.0.2", .asbr = "10.0.0.9"),
	    GO(L_INTER_AS, "10.0.0.1", .local = "10.8.0.1", .asbr = "10.0.0.9") },
	  "10.0.0.1:asbr 10.0.0.9:remote-asbr/65001",
	  "10.8.0.2(10.0.0.1>10.0.0.9 te)",
	  "10.0.0.9/32@10.0.0.9 10.8.0.2/32@10.0.0.1",
	  "subnet 10.8.0.1/32 edge 10.8.0.1" },
	{ "withdrawing both Inter-AS links removes their remote ASBR",
	  POSITIVE,
	  { ADD(L_INTER_AS, "10.0.0.1", .local = "10.8.0.1", .asbr = "10.0.0.9"),
	    ADD(L_INTER_AS, "10.0.0.1", .local = "10.8.0.2", .asbr = "10.0.0.9"),
	    GO(L_INTER_AS, "10.0.0.1", .local = "10.8.0.1", .asbr = "10.0.0.9"),
	    GO(L_INTER_AS, "10.0.0.1", .local = "10.8.0.2", .asbr = "10.0.0.9") },
	  "10.0.0.1:asbr",
	  "",
	  "",
	  NULL },
	{ "a Router LSA withdrawn before keeps no remote ASBR",
	  BOUNDARY,
	  { ADD(L_ROUTER, "10.0.0.9"), GO(L_ROUTER, "10.0.0.9"),
	    ADD(L_INTER_AS, "10.0.0.1", .local = "10.8.0.1", .asbr = "10.0.0.9"),
	    GO(L_INTER_AS, "10.0.0.1", .local = "10.8.0.1", .asbr = "10.0.0.9") },
	  "10.0.0.1:asbr",
	  "",
	  "",
	  "node 10.0.0.9 subnet 10.8.0.1/32 edge 10.8.0.1" },
};

static struct ospf *ospf;
static struct list *areas;

static void put16(uint8_t *p, uint16_t v)
{
	v = htons(v);
	memcpy(p, &v, sizeof(v));
}

/* Build the LSA body after the 20-byte header; returns the total LSA size. */
static size_t build_body(uint8_t *buf, enum lsa_body body)
{
	uint8_t *p = buf + OSPF_LSA_HEADER_SIZE;
	uint8_t tlv[8];
	size_t size;

	switch (body) {
	case BODY_ROUTER:
		/* flags, zero, #links = 0 */
		return OSPF_LSA_HEADER_SIZE + 4;
	case BODY_RI_CAPS:
		/* Router Informational Capabilities: graceful restart capable */
		put16(p, RI_TLV_CAPABILITIES);
		put16(p + 2, RI_TLV_CAPABILITIES_SIZE);
		p[4] = 0x80;
		return OSPF_LSA_HEADER_SIZE + 8;
	case BODY_RI_SR:
		/* SR-Algorithm TLV: SPF (0), padded to 4 octets */
		put16(p, RI_SR_TLV_SR_ALGORITHM);
		put16(p + 2, 1);
		p[4] = SR_ALGORITHM_SPF;
		return OSPF_LSA_HEADER_SIZE + 8;
	case BODY_EXT_PREFIX:
		/* Extended Prefix TLV 10.1.0.0/24 + Prefix-SID sub-TLV, index 10 */
		put16(p, EXT_TLV_PREFIX);
		put16(p + 2, EXT_TLV_PREFIX_SIZE + TLV_HDR_SIZE + EXT_SUBTLV_PREFIX_SID_SIZE);
		p[4] = 1;  /* route type: intra-area */
		p[5] = 24; /* prefix length */
		p[8] = 10;
		p[9] = 1;
		put16(p + 12, EXT_SUBTLV_PREFIX_SID);
		put16(p + 14, EXT_SUBTLV_PREFIX_SID_SIZE);
		p[23] = 10;
		return OSPF_LSA_HEADER_SIZE + 24;
	case BODY_EXT_LINK:
		/* Extended Link TLV: p2p link to 10.0.0.2 over 10.9.0.1 + Adj-SID index 20 */
		put16(p, EXT_TLV_LINK);
		put16(p + 2, EXT_TLV_LINK_SIZE + TLV_HDR_SIZE + EXT_SUBTLV_ADJ_SID_SIZE);
		p[4] = 1;
		p[8] = 10;
		p[11] = 2;
		p[12] = 10;
		p[13] = 9;
		p[15] = 1;
		put16(p + 16, EXT_SUBTLV_ADJ_SID);
		put16(p + 18, EXT_SUBTLV_ADJ_SID_SIZE);
		p[27] = 20;
		return OSPF_LSA_HEADER_SIZE + 28;
	case BODY_EXT_PREFIX_32:
	case BODY_EXT_PREFIX_33:
	case BODY_EXT_PREFIX_255:
		size = build_body(buf, BODY_EXT_PREFIX);
		p[5] = body == BODY_EXT_PREFIX_32 ? 32 : body == BODY_EXT_PREFIX_33 ? 33 : 255;
		return size;
	case BODY_EXT_PREFIX_LONG:
		size = build_body(buf, BODY_EXT_PREFIX);
		p[3] += 4;
		return size;
	case BODY_INTER_AS_ASBR:
	case BODY_INTER_AS_SELF:
		size = build_body(buf, BODY_INTER_AS);
		p[3] += 8;
		put16(p + 20, TE_LINK_SUBTLV_RIP);
		put16(p + 22, TE_LINK_SUBTLV_DEF_SIZE);
		p[24] = 10;
		p[27] = body == BODY_INTER_AS_SELF ? 1 : 9;
		return size + 8;
	case BODY_INTER_AS_LOOP:
		size = build_body(buf, BODY_INTER_AS);
		p[3] += 8;
		put16(p + 20, TE_LINK_SUBTLV_RMTIF_IPADDR);
		put16(p + 22, TE_LINK_SUBTLV_DEF_SIZE);
		memcpy(p + 24, p + 8, 4);
		return size + 8;
	case BODY_INTER_AS_LAST:
		size = build_body(buf, BODY_INTER_AS);
		memcpy(tlv, p + 4, sizeof(tlv));
		memcpy(p + 4, p + 12, sizeof(tlv));
		memcpy(p + 12, tlv, sizeof(tlv));
		return size;
	case BODY_INTER_AS_LONG:
		put16(p, TE_TLV_LINK);
		put16(p + 2, 256);
		put16(p + 4, 0x7fff);
		put16(p + 6, 4);
		return OSPF_LSA_HEADER_SIZE + 12;
	case BODY_TE_ROUTER:
	case BODY_TE_ROUTER_LONG:
		put16(p, TE_TLV_ROUTER_ADDR);
		put16(p + 2, body == BODY_TE_ROUTER ? TE_LINK_SUBTLV_DEF_SIZE : 256);
		p[4] = 10;
		p[7] = 1;
		return OSPF_LSA_HEADER_SIZE + 8;
	case BODY_TE_ROUTER_LINK:
		size = build_body(buf, BODY_INTER_AS);
		memmove(p + 8, p, size - OSPF_LSA_HEADER_SIZE);
		memset(p, 0, 8);
		return build_body(buf, BODY_TE_ROUTER) + size - OSPF_LSA_HEADER_SIZE;
	case BODY_INTER_AS:
		/* TE Link TLV: Local Interface IP 10.8.0.1, Remote AS 65001 */
		put16(p, TE_TLV_LINK);
		put16(p + 2, 16);
		put16(p + 4, TE_LINK_SUBTLV_LCLIF_IPADDR);
		put16(p + 6, TE_LINK_SUBTLV_DEF_SIZE);
		p[8] = 10;
		p[9] = 8;
		p[11] = 1;
		put16(p + 12, TE_LINK_SUBTLV_RAS);
		put16(p + 14, TE_LINK_SUBTLV_DEF_SIZE);
		put16(p + 18, 65001);
		return OSPF_LSA_HEADER_SIZE + 20;
	case BODY_HDR_ONLY:
		return OSPF_LSA_HEADER_SIZE;
	case BODY_EXT_PREFIX_SHORT:
		put16(p, EXT_TLV_PREFIX);
		put16(p + 2, EXT_TLV_PREFIX_SIZE);
		p[4] = 1;
		p[5] = 24;
		return OSPF_LSA_HEADER_SIZE + TLV_HDR_SIZE + 4;
	}
	return OSPF_LSA_HEADER_SIZE;
}

static struct ospf_area *find_area(const char *id)
{
	struct ospf_area *area;
	struct listnode *node;
	struct in_addr addr;

	inet_pton(AF_INET, id, &addr);
	for (ALL_LIST_ELEMENTS_RO(areas, node, area))
		if (area->area_id.s_addr == addr.s_addr)
			return area;
	return NULL;
}

static struct ospf_lsa *make_lsa(const struct step *s)
{
	uint8_t buf[OSPF_MAX_LSA_SIZE] = {};
	struct ospf_lsa *lsa;
	size_t size;

	size = build_body(buf, s->body);
	lsa = ospf_lsa_new_and_data(size);
	memcpy(lsa->data, buf, size);
	lsa->data->type = s->lsa_type;
	lsa->data->length = htons(size);
	if (s->lsa_type != OSPF_ROUTER_LSA)
		lsa->data->id.s_addr = htonl(SET_OPAQUE_LSID(s->opaque_type, 0));
	else
		inet_pton(AF_INET, s->adv_router, &lsa->data->id);
	inet_pton(AF_INET, s->adv_router, &lsa->data->adv_router);
	lsa->area = s->area ? find_area(s->area) : NULL;
	return lsa;
}

static uint8_t *put_tlv(uint8_t *p, uint16_t type, uint16_t size)
{
	put16(p, type);
	put16(p + 2, size);
	return p + TLV_HDR_SIZE;
}

static uint8_t *put_addr_tlv(uint8_t *p, uint16_t type, const char *addr)
{
	p = put_tlv(p, type, 4);
	inet_pton(AF_INET, addr, p);
	return p + 4;
}

static uint8_t *put_num_tlv(uint8_t *p, uint16_t type, uint32_t num)
{
	p = put_tlv(p, type, 4);
	num = htonl(num);
	memcpy(p, &num, sizeof(num));
	return p + 4;
}

/* One link of a Router LSA with metric 10, the second address is the link data. */
static uint8_t *put_router_link(uint8_t *p, uint8_t type, const char *id, const char *data)
{
	inet_pton(AF_INET, id, p);
	inet_pton(AF_INET, data, p + 4);
	p[8] = type;
	put16(p + 10, 10);
	return p + OSPF_ROUTER_LSA_LINK_SIZE;
}

/* The LSA of a withdrawal case. Its ID follows .local, so two links have two LSAs. */
static struct ospf_lsa *make_step_lsa(const struct lsa_step *s)
{
	uint8_t buf[OSPF_MAX_LSA_SIZE] = {};
	uint8_t *body = buf + OSPF_LSA_HEADER_SIZE, *p = body;
	uint8_t type = OSPF_OPAQUE_AREA_LSA, opaque_type = 0;
	struct in_addr id = {};
	struct ospf_lsa *lsa;
	size_t size;

	switch (s->kind) {
	case L_NONE:
		break;
	case L_ROUTER:
		type = OSPF_ROUTER_LSA;
		put16(p + 2, !!s->local + !!s->stub);
		p += OSPF_ROUTER_LSA_MIN_SIZE;
		if (s->local)
			p = put_router_link(p, LSA_LINK_TYPE_POINTOPOINT, "10.0.0.2", s->local);
		if (s->stub)
			p = put_router_link(p, LSA_LINK_TYPE_STUB, s->stub, "255.255.255.255");
		break;
	case L_RI:
		opaque_type = OPAQUE_TYPE_ROUTER_INFORMATION_LSA;
		p = put_tlv(p, RI_SR_TLV_SR_ALGORITHM, 1) + 4;
		break;
	case L_INTER_AS:
	case L_TE:
		opaque_type = OPAQUE_TYPE_TRAFFIC_ENGINEERING_LSA;
		p = put_addr_tlv(p + TLV_HDR_SIZE, TE_LINK_SUBTLV_LCLIF_IPADDR, s->local);
		p = put_num_tlv(p, TE_LINK_SUBTLV_TE_METRIC, 5);
		p = put_num_tlv(p, TE_LINK_SUBTLV_AV_DELAY, 100);
		if (s->remote)
			p = put_addr_tlv(p, TE_LINK_SUBTLV_RMTIF_IPADDR, s->remote);
		if (s->kind == L_INTER_AS) {
			type = OSPF_OPAQUE_AS_LSA;
			opaque_type = OPAQUE_TYPE_INTER_AS_LSA;
			p = put_num_tlv(p, TE_LINK_SUBTLV_RAS, 65001);
		}
		if (s->asbr)
			p = put_addr_tlv(p, TE_LINK_SUBTLV_RIP, s->asbr);
		put_tlv(body, TE_TLV_LINK, p - body - TLV_HDR_SIZE);
		break;
	case L_EXT_LINK:
		opaque_type = OPAQUE_TYPE_EXTENDED_LINK_LSA;
		p += build_body(buf, BODY_EXT_LINK) - OSPF_LSA_HEADER_SIZE;
		inet_pton(AF_INET, s->local, body + 12);
		break;
	case L_EXT_PREFIX:
		opaque_type = OPAQUE_TYPE_EXTENDED_PREFIX_LSA;
		p += build_body(buf, BODY_EXT_PREFIX) - OSPF_LSA_HEADER_SIZE;
		body[5] = IPV4_MAX_BITLEN;
		inet_pton(AF_INET, s->local, body + 8);
		break;
	}

	size = p - buf;
	lsa = ospf_lsa_new_and_data(size);
	memcpy(lsa->data, buf, size);
	lsa->data->type = type;
	lsa->data->length = htons(size);
	inet_pton(AF_INET, s->adv_router, &lsa->data->adv_router);
	if (s->local)
		inet_pton(AF_INET, s->local, &id);
	lsa->data->id = lsa->data->adv_router;
	if (type != OSPF_ROUTER_LSA)
		lsa->data->id.s_addr =
			htonl(SET_OPAQUE_LSID(opaque_type, ntohl(id.s_addr) & 0xffffff));
	if (type != OSPF_OPAQUE_AS_LSA)
		lsa->area = find_area(s->area ? s->area : "0.0.0.0");
	return lsa;
}

/* The LSDB holds the LSA when the hook is called, one that is withdrawn with MaxAge. */
static int run_lsa_step(const struct lsa_step *s)
{
	struct ospf_lsa *lsa = make_step_lsa(s);

	exported[0] = '\0';
	if (s->op == OP_DELETE)
		lsa->data->ls_age = htons(OSPF_LSA_MAXAGE);
	ospf_lsdb_add(lsa->area ? lsa->area->lsdb : ospf->lsdb, lsa);
	return s->op == OP_DELETE ? ospf_mpls_te_lsa_delete(lsa) : ospf_mpls_te_lsa_update(lsa);
}

static struct prefix test_prefix(void)
{
	struct prefix p = {};

	str2prefix("10.1.0.0/24", &p);
	return p;
}

static int run_step(const struct step *s)
{
	struct ospf_lsa *lsa;
	struct ls_node_id lnid = { .origin = OSPFv2 };
	struct ls_prefix *ls_pref;
	struct prefix p;
	int rc;

	if (s->op == OP_LS_SUBNET_ADD) {
		p = test_prefix();
		inet_pton(AF_INET, s->adv_router, &lnid.id.ip.addr);
		ls_pref = ls_prefix_new(lnid, &p);
		if (ls_subnet_add(OspfMplsTE.ted, ls_pref))
			return HANDLED;
		ls_prefix_del(ls_pref);
		return REJECTED;
	}

	lsa = make_lsa(s);
	rc = s->op == OP_DELETE ? ospf_mpls_te_lsa_delete(lsa) : ospf_mpls_te_lsa_update(lsa);
	ospf_lsa_discard(lsa);
	return rc == 0 ? HANDLED : REJECTED;
}

static int ls_db_walk(void *arg, struct memgroup *mg, struct memtype *mt)
{
	if (mt && !strcmp(mt->name, "Link State Database"))
		*(size_t *)arg = mt->n_alloc;
	return 0;
}

static size_t ls_db_allocs(void)
{
	size_t n = 0;

	qmem_walk(ls_db_walk, &n);
	return n;
}

/* Compare the TED with the row; write any difference to why. */
static bool check_ted(const struct tcase *tc, char *why, size_t len)
{
	const struct want *w = &tc->expected;
	struct ls_ted *ted = OspfMplsTE.ted;
	struct ls_node_id lnid = { .origin = OSPFv2 };
	struct ls_vertex *vertex;
	struct ls_subnet *subnet;
	struct in_addr area;
	struct ls_edge_key key = { .family = AF_INET };
	struct ls_edge *edge;
	struct prefix p = test_prefix();
	int sid = -1, adj_sid = -1;

	if (vertices_count(&ted->vertices) != w->vertices ||
	    subnets_count(&ted->subnets) != w->subnets) {
		snprintfrr(why, len, "%zu vertices, %zu subnets", vertices_count(&ted->vertices),
			   subnets_count(&ted->subnets));
		return false;
	}

	inet_pton(AF_INET, tc->steps[0].adv_router, &lnid.id.ip.addr);
	vertex = ls_find_vertex_by_id(ted, lnid);
	if (!w->node_area) {
		if (vertex) {
			snprintfrr(why, len, "unexpected vertex %pI4", &lnid.id.ip.addr);
			return false;
		}
	} else {
		inet_pton(AF_INET, w->node_area, &area);
		if (!vertex) {
			snprintfrr(why, len, "no vertex %pI4", &lnid.id.ip.addr);
			return false;
		}
		if ((vertex->node->flags & NODE_FLAGS) != w->node_flags) {
			snprintfrr(why, len, "node flags 0x%x", vertex->node->flags & NODE_FLAGS);
			return false;
		}
		if (w->node_type != NONE && vertex->node->type != w->node_type) {
			snprintfrr(why, len, "node type %d", vertex->node->type);
			return false;
		}
		if (CHECK_FLAG(w->node_flags, LS_NODE_SR) &&
		    vertex->node->algo[0] != SR_ALGORITHM_SPF) {
			snprintfrr(why, len, "algo[0] %u", vertex->node->algo[0]);
			return false;
		}
		if (vertex->node->adv.id.ip.area_id.s_addr != area.s_addr) {
			snprintfrr(why, len, "node area %pI4", &vertex->node->adv.id.ip.area_id);
			return false;
		}
	}

	subnet = ls_find_subnet(ted, &p);
	if (subnet) {
		if (subnet->vertex != vertex) {
			snprintfrr(why, len, "subnet not owned by %pI4", &lnid.id.ip.addr);
			return false;
		}
		if (CHECK_FLAG(subnet->ls_pref->flags, LS_PREF_SR))
			sid = subnet->ls_pref->sr.sid;
	}
	if (sid != w->sid) {
		snprintfrr(why, len, "SID %d", sid);
		return false;
	}

	inet_pton(AF_INET, "10.9.0.1", &key.k.addr);
	edge = ls_find_edge_by_key(ted, key);
	if (edge && CHECK_FLAG(edge->attributes->flags, LS_ATTR_ADJ_SID))
		adj_sid = edge->attributes->adj_sid[0].sid;
	if (adj_sid != w->adj_sid) {
		snprintfrr(why, len, "Adj-SID %d", adj_sid);
		return false;
	}
	return true;
}

static int run_case(const struct tcase *tc, int fd)
{
	char why[96] = "";
	size_t before;
	int result = REJECTED;

	before = ls_db_allocs();
	OspfMplsTE.ted = ls_ted_new(1, "OSPF", 0);
	OspfMplsTE.enabled = true;

	for (int i = 0; i < MAX_STEPS && tc->steps[i].op != OP_NONE; i++)
		result = run_step(&tc->steps[i]);

	if (result == (int)tc->expected.result && !check_ted(tc, why, sizeof(why)))
		result = MISMATCH;

	ls_ted_del_all(&OspfMplsTE.ted);
	if (!why[0] && ls_db_allocs() != before) {
		snprintfrr(why, sizeof(why), "%zu Link State allocations left",
			   ls_db_allocs() - before);
		result = MISMATCH;
	}

	if (why[0] && write(fd, why, strlen(why)) < 0)
		return MISMATCH;
	return result;
}

static int export_msg(const struct ls_message *msg)
{
	size_t len = strlen(exported);
	const char *sep = len ? " " : "";
	char *end = exported + len;

	len = sizeof(exported) - len;
	if (msg->event != LS_MSG_EVENT_DELETE)
		return 0;

	switch (msg->type) {
	case LS_MSG_TYPE_NODE:
		snprintfrr(end, len, "%snode %pI4", sep, &msg->data.node->adv.id.ip.addr);
		break;
	case LS_MSG_TYPE_ATTRIBUTES:
		if (CHECK_FLAG(msg->data.attr->flags, LS_ATTR_LOCAL_ADDR))
			snprintfrr(end, len, "%sedge %pI4", sep, &msg->data.attr->standard.local);
		else
			snprintfrr(end, len, "%sedge without address", sep);
		break;
	case LS_MSG_TYPE_PREFIX:
		snprintfrr(end, len, "%ssubnet %pFX", sep, &msg->data.prefix->pref);
		break;
	}
	return 0;
}

static void print_vertex(struct fbuf *buf, const struct ls_node *node)
{
	static const char *const types[] = {
		[NONE] = "none", [STANDARD] = "standard",    [ABR] = "abr",
		[ASBR] = "asbr", [RMT_ASBR] = "remote-asbr", [PSEUDO] = "pseudo",
	};
	enum ls_node_type type = CHECK_FLAG(node->flags, LS_NODE_TYPE) ? node->type : NONE;

	bprintfrr(buf, "%pI4:%s", &node->adv.id.ip.addr, types[type]);
	if (CHECK_FLAG(node->flags, LS_NODE_AS_NUMBER))
		bprintfrr(buf, "/%u", node->as_number);
	if (CHECK_FLAG(node->flags, LS_NODE_SR))
		bputs(buf, "+sr");
}

static void print_edge(struct fbuf *buf, const struct ls_edge *edge)
{
	const struct ls_attributes *attr = edge->attributes;
	const uint32_t other = LS_ATTR_LOCAL_ADDR | LS_ATTR_NEIGH_ADDR | LS_ATTR_METRIC |
			       LS_ATTR_ADJ_SID | LS_ATTR_BCK_ADJ_SID;

	bprintfrr(buf, "%pI4(", &edge->key.k.addr);
	if (edge->source)
		bprintfrr(buf, "%pI4>", &edge->source->node->adv.id.ip.addr);
	if (edge->destination)
		bprintfrr(buf, "%pI4", &edge->destination->node->adv.id.ip.addr);
	else
		bputs(buf, "-");
	if (!CHECK_FLAG(attr->flags, LS_ATTR_LOCAL_ADDR) ||
	    !IPV4_ADDR_SAME(&attr->standard.local, &edge->key.k.addr))
		bputs(buf, " no-local");
	if (CHECK_FLAG(attr->flags, LS_ATTR_NEIGH_ADDR))
		bprintfrr(buf, " ~%pI4", &attr->standard.remote);
	if (CHECK_FLAG(attr->flags, LS_ATTR_METRIC))
		bputs(buf, " metric");
	if ((attr->flags & ~other) || attr->standard.te_metric || attr->extended.delay)
		bputs(buf, " te");
	if (CHECK_FLAG(attr->flags, LS_ATTR_ADJ_SID) && attr->adj_sid[0].sid == 20)
		bputs(buf, " sid");
	bputs(buf, ")");
}

/* Compare one list of the TED, or the deletions, with the row. */
static bool check_text(const char *what, const char *got, const char *want, char *why, size_t len)
{
	if (!strcmp(got, want))
		return true;
	snprintfrr(why, len, "%s '%s', expected '%s'", what, got, want);
	return false;
}

static bool check_whole_ted(const struct wcase *wc, char *why, size_t len)
{
	struct ls_ted *ted = OspfMplsTE.ted;
	struct ls_vertex *vertex;
	struct ls_edge *edge;
	struct ls_subnet *subnet;
	char text[3][256] = {};
	struct fbuf buf[3];

	for (size_t i = 0; i < array_size(buf); i++)
		buf[i] = (struct fbuf){ .buf = text[i], .pos = text[i], .len = sizeof(text[i]) - 1 };

	frr_each (vertices, &ted->vertices, vertex) {
		if (buf[0].pos != buf[0].buf)
			bputs(&buf[0], " ");
		print_vertex(&buf[0], vertex->node);
	}
	frr_each (edges, &ted->edges, edge) {
		if (buf[1].pos != buf[1].buf)
			bputs(&buf[1], " ");
		print_edge(&buf[1], edge);
	}
	frr_each (subnets, &ted->subnets, subnet) {
		if (buf[2].pos != buf[2].buf)
			bputs(&buf[2], " ");
		bprintfrr(&buf[2], "%pFX@%pI4%s", &subnet->key,
			  &subnet->vertex->node->adv.id.ip.addr,
			  CHECK_FLAG(subnet->ls_pref->flags, LS_PREF_SR) ? "+sid" : "");
	}

	return check_text("vertices", text[0], wc->vertices, why, len) &&
	       check_text("edges", text[1], wc->edges, why, len) &&
	       check_text("subnets", text[2], wc->subnets, why, len) &&
	       (!wc->deleted || check_text("deleted", exported, wc->deleted, why, len));
}

static int run_wcase(const struct wcase *wc, int fd)
{
	char why[256] = "";
	size_t before = ls_db_allocs();

	OspfMplsTE.ted = ls_ted_new(1, "OSPF", 0);
	OspfMplsTE.enabled = true;
	OspfMplsTE.export = true;

	for (int i = 0; i < MAX_LSA_STEPS && wc->steps[i].op != OP_NONE; i++)
		run_lsa_step(&wc->steps[i]);

	check_whole_ted(wc, why, sizeof(why));
	ls_ted_del_all(&OspfMplsTE.ted);
	if (!why[0] && ls_db_allocs() != before)
		snprintfrr(why, sizeof(why), "%zu Link State allocations left",
			   ls_db_allocs() - before);

	if (why[0] && write(fd, why, strlen(why)) < 0)
		return MISMATCH;
	return why[0] ? MISMATCH : HANDLED;
}

/* Run one case, of either table, in a child process. Returns whether it passed. */
static bool run_child(const struct tcase *tc, const struct wcase *wc)
{
	enum result expected = tc ? tc->expected.result : HANDLED;
	char detail[256] = "";
	char why[320] = "";
	int status, fds[2];
	ssize_t n;
	pid_t pid;

	fflush(stdout);
	if (pipe(fds) < 0) {
		perror("pipe");
		return false;
	}
	pid = fork_alone();
	if (pid == 0) {
		close(fds[0]);
		_exit(tc ? run_case(tc, fds[1]) : run_wcase(wc, fds[1]));
	}
	close(fds[1]);
	n = read(fds[0], detail, sizeof(detail) - 1);
	close(fds[0]);
	if (n > 0)
		detail[n] = '\0';

	waitpid(pid, &status, 0);
	if (WIFSIGNALED(status))
		snprintfrr(why, sizeof(why), " (crashed: signal %d)", WTERMSIG(status));
	else if (WEXITSTATUS(status) == MISMATCH)
		snprintfrr(why, sizeof(why), " (TED: %s)", detail);
	else if (WEXITSTATUS(status) != (int)expected)
		snprintfrr(why, sizeof(why), " (got %s %d, expected %s)",
			   result2str(WEXITSTATUS(status)), WEXITSTATUS(status),
			   result2str(expected));

	printf("[%-8s] %s ... %s%s\n", kind2str[tc ? tc->kind : wc->kind],
	       tc ? tc->description : wc->description, why[0] ? "failed" : "OK", why);
	return !why[0];
}

int main(int argc, char **argv)
{
	struct in_addr id;
	int failures = 0;

	master = event_master_create(NULL);
	cmd_init(1);
	zlog_aux_init("NONE: ", ZLOG_DISABLED);

	/* an AS-scope LSA has no area, its OSPF instance is found by the VRF */
	ospf = ospf_new_alloc(0, VRF_DEFAULT_NAME);
	ospf->vrf_id = VRF_DEFAULT;
	vrf_get(VRF_DEFAULT, VRF_DEFAULT_NAME)->info = ospf;
	areas = ospf->areas;
	inet_pton(AF_INET, "0.0.0.0", &id);
	listnode_add_sort(areas, ospf_area_new(ospf, id));
	inet_pton(AF_INET, "0.0.0.1", &id);
	listnode_add_sort(areas, ospf_area_new(ospf, id));

	printf("OSPF MPLS-TE TED update tests\n\n");

	for (size_t i = 0; i < array_size(tcases); i++)
		failures += !run_child(&tcases[i], NULL);
	for (size_t i = 0; i < array_size(wcases); i++)
		failures += !run_child(NULL, &wcases[i]);

	printf("\n%d of %zu cases failed\n", failures, array_size(tcases) + array_size(wcases));
	return failures ? 1 : 0;
}
