// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2027 Robin Christ for partimus GmbH
 */

/*
 * What ldpd tells a client of the remote LFA (RFC 7490): the label that the PQ
 * node has for the destination and, for each next hop to the PQ node, the
 * label of that next hop for the PQ node. ldpd/lde_lib.c and ldpd/rlfa.c with
 * two neighbors, one is the next hop and one the PQ node. Each label message
 * and each change of the route leaves the client with the labels that are in
 * use, and what changes none of them tells nothing. What the code calls out to
 * has a stand-in here.
 */

#include <zebra.h>

#include "frrevent.h"
#include "prefix.h"

#include "ldpd/ldpd.h"
#include "ldpd/ldpe.h"
#include "ldpd/lde.h"
#include "ldpd/log.h"
#include "ldpd/rlfa.h"

struct event_loop *master;
struct ldpd_conf *leconf, *ldeconf;
struct nbr_tree lde_nbrs = RB_INITIALIZER(&lde_nbrs);
const char *log_procname = "test";

#define IFINDEX 2

static int failed;

/* What the client was told. */
static unsigned int told;
static struct zapi_rlfa_response last;

static struct lde_nbr nexthop, other, pq, late;

static int lde_nbr_cmp(const struct lde_nbr *a, const struct lde_nbr *b)
{
	return numcmp(a->peerid, b->peerid);
}
RB_GENERATE(nbr_tree, lde_nbr, entry, lde_nbr_cmp)

static int lde_map_cmp(const struct lde_map *a, const struct lde_map *b)
{
	return numcmp(a->nexthop->peerid, b->nexthop->peerid);
}
RB_GENERATE(lde_map_head, lde_map, entry, lde_map_cmp)

static int tnbr_cmp(const struct tnbr *a, const struct tnbr *b)
{
	abort();
}
RB_GENERATE(tnbr_head, tnbr, entry, tnbr_cmp)

int lde_imsg_compose_parent(int type, pid_t pid, void *data, uint16_t datalen)
{
	assert(type == IMSG_RLFA_LABELS && datalen == sizeof(last));
	told++;
	memcpy(&last, data, sizeof(last));
	return 0;
}

int lde_imsg_compose_ldpe(int type, uint32_t peerid, pid_t pid, void *data, uint16_t datalen)
{
	return 0;
}

struct lde_nbr *lde_nbr_find_by_lsrid(struct in_addr addr)
{
	struct lde_nbr *ln;

	RB_FOREACH (ln, nbr_tree, &lde_nbrs)
		if (ln->id.s_addr == addr.s_addr)
			return ln;
	return NULL;
}

struct lde_nbr *lde_nbr_find_by_addr(int af, union ldpd_addr *addr)
{
	struct lde_nbr *ln;

	RB_FOREACH (ln, nbr_tree, &lde_nbrs)
		if (lde_address_find(ln, af, addr))
			return ln;
	return NULL;
}

int lde_acl_check(char *acl_name, int af, union ldpd_addr *addr, uint8_t prefixlen)
{
	return FILTER_PERMIT;
}

/* LDP runs on each interface. */
struct iface *if_lookup(struct ldpd_conf *c, ifindex_t ifindex)
{
	static struct iface iface;

	return &iface;
}

void lde_fec2prefix(const struct fec *fec, struct prefix *prefix)
{
	memset(prefix, 0, sizeof(*prefix));
	prefix->family = AF_INET;
	prefix->u.prefix4 = fec->u.ipv4.prefix;
	prefix->prefixlen = fec->u.ipv4.prefixlen;
}

void lde_prefix2fec(const struct prefix *prefix, struct fec *fec)
{
	memset(fec, 0, sizeof(*fec));
	fec->type = FEC_TYPE_IPV4;
	fec->u.ipv4.prefix = prefix->u.prefix4;
	fec->u.ipv4.prefixlen = prefix->prefixlen;
}

void lde_map2fec(struct map *map, struct in_addr lsr_id, struct fec *fec)
{
	memset(fec, 0, sizeof(*fec));
	fec->type = FEC_TYPE_IPV4;
	fec->u.ipv4.prefix = map->fec.prefix.prefix.v4;
	fec->u.ipv4.prefixlen = map->fec.prefix.prefixlen;
}

struct lde_map *lde_map_add(struct lde_nbr *ln, struct fec_node *fn, int sent)
{
	struct lde_map *me = calloc(1, sizeof(*me));

	assert(me && !sent);
	me->fec = fn->fec;
	me->nexthop = ln;
	me->head = &fn->downstream;
	RB_INSERT(lde_map_head, me->head, me);
	if (fec_insert(&ln->recv_map, &me->fec))
		abort();
	return me;
}

void lde_map_del(struct lde_nbr *ln, struct lde_map *me, int sent)
{
	assert(!sent);
	fec_remove(&ln->recv_map, &me->fec);
	RB_REMOVE(lde_map_head, me->head, me);
	free(me);
}

uint32_t lde_update_label(struct fec_node *fn)
{
	return 16;
}

/* What goes to zebra and to the neighbors is not looked at. */
#define NOT_SEEN(name, ...)                                                                       \
	void name(__VA_ARGS__)                                                                    \
	{                                                                                         \
	}

NOT_SEEN(lde_send_change_klabel, struct fec_node *fn, struct fec_nh *fnh)
NOT_SEEN(lde_send_delete_klabel, struct fec_node *fn, struct fec_nh *fnh)
NOT_SEEN(lde_send_labelmapping, struct lde_nbr *ln, struct fec_node *fn, int single)
NOT_SEEN(lde_send_labelwithdraw, struct lde_nbr *ln, struct fec_node *fn, struct map *wcard,
	 struct status_tlv *st)
NOT_SEEN(lde_send_labelrelease, struct lde_nbr *ln, struct fec_node *fn, struct map *wcard,
	 uint32_t label)

/* The rest of the two files is not run. */
#define NOT_RUN(ret, name, ...)                                                                   \
	ret name(__VA_ARGS__)                                                                     \
	{                                                                                         \
		abort();                                                                          \
	}

NOT_RUN(void, lde_free_label, uint32_t label)
NOT_RUN(void, lde_map_pending_del, struct lde_nbr *ln, struct fec *map)
NOT_RUN(void, lde_req_del, struct lde_nbr *ln, struct lde_req *lre, int sent)
NOT_RUN(struct lde_req *, lde_req_add, struct lde_nbr *ln, struct fec *fec, int sent)
NOT_RUN(void, lde_wdraw_del, struct lde_nbr *ln, struct lde_wdraw *lw)
NOT_RUN(void, lde_send_notification, struct lde_nbr *ln, uint32_t status, uint32_t id,
	uint16_t type)
NOT_RUN(int, l2vpn_pw_ok, struct l2vpn_pw *pw, struct fec_nh *fnh)
NOT_RUN(int, l2vpn_pw_negotiate, struct lde_nbr *ln, struct fec_node *fn, struct map *map)
NOT_RUN(struct tnbr *, tnbr_new, int af, union ldpd_addr *addr)
NOT_RUN(struct tnbr *, tnbr_find, struct ldpd_conf *xconf, int af, union ldpd_addr *addr)
NOT_RUN(struct tnbr *, tnbr_check, struct ldpd_conf *xconf, struct tnbr *tnbr)
NOT_RUN(void, tnbr_update, struct tnbr *tnbr)

static struct in_addr ip(const char *text)
{
	struct in_addr addr;

	if (inet_pton(AF_INET, text, &addr) != 1)
		abort();
	return addr;
}

static void neighbor(struct lde_nbr *ln, uint32_t peerid, const char *id)
{
	ln->peerid = peerid;
	ln->id = ip(id);
	fec_init(&ln->recv_map);
	fec_init(&ln->sent_map);
	fec_init(&ln->sent_map_pending);
	fec_init(&ln->recv_req);
	fec_init(&ln->sent_req);
	fec_init(&ln->sent_wdraw);
	TAILQ_INIT(&ln->addr_list);
	RB_INSERT(nbr_tree, &lde_nbrs, ln);
}

static void address(struct lde_nbr *ln, const char *text)
{
	struct lde_addr addr = { .af = AF_INET, .addr.v4 = ip(text) };

	if (lde_address_add(ln, &addr))
		abort();
}

static void address_withdrawn(struct lde_nbr *ln, const char *text)
{
	struct lde_addr addr = { .af = AF_INET, .addr.v4 = ip(text) };

	if (lde_address_del(ln, &addr))
		abort();
}

#define DESTINATION "10.0.0.2"
#define PQ	    "10.0.0.8"

static struct map label_of(const char *prefix, uint32_t label)
{
	struct map map = { .type = MAP_TYPE_PREFIX, .label = label };

	map.fec.prefix.af = AF_INET;
	map.fec.prefix.prefix.v4 = ip(prefix);
	map.fec.prefix.prefixlen = IPV4_MAX_BITLEN;
	return map;
}

static void mapping(struct lde_nbr *ln, const char *prefix, uint32_t label)
{
	struct map map = label_of(prefix, label);

	lde_check_mapping(&map, ln, 1);
}

static void withdraw(struct lde_nbr *ln, const char *prefix, uint32_t label)
{
	struct map map = label_of(prefix, label);

	lde_check_withdraw(&map, ln);
}

static void withdraw_wildcard(struct lde_nbr *ln, uint32_t label)
{
	struct map map = { .type = MAP_TYPE_WILDCARD, .label = label };

	lde_check_withdraw_wcard(&map, ln);
}

/* A next hop of the route zebra is about to announce, then the announcement. */
static void next_hop(const char *prefix, struct in_addr gate, ifindex_t ifindex)
{
	union ldpd_addr addr = { .v4 = gate };
	struct fec fec = { .type = FEC_TYPE_IPV4 };

	fec.u.ipv4.prefix = ip(prefix);
	fec.u.ipv4.prefixlen = IPV4_MAX_BITLEN;
	lde_kernel_insert(&fec, AF_INET, &addr, ifindex, ZEBRA_ROUTE_ISIS, 0, 0, NULL);
}

static void announced(const char *prefix)
{
	struct fec fec = { .type = FEC_TYPE_IPV4 };

	fec.u.ipv4.prefix = ip(prefix);
	fec.u.ipv4.prefixlen = IPV4_MAX_BITLEN;
	lde_kernel_update(&fec);
}

/* The route to the PQ node goes through one neighbor. */
static void route(struct lde_nbr *via)
{
	next_hop(PQ, via->id, IFINDEX);
	announced(PQ);
}

static struct ldp_rlfa_client *client(const char *destination, struct in_addr pq_address, int level)
{
	struct zapi_rlfa_igp igp = { .protocol = ZEBRA_ROUTE_ISIS };
	struct prefix prefix = { .family = AF_INET, .prefixlen = IPV4_MAX_BITLEN };
	struct ldp_rlfa_node *rnode;

	igp.isis.spf.level = level;
	prefix.u.prefix4 = ip(destination);
	rnode = rlfa_node_find(&prefix, pq_address);
	if (!rnode)
		rnode = rlfa_node_new(&prefix, pq_address);
	return rlfa_client_new(rnode, &igp);
}

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
	told = 0;
}

/* The client was told, last the label of the PQ node and one next hop with its label. */
static void has(const char *name, uint32_t pq_label, const struct lde_nbr *via, uint32_t label)
{
	check(name, told && last.pq_label == pq_label && last.nexthop_num == 1 &&
			    last.nexthops[0].gate.ipv4.s_addr == via->id.s_addr &&
			    last.nexthops[0].label == label);
}

/* The same with two next hops, both with this label. */
static void has_two(const char *name, uint32_t pq_label, uint32_t label)
{
	check(name, told && last.pq_label == pq_label && last.nexthop_num == 2 &&
			    last.nexthops[0].label == label && last.nexthops[1].label == label);
}

static void has_no_nexthop(const char *name)
{
	check(name, told && last.nexthop_num == 0);
}

static void has_no_pq_label(const char *name)
{
	check(name, told && last.pq_label == MPLS_INVALID_LABEL);
}

static void hears_nothing(const char *name)
{
	check(name, !told);
}

int main(void)
{
	struct ldp_rlfa_client *rclient, *second, *third;
	struct iface iface = { .ifindex = IFINDEX };

	setvbuf(stdout, NULL, _IONBF, 0);
	master = event_master_create(NULL);
	ldeconf = calloc(1, sizeof(*ldeconf));
	assert(ldeconf);
	ldeconf->flags = F_LDPD_ENABLED;
	neighbor(&nexthop, 1, "10.0.0.3");
	neighbor(&other, 2, "10.0.0.4");
	address(&nexthop, "10.0.0.3");
	address(&other, "10.0.0.4");
	/* the PQ node has not said its address */
	neighbor(&pq, 3, PQ);

	route(&nexthop);
	mapping(&nexthop, PQ, 100);
	mapping(&other, PQ, 150);
	mapping(&pq, DESTINATION, 200);
	hears_nothing("nobody asked");

	rclient = client(DESTINATION, pq.id, 1);
	lde_rlfa_check(rclient);
	has("the answer", 200, &nexthop, 100);

	mapping(&nexthop, PQ, 100);
	hears_nothing("the next hop says its label again");
	mapping(&pq, DESTINATION, 200);
	hears_nothing("the PQ node says its label again");
	route(&nexthop);
	hears_nothing("zebra says the route again");
	mapping(&other, PQ, 151);
	hears_nothing("a label of a neighbor that is no next hop");

	mapping(&nexthop, PQ, 101);
	has("another label of the next hop", 200, &nexthop, 101);
	mapping(&pq, DESTINATION, 201);
	has("another label of the PQ node", 201, &nexthop, 101);

	route(&other);
	has("another next hop", 201, &other, 151);
	route(&nexthop);
	has("the first next hop again", 201, &nexthop, 101);
	withdraw(&other, PQ, 151);
	route(&other);
	has_no_nexthop("another next hop that has no label");
	route(&nexthop);
	has("the first next hop once more", 201, &nexthop, 101);

	withdraw(&pq, DESTINATION, 200);
	hears_nothing("the PQ node withdraws a label it has replaced");
	withdraw_wildcard(&pq, 200);
	hears_nothing("the PQ node withdraws it by a wildcard");
	withdraw(&nexthop, PQ, 100);
	hears_nothing("the next hop withdraws a label it has replaced");

	withdraw(&nexthop, PQ, 101);
	has_no_nexthop("the next hop withdraws its label");
	mapping(&nexthop, PQ, 102);
	has("the next hop has a label again", 201, &nexthop, 102);
	withdraw(&pq, DESTINATION, 201);
	has_no_pq_label("the PQ node withdraws its label");
	mapping(&nexthop, PQ, 103);
	hears_nothing("a label of the next hop while the PQ node has none");
	mapping(&pq, DESTINATION, 202);
	has("the PQ node has a label again", 202, &nexthop, 103);
	withdraw_wildcard(&pq, NO_LABEL);
	has_no_pq_label("the PQ node withdraws all labels");
	mapping(&pq, DESTINATION, 203);
	has("the PQ node has a label after it", 203, &nexthop, 103);

	next_hop(PQ, nexthop.id, IFINDEX);
	next_hop(PQ, nexthop.id, IFINDEX + 1);
	announced(PQ);
	has_two("two links to the next hop", 203, 103);
	address_withdrawn(&nexthop, "10.0.0.3");
	has_no_nexthop("the next hop withdraws the address on both links");
	address(&nexthop, "10.0.0.3");
	has_two("the next hop says the address on both links", 203, 103);

	/* next hops on an interface that LDP starts to run on later */
	route(&other);
	address(&nexthop, "10.0.1.3");
	ldeconf->flags = 0;
	next_hop(PQ, nexthop.id, IFINDEX);
	next_hop(PQ, ip("10.0.1.3"), IFINDEX);
	announced(PQ);
	told = 0;
	ldeconf->flags = F_LDPD_ENABLED;
	lde_send_all_klabel(&iface);
	has_two("two next hops on an interface that comes up", 203, 103);
	route(&nexthop);
	has("one of them is left", 203, &nexthop, 103);

	/* the next hop is the PQ node of somebody else, for the prefix of this PQ node */
	second = client(PQ, nexthop.id, 2);
	told = 0;
	mapping(&nexthop, PQ, 104);
	has("the label of the next hop is one of a PQ node too", 203, &nexthop, 104);

	/* the address of a PQ node that has another LSR ID */
	next_hop("10.0.9.9", nexthop.id, IFINDEX);
	announced("10.0.9.9");
	mapping(&nexthop, "10.0.9.9", 300);
	mapping(&other, DESTINATION, 400);
	address(&other, "10.0.9.9");
	third = client(DESTINATION, ip("10.0.9.9"), 1);
	told = 0;
	lde_rlfa_check(third);
	has("a PQ node by its address", 400, &nexthop, 300);
	mapping(&other, DESTINATION, 401);
	has("another label of it", 401, &nexthop, 300);
	withdraw(&other, DESTINATION, 401);
	has_no_pq_label("it withdraws its label");
	mapping(&other, DESTINATION, 402);
	has("it has a label again", 402, &nexthop, 300);
	address_withdrawn(&other, "10.0.9.9");
	has_no_pq_label("it withdraws the address");
	address(&other, "10.0.9.9");
	has("it says the address again", 402, &nexthop, 300);
	neighbor(&late, 4, "10.0.9.9");
	mapping(&late, DESTINATION, 500);
	has("a neighbor that has the address as its LSR ID", 500, &nexthop, 300);
	mapping(&other, DESTINATION, 403);
	hears_nothing("another label of the one before");

	rlfa_client_del(third);
	withdraw_wildcard(&late, NO_LABEL);
	rlfa_client_del(second);
	rlfa_client_del(rclient);
	withdraw_wildcard(&pq, NO_LABEL);
	withdraw_wildcard(&nexthop, NO_LABEL);
	withdraw_wildcard(&other, NO_LABEL);
	hears_nothing("the client is gone");

	lde_address_list_free(&nexthop);
	lde_address_list_free(&other);
	fec_tree_clear();
	lde_gc_stop_timer();
	free(ldeconf);
	event_master_free(master);
	return failed;
}
