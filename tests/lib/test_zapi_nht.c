// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 *
 * The next-hop tracking messages of ZAPI: a register and an unregister
 * carry the caller's two flag bytes and the registration's lifetime id;
 * every answer zebra makes (the RIB's, the policy's, the policy's colored
 * fallback) carries a header with the registration's flags, its id and
 * the producer at one offset, after its two prefixes, and every byte after
 * the header is what the answer held without it; lib's decoder reads the
 * header and gives the answer's values. zebra stores a register's id in
 * the registration, outside its flag comparison. A RIB answer stays
 * within the 16-bit length of a message.
 *
 * zebra's encoders run on registrations and policies built here; all of
 * zebra but its main() is linked.
 */
#ifdef NDEBUG
#undef NDEBUG
#endif
#include <zebra.h>

#include <linux/rtnetlink.h>

#include "lib/frrevent.h"
#include "lib/nexthop.h"
#include "lib/privs.h"
#include "lib/stream.h"
#include "lib/table.h"
#include "lib/zclient.h"

#include "zebra/rib.h"
#include "zebra/zebra_mpls.h"
#include "zebra/zebra_nhg.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_rnh.h"
#include "zebra/zebra_srte.h"
#include "zebra/zebra_vrf.h"

/* what zebra/main.c has for the rest of zebra */
struct zebra_privs_t zserv_privs;
uint32_t rt_table_main_id = RT_TABLE_MAIN;
uint32_t rcvbufsize = 128 * 1024;

void zebra_main_router_started(void)
{
}

void zebra_finalize(struct event *event)
{
	_exit(1);
}

static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

static void prefix_v4(struct prefix *p, const char *addr)
{
	memset(p, 0, sizeof(*p));
	p->family = AF_INET;
	p->prefixlen = IPV4_MAX_BITLEN;
	assert(inet_pton(AF_INET, addr, &p->u.prefix4) == 1);
}

static void prefix_v6(struct prefix *p, const char *addr)
{
	memset(p, 0, sizeof(*p));
	p->family = AF_INET6;
	p->prefixlen = IPV6_MAX_BITLEN;
	assert(inet_pton(AF_INET6, addr, &p->u.prefix6) == 1);
}

/* the bytes of a register or unregister, as zebra's readers take them */
static void requests(void)
{
	struct stream *s = stream_new(ZEBRA_MAX_PACKET_SIZ);
	struct prefix p4, p6;
	bool ok = true;

	prefix_v4(&p4, "192.0.2.1");
	prefix_v6(&p6, "2001:db8::1");
	for (int cmd = 0; cmd < 2; cmd++)
		for (unsigned int f = 0; f < 4; f++)
			for (int fam = 0; fam < 2; fam++) {
				const struct prefix *p = fam ? &p6 : &p4;
				int command = cmd ? ZEBRA_NEXTHOP_UNREGISTER
						  : ZEBRA_NEXTHOP_REGISTER;
				uint64_t id = 0x0102030405060708ULL + f;
				uint16_t length, safi, family;
				uint8_t marker, version, connected, resolve, plen;
				uint32_t vrf_id;
				uint16_t command_read;
				uint8_t addr[16];
				uint64_t id_read;

				zapi_rnh_encode(s, command, p, SAFI_UNICAST, f & 1, f & 2, 12, id);
				length = stream_getw(s);
				marker = stream_getc(s);
				version = stream_getc(s);
				vrf_id = stream_getl(s);
				command_read = stream_getw(s);
				connected = stream_getc(s);
				resolve = stream_getc(s);
				safi = stream_getw(s);
				family = stream_getw(s);
				plen = stream_getc(s);
				stream_get(addr, s, fam ? 16 : 4);
				id_read = stream_getq(s);
				ok = ok && length == stream_get_endp(s) &&
				     length == stream_get_getp(s) &&
				     marker == ZEBRA_HEADER_MARKER && version == ZSERV_VERSION &&
				     version == 14 && vrf_id == 12 && command_read == command &&
				     connected == !!(f & 1) && resolve == !!(f & 2) &&
				     safi == SAFI_UNICAST && family == p->family &&
				     plen == p->prefixlen &&
				     !memcmp(addr, &p->u.prefix, fam ? 16 : 4) && id_read == id;
			}
	stream_free(s);
	check("a register and an unregister carry both flag bytes and the id", ok);
}

/* a register's id in the registration: new, repeated, none */
static void stored_id(void)
{
	bool ok = true;

	for (unsigned int f = 0; f < 4; f++) {
		struct rnh rnh = {};
		uint8_t flags = (f & 1 ? ZEBRA_NHT_CONNECTED : 0) |
				(f & 2 ? ZEBRA_NHT_RESOLVE_VIA_DEFAULT : 0);

		/* the flags are the registration's identity: no register moves them */
		rnh.flags = flags;
		zebra_rnh_register_set(&rnh, 5);
		ok = ok && rnh.id == 5 && rnh.flags == flags;
		zebra_rnh_register_set(&rnh, 6);
		ok = ok && rnh.id == 6 && rnh.flags == flags;
		zebra_rnh_register_set(&rnh, 0);
		ok = ok && rnh.id == 0 && rnh.flags == flags;
	}
	check("zebra stores a register's id and leaves the registration's flags", ok);
}

/* a chain of n next hops, each with nlabels labels */
static struct nexthop *nexthops_v6(unsigned int n, unsigned int nlabels, unsigned int last_labels)
{
	struct nexthop *head = NULL, *tail = NULL;
	mpls_label_t labels[MPLS_MAX_LABELS];

	for (unsigned int i = 0; i < MPLS_MAX_LABELS; i++)
		labels[i] = 100 + i;
	for (unsigned int i = 0; i < n; i++) {
		struct nexthop *nh = nexthop_new();

		nh->type = NEXTHOP_TYPE_IPV6_IFINDEX;
		nh->vrf_id = VRF_DEFAULT;
		nh->ifindex = 2 + i;
		inet_pton(AF_INET6, "fe80::1", &nh->gate.ipv6);
		nh->gate.ipv6.s6_addr[14] = i >> 8;
		nh->gate.ipv6.s6_addr[15] = i & 0xff;
		SET_FLAG(nh->flags, NEXTHOP_FLAG_ACTIVE);
		nexthop_add_labels(nh, ZEBRA_LSP_STATIC, i + 1 == n ? last_labels : nlabels,
				   labels);
		if (tail) {
			tail->next = nh;
			nh->prev = tail;
		} else
			head = nh;
		tail = nh;
	}
	return head;
}

/* what the answer holds after its header, as it held it without one */
static void tail_of(struct stream *t, uint32_t color, const struct route_entry *re,
		    unsigned int count)
{
	struct zapi_nexthop znh;
	struct nexthop *nh;
	unsigned int n = 0;

	if (color)
		stream_putl(t, color);
	stream_putc(t, re ? re->type : 0);
	stream_putw(t, re ? re->instance : 0);
	stream_putc(t, re ? re->distance : 0);
	stream_putl(t, re ? re->metric : 0);
	stream_putw(t, re ? count : 0);
	if (!re)
		return;
	for (nh = re->nhe->nhg.nexthop; nh && n < count; nh = nh->next, n++) {
		zapi_nexthop_from_nexthop(&znh, nh);
		zapi_nexthop_encode(t, &znh, 0, color ? ZAPI_MESSAGE_SRTE : 0);
	}
}

/* the header at its offset, and the answer without it as expected */
static bool header_at(struct stream *s, size_t off, const struct zapi_nht_answer *want,
		      const struct stream *t)
{
	const uint8_t *d = STREAM_DATA(s);
	size_t len = stream_get_endp(s);
	uint64_t id = 0;
	uint32_t change = 0;

	if (len != off + ZAPI_NHT_ANSWER_HEADER_SIZE + stream_get_endp(t))
		return false;
	for (int i = 0; i < 8; i++)
		id = id << 8 | d[off + 1 + i];
	for (int i = 0; i < 4; i++)
		change = change << 8 | d[off + 10 + i];
	return d[off] == want->flags && id == want->id && d[off + 9] == want->producer &&
	       change == want->change && d[off + 14] == want->source &&
	       d[off + 15] == want->place.kind &&
	       !memcmp(d + off + ZAPI_NHT_ANSWER_HEADER_SIZE, STREAM_DATA(t), stream_get_endp(t)) &&
	       (size_t)(d[0] << 8 | d[1]) == len;
}

/*
 * What lib read from the answer's bytes after the header before there was
 * one: the color, the route, the count and the next hops, decoded without
 * the message flags.
 */
static bool decode_today(struct stream *t, uint32_t color, struct zapi_route *nhr)
{
	memset(nhr, 0, sizeof(*nhr));
	stream_set_getp(t, 0);
	if (color)
		STREAM_GETL(t, nhr->srte_color);
	STREAM_GETC(t, nhr->type);
	STREAM_GETW(t, nhr->instance);
	STREAM_GETC(t, nhr->distance);
	STREAM_GETL(t, nhr->metric);
	STREAM_GETW(t, nhr->nexthop_num);
	if (nhr->nexthop_num > MULTIPATH_NUM)
		nhr->nexthop_num = MULTIPATH_NUM;
	for (unsigned int i = 0; i < nhr->nexthop_num; i++)
		if (zapi_nexthop_decode(t, &nhr->nexthops[i], 0, 0) != 0)
			return false;
	return true;
stream_failure:
	return false;
}

/* lib's decoder on an answer: the header, then today's result on the rest */
static bool decodes(struct stream *s, const struct prefix *match,
		    const struct zapi_nht_answer *want, struct stream *t, uint32_t color)
{
	struct zapi_route nhr, today;
	struct zapi_nht_answer got;
	struct prefix m;
	bool ok, ok_today;

	stream_set_getp(s, ZEBRA_HEADER_SIZE);
	ok = zapi_nexthop_update_decode(s, &m, &nhr, &got);
	ok_today = decode_today(t, color, &today);
	if (ok != ok_today)
		return false;
	if (!ok)
		return true;
	if (!prefix_same(&m, match) || got.flags != want->flags || got.id != want->id ||
	    got.producer != want->producer || got.change != want->change ||
	    got.source != want->source || nhr.srte_color != today.srte_color)
		return false;
	if (nhr.type != today.type || nhr.instance != today.instance ||
	    nhr.distance != today.distance || nhr.metric != today.metric ||
	    nhr.nexthop_num != today.nexthop_num)
		return false;
	for (unsigned int i = 0; i < nhr.nexthop_num; i++)
		if (zapi_nexthop_cmp(&nhr.nexthops[i], &today.nexthops[i]))
			return false;
	return true;
}

/* the offset of the header: after the message flags, SAFI and two prefixes */
static size_t header_offset(const struct prefix *p, const struct prefix *resolved)
{
	return ZEBRA_HEADER_SIZE + 4 + 2 + 3 + (p->family == AF_INET ? 4 : 16) + 3 +
	       (resolved->family == AF_INET ? 4 : 16);
}

/* the RIB's answer and the policy's fallback: one encoder */
static void rib_answers(void)
{
	struct route_table *table = route_table_init();
	struct prefix p, resolved;
	struct route_node *rn;
	struct nhg_hash_entry nhe = {};
	struct route_entry re = {};
	struct rnh rnh = {};
	struct stream *s, *t;
	bool ok = true, fallback_ok = true, empty_ok = true, place_ok = true;

	prefix_v6(&p, "2001:db8::1");
	prefix_v6(&resolved, "2001:db8::");
	resolved.prefixlen = 64;
	rn = route_node_get(table, &p);
	nhe.nhg.nexthop = nexthops_v6(3, 2, 2);
	re.type = ZEBRA_ROUTE_OSPF6;
	re.instance = 3;
	re.distance = 110;
	re.metric = 20;
	re.nhe = &nhe;
	SET_FLAG(re.status, ROUTE_ENTRY_INSTALLED);
	rnh.source = ZAPI_NHT_SOURCE_YES;
	rnh.node = rn;
	rnh.safi = SAFI_UNICAST;
	rnh.resolved_route = resolved;
	rnh.state = &re;
	rnh.flags = ZEBRA_NHT_CONNECTED | ZEBRA_NHT_DELETED;
	rnh.id = 0x1122334455667788ULL;
	rnh.change = 0x99aabbcc;

	for (int c = 0; c < 2; c++) {
		uint32_t color = c ? 10 : 0;
		struct zapi_nht_answer want = {
			.flags = ZAPI_NHT_CONNECTED,
			.id = rnh.id,
			.change = rnh.change,
			.source = ZAPI_NHT_SOURCE_YES,
			.producer = c ? ZAPI_NHT_PRODUCER_POLICY_DOWN : ZAPI_NHT_PRODUCER_RIB,
		};

		s = zebra_rnh_answer_encode(&rnh, 12, color, want.producer);
		t = stream_new_expandable(ZEBRA_MAX_PACKET_SIZ);
		tail_of(t, color, &re, 3);
		if (c)
			fallback_ok = s && header_at(s, header_offset(&p, &resolved), &want, t) &&
				      decodes(s, &p, &want, t, color);
		else
			ok = s && header_at(s, header_offset(&p, &resolved), &want, t) &&
			     decodes(s, &p, &want, t, color);
		stream_free(s);
		stream_free(t);
	}

	/* the bridge domain is said by the RIB's answer, and is no part of the header's size */
	for (enum zapi_nht_place_kind kind = ZAPI_NHT_PLACE_NONE; kind <= ZAPI_NHT_PLACE_UNKNOWN;
	     kind++) {
		struct zapi_nht_place place = { .kind = kind };
		struct zapi_nht_answer got;
		struct zapi_route nhr;
		struct prefix match;

		if (kind == ZAPI_NHT_PLACE_BD)
			zapi_evpn_name_l2(&place.bd, "dc", "bd100", "RED", 100);
		rnh.place = &place;
		s = zebra_rnh_answer_encode(&rnh, 12, 0, ZAPI_NHT_PRODUCER_RIB);
		stream_set_getp(s, ZEBRA_HEADER_SIZE);
		place_ok &= zapi_nexthop_update_decode(s, &match, &nhr, &got) &&
			    zapi_nht_place_same(&got.place, &place) && nhr.nexthop_num == 3 &&
			    nhr.metric == re.metric && !STREAM_READABLE(s);
		stream_free(s);
		s = stream_new(ZAPI_NHT_ANSWER_HEADER_SIZE);
		zebra_rnh_answer_header(s, &rnh, ZAPI_NHT_PRODUCER_POLICY_UP);
		place_ok &= stream_get_endp(s) == ZAPI_NHT_ANSWER_HEADER_SIZE;
		stream_free(s);
	}
	check("the RIB's answer: it says which bridge domain the address is in, a policy's does not",
	      place_ok);
	rnh.place = NULL;

	/* no resolving route: the empty answer, with the registration's header */
	rnh.state = NULL;
	rnh.source = ZAPI_NHT_SOURCE_NO;
	{
		struct zapi_nht_answer want = { .flags = ZAPI_NHT_CONNECTED,
						.id = rnh.id,
						.change = rnh.change };

		s = zebra_rnh_answer_encode(&rnh, 12, 0, ZAPI_NHT_PRODUCER_RIB);
		t = stream_new_expandable(ZEBRA_MAX_PACKET_SIZ);
		tail_of(t, 0, NULL, 0);
		empty_ok = s && header_at(s, header_offset(&p, &resolved), &want, t) &&
			   decodes(s, &p, &want, t, 0);
		stream_free(s);
		stream_free(t);
	}

	check("the RIB's answer: the header at its offset, today's bytes after it, decoded", ok);
	check("the policy's fallback: the header at its offset, today's bytes after it, decoded",
	      fallback_ok);
	check("the RIB's empty answer: the header at its offset, today's bytes after it, decoded",
	      empty_ok);

	nexthops_free(nhe.nhg.nexthop);
	route_unlock_node(rn);
	route_table_finish(table);
}

/* a RIB answer whose next hops pass the 16-bit length */
static void rib_answer_length(void)
{
	struct route_table *table = route_table_init();
	struct prefix p;
	struct route_node *rn;
	struct nhg_hash_entry nhe = {};
	struct route_entry re = {};
	struct rnh rnh = {};
	struct stream *s, *t;
	struct zapi_nexthop znh;
	struct nexthop *nh;
	unsigned int fit = 0, count;
	size_t room;
	bool ok;

	prefix_v4(&p, "192.0.2.1");
	rn = route_node_get(table, &p);
	nhe.nhg.nexthop = nexthops_v6(1200, MPLS_MAX_LABELS, MPLS_MAX_LABELS);
	re.type = ZEBRA_ROUTE_STATIC;
	re.nhe = &nhe;
	SET_FLAG(re.status, ROUTE_ENTRY_INSTALLED);
	rnh.node = rn;
	rnh.safi = SAFI_UNICAST;
	rnh.resolved_route = p;
	rnh.state = &re;
	rnh.id = 3;

	/* the next hops that fit after the answer's fixed part */
	room = UINT16_MAX - (header_offset(&p, &p) + ZAPI_NHT_ANSWER_HEADER_SIZE + 10);
	t = stream_new_expandable(ZEBRA_MAX_PACKET_SIZ);
	for (nh = nhe.nhg.nexthop; nh; nh = nh->next) {
		zapi_nexthop_from_nexthop(&znh, nh);
		zapi_nexthop_encode(t, &znh, 0, 0);
		if (stream_get_endp(t) > room)
			break;
		fit++;
	}
	stream_free(t);

	s = zebra_rnh_answer_encode(&rnh, 0, 0, ZAPI_NHT_PRODUCER_RIB);
	t = stream_new_expandable(ZEBRA_MAX_PACKET_SIZ);
	tail_of(t, 0, &re, fit);
	count = s ? (STREAM_DATA(s)[header_offset(&p, &p) + ZAPI_NHT_ANSWER_HEADER_SIZE + 8] << 8 |
		     STREAM_DATA(s)[header_offset(&p, &p) + ZAPI_NHT_ANSWER_HEADER_SIZE + 9])
		  : 0;
	ok = s && fit > MULTIPATH_NUM && fit < 1200 && count == fit &&
	     stream_get_endp(s) <= UINT16_MAX &&
	     header_at(s, header_offset(&p, &p), &(struct zapi_nht_answer){ .id = 3 }, t) &&
	     decodes(s, &p, &(struct zapi_nht_answer){ .id = 3 }, t, 0);
	check("a RIB answer past 65535 bytes ends at the last next hop that fits, with its count",
	      ok);
	stream_free(s);
	stream_free(t);
	nexthops_free(nhe.nhg.nexthop);
	route_unlock_node(rn);
	route_table_finish(table);
}

/* a policy of n IPv6 next hops (the last with last_labels labels) or none selected */
static bool policy_answer(unsigned int n, unsigned int nlabels, unsigned int last_labels,
			  size_t *len_out, bool *decoded, bool *refused)
{
	struct vrf vrf = { .vrf_id = 12 };
	struct zebra_vrf zvrf = { .vrf = &vrf };
	struct zebra_lsp lsp = {};
	struct zebra_sr_policy policy = {};
	struct zebra_nhlfe *nhlfes = calloc(n ? n : 1, sizeof(*nhlfes));
	struct nexthop *nhs = n ? nexthops_v6(n, nlabels, last_labels) : NULL, *nh = nhs;
	struct rnh rnh = { .flags = ZEBRA_NHT_RESOLVE_VIA_DEFAULT, .id = 77 };
	struct zapi_nht_answer want = {
		.flags = ZAPI_NHT_RESOLVE_VIA_DEFAULT,
		.id = 77,
		.producer = ZAPI_NHT_PRODUCER_POLICY_UP,
	};
	struct prefix p;
	struct stream *s, *t;
	struct route_entry re = {};
	struct nhg_hash_entry nhe = { .nhg.nexthop = nhs };
	struct zapi_route nhr;
	struct zapi_nht_answer got;
	struct prefix m;
	bool ok;

	prefix_v6(&p, "2001:db8::7");
	policy.color = 10;
	policy.endpoint.ipa_type = IPADDR_V6;
	policy.endpoint.ipaddr_v6 = p.u.prefix6;
	policy.zvrf = &zvrf;
	policy.lsp = &lsp;
	nhlfe_list_init(&lsp.nhlfe_list);
	for (unsigned int i = 0; i < n; i++, nh = nh->next) {
		nhlfes[i].type = ZEBRA_LSP_SRTE;
		nhlfes[i].nexthop = nh;
		nhlfes[i].flags = NHLFE_FLAG_SELECTED;
		nhlfes[i].distance = 150;
		nhlfe_list_add_tail(&lsp.nhlfe_list, &nhlfes[i]);
	}

	s = zebra_sr_policy_answer_encode(&policy, &rnh);
	ok = s != NULL;
	if (s) {
		re.type = re_type_from_lsp_type(ZEBRA_LSP_SRTE);
		re.distance = 150;
		re.nhe = &nhe;
		t = stream_new_expandable(ZEBRA_MAX_PACKET_SIZ);
		if (n)
			tail_of(t, 10, &re, n);
		else
			stream_putl(t, 10);
		ok = header_at(s, header_offset(&p, &p), &want, t);
		*len_out = stream_get_endp(s);
		*decoded = decodes(s, &p, &want, t, 10);
		stream_set_getp(s, ZEBRA_HEADER_SIZE);
		*refused = !zapi_nexthop_update_decode(s, &m, &nhr, &got);
		stream_free(t);
		stream_free(s);
	}
	while (nhlfe_list_pop(&lsp.nhlfe_list))
		;
	nhlfe_list_fini(&lsp.nhlfe_list);
	free(nhlfes);
	nexthops_free(nhs);
	return ok;
}

static void policy_answers(void)
{
	size_t len = 0, len_full = 0;
	bool decoded = false, refused = true, ok;

	ok = policy_answer(2, 3, 3, &len, &decoded, &refused);
	check("the policy's answer: the header at its offset, today's bytes after it, decoded",
	      ok && decoded);

	/*
	 * lib decodes the next hops of a colored answer without the message
	 * flags, as today: the policy's cases compare with today's result
	 */

	/* with no selected next hop, lib refuses it as today */
	ok = policy_answer(0, 0, 0, &len, &decoded, &refused);
	check("the policy's answer without next hops: the header, then today's bytes, refused",
	      ok && decoded && refused);

	/* today's largest shape still fits, with the header in the room added for it */
	ok = policy_answer(204, 10, 8, &len_full, &decoded, &refused);
	check("204 IPv6 next hops, 203 with ten labels and one with eight, fit with the header",
	      ok && decoded && len_full > ZEBRA_MAX_PACKET_SIZ - ZAPI_NHT_ANSWER_HEADER_SIZE &&
		      len_full <= ZEBRA_NHT_POLICY_PACKET_SIZE);

	/* as many as an LSP can have, each with all labels */
	ok = policy_answer(MULTIPATH_NUM, MPLS_MAX_LABELS, MPLS_MAX_LABELS, &len, &decoded,
			   &refused);
	check("the policy's answer with all next hops and labels: each one is there", ok);
}

int main(int argc, char **argv)
{
	requests();
	stored_id();
	rib_answers();
	rib_answer_length();
	policy_answers();

	printf("end.\n");
	return failed;
}
