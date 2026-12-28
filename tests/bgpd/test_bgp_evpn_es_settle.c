// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The routes of its own a model bgpd (test_bgp_model_process.h) has out for a
 * local Ethernet segment, behind every event that touches one of them: vrf
 * default 65001, its neighbor 192.0.2.2, and two bridge domains whose VNIs are
 * on the segment.
 *
 * The events come the way they come in the daemon: what zebra says of the
 * segment, of its EVIs and of the VNIs, with an address of this node or with none,
 * for which the router ID stands, a commit (route targets of a bridge
 * domain, the settings of the domain's multihoming, the router ID), and the
 * neighbor's ES route that has this node's own originator address, as UPDATE
 * octets through the parsers.
 *
 * The promise, checked behind each event, before the pass of the RDs and behind
 * it: the ES route, the EAD per ES route of each fragment and the EAD per EVI
 * route of each EVI are out if and only if the facts of that moment want them,
 * in the segment's table or the VNI's and in the global one, with the next hop,
 * the preference and the route targets of that moment, and no other route of
 * these types is this node's. Its own ES route is the selected one of its
 * address.
 */

#include <zebra.h>

#include <fcntl.h>

#include "frrevent.h"
#include "printfrr.h"
#include "stream.h"
#include "vrf.h"
#include "workqueue.h"
#include "lib/zclient.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_evpn_mh.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_model_evpn.h"
#include "bgpd/bgp_mpath.h"
#include "bgpd/bgp_nht.h"
#include "bgpd/bgp_packet.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_zebra.h"

#include "tests/bgpd/test_bgp_evpn_attached.h"
#include "tests/bgpd/test_bgp_evpn_rt2_receive.h"
#include "tests/bgpd/test_bgp_model_evpn_zebra.h"
#include "tests/bgpd/test_bgp_model_process.h"

#include "test_evpn_said.h"

#define NEIGHBOR "192.0.2.2"
#define ESI	 "03:00:00:5e:00:53:00:00:00:01"

static struct bgp *base;
static struct peer *from;
static esi_t segment;
static int failed;

#define EVIS 2
static const vni_t vnis[EVIS] = { 100, 200 };

#define ADDRESSES 2
static const char *const addresses[ADDRESSES] = { "192.0.2.1", "192.0.2.3" };
/* the VXLAN device has none: that of the router ID is taken, for the segment as for a VNI */
#define WITHOUT_ADDRESS ADDRESSES

/* What the events have written: the facts. */
static struct {
	/* waits: it has its link, and LACP has not agreed */
	bool local, up, waits, bypass;
	uint8_t address;
	uint16_t df_pref;
	bool live[EVIS], evi[EVIS];
	/* the settings */
	uint16_t targets[EVIS];
	uint16_t limit, targets_for_all;
	bool no_evi_send;
	uint8_t router;
	/* the entry of the segment, which has its preference */
	bool entry;
	/* the neighbor's routes with this node's addresses */
	bool foreign[ADDRESSES];
} now = {
	.df_pref = 100,
	.entry = true,
	.live = { true, true },
	.targets = { 1, 1 },
	.limit = 128,
};

/* The address the routes of the segment have to be under. */
static const char *address_of_now(void)
{
	return addresses[now.address == WITHOUT_ADDRESS ? now.router : now.address];
}

/* The stand-ins. */

bool __wrap_bgp_zebra_evpn_connected(void)
{
	return true;
}

void __wrap_bgp_zebra_evpn_replay_request(enum zapi_evpn_replay_scope scope,
					  const struct zapi_evpn_name *name, uint32_t id)
{
}

bool __wrap_bgp_nht_peer_ask(struct peer *asking)
{
	return true;
}

struct bgp_path_nht_result __wrap_bgp_path_nht_sync(struct bgp_path_info *pi)
{
	return (struct bgp_path_nht_result){ .says = true, .valid = true };
}

enum zclient_send_status __wrap_zclient_send_message(struct zclient *zclient)
{
	return ZCLIENT_SEND_SUCCESS;
}

/* What a case stands on, not under test: without it the case says nothing. */
static void given(const char *what, bool holds)
{
	if (holds)
		return;
	printf("setup failed: %s\n", what);
	exit(2);
}

static void drain(void)
{
	struct event ev = { .arg = base->process_queue, .master = bm->master };

	while (base->process_queue && !work_queue_empty(base->process_queue)) {
		event_cancel(&base->process_queue->event);
		work_queue_run(&ev);
	}
}

static void committed(const char *json)
{
	if (model_committed(json))
		return;
	printf("setup failed: refused: %s\n", model_refusal());
	exit(2);
}

/* The VRF of the domain's underlay. The domain runs over the instance of it. */
static const char *underlay = "default";

#define OTHER_VRF                                                                                 \
	",{\"name\":\"OTHER\",\"type\":\"underlay\",\"frr-bgp:bgp\":{\"autonomous-system\":65001}}"

/* only in the instance that has the role */
#define EVPN_OF_NEIGHBOR ",\"address-family\":{\"l2vpn-evpn\":{\"admin-state\":\"enable\"}}"

/* The configuration of the settings of now. */
static void configured(void)
{
	char bd[EVIS][512], mh[256] = "", all[160] = "", entry[192] = "", json[2816];
	const bool moved = strcmp(underlay, "default");

	for (int i = 0; i < EVIS; i++)
		snprintfrr(bd[i], sizeof(bd[i]),
			   "{\"name\":\"bd%u\",\"vrf\":\"RED\",\"domain\":[{\"name\":\"dc\",\"evpn\":{\"vni\":%u,\"route-target\":{\"export\":{\"as2\":[{\"global-admin\":65000,\"local-admin\":%u}]}}}}]}",
			   vnis[i], vnis[i], vnis[i] * 10 + now.targets[i]);
	if (now.targets_for_all)
		snprintfrr(all, sizeof(all),
			   ",\"ead-es-route-target\":{\"as2\":[{\"global-admin\":65000,\"local-admin\":%u}]}",
			   now.targets_for_all);
	snprintfrr(mh, sizeof(mh),
		   ",\"evpn\":{\"multihoming\":{\"ead-es-route-evi-limit\":%u,\"ead-evi-send\":\"%s\"%s}}",
		   now.limit, now.no_evi_send ? "disable" : "enable", all);
	if (now.entry)
		snprintfrr(entry, sizeof(entry),
			   ",\"ethernet-segment\":[{\"name\":\"one\",\"esi\":\"" ESI
			   "\",\"df-election\":{\"preference\":%u}}]",
			   now.df_pref);
	snprintfrr(json, sizeof(json),
		   "{\"frr-services:services\":{\"domain\":[{\"name\":\"dc\",\"underlay-vrf\":\"%s\",\"transport\":{\"vxlan\":{}}%s}],\"vpls\":[%s,%s]%s},\"frr-vrf:vrf\":[{\"name\":\"default\",\"type\":\"underlay\",\"frr-bgp:bgp\":{\"autonomous-system\":65001,\"router-id\":\"%s\",\"neighbor\":[{\"address\":\"%s\",\"remote-as\":65001%s}]}},{\"name\":\"RED\",\"type\":\"tenant\"}%s]}",
		   underlay, mh, bd[0], bd[1], entry, addresses[now.router], NEIGHBOR,
		   moved ? "" : EVPN_OF_NEIGHBOR, moved ? OTHER_VRF : "");
	committed(json);
}

/* The neighbor's ES route of the segment whose originator is an address of this node. */

static void put_nlri_of(struct stream *s, uint8_t address, uint16_t rd_number)
{
	struct in_addr originator;

	inet_pton(AF_INET, addresses[address], &originator);
	stream_putc(s, BGP_EVPN_ES_ROUTE);
	stream_putc(s, 8 + ESI_BYTES + 1 + IPV4_MAX_BYTELEN);
	/* an RD of an address */
	stream_putw(s, 1);
	stream_putl(s, 0xc0000202);
	stream_putw(s, rd_number);
	stream_put(s, &segment, ESI_BYTES);
	stream_putc(s, IPV4_MAX_BITLEN);
	stream_put_in_addr(s, &originator);
}

/* The route is there under two RDs: two paths that nothing tells apart. */
static void put_nlri(struct stream *s, uint8_t address)
{
	put_nlri_of(s, address, 1);
	put_nlri_of(s, address, 2);
}

static void put_attributes(struct stream *s)
{
	struct ecommunity_val val;
	struct ethaddr mac;

	stream_putc(s, BGP_ATTR_FLAG_TRANS);
	stream_putc(s, BGP_ATTR_ORIGIN);
	stream_putc(s, 1);
	stream_putc(s, BGP_ORIGIN_IGP);

	stream_putc(s, BGP_ATTR_FLAG_TRANS);
	stream_putc(s, BGP_ATTR_AS_PATH);
	stream_putc(s, 0);

	stream_putc(s, BGP_ATTR_FLAG_TRANS);
	stream_putc(s, BGP_ATTR_LOCAL_PREF);
	stream_putc(s, 4);
	stream_putl(s, 200);

	stream_putc(s, BGP_ATTR_FLAG_OPTIONAL | BGP_ATTR_FLAG_TRANS);
	stream_putc(s, BGP_ATTR_EXT_COMMUNITIES);
	stream_putc(s, 2 * sizeof(val));
	memcpy(&mac, &segment.val[1], ETH_ALEN);
	encode_es_rt_extcomm(&val, &mac);
	stream_put(s, &val, sizeof(val));
	evpn_df_say_encode(&(struct evpn_df_say){ .alg = EVPN_DF_ALG_HIGHEST, .pref = 7 },
			   (uint8_t *)val.val);
	stream_put(s, &val, sizeof(val));
}

static void foreign_comes(uint8_t address)
{
	struct stream *s = from->connection->curr;
	struct bgp_nlri update = {}, withdraw = {};
	struct in_addr nexthop;
	struct attr attr = {};
	size_t at;

	stream_reset(s);
	put_attributes(s);
	stream_putc(s, BGP_ATTR_FLAG_OPTIONAL | BGP_ATTR_FLAG_EXTLEN);
	stream_putc(s, BGP_ATTR_MP_REACH_NLRI);
	at = stream_get_endp(s);
	stream_putw(s, 0);
	stream_putw(s, IANA_AFI_L2VPN);
	stream_putc(s, IANA_SAFI_EVPN);
	inet_pton(AF_INET, NEIGHBOR, &nexthop);
	stream_putc(s, 4);
	stream_put_in_addr(s, &nexthop);
	stream_putc(s, 0);
	put_nlri(s, address);
	stream_putw_at(s, at, stream_get_endp(s) - at - 2);

	given("the attributes of an UPDATE parse",
	      bgp_attr_parse(from->connection, &attr, stream_get_endp(s), &update, &withdraw,
			     false) == BGP_ATTR_PARSE_PROCEED);
	given("the EVPN NLRI of an UPDATE parses",
	      update.length && bgp_nlri_parse(from, &attr, &update, false) == BGP_NLRI_PARSE_OK);
	bgp_attr_unintern_sub(&attr);
	now.foreign[address] = true;
}

static void foreign_goes(uint8_t address)
{
	struct bgp_nlri nlri = { .afi = AFI_L2VPN, .safi = SAFI_EVPN };
	struct stream *s = from->connection->curr;

	if (!now.foreign[address])
		return;
	stream_reset(s);
	put_nlri(s, address);
	nlri.nlri = STREAM_DATA(s);
	nlri.length = stream_get_endp(s);
	given("the EVPN NLRI of a withdrawal parses",
	      bgp_nlri_parse(from, NULL, &nlri, true) == BGP_NLRI_PARSE_OK);
	now.foreign[address] = false;
}

/* The events. */

enum kind {
	SEGMENT,
	SEGMENT_ENDS,
	EVI_COMES,
	EVI_LEAVES,
	VNI_GOES,
	VNI_COMES,
	TARGETS,
	LIMIT,
	EVI_SEND,
	TARGETS_FOR_ALL,
	ROUTER,
	ENTRY,
	FOREIGN_COMES,
	FOREIGN_GOES
};

static const struct event_of {
	enum kind kind;
	uint16_t value;
	uint8_t address;
	bool up, bypass, waits;
} events[] = {
	{ SEGMENT, 100, 0, true, false },
	{ SEGMENT, 200, 0, true, false },
	{ SEGMENT, 100, 0, false, false },
	{ SEGMENT, 100, 0, true, true },
	{ SEGMENT, 100, 0, false, true },
	{ SEGMENT, 100, 1, true, false },
	{ SEGMENT, 100, 1, false, false },
	{ SEGMENT, 200, 1, true, true },
	{ .kind = SEGMENT_ENDS },
	{ EVI_COMES, 0 },
	{ EVI_COMES, 1 },
	{ EVI_LEAVES, 0 },
	{ EVI_LEAVES, 1 },
	{ VNI_GOES, 0 },
	{ VNI_COMES, 0 },
	{ TARGETS, 0 },
	{ TARGETS, 1 },
	{ LIMIT, 1 },
	{ LIMIT, 128 },
	{ EVI_SEND, 0 },
	{ EVI_SEND, 1 },
	{ TARGETS_FOR_ALL, 0 },
	{ TARGETS_FOR_ALL, 77 },
	{ ROUTER, 0 },
	{ ROUTER, 1 },
	{ ENTRY, 0 },
	{ ENTRY, 1 },
	{ SEGMENT, 100, WITHOUT_ADDRESS, true, false },
	{ SEGMENT, 100, WITHOUT_ADDRESS, false, false },
	{ SEGMENT, 100, 0, true, false, true },
	{ SEGMENT, 100, 1, true, false, true },
	{ FOREIGN_COMES, 0 },
	{ FOREIGN_COMES, 1 },
	{ FOREIGN_GOES, 0 },
	{ FOREIGN_GOES, 1 },
};

#define EVENTS array_size(events)
/* those of the neighbor are the last ones */
#define EVENTS_OF_OURS (EVENTS - 4)

static void vni_comes(int i)
{
	struct in_addr no_group = {};
	struct ipaddr itself;

	str2ipaddr(addresses[0], &itself);
	given("the VNI",
	      bgp_evpn_local_vni_add(base, vnis[i], &itself,
				     l2_said(NULL, &itself, VRF_DEFAULT, no_group, 0)) == 0);
	now.live[i] = true;
}

static void happens(const struct event_of *event)
{
	struct ipaddr itself;

	switch (event->kind) {
	case SEGMENT:
		/* the preference is the entry's, and its commit comes first */
		if (now.df_pref != event->value) {
			now.df_pref = event->value;
			configured();
		}
		str2ipaddr(event->address == WITHOUT_ADDRESS ? "0.0.0.0"
							     : addresses[event->address],
			   &itself);
		bgp_evpn_local_es_add(base, &segment, itself,
				      event->waits ? ZAPI_EVPN_ES_WAITS
				      : event->up  ? ZAPI_EVPN_ES_UP
						   : ZAPI_EVPN_ES_DOWN,
				      event->value, event->bypass, false, 0);
		now.local = true;
		now.up = event->up;
		now.waits = event->waits;
		now.bypass = event->bypass;
		now.address = event->address;
		break;
	case SEGMENT_ENDS:
		if (now.local)
			bgp_evpn_local_es_del(base, &segment);
		now.local = false;
		now.evi[0] = now.evi[1] = false;
		break;
	case EVI_COMES:
		/* zebra says it of a VNI and a segment it has said before */
		if (!now.local || !now.live[event->value])
			break;
		bgp_evpn_local_es_evi_add(base, &segment, vnis[event->value],
					  &(struct zapi_evpn_es_evi){ .number = 1 });
		now.evi[event->value] = true;
		break;
	case EVI_LEAVES:
		if (now.evi[event->value])
			bgp_evpn_local_es_evi_del(base, &segment, vnis[event->value]);
		now.evi[event->value] = false;
		break;
	case VNI_GOES:
		if (now.live[event->value])
			bgp_evpn_local_vni_del(base, vnis[event->value]);
		now.live[event->value] = now.evi[event->value] = false;
		break;
	case VNI_COMES:
		if (!now.live[event->value])
			vni_comes(event->value);
		break;
	case TARGETS:
		now.targets[event->value] ^= 3;
		configured();
		break;
	case LIMIT:
		if (now.limit == event->value)
			break;
		now.limit = event->value;
		configured();
		break;
	case EVI_SEND:
		if (now.no_evi_send == !event->value)
			break;
		now.no_evi_send = !event->value;
		configured();
		break;
	case TARGETS_FOR_ALL:
		if (now.targets_for_all == event->value)
			break;
		now.targets_for_all = event->value;
		configured();
		break;
	case ROUTER:
		if (now.router == event->value)
			break;
		now.router = event->value;
		/* a session would be reset, and there is none */
		from->connection->status = Idle;
		configured();
		from->connection->status = Established;
		break;
	case ENTRY:
		if (now.entry == event->value)
			break;
		now.entry = event->value;
		configured();
		break;
	case FOREIGN_COMES:
		foreign_comes(event->value);
		break;
	case FOREIGN_GOES:
		foreign_goes(event->value);
		break;
	}
}

/* The promise. */

static char wrong[256];

static bool say(const char *what)
{
	snprintfrr(wrong, sizeof(wrong), "%s", what);
	return false;
}

/* This node's valid path of dest, NULL for none. */
static struct bgp_path_info *own_path(struct bgp_dest *dest)
{
	struct bgp_path_info *pi;

	for (pi = dest ? bgp_dest_get_bgp_path_info(dest) : NULL; pi; pi = pi->next)
		if (pi->peer == base->peer_self && !CHECK_FLAG(pi->flags, BGP_PATH_REMOVED))
			return pi;
	return NULL;
}

/* This node's paths of the segment's route types in table, under all RDs in the global one. */
static unsigned int own_paths(struct bgp_table *table)
{
	const struct prefix_evpn *p;
	struct bgp_rib_iter it;
	struct bgp_dest *dest;
	unsigned int n = 0;

	for (dest = bgp_rib_first(&it, table); dest; dest = bgp_rib_next(&it)) {
		p = (const struct prefix_evpn *)bgp_dest_get_prefix(dest);
		if ((p->prefix.route_type == BGP_EVPN_ES_ROUTE ||
		     p->prefix.route_type == BGP_EVPN_AD_ROUTE) &&
		    own_path(dest))
			n++;
	}
	bgp_rib_iter_done(&it);
	return n;
}

static bool has_target(const struct attr *attr, uint32_t value)
{
	const struct ecommunity *ecom = bgp_attr_get_ecommunity(attr);
	uint8_t due[ECOMMUNITY_SIZE] = { ECOMMUNITY_ENCODE_AS, ECOMMUNITY_ROUTE_TARGET };

	/* of an AS of two octets */
	due[2] = 65000 >> 8;
	due[3] = 65000 & 0xff;
	due[4] = value >> 24;
	due[5] = value >> 16;
	due[6] = value >> 8;
	due[7] = value;
	for (uint32_t i = 0; ecom && i < ecom->size; i++)
		if (!memcmp(ecom->val + i * ecom->unit_size, due, sizeof(due)))
			return true;
	return false;
}

/* AC-DF is said by default, and not by a node that sends no A-D routes per EVI */
static bool has_preference(const struct attr *attr, uint16_t preference, bool ac_df)
{
	const struct ecommunity *ecom = bgp_attr_get_ecommunity(attr);
	struct ecommunity_val due;

	evpn_df_say_encode(&(struct evpn_df_say){ .alg = EVPN_DF_ALG_HIGHEST,
						  .caps = ac_df ? EVPN_DF_CAP_AC_INFLUENCED : 0,
						  .pref = preference },
			   (uint8_t *)due.val);
	for (uint32_t i = 0; ecom && i < ecom->size; i++)
		if (!memcmp(ecom->val + i * ecom->unit_size, &due, sizeof(due)))
			return true;
	return false;
}

static uint32_t target_of(int i)
{
	return vnis[i] * 10 + now.targets[i];
}

/*
 * The route p, in table and under prd in the global table (NULL: it has no
 * RD), is there exactly when due, and goes to this node's address. attr: what
 * it holds.
 */
static bool route_right(struct bgp_table *table, const struct prefix_evpn *p,
			struct prefix_rd *prd, bool due, const struct attr **attr)
{
	struct bgp_dest *dest = bgp_node_lookup(table, (const struct prefix *)p);
	struct bgp_path_info *pi = own_path(dest), *global = NULL;
	struct in_addr itself;

	*attr = NULL;
	if (dest)
		bgp_dest_unlock_node(dest);
	if (prd) {
		dest = bgp_evpn_global_node_lookup(base->rib[AFI_L2VPN][SAFI_EVPN], SAFI_EVPN, p,
						   prd, NULL);
		global = own_path(dest);
		if (dest)
			bgp_dest_unlock_node(dest);
	}
	if (!!pi != due || !!global != (due && prd))
		return false;
	if (!due)
		return true;
	inet_pton(AF_INET, address_of_now(), &itself);
	*attr = pi->attr;
	return IPV4_ADDR_SAME(&pi->attr->mp_nexthop_global_in, &itself) &&
	       (!global || attrhash_cmp(global->attr, pi->attr));
}

/* The routes of the segment are those of the facts. */
static bool routes_right(bool behind_the_pass)
{
	struct bgp_evpn_es *es = test_evpn_segment(&segment);
	const bool out = now.local && now.entry && now.up && !now.bypass;
	/* all but the ES route waits until the host takes frames from the port */
	const bool reach = out && !now.waits;
	bool there;
	unsigned int in_segment = 0, in_global = 0, evis = 0;
	struct prefix_rd *rd;
	const struct attr *attr;
	struct bgp_evpn_es_frag *frag;
	struct bgp_evpn_es_evi *es_evi;
	struct listnode *node, *evi_node;
	struct prefix_evpn p;
	struct ipaddr itself;
	struct evpn_bd *bd;

	str2ipaddr(address_of_now(), &itself);
	if (now.local && (!es || !es->es_base_frag))
		return say("no segment");
	if (now.local) {
		rd = es->es_base_frag->rd_held ? &es->es_base_frag->prd : NULL;
		if (behind_the_pass && !rd)
			return say("the first fragment has no RD");
		build_evpn_type4_prefix(&p, &segment, itself);
		if (!route_right(es->route_table, &p, rd, out && rd, &attr))
			return say("the ES route");
		if (attr && !has_preference(attr, now.df_pref, !now.no_evi_send))
			return say("the preference");
		in_segment += out && rd;
		in_global += out && rd;
		if (bgp_evpn_local_es_is_active(es) != (now.up && !now.bypass && !now.waits))
			return say("whether the hosts are reached by the port");
	}
	for (ALL_LIST_ELEMENTS_RO(now.local ? es->es_frag_list : NULL, node, frag)) {
		evis += listcount(frag->es_evi_frag_list);
		if (listcount(frag->es_evi_frag_list) > now.limit ||
		    (frag != es->es_base_frag && !listcount(frag->es_evi_frag_list)))
			return say("a fragment");
		rd = frag->rd_held ? &frag->prd : NULL;
		if (behind_the_pass && !rd)
			return say("a fragment has no RD");
		there = reach && rd && listcount(frag->es_evi_frag_list);
		build_evpn_type1_prefix(&p, BGP_EVPN_AD_ES_ETH_TAG, &segment, itself);
		p.prefix.ead_addr.frag_id = frag->rd_id;
		if (!route_right(es->route_table, &p, rd, there, &attr))
			return say("an EAD per ES route");
		in_segment += there;
		in_global += there;
		if (!there)
			continue;
		if (now.targets_for_all) {
			if (!has_target(attr, now.targets_for_all))
				return say("the route target of all EAD per ES routes");
			continue;
		}
		for (ALL_LIST_ELEMENTS_RO(frag->es_evi_frag_list, evi_node, es_evi))
			for (int i = 0; i < EVIS; i++)
				if (es_evi->vpn->vni == vnis[i] && !has_target(attr, target_of(i)))
					return say("the route targets of an EAD per ES route");
	}
	if (evis != (unsigned int)now.evi[0] + now.evi[1])
		return say("the EVIs of the fragments");
	for (int i = 0; i < EVIS; i++) {
		bd = evpn_bd_lookup(base, vnis[i]);
		if (!bd)
			return say("no bridge domain");
		there = now.evi[i] && now.entry && !now.no_evi_send;
		build_evpn_type1_prefix(&p, BGP_EVPN_AD_EVI_ETH_TAG, &segment, itself);
		if (!route_right(bd->ip_table, &p, evpn_bd_held_rd(bd), there, &attr))
			return say("an EAD per EVI route");
		if (there && !has_target(attr, target_of(i)))
			return say("the route target of an EAD per EVI route");
		if (own_paths(bd->ip_table) != there)
			return say("an EAD per EVI route of before in the VNI's table");
		in_global += there && evpn_bd_held_rd(bd);
	}
	if (es && own_paths(es->route_table) != in_segment)
		return say("a route of before in the segment's table");
	if (own_paths(base->rib[AFI_L2VPN][SAFI_EVPN]) != in_global)
		return say("a route of before in the global table");
	return true;
}

/* This node's ES route is the selected one of its address. */
static bool own_selected(void)
{
	struct bgp_evpn_es *es = test_evpn_segment(&segment);
	struct bgp_path_info *pi;
	struct prefix_evpn p;
	struct bgp_dest *dest;
	struct ipaddr itself;

	if (!es)
		return true;
	str2ipaddr(address_of_now(), &itself);
	build_evpn_type4_prefix(&p, &segment, itself);
	dest = bgp_node_lookup(es->route_table, (struct prefix *)&p);
	pi = own_path(dest);
	if (dest)
		bgp_dest_unlock_node(dest);
	return !pi || bgp_path_is_selected(pi) ||
	       say("the ES route of another is selected before this node's");
}

/*
 * A row of the segment's table names one node, by the path that is selected.
 * Nothing there is one of several, or waits for somebody to take such a change.
 */
static uint32_t multipath_left;
static unsigned int multipath_most = 1;

static void multipath_look(void)
{
	const uint32_t flags = BGP_PATH_MULTIPATH | BGP_PATH_MULTIPATH_CHG | BGP_PATH_LINK_BW_CHG;
	struct bgp_evpn_es *es = test_evpn_segment(&segment);
	struct bgp_path_info *pi;
	struct bgp_dest *dest;
	uint32_t new;

	if (!es)
		return;
	for (dest = bgp_table_top(es->route_table); dest; dest = bgp_route_next(dest)) {
		multipath_most = MAX(multipath_most, bgp_path_info_mpath_count(dest));
		for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next) {
			new = pi->flags & flags & ~multipath_left;
			if (!new)
				continue;
			multipath_left |= new;
			printfrr("%pBD: a path of %s, selected %d, has the flags %#x\n", dest,
				 pi->peer->host, bgp_path_is_selected(pi), new);
		}
	}
}

static bool right_after(size_t event)
{
	bool ok;

	happens(&events[event]);
	drain();
	multipath_look();
	ok = routes_right(false) && own_selected();
	bgp_model_evpn_rd_pass_due();
	drain();
	return ok && routes_right(true) && own_selected();
}

static bool runs(const size_t *order, size_t n)
{
	for (size_t i = 0; i < n; i++) {
		if (right_after(order[i]))
			continue;
		printf("events");
		for (size_t j = 0; j <= i; j++)
			printf(" %zu", order[j]);
		printf(": %s\n", wrong);
		return false;
	}
	return true;
}

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* No segment, both VNIs, the settings unset. */
static void start_over(void)
{
	static const size_t order[] = { 8, 14, 18, 20, 21, 23, 26, 33, 34 };

	for (size_t i = 0; i < array_size(order); i++)
		happens(&events[order[i]]);
	drain();
	bgp_model_evpn_rd_pass_due();
	drain();
}

/*
 * Every event of the first count behind every other one, and then a long walk
 * whose steps are always the same. The states go on, so an event meets what
 * many orders left.
 */
static bool events_go_on(size_t count, unsigned int steps)
{
	uint32_t seed = 1;
	size_t pair[2];

	start_over();
	for (pair[0] = 0; pair[0] < count; pair[0]++)
		for (pair[1] = 0; pair[1] < count; pair[1]++)
			if (!runs(pair, 2))
				return false;
	for (unsigned int i = 0; i < steps; i++) {
		size_t event;

		seed = seed * 1103515245 + 12345;
		event = (seed >> 16) % count;
		if (runs(&event, 1))
			continue;
		printf("step %u of the walk\n", i);
		return false;
	}
	return true;
}

/* A commit takes the domain and its settings away. Its VNIs are still the kernel's. */
static void domain_goes(void)
{
	char json[512];

	snprintfrr(json, sizeof(json),
		   "{\"frr-vrf:vrf\":[{\"name\":\"default\",\"type\":\"underlay\",\"frr-bgp:bgp\":{\"autonomous-system\":65001,\"router-id\":\"192.0.2.1\",\"neighbor\":[{\"address\":\"%s\",\"remote-as\":65001,\"address-family\":{\"l2vpn-evpn\":{\"admin-state\":\"enable\"}}}]}},{\"name\":\"RED\",\"type\":\"tenant\"}]}",
		   NEIGHBOR);
	committed(json);
	drain();
	bgp_model_evpn_rd_pass_due();
	drain();
}

/*
 * The domain goes in one commit and comes in another, and with it the
 * settings, which were not the defaults. The segment goes with it, and
 * zebra tells it again.
 */
static bool domain_comes_back(void)
{
	static const size_t before[] = { 0, 19, 22, 9 }, behind[] = { 14, 0, 9, 10 };

	if (!runs(before, array_size(before)))
		return false;
	for (int i = 0; i < EVIS; i++)
		happens(&(struct event_of){ .kind = VNI_GOES, .value = i });
	domain_goes();
	if (own_paths(base->rib[AFI_L2VPN][SAFI_EVPN])) {
		printf("a route is out without the domain\n");
		return false;
	}
	now.local = now.evi[0] = now.evi[1] = false;
	now.no_evi_send = false;
	now.targets_for_all = 0;
	configured();
	vni_comes(1);
	return runs(behind, array_size(behind));
}

/*
 * The domain goes to another instance in the commit that takes the limit back,
 * while the segment has a fragment for each of its EVIs. It comes back, and zebra
 * tells the segment again: one fragment has them all.
 */
static bool limit_goes_with_the_domain(void)
{
	static const size_t before[] = { 0, 9, 10, 17 }, behind[] = { 0, 9, 10 };
	struct bgp_evpn_es *es;

	if (!runs(before, array_size(before)))
		return false;
	es = test_evpn_segment(&segment);
	given("a fragment for each EVI", es && listcount(es->es_frag_list) == EVIS);

	/* the neighbor has no EVPN in an instance without the role */
	from->connection->status = Idle;
	from->afc_nego[AFI_L2VPN][SAFI_EVPN] = 0;
	now.limit = 128;
	underlay = "OTHER";
	configured();
	given("another instance runs EVPN", model_evpn_instance() && model_evpn_instance() != base);
	given("the segment went with the domain", !test_evpn_segment(&segment));
	now.local = now.evi[0] = now.evi[1] = false;

	underlay = "default";
	configured();
	given("the domain is back", model_evpn_instance() == base);
	for (int i = 0; i < EVIS; i++)
		vni_comes(i);
	drain();
	if (!runs(behind, array_size(behind)))
		return false;
	es = test_evpn_segment(&segment);
	return es && listcount(es->es_evi_list) == EVIS && listcount(es->es_frag_list) == 1;
}

static void process_start(void)
{
	union sockunion su;

	str_to_esi(ESI, &segment);
	configured();
	base = bgp_get_default();
	given("the instance runs EVPN", base && base == model_evpn_instance());
	bgp_zclient->sock = open("/dev/null", O_WRONLY | O_CLOEXEC);
	given("a zebra", bgp_zclient->sock >= 0);

	str2sockunion(NEIGHBOR, &su);
	from = peer_lookup(base, &su);
	given("the neighbor", !!from);
	/* what its session would have brought */
	from->connection->status = Established;
	from->connection->curr = stream_new(BGP_MAX_PACKET_SIZE);
	from->afc_nego[AFI_L2VPN][SAFI_EVPN] = 1;
	SET_FLAG(from->cap, PEER_CAP_AS4_RCV);
	SET_FLAG(from->cap, PEER_CAP_AS4_ADV);
	/* a policy that prefers everything of the neighbor to what is local */
	from->weight[AFI_L2VPN][SAFI_EVPN] = 65535;

	for (int i = 0; i < EVIS; i++)
		vni_comes(i);
	bgp_model_evpn_rd_pass_due();
	drain();
}

static void process_stop(void)
{
	start_over();
	from->connection->status = Idle;
	from->afc_nego[AFI_L2VPN][SAFI_EVPN] = 0;
	given("the empty configuration", model_committed(NULL));
	close(bgp_zclient->sock);
	bgp_zclient->sock = -1;
}

int main(int argc, char **argv)
{
	/* the places of the events in their table */
	static const struct {
		const char *name;
		size_t order[8], n;
	} orders[] = {
		{ "a segment with two EVIs", { 0, 9, 10 }, 3 },
		{ "another preference", { 0, 9, 1 }, 3 },
		{ "the port goes down and up", { 0, 9, 2, 0 }, 4 },
		{ "bypass comes and goes", { 0, 9, 3, 0 }, 4 },
		{ "another originator address", { 0, 9, 10, 5 }, 4 },
		{ "the same while the port is down", { 0, 9, 2, 6, 5 }, 5 },
		{ "the same in bypass", { 0, 9, 3, 7, 5 }, 5 },
		{ "the first EVI comes and the last one leaves", { 0, 9, 11, 9 }, 4 },
		{ "other route targets of an EVI", { 0, 9, 10, 15 }, 4 },
		{ "a fragment for each EVI and back", { 0, 9, 10, 17, 18 }, 5 },
		{ "the EVI of a second fragment leaves", { 17, 0, 9, 10, 12 }, 5 },
		{ "a VNI goes and comes", { 0, 9, 10, 13, 14, 9 }, 6 },
		{ "no EAD per EVI routes and then some", { 0, 9, 19, 20 }, 4 },
		{ "route targets for all EAD per ES routes", { 0, 9, 10, 22, 21 }, 5 },
		{ "another router ID", { 0, 9, 10, 24 }, 4 },
		{ "the segment ends with its port down", { 17, 0, 9, 10, 2, 8 }, 6 },
		{ "the entry goes and comes", { 0, 9, 10, 25, 26 }, 5 },
		{ "the entry comes after the segment", { 25, 0, 9, 10, 26 }, 5 },
		{ "the entry comes while the port is down", { 25, 2, 9, 26, 0 }, 5 },
		{ "LACP agrees behind the link", { 29, 9, 10, 0 }, 4 },
		{ "the link goes while LACP is awaited", { 29, 9, 2, 29, 0 }, 5 },
		{ "bypass comes while LACP is awaited", { 29, 9, 3, 0 }, 4 },
		{ "the segment ends while LACP is awaited", { 29, 9, 10, 8, 29, 9 }, 6 },
		{ "another originator address while LACP is awaited", { 29, 9, 30, 5 }, 4 },
		{ "the entry comes while LACP is awaited", { 25, 29, 9, 26, 0 }, 5 },
	}, foreign[] = {
		{ "the VXLAN device loses its address", { 0, 9, 27 }, 3 },
		{ "without an address the router ID moves", { 27, 9, 24 }, 3 },
		{ "a route with our address is there first", { 31, 0, 9 }, 3 },
		{ "it comes behind ours", { 0, 9, 31 }, 3 },
		{ "it goes", { 31, 0, 9, 33 }, 4 },
		{ "ours goes and comes beside it", { 31, 0, 9, 2, 0 }, 5 },
		{ "our address becomes that of another route", { 32, 0, 9, 5, 0 }, 5 },
	};

	model_process_startup();
	process_start();
	for (size_t i = 0; i < array_size(orders); i++) {
		start_over();
		check(orders[i].name, runs(orders[i].order, orders[i].n));
	}
	start_over();
	check("the domain goes and comes back", domain_comes_back());
	start_over();
	check("every event behind every other one", events_go_on(EVENTS_OF_OURS, 2000));
	for (size_t i = 0; i < array_size(foreign); i++) {
		start_over();
		check(foreign[i].name, runs(foreign[i].order, foreign[i].n));
	}
	check("the same with the routes of the neighbor", events_go_on(EVENTS, 2000));
	start_over();
	check("the limit of a fragment goes with the domain", limit_goes_with_the_domain());
	printf("paths in one row at most: %u\n", multipath_most);
	check("no multipath in the table of the segment", !multipath_left && multipath_most == 1);
	process_stop();
	printf("end.\n");
	model_process_shutdown();
	return failed;
}
