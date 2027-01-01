// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The name of an EVPN instance in a message, see zapi_evpn.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "evpn_lease.h"
#include "stream.h"
#include "vlan.h"
#include "json.h"
#include "vty.h"
#include "zapi_evpn.h"
#include "zclient.h"

static void name_part_set(char *part, const char *value)
{
	size_t len = strlcpy(part, value, ZAPI_EVPN_NAMSIZ);

	assert(len < ZAPI_EVPN_NAMSIZ);
}

static void name_set(struct zapi_evpn_name *name, enum zapi_evpn_kind kind, const char *domain,
		     const char *entry, const char *tenant, vni_t vni)
{
	memset(name, 0, sizeof(*name));
	name->kind = kind;
	name_part_set(name->domain, domain);
	name_part_set(name->entry, entry);
	name_part_set(name->tenant, tenant);
	name->wire.encap = EVPN_ENCAP_VXLAN;
	name->wire.vni = vni;
}

void zapi_evpn_name_l2(struct zapi_evpn_name *name, const char *domain, const char *vpls,
		       const char *tenant, vni_t vni)
{
	name_set(name, ZAPI_EVPN_L2, domain, vpls, tenant, vni);
}

void zapi_evpn_name_l3(struct zapi_evpn_name *name, const char *domain, const char *vrf,
		       vni_t l3vni)
{
	name_set(name, ZAPI_EVPN_L3, domain, vrf, "", l3vni);
}

bool zapi_evpn_name_same(const struct zapi_evpn_name *a, const struct zapi_evpn_name *b)
{
	return a->kind == b->kind && a->wire.encap == b->wire.encap &&
	       a->wire.vni == b->wire.vni && !strcmp(a->domain, b->domain) &&
	       !strcmp(a->entry, b->entry) && !strcmp(a->tenant, b->tenant);
}

static void name_part_encode(struct stream *s, const char *part)
{
	size_t len = strnlen(part, ZAPI_EVPN_NAMSIZ);

	assert(len < ZAPI_EVPN_NAMSIZ);
	stream_putc(s, len);
	stream_put(s, part, len);
}

void zapi_evpn_name_encode(struct stream *s, const struct zapi_evpn_name *name)
{
	stream_putc(s, name->kind);
	name_part_encode(s, name->domain);
	name_part_encode(s, name->entry);
	name_part_encode(s, name->tenant);
	stream_putc(s, name->wire.encap);
	stream_putl(s, name->wire.vni);
}

static bool name_part_decode(struct stream *s, char *part)
{
	uint8_t len;

	if (!stream_getc2(s, &len) || len >= ZAPI_EVPN_NAMSIZ || !stream_get2(part, s, len))
		return false;
	part[len] = '\0';
	return strlen(part) == len;
}

bool zapi_evpn_name_decode(struct stream *s, struct zapi_evpn_name *name)
{
	uint8_t kind, encap;

	memset(name, 0, sizeof(*name));
	if (!stream_getc2(s, &kind) || (kind != ZAPI_EVPN_L2 && kind != ZAPI_EVPN_L3))
		return false;
	name->kind = kind;
	if (!name_part_decode(s, name->domain) || !name_part_decode(s, name->entry) ||
	    !name_part_decode(s, name->tenant))
		return false;
	if (!name->domain[0] || !name->entry[0] || (kind == ZAPI_EVPN_L3 && name->tenant[0]))
		return false;
	/* the value of another encapsulation has a form this decoder does not know */
	if (!stream_getc2(s, &encap) || encap != EVPN_ENCAP_VXLAN)
		return false;
	name->wire.encap = encap;
	return stream_getl2(s, &name->wire.vni);
}

int evpn_wire_id_cmp(const struct evpn_wire_id *a, const struct evpn_wire_id *b)
{
	int ret = numcmp(a->encap, b->encap);

	return ret ? ret : numcmp(a->vni, b->vni);
}

#define ES_WORD_HAS_FIRST  (1 << 0)
#define ES_WORD_HAS_SECOND (1 << 1)
#define ES_WORD_REST	   (1 << 2)
#define ES_WORD_FLAGS	   (ES_WORD_HAS_FIRST | ES_WORD_HAS_SECOND | ES_WORD_REST)

void zapi_evpn_es_word_encode(struct stream *s, const esi_t *esi, const struct evpn_es_word *word)
{
	bool first = !IS_IPADDR_NONE(&word->first), second = !IS_IPADDR_NONE(&word->second);

	stream_put(s, esi, sizeof(*esi));
	stream_putc(s, (first ? ES_WORD_HAS_FIRST : 0) | (second ? ES_WORD_HAS_SECOND : 0) |
			       (word->rest ? ES_WORD_REST : 0));
	if (first)
		stream_put_ipaddr(s, &word->first);
	if (second)
		stream_put_ipaddr(s, &word->second);
	stream_putc(s, word->closed_count);
	for (unsigned int i = 0; i < word->closed_count; i++)
		stream_put_ipaddr(s, &word->closed[i]);
}

bool zapi_evpn_es_word_decode(struct stream *s, esi_t *esi, struct evpn_es_word *word)
{
	struct ipaddr closed[EVPN_ES_CLOSED_MAX];
	struct evpn_es_word said = { .closed = closed };
	uint8_t flags;

	evpn_es_word_clear(word);
	if (!stream_get2(esi, s, sizeof(*esi)) || !stream_getc2(s, &flags) ||
	    CHECK_FLAG(flags, ~ES_WORD_FLAGS) ||
	    !CHECK_FLAG(flags, ES_WORD_HAS_FIRST | ES_WORD_HAS_SECOND))
		return false;
	if (CHECK_FLAG(flags, ES_WORD_HAS_FIRST) && !stream_get_ipaddr(s, &said.first))
		return false;
	if (CHECK_FLAG(flags, ES_WORD_HAS_SECOND) && !stream_get_ipaddr(s, &said.second))
		return false;
	said.rest = CHECK_FLAG(flags, ES_WORD_REST);
	if (!stream_getc2(s, &said.closed_count) ||
	    (said.closed_count && CHECK_FLAG(flags, ES_WORD_HAS_FIRST)))
		return false;
	for (unsigned int i = 0; i < said.closed_count; i++)
		if (!stream_get_ipaddr(s, &closed[i]))
			return false;
	evpn_es_word_copy(word, &said);
	return true;
}

static void hop_id_encode(struct stream *s, const struct evpn_wire_id *id)
{
	stream_putc(s, id->encap);
	stream_putl(s, id->vni);
}

static bool hop_id_decode(struct stream *s, struct evpn_wire_id *id)
{
	uint8_t encap;

	if (!stream_getc2(s, &encap) || !stream_getl2(s, &id->vni))
		return false;
	id->encap = encap;
	/* the value of another encapsulation has a form this decoder does not know */
	return encap == EVPN_ENCAP_NONE ? id->vni == 0 : encap == EVPN_ENCAP_VXLAN && id->vni != 0;
}

void zapi_evpn_hop_encode(struct stream *s, const struct zapi_evpn_hop *hop)
{
	hop_id_encode(s, &hop->own);
	hop_id_encode(s, &hop->target);
}

bool zapi_evpn_hop_decode(struct stream *s, struct zapi_evpn_hop *hop)
{
	memset(hop, 0, sizeof(*hop));
	return hop_id_decode(s, &hop->own) && hop_id_decode(s, &hop->target) &&
	       (hop->own.encap != EVPN_ENCAP_NONE || hop->target.encap != EVPN_ENCAP_NONE);
}

void zapi_evpn_replay_encode(struct stream *s, const struct zapi_evpn_replay *request)
{
	stream_putc(s, request->scope);
	if (request->scope == ZAPI_EVPN_REPLAY_INSTANCE)
		zapi_evpn_name_encode(s, &request->name);
	stream_putl(s, request->id);
}

bool zapi_evpn_replay_decode(struct stream *s, struct zapi_evpn_replay *request)
{
	memset(request, 0, sizeof(*request));
	if (!stream_getc2(s, &request->scope))
		return false;
	switch (request->scope) {
	case ZAPI_EVPN_REPLAY_ALL:
		break;
	case ZAPI_EVPN_REPLAY_INSTANCE:
		if (!zapi_evpn_name_decode(s, &request->name))
			return false;
		break;
	default:
		return false;
	}
	return stream_getl2(s, &request->id);
}

void zapi_evpn_replay_done_encode(struct stream *s, const struct zapi_evpn_replay_done *done)
{
	stream_putc(s, done->complete);
	stream_putc(s, done->ready);
	zapi_evpn_replay_encode(s, &done->request);
}

bool zapi_evpn_replay_done_decode(struct stream *s, struct zapi_evpn_replay_done *done)
{
	uint8_t complete, ready;

	memset(done, 0, sizeof(*done));
	if (!stream_getc2(s, &complete) || !stream_getc2(s, &ready))
		return false;
	done->complete = complete;
	done->ready = ready;
	return zapi_evpn_replay_decode(s, &done->request);
}

void zapi_evpn_es_evi_encode(struct stream *s, const struct zapi_evpn_es_evi *evi)
{
	stream_putq(s, evi->number);
	stream_putw(s, evi->vid);
	stream_putc(s, evi->older);
}

bool zapi_evpn_es_evi_decode(struct stream *s, struct zapi_evpn_es_evi *evi)
{
	uint8_t older;

	memset(evi, 0, sizeof(*evi));
	if (!stream_getq2(s, &evi->number) || !stream_getw2(s, &evi->vid) ||
	    !stream_getc2(s, &older))
		return false;
	evi->older = older;
	return evi->number && evi->vid < VLANID_MAX && older <= EVPN_DF_OLDER_KEPT;
}

void zapi_evpn_es_evi_closed_encode(struct stream *s, bool closed)
{
	stream_putc(s, closed);
}

bool zapi_evpn_es_evi_closed_decode(struct stream *s)
{
	uint8_t closed;

	return stream_getc2(s, &closed) && closed == 1;
}

size_t zapi_evpn_es_roles_encode(struct stream *s, const struct zapi_evpn_es_roles *roles)
{
	size_t at;

	stream_put(s, &roles->esi, sizeof(roles->esi));
	stream_putw(s, roles->keep_sec);
	stream_putl(s, roles->breaks);
	at = stream_get_endp(s);
	stream_putw(s, roles->count);
	return at;
}

void zapi_evpn_es_roles_count(struct stream *s, size_t at, uint16_t count)
{
	stream_putw_at(s, at, count);
}

bool zapi_evpn_es_roles_decode(struct stream *s, struct zapi_evpn_es_roles *roles)
{
	memset(roles, 0, sizeof(*roles));
	return stream_get2(&roles->esi, s, sizeof(roles->esi)) &&
	       stream_getw2(s, &roles->keep_sec) && stream_getl2(s, &roles->breaks) &&
	       stream_getw2(s, &roles->count);
}

void zapi_evpn_es_role_encode(struct stream *s, const struct zapi_evpn_es_role *role)
{
	zapi_evpn_name_encode(s, &role->name);
	stream_putq(s, role->number);
	stream_putc(s, role->word);
	stream_putl(s, role->count);
}

bool zapi_evpn_es_role_decode(struct stream *s, struct zapi_evpn_es_role *role)
{
	uint8_t word;

	memset(role, 0, sizeof(*role));
	if (!zapi_evpn_name_decode(s, &role->name) || role->name.kind != ZAPI_EVPN_L2 ||
	    !stream_getq2(s, &role->number) || !stream_getc2(s, &word) ||
	    !stream_getl2(s, &role->count))
		return false;
	if (!role->number || word > EVPN_DF_WORD_OPEN)
		return false;
	role->word = word;
	return true;
}

void zapi_evpn_es_closed_encode(struct stream *s, const struct zapi_evpn_es_closed *closed)
{
	zapi_evpn_name_encode(s, &closed->name);
	stream_putq(s, closed->number);
	stream_putl(s, closed->count);
}

bool zapi_evpn_es_closed_decode(struct stream *s, struct zapi_evpn_es_closed *closed)
{
	memset(closed, 0, sizeof(*closed));
	return zapi_evpn_name_decode(s, &closed->name) && closed->name.kind == ZAPI_EVPN_L2 &&
	       stream_getq2(s, &closed->number) && stream_getl2(s, &closed->count) &&
	       closed->number && closed->count;
}

bool zapi_nht_place_same(const struct zapi_nht_place *a, const struct zapi_nht_place *b)
{
	return a->kind == b->kind &&
	       (a->kind != ZAPI_NHT_PLACE_BD || zapi_evpn_name_same(&a->bd, &b->bd));
}

void zapi_nht_place_encode(struct stream *s, const struct zapi_nht_place *place)
{
	stream_putc(s, place->kind);
	if (place->kind == ZAPI_NHT_PLACE_BD)
		zapi_evpn_name_encode(s, &place->bd);
}

bool zapi_nht_place_decode(struct stream *s, struct zapi_nht_place *place)
{
	uint8_t kind;

	memset(place, 0, sizeof(*place));
	if (!stream_getc2(s, &kind) || kind > ZAPI_NHT_PLACE_UNKNOWN)
		return false;
	place->kind = kind;
	return kind != ZAPI_NHT_PLACE_BD ||
	       (zapi_evpn_name_decode(s, &place->bd) && place->bd.kind == ZAPI_EVPN_L2);
}

void zapi_nht_place_show(struct vty *vty, struct json_object *json,
			 const struct zapi_nht_place *place)
{
	char name[ZAPI_EVPN_NAME_STRLEN];
	struct json_object *json_place;

	if (place->kind == ZAPI_NHT_PLACE_NONE)
		return;
	if (!json) {
		vty_out(vty, "  In bridge domain: %s\n",
			place->kind == ZAPI_NHT_PLACE_BD
				? zapi_evpn_name_str(&place->bd, name, sizeof(name))
				: "not known yet");
		return;
	}
	json_place = json_object_new_object();
	if (place->kind == ZAPI_NHT_PLACE_BD) {
		json_object_string_add(json_place, "bridgeDomain", place->bd.entry);
		json_object_string_add(json_place, "domain", place->bd.domain);
		if (place->bd.tenant[0])
			json_object_string_add(json_place, "vrf", place->bd.tenant);
		json_object_int_add(json_place, "vni", place->bd.wire.vni);
	} else {
		json_object_boolean_true_add(json_place, "unknown");
	}
	json_object_object_add(json, "place", json_place);
}

/* The address of a VXLAN device, which can have none: stream_put_ipaddr() has no such value */
static void source_encode(struct stream *s, const struct ipaddr *source)
{
	if (IS_IPADDR_NONE(source))
		stream_putw(s, IPADDR_NONE);
	else
		stream_put_ipaddr(s, source);
}

static bool source_decode(struct stream *s, struct ipaddr *source)
{
	uint16_t type;

	memset(source, 0, sizeof(*source));
	if (!stream_getw2(s, &type))
		return false;
	source->ipa_type = type;
	switch (type) {
	case IPADDR_NONE:
		return true;
	case IPADDR_V4:
		return stream_get2(&source->ipaddr_v4, s, IPV4_MAX_BYTELEN);
	case IPADDR_V6:
		return stream_get2(&source->ipaddr_v6, s, IPV6_MAX_BYTELEN);
	default:
		return false;
	}
}

const char *zapi_evpn_svi_text(enum zapi_evpn_svi svi)
{
	switch (svi) {
	case ZAPI_EVPN_SVI_NO_TENANT:
		return "layer 2 only";
	case ZAPI_EVPN_SVI_NONE:
		return "none";
	case ZAPI_EVPN_SVI_NO_VRF:
		return "tenant VRF missing";
	case ZAPI_EVPN_SVI_OUTSIDE:
		return "outside of the tenant VRF";
	case ZAPI_EVPN_SVI_ROUTED:
		return "routed";
	}
	return "unknown";
}

bool zapi_evpn_l2_said_same(const struct zapi_evpn_l2_said *a, const struct zapi_evpn_l2_said *b)
{
	return ipaddr_is_same(&a->source, &b->source) && a->group.s_addr == b->group.s_addr &&
	       !strcmp(a->linux_vrf, b->linux_vrf) && a->svi == b->svi &&
	       !memcmp(&a->router_mac, &b->router_mac, ETH_ALEN);
}

/* The router MAC of an endpoint: zero for none, never one of a group */
static bool router_mac_decode(struct stream *s, struct ethaddr *mac)
{
	return stream_get2(mac, s, ETH_ALEN) && !is_mcast_mac(mac);
}

void zapi_evpn_l2_said_encode(struct stream *s, const struct zapi_evpn_l2_said *said)
{
	source_encode(s, &said->source);
	stream_put_in_addr(s, &said->group);
	name_part_encode(s, said->linux_vrf);
	stream_putc(s, said->svi);
	stream_put(s, &said->router_mac, ETH_ALEN);
}

bool zapi_evpn_l2_said_decode(struct stream *s, const struct zapi_evpn_name *name,
			      struct zapi_evpn_l2_said *said)
{
	struct zapi_evpn_l2_said read = {};
	uint8_t svi;

	memset(said, 0, sizeof(*said));
	if (!source_decode(s, &read.source) || !stream_get2(&read.group, s, IPV4_MAX_BYTELEN) ||
	    !name_part_decode(s, read.linux_vrf) || !stream_getc2(s, &svi) ||
	    svi >= ZAPI_EVPN_SVIS || !router_mac_decode(s, &read.router_mac))
		return false;
	if (!read.linux_vrf[0] != !name->tenant[0] ||
	    (svi == ZAPI_EVPN_SVI_NO_TENANT) != !name->tenant[0])
		return false;
	read.svi = svi;
	*said = read;
	return true;
}

bool zapi_evpn_l3_said_same(const struct zapi_evpn_l3_said *a, const struct zapi_evpn_l3_said *b)
{
	return ipaddr_is_same(&a->source, &b->source) && !memcmp(&a->own, &b->own, ETH_ALEN) &&
	       a->has_shared == b->has_shared &&
	       (!a->has_shared || !memcmp(&a->shared, &b->shared, ETH_ALEN)) &&
	       !memcmp(&a->router_mac, &b->router_mac, ETH_ALEN);
}

void zapi_evpn_l3_said_encode(struct stream *s, const struct zapi_evpn_l3_said *said)
{
	source_encode(s, &said->source);
	stream_put(s, &said->own, ETH_ALEN);
	stream_putc(s, said->has_shared);
	if (said->has_shared)
		stream_put(s, &said->shared, ETH_ALEN);
	stream_put(s, &said->router_mac, ETH_ALEN);
}

bool zapi_evpn_l3_said_decode(struct stream *s, struct zapi_evpn_l3_said *said)
{
	struct zapi_evpn_l3_said read = {};
	uint8_t shared;

	memset(said, 0, sizeof(*said));
	if (!source_decode(s, &read.source) || !stream_get2(&read.own, s, ETH_ALEN) ||
	    !stream_getc2(s, &shared) || shared > 1 ||
	    (shared && !stream_get2(&read.shared, s, ETH_ALEN)) ||
	    !router_mac_decode(s, &read.router_mac))
		return false;
	read.has_shared = shared;
	*said = read;
	return true;
}

void zapi_evpn_es_port_encode(struct stream *s, const struct zapi_evpn_es_port *port)
{
	stream_putq(s, port->newest);
	stream_putc(s, port->word);
	stream_putc(s, port->member);
	stream_putc(s, port->shared);
}

bool zapi_evpn_es_port_decode(struct stream *s, struct zapi_evpn_es_port *port)
{
	uint8_t word, member, shared;

	memset(port, 0, sizeof(*port));
	if (!stream_getq2(s, &port->newest) || !stream_getc2(s, &word) ||
	    !stream_getc2(s, &member) || !stream_getc2(s, &shared))
		return false;
	port->word = word;
	port->member = member;
	port->shared = shared;
	return port->newest && word <= EVPN_PORT_FREE && member <= 1 && shared <= 1;
}

void zapi_evpn_first_routes_encode(struct stream *s, enum zapi_evpn_first_routes word)
{
	stream_putc(s, word);
}

bool zapi_evpn_first_routes_decode(struct stream *s, enum zapi_evpn_first_routes *word)
{
	uint8_t octet;

	if (!stream_getc2(s, &octet) || octet > ZAPI_EVPN_FIRST_ROUTES_NO_NEIGHBOR)
		return false;
	*word = octet;
	return true;
}

void zapi_evpn_es_lease_encode(struct stream *s, uint64_t sign)
{
	stream_putl(s, evpn_lease_sign_breaks(sign));
	stream_putq(s, evpn_lease_sign_until(sign));
}

bool zapi_evpn_es_lease_decode(struct stream *s, uint64_t *sign)
{
	uint32_t breaks;
	uint64_t until;

	if (!stream_getl2(s, &breaks) || !stream_getq2(s, &until) || breaks > EVPN_LEASE_BREAKS ||
	    until > EVPN_LEASE_FOREVER)
		return false;
	*sign = evpn_lease_sign_of(breaks, until);
	return true;
}

const char *zapi_evpn_first_routes_text(enum zapi_evpn_first_routes word)
{
	switch (word) {
	case ZAPI_EVPN_FIRST_ROUTES_AWAITED:
		return "awaited";
	case ZAPI_EVPN_FIRST_ROUTES_IN:
		return "in";
	case ZAPI_EVPN_FIRST_ROUTES_NO_NEIGHBOR:
		return "no-neighbor";
	}
	return "unknown";
}

const char *zapi_evpn_name_str(const struct zapi_evpn_name *name, char *buf, size_t size)
{
	if (name->kind == ZAPI_EVPN_L3)
		snprintfrr(buf, size, "vrf %s L3VNI %u (domain %s)", name->entry, name->wire.vni,
			   name->domain);
	else
		snprintfrr(buf, size, "vpls %s VNI %u (domain %s, %s%s)", name->entry,
			   name->wire.vni, name->domain, name->tenant[0] ? "vrf " : "no vrf",
			   name->tenant);
	return buf;
}
