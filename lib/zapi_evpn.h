// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The name of an EVPN instance in a message between bgpd and zebra.
 *
 * An instance is a bridge domain in an EVPN domain (L2) or the L3VNI of a
 * vrf entry (L3). A message about it carries this name, and its receiver
 * applies it to the instance of exactly this name or to none: a VNI alone
 * is given again, to another bridge domain or another tenant, while a
 * message about the one that had it is under way.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_ZAPI_EVPN_H
#define _FRR_ZAPI_EVPN_H

#include <stdbool.h>
#include <stdint.h>

#include "evpn_es_forward.h"
#include "ipaddr.h"
/* esi_t */
#include "prefix.h"
#include "evpn_df_word.h"
#include "evpn_port_step.h"
/* vni_t */
#include "vxlan.h"

#ifdef __cplusplus
extern "C" {
#endif

struct json_object;
struct stream;
struct vty;

/*
 * What identifies an instance's traffic on the wire: a kind, then the
 * value of that kind. VXLAN is the one kind that is built. The others have
 * their number, the decoder refuses them. A next hop alone can have none: its
 * tenant has no L3VNI, or nothing but the L3VNI goes into the packet.
 */
enum evpn_encap {
	EVPN_ENCAP_NONE = 0,
	EVPN_ENCAP_VXLAN = 1,
	EVPN_ENCAP_MPLS = 2,
	EVPN_ENCAP_SRV6 = 3,
};

struct evpn_wire_id {
	enum evpn_encap encap;
	/* EVPN_ENCAP_VXLAN */
	vni_t vni;
};

enum zapi_evpn_kind {
	/* a bridge domain in an EVPN domain */
	ZAPI_EVPN_L2 = 1,
	/* the L3VNI of a vrf entry */
	ZAPI_EVPN_L3 = 2,
};

/* A name of the configuration has 1 to 64 characters, with its end. */
#define ZAPI_EVPN_NAMSIZ 65

struct zapi_evpn_name {
	enum zapi_evpn_kind kind;
	char domain[ZAPI_EVPN_NAMSIZ];
	/* the vpls (L2) or the vrf entry (L3) */
	char entry[ZAPI_EVPN_NAMSIZ];
	/* L2: the vrf entry the vpls names, "" for none. L3: always "" */
	char tenant[ZAPI_EVPN_NAMSIZ];
	/*
	 * The instance's own identity and nothing else. One that belongs to
	 * a target (a downstream VNI) is a field of the message.
	 */
	struct evpn_wire_id wire;
};

/*
 * The most octets a name has in a message: the kind, three strings with
 * their lengths, the encapsulation and the VNI. The buffer of a message
 * with a name has this much beside the rest of the message.
 */
#define ZAPI_EVPN_NAME_MAX (1 + 3 * ZAPI_EVPN_NAMSIZ + 1 + 4)

/*
 * The names of a bridge domain and of an L3VNI from every part of them,
 * so that a sender cannot leave one out. A string that does not fit is a
 * defect of the caller: no name is cut, two never become one.
 */
extern void zapi_evpn_name_l2(struct zapi_evpn_name *name, const char *domain, const char *vpls,
			      const char *tenant, vni_t vni);
extern void zapi_evpn_name_l3(struct zapi_evpn_name *name, const char *domain, const char *vrf,
			      vni_t l3vni);

/* Whether both name the same instance: every part of them is equal. */
extern bool zapi_evpn_name_same(const struct zapi_evpn_name *a, const struct zapi_evpn_name *b);

/* name at the end of s. */
extern void zapi_evpn_name_encode(struct stream *s, const struct zapi_evpn_name *name);

/*
 * The name s goes on with. False if there is none, and name is not to be
 * used then: the message ends in it, a kind or an encapsulation is not one
 * that is built, a string is too long, has a NUL in it or is empty where a
 * name has to be, or an L3VNI has a tenant.
 */
extern bool zapi_evpn_name_decode(struct stream *s, struct zapi_evpn_name *name);

/*
 * What an EVPN next hop says, beside the VRF of its tenant: the identity that
 * the tenant's L3 instance has (own), and what goes into the packet where that
 * is another one, a downstream VNI (target). Each can be none, not both. A VNI
 * is never 0, and none has the VNI 0.
 */
struct zapi_evpn_hop {
	struct evpn_wire_id own;
	struct evpn_wire_id target;
};

/* The identity of vni, none for 0 */
static inline struct evpn_wire_id evpn_wire_id_vni(vni_t vni)
{
	return (struct evpn_wire_id){ .encap = vni ? EVPN_ENCAP_VXLAN : EVPN_ENCAP_NONE,
				      .vni = vni };
}

/* The order of two identities, 0 if they are the same */
extern int evpn_wire_id_cmp(const struct evpn_wire_id *a, const struct evpn_wire_id *b);

extern void zapi_evpn_hop_encode(struct stream *s, const struct zapi_evpn_hop *hop);
/* False if the message ends in it or it says what the rules above exclude */
extern bool zapi_evpn_hop_decode(struct stream *s, struct zapi_evpn_hop *hop);

/*
 * The words of an L2 instance (lib/evpn_es_forward.h), one for each segment.
 * ZEBRA_EVPN_ES_FORWARDERS_ADD has the name of the instance, how many records
 * follow in two octets, and these records. Each takes the place of the word that
 * was said of its segment. ZEBRA_EVPN_ES_FORWARDERS_DEL ends words: it has the
 * same front, and the ESIs alone.
 */
/* The octets of so many records with so many closed nodes among them. */
#define ZAPI_EVPN_ES_WORDS_MAX(words, closed)                                                     \
	((words) * (ESI_BYTES + 2) + (2 * (words) + (closed)) * (2 + IPV6_MAX_BYTELEN))
/* word: it names somebody */
extern void zapi_evpn_es_word_encode(struct stream *s, const esi_t *esi,
				     const struct evpn_es_word *word);
/*
 * word: as in evpn_es_word_make(). False: the message ends in the record, or it
 * is none that evpn_es_word_make() makes. The word says nothing then.
 */
extern bool zapi_evpn_es_word_decode(struct stream *s, esi_t *esi, struct evpn_es_word *word);

/*
 * bgpd's request for zebra's EVPN state (ZEBRA_EVPN_REPLAY): all of it, or
 * what zebra has of one instance. id is echoed in the end of the replay,
 * 0 for a request nobody waits for.
 */
struct zapi_evpn_replay {
	uint8_t scope; /* enum zapi_evpn_replay_scope */
	/* ZAPI_EVPN_REPLAY_INSTANCE */
	struct zapi_evpn_name name;
	uint32_t id;
};

/*
 * The end of a replay (ZEBRA_EVPN_REPLAY_DONE), with the scope, the name
 * and the id of the request, id 0 for a replay nobody asked for.
 */
struct zapi_evpn_replay_done {
	/* the kernel was read whole */
	bool complete;
	/* else EVPN is off, and zebra keeps the request until it goes on */
	bool ready;
	struct zapi_evpn_replay request;
};

/* The body of each message, behind its header. The decoders are false for one that is none. */
extern void zapi_evpn_replay_encode(struct stream *s, const struct zapi_evpn_replay *request);
extern bool zapi_evpn_replay_decode(struct stream *s, struct zapi_evpn_replay *request);
extern void zapi_evpn_replay_done_encode(struct stream *s,
					 const struct zapi_evpn_replay_done *done);
extern bool zapi_evpn_replay_done_decode(struct stream *s, struct zapi_evpn_replay_done *done);

/*
 * What ZEBRA_LOCAL_ES_EVI_ADD has behind the ESI and the name: the number of the
 * EVI at the segment (lib/evpn_df_word.h), its VLAN ID, 0 on a bridge without
 * VLANs, and what zebra has of an earlier session's word for it.
 */
struct zapi_evpn_es_evi {
	uint64_t number;
	uint16_t vid;
	enum evpn_df_older older;
};

extern void zapi_evpn_es_evi_encode(struct stream *s, const struct zapi_evpn_es_evi *evi);
extern bool zapi_evpn_es_evi_decode(struct stream *s, struct zapi_evpn_es_evi *evi);

/*
 * The last of ZEBRA_LOCAL_ES_EVI_DEL: zebra has seen that no frame of the EVI passes the port
 * and that nothing is left there that would let one pass. False where the EVI ends for another
 * reason, its port can be open then, and where the message ends before this.
 */
extern void zapi_evpn_es_evi_closed_encode(struct stream *s, bool closed);
extern bool zapi_evpn_es_evi_closed_decode(struct stream *s);

/* ZEBRA_EVPN_ES_ROLE: this, and count records behind it, in two octets */
struct zapi_evpn_es_roles {
	/* all zeros where there is no record */
	esi_t esi;
	/* the seconds for which zebra may keep EVPN_DF_WORD_ALONE behind the end of the session */
	uint16_t keep_sec;
	/*
	 * The count of breaks that the words were made under (lib/evpn_lease.h). One that opens
	 * a VLAN counts only beside a heartbeat with the same one.
	 */
	uint32_t breaks;
	uint16_t count;
};

#define ZAPI_EVPN_ES_ROLES_LEN (sizeof(esi_t) + 2 + 4 + 2)

/* Returns where the count is, for zapi_evpn_es_roles_count() behind the last record. */
extern size_t zapi_evpn_es_roles_encode(struct stream *s, const struct zapi_evpn_es_roles *roles);
extern void zapi_evpn_es_roles_count(struct stream *s, size_t at, uint16_t count);
extern bool zapi_evpn_es_roles_decode(struct stream *s, struct zapi_evpn_es_roles *roles);

/* A record of it: bgpd's word for an EVI of a local segment */
struct zapi_evpn_es_role {
	struct zapi_evpn_name name;
	/* evpn_df_life() of the two numbers that the word was made with */
	uint64_t number;
	enum evpn_df_word word;
	/*
	 * Of a single-active segment: bgpd counts its words for the EVI (struct evpn_ho_state),
	 * and is told by it for which one the EVI was seen closed. 0: it does not count
	 */
	uint32_t count;
};

/* The most octets a record has. */
#define ZAPI_EVPN_ES_ROLE_MAX (ZAPI_EVPN_NAME_MAX + 8 + 1 + 4)

extern void zapi_evpn_es_role_encode(struct stream *s, const struct zapi_evpn_es_role *role);
extern bool zapi_evpn_es_role_decode(struct stream *s, struct zapi_evpn_es_role *role);

/* A record of ZEBRA_EVPN_ES_CLOSED: number and count of the word that the EVI was closed by. */
struct zapi_evpn_es_closed {
	struct zapi_evpn_name name;
	uint64_t number;
	uint32_t count;
};

/* The most octets a record has. */
#define ZAPI_EVPN_ES_CLOSED_MAX (ZAPI_EVPN_NAME_MAX + 8 + 4)

extern void zapi_evpn_es_closed_encode(struct stream *s, const struct zapi_evpn_es_closed *closed);
extern bool zapi_evpn_es_closed_decode(struct stream *s, struct zapi_evpn_es_closed *closed);

/*
 * Where an address is that zebra answers about: the bridge domain whose SVI its
 * connected route leaves by, or a MAC-VLAN above that. Unknown: zebra has not
 * looked at its bridge domains since it started, another answer follows.
 */
enum zapi_nht_place_kind {
	ZAPI_NHT_PLACE_NONE = 0,
	ZAPI_NHT_PLACE_BD = 1,
	ZAPI_NHT_PLACE_UNKNOWN = 2,
};

struct zapi_nht_place {
	enum zapi_nht_place_kind kind;
	/* ZAPI_NHT_PLACE_BD: its name, of the kind ZAPI_EVPN_L2 */
	struct zapi_evpn_name bd;
};

/* The most octets a place has in a message */
#define ZAPI_NHT_PLACE_MAX (1 + ZAPI_EVPN_NAME_MAX)

extern bool zapi_nht_place_same(const struct zapi_nht_place *a, const struct zapi_nht_place *b);
extern void zapi_nht_place_encode(struct stream *s, const struct zapi_nht_place *place);
/* False if the message ends in it, or it is of no such kind or names no bridge domain */
extern bool zapi_nht_place_decode(struct stream *s, struct zapi_nht_place *place);
/* "place" in json, a line of vty without one. Nothing for an address in no bridge domain. */
extern void zapi_nht_place_show(struct vty *vty, struct json_object *json,
				const struct zapi_nht_place *place);

/*
 * The SVI of a bridge domain that is up, as zebra judges it: the first that
 * applies. zebra alone judges, a client shows it and derives nothing of its own.
 */
enum zapi_evpn_svi {
	/* the bridge domain names no vrf: it is layer 2 only */
	ZAPI_EVPN_SVI_NO_TENANT = 0,
	/* it has no SVI, or one that is down */
	ZAPI_EVPN_SVI_NONE,
	/* the VRF of its tenant is not there */
	ZAPI_EVPN_SVI_NO_VRF,
	/* the SVI is not in the VRF of its tenant */
	ZAPI_EVPN_SVI_OUTSIDE,
	/* the SVI is in it */
	ZAPI_EVPN_SVI_ROUTED,
};
#define ZAPI_EVPN_SVIS (ZAPI_EVPN_SVI_ROUTED + 1)

/* as the shows of zebra and of bgpd have it */
extern const char *zapi_evpn_svi_text(enum zapi_evpn_svi svi);

/* What a VNI_ADD says of the bridge domain beside its name */
struct zapi_evpn_l2_said {
	/* the local address of the VXLAN device, IPADDR_NONE: it has none */
	struct ipaddr source;
	/* the multicast group of the VNI, 0.0.0.0: none */
	struct in_addr group;
	/*
	 * the Linux VRF of the tenant as zebra has it applied, "" for a bridge domain
	 * without a tenant: a commit reaches zebra and bgpd one behind the other
	 */
	char linux_vrf[ZAPI_EVPN_NAMSIZ];
	enum zapi_evpn_svi svi;
	/* the router MAC written on the endpoint that has the address source, zero: none */
	struct ethaddr router_mac;
};

/* The most octets it has in a message */
#define ZAPI_EVPN_L2_SAID_MAX                                                                     \
	(2 + IPV6_MAX_BYTELEN + IPV4_MAX_BYTELEN + ZAPI_EVPN_NAMSIZ + 1 + ETH_ALEN)

extern bool zapi_evpn_l2_said_same(const struct zapi_evpn_l2_said *a,
				   const struct zapi_evpn_l2_said *b);
extern void zapi_evpn_l2_said_encode(struct stream *s, const struct zapi_evpn_l2_said *said);
/*
 * What s says of the bridge domain name. False: the message ends in it, a value is of
 * no such kind, or it does not fit the name, which has a tenant or none.
 */
extern bool zapi_evpn_l2_said_decode(struct stream *s, const struct zapi_evpn_name *name,
				     struct zapi_evpn_l2_said *said);

/*
 * What an L3VNI_ADD says of the instance beside its name: what the devices of the
 * kernel have, and apart from it the router MAC that is written on its endpoint. The
 * VRF is in the header of the message.
 */
struct zapi_evpn_l3_said {
	/* the local address of the VXLAN device, IPADDR_NONE: it has none */
	struct ipaddr source;
	/* the MAC of the SVI, this node's own */
	struct ethaddr own;
	/* the MAC of the MAC-VLAN on the SVI, which other nodes can have too */
	bool has_shared;
	struct ethaddr shared;
	/* as a bridge domain's */
	struct ethaddr router_mac;
};

/* The most octets it has in a message */
#define ZAPI_EVPN_L3_SAID_MAX (2 + IPV6_MAX_BYTELEN + ETH_ALEN + 1 + ETH_ALEN + ETH_ALEN)

extern bool zapi_evpn_l3_said_same(const struct zapi_evpn_l3_said *a,
				   const struct zapi_evpn_l3_said *b);
extern void zapi_evpn_l3_said_encode(struct stream *s, const struct zapi_evpn_l3_said *said);
/* False if the message ends in it, or an address is of no such type. It says nothing then. */
extern bool zapi_evpn_l3_said_decode(struct stream *s, struct zapi_evpn_l3_said *said);

/* The router MAC the devices give a route with the address that nodes can share */
static inline const struct ethaddr *zapi_evpn_l3_said_rmac(const struct zapi_evpn_l3_said *said)
{
	return said->has_shared ? &said->shared : &said->own;
}

/* The port of a segment of this node, as ZEBRA_LOCAL_ES_ADD says it */
enum zapi_evpn_es_link {
	ZAPI_EVPN_ES_DOWN = 0,
	/* hosts are reached by it */
	ZAPI_EVPN_ES_UP = 1,
	/*
	 * It has its link, and the host takes no frame from it yet: LACP has not agreed. The
	 * host can send by it before zebra hears that.
	 */
	ZAPI_EVPN_ES_WAITS = 2,
};

/* What ZEBRA_EVPN_ES_PORT has behind the ESI. */
struct zapi_evpn_es_port {
	/*
	 * The last number of zebra that bgpd has read of the segment, be it the
	 * segment's own or one of an EVI: ZEBRA_LOCAL_ES_ADD, ZEBRA_LOCAL_ES_EVI_ADD
	 * and ZEBRA_LOCAL_ES_EVI_DEL end with it.
	 */
	uint64_t newest;
	enum evpn_port_word word;
	/* this node's ES route is selected: it is one of the nodes of the segment */
	bool member;
	/*
	 * Of a port-active segment: another node does not say port mode, so the nodes share
	 * the VLANs of the port
	 */
	bool shared;
};

extern void zapi_evpn_es_port_encode(struct stream *s, const struct zapi_evpn_es_port *port);
extern bool zapi_evpn_es_port_decode(struct stream *s, struct zapi_evpn_es_port *port);

/* ZEBRA_EVPN_FIRST_ROUTES */
enum zapi_evpn_first_routes {
	ZAPI_EVPN_FIRST_ROUTES_AWAITED,
	/* and at least one of the neighbors can be reached */
	ZAPI_EVPN_FIRST_ROUTES_IN,
	/* no EVPN domain runs, or it has no neighbor to hear anything from */
	ZAPI_EVPN_FIRST_ROUTES_NO_NEIGHBOR,
};

extern void zapi_evpn_first_routes_encode(struct stream *s, enum zapi_evpn_first_routes word);
extern bool zapi_evpn_first_routes_decode(struct stream *s, enum zapi_evpn_first_routes *word);
extern const char *zapi_evpn_first_routes_text(enum zapi_evpn_first_routes word);

/* The octets of ZEBRA_EVPN_ES_LEASE: the count of breaks in four, the end time in eight. */
#define ZAPI_EVPN_ES_LEASE_LEN 12

/* sign: that of lib/evpn_lease.h */
extern void zapi_evpn_es_lease_encode(struct stream *s, uint64_t sign);
extern bool zapi_evpn_es_lease_decode(struct stream *s, uint64_t *sign);

/* The longest text of zapi_evpn_name_str(), with its end. */
#define ZAPI_EVPN_NAME_STRLEN (3 * ZAPI_EVPN_NAMSIZ + 64)

/* name for a log line, in buf, which is returned. */
extern const char *zapi_evpn_name_str(const struct zapi_evpn_name *name, char *buf, size_t size);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_ZAPI_EVPN_H */
