// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What zebra keeps for its clients: one row for each kind of it, who said a
 * piece of it, and what goes when a session ends.
 *
 * Copyright (c) 2027 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_CLIENT_KIND_H
#define _ZEBRA_CLIENT_KIND_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "zebra/zebra_gr_record.h"

#ifdef __cplusplus
extern "C" {
#endif

struct zserv;

/* Whose record of a VRF keeps a kind of state when the session ends that said it. */
enum zebra_gr_keeper {
	GR_KEPT_BY_NOBODY,
	/* that of the VRF it is in, wherever bgpd imported it from */
	GR_KEPT_BY_ITS_VRF,
	/* that of the EVPN VRF, which only bgpd has */
	GR_KEPT_BY_EVPN_VRF,
};

/* no family of a restart ends the kind, or these do */
#define GR_ENDED_BY_NONE    0
#define GR_ENDED_BY_UNICAST (1 << ZEBRA_GR_IPV4 | 1 << ZEBRA_GR_IPV6)
#define GR_ENDED_BY_EVPN    (1 << ZEBRA_GR_EVPN)
/* the end of the restart in the VRF, for all families */
#define GR_ENDED_BY_WHOLE (1 << ZEBRA_GR_WHOLE)

/*
 * The kinds, in the order in which they go at the end of a session:
 *
 *	KIND(id, name, keeper, ended_by)
 *
 * keeper: whose record lets it outlive the session, GR_KEPT_BY_ without the prefix.
 * ended_by: the families that end what was kept, once the client is complete in them
 * or the stale time is over, GR_ENDED_BY_ without the prefix.
 *
 * Each needs its zebra_client_end_ID(), which removes what the end takes. zebra
 * does not link without it, and nothing can be marked with a session
 * (zserv_sayer()) whose kind has no row here.
 */
#define ZEBRA_CLIENT_KINDS(KIND)                                                                  \
	KIND(evpn_state, "EVPN state", EVPN_VRF, EVPN)                                            \
	KIND(evpn_lease, "the lease of open EVPN ports", NOBODY, NONE)                            \
	KIND(nexthop_questions, "questions about next hops", NOBODY, NONE)                        \
	KIND(vrrp_sets, "VRRP sets", NOBODY, NONE)                                                \
	KIND(opaque_registrations, "opaque registrations", NOBODY, NONE)                          \
	KIND(sr_policies, "SR policies", NOBODY, NONE)                                            \
	/* a graceful restart keeps routes, no label */                                           \
	KIND(mpls_entries, "MPLS entries", NOBODY, NONE)                                          \
	KIND(vrf_labels, "labels of VRFs", NOBODY, NONE)                                          \
	KIND(pbr_rules, "PBR rules", NOBODY, NONE)                                                \
	KIND(pbr_iptables, "PBR iptable rules", NOBODY, NONE)                                     \
	KIND(pbr_set_entries, "PBR set entries", NOBODY, NONE)                                    \
	KIND(pbr_sets, "PBR sets", NOBODY, NONE)                                                  \
	KIND(tc_filters, "tc filters", NOBODY, NONE)                                              \
	KIND(tc_classes, "tc classes", NOBODY, NONE)                                              \
	KIND(tc_qdiscs, "tc qdiscs", NOBODY, NONE)                                                \
	KIND(pseudowires, "pseudowires", NOBODY, NONE)                                            \
	KIND(fec_labels, "labels asked for a prefix", NOBODY, NONE)                               \
	/* behind all that forwards with them */                                                  \
	KIND(label_ranges, "label ranges", NOBODY, NONE)                                          \
	KIND(table_ranges, "table ranges", NOBODY, NONE)                                          \
	KIND(srv6_sids, "SRv6 SIDs", NOBODY, NONE)                                                \
	KIND(srv6_locator_chunks, "SRv6 locator chunks", NOBODY, NONE)                            \
	KIND(bfd_requests, "BFD requests", NOBODY, NONE)                                          \
	/* they belong to none of the client's families */                                        \
	KIND(router_advertisements, "router advertisements", ITS_VRF, WHOLE)                      \
	KIND(protodown, "ports held down", NOBODY, NONE)                                          \
	KIND(unicast_routes, "unicast routes", ITS_VRF, UNICAST)                                  \
	/* no client says that they are complete */                                               \
	KIND(other_routes, "routes of another SAFI", NOBODY, NONE)                                \
	/* a route that is kept holds the group it is on */                                       \
	KIND(nexthop_groups, "next-hop groups", NOBODY, NONE)

enum zebra_client_kind_id {
#define ZEBRA_CLIENT_KIND_ID(id, ...) ZEBRA_KIND_##id,
	ZEBRA_CLIENT_KINDS(ZEBRA_CLIENT_KIND_ID)
#undef ZEBRA_CLIENT_KIND_ID
		ZEBRA_NKINDS,
};

/* Who said a piece of state: a daemon, by the session with that number. */
struct zebra_sayer {
	/* 0: nobody, it is zebra's own */
	uint32_t number;
	uint16_t instance;
	uint8_t proto;
	/* enum zebra_client_kind_id, what it is a piece of */
	uint8_t kind;
};

/* The end of a session of a daemon, for one kind. */
struct zebra_client_end {
	uint8_t proto;
	uint16_t instance;
	/* the sessions whose words go */
	struct zebra_gr_sessions said;
	enum zebra_client_kind_id kind;
};

/*
 * What the dataplane was asked last for an object that a client wants, and what became
 * of it. The answer is the object's: it goes to who wants the object by then.
 */
struct zebra_asked {
	/* the numbers of the first and the last request to have it, which the answers bring back */
	uint64_t first, request;
	/* the last one has no answer yet */
	bool waits;
	/* the dataplane has the object, as it was asked for at some time */
	bool installed;
};

enum zebra_asked_next {
	/* the dataplane is to be asked */
	ZEBRA_ASK,
	/* the answer that comes is the one to this word too */
	ZEBRA_ASK_WAITS,
	/* there is nothing to ask, the client is answered at once */
	ZEBRA_ASK_INSTALLED,
};

/* A client says that it wants the object, as somebody may have said before. */
extern enum zebra_asked_next zebra_asked_again(const struct zebra_asked *asked);

/* The dataplane is asked for the object by the request of this number. */
extern void zebra_asked_by(struct zebra_asked *asked, uint64_t request);

/*
 * The answer to a request to have the object came. False: it is not the one to the last
 * request, which is still to come, or it is about an object that was there before.
 */
extern bool zebra_asked_answered(struct zebra_asked *asked, uint64_t request, bool done);

struct zebra_client_kind {
	const char *name;
	enum zebra_gr_keeper keeper;
	/* a bit for each family, none for what nobody keeps */
	uint8_t ended_by;
	/*
	 * Removes what the end takes and no record of client keeps, and returns how
	 * many pieces that were. client is the session that ends.
	 */
	unsigned long (*remove)(struct zserv *client, const struct zebra_client_end *end);
};

#define ZEBRA_CLIENT_KIND_END(id, ...)                                                            \
	extern unsigned long zebra_client_end_##id(struct zserv *client,                          \
						   const struct zebra_client_end *end);
ZEBRA_CLIENT_KINDS(ZEBRA_CLIENT_KIND_END)
#undef ZEBRA_CLIENT_KIND_END

/*
 * Whether a piece of state goes with the end. What another daemon said does not,
 * nor another instance of the same one, nor what a later session said or said again.
 */
extern bool zebra_client_end_takes(const struct zebra_client_end *end,
				   const struct zebra_sayer *by);

/* Whether both are of one daemon, in the same life of it or in another one. */
extern bool zebra_sayer_same_daemon(const struct zebra_sayer *a, const struct zebra_sayer *b);

/*
 * A session of proto and instance ends: each of the n kinds removes what said
 * covers, in their order. removed has n counts.
 */
extern void zebra_client_kinds_end(const struct zebra_client_kind *kinds, size_t n,
				   struct zserv *client, uint8_t proto, uint16_t instance,
				   struct zebra_gr_sessions said, unsigned long *removed);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_CLIENT_KIND_H */
