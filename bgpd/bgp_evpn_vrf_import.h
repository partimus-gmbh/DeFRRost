// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * What an EVPN route may be in an IP-VRF (RFC 9135, RFC 9136), without I/O.
 *
 * evpn_vrf_import_judge() says whether a MAC/IP (type 2) or IP prefix
 * (type 5) route whose route targets match may have a copy in the IP-VRF,
 * and with which router MAC. evpn_vrf_copy_action() says what to do with
 * the copy that is there. Nothing is remembered: each event that changes a
 * fact asks again, and the copy is made equal to the answer.
 */

#ifndef _FRR_BGP_EVPN_VRF_IMPORT_H
#define _FRR_BGP_EVPN_VRF_IMPORT_H

#include <stdbool.h>
#include <stdint.h>

#include "prefix.h"
#include "vxlan.h"

#ifdef __cplusplus
extern "C" {
#endif

/* The overlay index of an IP prefix route (RFC 9136 3.2). */
enum evpn_vrf_import_overlay {
	EVPN_VRF_IMPORT_OVERLAY_NONE = 0,
	EVPN_VRF_IMPORT_OVERLAY_GATEWAY,
	/* said to be a gateway IP, and the address is zero */
	EVPN_VRF_IMPORT_OVERLAY_GATEWAY_ZERO,
	/* a gateway IP that is no address of one host, seen from another node */
	EVPN_VRF_IMPORT_OVERLAY_GATEWAY_UNUSABLE,
	EVPN_VRF_IMPORT_OVERLAY_ESI,
};

#define EVPN_VRF_IMPORT_OVERLAYS (EVPN_VRF_IMPORT_OVERLAY_ESI + 1)

/* What decides about one route in one IP-VRF. All zero: nothing is known. */
struct evpn_vrf_import_facts {
	/* a MAC/IP route, else an IP prefix route */
	bool macip;
	/* MAC/IP: the IP-VRF takes none (receive strip-symmetric) */
	bool strips;
	/* MAC/IP: it carries the site of origin of this node's MAC-VRFs */
	bool own_site;
	/* MAC/IP: its Ethernet segment is local here and not in bypass */
	bool local_segment;
	/* IP prefix: a route for the VPN table */
	bool vpn_route;
	/* the first router MAC community, zero without one */
	struct ethaddr rmac;
	/* rmac is the IP-VRF's own or that of an interface of this node */
	bool own_rmac;
	/* it names encapsulations, and VXLAN is among them */
	bool encap_named;
	bool encap_vxlan;
	/*
	 * the label that is the IP-VRF's VNI, 0 without one: the second of a
	 * MAC/IP route, the one of an IP prefix route
	 */
	vni_t vni;
	/* IP prefix */
	enum evpn_vrf_import_overlay overlay;
};

/* The first that applies, in the order of evpn_vrf_import_judge(). */
enum evpn_vrf_import_answer {
	/* a copy, with the router MAC the judge gives */
	EVPN_VRF_IMPORT = 0,
	EVPN_VRF_IMPORT_STRIPPED,
	EVPN_VRF_IMPORT_OWN_SITE,
	EVPN_VRF_IMPORT_LOCAL_SEGMENT,
	EVPN_VRF_IMPORT_VPN_ROUTE,
	EVPN_VRF_IMPORT_OWN_MAC,
	EVPN_VRF_IMPORT_NOT_VXLAN,
	/* MAC/IP: the route does not ask for symmetric forwarding */
	EVPN_VRF_IMPORT_NO_LABEL2,
	/* IP prefix: not to be sent to its BGP next hop with its label */
	EVPN_VRF_IMPORT_NOT_DIRECT,
	EVPN_VRF_IMPORT_NO_MAC,
	EVPN_VRF_IMPORT_GROUP_MAC,
	/* IP prefix: nothing can be reached through its gateway IP */
	EVPN_VRF_IMPORT_BAD_GATEWAY,
};

#define EVPN_VRF_IMPORT_ANSWERS (EVPN_VRF_IMPORT_BAD_GATEWAY + 1)

/* rmac: the router MAC of the copy, zero for a refusal and for a gateway IP. */
extern enum evpn_vrf_import_answer evpn_vrf_import_judge(const struct evpn_vrf_import_facts *facts,
							 struct ethaddr *rmac);

/* The answer in a show's JSON, and the reason of a refusal in its text. */
extern const char *evpn_vrf_import_answer_name(enum evpn_vrf_import_answer answer);
extern const char *evpn_vrf_import_answer_text(enum evpn_vrf_import_answer answer);

/* The copy of one path in one IP-VRF. */
enum evpn_vrf_copy_state {
	/* never made, or reaped */
	EVPN_VRF_COPY_ABSENT = 0,
	EVPN_VRF_COPY_LIVE,
	/* marked for removal, route selection has not reaped it yet */
	EVPN_VRF_COPY_REMOVED,
};

#define EVPN_VRF_COPY_STATES (EVPN_VRF_COPY_REMOVED + 1)

enum evpn_vrf_copy_action {
	EVPN_VRF_COPY_NOTHING = 0,
	EVPN_VRF_COPY_MAKE,
	EVPN_VRF_COPY_UPDATE,
	/* take back the mark, with everything the wanted copy has */
	EVPN_VRF_COPY_RESTORE,
	EVPN_VRF_COPY_REMOVE,
};

/*
 * wanted: the answer is an import. same: the copy that is there equals the
 * wanted one, read for a live copy only.
 */
extern enum evpn_vrf_copy_action evpn_vrf_copy_action(enum evpn_vrf_copy_state state, bool wanted,
						      bool same);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_BGP_EVPN_VRF_IMPORT_H */
