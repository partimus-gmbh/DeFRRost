// SPDX-License-Identifier: GPL-2.0-or-later
/* Ethernet-VPN Attribute handling file
 * Copyright (C) 2016 6WIND
 */

#include <zebra.h>

#include "command.h"
#include "filter.h"
#include "prefix.h"
#include "log.h"
#include "memory.h"
#include "stream.h"
#include "vxlan.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_attr_evpn.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_encap_types.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_label.h"

bool bgp_route_evpn_same(const struct bgp_route_evpn *e1,
			 const struct bgp_route_evpn *e2)
{
	if (!e1 && e2)
		return false;
	if (!e2 && e1)
		return false;
	if (!e1 && !e2)
		return true;

	return (e1->type == e2->type &&
		!memcmp(&(e1->eth_s_id), &(e2->eth_s_id), sizeof(esi_t)) &&
		!ipaddr_cmp(&(e1->gw_ip), &(e2->gw_ip)));
}

void bgp_add_routermac_ecom(struct attr *attr, struct ethaddr *routermac)
{
	struct ecommunity_val routermac_ecom;
	struct ecommunity *ecomm = bgp_attr_get_ecommunity(attr);

	memset(&routermac_ecom, 0, sizeof(routermac_ecom));
	routermac_ecom.val[0] = ECOMMUNITY_ENCODE_EVPN;
	routermac_ecom.val[1] = ECOMMUNITY_EVPN_SUBTYPE_ROUTERMAC;
	memcpy(&routermac_ecom.val[2], routermac->octet, ETH_ALEN);
	if (!ecomm) {
		bgp_attr_set_ecommunity(attr, ecommunity_new());
		ecomm = bgp_attr_get_ecommunity(attr);
	}
	ecommunity_add_val(ecomm, &routermac_ecom, false, false);
	ecommunity_str(ecomm);
}

char *ecom_mac2str(char *ecom_mac)
{
	char *en;

	en = ecom_mac;
	en += 2;

	return prefix_mac2str((struct ethaddr *)en, NULL, 0);
}

/* Fetch router-mac from extended community */
bool bgp_attr_rmac(struct attr *attr, struct ethaddr *rmac)
{
	uint32_t i = 0;
	struct ecommunity *ecom;

	ecom = bgp_attr_get_ecommunity(attr);
	if (!ecom || !ecom->size)
		return false;

	/* If there is a router mac extended community, set RMAC in attr */
	for (i = 0; i < ecom->size; i++) {
		uint8_t *pnt = NULL;
		uint8_t type = 0;
		uint8_t sub_type = 0;

		pnt = (ecom->val + (i * ECOMMUNITY_SIZE));
		type = *pnt++;
		sub_type = *pnt++;

		if (!(type == ECOMMUNITY_ENCODE_EVPN
		      && sub_type == ECOMMUNITY_EVPN_SUBTYPE_ROUTERMAC))
			continue;

		memcpy(rmac, pnt, ETH_ALEN);
		return true;
	}
	return false;
}

/* Take the router MAC from attr, the member and the communities that say it. */
static void attr_evpn_router_mac_drop(struct attr *attr)
{
	struct ecommunity *old = bgp_attr_get_ecommunity(attr);
	struct ecommunity *ecom;

	bgp_attr_set_rmac(attr, NULL);
	if (!old ||
	    !ecommunity_lookup(old, ECOMMUNITY_ENCODE_EVPN, ECOMMUNITY_EVPN_SUBTYPE_ROUTERMAC))
		return;
	ecom = ecommunity_dup(old);
	ecommunity_strip(ecom, ECOMMUNITY_ENCODE_EVPN, ECOMMUNITY_EVPN_SUBTYPE_ROUTERMAC);
	if (!ecom->size)
		ecommunity_free(&ecom);
	bgp_attr_set_ecommunity(attr, ecom);
	/* a part that is not interned belongs to the attribute */
	if (!old->refcnt)
		ecommunity_free(&old);
}

void bgp_attr_evpn_disown(struct attr *attr)
{
	bgp_attr_set_evpn_overlay(attr, NULL);
	bgp_attr_set_esi(attr, NULL);
	bgp_attr_set_es_flags(attr, 0);
}

void bgp_attr_evpn_gateway_set(struct attr *attr, const struct ipaddr *gateway)
{
	struct bgp_route_evpn *old = bgp_attr_get_evpn_overlay(attr);
	struct bgp_route_evpn *bre = XCALLOC(MTYPE_BGP_EVPN_OVERLAY, sizeof(*bre));

	bre->type = OVERLAY_INDEX_GATEWAY_IP;
	bre->gw_ip = *gateway;
	bgp_attr_set_evpn_overlay(attr, bre);
	/* a part that is not interned belongs to the attribute */
	if (old && !old->refcnt)
		evpn_overlay_free(old);
	if (!ipaddr_is_zero(gateway))
		attr_evpn_router_mac_drop(attr);
}

void bgp_attr_evpn_encaps(const struct attr *attr, bool *named, bool *vxlan)
{
	struct ecommunity *ecom = bgp_attr_get_ecommunity(attr);
	bgp_encap_types type;

	*named = false;
	*vxlan = false;
	if (!ecom)
		return;

	for (uint32_t i = 0; i < ecom->size; i++) {
		if (!ecommunity_tunnel_type(ecom, i, &type) || type == BGP_ENCAP_TYPE_RESERVED)
			continue;
		*named = true;
		if (type == BGP_ENCAP_TYPE_VXLAN)
			*vxlan = true;
	}
}

/* The ESI Label extended community (RFC 7432 section 7.5) behind after, for NULL the first, NULL for none. */
static const uint8_t *attr_esi_label_next(const struct attr *attr, const uint8_t *after)
{
	struct ecommunity *ecom = bgp_attr_get_ecommunity(attr);
	const uint8_t *val, *end;

	if (!ecom)
		return NULL;

	end = ecom->val + ecom->size * ECOMMUNITY_SIZE;
	for (val = after ? after + ECOMMUNITY_SIZE : ecom->val; val < end; val += ECOMMUNITY_SIZE)
		if (val[0] == ECOMMUNITY_ENCODE_EVPN && val[1] == ECOMMUNITY_EVPN_SUBTYPE_ESI_LABEL)
			return val;
	return NULL;
}

/* Fetch the label field of the ESI label extended community */
bool bgp_attr_esi_label(struct attr *attr, mpls_label_t *label)
{
	const uint8_t *val = attr_esi_label_next(attr, NULL);

	if (!val)
		return false;

	/* behind the type, the flags and two reserved octets */
	*label = 0;
	memcpy(label, val + 5, BGP_LABEL_BYTES);
	return true;
}

bool bgp_attr_esi_single_active(const struct attr *attr)
{
	const uint8_t *val = NULL;

	while ((val = attr_esi_label_next(attr, val)))
		if (CHECK_FLAG(val[2], ESI_LABEL_FLAG_SINGLE_ACTIVE))
			return true;
	return false;
}

struct evpn_ho_said bgp_attr_evpn_said(const struct attr *attr)
{
	const struct ecommunity *ecom = bgp_attr_get_ecommunity(attr);

	return ecom ? evpn_ho_said_decode(ecom->val, ecom->size * ECOMMUNITY_SIZE)
		    : (struct evpn_ho_said){};
}

/*
 * Determine whether 'attr' contains default gw extended community
 */
void bgp_attr_default_gw(struct attr *attr)
{
	struct ecommunity *ecom;
	uint32_t i;
	uint8_t evpn_flags = bgp_attr_get_evpn_flags(attr);

	/* Reset default-gw flag */
	UNSET_FLAG(evpn_flags, ATTR_EVPN_FLAG_DEFAULT_GW);

	ecom = bgp_attr_get_ecommunity(attr);
	if (!ecom || !ecom->size) {
		bgp_attr_set_evpn_flags(attr, evpn_flags);
		return;
	}

	/* Look for a default gw extended community */
	for (i = 0; i < ecom->size; i++) {
		uint8_t *pnt;
		uint8_t type, sub_type;

		pnt = (ecom->val + (i * ECOMMUNITY_SIZE));
		type = *pnt++;
		sub_type = *pnt++;

		if ((type == ECOMMUNITY_ENCODE_OPAQUE
		     && sub_type == ECOMMUNITY_EVPN_SUBTYPE_DEF_GW)) {
			SET_FLAG(evpn_flags, ATTR_EVPN_FLAG_DEFAULT_GW);
			break;
		}
	}

	bgp_attr_set_evpn_flags(attr, evpn_flags);
}

/*
 * Fetch and return the sequence number from MAC Mobility extended
 * community, if present, else 0.
 */
uint32_t bgp_attr_mac_mobility_seqnum(struct attr *attr)
{
	struct ecommunity *ecom;
	uint32_t i;
	uint8_t flags = 0;
	uint8_t evpn_flags;

	ecom = bgp_attr_get_ecommunity(attr);
	if (!ecom || !ecom->size)
		return 0;

	/*
	 * The sequence number of the MAC Mobility community. The parse kept
	 * only the first on the wire (enum ecommunity_evpn_once).
	 */
	for (i = 0; i < ecom->size; i++) {
		const uint8_t *pnt;
		uint8_t type, sub_type;
		uint32_t seq_num;

		pnt = (ecom->val + (i * ECOMMUNITY_SIZE));
		type = *pnt++;
		sub_type = *pnt++;
		if (!(type == ECOMMUNITY_ENCODE_EVPN
		      && sub_type == ECOMMUNITY_EVPN_SUBTYPE_MACMOBILITY))
			continue;
		flags = *pnt++;

		evpn_flags = bgp_attr_get_evpn_flags(attr);

		if (CHECK_FLAG(flags, ECOMMUNITY_EVPN_SUBTYPE_MACMOBILITY_FLAG_STICKY))
			SET_FLAG(evpn_flags, ATTR_EVPN_FLAG_STICKY);
		else
			UNSET_FLAG(evpn_flags, ATTR_EVPN_FLAG_STICKY);
		bgp_attr_set_evpn_flags(attr, evpn_flags);

		pnt++;
		pnt = ptr_get_be32(pnt, &seq_num);
		(void)pnt; /* consume value */
		return seq_num;
	}

	return 0;
}

/*
 * The ARP/ND community of a received route (RFC 9047 2) in its evpn_flags:
 * ATTR_EVPN_FLAG_ARP_ND if it carries one, and its R, O and I. proxy: the
 * proxy flag of draft-rbickhart-evpn-ip-mac-proxy-adv. One is left at
 * most, the first on the wire (bgp_attr_ext_communities()).
 */
void bgp_attr_evpn_na_flag(struct attr *attr, bool *proxy)
{
	struct ecommunity *ecom;
	uint32_t i;
	uint8_t val;
	uint8_t evpn_flags;

	ecom = bgp_attr_get_ecommunity(attr);
	if (!ecom || !ecom->size)
		return;

	for (i = 0; i < ecom->size; i++) {
		uint8_t *pnt;
		uint8_t type, sub_type;

		pnt = (ecom->val + (i * ECOMMUNITY_SIZE));
		type = *pnt++;
		sub_type = *pnt++;

		if (type == ECOMMUNITY_ENCODE_EVPN &&
		    sub_type == ECOMMUNITY_EVPN_SUBTYPE_ND) {
			val = *pnt++;

			evpn_flags = bgp_attr_get_evpn_flags(attr);
			SET_FLAG(evpn_flags, ATTR_EVPN_FLAG_ARP_ND);
			if (CHECK_FLAG(val, ECOMMUNITY_EVPN_SUBTYPE_ND_ROUTER_FLAG))
				SET_FLAG(evpn_flags, ATTR_EVPN_FLAG_ROUTER);
			if (CHECK_FLAG(val, ECOMMUNITY_EVPN_SUBTYPE_ND_OVERRIDE_FLAG))
				SET_FLAG(evpn_flags, ATTR_EVPN_FLAG_OVERRIDE);
			if (CHECK_FLAG(val, ECOMMUNITY_EVPN_SUBTYPE_ND_IMMUTABLE_FLAG))
				SET_FLAG(evpn_flags, ATTR_EVPN_FLAG_IMMUTABLE);
			bgp_attr_set_evpn_flags(attr, evpn_flags);

			if (CHECK_FLAG(val, ECOMMUNITY_EVPN_SUBTYPE_PROXY_FLAG))
				*proxy = true;

			break;
		}
	}
}

/* The next value of a type and sub-type from *index on, NULL for none. */
static const uint8_t *next_of_kind(const struct ecommunity *ecom, uint32_t *index, uint8_t type,
				   uint8_t sub_type)
{
	const uint8_t *octets;

	while (ecom && *index < ecom->size) {
		octets = ecom->val + (*index)++ * ECOMMUNITY_SIZE;
		if (octets[0] == type && octets[1] == sub_type)
			return octets;
	}
	return NULL;
}

/* Both are sorted. */
static bool kind_differs(const struct ecommunity *a, const struct ecommunity *b, uint8_t type,
			 uint8_t sub_type)
{
	uint32_t index_a = 0, index_b = 0;
	const uint8_t *in_a, *in_b;

	do {
		in_a = next_of_kind(a, &index_a, type, sub_type);
		in_b = next_of_kind(b, &index_b, type, sub_type);
		if (!in_a != !in_b || (in_a && memcmp(in_a, in_b, ECOMMUNITY_SIZE)))
			return true;
	} while (in_a);
	return false;
}

void bgp_attr_ecommunity_changed(struct attr *attr, const struct ecommunity *before)
{
	const struct ecommunity *now = bgp_attr_get_ecommunity(attr);
	bgp_encap_types encap = now ? BGP_ENCAP_TYPE_VXLAN : BGP_ENCAP_TYPE_RESERVED;
	struct ethaddr mac;
	bool proxy = false;

	if (kind_differs(before, now, ECOMMUNITY_ENCODE_EVPN, ECOMMUNITY_EVPN_SUBTYPE_ROUTERMAC))
		bgp_attr_set_rmac(attr, bgp_attr_rmac(attr, &mac) ? &mac : NULL);

	if (kind_differs(before, now, ECOMMUNITY_ENCODE_EVPN, ECOMMUNITY_EVPN_SUBTYPE_MACMOBILITY)) {
		bgp_attr_set_evpn_flags(attr,
					bgp_attr_get_evpn_flags(attr) & ~ATTR_EVPN_FLAG_STICKY);
		bgp_attr_set_mm_seqnum(attr, bgp_attr_mac_mobility_seqnum(attr));
	}

	if (kind_differs(before, now, ECOMMUNITY_ENCODE_OPAQUE, ECOMMUNITY_EVPN_SUBTYPE_DEF_GW))
		bgp_attr_default_gw(attr);

	if (kind_differs(before, now, ECOMMUNITY_ENCODE_EVPN, ECOMMUNITY_EVPN_SUBTYPE_ND)) {
		bgp_attr_set_evpn_flags(attr,
					bgp_attr_get_evpn_flags(attr) &
						~(ATTR_EVPN_FLAG_ARP_ND | ATTR_EVPN_FLAG_ROUTER |
						  ATTR_EVPN_FLAG_OVERRIDE |
						  ATTR_EVPN_FLAG_IMMUTABLE));
		bgp_attr_evpn_na_flag(attr, &proxy);
		bgp_attr_set_es_flags(attr, (bgp_attr_get_es_flags(attr) & ~ATTR_ES_PROXY_ADVERT) |
						    (proxy ? ATTR_ES_PROXY_ADVERT : 0));
	}

	if (kind_differs(before, now, ECOMMUNITY_ENCODE_OPAQUE, ECOMMUNITY_OPAQUE_SUBTYPE_ENCAP)) {
		bgp_attr_extcom_tunnel_type(attr, &encap);
		attr->encap_tunneltype = encap;
	}
}
