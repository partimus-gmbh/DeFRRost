// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright 2015, LabN Consulting, L.L.C.
 */

#ifndef _QUAGGA_BGP_ENCAP_TLV_H
#define _QUAGGA_BGP_ENCAP_TLV_H

extern void bgp_encap_type_vxlan_to_tlv(struct bgp_encap_type_vxlan *bet,
					struct attr *attr);

#endif /* _QUAGGA_BGP_ENCAP_TLV_H */
