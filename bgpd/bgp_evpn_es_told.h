// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * What zebra is told of a remote VTEP of an Ethernet segment, without I/O: the
 * message about it, and when there is news.
 *
 * Its ES route makes it a peer: the DF is elected among the nodes that announce
 * one (RFC 7432 8.5), and what such a node sends is kept from the segment's port
 * (split horizon). Its Ethernet A-D routes make it a next hop for the segment's
 * hosts. The two come and go in any order, and after a restart the second can be
 * two minutes behind: the tables of the bridge domains wait for End-of-RIB, the
 * segment's does not. zebra hears of the VTEP with the first of them and of its
 * end with the last.
 */

#ifndef _FRR_BGP_EVPN_ES_TOLD_H
#define _FRR_BGP_EVPN_ES_TOLD_H

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* What bgpd knows of the VTEP. */
struct evpn_es_vtep_known {
	/* its ES route (Type 4) is imported, and what that says for the DF election */
	bool es_route;
	uint8_t df_alg;
	uint16_t df_pref;
	/* its Ethernet A-D routes make it a next hop of a bridge domain here */
	bool active;
	/* the mode of the segment, whichever VTEP says so (evpn_es_mode()) */
	bool single_active;
};

/* What zebra holds of it: the fields of ZEBRA_REMOTE_ES_VTEP_ADD behind the names. */
struct evpn_es_vtep_told {
	bool there;
	uint32_t flags; /* ZAPI_ES_VTEP_FLAG_* */
	uint8_t df_alg;
	uint16_t df_pref;
};

enum evpn_es_vtep_word {
	EVPN_ES_VTEP_NO_NEWS = 0,
	EVPN_ES_VTEP_ADD,
	EVPN_ES_VTEP_DEL,
};

extern struct evpn_es_vtep_told evpn_es_vtep_to_tell(const struct evpn_es_vtep_known *known);

/* What takes zebra from one to the other. An add replaces what the last one said. */
extern enum evpn_es_vtep_word evpn_es_vtep_news(const struct evpn_es_vtep_told *before,
						const struct evpn_es_vtep_told *now);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_BGP_EVPN_ES_TOLD_H */
