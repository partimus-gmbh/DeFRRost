// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The hosts of each VLAN at the port of an Ethernet segment, with zebra's MACs, the rows of
 * the bridge and the loop of the segments' filters. What is decided is in
 * zebra_evpn_mh_hosts.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_EVPN_MH_HOSTS_WIRE_H
#define _ZEBRA_EVPN_MH_HOSTS_WIRE_H

#include "lib/typesafe.h"

#include "zebra/zebra_evpn_mh_hosts.h"

#ifdef __cplusplus
extern "C" {
#endif

struct interface;
struct json_object;
struct vty;
struct zebra_evpn_es;
struct zebra_evpn_es_evi;
struct zebra_mac;
struct zevpn_dp_es;
struct zevpn_dp_picture;
struct zfdb_br_about;

PREDECL_DLIST(zevpn_hosts_macs);
PREDECL_DLIST(zevpn_hosts_turns);
PREDECL_DLIST(zevpn_hosts_reports);

/* A word of bgpd for a VLAN. The next bgpd counts anew, so its session is part of it */
struct zevpn_hosts_word {
	/* evpn_df_life() */
	uint64_t number;
	uint32_t count;
	uint32_t session;
};

/* Of one ES-EVI. All zero is a VLAN that is open */
struct zevpn_hosts {
	enum zevpn_hosts_state state;
	/* the word that the state was made for */
	struct zevpn_hosts_word word;
	/* the changes of the segment that a pass has to have begun behind, for its look to count */
	uint64_t look_from;
	/* the MACs that zebra has at this port in this VLAN: zevpn_hosts_link() alone writes it */
	struct zevpn_hosts_macs_head macs;
	/* the ES-EVIs that wait for a turn */
	bool in_turns;
	struct zevpn_hosts_turns_item turn;
	/* the ES-EVIs that bgpd is told of at the end of this turn */
	struct zevpn_hosts_reports_item report;
	/* the rows that were not taken for hosts, since the VLAN came to the port */
	uint64_t refused;
};

/* The VLAN is at the port now, or it leaves and the ES-EVI is freed behind this */
extern void zevpn_hosts_begin(struct zebra_evpn_es_evi *es_evi);
extern void zevpn_hosts_end(struct zebra_evpn_es_evi *es_evi);

/* Who has the MAC, or its segment, is another one now: it is in the list of its ES-EVI */
extern void zevpn_hosts_link(struct zebra_mac *mac);

/*
 * No other node can speak for the hosts of the MAC's VLAN at its segment: the form of the
 * port is closed, and this node is the one that forwards there. Behind a change of either
 * the addresses of the MACs are looked at.
 */
extern bool zevpn_hosts_alone(const struct zebra_mac *mac);

/* The word for the VLAN, its number or the form of the port can be another one */
extern void zevpn_hosts_changed(struct zebra_evpn_es_evi *es_evi);

/*
 * The form of the segment's port can be another one, and each of its VLANs has heard of it by
 * zevpn_hosts_changed()
 */
extern void zevpn_hosts_form_changed(struct zebra_evpn_es *es);

/* A pass of the loop has ended: fact is the segment in its picture */
extern void zevpn_hosts_looked(struct zebra_evpn_es *es, const struct zevpn_dp_picture *picture,
			       const struct zevpn_dp_es *fact);

/*
 * The bridge has a row on the port, by a word of the kernel or by a read. True: it is no
 * host's, and what has to be done about it is done.
 */
extern bool zevpn_hosts_refuses(const struct zfdb_br_about *about, struct interface *port);

/* The last row that had to go from the port in this VLAN has gone */
extern void zevpn_hosts_rows_gone(ifindex_t port, vlanid_t vlan);

/* No address of the instance waits for a look any more: bgpd has what they say (zaddr_waits()) */
extern void zevpn_hosts_addresses_looked(struct zebra_evpn *zevpn);

/* A read of a bridge's rows has ended */
extern void zevpn_hosts_read(void);

/*
 * The VLAN of es_evi leaves the port. True: bgpd is told of that once nothing can open it
 * any more (zevpn_left_is_over()), or here again if its instance or the segment ends
 * before. It is not told of a VLAN that is back by then.
 */
extern bool zevpn_hosts_leaves(struct zebra_evpn_es_evi *es_evi);
extern void zevpn_hosts_is_back(const struct zebra_evpn_es_evi *es_evi);
/* Of the segment, of the instance, or of all: NULL */
extern void zevpn_hosts_left_end(const struct zebra_evpn_es *es, const struct zebra_evpn *zevpn);

/*
 * bgpd waits for the end of a VLAN of the segment, or has not said its word for one since the
 * port ended to serve: it is told behind that word.
 */
extern bool zevpn_hosts_owe(const struct zebra_evpn_es *es);

/* The hosts of the VLAN at the port, to json if there is one */
extern void zevpn_hosts_show(struct vty *vty, const struct zebra_evpn_es_evi *es_evi,
			     struct json_object *json);

extern void zevpn_hosts_terminate(void);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_EVPN_MH_HOSTS_WIRE_H */
