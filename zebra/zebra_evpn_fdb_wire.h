// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The VXLAN device's rows of MACs, from zebra's tables to the dataplane.
 *
 * zebra_evpn_fdb.h decides, this side has the I/O. Whoever changes something
 * a row follows from kicks its key: the MAC, its segment, the instance's
 * device, the device's bridge, a router MAC. A kick comes behind the change
 * and names no row. What the row is to be is read from the tables when its
 * operation is sent, behind the work in hand or by one of the functions that
 * send.
 *
 * Nothing else in zebra writes such a row. The rows of the zero address, for
 * flooded frames, are not meant.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_EVPN_FDB_WIRE_H
#define _ZEBRA_EVPN_FDB_WIRE_H

#include "zebra/zebra_evpn_fdb.h"
#include "zebra/zebra_evpn_fdb_br.h"
#include "zebra/zebra_req_clock.h"

#ifdef __cplusplus
extern "C" {
#endif

struct dplane_fdb_row;
struct json_object;
struct vty;
struct zebra_evpn_es;
struct zebra_l3vni;
struct zevpn_binding;

/* What the row of the MAC on the device follows from has changed */
extern void zfdb_dev_kick(const struct interface *ifp, vni_t vni, const struct ethaddr *mac);
/* The same for each MAC of a segment: its group or its link has changed */
extern void zfdb_dev_kick_es(const struct zebra_evpn_es *es);
/* The same for each MAC of an instance that had or has the device */
extern void zfdb_dev_kick_instance(const struct zevpn_binding *binding,
				   const struct interface *ifp);
/* The same for each instance on the device */
extern void zfdb_dev_kick_device(const struct interface *ifp);

/* A kick, and the operation is sent at once: the bridge's row comes behind it */
extern void zfdb_dev_write(const struct interface *ifp, vni_t vni, const struct ethaddr *mac);
/* The same without a kick, if it is due: the bridge's row that leads there comes behind it */
extern void zfdb_dev_send_first(const struct interface *ifp, vni_t vni, const struct ethaddr *mac);
/*
 * The rows of both kinds are sent in turns, see zfdb_turns_take(). An answer
 * has come, or something is due.
 */
extern void zfdb_rows_look(void *arg);
/* One turn, now. The event that is planned does it */
extern void zfdb_rows_take(void);

/* The object of the MAC's row on the device, NULL if there is none */
extern const struct zfdb_dev_obj *zfdb_dev_find(const struct interface *ifp, vni_t vni,
						const struct ethaddr *mac);

/*
 * A row of any kind for the show of a MAC or a neighbor, as a part of json or as
 * a line of text: whether it stands, else what the kernel said and when it is
 * tried again.
 */
struct zfdb_shown {
	/* the part of json, and whose row it is for the text */
	const char *name;
	const char *whose;
	/* NULL: nothing is under way */
	const struct zfdb_obj *obj;
	/*
	 * what the last answer said, or without an object what the kernel has,
	 * NULL if there was none or it has none, and its errno or 0
	 */
	const char *answer;
	int err;
};

/* "state" of it alone */
extern const char *zfdb_row_state(const struct zfdb_shown *row);
extern void zfdb_row_show(struct vty *vty, struct json_object *json, const struct zfdb_shown *row);
/* The device's row, "vxlanRow" */
extern void zfdb_dev_show(struct vty *vty, struct json_object *json, const struct interface *ifp,
			  vni_t vni, const struct ethaddr *mac);
/* How many MACs of the VNI have a row of the device in work or refused */
extern unsigned int zfdb_dev_open(const struct interface *ifp, vni_t vni);

/* What is wished on the device for the MAC now, and whether the kernel has refused its row */
extern struct zfdb_dev_wish zfdb_dev_wished(const struct interface *ifp, vni_t vni,
					    const struct ethaddr *mac, bool *refused);

/* ---- the bridge's row of the same MACs ---- */

/* The instances that speak for a VLAN of a bridge, 0 without filtering: one of a kind */
struct zfdb_br_speakers {
	struct zebra_evpn *l2;
	struct zebra_l3vni *l3;
};

/*
 * Of each kind the instance that the bridge's table of VLANs names, else the
 * one with the lowest VNI. Everybody who asks whose a row is asks this.
 */
extern struct zfdb_br_speakers zfdb_br_speakers(const struct interface *br_if, vlanid_t vlan);
/* The L2 one alone, for a host in the VLAN or a neighbor on its SVI: asked for each of them */
extern struct zebra_evpn *zfdb_br_listener(const struct interface *br_if, vlanid_t vlan);

/*
 * The bridge's row of the MAC may have to be another one. unlearn: it has to
 * go from this port, if that is in the bridge. read_again: a read said
 * something that cannot count yet.
 */
extern void zfdb_br_kick(const struct interface *br_if, vlanid_t vlan, const struct ethaddr *mac,
			 const struct interface *unlearn, bool read_again);
/* The same at the instance's place. make: also if zebra has written no row there */
extern void zfdb_br_kick_mac(const struct zevpn_binding *binding, const struct ethaddr *mac,
			     const struct interface *unlearn, bool make);
/* The same for each row zebra has written in the VLAN, or in the bridge */
extern void zfdb_br_kick_vlan_rows(const struct interface *br_if, vlanid_t vlan);
extern void zfdb_br_kick_bridge(const struct interface *br_if);
/* The rows of the VLAN that have to go from the port, by such kicks, and may still be there */
extern unsigned int zfdb_br_owed(const struct interface *port, vlanid_t vlan);
struct dplane_fdb_row;
/* The bridge that a row names. NULL: it names none, or zebra has not got it */
extern struct interface *zfdb_row_bridge(const struct dplane_fdb_row *row);

/*
 * What a row of a bridge is about: the L2 instance that listens in the VLAN and
 * its entry of the MAC, each NULL if there is none. They are looked up once for
 * a row, and everybody who hears it takes them from here. They hold until the
 * next pass over the sets (zebra_evpn_adv_settle()), so no longer than the row.
 */
struct zfdb_br_about {
	const struct interface *br_if;
	vlanid_t vlan;
	struct ethaddr mac;
	struct zebra_evpn *zevpn;
	struct zebra_mac *zmac;
};
extern struct zfdb_br_about zfdb_br_about(const struct interface *br_if, vlanid_t vlan,
					  const struct ethaddr *mac);
/*
 * The kernel has told of a row on an access port, or that it has gone. True if
 * that is a host's word, only then the tables hear it. Else it is zebra's own
 * write, or older than one: the key is looked at where the two may differ.
 */
extern bool zfdb_br_row_heard(const struct zfdb_br_about *about, const struct zfdb_br_word *word);
extern bool zfdb_br_row_gone(const struct zfdb_br_about *about, ifindex_t port);
/* The bridge is about to filter by VLAN: a remote FIB is told no row without one any more */
extern void zfdb_br_filtering_begins(const struct interface *br_if);
/* The bridge filters by VLAN now, or no more: all its keys are other ones */
extern void zfdb_br_filtering_switched(struct interface *br_if);
/*
 * The bridge's own entry of a gateway's MAC, for a set with a standby, see
 * zebra_evpn_fdb_gw.h. Each set asks in every pass over them, and the answer
 * is whether that step is confirmed. When what is known changes, a pass is
 * scheduled.
 */
extern bool zfdb_gw_ask(ifindex_t bridge, vlanid_t vlan, const struct ethaddr *mac,
			enum zfdb_gw_event_kind word);
/*
 * Where the request for what was asked last is. Behind answers that were not
 * clear the kernel has had one since the first of them was sent. In the queue:
 * also while one for what was asked before is out.
 */
extern struct zreq_look zfdb_gw_look(ifindex_t bridge, vlanid_t vlan, const struct ethaddr *mac);
/* What was asked last and is known, NULL if no set has asked */
extern const struct zfdb_gw *zfdb_gw_find(ifindex_t bridge, vlanid_t vlan,
					  const struct ethaddr *mac);
/* The pass is over: what no set has asked for in it ends */
extern void zfdb_gw_pass_ends(void);
extern unsigned int zfdb_gw_count(void);
/* The kernel told of such an entry, or that it has gone */
extern void zfdb_gw_entry_heard(const struct interface *br_if, vlanid_t vlan,
				const struct ethaddr *mac, bool there);
/* The object of the row, NULL if there is none, and zfdb_table_heard() for it */
extern const struct zfdb_br_obj *zfdb_br_find_in(const struct interface *br_if, vlanid_t vlan,
						 const struct ethaddr *mac);
extern void zfdb_br_ring(const struct interface *br_if, vlanid_t vlan, const struct ethaddr *mac);
/* A kick, and the operation is sent at once, behind that of the device's row */
extern void zfdb_br_write(const struct zevpn_binding *binding, const struct ethaddr *mac);
/* The device's row of the MAC is about to go: what of the bridge leads there goes in front */
extern void zfdb_br_send_first(vni_t vni, const struct ethaddr *mac);

/* What to know of the key when the kernel says something about a row */
extern struct zfdb_br_known zfdb_br_known(const struct interface *br_if, vlanid_t vlan,
					  const struct ethaddr *mac);
extern const struct zfdb_br_obj *zfdb_br_find(const struct zevpn_binding *binding,
					      const struct ethaddr *mac);
/* The bridge's row for the show of a MAC, "bridgeRow" */
extern void zfdb_br_show(struct vty *vty, struct json_object *json,
			 const struct zevpn_binding *binding, const struct ethaddr *mac);

/* The table, how many of its operations are out, and what sends them asks for each VLAN once */
extern struct zfdb_table *zfdb_br_table(void);
extern unsigned int zfdb_br_out(void);
extern void zfdb_br_round(bool begins);
/* As those of the device's rows, which call them */
extern void zfdb_br_device_ended(ifindex_t ifindex, int64_t incarnation);
extern void zfdb_br_stop(void);
extern void zfdb_br_terminate(void);

/* ---- what the kernel says of both ---- */

/*
 * A message or a read has told of a station's row on the VXLAN device, or in
 * its bridge on its port, or that it has gone. No entry of zebra follows from
 * it, the key can ring. vni and vlan are those of the message, 0 for none.
 */
extern void zfdb_row_heard(struct interface *vxlan_if, vni_t vni, vlanid_t vlan,
			   const struct ethaddr *mac, const struct dplane_fdb_row *row, bool there);

/* seconds until zebra's start is over, without a graceful one */
#define ZFDB_START_SEC 120

/* zebra starts: what nobody has named by the end of that time goes */
extern void zfdb_look_start(unsigned int seconds);
/* Something became EVPN's whose rows nobody has looked at: all rows are read, behind the start */
extern void zfdb_look_ask(void);
/* A read of all rows that has no number has ended, behind its rows */
extern void zfdb_look_read_done(bool whole);
/*
 * An instance is no more on the device with its VNI, or in the VLAN of the bridge, 0
 * without filtering. Called while the device is there. It is kept until the look is
 * over: rows of an earlier zebra can be there, and nobody else will ask for them.
 */
extern void zfdb_device_left(const struct interface *vxlan_if, vni_t vni);
extern void zfdb_vlan_left(const struct interface *br_if, vlanid_t vlan);
/*
 * Zebra starts. A row that nobody wishes yet stays until that is over, also one of a
 * MAC whose instance has no place: two devices carry the VNI, or two claim the VLAN
 */
extern bool zfdb_look_starts(void);
/* There are such places: rows are heard also while there is no domain */
extern bool zfdb_look_left(void);
/* An instance of the VNI had the device, and the look for what was left there is not over */
extern bool zfdb_device_was_left(const struct interface *vxlan_if, vni_t vni);
/* What came of it, "leftoverRows" */
extern void zfdb_look_show(struct vty *vty, struct json_object *json);

/* ---- the ends of both ---- */

/* The kernel's device of this incarnation is gone, its rows with it */
extern void zfdb_dev_device_ended(ifindex_t ifindex, int64_t incarnation);
/* zebra stops: send what is not settled once more, then nothing */
extern void zfdb_dev_stop(void);
extern void zfdb_dev_terminate(void);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_EVPN_FDB_WIRE_H */
