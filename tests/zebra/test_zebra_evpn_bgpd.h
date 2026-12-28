// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What zebra sends to bgpd about EVPN, for the unit programs that link
 * zebra, in two forms:
 * - the record: every message whole and in order, as text;
 * - a small model of the bgpd that reads them, fed at
 *   zserv_send_message() by the linker's wrap (--wrap=NAME, see
 *   tests/zebra/subdir.am). It keeps apart what bgpd keeps apart: the VRFs
 *   it knows, a BGP instance and the VRF it is linked to, whether its own
 *   EVPN is on, a declared IP-VRF, the binding zebra gave it, the L3VNI
 *   published, the prefixes cached, and a full replay asked, answered and
 *   echoed.
 * The model asks zebra for nothing by itself: a case that needs a request
 * makes it (bgpd_ask_all(), bgpd_ask_ipvrf(), bgpd_sync()).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_TEST_ZEBRA_EVPN_BGPD_H
#define _FRR_TEST_ZEBRA_EVPN_BGPD_H

#include <zebra.h>

#include "lib/vrf.h"
#include "lib/vxlan.h"
#include "lib/zapi_evpn.h"

#include "zebra/interface.h"
#include "zebra/zebra_dplane.h"

struct stream;
struct zserv;

struct interface;
struct zebra_dplane_ctx;
struct zebra_ns;

extern int __wrap_zserv_send_message(struct zserv *client, struct stream *msg);
/* the kernel's tables of a full replay: asked of nobody, ended by kernel_reads_end() */
extern enum zebra_dplane_result __wrap_dplane_fdb_read(struct zebra_ns *zns, uint32_t read);
extern enum zebra_dplane_result __wrap_dplane_neigh_read(struct zebra_ns *zns, uint32_t read);
extern uint32_t __wrap_dplane_ctx_get_evpn_replay_read(const struct zebra_dplane_ctx *ctx);
/* the hosts of one VNI, or of its SVI: asked of nobody, ended by host_reads_end() */
extern enum zebra_dplane_result
__wrap_dplane_fdb_read_for_bridge(struct zebra_ns *zns, const struct interface *br_ifp,
				  const struct zebra_vlan_set *vlans, uint32_t number);
extern enum zebra_dplane_result __wrap_dplane_neigh_read_for_vlan(struct zebra_ns *zns,
								  const struct interface *vlan_ifp);
extern ifindex_t __wrap_dplane_ctx_get_macfdb_read_ifindex(const struct zebra_dplane_ctx *ctx);
extern uint32_t __wrap_dplane_ctx_get_macfdb_read_number(const struct zebra_dplane_ctx *ctx);
extern ifindex_t __wrap_dplane_ctx_get_neigh_read_ifindex(const struct zebra_dplane_ctx *ctx);

/* the shared next hops of a single VXLAN device look at it again: counted, then done */
extern void __wrap_zebra_rib_queue_evpn_look(vrf_id_t tenant, unsigned int work);
extern void __real_zebra_rib_queue_evpn_look(vrf_id_t tenant, unsigned int work);
extern unsigned int svd_notices(void);

/*
 * The record of the VXLAN device vx, which a program makes by hand, says
 * what the interface has now (in: in the bridge of this index instead, 0
 * for none), as the link message in front of its handler gives it.
 */
/* The local address that each later message of the device has, "0.0.0.0": none is there */
extern void link_source_set(const struct interface *vx, const char *source);
extern void link_told(const struct interface *vx);
/* the same, and its link is in another namespace from then on */
extern void link_told_away(const struct interface *vx);
extern void link_told_in(const struct interface *vx, ifindex_t in);
/* the kernel has the device no more */
extern void link_gone(const struct interface *vx);

/* A link message of the kernel as zebra takes it, of a VXLAN device for one VNI, a bridge or a bond */
struct link_says {
	const char *name;
	ifindex_t ifindex;
	/* it is deleted */
	bool gone;
	/* a bridge: it filters VLANs, and its MAC address ends with mac, 0: with its index */
	bool filters;
	uint8_t mac;
	/* it is a bond */
	bool bond;
	/* 0: a bridge or a bond, else the VNI, the local address and the group, NULL for none */
	vni_t vni;
	/* a single VXLAN device, which has no VNI and no group of its own */
	bool single;
	const char *source;
	/* the message does not say whether there is a local address */
	bool source_unread;
	const char *group;
	/* its lower link was read, which one, 0 for none, and that it is in another namespace */
	bool link_read;
	ifindex_t link;
	bool link_other_ns;
	/* the bridge it is a port of, or the VRF it is in */
	ifindex_t in;
	vrf_id_t vrf_id;
	bool down;
	/* the flags the message says are changed */
	uint64_t change;
};
extern void link_message(const struct link_says *says);

/*
 * The record alone of a device of kind at ifindex, in the VRF whose device
 * has the index vrf (0: in the default one). name NULL: it is gone.
 */
extern void link_record(const char *name, ifindex_t ifindex, enum zebra_iftype kind, ifindex_t vrf);

/* The reads zebra asked for end well, those it asks for then too. */
extern void kernel_reads_end(void);
/* the same, but those of op fail each time, also when they are tried again */
extern void kernel_reads_end_failing(enum dplane_op_e op);
/* How many of them are out */
extern unsigned int kernel_reads_out(void);
/*
 * The reads of the hosts of single VNIs end, with the kernel's errno err or
 * well (0). How many did.
 */
extern unsigned int host_reads_end(int err);
/* those of them that read a bridge's MACs */
extern unsigned int bridge_reads_out(void);
/* zebra runs the events that are due */
extern void zebra_settle(void);

/*
 * The kernel has the VLANs first to last of a port in this state from now on, and
 * its answer was read. For a program that wraps zevpn_port_blocked(): its devices
 * have no records, by which zebra asks for the VLANs of a port.
 */
extern void vlans_told(const struct interface *port, vlanid_t first, vlanid_t last, uint8_t state);

/* The record */
struct sent {
	const struct zserv *to;
	uint16_t command;
	vrf_id_t vrf_id;
	/* of the messages about a VNI */
	vni_t vni;
	/* its length is the one its header says */
	bool whole;
	/* the command, the VRF of the header and the body */
	char text[256];
	/* a host, "2:0:0:0:0:1[ 10.1.0.5][ sticky][ proxy]", of the messages about one */
	char host[96];
	/* ZEBRA_MACIP_ARP_ND_* of the host, 0 where it goes */
	uint8_t arp_nd;
};

/* called for each message once it is recorded, NULL: nothing */
extern void (*sent_hook)(const struct sent *m);

/* the messages so far, sent_at(i) for i below it */
extern unsigned int sent_count(void);
extern const struct sent *sent_at(unsigned int i);
/*
 * The EVPN messages from the first one on, joined by "; ": those of a
 * VRF, a VNI, an L3VNI, a prefix and the replay. Others are left out, those
 * of a host too.
 */
extern void sent_text(unsigned int first, char *buf, size_t size);

/* A session of proto bgp as zebra lists it, the newest is the one the model reads. */
extern struct zserv *bgpd_connect(void);
/* the session ends: the model reads nothing until the next one */
extern void bgpd_disconnect(struct zserv *client);
/* the same with what zebra does at a session's end, gr: with graceful restart */
extern void bgpd_close(struct zserv *client, bool gr);

/* bgpd's configuration: EVPN on in the underlay's VRF (NULL: off), an instance, an IP-VRF */
extern void bgpd_evpn_set(const char *underlay);
extern void bgpd_instance_set(const char *vrf, bool there);
/* l3vni 0: not declared */
extern void bgpd_ipvrf_set(const char *vrf, vni_t l3vni);

/*
 * bgpd's requests, given to zebra's handlers. bgpd_ask_l2(): of the bridge
 * domain that zebra's inventory has with the VNI, bgpd_ask_ipvrf(): of the
 * vrf entry with the L3VNI vni, both daemons have one configuration.
 * bgpd_ask_name(): of any name. bgpd_sync(): of the full replay it took last.
 */
extern void bgpd_ask_all(void);
extern void bgpd_ask_ipvrf(const char *vrf, vni_t vni);
extern void bgpd_ask_l2vni(vni_t vni);
extern void bgpd_ask_l2(vni_t vni);
extern void bgpd_ask_name(const struct zapi_evpn_name *name);
/*
 * The name of the instance of kind that zebra's inventory has with the VNI, "none" where it has
 * no such one. bgpd_name_put(): at the end of s, as each message of bgpd about an instance has it.
 */
extern struct zapi_evpn_name bgpd_name(enum zapi_evpn_kind kind, vni_t vni);
extern void bgpd_name_put(struct stream *s, enum zapi_evpn_kind kind, vni_t vni);
/* The incarnation of the bridge domain that zebra's inventory has with the VNI, 0 for none. */
extern uint64_t bgpd_life(vni_t vni);
extern void bgpd_sync(void);

/*
 * What bgpd holds for the VRF: "no instance", or its published L3VNI and
 * its prefixes, as "L3VNI 4001, 10.1.0.0/24", "-" for nothing.
 */
extern void bgpd_holds_text(const char *vrf, char *buf, size_t size);
/*
 * What bgpd has of a bridge domain's VNI, of any VNI zebra tells: "none", or
 * its binding, "there" or "stale" (the word of another session, or of a zebra
 * before), and its hosts in the order they came. A host zebra tells without a
 * binding is dropped, one it tells on a stale binding is taken, and marked
 * "early". A VNI_ADD over a stale binding of another tenant ends its hosts,
 * one that fits keeps them until the SYNC sweeps what no message told since
 * the full replay was asked.
 */
extern void bgpd_bd_text(vni_t vni, char *buf, size_t size);
/* a bgpd that outlived the last zebra: a stale binding of vni for the tenant, with one host */
extern void bgpd_bd_outlived(vni_t vni, vrf_id_t tenant, const char *host);
/* whether zebra's binding of the VRF's IP-VRF is there, apart from what is published */
extern bool bgpd_bound(const char *vrf);
/* whether a full replay asked is not answered yet */
extern bool bgpd_replay_out(void);
/* whether bgpd holds the subnet p in the VRF of the id, with a link to it or without */
extern bool bgpd_sent_prefix(vrf_id_t vrf_id, const char *p);

#endif /* _FRR_TEST_ZEBRA_EVPN_BGPD_H */
