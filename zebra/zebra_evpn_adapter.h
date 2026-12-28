// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The realization seam of zebra's EVPN instances: one interface between
 * the instances (an L2 instance of a bridge domain, an L3 instance of a
 * VRF) and the adapter that realizes them on devices.
 *
 * Each instance holds one binding from its allocation to its free. The
 * binding holds every device the instance is realized on. It has no key
 * and no lookup: it records its instance, and every live binding sits on
 * one list the adapter walks.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_EVPN_ADAPTER_H
#define _ZEBRA_EVPN_ADAPTER_H

#include <stdbool.h>
#include <stdint.h>

#include "lib/hook.h"
#include "lib/ipaddr.h"
#include "lib/prefix.h"
#include "lib/vlan.h"
#include "lib/vxlan.h"

#include "zebra/zebra_dplane.h"
/* enum zevpn_inst_kind */
#include "zebra/zebra_evpn_inst.h"
#include "zebra/zebra_evpn_device.h"
#include "zebra/zebra_evpn_endpoint.h"
#include "zebra/zebra_evpn_place.h"
#include "zebra/zebra_evpn_port.h"

#ifdef __cplusplus
extern "C" {
#endif

struct interface;
struct zebra_evpn;
struct zebra_evpn_es;
struct zebra_l3vni;
struct zevpn_binding;

/*
 * The binding of an instance being allocated: the instance holds it until
 * zevpn_binding_end() right before its free, nobody else frees it.
 */
extern const struct zevpn_binding *zevpn_binding_start_l2(struct zebra_evpn *zevpn);
extern const struct zevpn_binding *zevpn_binding_start_l3(struct zebra_l3vni *zl3vni);
extern void zevpn_binding_end(const struct zevpn_binding **binding);

/* Where an instance stands, and the same devices as interfaces: NULL where that has none */
struct zevpn_devices {
	struct zevpn_stand at;
	struct interface *vxlan;
	struct interface *bridge;
	struct interface *svi;
	/* of an L3 instance */
	struct interface *macvlan;
};
/*
 * The one writer of a binding's fields, all at once: zevpn_l2_look() and
 * zevpn_l3_look() decide them. other_device: the VXLAN device is another one, or
 * the same interface for another device of the kernel. An L3 instance gives back
 * the pair it has of the one before, and is withdrawn with that. An L2 one ends
 * with its device. What the instance wishes of the kernel follows from these fields:
 * the rows at the place before and at the new one are due by this, no caller has to
 * say it.
 */
extern void zevpn_bind(const struct zevpn_binding *binding, const struct zevpn_devices *to,
		       bool other_device);
/*
 * The word alone, the devices stay. Whether zebra may use the VXLAN device at all is
 * a fact of the flood entries of an L2 instance: they are due if it is another one.
 */
extern void zevpn_word_set(const struct zevpn_binding *binding, enum zevpn_word word);

/*
 * The one question of who writes a row of the kernel for an instance: the instance
 * is where its binding says, the kernel passes its frames there, and no other one
 * of its kind has the VLAN.
 */
extern bool zevpn_has_place(const struct zevpn_binding *binding);

/*
 * The look behind an event. Whoever changes a device, or learns that one has
 * changed, marks the instances that may stand on it and does nothing else.
 * Behind the event, when zebra is through with all of it, each marked instance
 * has one look, which decides anew where it stands. So what an instance has
 * does not depend on the order of the events, nor of what one event brings.
 *
 * The mark is a part of the instance's binding: an instance that ends takes it
 * along. A mark plans an event of its own too, for who has no zevpn_look_due()
 * behind it.
 *
 * zevpn_due(): one instance. zevpn_due_vni(): that of the VNI, a device has it
 * now, or has it no more, or has something else of it.
 * zevpn_due_all(): each. asked: bgpd wants to be told again.
 * zevpn_due_asked(): bgpd wants to be told of this one again.
 * zevpn_touched(): each that may stand on the device: it is one of its devices
 * or is below its tunnels, it is the bridge that its VXLAN device names, it can
 * be its SVI or the MAC-VLAN on that, it is a VXLAN device with its VNI. To be
 * asked in front of a change and behind it.
 * zevpn_message_applied(): both for a link message, by what the device was in front
 * of it and by what it is now, if a look can find something else there.
 * zevpn_look_due(): the round behind an event, now. First each marked one claims
 * the VLAN it is on or gives it up, then it is decided who has each VLAN of which
 * that changed (zebra_evpn_claim.h), which marks those that gain or lose one, and
 * then each marked one has its look. A look changes neither, so the order of the
 * looks makes no difference. A mark that a look sets has the next round. What is
 * settled behind the looks comes last.
 * zevpn_look_ask(): a round is due, without a mark.
 */
struct zevpn_dev_intake;

/*
 * What a look reads of an interface itself. What a link message changes besides
 * is in the record of the device. The VLAN of a VNI, its state and its group are
 * the VNI's: who writes them marks it (zevpn_due_vni()).
 */
struct zevpn_if_facts {
	ifindex_t ifindex;
	/* compared, never read. NULL: zebra has no interface of the index */
	const struct interface *ifp;
	enum zebra_iftype kind;
	bool up;
	const struct vrf *vrf;
	struct ethaddr mac;
	/* below a VLAN device or a MAC-VLAN */
	ifindex_t link_ifindex;
	const struct interface *link;
	/* of a VLAN device */
	vlanid_t vlan;
	/* of a bridge */
	bool filters;
	/* of a port: its bridge as the kernel named it and as zebra has it, and its stay there */
	ifindex_t bridge_ifindex;
	const struct interface *bridge;
	uint32_t stay;
};
extern struct zevpn_if_facts zevpn_if_facts_of(ifindex_t ifindex);
extern void zevpn_message_applied(const struct zevpn_if_facts *before,
				  const struct zevpn_dev_intake *dev);

extern void zevpn_due(const struct zevpn_binding *binding);
extern void zevpn_due_vni(vni_t vni);
extern void zevpn_due_all(bool asked);
extern void zevpn_due_asked(const struct zevpn_binding *binding);
extern void zevpn_touched(ifindex_t ifindex);
extern void zevpn_look_due(void);
extern void zevpn_look_ask(void);
/*
 * The interface is about to end, or to be one of another kind. Its index and its
 * zebra_if are still there. The L2 instances whose VXLAN device it is end first,
 * freed: the kernel is asked for nothing then. All others that stand on it let it
 * go and are marked. bgpd hears of it by the look, and nothing if they stand on
 * its successor then.
 */
extern void zevpn_interface_ends(const struct interface *ifp, bool freed);

/*
 * The endpoint of an instance (zebra_evpn_endpoint.h): from which address
 * its tunnels start and to which group it floods. What its users were
 * given is the pair the instance holds, what the records of the devices
 * say now is computed when somebody asks.
 *
 * zevpn_ep_now(): the endpoint of now.
 * zevpn_ep_bridge_settled(): whether the bridge of its device is settled,
 * else no look touches the pair.
 * zevpn_ep_look(): compares the pair with the endpoint of now and has the
 * effects of a difference, true if the pair is another one. It is a part of the
 * look of the instance, which tells bgpd behind it. It is the one writer of the
 * pair and does nothing without a difference.
 * zevpn_ep_show(): the endpoint of now as the object "endpoint" of json, or
 * as text if that is NULL. no_device is the reason why the instance has no
 * device, if it has none.
 */
extern struct zevpn_ep zevpn_ep_now(const struct zevpn_binding *binding);
extern bool zevpn_ep_bridge_settled(const struct zevpn_binding *binding);
extern bool zevpn_ep_look(const struct zevpn_binding *binding);
extern void zevpn_ep_show(const struct zevpn_binding *binding, const char *no_device,
			  struct vty *vty, struct json_object *json);

/* The L2 instances on the VXLAN device ifp, that of vni alone unless it is 0: a darr the caller frees */
extern struct zebra_evpn **zevpn_l2_on_device(const struct interface *ifp, vni_t vni);

/* The interface is freed: no binding names it, zevpn_interface_ends() was in front */
extern void zevpn_free_walk(const struct interface *ifp);

/* fn for each instance, L2 and L3, that is bound to the VXLAN device ifp */
extern void zevpn_bindings_walk(const struct interface *ifp,
				void (*fn)(const struct zevpn_binding *binding,
					   const struct interface *ifp));

/*
 * The selection of the EVPN VRF may have changed (zevpn_domain_select()): it
 * takes a new change mark where the source of the pulls (its number, EVPN
 * on) changed since the last settle.
 */
extern void zevpn_source_settle(void);

/*
 * What the remote MAC writes of a VXLAN device and a VNI use, each fact
 * given wherever it exists, and the first gap in today's order. With no
 * gap, tuple names (bridge ifindex, FDB VLAN, VXLAN ifindex, VNI), else it
 * is all zero (NONE).
 */
enum zevpn_gap {
	ZEVPN_GAP_NONE,
	ZEVPN_GAP_NO_DEVICE,
	ZEVPN_GAP_NO_INFO,
	ZEVPN_GAP_NO_BRIDGE,
	ZEVPN_GAP_NO_VNI_ENTRY,
	ZEVPN_GAP_VLAN_UNMAPPED,
	/* the pulls only */
	ZEVPN_GAP_NO_INSTANCE,
	ZEVPN_GAP_EVPN_OFF,
};

struct zevpn_tuple {
	ifindex_t bridge;
	vlanid_t vid;
	ifindex_t vxlan;
	vni_t vni;
};

struct zebra_if;
struct zebra_vxlan_vni;

struct zevpn_facts {
	struct interface *ifp;
	struct zebra_if *zif;
	struct interface *br_ifp;
	struct zebra_vxlan_vni *vnip;
	vlanid_t fdb_vid;
	bool vlan_unmapped;
	enum zevpn_gap gap;
	struct zevpn_tuple tuple;
};

extern struct zevpn_facts zevpn_dev_facts(struct interface *ifp, vni_t vni);
/*
 * The same of the place that an instance has, without the entry of its VNI: also
 * between an event and the look behind it, when the devices say something else.
 */
extern struct zevpn_facts zevpn_binding_facts(const struct zevpn_binding *binding);
extern struct zevpn_facts zevpn_l2_dev_facts(const struct zebra_evpn *zevpn);
/* fn once for each L2 instance that came to another bridge or VLAN since the last call */
extern void zevpn_moved_take(void (*fn)(struct zebra_evpn *zevpn));
/* fn for each L2 instance at the place, for ZOWN_EVERY_VLAN for each one on its bridge */
struct zown_place;
extern void zevpn_l2_at(const struct zown_place *place,
			void (*fn)(struct zebra_evpn *zevpn, void *arg), void *arg);

/*
 * The pulls. zevpn_l2_target(): the facts of the VNI's current instance
 * with its change mark, the gap "no instance" or, while EVPN is off,
 * "EVPN off" with the selection's mark. zevpn_dev_target(): the facts of
 * the interface of that index in zebra's namespace, no mark.
 */
struct zevpn_target {
	struct zevpn_facts facts;
	uint64_t mark;
};

extern struct zevpn_target zevpn_l2_target(vni_t vni);
extern struct zevpn_facts zevpn_dev_target(ifindex_t ifindex, vni_t vni);

/*
 * The devices that an L2 instance of the VNI gets by a look now, also of a VNI that
 * has none: for who serves with EVPN off too, and may ask in front of the look behind
 * an event. The choice is that of zevpn_place_decide(), so nobody has another SVI than
 * the instance.
 */
struct zevpn_l2_devices {
	/* how many VXLAN devices have the VNI. Only one gives the rest, NULL and 0 for none */
	unsigned int carriers;
	struct interface *bridge;
	/* of the bridge's rows, 0 while it does not filter */
	vlanid_t vlan;
	/* up or down, in any VRF */
	struct interface *svi;
	/* in the tenant's VRF: the SVI, or one that can become it while none is up */
	struct interface *link;
};
/* tenant_vrf: the name of the bridge domain's VRF, NULL: it has no tenant now */
extern struct zevpn_l2_devices zevpn_l2_devices_now(vni_t vni, const char *tenant_vrf);

/*
 * The last call of zebra's EVPN end: every binding still live ends, the
 * requester classes end with no callback, later requests are refused and
 * later results dropped.
 */
extern void zevpn_adapter_terminate(void);

/*
 * The records of kernel devices, one per index of zebra's namespace, as the
 * queued link contexts show them.
 */

/* A queued link context's step: its class and changes, the record before and after */
struct zevpn_dev_intake {
	enum zevpn_dev_class dev_class;
	uint32_t changes;
	bool had_record;
	struct zevpn_dev_record before;
	bool has_record;
	struct zevpn_dev_record after;
};

/* Take a queued link context (install, update or delete of any family) */
extern struct zevpn_dev_intake zevpn_dev_intake(const struct zebra_dplane_ctx *ctx);

/* The operations a family is counted by */
enum zevpn_dev_count_op {
	ZEVPN_DEV_COUNT_INSTALL,
	ZEVPN_DEV_COUNT_DELETE,
	ZEVPN_DEV_COUNT_UPDATE,
	ZEVPN_DEV_COUNT_OPS,
};

struct zevpn_dev_stats {
	uint64_t classes[ZEVPN_DEV_CLASSES];
	/* by the bit of a ZEVPN_DEV_CHG_ flag */
	uint64_t changes[ZEVPN_DEV_CHANGES];
	/* every context the intake took, by family and operation */
	uint64_t families[UINT8_MAX + 1][ZEVPN_DEV_COUNT_OPS];
	/* unseen attachments bound and lost, entries of the reverse index visited */
	uint64_t resolved;
	uint64_t lost;
	uint64_t visits;
};

extern const struct zevpn_dev_stats *zevpn_dev_stats(void);

/*
 * What a record says that decides on a device's place in a bridge is another
 * thing than before: it was made, it ended or is that of another device now, its
 * name, its kind, its attachment, its slave type, or the mode of a VXLAN device.
 * zebra's interface is still the one before: whoever is told looks behind the
 * message. A master that comes or goes is told alone, not the devices it had.
 */
DECLARE_HOOK(zevpn_dev_changed, (ifindex_t ifindex, const struct zevpn_dev_intake *in),
	     (ifindex, in));

/* The record of ifindex, NULL for none. It is good until the next message */
extern const struct zevpn_dev_record *zevpn_dev_record_of(ifindex_t ifindex);
/*
 * Whether the tunnels of the VXLAN device start in another namespace, as its last
 * message says: no instance has such a device. This is the one answer to that.
 */
extern bool zevpn_dev_link_is_away(const struct interface *vxlan);

/* Every record, by ascending index */
extern void zevpn_dev_walk(void (*fn)(const struct zevpn_dev_record *record, void *arg), void *arg);

/* The incarnation of the record of ifindex, 0 for none */
extern int64_t zevpn_dev_live_incarnation(ifindex_t ifindex);

/*
 * Whether zebra has seen the device of ifindex down, or not running, since
 * the last call. A device that was not has kept its rows.
 */
extern bool zevpn_dev_take_down(ifindex_t ifindex);

/*
 * The VLANs of the VXLAN devices and of the bonds of segments in a bridge as
 * zebra has last seen them (zebra_evpn_port.h). The intake makes and ends the
 * part of a device with its attachment, that of a bond with its segment too. The
 * adapter asks the dataplane for them by itself, and tells the segment's loop when
 * they or the reason to doubt them are others.
 *
 * zevpn_port_bell(): the kernel told something about the VLANs of the device
 * ifindex. It is asked soon, what the message says is not looked at.
 * zevpn_port_answer(): a question of dplane_port_vlan_read() is back, read or
 * not. The context stays the caller's.
 * zevpn_port_segment(): a segment came to the device ifindex or left it.
 * zebra_evpn_es_dp_port(): what the kernel said of the segment's port, none of the
 * rest of *vlans (zevpn_port_vlans()).
 * zevpn_port_view_of(): the VXLAN device ifindex as a reader sees it, false
 * if the record of that index is none. The view is good until the next
 * message or answer is handled.
 * zevpn_port_blocked(): the VLAN is blocked there by the last answer. A port or
 * a VLAN without one counts as forwarding, as the kernel begins with it.
 */
extern void zevpn_port_bell(ifindex_t ifindex);
extern void zevpn_port_answer(struct zebra_dplane_ctx *ctx);
extern void zevpn_port_segment(ifindex_t ifindex);
extern void zebra_evpn_es_dp_port(const struct zebra_evpn_es *es, struct zevpn_dp_vlans *vlans);
extern bool zevpn_port_view_of(ifindex_t ifindex, struct zevpn_port_view *view);
extern bool zevpn_port_blocked(ifindex_t ifindex, vlanid_t vlan);

/*
 * Tagged dataplane requests. A requester class registers once, at start,
 * with the function its results go to: the class number, 0 when the table
 * is full or zebra ends (the requester then has no class). Each request
 * gets an id of its class, never 0, and its one result goes to result
 * with that id, after the result loop's translation and before scripting
 * and today's dispatch. result may publish again. It must not keep the
 * context. A NULL result is refused: no class.
 */
typedef void (*zevpn_req_result_fn)(uint32_t id, struct zebra_dplane_ctx *ctx, void *arg);

extern uint8_t zevpn_req_register(zevpn_req_result_fn result, void *arg);
/*
 * room is called behind each result of the class, also behind one that nobody
 * waits for any more: one request less is out, see zevpn_req_held().
 */
extern void zevpn_req_on_room(uint8_t cls, void (*room)(void *arg));

/*
 * A request of class cls: its id, 0 when it was refused, in which case nothing
 * was published and no result comes. This one is about zebra's own tc filters
 * at the hooks of the device ifindex: filter for a put and a delete, else
 * NULL. The answer is in dplane_ctx_get_tc_own() of the result's context: ENODATA
 * when the kernel was not asked, as the device ended first.
 */
extern uint32_t zevpn_req_tc(uint8_t cls, enum dplane_tc_own_ask ask, ifindex_t ifindex,
			     const struct zebra_tc_own *filter);
/* The same for accepts of a port, by enum zebra_tc_vlan_place, at most DPLANE_TC_OWN_ACCEPTS. */
extern uint32_t zevpn_req_tc_vlans(uint8_t cls, ifindex_t ifindex,
				   const struct zebra_tc_vlans_write vlans[]);

/*
 * The same for the VXLAN device's row of a MAC. The answer is in
 * dplane_ctx_get_fdb_dev() of the result's context.
 */
extern uint32_t zevpn_req_fdb_dev(uint8_t cls, const struct zfdb_key *key,
				  const struct zfdb_dev_wish *wish, bool ours);

/*
 * The same for the bridge's row, with the words for a remote FIB. The answer
 * is in dplane_ctx_get_fdb_br() of the result's context.
 */
extern uint32_t zevpn_req_fdb_br(uint8_t cls, const struct zfdb_key *key,
				 const struct zfdb_br_operation *op, const struct zfdb_br_say *say,
				 unsigned int n_say);

/*
 * The same for the neighbor row of an address on an SVI. The answer is in
 * dplane_ctx_get_neigh_set() of the result's context.
 */
extern uint32_t zevpn_req_neigh(uint8_t cls, const struct zfdb_key *key,
				const struct zneigh_wish *wish);

/*
 * The same for the flood entry of a VTEP. The answer is in dplane_ctx_get_status()
 * and dplane_ctx_get_errno() of the result's context.
 */
extern uint32_t zevpn_req_vtep(uint8_t cls, const struct zfdb_key *key, bool add);

/*
 * The same for the FDB next hop or group at a number. The answer is in
 * dplane_ctx_get_nh_fdb_set() of the result's context.
 */
extern uint32_t zevpn_req_nh_fdb(uint8_t cls, uint32_t number, const struct znh_operation *op);

/* Where the request id is on its way */
extern struct zreq_look zevpn_req_look(uint8_t cls, uint32_t id);

/*
 * The requester lost interest in id: its result is counted and dropped. The
 * kernel gets the request all the same, unless its device ends first.
 */
extern void zevpn_req_forget(uint8_t cls, uint32_t id);

/*
 * The result loop's routing point: true when ctx carries a class, which
 * then went to its registration or was counted and dropped. The context
 * stays the caller's.
 */
extern bool zevpn_req_route(struct zebra_dplane_ctx *ctx);

/* Results of cls counted and dropped (cls 0: of no registered class) */
extern uint64_t zevpn_req_discarded(uint8_t cls);
/* Ids of cls still owed a result */
extern uint32_t zevpn_req_held(uint8_t cls);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_EVPN_ADAPTER_H */
