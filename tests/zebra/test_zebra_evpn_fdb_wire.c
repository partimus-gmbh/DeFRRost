// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What zebra writes to the VXLAN device for a MAC, for each change of its
 * tables: all of zebra but its main(), with a dataplane that answers what the
 * test says.
 *
 * Each step has the writes in their order, the device's row behind them and
 * the state of the row's object, written down by hand. The device's writes
 * are "dev .7" for the VTEP 192.0.2.7, "dev group" and "dev none", with
 * "static" for a row that does not move. "put" and "del" are the bridge's.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <linux/if.h>
#include <linux/rtnetlink.h>

#include "lib/command.h"
#include "lib/debug.h"
#include "lib/frrevent.h"
#include "lib/if.h"
#include "lib/lib_vty.h"
#include "lib/memory.h"
#include "lib/mpls.h"
#include "lib/northbound.h"
#include "lib/printfrr.h"
#include "lib/privs.h"
#include "lib/vrf.h"
#include "lib/vty.h"
#include "lib/yang.h"

#include "zebra/debug.h"
#include "zebra/interface.h"
#include "zebra/rib.h"
#include "zebra/table_manager.h"
#include "zebra/zebra_backend.h"
#include "zebra/zebra_dplane.h"
#include "zebra/zebra_evpn.h"
#include "zebra/zebra_evpn_adapter_dev.h"
#include "zebra/zebra_evpn_adv.h"
#include "zebra/zebra_evpn_domain.h"
#include "zebra/zebra_evpn_fdb_wire.h"
#include "zebra/zebra_evpn_mac.h"
#include "zebra/zebra_evpn_mh.h"
#include "zebra/zebra_evpn_neigh.h"
#include "zebra/zebra_evpn_rcv.h"
#include "zebra/zebra_evpn_vxlan.h"
#include "zebra/zebra_l2.h"
#include "zebra/zebra_l2_bridge_if.h"
#include "zebra/zebra_mpls.h"
#include "zebra/zebra_neigh.h"
#include "zebra/zebra_ns.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_services.h"
#include "zebra/zebra_vrf.h"
#include "zebra/zebra_vxlan.h"
#include "zebra/zebra_vxlan_if.h"
#include "zebra/zebra_vxlan_private.h"
#include "zebra/zserv.h"

/* what zebra/main.c has for the rest of zebra */
struct zebra_privs_t zserv_privs;
uint32_t rt_table_main_id = RT_TABLE_MAIN;
uint32_t rcvbufsize = 128 * 1024;

void zebra_main_router_started(void)
{
}

void zebra_finalize(struct event *event)
{
	_exit(1);
}

static int failed;

/* the writes since the last check, the device's row, and what is unanswered */
static char ops[1024];
static char row[64] = "none";
static struct zebra_dplane_ctx *asked[64];
static unsigned int n_asked;
/* the errno the kernel has for a write of the device's row, 0: it takes it */
static int refuses;
/* the VNI has no VLAN: nothing is written to the bridge, "put" and "del" are not wanted */
static bool no_vlan;
/* what the domain says of a default gateway's MAC */
static bool gateway_static;

static void op(const char *fmt, ...) PRINTFRR(1, 2);

static void op(const char *fmt, ...)
{
	size_t used = strlen(ops);
	va_list ap;

	if (used)
		used += snprintfrr(ops + used, sizeof(ops) - used, ", ");
	va_start(ap, fmt);
	vsnprintfrr(ops + used, sizeof(ops) - used, fmt, ap);
	va_end(ap);
}

static const char *wish_text(const struct zfdb_dev_wish *wish)
{
	static char buf[64];

	if (wish->to == ZFDB_DEV_TO_NONE)
		return "none";
	if (wish->to == ZFDB_DEV_TO_GROUP)
		snprintfrr(buf, sizeof(buf), "group");
	else
		snprintfrr(buf, sizeof(buf), ".%u", ntohl(wish->vtep.ipaddr_v4.s_addr) & 0xff);
	if (wish->is_static)
		strlcat(buf, " static", sizeof(buf));
	return buf;
}

__typeof__(dplane_tagged_enqueue) __wrap_dplane_tagged_enqueue;
__typeof__(dplane_rem_mac_add) __wrap_dplane_rem_mac_add;
__typeof__(dplane_rem_mac_del) __wrap_dplane_rem_mac_del;
__typeof__(dplane_nh_fdb_del) __wrap_dplane_nh_fdb_del;

void __wrap_dplane_tagged_enqueue(struct zebra_dplane_ctx **ctx)
{
	assert(dplane_ctx_get_op(*ctx) == DPLANE_OP_FDB_DEV_SET && n_asked < array_size(asked));
	op("dev %s", wish_text(&dplane_ctx_get_fdb_dev(*ctx)->wish));
	asked[n_asked++] = *ctx;
	*ctx = NULL;
}

enum zebra_dplane_result __wrap_dplane_rem_mac_add(const struct interface *ifp,
						   const struct interface *bridge_ifp,
						   vlanid_t vid, const struct ethaddr *mac,
						   vni_t vni, struct ipaddr *vtep_ip, bool sticky,
						   uint32_t nhg_id, bool was_static)
{
	op("put");
	return ZEBRA_DPLANE_REQUEST_QUEUED;
}

enum zebra_dplane_result __wrap_dplane_rem_mac_del(const struct interface *ifp,
						   const struct interface *bridge_ifp,
						   vlanid_t vid, const struct ethaddr *mac,
						   vni_t vni, struct ipaddr *vtep_ip)
{
	op("del");
	return ZEBRA_DPLANE_REQUEST_QUEUED;
}

enum zebra_dplane_result __wrap_dplane_nh_fdb_del(uint32_t nh_id)
{
	if (zebra_evpn_mh_is_fdb_nh(nh_id) && CHECK_FLAG(nh_id, EVPN_NHG_ID_TYPE_BIT))
		op("group ends");
	return ZEBRA_DPLANE_REQUEST_QUEUED;
}

__typeof__(zsvc_vni_default_gateway_as_static) __wrap_zsvc_vni_default_gateway_as_static;

bool __wrap_zsvc_vni_default_gateway_as_static(vni_t vni)
{
	return gateway_static;
}

__typeof__(zsvc_adv_begin) __wrap_zsvc_adv_begin, __real_zsvc_adv_begin;
__typeof__(zsvc_adv_warn_delay) __wrap_zsvc_adv_warn_delay;

/* a disagreement of the services waits for its warning, and one was looked for */
static bool warning_waits, warning_due;

void __wrap_zsvc_adv_begin(bool all, bool commit)
{
	if (all)
		warning_due = true;
	__real_zsvc_adv_begin(all, commit);
}

long __wrap_zsvc_adv_warn_delay(void)
{
	return warning_waits ? 0 : -1;
}

static int count_objects(void *arg, struct memgroup *mg, struct memtype *mt)
{
	if (mt && strmatch(mt->name, "EVPN FDB row of a VXLAN device"))
		*(size_t *)arg = mt->n_alloc;
	return 0;
}

/* The objects of all devices, also of one that is gone */
static size_t objects(void)
{
	size_t n = 0;

	qmem_walk(count_objects, &n);
	return n;
}

static int no_results(struct dplane_ctx_list_head *ctxs)
{
	return 0;
}

/* What zebra has queued for itself so far is done */
static void work_done(struct event *event)
{
	*(bool *)EVENT_ARG(event) = true;
}

static void work(void)
{
	struct event *t = NULL;
	struct event event;
	bool done = false;

	event_add_event(zrouter.master, work_done, &done, 0, &t);
	while (!done && event_fetch(zrouter.master, &event))
		event_call(&event);
}

/* The kernel answers all it was asked, as the operation's result says */
static void answer(void)
{
	unsigned int i, n = n_asked;

	n_asked = 0;
	for (i = 0; i < n; i++) {
		struct dplane_fdb_dev *set = dplane_ctx_get_fdb_dev(asked[i]);
		bool wished = set->wish.to != ZFDB_DEV_TO_NONE;

		set->result.outcome = refuses && wished ? ZFDB_DEV_REFUSED
				      : wished		? ZFDB_DEV_STANDS
							: ZFDB_DEV_NO_ROW;
		set->result.err = wished ? refuses : 0;
		strlcpy(row, refuses ? "none" : wish_text(&set->wish), sizeof(row));
		assert(zevpn_req_route(asked[i]));
		dplane_ctx_fini(&asked[i]);
	}
}

static struct interface *br, *vx, *vx2, *access_port, *bond;
static struct zebra_evpn *evpn;
static const struct ethaddr addr = { { 0x00, 0x00, 0x5e, 0x00, 0x53, 0x01 } };

/*
 * want as the VNI has a VLAN or none: without one the bridge gets no new entry,
 * and no delete in front of one ("+del"). The ends of old ones are asked for.
 */
static const char *wanted(const char *want)
{
	static char buf[256];
	char all[256], *part, *rest = all;

	buf[0] = '\0';
	strlcpy(all, want, sizeof(all));
	while ((part = strsep(&rest, ","))) {
		part += strspn(part, " ");
		if (!*part || (no_vlan && (strmatch(part, "put") || part[0] == '+')))
			continue;
		if (buf[0])
			strlcat(buf, ", ", sizeof(buf));
		strlcat(buf, part + strspn(part, "+"), sizeof(buf));
	}
	return buf;
}

static void check(const char *name, const char *want_ops, const char *want_row,
		  const char *want_object)
{
	static const char *const states[] = { "none", "due", "out", "settled", "hold", "stopped" };
	const struct zfdb_dev_obj *obj;
	const char *state;
	bool ok;

	want_ops = wanted(want_ops);

	work();
	answer();
	work();
	obj = zfdb_dev_find(evpn->binding->vxlan_if, evpn->vni, &addr);
	state = states[obj ? obj->state : ZFDB_DEV_NONE];
	ok = strmatch(ops, want_ops) && strmatch(row, want_row) && strmatch(state, want_object) &&
	     !n_asked;
	printf("%s%s: %s\n", no_vlan ? "without a VLAN, " : "", name, ok ? "OK" : "failed");
	if (!ok) {
		printf("  got:  %s | %s | %s\n  want: %s | %s | %s\n", ops, row, state, want_ops,
		       want_row, want_object);
		failed = 1;
	}
	ops[0] = '\0';
}

static struct interface *dev_new(const char *name, enum zebra_iftype type)
{
	static ifindex_t next_index = 100;
	struct interface *ifp = if_get_by_name(name, VRF_DEFAULT, VRF_DEFAULT_NAME);
	struct zebra_if *zif = ifp->info;

	if_set_index(ifp, next_index++);
	zebra_ns_link_ifp(zebra_ns_get(), ifp);
	zif->zif_type = type;
	SET_FLAG(ifp->status, ZEBRA_INTERFACE_ACTIVE);
	ifp->flags = IFF_UP | IFF_RUNNING | IFF_LOWER_UP;
	return ifp;
}

/* The kernel says something about the device: only its record hears it */
static void says(struct interface *ifp, bool lives)
{
	struct zebra_dplane_ctx *ctx = dplane_ctx_alloc();

	dplane_ctx_set_op(ctx, lives ? DPLANE_OP_INTF_INSTALL : DPLANE_OP_INTF_DELETE);
	dplane_ctx_set_status(ctx, ZEBRA_DPLANE_REQUEST_QUEUED);
	dplane_ctx_set_ifname(ctx, ifp->name);
	dplane_ctx_set_ifindex(ctx, ifp->ifindex);
	dplane_ctx_set_ifp_vrf_id(ctx, VRF_DEFAULT);
	dplane_ctx_set_ifp_family(ctx, AF_UNSPEC);
	dplane_ctx_set_ifp_zif_type(ctx, ((struct zebra_if *)ifp->info)->zif_type);
	dplane_ctx_set_ifp_flags(ctx, ifp->flags);
	zevpn_dev_intake(ctx);
	dplane_ctx_fini(&ctx);
}

static struct interface *vxlan_new(const char *name, vni_t vni)
{
	struct interface *ifp = dev_new(name, ZEBRA_IF_VXLAN);
	struct zebra_if *zif = ifp->info;

	zif->l2info.vxl.vni_info.iftype = ZEBRA_VXLAN_IF_VNI;
	zif->l2info.vxl.vni_info.vni.vni = vni;
	zif->l2info.vxl.vni_info.vni.access_vlan = 10;
	zif->zif_slave_type = ZEBRA_IF_SLAVE_BRIDGE;
	zif->brslave_info.bridge_ifindex = br->ifindex;
	zebra_l2_port_bridge_set(zif, br);
	says(ifp, true);
	return ifp;
}

static struct ipaddr vtep(uint8_t last)
{
	struct ipaddr ip = { .ipa_type = IPADDR_V4 };

	ip.ipaddr_v4.s_addr = htonl(0xc0000200 | last);
	return ip;
}

static const esi_t far = { { 0x00, 1, 2, 3, 4, 5, 6, 7, 8, 9 } };
static const esi_t own = { { 0x00, 9, 8, 7, 6, 5, 4, 3, 2, 1 } };

static uint32_t sequence;

/* A route of the MAC from 192.0.2.last, or for a segment */
static void route(uint8_t last, uint8_t flags, const esi_t *esi)
{
	struct ipaddr ip = vtep(last);

	zebra_evpn_mac_remote_macip_add(evpn, &addr, &ip, flags, ++sequence, esi);
}

static struct zebra_mac *mac(void)
{
	return zebra_evpn_mac_lookup(evpn, &addr);
}

static void route_goes(void)
{
	zebra_evpn_rem_mac_del(evpn, mac());
}

/* The bridge has learned it on the port */
static void learned(struct interface *ifp)
{
	zebra_evpn_add_update_local_mac(evpn, ifp, &addr, 10, false, false, false, mac());
}

static void segment_vtep(const esi_t *esi, uint8_t last, bool there)
{
	struct ipaddr ip = vtep(last);

	if (there)
		zebra_evpn_remote_es_add(esi, &ip, ZAPI_ES_VTEP_FLAG_NEXT_HOP, 0, 0, 1);
	else
		zebra_evpn_remote_es_del(esi, &ip, 1);
}

static void places(void)
{
	route(7, 0, zero_esi);
	check("a route comes", "dev .7, put", ".7", "settled");
	route(8, 0, zero_esi);
	check("from another VTEP", "dev .8, put", ".8", "settled");
	route(8, ZEBRA_MACIP_TYPE_STICKY, zero_esi);
	check("it is static now", "dev .8 static, put", ".8 static", "settled");
	route(8, 0, zero_esi);
	check("and not any more", "+del, dev .8, put", ".8", "settled");

	learned(access_port);
	check("a host has it here", "dev none", "none", "none");
	learned(access_port);
	check("it speaks again", "", "none", "none");
	route(7, 0, zero_esi);
	check("it is behind the VTEP again", "dev .7, put", ".7", "settled");

	segment_vtep(&far, 7, true);
	route(7, 0, &far);
	check("a route with a segment", "del, dev group, put", "group", "settled");
	learned(access_port);
	check("a host of a segment is here", "dev none", "none", "none");
	route(7, 0, &far);
	check("on the segment again", "del, dev group, put", "group", "settled");
	segment_vtep(&far, 7, false);
	check("the segment's last VTEP goes", "del, dev none, group ends", "none", "none");
	segment_vtep(&far, 7, true);
	check("the VTEP is back", "dev group, put", "group", "settled");
	route(7, 0, zero_esi);
	check("the route has no segment any more", "del, dev .7, put", ".7", "settled");
	route_goes();
	check("the route goes", "del, dev none", "none", "none");
	check("nothing happens", "", "none", "none");
}

static void frozen(void)
{
	zebra_vrf_get_evpn()->dad_freeze = true;
	route(7, 0, zero_esi);
	check("a MAC before it is a duplicate", "dev .7, put", ".7", "settled");
	mac()->dad_duplicate = true;
	zebra_evpn_mac_dad_policy(evpn, mac(), false);
	check("duplicates are held still", "del, dev none", "none", "none");
	route(8, 0, zero_esi);
	check("its route changes", "dev none", "none", "none");
	zebra_evpn_mac_dad_release(evpn, mac());
	check("it is a duplicate no more", "dev .8, put", ".8", "settled");
	route_goes();
	check("the route goes behind it", "del, dev none", "none", "none");
	zebra_vrf_get_evpn()->dad_freeze = false;
}

static void own_segment(void)
{
	struct zebra_if *zif = bond->info;
	esi_t mine = own;

	zebra_evpn_if_init(zif);
	zebra_evpn_mh_redirect_off(NULL, true);
	zebra_evpn_es_type0_esi_update(zif, &mine);
	segment_vtep(&own, 7, true);
	route(7, 0, zero_esi);
	check("a MAC of a VTEP", "dev .7, put", ".7", "settled");
	zebra_evpn_proc_sync_mac_update(evpn, &addr, 0, NULL, ZEBRA_MACIP_TYPE_SYNC_PATH,
					++sequence, &own);
	check("it is on the own segment", "dev none", "none", "none");
	zebra_evpn_es_if_oper_state_change(zif, false);
	check("the segment's link goes", "dev group, put", "group", "settled");
	zebra_evpn_es_if_oper_state_change(zif, true);
	/* the bond is in no bridge: the port's row is refused, the network's goes */
	check("the link is back", "del, dev none", "none", "none");
	zebra_evpn_es_if_oper_state_change(zif, false);
	check("it goes again", "dev group, put", "group", "settled");
	segment_vtep(&own, 7, false);
	check("the peer leaves the segment", "del, dev none, group ends", "none", "none");
	segment_vtep(&own, 7, true);
	check("and is on it again", "dev group, put", "group", "settled");
	zebra_evpn_del_local_mac(evpn, mac(), true);
	check("the MAC of the segment goes", "dev none", "none", "none");
	zebra_evpn_es_if_oper_state_change(zif, true);
	zebra_evpn_mh_redirect_off(NULL, false);
	check("nobody has it", "", "none", "none");
}

static struct ipaddr host(uint8_t last)
{
	struct ipaddr ip = { .ipa_type = IPADDR_V4 };

	ip.ipaddr_v4.s_addr = htonl(0xc6336400 | last);
	return ip;
}

static struct zebra_neigh *neighbor(uint8_t last)
{
	struct ipaddr ip = host(last);

	return zebra_evpn_neigh_lookup(evpn, &ip);
}

/* A peer of the segment says that it has the MAC, or an address of it */
static void peer_has_mac(uint8_t flags)
{
	zebra_evpn_proc_sync_mac_update(evpn, &addr, 0, NULL, ZEBRA_MACIP_TYPE_SYNC_PATH | flags,
					++sequence, &own);
}

static void peer_has_address(uint8_t last, uint8_t flags)
{
	struct ipaddr ip = host(last);

	zebra_evpn_proc_sync_neigh_update(evpn, neighbor(last), IPADDRSZ(&ip), &ip,
					  ZEBRA_MACIP_TYPE_SYNC_PATH | flags, 0, ++sequence, &own,
					  mac());
}

/* The MAC of a host on the own segment, whose link is down: static by a peer or not */
static void static_by_a_peer(void)
{
	struct zebra_if *zif = bond->info;
	esi_t mine = own;

	zebra_evpn_mh_redirect_off(NULL, true);
	zebra_evpn_mh_mac_holdtime_update(NULL, 0, false);
	zebra_evpn_es_if_oper_state_change(zif, false);
	peer_has_mac(0);
	/* the port's row waits for the segment's entry of the VNI, the network's too */
	check("a peer has a MAC of the segment that is down", "dev group", "group", "settled");
	zebra_evpn_sync_mac_del(mac());
	while (event_is_scheduled(mac()->hold_timer))
		work();
	check("the peer has it no more, and the hold ends", "dev group, dev none", "none", "none");
	peer_has_mac(ZEBRA_MACIP_TYPE_PROXY_ADVERT);
	check("a peer speaks for it", "dev group", "group", "settled");
	/* the port's entry is changed to one that does not move, and back */
	zebra_evpn_add_update_local_mac(evpn, bond, &addr, 10, true, true, true, mac());
	check("its port's entry is sticky", "dev group static", "group static", "settled");
	zebra_evpn_add_update_local_mac(evpn, bond, &addr, 10, false, true, true, mac());
	check("its port's entry is not sticky", "dev group", "group", "settled");
	zebra_evpn_sync_mac_del(mac());
	check("and does not any more", "dev none", "none", "none");

	peer_has_address(1, ZEBRA_MACIP_TYPE_PROXY_ADVERT);
	check("a peer has an address of it", "dev group", "group", "settled");
	zebra_evpn_sync_neigh_del(neighbor(1));
	check("the address is not the peer's any more", "dev none", "none", "none");
	peer_has_address(1, ZEBRA_MACIP_TYPE_PROXY_ADVERT);
	check("it is again", "dev group", "group", "settled");
	zebra_evpn_neigh_del(evpn, neighbor(1));
	check("the neighbor goes", "dev none", "none", "none");

	peer_has_mac(0);
	peer_has_address(1, 0);
	check("a peer has the MAC with an address", "dev group", "group", "settled");
	/* a row without a mark of zebra: the host has moved */
	zebra_vxlan_dp_network_mac_add(vx, br, &mac()->macaddr, 0, evpn->vni, 0, false, false,
				       NULL);
	check("the kernel has it behind the network", "dev none", "none", "none");
	zebra_evpn_neigh_del(evpn, neighbor(1));
	zebra_evpn_mac_del(evpn, mac());
	check("its neighbor goes", "", "none", "none");
	peer_has_mac(0);
	check("the peer has the MAC again", "dev group", "group", "settled");
	zebra_evpn_mac_clear_sync_info(mac());
	check("what the peers said is forgotten", "dev none", "none", "none");
	zebra_evpn_del_local_mac(evpn, mac(), true);
	check("the MAC goes too", "", "none", "none");

	zebra_evpn_es_if_oper_state_change(zif, true);
	peer_has_mac(0);
	check("a peer has a MAC of the segment that is up", "", "none", "none");
	/* the port is in no bridge: nobody flushes the MAC */
	zebra_evpn_es_type0_esi_update(zif, NULL);
	check("the segment has no port any more", "dev group", "group", "settled");
	zebra_evpn_es_type0_esi_update(zif, &mine);
	check("the segment has a port that is up", "dev none", "none", "none");
	zebra_evpn_del_local_mac(evpn, mac(), true);
	zebra_evpn_mh_redirect_off(NULL, false);
	check("the segment is empty", "", "none", "none");
}

/* The MAC stays for a neighbor when its route goes */
static void kept_by_a_neighbor(void)
{
	struct ipaddr near_ip = host(1), far_ip = host(2), ip = vtep(7);

	route(7, 0, zero_esi);
	zebra_evpn_local_neigh_update(evpn, br, &near_ip, &addr, false, false, false);
	check("a neighbor here has the MAC of a VTEP", "dev .7, put", ".7", "settled");
	route_goes();
	check("its route goes, the MAC stays", "del, dev none", "none", "none");
	route(7, 0, zero_esi);
	zebra_evpn_neigh_remote_macip_add(evpn, &far_ip, mac(), &ip, 0, 0, sequence);
	route_goes();
	check("a neighbor of the VTEP has it too", "dev .7, put", ".7", "settled");
	zebra_evpn_neigh_del(evpn, neighbor(2));
	zebra_evpn_deref_ip2mac(evpn, mac());
	check("the VTEP's neighbor goes", "del, dev none", "none", "none");
	zebra_evpn_neigh_del(evpn, neighbor(1));
	zebra_evpn_mac_del(evpn, mac());
	check("the MAC goes with the last neighbor", "", "none", "none");
}

/* One change of a MAC alone, without the ones its callers have around it */
static void one_change(void)
{
	struct zebra_evpn_es *es;

	route(7, 0, zero_esi);
	check("a route for one change", "dev .7, put", ".7", "settled");
	zebra_evpn_mac_del(evpn, mac());
	check("the MAC is deleted without its removal", "dev none", "none", "none");
	route(7, 0, zero_esi);
	check("a route before a device here has the MAC", "dev .7, put", ".7", "settled");
	zebra_evpn_mac_remote_release(evpn, mac());
	check("a device here takes the MAC over", "del, dev none", "none", "none");

	route(7, 0, &far);
	check("a route with a segment for one change", "del, dev group, put", "group", "settled");
	es = mac()->es;
	zebra_evpn_es_mac_deref_entry(mac());
	check("the MAC leaves the segment", "dev .7", ".7", "settled");
	zebra_evpn_es_mac_ref_entry(mac(), es);
	check("the MAC is on the segment", "dev group", "group", "settled");
	route_goes();
	check("its route goes", "del, dev none", "none", "none");

	zebra_vrf_get_evpn()->dad_freeze = true;
	route(7, 0, zero_esi);
	check("a route before the detection", "dev .7, put", ".7", "settled");
	mac()->dad_duplicate = true;
	zebra_evpn_mac_dad_policy(evpn, mac(), false);
	check("a duplicate for one change", "del, dev none", "none", "none");
	zebra_evpn_mac_dad_clear(mac());
	check("the detection forgets it", "dev .7", ".7", "settled");
	zebra_vrf_get_evpn()->dad_freeze = false;
	route_goes();
	check("the route of it goes", "del, dev none", "none", "none");

	route(7, 0, &far);
	check("the segment's last MAC", "dev group, put", "group", "settled");
	/* no VTEP counts for it any more, the group is there */
	UNSET_FLAG(mac()->es->flags, ZEBRA_EVPNES_REMOTE);
	route(7, 0, zero_esi);
	check("the row leaves the group before it ends", "dev .7, group ends, del, dev .7, put",
	      ".7", "settled");
	route_goes();
	check("the last route goes", "del, dev none", "none", "none");

	segment_vtep(&far, 7, true);
	route(7, 0, &far);
	check("a segment with one MAC", "dev group, put", "group", "settled");
	UNSET_FLAG(mac()->es->flags, ZEBRA_EVPNES_REMOTE);
	/* all that is due is sent in the middle, when it has no segment and still an address */
	zebra_evpn_mac_del(evpn, mac());
	check("the segment ends with the MAC", "dev .7, group ends, dev none", "none", "none");
}

static void default_gateway(void)
{
	struct ipaddr ip = vtep(7);

	route(7, ZEBRA_MACIP_TYPE_GW, zero_esi);
	check("a default gateway's MAC", "dev .7, put", ".7", "settled");
	gateway_static = true;
	zebra_evpn_rcv_settings_reconcile();
	check("gateways are static, zebra has no route of it", "dev .7 static", ".7 static",
	      "settled");
	gateway_static = false;
	zebra_evpn_rcv_settings_reconcile();
	check("gateways are not static", "dev .7", ".7", "settled");
	route_goes();
	check("the gateway goes", "del, dev none", "none", "none");

	zebra_evpn_rcv_remote_add(evpn, &addr, NULL, ZEBRA_MACIP_TYPE_GW, 0, ++sequence, &ip,
				  zero_esi, &ip, 1);
	check("a default gateway with its route", "dev .7, put", ".7", "settled");
	gateway_static = true;
	zebra_evpn_rcv_settings_reconcile();
	check("gateways are static, one write for its route", "dev .7 static, put", ".7 static",
	      "settled");
	gateway_static = false;
	zebra_evpn_rcv_settings_reconcile();
	check("gateways are not static, one write again", "+del, dev .7, put", ".7", "settled");
	zebra_evpn_rcv_remote_del(evpn, &addr, NULL, &ip, 1);
	check("the gateway goes with its route", "del, dev none", "none", "none");
}

/* Rows of the kernel that zebra reads */
static void kernel_says(void)
{
	struct ethaddr read = addr;

	learned(access_port);
	zebra_vxlan_leftover_of_local_mac(vx, evpn->vni, &addr);
	check("an own row of a MAC that is here", "dev none", "none", "none");
	zebra_evpn_del_local_mac(evpn, mac(), true);
	check("the MAC here goes", "", "none", "none");

	zebra_vxlan_stale_remote_mac_add(vx, &read, vtep(7), false, evpn->vni);
	check("the start finds the row of a MAC", "", "none", "none");
	route_goes();
	check("no route comes for it", "del, dev none", "none", "none");

	route(7, 0, zero_esi);
	check("a route before the late message", "dev .7, put", ".7", "settled");
	route_goes();
	zebra_vxlan_stale_remote_mac_add(vx, &read, vtep(7), false, evpn->vni);
	if (mac())
		op("the MAC is back");
	check("zebra reads its own write late", "del, dev none", "none", "none");
}

static void device_changes(void)
{
	struct zebra_if *zif = vx->info;

	route(7, 0, zero_esi);
	check("a route before the device changes", "dev .7, put", ".7", "settled");
	says(vx, true);
	zebra_vxlan_if_up(vx);
	check("an ordinary message", "", ".7", "settled");
	UNSET_FLAG(vx->flags, IFF_UP | IFF_RUNNING);
	says(vx, true);
	strlcpy(row, "none", sizeof(row));
	SET_FLAG(vx->flags, IFF_UP | IFF_RUNNING);
	says(vx, true);
	zebra_vxlan_if_up(vx);
	check("the device was down and is up", "dev .7", ".7", "settled");
	zebra_vxlan_if_up(vx);
	check("another message of it", "", ".7", "settled");

	zebra_l2_port_bridge_set(zif, NULL);
	check("the device's bridge ends alone", "dev none", "none", "none");
	zebra_l2_port_bridge_set(zif, br);
	check("it has a bridge again", "dev .7", ".7", "settled");

	zevpn_set_vxlan(evpn->binding, NULL);
	check("the instance has no device", "dev none", "none", "none");
	zevpn_set_vxlan(evpn->binding, vx);
	check("it has the device again", "dev .7", ".7", "settled");
	zevpn_set_vxlan(evpn->binding, vx2);
	check("it has another device", "dev none, dev .7", ".7", "settled");
	zevpn_set_vxlan(evpn->binding, vx);
	check("and the first one", "dev none, dev .7", ".7", "settled");

	refuses = ENOSPC;
	route(8, 0, zero_esi);
	check("the kernel refuses", "dev .8, put", "none", "hold");
	route(8, 0, zero_esi);
	check("the same row is wished within the pause", "put", "none", "hold");
	refuses = 0;
	route(7, 0, zero_esi);
	check("another row is wished", "dev .7, put", ".7", "settled");

	route(8, 0, zero_esi);
	says(vx, false);
	if (objects())
		op("%zu objects", objects());
	check("the device ends while a write is out", "dev .8, put", ".8", "none");
	route(7, 0, zero_esi);
	check("a device without a record", "put", ".8", "none");
	says(vx, true);
	route_goes();
	check("the route goes, a new device has the index", "del, dev none", "none", "none");
}

static void router_mac(void)
{
	struct zebra_l3vni *zl3vni = zl3vni_add(evpn->vni);
	struct ipaddr ip = vtep(7);
	struct ethaddr rmac = addr;

	zevpn_set_vxlan(evpn->binding, NULL);
	zevpn_set_vxlan(zl3vni->binding, vx);
	check("an L3 instance without a router MAC", "", "none", "none");
	zebra_vxlan_stale_remote_mac_add_l3vni(zl3vni, &rmac, ip);
	check("the start finds the row of a router MAC", "", "none", "none");
	zl3vni_remote_flush(zl3vni);
	check("the L3 instance forgets its router MACs", "del, dev none", "none", "none");
	zebra_vxlan_stale_remote_mac_add_l3vni(zl3vni, &rmac, ip);
	zl3vni_remote_flush(zl3vni);
	zebra_vxlan_stale_remote_mac_add_l3vni(zl3vni, &rmac, ip);
	if (zl3vni_rmac_lookup(zl3vni, &rmac))
		op("the router MAC is back");
	check("zebra reads its own write of it late", "del, dev none", "none", "none");
	zebra_vxlan_stale_remote_mac_add_l3vni(zl3vni, &rmac, ip);
	zevpn_set_vxlan(zl3vni->binding, NULL);
	zevpn_set_vxlan(evpn->binding, vx);
	check("its device ends with its instance", "dev none", "none", "none");
}

/* ---- turns beside other work ---- */

static const struct ethaddr other = { { 0x00, 0x00, 0x5e, 0x00, 0x53, 0x02 } };
static struct timeval busy_since;
static bool busy;

static int64_t busy_msec(void)
{
	return monotime_since(&busy_since, NULL) / 1000;
}

static void result(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok) {
		printf("  after %" PRId64 " ms\n", busy_msec());
		failed = 1;
	}
	ops[0] = '\0';
}

static const struct zfdb_dev_obj *object(const struct ethaddr *macaddr)
{
	return zfdb_dev_find(vx, evpn->vni, macaddr);
}

static bool settled(const struct ethaddr *macaddr)
{
	return object(macaddr) && object(macaddr)->state == ZFDB_DEV_SETTLED;
}

/* The rest of zebra's work goes on: event each time the loop comes round */
static void busy_with(void (*event)(struct event *event))
{
	struct event next;

	monotime(&busy_since);
	busy = true;
	event_add_event(zrouter.master, event, NULL, 0, NULL);
	while (busy && event_fetch(zrouter.master, &next))
		event_call(&next);
}

static void other_mac_answered(struct event *event)
{
	busy = !settled(&addr) && busy_msec() < 1500;
	if (!busy)
		return;
	zfdb_dev_write(vx, evpn->vni, &other);
	answer();
	ops[0] = '\0';
	event_add_event(zrouter.master, other_mac_answered, NULL, 0, NULL);
}

static void vni_advertised(struct event *event)
{
	busy = !warning_due && busy_msec() < 2500;
	if (!busy)
		return;
	zebra_evpn_adv_schedule(evpn, false);
	event_add_event(zrouter.master, vni_advertised, NULL, 0, NULL);
}

/* zebra's loop puts what is ready in front of timers that are due */
static void turns(void)
{
	struct ipaddr ip = vtep(8);
	struct event next;

	zebra_evpn_mac_remote_macip_add(evpn, &other, &ip, 0, ++sequence, zero_esi);
	refuses = ENOSPC;
	route(7, 0, zero_esi);
	work();
	answer();
	refuses = 0;
	busy_with(other_mac_answered);
	result("a refused MAC has its turn while others are answered",
	       settled(&addr) && busy_msec() >= 200 && busy_msec() < 1000);

	/* it waits for longer than another one that is refused after it */
	refuses = ENOSPC;
	route(9, 0, zero_esi);
	answer();
	while (object(&addr)->pause < 800000 && event_fetch(zrouter.master, &next)) {
		event_call(&next);
		answer();
	}
	zfdb_dev_write(vx, evpn->vni, &other);
	answer();
	refuses = 0;
	monotime(&busy_since);
	while (!settled(&other) && event_fetch(zrouter.master, &next)) {
		event_call(&next);
		answer();
	}
	result("an earlier turn does not wait for a later one",
	       busy_msec() < 600 && object(&addr)->state == ZFDB_DEV_HOLD);

	zebra_evpn_rem_mac_del(evpn, zebra_evpn_mac_lookup(evpn, &other));
	route_goes();
	work();
	answer();
	ops[0] = '\0';
	check("the two MACs go", "", "none", "none");

	warning_waits = true;
	busy_with(vni_advertised);
	warning_waits = false;
	result("a warning is due while VNIs are advertised again", warning_due);
}

static void zebra_stops(void)
{
	route(7, 0, zero_esi);
	check("a route before the stop", "dev .7, put", ".7", "settled");
	route_goes();
	zfdb_dev_stop();
	check("the stop sends what is due", "del, dev none", "none", "stopped");
	route(8, 0, zero_esi);
	check("a change behind the stop", "put", "none", "stopped");
	zfdb_dev_terminate();
	route(7, 0, zero_esi);
	check("a change behind the end", "put", "none", "none");
}

static void vlan_there(bool there)
{
	struct zebra_if *zif = br->info;

	zif->l2info.br.bridge.vlan_aware = !there;
	zif = vx->info;
	zif->l2info.vxl.vni_info.vni.access_vlan = there ? 10 : 0;
	no_vlan = !there;
}

static void tables(void)
{
	places();
	frozen();
	own_segment();
	static_by_a_peer();
	kept_by_a_neighbor();
	one_change();
	default_gateway();
	kernel_says();
}

static const struct frr_yang_module_info *const modules[] = { ZEBRA_YANG_MODULES };

int main(int argc, char **argv)
{
	struct zebra_vrf *zvrf;
	struct vrf *vrf;

	setvbuf(stdout, NULL, _IOLBF, 0);
	zrouter.master = event_master_create("test");
	zserv_client_list_init(&zrouter.client_list);
	zserv_stale_client_list_init(&zrouter.stale_client_list);
	cmd_init(1);
	cmd_hostname_set("test");
	vty_init(zrouter.master, false);
	lib_cmd_init();
	debug_init();
	nb_init(zrouter.master, modules, array_size(modules), false);
	zebra_if_init();
	zebra_dplane_init(no_results);
	zebra_rib_init();
	dplane_set_in_queue_limit(UINT32_MAX, true);
	zebra_evpn_init();
	zebra_vxlan_init();
	zebra_neigh_init();
	vrf = vrf_get(VRF_DEFAULT, VRF_DEFAULT_NAME);
	zvrf = zebra_vrf_alloc(vrf);
	table_manager_enable(zvrf);
	vrf_enable(vrf);

	zebra_vxlan_evpn_declared_set(true, VRF_DEFAULT_NAME);
	zevpn_domain_select(zvrf);
	br = dev_new("br", ZEBRA_IF_BRIDGE);
	zebra_l2_bridge_if_add(br);
	access_port = dev_new("p1", ZEBRA_IF_OTHER);
	bond = dev_new("bond1", ZEBRA_IF_BOND);
	vx = vxlan_new("vx", 100);
	vx2 = vxlan_new("vx2", 100);
	evpn = zebra_evpn_add(100);
	zevpn_set_vxlan(evpn->binding, vx);

	tables();
	/* the bridge's row is not written then, the device's follows the tables alone */
	vlan_there(false);
	tables();
	vlan_there(true);
	device_changes();
	router_mac();
	turns();
	zebra_stops();

	/* the dataplane's provider and the requests it queued stay: no thread runs it */
	_exit(failed);
}
