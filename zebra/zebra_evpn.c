// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra EVPN for VxLAN code
 * Copyright (C) 2016, 2017 Cumulus Networks, Inc.
 */
#include <zebra.h>

#include "darr.h"
#include "hash.h"
#include "if.h"
#include "jhash.h"
#include "linklist.h"
#include "log.h"
#include "memory.h"
#include "prefix.h"
#include "stream.h"
#include "table.h"
#include "vlan.h"
#include "vxlan.h"
#include <linux/neighbour.h>

#include "zebra/zebra_router.h"
#include "zebra/debug.h"
#include "zebra/interface.h"
#include "zebra/rib.h"
#include "zebra/rt.h"
#include "zebra/rt_netlink.h"
#include "zebra/zebra_errors.h"
#include "zebra/zebra_l2.h"
#include "zebra/zebra_l2_bridge_if.h"
#include "zebra/zebra_ns.h"
#include "zebra/zebra_vrf.h"
#include "zebra/zebra_vxlan.h"
#include "zebra/zebra_vxlan_private.h"
#include "zebra/zebra_evpn.h"
#include "zebra/zebra_evpn_adv.h"
#include "zebra/zebra_evpn_domain.h"
#include "zebra/zebra_evpn_l2.h"
#include "zebra/zebra_evpn_rcv.h"
#include "zebra/zebra_services.h"
#include "zebra/zebra_evpn_mac.h"
#include "zebra/zebra_evpn_neigh.h"
#include "zebra/zebra_evpn_mh.h"
#include "zebra/zebra_evpn_vxlan.h"
#include "zebra/zebra_evpn_adapter_dev.h"
#include "zebra/zebra_dplane.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_trace.h"

DEFINE_MTYPE_STATIC(ZEBRA, ZEVPN, "VNI hash");
DEFINE_MTYPE_STATIC(ZEBRA, ZEVPN_VTEP, "VNI remote VTEP");

/* PMSI strings. */
#define VXLAN_FLOOD_STR_NO_INFO "-"
#define VXLAN_FLOOD_STR_DEFAULT VXLAN_FLOOD_STR_NO_INFO
static const struct message zvtep_flood_str[] = { { VXLAN_FLOOD_DISABLED, VXLAN_FLOOD_STR_NO_INFO },
						  { VXLAN_FLOOD_PIM_SM, "PIM-SM" },
						  { VXLAN_FLOOD_HEAD_END_REPL, "HER" },
						  { VXLAN_FLOOD_INHERIT_GLOBAL, "Inherit Global" },
						  { 0 } };

/*
 * Print a specific EVPN entry.
 */
void zebra_evpn_print(struct zebra_evpn *zevpn, void **ctxt)
{

	struct vty *vty = NULL;
	struct zebra_vtep *zvtep = NULL;
	uint32_t num_macs = 0;
	uint32_t num_neigh = 0;
	uint32_t num_vteps = 0;
	json_object *json = NULL;
	json_object *json_vtep_list = NULL;
	json_object *json_vtep = NULL;

	vty = ctxt[0];
	json = ctxt[1];

	if (json == NULL) {
		vty_out(vty, "VNI: %u\n", zevpn->vni);
		vty_out(vty, " Type: %s\n", "L2");
		vty_out(vty, " Vlan: %u\n", zevpn->binding->vid);
		vty_out(vty, " Bridge: %s\n",
			zevpn->binding->bridge_if ? zevpn->binding->bridge_if->name : "-");
		vty_out(vty, " Tenant VRF: %s\n", vrf_id_to_name(zevpn->vrf_id));
	} else {
		json_object_int_add(json, "vni", zevpn->vni);
		json_object_string_add(json, "type", "L2");
		json_object_int_add(json, "vlan", zevpn->binding->vid);
		json_object_string_add(json, "bridge",
				       zevpn->binding->bridge_if ? zevpn->binding->bridge_if->name
								 : "");
		json_object_string_add(json, "tenantVrf", vrf_id_to_name(zevpn->vrf_id));
	}

	if (!zevpn->binding->vxlan_if) { // unexpected
		if (json == NULL)
			vty_out(vty, " VxLAN interface: unknown\n");
		else
			json_object_string_add(json, "vxlanInterface", "unknown");
		zevpn_ep_show(zevpn->binding, zl3vni_down_reason2str(ZL3VNI_NO_VXLAN_DEVICE), vty,
			      json);
		return;
	}
	num_macs = num_valid_macs(zevpn);
	num_neigh = zebra_neigh_db_count(zevpn->neigh_table);
	if (json == NULL) {
		vty_out(vty, " VxLAN interface: %s\n", zevpn->binding->vxlan_if->name);
		vty_out(vty, " VxLAN ifIndex: %u\n", zevpn->binding->vxlan_if->ifindex);
		vty_out(vty, " SVI interface: %s\n",
			(zevpn->binding->svi_if ? zevpn->binding->svi_if->name : ""));
		vty_out(vty, " SVI ifIndex: %u\n",
			(zevpn->binding->svi_if ? zevpn->binding->svi_if->ifindex : 0));
		vty_out(vty, " Local VTEP IP: %pIA\n", &zevpn->pair.source);
		vty_out(vty, " Mcast group: %pI4\n", &zevpn->pair.group);
	} else {
		json_object_string_add(json, "vxlanInterface", zevpn->binding->vxlan_if->name);
		json_object_int_add(json, "vxlanIfindex", zevpn->binding->vxlan_if->ifindex);
		if (zevpn->binding->svi_if) {
			json_object_string_add(json, "sviInterface", zevpn->binding->svi_if->name);
			json_object_int_add(json, "sviIfindex", zevpn->binding->svi_if->ifindex);
		}
		json_object_string_addf(json, "vtepIp", "%pIA", &zevpn->pair.source);
		json_object_string_addf(json, "mcastGroup", "%pI4", &zevpn->pair.group);
		json_object_int_add(json, "numMacs", num_macs);
		json_object_int_add(json, "numArpNd", num_neigh);
	}
	zevpn_ep_show(zevpn->binding, NULL, vty, json);
	if (!zevpn->vteps) {
		if (json == NULL)
			vty_out(vty, " No remote VTEPs known for this VNI\n");
		else
			json_object_int_add(json, "numRemoteVteps", num_vteps);
	} else {
		if (json == NULL)
			vty_out(vty, " Remote VTEPs for this VNI:\n");
		else
			json_vtep_list = json_object_new_array();
		for (zvtep = zevpn->vteps; zvtep; zvtep = zvtep->next) {
			const char *flood_str = lookup_msg(
				zvtep_flood_str, zvtep->flood_control, VXLAN_FLOOD_STR_DEFAULT);

			if (json == NULL) {
				vty_out(vty, "  %pIA flood: %s\n", &zvtep->vtep_ip, flood_str);
			} else {
				json_vtep = json_object_new_object();
				json_object_string_addf(json_vtep, "ip", "%pIA", &zvtep->vtep_ip);
				json_object_string_add(json_vtep, "flood", flood_str);
				json_object_array_add(json_vtep_list, json_vtep);
			}
			num_vteps++;
		}
		if (json) {
			json_object_int_add(json, "numRemoteVteps", num_vteps);
			json_object_object_add(json, "remoteVteps", json_vtep_list);
		}
	}
	if (json == NULL) {
		vty_out(vty,
			" Number of MACs (local and remote) known for this VNI: %u\n",
			num_macs);
		vty_out(vty,
			" Number of ARPs (IPv4 and IPv6, local and remote) "
			"known for this VNI: %u\n",
			num_neigh);
	}
}

/*
 * Print an EVPN hash entry - called for display of all VNIs.
 */
void zebra_evpn_print_one(struct zebra_evpn *zevpn, void *arg)
{
	void **ctxt = arg;
	struct vty *vty;
	struct zebra_vtep *zvtep;
	uint32_t num_vteps = 0;
	uint32_t num_macs = 0;
	uint32_t num_neigh = 0;
	json_object *json = NULL;
	json_object *json_evpn = NULL;
	json_object *json_ip_str = NULL;
	json_object *json_vtep_list = NULL;
	char buf[PREFIX_STRLEN];

	vty = ctxt[0];
	json = ctxt[1];

	zvtep = zevpn->vteps;
	while (zvtep) {
		num_vteps++;
		zvtep = zvtep->next;
	}

	num_macs = num_valid_macs(zevpn);
	num_neigh = zebra_neigh_db_count(zevpn->neigh_table);
	if (json == NULL)
		vty_out(vty, "%-10u %-4s %-21s %-8u %-8u %-15u %-15s %-10u %-37s\n", zevpn->vni,
			"L2", zevpn->binding->vxlan_if ? zevpn->binding->vxlan_if->name : "unknown",
			num_macs, num_neigh, num_vteps, vrf_id_to_name(zevpn->vrf_id),
			zevpn->binding->vid,
			zevpn->binding->bridge_if ? zevpn->binding->bridge_if->name : "-");
	else {
		char vni_str[VNI_STR_LEN];
		snprintf(vni_str, VNI_STR_LEN, "%u", zevpn->vni);
		json_evpn = json_object_new_object();
		json_object_int_add(json_evpn, "vni", zevpn->vni);
		json_object_string_add(json_evpn, "type", "L2");
		json_object_string_add(json_evpn, "vxlanIf",
				       zevpn->binding->vxlan_if ? zevpn->binding->vxlan_if->name
								: "unknown");
		json_object_int_add(json_evpn, "numMacs", num_macs);
		json_object_int_add(json_evpn, "numArpNd", num_neigh);
		json_object_int_add(json_evpn, "numRemoteVteps", num_vteps);
		json_object_string_add(json_evpn, "tenantVrf",
				       vrf_id_to_name(zevpn->vrf_id));
		json_object_int_add(json_evpn, "vlan", zevpn->binding->vid);
		json_object_string_add(json_evpn, "bridge",
				       zevpn->binding->bridge_if ? zevpn->binding->bridge_if->name
								 : "-");
		if (num_vteps) {
			json_vtep_list = json_object_new_array();
			for (zvtep = zevpn->vteps; zvtep; zvtep = zvtep->next) {
				json_ip_str = json_object_new_string(
					ipaddr2str(&zvtep->vtep_ip, buf, sizeof(buf)));
				json_object_array_add(json_vtep_list, json_ip_str);
			}
			json_object_object_add(json_evpn, "remoteVteps", json_vtep_list);
		}
		json_object_object_add(json, vni_str, json_evpn);
	}
}

/*
 * Print an EVPN hash entry in detail - called for display of all EVPNs.
 */
void zebra_evpn_print_one_detail(struct zebra_evpn *zevpn, void *data)
{
	struct vty *vty;
	json_object *json_array = NULL;
	bool use_json = false;
	struct zebra_evpn_show *zes = data;

	vty = zes->vty;
	json_array = zes->json;
	use_json = zes->use_json;

	zebra_vxlan_print_vni(vty, zevpn->vni, use_json, json_array);

	if (!use_json)
		vty_out(vty, "\n");
}

static int ip_prefix_send_to_client(vrf_id_t vrf_id, struct prefix *p,
				    uint16_t cmd)
{
	struct zserv *client = NULL;
	struct stream *s = NULL;

	client = zserv_find_client(ZEBRA_ROUTE_BGP, 0);
	/* BGP may not be running. */
	if (!client)
		return 0;

	s = stream_new(ZEBRA_SMALL_PACKET_SIZE);

	zclient_create_header(s, cmd, vrf_id);
	stream_put(s, p, sizeof(struct prefix));

	/* Write packet size. */
	stream_putw_at(s, 0, stream_get_endp(s));

	if (IS_ZEBRA_DEBUG_VXLAN) {
		struct zebra_vrf *zvrf = zebra_vrf_lookup_by_id(vrf_id);

		zlog_debug("Send ip prefix (%s:%u:%u)%pFX %s", vrf_id_to_name(vrf_id), vrf_id,
			   zvrf ? zvrf->table_id : 0, p,
			   (cmd == ZEBRA_IP_PREFIX_ROUTE_ADD) ? "ADD" : "DEL");
	}

	frrtrace(3, frr_zebra, ip_prefix_send_to_client, vrf_id, cmd, p);
	if (cmd == ZEBRA_IP_PREFIX_ROUTE_ADD)
		client->prefixadd_cnt++;
	else
		client->prefixdel_cnt++;

	return zserv_send_message(client, s);
}

static bool zebra_evpn_prefix_in(const struct prefix *ps, const struct prefix *p)
{
	const struct prefix *q;

	darr_foreach_p (ps, q)
		if (prefix_same(q, p))
			return true;
	return false;
}

struct zebra_evpn_subnet_find {
	const struct zebra_evpn *self;
	vrf_id_t vrf_id;
	const struct prefix *p;
};

static bool zebra_evpn_subnet_is_held(struct zebra_evpn *zevpn, void *arg)
{
	const struct zebra_evpn_subnet_find *find = arg;

	return zevpn != find->self && zevpn->subnets_vrf_id == find->vrf_id &&
	       zebra_evpn_prefix_in(zevpn->subnets, find->p);
}

/*
 * Whether another VNI than self advertises p into the VRF vrf_id: BGP
 * holds one route per VRF and prefix, so a prefix two bridge domains
 * advertise is deleted when the last one stops.
 */
static bool zebra_evpn_subnet_held_elsewhere(const struct zebra_evpn *self, vrf_id_t vrf_id,
					     const struct prefix *p)
{
	struct zebra_evpn_subnet_find find = { .self = self, .vrf_id = vrf_id, .p = p };

	return zevpn_l2_find(zebra_evpn_subnet_is_held, &find) != NULL;
}

void zebra_evpn_subnets_sync(struct zebra_evpn *zevpn)
{
	struct prefix *want = NULL, *p;
	struct connected *c;
	bool moved = zevpn->subnets_vrf_id != zevpn->vrf_id;

	/* an SVI in another tenant's VRF announces nothing there */
	if (zevpn->advertise_subnet && zevpn->binding->svi_if && zebra_evpn_in_owner_vrf(zevpn)) {
		frr_each (if_connected, zevpn->binding->svi_if->connected, c) {
			struct prefix q;

			if (!CHECK_FLAG(c->conf, ZEBRA_IFC_REAL))
				continue;
			prefix_copy(&q, c->address);
			if (q.family != AF_INET && q.family != AF_INET6)
				continue;
			if (q.family == AF_INET6 && IN6_IS_ADDR_LINKLOCAL(&q.u.prefix6))
				continue;
			apply_mask(&q);
			if (!zebra_evpn_prefix_in(want, &q))
				*darr_append(want) = q;
		}
	}
	darr_foreach_p (zevpn->subnets, p)
		if ((moved || !zebra_evpn_prefix_in(want, p)) &&
		    /* the last producer deletes it */
		    !zebra_evpn_subnet_held_elsewhere(zevpn, zevpn->subnets_vrf_id, p))
			ip_prefix_send_to_client(zevpn->subnets_vrf_id, p,
						 ZEBRA_IP_PREFIX_ROUTE_DEL);
	darr_foreach_p (want, p)
		if (moved || !zebra_evpn_prefix_in(zevpn->subnets, p))
			ip_prefix_send_to_client(zevpn->vrf_id, p, ZEBRA_IP_PREFIX_ROUTE_ADD);
	darr_free(zevpn->subnets);
	zevpn->subnets = want;
	zevpn->subnets_vrf_id = zevpn->vrf_id;
}

/*
 * zevpn ends (zebra_evpn_del()): each prefix it holds is sent as deleted
 * unless another EVPN still produces it. zevpn is out of the set
 * already, the walk does not count it.
 */
static void zebra_evpn_subnets_withdraw(struct zebra_evpn *zevpn)
{
	struct prefix *p;

	darr_foreach_p (zevpn->subnets, p)
		if (!zebra_evpn_subnet_held_elsewhere(zevpn, zevpn->subnets_vrf_id, p))
			ip_prefix_send_to_client(zevpn->subnets_vrf_id, p,
						 ZEBRA_IP_PREFIX_ROUTE_DEL);
}

void zebra_evpn_subnets_end_misplaced(struct zebra_evpn *zevpn)
{
	if (!darr_len(zevpn->subnets) || zebra_evpn_in_owner_vrf(zevpn))
		return;
	zebra_evpn_subnets_withdraw(zevpn);
	darr_free(zevpn->subnets);
}

void zebra_evpn_subnets_resend(struct zebra_evpn *zevpn)
{
	struct prefix *p;

	darr_foreach_p (zevpn->subnets, p)
		ip_prefix_send_to_client(zevpn->subnets_vrf_id, p, ZEBRA_IP_PREFIX_ROUTE_ADD);
}

void zebra_evpn_replay_to_client(struct zebra_evpn *zevpn)
{
	struct interface *ifp = zevpn->binding->vxlan_if;
	struct zebra_if *zif = ifp ? ifp->info : NULL;
	bool ready = zebra_evpn_send_to_client_ok(zevpn);

	/* as a full read announces it (zevpn_l2_replay()) */
	if (!zif || !if_is_operative(ifp) || !zif->brslave_info.br_if)
		return;
	zebra_evpn_adv_settle(zevpn);
	/*
	 * The ES-EVIs and the hosts: a first add sends them. After it a READY
	 * ES-EVI is sent again, which no evaluation does (the flag does not
	 * change), and so are the hosts.
	 */
	if (zebra_evpn_send_add_to_client(zevpn) && ready) {
		zebra_evpn_es_evi_resend_ready(zevpn);
		zebra_evpn_send_mac_list_to_client(zevpn);
		zebra_evpn_send_neigh_to_client(zevpn);
	}
	zebra_evpn_adv_schedule(zevpn, true /* replay */);
	zebra_evpn_subnets_resend(zevpn);
}

/*
 * The id that stands for the VRF svi is in, here and at bgpd: two VRFs can
 * have one id, and it leads to one of them. The other one has none.
 */
static vrf_id_t svi_tenant_vrf_id(const struct interface *svi)
{
	if (!svi)
		return VRF_DEFAULT;
	return vrf_lookup_by_id(svi->vrf->vrf_id) == svi->vrf ? svi->vrf->vrf_id : VRF_UNKNOWN;
}

bool zebra_evpn_svi_bind(struct zebra_evpn *zevpn, struct interface *svi)
{
	vrf_id_t vrf_id = svi_tenant_vrf_id(svi);
	struct zebra_l3vni *zl3vni;

	if (zevpn->binding->svi_if == svi && zevpn->vrf_id == vrf_id)
		return false;

	zl3vni = zl3vni_from_vrf(zevpn->vrf_id);
	if (zl3vni)
		listnode_delete(zl3vni->l2vnis, zevpn);
	zevpn_set_svi(zevpn->binding, svi);
	zevpn->vrf_id = vrf_id;
	zebra_evpn_l3vni_membership_sync(zevpn);
	zebra_evpn_subnets_sync(zevpn);
	return true;
}

bool zebra_evpn_l3vni_member(const struct zebra_evpn *zevpn)
{
	return zevpn->binding->svi_if && zebra_evpn_in_owner_vrf(zevpn);
}

void zebra_evpn_l3vni_membership_sync(struct zebra_evpn *zevpn)
{
	struct zebra_l3vni *zl3vni = zl3vni_from_vrf(zevpn->vrf_id);

	if (!zl3vni)
		return;
	if (zebra_evpn_l3vni_member(zevpn))
		listnode_add_sort_nodup(zl3vni->l2vnis, zevpn);
	else
		listnode_delete(zl3vni->l2vnis, zevpn);
}

/* Callback for map_vlan's walk over the bridge's ports */
static int zebra_evpn_map_vlan_port(struct interface *tmp_if, void *_in_param)
{
	bool found = false;
	struct interface *br_if;
	struct zebra_evpn *zevpn;
	struct zebra_if *zif;
	struct zebra_from_svi_param *in_param = _in_param;
	vni_t vni_id = 0;

	assert(in_param);

	br_if = in_param->br_if;
	assert(br_if);
	zif = in_param->zif;
	assert(zif);

	/*
	 * See if this interface (or interface plus VLAN Id) maps to a
	 * VxLAN
	 */
	zif = tmp_if->info;
	if (!zif || zif->zif_type != ZEBRA_IF_VXLAN)
		goto done;
	if (!if_is_operative(tmp_if))
		goto done;

	if (zif->brslave_info.br_if != br_if)
		goto done;

	vni_id = zebra_vxlan_if_access_vlan_vni_find(zif, br_if);
	if (vni_id)
		found = true;

done:
	if (!found)
		return ZNS_WALK_CONTINUE;

	zevpn = zebra_evpn_lookup(vni_id);
	/*
	 * the EVPN of its bound device only: a device whose VNI has none
	 * bound to it reaches nothing, another port may
	 */
	if (!zevpn || zevpn->binding->vxlan_if != tmp_if)
		return ZNS_WALK_CONTINUE;
	in_param->zevpn = zevpn;
	return ZNS_WALK_STOP;
}

/*
 * The EVPN of vni reached from the bridge br_if and its VLAN vid, through
 * its bound device only (zebra_vxlan_bound_via()).
 */
static struct zebra_evpn *zebra_evpn_bridge_vlan_lookup(vni_t vni, struct interface *br_if,
							vlanid_t vid)
{
	struct zebra_evpn *zevpn = zebra_evpn_lookup(vni);

	if (zevpn && zebra_vxlan_bound_via(zevpn->binding->vxlan_if, vni, br_if, vid))
		return zevpn;
	return NULL;
}

/*
 * Map port or (port, VLAN) to an EVPN. This is invoked upon getting MAC
 * notifications, to see if they are of interest.
 */
struct zebra_evpn *zebra_evpn_map_vlan(struct interface *ifp,
				       struct interface *br_if, vlanid_t vid)
{
	struct zebra_if *zif;
	struct zebra_from_svi_param in_param = {};
	vni_t vni_id = 0;

	/* Determine if bridge is VLAN-aware or not */
	zif = br_if->info;
	assert(zif);

	/* Special case for vlan */
	if (IS_ZEBRA_IF_BRIDGE_VLAN_AWARE(zif)) {
		vni_id = zebra_l2_bridge_if_vni_find(zif, vid);
		if (vni_id)
			return zebra_evpn_bridge_vlan_lookup(vni_id, br_if, vid);

		/* Don't need to search in this case. The walk below resolves
		 * the VNI with zebra_vxlan_if_access_vlan_vni_find(), which
		 * takes no VLAN id and is only valid for vlan-unaware bridges.
		 */
		return NULL;
	}

	in_param.vid = vid;
	in_param.br_if = br_if;
	in_param.zif = zif;

	zebra_l2_bridge_port_walk(br_if, zebra_evpn_map_vlan_port, &in_param);

	return in_param.zevpn;
}

/* Callback for from_svi's walk over the bridge's ports */
static int zebra_evpn_from_svi_port(struct interface *tmp_if, void *_in_param)
{
	struct interface *br_if;
	struct zebra_evpn *zevpn;
	struct zebra_if *zif;
	struct zebra_if *br_zif;
	struct zebra_from_svi_param *in_param = _in_param;
	bool found = false;
	vni_t vni_id = 0;

	if (!in_param)
		return ZNS_WALK_STOP;

	br_if = in_param->br_if;
	zif = in_param->zif;
	assert(zif);
	br_zif = br_if->info;
	assert(br_zif);

	if (!tmp_if)
		goto done;
	zif = tmp_if->info;
	if (!zif || zif->zif_type != ZEBRA_IF_VXLAN)
		goto done;
	if (!if_is_operative(tmp_if))
		goto done;

	if (zif->brslave_info.br_if != br_if)
		goto done;

	vni_id = zebra_vxlan_if_access_vlan_vni_find(zif, br_if);
	if (vni_id)
		found = true;

done:
	if (!found)
		return ZNS_WALK_CONTINUE;

	zevpn = zebra_evpn_lookup(vni_id);
	/*
	 * the EVPN of its bound device only: a device whose VNI has none
	 * bound to it reaches nothing, another port may
	 */
	if (!zevpn || zevpn->binding->vxlan_if != tmp_if)
		return ZNS_WALK_CONTINUE;
	in_param->zevpn = zevpn;
	return ZNS_WALK_STOP;
}

/*
 * Map SVI and associated bridge to an EVPN. This is invoked upon getting
 * neighbor notifications, to see if they are of interest.
 */
struct zebra_evpn *zebra_evpn_from_svi(struct interface *ifp,
				       struct interface *br_if)
{
	struct zebra_if *zif;
	struct zebra_l2_bridge_vlan *bvlan;
	struct zebra_from_svi_param in_param = {};
	vni_t vni_id = 0;
	struct zebra_evpn *zevpn;
	struct zebra_l2info_vlan *vl;

	if (!br_if)
		return NULL;

	/* Make sure the linked interface is a bridge. */
	if (!IS_ZEBRA_IF_BRIDGE(br_if)) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("%s: br_if NOT a bridge", __func__);
		return NULL;
	}

	/* Determine if bridge is VLAN-aware or not */
	zif = br_if->info;
	assert(zif);
	in_param.bridge_vlan_aware = IS_ZEBRA_IF_BRIDGE_VLAN_AWARE(zif);
	in_param.vid = 0;

	/* Don't need to search in this case */
	if (in_param.bridge_vlan_aware) {
		if (!IS_ZEBRA_IF_VLAN(ifp))
			return NULL;

		zevpn = NULL;

		zif = ifp->info;
		assert(zif);
		vl = &zif->l2info.vl;
		in_param.vid = vl->vid;

		bvlan = zebra_l2_bridge_if_vlan_find(br_if->info, vl->vid);
		if (bvlan && bvlan->access_bd && bvlan->access_bd->vni) {
			vni_id = bvlan->access_bd->vni;
			zevpn = zebra_evpn_bridge_vlan_lookup(vni_id, br_if, vl->vid);
		}

		return zevpn;
	}

	/* a bridge that is not VLAN-aware is its own SVI (zvni_map_to_svi()) */
	if (ifp != br_if)
		return NULL;

	/* See if this interface maps to a VxLAN: ask the bridge's ports */
	in_param.br_if = br_if;
	in_param.zif = zif;
	zebra_l2_bridge_port_walk(br_if, zebra_evpn_from_svi_port, &in_param);

	return in_param.zevpn;
}

static int zvni_map_to_macvlan_ns(struct interface *tmp_if, void *_in_param)
{
	struct zebra_from_svi_param *in_param = _in_param;
	struct zebra_if *zif;

	assert(in_param);

	/* Identify corresponding VLAN interface. */

	/* Check oper status of the SVI. */
	if (!tmp_if || !if_is_operative(tmp_if))
		goto done;

	zif = tmp_if->info;
	if (!zif || zif->zif_type != ZEBRA_IF_MACVLAN)
		goto done;

	/* one in another VRF than the SVI is another tenant's */
	if (zif->link == in_param->svi_if && tmp_if->vrf == in_param->svi_if->vrf) {
		in_param->ret_ifp = tmp_if;
		return ZNS_WALK_STOP;
	}

done:
	return ZNS_WALK_CONTINUE;
}

/* Map to MAC-VLAN interface corresponding to specified SVI interface: one
 * that is up and in the SVI's VRF.
 */
struct interface *zebra_evpn_map_to_macvlan(struct interface *br_if,
					    struct interface *svi_if)
{
	struct zebra_if *zif;
	struct zebra_from_svi_param in_param = {};

	/* Defensive check, caller expected to invoke only with valid bridge. */
	if (!br_if)
		return NULL;

	if (!svi_if) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("%s: svi_if is not passed.", __func__);
		return NULL;
	}

	/* Determine if bridge is VLAN-aware or not */
	zif = br_if->info;
	assert(zif);

	in_param.vid = 0;
	in_param.br_if = br_if;
	in_param.zif = NULL;
	in_param.svi_if = svi_if;

	/* Identify corresponding VLAN interface. */
	zebra_ns_ifp_walk_all(zvni_map_to_macvlan_ns, &in_param);
	return in_param.ret_ifp;
}

/*
 * Uninstall MAC hash entry - called upon access VLAN change.
 */
static void zebra_evpn_uninstall_mac_hash(struct hash_bucket *bucket,
					  void *ctxt)
{
	struct zebra_mac *mac;
	struct mac_walk_ctx *wctx = ctxt;

	mac = (struct zebra_mac *)bucket->data;

	if (CHECK_FLAG(mac->flags, ZEBRA_MAC_REMOTE))
		zebra_evpn_rem_mac_uninstall(wctx->zevpn, mac, false);
}

/*
 * Install MAC hash entry - called upon access VLAN change.
 */
static void zebra_evpn_install_mac_hash(struct hash_bucket *bucket, void *ctxt)
{
	struct zebra_mac *mac;
	struct mac_walk_ctx *wctx = ctxt;

	mac = (struct zebra_mac *)bucket->data;

	if (CHECK_FLAG(mac->flags, ZEBRA_MAC_REMOTE))
		zebra_evpn_rem_mac_install(wctx->zevpn, mac, false);
}

/*
 * Uninstall remote MAC entries for this EVPN.
 */
void zebra_evpn_rem_mac_uninstall_all(struct zebra_evpn *zevpn)
{
	struct mac_walk_ctx wctx;

	if (!zevpn->mac_table)
		return;

	memset(&wctx, 0, sizeof(struct mac_walk_ctx));
	wctx.zevpn = zevpn;
	wctx.uninstall = 1;
	wctx.upd_client = 0;
	wctx.flags = ZEBRA_MAC_REMOTE;

	hash_iterate(zevpn->mac_table, zebra_evpn_uninstall_mac_hash, &wctx);
}

/*
 * Install remote MAC entries for this EVPN.
 */
void zebra_evpn_rem_mac_install_all(struct zebra_evpn *zevpn)
{
	struct mac_walk_ctx wctx;

	if (!zevpn->mac_table)
		return;

	memset(&wctx, 0, sizeof(struct mac_walk_ctx));
	wctx.zevpn = zevpn;
	wctx.uninstall = 0;
	wctx.upd_client = 0;
	wctx.flags = ZEBRA_MAC_REMOTE;

	hash_iterate(zevpn->mac_table, zebra_evpn_install_mac_hash, &wctx);
}

/*
 * Read and populate local MACs and neighbors corresponding to this EVPN.
 */
void zebra_evpn_read_mac_neigh(struct zebra_evpn *zevpn, struct interface *ifp)
{
	struct zebra_ns *zns = zebra_ns_get();
	struct zebra_if *zif;
	struct interface *vlan_if;
	struct zebra_vxlan_vni *vni;

	/* the full read brings the hosts of every instance */
	if (zebra_evpn_full_read_ahead()) {
		zebra_evpn_adv_schedule(zevpn, true /* replay */);
		return;
	}
	zif = ifp->info;
	vni = zebra_vxlan_if_vni_find(zif, zevpn->vni);

	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug(
			"Reading MAC FDB and Neighbors for intf %s(%u) VNI %u master %u",
			ifp->name, ifp->ifindex, zevpn->vni,
			zif->brslave_info.bridge_ifindex);

	dplane_fdb_read_for_bridge(zns, ifp, zif->brslave_info.br_if, vni->access_vlan);
	/* We need to specifically read and retrieve the entry for BUM handling
	 * via multicast, if any.
	 */
	dplane_fdb_read_mcast_for_vni(zns, ifp, zevpn->vni);
	vlan_if = zvni_map_to_svi(vni->access_vlan, zif->brslave_info.br_if);
	if (vlan_if)
		dplane_neigh_read_for_vlan(zns, vlan_if);

	/* The VNI was just (re)announced to BGP: send every IRB route again. */
	zebra_evpn_adv_schedule(zevpn, true /* replay */);
}

int zebra_evpn_list_cmp(void *p1, void *p2)
{
	const struct zebra_evpn *zevpn1 = p1;
	const struct zebra_evpn *zevpn2 = p2;

	if (zevpn1->vni == zevpn2->vni)
		return 0;
	return (zevpn1->vni < zevpn2->vni) ? -1 : 1;
}

/* The instance of vni, NULL if there is none; without EVPN there is none. */
struct zebra_evpn *zebra_evpn_lookup(vni_t vni)
{
	return zevpn_domain_l2_find(vni);
}

/* A new instance of vni, which has none, in the set of the domain. */
struct zebra_evpn *zebra_evpn_add(vni_t vni)
{
	char buffer[80];
	struct zebra_evpn *zevpn = XCALLOC(MTYPE_ZEVPN, sizeof(*zevpn));

	zevpn->vni = vni;
	zevpn->binding = zevpn_binding_start_l2(zevpn);
	zevpn_domain_l2_add(zevpn);
	zevpn->flood_ctrl = VXLAN_FLOOD_INHERIT_GLOBAL;
	/* flooding and subnets from frr-services */
	zebra_evpn_model_vni_settings(zevpn);

	zebra_evpn_adv_init(zevpn);
	zebra_evpn_rcv_init(zevpn);
	zevpn->arp_nd_hosts = zsvc_vni_arp_nd_hosts(vni);
	zebra_evpn_es_evi_init(zevpn);

	snprintf(buffer, sizeof(buffer), "Zebra EVPN MAC Table vni: %u", vni);
	/* Create hash table for MAC */
	zevpn->mac_table = zebra_mac_db_create(buffer);

	/* Create hash table for neighbors */
	zebra_neigh_db_init(zevpn->neigh_table);

	return zevpn;
}

/* The instance leaves the set and is freed. */
int zebra_evpn_del(struct zebra_evpn *zevpn)
{
	struct zebra_l3vni *zl3vni;

	/*
	 * A dying EVPN is no candidate for anything its destruction
	 * re-evaluates: it leaves the set and stops being ready first, so
	 * the ES base search below never picks it.
	 */
	zevpn_domain_l2_del(zevpn);
	UNSET_FLAG(zevpn->flags, ZEVPN_READY_FOR_BGP);
	/* the vrrp sets of its bridge domain can no longer serve */
	zsvc_irb_devices_schedule();

	zl3vni = zl3vni_from_vrf(zevpn->vrf_id);
	if (zl3vni)
		listnode_delete(zl3vni->l2vnis, zevpn);
	zevpn_set_svi(zevpn->binding, NULL);
	/*
	 * Its subnet prefixes go as deleted where it was their last producer,
	 * on every path that destroys an EVPN.
	 */
	zebra_evpn_subnets_withdraw(zevpn);
	darr_free(zevpn->subnets);

	/* Drop the advertisement cache and any pending reconcile. */
	zebra_evpn_adv_cleanup(zevpn);
	zebra_evpn_rcv_cleanup(zevpn);

	/* Free the neighbor hash table. */
	zebra_neigh_db_fini(zevpn->neigh_table);

	/* Free the MAC hash table. */
	hash_clean_and_free(&zevpn->mac_table, NULL);

	/* Remove references to the zevpn in the MH databases */
	zebra_evpn_es_evi_cleanup(zevpn);

	zevpn_binding_end(&zevpn->binding);
	XFREE(MTYPE_ZEVPN, zevpn);

	return 0;
}

/*
 * Inform BGP about local EVPN addition.
 */
bool zebra_evpn_vlan_unmapped(const struct zebra_evpn *zevpn)
{
	return zebra_vxlan_if_vlan_unmapped(zevpn->binding->vxlan_if
						    ? zevpn->binding->vxlan_if->info
						    : NULL,
					    zevpn->vni);
}

vlanid_t zebra_evpn_fdb_vid(const struct zebra_evpn *zevpn)
{
	const struct zebra_if *zif = zevpn->binding->vxlan_if ? zevpn->binding->vxlan_if->info
							      : NULL;

	if (!zif)
		return 0;
	return zebra_vxlan_if_fdb_vid(zif, zebra_vxlan_if_vni_find(zif, zevpn->vni));
}

bool zebra_evpn_send_add_to_client(struct zebra_evpn *zevpn)
{
	struct zserv *client;
	struct stream *s;
	ifindex_t svi_index;
	struct ipaddr source;

	client = zserv_find_client(ZEBRA_ROUTE_BGP, 0);
	/* BGP may not be running. */
	if (!client)
		return false;

	/* While EVPN is off nothing is announced: its going on does it with the replay. */
	if (!zebra_evpn_on()) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("VNI %u: EVPN is off, not announced", zevpn->vni);
		return false;
	}

	/*
	 * Whether bgpd may be told of a VNI is asked here alone, whichever
	 * event asks for it. The full read tells each one, with its hosts.
	 */
	if (zebra_evpn_full_read_ahead()) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("VNI %u: a full read is still to begin, not announced",
				   zevpn->vni);
		return false;
	}

	if (!zevpn->pair.held) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("VNI %u waits for the bridge of its device, not announced",
				   zevpn->vni);
		return false;
	}

	if (zebra_evpn_vlan_unmapped(zevpn)) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("VNI %u has no VLAN on its bridge, not announced", zevpn->vni);
		return false;
	}

	if (zevpn->binding->vxlan_if &&
	    zebra_vxlan_if_vlan_blocked(zevpn->binding->vxlan_if->info, zevpn->vni)) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("VNI %u: the kernel blocks its VLAN, not announced", zevpn->vni);
		return false;
	}

	svi_index = zevpn->binding->svi_if ? zevpn->binding->svi_if->ifindex : 0;

	s = stream_new(ZEBRA_SMALL_PACKET_SIZE);

	zclient_create_header(s, ZEBRA_VNI_ADD, zebra_vrf_get_evpn_id());
	stream_putl(s, zevpn->vni);
	source = zevpn->pair.source;
	if (IS_IPADDR_NONE(&source)) {
		SET_IPADDR_V4(&source);
		source.ipaddr_v4.s_addr = INADDR_ANY;
	}
	stream_put_ipaddr(s, &source);
	stream_put(s, &zevpn->vrf_id, sizeof(vrf_id_t)); /* tenant vrf */
	stream_put_in_addr(s, &zevpn->pair.group);
	stream_put(s, &svi_index, sizeof(ifindex_t));

	/* Write packet size. */
	stream_putw_at(s, 0, stream_get_endp(s));

	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("Send EVPN_ADD %u %pIA tenant vrf %s(%u) SVI index %u to %s",
			   zevpn->vni, &source, vrf_id_to_name(zevpn->vrf_id), zevpn->vrf_id,
			   (zevpn->binding->svi_if ? zevpn->binding->svi_if->ifindex : 0),
			   zebra_route_string(client->proto));

	client->vniadd_cnt++;
	zserv_send_message(client, s);

	if (!CHECK_FLAG(zevpn->flags, ZEVPN_READY_FOR_BGP)) {
		/* a new instance has no host yet, and needs no pass of its own */
		if (zebra_neigh_db_count(zevpn->neigh_table) || hashcount(zevpn->mac_table))
			zebra_evpn_adv_settle(zevpn);
		SET_FLAG(zevpn->flags, ZEVPN_READY_FOR_BGP);
		/* once the EVPN is sent the ES-EVIs can also be replayed
		 * to BGP
		 */
		zebra_evpn_update_all_es(zevpn);
		/* and the vrrp sets of its bridge domain can serve */
		zsvc_irb_devices_schedule();
		/*
		 * Every host learned while the EVPN was not announced: none went
		 * out before, and the read of the kernel that follows finds them
		 * unchanged. The IRB routes come with zebra_evpn_adv's replay.
		 */
		zebra_evpn_adv_schedule(zevpn, true /* replay */);
		zebra_evpn_adv_mac_ip_changed(zevpn);
		zebra_evpn_send_mac_list_to_client(zevpn);
		zebra_evpn_send_neigh_to_client(zevpn);
	}
	return true;
}

/*
 * Inform BGP about local EVPN deletion.
 */
int zebra_evpn_send_del_to_client(struct zebra_evpn *zevpn)
{
	struct zserv *client;
	struct stream *s;

	/* BGP drops the EVPN's routes, it sends them again with the EVPN */
	zebra_evpn_rcv_flush(zevpn);

	/*
	 * The ready bit is the EVPN's published state, not the client's:
	 * it goes with the EVPN whether or not a client hears of it, so a
	 * retired EVPN is no ES base.
	 */
	if (CHECK_FLAG(zevpn->flags, ZEVPN_READY_FOR_BGP)) {
		UNSET_FLAG(zevpn->flags, ZEVPN_READY_FOR_BGP);
		/* the ES-EVIs must be removed from BGP before the EVPN is */
		zebra_evpn_update_all_es(zevpn);
		zsvc_irb_devices_schedule();
	}

	client = zserv_find_client(ZEBRA_ROUTE_BGP, 0);
	/* BGP may not be running. */
	if (!client)
		return 0;

	s = stream_new(ZEBRA_SMALL_PACKET_SIZE);
	stream_reset(s);

	zclient_create_header(s, ZEBRA_VNI_DEL, zebra_vrf_get_evpn_id());
	stream_putl(s, zevpn->vni);

	/* Write packet size. */
	stream_putw_at(s, 0, stream_get_endp(s));

	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("Send EVPN_DEL %u to %s", zevpn->vni,
			   zebra_route_string(client->proto));

	client->vnidel_cnt++;
	return zserv_send_message(client, s);
}

/*
 * See if remote VTEP matches with prefix.
 */
static int zebra_evpn_vtep_match(struct ipaddr *vtep_ip, struct zebra_vtep *zvtep)
{
	return ipaddr_is_same(vtep_ip, &zvtep->vtep_ip);
}

/*
 * Locate remote VTEP in EVPN hash table.
 */
struct zebra_vtep *zebra_evpn_vtep_find(struct zebra_evpn *zevpn, struct ipaddr *vtep_ip)
{
	struct zebra_vtep *zvtep;

	if (!zevpn)
		return NULL;

	for (zvtep = zevpn->vteps; zvtep; zvtep = zvtep->next) {
		if (zebra_evpn_vtep_match(vtep_ip, zvtep))
			break;
	}

	return zvtep;
}

/*
 * Add remote VTEP to EVPN hash table.
 */
struct zebra_vtep *zebra_evpn_vtep_add(struct zebra_evpn *zevpn, struct ipaddr *vtep_ip,
				       int flood_control, uint32_t session)

{
	struct zebra_vtep *zvtep;

	zvtep = XCALLOC(MTYPE_ZEVPN_VTEP, sizeof(struct zebra_vtep));

	zvtep->vtep_ip = *vtep_ip;
	zvtep->flood_control = flood_control;
	zvtep->session = session;

	if (zevpn->vteps)
		zevpn->vteps->prev = zvtep;
	zvtep->next = zevpn->vteps;
	zevpn->vteps = zvtep;

	return zvtep;
}

/*
 * Remove remote VTEP from EVPN hash table.
 */
int zebra_evpn_vtep_del(struct zebra_evpn *zevpn, struct zebra_vtep *zvtep)
{
	if (zvtep->next)
		zvtep->next->prev = zvtep->prev;
	if (zvtep->prev)
		zvtep->prev->next = zvtep->next;
	else
		zevpn->vteps = zvtep->next;

	zvtep->prev = zvtep->next = NULL;
	XFREE(MTYPE_ZEVPN_VTEP, zvtep);

	return 0;
}

/*
 * Delete all remote VTEPs for this EVPN (upon VNI delete). Also
 * uninstall from kernel if asked to.
 */
int zebra_evpn_vtep_del_all(struct zebra_evpn *zevpn, int uninstall, struct l2vni_walk_ctx *l2_wctx)
{
	struct zebra_vtep *zvtep, *zvtep_next;

	if (!zevpn)
		return -1;

	for (zvtep = zevpn->vteps; zvtep; zvtep = zvtep_next) {
		if (l2_wctx && zebra_evpn_sweep_turn_over(l2_wctx->left))
			break;
		zvtep_next = zvtep->next;
		/*
		 * Skip if we are doing stale cleanup, but this entry is not
		 * stale.
		 */
		if (l2_wctx && l2_wctx->gr_stale_cleanup &&
		    !rib_session_is_stale(zvtep->session, l2_wctx->stale_up_to))
			continue;
		if (l2_wctx)
			zebra_evpn_sweep_row_ends(l2_wctx->left);

		if (uninstall)
			zebra_evpn_vtep_uninstall(zevpn, &zvtep->vtep_ip);

		zebra_evpn_vtep_del(zevpn, zvtep);
	}

	return 0;
}

/*
 * Install remote VTEP into the kernel if the remote VTEP has asked
 * for head-end-replication.
 */
int zebra_evpn_vtep_install(struct zebra_evpn *zevpn, struct zebra_vtep *zvtep)
{
	if (!zevpn->binding->vxlan_if) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("VNI %u hash %p couldn't be installed - no intf", zevpn->vni,
				   zevpn);
		return -1;
	}

	if (zebra_evpn_flooding_head_end(zevpn) &&
	    (zvtep->flood_control == VXLAN_FLOOD_HEAD_END_REPL)) {
		if (ZEBRA_DPLANE_REQUEST_FAILURE ==
		    dplane_vtep_add(zevpn->binding->vxlan_if, &zvtep->vtep_ip, zevpn->vni))
			return -1;
	}

	return 0;
}

/*
 * Uninstall remote VTEP from the kernel.
 */
int zebra_evpn_vtep_uninstall(struct zebra_evpn *zevpn, struct ipaddr *vtep_ip)
{
	if (!zevpn->binding->vxlan_if) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("VNI %u hash %p couldn't be uninstalled - no intf",
				   zevpn->vni, zevpn);
		return -1;
	}

	if (ZEBRA_DPLANE_REQUEST_FAILURE ==
	    dplane_vtep_delete(zevpn->binding->vxlan_if, vtep_ip, zevpn->vni))
		return -1;

	return 0;
}

/*
 * Whether BUM is flooded with head-end replication on EVPN @zevpn: its own
 * mode if bgpd set one, the global one otherwise.
 */
bool zebra_evpn_flooding_head_end(const struct zebra_evpn *zevpn)
{
	if (zevpn->flood_ctrl == VXLAN_FLOOD_INHERIT_GLOBAL)
		return is_vxlan_flooding_head_end();

	return zevpn->flood_ctrl == VXLAN_FLOOD_HEAD_END_REPL;
}

/*
 * Install or uninstall flood entries in the kernel corresponding to
 * remote VTEPs. This is invoked upon change to BUM handling.
 */
void zebra_evpn_handle_flooding_remote_vteps(struct zebra_evpn *zevpn)
{
	struct zebra_vtep *zvtep;

	for (zvtep = zevpn->vteps; zvtep; zvtep = zvtep->next) {
		if (zebra_evpn_flooding_head_end(zevpn))
			zebra_evpn_vtep_install(zevpn, zvtep);
		else
			zebra_evpn_vtep_uninstall(zevpn, &zvtep->vtep_ip);
	}
}

static void zebra_evpn_process_sync_macip_add(struct zebra_evpn *zevpn,
					      const struct ethaddr *macaddr, uint16_t ipa_len,
					      const struct ipaddr *ipaddr, uint8_t flags,
					      uint8_t arp_nd, uint32_t seq, const esi_t *esi)
{
	char ipbuf[INET6_ADDRSTRLEN];
	bool sticky;
	bool remote_gw;
	struct zebra_neigh *n = NULL;
	struct zebra_mac *mac = NULL;

	sticky = !!CHECK_FLAG(flags, ZEBRA_MACIP_TYPE_STICKY);
	remote_gw = !!CHECK_FLAG(flags, ZEBRA_MACIP_TYPE_GW);
	/* a static entry of the peer (zebra_evpn_rcv_flags_static()) is not synced */
	if (zebra_evpn_rcv_flags_static(zevpn, flags)) {
		if (IS_ZEBRA_DEBUG_VXLAN || IS_ZEBRA_DEBUG_EVPN_MH_NEIGH
		    || IS_ZEBRA_DEBUG_EVPN_MH_MAC)
			zlog_debug(
				"Ignore sync-macip vni %u mac %pEA%s%s%s%s",
				zevpn->vni,
				macaddr,
				ipa_len ? " IP " : "",
				ipa_len ? ipaddr2str(ipaddr, ipbuf, sizeof(ipbuf)) : "",
				sticky ? " sticky" : "",
				remote_gw ? " remote_gw" : "");
		return;
	}

	if (!ipa_len) {
		/* MAC update */
		(void)zebra_evpn_proc_sync_mac_update(zevpn, macaddr, ipa_len,
						      ipaddr, flags, seq, esi);
	} else {
		/* MAC-IP update */
		mac = zebra_evpn_mac_lookup(zevpn, macaddr);
		if (!mac) {
			mac = zebra_evpn_proc_sync_mac_update(zevpn, macaddr,
							      ipa_len, ipaddr, flags, seq, esi);
		}
		if (!mac)
			return;

		n = zebra_evpn_neigh_lookup(zevpn, ipaddr);
		if (n && !zebra_evpn_neigh_is_bgp_seq_ok(zevpn, n, macaddr, seq, true))
			return;

		zebra_evpn_proc_sync_neigh_update(zevpn, n, ipa_len, ipaddr, flags, arp_nd, seq,
						  esi, mac);
	}
}

/************************** remote mac-ip handling **************************/
/* Process a remote MACIP add from BGP. */
void zebra_evpn_rem_macip_add(vni_t vni, const struct ethaddr *macaddr, uint16_t ipa_len,
			      const struct ipaddr *ipaddr, uint8_t flags, uint8_t arp_nd,
			      uint32_t seq, struct ipaddr *vtep_ip, const esi_t *esi,
			      const struct ipaddr *peer_vtep, uint32_t session)
{
	struct zebra_evpn *zevpn;
	struct interface *ifp = NULL;
	struct zebra_if *zif = NULL;

	/* Locate EVPN hash entry - expected to exist. */
	zevpn = zebra_evpn_lookup(vni);
	if (!zevpn) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("Unknown VNI %u upon remote MACIP ADD", vni);
		return;
	}

	ifp = zevpn->binding->vxlan_if;
	if (ifp)
		zif = ifp->info;
	if (!ifp || !if_is_operative(ifp) || !zif || !zif->brslave_info.br_if) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug(
				"Ignoring remote MACIP ADD VNI %u, invalid interface state or info",
				vni);
		return;
	}

	/*
	 * zebra keeps the route BGP selected and installs what it makes of it,
	 * see zebra_evpn_rcv.h, as remote route or as sync route of a local ES
	 * alike.
	 */
	zebra_evpn_rcv_remote_add(zevpn, macaddr, ipa_len ? ipaddr : NULL, flags, arp_nd, seq,
				  vtep_ip, esi, peer_vtep, session);
}

bool zebra_evpn_rem_macip_is_sync(uint8_t flags, const esi_t *esi)
{
	struct zebra_evpn_es *es;

	if (!CHECK_FLAG(flags, ZEBRA_MACIP_TYPE_SYNC_PATH))
		return false;
	es = zebra_evpn_es_find(esi);
	return es && CHECK_FLAG(es->flags, ZEBRA_EVPNES_READY_FOR_BGP);
}

void zebra_evpn_rem_macip_install(struct zebra_evpn *zevpn, const struct ethaddr *macaddr,
				  uint16_t ipa_len, const struct ipaddr *ipaddr, uint8_t flags,
				  uint8_t arp_nd, uint32_t seq, const struct ipaddr *vtep,
				  const esi_t *esi, uint32_t session)
{
	struct ipaddr vtep_copy = *vtep, *vtep_ip = &vtep_copy;
	vni_t vni = zevpn->vni;
	struct interface *ifp = zevpn->binding->vxlan_if;
	struct zebra_if *zif = ifp ? ifp->info : NULL;
	struct zebra_vtep *zvtep;
	struct zebra_mac *mac = NULL;

	/* a kept route installs only where it could come in */
	if (!ifp || !if_is_operative(ifp) || !zif || !zif->brslave_info.br_if)
		return;

	/* Type-2 routes from another PE can be interpreted as remote or
	 * SYNC based on the destination ES -
	 * SYNC - if ES is local
	 * REMOTE - if ES is not local
	 */
	if (CHECK_FLAG(flags, ZEBRA_MACIP_TYPE_SYNC_PATH)) {
		if (zebra_evpn_rem_macip_is_sync(flags, esi)) {
			zebra_evpn_process_sync_macip_add(zevpn, macaddr, ipa_len, ipaddr, flags,
							  arp_nd, seq, esi);
		} else {
			if (IS_ZEBRA_DEBUG_EVPN_MH_ES) {
				char esi_str[ESI_STR_LEN];

				esi_to_str(esi, esi_str, sizeof(esi_str));
				zlog_debug("Ignore sync-macip add; ES %s is not ready", esi_str);
			}
		}

		return;
	}

	/* The remote VTEP specified should normally exist, but it is
	 * possible that when peering comes up, peer may advertise MACIP
	 * routes before advertising type-3 routes.
	 */
	if (!ipaddr_is_zero(vtep_ip)) {
		zvtep = zebra_evpn_vtep_find(zevpn, vtep_ip);
		if (!zvtep) {
			zvtep = zebra_evpn_vtep_add(zevpn, vtep_ip, VXLAN_FLOOD_DISABLED, session);
			if (!zvtep) {
				flog_err(
					EC_ZEBRA_VTEP_ADD_FAILED,
					"Failed to add remote VTEP, VNI %u zevpn %p upon remote MACIP ADD",
					vni, zevpn);
				return;
			}

			zebra_evpn_vtep_install(zevpn, zvtep);
		} else if (zvtep->session != RIB_SESSION_KERNEL) {
			/* of a flood entry the kernel had only the type-3 route is the word */
			zvtep->session = MAX(zvtep->session, session);
		}
	}

	if (!zebra_evpn_on())
		return;

	if (!ipa_len) {
		/* MAC update */
		zebra_evpn_mac_remote_macip_add(zevpn, macaddr, vtep_ip, flags, seq, esi);
	} else {
		/* MAC-IP update
		 * Add auto MAC if it doesn't exist.
		 */
		mac = zebra_evpn_mac_lookup(zevpn, macaddr);
		if (!mac) {
			mac = zebra_evpn_mac_add_auto(zevpn, macaddr);

			if (IS_ZEBRA_DEBUG_VXLAN)
				zlog_debug(
					"Neigh %pIA: MAC %pEA not found, Auto MAC created",
					ipaddr, macaddr);
		}

		zebra_evpn_neigh_remote_macip_add(zevpn, ipaddr, mac, vtep_ip, flags, arp_nd, seq);
	}
}

/* Process a remote MACIP delete from BGP. */
void zebra_evpn_rem_macip_del(vni_t vni, const struct ethaddr *macaddr, uint16_t ipa_len,
			      const struct ipaddr *ipaddr, struct ipaddr *vtep_ip, uint32_t session)
{
	struct zebra_evpn *zevpn;

	if (!macaddr) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("NULL MAC address provided for remote MACIP DEL VNI %u", vni);
		return;
	}

	/* Locate EVPN hash entry - expected to exist. */
	zevpn = zebra_evpn_lookup(vni);
	if (!zevpn) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("Unknown VNI %u upon remote MACIP DEL", vni);
		return;
	}
	zebra_evpn_rcv_remote_del(zevpn, macaddr, ipa_len ? ipaddr : NULL, vtep_ip, session);
}

void zebra_evpn_rem_macip_uninstall(struct zebra_evpn *zevpn, const struct ethaddr *macaddr,
				    uint16_t ipa_len, const struct ipaddr *ipaddr,
				    const struct ipaddr *vtep_ip)
{
	vni_t vni = zevpn->vni;
	struct zebra_mac *mac = NULL;
	struct zebra_neigh *n = NULL;
	struct interface *ifp = NULL;
	struct zebra_if *zif = NULL;
	struct zebra_ns *zns;
	struct zebra_vxlan_vni *vnip;
	char buf1[INET6_ADDRSTRLEN];

	ifp = zevpn->binding->vxlan_if;
	if (ifp)
		zif = ifp->info;
	if (!ifp || !if_is_operative(ifp) || !zif || !zif->brslave_info.br_if) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug(
				"Ignoring remote MACIP DEL VNI %u, invalid interface state or info",
				vni);
		return;
	}
	zns = zebra_ns_get();
	vnip = zebra_vxlan_if_vni_find(zif, vni);
	if (!vnip) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("VNI %u not in interface upon remote MACIP DEL", vni);
		return;
	}

	mac = zebra_evpn_mac_lookup(zevpn, macaddr);
	if (ipa_len)
		n = zebra_evpn_neigh_lookup(zevpn, ipaddr);

	/*
	 * zebra refused the route when it came (zebra_evpn_rcv.h): nothing of
	 * it is installed, the IRB entries stay.
	 */
	if ((mac && CHECK_FLAG(mac->flags, ZEBRA_MAC_LOCAL) &&
	     CHECK_FLAG(mac->flags, ZEBRA_MAC_IRB)) ||
	    (n && CHECK_FLAG(n->flags, ZEBRA_NEIGH_IRB))) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("VNI %u: ignoring remote MACIP DEL MAC %pEA%s%s of an IRB entry",
				   vni, macaddr, ipa_len ? " IP " : "",
				   ipa_len ? ipaddr2str(ipaddr, buf1, sizeof(buf1)) : "");
		return;
	}

	/* If the remote MAC doesn't exist there is nothing more to do. */
	if (!mac) {
		if (n)
			zlog_warn("Failed to locate MAC %pEA for Neigh %pIA VNI %u upon remote MACIP DEL",
				  macaddr, ipaddr, vni);
		else if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("Failed to locate MAC %pEA & Neigh %pIA VNI %u upon remote MACIP DEL",
				   macaddr, ipaddr, vni);
		return;
	}

	/*
	 * bgpd says a MAC and each of its addresses in routes of their own. The
	 * withdrawal of an address is no word on the MAC, also where its neighbor
	 * is gone or was never there: a MAC held for neighbors alone goes with
	 * the last of them.
	 */
	if (ipa_len) {
		if (n)
			zebra_evpn_neigh_remote_uninstall(zevpn, n, mac, ipaddr);
		else
			zebra_evpn_deref_ip2mac(zevpn, mac);
		return;
	}

	/* DAD: when MAC is freeze state as remote learn event,
	 * remote mac-ip delete event is received will result in freeze
	 * entry removal, first fetch kernel for the same entry present
	 * as LOCAL and reachable, avoid deleting this entry instead
	 * use kerenel local entry to update during unfreeze time.
	 */
	if (zebra_evpn_mac_frozen(mac) && CHECK_FLAG(mac->flags, ZEBRA_MAC_REMOTE)) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("%s: MAC %pEA (flags 0x%x) is remote and duplicate, read kernel for local entry",
				   __func__, macaddr, mac->flags);
		dplane_fdb_read_specific_mac(zns, zif->brslave_info.br_if, macaddr,
					     vnip->access_vlan);
	}

	if (CHECK_FLAG(mac->flags, ZEBRA_MAC_LOCAL))
		zebra_evpn_sync_mac_del(mac);
	else if (CHECK_FLAG(mac->flags, ZEBRA_MAC_REMOTE))
		zebra_evpn_rem_mac_del(zevpn, mac);
}

/************************** EVPN BGP config management ************************/
/*
 * 5000 rows with their device rows are some 30 ms of the main thread. More of
 * them in one go keep the sessions and the kernel's messages waiting.
 */
#define ZEBRA_EVPN_SWEEP_ROWS 5000

unsigned int zebra_evpn_sweep_rows(void)
{
	return ZEBRA_EVPN_SWEEP_ROWS;
}

void zebra_evpn_remote_end(struct zebra_evpn *zevpn, int64_t cut, unsigned int *left)
{
	struct l2vni_walk_ctx wctx = {
		.gr_stale_cleanup = true,
		.stale_up_to = cut,
		.left = left,
	};

	/* first the routes kept: the entries made of one go as at its withdrawal */
	zebra_evpn_rcv_routes_end(zevpn, cut, left);
	/* then the entries without a route: from the kernel, or left while the device was down */
	zebra_evpn_neigh_del_all(zevpn, 1, 0, DEL_REMOTE_NEIGH, &wctx);
	zebra_evpn_mac_del_all(zevpn, 1, 0, DEL_REMOTE_MAC | DEL_REMOTE_MAC_FROM_VTEP, &wctx);
	zebra_evpn_vtep_del_all(zevpn, 1, &wctx);
}

void zebra_evpn_remote_end_vni(vni_t vni, uint32_t session)
{
	struct zebra_evpn *zevpn = zebra_evpn_lookup(vni);

	if (zevpn)
		zebra_evpn_remote_end(zevpn, session, NULL);
}

void zebra_evpn_cfg_cleanup(struct zebra_evpn *zevpn, void *ctxt)
{
	struct l2vni_walk_ctx *wctx = ctxt;
	int64_t cut = wctx->gr_stale_cleanup ? wctx->stale_up_to : RIB_CUT_ALL;

	if (!wctx->gr_stale_cleanup) {
		zevpn->advertise_subnet = 0;
		darr_free(zevpn->subnets);
		zevpn->flood_ctrl = VXLAN_FLOOD_INHERIT_GLOBAL;
	}

	zebra_evpn_remote_end(zevpn, cut, wctx->left);
	zebra_evpn_rcv_peers_end(zevpn, cut, wctx->left);
}
