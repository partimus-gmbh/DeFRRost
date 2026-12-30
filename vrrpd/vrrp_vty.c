// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * VRRP CLI commands.
 * Copyright (C) 2018-2019 Cumulus Networks, Inc.
 * Quentin Young
 */
#include <zebra.h>

#include "lib/command.h"
#include "lib/if.h"
#include "lib/ipaddr.h"
#include "lib/json.h"
#include "lib/northbound_cli.h"
#include "lib/prefix.h"
#include "lib/termtable.h"
#include "lib/vty.h"
#include "lib/vrf.h"
#include "lib/zclient.h"

#include "vrrp.h"
#include "vrrp_debug.h"
#include "vrrp_vty.h"
#include "vrrp_zebra.h"
#include "vrrpd/vrrp_vty_clippy.c"


#define VRRP_STR "Virtual Router Redundancy Protocol\n"
#define VRRP_VRID_STR "Virtual Router ID\n"

static const char *if_name(const struct interface *ifp, const char *none)
{
	return ifp ? ifp->name : none;
}

/* What the election of r is over: one over IPv6 can decide for the IPv4 addresses too */
static const char *family_name(const struct vrrp_router *r)
{
	return r->family == AF_INET6 ? "ipv6" : "ipv4";
}

/*
 * Build JSON representation of VRRP instance.
 *
 * vr
 *    VRRP router to build json object from
 *
 * Returns:
 *    JSON representation of VRRP instance. Must be freed by caller.
 */
static struct json_object *vrrp_build_json(struct vrrp_vrouter *vr)
{
	char ethstr4[ETHER_ADDR_STRLEN];
	char ethstr6[ETHER_ADDR_STRLEN];
	char ipstr[INET6_ADDRSTRLEN];
	const struct vrrp_router *ip4 = vrrp_ip4_router(vr);
	const char *stastr4 = vrrp_state_names[ip4->fsm.state];
	const char *stastr6 = vrrp_state_names[vr->v6->fsm.state];
	char sipstr4[INET6_ADDRSTRLEN] = {};
	char sipstr6[INET6_ADDRSTRLEN] = {};
	struct listnode *ln;
	struct ipaddr *ip;
	struct json_object *j = json_object_new_object();
	struct json_object *v4 = json_object_new_object();
	struct json_object *v4_stats = json_object_new_object();
	struct json_object *v4_addrs = json_object_new_array();
	struct json_object *v6 = json_object_new_object();
	struct json_object *v6_stats = json_object_new_object();
	struct json_object *v6_addrs = json_object_new_array();
	const struct list *addrs4 = ip4->family == AF_INET ? ip4->addrs : ip4->addrs4;
	const struct zapi_vrrp_run *key = &vr->of;
	struct json_object *of = json_object_new_object();

	prefix_mac2str(ip4->family == AF_INET ? &ip4->vmac : &ip4->vmac4, ethstr4, sizeof(ethstr4));
	prefix_mac2str(&vr->v6->vmac, ethstr6, sizeof(ethstr6));

	json_object_int_add(j, "vrid", vr->vrid);
	if (vr->interface[0]) {
		json_object_string_add(of, "interface", vr->interface);
		json_object_int_add(of, "id", vr->vrid);
	} else {
		json_object_string_add(of, "vpls", key->vpls);
		if (key->tenant[0])
			json_object_string_add(of, "vrf", key->tenant);
		json_object_string_add(of, "anycast", key->set);
	}
	json_object_object_add(j, vr->interface[0] ? "group" : "servicesSet", of);
	json_object_int_add(j, "version", vr->version);
	json_object_boolean_add(j, "shutdown", !vr->v4->number && !vr->v6->number);
	json_object_boolean_add(j, "preemptMode", vr->preempt_mode);
	json_object_boolean_add(j, "acceptMode", vr->accept_mode);
	json_object_boolean_add(j, "checksumWithIpv4Pseudoheader",
				vr->checksum_with_ipv4_pseudoheader);
	json_object_string_add(j, "interface", if_name(vrrp_if_parent(vr), ""));
	json_object_int_add(j, "advertisementInterval",
			    vr->advertisement_interval * CS2MS);
	json_object_int_add(j, "priority", vr->priority);
	/* v4 */
	json_object_string_add(v4, "interface", if_name(vrrp_if_ip4(ip4), ""));
	json_object_string_add(v4, "vmac", ethstr4);
	ipaddr2str(&ip4->src, sipstr4, sizeof(sipstr4));
	json_object_string_add(v4, "primaryAddress", sipstr4);
	json_object_string_add(v4, "status", stastr4);
	if (ip4->shut[0])
		json_object_string_add(v4, "shutdownReason", ip4->shut);
	/* the instances speak versions of their own */
	json_object_int_add(v4, "version", ip4->version);
	json_object_string_add(v4, "advertisementFamily", family_name(ip4));
	json_object_int_add(v4, "effectivePriority", ip4->priority);
	json_object_int_add(v4, "masterAdverInterval", ip4->master_adver_interval * CS2MS);
	json_object_int_add(v4, "skewTime", ip4->skew_time * CS2MS);
	json_object_int_add(v4, "masterDownInterval", ip4->master_down_interval * CS2MS);
	/* v4 stats */
	json_object_int_add(v4_stats, "adverTx", ip4->stats.adver_tx_cnt);
	json_object_int_add(v4_stats, "adverRx", ip4->stats.adver_rx_cnt);
	json_object_int_add(v4_stats, "garpTx", ip4->stats.garp_tx_cnt);
	json_object_int_add(v4_stats, "transitions", ip4->stats.trans_cnt);
	json_object_object_add(v4, "stats", v4_stats);
	/* v4 addrs */
	if (addrs4->count) {
		for (ALL_LIST_ELEMENTS_RO(addrs4, ln, ip)) {
			inet_ntop(AF_INET, &ip->ipaddr_v4, ipstr, sizeof(ipstr));
			json_object_array_add(v4_addrs,
					      json_object_new_string(ipstr));
		}
	}
	json_object_object_add(v4, "addresses", v4_addrs);
	json_object_object_add(j, "v4", v4);

	/* v6 */
	json_object_string_add(v6, "interface", if_name(vrrp_if_mvl(vr->v6), ""));
	json_object_string_add(v6, "vmac", ethstr6);
	ipaddr2str(&vr->v6->src, sipstr6, sizeof(sipstr6));
	if (strlen(sipstr6) == 0 && vr->v6->src.ip.addr == 0x00)
		strlcat(sipstr6, "::", sizeof(sipstr6));
	json_object_string_add(v6, "primaryAddress", sipstr6);
	json_object_string_add(v6, "status", stastr6);
	if (vr->v6->shut[0])
		json_object_string_add(v6, "shutdownReason", vr->v6->shut);
	json_object_int_add(v6, "version", vr->v6->version);
	json_object_string_add(v6, "advertisementFamily", family_name(vr->v6));
	json_object_int_add(v6, "effectivePriority", vr->v6->priority);
	json_object_int_add(v6, "masterAdverInterval",
			    vr->v6->master_adver_interval * CS2MS);
	json_object_int_add(v6, "skewTime", vr->v6->skew_time * CS2MS);
	json_object_int_add(v6, "masterDownInterval",
			    vr->v6->master_down_interval * CS2MS);
	/* v6 stats */
	json_object_int_add(v6_stats, "adverTx", vr->v6->stats.adver_tx_cnt);
	json_object_int_add(v6_stats, "adverRx", vr->v6->stats.adver_rx_cnt);
	json_object_int_add(v6_stats, "neighborAdverTx",
			    vr->v6->stats.una_tx_cnt);
	json_object_int_add(v6_stats, "transitions", vr->v6->stats.trans_cnt);
	json_object_object_add(v6, "stats", v6_stats);
	/* v6 addrs */
	if (vr->v6->addrs->count) {
		for (ALL_LIST_ELEMENTS_RO(vr->v6->addrs, ln, ip)) {
			inet_ntop(vr->v6->family, &ip->ipaddr_v6, ipstr,
				  sizeof(ipstr));
			json_object_array_add(v6_addrs,
					      json_object_new_string(ipstr));
		}
	}
	json_object_object_add(v6, "addresses", v6_addrs);
	json_object_object_add(j, "v6", v6);

	return j;
}

/*
 * Dump VRRP instance status to VTY.
 *
 * vty
 *    vty to dump to
 *
 * vr
 *    VRRP router to dump
 */
static void vrrp_show(struct vty *vty, struct vrrp_vrouter *vr)
{
	char ethstr4[ETHER_ADDR_STRLEN];
	char ethstr6[ETHER_ADDR_STRLEN];
	char ipstr[INET6_ADDRSTRLEN];
	const struct vrrp_router *ip4 = vrrp_ip4_router(vr);
	const char *stastr4 = vrrp_state_names[ip4->fsm.state];
	const char *stastr6 = vrrp_state_names[vr->v6->fsm.state];
	char sipstr4[INET6_ADDRSTRLEN] = {};
	char sipstr6[INET6_ADDRSTRLEN] = {};
	struct listnode *ln;
	struct ipaddr *ip;

	const struct list *addrs4 = ip4->family == AF_INET ? ip4->addrs : ip4->addrs4;
	const struct zapi_vrrp_run *key = &vr->of;
	struct ttable *tt = ttable_new(&ttable_styles[TTSTYLE_BLANK]);

	ttable_add_row(tt, "%s|%u", "Virtual Router ID", vr->vrid);
	if (vr->interface[0])
		ttable_add_row(tt, "%s|%s %u", "Group", vr->interface, vr->vrid);
	else
		ttable_add_row(tt, "%s|vpls %s%s%s anycast %s", "Services Set", key->vpls,
			       key->tenant[0] ? " vrf " : "", key->tenant, key->set);
	ttable_add_row(tt, "%s|IPv4 %hhu, IPv6 %hhu", "Protocol Version", ip4->version,
		       vr->v6->version);
	ttable_add_row(tt, "%s|%s", "Advertisements for IPv4 over",
		       ip4->family == AF_INET6 ? "IPv6" : "IPv4");
	ttable_add_row(tt, "%s|%s", "Shutdown", vr->v4->number || vr->v6->number ? "No" : "Yes");
	if (ip4->shut[0])
		ttable_add_row(tt, "%s|%s", "Shutdown Reason (v4)", ip4->shut);
	if (vr->v6->shut[0])
		ttable_add_row(tt, "%s|%s", "Shutdown Reason (v6)", vr->v6->shut);
	ttable_add_row(tt, "%s|%s", "Interface", if_name(vrrp_if_parent(vr), ""));
	prefix_mac2str(ip4->family == AF_INET ? &ip4->vmac : &ip4->vmac4, ethstr4, sizeof(ethstr4));
	prefix_mac2str(&vr->v6->vmac, ethstr6, sizeof(ethstr6));
	ttable_add_row(tt, "%s|%s", "VRRP interface (v4)", if_name(vrrp_if_ip4(ip4), "None"));
	ttable_add_row(tt, "%s|%s", "VRRP interface (v6)", if_name(vrrp_if_mvl(vr->v6), "None"));
	ipaddr2str(&ip4->src, sipstr4, sizeof(sipstr4));
	ipaddr2str(&vr->v6->src, sipstr6, sizeof(sipstr6));
	if (strlen(sipstr6) == 0 && vr->v6->src.ip.addr == 0x00)
		strlcat(sipstr6, "::", sizeof(sipstr6));
	ttable_add_row(tt, "%s|%s", "Primary IP (v4)", sipstr4);
	ttable_add_row(tt, "%s|%s", "Primary IP (v6)", sipstr6);
	ttable_add_row(tt, "%s|%s", "Virtual MAC (v4)", ethstr4);
	ttable_add_row(tt, "%s|%s", "Virtual MAC (v6)", ethstr6);
	ttable_add_row(tt, "%s|%s", "Status (v4)", stastr4);
	ttable_add_row(tt, "%s|%s", "Status (v6)", stastr6);
	ttable_add_row(tt, "%s|%hhu", "Priority", vr->priority);
	ttable_add_row(tt, "%s|%hhu", "Effective Priority (v4)", ip4->priority);
	ttable_add_row(tt, "%s|%hhu", "Effective Priority (v6)",
		       vr->v6->priority);
	ttable_add_row(tt, "%s|%s", "Preempt Mode",
		       vr->preempt_mode ? "Yes" : "No");
	ttable_add_row(tt, "%s|%s", "Accept Mode",
		       vr->accept_mode ? "Yes" : "No");
	ttable_add_row(tt, "%s|%s", "Checksum with IPv4 Pseudoheader",
		       vr->checksum_with_ipv4_pseudoheader ? "Yes" : "No");
	ttable_add_row(tt, "%s|%d ms", "Advertisement Interval",
		       vr->advertisement_interval * CS2MS);
	ttable_add_row(tt, "%s|%d ms (stale)", "Master Advertisement Interval (v4) Rx",
		       ip4->master_adver_interval * CS2MS);
	ttable_add_row(tt, "%s|%d ms (stale)",
		       "Master Advertisement Interval (v6) Rx",
		       vr->v6->master_adver_interval * CS2MS);
	ttable_add_row(tt, "%s|%u", "Advertisements Tx (v4)", ip4->stats.adver_tx_cnt);
	ttable_add_row(tt, "%s|%u", "Advertisements Tx (v6)",
		       vr->v6->stats.adver_tx_cnt);
	ttable_add_row(tt, "%s|%u", "Advertisements Rx (v4)", ip4->stats.adver_rx_cnt);
	ttable_add_row(tt, "%s|%u", "Advertisements Rx (v6)",
		       vr->v6->stats.adver_rx_cnt);
	ttable_add_row(tt, "%s|%u", "Gratuitous ARP Tx (v4)", ip4->stats.garp_tx_cnt);
	ttable_add_row(tt, "%s|%u", "Neigh. Adverts Tx (v6)",
		       vr->v6->stats.una_tx_cnt);
	ttable_add_row(tt, "%s|%u", "State transitions (v4)", ip4->stats.trans_cnt);
	ttable_add_row(tt, "%s|%u", "State transitions (v6)",
		       vr->v6->stats.trans_cnt);
	ttable_add_row(tt, "%s|%d ms", "Skew Time (v4)", ip4->skew_time * CS2MS);
	ttable_add_row(tt, "%s|%d ms", "Skew Time (v6)",
		       vr->v6->skew_time * CS2MS);
	ttable_add_row(tt, "%s|%d ms", "Master Down Interval (v4)",
		       ip4->master_down_interval * CS2MS);
	ttable_add_row(tt, "%s|%d ms", "Master Down Interval (v6)",
		       vr->v6->master_down_interval * CS2MS);
	ttable_add_row(tt, "%s|%u", "IPv4 Addresses", addrs4->count);

	char fill[35];

	memset(fill, '.', sizeof(fill));
	fill[sizeof(fill) - 1] = 0x00;
	if (addrs4->count) {
		for (ALL_LIST_ELEMENTS_RO(addrs4, ln, ip)) {
			inet_ntop(AF_INET, &ip->ipaddr_v4, ipstr, sizeof(ipstr));
			ttable_add_row(tt, "%s|%s", fill, ipstr);
		}
	}

	ttable_add_row(tt, "%s|%u", "IPv6 Addresses", vr->v6->addrs->count);

	if (vr->v6->addrs->count) {
		for (ALL_LIST_ELEMENTS_RO(vr->v6->addrs, ln, ip)) {
			inet_ntop(vr->v6->family, &ip->ipaddr_v6, ipstr,
				  sizeof(ipstr));
			ttable_add_row(tt, "%s|%s", fill, ipstr);
		}
	}

	char *table = ttable_dump(tt, "\n");

	vty_out(vty, "\n%s\n", table);
	XFREE(MTYPE_TMP_TTABLE, table);
	ttable_del(tt);
}

/*
 * Sort comparator, used when sorting VRRP instances for display purposes.
 *
 * Sorts by interface name first, then by VRID ascending.
 */
static int vrrp_instance_display_sort_cmp(const void **d1, const void **d2)
{
	const struct vrrp_vrouter *vr1 = *d1;
	const struct vrrp_vrouter *vr2 = *d2;
	int result;

	result = strcmp(vrrp_if_name(vr1), vrrp_if_name(vr2));
	result += !result * (vr1->vrid - vr2->vrid);

	return result;
}

/* clang-format off */

DEFPY_YANG(vrrp_vrid_show,
      vrrp_vrid_show_cmd,
      "show vrrp [interface INTERFACE$ifn] [(1-255)$vrid] [json$json]",
      SHOW_STR
      VRRP_STR
      INTERFACE_STR
      "Only show VRRP instances on this interface\n"
      VRRP_VRID_STR
      JSON_STR)
{
	struct vrrp_vrouter *vr;
	struct listnode *ln;
	struct list *ll = hash_to_list(vrrp_vrouters_hash);
	struct json_object *j = json_object_new_array();

	list_sort(ll, vrrp_instance_display_sort_cmp);

	for (ALL_LIST_ELEMENTS_RO(ll, ln, vr)) {
		if (ifn && !strmatch(ifn, vrrp_if_name(vr)))
			continue;
		if (vrid && ((uint8_t) vrid) != vr->vrid)
			continue;

		if (!json)
			vrrp_show(vty, vr);
		else
			json_object_array_add(j, vrrp_build_json(vr));
	}

	if (json)
		vty_out(vty, "%s\n",
			json_object_to_json_string_ext(
				j, JSON_C_TO_STRING_PRETTY));

	json_object_free(j);

	list_delete(&ll);

	return CMD_SUCCESS;
}

DEFPY_YANG(vrrp_vrid_show_summary,
      vrrp_vrid_show_summary_cmd,
      "show vrrp [interface INTERFACE$ifn] [(1-255)$vrid] summary",
      SHOW_STR
      VRRP_STR
      INTERFACE_STR
      "Only show VRRP instances on this interface\n"
      VRRP_VRID_STR
      "Summarize all VRRP instances\n")
{
	const struct vrrp_router *ip4;
	struct vrrp_vrouter *vr;
	struct listnode *ln;
	struct list *ll = hash_to_list(vrrp_vrouters_hash);

	list_sort(ll, vrrp_instance_display_sort_cmp);

	struct ttable *tt = ttable_new(&ttable_styles[TTSTYLE_BLANK]);

	ttable_add_row(
		tt, "Interface|VRID|Priority|IPv4|IPv6|State (v4)|State (v6)");
	ttable_rowseps(tt, 0, BOTTOM, true, '-');

	for (ALL_LIST_ELEMENTS_RO(ll, ln, vr)) {
		if (ifn && !strmatch(ifn, vrrp_if_name(vr)))
			continue;
		if (vrid && ((uint8_t)vrid) != vr->vrid)
			continue;

		ip4 = vrrp_ip4_router(vr);
		ttable_add_row(
			tt, "%s|%u|%hhu|%d|%d|%s|%s",
			vrrp_if_name(vr), vr->vrid, vr->priority,
			ip4->family == AF_INET ? ip4->addrs->count : ip4->addrs4->count,
			vr->v6->addrs->count, vrrp_state_names[ip4->fsm.state],
			vrrp_state_names[vr->v6->fsm.state]);
	}

	char *table = ttable_dump(tt, "\n");

	vty_out(vty, "\n%s\n", table);
	XFREE(MTYPE_TMP_TTABLE, table);
	ttable_del(tt);

	list_delete(&ll);

	return CMD_SUCCESS;
}


DEFPY_YANG(debug_vrrp,
      debug_vrrp_cmd,
      "[no] debug vrrp [{protocol$proto|packets$pkt|sockets$sock|ndisc$ndisc|arp$arp|zebra$zebra}]",
      NO_STR
      DEBUG_STR
      VRRP_STR
      "Debug protocol state\n"
      "Debug sent and received packets\n"
      "Debug socket creation and configuration\n"
      "Debug Neighbor Discovery\n"
      "Debug ARP\n"
      "Debug Zebra events\n")
{
	/* If no specific are given on/off them all */
	if (strmatch(argv[argc - 1]->text, "vrrp"))
		vrrp_debug_set(NULL, 0, vty->node, !no, true, true, true, true, true, true);
	else
		vrrp_debug_set(NULL, 0, vty->node, !no, !!proto, !!pkt,
			       !!sock, !!ndisc, !!arp, !!zebra);

	return CMD_SUCCESS;
}

DEFUN_NOSH (show_debugging_vrrp,
	    show_debugging_vrrp_cmd,
	    "show debugging [vrrp]",
	    SHOW_STR
	    DEBUG_STR
	    "VRRP information\n")
{
	vty_out(vty, "VRRP debugging status:\n");

	cmd_show_lib_debugs(vty);

	return CMD_SUCCESS;
}

/* clang-format on */

void vrrp_vty_init(void)
{
	install_element(VIEW_NODE, &vrrp_vrid_show_cmd);
	install_element(VIEW_NODE, &vrrp_vrid_show_summary_cmd);
	install_element(ENABLE_NODE, &show_debugging_vrrp_cmd);
	install_element(ENABLE_NODE, &debug_vrrp_cmd);
	install_element(CONFIG_NODE, &debug_vrrp_cmd);
}
