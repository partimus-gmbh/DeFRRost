// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * What the commands of the l2vpn evpn node of an instance call out to,
 * observed through the classic CLI: every command line is parsed and run by
 * cmd_execute_command() in a session
 * that entered the instance and `address-family l2vpn evpn`, as a vty
 * session does it (test_bgp_cli_probe.h). Nothing here names a handler or
 * a function behind one, so the program is the same before and after the
 * code behind the commands moves. It is a program of its own: the VNI node
 * and the other EVPN commands have theirs.
 *
 * The commands: [no] flooding, [no] autort rfc8365-compatible, [no]
 * default-originate, dup-addr-detection in its three forms, [no] mac-vrf
 * soo, [no] advertise <afi> <safi>, [no] disable-ead-evi-rx and -tx, [no]
 * enable-resolve-overlay-index, [no] advertise-pip, [no]
 * ead-es-route-target export. `use-es-l3nhg` and `ead-es-frag evi-limit`
 * only write a field and have no case here (their tables pin them).
 *
 * The stand-ins and what they record: test_bgp_evpn_cli_instance.h. Each case
 * compares, for the command it gives: the result, every byte the command
 * printed, the number of calls of ALL stand-ins and each call in its order
 * with its instance and arguments, and a value of the instance AT each
 * call, read by the program's function of probe_at_call, with what the
 * command had printed by then. A refusal is seen as its text, its result,
 * no call and the value unchanged.
 *
 * The fixture, made by commands: the default instance 65001, with VNI 100
 * configured in its l2vpn evpn node (not live: the program has no zebra),
 * and the VRF instance RED, whose VRF does not exist. The default instance
 * is the EVPN instance of the process (bm->bgp_evpn) as bgpd makes it; it
 * has EVPN on (advertise_all_vni) only in the cases that set it by hand,
 * and takes it back. The route-map RM1 permit 10 is made without a
 * command, as test_bgp_vpn_cli.c makes it. A state that only zebra could
 * give (an L3VNI of RED, its SVI, RED's anycast MAC, VNI 100 as an L2VNI
 * of RED) is set by hand and taken back. Between two cases the program
 * checks that the instances and the multihoming state of the process are
 * as after the fixture, and prints a case of its own only when they are
 * not.
 *
 * The inputs are these and no others: the two instances and states above,
 * the values the cases give. A text that a command prints only to a shell
 * session is not seen: the session here is one of a terminal.
 */

#include <zebra.h>

#include "command.h"
#include "hash.h"
#include "linklist.h"
#include "memory.h"
#include "printfrr.h"
#include "routemap.h"
#include "vty.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_evpn_mh.h"
#include "bgpd/bgp_evpn_private.h"

#include "tests/bgpd/test_bgp_cli_probe.h"
#include "tests/bgpd/test_bgp_cli_process.h"
#include "tests/bgpd/test_bgp_evpn_cli_instance.h"

#define INST_DEF "router bgp 65001"
#define INST_RED "router bgp 65001 vrf RED"
#define EVPN_AF	 "address-family l2vpn evpn"

#define AUTORT_NOTE                                                                               \
	"% \"autort rfc8365-compatible\" is deprecated, use \"auto-route-target both rfc8365-compatible\"\n"
#define NO_AUTORT_NOTE                                                                            \
	"% \"no autort rfc8365-compatible\" is deprecated, use \"no auto-route-target both rfc8365-compatible\"\n"
#define DAD_ONLY      "This command is only supported under the EVPN VRF\n"
#define EVPN_ONLY     "This command is only supported under EVPN VRF\n"
#define NO_MATCH      "% Value does not match with config\n"
#define UNDERLAY      "% Please configure MAC-VRF SoO in the EVPN underlay: VRF default\n"
#define BAD_SOO	      "% Malformed SoO extended community\n"
#define SUB_FAMILY    "% Only unicast and vpn SAFIs are supported\n"
#define GATEWAY_IP    "% gateway-ip overlay index is only supported for unicast SAFI\n"
#define SKIP_IMPORTED "% skip-evpn-imported is only supported for unicast SAFI\n"
#define PIP_VRF	      "This command is supported under L3VNI BGP EVPN VRF\n"
#define PIP_IP	      "% BGP EVPN PIP IP does not match\n"
#define PIP_MAC	      "% BGP EVPN PIP MAC does not match\n"
#define BAD_RT	      "% Malformed Route Target list\n"
#define RT_NO_MATCH   "% RT specified does not match EAD-ES RT configuration\n"

static struct bgp *def, *red;
static struct bgpevpn *vni100;

/* The stand-ins. */

void __wrap_bgp_evpn_flood_control_change(struct bgp *bgp)
{
	if (!probe_running()) {
		__real_bgp_evpn_flood_control_change(bgp);
		return;
	}
	probe_note_call_args("bgp_evpn_flood_control_change", bgp, 0, 0, 0, 0, 0);
}

void __wrap_bgp_evpn_handle_autort_change(struct bgp *bgp)
{
	if (!probe_running()) {
		__real_bgp_evpn_handle_autort_change(bgp);
		return;
	}
	probe_note_call_args("bgp_evpn_handle_autort_change", bgp, 0, 0, 0, 0, 0);
}

void __wrap_bgp_evpn_install_uninstall_default_route(struct bgp *bgp_vrf, afi_t afi, safi_t safi,
						     struct bgp_path_info *originator, bool add)
{
	if (!probe_running()) {
		__real_bgp_evpn_install_uninstall_default_route(bgp_vrf, afi, safi, originator,
								add);
		return;
	}
	probe_note_call_args("bgp_evpn_install_uninstall_default_route", bgp_vrf, afi, safi,
			     (uintptr_t)originator, add, 0);
}

void __wrap_bgp_evpn_type5_unsourced_withdraw(struct bgp *bgp_vrf, const struct prefix *p)
{
	if (!probe_running()) {
		__real_bgp_evpn_type5_unsourced_withdraw(bgp_vrf, p);
		return;
	}
	probe_note_call_args("bgp_evpn_type5_unsourced_withdraw", bgp_vrf, family2afi(p->family),
			     p->prefixlen, 0, 0, 0);
}

int __wrap_bgp_zebra_dup_addr_detection(struct bgp *bgp)
{
	if (!probe_running())
		return __real_bgp_zebra_dup_addr_detection(bgp);
	probe_note_call_args("bgp_zebra_dup_addr_detection", bgp, 0, 0, 0, 0, 0);
	return 0;
}

/* A copy of the Site-of-Origin the last call was handed, NULL for none. */
static struct ecommunity *soo_at_call;

void __wrap_bgp_evpn_handle_global_macvrf_soo_change(struct bgp *bgp, struct ecommunity *new_soo)
{
	if (!probe_running()) {
		__real_bgp_evpn_handle_global_macvrf_soo_change(bgp, new_soo);
		return;
	}
	if (soo_at_call)
		ecommunity_free(&soo_at_call);
	soo_at_call = new_soo ? ecommunity_dup(new_soo) : NULL;
	probe_note_call_args("bgp_evpn_handle_global_macvrf_soo_change", bgp, new_soo != NULL, 0,
			     0, 0, 0);
	/* the function owns new_soo: it stores or frees it */
	if (new_soo)
		ecommunity_free(&new_soo);
}

void __wrap_bgp_evpn_withdraw_type5_routes(struct bgp *bgp_vrf, afi_t afi, safi_t safi)
{
	if (!probe_running()) {
		__real_bgp_evpn_withdraw_type5_routes(bgp_vrf, afi, safi);
		return;
	}
	probe_note_call_args("bgp_evpn_withdraw_type5_routes", bgp_vrf, afi, safi, 0, 0, 0);
}

void __wrap_bgp_evpn_advertise_type5_routes(struct bgp *bgp_vrf, afi_t afi, safi_t safi)
{
	if (!probe_running()) {
		__real_bgp_evpn_advertise_type5_routes(bgp_vrf, afi, safi);
		return;
	}
	probe_note_call_args("bgp_evpn_advertise_type5_routes", bgp_vrf, afi, safi, 0, 0, 0);
}

void __wrap_bgp_evpn_withdraw_imported_type5_leaked_routes(struct bgp *bgp_vrf, afi_t afi)
{
	if (!probe_running()) {
		__real_bgp_evpn_withdraw_imported_type5_leaked_routes(bgp_vrf, afi);
		return;
	}
	probe_note_call_args("bgp_evpn_withdraw_imported_type5_leaked_routes", bgp_vrf, afi, 0, 0,
			     0, 0);
}

void __wrap_bgp_addpath_type_changed(struct bgp *bgp)
{
	if (!probe_running()) {
		__real_bgp_addpath_type_changed(bgp);
		return;
	}
	probe_note_call_args("bgp_addpath_type_changed", bgp, 0, 0, 0, 0, 0);
}

void __wrap_bgp_evpn_switch_ead_evi_rx(void)
{
	if (!probe_running()) {
		__real_bgp_evpn_switch_ead_evi_rx();
		return;
	}
	probe_note_call_args("bgp_evpn_switch_ead_evi_rx", NULL, 0, 0, 0, 0, 0);
}

void __wrap_bgp_evpn_switch_ead_evi_tx(void)
{
	if (!probe_running()) {
		__real_bgp_evpn_switch_ead_evi_tx();
		return;
	}
	probe_note_call_args("bgp_evpn_switch_ead_evi_tx", NULL, 0, 0, 0, 0, 0);
}

void __wrap_bgp_evpn_handle_resolve_overlay_index_set(struct hash_bucket *bucket, void *arg)
{
	if (!probe_running()) {
		__real_bgp_evpn_handle_resolve_overlay_index_set(bucket, arg);
		return;
	}
	probe_note_call_args("bgp_evpn_handle_resolve_overlay_index_set", NULL,
			     (uintptr_t)bucket->data, 0, 0, 0, 0);
}

void __wrap_bgp_evpn_handle_resolve_overlay_index_unset(struct hash_bucket *bucket, void *arg)
{
	if (!probe_running()) {
		__real_bgp_evpn_handle_resolve_overlay_index_unset(bucket, arg);
		return;
	}
	probe_note_call_args("bgp_evpn_handle_resolve_overlay_index_unset", NULL,
			     (uintptr_t)bucket->data, 0, 0, 0, 0);
}

bool __wrap_bgp_evpn_derive_pip(struct bgp *bgp_vrf)
{
	if (!probe_running())
		return __real_bgp_evpn_derive_pip(bgp_vrf);
	probe_note_call_args("bgp_evpn_derive_pip", bgp_vrf, 0, 0, 0, 0, 0);
	/* the advertised MAC is the derivation's: the case sees what it gives */
	return __real_bgp_evpn_derive_pip(bgp_vrf);
}

void __wrap_update_advertise_vrf_routes(struct bgp *bgp_vrf)
{
	if (!probe_running()) {
		__real_update_advertise_vrf_routes(bgp_vrf);
		return;
	}
	probe_note_call_args("update_advertise_vrf_routes", bgp_vrf, 0, 0, 0, 0, 0);
}

int __wrap_update_routes_for_vni(struct bgp *bgp, struct bgpevpn *vpn)
{
	if (!probe_running())
		return __real_update_routes_for_vni(bgp, vpn);
	probe_note_call_args("update_routes_for_vni", bgp, (uintptr_t)vpn, 0, 0, 0, 0);
	return 0;
}

void __wrap_bgp_evpn_mh_config_ead_export_rt(struct bgp *bgp, struct ecommunity *ecomcfg, bool del)
{
	if (probe_running())
		probe_note_call_args("bgp_evpn_mh_config_ead_export_rt", bgp, del,
				     listcount(bgp_mh_info->ead_es_export_rtl), 0, 0, 0);
	__real_bgp_evpn_mh_config_ead_export_rt(bgp, ecomcfg, del);
}

/*
 * What a case reads AT each call: the value of its watch function and the
 * bytes the command had printed. Call i of the command is at i, the first
 * WATCHED calls.
 */
#define WATCHED 16
static uint64_t (*watch)(void);
static uint64_t watched[WATCHED];
static char answer_at[WATCHED][512];

static void take_at_call(const char *callee, struct bgp *bgp)
{
	int i = probe_calls_total() - 1;

	if (i < 0 || i >= WATCHED)
		return;
	watched[i] = watch ? watch() : 0;
	strlcpy(answer_at[i], probe_answer(), sizeof(answer_at[i]));
}

/* A call that is due: its function, its instance and the first arguments. */
struct due {
	const char *callee;
	struct bgp *bgp;
	uintptr_t a0, a1, a2, a3;
};

/* The calls of the last command are exactly the n of due, in that order. */
static void calls_due(const char *when, const struct due *due, int n)
{
	const struct probe_logged *record;
	char at[160];
	int i;

	probe_due(when, "the number of calls of all stand-ins", probe_calls_total(), n);
	for (i = 0; i < n; i++) {
		snprintfrr(at, sizeof(at), "%s, call %d (%s)", when, i, due[i].callee);
		record = probe_logged(i);
		probe_due(at, "the record missing", record == NULL, false);
		if (!record)
			continue;
		probe_due(at, "another function", strcmp(record->callee, due[i].callee) != 0,
			  false);
		/* the arguments of a record are those of its own function */
		if (strcmp(record->callee, due[i].callee) != 0)
			continue;
		probe_due(at, "another instance", (uintptr_t)record->bgp, (uintptr_t)due[i].bgp);
		probe_due(at, "another first argument", record->arg[0], due[i].a0);
		probe_due(at, "another second argument", record->arg[1], due[i].a1);
		probe_due(at, "another third argument", record->arg[2], due[i].a2);
		probe_due(at, "another fourth argument", record->arg[3], due[i].a3);
	}
}

/* The watched value at each of the n calls is the one of want. */
static void watched_due(const char *what, const uint64_t *want, int n)
{
	char at[80];
	int i;

	for (i = 0; i < n && i < WATCHED; i++) {
		snprintfrr(at, sizeof(at), "at call %d", i);
		probe_due(at, what, watched[i], want[i]);
	}
}

/* What the command printed in all, and its result. */
static void answer_due(int got, int want, const char *text)
{
	probe_due("after it", "the result", got, want);
	probe_due("after it", "what the command printed being another",
		  strcmp(probe_answer(), text) != 0, false);
}

/* What the command had printed at call i. */
static void answer_at_due(int i, const char *text)
{
	char at[80];

	snprintfrr(at, sizeof(at), "at call %d", i);
	probe_due(at, "what the command had printed being another",
		  i >= WATCHED || strcmp(answer_at[i], text) != 0, false);
}

/* The fixture. */

/* line in the l2vpn evpn node of instance, in a session of its own, unrecorded. */
static int setup(const char *instance, const char *line)
{
	struct vty *vty = vty_new();
	int ret;

	vty->type = VTY_TERM;
	vty->node = CONFIG_NODE;
	ret = probe_execute(vty, instance);
	if (ret == CMD_SUCCESS && line)
		ret = probe_execute(vty, EVPN_AF);
	if (ret == CMD_SUCCESS && line)
		ret = probe_execute(vty, line);
	vty_close(vty);
	return ret;
}

/* setup() of a line that has to succeed, else the program ends. */
static void configure(const char *instance, const char *line)
{
	if (setup(instance, line) == CMD_SUCCESS)
		return;
	printf("%s, %s: no success\n", instance, line ? line : "-");
	exit(2);
}

/* The command under test in the l2vpn evpn node of instance: its result. */
static int evpn_command(const char *instance, const char *line)
{
	const char *lines[2] = { EVPN_AF, line };
	int results[2] = { CMD_SUCCESS, CMD_SUCCESS };

	memset(watched, 0, sizeof(watched));
	memset(answer_at, 0, sizeof(answer_at));
	probe_session(instance, lines, 2, results);
	probe_due(EVPN_AF, "the result of the entry", results[0], CMD_SUCCESS);
	return results[1];
}

/* What every case leaves as it found it, taken after the fixture. */
struct kept_instance {
	int advertise_all_vni;
	enum vxlan_flood_control flood;
	bool autort_import, autort_export, resolve;
	uint16_t evpn_flags;
	bool rmap[AFI_MAX][SAFI_MAX];
	vni_t l3vni;
	ifindex_t svi;
	struct ethaddr rmac;
	struct bgp_evpn_info info;
	int l2vnis;
};

static struct {
	struct kept_instance def, red;
	bool use_l3nhg, ead_evi_rx, ead_evi_tx;
	uint32_t evi_per_es_frag;
	int ead_es_rts;
	struct bgp *bgp_evpn;
} kept;

static void kept_instance_take(struct kept_instance *k, const struct bgp *bgp)
{
	afi_t afi;
	safi_t safi;

	/*
	 * Every byte: rmap is compared whole and has entries the loop below
	 * does not write (AFI 0, SAFI 0); a snapshot on the stack would carry
	 * whatever the stack held there.
	 */
	memset(k, 0, sizeof(*k));
	k->advertise_all_vni = bgp->advertise_all_vni;
	k->flood = bgp->vxlan_flood_ctrl;
	k->autort_import = bgp->autort_rfc8365_import;
	k->autort_export = bgp->autort_rfc8365_export;
	k->resolve = bgp->resolve_overlay_index;
	k->evpn_flags = bgp->af_flags[AFI_L2VPN][SAFI_EVPN];
	for (afi = AFI_IP; afi < AFI_MAX; afi++)
		for (safi = SAFI_UNICAST; safi < SAFI_MAX; safi++)
			k->rmap[afi][safi] = bgp->adv_cmd_rmap[afi][safi].name != NULL;
	k->l3vni = bgp->l3vni;
	k->svi = bgp->l3vni_svi_ifindex;
	k->rmac = bgp->rmac;
	k->info = *bgp->evpn_info;
	k->l2vnis = listcount(bgp->l2vnis);
}

static void kept_take(void)
{
	kept_instance_take(&kept.def, def);
	kept_instance_take(&kept.red, red);
	kept.use_l3nhg = bgp_mh_info->host_routes_use_l3nhg;
	kept.ead_evi_rx = bgp_mh_info->enable_ead_evi_rx;
	kept.ead_evi_tx = bgp_mh_info->enable_ead_evi_tx;
	kept.evi_per_es_frag = bgp_mh_info->evi_per_es_frag;
	kept.ead_es_rts = listcount(bgp_mh_info->ead_es_export_rtl);
	kept.bgp_evpn = bm->bgp_evpn;
}

/* A MAC address as one number, for a report of old and new value. */
static uint64_t mac_value(const struct ethaddr *mac)
{
	uint64_t v = 0;
	int i;

	for (i = 0; i < ETH_ALEN; i++)
		v = v << 8 | mac->octet[i];
	return v;
}

/* The route-maps of advertise: bit afi * SAFI_MAX + safi for each one set. */
static uint64_t rmap_value(const bool rmap[AFI_MAX][SAFI_MAX])
{
	uint64_t v = 0;
	afi_t afi;
	safi_t safi;

	for (afi = AFI_IP; afi < AFI_MAX; afi++)
		for (safi = SAFI_UNICAST; safi < SAFI_MAX; safi++)
			if (rmap[afi][safi])
				v |= 1ULL << (afi * SAFI_MAX + safi);
	return v;
}

/*
 * The instance is as kept: each field on its own, of bgp_evpn_info those
 * the commands write (the DAD values, the Site-of-Origin, the primary IP
 * and MAC). With report: each field that differs goes to the case with its
 * value now and the kept one.
 */
static bool instance_as_kept(const char *name, const struct kept_instance *k,
			     const struct bgp *bgp, bool report)
{
	struct kept_instance now;
	const struct bgp_evpn_info *a = &now.info, *b = &k->info;
	bool same = true;
	size_t i;

	kept_instance_take(&now, bgp);

	const struct {
		const char *what;
		uint64_t got, want;
	} values[] = {
		{ "advertise-all-vni", now.advertise_all_vni, k->advertise_all_vni },
		{ "the flooding mode", now.flood, k->flood },
		{ "rfc8365 import", now.autort_import, k->autort_import },
		{ "rfc8365 export", now.autort_export, k->autort_export },
		{ "resolve-overlay-index", now.resolve, k->resolve },
		{ "the l2vpn evpn flags", now.evpn_flags, k->evpn_flags },
		{ "the advertise route-maps (bit afi * SAFI_MAX + safi)", rmap_value(now.rmap),
		  rmap_value(k->rmap) },
		{ "the L3VNI", now.l3vni, k->l3vni },
		{ "the SVI", (uint32_t)now.svi, (uint32_t)k->svi },
		{ "the router MAC", mac_value(&now.rmac), mac_value(&k->rmac) },
		{ "the L2VNIs", now.l2vnis, k->l2vnis },
		{ "dup-addr-detection", a->dup_addr_detect, b->dup_addr_detect },
		{ "the DAD time", (uint32_t)a->dad_time, (uint32_t)b->dad_time },
		{ "the DAD max moves", a->dad_max_moves, b->dad_max_moves },
		{ "the DAD freeze", a->dad_freeze, b->dad_freeze },
		{ "the DAD freeze time", a->dad_freeze_time, b->dad_freeze_time },
		{ "the Site-of-Origin (pointer)", (uintptr_t)a->soo, (uintptr_t)b->soo },
		{ "advertise-pip", a->advertise_pip, b->advertise_pip },
		{ "the static PIP IP", ntohl(a->pip_ip_static.ipaddr_v4.s_addr),
		  ntohl(b->pip_ip_static.ipaddr_v4.s_addr) },
		{ "the PIP MAC", mac_value(&a->pip_rmac), mac_value(&b->pip_rmac) },
		{ "the static PIP MAC", mac_value(&a->pip_rmac_static),
		  mac_value(&b->pip_rmac_static) },
	};

	for (i = 0; i < array_size(values); i++) {
		same = same && values[i].got == values[i].want;
		if (report)
			probe_due(name, values[i].what, values[i].got, values[i].want);
	}
	return same;
}

static bool process_as_kept(bool report)
{
	bool same = bgp_mh_info->host_routes_use_l3nhg == kept.use_l3nhg &&
		    bgp_mh_info->enable_ead_evi_rx == kept.ead_evi_rx &&
		    bgp_mh_info->enable_ead_evi_tx == kept.ead_evi_tx &&
		    bgp_mh_info->evi_per_es_frag == kept.evi_per_es_frag &&
		    (int)listcount(bgp_mh_info->ead_es_export_rtl) == kept.ead_es_rts &&
		    bm->bgp_evpn == kept.bgp_evpn;

	if (report)
		probe_due("the process", "the multihoming state being another", !same, false);
	return same;
}

/* Behind the case after: a case of its own, printed only when the fixture differs. */
static void between(const char *after)
{
	bool same;

	same = instance_as_kept("the default instance", &kept.def, def, false);
	same = instance_as_kept("RED", &kept.red, red, false) && same;
	same = process_as_kept(false) && same;
	if (same)
		return;
	probe_call("no command");
	instance_as_kept("the default instance", &kept.def, def, true);
	instance_as_kept("RED", &kept.red, red, true);
	process_as_kept(true);
	probe_end_case("the fixture after", after);
}

/* flooding */

static uint64_t watch_flood_def(void)
{
	return def->vxlan_flood_ctrl;
}

static uint64_t watch_flood_red(void)
{
	return red->vxlan_flood_ctrl;
}

static void flooding_case(void)
{
	const struct due due_def[] = { { "bgp_evpn_flood_control_change", def } };
	const struct due due_red[] = { { "bgp_evpn_flood_control_change", red } };
	const uint64_t disabled[] = { VXLAN_FLOOD_DISABLED };
	const uint64_t her[] = { VXLAN_FLOOD_HEAD_END_REPL };
	int ret;

	probe_call("flooding disable");
	watch = watch_flood_def;
	ret = evpn_command(INST_DEF, "flooding disable");
	answer_due(ret, CMD_SUCCESS, "");
	calls_due("after it", due_def, array_size(due_def));
	watched_due("the mode", disabled, array_size(disabled));
	probe_end_case("flooding", "disable");

	probe_call("flooding disable");
	ret = evpn_command(INST_DEF, "flooding disable");
	answer_due(ret, CMD_SUCCESS, "");
	calls_due("after it", NULL, 0);
	probe_end_case("flooding", "disable, in place");

	probe_call("no flooding disable");
	ret = evpn_command(INST_DEF, "no flooding disable");
	answer_due(ret, CMD_SUCCESS, "");
	calls_due("after it", due_def, array_size(due_def));
	watched_due("the mode", her, array_size(her));
	probe_end_case("flooding", "no disable");

	probe_call("flooding head-end-replication");
	ret = evpn_command(INST_DEF, "flooding head-end-replication");
	answer_due(ret, CMD_SUCCESS, "");
	calls_due("after it", NULL, 0);
	probe_end_case("flooding", "head-end-replication, in place");
	between("flooding, the default instance");

	watch = watch_flood_red;
	probe_call("flooding disable");
	ret = evpn_command(INST_RED, "flooding disable");
	answer_due(ret, CMD_SUCCESS, "");
	calls_due("after it", due_red, array_size(due_red));
	watched_due("the mode", disabled, array_size(disabled));
	probe_end_case("flooding", "disable, RED");

	/*
	 * a removal naming another mode than the one in place changes nothing
	 * and says so.
	 */
	probe_call("no flooding head-end-replication");
	ret = evpn_command(INST_RED, "no flooding head-end-replication");
	answer_due(ret, CMD_SUCCESS, NO_MATCH);
	calls_due("after it", NULL, 0);
	probe_due("after it", "the mode", red->vxlan_flood_ctrl, VXLAN_FLOOD_DISABLED);
	probe_end_case("flooding", "no head-end-replication over disable, RED");

	probe_call("no flooding disable");
	ret = evpn_command(INST_RED, "no flooding disable");
	watch = NULL;
	answer_due(ret, CMD_SUCCESS, "");
	calls_due("after it", due_red, array_size(due_red));
	watched_due("the mode", her, array_size(her));
	probe_end_case("flooding", "no disable, RED");
	between("flooding, RED");
}

/* autort rfc8365-compatible */

/* The RFC 8365 derivation of the default instance: import 1, export 2. */
static uint64_t watch_autort(void)
{
	return (def->autort_rfc8365_import ? 1 : 0) | (def->autort_rfc8365_export ? 2 : 0);
}

static void autort_case(void)
{
	const struct due due[] = { { "bgp_evpn_handle_autort_change", def } };
	const uint64_t both[] = { 3 };
	const uint64_t none[] = { 0 };
	int ret;

	watch = watch_autort;
	probe_call("autort rfc8365-compatible");
	ret = evpn_command(INST_DEF, "autort rfc8365-compatible");
	answer_due(ret, CMD_SUCCESS, AUTORT_NOTE);
	calls_due("after it", due, array_size(due));
	watched_due("the directions (import 1, export 2)", both, array_size(both));
	/* the note comes before the call */
	answer_at_due(0, AUTORT_NOTE);
	probe_end_case("autort rfc8365-compatible", "set");

	probe_call("autort rfc8365-compatible");
	ret = evpn_command(INST_DEF, "autort rfc8365-compatible");
	answer_due(ret, CMD_SUCCESS, AUTORT_NOTE);
	calls_due("after it", NULL, 0);
	probe_end_case("autort rfc8365-compatible", "in place");

	probe_call("no autort rfc8365-compatible");
	ret = evpn_command(INST_DEF, "no autort rfc8365-compatible");
	answer_due(ret, CMD_SUCCESS, NO_AUTORT_NOTE);
	calls_due("after it", due, array_size(due));
	watched_due("the directions (import 1, export 2)", none, array_size(none));
	answer_at_due(0, NO_AUTORT_NOTE);
	probe_end_case("autort rfc8365-compatible", "no");

	probe_call("no autort rfc8365-compatible");
	ret = evpn_command(INST_DEF, "no autort rfc8365-compatible");
	answer_due(ret, CMD_SUCCESS, NO_AUTORT_NOTE);
	calls_due("after it", NULL, 0);
	probe_end_case("autort rfc8365-compatible", "no, in place");

	/* one direction in place: one call for the other */
	def->autort_rfc8365_import = true;
	probe_call("autort rfc8365-compatible");
	ret = evpn_command(INST_DEF, "autort rfc8365-compatible");
	watch = NULL;
	answer_due(ret, CMD_SUCCESS, AUTORT_NOTE);
	calls_due("after it", due, array_size(due));
	watched_due("the directions (import 1, export 2)", both, array_size(both));
	def->autort_rfc8365_import = kept.def.autort_import;
	def->autort_rfc8365_export = kept.def.autort_export;
	probe_end_case("autort rfc8365-compatible", "set, import in place");
	between("autort rfc8365-compatible");
}

/* default-originate */

static uint64_t watch_default_originate(void)
{
	uint16_t flags = red->af_flags[AFI_L2VPN][SAFI_EVPN];

	return (CHECK_FLAG(flags, BGP_L2VPN_EVPN_DEFAULT_ORIGINATE_IPV4) ? 1 : 0) |
	       (CHECK_FLAG(flags, BGP_L2VPN_EVPN_DEFAULT_ORIGINATE_IPV6) ? 2 : 0);
}

static void default_originate_case(void)
{
	const struct due due_add[] = {
		{ "bgp_evpn_install_uninstall_default_route", red, AFI_IP, SAFI_UNICAST, 0, true },
	};
	/* the default route goes only where zebra does not publish it too */
	const struct due due_del[] = {
		{ "bgp_evpn_type5_unsourced_withdraw", red, AFI_IP, 0 },
	};
	const uint64_t on[] = { 1 };
	const uint64_t off[] = { 0 };
	int ret;

	/* RED has a live L3VNI */
	red->l3vni = 4001;
	red->l3vni_svi_ifindex = 77;
	watch = watch_default_originate;
	probe_call("default-originate ipv4");
	ret = evpn_command(INST_RED, "default-originate ipv4");
	answer_due(ret, CMD_SUCCESS, "");
	calls_due("after it", due_add, array_size(due_add));
	watched_due("the flags (ipv4 1, ipv6 2)", on, array_size(on));
	probe_end_case("default-originate", "ipv4, the L3VNI live");

	probe_call("default-originate ipv4");
	ret = evpn_command(INST_RED, "default-originate ipv4");
	answer_due(ret, CMD_SUCCESS, "");
	calls_due("after it", NULL, 0);
	probe_end_case("default-originate", "ipv4, in place");

	probe_call("no default-originate ipv4");
	ret = evpn_command(INST_RED, "no default-originate ipv4");
	answer_due(ret, CMD_SUCCESS, "");
	calls_due("after it", due_del, array_size(due_del));
	watched_due("the flags (ipv4 1, ipv6 2)", off, array_size(off));
	probe_end_case("default-originate", "no ipv4, the L3VNI live");

	probe_call("no default-originate ipv4");
	ret = evpn_command(INST_RED, "no default-originate ipv4");
	answer_due(ret, CMD_SUCCESS, "");
	calls_due("after it", NULL, 0);
	probe_end_case("default-originate", "no ipv4, not set");

	/* not live: only the flag */
	red->l3vni_svi_ifindex = 0;
	probe_call("default-originate ipv6");
	ret = evpn_command(INST_RED, "default-originate ipv6");
	answer_due(ret, CMD_SUCCESS, "");
	calls_due("after it", NULL, 0);
	probe_due("after it", "the flags (ipv4 1, ipv6 2)", watch_default_originate(), 2);
	probe_end_case("default-originate", "ipv6, the L3VNI not live");

	probe_call("no default-originate ipv6");
	ret = evpn_command(INST_RED, "no default-originate ipv6");
	watch = NULL;
	answer_due(ret, CMD_SUCCESS, "");
	calls_due("after it", NULL, 0);
	probe_due("after it", "the flags (ipv4 1, ipv6 2)", watch_default_originate(), 0);
	red->l3vni = kept.red.l3vni;
	red->l3vni_svi_ifindex = kept.red.svi;
	probe_end_case("default-originate", "no ipv6, the L3VNI not live");
	between("default-originate");
}

/* dup-addr-detection */

/* The DAD values of an instance in one number. */
static uint64_t dad_pack(bool detect, bool freeze, uint64_t moves, uint64_t dad_time,
			 uint64_t freeze_time)
{
	return (detect ? 1 : 0) | (freeze ? 2 : 0) | moves << 8 | dad_time << 20 |
	       freeze_time << 32;
}

static uint64_t dad_of(const struct bgp *bgp)
{
	const struct bgp_evpn_info *info = bgp->evpn_info;

	return dad_pack(info->dup_addr_detect, info->dad_freeze, info->dad_max_moves,
			info->dad_time, info->dad_freeze_time);
}

static uint64_t watch_dad(void)
{
	return dad_of(def);
}

/* One command in the default instance with EVPN on: the result and calls. */
static void dad_one(const char *line, const char *start, const char *text, bool called,
		    uint64_t at_the_call, uint64_t after)
{
	const struct due due[] = { { "bgp_zebra_dup_addr_detection", def } };
	int ret;

	probe_call(line);
	watch = watch_dad;
	ret = evpn_command(INST_DEF, line);
	watch = NULL;
	answer_due(ret, CMD_SUCCESS, text);
	calls_due("after it", due, called ? 1 : 0);
	if (called)
		watched_due("the values", &at_the_call, 1);
	probe_due("after it", "the values", dad_of(def), after);
	probe_end_case("dup-addr-detection", start);
}

static void dad_case(void)
{
	uint64_t start = dad_of(def);
	int ret;

	/* RED has no EVPN on */
	probe_call("dup-addr-detection");
	ret = evpn_command(INST_RED, "dup-addr-detection");
	answer_due(ret, CMD_WARNING, DAD_ONLY);
	calls_due("after it", NULL, 0);
	probe_end_case("dup-addr-detection", "refused without EVPN");

	probe_call("dup-addr-detection freeze permanent");
	ret = evpn_command(INST_RED, "dup-addr-detection freeze permanent");
	answer_due(ret, CMD_WARNING, DAD_ONLY);
	calls_due("after it", NULL, 0);
	probe_end_case("dup-addr-detection", "freeze refused without EVPN");

	probe_call("no dup-addr-detection");
	ret = evpn_command(INST_RED, "no dup-addr-detection");
	answer_due(ret, CMD_WARNING, DAD_ONLY);
	calls_due("after it", NULL, 0);
	probe_end_case("dup-addr-detection", "no, refused without EVPN");
	between("dup-addr-detection, refused");

	def->advertise_all_vni = 1;
	probe_due("the fixture", "the default values", start, dad_pack(true, false, 5, 180, 0));
	dad_one("dup-addr-detection max-moves 7 time 30", "max-moves and time", "", true,
		dad_pack(true, false, 7, 30, 0), dad_pack(true, false, 7, 30, 0));
	dad_one("dup-addr-detection freeze 60", "freeze 60", "", true,
		dad_pack(true, true, 7, 30, 60), dad_pack(true, true, 7, 30, 60));
	dad_one("no dup-addr-detection max-moves 8 time 30", "no, max-moves not matching",
		NO_MATCH, false, 0, dad_pack(true, true, 7, 30, 60));
	/*
	 * every value is compared before any is reset.
	 */
	dad_one("no dup-addr-detection max-moves 7 time 31", "no, time not matching", NO_MATCH,
		false, 0, dad_pack(true, true, 7, 30, 60));
	dad_one("no dup-addr-detection max-moves 7 time 30", "no, max-moves and time", "", true,
		dad_pack(true, true, 5, 180, 60), dad_pack(true, true, 5, 180, 60));
	dad_one("no dup-addr-detection freeze 61", "no, freeze not matching", NO_MATCH, false, 0,
		dad_pack(true, true, 5, 180, 60));
	dad_one("no dup-addr-detection freeze permanent", "no, permanent over a time", NO_MATCH,
		false, 0, dad_pack(true, true, 5, 180, 60));
	dad_one("no dup-addr-detection freeze 60", "no, freeze 60", "", true,
		dad_pack(true, false, 5, 180, 0), dad_pack(true, false, 5, 180, 0));
	dad_one("dup-addr-detection freeze permanent", "freeze permanent", "", true,
		dad_pack(true, true, 5, 180, 0), dad_pack(true, true, 5, 180, 0));
	dad_one("no dup-addr-detection freeze permanent", "no, freeze permanent", "", true,
		dad_pack(true, false, 5, 180, 0), dad_pack(true, false, 5, 180, 0));
	dad_one("dup-addr-detection freeze 90", "freeze 90 again", "", true,
		dad_pack(true, true, 5, 180, 90), dad_pack(true, true, 5, 180, 90));
	dad_one("no dup-addr-detection", "no, all values", "", true,
		dad_pack(false, false, 5, 180, 0), dad_pack(false, false, 5, 180, 0));
	dad_one("no dup-addr-detection", "no, off", "", false, 0,
		dad_pack(false, false, 5, 180, 0));
	dad_one("dup-addr-detection", "on", "", true, dad_pack(true, false, 5, 180, 0),
		dad_pack(true, false, 5, 180, 0));
	/* an equal set tells zebra nothing */
	dad_one("dup-addr-detection", "on, in place", "", false, 0,
		dad_pack(true, false, 5, 180, 0));
	def->advertise_all_vni = 0;
	between("dup-addr-detection");
}

/* mac-vrf soo */

static void macvrf_soo_case(void)
{
	const struct due due_set[] = { { "bgp_evpn_handle_global_macvrf_soo_change", def, 1 } };
	const struct due due_unset[] = { { "bgp_evpn_handle_global_macvrf_soo_change", def, 0 } };
	struct ecommunity *want = ecommunity_str2com("65001:5", ECOMMUNITY_SITE_ORIGIN, 0);
	int ret;

	assert(want);
	probe_call("mac-vrf soo 65001:5");
	ret = evpn_command(INST_RED, "mac-vrf soo 65001:5");
	answer_due(ret, CMD_WARNING_CONFIG_FAILED, UNDERLAY);
	calls_due("after it", NULL, 0);
	probe_end_case("mac-vrf soo", "refused in RED");

	/* the instance before the value */
	probe_call("mac-vrf soo foo");
	ret = evpn_command(INST_RED, "mac-vrf soo foo");
	answer_due(ret, CMD_WARNING_CONFIG_FAILED, UNDERLAY);
	calls_due("after it", NULL, 0);
	probe_end_case("mac-vrf soo", "malformed, refused in RED");

	probe_call("mac-vrf soo foo");
	ret = evpn_command(INST_DEF, "mac-vrf soo foo");
	answer_due(ret, CMD_WARNING_CONFIG_FAILED, BAD_SOO);
	calls_due("after it", NULL, 0);
	probe_end_case("mac-vrf soo", "malformed");

	probe_call("mac-vrf soo 65001:5");
	ret = evpn_command(INST_DEF, "mac-vrf soo 65001:5");
	answer_due(ret, CMD_SUCCESS, "");
	calls_due("after it", due_set, array_size(due_set));
	probe_due("at the call", "the value being another",
		  !soo_at_call || !ecommunity_match(soo_at_call, want), false);
	probe_end_case("mac-vrf soo", "65001:5");

	/*
	 * the removal is refused where the set is, so given in RED it leaves the
	 * value of the EVPN instance.
	 */
	probe_call("no mac-vrf soo");
	ret = evpn_command(INST_RED, "no mac-vrf soo");
	answer_due(ret, CMD_WARNING_CONFIG_FAILED, UNDERLAY);
	calls_due("after it", NULL, 0);
	probe_end_case("mac-vrf soo", "no, refused in RED");

	/*
	 * A removal of another value changes nothing. The
	 * stand-in did not store the value of the set: the program puts it in
	 * place by hand and takes it back after the removal.
	 */
	def->evpn_info->soo = ecommunity_dup(want);
	probe_call("no mac-vrf soo 65001:9");
	ret = evpn_command(INST_DEF, "no mac-vrf soo 65001:9");
	answer_due(ret, CMD_SUCCESS, NO_MATCH);
	calls_due("after it", NULL, 0);
	probe_end_case("mac-vrf soo", "no, another value");

	probe_call("no mac-vrf soo 65001:5");
	ret = evpn_command(INST_DEF, "no mac-vrf soo 65001:5");
	answer_due(ret, CMD_SUCCESS, "");
	calls_due("after it", due_unset, array_size(due_unset));
	probe_due("at the call", "a value", soo_at_call != NULL, false);
	ecommunity_free(&def->evpn_info->soo);
	probe_end_case("mac-vrf soo", "no, the value in place");
	between("mac-vrf soo");

	/* no EVPN instance in the process: refused without a text */
	bm->bgp_evpn = NULL;
	probe_call("mac-vrf soo 65001:5");
	ret = evpn_command(INST_DEF, "mac-vrf soo 65001:5");
	answer_due(ret, CMD_WARNING, "");
	calls_due("after it", NULL, 0);
	probe_end_case("mac-vrf soo", "no EVPN instance");

	probe_call("no mac-vrf soo");
	ret = evpn_command(INST_DEF, "no mac-vrf soo");
	answer_due(ret, CMD_WARNING, "");
	calls_due("after it", NULL, 0);
	bm->bgp_evpn = def;
	probe_end_case("mac-vrf soo", "no, no EVPN instance");
	between("mac-vrf soo, no EVPN instance");
	ecommunity_free(&want);
}

/* advertise <afi> <safi> */

#define ADV4  BGP_L2VPN_EVPN_ADV_IPV4_UNICAST
#define GW4   BGP_L2VPN_EVPN_ADV_IPV4_UNICAST_GW_IP
#define SUP4  BGP_L2VPN_EVPN_SUPPRESS_IPV4_IMPORT_FROM_EVPN
#define GW6   BGP_L2VPN_EVPN_ADV_IPV6_UNICAST_GW_IP
#define ADV4V BGP_L2VPN_EVPN_ADV_IPV4_VPN
#define T5_FLAGS                                                                                  \
	(BGP_L2VPN_EVPN_ADV_IPV4_UNICAST | BGP_L2VPN_EVPN_ADV_IPV4_UNICAST_GW_IP |                \
	 BGP_L2VPN_EVPN_ADV_IPV6_UNICAST | BGP_L2VPN_EVPN_ADV_IPV6_UNICAST_GW_IP |                \
	 BGP_L2VPN_EVPN_SUPPRESS_IPV4_IMPORT_FROM_EVPN |                                          \
	 BGP_L2VPN_EVPN_SUPPRESS_IPV6_IMPORT_FROM_EVPN | BGP_L2VPN_EVPN_ADV_IPV4_VPN |            \
	 BGP_L2VPN_EVPN_ADV_IPV6_VPN)
/* a route-map of IPv4 unicast */
#define RMAP (1ULL << 16)

/* RED's type-5 flags, and whether IPv4 unicast has a route-map (RMAP). */
static uint64_t watch_t5(void)
{
	return (red->af_flags[AFI_L2VPN][SAFI_EVPN] & T5_FLAGS) |
	       (red->adv_cmd_rmap[AFI_IP][SAFI_UNICAST].name ? RMAP : 0);
}

/* One command in RED: its result, text, calls, the value at each and after. */
static void t5_one(const char *line, const char *start, int result, const char *text,
		   const struct due *due, int n, const uint64_t *at, uint64_t after)
{
	int ret;

	probe_call(line);
	watch = watch_t5;
	ret = evpn_command(INST_RED, line);
	watch = NULL;
	answer_due(ret, result, text);
	calls_due("after it", due, n);
	watched_due("the flags", at, n);
	probe_due("after it", "the flags", watch_t5(), after);
	probe_end_case("advertise", start);
}

static void advertise_type5_case(void)
{
	const struct due adv4[] = { { "bgp_evpn_advertise_type5_routes", red, AFI_IP,
				      SAFI_UNICAST } };
	const struct due wd4[] = { { "bgp_evpn_withdraw_type5_routes", red, AFI_IP,
				     SAFI_UNICAST } };
	const struct due wd_adv4[] = {
		{ "bgp_evpn_withdraw_type5_routes", red, AFI_IP, SAFI_UNICAST },
		{ "bgp_evpn_advertise_type5_routes", red, AFI_IP, SAFI_UNICAST },
	};
	const struct due wd_ap_adv4[] = {
		{ "bgp_evpn_withdraw_type5_routes", red, AFI_IP, SAFI_UNICAST },
		{ "bgp_addpath_type_changed", red },
		{ "bgp_evpn_advertise_type5_routes", red, AFI_IP, SAFI_UNICAST },
	};
	const struct due imported4[] = {
		{ "bgp_evpn_withdraw_imported_type5_leaked_routes", red, AFI_IP },
	};
	const struct due ap_adv6[] = {
		{ "bgp_addpath_type_changed", red },
		{ "bgp_evpn_advertise_type5_routes", red, AFI_IP6, SAFI_UNICAST },
	};
	const struct due wd_ap6[] = {
		{ "bgp_evpn_withdraw_type5_routes", red, AFI_IP6, SAFI_UNICAST },
		{ "bgp_addpath_type_changed", red },
	};
	const struct due adv4v[] = { { "bgp_evpn_advertise_type5_routes", red, AFI_IP,
				       SAFI_MPLS_VPN } };
	const struct due wd4v[] = { { "bgp_evpn_withdraw_type5_routes", red, AFI_IP,
				      SAFI_MPLS_VPN } };

	/* RED has an L3VNI (not live): unicast is advertised */
	red->l3vni = 4001;
	t5_one("advertise ipv4 unicast", "ipv4 unicast", CMD_SUCCESS, "", adv4, 1,
	       (const uint64_t[]){ ADV4 }, ADV4);
	t5_one("advertise ipv4 unicast", "ipv4 unicast, in place", CMD_SUCCESS, "", NULL, 0, NULL,
	       ADV4);
	/* withdrawn under the old flags, advertised under the new */
	t5_one("advertise ipv4 unicast gateway-ip", "to gateway-ip", CMD_SUCCESS, "", wd_ap_adv4,
	       3, (const uint64_t[]){ ADV4, GW4, GW4 }, GW4);
	t5_one("advertise ipv4 unicast route-map RM1", "a route-map", CMD_SUCCESS, "", wd_adv4, 2,
	       (const uint64_t[]){ GW4, GW4 | RMAP }, GW4 | RMAP);
	t5_one("advertise ipv4 unicast skip-evpn-imported", "skip-evpn-imported", CMD_SUCCESS, "",
	       imported4, 1, (const uint64_t[]){ GW4 | RMAP }, GW4 | SUP4 | RMAP);
	t5_one("no advertise ipv4 unicast skip-evpn-imported", "no skip-evpn-imported",
	       CMD_SUCCESS, "", adv4, 1, (const uint64_t[]){ GW4 | RMAP }, GW4 | RMAP);
	t5_one("no advertise ipv4 unicast route-map RM2", "no, another route-map", CMD_SUCCESS, "",
	       NULL, 0, NULL, GW4 | RMAP);
	t5_one("no advertise ipv4 unicast route-map RM1", "no route-map", CMD_SUCCESS, "", wd_adv4,
	       2, (const uint64_t[]){ GW4 | RMAP, GW4 }, GW4);
	t5_one("no advertise ipv4 unicast gateway-ip", "no gateway-ip", CMD_SUCCESS, "",
	       wd_ap_adv4, 3, (const uint64_t[]){ GW4, ADV4, ADV4 }, ADV4);
	t5_one("no advertise ipv4 unicast", "no ipv4 unicast", CMD_SUCCESS, "", wd4, 1,
	       (const uint64_t[]){ ADV4 }, 0);
	t5_one("no advertise ipv4 unicast", "no ipv4 unicast, not set", CMD_SUCCESS, "", NULL, 0,
	       NULL, 0);
	red->l3vni = kept.red.l3vni;
	between("advertise, ipv4 unicast");

	red->l3vni = 4001;
	t5_one("advertise ipv6 unicast gateway-ip", "ipv6 unicast with gateway-ip", CMD_SUCCESS,
	       "", ap_adv6, 2, (const uint64_t[]){ GW6, GW6 }, GW6);
	t5_one("no advertise ipv6 unicast", "no ipv6 unicast with gateway-ip", CMD_SUCCESS, "",
	       wd_ap6, 2, (const uint64_t[]){ GW6, 0 }, 0);
	t5_one("advertise ipv4 unicast route-map RM1 skip-evpn-imported",
	       "all options at once, not advertising", CMD_SUCCESS, "", adv4, 1,
	       (const uint64_t[]){ ADV4 | SUP4 | RMAP }, ADV4 | SUP4 | RMAP);
	t5_one("no advertise ipv4 unicast", "no ipv4 unicast with all options", CMD_SUCCESS, "",
	       wd4, 1, (const uint64_t[]){ ADV4 | SUP4 | RMAP }, 0);
	t5_one("advertise ipv4 vpn", "ipv4 vpn", CMD_SUCCESS, "", adv4v, 1,
	       (const uint64_t[]){ ADV4V }, ADV4V);
	t5_one("no advertise ipv4 vpn", "no ipv4 vpn", CMD_SUCCESS, "", wd4v, 1,
	       (const uint64_t[]){ ADV4V }, 0);
	red->l3vni = kept.red.l3vni;
	between("advertise, ipv6 unicast and vpn");

	red->l3vni = 4001;
	t5_one("advertise ipv4 multicast", "refused for multicast", CMD_WARNING, SUB_FAMILY, NULL,
	       0, NULL, 0);
	t5_one("advertise ipv4 vpn gateway-ip skip-evpn-imported",
	       "vpn, gateway-ip refused before skip-evpn-imported", CMD_WARNING, GATEWAY_IP, NULL,
	       0, NULL, 0);
	t5_one("no advertise ipv6 vpn gateway-ip skip-evpn-imported",
	       "no vpn, skip-evpn-imported refused before gateway-ip", CMD_WARNING, SKIP_IMPORTED,
	       NULL, 0, NULL, 0);
	red->l3vni = kept.red.l3vni;
	between("advertise, refused");

	/* without an L3VNI unicast is not advertised, the withdrawal is due */
	red->l3vni = 0;
	t5_one("advertise ipv4 unicast", "ipv4 unicast without an L3VNI", CMD_SUCCESS, "", NULL, 0,
	       NULL, ADV4);
	t5_one("no advertise ipv4 unicast", "no ipv4 unicast without an L3VNI", CMD_SUCCESS, "",
	       wd4, 1, (const uint64_t[]){ ADV4 }, 0);
	between("advertise, without an L3VNI");
}

/* disable-ead-evi-rx, disable-ead-evi-tx */

static uint64_t watch_ead_evi(void)
{
	return (bgp_mh_info->enable_ead_evi_rx ? 1 : 0) | (bgp_mh_info->enable_ead_evi_tx ? 2 : 0);
}

static void ead_evi_one(const char *instance, const char *line, const char *start, int result,
			const char *text, const char *callee, uint64_t at_the_call, uint64_t after)
{
	const struct due due[] = { { callee, NULL } };
	int n = callee ? 1 : 0;
	int ret;

	probe_call(line);
	watch = watch_ead_evi;
	ret = evpn_command(instance, line);
	watch = NULL;
	answer_due(ret, result, text);
	calls_due("after it", due, n);
	watched_due("the receipt 1 and the sending 2", &at_the_call, n);
	probe_due("after it", "the receipt 1 and the sending 2", watch_ead_evi(), after);
	probe_end_case(line, start);
}

static void ead_evi_case(void)
{
	probe_due("the fixture", "receipt and sending on", watch_ead_evi(), 3);
	ead_evi_one(INST_DEF, "disable-ead-evi-rx", "the default instance", CMD_SUCCESS, "",
		    "bgp_evpn_switch_ead_evi_rx", 2, 2);
	ead_evi_one(INST_DEF, "disable-ead-evi-rx", "in place", CMD_SUCCESS, "", NULL, 0, 2);
	/* the process's settings: only the EVPN instance writes them */
	ead_evi_one(INST_RED, "no disable-ead-evi-rx", "refused in RED", CMD_WARNING, EVPN_ONLY,
		    NULL, 0, 2);
	ead_evi_one(INST_DEF, "no disable-ead-evi-rx", "the default instance", CMD_SUCCESS, "",
		    "bgp_evpn_switch_ead_evi_rx", 3, 3);
	ead_evi_one(INST_DEF, "no disable-ead-evi-rx", "in place", CMD_SUCCESS, "", NULL, 0, 3);
	ead_evi_one(INST_RED, "disable-ead-evi-tx", "refused in RED", CMD_WARNING, EVPN_ONLY, NULL,
		    0, 3);
	ead_evi_one(INST_DEF, "disable-ead-evi-tx", "the default instance", CMD_SUCCESS, "",
		    "bgp_evpn_switch_ead_evi_tx", 1, 1);
	ead_evi_one(INST_DEF, "disable-ead-evi-tx", "in place", CMD_SUCCESS, "", NULL, 0, 1);
	ead_evi_one(INST_DEF, "no disable-ead-evi-tx", "the default instance", CMD_SUCCESS, "",
		    "bgp_evpn_switch_ead_evi_tx", 3, 3);
	between("disable-ead-evi-rx and -tx");
}

/* enable-resolve-overlay-index */

static uint64_t watch_resolve(void)
{
	return def->resolve_overlay_index;
}

static void resolve_one(const char *instance, const char *line, const char *start, int result,
			const char *text, const char *callee, uint64_t after)
{
	const struct due due[] = { { callee, NULL, (uintptr_t)vni100 } };
	const uint64_t on[] = { 1 };
	int n = callee ? 1 : 0;
	int ret;

	probe_call(line);
	watch = watch_resolve;
	ret = evpn_command(instance, line);
	watch = NULL;
	answer_due(ret, result, text);
	calls_due("after it", due, n);
	/* on at the call of either: set before the walk, cleared after it */
	watched_due("the setting", on, n);
	probe_due("after it", "the setting", watch_resolve(), after);
	probe_end_case("enable-resolve-overlay-index", start);
}

static void resolve_case(void)
{
	resolve_one(INST_RED, "enable-resolve-overlay-index", "refused in RED", CMD_WARNING,
		    EVPN_ONLY, NULL, 0);
	resolve_one(INST_DEF, "enable-resolve-overlay-index", "on", CMD_SUCCESS, "",
		    "bgp_evpn_handle_resolve_overlay_index_set", 1);
	resolve_one(INST_DEF, "enable-resolve-overlay-index", "on, in place", CMD_SUCCESS, "",
		    NULL, 1);
	resolve_one(INST_RED, "no enable-resolve-overlay-index", "no, refused in RED", CMD_WARNING,
		    EVPN_ONLY, NULL, 1);
	resolve_one(INST_DEF, "no enable-resolve-overlay-index", "no", CMD_SUCCESS, "",
		    "bgp_evpn_handle_resolve_overlay_index_unset", 0);
	resolve_one(INST_DEF, "no enable-resolve-overlay-index", "no, in place", CMD_SUCCESS, "",
		    NULL, 0);
	between("enable-resolve-overlay-index");
}

/* advertise-pip */

#define IP7 0x0a000007 /* 10.0.0.7 */
#define IP8 0x0a000008
#define IP9 0x0a000009

/*
 * RED's primary IP and MAC in one number: the advertisement 1, the last
 * octet of the static MAC at 8, of the advertised MAC at 16, the static
 * IPv4 address (host order) at 32.
 */
static uint64_t pip_pack(bool on, uint64_t mac_static, uint64_t mac, uint64_t ip)
{
	return (on ? 1 : 0) | mac_static << 8 | mac << 16 | ip << 32;
}

static uint64_t watch_pip(void)
{
	const struct bgp_evpn_info *info = red->evpn_info;

	return pip_pack(info->advertise_pip, info->pip_rmac_static.octet[5],
			info->pip_rmac.octet[5], ntohl(info->pip_ip_static.ipaddr_v4.s_addr));
}

/*
 * The calls due: none; the derivation only (a change that ends behind it,
 * or EVPN off); the derivation and the publication (EVPN on, VNI 100 an
 * L2VNI of RED).
 */
enum pip_calls {
	PIP_NONE,
	PIP_DERIVED,
	PIP_PUBLISHED,
};

static void pip_one(const char *instance, const char *line, const char *start, int result,
		    const char *text, enum pip_calls calls, uint64_t at_derive, uint64_t after)
{
	const struct due due[] = {
		{ "bgp_evpn_derive_pip", red },
		{ "update_advertise_vrf_routes", red },
		{ "update_routes_for_vni", def, (uintptr_t)vni100 },
	};
	int n = calls == PIP_PUBLISHED ? 3 : calls == PIP_DERIVED ? 1 : 0;
	uint64_t at[3] = { at_derive, after, after };
	int ret;

	probe_call(line);
	watch = watch_pip;
	ret = evpn_command(instance, line);
	watch = NULL;
	answer_due(ret, result, text);
	calls_due("after it", due, n);
	watched_due("the primary IP and MAC", at, n);
	probe_due("after it", "the primary IP and MAC", watch_pip(), after);
	probe_end_case("advertise-pip", start);
}

static void pip_case(void)
{
	struct bgp_evpn_info *info = red->evpn_info;
	const struct prefix_rd rd_before = red->vrf_prd;

	probe_due("the fixture", "the advertisement on, no IP and MAC", watch_pip(),
		  pip_pack(true, 0, 0, 0));

	/* EVPN on, VNI 100 an L2VNI of RED, an anycast MAC of RED */
	def->advertise_all_vni = 1;
	listnode_add(red->l2vnis, vni100);
	red->rmac.octet[5] = 0x01;

	pip_one(INST_DEF, "advertise-pip", "refused in the EVPN instance",
		CMD_WARNING_CONFIG_FAILED, PIP_VRF, PIP_NONE, 0, pip_pack(true, 0, 0, 0));
	pip_one(INST_DEF, "no advertise-pip", "no, refused in the EVPN instance",
		CMD_WARNING_CONFIG_FAILED, PIP_VRF, PIP_NONE, 0, pip_pack(true, 0, 0, 0));
	pip_one(INST_RED, "advertise-pip", "on, in place", CMD_SUCCESS, "", PIP_NONE, 0,
		pip_pack(true, 0, 0, 0));
	/*
	 * RED's auto RD was never derived here (no L3VNI, no router-id
	 * change): the command leaves the RD automatic and derives nothing
	 * (bgp_evpn_vrf_policy_apply()), so RED's routes are not advertised
	 * again.
	 */
	probe_due("after it", "the RD of RED being another",
		  memcmp(&red->vrf_prd, &rd_before, sizeof(rd_before)) != 0, false);
	probe_end_case("advertise-pip", "the RD of RED after on, in place");
	/*
	 * the whole set is compared first and written before
	 * the derivation; the advertised MAC is the derivation's: the static
	 * MAC, else zebra's, else the anycast MAC (here 0x01, zebra gave
	 * none).
	 */
	pip_one(INST_RED, "advertise-pip ip 10.0.0.9", "an IP", CMD_SUCCESS, "", PIP_PUBLISHED,
		pip_pack(true, 0, 0, IP9), pip_pack(true, 0, 0x01, IP9));
	/* the same IP with a MAC stores the MAC and announces it */
	pip_one(INST_RED, "advertise-pip ip 10.0.0.9 mac 00:00:00:00:00:aa",
		"the same IP with a MAC", CMD_SUCCESS, "", PIP_PUBLISHED,
		pip_pack(true, 0xaa, 0x01, IP9), pip_pack(true, 0xaa, 0xaa, IP9));
	pip_one(INST_RED, "advertise-pip ip 10.0.0.8 mac 00:00:00:00:00:aa", "an IP and a MAC",
		CMD_SUCCESS, "", PIP_PUBLISHED, pip_pack(true, 0xaa, 0xaa, IP8),
		pip_pack(true, 0xaa, 0xaa, IP8));
	/* another IP with the same MAC is announced */
	pip_one(INST_RED, "advertise-pip ip 10.0.0.7 mac 00:00:00:00:00:aa",
		"another IP with the same MAC", CMD_SUCCESS, "", PIP_PUBLISHED,
		pip_pack(true, 0xaa, 0xaa, IP7), pip_pack(true, 0xaa, 0xaa, IP7));
	pip_one(INST_RED, "no advertise-pip ip 10.0.0.1 mac 00:00:00:00:00:bb",
		"no, the IP before the MAC", CMD_WARNING_CONFIG_FAILED, PIP_IP, PIP_NONE, 0,
		pip_pack(true, 0xaa, 0xaa, IP7));
	pip_one(INST_RED, "no advertise-pip ip 10.0.0.7 mac 00:00:00:00:00:bb", "no, another MAC",
		CMD_WARNING_CONFIG_FAILED, PIP_MAC, PIP_NONE, 0, pip_pack(true, 0xaa, 0xaa, IP7));
	/*
	 * the advertised MAC was the static one: the anycast MAC, zebra gave
	 * none; the derivation's
	 */
	pip_one(INST_RED, "no advertise-pip ip 10.0.0.7 mac 00:00:00:00:00:aa", "no IP and MAC",
		CMD_SUCCESS, "", PIP_PUBLISHED, pip_pack(true, 0, 0xaa, 0),
		pip_pack(true, 0, 0x01, 0));
	pip_one(INST_RED, "no advertise-pip", "off", CMD_SUCCESS, "", PIP_PUBLISHED,
		pip_pack(false, 0, 0x01, 0), pip_pack(false, 0, 0x01, 0));
	pip_one(INST_RED, "no advertise-pip", "off, in place", CMD_SUCCESS, "", PIP_NONE, 0,
		pip_pack(false, 0, 0x01, 0));
	pip_one(INST_RED, "advertise-pip", "on", CMD_SUCCESS, "", PIP_PUBLISHED,
		pip_pack(true, 0, 0x01, 0), pip_pack(true, 0, 0x01, 0));

	/* EVPN off: the derivation only */
	def->advertise_all_vni = 0;
	pip_one(INST_RED, "advertise-pip ip 10.0.0.9", "an IP, EVPN off", CMD_SUCCESS, "",
		PIP_DERIVED, pip_pack(true, 0, 0x01, IP9), pip_pack(true, 0, 0x01, IP9));
	pip_one(INST_RED, "no advertise-pip ip 10.0.0.9", "no IP, EVPN off", CMD_SUCCESS, "",
		PIP_DERIVED, pip_pack(true, 0, 0x01, 0), pip_pack(true, 0, 0x01, 0));

	listnode_delete(red->l2vnis, vni100);
	red->rmac = kept.red.rmac;
	info->pip_rmac = kept.red.info.pip_rmac;
	between("advertise-pip");
}

/* ead-es-route-target export */

static void ead_es_rt_one(const char *instance, const char *line, const char *start, int result,
			  const char *text, bool called, bool del, int count_at_call, int after)
{
	const struct due due[] = {
		{ "bgp_evpn_mh_config_ead_export_rt", def, del, count_at_call },
	};
	int ret;

	probe_call(line);
	ret = evpn_command(instance, line);
	answer_due(ret, result, text);
	calls_due("after it", due, called ? 1 : 0);
	probe_due("after it", "the export route-targets",
		  listcount(bgp_mh_info->ead_es_export_rtl), after);
	probe_end_case("ead-es-route-target", start);
}

static void ead_es_rt_case(void)
{
	def->advertise_all_vni = 1;
	ead_es_rt_one(INST_RED, "ead-es-route-target export 65001:10", "refused in RED",
		      CMD_WARNING, EVPN_ONLY, false, false, 0, 0);
	ead_es_rt_one(INST_DEF, "ead-es-route-target export foo", "malformed", CMD_WARNING, BAD_RT,
		      false, false, 0, 0);
	ead_es_rt_one(INST_DEF, "ead-es-route-target export 65001:10", "export", CMD_SUCCESS, "",
		      true, false, 0, 1);
	ead_es_rt_one(INST_DEF, "ead-es-route-target export 65001:10", "export, in place",
		      CMD_SUCCESS, "", false, false, 0, 1);
	ead_es_rt_one(INST_DEF, "no ead-es-route-target export 65001:11", "no, another one",
		      CMD_WARNING, RT_NO_MATCH, false, false, 0, 1);
	/* the instance before the value */
	ead_es_rt_one(INST_RED, "no ead-es-route-target export foo", "no, refused in RED",
		      CMD_WARNING, EVPN_ONLY, false, false, 0, 1);
	ead_es_rt_one(INST_DEF, "no ead-es-route-target export 65001:10", "no", CMD_SUCCESS, "",
		      true, true, 1, 0);
	def->advertise_all_vni = 0;
	between("ead-es-route-target");
}

int main(void)
{
	cli_process_startup();

	assert(route_map_index_get(route_map_get("RM1"), RMAP_PERMIT, 10));
	configure(INST_DEF, NULL);
	configure(INST_RED, NULL);
	configure(INST_DEF, "vni 100");

	def = bgp_get_default();
	red = bgp_lookup_by_name("RED");
	assert(def && red);
	assert(red->inst_type == BGP_INSTANCE_TYPE_VRF);
	/* as bgpd makes the default instance */
	assert(bm->bgp_evpn == def);
	assert(!def->advertise_all_vni && !red->advertise_all_vni);
	vni100 = bgp_evpn_lookup_vni(def, 100);
	assert(vni100 && hashcount(def->vnihash) == 1);
	assert(listcount(red->l2vnis) == 0 && !red->l3vni);
	assert(listcount(bgp_mh_info->ead_es_export_rtl) == 0);
	kept_take();
	probe_at_call = take_at_call;

	flooding_case();
	autort_case();
	default_originate_case();
	dad_case();
	macvrf_soo_case();
	advertise_type5_case();
	ead_evi_case();
	resolve_case();
	pip_case();
	ead_es_rt_case();

	probe_at_call = NULL;
	if (soo_at_call)
		ecommunity_free(&soo_at_call);
	cli_process_shutdown();
	return probe_failed();
}
