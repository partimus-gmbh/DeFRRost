// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The vrrp sets of frr-services: what a bridge domain has configured, the owner of the
 * virtual routers' devices, a kernel and a vrrpd that are made here. What the owner itself
 * promises is for test_vown_wire.c. Here is what the services ask it for and show of it, and
 * what is between it and the sets that no virtual router of FRR's serves.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <fcntl.h>
#include <netinet/icmp6.h>
#include <sys/syscall.h>
#include <linux/if.h>
#include <linux/rtnetlink.h>

#include "lib/printfrr.h"

/* the kernel's reverse path filter of all devices, -1: it cannot be read */
static int rp_filter;

/* No other setting of the kernel can be read */
static FILE *kernel_file(const char *path, const char *mode)
{
	static char value[16];

	if (!strstr(path, "/ipv4/conf/") || !strstr(path, "/rp_filter") || rp_filter < 0) {
		errno = ENOENT;
		return NULL;
	}
	snprintfrr(value, sizeof(value), "%d\n", strstr(path, "/all/") ? rp_filter : 0);
	return fmemopen(value, strlen(value), mode);
}

#define fopen kernel_file
#include "zebra/zebra_services.c"
#undef fopen

#include "lib/command.h"
#include "lib/debug.h"
#include "lib/lib_vty.h"
#include "lib/libfrr.h"
#include "lib/vty.h"

#include "zebra/rtadv.h"
#include "zebra/table_manager.h"
#include "zebra/zebra_backend.h"
#include "zebra/zebra_l2.h"
#include "zebra/zebra_l2_bridge_if.h"
#include "zebra/zebra_neigh.h"
#include "zebra/zebra_vxlan.h"
#include "zebra/zebra_vxlan_if.h"
#include "zebra/zebra_vrrp_ra.h"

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

__typeof__(zebra_evpn_adv_vni_ready) __wrap_zebra_evpn_adv_vni_ready;
__typeof__(zserv_find_client) __wrap_zserv_find_client;
__typeof__(zserv_send_message) __wrap_zserv_send_message;
__typeof__(zebra_tc_filters_known) __wrap_zebra_tc_filters_known;

#include "tests/zebra/test_vown_kernel.h"

/* zebra's clock is so many seconds ahead of the system's */
static time_t clock_ahead;

int clock_gettime(clockid_t id, struct timespec *ts)
{
	int ret = syscall(SYS_clock_gettime, id, ts);

	if (id == CLOCK_MONOTONIC)
		ts->tv_sec += clock_ahead;
	return ret;
}

bool __wrap_zebra_tc_filters_known(void)
{
	return true;
}

bool __wrap_zebra_evpn_adv_vni_ready(vni_t vni)
{
	return true;
}

static void filter_event(const struct zebra_tc_filter_event *ev)
{
	(void)zsvc_tc_filter_event(ev);
	(void)zvown_filter_told(ev);
}

static void filter_result(const struct zebra_tc_result *res)
{
	(void)zsvc_tc_result(res);
	(void)zvown_filter_answer(res);
}

static int failed;

static void result(const char *name, bool ok)
{
	struct json_object *json;

	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (ok)
		return;
	failed = 1;
	json = json_object_new_object();
	zvown_show(NULL, json);
	printf("  %s\n", json_object_to_json_string_ext(json, JSON_C_TO_STRING_PLAIN));
	json_object_free(json);
}

/* ---- bridge domains on one bridge ---- */

#define BR    1
#define SVIS  2 /* and the next one: the SVIs above the bridge, once it filters by VLAN */
#define VXLAN 4
#define GW    6 /* and the next ones: the macvlans */
#define VNI   1010
#define N_BDS 2

static struct bd {
	struct zsvc_vpls *vpls;
	struct zsvc_anycast *set;
} bds[N_BDS];

static const struct ethaddr mac4 = { { 0, 0, 0x5e, 0, 1, 10 } };
static const struct ethaddr mac6 = { { 0, 0, 0x5e, 0, 2, 11 } };
static const struct ethaddr plain = { { 2, 0, 0, 0, 0x20, 12 } };
static const char gw4[] = "10.0.0.1/24";

static bool filters_by_vlan(void)
{
	return IS_ZEBRA_IF_BRIDGE_VLAN_AWARE((const struct zebra_if *)kdev[BR].ifp->info);
}

static ifindex_t svi_of(unsigned int bd)
{
	return filters_by_vlan() ? SVIS + bd : BR;
}

/* The bridge's own entry of the MAC where the bridge domain is */
static bool entry_in(unsigned int bd, const struct ethaddr *mac)
{
	return entries[filters_by_vlan() ? 1 + bd : 0].in[mac->octet[5]];
}

/* Whether the frames of the bridge domain to the MAC are dropped on their way */
static bool dropped(unsigned int bd, const struct ethaddr *mac)
{
	return filter_in(BR, mac->octet[5]) || filter_in(svi_of(bd), mac->octet[5]);
}

static void dev_new(ifindex_t ifindex, ifindex_t parent, const struct ethaddr *mac)
{
	struct zebra_if *zif;

	macvlan_new(ifindex, parent, *mac, true);
	zif = kdev[ifindex].ifp->info;
	zif->link = kdev[parent].ifp;
	zif->link_ifindex = parent;
	zebra_l2_upper_set(zif);
	SET_FLAG(kdev[ifindex].ifp->status, ZEBRA_INTERFACE_ACTIVE);
	zsvc_irb_devices_schedule();
}

static void dev_gone(ifindex_t ifindex)
{
	struct zebra_if *zif = kdev[ifindex].ifp->info;

	zebra_services_if_gone(kdev[ifindex].ifp);
	macvlan_gone(ifindex);
	zif->link = NULL;
	zif->link_ifindex = IFINDEX_INTERNAL;
	zebra_l2_upper_set(zif);
	UNSET_FLAG(kdev[ifindex].ifp->status, ZEBRA_INTERFACE_ACTIVE);
	zsvc_irb_devices_schedule();
}

static void svi_address(ifindex_t ifindex, const char *a)
{
	struct prefix p = addr(a);

	SET_FLAG(connected_add_by_prefix(kdev[ifindex].ifp, &p, NULL)->conf, ZEBRA_IFC_REAL);
}

static void svi_loses(ifindex_t ifindex, const char *a)
{
	struct interface *ifp = kdev[ifindex].ifp;
	struct prefix p = addr(a);
	struct connected *c;

	frr_each_safe (if_connected, ifp->connected, c)
		if (prefix_same(c->address, &p)) {
			if_connected_del(ifp->connected, c);
			connected_free(&c);
		}
}

static void set_kind(unsigned int bd, enum zsvc_redundancy redundancy)
{
	bds[bd].set->redundancy = redundancy;
	bds[bd].vpls->vrrp_sets = redundancy == ZSVC_VRRP;
	bds[bd].vpls->external_sets = redundancy == ZSVC_EXTERNAL_VRRP;
	zsvc_irb_devices_schedule();
}

static void set_goes(unsigned int bd)
{
	bds[bd].vpls->vrrp_sets = bds[bd].vpls->external_sets = 0;
	/* that is how the bridge domain is told apart from one with a set */
	bds[bd].set->redundancy = ZSVC_ALL_ACTIVE;
	zsvc_irb_devices_schedule();
}

static void set_new(unsigned int bd, const struct ethaddr *mac)
{
	struct zsvc_anycast *set = bds[bd].set;
	struct prefix p = addr(gw4);

	darr_free(set->addr4);
	darr_free(set->addr6);
	*set = (struct zsvc_anycast){
		.vpls = bds[bd].vpls,
		.has4 = true,
		.mac4 = *mac,
		.vrrp_enabled = true,
		.vrrp_vrid = 10 + bd,
		.vrrp_version4 = 3,
		.vrrp_priority = 100,
		.vrrp_interval = 100,
		.vrrp_preempt = true,
	};
	strlcpy(set->name, "gw", sizeof(set->name));
	*darr_append(set->addr4) = p.u.prefix4;
	set_kind(bd, ZSVC_VRRP);
}

static void bd_new(unsigned int i)
{
	struct zsvc_vpls *vpls = XCALLOC(MTYPE_ZSVC_VPLS, sizeof(*vpls));
	struct interface *svi, *vxlan;
	struct zebra_if *zif;

	kdev[SVIS + i].there = kdev[VXLAN + i].there = true;
	svi = if_new(SVIS + i, ZEBRA_IF_VLAN);
	zif = svi->info;
	zif->link = kdev[BR].ifp;
	zif->link_ifindex = BR;
	zif->l2info.vl.vid = 1 + i;
	zebra_l2_upper_set(zif);
	svi->flags = IFF_UP | IFF_RUNNING | IFF_LOWER_UP;
	svi_address(SVIS + i, "10.0.0.2/24");
	svi_address(SVIS + i, "fe80::2/64");

	vxlan = if_new(VXLAN + i, ZEBRA_IF_VXLAN);
	vxlan->flags = IFF_UP | IFF_RUNNING | IFF_LOWER_UP;
	zif = vxlan->info;
	zif->l2info.vxl.vni_info.iftype = ZEBRA_VXLAN_IF_VNI;
	zif->l2info.vxl.vni_info.vni.vni = VNI + i;
	zif->l2info.vxl.vni_info.vni.access_vlan = 1 + i;
	zebra_vxlan_if_vni_written(zif, &zif->l2info.vxl.vni_info.vni);
	zif->zif_slave_type = ZEBRA_IF_SLAVE_BRIDGE;
	zif->brslave_info.bridge_ifindex = BR;
	zif->brslave_info.br_if = kdev[BR].ifp;

	snprintfrr(vpls->name, sizeof(vpls->name), "bd%u", i);
	vpls->svi_anycast = -1;
	strlcpy(darr_appendz(vpls->domains)->name, "fabric", sizeof(vpls->domains[0].name));
	vpls->domains[0].vni = VNI + i;
	bds[i].vpls = vpls;
	bds[i].set = darr_appendz(vpls->anycasts);
	zsvc_vni_ref(VNI + i, vpls);
	zsvc_vplss_add(&zsvc_vplss, vpls);
}

static void filtering(bool on)
{
	((struct zebra_if *)kdev[BR].ifp->info)->l2info.br.bridge.vlan_aware = on;
	zsvc_irb_devices_schedule();
}

/* the domain of the bridge domains, as a commit declares it */
static void domain_declare(void)
{
	const struct zsvc_settings settings = {};
	struct lyd_node *tree = NULL;

	if (lyd_parse_data_mem(ly_native_ctx,
			       "{\"frr-services:services\":{\"domain\":[{\"name\":\"fabric\"}]}}",
			       LYD_JSON, LYD_PARSE_ONLY | LYD_PARSE_STRICT, 0, &tree) ||
	    lyd_new_implicit_all(&tree, NULL, LYD_IMPLICIT_NO_STATE, NULL))
		exit(1);
	zevpn_domain_declare(tree, yang_dnode_get(tree, "/frr-services:services/domain"), true,
			     &settings);
	yang_dnode_free(tree);
}

/* ---- vrrpd, and bgpd that is only there ---- */

static struct zserv client = { .proto = ZEBRA_ROUTE_VRRP };

/* the runs that vrrpd has, by the messages it gets */
static struct run {
	struct zapi_vrrp_word word;
	enum zapi_svc_vrrp_fsm role;
	bool open, ends;
} *runs; /* darr */
static bool words_wrong;
/* a run named no device, or one with another MAC */
static bool no_device_told;
/* and what it was told of that does not run */
static struct zapi_vrrp_word *idle; /* darr */
static unsigned int n_idle_said;

struct zserv *__wrap_zserv_find_client(uint8_t proto, unsigned short instance)
{
	return &client;
}

int __wrap_zserv_send_message(struct zserv *to, struct stream *msg)
{
	struct zapi_vrrp_word word;
	struct zmsghdr hdr;
	struct run *run, *is = NULL;

	if (!zapi_parse_header(msg, &hdr) || hdr.command != ZEBRA_VRRP_WORD) {
		stream_free(msg);
		return 0;
	}
	if (zapi_vrrp_word_decode(msg, &word)) {
		words_wrong = true;
		stream_free(msg);
		return 0;
	}
	stream_free(msg);
	if (word.kind == ZAPI_VRRP_IDLE) {
		n_idle_said++;
		for (unsigned int i = 0; i < darr_len(idle); i++)
			if (!strcmp(idle[i].what.name, word.what.name)) {
				zapi_vrrp_run_fini(&idle[i].what);
				darr_remove(idle, i);
				break;
			}
		if (word.ends)
			zapi_vrrp_run_fini(&word.what);
		else
			*darr_append(idle) = word;
		return 0;
	}
	darr_foreach_p (runs, run)
		if (run->word.run == word.run && run->word.parent == word.parent)
			is = run;
	if (word.kind == ZAPI_VRRP_RUN) {
		for (unsigned int l = 0; l < word.what.n; l++) {
			ifindex_t dev = word.what.leg[l].ifindex;

			no_device_told = no_device_told || !dev || dev >= DEVS ||
					 !kdev[dev].there ||
					 memcmp(&kdev[dev].mac, &word.what.leg[l].mac, ETH_ALEN);
		}
		if (is)
			zapi_vrrp_run_fini(&is->word.what);
		else
			is = darr_appendz(runs);
		is->word = word;
		return 0;
	}
	if (!is) {
		words_wrong = true;
		return 0;
	}
	is->open = word.kind == ZAPI_VRRP_OPEN;
	if (!is->open && is->role == ZAPI_SVC_VRRP_MASTER)
		is->role = ZAPI_SVC_VRRP_BACKUP;
	is->ends = is->ends || word.ends;
	return 0;
}

/* A report goes through its message, too */
static void reports(const struct run *run, enum zapi_vrrp_report_kind kind)
{
	const struct zapi_vrrp_report r = {
		.kind = kind, .parent = run->word.parent, .run = run->word.run, .role = run->role
	};
	struct stream *s = stream_new(ZEBRA_MAX_PACKET_SIZ);
	struct zapi_vrrp_report read;
	struct zmsghdr hdr;

	zapi_vrrp_report_encode(s, &r);
	if (!zapi_parse_header(s, &hdr) || zapi_vrrp_report_decode(s, &read))
		words_wrong = true;
	else {
		zsvc_vrrp_report(&client, &read);
		zapi_vrrp_run_fini(&read.what);
	}
	stream_free(s);
}

static void vrrpd_answers(void)
{
	for (unsigned int i = 0; i < darr_len(runs);) {
		if (!runs[i].ends) {
			i++;
			continue;
		}
		reports(&runs[i], ZAPI_VRRP_ENDED);
		zapi_vrrp_run_fini(&runs[i].word.what);
		darr_remove(runs, i);
	}
}

static struct run *run_of(unsigned int bd, uint8_t family)
{
	struct run *run;

	darr_foreach_p (runs, run)
		if (!run->ends && run->word.what.family == family &&
		    !strcmp(run->word.what.vpls, bds[bd].vpls->name))
			return run;
	return NULL;
}

static bool elects(unsigned int bd, uint8_t family, bool master)
{
	struct run *run = run_of(bd, family);

	if (!run)
		return false;
	run->role = master ? ZAPI_SVC_VRRP_MASTER : ZAPI_SVC_VRRP_BACKUP;
	reports(run, ZAPI_VRRP_ROLE);
	return rest();
}

/* A minute later: the pause behind each refusal is over, and a master has advertised */
static bool later(void)
{
	struct run *run;

	if (!rest())
		return false;
	for (unsigned int i = 0; i < 60; i++) {
		clock_ahead++;
		darr_foreach_p (runs, run)
			if (run->role == ZAPI_SVC_VRRP_MASTER)
				reports(run, ZAPI_VRRP_RENEW);
		if (!rest())
			return false;
	}
	return true;
}

/* ---- the course of things ---- */

/* The configuration, the devices, the kernel's filters and entries, and zebra: all anew */
static void begin(bool filters)
{
	static bool begun;

	if (begun) {
		for (unsigned int i = 0; i < N_BDS; i++)
			set_goes(i);
		memset(refuse, 0, sizeof(refuse));
		(void)later();
	}
	begun = true;
	zvown_terminate();
	zsvc_delivery_terminate();
	for (unsigned int i = GW; i < DEVS; i++)
		if (kdev[i].there)
			dev_gone(i);
	darr_free(queue);
	darr_free(said);
	darr_free(runs);
	darr_free(idle);
	n_idle_said = 0;
	entry_refused = false;
	for (unsigned int i = 0; i < DEVS; i++)
		darr_free(filters_of[i]);
	memset(entries, 0, sizeof(entries));
	rp_filter = 0;
	zvown_init();
	zvown_start();
	zsvc_vrrp_client = NULL;
	zsvc_vrrp_subscribe(&client);
	filtering(filters);
}

static enum zsvc_mac_delivery state_of(unsigned int bd, const struct ethaddr *mac)
{
	return zsvc_delivery_lookup(bds[bd].vpls, mac);
}

/* The node serves with the device: each of its parts, and zebra says so */
static bool serves(unsigned int bd, ifindex_t dev)
{
	const struct ethaddr *mac = &kdev[dev].mac;

	return kdev[dev].carrier && !kdev[dev].down && has(dev, gw4) && entry_in(bd, mac) &&
	       !dropped(bd, mac) && state_of(bd, mac) == ZSVC_MAC_READY;
}

/* It stands by, and takes no frame for the MAC */
static bool stands_by(unsigned int bd, ifindex_t dev)
{
	const struct ethaddr *mac = &kdev[dev].mac;

	return kdev[dev].down && !has(dev, gw4) && !entry_in(bd, mac) && dropped(bd, mac) &&
	       state_of(bd, mac) == ZSVC_MAC_HELD;
}

/* Nothing of the MAC is anywhere */
static bool nothing_of(const struct ethaddr *mac)
{
	for (unsigned int i = 0; i < DEVS; i++)
		if (filter_in(i, mac->octet[5]))
			return false;
	for (unsigned int i = 0; i < array_size(entries); i++)
		if (entries[i].in[mac->octet[5]])
			return false;
	return true;
}

/* ---- the cases ---- */

static void one_set(void)
{
	begin(false);
	dev_new(GW, BR, &mac4);
	set_new(0, &mac4);
	result("a vrrp set: its virtual router runs, and it stands by",
	       rest() && darr_len(runs) == 1 && elects(0, AF_INET, false) && stands_by(0, GW));
	result("a vrrp set: what vrrpd is told of it",
	       darr_len(runs) == 1 && runs[0].word.what.vrid == 10 &&
		       runs[0].word.what.priority == 100 && runs[0].word.what.interval == 100 &&
		       runs[0].word.what.leg[0].ifindex == GW &&
		       !strcmp(runs[0].word.what.set, "gw") &&
		       darr_len(runs[0].word.what.leg[0].addrs) == 1);
	result("a vrrp set: the master serves",
	       elects(0, AF_INET, true) && serves(0, GW) && runs[0].open);
	result("a vrrp set: it stands by again", elects(0, AF_INET, false) && stands_by(0, GW));
	(void)elects(0, AF_INET, true);
	set_goes(0);
	result("a vrrp set goes: nothing of it is left",
	       rest() && !darr_len(runs) && nothing_of(&mac4) && !has(GW, gw4) && !kdev[GW].down &&
		       !zvown_count());
}

static void dev_admin(ifindex_t ifindex, bool up)
{
	kdev[ifindex].up = up;
	kdev[ifindex].carrier = up && !kdev[ifindex].down;
	tell_link(ifindex);
	zsvc_irb_devices_schedule();
}

/* The kernel lets one of two with the MAC be up. All that zebra says and does is about that one */
static void two_with_the_mac(void)
{
	bool serves_up = true, serves_other = true;

	for (unsigned int first = 0; first < 2; first++) {
		const ifindex_t up = GW + first, other = GW + !first;

		begin(false);
		dev_new(GW, BR, &mac4);
		dev_new(GW + 1, BR, &mac4);
		dev_admin(other, false);
		dev_admin(up, true);
		set_new(0, &mac4);
		serves_up = rest() && elects(0, AF_INET, true) && serves(0, up) &&
			    runs[0].word.what.leg[0].ifindex == up && !has(other, gw4) &&
			    serves_up;
		dev_admin(up, false);
		dev_admin(other, true);
		serves_other = rest() && elects(0, AF_INET, true) && serves(0, other) &&
			       runs[0].word.what.leg[0].ifindex == other && !has(up, gw4) &&
			       serves_other;
	}
	result("of two devices with the MAC the one that is up serves, in both orders", serves_up);
	result("and the other one, once that is up instead", serves_other);
}

/* While this node stands by it drops the frames for the MAC, from its first moment on */
static struct {
	bool on, broken;
	const struct ethaddr *mac;
} guard;

static void guarded(void)
{
	guard.broken = guard.broken || (guard.on && !dropped(0, guard.mac));
}

static void guard_begins(const struct ethaddr *mac)
{
	guard.on = true;
	guard.broken = false;
	guard.mac = mac;
	each_step = guarded;
}

static bool guard_held(void)
{
	guarded();
	guard.on = false;
	each_step = NULL;
	return !guard.broken;
}

#define LEFT (ZEBRA_TC_SVC_HANDLE_MIN | 0x1f0)

/* An earlier zebra left a filter for the MAC that is not at the owner's place */
static void filter_left(bool filters, const char *name)
{
	char what[128];

	begin(filters);
	filter_put(BR, LEFT, &mac4);
	tell_filter(BR, LEFT, &mac4, true);
	dev_new(GW, svi_of(0), &mac4);
	guard_begins(&mac4);
	set_new(0, &mac4);
	(void)rest();
	(void)elects(0, AF_INET, false);
	snprintfrr(what, sizeof(what), "%s: it stays until the owner's is in", name);
	result(what, guard_held() && stands_by(0, GW));
	snprintfrr(what, sizeof(what), "%s: then it goes, and the node can serve", name);
	result(what, !filter_find(BR, LEFT) && elects(0, AF_INET, true) && serves(0, GW));
}

/* keepalived has the address of an external-vrrp set, or not */
static void other_program(ifindex_t dev, bool has_it)
{
	struct prefix p = addr(gw4);

	if (has_it)
		(void)kaddr_put(&kdev[dev], &p);
	else
		kaddr_off(&kdev[dev], &p);
	tell_addr(dev, &p, has_it);
	zsvc_irb_devices_schedule();
}

/* A set changes between a virtual router of FRR's and one of another program */
static void changes_hands(const struct ethaddr *mac, const char *name)
{
	char what[160];

	begin(false);
	dev_new(GW, BR, mac);
	set_new(0, mac);
	set_kind(0, ZSVC_EXTERNAL_VRRP);
	(void)rest();
	snprintfrr(what, sizeof(what), "%s: external-vrrp, a backup drops the frames", name);
	result(what, dropped(0, mac) && !entry_in(0, mac) && !zvown_count());

	guard_begins(mac);
	set_kind(0, ZSVC_VRRP);
	snprintfrr(what, sizeof(what), "%s: a backup becomes vrrp and never takes a frame", name);
	result(what, rest() && elects(0, AF_INET, false) && stands_by(0, GW) && guard_held());
	set_kind(0, ZSVC_EXTERNAL_VRRP);
	guard_begins(mac);
	snprintfrr(what, sizeof(what), "%s: and back", name);
	result(what, rest() && guard_held() && !darr_len(runs) && !kdev[GW].down &&
			     !zvown_count() && state_of(0, mac) == ZSVC_MAC_HELD);

	other_program(GW, true);
	snprintfrr(what, sizeof(what), "%s: external-vrrp, the master serves", name);
	result(what, rest() && serves(0, GW));
	set_kind(0, ZSVC_VRRP);
	snprintfrr(what, sizeof(what), "%s: it becomes vrrp and stands by", name);
	result(what, rest() && elects(0, AF_INET, false) && stands_by(0, GW));
	snprintfrr(what, sizeof(what), "%s: and is elected", name);
	result(what, elects(0, AF_INET, true) && serves(0, GW));
	set_kind(0, ZSVC_EXTERNAL_VRRP);
	snprintfrr(what, sizeof(what), "%s: the master leaves vrrp, zebra's address goes", name);
	result(what, rest() && !has(GW, gw4) && dropped(0, mac) && !entry_in(0, mac) &&
			     !kdev[GW].down && !zvown_count());
	other_program(GW, true);
	snprintfrr(what, sizeof(what), "%s: and that of the other program stays", name);
	result(what, rest() && later() && serves(0, GW));
	set_goes(0);
	snprintfrr(what, sizeof(what), "%s: at the end nothing is left but its address", name);
	result(what, rest() && nothing_of(mac) && has(GW, gw4));
}

/* The same while the answers about the filter are out */
static void changes_hands_early(void)
{
	bool ok = true;

	for (unsigned int kind = 0; kind < 2 && ok; kind++) {
		begin(false);
		dev_new(GW, BR, &mac4);
		answers_wait = true;
		set_new(0, &mac4);
		set_kind(0, kind ? ZSVC_VRRP : ZSVC_EXTERNAL_VRRP);
		(void)rest();
		set_kind(0, kind ? ZSVC_EXTERNAL_VRRP : ZSVC_VRRP);
		(void)rest();
		answers_wait = false;
		ok = rest() && later() && dropped(0, &mac4) && !entry_in(0, &mac4);
		if (ok && !kind)
			ok = elects(0, AF_INET, true) && serves(0, GW);
		if (ok && kind) {
			other_program(GW, true);
			ok = rest() && serves(0, GW);
		}
	}
	result("a set changes hands while the answer about its filter is out", ok);
}

/* ---- a backup that may route ---- */

static const char *told_of_set(void)
{
	static char text[1300];
	struct nb_cb_get_elem_args args = { .xpath = "/state-detail", .list_entry = bds[0].set };
	struct yang_data *data = zsvc_anycast_vrrp_state_detail_get_elem(&args);

	strlcpy(text, data ? data->value : "", sizeof(text));
	if (data)
		yang_data_free(data);
	return text;
}

/* What is shown of the backup, and why if there is a reason */
static bool shows(const char *state, const char *reason)
{
	char buf[640];
	enum zsvc_standby is = zsvc_standby_state(bds[0].vpls, bds[0].set, false, buf, sizeof(buf));
	bool ok = !strcmp(zsvc_standby_names[is], state) && !!told_of_set()[0] == !!reason &&
		  (!reason ||
		   (strstr(told_of_set(), reason) && !strncmp(told_of_set(), "IPv4: ", 6)));

	if (!ok)
		printf("  shown: %s, %s, not %s, %s\n", zsvc_standby_names[is], told_of_set(),
		       state, reason ?: "-");
	return ok;
}

static bool routes(void)
{
	return entry_in(0, &mac4) && !dropped(0, &mac4) && kdev[GW].down && !has(GW, gw4);
}

static bool closed(void)
{
	return !entry_in(0, &mac4) && dropped(0, &mac4) && kdev[GW].down && !has(GW, gw4);
}

static bool standby(void)
{
	begin(false);
	dev_new(GW, BR, &mac4);
	set_new(0, &mac4);
	bds[0].set->standby_forwarding = true;
	return rest() && elects(0, AF_INET, false);
}

static void again(void)
{
	zsvc_irb_devices_schedule();
	(void)rest();
}

/* Whether a message about the reverse path filter of all devices starts a pass */
static bool rp_filter_starts_pass(void)
{
	bool starts;

	event_cancel(&zsvc_irb_devices_ev);
	zebra_services_rp_filter_told(DPLANE_NETCONF_IFINDEX_ALL);
	starts = zsvc_irb_devices_ev != NULL;
	event_cancel(&zsvc_irb_devices_ev);
	return starts;
}

static void backup_routes(void)
{
	result("a backup that may route does", standby() && routes() && shows("forwarding", NULL));
	result("it goes by the reverse path filter", rp_filter_starts_pass());
	result("it announces nothing", state_of(0, &mac4) != ZSVC_MAC_READY);
	bds[0].set->standby_forwarding = false;
	again();
	result("a backup without the setting does not", closed() && shows("closed", NULL));
	bds[0].set->standby_forwarding = true;
	again();
	rp_filter = 2;
	again();
	result("a backup behind a reverse path filter does not",
	       closed() && shows("blocked", "net.ipv4.conf.all.rp_filter is 2"));
	rp_filter = -1;
	event_cancel(&zsvc_retry_ev);
	zsvc_retry_at = 0;
	again();
	result("nor one whose reverse path filter cannot be read, zebra tries that again",
	       closed() && shows("blocked", "net.ipv4.conf.all.rp_filter cannot be read") &&
		       zsvc_retry_ev);
	rp_filter = 0;
	result("and then it does", later() && routes() && shows("forwarding", NULL));
	result("a master goes on from there",
	       elects(0, AF_INET, true) && serves(0, GW) && rp_filter_starts_pass());
	result("and is a backup that routes again", elects(0, AF_INET, false) && routes());

	bds[0].set->standby_forwarding = false;
	again();
	entry_refused = true;
	bds[0].set->standby_forwarding = true;
	again();
	result("a backup whose entry is refused drops the frames",
	       closed() && shows("blocked", "refused the bridge's own entry"));
	n_entry = 0;
	for (unsigned int i = 0; i < 20; i++)
		events();
	result("and one refusal is asked about once in a while, not in pass after pass",
	       n_entry <= 2);
	entry_refused = false;
	result("until the bridge takes it", later() && routes() && shows("forwarding", NULL));

	refuse_errno = EBUSY;
	rp_filter = 1;
	refuse[R_FILTER] = 1000;
	again();
	result("a backup that cannot route and gets no filter draws no frames",
	       !entry_in(0, &mac4) && shows("blocked", "net.ipv4.conf.all.rp_filter is 1") &&
		       strstr(told_of_set(), "; the kernel refused the drop filter"));
	refuse[R_FILTER] = 0;
	result("until the kernel takes the filter", later() && closed());
	refuse[R_FILTER] = 1000;
	rp_filter = 0;
	again();
	result("a backup whose filter does not go is told of",
	       dropped(0, &mac4) && shows("blocked", "refused to take off the drop filter"));
	refuse[R_FILTER] = 0;
	result("until it goes", later() && routes() && shows("forwarding", NULL));

	/* a filter that somebody else has at a key of zebra's */
	(void)standby();
	refuse[R_FILTER] = 1000;
	filter_put(BR, LEFT, &mac4);
	tell_filter(BR, LEFT, &mac4, true);
	again();
	result("a backup behind another filter that does not go",
	       closed() && shows("blocked", "refused the drop filter"));
	refuse[R_FILTER] = 0;
	result("which goes at last", later() && routes());
}

/* ---- what the show has of each family ---- */

static bool has_text(const char *one, const char *two, const char *absent)
{
	const char *text = told_of_set();
	bool ok = strstr(text, one) && strstr(text, two) && !(absent && strstr(text, absent));

	if (!ok)
		printf("  shown: %s\n", text);
	return ok;
}

static void told_together(void)
{
	struct zsvc_anycast *set = bds[0].set;
	struct prefix p = addr("2001:db8::1/128");

	(void)standby();
	rp_filter = 2;
	/* no device has the MAC of the other family */
	set->has6 = true;
	set->mac6 = mac6;
	again();
	result("a blocked family beside one in initialize",
	       has_text("IPv4: net.ipv4.conf.all.rp_filter is 2", "IPv6: no device with MAC",
			NULL));
	set->standby_forwarding = false;
	again();
	result("without the setting the family in initialize is told of alone",
	       has_text("no device with MAC", "", "IPv"));

	/* a device for each family */
	begin(false);
	dev_new(GW, BR, &mac4);
	dev_new(GW + 1, BR, &mac6);
	set_new(0, &mac4);
	set->has6 = true;
	set->mac6 = mac6;
	*darr_append(set->addr6) = p.u.prefix6;
	result("a set with both families has two elections",
	       rest() && darr_len(runs) == 2 && elects(0, AF_INET, true) &&
		       elects(0, AF_INET6, false) && serves(0, GW) && kdev[GW + 1].down &&
		       !has(GW + 1, "2001:db8::1/128"));
	result("each family is elected for itself",
	       elects(0, AF_INET6, true) && elects(0, AF_INET, false) && stands_by(0, GW) &&
		       !kdev[GW + 1].down && has(GW + 1, "2001:db8::1/128") &&
		       entry_in(0, &mac6) && !dropped(0, &mac6));
	dev_gone(GW + 1);
	result("without its device a family has no run, the other one goes on",
	       rest() && darr_len(runs) == 1 && run_of(0, AF_INET) &&
		       has_text("no device with MAC", "", NULL));

	/* one MAC and one device, the IPv6 election decides */
	begin(false);
	dev_new(GW, BR, &mac4);
	set_new(0, &mac4);
	set->has6 = set->vrrp_ipv4_over_ipv6 = true;
	set->mac6 = mac4;
	*darr_append(set->addr6) = p.u.prefix6;
	result("one MAC for both families: one election has all addresses",
	       rest() && darr_len(runs) == 1 && elects(0, AF_INET6, true) && serves(0, GW) &&
		       has(GW, "2001:db8::1/128"));
	refuse_errno = EBUSY;
	refuse[R_ADDR] = 1000;
	(void)elects(0, AF_INET6, false);
	result("an address that stays is told of",
	       has_text("IPv4: the kernel refused", "; IPv6: the kernel refused", NULL));
	refuse[R_ADDR] = 0;
	result("until it goes", later() && !has(GW, gw4) && !has(GW, "2001:db8::1/128"));

	/* a MAC and a device for each family, the IPv6 election decides for both */
	begin(false);
	dev_new(GW, BR, &mac4);
	dev_new(GW + 1, BR, &mac6);
	set_new(0, &mac4);
	set->has6 = set->vrrp_ipv4_over_ipv6 = set->standby_forwarding = true;
	set->mac6 = mac6;
	*darr_append(set->addr6) = p.u.prefix6;
	result("one election with two MACs: the backup routes for both",
	       rest() && darr_len(runs) == 1 && elects(0, AF_INET6, false) && entry_in(0, &mac4) &&
		       entry_in(0, &mac6) && !dropped(0, &mac4) && !dropped(0, &mac6));
	rp_filter = 2;
	again();
	result("what keeps it from routing for one leaves the other",
	       dropped(0, &mac4) && !entry_in(0, &mac4) && entry_in(0, &mac6) &&
		       !dropped(0, &mac6));
	rp_filter = 0;

	/* the device that the IPv6 election speaks from has no address of the set */
	begin(false);
	dev_new(GW, BR, &mac4);
	dev_new(GW + 1, BR, &mac6);
	set_new(0, &mac4);
	set->vrrp_ipv4_over_ipv6 = true;
	set->mac6 = mac6;
	result("a set without IPv6 addresses, the IPv6 election decides: it serves",
	       rest() && darr_len(runs) == 1 && elects(0, AF_INET6, true) && serves(0, GW) &&
		       !kdev[GW + 1].down);
	result("the bridge has nothing for the MAC without an address", nothing_of(&mac6));
	result("nor has it on a backup", elects(0, AF_INET6, false) && stands_by(0, GW) &&
						 kdev[GW + 1].down && nothing_of(&mac6));

	/* two bridge domains on the one SVI */
	begin(false);
	dev_new(GW, BR, &mac4);
	set_new(0, &mac4);
	set_new(1, &mac4);
	bds[1].set->vrrp_vrid = 10;
	set->standby_forwarding = bds[1].set->standby_forwarding = true;
	(void)rest();
	(void)elects(0, AF_INET, false);
	(void)elects(1, AF_INET, false);
	result("two bridge domains with one MAC on one SVI: one election has the device",
	       darr_len(runs) == 1);
	result("and a backup leaves the frames to the master",
	       dropped(0, &mac4) && !entry_in(0, &mac4) &&
		       has_text("another bridge domain has", "on the same SVI", NULL));
	begin(false);
	dev_new(GW, BR, &mac4);
	dev_new(GW + 1, BR, &plain);
	set_new(0, &mac4);
	set_new(1, &plain);
	(void)rest();
	result("two bridge domains with two MACs on one SVI: each has its own",
	       darr_len(runs) == 2 && elects(0, AF_INET, true) && elects(1, AF_INET, false) &&
		       serves(0, GW) && stands_by(1, GW + 1));
	set_goes(0);
	result("one goes, the other stays", rest() && nothing_of(&mac4) && stands_by(1, GW + 1) &&
						    elects(1, AF_INET, true) && serves(1, GW + 1));
}

/* ---- the addresses ---- */

static void addresses(void)
{
	struct prefix p = addr(gw4), other = addr("10.0.0.9/24");
	struct zsvc_anycast *set = bds[0].set;
	const struct vown_elect *e;
	uint32_t before;
	bool kept;

	begin(false);
	dev_new(GW, BR, &mac4);
	set_new(0, &mac4);
	(void)rest();
	(void)elects(0, AF_INET, true);
	result("a vrrp set decides its address on its device", zvown_has_addr(GW, &p));
	result("and no other one, nor another device",
	       !zvown_has_addr(GW, &other) && !zvown_has_addr(BR, &p));
	kaddr_off(&kdev[GW], &p);
	tell_addr(GW, &p, false);
	result("an address that somebody takes off comes back", rest() && serves(0, GW));

	*darr_append(set->addr4) = other.u.prefix4;
	again();
	result("a set gets one more address: the election begins anew",
	       rest() && elects(0, AF_INET, true) && serves(0, GW) && has(GW, "10.0.0.9/24"));
	darr_remove(set->addr4, 1);
	again();
	result("and loses it",
	       rest() && elects(0, AF_INET, true) && serves(0, GW) && !has(GW, "10.0.0.9/24"));
	refuse_errno = EBUSY;
	refuse[R_ADDR] = 1;
	set_goes(0);
	result("a set goes and the kernel refuses that once: nothing is left",
	       rest() && later() && nothing_of(&mac4) && !has(GW, gw4) && !zvown_count());
	other_program(GW, true);
	result("an address that somebody puts there then stays",
	       rest() && later() && has(GW, gw4) && !zvown_has_addr(GW, &p));

	/* the operator's length, where no address of the SVI says one */
	begin(false);
	dev_new(GW, BR, &mac4);
	p = addr("192.0.2.1/24");
	(void)kaddr_put(&kdev[GW], &p);
	tell_addr(GW, &p, true);
	set_new(0, &mac4);
	inet_pton(AF_INET, "192.0.2.1", &set->addr4[0]);
	result("an address in no subnet has the length that the operator gave it",
	       rest() && elects(0, AF_INET, false) && !has(GW, "192.0.2.1/24") &&
		       elects(0, AF_INET, true) && has(GW, "192.0.2.1/24") && !told_of_set()[0]);

	before = runs[0].word.run;
	p = addr("192.0.2.1/32");
	(void)kaddr_put(&kdev[GW], &p);
	tell_addr(GW, &p, true);
	/* the pass can come before the kernel has taken it off */
	zsvc_vrrp_configure();
	e = zvown_elect(BR, "bd0//gw/ipv4");
	kept = e && e->want.leg[0].addrs == e->runs.leg[0].addrs;
	result("another length beside it on a master goes, and the master stays",
	       kept && rest() && later() && has(GW, "192.0.2.1/24") && !has(GW, "192.0.2.1/32") &&
		       runs[0].word.run == before && runs[0].open);

	/* an address in no subnet, and then the SVI has one */
	begin(false);
	dev_new(GW, BR, &mac4);
	set_new(0, &mac4);
	inet_pton(AF_INET, "192.0.2.1", &set->addr4[0]);
	result("an address in no subnet is a host address, and that is told",
	       rest() && elects(0, AF_INET, true) && has(GW, "192.0.2.1/32") &&
		       has_text("192.0.2.1/32", "as a host address", NULL));
	svi_address(BR, "192.0.2.2/24");
	again();
	result("with a subnet it has the subnet's length",
	       rest() && elects(0, AF_INET, true) && has(GW, "192.0.2.1/24") &&
		       !has(GW, "192.0.2.1/32") && !told_of_set()[0]);

	/* somebody has put the address on the device before, with another length */
	begin(false);
	dev_new(GW, BR, &mac4);
	p = addr("10.0.0.1/32");
	(void)kaddr_put(&kdev[GW], &p);
	tell_addr(GW, &p, true);
	set_new(0, &mac4);
	result("an address that is there before the set is not on a backup",
	       rest() && elects(0, AF_INET, false) && !has(GW, "10.0.0.1/32") && stands_by(0, GW));
	result("nor beside the set's on a master",
	       elects(0, AF_INET, true) && !has(GW, "10.0.0.1/32") && serves(0, GW));

	/* or before the set has the address */
	(void)elects(0, AF_INET, false);
	p = addr("10.0.0.9/24");
	(void)kaddr_put(&kdev[GW], &p);
	tell_addr(GW, &p, true);
	(void)rest();
	*darr_append(set->addr4) = p.u.prefix4;
	again();
	result("nor one that the set gets later",
	       rest() && elects(0, AF_INET, false) && !has(GW, "10.0.0.9/24") && stands_by(0, GW));

	/* the VNI leaves the VLAN of the SVI, whose devices stay */
	begin(true);
	dev_new(GW, SVIS, &mac4);
	set_new(0, &mac4);
	(void)rest();
	(void)elects(0, AF_INET, true);
	((struct zebra_if *)kdev[VXLAN].ifp->info)->l2info.vxl.vni_info.vni.access_vlan = 99;
	again();
	(void)rest();
	result("a bridge domain that lost its SVI holds the devices that are there",
	       !zsvc_vpls_svi(bds[0].vpls) && !darr_len(runs) && kdev[GW].down && !has(GW, gw4) &&
		       filter_in(SVIS, 10) && !entries[1].in[10]);
	((struct zebra_if *)kdev[VXLAN].ifp->info)->l2info.vxl.vni_info.vni.access_vlan = 1;
	again();
	result("and serves with them once it has it again",
	       rest() && elects(0, AF_INET, true) && serves(0, GW));

	/* two bridge domains with one address, each on an SVI of its own */
	begin(true);
	dev_new(GW, SVIS, &mac4);
	dev_new(GW + 1, SVIS + 1, &mac4);
	set_new(0, &mac4);
	set_new(1, &mac4);
	(void)rest();
	(void)elects(0, AF_INET, true);
	(void)elects(1, AF_INET, true);
	result("two bridge domains with one MAC and address, an SVI each",
	       serves(0, GW) && serves(1, GW + 1));
	set_goes(0);
	result("one goes with its address, the other stays",
	       rest() && !has(GW, gw4) && !filter_in(SVIS, 10) && !entries[1].in[10] &&
		       serves(1, GW + 1));
}

/* ---- the bridge begins to filter by VLAN, or ends it ---- */

/* The set is where the bridge domain is now, and nothing of it is at the place before */
static bool moved(bool master)
{
	const bool to = filters_by_vlan();
	const ifindex_t dev = to ? GW + 1 : GW, before = to ? GW : GW + 1;

	if (!elects(0, AF_INET, master) || !(master ? serves(0, dev) : stands_by(0, dev)))
		return false;
	return !filter_in(to ? BR : SVIS, 10) && !entries[to ? 0 : 1].in[10] &&
	       !has(before, gw4) && !kdev[before].down;
}

static void place_changes(bool back)
{
	bool ok = true, gone = true, there_and_back = true;
	char what[128];

	for (unsigned int k = 0; k < 40; k++)
		for (unsigned int kind = 0; kind < 6; kind++) {
			const bool master = kind & 1;

			begin(back);
			dev_new(GW, BR, &mac4);
			dev_new(GW + 1, SVIS, &mac4);
			set_new(0, &mac4);
			(void)rest();
			(void)elects(0, AF_INET, master);
			filtering(!back);
			(void)goes_on(k);
			if (kind < 2) {
				ok = rest() && moved(master) && moved(!master) && ok;
			} else if (kind < 4) {
				set_goes(0);
				gone = rest() && later() && nothing_of(&mac4) && !zvown_count() &&
				       gone;
			} else {
				filtering(back);
				there_and_back = rest() && moved(master) && moved(!master) &&
						 there_and_back;
			}
		}
	snprintfrr(what, sizeof(what), "the bridge %s to filter by VLAN", back ? "ends" : "begins");
	result(what, ok);
	snprintfrr(what, sizeof(what), "a vrrp set goes as the bridge %s to filter by VLAN",
		   back ? "ends" : "begins");
	result(what, gone);
	snprintfrr(what, sizeof(what), "the bridge %s to filter by VLAN and takes that back",
		   back ? "ends" : "begins");
	result(what, there_and_back);
}

/* ---- what is configured and does not run ---- */

static bool idle_is(const char *why)
{
	return darr_len(idle) == 1 && !darr_len(runs) && strstr(idle[0].reason, why) &&
	       idle[0].what.vrid == 10 && idle[0].what.priority == 100 &&
	       !strcmp(idle[0].what.set, "gw");
}

static void not_running(void)
{
	unsigned int times;

	begin(false);
	dev_new(GW, BR, &mac4);
	set_new(0, &mac4);
	result("a set that runs is not told of as one that does not",
	       rest() && elects(0, AF_INET, true) && !darr_len(idle) && !n_idle_said);
	bds[0].set->vrrp_enabled = false;
	again();
	result("a set with admin-state disable ends, and vrrpd is told of it",
	       rest() && idle_is("admin-state disable") &&
		       darr_len(idle[0].what.leg[0].addrs) == 1 && idle[0].parent == BR &&
		       nothing_of(&mac4) == !zvown_count());
	times = n_idle_said;
	again();
	again();
	result("it is told of once", n_idle_said == times);
	bds[0].set->vrrp_priority = 90;
	again();
	result("and again when it is another",
	       n_idle_said == times + 1 && darr_len(idle) == 1 && idle[0].what.priority == 90);
	bds[0].set->vrrp_priority = 100;
	again();
	(void)zebra_client_end_vrrp_sets(&client, NULL);
	again();
	zsvc_vrrp_subscribe(&client);
	n_idle_said = 0;
	result("a new vrrpd is told of it, too", rest() && n_idle_said == 1);
	bds[0].set->vrrp_enabled = true;
	again();
	result("it runs again",
	       rest() && !darr_len(idle) && elects(0, AF_INET, true) && serves(0, GW));
	dev_gone(GW);
	result("one without a device is told of", rest() && idle_is("no device with MAC"));
	UNSET_FLAG(kdev[BR].ifp->flags, IFF_UP | IFF_RUNNING);
	again();
	result("and one without an SVI", idle_is("the bridge domain has no SVI"));
	SET_FLAG(kdev[BR].ifp->flags, IFF_UP | IFF_RUNNING);
	set_goes(0);
	result("one that is configured no more is not", rest() && !darr_len(idle));
}

/* The set's address as it is with the length of the SVI's subnet */
static void ends_of_a_subnet(void)
{
	struct zsvc_anycast *set = bds[0].set;

	begin(false);
	dev_new(GW, BR, &mac4);
	svi_address(BR, "198.51.100.2/24");
	set_new(0, &mac4);
	inet_pton(AF_INET, "198.51.100.255", &set->addr4[0]);
	result("a set on the broadcast address of its subnet waits, and says so",
	       rest() && idle_is("198.51.100.255 is the broadcast address of 198.51.100.0/24") &&
		       kdev[GW].down);
	inet_pton(AF_INET, "198.51.100.0", &set->addr4[0]);
	again();
	result("and one on the network address",
	       rest() && idle_is("198.51.100.0 is the network address of 198.51.100.0/24") &&
		       kdev[GW].down);
	inet_pton(AF_INET, "198.51.100.0", darr_append(set->addr4));
	inet_pton(AF_INET, "198.51.100.1", &set->addr4[0]);
	again();
	result("also as one of its addresses", rest() && idle_is("198.51.100.0 is the network"));
	darr_remove(set->addr4, 0);
	svi_address(BR, "198.51.100.1/31");
	again();
	result("a subnet of two addresses has neither", rest() && elects(0, AF_INET, true) &&
								runs[0].open && !kdev[GW].down &&
								has(GW, "198.51.100.0/31"));
	svi_loses(BR, "198.51.100.1/31");
	again();
	result("a master ends when the SVI's subnet becomes such a one",
	       rest() && idle_is("198.51.100.0 is the network") && kdev[GW].down &&
		       !has(GW, "198.51.100.0/31"));
	svi_loses(BR, "198.51.100.2/24");
	svi_address(BR, "198.51.98.2/24");
	inet_pton(AF_INET, "198.51.98.255", &set->addr4[0]);
	again();
	(void)rest();
	svi_loses(BR, "198.51.98.2/24");
	svi_address(BR, "198.51.98.2/22");
	again();
	result("and it serves once the SVI has a length in which it is neither",
	       rest() && !darr_len(idle) && elects(0, AF_INET, true) && runs[0].open &&
		       !kdev[GW].down && has(GW, "198.51.98.255/22"));
	svi_loses(BR, "198.51.98.2/22");
}

/* A message of vrrpd's or of zebra's has one body, and nothing behind it */
static bool longer_is_refused(void)
{
	const struct zapi_vrrp_word say = { .kind = ZAPI_VRRP_OPEN, .parent = BR, .run = 1 };
	const struct zapi_vrrp_report r = { .kind = ZAPI_VRRP_RENEW, .parent = BR, .run = 1 };
	struct stream *s = stream_new(ZEBRA_MAX_PACKET_SIZ);
	struct zapi_vrrp_report report;
	struct zapi_vrrp_word word;
	struct zmsghdr hdr;
	bool ok;

	zapi_vrrp_word_encode(s, &say);
	stream_putc(s, 0);
	ok = zapi_parse_header(s, &hdr) && zapi_vrrp_word_decode(s, &word);
	zapi_vrrp_report_encode(s, &r);
	stream_putc(s, 0);
	ok = ok && zapi_parse_header(s, &hdr) && zapi_vrrp_report_decode(s, &report);
	stream_free(s);
	return ok;
}

/* As many addresses as the model lets a vrrp set have, of both families in one word */
static void the_most_addresses(void)
{
	struct zsvc_anycast *set = bds[0].set;
	const struct run *run;

	begin(false);
	dev_new(GW, BR, &mac4);
	dev_new(GW + 1, BR, &mac6);
	set_new(0, &mac4);
	set->has6 = true;
	set->mac6 = mac6;
	set->vrrp_ipv4_over_ipv6 = true;
	darr_free(set->addr4);
	for (unsigned int i = 0; i < 255; i++) {
		struct prefix p = addr("203.0.113.0/32"), q = addr("2001:db8::/64");

		p.u.prefix4.s_addr |= htonl(i);
		q.u.prefix6.s6_addr[15] = i;
		*darr_append(set->addr4) = p.u.prefix4;
		*darr_append(set->addr6) = q.u.prefix6;
	}
	again();
	(void)rest();
	run = run_of(0, AF_INET6);
	result("255 addresses of each family arrive in one word",
	       run && run->word.what.n == 2 && !words_wrong &&
		       darr_len(run->word.what.leg[0].addrs) == 255 &&
		       darr_len(run->word.what.leg[1].addrs) == 255);
}

/* A vrrpd that is gone before its session began has told of what it ran */
static void before_the_session(void)
{
	static struct zserv early = { .proto = ZEBRA_ROUTE_VRRP };
	static struct zserv third = { .proto = ZEBRA_ROUTE_VRRP };
	struct zapi_vrrp_report r = {
		.kind = ZAPI_VRRP_RUNS,
		.parent = BR,
		.run = 5000,
		.role = ZAPI_SVC_VRRP_MASTER,
	};

	begin(false);
	dev_new(GW, BR, &mac4);
	set_new(0, &mac4);
	(void)rest();
	r.what = run_of(0, AF_INET)->word.what;
	(void)zebra_client_end_vrrp_sets(&client, NULL);
	(void)rest();
	zsvc_vrrp_report(&early, &r);
	r.run++;
	zsvc_vrrp_report(&third, &r);
	result("what another one says meanwhile is not heard",
	       rest() && zvown_elect(BR, r.what.name)->run == 5000);
	(void)zebra_client_end_vrrp_sets(&early, NULL);
	(void)rest();
	for (unsigned int i = 0; i < darr_len(runs); i++)
		zapi_vrrp_run_fini(&runs[i].word.what);
	darr_free(runs);
	zsvc_vrrp_subscribe(&client);
	again();
	result("what a vrrpd ran that went before its session is over with it",
	       rest() && !words_wrong && run_of(0, AF_INET) && elects(0, AF_INET, true) &&
		       serves(0, GW));
}

/* The bridge domain has had an SVI for a set that went, and has none for the next one */
static void place_forgotten(void)
{
	begin(false);
	dev_new(GW, BR, &mac4);
	set_new(0, &mac4);
	(void)rest();
	set_goes(0);
	(void)rest();
	UNSET_FLAG(kdev[BR].ifp->flags, IFF_UP | IFF_RUNNING);
	again();
	(void)rest();
	set_new(0, &mac4);
	again();
	result("a set of later is not where the one before was",
	       rest() && !zvown_count() && !kdev[GW].down);
	SET_FLAG(kdev[BR].ifp->flags, IFF_UP | IFF_RUNNING);
	again();
	result("and has the SVI once there is one",
	       rest() && elects(0, AF_INET, true) && serves(0, GW));
}

/* zebra is killed and starts again, with the kernel, the file and the configuration as they are */
static void next_zebra(void)
{
	while (darr_len(queue))
		kernel_does();
	zvown_terminate();
	zsvc_delivery_terminate();
	darr_free(said);
	darr_free(runs);
	darr_free(idle);
	for (unsigned int i = 0; i < N_BDS; i++)
		memset(&bds[i].vpls->vrrp_at, 0, sizeof(bds[i].vpls->vrrp_at));
	zvown_init();
	for (unsigned int i = GW; i < DEVS; i++)
		if (kdev[i].there)
			tell_link(i);
	zvown_start();
	zsvc_vrrp_client = NULL;
	zsvc_vrrp_subscribe(&client);
}

static bool is_shut(ifindex_t dev, ifindex_t svi)
{
	return kdev[dev].down && !kdev[dev].carrier && !has(dev, gw4) &&
	       filter_in(svi, kdev[dev].mac.octet[5]);
}

/* The next zebra has the set, and the bridge domain has no SVI: only the file says where it was */
static void place_unknown(void)
{
	struct zebra_if *zif = kdev[VXLAN].ifp->info;
	vlanid_t *vlan = &zif->l2info.vxl.vni_info.vni.access_vlan;

	begin(true);
	dev_new(GW, SVIS, &mac4);
	dev_new(GW + 1, SVIS, &plain);
	set_new(0, &mac4);
	(void)rest();
	(void)elects(0, AF_INET, true);
	*vlan = 99;
	next_zebra();
	again();
	result("a set whose SVI is not known to the next zebra stays closed where it was",
	       rest() && !zsvc_vpls_svi(bds[0].vpls) && !darr_len(runs) && is_shut(GW, SVIS) &&
		       !kdev[GW + 1].down);
	*vlan = 1;
	again();
	result("and serves there once it is", rest() && elects(0, AF_INET, true) && serves(0, GW));

	*vlan = 99;
	next_zebra();
	again();
	(void)rest();
	set_goes(0);
	result("or it is let go of with the set",
	       rest() && !kdev[GW].down && nothing_of(&mac4) && !zvown_count());

	/* the set moves: what is on the SVI of before goes once it has one */
	begin(true);
	dev_new(GW, SVIS, &mac4);
	dev_new(GW + 1, SVIS + 1, &mac4);
	*vlan = 1;
	set_new(0, &mac4);
	(void)rest();
	(void)elects(0, AF_INET, true);
	*vlan = 99;
	next_zebra();
	again();
	(void)rest();
	set_goes(0);
	set_new(1, &mac4);
	result("another bridge domain with an SVI does not keep it",
	       rest() && elects(1, AF_INET, true) && serves(1, GW + 1) && !kdev[GW].down &&
		       !filter_in(SVIS, 10));
	*vlan = 1;
}

static const struct frr_yang_module_info *const modules[] = { ZEBRA_YANG_MODULES };

/* ---- the groups of frr-vrrp ---- */

#define PLAIN	10
#define ANEW	11 /* the ifindex of one that was made anew */
#define VRF_RED 14
#define GROUP(interface, id, more)                                                                \
	"{\"interface\":\"" interface "\",\"group-id\":" #id "," more "}"
#define G4 "\"ipv4\":{\"address\":[{\"ip\":\"10.0.0.1\"}]}"
#define G6 "\"ipv6\":{\"link-local\":\"fe80::1\"}"

/* A commit with these groups */
static void groups_config(const char *list)
{
	char data[2048];
	struct lyd_node *tree = NULL;

	snprintfrr(data, sizeof(data), "{\"frr-vrrp:vrrp\":{\"group\":[%s]}}", list);
	if (lyd_parse_data_mem(ly_native_ctx, data, LYD_JSON, LYD_PARSE_STRICT,
			       LYD_VALIDATE_NO_STATE, &tree) != LY_SUCCESS)
		result("the groups can be read", false);
	zvgrps_config(tree);
	lyd_free_all(tree);
}

static void groups_are(const char *list)
{
	groups_config(list);
	zsvc_vrrp_groups_changed();
}

/* An interface that is no bridge's */
static void plain_new_at(ifindex_t at, const char *name)
{
	next_name = name;
	kdev[at].there = kdev[at].no_bridge = true;
	if_new(at, ZEBRA_IF_OTHER)->flags = IFF_UP | IFF_RUNNING | IFF_LOWER_UP;
	next_name = NULL;
	svi_address(at, "10.0.0.2/24");
	svi_address(at, "fe80::2/64");
	zsvc_irb_devices_schedule();
}

static void plain_new(const char *name)
{
	plain_new_at(PLAIN, name);
}

static void plain_gone_at(ifindex_t at)
{
	struct interface *ifp = kdev[at].ifp;
	struct connected *c;

	while ((c = if_connected_first(ifp->connected))) {
		if_connected_del(ifp->connected, c);
		connected_free(&c);
	}
	for (unsigned int i = MADE; i < DEVS; i++)
		if (kdev[i].there && kdev[i].parent == at)
			dev_gone(i);
	dev_gone(at);
}

static void plain_gone(void)
{
	plain_gone_at(PLAIN);
}

/* The bridge domain has no set with an address, a MAC or a number any more */
static void set_out(unsigned int bd)
{
	bds[bd].set->has4 = bds[bd].set->has6 = false;
	set_goes(bd);
}

static void begin_groups(bool filters)
{
	groups_are("");
	begin(filters);
	for (unsigned int i = 0; i < N_BDS; i++)
		set_out(i);
}

static struct run *group_run(ifindex_t parent, uint8_t vrid)
{
	struct run *run;

	darr_foreach_p (runs, run)
		if (!run->ends && run->word.parent == parent && run->word.what.vrid == vrid &&
		    !run->word.what.vpls[0] && !run->word.what.set[0])
			return run;
	return NULL;
}

static bool group_elects(ifindex_t parent, uint8_t vrid, bool master)
{
	struct run *run = rest() ? group_run(parent, vrid) : NULL;

	if (!run)
		return false;
	run->role = master ? ZAPI_SVC_VRRP_MASTER : ZAPI_SVC_VRRP_BACKUP;
	reports(run, ZAPI_VRRP_ROLE);
	return rest();
}

/* The device that zebra has made */
static ifindex_t made_on(ifindex_t parent)
{
	for (unsigned int i = MADE; i < DEVS; i++)
		if (kdev[i].there && kdev[i].made && kdev[i].parent == parent)
			return i;
	return 0;
}

static bool open_with(ifindex_t dev, const char *a)
{
	return dev && kdev[dev].carrier && !kdev[dev].down && has(dev, a) &&
	       !filter_in(kdev[dev].parent, kdev[dev].mac.octet[5]);
}

static bool idles(const char *interface, const char *why)
{
	for (unsigned int i = 0; i < darr_len(idle); i++)
		if (strstr(idle[i].what.name, interface) && strstr(idle[i].reason, why))
			return true;
	return false;
}

/* What the state of the group has at a leaf. NULL: it is absent */
static bool state_is(const char *interface, uint8_t vrid, const char *leaf, const char *is)
{
	struct yang_list_keys keys = { .num = 2 };
	struct nb_cb_lookup_entry_args find = { .keys = &keys };
	char path[XPATH_MAXLEN];
	const void *entry = NULL;
	bool so = false;

	strlcpy(keys.key[0], interface, sizeof(keys.key[0]));
	snprintfrr(keys.key[1], sizeof(keys.key[1]), "%u", vrid);
	snprintfrr(path, sizeof(path), "/frr-vrrp:vrrp/group/%s", leaf);
	for (unsigned int i = 0; frr_vrrp_info.nodes[i].xpath; i++) {
		const struct nb_callbacks *cbs = &frr_vrrp_info.nodes[i].cbs;
		struct nb_cb_get_elem_args get = { .xpath = path };
		struct yang_data *data;

		if (cbs->lookup_entry)
			entry = cbs->lookup_entry(&find);
		if (!entry || !strmatch(frr_vrrp_info.nodes[i].xpath, path))
			continue;
		get.list_entry = entry;
		data = cbs->get_elem(&get);
		so = is ? data && strstr(data->value, is) : !data;
		if (!so)
			printf("  %s: %s\n", leaf, data ? data->value : "-");
		if (data)
			yang_data_free(data);
	}
	return so;
}

static void a_group(void)
{
	begin_groups(false);
	plain_new("eth0");
	/* the kernel of this program goes by the last byte of a MAC */
	groups_are(GROUP("eth0", 10,
			 G4 ",\"ipv6\":{\"link-local\":\"fe80::1\","
			    "\"mac\":\"02:00:00:00:20:0c\"}"));
	result("a group: vrrpd gets both families, and no names of a set",
	       rest() && darr_len(runs) == 2 && group_run(PLAIN, 10) &&
		       strmatch(runs[0].word.what.name, "/eth0/10/ipv4") &&
		       runs[0].word.what.leg[0].addrs[0].prefixlen == 24);
	result("a group: zebra makes a device for each, and holds it",
	       n_made == 2 && made_on(PLAIN) && kdev[made_on(PLAIN)].down && filter_in(PLAIN, 10));
	result("a group: the state before a role",
	       state_is("eth0", 10, "ipv4/state", "initialize") &&
		       state_is("eth0", 10, "ipv4/state-detail", "vrrpd") &&
		       state_is("eth0", 10, "ipv4/virtual-mac", "00:00:5e:00:01:0a") &&
		       state_is("eth0", 10, "ipv6/virtual-mac", "02:00:00:00:20:0c"));
	result("a group: the master serves",
	       group_elects(PLAIN, 10, true) && open_with(made_on(PLAIN), gw4) &&
		       state_is("eth0", 10, "ipv4/state", "master") &&
		       state_is("eth0", 10, "ipv4/device/name", "frr-v") &&
		       state_is("eth0", 10, "ipv4/device/state", "serving") &&
		       state_is("eth0", 10, "ipv4/device/detail", NULL));
	result("a group: arp_ignore of its interface is named, and left",
	       state_is("eth0", 10, "ipv4/state-detail", "eth0.arp_ignore is 0, set it to 1") &&
		       !kdev[PLAIN].arp_ignore);
	kdev[PLAIN].arp_ignore = 1;
	result("a group: and no more when it is set",
	       state_is("eth0", 10, "ipv4/state-detail", NULL));
	result("a group: a backup stands by",
	       group_elects(PLAIN, 10, false) && kdev[made_on(PLAIN)].down &&
		       state_is("eth0", 10, "ipv4/state", "backup") &&
		       state_is("eth0", 10, "ipv4/device/state", "held"));
	groups_are("");
	result("a group goes: nothing of it is left",
	       rest() && !darr_len(runs) && !made_on(PLAIN) && nothing_of(&mac4) &&
		       !zvown_count() && !darr_len(idle));
}

static void a_group_by_name(void)
{
	begin_groups(false);
	groups_are(GROUP("eth0", 10, G4));
	result("a group on an interface that is not there waits",
	       rest() && !darr_len(runs) && !zvown_count() && darr_len(idle) == 1 &&
		       !idle[0].parent && idles("eth0", "no interface eth0") &&
		       state_is("eth0", 10, "ipv4/state", "initialize") &&
		       state_is("eth0", 10, "ipv4/state-detail", "no interface eth0") &&
		       state_is("eth0", 10, "ipv4/device/state", "waiting"));
	plain_new("eth0");
	result("it runs when the interface comes",
	       group_elects(PLAIN, 10, true) && open_with(made_on(PLAIN), gw4) && !darr_len(idle));
	UNSET_FLAG(kdev[PLAIN].ifp->flags, IFF_UP);
	again();
	result("it waits while the interface is down",
	       rest() && !darr_len(runs) && idles("eth0", "administratively down") &&
		       kdev[made_on(PLAIN)].down);
	SET_FLAG(kdev[PLAIN].ifp->flags, IFF_UP);
	again();
	(void)group_elects(PLAIN, 10, true);
	plain_gone();
	result("it ends with the interface",
	       rest() && !darr_len(runs) && !zvown_count() && idles("eth0", "no interface"));
	plain_new("eth1");
	result("and does not run on one with another name", rest() && !darr_len(runs));
	groups_are(GROUP("eth1", 10, G4));
	result("but that one has groups of its own",
	       group_elects(PLAIN, 10, true) && open_with(made_on(PLAIN), gw4));
	plain_gone();
	groups_are("");
	(void)rest();
}

/*
 * vrrpd finds what does not run by the name of the election alone: there is one entry for each
 * name, it is told again with another interface, and nothing is said of the one before
 */
static void a_group_that_waits_moves(void)
{
	begin_groups(false);
	plain_new("eth0");
	groups_are(GROUP("eth0", 10, "\"admin-state\":\"disable\"," G4));
	(void)rest();
	n_idle_said = 0;
	plain_gone_at(PLAIN);
	plain_new_at(ANEW, "eth0");
	result("an interface made anew under a group that waits: one word, with the new one",
	       rest() && n_idle_said == 1 && darr_len(idle) == 1 && idle[0].parent == ANEW);
	n_idle_said = 0;
	plain_gone_at(ANEW);
	result("the same while it is away: one word without an interface",
	       rest() && n_idle_said == 1 && darr_len(idle) == 1 && !idle[0].parent);
	plain_new("eth0");
	result("and one when it is there again",
	       rest() && n_idle_said == 2 && darr_len(idle) == 1 && idle[0].parent == PLAIN);
	groups_are(GROUP("eth0", 10, G4));
	(void)group_elects(PLAIN, 10, true);
	n_idle_said = 0;
	plain_gone_at(PLAIN);
	plain_new_at(ANEW, "eth0");
	result("under one that runs: no word but of the runs",
	       group_elects(ANEW, 10, true) && darr_len(runs) == 1 && !n_idle_said);
	groups_are("");
	plain_gone_at(ANEW);
	result("and none is left", rest() && !darr_len(idle) && !darr_len(runs));
}

static void a_group_and_a_set(void)
{
	begin_groups(false);
	dev_new(GW, BR, &mac4);
	set_new(0, &mac4);
	groups_are(GROUP("dev1", 10, G4) "," GROUP("dev1", 11, G6));
	result("a set has its number first, the group waits",
	       rest() && elects(0, AF_INET, true) && serves(0, GW) && !group_run(BR, 10) &&
		       idles("dev1/10", "anycast gw of vpls bd0") &&
		       state_is("dev1", 10, "ipv4/state-detail", "anycast gw of vpls bd0"));
	result("and the set's device is none of the group's",
	       state_is("dev1", 10, "ipv4/device/state", "waiting") &&
		       state_is("dev1", 10, "ipv4/device/name", NULL));
	result("another group on the SVI runs beside it",
	       group_elects(BR, 11, true) && open_with(made_on(BR), "fe80::1/64") &&
		       serves(0, GW) && entries[0].in[11]);
	set_out(0);
	dev_gone(GW);
	result("the group begins by itself when the set goes",
	       group_elects(BR, 10, true) && nothing_of(&plain) && entries[0].in[10] &&
		       state_is("dev1", 10, "ipv4/device/state", "serving"));
	set_new(0, &plain);
	bds[0].set->redundancy = ZSVC_ALL_ACTIVE;
	bds[0].vpls->vrrp_sets = 0;
	again();
	result("a set without an election has its address first, too",
	       rest() && !group_run(BR, 10) && idles("dev1/10", "anycast gw of vpls bd0"));
	/* nobody has asked for the SVI of the bridge domain yet */
	zsvc_vpls_bind(bds[0].vpls, &(struct zsvc_binding){});
	again();
	result("also when nothing else has bound its bridge domain",
	       rest() && !group_run(BR, 10) && idles("dev1/10", "anycast gw of vpls bd0"));
	groups_are("");
	set_out(0);
	(void)rest();
}

/* The addresses of a set that the device has, and what it leaves behind */
static void a_group_and_a_set_of_ipv6(void)
{
	const struct prefix ll = addr("fe80::1/64");
	struct zebra_if *zif;

	begin_groups(false);
	dev_new(GW, BR, &mac4);
	dev_new(GW + 1, BR, &mac6);
	set_new(0, &mac4);
	bds[0].set->has6 = bds[0].set->has_ll = true;
	bds[0].set->mac6 = mac6;
	bds[0].set->ll = ll.u.prefix6;
	groups_are(GROUP("dev1", 12, G6));
	result("a set has its link-local address first, the group waits",
	       rest() && elects(0, AF_INET6, true) && has(GW + 1, "fe80::1/64") &&
		       !group_run(BR, 12) && idles("dev1/12", "anycast gw of vpls bd0"));

	/* the kernel has given it one, from its MAC or as somebody has set it */
	bds[0].set->has_ll = false;
	bds[0].set->ll_auto = true;
	bds[0].set->redundancy = ZSVC_ALL_ACTIVE;
	bds[0].vpls->vrrp_sets = 0;
	dev_gone(GW + 1);
	again();
	result("a set without its device has no such address", rest() && group_run(BR, 12));
	dev_new(GW + 1, BR, &mac6);
	svi_address(GW + 1, "fe80::1/64");
	again();
	result("also the one that is not configured but on its device",
	       rest() && !group_run(BR, 12) && idles("dev1/12", "anycast gw of vpls bd0"));
	dev_new(GW + 2, BR, &mac6);
	again();
	(void)rest();
	result("also where another device has the MAC, too",
	       !group_run(BR, 12) && idles("dev1/12", "anycast gw of vpls bd0"));
	svi_loses(GW + 1, "fe80::1/64");
	svi_address(GW + 2, "fe80::1/64");
	again();
	(void)rest();
	result("whichever of the two has the address",
	       !group_run(BR, 12) && idles("dev1/12", "anycast gw of vpls bd0"));
	dev_gone(GW + 2);
	again();
	result("the group begins when the device has it no more",
	       group_elects(BR, 12, true) && open_with(made_on(BR), "fe80::1/64"));
	groups_are("");
	set_out(0);
	(void)rest();
	dev_gone(GW);
	dev_gone(GW + 1);

	/* the SVI of the set and of the group is taken off the bridge */
	begin_groups(true);
	dev_new(GW, SVIS, &mac4);
	set_new(0, &mac4);
	groups_are(GROUP("dev2", 11, G6));
	result("a group beside a set has its entry in the VLAN of the SVI",
	       group_elects(SVIS, 11, true) && elects(0, AF_INET, true) && entries[1].in[11] &&
		       entries[1].in[10]);
	zif = kdev[SVIS].ifp->info;
	zif->link = NULL;
	kdev[SVIS].no_bridge = true;
	again();
	result("and none where the SVI was, once that is on no bridge",
	       group_elects(SVIS, 11, true) && !entries[1].in[11] && !entries[1].in[10] &&
		       open_with(made_on(SVIS), "fe80::1/64"));
	zif->link = kdev[BR].ifp;
	kdev[SVIS].no_bridge = false;
	groups_are("");
	set_out(0);
	(void)rest();
	dev_gone(GW);
	filtering(false);
}

static void a_group_from_a_set(void)
{
	begin_groups(false);
	dev_new(GW, BR, &mac4);
	set_new(0, &mac4);
	(void)rest();
	(void)elects(0, AF_INET, true);
	set_out(0);
	groups_are(GROUP("dev1", 10, G4));
	result("a set becomes a group in one commit: the operator's device goes on",
	       group_elects(BR, 10, true) && open_with(GW, gw4) && !made_on(BR) &&
		       darr_len(runs) == 1 && runs[0].word.what.leg[0].ifindex == GW);
	kdev[GW].up = false;
	tell_link(GW);
	again();
	result("a group waits for the operator's device that is down",
	       idles("dev1/10", "dev6 is administratively down"));
	kdev[GW].up = true;
	tell_link(GW);
	groups_are("");
	result("the operator's device stays when the group goes",
	       rest() && kdev[GW].there && !kdev[GW].down && !has(GW, gw4) && nothing_of(&mac4));
	dev_gone(GW);
}

static void a_group_on_a_vlan(void)
{
	begin_groups(true);
	groups_are(GROUP("dev3", 10, G4));
	result("a group on a VLAN of the bridge has its entry in that VLAN",
	       group_elects(SVIS + 1, 10, true) && open_with(made_on(SVIS + 1), gw4) &&
		       entries[2].in[10] && !entries[1].in[10] && !entries[0].in[10]);
	groups_are("");
	result("and takes it back", rest() && nothing_of(&mac4));
	filtering(false);
}

static void a_group_changes(void)
{
	ifindex_t dev;

	begin_groups(false);
	plain_new("eth0");
	groups_are(GROUP("eth0", 10, G4));
	(void)group_elects(PLAIN, 10, true);
	dev = made_on(PLAIN);
	svi_loses(PLAIN, "10.0.0.2/24");
	svi_address(PLAIN, "10.0.0.2/22");
	again();
	result("an address follows the length of the interface's subnet",
	       group_elects(PLAIN, 10, true) && open_with(made_on(PLAIN), "10.0.0.1/22") &&
		       !has(made_on(PLAIN), gw4));
	svi_address(PLAIN, "10.0.0.1/22");
	again();
	result("a group waits while the interface itself has the address",
	       idles("eth0", "eth0 itself has address 10.0.0.1"));
	svi_loses(PLAIN, "10.0.0.1/22");
	again();
	(void)group_elects(PLAIN, 10, true);
	dev = made_on(PLAIN);
	if_update_to_new_vrf(kdev[PLAIN].ifp, VRF_RED);
	again();
	result("an interface that changes its VRF takes the device with it: it is made anew",
	       group_elects(PLAIN, 10, true) && made_on(PLAIN) && made_on(PLAIN) != dev &&
		       kdev[made_on(PLAIN)].vrf == VRF_RED &&
		       open_with(made_on(PLAIN), "10.0.0.1/22"));
	if_update_to_new_vrf(kdev[PLAIN].ifp, VRF_DEFAULT);
	groups_are(GROUP("eth0", 10, "\"admin-state\":\"disable\"," G4));
	result("a group with admin-state disable ends, and says so",
	       rest() && !darr_len(runs) && idles("eth0", "admin-state disable") &&
		       state_is("eth0", 10, "ipv4/state-detail", "admin-state disable"));
	groups_are(GROUP("eth0", 10,
			 "\"ipv4\":{\"address\":[{\"ip\":\"10.0.0.1\"}],"
			 "\"advertisement-family\":\"ipv6\",\"mac\":\"02:00:00:00:20:0c\"}"));
	result("IPv4 elected over IPv6: one run with two devices",
	       group_elects(PLAIN, 10, true) && darr_len(runs) == 1 && runs[0].word.what.n == 2 &&
		       runs[0].word.what.family == AF_INET6 &&
		       state_is("eth0", 10, "ipv4/state", "master") &&
		       state_is("eth0", 10, "ipv6/state", NULL) &&
		       state_is("eth0", 10, "ipv6/virtual-mac", "00:00:5e:00:02:0a"));
	result("the device that has no address to serve does what it is for",
	       state_is("eth0", 10, "ipv4/device/state", "serving") &&
		       state_is("eth0", 10, "ipv6/device/state", "serving"));
	groups_are("");
	(void)rest();
	((struct zebra_if *)kdev[PLAIN].ifp->info)->zif_type = ZEBRA_IF_MACVLAN;
	groups_are(GROUP("eth0", 10, G4));
	result("a group on a macvlan waits: the kernel would put its device beside that one",
	       rest() && idles("eth0", "eth0 is a macvlan") && !made_on(PLAIN));
	((struct zebra_if *)kdev[PLAIN].ifp->info)->zif_type = ZEBRA_IF_OTHER;
	refuse[R_LINK] = 1000;
	refuse_errno = EPERM;
	groups_are(GROUP("eth0", 12, G4));
	result("the state says what the kernel refuses",
	       rest() && state_is("eth0", 12, "ipv4/state", "initialize") &&
		       state_is("eth0", 12, "ipv4/state-detail", "refused the device") &&
		       state_is("eth0", 12, "ipv4/device/detail", "refused the device"));
	refuse[R_LINK] = 0;
	groups_are("");
	(void)later();
	result("and nothing is left", !zvown_count() && !made_on(PLAIN));
	plain_gone();
}

/* ---- the router advertisements of a group ---- */

#define PLAIN2	 11 /* another interface that is no bridge's */
#define RA(more) "\"router-advertisement\":{" more "}"
#define G6RA(address, mac, more)                                                                  \
	"\"ipv6\":{\"link-local\":\"" address "\",\"mac\":\"" mac "\"," RA(more) "}"
#define MAC_A "02:00:00:00:20:0a"
#define MAC_B "02:00:00:00:20:0b"

/* an advertisement that has left, with each prefix and its valid lifetime */
static struct sent {
	ifindex_t from;
	struct in6_addr src;
	uint16_t lifetime;
	struct ethaddr mac;
	char prefixes[256];
} *sent; /* darr */
/* the event loop takes no /dev/null: a byte in the pipe is a packet that waits */
static int ra_pipe[2];
static int ra_sock = -1;

ssize_t sendmsg(int fd, const struct msghdr *msg, int flags)
{
	const struct cmsghdr *c = CMSG_FIRSTHDR(msg);
	const uint8_t *data = msg->msg_iov[0].iov_base;
	const size_t len = msg->msg_iov[0].iov_len;
	struct in6_pktinfo info;
	struct sent *s;

	if (fd < 0 || fd != ra_sock)
		return syscall(SYS_sendmsg, fd, msg, flags);
	memcpy(&info, CMSG_DATA(c), sizeof(info));
	s = darr_appendz(sent);
	s->from = info.ipi6_ifindex;
	s->src = info.ipi6_addr;
	s->lifetime = ntohs(((const struct nd_router_advert *)data)->nd_ra_router_lifetime);
	for (size_t at = sizeof(struct nd_router_advert); at + 8 <= len && data[at + 1];
	     at += data[at + 1] * 8) {
		const struct nd_opt_prefix_info *p = (const void *)&data[at];
		const size_t used = strlen(s->prefixes);

		if (data[at] == ND_OPT_SOURCE_LINKADDR)
			memcpy(&s->mac, &data[at + 2], ETH_ALEN);
		if (data[at] == ND_OPT_PREFIX_INFORMATION)
			snprintfrr(s->prefixes + used, sizeof(s->prefixes) - used, "%pI6/%u=%u ",
				   &p->nd_opt_pi_prefix, p->nd_opt_pi_prefix_len,
				   ntohl(p->nd_opt_pi_valid_time));
	}
	return len;
}

/* the device on which a host has asked for a router */
static ifindex_t solicited;

ssize_t recvmsg(int fd, struct msghdr *msg, int flags)
{
	const struct nd_router_solicit ask = { .nd_rs_type = ND_ROUTER_SOLICIT };
	struct in6_pktinfo info = { .ipi6_ifindex = solicited };
	const struct prefix host = addr("fe80::99/64");
	struct sockaddr_in6 from = { .sin6_family = AF_INET6, .sin6_addr = host.u.prefix6 };
	struct cmsghdr *c;
	char byte;

	if (fd < 0 || fd != ra_sock)
		return syscall(SYS_recvmsg, fd, msg, flags);
	if (read(fd, &byte, 1) != 1)
		return -1;
	solicited = 0;
	memcpy(msg->msg_name, &from, sizeof(from));
	memcpy(msg->msg_iov[0].iov_base, &ask, sizeof(ask));
	msg->msg_controllen = CMSG_SPACE(sizeof(info));
	c = CMSG_FIRSTHDR(msg);
	c->cmsg_level = IPPROTO_IPV6;
	c->cmsg_type = IPV6_PKTINFO;
	c->cmsg_len = CMSG_LEN(sizeof(info));
	memcpy(CMSG_DATA(c), &info, sizeof(info));
	return sizeof(ask);
}

/* The socket can join the routers of a link */
int setsockopt(int fd, int level, int name, const void *value, socklen_t len)
{
	if (fd >= 0 && fd == ra_sock)
		return 0;
	return syscall(SYS_setsockopt, fd, level, name, value, len);
}

/* A host asks, and gets an answer from the device. No pass is asked for in the meantime */
static bool answered(ifindex_t dev)
{
	struct event *t = NULL;
	struct event event;
	bool done = false;
	unsigned int n;

	/* what waits already goes first */
	events();
	n = darr_len(sent);
	solicited = dev;
	if (write(ra_pipe[1], "", 1) != 1)
		return false;
	event_add_timer_msec(zrouter.master, work_done, &done, 50, &t);
	while (!done && event_fetch(zrouter.master, &event))
		event_call(&event);
	solicited = 0;
	return darr_len(sent) > n && sent[n].from == dev;
}

static struct zebra_if *zif_of(ifindex_t ifindex)
{
	return kdev[ifindex].ifp->info;
}

/* The device advertises a router at the address, and for no other one of the link's */
static bool advertises(ifindex_t dev, const char *src)
{
	const struct rtadv_sender *s = dev ? zif_of(dev)->ra_sender : NULL;
	const struct prefix p = addr(src);

	return s && !s->departed && s->t_send && s->shared && !s->link &&
	       IPV6_ADDR_SAME(&s->src, &p.u.prefix6);
}

static bool silent(void)
{
	for (unsigned int i = 0; i < DEVS; i++)
		if (kdev[i].ifp && zif_of(i)->ra_sender)
			return false;
	return true;
}

/* No advertisement has said that its router stops */
static bool no_goodbye(void)
{
	for (unsigned int i = 0; i < darr_len(sent); i++)
		if (!sent[i].lifetime)
			return false;
	return true;
}

/* The last advertisement of the device */
static bool last_says(ifindex_t dev, const char *src, const char *prefixes)
{
	const struct prefix p = addr(src);

	for (unsigned int i = darr_len(sent); i-- > 0;)
		if (sent[i].from == dev) {
			if (IPV6_ADDR_SAME(&sent[i].src, &p.u.prefix6) && sent[i].lifetime &&
			    !memcmp(&sent[i].mac, &kdev[dev].mac, ETH_ALEN) &&
			    strmatch(sent[i].prefixes, prefixes))
				return true;
			printfrr("  sent: %pI6 %u %pEA %s\n", &sent[i].src, sent[i].lifetime,
				 &sent[i].mac, sent[i].prefixes);
			return false;
		}
	return false;
}

static ifindex_t made_with(ifindex_t parent, uint8_t last)
{
	for (unsigned int i = MADE; i < DEVS; i++)
		if (kdev[i].there && kdev[i].made && kdev[i].parent == parent &&
		    kdev[i].mac.octet[5] == last)
			return i;
	return 0;
}

/* Each state of what decides: one is enough to keep the router silent, in this order */
static void what_decides(void)
{
	static const enum zvgrp_ra_state without[] = {
		ZVGRP_RA_STANDBY,
		ZVGRP_RA_CLOSED,
		ZVGRP_RA_NOT_WHOLE,
		ZVGRP_RA_NO_SOURCE,
	};
	bool ok = true;

	for (unsigned int is = 0; is < 16; is++) {
		const struct zvgrp_ra_now now = {
			.master = is & 1,
			.open = is & 2,
			.whole = is & 4,
			.source = is & 8,
		};
		enum zvgrp_ra_state want = ZVGRP_RA_SENDING;

		for (unsigned int i = array_size(without); i-- > 0;)
			if (!(is & (1u << i)))
				want = without[i];
		if (zvgrp_ra_decide(&now) == want)
			continue;
		printf("  %u: %u, not %u\n", is, zvgrp_ra_decide(&now), want);
		ok = false;
	}
	result("a router is advertised by a master with an open and whole device alone", ok);
}

#define P1 "2001:db8:1::/64=2592000 "
#define P2 "2001:db8:2::/64=2592000 "

static void a_group_that_advertises(void)
{
	struct zebra_if *plain_zif;
	const struct rtadv_sender *is;
	struct connected *c;
	ifindex_t dev;

	if (pipe(ra_pipe))
		exit(1);
	ra_sock = ra_pipe[0];
	((struct zebra_vrf *)vrf_info_lookup(VRF_DEFAULT))->rtadv.sock = ra_sock;
	begin_groups(false);
	plain_new("eth0");
	plain_zif = zif_of(PLAIN);
	svi_address(PLAIN, "2001:db8:1::2/64");
	groups_are(GROUP("eth0", 10, G6));
	result("a master without the container sends no router advertisement",
	       group_elects(PLAIN, 10, true) && open_with(made_on(PLAIN), "fe80::1/64") &&
		       silent() && !darr_len(sent));
	groups_are(GROUP("eth0", 10, G6RA("fe80::1", MAC_A, "")));
	result("none before there is a role", rest() && group_run(PLAIN, 10) && silent());
	result("none from a backup", group_elects(PLAIN, 10, false) && silent() && !darr_len(sent));
	(void)group_elects(PLAIN, 10, true);
	dev = made_on(PLAIN);
	result("the master sends them, from its link-local address and its MAC",
	       advertises(dev, "fe80::1/64") && last_says(dev, "fe80::1/64", P1));
	is = zif_of(dev)->ra_sender;
	darr_free(sent);
	groups_are(GROUP("eth0", 10, "\"priority\":120," G6RA("fe80::1", MAC_A, "")));
	result("a commit that is not about them leaves them as they are",
	       rest() && advertises(dev, "fe80::1/64") && zif_of(dev)->ra_sender == is &&
		       !darr_len(sent));
	svi_address(PLAIN, "2001:db8:2::2/64");
	again();
	(void)later();
	result("another prefix of the interface goes with them, without a commit",
	       last_says(dev, "fe80::1/64", P1 P2));
	svi_loses(PLAIN, "2001:db8:2::2/64");
	again();
	(void)later();
	/* as a prefix of the link, and as one to make addresses of */
	result("one that has gone is taken back from the hosts",
	       last_says(dev, "fe80::1/64", P1 "2001:db8:2::/64=0 2001:db8:2::/64=0 "));
	darr_free(sent);
	again();
	result("a pass without news sends nothing",
	       advertises(dev, "fe80::1/64") && !darr_len(sent));
	plain_zif->rtadv.AdvSendAdvertisements = 1;
	groups_are(GROUP("eth0", 10, G6RA("fe80::1", MAC_A, "")));
	again();
	result("they are sent beside those of the interface itself",
	       advertises(dev, "fe80::1/64") && !plain_zif->ra_sender);
	plain_zif->rtadv.AdvSendAdvertisements = 0;

	frr_each (if_connected, kdev[dev].ifp->connected, c)
		SET_FLAG(c->flags, ZEBRA_IFA_TENTATIVE);
	again();
	result("none while the link-local address is tentative", silent());
	frr_each (if_connected, kdev[dev].ifp->connected, c)
		UNSET_FLAG(c->flags, ZEBRA_IFA_TENTATIVE);
	again();
	result("and again once it is not", advertises(dev, "fe80::1/64"));

	darr_free(sent);
	result("a master that becomes a backup stops", group_elects(PLAIN, 10, false) && silent());
	result("without a goodbye: another node serves the router", later() && !darr_len(sent));
	result("a master once more sends them again", group_elects(PLAIN, 10, true) &&
							      advertises(dev, "fe80::1/64") &&
							      last_says(dev, "fe80::1/64", P1));
	groups_are(GROUP("eth0", 10, G6RA("fe80::1", MAC_A, "\"admin-state\":\"disable\"")));
	darr_free(sent);
	result("admin-state disable stops them, the group goes on",
	       silent() && later() && silent() && !darr_len(sent) && open_with(dev, "fe80::1/64"));
	groups_are(GROUP("eth0", 10, G6RA("fe80::1", MAC_A, "\"admin-state\":\"enable\"")));
	result("enable begins them again", rest() && advertises(dev, "fe80::1/64"));
	result("a host that asks for a router gets an answer", answered(dev));
	groups_config(GROUP("eth0", 10, "\"admin-state\":\"disable\"," G6RA("fe80::1", MAC_A, "")));
	result("none from the commit on that disables the group, in front of any pass",
	       !answered(dev) && silent());
	zsvc_vrrp_groups_changed();
	(void)rest();
	groups_are(GROUP("eth0", 10, G6RA("fe80::3", MAC_A, "")));
	darr_free(sent);
	result("another link-local address: none before the device has it",
	       rest() && silent() && !darr_len(sent));
	result("and then from that one", group_elects(PLAIN, 10, true) &&
						 last_says(made_on(PLAIN), "fe80::3/64", P1) &&
						 no_goodbye());

	groups_are(GROUP("eth0", 10,
			 G6RA("fe80::1", MAC_A, "")) "," GROUP("eth0", 11,
							       G6RA("fe80::3", MAC_B, "")));
	(void)group_elects(PLAIN, 10, true);
	(void)group_elects(PLAIN, 11, true);
	result("two groups on one interface: each one its own",
	       advertises(made_with(PLAIN, 10), "fe80::1/64") &&
		       advertises(made_with(PLAIN, 11), "fe80::3/64") &&
		       last_says(made_with(PLAIN, 10), "fe80::1/64", P1) &&
		       last_says(made_with(PLAIN, 11), "fe80::3/64", P1));
	result("one of them becomes a backup: the other one goes on",
	       group_elects(PLAIN, 11, false) && advertises(made_with(PLAIN, 10), "fe80::1/64") &&
		       !zif_of(made_with(PLAIN, 11))->ra_sender);

	kdev[PLAIN2].there = kdev[PLAIN2].no_bridge = true;
	next_name = "eth1";
	if_new(PLAIN2, ZEBRA_IF_OTHER)->flags = IFF_UP | IFF_RUNNING | IFF_LOWER_UP;
	next_name = NULL;
	svi_address(PLAIN2, "fe80::4/64");
	svi_address(PLAIN2, "2001:db8:2::4/64");
	groups_are(GROUP("eth1", 12, G6RA("fe80::1", MAC_A, "")));
	(void)group_elects(PLAIN2, 12, true);
	dev = made_on(PLAIN2);
	result("another number on another interface in one commit: the old one has none",
	       !made_on(PLAIN) && advertises(dev, "fe80::1/64") &&
		       last_says(dev, "fe80::1/64", P2) && no_goodbye());
	zebra_client_end_vrrp_sets(&client, NULL);
	result("vrrpd goes: they end with its session", rest() && silent());
	darr_free(runs);
	zsvc_vrrp_subscribe(&client);
	result("a new one has to elect first", rest() && silent());
	(void)group_elects(PLAIN2, 12, true);
	dev = made_on(PLAIN2);
	result("and the master sends them again", advertises(dev, "fe80::1/64"));
	darr_free(sent);
	zvgrps_fini();
	result("the end of zebra takes them back without a word", silent() && !darr_len(sent));
	groups_are("");
	result("and nothing is left of the group", rest() && !made_on(PLAIN2) && !zvown_count());
	dev_gone(PLAIN2);
	plain_gone();
}

int main(int argc, char **argv)
{
	char dir[] = "/tmp/test_services_vrrp.XXXXXX", cmd[64];
	struct vrf *vrf;

	setvbuf(stdout, NULL, _IOLBF, 0);
	if (!mkdtemp(dir))
		return 1;
	strlcpy(frr_runstatedir, dir, sizeof(frr_runstatedir));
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
	zebra_vxlan_init();
	zebra_neigh_init();
	zebra_services_init();
	vrf = vrf_get(VRF_DEFAULT, VRF_DEFAULT_NAME);
	table_manager_enable(zebra_vrf_alloc(vrf));
	vrf_enable(vrf);
	(void)vrf_get(VRF_RED, "red");
	if_netlink_unset_frr_protodown_r_bit();
	zlog_startup_end();

	kdev[BR].there = true;
	if_new(BR, ZEBRA_IF_BRIDGE)->flags = IFF_UP | IFF_RUNNING | IFF_LOWER_UP;
	(void)zebra_l2_bridge_if_add(kdev[BR].ifp);
	svi_address(BR, "10.0.0.2/24");
	svi_address(BR, "fe80::2/64");
	domain_declare();
	for (unsigned int i = 0; i < N_BDS; i++)
		bd_new(i);
	zsvc_vrrp_count = zsvc_external_count = N_BDS;
	zrouter.mgmt_config_ready = true;

	one_set();
	two_with_the_mac();
	filter_left(false, "a filter that is left");
	filter_left(true, "a filter that is left under the SVI");
	changes_hands(&mac4, "a set with the VRRP MAC");
	changes_hands(&plain, "a set with another MAC");
	changes_hands_early();
	backup_routes();
	told_together();
	addresses();
	not_running();
	ends_of_a_subnet();
	result("a message with something behind its end is refused", longer_is_refused());
	the_most_addresses();
	place_forgotten();
	place_unknown();
	before_the_session();
	place_changes(false);
	place_changes(true);
	a_group();
	a_group_by_name();
	a_group_that_waits_moves();
	a_group_and_a_set();
	a_group_and_a_set_of_ipv6();
	a_group_from_a_set();
	a_group_on_a_vlan();
	a_group_changes();
	what_decides();
	a_group_that_advertises();

	result("each word and each report can be read", !words_wrong);
	result("each run is told with the devices that have its MACs", !no_device_told);
	result("each request for a filter has a number of its own", !number_twice);
	result("no device of a vrrp set was open that was not whole", !open_was_not_whole);

	snprintfrr(cmd, sizeof(cmd), "rm -r %s", dir);
	if (system(cmd))
		failed = 1;
	printf("end.\n");
	/* the interfaces and what the services queued stay */
	_exit(failed);
}
