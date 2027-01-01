// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What the owner of a virtual router's devices asks of the kernel and hears from it. All of
 * zebra but its main(), before a kernel that is made here: it tells of each request, also of
 * one that changes nothing, and its answers can come late.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <sys/stat.h>

#include <fcntl.h>

#include <linux/if.h>
#include <linux/rtnetlink.h>

#include "lib/command.h"
#include "lib/darr.h"
#include "lib/debug.h"
#include "lib/frrevent.h"
#include "lib/if.h"
#include "lib/json.h"
#include "lib/lib_vty.h"
#include "lib/libfrr.h"
#include "lib/northbound.h"
#include "lib/printfrr.h"
#include "lib/privs.h"
#include "lib/vrf.h"
#include "lib/vty.h"

#include "tests/zebra/test_evpn_l3_place.h"
#include "zebra/interface.h"
#include "zebra/rib.h"
#include "zebra/table_manager.h"
#include "zebra/zebra_backend.h"
#include "zebra/zebra_dplane.h"
#include "zebra/zebra_evpn_fdb_wire.h"
#include "zebra/zebra_neigh.h"
#include "zebra/zebra_ns.h"
#include "zebra/zebra_req_clock.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_services.h"
#include "zebra/zebra_tc.h"
#include "zebra/zebra_vown_wire.h"
#include "zebra/zebra_vrf.h"
#include "zebra/zebra_vxlan.h"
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

#include "tests/zebra/test_vown_kernel.h"

static int failed;
static unsigned int n_run, n_open, n_held, n_shut;

static void result(const char *name, bool ok)
{
	struct json_object *json;

	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (ok)
		return;
	failed = 1;
	json = json_object_new_object();
	zvown_show(NULL, json);
	printf("  %u runs, %u open, %u held, %u shut %s\n", n_run, n_open, n_held, n_shut,
	       json_object_to_json_string_ext(json, JSON_C_TO_STRING_PLAIN));
	json_object_free(json);
}

static void filter_event(const struct zebra_tc_filter_event *ev)
{
	(void)zvown_filter_told(ev);
}

static void filter_result(const struct zebra_tc_result *res)
{
	(void)zvown_filter_answer(res);
}

/* ---- vrrpd ---- */

static uint32_t run_now;
static bool vrrpd_hangs;
static bool held_was_open;
/* a gateway serves beside the one that ends */
static bool others_serve;

/* the runs that vrrpd was told to end */
static struct run_told {
	ifindex_t parent;
	uint32_t run;
} *to_end; /* darr */

static int word_said(const struct zvown_word *w)
{
	if (w->ends && (w->type == VOWN_ACT_HELD || w->type == VOWN_ACT_SHUT))
		*darr_append(to_end) = (struct run_told){ w->parent, w->run };
	switch (w->type) {
	case VOWN_ACT_RUN:
		run_now = w->run;
		n_run++;
		break;
	case VOWN_ACT_OPEN:
		n_open++;
		break;
	case VOWN_ACT_HELD:
		n_held++;
		for (unsigned int i = 0; i < DEVS; i++)
			if (kdev[i].there && kdev[i].parent && kdev[i].up && kdev[i].carrier &&
			    kdev[i].addrs[0].used)
				held_was_open = !others_serve || held_was_open;
		break;
	case VOWN_ACT_SHUT:
		n_shut++;
		break;
	case VOWN_ACT_ASK:
	case VOWN_ACT_END:
		break;
	}
	return 0;
}

static ifindex_t run_parent = SVI;

static void vrrpd_answers(void)
{
	struct run_told *told = to_end;

	if (vrrpd_hangs)
		return;
	to_end = NULL;
	for (unsigned int i = 0; i < darr_len(told); i++)
		zvown_ended(told[i].parent, told[i].run);
	darr_free(told);
}

/* The retry of a refusal, by the clock */
static bool rest_until(bool (*so)(void), int64_t ms)
{
	int64_t end = zreq_now_ms() + ms;

	do {
		if (!rest())
			return false;
		if (so())
			return true;
		usleep(10000);
	} while (zreq_now_ms() < end);
	return false;
}

static void configure(ifindex_t parent, vlanid_t vlan, const struct ethaddr *mac, const char *a1,
		      const char *a2)
{
	struct zvown_want *wants = NULL, *w;

	if (mac) {
		w = darr_appendz(wants);
		strlcpy(w->name, "gw", sizeof(w->name));
		w->want.able = true;
		w->want.vrid = mac->octet[5];
		w->want.ipv6 = mac->octet[4] == 2;
		w->want.n = 1;
		w->want.leg[0].mac = *mac;
		*darr_append(w->addrs[0]) = addr(a1);
		if (a2)
			*darr_append(w->addrs[0]) = addr(a2);
		w->priority = 100;
	}
	if (parent)
		zvown_configure(parent, BRIDGE, vlan, wants);
	zvown_configured();
	if (mac)
		darr_free(wants[0].addrs[0]);
	darr_free(wants);
}

static void gateway(void)
{
	configure(SVI, 1, &mac_a, "10.0.0.1/24", "2001:db8::1/64");
}

static bool held(ifindex_t ifindex)
{
	return kdev[ifindex].down && !kdev[ifindex].carrier && (kdev[ifindex].reasons & BIT);
}

static bool serves(ifindex_t ifindex, const char *a)
{
	uint8_t m = kdev[ifindex].mac.octet[5];

	return kdev[ifindex].carrier && !kdev[ifindex].reasons && has(ifindex, a) &&
	       entries[1].in[m] && !filter_in(kdev[ifindex].parent, m);
}

static bool closed(ifindex_t ifindex, const char *a)
{
	uint8_t m = kdev[ifindex].mac.octet[5];

	return held(ifindex) && !has(ifindex, a) && !entries[1].in[m] &&
	       filter_in(kdev[ifindex].parent, m);
}

static bool nothing_left(ifindex_t parent, uint8_t m)
{
	return !filter_in(parent, m) && !entries[1].in[m] && !entries[2].in[m];
}

static bool no_file(ifindex_t parent)
{
	return !file_now(parent)[0];
}

/*
 * Another device has the ifindex, the MAC and all else of one, or somebody has given it another
 * name. read: zebra has the message
 */
static void macvlan_named(ifindex_t ifindex, const char *name, bool read)
{
	struct interface *was = kdev[ifindex].ifp;
	const char *is = kdev[ifindex].name[0] || !was ? kdev[ifindex].name : was->name;
	struct connected *c;

	kdev[ifindex].made = kdev[ifindex].made && strmatch(is, name);
	if (name != kdev[ifindex].name)
		strlcpy(kdev[ifindex].name, name, sizeof(kdev[ifindex].name));
	if (!read)
		return;
	if (was && was->ifindex == ifindex)
		zebra_ns_unlink_ifp(was);
	if (was)
		if_set_index(was, IFINDEX_INTERNAL);
	next_name = kdev[ifindex].name;
	if_new(ifindex, ZEBRA_IF_MACVLAN);
	next_name = NULL;
	kdev[ifindex].name[0] = '\0';
	while (was && was != kdev[ifindex].ifp && (c = if_connected_first(was->connected))) {
		if_connected_del(was->connected, c);
		c->ifp = kdev[ifindex].ifp;
		if_connected_add_tail(c->ifp->connected, c);
	}
	tell_link(ifindex);
}

/* The world anew, and with it zebra. The kernel can keep what it has */
static void zebra_again(bool kernel_too)
{
	/* one that is killed does nothing more */
	if (kernel_too)
		(void)rest();
	zvown_terminate();
	darr_free(queue);
	darr_free(said);
	darr_free(to_end);
	run_now = n_run = n_open = n_held = n_shut = 0;
	n_addr = n_filter = n_foreign = 0;
	memset(n_hold, 0, sizeof(n_hold));
	memset(refuse, 0, sizeof(refuse));
	answers_wait = vrrpd_hangs = false;
	run_parent = SVI;
	for (unsigned int i = 0; i < array_size(entries); i++)
		for (unsigned int m = 0; m < 256; m++)
			entries[i].word[m] = ZFDB_GW_EV_WAIT;
	if (kernel_too) {
		char cmd[MAXPATHLEN + 64];

		for (unsigned int i = 0; i < DEVS; i++)
			if (kdev[i].there && kdev[i].parent)
				macvlan_gone(i);
		for (unsigned int i = 0; i < DEVS; i++)
			darr_free(filters_of[i]);
		memset(entries, 0, sizeof(entries));
		snprintfrr(cmd, sizeof(cmd), "%s/zebra-virtual-routers", frr_runstatedir);
		for (unsigned int i = 0; i < DEVS; i++) {
			char path[MAXPATHLEN + 80];

			snprintfrr(path, sizeof(path), "%s/%u", cmd, i);
			unlink(path);
		}
	}
	zvown_init();
	for (unsigned int i = 0; i < DEVS; i++)
		if (kdev[i].there && kdev[i].name[0])
			macvlan_named(i, kdev[i].name, true);
		else if (kdev[i].there && kdev[i].parent)
			tell_link(i);
}

static bool master(void)
{
	zvown_session();
	if (!rest() || !run_now)
		return false;
	zvown_role(run_parent, run_now, VOWN_BACKUP, "");
	if (!rest())
		return false;
	zvown_role(run_parent, run_now, VOWN_MASTER, "");
	return rest();
}

/* a gateway on a device of its own that serves */
static bool begin(void)
{
	zebra_again(true);
	macvlan_new(DEV, SVI, mac_a, true);
	zvown_start();
	gateway();
	return master();
}

/* ---- the cases ---- */

static void takes_over(void)
{
	unsigned int asked;

	zebra_again(true);
	macvlan_new(DEV, SVI, mac_a, true);
	zvown_start();
	gateway();
	result("a device is closed before anybody runs on it",
	       rest() && closed(DEV, "10.0.0.1/24") && !n_run);
	asked = n_hold[DEV] + n_addr + n_filter;
	result("what the kernel tells of a request is no news: one of each", asked == 2 && rest());
	result("a master serves: address, entry, filter, and the hold as the last",
	       master() && n_run == 1 && n_open == 1 && serves(DEV, "10.0.0.1/24") &&
		       has(DEV, "2001:db8::1/64"));
	result("and that took one request each", n_hold[DEV] == 2 && n_addr == 2 && n_filter == 2);
	zvown_role(SVI, run_now, VOWN_BACKUP, "");
	result("a backup is closed", rest() && closed(DEV, "10.0.0.1/24"));
	zvown_role(SVI, run_now, VOWN_MASTER, "");
	result("and serves again", rest() && serves(DEV, "10.0.0.1/24") && n_open == 2);
	configure(0, 0, NULL, NULL, NULL);
	result("a gateway that is removed: goodbye behind the hold, and nothing is left",
	       rest() && n_held == 1 && !has(DEV, "10.0.0.1/24") && nothing_left(SVI, 1) &&
		       !kdev[DEV].reasons && no_file(SVI) && !zvown_count());
}

static void by_hand(void)
{
	struct prefix p = addr("10.0.0.1/24"), other = addr("192.0.2.9/24");
	unsigned int asked;

	(void)begin();
	kaddr_put(&kdev[DEV], &other);
	tell_addr(DEV, &other, true);
	asked = n_addr;
	result("an address that is not zebra's is let be", rest() && n_addr == asked);
	kaddr_off(&kdev[DEV], &p);
	tell_addr(DEV, &p, false);
	result("an address that is taken off by hand comes back",
	       rest() && serves(DEV, "10.0.0.1/24") && n_addr == asked + 1);
	p = addr("10.0.0.1/32");
	kaddr_put(&kdev[DEV], &p);
	tell_addr(DEV, &p, true);
	result("the gateway's address with another length goes",
	       rest() && serves(DEV, "10.0.0.1/24") && !has(DEV, "10.0.0.1/32"));
	p = addr("10.0.0.1/24");
	filter_put(SVI, ZEBRA_TC_SVC_HANDLE_MIN | 0x101, &mac_a);
	tell_filter(SVI, ZEBRA_TC_SVC_HANDLE_MIN | 0x101, &mac_a, true);
	result("a filter that is put in by hand goes", rest() && serves(DEV, "10.0.0.1/24"));
	zvown_role(SVI, run_now, VOWN_BACKUP, "");
	(void)rest();
	kdev[DEV].carrier = true;
	tell_link(DEV);
	result("a parent that flaps gives a held device its carrier: held again",
	       rest() && closed(DEV, "10.0.0.1/24"));
	result("the other address stays through all of it", has(DEV, "192.0.2.9/24"));
	result("and has its device to itself",
	       !zvown_has_addr(DEV, &other) && zvown_has_addr(DEV, &p));
}

static void no_interface(void)
{
	(void)begin();
	answers_wait = true;
	zvown_role(SVI, run_now, VOWN_BACKUP, "");
	(void)rest();
	/* the kernel has the requests, and the device goes before their answers are read */
	macvlan_gone(DEV);
	(void)rest();
	answers_wait = false;
	result("the answers for a device that is gone arrive all the same", rest() && n_held == 1);
	result("the filter and the entry outlive it, and go", nothing_left(SVI, 1));
	macvlan_new(DEV, SVI, mac_a, true);
	result("made again with its ifindex: closed, and a new run",
	       rest() && n_run == 2 && closed(DEV, "10.0.0.1/24"));
	/* a request is on its way when the device is made anew */
	zvown_role(SVI, run_now, VOWN_MASTER, "");
	events();
	macvlan_gone(DEV);
	macvlan_new(DEV, SVI, mac_a, true);
	result("a request that hits the next device with the ifindex: closed too",
	       rest() && closed(DEV, "10.0.0.1/24") && n_run == 3);
	macvlan_gone(DEV);
	configure(0, 0, NULL, NULL, NULL);
	result("a gateway removed without its device",
	       rest() && nothing_left(SVI, 1) && no_file(SVI) && !zvown_count());
}

static bool first_is_free(void)
{
	return !has(DEV, "10.0.0.1/24") && !kdev[DEV].reasons;
}

static void two_with_one_mac(void)
{
	(void)begin();
	macvlan_new(OTHER, SVI, mac_a, false);
	result("a second device with the MAC that is down is nobody's",
	       rest() && serves(DEV, "10.0.0.1/24") && !n_hold[OTHER] && !zvown_has(OTHER));
	kdev[DEV].up = kdev[DEV].carrier = false;
	tell_link(DEV);
	kdev[OTHER].up = kdev[OTHER].carrier = true;
	tell_link(OTHER);
	result("the other one is up now: a new run on it",
	       rest() && zvown_has(OTHER) && n_run == 2 && closed(OTHER, "10.0.0.1/24"));
	result("and the first one is given back",
	       !has(DEV, "10.0.0.1/24") && !kdev[DEV].reasons && !zvown_has(DEV));

	(void)begin();
	macvlan_new(OTHER, SVI, mac_a, false);
	kdev[DEV].up = kdev[DEV].carrier = false;
	tell_link(DEV);
	refuse_errno = ENOMEM;
	refuse[R_ADDR] = 1;
	kdev[OTHER].up = kdev[OTHER].carrier = true;
	tell_link(OTHER);
	result("the first one refuses to let go: the other one is closed all the same",
	       rest() && closed(OTHER, "10.0.0.1/24") && has(DEV, "10.0.0.1/24"));
	result("and it is given back a while later", rest_until(first_is_free, 3000));
}

static void crossed(void)
{
	struct prefix p = addr("10.0.0.1/24");

	(void)begin();
	answers_wait = true;
	zvown_role(SVI, run_now, VOWN_BACKUP, "");
	(void)rest();
	/* the look saw the hold, and it is taken off before its answer is read */
	kdev[DEV].down = false;
	kdev[DEV].reasons = 0;
	kdev[DEV].carrier = true;
	tell_link(DEV);
	answers_wait = false;
	result("a message that crosses the answer: held again",
	       rest() && closed(DEV, "10.0.0.1/24"));
	answers_wait = true;
	zvown_role(SVI, run_now, VOWN_MASTER, "");
	(void)rest();
	kaddr_off(&kdev[DEV], &p);
	tell_addr(DEV, &p, false);
	answers_wait = false;
	result("the same with an address", rest() && serves(DEV, "10.0.0.1/24"));
}

static void already_so(void)
{
	struct prefix p = addr("10.0.0.1/24"), q = addr("2001:db8::1/64");

	zebra_again(true);
	macvlan_new(DEV, SVI, mac_a, true);
	zvown_start();
	gateway();
	(void)rest();
	/* the kernel has them and has not told */
	kaddr_put(&kdev[DEV], &p);
	kaddr_put(&kdev[DEV], &q);
	result("an address that is there already is no refusal",
	       master() && serves(DEV, "10.0.0.1/24") && has(DEV, "2001:db8::1/64"));
	kaddr_off(&kdev[DEV], &p);
	kaddr_off(&kdev[DEV], &q);
	zvown_role(SVI, run_now, VOWN_BACKUP, "");
	result("nor is one that is gone already", rest() && closed(DEV, "10.0.0.1/24"));
}

static bool now_serves(void)
{
	return serves(DEV, "10.0.0.1/24");
}

static bool now_closed(void)
{
	return closed(DEV, "10.0.0.1/24");
}

static bool moved_is_filed(void)
{
	return strstr(file_now(SVI), " 5 2\n");
}

static bool moved_and_serves(void)
{
	return kdev[DEV].carrier && has(DEV, "10.0.0.1/24") && entries[2].in[1] &&
	       !entries[1].in[1] && !filter_in(SVI, 1);
}

static bool shown_refused(const char *what)
{
	struct json_object *json = json_object_new_object();
	bool is;

	zvown_show(NULL, json);
	is = strstr(json_object_to_json_string_ext(json, JSON_C_TO_STRING_PLAIN), what);
	json_object_free(json);
	return is;
}

static void refusals(void)
{
	unsigned int asked;

	zebra_again(true);
	macvlan_new(DEV, SVI, mac_a, true);
	zvown_start();
	gateway();
	(void)rest();
	refuse_errno = ENOMEM;
	refuse[R_ADDR] = 2;
	(void)master();
	result("an address that is refused: closed, and it is shown",
	       closed(DEV, "2001:db8::1/64") && !n_open &&
		       shown_refused("\"refused\":\"addresses\""));
	result("and asked for again after a while", rest_until(now_serves, 3000) && n_open == 1);
	result("then nothing is refused", !shown_refused("refused"));
	refuse[R_FILTER] = 1;
	refuse_errno = ENOMEM;
	asked = n_filter;
	zvown_role(SVI, run_now, VOWN_BACKUP, "");
	result("a filter that is refused is asked for again a while later, and nothing goes",
	       rest() && held(DEV) && n_filter == asked + 1 && rest_until(now_closed, 3000));
	zvown_role(SVI, run_now, VOWN_MASTER, "");
	(void)rest();
	/* whoever made it: the kernel says EINVAL, and what stands there is zebra's to replace */
	filter_put(SVI, ZEBRA_TC_SVC_HANDLE_MIN | 0x101, &mac_b);
	filter_find(SVI, ZEBRA_TC_SVC_HANDLE_MIN | 0x101)->foreign = true;
	zvown_role(SVI, run_now, VOWN_BACKUP, "");
	result("a filter with other keys in its place goes first",
	       rest() && closed(DEV, "10.0.0.1/24") && !filter_in(SVI, 2));
	zvown_role(SVI, run_now, VOWN_MASTER, "");
	(void)rest();
	refuse[R_LOOK] = 1;
	zvown_role(SVI, run_now, VOWN_BACKUP, "");
	(void)rest();
	result("a hold that can not be read is no hold",
	       shown_refused("\"refused\":\"hold\"") && rest_until(now_closed, 3000));
}

static void other_mac(void)
{
	(void)begin();
	kdev[DEV].mac = mac_b;
	tell_link(DEV);
	result("another MAC on the device: its run ends, and what the old MAC had goes",
	       rest() && n_held + n_shut == 1 && !has(DEV, "10.0.0.1/24") && nothing_left(SVI, 1));
	configure(SVI, 1, &mac_b, "2001:db8::1/64", NULL);
	result("the gateway of that MAC serves on it",
	       rest() && master() && serves(DEV, "2001:db8::1/64"));
}

static void start_again(void)
{
	(void)begin();
	zebra_again(false);
	result("a zebra that goes leaves the device as it is", serves(DEV, "10.0.0.1/24"));
	zvown_start();
	result("the next one closes it before it has a configuration",
	       rest() && closed(DEV, "10.0.0.1/24") && !file_was_late);
	gateway();
	result("and goes on", master() && serves(DEV, "10.0.0.1/24"));
	zebra_again(false);
	zvown_start();
	configure(0, 0, NULL, NULL, NULL);
	zvown_session();
	result("the gateway was removed meanwhile: nothing is left",
	       rest() && !has(DEV, "10.0.0.1/24") && !kdev[DEV].reasons && nothing_left(SVI, 1) &&
		       no_file(SVI) && !zvown_count());

	(void)begin();
	zebra_again(false);
	macvlan_gone(DEV);
	/* its ifindex is another device's by now */
	kdev[DEV] = (struct kdev){
		.there = true, .up = true, .carrier = true, .down = false, .ifp = kdev[DEV].ifp
	};
	((struct zebra_if *)kdev[DEV].ifp->info)->zif_type = ZEBRA_IF_OTHER;
	tell_link(DEV);
	zvown_start();
	configure(0, 0, NULL, NULL, NULL);
	zvown_session();
	result("another device has the ifindex: it is asked nothing",
	       rest() && !n_foreign && !n_hold[DEV] && nothing_left(SVI, 1) && no_file(SVI));
	((struct zebra_if *)kdev[DEV].ifp->info)->zif_type = ZEBRA_IF_MACVLAN;
	macvlan_gone(DEV);
}

/* The run directory takes nothing: something else has the name of the files' directory */
static void directory_full(bool full)
{
	char dir[MAXPATHLEN], away[MAXPATHLEN + 8];
	int fd;

	snprintfrr(dir, sizeof(dir), "%s/zebra-virtual-routers", frr_runstatedir);
	snprintfrr(away, sizeof(away), "%s.away", dir);
	(void)mkdir(dir, 0750);
	files_dir = full ? "zebra-virtual-routers.away" : "zebra-virtual-routers";
	if (full) {
		assert(!rename(dir, away));
		fd = open(dir, O_WRONLY | O_CREAT | O_EXCL, 0640);
		assert(fd >= 0);
		close(fd);
	} else
		assert(!unlink(dir) && !rename(away, dir));
}

static void no_file_can_be_written(void)
{
	zebra_again(true);
	macvlan_new(DEV, SVI, mac_a, true);
	zvown_start();
	directory_full(true);
	gateway();
	(void)master();
	result("what can not be written down is not put in: held, without an address or an entry",
	       held(DEV) && !has(DEV, "10.0.0.1/24") && !has(DEV, "2001:db8::1/64") &&
		       !entries[1].in[1] && !filter_in(SVI, 1) && !n_open);
	result("and it is shown why", shown_refused("can not be written down"));
	directory_full(false);
	result("the gateway serves once it can be",
	       rest_until(now_serves, 12000) && n_open == 1 && !shown_refused("refused"));

	(void)begin();
	directory_full(true);
	zvown_role(SVI, run_now, VOWN_BACKUP, "");
	result("what takes away and holds waits for no file", rest() && closed(DEV, "10.0.0.1/24"));
	zvown_role(SVI, run_now, VOWN_MASTER, "");
	result("nor does what the file has already", rest() && serves(DEV, "10.0.0.1/24"));
	configure(SVI, 1, &mac_a, "10.0.0.7/24", NULL);
	(void)master();
	result("another address is not in it: closed",
	       held(DEV) && !has(DEV, "10.0.0.7/24") && !has(DEV, "10.0.0.1/24"));
	directory_full(false);
	zebra_again(false);
	zvown_start();
	configure(0, 0, NULL, NULL, NULL);
	zvown_session();
	result("and the next zebra finds all that is there",
	       rest() && !has(DEV, "10.0.0.7/24") && !has(DEV, "10.0.0.1/24") &&
		       !kdev[DEV].reasons && nothing_left(SVI, 1) && no_file(SVI));

	(void)begin();
	directory_full(true);
	configure(SVI, 2, &mac_a, "10.0.0.1/24", "2001:db8::1/64");
	result("nor is the entry put into another VLAN", rest() && !entries[2].in[1] && held(DEV));
	directory_full(false);
	(void)rest_until(moved_is_filed, 12000);
	zvown_role(SVI, run_now, VOWN_BACKUP, "");
	(void)rest();
	zvown_role(SVI, run_now, VOWN_MASTER, "");
	result("which it is as soon as it can be", rest_until(moved_and_serves, 12000));
}

/* The next zebra has the gateway, and does not know on which parent it is */
static void parent_unknown(void)
{
	const struct zvown_want unplaced = {
		.name = "gw",
		.want = { .vrid = 1, .n = 2, .leg = { { .mac = mac_a }, { .mac = mac_b } } },
	};
	struct zvown_want *wants = NULL;

	(void)begin();
	macvlan_new(OTHER, SVI, mac_b, true);
	zebra_again(false);
	zvown_start();
	*darr_append(wants) = unplaced;
	zvown_unplaced(wants);
	zvown_configured();
	zvown_session();
	result("what a gateway without a parent has had stays closed",
	       rest() && closed(DEV, "10.0.0.1/24") && !n_run && !kdev[OTHER].reasons);
	gateway();
	result("and serves once the parent is known", master() && serves(DEV, "10.0.0.1/24"));
	zebra_again(false);
	zvown_start();
	zvown_unplaced(wants);
	zvown_configured();
	(void)rest();
	zvown_unplaced(NULL);
	zvown_configured();
	zvown_session();
	result("without the gateway it is let go of",
	       rest() && !kdev[DEV].reasons && nothing_left(SVI, 1) && no_file(SVI));
	macvlan_gone(OTHER);
	darr_free(wants);
}

/* The ifindex of a gateway's device is another macvlan's of the same parent */
static void ifindex_again(void)
{
	struct prefix p = addr("10.0.0.1/24"), q = addr("192.0.2.9/24");
	struct interface *was;

	(void)begin();
	zebra_again(false);
	kdev[DEV].mac = mac_b;
	tell_link(DEV);
	n_hold[DEV] = 0;
	zvown_start();
	configure(0, 0, NULL, NULL, NULL);
	zvown_session();
	result("it got another MAC while no zebra was there: zebra's address goes",
	       rest() && n_hold[DEV] && !has(DEV, "10.0.0.1/24") && !kdev[DEV].reasons &&
		       nothing_left(SVI, 1) && no_file(SVI));

	(void)begin();
	zebra_again(false);
	macvlan_gone(DEV);
	was = kdev[DEV].ifp;
	kdev[DEV].ifp = NULL;
	next_name = "other";
	macvlan_new(DEV, SVI, mac_b, true);
	kaddr_put(&kdev[DEV], &p);
	tell_addr(DEV, &p, true);
	kdev[DEV].reasons = BIT;
	kdev[DEV].down = true;
	kdev[DEV].carrier = false;
	tell_link(DEV);
	n_hold[DEV] = n_addr = 0;
	zvown_start();
	configure(0, 0, NULL, NULL, NULL);
	zvown_session();
	result("another macvlan has the ifindex since: nothing is asked of it",
	       rest() && !n_hold[DEV] && !n_addr && has(DEV, "10.0.0.1/24") && kdev[DEV].reasons &&
		       nothing_left(SVI, 1) && no_file(SVI));
	macvlan_gone(DEV);
	kdev[DEV].ifp = was;
	next_name = NULL;

	(void)begin();
	macvlan_gone(DEV);
	(void)rest();
	macvlan_new(DEV, SVI, mac_b, true);
	kaddr_put(&kdev[DEV], &p);
	n_hold[DEV] = n_addr = 0;
	tell_addr(DEV, &p, true);
	result("the same while zebra runs",
	       rest() && !n_hold[DEV] && !n_addr && has(DEV, "10.0.0.1/24"));

	/* the requests for the first one are on their way when it goes */
	(void)begin();
	zvown_role(SVI, run_now, VOWN_BACKUP, "");
	(void)rest();
	zvown_role(SVI, run_now, VOWN_MASTER, "");
	events();
	macvlan_gone(DEV);
	macvlan_new(DEV, SVI, mac_b, true);
	kaddr_put(&kdev[DEV], &q);
	tell_addr(DEV, &q, true);
	result("what was on its way to the first one is taken back from the second",
	       rest() && !has(DEV, "10.0.0.1/24") && has(DEV, "192.0.2.9/24") &&
		       !kdev[DEV].reasons && kdev[DEV].carrier);
	macvlan_gone(DEV);
}

/* one: both elections are of one gateway */
static void two_configured(const char *a, const char *b, bool one)
{
	struct zvown_want *wants = NULL;

	for (unsigned int i = 0; i < 2; i++) {
		struct zvown_want *w = darr_appendz(wants);

		strlcpy(w->name, i ? "second" : "first", sizeof(w->name));
		strlcpy(w->set, one ? "gw" : w->name, sizeof(w->set));
		w->want.able = true;
		w->want.vrid = i + 1;
		w->want.ipv6 = i;
		w->want.n = 1;
		w->want.leg[0].mac = i ? mac_b : mac_a;
		*darr_append(w->addrs[0]) = addr(i ? b : a);
	}
	zvown_configure(SVI, BRIDGE, 1, wants);
	zvown_configured();
	for (unsigned int i = 0; i < 2; i++)
		darr_free(wants[i].addrs[0]);
	darr_free(wants);
}

static void whose_address(void)
{
	struct prefix p = addr("10.0.0.2/24");

	zebra_again(true);
	macvlan_new(DEV, SVI, mac_a, true);
	macvlan_new(OTHER, SVI, mac_b, true);
	zvown_start();
	two_configured("10.0.0.1/24", "10.0.0.2/24", false);
	(void)rest();
	kaddr_put(&kdev[DEV], &p);
	tell_addr(DEV, &p, true);
	(void)rest();
	two_configured("10.0.0.3/24", "10.0.0.2/24", false);
	result("the address of one gateway on the other one's device is the operator's",
	       rest() && held(DEV) && has(DEV, "10.0.0.2/24") && !zvown_has_addr(DEV, &p) &&
		       zvown_has_addr(OTHER, &p));
	two_configured("10.0.0.3/24", "10.0.0.2/24", true);
	result("one gateway has each address on one of its devices",
	       rest() && held(DEV) && !has(DEV, "10.0.0.2/24"));
}

static void last_number(void)
{
	struct zvown_want what = {
		.name = "gw",
		.want = { .vrid = 1, .n = 1, .leg[0] = { .mac = mac_a, .ifindex = DEV } },
	};

	(void)begin();
	zebra_again(false);
	zvown_start();
	*darr_append(what.addrs[0]) = addr("10.0.0.1/24");
	zvown_runs(SVI, UINT32_MAX, VOWN_BACKUP, &what);
	darr_free(what.addrs[0]);
	gateway();
	zvown_session();
	result("behind the last number no run begins: none is given twice",
	       rest() && !n_run && held(DEV));
}

static void other_reason(void)
{
	if_netlink_set_frr_protodown_r_bit(3);
	(void)begin();
	zvown_role(SVI, run_now, VOWN_BACKUP, "");
	(void)rest();
	result("the hold has the bit that is configured", kdev[DEV].reasons == 1u << 3);
	zebra_again(false);
	if_netlink_unset_frr_protodown_r_bit();
	kdev[DEV].down = false;
	kdev[DEV].carrier = true;
	kdev[DEV].reasons = 0;
	tell_link(DEV);
	zvown_start();
	result("before the configuration it is the bit of the zebra before",
	       rest() && kdev[DEV].reasons == 1u << 3);
	gateway();
	result("a bit that is configured no longer does not stay",
	       master() && serves(DEV, "10.0.0.1/24") && !kdev[DEV].reasons);
}

static void other_place(void)
{
	(void)begin();
	configure(SVI, 2, &mac_a, "10.0.0.1/24", "2001:db8::1/64");
	result("the bridge domain has another VLAN: the entry is there, and no longer here",
	       rest() && entries[2].in[1] && !entries[1].in[1]);
	configure(SVI, 1, &mac_a, "10.0.0.1/24", "2001:db8::1/64");
	configure(SVI, 2, &mac_a, "10.0.0.1/24", "2001:db8::1/64");
	configure(SVI, 1, &mac_a, "10.0.0.1/24", "2001:db8::1/64");
	result("there and back before the bridge has answered",
	       rest() && serves(DEV, "10.0.0.1/24") && !entries[2].in[1]);
	zebra_again(false);
	zvown_start();
	configure(SVI, 2, &mac_a, "10.0.0.1/24", "2001:db8::1/64");
	result("another VLAN since zebra was away: the entry of before goes",
	       master() && entries[2].in[1] && !entries[1].in[1]);
	configure(SVI, 1, &mac_a, "10.0.0.1/24", "2001:db8::1/64");
	(void)rest();
	/* the parent is made anew, with another ifindex */
	macvlan_gone(DEV);
	kdev[SVI].there = false;
	tell_link(SVI);
	darr_free(filters_of[SVI]);
	kdev[NEXT_SVI].there = true;
	if (!kdev[NEXT_SVI].ifp)
		if_new(NEXT_SVI, ZEBRA_IF_VLAN);
	tell_link(NEXT_SVI);
	macvlan_new(DEV, NEXT_SVI, mac_a, true);
	run_parent = NEXT_SVI;
	/* the old one's run goes on for a while */
	vrrpd_hangs = true;
	configure(NEXT_SVI, 1, &mac_a, "10.0.0.1/24", "2001:db8::1/64");
	result("another parent, the same bridge, VLAN and MAC: the entry is the new one's",
	       master() && serves(DEV, "10.0.0.1/24") && zvown_count() == 2);
	vrrpd_hangs = false;
	result("and stays its own when the old one goes",
	       rest() && serves(DEV, "10.0.0.1/24") && no_file(SVI) && zvown_count() == 1);
	kdev[SVI].there = true;
	tell_link(SVI);
}

static bool ended, ended_closed;

static void zebra_ended(bool closed_all)
{
	ended = true;
	ended_closed = closed_all;
}

static bool has_ended(void)
{
	return ended;
}

static void zebra_ends_now(void)
{
	(void)begin();
	ended = false;
	zvown_ends(zebra_ended);
	result("zebra waits for the hold and the goodbye", !ended);
	result("and ends behind them", rest() && ended && ended_closed && n_held == 1 &&
					       closed(DEV, "10.0.0.1/24") &&
					       strstr(file_now(SVI), "device 2 "));
	(void)begin();
	ended = false;
	vrrpd_hangs = true;
	zvown_ends(zebra_ended);
	result("a vrrpd that hangs is not waited for without an end",
	       rest_until(has_ended, 6000) && ended_closed && closed(DEV, "10.0.0.1/24"));
	zebra_again(true);
	zvown_start();
	ended = false;
	zvown_ends(zebra_ended);
	result("without a virtual router zebra ends at once", rest() && ended && ended_closed);
}

static void vrrpd_goes(void)
{
	(void)begin();
	zvown_session_lost();
	result("vrrpd goes: closed", rest() && closed(DEV, "10.0.0.1/24"));
	zvown_role(SVI, run_now, VOWN_MASTER, "");
	result("a word of a run that is over opens nothing", rest() && closed(DEV, "10.0.0.1/24"));
	result("the next vrrpd has a new run", master() && serves(DEV, "10.0.0.1/24"));
}

static bool a_while_later(void)
{
	zvown_renewed(SVI, run_now);
	return false;
}

/* What vrrpd says beside its role */
static void vrrpd_speaks(void)
{
	static const struct ethaddr mac_own = { { 2, 0, 0, 0, 1, 1 } };
	struct zvown_want what = {
		.name = "gw",
		.want = { .vrid = 1, .n = 1, .leg[0] = { .mac = mac_a, .ifindex = DEV } },
	};
	const char *text;

	(void)begin();
	(void)rest_until(a_while_later, 1500);
	result("a master that renews its word goes on", rest() && serves(DEV, "10.0.0.1/24"));
	result("one that hangs is closed before another node takes over",
	       rest_until(now_closed, 1300) && n_held + n_shut > 0);

	/* no file names the device, the address is still on it. Nor the place of the entry */
	(void)begin();
	zebra_again(false);
	(void)zvown_file_write(SVI, NULL);
	zvown_start();
	*darr_append(what.addrs[0]) = addr("10.0.0.1/24");
	*darr_append(what.addrs[0]) = addr("2001:db8::1/64");
	run_now = 7;
	n_held = 0;
	zvown_runs(SVI, run_now, VOWN_MASTER, &what);
	darr_free(what.addrs[0]);
	result("a word waits for vrrpd's session", rest() && held(DEV) && !n_held);
	zvown_session();
	result("a run of the zebra before without a file: closed, goodbye",
	       rest() && held(DEV) && !has(DEV, "10.0.0.1/24") && filter_in(SVI, 1) && n_held == 1);
	gateway();
	result("and the gateway has a new run",
	       master() && run_now > 7 && serves(DEV, "10.0.0.1/24"));

	/* the last octets of a MAC of the operator's are not its filter's handle */
	zebra_again(true);
	macvlan_new(DEV, SVI, mac_own, true);
	zvown_start();
	zvown_session();
	configure(SVI, 1, &mac_own, "10.0.0.1/24", NULL);
	(void)rest();
	text = file_now(SVI);
	result("the filter of a MAC of the operator's has a handle that is written down",
	       text && strstr(text, "filter 02:00:00:00:01:01 1593835521"));
	result("and the gateway serves", master() && serves(DEV, "10.0.0.1/24"));
}

/* ---- the devices that zebra makes ---- */

#define VRF_RED 14
static const char group_a[] = "/dev1/1/ipv4", group_b[] = "/dev1/2/ipv6";
static const char v4[] = "198.51.100.1/24", v6[] = "fe80::1/64";

static struct zvown_want *group_add(struct zvown_want **wants, const char *name, uint8_t number,
				    const struct ethaddr *mac, const char *a)
{
	struct zvown_want *w = darr_appendz(*wants);

	strlcpy(w->name, name, sizeof(w->name));
	w->group = number;
	w->want.able = w->want.make = true;
	w->want.vrid = number;
	w->want.ipv6 = !!strstr(name, "ipv6");
	w->want.n = 1;
	w->want.leg[0].mac = *mac;
	*darr_append(w->addrs[0]) = addr(a);
	w->priority = 100;
	return w;
}

/* All that is on the parent, which is an ordinary interface: no bridge has an entry */
static void groups_are(struct zvown_want *wants)
{
	zvown_configure(SVI, 0, 0, wants);
	zvown_configured();
	for (unsigned int i = 0; i < darr_len(wants); i++)
		for (unsigned int l = 0; l < VOWN_LEGS; l++)
			darr_free(wants[i].addrs[l]);
	darr_free(wants);
}

static void group_is(vrf_id_t vrf)
{
	struct zvown_want *wants = NULL;

	group_add(&wants, group_a, 1, &mac_a, v4)->want.vrf = vrf;
	groups_are(wants);
}

static bool group_role(const char *name, enum vown_role role)
{
	const struct vown_elect *e;

	(void)rest();
	e = zvown_elect(SVI, name);
	if (!e || !e->run)
		return false;
	zvown_role(SVI, e->run, role, "");
	return rest();
}

static bool group_master(const char *name)
{
	return group_role(name, VOWN_BACKUP) && group_role(name, VOWN_MASTER);
}

/* The device that zebra made with the MAC, 0: none, or more */
static ifindex_t made_with(const struct ethaddr *mac)
{
	ifindex_t found = 0;

	for (unsigned int i = MADE; i < DEVS; i++)
		if (kdev[i].there && !memcmp(&kdev[i].mac, mac, ETH_ALEN)) {
			if (found)
				return 0;
			found = i;
		}
	return found;
}

static bool made_closed(const struct ethaddr *mac)
{
	ifindex_t i = made_with(mac);

	return i && kdev[i].up && held(i) && !kdev[i].addrs[0].used &&
	       filter_in(SVI, mac->octet[5]);
}

static bool made_serves(const struct ethaddr *mac, const char *a)
{
	ifindex_t i = made_with(mac);

	return i && kdev[i].up && kdev[i].carrier && !kdev[i].reasons && has(i, a) &&
	       !filter_in(SVI, mac->octet[5]);
}

static bool none_made(void)
{
	for (unsigned int i = MADE; i < DEVS; i++)
		if (kdev[i].there)
			return false;
	return true;
}

static void groups_begin(void)
{
	zebra_again(true);
	n_made = n_deleted = n_up = n_link = n_entry = 0;
	for (unsigned int i = 0; i < DEVS; i++)
		kdev[i].arp_ignore = kdev[i].rp_filter = 0;
	zvown_start();
	zvown_session();
}

static bool shows_refusal(const struct ethaddr *mac, const char *text)
{
	char why[256] = "";

	return zvown_trouble(SVI, mac, why, sizeof(why)) && strstr(why, text);
}

static void a_group(void)
{
	ifindex_t dev, before;

	groups_begin();
	group_is(VRF_DEFAULT);
	result("zebra makes the device of a group, and holds it before it is up",
	       rest() && made_closed(&mac_a) && n_made == 1 && n_up == 1 && n_run == 1 &&
		       !up_was_open);
	dev = made_with(&mac_a);
	result("a master on an ordinary interface serves without an entry of a bridge",
	       group_master(group_a) && made_serves(&mac_a, v4) && n_open == 1 && !n_entry);
	result("its device answers for its own addresses alone, the interface is left",
	       kdev[dev].arp_ignore == 1 && !kdev[SVI].arp_ignore);
	group_is(VRF_RED);
	result("the interface is in another VRF: the device is made anew there",
	       rest() && n_deleted == 1 && n_made == 2 && made_closed(&mac_a) &&
		       kdev[made_with(&mac_a)].vrf == VRF_RED && n_held == 1);
	result("and serves", group_master(group_a) && made_serves(&mac_a, v4));
	groups_are(NULL);
	result("a group goes with its device, and nothing is left",
	       rest() && none_made() && !filter_in(SVI, 1) && no_file(SVI) && !zvown_count());

	/* what the operator has set counts */
	groups_begin();
	kdev[0].arp_ignore = 2;
	group_is(VRF_DEFAULT);
	(void)rest();
	dev = made_with(&mac_a);
	kdev[dev].rp_filter = 1;
	result("a setting for all is enough for ARP",
	       group_master(group_a) && !kdev[dev].arp_ignore && !kdev[SVI].arp_ignore);
	result("a strict reverse path filter is made loose on the device",
	       kdev[dev].rp_filter == 2 && !kdev[SVI].rp_filter);
	kdev[0].arp_ignore = 0;

	/* by hand */
	groups_begin();
	group_is(VRF_DEFAULT);
	(void)group_master(group_a);
	dev = made_with(&mac_a);
	kdev[dev].up = kdev[dev].carrier = false;
	tell_link(dev);
	result("a device that somebody sets down is set up again",
	       rest() && made_serves(&mac_a, v4) && made_with(&mac_a) == dev);
	(void)group_role(group_a, VOWN_BACKUP);
	kdev[dev].up = false;
	tell_link(dev);
	result("also one that is held", rest() && made_closed(&mac_a) && !up_was_open);
	(void)group_role(group_a, VOWN_MASTER);
	macvlan_gone(dev);
	result("one that somebody deletes is made anew",
	       rest() && made_closed(&mac_a) && group_master(group_a) && made_serves(&mac_a, v4));
	before = n_made;
	dev = made_with(&mac_a);
	kdev[dev].mac = mac_b;
	tell_link(dev);
	result("one that gets another MAC goes, and another one is made",
	       rest() && !made_with(&mac_b) && made_closed(&mac_a) &&
		       n_made == (unsigned int)before + 1);
	(void)group_master(group_a);
	dev = made_with(&mac_a);
	kdev[dev].vrf = VRF_RED;
	tell_link(dev);
	result("one that is put into another VRF as well",
	       rest() && made_closed(&mac_a) && kdev[made_with(&mac_a)].vrf == VRF_DEFAULT &&
		       group_master(group_a) && made_serves(&mac_a, v4));
	groups_are(NULL);
	result("and nothing is left of all of them", rest() && none_made() && no_file(SVI));
}

static bool group_closed(void)
{
	return made_closed(&mac_a);
}

static bool group_serves(void)
{
	return made_serves(&mac_a, v4);
}

static void a_group_refused(void)
{
	struct ethaddr mac = mac_a;

	groups_begin();
	refuse[R_LINK] = 1;
	refuse_errno = ENFILE;
	group_is(VRF_DEFAULT);
	(void)goes_on(20);
	result("a device that can not be made is told of",
	       !n_made && shows_refusal(&mac_a, "the device") && !n_run);
	result("and tried again", rest_until(group_closed, 3000) && !shows_refusal(&mac_a, ""));
	(void)group_role(group_a, VOWN_BACKUP);
	sysctls_refused = true;
	(void)group_role(group_a, VOWN_MASTER);
	result("a setting that is refused keeps the device closed, and is told of",
	       held(made_with(&mac)) && !n_open &&
		       shows_refusal(&mac_a,
				     "to take off protodown for 00:00:5e:00:01:01 (Read-only"));
	sysctls_refused = false;
	result("until it is taken", rest_until(group_serves, 3000));
	refuse[R_LINK] = 1;
	refuse_errno = EPERM;
	groups_are(NULL);
	result("a refused deletion is tried again",
	       rest_until(none_made, 3000) && no_file(SVI) && nothing_left(SVI, 1));

	/* zebra ends in between */
	groups_begin();
	group_is(VRF_DEFAULT);
	(void)group_master(group_a);
	groups_are(NULL);
	ended = false;
	zvown_ends(zebra_ended);
	result("a group goes and zebra ends: it waits until the device is deleted",
	       rest_until(has_ended, 5000) && ended_closed && none_made() && no_file(SVI));
	groups_begin();
	group_is(VRF_DEFAULT);
	(void)group_master(group_a);
	refuse[R_LINK] = 1000;
	refuse_errno = EBUSY;
	groups_are(NULL);
	(void)rest();
	ended = false;
	zvown_ends(zebra_ended);
	result("and says so when the kernel refuses that",
	       rest_until(has_ended, 5000) && !ended_closed && made_with(&mac_a));
	/* its refusals go with it */
	zebra_again(false);
	zvown_start();
	zvown_session();
	groups_are(NULL);
	result("the next zebra deletes it", rest() && none_made() && no_file(SVI));

	/* and the next one ends as well, before a vrrpd came */
	for (unsigned int i = 0; i < 2; i++) {
		groups_begin();
		group_is(VRF_DEFAULT);
		(void)group_master(group_a);
		zebra_again(false);
		zvown_start();
		refuse[R_LINK] = i ? 1000 : 0;
		refuse_errno = EBUSY;
		groups_are(NULL);
		(void)rest();
		ended = false;
		zvown_ends(zebra_ended);
		result(i ? "or says that it could not, and does not wait for ever"
			 : "a zebra that ends before a vrrpd came deletes it, too",
		       rest_until(has_ended, 5000) && ended_closed == !i && none_made() == !i);
	}
	groups_begin();
}

/* Somebody makes one with that name. read: zebra has the message */
static void somebodys(ifindex_t ifindex, const char *name, const struct ethaddr *mac, bool up,
		      bool read)
{
	kdev[ifindex] =
		(struct kdev){ .there = true, .parent = SVI, .mac = *mac, .up = up, .carrier = up };
	macvlan_named(ifindex, name, read);
}

/* zebra is another one, and the kernel has done what the one before asked for */
static void zebra_goes(void)
{
	while (darr_len(queue))
		kernel_does();
	darr_free(said);
	zebra_again(false);
}

/* The next one reads what is there */
static void zebra_comes(bool file)
{
	for (unsigned int i = 0; i < DEVS; i++) {
		struct interface *ifp = kdev[i].there ? kdev[i].ifp : NULL;
		struct connected *c;

		/* the one before may not have read that it went */
		if (!kdev[i].there)
			tell_link(i);
		if (!ifp || !kdev[i].parent)
			continue;
		tell_link(i);
		while ((c = if_connected_first(ifp->connected))) {
			if_connected_del(ifp->connected, c);
			connected_free(&c);
		}
		for (unsigned int a = 0; a < array_size(kdev[i].addrs); a++)
			if (kdev[i].addrs[a].used)
				tell_addr(i, &kdev[i].addrs[a].p, true);
	}
	if (!file)
		(void)zvown_file_write(SVI, NULL);
	zvown_start();
	zvown_session();
}

static void zebra_is_killed(bool file)
{
	zebra_goes();
	zebra_comes(file);
}

static void ipv6_group_is(void)
{
	struct zvown_want *wants = NULL;

	group_add(&wants, group_b, 2, &mac_b, v6);
	groups_are(wants);
}

/* The kernel answers an ARP request on each device that it reaches, for any address it has */
static void quiet_for_arp(void)
{
	groups_begin();
	ipv6_group_is();
	result("a device without an IPv4 address answers for none either",
	       group_master(group_b) && kdev[made_with(&mac_b)].arp_ignore == 1 &&
		       !kdev[SVI].arp_ignore);
	groups_are(NULL);
	(void)rest();
}

static bool link_is_asked(void)
{
	for (unsigned int i = 0; i < darr_len(queue); i++)
		if (queue[i].kind == R_LINK)
			return true;
	return false;
}

static void a_group_restarts(void)
{
	ifindex_t dev;

	groups_begin();
	group_is(VRF_DEFAULT);
	(void)group_master(group_a);
	dev = made_with(&mac_a);
	zebra_is_killed(true);
	result("a new zebra closes the device that the one before has made",
	       rest() && made_closed(&mac_a));
	group_is(VRF_DEFAULT);
	result("and goes on with it",
	       group_master(group_a) && made_serves(&mac_a, v4) && made_with(&mac_a) == dev);
	zebra_is_killed(true);
	groups_are(NULL);
	result("or deletes it, when no group has it any more",
	       rest() && none_made() && no_file(SVI));

	/* killed when the request was out: the file has no ifindex */
	groups_begin();
	group_is(VRF_DEFAULT);
	for (unsigned int i = 0; i < 200 && !link_is_asked(); i++)
		(void)goes_on(1);
	zebra_is_killed(true);
	result("a device that was made for a zebra that is gone is held",
	       made_with(&mac_a) && rest() && made_closed(&mac_a));
	groups_are(NULL);
	result("and deleted without a group", rest() && none_made() && no_file(SVI));

	/* the same behind a VRF: the file has the ifindex of the one that went */
	groups_begin();
	group_is(VRF_DEFAULT);
	(void)group_master(group_a);
	dev = made_with(&mac_a);
	group_is(VRF_RED);
	for (unsigned int i = 0; i < 200 && n_made < 2; i++)
		(void)goes_on(1);
	zebra_is_killed(true);
	groups_are(NULL);
	result("one that was made in the place of another one, too",
	       rest() && n_made == 2 && none_made() && no_file(SVI));

	groups_begin();
	group_is(VRF_DEFAULT);
	(void)group_master(group_a);
	dev = made_with(&mac_a);
	zebra_is_killed(false);
	group_is(VRF_DEFAULT);
	result("without a file a device is the operator's, and the group uses it",
	       rest() && made_closed(&mac_a) && n_made == 1 && group_master(group_a) &&
		       made_serves(&mac_a, v4));
	groups_are(NULL);
	result("and leaves it there without a hold and an address",
	       rest() && !n_deleted && kdev[dev].there && !kdev[dev].reasons && !has(dev, v4) &&
		       no_file(SVI));

	/* a MAC that nobody wants */
	groups_begin();
	somebodys(DEV, "frr-v7", &mac_b, true, true);
	group_is(VRF_DEFAULT);
	(void)rest();
	groups_are(NULL);
	result("the name alone makes no device zebra's", rest() && kdev[DEV].there && none_made());
}

static const char *name_of(ifindex_t ifindex)
{
	return ifindex && kdev[ifindex].ifp ? kdev[ifindex].ifp->name : "";
}

/* What zebra makes has a name of its own, and only that one on that parent is zebra's */
static void by_its_name(void)
{
	char name[IFNAMSIZ];
	ifindex_t dev;

	groups_begin();
	group_is(VRF_DEFAULT);
	(void)group_master(group_a);
	dev = made_with(&mac_a);
	strlcpy(name, name_of(dev), sizeof(name));
	macvlan_gone(dev);
	(void)rest();
	result("the next device has another name than the one before",
	       made_closed(&mac_a) && !strmatch(name, name_of(made_with(&mac_a))));

	groups_begin();
	somebodys(DEV, "frr-v1", &mac_b, true, true);
	group_is(VRF_DEFAULT);
	result("a name that another device is known to have is not asked for",
	       rest() && made_closed(&mac_a) && n_link == 1);
	groups_begin();
	somebodys(DEV, "frr-v1", &mac_b, true, false);
	group_is(VRF_DEFAULT);
	result("where one has got the name by then, another name is asked for",
	       rest_until(group_closed, 3000) && n_made == 1 && n_link == 2);
	macvlan_named(DEV, "frr-v1", true);
	groups_are(NULL);
	result("and that one is let be",
	       rest() && none_made() && kdev[DEV].there && !kdev[DEV].reasons && !foreign_deleted);

	groups_begin();
	group_is(VRF_DEFAULT);
	(void)group_master(group_a);
	dev = made_with(&mac_a);
	macvlan_named(dev, "frr-v77", true);
	(void)rest();
	groups_are(NULL);
	result("one with another number in its name is the operator's",
	       rest() && kdev[dev].there && !n_deleted && !kdev[dev].reasons && no_file(SVI));

	/* the device of the file is gone, and somebody has made another one */
	for (unsigned int i = 0; i < 4; i++) {
		static const char *const names[] = {
			"while no zebra runs somebody makes one with the MAC: it is let be",
			"one with the MAC and a name like zebra's, too",
			"and one with the MAC and the very name, for it is another device",
			"and one with the MAC of another group and the very name",
		};

		groups_begin();
		group_is(VRF_DEFAULT);
		(void)group_master(group_a);
		dev = made_with(&mac_a);
		strlcpy(name, name_of(dev), sizeof(name));
		zebra_goes();
		macvlan_gone(dev);
		somebodys(DEV,
			  i == 0   ? "mine8"
			  : i == 1 ? "frr-v8"
				   : name,
			  i == 3 ? &mac_b : &mac_a, true, false);
		zebra_comes(true);
		(void)rest();
		groups_are(NULL);
		result(names[i], rest() && kdev[DEV].there && !n_hold[DEV] && !n_deleted &&
					 !filter_in(SVI, 1) && no_file(SVI));
	}
}

/* ---- zebra is killed at each point, and somebody has done something before ---- */

enum hand {
	HAND_NOTHING,
	HAND_NAME,    /* one gets the name that zebra comes to, zebra has not read of it */
	HAND_MAC,     /* one with the MAC comes up */
	HAND_RENAMES, /* zebra's gets another name */
	HAND_NUMBER,  /* and one like those of zebra */
	HAND_DELETES,
	HAND_REPLACES, /* zebra's goes, and one with its name comes */
	HAND_CHANGES,  /* zebra's gets another MAC */
	HAND_PASSES,   /* one with the MAC comes up and goes */
	HAND_FULL,     /* the file can not be written */
	HANDS,
};

static void hand_does(enum hand hand)
{
	const ifindex_t dev = made_with(&mac_a);
	char name[IFNAMSIZ];

	switch (hand) {
	case HAND_NOTHING:
	case HANDS:
		break;
	case HAND_NAME:
		if (!kernel_name("frr-v1"))
			somebodys(DEV, "frr-v1", &mac_b, true, false);
		break;
	case HAND_MAC:
	case HAND_PASSES:
		somebodys(DEV, "mine9", &mac_a, !dev || !kdev[dev].up, true);
		break;
	case HAND_RENAMES:
	case HAND_NUMBER:
		if (dev)
			macvlan_named(dev, hand == HAND_NUMBER ? "frr-v5" : "mine9", true);
		break;
	case HAND_DELETES:
	case HAND_REPLACES:
		if (!dev)
			break;
		strlcpy(name, name_of(dev), sizeof(name));
		/* that it was made the kernel has told before */
		if (kdev[dev].ifp->ifindex != dev)
			tell_link(dev);
		macvlan_gone(dev);
		if (hand == HAND_REPLACES)
			somebodys(DEV, name, &mac_b, true, true);
		break;
	case HAND_CHANGES:
		if (!dev)
			break;
		kdev[dev].up = kdev[dev].carrier = false;
		kdev[dev].mac = mac_b;
		if (kdev[dev].ifp->ifindex == dev)
			tell_link(dev);
		break;
	case HAND_FULL:
		directory_full(true);
		break;
	}
}

enum file_is { FILE_WHOLE, FILE_LOST, FILE_CUT };

/* A crash of the machine can leave a part of it */
static void file_is_cut(void)
{
	char path[MAXPATHLEN];
	struct stat st;

	snprintfrr(path, sizeof(path), "%s/%s/%u", frr_runstatedir, files_dir, SVI);
	if (!stat(path, &st))
		assert(!truncate(path, st.st_size - 3));
}

/* No line has the ifindex of one that got another MAC: nothing says any more whose it is */
static void not_heard_of(void)
{
	char line[32];

	for (unsigned int i = 0; i < DEVS; i++) {
		if (!kdev[i].there || !kdev[i].made || !memcmp(&kdev[i].mac, &mac_a, ETH_ALEN))
			continue;
		snprintfrr(line, sizeof(line), "\ndevice %u ", i);
		kdev[i].made = !!strstr(file_now(SVI), line);
		kdev[i].either = !kdev[i].made;
	}
}

/* A zebra is killed, and the next one comes to rest without a group. again: with one before */
static bool next_one_leaves(enum hand hand, bool drops, enum file_is is, bool again)
{
	const bool other = kdev[DEV].there;
	bool ok;

	/* what zebra has not handed to the kernel goes with it */
	if (drops)
		darr_free(queue);
	zebra_goes();
	not_heard_of();
	if (hand == HAND_FULL)
		directory_full(false);
	if (is == FILE_CUT)
		file_is_cut();
	zebra_comes(is != FILE_LOST);
	if (again) {
		group_is(VRF_DEFAULT);
		(void)group_master(group_a);
	}
	groups_are(NULL);
	ok = rest() && !foreign_deleted && other == kdev[DEV].there;
	for (unsigned int i = 0; i < DEVS && is == FILE_WHOLE; i++)
		ok = ok && !kdev[i].reasons && !(kdev[i].there && kdev[i].made);
	return ok && (is != FILE_WHOLE || (no_file(SVI) && !filter_in(SVI, mac_a.octet[5])));
}

/* at: the step before which the hand is there, more: how many are behind it. goes: the group */
static bool killed_after(enum hand hand, unsigned int at, unsigned int more, unsigned int way,
			 bool goes, bool *done)
{
	groups_begin();
	group_is(VRF_DEFAULT);
	if (goes) {
		(void)group_master(group_a);
		groups_are(NULL);
	}
	for (unsigned int i = 0; i < at; i++)
		(void)goes_on(1);
	*done = !darr_len(queue) && !darr_len(said) && at > 10;
	hand_does(hand);
	for (unsigned int i = 0; i < more; i++) {
		if (hand == HAND_PASSES && i == more / 3)
			macvlan_gone(DEV);
		(void)goes_on(1);
	}
	return next_one_leaves(hand, way & 1, way / 4, way & 2);
}

static void tell_way(enum hand hand, unsigned int at, unsigned int more, unsigned int way)
{
	printf("  %u steps, the hand %u, %u steps, way %u\n%s", at, hand, more, way, file_now(SVI));
	for (unsigned int i = 0; i < DEVS; i++)
		if (kdev[i].there && kdev[i].parent)
			printf("  %s (%u): made %d, up %d, reasons %x\n", name_of(i), i,
			       kdev[i].made, kdev[i].up, kdev[i].reasons);
	if (filter_in(SVI, mac_a.octet[5]))
		printf("  its filter is there\n");
}

static void killed_at_each_point(void)
{
	static const char *const names[HANDS] = {
		[HAND_NOTHING] = "zebra is killed at each point: the next one leaves no device",
		[HAND_NAME] = "the same where somebody has the name first",
		[HAND_MAC] = "where one with the MAC comes",
		[HAND_RENAMES] = "where the device gets another name",
		[HAND_NUMBER] = "and one with another number",
		[HAND_DELETES] = "where the device is deleted",
		[HAND_REPLACES] = "and another one has its name",
		[HAND_CHANGES] = "where the device gets another MAC",
		[HAND_PASSES] = "where one with the MAC comes and goes again",
		[HAND_FULL] = "where the file can be written no more",
	};
	static const unsigned int mores[] = { 0, 1, 4, 60 };
	unsigned int n = 0;

	for (unsigned int hand = 0; hand < HANDS; hand++) {
		bool ok = true, done = false;

		for (unsigned int i = 0; i < 100 * array_size(mores) && !done; i++) {
			const unsigned int at = i / array_size(mores);
			const unsigned int more = mores[i % array_size(mores)];

			/* a file that is lost or cut is so at the end alone */
			for (unsigned int way = 0; way < (more ? 8 : 24); way++) {
				answers_first = way & 1;
				n++;
				if (killed_after(hand, at, more, way / 2, false, &done) || !ok)
					continue;
				ok = false;
				tell_way(hand, at, more, way);
			}
		}
		result(names[hand], ok);
	}
	for (unsigned int goes = 0; goes < 2; goes++) {
		bool ok = true, done = false;

		for (unsigned int at = 0; at < 100 && !done; at++)
			for (unsigned int way = 0; way < 24; way++) {
				answers_first = way & 1;
				n++;
				if (killed_after(goes ? HAND_MAC : HAND_NOTHING, at, 1, way / 2,
						 true, &done) ||
				    !ok)
					continue;
				ok = false;
				tell_way(goes ? HAND_MAC : HAND_NOTHING, at, 1, way);
			}
		result(goes ? "and there, where one with the MAC comes"
			    : "the group goes, and zebra is killed at each point of that",
		       ok);
	}
	answers_first = false;
	printf("  %u times\n", n);
}

/* zebra goes on. It reads what the device is by then, in front of the answer or behind it */
static void another_mac_at_each_point(void)
{
	for (unsigned int first = 0; first < 2; first++) {
		bool ok = true, done = false;

		answers_first = first;
		for (unsigned int at = 0; at < 100 && !done; at++) {
			groups_begin();
			group_is(VRF_DEFAULT);
			for (unsigned int i = 0; i < at; i++)
				(void)goes_on(1);
			done = !darr_len(queue) && !darr_len(said) && at > 10;
			hand_does(HAND_CHANGES);
			ok = rest() && made_closed(&mac_a) && !made_with(&mac_b) &&
			     group_master(group_a) && made_serves(&mac_a, v4) && ok;
			groups_are(NULL);
			ok = rest() && none_made() && no_file(SVI) && ok;
		}
		result(first ? "the same where the answer comes first"
			     : "one that gets another MAC at any point goes, and another one serves",
		       ok);
	}
	answers_first = false;
}

static void groups_together(void)
{
	struct zvown_want *wants = NULL, *w;
	struct prefix p = addr("198.51.100.1/32");
	ifindex_t dev;

	groups_begin();
	group_add(&wants, group_a, 1, &mac_a, v4);
	group_add(&wants, group_b, 2, &mac_b, v6);
	groups_are(wants);
	result("two groups on one interface have a device each",
	       rest() && made_closed(&mac_a) && made_closed(&mac_b) && n_made == 2);
	result("and each is elected for by itself",
	       group_master(group_b) && made_closed(&mac_a) && made_serves(&mac_b, v6) &&
		       group_master(group_a) && made_serves(&mac_a, v4));
	others_serve = true;
	group_is(VRF_DEFAULT);
	result("one goes, the other one stays",
	       rest() && !made_with(&mac_b) && made_serves(&mac_a, v4));
	others_serve = false;

	/* an election with two devices */
	groups_begin();
	wants = NULL;
	w = group_add(&wants, group_b, 2, &mac_b, v6);
	w->want.n = 2;
	w->want.leg[1].mac = mac_a;
	*darr_append(w->addrs[1]) = addr(v4);
	groups_are(wants);
	(void)rest();
	dev = made_with(&mac_b);
	kaddr_put(&kdev[dev], &p);
	tell_addr(dev, &p, true);
	result("an address of a group is on none but its own device",
	       rest() && !kaddr_find(&kdev[dev], &p));
	result("IPv4 over IPv6: both devices serve",
	       group_master(group_b) && made_serves(&mac_b, v6) && made_serves(&mac_a, v4) &&
		       kdev[made_with(&mac_a)].arp_ignore == 1 &&
		       kdev[made_with(&mac_b)].arp_ignore == 1 && !kdev[SVI].arp_ignore);
	groups_are(NULL);
	result("and go", rest() && none_made() && no_file(SVI));
}

/* A macvlan that was there before the group */
static void a_group_on_the_operators(void)
{
	ifindex_t dev;

	groups_begin();
	/* a refusal to write is no matter here */
	sysctls_refused = true;
	macvlan_new(DEV, SVI, mac_a, true);
	group_is(VRF_DEFAULT);
	result("a macvlan of the operator's with the MAC is taken",
	       rest() && held(DEV) && !n_made && group_master(group_a) && kdev[DEV].carrier &&
		       has(DEV, v4));
	result("its settings and those of the interface are left",
	       !kdev[DEV].arp_ignore && !kdev[SVI].arp_ignore);
	sysctls_refused = false;
	groups_are(NULL);
	result("and left without a hold and an address",
	       rest() && kdev[DEV].there && !kdev[DEV].reasons && !has(DEV, v4) && no_file(SVI));

	kdev[DEV].arp_ignore = 2;
	kdev[DEV].rp_filter = 1;
	group_is(VRF_DEFAULT);
	(void)rest();
	result("a value of the operator's stays",
	       group_master(group_a) && kdev[DEV].arp_ignore == 2 && kdev[DEV].rp_filter == 1);
	groups_are(NULL);
	(void)rest();
	kdev[DEV].arp_ignore = kdev[SVI].arp_ignore = 0;
	kdev[0].arp_ignore = 1;
	group_is(VRF_DEFAULT);
	(void)rest();
	result("and one for all is enough",
	       group_master(group_a) && !kdev[DEV].arp_ignore && !kdev[SVI].arp_ignore);
	kdev[0].arp_ignore = 0;
	macvlan_gone(DEV);
	result("zebra makes one when it goes",
	       rest() && made_closed(&mac_a) && group_master(group_a) && made_serves(&mac_a, v4));
	dev = made_with(&mac_a);
	macvlan_new(DEV, SVI, mac_a, false);
	result("one that comes beside it changes nothing",
	       rest() && made_with(&mac_a) == dev && made_serves(&mac_a, v4) && !kdev[DEV].reasons);
	groups_are(NULL);
	result("the group goes, and with it the one that zebra made alone",
	       rest() && none_made() && kdev[DEV].there && !kdev[DEV].reasons && no_file(SVI));
}

/* zebra has asked for the device, and the kernel has made it: it is not up yet */
static void just_made(void)
{
	groups_begin();
	group_is(VRF_DEFAULT);
	for (unsigned int i = 0; i < 200 && !n_made; i++)
		(void)goes_on(1);
}

/* The step has one device for each MAC, zebra's is the one that goes */
static void two_for_a_group(void)
{
	static const struct ethaddr *const macs[] = { &mac_a, &mac_b };
	struct zvown_want *wants = NULL;
	ifindex_t dev;

	just_made();
	macvlan_new(DEV, SVI, mac_a, true);
	result("the operator's is up before that of zebra: it is taken, the other one goes",
	       rest() && none_made() && n_deleted == 1 && held(DEV) && group_master(group_a) &&
		       kdev[DEV].carrier && has(DEV, v4));
	just_made();
	macvlan_new(DEV, SVI, mac_a, true);
	zebra_is_killed(true);
	group_is(VRF_DEFAULT);
	result("the same when zebra is killed in between",
	       rest() && none_made() && held(DEV) && group_master(group_a) && has(DEV, v4));
	groups_are(NULL);
	(void)rest();

	/* the kernel lets one that is down have a MAC that another one has */
	groups_begin();
	group_add(&wants, group_a, 1, macs[0], v4);
	group_add(&wants, group_b, 2, macs[1], v6);
	groups_are(wants);
	(void)rest();
	dev = made_with(macs[1]);
	kdev[dev].up = kdev[dev].carrier = false;
	kdev[dev].mac = *macs[0];
	tell_link(dev);
	result("one that gets the MAC of another group goes, and is made anew",
	       rest() && made_closed(macs[0]) && made_closed(macs[1]) && n_made == 3 &&
		       n_deleted == 1);
	groups_are(NULL);
	(void)rest();

	/* and that while no zebra runs, with the operator's one up on it */
	groups_begin();
	macvlan_new(DEV, SVI, mac_a, true);
	wants = NULL;
	group_add(&wants, group_a, 1, macs[0], v4);
	group_add(&wants, group_b, 2, macs[1], v6);
	groups_are(wants);
	for (unsigned int i = 0;
	     i < 200 && !(made_with(macs[1]) && filter_in(SVI, macs[1]->octet[5])); i++)
		(void)goes_on(1);
	dev = made_with(macs[1]);
	kdev[dev].up = kdev[dev].carrier = false;
	kdev[dev].mac = *macs[0];
	zebra_is_killed(true);
	groups_are(NULL);
	result("one that has got it while zebra was away: nothing is left of the MAC it had",
	       rest() && none_made() && !filter_in(SVI, mac_a.octet[5]) &&
		       !filter_in(SVI, mac_b.octet[5]) && no_file(SVI));
}

/* An operator's device has all that one of zebra's had but the name */
static void not_zebras_any_more(void)
{
	ifindex_t dev;

	groups_begin();
	group_is(VRF_DEFAULT);
	(void)group_master(group_a);
	dev = made_with(&mac_a);
	macvlan_named(dev, "mine0", true);
	result("a device that somebody gives another name is the operator's from then on",
	       rest() && n_made == 1 && group_master(group_a) && made_serves(&mac_a, v4));
	groups_are(NULL);
	result("and stays without the group",
	       rest() && kdev[dev].there && !kdev[dev].reasons && !has(dev, v4) && no_file(SVI));

	groups_begin();
	group_is(VRF_DEFAULT);
	(void)group_master(group_a);
	dev = made_with(&mac_a);
	zebra_goes();
	macvlan_named(dev, "mine1", true);
	zebra_comes(true);
	group_is(VRF_DEFAULT);
	result("the same while no zebra runs",
	       rest() && n_made == 1 && group_master(group_a) && made_serves(&mac_a, v4));
	groups_are(NULL);
	result("and it stays, too",
	       rest() && kdev[dev].there && !kdev[dev].reasons && !has(dev, v4) && no_file(SVI));

	groups_begin();
	group_is(VRF_DEFAULT);
	(void)group_master(group_a);
	dev = made_with(&mac_a);
	zebra_goes();
	macvlan_named(dev, "mine2", true);
	zebra_comes(true);
	groups_are(NULL);
	result("another one with its ifindex and its MAC is asked nothing",
	       rest() && kdev[dev].there && !n_hold[dev] && !n_addr && !filter_in(SVI, 1) &&
		       no_file(SVI));

	/* between the request and the kernel */
	groups_begin();
	group_is(VRF_DEFAULT);
	(void)group_master(group_a);
	dev = made_with(&mac_a);
	groups_are(NULL);
	for (unsigned int i = 0; i < 200 && !link_is_asked(); i++)
		(void)goes_on(1);
	macvlan_named(dev, "mine3", false);
	(void)goes_on(40);
	macvlan_named(dev, "mine3", true);
	result("nor is one deleted that gets the ifindex while the request is out",
	       rest() && kdev[dev].there && !kdev[dev].reasons && no_file(SVI) && !zvown_count());

	just_made();
	dev = made_with(&mac_a);
	for (unsigned int i = 0; i < 200 && !link_is_asked(); i++)
		(void)goes_on(1);
	macvlan_named(dev, "mine4", false);
	(void)goes_on(40);
	macvlan_named(dev, "mine4", true);
	result("nor set up", kdev[dev].there && !kdev[dev].up);
	groups_are(NULL);
	(void)rest();

	/* the one beside that of the operator's */
	just_made();
	dev = made_with(&mac_a);
	refuse[R_LINK] = 1000;
	refuse_errno = EBUSY;
	macvlan_new(DEV, SVI, mac_a, true);
	(void)goes_on(100);
	macvlan_named(dev, "mine5", true);
	refuse[R_LINK] = 0;
	groups_are(NULL);
	result("one beside another one that gets a name is left",
	       rest() && kdev[dev].there && kdev[DEV].there && !n_deleted && !kdev[DEV].reasons &&
		       no_file(SVI));
}

static void set_up_in_order(void)
{
	ifindex_t dev;

	groups_begin();
	refuse[R_HOLD] = 1000;
	refuse_errno = EPERM;
	group_is(VRF_DEFAULT);
	(void)goes_on(100);
	dev = made_with(&mac_a);
	result("a device whose hold is refused is not set up", dev && !kdev[dev].up);
	refuse[R_HOLD] = 0;
	result("until it is taken", rest_until(group_closed, 3000));

	just_made();
	dev = made_with(&mac_a);
	for (unsigned int i = 0; i < 200 && !kdev[dev].up; i++)
		(void)goes_on(1);
	kdev[dev].up = false;
	tell_link(dev);
	result("one that is set down before zebra has the answer is set up again",
	       rest_until(group_closed, 3000));
	groups_are(NULL);
	(void)rest();
}

static void a_group_without_a_file(void)
{
	directory_full(true);
	groups_begin();
	group_is(VRF_DEFAULT);
	(void)goes_on(40);
	result("no device is made that can not be written down",
	       !n_made && shows_refusal(&mac_a, "zebra does not ask for the device"));
	directory_full(false);
	result("it is made once it can be", rest_until(group_closed, 3000));
	groups_are(NULL);
	(void)rest();
}

static const struct frr_yang_module_info *const modules[] = { ZEBRA_YANG_MODULES };

int main(int argc, char **argv)
{
	char dir[] = "/tmp/test_vown_wire.XXXXXX", cmd[64];
	struct zebra_vrf *zvrf;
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
	zvrf = zebra_vrf_alloc(vrf);
	table_manager_enable(zvrf);
	vrf_enable(vrf);
	(void)vrf_get(VRF_RED, "red");
	if_netlink_unset_frr_protodown_r_bit();

	hook_register(zvown_word, word_said);
	kdev[SVI].there = kdev[BRIDGE].there = true;
	if_new(SVI, ZEBRA_IF_VLAN);
	if_new(BRIDGE, ZEBRA_IF_BRIDGE);

	takes_over();
	by_hand();
	no_interface();
	two_with_one_mac();
	crossed();
	already_so();
	refusals();
	other_mac();
	start_again();
	parent_unknown();
	no_file_can_be_written();
	ifindex_again();
	whose_address();
	other_reason();
	other_place();
	zebra_ends_now();
	vrrpd_goes();
	vrrpd_speaks();
	a_group();
	a_group_refused();
	quiet_for_arp();
	a_group_restarts();
	by_its_name();
	killed_at_each_point();
	another_mac_at_each_point();
	groups_together();
	a_group_on_the_operators();
	two_for_a_group();
	not_zebras_any_more();
	set_up_in_order();
	a_group_without_a_file();
	/* the number is the last thing: no run begins behind it */
	last_number();

	result("nothing was put in without its line in the file", !file_was_silent);
	result("each device was in the file before the first request about it", !file_was_late);
	result("no device was open that was not whole", !open_was_not_whole);
	result("no goodbye went before the hold", !held_was_open);
	result("no device was set up without a hold", !up_was_open);
	result("no device of the operator's was deleted", !foreign_deleted);

	snprintfrr(cmd, sizeof(cmd), "rm -r %s", dir);
	if (system(cmd))
		failed = 1;
	printf("end.\n");
	/* the dataplane's provider and what it queued stay: no thread runs it */
	_exit(failed);
}
