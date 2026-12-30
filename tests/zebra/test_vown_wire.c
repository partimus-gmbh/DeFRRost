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
				held_was_open = true;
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

/* The world anew, and with it zebra. The kernel can keep what it has */
static void zebra_again(bool kernel_too)
{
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
		if (kdev[i].there && kdev[i].parent)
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
	no_file_can_be_written();
	ifindex_again();
	whose_address();
	other_reason();
	other_place();
	zebra_ends_now();
	vrrpd_goes();
	vrrpd_speaks();
	/* the number is the last thing: no run begins behind it */
	last_number();

	result("nothing was put in without its line in the file", !file_was_silent);
	result("each device was in the file before the first request about it", !file_was_late);
	result("no device was open that was not whole", !open_was_not_whole);
	result("no goodbye went before the hold", !held_was_open);

	snprintfrr(cmd, sizeof(cmd), "rm -r %s", dir);
	if (system(cmd))
		failed = 1;
	printf("end.\n");
	/* the dataplane's provider and what it queued stay: no thread runs it */
	_exit(failed);
}
