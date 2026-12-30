// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What vrrpd makes of zebra's words: which virtual routers there are, what it says of each
 * run and when one is over. zebra is made here, and no run finds what it needs to begin by
 * itself, so nothing is sent.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <netinet/ip.h>
#include <sched.h>

#include "lib/buffer.h"
#include "lib/command.h"
#include "lib/darr.h"
#include "lib/frrevent.h"
#include "lib/hash.h"
#include "lib/if.h"
#include "lib/json.h"
#include "lib/linklist.h"
#include "lib/memory.h"
#include "lib/northbound.h"
#include "lib/privs.h"
#include "lib/vrf.h"
#include "lib/vty.h"

#include "vrrpd/vrrp.h"
#include "vrrpd/vrrp_backend.h"
#include "vrrpd/vrrp_packet.h"
#include "vrrpd/vrrp_vty.h"
#include "vrrpd/vrrp_words.h"
#include "vrrpd/vrrp_zebra.h"

/* what vrrpd/vrrp_main.c has for the rest of vrrpd */
struct zebra_privs_t vrrp_privs;
struct event_loop *master;
DEFINE_MGROUP(VRRPD, "vrrpd");

__typeof__(vrrp_zebra_report) __wrap_vrrp_zebra_report;
__typeof__(vrrp_zebra_subscribe) __wrap_vrrp_zebra_subscribe;
__typeof__(vrrp_zebra_is_there) __wrap_vrrp_zebra_is_there;
__typeof__(vrrp_if_known) __wrap_vrrp_if_known;
__typeof__(sendto) __wrap_sendto;

static int failed;
/* what vrrpd has said since the last case */
static char said[1024];
static unsigned int n_gone;

void __wrap_vrrp_zebra_report(const struct zapi_vrrp_report *r)
{
	static const char *const kinds[] = {
		[ZAPI_VRRP_RUNS] = "runs",   [ZAPI_VRRP_ROLE] = "role",
		[ZAPI_VRRP_RENEW] = "renew", [ZAPI_VRRP_ENDED] = "ended",
		[ZAPI_VRRP_ENDS] = "ends",
	};
	char one[128];

	snprintfrr(one, sizeof(one), "%s %u%s%s ", kinds[r->kind], r->run,
		   r->kind == ZAPI_VRRP_RUNS ? " " : "",
		   r->kind == ZAPI_VRRP_RUNS ? r->what.name : "");
	strlcat(said, one, sizeof(said));
}

void __wrap_vrrp_zebra_subscribe(void)
{
	strlcat(said, "session ", sizeof(said));
}

bool __wrap_vrrp_zebra_is_there(void)
{
	return true;
}

/* zebra has told of each one that has an ifindex */
bool __wrap_vrrp_if_known(const struct interface *ifp)
{
	return ifp && ifp->ifindex != IFINDEX_INTERNAL;
}

/* The advertisements that went out, and what the last one said */
static unsigned int n_sent, sent_priority;

ssize_t __wrap_sendto(int fd, const void *buf, size_t len, int flags, const struct sockaddr *to,
		      socklen_t tolen)
{
	n_sent++;
	sent_priority = ((const struct vrrp_pkt *)buf)->hdr.priority;
	return len;
}

static void gone(void)
{
	n_gone++;
}

static void result(const char *name, bool ok, const char *want)
{
	ok = ok && !strcmp(said, want);
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		printf("  said: %s\n", said);
	failed |= !ok;
	said[0] = '\0';
}

#define PARENT 7

/* the IPv6 election decides for the IPv4 address too, with a MAC of its own */
static bool for_both;
/* and what else a word says */
static ifindex_t parent = PARENT;
static uint8_t version = 3, priority = 100;
static uint16_t interval = 100;
static const char *ipv4 = "10.0.0.1/24", *set = "gw";
/* it is of a group on that interface, and of no set. bare: it has no IPv6 address to serve */
static const char *group;
static bool bare;

static void word(enum zapi_vrrp_word_kind kind, uint32_t run, int family, uint8_t vrid, bool ends)
{
	struct zapi_vrrp_word w = {
		.kind = kind,
		.parent = parent,
		.run = run,
		.ends = ends,
		.what = { .family = family,
			  .vrid = vrid,
			  .n = 1,
			  .version = version,
			  .priority = priority,
			  .interval = interval },
	};
	struct prefix p;

	snprintfrr(w.what.name, sizeof(w.what.name), "web//%s/ipv%u", set,
		   family == AF_INET ? 4 : 6);
	strlcpy(w.what.vpls, group ? "" : "web", sizeof(w.what.vpls));
	strlcpy(w.what.set, group ? "" : set, sizeof(w.what.set));
	if (group)
		snprintfrr(w.what.name, sizeof(w.what.name), "/%s/%u/ipv%u", group, vrid,
			   family == AF_INET ? 4 : 6);
	strlcpy(w.reason, "admin-state disable", sizeof(w.reason));
	(void)str2prefix(family == AF_INET ? ipv4 : "2001:db8::1/64", &p);
	if (!bare)
		*darr_append(w.what.leg[0].addrs) = p;
	w.what.leg[0].ifindex = 8;
	if (for_both) {
		(void)str2prefix(ipv4, &p);
		*darr_append(w.what.leg[1].addrs) = p;
		w.what.leg[1].ifindex = 9;
		w.what.n = 2;
	}
	vrrp_words_read(&w);
	zapi_vrrp_run_fini(&w.what);
}

/* The one virtual router. NULL: there is none, or more */
static struct vrrp_vrouter *router(void)
{
	struct list *l = hash_to_list(vrrp_vrouters_hash);
	struct vrrp_vrouter *vr = listcount(l) == 1 ? listgetdata(listhead(l)) : NULL;

	list_delete(&l);
	return vr;
}

static bool none(void)
{
	return !hashcount(vrrp_vrouters_hash);
}

/* What the operator sees, to be freed */
static char *shows(const char *command)
{
	struct vty *vty = vty_new();
	char *text;

	vty->type = VTY_TERM;
	vty->node = ENABLE_NODE;
	(void)cmd_execute(vty, command, NULL, 0);
	text = buffer_getstr(vty->obuf);
	buffer_reset(vty->obuf);
	vty->type = VTY_FILE;
	vty_close(vty);
	return text;
}

static bool shows_that(const char *command, const char *what)
{
	char *text = shows(command);
	bool so = strstr(text, what);

	XFREE(MTYPE_TMP, text);
	return so;
}

/* The addresses that are shown for a family, "v4" or "v6", are that one alone. NULL: none */
static bool shows_address(const char *family, const char *a)
{
	char *text = shows("show vrrp json");
	struct json_object *json = json_tokener_parse(text), *of = NULL, *list = NULL;
	size_t n;

	(void)json_object_object_get_ex(json_object_array_get_idx(json, 0), family, &of);
	(void)json_object_object_get_ex(of, "addresses", &list);
	n = json_object_array_length(list);
	if (a && n == 1)
		n = strcmp(json_object_get_string(json_object_array_get_idx(list, 0)), a);
	else if (a)
		n = 1;
	json_object_free(json);
	XFREE(MTYPE_TMP, text);
	return !n;
}

/* ---- gateways that run nothing ---- */

static void not_running(void)
{
	struct interface *ifp;

	/* the bridge domains have no SVI */
	parent = 0;
	word(ZAPI_VRRP_IDLE, 0, AF_INET, 2, false);
	set = "other";
	word(ZAPI_VRRP_IDLE, 0, AF_INET, 3, false);
	set = "gw";
	result("two gateways without an interface are shown",
	       shows_that("show vrrp", "admin-state disable") &&
		       shows_that("show vrrp json", "\"vrid\":3") &&
		       shows_that("show vrrp summary", " 3 "),
	       "");
	result("one that runs nothing is in Initialize",
	       shows_that("show vrrp summary", "Initialize") &&
		       !shows_that("show vrrp summary", "Backup"),
	       "");
	/* what does not run is zebra's to say anew */
	vrrp_words_session();
	said[0] = '\0';

	parent = PARENT;
	word(ZAPI_VRRP_IDLE, 0, AF_INET, 2, false);
	ifp = if_get_by_name("irb7", VRF_DEFAULT, VRF_DEFAULT_NAME);
	if_set_index(ifp, PARENT);
	vrrp_ifp_create(ifp);
	result("an interface that zebra tells of later is shown",
	       shows_that("show vrrp", "irb7") && shows_that("show vrrp summary", "irb7"), "");
	vrrp_words_session();
	said[0] = '\0';
	word(ZAPI_VRRP_IDLE, 0, AF_INET, 2, false);
	vrrp_ifp_destroy(ifp);
	if_set_index(ifp, IFINDEX_INTERNAL);
	if_delete(&ifp);
	result("and no longer when it is gone",
	       !shows_that("show vrrp", "irb7") && !shows_that("show vrrp json", "irb7") &&
		       !shows_that("show vrrp summary", "irb7"),
	       "");
	vrrp_words_session();
	said[0] = '\0';
}

/* ---- a backup ---- */

/* A run that is backup, on sockets of its own that nobody hears. Returns the end to write to */
static struct vrrp_router *backup(uint32_t run, int *peer)
{
	int rx[2], tx[2];
	struct vrrp_router *r;

	word(ZAPI_VRRP_RUN, run, AF_INET, 2, false);
	assert(!socketpair(AF_UNIX, SOCK_DGRAM, 0, rx) && !socketpair(AF_UNIX, SOCK_DGRAM, 0, tx));
	r = router()->v4;
	r->sock_rx = rx[0];
	r->sock_tx = tx[0];
	close(tx[1]);
	*peer = rx[1];
	vrrp_router_event(r, VRRP_RUN_EV_CAN);
	said[0] = '\0';
	return r;
}

/* The timer of a backup ends in so many centiseconds, to a tenth of a second */
static bool ends_in(const struct vrrp_router *r, unsigned int centi)
{
	unsigned long ms = event_timer_remain_msec(r->t_master_down_timer);

	return ms <= centi * 10 + 10 && ms + 100 > centi * 10;
}

/* An advertisement of another router, with n addresses */
static void hears(int peer, uint8_t prio, uint8_t n)
{
	struct ipaddr src = { .ipa_type = IPADDR_V4 }, addrs[4] = {}, *list[4];
	struct {
		struct ip ip;
		uint8_t rest[256];
	} msg = {};
	struct vrrp_pkt *pkt;
	struct event event;
	ssize_t len;

	src.ipaddr_v4.s_addr = htonl(0x0a0000fe);
	for (unsigned int i = 0; i < array_size(list); i++) {
		addrs[i].ipa_type = IPADDR_V4;
		addrs[i].ipaddr_v4.s_addr = htonl(0x0a000001 + i);
		list[i] = &addrs[i];
	}
	len = vrrp_pkt_adver_build(&pkt, &src, version, 2, prio, interval, n, list, false);
	msg.ip = (struct ip){
		.ip_v = IPVERSION,
		.ip_hl = sizeof(msg.ip) >> 2,
		.ip_len = htons(sizeof(msg.ip) + len),
		.ip_ttl = 255,
		.ip_p = IPPROTO_VRRP,
		.ip_src = src.ipaddr_v4,
		.ip_dst.s_addr = htonl(VRRP_MCASTV4_GROUP),
	};
	memcpy(msg.rest, pkt, len);
	vrrp_pkt_free(pkt);
	assert(write(peer, &msg, sizeof(msg.ip) + len) == (ssize_t)(sizeof(msg.ip) + len));
	if (event_fetch(master, &event))
		event_call(&event);
}

static void a_backup(void)
{
	struct vrrp_router *r;
	uint32_t heard;
	int peer;

	version = 2;
	r = backup(20, &peer);
	result("a backup waits for three intervals and its skew",
	       ends_in(r, 300 + (256 - 100) * 100 / 256), "");
	interval = 200;
	word(ZAPI_VRRP_RUN, 20, AF_INET, 2, false);
	result("a longer interval counts at once", ends_in(r, 600 + 60), "");
	interval = 100;
	priority = 200;
	word(ZAPI_VRRP_RUN, 20, AF_INET, 2, false);
	result("and a shorter one with a better priority", ends_in(r, 300 + 21), "");
	usleep(300000);
	priority = 100;
	word(ZAPI_VRRP_RUN, 20, AF_INET, 2, false);
	result("from the last advertisement on", ends_in(r, 300 + 60 - 30), "");
	heard = r->stats.adver_rx_cnt;
	hears(peer, 120, 1);
	result("a better master is heard",
	       r->stats.adver_rx_cnt == heard + 1 && ends_in(r, 300 + 60), "");
	hears(peer, 0, 1);
	result("one that leaves is followed after the skew", ends_in(r, 60), "");
	priority = 200;
	word(ZAPI_VRRP_RUN, 20, AF_INET, 2, false);
	result("which a better priority makes shorter", ends_in(r, 21), "");
	priority = 100;
	hears(peer, 120, 1);
	interval = 25500;
	word(ZAPI_VRRP_RUN, 20, AF_INET, 2, false);
	result("version 2: the longest interval is waited for three times, too",
	       ends_in(r, 76500 + 60) &&
		       shows_that("show vrrp json", "\"masterDownInterval\":765600"),
	       "");
	result("and shown as that of the master, who has no other one",
	       shows_that("show vrrp json", "\"masterAdverInterval\":255000"), "");
	hears(peer, 120, 1);
	version = 3;
	interval = 100;
	word(ZAPI_VRRP_RUN, 20, AF_INET, 2, false);
	result("version 3 from then on: this node's counts until a master of it is heard",
	       ends_in(r, 300 + 60) && shows_that("show vrrp json", "\"masterAdverInterval\":1000"),
	       "");
	version = 2;
	interval = 100;
	word(ZAPI_VRRP_RUN, 20, AF_INET, 2, false);
	hears(peer, 120, 1);
	usleep(300000);
	heard = r->stats.adver_rx_cnt;
	hears(peer, 120, 2);
	result("version 2: one with another number of addresses is dropped",
	       r->stats.adver_rx_cnt == heard && ends_in(r, 300 + 60 - 30), "");
	hears(peer, 255, 2);
	result("but for that of the owner of the addresses",
	       r->stats.adver_rx_cnt == heard + 1 && ends_in(r, 300 + 60), "");
	word(ZAPI_VRRP_SHUT, 20, AF_INET, 2, true);
	close(peer);

	version = 3;
	r = backup(21, &peer);
	interval = 200;
	word(ZAPI_VRRP_RUN, 21, AF_INET, 2, false);
	result("version 3: this node's interval counts until a master is heard",
	       ends_in(r, 600 + (256 - 100) * 200 / 256), "");
	interval = 100;
	usleep(300000);
	hears(peer, 120, 2);
	result("version 3: it counts all the same, the nodes can be configured one by one",
	       r->stats.adver_rx_cnt == 1 && ends_in(r, 300 + 60), "");
	interval = 300;
	word(ZAPI_VRRP_RUN, 21, AF_INET, 2, false);
	result("and then the master's does", ends_in(r, 300 + 60), "");
	vrrp_router_event(r, VRRP_RUN_EV_ALONE);
	r->src.ipa_type = IPADDR_V4;
	interval = 4000;
	word(ZAPI_VRRP_RUN, 21, AF_INET, 2, false);
	vrrp_router_event(r, VRRP_RUN_EV_OPEN);
	interval = 100;
	word(ZAPI_VRRP_RUN, 21, AF_INET, 2, false);
	result("a master with a shorter interval sends by that one",
	       event_timer_remain_msec(r->t_adver_timer) <= 1000, "role 21 renew 21 ");
	word(ZAPI_VRRP_SHUT, 21, AF_INET, 2, true);
	said[0] = '\0';
	close(peer);
}

/* ---- a master ---- */

/* So many advertisements with the priority are heard, one for each answer goes out */
static bool answers(int peer, uint8_t prio, unsigned int n, bool answer)
{
	bool ok = true;

	for (unsigned int i = 0; i < n; i++) {
		n_sent = 0;
		hears(peer, prio, 1);
		ok = ok && n_sent == answer && (!answer || sent_priority == 100);
	}
	return ok;
}

static const char *versioned(const char *what)
{
	static char name[128];

	snprintfrr(name, sizeof(name), "version %u: %s", version, what);
	return name;
}

/* Version 3 answers a lower priority, version 2 drops it and does nothing */
static void a_master(void)
{
	struct vrrp_router *r;
	unsigned long left;
	int peer;

	interval = 1000;
	for (version = 2; version <= 3; version++) {
		const bool v3 = version == 3;

		r = backup(30, &peer);
		result(versioned("a backup lets a lower priority be"),
		       answers(peer, 50, 1, false) && r->fsm.state == VRRP_STATE_BACKUP, "");
		vrrp_router_event(r, VRRP_RUN_EV_ALONE);
		/* that of the other one is 10.0.0.254 */
		r->src = (struct ipaddr){ .ipa_type = IPADDR_V4,
					  .ipaddr_v4.s_addr = htonl(0x0a000100) };
		result(versioned("a master whose devices do not serve yet sends nothing"),
		       answers(peer, 50, 1, false) && r->fsm.state == VRRP_STATE_MASTER,
		       "role 30 ");
		vrrp_router_event(r, VRRP_RUN_EV_OPEN);
		said[0] = '\0';
		usleep(300000);
		left = event_timer_remain_msec(r->t_adver_timer);
		result(versioned("what a master does with three of a lower priority"),
		       answers(peer, 50, 3, v3) && r->fsm.state == VRRP_STATE_MASTER,
		       v3 ? "renew 30 renew 30 renew 30 " : "");
		result(versioned("its own next one is sent when it was to be"),
		       left <= 9700 && event_timer_remain_msec(r->t_adver_timer) <= left, "");
		result(versioned("the same priority with a lower address is a lower one"),
		       answers(peer, 100, 1, v3) && r->fsm.state == VRRP_STATE_MASTER,
		       v3 ? "renew 30 " : "");
		result(versioned("a higher one is followed and not answered"),
		       answers(peer, 101, 1, false) && r->fsm.state == VRRP_STATE_BACKUP,
		       "role 30 ");
		word(ZAPI_VRRP_SHUT, 30, AF_INET, 2, true);
		said[0] = '\0';
		close(peer);
	}
	version = 3;
	interval = 100;
}

/* ---- the kernel ---- */

/*
 * A run binds its socket to the parent's address, and once more when that is another one. It
 * takes the right to open raw sockets. Where nobody gives it nothing is looked at.
 */
/* The groups that the command shows, as "INTERFACE NUMBER " each */
static const char *groups_shown(const char *command)
{
	char *text = shows(command);
	struct json_object *json = json_tokener_parse(text), *g, *interface, *id;
	const struct json_object *one;
	static char all[256];

	all[0] = '\0';
	for (size_t i = 0; i < json_object_array_length(json); i++) {
		g = interface = id = NULL;
		one = json_object_array_get_idx(json, i);
		if (json_object_object_get_ex(one, "group", &g)) {
			(void)json_object_object_get_ex(g, "interface", &interface);
			(void)json_object_object_get_ex(g, "id", &id);
		}
		snprintfrr(all + strlen(all), sizeof(all) - strlen(all), "%s %d ",
			   interface ? json_object_get_string(interface) : "-",
			   id ? json_object_get_int(id) : 0);
	}
	json_object_free(json);
	XFREE(MTYPE_TMP, text);
	return all;
}

/* What the show has of a family of the group eth0 5 */
static const char *shown_of(const char *family, const char *key)
{
	char *text = shows("show vrrp interface eth0 5 json");
	struct json_object *json = json_tokener_parse(text), *of = NULL, *value = NULL;
	static char is[64];

	(void)json_object_object_get_ex(json_object_array_get_idx(json, 0), family, &of);
	(void)json_object_object_get_ex(of, key, &value);
	strlcpy(is, value ? json_object_get_string(value) : "-", sizeof(is));
	json_object_free(json);
	XFREE(MTYPE_TMP, text);
	return is;
}

static const struct frr_yang_module_info *const modules[] = { VRRP_YANG_MODULES };

static const struct nb_callbacks *callbacks(const char *path)
{
	for (size_t i = 0; i < array_size(modules); i++)
		for (size_t n = 0;
		     strmatch(modules[i]->name, "frr-vrrp") && modules[i]->nodes[n].xpath; n++)
			if (strmatch(modules[i]->nodes[n].xpath, path))
				return &modules[i]->nodes[n].cbs;
	return NULL;
}

/* What the state of a group has at a leaf, "-": nothing */
static const char *state(const char *interface, const char *vrid, const char *leaf)
{
	const struct nb_callbacks *list = callbacks("/frr-vrrp:vrrp/group"), *cbs;
	struct yang_list_keys keys = { .num = 2 };
	struct nb_cb_lookup_entry_args find = { .keys = &keys };
	struct nb_cb_get_elem_args get = {};
	static char is[64];
	char path[128];
	struct yang_data *data;

	snprintfrr(path, sizeof(path), "/frr-vrrp:vrrp/group/%s", leaf);
	cbs = callbacks(path);
	strlcpy(keys.key[0], interface, sizeof(keys.key[0]));
	strlcpy(keys.key[1], vrid, sizeof(keys.key[1]));
	if (!list || !list->lookup_entry || !cbs || !cbs->get_elem)
		return "no callback";
	get.xpath = path;
	get.list_entry = list->lookup_entry(&find);
	data = get.list_entry ? cbs->get_elem(&get) : NULL;
	strlcpy(is, data ? data->value : "-", sizeof(is));
	if (data)
		yang_data_free(data);
	return is;
}

/* The keys that the list has, one behind the other */
static const char *listed(void)
{
	const struct nb_callbacks *list = callbacks("/frr-vrrp:vrrp/group");
	struct nb_cb_get_next_args next = {};
	static char all[256];

	all[0] = '\0';
	while (list && (next.list_entry = list->get_next(&next))) {
		struct yang_list_keys keys = {};
		struct nb_cb_get_keys_args get = { .list_entry = next.list_entry, .keys = &keys };

		(void)list->get_keys(&get);
		snprintfrr(all + strlen(all), sizeof(all) - strlen(all), "%s %s ", keys.key[0],
			   keys.key[1]);
	}
	return all;
}

/* What zebra says when an interface is made anew: each of them once, in any order */
enum anew { OLD_A_ENDS, OLD_B_ENDS, NEW_A, NEW_B, ANEW };

#define NEW_PARENT (PARENT + 1)

static bool one_with(const char *a, bool has_a, const char *b, bool has_b, const char *among)
{
	char leaf[64];
	bool ok = strmatch(listed(), among);

	snprintfrr(leaf, sizeof(leaf), "%s/effective-priority", a);
	ok = ok && (!has_a || strmatch(state("eth0", "5", leaf), "90"));
	snprintfrr(leaf, sizeof(leaf), "%s/effective-priority", b);
	return ok && (!has_b || strmatch(state("eth0", "5", leaf), "90"));
}

/*
 * One family runs on the old interface and on the new one. The other one runs or does not, on
 * each of them. more: so many other groups, a different place in the hash for each router
 */
static bool made_anew(const enum anew *order, int family, bool old_runs, bool new_runs,
		      unsigned int more)
{
	const int other = family == AF_INET ? AF_INET6 : AF_INET;
	const char *a = family == AF_INET ? "ipv4" : "ipv6";
	const char *b = family == AF_INET ? "ipv6" : "ipv4";
	bool has_a = false, has_b = false, ok = true;
	char among[256] = "eth0 5 ";

	group = "eth0";
	parent = PARENT;
	priority = 100;
	word(ZAPI_VRRP_RUN, 41, family, 5, false);
	word(old_runs ? ZAPI_VRRP_RUN : ZAPI_VRRP_IDLE, old_runs ? 42 : 0, other, 5, false);
	parent = 0;
	group = "eth9";
	for (unsigned int i = 0; i < more; i++) {
		word(ZAPI_VRRP_IDLE, 0, AF_INET, 100 + i, false);
		snprintfrr(among + strlen(among), sizeof(among) - strlen(among), "eth9 %u ",
			   100 + i);
	}
	group = "eth0";
	priority = 90;
	for (unsigned int i = 0; i < ANEW; i++) {
		parent = order[i] == NEW_A || order[i] == NEW_B ? NEW_PARENT : PARENT;
		switch (order[i]) {
		case OLD_A_ENDS:
			word(ZAPI_VRRP_HELD, 41, family, 5, true);
			break;
		case OLD_B_ENDS:
			if (old_runs)
				word(ZAPI_VRRP_HELD, 42, other, 5, true);
			else if (new_runs) /* else the entry goes on, by its name */
				word(ZAPI_VRRP_IDLE, 0, other, 5, true);
			break;
		case NEW_A:
			word(ZAPI_VRRP_RUN, 43, family, 5, false);
			has_a = true;
			break;
		case NEW_B:
			word(new_runs ? ZAPI_VRRP_RUN : ZAPI_VRRP_IDLE, new_runs ? 44 : 0, other,
			     5, false);
			has_b = new_runs;
			break;
		case ANEW:
			break;
		}
		if (has_a || has_b)
			ok = one_with(a, has_a, b, has_b, among) && ok;
	}
	ok = ok && hashcount(vrrp_vrouters_hash) == more + 1;
	parent = NEW_PARENT;
	word(ZAPI_VRRP_HELD, 43, family, 5, true);
	if (new_runs)
		word(ZAPI_VRRP_HELD, 44, other, 5, true);
	else
		word(ZAPI_VRRP_IDLE, 0, other, 5, true);
	parent = 0;
	group = "eth9";
	for (unsigned int i = 0; i < more; i++)
		word(ZAPI_VRRP_IDLE, 0, AF_INET, 100 + i, true);
	ok = none() && ok;
	group = NULL;
	parent = PARENT;
	priority = 100;
	said[0] = '\0';
	return ok;
}

static bool each_order(int family, bool old_runs, bool new_runs)
{
	unsigned int bad = 0;

	for (unsigned int n = 0; n < ANEW * ANEW * ANEW * ANEW; n++) {
		const enum anew order[ANEW] = { n % ANEW, n / ANEW % ANEW, n / (ANEW * ANEW) % ANEW,
						n / (ANEW * ANEW * ANEW) };
		unsigned int once = 0;

		for (unsigned int i = 0; i < ANEW; i++)
			once |= 1u << order[i];
		for (unsigned int more = 0; once == 15 && more < 8; more++) {
			if (made_anew(order, family, old_runs, new_runs, more))
				continue;
			if (!bad++)
				printf("  order %d %d %d %d beside %u others\n", order[0],
				       order[1], order[2], order[3], more);
		}
	}
	return !bad;
}

static void groups_made_anew(void)
{
	result("an interface made anew, both families run: they stay one group",
	       each_order(AF_INET, true, true), "");
	result("the same with one that did not run before",
	       each_order(AF_INET, false, true) && each_order(AF_INET6, false, true), "");
	result("the same with one that does not run after",
	       each_order(AF_INET, true, false) && each_order(AF_INET6, true, false), "");
	result("the same with one that never runs",
	       each_order(AF_INET, false, false) && each_order(AF_INET6, false, false), "");
}

/*
 * What zebra can say of one election while its group's interface changes: a run at a time on an
 * interface, and one entry of what does not run for the name, which is told again with another
 * interface and ends by the name alone
 */
enum turn { RUN_A, RUN_B, END_A, END_B, IDLE_A, IDLE_B, IDLE_END, TURNS };

#define MOST_TURNS 7

/* What there is by the words so far. 0: nothing, else when it was said */
struct course {
	unsigned int run[2], idle[2];
	bool told; /* zebra has an entry of what does not run */
};

static bool may_say(const struct course *c, enum turn t)
{
	switch (t) {
	case RUN_A:
	case RUN_B:
		return !c->run[t - RUN_A];
	case END_A:
	case END_B:
		return c->run[t - END_A];
	case IDLE_A:
	case IDLE_B:
		return !c->run[t - IDLE_A];
	case IDLE_END:
		return c->told;
	case TURNS:
		break;
	}
	return false;
}

static void says(struct course *c, enum turn t, unsigned int when)
{
	const unsigned int at = t % 2;

	parent = t == IDLE_END ? 0 : PARENT + at;
	switch (t) {
	case RUN_A:
	case RUN_B:
		word(ZAPI_VRRP_RUN, 50 + at, AF_INET, 5, false);
		c->run[at] = when;
		c->idle[0] = c->idle[1] = 0;
		break;
	case END_A:
	case END_B:
		word(when % 2 ? ZAPI_VRRP_HELD : ZAPI_VRRP_SHUT, 50 + at, AF_INET, 5, true);
		c->run[at] = 0;
		break;
	case IDLE_A:
	case IDLE_B:
		word(ZAPI_VRRP_IDLE, 0, AF_INET, 5, false);
		c->idle[at] = when;
		c->idle[!at] = 0;
		c->told = true;
		break;
	case IDLE_END:
		word(ZAPI_VRRP_IDLE, 0, AF_INET, 5, true);
		c->idle[0] = c->idle[1] = 0;
		c->told = false;
		break;
	case TURNS:
		break;
	}
}

/* Each entry of the election is one that was said and goes on, and none is missing */
static bool as_said(const struct course *c, bool beside)
{
	const struct vrrp_vrouter *shown = vrrp_group_find("eth0", 5);
	struct list *vrs = hash_to_list(vrrp_vrouters_hash);
	unsigned int want = 0, there = 0, last = 0, is = 0;
	struct vrrp_vrouter *vr;
	struct listnode *ln;
	bool ok = true;

	for (unsigned int at = 0; at < 2; at++) {
		want += !!c->run[at] + !!c->idle[at];
		last = MAX(last, MAX(c->run[at], c->idle[at]));
	}
	for (ALL_LIST_ELEMENTS_RO(vrs, ln, vr)) {
		const unsigned int at = vr->v4->parent - PARENT;
		unsigned int when;

		if (!vr->v4->number && !vr->v4->shut[0])
			continue;
		there++;
		when = at > 1 ? 0 : vr->v4->number ? c->run[at] : c->idle[at];
		ok = ok && when && !(vr->v4->number && vr->v4->shut[0]) &&
		     (!vr->v4->number || vr->v4->number == 50 + at);
		if (vr == shown)
			is = when;
	}
	list_delete(&vrs);
	/* with the other family beside it the group is two for a while, and the later one is shown */
	return ok && there == want && (beside || is == last);
}

/* The words in the order that the digits of nr have. 0: zebra does not say that, -1: wrong */
static int one_course(unsigned int nr, ifindex_t beside)
{
	struct course c = {};
	bool ok = true;

	for (unsigned int i = 0, rest = nr; i < MOST_TURNS; i++, rest /= TURNS) {
		const enum turn t = rest % TURNS;

		if (!may_say(&c, t))
			return 0;
		if (t <= RUN_B)
			c.run[t] = 1;
		else if (t <= END_B)
			c.run[t - END_A] = 0;
		else
			c.told = t != IDLE_END;
	}
	group = "eth0";
	parent = beside;
	if (beside)
		word(ZAPI_VRRP_RUN, 60, AF_INET6, 5, false);
	c = (struct course){};
	for (unsigned int i = 0, rest = nr; i < MOST_TURNS; i++, rest /= TURNS) {
		says(&c, rest % TURNS, i + 1);
		ok = ok && as_said(&c, beside);
	}
	for (enum turn t = END_A; t <= END_B; t++)
		if (may_say(&c, t))
			says(&c, t, MOST_TURNS + 1);
	if (c.told)
		says(&c, IDLE_END, MOST_TURNS + 1);
	parent = beside;
	if (beside)
		word(ZAPI_VRRP_SHUT, 60, AF_INET6, 5, true);
	ok = ok && none();
	group = NULL;
	parent = PARENT;
	said[0] = '\0';
	return ok ? 1 : -1;
}

/* An election runs or does not, on one interface and on another one of the same name */
static void idle_in_each_order(void)
{
	unsigned int all = 1, n_courses = 0, bad = 0;

	for (unsigned int i = 0; i < MOST_TURNS; i++)
		all *= TURNS;
	for (unsigned int nr = 0; nr < all; nr++) {
		for (unsigned int i = 0; i < 3; i++) {
			const int is = one_course(nr, i ? PARENT + i - 1 : 0);

			if (!is)
				break;
			n_courses++;
			if (is < 0 && !bad++)
				printf("  course %u, the other family %u\n", nr, i);
		}
	}
	printf("  %u courses, %u wrong\n", n_courses, bad);
	result("what runs and what does not is what zebra said last, in each order",
	       !bad && n_courses > 10000, "");
}

/* The interface has another name before zebra has ended what runs for the old one */
static void group_renamed(void)
{
	struct interface *ifp = if_get_by_name("lan0", VRF_DEFAULT, VRF_DEFAULT_NAME);

	if_set_index(ifp, PARENT);
	vrrp_ifp_create(ifp);
	group = "eth0";
	word(ZAPI_VRRP_IDLE, 0, AF_INET, 5, false);
	result("a group is shown by the name that it is configured with",
	       strmatch(groups_shown("show vrrp interface eth0 json"), "eth0 5 ") &&
		       strmatch(groups_shown("show vrrp interface lan0 json"), "") &&
		       shows_that("show vrrp summary", "eth0"),
	       "");
	word(ZAPI_VRRP_IDLE, 0, AF_INET, 5, true);
	group = NULL;
	vrrp_ifp_destroy(ifp);
	if_set_index(ifp, IFINDEX_INTERNAL);
	if_delete(&ifp);
	said[0] = '\0';
}

/* The groups on interfaces, which have no set's names */
static void groups(void)
{
	/* neither interface is there */
	parent = 0;
	group = "eth1";
	word(ZAPI_VRRP_IDLE, 0, AF_INET, 5, false);
	group = "eth0";
	word(ZAPI_VRRP_IDLE, 0, AF_INET, 5, false);
	word(ZAPI_VRRP_IDLE, 0, AF_INET6, 5, false);
	word(ZAPI_VRRP_IDLE, 0, AF_INET, 21, false);
	result("groups with one number on two interfaces that are not there",
	       hashcount(vrrp_vrouters_hash) == 3 &&
		       strmatch(groups_shown("show vrrp json"), "eth0 5 eth0 21 eth1 5 "),
	       "");
	result("those of one interface are shown alone",
	       strmatch(groups_shown("show vrrp interface eth1 json"), "eth1 5 "), "");
	result("the text says which group it is",
	       shows_that("show vrrp interface eth1", "eth1 5") &&
		       !shows_that("show vrrp interface eth1", "Services Set") &&
		       shows_that("show vrrp summary", "eth1"),
	       "");
	result("the state has each group once", strmatch(listed(), "eth0 5 eth0 21 eth1 5 "), "");
	result("one that runs nothing has no priority",
	       strmatch(state("eth0", "5", "ipv4/effective-priority"), "-"), "");

	/* zebra has the interface, one family after the other */
	parent = PARENT;
	word(ZAPI_VRRP_RUN, 31, AF_INET, 5, false);
	result("a group that begins to run is the one that did not",
	       hashcount(vrrp_vrouters_hash) == 3 &&
		       strmatch(state("eth0", "5", "ipv4/effective-priority"), "100") &&
		       strmatch(state("eth0", "5", "ipv6/effective-priority"), "-"),
	       "role 31 ");
	word(ZAPI_VRRP_IDLE, 0, AF_INET6, 5, false);
	word(ZAPI_VRRP_RUN, 32, AF_INET6, 5, false);
	result("both families are one group", strmatch(listed(), "eth0 5 eth0 21 eth1 5 "),
	       "role 32 ");
	result("the state of an election",
	       strmatch(state("eth0", "5", "ipv4/skew-time"), "60") &&
		       strmatch(state("eth0", "5", "ipv4/master-advertisement-interval"), "100") &&
		       strmatch(state("eth0", "5", "ipv4/counters/advertisements-sent"), "0") &&
		       strmatch(state("eth0", "5", "ipv4/source-address"), "-"),
	       "");

	/* the interface is made anew, and the runs of the one before have not ended */
	parent = PARENT + 1;
	priority = 90;
	word(ZAPI_VRRP_RUN, 33, AF_INET, 5, false);
	result("a run that ends is not the group's any more",
	       strmatch(listed(), "eth0 5 eth0 21 eth1 5 ") &&
		       strmatch(state("eth0", "5", "ipv4/effective-priority"), "90"),
	       "role 33 ");
	word(ZAPI_VRRP_HELD, 31, AF_INET, 5, true);
	word(ZAPI_VRRP_HELD, 32, AF_INET6, 5, true);
	word(ZAPI_VRRP_HELD, 33, AF_INET, 5, true);
	result("a group goes with its last run", strmatch(listed(), "eth0 21 eth1 5 "),
	       "ended 31 ended 32 ended 33 ");
	parent = PARENT;
	priority = 100;

	for_both = bare = true;
	word(ZAPI_VRRP_RUN, 34, AF_INET6, 5, false);
	result("IPv4 elected for over IPv6 has the state of that election",
	       strmatch(state("eth0", "5", "ipv4/effective-priority"), "100") &&
		       strmatch(state("eth0", "5", "ipv6/effective-priority"), "-"),
	       "role 34 ");
	result("and the show says so, with the family of the advertisements",
	       strmatch(shown_of("v4", "effectivePriority"), "100") &&
		       strmatch(shown_of("v4", "skewTime"), "600") &&
		       strmatch(shown_of("v4", "version"), "3") &&
		       strmatch(shown_of("v4", "advertisementFamily"), "ipv6") &&
		       strmatch(shown_of("v6", "advertisementFamily"), "ipv6"),
	       "");
	for_both = bare = false;
	word(ZAPI_VRRP_HELD, 34, AF_INET6, 5, true);
	word(ZAPI_VRRP_RUN, 36, AF_INET, 5, false);
	result("an election over IPv4 advertises over IPv4",
	       strmatch(shown_of("v4", "advertisementFamily"), "ipv4"), "ended 34 role 36 ");
	word(ZAPI_VRRP_HELD, 36, AF_INET, 5, true);

	/* a set is no group */
	group = NULL;
	word(ZAPI_VRRP_RUN, 35, AF_INET, 5, false);
	result("the state of a gateway of a bridge domain is not here",
	       strmatch(listed(), "eth0 21 eth1 5 "), "ended 36 role 35 ");
	word(ZAPI_VRRP_HELD, 35, AF_INET, 5, true);
	parent = 0;
	group = "eth0";
	word(ZAPI_VRRP_IDLE, 0, AF_INET, 21, true);
	group = "eth1";
	word(ZAPI_VRRP_IDLE, 0, AF_INET, 5, true);
	parent = PARENT;
	group = NULL;
	result("nothing is left of the groups", none() && !listed()[0], "ended 35 ");
}

static bool bound_twice(int family, const char *first, const char *second)
{
	union sockunion a, b, is;
	socklen_t len = sizeof(is);
	int fd = socket(family, SOCK_RAW, IPPROTO_VRRP), on = 1;
	bool ok;

	if (fd < 0 && errno == EPERM && !unshare(CLONE_NEWUSER | CLONE_NEWNET))
		fd = socket(family, SOCK_RAW, IPPROTO_VRRP);
	if (fd < 0) {
		printf("  no raw socket here: %s\n", safe_strerror(errno));
		return true;
	}
	/* the addresses are on no interface of a new network namespace */
	if (family == AF_INET)
		(void)setsockopt(fd, IPPROTO_IP, IP_FREEBIND, &on, sizeof(on));
	else
		(void)setsockopt(fd, IPPROTO_IPV6, IPV6_FREEBIND, &on, sizeof(on));
	(void)str2sockunion(first, &a);
	(void)str2sockunion(second, &b);
	ok = !bind(fd, &a.sa, sockunion_sizeof(&a)) && !bind(fd, &a.sa, sockunion_sizeof(&a)) &&
	     !bind(fd, &b.sa, sockunion_sizeof(&b)) && !getsockname(fd, &is.sa, &len) &&
	     sockunion_same(&is, &b);
	if (!ok)
		printf("  %s\n", safe_strerror(errno));
	close(fd);
	return ok;
}

int main(int argc, char **argv)
{
	struct vrrp_vrouter *vr;

	setvbuf(stdout, NULL, _IOLBF, 0);
	master = event_master_create("test");
	vrrp_init();
	cmd_init(1);
	vty_init(master, false);
	vrrp_vty_init();
	(void)vrf_get(VRF_DEFAULT, VRF_DEFAULT_NAME);

	word(ZAPI_VRRP_RUN, 1, AF_INET, 2, false);
	word(ZAPI_VRRP_RUN, 2, AF_INET6, 2, false);
	vr = router();
	result("two families of a gateway are one virtual router",
	       vr && vr->v4->number == 1 && vr->v6->number == 2 && listcount(vr->v4->addrs) == 1 &&
		       listcount(vr->v6->addrs) == 1 && !vr->v4->shut[0],
	       "role 1 role 2 ");
	word(ZAPI_VRRP_HELD, 1, AF_INET, 2, true);
	result("one of them ends, the other goes on",
	       router() && !router()->v4->number && router()->v6->number == 2, "ended 1 ");
	word(ZAPI_VRRP_SHUT, 9, AF_INET, 2, true);
	result("a word for a run that is over is nothing", router() != NULL, "");

	word(ZAPI_VRRP_IDLE, 0, AF_INET, 2, false);
	vr = router();
	result("one that does not run is shown beside it with its reason",
	       vr && !strcmp(vr->v4->shut, "admin-state disable") && !vr->v4->number &&
		       listcount(vr->v4->addrs) == 1 && vr->v6->number == 2,
	       "");
	word(ZAPI_VRRP_IDLE, 0, AF_INET, 2, false);
	result("told of once more it is there once",
	       router() && listcount(router()->v4->addrs) == 1, "");
	vrrp_words_session();
	result("a new session: what runs is told, what does not is zebra's to say",
	       router() && !router()->v4->shut[0] && router()->v6->number == 2,
	       "runs 2 web//gw/ipv6 session ");
	word(ZAPI_VRRP_HELD, 2, AF_INET6, 2, true);
	result("the virtual router goes with its last run", none(), "ended 2 ");

	word(ZAPI_VRRP_IDLE, 0, AF_INET, 2, false);
	word(ZAPI_VRRP_IDLE, 0, AF_INET6, 2, false);
	result("a gateway of which nothing runs", router() && router()->v6->shut[0], "");
	word(ZAPI_VRRP_IDLE, 0, AF_INET, 3, false);
	result("one with another number is another virtual router",
	       hashcount(vrrp_vrouters_hash) == 2, "");
	word(ZAPI_VRRP_IDLE, 0, AF_INET, 2, false);
	word(ZAPI_VRRP_RUN, 3, AF_INET, 2, false);
	word(ZAPI_VRRP_IDLE, 0, AF_INET, 2, true);
	result("a run takes the place of what did not run",
	       router() && router()->v4->number == 3 && !router()->v4->shut[0] &&
		       listcount(router()->v4->addrs) == 1,
	       "role 3 ");
	vrrp_words_session();
	result("a session with both", router() && !router()->v6->shut[0],
	       "runs 3 web//gw/ipv4 session ");

	word(ZAPI_VRRP_HELD, 3, AF_INET, 2, true);
	said[0] = '\0';
	for_both = true;
	word(ZAPI_VRRP_RUN, 6, AF_INET6, 2, false);
	for_both = false;
	result("an election for both families has the addresses of both",
	       shows_address("v4", "10.0.0.1") && shows_address("v6", "2001:db8::1"), "role 6 ");
	word(ZAPI_VRRP_RUN, 3, AF_INET, 2, false);
	word(ZAPI_VRRP_HELD, 6, AF_INET6, 2, true);
	result("it ends behind the start of one for IPv4: that one keeps its address",
	       shows_address("v4", "10.0.0.1") && shows_address("v6", NULL), "role 3 ended 6 ");
	ipv4 = "10.0.0.2/24";
	for_both = true;
	word(ZAPI_VRRP_RUN, 7, AF_INET6, 2, false);
	for_both = false;
	word(ZAPI_VRRP_HELD, 3, AF_INET, 2, true);
	result("one for both families begins before the one for IPv4 ends: it has its own alone",
	       shows_address("v4", "10.0.0.2") && shows_address("v6", "2001:db8::1"),
	       "role 7 ended 3 ");
	word(ZAPI_VRRP_HELD, 7, AF_INET6, 2, true);
	ipv4 = "10.0.0.1/24";
	said[0] = '\0';

	a_backup();
	a_master();
	groups();
	groups_made_anew();
	idle_in_each_order();
	group_renamed();
	not_running();
	word(ZAPI_VRRP_RUN, 3, AF_INET, 2, false);
	said[0] = '\0';

	vrrp_words_end(gone);
	result("an end waits for the last word", !n_gone, "ends 0 ");
	word(ZAPI_VRRP_HELD, 3, AF_INET, 2, true);
	result("and goes on behind it", n_gone == 1 && none(), "ended 3 ");

	/* zebra has said no last word, vrrpd ends all the same */
	word(ZAPI_VRRP_RUN, 4, AF_INET, 2, false);
	word(ZAPI_VRRP_IDLE, 0, AF_INET6, 2, false);
	word(ZAPI_VRRP_IDLE, 0, AF_INET6, 4, false);
	said[0] = '\0';
	vrrp_fini();
	result("nothing is left behind the end", true, "ended 4 ");

	result("a raw socket takes another address without being made anew",
	       bound_twice(AF_INET, "192.0.2.1", "192.0.2.2") &&
		       bound_twice(AF_INET6, "2001:db8::1", "2001:db8::2"),
	       "");

	printf("end.\n");
	/* what lib has of the commands and the interfaces stays */
	_exit(failed);
}
