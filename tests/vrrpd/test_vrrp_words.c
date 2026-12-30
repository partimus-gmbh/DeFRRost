// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What vrrpd makes of zebra's words: which virtual routers there are, what it says of each
 * run and when one is over. zebra is made here, no interface is known, so nothing is sent.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/darr.h"
#include "lib/frrevent.h"
#include "lib/hash.h"
#include "lib/linklist.h"
#include "lib/memory.h"
#include "lib/privs.h"

#include "vrrpd/vrrp.h"
#include "vrrpd/vrrp_words.h"
#include "vrrpd/vrrp_zebra.h"

/* what vrrpd/vrrp_main.c has for the rest of vrrpd */
struct zebra_privs_t vrrp_privs;
struct event_loop *master;
DEFINE_MGROUP(VRRPD, "vrrpd");

__typeof__(vrrp_zebra_report) __wrap_vrrp_zebra_report;
__typeof__(vrrp_zebra_subscribe) __wrap_vrrp_zebra_subscribe;
__typeof__(vrrp_zebra_is_there) __wrap_vrrp_zebra_is_there;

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

static void word(enum zapi_vrrp_word_kind kind, uint32_t run, int family, uint8_t vrid, bool ends)
{
	struct zapi_vrrp_word w = {
		.kind = kind,
		.parent = PARENT,
		.run = run,
		.ends = ends,
		.what = { .family = family,
			  .vrid = vrid,
			  .n = 1,
			  .version = 3,
			  .priority = 100,
			  .interval = 100 },
	};
	struct prefix p;

	snprintfrr(w.what.name, sizeof(w.what.name), "web//gw/ipv%u", family == AF_INET ? 4 : 6);
	strlcpy(w.what.vpls, "web", sizeof(w.what.vpls));
	strlcpy(w.what.set, "gw", sizeof(w.what.set));
	strlcpy(w.reason, "admin-state disable", sizeof(w.reason));
	(void)str2prefix(family == AF_INET ? "10.0.0.1/24" : "2001:db8::1/64", &p);
	*darr_append(w.what.leg[0].addrs) = p;
	w.what.leg[0].ifindex = 8;
	if (for_both) {
		(void)str2prefix("10.0.0.1/24", &p);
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

int main(int argc, char **argv)
{
	struct vrrp_vrouter *vr;

	master = event_master_create("test");
	vrrp_init();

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
	       listcount(router()->v4->addrs) == 1 && listcount(router()->v6->addrs) == 1,
	       "role 6 ");
	word(ZAPI_VRRP_RUN, 3, AF_INET, 2, false);
	word(ZAPI_VRRP_HELD, 6, AF_INET6, 2, true);
	result("it ends behind the start of one for IPv4: that one keeps its address",
	       listcount(router()->v4->addrs) == 1 && !listcount(router()->v6->addrs),
	       "role 3 ended 6 ");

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

	printf("end.\n");
	return failed;
}
