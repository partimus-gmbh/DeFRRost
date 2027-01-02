// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * What the holds of bgpd and the end of its instances cost with many
 * tenants: as much for each tenant of a hundred as for each of ten.
 *
 * Counted are the entries passed in searches of a list and the calls that
 * look for one route-target in a list of them, and at the end of the
 * process the holds that publish and the walks of the VPN table they ask
 * for.
 *
 * The fixture, made by a commit: vrf default with BGP 65001 that keeps
 * only the VPN routes somebody imports, and N tenants, each with a
 * route-target of its own to export and one to import. Their VRFs do not
 * exist: each gets a VRF ID by hand, so that it imports. Each N has a
 * process of its own.
 */

#include <zebra.h>

#include <sys/wait.h>

#include "linklist.h"
#include "memory.h"
#include "printfrr.h"
#include "vrf.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_evpn_hold.h"
#include "bgpd/bgp_leak_hold.h"
#include "bgpd/bgp_mplsvpn.h"

#include "tests/bgpd/test_bgp_instances_end.h"
#include "tests/bgpd/test_bgp_model_process.h"
#include "tests/helpers/c/fork_alone.h"

#define FAKE_VRF_ID 4242
#define TENANTS_MAX 100
/* passed or asked for each tenant, whatever their number: a few families, each a few times */
#define EACH 6

static unsigned int passed, rts_asked, holds, table_walks;

struct listnode *__wrap_listnode_lookup(struct list *list, const void *data)
{
	struct listnode *node;

	for (node = listhead(list); node; node = listnextnode(node)) {
		passed++;
		if (listgetdata(node) == data)
			return node;
	}
	return NULL;
}

bool __wrap_ecommunity_include_one(struct ecommunity *ecom, uint8_t *ptr)
{
	rts_asked++;
	return __real_ecommunity_include_one(ecom, ptr);
}

/* the outermost hold is the one whose release publishes */
void __wrap_vpn_leak_hold_take(void)
{
	holds += !vpn_leak_held();
	__real_vpn_leak_hold_take();
}

void __wrap_vpn_leak_no_retain(struct bgp *to_bgp, struct bgp *vpn_from, afi_t afi)
{
	table_walks++;
	__real_vpn_leak_no_retain(to_bgp, vpn_from, afi);
}

void __wrap_vpn_leak_accept_own_recheck(struct bgp *bgp_vpn, afi_t afi)
{
	table_walks++;
	__real_vpn_leak_accept_own_recheck(bgp_vpn, afi);
}

static int failed;
static int tenants;

static void counts_start(void)
{
	passed = rts_asked = holds = table_walks = 0;
}

static void due(const char *name, const char *what, unsigned int got, unsigned int most)
{
	bool ok = got <= most;

	printf("%d tenants, %s, %s: %s\n", tenants, name, what, ok ? "OK" : "failed");
	if (!ok) {
		printf("  %u, at most %u expected\n", got, most);
		failed = 1;
	}
}

static void due_each(const char *name)
{
	due(name, "entries passed in lists", passed, EACH * tenants);
	due(name, "route-targets looked for", rts_asked, EACH * tenants);
}

static char text[64 * 1024];
static size_t text_len;

static void text_add(const char *fmt, ...) PRINTFRR(1, 2);

static void text_add(const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	text_len += vsnprintfrr(text + text_len, sizeof(text) - text_len, fmt, ap);
	va_end(ap);
	assert(text_len < sizeof(text));
}

/* The tree with every tenant, their route-targets from rt on. */
static void commit_tree(int rt)
{
	int i;

	text_len = 0;
	text_add("{\"frr-vrf:vrf\":[{\"name\":\"default\",\"type\":\"shared\",");
	text_add("\"frr-bgp:bgp\":{\"autonomous-system\":65001,\"address-family\":");
	text_add("{\"ipv4-vpn\":{\"retain-all-vpn-routes\":false}}}}");
	for (i = 1; i <= tenants; i++) {
		text_add(",{\"name\":\"v%d\",\"type\":\"tenant\",\"linux-vrf\":\"v%d\",", i, i);
		text_add("\"frr-bgp:bgp\":{\"autonomous-system\":65001,\"address-family\":");
		text_add("{\"ipv4-unicast\":{\"vpn-leaking\":{\"import-from-vpn\":true,");
		text_add("\"export-route-target\":{\"as2\":[");
		text_add("{\"global-admin\":65001,\"local-admin\":%d}]},", rt + i);
		text_add("\"import-route-target\":{\"as2\":[");
		text_add("{\"global-admin\":65002,\"local-admin\":%d}]}}}}}}", rt + i);
	}
	text_add("]}");
	if (!model_committed(text)) {
		printf("refused: %s\n", model_refusal());
		_exit(2);
	}
}

static void vrf_ids(bool known)
{
	struct listnode *node;
	struct bgp *bgp;
	vrf_id_t id = FAKE_VRF_ID;

	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp))
		if (bgp->inst_type == BGP_INSTANCE_TYPE_VRF)
			bgp->vrf_id = known ? id++ : VRF_UNKNOWN;
}

static int run(void)
{
	struct listnode *node;
	struct bgp *bgp;

	model_process_startup();
	commit_tree(1000);
	assert((int)listcount(bm->bgp) == tenants + 1);
	vrf_ids(true);

	counts_start();
	vpn_leak_hold_take();
	vpn_leak_hold_release();
	due_each("a leak hold that changes nothing");

	counts_start();
	vpn_leak_hold_take();
	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp))
		vpn_leak_hold_note(bgp, AFI_IP, BGP_VPN_POLICY_DIR_FROMVPN, true, false);
	vpn_leak_hold_release();
	due_each("a leak hold that installs every import");

	counts_start();
	bgp_evpn_hold_take();
	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp))
		bgp_evpn_hold_note(bgp, NULL, BGP_EVPN_HOLD_VRF_INSTALL);
	bgp_evpn_hold_release();
	due_each("an EVPN hold that installs every tenant");

	counts_start();
	commit_tree(2000);
	due_each("a commit with other route-targets");

	/* the process ends */
	counts_start();
	bgp_instances_end();
	due_each("the end of the process");
	due("the end of the process", "holds that publish", holds, 1);
	due("the end of the process", "walks of the VPN table", table_walks, 0);
	due("the end of the process", "instances left", listcount(bm->bgp), 0);
	return failed;
}

int main(void)
{
	static const int sizes[] = { 1, 10, TENANTS_MAX };
	int status, result = 0;
	unsigned int i;
	pid_t pid;

	for (i = 0; i < array_size(sizes); i++) {
		fflush(NULL);
		pid = fork_alone();
		assert(pid >= 0);
		if (pid == 0) {
			tenants = sizes[i];
			status = run();
			fflush(NULL);
			_exit(status);
		}
		if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status) || WEXITSTATUS(status))
			result = 1;
	}
	return result;
}
