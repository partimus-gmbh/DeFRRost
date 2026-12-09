// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The apply of model settings that act outside the sessions, on trees of
 * the real schema committed as the backend runs them:
 * - install-interface of the flowspec families of l3vpn default: the
 *   interfaces of each family in the instance (bgpd/bgp_pbr.h), set,
 *   changed, removed and after a cold start, and the iptable entries
 *   bgpd holds sent again with the new list (bgp_send_pbr_iptable() is
 *   a stand-in that writes down what it is asked to send).
 */

#include <zebra.h>

#include "hash.h"
#include "printfrr.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_pbr.h"

#include "tests/bgpd/test_bgp_model_process.h"

static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* The BGP of l3vpn default with AS 65001 and body. */
#define BGP(body)                                                                                 \
	"{\"frr-services:services\":{\"l3vpn\":[{\"name\":\"default\",\"frr-bgp:bgp\":{"          \
	"\"autonomous-system\":65001" body "}}]}}"
#define AF(body)   ",\"address-family\":{" body "}"
#define FS4(names) "\"ipv4-flowspec\":{\"install-interface\":[" names "]}"
#define FS6(names) "\"ipv6-flowspec\":{\"install-interface\":[" names "]}"

/* The interfaces of afi in the default instance: "NAME;" each, in order. */
static const char *interfaces_of(afi_t afi)
{
	static char buf[256];
	struct bgp *bgp = bgp_get_default();
	struct bgp_pbr_interface_head *head;
	struct bgp_pbr_interface *pbr_if;
	size_t len = 0;

	buf[0] = '\0';
	if (!bgp || !bgp->bgp_pbr_cfg)
		return "(no instance)";
	head = afi == AFI_IP ? &bgp->bgp_pbr_cfg->ifaces_by_name_ipv4
			     : &bgp->bgp_pbr_cfg->ifaces_by_name_ipv6;
	RB_FOREACH (pbr_if, bgp_pbr_interface_head, head)
		len += snprintfrr(buf + len, sizeof(buf) - len, "%s;", pbr_if->name);
	return buf;
}

static void interfaces_due(const char *name, const char *want4, const char *want6)
{
	char got4[256];
	const char *got6;
	bool ok;

	strlcpy(got4, interfaces_of(AFI_IP), sizeof(got4));
	got6 = interfaces_of(AFI_IP6);
	ok = strmatch(got4, want4) && strmatch(got6, want6);
	if (!ok)
		printf("IPv4 \"%s\" (want \"%s\"), IPv6 \"%s\" (want \"%s\")\n", got4, want4, got6,
		       want6);
	check(name, ok);
}

/* What bgp_send_pbr_iptable() was asked: "add|del FAMILY [NAME,...];" each. */
static char sent[1024];

extern void __wrap_bgp_send_pbr_iptable(struct bgp_pbr_action *pba, struct bgp_pbr_match *pbm,
					bool install);

void __wrap_bgp_send_pbr_iptable(struct bgp_pbr_action *pba, struct bgp_pbr_match *pbm,
				 bool install)
{
	afi_t afi = pbm->family == AF_INET ? AFI_IP : AFI_IP6;
	size_t len = strlen(sent);

	snprintfrr(sent + len, sizeof(sent) - len, "%s %s [%s];", install ? "add" : "del",
		   afi2str(afi), interfaces_of(afi));
	if (install)
		pba->refcnt++;
}

static void sent_due(const char *name, const char *want)
{
	bool ok = strmatch(sent, want);

	if (!ok)
		printf("sent \"%s\" (want \"%s\")\n", sent, want);
	check(name, ok);
	sent[0] = '\0';
}

static void flowspec_cases(void)
{
	char live4[256], live6[256];

	check("flowspec: a tree without the families is taken", model_committed(BGP("")));
	interfaces_due("flowspec: no family, every interface", "", "");

	check("flowspec: an interface of IPv4 is taken", model_committed(BGP(AF(FS4("\"eth0\"")))));
	interfaces_due("flowspec: the interface of IPv4, IPv6 every interface", "eth0;", "");

	model_committed(BGP(AF(FS4("\"eth1\",\"eth0\"") "," FS6("\"eth2\""))));
	interfaces_due("flowspec: two of IPv4 and one of IPv6", "eth0;eth1;", "eth2;");

	model_committed(BGP(AF(FS4("\"eth1\"") "," FS6("\"eth2\""))));
	interfaces_due("flowspec: one of IPv4 taken out", "eth1;", "eth2;");

	model_committed(BGP(AF(FS4("\"eth3\"") "," FS6("\"eth2\""))));
	interfaces_due("flowspec: the one of IPv4 replaced", "eth3;", "eth2;");

	model_committed(BGP(AF("\"ipv4-flowspec\":{}," FS6("\"eth2\""))));
	interfaces_due("flowspec: the list of IPv4 removed, IPv6 kept", "", "eth2;");

	model_committed(BGP(""));
	interfaces_due("flowspec: the families removed, every interface", "", "");

	model_committed(BGP(AF(FS4("\"eth0\",\"eth1\"") "," FS6("\"eth2\""))));
	strlcpy(live4, interfaces_of(AFI_IP), sizeof(live4));
	strlcpy(live6, interfaces_of(AFI_IP6), sizeof(live6));
	model_committed(NULL);
	check("flowspec: the instance ends with the tree", bgp_get_default() == NULL);
	model_committed(BGP(AF(FS4("\"eth0\",\"eth1\"") "," FS6("\"eth2\""))));
	interfaces_due("flowspec: a cold start equals the live change", live4, live6);
	model_committed(NULL);
}

/*
 * The iptable entries bgpd holds: one of IPv4 that zebra has, one of
 * IPv4 sent and not (yet) installed, one of IPv6 that zebra has. They
 * stand in the instance's table of matches for the commits of the case
 * and leave it before the instance ends.
 */
static void resend_cases(void)
{
	struct bgp_pbr_action action = {};
	struct bgp_pbr_match in4 = {}, out4 = {}, in6 = {};
	struct bgp *bgp;

	model_committed(BGP(AF(FS4("\"eth0\""))));
	bgp = bgp_get_default();
	assert(bgp && bgp->pbr_match_hash);
	action.bgp = bgp;
	action.refcnt = 2;
	in4.family = AF_INET;
	in4.unique = 1;
	in4.installed = true;
	in4.installed_in_iptable = true;
	in4.action = &action;
	out4 = in4;
	out4.unique = 2;
	out4.pkt_len_min = 100;
	out4.installed_in_iptable = false;
	in6 = in4;
	in6.family = AF_INET6;
	in6.unique = 3;
	hash_get(bgp->pbr_match_hash, &in4, hash_alloc_intern);
	hash_get(bgp->pbr_match_hash, &out4, hash_alloc_intern);
	hash_get(bgp->pbr_match_hash, &in6, hash_alloc_intern);
	sent[0] = '\0';

	model_committed(BGP(AF(FS4("\"eth0\""))));
	sent_due("resend: the same list sends nothing", "");

	model_committed(BGP(AF(FS4("\"eth1\""))));
	sent_due("resend: a changed list of IPv4 takes its installed entry down and sends both",
		 "del IPv4 [eth0;];add IPv4 [eth1;];add IPv4 [eth1;];");
	check("resend: the entry taken down is no longer installed",
	      !in4.installed_in_iptable && !out4.installed_in_iptable && in6.installed_in_iptable);
	check("resend: each entry sent holds the action once more", action.refcnt == 3);

	in4.installed_in_iptable = true;
	model_committed(BGP(""));
	sent_due("resend: the list removed sends the entries for every interface",
		 "del IPv4 [eth1;];add IPv4 [];add IPv4 [];");

	in4.installed_in_iptable = true;
	out4.installed_in_iptable = true;
	model_committed(BGP(AF(FS6("\"eth2\""))));
	sent_due("resend: a list of IPv6 sends the entry of IPv6 alone",
		 "del IPv6 [];add IPv6 [eth2;];");

	hash_release(bgp->pbr_match_hash, &in4);
	hash_release(bgp->pbr_match_hash, &out4);
	hash_release(bgp->pbr_match_hash, &in6);
	model_committed(NULL);
}

int main(void)
{
	setvbuf(stdout, NULL, _IONBF, 0);
	model_process_startup();

	flowspec_cases();
	resend_cases();

	printf("end.\n");
	model_process_shutdown();
	return failed;
}
