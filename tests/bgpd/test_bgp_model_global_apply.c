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
 *   a stand-in that writes down what it is asked to send);
 * - mrt-dump of all-instances: the dump of each kind (bgpd/bgp_dump.h),
 *   its file, its interval and timestamp resolution, set, changed,
 *   removed and after a cold start, a commit that leaves it alone, and
 *   the refusal of a kind without a path;
 * - snmp of all-instances: the notifications of each MIB, on, off, their
 *   defaults, removed and after a cold start, and the AgentX subagent:
 *   refused without the snmp module, started once through the hook the
 *   module registers (a stand-in here), kept on when the leaf goes false.
 */

#include <zebra.h>

#include "hash.h"
#include "lib/libagentx.h"
#include "printfrr.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_dump.h"
#include "bgpd/bgp_pbr.h"

#include "tests/bgpd/test_bgp_model_process.h"

static int failed;

/* tmpl with each %s in it replaced by value: the templates are data */
static void fill(char *out, size_t size, const char *tmpl, const char *value)
{
	size_t len = 0;

	for (; *tmpl && len + 1 < size; tmpl++) {
		if (tmpl[0] == '%' && tmpl[1] == 's') {
			len += strlcpy(out + len, value, size - len);
			if (len >= size)
				len = size - 1;
			tmpl++;
			continue;
		}
		out[len++] = *tmpl;
	}
	out[len] = '\0';
}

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

/* /frr-bgp:bgp with all-instances body. */
#define ALL(body) "{\"frr-bgp:bgp\":{\"all-instances\":{" body "}}}"

static char mrt_dir[] = "/tmp/test_bgp_mrt_XXXXXX";
static char mrt_json[1024];

/* all-instances with mrt-dump body, every %s of body the directory of the case. */
static const char *mrt_tree(const char *tmpl, const char *more)
{
	char body[768];

	fill(body, sizeof(body), tmpl, mrt_dir);
	snprintfrr(mrt_json, sizeof(mrt_json),
		   "{\"frr-bgp:bgp\":{\"all-instances\":{%s\"mrt-dump\":{%s}}}}", more, body);
	return mrt_json;
}

/* The dump of type's kind: "TYPE NAME INTERVAL", NAME without the directory, "-" for none. */
static const char *dump_of(enum bgp_dump_type type)
{
	static char buf[PATH_MAX + 64];
	enum bgp_dump_type running;
	unsigned int interval;
	const char *path = bgp_dump_get(type, &running, &interval);
	size_t dir = strlen(mrt_dir) + 1;

	if (!path)
		return "-";
	snprintfrr(buf, sizeof(buf), "%d %s %u", running,
		   strlen(path) > dir && !strncmp(path, mrt_dir, dir - 1) ? path + dir : path,
		   interval);
	return buf;
}

static void dumps_due(const char *name, const char *all, const char *updates, const char *table)
{
	char got_all[PATH_MAX + 64], got_updates[PATH_MAX + 64];
	const char *got_table;
	bool ok;

	strlcpy(got_all, dump_of(BGP_DUMP_ALL), sizeof(got_all));
	strlcpy(got_updates, dump_of(BGP_DUMP_UPDATES), sizeof(got_updates));
	got_table = dump_of(BGP_DUMP_ROUTES);
	ok = strmatch(got_all, all) && strmatch(got_updates, updates) && strmatch(got_table, table);
	if (!ok)
		printf("all \"%s\" updates \"%s\" table \"%s\"\n", got_all, got_updates, got_table);
	check(name, ok);
}

static bool file_there(const char *name)
{
	char path[PATH_MAX];

	snprintfrr(path, sizeof(path), "%s/%s", mrt_dir, name);
	return access(path, F_OK) == 0;
}

static void file_gone(const char *name)
{
	char path[PATH_MAX];

	snprintfrr(path, sizeof(path), "%s/%s", mrt_dir, name);
	unlink(path);
}

#define ALL_MSG(more) "\"all-messages\":{\"path\":\"%s/all\"" more "}"
#define UPDATES(more) "\"updates\":{\"path\":\"%s/upd\"" more "}"
#define TABLE(more)   "\"routing-table\":{\"path\":\"%s/rib\"" more "}"

static void mrt_cases(void)
{
	char live[3][PATH_MAX + 64];

	assert(mkdtemp(mrt_dir));

	check("mrt: a tree without dumps is taken", model_committed(ALL("")));
	dumps_due("mrt: no dump of any kind", "-", "-", "-");

	check("mrt: a dump of all messages is taken", model_committed(mrt_tree(ALL_MSG(""), "")));
	dumps_due("mrt: the dump of all messages runs", "0 all 0", "-", "-");
	check("mrt: its file is open", file_there("all"));

	file_gone("all");
	model_committed(mrt_tree(ALL_MSG(""), "\"input-queue-limit\":500,"));
	dumps_due("mrt: another setting leaves the dump", "0 all 0", "-", "-");
	check("mrt: and does not open its file again", !file_there("all"));

	model_committed(mrt_tree(ALL_MSG(",\"extended-timestamp\":true"), ""));
	dumps_due("mrt: extended timestamps", "1 all 0", "-", "-");
	check("mrt: the changed dump opens its file again", file_there("all"));

	model_committed(
		mrt_tree(ALL_MSG(",\"extended-timestamp\":true,\"interval\":3600") "," UPDATES(
				 ",\"interval\":600") "," TABLE(""),
			 ""));
	dumps_due("mrt: an interval, the updates and the table", "1 all 3600", "2 upd 600",
		  "4 rib 0");
	check("mrt: the files of the updates and the table are open",
	      file_there("upd") && file_there("rib"));

	model_committed(mrt_tree(UPDATES("") "," TABLE(",\"interval\":60"), ""));
	dumps_due("mrt: the dump of all messages removed, the others changed", "-", "2 upd 0",
		  "4 rib 60");

	model_committed(mrt_tree(ALL_MSG(",\"interval\":3600") "," UPDATES("") "," TABLE(""), ""));
	memcpy(live[0], dump_of(BGP_DUMP_ALL), sizeof(live[0]));
	memcpy(live[1], dump_of(BGP_DUMP_UPDATES), sizeof(live[1]));
	memcpy(live[2], dump_of(BGP_DUMP_ROUTES), sizeof(live[2]));
	model_committed(NULL);
	dumps_due("mrt: the empty tree ends every dump", "-", "-", "-");
	model_committed(mrt_tree(ALL_MSG(",\"interval\":3600") "," UPDATES("") "," TABLE(""), ""));
	dumps_due("mrt: a cold start equals the live change", live[0], live[1], live[2]);

	check("mrt: an interval without a path is refused",
	      !model_committed(ALL("\"mrt-dump\":{\"updates\":{\"interval\":60}}")) &&
		      strstr(model_refusal(), "all-instances/mrt-dump/updates: interval"));
	check("mrt: extended timestamps without a path are refused",
	      !model_committed(
		      ALL("\"mrt-dump\":{\"all-messages\":{\"extended-timestamp\":true}}")) &&
		      strstr(model_refusal(),
			     "all-instances/mrt-dump/all-messages: extended-timestamp"));
	dumps_due("mrt: a refused tree leaves the dumps", live[0], live[1], live[2]);

	model_committed(NULL);
	file_gone("all");
	file_gone("upd");
	file_gone("rib");
	rmdir(mrt_dir);
}

/* The notifications sent: "4273 4382 v2" each that is on, "-" for none. */
static const char *traps_of(void)
{
	static char buf[32];

	snprintfrr(buf, sizeof(buf), "%s%s%s",
		   CHECK_FLAG(bm->options, BGP_OPT_TRAPS_RFC4273) ? "4273 " : "",
		   CHECK_FLAG(bm->options, BGP_OPT_TRAPS_RFC4382) ? "4382 " : "",
		   CHECK_FLAG(bm->options, BGP_OPT_TRAPS_BGP4MIBV2) ? "v2 " : "");
	if (!buf[0])
		strlcpy(buf, "-", sizeof(buf));
	return buf;
}

static void traps_due(const char *name, const char *want)
{
	bool ok = strmatch(traps_of(), want);

	if (!ok)
		printf("traps \"%s\" (want \"%s\")\n", traps_of(), want);
	check(name, ok);
}

/* The start of the subagent as the snmp module registers it: counted. */
static int agentx_starts;

static int agentx_start(void)
{
	agentx_starts++;
	agentx_enabled = true;
	return 0;
}

#define TRAPS(body) "\"snmp\":{\"traps\":{" body "}}"

static void snmp_cases(void)
{
	char live[32];

	check("snmp: a tree without snmp is taken", model_committed(ALL("")));
	traps_due("snmp: the defaults, BGP4-MIB and MPLS-L3VPN-STD-MIB", "4273 4382 ");

	model_committed(ALL(TRAPS("\"rfc4273\":false")));
	traps_due("snmp: rfc4273 off", "4382 ");
	model_committed(ALL(TRAPS("\"rfc4273\":true")));
	traps_due("snmp: rfc4273 on", "4273 4382 ");
	model_committed(ALL(TRAPS("\"rfc4382\":false")));
	traps_due("snmp: rfc4382 off", "4273 ");
	model_committed(ALL(TRAPS("\"rfc4382\":true")));
	traps_due("snmp: rfc4382 on", "4273 4382 ");
	model_committed(ALL(TRAPS("\"bgp4-mibv2\":true")));
	traps_due("snmp: bgp4-mibv2 on", "4273 4382 v2 ");
	model_committed(ALL(TRAPS("\"bgp4-mibv2\":false")));
	traps_due("snmp: bgp4-mibv2 off", "4273 4382 ");

	model_committed(ALL(TRAPS("\"rfc4273\":false,\"rfc4382\":false")));
	traps_due("snmp: every notification off", "-");
	model_committed(ALL(TRAPS("\"rfc4273\":false,\"bgp4-mibv2\":true")));
	traps_due("snmp: one turned on, one back to its default, one off", "4382 v2 ");
	model_committed(
		ALL("\"input-queue-limit\":500," TRAPS("\"rfc4273\":false,\"bgp4-mibv2\":true")));
	traps_due("snmp: another setting leaves them", "4382 v2 ");
	model_committed(ALL(""));
	traps_due("snmp: removed, back to the defaults", "4273 4382 ");

	model_committed(ALL(TRAPS("\"rfc4382\":false,\"bgp4-mibv2\":true")));
	strlcpy(live, traps_of(), sizeof(live));
	model_committed(NULL);
	traps_due("snmp: the empty tree, the defaults", "4273 4382 ");
	model_committed(ALL(TRAPS("\"rfc4382\":false,\"bgp4-mibv2\":true")));
	traps_due("snmp: a cold start equals the live change", live);

	check("snmp: agentx false is taken without the module",
	      model_committed(ALL("\"snmp\":{\"agentx\":false}")));
	check("snmp: agentx true is refused without the module",
	      !model_committed(ALL("\"snmp\":{\"agentx\":true}")) &&
		      strstr(model_refusal(), "all-instances/snmp/agentx"));
	check("snmp: the refused tree started nothing", !agentx_enabled);

	hook_register(agentx_cli_enabled, agentx_start);
	check("snmp: agentx true is taken with the module",
	      model_committed(ALL("\"snmp\":{\"agentx\":true}")));
	check("snmp: it starts the subagent once", agentx_starts == 1 && agentx_enabled);
	model_committed(ALL("\"input-queue-limit\":500,\"snmp\":{\"agentx\":true}"));
	check("snmp: a second commit does not start it again", agentx_starts == 1);
	model_committed(ALL("\"snmp\":{\"agentx\":false}"));
	check("snmp: agentx false leaves it on", agentx_starts == 1 && agentx_enabled);
	model_committed(ALL("\"snmp\":{\"agentx\":true}"));
	check("snmp: true again starts nothing more", agentx_starts == 1);
	hook_unregister(agentx_cli_enabled, agentx_start);
	agentx_enabled = false;
	model_committed(NULL);
}

int main(void)
{
	setvbuf(stdout, NULL, _IONBF, 0);
	model_process_startup();
	traps_due("snmp: bgpd starts with the default notifications", "4273 4382 ");

	flowspec_cases();
	resend_cases();
	mrt_cases();
	snmp_cases();

	printf("end.\n");
	model_process_shutdown();
	return failed;
}
