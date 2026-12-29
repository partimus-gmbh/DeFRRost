// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The prefix-lists of Auto-RP. The groups that a mapping agent announces for
 * an RP are a list that pimd makes. It belongs to the PIM instance that
 * learned the RP: another instance that learns the same address has its own,
 * and it is no list of the configuration. While the RP is announced again and
 * again nobody finds it without its groups. A candidate RP announces the
 * groups of a list of the configuration, whatever the length of its name.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "command.h"
#include "frrevent.h"
#include "printfrr.h"
#include "privs.h"

/* the functions under test are static there */
#include "pimd/pim_autorp.c"

#include "pimd/pim_sock.h"

#define RP_ADDRESS   "10.0.0.1"
#define LEARNED_LIST "__AUTORP_" RP_ADDRESS "__"
#define LONG_LIST    "groups-of-the-second-rendezvous-point-of-site-1"

struct zebra_privs_t pimd_privs;
static struct pim_router test_router;
struct pim_router *router = &test_router;

static int failed;

static void check(const char *what, bool ok)
{
	printf("%s: %s\n", what, ok ? "OK" : "failed!");
	if (!ok)
		failed++;
}

/* A PIM instance, and the RP mapping that pim_rp.c would have for its learned RP. */
struct test_instance {
	struct vrf vrf;
	struct pim_instance pim;
	bool mapped;
	struct prefix_list *plist;
};

static struct test_instance one = { .vrf = { .name = "one" } };
static struct test_instance two = { .vrf = { .name = "two" } };

static struct test_instance *instance_of(struct pim_instance *pim)
{
	return pim == &one.pim ? &one : &two;
}

static bool rp_serves(const struct test_instance *instance, const char *group)
{
	struct prefix p;

	assert(str2prefix(group, &p));
	return instance->mapped && instance->plist &&
	       prefix_list_apply_ext(instance->plist, NULL, &p, true) == PREFIX_PERMIT;
}

/* pimd maps the groups to their RPs again: the RP of the instance has its groups */
static unsigned int remapped, remapped_without_groups;

static void remap(struct test_instance *instance)
{
	remapped++;
	if (!rp_serves(instance, "224.1.0.1"))
		remapped_without_groups++;
}

static void list_take(struct test_instance *instance, struct prefix_list *plist)
{
	if (plist)
		policy_object_hold(&plist->obj);
	prefix_list_release(instance->plist);
	instance->plist = plist;
}

int pim_rp_new(struct pim_instance *pim, pim_addr rp_addr, struct prefix group,
	       struct prefix_list *plist, enum rp_source rp_src_flag)
{
	instance_of(pim)->mapped = true;
	list_take(instance_of(pim), plist);
	return PIM_SUCCESS;
}

int pim_rp_del(struct pim_instance *pim, pim_addr rp_addr, struct prefix group,
	       struct prefix_list *plist, enum rp_source rp_src_flag)
{
	instance_of(pim)->mapped = false;
	list_take(instance_of(pim), NULL);
	return PIM_SUCCESS;
}

void pim_rp_prefix_list_update(struct pim_instance *pim, struct prefix_list *plist)
{
	if (pim == &one.pim && one.plist == plist)
		remap(&one);
}

/* Not reached: no socket is opened here. */
int pim_socket_join(int fd, pim_addr group, pim_addr ifaddr, ifindex_t ifindex,
		    struct pim_interface *pim_ifp)
{
	return -1;
}

int pim_socket_leave(int fd, pim_addr group, pim_addr ifaddr, ifindex_t ifindex,
		     struct pim_interface *pim_ifp)
{
	return -1;
}

int pim_socket_recvfromto(int fd, uint8_t *buf, size_t len, struct sockaddr_storage *from,
			  socklen_t *fromlen, struct sockaddr_storage *to, socklen_t *tolen,
			  ifindex_t *ifindex)
{
	return -1;
}

void cand_addrsel_clear(struct cand_addrsel *asel)
{
}

static void instance_start(struct test_instance *instance)
{
	instance->pim.vrf = &instance->vrf;
	pim_autorp_init(&instance->pim);
}

/* A mapping agent announces the RP with the groups 224.FIRST.0.0/16 and 224.SECOND.0.0/MASKLEN. */
static bool learn_masklen(struct test_instance *instance, uint8_t first, uint8_t second,
			  uint8_t masklen)
{
	struct {
		struct autorp_pkt_hdr hdr;
		struct autorp_pkt_rp rp;
		struct autorp_pkt_grp grp[2];
	} __attribute__((__packed__)) msg = {
		.hdr = { .type = AUTORP_DISCOVERY_TYPE,
			 .version = AUTORP_VERSION,
			 .rpcnt = 1,
			 .holdtime = htons(180) },
		.rp = { .pimver = AUTORP_PIM_V2, .grpcnt = 2 },
		.grp = { { .masklen = 16, .addr = htonl(224U << 24 | first << 16) },
			 { .masklen = masklen, .addr = htonl(224U << 24 | second << 16) } },
	};
	struct in_addr agent, rp;

	inet_aton(RP_ADDRESS, &rp);
	msg.rp.addr = rp.s_addr;
	inet_aton("10.0.0.9", &agent);
	return autorp_recv_msg(instance->pim.autorp, (char *)&msg, sizeof(msg), agent);
}

static bool learn(struct test_instance *instance, uint8_t first, uint8_t second)
{
	return learn_masklen(instance, first, second, 16);
}

/* The hold time of the one RP of the instance is over. */
static void expire(struct test_instance *instance)
{
	struct event event = { .arg = pim_autorp_rp_first(
				       &instance->pim.autorp->discovery_rp_list) };

	autorp_cand_rp_holdtime(&event);
}

static void learned_cases(void)
{
	check("a learned RP serves its groups and no others",
	      learn(&one, 1, 2) && rp_serves(&one, "224.1.0.1") && rp_serves(&one, "224.2.0.1") &&
		      !rp_serves(&one, "224.3.0.1"));
	check("a learned list is none of the configuration",
	      prefix_list_lookup(AFI_IP, LEARNED_LIST) == NULL);

	remapped = remapped_without_groups = 0;
	check("an RP that is announced again has its groups all the time",
	      learn(&one, 1, 2) && remapped && !remapped_without_groups);
	check("an RP that is announced with other groups serves these",
	      learn(&one, 1, 3) && rp_serves(&one, "224.1.0.1") && !rp_serves(&one, "224.2.0.1") &&
		      rp_serves(&one, "224.3.0.1"));

	remapped = remapped_without_groups = 0;
	check("an announcement with a group that is none leaves the RP the groups it has",
	      !learn_masklen(&one, 4, 5, 33) && rp_serves(&one, "224.1.0.1") &&
		      rp_serves(&one, "224.3.0.1") && !rp_serves(&one, "224.4.0.1") &&
		      !remapped_without_groups);
	check("an RP whose first announcement has a group that is none is not learned",
	      !learn_masklen(&two, 4, 5, 33) && !two.mapped);

	check("another VRF that learns the address has groups of its own",
	      learn(&two, 5, 6) && rp_serves(&two, "224.5.0.1") && !rp_serves(&two, "224.1.0.1") &&
		      rp_serves(&one, "224.1.0.1") && !rp_serves(&one, "224.5.0.1"));
	expire(&two);
	check("an RP that goes in one VRF serves the other as before",
	      !two.mapped && rp_serves(&one, "224.1.0.1") && !rp_serves(&one, "224.5.0.1"));
	expire(&one);
	check("an RP that is announced no more is gone", !one.mapped);
}

static void list_define(const char *name, const char *group)
{
	struct prefix_list *plist = prefix_list_get(AFI_IP, POLICY_SPACE_CONFIG, name);
	struct prefix_list_entry *entry = prefix_list_entry_new();

	entry->seq = 5;
	entry->type = PREFIX_PERMIT;
	assert(str2prefix(group, &entry->prefix));
	policy_object_edit(&plist->obj, NULL, entry);
	prefix_list_changed(plist);
}

static bool announces(const struct test_instance *instance)
{
	return instance->pim.autorp->announce_pkt_sz >= MIN_AUTORP_PKT_SZ;
}

static void candidate_cases(void)
{
	struct pim_instance *pim = &one.pim;
	struct prefix_list *plist;
	struct in_addr addr;

	inet_aton(RP_ADDRESS, &addr);
	pim_autorp_add_candidate_rp_plist(pim, addr, LONG_LIST);
	check("a candidate whose list nothing defines is not announced", !announces(&one));
	list_define(LONG_LIST, "224.7.0.0/16");
	plist = prefix_list_lookup(AFI_IP, LONG_LIST);
	pim_autorp_prefix_list_update(pim, plist);
	check("a candidate is announced with its list, also with a long name", announces(&one));
	pim_autorp_rm_candidate_rp_plist(pim, addr, LONG_LIST);
	check("a candidate without its list is announced no more", !announces(&one));
}

int main(int argc, char **argv)
{
	router->master = event_master_create(NULL);
	cmd_init(0);
	zlog_aux_init("NONE: ", LOG_ERR);
	prefix_list_init();
	instance_start(&one);
	instance_start(&two);

	learned_cases();
	candidate_cases();

	pim_autorp_finish(&one.pim);
	pim_autorp_finish(&two.pim);
	fflush(stdout);
	return failed ? 1 : 0;
}
