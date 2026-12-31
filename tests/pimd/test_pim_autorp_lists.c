// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The groups of Auto-RP. What a mapping agent announces for an RP belongs to
 * the PIM instance that learned the RP: another instance that learns the same
 * address has its own. While the RP is announced again and again nobody finds
 * it without its groups. A candidate RP announces the
 * groups of a list of the configuration, whatever the length of its name.
 *
 * The mappings themselves are those of pim_rp.c: other groups that are refused
 * leave an RP the ones it has. What a message says ends or changes no mapping of
 * the configuration, whichever of the two was there first, and a mapping of the
 * configuration that goes leaves the learned one.
 *
 * A mapping agent sends the candidates that it hears, again and again, until
 * another one takes over or the instance ends.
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

#include "pimd/pim_dm.h"
#include "pimd/pim_msdp.h"
#include "pimd/pim_nht.h"
#include "pimd/pim_oil.h"
#include "pimd/pim_sock.h"
#include "pimd/pim_ssm.h"
#include "pimd/pim_zebra.h"

#define RP_ADDRESS   "10.0.0.1"
#define OTHER_RP     "10.0.0.2"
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

struct test_instance {
	struct vrf vrf;
	struct pim_instance pim;
};

static struct test_instance one = { .vrf = { .name = "one" } };
static struct test_instance two = { .vrf = { .name = "two" } };

static pim_addr address(const char *text)
{
	pim_addr addr;

	assert(inet_pton(AF_INET, text, &addr) == 1);
	return addr;
}

static struct prefix range(const char *text)
{
	struct prefix p;

	assert(str2prefix(text, &p));
	return p;
}

/* The group is one of the RP at this address. */
static bool served_by(struct test_instance *instance, const char *group, const char *rp)
{
	struct prefix p = range(group);
	const struct rp_info *found = pim_rp_find_match_group(&instance->pim, &p);

	return found && !pim_addr_cmp(found->rp.rpf_addr, address(rp));
}

static bool rp_serves(struct test_instance *instance, const char *group)
{
	return served_by(instance, group, RP_ADDRESS);
}

/* The number of mappings that the instance has for the RP. */
static unsigned int mappings(struct test_instance *instance, const char *rp)
{
	const struct rp_info *found;
	struct listnode *node;
	unsigned int n = 0;

	for (ALL_LIST_ELEMENTS_RO(instance->pim.rp_list, node, found))
		if (!pim_addr_cmp(found->rp.rpf_addr, address(rp)))
			n++;
	return n;
}

/* pimd maps the groups to their RPs again: the RP of the instance has its groups */
static unsigned int remapped, remapped_without_groups;

void pim_dm_flows_reevaluate(struct pim_instance *pim)
{
	if (pim != &one.pim)
		return;
	remapped++;
	if (!rp_serves(&one, "224.1.0.1"))
		remapped_without_groups++;
}

/* What pim_rp.c asks: no next hop is tracked, every RP has a path. */
void pim_nht_delete_tracked(struct pim_instance *pim, pim_addr addr, struct pim_upstream *up,
			    struct rp_info *rp)
{
}

void pim_nht_delete_tracked_upstream(struct pim_instance *pim, pim_addr addr,
				     struct pim_upstream *up)
{
}

bool pim_nht_find_or_track(struct pim_instance *pim, pim_addr addr, struct pim_upstream *up,
			   struct rp_info *rp, struct pim_nexthop_cache *out_pnc)
{
	return false;
}

bool pim_nht_lookup_ecmp(struct pim_instance *pim, struct pim_nexthop *nexthop, pim_addr src,
			 struct prefix *grp, bool neighbor_needed, struct interface *ingress_ifp)
{
	return true;
}

void pim_nht_set_gateway(struct pim_instance *pim, struct pim_nexthop_cache *pnc, pim_addr addr,
			 struct interface *ifp)
{
}

void pim_nht_rp_del(struct rp_info *rp_info)
{
}

int pim_rpf_addr_is_inaddr_any(struct pim_rpf *rpf)
{
	return pim_addr_is_any(rpf->rpf_addr);
}

void pim_rpf_set_refresh_time(struct pim_instance *pim)
{
}

int pim_is_grp_ssm(struct pim_instance *pim, pim_addr group_addr)
{
	return 0;
}

struct bsgrp_node *pim_bsm_get_bsgrp_node(struct bsm_scope *scope, struct prefix *grp)
{
	return NULL;
}

void pim_msdp_i_am_rp_changed(struct pim_instance *pim)
{
}

void pim_upstream_reeval_use_rpt(struct pim_instance *pim)
{
}

void pim_upstream_register_reevaluate(struct pim_instance *pim)
{
}

void pim_zebra_update_all_interfaces(struct pim_instance *pim)
{
}

/* Not reached: there is no upstream state. */
int pim_upstream_compare(const struct pim_upstream *up1, const struct pim_upstream *up2)
{
	return 0;
}

void pim_upstream_rpf_clear(struct pim_instance *pim, struct pim_upstream *up)
{
}

int pim_upstream_mroute_iif_update(struct channel_oil *c_oil, const char *name)
{
	return 0;
}

int pim_mroute_del(struct channel_oil *c_oil, const char *name)
{
	return 0;
}

enum pim_rpf_result pim_rpf_update(struct pim_instance *pim, struct pim_upstream *up,
				   struct pim_rpf *old, struct interface *ingress_ifp,
				   const char *caller)
{
	return PIM_RPF_OK;
}

void pim_zebra_upstream_rpf_changed(struct pim_instance *pim, struct pim_upstream *up,
				    struct pim_rpf *old)
{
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


/*
 * What is sent: a copy of each message. The socket of these tests is none, and
 * nothing is opened before the message is there.
 */
#define SENT_MAX 64
static struct sent {
	uint8_t data[65536];
	size_t len;
} sent[SENT_MAX];
static unsigned int n_sent;

static void sent_add(const void *data, size_t len)
{
	assert(n_sent < SENT_MAX && len <= sizeof(sent[0].data));
	memcpy(sent[n_sent].data, data, len);
	sent[n_sent++].len = len;
}

int setsockopt(int fd, int level, int name, const void *value, socklen_t len)
{
	return 0;
}

ssize_t sendto(int fd, const void *data, size_t len, int flags, __CONST_SOCKADDR_ARG to,
	       socklen_t to_len)
{
	sent_add(data, len);
	return len;
}

ssize_t sendmsg(int fd, const struct msghdr *msg, int flags)
{
	assert(msg->msg_iovlen == 1);
	sent_add(msg->msg_iov[0].iov_base, msg->msg_iov[0].iov_len);
	return msg->msg_iov[0].iov_len;
}

/* The first of the messages arrives, as much of it as there is room for, and nothing behind it. */
static bool arrives;

int pim_socket_recvfromto(int fd, uint8_t *buf, size_t len, struct sockaddr_storage *from,
			  socklen_t *fromlen, struct sockaddr_storage *to, socklen_t *tolen,
			  ifindex_t *ifindex)
{
	struct sockaddr_in *sin = (struct sockaddr_in *)from;

	if (!arrives) {
		errno = EAGAIN;
		return -1;
	}
	arrives = false;
	sin->sin_family = AF_INET;
	assert(inet_pton(AF_INET, "10.0.0.5", &sin->sin_addr) == 1);
	memcpy(buf, sent[0].data, MIN(len, sent[0].len));
	return MIN(len, sent[0].len);
}

void cand_addrsel_clear(struct cand_addrsel *asel)
{
}

static void instance_start(struct test_instance *instance)
{
	instance->pim.vrf = &instance->vrf;
	rb_pim_upstream_init(&instance->pim.upstream_head);
	pim_rp_init(&instance->pim);
	pim_autorp_init(&instance->pim);
}

static void instance_finish(struct test_instance *instance)
{
	pim_autorp_finish(&instance->pim);
	pim_rp_free(&instance->pim);
	rb_pim_upstream_fini(&instance->pim.upstream_head);
}

/* A mapping agent announces the RP at the address with two ranges in this order. */
static bool learn_rp(struct test_instance *instance, struct in_addr rp,
		     struct autorp_pkt_grp first, struct autorp_pkt_grp second)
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
		.rp = { .addr = rp.s_addr, .pimver = AUTORP_PIM_V2, .grpcnt = 2 },
		.grp = { first, second },
	};

	return autorp_recv_msg(instance->pim.autorp, (char *)&msg, sizeof(msg),
			       address("10.0.0.9"));
}

static bool learn_ranges(struct test_instance *instance, struct autorp_pkt_grp first,
			 struct autorp_pkt_grp second)
{
	return learn_rp(instance, address(RP_ADDRESS), first, second);
}

/* The groups 224.FIRST.0.0/16 and 224.SECOND.0.0/MASKLEN. */
static bool learn_masklen(struct test_instance *instance, uint8_t first, uint8_t second,
			  uint8_t masklen)
{
	return learn_ranges(instance,
			    (struct autorp_pkt_grp){ .masklen = 16,
						     .addr = htonl(224U << 24 | first << 16) },
			    (struct autorp_pkt_grp){ .masklen = masklen,
						     .addr = htonl(224U << 24 | second << 16) });
}

static bool learn(struct test_instance *instance, uint8_t first, uint8_t second)
{
	return learn_masklen(instance, first, second, 16);
}

/* A message of this type names the RP with the one group 224.GROUP.0.0/16. */
static bool receive_one(struct test_instance *instance, uint8_t type, uint8_t group,
			const char *source)
{
	struct {
		struct autorp_pkt_hdr hdr;
		struct autorp_pkt_rp rp;
		struct autorp_pkt_grp grp;
	} __attribute__((__packed__)) msg = {
		.hdr = { .type = type,
			 .version = AUTORP_VERSION,
			 .rpcnt = 1,
			 .holdtime = htons(180) },
		.rp = { .addr = address(RP_ADDRESS).s_addr, .pimver = AUTORP_PIM_V2, .grpcnt = 1 },
		.grp = { .masklen = 16, .addr = htonl(224U << 24 | group << 16) },
	};

	return autorp_recv_msg(instance->pim.autorp, (char *)&msg, sizeof(msg), address(source));
}

/* A mapping agent announces the RP with the one group 224.GROUP.0.0/16. */
static bool learn_one(struct test_instance *instance, uint8_t group)
{
	return receive_one(instance, AUTORP_DISCOVERY_TYPE, group, "10.0.0.9");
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
	      !learn_masklen(&two, 4, 5, 33) && !mappings(&two, RP_ADDRESS));

	check("another VRF that learns the address has groups of its own",
	      learn(&two, 5, 6) && rp_serves(&two, "224.5.0.1") && !rp_serves(&two, "224.1.0.1") &&
		      rp_serves(&one, "224.1.0.1") && !rp_serves(&one, "224.5.0.1"));
	expire(&two);
	check("an RP that goes in one VRF serves the other as before",
	      !mappings(&two, RP_ADDRESS) && rp_serves(&one, "224.1.0.1") &&
		      !rp_serves(&one, "224.5.0.1"));
	expire(&one);
	check("an RP that is announced no more is gone", !mappings(&one, RP_ADDRESS));
}

/* A range can be announced as none of the RP. */
static void order_cases(void)
{
	const struct autorp_pkt_grp all = { .masklen = 16, .addr = htonl(0xe0010000) }, none = {
		.negprefix = 1, .masklen = 24, .addr = htonl(0xe0010200)
	};

	check("a range that is announced first as none of the RP is not served",
	      learn_ranges(&one, none, all) && !rp_serves(&one, "224.1.2.1") &&
		      rp_serves(&one, "224.1.3.1"));
	check("the first range that has the group decides", learn_ranges(&one, all, none) &&
								    rp_serves(&one, "224.1.2.1") &&
								    rp_serves(&one, "224.1.3.1"));
	expire(&one);
}

/* The memory that sets of ranges have, in pieces. */
static int count_sets(void *arg, struct memgroup *group, struct memtype *type)
{
	if (type && strmatch(type->name, "Policy prefix set"))
		*(size_t *)arg += type->n_alloc;
	return 0;
}

static size_t sets(void)
{
	size_t n = 0;

	qmem_walk(count_sets, &n);
	return n;
}

/* An announcement with ranges that makes no mapping, and what it leaves behind. */
static void refused_ranges_cases(void)
{
	const struct autorp_pkt_grp first = { .masklen = 16, .addr = htonl(0xe0010000) },
				    second = { .masklen = 16, .addr = htonl(0xe0020000) };
	struct test_instance vrf = { .vrf = { .name = "refused-ranges" } };
	size_t before = sets(), full;
	bool learned = true;

	instance_start(&vrf);
	check("an RP without an address is not learned with its ranges",
	      !learn_rp(&vrf, address("0.0.0.0"), first, second) &&
		      !pim_autorp_rp_count(&vrf.pim.autorp->discovery_rp_list) &&
		      !rp_serves(&vrf, "224.1.0.1"));
	check("the ranges of an RP without an address are gone", sets() == before);

	for (uint32_t i = 0; i < PIM_AUTORP_MAX_LEARNED_RPS; i++)
		learned &= learn_rp(&vrf, (struct in_addr){ htonl(0x0a010000 + i) }, first, second);
	full = sets();
	check("as many RPs as there can be are learned",
	      learned && full > before &&
		      pim_autorp_rp_count(&vrf.pim.autorp->discovery_rp_list) ==
			      PIM_AUTORP_MAX_LEARNED_RPS);
	check("one RP more is not learned with its ranges",
	      !learn_ranges(&vrf, first, second) && !mappings(&vrf, RP_ADDRESS));
	check("the ranges of one RP more are gone", sets() == full);
	check("an RP among as many as there can be is announced again",
	      learn_rp(&vrf, address("10.1.0.0"), second, first) &&
		      mappings(&vrf, "10.1.0.0") == 1 && sets() == full);
	instance_finish(&vrf);
	check("the ranges end with their VRF", sets() == before);
}

static struct policy_config *list_define(const char *name, const char *group)
{
	struct policy_prefix_builder *builder = policy_prefix_builder_new();
	struct policy_config *list;
	struct prefix prefix = range(group);

	assert(policy_prefix_builder_add(builder, &prefix, POLICY_PREFIX_EXACT, 0, 0));
	policy_commit_begin();
	list = policy_config_define(POLICY_PREFIXES, name);
	policy_config_prefixes_set(list, policy_prefix_builder_finish(builder, NULL));
	policy_config_settle();
	policy_commit_end();
	return list;
}

static int configure(struct test_instance *instance, const char *rp, struct policy_config *plist)
{
	return pim_rp_new(&instance->pim, address(rp), range("224.0.0.0/4"), plist, RP_SRC_STATIC);
}

static int configure_group(struct test_instance *instance, const char *rp, const char *group)
{
	return pim_rp_new(&instance->pim, address(rp), range(group), NULL, RP_SRC_STATIC);
}

static void refused_cases(void)
{
	struct test_instance vrf = { .vrf = { .name = "refused" } };
	struct policy_config *eight = list_define("EIGHT", "224.8.0.0/16");
	struct policy_config *nine = list_define("NINE", "224.9.0.0/16");

	instance_start(&vrf);
	configure(&vrf, OTHER_RP, eight);
	learn(&vrf, 1, 2);
	check("an RP whose one group is refused keeps the groups it was announced with",
	      !learn_one(&vrf, 8) && rp_serves(&vrf, "224.1.0.1") &&
		      rp_serves(&vrf, "224.2.0.1") && served_by(&vrf, "224.8.0.1", OTHER_RP));
	check("an RP takes one of its groups in the place of all",
	      learn_one(&vrf, 2) && !rp_serves(&vrf, "224.1.0.1") &&
		      rp_serves(&vrf, "224.2.0.1") && mappings(&vrf, RP_ADDRESS) == 1);
	check("an RP takes another group in the place of its one",
	      learn_one(&vrf, 3) && !rp_serves(&vrf, "224.2.0.1") &&
		      rp_serves(&vrf, "224.3.0.1") && mappings(&vrf, RP_ADDRESS) == 1);
	check("an RP whose other group is refused keeps its one",
	      !learn_one(&vrf, 8) && rp_serves(&vrf, "224.3.0.1"));
	expire(&vrf);
	check("an RP that had one group and then another is gone", !mappings(&vrf, RP_ADDRESS));
	instance_finish(&vrf);

	instance_start(&vrf);
	configure_group(&vrf, RP_ADDRESS, "224.8.0.0/16");
	check("a configured RP takes a second group beside its first",
	      configure_group(&vrf, RP_ADDRESS, "224.9.0.0/16") == PIM_SUCCESS &&
		      rp_serves(&vrf, "224.8.0.1") && rp_serves(&vrf, "224.9.0.1"));
	instance_finish(&vrf);

	instance_start(&vrf);
	configure(&vrf, OTHER_RP, eight);
	configure(&vrf, RP_ADDRESS, nine);
	check("a configured RP whose one group is refused keeps its list",
	      configure_group(&vrf, RP_ADDRESS, "224.8.0.0/16") == PIM_GROUP_PFXLIST_OVERLAP &&
		      rp_serves(&vrf, "224.9.0.1") && served_by(&vrf, "224.8.0.1", OTHER_RP));
	check("a configured RP takes a group of its list in the place of the list",
	      configure_group(&vrf, RP_ADDRESS, "224.9.1.0/24") == PIM_SUCCESS &&
		      rp_serves(&vrf, "224.9.1.1") && !rp_serves(&vrf, "224.9.2.1"));
	instance_finish(&vrf);
}

/* the RPs of these cases have the addresses from this one on */
#define FIRST_RP 0x0a020000

static pim_addr many_rp(unsigned int i)
{
	return (pim_addr){ htonl(FIRST_RP + i) };
}

/* The timer of the instance fires, while its one interface is up. */
static void fire(struct test_instance *instance, void (*timer)(struct event *event),
		 struct event **scheduled)
{
	static struct pim_interface pim_ifp = { .pim_enable = true };
	static struct interface ifp = { .name = "eth0", .info = &pim_ifp };
	struct event event = { .arg = instance->pim.autorp };

	pim_ifp.primary_address = address("10.0.0.5");
	SET_FLAG(ifp.status, ZEBRA_INTERFACE_ACTIVE);
	RB_INSERT(if_name_head, &instance->vrf.ifaces_by_name, &ifp);
	n_sent = 0;
	timer(&event);
	event_cancel(scheduled);
	RB_REMOVE(if_name_head, &instance->vrf.ifaces_by_name, &ifp);
}

/*
 * What was sent is one message of the type, and it has the first of the RPs, this
 * many of them, each once with this number of groups.
 */
static bool sent_first(uint8_t type, unsigned int rps, unsigned int groups)
{
	const struct autorp_pkt_hdr *hdr = (const struct autorp_pkt_hdr *)sent[0].data;
	bool seen[UINT8_MAX] = {};
	size_t offset = sizeof(*hdr);

	assert(rps <= UINT8_MAX);
	if (n_sent != 1 || hdr->type != type || hdr->version != AUTORP_VERSION ||
	    hdr->rpcnt != rps || !hdr->holdtime) {
		printf("   %u messages, type %u, %u RPs, %zu bytes\n", n_sent, hdr->type,
		       hdr->rpcnt, sent[0].len);
		return false;
	}
	for (unsigned int i = 0; i < rps; i++) {
		const struct autorp_pkt_rp *rp =
			(const struct autorp_pkt_rp *)(sent[0].data + offset);
		uint32_t index = ntohl(rp->addr) - FIRST_RP;

		offset += sizeof(*rp) + rp->grpcnt * sizeof(struct autorp_pkt_grp);
		if (offset > sent[0].len || index >= rps || rp->grpcnt != groups || seen[index]) {
			printf("   RP %u: %pI4 with %u groups\n", i,
			       (const struct in_addr *)&rp->addr, rp->grpcnt);
			return false;
		}
		seen[index] = true;
	}
	return offset == sent[0].len;
}

static bool announces(struct test_instance *instance)
{
	fire(instance, autorp_send_announcement, &instance->pim.autorp->announce_timer);
	return n_sent;
}

static bool announces_first(struct test_instance *instance, unsigned int rps, unsigned int groups)
{
	return announces(instance) && sent_first(AUTORP_ANNOUNCEMENT_TYPE, rps, groups);
}

static void candidate_cases(void)
{
	struct pim_instance *pim = &one.pim;
	struct in_addr addr;

	inet_aton(RP_ADDRESS, &addr);
	pim_autorp_add_candidate_rp_plist(pim, addr, LONG_LIST);
	check("a candidate whose list nothing defines is not announced", !announces(&one));
	pim_autorp_rm_candidate_rp_plist(pim, addr, LONG_LIST);
	pim_autorp_add_candidate_rp_group(pim, addr, range("224.7.0.0/16"));
	check("a candidate is announced with its group", announces(&one));
	pim_autorp_rm_candidate_rp_group(pim, addr, range("224.7.0.0/16"));
	check("a candidate without its group is announced no more", !announces(&one));
	pim_autorp_add_candidate_rp_plist(pim, addr, LONG_LIST);
	pim_autorp_rm_candidate_rp_group(pim, addr, range("224.7.0.0/16"));
	check("a list in the place of a group is the list alone", !announces(&one));
	list_define(LONG_LIST, "224.7.0.0/16");
	pim_autorp_new_announcement(pim);
	check("a candidate is announced with its list, also with a long name", announces(&one));
	pim_autorp_rm_candidate_rp_plist(pim, addr, LONG_LIST);
	check("a candidate without its list is announced no more", !announces(&one));
}

static int unconfigure_group(struct test_instance *instance, const char *rp, const char *group)
{
	return pim_rp_del(&instance->pim, address(rp), range(group), NULL, RP_SRC_STATIC);
}

/* The configuration maps the group to the RP. */
static bool configured(struct test_instance *instance, const char *rp, const char *group)
{
	struct prefix p = range(group);
	const struct rp_info *found;
	struct listnode *node;

	for (ALL_LIST_ELEMENTS_RO(instance->pim.rp_list, node, found))
		if (found->rp_src == RP_SRC_STATIC && !found->plist &&
		    prefix_same(&found->group, &p) &&
		    !pim_addr_cmp(found->rp.rpf_addr, address(rp)))
			return true;
	return false;
}

/* The RP of the configuration and the learned one have one address. */
static void one_address_cases(void)
{
	struct test_instance vrf = { .vrf = { .name = "one-address" } };
	struct policy_config *nine = policy_config_find(POLICY_PREFIXES, "NINE");

	instance_start(&vrf);
	configure_group(&vrf, RP_ADDRESS, "224.3.0.0/16");
	check("a configured group stays beside learned ones",
	      learn(&vrf, 1, 2) && rp_serves(&vrf, "224.1.0.1") &&
		      configured(&vrf, RP_ADDRESS, "224.3.0.0/16"));
	expire(&vrf);
	check("a configured group stays when the learned ones expire",
	      !rp_serves(&vrf, "224.1.0.1") && rp_serves(&vrf, "224.3.0.1") &&
		      configured(&vrf, RP_ADDRESS, "224.3.0.0/16"));
	instance_finish(&vrf);

	instance_start(&vrf);
	learn(&vrf, 1, 2);
	check("a group is configured beside a learned list that has it",
	      configure_group(&vrf, RP_ADDRESS, "224.1.0.0/16") == PIM_SUCCESS &&
		      configured(&vrf, RP_ADDRESS, "224.1.0.0/16") && rp_serves(&vrf, "224.2.0.1"));
	expire(&vrf);
	check("a group configured after the learned list stays when that expires",
	      rp_serves(&vrf, "224.1.0.1") && !rp_serves(&vrf, "224.2.0.1"));
	learn(&vrf, 1, 2);
	check("a configured group that goes leaves the learned ones",
	      unconfigure_group(&vrf, RP_ADDRESS, "224.1.0.0/16") == PIM_SUCCESS &&
		      rp_serves(&vrf, "224.1.0.1") && rp_serves(&vrf, "224.2.0.1"));
	instance_finish(&vrf);

	instance_start(&vrf);
	configure_group(&vrf, RP_ADDRESS, "224.1.0.0/16");
	learn_one(&vrf, 1);
	expire(&vrf);
	check("a configured group stays when the same learned one expires",
	      configured(&vrf, RP_ADDRESS, "224.1.0.0/16"));
	instance_finish(&vrf);

	instance_start(&vrf);
	learn_one(&vrf, 1);
	configure_group(&vrf, RP_ADDRESS, "224.1.0.0/16");
	expire(&vrf);
	check("a group configured after the same learned one stays when that expires",
	      configured(&vrf, RP_ADDRESS, "224.1.0.0/16"));
	pim_rp_del(&vrf.pim, address(RP_ADDRESS), range("224.1.0.0/16"), NULL, RP_SRC_BSR);
	check("a configured group stays when the bootstrap router has no RP for it",
	      configured(&vrf, RP_ADDRESS, "224.1.0.0/16"));
	instance_finish(&vrf);

	instance_start(&vrf);
	learn_one(&vrf, 1);
	configure(&vrf, RP_ADDRESS, nine);
	check("a learned group stays beside a list that is configured",
	      rp_serves(&vrf, "224.1.0.1") && rp_serves(&vrf, "224.9.0.1"));
	expire(&vrf);
	check("a configured list stays when the learned group expires",
	      !rp_serves(&vrf, "224.1.0.1") && rp_serves(&vrf, "224.9.0.1"));
	learn(&vrf, 1, 2);
	expire(&vrf);
	check("a configured list stays when the learned one expires",
	      !rp_serves(&vrf, "224.1.0.1") && rp_serves(&vrf, "224.9.0.1"));
	instance_finish(&vrf);
}

/* A learned RP and one of the configuration at another address have the same group. */
static void two_addresses_cases(void)
{
	struct test_instance vrf = { .vrf = { .name = "two-addresses" } };

	instance_start(&vrf);
	configure_group(&vrf, OTHER_RP, "224.1.0.0/16");
	check("a group of a configured RP goes to no learned one",
	      !learn_one(&vrf, 1) && configured(&vrf, OTHER_RP, "224.1.0.0/16") &&
		      served_by(&vrf, "224.1.0.1", OTHER_RP));
	instance_finish(&vrf);

	instance_start(&vrf);
	learn_one(&vrf, 1);
	check("a configured RP takes the group of a learned one",
	      configure_group(&vrf, OTHER_RP, "224.1.0.0/16") == PIM_SUCCESS &&
		      served_by(&vrf, "224.1.0.1", OTHER_RP));
	expire(&vrf);
	check("a configured RP keeps the group when the learned one expires",
	      configured(&vrf, OTHER_RP, "224.1.0.0/16") && served_by(&vrf, "224.1.0.1", OTHER_RP));
	instance_finish(&vrf);

	instance_start(&vrf);
	learn(&vrf, 1, 2);
	check("a group is configured for another RP than the learned list that has it",
	      configure_group(&vrf, OTHER_RP, "224.1.0.0/16") == PIM_SUCCESS &&
		      configured(&vrf, OTHER_RP, "224.1.0.0/16"));
	instance_finish(&vrf);
}

/* The next discovery message of the instance names the one candidate with its group. */
static bool sends_candidate(struct test_instance *instance)
{
	const struct autorp_pkt_rp *rp =
		(const struct autorp_pkt_rp *)(sent[0].data + sizeof(struct autorp_pkt_hdr));
	const struct autorp_pkt_grp *group = (const struct autorp_pkt_grp *)(rp + 1);

	instance->pim.autorp->mapping_agent_addrsel.run = true;
	fire(instance, autorp_send_discovery, &instance->pim.autorp->send_discovery_timer);
	return n_sent == 1 && sent[0].len == MIN_AUTORP_PKT_SZ &&
	       rp->addr == address(RP_ADDRESS).s_addr && rp->grpcnt == 1 &&
	       group->addr == address("224.1.0.0").s_addr && group->masklen == 16;
}

/* The instance is a mapping agent and hears a candidate. */
static void agent_cases(void)
{
	struct test_instance agent = { .vrf = { .name = "agent" } };
	struct pim_autorp *autorp;

	instance_start(&agent);
	autorp = agent.pim.autorp;
	autorp->send_rp_discovery = true;
	autorp->mapping_agent_addrsel.run_addr = address("10.0.0.5");
	check("a mapping agent sends the candidate that it hears",
	      receive_one(&agent, AUTORP_ANNOUNCEMENT_TYPE, 1, RP_ADDRESS) &&
		      sends_candidate(&agent));
	check("a mapping agent sends the candidate again", sends_candidate(&agent));
	receive_one(&agent, AUTORP_DISCOVERY_TYPE, 1, "10.0.0.9");
	check("a mapping agent stops behind one with a higher address",
	      !pim_autorp_rp_count(&autorp->advertised_rp_list));
	check("a mapping agent that begins again sends the candidate", sends_candidate(&agent));
	instance_finish(&agent);
	check("a mapping agent ends with what it sent", !agent.pim.autorp);
}

/* The router hears RP number i with this number of groups, that no other RP has. */
static bool hears(struct test_instance *instance, uint8_t type, unsigned int i, unsigned int groups)
{
	struct {
		struct autorp_pkt_hdr hdr;
		struct autorp_pkt_rp rp;
		struct autorp_pkt_grp grps[UINT8_MAX];
	} __attribute__((__packed__)) msg = {
		.hdr = { .type = type,
			 .version = AUTORP_VERSION,
			 .rpcnt = 1,
			 .holdtime = htons(180) },
		.rp = { .addr = many_rp(i).s_addr, .pimver = AUTORP_PIM_V2, .grpcnt = groups },
	};

	for (unsigned int j = 0; j < groups; j++)
		msg.grps[j] = (struct autorp_pkt_grp){
			.masklen = 24,
			.addr = htonl(225U << 24 | (i * groups + j) << 8),
		};
	return autorp_recv_msg(instance->pim.autorp, (char *)&msg,
			       sizeof(msg.hdr) + sizeof(msg.rp) + groups * sizeof(msg.grps[0]),
			       many_rp(i));
}

/* The last of the groups is one of the RP. The count of a message can say 255. */
static bool groups_taken(unsigned int groups)
{
	struct test_instance vrf = { .vrf = { .name = "many-groups" } };
	const struct pim_autorp_rp *rp;
	struct pim_autorp_rp find = { .addr = many_rp(0) };
	char last[INET_ADDRSTRLEN];
	bool ok;

	instance_start(&vrf);
	vrf.pim.autorp->send_rp_discovery = true;
	ok = hears(&vrf, AUTORP_ANNOUNCEMENT_TYPE, 0, groups);
	rp = pim_autorp_rp_find(&vrf.pim.autorp->mapping_rp_list, &find);
	ok = ok && rp && pim_autorp_grppfix_count(&rp->grp_pfix_list) == groups;
	ok = hears(&vrf, AUTORP_DISCOVERY_TYPE, 0, groups) && ok;
	snprintfrr(last, sizeof(last), "225.0.%u.1", groups - 1);
	ok = ok && served_by(&vrf, last, "10.2.0.0");
	instance_finish(&vrf);
	return ok;
}

static void groups_cases(void)
{
	check("an RP with 128 groups is taken", groups_taken(128));
	check("an RP with 129 groups is taken", groups_taken(129));
	check("an RP with 255 groups is taken", groups_taken(255));
}

/* The list has the groups 225.0.0.0/24, 225.0.1.0/24 and so on. */
static void list_define_many(const char *name, unsigned int groups)
{
	struct policy_prefix_builder *builder = policy_prefix_builder_new();
	struct prefix prefix = { .family = AF_INET, .prefixlen = 24 };

	for (unsigned int i = 0; i < groups; i++) {
		prefix.u.prefix4.s_addr = htonl(225U << 24 | i << 8);
		assert(policy_prefix_builder_add(builder, &prefix, POLICY_PREFIX_EXACT, 0, 0));
	}
	policy_commit_begin();
	policy_config_prefixes_set(policy_config_define(POLICY_PREFIXES, name),
				   policy_prefix_builder_finish(builder, NULL));
	policy_config_settle();
	policy_commit_end();
}

/* A message has room for 255 RPs and 65507 bytes. What is behind that is left out. */
static void many_candidates_cases(void)
{
	struct test_instance vrf = { .vrf = { .name = "many" } };
	unsigned int i;

	instance_start(&vrf);
	for (i = 0; i < 255; i++)
		pim_autorp_add_candidate_rp_group(&vrf.pim, many_rp(i), range("224.1.0.0/16"));
	check("255 candidates are announced", announces_first(&vrf, 255, 1));
	pim_autorp_add_candidate_rp_group(&vrf.pim, many_rp(i++), range("224.1.0.0/16"));
	check("256 candidates are the first 255", announces_first(&vrf, 255, 1));
	for (; i < 300; i++)
		pim_autorp_add_candidate_rp_group(&vrf.pim, many_rp(i), range("224.1.0.0/16"));
	check("300 candidates are the first 255", announces_first(&vrf, 255, 1));
	pim_autorp_rm_candidate_rp(&vrf.pim, many_rp(299));
	instance_finish(&vrf);

	instance_start(&vrf);
	list_define_many("MANY", 255);
	/* 8 bytes, and for each RP 6 and 255 times 6 */
	for (i = 0; i < 42; i++)
		pim_autorp_add_candidate_rp_plist(&vrf.pim, many_rp(i), "MANY");
	check("42 candidates with 255 groups are announced", announces_first(&vrf, 42, 255));
	for (; i < 100; i++)
		pim_autorp_add_candidate_rp_plist(&vrf.pim, many_rp(i), "MANY");
	check("100 candidates with 255 groups are the first 42", announces_first(&vrf, 42, 255));
	instance_finish(&vrf);
}

/* A mapping agent that heard the RPs sends the first ones, and another router reads all of these. */
static bool agent_sends_first(unsigned int first, unsigned int rps, unsigned int groups)
{
	struct test_instance agent = { .vrf = { .name = "agent-of-many" } };
	struct test_instance reader = { .vrf = { .name = "reads-many" } };
	struct event event = {};
	bool ok = true;
	int fds[2];

	instance_start(&agent);
	instance_start(&reader);
	agent.pim.autorp->send_rp_discovery = true;
	agent.pim.autorp->mapping_agent_addrsel.run = true;
	agent.pim.autorp->mapping_agent_addrsel.run_addr = address("10.0.0.5");
	for (unsigned int i = 0; i < rps; i++)
		ok &= hears(&agent, AUTORP_ANNOUNCEMENT_TYPE, i, groups);
	fire(&agent, autorp_send_discovery, &agent.pim.autorp->send_discovery_timer);
	ok &= sent_first(AUTORP_DISCOVERY_TYPE, first, groups);

	/* read again needs a descriptor, which never has anything */
	assert(!pipe(fds));
	reader.pim.autorp->sock = fds[0];
	event.arg = reader.pim.autorp;
	event.u.fd = fds[0];
	arrives = true;
	autorp_read(&event);
	event_cancel(&reader.pim.autorp->read_event);
	reader.pim.autorp->sock = -1;
	close(fds[0]);
	close(fds[1]);
	ok &= pim_autorp_rp_count(&reader.pim.autorp->discovery_rp_list) == first;
	instance_finish(&agent);
	instance_finish(&reader);
	return ok;
}

static void agent_of_many_cases(void)
{
	check("a mapping agent sends 255 RPs", agent_sends_first(255, 255, 1));
	check("a mapping agent sends the first 255 of 256 RPs", agent_sends_first(255, 256, 1));
	check("a mapping agent sends 42 RPs with 255 groups", agent_sends_first(42, 42, 255));
	check("a mapping agent sends the first 42 of 60 RPs with 255 groups",
	      agent_sends_first(42, 60, 255));
}

int main(int argc, char **argv)
{
	/* a crash loses no line */
	setvbuf(stdout, NULL, _IOLBF, 0);
	router->master = event_master_create(NULL);
	cmd_init(0);
	zlog_aux_init("NONE: ", LOG_ERR);
	instance_start(&one);
	instance_start(&two);

	learned_cases();
	order_cases();
	refused_ranges_cases();
	candidate_cases();
	refused_cases();
	one_address_cases();
	two_addresses_cases();
	agent_cases();
	groups_cases();
	agent_of_many_cases();
	many_candidates_cases();

	instance_finish(&one);
	instance_finish(&two);
	fflush(stdout);
	return failed ? 1 : 0;
}
