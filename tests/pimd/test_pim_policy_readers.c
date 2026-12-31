// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What pimd and pim6d do about the policies and the prefix lists that their
 * configuration names, from the leaf of the binding to the question that the
 * daemon asks. Each binding goes the same way: nothing is bound, the name is
 * bound while nothing defines it, it arrives, loses its prefix, changes, goes
 * and comes back, and the binding goes. What a name means that nothing defines
 * is not the same for all of them.
 *
 * The modules have the callbacks of the daemon, so a callback for a leaf that
 * is not there, and a leaf without its callback, end the program at its start.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "checksum.h"
#include "command.h"
#include "debug.h"
#include "filter.h"
#include "frrevent.h"
#include "if.h"
#include "northbound.h"
#include "policy_config.h"
#include "policy_module.h"
#include "printfrr.h"
#include "privs.h"
#include "routing_nb.h"
#include "vrf.h"
#include "yang.h"

#include "pimd/pimd.h"
#include "pimd/pim_autorp.h"
#include "pimd/pim_bsm.h"
#include "pimd/pim_dm.h"
#include "pimd/pim_filter.h"
#include "pimd/pim_iface.h"
#include "pimd/pim_ifchannel.h"
#include "pimd/pim_igmp.h"
#include "pimd/pim_igmpv2.h"
#include "pimd/pim_igmpv3.h"
#include "pimd/pim_instance.h"
#include "pimd/pim_join.h"
#include "pimd/pim_msdp.h"
#include "pimd/pim_msg.h"
#include "pimd/pim_nb.h"
#include "pimd/pim_neighbor.h"
#include "pimd/pim_nht.h"
#include "pimd/pim_oil.h"
#include "pimd/pim_policy_ask.h"
#include "pimd/pim_policy_bind.h"
#include "pimd/pim_policy_clauses.h"
#include "pimd/pim_policy_step.h"
#include "pimd/pim_rp.h"
#include "pimd/pim_ssm.h"
#include "pimd/pim_tib.h"
#include "pimd/pim_upstream.h"
#include "pimd/pim_util.h"
#include "pimd/pim_zebra.h"
#if PIM_IPV == 6
#include "pimd/pim6_mld.h"
#endif

#define PIM_XPATH                                                                                                                                                                              \
	"/frr-routing:routing/control-plane-protocols/control-plane-protocol[type='frr-pim:pimd'][name='pim'][vrf='default']/frr-pim:pim/address-family[address-family='" FRR_PIM_AF_XPATH_VAL \
	"']/"
#define IF_XPATH "/frr-interface:lib/interface[name='eth0']"
#define IF_PIM_XPATH                                                                              \
	IF_XPATH "/frr-pim:pim/address-family[address-family='" FRR_PIM_AF_XPATH_VAL "']/"
#define IF_GMP_XPATH                                                                              \
	IF_XPATH "/frr-gmp:gmp/address-family[address-family='" FRR_PIM_AF_XPATH_VAL "']/"

/* the proxy interface */
#define PROXY_XPATH "/frr-interface:lib/interface[name='eth1']"
#define PROXY_GMP_XPATH                                                                           \
	PROXY_XPATH "/frr-gmp:gmp/address-family[address-family='" FRR_PIM_AF_XPATH_VAL "']/"

#if PIM_IPV == 4
#define IN_PREFIX  "239.1.0.0/16"
#define IN	   "239.1.1.1"
#define IN_TOO	   "239.1.1.2"
#define OUT_PREFIX "239.2.0.0/16"
#define OUT	   "239.2.1.1"
#define OUT_TOO	   "239.2.1.2"
#define RP_ADDRESS "10.0.0.1"
#else
#define IN_PREFIX  "ff1e:1::/32"
#define IN	   "ff1e:1::1"
#define IN_TOO	   "ff1e:1::2"
#define OUT_PREFIX "ff1e:2::/32"
#define OUT	   "ff1e:2::1"
#define OUT_TOO	   "ff1e:2::2"
#define RP_ADDRESS "2001:db8::1"
#endif

struct zebra_privs_t pimd_privs;

static struct pim_instance *pim;
static struct interface *eth0;
static struct pim_interface *pim_ifp;
static struct nb_config *candidate;
static int failed;

/* The kernel takes each route. */
int setsockopt(int fd, int level, int name, const void *value, socklen_t len)
{
	return 0;
}

static void check(const char *who, const char *what, bool ok)
{
	printf("%s: %s: %s\n", who, what, ok ? "OK" : "failed!");
	if (!ok)
		failed++;
}

static void edit(enum nb_operation op, const char *xpath, const char *value)
{
	if (!candidate)
		candidate = nb_config_dup(running_config);
	if (nb_candidate_edit_config_change(candidate, op, xpath, value, false) != NB_CHANGE_OK) {
		printf("   not edited: %s\n", xpath);
		failed++;
	}
}

static void commit(void)
{
	struct nb_context context = { .client = NB_CLIENT_NONE };
	char errmsg[BUFSIZ] = "";

	if (nb_candidate_commit(context, candidate, errmsg, sizeof(errmsg)) != NB_OK) {
		printf("   refused: %s\n", errmsg);
		failed++;
	}
	nb_config_free(candidate);
	candidate = NULL;
}

/*
 * The questions. Each says yes for an address that the name lets through, that
 * is a group everywhere but at the neighbors, the RPs and the sources: a list
 * does not care what its prefixes are.
 */
static pim_addr address(const char *text)
{
	pim_addr addr;

	assert(inet_pton(PIM_AF, text, &addr) == 1);
	return addr;
}

static bool filter_takes(const struct pim_filter_ref *filter, const char *text)
{
	const pim_sgaddr sg = { .grp = address(text) };

	return pim_filter_match(filter, &sg, pim_ifp->pim->regiface, NULL);
}

static bool join_taken(const char *text)
{
	return filter_takes(&pim->join_filter, text);
}

static bool report_taken(const char *text)
{
	return filter_takes(&pim_ifp->gmp_filter, text);
}

static bool proxied(const char *text)
{
	return filter_takes(&pim_ifp->gm_proxy_filter, text);
}

static bool neighbor(const char *text)
{
	return pim_is_neighbor_allowed(pim_ifp, address(text));
}

static bool ssm(const char *text)
{
	return pim_is_grp_ssm(pim, address(text));
}

static bool shared_tree(const char *text)
{
	return !pim_is_spt_immediate(pim, address(text));
}

static bool dense(const char *text)
{
	return pim_is_dm_prefix_filter(pim, address(text));
}

static bool registers(const char *text)
{
	return pim_is_register_accepted(pim, address(text));
}

static bool allowed_rp(const char *text)
{
	pim_addr rp = address(text);

	return pim_is_rp_allowed(pim_ifp, &rp);
}

static bool group_lookup(const char *text)
{
	return pim_get_lookup_mode(pim, address(text), PIMADDR_ANY) == MCAST_URIB_ONLY;
}

static bool source_lookup(const char *text)
{
	return pim_get_lookup_mode(pim, PIMADDR_ANY, address(text)) == MCAST_URIB_ONLY;
}

static bool served(const char *text)
{
	struct pim_rpf *rp = pim_rp_g(pim, address(text));

	return rp && !pim_rpf_addr_is_inaddr_any(rp);
}

static bool crosses_boundary(const char *text)
{
	pim_addr group = address(text);

	return !pim_is_group_filtered(pim_ifp, &group, NULL);
}

#if PIM_IPV == 4
/* The message has one RP: the header, the RP and its groups. */
static bool announced(const char *text)
{
	const struct pim_autorp *autorp = pim->autorp;
	const struct autorp_pkt_grp *groups;
	const struct autorp_pkt_rp *rp;
	struct prefix prefix = { .family = AF_INET }, host;

	if (autorp->announce_pkt_sz < MIN_AUTORP_PKT_SZ)
		return false;
	rp = (const struct autorp_pkt_rp *)(autorp->announce_pkt + AUTORP_HDRLEN);
	groups = (const struct autorp_pkt_grp *)(rp + 1);
	pim_addr_to_prefix(&host, address(text));
	for (unsigned int i = 0; i < rp->grpcnt; i++) {
		prefix.prefixlen = groups[i].masklen;
		prefix.u.prefix4.s_addr = groups[i].addr;
		if (prefix_match(&prefix, &host))
			return true;
	}
	return false;
}
#else
static bool embedded(const char *text)
{
	pim_addr group = address(text);

	return !pim_embedded_rp_filter_match(pim, &group);
}
#endif

struct reader {
	const char *name;
	bool (*asks)(const char *text);
	/* the leaf that names, or the list entry with the leaf that has a value */
	const char *leaf, *entry_value;
	/* what the question says while nothing is bound, and while nothing defines the name */
	bool unbound, undefined;
	/* it asks for a prefix of the length of a host, and for one that covers the address */
	bool host;
	/* a leaf that has to have a value first */
	const char *enable, *value;
};

/* The names are those of the readers. */
static const struct reader readers[] = {
	{ "the filter of joins", join_taken, PIM_XPATH "pim-join-policy", .unbound = true },
	{ "the filter of reports", report_taken, IF_GMP_XPATH "policy", .unbound = true },
	{ "the filter of the proxy", proxied, IF_GMP_XPATH "proxy-policy", .unbound = true },
	{ "the neighbors", neighbor, IF_PIM_XPATH "neighbor-filter-prefix-list", .unbound = true },
	{ "the range of SSM", ssm, PIM_XPATH "ssm-prefix-list" },
	{ "the shared tree", shared_tree, PIM_XPATH "spt-switchover/spt-infinity-prefix-list",
	  .unbound = true, .enable = PIM_XPATH "spt-switchover/spt-action",
	  .value = "PIM_SPT_INFINITY" },
	{ "the dense mode", dense, PIM_XPATH "dm-prefix-list", .unbound = true, .undefined = true },
	{ "the sources of registers", registers, PIM_XPATH "register-accept-list",
	  .unbound = true },
	{ "the boundary", crosses_boundary, IF_PIM_XPATH "multicast-boundary-oil",
	  .unbound = true },
	{ "the foreign RPs", allowed_rp, IF_PIM_XPATH "allow-rp-rp-list", .unbound = true,
	  .host = true, .enable = IF_PIM_XPATH "allow-rp", .value = "true" },
	{ "the RPF lookup of a group", group_lookup,
	  PIM_XPATH "mcast-rpf-lookup[group-list='NAME'][source-list='']/mode", "urib-only",
	  .host = true },
	{ "the RPF lookup of a source", source_lookup,
	  PIM_XPATH "mcast-rpf-lookup[group-list=''][source-list='NAME']/mode", "urib-only",
	  .host = true },
#if PIM_IPV == 6
	{ "the embedded RPs", embedded, PIM_XPATH "frr-pim-rp:rp/embedded-rp/group-list",
	  .unbound = true, .undefined = true },
#endif
	{ "the groups of an RP", served,
	  PIM_XPATH "frr-pim-rp:rp/static-rp/rp-list[rp-address='" RP_ADDRESS "']/prefix-list" },
#if PIM_IPV == 4
	{ "the groups of a candidate RP", announced,
	  PIM_XPATH "frr-pim-rp:rp/auto-rp/candidate-rp-list[rp-address='" RP_ADDRESS
		    "']/prefix-list" },
#endif
};

/* A policy that accepts the groups of the list with its name, and the list. NULL: the list is empty. */
static void define(const char *prefix, const char *type)
{
	char xpath[XPATH_MAXLEN];

	edit(NB_OP_MODIFY,
	     "/frr-policy:policy/policy-statement[name='NAME']/entry[name='ten']/action/type",
	     "accept");
	edit(NB_OP_MODIFY,
	     "/frr-policy:policy/policy-statement[name='NAME']/entry[name='ten']/from/multicast/group-prefix-list",
	     "NAME");
	if (yang_dnode_exists(running_config->dnode, "/frr-policy:policy/prefix-list[name='NAME']"))
		edit(NB_OP_DESTROY, "/frr-policy:policy/prefix-list[name='NAME']", NULL);
	edit(NB_OP_CREATE, "/frr-policy:policy/prefix-list[name='NAME']", NULL);
	if (prefix) {
		snprintfrr(xpath, sizeof(xpath),
			   "/frr-policy:policy/prefix-list[name='NAME']/prefix[ip-prefix=%pSX][type=%pSX]",
			   prefix, type);
		edit(NB_OP_CREATE, xpath, NULL);
	}
	commit();
}

static void undefine(void)
{
	edit(NB_OP_DESTROY, "/frr-policy:policy/policy-statement[name='NAME']", NULL);
	edit(NB_OP_DESTROY, "/frr-policy:policy/prefix-list[name='NAME']", NULL);
	commit();
}

static void bind_name(const struct reader *reader)
{
	edit(NB_OP_MODIFY, reader->leaf, reader->entry_value ? reader->entry_value : "NAME");
	commit();
}

static void unbind_name(const struct reader *reader)
{
	char xpath[XPATH_MAXLEN];

	strlcpy(xpath, reader->leaf, sizeof(xpath));
	/* an entry goes with its keys */
	if (reader->entry_value)
		*strrchr(xpath, '/') = '\0';
	edit(NB_OP_DESTROY, xpath, NULL);
	commit();
}

static bool says(const struct reader *reader, bool in, bool out)
{
	bool said_in = reader->asks(IN), said_out = reader->asks(OUT);

	if (said_in == in && said_out == out)
		return true;
	printf("   %d and %d for %d and %d\n", said_in, said_out, in, out);
	return false;
}

static void reader_cases(const struct reader *reader)
{
	if (reader->enable) {
		edit(NB_OP_MODIFY, reader->enable, reader->value);
		commit();
	}
	check(reader->name, "without a name", says(reader, reader->unbound, reader->unbound));
	bind_name(reader);
	check(reader->name, "with a name that nothing defines",
	      says(reader, reader->undefined, reader->undefined));
	define(IN_PREFIX, "orlonger");
	check(reader->name, "the name arrives", says(reader, true, false));
	define(NULL, NULL);
	check(reader->name, "a list without a prefix", says(reader, false, false));
	define(OUT_PREFIX, "orlonger");
	check(reader->name, "another prefix", says(reader, false, true));
	define(OUT_PREFIX, "exact");
	check(reader->name, "a prefix of one length", says(reader, false, !reader->host));
	undefine();
	check(reader->name, "the name goes", says(reader, reader->undefined, reader->undefined));
	define(IN_PREFIX, "orlonger");
	check(reader->name, "the name comes back", says(reader, true, false));
	unbind_name(reader);
	check(reader->name, "the binding goes", says(reader, reader->unbound, reader->unbound));
	bind_name(reader);
	check(reader->name, "a name that is there", says(reader, true, false));
	unbind_name(reader);
	undefine();
}

/* An access list is asked beside the policy, and both take what no filter takes. */
static void filter_cases(void)
{
	static const char who[] = "a filter with an access list";
	struct access_list *access;

	bind_name(&readers[0]);
	define(IN_PREFIX, "orlonger");
	access_list_bind(&pim->join_filter.alist, PIM_AFI, "ACCESS");
	access = pim->join_filter.alist;
	check(who, "the list refuses what the policy takes",
	      access && says(&readers[0], false, false));
	access_list_bind(&pim->join_filter.alist, PIM_AFI, NULL);
	check(who, "the policy alone", says(&readers[0], true, false));
	define(PIM_IPV == 4 ? "0.0.0.0/0" : "::/0", "orlonger");
	check(who, "a group that is none",
	      join_taken(OUT) && !join_taken(PIM_IPV == 4 ? "10.1.1.1" : "2001:db8::2"));
	unbind_name(&readers[0]);
	undefine();
}

/* The RP that the (*,G) has, which nobody asks again. */
static bool upstream_has_rp(const struct pim_upstream *up)
{
	return !pim_addr_cmp(up->upstream_addr, address(RP_ADDRESS));
}

/* What was made from a list follows it while the binding stays. */
static void state_cases(void)
{
	static const char receiver[] = "a receiver that is there",
			  lookup[] = "an RPF lookup that is there";
	const struct reader *rp = &readers[array_size(readers) - (PIM_IPV == 4 ? 2 : 1)], *mode;
	pim_sgaddr sg = { .grp = address(IN) };
	struct pim_upstream *up;

	up = pim_upstream_add(pim, &sg, NULL, 0, __func__, NULL);
	check(receiver, "without an RP", pim_addr_is_any(up->upstream_addr));
	bind_name(rp);
	check(receiver, "an RP whose list nothing defines", pim_addr_is_any(up->upstream_addr));
	define(IN_PREFIX, "orlonger");
	check(receiver, "the list arrives", upstream_has_rp(up));
	define(OUT_PREFIX, "orlonger");
	check(receiver, "the list has another prefix", pim_addr_is_any(up->upstream_addr));
	define(IN_PREFIX, "orlonger");
	check(receiver, "the list has the prefix again", upstream_has_rp(up));
	undefine();
	check(receiver, "the list goes", pim_addr_is_any(up->upstream_addr));
	define(IN_PREFIX, "orlonger");
	check(receiver, "the list comes back", upstream_has_rp(up));
	unbind_name(rp);
	check(receiver, "the RP goes", pim_addr_is_any(up->upstream_addr));

	for (mode = readers; mode->asks != source_lookup; mode++)
		;
	bind_name(mode);
	/* the time from which every lookup is an old one */
	pim->last_route_change_time = 0;
	define(OUT_PREFIX, "orlonger");
	check(lookup, "a changed list", pim->last_route_change_time != 0);
	unbind_name(mode);
	pim->last_route_change_time = 0;
	define(IN_PREFIX, "orlonger");
	check(lookup, "a list that no mode has", pim->last_route_change_time == 0);
	undefine();
}

/*
 * The groups that stay on the shared tree: the (*,G) of the others sends to the
 * register interface, which hands its packets to the switch to the shortest path.
 */
static bool switches_over(const char *group)
{
	pim_sgaddr sg = { .grp = address(group) };
	const struct pim_interface *reg_ifp = pim->regiface->info;
	const struct pim_upstream *up = pim_upstream_find(pim, &sg);
	const struct channel_oif *oif;

	if (!up)
		return false;
	oif = channel_oil_oif_find(up->channel_oil, reg_ifp->mroute_vif_index);
	return oif && CHECK_FLAG(oif->flags, PIM_OIF_FLAG_PROTO_GM);
}

/* eth0 has the (*,G). */
static bool has_state(const char *group)
{
	pim_sgaddr sg = { .grp = address(group) };
	struct pim_ifchannel *ch, *rpt;

	pim_ifchannel_find(eth0, &sg, &ch, &rpt);
	return ch;
}

/* The route of the (*,G) sends to eth0 for members. */
static bool has_output(const char *group)
{
	pim_sgaddr sg = { .grp = address(group) };
	struct channel_oil *oil = pim_find_channel_oil(pim, &sg);
	const struct channel_oif *oif = oil ? channel_oil_oif_find(oil, pim_ifp->mroute_vif_index)
					    : NULL;

	return oif && CHECK_FLAG(oif->flags, PIM_OIF_FLAG_PROTO_GM);
}

static void member(const char *group, bool there)
{
	pim_sgaddr sg = { .grp = address(group) };

	if (there)
		pim_ifchannel_local_membership_add(eth0, &sg, false);
	else
		pim_ifchannel_local_membership_del(eth0, &sg);
}

static void shared_tree_cases(void)
{
	static const char who[] = "the shared tree of a group with members";
	const struct reader *reader = readers;

	while (reader->asks != shared_tree)
		reader++;
	edit(NB_OP_MODIFY, reader->enable, "PIM_SPT_IMMEDIATE");
	commit();
	member(IN, true);
	check(who, "every group leaves it", switches_over(IN));
	edit(NB_OP_MODIFY, reader->enable, reader->value);
	commit();
	check(who, "no group leaves it", !switches_over(IN));
	bind_name(reader);
	check(who, "with a list that nothing defines every group leaves it", switches_over(IN));
	define(IN_PREFIX, "orlonger");
	check(who, "the list has the group", !switches_over(IN));
	member(OUT, true);
	check(who, "a member comes for a group that is not in the list", switches_over(OUT));
	define(OUT_PREFIX, "orlonger");
	check(who, "the list has another group", switches_over(IN) && !switches_over(OUT));
	member(OUT_TOO, true);
	check(who, "a member comes for a group of the list",
	      has_state(OUT_TOO) && !switches_over(OUT_TOO));
	define(IN_PREFIX, "orlonger");
	check(who, "the list has the first group in the place of the second",
	      !switches_over(IN) && switches_over(OUT));
	undefine();
	check(who, "the list goes", switches_over(IN) && switches_over(OUT));
	unbind_name(reader);
	check(who, "the binding goes", !switches_over(IN) && !switches_over(OUT));
	member(IN, false);
	member(OUT, false);
	member(OUT_TOO, false);
}

static void static_group(const char *group, enum nb_operation op)
{
	char xpath[XPATH_MAXLEN];

	snprintfrr(xpath, sizeof(xpath),
		   IF_GMP_XPATH "static-group[group-addr=%pSX][source-addr=%pSX]", group,
		   PIM_IPV == 4 ? "0.0.0.0" : "::");
	edit(op, xpath, NULL);
	commit();
}

/* The static group IN has its (*,G) on eth0 and the output of it, or none of both. */
static bool static_state(bool there)
{
	if (has_state(IN) == there && has_output(IN) == there)
		return true;
	printf("   the channel is %d, the output %d\n", has_state(IN), has_output(IN));
	return false;
}

/* A static group has its (*,G) while the range of SSM does not have the group. */
static void static_group_cases(void)
{
	static const char who[] = "a static group";
	const struct reader *reader = readers;

	while (reader->asks != ssm)
		reader++;
	static_group(IN, NB_OP_CREATE);
	check(who, "without a list", static_state(true));
	bind_name(reader);
	define(IN_PREFIX, "orlonger");
	check(who, "the range has the group", static_state(false));
	define(OUT_PREFIX, "orlonger");
	check(who, "the range has another group", static_state(true));
	define(IN_PREFIX, "orlonger");
	unbind_name(reader);
	check(who, "the binding goes", static_state(true));
	bind_name(reader);
	check(who, "the binding comes", static_state(false));
	static_group(IN, NB_OP_DESTROY);
	static_group(IN, NB_OP_CREATE);
	check(who, "it comes while the range has the group", static_state(false));
	pim_if_static_group_replay(eth0);
	check(who, "the interface asks for it again", static_state(false));
	define(OUT_PREFIX, "orlonger");
	check(who, "it is there and the range has another group", static_state(true));
	define(IN_PREFIX, "orlonger");
	check(who, "the range has the group again", static_state(false));
	undefine();
	check(who, "the list goes", static_state(true));
	unbind_name(reader);
	static_group(IN, NB_OP_DESTROY);
	check(who, "the group goes", static_state(false));
}

#if PIM_IPV == 4
/* A source that stays while its group leaves the range of SSM and comes back holds one route. */
static void ssm_source_case(void)
{
	struct gm_sock igmp = { .fd = -1, .interface = eth0 };
	struct in_addr source = address("10.0.9.1");
	pim_sgaddr sg = { .src = source, .grp = address(IN) };
	/* another holder of the route */
	struct pim_upstream *up = pim_upstream_add(pim, &sg, NULL, 0, __func__, NULL);
	const struct reader *reader = readers;
	bool held;

	while (reader->asks != ssm)
		reader++;
	bind_name(reader);
	define(IN_PREFIX, "orlonger");
	igmpv3_report_isin(&igmp, source, sg.grp, 1, &source);
	define(OUT_PREFIX, "orlonger");
	define(IN_PREFIX, "orlonger");
	held = up->channel_oil->oil_ref_count == 2;
	igmp_group_delete(find_group_by_addr(&igmp, sg.grp));
	check("a source of SSM", "its group is another kind for a while",
	      held && pim_find_channel_oil(pim, &sg) && up->channel_oil->oil_ref_count == 1);
	undefine();
	unbind_name(reader);
	pim_upstream_del(pim, up, __func__);
}
#endif

/* The commit is refused, and the refusal names the leaf and the policy. */
static bool refused(const char *leaf, const char *policy)
{
	struct nb_context context = { .client = NB_CLIENT_NONE };
	char errmsg[BUFSIZ] = "";
	int ret = nb_candidate_commit(context, candidate, errmsg, sizeof(errmsg));

	nb_config_free(candidate);
	candidate = NULL;
	printf("   %s\n", errmsg);
	return ret == NB_ERR_VALIDATION && strstr(errmsg, strrchr(leaf, '/') + 1) &&
	       strstr(errmsg, policy);
}

/* The leaf of a filter is changed to a policy that is there and has an action of a route. */
static void refused_cases(void)
{
	static const char policy[] = "/frr-policy:policy/policy-statement[name='ROUTES']";
	char xpath[XPATH_MAXLEN];

	snprintf(xpath, sizeof(xpath), "%s/entry[name='ten']/action/type", policy);
	edit(NB_OP_MODIFY, xpath, "accept");
	snprintf(xpath, sizeof(xpath), "%s/entry[name='ten']/action/metric/set", policy);
	edit(NB_OP_MODIFY, xpath, "7");
	define(IN_PREFIX, "orlonger");
	/* the filters are the first three */
	for (const struct reader *filter = readers; filter < readers + 3; filter++) {
		edit(NB_OP_MODIFY, filter->leaf, "ROUTES");
		check(filter->name, "a policy that it can not apply",
		      refused(filter->leaf, "ROUTES") && says(filter, true, true));
		bind_name(filter);
		edit(NB_OP_MODIFY, filter->leaf, "ROUTES");
		check(filter->name, "a policy that it can not apply in the place of its own",
		      refused(filter->leaf, "ROUTES") && says(filter, true, false));
		unbind_name(filter);
	}
	edit(NB_OP_DESTROY, policy, NULL);
	undefine();
}

#if PIM_IPV == 6
/* Two groups with the RP in their address, a range of each, and the RPs */
#define EMBEDDED	   "ff7e:140:2001:db8::1"
#define EMBEDDED_RANGE	   "ff7e:140:2001:db8::/96"
#define EMBEDDED_RP	   "2001:db8::1"
#define EMBEDDED_TOO	   "ff7e:140:2001:db8:0:1:0:1"
#define EMBEDDED_TOO_RANGE "ff7e:140:2001:db8:0:1::/96"
#define EMBEDDED_TOO_RP	   "2001:db8:0:1::1"
#define EMBEDDED_XPATH	   PIM_XPATH "frr-pim-rp:rp/embedded-rp/"

/* The groups that are there have the RP of their address, or none. */
static bool embedded_rps(bool first, bool second)
{
	static const char *const groups[] = { EMBEDDED, EMBEDDED_TOO };
	static const char *const rps[] = { EMBEDDED_RP, EMBEDDED_TOO_RP };
	const bool has[] = { first, second };
	bool ok = true;

	for (size_t i = 0; i < array_size(groups); i++) {
		pim_sgaddr sg = { .grp = address(groups[i]) };
		const struct pim_upstream *up = pim_upstream_find(pim, &sg);

		if (!pim_addr_cmp(up->upstream_addr, has[i] ? address(rps[i]) : PIMADDR_ANY))
			continue;
		printf("   %s has the RP %pI6\n", groups[i], &up->upstream_addr);
		ok = false;
	}
	return ok && pim->embedded_rp.rp_count == (uint32_t)first + second;
}

static void embedded_rp_cases(void)
{
	static const char who[] = "an embedded RP of a group that is there";
	pim_sgaddr first = { .grp = address(EMBEDDED) }, second = { .grp = address(EMBEDDED_TOO) };
	const pim_addr rps[] = { address(EMBEDDED_RP), address(EMBEDDED_TOO_RP) };
	struct pim_upstream *up, *up_too;
	const struct reader *reader = readers;

	while (reader->asks != embedded)
		reader++;
	up = pim_upstream_add(pim, &first, NULL, 0, __func__, NULL);
	up_too = pim_upstream_add(pim, &second, NULL, 0, __func__, NULL);
	check(who, "nobody asks for it", embedded_rps(false, false));
	edit(NB_OP_MODIFY, EMBEDDED_XPATH "enable", "true");
	commit();
	check(who, "it is switched on", embedded_rps(true, true));
	bind_name(reader);
	check(who, "with a list that nothing defines", embedded_rps(true, true));
	define(EMBEDDED_RANGE, "orlonger");
	check(who, "the list has the first group", embedded_rps(true, false));
	define(EMBEDDED_TOO_RANGE, "orlonger");
	check(who, "the list has the second group", embedded_rps(false, true));
	define(NULL, NULL);
	check(who, "a list without a prefix", embedded_rps(false, false));
	undefine();
	check(who, "the list goes", embedded_rps(true, true));
	define(EMBEDDED_RANGE, "orlonger");
	unbind_name(reader);
	check(who, "the binding goes", embedded_rps(true, true));
	bind_name(reader);
	check(who, "the binding comes", embedded_rps(true, false));
	edit(NB_OP_MODIFY, EMBEDDED_XPATH "maximum-rps", "1");
	commit();
	define(EMBEDDED_TOO_RANGE, "orlonger");
	check(who, "one RP at most, and another group", embedded_rps(false, true));
	unbind_name(reader);
	check(who, "one RP at most, and two groups", embedded_rps(false, true));
	edit(NB_OP_MODIFY, EMBEDDED_XPATH "maximum-rps", "2");
	commit();
	check(who, "two RPs at most", embedded_rps(true, true));
	/* what a join or a packet asks for, they are there already */
	pim_embedded_rp_new(pim, &first.grp, &rps[0]);
	pim_embedded_rp_new(pim, &second.grp, &rps[1]);
	edit(NB_OP_MODIFY, EMBEDDED_XPATH "enable", "false");
	commit();
	check(who, "it is switched off", embedded_rps(false, false));
	undefine();
	pim_upstream_del(pim, up, __func__);
	pim_upstream_del(pim, up_too, __func__);
}
#endif

#if PIM_IPV == 4
/* The lists of /policy have no verb: what a candidate RP says of their groups is yes. */
static void candidate_groups_cases(void)
{
	static const char *const types[] = { "exact", "orlonger", "longer" };
	struct policy_object *obj = policy_object_hold_name(POLICY_PREFIXES, 0,
							    POLICY_SPACE_CONFIG, "NAME");
	struct autorp_pkt_grp groups[PIM_POLICY_CANDIDATE_GROUPS];
	bool positive = true;

	for (unsigned int i = 0; i < array_size(types); i++) {
		define(IN_PREFIX, types[i]);
		memset(groups, 0xff, sizeof(groups));
		if (pim_policy_candidate_groups(policy_config_of(obj), groups) != 1 ||
		    groups[0].negprefix != 0) {
			printf("   not one positive group for %s\n", types[i]);
			positive = false;
		}
	}
	check("the groups of a candidate RP", "none is a negative prefix", positive);
	undefine();
	policy_object_release(obj);
}
#endif

/*
 * Who asks a filter. Each caller has a message or a member for the group IN with
 * the source SOURCE or without a source, and says whether the filter took it.
 */
#if PIM_IPV == 4
#define SOURCE	   "10.0.9.1"
#define SOURCES	   "10.0.9.0/24"
#define NO_SOURCE  "0.0.0.0/32"
#define ALL_SOURCE "0.0.0.0/0"
#else
#define SOURCE	   "2001:db8:9::1"
#define SOURCES	   "2001:db8:9::/64"
#define NO_SOURCE  "::/128"
#define ALL_SOURCE "::/0"
#endif

#if PIM_IPV == 4
/* The group of the reports has the source and forgets it. */
static bool group_goes(struct gm_sock *igmp, const char *source)
{
	struct gm_group *group = find_group_by_addr(igmp, address(IN));
	bool had = group && igmp_find_source_by_addr(group, address(source));

	if (group)
		igmp_group_delete(group);
	return had;
}

static bool reported_v2(void)
{
	struct gm_sock igmp = { .fd = -1, .interface = eth0 };
	struct {
		uint8_t type, code;
		uint16_t checksum;
		struct in_addr group;
	} msg = { .type = PIM_IGMP_V2_MEMBERSHIP_REPORT, .group = address(IN) };

	msg.checksum = in_cksum(&msg, sizeof(msg));
	igmp_v2_recv_report(&igmp, address(SOURCE), address(IN), (char *)&msg, sizeof(msg));
	return group_goes(&igmp, "0.0.0.0");
}

static bool reported_exclude(void)
{
	struct gm_sock igmp = { .fd = -1, .interface = eth0 };

	igmpv3_report_isex(&igmp, address(SOURCE), address(IN), 0, NULL, 0);
	return group_goes(&igmp, "0.0.0.0");
}

static bool reported_to_exclude(void)
{
	struct gm_sock igmp = { .fd = -1, .interface = eth0 };

	igmpv3_report_toex(&igmp, address(SOURCE), address(IN), 0, NULL);
	return group_goes(&igmp, "0.0.0.0");
}

static bool reported_source(void)
{
	struct gm_sock igmp = { .fd = -1, .interface = eth0 };
	struct in_addr source = address(SOURCE);

	igmpv3_report_isin(&igmp, address(SOURCE), address(IN), 1, &source);
	return group_goes(&igmp, SOURCE);
}
#endif

/* The join is for an upstream that is another router: it is counted and makes no state. */
static bool joined(void)
{
	struct {
		pim_encoded_unicast upstream;
		uint8_t reserved, groups;
		uint16_t holdtime;
		pim_encoded_group group;
		uint16_t joins, prunes;
		pim_encoded_source source;
	} __attribute__((packed)) msg = {
		.upstream = { .family = PIM_MSG_ADDRESS_FAMILY, .addr = address(RP_ADDRESS) },
		.groups = 1,
		.holdtime = htons(210),
		.group = { .family = PIM_MSG_ADDRESS_FAMILY,
			   .mask = PIM_MAX_BITLEN,
			   .addr = address(IN) },
		.joins = htons(1),
		.source = { .family = PIM_MSG_ADDRESS_FAMILY,
			    .bits = PIM_ENCODE_SPARSE_BIT,
			    .mask = PIM_MAX_BITLEN,
			    .addr = address(SOURCE) },
	};
	struct pim_neighbor neighbor = { .source_addr = address(SOURCE) };
	uint32_t before = pim_ifp->pim_ifstat_join_recv;

	pim_joinprune_recv(eth0, &neighbor, neighbor.source_addr, (uint8_t *)&msg, sizeof(msg));
	return pim_ifp->pim_ifstat_join_recv != before;
}

static struct interface *proxy;

static void member_found(struct interface *ifp, void *arg)
{
	*(bool *)arg = true;
}

/* eth0 has a member, the proxy interface asks who has one that its filter takes. */
static bool proxied_member(pim_addr source)
{
	struct static_group member = { .group_addr = address(IN), .source_addr = source };
	pim_sgaddr sg = { .src = source, .grp = member.group_addr };
	bool found = false;

	pim_ifp->static_group_list = list_new();
	listnode_add(pim_ifp->static_group_list, &member);
	tib_sg_downstream_ifaces_foreach(pim, sg, proxy, NULL, member_found, &found);
	list_delete(&pim_ifp->static_group_list);
	return found;
}

static bool proxied_group(void)
{
	return proxied_member(PIMADDR_ANY);
}

static bool proxied_source(void)
{
	return proxied_member(address(SOURCE));
}

#if PIM_IPV == 6
/* The same for a member that MLD heard on eth0. */
static bool proxied_listener(pim_addr source)
{
	struct gm_if mld = {};
	struct gm_sg member = {
		.sgaddr = { .grp = address(IN), .src = source },
		.iface = &mld,
		.state = GM_SG_JOIN,
		.tib_joined = true,
	};
	bool found = false;

	gm_sgs_init(mld.sgs);
	gm_sgs_add(mld.sgs, &member);
	pim_ifp->mld = &mld;
	tib_sg_downstream_ifaces_foreach(pim, member.sgaddr, proxy, NULL, member_found, &found);
	pim_ifp->mld = NULL;
	gm_sgs_del(mld.sgs, &member);
	gm_sgs_fini(mld.sgs);
	return found;
}

static bool proxied_mld_group(void)
{
	return proxied_listener(PIMADDR_ANY);
}

static bool proxied_mld_source(void)
{
	return proxied_listener(address(SOURCE));
}
#endif

static const struct caller {
	const char *name;
	bool (*taken)(void);
	bool has_source;
	/* the leaf that names its policy */
	const char *leaf;
} callers[] = {
#if PIM_IPV == 4
	{ "an IGMPv2 report", reported_v2, false, IF_GMP_XPATH "policy" },
	{ "an IGMPv3 report for a group", reported_exclude, false, IF_GMP_XPATH "policy" },
	{ "an IGMPv3 change to a group", reported_to_exclude, false, IF_GMP_XPATH "policy" },
	{ "an IGMPv3 report with a source", reported_source, true, IF_GMP_XPATH "policy" },
#endif
	{ "a join", joined, true, PIM_XPATH "pim-join-policy" },
	{ "a group for the proxy", proxied_group, false, PROXY_GMP_XPATH "proxy-policy" },
	{ "a source for the proxy", proxied_source, true, PROXY_GMP_XPATH "proxy-policy" },
#if PIM_IPV == 6
	{ "an MLD group for the proxy", proxied_mld_group, false, PROXY_GMP_XPATH "proxy-policy" },
	{ "an MLD source for the proxy", proxied_mld_source, true, PROXY_GMP_XPATH "proxy-policy" },
#endif
};

/* The proxy interface joined the group for others. It can have a join of its own beside it. */
static bool joined_for_others(const char *group)
{
	const struct pim_interface *proxy_pim = proxy->info;
	const pim_addr addr = address(group);
	const struct gm_join *join;
	struct listnode *node;

	if (!proxy_pim->gm_join_list)
		return false;
	for (ALL_LIST_ELEMENTS_RO(proxy_pim->gm_join_list, node, join))
		if (!pim_addr_cmp(join->group_addr, addr))
			return join->join_type != GM_JOIN_STATIC;
	return false;
}

static bool joins(bool in, bool in_too, bool out)
{
	bool said_in = joined_for_others(IN), said_too = joined_for_others(IN_TOO),
	     said_out = joined_for_others(OUT);

	if (said_in == in && said_too == in_too && said_out == out)
		return true;
	printf("   %d, %d and %d for %d, %d and %d\n", said_in, said_too, said_out, in, in_too,
	       out);
	return false;
}

/* eth0 heard a member of the group. */
static void listener(const char *group, bool there)
{
#if PIM_IPV == 4
	static struct gm_sock igmp = { .fd = -1 };
	struct {
		uint8_t type, code;
		uint16_t checksum;
		struct in_addr group;
	} msg = { .type = PIM_IGMP_V2_MEMBERSHIP_REPORT, .group = address(group) };

	igmp.interface = eth0;
	msg.checksum = in_cksum(&msg, sizeof(msg));
	if (there)
		igmp_v2_recv_report(&igmp, address(SOURCE), address(group), (char *)&msg,
				    sizeof(msg));
	else
		igmp_group_delete(find_group_by_addr(&igmp, address(group)));
#else
	static struct gm_if mld;
	static struct gm_sg sg = { .iface = &mld, .state = GM_SG_JOIN, .tib_joined = true };

	if (there) {
		mld.ifp = eth0;
		mld.pim = pim;
		sg.sgaddr.grp = address(group);
		gm_sgs_init(mld.sgs);
		gm_sgs_add(mld.sgs, &sg);
		pim_ifp->mld = &mld;
	} else {
		pim_ifp->mld = NULL;
		gm_sgs_del(mld.sgs, &sg);
	}
#endif
}

#if PIM_IPV == 4
/* Another router is the DR of eth0: nothing is forwarded, and the proxy asks for the source. */
static bool proxied_behind_another_dr(void)
{
	struct gm_sock igmp = { .fd = -1, .interface = eth0 };
	struct in_addr source = address(SOURCE);
	const pim_addr dr = pim_ifp->pim_dr_addr;
	struct gm_group *group;
	bool asked, forwards;

	pim_ifp->pim_dr_addr = address(RP_ADDRESS);
	igmpv3_report_isin(&igmp, source, address(OUT_TOO), 1, &source);
	group = find_group_by_addr(&igmp, address(OUT_TOO));
	asked = joined_for_others(OUT_TOO);
	forwards =
		IGMP_SOURCE_TEST_FORWARDING(igmp_find_source_by_addr(group, source)->source_flags);
	pim_if_gm_proxy_reevaluate(proxy);
	asked &= joined_for_others(OUT_TOO);
	igmp_group_delete(group);
	pim_ifp->pim_dr_addr = dr;
	return asked && !forwards && !joined_for_others(OUT_TOO);
}
#endif

/* eth0 has members for IN, IN_TOO and OUT before eth1 is a proxy. */
static void proxy_cases(void)
{
	static const char who[] = "a proxy whose members are there";
	const pim_addr out = address(OUT);
	const struct pim_interface *proxy_pim = proxy->info;
	const struct reader *reader = readers;

	while (reader->asks != ssm)
		reader++;
	static_group(IN, NB_OP_CREATE);
	static_group(OUT, NB_OP_CREATE);
	listener(IN_TOO, true);
	check(who, "it is none yet", joins(false, false, false));
	edit(NB_OP_MODIFY, PROXY_GMP_XPATH "proxy", "true");
	commit();
	check(who, "it begins", joins(true, true, true));
	bind_name(reader);
	define(OUT_PREFIX, "orlonger");
	check(who, "a static group is in the range of SSM", joins(true, true, false));
#if PIM_IPV == 4
	check(who, "a source where another router forwards", proxied_behind_another_dr());
#endif
	undefine();
	unbind_name(reader);
	check(who, "no static group is in the range of SSM", joins(true, true, true));
	edit(NB_OP_MODIFY, PROXY_GMP_XPATH "proxy-policy", "NAME");
	commit();
	check(who, "with a policy that nothing defines", joins(false, false, false));
	define(IN_PREFIX, "orlonger");
	check(who, "the policy arrives", joins(true, true, false));
	define(OUT_PREFIX, "orlonger");
	check(who, "its list has another prefix", joins(false, false, true));
	define(NULL, NULL);
	check(who, "a list without a prefix", joins(false, false, false));
	define(IN_PREFIX, "orlonger");
	check(who, "its list has the prefix again", joins(true, true, false));
	pim_if_gm_join_add(proxy, out, PIMADDR_ANY, GM_JOIN_STATIC);
	undefine();
	check(who, "the policy goes, a join of its own stays",
	      joins(false, false, false) && listcount(proxy_pim->gm_join_list) == 1);
	edit(NB_OP_DESTROY, PROXY_GMP_XPATH "proxy-policy", NULL);
	commit();
	check(who, "the binding goes", joins(true, true, true));
	define(OUT_PREFIX, "orlonger");
	edit(NB_OP_MODIFY, PROXY_GMP_XPATH "proxy-policy", "NAME");
	commit();
	check(who, "the binding comes", joins(false, false, true));
	edit(NB_OP_MODIFY, PROXY_GMP_XPATH "proxy", "false");
	commit();
	check(who, "it ends", joins(false, false, false));
	define(IN_PREFIX, "orlonger");
	check(who, "a list that changes behind its end", joins(false, false, false));
	edit(NB_OP_DESTROY, PROXY_GMP_XPATH "proxy-policy", NULL);
	undefine();
	pim_if_gm_join_del(proxy, out, PIMADDR_ANY, GM_JOIN_STATIC);
	listener(IN_TOO, false);
	static_group(IN, NB_OP_DESTROY);
	static_group(OUT, NB_OP_DESTROY);
}

#if PIM_IPV == 6
/* An event asks which embedded RPs are used, when a holder said that it goes. */
static bool embedded_rp_is_there(void)
{
	pim_addr group = address(EMBEDDED);
	const struct pim_rpf *rp;

	if (event_is_scheduled(pim->embedded_rp.t_holder_gone)) {
		event_cancel(&pim->embedded_rp.t_holder_gone);
		pim_embedded_rp_reevaluate(pim);
	}
	rp = RP(pim, group);
	return pim->embedded_rp.rp_count == 1 && rp &&
	       !pim_addr_cmp(rp->rpf_addr, address(EMBEDDED_RP));
}

static void embedded_rp_holder_cases(void)
{
	static const char who[] = "the holders of an embedded RP";
	pim_sgaddr group = { .grp = address(EMBEDDED) };
	pim_sgaddr flow = { .src = address(SOURCE), .grp = group.grp };
	const pim_addr rp = address(EMBEDDED_RP);
	struct pim_interface *proxy_pim = proxy->info;
	struct pim_upstream *up;

	proxy_pim->mroute_vif_index = 2;
	edit(NB_OP_MODIFY, EMBEDDED_XPATH "enable", "true");
	commit();
	pim_embedded_rp_new(pim, &group.grp, &rp);
	pim_ifchannel_local_membership_add(eth0, &group, false);
	pim_ifchannel_local_membership_add(proxy, &group, false);
	check(who, "two interfaces have members", embedded_rp_is_there());
	pim_ifchannel_local_membership_del(eth0, &group);
	check(who, "one of them has none any more", embedded_rp_is_there());
	pim_ifchannel_local_membership_del(proxy, &group);
	check(who, "none has members", !embedded_rp_is_there());
	pim_embedded_rp_new(pim, &group.grp, &rp);
	up = pim_upstream_add(pim, &flow, NULL, 0, __func__, NULL);
	check(who, "a source has it learned", embedded_rp_is_there());
	pim_upstream_del(pim, up, __func__);
	check(who, "the source is gone", !embedded_rp_is_there());
	pim_embedded_rp_new(pim, &group.grp, &rp);
	check(who, "nobody came after all", !embedded_rp_is_there());
	edit(NB_OP_MODIFY, EMBEDDED_XPATH "enable", "false");
	commit();
}
#endif

/* The policy decides by a list of groups or sources with this prefix. */
static void decide(const char *condition, const char *prefix, const char *action, bool others)
{
	static const char entry[] =
		"/frr-policy:policy/policy-statement[name='CALLER']/entry[name=%pSX]/%s%s";
	char xpath[XPATH_MAXLEN];

	if (yang_dnode_exists(running_config->dnode,
			      "/frr-policy:policy/policy-statement[name='CALLER']")) {
		edit(NB_OP_DESTROY, "/frr-policy:policy/policy-statement[name='CALLER']", NULL);
		edit(NB_OP_DESTROY, "/frr-policy:policy/prefix-list[name='CALLER']", NULL);
	}
	snprintfrr(xpath, sizeof(xpath),
		   "/frr-policy:policy/prefix-list[name='CALLER']/prefix[ip-prefix=%pSX][type='orlonger']",
		   prefix);
	edit(NB_OP_CREATE, xpath, NULL);
	snprintfrr(xpath, sizeof(xpath), entry, "ten", "from/multicast/", condition);
	edit(NB_OP_MODIFY, xpath, "CALLER");
	snprintfrr(xpath, sizeof(xpath), entry, "ten", "action/", "type");
	edit(NB_OP_MODIFY, xpath, action);
	if (others) {
		snprintfrr(xpath, sizeof(xpath), entry, "twenty", "action/", "type");
		edit(NB_OP_MODIFY, xpath, "accept");
	}
	commit();
}

static void caller_cases(const struct caller *caller)
{
	const bool source = caller->has_source;

	edit(NB_OP_MODIFY, caller->leaf, "CALLER");
	commit();
	check(caller->name, "a policy that nothing defines", !caller->taken());
	decide("group-prefix-list", IN_PREFIX, "accept", false);
	check(caller->name, "its group", caller->taken());
	decide("group-prefix-list", OUT_PREFIX, "accept", false);
	check(caller->name, "another group", !caller->taken());
	decide("source-prefix-list", SOURCES, "accept", false);
	check(caller->name, "a list of sources", caller->taken() == source);
	decide("source-prefix-list", ALL_SOURCE, "accept", false);
	check(caller->name, "every source", caller->taken());
	/* the two policies of the manual */
	decide("source-prefix-list", NO_SOURCE, "reject", true);
	check(caller->name, "only what has a source", caller->taken() == source);
	decide("source-prefix-list", NO_SOURCE, "accept", false);
	check(caller->name, "only what has no source", caller->taken() == !source);
	edit(NB_OP_DESTROY, caller->leaf, NULL);
	edit(NB_OP_DESTROY, "/frr-policy:policy/policy-statement[name='CALLER']", NULL);
	edit(NB_OP_DESTROY, "/frr-policy:policy/prefix-list[name='CALLER']", NULL);
	commit();
	check(caller->name, "without a policy", caller->taken());
}

/* eth0 and the register interface have an index. */
static void indexes_set(void)
{
	struct pim_interface *reg_ifp;

	assert(pim->regiface);
	reg_ifp = pim->regiface->info;
	reg_ifp->mroute_vif_index = 0;
	pim_ifp->mroute_vif_index = 1;
	pim->mroute_socket = -1;
}

/* The instance without what needs a socket. */
static void instance_start(void)
{
	struct vrf *vrf;

	router = XCALLOC(MTYPE_TMP, sizeof(*router));
	router->master = event_master_create(NULL);
	zprivs_preinit(&pimd_privs);
	vrf_init(NULL, NULL, NULL, NULL);
	vrf = vrf_get(VRF_DEFAULT, VRF_DEFAULT_NAME);
	pim_zebra_init();

	pim = XCALLOC(MTYPE_TMP, sizeof(*pim));
	pim->vrf = vrf;
	vrf->info = pim;
	multicast_interface_list_init(&pim->mif_list);
	pim_ssm_init(pim);
	pim_dm_init(pim);
	pim_nht_init(pim);
	pim_rp_init(pim);
	pim_oil_init(pim);
	pim_upstream_init(pim);
#if PIM_IPV == 4
	pim_msdp_init(pim, router->master);
	pim_autorp_init(pim);
#endif
}

/* clang-format off */
static const struct frr_yang_module_info *const modules[] = {
	&frr_filter_info,
	&frr_interface_info,
	&frr_policy_info,
	&frr_vrf_info,
	&frr_routing_info,
	&frr_pim_info,
	&frr_pim_rp_info,
	&frr_pim_candidate_info,
	&frr_gmp_info,
};
/* clang-format on */

int main(int argc, char **argv)
{
	setvbuf(stdout, NULL, _IOLBF, 0);
	cmd_init(1);
	debug_init();
	access_list_init_new(true);
	policy_module_start(&pim_policy_daemon, pim_policy_vote);
	pim_policy_step_init();
	instance_start();
	nb_init(router->master, modules, array_size(modules), false);
	routing_control_plane_protocols_register_vrf_dependency();

	edit(NB_OP_CREATE, IF_XPATH, NULL);
	commit();
	eth0 = if_lookup_by_name("eth0", VRF_DEFAULT);
	assert(eth0);
	pim_ifp = pim_if_new(eth0, true, true, false, false);
	edit(NB_OP_MODIFY, IF_PIM_XPATH "pim-enable", "true");
	commit();

	for (size_t i = 0; i < array_size(readers); i++)
		reader_cases(&readers[i]);
	filter_cases();
	refused_cases();
	state_cases();
	indexes_set();
	shared_tree_cases();
#if PIM_IPV == 4
	ssm_source_case();
#endif
	static_group_cases();
#if PIM_IPV == 6
	embedded_rp_cases();
#endif
#if PIM_IPV == 4
	candidate_groups_cases();
#endif
	edit(NB_OP_CREATE, PROXY_XPATH, NULL);
	commit();
	proxy = if_lookup_by_name("eth1", VRF_DEFAULT);
	assert(proxy);
	pim_if_new(proxy, true, true, false, false);
	for (size_t i = 0; i < array_size(callers); i++)
		caller_cases(&callers[i]);
	proxy_cases();
#if PIM_IPV == 6
	embedded_rp_holder_cases();
#endif

	printf("end.\n");
	/* the instance, its timers and its sessions go with the program */
	fflush(stdout);
	_exit(failed ? 1 : 0);
}
