// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * frr-bfd's schema and the rules mgmtd runs on it, on trees of the real
 * modules. A tree is made by edits (a path and a value, or a deletion) on an
 * empty tree, then validated by libyang as mgmtd validates a commit, then
 * the modules' validation of the change from a tree before to it runs as
 * mgmtd runs it.
 *
 * - the schema: one tree with every kind of session, a profile with a key
 *   chain and a reflector entry is accepted, the segment order is kept, and
 *   each of the refusals of the schema (its musts, leafrefs, ranges,
 *   patterns, mandatory nodes and the S-BFD mode choice) with libyang's
 *   text;
 * - the rules: a link-local address on a multi-hop session (both lists,
 *   address and source address), an S-BFD name used in two l3vpns,
 *   reflector entries that overlap, and one model at a time beside
 *   frr-bfdd, from either side of the change;
 * - the identity of sessions: of every two entries of a small set of
 *   every kind in two l3vpns, the tree with both is refused, or the keys
 *   bfdd makes for its entries (bfd_model_entry_key()) are not one session
 *   under bfdd's relation (bfd_key_same()).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "command.h"
#include "debug.h"
#include "frrevent.h"
#include "if.h"
#include "keychain.h"
#include "lib_vty.h"
#include "northbound.h"
#include "printfrr.h"
#include "vrf.h"
#include "vty.h"
#include "yang.h"

#include "bfdd/bfd_key.h"
#include "bfdd/bfd_model.h"

static struct event_loop *master;

/* the modules frr-bfd imports or sits beside, without rules of their own */
static const struct frr_yang_module_info frr_bfdd_plain = {
	.name = "frr-bfdd",
	.ignore_cfg_cbs = true,
	.nodes = { { .xpath = NULL } },
};

static const struct frr_yang_module_info frr_services_plain = {
	.name = "frr-services",
	.ignore_cfg_cbs = true,
	.nodes = { { .xpath = NULL } },
};

static const struct frr_yang_module_info *const modules[] = {
	&frr_interface_cli_info,  &frr_vrf_cli_info,
	&ietf_key_chain_cli_info, &ietf_key_chain_deviation_info,
	&frr_services_plain,	  &frr_bfdd_plain,
	&frr_bfd_cli_info,
};

static int failed;

/* One case: its name and whether it held. */
static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* A path and its value (NULL for a list entry or a presence container), or a deletion. */
struct edit {
	const char *xpath;
	const char *value;
	bool del;
};

#define SET(x, v) { .xpath = (x), .value = (v) }
#define MAKE(x)	  { .xpath = (x) }
#define DEL(x)	  { .xpath = (x), .del = true }
#define END	  { .xpath = NULL }

#define KC	    "/ietf-key-chain:key-chains/key-chain[name='KC']"
#define PROF	    "/frr-bfd:bfd/profile[name='P1']"
#define REFL	    "/frr-bfd:bfd/sbfd-reflector"
#define L3(name)    "/frr-services:services/l3vpn[name='" name "']/frr-bfd:bfd"
#define DEF	    L3("default")
#define SH_LL	    DEF "/single-hop[address='fe80::2'][interface='eth0']"
#define SH_V4	    DEF "/single-hop[address='192.0.2.2'][interface='eth1']"
#define MH	    DEF "/multi-hop[address='2001:db8:2::2'][source-address='2001:db8:1::1']"
#define SBFD(l3, n) l3 "/sbfd[name='" n "']"
#define INIT1	    SBFD(DEF, "init1")
#define ECHO1	    SBFD(DEF, "echo1")
#define MH1	    SBFD(DEF, "mh1")

#define BFDD	  "/frr-bfdd:bfdd/bfd"
#define BFDD_PEER BFDD "/sessions/single-hop[dest-addr='192.0.2.9'][interface='*'][vrf='default']"

/*
 * A profile with a key chain, a link-local single-hop peer, an IPv4 one
 * with a source, a multi-hop one, an S-BFD initiator, an S-BFD echo with
 * two segments, a multi-hop S-BFD initiator with minimum-ttl and a
 * reflector entry of a range.
 */
static const struct edit base[] = {
	MAKE(KC),
	SET(PROF "/detect-multiplier", "5"),
	SET(PROF "/transmit-interval", "100"),
	SET(PROF "/authentication/key-chain", "KC"),
	SET(PROF "/authentication/meticulous", "true"),
	SET(REFL "[first-discriminator='100']/last-discriminator", "199"),
	SET(REFL "[first-discriminator='100']/source-address", "2001:db8::1"),
	SET(SH_LL "/profile", "P1"),
	SET(SH_V4 "/source-address", "192.0.2.1"),
	SET(MH "/minimum-ttl", "250"),
	SET(INIT1 "/source-address", "2001:db8:1::1"),
	SET(INIT1 "/initiator/address", "2001:db8:9::9"),
	SET(INIT1 "/initiator/remote-discriminator", "7"),
	SET(ECHO1 "/source-address", "2001:db8:1::1"),
	MAKE(ECHO1 "/echo"),
	SET(ECHO1 "/srv6/source-address", "2001:db8:1::1"),
	SET(ECHO1 "/srv6/segment", "2001:db8:b::1"),
	SET(ECHO1 "/srv6/segment", "2001:db8:a::1"),
	SET(MH1 "/source-address", "10.0.0.1"),
	SET(MH1 "/multi-hop", "true"),
	SET(MH1 "/minimum-ttl", "200"),
	SET(MH1 "/initiator/address", "10.9.9.9"),
	SET(MH1 "/initiator/remote-discriminator", "8"),
	SET(MH1 "/srv6/source-address", "2001:db8:1::1"),
	SET(MH1 "/srv6/segment", "2001:db8:c::1"),
	END,
};

static const struct edit none[] = { END };

/* Apply edits to *tree: false with libyang's text in errmsg when one fails. */
static bool edits_apply(struct lyd_node **tree, const struct edit *edits, char *errmsg,
			size_t errmsg_len)
{
	for (; edits->xpath; edits++) {
		struct lyd_node *node = NULL;
		LY_ERR err;

		if (edits->del) {
			if (lyd_find_path(*tree, edits->xpath, false, &node) != LY_SUCCESS) {
				snprintfrr(errmsg, errmsg_len, "no node %s to delete",
					   edits->xpath);
				return false;
			}
			if (node == *tree)
				*tree = node->next;
			lyd_free_tree(node);
			continue;
		}
		/* the tree holds what the case writes, as an edit of the MD-CLI */
		err = lyd_new_path(*tree, ly_native_ctx, edits->xpath, edits->value, /* dflt-ok */
				   LYD_NEW_PATH_UPDATE, &node);
		if (err != LY_SUCCESS) {
			snprintfrr(errmsg, errmsg_len, "%s", ly_last_errmsg());
			return false;
		}
		if (!*tree)
			*tree = node;
		while (lyd_parent(*tree))
			*tree = lyd_parent(*tree);
		*tree = lyd_first_sibling(*tree);
	}
	return true;
}

/*
 * The tree of the edits of first, then of second, validated by libyang as
 * mgmtd validates a commit: NULL with libyang's text in errmsg when an edit
 * or the validation fails.
 */
static struct nb_config *tree_of(const struct edit *first, const struct edit *second, char *errmsg,
				 size_t errmsg_len)
{
	struct nb_config *config = nb_config_new(NULL);

	errmsg[0] = '\0';
	if (!edits_apply(&config->dnode, first, errmsg, errmsg_len) ||
	    !edits_apply(&config->dnode, second, errmsg, errmsg_len) ||
	    nb_candidate_validate_yang(config, true, errmsg, errmsg_len) != NB_OK) {
		nb_config_free(config);
		return NULL;
	}
	return config;
}

/*
 * The modules' validation of the change from the tree of before to the
 * tree of before and extra: NB_OK, or the refusal with its text in errmsg.
 * A tree libyang refuses is NB_ERR with its text.
 */
static int rules_on(const struct edit *before, const struct edit *extra, char *errmsg,
		    size_t errmsg_len)
{
	struct nb_config *was = tree_of(before, none, errmsg, errmsg_len);
	struct nb_config *is;
	struct nb_config_cbs changes = RB_INITIALIZER(&changes);
	int ret;

	if (!was)
		return NB_ERR;
	is = tree_of(before, extra, errmsg, errmsg_len);
	if (!is) {
		nb_config_free(was);
		return NB_ERR;
	}
	nb_config_diff(was, is, &changes);
	ret = nb_candidate_validate_modules(is, &changes, errmsg, errmsg_len);
	nb_config_diff_del_changes(&changes);
	nb_config_free(is);
	nb_config_free(was);
	return ret;
}

/* The change from before to before and extra is accepted. */
static void accepted(const char *name, const struct edit *before, const struct edit *extra)
{
	char errmsg[1024];
	bool ok = rules_on(before, extra, errmsg, sizeof(errmsg)) == NB_OK;

	if (!ok)
		printf("refused: %s\n", errmsg);
	check(name, ok);
}

/* libyang refuses the tree of before and extra with a text that holds want. */
static void yang_refused(const char *name, const struct edit *before, const struct edit *extra,
			 const char *want)
{
	char errmsg[1024];
	struct nb_config *config = tree_of(before, extra, errmsg, sizeof(errmsg));
	bool ok = !config && strstr(errmsg, want);

	if (config) {
		printf("libyang took the tree where '%s' was due\n", want);
		nb_config_free(config);
	} else if (!ok)
		printf("libyang said '%s' where '%s' was due\n", errmsg, want);
	check(name, ok);
}

/* The rules refuse the change from before to before and extra with exactly want. */
static void refused(const char *name, const struct edit *before, const struct edit *extra,
		    const char *want)
{
	char errmsg[1024];
	int ret = rules_on(before, extra, errmsg, sizeof(errmsg));
	bool ok = ret == NB_ERR_VALIDATION && !strcmp(errmsg, want);

	if (!ok)
		printf("got %d '%s' where '%s' was due\n", ret, errmsg, want);
	check(name, ok);
}

/* The rules refuse the change with a text that holds each of parts. */
static void refused_with(const char *name, const struct edit *before, const struct edit *extra,
			 const char *const *parts)
{
	char errmsg[1024];
	int ret = rules_on(before, extra, errmsg, sizeof(errmsg));
	bool ok = ret == NB_ERR_VALIDATION;

	if (!ok)
		printf("got %d '%s' where a refusal was due\n", ret, errmsg);
	for (; ok && *parts; parts++)
		if (!strstr(errmsg, *parts)) {
			printf("got '%s' without '%s'\n", errmsg, *parts);
			ok = false;
		}
	check(name, ok);
}

/*
 * The schema.
 */

static void segment_order(void)
{
	char errmsg[1024];
	struct nb_config *config = tree_of(base, none, errmsg, sizeof(errmsg));
	const struct lyd_node *srv6, *node, *first = NULL, *second = NULL;
	bool ok = false;

	if (config) {
		srv6 = yang_dnode_get(config->dnode, ECHO1 "/srv6");
		LY_LIST_FOR (srv6 ? lyd_child(srv6) : NULL, node) {
			if (strcmp(node->schema->name, "segment"))
				continue;
			if (!first)
				first = node;
			else if (!second)
				second = node;
		}
		ok = first && second &&
		     !strcmp(yang_dnode_get_string(first, NULL), "2001:db8:b::1") &&
		     !strcmp(yang_dnode_get_string(second, NULL), "2001:db8:a::1");
		nb_config_free(config);
	} else
		printf("refused: %s\n", errmsg);
	check("yang: the segments keep the order they were given in", ok);
}

static void schema_cases(void)
{
	char name63[64], path63[128], name64[65], path64[128];

	accepted("yang: every kind of session, a profile with a key chain, a reflector entry",
		 none, base);
	segment_order();

	{
		const struct edit e[] = { DEL(PROF "/authentication/key-chain"), END };

		yang_refused("yang: meticulous without key-chain", base, e,
			     "meticulous needs key-chain at the same place.");
	}
	{
		const struct edit e[] = {
			SET(SH_V4 "/authentication/meticulous", "true"),
			END,
		};

		yang_refused("yang: meticulous without key-chain on a session", base, e,
			     "meticulous needs key-chain at the same place.");
	}
	{
		const struct edit e[] = {
			MAKE(DEF "/multi-hop[address='2001:db8:2::3'][source-address='10.0.0.1']"),
			END,
		};

		yang_refused("yang: multi-hop address and source of two families", base, e,
			     "address and source-address are of different families.");
	}
	{
		const struct edit e[] = { SET(SH_V4 "/source-address", "2001:db8::5"), END };

		yang_refused("yang: single-hop address and source of two families", base, e,
			     "address and source-address are of different families.");
	}
	{
		const struct edit e[] = { SET(INIT1 "/initiator/address", "10.9.9.9"), END };

		yang_refused("yang: S-BFD initiator IPv4 address from an IPv6 source", base, e,
			     "initiator address and source-address are of different families.");
	}
	{
		const struct edit e[] = { SET(MH1 "/initiator/address", "2001:db8:9::9"), END };

		yang_refused("yang: S-BFD initiator IPv6 address from an IPv4 source", base, e,
			     "initiator address and source-address are of different families.");
	}
	{
		const struct edit e[] = { DEL(ECHO1 "/srv6"), END };

		yang_refused("yang: S-BFD echo without srv6", base, e,
			     "An S-BFD echo session needs srv6.");
	}
	{
		const struct edit e[] = { SET(SH_V4 "/profile", "NOPE"), END };

		yang_refused("yang: a profile that does not exist", base, e,
			     "Invalid leafref value \"NOPE\"");
	}
	{
		const struct edit e[] = { SET(PROF "/authentication/key-chain", "NOPE"), END };

		yang_refused("yang: a key chain that does not exist", base, e,
			     "Invalid leafref value \"NOPE\"");
	}
	{
		const struct edit e[] = { DEL(KC), END };

		yang_refused("yang: the key chain a profile names deleted", base, e,
			     "Invalid leafref value \"KC\"");
	}
	{
		const struct edit e[] = { DEL(PROF), END };

		yang_refused("yang: the profile a session names deleted", base, e,
			     "Invalid leafref value \"P1\"");
	}
	{
		const struct edit e[] = { SET(INIT1 "/minimum-ttl", "10"), END };

		yang_refused("yang: minimum-ttl on a single hop S-BFD session", base, e,
			     "minimum-ttl applies to multi hop S-BFD sessions only.");
	}
	{
		const struct edit e[] = { SET(MH1 "/multi-hop", "false"), END };

		yang_refused("yang: minimum-ttl on an S-BFD session with multi-hop false", base, e,
			     "minimum-ttl applies to multi hop S-BFD sessions only.");
	}
	{
		const struct edit e[] = {
			SET(REFL "[first-discriminator='100']/last-discriminator", "99"),
			END,
		};

		yang_refused("yang: a reflector entry with last below first", base, e,
			     "last-discriminator is lower than first-discriminator.");
	}
	{
		const struct edit e[] = {
			SET(SBFD(DEF, "nomode") "/source-address", "2001:db8:1::1"),
			END,
		};

		yang_refused("yang: an S-BFD session without mode", base, e,
			     "Mandatory choice \"mode\" data do not exist.");
	}
	{
		const struct edit e[] = {
			SET(SBFD(DEF, "nosrc") "/initiator/address", "2001:db8:9::9"),
			SET(SBFD(DEF, "nosrc") "/initiator/remote-discriminator", "9"),
			END,
		};

		yang_refused("yang: an S-BFD session without source-address", base, e,
			     "Mandatory node \"source-address\" instance does not exist.");
	}
	{
		const struct edit e[] = {
			MAKE(DEF "/single-hop[address='fe80::3%eth0'][interface='eth0']"),
			END,
		};

		yang_refused("yang: a zoned address", base, e, "fe80::3%eth0");
	}
	memset(name64, 'a', 64);
	name64[64] = '\0';
	snprintfrr(path64, sizeof(path64), "/frr-bfd:bfd/profile[name=%pSX]", name64);
	{
		const struct edit e[] = { MAKE(path64), END };

		yang_refused("yang: a profile name of 64 characters", base, e,
			     "Unsatisfied length");
	}
	memset(name63, 'a', 63);
	name63[63] = '\0';
	snprintfrr(path63, sizeof(path63), "/frr-bfd:bfd/profile[name=%pSX]", name63);
	{
		const struct edit e[] = { MAKE(path63), END };

		accepted("yang: a profile name of 63 characters", base, e);
	}
	{
		const struct edit e[] = { MAKE("/frr-bfd:bfd/profile[name='a b']"), END };

		yang_refused("yang: a profile name with a space", base, e, "Unsatisfied pattern");
	}
	{
		const struct edit e[] = {
			SET(ECHO1 "/srv6/segment", "2001:db8:c::1"),
			SET(ECHO1 "/srv6/segment", "2001:db8:d::1"),
			SET(ECHO1 "/srv6/segment", "2001:db8:e::1"),
			SET(ECHO1 "/srv6/segment", "2001:db8:f::1"),
			SET(ECHO1 "/srv6/segment", "2001:db8:10::1"),
			END,
		};

		yang_refused("yang: seven segments", base, e, "Too many \"segment\" instances.");
	}
}

/*
 * Names of the length bfdd keeps whole: an interface name as the kernel
 * holds it (15 bytes), an S-BFD name as the key of a list entry of the
 * state walk (127 bytes).
 */
static void name_length_cases(void)
{
	char ifname[17], path[512];

	memset(ifname, 'e', sizeof(ifname) - 1);
	ifname[15] = '\0';
	snprintfrr(path, sizeof(path), DEF "/single-hop[address='192.0.2.7'][interface=%pSX]",
		   ifname);
	{
		const struct edit e[] = { MAKE(path), END };

		accepted("yang: an interface name of 15 characters", base, e);
	}
	ifname[15] = 'e';
	ifname[16] = '\0';
	snprintfrr(path, sizeof(path), DEF "/single-hop[address='192.0.2.7'][interface=%pSX]",
		   ifname);
	{
		const struct edit e[] = { MAKE(path), END };

		yang_refused("yang: an interface name of 16 characters", base, e,
			     "Unsatisfied length");
	}
	{
		const struct edit e[] = {
			MAKE(DEF "/single-hop[address='192.0.2.7'][interface='eth 1']"),
			END,
		};

		yang_refused("yang: an interface name with a space", base, e,
			     "Unsatisfied pattern");
	}

	for (unsigned int len = 127; len <= 128; len++) {
		char sbfd[129], src[600], addr[600], discr[600], what[64];

		memset(sbfd, 's', len);
		sbfd[len] = '\0';
		snprintfrr(src, sizeof(src), DEF "/sbfd[name=%pSX]/source-address", sbfd);
		snprintfrr(addr, sizeof(addr), DEF "/sbfd[name=%pSX]/initiator/address", sbfd);
		snprintfrr(discr, sizeof(discr),
			   DEF "/sbfd[name=%pSX]/initiator/remote-discriminator", sbfd);
		snprintfrr(what, sizeof(what), "yang: an S-BFD name of %u characters", len);
		{
			const struct edit e[] = {
				SET(src, "2001:db8:1::1"),
				SET(addr, "2001:db8:9::9"),
				SET(discr, "11"),
				END,
			};

			if (len == 127)
				accepted(what, base, e);
			else
				yang_refused(what, base, e, "Unsatisfied length");
		}
	}
}

/*
 * The rules.
 */

static void multi_hop_cases(void)
{
	{
		const struct edit e[] = {
			MAKE(DEF "/multi-hop[address='fe80::5'][source-address='2001:db8:1::1']"),
			END,
		};

		refused("rules: a link-local address on a multi-hop session", base, e,
			"l3vpn default: bfd multi-hop fe80::5 2001:db8:1::1: a multi-hop session takes no link-local address (fe80::5)");
	}
	{
		const struct edit e[] = {
			MAKE(DEF "/multi-hop[address='2001:db8:2::3'][source-address='fe80::1']"),
			END,
		};

		refused("rules: a link-local source on a multi-hop session", base, e,
			"l3vpn default: bfd multi-hop 2001:db8:2::3 fe80::1: a multi-hop session takes no link-local address (fe80::1)");
	}
	{
		const struct edit e[] = { SET(MH1 "/multi-hop", "true"), END };
		const struct edit ll[] = {
			SET(SBFD(DEF, "mh2") "/source-address", "2001:db8:1::1"),
			SET(SBFD(DEF, "mh2") "/multi-hop", "true"),
			SET(SBFD(DEF, "mh2") "/initiator/address", "fe80::9"),
			SET(SBFD(DEF, "mh2") "/initiator/remote-discriminator", "9"),
			END,
		};

		accepted("rules: a multi-hop S-BFD session of global addresses", base, e);
		refused("rules: a link-local initiator address on a multi-hop S-BFD session", base,
			ll,
			"l3vpn default: bfd sbfd mh2: a multi-hop session takes no link-local address (fe80::9)");
	}
	{
		const struct edit e[] = {
			SET(SBFD(DEF, "mh3") "/source-address", "fe80::1"),
			SET(SBFD(DEF, "mh3") "/multi-hop", "true"),
			SET(SBFD(DEF, "mh3") "/initiator/address", "2001:db8:9::9"),
			SET(SBFD(DEF, "mh3") "/initiator/remote-discriminator", "9"),
			END,
		};

		refused("rules: a link-local source on a multi-hop S-BFD session", base, e,
			"l3vpn default: bfd sbfd mh3: a multi-hop session takes no link-local address (fe80::1)");
	}
	{
		const struct edit e[] = {
			SET(SBFD(DEF, "mh4") "/source-address", "fe80::1"),
			SET(SBFD(DEF, "mh4") "/multi-hop", "true"),
			MAKE(SBFD(DEF, "mh4") "/echo"),
			SET(SBFD(DEF, "mh4") "/srv6/source-address", "2001:db8:1::1"),
			SET(SBFD(DEF, "mh4") "/srv6/segment", "2001:db8:b::1"),
			END,
		};

		refused("rules: a link-local source on a multi-hop S-BFD echo session", base, e,
			"l3vpn default: bfd sbfd mh4: a multi-hop session takes no link-local address (fe80::1)");
	}
	{
		const struct edit e[] = {
			SET(SBFD(DEF, "ll1") "/source-address", "fe80::1"),
			SET(SBFD(DEF, "ll1") "/initiator/address", "fe80::9"),
			SET(SBFD(DEF, "ll1") "/initiator/remote-discriminator", "9"),
			SET(SBFD(DEF, "ll2") "/source-address", "fe80::1"),
			SET(SBFD(DEF, "ll2") "/multi-hop", "false"),
			SET(SBFD(DEF, "ll2") "/initiator/address", "fe80::9"),
			SET(SBFD(DEF, "ll2") "/initiator/remote-discriminator", "10"),
			END,
		};

		accepted("rules: link-local addresses on S-BFD sessions with multi-hop unset and false",
			 base, e);
	}
	{
		const struct edit e[] = {
			MAKE(L3("RED") "/multi-hop[address='fe80::5'][source-address='fe80::1']"),
			END,
		};

		refused("rules: a link-local multi-hop session in another l3vpn", base, e,
			"l3vpn RED: bfd multi-hop fe80::5 fe80::1: a multi-hop session takes no link-local address (fe80::5)");
	}
	{
		const struct edit e[] = {
			MAKE(DEF "/multi-hop[address='169.254.0.5'][source-address='10.0.0.1']"),
			END,
		};

		refused("rules: an IPv4 link-local address on a multi-hop session", base, e,
			"l3vpn default: bfd multi-hop 169.254.0.5 10.0.0.1: a multi-hop session takes no link-local address (169.254.0.5)");
	}
	{
		const struct edit e[] = {
			MAKE(DEF "/multi-hop[address='10.0.0.5'][source-address='169.254.255.1']"),
			END,
		};

		refused("rules: an IPv4 link-local source on a multi-hop session", base, e,
			"l3vpn default: bfd multi-hop 10.0.0.5 169.254.255.1: a multi-hop session takes no link-local address (169.254.255.1)");
	}
	{
		const struct edit e[] = {
			MAKE(DEF "/multi-hop[address='169.255.0.5'][source-address='169.253.0.1']"),
			END,
		};

		accepted("rules: IPv4 addresses beside the link-local range on a multi-hop session",
			 base, e);
	}
	{
		const struct edit e[] = {
			SET(SBFD(DEF, "mh5") "/source-address", "10.0.0.1"),
			SET(SBFD(DEF, "mh5") "/multi-hop", "true"),
			SET(SBFD(DEF, "mh5") "/initiator/address", "169.254.9.9"),
			SET(SBFD(DEF, "mh5") "/initiator/remote-discriminator", "9"),
			SET(SBFD(DEF, "mh5") "/srv6/source-address", "2001:db8:1::1"),
			SET(SBFD(DEF, "mh5") "/srv6/segment", "2001:db8:c::1"),
			END,
		};

		refused("rules: an IPv4 link-local initiator address on a multi-hop S-BFD session",
			base, e,
			"l3vpn default: bfd sbfd mh5: a multi-hop session takes no link-local address (169.254.9.9)");
	}
}

static void sbfd_name_cases(void)
{
	{
		const struct edit e[] = {
			SET(SBFD(L3("RED"), "init1") "/source-address", "2001:db8:1::1"),
			SET(SBFD(L3("RED"), "init1") "/initiator/address", "2001:db8:9::9"),
			SET(SBFD(L3("RED"), "init1") "/initiator/remote-discriminator", "7"),
			END,
		};

		refused("rules: one S-BFD name in two l3vpns", base, e,
			"bfd sbfd init1: in l3vpn RED and in l3vpn default: an S-BFD session name is unique on the router");
	}
	{
		const struct edit e[] = {
			SET(SBFD(L3("RED"), "init2") "/source-address", "2001:db8:1::1"),
			SET(SBFD(L3("RED"), "init2") "/initiator/address", "2001:db8:9::9"),
			SET(SBFD(L3("RED"), "init2") "/initiator/remote-discriminator", "7"),
			END,
		};

		accepted("rules: two S-BFD names in two l3vpns", base, e);
	}
}

static void reflector_cases(void)
{
	{
		const struct edit e[] = {
			SET(REFL "[first-discriminator='150']/last-discriminator", "250"),
			SET(REFL "[first-discriminator='150']/source-address", "2001:db8::1"),
			END,
		};

		refused("rules: two reflector entries that overlap", base, e,
			"The sbfd reflector entries 100-199 and 150-250 overlap");
	}
	{
		const struct edit e[] = {
			SET(REFL "[first-discriminator='199']/last-discriminator", "199"),
			SET(REFL "[first-discriminator='199']/source-address", "2001:db8::2"),
			END,
		};

		refused("rules: a single discriminator inside a reflector range", base, e,
			"The sbfd reflector entries 100-199 and 199 overlap");
	}
	{
		const struct edit e[] = {
			SET(REFL "[first-discriminator='200']/last-discriminator", "300"),
			SET(REFL "[first-discriminator='200']/source-address", "2001:db8::2"),
			END,
		};

		accepted("rules: two reflector entries side by side", base, e);
	}
}

/*
 * The identity of sessions.
 */

static void unspecified_cases(void)
{
	static const char *const want = "The unspecified address names no system.";
	static const struct {
		const char *name;
		struct edit e[3];
	} cases[] = {
		{ "yang: a multi-hop source 0.0.0.0",
		  { MAKE(DEF "/multi-hop[address='192.0.2.9'][source-address='0.0.0.0']"), END } },
		{ "yang: a multi-hop source ::",
		  { MAKE(DEF "/multi-hop[address='2001:db8:9::9'][source-address='::']"), END } },
		{ "yang: a multi-hop source written 0::0",
		  { MAKE(DEF "/multi-hop[address='2001:db8:9::9'][source-address='0::0']"), END } },
		{ "yang: a multi-hop peer 0.0.0.0",
		  { MAKE(DEF "/multi-hop[address='0.0.0.0'][source-address='192.0.2.1']"), END } },
		{ "yang: a single-hop peer ::",
		  { MAKE(DEF "/single-hop[address='::'][interface='eth3']"), END } },
		{ "yang: a single-hop source 0.0.0.0",
		  { SET(SH_V4 "/source-address", "0.0.0.0"), END } },
		{ "yang: an S-BFD initiator's source ::",
		  { SET(INIT1 "/source-address", "::"), END } },
		{ "yang: an S-BFD initiator's peer ::",
		  { SET(INIT1 "/initiator/address", "::"), END } },
		{ "yang: an S-BFD echo source ::", { SET(ECHO1 "/source-address", "::"), END } },
		{ "yang: an SRv6 source ::", { SET(ECHO1 "/srv6/source-address", "::"), END } },
	};
	size_t i;

	for (i = 0; i < array_size(cases); i++)
		yang_refused(cases[i].name, base, cases[i].e, want);
}

/*
 * S-BFD as the packet code does it.
 */

#define ECHO2 SBFD(DEF, "echo2")

static void sbfd_cases(void)
{
	static const struct edit echo_mh[] = {
		SET(ECHO2 "/source-address", "2001:db8:1::1"),
		SET(ECHO2 "/multi-hop", "true"),
		MAKE(ECHO2 "/echo"),
		SET(ECHO2 "/srv6/source-address", "2001:db8:1::1"),
		SET(ECHO2 "/srv6/segment", "2001:db8:a::1"),
		END,
	};
	static const struct {
		const char *name;
		struct edit e[2];
		const char *want;
	} refusals[] = {
		{ "yang: authentication on an S-BFD initiator",
		  { SET(INIT1 "/authentication/key-chain", "KC"), END },
		  "authentication does not apply to S-BFD sessions." },
		{ "yang: authentication on an S-BFD echo session",
		  { SET(ECHO1 "/authentication/key-chain", "KC"), END },
		  "authentication does not apply to S-BFD sessions." },
		{ "yang: receive-interval on an S-BFD initiator",
		  { SET(INIT1 "/receive-interval", "300"), END },
		  "receive-interval does not apply to an S-BFD initiator." },
		{ "yang: an IPv4 S-BFD initiator without srv6",
		  { DEL(MH1 "/srv6"), END },
		  "An IPv4 S-BFD initiator needs srv6." },
	};
	size_t i;

	for (i = 0; i < array_size(refusals); i++)
		yang_refused(refusals[i].name, base, refusals[i].e, refusals[i].want);
	{
		const struct edit e[] = { SET(ECHO1 "/receive-interval", "300"), END };

		accepted("yang: receive-interval on an S-BFD echo session", base, e);
	}
	accepted("yang: a multi-hop S-BFD echo session", base, echo_mh);
	{
		/* the multi-hop echo session and its minimum-ttl */
		struct edit e[array_size(echo_mh) + 1];

		memcpy(e, echo_mh, sizeof(echo_mh));
		e[array_size(echo_mh) - 1] = (struct edit)SET(ECHO2 "/minimum-ttl", "10");
		e[array_size(echo_mh)] = (struct edit)END;
		yang_refused("yang: minimum-ttl on a multi-hop S-BFD echo session", base, e,
			     "minimum-ttl does not apply to S-BFD echo sessions.");
	}
}

/* The reflector answers from the address an initiator sent to: no source of its own. */
static void reflector_source_cases(void)
{
	{
		const struct edit e[] = {
			SET(REFL "[first-discriminator='300']/last-discriminator", "300"),
			END,
		};

		accepted("yang: a reflector entry without source-address", base, e);
	}
	{
		const struct edit e[] = {
			SET(REFL "[first-discriminator='100']/source-address", "2001:db8::1"),
			END,
		};

		yang_refused("yang: a reflector entry takes no source-address", base, e,
			     "source-address");
	}
}

static void mapped_cases(void)
{
	static const char *const want =
		"An IPv4-mapped IPv6 address is refused: give the IPv4 address.";
	static const struct {
		const char *name;
		struct edit e[3];
	} cases[] = {
		{ "yang: a mapped multi-hop peer",
		  { MAKE(DEF "/multi-hop[address='::ffff:192.0.2.9'][source-address='2001:db8::1']"),
		    END } },
		{ "yang: a mapped multi-hop source written in hexadecimal",
		  { MAKE(DEF
			 "/multi-hop[address='2001:db8:9::9'][source-address='::ffff:c000:201']"),
		    END } },
		{ "yang: a mapped single-hop peer",
		  { MAKE(DEF "/single-hop[address='::ffff:192.0.2.2'][interface='eth3']"), END } },
		{ "yang: a mapped single-hop source",
		  { SET(SH_LL "/source-address", "::ffff:192.0.2.1"), END } },
		{ "yang: a mapped S-BFD source",
		  { SET(INIT1 "/source-address", "::ffff:10.0.0.1"), END } },
		{ "yang: a mapped S-BFD initiator peer",
		  { SET(INIT1 "/initiator/address", "::ffff:10.9.9.9"), END } },
		{ "yang: a mapped SRv6 source",
		  { SET(ECHO1 "/srv6/source-address", "::ffff:10.0.0.1"), END } },
	};
	size_t i;

	for (i = 0; i < array_size(cases); i++)
		yang_refused(cases[i].name, base, cases[i].e, want);
}

/* An entry of the identity walk: its edits. */
#define WALK_EDITS 5
struct walk_entry {
	char path[WALK_EDITS][192];
	char value[WALK_EDITS][48];
	struct edit edits[WALK_EDITS + 1];
	int n;
};

#define WALK_ENTRIES 80
static struct walk_entry walk_entries[WALK_ENTRIES];
static int nwalk;

static struct walk_entry *walk_new(void)
{
	struct walk_entry *w;

	assert(nwalk < WALK_ENTRIES);
	w = &walk_entries[nwalk++];
	memset(w, 0, sizeof(*w));
	return w;
}

/* One more edit of w: the path below the l3vpn's bfd, a value or NULL. */
PRINTFRR(4, 5)
static void walk_edit(struct walk_entry *w, const char *l3vpn, const char *value, const char *fmt,
		      ...)
{
	char below[160];
	va_list ap;

	assert(w->n < WALK_EDITS);
	va_start(ap, fmt);
	vsnprintfrr(below, sizeof(below), fmt, ap);
	va_end(ap);
	snprintfrr(w->path[w->n], sizeof(w->path[w->n]),
		   "/frr-services:services/l3vpn[name=%pSX]/frr-bfd:bfd/%s", l3vpn, below);
	w->edits[w->n].xpath = w->path[w->n];
	if (value) {
		strlcpy(w->value[w->n], value, sizeof(w->value[w->n]));
		w->edits[w->n].value = w->value[w->n];
	}
	w->n++;
}

/*
 * The entries: in l3vpn default and red, single-hop to an IPv4, a global
 * and a link-local IPv6 peer on two interfaces, without a source, with one
 * and with the unspecified one; multi-hop to an IPv4 and an IPv6 peer from
 * two sources and the unspecified one; S-BFD initiators and echo sessions
 * of two names from a source and the unspecified one, and a multi-hop
 * initiator.
 */
static void walk_entries_make(void)
{
	static const char *const l3vpns[] = { "default", "red" };
	static const char *const sh_peers[] = { "192.0.2.2", "2001:db8::2", "fe80::2" };
	static const char *const sh_sources[2][3] = { { NULL, "192.0.2.1", "0.0.0.0" },
						      { NULL, "2001:db8::1", "::" } };
	static const char *const mh_peers[] = { "192.0.2.9", "2001:db8:9::9" };
	static const char *const mh_sources[2][3] = { { "192.0.2.1", "198.51.100.1", "0.0.0.0" },
						      { "2001:db8::1", "2001:db8:5::1", "::" } };
	static const char *const sbfd_sources[] = { "2001:db8:1::1", "::" };
	static const char *const ifnames[] = { "eth0", "eth1" };
	struct walk_entry *w;
	char mh_name[16];
	size_t l, p, i, s, n;

	for (l = 0; l < array_size(l3vpns); l++) {
		const char *l3 = l3vpns[l];

		for (p = 0; p < array_size(sh_peers); p++)
			for (i = 0; i < array_size(ifnames); i++)
				for (s = 0; s < 3; s++) {
					const char *src = sh_sources[p > 0][s];

					w = walk_new();
					walk_edit(w, l3, NULL,
						  "single-hop[address=%pSX][interface=%pSX]",
						  sh_peers[p], ifnames[i]);
					if (src)
						walk_edit(w, l3, src,
							  "single-hop[address=%pSX][interface=%pSX]/source-address",
							  sh_peers[p], ifnames[i]);
				}
		for (p = 0; p < array_size(mh_peers); p++)
			for (s = 0; s < 3; s++) {
				w = walk_new();
				walk_edit(w, l3, NULL,
					  "multi-hop[address=%pSX][source-address=%pSX]",
					  mh_peers[p], mh_sources[p][s]);
			}
		for (n = 1; n <= 2; n++)
			for (s = 0; s < array_size(sbfd_sources); s++) {
				w = walk_new();
				walk_edit(w, l3, sbfd_sources[s],
					  "sbfd[name='i%zu']/source-address", n);
				walk_edit(w, l3, "2001:db8:9::9",
					  "sbfd[name='i%zu']/initiator/address", n);
				walk_edit(w, l3, "7",
					  "sbfd[name='i%zu']/initiator/remote-discriminator", n);
				w = walk_new();
				walk_edit(w, l3, sbfd_sources[s],
					  "sbfd[name='e%zu']/source-address", n);
				walk_edit(w, l3, NULL, "sbfd[name='e%zu']/echo", n);
				walk_edit(w, l3, "2001:db8:1::1",
					  "sbfd[name='e%zu']/srv6/source-address", n);
				walk_edit(w, l3, "2001:db8:a::1", "sbfd[name='e%zu']/srv6/segment",
					  n);
			}
		snprintfrr(mh_name, sizeof(mh_name), "m-%s", l3);
		w = walk_new();
		walk_edit(w, l3, "2001:db8:1::1", "sbfd[name=%pSX]/source-address", mh_name);
		walk_edit(w, l3, "true", "sbfd[name=%pSX]/multi-hop", mh_name);
		walk_edit(w, l3, "2001:db8:9::9", "sbfd[name=%pSX]/initiator/address", mh_name);
		walk_edit(w, l3, "8", "sbfd[name=%pSX]/initiator/remote-discriminator", mh_name);
	}
}

/* The tree of the edits of first and second if libyang and the rules accept it, else NULL. */
static struct nb_config *accepted_tree(const struct edit *first, const struct edit *second)
{
	struct nb_config *empty, *is;
	struct nb_config_cbs changes = RB_INITIALIZER(&changes);
	char errmsg[1024];
	int ret;

	is = tree_of(first, second, errmsg, sizeof(errmsg));
	if (!is)
		return NULL;
	empty = nb_config_new(NULL);
	nb_config_diff(empty, is, &changes);
	ret = nb_candidate_validate_modules(is, &changes, errmsg, sizeof(errmsg));
	nb_config_diff_del_changes(&changes);
	nb_config_free(empty);
	if (ret == NB_OK)
		return is;
	nb_config_free(is);
	return NULL;
}

struct walk_keys {
	struct bfd_key key[4];
	char path[4][XPATH_MAXLEN];
	int n;
	const char *vrf;
};

static int walk_key_of(const struct lyd_node *e, void *arg)
{
	struct walk_keys *k = arg;

	assert(k->n < (int)array_size(k->key));
	bfd_model_entry_key(e, k->vrf, &k->key[k->n]);
	yang_dnode_get_path(e, k->path[k->n], sizeof(k->path[k->n]));
	k->n++;
	return YANG_ITER_CONTINUE;
}

static int walk_l3vpn_keys(const struct lyd_node *l3vpn, void *arg)
{
	static const char *const lists[] = { "frr-bfd:bfd/single-hop", "frr-bfd:bfd/multi-hop",
					     "frr-bfd:bfd/sbfd" };
	struct walk_keys *k = arg;
	size_t i;

	k->vrf = vrf_of_l3vpn(l3vpn, NULL);
	for (i = 0; i < array_size(lists); i++)
		yang_dnode_iterate(walk_key_of, k, l3vpn, "%s", lists[i]);
	return YANG_ITER_CONTINUE;
}

static void identity_walk(void)
{
	unsigned long accepted = 0, refused = 0, same = 0;
	int a, b, i, j;

	walk_entries_make();
	for (a = 0; a < nwalk; a++)
		for (b = a; b < nwalk; b++) {
			struct nb_config *config = accepted_tree(walk_entries[a].edits,
								 walk_entries[b].edits);
			struct walk_keys k = {};

			if (!config) {
				refused++;
				continue;
			}
			accepted++;
			yang_dnode_iterate(walk_l3vpn_keys, &k, config->dnode,
					   "/frr-services:services/l3vpn");
			for (i = 0; i < k.n; i++)
				for (j = i + 1; j < k.n; j++) {
					if (!bfd_key_same(&k.key[i], &k.key[j]))
						continue;
					if (same++ < 5)
						printf("one session at run time: %s and %s\n",
						       k.path[i], k.path[j]);
				}
			nb_config_free(config);
		}
	printf("identity walk: %d entries, %lu trees accepted, %lu refused\n", nwalk, accepted,
	       refused);
	check("rules: no two entries the rules accept are one session at run time",
	      same == 0 && accepted > 0);
}

static void exclusive_cases(void)
{
	static const struct edit bfdd_peer[] = { MAKE(BFDD_PEER), END };
	static const struct edit bfdd_profile[] = { MAKE(BFDD "/profile[name='Q']"), END };
	static const struct edit bfdd_reflector[] = {
		SET(BFDD "/sbfd-reflector[first-discriminator='5']/last-discriminator", "5"),
		SET(BFDD "/sbfd-reflector[first-discriminator='5']/source-address", "2001:db8::1"),
		END,
	};
	static const struct edit bfdd_empty[] = { MAKE(BFDD), END };
	static const struct edit profile[] = { MAKE(PROF), END };
	static const struct edit reflector[] = {
		SET(REFL "[first-discriminator='100']/last-discriminator", "199"),
		SET(REFL "[first-discriminator='100']/source-address", "2001:db8::1"),
		END,
	};
	static const struct edit session[] = { MAKE(SH_V4), END };
	static const struct edit l3vpn_only[] = {
		MAKE("/frr-services:services/l3vpn[name='default']"),
		MAKE(BFDD_PEER),
		END,
	};
	static const struct edit move[] = { DEL(BFDD_PEER), MAKE(SH_V4), END };
	const char *const both[] = { "frr-bfd and frr-bfdd both hold BFD configuration", NULL };
	const char *const by_profile[] = { both[0], "/frr-bfdd:bfdd/bfd/profile[name='Q']", NULL };
	const char *const by_peer[] = { both[0], "/frr-bfdd:bfdd/bfd/sessions/single-hop", NULL };
	const char *const by_reflector[] = { both[0], "/frr-bfdd:bfdd/bfd/sbfd-reflector", NULL };
	const char *const of_profile[] = { both[0], "/frr-bfd:bfd/profile[name='P1']", NULL };
	const char *const of_reflector[] = { both[0], "/frr-bfd:bfd/sbfd-reflector", NULL };
	const char *const of_session[] = { both[0], "/frr-bfd:bfd/single-hop", NULL };

	/* a change of frr-bfdd alone beside frr-bfd */
	refused_with("one model: a frr-bfdd profile beside frr-bfd", base, bfdd_profile,
		     by_profile);
	refused_with("one model: a frr-bfdd peer beside frr-bfd", base, bfdd_peer, by_peer);
	refused_with("one model: a frr-bfdd reflector entry beside frr-bfd", base, bfdd_reflector,
		     by_reflector);
	/* a change of frr-bfd alone beside frr-bfdd */
	refused_with("one model: a frr-bfd profile beside frr-bfdd", bfdd_peer, profile,
		     of_profile);
	refused_with("one model: a frr-bfd reflector entry beside frr-bfdd", bfdd_peer, reflector,
		     of_reflector);
	refused_with("one model: a frr-bfd session beside frr-bfdd", bfdd_profile, session,
		     of_session);
	/* what is not configuration of a model */
	accepted("one model: frr-bfdd's empty bfd node beside frr-bfd", base, bfdd_empty);
	accepted("one model: frr-bfd's empty node of an l3vpn beside frr-bfdd", none, l3vpn_only);
	accepted("one model: frr-bfdd alone", none, bfdd_peer);
	accepted("one model: one commit moves a peer from frr-bfdd to frr-bfd", bfdd_peer, move);
}

int main(int argc, char **argv)
{
	master = event_master_create(NULL);
	cmd_init(1);
	cmd_hostname_set("test");
	vty_init(master, false);
	lib_cmd_init();
	debug_init();
	nb_init(master, modules, array_size(modules), false);

	schema_cases();
	name_length_cases();
	multi_hop_cases();
	sbfd_name_cases();
	reflector_cases();
	exclusive_cases();
	unspecified_cases();
	mapped_cases();
	sbfd_cases();
	reflector_source_cases();
	identity_walk();

	printf("end.\n");

	cmd_terminate();
	vty_terminate();
	nb_terminate();
	yang_terminate();
	event_master_free(master);
	return failed;
}
