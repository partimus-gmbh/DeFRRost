// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The listen ranges of an instance and the count of its dynamic neighbors
 * (bgpd/bgp_listen_range.h): the table without a peer-group (add, remove,
 * order, the answers of the lookups and of the overlap), the classic
 * commands that fill it, and the count that every deleted dynamic
 * neighbor gives back, with a group and without one.
 *
 * The fixture: the default instance, AS 65001, made by its command. No
 * listener (BGP_OPT_NO_LISTEN), so a password is only stored. Each case
 * leaves the table empty and the count as it found it.
 */

#include <zebra.h>

#include "prefix.h"
#include "sockunion.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_listen_range.h"

#include "tests/bgpd/test_bgp_cli_probe.h"
#include "tests/bgpd/test_bgp_cli_process.h"

#define ENTER "router bgp 65001"

static struct bgp *bgp;

static struct prefix pfx(const char *str)
{
	struct prefix p;

	memset(&p, 0, sizeof(p));
	assert(str2prefix(str, &p));
	apply_mask(&p);
	return p;
}

static struct prefix host(const char *str)
{
	struct prefix p = pfx(str);

	assert(p.prefixlen == (p.family == AF_INET ? IPV4_MAX_BITLEN : IPV6_MAX_BITLEN));
	return p;
}

/* Whether entry is prefix str of group. */
static bool is(const struct bgp_listen_range *entry, const char *str, const char *group)
{
	struct prefix p = pfx(str);

	return entry && prefix_same(&entry->prefix, &p) && strcmp(entry->group, group) == 0;
}

static int add(const char *str, const char *group, const char *password)
{
	struct prefix p = pfx(str);

	return bgp_listen_range_add(bgp, &p, group, password);
}

static int del(const char *str, const char *group)
{
	struct prefix p = pfx(str);

	return bgp_listen_range_del(bgp, &p, group);
}

static const struct bgp_listen_range *lookup(const char *addr)
{
	struct prefix p = host(addr);

	return bgp_listen_range_lookup(bgp, &p);
}

static const struct bgp_listen_range *overlap(const char *str)
{
	struct prefix p = pfx(str);

	return bgp_listen_range_overlap(bgp, &p);
}

static void add_case(void)
{
	probe_call("bgp_listen_range_add");
	probe_due("first add", "its answer", add("192.0.2.0/24", "B", NULL), 0);
	probe_due("after it", "the entries", bgp_listen_range_count(bgp, NULL, AFI_UNSPEC), 1);
	probe_due("after it", "the entries of B", bgp_listen_range_count(bgp, "B", AFI_IP), 1);
	probe_due("after it", "the IPv6 entries of B", bgp_listen_range_count(bgp, "B", AFI_IP6),
		  0);
	probe_due("after it", "the entries of A", bgp_listen_range_count(bgp, "A", AFI_UNSPEC), 0);
	probe_due("same prefix, same group", "its answer", add("192.0.2.0/24", "B", "secret"), 0);
	probe_due("after it", "the entries", bgp_listen_range_count(bgp, NULL, AFI_UNSPEC), 1);
	probe_due("after it", "a password taken by an entry already there",
		  lookup("192.0.2.1")->password != NULL, false);
	probe_due("same prefix, other group", "its answer", add("192.0.2.0/24", "A", NULL),
		  (uint64_t)BGP_ERR_DYNAMIC_NEIGHBORS_RANGE_EXISTS);
	probe_due("after it", "the entries", bgp_listen_range_count(bgp, NULL, AFI_UNSPEC), 1);
	probe_due("after it", "the group of the entry",
		  is(lookup("192.0.2.1"), "192.0.2.0/24", "B"), true);
	bgp_listen_range_del_group(bgp, NULL);
	probe_due("at the end", "the entries", bgp_listen_range_count(bgp, NULL, AFI_UNSPEC), 0);
	probe_end_case("listen range", "an entry is added once, another group gets no same prefix");
}

static void order_case(void)
{
	static const char *const due[][2] = {
		{ "10.1.0.0/16", "A" }, { "10.2.0.0/16", "A" },	    { "2001:db8:1::/48", "A" },
		{ "10.3.0.0/16", "B" }, { "2001:db8:2::/48", "B" }, { "10.0.0.0/16", "C" },
	};
	struct bgp_listen_range *range;
	struct listnode *node;
	size_t i = 0;

	probe_call("bgp_listen_range_add");
	add("10.0.0.0/16", "C", NULL);
	add("2001:db8:2::/48", "B", NULL);
	add("10.1.0.0/16", "A", NULL);
	add("2001:db8:1::/48", "A", NULL);
	add("10.3.0.0/16", "B", NULL);
	add("10.2.0.0/16", "A", NULL);
	for (BGP_LISTEN_RANGES(bgp, node, range)) {
		probe_due("the walk", "an entry out of its place",
			  i < array_size(due) && is(range, due[i][0], due[i][1]), true);
		i++;
	}
	probe_due("the walk", "the entries walked", i, array_size(due));
	probe_due("after it", "the IPv4 entries of A", bgp_listen_range_count(bgp, "A", AFI_IP), 2);
	probe_due("after it", "the IPv6 entries", bgp_listen_range_count(bgp, NULL, AFI_IP6), 2);
	bgp_listen_range_del_group(bgp, NULL);
	probe_end_case("listen range",
		       "the table is by group name, IPv4 before IPv6, then in the order added");
}

static void lookup_case(void)
{
	struct prefix h;

	probe_call("bgp_listen_range_lookup");
	add("192.0.2.0/25", "B", NULL);
	add("198.51.100.0/24", "A", NULL);
	add("2001:db8::/32", "A", NULL);
	probe_due("an address in a range of B", "the entry",
		  is(lookup("192.0.2.9"), "192.0.2.0/25", "B"), true);
	probe_due("an address in a range of A", "the entry",
		  is(lookup("198.51.100.200"), "198.51.100.0/24", "A"), true);
	probe_due("an IPv6 address", "the entry", is(lookup("2001:db8::5"), "2001:db8::/32", "A"),
		  true);
	probe_due("an address outside", "an entry", lookup("192.0.2.200") != NULL, false);
	probe_due("an IPv4-mapped address", "an entry", lookup("::ffff:192.0.2.9") != NULL, false);
	h = host("192.0.2.9");
	probe_due("by group, the group of the range", "the entry",
		  is(bgp_listen_range_lookup_group(bgp, "B", &h), "192.0.2.0/25", "B"), true);
	probe_due("by group, another group", "an entry",
		  bgp_listen_range_lookup_group(bgp, "A", &h) != NULL, false);
	h = pfx("192.0.2.0/25");
	probe_due("find, the prefix", "the entry",
		  is(bgp_listen_range_find(bgp, &h), "192.0.2.0/25", "B"), true);
	h = pfx("192.0.2.0/24");
	probe_due("find, a wider prefix", "an entry", bgp_listen_range_find(bgp, &h) != NULL,
		  false);
	bgp_listen_range_del_group(bgp, NULL);
	probe_end_case("listen range", "the lookup answers the range that holds the address");
}

static void lookup_order_case(void)
{
	probe_call("bgp_listen_range_lookup");
	/* overlap is a rule of the configuration: the table takes it */
	add("10.0.0.0/8", "Z", NULL);
	add("10.1.0.0/16", "M", NULL);
	add("10.1.2.0/24", "M", NULL);
	probe_due("two groups hold the address", "the first group by name",
		  is(lookup("10.1.2.3"), "10.1.0.0/16", "M"), true);
	probe_due("one group holds the address", "the entry",
		  is(lookup("10.9.0.1"), "10.0.0.0/8", "Z"), true);
	bgp_listen_range_del_group(bgp, NULL);
	probe_end_case("listen range", "overlapping ranges answer the first in the table's order");
}

static void overlap_case(void)
{
	probe_call("bgp_listen_range_overlap");
	add("192.0.2.0/25", "B", NULL);
	add("2001:db8::/32", "A", NULL);
	probe_due("the same prefix", "the entry", is(overlap("192.0.2.0/25"), "192.0.2.0/25", "B"),
		  true);
	probe_due("a prefix in it", "the entry", is(overlap("192.0.2.64/26"), "192.0.2.0/25", "B"),
		  true);
	probe_due("a prefix around it", "the entry",
		  is(overlap("192.0.0.0/16"), "192.0.2.0/25", "B"), true);
	probe_due("everything", "the entry", is(overlap("0.0.0.0/0"), "192.0.2.0/25", "B"), true);
	probe_due("the other half", "an entry", overlap("192.0.2.128/25") != NULL, false);
	probe_due("IPv6 around the IPv6 one", "the entry",
		  is(overlap("::/0"), "2001:db8::/32", "A"), true);
	probe_due("IPv6 beside", "an entry", overlap("2001:db9::/32") != NULL, false);
	del("2001:db8::/32", "A");
	probe_due("IPv6 everything, IPv4 entries only", "an entry", overlap("::/0") != NULL, false);
	del("192.0.2.0/25", "B");
	add("::/0", "A", NULL);
	probe_due("IPv4, an IPv6 entry of length 0 only", "an entry",
		  overlap("10.0.0.0/8") != NULL, false);
	probe_due("an IPv4 address, an IPv6 entry of length 0 only", "an entry",
		  lookup("10.0.0.1") != NULL, false);
	bgp_listen_range_del_group(bgp, NULL);
	probe_end_case("listen range",
		       "overlap answers a range that contains or lies in the prefix");
}

static void del_case(void)
{
	probe_call("bgp_listen_range_del");
	add("192.0.2.0/25", "B", NULL);
	add("198.51.100.0/24", "B", "secret");
	add("203.0.113.0/24", "A", NULL);
	probe_due("of another group", "its answer", del("192.0.2.0/25", "A"),
		  (uint64_t)BGP_ERR_DYNAMIC_NEIGHBORS_RANGE_NOT_FOUND);
	probe_due("after it", "the entries", bgp_listen_range_count(bgp, NULL, AFI_UNSPEC), 3);
	probe_due("of no group", "its answer", del("192.0.2.128/25", "B"),
		  (uint64_t)BGP_ERR_DYNAMIC_NEIGHBORS_RANGE_NOT_FOUND);
	probe_due("of its group", "its answer", del("192.0.2.0/25", "B"), 0);
	probe_due("after it", "the entry", lookup("192.0.2.1") != NULL, false);
	probe_due("after it", "the entries", bgp_listen_range_count(bgp, NULL, AFI_UNSPEC), 2);
	bgp_listen_range_del_group(bgp, "B");
	probe_due("the group B removed", "the entries of B",
		  bgp_listen_range_count(bgp, "B", AFI_UNSPEC), 0);
	probe_due("after it", "the entries of A", bgp_listen_range_count(bgp, "A", AFI_UNSPEC), 1);
	bgp_listen_range_del_group(bgp, NULL);
	probe_due("all removed", "the entries", bgp_listen_range_count(bgp, NULL, AFI_UNSPEC), 0);
	probe_end_case("listen range", "an entry is removed by its prefix and its group only");
}

static void password_case(void)
{
	probe_call("bgp_listen_range_password_set");
	add("192.0.2.0/25", "B", NULL);
	add("198.51.100.0/24", "B", NULL);
	add("203.0.113.0/24", "A", "other");
	bgp_listen_range_password_set(bgp, "B", "secret");
	probe_due("set on B", "the password of a range of B",
		  lookup("192.0.2.1")->password &&
			  strcmp(lookup("192.0.2.1")->password, "secret") == 0,
		  true);
	probe_due("set on B", "the password of the other range of B",
		  lookup("198.51.100.1")->password != NULL, true);
	probe_due("set on B", "the password of A changed",
		  strcmp(lookup("203.0.113.1")->password, "other") != 0, false);
	bgp_listen_range_password_set(bgp, "B", NULL);
	probe_due("removed from B", "a password of B", lookup("192.0.2.1")->password != NULL,
		  false);
	probe_due("removed from B", "the password of A", lookup("203.0.113.1")->password != NULL,
		  true);
	bgp_listen_range_del_group(bgp, NULL);
	probe_end_case("listen range", "the password of a group reaches its ranges only");
}

static void classic_case(void)
{
	const struct bgp_listen_range *range;

	probe_call("bgp listen range");
	assert(probe_setup(ENTER, "neighbor PG peer-group") == CMD_SUCCESS);
	assert(probe_setup(ENTER, "neighbor PG remote-as 65010") == CMD_SUCCESS);
	assert(probe_setup(ENTER, "neighbor PG password secret") == CMD_SUCCESS);
	probe_due("the command", "its result",
		  probe_command(ENTER, "bgp listen range 192.0.2.0/24 peer-group PG"), CMD_SUCCESS);
	range = lookup("192.0.2.7");
	probe_due("after it", "the entry", is(range, "192.0.2.0/24", "PG"), true);
	probe_due("after it", "the group's password on the entry",
		  range && range->password && strcmp(range->password, "secret") == 0, true);
	probe_due("an overlapping range", "its result",
		  probe_command(ENTER, "bgp listen range 192.0.2.128/25 peer-group PG"),
		  CMD_WARNING_CONFIG_FAILED);
	probe_due("the password removed", "its result",
		  probe_command(ENTER, "no neighbor PG password"), CMD_SUCCESS);
	range = lookup("192.0.2.7");
	probe_due("after it", "a password on the entry", range && range->password != NULL, false);
	probe_due("the group removed with its range", "its result",
		  probe_command(ENTER, "no neighbor PG peer-group"), CMD_WARNING_CONFIG_FAILED);
	probe_due("the range removed", "its result",
		  probe_command(ENTER, "no bgp listen range 192.0.2.0/24 peer-group PG"),
		  CMD_SUCCESS);
	probe_due("after it", "the entries", bgp_listen_range_count(bgp, NULL, AFI_UNSPEC), 0);
	assert(probe_setup(ENTER, "bgp listen range 198.51.100.0/24 peer-group PG") == CMD_SUCCESS);
	probe_due("a group with a range deleted", "the entries before",
		  bgp_listen_range_count(bgp, "PG", AFI_UNSPEC), 1);
	peer_group_delete(peer_group_lookup(bgp, "PG"));
	probe_due("after it", "the entries", bgp_listen_range_count(bgp, NULL, AFI_UNSPEC), 0);
	probe_end_case("listen range", "the classic commands fill and empty the instance's table");
}

static void room_case(void)
{
	int limit = bgp->dynamic_neighbors_limit;
	int count = bgp->dynamic_neighbors_count;

	probe_call("bgp_dynamic_neighbor_count_up");
	bgp->dynamic_neighbors_limit = count + 2;
	probe_due("below the limit", "room", bgp_dynamic_neighbor_room(bgp), true);
	probe_due("one up", "the count", bgp_dynamic_neighbor_count_up(bgp), count + 1);
	probe_due("after it", "room", bgp_dynamic_neighbor_room(bgp), true);
	probe_due("one more up", "the count", bgp_dynamic_neighbor_count_up(bgp), count + 2);
	probe_due("at the limit", "room", bgp_dynamic_neighbor_room(bgp), false);
	bgp->dynamic_neighbors_limit = count + 1;
	probe_due("above a lowered limit", "room", bgp_dynamic_neighbor_room(bgp), false);
	probe_due("one down", "the count", bgp_dynamic_neighbor_count_down(bgp), count + 1);
	probe_due("one more down", "the count", bgp_dynamic_neighbor_count_down(bgp), count);
	bgp->dynamic_neighbors_count = 0;
	probe_due("down at zero", "the count", bgp_dynamic_neighbor_count_down(bgp), 0);
	bgp->dynamic_neighbors_count = count;
	bgp->dynamic_neighbors_limit = limit;
	probe_end_case("listen range", "the count stays between zero and what was made");
}

static void count_group_case(void)
{
	int count = bgp->dynamic_neighbors_count;
	union sockunion su;
	struct peer *peer;

	probe_call("peer_delete");
	assert(probe_setup(ENTER, "neighbor DG peer-group") == CMD_SUCCESS);
	assert(probe_setup(ENTER, "neighbor DG remote-as 65020") == CMD_SUCCESS);
	assert(probe_setup(ENTER, "bgp listen range 203.0.113.0/24 peer-group DG") == CMD_SUCCESS);
	assert(str2sockunion("203.0.113.5", &su) == 0);
	peer = peer_lookup_dynamic_neighbor(bgp, &su);
	probe_due("made at the accept", "the dynamic neighbor missing", peer == NULL, false);
	probe_due("after it", "the count", bgp->dynamic_neighbors_count, count + 1);
	if (peer) {
		probe_due("after it", "the group pointer missing", peer->group == NULL, false);
		peer_delete(peer);
	}
	probe_due("deleted", "the count", bgp->dynamic_neighbors_count, count);
	assert(probe_setup(ENTER, "no bgp listen range 203.0.113.0/24 peer-group DG") ==
	       CMD_SUCCESS);
	assert(probe_setup(ENTER, "no neighbor DG peer-group") == CMD_SUCCESS);
	probe_end_case("listen range", "a dynamic neighbor of a group gives its place back");
}

static void count_no_group_case(void)
{
	int count = bgp->dynamic_neighbors_count;
	union sockunion su;
	struct peer *peer;

	probe_call("peer_delete");
	assert(str2sockunion("203.0.113.6", &su) == 0);
	peer = peer_create(&su, NULL, bgp, 65030, AS_SPECIFIED, NULL, true, NULL,
			   CONNECTION_INCOMING);
	assert(peer);
	SET_FLAG(peer->flags, PEER_FLAG_DYNAMIC_NEIGHBOR);
	bgp_dynamic_neighbor_count_up(bgp);
	probe_due("made without a group", "the count", bgp->dynamic_neighbors_count, count + 1);
	probe_due("after it", "a group pointer", peer->group != NULL, false);
	peer_delete(peer);
	probe_due("deleted", "the count", bgp->dynamic_neighbors_count, count);
	probe_end_case("listen range", "a dynamic neighbor without a group gives its place back");
}

int main(void)
{
	cli_process_startup();
	assert(probe_setup(NULL, ENTER) == CMD_SUCCESS);
	bgp = bgp_get_default();
	assert(bgp);

	add_case();
	order_case();
	lookup_case();
	lookup_order_case();
	overlap_case();
	del_case();
	password_case();
	classic_case();
	room_case();
	count_group_case();
	count_no_group_case();

	cli_process_shutdown();
	return probe_failed();
}
