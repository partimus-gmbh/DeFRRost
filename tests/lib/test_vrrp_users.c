// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Who has a number, a MAC and an address of VRRP on an interface
 * (vrrp_users_decide()), and the check of a commit that asks it.
 *
 * - each case of test_vrrp_cases.tbl that the schema accepts: the commit is accepted,
 *   or refused with the text of the case;
 * - every pair of two groups, as a tree: each interface, number, combination of
 *   families, kind of MAC and address. The commit is refused exactly when they meet;
 * - every pair of a set and a group in one tree: accepted, no configuration says
 *   which interface the bridge domain has;
 * - every pair and every triple of sets and groups with the interfaces that they have
 *   at run time, in each order. Whether two of them meet is said here a second time,
 *   from what they are and not from the uses that the code makes of them.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "printfrr.h"
#include "vrrp_model.h"

#include "vrrp_cases.h"

static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* What the check of the commit says: NB_OK, or a refusal with its text. */
static int commit(struct lyd_node *tree, char *errmsg, size_t len)
{
	struct nb_config config = { .dnode = tree };

	errmsg[0] = '\0';
	return vrrp_model_validate_candidate(&config, NULL, errmsg, len);
}

static bool case_holds(const struct vrrp_case *one)
{
	char text[4096];
	struct lyd_node *tree = vrrp_tree(one->groups, one->sets, text, sizeof(text));
	int ret;

	if (!tree)
		return false;
	ret = commit(tree, text, sizeof(text));
	lyd_free_all(tree);
	if (one->commit ? ret == NB_ERR_VALIDATION && !!strstr(text, one->commit) : ret == NB_OK)
		return true;
	printf("  %s: %s\n", one->name, ret == NB_OK ? "accepted" : text);
	return false;
}

/*
 * One user, by what tells it from another one.
 */

enum families { V4, V6, BOTH, V4_OVER_V6, BOTH_OVER_V6, FAMILIES };
enum macs {
	MACS_AUTO,
	MACS_OWN,   /* one of its own for each family, the same in all users */
	MACS_OTHER, /* the automatic IPv4 MAC of number 2, for IPv4 */
	MACS_ONE,   /* one for both families */
	MACS,
};
enum { ETH0, ETH1, NOT_KNOWN, INTERFACES };

struct user {
	uint8_t interface, number, families, macs, address;
};

static const char *const interfaces[] = { "eth0", "eth1", NULL };
#define NUMBERS		   3 /* and 0: no VRRP of FRR elects for it */
#define ADDRESSES	   2
#define USERS_OF_INTERFACE (NUMBERS * FAMILIES * MACS * ADDRESSES)
#define USERS		   (INTERFACES * USERS_OF_INTERFACE)

static struct user user_of(unsigned int i)
{
	struct user user = {};

	user.address = 1 + i % ADDRESSES;
	i /= ADDRESSES;
	user.macs = i % MACS;
	i /= MACS;
	user.families = i % FAMILIES;
	i /= FAMILIES;
	user.number = i % NUMBERS;
	user.interface = i / NUMBERS;
	return user;
}

static bool has(const struct user *user, bool ipv6)
{
	if (ipv6)
		return user->families == V6 || user->families == BOTH ||
		       user->families == BOTH_OVER_V6;
	return user->families != V6;
}

static bool over_ipv6(const struct user *user)
{
	return user->families == V4_OVER_V6 || user->families == BOTH_OVER_V6;
}

static bool has_mac(const struct user *user, bool ipv6)
{
	return has(user, ipv6) || (ipv6 && over_ipv6(user));
}

/* Whether an instance of the family runs for it. */
static bool elects(const struct user *user, bool ipv6)
{
	return user->number && has_mac(user, ipv6) && (ipv6 || !over_ipv6(user));
}

static const char *mac_of(const struct user *user, bool ipv6)
{
	static const char *const automatic[2][NUMBERS - 1] = {
		{ "00:00:5e:00:01:01", "00:00:5e:00:01:02" },
		{ "00:00:5e:00:02:01", "00:00:5e:00:02:02" },
	};

	switch ((enum macs)user->macs) {
	case MACS_OWN:
		return ipv6 ? "02:00:00:00:06:01" : "02:00:00:00:04:01";
	case MACS_ONE:
		return "02:00:00:00:00:01";
	case MACS_OTHER:
		if (!ipv6)
			return automatic[0][1];
		break;
	case MACS_AUTO:
	case MACS:
		break;
	}
	/* the automatic MAC of a gateway without VRRP is that of number 1 */
	return automatic[ipv6][user->number ? user->number - 1 : 0];
}

/* One device for two elections. */
static bool torn(const struct user *user)
{
	return user->number && user->families == BOTH && user->macs == MACS_ONE;
}

/* Whether they have a number of one family, a MAC or an address in common. */
static bool share(const struct user *a, const struct user *b)
{
	int x, y;

	for (x = 0; x < 2; x++) {
		if (elects(a, x) && elects(b, x) && a->number == b->number)
			return true;
		if (a->address == b->address && has(a, x) && has(b, x))
			return true;
		for (y = 0; y < 2; y++)
			if (has_mac(a, x) && has_mac(b, y) && strmatch(mac_of(a, x), mac_of(b, y)))
				return true;
	}
	return false;
}

static bool meet(const struct user *a, const struct user *b)
{
	return a->interface == b->interface && a->interface != NOT_KNOWN && share(a, b);
}

/*
 * Pairs in trees.
 */

static void user_json(const struct user *user, bool set, char *buf, size_t size)
{
	const char *mac4 = user->macs == MACS_AUTO ? "auto" : mac_of(user, false);
	const char *mac6 = user->macs == MACS_AUTO || user->macs == MACS_OTHER
				   ? "auto"
				   : mac_of(user, true);
	const char *family = over_ipv6(user) ? "ipv6" : "ipv4";
	char ipv4[128] = "", ipv6[128] = "";

	if (!has(user, false))
		mac4 = "auto";
	if (!has_mac(user, true))
		mac6 = "auto";
	if (set) {
		if (has(user, false))
			snprintfrr(ipv4, sizeof(ipv4), ",\"ipv4\":[\"10.0.0.%u\"]", user->address);
		if (has(user, true))
			snprintfrr(ipv6, sizeof(ipv6), ",\"ipv6\":{\"link-local\":\"fe80::%u\"}",
				   user->address);
		snprintfrr(buf, size,
			   "{\"name\":\"gw\",\"redundancy-mode\":\"vrrp\"%s%s,\"vrrp\":{\"group-id\":%u,"
			   "\"ipv4\":{\"mac\":\"%s\",\"advertisement-family\":\"%s\"},"
			   "\"ipv6\":{\"mac\":\"%s\"}}}",
			   ipv4, ipv6, user->number, mac4, family, mac6);
		return;
	}
	if (has(user, false))
		snprintfrr(ipv4, sizeof(ipv4), ",\"address\":[{\"ip\":\"10.0.0.%u\"}]",
			   user->address);
	if (has(user, true))
		snprintfrr(ipv6, sizeof(ipv6), ",\"link-local\":\"fe80::%u\"", user->address);
	snprintfrr(buf, size,
		   "{\"interface\":\"%s\",\"group-id\":%u,"
		   "\"ipv4\":{\"mac\":\"%s\",\"advertisement-family\":\"%s\"%s},"
		   "\"ipv6\":{\"mac\":\"%s\"%s}}",
		   interfaces[user->interface], user->number, mac4, family, ipv4, mac6, ipv6);
}

struct tally {
	unsigned int accepted, refused, wrong;
};

static void count(struct tally *tally, const char *groups, const char *sets, bool refuse)
{
	char text[4096];
	struct lyd_node *tree = vrrp_tree(groups, sets, text, sizeof(text));
	int ret = tree ? commit(tree, text, sizeof(text)) : NB_ERR;

	lyd_free_all(tree);
	if (ret == (refuse ? NB_ERR_VALIDATION : NB_OK)) {
		if (refuse)
			tally->refused++;
		else
			tally->accepted++;
		return;
	}
	if (!tally->wrong++)
		printf("  %s %s: %s\n", groups, sets ?: "", ret == NB_OK ? "accepted" : text);
}

static bool tally_good(const struct tally *tally, bool refused)
{
	printf("%u accepted, %u refused, %u wrong\n", tally->accepted, tally->refused,
	       tally->wrong);
	return tally->accepted && !!tally->refused == refused && !tally->wrong;
}

static void group_pairs(void)
{
	char one[512], both[1024];
	struct tally tally = {};
	struct user a, b;
	unsigned int i, j;

	for (i = 0; i < USERS_OF_INTERFACE; i++) {
		a = user_of(i);
		if (!a.number)
			continue;
		user_json(&a, false, one, sizeof(one));
		count(&tally, one, NULL, torn(&a));
		for (j = 0; j < 2 * USERS_OF_INTERFACE; j++) {
			b = user_of(j);
			/* the second: one entry of the list */
			if (!b.number || (a.interface == b.interface && a.number == b.number))
				continue;
			strlcpy(both, one, sizeof(both));
			strlcat(both, ",", sizeof(both));
			user_json(&b, false, one, sizeof(one));
			strlcat(both, one, sizeof(both));
			user_json(&a, false, one, sizeof(one));
			count(&tally, both, NULL, torn(&a) || torn(&b) || meet(&a, &b));
		}
	}
	check("two groups are refused exactly when they meet", tally_good(&tally, true));
}

static void set_group_pairs(void)
{
	char set[512], group[512];
	struct tally tally = {};
	struct user a, b;
	unsigned int i, j;

	for (i = 0; i < USERS_OF_INTERFACE; i++) {
		a = user_of(i);
		if (!a.number || torn(&a))
			continue;
		user_json(&a, true, set, sizeof(set));
		for (j = 0; j < USERS_OF_INTERFACE; j++) {
			b = user_of(j);
			if (!b.number || torn(&b))
				continue;
			user_json(&b, false, group, sizeof(group));
			count(&tally, group, set, false);
		}
	}
	check("a set and a group are accepted, whatever they share", tally_good(&tally, false));
}

/*
 * Two and three users with the interfaces of the run time.
 */

static void uses_of(const struct user *user, uint32_t place, struct vrrp_use **uses)
{
	const char *interface = interfaces[user->interface];
	struct vrrp_shape shape = {
		.ipv4 = has(user, false),
		.ipv6 = has(user, true),
		.ipv4_over_ipv6 = over_ipv6(user),
		.vrid = user->number,
	};
	struct ipaddr addr;
	char text[32];

	prefix_str2mac(mac_of(user, false), &shape.mac4);
	prefix_str2mac(mac_of(user, true), &shape.mac6);
	vrrp_uses_add_shape(uses, place, interface, &shape);
	if (shape.ipv4) {
		snprintfrr(text, sizeof(text), "10.0.0.%u", user->address);
		str2ipaddr(text, &addr);
		vrrp_uses_add_address(uses, place, interface, &addr);
	}
	if (shape.ipv6) {
		snprintfrr(text, sizeof(text), "fe80::%u", user->address);
		str2ipaddr(text, &addr);
		vrrp_uses_add_address(uses, place, interface, &addr);
	}
}

/* Whether the user has the value of use, on the interface of use. */
static bool user_has(const struct user *user, const struct vrrp_use *use)
{
	struct ethaddr mac;
	int x;

	if (user->interface == NOT_KNOWN || !use->interface ||
	    !strmatch(interfaces[user->interface], use->interface))
		return false;
	switch (use->kind) {
	case VRRP_USE_NUMBER:
		return user->number == use->number.vrid && elects(user, use->number.ipv6);
	case VRRP_USE_MAC:
		for (x = 0; x < 2; x++) {
			prefix_str2mac(mac_of(user, x), &mac);
			if (has_mac(user, x) && !memcmp(&mac, &use->mac, sizeof(mac)))
				return true;
		}
		return false;
	case VRRP_USE_ADDRESS:
		return IS_IPADDR_V4(&use->addr)
			       ? has(user, false) &&
					 ntohl(use->addr.ipaddr_v4.s_addr) % 256 == user->address
			       : has(user, true) &&
					 use->addr.ipaddr_v6.s6_addr[15] == user->address;
	}
	return false;
}

/* What is wrong with the decision on the users in this order, NULL: nothing. */
static const char *decision_fault(const struct user *users, uint32_t n)
{
	struct vrrp_wait waits[3], again[3];
	struct vrrp_use *uses = NULL, *back = NULL;
	const char *fault = NULL;
	uint32_t i, j;
	bool in_the_way;
	int k;

	for (i = 0; i < n; i++)
		uses_of(&users[i], i, &uses);
	vrrp_users_decide(uses, darr_len(uses), waits, n);
	for (k = (int)darr_len(uses) - 1; k >= 0; k--)
		*darr_append(back) = uses[k];
	vrrp_users_decide(back, darr_len(back), again, n);

	for (i = 0; i < n && !fault; i++) {
		in_the_way = users[i].interface != NOT_KNOWN && torn(&users[i]);
		for (j = 0; j < i; j++)
			in_the_way |= waits[j].holder == VRRP_NO_HOLDER &&
				      meet(&users[j], &users[i]);
		if (waits[i].holder != again[i].holder)
			fault = "the order of the uses decides";
		else if (in_the_way && waits[i].holder == VRRP_NO_HOLDER)
			fault = "runs beside one that has what it uses";
		else if (!in_the_way && waits[i].holder != VRRP_NO_HOLDER)
			fault = "waits and nobody is in its way";
		else if (!in_the_way)
			continue;
		else if (waits[i].holder > i)
			fault = "waits for one behind it";
		else if (waits[i].holder == i ? !torn(&users[i])
					      : waits[waits[i].holder].holder != VRRP_NO_HOLDER)
			fault = "waits for one that does not run";
		else if (!user_has(&users[i], &waits[i].use) ||
			 !user_has(&users[waits[i].holder], &waits[i].use))
			fault = "names what one of the two does not have";
	}
	darr_free(uses);
	darr_free(back);
	return fault;
}

static void fault_show(const struct user *users, uint32_t n, const char *fault)
{
	uint32_t i;

	printf("  %s:", fault);
	for (i = 0; i < n; i++)
		printf(" (interface %u number %u families %u macs %u address %u)",
		       users[i].interface, users[i].number, users[i].families, users[i].macs,
		       users[i].address);
	printf("\n");
}

static void run_time_pairs(void)
{
	unsigned int i, j, seen = 0, wrong = 0;
	struct user users[2];
	const char *fault;

	for (i = 0; i < USERS; i++) {
		for (j = 0; j < USERS; j++) {
			users[0] = user_of(i);
			users[1] = user_of(j);
			fault = decision_fault(users, 2);
			seen++;
			if (fault && !wrong++)
				fault_show(users, 2, fault);
		}
	}
	printf("%u pairs, %u wrong\n", seen, wrong);
	check("of two users that meet the second one waits", seen && !wrong);
}

static void run_time_triples(void)
{
	unsigned int i, j, k, seen = 0, wrong = 0;
	struct user users[3];
	const char *fault;

	for (i = 0; i < USERS_OF_INTERFACE; i++) {
		for (j = 0; j < USERS_OF_INTERFACE; j++) {
			for (k = 0; k < USERS_OF_INTERFACE; k++) {
				users[0] = user_of(i);
				users[1] = user_of(j);
				users[2] = user_of(k);
				fault = decision_fault(users, 3);
				seen++;
				if (fault && !wrong++)
					fault_show(users, 3, fault);
			}
		}
	}
	printf("%u triples, %u wrong\n", seen, wrong);
	check("one that waits is in nobody's way", seen && !wrong);
}

/* The words for the state of a group that waits for a set. */
static void texts(void)
{
	static const struct {
		struct user set, group;
		const char *text;
	} cases[] = {
		{ { ETH0, 1, V4, MACS_AUTO, 1 },
		  { ETH0, 1, V4, MACS_AUTO, 1 },
		  "number 1 on eth0 is that of the set gw of vpls web" },
		{ { ETH0, 2, V4, MACS_AUTO, 1 },
		  { ETH0, 1, V4, MACS_OTHER, 2 },
		  "MAC 00:00:5e:00:01:02 on eth0 is that of the set gw of vpls web" },
		{ { ETH0, 2, V4, MACS_AUTO, 1 },
		  { ETH0, 1, V4, MACS_AUTO, 1 },
		  "address 10.0.0.1 on eth0 is that of the set gw of vpls web" },
		{ { ETH0, 2, V6, MACS_AUTO, 1 },
		  { ETH0, 1, BOTH, MACS_AUTO, 1 },
		  "address fe80::1 on eth0 is that of the set gw of vpls web" },
	};
	struct vrrp_wait waits[2];
	struct vrrp_use *uses;
	bool good = true;
	char text[256];
	size_t i;

	for (i = 0; i < array_size(cases); i++) {
		uses = NULL;
		uses_of(&cases[i].set, 0, &uses);
		uses_of(&cases[i].group, 1, &uses);
		vrrp_users_decide(uses, darr_len(uses), waits, 2);
		vrrp_wait_text(text, sizeof(text), &waits[1], "the set gw of vpls web");
		if (waits[1].holder != 0 || !strmatch(text, cases[i].text)) {
			printf("  \"%s\" and not \"%s\"\n", text, cases[i].text);
			good = false;
		}
		darr_free(uses);
	}
	check("a group that waits names what it waits for", good);
}

/* The addresses at both ends of the subnets of all lengths, and one of another family */
static void subnet_ends(void)
{
	struct prefix p = { .family = AF_INET }, net;
	unsigned int seen = 0, ends = 0, wrong = 0;
	char text[256], want[256];

	for (p.prefixlen = 1; p.prefixlen <= IPV4_MAX_BITLEN; p.prefixlen++) {
		uint32_t hosts = 0xffffffffU >> (p.prefixlen - 1) >> 1;
		uint32_t base = 0x0a010200U & ~hosts;

		for (uint32_t i = 0; i < 1024 && i <= hosts; i++) {
			/* from the first one on, and from the last one back */
			for (int back = 0; back < 2; back++) {
				uint32_t host = back ? hosts - i : i;
				const char *what = host == 0	   ? "network"
						   : host == hosts ? "broadcast"
								   : NULL;

				if (hosts < 2)
					what = NULL;
				p.u.prefix4.s_addr = htonl(base + host);
				net = p;
				net.u.prefix4.s_addr = htonl(base);
				if (what)
					snprintfrr(want, sizeof(want),
						   "%pI4 is the %s address of %pFX", &p.u.prefix4,
						   what, &net);
				seen++;
				ends += !!what;
				if (vrrp_addr_no_gateway(text, sizeof(text), &p) == !!what &&
				    (!what || strmatch(text, want)))
					continue;
				if (!wrong++)
					printfrr("  %pFX is not \"%s\"\n", &p, what ?: "any host");
			}
		}
	}
	str2prefix("2001:db8::/64", &p);
	wrong += vrrp_addr_no_gateway(text, sizeof(text), &p);
	printf("%u addresses, %u at an end, %u wrong\n", seen, ends, wrong);
	check("the ends of a subnet are no gateway", ends && !wrong);
}

static void no_user(void)
{
	struct lyd_node *tree;
	struct vrrp_wait wait;
	char text[256];
	bool good;

	vrrp_users_decide(NULL, 0, &wait, 0);
	vrrp_users_decide(NULL, 0, &wait, 1);
	good = wait.holder == VRRP_NO_HOLDER;
	tree = vrrp_tree("", NULL, text, sizeof(text));
	good &= tree && commit(tree, text, sizeof(text)) == NB_OK;
	lyd_free_all(tree);
	check("nobody waits where nobody is", good);
}

int main(int argc, char **argv)
{
	unsigned int accepted = 0, refused = 0, wrong = 0;
	struct vrrp_case *all, *one;

	setvbuf(stdout, NULL, _IOLBF, 0);
	check("the module loads", vrrp_schema_load());
	ly_log_options(LY_LOSTORE);

	all = vrrp_cases_read();
	darr_foreach_p (all, one) {
		if (one->schema)
			continue;
		if (!case_holds(one))
			wrong++;
		else if (one->commit)
			refused++;
		else
			accepted++;
	}
	printf("%u cases accepted, %u refused, %u wrong\n", accepted, refused, wrong);
	check("every case is accepted, or refused for its reason", accepted && refused && !wrong);
	vrrp_cases_free(all);

	no_user();
	texts();
	subnet_ends();
	group_pairs();
	set_group_pairs();
	run_time_pairs();
	run_time_triples();
	yang_terminate();
	return failed;
}
