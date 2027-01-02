// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What zebra says of settings of the kernel that are the operator's: each value, each change
 * of one and each order of events within a bound
 *
 * Copyright (c) 2027 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <stdbool.h>
#include <string.h>

#include "lib/ferr.h"
#include "lib/memory.h"
#include "lib/printfrr.h"
#include "lib/zlog.h"

static unsigned int n_bad, n_good;
static char last_line[512];

/* the log, counted */
#undef flog_warn
#define flog_warn(ec, ...) (n_bad++, (void)snprintfrr(last_line, sizeof(last_line), __VA_ARGS__))
#undef zlog_info
#define zlog_info(...) (n_good++, (void)snprintfrr(last_line, sizeof(last_line), __VA_ARGS__))

#include "zebra/zebra_host_setting.c"

DEFINE_MGROUP(ZEBRA, "zebra");

static bool failed;

static void result(const char *what, bool ok)
{
	printf("%s: %s\n", what, ok ? "OK" : "failed");
	failed = failed || !ok;
}

/* ---- the kernel ---- */

#define RULES 2
#define A     1
#define B     2

static struct interface ifs[] = { [A] = { .name = "a" }, [B] = { .name = "b" } };
static bool gone[3];
static bool unreadable;
/* [0]: all */
static int kernel[RULES][3];

struct zebra_ns *zebra_ns_get(void)
{
	return NULL;
}

struct interface *if_lookup_by_index_per_ns(struct zebra_ns *ns, uint32_t ifindex)
{
	return gone[ifindex] ? NULL : &ifs[ifindex];
}

int zvown_sysctl_get(const char *ifname, const char *knob, int *value)
{
	const int rule = strmatch(knob, "arp_ignore") ? ZHOST_ARP_ANSWERS : ZHOST_RPF_STRICT;

	if (unreadable)
		return EIO;
	*value = kernel[rule][strmatch(ifname, "all") ? 0 : strmatch(ifname, "a") ? A : B];
	return 0;
}

int zvown_sysctl_set(const char *ifname, const char *knob, int value)
{
	result("nothing is written", false);
	return EPERM;
}

/* ---- what a value means ---- */

/* As arp_ignore() and fib_validate_source() of the kernel have it, by the higher value */
static bool in_the_way(int rule, int all, int own)
{
	const int value = all > own ? all : own;

	if (rule == ZHOST_RPF_STRICT)
		return value == 1;
	switch (value) {
	case 1:
	case 2:
	case 8:
		return false;
	default:
		return true;
	}
}

#define LOW  -1
#define HIGH 9

static void values(void)
{
	bool judged = true, named = true, enough = true, needed = true;

	for (int rule = 0; rule < RULES; rule++)
		for (int all = LOW; all <= HIGH; all++)
			for (int own = LOW; own <= HIGH; own++) {
				const bool arp = rule == ZHOST_ARP_ANSWERS;
				struct zhost_state s = {};
				char text[400], is[64];

				(void)zhost_step(&s, rule, 0, all, own);
				judged = judged && zhost_bad(&s) == in_the_way(rule, all, own);
				if (!zhost_bad(&s))
					continue;
				zhost_text(&s, rule, "a", text, sizeof(text));
				snprintfrr(is, sizeof(is), "net.ipv4.conf.all.%s is %d",
					   knobs[rule], all);
				named = named && !!strstr(text, is) == s.of_all;
				snprintfrr(is, sizeof(is), "net.ipv4.conf.a.%s is %d", knobs[rule],
					   own);
				named = named && !!strstr(text, is) == s.of_own;
				/* the operator does all that the line says */
				enough = enough && !in_the_way(rule, arp && s.of_all ? 1 : all,
							       arp ? (s.of_own ? 1 : own) : 2);
				/* and not one thing of it less */
				if (arp && s.of_all && s.of_own)
					needed = needed && in_the_way(rule, 1, own) &&
						 in_the_way(rule, all, 1);
			}
	result("each value is judged as the kernel takes it", judged);
	result("each setting that is to be changed is named with its value", named);
	result("what the line says to set is enough", enough);
	result("and all of it is needed", needed);
}

static bool state_same(const struct zhost_state *a, const struct zhost_state *b)
{
	return a->of_all == b->of_all && a->of_own == b->of_own && a->all == b->all &&
	       a->own == b->own;
}

static void changes(void)
{
	const int span = HIGH - LOW + 1;
	bool ok = true, kept = true;

	for (int rule = 0; rule < RULES; rule++)
		for (int i = 0; i < span * span; i++)
			for (int j = 0; j < span * span; j++) {
				const int all = LOW + j / span, own = LOW + j % span;
				struct zhost_state a = {}, b, c;
				enum zhost_news news, want;

				(void)zhost_step(&a, rule, 0, LOW + i / span, LOW + i % span);
				b = c = a;
				kept = kept &&
				       zhost_step(&c, rule, EIO, all, own) == ZHOST_NO_NEWS &&
				       state_same(&c, &a);
				news = zhost_step(&b, rule, 0, all, own);
				if (zhost_bad(&b))
					want = state_same(&a, &b) ? ZHOST_NO_NEWS : ZHOST_BAD;
				else
					want = zhost_bad(&a) ? ZHOST_GOOD : ZHOST_NO_NEWS;
				ok = ok && news == want;
			}
	result("news is a change, and only that", ok);
	result("a setting that cannot be read changes nothing", kept);
}

/* ---- each order of events ---- */

enum ev {
	EV_NONE_WANTED, /* passes */
	EV_A_WANTED,
	EV_BOTH_WANTED,
	EV_ALL_TURNS, /* the operator */
	EV_A_TURNS,
	EV_B_TURNS,
	EV_A_GOES,
	EV_A_IS_ANOTHER, /* it is deleted, and another interface gets its ifindex */
	EV_UNREADABLE,
	EV_LOOK, /* somebody asks, or this node is the master */
	EV_TOLD, /* by the kernel */
	EVS,
};

#define DEPTH 6

/* What is to have been said */
struct model {
	bool there[3], bad[3], of_all[3];
	unsigned int n_bad, n_good;
};

static void model_look(struct model *m, int rule, int i)
{
	const int all = kernel[rule][0], own = kernel[rule][i];
	/* of two values alone: for ARP the bad one is 0, so it is that of the interface */
	const bool bad = in_the_way(rule, all, own), of_all = all > own;

	if (!m->there[i] || gone[i] || unreadable)
		return;
	if (bad && !(m->bad[i] && m->of_all[i] == of_all))
		m->n_bad++;
	if (!bad && m->bad[i])
		m->n_good++;
	m->bad[i] = bad;
	m->of_all[i] = of_all;
}

static void model_want(struct model *m, int rule, int i, bool want)
{
	const bool was = m->there[i];

	m->there[i] = want;
	if (want && !was) {
		m->bad[i] = false;
		model_look(m, rule, i);
	}
}

static bool event_is_right(struct model *m, int rule, enum ev ev)
{
	/* one value that is in the way and one that is not */
	const int bad = rule == ZHOST_RPF_STRICT ? 1 : 0, good = rule == ZHOST_RPF_STRICT ? 0 : 1;
	char buf[900];
	bool any = false;

	switch (ev) {
	case EV_NONE_WANTED:
	case EV_A_WANTED:
	case EV_BOTH_WANTED:
		if (ev != EV_NONE_WANTED)
			zhost_want(A, A, rule);
		if (ev == EV_BOTH_WANTED)
			zhost_want(A, B, rule);
		zhost_wanted();
		model_want(m, rule, A, ev != EV_NONE_WANTED);
		model_want(m, rule, B, ev == EV_BOTH_WANTED);
		if (zhost_any() != (ev != EV_NONE_WANTED))
			return false;
		break;
	case EV_ALL_TURNS:
	case EV_A_TURNS:
	case EV_B_TURNS: {
		int *const v = &kernel[rule][ev - EV_ALL_TURNS];

		*v = *v == bad ? good : bad;
		break;
	}
	case EV_A_GOES:
		gone[A] = !gone[A];
		break;
	case EV_A_IS_ANOTHER:
		zhost_gone(A);
		/* and with it what was on it */
		m->there[A] = m->there[B] = false;
		gone[A] = false;
		kernel[rule][A] = bad;
		if (zhost_any())
			return false;
		break;
	case EV_UNREADABLE:
		unreadable = !unreadable;
		break;
	case EV_LOOK:
		(void)zhost_detail(A, rule, buf, sizeof(buf));
		for (int i = A; i <= B; i++) {
			model_look(m, rule, i);
			any = any || (m->there[i] && m->bad[i] && !gone[i]);
		}
		if (any != !!buf[0])
			return false;
		break;
	case EV_TOLD:
		zhost_rp_filter_told(DPLANE_NETCONF_IFINDEX_ALL);
		for (int i = A; i <= B && rule == ZHOST_RPF_STRICT; i++)
			model_look(m, rule, i);
		break;
	case EVS:
		break;
	}
	return n_bad == m->n_bad && n_good == m->n_good;
}

static void orders(void)
{
	unsigned long n = 1;
	bool ok = true;

	for (int i = 0; i < DEPTH; i++)
		n *= EVS;
	for (int rule = 0; rule < RULES && ok; rule++)
		for (unsigned long order = 0; order < n && ok; order++) {
			unsigned long rest = order;
			struct model m = {};

			zhost_fini();
			memset(kernel, 0, sizeof(kernel));
			memset(gone, 0, sizeof(gone));
			unreadable = false;
			n_bad = n_good = 0;
			for (int i = 0; i < DEPTH && ok; i++, rest /= EVS)
				ok = event_is_right(&m, rule, rest % EVS);
			if (!ok)
				printf("rule %d, order %lu: %u and %u lines, expected %u and %u\n",
				       rule, order, n_bad, n_good, m.n_bad, m.n_good);
		}
	zhost_fini();
	result("one line for each change that is seen, whatever the order", ok);
}

static void lines(void)
{
	bool whole = true, both = false;
	char buf[900];

	memset(kernel, 0, sizeof(kernel));
	memset(gone, 0, sizeof(gone));
	unreadable = false;
	zhost_want(A, A, ZHOST_ARP_ANSWERS);
	zhost_want(A, B, ZHOST_ARP_ANSWERS);
	zhost_want(B, B, ZHOST_RPF_STRICT);
	result("a device on the interface is named beside it",
	       zhost_detail(A, ZHOST_ARP_ANSWERS, buf, sizeof(buf)) &&
		       strstr(buf, "net.ipv4.conf.a.arp_ignore is 0, set it to 1; b answers") &&
		       strstr(buf, "net.ipv4.conf.b.arp_ignore is 0, set it to 1"));
	for (size_t len = 180; len <= sizeof(buf); len++) {
		const char *end;

		memset(buf, 'x', sizeof(buf));
		(void)zhost_detail(A, ZHOST_ARP_ANSWERS, buf, len);
		end = buf + strlen(buf) - strlen("set it to 1");
		if (strlen(buf) >= len ||
		    (strcmp(end, "set it to 1") && !strstr(buf, "set it to 1; and 1 more")))
			whole = false;
		both = strstr(buf, "b answers");
	}
	result("no text ends in the middle, what has no room is counted", whole && both);
	n_bad = n_good = 0;
	kernel[ZHOST_RPF_STRICT][B] = 1;
	zhost_rp_filter_told(A);
	result("the kernel tells of another interface: nothing is read", !n_bad);
	zhost_rp_filter_told(B);
	result("the kernel tells of this one",
	       n_bad == 1 && !n_good &&
		       strstr(last_line,
			      "net.ipv4.conf.b.rp_filter is 1, set net.ipv4.conf.b.rp_filter to 2"));
	zhost_fini();
	result("nothing is left", !zhost_any());
}

int main(void)
{
	values();
	changes();
	orders();
	lines();
	return failed;
}
