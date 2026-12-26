// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Whether a host is here, by its neighbor row (zneigh_news(), zebra/zebra_evpn_neigh_row.c).
 *
 * Three things decide: where the host's port is, what state its row is in, and
 * who told of the host.
 *
 * At a port without a segment no other node hears the host. Its row is the only
 * word about it, and the kernel's STALE, DELAY and PROBE say no more than that it
 * was not asked or is being asked. The host is here until the kernel has given it
 * up or has no row. Whether the node has a segment at another port makes no
 * difference.
 *
 * At a segment a peer can hear the host instead, so it is here while it answers.
 * The same holds for a host that a route of another node claims: it has to answer.
 *
 * Every combination is compared with a list. Then a row goes the way it goes
 * under traffic, and every way the kernel can take from there.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <linux/neighbour.h>
#include <linux/rtnetlink.h>

#include "lib/memory.h"

#include "zebra/zebra_evpn_neigh_row.h"

DEFINE_MGROUP(ZEBRA, "zebra");

static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* ---- the three things ---- */

enum port {
	/* the node has no segment */
	PORT_OF_PLAIN_NODE,
	/* the node has one, and the host is not at it */
	PORT_BESIDE_SEGMENT,
	PORT_OF_SEGMENT,
	PORT_MAX,
};

static const char *const port_names[] = {
	[PORT_OF_PLAIN_NODE] = "a node without a segment",
	[PORT_BESIDE_SEGMENT] = "a port beside the segment",
	[PORT_OF_SEGMENT] = "a port of the segment",
};

enum teller {
	/* the kernel has learned the host */
	TOLD_BY_KERNEL,
	/* so it has, and a route of another node has the address with another MAC */
	TOLD_AGAINST_ROUTE,
	/* a peer of the segment has told of it, the row has zebra's mark */
	TOLD_BY_PEER,
	TELLER_MAX,
};

static const uint16_t states[] = { NUD_INCOMPLETE, NUD_REACHABLE, NUD_STALE, NUD_DELAY,
				   NUD_PROBE,	   NUD_FAILED,	  NUD_NOARP, NUD_PERMANENT };

static struct ethaddr host_mac(void)
{
	return (struct ethaddr){ .octet = { 0x02, 0, 0, 0, 0, 0x01 } };
}

/* What the tables hand to the rule. Of the port it knows whether the node has a segment */
static struct zneigh_facts facts_of(enum port port, enum teller teller, bool active)
{
	return (struct zneigh_facts){
		.has_l2 = true,
		.service = 1,
		.known = true,
		.kind = ZNEIGH_KIND_LOCAL,
		.mac = host_mac(),
		.said_here = true,
		.kernel_vouches = true,
		.segments = port != PORT_OF_PLAIN_NODE,
		.active = active,
		.claimed = teller == TOLD_AGAINST_ROUTE,
		.peer_active = teller == TOLD_BY_PEER,
	};
}

static struct zneigh_row row_of(enum teller teller, uint16_t state)
{
	struct ethaddr mac = host_mac();
	bool has_mac = !CHECK_FLAG(state, NUD_INCOMPLETE | NUD_FAILED);

	return zneigh_row(teller == TOLD_BY_PEER ? RTPROT_ZEBRA : RTPROT_KERNEL, 0,
			  teller == TOLD_BY_PEER ? NTF_E_MH_PEER_SYNC : 0, state,
			  has_mac ? &mac : NULL);
}

static enum zneigh_news news_of(enum port port, enum teller teller, bool active, uint16_t state)
{
	struct zneigh_facts facts = facts_of(port, teller, active);
	struct zneigh_row row = row_of(teller, state);
	struct zneigh_obj obj = { .shown = host_mac(), .told = true };

	return zneigh_news(&facts, &row, &obj);
}

/* ---- the list ---- */

static enum zneigh_news expected(enum port port, enum teller teller, bool active, uint16_t state)
{
	/* the kernel has nobody there */
	if (state == NUD_FAILED || state == NUD_INCOMPLETE)
		return ZNEIGH_NEWS_GONE;
	if (teller == TOLD_BY_KERNEL && port != PORT_OF_SEGMENT)
		return ZNEIGH_NEWS_ANSWERED;
	/* the host has to answer */
	if (state == NUD_STALE)
		return ZNEIGH_NEWS_NOT_ACTIVE;
	/* while it is asked it is what it was */
	if (state == NUD_DELAY || state == NUD_PROBE)
		return active ? ZNEIGH_NEWS_ANSWERED : ZNEIGH_NEWS_NOT_ACTIVE;
	return ZNEIGH_NEWS_ANSWERED;
}

/* A peer of a segment tells only of hosts at the segment */
static bool can_be(enum port port, enum teller teller)
{
	return teller != TOLD_BY_PEER || port == PORT_OF_SEGMENT;
}

static bool list_right(enum port port)
{
	bool ok = true;

	for (int teller = 0; teller < TELLER_MAX; teller++)
		for (unsigned int s = 0; s < array_size(states); s++)
			for (int active = 0; active < 2; active++) {
				enum zneigh_news got, want;

				if (!can_be(port, teller))
					continue;
				got = news_of(port, teller, active, states[s]);
				want = expected(port, teller, active, states[s]);
				if (got == want)
					continue;
				printf("  %s, told by %d, state 0x%x, %s before: news %d, not %d\n",
				       port_names[port], teller, states[s],
				       active ? "active" : "not active", got, want);
				ok = false;
			}
	return ok;
}

/* The same row says the same on both nodes, at a port that has no segment */
static bool no_difference(void)
{
	for (int teller = 0; teller < TOLD_BY_PEER; teller++)
		for (unsigned int s = 0; s < array_size(states); s++)
			for (int active = 0; active < 2; active++)
				if (news_of(PORT_OF_PLAIN_NODE, teller, active, states[s]) !=
				    news_of(PORT_BESIDE_SEGMENT, teller, active, states[s]))
					return false;
	return true;
}

/* ---- every way of the kernel's row ---- */

#define WAY_LEN 8

/* where the kernel goes from a state: it is time, a packet, an answer, no answer */
static unsigned int kernel_next(uint16_t state, uint16_t *next)
{
	switch (state) {
	case NUD_REACHABLE:
		next[0] = NUD_STALE;
		next[1] = NUD_DELAY;
		return 2;
	case NUD_STALE:
		next[0] = NUD_DELAY;
		next[1] = NUD_REACHABLE;
		return 2;
	case NUD_DELAY:
		next[0] = NUD_PROBE;
		next[1] = NUD_REACHABLE;
		return 2;
	case NUD_PROBE:
		next[0] = NUD_REACHABLE;
		next[1] = NUD_FAILED;
		return 2;
	}
	return 0;
}

static unsigned int walked;

/*
 * The host is announced from its first answer on. At a port without a segment it
 * stays so until the kernel gives it up, whichever way the row goes.
 */
static bool walk(enum port port, uint16_t state, bool active, unsigned int left)
{
	enum zneigh_news news = news_of(port, TOLD_BY_KERNEL, active, state);
	uint16_t next[2];
	unsigned int count;

	walked++;
	if (state == NUD_FAILED)
		return news == ZNEIGH_NEWS_GONE;
	if (news != ZNEIGH_NEWS_ANSWERED)
		return false;
	if (!left)
		return true;
	count = kernel_next(state, next);
	for (unsigned int i = 0; i < count; i++)
		if (!walk(port, next[i], true, left - 1))
			return false;
	return true;
}

/* traffic that is only forwarded: it does not count as an answer of the host */
static bool traffic_right(enum port port)
{
	static const uint16_t way[] = { NUD_REACHABLE, NUD_STALE, NUD_DELAY, NUD_PROBE,
					NUD_REACHABLE };

	for (unsigned int i = 0; i < array_size(way); i++)
		if (news_of(port, TOLD_BY_KERNEL, true, way[i]) != ZNEIGH_NEWS_ANSWERED)
			return false;
	return true;
}

int main(int argc, char **argv)
{
	check("a node without a segment: the list", list_right(PORT_OF_PLAIN_NODE));
	check("a port beside the segment: the list", list_right(PORT_BESIDE_SEGMENT));
	check("a port of the segment: the list", list_right(PORT_OF_SEGMENT));
	check("a segment at another port makes no difference", no_difference());
	check("a node without a segment: traffic never takes the host away",
	      traffic_right(PORT_OF_PLAIN_NODE));
	check("a port beside the segment: traffic never takes the host away",
	      traffic_right(PORT_BESIDE_SEGMENT));
	check("a node without a segment: every way of the row",
	      walk(PORT_OF_PLAIN_NODE, NUD_REACHABLE, false, WAY_LEN));
	check("a port beside the segment: every way of the row",
	      walk(PORT_BESIDE_SEGMENT, NUD_REACHABLE, false, WAY_LEN));
	printf("steps walked: %u\n", walked);
	return failed;
}
