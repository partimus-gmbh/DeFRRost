// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The table of the neighbor rows of EVPN addresses, without I/O: which address
 * has an object, when its wish is read, and what several of them do at once.
 * test_evpn_neigh_row.c walks one object.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <linux/neighbour.h>
#include <linux/rtnetlink.h>

#include "lib/memory.h"

#include "zebra/zebra_evpn_neigh_row.h"

/* the memory group of the rows, zebra/main.c has it in zebra */
DEFINE_MGROUP(ZEBRA, "zebra");

#define SVI	  5
#define ADDRESSES 4
#define SENT_MAX  8

static struct {
	struct zfdb_table table;
	int64_t now;
	/* of the SVI that is there */
	int64_t incarnation;
	bool start_over;
	bool full;
	/* what the tables have about 10.0.0.1 and those behind it */
	struct zneigh_facts facts[ADDRESSES];
	/* a host may not have this MAC */
	struct ethaddr refused;

	unsigned int n_sent, n_refused, wakes;
	uint32_t request;
	int64_t wake_at;
	unsigned int n_facts;
	struct {
		struct zfdb_key key;
		struct zneigh_wish wish;
	} sent[SENT_MAX];
} w;

static int failures;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failures++;
}

/* ---- the caller ---- */

static int64_t call_now(void *arg)
{
	return w.now;
}

static bool call_lives(void *arg, ifindex_t ifindex, int64_t incarnation)
{
	return ifindex == SVI && incarnation == w.incarnation;
}

static void call_forget(void *arg, uint32_t request)
{
}

static void call_wake(void *arg)
{
	w.wakes++;
}

static void call_wake_at(void *arg, int64_t when)
{
	w.wake_at = when;
}

static struct zneigh_facts call_facts(void *arg, const struct zfdb_key *key,
				      const struct ethaddr *noted, const struct ethaddr *left)
{
	struct zneigh_facts facts = { .has_l2 = true };
	unsigned int n = IS_IPADDR_V4(&key->ip) ? ntohl(key->ip.ipaddr_v4.s_addr) - 0x0a000001
						: ADDRESSES;

	w.n_facts++;
	if (n < ADDRESSES)
		facts = w.facts[n];
	facts.refused = !is_zero_mac(noted) && !memcmp(noted, &w.refused, sizeof(*noted));
	facts.refused_mac = *noted;
	return facts;
}

static bool call_start_over(void *arg)
{
	return w.start_over;
}

static uint32_t call_send(void *arg, const struct zfdb_key *key, const struct zneigh_wish *wish)
{
	if (w.full)
		return 0;
	assert(w.n_sent < SENT_MAX);
	w.sent[w.n_sent].key = *key;
	w.sent[w.n_sent++].wish = *wish;
	return ++w.request;
}

static void call_refused(void *arg, const struct zfdb_key *key, const struct zneigh_wish *wish,
			 int err)
{
	w.n_refused++;
}

static const struct zneigh_calls calls = {
	.now = call_now,
	.device_lives = call_lives,
	.forget = call_forget,
	.wake = call_wake,
	.wake_at = call_wake_at,
	.facts = call_facts,
	.start_over = call_start_over,
	.send = call_send,
	.refused = call_refused,
};

static const struct ethaddr mac_a = { { 2, 0, 0, 0, 0, 0xa } };
static const struct ethaddr mac_b = { { 2, 0, 0, 0, 0, 0xb } };

static void begin(void)
{
	memset(&w, 0, sizeof(w));
	w.now = 1;
	w.incarnation = 1;
	w.start_over = true;
	for (int i = 0; i < ADDRESSES; i++)
		w.facts[i].has_l2 = true;
	zneigh_table_init(&w.table, &calls, NULL);
}

static bool end(bool ok)
{
	zfdb_table_fini(&w.table);
	return ok;
}

static struct zfdb_key key_of(const char *address)
{
	struct ipaddr ip = {};

	assert(!str2ipaddr(address, &ip));
	return zneigh_key(SVI, w.incarnation, &ip);
}

static struct zfdb_key key_nr(int n)
{
	struct ipaddr ip = { .ipa_type = IPADDR_V4 };

	ip.ipaddr_v4.s_addr = htonl(0x0a000001 + n);
	return zneigh_key(SVI, w.incarnation, &ip);
}

static void remote(int n, const struct ethaddr *mac)
{
	w.facts[n].kind = ZNEIGH_KIND_REMOTE;
	w.facts[n].mac = *mac;
}

static void answer(const struct zfdb_key *key, uint32_t request, enum zfdb_dev_outcome outcome,
		   int err)
{
	struct zfdb_dev_result result = { .outcome = outcome, .err = err };

	zneigh_table_answer(&w.table, key, request, &result);
}

static struct zneigh_row row_of(uint8_t protocol, uint8_t flags, uint16_t state,
				const struct ethaddr *mac)
{
	return zneigh_row(protocol, flags, 0, state, mac);
}

/* ---- the checks ---- */

static bool has_object(const char *address)
{
	struct zneigh_row row = row_of(RTPROT_ZEBRA, NTF_EXT_LEARNED, NUD_NOARP, &mac_a);
	struct zfdb_key key = key_of(address);

	zneigh_table_heard(&w.table, &key, &row, NULL);
	return zneigh_table_find(&w.table, &key);
}

static void test_keys(void)
{
	static const char *const none[] = { "169.254.0.1", "0.0.0.0", "::", "224.0.0.5",
					    "ff02::1" };
	static const char *const some[] = { "169.254.0.2", "10.0.0.9",	      "fe80::1",
					    "2001:db8::1", "::ffff:10.0.0.9", "::1" };
	struct zfdb_key key;
	bool ok = true;

	begin();
	for (unsigned int i = 0; i < array_size(none); i++)
		ok &= !has_object(none[i]);
	key = key_of("169.254.0.1");
	zneigh_table_note(&w.table, &key, &mac_a);
	check("keys: a group, no address and 169.254.0.1 have no object",
	      ok && !zfdb_table_count(&w.table));

	for (unsigned int i = 0; i < array_size(some); i++)
		ok &= has_object(some[i]);
	check("keys: each other address has one of its own, a mapped one too",
	      end(ok && zfdb_table_count(&w.table) == array_size(some)));
}

static void test_kick(void)
{
	static const struct {
		struct zneigh_facts facts;
		bool object;
	} lines[] = {
		{ { .has_l2 = true }, false },
		{ { .has_l2 = true, .kind = ZNEIGH_KIND_LOCAL }, false },
		{ { .has_l2 = true, .kind = ZNEIGH_KIND_LOCAL, .peer_proxy = true }, true },
		{ { .has_l2 = true, .kind = ZNEIGH_KIND_REMOTE }, true },
		{ { .has_l2 = true, .kind = ZNEIGH_KIND_REMOTE, .frozen = true }, false },
		{ { .has_l2 = true, .gateway = true }, true },
		{ { .has_l3 = true, .next_hop = true }, true },
		{ { .next_hop = true }, false },
		{ {}, false },
	};
	struct zfdb_key key;
	bool ok = true;

	for (unsigned int i = 0; i < array_size(lines); i++) {
		begin();
		key = key_nr(0);
		w.facts[0] = lines[i].facts;
		w.facts[0].mac = mac_a;
		w.facts[0].next_hop_mac = mac_a;
		zneigh_table_kick(&w.table, &key);
		ok &= end(!!zneigh_table_find(&w.table, &key) == lines[i].object &&
			  w.wakes == lines[i].object);
	}
	check("kick: an address without an object gets one for a row of zebra or an empty place",
	      ok);
}

static void test_wish(void)
{
	struct zfdb_key key;
	bool ok;

	begin();
	key = key_nr(0);
	remote(0, &mac_a);
	zneigh_table_kick(&w.table, &key);
	remote(0, &mac_b);
	zfdb_table_send_due(&w.table);
	ok = w.n_sent == 1 && !memcmp(&w.sent[0].wish.mac, &mac_b, sizeof(mac_b));

	/* one more behind the answer, and none that overtakes it */
	remote(0, &mac_a);
	zneigh_table_kick(&w.table, &key);
	zfdb_table_send_due(&w.table);
	ok &= w.n_sent == 1;
	answer(&key, 1, ZFDB_DEV_STANDS, 0);
	zfdb_table_send_due(&w.table);
	ok &= w.n_sent == 2 && !memcmp(&w.sent[1].wish.mac, &mac_a, sizeof(mac_a));

	/* it goes with the last row */
	answer(&key, 2, ZFDB_DEV_STANDS, 0);
	w.facts[0].kind = ZNEIGH_KIND_NONE;
	zneigh_table_kick(&w.table, &key);
	zfdb_table_send_due(&w.table);
	ok &= w.n_sent == 3 && w.sent[2].wish.want == ZNEIGH_WANT_NONE;
	answer(&key, 3, ZFDB_DEV_NO_ROW, 0);
	check("wish: it is read when it is sent, and the object goes behind the row",
	      end(ok && !zfdb_table_count(&w.table)));
}

static void test_noted(void)
{
	struct zfdb_key key, other;
	bool ok;

	begin();
	key = key_nr(0);
	other = key_nr(1);
	zneigh_table_note(&w.table, &key, &mac_a);
	zneigh_table_note(&w.table, &other, &mac_b);
	/* it is refused by the time the operation is sent */
	w.refused = mac_a;
	zfdb_table_send_due(&w.table);
	ok = w.n_sent == 2 && !memcmp(&w.sent[0].wish.refused, &mac_a, sizeof(mac_a)) &&
	     is_zero_mac(&w.sent[1].wish.refused);
	check("noted: whether the MAC is refused is asked when the operation is sent", end(ok));

	/* no table has the host any more: its row goes, and is not asked for again */
	begin();
	zneigh_table_give_up(&w.table, &key, &mac_a);
	zfdb_table_send_due(&w.table);
	ok = w.n_sent == 1 && !memcmp(&w.sent[0].wish.refused, &mac_a, sizeof(mac_a));
	answer(&key, 1, ZFDB_DEV_NO_ROW, 0);
	ok &= !zfdb_table_count(&w.table);
	zneigh_table_give_up(&w.table, &key, &mac_a);
	w.facts[0].kind = ZNEIGH_KIND_LOCAL;
	zfdb_table_send_due(&w.table);
	check("given up: the row goes unless the host is here again",
	      end(ok && w.n_sent == 2 && is_zero_mac(&w.sent[1].wish.refused)));

	/* a leftover with a refused MAC does not wait for the end of the start */
	begin();
	w.start_over = false;
	zneigh_table_note(&w.table, &key, &mac_a);
	zfdb_table_send_due(&w.table);
	check("noted: it does not sleep in the start", end(w.n_sent == 1));
}

static void test_heard(void)
{
	struct zneigh_row own = row_of(RTPROT_ZEBRA, NTF_EXT_LEARNED, NUD_NOARP, &mac_a);
	struct zneigh_row host = row_of(RTPROT_UNSPEC, 0, NUD_REACHABLE, &mac_b);
	struct zneigh_row gone = {};
	struct zfdb_key key;
	bool ok;

	begin();
	key = key_nr(0);
	w.facts[0].kind = ZNEIGH_KIND_LOCAL;
	zneigh_table_heard(&w.table, &key, &host, NULL);
	zneigh_table_heard(&w.table, &key, &gone, NULL);
	check("heard: a host of the kernel makes no object", !zfdb_table_count(&w.table));

	/* also one that is as wished: it has to be found when it is not wished any more */
	remote(0, &mac_a);
	zneigh_table_heard(&w.table, &key, &own, NULL);
	ok = zfdb_table_count(&w.table) == 1;
	zfdb_table_send_due(&w.table);
	answer(&key, 1, ZFDB_DEV_STANDS, 0);
	check("heard: a row of zebra always has an object", ok && w.n_sent == 1);

	zneigh_table_heard(&w.table, &key, &own, NULL);
	zfdb_table_send_due(&w.table);
	ok = w.n_sent == 1;
	zneigh_table_heard(&w.table, &key, &host, NULL);
	zfdb_table_send_due(&w.table);
	check("heard: a row that is as wished costs nothing, any other one is sent",
	      end(ok && w.n_sent == 2));
}

/* The caller has read what the tables have, but not for a MAC the object noted */
static void test_given(void)
{
	struct zneigh_row own = row_of(RTPROT_ZEBRA, NTF_EXT_LEARNED, NUD_NOARP, &mac_a);
	struct zneigh_row host = row_of(RTPROT_UNSPEC, 0, NUD_REACHABLE, &mac_b);
	struct zfdb_key key;

	begin();
	key = key_nr(0);
	remote(0, &mac_a);
	zneigh_table_heard(&w.table, &key, &own, &w.facts[0]);
	check("heard: what the caller has read is not read again",
	      end(zfdb_table_count(&w.table) == 1 && !w.n_facts));

	begin();
	w.facts[0].kind = ZNEIGH_KIND_LOCAL;
	w.refused = mac_b;
	zneigh_table_note(&w.table, &key, &mac_b);
	zfdb_table_send_due(&w.table);
	zneigh_table_heard(&w.table, &key, &host, &w.facts[0]);
	answer(&key, 1, ZFDB_DEV_NO_ROW, 0);
	zfdb_table_send_due(&w.table);
	check("heard: a host with the MAC that was refused goes again", end(w.n_sent == 2));
}

static void test_start(void)
{
	struct zneigh_row own = row_of(RTPROT_ZEBRA, NTF_EXT_LEARNED, NUD_NOARP, &mac_a);
	struct zfdb_key keys[ADDRESSES];
	bool ok = true;

	begin();
	w.start_over = false;
	for (int i = 0; i < ADDRESSES; i++) {
		keys[i] = key_nr(i);
		zneigh_table_heard(&w.table, &keys[i], &own, NULL);
	}
	zfdb_table_send_due(&w.table);
	for (int i = 0; i < ADDRESSES; i++)
		ok &= zneigh_table_find(&w.table, &keys[i])->asleep;
	check("start: leftovers sleep", ok && !w.n_sent);

	remote(1, &mac_a);
	zneigh_table_kick(&w.table, &keys[1]);
	zfdb_table_send_due(&w.table);
	check("start: a route wakes its own address alone",
	      w.n_sent == 1 && zfdb_key_same(&w.sent[0].key, &keys[1]));
	answer(&keys[1], 1, ZFDB_DEV_STANDS, 0);

	w.start_over = true;
	zfdb_table_kick_asleep(&w.table);
	zfdb_table_send_due(&w.table);
	for (unsigned int i = 1; i < w.n_sent; i++)
		ok &= w.sent[i].wish.want == ZNEIGH_WANT_NONE;
	check("start: the others are looked at behind it", end(ok && w.n_sent == ADDRESSES));

	begin();
	w.start_over = false;
	zneigh_table_heard(&w.table, &keys[0], &own, NULL);
	zfdb_table_send_due(&w.table);
	zfdb_table_stop(&w.table);
	zneigh_table_kick(&w.table, &keys[1]);
	zneigh_table_heard(&w.table, &keys[1], &own, NULL);
	check("start: a stop takes what sleeps, and nothing comes behind it",
	      end(w.n_sent == 1 && zfdb_table_count(&w.table) == 1));
}

static void test_refused(void)
{
	struct zfdb_key keys[2];
	bool ok;

	begin();
	for (int i = 0; i < 2; i++) {
		keys[i] = key_nr(i);
		remote(i, &mac_a);
		zneigh_table_kick(&w.table, &keys[i]);
	}
	zfdb_table_send_due(&w.table);
	answer(&keys[0], 1, ZFDB_DEV_REFUSED, EINVAL);
	answer(&keys[1], 2, ZFDB_DEV_REFUSED, EINVAL);
	ok = w.n_refused == 1 && w.table.refusals[0].count == 2 && w.wake_at > w.now;
	check("refused: the first one is told, each is counted", ok);

	w.now = w.wake_at;
	zfdb_table_turn(&w.table);
	check("refused: it is tried again behind the pause", end(w.n_sent == 4));

	begin();
	w.full = true;
	zneigh_table_note(&w.table, &keys[0], &mac_a);
	zfdb_table_send_due(&w.table);
	ok = zneigh_table_find(&w.table, &keys[0])->state == ZFDB_HOLD;
	check("refused: one that cannot be queued is tried again too", end(ok && !w.n_sent));
}

static void test_svi(void)
{
	struct zfdb_key old, new;
	bool ok;

	begin();
	old = key_nr(0);
	remote(0, &mac_a);
	zneigh_table_kick(&w.table, &old);
	zfdb_table_send_due(&w.table);

	w.incarnation = 2;
	zfdb_table_device_ended(&w.table, SVI, 1);
	new = key_nr(0);
	zneigh_table_kick(&w.table, &old);
	ok = !zfdb_table_count(&w.table);
	zneigh_table_kick(&w.table, &new);
	zfdb_table_send_due(&w.table);
	answer(&old, 1, ZFDB_DEV_STANDS, 0);
	check("svi: a late answer says nothing of the next one with its number",
	      end(ok && w.n_sent == 2 && zneigh_table_find(&w.table, &new)->state == ZFDB_OUT));
}

/* ---- the services of the instance ---- */

enum serves {
	/* its entries end and it serves again, or not any more */
	S_AGAIN,
	S_NO_MORE,
	/* a peer of the segment has the address, or has it no more */
	S_PEER,
	S_GONE,
	S_SEND,
	/* the same before a pause is over */
	S_SOON,
	S_ANSWER,
	S_FAILS,
	S_MAX,
};

enum serves_fault { S_RIGHT, S_ALWAYS_THE_SAME, S_NEVER_THE_SAME, S_FAULTS };
static enum serves_fault serves_fault;
static unsigned long serves_sent;

#define SERVES 7

/* What was wished in the service, and the last that was sent */
struct serves_ref {
	uint32_t service;
	/* its row was sent while the peer had it, in which service */
	uint32_t could;
	uint32_t sent_in;
	enum zneigh_want last;
	bool out;
};

static void serves_fact(const struct serves_ref *ref, bool there, bool peer)
{
	w.facts[0] = (struct zneigh_facts){ .has_l2 = there };
	if (there)
		w.facts[0].service = serves_fault == S_ALWAYS_THE_SAME ? 1 : ref->service;
	if (!peer)
		return;
	w.facts[0].kind = ZNEIGH_KIND_LOCAL;
	w.facts[0].peer_proxy = true;
	w.facts[0].mac = mac_a;
}

/* False: the row was taken away of a host that can be there, or left of one that is gone */
static bool serves_send(struct serves_ref *ref, int64_t passed)
{
	bool peer = w.facts[0].kind == ZNEIGH_KIND_LOCAL;
	enum zneigh_want want;
	bool right = true, ask;

	if (serves_fault == S_NEVER_THE_SAME && !peer)
		w.facts[0].service = UINT32_MAX;
	w.now += passed;
	zfdb_table_turn(&w.table);
	zfdb_table_send_due(&w.table);
	serves_sent += w.n_sent;
	if (!w.n_sent)
		return true;
	if (peer)
		ref->could = ref->service;
	want = w.sent[0].wish.want;
	ask = w.sent[0].wish.ask;
	w.n_sent = 0;
	if (want == ZNEIGH_WANT_NONE)
		right = w.facts[0].has_l2 && ref->could == ref->service;
	else if (want == ZNEIGH_WANT_KERNEL)
		right = ask && (!w.facts[0].has_l2 || ref->last != ZNEIGH_WANT_SYNC ||
				ref->sent_in != ref->service);
	ref->last = want;
	ref->sent_in = ref->service;
	ref->out = true;
	return right;
}

static bool serves_run(unsigned int code, bool peer)
{
	struct serves_ref ref = { .service = 1 };
	struct zfdb_key key;
	bool right = true;

	begin();
	key = key_nr(0);
	serves_fact(&ref, true, peer);
	zneigh_table_kick(&w.table, &key);
	for (int i = 0; i < SERVES && right; i++, code /= S_MAX) {
		enum serves event = code % S_MAX;

		switch (event) {
		case S_AGAIN:
		case S_NO_MORE:
			ref.service++;
			serves_fact(&ref, event == S_AGAIN, false);
			break;
		case S_PEER:
		case S_GONE:
			if (w.facts[0].has_l2)
				serves_fact(&ref, true, event == S_PEER);
			break;
		case S_SEND:
		case S_SOON:
			right = serves_send(&ref, event == S_SEND ? ZFDB_PAUSE_MAX : 0);
			continue;
		case S_ANSWER:
		case S_FAILS:
			if (!ref.out)
				continue;
			ref.out = false;
			answer(&key, w.request,
			       event == S_FAILS			? ZFDB_DEV_REFUSED
			       : ref.last == ZNEIGH_WANT_SYNC	? ZFDB_DEV_STANDS
			       : ref.last == ZNEIGH_WANT_KERNEL ? ZFDB_DEV_LEFT
								: ZFDB_DEV_NO_ROW,
			       event == S_FAILS ? ENOMEM : 0);
			continue;
		case S_MAX:
			break;
		}
		zneigh_table_kick(&w.table, &key);
	}
	return end(right);
}

static bool serves_all(void)
{
	unsigned int n = 1;

	for (int i = 0; i < SERVES; i++)
		n *= S_MAX;
	for (unsigned int code = 0; code < n; code++)
		if (!serves_run(code, false) || !serves_run(code, true))
			return false;
	return true;
}

static void test_services(void)
{
	bool found = true;

	check("services: only the host that ended in this one loses its row", serves_all());
	check("services: the orders of the events send for the row", serves_sent > 100000);
	for (serves_fault = S_RIGHT + 1; serves_fault < S_FAULTS; serves_fault++)
		found &= !serves_all();
	serves_fault = S_RIGHT;
	check("services: a number that is always the same, or never, is found", found);
}

int main(int argc, char **argv)
{
	test_keys();
	test_kick();
	test_wish();
	test_noted();
	test_heard();
	test_given();
	test_start();
	test_refused();
	test_svi();
	test_services();
	return failures ? 1 : 0;
}
