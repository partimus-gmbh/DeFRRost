// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The question to a silent host at the kernel's row: when the operation asks, what it
 * leaves of the row, and which message says that nobody has answered.
 *
 * The kernel here is one row that takes what is written. Each row that there can be meets
 * each wish that has a question, and an operation can fail at each of its messages.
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

static struct ethaddr mac_of(unsigned int n)
{
	return (struct ethaddr){ .octet = { 0x02, 0, 0, 0, 0, n } };
}

static const uint16_t states[] = { NUD_REACHABLE, NUD_STALE,  NUD_DELAY,
				   NUD_PROBE,	  NUD_FAILED, NUD_PERMANENT };

/* n: 0 for no row. Else its state, its MAC (that of the wish or another) and its mark */
#define ROWS (1 + array_size(states) * 4)

static struct zneigh_row row_of(unsigned int n)
{
	const struct ethaddr mac = mac_of(1 + (n - 1) % 2);
	const bool marked = (n - 1) / 2 % 2;
	uint16_t state;

	if (!n)
		return (struct zneigh_row){};
	state = states[(n - 1) / 4];
	return zneigh_row(marked ? RTPROT_ZEBRA : RTPROT_KERNEL, 0, marked ? NTF_E_MH_PEER_SYNC : 0,
			  state, state == NUD_FAILED ? NULL : &mac);
}

static struct zneigh_wish wish_of(enum zneigh_want want, uint32_t question)
{
	struct zneigh_wish wish = { .want = want, .question = question };

	wish.mac = mac_of(1);
	return wish;
}

struct kernel {
	struct zneigh_row row;
	/* it was told to ask, by a write that changed the row's state */
	bool asks;
	unsigned int messages;
};

static struct zneigh_answer kernel_does(struct kernel *k, enum zfdb_dev_msg msg,
					const struct zneigh_write *write)
{
	struct zneigh_answer answer = { .kind = ZFDB_DEV_ANSWER_TAKEN };

	k->messages++;
	switch (msg) {
	case ZFDB_DEV_MSG_LOOK:
		answer.kind = k->row.there ? ZFDB_DEV_ANSWER_ROW : ZFDB_DEV_ANSWER_ERROR;
		answer.err = ENOENT;
		answer.row = k->row;
		break;
	case ZFDB_DEV_MSG_CREATE:
		if (k->row.there) {
			answer.kind = ZFDB_DEV_ANSWER_ERROR;
			answer.err = EEXIST;
			break;
		}
		fallthrough;
	case ZFDB_DEV_MSG_PUT:
		k->asks = write->state == NUD_PROBE && k->row.state != NUD_PROBE;
		k->row = zneigh_row(RTPROT_ZEBRA, 0, write->synced ? NTF_E_MH_PEER_SYNC : 0,
				    write->state, &write->mac);
		break;
	case ZFDB_DEV_MSG_DELETE:
		k->row = (struct zneigh_row){};
		break;
	case ZFDB_DEV_MSG_END:
		answer.kind = ZFDB_DEV_ANSWER_ERROR;
		answer.err = EINVAL;
		break;
	}
	return answer;
}

/* fail: the message that gets no answer, 0 for none */
static struct zfdb_dev_result operate(struct kernel *k, const struct zneigh_wish *wish,
				      unsigned int fail)
{
	struct zneigh_operation op = { .wish = *wish };
	enum zfdb_dev_msg msg = zneigh_next(&op, NULL);

	for (unsigned int i = 1; msg != ZFDB_DEV_MSG_END && i <= ZNEIGH_MSG_MAX; i++) {
		struct zneigh_answer answer = { .kind = ZFDB_DEV_ANSWER_LOST, .err = ENOBUFS };

		if (i != fail)
			answer = kernel_does(k, msg, &op.write);
		msg = zneigh_next(&op, &answer);
	}
	return op.result;
}

/*
 * The result says that the host is asked exactly when a write of the operation made the
 * kernel ask the host of the wish, and never of one that the kernel knows more of. In
 * NUD_DELAY it waits before it asks: the host is asked at once then
 */
static bool asks_right(enum zneigh_want want)
{
	const struct zneigh_wish wish = wish_of(want, 7);
	bool ok = true;

	for (unsigned int n = 0; n < ROWS; n++) {
		const struct zneigh_row before = row_of(n);
		const bool same = before.whose != ZNEIGH_NOBODYS &&
				  !memcmp(&before.mac, &wish.mac, sizeof(wish.mac));
		struct kernel k = { .row = before };
		const struct zfdb_dev_result result = operate(&k, &wish, 0);
		bool right = result.questioned == k.asks;

		right &= !result.questioned || !memcmp(&k.row.mac, &wish.mac, sizeof(wish.mac));
		if (same)
			right &= result.questioned ==
				 (before.state == NUD_STALE || before.state == NUD_DELAY);
		/* the kernel asks another host in the row: the question is due again behind it */
		right &= result.unasked ==
			 (want == ZNEIGH_WANT_SYNC && !same && before.state == NUD_PROBE);
		/* a synchronized row that zebra makes is asked with that */
		if (want == ZNEIGH_WANT_SYNC && !before.there)
			right &= result.questioned && k.row.whose == ZNEIGH_SYNC;
		/* no row, or another host's: it is left, and nobody is asked */
		if (want == ZNEIGH_WANT_KERNEL && !same)
			right &= !result.questioned;
		if (!right)
			printf("  want %d, row %u (state 0x%x): asked %d, the kernel asks %d\n",
			       want, n, before.state, result.questioned, k.asks);
		ok &= right;
	}
	return ok;
}

/* Whichever message fails, a result that is no failure says what the kernel does */
static bool failures_right(enum zneigh_want want)
{
	const struct zneigh_wish wish = wish_of(want, 7);

	for (unsigned int n = 0; n < ROWS; n++)
		for (unsigned int fail = 1; fail <= ZNEIGH_MSG_MAX; fail++) {
			struct kernel k = { .row = row_of(n) };
			const struct zfdb_dev_result result = operate(&k, &wish, fail);

			if (!zfdb_dev_failed(result.outcome) && result.questioned != k.asks)
				return false;
			if (zfdb_dev_failed(result.outcome) && result.questioned)
				return false;
		}
	return true;
}

/* Without a question the same operation asks nobody whose row is stale */
static bool silent_without(enum zneigh_want want)
{
	const struct zneigh_wish wish = wish_of(want, 0);

	for (unsigned int n = 0; n < ROWS; n++) {
		struct kernel k = { .row = row_of(n) };

		if (operate(&k, &wish, 0).questioned || k.asks)
			return false;
	}
	return true;
}

/* ---- which message is a missing answer ---- */

static struct zneigh_facts facts_of(bool shared, bool questioned, uint16_t before)
{
	const struct ethaddr mac = mac_of(1);

	return (struct zneigh_facts){
		.has_l2 = true,
		.service = 1,
		.known = true,
		.kind = ZNEIGH_KIND_LOCAL,
		.mac = mac,
		.at_segment = true,
		.shared = shared,
		.questioned = questioned,
		.active = true,
		.before = zneigh_row(RTPROT_KERNEL, 0, 0, before, &mac),
	};
}

static bool is_no_answer(const struct zneigh_facts *facts, const struct zneigh_row *row,
			 const struct zneigh_obj *obj)
{
	return zneigh_news(facts, row, obj) == ZNEIGH_NEWS_NO_ANSWER;
}

static bool failed_right(void)
{
	const struct zneigh_row fails = zneigh_row(RTPROT_KERNEL, 0, 0, NUD_FAILED, NULL);
	const struct zneigh_row none = {};
	const struct zneigh_obj other = { .shown = mac_of(2), .shown_whose = ZNEIGH_HOSTS };
	struct zneigh_facts facts = facts_of(true, false, NUD_PROBE);
	bool ok = is_no_answer(&facts, &fails, NULL);

	/* a deleted row is none, and neither is one that had another host */
	ok &= zneigh_news(&facts, &none, NULL) == ZNEIGH_NEWS_GONE;
	ok &= zneigh_news(&facts, &fails, &other) == ZNEIGH_NEWS_GONE;
	facts.before.mac = mac_of(2);
	ok &= zneigh_news(&facts, &fails, NULL) == ZNEIGH_NEWS_GONE;
	/* nobody else can speak for the host: it is gone with its row */
	facts = facts_of(false, false, NUD_PROBE);
	ok &= zneigh_news(&facts, &fails, NULL) == ZNEIGH_NEWS_GONE;
	return ok;
}

static bool stale_right(void)
{
	const struct ethaddr mac = mac_of(1);
	struct zneigh_row stale = zneigh_row(RTPROT_ZEBRA, 0, NTF_E_MH_PEER_SYNC, NUD_STALE, &mac);
	struct zneigh_facts facts = facts_of(true, false, NUD_PROBE);
	bool ok = is_no_answer(&facts, &stale, NULL);

	/* it has only grown old */
	facts = facts_of(true, false, NUD_REACHABLE);
	ok &= zneigh_news(&facts, &stale, NULL) == ZNEIGH_NEWS_NOT_ACTIVE;
	/* zebra has asked, and of that the kernel tells the outcome alone */
	facts = facts_of(true, true, NUD_STALE);
	ok &= is_no_answer(&facts, &stale, NULL);
	/* a read shows how the row is and not what became of the question */
	stale.of_read = true;
	ok &= !is_no_answer(&facts, &stale, NULL);
	return ok;
}

/* Whose host zebra may ask: no answer of this MAC is there, and the kernel does not ask */
static bool may_be_asked_right(void)
{
	const struct ethaddr mac = mac_of(1);

	for (unsigned int n = 0; n < ROWS; n++) {
		const struct zneigh_row row = row_of(n);
		const bool same = !memcmp(&row.mac, &mac, sizeof(mac));

		if (zneigh_row_silent(&row, &mac) !=
		    (!same || row.state == NUD_STALE || row.state == NUD_DELAY))
			return false;
	}
	return true;
}

/* A host that had answered is silent from then on, and one that never did is not */
static bool silent_right(void)
{
	const struct ethaddr mac = mac_of(1);
	const struct zneigh_row stale = zneigh_row(RTPROT_KERNEL, 0, 0, NUD_STALE, &mac);
	const struct zneigh_row probe = zneigh_row(RTPROT_KERNEL, 0, 0, NUD_PROBE, &mac);
	const struct zneigh_facts shared = facts_of(true, false, NUD_REACHABLE);
	const struct zneigh_facts alone = facts_of(false, false, NUD_REACHABLE);
	const enum zneigh_news old = ZNEIGH_NEWS_NOT_ACTIVE;

	return zneigh_host_word(&shared, &stale, NULL, old, ZADDR_HOST_ANSWERED) ==
		       ZADDR_HOST_SILENT &&
	       zneigh_host_word(&shared, &stale, NULL, old, ZADDR_HOST_SILENT) ==
		       ZADDR_HOST_SILENT &&
	       zneigh_host_word(&shared, &probe, NULL, old, ZADDR_HOST_SILENT) ==
		       ZADDR_HOST_SILENT &&
	       zneigh_host_word(&shared, &stale, NULL, old, ZADDR_HOST_OLD) == ZADDR_HOST_OLD &&
	       zneigh_host_word(&alone, &stale, NULL, old, ZADDR_HOST_ANSWERED) == ZADDR_HOST_OLD;
}

int main(int argc, char **argv)
{
	check("a synchronized row: who is asked", asks_right(ZNEIGH_WANT_SYNC));
	check("the kernel's own row: who is asked", asks_right(ZNEIGH_WANT_KERNEL));
	check("a synchronized row: a message fails", failures_right(ZNEIGH_WANT_SYNC));
	check("the kernel's own row: a message fails", failures_right(ZNEIGH_WANT_KERNEL));
	check("a synchronized row without a question", silent_without(ZNEIGH_WANT_SYNC));
	check("the kernel's own row without a question", silent_without(ZNEIGH_WANT_KERNEL));
	check("a row that has failed, and one that is deleted", failed_right());
	check("a row with zebra's mark that is stale", stale_right());
	check("what a silent host is", silent_right());
	check("whose host may be asked", may_be_asked_right());
	return failed;
}
