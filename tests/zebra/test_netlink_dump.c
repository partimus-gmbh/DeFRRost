// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The status of a netlink dump as its messages carry it, of a whole read
 * of one, a socket's sequence numbers, the production parser's reading of
 * a reply and its result, and the batch member a reply belongs to.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#ifdef HAVE_NETLINK
#include <linux/rtnetlink.h>

#include "zebra/kernel_netlink.h"
#include "zebra/zebra_ns.h"

/* what zebra/netlink_reply.c takes from the rest of zebra */
unsigned long zebra_debug_kernel;

const char *nl_msg_type_to_str_sock(uint16_t msg_type, int proto)
{
	return "test";
}

struct done {
	struct nlmsghdr h;
	int err;
};

/* A message of type with flags, NLMSG_DONE with the error err. */
static struct done msg(uint16_t type, uint16_t flags, int err)
{
	struct done m = {};

	m.h.nlmsg_type = type;
	m.h.nlmsg_flags = flags;
	m.h.nlmsg_len = type == NLMSG_DONE ? NLMSG_LENGTH(sizeof(int)) : NLMSG_LENGTH(0);
	m.err = err;
	return m;
}

/* A whole read: the messages of each datagram, then how the read ended. */
static int read_of(const struct done *msgs, size_t n, bool truncated)
{
	struct netlink_read rd = { .expect = NETLINK_EXPECT_TABLE };

	for (size_t i = 0; i < n; i++)
		netlink_read_msg(&rd, &msgs[i].h);
	rd.truncated = truncated;
	return netlink_read_result(&rd);
}

static void reads(void)
{
	struct done entries_done[] = {
		msg(RTM_NEWNEIGH, NLM_F_MULTI, 0),
		msg(RTM_NEWNEIGH, NLM_F_MULTI, 0),
		msg(NLMSG_DONE, NLM_F_MULTI, 0),
	};
	struct done entries_intr[] = {
		msg(RTM_NEWNEIGH, NLM_F_MULTI, 0),
		msg(RTM_NEWNEIGH, NLM_F_MULTI | NLM_F_DUMP_INTR, 0),
		msg(NLMSG_DONE, NLM_F_MULTI | NLM_F_DUMP_INTR, 0),
	};
	struct done failed[] = {
		msg(RTM_NEWNEIGH, NLM_F_MULTI, 0),
		msg(NLMSG_DONE, NLM_F_MULTI, -ENOBUFS),
	};

	/* the whole table */
	assert(read_of(entries_done, 3, false) == 0);
	/* an empty table is only its DONE */
	assert(read_of(&entries_done[2], 1, false) == 0);
	/* the read stopped before the DONE (EAGAIN): entries are missing */
	assert(read_of(entries_done, 2, false) == -ENODATA);
	assert(read_of(entries_done, 0, false) == -ENODATA);
	/* a datagram was cut, whatever came after it */
	assert(read_of(entries_done, 3, true) == -EMSGSIZE);
	/* the table changed under the dump, the dump failed */
	assert(read_of(entries_intr, 3, false) == -EINTR);
	assert(read_of(failed, 2, false) == -ENOBUFS);
	/* the first error wins */
	assert(read_of(entries_intr, 3, true) == -EINTR);
}

/* A datagram of a reply: messages one after the other. */
struct dgram {
	char buf[1024];
	int len;
};

static void put(struct dgram *d, uint16_t type, uint16_t flags, uint32_t seq, int err)
{
	struct nlmsghdr *h = (struct nlmsghdr *)(d->buf + d->len);
	size_t plen = 0;

	if (type == NLMSG_DONE)
		plen = sizeof(int);
	else if (type == NLMSG_ERROR)
		plen = sizeof(struct nlmsgerr);
	memset(h, 0, NLMSG_SPACE(plen));
	h->nlmsg_len = NLMSG_LENGTH(plen);
	h->nlmsg_type = type;
	h->nlmsg_flags = flags;
	h->nlmsg_seq = seq;
	if (type == NLMSG_DONE)
		memcpy(NLMSG_DATA(h), &err, sizeof(err));
	else if (type == NLMSG_ERROR)
		((struct nlmsgerr *)NLMSG_DATA(h))->error = err;
	d->len += NLMSG_SPACE(plen);
}

static int entries;

static int count_entry(struct nlmsghdr *h, int startup, void *arg)
{
	entries++;
	return 0;
}

/* netlink_parse_error() as far as these replies go: 0 is an ACK */
static int ack_or_error(void *arg, struct nlmsghdr *h, bool startup, int *nl_errno)
{
	int err = ((struct nlmsgerr *)NLMSG_DATA(h))->error;

	*nl_errno = -err;
	return err ? -1 : 1;
}

/*
 * The production parser reads the n datagrams from sender as the reply to
 * the request of rd (NULL: events, no request), until it says the reply
 * is over or the datagrams run out (EAGAIN). The read's result, its
 * nl_err in *nl_err, the entries the filter got in entries.
 */
static int read_reply(struct dgram *ds, int n, struct netlink_read *rd, uint32_t sender,
		      int *nl_err)
{
	struct netlink_reply r = {
		.name = "test",
		.filter = count_entry,
		.error = ack_or_error,
		.nl_err = nl_err,
		.rd = rd,
	};
	bool done = false;
	int ret = 0;

	*nl_err = 0;
	entries = 0;
	for (int i = 0; i < n && !done; i++)
		ret = netlink_reply_datagram(&r, (struct nlmsghdr *)ds[i].buf, ds[i].len, sender,
					     false, &done);
	if (!done)
		ret = netlink_reply_finish(&r, r.ret);
	return ret;
}

/* The nl_err of the reply to the dump request with sequence seq (0: events). */
static int reply_of(struct dgram *ds, int n, uint32_t seq, uint32_t sender)
{
	struct netlink_read rd = { .seq = seq, .expect = NETLINK_EXPECT_TABLE };
	int nl_err;

	read_reply(ds, n, seq ? &rd : NULL, sender, &nl_err);
	return nl_err;
}

/* The nl_err of the reply to request seq, which gets back what reply says. */
static int get_reply_of(struct dgram *ds, int n, uint32_t seq)
{
	struct netlink_read rd = { .seq = seq, .expect = NETLINK_EXPECT_ONE };
	int nl_err;

	read_reply(ds, n, &rd, 0, &nl_err);
	return nl_err;
}

/*
 * The numbers of a socket come from one allocator, the startup reads'
 * and the dplane contexts' alike: the interface dump before the dplane
 * starts, then an update context (two numbers), then another context.
 * None is handed out twice, none is 0, and the dump's reply is taken by
 * its number while the counter moved on.
 */
static void stamps(void)
{
	struct nlsock nl = {};
	struct netlink_read rd = { .expect = NETLINK_EXPECT_TABLE };
	struct nlmsghdr req = {};
	struct dgram d[1];
	uint32_t update, other;
	int nl_err;

	rd.seq = netlink_seq_take(&nl, 1);
	netlink_read_stamp(&rd, &req, 4321);
	update = netlink_seq_take(&nl, 2);
	other = netlink_seq_take(&nl, 1);
	assert(req.nlmsg_seq == 1 && req.nlmsg_pid == 4321);
	assert(update == 2 && other == 4 && nl.seq == 5);

	memset(d, 0, sizeof(d));
	put(&d[0], RTM_NEWNEIGH, NLM_F_MULTI, req.nlmsg_seq, 0);
	put(&d[0], RTM_NEWNEIGH, NLM_F_MULTI, req.nlmsg_seq, 0);
	put(&d[0], NLMSG_DONE, NLM_F_MULTI, req.nlmsg_seq, 0);
	assert(read_reply(d, 1, &rd, 0, &nl_err) == 0 && nl_err == 0 && entries == 2);

	/* the counter wraps around without 0, also within one reservation */
	nl.seq = UINT32_MAX;
	assert(netlink_seq_take(&nl, 2) == 1 && nl.seq == 3);
	nl.seq = UINT32_MAX;
	assert(netlink_seq_take(&nl, 1) == UINT32_MAX && netlink_seq_take(&nl, 1) == 1);
}

/* Requests that are not dumps: one entry, an error, an ACK. */
static void gets(void)
{
	struct dgram d[2];

	/* request 6's late entries and DONE, then 7's entry: the read ends there */
	memset(d, 0, sizeof(d));
	put(&d[0], RTM_NEWNEIGH, NLM_F_MULTI, 6, 0);
	put(&d[0], RTM_NEWNEIGH, NLM_F_MULTI, 6, 0);
	put(&d[0], NLMSG_DONE, NLM_F_MULTI, 6, 0);
	put(&d[1], RTM_NEWNEIGH, 0, 7, 0);
	put(&d[1], RTM_NEWNEIGH, 0, 7, 0);
	assert(get_reply_of(d, 2, 7) == 0 && entries == 1);

	/* the kernel has no such entry */
	memset(d, 0, sizeof(d));
	put(&d[0], NLMSG_ERROR, 0, 7, -ENOENT);
	assert(get_reply_of(d, 1, 7) == -ENOENT && entries == 0);

	/* request 6's ACK is not 7's */
	memset(d, 0, sizeof(d));
	put(&d[0], NLMSG_ERROR, 0, 6, 0);
	put(&d[0], NLMSG_ERROR, 0, 7, 0);
	assert(get_reply_of(d, 1, 7) == 0);
	memset(d, 0, sizeof(d));
	put(&d[0], NLMSG_ERROR, 0, 6, 0);
	assert(get_reply_of(d, 1, 7) == -ENODATA);
}

/*
 * A read without its whole reply fails the operation itself, not only its
 * nl_err: an ACK that never came, a dump without its DONE, a dump the
 * kernel interrupted or ended with an error. A command without NLM_F_ACK
 * gets nothing back when it worked.
 */
static void results(void)
{
	struct netlink_read rd;
	struct dgram d[1];
	int nl_err;

	memset(d, 0, sizeof(d));
	rd = (struct netlink_read){ .seq = 7, .expect = NETLINK_EXPECT_ONE };
	assert(read_reply(d, 0, &rd, 0, &nl_err) == -1 && nl_err == -ENODATA);
	rd = (struct netlink_read){ .seq = 7, .expect = NETLINK_EXPECT_TABLE };
	put(&d[0], RTM_NEWNEIGH, NLM_F_MULTI, 7, 0);
	assert(read_reply(d, 1, &rd, 0, &nl_err) == -1 && nl_err == -ENODATA);
	/* a dump the kernel ended with an error or interrupted failed too */
	memset(d, 0, sizeof(d));
	rd = (struct netlink_read){ .seq = 7, .expect = NETLINK_EXPECT_TABLE };
	put(&d[0], NLMSG_DONE, NLM_F_MULTI, 7, -EINVAL);
	assert(read_reply(d, 1, &rd, 0, &nl_err) == -1 && nl_err == -EINVAL);
	memset(d, 0, sizeof(d));
	rd = (struct netlink_read){ .seq = 7, .expect = NETLINK_EXPECT_TABLE };
	put(&d[0], NLMSG_DONE, NLM_F_MULTI | NLM_F_DUMP_INTR, 7, 0);
	assert(read_reply(d, 1, &rd, 0, &nl_err) == -1 && nl_err == -EINTR);

	memset(d, 0, sizeof(d));
	rd = (struct netlink_read){ .seq = 7, .expect = NETLINK_EXPECT_ERRORS };
	assert(read_reply(d, 0, &rd, 0, &nl_err) == 0 && nl_err == 0);
	rd = (struct netlink_read){ .seq = 7, .expect = NETLINK_EXPECT_ERRORS };
	put(&d[0], NLMSG_ERROR, 0, 7, -EINVAL);
	assert(read_reply(d, 1, &rd, 0, &nl_err) == -1 && nl_err == -EINVAL);
	/* another request's error is not the command's */
	memset(d, 0, sizeof(d));
	rd = (struct netlink_read){ .seq = 7, .expect = NETLINK_EXPECT_ERRORS };
	put(&d[0], NLMSG_ERROR, 0, 6, -EINVAL);
	assert(read_reply(d, 1, &rd, 0, &nl_err) == 0 && nl_err == 0);
}

/*
 * A reply belongs to the batch message with its number: a late reply to an
 * earlier request (request 6's DONE ahead of request 7's EINVAL) belongs
 * to none, and the EINVAL is still 7's. Both messages of an update have
 * their own numbers, and the search goes on past the last match.
 */
static void batches(void)
{
	int a, b;
	struct netlink_batch_msg m[] = {
		{ 7, &a, true },
		{ 8, &b, false },
		{ 9, &b, true },
	};
	size_t hint = 0;

	assert(netlink_batch_msg_of(m, 3, 6, &hint) == NULL && hint == 0);
	assert(netlink_batch_msg_of(m, 3, 7, &hint) == &m[0] && hint == 1);
	assert(netlink_batch_msg_of(m, 3, 9, &hint) == &m[2] && hint == 0);
	assert(netlink_batch_msg_of(m, 3, 8, &hint) == &m[1] && !m[1].counts);
	assert(netlink_batch_msg_of(m, 3, 10, &hint) == NULL);
	assert(netlink_batch_msg_of(m, 0, 7, &hint) == NULL);
}

static void replies(void)
{
	struct dgram d[2];

	/* the reply to request 7 */
	memset(d, 0, sizeof(d));
	put(&d[0], RTM_NEWNEIGH, NLM_F_MULTI, 7, 0);
	put(&d[0], RTM_NEWNEIGH, NLM_F_MULTI, 7, 0);
	put(&d[0], NLMSG_DONE, NLM_F_MULTI, 7, 0);
	assert(reply_of(d, 1, 7, 0) == 0 && entries == 2);

	/* request 6's late entries and DONE come first: they are not 7's */
	memset(d, 0, sizeof(d));
	put(&d[0], RTM_NEWNEIGH, NLM_F_MULTI, 6, 0);
	put(&d[0], NLMSG_DONE, NLM_F_MULTI, 6, 0);
	put(&d[1], RTM_NEWNEIGH, NLM_F_MULTI, 7, 0);
	put(&d[1], RTM_NEWNEIGH, NLM_F_MULTI, 7, 0);
	put(&d[1], NLMSG_DONE, NLM_F_MULTI, 7, 0);
	assert(reply_of(d, 2, 7, 0) == 0 && entries == 2);

	/* only request 6's DONE came: 7's reply is missing */
	memset(d, 0, sizeof(d));
	put(&d[0], NLMSG_DONE, NLM_F_MULTI, 6, 0);
	assert(reply_of(d, 1, 7, 0) == -ENODATA);

	/* an ACK alone ends no dump */
	memset(d, 0, sizeof(d));
	put(&d[0], NLMSG_ERROR, 0, 7, 0);
	assert(reply_of(d, 1, 7, 0) == -ENODATA);

	/* a DONE from another process ends no dump */
	memset(d, 0, sizeof(d));
	put(&d[0], RTM_NEWNEIGH, NLM_F_MULTI, 7, 0);
	put(&d[0], NLMSG_DONE, NLM_F_MULTI, 7, 0);
	assert(reply_of(d, 1, 7, 1234) == -ENODATA && entries == 0);

	/* entries and no DONE (EAGAIN) */
	memset(d, 0, sizeof(d));
	put(&d[0], RTM_NEWNEIGH, NLM_F_MULTI, 7, 0);
	assert(reply_of(d, 1, 7, 0) == -ENODATA && entries == 1);

	/* events, no request: any DONE ends the read, nothing is checked */
	memset(d, 0, sizeof(d));
	put(&d[0], RTM_NEWNEIGH, NLM_F_MULTI, 6, 0);
	put(&d[0], NLMSG_DONE, NLM_F_MULTI, 5, 0);
	assert(reply_of(d, 1, 0, 0) == 0 && entries == 1);
}

int main(void)
{
	struct done m;

	/* an entry of a consistent dump, a successful end */
	m = msg(RTM_NEWNEIGH, NLM_F_MULTI, 0);
	assert(netlink_dump_status(&m.h) == 0);
	m = msg(NLMSG_DONE, NLM_F_MULTI, 0);
	assert(netlink_dump_status(&m.h) == 0);

	/* the table changed: flagged on an entry, or on the DONE alone */
	m = msg(RTM_NEWNEIGH, NLM_F_MULTI | NLM_F_DUMP_INTR, 0);
	assert(netlink_dump_status(&m.h) == -EINTR);
	m = msg(NLMSG_DONE, NLM_F_MULTI | NLM_F_DUMP_INTR, 0);
	assert(netlink_dump_status(&m.h) == -EINTR);

	/* the dump failed: the error is the DONE's payload */
	m = msg(NLMSG_DONE, NLM_F_MULTI, -ENOBUFS);
	assert(netlink_dump_status(&m.h) == -ENOBUFS);
	m = msg(NLMSG_DONE, NLM_F_MULTI | NLM_F_DUMP_INTR, -EMSGSIZE);
	assert(netlink_dump_status(&m.h) == -EMSGSIZE);

	/* an old kernel's DONE without payload */
	m = msg(NLMSG_DONE, NLM_F_MULTI, -ENOBUFS);
	m.h.nlmsg_len = NLMSG_LENGTH(0);
	assert(netlink_dump_status(&m.h) == 0);

	reads();
	replies();
	stamps();
	gets();
	results();
	batches();
	return 0;
}
#else
int main(void)
{
	return 0;
}
#endif
