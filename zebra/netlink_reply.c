// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * A netlink request and its reply: the sequence numbers of a socket, the
 * messages of a request's reply one datagram at a time, and the message of
 * a batch a reply belongs to.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#ifdef HAVE_NETLINK

#include "lib/log.h"

#include "zebra/debug.h"
#include "zebra/kernel_netlink.h"
#include "zebra/zebra_errors.h"
#include "zebra/zebra_ns.h"

uint32_t netlink_seq_take(struct nlsock *nl, unsigned int n)
{
	uint32_t seq = nl->seq;

	/* none of the n numbers may be 0, also on wrap-around */
	if (seq == 0 || seq - 1 > UINT32_MAX - n)
		seq = 1;
	nl->seq = seq + n;
	return seq;
}

void netlink_read_stamp(const struct netlink_read *rd, struct nlmsghdr *n, uint32_t pid)
{
	n->nlmsg_pid = pid;
	n->nlmsg_seq = rd->seq;
}

int netlink_reply_finish(struct netlink_reply *r, int ret)
{
	int err;

	if (r->rd) {
		err = netlink_read_result(r->rd);
		if (err && r->nl_err && !*r->nl_err)
			*r->nl_err = err;
		/*
		 * A request that did not get its whole reply failed: one that
		 * missed it or part of it, one the kernel interrupted or ended
		 * with an error. The caller tells an unsupported request from
		 * a failed one by nl_err (netlink_table_read()).
		 */
		if (err && ret >= 0)
			ret = -1;
	}
	return ret;
}

const struct netlink_batch_msg *netlink_batch_msg_of(const struct netlink_batch_msg *msgs,
						     size_t n, uint32_t seq, size_t *hint)
{
	size_t i, at = *hint < n ? *hint : 0;

	for (i = 0; i < n; i++, at = (at + 1) % n)
		if (msgs[at].seq == seq) {
			*hint = (at + 1) % n;
			return &msgs[at];
		}
	return NULL;
}

int netlink_reply_datagram(struct netlink_reply *r, struct nlmsghdr *buf, int len, uint32_t sender,
			   bool truncated, bool *done)
{
	struct nlmsghdr *h;
	int status = len;
	int error;

	*done = true;
	for (h = buf; status >= 0 && NLMSG_OK(h, (unsigned int)status); h = NLMSG_NEXT(h, status)) {
		int dump;

		/*
		 * Only the kernel's messages count, and of a request's reply
		 * only those with its sequence number: a reply that came late
		 * for an earlier request on the socket neither ends it nor adds
		 * to it.
		 */
		if (sender != 0) {
			zlog_debug("Ignoring message from pid %u", sender);
			continue;
		}
		if (r->rd && h->nlmsg_seq != r->rd->seq) {
			if (IS_ZEBRA_DEBUG_KERNEL)
				zlog_debug("%s: %s ignoring seq %u, the request is seq %u",
					   __func__, r->name, h->nlmsg_seq, r->rd->seq);
			continue;
		}

		dump = netlink_dump_status(h);

		/*
		 * A dump that missed entries, the DONE included: the caller
		 * learns it through nl_err, as of an error message. Some
		 * dumps end with an error the kernel always reports for them
		 * (an unsupported request), so that alone is not logged as an
		 * error.
		 */
		if (dump == -EINTR)
			flog_err(EC_ZEBRA_NETLINK_BAD_SEQUENCE,
				 "netlink recvmsg: The Dump request was interrupted");
		else if (dump && IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug("%s: %s dump failed: %s", __func__, r->name,
				   safe_strerror(-dump));
		if (dump && r->nl_err && !*r->nl_err)
			*r->nl_err = dump;
		if (r->rd)
			netlink_read_msg(r->rd, h);

		/* Finish of reading. */
		if (h->nlmsg_type == NLMSG_DONE)
			return netlink_reply_finish(r, r->ret);

		/* Error handling. */
		if (h->nlmsg_type == NLMSG_ERROR) {
			int nl_errno;
			int err = r->error(r->error_arg, h, r->startup, &nl_errno);

			if (err == 1) {
				if (!(h->nlmsg_flags & NLM_F_MULTI))
					return netlink_reply_finish(r, 0);
				continue;
			}
			/*
			 * Real error: expose the kernel-reported code to the
			 * caller if requested, then bail out. Note that
			 * *nl_err uses the kernel's own convention, a negative
			 * errno.
			 */
			if (r->nl_err && nl_errno)
				*r->nl_err = -nl_errno;
			return err;
		}

		/* OK we got netlink message. */
		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug("%s: %s type %s(%u), len=%d, seq=%u, pid=%u", __func__, r->name,
				   nl_msg_type_to_str_sock(h->nlmsg_type, r->proto), h->nlmsg_type,
				   h->nlmsg_len, h->nlmsg_seq, h->nlmsg_pid);

		error = (*r->filter)(h, r->startup, r->arg);
		if (error < 0) {
			zlog_debug("%s filter function error", r->name);
			r->ret = error;
		}

		/* the one message of a request that is not a dump */
		if (r->rd && r->rd->done)
			return netlink_reply_finish(r, r->ret);
	}

	/* After error care. */
	if (truncated) {
		flog_err(EC_ZEBRA_NETLINK_LENGTH_ERROR, "%s error: message truncated", r->name);
		if (r->rd)
			r->rd->truncated = true;
		*done = false;
		return 0;
	}
	if (status) {
		flog_err(EC_ZEBRA_NETLINK_LENGTH_ERROR, "%s error: data remnant size %d", r->name,
			 status);
		return -1;
	}
	*done = false;
	return 0;
}

#endif /* HAVE_NETLINK */
