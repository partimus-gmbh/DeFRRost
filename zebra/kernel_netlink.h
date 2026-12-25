// SPDX-License-Identifier: GPL-2.0-or-later
/* Declarations and definitions for kernel interaction over netlink
 * Copyright (C) 2016 Cumulus Networks, Inc.
 */

#ifndef _ZEBRA_KERNEL_NETLINK_H
#define _ZEBRA_KERNEL_NETLINK_H

#include <stddef.h>
#include <stdbool.h>
#include <stdint.h>
#include <sys/types.h>
#include <errno.h>
#include <string.h>
#include <linux/netlink.h>


#ifdef __cplusplus
extern "C" {
#endif

/*
 * What one message of a dump says about the whole dump: 0 if nothing,
 * else a negative errno. The kernel ends a dump with NLMSG_DONE carrying
 * the dump's error, and sets NLM_F_DUMP_INTR on its messages, the DONE
 * included, once the table changed under the dump.
 */
static inline int netlink_dump_status(const struct nlmsghdr *h)
{
	int err = 0;

	if (h->nlmsg_type == NLMSG_DONE && h->nlmsg_len >= NLMSG_LENGTH(sizeof(err)))
		memcpy(&err, NLMSG_DATA(h), sizeof(err));
	if (err > 0)
		err = -err;
	if (!err && (h->nlmsg_flags & NLM_F_DUMP_INTR))
		err = -EINTR;
	return err;
}

/* What a request gets back from the kernel. */
enum netlink_expect {
	/* a table dump: its entries, then NLMSG_DONE */
	NETLINK_EXPECT_TABLE,
	/* one message: the entry a GET asks for, the ACK NLM_F_ACK asks for, or an error */
	NETLINK_EXPECT_ONE,
	/* a command without NLM_F_ACK: an error if it failed, nothing if not */
	NETLINK_EXPECT_ERRORS,
};

/*
 * The read of the reply to one request: the messages that carry the
 * request's sequence number, as enum netlink_expect says. The read has the
 * whole reply once its last message came (a command without NLM_F_ACK:
 * none needed), no message reported an error and every datagram fit the
 * buffer. A read that ended before, e.g. on EAGAIN, missed the rest, and
 * failed.
 *
 * The sequence number is the read's from the start (netlink_read_next(),
 * netlink_read_reserved()), the request carries it and the reply is
 * matched against it: the socket's counter may move on meanwhile.
 */
struct netlink_read {
	uint32_t seq;		    /* stamped on the request, carried by its reply */
	enum netlink_expect expect; /* what the request gets back */
	bool done;		    /* the reply's last message came */
	bool answered;		    /* it came whole or as an error: the kernel's word */
	bool truncated;		    /* a datagram was cut */
	int status;		    /* the first error a message reported */
	int sock_err;		    /* the errno of its send or receive that failed */
	bool errors_told; /* set by who asks: it tells of errors, they are no error lines */
};

/* Account for a message of the read's reply. */
static inline void netlink_read_msg(struct netlink_read *rd, const struct nlmsghdr *h)
{
	int err = netlink_dump_status(h);

	if (err && !rd->status)
		rd->status = err;
	if (h->nlmsg_type == NLMSG_DONE ||
	    (rd->expect != NETLINK_EXPECT_TABLE && !(h->nlmsg_flags & NLM_F_MULTI)))
		rd->done = true;
	if (err || (rd->done && !rd->truncated) ||
	    (h->nlmsg_type == NLMSG_ERROR && h->nlmsg_len >= NLMSG_LENGTH(sizeof(struct nlmsgerr)) &&
	     ((const struct nlmsgerr *)NLMSG_DATA(h))->error))
		rd->answered = true;
}

/*
 * 0 for a read that has the whole reply, else a negative errno: the error
 * a message reported, the errno of the send or receive that failed,
 * -EMSGSIZE for a cut datagram, -EIO for a read that ended before the
 * reply's last message with no error to tell why. -EIO is the only errno
 * made up here: an error the kernel or the socket gave is passed on as it
 * is, so that whoever decides on it (dplane_read_errno_can_pass()) decides
 * on the real one.
 */
static inline int netlink_read_result(const struct netlink_read *rd)
{
	if (rd->status)
		return rd->status;
	if (rd->sock_err)
		return -rd->sock_err;
	if (rd->truncated)
		return -EMSGSIZE;
	if (!rd->done && rd->expect != NETLINK_EXPECT_ERRORS)
		return -EIO;
	return 0;
}

struct nlsock;
struct rtattr;
struct rtnexthop;
struct vty;
struct zebra_dplane_ctx;
struct zebra_dplane_info;
struct zebra_ns;

#define NL_RCV_PKT_BUF_SIZE     (34 * 1024)
#define NL_PKT_BUF_SIZE         8192

/* FPM Attributes */

/* FPM Attributes for the nexthop/nexthop-group messages.
 * We pick a starting value well beyond the current OS/netlink values.
 */
enum fpm_nha_attrs {
	/* Resolved-via nexthop group id; uint32 */
	NHA_FPM_RESOLVED_VIA = 30,
	/* Resolved-via prefix family (AF_INET or AF_INET6); uint8 */
	NHA_FPM_RESOLVED_PREFIX_FAM = 31,
	/* Resolved-via prefix; bytes */
	NHA_FPM_RESOLVED_PREFIX = 32,
	/* Resolved-via prefix-len; uint8 */
	NHA_FPM_RESOLVED_PREFIX_LEN = 33,

	NHA_FPM_MAX
};

extern void netlink_parse_rtattr_flags(struct rtattr **tb, int max,
				 struct rtattr *rta, int len,
				 unsigned short flags);

/* Parse attributes carried in a message. */
void netlink_parse_rtattr_msg(struct rtattr **tb, int max,
			      const struct nlmsghdr *msg);
struct ipaddr;

/*
 * The address in an attribute, of the family (AF_INET, AF_INET6), or of the one
 * that its length says for AF_UNSPEC. False, with ip cleared, if there is no
 * attribute or it has another length than such an address.
 */
extern bool netlink_attr_ipaddr(const struct rtattr *attr, int family, struct ipaddr *ip);
extern const char *nl_msg_type_to_str(uint16_t msg_type);
extern const char *nl_msg_type_to_str_sock(uint16_t msg_type, int proto);
extern const char *nl_rtproto_to_str(uint8_t rtproto);
extern const char *nl_family_to_str(uint8_t family);
extern const char *nl_rttype_to_str(uint8_t rttype);

typedef int (*netlink_parse_filter_t)(struct nlmsghdr *h, int startup, void *arg);

/*
 * Reserve n sequence numbers of nl, the first is returned: the one
 * allocator of every socket's numbers, requests and dplane contexts alike.
 * Never 0, the number of the kernel's own messages. netlink_seq_take()
 * (netlink_reply.c) is the counting, netlink_seq_reserve() also checks
 * that only the main pthread reserves on the socket the dplane contexts
 * get theirs from (struct nlsock ctx_seq).
 */
extern uint32_t netlink_seq_take(struct nlsock *nl, unsigned int n);
extern uint32_t netlink_seq_reserve(struct nlsock *nl, unsigned int n);
/* A read of nl's own, with the next number reserved on nl. */
extern struct netlink_read netlink_read_next(struct nlsock *nl, enum netlink_expect expect);
/*
 * The read of a dplane context: the number the main pthread reserved for
 * it on the context's socket (dplane_ctx_ns_init()).
 */
extern struct netlink_read netlink_read_reserved(const struct zebra_dplane_info *dp_info,
						 enum netlink_expect expect);
/* Stamp the request n of the read rd, sent from pid (netlink_reply.c). */
extern void netlink_read_stamp(const struct netlink_read *rd, struct nlmsghdr *n, uint32_t pid);
/*
 * Send the request req of the read rd on nl. -1 if it was not sent, the
 * errno of the send is then the read's (rd->sock_err).
 */
extern int netlink_request(struct nlsock *nl, void *req, struct netlink_read *rd);
/*
 * Read the reply to the request of rd, the whole reply and its messages
 * only: each goes to filter. A read that did not get its whole reply
 * fails (-1), also one the kernel interrupted or ended with an error, and
 * one whose receive failed. *nl_err is netlink_read_result() of it unless
 * set already.
 */
extern int netlink_parse_read(netlink_parse_filter_t filter, struct nlsock *nl,
			      const struct zebra_dplane_info *dp_info, struct netlink_read *rd,
			      bool startup, void *arg, int *nl_err);
/*
 * The reply to a request for one entry, which went out with the result
 * sent (netlink_request(), or the function that built the request). 0:
 * the reply was read whole and its entry went to filter. Else the read's
 * one error, a negative errno, whichever way it came: the kernel's answer,
 * the errno of the send or receive that failed, -EINVAL for a request
 * that could not be built, or netlink_read_result().
 */
extern int netlink_read_entry(netlink_parse_filter_t filter, struct nlsock *nl,
			      const struct zebra_dplane_info *dp_info, struct netlink_read *rd,
			      int sent);

/* How often a table is read before the read fails. */
#define NETLINK_TABLE_TRIES 10

struct netlink_table;

/* Send the request for t stamped for rd. */
typedef int (*netlink_table_request_t)(const struct netlink_table *t, struct netlink_read *rd);

/* A table of the kernel to read: what to ask for, and what takes its entries. */
struct netlink_table {
	const char *what; /* for the log */
	struct nlsock *nl;
	const struct zebra_dplane_info *dp_info;
	/* the first of NETLINK_TABLE_TRIES reserved numbers, one for each try */
	uint32_t seq;
	netlink_table_request_t request;
	int family;
	int type;
	uint32_t arg; /* the request's own: a filter mask, an ifindex */
	netlink_parse_filter_t filter;
	void *filter_arg;
	bool startup;
	/*
	 * Read once, with the one number seq: the owner decides on a read that
	 * failed, and tells of it
	 */
	bool once;
	/* set if not NULL: whether the last read's result is the kernel's (netlink_read) */
	bool *answered;
};

/*
 * Read the whole of a kernel table. Its entries go to the filter only
 * once the kernel ended the dump, each once and in the kernel's order: a
 * read that missed part of the table (the kernel interrupted the dump, a
 * datagram was cut, the reply never ended, the request or a datagram was
 * lost) is dropped whole and the table is read again, NETLINK_TABLE_TRIES
 * times at most, or not at all (once). A filter that fails on an entry does
 * not fail the read.
 *
 * 0: the table was read. A negative errno: no entry went to the filter.
 * It is the error of the last read, the kernel's or the socket's own
 * errno: one that cannot pass (dplane_read_errno_can_pass(): the kernel
 * does not have the table, the socket refuses the request) ended the
 * reads at once, one that can pass ended them after the last try.
 */
extern int netlink_table_read(const struct netlink_table *t);

/*
 * The same read in turns (zebra/netlink_walk.h), for a caller with other work
 * between two of them: each asks the kernel, or takes one datagram, or hands on
 * some entries, and none waits for the kernel. The turn that ends the read is
 * true, with the result of netlink_table_read() in *err. The socket is the
 * read's alone until then. Between two turns the caller takes what the kernel
 * tells and says which rows left (netlink_table_walk_row_went()), and what it
 * took since the read began is newer than the rows.
 */
struct netlink_table_walk;
extern struct netlink_table_walk *netlink_table_walk_begin(const struct netlink_table *t);
extern bool netlink_table_walk_turn(struct netlink_table_walk *w, bool room, int *err);
/* The next turn hands on rows, and without room it does nothing */
extern bool netlink_table_walk_waits(const struct netlink_table_walk *w, bool room);
/* A row left the table */
extern void netlink_table_walk_row_went(struct netlink_table_walk *w);
/* zebra does not write to the table now: netlink_walk_still() */
extern bool netlink_table_walk_still(const struct netlink_table_walk *w);
extern void netlink_table_walk_end(struct netlink_table_walk **w);

/*
 * Read a table zebra builds its state from at startup, on zns: t without
 * dp_info, seq and startup. Returns only with an answer zebra can start
 * with: true, the table was read, or false, the kernel answered with one
 * of the errnos of absent (0-terminated, NULL: none), which is how this
 * kernel says that it has no such table. Zebra stops on anything else, it
 * does not start with a table it could not read.
 */
extern bool netlink_startup_table(struct zebra_ns *zns, const struct netlink_table *t,
				  const int *absent);

/*
 * A table zebra builds its state from at startup could not be read, err
 * is netlink_table_read()'s: zebra stops. For the startup reads that do
 * not go through netlink_startup_table(), those of the dplane pthread.
 */
extern void netlink_startup_stop(const char *what, int err) __attribute__((noreturn));

/*
 * The most datagrams of the kernel's events that kernel_dplane_read() takes
 * in one call, so that a sender that never stops does not hold the dplane
 * pthread. It is well above what the writes of one dplane_thread_loop()
 * usually bring back, up to three events for each of 100 contexts.
 *
 * kernel_dplane_read() reads until none waits (0) or until this bound (1:
 * more may wait). A lost event ends zebra in it. kernel_dplane_read_waiting()
 * goes on until it has read what waited when it was called.
 */
#define NETLINK_EVENTS_MAX 1000

/*
 * A reply being read, one datagram at a time (zebra/netlink_reply.c):
 * netlink_reply_datagram() for each, netlink_reply_finish() once the
 * socket has no more.
 */
struct netlink_reply {
	const char *name; /* the socket's, for the logs */
	int proto;
	netlink_parse_filter_t filter; /* each message of the reply */
	void *arg;
	bool startup;
	/* an NLMSG_ERROR, as netlink_parse_error() */
	int (*error)(void *error_arg, struct nlmsghdr *h, bool startup, int *nl_errno);
	void *error_arg;
	int *nl_err;
	struct netlink_read *rd; /* the reply to a request, NULL: any (events) */
	int ret;		 /* the filter's last error */
};

/*
 * Process the len bytes of a datagram from sender (0: the kernel),
 * truncated when it did not fit. *done: the reply is over, the result is
 * the return value. Else the next datagram follows.
 */
extern int netlink_reply_datagram(struct netlink_reply *r, struct nlmsghdr *buf, int len,
				  uint32_t sender, bool truncated, bool *done);
/*
 * The reply ended with ret: a read that missed some of it fails, and its
 * netlink_read_result() goes to nl_err.
 */
extern int netlink_reply_finish(struct netlink_reply *r, int ret);

/*
 * A message of a batch, recorded when it is encoded, before it can be sent
 * (netlink_batch_add_msg()): its sequence number, the context it is for,
 * whether an error the kernel reports for it fails that context (a
 * best-effort message's does not), and where it is in the batch's buffer:
 * the kernel's error echoes only the header of the request (NETLINK_CAP_ACK).
 */
struct netlink_batch_msg {
	uint32_t seq;
	void *owner;
	bool counts;
	size_t offset;
};

/*
 * The message of msgs[0..n) a reply with sequence number seq answers,
 * NULL if none: the reply is not the batch's and changes no context.
 * *hint is where the search starts and moves past the message found, the
 * kernel answers in the order of the messages.
 */
extern const struct netlink_batch_msg *netlink_batch_msg_of(const struct netlink_batch_msg *msgs,
							    size_t n, uint32_t seq, size_t *hint);
/*
 * Send n requests in one call that do not depend on each other's answers, the
 * messages msgs of buf, and read what the kernel says to them. The kernel works
 * on them in their order. One without NLM_F_ACK that it takes has no answer,
 * so the last one has to have one: a GET, or a command with NLM_F_ACK.
 * said() gets each answer with the owner of its message and the errno of an
 * error (a positive value, else 0), and says whether it is one to that request.
 * It tells of errors, none is an error line.
 * 0 once the last request has an answer that is one, and every other one that
 * said() did not hear of was taken. Else a negative errno: the answers that are
 * missing are lost.
 */
extern int netlink_talk_together(struct nlsock *nl, void *buf, size_t len,
				 const struct netlink_batch_msg *msgs, size_t n,
				 bool (*said)(void *owner, struct nlmsghdr *h, int err));
extern int netlink_talk_filter(struct nlmsghdr *h, int startup, void *arg);
/*
 * Send n and read its reply, as expect says (NETLINK_EXPECT_ONE: a GET's
 * answer or the ACK n asks for, NETLINK_EXPECT_ERRORS: a command without
 * NLM_F_ACK). A missing reply fails it as netlink_parse_read() says.
 */
extern int netlink_talk(netlink_parse_filter_t filter, struct nlmsghdr *n,
			enum netlink_expect expect, struct nlsock *nl, struct zebra_ns *zns,
			bool startup, void *arg, int *nl_err);
extern int ge_netlink_talk(netlink_parse_filter_t filter, struct nlmsghdr *n,
			   enum netlink_expect expect, struct zebra_ns *zns, bool startup,
			   void *arg, int *nl_err);

enum netlink_msg_status {
	FRR_NETLINK_SUCCESS,
	FRR_NETLINK_ERROR,
	FRR_NETLINK_QUEUED,
};

struct nl_batch;

/*
 * netlink_batch_add_msg - add message to the netlink batch using dplane
 * context object.
 *
 * @ctx:         Dataplane context
 * @msg_encoder: A function that encodes dplane context object into
 *               netlink message. Should take dplane context object,
 *               pointer to a buffer and buffer's length as parameters
 *               and should return -1 on error, 0 on buffer overflow or
 *               size of the encoded message.
 * @ignore_res:  Whether the result of this message should be ignored.
 *               This should be used in some 'update' cases where we
 *               need to send two messages for one context object.
 *
 * Return:		Status of the message.
 */
extern enum netlink_msg_status netlink_batch_add_msg(
	struct nl_batch *bth, struct zebra_dplane_ctx *ctx,
	ssize_t (*msg_encoder)(struct zebra_dplane_ctx *, void *, size_t),
	bool ignore_res);

/*
 * Configure size of the batch buffer and sending threshold. If 'unset', reset
 * to default value.
 */
extern void netlink_set_batch_buffer_size(uint32_t size, uint32_t threshold,
					  bool set);
/* The size of the batch buffer and the sending threshold in use. */
extern void netlink_get_batch_buffer_size(uint32_t *size, uint32_t *threshold);

extern struct nlsock *kernel_netlink_nlsock_lookup(int sock);
/* Make nls found by its socket (kernel_init(), tests/zebra/test_netlink_dplane). */
extern void kernel_netlink_nlsock_insert(struct nlsock *nls);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_KERNEL_NETLINK_H */
