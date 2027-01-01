// SPDX-License-Identifier: GPL-2.0-or-later
/* Virtual terminal interface shell.
 * Copyright (C) 2000 Kunihiro Ishiguro
 */

#include <zebra.h>

#include <pwd.h>
#include <grp.h>

#include <sys/un.h>
#include <poll.h>
#include <setjmp.h>
#include <sys/wait.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <fcntl.h>

/* readline carries some ancient definitions around */
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wstrict-prototypes"
#include <readline/readline.h>
#include <readline/history.h>
#pragma GCC diagnostic pop

#include <dirent.h>
#include <stdio.h>
#include <string.h>

#include "linklist.h"
#include "command.h"
#include "memory.h"
#include "network.h"
#include "filter.h"
#include "vtysh/vtysh.h"
#include "lib/vtysh_daemons.h"
#include "log.h"
#include "vrf.h"
#include "libfrr.h"
#include "command_graph.h"
#include "frrstr.h"
#include "json.h"
#include "ferr.h"
#include "sockopt.h"
#include "base64.h"
#include "model_driven.h"
#include "policy_file.h"
#include "policy_object.h"
#include "vtysh/vtysh_mdcli.h"
#include "vtysh/vtysh_deliver.h"
#include "vtysh/vtysh_load.h"
#include "config_load.h"

DEFINE_MTYPE_STATIC(MVTYSH, VTYSH_CMD, "Vtysh cmd copy");

/* Struct VTY. */
struct vty *gvty;

/* VTY shell pager name. */
char *vtysh_pager_name = NULL;

/* VTY should add timestamp */
bool vtysh_add_timestamp;

static bool stderr_tty;
static bool stderr_stdout_same;

/* Some utility functions for working on vtysh-specific vty tasks */

static FILE *vty_open_pager(struct vty *vty)
{
	if (vty->is_paged)
		return vty->of;

	if (!vtysh_pager_name)
		return NULL;

	vty->of_saved = vty->of;
	vty->of = popen(vtysh_pager_name, "w");
	if (vty->of == NULL) {
		vty->of = vty->of_saved;
		perror("popen");
		exit(1);
	}

	vty->is_paged = true;

	return vty->of;
}

static int vty_close_pager(struct vty *vty)
{
	if (!vty->is_paged)
		return 0;

	fflush(vty->of);
	if (pclose(vty->of) == -1) {
		perror("pclose");
		exit(1);
	}

	vty->of = vty->of_saved;
	vty->is_paged = false;

	return 0;
}

static void vtysh_pager_envdef(bool fallback)
{
	char *pager_defined;

	pager_defined = getenv("VTYSH_PAGER");

	if (pager_defined)
		vtysh_pager_name = strdup(pager_defined);
	else if (fallback)
		vtysh_pager_name = strdup(VTYSH_PAGER);
}

/* --- */

struct vtysh_client vtysh_client[] = {
	{.name = "mgmtd", .flag = VTYSH_MGMTD},
	{.name = "zebra", .flag = VTYSH_ZEBRA},
	{.name = "ospfd", .flag = VTYSH_OSPFD},
	{.name = "ospf6d", .flag = VTYSH_OSPF6D},
	{.name = "ldpd", .flag = VTYSH_LDPD},
	{.name = "bgpd", .flag = VTYSH_BGPD},
	{.name = "isisd", .flag = VTYSH_ISISD},
	{.name = "pimd", .flag = VTYSH_PIMD},
	{.name = "sharpd", .flag = VTYSH_SHARPD},
	{.name = "fabricd", .flag = VTYSH_FABRICD},
	{.name = "pbrd", .flag = VTYSH_PBRD},
	{.name = "staticd", .flag = VTYSH_STATICD},
	{.name = "bfdd", .flag = VTYSH_BFDD},
	{.name = "vrrpd", .flag = VTYSH_VRRPD},
	{.name = "pathd", .flag = VTYSH_PATHD},
	{.name = "pim6d", .flag = VTYSH_PIM6D},
	{.name = "watchfrr", .flag = VTYSH_WATCHFRR},
};

const unsigned int vtysh_client_count = array_size(vtysh_client);

/* Searches for client by name, returns index */
static int vtysh_client_lookup(const char *name)
{
	int idx = -1;

	for (unsigned int i = 0; i < array_size(vtysh_client); i++) {
		if (strmatch(vtysh_client[i].name, name)) {
			idx = i;
			break;
		}
	}

	return idx;
}

enum vtysh_write_integrated vtysh_write_integrated =
	WRITE_INTEGRATED_UNSPECIFIED;

static int vtysh_reconnect(struct vtysh_client *vclient);

unsigned int vtysh_deliver_excluded;
unsigned int vtysh_deliver_unreachable;

/*
 * The load this vtysh runs (vtysh_load_begin() to vtysh_load_finish()) and
 * the configuration it is in (configure to end) fix their recipients: the
 * connections open when the load began (vtysh_client.load_gen) and those
 * that took configure (vtysh_client.cfg_gen). A recipient lost stops both
 * (vtysh_stop()).
 */
static bool vtysh_load_open;
static bool vtysh_cfg_open;
/* the running load was stopped: nothing more of it is sent */
static bool vtysh_load_halted;
/* counted at each stop: a command during which it moved was stopped */
static unsigned int vtysh_stops;
/* the daemons the file reader named as not running in this configuration */
static unsigned int vtysh_cfg_named;
/* counted at each connect: a connection's identity */
static unsigned int vtysh_conn_gen;

/* vtysh_client_run(): written, the answer did not come; the connection is closed */
#define VTYSH_LOST (-1)
/* nothing of the line was written; the connection is closed */
#define VTYSH_NOT_SENT (-2)
/* only a part of the line was written; the connection is closed */
#define VTYSH_PART (-3)

static void vclient_close(struct vtysh_client *vclient)
{
	if (vclient->fd >= 0) {
		if (gvty->of)
			vty_out(gvty,
				"Warning: closing connection to %s because of an I/O error!\n",
				vclient->name);
		close(vclient->fd);
		/* indicate as candidate for reconnect */
		vclient->fd = VTYSH_WAS_ACTIVE;
	}
}

static ssize_t vtysh_client_receive(struct vtysh_client *vclient, char *buf,
				    size_t bufsz, int *pass_fd)
{
	struct iovec iov[1] = {
		{
			.iov_base = buf,
			.iov_len = bufsz,
		},
	};
	union {
		uint8_t buf[CMSG_SPACE(sizeof(int))];
		struct cmsghdr align;
	} u;
	struct msghdr mh = {
		.msg_iov = iov,
		.msg_iovlen = array_size(iov),
		.msg_control = u.buf,
		.msg_controllen = sizeof(u.buf),
	};
	struct cmsghdr *cmh = CMSG_FIRSTHDR(&mh);
	ssize_t ret;

	cmh->cmsg_level = SOL_SOCKET;
	cmh->cmsg_type = SCM_RIGHTS;
	cmh->cmsg_len = CMSG_LEN(sizeof(int));
	memset(CMSG_DATA(cmh), -1, sizeof(int));

	do {
		ret = recvmsg(vclient->fd, &mh, 0);
		if (ret >= 0 || (errno != EINTR && errno != EAGAIN))
			break;
	} while (true);

	if (cmh->cmsg_len == CMSG_LEN(sizeof(int))) {
		int fd;

		memcpy(&fd, CMSG_DATA(cmh), sizeof(int));
		if (fd != -1) {
			if (pass_fd)
				*pass_fd = fd;
			else
				close(fd);
		}
	}
	return ret;
}

/*
 * Send a CLI command to a client and read the response.
 *
 * Output will be printed to vty->of. If you want to suppress output, set that
 * to NULL.
 *
 * vclient
 *    the client to send the command to
 *
 * line
 *    the command to send
 *
 * callback
 *    if non-null, this will be called with each line of output received from
 *    the client passed in the second parameter
 *
 * cbarg
 *    optional first argument to pass to callback
 *
 * Returns:
 *    a status code; VTYSH_NOT_SENT when nothing of the line was written,
 *    VTYSH_PART when only a part was, VTYSH_LOST when the answer did not
 *    come: the connection is closed then. Only vtysh_send() calls it.
 */
static int vtysh_client_run(struct vtysh_client *vclient, const char *line,
			    void (*callback)(void *, const char *), void *cbarg,
			    int *pass_fd)
{
	int ret;
	char stackbuf[4096];
	char *buf = stackbuf;
	size_t bufsz = sizeof(stackbuf);
	char *bufvalid, *end = NULL;
	char terminator[3] = {0, 0, 0};

	vclient->sent = false;

	if (vclient->fd < 0)
		return VTYSH_NOT_SENT;

	ret = write(vclient->fd, line, strlen(line) + 1);
	if (ret <= 0) {
		vclient_close(vclient);
		return VTYSH_NOT_SENT;
	}
	vclient->sent = true;
	if ((size_t)ret < strlen(line) + 1) {
		vclient_close(vclient);
		return VTYSH_PART;
	}

	bufvalid = buf;
	do {
		ssize_t nread;

		nread = vtysh_client_receive(
			vclient, bufvalid, buf + bufsz - bufvalid - 1, pass_fd);

		if (nread <= 0) {
			if (gvty->of)
				vty_out(gvty,
					"vtysh: error reading from %s: %s (%d)",
					vclient->name, safe_strerror(errno),
					errno);
			goto out_err;
		}

		bufvalid += nread;

		/* Null terminate so we may pass this to *printf later. */
		bufvalid[0] = '\0';

		/*
		 * We expect string output from daemons, so instead of looking
		 * for the full 3 null bytes of the terminator, we check for
		 * just one instead and assume it is the first byte of the
		 * terminator. The presence of the full terminator is checked
		 * later.
		 */
		if (bufvalid - buf >= 4)
			end = memmem(bufvalid - 4, 4, "\0", 1);

		/*
		 * calculate # bytes we have, up to & not including the
		 * terminator if present
		 */
		size_t textlen = (end ? end : bufvalid) - buf;
		bool b = false;

		/* feed line processing callback if present */
		while (callback && bufvalid > buf && (end > buf || !end)) {
			textlen = (end ? end : bufvalid) - buf;
			char *eol = memchr(buf, '\n', textlen);
			if (eol)
				/* line break */
				*eol++ = '\0';
			else if (end == buf)
				/*
				 * no line break, end of input, no text left
				 * before end; nothing to write
				 */
				b = true;
			else if (end)
				/* no nl, end of input, but some text left */
				eol = end;
			else if (bufvalid == buf + bufsz - 1) {
				/*
				 * no nl, no end of input, no buffer space;
				 * realloc
				 */
				char *new;

				bufsz *= 2;
				if (buf == stackbuf) {
					new = XMALLOC(MTYPE_TMP, bufsz);
					memcpy(new, stackbuf, sizeof(stackbuf));
				} else
					new = XREALLOC(MTYPE_TMP, buf, bufsz);

				bufvalid = bufvalid - buf + new;
				buf = new;
				/* if end != NULL, we won't be reading more
				 * data... */
				assert(end == NULL);
				b = true;
			} else
				b = true;

			if (b)
				break;

			/* eol is at line end now, either \n => \0 or \0\0\0 */
			assert(eol && eol <= bufvalid);

			if (gvty->of)
				vty_out(gvty, "%s\n", buf);

			callback(cbarg, buf);

			/* shift back data and adjust bufvalid */
			memmove(buf, eol, bufvalid - eol);
			bufvalid -= eol - buf;
			if (end)
				end -= eol - buf;
		}

		/* else if no callback, dump raw */
		if (!callback) {
			if (gvty->of)
				vty_out(gvty, "%s", buf);
			memmove(buf, buf + textlen, bufvalid - buf - textlen);
			bufvalid -= textlen;
			if (end)
				end -= textlen;

			/*
			 * ----------------------------------------------------
			 * At this point `buf` should be in one of two states:
			 * - Empty (i.e. buf == bufvalid)
			 * - Contains up to 4 bytes of the terminator
			 * ----------------------------------------------------
			 */
			assert(((buf == bufvalid)
				|| (bufvalid - buf <= 4 && buf[0] == 0x00)));
		}

		/* if we have the terminator, break */
		if (end && bufvalid - buf == 4) {
			assert(!memcmp(buf, terminator, 3));
			ret = buf[3];
			break;
		}

	} while (true);
	goto out;

out_err:
	vclient_close(vclient);
	ret = VTYSH_LOST;
out:
	if (buf != stackbuf)
		XFREE(MTYPE_TMP, buf);
	return ret;
}

/* What vtysh asks of a send, beside the line. */
struct vtysh_send_req {
	enum vtysh_deliver_executor executor;
	enum vtysh_send_kind kind;
	bool apart; /* a connection of its own, in no load and no configuration */
	void (*callback)(void *arg, const char *line);
	void *cbarg;
	int *pass_fd;
};

/* The connection vc as the load and the configuration know it */
static void vtysh_send_view(const struct vtysh_client *vc, const struct vtysh_send_req *req,
			    struct vtysh_scope *scope, struct vtysh_conn *c)
{
	unsigned int left_out = vtysh_deliver_excluded;

	scope->load = vtysh_load_open && !req->apart;
	scope->config = vtysh_cfg_open && !req->apart;
	/* the file reader leaves out what this vtysh cannot reach as well */
	if (req->executor == VTYSH_DELIVER_FILE)
		left_out |= vtysh_deliver_unreachable;
	memset(c, 0, sizeof(*c));
	c->excluded = vc->flag & left_out;
	if (vc->flag & vtysh_deliver_unreachable)
		return;
	c->load_member = vc->load_gen != 0;
	c->cfg_member = vc->cfg_gen != 0;
	c->open = vc->fd >= 0;
	c->remade = c->open && ((vc->load_gen && vc->load_gen != vc->gen) ||
				(vc->cfg_gen && vc->cfg_gen != vc->gen));
	c->armed = vc->armed;
	c->can_reconnect = vc->fd == VTYSH_WAS_ACTIVE;
	c->held = vc->held;
}

static enum vtysh_send_result vtysh_send_result(int rc)
{
	switch (rc) {
	case VTYSH_NOT_SENT:
		return VTYSH_SENT_NOTHING;
	case VTYSH_PART:
		return VTYSH_SENT_PART;
	case VTYSH_LOST:
		return VTYSH_SENT_ANSWER_LOST;
	case CMD_SUCCESS:
		return VTYSH_SENT_TAKEN;
	case CMD_WARNING:
		return VTYSH_SENT_WARNING;
	case CMD_NOT_MY_INSTANCE:
		return VTYSH_SENT_OTHER_INSTANCE;
	default:
		return VTYSH_SENT_REFUSED;
	}
}

/*
 * The one place vtysh writes to a daemon: line to the connection vc, as
 * req says (vtysh_send_plan()): nothing to a daemon this vtysh leaves out,
 * in a load or a configuration nothing to a connection that is not its
 * recipient, outside them a lost connection made again quietly and a line
 * written once more only when nothing of it was written. *status: the
 * daemon's answer, or VTYSH_NOT_SENT, VTYSH_PART, VTYSH_LOST.
 */
static enum vtysh_send_outcome vtysh_send(struct vtysh_client *vc, const char *line,
					  const struct vtysh_send_req *req,
					  struct vtysh_send_plan *plan, int *status)
{
	struct vtysh_scope scope;
	struct vtysh_conn c;
	struct vtysh_send_done done;
	bool retried = false;
	int rc;

	*status = CMD_SUCCESS;
	vtysh_send_view(vc, req, &scope, &c);
	vtysh_send_plan(&scope, &c, req->kind, plan);
	if (plan->action != VTYSH_SEND_WRITE)
		return plan->action == VTYSH_SEND_STOP ? VTYSH_SENT_ENDS : VTYSH_SENT_TOOK;

	for (;;) {
		bool connected = true;

		if (plan->connect || retried)
			connected = vtysh_reconnect(vc) == 0;
		rc = connected
			     ? vtysh_client_run(vc, line, req->callback, req->cbarg, req->pass_fd)
			     : VTYSH_NOT_SENT;
		vtysh_send_done(&scope, &c, req->kind, plan, retried || !connected,
				vtysh_send_result(rc), &done);
		if (!req->apart) {
			if (done.cfg_member && !vc->cfg_gen)
				vc->cfg_gen = vc->gen;
			if (!done.cfg_member)
				vc->cfg_gen = 0;
			vc->armed = done.armed;
		}
		if (!done.retry)
			break;
		retried = true;
	}
	*status = rc;
	return done.outcome;
}

/* A send of a line to the daemons of a mask, and its outcome. */
struct vtysh_line {
	struct vtysh_send_req req;
	const char *line;
	bool leaves; /* it leaves vtysh's node (vtysh_line_leaves()) */
	unsigned int mask;
	int lineno;
	struct vtysh_line_out out;
	int status;	  /* the line's status */
	const char *lost; /* the daemon whose loss stops the load and the configuration */
};

static void vtysh_stop(const char *daemon, int lineno, const char *line, bool lost);

/* The flags of the daemons vtysh talks to. */
static unsigned int vtysh_client_flags(void)
{
	unsigned int flags = 0;

	for (unsigned int i = 0; i < vtysh_client_count; i++)
		flags |= vtysh_client[i].flag;
	return flags;
}

/* The names of the daemons of mask, "a, b or c", in buf */
static const char *vtysh_daemon_names(unsigned int mask, char *buf, size_t size)
{
	const char *last = NULL;

	buf[0] = '\0';
	for (unsigned int i = 0; i < array_size(vtysh_client); i++) {
		if (!(mask & vtysh_client[i].flag))
			continue;
		if (last) {
			if (buf[0])
				strlcat(buf, ", ", size);
			strlcat(buf, last, size);
		}
		last = vtysh_client[i].name;
	}
	if (last) {
		if (buf[0])
			strlcat(buf, " or ", size);
		strlcat(buf, last, size);
	}
	return buf;
}

/*
 * -c: why a command did not run goes to standard error as well, for a
 * script that reads it apart from the output. Not where both are one file,
 * it would be there twice.
 */
static bool vtysh_errors_apart;

void vtysh_errors_apart_begin(void)
{
	vtysh_errors_apart = !stderr_stdout_same;
}

static void vtysh_error(const char *fmt, ...) PRINTFRR(1, 2);
static void vtysh_error(const char *fmt, ...)
{
	va_list ap;
	char *text;

	if (!vtysh_errors_apart)
		return;
	va_start(ap, fmt);
	text = vasprintfrr(MTYPE_TMP, fmt, ap);
	va_end(ap);
	fputs(text, stderr);
	XFREE(MTYPE_TMP, text);
}

/* line as it was typed, *len its length: without the do of do_prepend() */
static const char *vtysh_line_typed(const char *line, int *len)
{
	if (!strncmp(line, "do ", 3))
		line += 3;
	*len = strlen(line);
	while (*len && line[*len - 1] == ' ')
		(*len)--;
	return line;
}

/* daemon could not parse line: its own words need not name the two */
static void vtysh_error_daemon(const char *daemon, int status, const char *line)
{
	const char *why;
	int len;

	switch (status) {
	case CMD_ERR_NO_MATCH:
		why = "does not know the command";
		break;
	case CMD_ERR_AMBIGUOUS:
		why = "finds the command ambiguous";
		break;
	case CMD_ERR_INCOMPLETE:
		why = "finds the command incomplete";
		break;
	default:
		return;
	}
	line = vtysh_line_typed(line, &len);
	vtysh_error("%% %s %s: %.*s\n", daemon, why, len, line);
}

/*
 * None of the daemons of mask has a connection, so nobody gets line: they do
 * not run, or -d leaves them out.
 */
static void vtysh_say_no_daemon(unsigned int mask, const char *line, const char *where)
{
	unsigned int reached = mask & ~vtysh_deliver_unreachable;
	char names[256], own[32];
	int len;

	line = vtysh_line_typed(line, &len);
	if (!reached)
		fprintf(stderr, "%s%% %s does not know the command, it is one of %s: %.*s\n", where,
			vtysh_daemon_names(vtysh_client_flags() & ~vtysh_deliver_unreachable, own,
					   sizeof(own)),
			vtysh_daemon_names(mask, names, sizeof(names)), len, line);
	else if (reached & (reached - 1))
		fprintf(stderr, "%snone of %s is running\n", where,
			vtysh_daemon_names(reached, names, sizeof(names)));
	else
		fprintf(stderr, "%s%s is not running\n", where,
			vtysh_daemon_names(reached, names, sizeof(names)));
}

/*
 * Send l->line to every connection of the daemons of l->mask, in the order
 * of vtysh_client[], as long as the outcomes let it go on
 * (vtysh_send_next()), and decide the line (vtysh_line_decide()). A
 * recipient lost stops the load and the configuration, a configure not
 * taken by all is taken back.
 */
static void vtysh_deliver(struct vtysh_line *l)
{
	struct vtysh_line_in in = {
		.executor = l->req.executor,
		.kind = l->req.kind,
		.leaves = l->leaves,
		.mask = l->mask,
	};
	char where[32] = "";
	int refusal = CMD_SUCCESS;
	bool go = true;

	l->lost = NULL;
	if (l->lineno)
		snprintfrr(where, sizeof(where), "line %d: ", l->lineno);
	for (unsigned int i = 0; i < vtysh_client_count && go; i++) {
		if (!(l->mask & vtysh_client[i].flag))
			continue;
		for (struct vtysh_client *vc = &vtysh_client[i]; vc && go; vc = vc->next) {
			struct vtysh_send_plan plan;
			enum vtysh_send_outcome o;
			int rc;

			o = vtysh_send(vc, l->line, &l->req, &plan, &rc);
			vtysh_line_add(&in, vc->flag, &plan, o, vtysh_send_result(rc));
			if (o == VTYSH_SENT_ENDS && !l->lost)
				l->lost = vc->name;
			if (plan.action != VTYSH_SEND_WRITE && plan.action != VTYSH_SEND_STOP)
				continue;
			if (o == VTYSH_SENT_DID_NOT_TAKE && refusal == CMD_SUCCESS &&
			    rc != CMD_WARNING) {
				refusal = rc;
				if (l->lineno)
					fprintf(stderr,
						"%sFailure to communicate[%d] to %s, line: %s\n",
						where, rc, vc->name, l->line);
				else
					vtysh_error_daemon(vc->name, rc, l->line);
			}
			if (o == VTYSH_SENT_BROKE)
				fprintf(stderr, "%s%% The answer of %s broke off, line: %s\n",
					where, vc->name, l->line);
			go = plan.action == VTYSH_SEND_WRITE &&
			     vtysh_send_next(l->req.executor, l->req.kind, o,
					     vtysh_send_result(rc));
		}
	}
	vtysh_line_decide(&in, &l->out);

	for (unsigned int i = 0; i < vtysh_client_count; i++) {
		unsigned int bit = vtysh_client[i].flag;

		if ((l->out.absent & bit) && l->req.executor == VTYSH_DELIVER_FILE &&
		    l->req.kind == VTYSH_SEND_LINE && !(vtysh_cfg_named & bit)) {
			fprintf(stderr,
				"%s%% %s is not running, the configuration is not sent to it\n",
				where, vtysh_client[i].name);
			vtysh_cfg_named |= bit;
		}
		if ((l->out.no_instance & bit) && gvty->of)
			vty_out(gvty,
				"%% [%s]: command ignored as it targets an instance that is not running\n",
				vtysh_client[i].name);
	}
	if (l->out.verdict == VTYSH_LINE_NO_DAEMON)
		vtysh_say_no_daemon(l->mask & ~vtysh_deliver_excluded, l->line, where);

	switch (l->out.verdict) {
	case VTYSH_LINE_OK:
		l->status = CMD_SUCCESS;
		break;
	case VTYSH_LINE_WARNING:
		l->status = CMD_WARNING;
		break;
	case VTYSH_LINE_REFUSED:
		l->status = refusal;
		break;
	case VTYSH_LINE_NO_DAEMON:
		l->status = CMD_ERR_NO_DAEMON;
		break;
	case VTYSH_LINE_NO_INSTANCE:
	case VTYSH_LINE_BROKE:
	case VTYSH_LINE_ENDS:
	case VTYSH_LINE_VERDICT_COUNT:
		l->status = CMD_WARNING_CONFIG_FAILED;
		break;
	}
	if (l->out.verdict == VTYSH_LINE_ENDS)
		vtysh_stop(l->lost, l->lineno, l->line, true);
	else if (l->out.undo)
		vtysh_stop(NULL, l->lineno, l->line, false);
}

/* Close vc quietly: its vty in the daemon leaves the load and the configuration */
static void vtysh_abandon(struct vtysh_client *vc)
{
	if (vc->fd < 0)
		return;
	close(vc->fd);
	vc->fd = VTYSH_WAS_ACTIVE;
}

/*
 * The stop (vtysh_stop_conn()). lost: a recipient was lost (daemon names
 * it, NULL for a load that did not end normally): the load and the
 * configuration end, every connection the load armed is closed. Else a
 * configure not taken by all is taken back and the load goes on. The
 * recipients of the configuration get end, and are closed when they do
 * not take it.
 */
static void vtysh_stop(const char *daemon, int lineno, const char *line, bool lost)
{
	struct vtysh_send_req req = {
		.executor = VTYSH_DELIVER_COMMAND,
		.kind = VTYSH_SEND_END,
	};

	if (daemon) {
		if (lineno)
			fprintf(stderr, "line %d: ", lineno);
		fprintf(stderr, "%% %s went away, the configuration ends at: %s\n", daemon, line);
	}
	if (lost) {
		vtysh_stops++;
		if (vtysh_load_open)
			vtysh_load_halted = true;
	}
	/* those that took configure are its recipients until they got end */
	vtysh_cfg_open = true;
	for (unsigned int i = 0; i < vtysh_client_count; i++)
		for (struct vtysh_client *vc = &vtysh_client[i]; vc; vc = vc->next) {
			struct vtysh_scope scope;
			struct vtysh_conn c;
			enum vtysh_stop_action a;

			vtysh_send_view(vc, &req, &scope, &c);
			a = vtysh_stop_conn(&c, lost);
			if (a == VTYSH_STOP_END) {
				struct vtysh_send_plan plan;
				int rc;

				vtysh_send(vc, "end", &req, &plan, &rc);
				a = vtysh_stop_end_done(vtysh_send_result(rc));
			}
			if (a == VTYSH_STOP_ABANDON)
				vtysh_abandon(vc);
			vc->cfg_gen = 0;
			if (lost) {
				vc->load_gen = 0;
				vc->armed = false;
			}
		}
	vtysh_cfg_open = false;
	if (lost)
		vtysh_load_open = false;
	if (gvty->node >= CONFIG_NODE)
		gvty->node = ENABLE_NODE;
}

void vtysh_load_begin(void)
{
	vtysh_load_open = true;
	vtysh_load_halted = false;
	for (unsigned int i = 0; i < vtysh_client_count; i++)
		for (struct vtysh_client *vc = &vtysh_client[i]; vc; vc = vc->next) {
			vc->load_gen = vc->fd >= 0 ? vc->gen : 0;
			vc->armed = false;
		}
}

void vtysh_load_finish(void)
{
	/*
	 * A load is one vtysh process: what a load that did not end normally
	 * left armed in a daemon ends with the process, which closes every
	 * connection. Here the load's recipients are forgotten: the commands
	 * after a load (the shell after vtysh.conf's) go to every daemon.
	 */
	for (unsigned int i = 0; i < vtysh_client_count; i++)
		for (struct vtysh_client *vc = &vtysh_client[i]; vc; vc = vc->next) {
			vc->load_gen = 0;
			vc->armed = false;
		}
	vtysh_load_open = false;
}

bool vtysh_load_stopped(void)
{
	return vtysh_load_halted;
}

/* line to every connection of the daemon head as kind: its status. */
static int vtysh_client_send(struct vtysh_client *head_client, const char *line,
			     enum vtysh_send_kind kind, void (*callback)(void *, const char *),
			     void *cbarg)
{
	struct vtysh_line l = {
		.req = {
			.executor = VTYSH_DELIVER_COMMAND,
			.kind = kind,
			.callback = callback,
			.cbarg = cbarg,
		},
		.line = line,
		.mask = head_client->flag,
	};

	vtysh_deliver(&l);
	return l.status;
}

/*
 * line to every connection of the daemon head, which vtysh asks for a
 * command of its own. Returns whether one of them got it, *status: the
 * daemon's answer.
 */
static bool vtysh_client_ask(struct vtysh_client *head_client, const char *line, int *status)
{
	struct vtysh_line l = {
		.req = {
			.executor = VTYSH_DELIVER_COMMAND,
			.kind = VTYSH_SEND_QUERY,
		},
		.line = line,
		.mask = head_client->flag,
	};

	vtysh_deliver(&l);
	*status = l.status;
	return !l.out.absent;
}

/*
 * Execute command against all daemons.
 *
 * head_client
 *    where to start walking in the daemon list
 *
 * line
 *    the specific command to execute
 *
 * Returns:
 *    a status code
 */
static int vtysh_client_execute(struct vtysh_client *head_client,
				const char *line)
{
	return vtysh_client_send(head_client, line, VTYSH_SEND_QUERY, NULL, NULL);
}

/*
 * Send a marker of a configuration load to every connection of every
 * daemon this vtysh does not leave out. A daemon arms state at the start
 * marker that only its end marker takes back (ospfd sends no Hello in
 * between), so a daemon that fails does not keep the marker from the
 * daemons after it (vtysh_send_next()). The failure is returned once all
 * of them have the marker; a recipient lost stops the load.
 */
static int vtysh_marker_all(const char *line, enum vtysh_send_kind kind)
{
	struct vtysh_line l = {
		.req = {
			.executor = VTYSH_DELIVER_COMMAND,
			.kind = kind,
		},
		.line = line,
		.mask = vtysh_client_flags(),
	};

	vtysh_deliver(&l);
	return l.status;
}

/*
 * The status of a command that asks its daemons itself, sofar with one more
 * answer: an error of one fails it. Not by the daemon's own code: that is
 * about the line the daemon got, and for CMD_ERR_NO_MATCH vtysh would look
 * for the command in the nodes above.
 */
static int vtysh_asked_add(int sofar, int answer)
{
	if (answer == CMD_SUCCESS || answer == CMD_NOT_MY_INSTANCE ||
	    sofar == CMD_WARNING_CONFIG_FAILED)
		return sofar;
	return answer == CMD_WARNING ? CMD_WARNING : CMD_WARNING_CONFIG_FAILED;
}

/* Execute by name: a daemon without a connection fails the command */
static int vtysh_client_execute_name(const char *name, const char *line)
{
	int idx_client = vtysh_client_lookup(name);
	int answer;

	if (idx_client == -1) {
		vty_out(gvty, "Client not found\n");
		return CMD_WARNING;
	}
	if (!vtysh_client_ask(&vtysh_client[idx_client], line, &answer)) {
		vtysh_say_no_daemon(vtysh_client[idx_client].flag, line, "");
		return CMD_WARNING_CONFIG_FAILED;
	}
	return vtysh_asked_add(CMD_SUCCESS, answer);
}


/*
 * line to the one connection vc as kind: the daemon's answer, or
 * VTYSH_LOST when vc got nothing or did not answer. apart: a connection of
 * its own, in no load and no configuration.
 */
static int vtysh_send_conn(struct vtysh_client *vc, const char *line, enum vtysh_send_kind kind,
			   bool apart, void (*callback)(void *, const char *), void *cbarg,
			   int *pass_fd)
{
	struct vtysh_send_req req = {
		.executor = VTYSH_DELIVER_COMMAND,
		.kind = kind,
		.apart = apart,
		.callback = callback,
		.cbarg = cbarg,
		.pass_fd = pass_fd,
	};
	struct vtysh_send_plan plan;
	enum vtysh_send_outcome o;
	int rc;

	o = vtysh_send(vc, line, &req, &plan, &rc);
	if (o == VTYSH_SENT_ENDS && !apart)
		vtysh_stop(vc->name, 0, line, true);
	if (plan.action != VTYSH_SEND_WRITE || rc < 0)
		return VTYSH_LOST;
	return rc;
}

/*
 * Retrieve all running config from daemons and parse it with the vtysh config
 * parser. Returned output is not displayed to the user.
 *
 * head_client
 *    where to start walking in the daemon list
 *
 * line
 *    the specific command to execute
 */
static int vtysh_client_config(struct vtysh_client *head_client, char *line)
{
	int ret;

	/* watchfrr currently doesn't load any config, and has some hardcoded
	 * settings that show up in "show run".  skip it here (for now at
	 * least) so we don't get that mangled up in config-write.
	 */
	if (head_client->flag == VTYSH_WATCHFRR)
		return CMD_SUCCESS;

	/* suppress output to user */
	gvty->of_saved = gvty->of;
	gvty->of = NULL;
	ret = vtysh_client_send(head_client, line, VTYSH_SEND_QUERY, vtysh_config_parse_line, NULL);
	vtysh_config_yang_section_done();
	gvty->of = gvty->of_saved;
	return ret;
}

/* The daemons asked for their configuration, and those that gave it whole. */
struct vtysh_config_parts {
	unsigned int asked;
	unsigned int gave;
};

/*
 * Collect the configuration of the daemon head. A connection that is lost on
 * the way stays closed. mgmtd holds the model-driven configuration, which no
 * other daemon writes: it is asked also where it does not run. Any other
 * daemon that does not run is not asked, and neither is one this vtysh leaves
 * out: what is shown is the others' part.
 */
static void vtysh_client_config_ask(struct vtysh_client *head, struct vtysh_config_parts *parts)
{
	char line[] = "do write terminal";
	bool open = false, whole = true;
	struct vtysh_client *vc;
	int ret;

	if (head->flag == VTYSH_WATCHFRR || (vtysh_deliver_excluded & head->flag))
		return;
	for (vc = head; vc; vc = vc->next)
		vc->asked = vc->fd >= 0;
	ret = vtysh_client_config(head, line);
	for (vc = head; vc; vc = vc->next) {
		open |= vc->asked || vc->fd >= 0;
		whole &= !vc->asked || vc->fd >= 0;
	}
	if (open || head->flag == VTYSH_MGMTD)
		parts->asked |= head->flag;
	if (open && whole && ret == CMD_SUCCESS)
		parts->gave |= head->flag;
}

/* Command execution over the vty interface: the legacy CLI engine. */
/*
 * The kind of a line an executor sends: configure opens the configuration,
 * end (and exit or quit at the configuration node) closes it.
 */
static enum vtysh_send_kind vtysh_line_kind(const struct cmd_element *cmd, enum node_type node)
{
	if (node == ENABLE_NODE && !strncmp(cmd->string, "configure", strlen("configure")))
		return VTYSH_SEND_CONFIGURE;
	if (!strcmp(cmd->string, "end"))
		return VTYSH_SEND_END;
	if (node == CONFIG_NODE && (!strcmp(cmd->string, "exit") || !strcmp(cmd->string, "quit")))
		return VTYSH_SEND_END;
	return VTYSH_SEND_LINE;
}

/*
 * exit, quit and exit-vrf, exit-address-family and the like below the
 * configuration node: typed, or on vtysh's way to the node of a command.
 */
static bool vtysh_line_leaves(const struct cmd_element *cmd, enum node_type node)
{
	return node > CONFIG_NODE &&
	       (!strcmp(cmd->string, "exit") || !strcmp(cmd->string, "quit") ||
		!strncmp(cmd->string, "exit-", strlen("exit-")));
}

/* A line cmd matched in node, ready for vtysh_deliver() */
static void vtysh_line_prepare(struct vtysh_line *l, enum vtysh_deliver_executor executor,
			       const struct cmd_element *cmd, const char *line,
			       enum node_type node, int lineno)
{
	memset(l, 0, sizeof(*l));
	l->req.executor = executor;
	l->req.kind = vtysh_line_kind(cmd, node);
	l->leaves = vtysh_line_leaves(cmd, node);
	l->line = line;
	l->lineno = lineno;
	l->mask = cmd->daemon & vtysh_client_flags();
}

/* vtysh after the line: the configuration it is in, its own handler. */
static void vtysh_line_follow(const struct vtysh_line *l, const struct cmd_element *cmd,
			      struct vty *vty)
{
	switch (l->req.kind) {
	case VTYSH_SEND_CONFIGURE:
		if (!l->out.handler)
			return;
		vtysh_cfg_open = true;
		vtysh_cfg_named = 0;
		break;
	case VTYSH_SEND_END:
		if (!l->out.handler)
			return;
		vtysh_cfg_open = false;
		for (unsigned int i = 0; i < vtysh_client_count; i++)
			for (struct vtysh_client *vc = &vtysh_client[i]; vc; vc = vc->next)
				vc->cfg_gen = 0;
		break;
	case VTYSH_SEND_LINE:
	case VTYSH_SEND_MARKER:
	case VTYSH_SEND_MARKER_END:
	case VTYSH_SEND_QUERY:
	case VTYSH_SEND_KIND_COUNT:
		break;
	}
	if (l->out.handler && cmd->func)
		(*cmd->func)(cmd, vty, 0, NULL);
}
static int vtysh_execute_legacy_func(const char *line, int pager)
{
	int ret, cmd_stat;
	vector vline;
	const struct cmd_element *cmd;
	int tried = 0;
	int saved_ret, saved_node;
	unsigned int stops = vtysh_stops;

	/* Split readline string up into the vector. */
	vline = cmd_make_strvec(line);

	if (vline == NULL)
		return CMD_SUCCESS;

	if (vtysh_add_timestamp && strncmp(line, "exit", 4)) {
		char ts[48];

		(void)frr_timestamp(3, ts, sizeof(ts));
		vty_out(gvty, "%% %s\n\n", ts);
	}

	saved_ret = ret = cmd_execute(gvty, line, &cmd, 1);
	saved_node = gvty->node;

	/*
	 * If command doesn't succeeded in current node, try to walk up in node
	 * tree. Changing vty->node is enough to try it just out without actual
	 * walkup in the vtysh.
	 */
	while (ret != CMD_SUCCESS && ret != CMD_SUCCESS_DAEMON
	       && ret != CMD_WARNING && ret != CMD_WARNING_CONFIG_FAILED
	       && ret != CMD_ERR_AMBIGUOUS && ret != CMD_ERR_INCOMPLETE
	       && gvty->node > CONFIG_NODE) {
		gvty->node = node_parent(gvty->node);
		ret = cmd_execute(gvty, line, &cmd, 1);
		tried++;
	}

	gvty->node = saved_node;

	/*
	 * If command succeeded in any other node than current (tried > 0) we
	 * have to move into node in the vtysh where it succeeded.
	 */
	if (ret == CMD_SUCCESS || ret == CMD_SUCCESS_DAEMON
	    || ret == CMD_WARNING) {
		while (tried-- > 0) {
			int up = vtysh_execute("exit");

			/* the line does not run where vtysh could not go */
			if (up != CMD_SUCCESS && up != CMD_WARNING) {
				cmd_free_strvec(vline);
				return vtysh_command_stopped(up, vtysh_stops != stops, &gvty->node);
			}
		}
	}
	/*
	 * If command didn't succeed in any node, continue with return value
	 * from first try.
	 */
	else if (tried) {
		ret = saved_ret;
	}

	cmd_free_strvec(vline);

	cmd_stat = ret;
	switch (ret) {
	case CMD_WARNING:
	case CMD_WARNING_CONFIG_FAILED:
		if (gvty->type == VTY_FILE)
			vty_out(gvty, "Warning...\n");
		break;
	case CMD_ERR_AMBIGUOUS:
		vty_out(gvty, "%% Ambiguous command: %s\n", line);
		vtysh_error("%% Ambiguous command: %s\n", line);
		break;
	case CMD_ERR_NO_MATCH:
		vty_out(gvty, "%% Unknown command: %s\n", line);
		vtysh_error("%% Unknown command: %s\n", line);
		break;
	case CMD_ERR_INCOMPLETE:
		vty_out(gvty, "%% Command incomplete: %s\n", line);
		vtysh_error("%% Command incomplete: %s\n", line);
		break;
	case CMD_SUCCESS_DAEMON: {
		struct vtysh_line l;

		/*
		 * FIXME: Don't open pager for exit commands. popen() causes
		 * problems if exited from vtysh at all. This hack shouldn't
		 * cause any problem but is really ugly.
		 */
		if (pager && strncmp(line, "exit", 4))
			vty_open_pager(gvty);

		vtysh_line_prepare(&l, VTYSH_DELIVER_COMMAND, cmd, line, gvty->node, 0);
		vtysh_deliver(&l);
		cmd_stat = l.status;
		vtysh_line_follow(&l, cmd, gvty);
	}
	}
	if (gvty->is_paged)
		vty_close_pager(gvty);

	/*
	 * A recipient lost on the way stopped the configuration: the command
	 * fails whatever a handler that collected over the daemons returned,
	 * and vtysh stays out of it, also where a do put the node back.
	 */
	return vtysh_command_stopped(cmd_stat, vtysh_stops != stops, &gvty->node);
}

/* The switch between the engines sits in front of the legacy engine. */
static int vtysh_execute_func(const char *line, int pager)
{
	int ret;

	if (vtysh_mdcli_dispatch(line, pager, &ret))
		return ret;
	return vtysh_execute_legacy_func(line, pager);
}

int vtysh_execute_legacy(const char *line, int pager)
{
	return vtysh_execute_legacy_func(line, pager);
}

/*
 * The MD-CLI has a vty of its own in mgmtd: its session is apart from the
 * legacy CLI's, whose node follows the legacy context. The session lives
 * as long as the connection: the connection is held, so a lost one is
 * never replaced on the way of a line (the line would run in a new
 * session), and mdcli_close() ends it and what vtysh keeps of its session.
 */
static struct vtysh_client mdcli_client = {
	.fd = -1,
	.name = "mgmtd",
	.flag = VTYSH_MGMTD,
	.held = true,
};

static int vtysh_connect(struct vtysh_client *vclient);

static void mdcli_close(void)
{
	if (mdcli_client.fd >= 0)
		close(mdcli_client.fd);
	mdcli_client.fd = -1;
	vtysh_mdcli_session_ended();
}

/* mgmtd has closed the connection, seen without a request: no output waits on it between lines. */
static bool mdcli_hung_up(void)
{
	struct pollfd pfd = { .fd = mdcli_client.fd, .events = POLLIN };
	char c;

	if (poll(&pfd, 1, 0) <= 0)
		return false;
	if (pfd.revents & (POLLHUP | POLLERR | POLLNVAL))
		return true;
	return recv(mdcli_client.fd, &c, 1, MSG_PEEK | MSG_DONTWAIT) == 0;
}

void vtysh_mdcli_probe(void)
{
	if (mdcli_client.fd >= 0 && mdcli_hung_up())
		mdcli_close();
}

/*
 * A line that did not reach mgmtd, or whose answer did not come, fails:
 * the connection and the session end with it.
 */
int vtysh_mdcli_run(const char *line, void (*callback)(void *, const char *), void *arg)
{
	FILE *saved = gvty->of;
	int ret;

	/* the MD-CLI is mgmtd's: a vtysh that leaves mgmtd out does not open it */
	if ((vtysh_deliver_excluded | vtysh_deliver_unreachable) & VTYSH_MGMTD) {
		vty_out(gvty, "%% The MD-CLI needs mgmtd, which this vtysh leaves out\n");
		return CMD_WARNING_CONFIG_FAILED;
	}
	vtysh_mdcli_probe();
	if (mdcli_client.fd < 0 && vtysh_connect(&mdcli_client) < 0) {
		mdcli_client.fd = -1;
		vty_out(gvty, "%% mgmtd is not running\n");
		return CMD_WARNING_CONFIG_FAILED;
	}
	/* with a callback the lines go to it only */
	if (callback)
		gvty->of = NULL;
	ret = vtysh_send_conn(&mdcli_client, line, VTYSH_SEND_QUERY, true, callback, arg, NULL);
	gvty->of = saved;
	if (mdcli_client.fd < 0) {
		mdcli_close();
		vty_out(gvty,
			"%% The connection to mgmtd ended, the line did not run or its answer is lost\n");
		return CMD_WARNING_CONFIG_FAILED;
	}
	return ret;
}

bool vtysh_mdcli_connected(void)
{
	return mdcli_client.fd >= 0;
}

/*
 * The prompt shows the hostname mgmtd holds: frr.conf's after a load, and
 * one typed in the session from the next line on. vtysh has no hostname
 * of its own (the command goes to mgmtd), it asks mgmtd on a connection of
 * its own, whose node stays the view's whatever the session does. Without
 * a connection to mgmtd the prompt keeps the name it showed last, the
 * system's at the start, and says nothing: the connection is held, a lost
 * one is not connected again inside the request (vtysh_reconnect() would
 * print the attempt), the next prompt connects quietly.
 */
static struct vtysh_client hostname_client = {
	.fd = -1,
	.name = "mgmtd",
	.flag = VTYSH_MGMTD,
	.held = true,
};

static void hostname_line(void *arg, const char *line)
{
	char *name = arg;

	if (!name[0] && line[0] && line[0] != '%')
		strlcpy(name, line, HOSTNAME_LEN + 1);
}

static void vtysh_hostname_refresh(void)
{
	char name[HOSTNAME_LEN + 1] = {};
	int idx = vtysh_client_lookup("mgmtd");
	FILE *saved;
	int ret;

	if (idx < 0 || vtysh_client[idx].fd < 0 ||
	    ((vtysh_deliver_excluded | vtysh_deliver_unreachable) & VTYSH_MGMTD))
		return;
	if (hostname_client.fd < 0 && vtysh_connect(&hostname_client) < 0)
		return;
	saved = gvty->of;
	gvty->of = NULL;
	ret = vtysh_send_conn(&hostname_client, "XFRR_hostname", VTYSH_SEND_QUERY, true,
			      hostname_line, name, NULL);
	gvty->of = saved;
	if (ret == CMD_SUCCESS && name[0])
		cmd_hostname_set(name);
}

int vtysh_execute_no_pager(const char *line)
{
	return vtysh_execute_func(line, 0);
}

int vtysh_execute(const char *line)
{
	return vtysh_execute_func(line, 1);
}

static char *trim(char *s)
{
	size_t size;
	char *end;

	size = strlen(s);

	if (!size)
		return s;

	end = s + size - 1;
	while (end >= s && isspace((unsigned char)*end))
		end--;
	*(end + 1) = '\0';

	while (*s && isspace((unsigned char)*s))
		s++;

	return s;
}

/*
 * Whether the policy of the YANG section at line of a file is old, which is
 * told. path: NULL for standard input, which is no file to convert.
 */
static bool vtysh_section_refused(const char *path, const char *data, size_t len, unsigned int line)
{
	struct policy_file_old old;
	char why[BUFSIZ];

	if (!policy_section_is_old(data, len, line, &old))
		return false;
	policy_file_say(why, sizeof(why), path ?: "The input", path, &old);
	fprintf(stderr, "%% %s\n", why);
	return true;
}

int vtysh_mark_file(const char *filename)
{
	struct vty *vty;
	FILE *confp = NULL, *closefp = NULL;
	int ret;
	vector vline;
	int tried = 0;
	const struct cmd_element *cmd;
	int saved_ret, prev_node;
	int lineno = 0;
	char *vty_buf_copy = NULL;
	char *vty_buf_trimmed = NULL;
	bool section = false, replace = false;
	const bool from_stdin = filename[0] == '-';

	if (from_stdin)
		confp = stdin;
	else
		confp = closefp = fopen(filename, "r");

	if (confp == NULL) {
		fprintf(stderr, "%% Can't open config file %s due to '%s'.\n",
			filename, safe_strerror(errno));
		return CMD_ERR_NO_FILE;
	}

	vty = vty_new();
	vty->wfd = STDOUT_FILENO;
	vty->type = VTY_TERM;
	vty->node = CONFIG_NODE;

	vtysh_execute_no_pager("enable");
	vtysh_execute_no_pager("configure");
	vty_buf_copy = XCALLOC(MTYPE_VTYSH_CMD, VTY_BUFSIZ);

	while (fgets(vty->buf, VTY_BUFSIZ, confp)) {
		lineno++;
		tried = 0;

		/* the YANG section is no CLI, it is copied after the text */
		if (yang_config_section_is_divider(vty->buf, &replace)) {
			section = true;
			break;
		}
		strlcpy(vty_buf_copy, vty->buf, VTY_BUFSIZ);
		vty_buf_trimmed = trim(vty_buf_copy);

		if (vty_buf_trimmed[0] == '!' || vty_buf_trimmed[0] == '#') {
			vty_out(vty, "%s", vty->buf);
			continue;
		}

		/* Split readline string up into the vector. */
		vline = cmd_make_strvec(vty->buf);

		if (vline == NULL) {
			vty_out(vty, "%s", vty->buf);
			continue;
		}

		/*
		 * Ignore the "end" lines, we will generate these where
		 * appropriate
		 */
		if (strlen(vty_buf_trimmed) == 3
		    && strncmp("end", vty_buf_trimmed, 3) == 0) {
			cmd_free_strvec(vline);
			continue;
		}

		prev_node = vty->node;
		saved_ret = ret = cmd_execute_command_strict(vline, vty, &cmd);

		/*
		 * If command doesn't succeeded in current node, try to walk up
		 * in node tree. Changing vty->node is enough to try it just
		 * out without actual walkup in the vtysh.
		 */
		while (ret != CMD_SUCCESS && ret != CMD_SUCCESS_DAEMON
		       && ret != CMD_WARNING && ret != CMD_WARNING_CONFIG_FAILED
		       && ret != CMD_ERR_AMBIGUOUS && ret != CMD_ERR_INCOMPLETE
		       && vty->node > CONFIG_NODE) {
			vty->node = node_parent(vty->node);
			ret = cmd_execute_command_strict(vline, vty, &cmd);
			tried++;
		}

		/*
		 * If command succeeded in any other node than current (tried >
		 * 0) we have to move into node in the vtysh where it
		 * succeeded.
		 */
		if (ret == CMD_SUCCESS || ret == CMD_SUCCESS_DAEMON
		    || ret == CMD_WARNING) {
			while (tried-- > 0)
				vty_out(vty, "exit\n");
		}
		/*
		 * If command didn't succeed in any node, continue with return
		 * value from first try.
		 */
		else if (tried) {
			ret = saved_ret;
			vty->node = prev_node;
		}

		cmd_free_strvec(vline);
		switch (ret) {
		case CMD_WARNING:
		case CMD_WARNING_CONFIG_FAILED:
			if (vty->type == VTY_FILE)
				fprintf(stderr, "line %d: Warning...: %s\n",
					lineno, vty->buf);
			fclose(confp);
			vty_close(vty);
			XFREE(MTYPE_VTYSH_CMD, vty_buf_copy);
			return ret;
		case CMD_ERR_AMBIGUOUS:
			fprintf(stderr, "line %d: %% Ambiguous command: %s\n",
				lineno, vty->buf);
			fclose(confp);
			vty_close(vty);
			XFREE(MTYPE_VTYSH_CMD, vty_buf_copy);
			return CMD_ERR_AMBIGUOUS;
		case CMD_ERR_NO_MATCH:
			fprintf(stderr, "line %d: %% Unknown command: %s\n",
				lineno, vty->buf);
			fclose(confp);
			vty_close(vty);
			XFREE(MTYPE_VTYSH_CMD, vty_buf_copy);
			return CMD_ERR_NO_MATCH;
		case CMD_ERR_INCOMPLETE:
			fprintf(stderr, "line %d: %% Command incomplete: %s\n",
				lineno, vty->buf);
			fclose(confp);
			vty_close(vty);
			XFREE(MTYPE_VTYSH_CMD, vty_buf_copy);
			return CMD_ERR_INCOMPLETE;
		case CMD_SUCCESS:
			vty_out(vty, "%s", vty->buf);
			if (strmatch(vty_buf_trimmed, "exit-vrf"))
				vty_out(vty, "end\n");
			break;
		case CMD_SUCCESS_DAEMON: {
			int cmd_stat;

			vty_out(vty, "%s", vty->buf);
			if (strmatch(vty_buf_trimmed, "exit-vrf"))
				vty_out(vty, "end\n");
			cmd_stat = vtysh_client_execute(&vtysh_client[0],
							vty->buf);
			if (cmd_stat != CMD_SUCCESS)
				break;

			if (cmd->func)
				(*cmd->func)(cmd, vty, 0, NULL);
		}
		}
	}
	if (ferror(confp)) {
		/* the lines so far are a part of the file, frr-reload takes
		 * the output of a successful run for all of it
		 */
		fprintf(stderr, "%% Could not read the configuration file %s after line %d: %s\n",
			filename, lineno, safe_strerror(errno));
		vty_close(vty);
		XFREE(MTYPE_VTYSH_CMD, vty_buf_copy);
		if (closefp)
			fclose(closefp);
		return CMD_WARNING_CONFIG_FAILED;
	}
	/* This is the end */
	vty_out(vty, "\nend\n");
	ret = 0;
	if (section) {
		/* the section's bytes as they are, NUL bytes included */
		size_t len;
		char *data = yang_config_read(confp, &len);

		if (data &&
		    vtysh_section_refused(from_stdin ? NULL : filename, data, len, lineno + 1)) {
			XFREE(MTYPE_TMP, data);
			ret = CMD_WARNING_CONFIG_FAILED;
		} else if (data) {
			vty_out(vty, "%s%s%s\n", YANG_CONFIG_SECTION_DIVIDER, replace ? " " : "",
				replace ? YANG_CONFIG_SECTION_REPLACE : "");
			buffer_put(vty->obuf, data, len);
			XFREE(MTYPE_TMP, data);
		} else {
			fprintf(stderr, "%% Could not read the YANG section of %s: %s\n", filename,
				safe_strerror(errno));
			ret = CMD_WARNING_CONFIG_FAILED;
		}
	}
	vty_close(vty);
	XFREE(MTYPE_VTYSH_CMD, vty_buf_copy);

	if (closefp)
		fclose(closefp);
	return ret;
}

/* Whether lines with content follow in fp, which is read to its end */
static bool vtysh_file_rest(FILE *fp)
{
	char buf[VTY_BUFSIZ];
	const char *text;
	bool rest = false;

	while (fgets(buf, sizeof(buf), fp)) {
		text = buf + strspn(buf, " \t\r\n");
		if (*text != '\0' && *text != '!' && *text != '#')
			rest = true;
	}
	return rest;
}

/* The registered parent of each node, for the capture of mgmtd's share */
static const enum node_type *vtysh_node_parents(void)
{
	static enum node_type parent[NODE_TYPE_MAX];
	static bool built;
	struct cmd_node *cnode;

	if (built)
		return parent;
	for (unsigned int n = 0; n < NODE_TYPE_MAX; n++) {
		cnode = n > CONFIG_NODE && n < vector_active(cmdvec) ? vector_slot(cmdvec, n)
								     : NULL;
		parent[n] = cnode ? cnode->parent_node : CONFIG_NODE;
	}
	built = true;
	return parent;
}

/*
 * A line of the file into the capture of mgmtd's share, when the load has
 * one: as the parser took it, the node it matched in and vtysh's node after
 * it.
 */
static void vtysh_file_capture(struct vtysh_load_capture *capture, int lineno, const char *line,
			       enum vtysh_load_line kind, enum node_type match,
			       enum node_type after)
{
	if (capture)
		vtysh_load_capture_file_line(capture, vtysh_node_parents(), lineno, line, kind,
					     match, after);
}

/* Configuration make from file. The text ends at the line of the YANG
 * section, *section is then its line number (else 0), fp is at the
 * section's first line and *replace says whether the line asks for
 * replacement. capture: mgmtd's share of the text goes into it, NULL when
 * the load has no capture.
 */
int vtysh_config_from_file(struct vty *vty, FILE *fp, struct vtysh_load_capture *capture,
			   int *section, bool *replace)
{
	int ret;
	const struct cmd_element *cmd;
	int lineno = 0;
	/* once we have an error, we remember & return that */
	int retcode = CMD_SUCCESS;
	char *vty_buf_copy = XCALLOC(MTYPE_VTYSH_CMD, VTY_BUFSIZ);
	char *vty_buf_trimmed = NULL;
	bool read_ends = false;

	*section = 0;
	*replace = false;
	/* a load that stopped, at a line or at any write before it, takes no more */
	while (!read_ends && !vtysh_load_stopped() && fgets(vty->buf, VTY_BUFSIZ, fp)) {
		enum vtysh_load_line kind = VTYSH_LOAD_LINE_OTHER;
		enum node_type match = vty->node;

		lineno++;

		strlcpy(vty_buf_copy, vty->buf, VTY_BUFSIZ);
		vty_buf_trimmed = trim(vty_buf_copy);

		if (yang_config_section_is_divider(vty->buf, replace)) {
			*section = lineno;
			break;
		}

		/*
		 * Ignore the "end" lines, we will generate these where
		 * appropriate, otherwise we never execute
		 * XFRR_end_configuration, and start/end markers do not work.
		 */
		if (strmatch(vty_buf_trimmed, "end")) {
			vtysh_file_capture(capture, lineno, vty->buf, kind, match, match);
			continue;
		}

		ret = command_config_read_one_line(vty, &cmd, lineno, 1);

		switch (ret) {
		case CMD_WARNING:
		case CMD_WARNING_CONFIG_FAILED:
			if (vty->type == VTY_FILE)
				fprintf(stderr, "line %d: Warning[%d]...: %s\n",
					lineno, vty->node, vty->buf);
			retcode = ret;
			/* a handler of vtysh's own that ran in the capture failed */
			kind = VTYSH_LOAD_LINE_FAILED;
			break;
		case CMD_ERR_AMBIGUOUS:
			fprintf(stderr,
				"line %d: %% Ambiguous command[%d]: %s\n",
				lineno, vty->node, vty->buf);
			retcode = CMD_ERR_AMBIGUOUS;
			kind = VTYSH_LOAD_LINE_UNMATCHED;
			break;
		case CMD_ERR_NO_MATCH:
			fprintf(stderr, "line %d: %% Unknown command[%d]: %s",
				lineno, vty->node, vty->buf);
			retcode = CMD_ERR_NO_MATCH;
			kind = VTYSH_LOAD_LINE_UNMATCHED;
			break;
		case CMD_ERR_INCOMPLETE:
			fprintf(stderr,
				"line %d: %% Command incomplete[%d]: %s\n",
				lineno, vty->node, vty->buf);
			retcode = CMD_ERR_INCOMPLETE;
			kind = VTYSH_LOAD_LINE_UNMATCHED;
			break;
		case CMD_SUCCESS_DAEMON: {
			struct vtysh_line l;

			/*
			 * CMD_WARNING - Can mean that the command was parsed
			 * successfully but it was already entered in a few
			 * spots. As such if we receive a CMD_WARNING from a
			 * daemon we shouldn't stop talking to the other daemons
			 * for the particular command.
			 */
			match = vty->node;
			vtysh_line_prepare(&l, VTYSH_DELIVER_FILE, cmd, vty->buf, vty->node,
					   lineno);
			/*
			 * The command exit or quit at the top level, also
			 * abbreviated, ends the read: with lines behind it,
			 * the read is not complete and fails.
			 */
			if (l.req.kind == VTYSH_SEND_END && strcmp(cmd->string, "end")) {
				read_ends = true;
				if (vtysh_file_rest(fp)) {
					fprintf(stderr,
						"line %d: %s ends the read, the lines behind it are not read\n",
						lineno, vty_buf_trimmed);
					retcode = CMD_WARNING_CONFIG_FAILED;
					if (capture)
						vtysh_load_capture_incomplete(capture);
				}
				break;
			}
			vtysh_deliver(&l);
			if (l.out.failed)
				retcode = l.status;
			vtysh_line_follow(&l, cmd, vty);
			if (cmd->daemon & VTYSH_MGMTD)
				kind = VTYSH_LOAD_LINE_MGMTD;
		}
		}
		vtysh_file_capture(capture, lineno, vty->buf, kind, match, vty->node);
	}
	/*
	 * fgets() ends the loop on a read error as at the end of the file.
	 * The load is a stream and no transaction: the error does not roll
	 * back what the daemons applied, and a "no" line that was applied has
	 * removed its configuration. A line that waits in a daemon's batch
	 * still depends on the commit of that batch, which the end marker of
	 * the caller asks for. The load fails.
	 */
	if (ferror(fp)) {
		fprintf(stderr, "%% Could not read the configuration file after line %d: %s\n",
			lineno, safe_strerror(errno));
		retcode = CMD_WARNING_CONFIG_FAILED;
		if (capture)
			vtysh_load_capture_incomplete(capture);
	}
	/* a load that stopped refuses its capture (vtysh_read_file()) */
	if (capture && !vtysh_load_stopped())
		vtysh_load_capture_end(capture, vtysh_node_parents());

	XFREE(MTYPE_VTYSH_CMD, vty_buf_copy);

	return (retcode);
}

/*
 * Function processes cli commands terminated with '?' character when entered
 * through either 'vtysh' or 'vtysh -c' interfaces.
 */
static int vtysh_process_questionmark(const char *input, int input_len)
{
	int ret, width = 0;
	unsigned int i;
	vector vline, describe;
	struct cmd_token *token;

	if (!input)
		return 1;

	vline = cmd_make_strvec(input);

	/* In case of '> ?'. */
	if (vline == NULL) {
		vline = vector_init(1);
		vector_set(vline, NULL);
	} else if (input_len && isspace((unsigned char)input[input_len - 1]))
		vector_set(vline, NULL);

	describe = cmd_describe_command(vline, gvty, &ret);

	/* Ambiguous and no match error. */
	switch (ret) {
	case CMD_ERR_AMBIGUOUS:
		cmd_free_strvec(vline);
		vector_free(describe);
		vty_out(gvty, "%% Ambiguous command.\n");
		rl_on_new_line();
		return 0;
	case CMD_ERR_NO_MATCH:
		cmd_free_strvec(vline);
		if (describe)
			vector_free(describe);
		vty_out(gvty, "%% There is no matched command.\n");
		rl_on_new_line();
		return 0;
	}

	/* Get width of command string. */
	width = 0;
	for (i = 0; i < vector_active(describe); i++)
		if ((token = vector_slot(describe, i)) != NULL) {
			if (token->text[0] == '\0')
				continue;

			int len = strlen(token->text);

			if (width < len)
				width = len;
		}

	for (i = 0; i < vector_active(describe); i++)
		if ((token = vector_slot(describe, i)) != NULL) {
			if (!token->desc)
				vty_out(gvty, "  %-s\n", token->text);
			else
				vty_out(gvty, "  %-*s  %s\n", width, token->text,
					token->desc);

			if (IS_VARYING_TOKEN(token->type)) {
				const char *ref = vector_slot(
					vline, vector_active(vline) - 1);

				vector varcomps = vector_init(VECTOR_MIN_SIZE);
				cmd_variable_complete(token, ref, varcomps);

				if (vector_active(varcomps) > 0) {
					int rows, cols;
					rl_get_screen_size(&rows, &cols);

					char *ac = cmd_variable_comp2str(
						varcomps, cols);
					vty_out(gvty, "%s\n", ac);
					XFREE(MTYPE_TMP, ac);
				}

				vector_free(varcomps);
			}
		}

	cmd_free_strvec(vline);
	vector_free(describe);

	return 0;
}

/*
 * Entry point for user commands terminated with '?' character and typed through
 * the usual vtysh's stdin interface. This is the function being registered with
 * readline() api's.
 */
/* The help of the legacy CLI for a show command, from the MD-CLI's /show. */
void vtysh_legacy_describe(const char *words)
{
	int saved = gvty->node;
	char *line = XMALLOC(MTYPE_TMP, strlen(words) + 2);

	snprintfrr(line, strlen(words) + 2, "%s ", words);
	gvty->node = ENABLE_NODE;
	vtysh_process_questionmark(line, strlen(line));
	gvty->node = saved;
	XFREE(MTYPE_TMP, line);
}

static int vtysh_rl_describe(int a, int b)
{
	int ret;

	vty_out(gvty, "\n");

	if (vtysh_mdcli_active())
		ret = vtysh_mdcli_describe(rl_line_buffer, rl_end);
	else
		ret = vtysh_process_questionmark(rl_line_buffer, rl_end);
	rl_on_new_line();

	return ret;
}

/*
 * Function in charged of processing vtysh instructions terminating with '?'
 * character and received through the 'vtysh -c' interface. If user's
 * instruction is well-formatted, we will call the same processing routine
 * utilized by the traditional vtysh's stdin interface.
 */
int vtysh_execute_command_questionmark(char *input)
{
	int input_len, qmark_count = 0;
	const char *str;

	if (!(input && *input))
		return 1;

	/* Finding out question_mark count and strlen */
	for (str = input; *str; ++str) {
		if (*str == '?')
			qmark_count++;
	}
	input_len = str - input;

	/*
	 * Verify that user's input terminates in '?' and that patterns such as
	 * 'cmd ? subcmd ?' are prevented.
	 */
	if (qmark_count != 1 || input[input_len - 1] != '?')
		return 1;

	/*
	 * Questionmark-processing function is not expecting to receive '?'
	 * character in input string.
	 */
	input[input_len - 1] = '\0';

	return vtysh_process_questionmark(input, input_len - 1);
}

/* Result of cmd_complete_command() call will be stored here
 * and used in new_completion() in order to put the space in
 * correct places only. */
int complete_status;

static char *command_generator(const char *text, int state)
{
	vector vline;
	static char **matched = NULL;
	static int index = 0;

	/* First call. */
	if (!state) {
		index = 0;

		if (gvty->node == AUTH_NODE || gvty->node == AUTH_ENABLE_NODE)
			return NULL;

		vline = cmd_make_strvec(rl_line_buffer);
		if (vline == NULL)
			return NULL;

		if (rl_end &&
		    isspace((unsigned char)rl_line_buffer[rl_end - 1]))
			vector_set(vline, NULL);

		matched = cmd_complete_command(vline, gvty, &complete_status);
		cmd_free_strvec(vline);
	}

	if (matched && matched[index]) {
		XCOUNTFREE(MTYPE_COMPLETION, matched[index]);
		return matched[index++];
	}

	XFREE(MTYPE_TMP, matched);

	return NULL;
}

static char **new_completion(const char *text, int start, int end)
{
	char **matches;

	if (vtysh_mdcli_active())
		return vtysh_mdcli_completion(text);

	matches = rl_completion_matches(text, command_generator);

	if (matches) {
		rl_point = rl_end;
		if (complete_status != CMD_COMPLETE_FULL_MATCH)
			/* only append a space on full match */
			rl_completion_append_character = '\0';
	}

	return matches;
}

/* Vty node structures. */
static struct cmd_node isis_node = {
	.name = "isis",
	.node = ISIS_NODE,
	.parent_node = CONFIG_NODE,
	.prompt = "%s(config-router)# ",
};

static struct cmd_node isis_flex_algo_node = {
	.name = "isis-flex-algo",
	.node = ISIS_FLEX_ALGO_NODE,
	.parent_node = ISIS_NODE,
	.prompt = "%s(config-router-flex-algo)# ",
};

static struct cmd_node isis_srv6_node = {
	.name = "isis-srv6",
	.node = ISIS_SRV6_NODE,
	.parent_node = ISIS_NODE,
	.prompt = "%s(config-router-srv6)# ",
};

static struct cmd_node isis_srv6_node_msd_node = {
	.name = "isis-srv6-node-msd",
	.node = ISIS_SRV6_NODE_MSD_NODE,
	.parent_node = ISIS_SRV6_NODE,
	.prompt = "%s(config-router-srv6-node-msd)# ",
};

static struct cmd_node openfabric_node = {
	.name = "openfabric",
	.node = OPENFABRIC_NODE,
	.parent_node = CONFIG_NODE,
	.prompt = "%s(config-router)# ",
};

static struct cmd_node interface_node = {
	.name = "interface",
	.node = INTERFACE_NODE,
	.parent_node = CONFIG_NODE,
	.prompt = "%s(config-if)# ",
};

static struct cmd_node segment_routing_node = {
	.name = "segment-routing",
	.node = SEGMENT_ROUTING_NODE,
	.parent_node = CONFIG_NODE,
	.prompt = "%s(config-sr)# ",
};

static struct cmd_node sr_traffic_eng_node = {
	.name = "sr traffic-eng",
	.node = SR_TRAFFIC_ENG_NODE,
	.parent_node = SEGMENT_ROUTING_NODE,
	.prompt = "%s(config-sr-te)# ",
};

static struct cmd_node srte_segment_list_node = {
	.name = "srte segment-list",
	.node = SR_SEGMENT_LIST_NODE,
	.parent_node = SR_TRAFFIC_ENG_NODE,
	.prompt = "%s(config-sr-te-segment-list)# ",
};

static struct cmd_node srte_policy_node = {
	.name = "srte policy",
	.node = SR_POLICY_NODE,
	.parent_node = SR_TRAFFIC_ENG_NODE,
	.prompt = "%s(config-sr-te-policy)# ",
};

static struct cmd_node srte_candidate_dyn_node = {
	.name = "srte candidate-dyn",
	.node = SR_CANDIDATE_DYN_NODE,
	.parent_node = SR_POLICY_NODE,
	.prompt = "%s(config-sr-te-candidate)# ",
};

static struct cmd_node pcep_node = {
	.name = "srte pcep",
	.node = PCEP_NODE,
	.parent_node = SR_TRAFFIC_ENG_NODE,
	.prompt = "%s(config-sr-te-pcep)# "
};

static struct cmd_node pcep_pcc_node = {
	.name = "srte pcep pcc",
	.node = PCEP_PCC_NODE,
	.parent_node = PCEP_NODE,
	.prompt = "%s(config-sr-te-pcep-pcc)# ",
};

static struct cmd_node pcep_pce_node = {
	.name = "srte pcep pce-peer",
	.node = PCEP_PCE_NODE,
	.parent_node = PCEP_NODE,
	.prompt = "%s(config-sr-te-pcep-pce-peer)# ",
};

static struct cmd_node pcep_pce_config_node = {
	.name = "srte pcep pce-config",
	.node = PCEP_PCE_CONFIG_NODE,
	.parent_node = PCEP_NODE,
	.prompt = "%s(pcep-sr-te-pcep-pce-config)# ",
};

static struct cmd_node vrf_node = {
	.name = "vrf",
	.node = VRF_NODE,
	.parent_node = CONFIG_NODE,
	.prompt = "%s(config-vrf)# ",
};

static struct cmd_node nh_group_node = {
	.name = "nexthop-group",
	.node = NH_GROUP_NODE,
	.parent_node = CONFIG_NODE,
	.prompt = "%s(config-nh-group)# ",
};

static struct cmd_node srv6_node = {
	.name = "srv6",
	.node = SRV6_NODE,
	.parent_node = SEGMENT_ROUTING_NODE,
	.prompt = "%s(config-srv6)# ",
};

static struct cmd_node srv6_sids_node = {
	.name = "srv6-sids",
	.node = SRV6_SIDS_NODE,
	.parent_node = SRV6_NODE,
	.prompt = "%s(config-srv6-sids)# ",
};

static struct cmd_node srv6_locs_node = {
	.name = "srv6-locators",
	.node = SRV6_LOCS_NODE,
	.parent_node = SRV6_NODE,
	.prompt = "%s(config-srv6-locators)# ",
};

static struct cmd_node srv6_loc_node = {
	.name = "srv6-locator",
	.node = SRV6_LOC_NODE,
	.parent_node = SRV6_LOCS_NODE,
	.prompt = "%s(config-srv6-locator)# ",
};

static struct cmd_node srv6_encap_node = {
	.name = "srv6-encap",
	.node = SRV6_ENCAP_NODE,
	.parent_node = SRV6_NODE,
	.prompt = "%s(config-srv6-encap)# "
};

static struct cmd_node srv6_sid_formats_node = {
	.name = "srv6-formats",
	.node = SRV6_SID_FORMATS_NODE,
	.parent_node = SRV6_NODE,
	.prompt = "%s(config-srv6-formats)# ",
};

static struct cmd_node srv6_sid_format_usid_f3216_node = {
	.name = "srv6-format-usid-f3216",
	.node = SRV6_SID_FORMAT_USID_F3216_NODE,
	.parent_node = SRV6_SID_FORMATS_NODE,
	.prompt = "%s(config-srv6-format)# "
};

static struct cmd_node srv6_sid_format_usid_f4816_node = { .name = "srv6-format-usid-f4816",
							   .node = SRV6_SID_FORMAT_USID_F4816_NODE,
							   .parent_node = SRV6_SID_FORMATS_NODE,
							   .prompt = "%s(config-srv6-format)# " };

static struct cmd_node srv6_sid_format_uncompressed_f4024_node = {
	.name = "srv6-format-uncompressed-f4024",
	.node = SRV6_SID_FORMAT_UNCOMPRESSED_F4024_NODE,
	.parent_node = SRV6_SID_FORMATS_NODE,
	.prompt = "%s(config-srv6-format)# "
};

static struct cmd_node pbr_map_node = {
	.name = "pbr-map",
	.node = PBRMAP_NODE,
	.parent_node = CONFIG_NODE,
	.prompt = "%s(config-pbr-map)# ",
};

static struct cmd_node zebra_node = {
	.name = "zebra",
	.node = ZEBRA_NODE,
	.parent_node = CONFIG_NODE,
	.prompt = "%s(config-router)# ",
};

static struct cmd_node ospf_node = {
	.name = "ospf",
	.node = OSPF_NODE,
	.parent_node = CONFIG_NODE,
	.prompt = "%s(config-router)# ",
};

static struct cmd_node ospf6_node = {
	.name = "ospf6",
	.node = OSPF6_NODE,
	.parent_node = CONFIG_NODE,
	.prompt = "%s(config-ospf6)# ",
};

static struct cmd_node ldp_node = {
	.name = "ldp",
	.node = LDP_NODE,
	.parent_node = CONFIG_NODE,
	.prompt = "%s(config-ldp)# ",
};

static struct cmd_node ldp_ipv4_node = {
	.name = "ldp ipv4",
	.node = LDP_IPV4_NODE,
	.parent_node = LDP_NODE,
	.prompt = "%s(config-ldp-af)# ",
};

static struct cmd_node ldp_ipv6_node = {
	.name = "ldp ipv6",
	.node = LDP_IPV6_NODE,
	.parent_node = LDP_NODE,
	.prompt = "%s(config-ldp-af)# ",
};

static struct cmd_node ldp_ipv4_iface_node = {
	.name = "ldp ipv4 interface",
	.node = LDP_IPV4_IFACE_NODE,
	.parent_node = LDP_IPV4_NODE,
	.prompt = "%s(config-ldp-af-if)# ",
};

static struct cmd_node ldp_ipv6_iface_node = {
	.name = "ldp ipv6 interface",
	.node = LDP_IPV6_IFACE_NODE,
	.parent_node = LDP_IPV6_NODE,
	.prompt = "%s(config-ldp-af-if)# ",
};

static struct cmd_node ldp_l2vpn_node = {
	.name = "ldp l2vpn",
	.node = LDP_L2VPN_NODE,
	.parent_node = CONFIG_NODE,
	.prompt = "%s(config-l2vpn)# ",
};

static struct cmd_node ldp_pseudowire_node = {
	.name = "ldp",
	.node = LDP_PSEUDOWIRE_NODE,
	.parent_node = LDP_L2VPN_NODE,
	.prompt = "%s(config-l2vpn-pw)# ",
};

struct cmd_node link_params_node = {
	.name = "link-params",
	.node = LINK_PARAMS_NODE,
	.parent_node = INTERFACE_NODE,
	.prompt = "%s(config-link-params)# ",
};

static struct cmd_node pim_node = {
	.name = "pim",
	.node = PIM_NODE,
	.parent_node = CONFIG_NODE,
	.prompt = "%s(config-pim)# ",
};

static struct cmd_node pim6_node = {
	.name = "pim6",
	.node = PIM6_NODE,
	.parent_node = CONFIG_NODE,
	.prompt = "%s(config-pim6)# ",
};

/* Defined in lib/vty.c */
extern struct cmd_node vty_node;

/* When '^Z' is received from vty, move down to the enable mode. */
static int vtysh_end(void)
{
	switch (gvty->node) {
	case VIEW_NODE:
	case ENABLE_NODE:
		/* Nothing to do. */
		break;
	default:
		gvty->node = ENABLE_NODE;
		break;
	}
	return CMD_SUCCESS;
}

#include "vtysh/vtysh_clippy.c"

DEFUNSH(VTYSH_REALLYALL, vtysh_end_all, vtysh_end_all_cmd, "end",
	"End current mode and change to enable mode\n")
{
	return vtysh_end();
}

DEFUNSH(VTYSH_ZEBRA | VTYSH_MGMTD, srv6, srv6_cmd,
	"srv6",
	"Segment-Routing SRv6 configuration\n")
{
	vty->node = SRV6_NODE;
	return CMD_SUCCESS;
}

DEFUNSH(VTYSH_MGMTD, srv6_sids, srv6_sids_cmd,
	"static-sids",
	"Segment-Routing SRv6 SIDs configuration\n")
{
	vty->node = SRV6_SIDS_NODE;
	return CMD_SUCCESS;
}

DEFUNSH(VTYSH_MGMTD, no_srv6_sids, no_srv6_sids_cmd,
	"no static-sids",
	NO_STR
	"Segment-Routing SRv6 SIDs configuration\n")
{
	return CMD_SUCCESS;
}

DEFUNSH(VTYSH_ZEBRA, srv6_locators, srv6_locators_cmd,
	"locators",
	"Segment-Routing SRv6 locators configuration\n")
{
	vty->node = SRV6_LOCS_NODE;
	return CMD_SUCCESS;
}

DEFUNSH(VTYSH_ZEBRA, srv6_locator, srv6_locator_cmd,
	"locator WORD",
	"Segment Routing SRv6 locator\n"
	"Specify locator-name\n")
{
	vty->node = SRV6_LOC_NODE;
	return CMD_SUCCESS;
}

DEFUNSH(VTYSH_ZEBRA, srv6_encap, srv6_encap_cmd,
	"encapsulation",
	"Segment Routing SRv6 encapsulation\n")
{
	vty->node = SRV6_ENCAP_NODE;
	return CMD_SUCCESS;
}

DEFUNSH(VTYSH_ZEBRA, srv6_sid_formats, srv6_sid_formats_cmd, "formats",
	"Segment Routing SRv6 SID formats\n")
{
	vty->node = SRV6_SID_FORMATS_NODE;
	return CMD_SUCCESS;
}

DEFUNSH(VTYSH_ZEBRA, srv6_sid_format_f3216_usid, srv6_sid_format_f3216_usid_cmd,
	"format usid-f3216",
	"Configure SRv6 SID format\n"
	"Configure the uSID f3216 format\n")
{
	vty->node = SRV6_SID_FORMAT_USID_F3216_NODE;
	return CMD_SUCCESS;
}

DEFUNSH(VTYSH_ZEBRA, srv6_sid_format_f4816_usid, srv6_sid_format_f4816_usid_cmd,
	"format usid-f4816",
	"Configure SRv6 SID format\n"
	"Configure the uSID f4816 format\n")
{
	vty->node = SRV6_SID_FORMAT_USID_F4816_NODE;
	return CMD_SUCCESS;
}

DEFUNSH(VTYSH_ZEBRA, srv6_sid_format_f4024_uncompressed, srv6_sid_format_f4024_uncompressed_cmd,
	"format uncompressed-f4024",
	"Configure SRv6 SID format\n"
	"Configure the uncompressed f4024 format\n")
{
	vty->node = SRV6_SID_FORMAT_UNCOMPRESSED_F4024_NODE;
	return CMD_SUCCESS;
}

#ifdef HAVE_OSPFD
DEFUNSH(VTYSH_OSPFD, router_ospf, router_ospf_cmd,
	"router ospf [(1-65535)] [vrf NAME]",
	"Enable a routing process\n"
	"Start OSPF configuration\n"
	"Instance ID\n"
	VRF_CMD_HELP_STR)
{
	vty->node = OSPF_NODE;
	return CMD_SUCCESS;
}
#endif /* HAVE_OSPFD */



#ifdef HAVE_OSPF6D
DEFUNSH(VTYSH_OSPF6D, router_ospf6, router_ospf6_cmd, "router ospf6 [vrf NAME]",
	ROUTER_STR OSPF6_STR VRF_CMD_HELP_STR)
{
	vty->node = OSPF6_NODE;
	return CMD_SUCCESS;
}
#endif

#if defined(HAVE_LDPD)
DEFUNSH(VTYSH_LDPD, ldp_mpls_ldp, ldp_mpls_ldp_cmd, "mpls ldp",
	"Global MPLS configuration subcommands\n"
	"Label Distribution Protocol\n")
{
	vty->node = LDP_NODE;
	return CMD_SUCCESS;
}

DEFUNSH(VTYSH_LDPD, ldp_address_family_ipv4, ldp_address_family_ipv4_cmd,
	"address-family ipv4",
	"Configure Address Family and its parameters\n"
	"IPv4\n")
{
	vty->node = LDP_IPV4_NODE;
	return CMD_SUCCESS;
}

DEFUNSH(VTYSH_LDPD, ldp_address_family_ipv6, ldp_address_family_ipv6_cmd,
	"address-family ipv6",
	"Configure Address Family and its parameters\n"
	"IPv6\n")
{
	vty->node = LDP_IPV6_NODE;
	return CMD_SUCCESS;
}

DEFUNSH(VTYSH_LDPD, ldp_exit_address_family, ldp_exit_address_family_cmd,
	"exit-address-family", "Exit from Address Family configuration mode\n")
{
	if (vty->node == LDP_IPV4_NODE || vty->node == LDP_IPV6_NODE)
		vty->node = LDP_NODE;
	return CMD_SUCCESS;
}

DEFUNSH(VTYSH_LDPD, ldp_interface_ifname, ldp_interface_ifname_cmd,
	"interface IFNAME",
	"Enable LDP on an interface and enter interface submode\n"
	"Interface's name\n")
{
	switch (vty->node) {
	case LDP_IPV4_NODE:
		vty->node = LDP_IPV4_IFACE_NODE;
		break;
	case LDP_IPV6_NODE:
		vty->node = LDP_IPV6_IFACE_NODE;
		break;
	default:
		break;
	}

	return CMD_SUCCESS;
}

DEFUNSH(VTYSH_LDPD, ldp_l2vpn_word_type_vpls, ldp_l2vpn_word_type_vpls_cmd,
	"l2vpn WORD type vpls",
	"Configure l2vpn commands\n"
	"L2VPN name\n"
	"L2VPN type\n"
	"Virtual Private LAN Service\n")
{
	vty->node = LDP_L2VPN_NODE;
	return CMD_SUCCESS;
}

DEFUNSH(VTYSH_LDPD, ldp_member_pseudowire_ifname,
	ldp_member_pseudowire_ifname_cmd, "member pseudowire IFNAME",
	"L2VPN member configuration\n"
	"Pseudowire interface\n"
	"Interface's name\n")
{
	vty->node = LDP_PSEUDOWIRE_NODE;
	return CMD_SUCCESS;
}
#endif

DEFUNSH(VTYSH_MGMTD, router_isis, router_isis_cmd,
	"router isis WORD [vrf NAME]",
	ROUTER_STR
	"ISO IS-IS\n"
	"ISO Routing area tag\n" VRF_CMD_HELP_STR)
{
	vty->node = ISIS_NODE;
	return CMD_SUCCESS;
}

DEFUNSH(VTYSH_MGMTD, isis_flex_algo, isis_flex_algo_cmd, "flex-algo (128-255)",
	"Flexible Algorithm\n"
	"Flexible Algorithm Number\n")
{
	vty->node = ISIS_FLEX_ALGO_NODE;
	return CMD_SUCCESS;
}

DEFUNSH(VTYSH_MGMTD, isis_srv6_enable, isis_srv6_enable_cmd,
	"segment-routing srv6",
	SR_STR
	"Enable Segment Routing over IPv6 (SRv6)\n")
{
	vty->node = ISIS_SRV6_NODE;
	return CMD_SUCCESS;
}

DEFUNSH(VTYSH_MGMTD, isis_srv6_node_msd, isis_srv6_node_msd_cmd,
       "node-msd",
	"Segment Routing over IPv6 (SRv6) Maximum SRv6 SID Depths\n")
{
	vty->node = ISIS_SRV6_NODE_MSD_NODE;
	return CMD_SUCCESS;
}

#ifdef HAVE_FABRICD
DEFUNSH(VTYSH_FABRICD, router_openfabric, router_openfabric_cmd, "router openfabric WORD",
	ROUTER_STR
	"OpenFabric routing protocol\n"
	"ISO Routing area tag\n")
{
	vty->node = OPENFABRIC_NODE;
	return CMD_SUCCESS;
}
#endif /* HAVE_FABRICD */

DEFUNSH(VTYSH_SR | VTYSH_MGMTD, segment_routing, segment_routing_cmd,
	"segment-routing",
	"Configure segment routing\n")
{
	vty->node = SEGMENT_ROUTING_NODE;
	return CMD_SUCCESS;
}

#if defined (HAVE_PATHD)
DEFUNSH(VTYSH_PATHD, sr_traffic_eng, sr_traffic_eng_cmd,
	"traffic-eng",
	"Configure SR traffic engineering\n")
{
	vty->node = SR_TRAFFIC_ENG_NODE;
	return CMD_SUCCESS;
}

DEFUNSH(VTYSH_PATHD, srte_segment_list, srte_segment_list_cmd,
	"segment-list WORD$name",
	"Segment List\n"
	"Segment List Name\n")
{
	vty->node = SR_SEGMENT_LIST_NODE;
	return CMD_SUCCESS;
}

DEFUNSH(VTYSH_PATHD, srte_policy, srte_policy_cmd,
	"policy color (0-4294967295) endpoint <A.B.C.D|X:X::X:X>",
	"Segment Routing Policy\n"
	"SR Policy color\n"
	"SR Policy color value\n"
	"SR Policy endpoint\n"
	"SR Policy endpoint IPv4 address\n"
	"SR Policy endpoint IPv6 address\n")
{
	vty->node = SR_POLICY_NODE;
	return CMD_SUCCESS;
}

DEFUNSH(VTYSH_PATHD, srte_policy_candidate_dyn_path,
	srte_policy_candidate_dyn_path_cmd,
	"candidate-path preference (0-4294967295) name WORD dynamic",
	"Segment Routing Policy Candidate Path\n"
	"Segment Routing Policy Candidate Path Preference\n"
	"Administrative Preference\n"
	"Segment Routing Policy Candidate Path Name\n"
	"Symbolic Name\n"
	"Dynamic Path\n")
{
	vty->node = SR_CANDIDATE_DYN_NODE;
	return CMD_SUCCESS;
}

DEFUNSH(VTYSH_PATHD, pcep, pcep_cmd,
	"pcep",
	"Configure SR pcep\n")
{
	vty->node = PCEP_NODE;
	return CMD_SUCCESS;
}

DEFUNSH(VTYSH_PATHD, pcep_cli_pcc, pcep_cli_pcc_cmd,
	"pcc",
	"PCC configuration\n")
{
	vty->node = PCEP_PCC_NODE;
	return CMD_SUCCESS;
}

DEFUNSH(VTYSH_PATHD, pcep_cli_pce, pcep_cli_pce_cmd,
	"pce WORD",
	"PCE configuration\n"
	"Peer name\n")
{
	vty->node = PCEP_PCE_NODE;
	return CMD_SUCCESS;
}

DEFUNSH(VTYSH_PATHD, pcep_cli_pcep_pce_config, pcep_cli_pcep_pce_config_cmd,
	"pce-config WORD",
	"PCEP peer Configuration Group\n"
	"PCEP peer Configuration Group name\n")
{
	vty->node = PCEP_PCE_CONFIG_NODE;
	return CMD_SUCCESS;
}

#endif /* HAVE_PATHD */

/* max value is EXT_ADMIN_GROUP_MAX_POSITIONS - 1 */
DEFUNSH(VTYSH_AFFMAP, affinity_map, vtysh_affinity_map_cmd,
	"affinity-map NAME bit-position (0-1023)",
	"Affinity map configuration\n"
	"Affinity attribute name\n"
	"Bit position for affinity attribute value\n"
	"Bit position\n")
{
	return CMD_SUCCESS;
}

/* max value is EXT_ADMIN_GROUP_MAX_POSITIONS - 1 */
DEFUNSH(VTYSH_AFFMAP, no_affinity_map, vtysh_no_affinity_map_cmd,
	"no affinity-map NAME$name [bit-position (0-1023)$position]",
	NO_STR
	"Affinity map configuration\n"
	"Affinity attribute name\n"
	"Bit position for affinity attribute value\n"
	"Bit position\n")
{
	return CMD_SUCCESS;
}

#ifdef HAVE_PBRD
DEFUNSH(VTYSH_PBRD, vtysh_pbr_map, vtysh_pbr_map_cmd,
	"pbr-map PBRMAP seq (1-700)",
	"Create pbr-map or enter pbr-map command mode\n"
	"The name of the PBR MAP\n"
	"Sequence to insert to/delete from existing pbr-map entry\n"
	"Sequence number\n")
{
	vty->node = PBRMAP_NODE;
	return CMD_SUCCESS;
}

DEFSH(VTYSH_PBRD, vtysh_no_pbr_map_cmd, "no pbr-map PBRMAP [seq (1-700)]",
	NO_STR
	"Delete pbr-map\n"
	"The name of  the PBR MAP\n"
	"Sequence to delete from existing pbr-map entry\n"
	"Sequence number\n")
#endif /* HAVE_PBRD */

#ifdef HAVE_PIMD
DEFUNSH(VTYSH_PIMD, router_pim, router_pim_cmd,
	"router pim [vrf NAME]",
	ROUTER_STR
	"Start PIM configuration\n"
	VRF_CMD_HELP_STR)
{
	vty->node = PIM_NODE;
	return CMD_SUCCESS;
}
#endif /* HAVE_PIMD */

#ifdef HAVE_PIM6D
DEFUNSH(VTYSH_PIM6D, router_pim6, router_pim6_cmd,
	"router pim6 [vrf NAME]",
	ROUTER_STR
	"Start PIMv6 configuration\n"
	VRF_CMD_HELP_STR)
{
	vty->node = PIM6_NODE;
	return CMD_SUCCESS;
}
#endif /* HAVE_PIM6D*/

DEFUNSH(VTYSH_ALL, vtysh_line_vty, vtysh_line_vty_cmd, "line vty",
	"Configure a terminal line\n"
	"Virtual terminal\n")
{
	vty->node = VTY_NODE;
	return CMD_SUCCESS;
}

DEFUNSH(VTYSH_REALLYALL, vtysh_enable, vtysh_enable_cmd, "enable",
	"Turn on privileged mode command\n")
{
	vty->node = ENABLE_NODE;
	return CMD_SUCCESS;
}

DEFUNSH(VTYSH_REALLYALL, vtysh_disable, vtysh_disable_cmd, "disable",
	"Turn off privileged mode command\n")
{
	if (vty->node == ENABLE_NODE)
		vty->node = VIEW_NODE;
	return CMD_SUCCESS;
}

DEFUNSH(VTYSH_REALLYALL, vtysh_config_terminal, vtysh_config_terminal_cmd,
	"configure [terminal]",
	"Configuration from vty interface\n"
	"Configuration terminal\n")
{
	vty->node = CONFIG_NODE;
	return CMD_SUCCESS;
}

static int vtysh_exit(struct vty *vty)
{
	struct cmd_node *cnode = vector_lookup(cmdvec, vty->node);

	if (vty->node == VIEW_NODE || vty->node == ENABLE_NODE)
		exit(0);
	if (cnode->node_exit)
		cnode->node_exit(vty);
	if (cnode->parent_node)
		vty->node = cnode->parent_node;

	return CMD_SUCCESS;
}

DEFUNSH(VTYSH_REALLYALL, vtysh_exit_all, vtysh_exit_all_cmd, "exit",
	"Exit current mode and down to previous mode\n")
{
	return vtysh_exit(vty);
}

DEFUNSH(VTYSH_REALLYALL, vtysh_quit_all, vtysh_quit_all_cmd, "quit",
	"Exit current mode and down to previous mode\n")
{
	return vtysh_exit_all(self, vty, argc, argv);
}

DEFUNSH(VTYSH_VRF, exit_vrf_config, exit_vrf_config_cmd, "exit-vrf",
	"Exit from VRF configuration mode\n")
{
	if (vty->node == VRF_NODE)
		vty->node = CONFIG_NODE;
	return CMD_SUCCESS;
}

DEFUNSH(VTYSH_ZEBRA | VTYSH_MGMTD, exit_srv6_config, exit_srv6_config_cmd, "exit",
	"Exit from SRv6 configuration mode\n")
{
	if (vty->node == SRV6_NODE)
		vty->node = SEGMENT_ROUTING_NODE;
	return CMD_SUCCESS;
}

DEFUNSH(VTYSH_ZEBRA, exit_srv6_locs_config, exit_srv6_locs_config_cmd, "exit",
	"Exit from SRv6-locator configuration mode\n")
{
	if (vty->node == SRV6_LOCS_NODE)
		vty->node = SRV6_NODE;
	return CMD_SUCCESS;
}

DEFUNSH(VTYSH_MGMTD, exit_srv6_sids_config, exit_srv6_sids_config_cmd, "exit",
	"Exit from SRv6-SIDs configuration mode\n")
{
	if (vty->node == SRV6_SIDS_NODE)
		vty->node = SRV6_NODE;
	return CMD_SUCCESS;
}

DEFUNSH(VTYSH_ZEBRA, exit_srv6_loc_config, exit_srv6_loc_config_cmd, "exit",
	"Exit from SRv6-locators configuration mode\n")
{
	if (vty->node == SRV6_LOC_NODE)
		vty->node = SRV6_LOCS_NODE;
	return CMD_SUCCESS;
}

DEFUNSH(VTYSH_ZEBRA, exit_srv6_encap, exit_srv6_encap_cmd, "exit",
	"Exit from SRv6-encapsulation configuration mode\n")
{
	if (vty->node == SRV6_ENCAP_NODE)
		vty->node = SRV6_NODE;
	return CMD_SUCCESS;
}

DEFUNSH(VTYSH_ZEBRA, exit_srv6_sid_formats, exit_srv6_sid_formats_cmd, "exit",
	"Exit from SRv6 SID formats configuration mode\n")
{
	if (vty->node == SRV6_SID_FORMATS_NODE)
		vty->node = SRV6_NODE;
	return CMD_SUCCESS;
}

DEFUNSH(VTYSH_ZEBRA, exit_srv6_sid_format, exit_srv6_sid_format_cmd,
	"exit", "Exit from SRv6 SID format configuration mode\n")
{
	if (vty->node == SRV6_SID_FORMAT_USID_F3216_NODE ||
	    vty->node == SRV6_SID_FORMAT_USID_F4816_NODE ||
	    vty->node == SRV6_SID_FORMAT_UNCOMPRESSED_F4024_NODE)
		vty->node = SRV6_SID_FORMATS_NODE;
	return CMD_SUCCESS;
}

#ifdef HAVE_PBRD
DEFUNSH(VTYSH_PBRD, vtysh_exit_pbr_map, vtysh_exit_pbr_map_cmd, "exit",
	"Exit current mode and down to previous mode\n")
{
	return vtysh_exit(vty);
}

DEFUNSH(VTYSH_PBRD, vtysh_quit_pbr_map, vtysh_quit_pbr_map_cmd, "quit",
	"Exit current mode and down to previous mode\n")
{
	return vtysh_exit_pbr_map(self, vty, argc, argv);
}
#endif /* HAVE_PBRD */

#ifdef HAVE_OSPFD
DEFUNSH(VTYSH_OSPFD, vtysh_exit_ospfd, vtysh_exit_ospfd_cmd, "exit",
	"Exit current mode and down to previous mode\n")
{
	return vtysh_exit(vty);
}

DEFUNSH(VTYSH_OSPFD, vtysh_quit_ospfd, vtysh_quit_ospfd_cmd, "quit",
	"Exit current mode and down to previous mode\n")
{
	return vtysh_exit_ospfd(self, vty, argc, argv);
}
#endif /* HAVE_OSPFD */



#ifdef HAVE_OSPF6D
DEFUNSH(VTYSH_OSPF6D, vtysh_exit_ospf6d, vtysh_exit_ospf6d_cmd, "exit",
	"Exit current mode and down to previous mode\n")
{
	return vtysh_exit(vty);
}

DEFUNSH(VTYSH_OSPF6D, vtysh_quit_ospf6d, vtysh_quit_ospf6d_cmd, "quit",
	"Exit current mode and down to previous mode\n")
{
	return vtysh_exit_ospf6d(self, vty, argc, argv);
}
#endif /* HAVE_OSPF6D */

#if defined(HAVE_LDPD)
DEFUNSH(VTYSH_LDPD, vtysh_exit_ldpd, vtysh_exit_ldpd_cmd, "exit",
	"Exit current mode and down to previous mode\n")
{
	return vtysh_exit(vty);
}

ALIAS(vtysh_exit_ldpd, vtysh_quit_ldpd_cmd, "quit",
      "Exit current mode and down to previous mode\n")
#endif

DEFUNSH(VTYSH_MGMTD, vtysh_exit_isisd, vtysh_exit_isisd_cmd, "exit",
	"Exit current mode and down to previous mode\n")
{
	return vtysh_exit(vty);
}

DEFUNSH(VTYSH_MGMTD, vtysh_quit_isisd, vtysh_quit_isisd_cmd, "quit",
	"Exit current mode and down to previous mode\n")
{
	return vtysh_exit_isisd(self, vty, argc, argv);
}

DEFUNSH(VTYSH_MGMTD, vtysh_exit_isis_flex_algo, vtysh_exit_isis_flex_algo_cmd,
	"exit", "Exit current mode and down to previous mode\n")
{
	return vtysh_exit(vty);
}

DEFUNSH(VTYSH_MGMTD, vtysh_quit_isis_flex_algo, vtysh_quit_isis_flex_algo_cmd,
	"quit", "Exit current mode and down to previous mode\n")
{
	return vtysh_exit_isisd(self, vty, argc, argv);
}

DEFUNSH(VTYSH_MGMTD, vtysh_exit_isis_srv6_enable, vtysh_exit_isis_srv6_enable_cmd,
	"exit", "Exit current mode and down to previous mode\n")
{
	return vtysh_exit_isisd(self, vty, argc, argv);
}

DEFUNSH(VTYSH_MGMTD, vtysh_quit_isis_srv6_enable, vtysh_quit_isis_srv6_enable_cmd,
	"quit", "Exit current mode and down to previous mode\n")
{
	return vtysh_exit_isisd(self, vty, argc, argv);
}

DEFUNSH(VTYSH_MGMTD, vtysh_exit_isis_srv6_node_msd, vtysh_exit_isis_srv6_node_msd_cmd,
	"exit", "Exit current mode and down to previous mode\n")
{
	return vtysh_exit(vty);
}

DEFUNSH(VTYSH_MGMTD, vtysh_quit_isis_srv6_node_msd, vtysh_quit_isis_srv6_node_msd_cmd,
	"quit", "Exit current mode and down to previous mode\n")
{
	return vtysh_exit_isisd(self, vty, argc, argv);
}

#ifdef HAVE_FABRICD
DEFUNSH(VTYSH_FABRICD, vtysh_exit_fabricd, vtysh_exit_fabricd_cmd, "exit",
	"Exit current mode and down to previous mode\n")
{
	return vtysh_exit(vty);
}

DEFUNSH(VTYSH_FABRICD, vtysh_quit_fabricd, vtysh_quit_fabricd_cmd, "quit",
	"Exit current mode and down to previous mode\n")
{
	return vtysh_exit_fabricd(self, vty, argc, argv);
}
#endif /* HAVE_FABRICD */

DEFUNSH(VTYSH_SR | VTYSH_MGMTD, vtysh_exit_sr, vtysh_exit_sr_cmd, "exit",
	"Exit current mode and down to previous mode\n")
{
	return vtysh_exit(vty);
}

DEFUNSH(VTYSH_SR | VTYSH_MGMTD, vtysh_quit_sr, vtysh_quit_sr_cmd, "quit",
	"Exit current mode and down to previous mode\n")
{
	return vtysh_exit(vty);
}

#if defined(HAVE_PATHD)
DEFUNSH(VTYSH_PATHD, vtysh_exit_pathd, vtysh_exit_pathd_cmd, "exit",
	"Exit current mode and down to previous mode\n")
{
	return vtysh_exit(vty);
}

DEFUNSH(VTYSH_PATHD, vtysh_quit_pathd, vtysh_quit_pathd_cmd, "quit",
	"Exit current mode and down to previous mode\n")
{
	return vtysh_exit_pathd(self, vty, argc, argv);
}
#endif /* HAVE_PATHD */

#ifdef HAVE_PIMD
DEFUNSH(VTYSH_PIMD, vtysh_exit_pimd, vtysh_exit_pimd_cmd, "exit",
	"Exit current mode and down to previous mode\n")
{
	return vtysh_exit(vty);
}

DEFUNSH(VTYSH_PIMD, vtysh_quit_pimd, vtysh_quit_pimd_cmd, "quit",
	"Exit current mode and down to previous mode\n")
{
	return vtysh_exit_pimd(self, vty, argc, argv);
}
#endif /* HAVE_PIMD */

#ifdef HAVE_PIM6D
DEFUNSH(VTYSH_PIM6D, vtysh_exit_pim6d, vtysh_exit_pim6d_cmd, "exit",
	"Exit current mode and down to previous mode\n")
{
	return vtysh_exit(vty);
}

DEFUNSH(VTYSH_PIM6D, vtysh_quit_pim6d, vtysh_quit_pim6d_cmd, "quit",
	"Exit current mode and down to previous mode\n")
{
	return vtysh_exit_pim6d(self, vty, argc, argv);
}
#endif /* HAVE_PIM6D */

DEFUNSH(VTYSH_ALL, vtysh_exit_line_vty, vtysh_exit_line_vty_cmd, "exit",
	"Exit current mode and down to previous mode\n")
{
	return vtysh_exit(vty);
}

DEFUNSH(VTYSH_ALL, vtysh_quit_line_vty, vtysh_quit_line_vty_cmd, "quit",
	"Exit current mode and down to previous mode\n")
{
	return vtysh_exit_line_vty(self, vty, argc, argv);
}

DEFUNSH(VTYSH_INTERFACE, vtysh_interface, vtysh_interface_cmd,
	"interface IFNAME [vrf NAME]",
	"Select an interface to configure\n"
	"Interface's name\n" VRF_CMD_HELP_STR)
{
	vty->node = INTERFACE_NODE;
	return CMD_SUCCESS;
}

DEFUNSH(VTYSH_NH_GROUP,
	vtysh_nexthop_group, vtysh_nexthop_group_cmd,
	"nexthop-group NHGNAME",
	"Nexthop Group configuration\n"
	"Name of the Nexthop Group\n")
{
	vty->node = NH_GROUP_NODE;
	return CMD_SUCCESS;
}

DEFSH(VTYSH_NH_GROUP, vtysh_no_nexthop_group_cmd,
      "no nexthop-group NHGNAME",
      NO_STR
      "Nexthop Group Configuration\n"
      "Name of the Nexthop Group\n")

DEFUNSH(VTYSH_VRF, vtysh_vrf, vtysh_vrf_cmd, "vrf NAME",
	"Select a VRF to configure\n"
	"VRF's name\n")
{
	vty->node = VRF_NODE;
	return CMD_SUCCESS;
}

DEFUNSH(VTYSH_VRF, vtysh_exit_vrf, vtysh_exit_vrf_cmd, "exit",
	"Exit current mode and down to previous mode\n")
{
	return vtysh_exit(vty);
}

DEFUNSH(VTYSH_VRF, vtysh_quit_vrf, vtysh_quit_vrf_cmd, "quit",
	"Exit current mode and down to previous mode\n")
{
	return vtysh_exit_vrf(self, vty, argc, argv);
}

DEFUNSH(VTYSH_NH_GROUP,
	vtysh_exit_nexthop_group, vtysh_exit_nexthop_group_cmd,
	"exit", "Exit current mode and down to previous mode\n")
{
	return vtysh_exit(vty);
}

DEFUNSH(VTYSH_NH_GROUP,
	vtysh_quit_nexthop_group, vtysh_quit_nexthop_group_cmd,
	"quit", "Exit current mode and down to previous mode\n")
{
	return vtysh_exit_nexthop_group(self, vty, argc, argv);
}

DEFUNSH(VTYSH_INTERFACE, vtysh_exit_interface, vtysh_exit_interface_cmd, "exit",
	"Exit current mode and down to previous mode\n")
{
	return vtysh_exit(vty);
}

DEFUNSH(VTYSH_INTERFACE, vtysh_quit_interface, vtysh_quit_interface_cmd, "quit",
	"Exit current mode and down to previous mode\n")
{
	return vtysh_exit_interface(self, vty, argc, argv);
}

static char *do_prepend(struct vty *vty, struct cmd_token **argv, int argc)
{
	const char *argstr[argc + 1];
	int i, off = 0;

	if (vty->node != VIEW_NODE) {
		off = 1;
		argstr[0] = "do";
	}

	for (i = 0; i < argc; i++)
		argstr[i + off] = argv[i]->arg;

	return frrstr_join(argstr, argc + off, " ");
}

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wformat-nonliteral"
/* 'headline' is a format string with a %s for the daemon name
 *
 * Also for some reason GCC emits the warning on the end of the function
 * (optimization maybe?) rather than on the vty_out line, so this pragma
 * wraps the entire function rather than just the vty_out line.
 */

static int show_per_daemon(struct vty *vty, struct cmd_token **argv, int argc,
			   const char *headline)
{
	unsigned int i;
	int ret = CMD_SUCCESS, answer;
	unsigned int mask = vtysh_client_flags() & ~vtysh_deliver_excluded;
	bool answered = false;
	char *line = do_prepend(vty, argv, argc);

	for (i = 0; i < array_size(vtysh_client); i++)
		if (vtysh_client[i].fd >= 0 || vtysh_client[i].next) {
			vty_out(vty, headline, vtysh_client[i].name);
			answered |= vtysh_client_ask(&vtysh_client[i], line, &answer);
			ret = vtysh_asked_add(ret, answer);
			vty_out(vty, "\n");
		}
	if (!answered && mask) {
		vtysh_say_no_daemon(mask, line, "");
		ret = CMD_WARNING_CONFIG_FAILED;
	}

	XFREE(MTYPE_TMP, line);

	return ret;
}
#pragma GCC diagnostic pop

static int show_one_daemon(struct vty *vty, struct cmd_token **argv, int argc,
			   const char *name)
{
	int ret;
	char *line = do_prepend(vty, argv, argc);

	ret = vtysh_client_execute_name(name, line);

	XFREE(MTYPE_TMP, line);

	return ret;
}

DEFUN (vtysh_show_event_timer,
       vtysh_show_event_timer_cmd,
       "show event timers",
       SHOW_STR
       "Event information\n"
       "Show all timers and how long they have in the system\n")
{
	return show_per_daemon(vty, argv, argc, "Event timers for %s:\n");
}

DEFUN (vtysh_show_event_poll,
       vtysh_show_event_poll_cmd,
       "show event poll",
       SHOW_STR
       "Event information\n"
       "Event Poll Information\n")
{
	return show_per_daemon(vty, argv, argc, "Event statistics for %s:\n");
}

DEFUN (vtysh_show_event,
       vtysh_show_event_cpu_cmd,
       "show event cpu [FILTER]",
       SHOW_STR
       "Event information\n"
       "Event CPU usage\n"
       "Display filter (rwtexb)\n")
{
	return show_per_daemon(vty, argv, argc, "Event statistics for %s:\n");
}

DEFUN (vtysh_show_work_queues,
       vtysh_show_work_queues_cmd,
       "show work-queues",
       SHOW_STR
       "Work Queue information\n")
{
	return show_per_daemon(vty, argv, argc,
			       "Work queue statistics for %s:\n");
}

DEFUN (vtysh_show_work_queues_daemon,
       vtysh_show_work_queues_daemon_cmd,
       "show work-queues " DAEMONS_LIST,
       SHOW_STR
       "Work Queue information\n"
       DAEMONS_STR)
{
	return show_one_daemon(vty, argv, argc - 1, argv[argc - 1]->text);
}

DEFUNSH(VTYSH_MGMTD, vtysh_link_params, vtysh_link_params_cmd, "link-params",
	LINK_PARAMS_STR)
{
	vty->node = LINK_PARAMS_NODE;
	return CMD_SUCCESS;
}

DEFUNSH_HIDDEN(VTYSH_MGMTD, no_link_params_enable, no_link_params_enable_cmd,
	       "no enable", NO_STR "Disable link parameters on this interface\n")
{
	if (vty->node == LINK_PARAMS_NODE)
		vty->node = INTERFACE_NODE;
	return CMD_SUCCESS;
}

DEFUNSH(VTYSH_MGMTD, exit_link_params, exit_link_params_cmd, "exit-link-params",
	"Exit from Link Params configuration node\n")
{
	if (vty->node == LINK_PARAMS_NODE)
		vty->node = INTERFACE_NODE;
	return CMD_SUCCESS;
}

DEFUNSH(VTYSH_MGMTD, vtysh_exit_link_params, vtysh_exit_link_params_cmd, "exit",
	"Exit current mode and down to previous mode\n")
{
	if (vty->node == LINK_PARAMS_NODE)
		vty->node = INTERFACE_NODE;
	return CMD_SUCCESS;
}

DEFUNSH(VTYSH_MGMTD, vtysh_quit_link_params, vtysh_quit_link_params_cmd, "quit",
	"Exit current mode and down to previous mode\n")
{
	return vtysh_exit_link_params(self, vty, argc, argv);
}

DEFUNSH_HIDDEN (0x00,
                vtysh_debug_all,
                vtysh_debug_all_cmd,
                "[no] debug all",
                NO_STR
                DEBUG_STR
                "Toggle all debugs on or off\n")
{
	return CMD_SUCCESS;
}

DEFUN (vtysh_show_debugging,
       vtysh_show_debugging_cmd,
       "show debugging",
       SHOW_STR
       DEBUG_STR)
{
	return show_per_daemon(vty, argv, argc, "");
}

DEFUN (vtysh_show_debugging_hashtable,
       vtysh_show_debugging_hashtable_cmd,
       "show debugging hashtable [statistics]",
       SHOW_STR
       DEBUG_STR
       "Statistics about hash tables\n"
       "Statistics about hash tables\n")
{
	bool stats = strmatch(argv[argc - 1]->text, "statistics");

	vty_out(vty, "\n");
	vty_out(vty,
		"Load factor (LF) - average number of elements across all buckets\n");
	vty_out(vty,
		"Full load factor (FLF) - average number of elements across full buckets\n\n");
	vty_out(vty,
		"Standard deviation (SD) is calculated for both the LF and FLF\n");
	vty_out(vty,
		"and indicates the typical deviation of bucket chain length\n");
	vty_out(vty, "from the value in the corresponding load factor.\n\n");

	return show_per_daemon(vty, argv, stats ? argc - 1 : argc,
			       "Hashtable statistics for %s:\n");
}

DEFUN (vtysh_show_error_code,
       vtysh_show_error_code_cmd,
       "show error <(1-4294967296)|all> [json]",
       SHOW_STR
       "Information on errors\n"
       "Error code to get info about\n"
       "Information on all errors\n"
       JSON_STR)
{
	uint32_t arg = 0;

	if (!strmatch(argv[2]->text, "all"))
		arg = strtoul(argv[2]->arg, NULL, 10);

	/* If it's not a shared code, send it to all the daemons */
	if (arg < LIB_FERR_START || arg > LIB_FERR_END) {
		return show_per_daemon(vty, argv, argc, "");
		/* Otherwise, print it ourselves to avoid duplication */
	} else {
		bool json = strmatch(argv[argc - 1]->text, "json");

		if (!strmatch(argv[2]->text, "all"))
			arg = strtoul(argv[2]->arg, NULL, 10);

		log_ref_display(vty, arg, json);
	}

	return CMD_SUCCESS;
}

/* Northbound. */
DEFUN (show_config_running,
       show_config_running_cmd,
       "show configuration running\
          [<json|xml> [translate WORD]]\
          [with-defaults] " DAEMONS_LIST,
       SHOW_STR
       "Configuration information\n"
       "Running configuration\n"
       "Change output format to JSON\n"
       "Change output format to XML\n"
       "Translate output\n"
       "YANG module translator\n"
       "Show default values\n"
       DAEMONS_STR)
{
	return show_one_daemon(vty, argv, argc - 1, argv[argc - 1]->text);
}

DEFUN (show_yang_operational_data,
       show_yang_operational_data_cmd,
       "show yang operational-data XPATH\
         [{\
	   format <json|xml>\
	   |translate WORD\
	   |with-config\
	 }] " DAEMONS_LIST,
       SHOW_STR
       "YANG information\n"
       "Show YANG operational data\n"
       "XPath expression specifying the YANG data path\n"
       "Set the output format\n"
       "JavaScript Object Notation\n"
       "Extensible Markup Language\n"
       "Translate operational data\n"
       "YANG module translator\n"
       "Merge configuration data\n"
       DAEMONS_STR)
{
	return show_one_daemon(vty, argv, argc - 1, argv[argc - 1]->text);
}

DEFUN(show_yang_module, show_yang_module_cmd,
      "show yang module [module-translator WORD] " DAEMONS_LIST,
      SHOW_STR
      "YANG information\n"
      "Show loaded modules\n"
      "YANG module translator\n"
      "YANG module translator\n" DAEMONS_STR)
{
	return show_one_daemon(vty, argv, argc - 1, argv[argc - 1]->text);
}

DEFUN(show_yang_module_detail, show_yang_module_detail_cmd,
      "show yang module\
          [module-translator WORD]\
          WORD <compiled|summary|tree|yang|yin> " DAEMONS_LIST,
      SHOW_STR
      "YANG information\n"
      "Show loaded modules\n"
      "YANG module translator\n"
      "YANG module translator\n"
      "Module name\n"
      "Display compiled module in YANG format\n"
      "Display summary information about the module\n"
      "Display module in the tree (RFC 8340) format\n"
      "Display module in the YANG format\n"
      "Display module in the YIN format\n" DAEMONS_STR)
{
	return show_one_daemon(vty, argv, argc - 1, argv[argc - 1]->text);
}


DEFUNSH(VTYSH_ALL, debug_nb,
	debug_nb_cmd,
	"[no] debug northbound\
	   [<\
	    callbacks [{configuration|state|rpc|notify}]\
	    |notifications\
	    |events\
	    |libyang\
	   >]",
	NO_STR
	DEBUG_STR
	"Northbound debugging\n"
	"Callbacks\n"
	"Configuration\n"
	"State\n"
	"RPC\n"
	"Notifications\n"
	"Notifications\n"
	"Events\n"
	"libyang debugging\n")
{
	return CMD_SUCCESS;
}

DEFUN (vtysh_show_history,
       vtysh_show_history_cmd,
       "show history",
       SHOW_STR
       "The list of commands stored in history\n")
{
	HIST_ENTRY **hlist = history_list();
	int i = 0;

	while (hlist[i]) {
		vty_out(vty, "%s\n", hlist[i]->line);
		i++;
	}
	return CMD_SUCCESS;
}

/*
 * The process name of a client in a show that collates daemons: its
 * socket's name without ".vty" for an instance (ospfd-1), else the daemon's.
 */
static void vtysh_client_procname(const struct vtysh_client *client, char *buf, size_t len)
{
	const char *base = strrchr(client->path, '/');
	char *ext;

	if (!client->path[0]) {
		strlcpy(buf, client->name, len);
		return;
	}
	strlcpy(buf, base ? base + 1 : client->path, len);
	ext = strstr(buf, ".vty");
	if (ext)
		*ext = '\0';
}

/*
 * Send command_line to every connected process of the daemons that have a
 * flag of flags (all when 0) or are named daemon, each instance of a daemon
 * one process. With json, collate their answers into one object keyed by
 * process name. The status of the command: it fails when none of the daemons
 * is there to answer.
 */
static int show_collate_send(int flags, const char *daemon, const char *command_line, bool json)
{
	struct vtysh_client *client;
	char procname[MAXPATHLEN];
	int ret = CMD_SUCCESS;
	unsigned int mask = 0;
	bool first = true;
	unsigned int i;

	if (json)
		vty_out(gvty, "{");

	for (i = 0; i < array_size(vtysh_client); i++) {
		if (flags && !CHECK_FLAG(vtysh_client[i].flag, flags))
			continue;
		if (daemon && !strmatch(daemon, vtysh_client[i].name))
			continue;

		mask |= vtysh_client[i].flag;
		for (client = &vtysh_client[i]; client; client = client->next) {
			int answer;

			if (client->fd < 0)
				continue;
			if (json) {
				vtysh_client_procname(client, procname, sizeof(procname));
				vty_out(gvty, "%s\"%s\":", first ? "" : ",", procname);
			}
			first = false;
			answer = vtysh_send_conn(client, command_line, VTYSH_SEND_QUERY, false,
						 NULL, NULL, NULL);
			vtysh_error_daemon(client->name, answer, command_line);
			ret = vtysh_asked_add(ret, answer);
		}
	}

	if (json)
		vty_out(gvty, "}\n");

	mask &= ~vtysh_deliver_excluded;
	if (first && mask) {
		vtysh_say_no_daemon(mask, command_line, "");
		return CMD_WARNING_CONFIG_FAILED;
	}
	return ret;
}

/* A helper function that is needed because we need to send
 * the "show memory json" command to multiple daemons and
 * collate the results, especially in JSON format.
 * Without this helper, each daemon would print its own
 * JSON object, leading to invalid JSON output.
 */
static int show_collate_json_send(const char *daemon, const char *command_line)
{
	return show_collate_send(0, daemon, command_line, true);
}

/* Memory */
DEFUN (vtysh_show_memory,
       vtysh_show_memory_cmd,
       "show <memory|rcu> [" DAEMONS_LIST "] [json]",
       SHOW_STR
       "Memory statistics\n"
       "RCU (read-copy-update) statistics\n"
       DAEMONS_STR
       JSON_STR)
{
	int json_idx = 0;
	bool rcu = !strcmp(argv[1]->text, "rcu");

	/* Non JSON commands - no functional change. */
	if (!argv_find(argv, argc, "json", &json_idx)) {
		char text_buf[128];

		if (argc == 3)
			return show_one_daemon(vty, argv, argc - 1, argv[argc - 1]->text);

		snprintfrr(text_buf, sizeof(text_buf), "%s statistics for %%s:\n",
			   rcu ? "RCU" : "Memory");
		return show_per_daemon(vty, argv, argc, text_buf);
	}

	const char *cmd = rcu ? "do show rcu json" : "do show memory json";

	/* E.g., `show memory bgpd json` */
	if (argc == 4) {
		argc--;
		return show_collate_json_send(argv[argc - 1]->text, cmd);
	}
	/* E.g., `show memory json` */
	return show_collate_json_send(NULL, cmd);
}

/*
 * Support clis when using the tcmalloc lib
 */
#ifdef HAVE_TCMALLOC

DEFUN (vtysh_show_tcmalloc_stats,
       vtysh_show_tcmalloc_stats_cmd,
       "show tcmalloc stats [" DAEMONS_LIST "]",
       SHOW_STR
       "tcmalloc library info\n"
       "Show tcmalloc stats\n"
       DAEMONS_STR)
{
	if (argc == 4)
		return show_one_daemon(vty, argv, argc - 1, argv[argc - 1]->text);

	return show_per_daemon(vty, argv, argc, "tcmalloc statistics for %s:\n");
}

/* every daemon's: delivered as any daemon's line, also in a file's load */
DEFSH(VTYSH_ALL, vtysh_tcmalloc_config_cmd, "memory release rate (0-100)",
	"memory library config\n"
	"Release free memory to OS\n"
	"Set mem release rate (zero to disable)\n"
	"Set release rate (MB/sec)\n")

#endif /* HAVE_TCMALLOC */

DEFUN (vtysh_show_modules,
       vtysh_show_modules_cmd,
       "show modules",
       SHOW_STR
       "Loaded modules\n")
{
	return show_per_daemon(vty, argv, argc, "Module information for %s:\n");
}

/* Logging commands. */
DEFUN (vtysh_show_logging,
       vtysh_show_logging_cmd,
       "show logging",
       SHOW_STR
       "Show current logging configuration\n")
{
	return show_per_daemon(vty, argv, argc,
			       "Logging configuration for %s:\n");
}

DEFUNSH(VTYSH_ALL, vtysh_debug_memstats,
	vtysh_debug_memstats_cmd, "[no] debug memstats-at-exit",
	NO_STR
	"Debug\n"
	"Print memory statistics at exit\n")
{
	return CMD_SUCCESS;
}

DEFUN(vtysh_debug_uid_backtrace,
      vtysh_debug_uid_backtrace_cmd,
      "[no] debug unique-id UID backtrace",
      NO_STR
      DEBUG_STR
      "Options per individual log message, by unique ID\n"
      "Log message unique ID (XXXXX-XXXXX)\n"
      "Add backtrace to log when message is printed\n")
{
	unsigned int i, ok = 0;
	int err = CMD_SUCCESS, ret;
	const char *uid;
	char line[64];

	if (!strcmp(argv[0]->text, "no")) {
		uid = argv[3]->arg;
		snprintfrr(line, sizeof(line),
			   "no debug unique-id %s backtrace", uid);
	} else {
		uid = argv[2]->arg;
		snprintfrr(line, sizeof(line), "debug unique-id %s backtrace",
			   uid);
	}

	for (i = 0; i < array_size(vtysh_client); i++)
		if (vtysh_client[i].fd >= 0 || vtysh_client[i].next) {
			ret = vtysh_client_execute(&vtysh_client[i], line);
			switch (ret) {
			case CMD_SUCCESS:
				ok++;
				break;
			case CMD_ERR_NOTHING_TODO:
				/* ignore this daemon
				 *
				 * note this doesn't need to handle instances
				 * of the same daemon individually because
				 * the same daemon will have the same UIDs
				 */
				break;
			default:
				if (err == CMD_SUCCESS)
					err = ret;
				break;
			}
		}

	if (err == CMD_SUCCESS && !ok) {
		vty_out(vty, "%% no running daemon recognizes unique-ID %s\n",
			uid);
		err = CMD_WARNING;
	}
	return err;
}

DEFUNSH(VTYSH_ALL, vtysh_service_password_encrypt,
	vtysh_service_password_encrypt_cmd, "service password-encryption",
	"Set up miscellaneous service\n"
	"Enable encrypted passwords\n")
{
	return CMD_SUCCESS;
}

DEFUNSH(VTYSH_ALL, no_vtysh_service_password_encrypt,
	no_vtysh_service_password_encrypt_cmd, "no service password-encryption",
	NO_STR
	"Set up miscellaneous service\n"
	"Enable encrypted passwords\n")
{
	return CMD_SUCCESS;
}

DEFUNSH(VTYSH_ALL, vtysh_config_password, vtysh_password_cmd,
	"password [(8-8)] LINE",
	"Modify the terminal connection password\n"
	"Specifies a HIDDEN password will follow\n"
	"The password string\n")
{
	return CMD_SUCCESS;
}

DEFUNSH(VTYSH_ALL, no_vtysh_config_password, no_vtysh_password_cmd,
	"no password", NO_STR
	"Modify the terminal connection password\n")
{
	vty_out(vty, NO_PASSWD_CMD_WARNING);

	return CMD_SUCCESS;
}

DEFUNSH(VTYSH_ALL, vtysh_config_enable_password, vtysh_enable_password_cmd,
	"enable password [(8-8)] LINE",
	"Modify enable password parameters\n"
	"Assign the privileged level password\n"
	"Specifies a HIDDEN password will follow\n"
	"The 'enable' password string\n")
{
	return CMD_SUCCESS;
}

DEFUNSH(VTYSH_ALL, no_vtysh_config_enable_password,
	no_vtysh_enable_password_cmd, "no enable password", NO_STR
	"Modify enable password parameters\n"
	"Assign the privileged level password\n")
{
	vty_out(vty, NO_PASSWD_CMD_WARNING);

	return CMD_SUCCESS;
}

DEFUN (vtysh_write_terminal,
       vtysh_write_terminal_cmd,
       "write terminal ["DAEMONS_LIST"] [no-header]",
       "Write running configuration to memory, network, or terminal\n"
       "Write to terminal\n"
       DAEMONS_STR
       "Skip \"Building configuration...\" header\n")
{
	struct vtysh_config_parts parts = {};
	unsigned int i, broke;
	char names[256];

	if (!strcmp(argv[argc - 1]->arg, "no-header"))
		argc--;
	else {
		vty_out(vty, "Building configuration...\n");
		vty_out(vty, "\nCurrent configuration:\n");
		vty_out(vty, "!\n");
	}

	for (i = 0; i < array_size(vtysh_client); i++)
		if ((argc < 3) || (strmatch(vtysh_client[i].name, argv[2]->text)))
			vtysh_client_config_ask(&vtysh_client[i], &parts);

	/* Integrate vtysh specific configuration. */
	vty_open_pager(vty);
	vtysh_config_write();
	vtysh_config_dump();
	vty_close_pager(vty);
	vty_out(vty, "end\n");
	vtysh_config_dump_yang_section();

	/* what was shown is no configuration to compare with or to save */
	broke = vtysh_save_broke(parts.asked, parts.gave);
	if (broke) {
		vty_out(vty,
			"%% Error: %s did not give its configuration whole, it is missing above\n",
			vtysh_daemon_names(broke, names, sizeof(names)));
		return CMD_WARNING_CONFIG_FAILED;
	}
	return CMD_SUCCESS;
}

DEFUN (vtysh_show_running_config,
       vtysh_show_running_config_cmd,
       "show running-config ["DAEMONS_LIST"] [no-header]",
       SHOW_STR
       "Current operating configuration\n"
       DAEMONS_STR
       "Skip \"Building configuration...\" header\n")
{
	return vtysh_write_terminal(self, vty, argc, argv);
}

/* Room for a show of a policy or a list, the words around its name are fewer than 64. */
#define SHOW_NAME_LINE (64 + POLICY_NAME_MAX)

static int show_route_map_send(const char *route_map, bool unused, bool json)
{
	char command_line[SHOW_NAME_LINE];

	if (unused)
		snprintf(command_line, sizeof(command_line), "do show route-map-unused ");
	else
		snprintf(command_line, sizeof(command_line), "do show route-map ");

	if (route_map)
		strlcat(command_line, route_map, sizeof(command_line));
	if (json)
		strlcat(command_line, " json", sizeof(command_line));

	return show_collate_send(VTYSH_RMAP_SHOW, NULL, command_line, json);
}

DEFPY (show_route_map,
       show_route_map_cmd,
       "show route-map [WORD]$route_map [json]$json",
       SHOW_STR
       "route-map information\n"
       "route-map name\n"
       JSON_STR)
{
	return show_route_map_send(route_map, false, !!json);
}

DEFPY (show_route_map_unused,
       show_route_map_unused_cmd,
       "show route-map-unused [json]$json",
       SHOW_STR
       "unused route-map information\n"
       JSON_STR)
{
	return show_route_map_send(NULL, true, !!json);
}

static int show_prefix_list_send(afi_t afi, const char *prefix_list, enum display_type dtype,
				 bool json)
{
	char command_line[SHOW_NAME_LINE];

	if (afi == AFI_IP)
		snprintf(command_line, sizeof(command_line),
			 "do show ip prefix-list ");
	else if (afi == AFI_IP6)
		snprintf(command_line, sizeof(command_line),
			 "do show ipv6 prefix-list ");
	if (dtype == detail_display)
		strlcat(command_line, "detail ", sizeof(command_line));
	else if (dtype == summary_display)
		strlcat(command_line, "summary ", sizeof(command_line));
	if (prefix_list)
		strlcat(command_line, prefix_list, sizeof(command_line));
	if (json)
		strlcat(command_line, " json", sizeof(command_line));

	return show_collate_send(VTYSH_PREFIX_LIST_SHOW, NULL, command_line, json);
}

DEFPY (show_ip_prefix_list,
       show_ip_prefix_list_cmd,
       "show ip prefix-list [PREFIXLIST4_NAME$name] [json$uj]",
       SHOW_STR
       IP_STR
       PREFIX_LIST_STR
       "Name of a prefix list\n"
       JSON_STR)
{
	return show_prefix_list_send(AFI_IP, name, normal_display, !!uj);
}

DEFPY (show_ip_prefix_list_summary,
       show_ip_prefix_list_summary_cmd,
       "show ip prefix-list summary [PREFIXLIST4_NAME$name] [json$uj]",
       SHOW_STR
       IP_STR
       PREFIX_LIST_STR
       "Summary of prefix lists\n"
       "Name of a prefix list\n"
       JSON_STR)
{
	return show_prefix_list_send(AFI_IP, name, summary_display, !!uj);
}

DEFPY (show_ip_prefix_list_detail,
       show_ip_prefix_list_detail_cmd,
       "show ip prefix-list detail [PREFIXLIST4_NAME$name] [json$uj]",
       SHOW_STR
       IP_STR
       PREFIX_LIST_STR
       "Detail of prefix lists\n"
       "Name of a prefix list\n"
       JSON_STR)
{
	return show_prefix_list_send(AFI_IP, name, detail_display, !!uj);
}

DEFPY (show_ipv6_prefix_list,
       show_ipv6_prefix_list_cmd,
       "show ipv6 prefix-list [PREFIXLIST6_NAME$name] [json$uj]",
       SHOW_STR
       IPV6_STR
       PREFIX_LIST_STR
       "Name of a prefix list\n"
       JSON_STR)
{
	return show_prefix_list_send(AFI_IP6, name, normal_display, !!uj);
}

DEFPY (show_ipv6_prefix_list_summary,
       show_ipv6_prefix_list_summary_cmd,
       "show ipv6 prefix-list summary [PREFIXLIST6_NAME$name] [json$uj]",
       SHOW_STR
       IPV6_STR
       PREFIX_LIST_STR
       "Summary of prefix lists\n"
       "Name of a prefix list\n"
       JSON_STR)
{
	return show_prefix_list_send(AFI_IP6, name, summary_display, !!uj);
}

DEFPY (show_ipv6_prefix_list_detail,
       show_ipv6_prefix_list_detail_cmd,
       "show ipv6 prefix-list detail [PREFIXLIST6_NAME$name] [json$uj]",
       SHOW_STR
       IPV6_STR
       PREFIX_LIST_STR
       "Detail of prefix lists\n"
       "Name of a prefix list\n"
       JSON_STR)
{
	return show_prefix_list_send(AFI_IP6, name, detail_display, !!uj);
}

static int show_access_list_send(afi_t afi, const char *access_list, bool json)
{
	char command_line[128];

	if (afi == AFI_IP)
		snprintf(command_line, sizeof(command_line),
			 "do show ip access-list ");
	else if (afi == AFI_IP6)
		snprintf(command_line, sizeof(command_line),
			 "do show ipv6 access-list ");
	if (access_list)
		strlcat(command_line, access_list, sizeof(command_line));
	if (json)
		strlcat(command_line, " json", sizeof(command_line));

	return show_collate_send(VTYSH_ACCESS_LIST_SHOW, NULL, command_line, json);
}

DEFPY (show_ip_access_list,
       show_ip_access_list_cmd,
       "show ip access-list [json$uj]",
       SHOW_STR
       IP_STR
       "List IP access lists\n"
       JSON_STR)
{
	return show_access_list_send(AFI_IP, NULL, !!uj);
}

DEFPY (show_ip_access_list_name,
       show_ip_access_list_name_cmd,
       "show ip access-list ACCESSLIST4_NAME$name [json$uj]",
       SHOW_STR
       IP_STR
       "List IP access lists\n"
       "IP access-list name\n"
       JSON_STR)
{
	return show_access_list_send(AFI_IP, name, !!uj);
}

DEFPY (show_ipv6_access_list,
       show_ipv6_access_list_cmd,
       "show ipv6 access-list [json$uj]",
       SHOW_STR
       IPV6_STR
       "List IPv6 access lists\n"
       JSON_STR)
{
	return show_access_list_send(AFI_IP6, NULL, !!uj);
}

DEFPY (show_ipv6_access_list_name,
       show_ipv6_access_list_name_cmd,
       "show ipv6 access-list ACCESSLIST6_NAME$name [json$uj]",
       SHOW_STR
       IPV6_STR
       "List IPv6 access lists\n"
       "IPv6 access-list name\n"
       JSON_STR)
{
	return show_access_list_send(AFI_IP6, name, !!uj);
}

DEFUN (vtysh_integrated_config,
       vtysh_integrated_config_cmd,
       "service integrated-vtysh-config",
       "Set up miscellaneous service\n"
       "Write configuration into integrated file\n")
{
	vtysh_write_integrated = WRITE_INTEGRATED_YES;
	return CMD_SUCCESS;
}

DEFUN (no_vtysh_integrated_config,
       no_vtysh_integrated_config_cmd,
       "no service integrated-vtysh-config",
       NO_STR
       "Set up miscellaneous service\n"
       "Write configuration into integrated file\n")
{
	vtysh_write_integrated = WRITE_INTEGRATED_NO;
	return CMD_SUCCESS;
}

static void backup_config_file(const char *fbackup)
{
	char *integrate_sav = NULL;
	size_t integrate_sav_sz = strlen(fbackup) + strlen(CONF_BACKUP_EXT) + 1;

	integrate_sav = malloc(integrate_sav_sz);
	strlcpy(integrate_sav, fbackup, integrate_sav_sz);
	strlcat(integrate_sav, CONF_BACKUP_EXT, integrate_sav_sz);

	/* Move current configuration file to backup config file. */
	if (unlink(integrate_sav) != 0 && errno != ENOENT)
		vty_out(gvty, "Unlink failed for %s: %s\n", integrate_sav,
			strerror(errno));
	if (rename(fbackup, integrate_sav) != 0 && errno != ENOENT)
		vty_out(gvty, "Error renaming %s to %s: %s\n", fbackup,
			integrate_sav, strerror(errno));
	free(integrate_sav);
}

/*
 * Whether a save that has the configuration of the daemons gave would lose
 * lines of the file fp: a line that only daemons take that do not run. Each
 * such daemon is named with its first line. The file is read as a load reads
 * it, nothing of it is sent and it changes nothing here
 * (vtysh_local_capture_runs()). A line that no daemon takes is lost for no
 * daemon's sake. The YANG section is mgmtd's, which gave its own.
 */
static bool vtysh_save_loses_lines(FILE *fp, unsigned int gave)
{
	unsigned int daemons = vtysh_client_flags() & ~VTYSH_WATCHFRR;
	unsigned int named = 0, lost;
	const struct cmd_element *cmd;
	char text[VTY_BUFSIZ];
	char names[256];
	struct vty *vty;
	bool replace;
	int lineno = 0;

	vty = vty_new();
	vty->wfd = STDERR_FILENO;
	vty->type = VTY_TERM;
	vty->node = CONFIG_NODE;
	cmd_local_runs = vtysh_local_capture_runs;
	while (fgets(vty->buf, VTY_BUFSIZ, fp)) {
		lineno++;
		if (yang_config_section_is_divider(vty->buf, &replace))
			break;
		strlcpy(text, vty->buf, sizeof(text));
		if (strmatch(trim(text), "end"))
			continue;
		if (command_config_read_one_line(vty, &cmd, lineno, 1) != CMD_SUCCESS_DAEMON)
			continue;
		/* a last exit leaves the configuration, what follows is looked at too */
		if (vtysh_line_kind(cmd, vty->node) != VTYSH_SEND_LINE)
			continue;
		lost = vtysh_save_line_lost(cmd->daemon & daemons, gave);
		if (lost & ~named) {
			vty_out(gvty,
				"%% Error: %s is not running and line %d of %s is its configuration: %s\n",
				vtysh_daemon_names(lost, names, sizeof(names)), lineno, frr_config,
				trim(text));
			named |= lost;
		}
		if (cmd->func)
			(*cmd->func)(cmd, vty, 0, NULL);
	}
	cmd_local_runs = NULL;
	vty_close(vty);
	return named != 0;
}

/*
 * Whether the file may be replaced by what the daemons of parts gave. It is
 * kept, with a message, when a daemon that was asked did not answer to the
 * end, and when lines of it would be lost for want of their daemon.
 */
static bool vtysh_save_may_replace(const struct vtysh_config_parts *parts)
{
	unsigned int broke = vtysh_save_broke(parts->asked, parts->gave);
	char names[256];
	bool loses;
	FILE *fp;
	int error;

	if (broke) {
		vty_out(gvty,
			"%% Error: %s did not give its configuration whole, %s is kept as it is\n",
			vtysh_daemon_names(broke, names, sizeof(names)), frr_config);
		return false;
	}
	fp = fopen(frr_config, "r");
	if (!fp && errno == ENOENT)
		return true;
	if (!fp) {
		vty_out(gvty, "%% Error: cannot read %s (%s), it is kept as it is\n", frr_config,
			safe_strerror(errno));
		return false;
	}
	loses = vtysh_save_loses_lines(fp, parts->gave);
	error = ferror(fp) ? errno : 0;
	fclose(fp);
	if (loses)
		vty_out(gvty,
			"%% Not saved, %s is kept as it is: start the daemon, or take its lines out of the file\n",
			frr_config);
	else if (error)
		vty_out(gvty, "%% Error: cannot read %s (%s), it is kept as it is\n", frr_config,
			safe_strerror(error));
	return !loses && !error;
}

static int vtysh_write_config_file(void)
{
	struct vtysh_config_parts parts = {};
	unsigned int i;
	FILE *fp;
	int fd;
#ifdef FRR_USER
	struct passwd *pwentry;
#endif
#ifdef FRR_GROUP
	struct group *grentry;
#endif
	uid_t uid = -1;
	gid_t gid = -1;
	struct stat st;
	int err = 0;

	vty_out(gvty, "Building Configuration...\n");

	/* the file is replaced only by a configuration that is whole */
	for (i = 0; i < array_size(vtysh_client); i++)
		vtysh_client_config_ask(&vtysh_client[i], &parts);
	vtysh_config_write();
	if (!vtysh_save_may_replace(&parts)) {
		vtysh_config_discard();
		return CMD_WARNING_CONFIG_FAILED;
	}

	backup_config_file(frr_config);
	fp = fopen(frr_config, "w");
	if (fp == NULL) {
		vty_out(gvty,
			"%% Error: failed to open configuration file %s: %s\n",
			frr_config, safe_strerror(errno));
		vtysh_config_discard();
		return CMD_WARNING_CONFIG_FAILED;
	}
	fd = fileno(fp);

	gvty->of_saved = gvty->of;
	gvty->of = fp;
	vtysh_config_dump();
	vtysh_config_dump_yang_section();
	gvty->of = gvty->of_saved;

	if (fchmod(fd, CONFIGFILE_MASK) != 0) {
		printf("%% Warning: can't chmod configuration file %s: %s\n",
		       frr_config, safe_strerror(errno));
		err++;
	}

#ifdef FRR_USER
	pwentry = getpwnam(FRR_USER);
	if (pwentry)
		uid = pwentry->pw_uid;
	else {
		printf("%% Warning: could not look up user \"%s\"\n", FRR_USER);
		err++;
	}
#endif
#ifdef FRR_GROUP
	grentry = getgrnam(FRR_GROUP);
	if (grentry)
		gid = grentry->gr_gid;
	else {
		printf("%% Warning: could not look up group \"%s\"\n",
		       FRR_GROUP);
		err++;
	}
#endif

	if (!fstat(fd, &st)) {
		if (st.st_uid == uid)
			uid = -1;
		if (st.st_gid == gid)
			gid = -1;
		if ((uid != (uid_t)-1 || gid != (gid_t)-1)
		    && fchown(fd, uid, gid)) {
			printf("%% Warning: can't chown configuration file %s: %s\n",
			       frr_config, safe_strerror(errno));
			err++;
		}
	} else {
		printf("%% Warning: stat() failed on %s: %s\n", frr_config,
		       safe_strerror(errno));
		err++;
	}

	if (fflush(fp) != 0) {
		printf("%% Warning: fflush() failed on %s: %s\n", frr_config,
		       safe_strerror(errno));
		err++;
	}

	if (fsync(fd) < 0) {
		printf("%% Warning: fsync() failed on %s: %s\n", frr_config,
		       safe_strerror(errno));
		err++;
	}

	fclose(fp);

	printf("Integrated configuration saved to %s\n", frr_config);
	if (err)
		return CMD_WARNING;

	printf("[OK]\n");
	return CMD_SUCCESS;
}

/*
 * Before a load locks mgmtd's datastores: a daemon that waits for its first
 * configuration from mgmtd answers once it has it (lib/vty.c, at most its
 * bound), every other daemon at once. Under the lock mgmtd could not send it.
 */
DEFUN_HIDDEN(await_config, await_config_cmd, "XFRR_await_configuration",
	     "Wait for the first configuration from mgmtd\n")
{
	vtysh_marker_all("XFRR_await_configuration", VTYSH_SEND_MARKER);
	return CMD_SUCCESS;
}

DEFUN_HIDDEN(start_config, start_config_cmd, "XFRR_start_configuration",
	     "The Beginning of Configuration\n")
{
	vtysh_marker_all("XFRR_start_configuration", VTYSH_SEND_MARKER);
	return CMD_SUCCESS;
}

DEFUN_HIDDEN(end_config, end_config_cmd, "XFRR_end_configuration",
	     "The End of Configuration\n")
{
	return vtysh_marker_all("XFRR_end_configuration", VTYSH_SEND_MARKER_END);
}

static bool want_config_integrated(void)
{
	struct stat s;

	switch (vtysh_write_integrated) {
	case WRITE_INTEGRATED_UNSPECIFIED:
		if (stat(frr_config, &s) && errno == ENOENT)
			return false;
		return true;
	case WRITE_INTEGRATED_NO:
		return false;
	case WRITE_INTEGRATED_YES:
		return true;
	}
	return true;
}

/*
 * The integrated save, of -w, write memory, write file and copy
 * running-config startup-config. It writes the configuration of every
 * daemon, so a vtysh that leaves a daemon out (--deliver-not-mgmtd, -d)
 * or reaches none (-C) refuses it before the old file is touched, also
 * where watchfrr would write it with a vtysh of its own. A display of
 * the same vtysh may be partial.
 */
int vtysh_write_config_integrated(bool via_watchfrr)
{
	unsigned int i;

	if (!vtysh_save_whole(vtysh_deliver_excluded, vtysh_deliver_unreachable)) {
		vty_out(gvty,
			"%% Not saved: this vtysh leaves daemons out (--deliver-not-mgmtd, -d or -C), %s is kept as it is\n",
			frr_config);
		return CMD_WARNING_CONFIG_FAILED;
	}
	if (!via_watchfrr)
		return vtysh_write_config_file();

	/* first attempt to use watchfrr if it's available */
	for (i = 0; i < array_size(vtysh_client); i++)
		if (vtysh_client[i].flag == VTYSH_WATCHFRR)
			break;
	if (i < array_size(vtysh_client) && vtysh_client[i].fd != -1)
		return vtysh_client_execute(&vtysh_client[i], "do write integrated");

	/* If we didn't use watchfrr, fallback to writing the config ourselves */
	printf("\nWarning: attempting direct configuration write without watchfrr.\nFile permissions and ownership may be incorrect, or write may fail.\n\n");
	return vtysh_write_config_file();
}

DEFUN (vtysh_write_memory,
       vtysh_write_memory_cmd,
       "write [<memory|file>]",
       "Write running configuration to memory, network, or terminal\n"
       "Write configuration to the file (same as write file)\n"
       "Write configuration to the file (same as write memory)\n")
{
	int ret = CMD_SUCCESS;
	char line[] = "do write memory";
	unsigned int i;

	vty_out(vty, "Note: this version of vtysh never writes vtysh.conf\n");

	/* If integrated frr.conf explicitly set. */
	if (want_config_integrated())
		return vtysh_write_config_integrated(true);

	vty_out(vty, "Building Configuration...\n");

	for (i = 0; i < array_size(vtysh_client); i++)
		ret = vtysh_client_execute(&vtysh_client[i], line);

	return ret;
}

DEFUN (vtysh_copy_running_config,
       vtysh_copy_running_config_cmd,
       "copy running-config startup-config",
       "Copy from one file to another\n"
       "Copy from current system configuration\n"
       "Copy to startup configuration\n")
{
	return vtysh_write_memory(self, vty, argc, argv);
}

DEFUN (vtysh_terminal_paginate,
       vtysh_terminal_paginate_cmd,
       "[no] terminal paginate",
       NO_STR
       "Set terminal line parameters\n"
       "Use pager for output scrolling\n")
{
	free(vtysh_pager_name);
	vtysh_pager_name = NULL;

	if (strcmp(argv[0]->text, "no"))
		vtysh_pager_envdef(true);
	return CMD_SUCCESS;
}

DEFUN (vtysh_terminal_length,
       vtysh_terminal_length_cmd,
       "[no] terminal length (0-4294967295)",
       NO_STR
       "Set terminal line parameters\n"
       "Set number of lines on a screen\n"
       "Number of lines on screen (0 for no pausing, nonzero to use pager)\n")
{
	int idx_number = 2;
	unsigned long lines;

	free(vtysh_pager_name);
	vtysh_pager_name = NULL;

	if (!strcmp(argv[0]->text, "no") || !strcmp(argv[1]->text, "no")) {
		/* "terminal no length" = use VTYSH_PAGER */
		vtysh_pager_envdef(true);
		return CMD_SUCCESS;
	}

	lines = strtoul(argv[idx_number]->arg, NULL, 10);
	if (lines != 0) {
		vty_out(vty,
			"%% The \"terminal length\" command is deprecated and its value is ignored.\n"
			"%% Please use \"terminal paginate\" instead with OS TTY length handling.\n");
		vtysh_pager_envdef(true);
	}

	return CMD_SUCCESS;
}

#if CONFDATE > 20280811
CPP_NOTICE("Remove `terminal no length` command")
#endif
/* Deprecated on 2018-11-08 in 76fd52625de1 */
ALIAS_DEPRECATED(vtysh_terminal_length,
       vtysh_terminal_no_length_cmd,
       "terminal no length",
       "Set terminal line parameters\n"
       NO_STR
       "Set number of lines on a screen\n")

DEFUN (vtysh_show_daemons,
       vtysh_show_daemons_cmd,
       "show daemons",
       SHOW_STR
       "Show list of running daemons\n")
{
	unsigned int i;

	for (i = 0; i < array_size(vtysh_client); i++)
		if (vtysh_client[i].fd >= 0)
			vty_out(vty, " %s", vtysh_client[i].name);
	vty_out(vty, "\n");

	return CMD_SUCCESS;
}

DEFPY (vtysh_exec_timeout,
       vtysh_exec_timeout_cmd,
       "[no$nono] exec-timeout ![(0-1000000)$tsecs]",
       NO_STR
       "Set the VTYSH EXEC timeout\n"
       "Timeout in seconds\n")
{
	if (nono)
		tsecs = 0;

	vtysh_exec_timeout_config(tsecs);

	return CMD_SUCCESS;
}

struct visual_prio {
	/* 4 characters for nice alignment */
	const char *label;

	int c256_background;
	int c256_formatarg;
};

/* clang-format off */
struct visual_prio visual_prios[] = {
	[LOG_EMERG] = {
		.label = "\e[31;1mEMRG",
		.c256_background = 53,
		.c256_formatarg = 225,
	},
	[LOG_ALERT] = {
		.label = "\e[31;1mALRT",
		.c256_background = 53,
		.c256_formatarg = 225,
	},
	[LOG_CRIT] = {
		.label = "\e[31;1mCRIT",
		.c256_background = 53,
		.c256_formatarg = 225,
	},
	[LOG_ERR] = {
		.label = "\e[38;5;202mERR!",
		.c256_background = 52,
		.c256_formatarg = 224,
	},
	[LOG_WARNING] = {
		.label = "\e[38;5;222mWARN",
		.c256_background = 58,
		.c256_formatarg = 230,
	},
	[LOG_NOTICE] = {
		.label = "NTFY",
		.c256_background = 234,
		.c256_formatarg = 195,
	},
	[LOG_INFO] = {
		.label = "\e[38;5;192mINFO",
		.c256_background = 236,
		.c256_formatarg = 195,
	},
	[LOG_DEBUG] = {
		.label = "\e[38;5;116mDEBG",
		.c256_background = 238,
		.c256_formatarg = 195,
	},
};
/* clang-format on */

static void vtysh_log_print(struct vtysh_client *vclient,
			    struct zlog_live_hdr *hdr, const char *text)
{
	size_t textlen = hdr->textlen, textpos = 0;
	time_t ts = hdr->ts_sec;
	struct visual_prio *vis;
	struct tm tm;
	char ts_buf[32];
	char ts_frac[16] = "";
	int ts_prec = hdr->ts_subsec;

	if (hdr->prio >= array_size(visual_prios))
		vis = &visual_prios[LOG_CRIT];
	else
		vis = &visual_prios[hdr->prio];

	localtime_r(&ts, &tm);
	strftime(ts_buf, sizeof(ts_buf), "%Y-%m-%d %H:%M:%S", &tm);
	if (ts_prec > 0) {
		uint32_t frac = hdr->ts_nsec;

		if (ts_prec > 9)
			ts_prec = 9;
		for (int i = ts_prec; i < 9; i++)
			frac /= 10;
		snprintf(ts_frac, sizeof(ts_frac), ".%0*u", ts_prec, frac);
	}

	if (!stderr_tty) {
		const char *label = vis->label + strlen(vis->label) - 4;

		fprintf(stderr, "%s%s [%s] %s: %.*s\n", ts_buf, ts_frac, label, vclient->name,
			(int)textlen, text);
		return;
	}

	fprintf(stderr,
		"\e[48;5;%dm\e[38;5;247m%s%s [%s\e[38;5;247m] \e[38;5;255m%s\e[38;5;247m: \e[38;5;251m",
		vis->c256_background, ts_buf, ts_frac, vis->label, vclient->name);

	for (size_t fmtpos = 0; fmtpos < hdr->n_argpos; fmtpos++) {
		struct fmt_outpos *fmt = &hdr->argpos[fmtpos];

		if (fmt->off_start < textpos || fmt->off_end < fmt->off_start ||
		    fmt->off_end > textlen)
			continue;

		while (fmt->off_end > fmt->off_start &&
		       text[fmt->off_end - 1] == ' ')
			fmt->off_end--;

		fprintf(stderr, "%.*s\e[38;5;%dm%.*s\e[38;5;251m",
			(int)(fmt->off_start - textpos), text + textpos,
			vis->c256_formatarg,
			(int)(fmt->off_end - fmt->off_start),
			text + fmt->off_start);
		textpos = fmt->off_end;
	}
	fprintf(stderr, "%.*s\033[K\033[m\n", (int)(textlen - textpos),
		text + textpos);
}

static void vtysh_log_read(struct event *event)
{
	struct vtysh_client *vclient = EVENT_ARG(event);
	struct {
		struct zlog_live_hdr hdr;
		char text[4096];
	} buf;
	const char *text;
	ssize_t ret;

	event_add_read(master, vtysh_log_read, vclient, vclient->log_fd,
		       &vclient->log_reader);

	ret = recv(vclient->log_fd, &buf, sizeof(buf), 0);

	if (ret < 0 && ERRNO_IO_RETRY(errno))
		return;

	if (stderr_stdout_same) {
#ifdef HAVE_RL_CLEAR_VISIBLE_LINE
		rl_clear_visible_line();
#else
		puts("\r");
#endif
		fflush(stdout);
	}

	if (ret <= 0) {
		struct timespec ts;

		buf.text[0] = '\0'; /* coverity */

		if (ret != 0)
			snprintfrr(buf.text, sizeof(buf.text),
				   "log monitor connection error: %m");
		else
			snprintfrr(
				buf.text, sizeof(buf.text),
				"log monitor connection closed unexpectedly");
		buf.hdr.textlen = strlen(buf.text);

		event_cancel(&vclient->log_reader);
		close(vclient->log_fd);
		vclient->log_fd = -1;

		clock_gettime(CLOCK_REALTIME, &ts);
		buf.hdr.ts_sec = ts.tv_sec;
		buf.hdr.ts_nsec = ts.tv_nsec;
		buf.hdr.prio = LOG_ERR;
		buf.hdr.flags = 0;
		buf.hdr.ts_subsec = 3;
		buf.hdr.texthdrlen = 0;
		buf.hdr.n_argpos = 0;
	} else {
		int32_t lost_msgs = buf.hdr.lost_msgs - vclient->lost_msgs;

		if (lost_msgs > 0) {
			vclient->lost_msgs = buf.hdr.lost_msgs;
			fprintf(stderr,
				"%d log messages from %s lost (vtysh reading too slowly)\n",
				lost_msgs, vclient->name);
		}
	}

	text = buf.text + sizeof(buf.hdr.argpos[0]) * buf.hdr.n_argpos;
	vtysh_log_print(vclient, &buf.hdr, text);

	if (stderr_stdout_same)
		rl_forced_update_display();

	return;
}

#ifdef CLIPPY
/* clippy/clidef can't process the DEFPY below without some value for this */
#define DAEMONS_LIST "daemon"
#endif

DEFPY (vtysh_terminal_monitor,
       vtysh_terminal_monitor_cmd,
       "terminal monitor ["DAEMONS_LIST"]$daemon",
       "Set terminal line parameters\n"
       "Receive log messages to active VTY session\n"
       DAEMONS_STR)
{
	static const char line[] = "terminal monitor";
	int ret_all = CMD_SUCCESS, ret, fd;
	size_t i, ok = 0;

	for (i = 0; i < array_size(vtysh_client); i++) {
		struct vtysh_client *vclient = &vtysh_client[i];

		if (daemon && strcmp(vclient->name, daemon))
			continue;

		for (; vclient; vclient = vclient->next) {
			if (vclient->log_fd != -1) {
				vty_out(vty, "%% %s: already monitoring logs\n",
					vclient->name);
				ok++;
				continue;
			}

			fd = -1;
			ret = vtysh_send_conn(vclient, line, VTYSH_SEND_QUERY, false, NULL, NULL,
					      &fd);
			if (fd != -1) {
				set_nonblocking(fd);
				vclient->log_fd = fd;
				event_add_read(master, vtysh_log_read, vclient,
					       vclient->log_fd,
					       &vclient->log_reader);
			}
			if (ret != CMD_SUCCESS) {
				vty_out(vty, "%% failed to enable logs on %s\n",
					vclient->name);
				ret_all = CMD_WARNING;
			} else
				ok++;
		}
	}

	if (!ok && ret_all == CMD_SUCCESS) {
		vty_out(vty,
			"%% command had no effect, relevant daemons not connected?\n");
		ret_all = CMD_WARNING;
	}
	return ret_all;
}

DEFPY (no_vtysh_terminal_monitor,
       no_vtysh_terminal_monitor_cmd,
       "no terminal monitor ["DAEMONS_LIST"]$daemon",
       NO_STR
       "Set terminal line parameters\n"
       "Receive log messages to active VTY session\n"
       DAEMONS_STR)
{
	static const char line[] = "no terminal monitor";
	int ret_all = CMD_SUCCESS, ret;
	size_t i, ok = 0;

	for (i = 0; i < array_size(vtysh_client); i++) {
		struct vtysh_client *vclient = &vtysh_client[i];

		if (daemon && strcmp(vclient->name, daemon))
			continue;

		for (; vclient; vclient = vclient->next) {
			/* run this even if log_fd == -1, in case something
			 * got desync'd
			 */
			ret = vtysh_send_conn(vclient, line, VTYSH_SEND_QUERY, false, NULL, NULL,
					      NULL);
			if (ret != CMD_SUCCESS) {
				vty_out(vty,
					"%% failed to disable logs on %s\n",
					vclient->name);
				ret_all = CMD_WARNING;
			} else
				ok++;

			/* with this being a datagram socket, we can't expect
			 * a close notification...
			 */
			if (vclient->log_fd != -1) {
				event_cancel(&vclient->log_reader);

				close(vclient->log_fd);
				vclient->log_fd = -1;
			}
		}
	}

	if (!ok && ret_all == CMD_SUCCESS) {
		vty_out(vty,
			"%% command had no effect, relevant daemons not connected?\n");
		ret_all = CMD_WARNING;
	}
	return ret_all;
}


/* Execute command in child process. */
static void execute_command(const char *command, char *argv[])
{
	pid_t pid;
	int status;

	/* Call fork(). */
	pid = fork();

	if (pid < 0) {
		/* Failure of fork(). */
		fprintf(stderr, "Can't fork: %s\n", safe_strerror(errno));
		exit(1);
	} else if (pid == 0) {
		/* This is child process. */
		execvp(command, (char *const *)argv);

		/* When execlp succeed, this part is not executed. */
		fprintf(stderr, "Can't execute %s: %s\n", command,
			safe_strerror(errno));
		exit(1);
	} else {
		/* This is parent. */
		execute_flag = 1;
		wait4(pid, &status, 0, NULL);
		execute_flag = 0;
	}
}

/* Helper function to add don't fragment arguments based on platform */
static int add_dontfragment_args(const char **args, int arg_count)
{
	/* -M do sets the DF bit */
	args[arg_count++] = "-M";
	args[arg_count++] = "do";
	return arg_count;
}

DEFPY (vtysh_ping,
       vtysh_ping_cmd,
       "ping WORD$dst [source <A.B.C.D|X:X::X:X|WORD>$source] [count (1-1000)$count] [dontfragment]$dontfragment",
       "Send echo messages\n"
       "Ping destination address or hostname\n"
       "Source interface or address\n"
       "Source interface or address ip value\n"
       "Source interface or address ipv6 value\n"
       "Source interface or address hostname value\n"
       "Count of the packets send\n"
       "Count of the packets send value\n"
       "Don't fragment the packets\n")
{
	const char *args[9];
	int arg_count = 0;

	args[arg_count++] = "ping";
	args[arg_count++] = dst;

	if (source) {
		args[arg_count++] = "-I";
		args[arg_count++] = source;
	}

	if (count) {
		args[arg_count++] = "-c";
		args[arg_count++] = count_str;
	}

	if (dontfragment)
		arg_count = add_dontfragment_args(args, arg_count);

	args[arg_count] = NULL;

	execute_command("ping", (char **)args);
	return CMD_SUCCESS;
}

DEFUN(vtysh_motd, vtysh_motd_cmd, "show motd", SHOW_STR "Show motd\n")
{
	vty_hello(vty);
	return CMD_SUCCESS;
}

ALIAS(vtysh_ping, vtysh_ping_ip_cmd, "ping ip WORD$dst [source <A.B.C.D|X:X::X:X|WORD>$source] [count (1-1000)$count] [dontfragment]$dontfragment",
      "Send echo messages\n"
      "IP echo\n"
      "Ping destination address or hostname\n"
      "Source interface or address\n"
      "Source interface or address ip value\n"
      "Source interface or address ipv6 value\n"
      "Source interface or address hostname value\n"
      "Count of the packets send\n"
      "Count of the packets send value\n"
      "Don't fragment the packets\n")

DEFPY (vtysh_traceroute,
       vtysh_traceroute_cmd,
       "traceroute WORD$dst",
       "Trace route to destination\n"
       "Trace route to destination address or hostname\n")
{
	const char *args[3] = { "traceroute", dst, NULL };

	execute_command("traceroute", (char **)args);
	return CMD_SUCCESS;
}

ALIAS(vtysh_traceroute, vtysh_traceroute_ip_cmd, "traceroute ip WORD$dst",
      "Trace route to destination\n"
      "IP trace\n"
      "Trace route to destination address or hostname\n")

DEFPY (vtysh_mtrace,
       vtysh_mtrace_cmd,
       "mtrace WORD$source [WORD]$group",
       "Multicast trace route to multicast source\n"
       "Multicast trace route to multicast source address\n"
       "Multicast trace route for multicast group address\n")
{
	if (group) {
		const char *args[4] = { "mtracebis", source, group, NULL };

		execute_command("mtracebis", (char **)args);
	} else {
		const char *args[3] = { "mtracebis", source, NULL };

		execute_command("mtracebis", (char **)args);
	}
	return CMD_SUCCESS;
}

DEFPY (vtysh_ping6,
       vtysh_ping6_cmd,
       "ping ipv6 WORD$dst [source <A.B.C.D|X:X::X:X|WORD>$source] [count (1-1000)$count] [dontfragment]$dontfragment",
       "Send echo messages\n"
       "IPv6 echo\n"
       "Ping destination address or hostname\n"
       "Source interface or address\n"
       "Source interface or address ip value\n"
       "Source interface or address ipv6 value\n"
       "Source interface or address hostname value\n"
       "Count of the packets send\n"
       "Count of the packets send value\n"
       "Don't fragment the packets\n")
{
	const char *args[9];
	int arg_count = 0;

	args[arg_count++] = "ping6";
	args[arg_count++] = dst;

	if (source) {
		args[arg_count++] = "-I";
		args[arg_count++] = source;
	}

	if (count) {
		args[arg_count++] = "-c";
		args[arg_count++] = count_str;
	}

	if (dontfragment)
		arg_count = add_dontfragment_args(args, arg_count);

	args[arg_count] = NULL;

	execute_command("ping6", (char **)args);
	return CMD_SUCCESS;
}

DEFPY (vtysh_traceroute6,
       vtysh_traceroute6_cmd,
       "traceroute ipv6 WORD$dst",
       "Trace route to destination\n"
       "IPv6 trace\n"
       "Trace route to destination address or hostname\n")
{
	const char *args[3] = { "traceroute6", dst, NULL };

	execute_command("traceroute6", (char **)args);
	return CMD_SUCCESS;
}

DEFUN (config_list,
       config_list_cmd,
       "list [permutations]",
       "Print command list\n"
       "Print all possible command permutations\n")
{
	return cmd_list_cmds(vty, argc == 2);
}

DEFUN (vtysh_output_file,
       vtysh_output_file_cmd,
       "output file FILE",
       "Direct vtysh output to file\n"
       "Direct vtysh output to file\n"
       "Path to dump output to\n")
{
	const char *path = argv[argc - 1]->arg;
	vty->of = fopen(path, "a");
	if (!vty->of) {
		vty_out(vty, "Failed to open file '%s': %s\n", path,
			safe_strerror(errno));
		vty->of = stdout;
	}
	return CMD_SUCCESS;
}

DEFUN (no_vtysh_output_file,
       no_vtysh_output_file_cmd,
       "no output file [FILE]",
       NO_STR
       "Direct vtysh output to file\n"
       "Direct vtysh output to file\n"
       "Path to dump output to\n")
{
	if (vty->of != stdout) {
		fclose(vty->of);
		vty->of = stdout;
	}
	return CMD_SUCCESS;
}

DEFUN(find,
      find_cmd,
      "find REGEX...",
      "Find CLI command matching a regular expression\n"
      "Search pattern (POSIX regex)\n")
{
	return cmd_find_cmds(vty, argv, argc);
}

DEFUN(clear,
      clear_cmd,
      "clear",
      "Clear the terminal\n")
{
	rl_clear_screen(0, 0);
	rl_clear_visible_line();
	return CMD_SUCCESS;
}

DEFUN_HIDDEN(show_cli_graph_vtysh,
	     show_cli_graph_vtysh_cmd,
	     "show cli graph",
	     SHOW_STR
	     "CLI reflection\n"
	     "Dump current command space as DOT graph\n")
{
	struct cmd_node *cn = vector_slot(cmdvec, vty->node);
	char *dot = cmd_graph_dump_dot(cn->cmdgraph);

	vty_out(vty, "%s\n", dot);
	XFREE(MTYPE_TMP, dot);
	return CMD_SUCCESS;
}

static void vtysh_install_default(enum node_type node)
{
	_install_element(node, &config_list_cmd);
	_install_element(node, &find_cmd);
	_install_element(node, &clear_cmd);
	_install_element(node, &show_cli_graph_vtysh_cmd);
	_install_element(node, &vtysh_output_file_cmd);
	_install_element(node, &no_vtysh_output_file_cmd);
}

/* a multiple of 3, so that every chunk encodes on its own */
#define YANG_SECTION_CHUNK 3000

/*
 * Send a section to mgmtd in chunks, which gather in the vty of mgmtd's
 * connection. The caller holds the connection (mgmtd->held).
 */
static int yang_section_send(struct vtysh_client *mgmtd, const char *data, size_t len,
			     const char *path)
{
	struct base64_encodestate state;
	char *line;
	int w, ret = CMD_SUCCESS;

	line = XMALLOC(MTYPE_TMP, 64 + YANG_SECTION_CHUNK * 2);
	for (size_t off = 0; off < len && ret == CMD_SUCCESS; off += YANG_SECTION_CHUNK) {
		size_t clen = MIN(len - off, (size_t)YANG_SECTION_CHUNK);

		w = snprintfrr(line, 64, "XFRR_yang_section_data ");
		base64_init_encodestate(&state);
		w += base64_encode_block(data + off, clen, line + w, &state);
		w += base64_encode_blockend(line + w, &state);
		line[w] = '\0';
		ret = vtysh_client_execute(mgmtd, line);
		if (mgmtd->fd < 0) {
			fprintf(stderr,
				"%% The connection to mgmtd was lost while the YANG section of %s was sent\n",
				path);
			ret = CMD_WARNING_CONFIG_FAILED;
		}
	}
	XFREE(MTYPE_TMP, line);
	return ret;
}

/* mgmtd's connection when it is there and this vtysh does not leave it out */
static struct vtysh_client *vtysh_load_mgmtd(void)
{
	int idx = vtysh_client_lookup("mgmtd");

	if (idx < 0 || ((vtysh_deliver_excluded | vtysh_deliver_unreachable) & VTYSH_MGMTD) ||
	    vtysh_client[idx].fd < 0)
		return NULL;
	return &vtysh_client[idx];
}

bool vtysh_load_hold(void)
{
	int idx = vtysh_client_lookup("mgmtd");
	struct vtysh_client *mgmtd;

	if (idx >= 0)
		vtysh_client[idx].held = true;
	/* a new connection is in the view node, the words of a request in enable */
	mgmtd = vtysh_load_mgmtd();
	return mgmtd && vtysh_client_execute(mgmtd, "enable") == CMD_SUCCESS && mgmtd->fd >= 0;
}

void vtysh_load_close(void)
{
	int idx = vtysh_client_lookup("mgmtd");

	/* mgmtd ends a request it holds when its sender goes */
	if (idx < 0)
		return;
	vtysh_client[idx].held = false;
	vtysh_abandon(&vtysh_client[idx]);
}

/* The answer line of a frame's output, every other line to stderr */
static void vtysh_load_answer_line(void *arg, const char *line)
{
	char *answer = arg;

	if (!answer[0] &&
	    !strncmp(line, CONFIG_LOAD_WORD_ANSWER " ", strlen(CONFIG_LOAD_WORD_ANSWER " ")))
		strlcpy(answer, line, CONFIG_LOAD_ANSWER_MAX);
	else if (line[0])
		fprintf(stderr, "%s\n", line);
}

enum vtysh_load_ev_kind vtysh_load_frame(const char *frame, char *answer)
{
	struct vtysh_client *mgmtd = vtysh_load_mgmtd();
	struct vtysh_send_req req = {
		.executor = VTYSH_DELIVER_COMMAND,
		.kind = VTYSH_SEND_QUERY,
		.callback = vtysh_load_answer_line,
		.cbarg = answer,
	};
	struct vtysh_send_plan plan;
	FILE *saved = gvty->of;
	int rc;

	answer[0] = '\0';
	if (!mgmtd)
		return VTYSH_LOAD_EV_UNSENT;
	/* the callback prints a frame's output: the answer once, at the request's end */
	gvty->of = NULL;
	/* the write on this connection as it went, not a line's verdict */
	vtysh_send(mgmtd, frame, &req, &plan, &rc);
	gvty->of = saved;
	if (plan.action != VTYSH_SEND_WRITE)
		return VTYSH_LOAD_EV_UNSENT;
	return vtysh_load_frame_event(vtysh_send_result(rc), answer[0]);
}

/*
 * The YANG section a file holds (nothing but the section), printed by mgmtd
 * in the form of the running configuration (XFRR_yang_section_print), so
 * that frr-reload compares the two in one form.
 */
DEFUN_HIDDEN(vtysh_yang_section_canonical, vtysh_yang_section_canonical_cmd,
	     "XFRR_yang_section_canonical FILE",
	     "Print a YANG section in the form of the running configuration\n"
	     "The file that holds the section\n")
{
	const char *path = argv[1]->arg;
	struct vtysh_client *mgmtd;
	char *data;
	size_t len;
	FILE *fp;
	int idx, ret;

	fp = fopen(path, "r");
	if (!fp) {
		vty_out(vty, "%% Could not open %s: %s\n", path, safe_strerror(errno));
		return CMD_WARNING;
	}
	data = yang_config_read(fp, &len);
	fclose(fp);
	if (!data) {
		vty_out(vty, "%% Could not read %s: %s\n", path, safe_strerror(errno));
		return CMD_WARNING;
	}
	idx = vtysh_client_lookup("mgmtd");
	if ((vtysh_deliver_excluded | vtysh_deliver_unreachable) & VTYSH_MGMTD) {
		vty_out(vty, "%% mgmtd is left out of this vtysh\n");
		XFREE(MTYPE_TMP, data);
		return CMD_WARNING;
	}
	if (idx < 0 || vtysh_client[idx].fd < 0) {
		vty_out(vty, "%% mgmtd is not running\n");
		XFREE(MTYPE_TMP, data);
		return CMD_WARNING;
	}
	mgmtd = &vtysh_client[idx];

	/* the chunks and the print on one connection, as for a load */
	mgmtd->held = true;
	ret = yang_section_send(mgmtd, data, len, path);
	if (ret == CMD_SUCCESS) {
		ret = vtysh_client_execute(mgmtd, "XFRR_yang_section_print");
		if (mgmtd->fd < 0) {
			vty_out(vty, "%% The connection to mgmtd was lost\n");
			ret = CMD_WARNING;
		}
	}
	mgmtd->held = false;
	XFREE(MTYPE_TMP, data);
	return ret;
}

/* Making connection to protocol daemon. */
static int vtysh_connect(struct vtysh_client *vclient)
{
	int ret;
	int sock, len;
	struct sockaddr_un addr;
	struct stat s_stat;
	const char *path;
	uint32_t rcvbufsize = VTYSH_RCV_BUF_MAX;

	if (!vclient->path[0])
		snprintf(vclient->path, sizeof(vclient->path), "%s/%s.vty",
			 vtydir, vclient->name);
	path = vclient->path;

	/* Stat socket to see if we have permission to access it. */
	ret = stat(path, &s_stat);
	if (ret < 0 && errno != ENOENT) {
		fprintf(stderr, "vtysh_connect(%s): stat = %s\n", path,
			safe_strerror(errno));
		exit(1);
	}

	if (ret >= 0) {
		if (!S_ISSOCK(s_stat.st_mode)) {
			fprintf(stderr, "vtysh_connect(%s): Not a socket\n",
				path);
			exit(1);
		}
	}

	sock = socket(AF_UNIX, SOCK_STREAM, 0);
	if (sock < 0) {
#ifdef VTYSH_DEBUG
		fprintf(stderr, "vtysh_connect(%s): socket = %s\n", path,
			safe_strerror(errno));
#endif /* VTYSH_DEBUG */
		return -1;
	}

	memset(&addr, 0, sizeof(addr));
	addr.sun_family = AF_UNIX;
	strlcpy(addr.sun_path, path, sizeof(addr.sun_path));
	len = sizeof(addr.sun_family) + strlen(addr.sun_path);

	ret = connect(sock, (struct sockaddr *)&addr, len);
	if (ret < 0) {
#ifdef VTYSH_DEBUG
		fprintf(stderr, "vtysh_connect(%s): connect = %s\n", path,
			safe_strerror(errno));
#endif /* VTYSH_DEBUG */
		close(sock);
		return -1;
	}

	/*
	 * Increasing the RECEIVE socket buffer size so that the socket can hold
	 * after receiving from other process.
	 */
	ret = setsockopt_so_recvbuf(sock, rcvbufsize);
	if (ret <= 0) {
#ifdef VTYSH_DEBUG
		fprintf(stderr, "Cannot set socket %d rcv buffer size, %s\n",
			sock, safe_strerror(errno));
#endif /* VTYSH_DEBUG */
		close(sock);
		return -1;
	}

	vclient->fd = sock;
	if (++vtysh_conn_gen == 0)
		vtysh_conn_gen++;
	vclient->gen = vtysh_conn_gen;

	return 0;
}

static int vtysh_reconnect(struct vtysh_client *vclient)
{
	int ret;

	fprintf(stderr, "Warning: connecting to %s...", vclient->name);
	ret = vtysh_connect(vclient);
	if (ret < 0) {
		fprintf(stderr, "failed!\n");
		return ret;
	}
	fprintf(stderr, "success!\n");
	/* outside a configuration only: the new vty goes where vtysh is */
	if (vtysh_client_run(vclient, "enable", NULL, NULL, NULL) == VTYSH_LOST)
		return -1;
	return 0;
}

/* Return true if str ends with suffix, else return false */
static int ends_with(const char *str, const char *suffix)
{
	if (!str || !suffix)
		return 0;
	size_t lenstr = strlen(str);
	size_t lensuffix = strlen(suffix);
	if (lensuffix > lenstr)
		return 0;
	return strncmp(str + lenstr - lensuffix, suffix, lensuffix) == 0;
}

static void vtysh_client_sorted_insert(struct vtysh_client *head_client,
				       struct vtysh_client *client)
{
	struct vtysh_client *prev_node, *current_node;

	prev_node = head_client;
	current_node = head_client->next;
	while (current_node) {
		if (strcmp(current_node->path, client->path) > 0)
			break;

		prev_node = current_node;
		current_node = current_node->next;
	}
	client->next = current_node;
	prev_node->next = client;
}

#define MAXIMUM_INSTANCES 10

static void vtysh_update_all_instances(struct vtysh_client *head_client)
{
	struct vtysh_client *client;
	DIR *dir;
	struct dirent *file;
	int n = 0;

	if (head_client->flag != VTYSH_OSPFD)
		return;

	/* ls vty_sock_dir and look for all files ending in .vty */
	dir = opendir(vtydir);
	if (dir) {
		while ((file = readdir(dir)) != NULL) {
			if (frrstr_startswith(file->d_name, "ospfd-")
			    && ends_with(file->d_name, ".vty")) {
				if (n == MAXIMUM_INSTANCES) {
					fprintf(stderr,
						"Parsing %s, client limit(%d) reached!\n",
						vtydir, n);
					break;
				}
				client = calloc(1, sizeof(struct vtysh_client));
				client->fd = -1;
				client->log_fd = -1;
				client->name = "ospfd";
				client->flag = VTYSH_OSPFD;
				snprintf(client->path, sizeof(client->path),
					 "%s/%s", vtydir, file->d_name);
				client->next = NULL;
				vtysh_client_sorted_insert(head_client, client);
				n++;
			}
		}
		closedir(dir);
	}
}

static int vtysh_connect_all_instances(struct vtysh_client *head_client)
{
	struct vtysh_client *client;
	int rc = 0;

	vtysh_update_all_instances(head_client);

	client = head_client->next;
	while (client) {
		if (vtysh_connect(client) == 0)
			rc++;
		client = client->next;
	}

	return rc;
}

int vtysh_connect_all(const char *daemon_name)
{
	unsigned int i;
	int rc = 0;
	int matches = 0;

	for (i = 0; i < array_size(vtysh_client); i++) {
		if (!daemon_name
		    || !strcmp(daemon_name, vtysh_client[i].name)) {
			matches++;
			/* nothing goes to a daemon this vtysh leaves out */
			if (vtysh_deliver_excluded & vtysh_client[i].flag)
				continue;
			if (vtysh_connect(&vtysh_client[i]) == 0)
				rc++;

			rc += vtysh_connect_all_instances(&vtysh_client[i]);
		}
	}
	if (!matches)
		fprintf(stderr, "Error: no daemons match name %s!\n",
			daemon_name);
	return rc;
}

/* To disable readline's filename completion. */
static char *vtysh_completion_entry_function(const char *ignore,
					     int invoking_key)
{
	return NULL;
}

void vtysh_readline_init(void)
{
	/* readline related settings. */
	char *disable_bracketed_paste =
		XSTRDUP(MTYPE_TMP, "set enable-bracketed-paste off");

	rl_initialize();
	rl_parse_and_bind(disable_bracketed_paste);
	rl_bind_key('?', (rl_command_func_t *)vtysh_rl_describe);
	rl_completion_entry_function = vtysh_completion_entry_function;
	rl_attempted_completion_function = new_completion;

	XFREE(MTYPE_TMP, disable_bracketed_paste);
}

char *vtysh_prompt(void)
{
	static char buf[512];

	vtysh_hostname_refresh();
	if (vtysh_mdcli_active())
		return vtysh_mdcli_prompt();

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wformat-nonliteral"
	/* prompt formatting has a %s in the cmd_node prompt string. */
	snprintf(buf, sizeof(buf), cmd_prompt(gvty->node), cmd_hostname_get());
#pragma GCC diagnostic pop
	return buf;
}

static void vtysh_ac_line(void *arg, const char *line)
{
	vector comps = arg;
	size_t i;
	for (i = 0; i < vector_active(comps); i++)
		if (!strcmp(line, (char *)vector_slot(comps, i)))
			return;
	vector_set(comps, XSTRDUP(MTYPE_COMPLETION, line));
}

static void vtysh_autocomplete(vector comps, struct cmd_token *token)
{
	char accmd[256];
	size_t i;

	snprintf(accmd, sizeof(accmd), "autocomplete %d %s %s", token->type,
		 token->text, token->varname ? token->varname : "-");

	gvty->of_saved = gvty->of;
	gvty->of = NULL;
	for (i = 0; i < array_size(vtysh_client); i++)
		vtysh_client_send(&vtysh_client[i], accmd, VTYSH_SEND_QUERY, vtysh_ac_line, comps);
	gvty->of = gvty->of_saved;
}

static const struct cmd_variable_handler vtysh_var_handler[] = {
	{/* match all */
	 .tokenname = NULL,
	 .varname = NULL,
	 .completions = vtysh_autocomplete},
	{.completions = NULL}};

void vtysh_uninit(void)
{
	if (gvty->of != stdout)
		fclose(gvty->of);
}

/*
 * vtysh's own commands at the configuration nodes, by their string: the
 * commands of a file whose handler vtysh runs itself, no daemon named for
 * them. The parse that captures mgmtd's share runs only those that move
 * the node and do nothing else (capture): vtysh follows the file's nodes
 * in them as the daemons do. Every other one has an effect outside the
 * parse (a file opened or read, a setting of vtysh, a line sent to the
 * daemons) and runs only when the file's lines are delivered. A command
 * of vtysh's own at a configuration node that is not here stops vtysh at
 * its start (vtysh_local_check()).
 */
static const struct vtysh_local {
	const char *string;
	bool capture;
} vtysh_local_cmds[] = {
	/* the node: ldpd's quit, as its exit */
	{ "quit", true },
	/* output to the terminal or a file */
	{ "list [permutations]", false },
	{ "find REGEX...", false },
	{ "clear", false },
	{ "show cli graph", false },
	{ "output file FILE", false },
	{ "no output file [FILE]", false },
	/* markers vtysh sends to the daemons itself */
	{ "XFRR_start_configuration", false },
	{ "XFRR_end_configuration", false },
	/* settings of vtysh */
	{ "service integrated-vtysh-config", false },
	{ "no service integrated-vtysh-config", false },
	{ "[no] terminal paginate", false },
	{ "[no] debug all", false },
	{ "[no$nono] exec-timeout ![(0-1000000)$tsecs]", false },
	{ "username WORD nopassword", false },
	{ "banner motd file FILE", false },
	{ "banner motd line LINE...", false },
};

static const struct vtysh_local *vtysh_local_of(const struct cmd_element *el)
{
	for (size_t i = 0; i < array_size(vtysh_local_cmds); i++)
		if (!strcmp(vtysh_local_cmds[i].string, el->string))
			return &vtysh_local_cmds[i];
	return NULL;
}

bool vtysh_local_capture_runs(const struct cmd_element *el)
{
	const struct vtysh_local *local = vtysh_local_of(el);

	return local && local->capture;
}

void vtysh_local_check(void)
{
	bool missing = false;

	for (unsigned int node = CONFIG_NODE; node < vector_active(cmdvec); node++) {
		struct cmd_node *cnode = vector_slot(cmdvec, node);

		if (!cnode)
			continue;
		for (unsigned int i = 0; i < vector_active(cnode->cmd_vector); i++) {
			const struct cmd_element *el = vector_slot(cnode->cmd_vector, i);

			if (!el || el->daemon || vtysh_local_of(el))
				continue;
			fprintf(stderr,
				"vtysh's own command \"%s\" (node %s) is not in vtysh_local_cmds\n",
				el->string, cnode->name);
			missing = true;
		}
	}
	assert(!missing);
}

void vtysh_init_vty(void)
{
	struct stat st_out, st_err;

	cmd_defer_tree(true);

	for (size_t i = 0; i < array_size(vtysh_client); i++) {
		vtysh_client[i].fd = -1;
		vtysh_client[i].log_fd = -1;
	}

	stderr_tty = isatty(STDERR_FILENO);

	if (fstat(STDOUT_FILENO, &st_out) || fstat(STDERR_FILENO, &st_err) ||
	    (st_out.st_dev == st_err.st_dev && st_out.st_ino == st_err.st_ino))
		stderr_stdout_same = true;

	/* Make vty structure. */
	gvty = vty_new();
	gvty->type = VTY_SHELL;
	gvty->node = VIEW_NODE;

	/* set default output */
	gvty->of = stdout;
	vtysh_pager_envdef(false);

	/* Initialize commands. */
	cmd_init(0);
	cmd_variable_handler_register(vtysh_var_handler);

	install_node(&ospf_node);
	install_node(&ospf6_node);
	install_node(&ldp_node);
	install_node(&ldp_ipv4_node);
	install_node(&ldp_ipv6_node);
	install_node(&ldp_ipv4_iface_node);
	install_node(&ldp_ipv6_iface_node);
	install_node(&ldp_l2vpn_node);
	install_node(&ldp_pseudowire_node);
	install_node(&isis_node);
	install_node(&isis_flex_algo_node);
	install_node(&isis_srv6_node);
	install_node(&isis_srv6_node_msd_node);
	install_node(&openfabric_node);
	install_node(&pbr_map_node);
	install_node(&segment_routing_node);
	install_node(&sr_traffic_eng_node);
	install_node(&srte_segment_list_node);
	install_node(&srte_policy_node);
	install_node(&srte_candidate_dyn_node);
	install_node(&pcep_node);
	install_node(&pcep_pcc_node);
	install_node(&pcep_pce_node);
	install_node(&pcep_pce_config_node);
	install_node(&nh_group_node);
	install_node(&zebra_node);
	install_node(&interface_node);
	install_node(&pim_node);
	install_node(&pim6_node);
	install_node(&link_params_node);
	install_node(&vrf_node);
	install_node(&vty_node);
	install_node(&srv6_node);
	install_node(&srv6_sids_node);
	install_node(&srv6_locs_node);
	install_node(&srv6_loc_node);
	install_node(&srv6_encap_node);
	install_node(&srv6_sid_formats_node);
	install_node(&srv6_sid_format_usid_f3216_node);
	install_node(&srv6_sid_format_usid_f4816_node);
	install_node(&srv6_sid_format_uncompressed_f4024_node);

	vtysh_init_cmd();

	/* ospfd */
#ifdef HAVE_OSPFD
	install_element(CONFIG_NODE, &router_ospf_cmd);
	install_element(OSPF_NODE, &vtysh_exit_ospfd_cmd);
	install_element(OSPF_NODE, &vtysh_quit_ospfd_cmd);
	install_element(OSPF_NODE, &vtysh_end_all_cmd);
#endif /* HAVE_OSPFD */

	/* ospf6d */
#ifdef HAVE_OSPF6D
	install_element(CONFIG_NODE, &router_ospf6_cmd);
	install_element(OSPF6_NODE, &vtysh_exit_ospf6d_cmd);
	install_element(OSPF6_NODE, &vtysh_quit_ospf6d_cmd);
	install_element(OSPF6_NODE, &vtysh_end_all_cmd);
#endif /* HAVE_OSPF6D */

	/* ldpd */
#if defined(HAVE_LDPD)
	install_element(CONFIG_NODE, &ldp_mpls_ldp_cmd);
	install_element(LDP_NODE, &vtysh_exit_ldpd_cmd);
	install_element(LDP_NODE, &vtysh_quit_ldpd_cmd);
	install_element(LDP_NODE, &vtysh_end_all_cmd);

	install_element(LDP_NODE, &ldp_address_family_ipv4_cmd);
	install_element(LDP_IPV4_NODE, &vtysh_exit_ldpd_cmd);
	install_element(LDP_IPV4_NODE, &vtysh_quit_ldpd_cmd);
	install_element(LDP_IPV4_NODE, &ldp_exit_address_family_cmd);
	install_element(LDP_IPV4_NODE, &vtysh_end_all_cmd);

	install_element(LDP_NODE, &ldp_address_family_ipv6_cmd);
	install_element(LDP_IPV6_NODE, &vtysh_exit_ldpd_cmd);
	install_element(LDP_IPV6_NODE, &vtysh_quit_ldpd_cmd);
	install_element(LDP_IPV6_NODE, &ldp_exit_address_family_cmd);
	install_element(LDP_IPV6_NODE, &vtysh_end_all_cmd);

	install_element(LDP_IPV4_NODE, &ldp_interface_ifname_cmd);
	install_element(LDP_IPV4_IFACE_NODE, &vtysh_exit_ldpd_cmd);
	install_element(LDP_IPV4_IFACE_NODE, &vtysh_quit_ldpd_cmd);
	install_element(LDP_IPV4_IFACE_NODE, &vtysh_end_all_cmd);

	install_element(LDP_IPV6_NODE, &ldp_interface_ifname_cmd);
	install_element(LDP_IPV6_IFACE_NODE, &vtysh_exit_ldpd_cmd);
	install_element(LDP_IPV6_IFACE_NODE, &vtysh_quit_ldpd_cmd);
	install_element(LDP_IPV6_IFACE_NODE, &vtysh_end_all_cmd);

	install_element(CONFIG_NODE, &ldp_l2vpn_word_type_vpls_cmd);
	install_element(LDP_L2VPN_NODE, &vtysh_exit_ldpd_cmd);
	install_element(LDP_L2VPN_NODE, &vtysh_quit_ldpd_cmd);
	install_element(LDP_L2VPN_NODE, &vtysh_end_all_cmd);

	install_element(LDP_L2VPN_NODE, &ldp_member_pseudowire_ifname_cmd);
	install_element(LDP_PSEUDOWIRE_NODE, &vtysh_exit_ldpd_cmd);
	install_element(LDP_PSEUDOWIRE_NODE, &vtysh_quit_ldpd_cmd);
	install_element(LDP_PSEUDOWIRE_NODE, &vtysh_end_all_cmd);
#endif

	/* isisd, configured in mgmtd */
	install_element(CONFIG_NODE, &router_isis_cmd);
	install_element(ISIS_NODE, &vtysh_exit_isisd_cmd);
	install_element(ISIS_NODE, &vtysh_quit_isisd_cmd);
	install_element(ISIS_NODE, &vtysh_end_all_cmd);

	install_element(ISIS_NODE, &isis_flex_algo_cmd);
	install_element(ISIS_FLEX_ALGO_NODE, &vtysh_exit_isis_flex_algo_cmd);
	install_element(ISIS_FLEX_ALGO_NODE, &vtysh_quit_isis_flex_algo_cmd);
	install_element(ISIS_FLEX_ALGO_NODE, &vtysh_end_all_cmd);

	install_element(ISIS_NODE, &isis_srv6_enable_cmd);
	install_element(ISIS_SRV6_NODE, &isis_srv6_node_msd_cmd);
	install_element(ISIS_SRV6_NODE, &vtysh_exit_isis_srv6_enable_cmd);
	install_element(ISIS_SRV6_NODE, &vtysh_quit_isis_srv6_enable_cmd);
	install_element(ISIS_SRV6_NODE, &vtysh_end_all_cmd);
	install_element(ISIS_SRV6_NODE_MSD_NODE,
			&vtysh_exit_isis_srv6_node_msd_cmd);
	install_element(ISIS_SRV6_NODE_MSD_NODE,
			&vtysh_quit_isis_srv6_node_msd_cmd);
	install_element(ISIS_SRV6_NODE_MSD_NODE, &vtysh_end_all_cmd);

	/* fabricd */
#ifdef HAVE_FABRICD
	install_element(CONFIG_NODE, &router_openfabric_cmd);
	install_element(OPENFABRIC_NODE, &vtysh_exit_fabricd_cmd);
	install_element(OPENFABRIC_NODE, &vtysh_quit_fabricd_cmd);
	install_element(OPENFABRIC_NODE, &vtysh_end_all_cmd);
#endif /* HAVE_FABRICD */

	/* pbrd */
#ifdef HAVE_PBRD
	install_element(CONFIG_NODE, &vtysh_pbr_map_cmd);
	install_element(CONFIG_NODE, &vtysh_no_pbr_map_cmd);
	install_element(PBRMAP_NODE, &vtysh_exit_pbr_map_cmd);
	install_element(PBRMAP_NODE, &vtysh_quit_pbr_map_cmd);
	install_element(PBRMAP_NODE, &vtysh_end_all_cmd);
#endif /* HAVE_PBRD */

	install_element(CONFIG_NODE, &segment_routing_cmd);
	install_element(SEGMENT_ROUTING_NODE, &vtysh_exit_sr_cmd);
	install_element(SEGMENT_ROUTING_NODE, &vtysh_quit_sr_cmd);
	install_element(SEGMENT_ROUTING_NODE, &vtysh_end_all_cmd);

#if defined(HAVE_PATHD)
	install_element(SR_TRAFFIC_ENG_NODE, &vtysh_exit_pathd_cmd);
	install_element(SR_TRAFFIC_ENG_NODE, &vtysh_quit_pathd_cmd);
	install_element(SR_SEGMENT_LIST_NODE, &vtysh_exit_pathd_cmd);
	install_element(SR_SEGMENT_LIST_NODE, &vtysh_quit_pathd_cmd);
	install_element(SR_POLICY_NODE, &vtysh_exit_pathd_cmd);
	install_element(SR_POLICY_NODE, &vtysh_quit_pathd_cmd);
	install_element(SR_CANDIDATE_DYN_NODE, &vtysh_exit_pathd_cmd);
	install_element(SR_CANDIDATE_DYN_NODE, &vtysh_quit_pathd_cmd);


	install_element(SR_TRAFFIC_ENG_NODE, &vtysh_end_all_cmd);
	install_element(SR_SEGMENT_LIST_NODE, &vtysh_end_all_cmd);
	install_element(SR_POLICY_NODE, &vtysh_end_all_cmd);
	install_element(SR_CANDIDATE_DYN_NODE, &vtysh_end_all_cmd);

	install_element(SEGMENT_ROUTING_NODE, &sr_traffic_eng_cmd);
	install_element(SR_TRAFFIC_ENG_NODE, &srte_segment_list_cmd);
	install_element(SR_TRAFFIC_ENG_NODE, &srte_policy_cmd);
	install_element(SR_POLICY_NODE, &srte_policy_candidate_dyn_path_cmd);

	install_element(PCEP_NODE, &vtysh_exit_pathd_cmd);
	install_element(PCEP_NODE, &vtysh_quit_pathd_cmd);
	install_element(PCEP_PCC_NODE, &vtysh_exit_pathd_cmd);
	install_element(PCEP_PCC_NODE, &vtysh_quit_pathd_cmd);
	install_element(PCEP_PCE_NODE, &vtysh_exit_pathd_cmd);
	install_element(PCEP_PCE_NODE, &vtysh_quit_pathd_cmd);
	install_element(PCEP_PCE_CONFIG_NODE, &vtysh_exit_pathd_cmd);
	install_element(PCEP_PCE_CONFIG_NODE, &vtysh_quit_pathd_cmd);

	install_element(PCEP_NODE, &vtysh_end_all_cmd);
	install_element(PCEP_PCC_NODE, &vtysh_end_all_cmd);
	install_element(PCEP_PCE_NODE, &vtysh_end_all_cmd);
	install_element(PCEP_PCE_CONFIG_NODE, &vtysh_end_all_cmd);

	install_element(SR_TRAFFIC_ENG_NODE, &pcep_cmd);
	install_element(PCEP_NODE, &pcep_cli_pcc_cmd);
	install_element(PCEP_NODE, &pcep_cli_pcep_pce_config_cmd);
	install_element(PCEP_NODE, &pcep_cli_pce_cmd);

#endif /* HAVE_PATHD */

	/* nexthop-group */
	install_element(CONFIG_NODE, &vtysh_nexthop_group_cmd);
	install_element(CONFIG_NODE, &vtysh_no_nexthop_group_cmd);
	install_element(NH_GROUP_NODE, &vtysh_end_all_cmd);
	install_element(NH_GROUP_NODE, &vtysh_exit_nexthop_group_cmd);
	install_element(NH_GROUP_NODE, &vtysh_quit_nexthop_group_cmd);

	/* zebra and all */
	install_element(CONFIG_NODE, &vtysh_interface_cmd);
	install_element(INTERFACE_NODE, &vtysh_end_all_cmd);
	install_element(INTERFACE_NODE, &vtysh_exit_interface_cmd);
	install_element(INTERFACE_NODE, &vtysh_quit_interface_cmd);

	/* pimd */
#ifdef HAVE_PIMD
	install_element(CONFIG_NODE, &router_pim_cmd);
	install_element(PIM_NODE, &vtysh_exit_pimd_cmd);
	install_element(PIM_NODE, &vtysh_quit_pimd_cmd);
	install_element(PIM_NODE, &vtysh_end_all_cmd);
#endif /* HAVE_PIMD */

	/* pim6d */
#ifdef HAVE_PIM6D
	install_element(CONFIG_NODE, &router_pim6_cmd);
	install_element(PIM6_NODE, &vtysh_exit_pim6d_cmd);
	install_element(PIM6_NODE, &vtysh_quit_pim6d_cmd);
	install_element(PIM6_NODE, &vtysh_end_all_cmd);
#endif /* HAVE_PIM6D */

	install_element(INTERFACE_NODE, &vtysh_link_params_cmd);
	install_element(LINK_PARAMS_NODE, &no_link_params_enable_cmd);
	install_element(LINK_PARAMS_NODE, &exit_link_params_cmd);
	install_element(LINK_PARAMS_NODE, &vtysh_end_all_cmd);
	install_element(LINK_PARAMS_NODE, &vtysh_exit_link_params_cmd);
	install_element(LINK_PARAMS_NODE, &vtysh_quit_link_params_cmd);


	install_element(CONFIG_NODE, &vtysh_vrf_cmd);
	install_element(VRF_NODE, &exit_vrf_config_cmd);
	install_element(VRF_NODE, &vtysh_end_all_cmd);
	install_element(VRF_NODE, &vtysh_exit_vrf_cmd);
	install_element(VRF_NODE, &vtysh_quit_vrf_cmd);

	install_element(CONFIG_NODE, &vtysh_affinity_map_cmd);
	install_element(CONFIG_NODE, &vtysh_no_affinity_map_cmd);

	install_element(CONFIG_NODE, &vtysh_line_vty_cmd);
	install_element(VTY_NODE, &vtysh_exit_line_vty_cmd);
	install_element(VTY_NODE, &vtysh_quit_line_vty_cmd);
	install_element(VTY_NODE, &vtysh_end_all_cmd);


	struct cmd_node *node;
	for (unsigned int i = 0; i < vector_active(cmdvec); i++) {
		node = vector_slot(cmdvec, i);
		if (!node || node->node == VIEW_NODE)
			continue;
		vtysh_install_default(node->node);
	}

	/* vtysh */

	if (!user_mode)
		install_element(VIEW_NODE, &vtysh_enable_cmd);
	install_element(ENABLE_NODE, &vtysh_config_terminal_cmd);
	install_element(ENABLE_NODE, &vtysh_disable_cmd);

	/* "exit" command. */
	install_element(VIEW_NODE, &vtysh_exit_all_cmd);
	install_element(CONFIG_NODE, &vtysh_exit_all_cmd);
	install_element(VIEW_NODE, &vtysh_quit_all_cmd);
	install_element(CONFIG_NODE, &vtysh_quit_all_cmd);

	/* "end" command. */
	install_element(CONFIG_NODE, &vtysh_end_all_cmd);
	install_element(ENABLE_NODE, &vtysh_end_all_cmd);

	/* SRv6 Data-plane */
	install_element(SEGMENT_ROUTING_NODE, &srv6_cmd);
	install_element(SRV6_NODE, &srv6_locators_cmd);
	install_element(SRV6_NODE, &srv6_sid_formats_cmd);
	install_element(SRV6_NODE, &exit_srv6_config_cmd);
	install_element(SRV6_NODE, &vtysh_end_all_cmd);
	install_element(SRV6_NODE, &srv6_encap_cmd);
	install_element(SRV6_NODE, &srv6_sids_cmd);
	install_element(SRV6_NODE, &no_srv6_sids_cmd);

	install_element(SRV6_SIDS_NODE, &exit_srv6_sids_config_cmd);
	install_element(SRV6_SIDS_NODE, &vtysh_end_all_cmd);

	install_element(SRV6_LOCS_NODE, &srv6_locator_cmd);
	install_element(SRV6_LOCS_NODE, &exit_srv6_locs_config_cmd);
	install_element(SRV6_LOCS_NODE, &vtysh_end_all_cmd);

	install_element(SRV6_LOC_NODE, &exit_srv6_loc_config_cmd);
	install_element(SRV6_LOC_NODE, &vtysh_end_all_cmd);

	install_element(SRV6_ENCAP_NODE, &exit_srv6_encap_cmd);
	install_element(SRV6_ENCAP_NODE, &vtysh_end_all_cmd);

	install_element(SRV6_SID_FORMATS_NODE, &srv6_sid_format_f3216_usid_cmd);
	install_element(SRV6_SID_FORMATS_NODE, &srv6_sid_format_f4816_usid_cmd);
	install_element(SRV6_SID_FORMATS_NODE,
			&srv6_sid_format_f4024_uncompressed_cmd);
	install_element(SRV6_SID_FORMATS_NODE, &exit_srv6_sid_formats_cmd);
	install_element(SRV6_SID_FORMATS_NODE, &vtysh_end_all_cmd);

	install_element(SRV6_SID_FORMAT_USID_F3216_NODE,
			&exit_srv6_sid_format_cmd);
	install_element(SRV6_SID_FORMAT_USID_F3216_NODE, &vtysh_end_all_cmd);

	install_element(SRV6_SID_FORMAT_USID_F4816_NODE, &exit_srv6_sid_format_cmd);
	install_element(SRV6_SID_FORMAT_USID_F4816_NODE, &vtysh_end_all_cmd);

	install_element(SRV6_SID_FORMAT_UNCOMPRESSED_F4024_NODE,
			&exit_srv6_sid_format_cmd);
	install_element(SRV6_SID_FORMAT_UNCOMPRESSED_F4024_NODE,
			&vtysh_end_all_cmd);

	install_element(ENABLE_NODE, &vtysh_show_running_config_cmd);
	install_element(ENABLE_NODE, &vtysh_copy_running_config_cmd);

	install_element(ENABLE_NODE, &show_route_map_cmd);
	install_element(ENABLE_NODE, &show_route_map_unused_cmd);
	install_element(ENABLE_NODE, &show_ip_prefix_list_cmd);
	install_element(ENABLE_NODE, &show_ip_prefix_list_summary_cmd);
	install_element(ENABLE_NODE, &show_ip_prefix_list_detail_cmd);
	install_element(ENABLE_NODE, &show_ipv6_prefix_list_cmd);
	install_element(ENABLE_NODE, &show_ipv6_prefix_list_summary_cmd);
	install_element(ENABLE_NODE, &show_ipv6_prefix_list_detail_cmd);
	install_element(ENABLE_NODE, &show_ip_access_list_cmd);
	install_element(ENABLE_NODE, &show_ip_access_list_name_cmd);
	install_element(ENABLE_NODE, &show_ipv6_access_list_cmd);
	install_element(ENABLE_NODE, &show_ipv6_access_list_name_cmd);

	/* "write terminal" command. */
	install_element(ENABLE_NODE, &vtysh_write_terminal_cmd);

	install_element(CONFIG_NODE, &vtysh_integrated_config_cmd);
	install_element(CONFIG_NODE, &no_vtysh_integrated_config_cmd);

	/* "write memory" command. */
	install_element(ENABLE_NODE, &vtysh_write_memory_cmd);

	install_element(CONFIG_NODE, &start_config_cmd);
	install_element(CONFIG_NODE, &end_config_cmd);
	install_element(ENABLE_NODE, &await_config_cmd);

	install_element(CONFIG_NODE, &vtysh_terminal_paginate_cmd);
	install_element(VIEW_NODE, &vtysh_terminal_paginate_cmd);
	install_element(VIEW_NODE, &vtysh_terminal_length_cmd);
	install_element(VIEW_NODE, &vtysh_terminal_no_length_cmd);
	install_element(VIEW_NODE, &vtysh_show_daemons_cmd);

	install_element(VIEW_NODE, &vtysh_terminal_monitor_cmd);
	install_element(VIEW_NODE, &no_vtysh_terminal_monitor_cmd);

	install_element(VIEW_NODE, &vtysh_ping_cmd);
	install_element(VIEW_NODE, &vtysh_motd_cmd);
	install_element(VIEW_NODE, &vtysh_ping_ip_cmd);
	install_element(VIEW_NODE, &vtysh_traceroute_cmd);
	install_element(VIEW_NODE, &vtysh_traceroute_ip_cmd);
	install_element(VIEW_NODE, &vtysh_mtrace_cmd);
	install_element(VIEW_NODE, &vtysh_ping6_cmd);
	install_element(VIEW_NODE, &vtysh_traceroute6_cmd);

	/* debugging */
	install_element(VIEW_NODE, &vtysh_show_error_code_cmd);
	install_element(ENABLE_NODE, &vtysh_show_debugging_cmd);
	install_element(ENABLE_NODE, &vtysh_show_debugging_hashtable_cmd);
	install_element(ENABLE_NODE, &vtysh_debug_all_cmd);
	install_element(CONFIG_NODE, &vtysh_debug_all_cmd);
	install_element(ENABLE_NODE, &vtysh_debug_memstats_cmd);
	install_element(CONFIG_NODE, &vtysh_debug_memstats_cmd);
	install_element(ENABLE_NODE, &vtysh_debug_uid_backtrace_cmd);

	/* northbound */
	install_element(ENABLE_NODE, &show_config_running_cmd);
	install_element(ENABLE_NODE, &show_yang_operational_data_cmd);
	install_element(ENABLE_NODE, &vtysh_yang_section_canonical_cmd);
	install_element(ENABLE_NODE, &show_yang_module_cmd);
	install_element(ENABLE_NODE, &show_yang_module_detail_cmd);
	install_element(ENABLE_NODE, &debug_nb_cmd);
	install_element(CONFIG_NODE, &debug_nb_cmd);

	/* misc lib show commands */
	install_element(VIEW_NODE, &vtysh_show_history_cmd);
	install_element(VIEW_NODE, &vtysh_show_memory_cmd);
	install_element(VIEW_NODE, &vtysh_show_modules_cmd);
	install_element(VIEW_NODE, &vtysh_show_work_queues_cmd);
	install_element(VIEW_NODE, &vtysh_show_work_queues_daemon_cmd);
	install_element(VIEW_NODE, &vtysh_show_event_cpu_cmd);
	install_element(VIEW_NODE, &vtysh_show_event_poll_cmd);
	install_element(VIEW_NODE, &vtysh_show_event_timer_cmd);

	/* tcmalloc-specific commands */
#ifdef HAVE_TCMALLOC
	install_element(VIEW_NODE, &vtysh_show_tcmalloc_stats_cmd);
	install_element(CONFIG_NODE, &vtysh_tcmalloc_config_cmd);
#endif /* HAVE_TCMALLOC */

	/* Logging */
	install_element(VIEW_NODE, &vtysh_show_logging_cmd);

	install_element(CONFIG_NODE, &vtysh_service_password_encrypt_cmd);
	install_element(CONFIG_NODE, &no_vtysh_service_password_encrypt_cmd);

	install_element(CONFIG_NODE, &vtysh_password_cmd);
	install_element(CONFIG_NODE, &no_vtysh_password_cmd);
	install_element(CONFIG_NODE, &vtysh_enable_password_cmd);
	install_element(CONFIG_NODE, &no_vtysh_enable_password_cmd);
	install_element(CONFIG_NODE, &vtysh_exec_timeout_cmd);
}
