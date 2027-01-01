// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The end of a daemon at a VRF add that contradicts what it knows. A child
 * process is the client, with a log file, an exit handler and a handler of its
 * own that answers a VRF add. The program is zebra on the other side of the
 * socket and then reads what the child left: its exit status, one line in the
 * log, nothing on the socket, no report of a sanitizer. Two more children log
 * to a pipe that is full and that nobody reads: they end as well, in time.
 */

#include <zebra.h>

#include <fcntl.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>

#include "lib/frrevent.h"
#include "lib/log.h"
#include "lib/monotime.h"
#include "lib/printfrr.h"
#include "lib/stream.h"
#include "lib/vrf.h"
#include "lib/vrf_zapi.h"
#include "lib/zclient.h"
#include "lib/zlog_targets.h"

#include "tests/helpers/c/fork_alone.h"

#define LINE                                                                                      \
	"VRF add \"GREEN\" id 10 contradicts VRF \"RED\" id 10: testd ends now, a new testd takes zebra's VRFs (exit status 75)"

/* A child: the file it logs to or, without one, the descriptor. */
struct client {
	const char *log_path;
	int log_fd;
	/* started by a program that ignores SIGALRM and blocks it */
	bool alarm_off;
};

/* What it left. */
struct end {
	int status;
	int64_t usecs;
	size_t sent_before, sent_after;
	bool exit_handler_ran;
};

static bool all_ok = true;

static void result(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	fflush(stdout);
	if (!ok)
		all_ok = false;
}

static void die(const char *what)
{
	printf("%s: %s\n", what, safe_strerror(errno));
	exit(1);
}

/* The child. */
static int tell = -1;

static void at_exit(void)
{
	if (write(tell, "X", 1) != 1)
		abort();
}

/* The daemon answers a VRF add with a message, as one that asks for routes. */
static int handle_vrf_add(ZAPI_CALLBACK_ARGS)
{
	zclient_send_router_id_update(zclient, ZEBRA_ROUTER_ID_ADD, AFI_IP, vrf_id);
	return 0;
}

static bool marked;

static int handle_mark(ZAPI_CALLBACK_ARGS)
{
	marked = true;
	return 0;
}

static zclient_handler *const handlers[] = {
	[ZEBRA_VRF_ADD] = handle_vrf_add,
	[ZEBRA_VRF_INVENTORY_DONE] = handle_mark,
};

static void switch_alarm_off(void)
{
	struct sigaction ignore = { .sa_handler = SIG_IGN };
	sigset_t set;

	sigemptyset(&set);
	sigaddset(&set, SIGALRM);
	if (sigaction(SIGALRM, &ignore, NULL) != 0 || sigprocmask(SIG_BLOCK, &set, NULL) != 0)
		exit(1);
}

static void child(const struct client *client, const char *err_path, int tell_fd)
{
	struct event_loop *master;
	struct zclient *zclient;
	struct zlog_cfg_file log_file;
	struct event ev;
	int err = open(err_path, O_CREAT | O_WRONLY | O_APPEND, 0600);

	if (err < 0 || dup2(err, STDERR_FILENO) < 0 || atexit(at_exit) != 0)
		exit(1);
	tell = tell_fd;
	if (client->alarm_off)
		switch_alarm_off();

	zlog_init("testd", "TEST", 0, getuid(), getgid());
	zlog_file_init(&log_file);
	log_file.prio_min = LOG_DEBUG;
	if (client->log_path ? !zlog_file_set_filename(&log_file, client->log_path)
			     : !zlog_file_set_fd(&log_file, client->log_fd))
		exit(1);
	/* as in a daemon, a line waits in the thread's buffer until it is flushed */
	zlog_tls_buffer_init();

	master = event_master_create(NULL);
	vrf_init(NULL, NULL, NULL, NULL);
	zclient = zclient_new(master, &zclient_options_vrf_state, handlers, array_size(handlers));
	zclient_init(zclient, ZEBRA_ROUTE_BGP, 0, NULL);
	event_cancel(&zclient->t_connect);
	if (zclient_start(zclient) != 0)
		exit(1);

	/* the add of RED and the mark */
	while (!marked) {
		if (!event_fetch(master, &ev))
			exit(1);
		event_call(&ev);
	}
	if (write(tell, "R", 1) != 1)
		exit(1);

	while (event_fetch(master, &ev))
		event_call(&ev);
	exit(1);
}

/* zebra. */
static void send_message(int peer, uint16_t command, const char *name)
{
	struct stream *s = stream_new(ZEBRA_MAX_PACKET_SIZ);
	struct vrf_data data = {};
	char vrfname[VRF_NAMSIZ] = {};

	zclient_create_header(s, command, name ? 10 : VRF_DEFAULT);
	if (name) {
		strlcpy(vrfname, name, sizeof(vrfname));
		stream_put(s, &data, sizeof(data));
		stream_put(s, vrfname, VRF_NAMSIZ);
	}
	stream_putw_at(s, 0, stream_get_endp(s));
	if (write(peer, STREAM_DATA(s), stream_get_endp(s)) != (ssize_t)stream_get_endp(s))
		die("write");
	stream_free(s);
}

/* The bytes that are there, to the end of the stream or, without wait, until none is. */
static size_t drain(int fd, bool wait)
{
	char buf[4096];
	size_t total = 0;
	ssize_t n;

	errno = 0;
	while ((n = recv(fd, buf, sizeof(buf), wait ? 0 : MSG_DONTWAIT)) > 0)
		total += n;
	return total;
}

static unsigned int count_in_file(const char *path, const char *what)
{
	char line[1024];
	unsigned int n = 0;
	FILE *f = fopen(path, "r");

	if (!f)
		return 0;
	while (fgets(line, sizeof(line), f))
		n += strstr(line, what) != NULL;
	fclose(f);
	return n;
}

/* A pipe that takes not one byte more, and that blocks who writes to it. */
static void full_pipe(int fds[2])
{
	if (pipe(fds) != 0 || fcntl(fds[1], F_SETFL, O_NONBLOCK) != 0)
		die("pipe");
	while (write(fds[1], "x", 1) == 1)
		;
	if (errno != EAGAIN || fcntl(fds[1], F_SETFL, 0) != 0)
		die("fill the pipe");
}

/* A client that knows RED under the number 10 is told that this is GREEN. */
static struct end end_client(int listener, const struct client *client, const char *err_path)
{
	const struct timeval patience = { .tv_sec = 10 };
	struct timeval told;
	struct end end = {};
	int peer, pipe_fds[2];
	char byte = 0;
	pid_t pid;

	if (pipe(pipe_fds) != 0)
		die("pipe");

	/* the end of both when the child did not come as far as it should */
	alarm(60);
	pid = fork_alone();
	if (pid < 0)
		die("fork");
	if (pid == 0) {
		alarm(60);
		close(listener);
		close(pipe_fds[0]);
		child(client, err_path, pipe_fds[1]);
	}
	close(pipe_fds[1]);

	peer = accept(listener, NULL, NULL);
	if (peer < 0)
		die("accept");
	send_message(peer, ZEBRA_VRF_ADD, "RED");
	send_message(peer, ZEBRA_VRF_INVENTORY_DONE, NULL);
	if (read(pipe_fds[0], &byte, 1) != 1 || byte != 'R')
		die("the client did not take the inventory");
	end.sent_before = drain(peer, false);

	/* a client that goes on is stopped, and shows as one */
	setsockopt(peer, SOL_SOCKET, SO_RCVTIMEO, &patience, sizeof(patience));
	monotime(&told);
	send_message(peer, ZEBRA_VRF_ADD, "GREEN");
	end.sent_after = drain(peer, true);
	if (errno == EAGAIN)
		kill(pid, SIGKILL);
	if (waitpid(pid, &end.status, 0) != pid)
		die("waitpid");
	end.usecs = monotime_since(&told, NULL);
	end.exit_handler_ran = read(pipe_fds[0], &byte, 1) != 0;

	close(pipe_fds[0]);
	close(peer);
	return end;
}

static bool ended_with_75(const struct end *end)
{
	return WIFEXITED(end->status) && WEXITSTATUS(end->status) == 75;
}

int main(int argc, char **argv)
{
	struct sockaddr_un addr = { .sun_family = AF_UNIX };
	char dir[] = "/tmp/test_zclient_vrf_end.XXXXXX";
	char log_path[64], err_path[64];
	struct client client = { .log_path = log_path };
	int listener, log_fds[2];
	struct end end;

	if (!mkdtemp(dir))
		die("mkdtemp");
	snprintfrr(addr.sun_path, sizeof(addr.sun_path), "%s/zserv.api", dir);
	snprintfrr(log_path, sizeof(log_path), "%s/log", dir);
	snprintfrr(err_path, sizeof(err_path), "%s/err", dir);
	listener = socket(AF_UNIX, SOCK_STREAM, 0);
	if (listener < 0 || bind(listener, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
	    listen(listener, 1) != 0)
		die("listen");
	memcpy(&zclient_addr, &addr, sizeof(addr));
	zclient_addr_len = sizeof(addr);

	end = end_client(listener, &client, err_path);
	result("the client talked to zebra before the add", end.sent_before > 0);
	result("the process ends with status 75", ended_with_75(&end));
	result("nothing is sent to zebra after the add", end.sent_after == 0);
	result("no exit handler ran", !end.exit_handler_ran);
	result("the log has the line once",
	       count_in_file(log_path, LINE) == 1 && count_in_file(log_path, "ends now") == 1);

	full_pipe(log_fds);
	client = (struct client){ .log_fd = log_fds[1] };
	end = end_client(listener, &client, err_path);
	result("a log that blocks: status 75 within two seconds",
	       ended_with_75(&end) && end.usecs < 2000000);
	result("a log that blocks: nothing is sent, no exit handler ran",
	       end.sent_after == 0 && !end.exit_handler_ran);

	client.alarm_off = true;
	end = end_client(listener, &client, err_path);
	result("a log that blocks, SIGALRM off: status 75 within two seconds",
	       ended_with_75(&end) && end.usecs < 2000000);
	result("a log that blocks, SIGALRM off: nothing is sent, no exit handler ran",
	       end.sent_after == 0 && !end.exit_handler_ran);

	result("no report of a sanitizer", access(err_path, R_OK) == 0 &&
						   count_in_file(err_path, "Sanitizer") == 0 &&
						   count_in_file(err_path, "runtime error") == 0);

	close(listener);
	unlink(addr.sun_path);
	unlink(log_path);
	unlink(err_path);
	rmdir(dir);
	return all_ok ? 0 : 1;
}
