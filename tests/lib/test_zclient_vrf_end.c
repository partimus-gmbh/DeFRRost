// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The end of a daemon at a VRF add that contradicts what it knows. A child
 * process is the client, with a log file, an exit handler and a handler of its
 * own that answers a VRF add. The program is zebra on the other side of the
 * socket and then reads what the child left: its exit status, one line in the
 * log, nothing on the socket, no report of a sanitizer.
 */

#include <zebra.h>

#include <fcntl.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>

#include "lib/frrevent.h"
#include "lib/log.h"
#include "lib/printfrr.h"
#include "lib/stream.h"
#include "lib/vrf.h"
#include "lib/vrf_zapi.h"
#include "lib/zclient.h"
#include "lib/zlog_targets.h"

#define LINE                                                                                      \
	"VRF add \"GREEN\" id 10 contradicts VRF \"RED\" id 10: testd ends now, a new testd takes zebra's VRFs (exit status 75)"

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

static zclient_handler *const handlers[] = {
	[ZEBRA_VRF_ADD] = handle_vrf_add,
};

static void child(const char *log_path, const char *err_path, int tell_fd)
{
	struct event_loop *master;
	struct zclient *zclient;
	struct zlog_cfg_file log_file;
	struct event ev;
	int err = open(err_path, O_CREAT | O_WRONLY, 0600);

	if (err < 0 || dup2(err, STDERR_FILENO) < 0 || atexit(at_exit) != 0)
		exit(1);
	tell = tell_fd;

	zlog_init("testd", "TEST", 0, getuid(), getgid());
	zlog_file_init(&log_file);
	log_file.prio_min = LOG_DEBUG;
	if (!zlog_file_set_filename(&log_file, log_path))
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
	for (int i = 0; i < 2; i++) {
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

int main(int argc, char **argv)
{
	struct sockaddr_un addr = { .sun_family = AF_UNIX };
	char dir[] = "/tmp/test_zclient_vrf_end.XXXXXX";
	char log_path[64], err_path[64];
	int listener, peer, pipe_fds[2], status = 0;
	const struct timeval patience = { .tv_sec = 10 };
	size_t before, after;
	char byte = 0;
	pid_t pid;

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
	if (pipe(pipe_fds) != 0)
		die("pipe");

	/* the end of both when the child did not come as far as it should */
	alarm(60);
	pid = fork();
	if (pid < 0)
		die("fork");
	if (pid == 0) {
		alarm(60);
		close(listener);
		close(pipe_fds[0]);
		child(log_path, err_path, pipe_fds[1]);
	}
	close(pipe_fds[1]);

	peer = accept(listener, NULL, NULL);
	if (peer < 0)
		die("accept");
	send_message(peer, ZEBRA_VRF_ADD, "RED");
	send_message(peer, ZEBRA_VRF_INVENTORY_DONE, NULL);
	if (read(pipe_fds[0], &byte, 1) != 1 || byte != 'R')
		die("the client did not take the inventory");
	before = drain(peer, false);

	/* a client that goes on is stopped, and shows as one */
	setsockopt(peer, SOL_SOCKET, SO_RCVTIMEO, &patience, sizeof(patience));
	send_message(peer, ZEBRA_VRF_ADD, "GREEN");
	after = drain(peer, true);
	if (errno == EAGAIN)
		kill(pid, SIGKILL);
	if (waitpid(pid, &status, 0) != pid)
		die("waitpid");

	result("the client talked to zebra before the add", before > 0);
	result("the process ends with status 75", WIFEXITED(status) && WEXITSTATUS(status) == 75);
	result("nothing is sent to zebra after the add", after == 0);
	result("no exit handler ran", read(pipe_fds[0], &byte, 1) == 0);
	result("the log has the line once",
	       count_in_file(log_path, LINE) == 1 && count_in_file(log_path, "ends now") == 1);
	result("no report of a sanitizer", access(err_path, R_OK) == 0 &&
						   count_in_file(err_path, "Sanitizer") == 0 &&
						   count_in_file(err_path, "runtime error") == 0);

	close(peer);
	close(listener);
	unlink(addr.sun_path);
	unlink(log_path);
	unlink(err_path);
	rmdir(dir);
	return all_ok ? 0 : 1;
}
