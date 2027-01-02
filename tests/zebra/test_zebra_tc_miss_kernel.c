// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * zebra's test for frames that the bridge floods, on the kernel this program
 * runs on, and with system calls of the child that fail, wait for ever or are
 * its last: what zebra makes of it, and that no process is left. It needs the
 * right to make a network namespace.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <dirent.h>
#include <linux/rtnetlink.h>
#include <sched.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#ifdef HAVE_ZLIB
#include <zlib.h>
#endif

#include "lib/frrevent.h"
#include "lib/monotime.h"
#include "lib/printfrr.h"
#include "lib/privs.h"

#include "zebra/rt.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_tc_miss_child.h"
#include "zebra/zebra_tc_miss_probe.h"

#include "tests/zebra/test_zebra_tc_miss_plant.h"

/* what zebra/main.c has for the rest of zebra */
struct zebra_privs_t zserv_privs;
uint32_t rt_table_main_id = RT_TABLE_MAIN;
uint32_t rcvbufsize = 128 * 1024;

void zebra_main_router_started(void)
{
}

void zebra_finalize(struct event *event)
{
	_exit(1);
}

static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* ---- what is planted ---- */

static struct plant plant;
/* the file instead of the kernel's configuration, NULL: there is none */
static const char *plant_configuration;

/* of the child that makes them */
static unsigned int calls;

/* for all processes of this program: the calls of the last child, and which one it is */
static struct shared {
	unsigned int calls;
	pid_t child;
	/* the signals zebra sent */
	unsigned int kills;
} *shared;

__typeof__(syscall) __real_syscall, __wrap_syscall;
__typeof__(fork) __real_fork, __wrap_fork;
__typeof__(kill) __real_kill, __wrap_kill;
__typeof__(fopen) __real_fopen, __wrap_fopen;
#ifdef HAVE_ZLIB
__typeof__(gzopen) __real_gzopen, __wrap_gzopen;
#endif

PLANT_CODE long __wrap_syscall(long number, ...)
{
	long a[6];
	va_list args;

	va_start(args, number);
	for (unsigned int i = 0; i < array_size(a); i++)
		a[i] = va_arg(args, long);
	va_end(args);
	shared->calls = calls + 1;
	return plant_syscall(&plant, &calls, __real_syscall, number, a[0], a[1], a[2], a[3], a[4],
			     a[5]);
}

pid_t __wrap_fork(void)
{
	pid_t pid;

	calls = 0;
	pid = __real_fork();
	if (pid > 0)
		shared->child = pid;
	return pid;
}

int __wrap_kill(pid_t pid, int sig)
{
	shared->kills++;
	return __real_kill(pid, sig);
}

FILE *__wrap_fopen(const char *path, const char *mode)
{
	if (strncmp(path, "/boot/config-", 13))
		return __real_fopen(path, mode);
	return plant_configuration ? __real_fopen(plant_configuration, mode) : NULL;
}

#ifdef HAVE_ZLIB
gzFile __wrap_gzopen(const char *path, const char *mode)
{
	return plant_configuration ? __real_gzopen(plant_configuration, mode) : NULL;
}
#endif

/* ---- a zebra that asks, each in a process of its own ---- */

/* What came of it, behind the end of the process. */
struct result {
	enum zebra_tc_miss_state state;
	uint8_t said;
	/* the ms until the answer, and those until the child was taken behind it */
	int64_t answer;
	int64_t taken;
	bool is_there;
};

static bool answered, tick_due;

static void on_answer(void)
{
	answered = true;
}

static void on_tick(struct event *event)
{
	tick_due = false;
}

static bool none_left(void)
{
	siginfo_t info = {};

	return waitid(P_ALL, 0, &info, WEXITED | WNOHANG | WNOWAIT) && errno == ECHILD;
}

/* The ms it took, at most 9 s. */
static int64_t run_until(bool (*is_over)(void))
{
	struct timeval began;
	struct event event;
	int64_t ms;

	monotime(&began);
	for (;;) {
		ms = monotime_since(&began, NULL) / 1000;
		if (is_over() || ms > 9000)
			return ms;
		if (!tick_due)
			event_add_timer_msec(zrouter.master, on_tick, NULL, 5, NULL);
		tick_due = true;
		if (event_fetch(zrouter.master, &event))
			event_call(&event);
	}
}

static bool is_answered(void)
{
	return answered;
}

static void zebra_asks(struct result *r)
{
	zrouter.master = event_master_create("test");
	zebra_tc_miss_probe_init(on_answer);
	zebra_tc_miss_probe_segment("03:00:00:00:00:00:00:00:00:01");
	r->answer = run_until(is_answered);
	r->taken = run_until(none_left);
	r->state = zebra_tc_miss_probe_state()->state;
	r->said = zebra_tc_miss_probe_state()->said;
	r->is_there = answered && none_left();
}

/* It runs with p and the configuration, *r is written when it ends. */
static pid_t zebra_begins(const struct plant *p, const char *configuration, struct result *r)
{
	pid_t pid;

	fflush(stdout);
	pid = __real_fork();
	if (pid)
		return pid;
	plant = *p;
	plant_configuration = configuration;
	zebra_asks(r);
	_exit(0);
}

static struct result *results;

static struct result run(const struct plant *p, const char *configuration)
{
	pid_t pid;

	memset(results, 0, sizeof(*results));
	pid = zebra_begins(p, configuration, results);
	waitpid(pid, NULL, 0);
	return results[0];
}

static bool is(const struct result *r, enum zebra_tc_miss_state state, uint8_t said, int64_t from,
	       int64_t to)
{
	bool ok = r->is_there && r->state == state && r->said == said && r->answer >= from &&
		  r->answer <= to && r->taken <= 1500;

	if (!ok)
		printf("  %s, said %u behind %" PRId64 " ms, the child was taken %" PRId64
		       " ms later%s\n",
		       zebra_tc_miss_state2str(r->state), r->said, r->answer, r->taken,
		       r->is_there ? "" : ", or not at all");
	return ok;
}

/* ---- the cases ---- */

/* What this kernel is built with, as a shell reads it. */
static enum zebra_tc_miss_config kernel_option(void)
{
	enum zebra_tc_miss_config config = ZEBRA_TC_MISS_CONFIG_UNREADABLE;
	FILE *f = popen("{ zcat /proc/config.gz || cat /boot/config-$(uname -r); } 2>/dev/null",
			"r");
	char line[4096];

	while (f && fgets(line, sizeof(line), f))
		config = zebra_tc_miss_config_read(config, line, strlen(line));
	if (f)
		pclose(f);
	return config;
}

static const struct plant nothing;
static uint8_t said_here;
static unsigned int calls_here;

/* The option decides what is seen, where somebody can read it. */
static bool this_kernel(void)
{
	struct result r = run(&nothing, NULL);
	const enum zebra_tc_miss_config option = kernel_option();
	const bool right = r.said == ZEBRA_TC_MISS_SAID_RIGHT;

	said_here = r.said;
	calls_here = shared->calls;
	printf("  said %u behind %" PRId64 " ms and %u calls\n", r.said, r.answer, calls_here);
	if (option == ZEBRA_TC_MISS_CONFIG_ON && !right)
		return false;
	if (option == ZEBRA_TC_MISS_CONFIG_OFF && right)
		return false;
	return is(&r, right ? ZEBRA_TC_MISS_VERIFIED : ZEBRA_TC_MISS_BROKEN,
		  right ? r.said : ZEBRA_TC_MISS_SAID_NONE_TAKEN, 0, 1500);
}

static bool other_kernels(void)
{
	const struct plant none = { .none_taken = true }, all = { .all_taken = true };
	const struct plant ignores = { .ignores = true };
	const bool right = said_here == ZEBRA_TC_MISS_SAID_RIGHT;
	struct result r = run(&none, NULL);
	bool ok = is(&r, ZEBRA_TC_MISS_BROKEN, ZEBRA_TC_MISS_SAID_NONE_TAKEN, 0, 1500);

	r = run(&all, NULL);
	ok &= is(&r, ZEBRA_TC_MISS_BROKEN,
		 right ? ZEBRA_TC_MISS_SAID_ALL_TAKEN : ZEBRA_TC_MISS_SAID_NONE_TAKEN, 0, 1500);
	r = run(&ignores, NULL);
	return is(&r, ZEBRA_TC_MISS_UNSUPPORTED, ZEBRA_TC_MISS_SAID_NOT_SHOWN, 0, 1500) && ok;
}

/* Two errors say that a kernel does not know the key. With any other one it only failed. */
static bool every_error(void)
{
	static struct zebra_tc_miss_plan plan;
	bool ok = zebra_tc_miss_plan_make(&plan);
	/* the filter with the key is the last message */
	const uint8_t step = ZEBRA_TC_MISS_SAID_FAILED + ZEBRA_TC_MISS_STEP_MESSAGE +
			     plan.message_count - 1;

	for (int error = 1; error <= EOPNOTSUPP; error++) {
		const struct plant refuses = { .refuses = error };
		const bool unknown = error == EINVAL || error == EOPNOTSUPP;
		struct result r;

		if (!unknown && error > ERANGE && error != ENOBUFS)
			continue;
		r = run(&refuses, NULL);
		if (is(&r, unknown ? ZEBRA_TC_MISS_UNSUPPORTED : ZEBRA_TC_MISS_UNVERIFIED,
		       unknown ? ZEBRA_TC_MISS_SAID_REFUSED : step, 0, 1500))
			continue;
		printf("  the filter with the key: %s\n", safe_strerror(error));
		ok = false;
	}
	return ok;
}

/* What is open in the child, beside its end of the pipe and its two sockets. */
static bool nothing_of_zebra(void)
{
	const struct plant no = { .call = SYS_close_range, .error = EINVAL };
	const struct plant may_not = { .call = SYS_close_range, .error = EPERM };
	const struct plant hangs = { .hangs_at = 30 };
	const uint8_t said = ZEBRA_TC_MISS_SAID_NOT_STARTED;
	struct result r = run(&no, NULL);
	bool ok = is(&r, ZEBRA_TC_MISS_UNVERIFIED, said, 0, 1500);
	unsigned int count = 0;
	struct dirent *entry;
	char path[64];
	pid_t zebra;
	DIR *dir;

	r = run(&may_not, NULL);
	ok &= is(&r, ZEBRA_TC_MISS_UNVERIFIED, said, 0, 1500);

	shared->child = 0;
	ok &= dup2(STDOUT_FILENO, 900) == 900;
	zebra = zebra_begins(&hangs, NULL, results);
	close(900);
	usleep(700000);
	snprintfrr(path, sizeof(path), "/proc/%d/fd", shared->child);
	dir = opendir(path);
	while (dir && (entry = readdir(dir)))
		count += entry->d_name[0] != '.';
	if (dir)
		closedir(dir);
	waitpid(zebra, NULL, 0);
	if (count != 3)
		printf("  the child has %u descriptors\n", count);
	return ok && count == 3;
}

/* Without a namespace the configuration is asked: what it has, packed or not. */
static bool no_right(void)
{
	const struct plant forbids = { .call = SYS_unshare, .error = EPERM };
	const struct plant full = { .call = SYS_unshare, .error = ENOSPC };
	const uint8_t step = ZEBRA_TC_MISS_SAID_FAILED + ZEBRA_TC_MISS_STEP_NAMESPACE;
	char on[] = "/tmp/uu-on-XXXXXX", off[] = "/tmp/uu-off-XXXXXX";
	static const char text_on[] = "CONFIG_NET=y\n" ZEBRA_TC_MISS_OPTION "=y\n";
	static const char text_off[] = "CONFIG_NET=y\n# " ZEBRA_TC_MISS_OPTION " is not set\n";
	int fd_on = mkstemp(on), fd_off = mkstemp(off);
	bool ok = fd_on >= 0 && fd_off >= 0 &&
		  write(fd_on, text_on, strlen(text_on)) == (ssize_t)strlen(text_on) &&
		  write(fd_off, text_off, strlen(text_off)) == (ssize_t)strlen(text_off);
	const uint8_t no = ZEBRA_TC_MISS_SAID_NO_RIGHT;
	struct result r;

	close(fd_on);
	close(fd_off);
	r = run(&forbids, NULL);
	ok &= is(&r, ZEBRA_TC_MISS_UNVERIFIED, no, 0, 1000);
	r = run(&forbids, on);
	ok &= is(&r, ZEBRA_TC_MISS_UNVERIFIED, no, 0, 1000);
	r = run(&forbids, off);
	ok &= is(&r, ZEBRA_TC_MISS_BROKEN, no, 0, 1000);
	r = run(&full, NULL);
	ok &= is(&r, ZEBRA_TC_MISS_UNVERIFIED, step, 0, 1000);
	unlink(on);
	unlink(off);
	return ok;
}

/* At each of its calls: it waits for ever there, or that is its end. */
static bool cut_off(bool hangs)
{
	const unsigned int count = MIN(calls_here, 200U);
	pid_t pids[200];
	bool ok = count > 20;

	memset(results, 0, sizeof(*results) * count);
	for (unsigned int i = 0; i < count; i++) {
		const struct plant p = { .hangs_at = hangs ? i + 1 : 0,
					 .ends_at = hangs ? 0 : i + 1 };

		pids[i] = zebra_begins(&p, NULL, &results[i]);
		/* some at a time: the kernel makes and removes a namespace for each */
		if (i >= 8)
			waitpid(pids[i - 8], NULL, 0);
	}
	for (unsigned int i = 0; i < count; i++) {
		waitpid(pids[i], NULL, 0);
		/* the one call behind the answer is none it waits for */
		if (results[i].said == said_here && i + 2 > count)
			continue;
		if (is(&results[i], ZEBRA_TC_MISS_UNVERIFIED, ZEBRA_TC_MISS_SAID_NOTHING,
		       hangs ? 1900 : 0, hangs ? 3500 : 1500))
			continue;
		printf("  at call %u\n", i + 1);
		ok = false;
	}
	return ok;
}

static bool child_goes(pid_t child, int with, int64_t ms)
{
	struct timeval began;
	int status = 0;

	monotime(&began);
	while (monotime_since(&began, NULL) / 1000 < ms) {
		if (waitpid(child, &status, WNOHANG) == child)
			return WIFSIGNALED(status) && WTERMSIG(status) == with;
		usleep(5000);
	}
	return false;
}

/* The child waits: zebra is killed, or ends in its order and does not wait for it. */
static bool zebra_goes(bool killed)
{
	const struct plant hangs = { .hangs_at = 30 };
	pid_t zebra;

	shared->child = 0;
	memset(results, 0, sizeof(*results));
	fflush(stdout);
	zebra = killed ? zebra_begins(&hangs, NULL, results) : __real_fork();
	if (!zebra) {
		struct timeval began;
		struct event event;

		plant = hangs;
		zrouter.master = event_master_create("test");
		zebra_tc_miss_probe_init(on_answer);
		zebra_tc_miss_probe_segment("03:00:00:00:00:00:00:00:00:01");
		while (!shared->child && event_fetch(zrouter.master, &event))
			event_call(&event);
		usleep(200000);
		monotime(&began);
		zebra_tc_miss_probe_stop();
		_exit(monotime_since(&began, NULL) < 50000 ? 0 : 1);
	}
	if (killed) {
		usleep(500000);
		kill(zebra, SIGKILL);
		waitpid(zebra, NULL, 0);
	} else {
		int status = 0;

		waitpid(zebra, &status, 0);
		if (!WIFEXITED(status) || WEXITSTATUS(status))
			return false;
	}
	/* this program takes the processes whose parent has gone */
	return shared->child && (child_goes(shared->child, SIGKILL, 500) || none_left());
}

/*
 * The child ends without an answer while zebra does something else, and zebra was started
 * with SIGCHLD ignored. The number stays the child's until zebra has taken it, or a signal
 * could go to another process. taken: somebody else takes it, and then none goes out.
 */
static bool number_is_held(bool taken)
{
	const struct plant ends = { .ends_at = 5 };
	int status = 0;
	pid_t zebra;

	shared->child = 0;
	fflush(stdout);
	zebra = __real_fork();
	if (!zebra) {
		siginfo_t info = {};
		struct event event;
		bool held;

		signal(SIGCHLD, SIG_IGN);
		plant = ends;
		zrouter.master = event_master_create("test");
		zebra_tc_miss_probe_init(on_answer);
		zebra_tc_miss_probe_segment("03:00:00:00:00:00:00:00:00:01");
		while (!shared->child && event_fetch(zrouter.master, &event))
			event_call(&event);
		held = !waitid(P_PID, shared->child, &info, WEXITED | WNOWAIT) &&
		       info.si_pid == shared->child;
		if (taken)
			waitpid(shared->child, NULL, 0);
		/* the answer and its time limit are due together */
		usleep(2100000);
		shared->kills = 0;
		run_until(is_answered);
		run_until(none_left);
		_exit(held && answered && none_left() && !(taken && shared->kills) ? 0 : 1);
	}
	waitpid(zebra, &status, 0);
	return WIFEXITED(status) && !WEXITSTATUS(status);
}

/* zebra was busy for longer than the time limit, and the answer was there all the time. */
static bool answer_waits(void)
{
	pid_t zebra;

	shared->child = 0;
	memset(results, 0, sizeof(*results));
	fflush(stdout);
	zebra = __real_fork();
	if (!zebra) {
		struct event event;

		zrouter.master = event_master_create("test");
		zebra_tc_miss_probe_init(on_answer);
		zebra_tc_miss_probe_segment("03:00:00:00:00:00:00:00:00:01");
		while (!shared->child && event_fetch(zrouter.master, &event))
			event_call(&event);
		usleep(2100000);
		run_until(is_answered);
		run_until(none_left);
		results->said = zebra_tc_miss_probe_state()->said;
		results->is_there = answered && none_left();
		_exit(0);
	}
	waitpid(zebra, NULL, 0);
	return results->is_there && results->said == said_here;
}

static void zebra_handler(int sig)
{
}

/* A signal to all of zebra ends the child, whose zebra only takes note of it. */
static bool signal_ends_child(void)
{
	const struct plant hangs = { .hangs_at = 30 };
	pid_t zebra;

	shared->child = 0;
	memset(results, 0, sizeof(*results));
	signal(SIGTERM, zebra_handler);
	zebra = zebra_begins(&hangs, NULL, results);
	usleep(700000);
	kill(shared->child, SIGTERM);
	waitpid(zebra, NULL, 0);
	signal(SIGTERM, SIG_DFL);
	return is(&results[0], ZEBRA_TC_MISS_UNVERIFIED, ZEBRA_TC_MISS_SAID_NOTHING, 600, 1200);
}

/* zebra stands still: the child ends by its own clock. */
static bool own_deadline(void)
{
	const struct plant hangs = { .hangs_at = 30 };
	char path[64], line[256] = "";
	struct timeval began;
	pid_t zebra;
	int64_t ms;
	FILE *f;

	shared->child = 0;
	memset(results, 0, sizeof(*results));
	monotime(&began);
	zebra = zebra_begins(&hangs, NULL, results);
	usleep(500000);
	kill(zebra, SIGSTOP);
	snprintfrr(path, sizeof(path), "/proc/%d/stat", shared->child);
	do {
		usleep(20000);
		f = fopen(path, "r");
		if (!f || !fgets(line, sizeof(line), f))
			line[0] = '\0';
		if (f)
			fclose(f);
		ms = monotime_since(&began, NULL) / 1000;
	} while (!strstr(line, ") Z ") && ms < 8000);
	kill(zebra, SIGCONT);
	waitpid(zebra, NULL, 0);
	return shared->child && ms > 1000 * ZEBRA_TC_MISS_CHILD_SECONDS - 100 &&
	       ms < 1000 * ZEBRA_TC_MISS_CHILD_SECONDS + 1500;
}

int main(int argc, char **argv)
{
	const int prot = PROT_READ | PROT_WRITE, flags = MAP_SHARED | MAP_ANONYMOUS;

	setvbuf(stdout, NULL, _IOLBF, 0);
	shared = mmap(NULL, sizeof(*shared), prot, flags, -1, 0);
	results = mmap(NULL, sizeof(*results) * 200, prot, flags, -1, 0);
	assert(shared != MAP_FAILED && results != MAP_FAILED);
	prctl(PR_SET_CHILD_SUBREAPER, 1);

	check("this kernel does what its configuration says", this_kernel());
	check("kernels that match nothing, all, or ignore the key", other_kernels());
	check("every error the filter with the key can get", every_error());
	check("the child has nothing of zebra open, or there is no test", nothing_of_zebra());
	check("without the right to a namespace the configuration is asked", no_right());
	check("the child ends at any of its calls", cut_off(false));
	check("the child waits for ever at any of its calls", cut_off(true));
	check("zebra is killed while the child waits", zebra_goes(true));
	check("zebra ends while the child waits", zebra_goes(false));
	check("a signal to both ends the child", signal_ends_child());
	check("the number of an ended child is held until zebra takes it", number_is_held(false));
	check("no signal goes to a child that somebody else took", number_is_held(true));
	check("an answer that waits for zebra counts, also behind the time limit", answer_waits());
	check("zebra stands still, and the child ends by itself", own_deadline());
	check("no process is left", none_left());
	return failed;
}
