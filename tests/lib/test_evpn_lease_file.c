// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The file of a lease (lib/evpn_lease_file.h) between two processes: this one
 * reads, a child of its own is the writer, for a lock is only seen by others.
 * The writer stores, ends, is killed, is held by a signal, is followed by
 * another one, and the file is missing or is not one of a writer.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <fcntl.h>
#include <signal.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>

#include "lib/evpn_lease_file.h"
#include "lib/printfrr.h"

#include "tests/helpers/c/fork_alone.h"

#define NOW UINT64_C(1000000)

static int failed;
static char path[256];

/* What is done in the middle of the next writer's start, before its file has its name. */
static void (*before_rename)(void);

/* In place of the C library's, also for the calls of the library under test. */
int rename(const char *from, const char *to)
{
	void (*first)(void) = before_rename;

	before_rename = NULL;
	if (first)
		first();
	return renameat(AT_FDCWD, from, AT_FDCWD, to);
}

/* The system has no clock that goes on while the machine sleeps. */
static bool no_boottime;

int clock_gettime(clockid_t clock, struct timespec *ts)
{
	if (no_boottime && clock == CLOCK_BOOTTIME) {
		errno = EINVAL;
		return -1;
	}
	return syscall(SYS_clock_gettime, clock, ts);
}

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

struct child {
	pid_t pid;
	/* a sign to store, its answer is an octet */
	int to, from;
};

static uint64_t sign_of(uint32_t breaks, uint64_t until)
{
	struct evpn_lease lease = { .breaks = breaks, .until = until };

	return evpn_lease_sign(&lease);
}

static void child_store(const struct child *child, uint64_t sign)
{
	char done;

	assert(write(child->to, &sign, sizeof(sign)) == sizeof(sign));
	assert(read(child->from, &done, 1) == 1);
}

/* A writer that opens the file, and stores what it is given until it is killed. */
static struct child child_start(uint64_t first)
{
	int to[2], from[2];
	struct child child;

	assert(pipe(to) == 0 && pipe(from) == 0);
	child.pid = fork_alone();
	assert(child.pid >= 0);
	if (!child.pid) {
		struct evpn_lease_writer writer = { .fd = -1 };
		uint64_t sign;

		close(to[1]);
		close(from[0]);
		if (evpn_lease_writer_open(&writer, path, first))
			_exit(1);
		while (write(from[1], "", 1) == 1 &&
		       read(to[0], &sign, sizeof(sign)) == sizeof(sign))
			evpn_lease_writer_store(&writer, sign);
		evpn_lease_writer_close(&writer);
		_exit(0);
	}
	close(to[0]);
	close(from[1]);
	child.to = to[1];
	child.from = from[0];
	assert(read(child.from, &(char){ 0 }, 1) == 1);
	return child;
}

static void child_end(struct child *child, int sig)
{
	int status;

	if (sig)
		kill(child->pid, sig);
	close(child->to);
	assert(waitpid(child->pid, &status, 0) == child->pid);
	close(child->from);
}

/*
 * Another writer that starts in the middle of this one's start, and goes on when
 * this one is ready.
 */
static struct {
	pid_t pid;
	int go[2], at[2];
} beside;

static void beside_waits(void)
{
	char go;

	assert(write(beside.at[1], "", 1) == 1);
	assert(read(beside.go[0], &go, 1) == 1);
}

static void beside_starts(void)
{
	struct evpn_lease_writer writer = { .fd = -1 };
	char at;

	assert(pipe(beside.go) == 0 && pipe(beside.at) == 0);
	beside.pid = fork_alone();
	assert(beside.pid >= 0);
	if (!beside.pid) {
		close(beside.at[0]);
		before_rename = beside_waits;
		if (evpn_lease_writer_open(&writer, path, sign_of(3, NOW + 9000)))
			_exit(1);
		assert(write(beside.at[1], "", 1) == 1);
		while (true)
			pause();
	}
	close(beside.at[1]);
	assert(read(beside.at[0], &at, 1) == 1);
}

/* false: it could not make its file */
static bool beside_goes_on(void)
{
	char at;

	assert(write(beside.go[1], "", 1) == 1);
	return read(beside.at[0], &at, 1) == 1;
}

int main(int argc, char **argv)
{
	struct evpn_lease_reader reader = { .fd = -1 };
	struct evpn_lease_writer writer = { .fd = -1 };
	char dir[] = "/tmp/test_evpn_lease_file.XXXXXX", made[300];
	struct child child, second;
	uint64_t before;
	int status, fd;

	assert(mkdtemp(dir));
	snprintfrr(path, sizeof(path), "%s/bgpd.lease", dir);
	snprintfrr(made, sizeof(made), "%s.%d", path, (int)getpid());

	check("without a file it waits, and says why",
	      evpn_lease_reader_ask(&reader, path, NOW) == EVPN_LEASE_WAITS &&
		      reader.error == ENOENT);

	child = child_start(sign_of(7, NOW + 1));
	check("a writer that was not seen is a break, told once",
	      evpn_lease_reader_ask(&reader, path, NOW) == EVPN_LEASE_BROKEN &&
		      evpn_lease_reader_ask(&reader, path, NOW) == EVPN_LEASE_HOLDS &&
		      !reader.error);
	check("at the deadline it waits",
	      evpn_lease_reader_ask(&reader, path, NOW + 1) == EVPN_LEASE_WAITS);

	child_store(&child, sign_of(7, NOW + 9000));
	check("a renewal is seen",
	      evpn_lease_reader_ask(&reader, path, NOW + 8999) == EVPN_LEASE_HOLDS);
	child_store(&child, sign_of(8, NOW + 9000));
	check("a break is told once",
	      evpn_lease_reader_ask(&reader, path, NOW) == EVPN_LEASE_BROKEN &&
		      evpn_lease_reader_ask(&reader, path, NOW) == EVPN_LEASE_HOLDS);

	kill(child.pid, SIGSTOP);
	assert(waitpid(child.pid, &status, WUNTRACED) == child.pid && WIFSTOPPED(status));
	check("a writer that stands lives, up to its deadline",
	      evpn_lease_reader_ask(&reader, path, NOW) == EVPN_LEASE_HOLDS &&
		      evpn_lease_reader_ask(&reader, path, NOW + 9000) == EVPN_LEASE_WAITS &&
		      !reader.error);

	child_end(&child, SIGKILL);
	check("a writer that was killed is gone, whatever its deadline",
	      evpn_lease_reader_ask(&reader, path, NOW) == EVPN_LEASE_WAITS &&
		      reader.error == ESRCH);

	/* the same count and deadline as the one before it */
	child = child_start(sign_of(8, NOW + 9000));
	check("the next writer is a break, also with the same count",
	      evpn_lease_reader_ask(&reader, path, NOW) == EVPN_LEASE_BROKEN &&
		      evpn_lease_reader_ask(&reader, path, NOW) == EVPN_LEASE_HOLDS);

	second = child_start(sign_of(8, NOW + 9000));
	child_store(&child, sign_of(8, 0));
	child_end(&child, SIGKILL);
	check("a writer that takes the place of a living one is a break",
	      evpn_lease_reader_ask(&reader, path, NOW) == EVPN_LEASE_BROKEN &&
		      evpn_lease_reader_ask(&reader, path, NOW) == EVPN_LEASE_HOLDS);

	child_end(&second, 0);
	check("a writer that ends leaves the file without a lock",
	      evpn_lease_reader_ask(&reader, path, NOW) == EVPN_LEASE_WAITS &&
		      reader.error == ESRCH && access(path, F_OK) == 0);

	/* it was dead when it was seen first, and the next one is seen all the same */
	child = child_start(sign_of(1, NOW + 9000));
	child_end(&child, SIGKILL);
	check("a dead writer that was not seen before waits",
	      evpn_lease_reader_ask(&reader, path, NOW) == EVPN_LEASE_WAITS);

	fd = open(path, O_WRONLY | O_TRUNC);
	assert(fd >= 0);
	close(fd);
	evpn_lease_reader_close(&reader);
	check("a file of another length waits, and is not kept open",
	      evpn_lease_reader_ask(&reader, path, NOW) == EVPN_LEASE_WAITS &&
		      reader.error == EINVAL && reader.fd == -1);

	assert(unlink(path) == 0);
	check("a file that went waits",
	      evpn_lease_reader_ask(&reader, path, NOW) == EVPN_LEASE_WAITS);
	evpn_lease_reader_close(&reader);

	/* what a writer that died in the middle left */
	assert(mkdir(made, 0700) == 0);
	check("a writer that cannot make the file says so and holds nothing",
	      evpn_lease_writer_open(&writer, path, 0) && writer.fd == -1 && !writer.sign);
	assert(rmdir(made) == 0);
	fd = open(made, O_WRONLY | O_CREAT, 0600);
	assert(fd >= 0);
	close(fd);
	check("and makes it at the next try, over what is left of another one",
	      !evpn_lease_writer_open(&writer, path, 0) && access(made, F_OK) < 0);
	evpn_lease_writer_close(&writer);

	before_rename = beside_starts;
	assert(!evpn_lease_writer_open(&writer, path, sign_of(2, NOW + 9000)));
	check("two writers that start at once have a file each", beside_goes_on());
	check("the one in place has a writer that lives",
	      evpn_lease_reader_ask(&reader, path, NOW) == EVPN_LEASE_BROKEN && reader.breaks == 3);
	kill(beside.pid, SIGKILL);
	assert(waitpid(beside.pid, &status, 0) == beside.pid);
	evpn_lease_reader_close(&reader);
	evpn_lease_writer_close(&writer);
	unlink(path);

	no_boottime = true;
	check("without a clock that goes on while the machine sleeps there is no file",
	      evpn_lease_writer_open(&writer, path, 0) == -ENOTSUP && writer.fd == -1 &&
		      access(path, F_OK) < 0);
	evpn_lease_writer_close(&writer);
	no_boottime = false;
	assert(!evpn_lease_writer_open(&writer, path, 0));
	no_boottime = true;
	check("and a file that is there says nothing",
	      evpn_lease_reader_ask(&reader, path, 0) == EVPN_LEASE_WAITS &&
		      reader.error == ENOTSUP);
	no_boottime = false;
	evpn_lease_reader_close(&reader);
	evpn_lease_writer_close(&writer);

	before = evpn_lease_now();
	check("the clock goes on and is not 0", before && evpn_lease_now() >= before);

	unlink(path);
	rmdir(dir);
	return failed;
}
