// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The file in which bgpd publishes how long an EVPN port may stay open.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <fcntl.h>
#include <sys/mman.h>
#include <time.h>

#include "lib/evpn_lease_file.h"
#include "lib/printfrr.h"

/* The one place that stores and loads the sign. */
#if defined(__GCC_ATOMIC_LLONG_LOCK_FREE) && __GCC_ATOMIC_LLONG_LOCK_FREE == 2
#define SIGN_SUPPORTED true
_Static_assert(__atomic_always_lock_free(sizeof(uint64_t), 0), "the sign is one store");

static inline void sign_store(uint64_t *at, uint64_t sign)
{
	__atomic_store_n(at, sign, __ATOMIC_SEQ_CST);
}

static inline uint64_t sign_load(const uint64_t *at)
{
	return __atomic_load_n(at, __ATOMIC_SEQ_CST);
}
#else
/* never called: no file is opened */
#define SIGN_SUPPORTED false

static inline void sign_store(uint64_t *at, uint64_t sign)
{
}

static inline uint64_t sign_load(const uint64_t *at)
{
	return 0;
}
#endif

uint64_t evpn_lease_now(void)
{
#ifdef CLOCK_BOOTTIME
	struct timespec ts;

	if (clock_gettime(CLOCK_BOOTTIME, &ts) == 0)
		return (uint64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
#endif
	return 0;
}

static bool supported(void)
{
	return SIGN_SUPPORTED && evpn_lease_now();
}

void evpn_lease_writer_close(struct evpn_lease_writer *writer)
{
	if (writer->sign)
		munmap(writer->sign, sizeof(*writer->sign));
	writer->sign = NULL;
	if (writer->fd >= 0)
		close(writer->fd);
	writer->fd = -1;
}

static int writer_make(struct evpn_lease_writer *writer, const char *path, const char *made,
		       uint64_t sign)
{
	struct flock lock = { .l_type = F_WRLCK, .l_whence = SEEK_SET };
	void *map;

	if (unlink(made) < 0 && errno != ENOENT)
		return -errno;
	writer->fd = open(made, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0640);
	if (writer->fd < 0 || ftruncate(writer->fd, sizeof(sign)) < 0 ||
	    fcntl(writer->fd, F_SETLK, &lock) < 0)
		return -errno;

	map = mmap(NULL, sizeof(sign), PROT_READ | PROT_WRITE, MAP_SHARED, writer->fd, 0);
	if (map == MAP_FAILED)
		return -errno;
	writer->sign = map;
	evpn_lease_writer_store(writer, sign);

	return rename(made, path) < 0 ? -errno : 0;
}

int evpn_lease_writer_open(struct evpn_lease_writer *writer, const char *path, uint64_t sign)
{
	char made[MAXPATHLEN];
	int error;

	if (!supported())
		return -ENOTSUP;

	/* a name of this process alone: another one that starts now renames its own */
	if (snprintfrr(made, sizeof(made), "%s.%d", path, (int)getpid()) >= (int)sizeof(made))
		return -ENAMETOOLONG;

	error = writer_make(writer, path, made, sign);
	if (error) {
		evpn_lease_writer_close(writer);
		unlink(made);
	}
	return error;
}

void evpn_lease_writer_store(struct evpn_lease_writer *writer, uint64_t sign)
{
	sign_store(writer->sign, sign);
}

void evpn_lease_reader_close(struct evpn_lease_reader *reader)
{
	if (reader->sign)
		munmap((void *)reader->sign, sizeof(*reader->sign));
	reader->sign = NULL;
	if (reader->fd >= 0)
		close(reader->fd);
	reader->fd = -1;
	reader->told = false;
}

static int reader_map(struct evpn_lease_reader *reader, const char *path)
{
	struct stat st;
	void *map;

	reader->fd = open(path, O_RDONLY | O_CLOEXEC);
	if (reader->fd < 0 || fstat(reader->fd, &st) < 0)
		return -errno;
	if (st.st_size != sizeof(uint64_t))
		return -EINVAL;
	map = mmap(NULL, sizeof(uint64_t), PROT_READ, MAP_SHARED, reader->fd, 0);
	if (map == MAP_FAILED)
		return -errno;
	reader->sign = map;
	reader->dev = st.st_dev;
	reader->ino = st.st_ino;
	return 0;
}

/* The file at path now. While the old one is open, no new one gets its number. */
static int reader_open(struct evpn_lease_reader *reader, const char *path)
{
	struct stat st;
	int error;

	if (!supported())
		return -ENOTSUP;
	if (stat(path, &st) < 0)
		return -errno;
	if (reader->sign && st.st_dev == reader->dev && st.st_ino == reader->ino)
		return 0;

	evpn_lease_reader_close(reader);
	error = reader_map(reader, path);
	if (error)
		evpn_lease_reader_close(reader);
	return error;
}

/* 0 while the writer lives */
static int reader_writer_gone(const struct evpn_lease_reader *reader)
{
	struct flock lock = { .l_type = F_WRLCK, .l_whence = SEEK_SET };

	if (fcntl(reader->fd, F_GETLK, &lock) < 0)
		return -errno;
	return lock.l_type == F_UNLCK ? -ESRCH : 0;
}

enum evpn_lease_answer evpn_lease_reader_ask(struct evpn_lease_reader *reader, const char *path,
					     uint64_t now)
{
	enum evpn_lease_answer answer;
	uint64_t sign = 0;

	reader->error = -reader_open(reader, path);
	/* the lock first: a sign read behind it is one of a writer that lived */
	if (!reader->error)
		reader->error = -reader_writer_gone(reader);
	if (!reader->error)
		sign = sign_load(reader->sign);
	reader->until = evpn_lease_sign_until(sign);

	answer = evpn_lease_ask(!reader->error, reader->told, reader->breaks, sign, now);
	if (answer == EVPN_LEASE_BROKEN) {
		reader->told = true;
		reader->breaks = evpn_lease_sign_breaks(sign);
	}
	return answer;
}
