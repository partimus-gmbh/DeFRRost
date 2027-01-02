// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The file in which bgpd publishes the sign of lib/evpn_lease.h for zebra.
 *
 * It holds the sign alone, in memory both daemons map: one atomic store writes
 * it, one load reads it, no message waits in a queue. A lock of the kernel on
 * the file says that its writer lives. The kernel takes it away with the
 * process, also when that writes a core or nobody reads its sockets.
 *
 * The number has 64 bits, for the count and the deadline have to change in one
 * store: in two, a reader could see the new deadline with the old count. A lock
 * of libatomic is private to a process, so the store has to be free of one. On
 * a target where it is not, a file cannot be opened (ENOTSUP) and the ports stay
 * closed. The same without a clock that goes on while the machine sleeps: with
 * another one a deadline would still hold behind a sleep, when the neighbors
 * have given this node up.
 *
 * Each writer makes a file of its own under a name with its pid, locks it, stores
 * the first sign and renames it into place. So a reader never sees a file without
 * a writer that lived, and another file is another writer. Of two writers the one
 * that renames last is seen. The pid file keeps a second bgpd out before that.
 */

#ifndef _FRR_EVPN_LEASE_FILE_H
#define _FRR_EVPN_LEASE_FILE_H

#include <sys/stat.h>

#include "lib/evpn_lease.h"

#ifdef __cplusplus
extern "C" {
#endif

/* In the run directory. */
#define EVPN_LEASE_FILE "bgpd.lease"

/* The longest time between two questions of a reader, and between two steps of bgpd. */
#define EVPN_LEASE_LOOK_MS 500

/* The clock of the lease, in ms. 0: this system has none. */
extern uint64_t evpn_lease_now(void);

/* Zeroed and with fd -1 at first. */
struct evpn_lease_writer {
	/*
	 * Kept open for the life of the process: closing any descriptor of the
	 * file would let the lock go. So the writer never opens it to read.
	 */
	int fd;
	uint64_t *sign;
};

/* 0, or -errno of what went wrong: then there is no file and it can be tried again. */
extern int evpn_lease_writer_open(struct evpn_lease_writer *writer, const char *path,
				  uint64_t sign);
extern void evpn_lease_writer_store(struct evpn_lease_writer *writer, uint64_t sign);
/* The file stays, without a lock. */
extern void evpn_lease_writer_close(struct evpn_lease_writer *writer);

/* Zeroed and with fd -1 at first. */
struct evpn_lease_reader {
	int fd;
	const uint64_t *sign;
	/* of the file that is open */
	dev_t dev;
	ino_t ino;
	/* a break of this writer was told, with this count */
	bool told;
	uint32_t breaks;
	/* the deadline of the last answer, 0: nobody holds, or there is no sign */
	uint64_t until;
	/* 0, or why there is no sign */
	int error;
};

/*
 * What the sign says at now. EVPN_LEASE_BROKEN comes once for each break and
 * for each new writer, the caller forgets its words then.
 *
 * Nothing wakes the caller when the answer changes. It asks each
 * EVPN_LEASE_LOOK_MS, at the deadline if that is earlier, and before it takes a
 * word "open". On any answer but EVPN_LEASE_HOLDS it closes at once.
 *
 * The lock is seen at the time of the question. A writer that dies behind it is
 * seen by the next one, so EVPN_LEASE_LOOK_MS is part of the time to close.
 */
extern enum evpn_lease_answer evpn_lease_reader_ask(struct evpn_lease_reader *reader,
						    const char *path, uint64_t now);
extern void evpn_lease_reader_close(struct evpn_lease_reader *reader);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_EVPN_LEASE_FILE_H */
