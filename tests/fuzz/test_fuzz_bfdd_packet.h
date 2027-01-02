// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _TESTS_FUZZ_TEST_FUZZ_BFDD_PACKET_H
#define _TESTS_FUZZ_TEST_FUZZ_BFDD_PACKET_H

#include <sys/socket.h>

/* The stand-ins of the harness for the system calls of bfdd's sockets. */
extern ssize_t __wrap_recvmsg(int fd, struct msghdr *msg, int flags);
extern ssize_t __wrap_sendto(int fd, const void *buf, size_t len, int flags,
			     const struct sockaddr *to, socklen_t tolen);
extern ssize_t __wrap_sendmsg(int fd, const struct msghdr *msg, int flags);
extern int __wrap_ioctl(int fd, unsigned long request, ...);

#endif /* _TESTS_FUZZ_TEST_FUZZ_BFDD_PACKET_H */
