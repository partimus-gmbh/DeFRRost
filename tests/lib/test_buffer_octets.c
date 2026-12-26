// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * What a buffer counts (buffer_octets_in(), buffer_octets_out()): each octet that any of
 * its writers puts in, and each that is written or dropped. What is out is never past what
 * was put in, also behind a write that took a part.
 */

#include <zebra.h>

#include "buffer.h"
#include "network.h"

static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	failed += !ok;
}

static bool counts(const struct buffer *b, uint64_t in, uint64_t out)
{
	if (buffer_octets_in(b) == in && buffer_octets_out(b) == out)
		return true;
	printf("in %" PRIu64 " and not %" PRIu64 ", out %" PRIu64 " and not %" PRIu64 "\n",
	       buffer_octets_in(b), in, buffer_octets_out(b), out);
	return false;
}

/* The octets that wait in the pipe, taken out of it. */
static uint64_t taken(int fd)
{
	char octets[4096];
	uint64_t all = 0;
	ssize_t got;

	while ((got = read(fd, octets, sizeof(octets))) > 0)
		all += got;
	return all;
}

int main(int argc, char **argv)
{
	/* smaller than a line, so that lines and their ends go over the parts of it */
	struct buffer *b = buffer_new(7);
	uint64_t in, out;
	buffer_status_t status;
	bool ok, partly = false;
	int fds[2];

	assert(!pipe(fds));
	set_nonblocking(fds[0]);
	set_nonblocking(fds[1]);

	buffer_put(b, "octets", 6);
	check("what is put in", counts(b, 6, 0));
	/* each line feed gets a carriage return */
	buffer_put_crlf(b, "a line\nand\n\nmore", 16);
	check("lines, with the ends they get", counts(b, 6 + 16 + 3, 0));
	buffer_reset(b);
	check("what is dropped is out", counts(b, 25, 25));

	in = out = 25;
	for (int i = 0; i < 30000; i++) {
		buffer_put(b, "octets", 6);
		buffer_put_crlf(b, "line\n", 5);
		in += 6 + 6;
	}
	ok = counts(b, in, out);
	do {
		status = buffer_flush_available(b, fds[1]);
		out += taken(fds[0]);
		partly |= out < in;
		ok &= status != BUFFER_ERROR && out <= in && counts(b, in, out);
	} while (ok && status == BUFFER_PENDING);
	check("each write that takes a part", ok && partly && out == in);

	buffer_free(b);
	close(fds[0]);
	close(fds[1]);
	return failed;
}
