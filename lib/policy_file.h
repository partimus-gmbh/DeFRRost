// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * A configuration file whose routing policy has the format before /policy.
 *
 * Whoever opens a configuration asks here about the text that it goes on to
 * read, and loads no part of a file with such a policy: the lines of the other
 * daemons would name a policy that is nowhere.
 *
 * Asked are the members of the YANG section: the containers of the old
 * modules, the old names of the bindings, and a binding that names one
 * route-map where a list of policies belongs. A section with a syntax error
 * is asked up to its end all the same, its reader says what is wrong with it.
 *
 * The readers ask by policy_reader_ask() alone. It lets every text pass as long
 * as the daemons obey the old format.
 *
 * No I/O and no log.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_POLICY_FILE_H
#define _FRR_POLICY_FILE_H

#include <stdbool.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

enum policy_file_answer {
	/* nothing speaks against reading it */
	POLICY_FILE_READ,
	POLICY_FILE_NOT_THERE,
	POLICY_FILE_OLD_FORMAT,
	/* It is there and could not be read. A reader's own, nobody is asked for it. */
	POLICY_FILE_NOT_READ,
};

/* The first member of the old format. */
struct policy_file_old {
	/* its text, with its module when the file has it. A long name is cut. */
	char name[64];
	unsigned int line;
};

/*
 * text: the whole file, NULL for one that is not there. old may be NULL, it is
 * written for POLICY_FILE_OLD_FORMAT alone.
 */
extern enum policy_file_answer policy_file_ask(const char *text, size_t len,
					       struct policy_file_old *old);

/* The same for a YANG section alone, line: the number of its first line. */
extern bool policy_section_is_old(const char *json, size_t len, unsigned int line,
				  struct policy_file_old *old);

enum policy_text {
	/* as policy_file_ask() takes it */
	POLICY_TEXT_FILE,
	/* JSON alone, its first line is line 1 */
	POLICY_TEXT_SECTION,
};

/*
 * The question of a reader, in front of the first line that it gives to
 * anybody. Never POLICY_FILE_OLD_FORMAT unless old files are refused.
 */
extern enum policy_file_answer policy_reader_ask(enum policy_text kind, const char *text,
						 size_t len, struct policy_file_old *old);

/* Whether old files are refused, false at the start. */
extern void policy_reader_refuse_old(bool refuse);

/*
 * What is said about the text that is called what: one line, and with path, the
 * file to convert, a second one. The last has no line end. Returns as
 * snprintfrr().
 */
extern int policy_file_say(char *buf, size_t size, const char *what, const char *path,
			   const struct policy_file_old *old);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_POLICY_FILE_H */
