// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * A configuration file whose routing policy has the format before /policy,
 * see lib/policy_file.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "model_driven.h"
#include "policy_file.h"
#include "printfrr.h"

#define FILTERS	       "frr-filter:lib"
#define BINDING	       "route-map"
#define ALL_PROTOCOLS  "all-protocols"
#define NAME_MAX_BYTES sizeof(((struct policy_file_old *)NULL)->name)

/* The members around the place that is read, the outermost first. */
#define LEVELS 4

struct scan {
	const char *at;
	const char *end;
	unsigned int line;
	/* open objects and arrays */
	unsigned int depth;
	char names[LEVELS][NAME_MAX_BYTES];
	/* the member whose value comes next, empty in an array */
	char member[NAME_MAX_BYTES];
};

static const char *plain(const char *name)
{
	const char *colon = strrchr(name, ':');

	return colon ? colon + 1 : name;
}

static void skip_space(struct scan *scan)
{
	for (; scan->at < scan->end && isspace((unsigned char)*scan->at); scan->at++)
		if (*scan->at == '\n')
			scan->line++;
}

/* Behind the quote that opens a string: its bytes as they stand, cut at the size of buf. */
static void read_string(struct scan *scan, char *buf, size_t size)
{
	size_t used = 0;

	for (; scan->at < scan->end && *scan->at != '"'; scan->at++) {
		if (*scan->at == '\n')
			scan->line++;
		if (used + 1 < size)
			buf[used++] = *scan->at;
		if (*scan->at == '\\' && scan->at + 1 < scan->end) {
			scan->at++;
			if (used + 1 < size)
				buf[used++] = *scan->at;
		}
	}
	buf[used] = '\0';
	if (scan->at < scan->end)
		scan->at++;
}

/* The name of a member at its place, whatever its value is. */
static bool name_is_old(const struct scan *scan)
{
	const char *name = plain(scan->member);
	size_t len = strlen(name), binding = strlen(BINDING);

	if (scan->depth == 1 && (strmatch(scan->member, "frr-route-map:lib") ||
				 strmatch(scan->member, "frr-bgp-policy:bgp-policy")))
		return true;
	/* an access list stays where it is */
	if (scan->depth == 2 && strmatch(scan->names[1], FILTERS) && strmatch(name, "prefix-list"))
		return true;
	return strmatch(name, BINDING) || (len > binding && name[len - binding - 1] == '-' &&
					   strmatch(name + len - binding, BINDING));
}

static bool value_is_old(const struct scan *scan, const char *value)
{
	const char *name = plain(scan->member);

	/* it has the same name in both formats, and takes a list now */
	if (strmatch(name, ALL_PROTOCOLS))
		return true;
	return scan->depth > 1 && strmatch(scan->names[1], FILTERS) && strmatch(name, "type") &&
	       strmatch(value, "mac");
}

bool policy_section_is_old(const char *json, size_t len, unsigned int line,
			   struct policy_file_old *old)
{
	struct scan scan = { .at = json, .end = json + len, .line = line };
	char word[NAME_MAX_BYTES];
	unsigned int began;
	bool found = false;

	while (!found) {
		skip_space(&scan);
		if (scan.at == scan.end)
			return false;
		began = scan.line;
		switch (*scan.at++) {
		case '{':
		case '[':
			if (scan.depth < LEVELS)
				strlcpy(scan.names[scan.depth], scan.member, NAME_MAX_BYTES);
			scan.depth++;
			scan.member[0] = '\0';
			break;
		case '}':
		case ']':
			if (scan.depth)
				scan.depth--;
			scan.member[0] = '\0';
			break;
		case '"':
			read_string(&scan, word, sizeof(word));
			skip_space(&scan);
			if (scan.at < scan.end && *scan.at == ':') {
				scan.at++;
				strlcpy(scan.member, word, sizeof(scan.member));
				found = name_is_old(&scan);
			} else {
				found = value_is_old(&scan, word);
			}
			break;
		default:
			/* a number, true, null, or an error for the one who reads it */
			break;
		}
	}
	if (old) {
		strlcpy(old->name, scan.member, sizeof(old->name));
		old->line = began;
	}
	return true;
}

enum policy_file_answer policy_file_ask(const char *text, size_t len, struct policy_file_old *old)
{
	/* the divider with the word behind it. A longer line is none. */
	char divider[128];
	const char *at = text, *next, *end = text + len;

	if (!text)
		return POLICY_FILE_NOT_THERE;
	for (unsigned int line = 1; at < end; line++, at = next) {
		next = memchr(at, '\n', end - at);
		next = next ? next + 1 : end;
		if ((size_t)(next - at) >= sizeof(divider))
			continue;
		memcpy(divider, at, next - at);
		divider[next - at] = '\0';
		if (yang_config_section_is_divider(divider, NULL))
			return policy_section_is_old(next, end - next, line + 1, old)
				       ? POLICY_FILE_OLD_FORMAT
				       : POLICY_FILE_READ;
	}
	return POLICY_FILE_READ;
}

int policy_file_say(char *buf, size_t size, const char *path, const struct policy_file_old *old)
{
	return snprintfrr(buf, size,
			  "%s: routing policy in the format before /policy (\"%s\" in line %u). Nothing of this file was loaded.\n"
			  "Convert it with: policy-migrate %s\n",
			  path, old->name, old->line, path);
}
