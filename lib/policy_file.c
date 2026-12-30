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
#include "vty.h"

/* converts the file that is named behind it */
#define CONVERTER "tools/bgp-convert/convert.py policy"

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

/*
 * The character of the escape at the backslash at, and its length in *len. 0
 * for one that is not printable ASCII, for one that is cut and for none: no
 * name that is looked for has them, and the message prints them as they stand.
 */
static char escaped(const char *at, const char *end, size_t *len)
{
	unsigned int code = 0;

	*len = MIN(end - at, 2);
	if (*len < 2)
		return 0;
	if (at[1] == '"' || at[1] == '\\' || at[1] == '/')
		return at[1];
	if (at[1] != 'u' || end - at < 6)
		return 0;
	for (int i = 2; i < 6; i++) {
		if (!isxdigit((unsigned char)at[i]))
			return 0;
		code = code * 16 + (isdigit((unsigned char)at[i])
					    ? at[i] - '0'
					    : tolower((unsigned char)at[i]) - 'a' + 10);
	}
	if (code < ' ' || code > '~')
		return 0;
	*len = 6;
	return code;
}

/* Behind the quote that opens a string: its text, cut at the size of buf. */
static void read_string(struct scan *scan, char *buf, size_t size)
{
	size_t used = 0, len;
	char one;

	for (; scan->at < scan->end && *scan->at != '"'; scan->at += len) {
		len = 1;
		one = *scan->at == '\\' ? escaped(scan->at, scan->end, &len) : *scan->at;
		if (one) {
			if (used + 1 < size)
				buf[used++] = one;
		} else {
			for (size_t i = 0; i < len && used + 1 < size; i++)
				buf[used++] = scan->at[i];
		}
		for (size_t i = 0; i < len; i++)
			if (scan->at[i] == '\n')
				scan->line++;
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
	/*
	 * The loader takes a line that is longer than its buffer in pieces, and
	 * looks for the divider in each (config_text_from_file()).
	 */
	char piece[VTY_BUFSIZ];
	const char *newline;
	unsigned int line = 1;
	size_t size;

	if (!text)
		return POLICY_FILE_NOT_THERE;
	while (len) {
		size = MIN(len, sizeof(piece) - 1);
		newline = memchr(text, '\n', size);
		if (newline)
			size = newline + 1 - text;
		memcpy(piece, text, size);
		piece[size] = '\0';
		text += size;
		len -= size;
		if (newline)
			line++;
		if (yang_config_section_is_divider(piece, NULL))
			return policy_section_is_old(text, len, line, old) ? POLICY_FILE_OLD_FORMAT
									   : POLICY_FILE_READ;
	}
	return POLICY_FILE_READ;
}

static bool refuse_old;

void policy_reader_refuse_old(bool refuse)
{
	refuse_old = refuse;
}

enum policy_file_answer policy_reader_ask(enum policy_text kind, const char *text, size_t len,
					  struct policy_file_old *old)
{
	if (!text)
		return POLICY_FILE_NOT_THERE;
	if (!refuse_old)
		return POLICY_FILE_READ;
	if (kind == POLICY_TEXT_FILE)
		return policy_file_ask(text, len, old);
	return policy_section_is_old(text, len, 1, old) ? POLICY_FILE_OLD_FORMAT : POLICY_FILE_READ;
}

int policy_file_say(char *buf, size_t size, const char *what, const char *path,
		    const struct policy_file_old *old)
{
	return snprintfrr(buf, size,
			  "%s: routing policy in the format before /policy (\"%s\" in line %u). Nothing of it was loaded.%s%s",
			  what, old->name, old->line,
			  path ? "\nConvert it with: " CONVERTER " " : "", path ?: "");
}
