// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The CLI engines of vtysh: the legacy CLI and the MD-CLI.
 *
 * The MD-CLI engine runs in mgmtd, on a vty of its own (vtysh_mdcli_run()).
 * vtysh sends it every line as "XFRR_mdcli exec", asks it for the state the
 * prompt shows and for help and completion. What stays in vtysh:
 * - the terminal and the prompt,
 * - the switch between the engines, which keeps the context of both: the
 *   MD-CLI context lives in mgmtd's session, the legacy one in vtysh's node,
 * - /show: the show commands of the legacy CLI. A line that makes a whole
 *   show command runs it, a line that is the start of one moves the
 *   MD-CLI's context there, as /show ip does.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <readline/readline.h>

#include "base64.h"
#include "command.h"
#include "memory.h"
#include "vty.h"

#include "vtysh/vtysh.h"
#include "vtysh/vtysh_mdcli.h"

DEFINE_MTYPE_STATIC(MVTYSH, MDCLI_COMPLETION, "MD-CLI completion");

static bool md_active;
/* the engines the session may use, see cli-engine */
static bool legacy_allowed = true;
static bool md_allowed = true;

bool vtysh_mdcli_active(void)
{
	return md_active;
}

/* line as the one word the hidden commands take: a marker character, then
 * the base64 of the text, so that an empty line is a word too
 */
static char *encode(const char *prefix, const char *text, size_t len)
{
	struct base64_encodestate state;
	size_t plen = strlen(prefix);
	char *out = XMALLOC(MTYPE_TMP, plen + len * 2 + 16);
	int w = plen;

	memcpy(out, prefix, plen);
	out[w++] = 'x';
	base64_init_encodestate(&state);
	w += base64_encode_block(text, len, out + w, &state);
	w += base64_encode_blockend(out + w, &state);
	out[w] = '\0';
	return out;
}

/*
 * The state of the MD-CLI session in mgmtd
 */

#define SESSION_ENDED "The MD-CLI session of this vtysh ended with its connection to mgmtd"

struct md_state {
	bool valid;
	bool dirty;
	char mode[4];
	bool explicit_workflow;
	char path[XPATH_MAXLEN];
};

/*
 * The session lives as long as the connection to mgmtd. A line read
 * against its place or mode (by the user from a prompt, or by a script
 * from the lines before) has no meaning once it ended, and a new session
 * starts at / in no mode: the first line after the end fails, unless a
 * prompt has shown the new session first.
 */
static bool session_used; /* a line or a prompt ran in the session */
static bool session_lost; /* the session the next line is read against ended */

static void state_line(void *arg, const char *line)
{
	struct md_state *st = arg;
	char dirty, wf;
	int off = 0;

	if (sscanf(line, "%c %3s %c %n", &dirty, st->mode, &wf, &off) < 3 || !off)
		return;
	st->dirty = dirty == '*';
	st->explicit_workflow = wf == 'e';
	strlcpy(st->path, line + off, sizeof(st->path));
	st->valid = true;
}

static bool get_state(struct md_state *st)
{
	memset(st, 0, sizeof(*st));
	vtysh_mdcli_run("XFRR_mdcli prompt", state_line, st);
	if (st->valid)
		session_used = true;
	return st->valid;
}

/*
 * The state the prompt showed after the last line, valid until the next
 * line: only the session's own lines change its mode and place, so the
 * next line needs no second question for them.
 */
static struct md_state shown;

void vtysh_mdcli_session_ended(void)
{
	shown.valid = false;
	if (session_used)
		session_lost = true;
	session_used = false;
}

static bool in_show(const struct md_state *st)
{
	return !strncmp(st->path, "/show", 5) && (!st->path[5] || st->path[5] == ' ');
}

char *vtysh_mdcli_prompt(void)
{
	static char buf[XPATH_MAXLEN + 256];
	const char *user = getenv("USER");
	const struct md_state *st = &shown;

	if (!user || !*user)
		user = "admin";
	if (get_state(&shown) && session_lost) {
		session_lost = false;
		vty_out(gvty, "%% %s, this is a new one\n", SESSION_ENDED);
	}
	if (!shown.valid)
		snprintfrr(buf, sizeof(buf), "\n[?]\n%s@%s# ", user, cmd_hostname_get());
	else if (st->mode[0] == '-')
		snprintfrr(buf, sizeof(buf), "\n[%s]\n%s@%s# ", st->path, user, cmd_hostname_get());
	else if (st->explicit_workflow)
		snprintfrr(buf, sizeof(buf), "\n%s(%s)[%s]\n%s@%s# ", st->dirty ? "*" : "",
			   st->mode, st->path, user, cmd_hostname_get());
	else
		snprintfrr(buf, sizeof(buf), "\n%s[%s:%s]\n%s@%s# ", st->dirty ? "*" : "",
			   st->mode, st->path, user, cmd_hostname_get());
	return buf;
}

/*
 * Lines of /show
 */

static char *skip_space(const char *s)
{
	while (isspace((unsigned char)*s))
		s++;
	return (char *)s;
}

static bool is_word(const char *line, const char *word)
{
	size_t len = strlen(word);

	return !strncmp(line, word, len) && (!line[len] || isspace((unsigned char)line[len]));
}

/* line is word and nothing after it but white space */
static bool is_only_word(const char *line, const char *word)
{
	return is_word(line, word) && !*skip_space(line + strlen(word));
}

/* The commands of the MD-CLI that run in /show too. */
static bool is_md_command(const char *line)
{
	static const char *const commands[] = {
		"exit",	  "back",	 "top",	      "pwd",	 "quit-config",
		"info",	  "edit-config", "configure", "compare", "validate",
		"commit", "discard",	 "delete",    "insert",	 NULL,
	};

	for (const char *const *p = commands; *p; p++)
		if (is_word(line, *p))
			return true;
	return false;
}

enum show_kind { SHOW_INVALID, SHOW_PREFIX, SHOW_COMPLETE };

/* Is words a whole show command of the legacy CLI, or the start of one? */
static enum show_kind show_classify(const char *words)
{
	enum show_kind kind = SHOW_PREFIX;
	int saved = gvty->node, status;
	struct cmd_token *token;
	vector vline, describe;

	vline = cmd_make_strvec(words);
	if (!vline)
		return SHOW_INVALID;
	vector_set(vline, NULL);

	gvty->node = ENABLE_NODE;
	describe = cmd_describe_command(vline, gvty, &status);
	gvty->node = saved;

	if (status == CMD_ERR_NO_MATCH || status == CMD_ERR_AMBIGUOUS || !describe)
		kind = SHOW_INVALID;
	for (unsigned int i = 0; describe && i < vector_active(describe); i++) {
		token = vector_slot(describe, i);
		if (token && token->type == END_TKN)
			kind = SHOW_COMPLETE;
	}
	if (describe)
		vector_free(describe);
	cmd_free_strvec(vline);
	return kind;
}

/* Run a show command of the legacy CLI. In a configuration node of the
 * legacy context it runs with "do", so that the context stays.
 */
static int legacy_show(const char *line, int pager)
{
	bool was = md_active;
	char *cmd;
	int ret;

	cmd = XMALLOC(MTYPE_TMP, strlen(line) + 4);
	if (gvty->node >= CONFIG_NODE)
		snprintfrr(cmd, strlen(line) + 4, "do %s", line);
	else
		strlcpy(cmd, line, strlen(line) + 4);
	md_active = false;
	ret = vtysh_execute_legacy(cmd, pager);
	md_active = was;
	XFREE(MTYPE_TMP, cmd);
	return ret;
}

/*
 * A line the MD-CLI refuses fails: vtysh -c stops at it, before a commit
 * further down the script takes the lines before it alone.
 */
static int md_refused(int ret)
{
	return ret == CMD_WARNING ? CMD_WARNING_CONFIG_FAILED : ret;
}

static int md_send(const char *line)
{
	char *cmd = encode("XFRR_mdcli exec ", line, strlen(line));
	int ret = vtysh_mdcli_run(cmd, NULL, NULL);

	XFREE(MTYPE_TMP, cmd);
	if (vtysh_mdcli_connected())
		session_used = true;
	return md_refused(ret);
}

/*
 * A line of /show: a whole command runs, the start of one becomes the
 * context. words is the show command so far ("show ip ..."), abs the line
 * to send to the MD-CLI to move there.
 */
static int show_line(const char *words, int pager)
{
	char *abs;
	int ret;

	switch (show_classify(words)) {
	case SHOW_COMPLETE:
		return legacy_show(words, pager);
	case SHOW_PREFIX:
		abs = XMALLOC(MTYPE_TMP, strlen(words) + 2);
		snprintfrr(abs, strlen(words) + 2, "/%s", words);
		ret = md_send(abs);
		XFREE(MTYPE_TMP, abs);
		return ret;
	case SHOW_INVALID:
		break;
	}
	vty_out(gvty, "%% Unknown command: %s\n", words);
	return CMD_ERR_NO_MATCH;
}

/* The show command a line in the MD-CLI means, NULL if it is none. */
static char *show_words(const struct md_state *st, const char *line)
{
	char *words;
	size_t len;

	if (is_word(line, "/show"))
		return XSTRDUP(MTYPE_TMP, line + 1);
	if (line[0] == '/' || is_md_command(line))
		return NULL;
	if (!strcmp(st->path, "/") && is_word(line, "show"))
		return XSTRDUP(MTYPE_TMP, line);
	if (!in_show(st))
		return NULL;
	/* relative to the context: "/show ip" and "route" is "show ip route" */
	len = strlen(st->path) + strlen(line) + 2;
	words = XMALLOC(MTYPE_TMP, len);
	snprintfrr(words, len, "%s %s", st->path + 1, line);
	return words;
}

static int md_execute(const char *line, int pager, const struct md_state *known)
{
	const char *p = skip_space(line);
	struct md_state st;
	char *words;
	int ret;

	if (session_lost) {
		session_lost = false;
		vty_out(gvty,
			"%% %s: the line did not run, the next one runs in a new session at /\n",
			SESSION_ENDED);
		return CMD_WARNING_CONFIG_FAILED;
	}
	if (known->valid)
		st = *known;
	else if (!get_state(&st)) {
		vty_out(gvty, "%% The MD-CLI is not available: mgmtd does not answer\n");
		return CMD_WARNING_CONFIG_FAILED;
	}
	if (st.mode[0] == '-' && !strcmp(st.path, "/") &&
	    (is_word(p, "exit") || is_word(p, "logout") || is_word(p, "quit")))
		exit(0);

	words = show_words(&st, p);
	if (words) {
		ret = show_line(words, pager);
		XFREE(MTYPE_TMP, words);
		return ret;
	}
	return md_send(line);
}

/*
 * The engines of a session
 */

struct engines {
	bool legacy, md, md_first, seen;
};

static void engines_line(void *arg, const char *line)
{
	struct engines *e = arg;
	char word[32];
	int off = 0;

	while (sscanf(line, "%31s%n", word, &off) == 1) {
		bool md = !strcmp(word, "md-cli");

		line += off;
		if (!md && strcmp(word, "legacy-cli"))
			continue;
		if (!e->seen)
			e->md_first = md;
		e->seen = true;
		if (md)
			e->md = true;
		else
			e->legacy = true;
	}
}

void vtysh_mdcli_session_start(void)
{
	struct engines e = {};

	/* without an answer from mgmtd: the legacy CLI, both allowed */
	vtysh_mdcli_run("XFRR_mdcli engines", engines_line, &e);
	if (!e.seen)
		return;
	legacy_allowed = e.legacy;
	md_allowed = e.md;
	md_active = e.md_first;
}

static bool engine_allowed(bool md)
{
	if (md ? md_allowed : legacy_allowed)
		return true;
	vty_out(gvty, "%% The %s is not allowed in this session, see cli-engine\n",
		md ? "MD-CLI" : "legacy CLI");
	return false;
}

/*
 * Switching
 */

static void switch_to(bool md)
{
	if (md == md_active)
		return;
	if (md) {
		vty_out(gvty, "Now in the MD-CLI\n");
	} else {
		vty_out(gvty, "Now in the legacy CLI\n");
		vty_out(gvty,
			"Model-driven top-level nodes are read-only here, change them in the MD-CLI\n");
	}
	md_active = md;
}

/* One line in the other engine, the context of both stays. */
static int other_once(const char *line, int pager, const struct md_state *known)
{
	bool was = md_active;
	int ret;

	switch_to(!was);
	if (md_active)
		ret = md_execute(line, pager, known);
	else
		ret = vtysh_execute_legacy(line, pager);
	switch_to(was);
	return ret;
}

/*
 * A switch vtysh refuses (no engine named, words after the engine, an
 * engine the session may not use) fails like a line the MD-CLI refuses: vtysh -c stops at it, the
 * lines after it would run in the wrong engine.
 */
bool vtysh_mdcli_dispatch(const char *line, int pager, int *ret)
{
	const char *p = skip_space(line);
	struct md_state known;
	const char *rest;

	/* the state shown belongs to a connection that may have ended since */
	vtysh_mdcli_probe();
	known = shown;

	/* a prompt of the legacy CLI asks for none: then it stays invalid */
	shown.valid = false;

	if (p[0] == '/' && p[1] == '!') {
		/* nothing may follow the engine: "/!md-cli discard" does not discard */
		bool md = is_only_word(p + 2, "md-cli");

		*ret = CMD_WARNING_CONFIG_FAILED;
		if (!md && !is_only_word(p + 2, "legacy-cli"))
			vty_out(gvty, "%% /!legacy-cli or /!md-cli\n");
		else if (engine_allowed(md)) {
			switch_to(md);
			*ret = CMD_SUCCESS;
		}
		return true;
	}

	if (p[0] == '/' && p[1] == '/') {
		rest = skip_space(p + 2);
		*ret = CMD_WARNING_CONFIG_FAILED;
		if (!engine_allowed(!md_active))
			return true;
		if (!*rest) {
			switch_to(!md_active);
			*ret = CMD_SUCCESS;
		} else {
			*ret = other_once(rest, pager, &known);
		}
		return true;
	}

	if (!md_active)
		return false;
	*ret = md_execute(line, pager, &known);
	return true;
}

/*
 * Help and completion
 */

struct completions {
	char **words;
	char **help;
	/* the word is the form of one, "<0-65535>:<0-65535>": help shows it, no key types it */
	bool *hint;
	size_t count;
};

static void completion_line(void *arg, const char *line)
{
	struct completions *c = arg;
	bool hint = *line == '\t';
	const char *tab;
	size_t wlen;

	if (hint)
		line++;
	if (!*line)
		return;
	tab = strchr(line, '\t');
	wlen = tab ? (size_t)(tab - line) : strlen(line);
	c->hint = XREALLOC(MTYPE_MDCLI_COMPLETION, c->hint, (c->count + 1) * sizeof(bool));
	c->hint[c->count] = hint;
	c->words = XREALLOC(MTYPE_MDCLI_COMPLETION, c->words, (c->count + 1) * sizeof(char *));
	c->help = XREALLOC(MTYPE_MDCLI_COMPLETION, c->help, (c->count + 1) * sizeof(char *));
	c->words[c->count] = XMALLOC(MTYPE_MDCLI_COMPLETION, wlen + 1);
	memcpy(c->words[c->count], line, wlen);
	c->words[c->count][wlen] = '\0';
	c->help[c->count] = XSTRDUP(MTYPE_MDCLI_COMPLETION, tab ? tab + 1 : "");
	c->count++;
}

static void completions_get(const char *line, size_t len, struct completions *c)
{
	char *cmd = encode("XFRR_mdcli complete ", line, len);

	memset(c, 0, sizeof(*c));
	vtysh_mdcli_run(cmd, completion_line, c);
	XFREE(MTYPE_TMP, cmd);
}

static void completions_free(struct completions *c)
{
	for (size_t i = 0; i < c->count; i++) {
		XFREE(MTYPE_MDCLI_COMPLETION, c->words[i]);
		XFREE(MTYPE_MDCLI_COMPLETION, c->help[i]);
	}
	XFREE(MTYPE_MDCLI_COMPLETION, c->words);
	XFREE(MTYPE_MDCLI_COMPLETION, c->help);
	XFREE(MTYPE_MDCLI_COMPLETION, c->hint);
	c->count = 0;
}

static struct completions current;

static char *completion_generator(const char *text, int state)
{
	static size_t idx;

	if (!state)
		idx = 0;
	while (idx < current.count) {
		const char *w = current.words[idx];

		if (!current.hint[idx++] && !strncmp(w, text, strlen(text)))
			return strdup(w);
	}
	return NULL;
}

char **vtysh_mdcli_completion(const char *text)
{
	completions_free(&current);
	completions_get(rl_line_buffer, rl_point, &current);
	rl_attempted_completion_over = 1;
	return rl_completion_matches(text, completion_generator);
}

int vtysh_mdcli_describe(const char *line, int len)
{
	struct completions c;
	struct md_state st;
	size_t width = 0;
	char *copy, *words;

	/* in /show the legacy CLI knows the words */
	copy = XMALLOC(MTYPE_TMP, len + 1);
	memcpy(copy, line, len);
	copy[len] = '\0';
	words = get_state(&st) ? show_words(&st, skip_space(copy)) : NULL;
	XFREE(MTYPE_TMP, copy);
	if (words) {
		vtysh_legacy_describe(words);
		XFREE(MTYPE_TMP, words);
		return 0;
	}

	completions_get(line, len, &c);
	for (size_t i = 0; i < c.count; i++)
		width = MAX(width, strlen(c.words[i]));
	for (size_t i = 0; i < c.count; i++)
		vty_out(gvty, "  %-*s  %s\n", (int)width, c.words[i], c.help[i]);
	completions_free(&c);
	return 0;
}
