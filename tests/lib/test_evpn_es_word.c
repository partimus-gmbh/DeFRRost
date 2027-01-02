// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Where the frames for a host on a single-active Ethernet segment go, by what
 * the nodes of the segment say of the host's EVI (lib/evpn_es_forward.h).
 *
 * The rule stands here a second time, as an ordered table of which the first
 * row that matches counts. It is asked for four nodes, each with every state
 * its routes can have, in both modes, with addresses of one family and of two,
 * and with each reporter, also one that is no node of the segment. For each the
 * node that has the frames, and the one that has them when that node leaves
 * the segment, before anybody makes another word.
 *
 * Then the rows of test_evpn_es_word.tbl, which the topotests ask too.
 */

#include <zebra.h>

#include "lib/evpn_es_forward.h"
#include "lib/frrstr.h"
#include "lib/memory.h"

#define NODES 4
/* the last reporter is none of the nodes */
#define REPORTERS (NODES + 1)
#define NOBODY	  -1
/* every active node, by the segment's own group */
#define ALL -2

static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* What the routes of a node say. */
struct state {
	bool in_segment;
	bool in_evi;
	struct evpn_ho_said said;
};

static const struct state states[] = {
	{},
	/* what it says without a route in the segment, or in the EVI, is not heard */
	{ false, false, { EVPN_HO_L2_ONE, true, false } },
	{ true, false, {} },
	{ true, false, { EVPN_HO_L2_ONE, true, false } },
	{ true, true, {} },
	{ true, true, { EVPN_HO_L2_SEVERAL, false, false } },
	{ true, true, { EVPN_HO_L2_ONE, false, false } },
	{ true, true, { EVPN_HO_L2_ONE, false, true } },
	{ true, true, { EVPN_HO_L2_ONE, true, false } },
	{ true, true, { EVPN_HO_L2_ONE, true, true } },
};

/* Their numerical order is that of their numbers. */
static struct ipaddr v4[REPORTERS], v6[REPORTERS];

static void addresses_make(void)
{
	static const char *const texts[2][REPORTERS] = {
		{ "9.0.0.2", "10.0.0.1", "192.0.2.3", "192.0.2.200", "192.0.2.201" },
		{ "2001:db8::9", "2001:db8::a", "2001:db8:0:1::", "2001:db8:1::", "2001:db8:2::" },
	};

	for (size_t i = 0; i < REPORTERS; i++) {
		assert(!str2ipaddr(texts[0][i], &v4[i]));
		assert(!str2ipaddr(texts[1][i], &v6[i]));
	}
}

struct segment {
	enum evpn_es_mode mode;
	size_t count;
	const struct state *nodes[NODES];
	/* the ones with an IPv6 address */
	unsigned int v6;
};

static const struct ipaddr *address(const struct segment *s, int node)
{
	return CHECK_FLAG(s->v6, 1U << node) ? &v6[node] : &v4[node];
}

/* The table. */

static bool is_open(const struct state *n)
{
	return n->in_segment && n->in_evi && n->said.l2 == EVPN_HO_L2_ONE && n->said.p;
}

static bool is_backup(const struct state *n)
{
	return n->in_segment && n->in_evi && n->said.l2 == EVPN_HO_L2_ONE && n->said.b &&
	       !n->said.p;
}

static bool is_silent(const struct state *n)
{
	return n->in_segment && n->in_evi && n->said.l2 != EVPN_HO_L2_ONE;
}

struct due {
	int row;
	int to;
	/* when "to" has left the segment */
	int behind;
};

#define ROWS 11

/* The only node that is active in the segment without the one that is out, NOBODY: none or several. */
static int only_one(unsigned int active, int out)
{
	if (out >= 0)
		UNSET_FLAG(active, 1U << out);
	return active && !(active & (active - 1)) ? ffs(active) - 1 : NOBODY;
}

static struct due due(const struct segment *s, int r)
{
	unsigned int active = 0, families = 0;
	int primary = NOBODY, backup = NOBODY, backups = 0;
	bool here = r < (int)s->count && s->nodes[r]->in_segment;

	for (int i = s->count - 1; i >= 0; i--) {
		if (!s->nodes[i]->in_segment)
			continue;
		SET_FLAG(active, 1U << i);
		SET_FLAG(families, CHECK_FLAG(s->v6, 1U << i) ? 2 : 1);
		if (is_open(s->nodes[i]))
			primary = i;
		if (is_backup(s->nodes[i])) {
			backup = i;
			backups++;
		}
	}
	if (s->mode == EVPN_ES_ALL_ACTIVE)
		return (struct due){ 1, active ? ALL : NOBODY, NOBODY };
	if (families == 3)
		return (struct due){ 2, here ? r : only_one(active, NOBODY),
				     here ? only_one(active, r) : NOBODY };
	if (primary >= 0 && backups == 1)
		return (struct due){ 3, primary, backup };
	if (primary >= 0 && here && r != primary)
		return (struct due){ 4, primary, r };
	if (primary >= 0)
		return (struct due){ 5, primary, only_one(active, primary) };
	if (backups == 1 && !here)
		return (struct due){ 8, backup, only_one(active, backup) };
	if (backups == 1 && r == backup)
		return (struct due){ 9, backup, only_one(active, backup) };
	if (backups == 1 && !is_silent(s->nodes[r]))
		return (struct due){ 6, backup, r };
	if (backups == 1)
		return (struct due){ 7, r, backup };
	if (here)
		return (struct due){ 10, r, only_one(active, r) };
	return (struct due){ 11, only_one(active, NOBODY), NOBODY };
}

/* The functions. */

static void word_of(const struct segment *s, struct evpn_es_word *word, bool backwards)
{
	struct evpn_es_voice voices[NODES];

	for (size_t i = 0; i < s->count; i++) {
		const struct state *n = s->nodes[i];

		voices[backwards ? s->count - 1 - i : i] = (struct evpn_es_voice){
			address(s, i), evpn_es_part(n->in_segment, n->in_evi, &n->said)
		};
	}
	evpn_es_word_make(word, s->mode, voices, s->count);
}

/* The node that way leads to in s without the one that is out. */
static int goes_to(const struct segment *s, const struct evpn_es_way *way, int out)
{
	struct evpn_es_seen seen = {};
	enum evpn_es_answer answer;
	const struct ipaddr *to;

	for (int i = 0; i < (int)s->count; i++)
		if (i != out && s->nodes[i]->in_segment)
			evpn_es_see(&seen, way, address(s, i));
	answer = evpn_es_forward(s->mode, &seen);
	if (answer == EVPN_ES_TO_ALL)
		return ALL;
	to = evpn_es_forward_to(answer, way, &seen);
	for (int i = 0; to && i < (int)s->count; i++)
		if (ipaddr_is_same(address(s, i), to))
			return i;
	return NOBODY;
}

static bool says_nothing(const struct segment *s)
{
	for (size_t i = 0; i < s->count; i++)
		if (s->nodes[i]->in_segment && s->nodes[i]->in_evi &&
		    (s->nodes[i]->said.p || s->nodes[i]->said.b))
			return false;
	return true;
}

static struct {
	unsigned int rows[ROWS + 1];
	bool to, behind, order, none, once, second_only;
} seen_ok = { .to = true,
	      .behind = true,
	      .order = true,
	      .none = true,
	      .once = true,
	      .second_only = true };

static void segment_check(const struct segment *s)
{
	struct evpn_es_word word = {}, other = {};
	struct due want;
	struct evpn_es_way way;
	int to;

	word_of(s, &word, false);
	word_of(s, &other, true);
	seen_ok.order &= evpn_es_word_is_same(&word, &other);
	/* it takes the place of what stood there */
	word_of(s, &other, false);
	seen_ok.once &= evpn_es_word_is_same(&word, &other);
	if (says_nothing(s))
		seen_ok.none &= evpn_es_word_is_none(&word);
	if (evpn_es_word_is_none(&word))
		seen_ok.none &= !word.rest && !word.closed_count && !word.closed;
	seen_ok.second_only &= !word.closed_count ||
			       (IS_IPADDR_NONE(&word.first) && !IS_IPADDR_NONE(&word.second));

	for (int r = 0; r < REPORTERS; r++) {
		const struct ipaddr *reporter = r < (int)s->count ? address(s, r) : &v4[r];

		want = due(s, r);
		way = evpn_es_way(reporter, &word);
		seen_ok.rows[want.row]++;
		to = goes_to(s, &way, NOBODY);
		seen_ok.to &= to == want.to;
		if (to >= 0)
			seen_ok.behind &= goes_to(s, &way, to) == want.behind;
	}
	evpn_es_word_clear(&word);
	evpn_es_word_clear(&other);
}

static void every_segment_check(void)
{
	bool every_row = true;

	for (size_t count = 0; count <= NODES; count++) {
		size_t all = 1;

		for (size_t i = 0; i < count; i++)
			all *= array_size(states);
		for (size_t n = 0; n < all << count; n++) {
			struct segment s = { .count = count, .v6 = n / all };
			size_t left = n % all;

			for (size_t i = 0; i < count; i++, left /= array_size(states))
				s.nodes[i] = &states[left % array_size(states)];
			for (s.mode = EVPN_ES_ALL_ACTIVE; s.mode <= EVPN_ES_SINGLE_ACTIVE; s.mode++)
				segment_check(&s);
		}
	}
	for (int row = 1; row <= ROWS; row++)
		every_row &= seen_ok.rows[row] > 0;
	check("every segment of up to four nodes: the frames go to the node of the table",
	      seen_ok.to);
	check("that node leaves the segment: they go to the one behind it at once", seen_ok.behind);
	check("each row of the table was asked", every_row);
	check("the order of the nodes plays no part", seen_ok.order);
	check("a word takes the place of the one before", seen_ok.once);
	check("nobody says a bit: there is no word", seen_ok.none);
	check("closed nodes are named beside a second name alone", seen_ok.second_only);
}

/* A backup and count nodes that say they are closed. */
static void closed_check(void)
{
	static struct ipaddr nodes[EVPN_ES_CLOSED_MAX + 2];
	struct evpn_es_voice voices[EVPN_ES_CLOSED_MAX + 2];
	struct evpn_es_word word = {}, other = {};
	struct evpn_es_way way;
	bool ok = true;

	for (size_t i = 0; i < array_size(nodes); i++) {
		nodes[i].ipa_type = IPADDR_V4;
		nodes[i].ipaddr_v4.s_addr = htonl(0xc6120000 + i);
		voices[i] = (struct evpn_es_voice){ &nodes[i], EVPN_ES_SHUT };
	}
	voices[7].part = EVPN_ES_BACKUP;
	evpn_es_word_make(&word, EVPN_ES_SINGLE_ACTIVE, voices, EVPN_ES_CLOSED_MAX + 1);
	for (size_t i = 0; i <= EVPN_ES_CLOSED_MAX; i++) {
		way = evpn_es_way(&nodes[i], &word);
		ok &= ipaddr_is_same(&way.to, &nodes[7]);
	}
	check("as many closed nodes as a message can name: all hosts to the backup",
	      ok && word.closed_count == EVPN_ES_CLOSED_MAX);

	evpn_es_word_make(&word, EVPN_ES_SINGLE_ACTIVE, voices, EVPN_ES_CLOSED_MAX + 2);
	check("one more: there is no word", evpn_es_word_is_none(&word) && !word.closed);

	/* two words that name the same node and differ in a closed one alone */
	evpn_es_word_make(&word, EVPN_ES_SINGLE_ACTIVE, voices, 10);
	voices[9].node = &nodes[11];
	evpn_es_word_make(&other, EVPN_ES_SINGLE_ACTIVE, voices, 10);
	check("another closed node is another word", !evpn_es_word_is_same(&word, &other));
	evpn_es_word_clear(&word);
	evpn_es_word_clear(&other);
	check("a word that was cleared is none", evpn_es_word_is_none(&word) && !word.closed);
}

static void reason_check(void)
{
	struct evpn_es_word word = {};
	const struct evpn_es_voice voices[] = {
		{ &v4[0], EVPN_ES_SILENT },
		{ &v4[1], EVPN_ES_PRIMARY },
		{ &v4[2], EVPN_ES_BACKUP },
		{ &v4[3], EVPN_ES_SHUT },
	};

	evpn_es_word_make(&word, EVPN_ES_SINGLE_ACTIVE, voices, array_size(voices));
	check("why frames go to a node",
	      evpn_es_reason(&v4[1], &v4[0], &word) == EVPN_ES_SAYS_PRIMARY &&
		      evpn_es_reason(&v4[1], &v4[1], &word) == EVPN_ES_SAYS_PRIMARY &&
		      evpn_es_reason(&v4[2], &v4[0], &word) == EVPN_ES_SAYS_BACKUP &&
		      evpn_es_reason(&v4[0], &v4[0], &word) == EVPN_ES_REPORTS_HOST &&
		      evpn_es_reason(&v4[3], &v4[0], &word) == EVPN_ES_ONLY_OTHER_NODE &&
		      evpn_es_reason(&v4[1], &v4[1], NULL) == EVPN_ES_REPORTS_HOST &&
		      evpn_es_reason(&v4[1], &v4[0], NULL) == EVPN_ES_ONLY_OTHER_NODE);
	evpn_es_word_clear(&word);
}

/*
 * The rows of the topotests. A node there is "PER-ES:PER-EVI", see
 * tests/topotests/lib/evpn_es_word.py.
 */
static const char names[] = "VWX";

static struct state row_state(const char *per_es, const char *per_evi)
{
	struct state n = {};

	n.in_segment = strchr("SA6", *per_es) && !strmatch(per_evi, "x");
	n.in_evi = n.in_segment && !strmatch(per_evi, "-");
	if (strmatch(per_evi, "two"))
		n.said.l2 = EVPN_HO_L2_SEVERAL;
	else if (!strmatch(per_evi, "none") && !strmatch(per_evi, "-") && !strmatch(per_evi, "x"))
		n.said = (struct evpn_ho_said){ EVPN_HO_L2_ONE, strchr(per_evi, 'P'),
						strchr(per_evi, 'B') };
	return n;
}

/* What a column of the table says: a name, or "-". */
static bool row_is(const struct segment *s, const char *column, int to)
{
	if (to == ALL) {
		for (size_t i = 0; i < s->count; i++)
			if (!!strchr(column, names[i]) != s->nodes[i]->in_segment)
				return false;
		return true;
	}
	return strlen(column) == 1 && (to == NOBODY ? *column == '-' : *column == names[to]);
}

static bool row_check(char **column)
{
	struct segment s = { .count = 3 };
	struct state nodes[3];
	struct evpn_es_word word = {};
	struct evpn_es_way way;
	int reporter = strchr(names, *column[1]) - names, to;
	bool ok;

	for (size_t i = 0; i < 3; i++) {
		char *per_evi = strchr(column[2 + i], ':');

		assert(per_evi);
		*per_evi++ = '\0';
		nodes[i] = row_state(column[2 + i], per_evi);
		s.nodes[i] = &nodes[i];
		if (strchr("S6", *column[2 + i]))
			s.mode = EVPN_ES_SINGLE_ACTIVE;
		if (strmatch(column[2 + i], "6"))
			SET_FLAG(s.v6, 1U << i);
	}
	word_of(&s, &word, false);
	way = evpn_es_way(address(&s, reporter), &word);
	to = goes_to(&s, &way, NOBODY);
	ok = row_is(&s, column[7], to);

	/* "to" has left, and what the others say has been read */
	if (to >= 0) {
		bool single = false;

		nodes[to] = (struct state){};
		for (int i = 0; i < 3; i++)
			single |= i != to && strchr("S6", *column[2 + i]);
		s.mode = single ? EVPN_ES_SINGLE_ACTIVE : EVPN_ES_ALL_ACTIVE;
		word_of(&s, &word, false);
		way = evpn_es_way(address(&s, reporter), &word);
		to = goes_to(&s, &way, NOBODY);
		if (!row_is(&s, column[8], to))
			ok = false;
	}
	evpn_es_word_clear(&word);
	return ok;
}

static void table_check(void)
{
	const char *path = getenv("EVPN_ES_WORD_TABLE");
	FILE *file = path ? fopen(path, "r") : NULL;
	unsigned int rows = 0;
	char line[256];
	bool ok = true;

	while (file && fgets(line, sizeof(line), file)) {
		char **columns;
		int count;

		if (line[0] == '#')
			continue;
		line[strcspn(line, "\n")] = '\0';
		frrstr_split(line, " ", &columns, &count);
		assert(count == 10);
		if (!row_check(columns)) {
			printf("differs: %s\n", columns[0]);
			ok = false;
		}
		for (int i = 0; i < count; i++)
			XFREE(MTYPE_TMP, columns[i]);
		XFREE(MTYPE_TMP, columns);
		rows++;
	}
	if (file)
		fclose(file);
	check("the rows that the topotests ask", ok && rows);
}

int main(void)
{
	addresses_make();
	every_segment_check();
	closed_check();
	reason_check();
	table_check();
	return failed;
}
