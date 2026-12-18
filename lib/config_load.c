// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The load request of a configuration file and its answer, without I/O
 * (lib/config_load.h).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "config_load.h"
#include "memory.h"
#include "printfrr.h"
#include "sha256.h"

DEFINE_MTYPE_STATIC(LIB, CONFIG_LOAD, "Configuration load request");

static const char *const refusal_names[CONFIG_LOAD_REFUSAL_COUNT] = {
	[CONFIG_LOAD_REFUSAL_NONE] = "none",
	[CONFIG_LOAD_REFUSAL_NO_BEGIN] = "no begin",
	[CONFIG_LOAD_REFUSAL_SECOND_BEGIN] = "a second begin",
	[CONFIG_LOAD_REFUSAL_WORD] = "a malformed word",
	[CONFIG_LOAD_REFUSAL_CHUNK_ORDER] = "a chunk missing, repeated or late",
	[CONFIG_LOAD_REFUSAL_BASE64] = "a chunk not in base64",
	[CONFIG_LOAD_REFUSAL_CHUNK_SIZE] = "a chunk of a wrong size",
	[CONFIG_LOAD_REFUSAL_CAP] = "over the size limit",
	[CONFIG_LOAD_REFUSAL_LENGTH] = "a wrong length",
	[CONFIG_LOAD_REFUSAL_DIGEST] = "a wrong digest",
	[CONFIG_LOAD_REFUSAL_PAYLOAD] = "a malformed payload",
	[CONFIG_LOAD_REFUSAL_OTHER] = "another command in between",
};

const char *config_load_refusal_name(enum config_load_refusal refusal)
{
	if (refusal >= CONFIG_LOAD_REFUSAL_COUNT)
		return "?";
	return refusal_names[refusal];
}

/* ------------------------------------------------------------------ */
/* Numbers, words, base64, digest                                      */
/* ------------------------------------------------------------------ */

/* Decimal, no leading zero, at most CONFIG_LOAD_NUMBER_MAX */
static bool parse_number(const char *s, size_t len, unsigned long *out)
{
	uint64_t v = 0;

	if (!len || len > 10 || (len > 1 && s[0] == '0'))
		return false;
	for (size_t i = 0; i < len; i++) {
		if (s[i] < '0' || s[i] > '9')
			return false;
		v = v * 10 + (s[i] - '0');
	}
	if (v > CONFIG_LOAD_NUMBER_MAX)
		return false;
	*out = v;
	return true;
}

#define WORDS_MAX 4

struct words {
	unsigned int n;
	bool empty; /* a word of no letters: two spaces, or a space at an end */
	const char *w[WORDS_MAX];
	size_t len[WORDS_MAX];
};

/* Split at single spaces; more than WORDS_MAX words count as WORDS_MAX + 1 */
static void split(const char *line, struct words *ws)
{
	const char *p = line;

	memset(ws, 0, sizeof(*ws));
	for (;;) {
		const char *sp = strchr(p, ' ');
		size_t len = sp ? (size_t)(sp - p) : strlen(p);

		if (!len)
			ws->empty = true;
		if (ws->n < WORDS_MAX) {
			ws->w[ws->n] = p;
			ws->len[ws->n] = len;
		}
		ws->n++;
		if (!sp)
			break;
		p = sp + 1;
	}
}

static bool word_is(const struct words *ws, unsigned int i, const char *word)
{
	return ws->len[i] == strlen(word) && !strncmp(ws->w[i], word, ws->len[i]);
}

static const char b64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static int b64_value(char c)
{
	if (c >= 'A' && c <= 'Z')
		return c - 'A';
	if (c >= 'a' && c <= 'z')
		return c - 'a' + 26;
	if (c >= '0' && c <= '9')
		return c - '0' + 52;
	if (c == '+')
		return 62;
	if (c == '/')
		return 63;
	return -1;
}

static size_t b64_encode(const uint8_t *in, size_t len, char *out)
{
	size_t o = 0;

	for (size_t i = 0; i < len; i += 3) {
		uint32_t v = (uint32_t)in[i] << 16;

		if (i + 1 < len)
			v |= (uint32_t)in[i + 1] << 8;
		if (i + 2 < len)
			v |= in[i + 2];
		out[o++] = b64[(v >> 18) & 63];
		out[o++] = b64[(v >> 12) & 63];
		out[o++] = i + 1 < len ? b64[(v >> 6) & 63] : '=';
		out[o++] = i + 2 < len ? b64[v & 63] : '=';
	}
	out[o] = '\0';
	return o;
}

/*
 * Canonical base64 only: whole quads, padding only at the end, unused bits
 * zero, so that every payload has exactly one spelling. -1: not that.
 */
static long b64_decode(const char *s, size_t len, uint8_t *out)
{
	size_t o = 0;

	if (!len || len % 4)
		return -1;
	for (size_t i = 0; i < len; i += 4) {
		bool last = i + 4 == len;
		int v[4], pad = 0;

		for (int k = 0; k < 4; k++) {
			char c = s[i + k];

			if (c == '=' && last && k >= 2 && s[i + 3] == '=') {
				v[k] = 0;
				pad++;
				continue;
			}
			v[k] = b64_value(c);
			if (v[k] < 0 || pad)
				return -1;
		}
		if ((pad == 1 && (v[2] & 3)) || (pad == 2 && (v[1] & 15)))
			return -1;
		out[o++] = (v[0] << 2) | (v[1] >> 4);
		if (pad < 2)
			out[o++] = ((v[1] & 15) << 4) | (v[2] >> 2);
		if (pad < 1)
			out[o++] = ((v[2] & 3) << 6) | v[3];
	}
	return o;
}

static void digest_hex(const uint8_t *buf, size_t len, char *hex)
{
	static const char digits[] = "0123456789abcdef";
	unsigned char d[CONFIG_LOAD_DIGEST_LEN];
	SHA256_CTX ctx;

	SHA256_Init(&ctx);
	if (len)
		SHA256_Update(&ctx, buf, len);
	SHA256_Final(d, &ctx);
	for (int i = 0; i < CONFIG_LOAD_DIGEST_LEN; i++) {
		hex[2 * i] = digits[d[i] >> 4];
		hex[2 * i + 1] = digits[d[i] & 15];
	}
	hex[2 * CONFIG_LOAD_DIGEST_LEN] = '\0';
}

static bool digest_word(const char *s, size_t len)
{
	if (len != 2 * CONFIG_LOAD_DIGEST_LEN)
		return false;
	for (size_t i = 0; i < len; i++)
		if (!((s[i] >= '0' && s[i] <= '9') || (s[i] >= 'a' && s[i] <= 'f')))
			return false;
	return true;
}

/* ------------------------------------------------------------------ */
/* The frames, sender's side                                           */
/* ------------------------------------------------------------------ */

size_t config_load_frame_begin(char *buf, enum config_load_mode mode,
			       enum config_load_direct direct)
{
	return snprintfrr(buf, CONFIG_LOAD_FRAME_MAX, "%s %s %s", CONFIG_LOAD_WORD_BEGIN,
			  mode == CONFIG_LOAD_REPLACE ? "replace" : "merge",
			  direct == CONFIG_LOAD_DIRECT_RUN ? "direct-run" : "direct-skip");
}

size_t config_load_frame_chunk(char *buf, unsigned long seq, const uint8_t *data, size_t len)
{
	int w;

	if (!len || len > CONFIG_LOAD_CHUNK_MAX || seq > CONFIG_LOAD_NUMBER_MAX)
		return 0;
	w = snprintfrr(buf, CONFIG_LOAD_FRAME_MAX, "%s %lu ", CONFIG_LOAD_WORD_CHUNK, seq);
	return w + b64_encode(data, len, buf + w);
}

size_t config_load_frame_submit(char *buf, const uint8_t *payload, size_t len)
{
	char hex[2 * CONFIG_LOAD_DIGEST_LEN + 1];

	if (len > CONFIG_LOAD_PAYLOAD_MAX)
		return 0;
	digest_hex(payload, len, hex);
	return snprintfrr(buf, CONFIG_LOAD_FRAME_MAX, "%s %zu %s", CONFIG_LOAD_WORD_SUBMIT, len,
			  hex);
}

/* ------------------------------------------------------------------ */
/* The frames, receiver's side                                         */
/* ------------------------------------------------------------------ */

enum config_load_frame_kind config_load_frame_kind(const char *line)
{
	struct words ws;

	split(line, &ws);
	if (word_is(&ws, 0, CONFIG_LOAD_WORD_BEGIN))
		return CONFIG_LOAD_KIND_BEGIN;
	if (word_is(&ws, 0, CONFIG_LOAD_WORD_CHUNK))
		return CONFIG_LOAD_KIND_CHUNK;
	if (word_is(&ws, 0, CONFIG_LOAD_WORD_SUBMIT))
		return CONFIG_LOAD_KIND_SUBMIT;
	return CONFIG_LOAD_KIND_NONE;
}

void config_load_rx_init(struct config_load_rx *rx)
{
	memset(rx, 0, sizeof(*rx));
}

void config_load_rx_reset(struct config_load_rx *rx)
{
	XFREE(MTYPE_CONFIG_LOAD, rx->payload);
	config_load_rx_init(rx);
}

static enum config_load_rx_event refuse(struct config_load_rx *rx, enum config_load_refusal why)
{
	config_load_rx_reset(rx);
	rx->refusal = why;
	return CONFIG_LOAD_RX_REFUSED;
}

static enum config_load_rx_event rx_begin(struct config_load_rx *rx, const struct words *ws)
{
	enum config_load_mode mode;
	enum config_load_direct direct;

	if (ws->n != 3)
		return refuse(rx, CONFIG_LOAD_REFUSAL_WORD);
	if (word_is(ws, 1, "replace"))
		mode = CONFIG_LOAD_REPLACE;
	else if (word_is(ws, 1, "merge"))
		mode = CONFIG_LOAD_MERGE;
	else
		return refuse(rx, CONFIG_LOAD_REFUSAL_WORD);
	if (word_is(ws, 2, "direct-run"))
		direct = CONFIG_LOAD_DIRECT_RUN;
	else if (word_is(ws, 2, "direct-skip"))
		direct = CONFIG_LOAD_DIRECT_SKIP;
	else
		return refuse(rx, CONFIG_LOAD_REFUSAL_WORD);
	if (rx->state != CONFIG_LOAD_RX_IDLE)
		return refuse(rx, CONFIG_LOAD_REFUSAL_SECOND_BEGIN);

	config_load_rx_reset(rx);
	rx->state = CONFIG_LOAD_RX_OPEN;
	rx->mode = mode;
	rx->direct = direct;
	/* a request holds a payload from its begin on, also an empty one */
	rx->cap = CONFIG_LOAD_CHUNK_MAX;
	rx->payload = XMALLOC(MTYPE_CONFIG_LOAD, rx->cap);
	return CONFIG_LOAD_RX_TAKEN;
}

static enum config_load_rx_event rx_chunk(struct config_load_rx *rx, const struct words *ws)
{
	uint8_t data[CONFIG_LOAD_CHUNK_MAX];
	unsigned long seq;
	long n;

	if (ws->n != 3 || !parse_number(ws->w[1], ws->len[1], &seq))
		return refuse(rx, CONFIG_LOAD_REFUSAL_WORD);
	if (rx->state == CONFIG_LOAD_RX_IDLE)
		return refuse(rx, CONFIG_LOAD_REFUSAL_NO_BEGIN);
	if (rx->state == CONFIG_LOAD_RX_SUBMITTED || seq != rx->next_seq)
		return refuse(rx, CONFIG_LOAD_REFUSAL_CHUNK_ORDER);
	if (ws->len[2] > CONFIG_LOAD_CHUNK_MAX / 3 * 4)
		return refuse(rx, CONFIG_LOAD_REFUSAL_CHUNK_SIZE);
	n = b64_decode(ws->w[2], ws->len[2], data);
	if (n < 0)
		return refuse(rx, CONFIG_LOAD_REFUSAL_BASE64);
	if (rx->len + n > CONFIG_LOAD_PAYLOAD_MAX)
		return refuse(rx, CONFIG_LOAD_REFUSAL_CAP);

	if (rx->len + n > rx->cap) {
		rx->cap = MAX(rx->cap * 2, rx->len + n);
		rx->cap = MIN(rx->cap, (size_t)CONFIG_LOAD_PAYLOAD_MAX);
		rx->payload = XREALLOC(MTYPE_CONFIG_LOAD, rx->payload, rx->cap);
	}
	memcpy(rx->payload + rx->len, data, n);
	rx->len += n;
	rx->next_seq++;
	rx->refusal = CONFIG_LOAD_REFUSAL_NONE;
	return CONFIG_LOAD_RX_TAKEN;
}

static enum config_load_rx_event rx_submit(struct config_load_rx *rx, const struct words *ws)
{
	char hex[2 * CONFIG_LOAD_DIGEST_LEN + 1];
	unsigned long len;

	if (ws->n != 3 || !parse_number(ws->w[1], ws->len[1], &len) ||
	    !digest_word(ws->w[2], ws->len[2]))
		return refuse(rx, CONFIG_LOAD_REFUSAL_WORD);
	if (rx->state == CONFIG_LOAD_RX_IDLE)
		return refuse(rx, CONFIG_LOAD_REFUSAL_NO_BEGIN);
	if (len > CONFIG_LOAD_PAYLOAD_MAX)
		return refuse(rx, CONFIG_LOAD_REFUSAL_CAP);
	if (len != rx->len)
		return refuse(rx, CONFIG_LOAD_REFUSAL_LENGTH);
	digest_hex(rx->payload, rx->len, hex);
	if (strncmp(hex, ws->w[2], ws->len[2]))
		return refuse(rx, CONFIG_LOAD_REFUSAL_DIGEST);
	if (!config_load_payload_check(rx->payload, rx->len))
		return refuse(rx, CONFIG_LOAD_REFUSAL_PAYLOAD);

	rx->state = CONFIG_LOAD_RX_SUBMITTED;
	rx->refusal = CONFIG_LOAD_REFUSAL_NONE;
	return CONFIG_LOAD_RX_COMPLETE;
}

enum config_load_rx_event config_load_rx_frame(struct config_load_rx *rx, const char *line)
{
	enum config_load_frame_kind kind = config_load_frame_kind(line);
	struct words ws;

	if (kind == CONFIG_LOAD_KIND_NONE)
		return CONFIG_LOAD_RX_NOT_MINE;
	split(line, &ws);
	if (ws.empty)
		return refuse(rx, CONFIG_LOAD_REFUSAL_WORD);
	if (kind == CONFIG_LOAD_KIND_BEGIN)
		return rx_begin(rx, &ws);
	if (kind == CONFIG_LOAD_KIND_CHUNK)
		return rx_chunk(rx, &ws);
	return rx_submit(rx, &ws);
}

enum config_load_rx_event config_load_rx_other(struct config_load_rx *rx)
{
	if (rx->state == CONFIG_LOAD_RX_IDLE)
		return CONFIG_LOAD_RX_NOT_MINE;
	return refuse(rx, CONFIG_LOAD_REFUSAL_OTHER);
}

/* ------------------------------------------------------------------ */
/* The payload                                                         */
/* ------------------------------------------------------------------ */

static bool record_kind(char c)
{
	return c == CONFIG_LOAD_RECORD_LINE || c == CONFIG_LOAD_RECORD_EXIT ||
	       c == CONFIG_LOAD_RECORD_SECTION;
}

size_t config_load_record(char *buf, size_t len, unsigned long number,
			  enum config_load_record_kind kind, const char *text)
{
	char head[16];
	size_t hlen, tlen = strlen(text);

	if (!number || number > CONFIG_LOAD_NUMBER_MAX || !record_kind(kind) ||
	    memchr(text, '\n', tlen) || (kind == CONFIG_LOAD_RECORD_EXIT && strcmp(text, "exit")))
		return 0;
	hlen = snprintfrr(head, sizeof(head), "%lu %c ", number, kind);
	if (hlen + tlen + 1 <= len) {
		memcpy(buf, head, hlen);
		memcpy(buf + hlen, text, tlen);
		buf[hlen + tlen] = '\n';
	}
	return hlen + tlen + 1;
}

void config_load_iter_init(struct config_load_iter *it, const uint8_t *buf, size_t len)
{
	static const uint8_t empty[1];

	memset(it, 0, sizeof(*it));
	/* no arithmetic on a NULL address: an empty payload may have none */
	it->buf = buf ? buf : empty;
	it->len = buf ? len : 0;
}

static int iter_malformed(struct config_load_iter *it)
{
	it->done = true;
	return -1;
}

int config_load_iter_next(struct config_load_iter *it, struct config_load_record *rec)
{
	const char *line = (const char *)it->buf + it->off;
	const char *lf, *sp;
	size_t n;
	unsigned long number;
	char kind;

	if (it->done || it->off == it->len) {
		it->done = true;
		return 0;
	}
	lf = memchr(line, '\n', it->len - it->off);
	if (!lf)
		return iter_malformed(it);
	n = lf - line;
	sp = memchr(line, ' ', n);
	/* the number, a space, the kind, a space */
	if (!sp || !parse_number(line, sp - line, &number) || !number ||
	    (size_t)(sp - line) + 3 > n || sp[2] != ' ' || !record_kind(sp[1]))
		return iter_malformed(it);
	kind = sp[1];
	memset(rec, 0, sizeof(*rec));
	rec->number = number;
	rec->kind = kind;
	rec->text = sp + 3;
	rec->text_len = lf - rec->text;
	if (memchr(rec->text, '\0', rec->text_len))
		return iter_malformed(it);
	if (kind == CONFIG_LOAD_RECORD_EXIT) {
		if (rec->text_len != 4 || strncmp(rec->text, "exit", 4) ||
		    (it->any && number < it->prev))
			return iter_malformed(it);
	} else if (it->any && number <= it->prev)
		return iter_malformed(it);

	it->off += n + 1;
	it->prev = number;
	it->any = true;
	if (kind == CONFIG_LOAD_RECORD_SECTION) {
		rec->section = it->buf + it->off;
		rec->section_len = it->len - it->off;
		it->off = it->len;
		it->done = true;
	}
	return 1;
}

bool config_load_payload_check(const uint8_t *buf, size_t len)
{
	struct config_load_iter it;
	struct config_load_record rec;
	int r;

	config_load_iter_init(&it, buf, len);
	while ((r = config_load_iter_next(&it, &rec)) == 1)
		;
	return r == 0;
}

/* ------------------------------------------------------------------ */
/* The answer                                                          */
/* ------------------------------------------------------------------ */

static const char *const kind_names[CONFIG_LOAD_ANSWER_KIND_COUNT] = {
	[CONFIG_LOAD_ANSWER_COMMITTED] = "committed",
	[CONFIG_LOAD_ANSWER_WITH_PROBLEMS] = "committed-with-problems",
	[CONFIG_LOAD_ANSWER_REFUSED] = "refused",
	[CONFIG_LOAD_ANSWER_BUSY] = "busy",
};

static const char *const reason_names[CONFIG_LOAD_REASON_COUNT] = {
	[CONFIG_LOAD_REASON_NONE] = "",
	[CONFIG_LOAD_REASON_DIRTY] = "dirty",
	[CONFIG_LOAD_REASON_REQUEST] = "request",
	[CONFIG_LOAD_REASON_CLASSIC_LINE] = "classic-line",
	[CONFIG_LOAD_REASON_SECTION] = "section",
	[CONFIG_LOAD_REASON_VALIDATION] = "validation",
	[CONFIG_LOAD_REASON_BACKEND] = "backend",
	[CONFIG_LOAD_REASON_TERMINATING] = "terminating",
};

static bool name_valid(const char *s, size_t len)
{
	if (!len || len > CONFIG_LOAD_NAME_MAX)
		return false;
	for (size_t i = 0; i < len; i++)
		if (!isalnum((unsigned char)s[i]) && !strchr("._:-", s[i]))
			return false;
	return true;
}

static bool answer_valid(const struct config_load_answer *a)
{
	if (a->names > CONFIG_LOAD_NAMES_MAX || a->line > CONFIG_LOAD_NUMBER_MAX ||
	    a->reason >= CONFIG_LOAD_REASON_COUNT)
		return false;
	for (unsigned int i = 0; i < a->names; i++)
		if (!name_valid(a->name[i], strnlen(a->name[i], sizeof(a->name[i]))))
			return false;
	switch (a->kind) {
	case CONFIG_LOAD_ANSWER_COMMITTED:
		return !a->reason && !a->line && !a->names && !a->holder[0];
	case CONFIG_LOAD_ANSWER_WITH_PROBLEMS:
		/* unchanged: a load that changed nothing and whose direct line failed */
		return !a->reason && !a->holder[0];
	case CONFIG_LOAD_ANSWER_REFUSED:
		/* names: the backends that refused, the engines a dirty candidate differs in */
		return !a->unchanged && a->reason && !a->holder[0] &&
		       (!a->names || a->reason == CONFIG_LOAD_REASON_BACKEND ||
			a->reason == CONFIG_LOAD_REASON_DIRTY);
	case CONFIG_LOAD_ANSWER_BUSY:
		return !a->unchanged && !a->reason && !a->line && !a->names &&
		       name_valid(a->holder, strnlen(a->holder, sizeof(a->holder)));
	case CONFIG_LOAD_ANSWER_KIND_COUNT:
		break;
	}
	return false;
}

size_t config_load_answer_encode(const struct config_load_answer *a, char *buf)
{
	size_t w;

	if (!answer_valid(a))
		return 0;
	w = snprintfrr(buf, CONFIG_LOAD_ANSWER_MAX, "%s %s", CONFIG_LOAD_WORD_ANSWER,
		       kind_names[a->kind]);
	if (a->unchanged)
		w += snprintfrr(buf + w, CONFIG_LOAD_ANSWER_MAX - w, " unchanged");
	if (a->reason)
		w += snprintfrr(buf + w, CONFIG_LOAD_ANSWER_MAX - w, " reason=%s",
				reason_names[a->reason]);
	if (a->line)
		w += snprintfrr(buf + w, CONFIG_LOAD_ANSWER_MAX - w, " line=%lu", a->line);
	for (unsigned int i = 0; i < a->names; i++)
		w += snprintfrr(buf + w, CONFIG_LOAD_ANSWER_MAX - w, "%s%s",
				i ? "," : " names=", a->name[i]);
	if (a->holder[0])
		w += snprintfrr(buf + w, CONFIG_LOAD_ANSWER_MAX - w, " holder=%s", a->holder);
	return w;
}

static bool decode_names(const char *s, size_t len, struct config_load_answer *a)
{
	const char *end = s + len;

	for (;;) {
		const char *comma = memchr(s, ',', end - s);
		size_t n = comma ? (size_t)(comma - s) : (size_t)(end - s);

		if (!name_valid(s, n) || a->names == CONFIG_LOAD_NAMES_MAX)
			return false;
		memcpy(a->name[a->names], s, n);
		a->name[a->names++][n] = '\0';
		if (!comma)
			return true;
		s = comma + 1;
	}
}

static bool decode_field(const char *s, size_t len, struct config_load_answer *a,
			 unsigned int *seen)
{
	const char *eq = memchr(s, '=', len);
	const char *v = eq ? eq + 1 : NULL;
	size_t klen = eq ? (size_t)(eq - s) : len, vlen = eq ? len - klen - 1 : 0;
	unsigned int bit;

	if (!eq) {
		if (len != strlen("unchanged") || strncmp(s, "unchanged", len) || (*seen & 1))
			return false;
		*seen |= 1;
		a->unchanged = true;
		return true;
	}
	if (klen == 6 && !strncmp(s, "reason", 6)) {
		bit = 2;
		for (int r = CONFIG_LOAD_REASON_NONE + 1; r < CONFIG_LOAD_REASON_COUNT; r++)
			if (vlen == strlen(reason_names[r]) && !strncmp(v, reason_names[r], vlen))
				a->reason = r;
		if (!a->reason)
			return false;
	} else if (klen == 4 && !strncmp(s, "line", 4)) {
		bit = 4;
		if (!parse_number(v, vlen, &a->line) || !a->line)
			return false;
	} else if (klen == 5 && !strncmp(s, "names", 5)) {
		bit = 8;
		if (!decode_names(v, vlen, a))
			return false;
	} else if (klen == 6 && !strncmp(s, "holder", 6)) {
		bit = 16;
		if (!name_valid(v, vlen))
			return false;
		memcpy(a->holder, v, vlen);
		a->holder[vlen] = '\0';
	} else
		return false;
	if (*seen & bit)
		return false;
	*seen |= bit;
	return true;
}

bool config_load_answer_decode(const char *line, struct config_load_answer *a)
{
	const char *p = line;
	unsigned int seen = 0;
	bool kind = false;
	size_t n;

	memset(a, 0, sizeof(*a));
	n = strlen(CONFIG_LOAD_WORD_ANSWER);
	if (strncmp(p, CONFIG_LOAD_WORD_ANSWER, n) || p[n] != ' ')
		return false;
	p += n + 1;
	for (;;) {
		const char *sp = strchr(p, ' ');

		n = sp ? (size_t)(sp - p) : strlen(p);
		if (!n)
			return false;
		if (!kind) {
			int k;

			for (k = 0; k < CONFIG_LOAD_ANSWER_KIND_COUNT; k++)
				if (n == strlen(kind_names[k]) && !strncmp(p, kind_names[k], n))
					break;
			if (k == CONFIG_LOAD_ANSWER_KIND_COUNT)
				return false;
			a->kind = k;
			kind = true;
		} else if (!decode_field(p, n, a, &seen))
			return false;
		if (!sp)
			break;
		p = sp + 1;
	}
	return answer_valid(a);
}
