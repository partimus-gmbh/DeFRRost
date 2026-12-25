// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The load request's codec (lib/config_load.c), enumerated.
 *
 * Frames: every sequence of up to five frames over an alphabet of
 * thirteen (begins, chunks in and out of order, a chunk in bad base64, an
 * oversized one, submits right and wrong, a request with a malformed
 * payload, another command), each step against a reference receiver
 * written here. Then malformed words, every base64 word of four letters
 * over nine characters and of eight over six, the cap, the sender's frames
 * read back.
 *
 * Payload: every sequence of up to four records over an alphabet of
 * sixteen, against a reference parser, and every accepted payload printed
 * back record by record.
 *
 * Answer: every combination of kind, flag, reason, line, names and holder,
 * encoded and decoded back, and malformed lines.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <time.h>

#include "config_load.h"
#include "printfrr.h"
#include "sha256.h"

static double seconds(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec + ts.tv_nsec / 1e9;
}

static bool report(const char *part, const char *check, unsigned long hits)
{
	printf("%s, %s: %s\n", part, check, hits ? "failed" : "OK");
	return !hits;
}

/* ------------------------------------------------------------------ */
/* Reference base64                                                    */
/* ------------------------------------------------------------------ */

static const char b64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static void ref_encode(const uint8_t *in, size_t len, char *out)
{
	size_t o = 0;

	for (size_t i = 0; i < len; i += 3) {
		uint32_t v = in[i] << 16;

		if (i + 1 < len)
			v |= in[i + 1] << 8;
		if (i + 2 < len)
			v |= in[i + 2];
		out[o++] = b64[(v >> 18) & 63];
		out[o++] = b64[(v >> 12) & 63];
		out[o++] = i + 1 < len ? b64[(v >> 6) & 63] : '=';
		out[o++] = i + 2 < len ? b64[v & 63] : '=';
	}
	out[o] = '\0';
}

static int b64val(char c)
{
	const char *p = c ? strchr(b64, c) : NULL;

	return p ? p - b64 : -1;
}

/* Lenient: any padding at a quad's end, any trailing bits; -1 if not base64 at all */
static long ref_decode(const char *s, uint8_t *out)
{
	size_t len = strlen(s), o = 0;

	if (!len || len % 4)
		return -1;
	for (size_t i = 0; i < len; i += 4) {
		int v[4], pad = 0;

		for (int k = 0; k < 4; k++) {
			v[k] = b64val(s[i + k]);
			if (s[i + k] == '=' && k >= 2 && i + 4 == len) {
				v[k] = 0;
				pad++;
			} else if (v[k] < 0 || pad)
				return -1;
		}
		out[o++] = (v[0] << 2) | (v[1] >> 4);
		if (pad < 2)
			out[o++] = ((v[1] & 15) << 4) | (v[2] >> 2);
		if (pad < 1)
			out[o++] = ((v[2] & 3) << 6) | v[3];
	}
	return o;
}

static bool ref_canonical(const char *s, uint8_t *out, long *n)
{
	char back[64];

	*n = ref_decode(s, out);
	if (*n <= 0)
		return false;
	ref_encode(out, *n, back);
	return !strcmp(back, s);
}

static void digest_hex(const uint8_t *buf, size_t len, char *hex)
{
	SHA256_CTX ctx;
	unsigned char d[32];

	SHA256_Init(&ctx);
	SHA256_Update(&ctx, buf, len);
	SHA256_Final(d, &ctx);
	for (int i = 0; i < 32; i++)
		sprintf(hex + 2 * i, "%02x", d[i]);
}

/* ------------------------------------------------------------------ */
/* Reference payload parser                                            */
/* ------------------------------------------------------------------ */

static bool ref_payload_ok(const uint8_t *buf, size_t len)
{
	size_t off = 0;
	unsigned long prev = 0;
	bool any = false;

	while (off < len) {
		const uint8_t *lf = memchr(buf + off, '\n', len - off);
		char line[256], kind, *sp;
		size_t n;
		unsigned long num = 0;
		int i = 0;

		if (!lf)
			return false;
		n = lf - (buf + off);
		if (n >= sizeof(line) || memchr(buf + off, '\0', n))
			return false;
		memcpy(line, buf + off, n);
		line[n] = '\0';
		off += n + 1;
		if (line[0] < '1' || line[0] > '9')
			return false;
		while (isdigit((unsigned char)line[i]) && i < 11)
			num = num * 10 + line[i++] - '0';
		if (num > UINT32_MAX)
			return false;
		if (line[i] != ' ' || !line[i + 1] || line[i + 2] != ' ')
			return false;
		kind = line[i + 1];
		sp = line + i + 3;
		switch (kind) {
		case 'f':
		case 's':
			if (any && num <= prev)
				return false;
			break;
		case 'x':
			if ((any && num < prev) || strcmp(sp, "exit"))
				return false;
			break;
		default:
			return false;
		}
		prev = num;
		any = true;
		if (kind == 's')
			return true;
	}
	return true;
}

/* ------------------------------------------------------------------ */
/* Frames: the reference receiver                                      */
/* ------------------------------------------------------------------ */

enum sym_type { T_BEGIN, T_CHUNK, T_SUBMIT, T_OTHER };

struct sym {
	const char *name;
	enum sym_type type;
	bool word_ok;
	unsigned long seq;
	const uint8_t *data; /* decoded chunk */
	size_t data_len;
	bool b64_ok, too_long;
	size_t submit_len;
	char digest[65];
	char frame[CONFIG_LOAD_FRAME_MAX + 128];
};

#define NSYM 13
static struct sym syms[NSYM];

static const char good_payload[] = "1 f interface eth0\n2 f  ip address 10.0.0.1/24\n2 x exit\n";
static const char bad_payload[] = "1 f a\n1 f b\n";
static uint8_t big[3003];

struct model {
	enum config_load_rx_state state;
	uint8_t buf[256];
	size_t len;
	unsigned long next;
};

static enum config_load_rx_event model_refuse(struct model *m, enum config_load_refusal *r,
					      enum config_load_refusal why)
{
	m->state = CONFIG_LOAD_RX_IDLE;
	m->len = 0;
	m->next = 0;
	*r = why;
	return CONFIG_LOAD_RX_REFUSED;
}

static enum config_load_rx_event model_step(struct model *m, const struct sym *s,
					    enum config_load_refusal *r)
{
	char hex[65];

	*r = CONFIG_LOAD_REFUSAL_NONE;
	if (s->type == T_OTHER) {
		if (m->state == CONFIG_LOAD_RX_IDLE)
			return CONFIG_LOAD_RX_NOT_MINE;
		return model_refuse(m, r, CONFIG_LOAD_REFUSAL_OTHER);
	}
	if (!s->word_ok)
		return model_refuse(m, r, CONFIG_LOAD_REFUSAL_WORD);
	switch (s->type) {
	case T_BEGIN:
		if (m->state != CONFIG_LOAD_RX_IDLE)
			return model_refuse(m, r, CONFIG_LOAD_REFUSAL_SECOND_BEGIN);
		m->state = CONFIG_LOAD_RX_OPEN;
		m->len = 0;
		m->next = 0;
		return CONFIG_LOAD_RX_TAKEN;
	case T_CHUNK:
		if (m->state == CONFIG_LOAD_RX_IDLE)
			return model_refuse(m, r, CONFIG_LOAD_REFUSAL_NO_BEGIN);
		if (m->state == CONFIG_LOAD_RX_SUBMITTED || s->seq != m->next)
			return model_refuse(m, r, CONFIG_LOAD_REFUSAL_CHUNK_ORDER);
		if (s->too_long)
			return model_refuse(m, r, CONFIG_LOAD_REFUSAL_CHUNK_SIZE);
		if (!s->b64_ok)
			return model_refuse(m, r, CONFIG_LOAD_REFUSAL_BASE64);
		if (m->len + s->data_len > sizeof(m->buf))
			return model_refuse(m, r, CONFIG_LOAD_REFUSAL_CAP);
		memcpy(m->buf + m->len, s->data, s->data_len);
		m->len += s->data_len;
		m->next++;
		return CONFIG_LOAD_RX_TAKEN;
	case T_SUBMIT:
		if (m->state == CONFIG_LOAD_RX_IDLE)
			return model_refuse(m, r, CONFIG_LOAD_REFUSAL_NO_BEGIN);
		if (s->submit_len != m->len)
			return model_refuse(m, r, CONFIG_LOAD_REFUSAL_LENGTH);
		digest_hex(m->buf, m->len, hex);
		if (strcmp(hex, s->digest))
			return model_refuse(m, r, CONFIG_LOAD_REFUSAL_DIGEST);
		if (!ref_payload_ok(m->buf, m->len))
			return model_refuse(m, r, CONFIG_LOAD_REFUSAL_PAYLOAD);
		m->state = CONFIG_LOAD_RX_SUBMITTED;
		return CONFIG_LOAD_RX_COMPLETE;
	case T_OTHER:
		break;
	}
	return CONFIG_LOAD_RX_NOT_MINE;
}

static void sym_chunk(struct sym *s, const char *name, unsigned long seq, const uint8_t *data,
		      size_t len)
{
	char enc[CONFIG_LOAD_FRAME_MAX + 64];

	s->name = name;
	s->type = T_CHUNK;
	s->word_ok = true;
	s->seq = seq;
	s->data = data;
	s->data_len = len;
	s->b64_ok = true;
	s->too_long = len > CONFIG_LOAD_CHUNK_MAX;
	ref_encode(data, len, enc);
	snprintfrr(s->frame, sizeof(s->frame), "XFRR_load_chunk %lu %s", seq, enc);
}

static void sym_submit(struct sym *s, const char *name, const char *payload, size_t len,
		       size_t claim)
{
	s->name = name;
	s->type = T_SUBMIT;
	s->word_ok = true;
	s->submit_len = claim;
	digest_hex((const uint8_t *)payload, len, s->digest);
	snprintfrr(s->frame, sizeof(s->frame), "XFRR_load_submit %zu %s", claim, s->digest);
}

static void make_syms(void)
{
	const uint8_t *g = (const uint8_t *)good_payload;
	size_t glen = strlen(good_payload), half = glen / 2;
	int i = 0;

	memset(big, 'a', sizeof(big));
	syms[i] = (struct sym){ .name = "B", .type = T_BEGIN, .word_ok = true };
	strlcpy(syms[i++].frame, "XFRR_load_begin replace direct-run", sizeof(syms[0].frame));
	syms[i] = (struct sym){ .name = "Bw", .type = T_BEGIN, .word_ok = false };
	strlcpy(syms[i++].frame, "XFRR_load_begin replace", sizeof(syms[0].frame));
	sym_chunk(&syms[i++], "C0", 0, g, half);
	sym_chunk(&syms[i++], "C1", 1, g + half, glen - half);
	sym_chunk(&syms[i++], "C2", 2, g, 3);
	syms[i] = (struct sym){ .name = "Cb", .type = T_CHUNK, .word_ok = true, .seq = 0 };
	strlcpy(syms[i++].frame, "XFRR_load_chunk 0 QUJ=", sizeof(syms[0].frame));
	sym_chunk(&syms[i++], "Cz", 1, big, sizeof(big));
	sym_submit(&syms[i++], "S", good_payload, glen, glen);
	sym_submit(&syms[i++], "Sl", good_payload, glen, glen - 1);
	sym_submit(&syms[i++], "Sd", good_payload, glen - 1, glen);
	syms[i] = (struct sym){ .name = "O", .type = T_OTHER };
	strlcpy(syms[i++].frame, "", sizeof(syms[0].frame));
	sym_chunk(&syms[i++], "CQ", 0, (const uint8_t *)bad_payload, strlen(bad_payload));
	sym_submit(&syms[i++], "SQ", bad_payload, strlen(bad_payload), strlen(bad_payload));
	assert(i == NSYM);
}

enum fcheck {
	F_TABLE,
	F_DROP,
	F_COMPLETE,
	F_ONLY_WHOLE,
	F_COUNT,
};

static const char *const fcheck_names[F_COUNT] = {
	"the receiver as the reference says",
	"a refusal drops the request and leaves the receiver idle",
	"a complete request holds exactly the chunks sent, in the mode begun",
	"only begin, every chunk in order and the submit complete a request",
};

static unsigned long fhits[F_COUNT];
static char ffirst[F_COUNT][64];

static void fhit(enum fcheck c, const int *seq, int n)
{
	if (fhits[c]++)
		return;
	ffirst[c][0] = '\0';
	for (int i = 0; i < n; i++) {
		strlcat(ffirst[c], syms[seq[i]].name, sizeof(ffirst[c]));
		strlcat(ffirst[c], " ", sizeof(ffirst[c]));
	}
}

static void run_sequence(const int *seq, int n)
{
	struct config_load_rx rx;
	struct model m = {};
	/* the frames of the request in flight: B C0 C1 S, more S */
	int hist = -1;

	config_load_rx_init(&rx);
	for (int i = 0; i < n; i++) {
		const struct sym *s = &syms[seq[i]];
		enum config_load_refusal want_r;
		enum config_load_rx_event got, want;

		want = model_step(&m, s, &want_r);
		got = s->type == T_OTHER ? config_load_rx_other(&rx)
					 : config_load_rx_frame(&rx, s->frame);
		if (got != want || (got == CONFIG_LOAD_RX_REFUSED && rx.refusal != want_r) ||
		    rx.state != m.state)
			fhit(F_TABLE, seq, i + 1);
		if (got == CONFIG_LOAD_RX_REFUSED &&
		    (rx.state != CONFIG_LOAD_RX_IDLE || rx.len || rx.payload))
			fhit(F_DROP, seq, i + 1);

		/* B C0 C1 S S... in the reference's terms */
		if (got == CONFIG_LOAD_RX_REFUSED)
			hist = -1;
		else if (!strcmp(s->name, "B"))
			hist = 0;
		else if (hist == 0 && !strcmp(s->name, "C0"))
			hist = 1;
		else if (hist == 1 && !strcmp(s->name, "C1"))
			hist = 2;
		else if (hist >= 2 && !strcmp(s->name, "S"))
			hist = 3;
		else if (s->type != T_OTHER)
			hist = -1;

		if (got == CONFIG_LOAD_RX_COMPLETE) {
			if (hist != 3)
				fhit(F_ONLY_WHOLE, seq, i + 1);
			if (rx.len != strlen(good_payload) ||
			    memcmp(rx.payload, good_payload, rx.len) ||
			    rx.mode != CONFIG_LOAD_REPLACE || rx.direct != CONFIG_LOAD_DIRECT_RUN)
				fhit(F_COMPLETE, seq, i + 1);
		}
	}
	config_load_rx_reset(&rx);
}

static bool walk_frames(void)
{
	unsigned long cases = 0;
	double t0 = seconds();
	bool ok = true;
	int seq[5];

	make_syms();
	for (int n = 1; n <= 5; n++) {
		unsigned long total = 1;

		for (int i = 0; i < n; i++)
			total *= NSYM;
		for (unsigned long k = 0; k < total; k++) {
			unsigned long v = k;

			for (int i = 0; i < n; i++, v /= NSYM)
				seq[i] = v % NSYM;
			run_sequence(seq, n);
			cases++;
		}
	}
	printf("frames: %d frames, %lu sequences of up to five, %.2f s\n", NSYM, cases,
	       seconds() - t0);
	for (int c = 0; c < F_COUNT; c++) {
		if (fhits[c])
			printf("  %s, broken %lu times, first: %s\n", fcheck_names[c], fhits[c],
			       ffirst[c]);
		ok &= report("frames", fcheck_names[c], fhits[c]);
	}
	return ok;
}

/* ------------------------------------------------------------------ */
/* Frames: words, base64, cap, the sender                              */
/* ------------------------------------------------------------------ */

static enum config_load_rx_event feed(struct config_load_rx *rx, const char *line)
{
	return config_load_rx_frame(rx, line);
}

static bool open_rx(struct config_load_rx *rx)
{
	config_load_rx_init(rx);
	return feed(rx, "XFRR_load_begin merge direct-skip") == CONFIG_LOAD_RX_TAKEN &&
	       rx->mode == CONFIG_LOAD_MERGE && rx->direct == CONFIG_LOAD_DIRECT_SKIP;
}

static bool check_words(void)
{
	static const char *const bad[] = {
		"XFRR_load_begin",
		"XFRR_load_begin replace",
		"XFRR_load_begin replace direct-run x",
		"XFRR_load_begin Replace direct-run",
		"XFRR_load_begin replace direct",
		"XFRR_load_begin  replace direct-run",
		"XFRR_load_begin replace direct-run ",
		"XFRR_load_chunk",
		"XFRR_load_chunk 0",
		"XFRR_load_chunk 00 QUFB",
		"XFRR_load_chunk -1 QUFB",
		"XFRR_load_chunk +0 QUFB",
		"XFRR_load_chunk x QUFB",
		"XFRR_load_chunk 99999999999999999999999 QUFB",
		"XFRR_load_chunk 0 QUFB x",
		"XFRR_load_chunk 0 ",
		"XFRR_load_submit 0",
		"XFRR_load_submit 01 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		"XFRR_load_submit +0 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		"XFRR_load_submit 0 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b85",
		"XFRR_load_submit 0 E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855",
		"XFRR_load_submit 0 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 x",
		"XFRR_load_submit 0 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b8555",
		"XFRR_load_submit 0 g3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
	};
	static const char *const not_mine[] = {
		"show version",
		"XFRR_load_beginx replace direct-run",
		"XFRR_load",
		"",
		" XFRR_load_begin replace direct-run",
	};
	unsigned long hits = 0, cases = 0;
	struct config_load_rx rx;

	for (size_t i = 0; i < array_size(bad); i++)
		for (int open = 0; open < 2; open++) {
			if (open ? !open_rx(&rx) : (config_load_rx_init(&rx), false))
				hits++;
			if (feed(&rx, bad[i]) != CONFIG_LOAD_RX_REFUSED ||
			    rx.refusal != CONFIG_LOAD_REFUSAL_WORD ||
			    rx.state != CONFIG_LOAD_RX_IDLE) {
				if (!hits)
					printf("  first: \"%s\" from %s\n", bad[i],
					       open ? "open" : "idle");
				hits++;
			}
			config_load_rx_reset(&rx);
			cases++;
		}
	for (size_t i = 0; i < array_size(not_mine); i++) {
		if (!open_rx(&rx) || feed(&rx, not_mine[i]) != CONFIG_LOAD_RX_NOT_MINE ||
		    rx.state != CONFIG_LOAD_RX_OPEN)
			hits++;
		config_load_rx_reset(&rx);
		cases++;
	}
	printf("words: %lu cases\n", cases);
	return report("frames", "a malformed word refuses, another first word is not the load's",
		      hits);
}

static void b64_case(const char *word, unsigned long *hits, unsigned long *cases)
{
	struct config_load_rx rx;
	char line[64];
	uint8_t want[64];
	long n;
	bool canonical = ref_canonical(word, want, &n);
	enum config_load_rx_event e;

	open_rx(&rx);
	snprintfrr(line, sizeof(line), "XFRR_load_chunk 0 %s", word);
	e = feed(&rx, line);
	if (canonical ? (e != CONFIG_LOAD_RX_TAKEN || rx.len != (size_t)n ||
			 memcmp(rx.payload, want, n))
		      : (e != CONFIG_LOAD_RX_REFUSED ||
			 (*word && rx.refusal != CONFIG_LOAD_REFUSAL_BASE64))) {
		if (!*hits)
			printf("  first: \"%s\" canonical %d event %d\n", word, canonical, e);
		(*hits)++;
	}
	config_load_rx_reset(&rx);
	(*cases)++;
}

static bool check_base64(void)
{
	static const char four[] = "AB/+=Qw-g";
	static const char eight[] = "A/=Bw-";
	unsigned long hits = 0, cases = 0;
	double t0 = seconds();
	char w[9];

	for (int k = 0; k < 9 * 9 * 9 * 9; k++) {
		int v = k;

		for (int i = 0; i < 4; i++, v /= 9)
			w[i] = four[v % 9];
		w[4] = '\0';
		b64_case(w, &hits, &cases);
	}
	for (int k = 0; k < 6 * 6 * 6 * 6 * 6 * 6 * 6 * 6; k++) {
		int v = k;

		for (int i = 0; i < 8; i++, v /= 6)
			w[i] = eight[v % 6];
		w[8] = '\0';
		b64_case(w, &hits, &cases);
	}
	printf("base64: %lu words, %.2f s\n", cases, seconds() - t0);
	return report("frames", "a chunk is taken exactly when its base64 is canonical", hits);
}

static bool ok_empty;

static bool check_cap(void)
{
	const uint8_t *empty_payload;

	static uint8_t chunk[CONFIG_LOAD_CHUNK_MAX];
	char *line = malloc(CONFIG_LOAD_FRAME_MAX + 64);
	unsigned long hits = 0, seq = 0;
	struct config_load_rx rx;
	enum config_load_rx_event e;
	char hex[65], enc[CONFIG_LOAD_FRAME_MAX];

	memset(chunk, 'a', sizeof(chunk));
	ref_encode(chunk, sizeof(chunk), enc);
	open_rx(&rx);
	do {
		snprintfrr(line, CONFIG_LOAD_FRAME_MAX + 64, "XFRR_load_chunk %lu %s", seq++, enc);
		e = feed(&rx, line);
	} while (e == CONFIG_LOAD_RX_TAKEN);
	if (e != CONFIG_LOAD_RX_REFUSED || rx.refusal != CONFIG_LOAD_REFUSAL_CAP ||
	    (seq - 1) * CONFIG_LOAD_CHUNK_MAX > CONFIG_LOAD_PAYLOAD_MAX ||
	    seq * CONFIG_LOAD_CHUNK_MAX <= CONFIG_LOAD_PAYLOAD_MAX)
		hits++;
	config_load_rx_reset(&rx);

	digest_hex(chunk, 0, hex);
	open_rx(&rx);
	snprintfrr(line, CONFIG_LOAD_FRAME_MAX + 64, "XFRR_load_submit %u %s",
		   CONFIG_LOAD_PAYLOAD_MAX + 1, hex);
	if (feed(&rx, line) != CONFIG_LOAD_RX_REFUSED || rx.refusal != CONFIG_LOAD_REFUSAL_CAP)
		hits++;
	config_load_rx_reset(&rx);

	/* the empty request */
	open_rx(&rx);
	snprintfrr(line, CONFIG_LOAD_FRAME_MAX + 64, "XFRR_load_submit 0 %s", hex);
	if (feed(&rx, line) != CONFIG_LOAD_RX_COMPLETE || rx.len)
		hits++;
	empty_payload = rx.payload;
	config_load_rx_reset(&rx);
	free(line);
	printf("cap: %lu chunks to the cap\n", seq);
	ok_empty = report("frames",
			  "an empty request completes with a payload that is no NULL address",
			  !empty_payload);
	return report("frames",
		      "a payload over the cap refuses, by chunks or by its length, an empty one completes",
		      hits);
}

static bool check_sender(void)
{
	char frame[CONFIG_LOAD_FRAME_MAX];
	uint8_t *payload = malloc(10000);
	size_t len = 0;
	unsigned long hits = 0, seq = 0;
	struct config_load_rx rx;
	enum config_load_rx_event e;

	for (unsigned long n = 1; len < 9900; n++) {
		size_t w = config_load_record((char *)payload + len, 10000 - len, n,
					      CONFIG_LOAD_RECORD_LINE, " ip address 10.0.0.1/24");

		if (!w)
			break;
		len += w;
	}
	config_load_rx_init(&rx);
	if (!config_load_frame_begin(frame, CONFIG_LOAD_REPLACE, CONFIG_LOAD_DIRECT_SKIP) ||
	    feed(&rx, frame) != CONFIG_LOAD_RX_TAKEN)
		hits++;
	for (size_t off = 0; off < len; off += CONFIG_LOAD_CHUNK_MAX) {
		size_t n = MIN(len - off, (size_t)CONFIG_LOAD_CHUNK_MAX);

		if (!config_load_frame_chunk(frame, seq++, payload + off, n) ||
		    strlen(frame) >= CONFIG_LOAD_FRAME_MAX ||
		    feed(&rx, frame) != CONFIG_LOAD_RX_TAKEN)
			hits++;
	}
	if (!config_load_frame_submit(frame, payload, len))
		hits++;
	e = feed(&rx, frame);
	if (e != CONFIG_LOAD_RX_COMPLETE || rx.len != len || memcmp(rx.payload, payload, len) ||
	    rx.mode != CONFIG_LOAD_REPLACE || rx.direct != CONFIG_LOAD_DIRECT_SKIP)
		hits++;
	/* busy: the same submit again is taken again, a chunk now is late */
	if (feed(&rx, frame) != CONFIG_LOAD_RX_COMPLETE)
		hits++;
	if (!config_load_frame_chunk(frame, seq, payload, 3) ||
	    feed(&rx, frame) != CONFIG_LOAD_RX_REFUSED ||
	    rx.refusal != CONFIG_LOAD_REFUSAL_CHUNK_ORDER)
		hits++;
	config_load_rx_reset(&rx);

	if (config_load_frame_chunk(frame, 0, payload, 0) ||
	    config_load_frame_chunk(frame, 0, payload, CONFIG_LOAD_CHUNK_MAX + 1) ||
	    config_load_frame_submit(frame, payload, (size_t)CONFIG_LOAD_PAYLOAD_MAX + 1))
		hits++;
	free(payload);
	printf("sender: %zu bytes in %lu chunks\n", len, seq);
	return report("frames", "the sender's frames read back as the payload sent", hits);
}

/* ------------------------------------------------------------------ */
/* Payload                                                             */
/* ------------------------------------------------------------------ */

static const char *const records[] = {
	"1 f a\n",
	"2 f b c\n",
	"2 x exit\n",
	"3 x exit\n",
	"3 f \x0a", /* a line of no text */
	"4 s #yang\n",
	"4 s #yang replace\nmodule:\n x 1\n",
	"0 f a\n",
	"01 f a\n",
	"5 g a\n",
	"5 x quit\n",
	"5 f a",
	"5fa\n",
	"5 f\n",
	"\n",
	"18446744073709551616 f a\n",
};

#define NREC array_size(records)

static bool walk_payload(void)
{
	unsigned long hits_ok = 0, hits_back = 0, cases = 0, accepted = 0;
	double t0 = seconds();
	uint8_t buf[256], back[512];

	for (int n = 0; n <= 4; n++) {
		unsigned long total = 1;

		for (int i = 0; i < n; i++)
			total *= NREC;
		for (unsigned long k = 0; k < total; k++) {
			struct config_load_iter it;
			struct config_load_record rec;
			unsigned long v = k;
			size_t len = 0, blen = 0;
			bool want, got;
			int r;

			for (int i = 0; i < n; i++, v /= NREC) {
				size_t l = strlen(records[v % NREC]);

				memcpy(buf + len, records[v % NREC], l);
				len += l;
			}
			want = ref_payload_ok(buf, len);
			got = config_load_payload_check(buf, len);
			if (want != got) {
				if (!hits_ok)
					printf("  first: \"%.*s\" want %d\n", (int)len, buf, want);
				hits_ok++;
			}
			cases++;
			if (!got)
				continue;
			accepted++;
			/* printed back record by record */
			config_load_iter_init(&it, buf, len);
			while ((r = config_load_iter_next(&it, &rec)) == 1) {
				char text[256];
				size_t w;

				snprintfrr(text, sizeof(text), "%.*s", (int)rec.text_len, rec.text);
				w = config_load_record((char *)back + blen, sizeof(back) - blen,
						       rec.number, rec.kind, text);
				blen += w;
				if (rec.kind == CONFIG_LOAD_RECORD_SECTION) {
					memcpy(back + blen, rec.section, rec.section_len);
					blen += rec.section_len;
				}
			}
			if (r != 0 || blen != len || memcmp(back, buf, len))
				hits_back++;
		}
	}
	printf("payload: %zu records, %lu payloads of up to four, %lu accepted, %.2f s\n", NREC,
	       cases, accepted, seconds() - t0);
	return report("payload", "accepted exactly as the reference parser accepts", hits_ok) &
	       report("payload", "an accepted payload prints back byte for byte", hits_back);
}

static bool check_record(void)
{
	char buf[64];
	unsigned long hits = 0;

	if (config_load_record(buf, sizeof(buf), 1, CONFIG_LOAD_RECORD_LINE, "a\nb") ||
	    config_load_record(buf, sizeof(buf), 0, CONFIG_LOAD_RECORD_LINE, "a") ||
	    config_load_record(buf, sizeof(buf), 1, CONFIG_LOAD_RECORD_EXIT, "quit"))
		hits++;
	if (config_load_record(buf, 4, 12, CONFIG_LOAD_RECORD_LINE, "abc") != 9)
		hits++;
	if (config_load_record(buf, sizeof(buf), 12, CONFIG_LOAD_RECORD_EXIT, "exit") != 10 ||
	    memcmp(buf, "12 x exit\n", 10))
		hits++;
	return report("payload", "a record refuses a LF, number 0 or another exit text", hits);
}

/* An empty payload may come as a NULL address: nothing is read through it */
static bool check_empty_iter(void)
{
	struct config_load_iter it;
	struct config_load_record rec;
	unsigned long hits = 0;

	config_load_iter_init(&it, NULL, 0);
	if (!it.buf)
		hits++;
	if (config_load_iter_next(&it, &rec) != 0 || !config_load_payload_check(NULL, 0))
		hits++;
	return report("payload", "an empty payload at a NULL address iterates no address", hits);
}

/* ------------------------------------------------------------------ */
/* Answer                                                              */
/* ------------------------------------------------------------------ */

static bool name_ok(const char *s)
{
	size_t n = strlen(s);

	if (!n || n > CONFIG_LOAD_NAME_MAX)
		return false;
	for (size_t i = 0; i < n; i++)
		if (!isalnum((unsigned char)s[i]) && !strchr("._:-", s[i]))
			return false;
	return true;
}

static bool ref_answer_valid(const struct config_load_answer *a)
{
	for (unsigned int i = 0; i < a->names; i++)
		if (!name_ok(a->name[i]))
			return false;
	if (a->names > CONFIG_LOAD_NAMES_MAX || a->line > UINT32_MAX)
		return false;
	switch (a->kind) {
	case CONFIG_LOAD_ANSWER_COMMITTED:
		return !a->reason && !a->line && !a->names && !a->holder[0];
	case CONFIG_LOAD_ANSWER_WITH_PROBLEMS:
		/* an unchanged load whose direct line failed */
		return !a->reason && !a->holder[0];
	case CONFIG_LOAD_ANSWER_REFUSED:
		/* the backends that refused, or the engines a dirty candidate differs in */
		return !a->unchanged && a->reason && a->reason < CONFIG_LOAD_REASON_COUNT &&
		       !a->holder[0] &&
		       (!a->names || a->reason == CONFIG_LOAD_REASON_BACKEND ||
			a->reason == CONFIG_LOAD_REASON_DIRTY);
	case CONFIG_LOAD_ANSWER_BUSY:
		return !a->unchanged && !a->reason && !a->line && !a->names && name_ok(a->holder);
	case CONFIG_LOAD_ANSWER_KIND_COUNT:
		break;
	}
	return false;
}

static bool same_answer(const struct config_load_answer *a, const struct config_load_answer *b)
{
	if (a->kind != b->kind || a->unchanged != b->unchanged || a->reason != b->reason ||
	    a->line != b->line || a->names != b->names || strcmp(a->holder, b->holder))
		return false;
	for (unsigned int i = 0; i < a->names; i++)
		if (strcmp(a->name[i], b->name[i]))
			return false;
	return true;
}

static bool walk_answers(void)
{
	static const char *const namev[] = { "bgpd", "zebra:1", "a b", "" };
	static const char *const holderv[] = { "", "session-7", "x/y" };
	static const unsigned long linev[] = { 0, 1, 4294967296ul };
	static const unsigned int countv[] = { 0, 1, 2, CONFIG_LOAD_NAMES_MAX };
	unsigned long hits_valid = 0, hits_back = 0, cases = 0, valid = 0;
	char line[CONFIG_LOAD_ANSWER_MAX], longname[CONFIG_LOAD_NAME_MAX + 1];
	double t0 = seconds();

	memset(longname, 'n', CONFIG_LOAD_NAME_MAX);
	longname[CONFIG_LOAD_NAME_MAX] = '\0';
	unsigned long total = CONFIG_LOAD_ANSWER_KIND_COUNT * 2 * CONFIG_LOAD_REASON_COUNT *
			      array_size(linev) * array_size(countv) * (array_size(namev) + 1) *
			      (array_size(holderv) + 1);

	for (unsigned long k = 0; k < total; k++) {
		struct config_load_answer a = {}, d;
		unsigned long v = k;
		size_t l, c, nm, h, w;
		bool want;

		h = v % (array_size(holderv) + 1);
		v /= array_size(holderv) + 1;
		nm = v % (array_size(namev) + 1);
		v /= array_size(namev) + 1;
		c = v % array_size(countv);
		v /= array_size(countv);
		l = v % array_size(linev);
		v /= array_size(linev);
		a.reason = v % CONFIG_LOAD_REASON_COUNT;
		v /= CONFIG_LOAD_REASON_COUNT;
		a.unchanged = v % 2;
		a.kind = v / 2;
		a.line = linev[l];
		a.names = countv[c];
		for (unsigned int i = 0; i < a.names; i++)
			strlcpy(a.name[i], nm < array_size(namev) ? namev[nm] : longname,
				sizeof(a.name[i]));
		strlcpy(a.holder, h < array_size(holderv) ? holderv[h] : longname,
			sizeof(a.holder));
		want = ref_answer_valid(&a);
		w = config_load_answer_encode(&a, line);
		cases++;
		if (!!w != want)
			hits_valid++;
		if (!w)
			continue;
		valid++;
		memset(&d, 0xa5, sizeof(d));
		if (w != strlen(line) || !config_load_answer_decode(line, &d) ||
		    !same_answer(&a, &d))
			hits_back++;
	}
	printf("answers: %lu combinations, %lu valid, %.2f s\n", cases, valid, seconds() - t0);
	return report("answer", "encoded exactly when valid", hits_valid) &
	       report("answer", "a valid answer decodes back to itself", hits_back);
}

static bool check_answer_lines(void)
{
	static const char *const bad[] = {
		"",
		"load-answer",
		"load-answer done",
		"load-answer committed unchanged unchanged",
		"load-answer committed reason=dirty",
		"load-answer committed line=3",
		"load-answer refused",
		"load-answer refused reason=other",
		"load-answer refused reason=terminating names=bgpd",
		"load-answer refused reason=section names=bgpd",
		"load-answer refused reason=dirty line=0",
		"load-answer refused reason=dirty line=03",
		"load-answer refused reason=dirty reason=dirty",
		"load-answer busy",
		"load-answer busy holder=",
		"load-answer busy holder=a/b",
		"load-answer busy holder=a line=2",
		"load-answer committed-with-problems names=",
		"load-answer committed-with-problems names=a,,b",
		"load-answer committed-with-problems names=a,",
		"load-answer committed-with-problems unchanged unchanged",
		"load-answer refused reason=terminating unchanged",
		"load-answer committed-with-problems bogus=1",
		"load-answer committed ",
		"load-answer  committed",
		"Load-answer committed",
		"load-answer committed-with-problems names=a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a",
	};
	static const struct {
		const char *line;
		struct config_load_answer want;
	} good[] = {
		{ "load-answer committed", { .kind = CONFIG_LOAD_ANSWER_COMMITTED } },
		{ "load-answer committed unchanged",
		  { .kind = CONFIG_LOAD_ANSWER_COMMITTED, .unchanged = true } },
		{ "load-answer refused line=7 reason=classic-line",
		  { .kind = CONFIG_LOAD_ANSWER_REFUSED,
		    .reason = CONFIG_LOAD_REASON_CLASSIC_LINE,
		    .line = 7 } },
		{ "load-answer refused names=ospfd reason=backend",
		  { .kind = CONFIG_LOAD_ANSWER_REFUSED,
		    .reason = CONFIG_LOAD_REASON_BACKEND,
		    .names = 1,
		    .name = { "ospfd" } } },
		{ "load-answer committed-with-problems names=bgpd,isisd line=12",
		  { .kind = CONFIG_LOAD_ANSWER_WITH_PROBLEMS,
		    .line = 12,
		    .names = 2,
		    .name = { "bgpd", "isisd" } } },
		{ "load-answer refused reason=terminating",
		  { .kind = CONFIG_LOAD_ANSWER_REFUSED, .reason = CONFIG_LOAD_REASON_TERMINATING } },
		{ "load-answer refused reason=dirty names=legacy-cli,md-cli",
		  { .kind = CONFIG_LOAD_ANSWER_REFUSED,
		    .reason = CONFIG_LOAD_REASON_DIRTY,
		    .names = 2,
		    .name = { "legacy-cli", "md-cli" } } },
		{ "load-answer committed-with-problems unchanged line=4",
		  { .kind = CONFIG_LOAD_ANSWER_WITH_PROBLEMS, .unchanged = true, .line = 4 } },
		{ "load-answer busy holder=session:12",
		  { .kind = CONFIG_LOAD_ANSWER_BUSY, .holder = "session:12" } },
		{ "load-answer busy holder=vty-12",
		  { .kind = CONFIG_LOAD_ANSWER_BUSY, .holder = "vty-12" } },
	};
	unsigned long hits = 0;
	struct config_load_answer d;

	for (size_t i = 0; i < array_size(bad); i++)
		if (config_load_answer_decode(bad[i], &d)) {
			if (!hits)
				printf("  first: \"%s\" decoded\n", bad[i]);
			hits++;
		}
	for (size_t i = 0; i < array_size(good); i++)
		if (!config_load_answer_decode(good[i].line, &d) ||
		    !same_answer(&d, &good[i].want)) {
			if (!hits)
				printf("  first: \"%s\" not as written\n", good[i].line);
			hits++;
		}
	return report("answer", "a malformed line is no answer, fields in any order are", hits);
}

int main(void)
{
	bool ok = true;

	setvbuf(stdout, NULL, _IOLBF, 0);
	ok &= walk_frames();
	ok &= check_words();
	ok &= check_base64();
	ok &= check_cap();
	ok &= ok_empty;
	ok &= check_sender();
	ok &= walk_payload();
	ok &= check_record();
	ok &= check_empty_iter();
	ok &= walk_answers();
	ok &= check_answer_lines();
	return ok ? 0 : 1;
}
