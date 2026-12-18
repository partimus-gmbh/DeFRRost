// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The load request of a configuration file and its answer, as they cross
 * the vty connection from vtysh to mgmtd, without I/O.
 *
 * A request is a begin word with the mode, the payload in numbered base64
 * chunks and a submit word with the payload's length and SHA-256 digest,
 * each one line, its words apart by single spaces:
 *
 *   XFRR_load_begin replace|merge direct-run|direct-skip
 *   XFRR_load_chunk SEQ BASE64        SEQ from 0, 1 to 3000 bytes each
 *   XFRR_load_submit LENGTH DIGEST    DIGEST in 64 lowercase hex digits
 *
 * Anything malformed, out of order or over the cap refuses the request and
 * drops it. The payload is a record per line, in file order:
 *
 *   N f TEXT      a line of the file, N its number
 *   N x exit      an exit vtysh wrote, N the last line before the one that
 *                 made it (at the end: the text's last line)
 *   N s TEXT      the YANG section's divider, the last record; the bytes
 *                 after it are the section
 *
 * The answer to the submit is one line:
 *
 *   load-answer committed [unchanged]
 *   load-answer committed-with-problems [unchanged] [line=N] [names=A,B]
 *   load-answer refused reason=R [line=N] [names=A,B]
 *   load-answer busy holder=H
 *
 * A refusal names the backends that refused (reason=backend) or the engines
 * a dirty candidate differs in (reason=dirty).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_CONFIG_LOAD_H_
#define _FRR_CONFIG_LOAD_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define CONFIG_LOAD_WORD_BEGIN	"XFRR_load_begin"
#define CONFIG_LOAD_WORD_CHUNK	"XFRR_load_chunk"
#define CONFIG_LOAD_WORD_SUBMIT "XFRR_load_submit"
#define CONFIG_LOAD_WORD_ANSWER "load-answer"

/* SEQ, LENGTH, N and an answer's line: decimal, no leading zero, at most this */
#define CONFIG_LOAD_NUMBER_MAX UINT32_MAX
/* a multiple of 3: every chunk encodes on its own, without padding inside */
#define CONFIG_LOAD_CHUNK_MAX	3000
#define CONFIG_LOAD_PAYLOAD_MAX (64u * 1024 * 1024)
#define CONFIG_LOAD_DIGEST_LEN	32
/* the longest frame, with its terminating NUL */
#define CONFIG_LOAD_FRAME_MAX (64 + CONFIG_LOAD_CHUNK_MAX / 3 * 4 + 1)

#define CONFIG_LOAD_NAMES_MAX 32
#define CONFIG_LOAD_NAME_MAX  64
#define CONFIG_LOAD_ANSWER_MAX                                                                    \
	(64 + CONFIG_LOAD_NAMES_MAX * (CONFIG_LOAD_NAME_MAX + 1) + CONFIG_LOAD_NAME_MAX)

enum config_load_mode {
	CONFIG_LOAD_REPLACE,
	CONFIG_LOAD_MERGE,
};

enum config_load_direct {
	CONFIG_LOAD_DIRECT_RUN,	 /* the direct lines run after the commit */
	CONFIG_LOAD_DIRECT_SKIP, /* they do not */
};

/* ------------------------------------------------------------------ */
/* The frames, sender's side                                           */
/* ------------------------------------------------------------------ */

/*
 * Each writes its frame with a terminating NUL into buf (at least
 * CONFIG_LOAD_FRAME_MAX bytes) and returns its length, 0 when the input is
 * out of bounds (a chunk of 0 or more than CONFIG_LOAD_CHUNK_MAX bytes, a
 * payload over the cap).
 */
extern size_t config_load_frame_begin(char *buf, enum config_load_mode mode,
				      enum config_load_direct direct);
extern size_t config_load_frame_chunk(char *buf, unsigned long seq, const uint8_t *data,
				      size_t len);
extern size_t config_load_frame_submit(char *buf, const uint8_t *payload, size_t len);

/* ------------------------------------------------------------------ */
/* The frames, receiver's side                                         */
/* ------------------------------------------------------------------ */

enum config_load_refusal {
	CONFIG_LOAD_REFUSAL_NONE,
	CONFIG_LOAD_REFUSAL_NO_BEGIN, /* a chunk or submit without a begin */
	CONFIG_LOAD_REFUSAL_SECOND_BEGIN,
	CONFIG_LOAD_REFUSAL_WORD,	 /* a frame's words malformed */
	CONFIG_LOAD_REFUSAL_CHUNK_ORDER, /* a missing, repeated or late chunk */
	CONFIG_LOAD_REFUSAL_BASE64,	 /* a chunk not in canonical base64 */
	CONFIG_LOAD_REFUSAL_CHUNK_SIZE,	 /* a chunk of 0 or too many bytes */
	CONFIG_LOAD_REFUSAL_CAP,	 /* the payload over the cap */
	CONFIG_LOAD_REFUSAL_LENGTH,	 /* the submit's length is not the bytes received */
	CONFIG_LOAD_REFUSAL_DIGEST,
	CONFIG_LOAD_REFUSAL_PAYLOAD, /* the payload's records malformed */
	CONFIG_LOAD_REFUSAL_OTHER,   /* another command between begin and answer */
	CONFIG_LOAD_REFUSAL_COUNT,
};

extern const char *config_load_refusal_name(enum config_load_refusal refusal);

enum config_load_rx_state {
	CONFIG_LOAD_RX_IDLE,
	CONFIG_LOAD_RX_OPEN,	  /* begun, chunks arrive */
	CONFIG_LOAD_RX_SUBMITTED, /* complete: a repeated submit (after busy) is taken again */
};

enum config_load_rx_event {
	CONFIG_LOAD_RX_NOT_MINE, /* no word of the load: the caller decides */
	CONFIG_LOAD_RX_TAKEN,	 /* a begin or a chunk */
	CONFIG_LOAD_RX_COMPLETE, /* the submit matched: payload and len hold the request */
	CONFIG_LOAD_RX_REFUSED,	 /* refusal says why, the request is dropped */
};

struct config_load_rx {
	enum config_load_rx_state state;
	enum config_load_mode mode;
	enum config_load_direct direct;
	unsigned long next_seq;
	uint8_t *payload;
	size_t len, cap;
	enum config_load_refusal refusal;
};

/* The frame word a line starts with */
enum config_load_frame_kind {
	CONFIG_LOAD_KIND_NONE,
	CONFIG_LOAD_KIND_BEGIN,
	CONFIG_LOAD_KIND_CHUNK,
	CONFIG_LOAD_KIND_SUBMIT,
};

/*
 * The frame a line is, by its first word: its bytes up to the first space,
 * or up to the end when there is none, are exactly one of the three words.
 * Every other byte is part of the word, white space and control bytes
 * included. A line of a frame word is the codec's (config_load_rx_frame()),
 * whatever its arguments; any other line is not.
 */
extern enum config_load_frame_kind config_load_frame_kind(const char *line);

extern void config_load_rx_init(struct config_load_rx *rx);
/* Drop the request, free the payload: the receiver is idle */
extern void config_load_rx_reset(struct config_load_rx *rx);
extern enum config_load_rx_event config_load_rx_frame(struct config_load_rx *rx, const char *line);
/* Another command arrived: a request in flight is refused and dropped */
extern enum config_load_rx_event config_load_rx_other(struct config_load_rx *rx);

/* ------------------------------------------------------------------ */
/* The payload                                                         */
/* ------------------------------------------------------------------ */

enum config_load_record_kind {
	CONFIG_LOAD_RECORD_LINE = 'f',
	CONFIG_LOAD_RECORD_EXIT = 'x',
	CONFIG_LOAD_RECORD_SECTION = 's',
};

/*
 * Format one record into buf (len bytes) with its LF, without a NUL.
 * Returns the bytes it needs, as snprintf does: when that is more than
 * len, buf holds nothing useful. 0: number is 0 or over UINT32_MAX, text
 * holds a LF, or an exit's text is not "exit".
 */
extern size_t config_load_record(char *buf, size_t len, unsigned long number,
				 enum config_load_record_kind kind, const char *text);

struct config_load_record {
	unsigned long number;
	enum config_load_record_kind kind;
	const char *text; /* not NUL terminated */
	size_t text_len;
	/* the section, for the divider's record */
	const uint8_t *section;
	size_t section_len;
};

struct config_load_iter {
	const uint8_t *buf;
	size_t len, off;
	unsigned long prev;
	bool any, done;
};

/* buf may be NULL for an empty payload */
extern void config_load_iter_init(struct config_load_iter *it, const uint8_t *buf, size_t len);
/* 1: rec holds the next record, 0: the end, -1: the payload is malformed */
extern int config_load_iter_next(struct config_load_iter *it, struct config_load_record *rec);
/* The whole payload is well formed */
extern bool config_load_payload_check(const uint8_t *buf, size_t len);

/* ------------------------------------------------------------------ */
/* The answer                                                          */
/* ------------------------------------------------------------------ */

enum config_load_answer_kind {
	CONFIG_LOAD_ANSWER_COMMITTED,
	CONFIG_LOAD_ANSWER_WITH_PROBLEMS,
	CONFIG_LOAD_ANSWER_REFUSED,
	CONFIG_LOAD_ANSWER_BUSY,
	CONFIG_LOAD_ANSWER_KIND_COUNT,
};

enum config_load_reason {
	CONFIG_LOAD_REASON_NONE,
	CONFIG_LOAD_REASON_DIRTY,
	CONFIG_LOAD_REASON_REQUEST,
	CONFIG_LOAD_REASON_CLASSIC_LINE,
	CONFIG_LOAD_REASON_SECTION,
	CONFIG_LOAD_REASON_VALIDATION,
	CONFIG_LOAD_REASON_BACKEND,
	CONFIG_LOAD_REASON_TERMINATING, /* mgmtd ends */
	CONFIG_LOAD_REASON_COUNT,
};

struct config_load_answer {
	enum config_load_answer_kind kind;
	bool unchanged;			/* committed */
	enum config_load_reason reason; /* refused */
	unsigned long line;		/* refused, with problems: 0 for none */
	unsigned int names;		/* refused (backend, dirty), with problems */
	char name[CONFIG_LOAD_NAMES_MAX][CONFIG_LOAD_NAME_MAX + 1];
	char holder[CONFIG_LOAD_NAME_MAX + 1]; /* busy */
};

/* Into buf (CONFIG_LOAD_ANSWER_MAX bytes) with a NUL, its length; 0: a not valid */
extern size_t config_load_answer_encode(const struct config_load_answer *a, char *buf);
/* false: the line is no well formed answer (to vtysh: the outcome is unknown) */
extern bool config_load_answer_decode(const char *line, struct config_load_answer *a);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_CONFIG_LOAD_H_ */
