// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The result type of bgpd's configuration API: the check and setter
 * functions that the configuration front ends call (bgp_*_cfg.c). None of
 * them knows a vty.
 */

#ifndef _FRR_BGP_CFG_H
#define _FRR_BGP_CFG_H

#include <stddef.h>

#include "compiler.h"

/*
 * What a check or a setter says, and what a caller may conclude from it.
 *
 * A check (a rule or a classic adapter) changes no configuration, whatever
 * it says. It may add a text.
 *
 * BGP_CFG_OK: the setter did what its command does in the classic CLI.
 * That can be nothing: the value was in place, or the classic CLI keeps
 * what is there.
 *
 * BGP_CFG_REFUSED, BGP_CFG_WARNED, BGP_CFG_NO_MATCH, BGP_CFG_FLAG_CONFLICT:
 * a refusal. The setter left the configuration of BGP as it was. It may
 * have added a text. The classic CLI handlers returned four different
 * codes for a refusal, the values keep them apart so that the handlers
 * still do. A caller that has only "refused" treats the four alike.
 *
 * BGP_CFG_STORED_WARNED, BGP_CFG_STORED_REFUSED: no refusal. The local
 * state that the setter documents is in place, as it may have been before
 * the call, and the setter reports that a later step failed or that a rule
 * asked after the local change refused to go on. Which step that is, what
 * is known about it and what a second call does is said at the setter.
 *
 * No value is a changed bit. None says that the call changed something.
 * Of the results of a setter, only a refusal says that the configuration
 * of BGP is as it was.
 */
enum bgp_cfg_result {
	BGP_CFG_OK = 0,
	/* refused, CMD_WARNING_CONFIG_FAILED in the classic CLI */
	BGP_CFG_REFUSED,
	/* refused, CMD_WARNING in the classic CLI */
	BGP_CFG_WARNED,
	/* refused, CMD_ERR_NO_MATCH in the classic CLI */
	BGP_CFG_NO_MATCH,
	/* stored, then a later step failed, CMD_WARNING in the classic CLI */
	BGP_CFG_STORED_WARNED,
	/* stored, then refused, CMD_WARNING_CONFIG_FAILED in the classic CLI */
	BGP_CFG_STORED_REFUSED,
	/*
	 * refused, the code BGP_ERR_PEER_FLAG_CONFLICT of bgpd.h in the classic
	 * CLI: the handlers that returned the answer of peer_flag_set() as
	 * their own code (rpki strict, bfd strict)
	 */
	BGP_CFG_FLAG_CONFLICT,
};

/*
 * What a check or a setter has to tell: the text of a refusal, or the
 * notes of an accepted change, as the bytes the classic CLI prints, with
 * their newlines. Neither the number of texts nor the length of one has
 * a bound. A check or a setter only adds texts, in the order in which it
 * finds what they are about.
 *
 * The caller owns the output and chooses what happens to a text:
 *
 * BGP_CFG_OUT_INIT keeps the texts, as an ordered list of chunks that
 * grows. The caller shows the chunks in order when the call is over and
 * ends the output with bgp_cfg_out_fini(). A new output and one that was
 * ended hold no chunk. A call that adds nothing leaves the chunks of
 * earlier calls in place, so a caller that asks one output more than once
 * ends it in between or reads all of it at the end. This is the output
 * for a caller that wants the result before it shows any text.
 *
 * BGP_CFG_OUT_TO(tell, arg) hands every text to tell() when it is added
 * and keeps none: the texts of a walk arrive while the walk goes on, and
 * the output itself holds no memory that grows with their number (what
 * tell() does with a text is tell()'s). The classic CLI has such an output
 * (BGP_CFG_VTY_OUT), because its commands print a text when they find its
 * cause.
 *
 * What tell() has to keep to, because it runs INSIDE the check or the
 * setter, before that returns, also inside a walk over peers or instances:
 * - It changes no configuration of BGP and calls no check and no setter
 *   of this API. A check changes nothing by itself, and with such an
 *   output the caller's function runs during the check: that it changes
 *   nothing is the caller's part of that promise.
 * - The text is the output's and is gone when tell() returns. tell() copies
 *   what it wants to keep.
 * - What the caller handed the running check or setter stays as it is
 *   until the call returns: tell() changes none of it.
 * - bgp_cfg_out_fini() does not end the handing on: the output keeps its
 *   function and argument and can be used again.
 *
 * What a caller hands a check or a setter by pointer, kind by kind:
 * - The object the call is about (an instance, an interface) is the live
 *   one, as the function says. A setter may change it, and the setter
 *   that ends an instance may end it (each function says what it does).
 * - A value that a SETTER is to store or to use (a name, a spelling, a
 *   message, a parsed structure) stands in storage that BGP's state does
 *   not hold, and stays unchanged until the setter returns. A setter
 *   replaces strings, sends, grows lists and ends objects on its way and
 *   may do so before it has read such a value for the last time, and no
 *   caller can rely on a setter copying it first (a setter may copy for
 *   its own use) when it hands it storage of an instance, a peer or the
 *   process. A caller that hands back what BGP holds (to apply
 *   a running configuration again) copies it first. A value from a command
 *   or from a candidate configuration is such storage where its own
 *   storage is apart from BGP's (a candidate that only kept a pointer to
 *   what BGP holds is not).
 * - A RULE or a CHECK changes none of its values and nothing of BGP's
 *   configuration (it writes to the caller's output): it may be handed
 *   fields of the live state for the call (a name of an instance, an
 *   address it holds).
 * - The output and a place for a result are the caller's.
 */
struct bgp_cfg_out_chunk {
	struct bgp_cfg_out_chunk *next;
	size_t len;
	/* len bytes and a terminating NUL */
	char text[];
};

struct bgp_cfg_out {
	struct bgp_cfg_out_chunk *first;
	struct bgp_cfg_out_chunk *last;
	/* set: the texts go to tell(arg, text, len) and none is kept */
	void (*tell)(void *arg, const char *text, size_t len);
	void *arg;
};

/* The empty output that keeps its texts. Holds no memory. */
#define BGP_CFG_OUT_INIT { .first = NULL, .last = NULL, .tell = NULL, .arg = NULL }
/*
 * The output that hands its texts on: tell_ gets arg_, the text with a
 * terminating NUL and its length without it, once per text.
 */
#define BGP_CFG_OUT_TO(tell_, arg_) { .first = NULL, .last = NULL, .tell = (tell_), .arg = (arg_) }

/* Free the chunks of out. out is empty afterwards and can be used again. */
extern void bgp_cfg_out_fini(struct bgp_cfg_out *out);
/*
 * One text of any length: behind the chunks out has, or to the function of
 * an output that hands its texts on.
 */
extern void bgp_cfg_out_add(struct bgp_cfg_out *out, const char *fmt, ...) PRINTFRR(2, 3);

/*
 * The text of the classic CLI for a result code of bgpd's own
 * configuration functions (enum bgp_create_error_code of bgpd.h, as
 * peer_flag_set() or bgp_gr_update_all() return it), without the "% " in
 * front and the newline behind it that the CLI prints. NULL for every
 * number that has none: the codes of a success, BGP_GR_NO_OPERATION, and a
 * number that is no code.
 *
 * This is the text and nothing else. Which result a setter returns for
 * the code is the setter's: only the setter knows whether the function
 * that gave the code had stored something before it failed, and one
 * function can fail before its write on one path and after it on another.
 */
extern const char *bgp_cfg_error_text(int code);

#endif /* _FRR_BGP_CFG_H */
