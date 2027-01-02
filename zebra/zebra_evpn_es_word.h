// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * What bgpd says of the EVIs of the Ethernet segments (lib/evpn_es_forward.h).
 * An L2 instance keeps one word for each segment, by the ESI: also of a segment
 * that zebra does not have, or does not have yet. The way of a remote MAC is
 * made of the word of its instance and its segment
 * (zebra_evpn_mac_es_fwd_set()).
 *
 * One function sets and ends a word. It asks the MACs that go by it, so none
 * stays on the way of an earlier one.
 */

#ifndef _ZEBRA_EVPN_ES_WORD_H
#define _ZEBRA_EVPN_ES_WORD_H

#include "lib/evpn_es_forward.h"
#include "lib/prefix.h"
#include "lib/vxlan.h"

#include "zebra/zserv.h"

struct zebra_evpn;

/* NULL: there is none, the hosts go to their reporters. */
extern const struct evpn_es_word *zebra_evpn_es_word_find(const struct zebra_evpn *zevpn,
							  const esi_t *esi);
/*
 * word: what session says of the segment, NULL: nothing any more. The one that is
 * kept is a copy. The same word again takes the new session and moves nothing.
 */
extern void zebra_evpn_es_word_set(struct zebra_evpn *zevpn, const esi_t *esi,
				   const struct evpn_es_word *word, uint32_t session);
/*
 * What no session behind the cut said ends (rib_session_is_stale()). left: the
 * rows it may still end, as in struct l2vni_walk_ctx.
 */
extern void zebra_evpn_es_words_end(struct zebra_evpn *zevpn, int64_t cut, unsigned int *left);
/* The word from zebra's queue, for the instance vni, which is the one it was said of. */
extern void zebra_evpn_es_word_said(vni_t vni, const esi_t *esi, const struct evpn_es_word *word,
				    uint32_t session);
/* ZEBRA_EVPN_ES_FORWARDERS_ADD and _DEL */
extern void zebra_evpn_es_forwarders_zapi(struct zserv *client, struct zmsghdr *hdr,
					  struct stream *msg, struct zebra_vrf *zvrf);

extern void zebra_evpn_es_words_begin(struct zebra_evpn *zevpn);
/* The instance goes: all end. */
extern void zebra_evpn_es_words_finish(struct zebra_evpn *zevpn);

#endif /* _ZEBRA_EVPN_ES_WORD_H */
