// SPDX-License-Identifier: GPL-2.0-or-later
/* AS path management routines.
 * Copyright (C) 1996, 97, 98, 99 Kunihiro Ishiguro
 * Copyright (C) 2005 Sun Microsystems, Inc.
 */

#include <zebra.h>

#include "hash.h"
#include "memory.h"
#include "vector.h"
#include "log.h"
#include "stream.h"
#include "command.h"
#include "jhash.h"
#include "queue.h"
#include "filter.h"
#include "frregex_real.h"
#include "policy_number_set.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_aspath.h"
#include "bgpd/bgp_debug.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_errors.h"
#include "bgpd/bgp_filter.h"

/* Attr. Flags and Attr. Type Code. */
#define AS_HEADER_SIZE 2

/* Now FOUR octets are used for AS value. */
#define AS_VALUE_SIZE         sizeof(as_t)
/* This is the old one */
#define AS16_VALUE_SIZE	      sizeof(as16_t)

/* Maximum protocol segment length value */
#define AS_SEGMENT_MAX		255

/* The following length and size macros relate specifically to Quagga's
 * internal representation of AS-Segments, not per se to the on-wire
 * sizes and lengths.  At present (200508) they sort of match, however
 * the ONLY functions which should now about the on-wire syntax are
 * aspath_put, assegment_put and assegment_parse.
 *
 * aspath_put returns bytes written, the only definitive record of
 * size of wire-format attribute..
 */

/* Calculated size in bytes of ASN segment data to hold N ASN's */
#define ASSEGMENT_DATA_SIZE(N, S)                                              \
	((N) * ((S) ? AS_VALUE_SIZE : AS16_VALUE_SIZE))

/* Calculated size of segment struct to hold N ASN's */
#define ASSEGMENT_SIZE(N,S)  (AS_HEADER_SIZE + ASSEGMENT_DATA_SIZE (N,S))

/* AS segment octet length. */
#define ASSEGMENT_LEN(X,S) ASSEGMENT_SIZE((X)->length,S)

/* Are the types and combined length of X,Y suitable for packing?
 * Only AS_SEQUENCE segments pack, and only while the result still fits within
 * the on-wire AS_SEGMENT_MAX (255) ASN limit.
 */
#define ASSEGMENTS_PACKABLE(X, Y)                                                                 \
	(((X)->type == (Y)->type) && ((X)->type == AS_SEQUENCE) &&                                \
	 (((X)->length + (Y)->length) <= AS_SEGMENT_MAX))

/* As segment header - the on-wire representation
 * NOT the internal representation!
 */
struct assegment_header {
	uint8_t type;
	uint8_t length;
};

/* Hash for aspath.  This is the top level structure of AS path. */
static struct hash *ashash;

/* Stream for SNMP. See aspath_snmp_pathseg */
static struct stream *snmp_stream;

/* Callers are required to initialize the memory */
static as_t *assegment_data_new(int num)
{
	return (XMALLOC(MTYPE_AS_SEG_DATA, ASSEGMENT_DATA_SIZE(num, 1)));
}

static void assegment_data_free(as_t *asdata)
{
	XFREE(MTYPE_AS_SEG_DATA, asdata);
}

const char *const aspath_segment_type_str[] = {
	"as-invalid", "as-set", "as-sequence", "as-confed-sequence",
	"as-confed-set"
};

/* Get a new segment. Note that 0 is an allowed length,
 * and will result in a segment with no allocated data segment.
 * the caller should immediately assign data to the segment, as the segment
 * otherwise is not generally valid
 */
static struct assegment *assegment_new(uint8_t type, unsigned short length)
{
	struct assegment *new;

	new = XCALLOC(MTYPE_AS_SEG, sizeof(struct assegment));

	if (length)
		new->as = assegment_data_new(length);

	new->length = length;
	new->type = type;

	return new;
}

static void assegment_free(struct assegment *seg)
{
	if (!seg)
		return;

	assegment_data_free(seg->as);
	memset(seg, 0xfe, sizeof(struct assegment));
	XFREE(MTYPE_AS_SEG, seg);

	return;
}

/* free entire chain of segments */
static void assegment_free_all(struct assegment *seg)
{
	struct assegment *prev;

	while (seg) {
		prev = seg;
		seg = seg->next;
		assegment_free(prev);
	}
}

/* Duplicate just the given assegment and its data */
static struct assegment *assegment_dup(struct assegment *seg)
{
	struct assegment *new;

	new = assegment_new(seg->type, seg->length);
	memcpy(new->as, seg->as, ASSEGMENT_DATA_SIZE(new->length, 1));

	return new;
}

/* Duplicate entire chain of assegments, return the head */
static struct assegment *assegment_dup_all(struct assegment *seg)
{
	struct assegment *new = NULL;
	struct assegment *head = NULL;

	while (seg) {
		if (head) {
			new->next = assegment_dup(seg);
			new = new->next;
		} else
			head = new = assegment_dup(seg);

		seg = seg->next;
	}
	return head;
}

/* prepend the as number to given segment, given num of times */
static struct assegment *assegment_prepend_asns(struct assegment *seg,
						as_t asnum, int num)
{
	as_t *newas;
	int i;

	if (!num)
		return seg;

	if (num >= AS_SEGMENT_MAX)
		return seg; /* we don't do huge prepends */

	newas = assegment_data_new(seg->length + num);
	if (newas == NULL)
		return seg;

	for (i = 0; i < num; i++)
		newas[i] = asnum;

	memcpy(newas + num, seg->as, ASSEGMENT_DATA_SIZE(seg->length, 1));
	assegment_data_free(seg->as);
	seg->as = newas;
	seg->length += num;

	return seg;
}

/* append given array of as numbers to the segment */
static struct assegment *assegment_append_asns(struct assegment *seg,
					       as_t *asnos, int num)
{
	as_t *newas;

	if (!seg)
		return seg;

	newas = XREALLOC(MTYPE_AS_SEG_DATA, seg->as,
			 ASSEGMENT_DATA_SIZE(seg->length + num, 1));

	seg->as = newas;
	memcpy(seg->as + seg->length, asnos,
	       ASSEGMENT_DATA_SIZE(num, 1));
	seg->length += num;
	return seg;
}

static int int_cmp(const void *p1, const void *p2)
{
	const as_t *as1 = p1;
	const as_t *as2 = p2;

	return (*as1 == *as2) ? 0 : ((*as1 > *as2) ? 1 : -1);
}

/* normalise the segment.
 * In particular, merge runs of AS_SEQUENCEs into one segment.
 * We want each distinct AS_PATH to have the same internal representation -
 * eg, so that our hashing actually works.
 *
 * Merging is capped at the on-wire AS_SEGMENT_MAX (255) ASN limit
 * (ASSEGMENTS_PACKABLE).  If an over-length AS_SEQUENCE - e.g. one received as
 * several 255-ASN wire segments over an RFC 8654 Extended-Message session -
 * were merged into a single oversized internal segment, aspath_put() would
 * trip its outer-loop length guard and silently emit an empty AS_PATH when
 * re-encoding the route for a peer that did not negotiate Extended-Message.
 */
static struct assegment *assegment_normalise(struct assegment *head)
{
	struct assegment *seg = head, *pin;
	struct assegment *tmp;

	if (!head)
		return head;

	while (seg) {
		pin = seg;

		/* Sort values SET segments, for determinism in paths to aid
		 * creation of hash values / path comparisons
		 * and because it helps other lesser implementations ;)
		 */
		if (seg->type == AS_SET || seg->type == AS_CONFED_SET) {
			int tail = 0;
			int i;

			qsort(seg->as, seg->length, sizeof(as_t), int_cmp);

			/* weed out dupes */
			for (i = 1; i < seg->length; i++) {
				if (seg->as[tail] == seg->as[i])
					continue;

				tail++;
				if (tail < i)
					seg->as[tail] = seg->as[i];
			}
			/* seg->length can be 0.. */
			if (seg->length)
				seg->length = tail + 1;
		}

		/* read ahead from the current, pinned segment while the
		 * segments
		 * are packable/mergeable. Append all following packable
		 * segments
		 * to the segment we have pinned and remove these appended
		 * segments.
		 */
		while (pin->next && ASSEGMENTS_PACKABLE(pin, pin->next)) {
			tmp = pin->next;
			seg = pin->next;

			/* append the next sequence to the pinned sequence */
			pin = assegment_append_asns(pin, seg->as, seg->length);

			/* bypass the next sequence */
			pin->next = seg->next;

			/* get rid of the now referenceless segment */
			assegment_free(tmp);
		}

		seg = pin->next;
	}
	return head;
}

static struct aspath *aspath_new(enum asnotation_mode asnotation)
{
	struct aspath *as;

	as = XCALLOC(MTYPE_AS_PATH, sizeof(struct aspath));
	as->asnotation = asnotation;
	as->count = 0;

	return as;
}

/* Free AS path structure. */
void aspath_free(struct aspath *aspath)
{
	if (!aspath)
		return;
	if (aspath->segments)
		assegment_free_all(aspath->segments);
	aspath_text_drop(aspath);

	XFREE(MTYPE_AS_PATH, aspath);
}

/* Unintern aspath from AS path bucket. */
void aspath_unintern(struct aspath **aspath)
{
	struct aspath *ret;
	struct aspath *asp;

	if (!*aspath)
		return;

	asp = *aspath;

	if (asp->refcnt)
		asp->refcnt--;

	if (asp->refcnt == 0) {
		/* This aspath must exist in aspath hash table. */
		ret = hash_release(ashash, asp);
		assert(ret != NULL);
		aspath_free(asp);
		*aspath = NULL;
	}
}

/* Return the start or end delimiters for a particular Segment type */
#define AS_SEG_START 0
#define AS_SEG_END 1
static char aspath_delimiter_char(uint8_t type, uint8_t which)
{
	int i;
	struct {
		int type;
		char start;
		char end;
	} aspath_delim_char[] = {{AS_SET, '{', '}'},
				 {AS_CONFED_SET, '[', ']'},
				 {AS_CONFED_SEQUENCE, '(', ')'},
				 {0}};

	for (i = 0; aspath_delim_char[i].type != 0; i++) {
		if (aspath_delim_char[i].type == type) {
			if (which == AS_SEG_START)
				return aspath_delim_char[i].start;
			else if (which == AS_SEG_END)
				return aspath_delim_char[i].end;
		}
	}
	return ' ';
}

/* countup asns from this segment and index onward */
static int assegment_count_asns(const struct assegment *seg, int from)
{
	int count = 0;
	while (seg) {
		if (!from)
			count += seg->length;
		else {
			count += (seg->length - from);
			from = 0;
		}
		seg = seg->next;
	}
	return count;
}

unsigned int aspath_count_confeds(struct aspath *aspath)
{
	int count = 0;
	struct assegment *seg = aspath->segments;

	while (seg) {
		if (seg->type == AS_CONFED_SEQUENCE)
			count += seg->length;
		else if (seg->type == AS_CONFED_SET)
			count++;

		seg = seg->next;
	}
	return count;
}

unsigned int aspath_count_hops(const struct aspath *aspath)
{
	return aspath->count;
}

static unsigned int aspath_count_hops_internal(const struct aspath *aspath)
{
	int count = 0;
	struct assegment *seg = aspath->segments;

	while (seg) {
		if (seg->type == AS_SEQUENCE)
			count += seg->length;
		else if (seg->type == AS_SET)
			count++;

		seg = seg->next;
	}
	return count;
}

/* Check if aspath has AS_SET or AS_CONFED_SET */
bool aspath_check_as_sets(struct aspath *aspath)
{
	struct assegment *seg;

	if (!aspath || !aspath->segments)
		return false;

	seg = aspath->segments;
	while (seg) {
		if (seg->type == AS_SET || seg->type == AS_CONFED_SET)
			return true;
		seg = seg->next;
	}
	return false;
}

/* Check if aspath has BGP_AS_ZERO */
bool aspath_check_as_zero(struct aspath *aspath)
{
	struct assegment *seg = aspath->segments;
	unsigned int i;

	while (seg) {
		for (i = 0; i < seg->length; i++)
			if (seg->as[i] == BGP_AS_ZERO)
				return true;
		seg = seg->next;
	}

	return false;
}

/* Estimate size aspath /might/ take if encoded into an
 * ASPATH attribute.
 *
 * This is a quick estimate, not definitive! aspath_put()
 * may return a different number!!
 */
unsigned int aspath_size(struct aspath *aspath)
{
	int size = 0;
	struct assegment *seg = aspath->segments;

	while (seg) {
		size += ASSEGMENT_SIZE(seg->length, 1);
		seg = seg->next;
	}
	return size;
}

/* Return highest public ASN in path */
as_t aspath_highest(struct aspath *aspath)
{
	struct assegment *seg = aspath->segments;
	as_t highest = 0;
	unsigned int i;

	while (seg) {
		for (i = 0; i < seg->length; i++)
			if (seg->as[i] > highest
			    && !BGP_AS_IS_PRIVATE(seg->as[i]))
				highest = seg->as[i];
		seg = seg->next;
	}
	return highest;
}

/* Return the left-most ASN in path */
as_t aspath_leftmost(struct aspath *aspath)
{
	struct assegment *seg = aspath->segments;
	as_t leftmost = 0;

	if (seg && seg->length && seg->type == AS_SEQUENCE)
		leftmost = seg->as[0];

	return leftmost;
}

/* Return 1 if there are any 4-byte ASes in the path */
bool aspath_has_as4(struct aspath *aspath)
{
	struct assegment *seg = aspath->segments;
	unsigned int i;

	while (seg) {
		for (i = 0; i < seg->length; i++)
			if (seg->as[i] > BGP_AS_MAX)
				return true;
		seg = seg->next;
	}
	return false;
}

/* Convert aspath structure to string expression. */
/* The text of the path as it is now, to be kept in as->text. NULL for a segment of no known type. */
static char *aspath_text_make(const struct aspath *as)
{
	struct assegment *seg;
	int str_size;
	int len = 0;
	char *str_buf;

	/* Empty aspath. */
	if (!as->segments)
		return XSTRDUP(MTYPE_AS_STR, "");

	seg = as->segments;

/* ASN takes 5 to 10 chars plus separator, see below.
 * If there is one differing segment type, we need an additional
 * 2 chars for segment delimiters, and the final '\0'.
 * Hopefully this is large enough to avoid hitting the realloc
 * code below for most common sequences.
 *
 * This was changed to 10 after the well-known BGP assertion, which
 * had hit some parts of the Internet in May of 2009.
 * plain format : '4294967295 ' : 10 + 1
 * astod format : '65535.65535 ': 11 + 1
 */
#define ASN_STR_LEN (11 + 1)
	str_size = MAX(assegment_count_asns(seg, 0) * ASN_STR_LEN + 2 + 1,
		       ASPATH_STR_DEFAULT_LEN);
	str_buf = XMALLOC(MTYPE_AS_STR, str_size);

	while (seg) {
		int i;
		char separator;

		/* Check AS type validity. Set separator for segment */
		switch (seg->type) {
		case AS_SET:
		case AS_CONFED_SET:
			separator = ',';
			break;
		case AS_SEQUENCE:
		case AS_CONFED_SEQUENCE:
			separator = ' ';
			break;
		default:
			XFREE(MTYPE_AS_STR, str_buf);
			return NULL;
		}

/* We might need to increase str_buf, particularly if path has
 * differing segments types, our initial guesstimate above will
 * have been wrong. Need 11 chars for ASN, a separator each and
 * potentially two segment delimiters, plus a space between each
 * segment and trailing zero.
 *
 * This definitely didn't work with the value of 5 bytes and
 * 32-bit ASNs.
 */
#define SEGMENT_STR_LEN(X) (((X)->length * ASN_STR_LEN) + 2 + 1 + 1)
		if ((len + SEGMENT_STR_LEN(seg)) > str_size) {
			str_size = len + SEGMENT_STR_LEN(seg);
			str_buf = XREALLOC(MTYPE_AS_STR, str_buf, str_size);
		}
#undef ASN_STR_LEN
#undef SEGMENT_STR_LEN

		if (seg->type != AS_SEQUENCE)
			len += snprintf(
				str_buf + len, str_size - len, "%c",
				aspath_delimiter_char(seg->type, AS_SEG_START));

		/* write out the ASNs, with their separators, bar the last one*/
		for (i = 0; i < seg->length; i++) {
			len += snprintfrr(str_buf + len, str_size - len,
					  ASN_FORMAT(as->asnotation),
					  &seg->as[i]);

			if (i < (seg->length - 1))
				len += snprintf(str_buf + len, str_size - len,
						"%c", separator);
		}

		if (seg->type != AS_SEQUENCE)
			len += snprintf(
				str_buf + len, str_size - len, "%c",
				aspath_delimiter_char(seg->type, AS_SEG_END));
		if (seg->next)
			len += snprintf(str_buf + len, str_size - len, " ");

		seg = seg->next;
	}

	assert(len < str_size);

	str_buf[len] = '\0';
	return str_buf;
}

void aspath_text_drop(struct aspath *as)
{
	XFREE(MTYPE_AS_STR, as->text);

	if (as->json) {
		json_object_free(as->json);
		as->json = NULL;
	}
}

/* Build the JSON representation. */
void aspath_json_update(struct aspath *as)
{
	struct assegment *seg;
	json_object *jaspath_segments;
	json_object *jseg;
	json_object *jseg_list;
	int i;

	if (as->json)
		json_object_free(as->json);

	as->json = json_object_new_object();
	jaspath_segments = json_object_new_array();

	for (seg = as->segments; seg; seg = seg->next) {
		jseg_list = json_object_new_array();
		for (i = 0; i < seg->length; i++)
			asn_asn2json_array(jseg_list, seg->as[i], as->asnotation);

		jseg = json_object_new_object();
		json_object_string_add(jseg, "type", aspath_segment_type_str[seg->type]);
		json_object_object_add(jseg, "list", jseg_list);
		json_object_array_add(jaspath_segments, jseg);
	}

	json_object_string_add(as->json, "string", as->segments ? aspath_print(as) : "Local");
	json_object_object_add(as->json, "segments", jaspath_segments);
	json_object_int_add(as->json, "length", aspath_count_hops(as));
}

/* Intern allocated AS path. */
struct aspath *aspath_intern(struct aspath *aspath)
{
	struct aspath *find;

	/* Assert this AS path structure is not interned. */
	assert(aspath->refcnt == 0);

	/* Check AS path hash. */
	find = hash_get(ashash, aspath, hash_alloc_intern);
	if (find != aspath)
		aspath_free(aspath);

	find->refcnt++;

	return find;
}

/* Duplicate aspath structure.  Created same aspath structure but
   reference count and AS path string is cleared. */
struct aspath *aspath_dup(struct aspath *aspath)
{
	struct aspath *new;

	new = XCALLOC(MTYPE_AS_PATH, sizeof(struct aspath));
	new->json = NULL;

	if (aspath->segments)
		new->segments = assegment_dup_all(aspath->segments);

	new->asnotation = aspath->asnotation;
	new->count = aspath->count;
	return new;
}

static void *aspath_hash_alloc(void *arg)
{
	const struct aspath *aspath = arg;
	struct aspath *new;

	/* New aspath structure is needed. */
	new = XMALLOC(MTYPE_AS_PATH, sizeof(struct aspath));

	/* Reuse the segments */
	new->refcnt = 0;
	new->segments = aspath->segments;
	new->text = NULL;
	new->json = NULL;
	new->asnotation = aspath->asnotation;
	new->count = aspath->count;

	return new;
}

/* parse as-segment byte stream in struct assegment */
static int assegments_parse(struct stream *s, size_t length,
			    struct assegment **result, int use32bit)
{
	struct assegment_header segh;
	struct assegment *seg, *prev = NULL, *head = NULL;
	size_t bytes = 0;

	/* empty aspath (ie iBGP or somesuch) */
	if (length == 0)
		return 0;

	if (BGP_DEBUG(as4, AS4_SEGMENT))
		zlog_debug(
			"[AS4SEG] Parse aspath segment: got total byte length %lu",
			(unsigned long)length);
	/* basic checks */
	if ((STREAM_READABLE(s) < length)
	    || (STREAM_READABLE(s) < AS_HEADER_SIZE)
	    || (length % AS16_VALUE_SIZE))
		return -1;

	while (bytes < length) {
		int i;
		size_t seg_size;

		if ((length - bytes) <= AS_HEADER_SIZE) {
			if (head)
				assegment_free_all(head);
			return -1;
		}

		/* softly softly, get the header first on its own */
		segh.type = stream_getc(s);
		segh.length = stream_getc(s);

		seg_size = ASSEGMENT_SIZE(segh.length, use32bit);

		if (BGP_DEBUG(as4, AS4_SEGMENT))
			zlog_debug(
				"[AS4SEG] Parse aspath segment: got type %d, length %d",
				segh.type, segh.length);

		/* check it.. */
		if (((bytes + seg_size) > length)
		    /* 1771bis 4.3b: seg length contains one or more */
		    || (segh.length == 0)
		    /* Paranoia in case someone changes type of segment length.
		     * Shift both values by 0x10 to make the comparison operate
		     * on more, than 8 bits (otherwise it's a warning, bug
		     * #564).
		     */
		    || ((sizeof(segh.length) > 1)
			&& (0x10 + segh.length > 0x10 + AS_SEGMENT_MAX))) {
			if (head)
				assegment_free_all(head);
			return -1;
		}

		switch (segh.type) {
		case AS_SEQUENCE:
		case AS_SET:
		case AS_CONFED_SEQUENCE:
		case AS_CONFED_SET:
			break;
		default:
			if (head)
				assegment_free_all(head);
			return -1;
		}

		/* now its safe to trust lengths */
		seg = assegment_new(segh.type, segh.length);

		if (head)
			prev->next = seg;
		else /* it's the first segment */
			head = seg;

		for (i = 0; i < segh.length; i++)
			seg->as[i] =
				(use32bit) ? stream_getl(s) : stream_getw(s);

		bytes += seg_size;

		if (BGP_DEBUG(as4, AS4_SEGMENT))
			zlog_debug(
				"[AS4SEG] Parse aspath segment: Bytes now: %lu",
				(unsigned long)bytes);

		prev = seg;
	}

	*result = assegment_normalise(head);
	return 0;
}

/* AS path parse function.  pnt is a pointer to byte stream and length
   is length of byte stream.  If there is same AS path in the the AS
   path hash then return it else make new AS path structure.

   On error NULL is returned.
 */
struct aspath *aspath_parse(struct stream *s, size_t length, int use32bit,
			    enum asnotation_mode asnotation)
{
	struct aspath as;
	struct aspath *find;

	/* If length is odd it's malformed AS path. */
	/* Nit-picking: if (use32bit == 0) it is malformed if odd,
	 * otherwise its malformed when length is larger than 2 and (length-2)
	 * is not dividable by 4.
	 * But... this time we're lazy
	 */
	if (length % AS16_VALUE_SIZE)
		return NULL;

	memset(&as, 0, sizeof(as));
	as.asnotation = asnotation;
	if (assegments_parse(s, length, &as.segments, use32bit) < 0)
		return NULL;

	as.count = aspath_count_hops_internal(&as);

	/* If already same aspath exist then return it. */
	find = hash_get(ashash, &as, aspath_hash_alloc);

	/* if the aspath was already hashed free temporary memory. */
	if (find->refcnt)
		assegment_free_all(as.segments);

	find->refcnt++;

	return find;
}

static void assegment_data_put(struct stream *s, as_t *as, int num,
			       int use32bit)
{
	int i;

	assert(num <= AS_SEGMENT_MAX);

	for (i = 0; i < num; i++)
		if (use32bit)
			stream_putl(s, as[i]);
		else {
			if (as[i] <= BGP_AS_MAX)
				stream_putw(s, as[i]);
			else
				stream_putw(s, BGP_AS_TRANS);
		}
}

static size_t assegment_header_put(struct stream *s, uint8_t type, int length)
{
	size_t lenp;
	assert(length <= AS_SEGMENT_MAX);
	stream_putc(s, type);
	lenp = stream_get_endp(s);
	stream_putc(s, length);
	return lenp;
}

/* write aspath data to stream */
size_t aspath_put(struct stream *s, struct aspath *as, int use32bit)
{
	struct assegment *seg = as->segments;
	size_t bytes = 0;

	if (!seg)
		return 0;

	/*
	 * Hey, what do we do when we have > STREAM_WRITABLE(s) here?
	 * At the moment, we would write out a partial aspath, and our
	 * peer
	 * will complain and drop the session :-/
	 *
	 * The general assumption here is that many things tested will
	 * never happen.  And, in real live, up to now, they have not.
	 */
	while (seg && (ASSEGMENT_LEN(seg, use32bit) <= STREAM_WRITEABLE(s))) {
		struct assegment *next = seg->next;
		int written = 0;
		int asns_packed = 0;
		size_t lenp;

		/* A segment must contain at least one ASN on the wire
		 * (RFC 4271 4.3); an empty one would be rejected by the
		 * peer as a malformed AS_PATH, so never write it out.
		 */
		if (seg->length == 0) {
			seg = next;
			continue;
		}

		/* Overlength segments have to be split up */
		while ((seg->length - written) > AS_SEGMENT_MAX) {
			assegment_header_put(s, seg->type, AS_SEGMENT_MAX);
			assegment_data_put(s, (seg->as + written),
					   AS_SEGMENT_MAX, use32bit);
			written += AS_SEGMENT_MAX;
			bytes += ASSEGMENT_SIZE(AS_SEGMENT_MAX, use32bit);
		}

		/* write the final segment, probably is also the first
		 */
		lenp = assegment_header_put(s, seg->type,
					    seg->length - written);
		assegment_data_put(s, (seg->as + written),
				   seg->length - written, use32bit);

		/* Sequence-type segments can be 'packed' together
		 * Case of a segment which was overlength and split up
		 * will be missed here, but that doesn't matter.
		 */
		while (next && ASSEGMENTS_PACKABLE(seg, next) &&
		       (seg->length - written + asns_packed + next->length) <= AS_SEGMENT_MAX &&
		       ASSEGMENT_DATA_SIZE(next->length, use32bit) <= STREAM_WRITEABLE(s)) {
			/* NB: We should never normally get here given
			 * we
			 * normalise aspath data when parse them.
			 * However, better
			 * safe than sorry. We potentially could call
			 * assegment_normalise here instead, but it's
			 * cheaper and
			 * easier to do it on the fly here rather than
			 * go through
			 * the segment list twice every time we write
			 * out
			 * aspath's.
			 */

			/* Next segment's data can fit in this one */
			assegment_data_put(s, next->as, next->length, use32bit);

			/* update the length of the segment header to cover
			 * every ASN packed into it so far
			 */
			asns_packed += next->length;
			stream_putc_at(s, lenp, seg->length - written + asns_packed);

			next = next->next;
		}

		bytes += ASSEGMENT_SIZE(seg->length - written + asns_packed,
					use32bit);
		seg = next;
	}
	return bytes;
}

/* This is for SNMP BGP4PATHATTRASPATHSEGMENT
 * We have no way to manage the storage, so we use a static stream
 * wrapper around aspath_put.
 */
uint8_t *aspath_snmp_pathseg(struct aspath *as, size_t *varlen)
{
#define SNMP_PATHSEG_MAX 1024

	if (!snmp_stream)
		snmp_stream = stream_new(SNMP_PATHSEG_MAX);
	else
		stream_reset(snmp_stream);

	if (!as) {
		*varlen = 0;
		return NULL;
	}
	aspath_put(snmp_stream, as, 0); /* use 16 bit for now here */

	*varlen = stream_get_endp(snmp_stream);
	return stream_pnt(snmp_stream);
}

/* A place in a path: at an AS of a sequence, or in front of a set, which counts as one */
struct aspath_place {
	const struct assegment *seg;
	int at;
};

static bool segment_is_set(const struct assegment *seg)
{
	return seg->type == AS_SET || seg->type == AS_CONFED_SET;
}

static bool segment_is_confed(const struct assegment *seg)
{
	return seg->type == AS_CONFED_SEQUENCE || seg->type == AS_CONFED_SET;
}

/* Skip the ends of segments, false at the end of the path */
static bool aspath_place_more(struct aspath_place *place)
{
	while (place->seg && place->at >= place->seg->length) {
		place->seg = place->seg->next;
		place->at = 0;
	}
	return place->seg;
}

static bool aspath_place_same(const struct aspath_place *p1, const struct aspath_place *p2)
{
	if (p1->seg->type != p2->seg->type)
		return false;
	if (segment_is_set(p1->seg))
		return p1->seg->length == p2->seg->length &&
		       !memcmp(p1->seg->as, p2->seg->as, ASSEGMENT_DATA_SIZE(p1->seg->length, 1));
	return p1->seg->as[p1->at] == p2->seg->as[p2->at];
}

static void aspath_place_step(struct aspath_place *place)
{
	place->at += segment_is_set(place->seg) ? place->seg->length : 1;
}

/* Two paths of the same segments */
static bool assegments_same(const struct assegment *seg1, const struct assegment *seg2)
{
	for (; seg1 && seg2; seg1 = seg1->next, seg2 = seg2->next)
		if (seg1->type != seg2->type || seg1->length != seg2->length ||
		    (seg1->length &&
		     memcmp(seg1->as, seg2->as, ASSEGMENT_DATA_SIZE(seg1->length, 1))))
			return false;
	return !seg1 && !seg2;
}

static bool assegments_have(const struct assegment *seg, bool confed, as_t asno)
{
	for (; seg; seg = seg->next)
		for (int i = 0; segment_is_confed(seg) == confed && i < seg->length; i++)
			if (seg->as[i] == asno)
				return true;
	return false;
}

/* Put a new segment behind last, which is NULL for a path without one. Gives the new last one. */
static struct assegment *aspath_segment_link(struct aspath *aspath, struct assegment *last,
					     uint8_t type)
{
	struct assegment *seg = assegment_new(type, 0);

	if (last)
		last->next = seg;
	else
		aspath->segments = seg;
	return seg;
}

/*
 * Put ASes behind last: into it while it has their type and room, then into new
 * segments that the wire can hold. Gives the new last one.
 */
static struct assegment *aspath_segments_add(struct aspath *aspath, struct assegment *last,
					     uint8_t type, as_t *asns, int num)
{
	bool fill = last && last->type == type;

	while (num) {
		int part;

		if (!fill || last->length >= AS_SEGMENT_MAX) {
			last = aspath_segment_link(aspath, last, type);
			fill = true;
		}
		part = MIN(num, AS_SEGMENT_MAX - last->length);
		assegment_append_asns(last, asns, part);
		asns += part;
		num -= part;
	}
	return last;
}

/*
 * The set of the ASes from the two places on, those of the confederation or the others.
 * Without the ones that the path has already.
 */
static struct assegment *aspath_rest_add(struct aspath *aspath, struct assegment *last,
					 const struct aspath_place rest[2], bool confed)
{
	const struct assegment *seg;
	as_t *asns;
	int num = 0, kept = 0;

	for (int p = 0; p < 2; p++)
		num += assegment_count_asns(rest[p].seg, rest[p].at);
	if (!num)
		return last;

	asns = assegment_data_new(num);
	num = 0;
	for (int p = 0; p < 2; p++)
		for (seg = rest[p].seg; seg; seg = seg->next)
			for (int i = seg == rest[p].seg ? rest[p].at : 0;
			     segment_is_confed(seg) == confed && i < seg->length; i++)
				asns[num++] = seg->as[i];

	qsort(asns, num, sizeof(as_t), int_cmp);
	for (int i = 0; i < num; i++)
		if ((!kept || asns[kept - 1] != asns[i]) &&
		    !assegments_have(aspath->segments, confed, asns[i]))
			asns[kept++] = asns[i];

	last = aspath_segments_add(aspath, last, confed ? AS_CONFED_SET : AS_SET, asns, kept);
	assegment_data_free(asns);
	return last;
}

/*
 * The path of an aggregate of as1 and as2 (RFC 4271 9.2.2.2): the common leading
 * part, up to its last sequence, then one AS_CONFED_SET and one AS_SET of all other
 * ASes. An AS is in no set when the common part has it, and a member AS of the
 * confederation is not the AS outside of it that has its number: the segments of the
 * confederation go at its border. They are in front there, as in each path that a
 * member AS sends.
 *
 * The path of more than two is made two by two, in any order: with a third path the
 * common part gets shorter or stays, and what leaves it goes into the sets, which
 * have all other ASes of both already. For that the common part never ends with a
 * set, and equal paths alone stay as they are.
 */
struct aspath *aspath_aggregate(struct aspath *as1, struct aspath *as2)
{
	struct aspath_place p1 = { .seg = as1->segments }, p2 = { .seg = as2->segments };
	struct aspath_place rest[2] = { p1, p2 };
	const struct assegment *seg;
	struct assegment *last = NULL;
	struct aspath *aspath;

	if (assegments_same(as1->segments, as2->segments))
		return aspath_dup(as1);

	while (aspath_place_more(&p1) && aspath_place_more(&p2) && aspath_place_same(&p1, &p2)) {
		bool sequence = !segment_is_set(p1.seg);

		aspath_place_step(&p1);
		aspath_place_step(&p2);
		if (sequence) {
			rest[0] = p1;
			rest[1] = p2;
		}
	}

	aspath = aspath_new(as1->asnotation);
	for (seg = rest[0].at ? as1->segments : NULL; seg; seg = seg->next) {
		bool end = seg == rest[0].seg;

		if (!segment_is_set(seg)) {
			last = aspath_segments_add(aspath, last, seg->type, seg->as,
						   end ? rest[0].at : seg->length);
		} else if (seg->length) {
			/* a set of the common part is not one with the set in front of it */
			last = aspath_segment_link(aspath, last, seg->type);
			assegment_append_asns(last, seg->as, seg->length);
		}
		if (end)
			break;
	}

	last = aspath_rest_add(aspath, last, rest, true);
	aspath_rest_add(aspath, last, rest, false);
	aspath->count = aspath_count_hops_internal(aspath);

	return aspath;
}

/* When a BGP router receives an UPDATE with an MP_REACH_NLRI
   attribute, check the leftmost AS number in the AS_PATH attribute is
   or not the peer's AS number. */
bool aspath_firstas_check(struct aspath *aspath, as_t asno)
{
	if ((aspath == NULL) || (aspath->segments == NULL))
		return false;

	if (aspath->segments && (aspath->segments->type == AS_SEQUENCE)
	    && (aspath->segments->as[0] == asno))
		return true;

	return false;
}

unsigned int aspath_get_first_as(struct aspath *aspath)
{
	if (aspath == NULL || aspath->segments == NULL)
		return 0;

	return aspath->segments->as[0];
}

unsigned int aspath_get_last_as(struct aspath *aspath)
{
	int i;
	unsigned int last_as = 0;
	const struct assegment *seg;

	if (aspath == NULL || aspath->segments == NULL)
		return last_as;

	seg = aspath->segments;

	while (seg) {
		if (seg->type == AS_SEQUENCE || seg->type == AS_CONFED_SEQUENCE)
			for (i = 0; i < seg->length; i++)
				last_as = seg->as[i];
		seg = seg->next;
	}

	return last_as;
}

/* AS path loop check.  If aspath contains asno then return >= 1. */
int aspath_loop_check(struct aspath *aspath, as_t asno)
{
	struct assegment *seg;
	int count = 0;

	if ((aspath == NULL) || (aspath->segments == NULL))
		return 0;

	seg = aspath->segments;

	while (seg) {
		int i;

		for (i = 0; i < seg->length; i++)
			if (seg->as[i] == asno)
				count++;

		seg = seg->next;
	}
	return count;
}

/* AS path loop check.  If aspath contains asno
 * that is a confed id then return >= 1.
 */
int aspath_loop_check_confed(struct aspath *aspath, as_t asno)
{
	struct assegment *seg;
	int count = 0;

	if (aspath == NULL || aspath->segments == NULL)
		return 0;

	seg = aspath->segments;

	while (seg) {
		unsigned int i;

		for (i = 0; i < seg->length; i++)
			if (seg->type != AS_CONFED_SEQUENCE &&
			    seg->type != AS_CONFED_SET && seg->as[i] == asno)
				count++;

		seg = seg->next;
	}
	return count;
}


/* When all of AS path is private AS return 1.  */
bool aspath_private_as_check(struct aspath *aspath)
{
	struct assegment *seg;

	if (!(aspath && aspath->segments))
		return false;

	seg = aspath->segments;

	while (seg) {
		int i;

		for (i = 0; i < seg->length; i++) {
			if (!BGP_AS_IS_PRIVATE(seg->as[i]))
				return false;
		}
		seg = seg->next;
	}
	return true;
}

/* Replace all ASN instances of the regex rule with our own ASN  */
struct aspath *aspath_replace_regex_asn(struct aspath *aspath,
					struct as_list *acl_list, as_t our_asn)
{
	struct aspath *new;
	struct assegment *cur_seg;
	struct as_list *cur_as_list;
	struct as_filter *cur_as_filter;
	char str_buf[ASPATH_STR_DEFAULT_LEN];
	uint32_t i;

	new = aspath_dup(aspath);
	cur_seg = new->segments;

	while (cur_seg) {
		cur_as_list = acl_list;
		if (cur_as_list) {
			cur_as_filter = cur_as_list->head;
			while (cur_as_filter) {
				for (i = 0; i < cur_seg->length; i++) {
					snprintfrr(str_buf,
						   ASPATH_STR_DEFAULT_LEN,
						   ASN_FORMAT(new->asnotation),
						   &cur_seg->as[i]);
					if (!regexec(&cur_as_filter->reg->real, str_buf, 0, NULL, 0))
						cur_seg->as[i] = our_asn;
				}
				cur_as_filter = cur_as_filter->next;
			}
		}
		cur_seg = cur_seg->next;
	}

	aspath_text_drop(new);
	new->count = aspath_count_hops_internal(new);
	return new;
}


/* Replace all instances of the target ASN with our own ASN */
struct aspath *aspath_replace_specific_asn(struct aspath *aspath,
					   as_t target_asn, as_t our_asn)
{
	struct aspath *new;
	struct assegment *seg;

	new = aspath_dup(aspath);
	seg = new->segments;

	while (seg) {
		int i;

		for (i = 0; i < seg->length; i++) {
			if (seg->as[i] == target_asn)
				seg->as[i] = our_asn;
		}
		seg = seg->next;
	}

	aspath_text_drop(new);
	new->count = aspath_count_hops_internal(new);

	return new;
}

struct aspath *aspath_replace_numbers(struct aspath *aspath, const struct policy_number_set *set,
				      as_t asn)
{
	struct aspath *new = aspath_dup(aspath);
	struct assegment *seg;
	unsigned int i;

	for (seg = new->segments; seg; seg = seg->next)
		for (i = 0; i < seg->length; i++)
			if (policy_number_set_has(set, seg->as[i]))
				seg->as[i] = asn;
	aspath_text_drop(new);
	new->count = aspath_count_hops_internal(new);
	return new;
}

/* Replace all ASNs with our own ASN */
struct aspath *aspath_replace_all_asn(struct aspath *aspath, as_t our_asn)
{
	struct aspath *new;
	struct assegment *seg;

	new = aspath_dup(aspath);
	seg = new->segments;

	while (seg) {
		int i;

		for (i = 0; i < seg->length; i++)
			seg->as[i] = our_asn;

		seg = seg->next;
	}

	aspath_text_drop(new);
	new->count = aspath_count_hops_internal(new);

	return new;
}

/* Replace all private ASNs with our own ASN */
struct aspath *aspath_replace_private_asns(struct aspath *aspath, as_t asn,
					   as_t peer_asn)
{
	struct aspath *new;
	struct assegment *seg;

	new = aspath_dup(aspath);
	seg = new->segments;

	while (seg) {
		int i;

		for (i = 0; i < seg->length; i++) {
			/* Don't replace if public ASN or peer's ASN */
			if (BGP_AS_IS_PRIVATE(seg->as[i])
			    && (seg->as[i] != peer_asn))
				seg->as[i] = asn;
		}
		seg = seg->next;
	}

	aspath_text_drop(new);
	new->count = aspath_count_hops_internal(new);

	return new;
}

/* Remove all private ASNs */
struct aspath *aspath_remove_private_asns(struct aspath *aspath, as_t peer_asn)
{
	struct aspath *new;
	struct assegment *seg;
	struct assegment *new_seg;
	struct assegment *last_new_seg;
	int i;
	int j;
	int public = 0;
	int peer = 0;

	new = XCALLOC(MTYPE_AS_PATH, sizeof(struct aspath));

	new->json = NULL;
	new_seg = NULL;
	last_new_seg = NULL;
	seg = aspath->segments;
	while (seg) {
		public = 0;
		peer = 0;
		for (i = 0; i < seg->length; i++) {
			// ASN is public
			if (!BGP_AS_IS_PRIVATE(seg->as[i]))
				public++;
			/* ASN matches peer's.
			 * Don't double-count if peer_asn is public.
			 */
			else if (seg->as[i] == peer_asn)
				peer++;
		}

		/* Nothing of this segment is retained: leave it out rather
		 * than appending a zero-length segment, which aspath_put()
		 * would write to the wire and the peer would reject as a
		 * malformed AS_PATH.
		 */
		if (!(public + peer)) {
			seg = seg->next;
			continue;
		}

		// The entire segment is public so copy it
		if (public == seg->length)
			new_seg = assegment_dup(seg);

		// The segment is a mix of public and private ASNs. Copy as many
		// spots as
		// there are public ASNs then come back and fill in only the
		// public ASNs.
		else {
			/* length needs to account for all retained ASNs
			 * (public or peer_asn), not just public
			 */
			new_seg = assegment_new(seg->type, (public + peer));
			j = 0;
			for (i = 0; i < seg->length; i++) {
				// keep ASN if public or matches peer's ASN
				if (!BGP_AS_IS_PRIVATE(seg->as[i])
				    || (seg->as[i] == peer_asn)) {
					new_seg->as[j] = seg->as[i];
					j++;
				}
			}
		}

		// This is the first segment so set the aspath segments pointer
		// to this one
		if (!last_new_seg)
			new->segments = new_seg;
		else
			last_new_seg->next = new_seg;

		last_new_seg = new_seg;
		seg = seg->next;
	}
	if (!aspath->refcnt)
		aspath_free(aspath);
	/* Dropping segments can leave AS_SEQUENCEs adjacent; merge them */
	new->segments = assegment_normalise(new->segments);
	aspath_text_drop(new);
	new->count = aspath_count_hops_internal(new);
	return new;
}

/* AS path confed check.  If aspath contains confed set or sequence then return
 * 1. */
bool aspath_confed_check(struct aspath *aspath)
{
	struct assegment *seg;

	if (!(aspath && aspath->segments))
		return false;

	seg = aspath->segments;

	while (seg) {
		if (seg->type == AS_CONFED_SET
		    || seg->type == AS_CONFED_SEQUENCE)
			return true;
		seg = seg->next;
	}
	return false;
}

/* Leftmost AS path segment confed check.  If leftmost AS segment is of type
  AS_CONFED_SEQUENCE or AS_CONFED_SET then return 1.  */
bool aspath_left_confed_check(struct aspath *aspath)
{

	if (!(aspath && aspath->segments))
		return false;

	if ((aspath->segments->type == AS_CONFED_SEQUENCE)
	    || (aspath->segments->type == AS_CONFED_SET))
		return true;

	return false;
}

/* Merge as1 to as2.  as2 should be uninterned aspath. */
static struct aspath *aspath_merge(struct aspath *as1, struct aspath *as2)
{
	struct assegment *last, *new;

	if (!as1 || !as2)
		return NULL;

	last = new = assegment_dup_all(as1->segments);

	/* find the last valid segment */
	while (last && last->next)
		last = last->next;

	if (last)
		last->next = as2->segments;
	as2->segments = new;
	aspath_text_drop(as2);
	as2->count = aspath_count_hops_internal(as2);
	return as2;
}

/* Prepend as1 to as2.  as2 should be uninterned aspath. */
struct aspath *aspath_prepend(struct aspath *as1, struct aspath *as2)
{
	struct assegment *as1segtail;
	struct assegment *as2segtail;
	struct assegment *as2seghead;

	if (!as1 || !as2)
		return NULL;

	/* If as2 is empty, only need to dupe as1's chain onto as2 */
	if (as2->segments == NULL) {
		as2->segments = assegment_dup_all(as1->segments);
		aspath_text_drop(as2);
		as2->count = aspath_count_hops_internal(as2);
		return as2;
	}

	/* If as1 is empty AS, no prepending to do. */
	if (as1->segments == NULL)
		return as2;

	/* find the tail as1's segment chain. */
	as1segtail = as1->segments;
	while (as1segtail && as1segtail->next)
		as1segtail = as1segtail->next;

	/* Delete any AS_CONFED_SEQUENCE segment from as2. */
	if (as1segtail->type == AS_SEQUENCE
	    && as2->segments->type == AS_CONFED_SEQUENCE)
		as2 = aspath_delete_confed_seq(as2);

	if (!as2->segments) {
		as2->segments = assegment_dup_all(as1->segments);
		aspath_text_drop(as2);
		as2->count = aspath_count_hops_internal(as2);
		return as2;
	}

	/* Compare last segment type of as1 and first segment type of as2. */
	if (as1segtail->type != as2->segments->type)
		return aspath_merge(as1, as2);

	if (as1segtail->type == AS_SEQUENCE) {
		/* We have two chains of segments, as1->segments and seg2,
		 * and we have to attach them together, merging the attaching
		 * segments together into one.
		 *
		 * 1. dupe as1->segments onto head of as2
		 * 2. merge seg2's asns onto last segment of this new chain
		 * 3. attach chain after seg2
		 */

		/* save as2 head */
		as2seghead = as2->segments;

		/* dupe as1 onto as2's head */
		as2segtail = as2->segments = assegment_dup_all(as1->segments);

		/* refind the tail of as2 */
		while (as2segtail && as2segtail->next)
			as2segtail = as2segtail->next;

		/* merge the old head, seg2, into tail, seg1 */
		assegment_append_asns(as2segtail, as2seghead->as,
				      as2seghead->length);

		/*
		 * bypass the merged seg2, and attach any chain after it
		 * to chain descending from as2's head
		 */
		if (as2segtail)
			as2segtail->next = as2seghead->next;

		/* as2->segments is now referenceless and useless */
		assegment_free(as2seghead);

		/* we've now prepended as1's segment chain to as2, merging
		 * the in between AS_SEQUENCE of seg2 in the process
		 */
		aspath_text_drop(as2);
		as2->count = aspath_count_hops_internal(as2);
		return as2;
	} else {
		/* AS_SET merge code is needed at here. */
		return aspath_merge(as1, as2);
	}
	/* XXX: Ermmm, what if as1 has multiple segments?? */

	/* Not reached */
}

/* Iterate over AS_PATH segments and wipe all occurrences of the
 * listed AS numbers. Hence some segments may lose some or even
 * all data on the way, the operation is implemented as a smarter
 * version of aspath_dup(), which allocates memory to hold the new
 * data, not the original. The new AS path is returned.
 */
struct aspath *aspath_filter_exclude(struct aspath *source,
				     struct aspath *exclude_list)
{
	struct assegment *srcseg, *exclseg, *lastseg;
	struct aspath *newpath;

	newpath = aspath_new(source->asnotation);
	lastseg = NULL;

	for (srcseg = source->segments; srcseg; srcseg = srcseg->next) {
		unsigned i, y, newlen = 0, done = 0, skip_as;
		struct assegment *newseg;

		/* Find out, how much ASns are we going to pick from this
		 * segment.
		 * We can't perform filtering right inline, because the size of
		 * the new segment isn't known at the moment yet.
		 */
		for (i = 0; i < srcseg->length; i++) {
			skip_as = 0;
			for (exclseg = exclude_list->segments;
			     exclseg && !skip_as; exclseg = exclseg->next)
				for (y = 0; y < exclseg->length; y++)
					if (srcseg->as[i] == exclseg->as[y]) {
						skip_as = 1;
						// There's no sense in testing
						// the rest of exclusion list,
						// bail out.
						break;
					}
			if (!skip_as)
				newlen++;
		}
		/* newlen is now the number of ASns to copy */
		if (!newlen)
			continue;

		/* Actual copying. Allocate memory and iterate once more,
		 * performing filtering. */
		newseg = assegment_new(srcseg->type, newlen);
		for (i = 0; i < srcseg->length; i++) {
			skip_as = 0;
			for (exclseg = exclude_list->segments;
			     exclseg && !skip_as; exclseg = exclseg->next)
				for (y = 0; y < exclseg->length; y++)
					if (srcseg->as[i] == exclseg->as[y]) {
						skip_as = 1;
						break;
					}
			if (skip_as)
				continue;
			newseg->as[done++] = srcseg->as[i];
		}
		/* At his point newlen must be equal to done, and both must be
		 * positive. Append
		 * the filtered segment to the gross result. */
		if (!lastseg)
			newpath->segments = newseg;
		else
			lastseg->next = newseg;
		lastseg = newseg;
	}
	aspath_text_drop(newpath);
	newpath->count = aspath_count_hops_internal(newpath);
	/* We are happy returning even an empty AS_PATH, because the
	 * administrator
	 * might expect this very behaviour. There's a mean to avoid this, if
	 * necessary,
	 * by having a match rule against certain AS_PATH regexps in the
	 * route-map index.
	 */
	aspath_free(source);
	return newpath;
}

struct aspath *aspath_filter_exclude_all(struct aspath *source)
{
	struct aspath *newpath;

	newpath = aspath_new(source->asnotation);

	aspath_text_drop(newpath);
	newpath->count = aspath_count_hops_internal(newpath);
	/* We are happy returning even an empty AS_PATH, because the
	 * administrator
	 * might expect this very behaviour. There's a mean to avoid this, if
	 * necessary,
	 * by having a match rule against certain AS_PATH regexps in the
	 * route-map index.
	 */
	aspath_free(source);
	return newpath;
}

struct aspath *aspath_filter_exclude_numbers(struct aspath *source,
					     const struct policy_number_set *set)
{
	struct assegment **link = &source->segments, *seg;
	unsigned int i, kept;

	while ((seg = *link)) {
		kept = 0;
		for (i = 0; i < seg->length; i++)
			if (!policy_number_set_has(set, seg->as[i]))
				seg->as[kept++] = seg->as[i];
		seg->length = kept;
		if (kept) {
			link = &seg->next;
			continue;
		}
		*link = seg->next;
		assegment_free(seg);
	}
	aspath_text_drop(source);
	source->count = aspath_count_hops_internal(source);
	return source;
}

struct aspath *aspath_filter_exclude_acl(struct aspath *source,
					 struct as_list *acl_list)
{
	struct assegment *cur_seg, *new_seg, *prev_seg, *next_seg;
	struct as_list *cur_as_list;
	struct as_filter *cur_as_filter;
	char str_buf[ASPATH_STR_DEFAULT_LEN];
	uint32_t nb_as_del;
	uint32_t i, j;

	cur_seg = source->segments;
	prev_seg = NULL;
	/* segments from source aspath */
	while (cur_seg) {
		next_seg = cur_seg->next;
		cur_as_list = acl_list;
		nb_as_del = 0;
		/*
		 * the filters of acl_list only: its next is the list of the
		 * next name, which the route-map does not name
		 */
		if (cur_as_list) {
			cur_as_filter = cur_as_list->head;
			while (cur_as_filter) {
				for (i = 0; i < cur_seg->length; i++) {
					if (cur_seg->as[i] == 0)
						continue;

					snprintfrr(str_buf,
						   ASPATH_STR_DEFAULT_LEN,
						   ASN_FORMAT(source->asnotation),
						   &cur_seg->as[i]);
					if (!regexec(&cur_as_filter->reg->real, str_buf, 0, NULL,
						     0)) {
						cur_seg->as[i] = 0;
						nb_as_del++;
					}
				}

				cur_as_filter = cur_as_filter->next;
			}
		}
		/* full segment is excluded remove it */
		if (nb_as_del == cur_seg->length) {
			if (cur_seg == source->segments)
				/* first segment */
				source->segments = cur_seg->next;
			else if (prev_seg)
				prev_seg->next = cur_seg->next;
			assegment_free(cur_seg);
		}
		/* change in segment size -> new allocation and replace segment*/
		else if (nb_as_del) {
			new_seg = assegment_new(cur_seg->type,
						cur_seg->length - nb_as_del);
			j = 0;
			for (i = 0; i < cur_seg->length; i++) {
				if (cur_seg->as[i] == 0)
					continue;
				new_seg->as[j] = cur_seg->as[i];
				j++;
			}
			new_seg->next = next_seg;
			if (cur_seg == source->segments)
				/* first segment */
				source->segments = new_seg;
			else if (prev_seg)
				prev_seg->next = new_seg;
			assegment_free(cur_seg);
			prev_seg = new_seg;
		} else
			prev_seg = cur_seg;
		cur_seg = next_seg;
	}


	aspath_text_drop(source);
	source->count = aspath_count_hops_internal(source);
	/* We are happy returning even an empty AS_PATH, because the
	 * administrator
	 * might expect this very behaviour. There's a mean to avoid this, if
	 * necessary,
	 * by having a match rule against certain AS_PATH regexps in the
	 * route-map index.
	 */
	return source;
}

/* Add specified AS to the leftmost of aspath. */
static struct aspath *aspath_add_asns(struct aspath *aspath, as_t asno, uint8_t type,
				      unsigned int num)
{
	struct assegment *assegment = aspath->segments;
	unsigned int i;

	if (assegment && assegment->type == type) {
		/* extend existing segment */
		aspath->segments = assegment_prepend_asns(aspath->segments, asno, num);
	} else {
		/* prepend with new segment */
		struct assegment *newsegment = assegment_new(type, num);
		for (i = 0; i < num; i++)
			newsegment->as[i] = asno;

		/* insert potentially replacing empty segment */
		if (assegment && assegment->length == 0) {
			newsegment->next = assegment->next;
			assegment_free(assegment);
		} else
			newsegment->next = assegment;
		aspath->segments = newsegment;
	}

	aspath_text_drop(aspath);
	aspath->count = aspath_count_hops_internal(aspath);
	return aspath;
}

/* Add specified AS to the leftmost of aspath num times. */
struct aspath *aspath_add_seq_n(struct aspath *aspath, as_t asno, unsigned num)
{
	return aspath_add_asns(aspath, asno, AS_SEQUENCE, num);
}

/* Add specified AS to the leftmost of aspath. */
struct aspath *aspath_add_seq(struct aspath *aspath, as_t asno)
{
	return aspath_add_asns(aspath, asno, AS_SEQUENCE, 1);
}

/* Compare leftmost AS value for MED check.  If as1's leftmost AS and
   as2's leftmost AS is same return 1. */
bool aspath_cmp_left(const struct aspath *aspath1, const struct aspath *aspath2)
{
	const struct assegment *seg1;
	const struct assegment *seg2;

	if (!(aspath1 && aspath2))
		return false;

	seg1 = aspath1->segments;
	seg2 = aspath2->segments;

	/* If both paths are originated in this AS then we do want to compare
	 * MED */
	if (!seg1 && !seg2)
		return true;

	/* find first non-confed segments for each */
	while (seg1 && ((seg1->type == AS_CONFED_SEQUENCE)
			|| (seg1->type == AS_CONFED_SET)))
		seg1 = seg1->next;

	while (seg2 && ((seg2->type == AS_CONFED_SEQUENCE)
			|| (seg2->type == AS_CONFED_SET)))
		seg2 = seg2->next;

	/* Check as1's */
	if (!(seg1 && seg2 && (seg1->type == AS_SEQUENCE)
	      && (seg2->type == AS_SEQUENCE)))
		return false;

	if (seg1->as[0] == seg2->as[0])
		return true;

	return false;
}

/* Truncate an aspath after a number of hops, and put the hops remaining
 * at the front of another aspath.  Needed for AS4 compat.
 *
 * Returned aspath is a /new/ aspath, which should either by free'd or
 * interned by the caller, as desired.
 */
struct aspath *aspath_reconcile_as4(struct aspath *aspath,
				    struct aspath *as4path)
{
	struct assegment *seg, *newseg, *prevseg = NULL;
	struct aspath *newpath = NULL, *mergedpath;
	int hops, cpasns = 0;

	if (!aspath || !as4path)
		return NULL;

	seg = aspath->segments;

	/* CONFEDs should get reconciled too.. */
	hops = (aspath_count_hops(aspath) + aspath_count_confeds(aspath)) -
	       (aspath_count_hops(as4path) + aspath_count_confeds(as4path));

	if (hops < 0) {
		flog_warn(EC_BGP_ASPATH_FEWER_HOPS,
			  "[AS4] Fewer hops in AS_PATH than AS4_PATH, ignoring AS4_PATH (RFC 6793)");
		/* RFC 6793 4.1.3:
		 * if AS_PATH < AS4_PATH, AS4_PATH SHALL be ignored and
		 * AS_PATH SHALL be taken as-is.
		 */
		return aspath_dup(aspath);
	}

	if (!hops) {
		newpath = aspath_dup(as4path);
		aspath_text_drop(newpath);
		/* dup sets the count properly */
		return newpath;
	}

	if (BGP_DEBUG(as4, AS4))
		zlog_debug("[AS4] got AS_PATH %s and AS4_PATH %s synthesizing now",
			   aspath_print(aspath), aspath_print(as4path));

	while (seg && hops > 0) {
		switch (seg->type) {
		case AS_SET:
		case AS_CONFED_SET:
			hops--;
			cpasns = seg->length;
			break;
		case AS_CONFED_SEQUENCE:
			/* Should never split a confed-sequence, if hop-count
			 * suggests we must then something's gone wrong
			 * somewhere.
			 *
			 * Most important goal is to preserve AS_PATHs prime
			 * function
			 * as loop-detector, so we fudge the numbers so that the
			 * entire
			 * confed-sequence is merged in.
			 */
			if (hops < seg->length) {
				if (BGP_DEBUG(as4, AS4))
					zlog_debug(
						"[AS4] AS4PATHmangle: AS_CONFED_SEQUENCE falls across 2/4 ASN boundary somewhere, broken..");
				hops = seg->length;
			}
			fallthrough;
		case AS_SEQUENCE:
			cpasns = MIN(seg->length, hops);
			hops -= seg->length;
		}

		assert(cpasns <= seg->length);

		newseg = assegment_new(seg->type, 0);
		newseg = assegment_append_asns(newseg, seg->as, cpasns);

		if (!newpath) {
			newpath = aspath_new(aspath->asnotation);
			newpath->segments = newseg;
		} else
			prevseg->next = newseg;

		prevseg = newseg;
		seg = seg->next;
	}

	/* We may be able to join some segments here, and we must
	 * do this because... we want normalised aspaths in out hash
	 * and we do not want to stumble in aspath_put.
	 */
	mergedpath = aspath_merge(newpath, aspath_dup(as4path));
	aspath_free(newpath);
	mergedpath->segments = assegment_normalise(mergedpath->segments);
	aspath_text_drop(mergedpath);
	mergedpath->count = aspath_count_hops_internal(mergedpath);

	if (BGP_DEBUG(as4, AS4))
		zlog_debug("[AS4] result of synthesizing is %s", aspath_print(mergedpath));

	return mergedpath;
}

/* Compare leftmost AS value for MED check.  If as1's leftmost AS and
   as2's leftmost AS is same return 1. (confederation as-path
   only).  */
bool aspath_cmp_left_confed(const struct aspath *aspath1,
			    const struct aspath *aspath2)
{
	if (!(aspath1 && aspath2))
		return false;

	if (!(aspath1->segments && aspath2->segments))
		return false;

	if ((aspath1->segments->type != AS_CONFED_SEQUENCE)
	    || (aspath2->segments->type != AS_CONFED_SEQUENCE))
		return false;

	if (aspath1->segments->as[0] == aspath2->segments->as[0])
		return true;

	return false;
}

/* Delete all AS_CONFED_SEQUENCE/SET segments from aspath.
 * RFC 5065 section 4.1.c.1
 *
 * 1) if any path segments of the AS_PATH are of the type
 *    AS_CONFED_SEQUENCE or AS_CONFED_SET, those segments MUST be
 *    removed from the AS_PATH attribute, leaving the sanitized
 *    AS_PATH attribute to be operated on by steps 2, 3 or 4.
 */
struct aspath *aspath_delete_confed_seq(struct aspath *aspath)
{
	struct assegment *seg, *prev, *next;
	char removed_confed_segment;

	if (!(aspath && aspath->segments))
		return aspath;

	seg = aspath->segments;
	removed_confed_segment = 0;
	next = NULL;
	prev = NULL;

	while (seg) {
		next = seg->next;

		if (seg->type == AS_CONFED_SEQUENCE
		    || seg->type == AS_CONFED_SET) {
			/* This is the first segment in the aspath */
			if (aspath->segments == seg)
				aspath->segments = seg->next;
			else
				prev->next = seg->next;

			assegment_free(seg);
			removed_confed_segment = 1;
		} else
			prev = seg;

		seg = next;
	}

	if (removed_confed_segment) {
		aspath_text_drop(aspath);
		aspath->count = aspath_count_hops_internal(aspath);
	}

	return aspath;
}

/* Add new AS number to the leftmost part of the aspath as
   AS_CONFED_SEQUENCE.  */
struct aspath *aspath_add_confed_seq(struct aspath *aspath, as_t asno)
{
	return aspath_add_asns(aspath, asno, AS_CONFED_SEQUENCE, 1);
}

/* Add new as value to as path structure. */
static void aspath_as_add(struct aspath *as, as_t asno)
{
	struct assegment *seg = as->segments;

	if (!seg)
		return;

	/* Last segment search procedure. */
	while (seg->next)
		seg = seg->next;

	assegment_append_asns(seg, &asno, 1);
}

/* Add new as segment to the as path. */
static void aspath_segment_add(struct aspath *as, int type)
{
	struct assegment *seg = as->segments;
	struct assegment *new = assegment_new(type, 0);

	if (seg) {
		while (seg->next)
			seg = seg->next;
		seg->next = new;
	} else
		as->segments = new;
}

struct aspath *aspath_empty(enum asnotation_mode asnotation)
{
	return aspath_parse(NULL, 0, 1, asnotation); /* 32Bit ;-) */
}

struct aspath *aspath_empty_get(void)
{
	return aspath_new(bgp_get_asnotation(NULL));
}

unsigned long aspath_count(void)
{
	return ashash->count;
}

/*
   Theoretically, one as path can have:

   One BGP packet size should be less than 4096.
   One BGP attribute size should be less than 4096 - BGP header size.
   One BGP aspath size should be less than 4096 - BGP header size -
       BGP mandantry attribute size.
*/

/* AS path string lexical token enum. */
enum as_token {
	as_token_asval,
	as_token_set_start,
	as_token_set_end,
	as_token_confed_seq_start,
	as_token_confed_seq_end,
	as_token_confed_set_start,
	as_token_confed_set_end,
	as_token_unknown
};

/* Return next token and point for string parse. */
static const char *aspath_gettoken(const char *buf, enum as_token *token,
				   unsigned long *asno)
{
	const char *p = buf;
	as_t asval;
	bool found = false;

	/* Skip separators (space for sequences, ',' for sets). */
	while (isspace((unsigned char)*p) || *p == ',')
		p++;

	/* Check the end of the string and type specify characters
	   (e.g. {}()). */
	switch (*p) {
	case '\0':
		return NULL;
	case '{':
		*token = as_token_set_start;
		p++;
		return p;
	case '}':
		*token = as_token_set_end;
		p++;
		return p;
	case '(':
		*token = as_token_confed_seq_start;
		p++;
		return p;
	case ')':
		*token = as_token_confed_seq_end;
		p++;
		return p;
	case '[':
		*token = as_token_confed_set_start;
		p++;
		return p;
	case ']':
		*token = as_token_confed_set_end;
		p++;
		return p;
	}

	asval = 0;
	p = asn_str2asn_parse(p, &asval, &found);
	if (found) {
		*asno = asval;
		*token = as_token_asval;
	} else
		*token = as_token_unknown;
	return p;
}

struct aspath *aspath_str2aspath(const char *str,
				 enum asnotation_mode asnotation)
{
	enum as_token token = as_token_unknown;
	unsigned short as_type;
	unsigned long asno = 0;
	struct aspath *aspath;
	int needtype;

	aspath = aspath_new(asnotation);

	/* We start default type as AS_SEQUENCE. */
	as_type = AS_SEQUENCE;
	needtype = 1;

	while ((str = aspath_gettoken(str, &token, &asno)) != NULL) {
		switch (token) {
		case as_token_asval:
			if (needtype) {
				aspath_segment_add(aspath, as_type);
				needtype = 0;
			}
			aspath_as_add(aspath, asno);
			break;
		case as_token_set_start:
			as_type = AS_SET;
			aspath_segment_add(aspath, as_type);
			needtype = 0;
			break;
		case as_token_set_end:
			as_type = AS_SEQUENCE;
			needtype = 1;
			break;
		case as_token_confed_seq_start:
			as_type = AS_CONFED_SEQUENCE;
			aspath_segment_add(aspath, as_type);
			needtype = 0;
			break;
		case as_token_confed_seq_end:
			as_type = AS_SEQUENCE;
			needtype = 1;
			break;
		case as_token_confed_set_start:
			as_type = AS_CONFED_SET;
			aspath_segment_add(aspath, as_type);
			needtype = 0;
			break;
		case as_token_confed_set_end:
			as_type = AS_SEQUENCE;
			needtype = 1;
			break;
		case as_token_unknown:
		default:
			aspath_free(aspath);
			return NULL;
		}
	}

	return aspath;
}

/*
 * A key of the numbers and of the types of their segments. Not of the place where
 * a segment ends and one of its type begins: a long sequence comes in two, and it
 * has the key of the one that was made here.
 */
unsigned int aspath_key_make(const void *p)
{
	const struct aspath *aspath = p;
	const struct assegment *seg;
	unsigned int key = 2334325;
	uint8_t type = 0;

	for (seg = aspath->segments; seg; seg = seg->next) {
		if (seg->type != type)
			key = jhash_1word(seg->type, key);
		type = seg->type;
		for (int i = 0; i < seg->length; i++)
			key = jhash_1word(seg->as[i], key);
	}

	return key;
}

/* If two aspath have same value then return 1 else return 0 */
bool aspath_cmp(const void *arg1, const void *arg2)
{
	const struct assegment *seg1 = ((const struct aspath *)arg1)->segments;
	const struct assegment *seg2 = ((const struct aspath *)arg2)->segments;

	if (((const struct aspath *)arg1)->asnotation !=
	    ((const struct aspath *)arg2)->asnotation)
		return false;

	return assegments_same(seg1, seg2);
}

/* AS path hash initialize. */
void aspath_init(void)
{
	ashash = hash_create_size(32768, aspath_key_make, aspath_cmp, "BGP AS Path");
}

void aspath_finish(void)
{
	hash_clean_and_free(&ashash, (void (*)(void *))aspath_free);

	if (snmp_stream)
		stream_free(snmp_stream);
}

const char *aspath_print(const struct aspath *as)
{
	if (!as)
		return "(null)";
	/* the path says the same with and without its text */
	if (!as->text)
		((struct aspath *)as)->text = aspath_text_make(as);
	return as->text;
}

/* Printing functions */
/* Feed the AS_PATH to the vty; the space suffix follows it only in case
 * AS_PATH wasn't empty.
 */
void aspath_print_vty(struct vty *vty, struct aspath *as)
{
	const char *text = aspath_print(as);

	vty_out(vty, "%s%s", text, *text ? " " : "");
}

static void aspath_show_all_iterator(struct hash_bucket *bucket,
				     struct vty *vty)
{
	struct aspath *as;

	as = (struct aspath *)bucket->data;

	vty_out(vty, "[%p:%u] (%ld) ", (void *)bucket, bucket->key, as->refcnt);
	vty_out(vty, "%s\n", aspath_print(as));
}

/* Print all aspath and hash information.  This function is used from
   `show [ip] bgp paths' command. */
void aspath_print_all_vty(struct vty *vty)
{
	hash_iterate(ashash, (void (*)(struct hash_bucket *,
				       void *))aspath_show_all_iterator,
		     vty);
}

static struct aspath *bgp_aggr_aspath_lookup(struct bgp_aggregate *aggregate,
					     struct aspath *aspath)
{
	return hash_lookup(aggregate->aspath_hash, aspath);
}

static void *bgp_aggr_aspath_hash_alloc(void *p)
{
	struct aspath *ref = (struct aspath *)p;
	struct aspath *aspath = NULL;

	aspath = aspath_dup(ref);
	return aspath;
}

static void bgp_aggr_aspath_prepare(struct hash_bucket *hb, void *arg)
{
	struct aspath *hb_aspath = hb->data;
	struct aspath **aggr_aspath = arg;
	struct aspath *aspath = NULL;

	if (*aggr_aspath) {
		aspath = aspath_aggregate(*aggr_aspath, hb_aspath);
		aspath_free(*aggr_aspath);
		*aggr_aspath = aspath;
	} else {
		*aggr_aspath = aspath_dup(hb_aspath);
	}
}

void bgp_aggr_aspath_remove(void *arg)
{
	struct aspath *aspath = arg;

	aspath_free(aspath);
}

void bgp_compute_aggregate_aspath(struct bgp_aggregate *aggregate,
				  struct aspath *aspath)
{
	bgp_compute_aggregate_aspath_hash(aggregate, aspath);

	bgp_compute_aggregate_aspath_val(aggregate);

}

void bgp_compute_aggregate_aspath_hash(struct bgp_aggregate *aggregate,
				       struct aspath *aspath)
{
	struct aspath *aggr_aspath = NULL;

	if ((aggregate == NULL) || (aspath == NULL))
		return;

	/* Create hash if not already created.
	 */
	if (aggregate->aspath_hash == NULL)
		aggregate->aspath_hash = hash_create(
					aspath_key_make, aspath_cmp,
					"BGP Aggregator as-path hash");

	aggr_aspath = bgp_aggr_aspath_lookup(aggregate, aspath);
	if (aggr_aspath == NULL) {
		/* Insert as-path into hash.
		 */
		aggr_aspath = hash_get(aggregate->aspath_hash, aspath,
				       bgp_aggr_aspath_hash_alloc);
	}

	/* Increment reference counter.
	 */
	aggr_aspath->refcnt++;
}

void bgp_compute_aggregate_aspath_val(struct bgp_aggregate *aggregate)
{
	if (aggregate == NULL)
		return;
	/* Re-compute aggregate's as-path.
	 */
	if (aggregate->aspath) {
		aspath_free(aggregate->aspath);
		aggregate->aspath = NULL;
	}
	if (aggregate->aspath_hash
	    && aggregate->aspath_hash->count) {
		hash_iterate(aggregate->aspath_hash,
			     bgp_aggr_aspath_prepare,
			     &aggregate->aspath);
	}
}

void bgp_remove_aspath_from_aggregate(struct bgp_aggregate *aggregate,
				      struct aspath *aspath)
{
	struct aspath *aggr_aspath = NULL;
	struct aspath *ret_aspath = NULL;

	if ((!aggregate)
	    || (!aggregate->aspath_hash)
	    || (!aspath))
		return;

	/* Look-up the aspath in the hash.
	 */
	aggr_aspath = bgp_aggr_aspath_lookup(aggregate, aspath);
	if (aggr_aspath) {
		aggr_aspath->refcnt--;

		if (aggr_aspath->refcnt == 0) {
			ret_aspath = hash_release(aggregate->aspath_hash,
						  aggr_aspath);
			aspath_free(ret_aspath);
			ret_aspath = NULL;

			/* Remove aggregate's old as-path.
			 */
			aspath_free(aggregate->aspath);
			aggregate->aspath = NULL;

			bgp_compute_aggregate_aspath_val(aggregate);
		}
	}
}

struct aspath *aspath_delete_as_set_seq(struct aspath *aspath)
{
	struct assegment *seg, *prev, *next;
	bool removed = false;

	if (!(aspath && aspath->segments))
		return aspath;

	seg = aspath->segments;
	next = NULL;
	prev = NULL;

	while (seg) {
		next = seg->next;

		if (seg->type == AS_SET || seg->type == AS_CONFED_SET) {
			if (aspath->segments == seg)
				aspath->segments = seg->next;
			else
				prev->next = seg->next;

			assegment_free(seg);
			removed = true;
		} else
			prev = seg;

		seg = next;
	}

	if (removed) {
		aspath_text_drop(aspath);
		aspath->count = aspath_count_hops_internal(aspath);
	}

	return aspath;
}
