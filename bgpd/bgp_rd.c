// SPDX-License-Identifier: GPL-2.0-or-later
/* BGP RD definitions for BGP-based VPNs (IP/EVPN)
 * -- brought over from bgpd/bgp_mplsvpn.c
 * Copyright (C) 2000 Kunihiro Ishiguro <kunihiro@zebra.org>
 */

#include <zebra.h>
#include "command.h"
#include "log.h"
#include "prefix.h"
#include "memory.h"
#include "stream.h"
#include "filter.h"
#include "frrstr.h"

#include "lib/printfrr.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_rd.h"
#include "bgpd/bgp_attr.h"

uint16_t decode_rd_type(const uint8_t *pnt)
{
	uint16_t v;

	v = ((uint16_t)*pnt++ << 8);
	v |= (uint16_t)*pnt;
	return v;
}

/* type == RD_TYPE_AS */
void decode_rd_as(const uint8_t *pnt, struct rd_as *rd_as)
{
	rd_as->as = (uint16_t)*pnt++ << 8;
	rd_as->as |= (uint16_t)*pnt++;
	ptr_get_be32(pnt, &rd_as->val);
}

/* type == RD_TYPE_AS4 */
void decode_rd_as4(const uint8_t *pnt, struct rd_as *rd_as)
{
	pnt = ptr_get_be32(pnt, &rd_as->as);
	rd_as->val = ((uint16_t)*pnt++ << 8);
	rd_as->val |= (uint16_t)*pnt;
}

/* type == RD_TYPE_IP */
void decode_rd_ip(const uint8_t *pnt, struct rd_ip *rd_ip)
{
	memcpy(&rd_ip->ip, pnt, 4);
	pnt += 4;

	rd_ip->val = ((uint16_t)*pnt++ << 8);
	rd_ip->val |= (uint16_t)*pnt;
}

/* The assigned number of a route distinguisher: digits alone, at most max. */
static bool str2rd_number(const char *str, uint32_t max, uint32_t *number)
{
	unsigned long long value;

	if (*str == '\0' || !all_digit(str))
		return false;
	/* ULLONG_MAX for a number that is larger still */
	value = strtoull(str, NULL, 10);
	if (value > max)
		return false;
	*number = value;
	return true;
}

/*
 * administrator:number, or type:administrator:number with the type 0, 1 or
 * 2. Without a type it is 1 for an IPv4 address, 2 for an AS that needs
 * four bytes and 0 for any other. 0 is returned for a text that is none, a
 * number that does not fit its type included.
 */
int str2prefix_rd(const char *str, struct prefix_rd *prd)
{
	/* the longest one is an IPv4 address */
	char admin[INET_ADDRSTRLEN];
	int type = RD_TYPE_UNDEFINED;
	struct in_addr addr;
	const char *colon;
	as_t as_val = 0;
	uint32_t number, number4;
	uint16_t as2, number2;
	size_t len;
	bool is_as;

	prd->family = AF_UNSPEC;
	prd->prefixlen = 64;

	if (str[0] >= '0' && str[0] <= '2' && str[1] == ':' && strchr(str + 2, ':')) {
		type = str[0] - '0';
		str += 2;
	}
	colon = strchr(str, ':');
	if (!colon)
		return 0;
	len = colon - str;
	if (len >= sizeof(admin))
		return 0;
	memcpy(admin, str, len);
	admin[len] = '\0';
	/* asn_str2asn() takes an AS with other text behind it */
	if (strspn(admin, "0123456789.") != len)
		return 0;

	/* asn_str2asn() refuses the AS 0, a type 0 administrator can be 0 */
	is_as = strmatch(admin, "0") || strmatch(admin, "0.0") || asn_str2asn(admin, &as_val);
	if (is_as) {
		if (type == RD_TYPE_UNDEFINED)
			type = as_val > UINT16_MAX ? RD_TYPE_AS4 : RD_TYPE_AS;
		if (type == RD_TYPE_IP || (type == RD_TYPE_AS && as_val > UINT16_MAX))
			return 0;
	} else {
		if (type == RD_TYPE_UNDEFINED)
			type = RD_TYPE_IP;
		if (type != RD_TYPE_IP || inet_pton(AF_INET, admin, &addr) != 1)
			return 0;
	}
	if (!str2rd_number(colon + 1, type == RD_TYPE_AS ? UINT32_MAX : UINT16_MAX, &number))
		return 0;

	/* the two bytes of the type, then six for the administrator and the number */
	prd->val[0] = 0;
	prd->val[1] = type;
	if (type == RD_TYPE_AS) {
		as2 = htons(as_val);
		number4 = htonl(number);
		memcpy(&prd->val[2], &as2, sizeof(as2));
		memcpy(&prd->val[4], &number4, sizeof(number4));
	} else {
		if (type == RD_TYPE_AS4)
			addr.s_addr = htonl(as_val);
		number2 = htons(number);
		memcpy(&prd->val[2], &addr, sizeof(addr));
		memcpy(&prd->val[6], &number2, sizeof(number2));
	}
	return 1;
}

/*
 * The text without the type is that of str2prefix_rd(): an AS that two bytes hold is
 * type 0 there. So type 2 is named for such an AS. A type that bgpd does not know is
 * written in hexadecimal digits, the type and the six bytes behind it.
 */
char *prefix_rd2str(const struct prefix_rd *prd, char *buf, size_t size,
		    enum asnotation_mode asnotation)
{
	const uint8_t *pnt;
	uint16_t type;
	struct rd_as rd_as;
	struct rd_ip rd_ip;
	int len = 0;

	assert(size >= RD_ADDRSTRLEN);

	pnt = prd->val;

	type = decode_rd_type(pnt);

	if (type == RD_TYPE_AS) {
		decode_rd_as(pnt + 2, &rd_as);
		len += snprintfrr(buf + len, size - len, ASN_FORMAT(asnotation),
				  &rd_as.as);
		snprintfrr(buf + len, size - len, ":%u", rd_as.val);
		return buf;
	} else if (type == RD_TYPE_AS4) {
		decode_rd_as4(pnt + 2, &rd_as);
		if (rd_as.as <= UINT16_MAX)
			len += snprintfrr(buf, size, "%d:", type);
		len += snprintfrr(buf + len, size - len, ASN_FORMAT(asnotation),
				  &rd_as.as);
		snprintfrr(buf + len, size - len, ":%u", rd_as.val);
		return buf;
	} else if (type == RD_TYPE_IP) {
		decode_rd_ip(pnt + 2, &rd_ip);
		snprintfrr(buf, size, "%pI4:%hu", &rd_ip.ip, rd_ip.val);
		return buf;
	}

	snprintfrr(buf, size, "%x:%6pHXn", type, pnt + 2);
	return buf;
}

/*
 * Without a number (rd_id 0) or a router ID (0.0.0.0) no RD is derived: prd
 * holds no bytes and false is returned. router-id:0 would be the RD of every
 * object without a number, 0.0.0.0:number that of another router's object.
 */
bool form_auto_rd(struct in_addr router_id, uint16_t rd_id, struct prefix_rd *prd)
{
	prd->family = AF_UNSPEC;
	prd->prefixlen = 64;
	memset(prd->val, 0, sizeof(prd->val));
	if (!rd_id || router_id.s_addr == INADDR_ANY)
		return false;
	/* the bytes of the IP type, written directly: no value goes through its text */
	prd->val[1] = RD_TYPE_IP;
	memcpy(prd->val + 2, &router_id, sizeof(router_id));
	prd->val[6] = rd_id >> 8;
	prd->val[7] = rd_id & 0xff;
	return true;
}

static ssize_t printfrr_prd_asnotation(struct fbuf *buf,
				       struct printfrr_eargs *ea,
				       const void *ptr,
				       enum asnotation_mode asnotation)
{
	char rd_buf[RD_ADDRSTRLEN];

	if (!ptr)
		return bputs(buf, "(null)");

	prefix_rd2str(ptr, rd_buf, sizeof(rd_buf), asnotation);

	return bputs(buf, rd_buf);
}

printfrr_ext_autoreg_p("RDP", printfrr_prd);
static ssize_t printfrr_prd(struct fbuf *buf, struct printfrr_eargs *ea,
			    const void *ptr)
{
	return printfrr_prd_asnotation(buf, ea, ptr, ASNOTATION_PLAIN);
}

printfrr_ext_autoreg_p("RDD", printfrr_prd_dot);
static ssize_t printfrr_prd_dot(struct fbuf *buf, struct printfrr_eargs *ea,
				const void *ptr)
{
	return printfrr_prd_asnotation(buf, ea, ptr, ASNOTATION_DOT);
}

printfrr_ext_autoreg_p("RDE", printfrr_prd_dotplus);
static ssize_t printfrr_prd_dotplus(struct fbuf *buf, struct printfrr_eargs *ea,
				    const void *ptr)
{
	return printfrr_prd_asnotation(buf, ea, ptr, ASNOTATION_DOTPLUS);
}
