# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The BGP EVPN wire format, written from the RFC text and nothing else: a
strict decoder for the UPDATE messages a BGP speaker sends, and encoders
for the NLRI and extended communities a test expects.

A test compares what FRR put on the wire with what the RFCs say it must
be. If FRR encoded a field wrong and decoded it the same wrong way, an
FRR-to-FRR test would pass. This module shares no code with FRR (and none
with ExaBGP, the speaker that records the messages), so it cannot share a
mistake with either.

Sources, by field:

- UPDATE message and path attributes: RFC 4271 section 4.3, extended
  length flag 0x10.
- MP_REACH_NLRI (14), MP_UNREACH_NLRI (15): RFC 4760 section 3 and 4.
- EVPN NLRI: RFC 7432 section 7 (route types 1 to 4), RFC 9136 section 3.1
  (type 5). AFI 25, SAFI 70.
- Route Distinguisher: RFC 4364 section 4.2.
- VNI in the label fields: RFC 8365 section 5.1.3, the whole 24 bits.
- Extended communities (16): RFC 4360. Route Target subtype 0x02
  (RFC 4360 section 4), BGP Encapsulation 0x03/0x0c (RFC 9012 section
  4.1, tunnel type 8 VXLAN), MAC Mobility 0x06/0x00 and ESI Label
  0x06/0x01 (RFC 7432 sections 7.7 and 7.5), Default Gateway 0x03/0x0d
  (RFC 7432 section 7.8), Router's MAC 0x06/0x03 (RFC 9135 section 8.1),
  ARP/ND 0x06/0x08 (RFC 9047 section 2).
- PMSI Tunnel attribute (22): RFC 6514 section 5, ingress replication
  tunnel type 6 (RFC 8365 section 5.1.3 for the VNI in its label).
"""

import ipaddress
import struct

AFI_L2VPN = 25
SAFI_EVPN = 70

ORIGIN = 1
AS_PATH = 2
NEXT_HOP = 3
MED = 4
LOCAL_PREF = 5
MP_REACH = 14
MP_UNREACH = 15
EXT_COMMUNITIES = 16
PMSI_TUNNEL = 22

# path attribute flags, RFC 4271 section 4.3
OPTIONAL = 0x80
TRANSITIVE = 0x40
PARTIAL = 0x20
EXTENDED = 0x10
# the four low-order bits: unused, MUST be zero when sent
RESERVED_FLAGS = 0x0F

# EVPN route types
AD = 1
MACIP = 2
IMET = 3
ES = 4
PREFIX = 5

# extended community (type, subtype) pairs
RT_AS2 = (0x00, 0x02)
RT_IP4 = (0x01, 0x02)
RT_AS4 = (0x02, 0x02)
ENCAPSULATION = (0x03, 0x0C)
DEFAULT_GATEWAY = (0x03, 0x0D)
MAC_MOBILITY = (0x06, 0x00)
ESI_LABEL = (0x06, 0x01)
ES_IMPORT = (0x06, 0x02)
ROUTER_MAC = (0x06, 0x03)
DF_ELECTION = (0x06, 0x06)
ARP_ND = (0x06, 0x08)

# MAC Mobility flags, RFC 7432 section 7.7: the low-order bit
MM_STATIC = 0x01
# ARP/ND flags, RFC 9047 section 2: bits 7, 6 and 4 of the flags octet
ND_ROUTER = 0x01
ND_OVERRIDE = 0x02
ND_IMMUTABLE = 0x08
# the proxy flag, flag position 5 (draft-rbickhart-evpn-ip-mac-proxy-adv-02
# section 4 and 5), a bit RFC 9047 section 2 leaves unassigned
ND_PROXY = 0x04

# the Ethernet Tag of an Ethernet A-D per ES route, RFC 7432 section 8.2.1
MAX_ET = 0xFFFFFFFF

# DF Election algorithms, RFC 9785 section 3
DF_ALG_HIGHEST_PREFERENCE = 2
DF_ALG_LOWEST_PREFERENCE = 3
# AC-DF, bit 1 of the bitmap (RFC 8584 section 2.2)
DF_CAP_AC_INFLUENCED = 0x4000

TUNNEL_VXLAN = 8
PMSI_INGRESS_REPLICATION = 6

ZERO_ESI = bytes(10)


class WireError(ValueError):
    "A message that does not follow the RFC layout."


#
# small fields
#


def mac_bytes(mac):
    return bytes(int(b, 16) for b in mac.split(":"))


def mac_str(raw):
    return ":".join("%02x" % b for b in raw)


def esi_str(raw):
    return ":".join("%02x" % b for b in raw)


def esi_bytes(esi):
    "The 10 octets of an ESI written as colon separated hex."
    raw = bytes(int(b, 16) for b in esi.split(":"))
    if len(raw) != 10:
        raise ValueError("ESI %s is not 10 octets" % esi)
    return raw


def ip_bytes(ip):
    return ipaddress.ip_address(ip).packed


def label_bytes(value):
    "A 3-octet label field holding value in all 24 bits (RFC 8365 5.1.3)."
    if not 0 <= value < 1 << 24:
        raise ValueError("label field value %d does not fit 24 bits" % value)
    return struct.pack("!I", value)[1:]


def label_value(raw):
    "The 24-bit value of a 3-octet label field."
    return struct.unpack("!I", b"\x00" + raw)[0]


def rd_bytes(rd):
    """The 8 octets of an RD written a:b (RFC 4364 section 4.2): type 1 for
    an IPv4 administrator, type 0 for an AS up to 65535, type 2 above."""
    admin, num = rd.split(":")
    num = int(num)
    if "." in admin:
        return struct.pack("!H", 1) + ip_bytes(admin) + struct.pack("!H", num)
    asn = int(admin)
    if asn <= 0xFFFF:
        return struct.pack("!HHI", 0, asn, num)
    return struct.pack("!HIH", 2, asn, num)


def rd_decode(raw):
    "(type, 'a:b') of the 8 octets of an RD."
    if len(raw) != 8:
        raise WireError("RD of %d octets" % len(raw))
    rtype = struct.unpack("!H", raw[:2])[0]
    if rtype == 0:
        asn, num = struct.unpack("!HI", raw[2:])
        return rtype, "%d:%d" % (asn, num)
    if rtype == 1:
        return rtype, "%s:%d" % (
            ipaddress.IPv4Address(raw[2:6]),
            struct.unpack("!H", raw[6:])[0],
        )
    if rtype == 2:
        asn, num = struct.unpack("!IH", raw[2:])
        return rtype, "%d:%d" % (asn, num)
    raise WireError("RD type %d" % rtype)


def _ip(raw, what):
    if len(raw) == 4:
        return str(ipaddress.IPv4Address(raw))
    if len(raw) == 16:
        return str(ipaddress.IPv6Address(raw))
    raise WireError("%s of %d octets" % (what, len(raw)))


#
# EVPN NLRI
#


def type2_nlri(rd, mac, ip=None, label1=0, label2=None, esi=ZERO_ESI, etag=0):
    """The whole EVPN NLRI of a MAC/IP Advertisement route (RFC 7432
    section 7.2): route type, length and the route type specific part.
    Lengths of MAC and IP are in bits."""
    ipraw = ip_bytes(ip) if ip else b""
    body = (
        rd_bytes(rd)
        + esi
        + struct.pack("!I", etag)
        + bytes([48])
        + mac_bytes(mac)
        + bytes([len(ipraw) * 8])
        + ipraw
        + label_bytes(label1)
    )
    if label2 is not None:
        body += label_bytes(label2)
    return bytes([MACIP, len(body)]) + body


def type1_nlri(rd, esi, etag, label):
    """The EVPN NLRI of an Ethernet Auto-discovery route (RFC 7432 section
    7.1): per ES with etag MAX_ET and label 0 (section 8.2.1), per EVI with
    the Ethernet Tag and the VNI as label (RFC 8365 section 5.1.3)."""
    body = rd_bytes(rd) + esi + struct.pack("!I", etag) + label_bytes(label)
    return bytes([AD, len(body)]) + body


def type3_nlri(rd, originator, etag=0):
    "The EVPN NLRI of an Inclusive Multicast Ethernet Tag route (RFC 7432 7.3)."
    ipraw = ip_bytes(originator)
    body = rd_bytes(rd) + struct.pack("!I", etag) + bytes([len(ipraw) * 8]) + ipraw
    return bytes([IMET, len(body)]) + body


def type4_nlri(rd, esi, originator):
    """The EVPN NLRI of an Ethernet Segment route (RFC 7432 section 7.4),
    the length of the originator's IP address in bits."""
    ipraw = ip_bytes(originator)
    body = rd_bytes(rd) + esi + bytes([len(ipraw) * 8]) + ipraw
    return bytes([ES, len(body)]) + body


def type5_nlri(rd, prefix, label, gateway=None, esi=ZERO_ESI, etag=0):
    """The EVPN NLRI of an IP Prefix route (RFC 9136 section 3.1): prefix
    and gateway IP of the prefix's family, the gateway all zero when it is
    no overlay index."""
    net = ipaddress.ip_network(prefix)
    alen = 4 if net.version == 4 else 16
    gw = ip_bytes(gateway) if gateway else bytes(alen)
    body = (
        rd_bytes(rd)
        + esi
        + struct.pack("!I", etag)
        + bytes([net.prefixlen])
        + net.network_address.packed
        + gw
        + label_bytes(label)
    )
    return bytes([PREFIX, len(body)]) + body


def _take(buf, pos, n, what):
    if pos + n > len(buf):
        raise WireError(
            "%s: %d octets needed at %d, %d left" % (what, n, pos, len(buf) - pos)
        )
    return buf[pos : pos + n], pos + n


def _evpn_route(rtype, body):
    "The fields of one route type specific part, strictly by its length."
    r = {"type": rtype}
    pos = 0
    if rtype in (AD, MACIP, ES, PREFIX):
        raw, pos = _take(body, pos, 8, "RD")
        r["rd_type"], r["rd"] = rd_decode(raw)
        raw, pos = _take(body, pos, 10, "ESI")
        r["esi"] = esi_str(raw)
    elif rtype == IMET:
        raw, pos = _take(body, pos, 8, "RD")
        r["rd_type"], r["rd"] = rd_decode(raw)
    else:
        raise WireError("EVPN route type %d" % rtype)

    if rtype in (AD, MACIP, IMET, PREFIX):
        raw, pos = _take(body, pos, 4, "Ethernet Tag ID")
        r["etag"] = struct.unpack("!I", raw)[0]

    if rtype == AD:
        raw, pos = _take(body, pos, 3, "MPLS label")
        r["label1"] = label_value(raw)
    elif rtype == MACIP:
        raw, pos = _take(body, pos, 1, "MAC length")
        if raw[0] != 48:
            raise WireError("MAC length %d bits" % raw[0])
        raw, pos = _take(body, pos, 6, "MAC")
        r["mac"] = mac_str(raw)
        raw, pos = _take(body, pos, 1, "IP length")
        iplen = raw[0]
        if iplen not in (0, 32, 128):
            raise WireError("IP length %d bits" % iplen)
        raw, pos = _take(body, pos, iplen // 8, "IP")
        r["ip"] = _ip(raw, "IP") if iplen else None
        raw, pos = _take(body, pos, 3, "MPLS Label1")
        r["label1"] = label_value(raw)
        r["label2"] = None
        if len(body) - pos == 3:
            raw, pos = _take(body, pos, 3, "MPLS Label2")
            r["label2"] = label_value(raw)
    elif rtype in (IMET, ES):
        raw, pos = _take(body, pos, 1, "IP length")
        if raw[0] not in (32, 128):
            raise WireError("originator IP length %d bits" % raw[0])
        raw, pos = _take(body, pos, raw[0] // 8, "originator IP")
        r["originator"] = _ip(raw, "originator IP")
    elif rtype == PREFIX:
        raw, pos = _take(body, pos, 1, "IP prefix length")
        plen = raw[0]
        # RFC 9136 3.1: the prefix and gateway fields are 4 or 16 octets,
        # told apart by the NLRI length (34 or 58)
        alen = 4 if len(body) == 34 else 16 if len(body) == 58 else None
        if alen is None:
            raise WireError("type 5 route of %d octets" % len(body))
        if plen > alen * 8:
            raise WireError("IP prefix length %d of a %d-octet prefix" % (plen, alen))
        raw, pos = _take(body, pos, alen, "IP prefix")
        r["prefix"] = "%s/%d" % (_ip(raw, "IP prefix"), plen)
        raw, pos = _take(body, pos, alen, "gateway IP")
        r["gateway"] = _ip(raw, "gateway IP")
        raw, pos = _take(body, pos, 3, "MPLS label")
        r["label1"] = label_value(raw)
    if pos != len(body):
        raise WireError(
            "route type %d: %d octets after the last field" % (rtype, len(body) - pos)
        )
    return r


def rd_key(rd):
    """The RD part of a route key, of an RD written a:b: (type, a:b). Two
    RDs of different types are different RDs even where they read the same
    (RFC 4364 section 4.2: type 0 65000:1 and type 2 65000:1)."""
    return rd_decode(rd_bytes(rd))


def route_key(r):
    """The key of a route (RFC 7432 section 7: the RD and the fields that
    are part of the prefix, ESI and labels are attributes). The RD is
    (type, a:b) as rd_key() gives it."""
    rd = (r["rd_type"], r["rd"])
    if r["type"] == MACIP:
        return (MACIP, rd, r["etag"], r["mac"], r["ip"])
    if r["type"] == AD:
        return (AD, rd, r["esi"], r["etag"])
    if r["type"] == IMET:
        return (IMET, rd, r["etag"], r["originator"])
    if r["type"] == ES:
        return (ES, rd, r["esi"], r["originator"])
    return (PREFIX, rd, r["etag"], r["prefix"])


def evpn_nlri(buf):
    "The routes of an EVPN NLRI field, each with its raw octets."
    routes = []
    pos = 0
    while pos < len(buf):
        head, pos = _take(buf, pos, 2, "EVPN route type and length")
        body, pos = _take(buf, pos, head[1], "EVPN route")
        r = _evpn_route(head[0], body)
        r["raw"] = bytes(head) + bytes(body)
        routes.append(r)
    return routes


#
# path attributes
#


def ext_communities(value):
    "The 8-octet extended communities of an EXTENDED COMMUNITIES attribute."
    if len(value) % 8:
        raise WireError("extended communities of %d octets" % len(value))
    return [bytes(value[i : i + 8]) for i in range(0, len(value), 8)]


def ec_kind(ec):
    "(type, subtype) of an extended community."
    return (ec[0], ec[1])


def rt_ec(asn, num):
    "A two-octet AS specific Route Target (RFC 4360 section 4)."
    return struct.pack("!BBHI", 0x00, 0x02, asn, num)


def encap_ec(tunnel=TUNNEL_VXLAN):
    "The BGP Encapsulation extended community (RFC 9012 section 4.1)."
    return struct.pack("!BB4xH", 0x03, 0x0C, tunnel)


def mm_ec(seq=0, static=False):
    "MAC Mobility (RFC 7432 section 7.7)."
    return struct.pack("!BBBxI", 0x06, 0x00, MM_STATIC if static else 0, seq)


def esi_label_ec(label=0, single_active=False, flags=0):
    """ESI Label (RFC 7432 section 7.5): the Single-Active bit is the
    low-order bit of the flags, other flags (the split-horizon type of RFC
    9746 section 2.1) as given."""
    flags |= 0x01 if single_active else 0
    return bytes([0x06, 0x01, flags, 0, 0]) + label_bytes(label)


def es_import_ec(mac):
    "ES-Import Route Target (RFC 7432 section 7.6): the MAC of the ESI."
    return bytes([0x06, 0x02]) + mac_bytes(mac)


def df_election_ec(alg, preference=0, bitmap=0):
    """DF Election (RFC 8584 section 2.2): RSV and DF Alg in one octet,
    the 2-octet capability bitmap, a reserved octet and, for the preference
    algorithms, the DF Preference (RFC 9785 section 3)."""
    if not 0 <= alg < 32:
        raise ValueError("DF algorithm %d does not fit 5 bits" % alg)
    return struct.pack("!BBBHBH", 0x06, 0x06, alg, bitmap, 0, preference)


def default_gateway_ec():
    "Default Gateway (RFC 7432 section 7.8)."
    return bytes([0x03, 0x0D]) + bytes(6)


def arp_nd_ec(flags):
    "ARP/ND (RFC 9047 section 2)."
    return bytes([0x06, 0x08, flags]) + bytes(5)


# The Control Flags of the EVPN Layer 2 Attributes: P is the bit above the
# lowest, B the lowest (draft-ietf-bess-rfc7432bis-14 section 7.11)
L2_FLOW_LABEL, L2_CONTROL_WORD, L2_PRIMARY, L2_BACKUP = 0x08, 0x04, 0x02, 0x01


def l2_attr_ec(flags=0, mtu=0):
    "EVPN Layer 2 Attributes (RFC 8214 section 3.1)."
    return struct.pack("!BBHHxx", 0x06, 0x04, flags, mtu)


def router_mac_ec(mac):
    "Router's MAC (RFC 9135 section 8.1)."
    return bytes([0x06, 0x03]) + mac_bytes(mac)


def pmsi_tunnel(value):
    "The fields of a PMSI Tunnel attribute (RFC 6514 section 5)."
    if len(value) < 5:
        raise WireError("PMSI tunnel attribute of %d octets" % len(value))
    return {
        "flags": value[0],
        "tunnel_type": value[1],
        "label": label_value(value[2:5]),
        "tunnel_id": _ip(value[5:], "PMSI tunnel identifier"),
    }


def attributes(buf):
    """{code: (flags, value)} of the path attribute field of an UPDATE a
    speaker sent. A code twice is an error here: RFC 7606 section 3 (g)
    lets a receiver drop all but the first, a sender has no reason to send
    it. So is a reserved flag bit of any attribute, MP_UNREACH_NLRI of a
    withdrawal included: RFC 4271 section 4.3 says the sender MUST set the
    four low-order bits to zero."""
    attrs = {}
    pos = 0
    while pos < len(buf):
        head, pos = _take(buf, pos, 2, "attribute flags and type")
        flags, code = head[0], head[1]
        if flags & RESERVED_FLAGS:
            raise WireError(
                "attribute %d flags 0x%02x: reserved bits set" % (code, flags)
            )
        if flags & EXTENDED:
            raw, pos = _take(buf, pos, 2, "attribute length")
            alen = struct.unpack("!H", raw)[0]
        else:
            raw, pos = _take(buf, pos, 1, "attribute length")
            alen = raw[0]
        value, pos = _take(buf, pos, alen, "attribute %d" % code)
        if code in attrs:
            raise WireError("attribute %d twice" % code)
        attrs[code] = (flags, bytes(value))
    return attrs


def mp_reach(value):
    "AFI, SAFI, next hop and NLRI of MP_REACH_NLRI (RFC 4760 section 3)."
    head, pos = _take(value, 0, 4, "MP_REACH_NLRI header")
    afi, safi, nhlen = struct.unpack("!HBB", head)
    nh, pos = _take(value, pos, nhlen, "MP_REACH_NLRI next hop")
    reserved, pos = _take(value, pos, 1, "MP_REACH_NLRI reserved octet")
    return {
        "afi": afi,
        "safi": safi,
        "nexthop": _ip(nh, "next hop") if nhlen in (4, 16) else nh.hex(),
        "nexthop_len": nhlen,
        "reserved": reserved[0],
        "nlri": value[pos:],
    }


def mp_unreach(value):
    "AFI, SAFI and withdrawn NLRI of MP_UNREACH_NLRI (RFC 4760 section 4)."
    head, pos = _take(value, 0, 3, "MP_UNREACH_NLRI header")
    afi, safi = struct.unpack("!HB", head)
    return {"afi": afi, "safi": safi, "nlri": value[pos:]}


def update(body):
    """The parts of an UPDATE message body (RFC 4271 section 4.3, the body
    after the 19-octet header): withdrawn routes and NLRI of IPv4 unicast
    as raw octets, the attributes, and the EVPN routes announced and
    withdrawn through MP_REACH_NLRI and MP_UNREACH_NLRI."""
    raw, pos = _take(body, 0, 2, "withdrawn routes length")
    wlen = struct.unpack("!H", raw)[0]
    withdrawn, pos = _take(body, pos, wlen, "withdrawn routes")
    raw, pos = _take(body, pos, 2, "path attribute length")
    alen = struct.unpack("!H", raw)[0]
    abuf, pos = _take(body, pos, alen, "path attributes")
    attrs = attributes(abuf)
    u = {
        "withdrawn": bytes(withdrawn),
        "nlri": bytes(body[pos:]),
        "attrs": attrs,
        "announce": [],
        "withdraw": [],
        "nexthop": None,
    }
    if MP_REACH in attrs:
        mp = mp_reach(attrs[MP_REACH][1])
        if (mp["afi"], mp["safi"]) == (AFI_L2VPN, SAFI_EVPN):
            u["announce"] = evpn_nlri(mp["nlri"])
            u["nexthop"] = mp["nexthop"]
            u["mp_reach"] = mp
    if MP_UNREACH in attrs:
        mp = mp_unreach(attrs[MP_UNREACH][1])
        if (mp["afi"], mp["safi"]) == (AFI_L2VPN, SAFI_EVPN):
            u["withdraw"] = evpn_nlri(mp["nlri"])
    return u


def message(raw):
    """The body of one BGP message given with its 19-octet header (RFC 4271
    section 4.1), after checking marker, length and type 2 (UPDATE)."""
    if len(raw) < 19 or raw[:16] != b"\xff" * 16:
        raise WireError("no BGP marker")
    mlen, mtype = struct.unpack("!HB", raw[16:19])
    if mlen != len(raw):
        raise WireError("message length %d, have %d octets" % (mlen, len(raw)))
    if mtype != 2:
        raise WireError("message type %d, not UPDATE" % mtype)
    return raw[19:]
