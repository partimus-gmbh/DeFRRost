# SPDX-License-Identifier: ISC

# Copyright 2023 6WIND S.A.
# Authored by Farid Mihoub <farid.mihoub@6wind.com>
#
"""
BMP main module:
    - dissect monitoring messages in the way to get updated/withdrawed prefixes
    - log every message: Route Monitoring, Statistics Report, Peer Down,
      Peer Up, Initiation, Termination and Route Mirroring (RFC 7854 4,
      RFC 9069 5); unknown or unreadable messages are logged with their
      type and length
    - XXX: complete bgp message dissection
"""
import ipaddress
import json
import os
import struct
import sys

from datetime import datetime

from bgp.open import BGPOpen
from bgp.update import BGPUpdate
from bgp.update.rd import RouteDistinguisher


SEQ = 0
LOG_DIR = "/var/log/"
LOG_FILE = "/var/log/bmp.log"

IS_ADJ_RIB_OUT = 1 << 4
IS_AS_PATH = 1 << 5
IS_POST_POLICY = 1 << 6
IS_IPV6 = 1 << 7
IS_FILTERED = 1 << 7

if not os.path.exists(LOG_DIR):
    os.makedirs(LOG_DIR)


def bin2str_ipaddress(ip_bytes, is_ipv6=False):
    if is_ipv6:
        return str(ipaddress.IPv6Address(ip_bytes))
    return str(ipaddress.IPv4Address(ip_bytes[-4:]))


def log2file(logs, log_file):
    """
    XXX: extract the useful information and save it in a flat dictionnary
    """
    with open(log_file, "a") as f:
        f.write(json.dumps(logs) + "\n")


def timestamp_print(message, file=sys.stderr):
    """Helper function to timestamp_print messages with timestamps."""

    current_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    print(f"[{current_time}] {message}", file=file)


# ------------------------------------------------------------------------------
class BMPCodes:
    """
    XXX: complete the list, provide RFCs.
    """

    VERSION = 0x3

    BMP_MSG_TYPE_ROUTE_MONITORING = 0x00
    BMP_MSG_TYPE_STATISTICS_REPORT = 0x01
    BMP_MSG_TYPE_PEER_DOWN_NOTIFICATION = 0x02
    BMP_MSG_TYPE_PEER_UP_NOTIFICATION = 0x03
    BMP_MSG_TYPE_INITIATION = 0x04
    BMP_MSG_TYPE_TERMINATION = 0x05
    BMP_MSG_TYPE_ROUTE_MIRRORING = 0x06
    BMP_MSG_TYPE_ROUTE_POLICY = 0x64

    # initiation message types
    BMP_INIT_INFO_STRING = 0x00
    BMP_INIT_SYSTEM_DESCRIPTION = 0x01
    BMP_INIT_SYSTEM_NAME = 0x02
    BMP_INIT_VRF_TABLE_NAME = 0x03
    BMP_INIT_ADMIN_LABEL = 0x04

    # peer types
    BMP_PEER_GLOBAL_INSTANCE = 0x00
    BMP_PEER_RD_INSTANCE = 0x01
    BMP_PEER_LOCAL_INSTANCE = 0x02
    BMP_PEER_LOC_RIB_INSTANCE = 0x03

    # peer header flags
    BMP_PEER_FLAG_IPV6 = 0x80
    BMP_PEER_FLAG_POST_POLICY = 0x40
    BMP_PEER_FLAG_AS_PATH = 0x20
    BMP_PEER_FLAG_ADJ_RIB_OUT = 0x10

    # peer loc-rib flag
    BMP_PEER_FLAG_LOC_RIB = 0x80
    BMP_PEER_FLAG_LOC_RIB_RES = 0x7F

    # statistics type
    BMP_STAT_PREFIX_REJ = 0x00
    BMP_STAT_PREFIX_DUP = 0x01
    BMP_STAT_WITHDRAW_DUP = 0x02
    BMP_STAT_CLUSTER_LOOP = 0x03
    BMP_STAT_AS_LOOP = 0x04
    BMP_STAT_INV_ORIGINATOR = 0x05
    BMP_STAT_AS_CONFED_LOOP = 0x06
    BMP_STAT_ROUTES_ADJ_RIB_IN = 0x07
    BMP_STAT_ROUTES_LOC_RIB = 0x08
    BMP_STAT_ROUTES_PER_ADJ_RIB_IN = 0x09
    BMP_STAT_ROUTES_PER_LOC_RIB = 0x0A
    BMP_STAT_UPDATE_TREAT = 0x0B
    BMP_STAT_PREFIXES_TREAT = 0x0C
    BMP_STAT_DUPLICATE_UPDATE = 0x0D
    BMP_STAT_ROUTES_PRE_ADJ_RIB_OUT = 0x0E
    BMP_STAT_ROUTES_POST_ADJ_RIB_OUT = 0x0F
    BMP_STAT_ROUTES_PRE_PER_ADJ_RIB_OUT = 0x10
    BMP_STAT_ROUTES_POST_PER_ADJ_RIB_OUT = 0x11

    # peer down reason code
    BMP_PEER_DOWN_LOCAL_NOTIFY = 0x01
    BMP_PEER_DOWN_LOCAL_NO_NOTIFY = 0x02
    BMP_PEER_DOWN_REMOTE_NOTIFY = 0x03
    BMP_PEER_DOWN_REMOTE_NO_NOTIFY = 0x04
    BMP_PEER_DOWN_INFO_NO_LONGER = 0x05
    BMP_PEER_DOWN_SYSTEM_CLOSED = 0x06

    # termincation message types
    BMP_TERM_TYPE_STRING = 0x00
    BMP_TERM_TYPE_REASON = 0x01

    # termination reason code
    BMP_TERM_REASON_ADMIN_CLOSE = 0x00
    BMP_TERM_REASON_UNSPECIFIED = 0x01
    BMP_TERM_REASON_RESOURCES = 0x02
    BMP_TERM_REASON_REDUNDANT = 0x03
    BMP_TERM_REASON_PERM_CLOSE = 0x04

    # policy route tlv
    BMP_ROUTE_POLICY_TLV_VRF = 0x00
    BMP_ROUTE_POLICY_TLV_POLICY = 0x01
    BMP_ROUTE_POLICY_TLV_PRE_POLICY = 0x02
    BMP_ROUTE_POLICY_TLV_POST_POLICY = 0x03
    BMP_ROUTE_POLICY_TLV_STRING = 0x04


# ------------------------------------------------------------------------------
class BMPMsg:
    """
    XXX: should we move register_msg_type and look_msg_type
    to generic Type class.
    """

    TYPES = {}
    UNKNOWN_TYPE = None
    HDR_STR = "!BIB"
    MIN_LEN = struct.calcsize(HDR_STR)
    TYPES_STR = {
        BMPCodes.BMP_MSG_TYPE_INITIATION: "initiation",
        BMPCodes.BMP_MSG_TYPE_PEER_DOWN_NOTIFICATION: "peer down notification",
        BMPCodes.BMP_MSG_TYPE_PEER_UP_NOTIFICATION: "peer up notification",
        BMPCodes.BMP_MSG_TYPE_ROUTE_MONITORING: "route monitoring",
        BMPCodes.BMP_MSG_TYPE_STATISTICS_REPORT: "statistics report",
        BMPCodes.BMP_MSG_TYPE_TERMINATION: "termination",
        BMPCodes.BMP_MSG_TYPE_ROUTE_MIRRORING: "route mirroring",
        BMPCodes.BMP_MSG_TYPE_ROUTE_POLICY: "route policy",
    }

    @classmethod
    def register_msg_type(cls, msgtype):
        def _register_type(subcls):
            cls.TYPES[msgtype] = subcls
            return subcls

        return _register_type

    @classmethod
    def lookup_msg_type(cls, msgtype):
        return cls.TYPES.get(msgtype, cls.UNKNOWN_TYPE)

    @classmethod
    def dissect_header(cls, data):
        """
        0 1 2 3 4 5 6 7 8 1 2 3 4 5 6 7 8 1 2 3 4 5 6 7 8 1 2 3 4 5 6 7 8
        +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
        |    Version    |
        +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
        |                        Message Length                         |
        +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
        | Message Type  |
        +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
        """
        if len(data) < cls.MIN_LEN:
            pass
        else:
            _version, _len, _type = struct.unpack(cls.HDR_STR, data[0 : cls.MIN_LEN])
            return _version, _len, _type

    @classmethod
    def dissect(cls, data, log_file=None):
        global SEQ
        version, msglen, msgtype = cls.dissect_header(data)

        msg_data = data[cls.MIN_LEN : msglen]
        data = data[msglen:]

        if version != BMPCodes.VERSION:
            timestamp_print(
                f"Expected BMP version {BMPCodes.VERSION} but got version {version}."
            )
            logs = {
                "bmp_log_type": "malformed",
                "version": version,
                "msg_type": msgtype,
                "length": msglen,
                "error": "unknown BMP version",
            }
        else:
            logs = cls.dissect_body(msgtype, msglen, msg_data)

        logs["seq"] = SEQ
        log2file(logs, log_file if log_file else LOG_FILE)
        SEQ += 1

        return data

    @classmethod
    def dissect_body(cls, msgtype, msglen, msg_data):
        """The record of one message. A message the collector cannot read is
        logged with its type and length, it never ends the session."""
        msg_cls = cls.lookup_msg_type(msgtype)
        if msg_cls == cls.UNKNOWN_TYPE:
            timestamp_print(f"Got unknown message type {msgtype}")
            return {
                "bmp_log_type": "unknown",
                "msg_type": msgtype,
                "length": msglen,
            }

        timestamp_print(f"Got message type: {msg_cls}")

        msg_cls.MSG_LEN = msglen - cls.MIN_LEN
        try:
            return msg_cls.dissect(msg_data)
        except Exception as e:  # pylint: disable=broad-except
            timestamp_print(f"Malformed message type {msgtype}: {e!r}")
            return {
                "bmp_log_type": "malformed",
                "msg_type": msgtype,
                "length": msglen,
                "error": repr(e),
            }


# ------------------------------------------------------------------------------
def dissect_tlvs(data, decoders):
    """
    Split data into TLVs of a 2-byte type and a 2-byte length (RFC 7854 4.4,
    4.5, 4.7, 4.8). Each entry has the type and the length. decoders maps a
    type to a function of the value that returns the entry's other keys, or
    None if the value does not fit the type. A type without a decoder is
    marked unknown. Returns the entries and whether the data ends inside a
    TLV.
    """
    entries = []
    while data:
        if len(data) < 4:
            return entries, True
        tlv_type, tlv_len = struct.unpack_from("!HH", data)
        value = data[4 : 4 + tlv_len]
        if len(value) < tlv_len:
            return entries, True
        data = data[4 + tlv_len :]

        entry = {"type": tlv_type, "length": tlv_len}
        decoder = decoders.get(tlv_type)
        if decoder is None:
            entry["unknown"] = True
        else:
            fields = decoder(value)
            if fields is None:
                entry["malformed"] = True
            else:
                entry.update(fields)
        entries.append(entry)
    return entries, False


def decode_string(key):
    def _decode(value):
        return {key: value.decode("utf-8", "replace")}

    return _decode


def decode_bgp_pdu(value):
    """Type and length of a BGP PDU (RFC 4271 4.1), None if it is shorter
    than its header."""
    if len(value) < 19:
        return None
    bgp_length, bgp_type = struct.unpack_from("!HB", value, 16)
    return {"bgp_type": bgp_type, "bgp_length": bgp_length}


# ------------------------------------------------------------------------------
class BMPPerPeerMessage:
    """
    0 1 2 3 4 5 6 7 8 1 2 3 4 5 6 7 8 1 2 3 4 5 6 7 8 1 2 3 4 5 6 7 8
    +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    |   Peer Type   | Peer Flags    |
    +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    |                                                               |
    +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    |                Peer Address (16 bytes)                        |
    ~                                                               ~
    +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    |                          Peer AS                              |
    +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    |                         Peer BGP ID                           |
    +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    |                      Timestamp (seconds)                      |
    +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    |                    Timestamp (microseconds)                   |
    +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    """

    PEER_UNPACK_STR = "!BB8s16sI4sII"
    PEER_TYPE_STR = {
        BMPCodes.BMP_PEER_GLOBAL_INSTANCE: "global instance",
        BMPCodes.BMP_PEER_RD_INSTANCE: "route distinguisher instance",
        BMPCodes.BMP_PEER_LOCAL_INSTANCE: "local instance",
        BMPCodes.BMP_PEER_LOC_RIB_INSTANCE: "loc-rib instance",
    }

    @classmethod
    def dissect(cls, data, full=False):
        """The per-peer header's record. full adds the raw flags, and the
        address also for a Loc-RIB instance (RFC 9069 5.1: zero-filled)."""
        (
            peer_type,
            peer_flags,
            peer_distinguisher,
            peer_address,
            peer_asn,
            peer_bgp_id,
            timestamp_secs,
            timestamp_microsecs,
        ) = struct.unpack_from(cls.PEER_UNPACK_STR, data)

        msg = {"peer_type": cls.PEER_TYPE_STR[peer_type]}

        if peer_type == 0x03:
            msg["is_filtered"] = bool(peer_flags & IS_FILTERED)
            msg["policy"] = "loc-rib"
        else:
            # peer_flags = 0x0000 0000
            # ipv6, post-policy, as-path, adj-rib-out, reserverdx4
            is_adj_rib_out = bool(peer_flags & IS_ADJ_RIB_OUT)
            is_as_path = bool(peer_flags & IS_AS_PATH)
            is_post_policy = bool(peer_flags & IS_POST_POLICY)
            is_ipv6 = bool(peer_flags & IS_IPV6)
            msg["policy"] = "post-policy" if is_post_policy else "pre-policy"
            msg["ipv6"] = is_ipv6
            msg["peer_ip"] = bin2str_ipaddress(peer_address, is_ipv6)

        if full:
            msg["peer_flags"] = peer_flags
            if "peer_ip" not in msg:
                msg["peer_ip"] = bin2str_ipaddress(peer_address, any(peer_address[:12]))

        peer_bgp_id = bin2str_ipaddress(peer_bgp_id)
        timestamp = float(timestamp_secs) + timestamp_microsecs * (10**-6)

        data = data[struct.calcsize(cls.PEER_UNPACK_STR) :]
        msg.update(
            {
                "peer_distinguisher": str(RouteDistinguisher(peer_distinguisher)),
                "peer_asn": peer_asn,
                "peer_bgp_id": peer_bgp_id,
                "timestamp": str(datetime.fromtimestamp(timestamp)),
            }
        )

        return data, msg


# ------------------------------------------------------------------------------
@BMPMsg.register_msg_type(BMPCodes.BMP_MSG_TYPE_ROUTE_MONITORING)
class BMPRouteMonitoring(BMPPerPeerMessage):
    @classmethod
    def dissect(cls, data):
        data, peer_msg = super().dissect(data)
        data, update_msg = BGPUpdate.dissect(data)
        return {**peer_msg, **update_msg}


# ------------------------------------------------------------------------------
def decode_counter(value):
    if len(value) != 4:
        return None
    return {"value": struct.unpack("!I", value)[0]}


def decode_gauge(value):
    if len(value) != 8:
        return None
    return {"value": struct.unpack("!Q", value)[0]}


def decode_afi_safi_gauge(value):
    if len(value) != 11:
        return None
    afi, safi, gauge = struct.unpack("!HBQ", value)
    return {"afi": afi, "safi": safi, "value": gauge}


# ------------------------------------------------------------------------------
@BMPMsg.register_msg_type(BMPCodes.BMP_MSG_TYPE_STATISTICS_REPORT)
class BMPStatisticsReport(BMPPerPeerMessage):
    """
    RFC 7854 4.8, RFC 8671 6.2, RFC 9069 5.6. Following the per-peer header:

    0 1 2 3 4 5 6 7 8 1 2 3 4 5 6 7 8 1 2 3 4 5 6 7 8 1 2 3 4 5 6 7 8
    +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    |                        Stats Count                            |
    +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    |         Stat Type             |          Stat Len             |
    +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    |                        Stat Data                              |
    ~                                                               ~
    +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

    Types 0 to 6 and 11 to 13 are 32-bit counters, 7, 8, 14 and 15 64-bit
    gauges, 9, 10, 16 and 17 an AFI (2 bytes), a SAFI (1 byte) and a 64-bit
    gauge.
    """

    DECODERS = {
        **{t: decode_counter for t in (0, 1, 2, 3, 4, 5, 6, 11, 12, 13)},
        **{t: decode_gauge for t in (7, 8, 14, 15)},
        **{t: decode_afi_safi_gauge for t in (9, 10, 16, 17)},
    }

    @classmethod
    def dissect(cls, data):
        data, peer_msg = super().dissect(data, full=True)
        (count,) = struct.unpack_from("!I", data)
        stats, truncated = dissect_tlvs(data[4:], cls.DECODERS)

        msg = {
            **peer_msg,
            "bmp_log_type": "statistics",
            "stats_count": count,
            "stats": stats,
        }
        if truncated:
            msg["truncated"] = True
        return msg


# ------------------------------------------------------------------------------
@BMPMsg.register_msg_type(BMPCodes.BMP_MSG_TYPE_PEER_DOWN_NOTIFICATION)
class BMPPeerDownNotification(BMPPerPeerMessage):
    """
    0 1 2 3 4 5 6 7 8 1 2 3 4 5 6 7 8 1 2 3 4 5 6 7 8 1 2 3 4 5 6 7 8
    +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    |    Reason     |
    +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    |            Data (present if Reason = 1, 2 or 3)               |
    +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    """

    INFO_DECODERS = {
        BMPCodes.BMP_INIT_INFO_STRING: decode_string("string"),
        BMPCodes.BMP_INIT_VRF_TABLE_NAME: decode_string("vrf_table_name"),
    }

    @classmethod
    def dissect(cls, data):
        data, peer_msg = super().dissect(data)

        msg = {
            **peer_msg,
            **{
                "bmp_log_type": "peer down",
                "information": [],
            },
        }
        if not data:
            msg["truncated"] = True
            return msg

        reason = data[0]
        msg["reason"] = reason
        data = data[1:]

        if reason in (
            BMPCodes.BMP_PEER_DOWN_LOCAL_NOTIFY,
            BMPCodes.BMP_PEER_DOWN_REMOTE_NOTIFY,
        ):
            # a BGP NOTIFICATION (RFC 4271 4.5)
            if len(data) < 21:
                msg["truncated"] = True
                return msg
            (bgp_length, bgp_type, code, subcode) = struct.unpack_from(
                "!HBBB", data, 16
            )
            if bgp_length < 21 or len(data) < bgp_length:
                msg["truncated"] = True
                return msg
            msg["notification"] = {
                "bgp_type": bgp_type,
                "bgp_length": bgp_length,
                "code": code,
                "subcode": subcode,
                "data_length": bgp_length - 21,
            }
            data = data[bgp_length:]
        elif reason == BMPCodes.BMP_PEER_DOWN_LOCAL_NO_NOTIFY:
            # the FSM event code (RFC 4271 8.1), 0 if none applies
            if len(data) < 2:
                msg["truncated"] = True
                return msg
            (msg["fsm_event"],) = struct.unpack_from("!H", data)
            data = data[2:]
        elif reason == BMPCodes.BMP_PEER_DOWN_SYSTEM_CLOSED:
            # RFC 9069 5.3: Information TLVs
            msg["information"], truncated = dissect_tlvs(data, cls.INFO_DECODERS)
            if truncated:
                msg["truncated"] = True
            data = b""

        if data:
            msg["trailing_length"] = len(data)

        return msg


# ------------------------------------------------------------------------------
@BMPMsg.register_msg_type(BMPCodes.BMP_MSG_TYPE_PEER_UP_NOTIFICATION)
class BMPPeerUpNotification(BMPPerPeerMessage):
    """
    0 1 2 3 4 5 6 7 8 1 2 3 4 5 6 7 8 1 2 3 4 5 6 7 8 1 2 3 4 5 6 7 8
    +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    |                 Local Address (16 bytes)                      |
    +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    |          Local Port           |           Remote Port         |
    +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    |                    Sent OPEN Message                         #|
    ~                                                               ~
    +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    |                  Received OPEN Message                        |
    ~                                                               ~
    +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    """

    UNPACK_STR = "!16sHH"
    MIN_LEN = struct.calcsize(UNPACK_STR)
    MSG_LEN = None

    @classmethod
    def dissect(cls, data):
        data, peer_msg = super().dissect(data)

        (local_addr, local_port, remote_port) = struct.unpack_from(cls.UNPACK_STR, data)

        data = data[struct.calcsize(cls.UNPACK_STR) :]
        msg = {
            **peer_msg,
            **{
                "bmp_log_type": "peer up",
                "local_ip": bin2str_ipaddress(local_addr, peer_msg.get("ipv6")),
                "local_port": int(local_port),
                "remote_port": int(remote_port),
            },
        }
        for key in ("open_tx", "open_rx"):
            if len(data) < 19:
                msg["truncated"] = True
                return msg
            (bgp_length,) = struct.unpack_from("!H", data, 16)
            if bgp_length < 19 or len(data) < bgp_length:
                msg["truncated"] = True
                return msg
            _, msg[key] = BGPOpen.dissect(data[:bgp_length])
            data = data[bgp_length:]

        # RFC 7854 4.10, RFC 9069 5.2.1: Information TLVs
        msg["information"], truncated = dissect_tlvs(
            data, BMPPeerDownNotification.INFO_DECODERS
        )
        if truncated:
            msg["truncated"] = True

        return msg


# ------------------------------------------------------------------------------
@BMPMsg.register_msg_type(BMPCodes.BMP_MSG_TYPE_INITIATION)
class BMPInitiation:
    """
    0 1 2 3 4 5 6 7 8 1 2 3 4 5 6 7 8 1 2 3 4 5 6 7 8 1 2 3 4 5 6 7 8
    +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    |      Information Type         |        Information Length     |
    +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    |                   Information (variable)                      |
    ~                                                               ~
    +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    """

    TLV_STR = "!HH"
    MIN_LEN = struct.calcsize(TLV_STR)
    FIELD_TO_STR = {
        BMPCodes.BMP_INIT_INFO_STRING: "information",
        BMPCodes.BMP_INIT_ADMIN_LABEL: "admin_label",
        BMPCodes.BMP_INIT_SYSTEM_DESCRIPTION: "system_description",
        BMPCodes.BMP_INIT_SYSTEM_NAME: "system_name",
        BMPCodes.BMP_INIT_VRF_TABLE_NAME: "vrf_table_name",
    }

    @classmethod
    def dissect(cls, data):
        decoders = {t: decode_string(k) for t, k in cls.FIELD_TO_STR.items()}
        tlvs, truncated = dissect_tlvs(data, decoders)

        msg = {}
        for entry in tlvs:
            key = cls.FIELD_TO_STR.get(entry["type"])
            if key is None:
                msg.setdefault("unknown_tlvs", []).append(entry)
            else:
                msg[key] = entry[key]
        if truncated:
            msg["truncated"] = True

        return msg


# ------------------------------------------------------------------------------
@BMPMsg.register_msg_type(BMPCodes.BMP_MSG_TYPE_TERMINATION)
class BMPTermination:
    """
    RFC 7854 4.5. Following the common header, one or more of:

    0 1 2 3 4 5 6 7 8 1 2 3 4 5 6 7 8 1 2 3 4 5 6 7 8 1 2 3 4 5 6 7 8
    +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    |          Information Type     |       Information Length      |
    +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    |                 Information (variable)                        |
    ~                                                               ~
    +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    """

    REASON_STR = {
        BMPCodes.BMP_TERM_REASON_ADMIN_CLOSE: "session administratively closed",
        BMPCodes.BMP_TERM_REASON_UNSPECIFIED: "unspecified reason",
        BMPCodes.BMP_TERM_REASON_RESOURCES: "out of resources",
        BMPCodes.BMP_TERM_REASON_REDUNDANT: "redundant connection",
        BMPCodes.BMP_TERM_REASON_PERM_CLOSE: "session permanently administratively closed",
    }

    @classmethod
    def decode_reason(cls, value):
        if len(value) != 2:
            return None
        (reason,) = struct.unpack("!H", value)
        entry = {"reason": reason}
        if reason in cls.REASON_STR:
            entry["reason_name"] = cls.REASON_STR[reason]
        return entry

    @classmethod
    def dissect(cls, data):
        decoders = {
            BMPCodes.BMP_TERM_TYPE_STRING: decode_string("string"),
            BMPCodes.BMP_TERM_TYPE_REASON: cls.decode_reason,
        }
        msg = {"bmp_log_type": "termination"}
        msg["information"], truncated = dissect_tlvs(data, decoders)
        if truncated:
            msg["truncated"] = True
        return msg


# ------------------------------------------------------------------------------
@BMPMsg.register_msg_type(BMPCodes.BMP_MSG_TYPE_ROUTE_MIRRORING)
class BMPRouteMirroring(BMPPerPeerMessage):
    """
    RFC 7854 4.7. Following the per-peer header, TLVs: type 0 a BGP PDU,
    type 1 a 2-byte Information code.
    """

    TLV_BGP_MESSAGE = 0
    TLV_INFORMATION = 1

    CODE_STR = {
        0: "errored pdu",
        1: "messages lost",
    }

    @classmethod
    def decode_information(cls, value):
        if len(value) != 2:
            return None
        (code,) = struct.unpack("!H", value)
        entry = {"code": code}
        if code in cls.CODE_STR:
            entry["code_name"] = cls.CODE_STR[code]
        return entry

    @classmethod
    def dissect(cls, data):
        data, peer_msg = super().dissect(data, full=True)
        decoders = {
            cls.TLV_BGP_MESSAGE: decode_bgp_pdu,
            cls.TLV_INFORMATION: cls.decode_information,
        }
        msg = {**peer_msg, "bmp_log_type": "mirror"}
        msg["tlvs"], truncated = dissect_tlvs(data, decoders)
        if truncated:
            msg["truncated"] = True
        return msg


# ------------------------------------------------------------------------------
class BMPRoutePolicy:
    pass
