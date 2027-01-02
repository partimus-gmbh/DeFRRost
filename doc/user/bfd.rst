.. _bfd:

***
BFD
***

:abbr:`BFD (Bidirectional Forwarding Detection)` is:

  a protocol intended to detect faults in the bidirectional path between two
  forwarding engines, including interfaces, data link(s), and to the extent
  possible the forwarding engines themselves, with potentially very low
  latency.

  -- :rfc:`5880`

It is described and extended by the following RFCs:

* :rfc:`5880`
* :rfc:`5881`
* :rfc:`5882`
* :rfc:`5883`

Currently, there are two implementations of the BFD commands in FRR:

* :abbr:`PTM (Prescriptive Topology Manager)`: an external daemon which
  implements BFD;
* ``bfdd``: a BFD implementation that is able to talk with remote peers;

This document will focus on the later implementation: *bfdd*.


.. _bfd-starting:

Starting BFD
============

.. include:: config-include.rst

*bfdd* is a backend of *mgmtd*. *mgmtd* holds the configuration of
*bfdd*: the sessions, profiles and sbfd reflector entries of ``frr-bfd``
(:ref:`bfd-md-configuration`), the key chains they use, and the host and
logging settings. *mgmtd* reads it from :file:`frr.conf` and gives it
to *bfdd* every time *bfdd* connects, so *bfdd* restarted alone gets its
sessions back. *bfdd* reads no configuration file itself, ignores SIGHUP,
and keeps its own ``show``, ``clear`` and ``debug`` commands. Its own vty
takes no configuration line.

*bfdd* specific invocation options are described below. Common options
may also be specified (:ref:`common-invocation-options`).

.. program:: bfdd

.. option:: --dplaneaddr <type>:<address>[<:port>]

   Configure the distributed BFD data plane listening socket bind address.

   One would expect the data plane to run in the same machine as FRR, so
   the suggested configuration would be:

      --dplaneaddr unix:/var/run/frr/bfdd_dplane.sock

   Or using IPv4:

      --dplaneaddr ipv4:127.0.0.1

   Or using IPv6:

      --dplaneaddr ipv6:[::1]

   It is also possible to specify a port (for IPv4/IPv6 only):

     --dplaneaddr ipv6:[::1]:50701

   (if omitted the default port is ``50700``).

   It is also possible to operate in client mode (instead of listening for
   connections). To connect to a data plane server append the letter 'c' to
   the protocol, example:

     --dplaneaddr ipv4c:127.0.0.1

.. note::

   When using UNIX sockets don't forget to check the file permissions
   before attempting to use it.

.. warning::

   This is an internal, trusted interface.  Using UNIX sockets (with
   restrictive permissions) is strongly recommended.  When using IP sockets,
   you must ensure only the intended BFD data plane entity can connect.

.. warning::

   A session that authenticates is offloaded only to a data plane that
   declared ``BFDDP_CAP_SESSION_AUTH``, and only over a UNIX socket or a
   loopback address. Its keys would otherwise be written in the clear to a
   connection with no transport security and no peer authentication, where
   anyone on the path can read them and reuse them. Such a session falls
   back to the BFD daemon, which authenticates it as usual; ``bfdd`` logs
   the refusal.

.. option:: --vrfs <vrf-list>

   Configure which VRFs the BFD daemon will listen. By default BFD
   listens on all VRFs present in the system, including the default VRF.
   Default VRF must be specified as "default".

   For example:
      ``--vrfs public,vrf1,vrf2``

.. _bfd-commands:

.. _bfd-md-configuration:

BFD Configuration
=================

BFD is configured in the MD-CLI (:ref:`md-cli`) through the model
``frr-bfd``. Profiles and sbfd reflector entries are under
``/configure bfd``, the sessions of a VRF under the l3vpn of that VRF,
``/configure services l3vpn NAME bfd``. The l3vpn ``default`` holds the
sessions of the default VRF. An l3vpn's VRF is its ``vrf`` leaf, else its
name.

::

   edit-config exclusive
   /configure bfd profile "fast" detect-multiplier 4
   /configure bfd profile "fast" receive-interval 150
   /configure bfd profile "fast" transmit-interval 150
   /configure services l3vpn "default" bfd single-hop 192.168.0.1 "eth0" profile "fast"
   /configure services l3vpn "default" bfd multi-hop 192.168.0.2 192.168.0.3
   commit
   quit-config

A session entry is one BFD session, keyed as the session itself is:

``single-hop ADDRESS INTERFACE``
   A single hop session (:rfc:`5881`) to ADDRESS on INTERFACE. Every single
   hop session names its interface. ``source-address`` sets the local
   address, else the interface's first address of the family is used.

``multi-hop ADDRESS SOURCE-ADDRESS``
   A multi hop session (:rfc:`5883`) to ADDRESS from SOURCE-ADDRESS. A
   multi hop session takes no link-local address, neither as its peer nor
   as its source.

``sbfd NAME``
   A seamless BFD session (:ref:`sbfd`), named on the router: a name is
   unique over all l3vpns. ``source-address`` is the local address,
   ``initiator`` (``address`` and ``remote-discriminator``) or ``echo``
   chooses the mode, ``srv6`` (``source-address`` and up to six
   ``segment`` addresses, in their order) the SRv6 encapsulation. An echo
   session and an IPv4 initiator need ``srv6``. ``multi-hop true`` makes a
   multi hop session.

An address is never the unspecified address nor an IPv4-mapped IPv6
address: give the IPv4 address.

A session entry and a client (BGP, a static route, IS-IS, OSPF, PIM) that
ask for the same session share it. A client that names no interface (a
static route's gateway, for one) or no source address asks for a session
that matches every entry to that peer in the VRF. One peer address on two
interfaces of one VRF is then a limit: of two single hop entries to it,
one on each interface, the first takes the client's session and the
second holds no session. The second entry's state says so in
``no-session-reason`` (``another-entry-holds-it``) and has no
``local-discriminator``, and ``show bfd peers`` names the entry. It takes
a session of its own in the commit that removes the first entry.

``profile NAME`` names a profile of ``/configure bfd``. A session entry or
a BGP neighbor can name only a profile that exists, and a profile they
name cannot be deleted. The BFD of a static route, IS-IS, OSPF and PIM
name a profile by its name alone: a name that no profile has yet is
taken, and the session runs on the defaults until the profile exists.

Settings
--------

A profile and a session entry take the same settings. None of them has a
default in the model: a session runs with the value its entry sets, else
with the value of its profile, else with the default named below.

``admin-state enable|disable``
   ``disable`` sends 'administrative down' to the peer and keeps the
   session down. Default ``enable``.

``detect-multiplier (1-255)``
   Packets lost before the session is down. The larger of the local
   system's ``transmit-interval`` and the remote system's
   ``receive-interval``, times this value, is the detection time of the
   remote system. Default 3.

``receive-interval (10-4294967)``
   The minimum interval, in milliseconds, at which this system can receive
   control packets. Default 300.

``transmit-interval (10-4294967)``
   The minimum interval, in milliseconds, less jitter, at which this
   system wants to send control packets. Default 300.

``echo enabled true|false``
   Echo mode, single hop sessions only (:rfc:`5883` section 3 rules it out
   for multi hop sessions). Without distributed BFD, echo mode works only
   with FRR on the other end. Raise ``transmit-interval`` with it to save
   bandwidth. Default false.

``echo transmit-interval (10-4294967)``
   The minimum interval, in milliseconds, at which this system wants to
   send echo packets. Default 50.

``echo receive-interval <0|(10-4294967)>``
   The minimum interval, in milliseconds, at which this system can receive
   echo packets, 0 for none. Default 50.

``demand-mode true|false``
   Asks the peer to stop sending control packets periodically: the path is
   then checked only by a Poll Sequence, which starts when the contents of
   a control packet would change. Nothing starts one on its own, so demand
   mode on both ends without echo mode can leave a failed path unnoticed.
   Pair it with echo mode, or make sure something else checks the path.
   Default false.

``passive true|false``
   The session does not start the connection: it waits for a control
   packet of the peer before it replies. Useful on the central node of a
   star network. Default false.

``minimum-ttl (1-254)``
   Multi hop sessions only: the minimum TTL of a control packet that is
   received. Default 254: one hop between the two systems.

``log-session-changes true|false``
   Logs the session's transitions into and out of Up. Default false.

``authentication key-chain NAME``
   The key chain (``/configure key-chains key-chain NAME`` of the MD-CLI,
   :ref:`md-cli`) whose keys authenticate the session's packets. The key
   chain must exist and cannot be deleted while a profile or a session
   entry names it. A chain of the classic ``key chain`` commands cannot be
   named. The following ``algorithm`` values are supported:

   - ``cleartext``: Simple Password authentication.
   - ``sha-1``: Keyed SHA1 as RFC 5880 Section 6.7.4 describes. Use this
     to interoperate with other BFD implementations.
   - ``hmac-sha-1``: Keyed SHA1 computed as an HMAC-SHA1 over the packet.
     It only interoperates with FRR using ``hmac-sha-1``.

   A key is used only if its ``algorithm`` is one of those, and if its
   ``key-string`` is within the length RFC 5880 allows: 1 to 16 bytes for
   clear text, up to 20 bytes for keyed SHA1.

   A session whose key chain holds no usable key stays down. It is not
   brought up unauthenticated, since that would leave the link
   unprotected while the configuration says otherwise. ``show bfd peer``
   distinguishes the two: authentication is reported as enabled once a
   key is in effect, and as configured when only the key chain is.

   The key chain and ``meticulous`` come from one layer: the session
   entry's where it sets the key chain, else the profile's. S-BFD sessions
   take no authentication.

``authentication meticulous true|false``
   Meticulous keyed SHA1 when the key chain's algorithm is ``sha-1`` or
   ``hmac-sha-1``. Needs ``key-chain`` in the same layer.

A change of a profile reaches every session that uses it without taking
the session down.

sbfd reflector entries
----------------------

``/configure bfd sbfd-reflector FIRST last-discriminator LAST`` answers
S-BFD initiators for the discriminators FIRST to LAST, a single
discriminator where both are equal. Two entries do not overlap.

Show Commands
-------------

.. clicmd:: show bfd [vrf NAME] peers [json]

    Show all configured BFD peers information and current status.

.. clicmd:: show bfd [vrf NAME] peer <WORD|<A.B.C.D|X:X::X:X> [{multihop|local-address <A.B.C.D|X:X::X:X>|interface IFNAME}]> [json]

    Show status for a specific BFD peer.

.. clicmd:: show bfd [vrf NAME] peers brief [json]

    Show all configured BFD peers information and current status in brief.

.. clicmd:: show bfd distributed

   Show the BFD data plane (distributed BFD) statistics.

The state of every session, of those other daemons ask for as well, is
the list ``session`` of ``frr-bfd``:
``show mgmt get-data /frr-bfd:bfd/session``.


.. _bfd-client-values:

Values of the Sessions Other Daemons Ask For
--------------------------------------------

A daemon that asks ``bfdd`` for a session (BGP, IS-IS, OSPF, PIM, static
routes) sends its detect multiplier, receive interval and transmit
interval with it. A value the daemon sets runs the session. A value it
leaves unset takes the value of the profile the daemon names, else the
default.

``bgpd --model`` says of each value whether a neighbor, its group
or another layer sets it: ``detect-multiplier 3`` under a profile of 5
runs 3. The other daemons do not say it, and a value equal to the
default counts as unset for them: their sessions take the profile's
value there.

.. _bfd-isis-peer-config:

IS-IS BFD Configuration
-----------------------

The following commands are available inside the interface configuration node.

.. clicmd:: isis bfd

   Listen for BFD events on peers created on the interface. Every time
   a new neighbor is found a BFD peer is created to monitor the link
   status for fast convergence.

   A BFD session is created for each IS-IS adjacency on the interface. If IPv6
   is enabled on the circuit, FRR uses an IPv6 link-local address for the
   session; otherwise, if IPv4 is enabled, it uses IPv4. If IPv6 addresses are
   not yet available, FRR waits for them instead of falling back to IPv4.

.. clicmd:: isis bfd profile BFDPROF

   Use a BFD profile BFDPROF as provided in the BFD configuration.


.. _bfd-openfabric-peer-config:

OpenFabric BFD Configuration
----------------------------

The following command is available inside the interface configuration node.

.. clicmd:: openfabric bfd

   Enable BFD monitoring for OpenFabric adjacencies on the interface. A BFD
   session is created for each adjacency to monitor the link and provide fast
   failure detection. If IPv6 is enabled on the circuit, FRR uses an IPv6
   link-local address for the session; otherwise, if IPv4 is enabled, it uses
   IPv4. If IPv6 addresses are not yet available, FRR waits for them instead of
   falling back to IPv4.


.. _bfd-ospf-peer-config:

OSPF BFD Configuration
----------------------

The following commands are available inside the interface configuration node.

.. clicmd:: ip ospf bfd [multiplier min-rx-int min-tx-int] [quick]

   Listen for BFD events on peers created on the interface. Every time
   a new neighbor is found a BFD peer is created to monitor the link
   status for fast convergence.
   If the quick option is enabled, the BFD session is kept active even after the
   OSPF neighbor is removed. When BFD detects the peer again, OSPF can re-add the
   neighbor immediately (before learning the router ID) and drive a faster
   adjacency bring-up.

.. clicmd:: ip ospf bfd profile BFDPROF

   Applies the BFD profile to the sessions it creates or that already exist.
   Only takes effect if ``ip ospf bfd`` command is also present.


.. _bfd-ospf6-peer-config:

OSPF6 BFD Configuration
-----------------------

The following commands are available inside the interface configuration node.

.. clicmd:: ipv6 ospf6 bfd [profile BFDPROF]

   Listen for BFD events on peers created on the interface. Every time
   a new neighbor is found a BFD peer is created to monitor the link
   status for fast convergence.

   Optionally uses the BFD profile ``BFDPROF`` in the created sessions under
   that interface.


.. _bfd-pim-peer-config:

PIM BFD Configuration
---------------------

The following commands are available inside the interface configuration node.

.. clicmd:: ip pim bfd [profile BFDPROF]

   Listen for BFD events on peers created on the interface. Every time
   a new neighbor is found a BFD peer is created to monitor the link
   status for fast convergence.

   Optionally uses the BFD profile ``BFDPROF`` in the created sessions under
   that interface.


.. _bfd-static-peer-config:

BFD Static Route Monitoring Configuration
-----------------------------------------

A monitored static route conditions the installation to the RIB on the
BFD session running state: when BFD session is up the route is installed
to RIB, but when the BFD session is down it is removed from the RIB.

A static route of ``frr-static`` (:ref:`static-route-commands`) is
monitored through the gateway's ``bfd`` container. Its ``profile`` names a
profile of ``frr-bfd`` (:ref:`bfd-md-configuration`) that must exist.

The tuple of a monitored gateway is the VRF of its next hop (an l3vpn's
routes that leak into another l3vpn's VRF count there), its address,
single hop or multi-hop, its ``source-address`` and, for a single-hop
session, its interface. Gateways of equal tuples are one BFD session: a
commit that gives them two values of ``profile`` is refused, naming both
routes. Two tuples that differ only where one gateway leaves a field
unset (the gateway without interface beside the same gateway on
``eth0``, or without ``source-address`` beside one with a source) are
refused too, whatever their settings: bfdd could find either one's
session for the other. The text names both routes and says which field
is unset on which. A field set to two values makes two sessions: one
link-local gateway on two interfaces may have two settings, and so may
a single-hop session beside a multi-hop one or two sources.

The rule does not see a session that another daemon or a configured
entry of ``frr-bfd`` shares: it runs with the entry's settings, or with
the most demanding of its clients' values.

A registration that names no interface or no source address is bound by
bfdd to whichever session of the peer matches it. Beside other sessions
of the same peer this is a limit:

- Two static routes that monitor one gateway on one interface with two
  different ``source-address`` values end on one session of bfdd when an
  entry of ``frr-bfd`` for that peer has no source address. Removing one
  route then ends the other route's registration.
- A gateway without interface, beside sessions of the same peer on two
  interfaces, can be deregistered from another session than the one it
  was bound to. Its registration on the first one stays.

Give every monitored gateway of a static route its interface and its
``source-address`` when ``frr-bfd`` or another daemon holds sessions for
the same peer, or monitor that peer from one place only.

The static routes when uninstalled will no longer show up in the output of
the command ``show ip route`` or ``show ipv6 route``, instead we must use the
BFD static route show command to see these monitored route status.

.. clicmd:: show bfd static route [json]

   Show all monitored static routes and their status.

   Example output:

   ::

      Showing BFD monitored static routes:

        Route groups:
          rtg1 peer 172.16.0.1 (status: uninstalled):
              2001:db8::100/128

      Next hops:
        VRF default IPv4 Unicast:
            192.168.100.0/24 peer 172.16.0.1 (status: uninstalled)

        VRF default IPv4 Multicast:

        VRF default IPv6 Unicast:

.. _bfd-configuration:

Configuration
=============

Before a daemon such as BGP asks ``bfdd`` for a session, nothing needs to
be configured in BFD: a session entry is for a session ``bfdd`` runs on
its own, a profile for settings the entries and the daemons share. Here
is an example, in one commit of the MD-CLI: a profile ``fast``, a session
with it, a session with it and its own receive interval, a multi hop
session that is administratively down, a session in the VRF ``foo`` (its
l3vpn is named after it), and a session with its own timers.

::

   edit-config exclusive
   /configure bfd profile "fast" receive-interval 150
   /configure bfd profile "fast" transmit-interval 150
   /configure services l3vpn "default" bfd single-hop 192.168.0.6 "eth0" profile "fast"
   /configure services l3vpn "default" bfd single-hop 192.168.0.7 "eth0" profile "fast"
   /configure services l3vpn "default" bfd single-hop 192.168.0.7 "eth0" receive-interval 500
   /configure services l3vpn "default" bfd multi-hop 192.168.0.2 192.168.0.3 admin-state disable
   /configure services l3vpn "foo" bfd single-hop 192.168.0.3 "eth1"
   /configure services l3vpn "default" bfd single-hop 192.168.0.4 "eth0" detect-multiplier 50
   /configure services l3vpn "default" bfd single-hop 192.168.0.4 "eth0" receive-interval 60000
   /configure services l3vpn "default" bfd single-hop 192.168.0.4 "eth0" transmit-interval 3000
   commit
   quit-config

``info /configure bfd`` and ``info /configure services`` show it. A
session goes with its entry:

::

   edit-config exclusive
   delete /configure services l3vpn "foo" bfd single-hop 192.168.0.3 "eth1"
   commit
   quit-config


.. _bfd-status:

Status
======

You can inspect the current BFD peer status with the following commands:

::

   frr# show bfd peers
   BFD Peers:
        peer 192.168.0.1 local-address 192.168.0.2 vrf default interface veth1
                ID: 1
                Remote ID: 0
                Active mode
                Status: down
                Downtime: 5 second(s)
                Diagnostics: ok
                Remote diagnostics: ok
                Peer Type: configured
                RTT min/avg/max: 0/0/0 usec
                Profile: myprofile
                Local timers:
                        Detect-multiplier: 3
                        Receive interval: 300ms
                        Transmission interval: 300ms
                        Transmission interval (actual with jitter): 970ms
                        Detection timeout: 3000ms
                        Echo receive interval: 50ms
                        Echo transmission interval: disabled
                Remote timers:
                        Detect-multiplier: 3
                        Receive interval: 1000ms
                        Transmission interval: 1000ms
                        Echo receive interval: disabled

        peer 192.168.0.2 local-address 192.168.0.1 vrf default interface veth0
                ID: 2
                Remote ID: 0
                Active mode
                Status: down
                Downtime: 5 second(s)
                Diagnostics: ok
                Remote diagnostics: ok
                Peer Type: configured
                RTT min/avg/max: 0/0/0 usec
                Profile: myprofile
                Local timers:
                        Detect-multiplier: 3
                        Receive interval: 300ms
                        Transmission interval: 300ms
                        Transmission interval (actual with jitter): 790ms
                        Detection timeout: 3000ms
                        Echo receive interval: 50ms
                        Echo transmission interval: disabled
                Remote timers:
                        Detect-multiplier: 3
                        Receive interval: 1000ms
                        Transmission interval: 1000ms
                        Echo receive interval: disabled

   frr# show bfd peer 192.168.0.2
   BFD Peer:
        peer 192.168.0.2 local-address 192.168.0.1 vrf default interface veth0
                ID: 2
                Remote ID: 0
                Active mode
                Status: down
                Downtime: 5 second(s)
                Diagnostics: ok
                Remote diagnostics: ok
                Peer Type: configured
                RTT min/avg/max: 0/0/0 usec
                Profile: myprofile
                Local timers:
                        Detect-multiplier: 3
                        Receive interval: 300ms
                        Transmission interval: 300ms
                        Transmission interval (actual with jitter): 790ms
                        Detection timeout: 3000ms
                        Echo receive interval: 50ms
                        Echo transmission interval: disabled
                Remote timers:
                        Detect-multiplier: 3
                        Receive interval: 1000ms
                        Transmission interval: 1000ms
                        Echo receive interval: disabled

   frr# show bfd peer 192.168.0.2 json
   {
     "multihop":false,
     "peer":"192.168.0.2",
     "local":"192.168.0.1",
     "vrf":"default",
     "interface":"veth0",
     "authentication":{
       "enabled":false,
       "configured":false
     },
     "id":2,
     "remote-id":0,
     "passive-mode":false,
     "log-session-changes":false,
     "status":"down",
     "downtime":5,
     "diagnostic":"ok",
     "remote-diagnostic":"ok",
     "type":"configured",
     "profile":"myprofile",
     "receive-interval":300,
     "transmit-interval":300,
     "transmit-interval-actual":790,
     "detection-timeout":3000,
     "echo-receive-interval":50,
     "echo-transmit-interval":0,
     "detect-multiplier":3,
     "remote-receive-interval":1000,
     "remote-transmit-interval":1000,
     "remote-echo-receive-interval":0,
     "remote-detect-multiplier":3,
     "rtt-min":0,
     "rtt-avg":0,
     "rtt-max":0
   }

If you are running IPV4 BFD Echo, on a Linux platform, we also
calculate round trip time for the packets.  We display minimum,
average and maximum time it took to receive the looped Echo packets
in the RTT fields.

You can inspect the current BFD peer status in brief with the following commands:

::

   frr# show bfd peers brief
   Session count: 2
   SessionId  LocalAddress                             PeerAddress                             Status          Profile
   =========  ============                             ===========                             ======          =======
   1          192.168.0.2                              192.168.0.1                             down            myprofile
   2          192.168.0.1                              192.168.0.2                             down            myprofile

   frr# show bfd peers brief json
   [
     {
       "id":1,
       "local":"192.168.0.2",
       "peer":"192.168.0.1",
       "status":"down",
       "profile":"myprofile"
     },
     {
       "id":2,
       "local":"192.168.0.1",
       "peer":"192.168.0.2",
       "status":"down",
       "profile":"myprofile"
     }
   ]


You can also inspect peer session counters with the following commands:

::

   frr# show bfd peers counters
   BFD Peers:
        peer 192.168.2.1 interface r2-eth2
                Control packet input: 28 packets
                Control packet output: 28 packets
                Echo packet input: 0 packets
                Echo packet output: 0 packets
                Session up events: 1
                Session down events: 0
                Zebra notifications: 2
                Rx fail packet: 0

        peer 192.168.0.1
                Control packet input: 54 packets
                Control packet output: 103 packets
                Echo packet input: 965 packets
                Echo packet output: 966 packets
                Session up events: 1
                Session down events: 0
                Zebra notifications: 4
                Rx fail packet: 0

   frr# show bfd peer 192.168.0.1 counters
        peer 192.168.0.1
                Control packet input: 126 packets
                Control packet output: 247 packets
                Echo packet input: 2409 packets
                Echo packet output: 2410 packets
                Session up events: 1
                Session down events: 0
                Zebra notifications: 4
                Rx fail packet: 0

   frr# show bfd peer 192.168.0.1 counters json
   {"multihop":false,"peer":"192.168.0.1","control-packet-input":348,"control-packet-output":685,"echo-packet-input":6815,"echo-packet-output":6816,"session-up":1,"session-down":0,"zebra-notifications":4}

You can also clear packet counters per session with the following commands, only the packet counters will be reset:

::

   frr# clear bfd peers counters

   frr# show bfd peers counters
   BFD Peers:
        peer 192.168.2.1 interface r2-eth2
                Control packet input: 0 packets
                Control packet output: 0 packets
                Echo packet input: 0 packets
                Echo packet output: 0 packets
                Session up events: 1
                Session down events: 0
                Zebra notifications: 2
                Rx fail packet: 0

        peer 192.168.0.1
                Control packet input: 0 packets
                Control packet output: 0 packets
                Echo packet input: 0 packets
                Echo packet output: 0 packets
                Session up events: 1
                Session down events: 0
                Zebra notifications: 4
                Rx fail packet: 0


.. _bfd-distributed:

Distributed BFD
===============

The distributed BFD is the separation of the BFD protocol control plane from
the data plane. FRR implements its own BFD data plane protocol so vendors can
study and include it in their own software/hardware without having to modify
the FRR source code. The protocol definitions can be found at
``bfdd/bfddp_packet.h`` header (or the installed
``/usr/include/frr/bfdd/bfddp_packet.h``).

To use this feature the BFD daemon needs to be started using the command line
option :option:`--dplaneaddr`. When operating using this option the BFD daemon
will not attempt to establish BFD sessions, but it will offload all its work to
the data plane that is (or will be) connected. Data plane reconnection is also
supported.

The BFD data plane will be responsible for:

* Sending/receiving the BFD protocol control/echo packets

* Notifying BFD sessions state changes

* Keeping the number of packets/bytes received/transmitted per session

The BFD daemon does not listen for BFD packets in this mode, the echo port
included. A BFD daemon peer addresses its IPv6 echo packets to this system
rather than to itself, so returning them is also the data plane's job.


The FRR BFD daemon will be responsible for:

* Adding/updating BFD session settings

* Asking for BFD session counters

* Redistributing the state changes to the integrated protocols (``bgpd``,
  ``ospfd`` etc...)


A data plane may declare optional features it supports by sending a
``BFD_DP_CAPABILITIES`` message, ideally as the first message on the
connection. A session that needs a feature the data plane has not declared is
not offloaded and the BFD daemon runs it itself. A data plane that never sends
the message is treated as supporting none of them. The features are:

* ``BFDDP_CAP_SESSION_AUTH``: authenticates sessions with the keys the BFD
  daemon sends. Without it a session configured with an authentication key
  chain stays in the BFD daemon.

* ``BFDDP_CAP_AUTH_RFC_SHA1``: computes keyed SHA1 as RFC 5880 Section 6.7.4
  describes for keys flagged ``BFDDP_AUTH_KEY_RFC_SHA1``. Without it a
  session whose key chain holds a ``sha-1`` key stays in the BFD daemon.

BFD daemon will also keep record of data plane communication statistics with
the command :clicmd:`show bfd distributed`.

Sample output:

::

   frr# show bfd distributed
               Data plane
               ==========
          File descriptor: 16
             Capabilities: 0x1
              Input bytes: 1296
         Input bytes peak: 72
           Input messages: 42
      Input current usage: 0
             Output bytes: 568
        Output bytes peak: 136
          Output messages: 19
       Output full events: 0
     Output current usage: 0


.. _bfd-debugging:

BFD authentication overview
===========================

Bidirectional Forwarding Detection (BFD) authentication ensures that
BFD sessions are only established between trusted routers. This is
accomplished by using a keychain to store authentication keys. The
configuration involves creating a keychain, defining one or more keys
with a key string (password), and specifying an authentication algorithm.

There are two primary methods to apply
this authentication:

    Session Application: The keychain is named by a session entry.

    Profile-based Application: The keychain is named by a BFD profile,
    which one or more session entries name. This allows for more
    scalable and manageable configurations.

Possible example is a simple cryptographic algorithm, which means
the key string is sent in clear text and will be visible in packet
captures (e.g., using tcpdump).

BFD authentication configuration
================================

Here are two examples demonstrating how to configure BFD authentication with a
keychain.

Example 1: Applying Authentication via a Profile

This method uses a BFD profile, which is useful for applying the same
authentication settings to multiple sessions.

Define the key chain and its key, a BFD profile that names the key chain,
and a session with the profile, in the MD-CLI:

::

   edit-config exclusive
   /configure key-chains key-chain K0 key 0 algorithm cleartext
   /configure key-chains key-chain K0 key 0 key-string secret123456
   /configure bfd profile "P0" authentication key-chain "K0"
   /configure services l3vpn "default" bfd single-hop 10.0.1.2 "eth-rt2" profile "P0"
   commit
   quit-config

Example 2: Applying Keyed SHA1 Authentication via a Profile

This method uses a BFD profile, which is useful for applying the same
keyed SHA1 authentication settings to multiple sessions.

Define the key chain with a ``sha-1`` key, the profile and the session as
in example 1:

::

   /configure key-chains key-chain K0 key 0 algorithm sha-1
   /configure key-chains key-chain K0 key 0 key-string secret123456

``authentication meticulous true`` in the profile makes it meticulous keyed
SHA1.

Debugging
=========

By default only informational, warning and errors messages are going to be
displayed. If you want to get debug messages and other diagnostics then make
sure you have `debugging` level enabled:

::

   edit-config exclusive
   /configure system logging file path /var/log/frr/frr.log
   /configure system logging file severity debug
   /configure system logging syslog severity debug
   commit

You may also fine tune the debug messages by selecting one or more of the
debug levels:

.. clicmd:: debug bfd distributed

   Toggle BFD data plane (distributed BFD) debugging.

   Activates the following debug messages:

   * Data plane received / send messages
   * Connection events

.. clicmd:: debug bfd network

   Toggle network events: show messages about socket failures and unexpected
   BFD messages that may not belong to registered peers.

.. clicmd:: debug bfd peer

   Toggle peer event log messages: show messages about peer creation/removal
   and state changes.

.. clicmd:: debug bfd zebra

   Toggle zebra message events: show messages about interfaces, local
   addresses, VRF and daemon peer registrations.
