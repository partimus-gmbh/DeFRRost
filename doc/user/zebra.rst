.. _zebra:

*****
Zebra
*****

*zebra* is an IP routing manager. It provides kernel routing
table updates, interface lookups, and redistribution of routes between
different routing protocols.

.. _invoking-zebra:

Invoking zebra
==============

Besides the common invocation options (:ref:`common-invocation-options`), the
*zebra* specific invocation options are listed below.

.. program:: zebra

.. option:: -b, --batch

   Runs in batch mode. *zebra* parses configuration file and terminates
   immediately.

.. option:: -K [TIME], --graceful_restart [TIME]

   If this option is specified, the graceful restart time is TIME seconds, 500
   if no time is given. Zebra, when started, will read in routes. Those routes
   that Zebra identifies that it was the originator of will be swept in TIME
   seconds. Without the option they are swept immediately.

   The time may be attached or be the next word: ``-K120``, ``-K 120``,
   ``--graceful_restart=120`` and ``--graceful_restart 120`` are the same.

   A daemon that redistributes routes keeps announcing them over a restart of
   Zebra. A route that is not there any more is withdrawn when the sweep is done,
   and not earlier than 10 seconds behind the start of Zebra, also without the
   option: the other daemons have that time to connect again and to add their
   routes.

.. option:: -a, --allow_delete

   Allow other processes to delete zebra routes. This option enables zebra to
   accept route deletion requests from external processes. The setting
   ``allow-external-route-update`` does the same: zebra accepts such changes
   when the option or the setting asks for it, so the setting cannot turn off
   what the option turned on.

.. option:: -r, --retain

   When program terminates, do not flush routes installed by *zebra* from the
   kernel. The entries of EVPN, those of remote MAC addresses in the bridges and
   the VXLAN devices, are not retained.

.. option:: -e X, --ecmp X

   Run zebra with a limited ecmp ability compared to what it is compiled to.
   If you are running zebra on hardware limited functionality you can
   force zebra to limit the maximum ecmp allowed to X.  This number
   is bounded by what you compiled FRR with as the maximum number.

.. option:: -z <path_to_socket>, --socket <path_to_socket>

   If this option is supplied on the cli, the path to the zebra
   control socket(zapi), is used.  This option overrides a -N <namespace>
   option if handed to it on the cli.

.. option:: --v6-rr-semantics

   The linux kernel is receiving the ability to use the same route
   replacement semantics for v6 that v4 uses.  If you are using a
   kernel that supports this functionality then run *Zebra* with this
   option and we will use Route Replace Semantics instead of delete
   than add.

.. option:: --routing-table <tableno>

   Specify which kernel routing table *Zebra* should communicate with.
   If this option is not specified the default table (RT_TABLE_MAIN) is
   used.

.. option:: --asic-offload=[notify_on_offload|notify_on_ack]

   The linux kernel has the ability to use asic-offload ( see switchdev
   development ).  When the operator knows that FRR will be working in
   this way, allow them to specify this with FRR.  At this point this
   code only supports asynchronous notification of the offload state.
   In other words the initial ACK received for linux kernel installation
   does not give zebra any data about what the state of the offload
   is.  This option takes the optional parameters notify_on_offload
   or notify_on_ack.  This signals to zebra to notify upper level
   protocols about route installation/update on ack received from
   the linux kernel or from offload notification.


.. option:: -s <SIZE>, --nl-bufsize <SIZE>

   Set the receive buffer size of zebra's netlink sockets to SIZE bytes.
   The default is 90000000, which is also what the packaged
   ``/etc/frr/daemons`` passes. A SIZE below 4194304 is taken with a
   warning, 0 leaves the sockets the kernel's own default size
   (``net.core.rmem_default``). zebra does not start with a SIZE that is no
   number or is above 2147483647. ``show zebra`` shows the size zebra asked
   for.

   The buffer holds the kernel's messages that zebra has not read yet, and
   takes memory only while messages wait in it. When a burst overruns it,
   for example many MAC addresses, neighbors or routes that change at once,
   the kernel drops events and does not send them again. zebra then logs
   ``lost events of the kernel`` and stops, and reads the kernel's state
   anew when it is started again. Use a larger SIZE when that happens.

   zebra may exceed the kernel's limit ``net.core.rmem_max`` because it has
   the capability ``CAP_NET_ADMIN``. Without it, for example in an
   unprivileged container, the kernel silently cuts the size to that limit, and the limit has to be raised with
   sysctl. The kernel reserves twice the size for its own bookkeeping, so
   ``ss -A netlink -p -m`` shows double the value (``rb``).

.. option:: --v6-with-v4-nexthops

   Signal to zebra that v6 routes with v4 nexthops are accepted
   by the underlying dataplane.  This will be communicated to
   the upper level daemons that can install v6 routes with v4
   nexthops.

.. option:: --nexthop-weight-16-bit

   Use 16 bit nexthop weights instead of 8 bit weights. This option
   allows for more granular control over nexthop load balancing when
   using ECMP routes.  The underlying dataplane must support 16 bit
   weighted ECMP nexthop groups.

   Weighted values for either the 8 bit or the 16 bit choices are
   scaled to ratios based upon the relative weights of the nexthops.
   8 bit values are scaled to a range of 1-254 and 16 bit values are
   scaled to a range of 1-65534.

.. _interface-commands:

Configuration Addresses behaviour
=================================

At startup, *Zebra* will first discover the underlying networking objects
from the operating system. This includes interfaces, addresses of
interfaces, static routes, etc. Then it gets its configuration, including
its own interface addresses, static routes, etc., from :file:`frr.conf`
through *mgmtd*: *zebra* reads no configuration file of its own. All this
information comprises the operational context from *Zebra*. But
configuration context from *Zebra* will remain the same as the one from
:file:`frr.conf`. As an example, executing the following
:clicmd:`show running-config` will reflect what was in :file:`frr.conf`.
In a similar way, networking objects that are configured outside of the
*Zebra* like *iproute2* will not impact the configuration context from
*Zebra*. This behaviour permits you to continue saving your own config
file, and decide what is really to be pushed on the config file, and what
is dependent on the underlying system.
Note that inversely, from *Zebra*, you will not be able to delete networking
objects that were previously configured outside of *Zebra*.


Interface Commands
==================

.. _standard-commands:

Standard Commands
-----------------


.. clicmd:: interface IFNAME

   Configure an interface. ``no interface IFNAME`` removes everything
   configured for the interface, in every daemon, as if each of its
   commands were removed on its own: an address FRR configured leaves the
   kernel, a setting returns to its default. An interface the kernel has
   stays and keeps working without that configuration, and FRR forgets it
   when it leaves the kernel. An interface the kernel does not have is
   removed. Configuration a daemon keeps outside of the YANG model (the
   interface commands of ospfd, ospf6d and pbrd) stays.

.. clicmd:: interface IFNAME vrf VRF

   Configure interface in a specific VRF. Depending on the VRF backend,
   specifying the VRF explicitly is optional. In those cases, interface VRF
   information will also be omitted from ``show running-config`` even when
   it was given when configuring the interface. In any case, specifying a
   VRF does not configure the VRF used by the kernel interface. It merely
   helps identifying the right kernel interface.

.. clicmd:: shutdown
   :daemon: zebra

   Up or down the current interface. The link is set down once: at once if it is
   up, otherwise the first time that it is up, whoever sets it up. That is also so
   if the device does not exist yet. Who sets the link up after that, for example
   with ``ip link set up``, is not overruled. A device that is deleted and made
   again, one that is renamed to the name of the interface, and a restart of zebra
   begin anew: the link is set down the next time that it is up.


.. clicmd:: ip address ADDRESS/PREFIX

.. clicmd:: ipv6 address ADDRESS/PREFIX



   Set the IPv4 or IPv6 address/prefix for the interface.


.. clicmd:: ip address LOCAL-ADDR peer PEER-ADDR/PREFIX


   Configure an IPv4 Point-to-Point address on the interface. (The concept of
   PtP addressing does not exist for IPv6.)

   ``local-addr`` has no subnet mask since the local side in PtP addressing is
   always a single (/32) address. ``peer-addr/prefix`` can be an arbitrary subnet
   behind the other end of the link (or even on the link in Point-to-Multipoint
   setups), though generally /32s are used.

Both IPv4 forms take ``label LINE``, the label of the address in the kernel,
at most 15 bytes: a longer one is refused at its commit. The kernel keeps
the label of an address for its life: adding, changing or removing the label
of an address the interface has takes the address out of the kernel and puts
it in again with the new label. That is as disruptive as removing the address
and adding it again by hand:

- Clients and routing protocols see the address go and come back, and the
  connected route of its subnet is withdrawn and installed again when no
  other address of the subnet stays meanwhile.
- On the primary address of a subnet, the configured secondaries of the
  subnet go out before it and come in again after it: Linux takes them out
  with their primary unless ``promote_secondaries`` is set. An address of
  the subnet that another program put on the interface is not put back: it
  is lost with the primary unless ``promote_secondaries`` is set.
- When the kernel refuses to put the address in again, for a reason other
  than the label's length, the address stays configured and is not
  installed, as after any address install that fails.


.. clicmd:: description DESCRIPTION ...

   Set description for the interface.


.. clicmd:: mpls <enable|disable>

   Choose mpls kernel processing value on the interface, for linux. Interfaces
   configured with mpls will not automatically turn on if mpls kernel modules do not
   happen to be loaded. This command will fail on 3.X linux kernels and does not
   work on non-linux systems at all. 'enable' and 'disable' will respectively turn
   on and off mpls on the given interface.

.. clicmd:: multicast <enable|disable>


   Enable or disable multicast flag for the interface.


.. clicmd:: bandwidth (1-1000000)

   Set bandwidth value of the interface in Megabits/sec. This is for
   calculating OSPF cost. This command does not affect the actual device
   configuration.


.. clicmd:: link-detect


   Enable or disable link-detect on platforms which support this. Currently only
   Linux, and only where network interface drivers support reporting
   link-state via the ``IFF_RUNNING`` flag.

   In FRR, link-detect is on by default.

.. _link-parameters-commands:

Link Parameters Commands
------------------------

.. note::

   At this time, FRR offers partial support for some of the routing
   protocol extensions that can be used with MPLS-TE. FRR does not
   support a complete RSVP-TE solution currently.

.. clicmd:: link-params

   Enter into the link parameters sub node. This command activates the link
   parameters and allows to configure routing information that could be used
   as part of Traffic Engineering on this interface. MPLS-TE must be enabled at
   the OSPF (:ref:`ospf-traffic-engineering`) or ISIS
   (:ref:`isis-traffic-engineering`) router level in complement to this. To
   disable link parameters, use the ``no`` version of this command.

Under link parameter statement, the following commands set the different TE values:

.. clicmd:: metric (0-4294967295)

.. clicmd:: max-bw BANDWIDTH

.. clicmd:: max-rsv-bw BANDWIDTH

.. clicmd:: unrsv-bw (0-7) BANDWIDTH

   These commands specifies the Traffic Engineering parameters of the interface
   in conformity to RFC3630 (OSPF) or RFC5305 (ISIS).  There are respectively
   the TE Metric (different from the OSPF or ISIS metric), Maximum Bandwidth
   (interface speed by default), Maximum Reservable Bandwidth, Unreserved
   Bandwidth for each 0-7 priority and Admin Group (ISIS) or Resource
   Class/Color (OSPF).

   Note that BANDWIDTH is specified in IEEE floating point format and express
   in Bytes/second.

.. clicmd:: admin-grp 0x(0-FFFFFFFF)

   This commands configures the Traffic Engineering Admin-Group of the interface
   as specified in RFC3630 (OSPF) or RFC5305 (ISIS). Admin-group is also known
   as Resource Class/Color in the OSPF protocol.

.. clicmd:: affinity AFFINITY-MAP-NAME

   This commands configures the Traffic Engineering Admin-Group of the
   interface using the affinity-map definitions (:ref:`affinity-map`).
   Multiple AFFINITY-MAP-NAME can be specified at the same time. Affinity-map
   names are added or removed if ``no`` is present. It means that specifying one
   value does not override the full list.

   ``admin-grp`` and ``affinity`` commands provide two ways of setting
   admin-groups. They cannot be both set on the same interface.

.. clicmd:: affinity-mode [extended|standard|both]

   This commands configures which admin-group format is set by the affinity
   command. ``extended`` Admin-Group is the default and uses the RFC7308 format.
   ``standard`` mode uses the standard admin-group format that is defined by
   RFC3630, RFC5305 and RFC5329. When the ``standard`` mode is set,
   affinity-maps with bit-positions higher than 31 cannot be applied to the
   interface. The ``both`` mode allows setting standard and extended admin-group
   on the link at the same time. In   this case, the bit-positions 0 to 31 are
   the same on standard and extended admin-groups.

   Note that extended admin-groups are only supported by IS-IS for the moment.

.. clicmd:: delay (0-16777215) [min (0-16777215) | max (0-16777215)]

.. clicmd:: delay-variation (0-16777215)

.. clicmd:: packet-loss PERCENTAGE

.. clicmd:: res-bw BANDWIDTH

.. clicmd:: ava-bw BANDWIDTH

.. clicmd:: use-bw BANDWIDTH

   These command specifies additional Traffic Engineering parameters of the
   interface in conformity to draft-ietf-ospf-te-metrics-extension-05.txt and
   draft-ietf-isis-te-metrics-extension-03.txt. There are respectively the
   delay, jitter, loss, available bandwidth, reservable bandwidth and utilized
   bandwidth.

   Note that BANDWIDTH is specified in IEEE floating point format and express
   in Bytes/second.  Delays and delay variation are express in micro-second
   (µs). Loss is specified in PERCENTAGE ranging from 0 to 50.331642% by step
   of 0.000003.

.. clicmd:: neighbor <A.B.C.D> as (0-65535)

   Specifies the remote ASBR IP address and Autonomous System (AS) number
   for InterASv2 link in OSPF (RFC5392).  Note that this option is not yet
   supported for ISIS (RFC5316).

.. _zebra-nexthop-tracking:

Nexthop Tracking
================

Whether the default route may resolve a tracked nexthop is set per VRF, in
the router of the VRF's entry (:ref:`zebra-vrf-router`):
``next-hop-tracking ipv4-resolve-via-default`` and
``ipv6-resolve-via-default``. Allowing this might be useful when e.g. you
want to allow BGP to peer across the default route. A VRF that does not set
it follows the profile of defaults (see :ref:`profile`): on in
``traditional``, off in ``datacenter``. A change of the profile applies at
once to every such VRF, including the default VRF.

``next-hop-tracking ipv4-filter`` and ``ipv6-filter`` hold the policies
that decide which routes may resolve the nexthops a protocol tracks: one
per protocol in the list ``protocol``, and ``all-protocols`` for every
protocol without an entry. A route that the policy rejects resolves none of
the protocol's nexthops, and no less specific route is tried. The policy only
decides here: the commit refuses one that changes something, and one that leaves
a route undecided (:ref:`policy-places`).

The nexthop groups zebra creates are router wide settings
(:ref:`zebra-router-model`). ``nexthop-group keep-time`` is the time zebra
keeps a nexthop group that is no longer used before it removes it from the
system, 180 seconds by default. ``nexthop-group resilience`` with
``buckets``, ``idle-timer`` and ``unbalanced-timer`` makes every multipath
nexthop group that zebra itself creates a resilient nexthop group with these
parameters, the same that can be configured per group under
``nexthop-group NAME``. A nexthop group that an upper level protocol has
already requested to be resilient keeps its own parameters.

The neighbor that zebra writes for a remote VTEP on a single VXLAN device stays
for the keep-time and 10 seconds more when no route of a tenant uses it any
more. The kernel may still have a route through it, one that it did not replace
or delete when zebra asked for that, and such a route ends with its nexthop
group. A VTEP that comes back within the time finds its neighbor in place. The
neighbor of a VTEP that left before a restart of zebra stays as long from the
moment on when zebra removes the routes of before the restart: at its start, or
with the option ``-K`` when that time is over. A longer keep-time than the default
counts for it if the configuration comes within 190 seconds behind that moment.
A shorter one does not: such a neighbor stays for 190 seconds from there on, also
when a route has used it since and is gone again.
All of them go with their device, also when that is set down. ``show evpn next-hops svd ip ADDRESS json`` says in
``unusedStaysForSeconds`` how long a neighbor without a route still stays, once
its time runs.
Without nexthop groups of zebra in the kernel (``nexthop-group kernel-install
false`` or ``nexthop-group protocol-only true``) a route that the kernel did
not let go does not end by itself. It loses its neighbor after that time.

.. clicmd:: show ip nht [vrf NAME] [A.B.C.D|X:X::X:X] [mrib] [json]

   Show nexthop tracking status for address resolution.  If vrf is not specified
   then display the default vrf.  If ``all`` is specified show all vrf address
   resolution output.  If an ipv4 or ipv6 address is not specified then display
   all addresses tracked, else display the requested address.  The mrib keyword
   indicates that the operator wants to see the multicast rib address resolution
   table.  An alternative form of the command is ``show ip import-check`` and this
   form of the command is deprecated at this point in time.
   User can get that information as JSON string when ``json`` key word
   at the end of cli is presented. Each entry of ``clientList`` shows
   ``registrationId``, the lifetime id of the client's last register (0 for a
   client that sends none).

.. clicmd:: show ip nht route-map [vrf <NAME|all>] [json]

   This command displays the protocols with the policy of their
   ``next-hop-tracking`` filter. When zebra considers sending NHT resolution, the
   notification is only sent to the client protocol after it passed the policy.
   User can get that information as JSON format when ``json`` keyword
   at the end of cli is presented.

PBR dataplane programming
=========================

Some dataplanes require the PBR nexthop to be resolved into a SMAC, DMAC and
outgoing interface

``/configure router rib pbr-nexthop-resolve true`` resolves the PBR nexthop
via ip neigh tracking.

.. _administrative-distance:

Administrative Distance
=======================

Administrative distance allows FRR to make decisions about what routes
should be installed in the rib based upon the originating protocol.
The lowest Admin Distance is the route selected.  This is purely a
subjective decision about ordering and care has been taken to choose
the same distances that other routing suites have chosen.

+------------+-----------+
| Protocol   | Distance  |
+------------+-----------+
| System     | 0         |
+------------+-----------+
| Kernel     | 0         |
+------------+-----------+
| Connect    | 0         |
+------------+-----------+
| Static     | 1         |
+------------+-----------+
| EBGP       | 20        |
+------------+-----------+
| OSPF       | 110       |
+------------+-----------+
| ISIS       | 115       |
+------------+-----------+
| OPENFABRIC | 115       |
+------------+-----------+
| Table      | 150       |
+------------+-----------+
| SHARP      | 150       |
+------------+-----------+
| IBGP       | 200       |
+------------+-----------+
| PBR        | 200       |
+------------+-----------+

An admin distance of 255 indicates to Zebra that the route should not be
installed into the Data Plane. Additionally routes with an admin distance
of 255 will not be redistributed as that these routes are typically not installed.
The exception here is that Kernel routes may have an admin distance of 255
and they will be redistributed.  This is because Zebra has no control over
Kernel routes and if the kernel route has an admin distance of 255 clearly
it is being used.  As such as part of redistribution, kernel routes are a
special case.

Zebra does treat Kernel routes as special case for the purposes of Admin
Distance. Upon learning about a route that is not originated by FRR
we read the metric value as a uint32_t. The top byte of the value
is interpreted as the Administrative Distance and the low three bytes
are read in as the metric. This special case is to facilitate VRF
default routes.

.. code-block:: shell

   $ # Set administrative distance to 255 for Zebra
   $ ip route add 192.0.2.0/24 metric $(( 2**32 - 2**24 )) dev lo
   $ vtysh -c 'show ip route 192.0.2.0/24 json' | jq '."192.0.2.0/24"[] | (.distance, .metric)'
   255
   0
   $ # Set administrative distance to 192 for Zebra
   $ ip route add 192.0.2.0/24 metric $(( 2**31 + 2**30 )) dev lo
   $ vtysh -c 'show ip route 192.0.2.0/24 json' | jq '."192.0.2.0/24"[] | (.distance, .metric)'
   192
   0
   $ # Set administrative distance to 128, and metric 100 for Zebra
   $ ip route add 192.0.2.0/24 metric $(( 2**31 + 100 )) dev lo
   $ vtysh -c 'show ip route 192.0.2.0/24 json' | jq '."192.0.2.0/24"[] | (.distance, .metric)'
   128
   100

Route Replace Semantics
=======================

When using the Linux Kernel as a forwarding plane, routes are installed
with a metric of 20 to the kernel.  Please note that the kernel's metric
value bears no resemblance to FRR's RIB metric or admin distance.  It
merely is a way for the Linux Kernel to decide which route to use if it
has multiple routes for the same prefix from multiple sources.  An example
here would be if someone else was running another routing suite besides
FRR at the same time, the kernel must choose what route to use to forward
on.  FRR choose the value of 20 because of two reasons.  FRR wanted a
value small enough to be chosen but large enough that the operator could
allow route prioritization by the kernel when multiple routing suites are
being run and FRR wanted to take advantage of Route Replace semantics that
the linux kernel offers.  In order for Route Replacement semantics to
work FRR must use the same metric when issuing the replace command.
Currently FRR only supports Route Replace semantics using the Linux
Kernel.

.. _zebra-vrf:

Virtual Routing and Forwarding
==============================

FRR supports :abbr:`VRF (Virtual Routing and Forwarding)`. VRF is a way to
separate networking contexts on the same machine. Those networking contexts are
associated with separate interfaces, thus making it possible to associate one
interface with a specific VRF.

VRF can be used, for example, when instantiating per enterprise networking
services, without having to instantiate the physical host machine or the
routing management daemons for each enterprise. As a result, interfaces are
separate for each set of VRF, and routing daemons can have their own context
for each VRF.

This conceptual view introduces the *Default VRF* case. If the user does not
configure any specific VRF, then by default, FRR uses the *Default VRF*. The
name "default" is used to refer to this VRF in various CLI commands and YANG
models. The name is fixed: a daemon keeps it for VRF id 0 whatever name zebra
announces for that id, and refuses a VRF of that name with another id. All
daemons run from the same FRR version, and a start option this version does not
have (such as ``-o``, which named the default VRF) must be taken out of the
site configuration, for example ``frr_global_options``, before the upgrade.

Configuring VRF networking contexts can be done in various ways on FRR. The VRF
interfaces can be configured by entering in interface configuration mode
:clicmd:`interface IFNAME vrf VRF`. Note that FRR neither creates VRFs nor
configures the VRF an interface belongs to. FRR simply uses whatever is
provided by the OS.

The *Linux VRF* implementation as described in
https://www.kernel.org/doc/Documentation/networking/vrf.txt is mapped over
the *Zebra* VRF. The routing table associated to that VRF is a Linux table
identifier located in the same *Linux network namespace* where *Zebra* started.
Please note when using the *Linux VRF* routing table it is expected that a
default Kernel route will be installed that has a metric as outlined in the
www.kernel.org doc above.  The Linux Kernel does table lookup via a combination
of rule application of the rule table and then route lookup of the specified
table.  If no route match is found then the next applicable rule is applied
to find the next route table to use to look for a route match.  As such if
your VRF table does not have a default blackhole route with a high metric
VRF route lookup will leave the table specified by the VRF, which is undesirable.

Each VRF needs a table of its own. *Zebra* does not take the table of a Linux
VRF device that names the main table of the default VRF (254, or the table
given with :option:`--routing-table`) or the table of another VRF: that VRF
stays down, its daemons do not see it, and *Zebra* logs a warning and shows
the reason with :clicmd:`show vrf [json]`. Of two VRF devices on one table, the one that came
first keeps it. The VRF comes up without a restart once its device is made
again on a free table or the other VRF goes. A table that only static routes name
by its number is free: the VRF takes it, and the routes leave it until the VRF
goes (:clicmd:`show static routes [vrf NAME] [json]` names the VRF as the reason).

Some commands in relationship to VRF:

.. clicmd:: vrf VRF

   This command is available on configuration mode. By default, above command
   permits accessing the VRF configuration mode. It is to be noted that
   *Zebra* does not create Linux VRF.
   The network administrator can however decide to provision this command in
   configuration file to provide more clarity about the intended configuration.

   ``no vrf VRF`` removes everything configured for the VRF and for the
   interface of the same name, as if each command were removed on its own. A
   VRF the kernel has stays, and so does the default VRF: ``no vrf default``
   removes what is configured for the default VRF.

.. clicmd:: show vrf [json]

   The VRFs *Zebra* knows, with the id and table of those that are up, and for
   a VRF that stays down because its table is not free, the table and why.

.. clicmd:: show ip route vrf VRF

   The show command permits dumping the routing table associated to the VRF:
   the ``TABLENO`` of the VRF configured on the kernel, thanks to information
   provided in https://www.kernel.org/doc/Documentation/networking/vrf.txt.

.. clicmd:: show ip route vrf VRF tables

   This command will dump the routing tables within the vrf scope. If ``vrf all``
   is executed, all routing tables will be dumped.

.. clicmd:: show <ip|ipv6> route summary [vrf VRF] [table TABLENO] [prefix]

   This command will dump a summary output of the specified VRF and TABLENO
   combination.  If neither VRF or TABLENO is specified FRR defaults to
   the default vrf and default table.  If prefix is specified dump the
   number of prefix routes.

.. _zebra-vrf-renamed:

A VRF device that is renamed
----------------------------

A VRF is what its name says: the configuration, *Zebra* and the daemons find it
by that. When the kernel gives the VRF device another name (``ip link set RED
name GREEN``, up or down) the VRF RED ends and the VRF GREEN starts, at once and
as if RED's device had been deleted and one called GREEN made. The new VRF has the
device's interface index, its table with the routes that no daemon of FRR made,
and its interfaces with their addresses.

- What is configured for RED stops: its routes leave the table, the sessions
  of its routing protocols close, its EVPN instances end. It stays
  configured, and starts again when a device has the name RED.
- What is configured for GREEN starts. Where nothing is, the VRF is there
  and empty.
- If RED was the underlay of the EVPN domain, all of EVPN ends with it.

No daemon ends. That is different when *Zebra* does not run at the rename, see
below.

.. _zebra-vrf-contradiction:

A VRF that got another name or number
-------------------------------------

A daemon finds the state it keeps for a VRF by the VRF's name and by its number,
the interface index of the VRF device. When the device is renamed, or deleted
and made again, one of the two changes. While *Zebra* does not run, the daemons
do not hear of that, and when *Zebra* is back it names a VRF that contradicts
what they remember. To go on would put the routes of one VRF into another one. So
the daemon writes one line to its log and ends at once, with exit status 75:

::

   VRF add "GREEN" id 10 contradicts VRF "RED" id 10: bgpd ends now, a new bgpd takes zebra's VRFs (exit status 75)

This holds for bgpd, staticd, ospfd, ospf6d, isisd, pimd, pim6d, pbrd, bfdd,
vrrpd and sharpd. ldpd, pathd and fabricd keep no state per VRF: they write the
line with ``goes on`` at its end and run on. A VRF that is only added or only
deleted while *Zebra* is away contradicts nothing.

What an operator sees:

- :ref:`watchfrr` starts the daemon again, and the new process takes the VRFs
  as *Zebra* has them. It does not end for the same VRFs again. Where no
  watchfrr runs the daemon stays down until something starts it.
- For the neighbors and for *Zebra* it is a crash of the daemon, without a core
  file: sessions close without a message to the neighbor, a BGP peer gets no
  NOTIFICATION of it. In the moment until the process is gone bgpd can still send
  what it had queued for a neighbor before, a keepalive, or a NOTIFICATION to a
  neighbor whose message had a broken header, and with that one tell *Zebra* whether
  it does graceful restart. A BGP peer that does graceful restart with this router keeps
  its routes and goes on sending traffic here. ospfd and ospf6d with
  graceful restart configured treat their next start as an unplanned graceful
  restart.
- A log target that takes no line, such as a pipe that nobody reads, does not
  keep the daemon: it ends after one second. The line has then reached some of the
  log targets, all of them or none, so look at each. The exit status alone does not
  tell why: bgpd ends with status 75 also when it lost its connection to mgmtd.
  Only a write that the kernel does not let go, to a disk that hangs for example,
  can hold the daemon longer.
- A rename while *Zebra* runs contradicts nothing, the daemons hear of it as of the
  end of one VRF and the start of another (:ref:`zebra-vrf-renamed`).

Without graceful restart the routes of the daemon are gone when it ends. With
graceful restart in bgpd, ospfd or ospf6d *Zebra* keeps them, as after any crash,
and here some of them can be wrong: the routes of the old RED stand in the table
of GREEN, which has RED's number now, and traffic of GREEN follows them. A new
daemon takes over the routes of the VRFs it still has. A new bgpd also
removes the ones in GREEN's table: when it has read its configuration, or with
graceful restart in GREEN when it has sent its routes there. A new ospfd or ospf6d
without an instance in GREEN does not. They go at the latest when the stale time
ends:

- For bgpd the stale time is 500 seconds unless ``rib-stale-time`` is set, the
  leaf of ``graceful-restart`` in the ``bgp`` of the VRF, or of
  ``all-instances`` for all of them (1 to 3600 seconds). A short time bounds
  how long a wrong route can stay. It must be longer than bgpd needs to start and to
  learn its routes, or a graceful restart loses them.
- For ospfd and ospf6d it is the grace period (``grace-period`` of
  ``graceful-restart``).

A route whose VRF is gone when the stale time ends is not reached by it.
A restart of *Zebra* without its option ``--graceful_restart`` removes all routes that
no daemon has.

.. _zebra-graceful-restart-of-a-daemon:

Graceful Restart of a Daemon
============================

When a daemon ends or loses its connection, *Zebra* removes what the daemon told
it, or keeps it for a restart and removes later what the daemon did not tell
again. Which of the two goes by VRF:

- The IPv4 and IPv6 unicast routes of a VRF stay if the daemon has graceful restart
  in that VRF. Those are the routes of the VRF in every table, also in one that a
  policy named by its number.
- The EVPN state of bgpd stays if bgpd has graceful restart in the EVPN VRF: the
  hosts, tunnel endpoints and segment peers of other nodes. The routes that bgpd
  imports from EVPN into another VRF are routes of that VRF: without graceful restart
  there they go, and with graceful restart there alone they stay while the EVPN state
  goes. bgpd has it there too if the EVPN VRF has it and that VRF says nothing about it
  itself, see :ref:`bgp-route-selection-deferral-timer`.
- Routes of another family, multicast for example, never stay, and labels do not.

A restart ends in each VRF by itself. When the daemon says that it has sent all
IPv4 routes of the VRF, *Zebra* removes the IPv4 routes that did not come again, and
the same for IPv6. bgpd says it for EVPN in the EVPN VRF, which ends the EVPN
state. A family the daemon says nothing about ends with the stale time. When the
daemon switches graceful restart off in the VRF, what did not come again goes at
once. A daemon that ends again before that gets the rest of
the stale time and no new one.

A new bgpd can have another configuration than the one before: no BGP in a VRF any
more, or no graceful restart there. The old routes of that VRF go when the new bgpd
has read its configuration, and not with the stale time.

.. _zebra-table-allocation:

Table Allocation
================

Some services like BGP flowspec allocate routing tables to perform policy
routing based on netfilter criteria and IP rules. In order to avoid
conflicts between VRF allocated routing tables and those services, Zebra
proposes to define a chunk of routing tables to use by other services.

The chunk is ``table-manager range`` of the router wide settings
(:ref:`zebra-router-model`), from ``start`` to ``end``. Without it the
table manager hands out tables 1 to 251 and from 256 on. The kernel's
reserved tables 252 to 255 are never in a range. A change applies to the
tables handed out after it: a client keeps the tables it holds.

::

   /configure router table-manager range start 10000
   /configure router table-manager range end 20000

.. _zebra-ecmp:

ECMP
====

FRR supports ECMP as part of normal operations and is generally compiled
with a limit of 64 way ECMP.  This of course can be modified via configure
options on compilation if the end operator desires to do so.  Individual
protocols each have their own way of dictating ECMP policy and their
respective documentation should be read.

ECMP can be inspected in zebra by doing a ``show ip route X`` command.

.. code-block:: shell

   eva# show ip route 4.4.4.4/32
   Codes: K - kernel route, C - connected, S - static,
          O - OSPF, I - IS-IS, B - BGP,
          T - Table, D - SHARP,
          F - PBR, f - OpenFabric,
          > - selected route, * - FIB route, q - queued, r - rejected, b - backup
          t - trapped, o - offload failure

   D>* 4.4.4.4/32 [150/0] via 192.168.161.1, enp39s0, weight 1, 00:00:02
     *                    via 192.168.161.2, enp39s0, weight 1, 00:00:02
     *                    via 192.168.161.3, enp39s0, weight 1, 00:00:02
     *                    via 192.168.161.4, enp39s0, weight 1, 00:00:02
     *                    via 192.168.161.5, enp39s0, weight 1, 00:00:02
     *                    via 192.168.161.6, enp39s0, weight 1, 00:00:02
     *                    via 192.168.161.7, enp39s0, weight 1, 00:00:02
     *                    via 192.168.161.8, enp39s0, weight 1, 00:00:02
     *                    via 192.168.161.9, enp39s0, weight 1, 00:00:02
     *                    via 192.168.161.10, enp39s0, weight 1, 00:00:02
     *                    via 192.168.161.11, enp39s0, weight 1, 00:00:02
     *                    via 192.168.161.12, enp39s0, weight 1, 00:00:02
     *                    via 192.168.161.13, enp39s0, weight 1, 00:00:02
     *                    via 192.168.161.14, enp39s0, weight 1, 00:00:02
     *                    via 192.168.161.15, enp39s0, weight 1, 00:00:02
     *                    via 192.168.161.16, enp39s0, weight 1, 00:00:02

In this example we have 16 way ecmp for the 4.4.4.4/32 route.  The ``*`` character
tells us that the route is installed in the Data Plane, or FIB.

If you are using the Linux kernel as a Data Plane, this can be inspected
via a ``ip route show X`` command:

.. code-block:: shell

   sharpd@eva ~/f/doc(ecmp_doc_change)> ip route show 4.4.4.4/32
   4.4.4.4 nhid 185483868 proto sharp metric 20
      nexthop via 192.168.161.1 dev enp39s0 weight 1
      nexthop via 192.168.161.10 dev enp39s0 weight 1
      nexthop via 192.168.161.11 dev enp39s0 weight 1
      nexthop via 192.168.161.12 dev enp39s0 weight 1
      nexthop via 192.168.161.13 dev enp39s0 weight 1
      nexthop via 192.168.161.14 dev enp39s0 weight 1
      nexthop via 192.168.161.15 dev enp39s0 weight 1
      nexthop via 192.168.161.16 dev enp39s0 weight 1
      nexthop via 192.168.161.2 dev enp39s0 weight 1
      nexthop via 192.168.161.3 dev enp39s0 weight 1
      nexthop via 192.168.161.4 dev enp39s0 weight 1
      nexthop via 192.168.161.5 dev enp39s0 weight 1
      nexthop via 192.168.161.6 dev enp39s0 weight 1
      nexthop via 192.168.161.7 dev enp39s0 weight 1
      nexthop via 192.168.161.8 dev enp39s0 weight 1
      nexthop via 192.168.161.9 dev enp39s0 weight 1

Once installed into the FIB, FRR currently has little control over what
nexthops are chosen to forward packets on.  Currently the Linux kernel
has a ``fib_multipath_hash_policy`` sysctl which dictates how the hashing
algorithm is used to forward packets.

.. _zebra-svd:

Single Vxlan Device Support
===========================

FRR supports configuring VLAN-to-VNI mappings for EVPN-VXLAN,
when working with the Linux kernel. In this new way, the mapping of a VLAN
to a VNI is configured against a container VXLAN interface which is referred
to as a 'Single VXLAN device (SVD)'. Multiple VLAN to VNI mappings can be
configured against the same SVD. This allows for a significant scaling of
the number of VNIs since a separate VXLAN interface is no longer required
for each VNI. Sample configuration of SVD with VLAN to VNI mappings is shown
below.

If you are using the Linux kernel as a Data Plane, this can be configured
via `ip link`, `bridge link` and `bridge vlan` commands:

.. code-block:: shell

   # linux shell
   ip link add dev bridge type bridge
   ip link set dev bridge type bridge vlan_filtering 1
   ip link add dev vxlan0 type vxlan external
   ip link set dev vxlan0 master bridge
   bridge link set dev vxlan0 vlan_tunnel on
   bridge vlan add dev vxlan0 vid 100
   bridge vlan add dev vxlan0 vid 100 tunnel_info id 100
   bridge vlan tunnelshow
    port    vlan ids        tunnel id
    bridge  None
    vxlan0   100     100

.. clicmd:: show evpn access-vlan [IFNAME VLAN-ID | detail] [json]

   Show information for EVPN Access VLANs.

   ::

      VLAN                  SVI             L2-VNI   VXLAN-IF        VNI-count       # Members
      bridge.20             vlan20          20       vxlan0          1               0
      bridge.10             vlan10          0        vxlan0          1               0

   ``L2-VNI`` is the L2VNI that serves on the VLAN, 0 if there is none.
   ``VNI-count`` counts the configured VNIs whose frames the kernel passes on
   the VLAN, those of L3VNIs too. The text output lists them with ``detail``
   and for one VLAN, the JSON output always does, as ``vnis``: each with
   ``vni``, its ``type`` (``L2`` or ``L3``), ``vxlanIf`` and ``holds``, whether
   the VLAN is its own. Of two or more of one type the one that was there
   first has it for 10 more seconds, then none (``vlan-claimed-twice`` in
   ``show vrf vni``).

.. _zebra-mpls:

MPLS Commands
=============

You can configure static mpls entries in zebra. Basically, handling MPLS
consists of popping, swapping or pushing labels to IP packets.

MPLS Acronyms
-------------

:abbr:`LSR (Labeled Switch Router)`
   Networking devices handling labels used to forward traffic between and through
   them.

:abbr:`LER (Labeled Edge Router)`
   A Labeled edge router is located at the edge of an MPLS network, generally
   between an IP network and an MPLS network.

MPLS Push Action
----------------

The push action is generally used for LER devices, which want to encapsulate
all traffic for a wished destination into an MPLS label. This action is stored
in routing entry, and is configured on a static route: the ``label`` list of a
gateway of ``frr-static`` (:ref:`static-route-commands`) holds the labels to
push, outermost first. The route to 1.1.1.1/32 through 10.0.1.1 with label
777 shows in the RIB:

::

      zebra# show ip route
      Codes: K - kernel route, C - connected, S - static,
      O - OSPF, I - IS-IS, B - BGP,
      T - Table, D - SHARP,
      F - PBR,
      > - selected route, * - FIB route

      S>* 1.1.1.1/32 [1/0] via 10.0.1.1, r2-eth0, label 777, 00:39:42

MPLS Swap and Pop Action
------------------------

The swap action is generally used for LSR devices, which swap a packet with a
label, with an other label. The Pop action is used on LER devices, at the
termination of the MPLS traffic; this is used to remove MPLS header.

A static LSP is an entry of ``/configure router mpls static-lsp``, keyed by
its incoming label, with one entry of ``next-hop`` per gateway:

``static-lsp IN-LABEL next-hop GATEWAY out-label OUT-LABEL``
   IN-LABEL and a numeric OUT-LABEL are MPLS labels from 16 to 1048575.
   GATEWAY is the IP address the packet is sent to. OUT-LABEL
   ``explicit-null`` sends the packet with an explicit null label header,
   which IP devices can read. ``implicit-null`` removes the incoming label:
   the packet leaves as an IP packet without an MPLS header.

You can check that the MPLS actions are stored in the zebra MPLS table, by looking at the
presence of the entry.

.. clicmd:: show mpls table

::

   /configure router mpls static-lsp 18 next-hop 10.125.0.2 out-label implicit-null
   /configure router mpls static-lsp 19 next-hop 10.125.0.2 out-label 20
   /configure router mpls static-lsp 21 next-hop 10.125.0.2 out-label explicit-null
   zebra# show mpls table
   Inbound                            Outbound
   Label     Type          Nexthop     Label
   --------  -------  ---------------  --------
   18     Static       10.125.0.2  implicit-null
   19     Static       10.125.0.2  20
   21     Static       10.125.0.2  IPv4 Explicit Null


MPLS label chunks
-----------------

MPLS label chunks are handled in the zebra label manager service,
which ensures a same label value or label chunk can not be used by
multiple CP routing daemons at the same time.

Label requests originate from CP routing daemons, and are resolved
over the default MPLS range (16-1048575). There are two kind of
requests:
- Static label requests request an exact label value or range. For
instance, segment routing label blocks requests originating from
IS-IS are part of it.
- Dynamic label requests only need a range of label values. The
'bgp l3vpn export auto' command uses such requests.

Allocated label chunks table can be dumped using the command

.. clicmd:: show debugging label-table [json]

::

   zebra# show debugging label-table
   Proto ospf: [300/350]
   Proto srte: [500/500]
   Proto isis: [1200/1300]
   Proto ospf: [20000/21000]
   Proto isis: [22000/23000]

``/configure router mpls dynamic-label-block`` with ``start`` and ``end``
is the range of labels dynamic label requests get their chunks from. Static
label values outside that range then never conflict with dynamic label
requests, and a static label request inside the range is not accepted.
``global-label-block`` with ``start`` and ``end`` is the global label block,
the labels that the label indexes of FECs derive from, 8000 to 50000
without it.

FEC nexthop entry resolution over MPLS networks
-----------------------------------------------

The LSP associated with a BGP labeled route is normally restricted to
directly-connected nexthops. If connected nexthops are not available,
the LSP entry will not be installed. ``mpls-fec-nexthop-resolution true``
in the router of the VRF's entry (:ref:`zebra-vrf-router`) permits the
use of recursive resolution for these LSPs, similar to that available for
IP routes.

.. _zebra-srv6:

Segment-Routing IPv6
====================

Segment-Routing is source routing paradigm that allows
network operator to encode network intent into the packets.
SRv6 is an implementation of Segment-Routing
with application of IPv6 and segment-routing-header.

All routing daemon can use the Segment-Routing base
framework implemented on zebra to use SRv6 routing mechanism.
In that case, user must configure initial srv6 setting on
FRR's cli or frr.conf or zebra.conf. This section shows how
to configure SRv6 on FRR. Of course SRv6 can be used as standalone,
and this section also helps that case.

.. clicmd:: show segment-routing srv6 manager [json]

   This command dumps the SRv6 information configured on zebra, including
   the encapsulation parameters (e.g., the IPv6 source address used for
   the encapsulated packets).

   Example::

      router# sh segment-routing srv6 manager
      Parameters:
      Encapsulation:
         Source Address:
            Configured: fc00:0:1::1


   To get the same information in json format, you can use the ``json`` keyword::

      rose-srv6# sh segment-routing srv6 manager json
      {
        "parameters":{
          "encapsulation":{
            "sourceAddress":{
              "configured":"fc00:0:1::1"
            }
          }
        }
      }


.. clicmd:: show segment-routing srv6 locator [json]

   This command dump SRv6-locator configured on zebra.  SRv6-locator is used
   to route to the node before performing the SRv6-function. and that works as
   aggregation of SRv6-function's IDs.  Following console log shows two
   SRv6-locators loc1 and loc2.  All locators are identified by unique IPv6
   prefix.  User can get that information as JSON string when ``json`` key word
   at the end of cli is presented.

::

   router# sh segment-routing srv6 locator
   Locator:
   Name                 ID      Prefix                   Status
   -------------------- ------- ------------------------ -------
   loc1                       1 2001:db8:1:1::/64        Up
   loc2                       2 2001:db8:2:2::/64        Up

.. clicmd:: show segment-routing srv6 locator NAME detail [json]

   As shown in the example, by specifying the name of the locator, you
   can see the detailed information for each locator.  Locator can be
   represented by a single IPv6 prefix, but SRv6 is designed to share this
   Locator among multiple Routing Protocols. For this purpose, zebra divides
   the IPv6 prefix block that makes the Locator unique into multiple chunks,
   and manages the ownership of each chunk.

   For example, loc1 has system as its owner. For example, loc1 is owned by
   system, which means that it is not yet proprietary to any routing protocol.
   For example, loc2 has sharp as its owner. This means that the shaprd for
   function development holds the owner of the chunk of this locator, and no
   other routing protocol will use this area.

::

   router# show segment-routing srv6 locator loc1 detail
   Name: loc1
   Prefix: 2001:db8:1:1::/64
   Chunks:
   - prefix: 2001:db8:1:1::/64, owner: system

   router# show segment-routing srv6 locator loc2 detail
   Name: loc2
   Prefix: 2001:db8:2:2::/64
   Chunks:
   - prefix: 2001:db8:2:2::/64, owner: sharp

.. clicmd:: show segment-routing srv6 [locator NAME] sid [X:X::X:X] [json]

   Displays the information regarding SRv6 local SID(s) allocated from a given locator.

::

   router# show segment-routing srv6 sid
    SID                   Behavior    Context                Daemon/Instance    Locator    Allocation Type
    --------------------  ----------  ---------------------  -----------------  ---------  -----------------
    fcbb:bbbb:1::         uN          -                      isis(0)            MAIN       dynamic
    fcbb:bbbb:1:fe00::    uDT6        VRF 'vrf10'            bgp(0)             MAIN       dynamic
    fcbb:bbbb:1:fe01::    uDT6        VRF 'vrf20'            bgp(0)             MAIN       dynamic
    fcbb:bbbb:1:e000::    uA          Interface 'eth-sw1'    isis(0)            MAIN       dynamic
    fcbb:bbbb:1:e001::    uA          Interface 'eth-sw1'    isis(0)            MAIN       dynamic

   router# show segment-routing srv6 sid fc00:0:1:e000:: detail
    SID                   Behavior    Context                Daemon/Instance    Locator    Allocation Type
    --------------------  ----------  ---------------------  -----------------  ---------  -----------------
    fcbb:bbbb:1::         uN          -                      isis(0)            MAIN       dynamic
    fcbb:bbbb:1:e000::    uA          Interface 'eth-sw1'    isis(0)            MAIN       dynamic

   router# show segment-routing srv6 sid json
   {
      "fc00:0:1::":{
         "sid":"fc00:0:1::",
         "behavior":"uN",
         "context":{},
         "locator":"loc1",
         "allocationMode":"dynamic",
         "clients":[
            {
            "proto":"isis",
            "instance":0
            }
         ]
      },
      "fc00:0:1:1::":{
         "sid":"fc00:0:1:1::",
         "behavior":"uA",
         "context":{
            "interfaceIndex":2,
            "interfaceName":"eth-sw1",
            "nexthopIpv6Address":"fe80::4423:f3ff:fe8b:fed"
         },
         "locator":"loc1",
         "allocationMode":"dynamic",
         "clients":[
            {
            "proto":"isis",
            "instance":0
            }
         ]
      },
      "fc00:0:1:2::":{
         "sid":"fc00:0:1:2::",
         "behavior":"uA",
         "context":{
            "interfaceIndex":2,
            "interfaceName":"eth-sw1",
            "nexthopIpv6Address":"fe80::9005:fdff:fe18:1237"
         },
         "locator":"loc1",
         "allocationMode":"dynamic",
         "clients":[
            {
            "proto":"isis",
            "instance":0
            }
         ]
      }
   }

.. clicmd:: segment-routing
   :daemon: zebra

   Move from configure mode to segment-routing node.

.. clicmd:: srv6
   :daemon: zebra

   Move from segment-routing node to srv6 node.

.. clicmd:: locators

   Move from srv6 node to locator node. In this locator node, user can
   configure detailed settings such as the actual srv6 locator.

.. clicmd:: locator NAME
   :daemon: zebra

   Create a new locator. If the name of an existing locator is specified,
   move to specified locator's configuration node to change the settings it.

.. clicmd:: prefix X:X::X:X/M [block-len (16-64)] [node-len (16-64)] [func-bits (0-64)]

   Set the ipv6 prefix block of the locator. SRv6 locator is defined by
   RFC8986. The actual routing protocol specifies the locator and allocates a
   SID to be used by each routing protocol. This SID is included in the locator
   as an IPv6 prefix.

   Following example console log shows the typical configuration of SRv6
   data-plane. After a new SRv6 locator, named loc1, is created, loc1's prefix
   is configured as ``2001:db8:1:1::/64``.  If user or some routing daemon
   allocates new SID on this locator, new SID will allocated in range of this
   prefix. For example, if some routing daemon creates new SID on locator
   (``2001:db8:1:1::/64``), Then new SID will be ``2001:db8:1:1:7::/80``,
   ``2001:db8:1:1:8::/80``, and so on.  Each locator has default SID that is
   SRv6 local function "End".  Usually default SID is allocated as
   ``PREFIX:1::``.  (``PREFIX`` is locator's prefix) For example, if user
   configure the locator's prefix as ``2001:db8:1:1::/64``, then default SID
   will be ``2001:db8:1:1:1::``)

   This command takes three optional parameters: ``func-bits``, ``block-len``
   and ``node-len``. These parameters allow users to set the format for the SIDs
   allocated from the SRv6 Locator. SID Format is defined in RFC 8986.

   According to RFC 8986, an SRv6 SID consists of BLOCK:NODE:FUNCTION:ARGUMENT,
   where BLOCK is the SRv6 SID block (i.e., the IPv6 prefix allocated for SRv6
   SIDs by the operator), NODE is the identifier of the parent node instantiating
   the SID, FUNCTION identifies the local behavior associated to the SID and
   ARGUMENT encodes additional information used to process the behavior.
   BLOCK and NODE make up the SRv6 Locator.

   The function bits range is 16bits by default.  If operator want to change
   function bits range, they can configure with ``func-bits``
   option.

   The ``block-len`` and ``node-len`` parameters allow the user to configure the
   length of the SRv6 SID block and SRv6 SID node, respectively. Both the lengths
   are expressed in bits.

   ``block-len``, ``node-len`` and ``func-bits`` may be any value as long as
   ``block-len+node-len = locator-len`` and ``block-len+node-len+func-bits <= 128``.

   When both ``block-len`` and ``node-len`` are omitted, the following default
   values are used: ``block-len = 24``, ``node-len = prefix-len-24``.

   If only one parameter is omitted, the other parameter is derived from the first.

::

   router# configure terminal
   router(config)# segment-routing
   router(config-sr)# srv6
   router(config-srv6)# locators
   router(config-srv6-locs)# locator loc1
   router(config-srv6-loc)# prefix 2001:db8:1:1::/64

   router(config-srv6-loc)# show run
   ...
   segment-routing
    srv6
     locators
      locator loc1
       prefix 2001:db8:1:1::/64
      !
   ...

.. clicmd:: behavior usid

   Specify the SRv6 locator as a Micro-segment (uSID) locator. When a locator is
   specified as a uSID locator, all the SRv6 SIDs allocated from the locator by the routing
   protocols are bound to the SRv6 uSID behaviors. For example, if you configure BGP to use
   a locator specified as a uSID locator, BGP instantiates and advertises SRv6 uSID behaviors
   (e.g., ``uDT4`` / ``uDT6`` / ``uDT46``) instead of classic SRv6 behaviors
   (e.g., ``End.DT4`` / ``End.DT6`` / ``End.DT46``).

::

   router# configure terminal
   router(config)# segment-routing
   router(config-sr)# srv6
   router(config-srv6)# locators
   router(config-srv6-locators)# locator loc1
   router(config-srv6-locator)# prefix fc00:0:1::/48 block-len 32 node-len 16 func-bits 16
   router(config-srv6-locator)# behavior usid

   router(config-srv6-locator)# show run
   ...
   segment-routing
    srv6
     locators
      locator loc1
       prefix fc00:0:1::/48
       behavior usid
      !
   ...

.. clicmd:: format NAME

   Specify the SID allocation schema for the SIDs allocated from this locator. Currently,
   FRR supports supports the following allocation schemas:

   - `usid-f3216`
   - `uncompressed`

::

   router# configure terminal
   router(config)# segment-routing
   router(config-sr)# srv6
   router(config-srv6)# locators
   router(config-srv6-locators)# locator loc1
   router(config-srv6-locator)# prefix fc00:0:1::/48
   router(config-srv6-locator)# format usid-f3216

   router(config-srv6-locator)# show run
   ...
   segment-routing
    srv6
     locators
      locator loc1
       prefix fc00:0:1::/48
       format usid-f3216
      !
   ...

.. clicmd:: encapsulation

   Configure parameters for SRv6 encapsulation.

.. clicmd:: source-address X:X::X:X

   Configure the source address of the outer encapsulating IPv6 header.

.. clicmd:: formats

   Configure SRv6 SID formats. Use ``format NAME`` to enter configuration mode
   for a specific SRv6 SID format.

.. clicmd:: compressed usid

   Enable SRv6 uSID compression and configure SRv6 uSID compression parameters.

.. clicmd:: local-id-block start START

   Configure the start value for the Local ID Block (LIB).

.. clicmd:: local-id-block explicit start START end END

   Configure the start/end values for the Explicit LIB (ELIB).

.. clicmd:: wide-local-id-block start START end END

   Configure the start/end values for the Wide LIB (W-LIB).

.. clicmd:: wide-local-id-block explicit start START

   Configure the start value for the Explicit Wide LIB (EW-LIB).

::

   router# configure terminal
   router(config)# segment-routing
   router(config-sr)# srv6
   router(config-srv6)# formats
   router(config-srv6-formats)# format usid-f3216
   router(config-srv6-format)# compressed usid
   router(config-srv6-format-usid)# local-id-block start 0xD000
   router(config-srv6-format-usid)# local-id-block explicit start 0xF000 end 0xFDFF
   router(config-srv6-format-usid)# wide-local-id-block start 0xFFF4 end 0xFFF5
   router(config-srv6-format-usid)# wide-local-id-block explicit start 0xFFF4

   router(config-srv6-locator)# show run
   ...
   segment-routing
    srv6
     formats
      format usid-f3216
       compressed usid
        local-id-block start 0xD000
        local-id-block explicit start 0xF000 end 0xFDFF
        wide-local-id-block start 0xFFF4 end 0xFFF5
        wide-local-id-block explicit start 0xFFF4
      !
   ...

.. _zebra-route-filtering:

zebra Route Filtering
=====================

The install filter of a VRF, in the
router of its entry (:ref:`zebra-vrf-router`), decides with routing policies
(:ref:`policy`) which routes zebra installs in the kernel: ``install-filter ipv4``
and ``ipv6`` hold the ``policy`` of each protocol in the list ``protocol``, and
``all-protocols`` for every protocol without an entry. A next hop that the policy
rejects is not used, and a route without a next hop left is not installed. A
protocol is one of ``static``, ``ospf``, ``isis``, ``bgp``, ``sharp`` and
``openfabric`` for IPv4, the same with ``ospf6`` in place of ``ospf`` for IPv6.
Kernel and connected routes are never asked.

A policy here can ask for the prefix, the protocol, the next hop and the tag, and can
set the preferred source address of the packets with ``action source-address``. The
commit refuses everything else, and a policy that leaves a route undecided
(:ref:`policy-refusals-other`).

This policy sets the preferred source address of all *ospf* routes of the default
VRF::

   /configure policy policy-statement "SOURCE" entry "all" action type accept
   /configure policy policy-statement "SOURCE" entry "all" action source-address 10.0.0.1
   /configure vrf "default" router install-filter ipv4 protocol ospf policy ["SOURCE"]
   commit

And the same in IPv6 for OSPFv3. A route of the lab keeps the address that the
kernel chooses::

   /configure policy prefix-list "LAB" prefix 2001:db8:1ab::/48 orlonger
   /configure policy policy-statement "SOURCE6" entry "lab" from prefix-list "LAB"
   /configure policy policy-statement "SOURCE6" entry "lab" action type accept
   /configure policy policy-statement "SOURCE6" entry "others" action type accept
   /configure policy policy-statement "SOURCE6" entry "others" action source-address 2001:db8:425:1000::3
   /configure vrf "default" router install-filter ipv6 protocol ospf6 policy ["SOURCE6"]
   commit


.. note::

   For both IPv4 and IPv6, the IP address has to exist on some interface when
   the route is getting installed into the system. Otherwise, kernel rejects
   the route. To solve the problem of disappearing IPv6 addresses when the
   interface goes down, use ``net.ipv6.conf.all.keep_addr_on_down``
   :ref:`sysctl option <zebra-sysctl>`.

``/configure router rib route-map-delay`` is the delay in seconds before a
changed policy is applied to the RIB, 5 by default. 0 applies it at
once.


.. _zebra-table-import:

zebra Table Import
==================

Zebra supports importing an alternate routing table into the main unicast RIB (URIB).
An imported table will continuously sync all changes to the main URIB as routes are
added or deleted from the alternate table.
Zebra also supports importing into the main multicast RIB (MRIB) which can be used
to affect how multicast RPF lookups are performed as described in :ref: `_pim-multicast-rib`.

An entry of ``/configure router rib kernel-table-import``, keyed by the RIB
and the kernel table, imports that table: ``ipv4-unicast`` or
``ipv6-unicast`` into the main URIB, ``ipv4-multicast`` or
``ipv6-multicast`` into the MRIB. ``distance`` overrides the default
distance of the imported routes. ``policy`` filters the routes that are
imported, without it every route of the table is. The policy only decides:
the commit refuses one that changes something. The
table is one of 1 to 251: the kernel reserves 252 to 255. ``distance`` is
15 by default.

An import takes the routes that the default VRF has in the table. While the
table is the own table of another VRF, its routes are that VRF's and none is
imported: the commit is taken, and ``zebra`` logs a warning with the table and
the VRF, at the import and when a VRF comes later with an imported table. The
copies that were there go with it, and come back when the VRF goes. To get routes
from a VRF into the default one, let *bgpd* leak them
(:ref:`bgp-vrf-route-leaking`), or configure a static route of the default VRF
with a gateway in the other VRF (:ref:`static`).
A commit that imports the main table ``zebra`` runs with (its start option
``-R``, the state leaf ``main-table`` of ``frr-router``) is refused. An
import of it that ``zebra`` finds committed when it starts, made while it
ran with another main table, is kept and not imported, and ``zebra`` logs
it.

::

   /configure policy prefix-list "TABLE-10" prefix 198.51.100.0/24 orlonger
   /configure policy policy-statement "FROM-TABLE-10" entry "nets" from prefix-list "TABLE-10"
   /configure policy policy-statement "FROM-TABLE-10" entry "nets" action type accept
   /configure router rib kernel-table-import ipv4-unicast 10 distance 50
   /configure router rib kernel-table-import ipv4-unicast 10 policy ["FROM-TABLE-10"]
   commit


.. _zebra-fib-push-interface:

zebra FIB push interface
========================

Zebra supports a 'FIB push' interface that allows an external
component to learn the forwarding information computed by the FRR
routing suite. This is a loadable module that needs to be enabled
at startup as described in :ref:`loadable-module-support`.

In FRR, the Routing Information Base (RIB) resides inside
zebra. Routing protocols communicate their best routes to zebra, and
zebra computes the best route across protocols for each prefix. This
latter information makes up the Forwarding Information Base
(FIB). Zebra feeds the FIB to the kernel, which allows the IP stack in
the kernel to forward packets according to the routes computed by
FRR. The kernel FIB is updated through the ``Netlink`` interface.

The FIB push interface aims to provide a cross-platform mechanism to
support scenarios where the router has a forwarding path that is
distinct from the kernel, commonly a hardware-based fast path. In
these cases, the FIB needs to be maintained reliably in the fast path
as well. We refer to the component that programs the forwarding plane
(directly or indirectly) as the Forwarding Plane Manager or FPM.

The relevant zebra code kicks in when zebra is started with the module
``dplane_fpm_nl`` (``-M dplane_fpm_nl``). It attempts to connect to a
server only once one is configured (``fpm address``).

Zebra periodically attempts to connect to the configured FPM server, by
default on the well-known FPM port (``2620``).
Once the connection is up, zebra starts sending messages containing routes
over the socket to the FPM. Zebra sends a complete copy of the forwarding
table to the FPM, including routes that it may have picked up from the kernel.
The existing interaction of zebra with the kernel remains unchanged -- that
is, the kernel continues to receive FIB updates as before.

The FPM messages are netlink messages.

The zebra FPM interface uses replace semantics. That is, if a 'route
add' message for a prefix is followed by another 'route add' message,
the information in the second message is complete by itself, and
replaces the information sent in the first message.

If the connection to the FPM goes down for some reason, zebra sends
the FPM a complete copy of the forwarding table(s) when it reconnects.

The FPM hears what zebra asks of the dataplane, not what the kernel has: no
message says whether the kernel took the change. With EVPN the order can differ
from the kernel's for a short time. When a MAC address leaves a next hop group
that ends, the FPM can hear of the end of the group first and of the new
destination of the MAC only when the kernel has answered zebra's last request
for it. An FPM server has to accept a MAC whose group is gone, and must not
lead it to another group that gets the same number before the new destination
comes.

For more details on the implementation, please read the developer's manual FPM
section.

.. _zebra-router-model:

Router wide settings in the MD-CLI
==================================

zebra's router wide settings are the model-driven module ``frr-router``
(``/configure router``, see :ref:`md-cli`): forwarding, the RIB, nexthop
groups, the kernel interface, the table manager's range, MPLS label blocks,
static LSPs, FEC bindings, static pseudowires and the FPM. A leaf with a
default is a setting of one layer. ``forwarding ipv4`` and ``forwarding
ipv6`` have none: unset, ``zebra`` leaves the kernel's setting as it finds
it. Each leaf's description says when a change takes effect.

::

   edit-config exclusive
   /configure router forwarding ipv6 true
   /configure router rib route-map-delay 1
   /configure router nexthop-group keep-time 60
   /configure router kernel protodown-reason-bit 5
   /configure router mpls global-label-block start 16000
   /configure router mpls global-label-block end 23999
   commit
   quit-config

Settings that no other section of this chapter names:

``rib work-queue-hold-time (0-10000)``
   The time in milliseconds the RIB work queue waits before it runs, 10 by
   default.

``rib zapi-packets (1-10000)``
   The number of ZAPI messages zebra reads from a client before it does
   other work, 1000 by default.

``rib allow-external-route-update true|false``
   Accept that another program changes or deletes in the kernel a route FRR
   installed, instead of installing FRR's route again. Off by default. The
   start option ``-a`` turns it on as well: zebra accepts such changes when
   the option or this leaf asks for it.

``rib resolve-via-backup true|false``
   Whether recursive resolution may use the backup nexthops of a route, on
   by default.

``nexthop-group kernel-install true|false`` and ``protocol-only true|false``
   Whether zebra installs nexthop groups as kernel nexthop objects (on by
   default), and whether it does so only for the nexthop groups that
   protocols create (off by default). A change applies to the routes zebra
   installs after it.

``kernel netlink-batch`` with ``size`` and ``send-threshold``
   The size of the buffer in which zebra batches netlink messages to the
   kernel, and the fill level at which it sends a batch. Without it zebra
   uses its own sizes. Meant for tests.

``kernel protodown-reason-bit (0-31)``
   The reason bit FRR uses for setting protodown, only on Linux with a
   kernel newer than 5.1. 7 by default: if another userspace program uses
   it, change it here. The descriptor for this bit should exist in
   :file:`/etc/iproute2/protodown_reasons.d/` to display with
   :clicmd:`ip -d link show`. Change it only while FRR holds no device: one
   held with the bit of before stays down until that bit is taken off by hand.

``mpls fec-binding PREFIX label LABEL``
   The label bound to the FEC of PREFIX, a value from 16 to 1048575,
   ``explicit-null`` or ``implicit-null``.

``mpls pseudowire IFNAME``
   A static pseudowire on the interface IFNAME, without LDP: ``neighbor``,
   ``local-label`` with ``remote-label``, and ``control-word``. It is set up
   when it has its labels and a neighbor. While LDP holds a pseudowire of
   the device, the static one waits for it.

.. _zebra-vrf-router:

Settings of a VRF in the MD-CLI
===============================

zebra's settings of a VRF are the router of the VRF's entry in the list
of VRFs (:ref:`vrf-model`), ``/configure vrf NAME router``, an augment of
the module ``frr-router``. The entry ``default`` holds the settings of the
default VRF. An entry's Linux VRF is its ``linux-vrf`` leaf, else its
name. An entry whose Linux VRF does not exist yet keeps its settings, and zebra applies them when the VRF
appears. None of these leaves has a default: unset, zebra behaves as
described for each.

::

   edit-config exclusive
   /configure vrf "default" router router-id 10.0.0.1
   /configure vrf "blue" router next-hop-tracking ipv4-resolve-via-default true
   /configure policy policy-statement "INSTALL" default-action type accept
   /configure vrf "blue" router install-filter ipv4 all-protocols ["INSTALL"]
   commit
   quit-config

``router-id A.B.C.D`` and ``ipv6-router-id X:X::X:X``
   The router-id zebra announces to the routing protocols of the VRF, so
   that all daemons use the same one. Unset, zebra chooses the highest
   address of a loopback device of the VRF, else the highest address of
   the VRF. :clicmd:`show [ip] router-id [vrf NAME]` and
   :clicmd:`show ipv6 router-id [vrf NAME]` display it.

``next-hop-tracking``
   ``ipv4-resolve-via-default``, ``ipv6-resolve-via-default``,
   ``ipv4-filter`` and ``ipv6-filter``, see :ref:`zebra-nexthop-tracking`.

``install-filter``
   ``ipv4`` and ``ipv6``, see :ref:`zebra-route-filtering`.

``mpls-fec-nexthop-resolution true|false``
   Whether the LSP of a BGP labeled route may resolve its nexthop
   recursively. Unset, it is off.

FPM Commands
============

The FPM settings are ``/configure router fpm`` of the module
``frr-router`` (:ref:`zebra-router-model`). They are taken by the module
``dplane_fpm_nl``: a ``zebra`` started without it refuses a commit that
gives one of them another value than its default, naming the module,
instead of keeping settings nothing applies. Such settings that ``zebra``
finds committed when it starts without the module, made while it ran
with it or while it did not run, are kept and not applied: ``zebra``
logs this once, and the state leaf ``fpm-module`` of ``frr-router`` is
false.

``fpm server address ADDRESS [port (1-65535)]``
   The FPM server, port 2620 by default. Once configured ``zebra`` will
   attempt to connect to it immediately. A changed address or port makes
   ``zebra`` connect again and send the whole table. Without ``server``
   ``zebra`` closes any current connection and does not connect.

``fpm use-next-hop-groups true|false``
   Use the netlink messages ``RTM_NEWNEXTHOP`` / ``RTM_DELNEXTHOP`` to group
   repeated route next hop information. ``false`` uses the old known FPM
   behavior of including next hop information in the route (e.g.
   ``RTM_NEWROUTE``) messages. A change makes ``zebra`` connect again and
   send the whole table. On by default.

``fpm use-route-replace true|false``
   Use the netlink ``NLM_F_REPLACE`` flag for updating routes instead of two
   different messages to update a route (``RTM_DELROUTE`` +
   ``RTM_NEWROUTE``). A change applies to the route updates after it. On by
   default.

.. clicmd:: show fpm counters [json]

   Show the FPM statistics (plain text or JSON formatted).

   Sample output:

   ::

                        FPM counters
                        ============
                       Input bytes: 0
                      Output bytes: 308
        Output buffer current size: 0
           Output buffer peak size: 308
                 Connection closes: 0
                 Connection errors: 0
        Data plane items processed: 0
         Data plane items enqueued: 0
       Data plane items queue peak: 0
                  Buffer full hits: 0
           User FPM configurations: 1
         User FPM disable requests: 0

.. clicmd:: show fpm status [json]

   Show the FPM status.

.. clicmd:: clear fpm counters

   Reset statistics related to the zebra code that interacts with the
   optional Forwarding Plane Manager (FPM) component.


.. _zebra-dplane:

Dataplane Commands
==================

The zebra dataplane subsystem provides a framework for FIB
programming. Zebra uses the dataplane to program the local kernel as
it makes changes to objects such as IP routes, MPLS LSPs, and
interface IP addresses. The dataplane runs in its own pthread, in
order to off-load work from the main zebra pthread.


.. clicmd:: show zebra dplane [detailed]

   Display statistics about the updates and events passing through the
   dataplane subsystem.


.. clicmd:: show zebra dplane providers

   Display information about the running dataplane plugins that are
   providing updates to a FIB. By default, the local kernel plugin is
   present.


``/configure router rib dataplane-queue-limit (0-10000)`` is the limit on
the number of pending updates that are waiting to be processed by the
dataplane pthread, 200 by default.


DPDK dataplane
==============

The zebra DPDK subsystem programs the dataplane via rte_XXX APIs.
This module needs be compiled in via "--enable-dp-dpdk=yes"
and enabled at start up time via the zebra daemon option "-M dplane_dpdk".

To program the PBR rules as rte_flows you additionally need to set
``/configure router rib pbr-nexthop-resolve true``. This is used to expland the PBR actions into the
{SMAC, DMAC, outgoing port} needed by rte_flow.


.. clicmd:: show dplane dpdk port [detail]

   Displays the mapping table between zebra interfaces and DPDK port-ids.
   Sample output:

   ::
   Port Device           IfName           IfIndex          sw,domain,port

   0    0000:03:00.0     p0               4                0000:03:00.0,0,65535
   1    0000:03:00.0     pf0hpf           6                0000:03:00.0,0,4095
   2    0000:03:00.0     pf0vf0           15               0000:03:00.0,0,4096
   3    0000:03:00.0     pf0vf1           16               0000:03:00.0,0,4097
   4    0000:03:00.1     p1               5                0000:03:00.1,1,65535
   5    0000:03:00.1     pf1hpf           7                0000:03:00.1,1,20479

.. clicmd:: show dplane dpdk pbr flows
   Displays the DPDK stats per-PBR entry.
   Sample output:

   ::
   Rules if pf0vf0
   Seq 1 pri 300
   SRC Match 77.0.0.8/32
   DST Match 88.0.0.8/32
   Tableid: 10000
   Action: nh: 45.0.0.250 intf: p0
   Action: mac: 00:00:5e:00:01:fa
   DPDK flow: installed 0x40
   DPDK flow stats: packets 13 bytes 1586

.. clicmd:: show dplane dpdk counters
 Displays the ZAPI message handler counters

   Sample output:

   ::
             Ignored updates: 0
               PBR rule adds: 1
               PBR rule dels: 0


zebra Terminal Mode Commands
============================

.. clicmd:: show [ip|ipv6] route

   Display current routes which zebra holds in its database.

::

    Router# show ip route
    Codes: K - kernel route, C - connected, L - local, S - static,
           O - OSPF, I - IS-IS, B - BGP,
           T - Table, D - SHARP,
           F - PBR, f - OpenFabric, t - Table-Direct,
           > - selected route, * - FIB route, q - queued, r - rejected, b - backup
           t - trapped, o - offload failure

    K>* 0.0.0.0/0 [0/100] via 192.168.119.1, enp13s0, 00:30:22
    S>  4.5.6.7/32 [1/0] via 192.168.119.1 (recursive), weight 1, 00:30:22
      *                    via 192.168.119.1, enp13s0, weight 1, 00:30:22
    K>* 169.254.0.0/16 [0/1000] is directly connected, virbr2 linkdown, 00:30:22
    L>* 192.168.119.205/32 is directly connected, enp13s0, 00:30:22


.. clicmd:: show [ip|ipv6] route [PREFIX] [nexthop-group]

   Display detailed information about a route. If [nexthop-group] is
   included, it will display the nexthop group ID the route is using as well.

.. clicmd:: show [ip|ipv6] route [vrf NAME|all|table TABLENO] [A.B.C.D|A.B.C.D/M|X:X::X:X|X:X::X:X/M] [nexthop-group [summary [ecmp-count <gt|lt|eq> (1-256)]]] [failed] [json [brief]]

   Display detailed information about routes in the routing table. This command provides comprehensive information about specific routes, including their attributes, nexthops, and other routing details.

   Options:

   - ``vrf NAME|all``: Display routes for a specific VRF or all VRFs
   - ``table TABLENO``: Display routes from a specific routing table (1-4294967295)
   - ``A.B.C.D|A.B.C.D/M``: Display detailed information for a specific IPv4 address or prefix
   - ``X:X::X:X|X:X::X:X/M``: Display detailed information for a specific IPv6 address or prefix
   - ``nexthop-group``: Include nexthop group information in the output
   - ``nexthop-group summary``: Display a concise summary view with ECMP counts and nexthop group IDs instead of full nexthop details
   - ``ecmp-count <gt|lt|eq> N``: Filter routes by ECMP count (requires summary option)
     - ``gt``: Show routes with ECMP count greater than N
     - ``lt``: Show routes with ECMP count less than N
     - ``eq``: Show routes with ECMP count equal to N
   - ``failed``: Show only routes that failed to install in the FIB (kernel). This is useful for troubleshooting route installation issues.
   - ``json``: Display output in JSON format
   - ``brief``: When combined with ``json``, output a minimal set of fields per route (see **Brief JSON view** below).

   The detailed output includes:

   - Route prefix and mask
   - Route type and protocol
   - Administrative distance and metric
   - Nexthop information including:
     - Interface name
     - Nexthop IP address
     - Nexthop type (direct, recursive, etc.)
     - Nexthop group ID (if applicable)
   - Route tags
   - Route timers
   - Route status flags
   - Additional protocol-specific attributes

   Example output:

   ::

      Router# show ip route 192.168.1.0/24 detail
      Routing entry for 192.168.1.0/24
        Known via "ospf", distance 110, metric 20, type intra area
        Last update from 10.0.0.1 on eth0, 00:05:23 ago
        Routing Descriptor Blocks:
        * 10.0.0.1, from 10.0.0.1, via eth0
            Route metric is 20, traffic share count is 1
            Nexthop group ID: 5
            Backup nexthop: 10.0.0.2 via eth1

   When using the JSON output format, the information is structured in a hierarchical JSON object containing all the route details in a machine-readable format.

   **Brief JSON view**

   With ``show [ip|ipv6] route ... json brief`` (and the same with ``vrf NAME``, ``vrf default``, or ``vrf all``), zebra outputs a minimal JSON structure per route instead of the full route object. Each route object in the brief view includes at least:

   - ``protocol``, ``selected``, ``destSelected``, ``distance``, ``metric``, ``installed``, ``nexthopGroupId``, ``uptime``, ``offloaded``

   With ``vrf all json brief``, the top-level structure is an object whose keys are VRF names (e.g. ``"default"``), each containing the same array of brief route objects.

   **Nexthop Group Summary View**

   When using the ``nexthop-group summary`` option, instead of showing all individual nexthops for each route, this displays a concise view showing ECMP counts, nexthop group IDs, and status flags.

   The summary output includes:

   - Route prefix and protocol
   - Received/Installed NHG ID: The nexthop group IDs (received from protocol / installed in kernel)
   - ECMP/FIB count: Number of ECMP paths / Number of paths installed in FIB
   - Status: Route installation status (Installed, Queued, Failed)
   - Flags: Nexthop group flags (Valid, Installed, Recursive, etc.)

   Example showing routes with exactly 2 ECMP paths:

   ::

      Router# show ip route bgp nexthop-group summary ecmp-count eq 2
      B>  192.168.1.0/24 [20/0] Rcv/Ins NHG ID: 100/100 ECMP/FIB count: 2/2 Status: Installed Flags: Valid, Installed
      B>* 192.168.2.0/24 [20/0] Rcv/Ins NHG ID: 101/101 ECMP/FIB count: 2/2 Status: Installed Flags: Valid, Installed
      B>  192.168.3.0/24 [20/0] Rcv/Ins NHG ID: 102/102 ECMP/FIB count: 2/2 Status: Installed Flags: Valid, Installed
      B>  192.168.4.0/24 [20/0] Rcv/Ins NHG ID: 103/103 ECMP/FIB count: 2/2 Status: Installed Flags: Valid, Installed

   Example showing routes with less than 2 ECMP paths:

   ::

      Router# show ip route ospf nexthop-group summary ecmp-count lt 2
      O>  192.168.10.0/24 [110/20] Rcv/Ins NHG ID: 150/151 ECMP/FIB count: 1/1 Status: Installed Flags: Valid, Recursive

   JSON output example:

   ::

      Router# show ip route bgp nexthop-group summary ecmp-count eq 1 json
      {"192.168.10.0/24":[{
        "prefix":"192.168.10.0/24",
        "prefixLen":24,
        "protocol":"bgp",
        "vrfId":0,
        "vrfName":"default",
        "selected":true,
        "destSelected":true,
        "distance":20,
        "metric":0,
        "installed":true,
        "table":254,
        "nexthopGroupId":200,
        "ecmpCount":1,
        "fibInstalledCount":1,
        "installedNexthopGroupId":200,
        "receivedNexthopGroupId":200,
        "nexthopGroupFlags":9,
        "nexthopGroupValid":"true"
      }]}

   The summary view is particularly useful for:

   - Quickly identifying routes with specific ECMP configurations
   - Troubleshooting nexthop group installation issues
   - Monitoring ECMP load-balancing configurations
   - Verifying routes have the expected number of paths

   **Viewing Failed Routes**

   The ``failed`` option filters the output to show only routes that have failed
   to install in the FIB. This is useful for troubleshooting route installation
   issues.

   ::

      Router# show ip route failed
      Codes: K - kernel route, C - connected, L - local, S - static,
             O - OSPF, I - IS-IS, B - BGP,
             T - Table, F - PBR,
             f - OpenFabric, t - Table-Direct,
             > - selected route, * - FIB route, q - queued, r - rejected, b - backup
             t - trapped, o - offload failure

      r>* 0.0.0.0/0 [20/0] via 10.0.0.1, Ethernet120, rejected

.. clicmd:: show [ip|ipv6] route summary

   Display summary information about routes received from each protocol.
   This command displays the entries received from each route and as such
   this total can be more than the actual number of FIB routes.  Finally
   due to the way that linux supports local and connected routes the FIB
   total may not be exactly what is shown in the equivalent `ip route show`
   command to see the state of the linux kernel.

.. clicmd:: show interface [NAME] [{vrf VRF|brief}] [json]

.. clicmd:: show interface [NAME] [{vrf all|brief}] [json]

.. clicmd:: show interface [NAME] [{vrf VRF|brief}] [nexthop-group]

.. clicmd:: show interface [NAME] [{vrf all|brief}] [nexthop-group]

   Display interface information. If no extra information is added, it will
   dump information on all interfaces. If [NAME] is specified, it will display
   detailed information about that single interface. If [nexthop-group] is
   specified, it will display nexthop groups pointing out that interface.

   If the ``json`` option is specified, output is displayed in JSON format.

.. clicmd:: show ip protocol

.. clicmd:: show ip forward

   Display whether the host's IP forwarding function is enabled or not.
   Almost any UNIX kernel can be configured with IP forwarding disabled.
   If so, the box can't work as a router.

.. clicmd:: show ipv6 forward

   Display whether the host's IP v6 forwarding is enabled or not.

.. clicmd:: show ip neighbor [json]

   Display the ip neighbor table

.. clicmd:: show ipv6 neighbor [json]

   Display the ipv6 neighbor table

.. clicmd:: show neighbor [json]

   Display the v4 and v6 neighbor table.

.. clicmd:: show pbr rule

   Display the pbr rule table with resolved nexthops

.. clicmd:: show zebra

   Display various statistics related to the installation and deletion
   of routes, neighbor updates, and LSP's into the kernel.  In addition
   show various zebra state that is useful when debugging an operator's
   setup.

.. clicmd:: show zebra client [summary|json]

   Display statistics about clients that are connected to zebra.  This is
   useful for debugging and seeing how much data is being passed between
   zebra and it's clients.  If the summary form of the command is chosen
   a table is displayed with shortened information.  The json form of
   the command dumps the client information in json.

.. clicmd:: show zebra router table summary

   Display summarized data about tables created, their afi/safi/tableid
   and how many routes each table contains.  Please note this is the
   total number of route nodes in the table.  Which will be higher than
   the actual number of routes that are held.

.. clicmd:: show nexthop-group rib [ID] [singleton [ip|ip6]] [type] [json [brief]]

   Display nexthop groups created by zebra.  If you specify singleton you would like to see the singleton
   nexthop groups that do have an afi. [type] allows you to filter those
   only coming from a specific NHG type (protocol).  A nexthop group
   that has `Initial Delay`, means that this nexthop group entry
   was not installed because no-one was using it at that point and
   Zebra can delay installing this route until it is used by something
   else.

   With **json**, the output is in JSON format.  **brief** may only be
   given together with **json** (after it); it omits the full-detail
   fields (type, refCount, timeToDeletion) and shows a condensed nexthop
   list; groups with dependencies list only ``depends`` and not
   per-nexthop detail.

.. clicmd:: show <ip|ipv6> zebra route dump [<vrf> VRFNAME]

   It dumps all the routes from RIB with detailed information including
   internal flags, status etc. This is defined as a hidden command.


Router-id
=========

Many routing protocols require a router-id to be configured. To have a
consistent router-id across all daemons, zebra announces one per VRF: it is
``router-id`` and ``ipv6-router-id`` of the router of the VRF's entry
(:ref:`zebra-vrf-router`), else one zebra chooses from the addresses of
the VRF.

.. clicmd:: show [ip] router-id [vrf NAME]

   Display the IPv4 router-id of the VRF, the default VRF without ``vrf``.

.. clicmd:: show ipv6 router-id [vrf NAME]

   Display the IPv6 router-id of the VRF.

.. _zebra-sysctl:

sysctl settings
===============

The linux kernel has a variety of sysctl's that affect it's operation as a router.  This
section is meant to act as a starting point for those sysctl's that must be used in
order to provide FRR with smooth operation as a router.  This section is not meant
as the full documentation for sysctl's.  The operator must use the sysctl documentation
with the linux kernel for that. The following link has helpful references to many relevant
sysctl values:  https://www.kernel.org/doc/Documentation/networking/ip-sysctl.txt

Expected sysctl settings
------------------------

.. option:: net.ipv4.ip_forward = 1

   This global option allows the linux kernel to forward (route) ipv4 packets incoming from one
   interface to an outgoing interface. If this is set to 0, the system will not route transit
   ipv4 packets, i.e. packets that are not sent to/from a process running on the local system.

.. option:: net.ipv4.conf.{all,default,<interface>}.forwarding = 1

   The linux kernel can selectively enable forwarding (routing) of ipv4 packets on a per
   interface basis. The forwarding check in the kernel dataplane occurs against the ingress
   Layer 3 interface, i.e. if the ingress L3 interface has forwarding set to 0, packets will not
   be routed.

.. option:: net.ipv6.conf.{all,default,<interface>}.forwarding = 1

   This per interface option allows the linux kernel to forward (route) transit ipv6 packets
   i.e. incoming from one Layer 3 interface to an outgoing Layer 3 interface.
   The forwarding check in the kernel dataplane occurs against the ingress Layer 3 interface,
   i.e. if the ingress L3 interface has forwarding set to 0, packets will not be routed.

.. option:: net.ipv6.conf.all.keep_addr_on_down = 1

   When an interface is taken down, do not remove the v6 addresses associated with the interface.
   This option is recommended because this is the default behavior for v4 as well.

.. option:: net.ipv6.route.skip_notify_on_dev_down = 1

   When an interface is taken down, the linux kernel will not notify, via netlink, about routes
   that used that interface being removed from the FIB.  This option is recommended because this
   is the default behavior for v4 as well.

Optional sysctl settings
------------------------

.. option:: net.ipv4.conf.{all,default,<interface>}.bc_forwarding = 0

   This per interface option allows the linux kernel to optionally allow Directed Broadcast
   (i.e. Routed Broadcast or Subnet Broadcast) packets to be routed onto the connected network
   segment where the subnet exists.
   If the local router receives a routed packet destined for a broadcast address of a connected
   subnet, setting bc_forwarding to 1 on the interface with the target subnet assigned to it will
   allow non locally-generated packets to be routed via the broadcast route.
   If bc_forwarding is set to 0, routed packets destined for a broadcast route will be dropped.
   e.g.
   Host1 (SIP:192.0.2.10, DIP:10.0.0.255) -> (eth0:192.0.2.1/24) Router1 (eth1:10.0.0.1/24) -> BC
   If net.ipv4.conf.{all,default,<interface>}.bc_forwarding=1, then Router1 will forward each
   packet destined to 10.0.0.255 onto the eth1 interface with a broadcast DMAC (ff:ff:ff:ff:ff:ff).

.. option:: net.ipv4.conf.{all,default,<interface>}.arp_accept = 1

   This per interface option allows the linux kernel to optionally skip the creation of ARP
   entries upon the receipt of a Gratuitous ARP (GARP) frame carrying an IP that is not already
   present in the ARP cache. Setting arp_accept to 0 on an interface will ensure NEW ARP entries
   are not created due to the arrival of a GARP frame.
   Note: This does not impact how the kernel reacts to GARP frames that carry a "known" IP
   (that is already in the ARP cache) -- an existing ARP entry will always be updated
   when a GARP for that IP is received.

.. option:: net.ipv4.conf.{all,default,<interface>}.arp_ignore = 0

   This per interface option allows the linux kernel to control what conditions must be met in
   order for an ARP reply to be sent in response to an ARP request targeting a local IP address.
   When arp_ignore is set to 0, the kernel will send ARP replies in response to any ARP Request
   with a Target-IP matching a local address.
   When arp_ignore is set to 1, the kernel will send ARP replies if the Target-IP in the ARP
   Request matches an IP address on the interface the Request arrived at.
   When arp_ignore is set to 2, the kernel will send ARP replies only if the Target-IP matches an
   IP address on the interface where the Request arrived AND the Sender-IP falls within the subnet
   assigned to the local IP/interface.

.. option:: net.ipv4.conf.{all,default,<interface>}.arp_notify = 1

   This per interface option allows the linux kernel to decide whether to send a Gratuitous ARP
   (GARP) frame when the Layer 3 interface comes UP.
   When arp_notify is set to 0, no GARP is sent.
   When arp_notify is set to 1, a GARP is sent when the interface comes UP.

.. option:: net.ipv6.conf.{all,default,<interface>}.ndisc_notify = 1

   This per interface option allows the linux kernel to decide whether to send an Unsolicited
   Neighbor Advertisement (U-NA) frame when the Layer 3 interface comes UP.
   When ndisc_notify is set to 0, no U-NA is sent.
   When ndisc_notify is set to 1, a U-NA is sent when the interface comes UP.

Useful sysctl settings
----------------------

.. option:: net.ipv6.conf.all.use_oif_addrs_only = 1

   When enabled, the candidate source addresses for destinations routed via this interface are
   restricted to the set of addresses configured on this interface (RFC 6724 section 4).  If
   an operator has hundreds of IP addresses per interface this solves the latency problem.

Debugging
=========

.. clicmd:: debug zebra mpls [detailed]

   MPLS-related events and information.

.. clicmd:: debug zebra events

   Zebra events

.. clicmd:: debug zebra nht [detailed]

   Nexthop-tracking / reachability information

.. clicmd:: debug zebra vxlan

   VxLAN (EVPN) events

.. clicmd:: debug zebra pseudowires

   Pseudowire events.

.. clicmd:: debug zebra packet [<recv|send>] [detail]

   ZAPI message and packet details

.. clicmd:: debug zebra kernel

   Kernel / OS events.

.. clicmd:: debug zebra kernel msgdump [<recv|send>]

   Raw OS (netlink) message details.

.. clicmd:: debug zebra rib [detailed]

   RIB events.

.. clicmd:: debug zebra fpm

   FPM (forwarding-plane manager) events.

.. clicmd:: debug zebra dplane [detailed]

   Dataplane / FIB events.

.. clicmd:: debug zebra pbr

   PBR (policy-based routing) events.

.. clicmd:: debug zebra evpn mh <es|mac|neigh|nh>

   EVPN multi-hop events.

.. clicmd:: debug zebra nexthop [detail]

   Nexthop and nexthop-group events.

.. clicmd:: debug zebra srv6

   Segment Routing for IPv6 dataplane debugging.

.. clicmd:: debug zebra tc

   Traffic Control debugging.

Scripting
=========

``/configure router rib on-rib-process-script SCRIPT`` sets a Lua script for
the :ref:`on-rib-process-dplane-results` hook call. SCRIPT is the basename
of the script, without ``.lua``. Unset, no script runs at the hook call.
The leaf exists only in a build with scripting.

Data structures
---------------

.. _const-struct-zebra-dplane-ctx:

const struct zebra_dplane_ctx
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

.. code-block:: console

   * integer zd_op
   * integer zd_status
   * integer zd_provider
   * integer zd_vrf_id
   * integer zd_table_id
   * integer zd_ifname
   * integer zd_ifindex
   * table rinfo (if zd_op is DPLANE_OP_ROUTE*, DPLANE_NH_*)

     * prefix zd_dest
     * prefix zd_src
     * integer zd_afi
     * integer zd_safi
     * integer zd_type
     * integer zd_old_type
     * integer zd_tag
     * integer zd_old_tag
     * integer zd_metric
     * integer zd_old_metric
     * integer zd_instance
     * integer zd_old_instance
     * integer zd_distance
     * integer zd_old_distance
     * integer zd_mtu
     * integer zd_nexthop_mtu
     * table nhe

       * integer id
       * integer old_id
       * integer afi
       * integer vrf_id
       * integer type
       * nexthop_group ng
       * nh_grp
       * integer nh_grp_count

     * integer zd_nhg_id
     * nexthop_group zd_ng
     * nexthop_group backup_ng
     * nexthop_group zd_old_ng
     * nexthop_group old_backup_ng

   * integer label (if zd_op is DPLANE_OP_LSP_*)
   * table pw (if zd_op is DPLANE_OP_PW_*)

     * integer type
     * integer af
     * integer status
     * integer flags
     * integer local_label
     * integer remote_label

   * table macinfo (if zd_op is DPLANE_OP_MAC_*)

     * integer vid
     * integer br_ifindex
     * ethaddr mac
     * integer vtep_ip
     * integer is_sticky
     * integer nhg_id
     * integer update_flags

   * table rule (if zd_op is DPLANE_OP_RULE_*)

     * integer sock
     * integer unique
     * integer seq
     * string ifname
     * integer priority
     * integer old_priority
     * integer table
     * integer old_table
     * integer filter_bm
     * integer old_filter_bm
     * integer fwmark
     * integer old_fwmark
     * integer dsfield
     * integer old_dsfield
     * integer ip_proto
     * integer old_ip_proto
     * prefix src_ip
     * prefix old_src_ip
     * prefix dst_ip
     * prefix old_dst_ip

   * table iptable (if zd_op is DPLANE_OP_IPTABLE_*)

     * integer sock
     * integer vrf_id
     * integer unique
     * integer type
     * integer filter_bm
     * integer fwmark
     * integer action
     * integer pkt_len_min
     * integer pkt_len_max
     * integer tcp_flags
     * integer dscp_value
     * integer fragment
     * integer protocol
     * integer nb_interface
     * integer flow_label
     * integer family
     * string ipset_name

   * table ipset (if zd_op is DPLANE_OP_IPSET_*)
     * integer sock
     * integer vrf_id
     * integer unique
     * integer type
     * integer family
     * string ipset_name

   * table neigh (if zd_op is DPLANE_OP_NEIGH_*)

     * ipaddr ip_addr
     * table link

       * ethaddr mac
       * ipaddr ip_addr

     * integer flags
     * integer state
     * integer update_flags

   * table br_port (if zd_op is DPLANE_OP_BR_PORT_UPDATE)

     * integer sph_filter_cnt
     * integer flags
     * integer backup_nhg_id


.. _const-struct-nh-grp:

const struct nh_grp
^^^^^^^^^^^^^^^^^^^

.. code-block:: console

   * integer id
   * integer weight


.. _zebra-hook-calls:

Zebra Hook calls
----------------

.. _on-rib-process-dplane-results:

on_rib_process_dplane_results
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

Called when RIB processes dataplane events.
Set script location with ``/configure router rib on-rib-process-script SCRIPT``.

**Arguments**

* :ref:`const struct zebra_dplane_ctx<const-struct-zebra-dplane-ctx>` ctx


.. code-block:: lua

   function on_rib_process_dplane_results(ctx)
      log.info(ctx.rinfo.zd_dest.network)
      return {}
