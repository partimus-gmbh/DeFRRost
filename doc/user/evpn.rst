.. _evpn:

****
EVPN
****

:abbr:`EVPN` stands for Ethernet Virtual Private Network. This is an extension
of BGP that enables the signaling of bridged (L2) and routed (L3)
:abbr:`VPNs (Virtual Private Networks)` over a common network. EVPN is described
in :rfc:`7432` and is updated by several additional RFCs and IETF drafts
including :rfc:`9135` (Integrated Routing and Bridging in Ethernet VPN),
:rfc:`9136` (IP Prefix Advertisement in Ethernet VPN), :rfc:`8584` (Framework
for Ethernet VPN Designated Forwarder Election Extensibility), and :rfc:`8365`
(A Network Virtualization Overlay Solution Using Ethernet VPN). FRR supports
All-Active Layer-2 Multihoming for devices (MHD) via LACP Ethernet Segments as
well as both Symmetric and Asymmetric IRB.  FRR implements MAC-VRFs using a
"VLAN-Based Service Interface" (:rfc:`7432`) and performs processing of
Symmetric IRB routes following the "Interface-less IP-VRF-to-IP-VRF Model"
(:rfc:`9136`).

.. _evpn-concepts:

EVPN Concepts
=============
BGP-EVPN is the control plane for the transport of Ethernet frames, regardless
of whether those frames are bridged or routed. In the case of a VLAN-Based
Service Interface with VXLAN encap, a single
:abbr:`VNI (VXLAN Network Identifier)` is used to represent an EVPN
Instance (EVI) and will have its own Route Distinguisher and set of
Import/Export Route-Targets.

A VNI is considered to be either Layer-2 (tied to a MAC-VRF) or Layer-3
(tied to an IP-VRF), which indicates what kind of information is represented by
the VRF. An IP-VRF represents a routing table (operating in much the same way as
a VRF traditionally operates in L3VPN), while a MAC-VRF represents a bridging
table i.e. MAC (fdb) and ARP/NDP entries.

A MAC-VRF can be thought of as a VLAN with or without an SVI associated with it.
An :abbr:`SVI (Switched Virtual Interface)` is a Layer-3 interface bound to a
bridging domain. In Linux an SVI can either be a traditional bridge or a VLAN
subinterface of a VLAN-aware bridge.  If there is an SVI for the VLAN, ARP/NDP
entries can be bound to the MACs within the broadcast domain. Without an SVI,
the VLAN operates in traditional L2 fashion and MACs are the only type of host
addresses known within the VLAN.

In the same way that there can be a many-to-one relationship of SVIs to a VRF,
there can also be a many-to-one relationship of MAC-VRFs (L2VNIs) to an IP-VRF
(L3VNI). In FRR the L3VNI association for an L2VNI is determined by the
presence of an SVI for the VLAN and the VRF membership of the SVI.
If an L2VNI does not have an SVI or its SVI is not enslaved to a VRF, the L2VNI
will be associated with the "default" VRF. If an L2VNI has an SVI whose master
device is a VRF, then that L2VNI will be associated with its master VRF.

In frr-services a bridge domain names its tenant VRF in its ``vrf`` leaf, an
entry of the list of VRFs (:ref:`vrf-model`), and the default VRF is the
entry named ``default``. A bridge domain is linked to the L3VNI of its own
VRF only, through an SVI in that VRF's Linux VRF. A bridge domain without
an SVI is reported in the default VRF and is linked to no L3VNI, see
:ref:`evpn-default-vrf`.

.. _evpn-route-targets:

EVPN Route Targets
==================

EVPN uses Route Targets (BGP extended communities, :rfc:`4360`) to describe
which IP-VRFs and which EVIs / L2VNIs participate in which virtual
network. Route Targets consist of a global administrator and a local
administrator, they are commonly written as ``<global-admin>:<local-admin>``.


Every EVPN route is advertised with the export Route Targets of the
IP-VRF or EVI it originates from (one exception are Ethernet Segment
routes, which carry an ES-Import Route Target derived from the ESI instead).
Every receiving router imports routes into exactly those IP-VRFs and
EVIs whose import Route Targets match a Route Target carried by the
route.

The single most important rule for reasoning about EVPN route exchange is:

.. important::

   IP-VRFs and EVIs are identified by Route Targets, never by
   labels (VNIs or MPLS labels). The Route Targets alone determine into
   which IP-VRF or EVI a received route is imported. The label carried
   in a route (e.g. in the MPLS Label1 field) is never used to determine
   the import destination.

The VNI or MPLS label carried in an EVPN route is purely dataplane
information. It tells the ingress VTEP (VTEP that encapsulates traffic
and then forwards the encapsulated traffic to the egress VTEP) which
label to put on the wire so that the egress VTEP (VTEP that receives
encapsulated traffic from the ingress VTEP, decapsulates it and then forwards the
decapsulated traffic) can map received packets to the right VRF or bridge
domain (see :ref:`bgp-evpn-downstream-vni`). Labels do not have to match
between different peers for routes to be imported.
Consequently, a Route Target mismatch shows up as routes missing from the
receiving IP-VRFs / EVIs, while a label (VNI / MPLS Label) problem shows
up as imported routes whose traffic is dropped or misdelivered by the dataplane.

Route Targets can be configured manually, derived automatically, and for
the import direction, matched with wildcards. The concepts are described in
the next two sections. The configuration commands are documented in
:ref:`bgp-evpn-route-target-configuration`.


.. _evpn-wildcard-route-targets:

Wildcard Route Targets
----------------------

We discern between **fully qualified Route Targets**
(``AS2:N``, ``AS4:N``, ``A.B.C.D:N``) and **wildcard Route Targets** (``*:N``).
Wildcard Route Targets are not standardised, they are a convenience
feature of FRR. Fully qualified Route Targets are normal Route Targets according
to :rfc:`4360`.

Wildcard Route Targets ``*:N`` match any fully qualified Route Target
whose local administrator is ``N``, regardless of the global administrator
(AS number ``AS2:N`` / ``AS4:N`` or IPv4 address ``A.B.C.D:N``).

In EVPN environments, the local administrator is typically the IP-VRF's or EVI's
VNI. This assumes that the administrator configures all peers to use the same VNI
for the same IP-VRF or EVI. If you make (excessive) use of the Downstream-VNI
feature, you likely have to configure Route Targets manually.

2-byte-AS Route Targets (``AS2:N``) have a 4-byte local administrator and
the full four bytes of the local administrator value are compared against ``N``.
4-byte-AS (``AS4:N``) and IPv4-address (``A.B.C.D:N``) Route Targets have
only a 2-byte local administrator. When the 2-byte local administrator is
compared against ``N``, there must be an exact match.

Therefore ``route-target import *:52`` matches e.g. ``64496:52``,
``4200000000:52`` and ``192.0.2.1:52``, while ``route-target import
*:70000`` can only match 2-byte-AS Route Targets such as ``64496:70000``,
because 70000 does not fit in the 2-byte local administrator of the other
types.

Wildcard Route Targets are particularly useful in eBGP fabrics, where each
leaf has a unique AS number and thus **by default** uses a unique ``AS:VNI``
Route Target. As a consequence those leafs originate routes with **different
Route Targets for the same IP-VRFs or EVIs**. Because without explicitly
importing every other leaf's Route Targets, there would be **no or limited
connectivity**, you typically want to import routes from **all Leafs**.

Without Wildcard Route Targets, there would be a huge overhead,
both operationally (adding one leaf requires you to update the configuration
on all other leafs) and in terms of configuration size (every leaf would have
to list every other leaf's Route Target).

Wildcard Route Targets solve this problem: **A single wildcard import Route Target
imports routes from all other leafs without having to list every leaf AS**

Note that you can override the automatic export Route Targets and e.g.
use the same ``<Manual AS>:VNI`` Route Target on all leafs.

.. _evpn-automatic-route-targets:

Automatic Route Targets
-----------------------

By default FRR derives one automatic Route Target per direction (import and
export) for every IP-VRF with an L3VNI and for every EVI / L2VNI, unless a manual
Route Target is configured for a respective direction. This allows EVPN to
mostly work out of the box without any manual route-target configuration.

.. important::
   Automatic import Route Targets for IP-VRFs with L3VNI and EVIs / L2VNIs
   are wildcard Route Targets and derived as ``*:VNI``, i.e. the
   local administrator value used for matching incoming routes is the VNI.
   See :ref:`evpn-wildcard-route-targets` for more details about why and how.

.. important::
   Automatic export Route Targets for IP-VRFs with L3VNI and EVIs / L2VNIs
   are fully qualified 2-byte-AS Route Targets (type ``0x00``, :rfc:`4360` section 3.1)
   and derived as ``(AS & 0xFFFF):VNI``.
   The global administrator value ``(AS & 0xFFFF)`` is the low order 2 bytes
   of the AS number of the originating BGP instance and the local administrator
   value is the VNI.


Because Route Targets only offer 48 bits of payload, it is not possible to encode
a full 4-byte AS number or 4-byte IPv4 address together with a 24-bit / 3-byte VNI.
Therefore, the automatic export Route Target uses only the
low order 2 bytes of the AS number.

The low order 2 bytes of an AS number can easily be derived from its asdot+ notation,
because they are simply the last of the two integers. :rfc:`5396` defines asdot+ as

.. code-block:: none

   a syntax scheme of representing all AS numbers using a notation of two integer
   values joined by a period character:
   <high order 16-bit value in decimal>.<low order 16-bit value in decimal>
   Using asdot+ notation, an AS number of value 65526 would be represented as
   the string "0.65526" and an AS number of value 65546 would be represented as
   the string "1.10".

As a neat side-effect, this allows using and allocating blocks of AS numbers
for different purposes in an intuitive way, e.g. assigning a block of AS numbers
``123.<low order 2 bytes>`` to a pod.
``123`` becomes kind of a prefix, conceptually similar to IP prefixes.
With this example, all leafs within a pod would originate their routes with different
Route Targets, which can be useful e.g. for debugging.
The opposite is also possible, e.g. defining a block as ``<low order 2 bytes>.123``,
to have all leafs within a pod originate their routes with the same Route Target.

Whether the automatic Route Target is used at all is controlled per
direction with the ``auto-route-target`` command (available for both
IP-VRFs and per EVI / L2VNI). The default mode, ``add-if-no-manual``,
adds the automatic Route Target only as long as no manual Route Target
is configured for that direction, and configuring a manual Route Target
will "remove" the automatic Route Target. The other two modes,
``add-always`` and ``add-never`` force the automatic Route Target on or off
independently of manual configuration.

Note that the configuration syntax is deliberately verbose: Automatic Route
Targets do not override, they are additive and simply appended to the list of
effective (operationally active) Route Targets.
See :ref:`bgp-evpn-route-target-configuration` for the exact syntax.


For interoperability with implementations that follow :rfc:`8365` section
5.1.2.1, ``auto-route-target <import|export|both> rfc8365-compatible``
changes the encoding of the automatic Route Target: the VXLAN encapsulation
type is encoded in the upper byte of the local administrator field, in
front of the VNI. On the import side the wildcard then matches this RFC
8365 encoded local administrator value instead.


.. _evpn-linux-vxlan-dataplane:

The Linux (VXLAN) Dataplane
============================

The Linux kernel network stack or dataplane was not built with EVPN in mind,
and does not line up well with the EVPN forwarding model. Therefore, configuration
may seem counterintuitive or overcomplicated.

.. topic:: TL;DR

   - Traditional VXLAN Device: A VXLAN device that can only receive traffic for a single VNI
   - Single VXLAN Device (SVD): A VXLAN device that can receive traffic for multiple VNIs
   - ``external`` flag (``VXLAN_F_COLLECT_METADATA``): Flag that allows a VXLAN device to receive traffic for *all* VNIs for a specific UDP ports, makes the device a "Single VXLAN Device", without ``vnifilter`` flag only one ``external`` VXLAN Device can exist per port
   - ``vnifilter`` flag (``VXLAN_F_VNIFILTER``): Only used together with ``external``, allows multiple ``external`` VXLAN devices to co-exist on the same port by limiting which VNIs are received on each device
   - **Single VXLAN Devices are the recommended approach for all EVPN deployments**
   - When using Single VXLAN Devices, it is good practice to always use ``vnifilter`` flag

Single VXLAN Devices (SVD)
-----------------------------
An :abbr:`SVD (Single VXLAN Device)` is a particular way of configuring a VXLAN
device or interface on Linux. This naming is particularly unfortunate, as it does
cause more confusion than it resolves until you understand what is actually going
on behind the scenes.
A better name would perhaps be :abbr:`MVVI (Multi-VNI VXLAN Interface)`,
which stands for "Multi-VNI VXLAN Interface".

In order to understand why SVDs are called SVDs, we have to look into the history
of VXLAN support in the Linux kernel.

When VXLAN support was first added to the Linux kernel, you had to create one VXLAN
device per VNI. This is what we now call the "Traditional VXLAN Device" model.
Creating one VXLAN device per VNI quickly leads to scaling issues, particularly in
datacenter deployments with thousands of VNIs.

``VXLAN_F_COLLECT_METADATA`` and the ``external`` flag
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

Due to these scaling issues, support for receiving multiple VNIs on a single VXLAN
device was added in `kernel commit ee122c79d4227f6ec642157834b6a90fcffa4382
("vxlan: Flow based tunneling") <https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/commit/?id=ee122c79d4227f6ec642157834b6a90fcffa4382>`__.
In the kernel, the flag controlling this behaviour is called ``VXLAN_F_COLLECT_METADATA``.
In ``ip link`` this is the ``external`` flag.
While, technically, the naming is correct, as it indicates "whether an external
control plane (e.g. ip route encap) or the internal FDB should be used", it is also
not very intuitive.
In order to create a VXLAN device with this flag set, use

.. code-block:: shell

   ip link add dev <vxlanif> type vxlan external ...

**This flag is what essentially makes a VXLAN device a "Single VXLAN Device"!**

A VXLAN device with the ``external`` flag set **will receive traffic for all VNIs**
for a specific UDP Port on the entire system, and there **can be only ONE of
them per UDP Port (unless you add the** ``vnifilter`` **flag!)**

When you attempt to add a second VXLAN device with the ``external`` flag, without
using the ``vnifilter`` flag, you will get the following error:

.. code-block:: shell

   ip link add dev vxlan0 type vxlan external
   ip link add dev vxlan1 type vxlan external

   Error: A VXLAN device with the specified VNI already exists.


This is also where the name comes from: You only have **one** (a single)
VXLAN device on your system which handles all VNIs.
Nowadays (with the ``vnifilter`` flag), this means that for normal use cases,
you only have **one** (a single) VXLAN interface per bridge, handling all
VNIs of this bridge.

When this flag is active, you must use

.. code-block:: shell

   bridge vlan add dev <vxlanif> vid <vlan>
   bridge vlan add dev <vxlanif> vid <vlan> tunnel_info id <vni>

to map the VNI to a VLAN on a specific VXLAN device. The VXLAN interface must be
enslaved to a bridge for this to work. Note that depending on the Linux version,
you may be able to omit the first command.


``VXLAN_F_VNIFILTER`` and the ``vnifilter`` flag
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
At some point it was recognized that there are valid use cases for having
multiple "Single VXLAN Devices" on the same port on the same system
(and even on the same bridge). Therefore, in
`kernel commit f9c4bb0b245cee35ef66f75bf409c9573d934cf9
("vxlan: vni filtering support on collect metadata device") <https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/commit/?id=f9c4bb0b245cee35ef66f75bf409c9573d934cf9>`__,
the possibility to have multiple SVDs was added, using the ``vnifilter`` flag
(called ``VXLAN_F_VNIFILTER`` in the kernel).

This flag limits which VNIs are received on a specific "Single VXLAN Device",
ultimately allowing you to have multiple "Single VXLAN Devices" on the same
UDP Port on the same system... and even on the same bridge!

In order to create a VXLAN device with this flag set, use

.. code-block:: shell

   ip link add dev <vxlanif> type vxlan external vnifilter ...

**The vnifilter flag only works when the** ``external`` **flag is also set**

With this flag active, you must use

.. code-block:: shell

   bridge vlan vni add dev <vxlanif> vni <vni>

on the VXLAN device in order to allow this device to receive traffic for
the specified VNI. It works even when the VXLAN device is not enslaved to a bridge.
This command must be used **in addition to** the
``bridge vlan add dev <vxlanif> vid <vlan> tunnel_info id <vni>`` command!

Traditional VXLAN Devices
-----------------------------
A "Traditional VXLAN Device" is a VXLAN device without the ``external`` flag set.
A Traditional VXLAN Device will only receive traffic for a single VNI. This means
that in a multi-VNI environment, you need to create one Traditional
VXLAN Device per VNI.

.. _evpn-downstream-vni-rp-filter:

Downstream VNI and rp_filter
----------------------------

.. important::

   When you use the Linux Kernel VXLAN dataplane,
   **Downstream VNI needs** ``rp_filter=0`` **on the L3SVI (SVI used to map the L3VNI to a VRF).**

   The kernel uses the higher of ``net.ipv4.conf.all.rp_filter`` and the value of the interface.


Example setup:

- Our local VTEP 10.1.1.1 has ``vrf-A`` with L3VNI 1234.
- On ``vxlan0`` VLAN 1234 is mapped to VNI 1234 (the local VLAN ID is arbitrary)
- The L3SVI of ``vrf-A`` is ``l3-a`` (it has VLAN 1234 and is in ``vrf-A``, no IPv4 address)
- The remote VTEP 10.254.254.254 uses VNI 9999 for the same VRF.
- The remote VTEP advertises a default route as EVPN type-5 with VNI 9999.
- zebra installs that route in ``vrf-A`` as a downstream VNI route on
  ``vxlan0``:

  .. code-block:: shell

     # ip route show vrf vrf-A default
     default nhid 55 encap ip id 9999 src 10.1.1.1 dst 10.254.254.254 ttl 0 tos 0 via 10.254.254.254 dev vxlan0 proto bgp metric 20 onlink

- Our local VTEP announces a Type 5 Route for 203.0.113.0/24 with VNI 1234 in ``vrf-A``

Now a remote host with 10.98.11.2 pings our local host with 203.0.113.62 (which is in ``vrf-A``).

The remote VTEP encapsulates it with our local VNI 1234.
When our local VTEP receives the packet, ``vxlan0`` decapsulates
it into VLAN 1234, so it arrives on ``l3-a``. The reverse route for
10.98.11.2 in ``vrf-A`` is the default route above, which points to
``vxlan0``, not to ``l3-a``.

``__fib_validate_source()`` therefore finds no route via the receiving
device. Because ``l3-a`` has no IPv4 address, it then rejects the packet for
any non-zero ``rp_filter``, loose mode (2) included.

Using ``pwru`` and the command
``pwru --filter-track-skb --output-meta --output-tuple 'icmp and host 203.0.113.62'``
we can trace exactly what happens (only the IFACE, TUPLE and FUNC columns kept):

.. code-block:: none

   IFACE    TUPLE                                     FUNC
   eth1     10.254.254.254:60361->10.1.1.1:4789(udp)  eth_type_trans
   vxlan0   10.98.11.2->203.0.113.62(icmp)            gro_cells_receive
   vxlan0   10.98.11.2->203.0.113.62(icmp)            br_pass_frame_up
   l3-a     10.98.11.2->203.0.113.62(icmp)            ip_rcv
   vrf-A    10.98.11.2->203.0.113.62(icmp)            ip_route_input_slow
   vrf-A    10.98.11.2->203.0.113.62(icmp)            fib_validate_source
   vrf-A    10.98.11.2->203.0.113.62(icmp)            __fib_validate_source
   vrf-A    10.98.11.2->203.0.113.62(icmp)            ip_handle_martian_source
   vrf-A    10.98.11.2->203.0.113.62(icmp)            sk_skb_reason_drop(SKB_DROP_REASON_IP_RPFILTER)

Routes whose VNI equals the local L3VNI are not affected. zebra removes their
VNI label and installs them via the SVI, e.g.
``default via 10.254.254.254 dev l3-a onlink``, so the reverse route uses the
receiving device and the check passes even in strict mode.

This does not hold for a multipath route that mixes paths with the local
L3VNI and paths with a downstream VNI. zebra then keeps the VNI labels of all
paths, so the paths with the local L3VNI are installed on ``vxlan0`` as well:

.. code-block:: shell

   # ip route show vrf vrf-A default
   default nhid 56 proto bgp metric 20
           nexthop encap ip id 9999 src 10.1.1.1 dst 10.254.254.254 ttl 0 tos 0 via 10.254.254.254 dev vxlan0 weight 1 onlink
           nexthop encap ip id 1234 src 10.1.1.1 dst 10.254.254.253 ttl 0 tos 0 via 10.254.254.253 dev vxlan0 weight 1 onlink

.. _evpn-downstream-vni-source:

Downstream VNI and the VXLAN Source Address
-------------------------------------------

.. important::

   Set the ``local`` address of every Single VXLAN Device, in the address
   family of the remote VTEPs. **Without it, the VXLAN traffic of downstream
   VNI routes may be sent with an outer source IP that is not the VTEP address
   of the router.**

For a route whose L3VNI differs from the local L3VNI ("Downstream VNI"), zebra installs a
lightweight tunnel (lwtunnel) route on the SVD device:

.. code-block:: shell

   # ip route show vrf vrf-A default
   default nhid 55 encap ip id 9999 src 10.1.1.1 dst 10.254.254.254 ttl 0 tos 0 via 10.254.254.254 dev vxlan0 proto bgp metric 20 onlink

For an lwtunnel route the kernel takes the outer source address from the
route, not from the ``local`` address of the VXLAN device. zebra therefore
sets the ``local`` address of the device as the tunnel source of the route
(``src 10.1.1.1``), see :ref:`bgp-evpn-downstream-vni`.

If the device has no ``local`` address, or one of the other address family
than the remote VTEP, zebra sets no tunnel source. The kernel then uses the
source address of the underlay route to the remote VTEP. On numbered underlay
links that is the link address, not the VTEP address:

.. code-block:: shell

   # ip route get 10.254.254.254
   10.254.254.254 via 10.99.0.1 dev eth1 src 10.99.0.11

.. _evpn-downstream-vni-router-mac:

Downstream VNI and the Router MACs of a VTEP
--------------------------------------------

A lwtunnel route takes the inner destination MAC from the neighbor of the VTEP
on the VXLAN device, and the kernel has room for one such neighbor for each VTEP
and device. If a VTEP announces another router MAC in each VRF, and two VRFs with
routes to it leave through one SVD, only one of them reaches it that way. This is
a limit of the kernel. Routes to an L3VNI of this router are not affected: they
leave through its SVI, which has a neighbor of its own.

zebra writes the router MAC of the VRF that came first. It stays while that VRF
is up and has a route with it. Then the VRF with the lowest number (that of its
Linux device) among those that are up gets its own. Which one has it can be
another one after the VXLAN device was down or zebra was restarted.

zebra logs a warning (``conflicting RMACs``) for each VRF whose router MAC is not
in use. ``show evpn next-hops svd ip ADDRESS json`` lists them in
``routerMacsNotInUse``, and for the L3VNI of such a VRF ``show evpn next-hops vni
VNI ip ADDRESS json`` has in ``vxlanDeviceRouterMac`` the one that the device
has instead. Either of these removes the conflict:

- The remote VTEP has the same router MAC in all VRFs, that is one MAC on the
  bridges and SVIs of all its L3VNIs.
- This router has a VXLAN device for each VNI. Several SVDs on one UDP port need
  the flag ``vnifilter``, see above. Each has neighbors of its own.

The forwarding entries of a VXLAN device for a VNI declared under
``frr-services`` belong to zebra, and those of the same MACs on the device's port
in the bridge do too. The kernel does not say who wrote an entry, so zebra takes
each with the flag ``extern_learn`` or ``sticky`` for its own:

- What another program changes or deletes of an entry that zebra needs, zebra
  puts right.
- An entry for a MAC that no node announces goes: at once while zebra runs, and
  one from before zebra's start 120 seconds after the start, or after the time
  given with ``zebra -K``. Until then bgpd has the time to announce the MACs,
  and the entries forward as before. ``show evpn`` says when that is, and how
  many MACs had such entries.
- An entry without either flag is replaced if zebra has one for the MAC, and left
  alone if not. The VXLAN device must not learn (``learning off``).

This has limits:

- A remote host that left its node while zebra was not running keeps its entries
  until the start is over, and frames for it go to the old node and are not
  flooded. A new route for the MAC ends that earlier. So does a frame of the host
  at this node, unless the entry is static.
- If bgpd needs longer than the start to learn the routes, entries go and come
  back with the routes. The frames are flooded in between.
- The kernel can leave entries out of a listing while others are deleted, without
  a sign of it. zebra reads all entries at least twice, but one that is missing
  each time stays. It goes when zebra reads them all again, because a VNI gets
  its device or its VLAN or a bridge switches its VLAN filtering, with a route
  for the MAC, or after the next start of zebra.
- The entries of a VNI that is not declared any more are not zebra's. Remove
  those that a configuration change left behind while zebra was not running with
  ``bridge fdb del``.
- A FIB behind the FPM is not told that an entry from before zebra's start goes.

Do not write flood entries (MAC ``00:00:00:00:00:00``) for a VNI that zebra serves
by hand or with another program: zebra removes those that no type-3 route asks
for. During its start (120 seconds, or the time given with ``zebra -K``) it waits
for bgpd with that. zebra's own have the flags ``sticky`` and ``router``, both
together. By them it knows the entries of a zebra before it, and removes them at
the end of its start also where the VNI has left the configuration or its device,
and with EVPN off. The kernel has one set of flags for all flood entries of a VNI
on a device, so an entry added by hand takes them from the others or gets them.
Flood entries without these flags on a VNI that zebra does not serve stay, and
``show evpn json`` names them in ``floodUnknown``. An FRR that does not write the
flags can have left some there: remove them with ``bridge fdb del``.

The next hops and nexthop groups that such entries name have numbers of zebra's
own: 268435457 to 268451839 for a next hop and 536870913 to 536887295 for a group,
as ``ip nexthop`` shows them. Give the next hops of another program numbers
outside of both ranges. While zebra runs it leaves a number alone that another
program has. When it starts, a number that the zebra before had is taken for a left
over of that one until it is deleted, at the end of the start or after the time
given with ``zebra -K``. If another program has written its own next hop there in
between, it loses it.

bgpd, zebra and mgmtd of one node have to be of the same build. Upgrade and
restart them together, also on the way back to an older build.

``show ip route`` and ``show ipv6 route`` show the tunnel source of each such
next hop, or why it has none.

Routes whose VNI equals the local L3VNI are not affected, because their
traffic goes through the bridge and the VXLAN FDB, which use the ``local``
address of the device. The exception is a multipath route that mixes them
with downstream VNI paths: all its paths are lwtunnel routes on the SVD device
(see :ref:`evpn-downstream-vni-rp-filter`).

Example: the host 10.98.11.2 behind the remote VTEP 10.254.254.254 pings
203.0.113.62, an address in ``vrf-A`` on the local VTEP. The ICMP reply sent
with downstream VNI through a device without a ``local`` address, traced with
``pwru --filter-track-skb --output-meta --output-tuple 'icmp and host 203.0.113.62'``
(only the IFACE, TUPLE and FUNC columns kept):

.. code-block:: none

   IFACE    TUPLE                                       FUNC
   vrf-A    10.98.11.2->203.0.113.62(icmp)              icmp_reply
   vxlan0   203.0.113.62->10.98.11.2(icmp)              neigh_resolve_output
   vxlan0   203.0.113.62->10.98.11.2(icmp)              iptunnel_xmit
   vxlan0   10.99.0.11:39801->10.254.254.254:4789(udp)  ip_local_out
   eth1     10.99.0.11:39801->10.254.254.254:4789(udp)  dev_hard_start_xmit

The reply is routed directly to ``vxlan0``, without the bridge, and leaves
with the outer source 10.99.0.11, which is the address of the numbered underlay
interface, and not the router's loopback address.

The right source address is required for remote VTEPs that accept VXLAN
traffic only from known VTEP addresses, e.g. certain Juniper devices drop
traffic in the PFE with the exception ``Incorrect vxlan fw path executed``.

.. _evpn-frr-configuration:

FRR Configuration
=================
FRR learns about the system's Linux network interface configuration from the
kernel via Netlink, however it does not manage network interfaces directly.
The following sections will include examples of Linux interface configurations
that are compatible with FRR's EVPN implementation. While there are multiple
interface managers that can set up a proper kernel config (e.g. ifupdown2),
these examples will use iproute2 to add/configure the interfaces.

All of the examples will follow the same basic setup but use different, yet
compatible, interface configurations.

In this example we will set up the following:

* An IP-VRF named vrf1, associated with L3VNI 100
* An IP-VRF named vrf2, associated with L3VNI 200
* An IP-VRF named vrf3, with no L3VNI associations
* A MAC-VRF using VLAN 10, associated with L2VNI 110 and IP-VRF vrf1
* A MAC-VRF using VLAN 20, associated with L2VNI 220 and IP-VRF vrf2
* A MAC-VRF using VLAN 30, associated with L2VNI 330 and IP-VRF vrf3
* A MAC-VRF using VLAN 40, associated with L2VNI 440 and IP-VRF default
* A MAC-VRF using VLAN 50, associated with L2VNI 550 and operating L2-Only

In frr-services the MAC-VRF of VLAN 40 is a bridge domain whose ``vrf`` is
``default``, the MAC-VRF of VLAN 50 one without ``vrf``, see
:ref:`evpn-default-vrf`.

The VTEP-IP needs to be reachable by other VTEPs in the EVPN
environment in order for VXLAN decapsulation to function. It can be advertised
using BGP, static routes or other routing protocols like IS-IS or OSPF.
The VTEP-IP can be either an IPv4 or IPv6 address for both Singlehomed and
Multihomed deployments.

The instance that carries EVPN is the BGP of the domain's underlay VRF, the
entry its ``underlay-vrf`` names (:ref:`evpn-underlay-vrf`), and a neighbor names the service domain whose
EVPN routes it exchanges with its ``domain`` session setting, see
:ref:`bgp-model-mode`.

FRR originates "self" Type-2 routes for the IRB and gateway addresses of the
bridge domains configured in frr-services, not for addresses it finds on an
SVI, see :ref:`evpn-irb-sets`.

IPv4 and IPv6 BGP Prefixes from an IP-VRF are not exported to EVPN as Type-5
routes until their export to EVPN has been configured in the BGP instance of
the VRF in question. All routes in the BGP
RIB (locally originated, learned from a peer, or leaked from another VRF) will
be eligible to be exported to EVPN so long as they are valid and selected in
the VRF's unicast table. Routes directly imported from EVPN are not exported
again. The skip-evpn-imported option additionally prevents export of a route whose ultimate VRF-leak import parent is in the
EVPN table, and of a route in VPN form that the VRF imported from the VPN table. This avoids re-export loops for EVPN-origin routes leaked between
VRFs.

.. _evpn-underlay-vrf:

EVPN over a non-default underlay VRF
------------------------------------

The leaf ``underlay-vrf`` of a domain names the entry of the list of VRFs of
its underlay: the VRF that carries the VXLAN tunnels, whose BGP instance is
the EVPN instance. It is mandatory, ``default`` for the default VRF, and the
entry it names is of type ``underlay`` or ``shared``
(:ref:`vrf-model-type`). One underlay at a time: the domain is the only
one, and so is its underlay.

- The ``l2vpn-evpn`` family of a neighbor, a group or ``neighbor-defaults``,
  and the ``domain`` session setting, are taken in the BGP of the underlay
  VRF and refused in every other instance, ``vrf default`` included when
  the underlay is another VRF.
- EVPN is on while the domain's transport is enabled and the underlay's BGP
  runs with an autonomous system (its own, or that of ``vrf default`` for an
  entry without one). The VNIs are those zebra finds in the underlay's VRF.
- With a non-default underlay, neither that VRF nor ``vrf default``
  has an IP-VRF, with an ``l3vni`` or without: one in the underlay VRF or in the default VRF
  beside a VRF underlay is not supported. Bridge domains of other VRFs,
  ``vrf default`` included, are.
- An entry named by ``underlay-vrf`` cannot be removed while the domain
  names it.
- The EVPN settings of the node, the domain and its bridge domains, and those
  of an IP-VRF, are taken while the underlay has no BGP or the transport is
  disabled, and stay when that BGP is removed. Those that bgpd alone applies
  wait and take effect with the commit that brings what is missing. ``show bgp
  l2vpn evpn domain`` names each of them. Two bridge domains or IP-VRFs with
  one route distinguisher are refused once the underlay has its BGP: the commit
  that brings it is.
- The settings of an IP-VRF give its vrf entry a BGP, so they need an
  autonomous system there or in ``vrf default``, and the commit that removes
  the last of the two is refused while they are there.
- The BGP of ``vrf default`` can be removed while no domain runs over it, also if a
  VRF advertises its unicast routes as IP prefix routes.

A change of ``underlay-vrf`` at run time ends EVPN in the old underlay and
starts it in the new one, as if the domain were removed and added: bgpd
withdraws the routes the old instance originated, the commit that changes the
leaf moves the EVPN sessions to the new instance (the old instance refuses
them), zebra takes back the VNIs of the old VRF and announces those of the
new one, and the new instance originates again. The same happens when the
underlay's BGP instance ends (EVPN is off until it comes back) and when its
VRF is deleted from the kernel (EVPN is off in zebra until a VRF of the name
is created again).

While the transport is disabled bgpd has no bridge domain and no Ethernet segment,
and originates no EVPN route. The BGP sessions of the underlay stay up with the
routes of its EVPN neighbors, and the ``show bgp l2vpn evpn`` commands go on
showing them from the underlay's BGP. Two limits concern a graceful restart of
bgpd:

- With the transport disabled zebra is not told that the EVPN state is complete, if
  the underlay is another VRF than the default one. The EVPN entries that zebra
  kept from before the restart then stay until its stale time is over (500
  seconds unless ``rib-stale-time`` is set).
- A tenant's tables that wait for EVPN do not wait for the first EVPN neighbor of
  the default VRF where a commit adds it in the minutes of the restart. The
  routes from before the restart can go before that neighbor has sent its own.

A domain is known by its name. A commit that renames it removes one domain
and adds another: each VNI of its bridge domains and each of its L3VNIs goes
down and comes up once. The routes of the router's Ethernet segments are
withdrawn once and sent again. On the router that is renamed the MACs,
neighbors and VTEPs learned from its peers are deleted from the kernel and
installed again, which interrupts its traffic to them. In a test with two bridge
domains and one peer these entries were gone for about 50 milliseconds. More
VNIs and routes take longer: a MAC was gone for up to 2.8 seconds with 1,000
VNIs, and for up to 22 seconds with 4,000 VNIs and 100,000 MACs. So rename a
domain in a maintenance window.

A rename also ends what duplicate address detection holds of the domain on
that router. A MAC or an address that was frozen as a duplicate is no longer
frozen and is advertised again, whether ``freeze`` is permanent or timed. The
detection counts from zero: if the duplicate is still there, it is frozen
again after ``max-moves`` moves. Remove a duplicate before you rename the
domain.

The settings of a device belong to its name. When a device is renamed in the
kernel, also while it is up, zebra ends it under the old name and begins it
under the new one. The rename of a VXLAN device withdraws its bridge domains
once and announces them again: on all routers of the domain their hosts go and
come back once. The rename of a bond with an Ethernet segment moves it to the
segment that names the new name, or to none, and its hosts are missing until
they send again. So rename such devices in a maintenance window.

Do not rename devices while zebra starts. If one is renamed and another takes
its old name in the milliseconds in which zebra reads the devices, zebra can
miss the addresses and VLANs of the first one until it is started again.

In this example the underlay is the VRF ``underlay``, the bridge domain
``bd100`` has no SVI:

.. code-block:: json

   {"frr-vrf:vrf":[
      {"name":"default",
       "frr-bgp:bgp":{"autonomous-system":65000,"router-id":"192.0.2.1"}},
      {"name":"underlay","type":"underlay",
       "frr-bgp:bgp":{"autonomous-system":65000,"router-id":"10.0.0.1",
         "neighbor":[{"address":"10.0.0.2","remote-as":"internal",
                      "address-family":{"l2vpn-evpn":{"admin-state":"enable"}}}]}}],
    "frr-services:services":{
     "domain":[{"name":"dc","underlay-vrf":"underlay",
                "transport":{"vxlan":{}}}],
     "vpls":[{"name":"bd100",
              "domain":[{"name":"dc","evpn":{"vni":100}}]}]}}

.. _evpn-rd-numbers:

Route distinguishers of this router
-----------------------------------

The automatic RD of a bridge domain, of an IP-VRF and of a local Ethernet
segment is ``<router-id>:<number>``, with the router ID of the EVPN instance and
a number no other of them has:

- a bridge domain and an IP-VRF have their VNI, or the ``rd auto-index`` where it
  is set. A configured RD that is ``<router-id>:<number>`` itself has this number;
- a segment has a number that follows from its ESI, the same after every start of
  bgpd. The bridge domains of a segment are announced in parts of up to
  ``ead-es-route-evi-limit``, each part with such an RD of its own.

The configuration comes first. A bridge domain or an IP-VRF whose number a
segment is on takes it, and the segment moves to the next free number: its ES
and EAD per ES routes are withdrawn under the old RD and announced under the new
one, and the other routers elect the designated forwarder again. The same
happens to a segment that is on another one's number when that segment comes.
It stays on its new number when the old one becomes free. ``show bgp l2vpn evpn
es detail json`` has the RD of each part of a segment in ``fragments``, and the
number that follows from the ESI in ``rdNumberStart``.

While no router ID is known there is no automatic RD and no RD of a segment, and
none of their routes is announced. The shows say ``none`` and why. A VXLAN device
without a local address has the router ID as its endpoint and follows it when it
changes.

.. _evpn-vxlan-endpoints:

VXLAN endpoints
---------------

A VNI is served on the VXLAN device that carries it, whatever its local
address and UDP port are, and the routes have that address as next hop. A
domain can say which ones are right:

.. code-block:: frr

   /configure services domain "dc" transport vxlan endpoint "default" source-address 192.0.2.11
   /configure services domain "dc" transport vxlan endpoint "path-b" source-address 192.0.2.102 udp-port 8472
   /configure services vpls "db-backend" domain "dc" endpoint "path-b"
   /configure vrf "red" l3vpn domain "dc" endpoint "path-b"

A bridge domain or a tenant's L3VNI has the endpoint its leaf ``endpoint``
names, else the one named ``default``, else none. With an endpoint it serves only
on a device that has exactly the ``source-address`` as local address and the
``udp-port`` (4789 where it is not written) as destination port. Otherwise it is
down with the reason ``endpoint-address`` or ``endpoint-port``: its routes are
withdrawn, and remote MACs, neighbors and flood entries leave the device.

- FRR does not change the device. It is made or changed outside, and the
  instance comes up when the two agree, in whichever order they came.
- A device without a local address does not match: the kernel picks an address
  for each packet then.
- An endpoint named ``default`` counts for every bridge domain and tenant that
  names none, from the commit that adds it.
- To move an address without two outages, remove the endpoint, change the
  device, and write the endpoint with the new address.
- A bridge domain does not take the endpoint of its tenant, nor the other way
  around.
- A ``router-mac`` can be written on an endpoint: see below.
- An endpoint that a leaf names cannot be removed. An address that no VTEP can have is refused: an unspecified, a
  loopback, a multicast or a link-local one, 255.255.255.255, and an IPv4-mapped
  IPv6 address. The ``address`` of ``advertise-primary-ip`` has the same rule.

The VRF of the tunnel is not compared: see ``underlayMismatch`` in ``show evpn
domain``.

**The router MAC of an endpoint.** A peer keeps one tunnel for each router MAC. When a
bridge domain and its tenant have two tunnel addresses and one router MAC, the MAC of the
L3VNI's SVI, the peer sends the routed packets for both to one of the addresses. With a
router MAC for each address the two paths stand for themselves:

.. code-block:: frr

   /configure services domain "dc" transport vxlan endpoint "default" router-mac 00:00:5e:00:53:51
   /configure services domain "dc" transport vxlan endpoint "path-b" router-mac 00:00:5e:00:53:52

- The MAC/IP routes of a bridge domain have the MAC of its endpoint, the IP prefix
  routes of a tenant that of the tenant's endpoint, also for the subnet of a bridge
  domain that uses another one. With ``auto``, the default, they have what
  the devices of the L3VNI say: the MAC of a macvlan on its SVI, else that of the SVI.
- FRR announces the MAC and gives it to no device. One in the tenant's VRF has to have
  it, a macvlan on the SVI of the L3VNI for instance, or the packets for it are dropped.
- Such a macvlan counts as an anycast router MAC, so the routes that are this node's alone
  take the primary pair. Where they shall have the endpoint's, set ``advertise-primary-ip
  advertise disable``.
- A primary pair stays as it is beside the endpoints. Only where its address is that of the
  endpoint do the routes have the endpoint's MAC.
- Refused are one written MAC at two addresses, and two at one address. What ``auto``
  gives is not known at the commit: ``rmacAlsoAt`` in ``show bgp l2vpn evpn vni VNI
  json`` names another address that has the same router MAC.
- Routes of a peer that have a router MAC of this node are not imported into a VRF. Its
  own are those of all interfaces, the one of an endpoint while its bridge domains or
  tenants can have it in their routes, and a primary one that routes have. The MAC of an
  endpoint that nobody uses does nothing, nor does one that only layer 2 bridge domains
  have: their routes have no router MAC.

.. _evpn-no-l3vni:

A tenant without an L3VNI
-------------------------

The ``l3vni`` of a tenant's entry in a domain can be left out. Such a tenant only
takes routes:

.. code-block:: frr

   /configure vrf "meta" l3vpn domain "dc" endpoint "default"

With an import route target written below its ``evpn`` it imports the IP prefix
routes and the host routes of its peers that match, and sends to each next hop with the VNI and the
router MAC of the route (a downstream VNI). It announces nothing, and nobody can
send to it through a tunnel: return traffic needs another way.

- Without a written import route target it imports nothing. The automatic one is
  made of the L3VNI.
- It needs a single VXLAN device (``external`` and ``vnifilter``), as every
  downstream VNI does. With an endpoint that is the device with its address and
  its port. Without one it is the only single VXLAN device of the node: with
  several the endpoint has to be written. The device needs no VNI and no bridge
  for this.
- A route to a VTEP of another address family than the device's local address is
  not active.
- What is written for the routes that a tenant announces, that is ``rd``,
  ``route-target export``, ``ip-prefix-routes``, ``advertise-primary-ip`` and
  ``rt2-irb-model send``, is kept and waits for an ``l3vni``. So an ``l3vni`` can
  be removed and written again and nothing beside it is lost. While it is away
  its RD is free for others.
- A prefix route with a gateway IP is sent as the tenant's route to the gateway
  is. Which routes may lead there says ``gateway-ip-resolution``
  (:ref:`bgp-evpn-overlay-index-gateway-ip`), for this tenant as for one with an
  ``l3vni``.
- When an ``l3vni`` is removed or written, the tenant's routes leave and come
  back, and packets are lost for that time.

``show evpn domain`` lists such a tenant as a ``consumer`` with the reason why it
has no device: ``no-vrf``, ``no-vxlan-device``, ``ambiguous`` (several devices),
``endpoint-address`` or ``endpoint-port`` (the only device is another one) or
``vxlan-device-down``. The routes have the same reason in ``show ip route``.

.. _evpn-default-vrf:

EVPN in the default VRF
-----------------------

The default VRF is the entry ``default`` of the list of VRFs. Of type
``tenant`` or ``shared`` it holds bridge domains and an IP-VRF like any
tenant: a bridge domain whose ``vrf`` is ``default`` is bound to the SVI of
its bridge in the default VRF, and an ``l3vni`` in the entry of a domain in
its ``l3vpn`` block gives the default VRF an L3VNI, with symmetric IRB for
its bridge domains and IP prefix routes from the BGP of ``vrf default``. That
instance is the EVPN instance as well. The automatic RD of the default VRF's
IP-VRF is ``<router-id>:<l3vni>`` (or ``rd auto-index``), one of the
:ref:`numbers of this router <evpn-rd-numbers>` as every other automatic RD.

A bridge domain is linked to the L3VNI of the VRF its ``vrf`` names and to no
other, and only while it has an SVI. A bridge domain without an SVI is L2 only:
zebra reports its VNI in the default VRF whichever VRF its ``vrf`` names, and it
is linked to no L3VNI, also not to the default VRF's.

``show bgp l2vpn evpn vni VNI`` says which IP-VRF a bridge domain is linked to.
With ``json``, ``ipVrf`` is the name of its ``vrf``, empty while it is linked to
none, and ``ipVrfReason`` says why: ``none`` (it is linked), ``not published``
(zebra has not reported the VNI: it has none, or the bridge domain is out of
service there), ``no vrf``, ``the
vrf has no L3VNI``, ``the L3VNI is not up``, ``no routed interface``, or ``waits
for zebra`` (zebra restarted and has not reported the VNI yet: a bridge domain
keeps the link it had and gets a new one only then). ``Tenant-Vrf`` is the VRF
that its ``vrf`` stands for, ``default`` for a bridge domain without one.

``svi`` in ``show evpn vni VNI json`` is what zebra says of the SVI, and in
``show bgp l2vpn evpn vni VNI json`` what bgpd has heard of that: ``routed`` (it is
in the VRF of the tenant), ``none`` (there is none, or it is down), ``outside of the
tenant VRF``, ``tenant VRF missing``, or ``layer 2 only`` for a bridge domain
without a ``vrf``. zebra alone judges it, so bgpd has no ``svi`` for a bridge
domain that zebra does not have. The name of the interface is in
``show evpn vni VNI``.

``rmac`` is the router MAC of the MAC/IP routes of a bridge domain that is linked to an
L3VNI, and for an L3VNI that of the routes with its tunnel address. ``rmacAlsoAt`` is there
while routes of this node have the same MAC beside another address, and is that address.

``originatorIpReason`` is there while the VXLAN device has no local address: the VTEP
that bgpd announces is its router ID then. For an L3VNI ``primaryNotUsed`` says why
no route has the system IP and the system MAC although ``advertisePip`` is
``Enabled``: ``no MAC-VLAN on the SVI``, or ``no address of the tunnel source's
family``.

``modelReason`` says why bgpd announces nothing of a bridge domain or not all of
it. While zebra has not reported the VNI it is ``not published``, and
``modelReasonDetail`` names the show that has the cause, ``show evpn vni VNI``.
A problem with the RD is shown first.

A bridge domain whose ``vrf`` names a VRF that this router does not have (its
VRF device was deleted, or never made) keeps layer 2: MAC/IP routes and the
flood route are announced and imported as in a bridge domain without ``vrf``,
and frames go on. It is linked to no L3VNI, so its routes carry neither the
second label nor the route targets of the tenant, and nothing is routed in the
tenant. ``modelReason`` of ``show bgp l2vpn evpn vni VNI json`` is then
``no tenant VRF``, and bgpd logs it once. The kernel puts the SVI of a deleted
VRF into the default VRF, where it stays when the VRF is made again: put it
back into the VRF. Outside of a VRF that is there, a bridge domain goes on for
10 seconds, linked to no L3VNI, then zebra takes it out of service until the SVI
is back (``vrf-mismatch`` in ``show evpn vni``). One that is not in service gets
no such time. Neither does one behind a restart of zebra, which does not know
that it was. The addresses of such an SVI are in the default VRF as well, the
kernel routes there what local hosts send to it. Take the SVI down if that must
not be. An SVI in the VRF of another tenant takes its bridge domain out of
service at once.

A bridge domain without ``vrf`` is a pure layer 2 bridge domain, also where
its SVI is in the default VRF: zebra makes it a member of no L3VNI and
announces none of its subnets. A bridge domain that is routed in the default
VRF names it, with ``vrf default``. Without ``vrf`` a commit with an ``irb`` or
with ``advertise-subnet-prefix-route enable`` is refused. The SVI of a bridge
domain without ``vrf`` belongs in the default VRF. After a commit that changes
or removes ``vrf``, bgpd withdraws the VNI with its MAC/IP routes for as long
as the SVI is still in the old VRF. The MAC/IP routes of a bridge domain
without ``vrf`` have the L2VNI as their only label, no Router's MAC and no route
target of an IP-VRF. A policy on export that sets one of these still does.

.. note::

   Before an upgrade from a version that took
   ``advertise-subnet-prefix-route enable`` without ``vrf``, run
   ``tools/vrf-migrate/migrate.py --write FILE...`` of the FRR source on
   every stored configuration file. It writes ``vrf default`` where a bridge
   domain needs it. mgmtd refuses a stored configuration with the setting and
   without ``vrf`` as a whole, not only its EVPN part: after a cold start
   everything mgmtd holds is missing, and a daemon that already runs keeps the
   state it had. The tool reads files with a ``yang-config json`` section
   (:ref:`md-cli-persistence`). It covers neither JSON files of the MD-CLI nor
   its rollback records: the commit of a rollback to a record with the setting
   and without ``vrf`` is refused until ``vrf`` is added by hand.

   An earlier version also put the L3VNI of the default VRF into the MAC/IP
   routes of a bridge domain without ``vrf`` whose SVI is in the default VRF.
   That is gone. The usual effect: other nodes bridge to its hosts and have no
   host routes to them any more. An IP prefix route for its subnet still brings
   routed traffic here. A node whose IP-VRF imports a route target of the
   bridge domain itself, by its value or by a wildcard, can still have a host
   route. A received prefix route whose gateway is a host of such a bridge
   domain and is reached over its SVI is no longer used in the default VRF. One
   reached over the SVI of the L3VNI stays while another bridge domain of
   ``vrf default`` knows the gateway. On an Ethernet segment that only such
   bridge domains have in the default VRF, host routes use the plain list of
   next hops in place of the segment's next-hop group, also where that group
   was inactive and kept them out. Where the bridge domain is meant to be
   routed, write ``vrf default``. The migration tool cannot see such a bridge
   domain and leaves it as it is.

Two things are left to the operator when the default VRF has an IP-VRF. FRR
has no guard for either. Three policies can be one: the ``import-policy`` and the
``export-policy`` of an EVPN neighbor (:ref:`policy-evpn`), and the ``export-policy`` of a
family in ``ip-prefix-routes``, see :ref:`bgp-evpn-export-policy`.

* IP prefix routes imported into the default VRF are installed in the same
  table that carries the underlay. An imported route that covers the address
  of a remote VTEP, or a more specific one, can take the traffic to that VTEP
  into the overlay. Keep the VTEP addresses out of the prefixes the other
  nodes advertise.
* Where advertising is enabled for a family, the best path of every prefix in
  the default instance's table of that family goes out as an IP prefix route,
  the underlay prefixes the instance holds among them. With ``gateway-ip``
  enabled for the family, every path of a prefix goes out, each as an IP
  prefix route of its own (AddPath), not only the best one. The gateway IP is
  where the packets of the path go, or the one that the
  ``export-policy`` sets. A path without a next hop, with a link-local one
  alone, or an IPv4 one over IPv6 goes out without a gateway IP and leads to this
  VTEP: the detail show of the route says ``No gateway IP`` with the reason
  (``gatewayIPNone`` in JSON). Not exported are
  the routes the default VRF imported from EVPN, the routes an aggregate
  suppresses and the paths that are not valid. What goes out is therefore what the table holds: the routes of
  the instance's ``network`` statements and of its redistribution, and the
  routes its neighbors of that family send. Keep the
  underlay prefixes out with an entry of the family's ``export-policy`` that rejects them, or
  leave the family's IP prefix routes disabled.

Two limits apply to IP prefix routes imported into a unicast table, the
default VRF's or a tenant's:

* After a graceful restart of bgpd, a unicast table that can hold IP prefix
  routes imported from EVPN (that of an instance with an L3VNI, the default
  instance's too) selects its deferred paths, and is declared complete to
  zebra, only once the EVPN wait of the EVPN instance has ended: by the
  End-of-RIB of its EVPN neighbors, or by the selection deferral timer
  without it. bgpd declares its EVPN state (remote VTEPs, MACs, neighbors
  and router MACs) complete at that end too, and the tables of an instance
  that lost its L3VNI meanwhile. Until then zebra keeps the routes and
  entries it held over the restart, and then removes those that bgpd did not
  send again. A host outside a segment goes earlier: when a neighbor whose
  End-of-RIB came withdraws it and no other path to it is left, zebra removes
  what it has of the host on the VTEP that was withdrawn. The host route in a
  tenant whose unicast family has a ``rib-policy`` waits: the policy can have
  changed its next hop. A host that comes to this node in the wait and goes
  back to its old leaf before the wait ends is kept as local until then: this
  node goes on announcing it, and most of what the host asks its gateway can be
  lost, for the length of the selection deferral timer at most
  (``select-defer-time``, 120 seconds by default). The end of the wait repairs
  that by itself within seconds. The wait is shorter when every EVPN neighbor
  that is configured comes back and sends its End-of-RIB, or with a shorter
  timer. The EVPN wait ends only after it opened: where no wait is open when a
  neighbor that carries EVPN comes up,
  that neighbor opens one. The wait does not wait for zebra to resolve next hops: an IP
  prefix route whose next hop is not yet resolved when the wait ends is
  imported once it resolves, so zebra can remove its route and bgpd install
  it again right after.
* An IP prefix route with a gateway IP has its own entry in the next hop
  cache, apart from an ordinary next hop of the same address: whether the
  gateway is resolved (it needs a MAC/IP route) does not change the validity
  of a path that has that address as its ordinary next hop, nor the other
  way round. Not covered are four cases. zebra tracks one registration per
  address, so a single-hop eBGP path that needs its next hop connected and a
  gateway of the same address share whether resolution through other routes
  is allowed. An IP prefix route that is changed in place from a gateway IP
  to forwarding to its VTEP directly keeps the validity and the next hop
  entry it had until it is withdrawn and sent again: a path that was not
  resolved stays invalid, a resolved one stays valid and follows the
  resolution of its former gateway. An IPv4 gateway IP on a route received over an IPv6 VTEP is
  tracked as the VTEP's address. A gateway entry with a color does not see
  a MAC/IP route that arrives or goes, and can lose its registration with
  zebra when an imported ``network`` of the same address is removed.

The default instance can export the IP prefix routes it imported from EVPN
to the VPN table, but a tenant that imports their VPN copy by route target
(``import-from-vpn`` with a matching import route target) is not supported.

The BGP of ``vrf default`` and its IP-VRF end together: one commit that
removes both is taken, and bgpd withdraws the IP-VRF before the default
instance ends. A commit that removes only the ``bgp`` while the ``l3vni`` of
``vrf default`` stays is refused: the L3VNI keeps the instance, which then
has no ``autonomous-system``.

.. _evpn-rt2-irb-model:

Symmetric and asymmetric IRB
----------------------------

Between two bridge domains of a tenant, a node that routes to a remote host
sends the packet either in the L3VNI of the tenant (symmetric IRB) or in the
VNI of the host's bridge domain (asymmetric IRB), RFC 9135 section 4. The
container ``rt2-irb-model`` holds the two sides of the choice:

- ``send``: whether the MAC/IP routes (route type 2) this node originates
  carry the L3 attributes, which are the L3VNI as Label2, the route targets
  of the tenant's IP-VRF and the Router's MAC extended community.
  ``prefer-symmetric`` (the default) sends them while the tenant has an
  L3VNI, ``asymmetric-only`` never does. It decides how peers reach the
  hosts of this node.
- ``receive``: how the tenant uses the MAC/IP routes of its peers.
  ``accept-symmetric`` (the default) imports a route with a route target of
  the IP-VRF as a host route, over the L3VNI. ``strip-symmetric`` uses the
  route as if it had no L3 attributes, as a PE that supports asymmetric IRB
  only (RFC 9135 section 5.2): the IP-VRF imports no MAC/IP route, and the
  hosts are reached through their bridge domain. It decides how this node
  reaches the hosts of its peers.

Each leaf is set for the node (``services/evpn``), a domain
(``services/domain/evpn``), a tenant (``vrf/l3vpn/evpn``) or a tenant in one
domain (``vrf/l3vpn/domain/evpn``), and the most specific level that sets it
decides, for each leaf by itself. The two sides are independent, and both IRB
models work side by side in one network. A change of ``receive`` moves the
routes that are present, without a session reset. ``show bgp l2vpn evpn vni
<L3VNI>`` shows the value a tenant has, in JSON as ``rt2Receive``.

``strip-symmetric`` changes nothing but the import into the tenant. The
bridge domains use the MAC/IP routes as before, IP prefix routes (route type
5) are imported as before, and the received route itself stays as it is: a
route reflector that strips for itself passes it on with its Label2, route
targets and Router's MAC.

Before setting ``strip-symmetric``, mind the following:

* Every subnet whose hosts must stay reachable needs its bridge domain with
  an SVI on this node, or an IP prefix route that covers it. Without either
  there is no route left to those hosts. No commit checks this: which subnets
  the peers have is not in the configuration.
* It covers every MAC/IP route the IP-VRF would import, also those of another
  tenant whose route target it imports.
* The two directions of a flow take different ways while the peer reaches
  this node's hosts through the tenant: this node sends in the VNI of the
  bridge domain, the peer answers in the L3VNI. With strict reverse path filtering (``rp_filter`` 1)
  on the SVI of the L3VNI the kernel drops these answers, since its route
  back to the host is the SVI of the bridge domain. Set ``rp_filter`` 0 or 2
  there, and note that the kernel uses the higher of the value of the device
  and that of ``all``. The same holds, with ``accept-symmetric``, for the
  hosts of a peer that sends with ``asymmetric-only``.

With ``accept-symmetric`` the SVI of a bridge domain must not have a strict
reverse path filter either. This node's route to a host behind a peer, and to
the SVI address of a peer that advertises it, goes over the L3VNI, but what
these send to this node's own addresses or through it as their gateway comes in
over the VNI of the bridge domain. With ``rp_filter`` 1 on the SVI the kernel
drops all of it. A vrrp set with IPv4 advertisements then has two masters of its
IPv4 addresses for as long as the value stands: the backup does not get those of
the master any more. Set ``net.ipv4.conf.<SVI>.rp_filter`` and that of ``all`` to 0 or 2,
the kernel uses the higher one. FRR does not change it: ``vrrp state-detail`` of the set
and a line in the log name the value while it is 1. 2, which systemd sets for new devices by
default, is enough for an SVI with an IPv4 address of its own. A device without
one needs 0, that of a ``standby-forwarding`` backup too
(:ref:`evpn-irb-rp-filter`).

.. _evpn-ipvrf-import:

Which EVPN routes an IP-VRF imports
-----------------------------------

A MAC/IP route (route type 2) with an IP address or an IP prefix route (route
type 5) with an import route target of an IP-VRF gets a route there only if
this node can forward by it. bgpd forwards to a VTEP over VXLAN in the VNI the
route names, with the Router's MAC as the inner destination address, or for an
IP prefix route to its gateway IP. The first reason that applies keeps a route
out. It stays in the EVPN table and is passed on as any other.

.. list-table::
   :header-rows: 1
   :widths: 20 15 65

   * - Answer in JSON
     - Route types
     - The IP-VRF imports none because
   * - ``stripped``
     - 2
     - it has ``receive`` set to ``strip-symmetric``
   * - ``ownSiteOfOrigin``
     - 2
     - the route has the site of origin of this node's MAC-VRFs
   * - ``localSegment``
     - 2
     - the Ethernet segment of the host is one of this node
   * - ``vpnRoute``
     - 5
     - the route names no encapsulation and is handled as a VPN route
   * - ``ownRouterMac``
     - 2, 5
     - the Router's MAC is one of this node
   * - ``notVxlan``
     - 2, 5
     - it names encapsulations and VXLAN is not among them
   * - ``noSecondLabel``
     - 2
     - its second label is missing or zero (RFC 9135 section 5.2)
   * - ``notDirect``
     - 5
     - its overlay index is an ESI or a Router's MAC (label zero), which
       bgpd does not resolve (RFC 9136 section 3.2), or its gateway IP is zero
   * - ``noRouterMac``
     - 2, 5
     - the Router's MAC is missing or zero
   * - ``groupRouterMac``
     - 2, 5
     - the Router's MAC is a multicast or the broadcast address
   * - ``unusableGateway``
     - 5
     - its gateway IP is a loopback, link-local, multicast or IPv4-mapped
       address, which names no host at another node

An IP prefix route with a gateway IP is not asked for ``notVxlan`` or any of
those from ``noSecondLabel`` to ``groupRouterMac``. The
communities are those the inbound policy left: a policy that takes the Router's
MAC from a route without a gateway IP takes the route from the IP-VRFs.

The detail of a route in ``show bgp l2vpn evpn route rd <RD> mac <MAC> ip <IP>``
and ``... prefix <PREFIX>`` says for each IP-VRF that keeps it out why. In JSON
``vrfImport`` has the ``answer`` of every IP-VRF with a matching import route
target, ``import`` with the ``routerMac`` in use, and whether it holds a
``copy``. A route without a reachable next hop is in no IP-VRF and has
``vrfImportNotAsked``.

A host on an Ethernet segment of other nodes is reached by all VTEPs of the
segment that route for the tenant: those whose Ethernet A-D routes name the
segment and from which the IP-VRF has a host on some Ethernet segment, which
gives their Router's MAC. A VTEP whose L3VNI is down, or that announces only
hosts off the segments or IP prefix routes, gets no traffic for the segment's
hosts in the tenant. ``show bgp l2vpn evpn es-vrf
json`` has the members as ``ipv4Vteps`` and ``ipv6Vteps``, for the hosts of
each address family.

.. _evpn-moved-address:

A host address that has moved
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

When a host moves, its new VTEP announces it with a higher MAC Mobility sequence
number (:rfc:`7432` section 7.7), and the VTEP it left withdraws its route. A VTEP
that is dead cannot do that, its route stays until the BGP session ends. An IP-VRF
sends over the newer routes alone in the meantime (:rfc:`9135` sections 7.1 to 7.3).
Of the MAC/IP routes of an address it takes the static ones, all of them, for a
static address does not move. Without one it takes those with the highest number.
With them it takes every route of the same Ethernet segment. The
others are used again when the newer ones have gone. The MAC/IP route of a host of
this node, in a bridge domain of the IP-VRF, is compared with them: where it is newer
than all of them the IP-VRF uses no route of a peer, the subnet of the bridge domain
leads to the host. Its neighbors and the VRFs that import from it get no route to the
host then, as for each host of this node. A path that is kept as the last choice alone
(LLGR, :rfc:`9494`, or an unreachable prefix) is not used either while the host is
here. Not compared are:

- routes with the Default Gateway community, and IP prefix routes,
- a route with number 0 against routes of another MAC: its VTEP did not know the
  route of before, so both are used,
- a route whose MAC has the address by the immutable flag (:rfc:`9047`) against
  routes of another MAC.

The same holds in the VPN table the IP-VRF exports to and in the VRFs that import
from there. ``show bgp vrf NAME ipv4 unicast PREFIX`` shows such a path as
``outdated`` (``"outdated": true`` in JSON), and ``EVPN MAC mobility`` as the reason
of the path that won.

.. _evpn-single-active-remote:

Hosts on a single-active segment of other nodes
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

In a single-active Ethernet segment one node forwards for each VNI. The nodes say
which one it is in the Layer 2 Attributes community of their Ethernet A-D per EVI
routes (RFC 7432bis section 7.11): one is the primary, one can be the backup.
Bridged frames and the packets of a tenant for the hosts of the VNI on the segment
go

- to the node that says it is the primary, also when another node reports the
  host. Of several it is the one with the lowest address;
- without a primary, and with one backup alone, to the backup, unless the node
  that reports the host is active in the VNI and sends no such community: that one
  keeps its hosts;
- else to the node that reports the host.

When that node withdraws its Ethernet A-D per ES route, the frames of all its
VNIs go to the backup at once, or to the only other node of the segment. No host
has to be reported again for it. The bits are not read while the active nodes of the
segment have both IPv4 and IPv6 addresses.

``show bgp l2vpn evpn es-evi vni <VNI> detail`` has what each node says and the
nodes this leads to. In JSON ``forwarding`` has the ``first`` and the ``second``
one and the ``reason``: ``primary``, ``lowest-primary``, ``backup``,
``reporter`` when no node is named, or ``mixed-families``. It is ``due`` while a
change of what the nodes say waits for its turn in bgpd: the nodes named are those
from before it, or none, and the ``vteps`` have the change already. Each of the
``vteps`` has ``primary``, ``backup`` and ``layer2Attributes``: ``none``, ``one``, or
``several`` that differ, which count as none.
``show evpn mac vni <VNI> mac <MAC>`` says for one host which node its frames go
to and why.

.. _evpn-single-active-words:

What the nodes of a single-active segment say to each other
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

A node whose segment has ``mode single-active`` says for each VNI, in its Ethernet A-D
per EVI route:

- in the Layer 2 Attributes community, whether it is the primary: the VNI is open at the
  port, or nothing has shown yet that it is closed. And whether it is the elected backup;
- in an extended community of its own a *question*. It is type ``0x8d`` with the sub-type
  ``0x01``, transitive, of the types that are kept for experiments (RFC 7153). Its last
  six octets are the number of the EVI in the election, three octets, and a count. With
  the count 0 it asks nothing. It only marks the node as one that knows these communities.
  The sub-type ``0x02`` is the *answer* to the question of another node;
- when it gives the VNI up, the *goodbye*, sub-type ``0x03`` with zeros in the last six octets.
  The question beside it is then the last one of this node. One second later the route is
  withdrawn.

What they lead to is in :ref:`evpn-single-active-segments`. The routes of an all-active segment
have none of this, and neither have those of the Ethernet A-D per ES. Other products pass
the community on and ignore it. A policy can take it out, or a BGP neighbor that filters
unknown communities.

``show bgp l2vpn evpn es-evi vni <VNI> detail`` has under ``Handover`` what this node says,
and each other node of the segment that has sent such a route: what it says by all its
routes together, since when, and below it every path of its route, with the neighbor it came
from and its RD. A node is there also while its next hop cannot be resolved. In JSON this is
``handover``:

- ``state``: ``open``, ``closing``, ``closed`` or ``asking``, ``stateMsecs`` since the last word
  to zebra, ``reportAwaited`` while zebra has not seen it closed behind that, and
  ``routeAwaitsReport`` while the first route is held for it;
- ``waitsFor`` and ``waitsForReason``: the node that one that asks waits for;
- ``says``: ``primary``, ``backup``, ``mark``, ``question``, ``answer`` and ``goodbye`` of this
  node;
- ``members``: for each other node ``nextHop``, ``primary`` if one of its paths says so,
  ``mark``, the last ``question``, an ``answer`` to this node, ``gaveUp`` if its goodbye
  counts, ``changedMsecsAgo``, and its
  ``paths``: ``peer``, ``addpathId``, ``rd``, ``layer2Attributes``, ``primary``,
  ``backup``, ``mark``, ``question``, ``answer`` and ``goodbye`` as they count, ``ignored``,
  ``nextHopResolved`` and ``stale``.

A question, an answer or a goodbye does not count when the route has two of the same kind, when
its Layer 2 Attributes are missing or contradict each other, an answer and a goodbye also
without a question beside it or from a node that says it is the primary, and an answer
without a count. ``show bgp l2vpn evpn es <ESI>`` has under ``goodbyes`` how many VNIs this
node says goodbye for.
``show bgp l2vpn evpn es <ESI>`` counts the routes with one that does not count
(``handover``, ``ignored``), and the VNIs in each state (``closing``, ``closed``, ``asking``,
``open``), with those that ask for more than 10 seconds (``waitsLong``). What this node was
told and does not say to the others yet is under ``waits``: ``for`` is ``disable``, ``port down``,
the new mode or the new preference, and ``vni`` the first VNI that is not closed.

Each VNI of the segment needs import route targets of its own. Two that take the same ones
hear each other's nodes when these do not name the EVI in a question. The log warns of it
once, and the show of the segment names the first two such VNIs and how many there are
(``sameRouteTargets``: ``firstVnis``, ``vnis``).

.. note::

   A script that reads ``forwarders`` in the JSON of ``show evpn es`` or of
   ``show bgp l2vpn evpn es-vrf`` as an earlier version wrote it has to change:

   - ``reporter`` is ``to`` now. It is the node the hosts of the entry are sent
     to, which need not be the one that reports them. ``reporterActive`` of
     ``es-vrf`` is ``toActive``.
   - ``then`` is new: the node that is next. It is left out when no node is. Two
     entries can have the same ``to`` and differ in ``then``, so ``to`` alone is
     no key.
   - ``answer`` of ``show evpn es`` is ``to`` in place of ``reporter``. Where it was
     ``backup`` it is ``then`` when the node says that it is the backup, and
     ``only-other`` when it is the only other node of the segment.

.. _evpn-static-rt5:

Static EVPN IP prefix routes
----------------------------

The EVPN instance, the BGP of the VRF the domain's ``underlay-vrf`` names
(without a domain: ``vrf default``), originates EVPN IP prefix routes (route type 5,
RFC 9136) of its own, each under the RD it names and of no IP-VRF or VNI:
the lists ``rd-as2``, ``rd-ipv4`` and ``rd-as4`` below
``address-family/l2vpn-evpn/network``, one per type of RD, as the VPN
families have them. An entry is keyed by the fields of its RD, its
``ethernet-tag`` and its ``prefix`` (IPv4 or IPv6) and holds:

- ``label`` (mandatory): the MPLS label of the route, sent with the bottom
  of stack bit in the route's 3-octet label field. A receiver that reads the
  field as a VNI (VXLAN, as ``show bgp l2vpn evpn`` does) sees label 10 as
  VNI 161.
- At most one overlay index (RFC 9136 section 3.2): ``esi`` (10 octets) or
  ``gateway-ip`` (of the family of the prefix). A route with both is treated
  as withdrawn by its receivers, so the schema takes one.
- ``router-mac``: sent in the Router's MAC extended community.

Such a route belongs to no VNI and has no tunnel endpoint of its own: it is
sent with this node's address on each session as its next hop, in the family
of the session. Between global IPv6 addresses that is this node's global IPv6
address, on an IPv4 or an unnumbered session its IPv4 address (the
interface's, else the router-id). Every other EVPN route keeps the family of
its own next hop, the VTEP address.

A commit is refused, with the path of the entry in front of the reason, for
an IPv6 link-local prefix, a gateway IP of the other family, a multicast or
broadcast ``router-mac``, and label 0 with no ESI, gateway IP or router MAC
(its receivers treat such a route as withdrawn), and for any entry in the
BGP of another VRF, also where a change of ``underlay-vrf`` would leave
the entries behind. A view has no such family. A change of any leaf but the keys is sent again in
place.

For example, the route of 10.40.1.0/24 under the RD 65000:1 with the
gateway IP 10.40.1.1:

.. code-block:: json

   {
     "frr-vrf:vrf": [
       {
         "name": "default",
         "type": "underlay",
         "frr-bgp:bgp": {
           "address-family": {
             "l2vpn-evpn": {
               "network": {
                 "rd-as2": [
                   {
                     "administrator": 65000,
                     "assigned-number": 1,
                     "ethernet-tag": 0,
                     "prefix": "10.40.1.0/24",
                     "label": 10,
                     "gateway-ip": "10.40.1.1",
                     "router-mac": "00:11:22:33:44:55"
                   }
                 ]
               }
             }
           }
         }
       }
     ]
   }

.. _evpn-irb-sets:

IRB addresses and anycast gateways
----------------------------------

The IRB of a bridge domain (``/frr-services:services/vpls/irb``, a
presence container that needs the bridge domain's ``vrf``) routes the
bridge domain in the VRF its ``vrf`` names, the default VRF for
``default``. It carries two kinds of
address sets:

- ``unique``: this node's own MAC and addresses on the bridge domain. Use
  it when the node itself must be reachable or must resolve hosts from an
  address of its own, e.g. for monitoring, BGP sessions to hosts, or
  centralized routing where hosts point at one node.
- ``anycast <name>``: a first-hop gateway with the same MAC and addresses
  on every node (RFC 9135 section 4.1, option 1). Hosts use it as their
  default gateway, and it stays the same when a host moves to another
  node or a bond member fails.

A bridge domain needs no unique addresses to route: an anycast set alone
is enough (mode 1 below), and saves one address per node.

zebra creates no devices and installs no addresses. The kernel layout is
built by the operator or an automation tool, and the configuration says
which device carries which set. A set is advertised only while the device
that carries it has the addresses, is up and is not protodown.

Device layout
^^^^^^^^^^^^^

Each set has one MAC. ``dataplane linux`` says which Linux device carries
which set: the SVI carries one set, every other set is a macvlan device
with the set's MAC stacked on the SVI. zebra finds a macvlan by its MAC.

``dataplane linux unique-on-interface macvlan`` (the default)
   An anycast set is on the SVI. With several anycast sets,
   ``anycast-on-svi`` names the one on the SVI. If the unique set has
   addresses, it is a macvlan and needs an explicit ``unique mac``. This
   node's ARP requests and neighbor solicitations leave with the shared
   MAC, so it needs ``unsolicited-neighbor-learning enable``.

``dataplane linux unique-on-interface svi``
   The SVI carries the unique set, each anycast set is a macvlan. This
   node resolves hosts from its unique address and MAC, so every anycast
   family needs a unique address of the same family. A vrrp set with
   ``vrrp ipv4 advertisement-family ipv6`` is the exception for IPv4: put
   its IPv4 addresses on their macvlan with the subnet's prefix, the
   master resolves hosts from there and the SVI needs no IPv4 address.

Without anycast sets the unique set is on the SVI. Without unique
addresses an anycast set is. This gives three layouts:

Mode 1: anycast only
   The SVI has the shared MAC and the gateway addresses, no macvlan. The
   fewest devices and addresses. Needs unsolicited neighbor learning.

Mode 2: unique on the SVI, anycast on a macvlan
   The SVI has the node's unique MAC and address, a macvlan has the
   gateway. Use it when the node needs its own address anyway, or when
   ARP/ND replies must reach the node that asked (no unsolicited
   learning, see below).

Mode 4: anycast on the SVI, unique on a macvlan
   Like mode 1, plus a unique address on a macvlan, e.g. to reach one
   node for debugging while the gateway stays on the SVI.

The mode 2 kernel layout:

.. code-block:: shell

   ip addr add 10.0.100.11/24 dev vlan100
   ip link add link vlan100 name gw100 type macvlan mode private
   ip link set gw100 address 00:00:5e:00:01:01 addrgenmode none master t10
   ip addr add 10.0.100.1/32 dev gw100
   ip link set gw100 up
   # answer ARP for an address only on the device that carries it
   sysctl -w net.ipv4.conf.vlan100.arp_ignore=1 net.ipv4.conf.gw100.arp_ignore=1
   # deliver frames to both MACs locally on the bridge (the set's MAC
   # only for an all-active set: zebra owns it for a set with a standby)
   bridge fdb add 00:00:5e:00:01:01 dev bridge self local vlan 100
   bridge fdb add <vlan100 MAC> dev bridge self local vlan 100
   # keep a request for a local address from leaving the node
   bridge link set dev vxlan0 neigh_suppress on

Without ``arp_ignore`` the SVI also answers ARP for the shared address,
with the unique MAC. A Linux bridge only delivers its own address
locally, so the other MACs need local FDB entries. Mode 1 only needs the
shared MAC and the addresses on the SVI.

Learning hosts behind other nodes
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

With the shared MAC on the SVI (modes 1 and 4), this node's ARP request
or neighbor solicitation leaves with a MAC every node owns. The host's
reply goes to the shared MAC, and the bridge delivers it to the nearest
node, which did not ask. That node must learn the host from the
unsolicited reply and advertise it, so the node that asked learns it
from the EVPN route. ``unsolicited-neighbor-learning enable`` makes zebra
set ``arp_accept`` and ``accept_untracked_na`` to 2 on the SVI (learn only
for addresses in a subnet of the SVI), ``disable`` sets them to 0, unset
leaves them as they are. An anycast set on the SVI is refused without
``enable``.

The cost: any host on the bridge domain can create a neighbor entry with
an unsolicited reply. With EVPN multihoming the same applies when a bond
hashes the reply to the other node of the segment. The alternative is
mode 2 with learning disabled: the reply goes to the asking node's unique
MAC, and the other node forwards it over VXLAN, at the price of one
unique address per node.

An address that comes up here with another MAC
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

A host here can take the address of a host behind another node: a virtual
machine made anew, a standby that takes over, a replaced server. At its first
ARP message or neighbor solicitation this node asks the host, and when it
answers advertises the address with the new MAC and a higher MAC Mobility
sequence. If it does not answer within three seconds, the address stays with
the other node, and no other node has heard of it. A move counts for duplicate
address detection. An address that the other node advertises as static or
immutable does not move.

For this the kernel has to hear the hosts of a remote neighbor. zebra writes
such an entry of the SVI as ``STALE`` and marks it as externally validated,
so the kernel uses it whether the host answers or not. The kernel knows the
mark since Linux 6.17. On an older one the entries are ``NOARP``, and the
address stays with its old MAC until the other node withdraws the route: when
its own entry of the host fails or the MAC ages out of its bridge, which can
take minutes, or never while the old host is alive with another address.
``show evpn`` says which it is (``Kernel validates neighbors``, in JSON
``kernelValidatesNeighbors``). Static and immutable addresses are ``NOARP``
on every kernel, and so are the next hops of an L3VNI.

The cost: the kernel asks the host of an entry in use, with unicast ARP
requests and neighbor solicitations over the overlay. These are three
messages every 8 to 9 seconds for each entry that this node sends through,
never a broadcast. They often stay without an answer, since the reply to an
anycast gateway ends at the host's own node. That is no fault, and no packet
is lost for it. How many entries are in use depends on the routing:

- Symmetric IRB: next to none. The traffic takes the host route over the
  L3VNI.
- Asymmetric IRB: one for each remote host that this node sends to. 1,000
  such hosts are about 360 messages a second.
- An entry that nothing is sent through costs nothing.

With very many hosts and asymmetric IRB, make the kernel wait longer before it
asks. It is a setting of the SVI, here 60 seconds in place of 5, which leaves
about one message in seven:

.. code-block:: shell

   sysctl -w net.ipv4.neigh.vlan100.delay_first_probe_time=60
   sysctl -w net.ipv6.neigh.vlan100.delay_first_probe_time=60

The kernel then also notices that much later that a host of this node is gone.
zebra does not change the setting.

An address that a host of an Ethernet segment announces
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

A gratuitous ARP or an unsolicited neighbor advertisement says that a host has
an address, for instance when the other firewall of a pair takes over. The
kernel takes the MAC and asks nobody. On an Ethernet segment a node advertises
only a host that answers it, so zebra asks each announcement once, with up to
three unicast messages, and advertises the address right after the answer.
Without an answer the address goes back to who had it, after about three
seconds.

In the first 120 seconds after zebra has started, or for the time of a graceful
restart, it asks for no announcement. It does so when that time is over. Until
then such an address is advertised once this node sends to it.

A host that gets its address behind its MAC
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

When the MAC of a remote host comes to a port of this node, zebra asks for the
addresses it had. A host with DHCP or SLAAC can have none for some seconds. If
nobody answers and the MAC is still there, zebra asks once more after about
three seconds, now with up to three broadcasts or multicasts for each address.
That is the last time, unless zebra does not learn whether the kernel has taken
the question: then it repeats it. An address that comes later is known with the
host's first ARP message or neighbor solicitation.

What is advertised
^^^^^^^^^^^^^^^^^^

Each address of a set becomes one Type-2 MAC/IP route with the static
flag (MAC Mobility sticky, sequence 0) and without the Default Gateway
extended community. An address only in the kernel is never advertised,
and a configured address the device lacks is reported as missing. Not
advertised: tentative or DAD-failed IPv6 addresses.

``ipv6 link-local`` of a set
   ``auto`` (the default) advertises the link-locals the device carrying
   the set has, e.g. the kernel's EUI-64 one built from the set's MAC,
   while the set has an IPv6 address. The EUI-64 link-local of an anycast
   set is the same on every node. ``none`` advertises no link-local. An
   address advertises only that link-local and reports it when missing.
   A link-local route is an L2-only route: it carries no L3VNI label and
   no Router MAC and is not imported into the VRF.

``advertise routes``
   ``mac-ip`` (the default) sends one MAC/IP route per address. ``mac``
   sends one MAC-only route per MAC instead, e.g. when the peers resolve
   the addresses themselves. ``none`` sends nothing for the set.

``evpn mac-ip advertise disable`` on a domain of the bridge domain
   Stops every MAC/IP route of the bridge domain in that domain, learned
   hosts included, as SR OS does with ``mac-ip advertise false``. Remote
   traffic to the gateway then arrives as unknown unicast.

``advertise-router-flag enable``
   Sets the router flag of the ARP/ND extended community (RFC 9047) on the
   IPv6 routes of the IRB, and nothing else of the community (see "The
   ARP/ND extended community" below). A node that answers neighbor solicitations from
   its EVPN neighbor table (``neigh_suppress``) without owning the
   address, e.g. a leaf without an IRB in this bridge domain, then answers
   with the router flag set. Without it a host that uses the address as
   its router receives a neighbor advertisement without the router flag
   and removes it from its default router list (RFC 4861 section 7.2.5).
   Enable it when IPv6 hosts use the IRB as their router and some node of
   the bridge domain suppresses ND without an anycast set of its own.
   Unset means disable.

IPv6 hosts and router advertisements
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

IPv6 hosts learn their default router only from router advertisements.
``router-advertisement`` in the IRB sends them. One address set is the
source: its MAC is the source MAC and its link-local the source address.
A node sends while the device of that set is up and has the address, the
same rule as for the set's routes, but without waiting for BGP.

.. code-block:: json

   {
     "irb": {
       "advertise-router-flag": "enable",
       "unique": {"ipv6": {"address": ["2001:db8:100::11/64"]}},
       "anycast": [
         {
           "name": "gw",
           "ipv6": {"link-local": "fe80::1", "address": ["2001:db8:100::1"]}
         }
       ],
       "router-advertisement": {}
     }
   }

``source anycast <set>`` (the default with one anycast set)
   Every node that serves the set sends the same advertisements, so a
   host has one default router wherever it is attached, and keeps it when
   it moves or a node stops sending. Configure every node alike. With
   ``redundancy-mode external-vrrp`` only the node whose device has one
   of the set's configured IPv6 addresses sends, the same rule as for the
   set's routes. The others read ``standby``, also while their device
   keeps a link-local of its own (``link-local auto``). With
   ``redundancy-mode vrrp`` only the master of the set's IPv6 instance
   sends, the others read ``standby``. vrrpd sends no router
   advertisements for such a set: they come from the IRB's
   ``router-advertisement`` alone.

   No node announces that it stops, whether by ``admin-state disable``,
   by losing the device or by zebra stopping: the other nodes still serve
   the router, and a final advertisement would take it from every host of
   the bridge domain. Hosts therefore keep the default route and every
   ``route`` through the router for their lifetimes, a ``route`` with
   lifetime ``infinite`` for ever.

   The nodes share no record of what they advertised. What is to be
   taken from hosts for certain is therefore said by the configuration
   of every node, which whichever node sends then advertises, also after
   a handover:

   1. On every node, set the lifetime to 0 and keep the entry
      configured. For the whole router that is ``router-lifetime 0``
      and lifetime 0 for every ``route``, every prefix and ``dns``. For
      one ``route`` or prefix it is that entry's lifetime alone, with
      ``router-lifetime`` and everything else unchanged. DNS servers and
      search domains have one lifetime (``dns lifetime``) and can only
      be retired together.
   2. Wait until every node that reads ``send-state sending`` has sent
      three more advertisements to all nodes (``sent-to-all-nodes``).
      ``sent`` is no measure: it also counts the answers to single hosts
      and every packet of an advertisement that took several. While no
      node reads ``sending``, nothing is told, so keep waiting.
   3. Only then take the entries out, or switch the advertisements off
      (``admin-state disable`` or remove ``router-advertisement``).

   An entry taken straight out of the configuration is withdrawn only by
   a node that advertised it and still sends on the bridge domain. That
   is enough while all nodes send and get the same commit. It is not
   when the same commit also stops the router or moves it to another
   bridge domain, and not with ``redundancy-mode external-vrrp``: a
   standby node is silent, and a node that takes over knows only what it
   advertised itself. Hosts would keep an entry the former active node
   advertised. ``pending-withdrawals`` is each node's own count and says
   nothing of what hosts heard from another node. On a node that does
   not send it stays as it is.

``source unique``
   Every node sends from its own MAC and link-local, so hosts see one
   router per node, and a host keeps using a node after moving away from
   it. For a single-node gateway, or with ``router-lifetime 0`` to hand
   out prefixes and DNS while another router is the default router. A
   node that stops sending tells the hosts with a final advertisement
   (RFC 4861 section 6.2.5), whatever the reason: ``admin-state
   disable``, the configuration gone or changed so that the router has
   another address or bridge domain, zebra stopping, ``shutdown`` on the
   interface, or the source address taken off the device. It has router
   lifetime 0, and lifetime 0 for every route hosts have through the
   router and for whatever else the node still owed them a withdrawal
   of, in as many packets as that takes. It comes from the address hosts
   know the router by and carries nothing of the configuration: prefixes
   and DNS entries the configuration still has stay with the link.

   The final advertisement needs a device that can carry it at that
   moment. If the router's own device is down or gone and the SVI of the
   bridge domain is up, it goes out through the SVI. If the bridge
   domain is down, the router says nothing, also not later: hosts keep
   the default route for ``router-lifetime`` and a ``route`` for its
   lifetime. If the node advertises that router again, it goes on where
   it stopped and withdraws what commits took out meanwhile. If it
   advertises another router on the same bridge domain instead, with
   another source address, the old one says goodbye first.

The source address is the set's ``link-local``. With ``auto`` it is the
lowest link-local the device has. The one the kernel derives from a
shared MAC is the same on every node, a macvlan with ``addrgenmode none``
has none and reads ``no-source-address``.

``advertise-router-flag enable`` is required unless ``router-lifetime``
is 0 (commit check): a leaf that answers a neighbor solicitation for the
router from its EVPN table would otherwise say that the address is no
router, and the host would drop it.

What the advertisements carry:

- ``max-interval`` (600 s) and ``min-interval`` (a third of it): each
  advertisement follows the last after a random time between the two.
  ``router-lifetime`` (3 times ``max-interval``), ``router-preference``,
  ``current-hop-limit`` (64), ``reachable-time``, ``retransmit-time``,
  ``mtu``, ``managed-configuration`` and ``other-configuration``.
- Prefixes: with ``auto-prefixes`` (the default) the prefix of every
  IPv6 address of the unique set, on-link and autonomous. ``prefix``
  lists further ones or replaces the flags and lifetimes of an automatic
  one. An IRB without unique addresses lists its prefixes.
- ``route``: more-specific routes through this router (RFC 4191). Not
  ``::/0``, which is refused: the default route is the router itself and
  has one lifetime, ``router-lifetime``.
- ``dns``: DNS servers and search domains (RFC 8106).

A node withdraws what hosts have of its advertisements and the
configuration no longer has: the default route when ``router-lifetime``
becomes 0, a route, a DNS server, a search domain, and of a prefix what it
meant to hosts, on-link or a source of addresses, also when only
``on-link`` or ``autonomous`` is switched off (a cleared flag alone says
nothing to a host). Each goes out with lifetime 0 in three
advertisements, 3 seconds apart: behind what the configuration has while
it fits one packet, otherwise in packets of its own right behind that
one (RFC 4861 section 6.2.3). What the configuration has is in every
advertisement and keeps its interval, so nothing hosts are to keep waits
for what they are to drop. Hosts then drop a route, a DNS entry and an
on-link prefix at once. An address a host formed from the prefix is
deprecated at once and stays valid for up to two hours (RFC 4862 section
5.5.3). With an anycast source the other nodes advertise an entry until
they get the same commit.

A node tells hosts to drop something only while it advertises on their
bridge domain. What counts is what the node sent, not the configuration
before a commit: a node that cannot send keeps owing hosts the
withdrawal through any number of commits and withdraws when it sends on
the bridge domain again. ``pending-withdrawals`` counts what is owed.
The record lives with the ``router-advertisement`` configuration:
removing it, restarting zebra or deleting the SVI forgets what hosts
hold, and they keep it for its lifetime. Lifetimes are what bounds
that. Give what must not outlive the router a lifetime other than
``infinite``, or set its lifetime to 0 as described for ``source
anycast`` before taking it out.

Advertisements of one router to all nodes are at least 3 seconds apart
(RFC 4861 section 6.2.6), also the first ones after a commit. The final
advertisement of a router that stops does not wait for that.

The values in the header have no such end: with ``current-hop-limit``,
``reachable-time`` or ``retransmit-time`` at 0 (unspecified) and without
``mtu`` hosts keep what they were last told.

The same search domain in two spellings (case, a final dot) is refused.

Everything must fit one advertisement of 1240 octets, the smallest IPv6
MTU less the IPv6 header: 24 octets, 32 for each prefix, 8 to 24 for each
route, 24 for each DNS server, 8 for the MTU option and 8 plus its length
rounded up to 8 for each search domain. A commit beyond that is refused.

A host's router solicitation is answered at once and to that host alone.

A bridge domain has one router configuration. While its IRB has
``router-advertisement``, ``ipv6 nd`` advertises nothing on the SVI of
the bridge domain and on the macvlan interfaces on it, which are the
devices the address sets live on, whatever ``send-state`` reads. That
also holds for a final advertisement when zebra stops. zebra logs it.
``show interface`` says on each of those devices that the link's router
advertisements are an IRB's, and that the interface's own settings rest
if it has any. ``clear ipv6 nd prefix`` is refused there.
Removing ``router-advertisement`` hands those devices back to ``ipv6
nd``, ``admin-state disable`` does not. Other interfaces stacked on the
SVI are not touched: a tunnel with the SVI as transport, a macvtap, a
VLAN on it. Do not configure ``ipv6 nd`` advertisements on one that
shares the bridge domain's hosts.

That holds from when zebra has matched the bridge domain to its SVI,
also when that SVI goes down and comes up again. ``ipv6 nd``
advertisements on the SVI or a macvlan of a bridge domain whose IRB has
``router-advertisement`` are a configuration error that zebra contains,
not a second way to configure the router. Before zebra has matched the
interface it may send advertisements of its own, final advertisements
included, for example three of them for a link-local address that left:
with a commit that sets both, when the bridge or the VLAN changes under
them, and when the kernel reports the interface for the first time and
already up. Take ``ipv6 nd`` advertisements off the interface before
giving the IRB ``router-advertisement``.

``send-state`` of ``router-advertisement`` reads ``sending``, or why not:
``disabled``, ``not-bound`` (no SVI), ``device-down``, ``standby``,
``no-device``, ``wrong-vrf`` or ``no-source-address``, with
the device or address in ``send-detail``. ``oper-device``,
``oper-source-address`` and ``oper-source-mac`` name where the
advertisements come from, ``sent``, ``sent-to-all-nodes``, ``last-sent``,
``solicits-received`` and ``advertisements-received`` count them. With an anycast source the
advertisements received are those of the other nodes.
``pending-withdrawals`` counts what this node is still to tell hosts to
drop.

Interop: SR OS configures router advertisements per IP interface.
``use-virtual-mac true`` on a passive VRRP instance is ``source
anycast``, ``false`` is ``source unique``.

Not done: the content of the other nodes' advertisements is not compared
with this node's, and the NAT64 prefix option (RFC 8781) is only
available per interface (``ipv6 nd nat64``).

Shared MACs
^^^^^^^^^^^

``mac auto`` (the default) uses ``00:00:5e:00:01:<auto-mac-id>`` for IPv4
and ``00:00:5e:00:02:<auto-mac-id>`` for IPv6, the MAC scheme of VRRP
(RFC 9135 section 4.1). ``auto-mac-id`` defaults to 1. It is not a VRRP
group: give two anycast sets of one bridge domain different ids. A
dual-stack set with ``mac auto`` has two MACs, so it needs two macvlans,
one per family, and cannot be on the SVI (refused). Set ``mac`` to use
one MAC for both families.

Refused combinations: two sets with the same MAC, an anycast MAC equal to
the unique MAC, a dual-stack anycast set with ``mac auto`` on the SVI, an
anycast set without addresses, and the layout rules above.

Redundancy
^^^^^^^^^^

``redundancy-mode all-active`` (the default)
   Every node serves and advertises the set.

``redundancy-mode external-vrrp``
   VRRP outside FRR (e.g. keepalived) makes one node active and moves the
   addresses to its device. A node advertises the addresses while its
   device has them. A standby node without them reads ``standby`` and
   raises no warning. See :ref:`evpn-irb-keepalived`.

``redundancy-mode vrrp``
   FRR's vrrpd elects the node that serves the set, with the settings of
   the set's ``vrrp`` container. Only the VRRP master serves and
   advertises the addresses, every other node bridges frames for the
   set's MAC to the master. See :ref:`evpn-irb-vrrp`.

.. _evpn-irb-vrrp:

VRRP gateway sets
^^^^^^^^^^^^^^^^^

An anycast set with ``redundancy-mode vrrp`` is a VRRP virtual router (RFC
5798) that vrrpd runs on every node of the set. The VRRP master of a family
serves the set's addresses of that family: it routes for the set's MAC,
answers ARP and neighbor solicitations for the addresses and advertises
them in EVPN. Every other node stands by: it advertises nothing for the set,
routes nothing for its MAC and bridges frames for the MAC to the master.

The set has one VRRP instance per address family it has, an IPv4 and an
IPv6 instance with the same group-id, priority and timers. The IPv4 instance
elects for the IPv4 addresses, the IPv6 instance for the IPv6 addresses.

vrrpd must run on every node of the set (``vrrpd=yes`` in the daemons
file). zebra tells it what to run: ``show running-config`` of vrrpd has no line of
the set. While vrrpd is not running, or while bgpd is not connected to zebra, this node does not serve
the set.

For example, the gateway ``gw`` of the bridge domain ``web`` with group-id 2,
at priority 150 on this node:

.. code-block:: json

   {"frr-vrf:vrf":[{"name":"default","type":"underlay"},
                   {"name":"T10","type":"tenant","linux-vrf":"t10"}],
    "frr-services:services":{
     "domain":[{"name":"dc","underlay-vrf":"default",
                "transport":{"vxlan":{}}}],
     "vpls":[{"name":"web","vrf":"T10",
       "domain":[{"name":"dc","evpn":{"vni":100}}],
       "irb":{"dataplane":{"linux":{"unique-on-interface":"svi"}},
              "unique":{"ipv4":{"address":["10.0.100.11/24"]},
                        "ipv6":{"address":["2001:db8:100::11/64"]}},
              "anycast":[{"name":"gw","redundancy-mode":"vrrp",
                          "vrrp":{"group-id":2,"priority":150},
                          "ipv4":["10.0.100.1"],
                          "ipv6":{"link-local":"fe80::1",
                                  "address":["2001:db8:100::1"]}}]}}]}}

The other node has the same configuration with its own unique addresses
and its own priority. To take a setting back to its default, delete it, for
example in the MD-CLI::

   delete /configure services vpls "web" irb anycast "gw" vrrp priority

The settings of the ``vrrp`` container
""""""""""""""""""""""""""""""""""""""

.. list-table::
   :header-rows: 1
   :widths: 28 14 58

   * - Setting
     - Default
     - Meaning
   * - ``group-id``
     - none, mandatory
     - The virtual router ID (VRID) of both instances, 1 to 255, and the last
       octet of the set's automatic MACs: ``00:00:5e:00:01:<group-id>`` for
       IPv4 and ``00:00:5e:00:02:<group-id>`` for IPv6. It must equal the VRID of
       the other routers of the virtual router. Two vrrp sets of one IRB
       with the same group-id are refused.
   * - ``version``
     - 3
     - The VRRP version of the families: 2 (RFC 3768) or 3 (RFC 5798).
       IPv6 always speaks version 3, so 2 reaches the IPv4 instance only.
   * - ``ipv4 version``
     - unset
     - The version of the IPv4 instance. Unset, it is ``version``.
   * - ``priority``
     - 100
     - The priority in the election, 1 to 254: the highest wins. 255, the
       address owner, is not offered.
   * - ``preempt``
     - true
     - true: a node with a higher priority takes over from a master with a
       lower one (RFC 5798 section 6.4.2).
   * - ``advertisement-interval``
     - 100
     - The interval between the master's advertisements, in centiseconds,
       1 to 4095, or up to 25500 where an IPv4 instance at version 2 is the
       only one. The master down interval is three intervals plus the skew
       time. An IPv4 instance at version 2 carries the interval in whole
       seconds: the value must then be a multiple of 100, and must equal
       the interval of the other routers.
   * - ``checksum-ipv4-pseudo-header``
     - true
     - Whether the checksum of an IPv4 advertisement at version 3 covers
       the IPv4 pseudo-header, on send and on receive. false is taken only
       for an IPv4 instance at version 3.
   * - ``admin-state``
     - enable
     - disable: the instances stop, a master gives up its role first
       (priority 0), and this node does not serve the set.
   * - ``ipv4 advertisement-family``
     - ipv4
     - ipv6: the IPv6 instance elects for the IPv4 addresses too, see
       below.
   * - ``ipv4 mac``
     - auto
     - The virtual MAC of the IPv4 addresses: ``auto``, ``ipv6`` or a MAC,
       see :ref:`evpn-irb-vrrp-mac`.
   * - ``ipv6 mac``
     - auto
     - The virtual MAC of the IPv6 addresses: ``auto`` or a MAC.

A change of ``priority``, ``preempt``, ``advertisement-interval`` or
``checksum-ipv4-pseudo-header`` applies to the running instances. A change of
a version or of the addresses restarts the instance it concerns, a change of
``group-id`` or of ``ipv4 advertisement-family`` restarts both. A change of a
family's MAC restarts the instance that elects for it.

The version per family: ``version`` is the default of both families and
``ipv4 version`` overrides it for IPv4. The value of ``ipv4 version`` wins in
both directions: ``ipv4 version 3`` under ``version 2`` speaks 3, ``ipv4
version 2`` under ``version 3`` speaks 2. ``vrrp ipv4-version`` reads the
version the IPv4 instance speaks. A dual-stack set whose IPv4 instance must
speak version 2:

.. code-block:: json

   "vrrp":{"group-id":2,"ipv4":{"version":"2"}}

Refused at commit:

- ``unique-on-interface macvlan``: a vrrp set needs ``unique-on-interface
  svi``.
- ``mac`` together with an ``ipv4 mac`` or ``ipv6 mac`` other than ``auto``.
- ``ipv4 mac ipv6`` without ``ipv4 advertisement-family ipv6``.
- One MAC for both families of a set with ``ipv4 advertisement-family ipv4``,
  by ``mac``, by two equal family MACs or by one that is the automatic MAC of
  the other family: a node can be master of one family and backup of the other.
- ``ipv4 mac`` without IPv4 addresses. ``ipv6 mac`` without IPv6 addresses,
  unless ``ipv4 advertisement-family ipv6`` needs the IPv6 device.
- A MAC of the set that is an explicit ``unique mac`` or a MAC of another
  anycast set of the IRB, also the MAC of an address-less device.
- A zero, broadcast or multicast MAC, in these leaves, in ``unique mac`` and
  ``mac`` of every set and in the ``mac`` of ``advertise-primary-ip``.
- IPv6 addresses without an explicit ``ipv6 link-local``: VRRPv3 lists the
  virtual link-local first.
- ``version 2`` or any ``ipv4 version`` on a set without IPv4 addresses.
- An interval that is not a multiple of 100 while the IPv4 instance speaks
  version 2.
- ``checksum-ipv4-pseudo-header false`` without an IPv4 instance at version
  3.
- ``ipv4 advertisement-family ipv6`` without IPv4 addresses, or with the
  IPv4 version at 2.
- The ``vrrp`` container on a set of another mode, and a vrrp set without
  ``group-id``.
- More than 255 IPv4 addresses, or more than 255 IPv6 addresses with the
  virtual link-local: an advertisement counts a family's addresses in 8
  bits.

The devices of a vrrp set
"""""""""""""""""""""""""

The operator builds the devices, as for every set: zebra creates no devices.
Unlike other sets, zebra puts the set's addresses on its macvlans and takes
them off, see below.

- The SVI carries the node's unique MAC and addresses
  (``unique-on-interface svi``). The IPv4 instance sends its advertisements
  from the SVI's IPv4 address and does not start without one, the IPv6
  instance sends from the SVI's IPv6 link-local and does not start without
  one. Equal priorities are broken by these source addresses, which is why
  they must differ per node.
- Each family of the set is a macvlan on the SVI, in the SVI's VRF, with the
  MAC of the family: ``00:00:5e:00:01:<group-id>`` with the IPv4
  addresses, ``00:00:5e:00:02:<group-id>`` with the IPv6 link-local and
  addresses, or the MACs :ref:`the set configures <evpn-irb-vrrp-mac>`.
  zebra takes the addresses off the macvlans of a node that does not serve,
  see below.
- The macvlans are in mode ``bridge``. vrrpd listens on the SVI, and a
  macvlan in mode ``private`` or ``source`` takes the master's
  advertisements for itself, so the SVI never sees them. zebra reads the
  mode and gives such a family no binding: it stays in ``initialize`` with
  ``state-detail`` "vr100 is a macvlan in mode private, vlan100 cannot
  receive the master's advertisements". zebra does not change the mode. The
  modes ``vepa`` and ``passthru`` are not refused and not tested.
- Add the IPv6 addresses with ``nodad``: a new master would otherwise probe
  an address that the old master may still answer for, and a tentative
  address is not advertised.

zebra owns two things of a vrrp set that the operator leaves alone: the
protodown flag of its macvlans (reason ``services`` in ``show interface``),
and the local delivery of the set's MACs in the SVI's VLAN, see
:ref:`evpn-irb-standby`. The operator adds no local FDB entry for a MAC of
the set.

The kernel layout of the example, on a bridge ``bridge`` with the SVI
``vlan100`` in VRF ``t10``:

.. code-block:: shell

   ip addr add 10.0.100.11/24 dev vlan100
   ip addr add 2001:db8:100::11/64 dev vlan100
   ip link add link vlan100 name vr100 type macvlan mode bridge
   ip link set vr100 address 00:00:5e:00:01:02 addrgenmode none master t10
   ip addr add 10.0.100.1/32 dev vr100
   ip link add link vlan100 name vr100v6 type macvlan mode bridge
   ip link set vr100v6 address 00:00:5e:00:02:02 addrgenmode none master t10
   ip addr add fe80::1/64 dev vr100v6 nodad
   ip addr add 2001:db8:100::1/128 dev vr100v6 nodad
   sysctl -w net.ipv4.conf.vlan100.arp_ignore=1 net.ipv4.conf.vr100.arp_ignore=1
   ip link set vr100 up
   ip link set vr100v6 up
   # the unique MAC only: zebra owns the local delivery of the VRRP MACs
   bridge fdb add <vlan100 MAC> dev bridge self local vlan 100

The SVI keeps the IPv6 link-local the kernel gives it.

The set's addresses are on its macvlans only while the node serves: zebra puts
them on the node that becomes master and takes them off a node that is not, also
off one that just started. zebra decides which addresses of the set are there: one
that is on the macvlan already, as above, is taken off with the others and comes
back with the role. An address gets the length of the subnet that holds it: from a
unique address of the bridge domain, else from an address on the SVI, else the one it
had last on the macvlan, for example from you, else ``/32`` or ``/128``, which ``vrrp state-detail`` names, as the master then has no route to the
subnet from that address. IPv6 addresses go on without duplicate address detection,
the set's and the virtual link-local alike, so a takeover never waits for it and
cannot fail it. vrrpd needs none of them on a backup: its advertisements leave from
the SVI's addresses. With the addresses off a backup, its bridge answers a host
behind it from the master's route, also with neighbor suppression on the VXLAN port.
A router flag in that answer follows the master's ARP/ND community, or the backup's
``default-router-flag`` where the route carries none.

A device opens in one order: addresses, the bridge's entry, zebra's drop filter out,
protodown off as the last step, and only then vrrpd advertises. It closes the other
way round, and the master sends priority 0 only when the kernel has shown the device
held and without an address. Every end goes this way: an election that is lost, a
commit, a device or an SVI that goes, the end of vrrpd. What the kernel
refuses is tried again, and ``vrrp state-detail`` names it. While the kernel refuses
a step that a master needs, the node gives the role away.

A commit that changes the MACs, the addresses, the group-id or the devices of a set
ends its election and begins another one. Priority, interval, version and ``preempt``
change in the election that runs, and a backup waits for the master by them at once.

An advertisement with another number of addresses than the set has here is logged. In
version 2 it is dropped, as RFC 3768 section 7.1 asks for, but for that of priority 255. Change
the addresses of a version 2 set on all nodes at once: until then each may be master. In
version 3 it counts (RFC 5798 section 7.1), so the nodes can be changed one by one.

When a set goes or turns to ``all-active`` or ``external-vrrp``, zebra's addresses go
from the macvlan. Where another program is to serve the set from then on, start it
behind the commit: an address that it had put on the macvlan before goes with
zebra's, one that it puts there afterwards stays. The node's drop filter stays in
place all the time.

What zebra has on the devices is written down in one file for each SVI, in
``zebra-virtual-routers`` in FRR's run directory. A zebra that starts again closes
from there what an earlier one left, also of a set that is gone by then. An address, an
entry of the bridge or a drop filter is written there before the kernel is asked for it.
Where the directory takes nothing, because its file system is full, no new one is put in:
the device stays held, the node gives the role away, and ``vrrp state-detail`` says that
it can not be written down. zebra tries again, and closes a device in any case. A device
is known there by its ifindex with its MAC or its name. One that has the ifindex, and
neither of the two, is another device: zebra leaves what is on it and logs that.
``show zebra virtual-router [json]`` shows each election and device.

The states of a vrrp set
""""""""""""""""""""""""

zebra serves a family of a vrrp set only while the connected vrrpd reports
master for it, and derives the protodown flag of the family's macvlan from
that report. A device that is up does not make a node serve.

``vrrp ipv4-state`` and ``vrrp ipv6-state`` read the state of the instance
that elects for the family, as zebra knows it from vrrpd:

``master``
   The macvlan is not protodown, the bridge delivers frames for the MAC to
   it, and the node advertises the family's routes. If the set is the
   source of the IRB's router advertisements, the IPv6 master sends them.

``backup``
   Another node is master. The macvlan is protodown, zebra's drop filter
   keeps the node from routing for the MAC (:ref:`evpn-irb-standby`), and
   the node advertises nothing for the family. It installs the master's
   routes for the MAC: a sticky remote MAC toward the master, and its MAC/IP
   routes as remote neighbors on the SVI.

``initialize``
   The instance does not run on this node. The node is held as in
   ``backup``, and installs the master's routes if another node is master.
   ``vrrp state-detail`` says why, for example:

   - "vrrpd is not connected": vrrpd does not run, or it ended. zebra holds
     the devices protodown as soon as vrrpd's connection closes, also when
     vrrpd was killed as master.
   - "vrrpd has not said its state yet": the election has just begun.
   - "its devices are not closed yet, or it is about to begin": an election begins
     on devices that the kernel has shown held.
   - "admin-state disable".
   - "bgpd is not connected", "domain dc is down", "the bridge domain has
     no SVI (...)", "EVPN is not ready": the set cannot serve on this node,
     so it has no running instance. A master would otherwise keep the role
     from a node that can serve.
   - "no device with MAC 00:00:5e:00:01:02 is stacked on vlan100", "vr100 is
     in VRF ..., vlan100 in t10", and the macvlan mode above: the device of
     the family is missing or wrong.
   - "vlan100 has no IPv4 address", "vlan100 has no IPv6 link-local": the SVI
     lacks the source address of the advertisements.

``advertise-state`` of a vrrp set reads ``standby`` while this node is not
the master of a family of the set, and ``send-state`` of the router
advertisements does the same when the set is their source. Neither counts
as a mismatch, and nothing is logged for it. ``device-down`` is for a master
whose device is down for another reason, and ``address-missing`` for a master
whose device lacks a configured address.

A device of a vrrp set set administratively down by hand runs no election:
``vrrp state-detail`` and ``advertise-detail``
read "vr100 is administratively down", ``advertise-state`` reads
``admin-down``, and the device stays protodown. Its election ends (a master
sends priority 0) and this node is master of that family on no device until
the device is up again, also when the other node goes. With
``ipv4 advertisement-family ipv6`` either device stops the IPv6 instance, so
both families. zebra sees the flag also while the device is protodown.

A vrrpd that is told to end waits until zebra has closed its devices and sends
priority 0 then, at most 3 s. A zebra that is told to end does the same
(:ref:`evpn-irb-vrrp-stop`): a restart of zebra on the master gives the role away once,
and this node returns by its priority and ``preempt``. The restart on the master is no
hitless one. While zebra is down the kernel keeps what zebra put there, so the master
goes on when zebra is killed, until the next zebra closes its devices. When vrrpd is killed or
hangs, zebra closes its devices, after two and a half intervals without an
advertisement and never before one second.

.. _evpn-irb-vrrp-mac:

The virtual MACs of a vrrp set
""""""""""""""""""""""""""""""

By default the set has the virtual router MACs of RFC 9568 section 7.3. Three
settings change them:

.. list-table::
   :header-rows: 1
   :widths: 30 70

   * - Setting
     - Meaning
   * - ``mac M``
     - The MAC of every family of the set. For a set with one family, or with
       ``vrrp ipv4 advertisement-family ipv6``, where it makes one macvlan
       for both families.
   * - ``vrrp ipv4 mac M``
     - The MAC of the IPv4 addresses. ``auto``: ``mac``, and with that at
       ``auto`` too ``00:00:5e:00:01:<group-id>``.
   * - ``vrrp ipv4 mac ipv6``
     - The IPv4 addresses have the MAC of the IPv6 ones, and so are on the
       IPv6 macvlan. Needs ``vrrp ipv4 advertisement-family ipv6``.
   * - ``vrrp ipv6 mac M``
     - The MAC of the IPv6 addresses, and of the device a set without them
       advertises from with ``vrrp ipv4 advertisement-family ipv6``.
       ``auto``: ``mac``, and with that at ``auto`` too
       ``00:00:5e:00:02:<group-id>``.

.. code-block:: json

   "vrrp":{"group-id":2,"ipv4":{"mac":"02:00:00:00:01:01"},
                        "ipv6":{"mac":"02:00:00:00:01:02"}}

``oper-mac-ipv4`` and ``oper-mac-ipv6`` show the MACs in use,
``oper-mac-ipv6`` also that of an address-less device. ``mac-origin`` reads
``configured`` when one of the three settings is set.

A custom MAC, and one MAC for both families, depart from the RFC. A router
that follows it still hears the set: no check on receive names the source MAC
(RFC 9568 section 7.1). But every node of the virtual router must have the
same MACs, else hosts see the MAC change at each failover. While the nodes
differ, ``peer other-mac`` shows it.

keepalived takes a MAC with ``use_vmac NAME MAC``. An instance with it puts
an address of ``virtual_ipaddress_excluded`` that has ``use_vmac`` on the
same device, also one of the other family. So a set with ``mac M`` and
``vrrp ipv4 advertisement-family ipv6`` pairs with a keepalived IPv6 instance
with ``use_vmac NAME M`` and the IPv4 addresses excluded, and hosts keep the
MAC through a failover.

A MAC the commit does not know to be wrong: with ``unique mac auto`` the MAC
of the SVI itself is taken, but the kernel gives it to no macvlan and does not
bring one up that was made with it: the set reads "vr100 is administratively
down". A MAC of the range ``00:00:5e:00:01`` or ``00:00:5e:00:02`` with
another last octet is that of another virtual router, which may exist on the
segment.

To change a MAC while the set runs, change the backups first, then the master,
on each node the configuration and the macvlan: either in place (``ip link set
dev vr100 address M``) or a new macvlan and the removal of the old one. The
order of the two does not matter. A node gives the role up when its MAC
changes, whatever it was, so hosts see the MAC change once, at the failover the
master's change causes. A new macvlan that exists before the commit leaves no
time without a device.

An address of a vrrp set is on one macvlan of its bridge domain at most, the one
with the MAC of the address. When the MACs change, also from one MAC for both
families to two or back, zebra takes the address off the old macvlan and puts it
on the new one behind that. So a node that serves has it on neither for a moment,
and hosts never get two answers from it. A macvlan of the bridge domain's vrrp
sets carries only the addresses that are for it: another address of these sets is
taken off, whoever put it there, also when zebra finds it there at its start. If
the kernel refuses to take an address off, the new macvlan does not get it and is
held until it has all of its addresses. ``advertise-detail`` says so: "the
kernel refused 10.0.100.1/24 off vr100 (...), retrying".

Remove the macvlan of the former MAC, also after a change of ``group-id``: it is
no longer held. zebra takes off it what it put there. When the MAC changed while
zebra did not run, zebra does not know whose the addresses on it are and leaves
them, the node answers for them whichever node is master, and
``advertise-detail`` names it: "vr100 (00:00:5e:00:01:02) has the set's address
10.0.100.1 and is not a device of the set: remove it".

IPv4 addresses over the IPv6 instance
"""""""""""""""""""""""""""""""""""""

With ``vrrp ipv4 advertisement-family ipv6`` the set has no IPv4 instance.
Its IPv6 instance (VRID ``group-id``, version 3) elects for both families,
its advertisements leave from the SVI's IPv6 link-local, and the IPv4
addresses move with it. The link then needs no IPv4 address per node: the
SVI needs no IPv4 address, and the IPv4 addresses go on their macvlan with
the subnet's prefix, from where the master resolves hosts.

The knob changes how the advertisements travel and which instance elects.
It does not change the devices or the MACs, which are the default ones here:

- The IPv4 addresses stay on the macvlan with ``00:00:5e:00:01:<group-id>``.
  Hosts see that MAC for them with either value, and the gratuitous ARP of a
  new master leaves from that macvlan.
- The advertisements leave through the macvlan with
  ``00:00:5e:00:02:<group-id>``, the source MAC of an IPv6 advertisement.
  A set without IPv6 addresses needs that macvlan as well, for the
  advertisements alone. It carries no address of the set, and zebra
  advertises no route and sends no router advertisement for it. Put no
  ``ipv6 nd`` configuration on it. To give it no link-local at all, set
  ``addrgenmode none`` on it.
- zebra holds both macvlans protodown on a node that is not master of the
  IPv6 instance. ``vrrp ipv4-state`` and ``vrrp ipv6-state`` both read the
  state of the IPv6 instance, and ``vrrp ipv4-version`` is absent.

An IPv4 only set in this mode:

.. code-block:: json

   {"frr-vrf:vrf":[{"name":"default","type":"underlay"},
                   {"name":"T10","type":"tenant","linux-vrf":"t10"}],
    "frr-services:services":{
     "domain":[{"name":"dc","underlay-vrf":"default",
                "transport":{"vxlan":{}}}],
     "vpls":[{"name":"web","vrf":"T10",
       "domain":[{"name":"dc","evpn":{"vni":100}}],
       "irb":{"dataplane":{"linux":{"unique-on-interface":"svi"}},
              "unique":{"ipv6":{"address":["2001:db8:100::11/64"]}},
              "anycast":[{"name":"gw","redundancy-mode":"vrrp",
                          "vrrp":{"group-id":2,
                                  "ipv4":{"advertisement-family":"ipv6"}},
                          "ipv4":["10.0.100.1"]}]}}]}}

with ``10.0.100.1/24`` on ``vr100`` and the address-less ``vr100v6``.

Without IPv6 addresses the advertisements of the IPv6 instance carry an
address count of 0. RFC 9568 section 5.2.5 sets the minimum to 1 and tells a
receiver to ignore an advertisement with a count of 0. vrrpd sends a count
of 0 in this mode, as keepalived does with ``native_ipv6`` and
``no_virtual_ipaddress``, and takes a count of 0 only on an instance that has
no address of its own family, the case in which it sends 0 itself. So such a
set pairs with another node in this mode and with keepalived in that form,
not with a VRRP router that follows the RFC: that router ignores the
master's advertisements and becomes master itself. Both gateways of a set
must use the same value: an IPv4 instance and an IPv6 instance of one VRID
never hear each other, and both become master.

.. _evpn-irb-vrrp-stop:

Stopping FRR on the master
""""""""""""""""""""""""""

Give the role to the other node first. One commit sets the ``priority`` of each
vrrp set of this node below that of the other node, for example::

   /configure services vpls "web" irb anycast "gw" vrrp priority 50

The other node takes over after about 3 seconds, and no host loses a frame. Stop
FRR when ``show vrrp`` of the other node reads ``Master``. Do not store the
configuration in between, then the old priority is back with the next start. This
needs ``preempt`` at the other node, which is the default. A node with all-active
ports has to store it, for the ``shutdown`` at these ports (:ref:`evpn-mh-stop`):
set and store the old priority by hand after the start, when the ports are up
again.

Without that, hosts lose about 0.6 seconds, once, with the default priority and
``advertisement-interval``: that is how long the other node waits behind the final
advertisement (priority 0). It is the same when all of FRR is stopped, zebra alone
or vrrpd alone.

zebra goes through these steps when it is told to end:

#. It closes the ports of single-active Ethernet segments (:ref:`evpn-mh-stop`).
#. It takes no configuration any more, and closes the devices of the virtual
   routers. vrrpd sends priority 0 for each one that is closed. This takes some
   milliseconds, and 3 seconds at most: with a vrrpd that hangs, or a kernel that
   does not answer, zebra goes on then, and logs a device that is not closed.
#. It ends the sessions of the other daemons and takes its routes out of the
   kernel. With ``-r`` they stay, also those of a daemon that ended while zebra
   still waited.

A second signal changes nothing of that. The devices stay closed until zebra runs
again and vrrpd has won the election.

A host that reaches this node alone has no gateway until FRR runs again.

What a vrrp set promises
""""""""""""""""""""""""

In scope, each with a test:

1. In a settled state exactly one node advertises the shared MAC and
   addresses of a family, and it is the VRRP master.
2. A node that is not master does not route for the shared MAC and
   bridges to the master, in every FDB state of the MAC and with the
   operator's own tc filters on the SVI.
3. A failover (admin-state disable, vrrpd stopped, vrrpd killed, zebra
   restarted, bgpd stopped, the device removed) moves routes and
   forwarding to the other node, and hosts behind every node resolve the
   gateway again without action.
4. The old master's withdraw held up at the route reflector: once it
   passes, only the new master advertises.
5. Two masters converge by VRRP as long as their advertisements reach
   each other through the bridge domain.
6. preempt on and off behave as RFC 5798 section 6.4.2 says.
7. Promises 1 to 3 hold for an ``external-vrrp`` set whose VRRP program
   (keepalived in the tests) moves the addresses: the node with the
   addresses advertises, the others bridge to it. The failover causes
   are those of the program: its stop, a priority change, the device
   removed. A killed keepalived keeps its vmac up with the address and
   sends no priority 0, so after its kill two nodes hold the
   addresses: that case is out of scope below.
8. Promises 1 to 6, 9 and 10 hold for a set whose IPv4 addresses ride on
   the IPv6 instance, and against keepalived running that scenario.
9. A transition of a vrrp set follows the order of
   :ref:`evpn-irb-standby`: the node leaving master puts the drop filter in
   and the device protodown before its local entry goes, the node becoming
   master puts its local entry in before the filter goes and protodown
   clears. No moment exists in which both nodes route for the MAC. Frames
   between the two steps are dropped.
10. A drop filter or a clsact that someone deletes on a node that does
    not serve is restored by zebra, and the node does not route for the
    MAC afterwards. This holds for vrrp and ``external-vrrp`` sets.

Out of scope:

- A master that loses its VXLAN uplink but keeps its access side. vrrpd
  has no tracking, the backup becomes master too, and hosts behind the
  old master lose what is beyond it. RFC 5798 has no remedy. SR OS has
  ``policy`` and ``monitor-oper-group`` for it, FRR has neither.
- A partition of the bridge domain between the two nodes: two masters
  for as long as it lasts, each serving its own side. Inherent to VRRP.
- Traffic from third nodes during a held withdraw: they keep sending to
  the old master until the withdraw or the hold timer, and the old
  master drops it (split horizon). Bounded by the BGP hold time. RFC 9135
  has no active and standby model, so no spec text covers it.
- A stop of FRR or a restart of zebra on the master without loss, see
  :ref:`evpn-irb-vrrp-stop` for what it costs and how to avoid it.
- Coupling the two instances of a set.
- For ``external-vrrp``: any state of the VRRP program other than the
  addresses on the device. A program that keeps the addresses on two
  nodes makes two holders, as today. A killed keepalived is such a case:
  healing a device left up by a killed external daemon is out of scope.
  A test records it.
- For ``external-vrrp``: the time between the program moving the addresses
  and zebra's reaction to the address event. The node that lost them
  still routes a copy until zebra has added its filter. Promise 9 holds
  for vrrp sets only.
- A foreign tc filter at zebra's preference that keeps zebra's filter out:
  the standby routes on that node, reported in ``advertise-detail``.
- More than two nodes are not excluded, and tested with two.
- A kernel that refuses the drop filter on the node that stops serving, while the
  other node takes over: until a retry of zebra's succeeds, nothing keeps the
  node from routing a frame for the MAC that its bridge passes up. The node that
  stops withdraws the MAC at once. With a vrrp set it is held all the same: the
  set's addresses and the bridge's local entry go, and the bridge gives the frames
  to the new master. With an ``external-vrrp`` set the local entry stays until the
  filter is in, and both nodes route for the MAC. ``advertise-detail`` of the set
  names the refused step. VRRP has no acknowledgement between the two nodes, so
  the new master does not wait for the old one. Promise 9 holds where the
  kernel takes the filter.
- A change made while zebra is not running is followed once zebra runs, not
  before. A zebra that is told to end closes the devices of its vrrp sets
  (:ref:`evpn-irb-vrrp-stop`). When it is killed the kernel keeps what it has, and
  the next zebra closes the devices first, also those of a set that is gone by
  then, or whose bridge domain does not resolve.
- While the bridge domain of a vrrp set does not resolve (for example its VNI
  mapping removed) the node does not serve the set: it gives the role away and
  holds the devices as a backup does. A set removed then leaves nothing of zebra's
  on them. A zebra that starts while the bridge domain does not resolve holds the
  devices for whose MACs the one before had something in the kernel, where they
  are, until it resolves or the set goes. Without the file of the one before
  (:ref:`evpn-irb-vrrp`) it does not know where the devices are and holds none.
- For an ``external-vrrp`` set zebra writes down nothing of what the kernel has. It
  follows a change once it runs and the bridge domain resolves, not before. A node
  that served when its zebra stopped, and whose bridge domain does not resolve
  when zebra starts, keeps its local entry for the MAC beside the node that
  serves by then. A drop filter that an earlier zebra left stays until the bridge
  domain of its SVI resolves, also when the set is gone. A set
  removed on the serving node while zebra is not running leaves the bridge's
  local entry for its MAC in place, until a peer's route wants the MAC and no
  device of the node has it. Change or remove the set first, while zebra runs and
  the bridge domain resolves, then change the bridge domain.
- The bridge's rows for the MAC of a vrrp or ``external-vrrp`` set are
  zebra's. zebra corrects the bridge's own local entry when it is deleted
  on the serving node or added on a node that does not serve. Any other
  row for the MAC put in or replaced by hand is not kept in step: a
  forwarding row on a port that replaces the serving node's local entry.
  Hosts behind that node can lose the gateway. Leave these rows to zebra.
- Addresses of the operator's own on a vrrp set's macvlan. The macvlan
  carries the set's addresses only. An address put there besides them can
  go when zebra takes the set's addresses off: an IPv4 secondary of a set
  address goes with it when ``promote_secondaries`` is off. Put such an
  address on another device.

Limits of this version
""""""""""""""""""""""

- An IPv4 only set with ``ipv4 advertisement-family ipv6`` sends
  advertisements with an address count of 0, which RFC 9568 section 5.2.5
  tells a receiver to ignore. It pairs with another node of this mode and
  with keepalived's ``native_ipv6`` and ``no_virtual_ipaddress`` form, not
  with a peer that follows the RFC.
- A vrrp set takes the first domain of its bridge domain. A bridge domain
  in two domains (a DC gateway) is not tested with a vrrp set, nor is a
  third gateway node.

.. _evpn-irb-standby:

The standby's dataplane
^^^^^^^^^^^^^^^^^^^^^^^

A set with ``redundancy-mode vrrp`` or ``external-vrrp`` has standby nodes:
nodes that hold a device with the set's MAC but do not serve the set. Such a
node must not route for the MAC, and must bridge frames for it to the node
that serves. A VRRP backup can be told to route for it all the same
(:ref:`evpn-irb-standby-forwarding`).

Why a standby would route
"""""""""""""""""""""""""

The bridge is promiscuous: it passes frames for every MAC up to its SVI, also
for a MAC that it bridges elsewhere. A macvlan with the set's MAC takes such a
frame, and the node routes it. Protodown does not stop this: it takes only the
carrier of the macvlan, and IP input does not check the carrier. Neither does
the absence of the bridge's own entry for the MAC. Protodown does keep a vrrp
backup's macvlans from sending and from answering ARP and neighbor
solicitations for the set's addresses.

The local delivery of a set's MAC
"""""""""""""""""""""""""""""""""

zebra therefore owns the local delivery of the MAC of each family of a vrrp
or an ``external-vrrp`` set in its bridge domain, on every node with a device
of that MAC, by the same rule as the set's routes:

- Serving: the bridge's own local FDB entry for the MAC in the SVI's VLAN,
  ``bridge fdb add MAC dev BRIDGE self local vlan VID``, and no drop filter.
- Not serving: no local entry, and a drop filter on the SVI's ``clsact``
  ingress, ``protocol all flower dst_mac MAC action drop`` at preference 16.

The filter drops only the copy the bridge passes up to the SVI. The copy the
bridge forwards toward the serving node is not touched, nor are the VRRP
advertisements, ARP and neighbor solicitations that reach the node. The
filter sits on the SVI and names the MAC: it touches neither the device, nor
its addresses, nor its mode, so it works on a device that another program
creates and owns, as keepalived does with its ``use_vmac`` device. zebra sets
no protodown on the device of an ``external-vrrp`` set.

A node that has no device with the set's MAC has nothing to hold off: zebra
puts no filter there, and the node installs the serving node's routes as for
any remote MAC.

A node that does not serve installs the serving node's routes for the MAC,
a sticky remote MAC toward it and its MAC/IP routes as remote neighbors on the
SVI: its own device with the MAC does not count as a local device for them,
and hosts behind it reach the gateway through the serving node. A node that
serves refuses them quietly, as the routes of a peer that serves the same set.

The operator adds no local FDB entry for the MAC of a vrrp or an
``external-vrrp`` set: zebra owns that entry. One that is there when zebra
starts on a node that does not serve, or that appears there while zebra
runs, is removed, and one deleted on the serving node comes back. On a
bridge that is not VLAN-aware the entry has no VLAN, whatever PVID the
VXLAN port has.

The order of a transition
"""""""""""""""""""""""""

A vrrp set moves between the nodes in an order that leaves no moment in which
both nodes route for the MAC:

- The node becoming master puts the set's addresses on its devices, then
  the bridge's local entry in, which replaces the sticky remote entry, then
  takes the filter out, then clears protodown. Then vrrpd advertises, sends
  its gratuitous ARP and unsolicited neighbor advertisements, and zebra
  announces the routes.
- The node leaving master puts the filter in and the device protodown, then
  takes the local entry and the set's addresses out, then withdraws the
  routes.

EVPN follows the kernel's confirmed steps in both directions. A node
announces the set's MAC and its addresses only while it can route for the
MAC: its local entry confirmed in, its drop filter confirmed out, and its
device up and not protodown, also not for another program's reason. A node
that leaves withdraws them at once. A local entry that somebody deletes is put
back, and the routes stay out meanwhile. They are withdrawn if the kernel
refuses the entry.

A node refuses the peer's routes for the MAC only while it announces the MAC
itself. At any other time they are in zebra's table, and the bridge's row for
the MAC is the local entry while the set wants it, else the one to the peer. So
the peer's row takes the place of the local entry in the same step in which the
set gives the MAC up. Where the kernel refuses the local entry the peer's row
stands and the node announces nothing: a node attracts no traffic it would
drop. While
zebra has not read the kernel's filters yet, a set whose MAC needs a handle
from that read advertises nothing. Its devices are protodown all the same, and
keep the addresses they have until the filter is in.

Each step waits for the kernel's answer to the one before. For the filter an
answer that does not come within 10 s counts as lost: zebra reads the filter
back from the kernel and asks again. For the local entry zebra waits as long as
it takes, no row of a peer goes over it meanwhile, and there is a warning in the
log after 10 s. A step the kernel
refuses is sent again after 0.2 s, doubling up to 10 s, for as long as it is
wanted; the transition does not go past it, and ``advertise-detail`` of the
set names the step, the device and the error. A step that waits for an
earlier one sends nothing meanwhile, also no retry of its own refused
request: it goes once the earlier step is confirmed. A filter, an entry or an
address removed by hand comes back by the same rule. A protodown that sharpd
asks for on a device of a ``vrrp`` set is refused, with a warning in the log.
zebra confirms its own protodown reason by that reason, not by the device's
protodown flag: another program's reason that keeps the device down is no
refusal of zebra's.

Frames for the MAC that arrive between the two steps of a node are dropped
there, none is routed. An ``external-vrrp`` set follows its VRRP program: the
program moves the addresses first and zebra follows from the address event.
Until zebra has put its filter in, the node that lost the addresses still
routes a copy of what reaches it, a few milliseconds in the tests.

zebra's filters
"""""""""""""""

- Preference 16 on the SVI's ``clsact`` ingress, protocol ``all``, kind
  ``flower``, one filter per MAC. The preferences 1 to 15 are left to the
  operator's filters that are to act before zebra's.
- The handle names the MAC: 0x5e0001VV for the VRRP MAC 00:00:5e:00:01:VV and
  0x5e0002VV for 00:00:5e:00:02:VV, VV being the VRID, so ``tc filter show``
  reads 0x5e000102 for 00:00:5e:00:01:02. Any other MAC, that of an
  ``external-vrrp`` set with its own ``mac``, keeps the handle that a filter
  of zebra's with that MAC has on the SVI, also across a restart of zebra,
  else gets the next free handle of the SVI from 0x5f000001 up that no
  filter in the kernel uses. All of zebra's handles lie in 0x5e000000 to
  0x5fffffff. At its start zebra chooses handles, and removes filters,
  only once it has read the kernel's filters.
- zebra shares an existing ``clsact`` of the SVI, the operator's included,
  and creates one only where none is. It never deletes a ``clsact``, also
  not one it created, also not after its last filter on the SVI is gone. The
  operator's filters at other preferences stay as they are.
- zebra removes only a flower filter at preference 16 of the SVI's
  ``clsact`` ingress with a handle in its range: one it no longer wants, and
  at its start, once the configuration is applied, one that no set wants.
  Such a filter goes only after the filter that replaces it for its MAC is
  confirmed in, and a refused delete is retried with the same backoff.
  While zebra is down the kernel keeps its filters and entries, so a standby
  stays closed across a restart of zebra. A filter zebra finds at its start
  that is the one it wants is kept as it is, never deleted and added again.
  A filter at zebra's preference and handle counts as zebra's only if it
  drops every frame to the whole MAC, protocol ``all``, and matches nothing
  else. Any other filter there (one that passes, matches a part of the MAC
  or has another key) is deleted and zebra's added: in between the node
  routes for the MAC, as it did under the filter found.
- A tc client of zebra's ZAPI is refused at preference 16 of ``clsact``
  ingress and at zebra's handles.
- A filter of zebra's that someone deletes on a node that does not serve is
  added again. A deleted ``clsact`` is created again with zebra's filters:
  the operator's filters that went with it are the operator's to add again.
  A filter in zebra's range at its preference that appears on a node that
  serves is removed.
- A filter of another at preference 16 that makes the kernel refuse zebra's,
  for example one with another protocol, is left alone. zebra logs the
  refusal, ``advertise-detail`` of the set names it ("the kernel refused the
  drop filter for MAC on SVI (error): a filter of another holds preference
  16, this node routes for the MAC"), and that node routes for the MAC. That is
  ``external-vrrp``: with ``vrrp`` a backup is held all the same, and its bridge
  gives the frames to the master, as zebra takes the bridge's own entry off.
- What ``advertise-detail`` says of the frames behind a refused filter is what
  zebra knows of the kernel: the node routes for the MAC, drops the frames, or
  "may drop the frames" while that is not known.
- A step waits for the kernel's answer to the one before it for as long as that
  takes. After 10 seconds ``advertise-detail`` says where the request is: it
  "is queued behind other work of zebra", so the kernel has not got it yet, or
  "the kernel has not answered". The second is a warning in the log too, once
  for each request. A late answer counts, nothing is asked twice.
- An operator's filter at a lower preference that ends classification for
  the MAC, ``action pass`` for example, acts before zebra's drop, and the
  standby then routes what it passes.

The filters need the kernel's ``sch_ingress`` (for ``clsact``),
``cls_flower`` and ``act_gact`` modules.

.. _evpn-irb-standby-forwarding:

A VRRP backup that routes
^^^^^^^^^^^^^^^^^^^^^^^^^

With ``vrrp standby-forwarding true`` on a ``redundancy-mode vrrp`` set the
node routes, while it is backup, what the hosts on its own access ports send to
the set's virtual MACs, in place of bridging it to the master::

  anycast gw {
      redundancy-mode vrrp;
      vrrp {
          group-id 1;
          standby-forwarding true;
      }
  }

The default is ``false``, and each node goes by its own setting.

Such a backup has the bridge's own local entry of the MAC and no drop filter, as
the master has. All else is as on any backup: its devices are protodown and have
none of the set's addresses, it answers no ARP request and no neighbor
solicitation for them, and it advertises nothing. The other nodes send to the
master, before and after. When the node becomes master, or backup again, the
entry stays and no filter comes, so the hosts behind it are routed all the time.

- A packet to the gateway's own address is routed like any other. With an L3 VNI
  the master's host route takes it there and it is answered. Without one it is
  lost. A host that asks the virtual MAC directly has no answer from a backup,
  it asks everybody a few seconds later and the master answers.
- The backup does not look at its uplinks. One without a way to the destination
  drops what the master would have routed.
- A frame to the MAC that another node floods, for want of an entry, is routed by
  the master and by each such backup. This is the moment between the withdrawal
  of one master and the routes of the next. So the set's MACs have to be in
  EVPN: ``advertise routes none`` of the set and ``evpn mac-ip advertise
  disable`` of the bridge domain are refused together with the setting.
- RFC 9568 section 6.4.2 has a backup discard what is sent to the virtual router
  MAC, and has it accept nothing for the virtual addresses. The setting gives up
  the first of the two and keeps the second.

The node is closed as any backup, and its frames go to the master, while it is
neither master nor backup (no vrrpd, for example), while the device is down or in
another VRF, while another bridge domain has the MAC on the same SVI or in the
same VLAN of the bridge, while the reverse path filter would drop its IPv4
packets (:ref:`evpn-irb-rp-filter`), and while another drop filter of zebra's may
be in front of the SVI, as for a moment after the bridge began to filter by VLAN.
If the kernel refuses the local entry the filter comes in. If it refuses to take
the filter out, or to put it in where the node cannot route any more, the entry
goes out. Each is tried again as long as it is wanted.

``ipv4-standby-state`` and ``ipv6-standby-state`` of the set's ``vrrp`` tell what a
backup does with the frames: ``closed`` without the setting, ``opening`` while a
step waits, ``forwarding``, or ``blocked`` with the reason in ``state-detail``.
``advertise-state`` reads ``standby`` in all of them.

.. _evpn-irb-keepalived:

External VRRP and keepalived
^^^^^^^^^^^^^^^^^^^^^^^^^^^^

With ``redundancy-mode external-vrrp`` a VRRP program outside FRR decides
which node serves the set, and zebra takes that decision from one fact only:
a node serves a family of the set while its device with the family's MAC
holds one of the family's addresses. zebra reads no other state of the
program. A standby, a node with such a device but without the addresses,
advertises nothing for the set and bridges frames for the set's MAC to the
holder. Its hosts reach the gateway through the holder. zebra owns the local
delivery of the MAC on every node (:ref:`evpn-irb-standby`): the operator
adds no local FDB entry for it. The mode 2 layout above adds that entry for
an all-active set only.

The tests run keepalived 2.4.3. What follows is its behaviour there.

``use_vmac`` makes the device
"""""""""""""""""""""""""""""

zebra needs a device with the set's MAC. keepalived makes one only with
``use_vmac``: a macvlan on the instance's interface, in mode ``private``,
with the VRRP MAC of the instance's family, in the SVI's VRF. A backup's vmac
exists and is up, without the virtual addresses. A stopped keepalived
removes its vmacs. zebra sets no protodown on a vmac and changes nothing on
it, and it does not check the mode of an ``external-vrrp`` set's device.

Without ``use_vmac`` no device of any node has the set's MAC: the set never
serves (``no-device`` on every node, nothing advertised, no filter). VRRP
still elects and moves the addresses between the SVIs, and hosts resolve
them to the master's own SVI MAC.

The set's MACs are those of the VRID when ``auto-mac-id`` is the VRID. A
dual-stack set for VRID 2, on the SVI ``vlan100``:

.. code-block:: json

   {"frr-vrf:vrf":[{"name":"default","type":"underlay"},
                   {"name":"T10","type":"tenant","linux-vrf":"t10"}],
    "frr-services:services":{
     "domain":[{"name":"dc","underlay-vrf":"default",
                "transport":{"vxlan":{}}}],
     "vpls":[{"name":"web","vrf":"T10",
       "domain":[{"name":"dc","evpn":{"vni":100}}],
       "irb":{"dataplane":{"linux":{"unique-on-interface":"svi"}},
              "unique":{"ipv4":{"address":["10.0.100.11/24"]},
                        "ipv6":{"address":["2001:db8:100::11/64"]}},
              "anycast":[{"name":"gw","redundancy-mode":"external-vrrp",
                          "auto-mac-id":2,
                          "ipv4":["10.0.100.1"],
                          "ipv6":{"link-local":"fe80::1",
                                  "address":["2001:db8:100::1"]}}]}}]}}

and keepalived on the same node, the other node with its own priority:

.. code-block:: none

   vrrp_sync_group gw {
       group {
           ka4
           ka6
       }
   }
   vrrp_instance ka4 {
       state BACKUP
       interface vlan100
       virtual_router_id 2
       priority 200
       version 3
       advert_int 1
       use_vmac ka4
       virtual_ipaddress {
           10.0.100.1/32
       }
   }
   vrrp_instance ka6 {
       state BACKUP
       interface vlan100
       virtual_router_id 2
       priority 200
       version 3
       advert_int 1
       use_vmac ka6
       virtual_ipaddress {
           fe80::1/64
           2001:db8:100::1/128
       }
   }

keepalived on a standby still receives the holder's advertisements on its
vmac: zebra's drop filter on the SVI stops only the routed copy.

The two families move together
""""""""""""""""""""""""""""""

Run the instances of the two families of a set in one ``vrrp_sync_group``,
as above, so that one node holds both. This is a must when the two families
share one MAC (an explicit ``mac`` on the set): zebra delivers that MAC
locally while either family serves on the node, so a node that holds the
addresses of one family only routes for the MAC of both.

The IPv4 address over the IPv6 instance
"""""""""""""""""""""""""""""""""""""""

keepalived runs VRRP for IPv4 addresses over IPv6 with ``native_ipv6``,
``no_virtual_ipaddress`` and the IPv4 address in
``virtual_ipaddress_excluded``. It then sends IPv6 VRRP version 3 from the
SVI's link-local with an address count of 0, and no IPv4 VRRP. An excluded
address goes on the instance's interface with that interface's MAC, also
with ``use_vmac`` on the instance. Only with ``use_vmac`` written on the
address itself does it go on a vmac of its own, named ``vrrp.<VRID>``, with
``00:00:5e:00:01:<VRID>``. That is the form in which a set can hold it:

.. code-block:: none

   vrrp_instance ka6 {
       state BACKUP
       interface vlan100
       virtual_router_id 2
       priority 200
       version 3
       advert_int 1
       native_ipv6
       use_vmac ka6
       no_virtual_ipaddress
       virtual_ipaddress_excluded {
           192.0.2.1/24 use_vmac
       }
   }

with the set

.. code-block:: json

   "anycast":[{"name":"gw","redundancy-mode":"external-vrrp",
               "auto-mac-id":2,"ipv4":["192.0.2.1"]}]

Written without ``use_vmac`` on the address, the address sits on the
master's SVI with that node's own MAC, which differs per node. VRRP still
elects one master and the address moves, but no node has a device with the
set's MAC, and the set never serves on a keepalived node.

The same form pairs keepalived on one gateway with vrrpd on the other: the
vrrp set with ``vrrp ipv4 advertisement-family ipv6`` and no IPv6 address
(:ref:`evpn-irb-vrrp`), keepalived as above. Both nodes hold the address
with ``00:00:5e:00:01:<VRID>``, one master is elected across the two, and
each hears the other's advertisements as backup. Against keepalived without
``use_vmac`` on the address, one master is elected, but only the vrrpd
node's set ever serves: hosts resolve the address to
``00:00:5e:00:01:<VRID>`` while the vrrpd node is master and to the
keepalived node's SVI MAC while that one is. A vrrp set with
``advertisement-family ipv4`` against this keepalived form never hears it:
both are master.

vrrpd and keepalived in one virtual router
""""""""""""""""""""""""""""""""""""""""""

A vrrp set on one gateway and an ``external-vrrp`` set for keepalived on the
other form one virtual router when they have the same VRID and the same
MACs, and keepalived has ``use_vmac``. Each node sees the other's routes
through the standby rule. Tested for IPv4 at version 3 with a failover each
way, for IPv4 at version 2, for IPv6, and for the IPv4 address over the IPv6
instance with a failover each way.

A killed keepalived
"""""""""""""""""""

A keepalived that is killed (SIGKILL) sends no priority 0, and leaves its
vmac up with the addresses. The other node becomes master after its master
down interval and takes the addresses too, so both nodes serve the set: two
holders, until keepalived is started again and takes its vmac back. zebra
does not heal this: by its one rule a device with the addresses serves.
Stop keepalived instead (SIGTERM): it removes its vmacs, and the other node
takes over.

.. _evpn-irb-rp-filter:

``rp_filter`` on a standby
""""""""""""""""""""""""""

On a keepalived standby the vmac has no address. ``rp_filter`` 1 or 2 on such
a device stops IPv4 forwarding through it by accident. zebra does not check
``rp_filter`` there, and its drop filter does not depend on it.

A vrrp backup with ``standby-forwarding`` has no address on its device either,
so the kernel would drop the IPv4 packets it is to route. The higher one of
``net.ipv4.conf.all.rp_filter`` and that of the device counts, and with any value
but 0 the backup stays closed for the MAC of the IPv4 addresses: the frames go to
the master. zebra writes neither of the two. It reads them again when the kernel
tells that one has changed, and after 10 s if one could not be read.

Received routes
^^^^^^^^^^^^^^^

bgpd keeps every received route, also those for a MAC of this node, and
zebra decides what one means. zebra installs none of these:

- A peer's route for an anycast set's MAC. The peer serves the same set,
  and the MAC and the addresses stay local. The peer shows up in the set's
  ``peer`` list.
- A peer's route for the unique MAC, a duplicate MAC. The peer shows up in
  the unique set's ``conflict`` list.
- A peer's route for an IRB address with another MAC. The address never
  moves. bgpd keeps the local route as best, and still reports the claim
  to zebra, which shows it in the set's ``peer`` or ``conflict`` list.
- A peer's route for the MAC of a local device (the bridge, a port, any
  interface) while the kernel has the device, up or down. Installing it
  would move the bridge's local FDB entry to the VXLAN port. Not the MAC
  of a set this node does not serve, see "Local delivery of a set's MAC".

The same holds for sync routes of a local Ethernet segment. An address
counts as this node's while a device of its set has it, whatever the set
advertises (``advertise routes mac`` or ``none``, ``mac-ip advertise
disable``), and the peers' routes for it are reported all the same.

zebra keeps the route BGP selected for each address and each MAC, as BGP
sent it, refused or not, until BGP withdraws it or sends another one for
the same address or MAC. A refused route installs once nothing on this
node owns its MAC or address any more, an installed one goes when a
device or a set takes its MAC or address later. A refused route still
replaces the route BGP selected it over: the previous binding of the
address goes and does not come back.

Locally, a host never takes over an IRB address, nor a MAC or address a
peer advertises as static (RFC 7432 section 15.2): a peer's static route
for an address evicts the local neighbor, and a host learned for it later
is not learned. A peer's route for an address of the anycast MAC that the
set lacks installs nothing either, but its route may still reach the VRF:
traffic to that address is then routed to the peer.

A set that takes a MAC or an address from its owner, a host, an Ethernet
segment peer or a VTEP, takes it whole: the entries with the MAC go,
their routes are withdrawn, and the peers' routes zebra kept for them
install again once the set lets go. A host does not keep the MAC of an
IRB device, the kernel's neighbors with it are not learned.

``peer`` of an anycast set
   Every VTEP that advertises the set's MAC, from all its routes for the
   MAC, or one of its addresses with another MAC, best or not: ``static``
   (every route with the set's MAC carries the static flag),
   ``extra-address`` (addresses the set lacks), ``missing-address``
   (addresses of the set the peer does not advertise with the set's MAC)
   and ``other-mac`` (MACs it advertises the set's addresses with, e.g. a
   peer with its own MAC per node, RFC 9135 option 2). A difference is
   logged (``EC_ZEBRA_SVC_IRB_PEER_MISMATCH``) once it lasts a minute. bgpd
   reports at most 256 paths per MAC: beyond that ``missing-address`` stays
   empty, since zebra cannot tell what a peer lacks.

``conflict`` of the unique set
   Every VTEP that advertises the unique MAC (a duplicate MAC) or a unique
   address with another MAC (a duplicate address), with the addresses and
   the other MACs.

``domain <name> evpn receive-state`` of a bridge domain
   Counters per reason (``unique-mac``, ``irb-address``, ``device-mac``,
   ``local-irb-address``, ``local-remote-static``, ``local-irb-mac``,
   ``local-remote-immutable``) and
   the ``last`` refusal with its MAC, address, VTEP and time. Each refusal
   is also logged (``EC_ZEBRA_EVPN_RECEIVE_CONFLICT``), at most once a
   minute per reason and bridge domain.

   ``device-mac`` counts the routes for the MAC of a device that is part of the
   bridge domain: the bridge, one of its ports, the SVI or a macvlan on that, up
   or down. The warning names the device. A device elsewhere on the node refuses
   nothing: a gateway MAC that is on the SVI of one bridge domain is installed in
   another one that this node has on layer 2 only. A port counts in every VLAN of
   its bridge, also in one it is not a member of. ``show evpn vni`` lists the
   MACs.

``freeze`` of ``duplicate-address-detection``
   A MAC or address that duplicate address detection froze is held out: a
   peer's stays out of the kernel and the node's own out of BGP, its
   routes withdrawn, until the freeze time passes, ``clear evpn dup-addr``
   or the freeze is taken away. A MAC frozen as a peer's takes the node's
   addresses on it out of BGP too, an address is advertised only with its
   MAC local on the node. Recovering or clearing a MAC recovers the
   addresses on it. A change of the freeze, on, off or its time, applies
   to the duplicates there are. Without the freeze a duplicate is reported
   and nothing is held. A peer's route with the same sequence number as a
   host here whose MAC the bridge does not know waits about three seconds
   for the host's answer, and counts as no move when none comes.

``evpn default-gateway-community receive`` of the node, a domain or a bridge domain
   ``ignore`` (unset) gives the Default Gateway community no meaning on
   receive: only the static flag protects a gateway. ``as-static`` counts a
   route with the community as static: zebra installs its MAC static, a
   local host cannot take it over, and a peer's route for an anycast set
   with it counts as static in the ``peer`` list. A bridge domain's value
   overrides its domain's, a domain's the node's (``/services/evpn``).
   ``oper-receive`` and ``receive-origin`` of the bridge domain in its
   domain show the value in use and the level it comes from.

The ARP/ND extended community
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

The ARP/ND extended community (RFC 9047) carries the router (R),
override (O) and immutable (I) flags of the IP binding of a MAC/IP route.
A node that answers ARP requests and neighbor solicitations from its EVPN
table (``neigh_suppress``, SR OS proxy-ARP/ND) answers with the R of the
route, and a host whose default router answers with R 0 drops it from its
default router list (RFC 4861 section 7.2.5).

What this node sends, with ``arp-nd-community send always`` (the
default):

- Every IRB route: one community with I set (a configured binding). On
  IPv6 R from ``advertise-router-flag`` and O 1, except an anycast set's
  O (below). On IPv4 R and O 0 (RFC 9047 section 3.1).
- Every learned host's IPv6 route: one community with the R of the
  host's neighbor advertisements (the kernel's router flag) and O 1.
- No community on a learned host's IPv4 route (RFC 9047 section 3.1 says
  MAY) and none on a MAC-only route.
- A proxy route of a multihomed segment
  (draft-rbickhart-evpn-ip-mac-proxy-adv) carries the community in any
  case, with only the proxy flag where the value below sends none: it is
  the only carrier of that flag.

What it does with a received IPv6 route: the first ARP/ND community on
the wire counts, and only that one is kept and passed on (RFC 9047
section 3.2). Its R is the R of the remote neighbor, also of the sync
entry of a local Ethernet segment. A route without one is a router if it
carries the Default Gateway community (RFC 7432 section 7.8), else it
takes ``default-router-flag``. A received O is not used: the Linux
bridge answers with O 1 always. IPv4 routes never make a router.

A received I, on an IPv4 or IPv6 route, makes the binding immutable
(RFC 9047 section 3.2) with ``receive-immutable-flag honor``, the
default:

- The address goes to the MAC of the route, whatever the MAC Mobility
  sequence and the static flag of routes with another MAC, and of a host
  of this node. Those lose the address and keep their MAC. Among the
  routes with that MAC, also those without I, the sequence decides where
  it is. ``show bgp l2vpn evpn route`` gives the reason as ``EVPN immutable
  binding``. The own addresses of an IRB are bound as well, so a peer's
  route does not take them.
- A host of this node does not take the address with another MAC. The
  kernel already keeps the NOARP entry zebra installs for a peer's
  binding against a host's ARP and neighbor advertisements, a learn that
  still reaches zebra is refused (``local-remote-immutable`` in
  ``receive-state``) and the kernel gets the binding back. The host's
  MAC is learned and advertised as usual.
- The binding is no address move for duplicate address detection (RFC
  9161 section 3.7). An address that is a duplicate already stays one
  until it recovers or is cleared: an EVPN-learned entry does not update
  an entry in duplicate state (section 3.7 c.1).
- Two peer routes with I for one address and different MACs are a conflict
  (RFC 9047 section 3.2 asks for the latest and an alert). The latest is
  another one on each node and after a restart, so the usual order decides:
  the static flag, the higher sequence, the lower next hop, and at the end
  the lower MAC. A peer that changes its binding withdraws the old route
  first, which is no conflict.

  bgpd writes one line when a conflict begins, with the warning
  ``EC_BGP_EVPN_IMMUTABLE_CONFLICT``, and one when it is over::

     VNI 100: 10.0.0.5 has two immutable bindings, MAC 02:00:00:00:00:03 from VTEP 192.0.2.3 is used, MAC 02:00:00:00:00:01 from VTEP 192.0.2.2 is not
     VNI 100: 10.0.0.5 has one immutable binding at most, MAC 02:00:00:00:00:03 is used

  A bridge domain writes at most ten such lines a minute, the next one ends
  with the number of those left out, ``(5 more not logged)``. A third MAC or
  another winner writes no line. Where no route is left for the address, the
  second line ends with ``no MAC is used``. ``show bgp l2vpn evpn vni 100``
  lists the addresses with a conflict now (``immutableConflicts`` in JSON)::

       Addresses with two immutable bindings:
         10.0.0.5
           MAC 02:00:00:00:00:03 VTEP 192.0.2.3 sequence 1, used
           MAC 02:00:00:00:00:01 VTEP 192.0.2.2 sequence 0

  The address of an anycast gateway can be in it: the other nodes with the
  gateway announce it with I, and so does the peer that claims it. The MAC
  of this node's own gateway is listed with them.

A host of this node that lost its address to such a route has it again when
the peer's route is gone and the host speaks. That holds after a change to
``ignore`` as well: the kernel keeps the peer's neighbor until then.

``ignore`` reads I as 0. A route without an address ignores I. The host
routes in the tenant's VRF do not follow I: BGP selects them by the unicast
steps.

Four settings in ``evpn arp-nd-community``, at the node
(``/services/evpn``), a domain and a bridge domain in a domain. A bridge
domain's value overrides its domain's, a domain's the node's, and a VNI
that no single bridge domain uses takes the node's:

``send``
   ``always`` (unset): as above. ``gateway-only``: only the IRB routes,
   both families. ``none``: no route, except the proxy flag of a proxy
   route.

``default-router-flag``
   The R of a received IPv6 route without the community. ``host``
   (unset) or ``router``. A change applies at once to the neighbors it
   decides for. There is no default for O: RFC 9047 section 3.2 asks for
   O 1, which is what the Linux bridge answers anyway.

``receive-immutable-flag``
   ``honor`` (unset) or ``ignore``: what a received I means, see above.
   A change applies at once: ``honor`` gives the peers' bindings with I
   back the addresses a host took while BGP still had the peer's route
   selected.

``anycast-override-flag``
   O of the IPv6 routes of the IRB's anycast sets. ``auto`` (unset) is O
   1 for every anycast set: a set has the same MAC on every node (RFC
   9135 section 4.1 option 1), so no host can be told a second MAC for
   the address. ``disable`` sends O 0, ``enable`` O 1, so a more specific
   level can undo a ``disable`` above it. ``advertise override-flag`` of
   an anycast set wins over the bridge domain's value. The unique set and
   learned hosts always send O 1.

The bridge domain in its domain shows the values in use: ``oper-send``,
``oper-default-router-flag``, ``oper-receive-immutable-flag`` and
``oper-anycast-override-flag``, each
with its ``-origin`` (``bridge-domain``, ``domain``, ``global`` or
``default``), and the list ``anycast`` with the O each set sends
(``oper-override-flag``) and where it comes from (``anycast-set`` or a
level). ``show evpn arp-cache ... json`` shows ``routerFlag`` (the R
given to the neighbor) and, for a neighbor from a peer's route,
``arpNdCommunity`` (whether that route carried one).

Caveats:

- ``send none`` while the IRB announces a default router
  (``router-advertisement`` with ``router-lifetime`` unset or above 0) is
  accepted with a warning: ``warning no-arp-nd-community`` in the IRB's
  ``router-advertisement`` state, and one log line
  (``EC_ZEBRA_SVC_ARP_ND_NONE_ROUTER``) when the case begins. A node that
  answers neighbor solicitations for the router from its EVPN table then
  answers with its own ``default-router-flag``. Without ND suppression on
  the other nodes nothing breaks: the router answers itself.
- With ``none`` or ``gateway-only`` a host that is a router (it forwards
  and sends neighbor advertisements with R) is answered for with the
  receiver's default R. zebra cannot know at commit time which hosts
  route, so this is not refused and raises no warning.
- With ``none`` on a multihomed segment, the peer's sync entries of the
  segment's hosts take the peer's ``default-router-flag``, and so does
  the R of the peer's proxy routes.
- zebra keeps one binding per address, the one of the peer route it
  received last. A peer's route with I 0 for an address and another MAC
  therefore still replaces a binding with I 1, though RFC 9047 section
  3.2 asks to keep the binding and to install only the MAC of the I 0
  route.
- BGP selects between a host's binding of this node and a peer's binding
  of one address by MAC Mobility sequence and does not read I. A host
  that has the address with another MAC and a higher sequence keeps it
  against a peer's route with I, though RFC 9161 section 3.7 does not
  let a dynamic entry override a static one, a received binding with I
  among them. This happens when a host learns the address while the
  peer's route is away, for example during a session reset.
- A sync route from the peer of a local Ethernet segment does not make
  its entry immutable: the entry is the segment's own host.

Malformed EVPN routes
^^^^^^^^^^^^^^^^^^^^^

What bgpd does when a neighbor sends a malformed EVPN route. The setting needs
no BGP instance and belongs to none. The default is ``withdraw-single-nlri``.
The setting is one value for the bgpd process and all neighbors. EVPN
neighbors in more than one BGP instance are not supported. A change applies to
the next UPDATE and does nothing to the routes held. ``show bgp router`` shows
it as ``EVPN malformed route handling``, ``show bgp router json`` as
``evpnMalformedRouteHandling``, also when bgpd has no BGP instance with EVPN.

.. list-table::
   :header-rows: 1
   :widths: 25 75

   * - Value
     - What a malformed route does
   * - ``withdraw-single-nlri``
     - The route is not used. If its key can be read, the route with
       that key from this neighbor is withdrawn, otherwise the NLRI is
       skipped. The other routes of the UPDATE are processed and the
       session stays.
   * - ``withdraw-update``
     - Treat-as-withdraw of RFC 7606 section 2: every route of the
       UPDATE is withdrawn, in each of its fields (MP_REACH_NLRI,
       MP_UNREACH_NLRI, the IPv4 NLRI and Withdrawn Routes), so also
       the routes of another address family in the same UPDATE. An
       announcement is withdrawn by its key in every address family
       bgpd parses, also in an IPv4 NLRI field that came without its
       mandatory attributes. No route of the UPDATE is taken first.
       The session stays. The UPDATE counts once as treated as
       withdrawn (``prefixStats`` ``withdrawn`` in ``show bgp
       neighbors json``, BMP statistic 11), also when a malformed
       attribute or a treat-as-withdraw path attribute of the neighbor
       selected the same.
   * - ``disable-safi``
     - AFI/SAFI disable of RFC 4760 section 7: all EVPN routes received
       from the neighbor are deleted, and the EVPN routes it announces
       or withdraws later are ignored until the session ends. The
       session stays, other address families on it keep working, and
       bgpd keeps sending its own EVPN routes to the neighbor.
   * - ``reset-session``
     - bgpd sends a NOTIFICATION (UPDATE Message Error) and resets the
       session, as FRR did before the setting existed. One exception:
       for the three combinations of RFC 9136 section 3.2 in an IP
       Prefix route (see the list below) FRR withdrew only that route
       and kept the session. ``reset-session`` resets for them too.

A route is malformed when its route type and length octets are intact, so
that bgpd finds the next route, and its content is wrong:

- Ethernet Auto-discovery route (type 1): a length other than 25 octets.
- MAC/IP Advertisement route (type 2): a length that is none of 33, 36,
  37, 40, 49 and 52 octets, a MAC Address Length other than 48 (0
  included), an IP Address Length that is none of 0, 32 and 128 or that
  does not fit the length of the route.
- Inclusive Multicast Ethernet Tag route (type 3): a length other than 17
  or 29 octets, an IP Address Length that is neither 32 nor 128 or that
  does not fit the length of the route.
- Ethernet Segment route (type 4): a length other than 23 or 35 octets, an
  IP Address Length that is neither 32 nor 128 or that does not fit the
  length of the route.
- IP Prefix route (type 5): a length other than 34 or 58 octets, an IP
  Prefix Length above 128, or above 32 in a route of 34 octets. In an
  announcement also the combinations RFC 9136 section 3.2 forbids: ESI and
  gateway IP address both non-zero, ESI, gateway IP address, router MAC
  and label all zero, a multicast or broadcast router MAC. The key of such
  a route can be read.

The key of a route says which route an NLRI is about. When the NLRI of a
malformed route holds its whole key, ``withdraw-single-nlri`` and
``withdraw-update`` withdraw the route held with that key from this
neighbor. An NLRI that ends inside the key names no route and is skipped.
What stands behind the key is no part of it. Octets count from the start
of the route, behind the route type and length octets:

.. list-table::
   :header-rows: 1
   :widths: 8 46 46

   * - Type
     - Key
     - The key can be read
   * - 1
     - RD (8), ESI (10), Ethernet Tag ID (4)
     - In an NLRI of 22 octets or more. The label behind the key can be
       missing, cut or followed by more octets.
   * - 2
     - RD (8), Ethernet Tag ID (4), MAC Address Length (1), MAC Address
       (6), IP Address Length (1), IP Address (0, 4 or 16). The ESI (10)
       stands between RD and Ethernet Tag ID and is no part of the key.
     - In an NLRI of 30 octets and the IP address or more (30, 34 or
       46), with a MAC Address Length of 48 and an IP Address Length of
       0, 32 or 128. The labels behind the key can be missing, cut or
       followed by more octets. The IP Address Length decides: a route
       of 37 octets with IP Address Length 0 has the key of a MAC-only
       route.
   * - 3
     - RD (8), Ethernet Tag ID (4), IP Address Length (1), Originating
       Router's IP Address (4 or 16). The whole route.
     - In an NLRI of 17 or 29 octets or more, with an IP Address Length
       of 32 or 128.
   * - 4
     - RD (8), ESI (10), IP Address Length (1), Originating Router's IP
       Address (4 or 16). The whole route.
     - In an NLRI of 23 or 35 octets or more, with an IP Address Length
       of 32 or 128.
   * - 5
     - RD (8), Ethernet Tag ID (4), IP Prefix Length (1), IP Prefix (4
       or 16). The ESI (10) stands between RD and Ethernet Tag ID.
     - Only in a route of 34 or 58 octets whose IP Prefix Length fits
       the address family. No field says whether the prefix has 4 or 16
       octets, only the length of the route does. So a route of any
       other length has no key, however many octets it has.

Two kinds of route are well formed but wrong in their meaning, and the
setting does not apply to them: a MAC/IP Advertisement route (type 2) whose
MAC address is all zero, a multicast or the broadcast address, and an
Inclusive Multicast Ethernet Tag route (type 3) whose Originating Router's IP
Address is zero. bgpd logs such a route with its neighbor and ignores it
(:rfc:`4271` section 6.3), so a route reflector does not reflect it either.
The other routes of the UPDATE are taken, the session stays and
``malformedRoutesReceived`` does not count it. The type 2 route of the
all-zero MAC address is the Unknown MAC Route of :rfc:`7543` and :rfc:`9014`,
which FRR does not implement. bgpd also originates no type 2 route for such a
MAC address, for example for a static bridge entry of a multicast MAC address
on an access port.

bgpd decides what an UPDATE does before it takes any of its routes: it
checks the EVPN routes of the whole UPDATE first. ``disable-safi`` and
``reset-session`` act before a route of the UPDATE is taken, so a
well-formed route in front of the malformed one does not count against
the neighbor's prefix limit.

In a withdrawal (MP_UNREACH_NLRI) only the NLRI counts. A route is
classified by the field it stands in, not by what the attributes did to
the UPDATE: a route in an MP_REACH_NLRI with ESI and gateway IP address
both non-zero is malformed, counted and acted on also when a malformed
attribute or a treat-as-withdraw path attribute of the neighbor already
made the UPDATE a withdrawal. The two combinations with the router MAC need
the attributes and are not seen in such an UPDATE.

The place of that attribute does not matter. bgpd reads the attribute
list to its end and finds the MP_REACH_NLRI and the MP_UNREACH_NLRI in
front of and behind the attribute that made the UPDATE a withdrawal
(:rfc:`7606` section 5.1), also the NLRI of an MP_REACH_NLRI whose next
hop it does not take. The routes of both fields are checked as above and
withdrawn by their keys. An MP_UNREACH_NLRI without a route is the
End-of-RIB marker only as the sole attribute of the UPDATE (:rfc:`4724`
section 2). Next to another attribute, also one that bgpd discards or
that makes the UPDATE a withdrawal, it ends no graceful restart wait and
deletes no stale route. The attributes behind are still read: one that
calls for a session reset resets the session. There are two limits. An
attribute whose header or length runs past the end of the attribute list
(:rfc:`7606` section 4) makes the UPDATE a withdrawal and ends the
reading, since nothing says where the next attribute starts. The fields
in front of it are used, a field behind it is not found, and its routes
are neither checked nor withdrawn. And when an UPDATE has no reachable
NLRI and carries an attribute other than MP_UNREACH_NLRI, bgpd does not
escalate a treat-as-withdraw attribute error to the session reset that
:rfc:`7606` section 5.2 requires.

Every value applies to every item of the list in the same way. Each
malformed route is counted (``malformedRoutesReceived`` of the L2VPN EVPN family in
``show bgp neighbors json``) and logged with the neighbor and what was
wrong (``EC_BGP_EVPN_ROUTE_INVALID``), at most one line a minute per
neighbor.

A neighbor whose EVPN routes are ignored shows ``receiveDisabled`` with
the ``reason`` and the time (``disabledEpoch``, ``disabledTimerMsecs``) in
the L2VPN EVPN family of ``show bgp neighbors json``, and bgpd logs the
change. The state ends when the session is cleared (``clear bgp
<neighbor>``) or goes down for any other reason. A soft clear does not end
it. An End-of-RIB marker of the neighbor is still handled. The routes are
deleted at once, also while an enhanced route refresh (RFC 7313) of the
neighbor would keep them as stale. While the state
lasts bgpd sends the neighbor no ROUTE-REFRESH for the family: a soft
clear inbound and a change of the inbound policy ask for nothing, a soft
clear of both directions still sends bgpd's own routes.

The setting does not cover:

- An NLRI whose length runs past the end of the attribute. bgpd cannot
  find the next route and resets the session under every value (RFC 7606
  section 5.3), also when a malformed route stands in front of it. No
  malformed route is counted for such an UPDATE.
- Malformed path attributes. RFC 7606 section 7 fixes their handling per
  attribute.

A route of an unknown route type is not malformed, it is discarded (RFC
7606 section 5.4). Other address families keep their own handling.

Why the default keeps the session: a reset takes every route of the
neighbor away, not only the one that was wrong (RFC 7606 section 1). A
route reflector that forwards a route its clients reject would lose all of
its clients at once, although the reflector is not the router at fault,
and each client would lose its whole EVPN table. RFC 7606 section 6 names
the price: routing can become inconsistent, and a route that is discarded
instead of withdrawn can leave an older route with the same key in place.
That happens here when the key of the malformed route cannot be read.

Deviation: RFC 9135 section 9.1.1 says that a MAC/IP Advertisement route
with MAC Address Length 0 "MUST use the treat-as-withdraw approach
[RFC7606]", which withdraws every route of the UPDATE. With the default
bgpd skips that route and takes the others. ``withdraw-update`` gives the
literal behaviour.

State and warnings
^^^^^^^^^^^^^^^^^^

``advertise-state`` of each set reports what it advertises, and
``advertise-detail`` names the device or address that disagrees with the
configuration:

- ``advertised``: all addresses are advertised.
- ``disabled``: nothing to advertise (``advertise routes none``,
  ``mac-ip advertise disable``, or a set without addresses and MAC).
- ``not-bound``: the bridge domain is not bound to an SVI.
- ``domain-down``: the domain's transport is shut down.
- ``device-down``: the device carrying the set is down or protodown.
- ``standby``: another node serves the set. With ``external-vrrp`` this
  node's device lacks the addresses, with ``vrrp`` this node is not the
  VRRP master of a family (``vrrp ipv4-state``, ``vrrp ipv6-state``).
- ``no-device``: no device carries the set's MAC.
- ``admin-down``: a device of a vrrp set is administratively down, no
  VRRP instance runs on it.
- ``no-mac``: ``unique mac auto``, but the SVI carries an anycast set.
- ``address-missing``: a configured address is not on the device.

``no-device``, ``admin-down``, ``no-mac`` and ``address-missing`` are also logged
(``EC_ZEBRA_SVC_IRB_MISMATCH``) once they last a minute, and again when
they end.

Interoperability
^^^^^^^^^^^^^^^^

Behavior and settings chosen for interoperability, with the reason. The
SR OS findings come from SR SIM 25.10.R3 and 26.3.R1.

Static flag, no Default Gateway community
   SR OS sends its interface and VRRP routes with MAC Mobility static
   (sequence 0) and without the Default Gateway community, also without
   VRRP. A receiver installs a static MAC as protected and never moves it
   to a host. The Default Gateway community would ask receivers for RFC
   7432 section 10.1 aliasing, which SR OS ignores and which the anycast
   layouts do not need.

Keeping the local static route
   Every node sends the same static anycast route. bgpd keeps its own
   route installed against a peer's identical static route instead of
   evicting it, as SR OS keeps its local interface MAC when a peer
   advertises the same static MAC.

``ipv6 link-local auto``
   SR OS always advertises its interface link-local, the EUI-64 one when
   none is configured, so the default gives peers that suppress ND the
   same route set.

``advertise-router-flag``
   Proxy ND on a peer (FRR ``neigh_suppress``, SR OS proxy-ND) sets the
   router flag in its answer only if the route carries it, and hosts drop
   a router whose answer lacks it (RFC 4861 section 7.2.5). It is off by
   default because SR OS sends no router flag on its interface routes.

``evpn default-gateway-community receive``
   ``ignore`` by default because SR OS ignores the community on receive and
   protects a gateway by the static flag alone, which this node sends on
   every IRB route. ``as-static`` is for peers that mark their gateway
   routes with the community only, without the static flag: upstream FRR
   with ``advertise-default-gw``, and Cumulus Linux.

``evpn arp-nd-community send``
   ``always`` by default, as RFC 9047 section 3.1 asks (MUST on IPv6
   routes). An SR OS R-VPLS sends the community on no route, its
   interface and VRRP routes included, and cannot be made to: ``none``
   gives the same routes as such a peer. Upstream FRR sends the community
   only with R set and reads only R from it, so for it nothing changes.

``evpn arp-nd-community default-router-flag``
   ``host`` by default, as in upstream FRR. SR OS proxy-ND reads a
   route without the community as R 1 and O 1. Next to an SR OS
   gateway, whose routes carry no community, this node answers for the
   gateway's address with R 0 unless the value is ``router``, which makes
   every host of that peer a router as well.

``evpn arp-nd-community receive-immutable-flag``
   ``honor`` by default, as RFC 9047 section 3.2 asks (SHOULD). Upstream
   FRR reads I nowhere, ``ignore`` reads it the same way.
   It is for a peer that sets I on bindings a host may still take with
   another MAC, such as a virtual machine that comes back with a new MAC
   and keeps its address while the peer still advertises the old
   binding. This node sends I on its IRB routes only.

``evpn arp-nd-community anycast-override-flag``
   ``disable`` is for peers that serve a shared address with their own
   MAC per node (RFC 9135 section 4.2, option 2): O 1 lets a host's
   cache entry flip between the MACs (RFC 4861 section 7.2.7). SR OS
   proxy-ND answers with the O of the route.

``auto-mac-id``
   The auto MAC is the VRRP virtual MAC. With ``auto-mac-id`` equal to the
   VRID, a node using passive VRRP for the same gateway, e.g. SR OS, has
   the same MAC. Tested next to SR OS passive VRRP: SR OS keeps the VRRP
   MACs as its own entries and stays master, hosts on both sides see one
   MAC for the gateway address, and each host is routed by its own node.
   With an ``auto-mac-id`` other than the VRID a host can receive two
   MACs for the gateway address and select a gateway that has no route
   to its destination. This node then lists the peer with
   ``missing-address`` and ``other-mac``, SR OS reports nothing.

``vrrp version`` and ``vrrp ipv4 version`` of a vrrp set
   SR OS speaks only VRRPv2 for IPv4 and VRRPv3 for IPv6, and has no
   setting for another version (its captures and configuration trees). A
   set that shares a VRID with SR OS therefore speaks 2 for IPv4, by
   ``version 2`` on the set or by ``ipv4 version 2``, and its IPv6 instance
   speaks 3. SR OS numbers its VRIDs per family, so one group-id for both
   families fits it. A virtual router shared between this node and SR OS is
   not tested.

``vrrp advertisement-interval``
   At version 2 the advertisement carries the interval in whole seconds,
   and a receiver drops an advertisement whose interval differs from its
   own (RFC 3768), so the interval must equal that of the other routers.
   SR OS defaults to 1 second for IPv4 and 100 centiseconds for IPv6, which
   the default of 100 centiseconds matches for both.

``vrrp checksum-ipv4-pseudo-header``
   Some implementations compute the VRRPv3 checksum of IPv4 advertisements
   without the IPv4 pseudo-header (RFC 5798 section 5.2.8 read
   differently, see :ref:`vrrp`). ``false`` matches them. SR OS does not need it: it
   speaks no VRRPv3 for IPv4.

``vrrp ipv4 advertisement-family ipv6``
   For keepalived with ``native_ipv6``, ``no_virtual_ipaddress`` and
   ``virtual_ipaddress_excluded``: VRRP over the IPv6 link-local, without an
   IPv4 address per node on the link. Tested against keepalived 2.4.3
   (see :ref:`evpn-irb-keepalived`). Without IPv6 addresses the advertisements
   carry an address count of 0, against RFC 9568 section 5.2.5, as
   keepalived sends them in that form: a VRRP router that follows the RFC
   ignores them. Not in RFC 5798, not offered by SR OS.

``advertise routes mac``
   For layouts that reuse one IP on every node with per-node MACs, as
   Cumulus deployments do (FRR commit 243b74eda6): MAC/IP routes would
   claim one IP from several MACs, while a MAC-only route still lets a
   multihoming peer forward an ARP reply to the right node.

``evpn mac-ip advertise disable``
   The same scope as SR OS ``bgp-evpn routes mac-ip advertise false``:
   every RT-2 of the bridge domain, learned hosts included.

Not interoperable: an SR OS IRB as one of the nodes of an anycast-only
gateway (mode 1). It would need the shared MAC as its interface MAC, and
SR OS drops flooded ARP requests and routed frames whose source MAC is its
own protected interface MAC, so it cannot reach hosts behind other nodes.
With SR OS IRBs in the bridge domain use mode 2, with the SR OS side as
passive VRRP on a unique interface address.

Limited: an anycast-only gateway (mode 1) next to a node that only
bridges, e.g. an SR OS VPLS without an IRB and without proxy-ARP/ND.
Routed traffic to a host behind that node fails through every gateway
node but one when three things come together: the gateway nodes ask for
the host from the shared MAC, the bridging node sends unicast frames for
that MAC to one gateway node only, and EVPN carries no address of the
host. The host answers to the shared MAC, so the answer reaches the one
gateway node the bridging node installed. That node learns the host but
does not advertise it, because the host's MAC is remote, and the host's
own node advertises a MAC-only route. Nothing in this is specific to
SR OS. Unsolicited neighbor learning does not help here. For IPv4 the
limit hides while the host itself sends broadcast ARP requests, because
every gateway node hears them and learns the host, and it returns when
the entry ages out.

Either the bridging node advertises MAC/IP routes for its hosts, or the
gateway uses mode 2, where each node asks from its unique MAC and gets
the answer itself. Mode 2 is tested next to an SR OS IRB with passive
VRRP, not next to an SR OS VPLS without an IRB. On SR OS the first is
proxy-ARP and proxy-ND with dynamic learning in the VPLS. The tested
configuration:

.. code-block:: none

   /configure service vpls "VX100" proxy-arp admin-state enable
   /configure service vpls "VX100" proxy-arp dynamic-populate true
   /configure service vpls "VX100" proxy-nd admin-state enable
   /configure service vpls "VX100" proxy-nd dynamic-populate true
   /configure service vpls "VX100" bgp-evpn routes mac-ip arp-nd-extended-community true
   /configure service vpls "VX100" proxy-nd evpn advertise-neighbor-type router-host

In the test the first four lines restored IPv4 traffic, and adding the
last two restored IPv6 traffic as well. The last two are the tested way
to make SR OS advertise both routers and hosts and keep the flags of the
gateway's routes: SR OS proxy-ND then answers with the flags of this
node's routes, without the community it treats every EVPN IPv6 entry as
a router. SR OS refuses ``router-host`` without the extended community.
``advertise-neighbor-type host`` was not tested. SR OS learns a host
from the host's own ARP or ND messages only, so a host that never sends
any stays unknown, also while traffic is routed to it.

Example
^^^^^^^

Mode 2, dual-stack, with the kernel layout above plus ``gw100v6``
(``00:00:5e:00:02:01``, ``fe80::1`` and ``2001:db8:100::1/128``), loaded
in the MD-CLI (:ref:`md-cli`) from a JSON file:

.. code-block:: frr

   /!md-cli
   edit-config exclusive
   load merge /etc/frr/services.json
   commit
   quit-config

with :file:`/etc/frr/services.json`:

.. code-block:: json

   {"frr-vrf:vrf":[{"name":"default","type":"underlay"},
                   {"name":"T10","type":"tenant","linux-vrf":"t10"}],
    "frr-services:services":{
     "domain":[{"name":"dc","underlay-vrf":"default",
                "transport":{"vxlan":{}}}],
     "vpls":[{"name":"web","vrf":"T10",
       "domain":[{"name":"dc","evpn":{"vni":100}}],
       "irb":{"dataplane":{"linux":{"unique-on-interface":"svi"}},
              "advertise-router-flag":"enable",
              "unique":{"ipv4":{"address":["10.0.100.11/24"]},
                        "ipv6":{"address":["2001:db8:100::11/64"]}},
              "anycast":[{"name":"gw","ipv4":["10.0.100.1"],
                          "ipv6":{"link-local":"fe80::1",
                                  "address":["2001:db8:100::1"]}}]}}]}}

.. _evpn-es-changes:

Ethernet segments and their bonds
---------------------------------

An entry of ``/frr-services:services/ethernet-segment`` (:ref:`bgp`, *EVPN
Multihoming*) names its bond by the name of the device. Entries and bonds come in
any order, and zebra compares them after each commit and each message of the
kernel about a device:

- A bond that is deleted ends its segment, and the next bond of that name gets
  it.
- A bond that gets another name, up or down, leaves the segment of its old name.
  If an entry has the new name, it gets the segment of that one.
- Entries can swap their bonds or their ESIs in one commit. An entry that only
  gets another name keeps its segment as it is, no route is sent again.
- An entry is attached also while there is no EVPN domain. The segment is
  announced when there is one.

``show evpn es`` has the entries that are not attached too, with the reason.

What a change costs:

- With another ESI or another bond the hosts of the segment are learned again,
  and this node sends no broadcast to it for 3 seconds. While the port is held
  down, by the startup delay or without an uplink, its link can come up for a
  moment.
- The nodes of a segment need the same ESI. When it is changed on one of them,
  the nodes have two segments until the others follow, and both send the
  overlay's broadcast to the host.
- An entry that is removed leaves its port open. Shut the port first if the host
  must not use it alone.

A bond whose name has a character outside of ASCII cannot be named, and the ESIs
of all zeros and all ones are reserved.

.. _evpn-es-filters:

Broadcast on an all-active Ethernet segment
-------------------------------------------

Of the nodes of an all-active Ethernet segment (:ref:`bgp`, *EVPN
Multihoming*) one, the designated forwarder (DF), sends the overlay's broadcast
and multicast to the segment. And no node sends there what another node of the
segment has put into the overlay: the host had it, or sent it itself. zebra has
the kernel do both with tc filters.

It does so for a bond in a bridge with a VXLAN device in ``external`` mode
(:ref:`evpn-vlan-filtering-bridge-single-vxlan-device`). With a VXLAN device for
one VNI the state is ``not enforced``, and the overlay's broadcast would come to the
segment once per node: the host would get it twice, and hear what it sent itself.
The same goes for a segment whose bond is not itself in the bridge, but has
``vlan`` sub-interfaces that are, as with :ref:`traditional bridges
<evpn-traditional-bridge-traditional-vxlan-devices>`.

A single-active segment (:ref:`evpn-single-active-segments`) needs no such filter, and
works with either VXLAN device: a VLAN of the bond is closed on each node but the elected
one. It opens by the EVI that the bond's own bridge has for it. With ``vlan``
sub-interfaces there is none, so every VLAN stays closed on all nodes: use one bridge
that filters by VLAN.

**While the broadcast of an all-active segment is not filtered for one of these reasons,
zebra holds the members of its bond down.** The host then uses its links to the other
nodes. If all nodes of the segment are built this way, the host has no link left. zebra
logs a warning when it begins, with the port, the device and the bridge, and a line when
it is over. ``show interface`` of a member says ``link held down`` with the reason.

- A member that somebody sets up meanwhile is set down again. A member that was
  down before stays down afterwards, and so does one with ``shutdown``.
- ``ip link`` shows a held link with the additional name ``frr-held-INDEX``, INDEX
  being its interface index. It tells a new zebra that the link goes up when the hold
  is over. Do not remove it.
- The link stays down while zebra is away. What goes wrong while zebra is
  away, or before it has started, it sees after its start.

To have the broadcast of an all-active segment filtered, and the link up:

- Put the bond itself into a bridge with ``vlan_filtering 1``, with the VLANs it
  has to carry, tagged or not.
- Use a VXLAN device in ``external`` mode there, best with ``vnifilter``. A
  bridge can have several of these, each with VNIs of its own in its VNI filter. So
  a device for each VNI is possible too, if each is ``external vnifilter`` with this
  one VNI. The kernel does not have such a device up beside one without ``external``
  on the same UDP port: replace all of a node's devices together.

- The filters take broadcast and multicast by the group bit of the destination MAC,
  and unknown unicast where the kernel tells of it (:ref:`evpn-unknown-unicast`).
- A segment can have up to 10 other nodes, counted by their Ethernet segment
  routes (Type 4). With more, only the DF role is enforced, zebra logs a warning,
  and the nexthop group of the segment has the first 10 next hops.

zebra reads the filters of the devices back: at each change it hears of, after
its own writes, and 30 seconds after the last time. What it finds missing or
changed it repairs. What a change of the segment needs is written at once. What
somebody else undoes again and again, or the kernel refuses, is tried again after
more than four times in a row: a filter that is missing each second, one that has to
go every 10 seconds at most.

On a node whose bgpd starts, or that gets the segment, the port waits 3 seconds for the
routes of the other nodes (:rfc:`7432`, section 8.5), and then until bgpd knows what it
read in that time: until it is parsed, and zebra has answered about the next hops of
the Ethernet segment and Ethernet A-D routes in it. That is a moment, and a minute after
the segment came at the latest. A route that comes later is not waited for, and until it is
known two nodes can send the overlay's broadcast. That goes for an update, too, that was
there at the end of the 3 seconds and not read yet: it is still in the kernel's socket, or
bgpd's I/O thread has just taken it from there and not handed it over, which takes about
12.5 microseconds (the median with 20,000 routes).

A port that becomes the DF opens behind the filters for the other nodes. It waits a
second for them at most, whatever keeps them away: no other node forwards the
overlay's broadcast now. Open without them it sends the segment's own broadcast back
to it, and ``show evpn es`` names the node.

One port waits for them without an end: that of a segment that changes from
single-active to all-active, as long as it has the filters of a closed port. It can
be a loop, which is worse. zebra goes on trying to put them, ``show evpn es`` has the
node, the reason and the time, and the log has a line after 10 seconds. There are
filters for 10 other nodes in a segment, and for 127 on all segments of a node. With
more such a port stays closed until some of them leave.

``show evpn es`` has the state of a segment and ``show evpn es-filter`` what was seen.

.. _evpn-unknown-unicast:

Unknown unicast on an all-active Ethernet segment
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

A bridge floods a frame to an address it does not know, as it does with a broadcast. An
address is unknown when its host has been silent for longer than the bridges keep it, or
has gone, while the sender still has it in its ARP table. Without a filter each such frame
of a host comes back to it by another node of the segment, and one from elsewhere comes
once per node. For a server that is a lost frame. **A hypervisor with a bond stops to
reach a virtual machine of its own:** its bridge sees the address of the virtual machine
come in by the bond and moves it there, until the virtual machine sends again.

zebra filters these frames as it does the broadcast, by the key ``l2_miss`` of the tc
filter ``flower``. The kernel has it since Linux 6.5, and it needs
``CONFIG_NET_TC_SKB_EXT``. **A kernel without that option takes the filter, shows it, and
never matches it. The kernel of Debian 13 is built so.** An older kernel takes the filter
without the key, and it would stop known unicast.

So zebra tests the kernel once, when the node gets its first all-active segment: a process
of its own sends some frames through a bridge in a network namespace of its own, which
goes with it, and ends within 2 seconds. No port of the node is touched. The filter is
written only where the test saw it work. ``show evpn es`` has the state in its first line,
and in JSON at each all-active segment whose port is in a bridge with a VXLAN device, as
``unknownUnicastFilter``:

- ``state``:

  - ``checking``: the test has not ended. The filter of an earlier zebra stays until then.
  - ``verified``: it works, and the filter is written.
  - ``broken``: the kernel takes the filter and does not match the right frames, or the
    test could not run and the configuration of the kernel says that the option is off.
  - ``unsupported``: the kernel does not know the key.
  - ``unverified``: the test could not run or did not answer. zebra tries again with
    the next all-active segment that comes, and when it starts anew.

- ``checkedBy``: ``frame`` for the test, ``kernelConfiguration`` for ``/proc/config.gz``
  or the file of the running kernel in ``/boot``, or ``none``.
- ``reason``: a sentence for the operator.
- ``alarm``: ``true`` for ``broken``, ``unsupported`` and ``unverified``, for as long as
  the node has an all-active segment. Have your monitoring read this field.
- ``settled``: ``false`` behind such an answer, until zebra has read every port and none
  has the filter of an earlier zebra any more.

The log has an error for ``broken`` and ``unsupported`` and a warning for ``unverified``, at
the answer and for each all-active segment that comes later. **The port goes on forwarding
in every state.** What to do about the alarm:

- Run a kernel of 6.5 or later with ``CONFIG_NET_TC_SKB_EXT=y``. ``grep SKB_EXT
  /boot/config-$(uname -r)`` shows it.
- At a hypervisor, switch learning off at the bond in its bridge: ``bridge link set dev
  BOND learning off``. Its virtual machines are then found by their ports, and all else is
  flooded to the bond. The alarm stays, for zebra cannot see the hypervisor.

What the filter does not do:

- A frame to an address that the sending node knows and the receiving one does not
  comes to the host by the forwarder alone, and not by the node it was sent to. That is so
  for the moment in which the address is new.
- A frame that the sending node has flooded and the receiving ones know comes by each of
  them: VXLAN does not tell that it was flooded (:rfc:`8365`, section 8.3.3).
- ``show evpn es-filter`` has ``matchedFrames`` at the filter ``jump-miss``. These are
  the flooded frames that went to the port, and not those that were dropped: a frame of a
  host behind another port of the node is counted, and passes.

.. _evpn-single-active-segments:

Single-active segments
^^^^^^^^^^^^^^^^^^^^^^

**That one node alone has a VLAN open is promised for a segment whose nodes all have the
mode** ``single-active``.

.. _evpn-es-plain-port:

**The port to the device below is a bond, or a plain port.** Where it is one single port no
bond is needed: name the port itself. It has to be a port of the bridge itself. Then the
filters that close a VLAN are at the port, and what :ref:`evpn-es-filters` says of the
members of a bond holds for the link of the port: it is down without an uplink, and as the
sign of ``port-active``. Physical ports, ``veth`` and ``dummy`` devices can be such a port.
An ``all-active`` segment is for one bundle to all nodes and needs a bond on each:
``show evpn es`` says ``not-a-bond`` for a plain port, which stays open.

While the port is in no bridge ``show evpn es`` says ``not-bridged``, and zebra changes nothing
at the device: a slip of the pen can name an uplink. So the filters come behind the bridge,
other than at a bond, which has them before. A port that is up when it comes into the bridge
passes frames for the moment in between, and so does one in the bridge that gets the entry,
as a bond does then. For a port that is closed from its first frame on, commit the entry, put
the port into the bridge while it is down, and set it up when ``show evpn es-filter`` has the
segment as ``enforced``.

Some devices can be no port of a segment: one that is in no bridge itself while a ``vlan``
sub-interface on it is, a ``vlan`` device, and a member of a bond. While an entry that is
``single-active`` or ``port-active``, or that has ``admin-state disable``, names such a
device, nothing could close it, and **zebra holds the link of the device down** for as long as
its frames get into a bridge. A member of a bond is not held if another such entry names the
bond: name the bond, not the member.
The member is held also when the bond has an ``all-active`` segment, so a wrong name takes the
link down there, with the warning. If the bond has more members, the others stay up and the bond stays
open. The log has a
warning, and ``show evpn es ESI`` and ``show interface`` say ``link held down`` with the
reason ``evpn-segment-not-a-bond``. The link goes up again when the entry goes, is
``all-active`` or names another device, and when nothing brings its frames into a bridge any
more. If a segment closes the port from then on, its own or that of its bond, the link stays
down until zebra has seen the filters there, with the reason ``evpn-segment-not-closed-yet``.
What :ref:`evpn-es-filters` says of a held link holds here too.

A commit that moves a segment from a bond to one of its members sets the member down first. If
the kernel refuses that, zebra goes on and asks again after 100 ms: for so long the member can
be open without its filters.

A port with a segment can go into a bond later. To make a bond of the port ``swp5``, in the
bridge ``br0`` with the VLANs 10 and 20:

1. Take the port out of the bridge, and make the bond::

      ip link set dev swp5 nomaster
      ip link add bond5 type bond mode active-backup miimon 100
      ip link set dev swp5 down
      ip link set dev swp5 master bond5

2. Commit ``bond5`` as the ``interface`` of the segment, before the bond is in the
   bridge. It is closed from its first frame on then.
3. Put the bond into the bridge::

      ip link set dev bond5 master br0
      bridge vlan add dev bond5 vid 10
      bridge vlan add dev bond5 vid 20
      ip link set dev bond5 up

Write the same into the network configuration of the node, so that it is there after a
start.

While two nodes of a segment say different modes, each of them that has heard the other
closes the port. That is no promise. Two ports can be open, which is a loop as long as it
lasts:

- A node that is still ``all-active`` closes its port by a word of its bgpd. If its bgpd
  is down, or has not heard the other nodes yet, the port stays open, and a node that is
  ``single-active`` opens a VLAN 3 s later.
- A node that starts as ``all-active`` is open until it has heard the others.

A difference is told by each node that hears of it: a warning in the log of bgpd,
``mismatch in the election of the forwarder``, with the node and both modes, and
``mismatch`` in ``show bgp l2vpn evpn es`` and for the segment itself.

**Convert only while bgpd runs on every node of the segment, one node behind the other
without a pause.** In either direction:

1. Look that bgpd runs on every node of the segment and that its EVPN sessions are up:
   ``show bgp l2vpn evpn es ESI`` has all nodes, and no ``mismatch``. Convert only
   then.
2. Commit the mode on one node behind the other, without a pause. From the first commit
   to the last one no traffic passes the segment. Each node closes its VLANs before it says
   the new mode.
3. Behind the last commit each VLAN opens on its node after 3 s, and the ``mismatch``
   is gone on every node. If one still has it, a node has the old mode.

The way back to ``all-active`` is the same with the other mode. If a commit fails in the
middle, or the bgpd of a node goes down before its commit, go back on the nodes that are
converted, or shut the segment's port on the node that is left. Do not leave the segment
with two modes.

Where zebra holds the links of an ``all-active`` segment down since nothing filters its
broadcast (:ref:`evpn-es-filters`), the links come back with the first commit, on all
nodes. Traffic passes with the last one.

An open VLAN closes when bgpd ends, also with graceful restart, and opens again when the
next bgpd has heard its neighbors. Until then this node takes no role from another one: its
Ethernet Segment route says a preference of 0 (65535 with ``lowest-preference``), and with
``modulo`` and ``hrw``, or beside a node with another algorithm, it is not sent. So another node
serves the segment, also one that does not know the question below. It is the same for a node that
had no EVPN session for a time.

So a restart of bgpd makes no loop, also beside a node that has no graceful restart for EVPN, as
SR OS. But the VLANs that were open here are dark until another node has them. One that drops the
routes of this node with the session opens 3 seconds later. One whose neighbor keeps them, since
graceful restart is in effect, goes on to believe that this node serves: it opens when the next
bgpd has said that it does not, or when the ``restart-time`` is over, and then 3 seconds later.
At a single-active segment graceful restart of bgpd keeps nothing open, it makes this time longer.

**What a restart of the node that serves costs a host of a single-active segment**: the longest time
without a frame. Measured with two nodes at the segment and a third one behind them, all FRR, with a
``connect-retry`` of 1 second, and with the default, by which the node takes its role back:

.. list-table::
   :header-rows: 1

   * - What happens
     - Graceful restart
     - Without it
   * - bgpd is killed and runs again 1 to 2 seconds later
     - 4 to 6 seconds
     - 3 to 5 seconds
   * - bgpd is killed and runs again 6 to 7 seconds later
     - 10 to 11 seconds
     - 3 seconds
   * - all daemons end in order and run again 3 to 7 seconds later
     - 8 to 11 seconds
     - 3 to 4 seconds
   * - the same as the first, with ``non-revertive``
     - 1 to 3 seconds
     - 1 to 3 seconds

A bgpd that is back fast is no gain by itself: the node is elected as soon as it has heard its
neighbors, 3 seconds before it may open, and the other node stops asking for the VLANs then. With
``non-revertive`` in the ``df-election`` of the segment the node does not take its role back, so
the other node goes on asking and opens. It has the VLANs then until it goes itself, or until a
commit changes a preference.

A neighbor that is configured and does not answer is waited for, since it can be the node that
serves: for the startup delay, 180 seconds when unset, and for 10 seconds where another
neighbor passes on routes, as a route reflector does (:ref:`evpn-mh-missing-neighbor`). Behind a
graceful restart of this bgpd it is ``select-defer-time`` at least, 120 seconds when unset: the
routes that say who is open are not read before. That is no matter where another node serves
meanwhile. In two cases the VLANs are dark for that long: a node that is alone at the
segment, and with ``modulo`` and ``hrw`` each VLAN of the node that comes back, since the
others keep its Ethernet Segment route of before and there is no preference to put in its place.
Beside SR OS these are not dark for that time: it drops the routes with the session and serves
the VLANs until this node is back.
There are two ways to have it short: take a neighbor that is gone out of the configuration, or
set a short startup delay, and a short ``select-defer-time`` with graceful restart. ``show bgp l2vpn evpn es <ESI>`` names those that are awaited
(``awaitedNeighbors``).

**What gives a VLAN away is said when it is closed.** With ``admin-state disable``, another
``mode``, a port that goes down, or a preference by which a node wins that does not know the
question, this node closes the VLANs first, looks at the filters of its kernel, and changes its
routes then. That takes some 20 ms, and has no limit but for a port that is down (3 seconds): as long
as a VLAN can not be closed the others are not told, and ``waits`` in the show names it.

**At the return of bgpd a VLAN is dark for the 3 seconds in front of its opening at most, but for
those two cases,** also with a neighbor that is down. Another node that does not know the question
below (SR OS, an older FRR) closes when it hears that this one has the role, and that is said when
nothing but the 3 seconds is left. Between two nodes that both know the question nothing is dark
where the other one has the VLAN open by then: it goes on until it is asked. With graceful restart
the others keep the last routes of this node until the new bgpd has its sessions, and serve from
then on: the VLAN is dark until another node or this one has opened. In the two cases it is the wait for the neighbors and the
3 seconds. ``select-defer-time`` is a part of it only where the ``graceful-restart`` of the BGP of this
node has the ``mode`` ``restarter``. The default is ``helper``: it helps its neighbors and does not
do it itself.

.. _evpn-nodes-that-do-not-hear-each-other:

Give the nodes of a segment the same route reflectors, or a session with each other
beside them. **Two nodes that do not hear each other while each hears another neighbor both
open:** two that lose sight of each other, and one that starts and does not hear the other
in the time it waits (:ref:`evpn-mh-missing-neighbor`). A switch with a trunk to each has the
broadcasts of a third node twice then. While the two have no way to each other no frame goes
round. When they have one again there is a loop at that switch until their session is up and one
of them has closed: 1.4 to 1.5 seconds, measured at a start.

**SR OS as the route reflector between the nodes of a segment needs** ``rapid-update evpn``. That
is off by default, and SR OS then holds a change back for up to 30 seconds. A planned move left
the VLANs dark for 7 to 28 seconds so, and for 0.06 seconds with the setting. The goodbye below
is lost without it. ``min-route-advertisement 1`` is the second best, with about 1 second.

**SR OS that reboots opens its VLANs when a timer ends, whether it has heard this node or not.**
If it hears another node by then and not this one, both have the VLANs of the segment open, and
frames go round at a switch with a port to each until the two have their session. Set the timer
longer than SR OS needs from its start to its last BGP session. It is 10 seconds unless set::

   /configure redundancy bgp-evpn ethernet-segment boot-timer 120

This node serves the VLANs for that time, so nothing more is dark. SR OS takes its part back
about 2 minutes after its start with 120. **The timer does not wait for a session:** when it ends
before the two have one, both are open again.

Set this here beside it, where SR OS and this node are on one link. The time between two tries for
a session doubles up to 120 seconds in the profile ``traditional``. It starts anew when the route to
a neighbor comes back, but the route of the link stays while SR OS reboots. So SR OS can wait that
long for the next try when it is back::

   /configure vrf "default" bgp neighbor-defaults timers connect-retry 1
   /configure vrf "default" bgp neighbor-defaults timers connect-retry-backoff false

A node of ours that starts waits for its neighbors itself (:ref:`evpn-mh-missing-neighbor`).

**A node that gives a VLAN up says goodbye.** When its port goes down, with ``admin-state
disable``, or when the VLAN leaves the port, the node closes the VLAN, looks at the filters of
its kernel, and says in the route of each VLAN that it is closed and asks before it opens again.
The next node does not wait for it then. A second later the route is withdrawn.

Without a goodbye the VLAN is on no node for 3 seconds, since the one before can still be open:

- when FRR is stopped, or the node dies;
- when the node has lost its way to the others, then for the hold time too, see
  :ref:`evpn-single-active-ports`;
- when a VLAN of a port that is down could not be closed within 3 seconds, or a new zebra does
  not know a VLAN that the one before had;
- when BGP put the goodbye and the withdrawal into one, as to a neighbor that reads slowly;
- when a route of that node by another way says something else that can be younger;
- when the node that takes over, or the one that goes, does not know the goodbye;
- when the two have different numbers for the EVI.

A segment that is deleted, or that gets another ESI, says none: its port is open to everybody
then.

**When the election moves a VLAN between two nodes that are both there, the new one asks and
the one before answers.** The new forwarder asks with its Ethernet A-D per EVI route. The one
that has the VLAN open goes on until the question is there. Then it closes the VLAN, looks at
the filters of its kernel, withdraws the hosts it had there, and answers. Only then does the
new one open. So the VLAN is never open on both, and it is dark for the time of a question
and an answer. That holds for every change that moves a VLAN: a preference, another algorithm,
a third node that comes or goes, the number of an EVI, a node that comes back.

Measured on idle nodes with two route reflectors, and a frame every 5 ms in each VLAN:

- Another preference, better or worse, 20 changes of each kind: dark for 105 to 115 ms.
- The same with reflectors that pass each route on 200 ms late: dark for 0.3 to 0.6 s.
- A third node that comes back with ``modulo``: dark for up to 0.44 s, the VLANs that move.
- All 3,970 VLANs of a segment at once: dark for 0.6 s in the middle, and 0.7 s at most.
- The port of the node that has the VLAN goes down: dark for 0.23 to 0.33 s with two nodes, and
  0.43 to 0.54 s with three. With 3,970 VLANs that move at once, by a look at every 100th of
  them: 1.1 to 1.3 s in the middle, and 1.5 s at most. Without the goodbye it is 3.2 to 3.6 s.
- The same with reflectors that pass each route on 200 ms late: dark for 1.1 to 1.4 s.

These are no bounds: a node that is busy answers later, and the VLAN is dark until then.

There is no setting for it, and time decides only where a node says nothing:

- A node whose routes are gone without a goodbye is waited for, for 3 seconds. So a VLAN is dark
  for that long behind an FRR that is stopped or a node that dies.
- A node that does not know the question (an older FRR, SR OS) gets the VLAN at once when it
  is elected, and is waited for, for 3 seconds, when this node is.
- It is the same with a node that has **another number for the EVI**, where the preference
  alone elects.
- A node that says it is closed and does not answer is waited for, for 30 seconds. That
  happens when it hangs, or when a filter takes the communities out of its routes.
- A node that says it is open is waited for **without a limit**, however slow it is. Two
  nodes that are not configured alike can each elect themselves: the one that is open stays
  it, and the other one asks until they agree.

**Beside a node that does not know the question two nodes can be open while a route is late.**
Each node elects by itself, from the routes that it has, and waits by a timer of its own
(:rfc:`8584` section 2.1). Such a node opens when its 3 seconds are over, and does not ask who is
open. It takes two changes, one close behind the other, and a route that comes to the node that is
open more than 3 seconds later than to the other one.

An example with three nodes. leaf1 has the VLAN, leaf2 is next, and an SR OS comes last. leaf1 gets
a lower preference than both. leaf2 is elected, and leaf1 goes on until leaf2 asks. Then leaf2 loses
its sessions, or its bgpd ends, before it does. The SR OS hears that leaf2 is gone, is elected and
opens 3 seconds later. leaf1 closes when it hears the same. If that comes later than the SR OS
opens, both are open from there until the route is at leaf1: the host gets broadcasts twice, and at a
switch with a port to each frames go round. leaf1 says ``open`` for the VLAN until then. One change
alone does not lead to it.

What helps: do not change a preference while another node of the segment starts or stops. With
``non-revertive`` a node that comes back does not take the VLANs again, which is one change less. And
let no route reflector hold changes back for seconds, see
:ref:`which reflectors do <evpn-nodes-that-do-not-hear-each-other>`.

**The number of an EVI has to be the same on all nodes of the segment** with ``modulo``, with
``hrw`` and with an ``evi-range``. It decides who is elected, so two nodes with different numbers
can each elect themselves, for good. A node that hears another number for a VNI than its own
keeps the VLAN closed, until the numbers agree or the other node is gone. Then no node has the
VLAN. ``show bgp l2vpn evpn es-evi vni <VNI> detail`` says ``kept closed`` with both numbers and
the node, and bgpd writes one warning for the segment. Without an ``evi`` in the ``evpn``
settings of the bridge domain the number is the VLAN ID that the VNI has on that node, and 0
where the bridge does not filter VLANs. So set the same ``evi`` on all nodes where that
differs. Nodes that say different algorithms all use ``modulo``, which goes by the number too.
With ``port-active`` one node is elected for the whole port, without a number. The number of a
node that does not know the question is not known, and not compared: such a node and this one
can both open, and nothing warns of it.

``show bgp l2vpn evpn es-evi vni <VNI> detail`` says under ``Handover`` where this node is
with the VLAN (``open``, ``closing``, ``closed``, ``asking``), whom it waits for and why.
``show bgp l2vpn evpn es <ESI>`` counts them. bgpd writes one warning for a segment when a
VNI asks for more than 10 seconds, and one line when none does any more.

A node cannot answer while something keeps zebra from seeing that the VLAN is closed, such as
a filter of somebody else in front of FRR's on the port. It says that it is open then, and no
other node takes the VLAN over before that filter or the node's routes are gone.

In a planned maintenance:

1. Give the node that forwards a worse ``preference`` than the other one's, or the other one
   a better one. Its VLANs move.
2. Look that they have moved: ``show bgp l2vpn evpn es-evi detail`` has the forwarder of
   each. Disable the segment on this node then (``admin-state disable``), or stop FRR. An FRR
   that is stopped without the first step leaves the VLANs dark for 3 seconds.
3. Bring the node back. With its preference of before it asks for its VLANs once it has heard
   its neighbors, and the other node serves them until then.

With ``non-revertive`` the VLANs stay on the other node until it goes, or until a commit
changes a preference.

.. _evpn-single-active-hosts:

The hosts of a VLAN that closes
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

From the moment a VLAN is to close on a node, that node takes no new host in it, on the
segment's port. Once the kernel was seen to stop the VLAN's frames there, the hosts that the
node has learned in it are withdrawn from BGP, and the bridge forgets their rows on that
port. With very many hosts that is done in parts of 500, beside everything else.

- The node that opens the VLAN copies nothing. It learns each host with the host's next
  frame, and then announces it with the sequence number the host had: a host that stays on
  its segment has not moved. A host that is silent is reached by flooding meanwhile. Where
  flooding is off it is not reached until it speaks.
- A row that somebody puts on the port by hand, static or not, does not stay in a VLAN that
  is closed there. Behind the next opening the host is learned as any other.
- When a segment becomes single-active, or its admin state changes to ``disable``, what a
  node knows of the segment's hosts from the other nodes alone ends at once.
- When a VLAN leaves the port, or the port its bridge, the hosts of that VLAN end at once.

``show evpn es-evi detail`` has the state in the line ``Hosts``, in JSON ``hosts``:
``state`` is ``taken`` while hosts are learned, ``closing`` until the VLAN was seen closed,
``ending`` while hosts or rows are left, then ``gone``. ``waitsFor`` says what is still
missing: ``look``, ``hosts``, ``rows``, or ``read`` when the rows of the bridge could not be
read yet, which is tried again each 30 seconds. ``rowsRefused`` counts the rows that were
not taken for hosts since the VLAN came to the port.

.. _evpn-single-active-switch:

What the switch below a single-active segment is told
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

When a VLAN moves to another node no link of the switch goes down. The switch has the
gateway and the hosts behind the network at its port to the node before, and would send
there until its entries age, 300 s for a Linux bridge. So a node that has opened a VLAN
sends one short frame out of the port for each of these MACs, with the MAC as its source,
and the switch learns from it.

- The gateways of all VLANs come first, then the hosts, up to 10,000 frames a second for the
  node. A second later all of them come once more, for a frame that was lost.
- The frames have 60 bytes and the EtherType 0x88b5. The first one of each round is a
  broadcast, so a host sees two of them. All others go to the MAC that the switch has just
  learned from that one, and it drops them.
- A MAC on the segment itself is never sent, nor one that is kept out as a duplicate.
- Where the bridge of the node does not filter VLANs the frames have no tag.
- **A switch that limits how often a MAC moves, or shuts a port for it, must not do so at
  these ports.** A static entry of the switch stays where it is.

An all-active segment needs none of this: its bundle is one port for the switch.

SR OS sends nothing when it takes a VLAN over from FRR. The switch learns again from the
next frame of the other side then, or when its entries age.

The frames go through the port's own filters, so none leaves in a VLAN that is closed. For
that zebra makes **a pair of virtual devices**, ``frr-teach`` and ``frr-teach-out``, one for
the node, while it has a single-active segment. They have no address and are in no bridge.
Leave them alone, and keep other tools that manage interfaces from them. If somebody removes
or changes one zebra makes them anew.

zebra knows them by the number of their device group, 1179800148, and touches no device
without it. If another device has one of the names zebra makes none: the VLANs open all the
same, and ``show evpn es`` says at ``Switch below`` why the switch is not told
(``switchBelow`` with ``reason`` in the JSON). Remove or rename the device then.

.. _evpn-port-active-segments:

Port-active segments
^^^^^^^^^^^^^^^^^^^^

With the mode ``port-active`` one node serves all VLANs of the port (RFC 9786). It is a
form of single-active: the ports of the others are closed, and all of the parts above and
below hold. Beside that a node whose port is closed for every VLAN tells the host so,
whatever closed it: another node serves, bgpd is gone or stands, no neighbor holds this
node, or the segment is disabled.

- The bond of the segment is set to LACP: the node says in its LACP frames that its links
  are not in sync. They stay up, and the host sends all to the node that is in sync. All
  nodes need one LACP system address (``ad_actor_system``). zebra does it with ``tc``
  filters at the links of the bond, with the preferences 24 and 25, so the kernel needs
  the action ``pedit``. It also has the host's frames ask for an answer each second, so a
  host with the slow LACP rate changes as quickly.
- The bond is in another mode, or the port is no bond: zebra sets the links down, as it does
  for the uplinks. They come up when the node is to serve. The host needs link monitoring
  (``miimon``).

A link of a bond with LACP stays up for as long as nobody answers there. A server that boots
has its links minutes before it speaks LACP, and has all of them when it does.
``show evpn es ESI`` says ``LACP: nobody answers`` meanwhile, and the JSON has
``hostSpeaksLacp`` false. **If that stays so the server has no LACP, as with a static bond
(``balance-xor``).** It does not hear the signal, and it sends about half of its frames to the
node that drops them. Set the bond of the segment to a mode without LACP on all nodes for such
a server, ``active-backup`` for example: then its links to the others are down. With
``link-hold admin-down`` (:ref:`evpn-mh-link-hold`) a node whose bond speaks LACP sets its links
down too, when nobody has answered for 10 s. They stay down until the node is to serve, also
when the server speaks LACP by then: one that boots comes up with one link.

A node whose link comes up is announced when it and the server hear each other by LACP, not
before, while another node serves the segment (:ref:`evpn-mh-lacp-up`). ``show evpn es ESI`` says
that it waits, with ``json`` as ``waitsForLacp``. So does a node that served and has lost LACP with the
server while its link is up: it gives the role to another node that is announced.

A node whose links are down by this alone stays announced. When it is to serve, its link
has 10 s to come up. Without one the node leaves the segment, another one serves, and it
is announced again once it has seen a link. So a cable that breaks at such a node is not
seen before it is needed: with LACP it is seen at once.

While a node of the segment does not say the port mode, all of them share the VLANs as with
``single-active`` and the host is told nothing. A part of its flows is lost then.
``show bgp l2vpn evpn es detail`` names it.

The filter for LACP sees all frames of the slow protocols (EtherType 0x8809) that leave by
the links. A daemon on this node that speaks Ethernet OAM there, and a bridge port whose
``group_fwd_mask`` lets such frames through, have a byte of them changed.

.. _evpn-single-active-ports:

When a VLAN of a single-active segment is open
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

Another node opens a VLAN 3 s after its last path to this one is gone. So the VLAN is
open here only while bgpd says so, and while bgpd is certain that a neighbor still
has the routes of this node. bgpd tells zebra twice a second, and at each change, up to when
that is certain. It has a connection to zebra for that alone. The VLANs of all
single-active segments of the node close when that time is over, when the last session
ends, and when bgpd ends or is killed. They open again by a new word of bgpd.
``show evpn es`` says why no VLAN may be open, and ``show bgp l2vpn evpn es-lease`` has
the neighbors.

**A node that loses all its uplinks can say no goodbye.** The other nodes keep its routes
until the reflectors, or itself where they have a session with it, give it up. Then they
wait their 3 s. So its VLANs are dark for the hold time and 3 s, also with ``evpn mh
uplink``: that closes the port here, and nobody hears of it. **Run BFD on all EVPN sessions
of the nodes of a segment, at both ends**: ``bfd/enabled`` of the neighbor, and bfdd.
Measured, with the link of the uplink down and with a link that stays up and loses all
frames, no VLAN was ever open at two nodes, and it was dark for

- 3.8 to 4.0 s with BFD at its defaults (300 ms, 3 packets),
- 12 s with a hold time of 9 s, and 33 s with one of 30 s, without BFD.

One session without BFD is enough to have the hold time again. A node that loses one of two
reflectors, or a session with another node beside them, keeps its VLANs.

With BFD each end finds out by itself, and the node that is cut off has to be closed when
another one opens. So **BFD of a node of the segment may take at most 1.5 s longer than
that of its neighbor.** It takes the ``transmit-interval`` of the neighbor, or the
``receive-interval`` here if that is more, times the ``detect-multiplier`` of the neighbor.
The same intervals and the same multiplier at both ends are right. If it takes 15 s here and
0.9 s there, two nodes have the VLAN open from the fourth second on. That is a loop as soon as
this node has a way to the others: where only the way to the reflectors was lost, or when all
of it comes back. It is the same when BFD is not heeded here: do not set
``check-control-plane-failure`` for these sessions together with graceful restart.

- **zebra closes the ports before it ends**, and does not end while one is open. Each
  second it logs the ports that are left. That goes for the ports of an earlier zebra too,
  if the signal comes before the configuration.
- **The stop script closes them for a zebra that cannot.** While a port is not known to
  be closed there is ``evpn-closed.tc`` in the run directory, with the commands of
  ``tc`` that close it. A VLAN opens only when the file names its port. If the file is
  still there 2 s after the script has told zebra to end, the script kills zebra, and
  closes the ports by the file. It does the same when it finds zebra dead. The script
  runs when FRR is stopped or restarted, and when watchfrr starts the daemons anew. With
  ``FRR_COLLECT_CORE=1`` a core gets its time: the script closes the ports beside it.
- **It closes them in front of the stop if it can.** When all daemons are stopped, the
  script looks first whether zebra runs and answers. If it is dead, or says nothing for
  2 s, the script closes the ports at once, and only then ends bgpd. So no other node
  opens its port meanwhile. This work takes 10 s at most, also when ``tc`` or ``ip`` hangs.
- **The script looks whether a port is closed.** It finds the port by its index,
  so also one that was renamed in the meantime. A process that got the number of a dead
  daemon gets no signal: the daemon is the one that holds the lock on its pidfile. If
  nobody can say who that is, the stop fails, and nothing was done.
  If the kernel does not have the filters behind the commands of ``tc``, it tries them once more. If they are still not there, or
  there is no ``tc``, it sets the links of the port down: the members of a bond, else the
  port itself. The next zebra sets them up again, by the additional name
  ``frr-held-INDEX`` that they have then. The script logs an error for each such port. If
  that fails too it logs that the port may still be open, and the stop fails with exit
  status 1. Set the links down by hand then. It fails the same way if zebra does not
  even end when it is killed, and the file is still there: the port may be open then.
- **Status 1 means also that a daemon runs.** The script looks once more at the end of a
  stop. Two scripts do not work on the daemons at once: a stop waits up to 10 s for a
  restart that is under way, and watchfrr ends its own when it is stopped.
- **A file that zebra cannot read stays.** If a zebra that starts cannot read
  ``evpn-closed.tc``, or it is not a whole file of zebra's, nobody knows which ports the
  one before left open. zebra logs an error and tries again. No VLAN of a single-active
  segment opens here meanwhile, ``show evpn es`` has the reason. Close the ports or look
  that they are closed, and delete the file.
- **A container has no such script.** The ``docker-start`` of FRR's images stops the
  daemons in order when the container is told to end. With the network of the host the
  filters outlive the container. ``docker kill`` closes nothing.

A port whose name has a quote, a backslash or ``#`` cannot be named in the file, so none
of its VLANs opens. A filter of
your own at the port, in front of those of zebra, can let frames pass that zebra has
closed: zebra does not end by itself then.

All of this is about single-active segments. Without one there is neither file, and FRR
stops as it always does.

What zebra keeps for itself
^^^^^^^^^^^^^^^^^^^^^^^^^^^

- The top byte of the packet mark, ``0xff000000``. A filter at the VXLAN device
  writes it to a frame from the overlay, the filters at the segment's port read
  it, and filters at the bridge device clear it before the routing sees the
  frame. The other 24 bits stay as they are. Nobody else may write this byte on
  a node with a segment.
- The preferences 17 to 31 and the handles ``0x60000000`` to ``0x60ffffff``, all
  with protocol ``all``, on the ``clsact`` of these devices.

.. list-table::
   :header-rows: 1

   * - Filter
     - Device and hook
     - Chain, preference
     - Handle
   * - ``marker``: the frame is from the overlay
     - VXLAN device, ingress
     - 0, 17
     - ``0x60000001``
   * - ``peer-marker``: it is from this node of the segment
     - VXLAN device, ingress
     - 0, 18 (IPv4) or 19 (IPv6)
     - ``0x60010000`` and the index of the node
   * - ``jump``: broadcast and multicast go to chain 17
     - port of the segment, egress
     - 0, 20
     - ``0x60030001``
   * - ``bias-drop``: what this node of the segment sent
     - port of the segment, egress
     - 17, 20
     - 128 and the index of the node, in the top byte
   * - ``non-df-drop``: all that is from the overlay, on a node that is not DF
     - port of the segment, egress
     - 17, 21
     - ``0x80000000``
   * - ``clear``: no mark into the routing
     - bridge device, ingress and egress
     - 0, 22
     - ``0x60040001``

- A filter that somebody puts at one of these places with another content is
  taken out. A filter anywhere else at these hooks is never touched. But zebra
  cannot say what it does to the segment's broadcast, so the state is then
  ``unknown``.
- zebra shares a ``clsact`` that is there and makes one where none is. It never
  deletes one. It writes nothing beside a plain ``ingress`` qdisc or into a
  shared block, and says so.
- When zebra ends, the filters stay. When it starts, those that nobody needs any
  more go as soon as the configuration, bgpd and the other nodes of the segment
  are back, or after a minute. A ``bias-drop`` or a ``non-df-drop`` that zebra
  finds then says that the segment had another node. Another node is back with
  its Ethernet segment route (Type 4), its Ethernet A-D routes can come later.
  A ``non-df-drop`` that zebra finds waits for its own port alone: it goes when bgpd
  has said for each EVI there who forwards, and every node that the port has a
  ``bias-drop`` for was back, with one of them at the segment now.
  An outside program that takes out such a drop while zebra starts, just when zebra
  has written one of its own for another node, can make zebra wait the whole minute.
- A tc client of zebra's ZAPI is refused a filter with a preference or a handle
  of these ranges. It is also refused to delete one if what it names can reach a
  filter of zebra's: the preference is in the range or not given, the handle is
  in the range or not given, and the protocol is ``all`` or not given.

zebra does not see XDP and tcx programs, nftables on the bridge or the filters of
a network card. Frames that a program sends directly out of the bond pass no
filter that knows where they came from. A marked frame that leaves the bridge
through another port and gets from there into a routing decision still has its
mark.

The filters need the kernel's ``sch_ingress`` (for ``clsact``), ``cls_flower``,
``cls_fw``, ``act_gact`` and ``act_skbedit`` modules.

.. _evpn-linux-interface-configuration:

Linux Interface Configuration
=============================
The Linux kernel offers several options for configuring netdevices for an
EVPN-VXLAN environment. The following section will include samples of a few
netdev configurations that are compatible with FRR which implement the
environment described above.

Some high-level config considerations:

* The local VTEP-IP should always be set to a reachable IP on the lo device.
* The local VTEP-IP can be either an IPv4 or IPv6 address.
* A node with Ethernet segments uses one local VTEP-IP for all its VXLAN
  devices. The other nodes of a segment keep a flooded frame off it by
  comparing the frame's source address with the one address in the node's
  segment routes, so a frame from another address goes to the segment again.
* An L3VNI should always have an SVI (aka the L3-SVI).
* The L3-SVI must be in the L3VNI's VRF. Zebra keeps an L3VNI whose SVI is in
  another VRF down (``vrf-mismatch``) and logs a warning when the SVI gets
  there.
* An L3-SVI should not be assigned an IP address, link-local or otherwise.

  * IPv6 address autoconfiguration can be disabled via ``addrgenmode none``.

* A bridge with an SVI should have a MAC address of its own, set before hosts
  use it (``ip link set br100 address aa:bb:cc:00:00:64``). Without one the
  kernel gives the bridge the lowest MAC address of its ports, so a port that
  joins or leaves can change it. The kernel then drops every ARP and ND entry
  of the SVI, and zebra withdraws the MAC/IP routes of these hosts until they
  send again.

* An SVI for an L2VNI is only needed for routing (IRB) or ARP/ND suppression.

  * ARP/ND suppression is a kernel function, it is not managed by FRR.
  * ARP/ND suppression is enabled per bridge_slave via ``neigh_suppress``.
  * ARP/ND suppression should only be enabled on vxlan interfaces.
  * IPv4/IPv6 forwarding should be disabled on SVIs not used for routing (IRB).

* Dynamic MAC/VTEP learning should be disabled on VXLAN interfaces used in EVPN.

  * Dynamic MAC learning is a function of the kernel bridge driver, not FRR.
  * Dynamic MAC learning is toggled per bridge_slave via ``learning {on|off}``.
  * Dynamic VTEP learning is a function of the kernel vxlan driver, not FRR.
  * Dynamic VTEP learning is toggled per vxlan interface via ``[no]learning``.

* The VXLAN interfaces should not have a ``remote`` VTEP defined.

  * Remote VTEPs are learned via EVPN, so static VTEPs are unnecessary.

.. _evpn-traditional-bridge-traditional-vxlan-devices:

Traditional Bridges and Traditional VXLAN Devices
-------------------------------------------------
In the traditional bridge model, we use a separate ``bridge`` interface per
MAC-VRF which acts as the SVI for that broadcast domain. A bridge is considered
"traditional" if ``vlan_filtering`` is set to ``0`` (disabled) which indicates
the bridge only has one broadcast domain which does not consider VLAN tags.
Similarly, only one VNI is carried by each "traditional" ``vxlan`` interface.
So in this deployment model, each VXLAN-enabled broadcast domain will have one
traditional vxlan interface enslaved to one traditional bridge.

Bridges created for an L3VNI broadcast domain should only have one member: the
L3VNI vxlan device. Bridges created for an L2VNI broadcast domain generally
have multiple members: the L2VNI vxlan device, plus any host/network ports
where the L2 domain will be carried.

To carry the broadcast domains of multiple traditional bridges over the same
host/network port, a tagged ``vlan`` sub-interface of the port must be created
per broadcast domain. The vlan sub-interfaces would then be enslaved to the
traditional bridge, ensuring that only packets tagged with the expected VID are
associated with the expected broadcast domain.

Do not use this model for a port that is an Ethernet segment (EVPN multihoming):
zebra cannot filter the overlay's broadcast there, see :ref:`evpn-es-filters`.

.. code-block:: shell

   ###################
   ## vxlan vtep-ip ##
   ###################
   ip addr add 100.64.0.1/32 dev lo

   #############################
   ## ip-vrf vrf1 / l3vni 100 ##
   #############################
   ip link add vrf1 type vrf table 1100
   ip link set vrf1 up
   ip link add br100 type bridge
   ip link set br100 master vrf1 addrgenmode none
   ip link set br100 addr aa:bb:cc:00:00:64
   ip link add vni100 type vxlan local 100.64.0.1 dstport 4789 id 100 nolearning
   ip link set vni100 master br100 addrgenmode none
   ip link set vni100 type bridge_slave neigh_suppress on learning off
   ip link set vni100 up
   ip link set br100 up

   #############################
   ## ip-vrf vrf2 / l3vni 200 ##
   #############################
   ip link add vrf2 type vrf table 1200
   ip link set vrf2 up
   ip link add br200 type bridge
   ip link set br200 master vrf2 addrgenmode none
   ip link set br200 addr aa:bb:cc:00:00:c8
   ip link add vni200 type vxlan local 100.64.0.1 dstport 4789 id 200 nolearning
   ip link set vni200 master br200 addrgenmode none
   ip link set vni200 type bridge_slave neigh_suppress on learning off
   ip link set vni200 up
   ip link set br200 up

   #################
   ## ip-vrf vrf3 ##
   #################
   ip link add vrf3 type vrf table 1300
   ip link set vrf3 up

   ###############
   ## l2vni 110 ##
   ###############
   ip link add br10 type bridge
   ip link set br10 master vrf1
   ip link set br10 addr aa:bb:cc:00:00:6e
   ip addr add 10.0.10.1/24 dev br10
   ip addr add 2001:db8:0:10::1/64 dev br10
   ip link add vni110 type vxlan local 100.64.0.1 dstport 4789 id 110 nolearning
   ip link set vni110 master br10 addrgenmode none
   ip link set vni110 type bridge_slave neigh_suppress on learning off
   ip link set vni110 up
   ip link set br10 up

   ###############
   ## l2vni 220 ##
   ###############
   ip link add br20 type bridge
   ip link set br20 master vrf2
   ip link set br20 addr aa:bb:cc:00:00:dc
   ip addr add 10.0.20.1/24 dev br20
   ip addr add 2001:db8:0:20::1/64 dev br20
   ip link add vni220 type vxlan local 100.64.0.1 dstport 4789 id 220 nolearning
   ip link set vni220 master br20 addrgenmode none
   ip link set vni220 type bridge_slave neigh_suppress on learning off
   ip link set vni220 up
   ip link set br20 up

   ###############
   ## l2vni 330 ##
   ###############
   ip link add br30 type bridge
   ip link set br30 master vrf3
   ip link set br30 addr aa:bb:cc:00:01:4a
   ip addr add 10.0.30.1/24 dev br30
   ip addr add 2001:db8:0:30::1/64 dev br30
   ip link add vni330 type vxlan local 100.64.0.1 dstport 4789 id 330 nolearning
   ip link set vni330 master br30 addrgenmode none
   ip link set vni330 type bridge_slave neigh_suppress on learning off
   ip link set vni330 up
   ip link set br30 up

   ###############
   ## l2vni 440 ##
   ###############
   ip link add br40 type bridge
   ip link set br40 addr aa:bb:cc:00:01:b8
   ip addr add 10.0.40.1/24 dev br40
   ip addr add 2001:db8:0:40::1/64 dev br40
   ip link add vni440 type vxlan local 100.64.0.1 dstport 4789 id 440 nolearning
   ip link set vni440 master br40 addrgenmode none
   ip link set vni440 type bridge_slave neigh_suppress on learning off
   ip link set vni440 up
   ip link set br40 up

   ###############
   ## l2vni 550 ##
   ###############
   ip link add br50 type bridge
   ip link set br50 addrgenmode none
   ip link set br50 addr aa:bb:cc:00:02:26
   ip link add vni550 type vxlan local 100.64.0.1 dstport 4789 id 550 nolearning
   ip link set vni550 master br50 addrgenmode none
   ip link set vni550 type bridge_slave neigh_suppress on learning off
   sysctl -w net.ipv4.conf.br50.forwarding=0
   sysctl -w net.ipv6.conf.br50.forwarding=0
   ip link set vni550 up
   ip link set br50 up

   ##################
   ## create vlan subinterface of eth0 for each l2vni vlan and enslave each
   ## subinterface to the corresponding bridge
   ##################
   ip link set eth0 up
   for i in 10 20 30 40 50; do
      ip link add link eth0 name eth0.$i type vlan id $i;
      ip link set eth0.$i master br$i;
      ip link set eth0.$i up;
   done


To begin with, it creates a ``vrf`` interface named "vrf1" that is bound to the
kernel routing table with ID 1100. This will represent the IP-VRF "vrf1" which
we will later allocate an L3VNI for.

.. code-block:: shell

   ip link add vrf1 type vrf table 1100

This block creates a traditional ``bridge`` interface named "br100", binds it to
the VRF named "vrf1", disables IPv6 address autoconfiguration, and statically
defines the MAC address of "br100". This traditional bridge is used for the
L3VNI broadcast domain mapping to VRF "vrf1", i.e. "br100" is vrf1's L3-SVI.

.. code-block:: shell

   ip link add br100 type bridge
   ip link set br100 master vrf1 addrgenmode none
   ip link set br100 addr aa:bb:cc:00:00:64

Here a traditional ``vxlan`` interface is created with the name "vni100" which
uses a VTEP-IP of 100.64.0.1, carries VNI 100, and has Dynamic VTEP learning
disabled. IPv6 address autoconfiguration is disabled for "vni100", then the
interface is enslaved to "br100", ARP/ND suppression is enabled, and Dynamic
MAC Learning is disabled.

.. code-block:: shell

   ip link add vni100 type vxlan local 100.64.0.1 dstport 4789 id 100 nolearning
   ip link set vni100 master br100 addrgenmode none
   ip link set vni100 type bridge_slave neigh_suppress on learning off

This completes the necessary configuration for a VRF and L3VNI.

Here a traditional bridge named "br10" is created. We add "br10" to "vrf1" by
setting "vrf1" as the ``master`` of "br10". It is not necessary to set the SVI
MAC statically, but it is done here for consistency's sake. Since "br10" will
be used for routing, IPv4 and IPv6 addresses are also added to the SVI.

.. code-block:: shell

   ip link add br10 type bridge
   ip link set br10 master vrf1
   ip link set br10 addr aa:bb:cc:00:00:6e
   ip addr add 10.0.10.1/24 dev br10
   ip addr add 2001:db8:0:10::1/64 dev br10

If the SVI will not be used for routing, IP addresses should not be assigned to
the SVI interface and IPv4/IPv6 "forwarding" should be disabled for the SVI via
the appropriate sysctl nodes.

.. code-block:: shell

   sysctl -w net.ipv4.conf.<ifname>.forwarding=0
   sysctl -w net.ipv6.conf.<ifname>.forwarding=0

The following commands create a ``vxlan`` interface for VNI 100. Other than the
VNI, The interface settings are the same for an L2VNI as they are for an L3VNI.

.. code-block:: shell

   ip link add vni110 type vxlan local 100.64.0.1 dstport 4789 id 110 nolearning
   ip link set vni110 master br10 addrgenmode none
   ip link set vni110 type bridge_slave neigh_suppress on learning off

Finally, to limit a traditional bridge's broadcast domain to traffic matching
specific VLAN-IDs, ``vlan`` subinterfaces of a host/network port need to be
set up. This example shows the creation of a VLAN subinterface of "eth0"
matching VID 10 with the name "eth0.10". By enslaving "eth0.10" to "br10"
(instead of "eth0") we ensure that only Ethernet frames ingressing "eth0"
tagged with VID 10 will be associated with the "br10" broadcast domain.

.. code-block:: shell

      ip link add link eth0 name eth0.10 type vlan id 10
      ip link set eth0.10 master br10

If you do not want to restrict the broadcast domain by VLAN-ID, you can skip
the creation of the VLAN subinterfaces and directly enslave "eth0" to "br10".

.. code-block:: shell

      ip link set eth0 master br10

This completes the necessary configuration for an L2VNI.

.. _evpn-vlan-filtering-bridge-single-vxlan-device:

VLAN Filtering Bridge and Single VXLAN Device
---------------------------------------------

In contrast to traditional bridges, each with its own VXLAN device, an EVPN
deployment with a single VXLAN device (SVD) uses a single bridge and a single
VXLAN interface with that bridge as its master. We'll use ``100.64.0.1`` as our
local VTEP endpoint, so add that address to the ``lo`` device.

.. code-block:: shell

   ip addr replace 100.64.0.1 dev lo

Then create our root bridge and VXLAN device. These devices will service all
VNIs, both L2VNIs and L3VNIs included. The bridge must be VLAN aware, i.e.,
``vlan_filtering 1``. It's best to set no default pvid to prevent accidentally
bridging two unrelated networks.

.. code-block:: shell

   ip link add br0 type bridge vlan_filtering 1 vlan_default_pvid 0
   # the key setting for SVD configuration is "external"
   # "vnifilter" isn't strictly necessary but is good practice
   # see above for an explanation of "external" and "vnifilter"
   ip link add vxlan0 type vxlan dstport 4789 local 100.64.0.1 nolearning external vnifilter
   ip link set br0 addrgenmode none
   ip link set vxlan0 addrgenmode none master br0

We will also choose a unique MAC address per VTEP which will be advertised along
with each Type-2 route advertising an IP address, and each Type-5 route. This
is called the ``routermac`` and supports symmetric routing.

.. code-block:: shell

   ip link set br0 address 11:22:33:44:55:66
   ip link set vxlan0 address 11:22:33:44:55:66
   ip link set br0 up
   ip link set vxlan0 up

Lastly, the vlan_tunnel setting allows creation of a mapping between a VNI (global
identifier) and a VLAN (local identifier). To function, this requires the ``external``
setting when creating the VXLAN device.

.. code-block:: shell

   #and the last key setting for SVD here is "vlan_tunnel"
   bridge link set dev vxlan0 vlan_tunnel on neigh_suppress on learning off

And also create our vrfs.

.. code-block:: shell

   #############################
   ## ip-vrf vrf1 / l3vni 100 ##
   #############################
   ip link add vrf1 type vrf table 1100
   ip link set vrf1 up

   #############################
   ## ip-vrf vrf2 / l3vni 200 ##
   #############################
   ip link add vrf2 type vrf table 1200
   ip link set vrf2 up

   #############################
   ## ip-vrf vrf3 / no l3vni  ##
   #############################
   ip link add vrf3 type vrf table 1300
   ip link set vrf3 up

Now we perform the VLAN filtering, the VLAN-VNI binding, and L2VNI to L3VNI
bindings.

.. code-block:: shell

   #############################
   ## ip-vrf vrf1 / l3vni 100 ##
   #############################
   # Choose any arbitrary VLAN for L3VNIs, since it never leaves the device
   # as long as it doesn't collide with another VLAN. It's used solely to
   # bind into a routing table (VRF)
   # vrf1br is often called "L3SVI" (as opposed to "L2SVI", which are
   # mapped to an L2VNI and e.g. used as gateway interfaces for IRB)
   bridge vlan add dev br0 vid 1100 self
   bridge vlan add dev vxlan0 vid 1100
   bridge vni add dev vxlan0 vni 100 # add vni if using vnifilter
   bridge vlan add dev vxlan0 vid 1100 tunnel_info id 100 # map vlan to vni
   ip link add vrf1br link br0 type vlan id 1100 # create vlan on top of bridge
   ip link set vrf1br address 11:22:33:44:55:66 addrgenmode none # set L3VNI devices to routermac and no address
   ip link set vrf1br master vrf1 # bind the device to the correct VRF, no address for L3VNI

   #############################
   ## ip-vrf vrf2 / l3vni 200 ##
   #############################
   bridge vlan add dev br0 vid 1200 self
   bridge vlan add dev vxlan0 vid 1200
   bridge vni add dev vxlan0 vni 200
   bridge vlan add dev vxlan0 vid 1200 tunnel_info id 200
   ip link add vrf2br link br0 type vlan id 1200
   ip link set vrf2br address 11:22:33:44:55:66 addrgenmode none
   ip link set vrf2br master vrf2

   ###############################
   ## ip-vrf vrf3 / no l3vni    ##
   ###############################
   # vrf3 has no L3VNI, so no bridge/vxlan configuration needed

   ip link set vrf1br up
   ip link set vrf2br up

   ###############
   ## l2vni 110 ##
   ###############
   # vlan10 is often called an "L2SVI" because it's mapped to an L2VNI
   # and e.g. used as gateway interface for IRB
   bridge vlan add dev br0 vid 10 self
   bridge vlan add dev vxlan0 vid 10
   bridge vni add dev vxlan0 vni 110
   bridge vlan add dev vxlan0 vid 10 tunnel_info id 110
   ip link add vlan10 link br0 type vlan id 10
   ip link set vlan10 master vrf1 # bind L2VNI to L3VNI (vrf1)
   ip link set vlan10 addr aa:bb:cc:00:00:6e # unique MAC per L2VNI+VTEP combo (or use anycast MAC, see below)
   ip addr add 10.0.10.1/24 dev vlan10 # shared gateway IP per L2VNI, on all VTEPs
   ip addr add 2001:db8:0:10::1/64 dev vlan10
   ip link set vlan10 up

   ###############
   ## l2vni 220 ##
   ###############
   bridge vlan add dev br0 vid 20 self
   bridge vlan add dev vxlan0 vid 20
   bridge vni add dev vxlan0 vni 220
   bridge vlan add dev vxlan0 vid 20 tunnel_info id 220
   ip link add vlan20 link br0 type vlan id 20
   ip link set vlan20 master vrf2 # bind L2VNI to L3VNI (vrf2)
   ip link set vlan20 addr aa:bb:cc:00:00:dc
   ip addr add 10.0.20.1/24 dev vlan20
   ip addr add 2001:db8:0:20::1/64 dev vlan20
   ip link set vlan20 up

   ###############
   ## l2vni 330 ##
   ###############
   bridge vlan add dev br0 vid 30 self
   bridge vlan add dev vxlan0 vid 30
   bridge vni add dev vxlan0 vni 330
   bridge vlan add dev vxlan0 vid 30 tunnel_info id 330
   ip link add vlan30 link br0 type vlan id 30
   ip link set vlan30 master vrf3 # bind L2VNI to vrf3 (no L3VNI)
   ip link set vlan30 addr aa:bb:cc:00:01:4a
   ip addr add 10.0.30.1/24 dev vlan30
   ip addr add 2001:db8:0:30::1/64 dev vlan30
   ip link set vlan30 up

   ###############
   ## l2vni 440 ##
   ###############
   bridge vlan add dev br0 vid 40 self
   bridge vlan add dev vxlan0 vid 40
   bridge vni add dev vxlan0 vni 440
   bridge vlan add dev vxlan0 vid 40 tunnel_info id 440
   ip link add vlan40 link br0 type vlan id 40
   # vlan40 is not enslaved to any VRF, so it's in the default VRF
   ip link set vlan40 addr aa:bb:cc:00:01:b8
   ip addr add 10.0.40.1/24 dev vlan40
   ip addr add 2001:db8:0:40::1/64 dev vlan40
   ip link set vlan40 up

   ###############
   ## l2vni 550 ##
   ###############
   bridge vlan add dev br0 vid 50 self
   bridge vlan add dev vxlan0 vid 50
   bridge vni add dev vxlan0 vni 550
   bridge vlan add dev vxlan0 vid 50 tunnel_info id 550
   ip link add vlan50 link br0 type vlan id 50
   # vlan50 is L2-only (no routing)
   ip link set vlan50 addr aa:bb:cc:00:02:26
   # no IP address for unrouted L2VNI
   sysctl -w net.ipv4.conf.vlan50.forwarding=0
   sysctl -w net.ipv6.conf.vlan50.forwarding=0
   ip link set vlan50 up

Lastly, add your carrier device(s) to the bridge along with the needed
bridge settings. In our case, we will have one device per L2VNI which will
be akin to access ports.

.. code-block:: shell

   ###################################
   ## l2vni 110 / eth10 access port ##
   ###################################
   ip link set eth10 master br0
   bridge vlan add dev eth10 vid 10 pvid untagged

   ###################################
   ## l2vni 220 / eth20 access port ##
   ###################################
   ip link set eth20 master br0
   bridge vlan add dev eth20 vid 20 pvid untagged

   ###################################
   ## l2vni 330 / eth30 access port ##
   ###################################
   ip link set eth30 master br0
   bridge vlan add dev eth30 vid 30 pvid untagged

   ###################################
   ## l2vni 440 / eth40 access port ##
   ###################################
   ip link set eth40 master br0
   bridge vlan add dev eth40 vid 40 pvid untagged

   ###################################
   ## l2vni 550 / eth50 access port ##
   ###################################
   ip link set eth50 master br0
   bridge vlan add dev eth50 vid 50 pvid untagged

You can also use a trunk port if preferred, or any combination of trunk
and access ports.

.. code-block:: shell

   ip link set eth0 master br0
   bridge vlan add dev eth0 vid 10
   bridge vlan add dev eth0 vid 20
   bridge vlan add dev eth0 vid 30
   bridge vlan add dev eth0 vid 40
   bridge vlan add dev eth0 vid 50

This completes device configuration for a single vxlan device.

.. _evpn-anycast-gateways-single-vxlan-device:

Anycast Gateways with Single VXLAN Device
-----------------------------------------

When using anycast gateways, you can use the same MAC address across all VTEPs
for each L2VNI instead of unique MAC addresses. This simplifies configuration
and enables seamless host mobility between VTEPs. To implement anycast gateways:

1. Use the same MAC address for each L2VNI across all VTEPs in the cluster
2. Add a local FDB entry to ensure packets destined to the anycast MAC don't
   traverse the overlay

Here's how to configure L2VNIs with anycast gateways:

.. code-block:: shell

   # Create a macvlan device from L2VNI to serve as anycast gateway
   ip link add vlan10agw link vlan10 type macvlan mode private
   # Example for L2VNI 110 with anycast MAC aa:bb:cc:dd:ee:ff
   ip link set vlan10agw addr aa:bb:cc:dd:ee:ff  # same MAC on all VTEPs
   ip addr add 10.0.10.1/24 dev vlan10agw
   ip addr add 2001:db8:0:10::1/64 dev vlan10agw

   # You may set unique address(es) on the L2VNI if it needs to be reachable in the overlay
   ip addr add 10.0.0.10/32 dev vlan10
   
   # Critical: add local FDB entry to prevent anycast MAC from going over overlay
   bridge fdb add aa:bb:cc:dd:ee:ff dev br0 self local
   
   ip link set vlan10agw up

Repeat this pattern for all L2VNIs using anycast gateways. The key differences
from the non-anycast configuration are:

* For each L2VNI, create a macvlan device which uses the same MAC address across all VTEPs
* Each VTEP must have a local FDB entry for the anycast MAC
* No risk of duplicate address detection (DAD) issues

This approach is recommended for most EVPN deployments as it simplifies
configuration management and improves host mobility.

Displaying EVPN information
---------------------------

BGP EVPN NLRI (including per-neighbor ``show bgp l2vpn evpn neighbors … routes``
with optional ``json`` and ``json brief``) is documented in the BGP chapter,
:ref:`bgp`.

.. clicmd:: show evpn es [NAME|detail] [json]

   Display the Ethernet segments. An all-active one of this node has
   ``unknownUnicastFilter`` (:ref:`evpn-unknown-unicast`). With an ESI or ``detail`` a
   segment of this node has ``bumFilter``, what is known of its broadcast filters
   (:ref:`evpn-es-filters`):

   - ``state``: ``enforced`` when the last look at each device of the segment
     showed exactly the filters it needs, ``none`` when it needs none because its
     frames reach no VXLAN device, by the port or by a sub-interface of it,
     ``in progress`` when something has changed, is not known or was not looked at
     yet, ``not enforced``, also for a port in bypass whose frames reach a VXLAN
     device, and ``unknown``, when a device cannot be read or a filter of
     somebody else is at one of the hooks.
   - ``reason``: why, the one that gives the state first. Null for ``enforced``,
     unless a VLAN stays closed for good: that of a sub-interface of the port of a
     single-active segment.
   - ``seenFrom`` and ``seenTo``: when the last look at the devices began and
     ended, null before the first.
   - ``backend``: ``tc``.
   - ``dfReason``: why this node has its role: ``elected`` when bgpd has said for
     each EVI who forwards, ``no word of bgpd`` before, ``no EVI`` when none is
     announced, ``down`` or ``bypass``. An EVI of the port that is not announced,
     as when its SVI is in the VRF of another tenant, is closed for the BUM
     traffic of the overlay.
   - ``splitHorizonVteps``: the other nodes of the segment, and the ``index``
     each has in the mark, null for none.
   - ``openWithoutFiltersFor``: there only when the port lets broadcast of the
     overlay out and a filter for what this node sends is missing.
   - ``closedWithoutFiltersFor``, ``closedSince``: there only when a port that was
     closed stays so until the filters for this node are there. Null for the node when
     the segment has more nodes than can be filtered.
   - ``devices``: the devices the state is about, with ``ifindex`` and the
     ``incarnation`` of ``show evpn device``.

   A single-active segment has ``mayOpen``, false while none of its VLANs may be open
   here, and ``mayNotOpenReason`` then (:ref:`evpn-single-active-ports`): ``no neighbor
   holds this node``, ``bgpd does not answer since 7 s``, ``bgpd is gone``, ``no sign of
   bgpd`` or ``evpn-closed.tc cannot be written`` or ``read``, each of the last ones with the error.

   A port-active segment has ``portActive`` true, ``hostSignal``: ``none``,
   ``lacp-out-of-sync`` or ``links-down``, ``canServe``: bgpd announces the segment by it,
   and ``portShared``: a node of the segment does not say the port mode. ``portSharedKept`` is
   there when bgpd said that before it ended, or before the link was down, and has said nothing
   since: the signal to the host goes by it still, a link that comes up does not. While a bond that
   speaks LACP has a link there is ``hostSpeaksLacp``, false if nobody answers, and none when
   the kernel did not say it of a member
   (:ref:`evpn-port-active-segments`). ``waitsForLacp`` is there while the node waits to be
   announced, until it and the host hear each other.

   ``vteps`` has the other nodes that bgpd knows from their Ethernet segment
   route (Type 4) or their Ethernet A-D routes (Type 1). One with ``esRoute``, or
   ``es-route`` in the text, has sent the first and takes part in the election of the
   DF, ``show bgp l2vpn evpn es`` has what it says for that. One without
   ``nexthopId``, ``nh: 0`` in the text, has sent no Ethernet A-D route that is in
   use here yet: no MAC of the segment is sent to it. While bgpd is in the wait of a
   graceful restart the ``nexthopId`` from before stays, until bgpd knows whether the
   node is a next hop or the restart ends.

   ``redundancyMode`` is what the other nodes say of the segment:
   ``single-active`` when at least one of them says that one node alone forwards,
   else ``all-active``. The MACs behind the network then go to one node.
   ``forwarders`` has an entry for each way they go: ``to`` is the node the frames
   are for, ``then`` the one that is next when that node leaves the segment,
   ``vtep`` the node they are to go to now, ``nexthopGroup`` the group of these
   MACs and ``macCount`` their number. ``vtepInUse`` is false, ``(wanted)`` in the
   text, until the kernel's group has that node and no other. ``answer`` is
   ``to``, ``then``, ``only-other`` when neither of the two is in the segment and
   one other node is, or ``none``: frames are flooded then, because nothing says
   which of the others forwards. Which node a MAC is for is told with ``show bgp l2vpn evpn es-evi``.

   ``nexthopGroup`` is the number of the kernel's nexthop group for the MACs of the
   segment, 0 while it has none, and ``nexthopGroupState`` says what became of it.
   Each of ``forwarders`` has the same of its own group. ``state`` is one of:

   - ``stands``: the kernel has the group with the nodes that zebra wants, the first
     ten by their address.
   - ``waiting``: the kernel has not answered yet.
   - ``kept``: the kernel refused the change, ``errno`` and ``error`` say why. The
     group has those of its nodes from before that are still in the segment. Nodes
     with addresses of both families in one segment end here.
   - ``refused``: the kernel refused the group, and there is no node from before.
     Frames to the MACs are flooded.
   - ``inTheWay``: another program has something else at that number. zebra takes it
     away and writes its own.
   - ``notKnown``: the kernel gave no clear answer.
   - ``noKernel``: another dataplane has the group in the kernel's place.
   - ``asleep``: zebra wants the group no more, and it ends once no entry of a MAC
     leads to it.
   - ``none``: zebra has no group for the segment, because no other node is a next
     hop for it.

   ``answeredSecondsAgo`` is the time since the last answer. What the kernel did
   not take is tried again, ``nextTryMsecs`` says when.

   A segment that is configured and not attached is shown too, with its ``name``
   and ``attachmentState``, whether other nodes have it or not. In the list its
   row has the configured interface, and the attachment state as ``State``.

   ``redirect`` is ``not enforced``: the kernel does not send the frames of a
   port that goes down to the segment's other nodes by itself. Zebra does it, MAC
   by MAC: the entry of a MAC that another node has too leads to the segment's
   nexthop group until the port is back.

.. clicmd:: show evpn l2-nh [json]

   Display the next hops of Ethernet segments, one for each node that is in at
   least one: ``vtep``, the number ``nhId`` of the kernel's next hop, and ``refCnt``,
   the number of segments the node is in. ``namedBy`` is the number of nexthop
   groups that have it. ``installed`` is true when the kernel had it at its last
   answer, and ``nexthopState`` is as ``nexthopGroupState`` of ``show evpn es``,
   without ``kept``.

.. clicmd:: show bgp l2vpn evpn es-lease [json]

   Display how long a neighbor is certain to hold this node, for the ports of
   single-active Ethernet segments. Another node of a segment takes a VLAN 3 s
   after its last path to this node is gone without a goodbye, so the port is open only while bgpd
   knows that a neighbor has the routes of this node.

   - ``running``: a local segment is single-active. Else nothing is published.
   - ``held`` and ``heldForMsecs``, or ``heldWithoutEnd`` with a hold time of 0. The
     end is the hold time behind the last KEEPALIVE or UPDATE that a neighbor has
     acknowledged, the latest one of all neighbors.
   - ``neighbors``: those whose sessions count. They are up with L2VPN EVPN, are in
     the instance that runs EVPN, have the first routes of this node, and their
     address is not known as down. ``messageAgeMsecs`` is the age of the last
     message that the neighbor has. ``deaf``: its EVPN routes are ignored since a
     malformed one, it holds this node all the same.
   - ``breaks`` counts the moments since the start of bgpd from which no neighbor was
     certain to hold this node, and ``lastBreak`` says why. After one the ports close
     and are asked for anew, also when a neighbor is back at once.
   - ``fileError``: why zebra cannot be told. All these ports are closed then.

   It is certain when all route reflectors of the nodes of a segment give out the
   same routes. With different ones a node can lose the routes of this one while
   another reflector still holds it, and two nodes forward.

   The port is closed before another node opens when one thing fails: a line, a
   neighbor, bgpd or zebra. Two nodes can forward for a time in these cases:

   - bgpd and zebra are killed at the same moment: until the stop script or a new
     zebra closes the ports.
   - The machine sleeps for longer than the hold time: until zebra has looked
     once behind its return.
   - BFD tells a neighbor much earlier than this node that they have lost each other,
     see :ref:`evpn-single-active-ports`.
   - bgpd and zebra both hang, seen with a hold time of 3 s: until zebra goes on or
     is ended.

.. clicmd:: show evpn es-filter [json]

   Display what zebra has seen of the filters of the Ethernet segments at its
   last look, from ``seenFrom`` to ``seenTo``.

   - ``start``: ``over``, or what zebra still waits for before it takes out the
     filters of an earlier run.
   - ``devices``: each device it looks at. ``look`` is ``good``, ``no such
     device`` or an error, then with ``failedSince``. ``qdisc`` is ``clsact``,
     ``ingress`` or ``none``. ``filters`` are those at the places of zebra's, each
     with its ``purpose`` and whether it is ``asWritten``, and ``matchedFrames`` at that
     for unknown unicast (:ref:`evpn-unknown-unicast`). ``others`` are the first
     16 filters of others, and ``othersCount`` is the number of all.
     ``sharedBlocks`` names the hooks with a shared block. ``heldUntil``: no write
     is tried before.
   - ``markersWithoutClear``: the devices whose frames get a mark that is not
     cleared at the bridge device. The routing can see it.
   - ``indexes``: the nodes with an index, and since when it is no longer used
     (``freeSince``, null while it is).
   - ``noSegment``: the interfaces with the configuration of a segment that have
     none, because they are no bond and cannot be its port without one.

.. clicmd:: show evpn mac vni (1-16777215) detail [json]

   Display detailed information about MAC addresses for
   a specified VNI.

.. clicmd:: show evpn mac vni (1-16777215) mac X:X:X:X:X:X [json]

   Display one MAC address of a VNI. ``forwardingVtep`` is the node that the
   frames for a MAC of a single-active Ethernet segment are to go to.
   ``forwardingVtepInUse`` is false, ``wanted`` in the text, until the kernel's
   nexthop group has that node and no other. ``forwardingReason`` says why it is
   that one: it says that it is the ``primary`` or the ``backup`` of the VNI, it
   is the ``reporter`` of the MAC, or it is the ``only-other`` one while the reporter has left the segment.

   ``bgpRoute`` is the route without an IP address that BGP selected for the MAC: the
   ``vtep`` that sent it, its Ethernet segment ``esi`` if it has one, and its sequence
   number ``mmSeqNum``. It is not there if no other node has the MAC, or if the
   others announce it with IP addresses alone.
   zebra keeps the route also while something else on this node has the MAC. Then
   ``inForce`` is false, and ``reason`` says why:

   - ``host``: a host with the MAC is at a port of this node, and it was heard later
     than the route's. When the host is gone the route is in force at once.
   - ``ownMac``: the MAC is one of this node's own, for example that of a gateway
     set.
   - ``staticOnSegment``: the other node has the MAC as a static one, on an
     Ethernet segment that this node is on too. It says nothing about the host
     here.
   - ``segmentNotReady``: the route is of an Ethernet segment of this node that
     BGP has not taken up yet.
   - ``waiting``: nobody has the MAC, and the route is in force when BGP says it
     again, for example after a restart of bgpd.

   A MAC behind the network has two entries in the kernel, one in the bridge
   and one in the VXLAN device, which names the VTEP or the nexthop group of an
   Ethernet segment. ``vxlanRow`` says what became of the device's, and
   ``bridgeRow`` of the bridge's:

   - ``stands``: the kernel has the entry that zebra wants.
   - ``waiting``: the kernel has not answered yet.
   - ``refused``: the kernel does not take the entry, ``errno`` and ``error``
     say why. Frames to the MAC are flooded.
   - ``notKnown``: the kernel gave no clear answer.
   - ``noKernel``: another dataplane has the entry in the kernel's place.
   - ``asleep``: the bridge filters by VLAN and the entry has none, so no frame
     finds it. zebra leaves it as it is.
   - ``none``: zebra has nothing to write. The MAC is on this node, it is a
     duplicate that is frozen, or its segment has no VTEP. The bridge has none of
     zebra's either if the device's was refused.

   Of the bridge's entry alone:

   - ``localRow``: the bridge or a device on it has the MAC as its own address.
     That entry stays.
   - ``noSuchPlace``: the port takes no entry, because it is down, has left the
     bridge or is not in the VLAN. ``errno`` and ``error`` say what the kernel
     answered.
   - ``left``: the entry in the kernel is not zebra's, and zebra wants none.
   - ``ownEntry``: the entry is the bridge's own, for a gateway set that this node
     serves.

   ``gatewayEntry`` is there while a ``vrrp`` or ``external-vrrp`` set of this node
   has a say about the bridge's entry of the MAC. ``asked`` is ``on`` while the
   bridge is to have the MAC as its own, ``off`` while it is not, and ``nothing``
   before the set's first word, ``askedSecondsAgo`` says since when. ``waiting`` is
   there while an earlier step of the set has no answer: nothing is written for the
   set then. ``kernel`` is ``in``, ``out`` or ``unknown``, the last while an answer is
   out, ``errno`` and ``error`` say why the kernel did not take the entry.

   The bridge's entry of a MAC that a peer of an Ethernet segment has too is on
   the segment's port, and its ``bridgeRow`` says ``stands``. While that port is
   down, or not in the bridge or the VLAN, the entry is on the VXLAN port, and the
   one of the VXLAN device leads to the segment's nexthop group. If no other node
   of the segment is known, or the kernel does not have the group, both say
   ``none`` and the frames are flooded. The MAC is inactive until its host sends
   a frame at the port again.

   A host that the bridge has learned itself has ``none`` as its ``bridgeRow``.

   A write that was refused, met a local entry or has no clear answer is tried
   again, at first after 200 ms and later every 10 seconds, and ``nextTryMsecs`` says when.
   The first refusal of a kind is a warning in the log.

   ``numVxlanRowsOpen`` of ``show evpn mac vni (1-16777215) json`` is the
   number of entries that do not stand.

.. clicmd:: show evpn arp-cache vni (1-16777215) ip <A.B.C.D|X:X::X:X> [json]

   Display one IP address of a VNI. The kernel has one neighbor entry for it on
   the SVI of the VNI: the bridge's VLAN device, or the bridge itself if it does
   not filter by VLAN. zebra writes the entry of a host behind the network and
   the one of a host that a peer of an Ethernet segment has too. The entry of
   any other host is the kernel's own. For the address of a gateway set of this
   node the kernel has none. ``kernelRow`` says what became of the entry:

   - ``stands``: the kernel has the entry that zebra wants.
   - ``waiting``: the kernel has not answered yet.
   - ``refused``: the kernel does not take the entry, ``errno`` and ``error``
     say why. It refuses every IPv6 address while IPv6 is disabled on the SVI or
     its MTU is below 1280. The kernel resolves the address itself then, over
     the bridge.
   - ``notKnown``: the kernel gave no clear answer.
   - ``noKernel``: another dataplane has the entry in the kernel's place.
   - ``left``: the entry in the kernel is not zebra's, and zebra wants none.
   - ``asleep``: an earlier zebra has left an entry that no route names yet. It
     stays until a route names the address, at most for the time of zebra's
     option ``--graceful_restart``, or for 120 seconds without it.
   - ``none``: zebra has nothing to write. The host is on this node alone, the
     address is a duplicate that is frozen, or the VNI has no SVI.

   An entry that was refused or has no clear answer is tried again, at first
   after 200 ms and later every 10 seconds, and ``nextTryMsecs`` says when. The
   first refusal of a kind is a warning in the log.

.. clicmd:: show evpn vni [json]

   Display every VNI that a bridge domain (``L2``) or a tenant (``L3``) of
   ``frr-services`` declares, also one that has no instance and also while EVPN is
   off. The last column is ``Up`` or the reason why the VNI is down. In JSON each VNI
   has ``state`` (``Up`` or ``Down``), ``downReason`` while it is down, and
   ``instance``: whether zebra has made one for it. Without an instance there are no
   MACs, no neighbors and no VTEPs, and the entry has its state alone, with
   ``ambiguousVxlanIntfs`` if several devices carry the VNI.

   The reason is the first one that holds, the same here, in ``show evpn vni VNI``, in
   ``show evpn vni detail``, in ``show evpn domain`` and in the read-only leaf
   ``instance-state`` of the bridge domain or of the tenant in the services tree. Next to
   those of ``show vrf vni`` there are two for a VNI without an instance:

   - ``starting``: zebra has not read the kernel yet, or it makes the instance with its
     first read over this underlay, which is still to come.
   - ``no-instance``: zebra knows no reason. This is a defect.

   An L2VNI has no instance for ``evpn-disabled``, ``transport-disabled``,
   ``ambiguous`` and ``no-vxlan-device`` either. An L3VNI keeps its instance.

.. clicmd:: show evpn vni detail [json]

   Display each of these VNIs as ``show evpn vni VNI`` does.

.. clicmd:: show evpn vni (1-16777215) [json]

   Display one L2VNI or L3VNI: its VXLAN device, bridge, SVI and tenant, and
   from which address it sends.

   What bgpd, PIM, the router MACs and the Ethernet segments were given of the
   VXLAN device is ``vtepIp`` and ``mcastGroup`` of an L2VNI and
   ``localVtepIp`` of an L3VNI. It follows the device's local address and
   group. A message of the kernel that brings a new address and a new bridge
   is taken as a whole: until zebra knows the bridge, the VNI keeps what it was
   given before, and one that came meanwhile is down with the reason
   ``bridge-unsettled``.

   ``state`` is ``Up`` while the VNI serves, else ``Down`` with ``downReason``.
   The reasons are those of ``show vrf vni``, but an L2VNI serves without an SVI
   too, and on one that is down. With ``vlan-claimed-twice`` it is other L2VNIs
   that have the VLAN, an L3VNI on it does not count. ``vrf-mismatch`` of an
   L2VNI: the SVI is up in a VRF that is neither that of its vpls nor the default
   one, or for longer than 10 seconds in the default one while the VRF of its
   vpls is there. bgpd has an L2VNI exactly while it is ``Up``.

   ``floodRow`` of a VTEP in ``remoteVteps`` says what became of the flood entry that
   sends the VNI's broadcast to it: ``stands``, ``waiting``, ``refused`` with ``errno``
   and ``error``, or ``none`` if zebra wants none, because the VTEP's type-3 route or
   the VNI's ``flooding`` asks for none or a MAC route alone names the VTEP. A refused
   one is tried again as in ``show evpn arp-cache``, for example until a device with a
   limit of entries has room.

   ``ownedMacs`` of an L2VNI has the MACs that are this node's in its bridge
   domain, each with the ``interface`` that has it: the bridge, its ports, the
   SVI and the macvlans on that. A peer's route for one of them is refused.

   ``endpoint`` is what the kernel's devices say now. The command only reads
   it, nothing in zebra acts on what it shows.

   - ``device``: the VXLAN device, or ``noDeviceReason`` if there is none.
   - ``source``, ``udpPort`` and ``group``: the local address, the
     destination port and the multicast group. Each has a state beside it
     (``sourceState``, ``udpPortState``, ``groupState``): ``set``, ``none``
     or ``unknown`` where the kernel's message did not say or could not be
     read. The value is left out unless it is set. A device whose address is
     unknown keeps the last one in its routes. A unicast remote is no group,
     and an L3VNI has none.
   - ``link`` and ``linkIfindex``: the lower link of the device, with its
     ``linkState``: ``found``, ``none``, ``unseen`` (zebra has no device of
     that index yet), ``unknown`` or ``otherNamespace``.
   - ``underlayVrf``: the VRF in which the tunnel's packets are looked up,
     the one the lower link is in, also through a bridge or a bond. Without a
     lower link it is the default VRF, whichever VRF the VXLAN device is in.
     Left out if it is not known.
   - ``declaredUnderlayVrf``: the ``underlay-vrf`` of the domain, left out
     without one.
   - ``underlay``: ``match``, ``mismatch``, ``unknown`` (one of the two is not
     known, or the declared VRF is not active) or ``notDeclared``. A mismatch
     changes nothing: the VNI stays announced, and its packets leave in
     ``underlayVrf``.

   The kernel reads the VRF of the lower link when the VXLAN device goes up.
   After a move of the lower link into another VRF, or another lower link,
   the device has to go down and up. Until then the tunnel stays where it was,
   while the show already has the VRF of now.

.. clicmd:: show evpn [json]

   Display how many VNIs are declared, whether they are up or not (``show evpn
   vni``), and while EVPN is on zebra's global EVPN settings and with them ``leftoverRows``, the search for forwarding entries that
   no node announces:

   - ``startOver``: whether zebra's start is over. Before that
     ``startEndsInSeconds`` says when it is, and nothing is searched for.
   - ``look``: ``waits`` for the end of the start, ``reads`` all entries of the
     kernel, ``pauses`` between two reads, or is ``over``. It begins again when a
     VNI gets its device or its VLAN, or a bridge switches its VLAN filtering.
   - ``wholeReads``: the reads that were whole since it last began. The last one
     found nothing new, or it was the fourth.
   - ``found``: the MACs with such entries since zebra started, also those whose
     host is at this node now. zebra deletes the entries.

   - ``floodUnknown``: the flood entries to one address on VXLAN devices that no
     zebra is known to have written, as the last whole read found them:
     ``count``, and ``rows`` with ``interface``, ``vni`` and ``vtep`` of the first
     100. zebra leaves them alone. While EVPN is off ``leftoverRows`` is shown only
     if there are such entries.

   The search is for the VNIs that zebra serves, and for those that ended since
   it started. If a VNI leaves the configuration or gets another VLAN while
   zebra is down, the entries of before stay until the VXLAN device goes: the
   kernel does not say who wrote them, so zebra leaves them alone.

   and ``hostReads``, the reads for the hosts that are on a bridge when a VNI
   starts there:

   - ``asked``: how often a VNI wanted them since zebra started: when it comes
     up, or gets another bridge or VLAN.
   - ``bridgeReads``: the reads that took. The kernel gives the forwarding table
     of a whole bridge only, so all VNIs that wait share one.
   - ``bridgesWaiting``: the bridges that are read now.

   Then, also while EVPN is off, the VNIs that nobody declares: a VXLAN
   device of the kernel carries them, and no bridge domain and no tenant of
   ``frr-services`` names them. zebra makes no instance for such a VNI and
   bgpd hears nothing of it.

   - ``Undeclared VNIs`` (``undeclaredVnis``): each VNI (``vni``) with the
     VXLAN devices that carry it (``devices``). The text has at most 32 of
     them, the JSON all. A device for one VNI carries it whether it is up and in
     a bridge or not. A device that takes the VNI from each packet's metadata
     carries the VNIs that are mapped to a VLAN of its bridge port, as zebra has
     last seen them (``show evpn device``), and none while it is in no bridge.
     A VNI that is only in its VNI filter is not listed.
   - ``VXLAN devices whose VNIs are not known`` (``undeclaredUnknownDevices``):
     zebra has not read their VLANs yet, or cannot. Their VNIs are not in the
     list.
   - Before mgmtd's first configuration is applied there is no list. The
     reason is shown in its place (``undeclaredVnisReason``).

   A VNI is declared also while the domain's transport is disabled or its
   instance is down for another reason, see ``show evpn domain``. Without a
   domain every VNI is in the list.

   The same list is the read-only list ``undeclared-vni`` of the services
   tree, without the devices that are not known.

   With a domain declared, a VNI that stays in the list for ten seconds is
   named once in a warning in zebra's log. It is named again when it was
   declared in between and is no longer, and by a new zebra. A VNI that goes and
   comes back is not.

.. clicmd:: show evpn domain [json]

   Display zebra's EVPN domain of ``frr-services``, the EVPN instances it
   declares and why each is not live. The command only reads; nothing in
   zebra acts on what it shows.

   The domain is ``on`` while an EVPN VRF is selected, or ``off`` with the
   reason, the first of ``no domain``, ``zebra is starting`` (it
   has not read the kernel yet), ``underlay VRF not active``, ``underlay VRF not found by
   its id`` (another VRF has the same ID), ``underlay VRF not taken up yet``.
   The selection follows the underlay VRF at the end of zebra's start, at
   every commit of the services, at every VRF that becomes active or inactive
   and when bgpd asks for everything, which it does when it connects. No bgpd
   is needed for it. A VRF device that gets another name is a VRF that ends
   and another one that starts (:ref:`zebra-vrf-renamed`): EVPN ends with the
   underlay's name and starts with it, and so does the L3VNI of a tenant. A VRF that is
   not found by its ID is also named once in a warning in zebra's log.
   Beside it: the transport's admin-state, the underlay VRF, whether bgpd is connected, and the EVPN
   VRF (``evpnVrf``): ``none``, ``not listed`` (zebra holds an EVPN VRF that
   is in no VRF list, the domain's state is then ``unknown``), or the VRF
   that holds it, with its ID and whether it is the underlay. The VNIs whose
   tunnels run in another VRF than the underlay are named
   (``underlayMismatch``), see ``endpoint`` in ``show evpn vni``.

   Each declared instance (``instances``) is listed by its kind (``L2``, a
   vpls in the domain with a VNI, or ``L3``, a vrf entry's L3VNI), domain and
   entry, with its VNI, tenant, Linux VRF and incarnation. A vpls without
   ``vrf`` has no tenant and no Linux VRF: both are left out (in JSON the keys
   ``tenant`` and ``linuxVrf``). An instance that has a VXLAN endpoint
   (:ref:`evpn-vxlan-endpoints`) shows it with its name, address and port
   (``endpoint`` with ``name``, ``sourceAddress``, ``udpPort`` and, where one is
   written, ``routerMac``). The incarnation
   is a number that changes exactly when the VNI or the tenant changes or
   the instance is declared anew, a change of the Linux VRF keeps it. The
   state is ``live``, or ``pending`` with the reason (``reason``) that ``show evpn
   vni`` has. ``ambiguous`` comes with the number of devices that carry the VNI
   (``carriers``), and ``no-vrf`` with what is wrong with the VRF (``detail``): ``Linux
   VRF not active``, ``Linux VRF not found by its id`` (another VRF has the same ID) or
   ``Linux VRF not taken up yet`` (as for the underlay). Live is a local
   state: it says nothing about what bgpd has. An L2 instance also shows
   ``readyForBgp`` (the instance's ready flag as it holds it) and
   ``tenantVrf``: ``not compared`` without a tenant, an instance or a tenant
   VRF with an ID, else ``same`` or ``different`` for the VRF the instance
   holds (``instanceVrf``, the default VRF without an SVI). zebra holds no
   instance that is not listed here.

   The read-only leaf ``evpn-state`` of the domain in the services tree has the
   domain's state: ``up``, ``starting``, ``underlay-vrf-not-active``,
   ``underlay-vrf-not-found``, ``underlay-vrf-not-taken-up`` or, while the VRF
   that EVPN runs in goes, ``underlay-vrf-not-listed``.

.. clicmd:: show evpn device [json]

   Display zebra's record of every kernel device of its namespace, by
   index. The command only reads; nothing in zebra acts on a record or on what
   was seen of a port.

   A record is made by the first link message zebra takes for an index and
   ends with the next delete of that index. Its ``incarnation`` is a number
   given at the make and never given again, so a device deleted and made
   again at the same index has another incarnation; a rename, a change of
   kind, flags, link or master keeps it. ``madeAtStartup`` says the make
   came from zebra's start dump. The facts are those of the last link
   message: ``name``, ``kind`` (zebra's, ``other`` for a kind zebra does
   not know), ``slaveType``, ``flags`` (the link flags as hex), ``up``,
   ``running`` and ``lowerLink`` with its ``state``: ``none``, ``index``
   (with its ``ifindex``), ``unknown`` (the kind holds its link in its own
   data, which zebra did not read) or ``otherNamespace``.

   What the message says of the device's address and of its kind's own data
   follows. A fact is a value, null where the message says that there is
   none, or the word ``unknown`` where it does not say or cannot be read. A
   message that no longer says a fact makes it unknown again.

   - every device: ``mac``, its Ethernet address.
   - a VLAN device: ``vlanId``.
   - a bridge: ``vlanFiltering``, true or false.
   - a VXLAN device: ``vxlanMode``, ``perVni`` for a device that carries the
     one VNI of its own data or ``single`` for one that takes the VNI from
     each packet's metadata, ``vni`` and ``remoteAddress`` of a ``perVni``
     device (null for a ``single`` one), ``sourceAddress`` and ``udpPort``,
     the destination port. ``remoteAddress`` is the IPv4 remote, multicast or
     unicast, and null too for a device whose remote is an IPv6 address.

   ``master`` is null without a master, else its ``ifindex`` and its
   ``state``: ``unseen`` (no record held that index when the device named
   it), ``lost`` (that index was deleted before a record came) or
   ``bound`` with the ``incarnation`` of the master's record and ``live``,
   false when that record has ended. ``attachment`` is a number that
   changes exactly when a message changes the master, its state from the
   message or its incarnation.

   A VXLAN device has ``port``, its VLANs as zebra has last seen them. zebra
   asks the kernel for them twice in a row and takes an answer only if both
   reads say the same. A message of the kernel about the port makes zebra ask
   soon, and without one every port is asked again after 30 seconds: the state
   of a VLAN on a bridge with several spanning trees changes without a message.
   What is shown is what was seen at that time. It is no proof of what the
   kernel has now.

   - ``standing``: ``current`` for a port of a bridge, ``none`` for a device in
     no bridge, ``waiting`` while zebra has no record of the bridge,
     ``ended`` when the bridge the port was in is gone, ``contradiction`` when
     its master is no bridge, ``refused`` when zebra has no number left for a
     new attachment.
   - ``seen``, false before the first answer that was taken, and
     ``seenMsecAgo``, the age of what is shown.
   - ``pvid``, null for none, and ``vlans``: ranges from ``vlan`` to ``end``
     with the ``vni`` of the first VLAN (the others follow it, null for no
     VNI) and the ``state`` ``forwarding``, ``blocking``, ``other`` or
     ``unknown``. Both are null before the first answer.
   - ``askedAgain``: null, or since when (``msecAgo``) and ``why`` zebra has a
     reason to doubt what it shows: a message since then, or an answer that was
     not taken.
   - ``unreadable``: null, or how many answers since the last one that was
     taken could not be read (``count``) and ``what`` was wrong with the last
     one. A VLAN with the tunnel ID 0 or one above 16777215 does that: the
     kernel takes them, but they are no VNI. The port stays as last seen until
     that VLAN is gone.
   - ``error``: null, or the kernel's error if the last answer was one.

   ``counters`` holds the messages taken by ``classes`` (``made``,
   ``ended``, ``attachment``, ``kind``, ``renamed``, ``updated``,
   ``unchanged``, ``unknownDelete``, ``ignored`` for another family or an
   update, ``invalid``, ``exhausted``, ``refused`` after zebra's end), the
   ``changes`` per fact, the ``families`` per operation, and the unseen
   masters ``resolved`` and ``lost`` with the ``resolverVisits``.

   The text output has the same facts, one line per device with the lines of
   its port below it, and the counters by the same names below the devices.

.. clicmd:: show vrf [<NAME$vrf_name|all$vrf_all>] vni [json]

   Displays VRF to L3VNI mapping. It also displays L3VNI associated
   router-mac, svi interface and vxlan interface, and for an L3VNI that is
   down the reason (JSON key ``downReason``, also in ``show evpn vni``):
   ``evpn-disabled``, ``transport-disabled`` (the domain's VXLAN transport
   is disabled), ``no-vrf`` (no VRF of the name is active, or its ID leads to
   another one), ``ambiguous``, ``no-vxlan-device``,
   ``link-other-namespace`` (the lower link of the VXLAN device is in another
   network namespace), ``endpoint-address``, ``endpoint-port`` or
   ``endpoint-unread`` (the device does not have the local address or the UDP
   port of the endpoint of the instance, or zebra could not read them, see
   :ref:`evpn-vxlan-endpoints`), ``vxlan-device-down``, ``no-bridge`` (the VXLAN device is
   no port of a bridge), ``vlan-blocked`` (the bridge filters by VLAN and the
   kernel has the VNI's VLAN on the VXLAN device's port in any state but
   forwarding, as with a spanning tree per VLAN: it stays down until the
   kernel forwards the VLAN again), ``no-vlan`` (the bridge filters by VLAN and
   the device has none for the VNI, or a single VXLAN device is in a bridge
   that does not filter: no frame leaves it), ``vlan-claimed-twice`` (another
   L3VNI has the same VLAN, see below), ``no-svi`` (no SVI on the
   device's bridge and VLAN), ``svi-down``, ``vrf-mismatch`` (the SVI is in
   another VRF) or
   ``bridge-unsettled`` (the VXLAN device was bound while its last message
   names a bridge that zebra does not know yet, or did not take yet). It is the
   first of these that applies, in this order. Of several SVIs in the VLAN the
   L3VNI has one that is up in its VRF, of several MAC-VLANs on that one that
   is up, each time the one with the lowest interface index.

   A VNI that two or more VXLAN devices carry (Linux allows this on
   different UDP ports) is bound to none of them: zebra takes it down as if
   its device were gone, logs a warning and shows it with the reason
   ``ambiguous`` and all the devices in ``ambiguousVxlanIntfs`` (``show
   evpn vni`` shows an L2VNI so too, alone and in the list of all VNIs,
   where it is configured). When one device is left, the VNI comes up on it
   as on a new device. No device is preferred.

   A VLAN of a bridge has at most one L2VNI and one L3VNI, and a bridge that
   does not filter by VLAN is one VLAN as a whole: the kernel mixes the frames
   of two VNIs of one kind there. When a second one comes, the first one goes
   on for 10 seconds, long enough for a device that is on the default VLAN
   until it gets its own. After that all of them are down with the reason
   ``vlan-claimed-twice`` and a warning in the log names them. The last one
   that is left comes up at once. Of several that come at the same time, or
   that are there when zebra starts, none is up. A VNI counts here while it is
   configured, its VXLAN device is up in the bridge and the VLAN is
   forwarded, also when it has no usable SVI.

   Such a VNI has ``claimedBy`` in the JSON output, here and in ``show evpn
   vni``: the other VNIs of its kind on the VLAN, each with ``vni`` and
   ``vxlanIf``. The one that still goes on has ``contestedSeconds`` beside it,
   the time since the second one came.
   User can get that information as JSON format when ``json`` keyword
   at the end of cli is presented.

   .. code-block:: frr

      tor2# show vrf vni
      VRF                                   VNI        VxLAN IF             L3-SVI               State Rmac               Down Reason
      sym_1                                 9288       vxlan21              vlan210_l3           Up    21:31:36:ff:ff:20  -
      sym_2                                 9289       vxlan21              vlan210_l3           Up    21:31:36:ff:ff:20  -
      sym_3                                 9290       vxlan21              vlan211_l3           Down  21:31:36:ff:ff:20  vrf-mismatch
      tor2# show vrf sym_1 vni
      VRF                                   VNI        VxLAN IF             L3-SVI               State Rmac               Down Reason
      sym_1                                 9288       vxlan21              vlan210_l3           Up    44:38:36:ff:ff:20  -
