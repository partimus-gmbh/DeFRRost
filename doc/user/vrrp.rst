.. _vrrp:

****
VRRP
****

:abbr:`VRRP` stands for Virtual Router Redundancy Protocol. This protocol is
used to allow multiple backup routers on the same segment to take over
operation of each others' IP addresses if the primary router fails. This is
typically used to provide fault-tolerant gateways to hosts on the segment.

FRR implements VRRPv2 (:rfc:`3768`) and VRRPv3 (:rfc:`5798`). For VRRPv2, no
authentication methods are supported; these are deprecated in the VRRPv2
specification as they do not provide any additional security over the base
protocol.

.. note::

   - VRRP is supported on Linux 5.1+
   - VRRP does not implement Accept_Mode

.. _vrrp-starting:

Starting VRRP
=============

.. include:: config-include.rst

.. program:: vrrpd

:abbr:`VRRP` supports all the common FRR daemon start options
(:ref:`common-invocation-options`).

.. _vrrp-protocol-overview:

Protocol Overview
=================

From :rfc:`5798`:

   VRRP specifies an election protocol that dynamically assigns responsibility
   for a virtual router to one of the VRRP routers on a LAN. The VRRP router
   controlling the IPv4 or IPv6 address(es) associated with a virtual router is
   called the Master, and it forwards packets sent to these IPv4 or IPv6
   addresses. VRRP Master routers are configured with virtual IPv4 or IPv6
   addresses, and VRRP Backup routers infer the address family of the virtual
   addresses being carried based on the transport protocol. Within a VRRP
   router, the virtual routers in each of the IPv4 and IPv6 address families
   are a domain unto themselves and do not overlap. The election process
   provides dynamic failover in the forwarding responsibility should the Master
   become unavailable. For IPv4, the advantage gained from using VRRP is a
   higher-availability default path without requiring configuration of dynamic
   routing or router discovery protocols on every end-host. For IPv6, the
   advantage gained from using VRRP for IPv6 is a quicker switchover to Backup
   routers than can be obtained with standard IPv6 Neighbor Discovery
   mechanisms.

VRRP accomplishes these goals primarily by using a virtual MAC address shared
between the physical routers participating in a VRRP virtual router. This
reduces churn in the neighbor tables of hosts and downstream switches and makes
router failover theoretically transparent to these devices.

FRR implements the election protocol and handles changing the operating system
interface configuration in response to protocol state changes.

As a consequence of the shared virtual MAC requirement, VRRP is currently
supported only on Linux, as Linux is the only operating system that provides
the necessary features in its network stack to make implementing this protocol
feasible.

When a VRRP router is acting as the Master router, FRR allows the interface(s)
with the backed-up IP addresses to remain up and functional. When the router
transitions to Backup state, zebra sets these interfaces into ``protodown`` mode.
This is an interface mode that is functionally equivalent to ``NO-CARRIER``.
Physical drivers typically use this state indication to drop traffic on an
interface. In the case of VRRP, the interfaces in question are macvlan devices,
which are virtual interfaces. zebra also takes the IP addresses managed by VRRP
off these interfaces while the router is no Master.

.. _vrrp-configuration:

Configuring VRRP
================

A virtual router of FRR is the gateway of a bridge domain: an anycast set of
frr-services with ``redundancy-mode vrrp``. It is configured in the IRB of the
bridge domain, where also its devices, its states and its settings are
described, see :ref:`evpn-irb-vrrp`. vrrpd speaks the protocol and has no
configuration of a virtual router: zebra tells it which elections to run, on
which devices, with which addresses and settings, and when to end them. mgmtd
holds vrrpd's host and logging settings, which it takes from :file:`frr.conf`.
Neither mgmtd nor vrrpd reads ``vrrpd.conf``.

``show vrrp`` lists each set that is configured. One that cannot run, for example
with ``admin-state disable``, reads ``Shutdown Yes`` with the reason
(``shutdown`` and ``shutdownReason`` in the JSON form).

An instance sends its IPv4 advertisements from the primary IPv4 address of the
SVI and its IPv6 advertisements from the SVI's link-local. The protodown of the
macvlans and the router advertisements are zebra's, vrrpd asks for neither.

zebra keeps a macvlan of a set in the state the set needs: it looks at the
device after each change that the kernel tells of, and asks the kernel again if
it is not so. ``show interface`` says what is wanted, by whom, and whether the
kernel holds it, ``show zebra virtual-router`` has all of the device.

A macvlan whose set was removed while zebra was away is let go of at the next
start, from the file that zebra has written about it. Without that file it stays
down. To release it by hand, take the reason bit of FRR
and the flag off, here with the default bit 7:

.. code-block:: shell

   ip link set dev DEVICE protodown_reason 7 off protodown off

.. _vrrp-on-an-interface:

VRRP on an interface
--------------------

A virtual router on an interface outside of a bridge domain is an entry of
``/frr-vrrp:vrrp/group``, with the interface and the number (VRID) as its key.
FRR makes the devices with the virtual MACs. The commands ``vrrp (1-255) ...``,
``vrrp default ...`` and ``vrrp autoconfigure`` do not exist, and neither does
the YANG module ``frr-vrrpd``.

**Before an upgrade** from a version that has these commands, convert the stored
file. A line that is left keeps the whole file from loading: the node starts
without interfaces, VRFs, BGP and services.

#. Stop FRR and keep a copy of the old file. The way back needs it.
#. Run ``frr-convert --in-place /etc/frr/frr.conf``, see :ref:`frr-convert`. The
   tool makes an entry of each group and prints on standard error what the entry
   does not have, with the number of the line. It converts the route-maps and
   whatever else is of the older version in the same run, for a file is loaded as
   a whole or not at all.
#. Check the new file with ``vtysh -C``.
#. The addresses of a group were on macvlans that were made outside of FRR
   (``ifupdown2`` or ``ip link``). They can stay: the group uses a macvlan of its
   interface that has the virtual MAC, and leaves it there when the group goes.

An entry says what vrrpd did with the lines, in their order:

- ``advertisement-interval`` was in milliseconds and is in centiseconds. vrrpd
  cut the rest off, the tool does the same and prints it.
- Without a line for the version a group has version 3. At version 2 vrrpd served
  no IPv6 addresses: they are left out and printed.
- ``checksum-with-ipv4-pseudoheader`` had an effect for IPv4 addresses at version
  3 alone. Elsewhere it is left out and printed.
- vrrpd sent IPv6 router advertisements while it was master. The entry sends none,
  the container ``router-advertisement`` below ``ipv6`` turns them on.
- A group waits when its interface has one of its addresses itself. The tool names
  the line of the address where the file has it.
- Where a gateway set of a bridge domain in the same file has the number, the MAC
  or an address of a group, the tool names the set. The group waits if its
  interface is the one of that bridge domain.

A file is refused when no entry can say what it says. The tool then writes
nothing, names the line on standard error and ends with status 1:

- a group without an address,
- IPv6 addresses without an ``fe80::`` address among them, or with two,
- version 2 with an interval that is no whole number of seconds,
- an address that no host can have as its gateway,
- an address in two groups of one interface, or a group that the YANG section of
  the file has already,
- ``vrrp autoconfigure``: the groups came from the macvlans of the machine, and
  the file does not name them,
- a line ``vrrp default ...`` where a group has no line of its own for the
  setting.

.. _vrrp-devices:

The devices of a group
----------------------

A group needs a macvlan with its virtual MAC on the interface, one for each MAC.
Where there is none FRR makes it, with a name like ``frr-v3``, and deletes it when
the group goes. A macvlan that you made is used as well, and FRR leaves it there.

zebra picks the whole name, never the same one twice while it runs, and writes it
down before the device is made: in one file for each interface, in
``zebra-virtual-routers`` in FRR's run directory. By that the next zebra knows
which devices are FRR's:

- A device is FRR's if it has exactly the name that is written down, on exactly
  that interface. If the ifindex was written down as well, or before that the MAC,
  it has to be the same. A device of yours with the virtual MAC, or with another
  ``frr-v`` name, is yours.
- A device of FRR's that you give another name is yours from then on. The group
  goes on with it.
- A device of FRR's that you give another MAC stays FRR's: it is deleted, and FRR
  makes another one. If zebra is killed before it has written down the ifindex of a
  device that has got another MAC, the next zebra takes that one for yours.
- **When the file is lost**, for example with the file system of a container that
  has the network of the host, FRR takes its earlier devices for yours: the groups
  use them, and they stay when the groups go. One that was down stays down, and
  its group waits. ``state-detail`` of the group names the device, for example
  ``frr-v3 is administratively down``. Delete it, and FRR makes one of its own:

  .. code-block:: shell

     ip link del frr-v3

- While FRR runs, do not give a name that a device of FRR's has, or has just had,
  to a device of yours. FRR asks the kernel by the name, and a request that is on
  its way in that moment is about the device that has the name by then: it is
  deleted or set up. The same goes for a macvlan with the name, the virtual MAC and
  the interface of a device that FRR is about to make, if zebra is killed in that
  moment: the next zebra can not tell the two apart.

.. _vrrp-arp-ignore:

One MAC for the IPv4 address
^^^^^^^^^^^^^^^^^^^^^^^^^^^^

The kernel answers an ARP request on each device that it reaches, for any address of
the node. With the kernel's default the interface of a group answers for the group's
address too, with its own MAC, beside the group's device: a host gets two answers,
and can keep the MAC of the router instead of the virtual one. So a group with IPv4
addresses needs ``arp_ignore`` 1 on its interface. FRR does not set it, the setting
is yours. For a group on ``eth0``:

.. code-block:: shell

   sysctl -w net.ipv4.conf.eth0.arp_ignore=1
   # and for the next boot
   echo "net.ipv4.conf.eth0.arp_ignore = 1" > /etc/sysctl.d/90-vrrp.conf

- With 1 the interface still answers for its own addresses. 2 is enough as well,
  and so is a value of 1 or 2 for ``all``: the kernel takes the higher one of the
  interface's and that of ``all``. 3 is not enough.
- A macvlan that you made for a group needs the same, as ``eth0`` above.
- On the macvlans that FRR makes, and only there, it sets ``arp_ignore`` itself, where
  that and the value of ``all`` are 0.

While the value stands ``ipv4/state-detail`` of the group says so, behind the reason
if the group does not run. For example:

.. code-block:: none

   eth0 answers ARP with its own MAC for the addresses of other interfaces too: net.ipv4.conf.eth0.arp_ignore is 0, set it to 1

The log has the same line once, and once more when the value has changed to another
that does not do. The kernel tells nobody of a change of ``arp_ignore``. FRR reads it
when the group comes, when this router becomes the master, and whenever
``state-detail`` is asked for.

**After an upgrade** from a version that set ``arp_ignore`` on the interface itself: the
value stays until the node boots, and is 0 then. Look at it and set it as above before
the next boot. In this example an older FRR has set it, and no file does:

.. code-block:: console

   # sysctl net.ipv4.conf.eth0.arp_ignore
   net.ipv4.conf.eth0.arp_ignore = 1
   # grep -rs arp_ignore /etc/sysctl.conf /etc/sysctl.d
   #

.. _vrrp-router-advertisements:

IPv6 router advertisements
--------------------------

The master of a group sends IPv6 router advertisements when the group has the
container ``ipv6/router-advertisement``. Its leaf ``admin-state`` is ``enable``
unless it says ``disable``. They leave from the group's ``link-local`` address
and its virtual MAC, so a host keeps its default route when another router
becomes the master.

Without the container no router of the group sends any. That differs from
:rfc:`9568`, whose section 6.4.3 has every master send them. FRR does not make
itself the default router of the hosts on a link unless the configuration says
so, as for a bridge domain: hosts can have their default route from elsewhere.
For what the RFC says, configure the container on every router of the group.

- The advertisements have the default values of :rfc:`4861` and, as prefixes for
  the hosts, the IPv6 subnets of the interface itself. Every router of the group
  needs the same subnets there, else what hosts are told changes with the master.
- A router that stops being the master, or whose group or container is taken
  away, does not tell hosts to drop their default route: another router serves
  it. Where none does any more, hosts keep the route for up to 30 minutes.
- ``ipv6 nd`` settings of the interface itself go on beside them. Hosts then have
  a second default router, the address of the interface, which does not move to
  another router of the group.

.. _vrrp-global-configuration:

Show and Debug Commands
-----------------------

.. clicmd:: show vrrp [interface INTERFACE] [(1-255)] [json]

   Shows VRRP status for some or all VRRP routers. Specifying an interface will
   only show routers that run on that SVI, and the groups that are configured on
   it. Specifying a VRID will only show routers with that VRID. ``Services Set``
   (``servicesSet`` in JSON) is the set a router runs for, ``Group``
   (``group``) the group of an interface. Where the IPv4 addresses are elected
   for over IPv6, what is shown for IPv4 is that election, and
   ``advertisementFamily`` of ``v4`` is ``ipv6``. Specifying ``json`` will dump each router state in a JSON
   array.

.. clicmd:: show zebra virtual-router [json]

   Shows, for each parent device, the elections that zebra has for it and the
   macvlans with their virtual MACs: whether zebra holds the device down, whether
   its addresses, the bridge's own entry and the drop filter are in, and what the
   kernel has refused.

.. clicmd:: debug vrrp [{protocol|packets|sockets|ndisc|arp|zebra}]

   Toggle debugging logs for VRRP components.
   If no component is specified, debugging for all components are turned on/off.

   protocol
      Logs state changes, election protocol decisions, and interface status
      changes.

   packets
      Logs details of ingress and egress packets. Includes packet decodes and
      hex dumps.

   sockets
      Logs details of socket configuration and initialization.

   ndisc
      Logs actions taken by the Neighbor Discovery component of VRRP.

   arp
      Logs actions taken by the ARP component of VRRP.

   zebra
      Logs communications with Zebra.

Troubleshooting
---------------

My virtual routers are not seeing each others' advertisements
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

Check:

- Is your kernel at least 5.1?
- Did you set the macvlan devices to ``bridge`` mode?
- If using IPv4 virtual addresses, does the SVI have an IPv4 address?
- If using IPv6 virtual addresses, does the SVI have an IPv6 link-local
  address, another one than the other routers?
- Is a firewall (``iptables``) or policy (``ip rule``) dropping multicast
  traffic?
- Do you have unusual ``sysctls`` enabled that could affect the operation of
  multicast traffic?
- Are you running in ESXi? See below.
- Are you running in a linux VM with a bridged network? See below.


My master router is not forwarding traffic
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

There's several possible causes here. If you're sure your configuration is
otherwise correct, the following sysctl likely needs to be turned on:

.. code-block:: console

   sysctl -w net.ipv4.conf.vlan100.ignore_routes_with_linkdown=1

Without this setting, it's possible to create topologies in which virtual
routers holding mastership status will not forward traffic.

Issue reference: https://github.com/FRRouting/frr/issues/7391


My router is running in ESXi and VRRP isn't working
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

By default, ESXi traffic security settings don't allow traffic to egress a VNIC
that does not have the MAC address assigned to the VNIC. This breaks VRRP,
since virtual MACs are the basis of the protocol.

On ESXi before 6.7, you need to enable Promiscuous Mode in the ESXi settings.
This is a significant security issue in some deployments so make sure you
understand what you're doing. On 6.7 and later, you can use the MAC Learning
feature instead, explained `here
<https://www.virtuallyghetto.com/2018/04/native-mac-learning-in-vsphere-6-7-removes-the-need-for-promiscuous-mode-for-nested-esxi.html>`_.

Issue reference: https://github.com/FRRouting/frr/issues/5386

My router is running in a linux VM with a bridged host network and VRRP has issues
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

Issues can arise with VRRP (especially IPv6) when you have a VM running on top
of a linux host, where your physical network is in a bridge, and the VM
has an interface attached to the bridge. By default, the linux bridge will
snoop multicast traffic, and you will likely see sporadic VRRP advertisements failing
to be received. IPv6 traffic was be particularly affected.

This was observed on a VM running on proxmox, and the solution was to disable
multicast snooping on the bridge:

.. code-block:: console

   echo 0 > /sys/devices/virtual/net/vmbr0/bridge/multicast_snooping

Issue reference: https://github.com/FRRouting/frr/issues/5386


My router cannot interoperate with branded routers / L3 switches
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

FRR includes a pseudoheader when calculating VRRPv3 checksums by default,
regardless of whether it's IPv4 or IPv6.

Some vendors have different interpretations of `VRRPv3 RFC 5798 #5.2.8
<https://www.rfc-editor.org/rfc/rfc5798.html#section-5.2.8>`_. In such cases,
their checksums are calculated with a pseudoheader only when it comes to IPv6.

You need to set ``vrrp checksum-ipv4-pseudo-header`` of the set to ``false`` so
that FRR computes and accepts such checksums.

Issue reference: https://github.com/FRRouting/frr/issues/9951
