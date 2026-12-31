.. _policy-rewrite:

*************************************
Route Maps and Lists in the New Words
*************************************

Older versions had route maps, prefix lists, access lists and the lists of BGP. Now there
are policy statements and sets, see :ref:`policy`. This page has the new line for each old
one, what ``frr-convert`` does with it, and what behaves in another way.

The Upgrade in Five Steps
=========================

#. Keep a copy of ``/etc/frr``. An older version cannot read the new file.
#. Install the new version. The package sees that ``frr.conf`` is old, leaves the FRR that runs
   alone and writes ``frr.conf.converted`` beside the old file (:ref:`frr-convert-package`). Or
   ask the converter yourself what it makes of your file::

      frr-convert --check /etc/frr/frr.conf

#. It names each line that it refuses, with the reason. Change these lines in the old file
   by the tables below, and ask again until it refuses nothing. Read the lines with
   ``note:`` too.
#. Read ``frr.conf.converted`` and give it the name ``frr.conf``, or let the converter do it. Then
   read the file once without applying it::

      frr-convert --in-place /etc/frr/frr.conf
      vtysh -C

#. Go on with the package where it stopped, on Debian with ``dpkg --configure -a``, and restart FRR. Compare ``show route-map``, ``show ip prefix-list`` and the routes that you
   send and take with what you expect.

:ref:`frr-convert` has the options and the files of the daemons. An old file is never loaded in part: FRR starts
without interfaces, VRFs and services, and the log names the line and the command that converts it. This holds for an
old backup too.

From a Route Map to a Policy
============================

==================================  ===============================================================================
Route map                           Policy statement
==================================  ===============================================================================
``route-map NAME permit 10``        ``policy-statement "NAME" entry "10" action type accept``
``route-map NAME deny 10``          ``policy-statement "NAME" entry "10" action type reject``
``on-match next``                   ``action type next-entry``
the number of an entry              The name of the entry. The order is the order of the entries, ``insert`` moves one.
the end: every other route is       The same, at the end of the chain. The converter writes ``type reject`` into the
denied                              ``default-action`` where the last entry leaves a route undecided.
several ``match`` lines             The same: all must be true
``description TEXT``                ``description`` of the entry
``on-match goto``, ``continue``     ``next-policy`` and a chain, see :ref:`policy-rewrite-goto`
``call NAME``                       ``from policy "NAME"``, see :ref:`policy-rewrite-call`
==================================  ===============================================================================

In BGP a route map had one name at a place, a chain has up to 16. The leaves have new names:

====================================================  ==============================================
Leaf of the old model                                 Leaf
====================================================  ==============================================
``import-route-map``, ``export-route-map``              ``import-policy``, ``export-policy``
``unsuppress-route-map``, ``suppress-route-map``        ``unsuppress-policy``, ``suppress-policy``
``allow-own-as-route-map``                              ``allow-own-as-policy``
``advertise-route-map``, ``condition-route-map``        ``advertise-policy``, ``condition-policy``
``rib-route-map``                                       ``rib-policy``
``route-map``                                           ``policy``
====================================================  ==============================================

Two examples of what the converter writes:

.. bound: whole

.. list-table::
   :header-rows: 1
   :widths: 50 50

   * - Old
     - New
   * - ::

          route-map M deny 10
           match tag 5
          exit
          route-map M permit 20
          exit

     - ::

          /configure policy policy-statement "M"
          entry "10" from tag 5
          entry "10" action type reject
          entry "20" action type accept
   * - ::

          route-map M permit 10
           match tag 5
           set metric 5
           on-match next
          exit
          route-map M permit 20
           set weight 7
          exit

     - ::

          /configure policy policy-statement "M"
          entry "10" from tag 5
          entry "10" action type next-entry
          entry "10" action metric set 5
          entry "20" action type accept
          entry "20" action weight 7

Conditions
==========

At the ``import-policy`` of a BGP neighbor. A line on the right belongs below the entry.

.. bound: import-policy

.. list-table::
   :header-rows: 1
   :widths: 50 50

   * - Old
     - New
   * - ::

          match ip address prefix-list NETS

     - ::

          from prefix-list "NETS"
   * - ::

          match ipv6 address prefix-list NETS6

     - ::

          from prefix-list "NETS6"
   * - ::

          match ip address HOSTS

     - ::

          from prefix-list "HOSTS-acl"
   * - ::

          match ip next-hop address 192.0.2.1

     - ::

          from next-hop address 192.0.2.1
   * - ::

          match ip next-hop prefix-list NETS

     - ::

          from next-hop prefix-list "NETS"
   * - ::

          match ip next-hop HOSTS

     - ::

          from next-hop prefix-list "HOSTS-acl"
   * - ::

          match ipv6 next-hop address 2001:db8::1

     - ::

          from next-hop address 2001:db8::1
   * - ::

          match as-path PATHS

     - ::

          from as-path list "PATHS"
   * - ::

          match metric 10

     - ::

          from metric 10
   * - ::

          match tag 5

     - ::

          from tag 5
   * - ::

          match local-preference 100

     - ::

          from local-preference 100
   * - ::

          match origin igp

     - ::

          from origin igp
   * - ::

          match community ONE

     - ::

          from community list "ONE"
          from community match any-member
   * - ::

          match community BOTH

     - ::

          from community list "BOTH"
          from community match all-members
   * - ::

          match community BOTH exact-match

     - ::

          from community list "BOTH"
          from community match exactly-these
   * - ::

          match community ONE any

     - ::

          from community list "ONE"
          from community match any-member
   * - ::

          match community PATTERN

     - ::

          from community regex-list "PATTERN"
          from community match any-member
   * - ::

          match large-community LARGE

     - ::

          from large-community list "LARGE"
          from large-community match any-member
   * - ::

          match extcommunity EXT

     - ::

          from extended-community list "EXT"
          from extended-community match any-member
   * - ::

          match community-limit 5

     - ::

          from community max-count 5
   * - ::

          match extcommunity-limit 5

     - ::

          from extended-community max-count 5
   * - ::

          match alias GOLD

     - ::

          from community-alias "GOLD"
   * - ::

          match peer 198.51.100.2

     - ::

          from received-from address 198.51.100.2
   * - ::

          match ip route-source prefix-list NETS

     - ::

          from received-from prefix-list "NETS"
   * - ::

          match rpki valid

     - ::

          from rpki valid
   * - ::

          match rpki-extcommunity valid

     - ::

          from rpki-extended-community valid

In the families ``ipv4-vpn`` and ``ipv6-vpn``:

.. bound: import-policy vpn

.. list-table::
   :header-rows: 1
   :widths: 50 50

   * - Old
     - New
   * - ::

          match vpn dataplane mpls

     - ::

          from vpn-dataplane mpls

In the family ``l2vpn-evpn``. The converter writes the list ``default-routes``, which has the
default route of IPv4 and of IPv6:

.. bound: import-policy evpn

.. list-table::
   :header-rows: 1
   :widths: 50 50

   * - Old
     - New
   * - ::

          match mac address MACS

     - ::

          from mac-list "MACS"
   * - ::

          match evpn route-type prefix

     - ::

          from evpn route-type ip-prefix
   * - ::

          match evpn rd 64500:1

     - ::

          from evpn route-distinguisher 64500:1
   * - ::

          match evpn default-route

     - ::

          from evpn route-type ip-prefix
          from prefix-list "default-routes"

A route map of a protocol that *zebra* installs, or of a redistribution:

.. bound: install-filter

.. list-table::
   :header-rows: 1
   :widths: 50 50

   * - Old
     - New
   * - ::

          match source-protocol static

     - ::

          from protocol static
   * - ::

          match interface eth0

     - ::

          from next-hop interface eth0
   * - ::

          match ip next-hop type blackhole

     - ::

          from next-hop type blackhole
   * - ::

          match ip address prefix-len 24

     - ::

          from ipv4-prefix-length 24
   * - ::

          match source-instance 3

     - ::

          from protocol-instance 3

A filter of PIM, where the word stands below ``from multicast``:

.. bound: pim

.. list-table::
   :header-rows: 1
   :widths: 50 50

   * - Old
     - New
   * - ::

          match ip multicast-group 239.1.1.1

     - ::

          from multicast group-address 239.1.1.1
   * - ::

          match ip multicast-source 192.0.2.5

     - ::

          from multicast source-address 192.0.2.5
   * - ::

          match ip multicast-group prefix-list NETS

     - ::

          from multicast group-prefix-list "NETS"
   * - ::

          match multicast-interface eth0

     - ::

          from multicast interface eth0

The converter refuses these lines and says why. Write the new line by hand:

.. bound: stops import-policy

.. list-table::
   :header-rows: 1
   :widths: 50 50

   * - Old
     - New
   * - ::

          match evpn vni 10100

     - One entry with ``from evpn l2vni 10100`` and one with ``from evpn l3vni 10100``
   * - ::

          match peer local

     - ::

          from received-from this-router
   * - ::

          match ip next-hop prefix-len 24

     - A ``from next-hop prefix-list`` with the addresses
   * - ::

          match probability 50

     - Nothing. There is no such condition any more.
   * - ::

          match script NAME

     - Nothing. There is no such condition any more.

Changes
=======

At the ``import-policy`` of a BGP neighbor:

.. bound: import-policy

.. list-table::
   :header-rows: 1
   :widths: 50 50

   * - Old
     - New
   * - ::

          set local-preference 200

     - ::

          action local-preference set 200
   * - ::

          set local-preference +10

     - ::

          action local-preference add 10
   * - ::

          set local-preference -10

     - ::

          action local-preference subtract 10
   * - ::

          set weight 10

     - ::

          action weight 10
   * - ::

          set tag 5

     - ::

          action tag 5
   * - ::

          set sr-te color 5

     - ::

          action color 5
   * - ::

          set distance 30

     - ::

          action distance 30
   * - ::

          set table 100

     - ::

          action table 100
   * - ::

          set metric rtt

     - ::

          action metric set round-trip-time
   * - ::

          set metric +rtt

     - ::

          action metric add round-trip-time
   * - ::

          set originator-id 192.0.2.9

     - ::

          action originator-id 192.0.2.9
   * - ::

          set aggregator as 64500 192.0.2.9

     - ::

          action aggregator as-number 64500
          action aggregator address 192.0.2.9
   * - ::

          set ip next-hop peer-address

     - ::

          action next-hop peer-address

At the ``export-policy``. ``peer-address`` meant this router there, it is ``self`` now:

.. bound: export-policy

.. list-table::
   :header-rows: 1
   :widths: 50 50

   * - Old
     - New
   * - ::

          set metric 50

     - ::

          action metric set 50
   * - ::

          set metric +50

     - ::

          action metric add 50
   * - ::

          set metric -50

     - ::

          action metric subtract 50
   * - ::

          set metric igp

     - ::

          action metric set igp
   * - ::

          set metric aigp

     - ::

          action metric set aigp
   * - ::

          set origin igp

     - ::

          action origin igp
   * - ::

          set atomic-aggregate

     - ::

          action atomic-aggregate
   * - ::

          set aigp-metric 5

     - ::

          action aigp-metric set 5
   * - ::

          set aigp-metric igp-metric

     - ::

          action aigp-metric set igp
   * - ::

          set ip next-hop 192.0.2.9

     - ::

          action next-hop ipv4-address 192.0.2.9
   * - ::

          set ip next-hop peer-address

     - ::

          action next-hop self
   * - ::

          set ip next-hop unchanged

     - ::

          action next-hop unchanged
   * - ::

          set as-path prepend 64500 64500

     - ::

          action as-path prepend as-number 64500
          action as-path prepend repeat 2
   * - ::

          set as-path prepend 64500 64496

     - ::

          action as-path prepend sequence "1" as-number 64500
          action as-path prepend sequence "2" as-number 64496
   * - ::

          set as-path prepend last-as 2

     - ::

          action as-path prepend last-as
          action as-path prepend repeat 2
   * - ::

          set as-path exclude 64496

     - ::

          action as-path exclude as-number 64496
   * - ::

          set as-path exclude all

     - ::

          action as-path exclude all
   * - ::

          set as-path exclude as-path-access-list PATHS

     - ::

          action as-path exclude list "PATHS"
   * - ::

          set as-path replace any

     - ::

          action as-path replace any
          action as-path replace with local-as
   * - ::

          set as-path replace 64496 64497

     - ::

          action as-path replace as-number 64496
          action as-path replace with 64497
   * - ::

          set community 64500:1 no-export

     - ::

          action community set community 64500:1
          action community set well-known no-export
   * - ::

          set community 64500:1 additive

     - ::

          action community add community 64500:1
   * - ::

          set community none

     - ::

          action community remove all
   * - ::

          set comm-list ONE delete

     - ::

          action community remove list "ONE"
   * - ::

          set comm-list ONE add

     - ::

          action community add list "ONE"
   * - ::

          set comm-list ONE replace

     - ::

          action community set list "ONE"
   * - ::

          set large-community 64500:1:1

     - ::

          action large-community set large-community 64500:1:1
   * - ::

          set large-community 64500:1:1 additive

     - ::

          action large-community add large-community 64500:1:1
   * - ::

          set large-community none

     - ::

          action large-community remove all
   * - ::

          set large-comm-list LARGE delete

     - ::

          action large-community remove list "LARGE"
   * - ::

          set extcommunity rt 64500:1

     - ::

          action extended-community add route-target 64500:1
   * - ::

          set extcommunity soo 64500:1

     - ::

          action extended-community add route-origin 64500:1
   * - ::

          set extcommunity nt 192.0.2.1:0

     - ::

          action extended-community add node-target router-id 192.0.2.1
   * - ::

          set extcommunity color 100

     - ::

          action extended-community add raw 0x03 0x0b value 0x400000000064
   * - ::

          set extcommunity none

     - ::

          action extended-community remove all
   * - ::

          set extcommunity bandwidth 100

     - ::

          action extended-community link-bandwidth type value
          action extended-community link-bandwidth bandwidth 100
   * - ::

          set extcommunity bandwidth cumulative

     - ::

          action extended-community link-bandwidth type cumulative
   * - ::

          set extcommunity bandwidth num-multipaths non-transitive

     - ::

          action extended-community link-bandwidth type number-of-multipaths
          action extended-community link-bandwidth non-transitive
   * - ::

          set extended-comm-list EXT delete

     - ::

          action extended-community remove list "EXT"

In the family ``ipv6-unicast``, sent and received:

.. bound: export-policy ipv6

.. list-table::
   :header-rows: 1
   :widths: 50 50

   * - Old
     - New
   * - ::

          set ipv6 next-hop global 2001:db8::9

     - ::

          action next-hop ipv6-global 2001:db8::9
   * - ::

          set ipv6 next-hop local fe80::1

     - ::

          action next-hop ipv6-link-local fe80::1

.. bound: import-policy ipv6

.. list-table::
   :header-rows: 1
   :widths: 50 50

   * - Old
     - New
   * - ::

          set ipv6 next-hop prefer-global

     - ::

          action next-hop ipv6-prefer-global

At a ``network`` and at the ``vpn-leaking export-policy``:

.. bound: network

.. list-table::
   :header-rows: 1
   :widths: 50 50

   * - Old
     - New
   * - ::

          set label-index 5

     - ::

          action label-index 5

.. bound: vpn-leaking export-policy

.. list-table::
   :header-rows: 1
   :widths: 50 50

   * - Old
     - New
   * - ::

          set ipv4 vpn next-hop 192.0.2.9

     - ::

          action vpn-export-next-hop 192.0.2.9

In a VPN family, at the filter of the routes that *zebra* installs, in OSPF and in OSPFv3:

.. bound: import-policy vpn

.. list-table::
   :header-rows: 1
   :widths: 50 50

   * - Old
     - New
   * - ::

          set l3vpn next-hop encapsulation gre

     - ::

          action l3vpn-encapsulation gre

.. bound: install-filter

.. list-table::
   :header-rows: 1
   :widths: 50 50

   * - Old
     - New
   * - ::

          set src 192.0.2.1

     - ::

          action source-address 192.0.2.1

.. bound: ospf

.. list-table::
   :header-rows: 1
   :widths: 50 50

   * - Old
     - New
   * - ::

          set metric-type type-1

     - ::

          action metric-type type-1
   * - ::

          set min-metric 10

     - ::

          action metric minimum 10
   * - ::

          set max-metric 100

     - ::

          action metric maximum 100

.. bound: ospf6

.. list-table::
   :header-rows: 1
   :widths: 50 50

   * - Old
     - New
   * - ::

          set forwarding-address 2001:db8::1

     - ::

          action forwarding-address 2001:db8::1

The converter refuses this line. The old one left a route without the attribute as it was,
the new one gives it the attribute with this value:

.. bound: stops import-policy

.. list-table::
   :header-rows: 1
   :widths: 50 50

   * - Old
     - New
   * - ::

          set aigp-metric +5

     - ::

          action aigp-metric add 5

It refuses this one at a neighbor in a VPN family. The next hop belongs to a label there, and the
new line says so:

.. bound: stops import-policy vpn

.. list-table::
   :header-rows: 1
   :widths: 50 50

   * - Old
     - New
   * - ::

          set ipv4 vpn next-hop 192.0.2.9

     - ::

          action next-hop override-keep-label 192.0.2.9

Only the ``remove`` of an entry runs before its ``add``. Where the old lines
``set community ... additive`` and ``set comm-list ... delete`` of one entry touch the same
value, the converter stops. Two entries give any other order, the first with ``next-entry``.

Lists
=====

A list is a set now: no order and no ``deny``. A ``deny`` behind the last ``permit`` did
nothing and is left out. One prefix list has both families. Two old ones with one name
become two, ``NAME-ipv4`` and ``NAME-ipv6``.

.. bound: whole

.. list-table::
   :header-rows: 1
   :widths: 44 56

   * - Old
     - New
   * - ::

          ip prefix-list X seq 5 permit 10.0.0.0/8

     - ::

          /configure policy prefix-list "X" prefix 10.0.0.0/8 exact
   * - ::

          ip prefix-list X seq 5 permit 10.0.0.0/8 le 32

     - ::

          /configure policy prefix-list "X" prefix 10.0.0.0/8 orlonger
   * - ::

          ip prefix-list X seq 5 permit 10.0.0.0/8 ge 9

     - ::

          /configure policy prefix-list "X" prefix 10.0.0.0/8 longer
   * - ::

          ip prefix-list X seq 5 permit 10.0.0.0/8 le 24

     - ::

          /configure policy prefix-list "X" prefix 10.0.0.0/8 through max-length 24
   * - ::

          ip prefix-list X seq 5 permit 10.0.0.0/8 ge 16 le 24

     - ::

          /configure policy prefix-list "X" prefix 10.0.0.0/8 range min-length 16
          /configure policy prefix-list "X" prefix 10.0.0.0/8 range max-length 24
   * - ::

          ip prefix-list X seq 5 permit any

     - ::

          /configure policy prefix-list "X" prefix 0.0.0.0/0 orlonger
   * - ::

          ipv6 prefix-list X seq 5 permit any

     - ::

          /configure policy prefix-list "X" prefix ::/0 orlonger
   * - ::

          ip prefix-list X seq 5 permit 10.0.0.0/8
          ip prefix-list X seq 10 deny any

     - ::

          /configure policy prefix-list "X" prefix 10.0.0.0/8 exact
   * - ::

          ip prefix-list X description our networks
          ip prefix-list X seq 5 permit 10.0.0.0/8

     - ::

          /configure policy prefix-list "X" description "our networks"
          /configure policy prefix-list "X" prefix 10.0.0.0/8 exact
   * - ::

          bgp community-list standard X seq 5 permit 64500:1 64500:2

     - ::

          /configure policy community-list "X" community 64500:1
          /configure policy community-list "X" community 64500:2
   * - ::

          bgp community-list standard X seq 5 permit no-export

     - ::

          /configure policy community-list "X" well-known no-export
   * - ::

          bgp community-list expanded X seq 5 permit _64500:[0-9]+_

     - ::

          /configure policy community-regex-list "X" regular-expression "^64500:[0-9]+$"
   * - ::

          bgp large-community-list standard X seq 5 permit 64500:1:2

     - ::

          /configure policy large-community-list "X" large-community 64500:1:2
   * - ::

          bgp extcommunity-list standard X seq 5 permit rt 64500:1

     - ::

          /configure policy extended-community-list "X" route-target 64500:1
   * - ::

          bgp as-path access-list X seq 5 deny ^64501$
          bgp as-path access-list X seq 10 permit .*

     - ::

          /configure policy as-path-list "X" entry "5" action deny
          /configure policy as-path-list "X" entry "5" regular-expression "^64501$"
          /configure policy as-path-list "X" entry "10" action permit
          /configure policy as-path-list "X" entry "10" regular-expression ".*"
   * - ::

          bgp community alias 64500:1 GOLD

     - ::

          /configure policy community-alias "GOLD" value community 64500:1
   * - ::

          mac access-list X seq 5 permit 00:00:5e:00:53:01

     - ::

          /configure policy mac-list "X" mac 00:00:5e:00:53:01

An access list that a route map names becomes a prefix list with ``-acl`` behind its name.
An access list took the longer prefixes too, so its entries are ``orlonger``, with
``exact-match`` they are ``exact``:

.. bound: whole

.. list-table::
   :header-rows: 1
   :widths: 44 56

   * - Old
     - New
   * - ::

          access-list X seq 5 permit 192.0.2.0/24
          access-list X seq 10 permit 198.51.100.0/24 exact-match
          route-map M permit 10
           match ip address X
          exit

     - ::

          /configure policy prefix-list "X-acl" prefix 192.0.2.0/24 orlonger
          /configure policy prefix-list "X-acl" prefix 198.51.100.0/24 exact
          /configure policy policy-statement "M" entry "10" from prefix-list "X-acl"
          /configure policy policy-statement "M" entry "10" action type accept
          /configure policy policy-statement "M" default-action type reject

Access lists stay where another line names them, see :ref:`filter`.

A standard community list with several entries of one community each is one set and
``any-member``. An entry with several communities asked for all of them, that is
``all-members``. Where the entries differ in this, or one is a ``deny``, the converter makes
a policy of the list and asks it with ``from policy``:

.. bound: whole

.. list-table::
   :header-rows: 1
   :widths: 44 56

   * - Old
     - New
   * - ::

          bgp community-list standard X seq 5 deny 64500:1
          bgp community-list standard X seq 10 permit 64500:2
          route-map M permit 10
           match community X
          exit

     - ::

          /configure policy community-list "X-5" community 64500:1
          /configure policy community-list "X-10" community 64500:2
          /configure policy policy-statement "community-list-X"
          entry "5" from community list "X-5"
          entry "5" from community match all-members
          entry "5" action type reject
          entry "10" from community list "X-10"
          entry "10" from community match all-members
          entry "10" action type accept
          default-action type reject
          /configure policy policy-statement "M"
          entry "10" from policy "community-list-X"
          entry "10" action type accept
          default-action type reject

What the Converter Refuses
==========================

It writes what means the same for every route, or nothing. The most frequent refusals, with
what to write in their place:

.. list-table::
   :header-rows: 1
   :widths: 42 58

   * - What it says
     - What to do
   * - ``a goto is not converted``, ``a call is not converted``
     - See the two parts below.
   * - ``entry 5 denies before entry 10 permits: a set has no order``
     - See :ref:`policy-rewrite-deny`.
   * - ``names prefix-list ... that the router does not define``
     - Make the list, or take the line away. A name that is missing denied the routes, now
       the commit refuses it.
   * - ``a set in an entry that denies``
     - Take the ``set`` line away. It did nothing.
   * - ``two values for prefix-list in one entry``
     - ``match ip address`` and ``match ipv6 address`` in one entry: put the prefixes into
       one list, or write two entries.
   * - ``a wildcard mask or a destination in an access list``
     - Write the prefixes. For sources and groups of multicast there are ``from multicast``
       conditions.
   * - ``the pattern ... can match across two values``, ``spans the whole attribute``
     - A pattern reads one community at a time. For *both of these* write two patterns and
       ``match all-patterns``.
   * - ``... is refused at ..., where the map is bound``, ``is not applied by a ... binding``
     - The line has no effect at this place, for example ``set weight`` towards a neighbor.
       Take it away. :ref:`policy-refusals` has all of them.
   * - ``it changes the routes of ... in another way today``
     - The old line did something else than its words say. Choose what you want from
       :ref:`policy-next-hop`.
   * - ``0 is dropped by OSPF ... today and works afterwards``
     - ``set metric 0`` was ignored. Take the line away to keep that.
   * - ``a policy line the converter does not map yet``
     - Take the line out of the old file, convert, and write the new line by the tables above.

.. _policy-rewrite-goto:

A Goto
------

The old map jumps over an entry:

.. code-block:: frr

   route-map IN permit 10
    match community CUSTOMER
    on-match goto 30
   route-map IN deny 20
    match ip address prefix-list BOGONS
   route-map IN permit 30
    set local-preference 200

Cut it in front of the target. What is behind the cut is a policy of its own,
``next-policy`` goes there, and so does a route that the first policy does not decide::

   /configure policy prefix-list "BOGONS" prefix 10.0.0.0/8 orlonger
   /configure policy community-list "CUSTOMER" community 64500:100
   /configure policy policy-statement "IN"
   entry "10" from community list "CUSTOMER"
   entry "10" from community match any-member
   entry "10" action type next-policy
   entry "20" from prefix-list "BOGONS"
   entry "20" action type reject
   /configure policy policy-statement "IN-30"
   entry "30" action type accept
   entry "30" action local-preference set 200
   /configure vrf "default" bgp neighbor 198.51.100.2 address-family ipv4-unicast import-policy ["IN" "IN-30"]
   commit

.. _policy-rewrite-call:

A Call
------

A route that the called map denied was denied by the calling one too:

.. code-block:: frr

   route-map OUT permit 10
    match ip address prefix-list OURS
    call TAG-IT
   route-map TAG-IT deny 10
    match community CUSTOMER
   route-map TAG-IT permit 20
    set community 64500:200 additive

``from policy`` is a condition: where the named policy rejects, the entry does not match and
the next entry is asked. So the deny needs an entry that says it::

   /configure policy prefix-list "OURS" prefix 198.18.0.0/15 orlonger
   /configure policy policy-statement "TAG-IT" entry "10" from community list "CUSTOMER"
   /configure policy policy-statement "TAG-IT" entry "10" from community match any-member
   /configure policy policy-statement "TAG-IT" entry "10" action type reject
   /configure policy policy-statement "TAG-IT" entry "20" action type accept
   /configure policy policy-statement "TAG-IT" entry "20" action community add community 64500:200
   /configure policy policy-statement "OUT"
   entry "10" from prefix-list "OURS"
   entry "10" from policy "TAG-IT"
   entry "10" action type accept
   entry "10-denied" from prefix-list "OURS"
   entry "10-denied" action type reject
   default-action type reject
   /configure vrf "default" bgp neighbor 198.51.100.2 address-family ipv4-unicast export-policy ["OUT"]
   commit

The changes of the named policy are made first, then those of the entry. A ``call`` made
them the other way round.

.. _policy-rewrite-deny:

A List With a Deny
------------------

.. code-block:: frr

   ip prefix-list NETS seq 5 deny 10.1.0.0/16
   ip prefix-list NETS seq 10 permit 10.0.0.0/8 le 24
   route-map FROM-DC permit 10
    match ip address prefix-list NETS

The ``deny`` of a list did not deny the route, it said that the route is not in the list. A
policy says the same, and the entry asks it::

   /configure policy prefix-list "NETS-NOT" prefix 10.1.0.0/16 exact
   /configure policy prefix-list "NETS" prefix 10.0.0.0/8 through max-length 24
   /configure policy policy-statement "NETS" entry "not" from prefix-list "NETS-NOT"
   /configure policy policy-statement "NETS" entry "not" action type reject
   /configure policy policy-statement "NETS" entry "yes" from prefix-list "NETS"
   /configure policy policy-statement "NETS" entry "yes" action type accept
   /configure policy policy-statement "FROM-DC" entry "10" from policy "NETS"
   /configure policy policy-statement "FROM-DC" entry "10" action type accept
   commit

Three places take a list and no policy, and had a use for a ``deny``:
``ip ospf neighbor-filter``, ``ip multicast boundary oil`` and the group list of an Auto-RP
candidate, which sent it as a negative prefix. Write the prefixes that are left, see
:ref:`policy-prefix-list`.

.. _policy-rewrite-differences:

What Behaves in Another Way
===========================

Everywhere
----------

A prefix list without an entry takes nothing. In OSPF, OSPFv3 and IS-IS it took everything.

A change at a place that only decides is refused: next hop tracking, the import of a kernel
table, the filters of multicast, ``allow-own-as-policy`` (but for its own action
``allow-own-as``), the conditions of an advertisement,
``suppress-policy``, the SRv6 SID, the default route of OSPF. It was taken there and did
nothing. The converter leaves it out with a note.

A condition that a place has no answer for is refused, for example a community at
``suppress-policy`` or ``protocol`` at a ``network``. It was taken there and true for no route,
or for every one. The converter stops at such a line. :ref:`policy-refusals` has them all.

In the MD-CLI a name that is not there refuses the commit. In the lines of the daemons it is
taken and no route passes until the policy is there.

A list has no ``deny``, so ``ip ospf neighbor-filter``, ``ip multicast boundary oil`` and the
group list of an Auto-RP candidate cannot say *all but these*. The converter stops at such a
list. See :ref:`policy-prefix-list` for what to write.

BGP
---

A route that is reflected gets the changes of an ``export-policy`` too. With
``route-reflection apply-outbound-set-actions false`` it does not. The converter writes
``false`` where the old file did not say it, so a converted router does what it did.

Five times the policy does what its words say, and the route map did something else:

- *A sum with a local preference of 0.* A route comes with the local preference 0, and the
  policy says ``local-preference add 10``. It has 10 then. It had 110, because the sum began
  at the default of 100.
- *A next hop in the IPv6 form.* The next hop of an IPv4 route is written
  ``::ffff:10.0.0.1``. ``from next-hop address 10.0.0.1`` takes the route. ``match ip
  next-hop address 10.0.0.1`` did not, in *bgpd* and in *zebra*.
- *A blackhole at a redistribution.* 10.1.0.0/24 has the next hop 2001:db8::1 and no interface.
  ``from next-hop type blackhole`` does not take it, because it is none. ``match ip next-hop
  type blackhole`` did.
- *Unchanged at the import of flowspec rules.* ``set ip next-hop unchanged`` did nothing
  there. A commit refuses ``next-hop unchanged``, and the converter stops at the line and
  names it: ``next-hop/unchanged is refused``. Take the line away.
- *The redirect of an IPv6 flowspec rule.* A rule redirects to 2001:db8:1::1 and the policy
  says ``next-hop ipv4-address 192.0.2.9``. The packets go to 2001:db8:1::1 as the rule says.
  They went to ``::``, so to nobody.

Two neighbors with the site of origin 65001:1, one with ``as2`` and one with ``as4``, each get
the routes that carry their own form. They shared one update group, and one of the two forms was
sent to both.

.. _policy-rewrite-local-as:

*The local AS on receipt.* A neighbor without ``local-as``, or with
``prepend-on-receive false`` (``no-prepend``), sees no change. For the others the local AS is put
in front of the path behind the import policy. It was put there before anything read the path.
In the examples the ``local-as`` is 65100, the AS of the instance 65000, the neighbor 65200, and
``65200 65300`` is what it sends:

- *What a policy or an AS path filter asks.* ``from as-path max-length 2`` is true, because it
  sees ``65200 65300``. It saw ``65100 65200 65300``, so it was false. An expression ``^65100_``
  that was true is false, and ``^65200_`` is true.
- *How often the local AS may be there.* ``allow-own-as 1`` accepts ``65200 65100``, which becomes
  ``65100 65200 65100``. It was refused, because the AS in front was counted. With
  ``allow-own-as origin``, or a ``allow-own-as-policy`` that rejects, ``65200 65300`` is accepted.
  Every route of such a neighbor was refused.
- *What a policy changes.* ``exclude as-number 65100`` leaves ``65100 65200 65300`` in the table,
  it was ``65200 65300``. To have that, set ``prepend-on-receive false``. ``prepend as-number
  65400`` gives ``65100 65400 65200 65300``, it was ``65400 65100 65200 65300``. ``prepend
  last-as`` repeats 65200, it repeated 65100. A path of another length can be another best path.
- *ASPA.* 65300 names 65200 as its provider, and 65200 names others than 65100. The path
  ``65200 65300`` is ``valid`` upstream. It was ``invalid``, because ``65100 65200 65300`` was
  judged, with a step to this router's own AS that no neighbor sends.
- *A neighbor with* ``dual-as`` *that takes the AS of the instance.* Its route is ``65200 65300`` in
  the table. Without ``allow-own-as`` it was refused, because 65000 was put in front and counted.

A route that carries the local AS itself needs an answer where ``allow-own-as`` is set. To accept
what was accepted before, leave the number as it is and refuse the other routes in the import policy:

.. list-table::
   :header-rows: 1

   * - ``allow-own-as``
     - The local AS in a received path, before
     - And now
     - An ``as-path-list`` that a rejecting entry names
   * - unset or ``0``
     - not at all
     - not at all
     - none is needed
   * - ``1``
     - not at all
     - once
     - ``_65100_``
   * - ``2``
     - once
     - twice
     - ``_65100_(.*_)?65100_``
   * - *N*
     - *N* - 1 times
     - *N* times
     - the AS *N* times, with ``(.*_)?`` between them
   * - ``1`` or more with ``allow-own-as-only-consecutive``
     - not at all
     - as often, in one row
     - ``_65100_``
   * - ``unlimited``
     - in any number
     - in any number
     - none is needed
   * - ``origin``
     - no route was accepted
     - in any number at the origin
     - none, it did not work

The number less one does the same where only the local AS is meant, but it holds for the AS of the
instance too. For ``allow-own-as 1``::

   /configure policy as-path-list "LOCAL-AS" entry "10" action permit
   /configure policy as-path-list "LOCAL-AS" entry "10" regular-expression "_65100_"
   /configure policy policy-statement "NO-LOCAL-AS" entry "loop" from as-path list "LOCAL-AS"
   /configure policy policy-statement "NO-LOCAL-AS" entry "loop" action type reject
   /configure policy policy-statement "NO-LOCAL-AS" entry "rest" action type accept
   /configure vrf "default" bgp neighbor 192.0.2.2 remote-as 65200
   /configure vrf "default" bgp neighbor 192.0.2.2 local-as as-number 65100
   /configure vrf "default" bgp neighbor 192.0.2.2 address-family ipv4-unicast allow-own-as 1
   /configure vrf "default" bgp neighbor 192.0.2.2 address-family ipv4-unicast import-policy ["NO-LOCAL-AS"]
   commit

In front of other policies the last entry says ``next-policy``, so that they are asked.

``from evpn l2vni 100`` takes every route that has this VNI: ``mac-ip``, ``inclusive-multicast``
and ``ethernet-ad`` per EVI. The old condition ``evpn-l2vni`` took ``mac-ip`` routes alone. The
converter writes ``route-type mac-ip`` beside it.

OSPF and OSPFv3
---------------

A sum of the metric stops at 0 and at 16777215. It wrapped in OSPF and stopped at 1 in OSPFv3.

OSPFv3: a policy that sets the metric 0 gives 0, not the default metric.

OSPFv3: a changed policy of ``default-information originate`` acts at once, not at the next
change of the default route. A forwarding address that the policy does not set any more is
dropped.

OSPF with an instance number: the policy of ``default-information originate`` is asked. It never
was.

OSPF: a default route that a changed route does not allow any more is withdrawn. With several
external instances one that accepts is enough.

IS-IS
-----

``redistribute ipv6 table N`` works. It had no effect. A redistribution of table 0 that came
along with a line for a table is gone.

A policy or a metric that changes alone at a redistributed table acts at once. It did nothing
until the line was written again.

PIM
---

A changed list of the dense mode range is asked again for the flows that are there, and so is a
changed RP or a changed mode of an interface. One whose group becomes sparse moves to the RP at
once: the DR of its source registers it there. One whose group becomes dense is flooded at once,
and the joins of its neighbors do not count any more on interfaces where the group is dense. Its
RPF neighbor hears a Graft, for it can still have a Prune from before. A new RP for another range
does not end a dense mode flow.

A flow is dense when its group is dense on the interface that it comes from. In mode ``dm`` that
is every group of the dense mode range, also one with an RP. Such a flow became sparse with the
next change of any RP. Use ``sm-dm`` where an RP has to decide. A flow in mode ``dm`` goes out of an
interface in mode ``sm-dm`` only for a join when its group has an RP.

``ipv6 multicast boundary oil`` filters joins and reports, and a list that is not there closes the
interface for every group. *pim6d* took the line and did nothing. Look for it before the
upgrade.

Receivers follow a changed prefix list of an RP, and lookups a changed list of the RPF lookup
modes.

A changed SSM range, a changed list of the embedded RPs and a changed filter of the proxy act on
the groups that are there. When a group with members of every source becomes one of SSM, *pimd*
ends the membership. When it is none any more, the next IGMP report brings the members back, up
to a query interval later. A smaller maximum of embedded RPs ends none that is there.

A commit refuses candidate RPs that do not fit into one Auto-RP message: more than 255 RPs, more
than 255 groups of one RP, or more than 65507 bytes. A candidate without a group is not
announced. It went out for 0.0.0.0/0.
