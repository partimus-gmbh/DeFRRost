.. _filter:

************
Access Lists
************

An access list permits or denies addresses in the order of its entries. These lines and
leaves name one:

- BGP: ``import-access-list`` and ``export-access-list`` of a neighbor, and the access lists of
  BMP
- OSPF: ``distribute-list``, ``area ... import-list`` and ``export-list``, in OSPFv3 the two
  ``area`` lines
- IS-IS: ``spf prefix-priority``
- PIM, IGMP, MLD and MSDP: ``ip multicast boundary``, ``ip igmp access-list``, ``ipv6 mld
  access-list`` and ``msdp peer ... sa-filter``
- LDP: ``discovery targeted-hello accept`` and the ``label`` lines
- ``access-class`` of the terminals

Policies and prefix lists are another thing, see :ref:`policy`. No policy names an access
list: what a route map did with one, a prefix list does now (:ref:`policy-rewrite`).

Access lists are configuration data of the YANG module ``frr-filter``: the list
``access-list`` under ``frr-filter:lib``, keyed by ``type`` (``ipv4``, ``ipv6`` or
``mac``) and ``name``. They are written as model data, in the YANG section of a
configuration file (behind ``yang-config json``, see :ref:`md-cli-persistence`) or in the
MD-CLI (see :ref:`md-cli`). No text command configures them::

   /configure lib access-list ipv4 "LAB" entry 5 action permit
   /configure lib access-list ipv4 "LAB" entry 5 ipv4-prefix 192.0.2.0/24

Entries
=======

Each access list holds a list ``entry`` keyed by ``sequence``. An entry has an
``action`` (``permit`` or ``deny``) and one value to match.

sequence
   The sequence number may be any number from 1 to 4294967295.

ipv4-prefix, ipv4-exact-match
   Basic filtering matches a prefix (``ipv4-prefix``, or ``ipv6-prefix`` in an
   IPv6 list), optionally with ``ipv4-exact-match`` (``ipv6-exact-match``).

host, network, source-any, destination-host, destination-network, destination-any
   The extended access-list style enables filtering on both source and
   destination IP addresses (or source and group, if used for multicast
   boundaries). The source is given by ``host``, ``network`` or
   ``source-any``, the destination by ``destination-host``,
   ``destination-network`` or ``destination-any`` (in an IPv6 list the same
   leaves with the prefix ``ipv6-``).

   If providing a mask, note that the access-lists use wildcard masks (inverse
   matching logic of subnet masks). If specifying a host, only the single
   address given will be matched.

any
   Matches anything.

.. note ::

   If an access-list is specified but no match is found, the default verdict
   is deny.

.. clicmd:: show <ip|ipv6> access-list [json]

   Display all IPv4 or IPv6 access lists.

   If the ``json`` option is specified, output is displayed in JSON format.

.. clicmd:: show <ip|ipv6> access-list WORD [json]

   Display the specified IPv4 or IPv6 access list.

   If the ``json`` option is specified, output is displayed in JSON format.
