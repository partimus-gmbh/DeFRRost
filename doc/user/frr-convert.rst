.. _frr-convert:

*****************************
Coming From An Older Version
*****************************

What older versions had as commands is now a part of the YANG section
at the end of ``frr.conf``: BGP, BFD, static routes, the route-maps and lists,
the settings of *zebra* for the router and its VRFs, the VRRP groups of interfaces, the
host's name, the logging and the key chains. No daemon knows the old lines any more. A file that has one is
not loaded, and FRR starts without interfaces, VRFs and services. The old format
of the routing policy is refused with a line that says so::

   /etc/frr/frr.conf: routing policy in the format before /policy ("frr-route-map:lib" in line 21). Nothing of it was loaded.
   Convert it with: frr-convert /etc/frr/frr.conf

``frr-convert`` makes the new file. It needs Python, and ``yanglint`` of
libyang for the check of the file before and after. No daemon has to run. It is a
part of the package ``frr``, Debian and RPM, which needs ``libyang-tools``.

.. program:: frr-convert

.. code-block:: shell

   frr-convert [--check | --in-place] [--unchecked] [--yang DIR] PATH

``PATH`` is ``frr.conf``, or the directory that it is in.

The Steps
=========

#. Before the upgrade, keep a copy of ``/etc/frr``. The way back needs it: an
   older version cannot read the new file.
#. After the upgrade, look at what the program says::

      frr-convert --check /etc/frr/frr.conf

#. Where it refuses a line, change the line in the old file and run it again.
#. Write the new file, and let ``vtysh`` read it without applying it::

      frr-convert --in-place /etc/frr/frr.conf
      vtysh -C

#. Start FRR.

.. _frr-convert-package:

What a Package Does
===================

An upgrade of the package ``frr`` looks at the configuration while the daemons of the
version before still run. Where the new ones would not load it

- what runs goes on, with the routes and sessions it has;
- the converted file is written as ``/etc/frr/frr.conf.converted``. The old one stays as it
  is. A file that cannot be converted leaves nothing behind but the reason, with the number
  of the line;
- the package says what is left to do. On Debian it is not configured until then:

.. code-block:: shell

   mv /etc/frr/frr.conf.converted /etc/frr/frr.conf
   dpkg --configure -a
   systemctl restart frr

It does so for routing policy of the old format, for a line that no daemon knows, for the
files of single daemons without a ``frr.conf``, and for ``frr_profile`` in
``/etc/frr/daemons``.

Do it soon: a daemon that ends in the meantime and a reboot start the new version, and that
does not load the old file. ``systemctl restart frr`` stops FRR first and asks then, so
it leaves the router without FRR. ``frrinit.sh restart``, ``force-reload`` and ``reload`` ask
before they stop anything, for routing policy of the old format and for lines that no daemon
knows, and are refused where there are any. ``frrinit.sh start`` is refused for routing policy
of the old format alone. It names the lines that no daemon knows and starts, without the
configuration of :ref:`mgmtd <mgmtd>`.

What It Writes
==============

It never writes over a file that it read.

.. option:: --check

   Write nothing. Say what can be converted and what cannot.

.. option:: --in-place

   The new file gets the name ``frr.conf``. The old one stays beside it as
   ``frr.conf.before-convert``. Both have the owner and the mode of the old one.
   Where ``frr.conf`` is a symbolic link it stays one, and the file that it leads
   to has the new text. Without this option the new file is ``frr.conf.converted``
   and the old one keeps its name.

   When a step fails all files are as they were. When the program is killed or the
   power goes, run it again: it ends what the first run began.

.. option:: --unchecked

   Go on without ``yanglint``.

.. option:: --yang DIR

   The directory of FRR's YANG modules, where it is not the one of the package.

A file with the name of the new or of the kept one is not written over either:
the program stops and names it. A second run over a converted file changes
nothing. The exit status is 0 for a file that was converted or that has nothing
to convert, 1 for one that is refused, and 2 for a wrong call.

What It Refuses
===============

Only what means the same is converted. Anything else is refused, with the file,
the number of the line, the line and the reason, and then nothing is written, no
part of the file alone::

   /etc/frr/frr.conf:6: route-map IN permit 20: route-map IN entry 20: a goto is not converted: write what it does as entries

Examples are ``call`` and ``on-match goto`` of a route-map, a prefix list whose order counts
(:ref:`policy-rewrite` has the new line for each old one), and a static route in a VRF whose
name is longer than the kernel takes. A line of BGP for the address family ``l2vpn evpn`` is
refused too: EVPN belongs to the services, see :ref:`evpn`.

A line with ``note:`` is no refusal. It tells of a line that is dropped because
it did nothing, or of a setting that had to be written because its default is
another one now.

The Files of the Daemons
========================

Older versions could keep a file for each daemon, ``zebra.conf``, ``bgpd.conf``
and so on. They are not read any more. Give the program their directory::

   frr-convert --in-place /etc/frr

It makes one ``frr.conf`` of them and converts that. With ``--in-place`` the
old files are ``zebra.conf.before-convert`` and so on.

The files have to belong to the same user and group, as the one file does. It is
readable by those who could read each of them: with one file of mode 0600 it has
0600.

One file is for all daemons. So what two files say about the same thing has to be
the same: a route-map or a list by its name, the host's name, the log, the
passwords, the description of an interface. Where they contradict each other the
program stops and names both lines. The same holds for ``frr.conf`` beside files
of daemons: each line of them that ``frr.conf`` does not have is named. Which one
counts is for you to say: change the line, or move the file away. A route-map or
a list that a daemon's file names and that only another daemon's file has is
refused as well, because the daemon would use it now. A list of the same name but of
another kind does not count, and the YANG section of a file does.
