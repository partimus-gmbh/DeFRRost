.. _frr-reload:


The frr-reload.py script
========================

The ``frr-reload.py`` script attempts to update the configuration of running
daemons. It takes as argument the path of the configuration file that we want
to apply. The script will attempt to retrieve the running configuration from
daemons, calculate the delta between that config and the intended one, and
execute the required sequence of vtysh commands to enforce the changes.

The script needs Python 3.7 or later.

``--reload`` runs in stages, in this order, and stops at the first that
fails:

#. Read: the file is copied once, and every later stage reads the copy.
   The reload is refused while mgmtd shows a daemon that is not in sync, or
   when its status does not parse, and when *vtysh* does not accept the
   file. Until the complete configuration is loaded, by ``vtysh -b`` as the
   service script does at start, mgmtd holds every daemon: a reload is no
   first load.
#. Replace: mgmtd's share of the file (the model-driven configuration after
   the line ``yang-config json`` and the lines of the daemons mgmtd holds)
   replaces running whole, in one load that mgmtd validates and commits
   (``vtysh --load-mgmtd-replace -f FILE``). A file without the section
   removes the model-driven configuration. A share that mgmtd refuses
   changes nothing, the text included, and is kept nowhere. See
   :ref:`md-cli-persistence`.
#. In sync: frr-reload.py waits up to 60 seconds until mgmtd shows every
   daemon in sync. There is no confirmation per connection.
#. Text: the delta of the whole text, in parts, each a ``vtysh -f`` of
   its own that reaches every daemon but mgmtd: the deletes, the deletes of
   interfaces and VRFs, and the adds of two passes. A delete that *vtysh*
   refuses in a batch is tried again line by line, and only a line that
   cannot be removed fails its part. The deletes behind the line where
   *vtysh* stopped reading a batch are applied again.
#. Write: running is saved, as before, only when every stage passed.

The exit status says where the reload ended:

* 0: every stage passed.
* 1: the read failed or mgmtd refused the file, and nothing changed; or the
  daemons were not in sync after 60 seconds, or the text or the write
  failed: the replace stays in running and the file is not saved.
* 2: mgmtd committed its share with problems, which it names. The text is
  not applied and the file is not saved.
* 3: mgmtd's answer did not arrive: whether its share is in running is not
  known (see ``show mgmt datastore-contents running``). The text is not
  applied and the file is not saved.

Each end is said on stderr and in the log, with what the stage named. For
the replace that is mgmtd's answer: the reason of a refusal and the line
of the file it refused (``validation failed at line 12``), the daemons that
refused it, the configuration engines (``md-cli``) whose changes are not committed in
the candidate,
the holder of a configuration that was busy past *vtysh*'s bound, or the
daemons a commit with problems names. The stages are not one transaction:
another writer may change the configuration between them.

``--test`` prints the delta of the text and says that mgmtd's share is
replaced whole: it does not show the change of the replace.

mgmtd's own lines are not reloaded: its debug lines, its ``line vty``,
``exec-timeout``, ``access-class``, password, service and logging lines, and
the other lines mgmtd runs itself after an accepted load. The replace does
not run them and the text stage leaves mgmtd out. A line of them that other
daemons take as well reaches those daemons through the text stage, and mgmtd
keeps its old value. A load by ``vtysh -b`` or a restart applies them. When
the file has lines that running does not have after every stage, the reload
says so and names them, ``--test`` says so as well, and a reload that writes
the file names the lines the written file no longer has.

The script computes a delta only from configurations that loaded. When
*vtysh* does not accept the file or the ``--input`` file, it ends with
status 1 and neither prints nor applies a delta.

The script reads and writes configuration text as UTF-8, whatever the
locale of its process is. A byte that is no UTF-8 (legacy text typed in
another encoding) is kept as it is, in the file and in the running
configuration.

Options
-------

There are several options that control the behavior of ``frr-reload``:

* ``--input INPUT``: uses the specified input file as the running configuration
  instead of retrieving it from a ``show running-config`` in vtysh
* ``--reload``: applies the configuration delta to the daemons. Either this or
  ``--test`` MUST be specified.
* ``--test``: only outputs the configuration delta, without enforcing it.
  Either this or ``--reload`` MUST be specified.
* ``--debug``: enable debug messages
* ``--stdout``: print output to stdout
* ``--bindir BINDIR``: path to the vtysh executable
* ``--confdir CONFDIR``: path to the existing daemon config files
* ``--logfile FILENAME``: file (with path) to logfile for the reload operation.
  Default is ``/var/log/frr/frr-reload.log``
* ``--rundir RUNDIR``: path to a folder to be used to write the temporary files
  needed by the script to do its job. The script should have write access to it
* ``--daemon DAEMON``: refused, as preview and as reload. A reload
  replaces mgmtd's share of the file whole, and every daemon takes
  configuration from mgmtd (``sharpd`` included), so no daemon has a part
  of the file that a reload could take alone. A name that is no daemon is
  refused as not a valid option.
* ``--vty_socket VTY_SOCKET``: the socket to be used by vtysh to connect to the
  running daemons.
* ``--overwrite``: overwrite the existing daemon config file with the new
  config after the delta has been applied. The file name will be ``frr.conf``
  (the configuration of a router is one file, see :ref:`config-file`).
