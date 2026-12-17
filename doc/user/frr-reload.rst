.. _frr-reload:


The frr-reload.py script
========================

The ``frr-reload.py`` script attempts to update the configuration of running
daemons. It takes as argument the path of the configuration file that we want
to apply. The script will attempt to retrieve the running configuration from
daemons, calculate the delta between that config and the intended one, and
execute the required sequence of vtysh commands to enforce the changes.

The script needs Python 3.7 or later.

The model-driven configuration after the line ``yang-config json`` is
compared and loaded as a whole: ``--reload`` replaces the model-driven
configuration with the file's section, and removes it when the file has
none. See :ref:`md-cli-persistence`.

``--reload`` applies the text in stages, each a ``vtysh -f`` of its own: the
deletes, the deletes of interfaces and VRFs, and the adds of two passes. A
delete that *vtysh* refuses in a batch is tried again line by line, and only
a line that cannot be removed fails its stage. The deletes behind the line
where *vtysh* stopped reading a batch are applied again. The section comes
last. When a
text stage failed, the section is not sent: the model-driven configuration
stays as it was, the section is kept in ``FILE.yang-rejected``, and the
reload ends with status 1 and logs which stages failed. The stages are not
one transaction: another writer may change the configuration between them.

After the replace, frr-reload.py waits up to 60 seconds until mgmtd shows
every daemon in sync. If one is not in sync by then, the reload stops before
the text stage, keeps the replace and does not save the file. There is no
confirmation per connection.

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
* ``--daemon DAEMON``: by default ``frr-reload.py`` assumes that we are using
  integrated config and attempting to update the configuration for all daemons.
  This option allows the user to compute the delta for one daemon alone, the
  daemon for which the config is intended. DAEMON
  should be one of the keywords allowed in vtysh as an option for ``show
  running-config``.
* ``--vty_socket VTY_SOCKET``: the socket to be used by vtysh to connect to the
  running daemons.
* ``--overwrite``: overwrite the existing daemon config file with the new
  config after the delta has been applied. The file name will be ``frr.conf``
  (the configuration of a router is one file, see :ref:`config-file`).
