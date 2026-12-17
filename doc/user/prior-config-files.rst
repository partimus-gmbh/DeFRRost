..
.. January 12 2024, Christian Hopps <chopps@labn.net>
..
.. Copyright (c) 2024, LabN Consulting, L.L.C.
..
..

The configuration of a router is one file, :file:`frr.conf`, loaded by
``vtysh -b``. Prior versions of FRR also read and wrote a file per daemon
(:file:`zebra.conf`, :file:`bgpd.conf` and so on). These files are not read:
*mgmtd* reads none, neither :file:`mgmtd.conf` nor the file of a daemon it
holds the configuration of, and *zebra* and the other daemons *mgmtd* holds
read none of their own. ``write memory`` writes :file:`frr.conf` alone.

A start that finds such a file (:file:`mgmtd.conf`, or the file of a daemon
*mgmtd* holds) in |INSTALL_PREFIX_ETC|:

- beside :file:`frr.conf`: *mgmtd* names the files in a warning in its log
  and starts;
- without :file:`frr.conf`: the start of *mgmtd* fails, its log and its
  standard error name the files. Move their configuration into
  :file:`frr.conf` and remove them.

The service scripts make no per-daemon file.
