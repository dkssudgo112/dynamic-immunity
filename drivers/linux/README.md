# Optional Linux module lifecycle sensor

This directory is independently licensed under [GPL-2.0-only](COPYING). The Python application communicates with the sensor over a read-only Linux character device. Its installation never builds or loads the driver. Use the version of these sources from the same checkout as the CLI.

```bash
immunity onboard driver ./sensor-build --capacity 128
make -C "/lib/modules/$(uname -r)/build" M="$PWD/sensor-build" modules
```

Generation pins both template and license digests, accepts ring capacities from 16 to 256 and does not accept arbitrary C input. Build against the target kernel. Administrators are responsible for reviewing compatibility, signing, permission policy, installation and removal according to their distribution's requirements. Keep [kernel signature enforcement](https://docs.kernel.org/admin-guide/module-signing.html) enabled. Never install CI artifacts on a host.

The device `/dev/di_module_watch` is root-readable by default. A snapshot starts with `DI1`, a random instance identifier, sequence number and retained record count. Rows contain the sequence, Unix time, L or U for load or unload, and the hex-encoded module name. Data covers events after registration and does not claim to establish the integrity of a module. The ring can wrap. Module names are compared locally to an operator-maintained list.

Create a private JSON file containing `{"source":"sensor","asset":"node","approved_modules":["di_watch","approved_example"]}`, substituting a reviewed baseline. Run `immunity --home SENSOR_HOME onboard monitor sensor.json --interval 5` under a separate service identity with read access to the device. Unrecognized loads, restarts and gaps go to the configured outbox. The monitor never removes or blocks kernel modules. For cross-domain ingestion, set `destination` to a control collector config for this source with domain `host`, format `json` and map `{"unknown_module":"host.module"}`. Use `--frames` for signed JSON lines. Preserve delivery independently, because the local cursor records consumption rather than delivery.

CI packages two original modules in a temporary initramfs, boots a matching kernel in QEMU with no NIC, and tests registration, load, unload, snapshot decoding and device teardown. It never loads a module on the runner. A second test in the same guest opens an ordinary file as two users. A lab-only serial link passes the UIDs to a generated client and a signed local site on the host. The guest enforces the replies through Linux fanotify. Production file checks use the authenticated local endpoint directly. [Guest lab](../../scripts/kernel_lab.py) · [External module build guide](https://docs.kernel.org/kbuild/modules.html)
