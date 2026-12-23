# k3s step 4.3-4.5 preflight and postflight

Read-only checks for the Pi 4 worker joins (4.3) and the Pi 5 crossover (4.4, 4.5). Stdlib only, Python 3.11+. They never change a host:
`kubectl get` (and `config current-context`), a fixed list of read-only `ssh` commands (always `-o BatchMode=yes -o ConnectTimeout=8`,
no value from the command line ever goes into a remote command), and small-council's `changes.py list`. Every command is an argv list, no
shell, and `--node` must match `^[a-z][a-z0-9]{1,23}$` before anything runs. The old Talos cluster is only read, through `--old-kubeconfig`.

    python3 gt_k3s_preflight.py  --node erenford --step 4.3 --phase before-drain|before-join [--change-id chg-...] \
        [--old-kubeconfig PATH [--old-context C] --old-nodes N] [--json]
    python3 gt_k3s_postflight.py --node erenford --step 4.3 --role agent [--old-kubeconfig PATH --old-nodes N] [--json]

Other flags: `--weirwood-purge-verified DATE` (2026-12-30 <= DATE <= today), `--seaweedfs-down a,b`, `--rejoin`, `--expect-servers N`,
`--ssh-target ALIAS`, `--repo DIR` (default: this repo), `--changes-py PATH` (or env `GT_CHANGES_PY`; default
`~/Projects/ndouglas/small-council/infra/changes/changes.py`), `--changes-empty-ok`. There is no `--today` flag: tests inject the date with `main(argv, today=...)`, or env `GT_K3S_TODAY` which counts only when `GT_K3S_TEST_TODAY=1`. `--inventory-extra FILE` (repeatable, inside the repo) overlays a second inventory like `ansible -i a -i b`; it is for **before-join only**: with `--phase before-drain` the overlay puts the node in k3s_* and `inventory.groups` FAILs by design. `--ssh-target` is accepted only if it equals the node name or the node's inventory `ansible_host` IP. There is no date-window override: Dec 27-29 2026 is refused in both scripts.

## Exit status

| exit | meaning |
|---|---|
| 0 | every check passed. MANUAL lines never cause exit 2 (only SKIP does) and never turn a pass into a failure; the last line counts them so they are not forgotten |
| 1 | a check failed, or the call was refused (bad node, bad argument, gate): STOP. Usage errors are 1, never 2 |
| 2 | nothing failed but something was SKIPped (no old-cluster kubeconfig, no `--old-nodes`, reservation not derivable): **not a pass** |

Statuses: PASS, FAIL (prints its STOP message), SKIP (not checked; says why), MANUAL (a command for the attendant, printed, never run).
Checks that do not apply to the step/phase are listed on a "not applicable" line. A failed gate (`gate.*`, `new.context`) stops the run: later checks
are SKIPped "not run" and nothing else is contacted. A check that needs another (e.g. all `node.*` need `node.reach`) is SKIPped when that one did not pass.

## Preflight checks

Phases: `before-drain` (the node still runs in the old cluster; for 4.3 it is a Talos node, so no ssh) and `before-join` (the card is swapped
and netbooted, or for the Pi 5s kubelet is stopped; the node is reachable). Per-step node rules: 4.3 erenford, karstark, lipps; 4.4 and 4.5 manderly, norcross, oakheart, payne.

| id | what and why | STOP |
|---|---|---|
| gate.node | Node valid for the step. fenn, gardener: "waits for step 5". inchfield: refused in every step before 2027-03-01 with a Weirwood message (its disk holds the live study database), after that "waits for step 5". Pi 5s refused for 4.3. Anything else not in the step's list refused. Why: the plan and the Weirwood hold. | Do not proceed; nothing was contacted. |
| gate.phase | 4.5 only `--phase before-drain` (it uses the reboot path, no card swap). | Fix the call. |
| gate.date | Not Dec 27-29 2026 (Weirwood analysis run). No override exists (the postflight too). | Leave the cluster alone. |
| gate.weirwood_purge | 4.4/4.5 refused before 2027-03-01 unless `--weirwood-purge-verified DATE` with 2026-12-30 <= DATE <= today (a purge cannot be verified before the analysis run ends). Postflight has the same gate, so no ssh to a Pi 5 happens without it: 4.4 takes SeaweedFS, Weirwood's only backups, down. | Do not touch any Pi 5. |
| gate.seaweedfs_two_down | 4.4/4.5: refused if another SeaweedFS storage node (manderly, norcross, oakheart, payne) is given in `--seaweedfs-down`. State is input because the gate must work without a cluster. | Bring the other node back first. |
| changes.one_open | Runs `changes.py list --recent 720` with `COUNCIL_HOST=lefford` in its environment: changes.py reads the real log (`/var/lib/council-governor/changes.jsonl`) only then, otherwise a per-user log that is normally empty and prints 'no changes' (it has no `--log` option). No goldentooth* change `open` or `overdue` (`grace`, `over` and other systems are ignored). **An empty result (no record at all in 720 h) is a SKIP**, since it is what the wrong log looks like; `--changes-empty-ok` accepts it. With `--change-id`: that change must exist, be a goldentooth* system, be state `open` (not overdue/grace/over), name the node, and be the only one open. Format pinned to the real `describe()` by a test. The helper is `gt_k3s_lib.read_changes(changes_py=None, cmds=None) -> (records | None, problem)`, reusable by gt_pi5_copy.py. | Another change is in progress, yours is not open, or the log can't be trusted. |
| repo.pin | `k3s_version` read from `ansible/roles/k3s/defaults/main.yml`. | Fix `--repo`. |
| inventory.groups | before-drain: node must not already be in `pi4` (4.3: `site.yml` runs `hosts: pi5:pi4` Ubuntu roles, wrong on a Talos node) or in any `k3s_*` group. 4.5: the Pi 5 must already be in its role's k3s group (4.4 put it there). 4.4 before-join needs the node in the inventory before the Pi 5 is touched (the inventory PR comes first); 4.4 before-drain needs it not yet in k3s_*. before-join (4.3): node in `pi4` (Pi 4) and in the expected `k3s_agents`/`k3s_servers` (4.3: agents; 4.4: norcross, oakheart, payne servers, manderly agent), not the other one. | Fix `ansible/inventory.yml` in a PR first. |
| inventory.ip | before-join, Pi 4: inventory `ansible_host` equals the reservation derived from `goldentooth_pi4_macs` order plus the comment "dalt .13 ... lipps .21" (best effort; SKIP if the table does not fit the comment). | Wrong IP or changed reservation. |
| new.context | `kubectl config current-context` is exactly `goldentooth-k3s`; every new-cluster call also passes `--context goldentooth-k3s`. Fatal. | Switch context. |
| new.api_vip | `https://10.4.0.6:6443/readyz` is `ok`. | Fix kube-vip first. |
| new.nodes_ready | All existing nodes Ready. | Heal first. |
| new.control_planes | 3 nodes with the control-plane and etcd labels (the "3 etcd members" proxy: k3s serves no etcd HTTP API; see plan 4.2). `--expect-servers` changes N. | etcd must be 3. |
| new.version | Every node's kubelet version equals the role's pin. | Align pin or node. |
| new.kubevip_leases | `plndr-cp-lock`, `plndr-svcs-lock` exist, are held by a control-plane node, and `renewTime` is within 2 x `leaseDurationSeconds` of now (stale holder = FAIL). | VIP has no leader. |
| new.node_absent | 4.3/4.4: no node object for this node (or `--rejoin`). 4.5: present and Ready (4.5 follows 4.4). | Stale object would hijack the join. |
| new.seaweed_others | 4.5: the other storage nodes in the new cluster are Ready and schedulable. | Never reboot two. |
| node.reach | ssh answers. | Not netbooted yet, wrong IP, host key changed (see below). |
| node.hostname | `hostname` equals the node name. A fatal gate: on a mismatch every later check is SKIPped (wrong machine). Also in the postflight. | Not the machine you think. |
| node.os | `/etc/os-release` Ubuntu, VERSION_ID 26.04 (4.3), 25.10 (4.4/4.5 Pi 5s; `--expect-os` overrides). | Wrong image. |
| node.watchdog | `systemctl show -p RuntimeWatchdogUSec` non-zero. | Run the watchdog role. |
| node.clock | `timedatectl show -p NTPSynchronized` = yes. | TLS/etcd need time. |
| node.disk | `/` free >= 5 GB. | Free space. |
| node.pkg_locks | No apt/apt-get/dpkg process. A running `unattended-upgrade` is reported with its age and passes with the note that the k3s role stops it. Matches the k3s role's stop pattern `^/usr/bin/python3 /usr/bin/unattended-upgrade( |$)` (so `--download-only` and `-v` runs are seen) and `apt.systemd.daily` anywhere in the args. The always-running `unattended-upgrade-shutdown` helper is not a run (it is on every Ubuntu box, harlton included). | Wait for apt. |
| node.ip | before-join: `ip -4 -o addr show dev eth0` has the inventory address. | Reservation mismatch. |
| node.mac | Pi 4: eth0 MAC is in `goldentooth_pi4_macs` and maps to this node's name. | Wrong card or stale table. |
| node.kubelet_inactive | before-join: `systemctl is-active kubelet`; a missing unit prints `inactive` with rc 4, so rc 0/3/4 are accepted and stdout decides (inactive/failed/unknown pass; active/activating/deactivating fail). | Stop and disable it first. |
| node.no_k3s_yet | before-join: `/usr/local/bin/k3s` absent or at the pin. | Remove the other k3s. |
| old.identity | The old kubeconfig really is the old cluster (allyrion, bettley, cargyll present): guards against passing the new kubeconfig. | Wrong kubeconfig. |
| old.node_state | before-drain: node Ready and schedulable. before-join: cordoned, or already deleted. | Drain first. |
| old.pods | before-join: no non-DaemonSet pod on the node. before-drain: lists what will be evicted. | Finish the drain. |
| old.pv_affinity | No PV with nodeAffinity naming the node (local-path, Longhorn paths). | Node waits for step 5. |
| old.pvc_selected_node | No PVC annotated `volume.kubernetes.io/selected-node` = node. | Same. |
| old.others_ready | All other old nodes Ready. | Do not shrink a sick cluster. |
| old.node_count | Count equals `--old-nodes N` (SKIP if not given). | Someone changed it. |
| old.flux | All Flux Kustomizations Ready. | Quiet the old cluster first. |
| old.seaweed_down | 4.4: no other storage node NotReady or cordoned in the old cluster. | Same two-down rule. |
| old.node_gone | 4.5: node no longer in the old cluster. | 4.4 unfinished. |
| attendant.* | MANUAL, printed not run: Watchdog-only alert (needs Prometheus/Alertmanager), weirwood snapshot job (4.4 against the old cluster; in 4.5 the Job runs in the new cluster (`--context goldentooth-k3s`) and the line says it is needed only if a snapshot is still required: after the purge there should be none, ask the Works; it creates a Job, so not for a read-only script), SeaweedFS `volume.list`, etcd snapshot (4.4: `sudo systemctl start gt-etcd-snapshot.service` on lefford). Without `--old-kubeconfig` all `old.*` checks are SKIP "old cluster not checked". | Run them by hand. |

## Postflight checks (`--role agent|server`, steps 4.2-4.5)

gate.node, gate.date and new.context as above. Then: **node.ready** (polled up to `--timeout` 300 s every `--interval` 5 s), **node.role_label** (agent has no
control-plane/etcd label; server has both), **node.version** equals the pin, **node.containerd** printed, **node.internal_ip** equals inventory, **node.pod_cidr** assigned (Flannel),
**node.hostname** (fatal gate), **node.pods_running** (every pod's containers must be ready, not just phase Running; pods already on the node, from `kubectl get pods -A --field-selector spec.nodeName=`; a fresh agent has none, since ServiceLB is off and kube-vip is servers only),
**svc.active_enabled** (`k3s-agent` or `k3s` active and enabled, the other not active), **svc.no_unattended_upgrade**, **node.watchdog**, **node.os**, **node.uptime** (uptime and journal boot count),
**new.nodes_ready**, **new.etcd_members** (`--expect-servers`, default 3 for an agent, 4 for a server mid-swap; rerun with 3 after the Pi 4 server is removed), **new.kubevip_leases**,
**new.api_vip**, **new.control_plane_readyz** (each control plane's own `https://IP:6443/readyz`), **old.node_count** and **old.node_absent** (SKIP without a kubeconfig).
MANUAL: the ntfy "<node> is up" (the script cannot see the phone) and the cross-node pod test (`kubectl run ... --overrides nodeName ... nslookup` against coredns; it creates a pod, so the attendant runs it inside the change record).
Any FAIL: stop; rollback is stopping k3s on the node (plan 4.0).

## Things to know

- ssh uses the alias in `~/.ssh/config` (or `--ssh-target`). Today the config lists only dalt, harlton and jast; add erenford, karstark, lipps (User nathan, the goldentooth key) before a before-join run. After a netboot reinstall the host key changes (see `group_vars/pi4.yml`); that shows as `node.reach` FAIL.
- The change log: run the preflight where `/var/lib/council-governor/changes.jsonl` is current (lefford, which receives every change). Elsewhere the log is empty and `changes.one_open` is SKIP (exit 2), by design.
- A fresh agent has no DaemonSet pods on it; the cross-node test is the real proof of the pod network.
- Tests: `uv run --with pytest pytest scripts/k3s-step4 -q` (about 2 min: each case spawns shim processes). Shims for `kubectl`, `ssh` and `changes.py` answer from a canned table and log every call; the tests assert every call is a read and that nothing unexpected is asked.

## Real output (Dec 23 2026, read-only)

Preflight for a Talos node, no old kubeconfig, before the drain (erenford is never contacted):

```
Goldentooth preflight: step 4.3, erenford, before-drain, today 2026-12-23
[PASS  ] gate.node: erenford is a step 4.3 node
           expected: node is allowed for this step now
[PASS  ] gate.phase: step 4.3, phase before-drain
           expected: 4.5 is run before-drain only (the reboot path drains; there is no card swap)
[PASS  ] gate.date: today 2026-12-23 is outside Dec 27-29 2026
           expected: today is not Dec 27-29 2026 (Weirwood's analysis run); there is no override
[PASS  ] gate.weirwood_purge: not a Pi 5 step, or the purge date has passed or is verified
           expected: 4.4/4.5 only on or after 2027-03-01, or with --weirwood-purge-verified DATE (2026-12-30 <= DATE <= today)
[PASS  ] gate.seaweedfs_two_down: down now (input): none
           expected: no two SeaweedFS storage nodes (manderly, norcross, oakheart, payne) down at once
[PASS  ] changes.one_open: no goldentooth change open (no --change-id given)
           cmd: COUNCIL_HOST=lefford /usr/bin/python3 /home/council/Projects/ndouglas/small-council/infra/changes/changes.py list --recent 720
           expected: no other goldentooth change open or overdue; with --change-id: exactly that one is open and names this node
[PASS  ] repo.pin: v1.36.8+k3s1
           cmd: read ansible/roles/k3s/defaults/main.yml
           expected: ansible/roles/k3s/defaults/main.yml has k3s_version
[PASS  ] inventory.groups: not in k3s_* groups (in: none)
           cmd: read ansible/inventory.yml
           expected: node not in the wrong Ansible group (see message); site.yml's `hosts: pi5:pi4` never reaches a Talos node
[PASS  ] new.context: goldentooth-k3s
           cmd: kubectl config current-context
           expected: `kubectl config current-context` is exactly goldentooth-k3s
[PASS  ] new.api_vip: https://10.4.0.6:6443/readyz -> ok
           cmd: kubectl --context goldentooth-k3s --request-timeout=10s --server https://10.4.0.6:6443 get --raw /readyz
           expected: https://10.4.0.6:6443/readyz answers ok
[PASS  ] new.nodes_ready: 3 nodes Ready: dalt,harlton,jast
           cmd: kubectl --context goldentooth-k3s --request-timeout=20s get nodes -o json
           expected: every existing node Ready
[PASS  ] new.control_planes: 3 control-plane+etcd nodes: dalt,harlton,jast
           cmd: kubectl --context goldentooth-k3s --request-timeout=20s get nodes -o json   [answer reused]
           expected: 3 nodes with the control-plane (and etcd) label
[PASS  ] new.version: all 3 nodes at v1.36.8+k3s1
           cmd: read ansible/roles/k3s/defaults/main.yml
           cmd: kubectl --context goldentooth-k3s --request-timeout=20s get nodes -o json   [answer reused]
           expected: every node's kubelet version == k3s_version in the role
[PASS  ] new.kubevip_leases: plndr-cp-lock=jast (renewed 1s ago), plndr-svcs-lock=jast (renewed 2s ago)
           cmd: kubectl --context goldentooth-k3s --request-timeout=20s get nodes -o json   [answer reused]
           cmd: kubectl --context goldentooth-k3s --request-timeout=20s get lease -n kube-system plndr-cp-lock -o json
           cmd: kubectl --context goldentooth-k3s --request-timeout=20s get lease -n kube-system plndr-svcs-lock -o json
           expected: plndr-cp-lock and plndr-svcs-lock exist and are held by a control-plane node
[PASS  ] new.node_absent: erenford is not in the new cluster
           cmd: kubectl --context goldentooth-k3s --request-timeout=20s get nodes -o json   [answer reused]
           expected: no node object named for this node in the new cluster (4.3, 4.4); present and Ready for 4.5
[SKIP  ] old.identity: old cluster not checked
           expected: the old kubeconfig is really the old cluster (has allyrion, bettley, cargyll) and is not the new one
[SKIP  ] old.node_state: old cluster not checked
           expected: before-drain: node exists, Ready, schedulable. before-join: cordoned (Unschedulable) or already deleted
[SKIP  ] old.pods: old cluster not checked
           expected: before-join: no non-DaemonSet pod left on the node. before-drain: pods on it are only listed
[SKIP  ] old.pv_affinity: old cluster not checked
           expected: no PersistentVolume has nodeAffinity naming this node
[SKIP  ] old.pvc_selected_node: old cluster not checked
           expected: no PVC has volume.kubernetes.io/selected-node == this node (local-path claims)
[SKIP  ] old.others_ready: old cluster not checked
           expected: all other old-cluster nodes Ready
[SKIP  ] old.node_count: old cluster not checked
           expected: node count equals --old-nodes N
[SKIP  ] old.flux: old cluster not checked
           expected: every Flux Kustomization Ready=True
[MANUAL] attendant.watchdog_alert: attendant runs this, not the script
           attendant cmd: kubectl --kubeconfig <old-kubeconfig> get --raw /api/v1/namespaces/monitoring/services/monitoring-kube-prometheus-alertmanager:9093/proxy/api/v2/alerts | python3 -c "import json,sys; print([a['labels']['alertname'] for a in json.load(sys.stdin) if a['status']['state']=='active'])"
           expected: only the Watchdog alert is firing
not applicable to this step/phase: inventory.ip, new.seaweed_others, node.reach, node.hostname, node.os, node.watchdog, node.clock, node.disk, node.pkg_locks, node.ip, node.mac, node.kubelet_inactive, node.no_k3s_yet, old.seaweed_down, old.node_gone, attendant.weirwood_snapshot, attendant.seaweedfs_health, attendant.etcd_snapshot
note: erenford is a Talos node with no ssh: the node.* checks are not run (and the node is never contacted); they run with --phase before-join
note: old cluster not checked (no --old-kubeconfig): every old.* check is SKIP, so the exit status cannot be 0
PASS WITH SKIPS (not a clean pass): 15 passed, 0 failed, 8 skipped, 1 for the attendant (printed, not run)
exit 2
```

Refusals:

```
$ python3 gt_k3s_preflight.py --node inchfield --step 4.3 --phase before-drain
[FAIL  ] gate.node: inchfield is never touched before 2027-03-01: the live Weirwood database is on its local disk (offices/goldentooth-works.md, Weirwood: hands off until the purge)
...
$ python3 gt_k3s_preflight.py --node 'erenford;id' --step 4.3 --phase before-drain
REFUSED: argument --node: 'erenford;id' is not a valid node name (lowercase letters and digits only)   (exit 1)
```

Postflight against the live new cluster, harlton as a seed server (ssh to harlton, kubectl `get` on `goldentooth-k3s`):

```
Goldentooth postflight: step 4.2, harlton as server, today 2026-12-23
[PASS  ] gate.node: harlton belongs to step 4.2
           expected: node is a node of this step
[PASS  ] gate.date: today 2026-12-23 is outside Dec 27-29 2026
           expected: today is not Dec 27-29 2026 (Weirwood's analysis run); there is no override
[PASS  ] gate.weirwood_purge: not a Pi 5 step, or the purge date has passed or is verified
           expected: 4.4/4.5 only on or after 2027-03-01, or with --weirwood-purge-verified DATE (2026-12-30 <= DATE <= today)
[PASS  ] new.context: goldentooth-k3s
           cmd: kubectl config current-context
           expected: active kubectl context is exactly goldentooth-k3s
[PASS  ] node.ready: Ready after 0s
           cmd: kubectl --context goldentooth-k3s --request-timeout=20s get node harlton -o json
           expected: node object appears and is Ready within --timeout (polled)
[PASS  ] node.role_label: server: control-plane + etcd
           expected: agent: no control-plane label. server: control-plane and etcd labels
[PASS  ] node.version: v1.36.8+k3s1
           cmd: read ansible/roles/k3s/defaults/main.yml
           expected: kubelet version == k3s_version in the role
[PASS  ] node.containerd: containerd://2.3.8-k3s1.36
           expected: a containerd version is reported (printed for the record)
[PASS  ] node.internal_ip: 10.4.0.17
           cmd: read ansible/inventory.yml
           expected: InternalIP == ansible_host in the inventory
[PASS  ] node.pod_cidr: 10.42.1.0/24
           cmd: kubectl --context goldentooth-k3s --request-timeout=20s get node harlton -o 'jsonpath={.spec.podCIDR}'
           expected: flannel gave the node a podCIDR (spec.podCIDR)
[PASS  ] node.pods_running: 1 pods on the node, all Running or Completed (owners: ['Node'])
           cmd: kubectl --context goldentooth-k3s --request-timeout=20s get pods -A --field-selector spec.nodeName=harlton -o json
           expected: every existing pod on the node is Running with ready containers (or Completed); a fresh agent may have none (servicelb is off)
[PASS  ] node.hostname: harlton
           cmd: ssh -o BatchMode=yes -o ConnectTimeout=8 -- harlton hostname
           expected: hostname == node name (fatal: a wrong machine ends the run)
[PASS  ] svc.active_enabled: k3s active and enabled; k3s-agent: inactive
           cmd: ssh -o BatchMode=yes -o ConnectTimeout=8 -- harlton 'systemctl is-active k3s'
           cmd: ssh -o BatchMode=yes -o ConnectTimeout=8 -- harlton 'systemctl is-enabled k3s'
           cmd: ssh -o BatchMode=yes -o ConnectTimeout=8 -- harlton 'systemctl is-active k3s-agent'
           expected: the k3s unit (k3s-agent / k3s) is active and enabled, the other one is not active
[PASS  ] svc.no_unattended_upgrade: none
           cmd: ssh -o BatchMode=yes -o ConnectTimeout=8 -- harlton 'ps -eo pid=,etimes=,args='
           expected: no unattended-upgrade run and no other apt/dpkg holder
[PASS  ] node.watchdog: RuntimeWatchdogUSec=15s
           cmd: ssh -o BatchMode=yes -o ConnectTimeout=8 -- harlton 'systemctl show -p RuntimeWatchdogUSec'
           expected: RuntimeWatchdogUSec still non-zero
[PASS  ] node.os: 26.04
           cmd: ssh -o BatchMode=yes -o ConnectTimeout=8 -- harlton 'cat /etc/os-release'
           expected: VERSION_ID per step (26.04; Pi 5s 25.10 until 4.5)
[PASS  ] node.uptime: up 2.6 h; journal boots: 3
           cmd: ssh -o BatchMode=yes -o ConnectTimeout=8 -- harlton 'cat /proc/uptime'
           cmd: ssh -o BatchMode=yes -o ConnectTimeout=8 -- harlton 'journalctl --list-boots --no-pager'
           expected: uptime and boot count printed (a reboot test reads these before and after)
[PASS  ] new.nodes_ready: 3 nodes Ready: dalt,harlton,jast
           cmd: kubectl --context goldentooth-k3s --request-timeout=20s get nodes -o json
           expected: every node in the new cluster Ready
[PASS  ] new.etcd_members: 3 control-plane+etcd nodes: dalt,harlton,jast
           cmd: kubectl --context goldentooth-k3s --request-timeout=20s get nodes -o json   [answer reused]
           expected: number of control-plane+etcd nodes == --expect-servers (agent: 3; server: 4 mid-swap, 3 after the Pi 4 server is removed)
[PASS  ] new.kubevip_leases: plndr-cp-lock=jast (renewed 1s ago), plndr-svcs-lock=jast (renewed 1s ago)
           cmd: kubectl --context goldentooth-k3s --request-timeout=20s get nodes -o json   [answer reused]
           cmd: kubectl --context goldentooth-k3s --request-timeout=20s get lease -n kube-system plndr-cp-lock -o json
           cmd: kubectl --context goldentooth-k3s --request-timeout=20s get lease -n kube-system plndr-svcs-lock -o json
           expected: plndr-cp-lock and plndr-svcs-lock still have holders
[PASS  ] new.api_vip: https://10.4.0.6:6443/readyz -> ok
           cmd: kubectl --context goldentooth-k3s --request-timeout=10s --server https://10.4.0.6:6443 get --raw /readyz
           expected: 10.4.0.6:6443 /readyz ok
[PASS  ] new.control_plane_readyz: ok: ['dalt', 'harlton', 'jast']
           cmd: kubectl --context goldentooth-k3s --request-timeout=20s get nodes -o json   [answer reused]
           cmd: kubectl --context goldentooth-k3s --request-timeout=10s --server https://10.4.0.13:6443 get --raw /readyz
           cmd: kubectl --context goldentooth-k3s --request-timeout=10s --server https://10.4.0.17:6443 get --raw /readyz
           cmd: kubectl --context goldentooth-k3s --request-timeout=10s --server https://10.4.0.19:6443 get --raw /readyz
           expected: each control-plane node's own https://IP:6443/readyz answers ok
[SKIP  ] old.node_count: old cluster not checked
           expected: old cluster node count == --old-nodes N
[SKIP  ] old.node_absent: old cluster not checked
           expected: this node is not in the old cluster any more
[MANUAL] attendant.hello: attendant runs this, not the script
           attendant cmd: look at the phone for 'harlton is up' after the last boot (nothing to run)
           expected: '<node> is up' arrived on the phone (ntfy via lefford); the script has no access to it
[MANUAL] attendant.cross_node: attendant runs this, not the script
           attendant cmd: kubectl --context goldentooth-k3s run gt-xnode-harlton --rm -i --restart=Never --image=busybox:1.37 --overrides='{"spec":{"nodeName":"harlton"}}' -- nslookup kubernetes.default.svc.cluster.local 10.43.0.10
           expected: a pod on the node reaches coredns (on another node) by Service IP and DNS; this creates a pod, so the attendant runs it inside the change record
note: old cluster not checked (no --old-kubeconfig): the old.* checks are SKIP, so the exit status cannot be 0
PASS WITH SKIPS (not a clean pass): 22 passed, 0 failed, 2 skipped, 2 for the attendant (printed, not run)
exit 2
```
