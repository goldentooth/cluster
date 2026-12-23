# Goldentooth hosts (Ansible)

Host configuration for the Ubuntu nodes, the start of the move off Talos (small-council `plans/goldentooth-off-talos.md`). Run from a machine with the operator's keychain (the ntfy topic is read from it, never committed):

    cd ansible && ansible-playbook site.yml            # all
    ansible-playbook site.yml --limit manderly         # one node first

## Running from lefford

The `council` user on lefford (the machine the agents run on) has no macOS keychain and no Vaultwarden session, so the two lookups in `group_vars` cannot run there: the ntfy topic (`group_vars/all.yml`, a keychain read) and the k3s join token (`group_vars/k3s.yml`, a Vaultwarden read). Both are given as extra variables instead, from a private file kept outside every repo:

    # ~/.config/goldentooth/ansible-secrets.yml (mode 0600; never committed or printed)
    k3s_token: "..."
    ntfy_topic: "..."

    cd ansible
    ansible-playbook site.yml --check --limit dalt,harlton,jast -e @~/.config/goldentooth/ansible-secrets.yml   # look first
    ansible-playbook site.yml --limit dalt,harlton,jast -e @~/.config/goldentooth/ansible-secrets.yml

Extra variables beat `group_vars`, so the lookups are never evaluated. Ansible is installed per user (`~/.local/bin`), and the nodes accept the `council` user's own SSH key for their `nathan` account (the inventory's `ansible_user`); the key works only from lefford. A `--check` run of the k3s role against a healthy cluster reports `changed=0`. A `--limit` is a habit worth keeping: `site.yml` reaches every node group.

Each live run still needs a change record first (small-council `infra/changes`). SSH certificates from step-ca are meant to replace that key later.

## Roles

- **watchdog**: systemd pets the SoC watchdog (`RuntimeWatchdogSec`/`RebootWatchdogSec` 15 s, the BCM2835 ceiling), so a kernel hang or a stalled reboot resets the board by itself. Proven Dec 22 on manderly: a forced kernel crash, back Ready 68 s later.
- **sd_flasher**: the SD flashing station. Every Ubuntu node has it; it does nothing until one of the readers in `sd_flasher_readers` (USB `vendor:product`) is plugged in. Insert a card: udev starts `sd-flash@sdX`, which checks the device (a listed reader, USB, removable, 1-256 GiB, not mounted or held), wipes it, writes the current image, reads it back and compares the sha256, ejects it and pushes "card ready" to the phone (failures push too; an empty reader or an unlisted disk stays quiet). A card that already holds the image is only verified and ejected.
  - `sudo sd-flash list` shows the images and the current one; `sudo sd-flash use <name>` picks what the next cards get.
  - Images are downloaded and checksummed by Ansible into `/var/lib/longhorn/sd-flash` (NVMe). `pi4-eeprom-sd-then-net` is Raspberry Pi's Pi 4 bootloader recovery image with `BOOT_ORDER=0xf21` (SD, then network): boot a Pi 4 from it once, wait for the steady green flash (or a green screen on HDMI), power off, then put its real card in.
  - `pi4-ubuntu-26.04` (the default) is built on the station: Ubuntu 26.04.1 LTS server for Raspberry Pi (checksum from the signed SHA256SUMS) plus a cloud-init seed on its boot partition (`templates/seed/`). Every Pi 4 gets the same card: on first boot it names itself from eth0's MAC (`goldentooth_pi4_macs`), takes its IP from the router's reservation, creates `nathan` with the listed SSH keys and passwordless sudo, sets the watchdog, and on every boot says hello to lefford (`goldentooth_hello_url`), which pushes "<host> is up" to the phone; no secret is on the card. Any change to the seed or base builds a new image and removes the old one.
  - Tests: `python -m pytest ansible/roles/sd_flasher/files`.
- **netboot** (manderly primary, oakheart backup): Pi 4 netboot as host services, outside Kubernetes. `gt-netboot-tftp` (dnsmasq, TFTP only, bound to the VIP 10.4.0.7, `tftp-secure` with the tree owned by nobody), `gt-netboot-http` (the card image on :8792), and `gt-netboot-vip`, which floats the VIP: the primary holds it while both services are up; the backup takes it after 3 missed checks of the primary's image server (gratuitous ARP), and gives it back. Not VRRP: Cilium's host BPF drops IP protocol 112 on these nodes. The tree is built from the station's current Pi 4 card (`gt-netboot-build`): its firmware, kernel and DTBs, plus an installer initramfs (static busybox, the two SD modules) that writes the card image to the SD card, verifies it, and reboots into it; it says hello to lefford at each step, retries every 10 min if there is no card or no server, and halts (no loop) if the card already holds the image yet failed to boot. Failover tested Dec 22: 8 s to move, 3 s back.
  - A Pi 4 reaches it once its EEPROM points here: the station image `pi4-eeprom-gt-netboot` (BOOT_ORDER 0xf21, TFTP_IP 10.4.0.7, TFTP_PREFIX_STR pi4/). The old in-cluster netboot (10.4.0.8) is untouched; Pis still pointing there keep using it.
- **ssh_ca** (attended; never in a plain `site.yml` run): SSH certificates from the SSH-only step-ca on lefford (small-council `infra/ssh-ca/agents/README.md`). Per node: a read-only preflight, the pinned `step` CLI (0.31.0, checksum-verified), the CA root (pinned by fingerprint), the user CA key, `/etc/ssh/auth_principals/nathan` (only the principals whose `nodes` include the host's group), a host certificate (`<host>.goldentooth.net` and the address; no bare name) signed on the controller, a daily sshpop renewal timer, and an **additive** sshd drop-in (`10-ssh-ca.conf`: `TrustedUserCAKeys`, `AuthorizedPrincipalsFile`, `HostCertificate`, `LogLevel VERBOSE`, `ExposeAuthInfo yes`). Plain-key logins keep working; nothing here removes a key unless the proof gate below passes.

## SSH certificates (role ssh_ca)

The play "SSH certificates (attended; never in the default run)" carries the tags `ssh_ca, never`, so `ansible-playbook site.yml` skips it. It needs the `step` CLI on the controller (lefford has it) and the `ansible.posix` collection for the break-glass and removal tasks (`ansible-galaxy collection install -r requirements.yml`; nothing else in `site.yml` needs it).

Required variables have **no default** and the role fails when one is unset: `ssh_ca_url`, `ssh_ca_root_fingerprint`, `ssh_ca_user_ca_pubkey` (the key line itself, not a path), `ssh_ca_hosts_jwk_path` (a file on the controller: the `ssh-hosts` provisioner's private JWK, never in git). Give them, and the optional ones, from the private file already used above, never from a repo:

    # ~/.config/goldentooth/ansible-secrets.yml (additions)
    ssh_ca_url: "https://<ca host>:9443"
    ssh_ca_root_fingerprint: "<sha256 of the CA root>"
    ssh_ca_user_ca_pubkey: "ecdsa-sha2-nistp256 AAAA... user-ca"
    ssh_ca_hosts_jwk_path: "/path/outside/any/repo/ssh-hosts.key.json"
    ssh_ca_host_ca_pubkey: "ecdsa-sha2-nistp256 AAAA... host-ca"     # lets the verification check the host certificate too
    ssh_ca_verify_cert_path: "/path/to/a-fresh-agent-cert.pub"          # a fresh user certificate and its key, for the login check
    ssh_ca_verify_key_path: "/path/to/its-key"
    ssh_ca_breakglass_keys: ["verify-required sk-ssh-ed25519@openssh.com AAAA... yubikey A"]
    ssh_ca_notify_script: "/usr/local/sbin/notify.sh"                   # optional; the role does not install it

The principals live in `group_vars/all.yml` (`ssh_ca_principals_for_nathan`, mirroring `agents.yml`); `ssh_ca_enabled` is per group (`group_vars/pi5.yml`, `pi4.yml`, `k3s.yml`).

First run, one host, look first:

    cd ansible
    ansible-playbook site.yml --tags ssh_ca --limit manderly --check -e @~/.config/goldentooth/ansible-secrets.yml
    ansible-playbook site.yml --tags ssh_ca --limit manderly       -e @~/.config/goldentooth/ansible-secrets.yml

The play runs one host at a time (`serial: 1`). Order on a host: preflight (refuses if the controller's address is outside `ssh_ca_allowed_sources`, if anyone but nathan logged in over ssh in the last 30 days, if there is no host ed25519 key, if nathan's `authorized_keys` is empty, or if the CA is unreachable from the node), install (the step CLI is pinned: the tarball must match the sha256 in `ssh_ca_step_sha256` in the role defaults and the release's `checksums.txt`; the pins were taken from the official checksums.txt of smallstep/cli v0.31.0 and cross-checked against the GitHub API digests and a download, so the role trusts this commit rather than whatever the release host serves at run time; a new `ssh_ca_step_version` needs a new pin), break-glass keys, host certificate, then the guarded sshd change: back up the old drop-in, arm a 5-minute revert timer (`systemd-run`), write the drop-in, `sshd -t`, reload (never restart), log in from the controller with **only** a fresh certificate (`ssh_ca_verify_*`), and only then stop the timer. A failure puts the old drop-in back at once. A change of the host certificate alone (the drop-in already in place) goes through the same guarded block: sshd is reloaded, and the verification compares the certificate sshd serves (`ssh-keyscan -c`) with the file just installed, so the old one cannot stay in service unnoticed. **The revert timer is transient** (`systemd-run`, not a persistent unit): if the node reboots within the 5 minutes, the pending revert is lost, and the node comes back with the new drop-in whether or not a certificate login was ever verified. Do not reboot a node during a run; if one did, verify a certificate login by hand (or keep the break-glass key at hand) before trusting it. If `ssh_ca_verify_cert_path` is unset the run says so loudly and leaves the timer armed (the change undoes itself in 5 minutes) unless `ssh_ca_unverified_keep=true`. `ssh_ca_lockdown: true` (default false) additionally writes `PasswordAuthentication no`, `KbdInteractiveAuthentication no`, `PermitRootLogin no` and `AllowUsers` from `ssh_ca_allowed_sources`; do not combine it with a first enrollment.

**Host certificate.** Signed on the controller: `step ca token` (the JWK and, if encrypted, `ssh_ca_hosts_jwk_password_file`, are only ever named by path on its command line; an encrypted JWK without a password file fails before anything runs, so nothing prompts mid-run), then the token goes to the CA in the body of `POST /1.0/ssh/sign` through Ansible's `uri` module over TLS pinned to the root (never `step ssh certificate --token`, which would put the token on a command line where another local user could read it from `/proc` and redeem it first). A certificate is reissued when it is missing, due (under a third of its life left), for another key or other names, or not signed by `ssh_ca_host_ca_pubkey`; that key is therefore **required whenever a host certificate already exists** (the role fails without it rather than keep a certificate of an unknown CA). The certificate being replaced is kept in `ssh_ca_backup_dir` (`host-cert.prev`), with a marker `host-cert.unverified` until a certificate login has worked with the new one: a failed verification puts the previous certificate back (rescue or revert timer), and a later run that finds the marker goes through the guarded block and verification again instead of calling the unverified certificate current. The role's `ssh_ca_renew_alarm_below: 120h` is what actually decides when the phone is told: renewal through the CA is attempted daily from the moment under a third of the life is left (about 10 days of a 30-day certificate), and only if such an attempt fails **and** under 120 hours (**5 days**) remain does the phone hear about it. The design note's "alarm at 14 days left" does not match this: with 30-day certificates 14 days left is still before the first renewal attempt, so nothing could have failed yet. If you want the alarm at 14 days, set `ssh_ca_renew_alarm_below: 336h` (it would then fire on any failed attempt, which starts at about 10 days: so effectively at the first failure).

**Removing the old plain key** is a separate, guarded step and never part of enrollment. Use its own tag; `--tags ssh_ca` would re-run the enrollment:

    ansible-playbook site.yml --tags ssh_ca_remove_plain_keys -e ssh_ca_remove_plain_keys=true \
      -e '{"ssh_ca_plain_keys_to_remove": ["ssh-ed25519 AAAA... old"]}' -e ssh_ca_proof_ledger=/path/to/ledger.json \
      -e ssh_ca_remove_confirm_controller_cert=true -e @~/.config/goldentooth/ansible-secrets.yml

All the checks run for **all** the hosts of the play before the first key is removed (`site.yml` runs the role with `serial: 1`, so the gate looks at every host by delegation, once, up front; an unreachable host, or one lacking a break-glass key, stops the play with nothing removed). It refuses unless all of this holds (as strict as `prove-nodes check`):

- `ssh_ca_remove_confirm_controller_cert=true`, your attestation that **the controller's own ssh to the nodes already uses a certificate** (otherwise removing the plain key cuts Ansible off). The role also checks it: through Ansible's own connection to each node (no `become`) it reads `$SSH_USER_AUTH` (written by sshd's `ExposeAuthInfo`, which the drop-in turns on) and requires a `publickey ...-cert-v01@openssh.com` line, so a connection configured in your ssh config is what is proven;
- the proof ledger written by `prove-nodes` shows, for **every** host of the inventory groups `pi5:pi4:k3s` (always all of them; `--limit` and any `-e` cannot narrow it: the verdict is computed inside the assert, not stored in a variable, and the play's hosts must be among them), a certificate login (not a failed attempt) newer than `ssh_ca_proof_max_age_days` (7; above 0 and at most 30) with an integer serial and a principal starting with `agent-`, and a `ca_down_drill` newer than that whose `ca_down_drill_hosts` covers every one of those hosts; times more than 5 minutes in the future are refused;
- the ledger file on the controller is a regular file (not a symlink), owned by the user running Ansible, mode 0600 or stricter, and readable;
- `ssh_ca_breakglass_keys` is non-empty **and at least one of those keys is in `authorized_keys` on each node** with the same key type and blob, on a line with no options except `verify-required`. A break-glass key must be usable from anywhere, so a copy restricted with `from=`, `command=`, `restrict`, `cert-authority`, `principals=` or `no-touch-required`, a key that only appears in another line's comment or option, and a line whose declared type differs from its blob, do not count.

Only the listed keys are removed (`ansible.posix.authorized_key`, `exclusive: false`).

Tests: `python3 -m pytest ansible/roles/ssh_ca/files` (needs pytest and pyyaml; ansible-playbook, ssh, sshd and ssh-keygen on PATH). They render the templates, run an unprivileged sshd (`-t`, `-T` and a real certificate-only login on a loopback port), exercise the renewal script's exit codes, the guarded sshd change (`tasks/sshd.yml`) against a fake node (fake `systemctl`/`systemd-run`, the real unprivileged `sshd -t`), the preflight, the pinned step install from a `file://` release, the host-certificate issuing against a fake HTTPS CA API, and the removal guard against fake ledgers and fake `authorized_keys`, all under temp directories. Nothing has been run on a node.
