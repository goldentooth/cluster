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
