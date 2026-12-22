# Goldentooth hosts (Ansible)

Host configuration for the Ubuntu nodes, the start of the move off Talos (small-council `plans/goldentooth-off-talos.md`). Run from a machine with the operator's keychain (the ntfy topic is read from it, never committed):

    cd ansible && ansible-playbook site.yml            # all
    ansible-playbook site.yml --limit manderly         # one node first

## Roles

- **watchdog**: systemd pets the SoC watchdog (`RuntimeWatchdogSec`/`RebootWatchdogSec` 15 s, the BCM2835 ceiling), so a kernel hang or a stalled reboot resets the board by itself. Proven Dec 22 on manderly: a forced kernel crash, back Ready 68 s later.
- **sd_flasher**: the SD flashing station. Every Ubuntu node has it; it does nothing until one of the readers in `sd_flasher_readers` (USB `vendor:product`) is plugged in. Insert a card: udev starts `sd-flash@sdX`, which checks the device (a listed reader, USB, removable, 1-256 GiB, not mounted or held), wipes it, writes the current image, reads it back and compares the sha256, ejects it and pushes "card ready" to the phone (failures push too; an empty reader or an unlisted disk stays quiet). A card that already holds the image is only verified and ejected.
  - `sudo sd-flash list` shows the images and the current one; `sudo sd-flash use <name>` picks what the next cards get.
  - Images are downloaded and checksummed by Ansible into `/var/lib/longhorn/sd-flash` (NVMe). `pi4-eeprom-sd-then-net` is Raspberry Pi's Pi 4 bootloader recovery image with `BOOT_ORDER=0xf21` (SD, then network): boot a Pi 4 from it once, wait for the steady green flash (or a green screen on HDMI), power off, then put its real card in.
  - Tests: `python -m pytest ansible/roles/sd_flasher/files`.
