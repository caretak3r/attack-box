# Vultr Launch Guide

This guide covers the native Infrastructure bootstrap. A clean VPS has not run this exact release.
**Scripts:** `scripts/vultr-launch.sh` (Mac side) and `scripts/test-vultr-launch.sh` (offline test).

## What you launch

One disposable Ubuntu 24.04 VPS runs the bait service. The VPS holds no data of yours.
The Mac creates it through the Vultr API. The Mac then deploys to it with `scripts/deploy-ubuntu.sh`.

```mermaid
flowchart LR
  Mac[Your Mac] -->|Vultr API: create, open, kill| V[Vultr]
  Mac -->|SSH from your /32, before lockdown only| D
  subgraph D[Decoy VPS: Ubuntu 24.04]
    P[nginx proxy] --> B[Bait in gVisor]
    B --> S[Host shipper]
    F[Falco] --> S
  end
  X[Attackers] -->|tcp 443, after open| P
  S -->|Evidence files| E[Local disk]
  Mac -->|SSH: evidence-pull.sh| E
```

The deploy script installs Docker, gVisor, Falco, nftables rules, auditd and the systemd units.
It builds the bait image on the VPS. The VPS holds no Vultr key.

## Decisions to approve

`scripts/vultr-launch.sh plan` prints the current prices. Nothing is created until you approve each decision.

| # | Decision | Recommended | Other choices |
|---|---|---|---|
| 1 | Plan | `vc2-2c-4gb`: 2 vCPU, 4 GB RAM, 80 GB SSD, $20/month ($0.027/hour) | `vc2-1c-2gb` $10 (tight: Falco, Docker and gVisor share 2 GB); `vc2-2c-2gb` $15; `vhf-2c-4gb` $24 (NVMe). Do not use a 1 GB plan. |
| 2 | Region | `ewr` (New Jersey) | Any of the 33 Vultr regions that offer the plan |
| 3 | Public ports | `443` (default profile) | `443,80,8000,11434` (discovery profile); `none` (closed-ingress build) |
| 4 | Egress control | Accept that the host firewall is the only egress control (see below) | Use a provider with outbound firewall rules |
| 5 | Public listener | Build it first (see "Public listener") | Launch a closed-ingress build only |
| 6 | Vultr API key | A sub-user key with only provisioning and firewall permission | Keep the current key |
Billing is hourly. A powered-off instance still bills. `destroy --yes` stops billing.
The script creates no other billed resource. A forensic snapshot (`kill --snapshot`) bills separately.

## Run order

Before you deploy, confirm you have the reviewed release checkout and deployment approval.

1. `scripts/vultr-launch.sh plan`. Read the checks. Copy the `create` command that it prints.
2. `create --approve <token> --accept-host-only-egress`. The script creates an SSH key, a firewall group and the instance. The firewall allows SSH from your IPv4 /32 only. No public port is open. Wait 3 to 8 minutes.
3. Run `make release-check PLATFORM=linux/amd64` from the clean release checkout. After deployment approval, set `commit` to the full ID from the release record. Run `make deploy PLATFORM=linux/amd64 COMMIT="$commit" APPROVE="$commit"`.

   The launcher uploads an archive of that commit and stages a checksum-pinned OpenTelemetry Collector. It includes vendored Go dependencies when the module uses them. The VPS uses no network during the Go builds.

   The deploy script checks the systemd DNS stub before it switches the host resolver. The gVisor overlay gives the proxy a fixed private address for the bait. The host stores evidence on disk.

   If bootstrap fails after the final firewall is active, inspect the failed stage before a retry. The final firewall blocks new image downloads.

4. Check the evidence files. Use `scripts/evidence-pull.sh` from the Mac or the console `cmd/attackbox-live` with SSH. Wait for the shipper heartbeat. Check the six streams. Check that sandbox egress produces `egress` events. Use `scripts/vultr-launch.sh ssh '<command>'` to look at the VPS.
   For deployment without the Vultr launcher, run `go mod vendor` in the clean source tree before you transfer it to the VPS.
5. Open the Vultr web console for the instance. Make sure it loads.
6. `lockdown --console-confirmed`. The script checks that each approved port has a public listener. It then turns sshd off, deletes the SSH firewall rule and deletes the account SSH key. It removes the local keys.
7. Check evidence collection again. The VPS is now sealed.
8. `open --yes`. The script adds one inbound rule per approved port. Test from a separate host, not from the Mac.

Other commands: `status` (state, rules, 7-day bandwidth, billing), `kill [--snapshot]` (power off), `start` (power on after a false alarm), `destroy --yes` (delete everything in the state file).
Rebuild every week and after every power-off alert: `destroy --yes`, then start at step 1.

## Kill path

Use this procedure when you suspect that the host is compromised. Do the steps in this order. Do not log in to the host to investigate.

1. Close public ingress. From the live release folder, run `./firewall.sh close`, then `./firewall.sh preflight`. The output must be `Closed baseline verified: recorded SSH /32 only.` If the provider API does not respond, delete the public rules in the Vultr console.
2. Run `scripts/vultr-launch.sh kill --snapshot`. The script halts the instance and requests a forensic snapshot. Write down the snapshot ID. Do not download the snapshot. If the script fails, halt the instance and take the snapshot in the Vultr console.
3. Run `scripts/vultr-launch.sh status`. The instance must show `active/stopped/ok`.
4. Revoke the write key that the host uses for off-host evidence. Until that store exists, there is no key to revoke.
5. Rebuild from reviewed source: `destroy --yes`, then start at step 1 of the run order. Do not start the old instance again. Find the entry path before you open ingress again.

After a false alarm only, run `start` instead of step 5. To open ingress again:

1. Move `staging-receipt.json`, `public-https-receipt.json` and `firewall/public-firewall-ledger.json` aside in the release folder. The scripts do not replace these files.
2. Run `python3 verify-staged.py <commit> <bundle-sha>`. The open step accepts a receipt for 30 minutes only.
3. Run `./firewall.sh open <bundle-sha>`, then `python3 verify-public.py` and `./firewall.sh verify-open`. If port 3000 returns 429, the per-address limit is active. Wait 90 seconds, then run `verify-public.py` again.

Rehearsal on 2026-12-11 with the live host:

|Step|Time|
|---|---|
|Close ingress|17 s|
|Halt and snapshot request|9 s|
|Instance stopped, SSH unreachable|9 s after the halt request|
|Snapshot complete (8.8 GB compressed)|about 8.5 min|
|Start, SSH back, all five services active|24 s|
|New staging receipt and open ingress|about 5 min|

Public ingress was closed for 14 minutes in total. A start resets the per-key use counts of the gateway.

## What the script does for safety

- **Approval token.** The token is a hash of plan, region, image, ports and price. A changed price or option invalidates it.
- **Key handling.** The Vultr key comes from the environment or `.env`. It goes to curl through a config file descriptor, never through argv. When the script reads the key from `.env`, it sets that file to mode 600. The script never prints the key or the instance root password.
- **Scope.** The script touches only the IDs in `.vultr/state.json`. The directory is mode 700 and git ignores it.
- **SSH window.** The firewall allows SSH from one IPv4 /32. The script pins an ed25519 host key that it injects with cloud-init. It uses `StrictHostKeyChecking=yes`, key login only, no agent forwarding and no `~/.ssh/config`.
- **Secrets.** The deploy bundle comes from git, so untracked files do not leave the Mac. The script refuses to deploy when a deploy file has uncommitted changes.
- **Lockdown.** The deploy script runs in a detached systemd unit, because stopping sshd can end the SSH session. The Mac then proves that port 22 is closed. The SSH rule and key stay in place until it is closed.
- **Port allowlist.** Only 80, 443, 8000 and 11434 can open.

## Limits you must know

1. **Vultr filters inbound traffic only.** Vultr documents that outbound traffic is not filtered by the Vultr Firewall. The plan requires provider outbound rules that root on the decoy cannot change. On Vultr, the host nftables policy is the only egress control. Host root can remove it.
   Compensation: weekly rebuild; evidence monitoring; `status` shows outbound bytes per day from Vultr. A large rise means a failed egress policy: run `kill`.
   `docs/operator.md` says the provider firewall limits outbound traffic. That statement is false on Vultr.
2. **Public listener.** `compose.yaml` publishes the proxy on `127.0.0.1:8443` and `127.0.0.1:8080` only. No public port reaches the bait today. Today the build is closed-ingress. `lockdown` refuses while an approved port has no public listener. Use `VULTR_PORTS=none` to run a closed-ingress validation build.
3. **Vultr API key.** Use a key with only the permissions necessary for provisioning and firewall changes. Restrict access to your IP.
4. **Ubuntu security updates.** The deploy script replaces the default Vultr Ubuntu mirror with `archive.ubuntu.com`. The firewall permits root and `_apt` to reach the Ubuntu mirrors. At first bootstrap, the script refreshes Ubuntu indexes and runs unattended upgrades before it starts Attack Box. A failure stops bootstrap and leaves the update pending for the next run. Normal runtime access excludes third-party package repositories. Native provisioning opens fixed repository destinations through expiring install-only sets, then clears them. Native Infrastructure retains destination-scoped HTTPS access and periodic DNS refresh.
5. **The admin path shows your address.** SSH stays open from your IPv4 /32 until evidence leaves the host without a pull. Each SSH session and each evidence pull shows that address to the host. This is an accepted risk. After off-host evidence push works, test the console login and run `lockdown --console-confirmed`.
   For the `ssh attackbox` alias, `~/.ssh/config` must offer only `.vultr/bootstrap`. `IdentityFile` lines add up across matching `Host` blocks. Write `Host * !attackbox` for the default block, so that a hostile sshd that refuses the first key does not receive your personal key. Then `ssh -G attackbox` must show one `identityfile` line and `identityagent none`.
   The `edge-exposure` workflow runs every week from a GitHub runner, outside your /32. It fails if TCP 22 or any port other than the ten public ports answers.
6. **Console recovery is not verified on a live instance.** Open the console and make sure that it accepts a login before SSH lockdown.

## Tests

The full local gate runs the launcher and native bootstrap tests. The launcher tests substitute local stubs for `curl`, `ssh`, and `nc`. They check the release guard, archive contents, key handling, and resource scope.

## Native host acceptance

Before public exposure, verify the host services on a fresh, closed-ingress VPS. Check the evidence files for the reporting host and its shipper heartbeat. A passing local release check does not prove on-host evidence collection.
