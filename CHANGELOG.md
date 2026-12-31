# Versions

🇫🇷 [En français](CHANGELOG.fr.md)

This file and its French version feed the GitHub Release descriptions: one section per version, latest first.
CI rejects a version that is missing from either file.

## 0.3.15

- **Vulnerabilities (CVE) now optional**: off by default, on installation and on upgrade. To turn them on: **Integrations → Vulnerabilities (CVE)**, where the download volume and the memory used are announced first.
- **Debian vulnerabilities**: the list used by 0.3.14 stopped in October 2024. Homeostat now reads the one that is maintained, and refuses a list that is too old instead of calling it up to date.
- **Windows vulnerabilities**: Microsoft's bulletins were never read, and downloaded for nothing every 2 hours. An unreadable answer is no longer requested again before the next day.
- **LXC containers**: a reboot is now noticed. Before, a "Reboot not confirmed" alert opened by mistake, and the check after a patch was not run.
- **`smartmontools`**: offered only if the machine has a readable disk, so no longer on a Raspberry Pi with an SD card. Its service is disabled if it finds nothing to watch, instead of staying failed.
- **Disk health**: the VirtIO disks of a Windows virtual machine are no longer shown, "0" becomes "Disk 0", "No readable disk" is written when that is the case, and wear is hidden when `smartctl` does not know the model.
- **Adding a Debian machine**: the command also works as root without `sudo`.
- **Homepage**: the address of Homeostat can be changed in the window with the block to paste.
- **Scripts**: PowerShell examples for a Windows machine.

**Upgrade**: the server first, then the agents.

- **Vulnerabilities (CVE)**: turn them back on if you used them. The old lists are deleted.
- **Agents**: "Update the agent" for LXC containers, `smartmontools` and virtual disks.
- **Raspberry Pi in alert because of `smartmontools`**: `sudo apt remove smartmontools`.
- **Database**: one automatic migration at startup, which only deletes the vulnerability lists. To go back to 0.3.14 afterwards, restore a backup made before.

## 0.3.14

- **Update sources**: for each Debian machine, the list of its apt repositories, with the file that declares them and whether they answer. Each update shows the repository it comes from. Homeostat changes nothing on the machine.
- **Vulnerabilities fixed (CVE)**: each update shows the vulnerabilities it fixes, their severity, and whether attackers already exploit them. For Debian and Windows Update.
- **Scripts before and after a patch**, per machine or per group, reserved to administrators. If the script before fails, the patch is cancelled.
- **Check after a patch**, optional: service running, port open or web page answering. An alert opens if something does not come back. **Check** button to run it by hand.
- **End of support** of Debian and Windows: date on the machine's page, alert 90 days before.
- **Disk health** (SMART): condition, temperature, wear and bad sectors, with an alert. On a physical Debian machine, a button installs `smartmontools`, which is used to read them.
- **Homepage widget**: four counters in number of machines (security, updates, to reboot, problems) and the clickable list of machines needing action. The block to paste is in **Integrations → Homepage**.
- **Maintenance mode**: button on a machine's page, to turn its alerts off for 1 h, 4 h, until tomorrow or 7 days. Scheduled patches keep running; anything not fixed by the end is reported.
- **Weekly summary**: one message a week with the patches done, the failures and the machines needing action. Tick it in a notification, in the settings.
- **CSV export**: **Export** button on the Hosts page, for the machines shown.
- **README**: what to install beforehand (`curl`, `sudo`…), for the server and the machines.

**Upgrading**: the server first, then the agents.

- **Agents**: "Update the agent" to get the repositories, Debian vulnerabilities, scripts, checks and disk health. Older agents keep working without them; a patch with scripts is refused for them.
- **Outgoing access from the server**: vulnerability lists are downloaded once a day from `osv-vulnerabilities.storage.googleapis.com`, `raw.githubusercontent.com` and `api.msrc.microsoft.com`. Nothing about your machines is sent. A list is kept 7 days at most. To change this or stop it all: **Integrations → Vulnerabilities (CVE)**.
- **Zabbix template**: import it again only if you want it to stay quiet during maintenance too, after updating the server.
- **Database**: two automatic migrations at startup (columns added to the hosts and the updates, two tables), no data touched. To go back to 0.3.13 afterwards, restore a backup made before the update.

## 0.3.13

- **Rename a machine**: pencil next to its name, on its page. Zabbix, Portainer, the policy and the history follow; the machine's own hostname does not change.
- **Processor and memory**: model, number of cores and threads, and RAM, in the machine's **System** tab.
- **"Contacts" becomes "Notifications"**, in the settings. What is already configured stays as it is.
- **Release notes**: in the "Version" window, in French or English depending on the application's language. GitHub Releases and the technical documentation also exist in both languages.

**Upgrading**: the server first, then the agents.

- **Agents**: use "Update the agent" to get the processor and memory. Older agents keep working without them.
- **Zabbix template**: unchanged, nothing to import again.
- **Database**: one automatic migration at startup (one column added to the hosts), no data touched. To go back to 0.3.12 afterwards, restore a backup made before the update.

## 0.3.12

- **Fix, refused scans**: scanning the whole fleet could make one or two scans fail with "internal error (database)". When several hosts answered together, the database refused a write instead of waiting its turn. Inventories, alerts and Portainer readings now wait.
- **Fix, alerts**: when the periodic check ran at the same time as an inventory, an alert could briefly go back to its previous state.
- **Agent**: an inventory refused by a busy or restarting server is sent again three times in under a minute, instead of marking the scan as failed.
- **Homeostat version**: the check no longer needs a GitHub token. The "Version" window shows what is new in every version released since yours, and the update command to copy (Debian package or Docker).
- **Contacts**: a message when a new version of Homeostat is released, for contacts that have the "New version on GitHub" event.
- **Licence**: all rights reserved, in the `LICENSE` file.

**Upgrading**: updating the server is enough to fix the scans.

- **Agents**: optional. 0.3.10 and 0.3.11 agents benefit from the server fix; they are marked "Old agent".
- **Zabbix template**: unchanged, nothing to import again.
- **Database**: one automatic migration at startup (two columns added to the table of the published version), no data touched. To go back to 0.3.11 afterwards, restore a backup made before the update.

## 0.3.11

- **Group colour**: a palette of 40 colours, visible as soon as the window opens. One click is enough and the preview follows. Below it, a shade square and a hue bar for fine tuning with the mouse or keyboard. The `#RRGGBB` code becomes optional. A colour already in use has a dot, with the group's name on hover.
- **Tasks**: "Refresh" button and time of the last refresh, as on the Hosts page. Filters, expanded batches and position in the list are kept.
- **Security, installation files**: `/install.sh`, `/install.ps1`, `/downloads/*` and `/api/v1/downloads` are no longer served all the time, neither on 7171 nor on 7272. They open when a host is waiting for its agent (valid token) and close 30 minutes after it enrols, or when the token expires. The rest of the time: error 404. An enrolled agent can always download its update, and a signed-in administrator the files on the Settings page.

**Upgrading**: updating the server is enough. The 0.3.11 agent is identical to 0.3.10 apart from its number: updating it is optional, but 0.3.10 agents are marked "Old agent". It is a good opportunity to try the "Update agent" button, on one host first. An old installation command can no longer be run again as is: get a new one with "Re-enrol", or install the package from the Release.

## 0.3.10

- **Lost scan**: an inventory the agent could not deliver (server stopped, both restarting at once) is sent as soon as contact is back, instead of waiting for the next interval, sometimes the next day. After a boot, "Reboot required" and the uptime are therefore corrected within minutes. If the repositories were not answering yet, the search is repeated several times.
- A host's page reports an **inventory that is late** compared with the expected schedule.
- **Zabbix, security**: the template's example address led to a real domain, which could have received the monitoring token. It is replaced by an address that leads nowhere, and a "Homeostat address not set" alert asks you to fill it in.
- "Add a host" warns when no fallback IP address is set, and explains the errors `curl: (6)`, `(7)` and `(28)`.
- **Version**: the latest published version is checked at every sign-in and once a day, even without the GitHub integration. Clicking the version, under the logo, shows the result, the reason for a failure and what to do. As the repository is private, a GitHub token is needed: it is saved right there. The automatic check can be stopped in the same place.
- **Patches becomes Tasks** in the menu and wherever scans, containers or reboots are also involved. An action on several hosts forms a single line, "Scan of 11 hosts: 8 completed, 2 running, 1 failed", which can be expanded. Running tasks come first, and the message shown after an action leads to the task.
- **Hosts**: "Refresh" button and time of the last refresh, without losing filters or selection. "Update containers" is greyed out if one of the chosen hosts does not have Docker management, with their names on hover. The same button exists on a group's page.
- **Group colours**: yellow, turquoise, pink and brown added, and a custom colour (`#FF0000`), with a preview in light and dark themes.
- **Language**: French, English or Spanish, in the System section of the menu. It applies to the whole application, including the sign-in page, alerts, notifications and installation scripts, without restarting the server. A task's log stays as the agent wrote it.
- **Zabbix**: the template is offered in the application's language, with a choice of the others.
- **Update the agent** from a host's page, or several from the list. An agent older than the server is marked "Old agent". Nothing is automatic.
  - The file comes from the Homeostat server; its fingerprint is checked and it is tried before anything is replaced. A running task finishes first.
  - If the new agent does not reach the server within two minutes, the old one comes back by itself.
  - On several hosts, only one per system goes first. The others wait for it to succeed.
- The logo can be displayed from another page (Homepage, Dashy…). Everything else remains reserved for Homeostat.
- Container log without colour codes, and no more `closed pool` error on shutdown.

**Upgrading**: update the server, then **the agents, by hand one last time**: the fix for lost scans is in the agent, and the "Update agent" button only works from a 0.3.10 agent. Agents 0.3.9 and earlier keep working, but their button leads to the installation command ("Re-enrol"). On Debian, `apt install ./homeostat-agent_0.3.10_<architecture>.deb` is enough. Import the Zabbix template again: a macro already filled in on the host keeps its value. If the token was created before the address was set in Zabbix, replace it as a precaution.

## 0.3.9

- **arm64 agent**: Raspberry Pi and other 64-bit Debian systems. The installation command chooses between amd64 and arm64 by itself, and "Add a host" shows the available architectures. If the server does not have the agent for the machine, the installation says so clearly.
- Raspberry Pi: Raspberry Pi OS kernels are recognised by the "Linux kernel" banned category and by "Reboot required". Its repositories are not suggested in the GitHub tracking.
- The agent packages published here also install on Debian 12; until now they required Debian 13.
- **Version next to the logo**, with "up to date" or the new version available. It needs the GitHub integration to be enabled and a token that can read this private repository; otherwise it says "not verified".
- **Group colours**: grey, blue, green, orange, red or purple, wherever the group's name appears. None by default.
- **Change group** for several hosts at once from the list, and "Add hosts" from a group's page. A warning is shown if the destination group has its own policy. One audit line per host.
- Windows: `MapsBroker` no longer triggers the "Services" alert. Any other service can be ignored host by host from its page.

**Upgrading**: update the server. Nothing to do on agents already installed. With Docker, the first build takes longer (arm64 agent added). For a Raspberry Pi, open port 7171 towards the server, then "Add a host".

## 0.3.8

- New **Integrations** page (System menu); only administrators can change its settings. Everything there is off by default. Zabbix moves there from Settings; its token keeps working.
- **Portainer**: once connected, its stacks appear in the host's Containers tab, with the new image versions. "Update" asks Portainer to redeploy them from Git. If the new version does not start, the previous image is put back.
  - Manual by default, even if the host's policy is automatic. Automatic mode is enabled stack by stack, and the order can be chosen.
  - Never started or redeployed: a stopped stack, Homeostat's own stack, Portainer itself.
  - A container that goes through another one's network (VPN) is redeployed after it.
  - The API key is encrypted and only sent to a certificate that is trusted or accepted. Stack variables are neither stored nor displayed.
- **GitHub**: reports the version published by a project when apt does not offer it yet, on the host's page and in Software. Nothing is installed and the host stays "up to date". Packages installed from outside the Debian and Proxmox repositories whose page is on GitHub are suggested; a project can also be added by hand.
- A version can be ignored until the next one. New "New version on GitHub" event for contacts, sent once per version.
- Changing page while a host's page is loading no longer brings you back to it.

**Upgrading**: the server is enough. Suggested GitHub projects also need an agent of this version; adding them by hand works with older ones. For Portainer, open the firewall from the server to its port (usually 9443). A redeployment recreates all the containers of the stack, even those already up to date. Creating or revoking the Zabbix token now requires an administrator account.

## 0.3.7

Fixes only, from putting 0.3.6 into production.

- Windows agent 0.3.6 unusable: it crashed on startup (`0xC0000005`). Its code had not changed, but it had been built with a newer version of Rust. The Rust version is now pinned, and a version is only published if its agent starts on Windows.
- Windows installer: the new agent is tried before touching the one in place. If the installation fails, the old agent is put back and its service restarted.

**Upgrading**: update the server, then run the installation command again on Windows machines. Debian agents can stay on 0.3.6.

## 0.3.6

> **Do not install this version's Windows agent**: it crashes on startup. The server and the Debian agent are not affected.

Fixes only, from testing 0.3.5.

- Moving from 0.3.4: if backups were already being written to the server's disk because no share was mounted, contacts are now notified.
- False "share not mounted" alert after an update or after restoring a 0.3.4 backup, although the share was mounted.
- The message tells a share that is not mounted from another share mounted in the same place.
- Opening a backup and then cancelling no longer writes "restored" in the service log.
- Documentation: installation from the Releases, updating, and backup commands on an NFS share.

**Upgrading**: only the server changes. 0.3.4 and 0.3.5 agents can stay in place.

## 0.3.5

Fixes only, from testing 0.3.4.

**Backup**

- `homeostat-server restore` with a wrong password or a damaged file prevented the server from starting at the next restart. The command no longer leaves anything behind.
- Network share not mounted: the backup was written to the server's disk and reported as successful. It now fails, writes nothing and notifies contacts.
- Contacts are reminded of a failing backup every day, no longer just the first time.
- Power cut just after confirming a restore: the confirmation is no longer forgotten.
- `homeostat-server backup -o`: a folder created by the command belongs to the service.

**Agents**

- Server restarted before the network was ready: the port 7171 certificate lost the fallback IP. Only agents set to strict name checking were affected.
- `homeostat-server info` no longer changes this certificate.

**Interface**

- An open window closes when you change page.
- Too many wrong two-factor codes: the message says so right away.

**Upgrading**: only the server changes. 0.3.4 agents can stay in place. If backups go to a share, check that it is mounted.

## 0.3.4

**Accounts and rights**

- Two-factor authentication: 6-digit code from an app (Google Authenticator, Microsoft Authenticator, Aegis, Bitwarden…) and 10 recovery codes. Optional; an administrator can enforce it for accounts that make changes, or for everyone.
- User groups: for each section, no right, read, or read and change, on the whole fleet or some host groups. New "According to groups" role, with no rights of its own.
- "Settings" is now only visible to administrators and to groups with the right to it.
- "My account" page: password and two-factor authentication (click your name, at the bottom of the menu).

**Backup**

- Automatic backup every day, encrypted with a password, in the folder of your choice. A failure notifies contacts.
- Restore and import from the interface or the command line: the content is shown before the current configuration is replaced, and the current one is set aside.

**Agents**

- An agent reaches the server by its name, then by its IP if the name does not answer, and goes back to the name as soon as possible. Addresses are set in Settings. An installation command is offered for each.

**Fixes**

- LDAP and SQLite libraries updated: the 9 known vulnerabilities reported by `cargo audit` are fixed.
- Removing a host from its group ("No groups") had no effect.

**Upgrading**: the server first, then the agents (the fallback address needs the new agent). Everyone will have to sign in again once. No re-enrolment. Going back to an earlier version is impossible without restoring a copy of the data: make one beforehand.

## 0.3.3

Fixes only, from testing 0.3.2.

- Machine restarted just as a job was being delivered to it: the job starts again as soon as the agent calls back. It used to block the next ones of the same type for 10 minutes.
- Host page: buttons and tabs no longer move when an operation starts or ends.

**Upgrading**: only the server changes. 0.3.2 agents can stay in place; update older ones.

## 0.3.2

Fixes only, from testing 0.3.1.

- Machine losing power just after a job started: the job stayed "running" for up to 4 h and blocked the next ones of the same type. The agent now keeps track of it on disk, and resumes it or marks it as failed when it is back.
- If the agent has lost a job all the same, the server marks it as failed within about 2 minutes. This also releases a job that is already stuck, as soon as the agent is updated.
- A job closed because the agent did not answer (lost, or timed out) now opens an alert and notifies contacts, like any other failure.
- `SHA256SUMS` contains the names of the Release files: `sha256sum -c SHA256SUMS` works in the download folder.

**Upgrading**: server and agents, in any order. The fix needs both. No re-enrolment.

## 0.3.1

Fixes only, from testing 0.3.0.

**Containers**

- Machine losing power while updating a service whose network is used by other containers (VPN): those containers stayed stopped although the job was successful. They are now recreated on resume.
- If one of them cannot be recreated, the job fails instead of giving a mere warning.
- A container whose network has disappeared is marked "To recreate", with a critical alert and the command to run.
- With "Clean up after a successful patch", the image of a rejected version is removed.

**Server**

- Updating the package no longer asks a question about `server.toml` and no longer fails without a terminal. The file in place is kept. An update to 0.3.0 that got stuck is completed by installing 0.3.1.
- After a server restart, Zabbix and the console no longer report the whole fleet as offline.
- Telegram: "bot token rejected by Telegram" instead of "response 401 Unauthorized Unauthorized".

**Agents**

- Debian: another running `apt` no longer opens a false "repositories unreachable" alert, the agent waits its turn (10 min at most).
- Windows: Defender definitions count as security updates. With "Security only", they are therefore installed automatically.

**Upgrading**: server, then agents (the container, apt and Windows fixes are in the agent). No re-enrolment.

## 0.3.0

**New**

- **Contacts** (Settings → Contacts): e-mail (SMTP), Discord, Telegram, ntfy, Gotify and webhook. Each contact has its own events and a test button.
- **Docker Compose containers**: "This machine has Docker" box when adding a host, or the Containers tab afterwards.
  - If Docker or Compose is missing, the tab shows what was looked for, what is missing and the command to fix it.
  - Update service by service. If the new image does not start, the old one is put back into service and that version is no longer offered automatically.
  - A container can be banned, on the host or in a policy (`docker:postgres*`).
- **Check frequency**: 5 min, 30 min, 1 h, 1 day or custom, with all updates or security only.
- **Zabbix** (Settings → Zabbix): one file for 7.0 LTS and one for 8.0, each with a template for a native server and one for a containerised server.

**Changes**

- "Instant" mode is now called "Automatic". Existing policies are kept.
- After a failure, automatic mode resumes as soon as an update has succeeded, without waiting for the hour to end.

**Good to know**

- Going back to the previous image does not restore a container's data: ban databases, or back them up first.
- "Security only" does not filter containers: a registry does not say whether an image fixes a vulnerability.

**Upgrading**: install the new server, the database is migrated at startup. Only container management needs a 0.3.0 agent; it installs without re-enrolling the machine.

## 0.2.0

**New**

- **New interface**: dark and light themes, menu in sections with counters.
- **Dashboard**: fleet status, systems, pending updates over 30 days, open alerts.
- **Live log** of patches, with steps and progress.
- **Alerts page**: severity, history, automatic or manual resolution.
- **Global search** (`Ctrl K`) in hosts, packages and patches.
- **Progress when adding a host**: agent connected, inventory received, ready.

**Fixes**

- The selection of updates is no longer lost when the host's page refreshes.

**Upgrading**: the server / agent order does not matter. The live log needs a 0.2.0 agent.

## 0.1.3

**New**

- **Check after a reboot**: when Homeostat reboots a machine, it checks that it comes back and that no service has failed. The outcome is in the job and on the host's page.
- `host.reboot_timeout`, `host.reboot_failed_units` and `host.rebooted` webhooks.

**Fixes**

- Running the installation command again on a machine that is already enrolled no longer breaks anything: the certificate is kept.
- Scripts keep Linux line endings, even in a clone made on Windows.

## 0.1.2

**New**

- **Offline and back-online webhooks** (`host.offline`, `host.online`), only once per absence.
- **Disk space**: alert before a patch fails for lack of space (`/`, `/boot`, `/var` and Windows volumes).
- Packages held by `apt-mark hold` are shown as such.
- **Clean up after a successful patch** option (`apt-get autoremove`), off by default.
- Windows applications installed for a single user are listed, with a warning.

**Fixes**

- An interrupted repair is resumed, and only reported as successful if dpkg and apt are really healthy.
- Half-installed packages are reinstalled.
- After a power or network cut, a patch no longer stays "sent" for 10 minutes.
- After an interrupted patch is resumed, the planned reboot does take place, within the maintenance window.
- The preview of a repair also counts the packages to configure.
- Accents in the Windows installation command are displayed correctly.

## 0.1.1

**Debian patch fixes**

- apt and dpkg carry on if the agent stops during a patch; the agent then picks the job up again and reports the real result.
- "Reboot required" is no longer shown permanently.
- Unreachable repositories: the error is reported, the last known list is kept and no patch is started.
- No more reboot after a failed patch or if packages are badly configured.
- The outcome is computed from the real state of the packages, and the error shown names the package at fault.
- A scheduled patch no longer starts up to 59 seconds early.

**New**

- **Repair** job, with a preview of the removals before applying them.
- **Maintenance window**: a scheduled patch that could not start in time is postponed to the next slot.
- A stuck job can be abandoned.

**Security**

- The initial administrator password is no longer written to the logs, and must be changed at first sign-in.

**Upgrading from 0.1.0**: install the 0.1.1 agent by hand (`apt install ./homeostat-agent_0.1.1-1_amd64.deb`) **before** starting a patch. If a patch updates the 0.1.0 agent, dpkg is interrupted and the machine has to be repaired.

## 0.1.0

First version (tag only, no Release).

- Server with a web interface (7272) and an mTLS agent channel (7171); Debian 13 and Windows agents.
- apt, Windows Update and winget updates: manual, instant or scheduled, per host, per group or for the whole fleet.
- Updates banned by category or one by one.
- Local accounts, LDAP / Active Directory and OIDC, with three roles and an audit log.
- Installation with a `.deb` package or Docker.
