## home | Overview and getting started
OpsReach lets you control computers, open terminals and transfer files from a browser, and keeps a full record.
Do these in order the first time:
1. Turn on two-step verification or a passkey in [My account](#account). Remote control and changes to settings ask for it.
2. In [Devices](#devices), choose "Add device" and install the agent on the remote computer.
3. When the device comes online, choose "Remote control".
4. If colleagues need access, add them in [People](#users), then assign devices in [Access grants](#access).
5. Set up [recording](#settings/rec), [access policies](#policy) and [alerts](#settings/alert) as needed.
To help someone just once, nothing needs installing: send them the address under "One-off help" on the Overview page. They run the program and read you the 9-digit code.
## devices | Devices
A device is a computer with the agent installed. You can control it, open a terminal, transfer files, and see its processes and services.
To add one:
1. Choose "Add device", enter a name and group, and generate an enrolment code.
2. On the remote computer, open the address shown and double-click the download, or paste the command into an administrator PowerShell (Windows) or a terminal (Linux).
3. If automatic approval was not ticked, come back to Devices and choose "Approve".
The gear on each device opens its settings: group, recording, sound, watermark, on-screen notice and local consent. If a device is offline, check that it is on and has network access. If another device on the same local network is online, you can use "Wake".
To manage and grant access by group, see [Groups](#groups).
## groups | Groups
Groups organise devices and assets, for example "Finance" or "Production servers". Grants, access policies, command rules and batch jobs can all target a group, and machines added later are covered automatically.
1. Choose "New group", enter a name and tick the devices and assets.
2. A machine belongs to one group only. Ticking one from another group moves it.
3. Renaming a group updates the grants, policies, rules and jobs that use it.
4. Deleting a group keeps the machines and withdraws access granted through the group. A group that a policy, rule or job still uses cannot be deleted.
## assets | Assets
An asset is a target without the agent that can be reached through a device that has it: an internal server, database, switch or NAS.
Use assets when:
- the target cannot or should not have software installed (switches, someone else's server, databases);
- a colleague needs to connect but should not know the password.
If every computer has the agent and you have no such targets, you can ignore assets.
To add one:
1. You need an online device on the same internal network as the target. That device is the gateway.
2. Choose "Add asset", pick a type (SSH, RDP, VNC, Telnet, MySQL, PostgreSQL, SQL Server or Redis) and the gateway, and enter the internal address, username and password.
3. Use "More → Test port" to check that the gateway can reach it, then choose "Connect".
When several machines share one account, create it once under "Shared credentials" so the password only changes in one place. RDP and VNC assets need a Linux gateway with xvfb, freerdp and tigervnc-viewer. For Windows computers, installing the agent is the better choice.
## sessions | Remote sessions
Who connected to which machine, when, for how long and why it ended. Administrators can watch, assist in or end a live session.
To find, export or delete recordings, go to [Recordings](#recs). Commands are in [Command history](#cmds).
## recs | Recordings
Find, play, export and delete recordings of remote sessions.
- What you can see depends on your permission. By default, users see their own and administrators see all. Deleting needs the "manage" permission. Set it per person in [People](#users); the defaults are in [Settings → Recording](#settings/rec).
- Deleting asks for a reason and verifies your identity. It removes both the local and the cloud copy, and is kept in the activity log. Nobody except a super administrator can delete their own recordings.
- A locked recording does not expire and cannot be deleted. Use it to keep evidence.
- "Export" gives you an .orr file. Play it with "Open a recording file".
- A recording kept in cloud storage is fetched first when you play it. The window shows progress.
## storage | Keeping recordings in cloud storage or a NAS
Choose the location in [Settings → Recording](#settings/rec), fill in the details, choose "Save", then "Test". The test uploads a 1 MB file, reads it back, compares it and deletes it. Files are encrypted before upload, so the provider cannot read them. If the server key is lost they can never be opened, so back up control.env.
**OneDrive**
1. In the Azure portal, open "App registrations" and create an app. For the redirect URI choose Web and enter the callback address shown on the settings page.
2. Create a client secret under "Certificates & secrets". Under "API permissions" add the Microsoft Graph delegated permissions Files.ReadWrite and offline_access.
3. Enter the application ID and secret on the settings page. For an app limited to your organisation, enter your tenant ID.
4. Save, then choose "Connect account".
**Google Drive**
1. In the Google Cloud console, enable the Google Drive API and set up the consent screen.
2. Create an OAuth client of type Web application and add the callback address shown on the settings page.
3. Enter the client ID and secret, save, then choose "Connect account". While the consent screen is in "Testing", authorisation expires regularly, so publish the app for long-term use.
**Baidu Netdisk**
1. Create an app on the Baidu Netdisk open platform with the callback address shown on the settings page.
2. Enter the app name, AppKey and SecretKey, save, then choose "Connect account". Recordings go into the app's own folder.
**Synology or another NAS**
1. Install WebDAV Server from the Synology Package Center, enable HTTPS (port 5006 by default) and create an account that can only reach the recordings folder.
2. On the settings page choose "WebDAV / Synology NAS" and enter https://NAS-address:5006/shared-folder.
3. If the NAS has no public address, pick a device under "Through device" that is always on and on the same local network. The NAS does not need a public port.
**S3-compatible storage** (Alibaba Cloud OSS, Tencent COS, MinIO, AWS S3 and others)
Enter the endpoint, bucket, region and access key.
**Saving bandwidth**: set an upload limit, upload hours (for example 1-6), a pause while someone is connected and a monthly cap. Sessions that connect directly over the local network are recorded on the remote computer first and sent back within the "return" limit and hours.
## jobs | Batch jobs
Run one command or script on many devices, now or on a schedule.
1. Save the script in "Scripts".
2. In "Run now", pick targets (devices, groups, all Windows, all Linux) and a script, and read the result for each machine.
3. In "Schedules", choose hourly, daily, a weekday or a day of the month.
Try it on one machine before choosing a whole group.
## ai | AI assistant
It can do three things:
- **Explain how to do something**: for example "How do I keep recordings on a Synology NAS?" or "What are assets for?". It answers step by step from this guide, with links to the pages.
- **Configure the platform**: for example "Create a user group called Contractors that can only reach the Production group on weekdays from 9 to 18, always recorded". It checks the current state, lists the changes on a confirmation card, and applies them only after you verify your identity.
- **Troubleshoot**: it reads device metrics, logs, sessions and commands, and suggests causes and fixes.
Do not send passwords, keys or tokens to the AI. It cannot fill them in for you and will tell you which page to use. If no model is configured yet, set one up in [Settings → AI](#settings/ai).
## users | People
Manage who can sign in.
1. Choose "Add person", enter a username and name, pick a role and optionally assign resources.
2. Send the invitation link to the person, who sets their own password.
Roles: a user can only reach resources granted to them. An auditor sees all records but cannot change anything or connect. An administrator manages the platform and can reach everything. A super administrator can also change security and recording settings.
For contractors, set an expiry date and the account is disabled automatically. When someone leaves, use "Offboard" to disable the account, end sessions and withdraw access in one step. Put people with the same job in a user group and grant access to the group.
## access | Access grants
Decide who can reach which devices and assets. Administrators can reach everything; users need a grant.
1. Choose "New grant", pick people or user groups, pick devices, assets or groups, then permissions and a duration.
2. The access overview shows what a person can reach, or who can reach a machine.
3. Users can submit a request themselves, and administrators approve it under "Access requests".
Revoking a grant ends live sessions straight away.
## policy | Access policies
Adds limits on top of grants: when and from which network access is allowed, whether each visit needs approval, whether it is recorded, whether files and clipboard work, and which low-privilege account the terminal uses.
For example: "Production servers only on weekdays from 9 to 18, approved each time and recorded".
1. Choose "New policy" and pick the people and targets. Nothing selected means all.
2. When several policies match, the strictest applies.
3. Approval, hours and source limits do not apply to super administrators.
## rules | Command control
Controls which commands can run in a terminal: block, require approval, allow only these, or alert.
Start from a preset such as "No hopping to other internal machines" or "No sending data out". Commands awaiting approval are handled on this page too.
Command rules prevent mistakes and casual misuse. For a hard limit, use a low-privilege account and "No network from the terminal" in [Access policies](#policy), which the operating system enforces.
## cmds | Command history
Commands run in terminals and batch jobs. Search by person, machine or text, or show only blocked commands.
## audit | Activity log
Every sign-in, remote session, file transfer, grant and settings change. "Verify integrity" shows whether anyone changed the database outside the platform. Only a super administrator can clear old entries, and clearing is itself recorded.
## reports | Reports
Sessions, commands, security, device health and compliance checks for a period. You can export them, or have them sent on a schedule from [Settings → Alerts and notifications](#settings/alert).
## settings | Settings
- General: platform name, time zone, automatic agent updates.
- Account security: idle sign-out, password rules, self-registration.
- Remote access: session length, reasons, one-off help and limits that apply to everyone.
- Recording: whether to record, who can watch, where files go, bandwidth and retention. See [Recordings](#recs).
- Alerts and notifications: offline, CPU and disk alerts, chat bots, email, scheduled reports.
- AI: model provider, endpoint and key.
- Routes and direct connection: relay status and when to connect over the local network.
- Disk space: "How long to keep" under [Settings → Recording](#settings/rec) shows how much recordings, logs and backups use, and sets how many days to keep recordings and logs before they are deleted automatically. "Clean up now" deletes anything older than the days you enter. Locked recordings and the last 30 days of logs are never deleted.
Only a super administrator can change security, recording and notification settings.
## account | My account
Your own two-step verification, passkeys (fingerprint or face), password, signed-in devices, time display, access tokens for external AI, and how remote windows open.
## viewer | Using the remote window
- **Full screen**: the full-screen button on the toolbar, or Ctrl+Alt+Enter. You can turn on automatic full screen under "Display".
- **Quality**: choose it under "Display". Data saver suits weak networks and softens text. Balanced keeps motion smooth and sharpens when still. Sharp and lossless show more detail and use more data. The choice applies at once, and the line below shows the actual resolution, frame rate and data rate.
- **Resolution**: with "Match my window automatically" on, the remote resolution follows the size of your window.
- **Sound**: while sound plays on your side, the remote computer's speakers are muted by default and restored afterwards. You can turn off "Mute the remote computer" under "Sound".
- **Shortcuts**: Win, Alt+Tab, Ctrl+Alt+Del and others are in the shortcut menu.
- **Files**: drag files onto the picture to upload. Download from the file panel.
- The notice at the top of the remote screen shrinks to a thin red line after a few seconds. Move the mouse over it to chat or end the session.
## ipad | On an iPad or iPhone
1. Open the console in Safari, tap Share → Add to Home Screen, and open it from the icon for full screen.
2. There are two touch styles, switched under "Touch style" in the panel: "Direct" acts where you tap, "Trackpad" moves the pointer with your finger.
3. You can right-click without a mouse: hold and release, tap with two fingers, or use the floating right-click button. Hold and move to drag, slide with two fingers to scroll and pinch to zoom.
4. Tap the keyboard button to type. The picture keeps its size and only moves up so that you can see where you are typing.
5. Share or drag files in from the Files app. Save remote files with the system share menu.
## unlock | Unlocking remote Windows with your face or fingerprint
Face and fingerprint data on an iPad, phone or laptop is kept by the operating system and no web page can read it, so it cannot be passed to Windows Hello on the remote computer. You can get the same result this way:
1. Add a passkey in [My account](#account) using your face or fingerprint.
2. Connect to the Windows computer. Under "More" choose "Set up face or fingerprint unlock" and enter the Windows password or PIN you use on the lock screen once. It is stored encrypted and only you can use it.
3. From then on, an "Unlock" button appears while the lock screen is showing. Tap it, use your face or fingerprint, and the platform enters the password.
It only works on the lock screen, and each unlock is recorded.
## direct | Direct connection, routes and VPN
When you and the remote computer are on the same local network, the picture goes directly between them and not through the server, which saves bandwidth and lowers latency. The remote computer records direct sessions locally, encrypted, and sends them back later. In [Settings → Routes and direct connection](#settings/net) you can turn this off or also allow point-to-point across networks.
If a direct connection fails, the relay is used automatically. The route information in the remote window shows "Direct" or the relays in use.
When the remote computer connects to a VPN such as Tailscale or Cisco, the agent reconnects by itself. If the server cannot be reached through the VPN, it uses the original network adapter. If your organisation's VPN client blocks all other traffic, ask the VPN administrator to allow the console address.
## setkeys | Settings reference
Use these keys when changing settings through the AI or the API. Booleans are 1 and 0. Items marked "secret" can only be entered on the settings page.
| Key | Meaning and values |
|---|---|
| brand.name, brand.sub | Platform name and subtitle |
| system.tz | Platform time zone, such as Australia/Brisbane |
| agent.auto_update | Update agents automatically |
| security.idle_hours | Hours idle before signing in again, 0 for no limit |
| security.stepup_minutes | Identity must have been verified within this many minutes before connecting, 0 for not required |
| security.pw_min, security.pw_days | Minimum password length (8–32), days before it must change, 0 for never |
| security.inactive_days | Disable accounts after this many days without sign-in, 0 for never |
| security.allow_register | Allow self-registration |
| security.require_reason | Ask for a reason before connecting |
| security.watermark | Show a watermark on every session |
| security.terminal_deny, security.terminal_alert | Built-in blocked and alerting commands (one regex per line). Prefer command control |
| session.max_minutes, session.idle_minutes | Longest session and idle disconnect, in minutes |
| session.nofiles, session.noup, session.nodown | Block file transfer, uploads or downloads for everyone |
| session.noclip, session.noaudio | Block clipboard or sound for everyone |
| session.direct | Direct connection: off, lan for the same local network only, all to allow point-to-point across networks |
| rtc.ice | Servers for point-to-point across networks, JSON |
| help.who | Who can use one-off help: off, admin, all |
| rec.mode | Recording: device follows each device, all records everything, term records terminals only, off records nothing |
| rec.user_perm | Default for users: none, or own for their own |
| rec.admin_perm | Default for administrators: own, all, or manage to view all and delete |
| rec.retention_days | Days to keep recordings, 0 for no limit by age |
| rec.max_gb | Local space limit for recordings in GB |
| audit.retention_days | Days to keep the activity log and command history, 0 for ever, at least 30 |
| rec.store | Location: local, onedrive, gdrive, baidu, s3, webdav (Synology or another NAS) |
| rec.folder | Folder in the storage |
| rec.local_days | Days to keep a local copy after upload |
| rec.up_mbps, rec.up_hours | Upload limit to storage (Mbps, 0 for none) and hours (such as 1-6, empty for all day) |
| rec.up_idle | Pause uploads while someone is connected |
| rec.up_jobs | Uploads at the same time (1–4) |
| rec.month_gb | Monthly upload cap in GB, 0 for none |
| rec.in_mbps, rec.in_hours | Limit and hours for relays and agents returning recordings to the server |
| rec.onedrive.cloud, rec.onedrive.tenant, rec.onedrive.id, rec.onedrive.secret (secret) | OneDrive: global or cn (21Vianet), tenant, application ID |
| rec.gdrive.id, rec.gdrive.secret (secret) | Google Drive client |
| rec.baidu.app, rec.baidu.id, rec.baidu.secret (secret) | Baidu Netdisk app name, AppKey, SecretKey |
| rec.s3.endpoint, rec.s3.bucket, rec.s3.region, rec.s3.style, rec.s3.key, rec.s3.secret (secret) | S3 endpoint, bucket, region, addressing style path or host, access key |
| rec.s3.via, rec.webdav.via | Device ID to connect through, empty for directly from the server |
| rec.s3.insecure, rec.webdav.insecure | Do not check the certificate. Only for self-signed certificates on an internal network |
| rec.webdav.url, rec.webdav.user, rec.webdav.password (secret) | WebDAV address and account |
| alert.offline_minutes | Alert after this many minutes offline, 0 for never |
| alert.cpu, alert.mem, alert.disk, alert.minutes | CPU, memory and disk thresholds (%), and minutes CPU or memory must stay high |
| notify.kind | Chat bot: off, wecom, dingtalk, feishu, teams, slack, webhook |
| notify.url (secret), notify.sign (secret) | Bot address and signing key |
| notify.device, notify.security, notify.request | Notify about device alerts, sensitive commands, access requests |
| mail.host, mail.port, mail.tls, mail.user, mail.password (secret), mail.from, mail.to | Mail server; mail.tls is ssl, starttls or none |
| report.schedule, report.hour | Scheduled report: off, daily, weekly; hour to send |
| ai.enabled, ai.agent, ai.vision | AI assistant, agent mode, image reading |
| ai.provider, ai.base_url, ai.model, ai.api_key (secret), ai.auth_style, ai.extra_headers (secret) | Model endpoint |
| ai.temperature, ai.max_tokens, ai.prompt | Model parameters and system prompt |
| ai.allow_upload, ai.max_upload_mb | AI attachments |
