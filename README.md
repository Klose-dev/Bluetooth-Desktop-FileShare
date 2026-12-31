# Bluetooth Desktop FileShare

A polished PySide6 desktop application for exchanging files and private messages directly between Windows
computers over Bluetooth, with local SQLite persistence, primary-administrator governance, SHA-256 integrity
checks, and real Microsoft Defender inspection.

The UI follows the supplied Stitch design export: dark navy authentication screens and sidebar, a light
workspace, electric-blue accents, role-based navigation, and administrator governance screens.

---

## Quick start

Requirements:

- Windows 10 or 11 (the Bluetooth RFCOMM transport and Microsoft Defender integration are Windows-specific)
- Python 3.10+
- A working Windows Bluetooth adapter for real peer-to-peer transfers

```powershell
cd BluetoothDesktopFileShare
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
python main.py
```

An existing `.venv` in the project folder can be reused directly: `.\.venv\Scripts\python.exe main.py`.

### Default accounts

The first run creates a local SQLite database and seeds a sample workspace.

| Account | Email | Password | Role |
| --- | --- | --- | --- |
| Alex Rivera | `admin@fileshare.local` | `Admin123!` | Primary Administrator |
| John Doe | `john.doe@fileshare.local` | `User1234!` | Regular User |

Seeded sample regular users (Sarah Jenkins, Marcus Vance, Priya Nair, and pending accounts Elena Rostova
and David Chen) also use `User1234!` when active. The seeded records are sample workspace data for
exploring the UI; they are not proof of real transfers on your machine.

Change the default passwords before using this on a real network. Use the Settings page or
`create_admin.py` (below) to update them.

### How to log in

1. Start the application with `python main.py` or `.\.venv\Scripts\python.exe main.py`.
2. On the login screen, enter either the account email address or username.
3. Enter the account password and select **Login**.

Regular users, such as John Doe, are signed in immediately when the account is active. Pending,
rejected, suspended, or unknown accounts cannot enter the workspace.

Administrator accounts require multi-factor authentication. On the first administrator login, the
application opens an authenticator enrollment step. Scan or add the displayed authenticator secret,
enter the six-digit code, and save the recovery codes. Later administrator logins require the current
authenticator code or a recovery code.

For a clean demo login, use:

```text
Username or email: john.doe@fileshare.local
Password:          User1234!
```

Change all demo passwords before using the application on a real network. Never share administrator
recovery codes or commit real credentials to source control.

---

## Local data and resetting the demo

Everything is stored locally; no MongoDB, cloud service, or network server is required:

- Database: `%USERPROFILE%\.bluetooth_desktop_fileshare\fileshare.db`
- Incoming staging: `%USERPROFILE%\.bluetooth_desktop_fileshare\staging\`
- Quarantine: `%USERPROFILE%\.bluetooth_desktop_fileshare\quarantine\`
- Before applying a database upgrade, the app creates a SQLite backup in `%USERPROFILE%\.bluetooth_desktop_fileshare\backups\`.

Reset the database and restore the seeded accounts/sample workspace:

```powershell
python create_admin.py --reset-demo
```

Or delete `fileshare.db` (and its `-wal`/`-shm` files) while the app is closed; the next launch re-seeds it.

Override the database location with the `FILESHARE_DB_PATH` environment variable. This is useful for
tests or running an isolated copy.

---

## What the application does

### Regular User screens

- **Dashboard** — workspace summary, quick actions, active transfer and security status.
- **Files** — pick files or folders (folders are zipped), select one or more trusted recipients, add a note,
  and create independent outgoing transfers.
- **Messages** — private conversations with trusted contacts; messages are delivered over the same
  Bluetooth connection and queued locally when a contact is offline or the transport is unavailable.
- **Transfers** — live send/receive states, progress, speed, pause/resume/cancel, retry, and inspection
  results. No queued item is marked delivered unless the remote computer acknowledged it.
- **Contacts & Devices** — authorized contacts, device cards, availability checks, and device details.
- **Security** — Defender status, file inspection history, quarantine list, manual file scan, and deletion
  of quarantined files.
- **Notifications**, **Settings**, and **Help & Support**.

### Administrator screens

- **Administrator Dashboard** — account, device, approval, transfer, and security totals.
- **User Management** — account directory, details, approval actions, role changes, suspension and
  reactivation requests.
- **Network & Devices** — Windows Bluetooth discovery, manual device entry, admission and revocation
  requests, device details and availability checks.
- **Approval Centre** — pending and resolved requests with the Primary Administrator decision record.
- **Safe Mode Management** — Safe Mode state and Primary-Administrator-approved activation/deactivation requests.
- **Security Centre** — Defender health, organizational inspection history, quarantine management, and
  security actions.
- **Audit Logs** — filterable governance, device-admission, security, and transfer events.
- **Notifications**, **Administrator Profile**, **Settings**, and **Help & Support**.

- **Messages** is also available to the Primary Administrator, who can message a trusted device and reply to messages delivered to that account. The administrator does not get a global view of other accounts' chats.

### Primary-administrator governance

Sensitive administrative actions are controlled by the active Primary Administrator:

- new user registrations, user suspension/reactivation, and security policy changes
- new device admission and device revocation
- Safe Mode activation/deactivation

The Primary Administrator can approve or reject a request, including a request they initiated. One signed decision
applies the change immediately; rejection resolves the request without applying it. Every request and resolution is
written to the audit log.

On upgrade, secondary administrator accounts and their related records are kept, but active secondary accounts are
demoted to regular users. The existing Primary Administrator is retained; if an older database has administrators
without a primary label, the oldest active administrator becomes Primary. Old pending two-step requests are kept in
history and expired so they cannot be applied under a different policy. Submit those requests again from the current
UI. Completed approval history remains unchanged.

The default installation seeds Alex Rivera as the Primary Administrator. Registration from the login screen
creates a **Pending** account and a pending approval request; the account cannot sign in until approved and active.

---

## Real Bluetooth transport

Two Windows computers running this same application can talk directly over Bluetooth RFCOMM on service
channel 15. There is no relay or internet dependency.

### Private conversations and message security

- A direct conversation is owned by the signed-in local account and addressed to a trusted device. The database
  records sender and recipient accounts where known, the peer device, timestamps, delivery state, and message IDs.
- Each file transfer has its own conversation linked to that transfer. The sender's pre-transfer note remains part
  of the offer; it is not copied into chat history. Open Transfer Details and choose **Open Transfer Chat** to continue after the offer.
- Peers prove their pinned Ed25519 device identity during a signed handshake. The handshake exchanges ephemeral
  X25519 keys; HKDF derives directional AES-GCM keys. Message bodies and timestamps travel inside authenticated
  ciphertext. The recipient acknowledges only after saving a message to SQLite.
- Each message carries a stable transport ID. The recipient has a unique sender-device/transport-ID constraint and
  acknowledges a retry as a duplicate instead of creating another message. Outgoing messages to each peer are sent
  in queue order.
- The database and conversation history are local to each computer. This feature does not synchronize full message
  history between multiple computers logged into the same account.

### How a real transfer works

1. Both computers have a working Bluetooth adapter, are in range, and run Bluetooth Desktop FileShare
   while signed in. The top bar shows the real transport state:
   - **Bluetooth: Active** — the RFCOMM listener is bound and ready.
   - **Bluetooth: Unavailable** — the adapter is missing, RFCOMM binding failed, or channel 15 is already
     in use. The reason is shown in the UI; outgoing items are not claimed as delivered.
2. On the receiving computer, an administrator adds the sending computer's Bluetooth address under
   **Network & Devices** (discovered through the Windows Bluetooth inquiry or entered manually) and requests
   admission. The Primary Administrator approves the request, which marks the device trusted and authorized in
   the receiving computer's local database.
3. The sender selects files/folders in **Files**, selects a trusted recipient device, and sends.
4. The receiving computer shows an **Incoming File Request** dialog. Rejecting cancels the transfer with an
   explicit declined status on both sides. Accepting streams the file over the RFCOMM socket.
5. The recipient verifies the transfer's SHA-256 checksum. A mismatch discards the file and records a
   security event. Matching files are inspected by Microsoft Defender before being saved:
   - **Clean** → saved to the recipient's configured download folder (default `Downloads`, with automatic
     conflict renaming) and recorded as `No Threats Detected`.
   - **Threat** → blocked, moved to quarantine, recorded as `Threat Detected — Blocked and Quarantined`; the
     transfer fails on both sides and the file is not saved to Downloads.
   - **Incomplete / unavailable** → the file is saved but explicitly recorded as
     `Unverified — Inspection Incomplete` and a warning notification is raised. The app never reports an
     incomplete Defender check as clean.
6. Private messages use the same transport. Delivery is confirmed by an acknowledgment from the remote
   computer. If the contact is offline or the transport is unavailable, the message stays `Queued` locally
   and is retried when the transport is available and the contact is detected online (for example after
   **Check Availability** succeeds or the remote computer connects). Private message contents are not
   written to the audit log.

### Windows Bluetooth requirements and limitations

- The RFCOMM listener binds `00:00:00:00:00:00` (any local adapter) on channel 15. If another program is
  using that channel, the app reports it as unavailable rather than silently failing.
- Devices must be paired/reachable through Windows Bluetooth for RFCOMM connections to succeed.
- Discovery uses the Windows Bluetooth device-enumeration API (`bthprops.cpl`). Discovering a radio does
  **not** trust or authorize it; admission is always a separate, Primary-Administrator-approved action.
- This app implements its own peer protocol between FileShare installations. It does not implement OBEX or
  act as a receiver for Windows' built-in "Send a file" wizard, and it does not send files to phones or
  generic Bluetooth devices that are not running FileShare.
- There is no background Windows service: both computers must have the application running and a user
  signed in for transfers/messages to be accepted.
- A transfer or message that cannot reach the peer stays failed/queued with the real error shown; the UI
  does not pretend a remote action happened.

### Microsoft Defender integration

- Status comes from `Get-MpComputerStatus` via PowerShell.
- File inspection runs a real Microsoft Defender custom scan using `MpCmdRun.exe -Scan -ScanType 3 -File
  <file> -DisableRemediation`.
- If Defender or `MpCmdRun.exe` is unavailable, scans return an explicit incomplete/unverified result;
  files are still tracked honestly as unverified rather than silently treated as clean.

---

## Support

On the About & Help page, **Contact Support** opens the default email app with a support message addressed to
`akongsehklose2@gmail.com`. If no email app is configured, the page displays the address for manual use.

## Creating or updating accounts from the command line

`create_admin.py` writes directly to the same local SQLite database:

```powershell
# Create or update an administrator
python create_admin.py --email admin@fileshare.local --name "Alex Rivera" `
  --password "NewStrongPass1!" --role Administrator --title "Primary Administrator" --status Active

# Create an active regular user
python create_admin.py --email new.user@example.com --name "New User" `
  --password "UserPass1!" --role "Regular User"

# Restore the seeded demo accounts and workspace data
python create_admin.py --reset-demo
```

When the email/username already exists, the command updates that account's name, password, role, title,
and status. Passwords are stored as salted PBKDF2-HMAC-SHA256 hashes (260,000 iterations).

Only one active Primary Administrator is supported. Creating a second active administrator is blocked until the
current Primary Administrator account is demoted or deactivated. Legacy secondary accounts are retained as regular
users during migration; legacy pending two-step approval requests are kept as expired history and must be submitted again.

---

## Tests

The test suite uses isolated temporary SQLite databases and a TCP loopback test transport; it never touches
your real database or binds the Bluetooth adapter:

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

Coverage includes authentication, registration and Primary-Administrator approval enforcement (including
approval, rejection, suspension, Safe Mode), password/settings helpers, real Defender scan behavior, frame
protocol validation, loopback message delivery and queued-message retry, and end-to-end file transfers with
accept, decline, clean-scan, threat-quarantine, and incomplete-inspection outcomes.

### Loopback test transport (development only)

Setting `FILESHARE_TEST_TRANSPORT=tcp` switches `BTService` from RFCOMM to a plain TCP loopback listener for
automated tests/development. The default port is `47615`, configurable with `FILESHARE_TCP_PORT` (and
`FILESHARE_TCP_LISTEN_PORT` for a specific instance). In this mode device addresses are `host:port`
(e.g. `127.0.0.1:47615`) and the RFCOMM admission check is bypassed — it exists only for testing and is
never used for real Bluetooth sharing.

---

## Architecture diagrams

### 1) System context (local desktop, peer-to-peer)

```mermaid
flowchart LR
    subgraph PC_A[Windows Computer A]
        U1[Signed-in user / Admin] --> UI1[PySide6 UI\nAuth + Shell + Pages]
        UI1 --> SVC1[Services / Governance\nAuth, approvals, audit, settings]
        SVC1 --> DB1[(Local SQLite\nfileshare.db)]
        SVC1 --> FS1[(Local files\nStaging / Downloads / Quarantine)]
        UI1 --> BT1[BTService\nRFCOMM server+client\nTCP loopback in tests]
        BT1 --> SEC1[Security checks\nSHA-256 + Defender scan]
        SEC1 --> FS1
    end

    subgraph PC_B[Windows Computer B]
        APP2[Bluetooth Desktop FileShare\n(same app)] --> DB2[(Local SQLite)]
        APP2 --> FS2[(Local files)]
    end

    BT1 <==>|"Bluetooth RFCOMM (channel 15)\nFileShare peer protocol\n(no cloud/server relay)"| APP2
    ADMINCLI[create_admin.py CLI] --> DB1
    DEFENDER[Windows Defender\nMpCmdRun / Get-MpComputerStatus] -. status/scan .-> SEC1
```

### 2) Runtime component architecture

```mermaid
flowchart TB
    MAIN[main.py] --> THEME[theme.py / widgets.py]
    MAIN --> AUTHUI[auth.py\nLogin + Registration]
    MAIN --> SHELL[shell.py\nMainWindow / navigation / BT events]

    SHELL --> PAGES[pages/*\nDashboard Files Messages Transfers\nContacts Security Admin Settings Help]
    AUTHUI --> SERVICES[services.py]
    PAGES --> SERVICES
    SHELL --> BTS[bluetooth.py\nBTService]

    SERVICES --> SEC[security/*\npassword hashing, crypto primitives,\nfile scan/validation, audit integrity]
    SERVICES --> DB[db.py / database/*\nSQLite facade + SQLAlchemy/Alembic]
    BTS --> SERVICES
    BTS --> SEC
    BTS --> DB

    DB --> SQLITE[(SQLite DB + WAL)]
    BTS --> NET[Windows Bluetooth RFCOMM\nor TCP loopback test mode]
    SEC --> DEF[Microsoft Defender]
```

### 3) Incoming file transfer flow (real peer)

```mermaid
sequenceDiagram
    autonumber
    participant S as Sender PC (FileShare)
    participant R as Receiver BTService
    participant U as Receiver user (UI prompt)
    participant D as Defender + SHA-256
    participant DB as Receiver SQLite/Audit

    S->>R: RFCOMM connect + offer (metadata, sender identity, SHA-256)
    R->>R: Validate metadata / admission rules
    R->>U: Incoming File Request dialog
    alt Declined
        U-->>R: Reject
        R-->>S: Declined result
        R->>DB: Audit/transfer status = declined
    else Accepted
        U-->>R: Accept
        R->>R: Receive bytes to staging (not Downloads)
        R->>D: Verify SHA-256
        alt Checksum mismatch
            R->>DB: Record failed integrity + security event
            R-->>S: Failed (integrity mismatch)
        else Checksum matched
            R->>D: Microsoft Defender scan
            alt Threat detected
                R->>R: Move to Quarantine (blocked)
                R->>DB: Inspection/quarantine/audit = threat blocked
                R-->>S: Failed (blocked/quarantined)
            else Clean
                R->>R: Move to Downloads (conflict-safe name)
                R->>DB: Inspection/audit = clean, transfer completed
                R-->>S: Completed + inspection result
            else Scan unavailable/incomplete
                R->>R: Save as unverified (explicit warning)
                R->>DB: Inspection/audit = unverified/incomplete
                R-->>S: Completed with unverified warning
            end
        end
    end
```

### 4) Governance / approval model (sensitive admin actions)

```mermaid
flowchart LR
    A[Administrator initiates sensitive action] --> B[Backend validates session + admin role]
    B --> C[Create signed approval request\nrequest hash + nonce + expiry]
    C --> D[(SQLite: approvals + audit log)]
    D --> E[Another authorized admin reviews]
    E --> F{Decision}
    F -->|Reject| G[Mark rejected + audit\n(no state change applied)]
    F -->|Approve| H[Verify signature/binding/expiry\nand authorization]
    H --> I[Apply action\nregistration/device/safe mode/role etc.]
    I --> J[Append audit record + notifications]
    G --> J
```

> Notes: diagrams show the **actual local architecture** (no cloud/server). Bluetooth transfer is real RFCOMM between two FileShare instances; TCP loopback is test-only. Security hardening is in progress, so some controls shown (signed/encrypted handshake details, full quarantine pipeline wiring) may be partially implemented depending on the current build.

---

## Project layout

```
main.py                  Application entry point
create_admin.py          CLI account creation / database reset
requirements.txt         PySide6 dependency
fileshare/
  config.py              Paths, app constants, transport mode
  db.py                  SQLite schema, queries, seed data
  security.py            PBKDF2 hashing, SHA-256, Defender integration
  services.py            Auth, registration, approval logic, audit/notifications
  bluetooth.py           RFCOMM transport, protocol, offers, transfers, messages, discovery
  theme.py               Palette, SVG icon rendering, Qt stylesheet
  widgets.py             Shared cards, pills, banners, tables, helpers
  auth.py                Login and registration screens
  shell.py               Main window, sidebar, top bar, navigation, Bluetooth events
  pages/                 Dashboard, Files, Messages, Transfers, Contacts/Devices, Security,
                         Settings, Help, Notifications, Administrator pages
tests/
  test_core.py           Core logic and loopback transport tests
```
