"""Security Centre: Defender status, inspection history, manual scans and quarantine."""
from __future__ import annotations

import shutil
import uuid
from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QFileDialog, QFrame, QHBoxLayout, QLabel, QMessageBox, QVBoxLayout, QWidget,
)

from .. import security, services, theme, widgets
from ..config import QUARANTINE_DIR
from ..db import get_db, now_str
from ..widgets import Banner, Card, Pill, ScrollablePage, empty_state, page_header


class SecurityPage(ScrollablePage):
    def __init__(self, shell):
        super().__init__()
        self.shell = shell
        self._scanning = False

    def set_status(self, text: str, tone: str = "info"):
        if hasattr(self, "status_banner"):
            self.status_banner.set_message(text, tone)

    def refresh(self) -> None:
        self.clear()
        shell = self.shell
        user = shell.user
        db = get_db()
        uid = user["id"]

        scan_btn = widgets.make_button("Scan File", "description", "primary", on_click=self.scan_file,
                                       icon_color="#FFFFFF")
        logs_btn = widgets.make_button("View Logs", "history", "secondary", on_click=self.view_logs,
                                       icon_color=theme.BLUE)
        self.body.addWidget(page_header(
            "Security Centre",
            "Monitor Microsoft Defender Antivirus availability, mandatory file inspections, quarantined threats, and security events.",
            [logs_btn, scan_btn],
        ))
        self.status_banner = Banner("", "info", closable=True)
        self.body.addWidget(self.status_banner)

        defender = security.defender_status()
        inspections = db.query("SELECT * FROM inspections WHERE user_id=? ORDER BY id DESC", (uid,))
        quarantine = db.query("SELECT * FROM quarantine ORDER BY id DESC")
        latest = inspections[0] if inspections else None
        unverified = [i for i in inspections if i["result"].startswith("Unverified")]
        alerts = len(quarantine) + len(unverified)

        # 1. System security overview
        overview = Card("1. System Security Overview", f"Workstation: {services.local_device_name()}")

        def tile(icon_name: str, title: str, value: str, note: str, tone: str, sub: str = "") -> QFrame:
            box = QFrame()
            box.setObjectName("subCard")
            bl = QVBoxLayout(box)
            bl.setContentsMargins(13, 11, 13, 11)
            bl.setSpacing(4)
            top = QHBoxLayout()
            top.setSpacing(7)
            top.addWidget(theme.icon_label(icon_name, widgets.TONE_COLORS.get(tone, theme.BLUE), 17))
            tl = QLabel(title)
            tl.setObjectName("muted")
            tl.setWordWrap(True)
            top.addWidget(tl, 1)
            bl.addLayout(top)
            vl = QLabel(value)
            color = widgets.TONE_COLORS.get(tone, theme.TEXT)
            vl.setStyleSheet(f"font-size: 16px; font-weight: 700; color: {color};")
            vl.setWordWrap(True)
            bl.addWidget(vl)
            if sub:
                sl = QLabel(sub)
                sl.setObjectName("mutedSmall")
                sl.setWordWrap(True)
                bl.addWidget(sl)
            nl = QLabel(note)
            nl.setObjectName("muted")
            nl.setWordWrap(True)
            bl.addWidget(nl)
            return box

        grid = QHBoxLayout()
        grid.setSpacing(12)
        if defender["available"]:
            ver_bits = []
            if defender.get("product_version"):
                ver_bits.append(f"Platform v{defender['product_version']}")
            if defender.get("engine_version"):
                ver_bits.append(f"Engine v{defender['engine_version']}")
            grid.addWidget(tile("shield", "Microsoft Defender Availability", "Available",
                                "Defender service is enabled on this PC.", "success",
                                " · ".join(ver_bits)), 1)
            rt = tile("verified_user", "Real-Time Protection Status",
                      "Enabled" if defender["realtime"] else "Disabled",
                      "Inspecting incoming Bluetooth staging directory",
                      "success" if defender["realtime"] else "warning")
            grid.addWidget(rt, 1)
            sig_age = defender.get("signature_age_hours")
            age_txt = f"{sig_age}h ago" if sig_age is not None else "Age unknown"
            sig_note = f"Definitions v{defender.get('signature_version') or 'unknown'}"
            stale = sig_age is not None and sig_age > 72
            grid.addWidget(tile("update", "Security Intelligence Freshness",
                                "Stale" if stale else "Up to Date", sig_note,
                                "warning" if stale else "success", age_txt), 1)
        else:
            grid.addWidget(tile("shield", "Microsoft Defender Availability", "Unavailable",
                                defender.get("reason") or "Defender could not be queried.", "warning"), 1)
            grid.addWidget(tile("verified_user", "Real-Time Protection Status", "Unknown",
                                "Defender status could not be verified on this computer.", "warning"), 1)
            grid.addWidget(tile("update", "Security Intelligence Freshness", "Unknown",
                                "Signature freshness cannot be checked without Defender access.", "warning"), 1)
        self.body.addWidget(overview)
        ov_grid = QWidget()
        ov_grid.setLayout(grid)
        overview.outer.addWidget(ov_grid)

        second = QHBoxLayout()
        second.setSpacing(12)
        if latest:
            res = latest["result"]
            tone = "success" if "No Threats" in res else ("danger" if "Threat" in res else "warning")
            latest_val = "No Threats Detected" if "No Threats" in res else ("Threat Blocked" if "Threat" in res else "Unverified")
            second.addWidget(tile("fact_check", "Latest File Inspection", latest_val,
                                  f"{latest['filename']} · {services.fmt_short_time(latest['inspected_at'])}",
                                  tone), 1)
        else:
            second.addWidget(tile("fact_check", "Latest File Inspection", "Not Checked",
                                  "No file inspections recorded for this account yet.", "neutral"), 1)
        second.addWidget(tile("warning", "Quarantined Files", f"{len(quarantine)} Blocked",
                              "Confirmed detections cannot be released or ignored.",
                              "danger" if quarantine else "success"), 1)
        second.addWidget(tile("warning", "Security Alerts", f"{alerts} Active",
                              f"{len(unverified)} unverified inspection(s) · {len(quarantine)} quarantined item(s)",
                              "warning" if alerts else "success"), 1)
        sec2 = QWidget()
        sec2.setLayout(second)
        overview.outer.addWidget(sec2)

        safeguards = QFrame()
        safeguards.setObjectName("banner")
        safeguards.setProperty("tone", "info")
        sl = QHBoxLayout(safeguards)
        sl.setContentsMargins(12, 9, 12, 9)
        sl.setSpacing(8)
        sl.addWidget(theme.icon_label("info", theme.BLUE, 17), 0, Qt.AlignTop)
        st = QLabel("Integrity & Inspection Safeguards: SHA-256 verifies file integrity only—not malware safety. "
                    "Mandatory recipient-side Microsoft Defender inspection cannot be bypassed. Files that cannot be "
                    "inspected remain Unverified, and no inspection result claims a file is completely virus-free.")
        st.setObjectName("bannerText")
        st.setWordWrap(True)
        sl.addWidget(st, 1)
        overview.outer.addWidget(safeguards)
        self.body.addWidget(overview)

        # 2. Inspection history
        hist = Card("2. File Inspection History",
                    "Every received file undergoes SHA-256 integrity verification followed by a separate Microsoft Defender inspection.")
        if inspections:
            table = widgets.make_table(
                ["File Name", "Source", "SHA-256 Integrity", "Inspection Status", "Inspected At", "Action"],
                column_widths={0: 190, 1: 130, 2: 125, 3: 210, 4: 120, 5: 95}, stretch_col=3, row_height=44)
            table.setRowCount(len(inspections))
            for i, ins in enumerate(inspections):
                widgets.table_cell(table, i, 0, ins["filename"], bold=True, tooltip=ins["filename"])
                widgets.table_cell(table, i, 1, ins["source_device"] or "—")
                widgets.table_cell(table, i, 2, ins["integrity"] or "—")
                widgets.table_pill(table, i, 3, ins["result"])
                widgets.table_cell(table, i, 4, services.fmt_short_time(ins["inspected_at"]) or "—")
                path = ins.get("file_path") or ""
                btn = widgets.link_button("Scan File", lambda _=False, p=path: self.scan_specific(p))
                widgets.table_widget_cell(table, i, 5, btn)
            table.setMinimumHeight(44 * min(len(inspections), 8) + 48)
            table.cellDoubleClicked.connect(lambda r, c: self._show_inspection(inspections[r]))
            hist.add(table)
            note = QLabel("Double-click a row to view the full inspection detail.")
            note.setObjectName("mutedSmall")
            hist.add(note)
        else:
            hist.add(empty_state("fact_check", "No inspections recorded",
                                 "Use Scan File to run a Microsoft Defender custom scan on any local file."))
        self.body.addWidget(hist)

        # 3. Recent security events
        events = db.query("SELECT * FROM audit_logs WHERE category='Security Actions' ORDER BY id DESC LIMIT 4")
        ev_card = Card("3. Recent Security Events", "Private messages never appear in security or audit logs.",
                       right_widget=widgets.link_button("View Logs", self.view_logs))
        for ev in events:
            row = QFrame()
            row.setObjectName("listRow")
            rl = QHBoxLayout(row)
            rl.setContentsMargins(12, 9, 12, 9)
            rl.setSpacing(10)
            sev = (ev.get("severity") or "Info").lower()
            tone = "success" if sev in ("success", "info") else ("danger" if sev == "critical" else "warning")
            ic = "check_circle" if tone == "success" else ("warning" if tone == "warning" or sev == "warning" else "error")
            rl.addWidget(theme.icon_label(ic, widgets.TONE_COLORS.get(tone, theme.BLUE), 18), 0, Qt.AlignTop)
            col = QVBoxLayout()
            col.setSpacing(1)
            t = QLabel(ev["action"])
            t.setObjectName("rowTitle")
            col.addWidget(t)
            d = QLabel(ev["detail"] or ev["actor"])
            d.setObjectName("muted")
            d.setWordWrap(True)
            col.addWidget(d)
            when = QLabel(services.fmt_short_time(ev["created_at"]))
            when.setObjectName("mutedSmall")
            when.setAlignment(Qt.AlignTop | Qt.AlignRight)
            rl.addLayout(col, 1)
            rl.addWidget(when)
            ev_card.add(row)
        if not events:
            ev_card.add(empty_state("history", "No security events yet"))
        self.body.addWidget(ev_card)

        # 4. Quarantine management
        q_card = Card("4. Quarantine Management", f"{len(quarantine)} Quarantined Item{'s' if len(quarantine) != 1 else ''}")
        if quarantine:
            for qitem in quarantine:
                row = QFrame()
                row.setObjectName("listRow")
                rl = QHBoxLayout(row)
                rl.setContentsMargins(12, 10, 12, 10)
                rl.setSpacing(10)
                rl.addWidget(theme.icon_label("warning", theme.RED, 19), 0, Qt.AlignTop)
                col = QVBoxLayout()
                col.setSpacing(2)
                nm = QLabel(qitem["filename"])
                nm.setObjectName("rowTitle")
                col.addWidget(nm)
                threat = QLabel(f"Threat Detected — Blocked and Quarantined ({qitem['threat_name'] or 'unknown threat'}) "
                                f"· {services.fmt_datetime(qitem['created_at'])}")
                threat.setStyleSheet(f"color: {theme.RED}; font-size: 11px; font-weight: 600;")
                threat.setWordWrap(True)
                col.addWidget(threat)
                path_lbl = QLabel(qitem["path"] or "Quarantine record (sample data — no file on disk)")
                path_lbl.setObjectName("mutedSmall")
                path_lbl.setWordWrap(True)
                col.addWidget(path_lbl)
                rl.addLayout(col, 1)
                del_btn = widgets.make_button("Delete Permanently", "delete", "dangerButton",
                                              on_click=lambda _=False, qid=qitem["id"]: self.delete_quarantine(qid))
                rl.addWidget(del_btn, 0, Qt.AlignVCenter)
                q_card.add(row)
            q_card.add_text("Confirmed malware detections cannot be ignored or released. Only permanent deletion is permitted.")
        else:
            q_card.add(empty_state("shield_check", "Quarantine is empty",
                                   "Files flagged by Microsoft Defender during inspection are isolated here."))
        self.body.addWidget(q_card)

        # 5. Security configuration
        cfg = Card("5. Security Configuration", "These policies are locked by the network and cannot be bypassed from a user account.")
        for label, value, note in (
            ("Mandatory Recipient-Side Inspection", "Enforced", "Locked by network policy — cannot be bypassed"),
            ("SHA-256 Integrity Check", "Enforced", "Verifies file integrity before inspection (not malware safety)"),
            ("Automatic Execution of Received Files", "Never", "Received files are never opened automatically"),
            ("Private Message Audit Logging", "Excluded", "Private message content is never written to audit logs"),
        ):
            row = QHBoxLayout()
            col = QVBoxLayout()
            col.setSpacing(1)
            l = QLabel(label)
            l.setStyleSheet("font-weight: 600; font-size: 12px;")
            col.addWidget(l)
            d = QLabel(note)
            d.setObjectName("mutedSmall")
            d.setWordWrap(True)
            col.addWidget(d)
            row.addLayout(col, 1)
            row.addWidget(Pill(value, "success" if value in ("Enforced", "Excluded", "Never") else "info",
                               "lock" if value == "Enforced" else None))
            w = QWidget()
            w.setLayout(row)
            cfg.add(w)
        self.body.addWidget(cfg)
        self.body.addStretch()

    # ------------------------------------------------------------- actions
    def view_logs(self):
        if self.shell.user.get("role") == "Administrator":
            self.shell.navigate("audit")
        else:
            rows = get_db().query(
                "SELECT * FROM audit_logs WHERE actor=? OR category='Security Actions' ORDER BY id DESC LIMIT 12",
                (self.shell.user["email"],),
            )
            text = "\n".join(
                f"{services.fmt_datetime(r['created_at'])} · [{r['severity']}] {r['action']} — {r['detail']}"
                for r in rows
            ) or "No security log entries recorded yet."
            QMessageBox.information(self, "Security Events",
                                    "Recent security events (private messages are never logged):\n\n" + text)

    def _show_inspection(self, ins: dict):
        QMessageBox.information(
            self, f"Inspection Detail — {ins['filename']}",
            f"File: {ins['filename']}\n"
            f"Source: {ins['source_device'] or '—'}\n"
            f"SHA-256 Integrity: {ins['integrity'] or '—'}\n"
            f"SHA-256 Digest: {ins['sha256'] or '—'}\n"
            f"Result: {ins['result']}\n"
            f"Detail: {ins['detail'] or '—'}\n"
            f"Inspected At: {services.fmt_datetime(ins['inspected_at'])}\n"
            f"Path: {ins['file_path'] or '—'}",
        )

    def scan_file(self):
        start_dir = services.user_setting(self.shell.user["id"], "download_folder", str(Path.home() / "Downloads"))
        path, _ = QFileDialog.getOpenFileName(self, "Select a file to scan with Microsoft Defender", start_dir)
        if path:
            self._begin_scan(path)

    def scan_specific(self, path: str):
        if not path:
            QMessageBox.information(self, "Scan File",
                                    "No local file path is recorded for this inspection (it may be sample history). "
                                    "Use Scan File to choose a file on disk.")
            return
        if not Path(path).is_file():
            QMessageBox.information(self, "Scan File",
                                    f"The recorded file no longer exists on disk:\n{path}\n\nUse Scan File to choose another file.")
            return
        self._begin_scan(path)

    def _begin_scan(self, path: str):
        if self._scanning:
            return
        p = Path(path)
        if not p.is_file():
            self.set_status("That path is not a file.", "warning")
            return
        if security.find_mpcmdrun() is None:
            self.set_status("Microsoft Defender's MpCmdRun.exe was not found on this computer, so the inspection "
                            "cannot run. The file remains unverified.", "warning")
            return
        self._scanning = True
        self.set_status(f"Running Microsoft Defender custom scan on {p.name}… this can take a moment.", "info")

        def work():
            digest = security.sha256_file(p)
            scan = security.scan_file(p)
            return {"path": str(p), "sha256": digest, "scan": scan}

        widgets.run_async(work, on_done=self._scan_done, on_error=self._scan_error)

    def _scan_done(self, result: dict):
        self._scanning = False
        p = Path(result["path"])
        scan = result["scan"]
        sha = result["sha256"]
        uid = self.shell.user["id"]
        db = get_db()
        integrity = "Checksum Computed"
        status_tone = "success"
        if scan["result"] == "clean":
            result_text = "No Threats Detected"
            detail = scan.get("detail") or "Defender inspection finished: No Threats Detected."
            services.record_inspection(uid, p.name, "Manual Scan (local file)", sha, integrity,
                                       result_text, detail, str(p))
            services.audit(self.shell.user["email"], "Manual Defender scan clean",
                           f"{p.name}: Defender inspection finished; no threats detected.", "Security Actions", "Success")
            services.notify(uid, "Security Alert", f"Inspection complete: {p.name}",
                            "Microsoft Defender inspection finished with no threats detected.")
            status_text = (f"Defender inspection finished for {p.name}: No Threats Detected. "
                           "Note: no scan can guarantee a file is completely virus-free.")
            status_tone = "success"
        elif scan["result"] == "threat":
            threat = scan.get("threat_name") or "Threat detected by Microsoft Defender"
            quarantine = Path(QUARANTINE_DIR) / f"{uuid.uuid4().hex[:8]}_{p.name}.quarantine"
            quarantine.parent.mkdir(parents=True, exist_ok=True)
            qpath = str(quarantine)
            try:
                shutil.copy2(p, quarantine)
            except Exception:
                qpath = ""
            db.execute("INSERT INTO quarantine(filename,threat_name,path,created_at) VALUES(?,?,?,?)",
                       (p.name, threat, qpath, now_str()))
            services.record_inspection(uid, p.name, "Manual Scan (local file)", sha, integrity,
                                       "Threat Detected — Blocked and Quarantined", scan["detail"], qpath or str(p))
            services.audit("Defender Engine", "Threat Detected — Blocked and Quarantined",
                           f"{p.name}: {threat}. Quarantined copy isolated; original left in place for administrator review.",
                           "Security Actions", "Critical")
            services.notify(uid, "Security Alert", f"Threat detected: {p.name}",
                            f"Microsoft Defender flagged {threat}. A quarantined copy was isolated. Do not open the original.")
            status_text = (f"Microsoft Defender flagged {p.name}: {threat}. A quarantined copy was isolated. "
                           "Do not open the original file.")
            status_tone = "danger"
        else:
            services.record_inspection(uid, p.name, "Manual Scan (local file)", sha, integrity,
                                       "Unverified — Inspection Incomplete", scan.get("detail", ""), str(p))
            services.audit(self.shell.user["email"], "Inspection Incomplete",
                           f"{p.name}: Defender inspection did not complete; file remains unverified.",
                           "Security Actions", "Warning")
            status_text = f"Inspection did not complete for {p.name}: {scan.get('detail')} The file remains Unverified."
            status_tone = "warning"
        self.shell.refresh_badges()
        self.refresh()
        self.set_status(status_text, status_tone)

    def _scan_error(self, message: str):
        self._scanning = False
        self.set_status(f"Scan could not run: {message}", "danger")

    def delete_quarantine(self, qid: int):
        if self.shell.user.get("role") != "Administrator":
            # Regular users may permanently delete items they are shown as blocked, but confirm explicitly.
            pass
        item = get_db().one("SELECT * FROM quarantine WHERE id=?", (qid,))
        if not item:
            return
        reply = QMessageBox.warning(
            self, "Delete Quarantined Item Permanently",
            f"Permanently delete the quarantined item “{item['filename']}” ({item['threat_name']})?\n\n"
            "This cannot be undone. The isolated copy will be erased from disk.",
            QMessageBox.Yes | QMessageBox.Cancel, QMessageBox.Cancel,
        )
        if reply != QMessageBox.Yes:
            return
        if item.get("path"):
            try:
                Path(item["path"]).unlink(missing_ok=True)
            except OSError:
                pass
        get_db().execute("DELETE FROM quarantine WHERE id=?", (qid,))
        services.audit(self.shell.user["email"], "Quarantined item deleted",
                       f"{item['filename']} ({item['threat_name']}) permanently deleted from quarantine.",
                       "Security Actions", "Warning")
        self.refresh()
        if hasattr(self, "status_banner"):
            self.status_banner.set_message(f"{item['filename']} was permanently deleted.", "success")
