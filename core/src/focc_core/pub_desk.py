"""Page review on the Decision Desk.

Pub submissions normally wait for a pub-editor agent. A new instance has none, so (always when
features.pub_review_via_desk is on, which is the default, or whenever no editor agent is enrolled) a submission that
reaches awaiting-review files a Desk card: "Publish these pages? <bundle>, <n> pages, by <handle>", with preview links.
A = approve and promote (the bundle goes live at its path), B = send back with a comment (stays staged; the comment
reaches the publisher on the bus). Only an admin, or a core user named in approval.approvers, may decide.

This module also runs the pub worker the container needs: the browser stage (a no-op unless features.browser_check)
and promotion of approved submissions, which the original deployment ran from systemd path units.
"""
from __future__ import annotations

import posixpath
from pathlib import Path

from focc_core.bus import asks as asks_mod
from focc_core.bus import db, pub, pub_v2
from focc_core.jobs import busd_pub_v2_job as jobmod

APPROVE, SEND_BACK = "A", "B"
SAFE_MEDIA = {".html": "text/html; charset=utf-8", ".css": "text/css; charset=utf-8", ".js": "application/javascript; charset=utf-8",
              ".json": "application/json; charset=utf-8", ".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg",
              ".gif": "image/gif", ".svg": "image/svg+xml", ".webp": "image/webp", ".woff": "font/woff", ".woff2": "font/woff2"}
# Previews show unreviewed pages from an agent in the Desk's own origin: sandbox them (opaque origin, no
# network, no forms) so a staged page can never act with the reviewer's session.
PREVIEW_CSP = ("sandbox allow-scripts; default-src 'self' data: 'unsafe-inline'; connect-src 'none'; "
               "form-action 'none'; frame-ancestors 'none'")


class PubDeskError(Exception):
    def __init__(self, status: int, detail: str):
        super().__init__(detail)
        self.status, self.detail = status, detail


def _noop_browser(files_dir, pages):
    return []


class PubDesk:
    def __init__(self, s, auth):
        self.s, self.auth = s, auth
        self.root = Path(s.paths.pub_v2)
        self.repo = Path(s.paths.pub_root) / "promoted"
        self.audit = None            # set by the web app: a callable taking one audit entry

    # ---- helpers
    def _checker(self):
        return jobmod.browser_overflow if self.s.features.browser_check else _noop_browser

    def _subs(self):
        base = self.root / "subs"
        if base.is_dir():
            for d in sorted(base.iterdir()):
                if not d.is_symlink() and d.is_dir() and pub_v2.SID_RE.match(d.name):
                    yield d

    def _conn(self):
        c = db.connect(str(self.s.paths.db))
        db.init_db(c)
        return c

    def _wants_desk(self) -> bool:
        if self.s.features.pub_review_via_desk:
            return True
        ed = self.auth.agent_get(self.s.handles.pub_editor)
        return ed is None or ed.status != "active"

    def can_decide(self, user) -> bool:
        if user is None:
            return False
        return user.is_admin or (user.role == "core" and user.handle in list(self.s.approval.approvers))

    # ---- worker
    def pass_once(self) -> dict:
        n = jobmod.process(self.root, self.repo, self._checker())
        return {"worked": n, "cards": self.file_cards()}

    def file_cards(self) -> int:
        made = 0
        if not self._wants_desk():
            return 0
        for d in self._subs():
            st = pub_v2.status_of(d)
            sub = pub_v2.read_json(d / "submission.json")
            if st["state"] != "awaiting-editor" or st["checks"]["browser"] != "pass" or sub.get("desk_card"):
                continue
            c = self._conn()
            try:
                rec, _ = asks_mod.create(c, sub["handle"], self._card(st, sub, d.name), trusted=True)
            finally:
                c.close()
            sub["desk_card"] = {"ask_id": rec["ask_id"], "at": pub_v2.now_iso()}
            pub_v2.write_json(d / "submission.json", sub)
            self._withdraw_older(d, st, rec)
            made += 1
        return made

    def _withdraw_older(self, new_dir: Path, st: dict, new: dict) -> None:
        """A re-submission of the same bundle by the same publisher replaces that publisher's older open card for it."""
        for d in self._subs():
            if d == new_dir:
                continue
            old = pub_v2.status_of(d)
            old_card = (pub_v2.read_json(d / "submission.json").get("desk_card") or {}).get("ask_id")
            if not old_card or old["handle"] != st["handle"] or old["bundle"] != st["bundle"] or old_card == new["ask_id"]:
                continue
            c = self._conn()
            try:
                cur = asks_mod.get(c, old_card)
                if cur is None or cur["from_handle"] != st["handle"] or cur["state"] != "open":
                    continue
                reason = f"superseded by {new['ask_id'][-6:]}"
                done = asks_mod.withdraw(c, old_card, reason, new["ask_id"], st["handle"], open_only=True)
            except asks_mod.AskError:
                continue
            finally:
                c.close()
            if self.audit:
                self.audit({"at": done["withdrawn"]["at"], "event": "desk-withdraw", "ask_id": old_card, "action": "withdraw", "by": st["handle"],
                            "reason": reason, "superseded_by": new["ask_id"], "source": "pub-resubmission"})

    def _card(self, st: dict, sub: dict, sid: str) -> dict:
        m = sub.get("manifest") or {}
        bundle, n, who = st["bundle"], st["pages"], st["handle"]
        pages = [f for f in sub.get("files", []) if f.endswith(".html")]
        warn = st["checks"]["warnings"]
        note = f" Publisher's note: {st['publisher_note']}" if st.get("publisher_note") else ""
        return {
            "title": f"Publish these pages? {bundle}, {n} pages, by {who}"[:100],
            "venture": (m.get("tenant") or self.s.tenants.default),
            "problem": f"Bundle {bundle} ({st['kind']}, {st['intent']}) staged by {who}: {n} page(s), {st['bytes']} bytes, "
                       f"{warn} warning(s), automatic checks passed. Submission {sid}.{note}",
            "problem_eist": f"{who} wants to publish {n} page(s) as '{bundle}'. Open the preview links under "
                            "'Links and evidence', then approve to make them live, or send them back with a comment.",
            "options": [
                {"key": APPROVE, "label": "Approve and publish", "eist": "The pages go live at their address now.",
                 "tradeoff": "Anyone with access to that path can read them; older versions stay viewable."},
                {"key": SEND_BACK, "label": "Send back with a comment", "eist": "Nothing is published; your comment goes to the publisher.",
                 "tradeoff": "The publisher has to fix and stage the pages again."}],
            "recommended": APPROVE if not warn else SEND_BACK,
            "recommended_why": "Checks passed with no warnings." if not warn else "There are warnings; look at the pages first.",
            "blocking": "not-blocking", "reversible": True,
            "links": [{"label": f"Preview: {p}", "url": f"/preview/{sid}/{p}"} for p in pages[:12]] or None,
        }

    # ---- decisions
    def find_by_ask(self, ask_id: str):
        for d in self._subs():
            if (pub_v2.read_json(d / "submission.json").get("desk_card") or {}).get("ask_id") == ask_id:
                return d
        return None

    def decide(self, d: Path, option: str, by: str, comment: str | None) -> dict:
        st = pub_v2.status_of(d)
        if st["state"] != "awaiting-editor":
            raise PubDeskError(409, f"this submission is {st['state']}; nothing to decide")
        sub = pub_v2.read_json(d / "submission.json")
        rv = sub.setdefault("review", {"pushbacks": 0, "history": []})
        who = f"desk:{by}"
        if option == APPROVE:
            rv.update({"state": "approved", "reviewer": who})
            rv.setdefault("history", []).append({"at": pub_v2.now_iso(), "by": who, "verdict": "approve",
                                                 "note": (comment or "")[:6000], "findings": []})
            sub["promote_requested"] = {"at": pub_v2.now_iso(), "by": sub["handle"], "gate": "approved", "reviewer": who}
            pub_v2.write_json(d / "submission.json", sub)
            jobmod.process(self.root, self.repo, self._checker())          # promote now; the worker would also do it
            return pub_v2.status_of(d)
        if option == SEND_BACK:
            if not (comment or "").strip():
                raise PubDeskError(422, "a comment is required when sending pages back")
            rv["pushbacks"] = int(rv.get("pushbacks", 0)) + 1
            rv.update({"state": "changes-requested", "reviewer": who})
            rv.setdefault("history", []).append({"at": pub_v2.now_iso(), "by": who, "verdict": "changes",
                                                 "note": comment.strip()[:6000], "findings": []})
            pub_v2.write_json(d / "submission.json", sub)
            return pub_v2.status_of(d)
        raise PubDeskError(422, "option must be A or B")

    # ---- previews
    def preview(self, sid: str, rel: str):
        """(path, media) of a staged file, or None. Strict: valid id, safe segments, allow-listed type, inside files/."""
        if not pub_v2.SID_RE.match(sid or ""):
            return None
        d = self.root / "subs" / sid
        if d.is_symlink() or not d.is_dir():
            return None
        rel = posixpath.normpath("/" + (rel or "")).lstrip("/")
        if not rel or ".." in rel.split("/"):
            return None
        base = (d / "files").resolve()
        f = base / rel
        if f.is_symlink() or not f.is_file() or base not in f.resolve().parents:
            return None
        media = SAFE_MEDIA.get(f.suffix.lower())
        return (f, media) if media else None
