"""遥测投喂、沙箱试解、正式吊次册写入。"""

from __future__ import annotations

import sqlite3
from typing import Any

from cobsquay import db
from cobsquay.berth.service import BerthService
from cobsquay.hoist.pipeline import build_stuffed_frame, parse_payload_input, verify_roundtrip
from cobsquay.hoist.version_gate import classify_payload, handoff_flag
from cobsquay.stuffing.cobs import cobs_decode
from cobsquay.stuffing.slip import slip_decode


class HoistService:
    def feed_telemetry(
        self,
        *,
        berth_id: int,
        hoist_label: str,
        payload_raw: str,
        actor: str,
    ) -> dict[str, Any]:
        payload, perr = parse_payload_input(payload_raw)
        if perr:
            return {"ok": False, "error": perr}
        berth = BerthService().get(berth_id)
        if not berth:
            return {"ok": False, "error": "unknown_berth"}
        built = build_stuffed_frame(payload)
        with db.transaction() as conn:
            cur = conn.execute(
                """
                INSERT INTO telemetry_feeds
                (berth_id, hoist_label, raw_hex, payload_preview, stuffed_hex, created_by)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    berth_id,
                    hoist_label,
                    payload.hex(),
                    built["payload_preview"],
                    built["stuffed_hex"],
                    actor,
                ),
            )
            feed_id = cur.lastrowid
            BerthService(conn).audit(
                "feed",
                f"泊位{berth['code']} 吊具{hoist_label} 投喂 feed={feed_id}",
                actor,
            )
        return {"ok": True, "feed_id": feed_id, **built, "berth": berth}

    def sandbox_decode(self, *, frame_hex: str, feed_id: int | None = None) -> dict[str, Any]:
        rt = verify_roundtrip(frame_hex)
        slip_err = None
        cobs_err = None
        try:
            frame = bytes.fromhex(frame_hex.replace(" ", ""))
            inner, slip_err = slip_decode(frame, require_boundaries=True)
            if slip_err is None and inner:
                _, cobs_err = cobs_decode(inner)
        except ValueError:
            slip_err = "bad_hex"
        with db.transaction() as conn:
            conn.execute(
                """
                INSERT INTO sandbox_runs (feed_id, frame_hex, decode_ok, slip_error, cobs_error, notes)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    feed_id,
                    frame_hex.replace(" ", ""),
                    1 if rt.get("ok") else 0,
                    slip_err,
                    cobs_err,
                    "sandbox_probe",
                ),
            )
        return {
            "decode_ok": bool(rt.get("ok")),
            "roundtrip": rt,
            "slip_error": slip_err,
            "cobs_error": cobs_err,
        }

    def commit_formal(
        self,
        *,
        feed_id: int,
        frame_version_id: int,
        actor: str,
    ) -> dict[str, Any]:
        # BEGIN IMMEDIATE：先取写锁再读序号，争用下两路串行，第二路必见已升册。
        with db.transaction(immediate=True) as conn:
            feed = conn.execute(
                "SELECT * FROM telemetry_feeds WHERE id = ?", (feed_id,)
            ).fetchone()
            if not feed:
                return {"ok": False, "error": "unknown_feed"}
            rt = verify_roundtrip(feed["stuffed_hex"])
            if not rt.get("ok"):
                rid = self._refuse(
                    conn, feed_id, feed["stuffed_hex"], "decode_fail", str(rt.get("error"))
                )
                BerthService(conn).audit(
                    "formal_refuse", f"feed={feed_id} decode_fail:{rt.get('error')}", actor
                )
                return {"ok": False, "error": "frame_decode_fail", "refused": True, "refuse_id": rid}

            # 刀9 主闸：帧头魔数对照登记名册，未登记禁升册。
            try:
                payload = bytes.fromhex(feed["raw_hex"])
            except ValueError:
                payload = b""
            gate = classify_payload(payload, conn)
            if gate["registry_status"] == "unregistered":
                rid = self._refuse(
                    conn,
                    feed_id,
                    feed["stuffed_hex"],
                    "version_unregistered",
                    f"帧头魔数 {gate['magic_hex']} 未登记（{gate['version_label']}），禁升正式册",
                )
                BerthService(conn).audit(
                    "formal_refuse",
                    f"feed={feed_id} magic={gate['magic_hex']} 未登记拒升",
                    actor,
                )
                return {
                    "ok": False,
                    "error": "version_unregistered",
                    "message": "帧头魔数未登记，已拒升并登记拒帧廊",
                    "refused": True,
                    "refuse_id": rid,
                    "magic_hex": gate["magic_hex"],
                    "version_label": gate["version_label"],
                }

            if gate["registry_status"] == "registered":
                # 帧头已登记魔数为权威版本来源，不与声称版本混用。
                ver = conn.execute(
                    "SELECT * FROM frame_versions WHERE id = ?", (gate["version_id"],)
                ).fetchone()
                version_source = "embedded"
            else:
                ver = conn.execute(
                    "SELECT * FROM frame_versions WHERE id = ? AND registered = 1",
                    (frame_version_id,),
                ).fetchone()
                version_source = "claimed"
            if not ver:
                rid = self._refuse(
                    conn,
                    feed_id,
                    feed["stuffed_hex"],
                    "version_unregistered",
                    f"声称版本 id={frame_version_id} 未登记，禁升正式册",
                )
                BerthService(conn).audit(
                    "formal_refuse", f"feed={feed_id} claimed ver={frame_version_id} 未登记拒升", actor
                )
                return {
                    "ok": False,
                    "error": "version_unregistered",
                    "message": "版本未登记，已拒升并登记拒帧廊",
                    "refused": True,
                    "refuse_id": rid,
                }

            # 一喂一升：已升过册的投喂不得二次长行（当班选定不许改口）。
            existing = conn.execute(
                "SELECT id, sequence_no FROM formal_hoist_entries WHERE feed_id = ?",
                (feed_id,),
            ).fetchone()
            if existing:
                return {
                    "ok": False,
                    "error": "already_committed",
                    "message": "该投喂已升册，不得重复长行",
                    "sequence_no": existing["sequence_no"],
                }

            seq = BerthService(conn).next_sequence(feed["berth_id"])
            try:
                conn.execute(
                    """
                    INSERT INTO formal_hoist_entries
                    (feed_id, berth_id, hoist_label, sequence_no, payload_hex, frame_version_id)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        feed_id,
                        feed["berth_id"],
                        feed["hoist_label"],
                        seq,
                        feed["raw_hex"],
                        ver["id"],
                    ),
                )
            except sqlite3.IntegrityError:
                return {
                    "ok": False,
                    "error": "already_committed",
                    "message": "该投喂已升册，不得重复长行",
                }
            BerthService(conn).audit(
                "formal_commit",
                f"feed={feed_id} seq={seq} ver={ver['label']} src={version_source}",
                actor,
            )
        return {"ok": True, "sequence_no": seq, "version": ver["label"], "version_source": version_source}

    @staticmethod
    def _refuse(conn, feed_id: int, frame_hex: str, code: str, text: str) -> int:
        cur = conn.execute(
            """
            INSERT INTO refuse_frames (source, frame_hex, reason_code, reason_text)
            VALUES (?, ?, ?, ?)
            """,
            (f"feed:{feed_id}", frame_hex, code, text),
        )
        return int(cur.lastrowid)

    def list_formal(self, berth_id: int | None = None) -> list[dict[str, Any]]:
        q = """
        SELECT f.id, f.sequence_no, f.hoist_label, f.payload_hex, f.committed_at,
               b.code AS berth_code, v.label AS version_label
        FROM formal_hoist_entries f
        JOIN berths b ON b.id = f.berth_id
        LEFT JOIN frame_versions v ON v.id = f.frame_version_id
        """
        args: tuple = ()
        if berth_id is not None:
            q += " WHERE f.berth_id = ?"
            args = (berth_id,)
        q += " ORDER BY f.id DESC LIMIT 200"
        with db.transaction() as conn:
            rows = conn.execute(q, args).fetchall()
        return [dict(r) for r in rows]

    def list_feeds(self, limit: int = 50) -> list[dict[str, Any]]:
        with db.transaction() as conn:
            rows = conn.execute(
                """
                SELECT t.id, t.hoist_label, t.raw_hex, t.payload_preview, t.stuffed_hex, t.created_at,
                       b.code AS berth_code
                FROM telemetry_feeds t
                JOIN berths b ON b.id = t.berth_id
                ORDER BY t.id DESC LIMIT ?
                """,
                (limit,),
            ).fetchall()
            out: list[dict[str, Any]] = []
            for r in rows:
                item = dict(r)
                # 交班展示面：与升册闸同一判定源，未登记魔数不得涂成可交班。
                try:
                    payload = bytes.fromhex(item["raw_hex"])
                except (ValueError, TypeError):
                    payload = b""
                decode_ok = verify_roundtrip(item["stuffed_hex"]).get("ok", False)
                cls = classify_payload(payload, conn)
                ready, label = handoff_flag(bool(decode_ok), cls)
                item["magic_hex"] = cls["magic_hex"]
                item["version_label"] = cls["version_label"]
                item["registry_status"] = cls["registry_status"]
                item["handoff_ready"] = ready
                item["handoff_label"] = label
                item.pop("raw_hex", None)
                out.append(item)
        return out

    def list_versions(self) -> list[dict[str, Any]]:
        with db.transaction() as conn:
            rows = conn.execute(
                "SELECT id, magic_hex, label, registered FROM frame_versions ORDER BY id"
            ).fetchall()
        return [dict(r) for r in rows]

    def register_version(self, *, version_id: int, actor: str) -> dict[str, Any]:
        """名册补上：把名册中已有版本标记为已登记。"""
        with db.transaction(immediate=True) as conn:
            ver = conn.execute(
                "SELECT * FROM frame_versions WHERE id = ?", (version_id,)
            ).fetchone()
            if not ver:
                return {"ok": False, "error": "unknown_version"}
            conn.execute(
                "UPDATE frame_versions SET registered = 1 WHERE id = ?", (version_id,)
            )
            BerthService(conn).audit(
                "version_register", f"ver={ver['label']} magic={ver['magic_hex']} 补登记", actor
            )
        return {"ok": True, "version_id": version_id, "label": ver["label"], "registered": True}