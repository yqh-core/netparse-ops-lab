from __future__ import annotations

import json
import os
import secrets
import sqlite3
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator

PAGE_SIZE_DEFAULT = 200
PAGE_SIZE_MAX = 200
ANALYSIS_TTL_SECONDS = 15 * 60
ANALYSIS_MAX_BYTES = 256 * 1024 * 1024
STORE_MAX_BYTES = 1024 * 1024 * 1024
STORE_MAX_ACTIVE = 16
MAX_PACKET_SEARCH_CHARS = 128
MAX_PACKET_OFFSET = 150_000


class ReportStoreError(ValueError):
    """The temporary report store rejected an operation or reached a hard limit."""


@dataclass
class _Entry:
    path: Path
    connection: sqlite3.Connection
    created_at: float
    last_access: float
    pending_rows: int = 0
    completed: bool = False
    active_exports: int = 0
    delete_requested: bool = False


class PacketReportStore:
    """Bounded, process-local registry backed by one temporary SQLite DB per analysis.

    Only compact packet summaries and report metadata are stored. Original PCAP
    bytes and full TCP payloads are never written to this store. The registry is
    intentionally process-local; multi-worker deployments must use sticky routing
    or a shared report-store service in a future deployment-specific increment.
    """

    def __init__(self, root: Path | None = None) -> None:
        self.root = root or (Path(tempfile.gettempdir()) / "netparse-ops-lab-reports-v1")
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        try:
            os.chmod(self.root, 0o700)
        except OSError:
            pass
        self._entries: dict[str, _Entry] = {}
        self._lock = threading.RLock()

    @staticmethod
    def _connect(path: Path) -> sqlite3.Connection:
        conn = sqlite3.connect(path, check_same_thread=False, timeout=15)
        conn.execute("PRAGMA journal_mode=DELETE")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute("PRAGMA temp_store=MEMORY")
        conn.execute(
            "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)"
        )
        conn.execute(
            """CREATE TABLE packets (
                capture_index INTEGER NOT NULL,
                packet_index INTEGER NOT NULL,
                protocols TEXT NOT NULL,
                search_text TEXT NOT NULL,
                packet_json TEXT NOT NULL,
                PRIMARY KEY (capture_index, packet_index)
            )"""
        )
        conn.execute(
            "CREATE INDEX packets_by_protocol ON packets(capture_index, protocols, packet_index)"
        )
        conn.execute(
            "CREATE INDEX packets_by_index ON packets(capture_index, packet_index)"
        )
        conn.commit()
        return conn

    def _entry(self, analysis_id: str) -> _Entry:
        entry = self._entries.get(analysis_id)
        if entry is None or entry.delete_requested:
            raise KeyError("Analysis report expired, closing or does not exist")
        now = time.time()
        if entry.completed and entry.active_exports == 0 and now - entry.last_access > ANALYSIS_TTL_SECONDS:
            self._delete_locked(analysis_id)
            raise KeyError("Analysis report expired or does not exist")
        entry.last_access = now
        return entry

    def _delete_locked(self, analysis_id: str) -> None:
        entry = self._entries.get(analysis_id)
        if entry is None:
            return
        # A response generator may be between bounded DB batches while its
        # consumer is applying back-pressure. Defer close/unlink until all
        # active exports release their references; new API operations are
        # rejected as soon as deletion is requested.
        if entry.active_exports:
            entry.delete_requested = True
            return
        self._entries.pop(analysis_id, None)
        try:
            entry.connection.close()
        finally:
            try:
                entry.path.unlink(missing_ok=True)
            except OSError:
                pass

    def _reap_locked(self) -> None:
        now = time.time()
        expired = [
            key for key, entry in self._entries.items()
            if entry.completed and entry.active_exports == 0 and now - entry.last_access > ANALYSIS_TTL_SECONDS
        ]
        for key in expired:
            self._delete_locked(key)
        # Recover abandoned files left by a crashed previous process after their TTL.
        known_paths = {entry.path.resolve() for entry in self._entries.values()}
        for path in self.root.glob("*.sqlite3"):
            try:
                if path.resolve() not in known_paths and now - path.stat().st_mtime > ANALYSIS_TTL_SECONDS:
                    path.unlink(missing_ok=True)
            except OSError:
                continue

    def _flush_locked(self, entry: _Entry) -> None:
        entry.connection.commit()
        entry.pending_rows = 0
        try:
            os.chmod(entry.path, 0o600)
        except OSError:
            pass
        size = entry.path.stat().st_size
        if size > ANALYSIS_MAX_BYTES:
            raise ReportStoreError(
                f"Temporary report exceeded {ANALYSIS_MAX_BYTES // (1024 * 1024)} MiB per-analysis storage limit"
            )

    def _total_size_locked(self) -> int:
        total = 0
        for entry in self._entries.values():
            try:
                total += entry.path.stat().st_size
            except OSError:
                continue
        return total

    def _enforce_global_limits_locked(self, current_id: str) -> None:
        current = self._entries.get(current_id)
        while (len(self._entries) > STORE_MAX_ACTIVE or
               self._total_size_locked() > STORE_MAX_BYTES):
            candidates = [
                (key, entry) for key, entry in self._entries.items()
                if key != current_id and entry.completed and entry.active_exports == 0 and not entry.delete_requested
            ]
            if not candidates:
                if current is not None:
                    raise ReportStoreError(
                        f"Temporary report store exceeded {STORE_MAX_BYTES // (1024 * 1024)} MiB global limit"
                    )
                return
            oldest_id, _ = min(candidates, key=lambda item: item[1].last_access)
            self._delete_locked(oldest_id)

    def create(self) -> str:
        with self._lock:
            self._reap_locked()
            while len(self._entries) >= STORE_MAX_ACTIVE:
                completed = [
                    key for key, entry in self._entries.items()
                    if entry.completed and entry.active_exports == 0 and not entry.delete_requested
                ]
                if not completed:
                    raise ReportStoreError("Too many analyses are already in progress")
                oldest_id = min(completed, key=lambda key: self._entries[key].last_access)
                self._delete_locked(oldest_id)
            analysis_id = secrets.token_urlsafe(24)
            path = self.root / f"{analysis_id}.sqlite3"
            conn = self._connect(path)
            try:
                os.chmod(path, 0o600)
            except OSError:
                pass
            now = time.time()
            self._entries[analysis_id] = _Entry(path, conn, now, now)
            return analysis_id

    @staticmethod
    def _packet_protocol_tags(packet: dict[str, Any]) -> str:
        """Store every visible layer: filters match the stack, not only the top layer."""
        tags = {
            str(layer).split(" (", 1)[0].split(" ", 1)[0].upper()
            for layer in (packet.get("protocol_stack") or [])
        }
        if packet.get("tcp"):
            tags.add("TCP")
        elif (packet.get("transport") or {}).get("src_port") is not None:
            # The decoder aliases TCP transport metadata to tcp, so this branch
            # only labels non-TCP transport records such as UDP.
            tags.add("UDP")
        if not tags:
            tags.add("OTHER")
        return "|" + "|".join(sorted(tags)) + "|"

    @staticmethod
    def _search_text(packet: dict[str, Any]) -> str:
        tcp = packet.get("tcp") or {}
        ip = packet.get("ip") or {}
        transport = packet.get("transport") or {}
        values = [
            packet.get("summary", ""),
            " ".join(packet.get("protocol_stack") or []),
            ip.get("src", ""), ip.get("dst", ""),
            tcp.get("src_port", ""), tcp.get("dst_port", ""),
            transport.get("src_port", ""), transport.get("dst_port", ""),
            " ".join(tcp.get("flags") or []),
            packet.get("index", ""),
        ]
        return " ".join(str(value) for value in values if value is not None).lower()

    def append_packet(self, analysis_id: str, capture_index: int, packet: dict[str, Any]) -> None:
        encoded = json.dumps(packet, separators=(",", ":"), ensure_ascii=False)
        protocols = self._packet_protocol_tags(packet)
        search_text = self._search_text(packet)
        with self._lock:
            entry = self._entry(analysis_id)
            entry.connection.execute(
                "INSERT INTO packets(capture_index, packet_index, protocols, search_text, packet_json) VALUES(?,?,?,?,?)",
                (int(capture_index), int(packet["index"]), protocols, search_text, encoded),
            )
            entry.pending_rows += 1
            if entry.pending_rows >= 500:
                self._flush_locked(entry)
                self._enforce_global_limits_locked(analysis_id)

    def save_report(self, analysis_id: str, report: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            entry = self._entry(analysis_id)
            self._flush_locked(entry)
            stored = json.loads(json.dumps(report, ensure_ascii=False))
            captures = stored.get("captures")
            if isinstance(captures, list):
                for index, capture in enumerate(captures):
                    count = int(capture.get("packet_count", 0))
                    capture["packets"] = []
                    capture["packet_paging"] = {
                        "server_side": True,
                        "total_count": count,
                        "page_size": PAGE_SIZE_DEFAULT,
                    }
            else:
                count = int(stored.get("packet_count", 0))
                stored["packets"] = []
                stored["packet_paging"] = {
                    "server_side": True,
                    "total_count": count,
                    "page_size": PAGE_SIZE_DEFAULT,
                }
            stored["analysis_id"] = analysis_id
            if stored.get("packet_detail_mode") == "on_demand":
                stored["export_notes"] = [
                    "All packet summaries are included. Full frame fields are decoded locally when selected and are not persisted in the temporary server report store.",
                    "完整报文摘要均已导出。选中报文的完整字段在浏览器本地从原始抓包重新解码，不会持久化到服务端临时报告库。",
                ]
            payload = json.dumps(stored, separators=(",", ":"), ensure_ascii=False)
            entry.connection.execute(
                "INSERT OR REPLACE INTO meta(key,value) VALUES('report_json',?)",
                (payload,),
            )
            entry.connection.execute(
                "INSERT OR REPLACE INTO meta(key,value) VALUES('updated_at',?)",
                (str(time.time()),),
            )
            self._flush_locked(entry)
            entry.completed = True
            self._enforce_global_limits_locked(analysis_id)
            return self.load_report(analysis_id)

    @staticmethod
    def _escape_like(value: str) -> str:
        return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")

    def get_page(
        self,
        analysis_id: str,
        capture_index: int,
        *,
        offset: int = 0,
        limit: int = PAGE_SIZE_DEFAULT,
        search: str = "",
        protocol: str = "all",
    ) -> dict[str, Any]:
        if capture_index < 0 or capture_index >= 8:
            raise ReportStoreError("capture_index must be between 0 and 7")
        if offset < 0 or offset > MAX_PACKET_OFFSET:
            raise ReportStoreError(f"offset must be between 0 and {MAX_PACKET_OFFSET}")
        if limit < 1 or limit > PAGE_SIZE_MAX:
            raise ReportStoreError(f"limit must be between 1 and {PAGE_SIZE_MAX}")
        search = (search or "").strip().lower()
        if len(search) > MAX_PACKET_SEARCH_CHARS:
            raise ReportStoreError(f"search is limited to {MAX_PACKET_SEARCH_CHARS} characters")
        protocol = (protocol or "all").upper()
        allowed_protocols = {"ALL", "TCP", "UDP", "ARP", "IPV4", "IPV6", "OTHER"}
        if protocol not in allowed_protocols:
            raise ReportStoreError("Unsupported protocol filter")
        where = ["capture_index = ?"]
        params: list[Any] = [capture_index]
        if protocol != "ALL":
            where.append("protocols LIKE ?")
            params.append("%|" + protocol + "|%")
        if search:
            where.append("search_text LIKE ? ESCAPE '\\'")
            params.append("%" + self._escape_like(search) + "%")
        where_sql = " AND ".join(where)
        with self._lock:
            entry = self._entry(analysis_id)
            self._flush_locked(entry)
            total_row = entry.connection.execute(
                "SELECT COUNT(*) FROM packets WHERE capture_index = ?",
                (capture_index,),
            ).fetchone()
            filtered_row = entry.connection.execute(
                f"SELECT COUNT(*) FROM packets WHERE {where_sql}",
                params,
            ).fetchone()
            rows = entry.connection.execute(
                f"""SELECT packet_json FROM packets WHERE {where_sql}
                    ORDER BY packet_index LIMIT ? OFFSET ?""",
                (*params, limit, offset),
            ).fetchall()
            packets = [json.loads(row[0]) for row in rows]
            total_count = int(total_row[0] if total_row else 0)
            filtered_count = int(filtered_row[0] if filtered_row else 0)
            entry.last_access = time.time()
            return {
                "capture_index": capture_index,
                "offset": offset,
                "limit": limit,
                "search": search,
                "protocol": protocol,
                "total_count": total_count,
                "filtered_count": filtered_count,
                "has_previous": offset > 0 and filtered_count > 0,
                "has_next": offset + len(packets) < filtered_count,
                "packets": packets,
            }

    def load_report(self, analysis_id: str) -> dict[str, Any]:
        with self._lock:
            entry = self._entry(analysis_id)
            self._flush_locked(entry)
            row = entry.connection.execute(
                "SELECT value FROM meta WHERE key='report_json'"
            ).fetchone()
            if not row:
                raise ReportStoreError("Analysis report is not finalized")
            report = json.loads(row[0])
            if isinstance(report.get("captures"), list):
                for index, capture in enumerate(report["captures"]):
                    page = self.get_page(analysis_id, index, offset=0, limit=PAGE_SIZE_DEFAULT)
                    capture["packets"] = page["packets"]
                    capture["packet_paging"].update({
                        "offset": page["offset"],
                        "limit": page["limit"],
                        "filtered_count": page["filtered_count"],
                        "has_next": page["has_next"],
                        "has_previous": page["has_previous"],
                    })
            else:
                page = self.get_page(analysis_id, 0, offset=0, limit=PAGE_SIZE_DEFAULT)
                report["packets"] = page["packets"]
                report["packet_paging"].update({
                    "offset": page["offset"],
                    "limit": page["limit"],
                    "filtered_count": page["filtered_count"],
                    "has_next": page["has_next"],
                    "has_previous": page["has_previous"],
                })
            return report

    def iter_export(self, analysis_id: str) -> Iterator[bytes]:
        """Stream complete JSON with bounded SQLite reads and coalesced response chunks."""
        encoder = json.JSONEncoder(ensure_ascii=False, separators=(",", ":"))
        with self._lock:
            entry = self._entry(analysis_id)
            self._flush_locked(entry)
            row = entry.connection.execute(
                "SELECT value FROM meta WHERE key='report_json'"
            ).fetchone()
            if not row:
                raise ReportStoreError("Analysis report is not finalized")
            report = json.loads(row[0])
            # Keep this SQLite connection alive while the HTTP consumer may
            # pause between yielded chunks. TTL/DELETE/global LRU must not
            # unlink the DB until this generator exits.
            entry.active_exports += 1
            entry.last_access = time.time()

        try:
            yield from self._iter_export_body(analysis_id, entry, report, encoder)
        finally:
            with self._lock:
                entry.active_exports = max(0, entry.active_exports - 1)
                if entry.active_exports == 0 and entry.delete_requested:
                    self._delete_locked(analysis_id)

    def _iter_export_body(
        self,
        analysis_id: str,
        entry: _Entry,
        report: dict[str, Any],
        encoder: json.JSONEncoder,
    ) -> Iterator[bytes]:
        def packet_json_rows(capture_index: int) -> Iterator[str]:
            # Keyset pagination uses the (capture_index, packet_index) primary key.
            # Each read is protected by the registry lock, but no lock is held
            # while the ASGI/HTTP response consumer is receiving packet bytes.
            last_packet_index = -1
            while True:
                with self._lock:
                    # The entry is pinned by iter_export() until its finally
                    # block runs. Do not call _entry(): explicit close marks
                    # it unavailable to new requests but must not break this
                    # already-started export.
                    if self._entries.get(analysis_id) is not entry:
                        raise KeyError("Analysis report disappeared during export")
                    rows = entry.connection.execute(
                        "SELECT packet_index, packet_json FROM packets "
                        "WHERE capture_index=? AND packet_index>? "
                        "ORDER BY packet_index LIMIT 1000",
                        (capture_index, last_packet_index),
                    ).fetchall()
                    entry.last_access = time.time()
                if not rows:
                    break
                for packet_index, packet_json in rows:
                    last_packet_index = int(packet_index)
                    yield packet_json

        def emit(value: Any, capture_index: int | None = None) -> Iterator[bytes]:
            if isinstance(value, dict):
                yield b"{"
                first = True
                for key, child in value.items():
                    if not first:
                        yield b","
                    first = False
                    yield encoder.encode(key).encode("utf-8")
                    yield b":"
                    if key == "captures" and isinstance(child, list):
                        yield b"["
                        for index, capture in enumerate(child):
                            if index:
                                yield b","
                            yield from emit(capture, index)
                        yield b"]"
                    elif key == "packets" and capture_index is not None and isinstance(child, list):
                        yield b"["
                        first_packet = True
                        for packet_json in packet_json_rows(capture_index):
                            if not first_packet:
                                yield b","
                            first_packet = False
                            yield packet_json.encode("utf-8")
                        yield b"]"
                    else:
                        yield from emit(child, capture_index)
                yield b"}"
            elif isinstance(value, list):
                yield b"["
                for index, child in enumerate(value):
                    if index:
                        yield b","
                    yield from emit(child, capture_index)
                yield b"]"
            else:
                yield encoder.encode(value).encode("utf-8")

        capture_context = None if isinstance(report.get("captures"), list) else 0
        # Starlette adapts synchronous iterators through a thread pool. Yielding
        # one HTTP chunk per packet creates tens of thousands of scheduler hops
        # for large captures. Coalesce fragments to a bounded 64 KiB response
        # buffer; this bounds chunk count without materializing the full report.
        chunk_target_bytes = 64 * 1024
        pending = bytearray()
        for fragment in emit(report, capture_context):
            pending.extend(fragment)
            if len(pending) >= chunk_target_bytes:
                yield bytes(pending)
                pending.clear()
        if pending:
            yield bytes(pending)

    def validate(self, analysis_id: str) -> None:
        with self._lock:
            self._entry(analysis_id)

    def delete(self, analysis_id: str) -> bool:
        with self._lock:
            existed = analysis_id in self._entries
            self._delete_locked(analysis_id)
            return existed

    def cleanup(self) -> None:
        with self._lock:
            self._reap_locked()


packet_report_store = PacketReportStore()
