"""Durable SQLite storage for current Alert group state."""

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from ipaddress import ip_address
from pathlib import Path
from types import TracebackType
from typing import Iterator, Sequence

from ids.alerts.models import (
    AggregationWindow,
    Alert,
    AlertGroupKey,
    AlertQuery,
    AlertSeverity,
)


SCHEMA_VERSION = 1


class AlertRepositoryError(RuntimeError):
    """SQLite or persisted-data failure with repository context."""


class AlertQueryError(ValueError):
    """Invalid query contract rejected before SQLite is accessed."""


SCHEMA = """
CREATE TABLE IF NOT EXISTS alerts (
    alert_id TEXT PRIMARY KEY,
    schema_version TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    count INTEGER NOT NULL CHECK (count > 0),
    sid INTEGER NOT NULL CHECK (sid > 0),
    rev INTEGER NOT NULL CHECK (rev > 0),
    msg TEXT NOT NULL,
    severity TEXT NOT NULL CHECK (severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')),
    src_ip TEXT NOT NULL,
    dst_ip TEXT NOT NULL,
    protocol TEXT NOT NULL,
    application_protocol TEXT NOT NULL,
    priority INTEGER,
    classtype TEXT,
    src_ports TEXT NOT NULL,
    dst_ports TEXT NOT NULL,
    flow_ids TEXT NOT NULL,
    packet_ids TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_alerts_first_seen ON alerts(first_seen);
CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);
CREATE INDEX IF NOT EXISTS idx_alerts_sid ON alerts(sid);
CREATE INDEX IF NOT EXISTS idx_alerts_src_ip ON alerts(src_ip);
CREATE INDEX IF NOT EXISTS idx_alerts_dst_ip ON alerts(dst_ip);
CREATE INDEX IF NOT EXISTS idx_alerts_group_window ON alerts(
    sid, rev, src_ip, dst_ip, severity, protocol, application_protocol, first_seen
);
"""


COLUMNS = (
    "alert_id",
    "schema_version",
    "first_seen",
    "last_seen",
    "count",
    "sid",
    "rev",
    "msg",
    "severity",
    "src_ip",
    "dst_ip",
    "protocol",
    "application_protocol",
    "priority",
    "classtype",
    "src_ports",
    "dst_ports",
    "flow_ids",
    "packet_ids",
)


def _json_array(values: tuple) -> str:
    return json.dumps(values, ensure_ascii=False, separators=(",", ":"))


def _record(alert: Alert) -> tuple:
    if not isinstance(alert, Alert):
        raise TypeError("alert must be an Alert instance")
    data = alert.to_dict()
    return (
        data["alert_id"],
        data["schema_version"],
        data["first_seen"],
        data["last_seen"],
        data["count"],
        data["sid"],
        data["rev"],
        data["msg"],
        data["severity"],
        data["src_ip"],
        data["dst_ip"],
        data["protocol"],
        data["application_protocol"],
        data["priority"],
        data["classtype"],
        _json_array(alert.src_ports),
        _json_array(alert.dst_ports),
        _json_array(alert.flow_ids),
        _json_array(alert.packet_ids),
    )


def _timestamp(value: str, field: str) -> datetime:
    try:
        result = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if result.utcoffset() is None:
            raise ValueError
        return result.astimezone(timezone.utc)
    except (AttributeError, TypeError, ValueError, OverflowError) as error:
        raise AlertRepositoryError(f"Stored {field} is not a valid UTC timestamp") from error


def _array(value: str, field: str, item_type: type) -> tuple:
    try:
        result = json.loads(value)
    except (TypeError, json.JSONDecodeError) as error:
        raise AlertRepositoryError(f"Stored {field} is not valid JSON") from error
    if not isinstance(result, list) or any(type(item) is not item_type for item in result):
        raise AlertRepositoryError(f"Stored {field} must be an array of {item_type.__name__}")
    return tuple(result)


def _alert(row: sqlite3.Row) -> Alert:
    if row["schema_version"] != "1.0":
        raise AlertRepositoryError(
            f"Unsupported stored Alert schema_version {row['schema_version']!r}"
        )
    try:
        severity = AlertSeverity(row["severity"])
    except (TypeError, ValueError) as error:
        raise AlertRepositoryError(
            f"Stored severity {row['severity']!r} is invalid"
        ) from error
    return Alert(
        alert_id=row["alert_id"],
        first_seen=_timestamp(row["first_seen"], "first_seen"),
        last_seen=_timestamp(row["last_seen"], "last_seen"),
        count=row["count"],
        sid=row["sid"],
        rev=row["rev"],
        msg=row["msg"],
        severity=severity,
        src_ip=row["src_ip"],
        dst_ip=row["dst_ip"],
        protocol=row["protocol"],
        application_protocol=row["application_protocol"],
        priority=row["priority"],
        classtype=row["classtype"],
        src_ports=_array(row["src_ports"], "src_ports", int),
        dst_ports=_array(row["dst_ports"], "dst_ports", int),
        flow_ids=_array(row["flow_ids"], "flow_ids", str),
        packet_ids=_array(row["packet_ids"], "packet_ids", int),
    )


def _query_timestamp(value: datetime, field: str) -> str:
    if not isinstance(value, datetime):
        raise AlertQueryError(f"{field} must be a datetime")
    if value.utcoffset() is None:
        raise AlertQueryError(f"{field} must include a timezone")
    try:
        normalized = value.astimezone(timezone.utc)
    except (OverflowError, ValueError) as error:
        raise AlertQueryError(f"{field} is outside the supported datetime range") from error
    return normalized.isoformat(timespec="microseconds").replace("+00:00", "Z")


def _query_severities(values: tuple[AlertSeverity, ...]) -> tuple[str, ...]:
    if not isinstance(values, tuple):
        raise AlertQueryError("severities must be a tuple")
    if any(not isinstance(value, AlertSeverity) for value in values):
        raise AlertQueryError("severities must contain only AlertSeverity values")
    return tuple(sorted({value.value for value in values}))


def _query_sids(values: tuple[int, ...]) -> tuple[int, ...]:
    if not isinstance(values, tuple):
        raise AlertQueryError("sids must be a tuple")
    if any(type(value) is not int or value <= 0 for value in values):
        raise AlertQueryError("sids must contain only positive integers")
    return tuple(sorted(set(values)))


def _query_ip(value: str | None, field: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip():
        raise AlertQueryError(f"{field} must be a valid IP address")
    try:
        return str(ip_address(value.strip()))
    except ValueError as error:
        raise AlertQueryError(f"{field} must be a valid IP address") from error


class SQLiteAlertRepository:
    """One SQLite connection with autocommit and explicit atomic transactions."""

    def __init__(self, path: str | Path) -> None:
        if not isinstance(path, (str, Path)) or not str(path).strip():
            raise ValueError("repository path must be non-empty text")
        self.path = Path(path)
        self._connection: sqlite3.Connection | None = None
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            connection = sqlite3.connect(self.path, isolation_level=None)
            connection.row_factory = sqlite3.Row
            connection.execute("PRAGMA foreign_keys = ON")
            connection.execute("PRAGMA journal_mode = WAL")
            connection.execute("PRAGMA synchronous = FULL")
            connection.executescript(SCHEMA)
            connection.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
            self._connection = connection
        except (OSError, sqlite3.Error) as error:
            if "connection" in locals():
                connection.close()
            raise AlertRepositoryError(
                f"Cannot open alert repository '{self.path}': {error}"
            ) from error

    def _open(self) -> sqlite3.Connection:
        if self._connection is None:
            raise AlertRepositoryError("Alert repository is closed")
        return self._connection

    def _execute(
        self, operation: str, sql: str, parameters: Sequence = ()
    ) -> sqlite3.Cursor:
        try:
            return self._open().execute(sql, parameters)
        except sqlite3.Error as error:
            raise AlertRepositoryError(f"Cannot {operation}: {error}") from error

    def create(self, alert: Alert) -> None:
        placeholders = ", ".join("?" for _ in COLUMNS)
        self._execute(
            "create alert",
            f"INSERT INTO alerts ({', '.join(COLUMNS)}) VALUES ({placeholders})",
            _record(alert),
        )

    def get(self, alert_id: str) -> Alert | None:
        row = self._execute(
            "read alert",
            f"SELECT {', '.join(COLUMNS)} FROM alerts WHERE alert_id = ?",
            (alert_id,),
        ).fetchone()
        return None if row is None else _alert(row)

    def find_group(
        self, key: AlertGroupKey, window: AggregationWindow
    ) -> Alert | None:
        """Find the sole persisted group for one key in a half-open window."""
        if not isinstance(key, AlertGroupKey):
            raise TypeError("key must be an AlertGroupKey instance")
        if not isinstance(window, AggregationWindow):
            raise TypeError("window must be an AggregationWindow instance")
        bounds = window.to_dict()
        rows = self._execute(
            "find alert aggregation group",
            f"SELECT {', '.join(COLUMNS)} FROM alerts WHERE "
            "sid = ? AND rev = ? AND src_ip = ? AND dst_ip = ? AND severity = ? "
            "AND protocol = ? AND application_protocol = ? "
            "AND first_seen >= ? AND first_seen < ? ORDER BY alert_id ASC LIMIT 2",
            (
                key.sid,
                key.rev,
                key.src_ip,
                key.dst_ip,
                key.severity.value,
                key.protocol,
                key.application_protocol,
                bounds["start"],
                bounds["end"],
            ),
        ).fetchall()
        if len(rows) > 1:
            raise AlertRepositoryError(
                "Multiple Alert rows exist for the same aggregation key and window"
            )
        return None if not rows else _alert(rows[0])

    def update(self, alert: Alert) -> bool:
        record = _record(alert)
        assignments = ", ".join(f"{name} = ?" for name in COLUMNS[1:])
        cursor = self._execute(
            "update alert",
            f"UPDATE alerts SET {assignments} WHERE alert_id = ?",
            record[1:] + (record[0],),
        )
        return cursor.rowcount == 1

    def delete(self, alert_id: str) -> bool:
        cursor = self._execute(
            "delete alert", "DELETE FROM alerts WHERE alert_id = ?", (alert_id,)
        )
        return cursor.rowcount == 1

    def list_all(self) -> tuple[Alert, ...]:
        rows = self._execute(
            "list alerts",
            f"SELECT {', '.join(COLUMNS)} FROM alerts "
            "ORDER BY first_seen ASC, alert_id ASC",
        ).fetchall()
        return tuple(_alert(row) for row in rows)

    def query(self, query: AlertQuery) -> tuple[Alert, ...]:
        """Find alerts by time and optional filters joined with logical AND."""
        if not isinstance(query, AlertQuery):
            raise TypeError("query must be an AlertQuery instance")

        from_time = _query_timestamp(query.from_time, "from_time")
        to_time = _query_timestamp(query.to_time, "to_time")
        if from_time >= to_time:
            raise AlertQueryError("from_time must be earlier than to_time")

        severities = _query_severities(query.severities)
        sids = _query_sids(query.sids)
        src_ip = _query_ip(query.src_ip, "src_ip")
        dst_ip = _query_ip(query.dst_ip, "dst_ip")

        clauses = ["first_seen >= ?", "first_seen < ?"]
        parameters: list[str | int] = [from_time, to_time]
        if severities:
            clauses.append(f"severity IN ({', '.join('?' for _ in severities)})")
            parameters.extend(severities)
        if sids:
            clauses.append(f"sid IN ({', '.join('?' for _ in sids)})")
            parameters.extend(sids)
        if src_ip is not None:
            clauses.append("src_ip = ?")
            parameters.append(src_ip)
        if dst_ip is not None:
            clauses.append("dst_ip = ?")
            parameters.append(dst_ip)

        rows = self._execute(
            "query alerts",
            f"SELECT {', '.join(COLUMNS)} FROM alerts "
            f"WHERE {' AND '.join(clauses)} "
            "ORDER BY first_seen ASC, alert_id ASC",
            parameters,
        ).fetchall()
        return tuple(_alert(row) for row in rows)

    def count(self) -> int:
        row = self._execute("count alerts", "SELECT COUNT(*) AS total FROM alerts").fetchone()
        return row["total"]

    @contextmanager
    def transaction(self) -> Iterator["SQLiteAlertRepository"]:
        """Commit all enclosed operations, or roll all of them back on failure."""
        connection = self._open()
        if connection.in_transaction:
            raise AlertRepositoryError("Nested alert repository transactions are not supported")
        try:
            connection.execute("BEGIN IMMEDIATE")
        except sqlite3.Error as error:
            raise AlertRepositoryError(
                f"Cannot begin alert repository transaction: {error}"
            ) from error
        try:
            yield self
        except BaseException:
            if connection.in_transaction:
                connection.execute("ROLLBACK")
            raise
        try:
            connection.execute("COMMIT")
        except sqlite3.Error as error:
            if connection.in_transaction:
                connection.execute("ROLLBACK")
            raise AlertRepositoryError(
                f"Cannot commit alert repository transaction: {error}"
            ) from error

    def close(self) -> None:
        if self._connection is not None:
            self._connection.close()
            self._connection = None

    def __enter__(self) -> "SQLiteAlertRepository":
        self._open()
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_value: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self.close()
