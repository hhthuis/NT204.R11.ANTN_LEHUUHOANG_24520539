from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest

from ids.alerts.models import Alert, AlertSeverity
from ids.alerts.repository import AlertRepositoryError, SQLiteAlertRepository


BASE = datetime(2026, 12, 1, 10, tzinfo=timezone(timedelta(hours=7)))


def alert(alert_id: str = "alert-001", **changes) -> Alert:
    item = Alert(
        alert_id=alert_id,
        first_seen=BASE,
        last_seen=BASE + timedelta(seconds=10),
        count=3,
        sid=100001,
        rev=2,
        msg="HTTP attack",
        severity=AlertSeverity.HIGH,
        src_ip="192.0.2.1",
        dst_ip="192.0.2.2",
        protocol="TCP",
        application_protocol="HTTP",
        priority=1,
        classtype="web-application-attack",
        src_ports=(51000, 51001),
        dst_ports=(80,),
        flow_ids=("flow-1", "flow-2"),
        packet_ids=(7, 8, 9),
    )
    return replace(item, **changes)


def test_create_and_get_round_trip_every_alert_field_in_utc(tmp_path):
    original = alert()
    with SQLiteAlertRepository(tmp_path / "alerts.db") as repository:
        repository.create(original)
        saved = repository.get(original.alert_id)

    assert saved is not None
    assert saved.to_dict() == original.to_dict()
    assert saved.first_seen.tzinfo is timezone.utc
    assert saved.src_ports == (51000, 51001)
    assert saved.flow_ids == ("flow-1", "flow-2")


def test_data_survives_close_and_reopen(tmp_path):
    path = tmp_path / "nested" / "alerts.db"
    with SQLiteAlertRepository(path) as repository:
        repository.create(alert())

    assert path.is_file()
    with SQLiteAlertRepository(path) as reopened:
        assert reopened.count() == 1
        assert reopened.get("alert-001").to_dict() == alert().to_dict()


def test_update_replaces_complete_group_state_and_missing_id_returns_false(tmp_path):
    path = tmp_path / "alerts.db"
    with SQLiteAlertRepository(path) as repository:
        repository.create(alert())
        updated = alert(
            last_seen=BASE + timedelta(seconds=40),
            count=5,
            msg="Updated message",
            severity=AlertSeverity.CRITICAL,
            src_ports=(51000, 51001, 51002),
            flow_ids=("flow-1", "flow-2", "flow-3"),
            packet_ids=(7, 8, 9, 10, 11),
        )
        assert repository.update(updated)
        assert repository.update(alert("missing")) is False
        assert repository.get("alert-001").to_dict() == updated.to_dict()


def test_delete_reports_presence_and_removes_the_row(tmp_path):
    with SQLiteAlertRepository(tmp_path / "alerts.db") as repository:
        repository.create(alert())
        assert repository.delete("alert-001") is True
        assert repository.delete("alert-001") is False
        assert repository.get("alert-001") is None
        assert repository.count() == 0


def test_list_all_has_deterministic_time_then_id_order(tmp_path):
    with SQLiteAlertRepository(tmp_path / "alerts.db") as repository:
        repository.create(alert("b", first_seen=BASE + timedelta(seconds=1)))
        repository.create(alert("c"))
        repository.create(alert("a"))

        assert [item.alert_id for item in repository.list_all()] == ["a", "c", "b"]


def test_duplicate_alert_id_fails_without_overwriting_existing_row(tmp_path):
    with SQLiteAlertRepository(tmp_path / "alerts.db") as repository:
        repository.create(alert())
        with pytest.raises(AlertRepositoryError, match="create alert"):
            repository.create(alert(msg="Must not overwrite"))

        assert repository.count() == 1
        assert repository.get("alert-001").msg == "HTTP attack"


def test_transaction_commits_all_operations_together(tmp_path):
    path = tmp_path / "alerts.db"
    with SQLiteAlertRepository(path) as repository:
        with repository.transaction():
            repository.create(alert("alert-001"))
            repository.create(alert("alert-002"))

    with SQLiteAlertRepository(path) as reopened:
        assert [item.alert_id for item in reopened.list_all()] == [
            "alert-001",
            "alert-002",
        ]


def test_transaction_rolls_back_all_operations_on_caller_error(tmp_path):
    with SQLiteAlertRepository(tmp_path / "alerts.db") as repository:
        with pytest.raises(RuntimeError, match="stop"):
            with repository.transaction():
                repository.create(alert("alert-001"))
                raise RuntimeError("stop")

        assert repository.count() == 0


def test_transaction_rolls_back_prior_write_on_sqlite_error(tmp_path):
    with SQLiteAlertRepository(tmp_path / "alerts.db") as repository:
        with pytest.raises(AlertRepositoryError, match="create alert"):
            with repository.transaction():
                repository.create(alert("same-id"))
                repository.create(alert("same-id"))

        assert repository.count() == 0


def test_nested_transaction_is_rejected_and_outer_transaction_rolls_back(tmp_path):
    with SQLiteAlertRepository(tmp_path / "alerts.db") as repository:
        with pytest.raises(AlertRepositoryError, match="Nested"):
            with repository.transaction():
                repository.create(alert())
                with repository.transaction():
                    pass

        assert repository.count() == 0


def test_sql_constraints_reject_invalid_group_count(tmp_path):
    with SQLiteAlertRepository(tmp_path / "alerts.db") as repository:
        with pytest.raises(AlertRepositoryError, match="create alert"):
            repository.create(alert(count=0))


def test_closed_repository_rejects_operations(tmp_path):
    repository = SQLiteAlertRepository(tmp_path / "alerts.db")
    repository.close()

    with pytest.raises(AlertRepositoryError, match="closed"):
        repository.count()


@pytest.mark.parametrize("path", ["", "   ", None])
def test_repository_path_must_be_non_empty(path):
    with pytest.raises(ValueError, match="non-empty"):
        SQLiteAlertRepository(path)
