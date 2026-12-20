import pytest
from sqlalchemy import create_engine, inspect
from sqlalchemy.exc import IntegrityError, OperationalError

from netra.migrations import migrate


def test_repeat_migration_preserves_data_indexes_and_search() -> None:
    engine = create_engine("sqlite://")
    with engine.begin() as db:
        migrate(db)
        db.exec_driver_sql("INSERT INTO investigations VALUES ('alpha', '2026', 'completed', NULL)")
        db.exec_driver_sql("INSERT INTO updates VALUES ('one', 'alpha', '{}')")
        db.exec_driver_sql("INSERT INTO observations VALUES ('alpha', '{}')")
        db.exec_driver_sql("INSERT INTO decisions VALUES ('alpha', '{}')")
        db.exec_driver_sql("INSERT INTO history VALUES ('alpha', 'dns timeout')")
    with engine.begin() as db:
        migrate(db)
        assert db.exec_driver_sql("PRAGMA user_version").scalar_one() == 2
        assert inspect(db).get_indexes("investigations")[0]["column_names"] == ["updated"]
        assert inspect(db).get_indexes("updates")[0]["column_names"] == ["investigation_id"]
        match = "SELECT investigation_id FROM history WHERE history MATCH ?"
        assert db.exec_driver_sql(match, ("timeout",)).scalar_one() == "alpha"
        assert not db.exec_driver_sql(match, ("alpha",)).all()
        assert db.exec_driver_sql("SELECT id FROM updates").scalar_one() == "one"
        for table in ("observations", "decisions"):
            with pytest.raises(IntegrityError):
                db.exec_driver_sql(f"INSERT INTO {table} VALUES ('alpha', '{{}}')")


@pytest.mark.parametrize(
    "statement",
    [
        "INSERT INTO updates VALUES ('one', 'missing', '{}')",
        "INSERT INTO observations VALUES ('missing', '{}')",
        "INSERT INTO decisions VALUES ('missing', '{}')",
    ],
)
def test_missing_parent_is_rejected(statement: str) -> None:
    with create_engine("sqlite://").begin() as db:
        migrate(db)
        with pytest.raises(IntegrityError, match="FOREIGN KEY"):
            db.exec_driver_sql(statement)


def test_caller_can_rollback_an_explicit_transaction() -> None:
    engine = create_engine("sqlite://")
    with engine.begin() as db:
        db.exec_driver_sql("PRAGMA foreign_keys = ON")
        db.exec_driver_sql("BEGIN IMMEDIATE")
        migrate(db)
        assert db.exec_driver_sql("PRAGMA user_version").scalar_one() == 2
        db.rollback()
    with engine.begin() as db:
        assert db.exec_driver_sql("PRAGMA user_version").scalar_one() == 0
        assert not inspect(db).get_table_names()


def test_unknown_version_is_untouched() -> None:
    engine = create_engine("sqlite://")
    with engine.begin() as db:
        db.exec_driver_sql("PRAGMA user_version = 3")
    with pytest.raises(RuntimeError, match="Unsupported"), engine.begin() as db:
        migrate(db)
    with engine.begin() as db:
        assert db.exec_driver_sql("PRAGMA user_version").scalar_one() == 3
        assert not inspect(db).get_table_names()


def test_failed_migration_rolls_back_ddl_and_version() -> None:
    engine = create_engine("sqlite://")
    with engine.begin() as db:
        db.exec_driver_sql("CREATE TABLE history(original TEXT)")
    with pytest.raises(OperationalError), engine.begin() as db:
        migrate(db)
    with engine.begin() as db:
        assert db.exec_driver_sql("PRAGMA user_version").scalar_one() == 0
        assert inspect(db).get_table_names() == ["history"]


def test_version_one_reindexes_only_measured_tools() -> None:
    engine = create_engine("sqlite://")
    with engine.begin() as db:
        migrate(db)
        db.exec_driver_sql("PRAGMA user_version = 1")
        db.exec_driver_sql("INSERT INTO investigations VALUES ('alpha', '2026', 'completed', NULL)")
        data = '{"evidence":[{"tool":"dns","status":"ok"},{"tool":"tcp","status":"denied"}]}'
        db.exec_driver_sql("INSERT INTO observations VALUES ('alpha',?)", (data,))
        db.exec_driver_sql("INSERT INTO history VALUES ('alpha','overview')")
    with engine.begin() as db:
        migrate(db)
        migrate(db)
        assert db.exec_driver_sql("SELECT payload FROM observations").scalar_one() == data
        assert db.exec_driver_sql("SELECT content FROM history").scalar_one() == "overview dns"
