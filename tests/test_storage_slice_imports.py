"""Import coverage for the storage slice and the former resume-helper consumer."""

from importlib import import_module

import pytest


@pytest.mark.parametrize(
    "name",
    [
        "strix.core.runner",
        "strix.core.sealed_state",
        "strix.core.sessions",
        "strix.llm.redaction",
        "strix.tools.ledger.tools",
        "tests.test_e2e_budget_lifecycle",
        "tests.test_ledger_execution_id",
        "tests.test_recon_runtime_merge",
        "tests.test_runner_failure_redaction",
        "tests.test_sealed_state",
        "tests.test_session_fd",
        "tests.test_specialist_admission",
        "tests.test_sqlite_session_redaction",
    ],
)
def test_storage_slice_imports(name):
    import_module(name)
