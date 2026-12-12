# TAB read-only auditor — public source subset

**Publication scope:** selected source and synthetic tests from the private Termoose repository, aligned with the R3.5.3 auditor work.  
**Purpose:** public code review and reproducible GitHub Actions regression checks.

## Included

- The standalone read-only auditor and its direct trusted static-check/report/workspace dependencies.
- The private report-store implementation; persistence remains opt-in and disabled in the R3.5.3 deployment preflight.
- A dry-run bundle verifier and explicit versioned-directory installer.
- Synthetic unit tests for auditor behavior, pinned bundle verification and installer safety.

The package initializer is intentionally minimal in this public subset. It avoids importing unrelated lifecycle, polling, publisher, Android bridge or Goose modules as a side effect of importing the auditor.

## Excluded

This is not a mirror of the private repository. It excludes private Git history, live device state, user-specific audit outputs, secret triage reports, runtime configuration, tokens, task inboxes, Goose configuration and unrelated execution/polling/publishing components. No private deployment manifest is copied: its commit and tree pins identify objects in the private repository and would be invalid here.

## Safety and operational limits

- The auditor uses fixed read-only Git operations and emits a bounded JSON report; it does not execute repository code.
- The installer requires an explicit manifest and `--install`, verifies the dry-run plan before writing, installs only into a new private versioned directory below HOME, and does not activate the bundle.
- The tests use temporary synthetic repositories and fixture data.
- GitHub Actions runs tests on GitHub-hosted runners. Passing CI does not establish Android/Termux compatibility, OS-level sandboxing, egress isolation or runtime readiness.
- This publication does not enable TAB polling, task dispatch, remote shell execution, Goose invocation, code publication or any Termux mutation.

## Local validation

```bash
python -m pip install jsonschema
python scripts/validate_contracts.py
python -m compileall -q coordination scripts
python -m unittest discover -s tests/coordination -p "test_readonly_auditor.py" -v
python -m unittest discover -s tests/coordination -p "test_tab_auditor_deploy.py" -v
python -m unittest discover -s tests/coordination -p "test_tab_auditor_install.py" -v
```

All test fixtures are synthetic. Do not place credentials or personal data in tests or reports.
