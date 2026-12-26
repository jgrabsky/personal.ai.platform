# Continuous integration

CI proves that a candidate revision passes the repository checks. A successful workflow run, merge or push to `main` does not authorize production deployment.

## Local commands

From the repository root, using `python` on Windows and Linux:

```
python tests/run_offline.py
python tests/run_dependency_checks.py
```

On Linux, require the POSIX cases that Windows may skip:

```
python tests/run_offline.py --require-posix
```

The offline suite needs PyYAML, which is already pinned in `ansible/requirements.txt`. It must not need network access, GitHub credentials, SSH, GEEKOM, inference, a GPU, private inventory or model downloads.

## Supported assumptions

- GitHub-hosted `windows-2025` and `ubuntu-24.04` runners.
- Python 3.12, matching the Ubuntu 24.04 controller. Local Windows development may use a newer CPython if the offline suite still passes.
- Version-controlled text files, including `.gitattributes` and `.gitignore`, must remain LF in the working tree. `.gitattributes` sets `eol=lf` so Git for Windows `core.autocrlf=true` checkouts do not rewrite those policy files to CRLF.
- Windows may skip directory-symlink, file-symlink and POSIX marker-mode tests when the filesystem does not support those semantics. Windows also skips directory-symlink replacement cases because `os.replace` cannot overwrite an existing directory symlink.
- Linux CI fails if any of the five historical POSIX cases, or the symlink-escape hygiene case, is missing or skipped.

## Jobs and check names

| Job / check name | Purpose |
|---|---|
| `windows-offline` | Deterministic offline tests on Windows |
| `linux-offline` | Deterministic offline tests on Linux, including POSIX enforcement |
| `dependency-integration` | Bounded PyPI pin and resolution checks |

Recommended future required checks, after publication and a successful hosted run: `windows-offline` and `linux-offline`. Treat `dependency-integration` as release-eligibility evidence. A transient PyPI or network failure should be reported as an infrastructure failure and rerun; it should not be rewritten as an offline unit-test failure. Promotion policy is not implemented in this increment.

## Timeouts

- Offline suite deadline: 480 seconds, plus a 15-minute job timeout.
- Dependency job deadline: 300 seconds, plus a 10-minute job timeout.
- Each PyPI request: 15 seconds, with two retries.
- Isolated pip resolution: 120 seconds. Timed-out process trees are terminated.

## Failure classes

Offline failures are product or repository defects. Dependency-check output begins with `DEPENDENCY_CHECK` and a category such as `timeout`, `dns_or_connection_failure`, `tls_or_certificate_failure`, `remote_service_failure`, `missing_dependency_version` or `dependency_resolution_conflict`.

Reproduce a CI failure from a clean checkout with the same command the failed job ran. Do not use private host data.

## Reuse

Keep offline tests, bounded external checks, pinned actions, least-privilege workflow permissions and stable check names. Do not treat CI success as deployment approval.
