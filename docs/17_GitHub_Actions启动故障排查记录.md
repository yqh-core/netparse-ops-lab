# GitHub Actions bootstrap diagnosis — 2026-11-30

## Scope
Record the latest push-triggered Actions result after the active Parser CI dependency command was corrected to install only the declared web/test extras (no extra httpx2 installation). This note does not guess why jobs failed.

## Failing runs

| Workflow | Run ID | Result | Job evidence |
|---|---:|---|---|
| Parser CI | 46337903467 | failure | Four Python matrix jobs created: 3.10, 3.11, 3.12, 3.13 |
| Project integrity | 46337903498 | failure | One project-state job created |

- Commit: b01caa9c0d683c6df333ea5177aaff88810ce396
- Both runs started at 2026-11-30T01:57:21Z and completed at 2026-11-30T01:57:24Z.
- Parser job IDs: 141582399460 (Python 3.11), 141582399676 (Python 3.10), 141582399689 (Python 3.12), 141582399717 (Python 3.13).
- Project integrity job ID: 141582399794.
- The Jobs endpoint returned each job as completed/failure but with steps=null and logs_url=null.
- The step-summary endpoint returned an empty array for each queried job.
- The job-log download endpoint returned 404 BlobNotFound.

## What this proves — and does not prove

Proved:
- GitHub recognized the workflow files and instantiated the expected matrix jobs.
- The jobs did not expose a readable step list or downloadable job log through the connected GitHub integration.
- The failure occurred within roughly three seconds of run start.

Not proved:
- It does not prove that checkout, setup-python, pip, pytest or the project-state validator executed.
- It does not prove a parser/test failure, nor does it prove a dependency resolution failure.
- It does not identify whether the cause is Actions policy, runner allocation, account/billing entitlement, token permissions, platform incident or another pre-step issue.

## Safe next diagnostic actions

1. In the repository UI, open the exact Parser CI and Project integrity runs and inspect the top-level annotations / job summary / failure banner.
2. Inspect repository or organization Actions settings, allowed actions policy, runner availability, billing quota and workflow permission policy.
3. Do not repeatedly rerun without new evidence; a targeted rerun is appropriate only after the bootstrap issue is understood or a setting is corrected.
4. Keep CI marked BLOCKED until at least one job executes readable steps and the matrix produces auditable test results.

## Links
- Parser CI run: https://github.com/yqh-core/netparse-ops-lab/actions/runs/46337903467
- Project integrity run: https://github.com/yqh-core/netparse-ops-lab/actions/runs/46337903498


## Additional docs-only push observation
After the code push, commit 21ebe39b63a6e651b7d5bc2a8be905df224d4aba changed only project documentation/state. It triggered Project integrity run 46338038311, whose project-state job 141582837762 also failed with steps=null and logs_url=null. This confirms the same no-readable-step signature on a documentation-only push; it still does not identify the cause. Do not infer that the validator ran.
