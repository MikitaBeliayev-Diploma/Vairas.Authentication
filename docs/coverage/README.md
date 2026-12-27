# Vairas.Authentication — code coverage

**Line coverage 92.48 %** (3075/3325 executable lines), branch coverage 71.97 % — threshold 70 % **met**. Generated 2026-12-27.

| Assembly | Line % | Lines | Branch % |
|---|---:|---:|---:|
| Vairas.Authentication | 89.03 | 1916/2152 | 63.66 |
| Vairas.Authentication.Business | 99.31 | 724/729 | 98.83 |
| Vairas.Authentication.Domain | 100.0 | 88/88 | 97.83 |
| Vairas.Authentication.Persistence | 97.47 | 347/356 | 50.0 |

## How it was measured

- Tool: coverlet (`XPlat Code Coverage`) driven by `Backend/local/coverage.py`; settings `Vairas.Authentication/coverage.runsettings` (migrations and test assemblies excluded).
- Test projects: `Vairas.Authentication.Business.Tests`, `Vairas.Authentication.Domain.Tests`, `Vairas.Authentication.Tests`; line hits of all test projects of the service are merged (maximum per line), so shared code is never counted twice.
- Filter: `TestCategory!=Broker`. Broker tests need the Service Bus emulator and are executed (and passed) separately by `local/test_all.py`.
- The numbers are measured line coverage, not a statement about functional completeness; acceptance status is tracked in `Verification/ba-traceability.md` of the project workspace.

## Reproduce

```powershell
cd Backend
py -3 local/coverage.py --services Vairas.Authentication --filter "TestCategory!=Broker" --threshold 70
```

## Files

`coverage-summary.json` (machine-readable, per file) and `index.html` (per-file table, lowest coverage first) are in this folder.

## Least covered files

| File | Line % | Lines |
|---|---:|---:|
| `Controllers/VerifiedEmail/VerifiedEmailController.cs` | 0.0 | 0/4 |
| `Mappings/VerifiedEmailMappings.cs` | 0.0 | 0/3 |
| `Vairas.Authentication.Business/Interfaces/IPasswordHasher.cs` | 0.0 | 0/3 |
| `Vairas.Authentication.Persistence/DataAccess/AuthDbContextFactory.cs` | 0.0 | 0/7 |
| `Security/Delegation/ReadPreviewDelegation.cs` | 26.51 | 22/83 |
| `Startup/StartupCommands.cs` | 41.67 | 5/12 |
| `Security/ConfirmedActions/LessonActions.cs` | 54.1 | 33/61 |
| `Middleware/ApiExceptionHandler.cs` | 72.73 | 40/55 |
