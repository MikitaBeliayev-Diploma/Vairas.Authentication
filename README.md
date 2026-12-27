# Vairas Authentication

Local identity and token authority (ASP.NET Core 10, PostgreSQL, EF Core/Npgsql): credentials, sessions, refresh
tokens, verified-email challenges, allowlisted OIDC sign-in, RS256 user and workload (client-credentials) tokens,
delegated read-preview and confirmed-lesson-action tokens, and a JWKS endpoint. Other services only validate
tokens; they never share its database.

## Projects

| Project | Responsibility |
|---|---|
| `Vairas.Authentication` | HTTP API: `Controllers/<Feature>/` with its `Requests/` and `Responses/`, `Mappings/`, `Constants/`, `Configuration/*Configuration`, `Utils/`, `Middleware/`, `Security/` (tokens and the token exchange, passwords, secret protection, authorization, shared delegation policy), `Integrations/` (OIDC provider, SMTP), `Workers/` (challenge delivery) |
| `Vairas.Authentication.Business` | `Services/` by subject (`AuthenticationService`, `AccountChallengeService`, `OidcSignInService`, `ChallengeDeliveryService`, `VerifiedEmailService`), `Commands/`, `Dtos/`, interfaces of repositories and dependencies |
| `Vairas.Authentication.Domain` | Identities, credentials, sessions, challenges and their deliveries with their behaviour, `Exceptions/`, `Metadata/` (limits and database names shared by validation and mapping) |
| `Vairas.Authentication.Persistence` | `Repositories/`, `UnitOfWork` (transactions, advisory locks), `EntityTypeConfigurations/` (EF Core mappings), migrations |
| `Vairas.Authentication.Domain.Tests` | Unit tests of the entities |
| `Vairas.Authentication.Business.Tests` | Unit tests of the services and validation; repositories and dependencies are Moq mocks, no connections |
| `Vairas.Authentication.Tests` | Tests of the API project: integration tests over HTTP against PostgreSQL in a Testcontainers container (`Api/`, `Database/`, `Workers/`), plus unit tests of its own classes (`Security/`, `Integrations/`, `Mappings/`, `Utils/`) |

Each layer registers its own services in `DependencyInjection.cs` (`AddBusiness`, `AddPersistence`, `AddApi`). Data
crosses layers as `Request` → command → entity and back as entity → `Dto` → `Response`. Expected errors are exceptions
without codes; the HTTP status and the `code` of the problem response are chosen by exception type in
`Utils/ExceptionExtensions`. A refused token exchange at `/connect/token` is the one exception that carries a reason:
it is answered in the OAuth format with `error` set to `invalid_grant`, `invalid_scope`, `invalid_target` or
`unsupported_grant_type`. The rules are described in `../../Documentation/Backend/CONVENTIONS.md`.

## Dependencies

PostgreSQL 17, an SMTP relay (a local capture sink in the e2e stack) and a protected key-ring directory. Local origin
`https://localhost:7100`.

## Essential configuration

Options are bound and validated at startup (`Configuration/OptionsConfiguration.cs`, classes in `Configuration/Options/`). Use `__` in environment variables.

| Section | Notes |
|---|---|
| `ConnectionStrings:Authentication` | required, restricted runtime role |
| `Authentication` | HTTPS `Issuer` (no trailing slash), user/workload audiences, `WorkloadClients` (Argon2id secret hashes and scopes), `ScopeAudiences`, `OidcProviders`, `BrowserOrigins`, signing certificate |
| `Protection` | absolute `KeyRingPath`; certificate for key encryption on non-Windows hosts |
| `Smtp` | host, port, `Security`, sender, HTTPS `ChallengePage`; unencrypted SMTP only for loopback in Development/Testing |
| `RateLimits:RequestsPerMinute` | optional override of the per-address budget |
| `RateLimits:TrustedProxies` | addresses whose `X-Forwarded-For` names the caller; loopback by default, where the gateway runs in every deployment. Without it all users behind the gateway share one budget |
| `RateLimits:TokenRequestsPerMinute` | per-address budget of the workload token endpoint (default 600); an assistant message needs about four exchanges. A verified workload secret is remembered for ten minutes, and workloads verified at the same moment wait up to three seconds for a hashing slot instead of being refused |

Hash a workload secret without placing it on the command line:
`'<32-256 characters>' | dotnet run --project Vairas.Authentication -- hash-secret`

## Run locally

```powershell
dotnet run --project Vairas.Authentication --launch-profile https
```

The complete local stack is started from `../local/Start.ps1`. Database roles and grants: `database/`; migrations
are applied by the migration role, never on startup.

## Tests

```powershell
dotnet test Vairas.Authentication.Domain.Tests                              # unit tests, no Docker
dotnet test Vairas.Authentication.Business.Tests                            # unit tests, no Docker
dotnet test Vairas.Authentication.Tests --filter "TestCategory=Unit"        # unit tests of the API project, no Docker
dotnet test Vairas.Authentication.Tests --filter "TestCategory!=Unit"       # HTTP + PostgreSQL, Docker required
./scripts/verify.ps1 -SkipIntegration           # build, model check, unit tests with the coverage gate (Business >= 70 %)
./scripts/verify.ps1                            # the same plus the integration tests
```

Readiness (`/health/ready`) answers 200 when every table can be read by the runtime role and the signing key can
issue a full-lifetime token; liveness (`/health/live`) depends on neither.

Contract notes: [CONTRACT-NOTES.md](CONTRACT-NOTES.md). API exports: `api/`. Extended notes, validation reports and
evidence: `../../Documentation/Communication/Api/authentication.openapi.yaml` (published contract) and `../../Documentation/Database/authentication/` (database).

## Tests and coverage

Requirements: .NET SDK 10 and Docker (PostgreSQL integration tests start a throw-away container via Testcontainers).

```powershell
dotnet test Vairas.Authentication.slnx                  # unit + integration tests
dotnet test Vairas.Authentication.slnx --collect:"XPlat Code Coverage" --settings coverage.runsettings --results-directory TestResults   # measure coverage
```

**Coverage report** (snapshot of 2026-11-25, taken before the layers were restructured; file names in it are the old ones): [docs/coverage/README.md](docs/coverage/README.md) (summary, per-assembly table, least covered files); machine-readable `docs/coverage/coverage-summary.json` and `docs/coverage/index.html` (per-file table). The raw cobertura XML of a local run is written to `TestResults/`.