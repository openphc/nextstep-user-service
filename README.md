# nextstep-user-service

`user-service` of Next Step, the care-navigation app for the OpenPHC pilot (HRP and NCD, Ballabhgarh). Java 25 and Spring Boot.

**Status:** service skeleton (OPHC-125): Java 25, Spring Boot 4.2, health probes on `/actuator/health/liveness` and `/readiness`. OTP login APIs come in the next PR; values on [Auth: login, OTP and tokens](https://mdtlabs.atlassian.net/wiki/spaces/OpenPHC/pages/822902789/Auth+login+OTP+and+tokens).

## What it does

* Login (OTP and token issue), token refresh, and the entry point the app calls first.
* Users, roles, and each user's facility assignments (which facilities she works at, and for ASHAs the village mapping source).
* Admin APIs used by the admin portal shared with CCE.

## What it owns (proposed, to confirm)

* `auth` schema: `otp_challenge`, `refresh_token`
* `masterdata`: `app_user`, `role`, `user_role`, `user_facility`

One writer per table: only the owner writes; other services may read the shared reference tables. Schemas group tables by subject. The database lives in `nextstep-database`.

## Talks to

* notification-service (sends OTP messages)
* registry-service (facility and village reference data)

## Queues (RabbitMQ)

None. RabbitMQ delivers at least once, so every consumer is idempotent on the alertId or the CCE message ID.

## API

* `/api/auth/*` login, refresh, logout
* `/api/users/*`, `/api/roles/*` (admin)

## Notes

Login stays in this service for the pilot. A separate `nextstep-auth-service` is possible later.

## Jira

OPHC-52 (users, roles and facility assignments). Board: OPHC (mdtlabs.atlassian.net).

## Configuration

Read from environment variables, set by Kubernetes (see `nextstep-deploy`): `SPRING_PROFILES_ACTIVE`, `DB_HOST`, `DB_PORT`, `DB_NAME`, `DB_USER`, `DB_PASSWORD` (secret), `RABBITMQ_HOST`, `RABBITMQ_PORT`, `RABBITMQ_USER`, `RABBITMQ_PASSWORD` (secret). The database user's `search_path` is set on the user, so code uses plain table names. Health endpoints: `/actuator/health/liveness` and `/actuator/health/readiness` on port 8080.

## Build and run

```bash
mvn -B verify                      # tests
docker build -t nextstep-user-service .      # image
```

## CI and deploy

`.github/workflows/ci.yml` runs the tests, and on `main` calls the reusable workflow in `nextstep-deploy` to build `ghcr.io/openphc/nextstep-user-service` and point dev at it; Argo CD deploys it. Both jobs are skipped until the repo has a `pom.xml`. Needs the repository secret `DEPLOY_REPO_TOKEN`. To deploy the service, add its overlay in `nextstep-deploy` (see `templates/README.md` there).

## Rules

* The repo is public: never commit a secret, a token, a patient name or phone number, or real data. Use synthetic data in tests.
* Only IDs cross the CCE boundary (MPI ID, referral ID, step ID), never personal or medical data.
* Released SQL files are never edited; a database change goes through `nextstep-database`.

## Licence

Apache License 2.0: see `LICENSE`.
