# Changelog

## 1.2.0 - unreleased

New methods and fields; nothing existing changed shape. Matches the 1.2.0 of the TypeScript and
Python SDKs for what the Go module covers.

- Compute activity: `Sandboxes.ComputeActivity` reads what you did on compute per UTC day, with
  `Days` and `Scope` (`ComputeScopeMe`, `ComputeScopeOrganization`).
- Private networks: `PrivateNetworks.List`, `Get` and `Policy`; `Sandboxes.JoinPrivateNetwork`,
  `LeavePrivateNetwork`, `PrivateServices` and `SetPrivateServices`; `PrivateNetwork` and `Services` on
  a start. Settings that need a person in the console (the organization's setting, closing a network)
  are not in the SDK.
- Open web network mode: `NetworkOpenWeb`, `NetworkHosts` and `NetworkPresets` on a start, and
  `Sandboxes.OpenWeb` for whether it is offered now, its limits and the day's and month's bytes.
- Preview links: `ExposePort`, `ListPorts`, `ClosePort`, `CreatePreviewLink`, `ListPreviewLinks`
  (with the visibilities on offer and whether a public link can be made) and `RevokePreviewLink`;
  `Policy.PublicPreview` reads the organization's switch.
- Fast start: `Repo`, `Ref` and `Caches` on a start (a public repository on github.com or gitlab.com
  needs no connection), and `Sandbox.Repo`, `Sandbox.Start` and `Sandbox.DiskMB` on the answer.
- Snapshots: a start from a snapshot reports `StatusRestoring` with `Sandbox.Restore`; `WaitRestored`
  waits for it, and `WithWait` / `WithWaitTimeout` make `Create` and `Snapshot` wait until the sandbox
  runs or the snapshot is ready. Waiting is opt in: without it both return the first answer, as in 1.0. Snapshots carry `ProjectID`, `TemplateID`, `Image`, `CreatedBy` and `ReadyAt`.
- Forks: `Sandboxes.Fork`, `GetFork` and `ListForks`. Children have the parent's size, and the server
  refuses another with `ErrForkSizeFixed`.
- Usage and quota: `Usage` carries `Limits`, `Daily`, `Period`, `Included`, `Ramp`, `Free`, `Boost` and
  `CodeMode`; `Sandboxes.Quota` reads the sandbox quota in use; the sandbox policy answer carries
  `PlanName`, `Limits` and the fork-for-teammate setting.
- Errors: `ErrImageUpdating`, `ErrRepositoryNotCovered`, `ErrRepoNotPublic`, `ErrNetworkNotInPlan` and
  `ErrForkSizeFixed` match on the server's code and leave the family of every answer as it was.
- Retries: `Create` and `Snapshot` send an `Idempotency-Key` (`WithIdempotencyKey`, else one of their
  own, the same on every retry) and are retried like safe calls, so a 503 `image_updating` waits for its
  `Retry-After` and a retry never starts a second sandbox.
- Fixed a duplicated line in the README quick start.

## 1.0.0 - 2026-11-18

First release of `github.com/sandscale/sandscale-go` under the Apache-2.0 licence.

- Sandboxes: create, get, list (every live region), stop, pause, resume, keep awake, snapshot,
  exec with live output, run log streaming that resumes after a dropped connection, and files
  (write, read, list).
- Workspaces: create, get, list, update, delete, start, stop, rebuild, connect info, open links.
- Webhooks: list, create (the signing secret is shown once and never printed), delete, and
  signature verification (`VerifySignature`, `VerifyRequest`).
- Organization snapshots, templates and sandbox policy; usage and the region list.
- Typed errors for every coded API error: `*APIError` matches `ErrNotFound`, `ErrLimitExceeded`,
  `ErrRateLimited`, `ErrEntitlement`, `ErrRegion`, `ErrKillSwitch`, `ErrSandboxWaking` and the
  other sentinels with `errors.Is`, and carries the server's code, message, request id,
  details, region and `Retry-After`.
- A region per client and per call, default base URL `https://api.sandscale.dev`, retries of
  safe calls only, redirects refused, context on every call, no dependencies outside the
  standard library.
