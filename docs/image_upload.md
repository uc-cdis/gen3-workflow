# Image upload API (replaces `nextflow-anon-auth`)

Status: DRAFT design, for discussion.

Contents:
- [Context](#context)
- [Endpoints](#endpoints)
- [Authorization](#authorization)
- [AWS setup and configuration](#aws-setup-and-configuration)
- [Design decisions and tradeoffs](#design-decisions-and-tradeoffs)
- [Future: sharing images](#future-sharing-images)
- [Open items](#open-items)
- [Migration](#migration)

## Context

Users who run workflows with custom container images must push them to an ECR
repository. Today, User Services runs the stand-alone `nextflow-anon-auth`
script by hand for each user. The script creates an IAM role and policy for the
user, creates the ECR repo `nextflow-staging/<escaped username>`, and prints
temporary credentials (1h) to send to the user. The image is then scanned and
promoted to `nextflow-approved/<username>` by automation outside this service.
Gen3 Workflow only lets TES tasks use approved images (`TASK_IMAGE_WHITELIST`,
which supports `{username}`).

This design moves what the script does into the Gen3 Workflow API, so users can
do it themselves, scripts and UIs can automate it, and the script can be
archived. The user-facing flow stays the same: get credentials, `docker login`,
`docker push`, wait for approval, use the approved image.

Out of scope:
- Granting access: Arborist policies are granted through `user.yaml`,
  Requestor, etc. This service only performs the authorization check.
- Scanning and promotion of images.
- Client tokens (`client_credentials`): callers must be users with a Fence token.
- Backwards compatibility with the script, which is being retired.

```mermaid
sequenceDiagram
    participant U as User
    participant GW as Gen3 Workflow
    participant A as Arborist
    participant STS as AWS STS
    participant ECR as ECR (separate AWS accounts)
    U->>GW: POST /images/credentials (Fence token)
    GW->>A: authorize "create" on the images resource
    GW->>ECR: get or create repo (manager role)
    GW->>STS: assume uploader role + session policy for the repo
    GW->>ECR: GetAuthorizationToken (with the session)
    GW-->>U: registry, repo URI, docker token, expiry
    U->>ECR: docker login + docker push
```

The STS credentials never leave the service: the user only gets the ECR
registry token.

## Endpoints

### `POST /images/credentials`

"Setup and get credentials" in one idempotent call: the staging repo
(`<staging prefix>/<escaped username>`) is get-or-created on every call, so the
same call works the first time and to refresh an expired token. The repo name is
derived from the caller's identity; the caller can't choose it. `POST` because
every call mints a new secret.

Response (shape to be refined):
```json
{
  "registry": "<account>.dkr.ecr.<region>.amazonaws.com",
  "repository_uri": "<account>.dkr.ecr.<region>.amazonaws.com/nextflow-staging/<user>",
  "username": "AWS",
  "password": "<ECR registry token>",
  "expires_at": "2026-12-04T12:00:00Z"
}
```
Usage: `echo "$password" | docker login --username AWS --password-stdin <registry>`

### `GET /images`

Lists the images in the user's staging repo and approved repo
(`<approved prefix>/<escaped username>`), so users can see which images they can
use and which are not usable yet. Each entry has: repo kind (`staging` or
`approved`), tag, digest, push time, size and ECR scan status. The two repos are
in different AWS accounts, so this calls both.

### `DELETE /images/{tag}`

Deletes an image from the user's **staging** repo only. Approved images can't be
deleted through this API. This is acceptable because images in both repos are
automatically deleted after a while.

## Authorization

- Client tokens get a 403.
- Endpoints require access, on service `gen3-workflow`, to the resource
  `/services/workflow/images`: `create` for `POST /images/credentials`, `read`
  for `GET /images`, `delete` for `DELETE /images/{tag}`.
- Unlike tasks and storage, there is no per-user resource that is automatically
  granted: pushing images is a privilege that has to be explicitly approved.
  Since there is no user-supplied repo name, callers can only act on their own
  repo.
- The resource is outside the `gen3-workflow` subtree, so it must be added to
  the deployment's `authz.resources`.

## AWS setup and configuration

The staging and approved repos are in two AWS accounts, both different from
Gen3 Workflow's. Gen3 Workflow's role only needs `sts:AssumeRole` on the roles
below, and no IAM write permission in either account.

Staging account:
- **Manager role** (used by the service): `ecr:CreateRepository`,
  `DescribeRepositories`, `DescribeImages`, `BatchDeleteImage` on
  `<staging prefix>/*`.
- **Uploader role** (assumed per request with a session policy): push/pull
  actions on `<staging prefix>/*`. The session policy narrows this to the
  user's repo ARN (`BatchCheckLayerAvailability`, `GetDownloadUrlForLayer`,
  `BatchGetImage`, `PutImage`, `InitiateLayerUpload`, `UploadLayerPart`,
  `CompleteLayerUpload`) plus `ecr:GetAuthorizationToken` on `*` (which ECR
  doesn't allow to be resource-scoped). The session name is the user ID.

Approved account:
- **Reader role** (used by the service for `GET /images`): read-only
  `DescribeRepositories`, `DescribeImages`, `ListImages` on
  `<approved prefix>/*`. The service never writes to this account.

All roles trust only Gen3 Workflow's role. Promotion, lifecycle policies and
the cross-account permissions the worker pods need to pull approved images are
handled outside this service.

New config keys. There is one Gen3 Workflow deployment per
environment, so these replace the script's interactive "which system" prompt
(`brh staging` / `brh prod`):

| Key | Purpose |
|---|---|
| `IMAGE_UPLOAD_MANAGER_ROLE_ARN` / `IMAGE_UPLOAD_UPLOADER_ROLE_ARN` | Roles in the staging account |
| `IMAGE_UPLOAD_STAGING_REGION` / `IMAGE_UPLOAD_STAGING_PREFIX` | e.g. `us-east-1` / `nextflow-staging` |
| `IMAGE_UPLOAD_APPROVED_READER_ROLE_ARN` | Role in the approved account |
| `IMAGE_UPLOAD_APPROVED_REGION` / `IMAGE_UPLOAD_APPROVED_PREFIX` | e.g. `us-east-1` / `nextflow-approved` |
| `IMAGE_UPLOAD_SESSION_SECONDS` | Session duration (see decision 3) |

## Design decisions and tradeoffs

### 1. Return an ECR registry token, not raw AWS credentials

| | Raw AWS credentials | ECR registry token (chosen) |
|---|---|---|
| Usable against | Any AWS API allowed by the session policy | Docker registry protocol only |
| Scope | The user's repo (session policy) | Same: the token inherits the requester's permissions |
| Handling | Env vars, shell history, `~/.aws`, CI logs | Piped into `docker login` |
| Leak impact | Holder can mint new registry tokens until the session expires | Holder can only push/pull the user's repo |
| Requires AWS CLI | Yes | No |

Both are bearer secrets and neither can be revoked individually before it
expires, but the token is the smaller capability. Anything users would have
done with the AWS API (listing or deleting images) goes through our endpoints.
Raw credentials can be added later if a real need appears.

### 2. One shared uploader role + session policy, not per-user IAM roles

The script creates an IAM role and policy per user and never deletes them.

| | Per-user roles/policies (script) | Shared role + session policy (chosen) |
|---|---|---|
| Service permissions in ECR account | `iam:CreateRole`, `CreatePolicy`, `AttachRolePolicy`: a privilege-escalation path if the service is compromised (mitigable with a permissions boundary) | `sts:AssumeRole` only. Blast radius: the staging prefix |
| Per-user isolation | Enforced by AWS (separate role per user) | Enforced by the session policy our code builds |
| Leftover IAM objects | Accumulate, need cleanup | None |
| Per-user revocation | Deny on that role | Deny policy conditioned on the session name (user ID) |
| Audit | Role per user | Session name = user ID in CloudTrail |

Why: the risk we want to reduce is what a compromised Gen3 Workflow could do in
the ECR account. The cost is that isolation between users depends on our code
building the session policy correctly. Mitigations: the repo name is always
derived from the token (never from user input), usernames are hex-escaped to
`[a-z0-9-]` (no wildcard or path injection), and the role's own policy caps the
worst case at the staging prefix. For comparison, the script's trust policy
(the whole account root) was broader than the new one (only Gen3 Workflow's
role). Manager and uploader are separate roles so that roles used with user
sessions can't create repos or delete images.

### 3. Session duration and role chaining

Gen3 Workflow runs with an IRSA web-identity role. Using those credentials to
assume a role in another account is **role chaining**, which AWS caps at 1 hour
regardless of the role's maximum session duration. This is why the script's
hardcoded 3600 was a hard limit and the documented 12h was never reachable.

Impact: a `docker push` still running when the session expires fails (ECR checks
authorization on each request). Layers already pushed are kept, so retrying with
a fresh token only re-sends what is missing. A typical image (hundreds of MB to
a few GB), pushed right after calling the endpoint, finishes well within an
hour. The risk is multi-GB images on slow links (5 GB at 1 MB/s is about 1.4h).

Options to get more than 1h:

| Option | Max duration | Tradeoff |
|---|---|---|
| **A. Accept the 1h cap (default for now)** | 1h | Simplest, no extra infra. Users re-request on expiry. TODO: measure push times for the largest images users push |
| **B. Skip the chain**: the ECR-account roles trust the EKS OIDC provider directly (registered as an IAM OIDC provider in the ECR accounts, trust conditioned on Gen3 Workflow's service account); the service calls `AssumeRoleWithWebIdentity` with its projected token | Role's max, up to 12h | No long-lived secrets. Needs OIDC provider setup in the ECR accounts and a code path outside boto3's default credential chain. A leaked token is valid longer, so cap it with `IMAGE_UPLOAD_SESSION_SECONDS`. TODO: test that a direct web-identity assumption is not subject to the 1h cap and accepts a session policy |
| **C. IAM user in the ECR account + `GetFederationToken`** | 36h | Not chosen: needs a long-lived access key stored by the service (storage, rotation, and a leaked key can mint tokens indefinitely) |
| **D. Short session, long ECR token** | Token: 12h | If the ECR token outlives its STS session, a short chained session is enough and the 1h cap stops mattering. TODO: test (get a token from a 15-minute chained session, wait for it to expire, then `docker push`) |

Start with A. D is the cheapest to verify (AWS documents a 12h token lifetime
but not what happens when the underlying session expires sooner) and would make
B and C unnecessary, so test it first. If it fails, B is the preferred way past
1h.

## Future: sharing images

Not in the first version. Today the owner of an image is implied by the repo
name, and the whitelist entry `<approved registry>/<approved prefix>/{username}:*`
only matches the caller's own repo. For user B to use user A's image:

1. **Authorization model**: add an owner-scoped resource
   `/services/workflow/images/<owner>`. Owners implicitly have access to their
   own; sharing means granting another user `read` on it (through Arborist, like
   other grants). This shares all of an owner's approved images at once.
   Per-image sharing would need a resource per image created at promotion, which
   happens outside this service, so it is deferred.
2. **Owner key**: use the escaped username, like the repo names. A user ID would
   be more stable but needs a username lookup this service doesn't have.
   Tradeoff: a reused username would inherit the shares.
3. **`GET /images`**: also list the repos of every owner the caller has `read`
   on (from the caller's Arborist authorization mapping, filtered on
   `/services/workflow/images/`). Add an `owner` field to each entry.
4. **Task whitelist** (`get_non_allowed_images` in `routes/ga4gh_tes.py`):
   `{username}` only expands to the caller, so shared images would be rejected.
   Add an Arborist check next to the static patterns: allow an image in
   `<approved registry>/<approved prefix>/<owner>` if the caller is the owner or
   has `read` on the owner's resource. The registry host must be verified too.
5. **Managing shares**: through Arborist grants first. An owner-initiated
   `POST /images/shares` (calls Arborist, owner only) can come later.
6. **Existing gap**: `get_non_allowed_images` substitutes the raw username into
   the whitelist (see its `TODO`) while repos use the escaped username. The new
   code must use the same escaped form on both sides.

Staging images are never shareable: tasks can only use approved images.

TODO: ideally, the whole whitelist (not just shared images) would be managed
through Arborist instead of the `TASK_IMAGE_WHITELIST` configuration.

## Open items

1. TODO (tests): see decision 3, option D first, then B.
2. Unit tests: authz checks (including client token rejection), repo
   get-or-create idempotency (including the already-exists race), session policy
   contents, username escaping, listing from two accounts, delete restricted to
   staging, response shape.

## Migration

- Port Hatchery's `escapism` function from the script: the repo name must keep
  matching what Hatchery and `TASK_IMAGE_WHITELIST` expect.
- Move `push_container_to_ecr.md` into this repo's docs, updated for the new
  flow (token from the API instead of AWS CLI and exports; 1h expiry).
- Once the endpoint is deployed and User Services have switched over, archive
  `nextflow-anon-auth`.
