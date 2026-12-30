# Private executor deployment contract

`boxliy/buildbox` is a public repository and, like `prtmax/runall`, accepts
`workflow_dispatch` when `github.event.repository.private` is false. Source
reads use `BUILDBOX_SOURCE_TOKEN` or an optional GitHub App token. Compile stays
credential-free and resolves private `boxliy/nib` from the prepare-job mirror.

## Configuration owner and activation order

The platform/GitHub operator owns these prerequisites:

1. In an authorized private repository, install `.github/workflows/build.yml`
   from this delivery without changing its `@main` calls or script pins. Keep
   the workflow filename and `run-name` contract. Do not copy product secrets to
   the public repository. The caller must exist on its default branch for
   `workflow_dispatch` and the selected branch must resolve to the approved SHA.
2. Configure the private caller's existing `HAWK_BASE_URL`,
   `HAWK_OIDC_AUDIENCE`, and `AVIARY_SOURCE_APP_PRIVATE_KEY` secret references;
   variables `AVIARY_SOURCE_APP_ID` and `AVIARY_SOURCE_REPOSITORY` must identify
   the authorized source read application and exact `boxliy/aviary` source.
   The source application needs contents:read only on the frozen source and its
   authorized private submodules. Use the existing secret-management process.
   These values are not supplied or installed by this delivery.
3. In Hawk configure `HAWK_BUILDBOX_REPOSITORY`, workflow, ref, numeric repository ID, approved **private caller**
   commit SHA and the existing minimum Actions dispatch credential. Configure
   `HAWK_BUILDBOX_OIDC_TRUST_JSON` with the private caller's numeric owner/repo IDs,
   exact repository, `.github/workflows/build.yml`, branch ref and caller SHA;
   set `workflowRepository` to `boxliy/buildbox`. In Runtime Config, match
   `server.build.oidc` stageRef to `refs/heads/main`. Any stage SHA pins must
   match the resolved workflow commit, not the Python tools pin. Keep the
   audience and stage-secret configuration. Never substitute a public caller.
4. Apply the additive Hawk dispatch-proof migration through the normal migration
   pipeline and release matching platform/workflow code. Readiness requires
   authenticated GitHub metadata confirming the exact repository is private.
   Missing/mismatched trust disables dispatch; missing access, public metadata or
   a repository mismatch produce blocked reasons before a new batch is prepared.
   Missing private topology is an environment prerequisite, not successful delivery.
5. Authorize a real test App, signing materials, OSS profile and devices separately.
   Those business checks remain deferred. Offline/fake-service tests do not prove
   Actions signing, OSS delivery, installation or upgrade acceptance.

The exact Hawk environment names and approved pin values are documented in
Aviary's `openwiki/development/buildbox-private-executor.md`. Deploy both halves
together. A caller/script/reusable change requires updating the corresponding
approved SHA, not relaxing OIDC trust or switching to a mutable pin.

## Data flow and access boundaries

| Hop | Writer / reader | Authorization and object scope | Lifetime / retention |
| --- | --- | --- | --- |
| Frozen source tar | Trusted prepare / compile | Source GitHub App token is repository read-only and revoked by its action; tar is a private caller Actions artifact `source-<github.run_id>`, downloaded only from the current run | Artifact retention 1 day; source credential at most GitHub App token lifetime and post-job revocation |
| Compile inputs | Trusted prepare / compile | `export-job-inputs compile` allowlists fixed Spec inputs; private artifact `compile-input-<github.run_id>`; no stage token, signing material or upload grant | 1 day |
| Sign inputs | Trusted prepare / sign and finalize | Allowlisted immutable inputs in private `sign-input-<github.run_id>`; no capability URL or bearer | 1 day |
| Unsigned product | Compile / isolated sign | Private `unsigned-output-<github.run_id>`; signer validates archive, frozen package/version, actual certificate and declared capabilities | 1 day |
| Signed product | Isolated sign / finalize | Private `signed-output-<github.run_id>`; signing material remains only in signer temporary files, never artifacts | 1 day |
| Final object | Finalize / Hawk verifier / authenticated user | Existing attempt+target-specific OSS upload grant; Hawk validates actual size/SHA, current attempt and signing proof before authorized download | Existing storage retention policy; grants short-lived, cancellation/revocation and attempt gates preserved |

Private Actions artifacts use GitHub's repository/run authorization, **not** an
invented per-object OSS capability. Authorized repository readers can read retained
artifacts; repository membership must therefore be restricted to the authorized
product-build audience. Each transfer uses a fixed artifact name and the current
run only (no external repository/run override), with immutable v4 artifacts.
An expired/deleted artifact fails restore; a rerun is rejected by Hawk OIDC
`run_attempt == 1`. No public Actions artifact or public download URL is used.
Compile has contents:read only, no OIDC write permission, platform bearer,
source credential or signing material. It never receives a stage credential.

## Dispatch correlation and recovery

Hawk commits a random 256-bit proof hash and a 15-minute deadline before the
single dispatch POST. The raw proof is a workflow input in the private caller,
never a run title, output, artifact or platform log. The trusted exchange script
reads the event file as data and masks the value before any later log use.
First binding requires both this proof and fully verified GitHub OIDC identity;
the proof is consumed in the same locked transaction as the unique run binding.
Subsequent stage exchanges refresh only that exact signed run/attempt identity.

A GitHub 204 is acceptance, not an external run receipt. Unknown network results
are never blindly redispatched. Reconcile cannot claim a run by title or platform
ID: it waits for proof-backed OIDC binding, then polls the bound run. If no proof
arrives before its deadline, the attempt fails with `DISPATCH_NOT_OBSERVED`; an
explicit retry creates a new attempt/proof. Old callbacks and proofs cannot
claim a new attempt. A crash between the commit and POST can therefore produce
a failed attempt, never a second ambiguous dispatch.


## Python executor pin rotation

The callers' checkout `ref`, `tools_sha` and `validator_sha` name the immutable
commit containing the Python CLI. Update those pins together when rotating the
CLI. Leave reusable workflow calls on `@main`.
Verify the pinned bytes against the reviewed source before approving the caller.
The private caller commit is a separate identity. Check any configured caller
and stage SHA pins before dispatch. Ensure the bundle consumer accepts
`sourceCommit` in schema v1 or use `config.artifactPackaging: raw` until ready.
