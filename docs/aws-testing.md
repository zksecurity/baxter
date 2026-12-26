# AWS policy verification

The AWS Baxter uses three policy placements. `AssumeRole` receives the
template session policy. The first `GetScopedCredentials` reapplies that same
template as an independent scope-down layer. The second applies the generated
grant policy. Testing the grant policy by itself would miss a widening bug:
its `Allow` with `NotAction: sts:*` is meant to intersect with the template,
not grant every non-STS action by itself. Listing both documents as identity
policies unions their allows. See [Baxter AWS setup](../internal/aws/README.md)
and [AWS scope-down evaluation](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_temp_control-access_getscopedcredentials.html).

## What each tool can establish

| Tool | Verifies for this Baxter | Limits, credentials, cost and stability |
| --- | --- | --- |
| Go structural tests and STS fake | Inspect generated JSON, exact conditions and canonical CIDRs, the 2,048-character limit, clock boundaries and the three signed requests. Checks the credential/token used at each stage (fresh values on refresh), unchanged template JSON, grant restrictions, durations, source identity and session name. | The fake does not authenticate signatures or enforce AWS policy, compressed token size, or service request context. No credentials or external services. Deterministic clock in the local Baxter test. |
| [Act Security IAM Simulate](https://github.com/act-security-labs/iam-simulate) (formerly Cloud Copilot) | Independently evaluates the generated JSON with `NotAction`, `NotResource`, IPv4/IPv6 `NotIpAddress`, `Null`, `BoolIfExists`, date and region predicates. The template is an identity policy and the grant a boundary, so an allow must survive both. Missing keys are omitted from the request map. | Models policy decisions **if** both policies are applied. The fake verifies their placement; real AWS enforcement is not tested. The offline engine does not model `GetScopedCredentials`, token packing, FAS (forward access session) hops, request context creation, or role-session resource-policy interactions. No AWS credentials or API charges. Node and lockfile install required once. Fixed clock, no network on evaluation. |
| [Moto IAM-like auth](https://docs.getmoto.org/en/latest/docs/iam.html) and [STS coverage](https://docs.getmoto.org/en/latest/docs/services/sts.html) | Useful for mocking `AssumeRole` and AWS service API plumbing with dummy credentials. | Moto calls its authorizer basic and lists `GetScopedCredentials` as unimplemented. It is not a credible oracle for source-IP, FAS or session-layer intersection. No cloud cost. A second emulator would add dependencies without replacing the existing fake or semantic tests. |
| [LocalStack IAM enforcement](https://docs.localstack.cloud/aws/developer-tools/security-testing/iam-policy-enforcement/) and [STS coverage](https://docs.localstack.cloud/aws/services/sts/) | Service emulation and a separate IAM simulator are useful for broader AWS integration suites. | Current enforcement is documented for Base/Ultimate plans, not a credential-free Community baseline. Published STS coverage does not demonstrate `GetScopedCredentials` or nested session-policy and source-context parity. Dummy AWS credentials for emulated APIs, product account/auth token and plan as applicable, Docker/image overhead and version drift. Not selected. |
| [Parliament](https://github.com/duo-labs/parliament) and [Cedar](https://github.com/cedar-policy/cedar) | Parliament lints IAM JSON. Cedar has its own evaluator and IP extension. An [IAM-to-Cedar Go importer](https://pkg.go.dev/github.com/harn3ss/open-infra/policyengine) models a subset, including CIDR conditions. | Neither is a native STS emulator. The importer would need qualification for `NotResource`, dates, missing keys and layer intersection. Translating IAM to a new policy language risks validating the translation instead of the emitted IAM. No credentials or cloud cost for local tools. Deterministic, but model or lint coverage can change. |

## Run without AWS

From the repository root, with the Go toolchain in `go.mod`:

```sh
go test -race ./...
go test -run '^$' -fuzz '^FuzzGrantPolicy$' -fuzztime 15s ./internal/aws
npm ci --ignore-scripts --prefix internal/aws/testdata/iam-offline
go test -tags awsoffline -count=1 -run '^TestAWSOffline' ./internal/aws
```

The structural matrix crosses ten lock modes, three region configurations,
three resource configurations and two date representations. Fuzzing varies
valid target lengths, fixed host prefixes, regions and times. The independent
offline engine adds semantic probes for outside/missing IP, missing
`aws:ViaAWSService`, synthetic service hops, IPv4/IPv6, an adjacent IP still
inside the operator ceiling, just before/at/after the deadline, resource and
region exclusion, the STS deny and template intersection. It requires Node
20+ but no account or cloud calls after `npm ci`.

The mTLS integration test checks the fixed dual-stack lock, policy deadline,
and shortened STS duration through the agent listener. Frozen-clock tests also
check the actual credential expiration, rejection of an overlong STS reply,
the exact agent IP inside a dual-stack ceiling, and cache isolation when a
certificate or an enrollment deadline shortens the available lifetime.

## AWS CLI and SDK conformance

The AWS client suite compares `bx aws` with the pinned AWS CLI against a
local HTTPS service, and exercises credential expiry with the Go SDK and
pinned boto3. No AWS credentials or account are required. The CI oracle job
requires both external tools. A normal local test run skips the unavailable
oracles.

```sh
python3 scripts/provision-oracle-tools.py \
  --manifest scripts/oracle-tools.json --dest "$PWD/.oracle-tools"
python3 -m venv .oracle-python
.oracle-python/bin/python -m pip install \
  --require-hashes --only-binary=:all: -r scripts/aws-oracle-requirements.txt
GW_AWS_ORACLE="$PWD/.oracle-tools/bin/aws" \
GW_AWS_PYTHON_ORACLE="$PWD/.oracle-python/bin/python" \
GW_REQUIRE_AWS_ORACLE=1 go test -race -v -run '^TestAWS' ./cmd/bx
```

The pull request from dev into main and releases also run every oracle suite against
the newest tools (`.github/workflows/oracle-latest.yml`): `scripts/provision-latest-oracle-tools.py`
takes each tool from the runner image or installs its newest release, and
writes the resolved versions to a manifest the tests read through
`GW_ORACLE_MANIFEST` instead of `scripts/oracle-tools.json`.

## Requests that Baxter signs

`TestAWSNativeOracle` runs the AWS CLI and boto3 through `bx` and Baxter, with only AWS
itself simulated. It needs no network:

```sh
GW_AWS_ORACLE="$PWD/.oracle-tools/bin/aws" GW_AWS_PYTHON_ORACLE="$PWD/.oracle-python/bin/python" \
GW_REQUIRE_AWS_ORACLE=1 go test -tags e2e -run '^TestAWSNativeOracle$' -v ./e2e
```

The tests with the tag `awslive` send requests to AWS. Two of them need no account. They
read a public bucket, and send signed requests with an unknown key to each service, which
shows that AWS can read the signature:

```sh
GW_AWS_ORACLE="$PWD/.oracle-tools/bin/aws" go test -tags 'e2e awslive' -run '^TestAWSLive' -v ./e2e
```

The others check what only AWS can: that a session for one object works for no other
object, action or region, and ends with the grant. Create
[aws-live-test.yaml](aws-live-test.yaml) in an account without anything else in it, make
an access key for the user `baxter-live-test`, and run them as that user:

```sh
aws cloudformation deploy --stack-name baxter-live-test --template-file docs/aws-live-test.yaml \
  --capabilities CAPABILITY_NAMED_IAM --region us-east-1
export AWS_ACCESS_KEY_ID=... AWS_SECRET_ACCESS_KEY=...
export GW_AWS_LIVE_ROLE=arn:aws:iam::<account>:role/baxter-live-test GW_AWS_LIVE_BUCKET=baxter-live-test-<account>
go test -tags awslive -run '^TestAWSLive' -v ./internal/awsrelay
GW_AWS_ORACLE="$PWD/.oracle-tools/bin/aws" go test -tags 'e2e awslive' -run '^TestAWSLiveAccount$' -v ./e2e
```

## Not covered

The tests of the templates run without an AWS account or cloud calls. Nothing checks real
AWS enforcement for them: actual token issuance and packed-token size, the
`GetScopedCredentials` intersection, the `aws:SourceIp` a real service sees,
and service-to-service (FAS) hops. Before relying on a template in a
deployment, follow the [manual AWS checks](../internal/aws/README.md#verifying-against-real-aws-before-relying-on-it)
in the account you will use.
