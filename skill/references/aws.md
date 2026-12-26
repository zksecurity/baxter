# AWS

`aws:assume` gives a configured role template. `bx aws` runs the native AWS
CLI with Baxter credentials; `bx run` gives the same credentials to SDKs and
tools such as Terraform.

## Examples

With standing access (an `aws:assume` rule under `standing` in `bx caps`),
just run the command:

```sh
bx caps                                   # standing: aws:assume <template>
bx aws sts get-caller-identity --region us-east-1
BX_AWS_TARGET=<template> bx aws s3 ls s3://example-bucket/   # when several templates are standing
```

A template that is not standing needs a grant first: `bx add` the pair, then
`bx wait` for approval. In the usual policy `<template>` is standing, so it
needs no `bx add`:

```sh
bx add aws:assume=<template>                                          # standing
bx add aws:assume=<template>@arn:aws:s3:::example-bucket/report.csv   # standing
```

When the template says `source_ip_from_agent=true`, credentials are bound to
your public IP. For a grant, `bx add` looks it up at `checkip.amazonaws.com`
(`--source-ip <ip>` overrides). For standing access bx sends it when the
Baxter asks, and again when an AWS command fails with an AWS error after your
address changed, so the next command gets credentials for the new address (the
failed one is not rerun); you never see this. Set `BX_AWS_SOURCE_IP=<ip>` when
AWS sees a different address than `checkip.amazonaws.com` reports.

SDKs, Terraform, kubectl on EKS:

```sh
bx run terraform plan
bx run python3 sync.py
KUBECONFIG="$PWD/kubeconfig" bx aws eks update-kubeconfig --name <cluster> --region us-east-1
KUBECONFIG="$PWD/kubeconfig" bx run kubectl get pods
```

Several grants with different templates or IPs: pick one.

```sh
BX_AWS_TARGET=<template> bx aws s3 ls
BX_AWS_TARGET=<template> BX_AWS_SOURCE_IP=<ip> bx run terraform plan
```

## Reference

| Item | Value |
| --- | --- |
| Permission | `aws:assume` (listed only when templates are configured) |
| Target | `<template>` or `<template>@<exact-resource-arn>` |
| `bx add --source-ip` | `<ip>` or `auto` (default: looks up your public IPv4 at `checkip.amazonaws.com` for templates with `source_ip_from_agent=true`) |
| `bx rm --source-ip <ip>` | Release only the grant bound to that IP |
| `BX_AWS_TARGET` | Select one grant or standing target: `<template>` or `<template>@<arn>` |
| `BX_AWS_SOURCE_IP` | Source IP of the selected grant; for standing access, the address to report instead of looking it up |
| Refusals | `invalid_source_ip`: the template does not allow your address (ask the operator). "could not find your public IP": set `BX_AWS_SOURCE_IP`. |
| Credentials | Scoped for 5 minutes by default, capped by STS and the grant. Fetched on first use. Compatible grants are combined. |

- `bx aws` uses an isolated home and a read-only default profile: your
  `~/.aws` config, credentials and SSO cache are never read or changed.
  `--region`, `--endpoint-url`, `AWS_REGION`, `AWS_DEFAULT_REGION` and
  `AWS_ENDPOINT_URL*` pass through.
- `bx run` strips ambient AWS credentials and points `AWS_CONFIG_FILE` at a
  profile backed by Baxter; it keeps `HOME` (only `bx aws` and `bx run aws`
  isolate it). Do not keep AWS credentials in your home directory.
- Avoid `aws ... login` commands (for example `aws codeartifact login`): they
  write tokens to disk.
- Pass `--source-ip <ip>` when AWS sees a different address than
  `checkip.amazonaws.com` (VPN, IPv6, proxy). Errors listing several targets
  mean you must set `BX_AWS_TARGET`.
- A missing grant prints `no matching AWS grant; run: bx add 'aws:assume=<template>' --source-ip '<ip>'`
  for the selected target and source IP (exit 4); for a template policy
  refuses it says `Baxter policy does not allow ...: ask the human`, and
  names a resource-restricted target policy allows on it if there is one.
  With no target selected and no grant it names the templates policy allows
  (`add aws:assume for one of the templates ...`) and the targets it allows
  only with a resource restriction (`only with a resource restriction: ...`),
  says to ask the human when there are none, or that Baxter has no AWS
  templates configured.

## Requests that Baxter signs

If `bx caps --full` lists permissions such as `aws:s3:GetObject`, Baxter can also sign
each request for you. Set `BX_AWS_RELAY=1`. The AWS CLI and SDKs then send their requests
to Baxter, and no AWS credentials reach your machine.

```sh
export BX_AWS_RELAY=1
bx aws --region us-east-1 s3 cp s3://example-bucket/config/app.json -
AWS_DEFAULT_REGION=us-east-1 bx run python report.py
```

Baxter checks each API call, and one command can make several. Run the command first. If
it needs approval, the error names the exact pair:

```sh
bx add aws:s3:GetObject=us-east-1@arn:aws:s3:::example-bucket/config/app.json   # standing
```

Do not set `BX_AWS_TARGET` with it: that names a role template.

### Permissions

Use the region alone for regional operations. For an S3 bucket or object,
use `REGION@ARN` with the exact bucket or object ARN. A filter on an EC2
query or a prefix on an S3 listing narrows the returned data. The grant
still covers that action across the region or bucket.

| Permission | Target | What it covers |
| --- | --- | --- |
| `aws:sts:GetCallerIdentity` | Region | Identify the role session |
| `aws:ec2:DescribeAvailabilityZones` | Region | Availability zones |
| `aws:ec2:DescribeInstances` | Region | Instance descriptions |
| `aws:ec2:DescribeRegions` | Region | AWS regions visible to the account |
| `aws:ec2:DescribeSecurityGroups` | Region | Security groups |
| `aws:ec2:DescribeSubnets` | Region | Subnets |
| `aws:ec2:DescribeVolumes` | Region | EBS volumes |
| `aws:ec2:DescribeVpcs` | Region | VPCs |
| `aws:s3:ListAllMyBuckets` | Region | List buckets |
| `aws:s3:GetBucketLocation` | Bucket | Look up a bucket’s region |
| `aws:s3:ListBucket` | Bucket | List objects or check a bucket |
| `aws:s3:GetObject` | Object | Download or check an object |
| `aws:s3:PutObject` | Object | Create or replace an object, including multipart uploads |
| `aws:s3:AbortMultipartUpload` | Object | Cancel a multipart upload |
| `aws:s3:DeleteObject` | Object | Delete an object |

### Queues and functions

Use the native SQS and Lambda commands. `bx caps --full` lists the configured
actions. Queue and function operations use an exact ARN in the configured
account. A qualified function includes its alias or version in the ARN.

```sh
bx aws --region us-west-2 sqs get-queue-url --queue-name jobs
bx aws --region us-west-2 lambda get-function --function-name worker
```

SQS batch operations use the single-message IAM action. Passing a Lambda
execution role needs separate `aws:iam:PassRole` access on the exact role.
To create a mapping, name both the source and the destination with
`REGION@SOURCE-ARN@FUNCTION-ARN`. See `bx docs aws`.

| Target | Permissions |
| --- | --- |
| Region | `aws:sqs:ListQueues`, `aws:lambda:ListFunctions`, `aws:lambda:ListEventSourceMappings` |
| Queue | `aws:sqs:GetQueueUrl`, `aws:sqs:GetQueueAttributes`, `aws:sqs:ListDeadLetterSourceQueues` |
| Queue | `aws:sqs:ListQueueTags`, `aws:sqs:SendMessage`, `aws:sqs:ReceiveMessage` |
| Queue | `aws:sqs:ChangeMessageVisibility`, `aws:sqs:DeleteMessage`, `aws:sqs:CreateQueue` |
| Queue | `aws:sqs:SetQueueAttributes`, `aws:sqs:PurgeQueue`, `aws:sqs:DeleteQueue` |
| Queue | `aws:sqs:TagQueue`, `aws:sqs:UntagQueue`, `aws:sqs:AddPermission` |
| Queue | `aws:sqs:RemovePermission` |
| Function | `aws:lambda:GetFunction`, `aws:lambda:GetFunctionConfiguration`, `aws:lambda:InvokeFunction` |
| Function | `aws:lambda:CreateFunction`, `aws:lambda:UpdateFunctionCode`, `aws:lambda:UpdateFunctionConfiguration` |
| Function | `aws:lambda:DeleteFunction`, `aws:lambda:ListVersionsByFunction`, `aws:lambda:PublishVersion` |
| Function | `aws:lambda:ListAliases`, `aws:lambda:GetAlias`, `aws:lambda:CreateAlias` |
| Function | `aws:lambda:UpdateAlias`, `aws:lambda:DeleteAlias` |
| Mapping | `aws:lambda:GetEventSourceMapping`, `aws:lambda:UpdateEventSourceMapping`, `aws:lambda:DeleteEventSourceMapping` |
| Source and function | `aws:lambda:CreateEventSourceMapping` |
| Function or mapping | `aws:lambda:ListTags`, `aws:lambda:TagResource`, `aws:lambda:UntagResource` |

For calls outside these permissions the operator can configure `aws:full`. It covers all
that its IAM role can do and takes no target.
