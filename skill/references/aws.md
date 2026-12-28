# AWS

Use the native CLI through Baxter. The CLI and SDKs see local relay
credentials. The gateway chooses the operator's role and signs each
authorized request. A single CLI command can make several calls.

```sh
bx aws --region us-east-1 s3 cp s3://example-bucket/config/app.json -
```

For example, the following policy covers reads of that object.

```datalog
allow() :- request("aws", "s3", "GetObject", "us-east-1", "arn:aws:s3:::example-bucket/config/app.json").
```

## Named actions

Each rule specifies a service, IAM action and region. Add the exact
resource ARN for a bucket, object, queue or function. A client-side filter
does not narrow the policy. A list rule on a bucket includes every prefix.

| Service / action | Target | What it covers |
| --- | --- | --- |
| `sts` / `GetCallerIdentity` | Region | Identify the role session |
| `ec2` / `DescribeAvailabilityZones` | Region | Availability zones |
| `ec2` / `DescribeInstances` | Region | Instance descriptions |
| `ec2` / `DescribeRegions` | Region | AWS regions visible to the account |
| `ec2` / `DescribeSecurityGroups` | Region | Security groups |
| `ec2` / `DescribeSubnets` | Region | Subnets |
| `ec2` / `DescribeVolumes` | Region | EBS volumes |
| `ec2` / `DescribeVpcs` | Region | VPCs |
| `s3` / `ListAllMyBuckets` | Region | List buckets |
| `s3` / `GetBucketLocation` | Bucket | Look up a bucket’s region |
| `s3` / `ListBucket` | Bucket | List objects or check a bucket |
| `s3` / `GetObject` | Object | Download or check an object |
| `s3` / `PutObject` | Object | Create or replace an object, including multipart uploads |
| `s3` / `AbortMultipartUpload` | Object | Cancel a multipart upload |
| `s3` / `DeleteObject` | Object | Delete an object |

## Queues and functions

Use the native SQS and Lambda commands. Queue and function operations
use an exact ARN in the configured account. A qualified function includes
its alias or version in the ARN.

```sh
bx aws --region us-west-2 sqs get-queue-url --queue-name jobs
bx aws --region us-west-2 lambda get-function --function-name worker
```

SQS batches use the single-message IAM action. Passing an execution role
requires a separate `aws` rule for service `iam` and action `PassRole` on
the exact role. For a mapping, pass the source ARN and function ARN as
separate arguments. See `bx docs aws`.

| Target | Services / actions |
| --- | --- |
| Region | `sqs` / `ListQueues`, `lambda` / `ListFunctions`, `lambda` / `ListEventSourceMappings` |
| Queue | `sqs` / `GetQueueUrl`, `sqs` / `GetQueueAttributes`, `sqs` / `ListDeadLetterSourceQueues` |
| Queue | `sqs` / `ListQueueTags`, `sqs` / `SendMessage`, `sqs` / `ReceiveMessage` |
| Queue | `sqs` / `ChangeMessageVisibility`, `sqs` / `DeleteMessage`, `sqs` / `CreateQueue` |
| Queue | `sqs` / `SetQueueAttributes`, `sqs` / `PurgeQueue`, `sqs` / `DeleteQueue` |
| Queue | `sqs` / `TagQueue`, `sqs` / `UntagQueue`, `sqs` / `AddPermission` |
| Queue | `sqs` / `RemovePermission` |
| Function | `lambda` / `GetFunction`, `lambda` / `GetFunctionConfiguration`, `lambda` / `InvokeFunction` |
| Function | `lambda` / `CreateFunction`, `lambda` / `UpdateFunctionCode`, `lambda` / `UpdateFunctionConfiguration` |
| Function | `lambda` / `DeleteFunction`, `lambda` / `ListVersionsByFunction`, `lambda` / `PublishVersion` |
| Function | `lambda` / `ListAliases`, `lambda` / `GetAlias`, `lambda` / `CreateAlias` |
| Function | `lambda` / `UpdateAlias`, `lambda` / `DeleteAlias` |
| Mapping | `lambda` / `GetEventSourceMapping`, `lambda` / `UpdateEventSourceMapping`, `lambda` / `DeleteEventSourceMapping` |
| Source and function | `lambda` / `CreateEventSourceMapping` |
| Function or mapping | `lambda` / `ListTags`, `lambda` / `TagResource`, `lambda` / `UntagResource` |

## Scripts

An SDK calls AWS directly, so the CLI symlink has no effect on it. Run the
script with `AWS_DEFAULT_REGION=us-east-1 bx run python report.py`. The
SDK must honor `AWS_ENDPOINT_URL` and `AWS_CA_BUNDLE`. Keep the endpoint,
CA and identity settings supplied by `bx`. The values in the child process
work only with its private relay. AWS credentials stay on Baxter.

For other services, the operator can configure a separate API role.
An `aws.api` rule applies to one request at a time. See `bx docs aws`
for the arguments and limits.
