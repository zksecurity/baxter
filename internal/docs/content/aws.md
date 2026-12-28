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
separate arguments.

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

## Additional checks

To create an event source mapping, supply both resource ARNs.

```datalog
allow() :- request("aws", "lambda", "CreateEventSourceMapping", "us-west-2",
                   "arn:aws:sqs:us-west-2:123456789012:jobs",
                   "arn:aws:lambda:us-west-2:123456789012:function:worker").
```

The source can be an SQS queue, a Kinesis stream or a DynamoDB stream in
the same account and region. Existing mappings use the mapping ARN. An
update naming a new function also needs that function ARN. Creating a
tagged queue or function requires the corresponding tagging action.

Baxter refuses Lambda settings that name further resources which AWS does not
check against your access: `DestinationConfig`, `DeadLetterConfig`, and for
event sources also secrets, keys and schema registries.

### Other services

The operator can configure `aws.api-role-arn` for services outside S3,
EC2, Lambda, SQS and STS. Each request needs its own policy decision.
Unsupported options or refusals on those five services never switch roles.

```datalog
allow() :- request("aws.api", "dynamodb", "eu-west-1", "POST", "/", "GetItem").
```

The path includes the query. A rule cannot see resource names in the
body, such as a DynamoDB table, so bound those with IAM. A request
without a recognized action cannot match an action-specific rule.

The API role supports standard SigV4 requests to commercial AWS endpoints
in the pinned SDK catalog. Custom hosts, endpoint discovery, SigV4a,
and event streams are outside this support. Requests other than streamed
S3 uploads are limited to 70 MiB. Service-specific responses and headers
may require additional support.

### Scoped limits

Baxter supports commercial AWS regions, EC2 and STS Query API requests,
path-style S3 requests, SQS JSON and Lambda REST requests. Targets are limited to 512 bytes. Object keys
can contain ASCII letters, digits and `_+=,.@:/-`, with no `.` or `..`
path segments. Unsupported services, operations, paths and options fail.
The CLI wrapper rejects overrides for the endpoint, profile, signing and
TLS verification.

## SDKs

```sh
AWS_DEFAULT_REGION=us-east-1 bx run python report.py
```

The [program launcher](/gw/v1/docs/run) sets the same private HTTPS endpoint
and trust bundle used by the CLI. The program must use `AWS_ENDPOINT_URL`,
`AWS_CA_BUNDLE` and the supplied environment identity. A program that closes
the inherited CA descriptor or replaces those settings may fail. Scripts
using boto3 can call the supported operations directly.

## What reaches AWS

The CLI or SDK connects to a temporary loopback endpoint. Its local session
value authenticates only to that invocation of `bx`. The client removes local
authentication before forwarding the request over mutual TLS to Baxter.
Baxter determines the action and resource, checks access, signs the request
with the selected role session and streams the response back. AWS credentials
stay on the server. Ending the grant stops further requests under it.
