package aws

import (
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/zksecurity/baxter/internal/config/cfgval"
	"github.com/zksecurity/baxter/internal/secret"
)

// Modeled actions and other API operations use separate IAM roles. Only Baxter
// can assume either role using the operator's configured identity.
type Config struct {
	RoleARN         string        `yaml:"role-arn,omitempty"`
	APIRoleARN      string        `yaml:"api-role-arn,omitempty"`
	Region          string        `yaml:"region,omitempty"`
	STSEndpointURL  string        `yaml:"sts-endpoint-url,omitempty"`
	AccessKeyID     string        `yaml:"access-key-id,omitempty"`
	SecretAccessKey secret.String `yaml:"secret-access-key,omitempty"`
	// Templates only exists to explain an old configuration.
	Templates any `yaml:"templates,omitempty"`
}

var roleARN = regexp.MustCompile(`^arn:aws:iam::[0-9]{12}:role/[A-Za-z0-9_+=,.@/-]+$`)

func (c Config) Validate() error {
	if c.Templates != nil {
		return cfgval.Check("aws.templates is not supported any more: Baxter signs AWS requests itself. Set aws.role-arn, and replace aws:assume rules by actions such as aws:s3:GetObject", fmt.Errorf("aws: templates were removed"))
	}
	if c.RoleARN != "" && !roleARN.MatchString(c.RoleARN) {
		return cfgval.Check("aws.role-arn must be a commercial AWS IAM role ARN", fmt.Errorf("aws: invalid role ARN"))
	}
	if c.APIRoleARN != "" {
		if !roleARN.MatchString(c.APIRoleARN) || strings.EqualFold(c.APIRoleARN, c.RoleARN) {
			return cfgval.Check("aws.api-role-arn must name a dedicated IAM role", fmt.Errorf("aws: invalid or shared API role"))
		}
		if c.RoleARN != "" && strings.Split(c.APIRoleARN, ":")[4] != c.Account() {
			return cfgval.Check("aws roles must use the same account", fmt.Errorf("aws: changing roles must preserve the target account"))
		}
	}
	if c.Region != "" && !commercialRegion.MatchString(c.Region) {
		return cfgval.Check("aws.region must be a commercial AWS region", fmt.Errorf("aws: invalid STS region"))
	}
	if strings.TrimSpace(c.STSEndpointURL) != "" {
		if err := cfgval.ValidateHTTPSOrigin("aws.sts-endpoint-url", c.STSEndpointURL); err != nil {
			return err
		}
	}
	if (c.AccessKeyID == "") != c.SecretAccessKey.IsEmpty() {
		return cfgval.Check("aws.access-key-id and aws.secret-access-key must be configured together", fmt.Errorf("aws: set both access-key-id and secret-access-key or leave both unset"))
	}
	return nil
}

// RoleFor never substitutes a broader role for a missing one.
func (c Config) RoleFor(permission string) string {
	if permission == PermAPI {
		return c.APIRoleARN
	}
	return c.RoleARN
}

func (c Config) Enabled() bool { return c.RoleARN != "" || c.APIRoleARN != "" }

// Account returns the owner of the configured role.
func (c Config) Account() string {
	if !roleARN.MatchString(c.RoleARN) {
		return ""
	}
	return strings.Split(c.RoleARN, ":")[4]
}

func CredentialSummaries(c Config, loadedAt time.Time) []cfgval.CredentialSummary {
	if strings.TrimSpace(c.AccessKeyID) != "" {
		return []cfgval.CredentialSummary{{Name: "aws_access_key", Type: "aws-access-key", LoadedAt: loadedAt}}
	}
	if c.Enabled() {
		return []cfgval.CredentialSummary{{Name: "aws_sts", Type: "aws-credential-chain", LoadedAt: loadedAt}}
	}
	return nil
}
