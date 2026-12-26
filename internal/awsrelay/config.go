// Package awsrelay signs AWS requests for agents. An agent sends the request it wants to
// make, without credentials. The package derives the IAM action, the region and the
// resource from it, and signs it with a role session that allows only those.
//
// Package aws hands out credentials for role templates instead. Both can be configured.
package awsrelay

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/zksecurity/baxter/internal/config/cfgval"
	"github.com/zksecurity/baxter/internal/secret"
)

// Scoped grants and full access use separate IAM roles. Only Baxter
// can assume either role using the operator's configured identity.
type Config struct {
	RoleARN         string
	FullRoleARN     string
	Region          string
	STSEndpointURL  string
	AccessKeyID     string
	SecretAccessKey secret.String
}

var roleARN = regexp.MustCompile(`^arn:aws:iam::[0-9]{12}:role/[A-Za-z0-9_+=,.@/-]+$`)

func (c Config) Validate() error {
	if c.RoleARN != "" && !roleARN.MatchString(c.RoleARN) {
		return cfgval.Check("aws.role-arn must be a commercial AWS IAM role ARN", fmt.Errorf("aws: invalid role ARN"))
	}
	if c.FullRoleARN != "" {
		if !roleARN.MatchString(c.FullRoleARN) || strings.EqualFold(c.FullRoleARN, c.RoleARN) {
			return cfgval.Check("aws.full-role-arn must name a dedicated IAM role", fmt.Errorf("aws: invalid or shared full role"))
		}
		if c.RoleARN != "" && strings.Split(c.FullRoleARN, ":")[4] != c.Account() {
			return cfgval.Check("aws roles must use the same account", fmt.Errorf("aws: changing roles must preserve the target account"))
		}
	}
	if c.Enabled() && c.Region != "" && !commercialRegion.MatchString(c.Region) {
		return cfgval.Check("aws.region must be a commercial AWS region", fmt.Errorf("aws: invalid STS region"))
	}
	return nil
}

// RoleFor never substitutes a broader role for a missing one.
func (c Config) RoleFor(permission string) string {
	if permission == PermFull {
		return c.FullRoleARN
	}
	return c.RoleARN
}

func (c Config) Enabled() bool { return c.RoleARN != "" || c.FullRoleARN != "" }

// Account returns the owner of the configured role.
func (c Config) Account() string {
	if !roleARN.MatchString(c.RoleARN) {
		return ""
	}
	return strings.Split(c.RoleARN, ":")[4]
}
