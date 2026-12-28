// Package githubpolicy validates GitHub configuration, repository and
// project targets, refs and API permission names. Its matching helpers
// run under the credential service lock and must not perform I/O.
package githubpolicy
