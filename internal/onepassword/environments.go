package onepassword

import (
	"context"
	"errors"
	"time"
)

// Environment describes a 1Password Environment safe to serialize to UI/API responses.
type Environment struct {
	ID             string    `json:"id"`
	Name           string    `json:"name"`
	ContentVersion uint32    `json:"content_version"`
	UpdatedAt      time.Time `json:"updated_at"`
}

// EnvironmentSecret represents a single variable from a 1Password Environment.
// Secret values are intentionally excluded from JSON serialization.
type EnvironmentSecret struct {
	Name      string `json:"name"`
	Value     string `json:"-"`
	Concealed bool   `json:"concealed"`
}

// ErrEnvironmentsUnsupported reports that 1Password Environments are only
// supported in Service Account mode.
var ErrEnvironmentsUnsupported = errors.New("onepassword: environments require Service Account mode")

// EnvironmentClient is an optional Client capability for managing 1Password
// Environments (Service Account mode via the official SDK).
type EnvironmentClient interface {
	ListEnvironments(ctx context.Context) ([]Environment, error)
	ListEnvironmentSecrets(ctx context.Context, envNameOrID string, reveal bool) ([]EnvironmentSecret, error)
	UpsertEnvironmentSecret(ctx context.Context, envNameOrID, name, value string, concealed bool) error
}
