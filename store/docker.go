package store

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/distribution/reference"
	"github.com/docker/cli/cli/config"
	"github.com/docker/cli/cli/config/credentials"
	"github.com/moby/moby/client"
)

type dockerClient struct {
	*client.Client
}

// NewDockerClient creates a Store connected to the Docker daemon.
func NewDockerClient(ctx context.Context) (*dockerClient, error) {
	cli, err := client.New(client.FromEnv)
	if err != nil {
		return nil, fmt.Errorf("docker client: %w", err)
	}
	return &dockerClient{cli}, nil
}

// Pull pulls ref from its upstream registry into the local Docker store.
func (s *dockerClient) Pull(ctx context.Context, ref string) error {
	named, err := reference.ParseNormalizedNamed(ref)
	if err != nil {
		return err
	}
	registry := reference.Domain(named)
	cfg, err := config.Load(config.Dir())
	if err != nil {
		return err
	}
	auth, err := cfg.GetAuthConfig(registry)
	if err != nil {
		return err
	}
	if auth.Username == "" && auth.Password == "" && auth.IdentityToken == "" && auth.RegistryToken == "" {
		all, err := cfg.GetAllCredentials()
		if err != nil {
			return err
		}
		for key, candidate := range all {
			host := credentials.ConvertToHostname(key)
			alias, err := reference.ParseNormalizedNamed(host + "/regi-auth")
			if err == nil && reference.Domain(alias) == registry {
				auth = candidate
				break
			}
		}
	}
	encoded, err := json.Marshal(auth)
	if err != nil {
		return err
	}
	resp, err := s.ImagePull(ctx, ref, client.ImagePullOptions{RegistryAuth: base64.URLEncoding.EncodeToString(encoded)})
	if err != nil {
		return fmt.Errorf("image pull %q: %w", ref, err)
	}
	// Wait drains the progress stream, closes it, and surfaces any error
	// reported by the daemon (e.g. not found, unauthorized).
	if err := resp.Wait(ctx); err != nil {
		return fmt.Errorf("image pull %q: %w", ref, err)
	}
	return nil
}

// buildDockerRef constructs a Docker-compatible image reference string from a
// repository path and a reference that may be a tag or a digest.
func (s *dockerClient) BuildRef(repo, ref string) (string, error) {
	// Try as digest first (e.g. "sha256:abc123...").
	if strings.Contains(ref, ":") {
		full := repo + "@" + ref
		if _, err := reference.Parse(full); err != nil {
			return "", fmt.Errorf("invalid digest reference %q: %w", full, err)
		}
		return full, nil
	}
	// Treat as tag.
	full := repo + ":" + ref
	if _, err := reference.ParseNormalizedNamed(full); err != nil {
		return "", fmt.Errorf("invalid tag reference %q: %w", full, err)
	}
	return full, nil
}
