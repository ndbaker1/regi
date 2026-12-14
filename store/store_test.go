package store

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"regexp"
	"testing"

	"github.com/moby/moby/api/types/image"
	"github.com/moby/moby/client"
)

type testClient struct {
	refs   map[string]bool
	pulled string
}

func (c *testClient) ImageList(context.Context, client.ImageListOptions) (client.ImageListResult, error) {
	var items []image.Summary
	for ref := range c.refs {
		items = append(items, image.Summary{RepoTags: []string{ref}})
	}
	return client.ImageListResult{Items: items}, nil
}
func (*testClient) ImageSave(context.Context, []string, ...client.ImageSaveOption) (client.ImageSaveResult, error) {
	return nil, fmt.Errorf("not implemented")
}
func (c *testClient) ImageInspect(_ context.Context, ref string, _ ...client.ImageInspectOption) (client.ImageInspectResult, error) {
	if !c.refs[ref] {
		return client.ImageInspectResult{}, fmt.Errorf("not found")
	}
	return client.ImageInspectResult{}, nil
}
func (c *testClient) Pull(_ context.Context, ref string) error { c.pulled = ref; return nil }
func (*testClient) BuildRef(repo, ref string) (string, error)  { return repo + ":" + ref, nil }

func TestQualifiedLookupDoesNotCrossRegistries(t *testing.T) {
	c := &testClient{refs: map[string]bool{"other.example/team/image:v1": true}}
	s := NewStore(c, slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
	if _, err := s.resolveFullRef(context.Background(), "wanted.example/team/image", "v1"); err == nil {
		t.Fatal("resolved image from another registry")
	}
	if _, err := s.Tags(context.Background(), "wanted.example/team/image"); err == nil {
		t.Fatal("found tags from another registry")
	}
	ref, err := s.resolveFullRef(context.Background(), "team/image", "v1")
	if err != nil || ref != "other.example/team/image:v1" {
		t.Fatalf("unqualified lookup = %q, %v", ref, err)
	}
}

func TestPullThroughAllowlistUsesQualifiedName(t *testing.T) {
	c := &testClient{}
	s := NewStore(c, slog.New(slog.NewTextHandler(io.Discard, nil)), []*regexp.Regexp{regexp.MustCompile(`^wanted\.example/`)})
	if s.pullThrough(context.Background(), "other.example/team/image", "v1") {
		t.Fatal("unexpected pull")
	}
	if !s.pullThrough(context.Background(), "wanted.example/team/image", "v1") {
		t.Fatal("expected pull")
	}
	if c.pulled != "wanted.example/team/image:v1" {
		t.Fatalf("pulled %q", c.pulled)
	}
}
