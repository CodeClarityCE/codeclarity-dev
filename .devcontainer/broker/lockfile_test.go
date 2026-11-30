package main

import (
	"archive/tar"
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// lockfileRepo writes the given files into a temp repo and returns it.
func lockfileRepo(t *testing.T, files map[string]string) string {
	t.Helper()
	repo := t.TempDir()
	for name, body := range files {
		path := filepath.Join(repo, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return repo
}

// untar returns each file of a tar stream by name.
func untar(t *testing.T, data []byte) map[string]string {
	t.Helper()
	files := map[string]string{}
	tr := tar.NewReader(bytes.NewReader(data))
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return files
		}
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}
		files[hdr.Name] = string(body)
	}
}

const workspaceYAML = "packages:\n  - api\n  - \"frontend\"\n\nminimumReleaseAge: 4320\nallowBuilds:\n  - not-a-package\n"

func fullLockfileRepo(t *testing.T) string {
	return lockfileRepo(t, map[string]string{
		"package.json":          `{"private":true}`,
		"pnpm-workspace.yaml":   workspaceYAML,
		"pnpm-lock.yaml":        "lockfileVersion: '9.0'\n",
		".npmrc":                "engine-strict=true\n",
		"api/package.json":      `{"name":"api"}`,
		"api/src/main.ts":       "secret",
		"frontend/package.json": `{"name":"frontend"}`,
	})
}

func TestTheLockfileInputsAreTheRootFilesAndEachPackageManifestOnly(t *testing.T) {
	data, err := rootLockfileInputs(fullLockfileRepo(t))
	if err != nil {
		t.Fatal(err)
	}
	files := untar(t, data)
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	slices.Sort(names)
	want := []string{".npmrc", "api/package.json", "frontend/package.json", "package.json", "pnpm-lock.yaml", "pnpm-workspace.yaml"}
	if !slices.Equal(names, want) {
		t.Fatalf("tar holds %v, want %v", names, want)
	}
	if files["api/package.json"] != `{"name":"api"}` || files["pnpm-workspace.yaml"] != workspaceYAML {
		t.Errorf("tar contents differ from the repo files: %q", files)
	}
}

func TestAMissingLockfileOrNpmrcIsLeftOut(t *testing.T) {
	repo := lockfileRepo(t, map[string]string{
		"package.json": `{}`, "pnpm-workspace.yaml": workspaceYAML, "api/package.json": `{}`, "frontend/package.json": `{}`,
	})
	data, err := rootLockfileInputs(repo)
	if err != nil {
		t.Fatal(err)
	}
	if files := untar(t, data); len(files) != 4 {
		t.Errorf("tar holds %d files, want the 4 that exist", len(files))
	}
}

func TestAMissingPackageManifestIsAnError(t *testing.T) {
	repo := lockfileRepo(t, map[string]string{"package.json": `{}`, "pnpm-workspace.yaml": workspaceYAML, "api/package.json": `{}`})
	if _, err := rootLockfileInputs(repo); err == nil || !strings.Contains(err.Error(), "frontend/package.json") {
		t.Fatalf("got %v, want an error naming frontend/package.json", err)
	}
}

func TestASymlinkedInputIsRefused(t *testing.T) {
	repo := fullLockfileRepo(t)
	target := filepath.Join(t.TempDir(), "outside.json")
	if err := os.WriteFile(target, []byte(`{}`), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(repo, "api/package.json")
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := rootLockfileInputs(repo); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("got %v, want a refused symlink", err)
	}
}

func TestWorkspacePackagesMustBePlainDirectories(t *testing.T) {
	for _, dir := range []string{"../outside", "/etc", "packages/*", "api/../..", "a b"} {
		if _, err := workspacePackages([]byte("packages:\n  - " + dir + "\n")); err == nil {
			t.Errorf("package %q was accepted", dir)
		}
	}
	dirs, err := workspacePackages([]byte(workspaceYAML))
	if err != nil || !slices.Equal(dirs, []string{"api", "frontend"}) {
		t.Fatalf("got %v, %v; want [api frontend]", dirs, err)
	}
}

func TestAWorkspaceWithoutPackagesIsAnError(t *testing.T) {
	if _, err := workspacePackages([]byte("minimumReleaseAge: 4320\n")); err == nil {
		t.Fatal("a workspace with no packages was accepted")
	}
}

func TestASuccessfulRunPrintsOnlyTheLockfile(t *testing.T) {
	var out bytes.Buffer
	var sent []byte
	code := regenerateRootLockfile(&out, fullLockfileRepo(t), func(stdin io.Reader, stdout, stderr io.Writer) int {
		sent, _ = io.ReadAll(stdin)
		_, _ = io.WriteString(stderr, "Progress: resolved 900\n")
		_, _ = io.WriteString(stdout, "lockfileVersion: '9.0'\nnew: true\n")
		return 0
	})
	if code != 0 || out.String() != "lockfileVersion: '9.0'\nnew: true\n" {
		t.Fatalf("exit %d, output %q; want only the lockfile", code, out.String())
	}
	if _, ok := untar(t, sent)["api/package.json"]; !ok {
		t.Error("the run did not receive the inputs on stdin")
	}
}

func TestAFailedRunPrintsPnpmsOutputAndItsExitCode(t *testing.T) {
	var out bytes.Buffer
	code := regenerateRootLockfile(&out, fullLockfileRepo(t), func(_ io.Reader, stdout, stderr io.Writer) int {
		_, _ = io.WriteString(stdout, "partial")
		_, _ = io.WriteString(stderr, "amqplib@2.4.0 does not meet the minimumReleaseAge constraint\n")
		return 7
	})
	if code != 7 || !strings.Contains(out.String(), "minimumReleaseAge") || strings.Contains(out.String(), "partial") {
		t.Fatalf("exit %d, output %q; want pnpm's error and exit 7, without stdout", code, out.String())
	}
}

func TestARunThatPrintsNoLockfileFails(t *testing.T) {
	var out bytes.Buffer
	code := regenerateRootLockfile(&out, fullLockfileRepo(t), func(io.Reader, io.Writer, io.Writer) int { return 0 })
	if code == 0 || !strings.Contains(out.String(), "printed no lockfile") {
		t.Fatalf("exit %d, output %q; want a failure", code, out.String())
	}
}

func TestBadInputsStopBeforeDockerRuns(t *testing.T) {
	var out bytes.Buffer
	ran := false
	code := regenerateRootLockfile(&out, t.TempDir(), func(io.Reader, io.Writer, io.Writer) int { ran = true; return 0 })
	if code == 0 || ran {
		t.Fatalf("exit %d, ran %v; want a failure before docker", code, ran)
	}
}

func TestTheLockfileContainerHasThePinnedImageAndNoMountsOrPrivileges(t *testing.T) {
	args := rootLockfileArgs()
	joined := strings.Join(args, " ")
	for _, banned := range []string{"-v", "--volume", "--mount", "--privileged", "--cap-add", "--network=host", "--pid", "--device"} {
		if slices.Contains(args, banned) || strings.Contains(joined, banned+"=") {
			t.Errorf("args hold %s: %v", banned, args)
		}
	}
	if !strings.Contains(joined, "--cap-drop ALL") || !strings.Contains(joined, "--security-opt no-new-privileges") {
		t.Errorf("args lack the dropped capabilities: %v", args)
	}
	if i := slices.Index(args, rootLockfileImage); i < 0 || args[i+1] != "sh" || args[len(args)-1] != rootLockfileScript {
		t.Errorf("args do not run the fixed script in the pinned image: %v", args)
	}
}

func TestRootLockfileTakesNoArguments(t *testing.T) {
	cmd, ok := commands["root-lockfile"]
	if !ok || cmd.takes || cmd.confirmed || cmd.runWaived != nil {
		t.Fatalf("root-lockfile is %+v, %v; want a plain command with no service, confirm or waiver", cmd, ok)
	}
}
