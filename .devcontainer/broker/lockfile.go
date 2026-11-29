package main

import (
	"archive/tar"
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// The pinned Node image and corepack of scripts/root-lockfile.sh; scripts/tests/root-lockfile.bats keeps them equal.
const (
	rootLockfileImage           = "node:26.10.0-alpine@sha256:0b36e8c136b94cd4fcf02188228e76c31ad5872eef3fec8cbd2eee500cfd9e80"
	rootLockfileCorepackPackage = `{"private":true,"dependencies":{"corepack":"0.36.0"}}`
	rootLockfileCorepackLock    = `{"lockfileVersion":3,"requires":true,"packages":{"":{"dependencies":{"corepack":"0.36.0"}},"node_modules/corepack":{"version":"0.36.0","resolved":"https://registry.npmjs.org/corepack/-/corepack-0.36.0.tgz","integrity":"sha512-SiiJsBhZqdBiPHTEl6OT3sASrRrKIcYTQMsVGXx6EE/gM8WFMwYjeIX8Tt8RiU4Iv2J6LbT8KpGfCOsBpRWB/w==","bin":{"corepack":"dist/corepack.js","pnpm":"dist/pnpm.js","pnpx":"dist/pnpx.js","yarn":"dist/yarn.js","yarnpkg":"dist/yarnpkg.js"}}}}`
)

// rootLockfileScript unpacks the inputs from stdin, regenerates pnpm-lock.yaml and prints only it on stdout.
const rootLockfileScript = `mkdir -p /tmp/work /tmp/corepack
cd /tmp/work
tar -x -f -
printf "%s\n" "$COREPACK_PACKAGE" >/tmp/corepack/package.json
printf "%s\n" "$COREPACK_LOCK" >/tmp/corepack/package-lock.json
npm ci --prefix /tmp/corepack --ignore-scripts --no-audit --no-fund --silent >&2
/tmp/corepack/node_modules/.bin/corepack pnpm install --lockfile-only >&2
cat pnpm-lock.yaml`

// Root files pnpm reads for the lockfile; the first two must exist.
var (
	rootLockfileRequired = []string{"package.json", "pnpm-workspace.yaml"}
	rootLockfileOptional = []string{"pnpm-lock.yaml", ".npmrc"}
)

// maxLockfileInput bounds each file the broker reads for the lockfile.
const maxLockfileInput = 32 << 20

// workspaceDir is a plain relative directory: no globs, no "..", no leading slash.
var workspaceDir = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*(/[A-Za-z0-9][A-Za-z0-9._-]*)*$`)

// rootLockfileArgs runs the fixed script in the pinned image, with no mounts and no capabilities.
func rootLockfileArgs() []string {
	return []string{
		"run", "--rm", "-i", "--user", "1000:1000", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
		"-e", "HOME=/tmp", "-e", "COREPACK_HOME=/tmp/corepack-home", "-e", "COREPACK_ENABLE_DOWNLOAD_PROMPT=0", "-e", "CI=true",
		"-e", "COREPACK_PACKAGE=" + rootLockfileCorepackPackage, "-e", "COREPACK_LOCK=" + rootLockfileCorepackLock,
		rootLockfileImage, "sh", "-euc", rootLockfileScript,
	}
}

// rootLockfile regenerates the root pnpm-lock.yaml; on success its output is the new file and nothing else.
func (b *broker) rootLockfile(w io.Writer, _ string) int {
	run := func(stdin io.Reader, stdout, stderr io.Writer) int {
		return dockerIO(stderr, stdin, stdout, rootLockfileArgs()...)
	}
	return regenerateRootLockfile(w, repoRoot, run)
}

// regenerateRootLockfile sends root's lockfile inputs to run and writes the lockfile, or pnpm's output on failure.
func regenerateRootLockfile(w io.Writer, root string, run func(stdin io.Reader, stdout, stderr io.Writer) int) int {
	inputs, err := rootLockfileInputs(root)
	if err != nil {
		fmt.Fprintf(w, "broker: %v\n", err)
		return 1
	}
	var stdout, stderr bytes.Buffer
	code := run(bytes.NewReader(inputs), &stdout, &stderr)
	if code == 0 && stdout.Len() == 0 {
		code = 1
		fmt.Fprintln(&stderr, "broker: pnpm printed no lockfile")
	}
	if code != 0 {
		_, _ = w.Write(stderr.Bytes())
		fmt.Fprintf(w, "broker: regenerating the root lockfile failed (exit %d)\n", code)
		return code
	}
	_, _ = w.Write(stdout.Bytes())
	return 0
}

// rootLockfileInputs tars the root files and each workspace package's package.json.
func rootLockfileInputs(root string) ([]byte, error) {
	files := append([]string{}, rootLockfileRequired...)
	for _, name := range rootLockfileOptional {
		if _, err := os.Lstat(filepath.Join(root, name)); err == nil {
			files = append(files, name)
		}
	}
	workspace, err := readLockfileInput(root, "pnpm-workspace.yaml")
	if err != nil {
		return nil, err
	}
	dirs, err := workspacePackages(workspace)
	if err != nil {
		return nil, err
	}
	for _, dir := range dirs {
		files = append(files, dir+"/package.json")
	}

	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, name := range files {
		body, err := readLockfileInput(root, name)
		if err != nil {
			return nil, err
		}
		hdr := &tar.Header{Name: name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg}
		if err := tw.WriteHeader(hdr); err != nil {
			return nil, err
		}
		if _, err := tw.Write(body); err != nil {
			return nil, err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// readLockfileInput reads one regular file under root; symlinks and oversized files are refused.
func readLockfileInput(root, name string) ([]byte, error) {
	path := filepath.Join(root, name)
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("cannot read %s for the root lockfile: %w", name, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", name)
	}
	if info.Size() > maxLockfileInput {
		return nil, fmt.Errorf("%s is larger than %d bytes", name, maxLockfileInput)
	}
	return os.ReadFile(path)
}

// workspacePackages lists the directories under packages: in pnpm-workspace.yaml.
func workspacePackages(yaml []byte) ([]string, error) {
	var dirs []string
	in := false
	for _, line := range strings.Split(string(yaml), "\n") {
		trimmed := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "packages:"):
			in = true
		case !in || trimmed == "" || strings.HasPrefix(trimmed, "#"):
		case strings.HasPrefix(trimmed, "-"):
			dir := strings.Trim(strings.TrimSpace(strings.TrimPrefix(trimmed, "-")), `"'`)
			if !workspaceDir.MatchString(dir) || !filepath.IsLocal(dir) {
				return nil, fmt.Errorf("pnpm-workspace.yaml: package %q is not a plain directory in the repo", dir)
			}
			dirs = append(dirs, dir)
		case line != "" && line[0] != ' ' && line[0] != '\t':
			in = false
		}
	}
	if len(dirs) == 0 {
		return nil, fmt.Errorf("pnpm-workspace.yaml lists no packages")
	}
	return dirs, nil
}
