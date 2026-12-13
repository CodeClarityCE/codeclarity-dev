package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// goodConfig returns a valid resolved config rooted at a temp repo.
func goodConfig(t *testing.T) (map[string]any, string) {
	t.Helper()
	repo := t.TempDir()
	repo, _ = filepath.EvalSymlinks(repo)
	for _, dir := range buildContexts {
		if err := os.MkdirAll(filepath.Join(repo, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	cfg := map[string]any{
		"name": "codeclarity-dev",
		"services": map[string]any{
			"api": map[string]any{
				"image":       "codeclarityce/api-dev:latest",
				"environment": map[string]any{"A": "b"},
				"extra_hosts": []any{"host.docker.internal=host-gateway"},
				"build": map[string]any{
					"context": filepath.Join(repo, "api"), "dockerfile": ".cloud/docker/Dockerfile",
					"target": "dev", "args": map[string]any{"X": "y"},
				},
				"deploy": map[string]any{
					"replicas":  float64(4),
					"resources": map[string]any{"limits": map[string]any{"cpus": "1", "memory": "1G"}},
				},
				"volumes": []any{
					map[string]any{"type": "bind", "source": filepath.Join(repo, "api"), "target": "/app", "bind": map[string]any{"create_host_path": true}},
					map[string]any{"type": "volume", "target": "/app/node_modules", "volume": map[string]any{}},
				},
			},
			"alloy": alloyService(repo),
		},
		"networks": map[string]any{"default": map[string]any{"name": "codeclarity-dev_default", "ipam": map[string]any{}}},
		"volumes":  map[string]any{"pnpm-store": map[string]any{"name": "pnpm-store", "external": true}, "db": map[string]any{"name": "db"}},
	}
	return cfg, repo
}

func alloyService(repo string) map[string]any {
	return map[string]any{
		"image":   alloyImage,
		"command": alloyCommand,
		"volumes": []any{
			map[string]any{"type": "bind", "source": filepath.Join(repo, ".cloud/docker/config/alloy-config.alloy"), "target": "/etc/alloy/config.alloy", "read_only": true},
			map[string]any{"type": "bind", "source": "/var/run/docker.sock", "target": "/var/run/docker.sock", "read_only": true},
			map[string]any{"type": "bind", "source": "/var/lib/docker/containers", "target": "/var/lib/docker/containers", "read_only": true},
		},
	}
}

func run(t *testing.T, cfg map[string]any, repo string) []Violation {
	t.Helper()
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	found, err := validate(raw, repo)
	if err != nil {
		t.Fatal(err)
	}
	return found
}

func svc(cfg map[string]any, name string) map[string]any {
	return cfg["services"].(map[string]any)[name].(map[string]any)
}

func TestAcceptsCurrentShape(t *testing.T) {
	cfg, repo := goodConfig(t)
	if found := run(t, cfg, repo); len(found) != 0 {
		t.Fatalf("expected no violations, got %v", found)
	}
}

func TestAcceptsEmptyPlacement(t *testing.T) {
	cfg, repo := goodConfig(t)
	svc(cfg, "api")["deploy"].(map[string]any)["placement"] = map[string]any{}
	if found := run(t, cfg, repo); len(found) != 0 {
		t.Fatalf("expected no violations, got %v", found)
	}
}

func TestRejects(t *testing.T) {
	bind := func(src string) map[string]any {
		return map[string]any{"type": "bind", "source": src, "target": "/x"}
	}
	cases := []struct {
		name string
		key  string
		mut  func(cfg map[string]any, repo string)
	}{
		{"privileged", "privileged", func(c map[string]any, _ string) { svc(c, "api")["privileged"] = true }},
		{"cap_add", "cap_add", func(c map[string]any, _ string) { svc(c, "api")["cap_add"] = []any{"SYS_ADMIN"} }},
		{"security_opt", "security_opt", func(c map[string]any, _ string) { svc(c, "api")["security_opt"] = []any{"seccomp=unconfined"} }},
		{"pid host", "pid", func(c map[string]any, _ string) { svc(c, "api")["pid"] = "host" }},
		{"network host", "network_mode", func(c map[string]any, _ string) { svc(c, "api")["network_mode"] = "host" }},
		{"network of another container", "network_mode", func(c map[string]any, _ string) { svc(c, "api")["network_mode"] = "service:db" }},
		{"security_opt beside no-new-privileges", "security_opt", func(c map[string]any, _ string) {
			svc(c, "api")["security_opt"] = []any{"no-new-privileges:true", "apparmor=unconfined"}
		}},
		{"tmpfs option", "volumes.tmpfs.exec", func(c map[string]any, _ string) {
			svc(c, "api")["volumes"] = []any{map[string]any{"type": "tmpfs", "target": "/tmp", "tmpfs": map[string]any{"exec": true}}}
		}},
		{"devices", "devices", func(c map[string]any, _ string) { svc(c, "api")["devices"] = []any{"/dev/kmsg"} }},
		{"volumes_from", "volumes_from", func(c map[string]any, _ string) { svc(c, "api")["volumes_from"] = []any{"alloy"} }},
		{"unknown future key", "new_escape_hatch", func(c map[string]any, _ string) { svc(c, "api")["new_escape_hatch"] = true }},
		{"unknown top-level", "secrets", func(c map[string]any, _ string) { c["secrets"] = map[string]any{} }},
		{"root bind", "volumes.source", func(c map[string]any, _ string) {
			svc(c, "api")["volumes"] = []any{bind("/")}
		}},
		{"socket on non-alloy", "volumes.source", func(c map[string]any, _ string) {
			svc(c, "api")["volumes"] = []any{bind("/var/run/docker.sock")}
		}},
		{"unpinned repo subpath", "volumes.source", func(c map[string]any, r string) {
			svc(c, "api")["volumes"] = []any{bind(filepath.Join(r, "api/src"))}
		}},
		{"dotdot escape", "volumes.source", func(c map[string]any, r string) {
			svc(c, "api")["volumes"] = []any{bind(r + "/api/../../etc")}
		}},
		{"bind propagation", "volumes.bind.propagation", func(c map[string]any, r string) {
			svc(c, "api")["volumes"] = []any{map[string]any{"type": "bind", "source": filepath.Join(r, "api"), "target": "/x", "bind": map[string]any{"propagation": "rshared"}}}
		}},
		{"npipe mount", "volumes.type", func(c map[string]any, _ string) {
			svc(c, "api")["volumes"] = []any{map[string]any{"type": "npipe", "target": "/x"}}
		}},
		{"volume driver_opts", "volumes.db.driver_opts", func(c map[string]any, _ string) {
			c["volumes"].(map[string]any)["db"] = map[string]any{"driver_opts": map[string]any{"device": "/", "o": "bind"}}
		}},
		{"other external volume", "volumes.db.external", func(c map[string]any, _ string) {
			c["volumes"].(map[string]any)["db"] = map[string]any{"external": true}
		}},
		{"network driver", "networks.default.driver", func(c map[string]any, _ string) {
			c["networks"].(map[string]any)["default"] = map[string]any{"driver": "macvlan"}
		}},
		{"build network", "build.network", func(c map[string]any, _ string) { svc(c, "api")["build"].(map[string]any)["network"] = "host" }},
		{"build entitlements", "build.entitlements", func(c map[string]any, _ string) {
			svc(c, "api")["build"].(map[string]any)["entitlements"] = []any{"security.insecure"}
		}},
		{"build privileged", "build.privileged", func(c map[string]any, _ string) { svc(c, "api")["build"].(map[string]any)["privileged"] = true }},
		{"build secrets", "build.secrets", func(c map[string]any, _ string) { svc(c, "api")["build"].(map[string]any)["secrets"] = []any{} }},
		{"additional contexts", "build.additional_contexts", func(c map[string]any, _ string) {
			svc(c, "api")["build"].(map[string]any)["additional_contexts"] = map[string]any{}
		}},
		{"remote context", "build.context", func(c map[string]any, _ string) {
			svc(c, "api")["build"].(map[string]any)["context"] = "https://example.com/x.git"
		}},
		{"context outside repo", "build.context", func(c map[string]any, _ string) { svc(c, "api")["build"].(map[string]any)["context"] = "/" }},
		{"dockerfile escape", "build.dockerfile", func(c map[string]any, _ string) { svc(c, "api")["build"].(map[string]any)["dockerfile"] = "../../x" }},
		{"device reservation", "deploy.resources.reservations.devices", func(c map[string]any, _ string) {
			svc(c, "api")["deploy"].(map[string]any)["resources"] = map[string]any{"reservations": map[string]any{"devices": []any{}}}
		}},
		{"placement constraints", "deploy.placement", func(c map[string]any, _ string) {
			svc(c, "api")["deploy"].(map[string]any)["placement"] = map[string]any{"constraints": []any{"node.role==manager"}}
		}},
		{"placement not a map", "deploy.placement", func(c map[string]any, _ string) {
			svc(c, "api")["deploy"].(map[string]any)["placement"] = "anything"
		}},
		{"alloy image swap", "image", func(c map[string]any, _ string) { svc(c, "alloy")["image"] = "evil:latest" }},
		{"alloy command swap", "command", func(c map[string]any, _ string) { svc(c, "alloy")["command"] = []any{"sh"} }},
		{"alloy entrypoint", "entrypoint", func(c map[string]any, _ string) { svc(c, "alloy")["entrypoint"] = []any{"/bin/sh"} }},
		{"alloy environment", "environment", func(c map[string]any, _ string) {
			svc(c, "alloy")["environment"] = map[string]any{"LD_PRELOAD": "/etc/alloy/config.alloy"}
		}},
		{"alloy extra bind", "volumes.source", func(c map[string]any, _ string) {
			s := svc(c, "alloy")
			s["volumes"] = append(s["volumes"].([]any), bind("/"))
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, repo := goodConfig(t)
			tc.mut(cfg, repo)
			found := run(t, cfg, repo)
			for _, v := range found {
				if v.Key == tc.key {
					return
				}
			}
			t.Fatalf("expected a violation on %q, got %v", tc.key, found)
		})
	}
}

func TestRejectsSymlinkedContext(t *testing.T) {
	cfg, repo := goodConfig(t)
	api := filepath.Join(repo, "api")
	if err := os.Remove(api); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/", api); err != nil {
		t.Fatal(err)
	}
	found := run(t, cfg, repo)
	for _, v := range found {
		if v.Key == "build.context" {
			return
		}
	}
	t.Fatalf("expected a build.context violation, got %v", found)
}

func TestRejectsBadJSON(t *testing.T) {
	if _, err := validate([]byte("not json"), "/repo"); err == nil {
		t.Fatal("expected an error")
	}
}

// daemonRepoMounts lists the repo paths docker-compose.yml mounts into the daemon at the same path.
func daemonRepoMounts(t *testing.T) []string {
	raw, err := os.ReadFile("../docker-compose.yml")
	if err != nil {
		t.Fatal(err)
	}
	var mounts []string
	for _, line := range strings.Split(string(raw), "\n") {
		src, dst, ok := strings.Cut(strings.TrimPrefix(strings.TrimSpace(line), "- ../"), ":")
		if ok && strings.HasPrefix(strings.TrimSpace(line), "- ../") && dst == "/workspaces/codeclarity-dev/"+src {
			mounts = append(mounts, src)
		}
	}
	return mounts
}

// Every path the policy allows must be visible to the daemon.
func TestPinnedBindsAreUnderDaemonMounts(t *testing.T) {
	mounts := daemonRepoMounts(t)
	for _, rel := range pinnedBinds {
		covered := false
		for _, m := range mounts {
			if rel == m || strings.HasPrefix(rel, m+"/") {
				covered = true
			}
		}
		if !covered {
			t.Errorf("no daemon mount in docker-compose.yml covers %q", rel)
		}
	}
}

// A single-file bind keeps the old inode when git replaces the file, so the daemon only gets directories.
func TestDaemonMountsAreDirectories(t *testing.T) {
	mounts := daemonRepoMounts(t)
	if len(mounts) == 0 {
		t.Fatal("found no daemon mounts in docker-compose.yml")
	}
	for _, m := range mounts {
		info, err := os.Stat(filepath.Join("../..", m))
		if err != nil {
			t.Errorf("daemon mount %q: %v", m, err)
		} else if !info.IsDir() {
			t.Errorf("daemon mount %q is a file; mount its directory instead", m)
		}
	}
}

func TestAlloyMatchesStackCompose(t *testing.T) {
	raw, err := os.ReadFile("../../.cloud/docker/docker-compose.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), alloyImage) {
		t.Errorf("stack compose does not use %s", alloyImage)
	}
}

func TestMigrateArgsRunTheMigrateJob(t *testing.T) {
	if got, want := strings.Join(migrateArgs(), " "), "run --rm migrate"; got != want {
		t.Errorf("migrateArgs() = %q, want %q", got, want)
	}
	if got, want := strings.Join(migrateArgs("plugins"), " "), "run --rm migrate plugins"; got != want {
		t.Errorf("migrateArgs(plugins) = %q, want %q", got, want)
	}
}

// The one-shot knowledge restore job runs from the pulled knowledge dump image, migrate waiting on it.
func TestAcceptsTheKnowledgeRestoreJob(t *testing.T) {
	cfg, repo := goodConfig(t)
	cfg["services"].(map[string]any)["knowledge-restore"] = map[string]any{
		"image":       "codeclarityce/knowledge-dump:2026-11-11",
		"restart":     "no",
		"env_file":    []any{map[string]any{"path": filepath.Join(repo, ".cloud/env/.env.dev"), "required": true}},
		"environment": map[string]any{"PGHOST": "db", "PGPORT": "5432"},
		"depends_on": map[string]any{
			"db": map[string]any{"condition": "service_healthy", "required": true},
		},
	}
	if found := run(t, cfg, repo); len(found) != 0 {
		t.Fatalf("expected no violations, got %v", found)
	}
}

// The one-shot migrate job as Compose resolves it, with the API waiting on it.
func TestAcceptsTheMigrateJob(t *testing.T) {
	cfg, repo := goodConfig(t)
	completed := map[string]any{"condition": "service_completed_successfully", "required": true}
	cfg["services"].(map[string]any)["migrate"] = map[string]any{
		"image":       "codeclarityce/api-dev:latest",
		"restart":     "no",
		"entrypoint":  []any{"/bin/sh", "-c", `pnpm install && exec pnpm run migrate "$@"`, "migrate"},
		"command":     []any{},
		"env_file":    []any{map[string]any{"path": filepath.Join(repo, ".cloud/env/.env.dev"), "required": true}},
		"environment": map[string]any{"PG_DB_HOST": "db", "PG_DB_PORT": "5432"},
		"build": map[string]any{
			"context": filepath.Join(repo, "api"), "dockerfile": ".cloud/docker/Dockerfile", "target": "api-dev",
		},
		"depends_on": map[string]any{
			"db": map[string]any{"condition": "service_healthy", "required": true},
		},
		"volumes": []any{
			map[string]any{"type": "bind", "source": filepath.Join(repo, "api"), "target": "/app"},
			map[string]any{"type": "volume", "source": "api_node_modules", "target": "/app/node_modules", "volume": map[string]any{}},
			map[string]any{"type": "volume", "source": "pnpm-store", "target": "/pnpm/store", "volume": map[string]any{}},
		},
	}
	svc(cfg, "api")["depends_on"] = map[string]any{"migrate": completed}
	cfg["volumes"].(map[string]any)["api_node_modules"] = map[string]any{"name": "codeclarity-dev_api_node_modules"}
	if found := run(t, cfg, repo); len(found) != 0 {
		t.Fatalf("expected no violations, got %v", found)
	}
}

// The AI scan tools container: no network, read-only, no capabilities, its source read-only.
func TestAcceptsTheAiScanToolsContainer(t *testing.T) {
	cfg, repo := goodConfig(t)
	cfg["services"].(map[string]any)["ai-scan-tools-1"] = map[string]any{
		"image":        "codeclarityce/service-ai-scan-dev:latest",
		"restart":      "always",
		"command":      []any{"service-ai-scan", "tools-server"},
		"user":         "1000:1000",
		"network_mode": "none",
		"read_only":    true,
		"cap_drop":     []any{"ALL"},
		"security_opt": []any{"no-new-privileges:true"},
		"volumes": []any{
			map[string]any{"type": "volume", "source": "ai-scan-scratch-1", "target": "/scratch", "read_only": true, "volume": map[string]any{}},
			map[string]any{"type": "volume", "source": "ai-scan-socket-1", "target": "/run/ai-scan-tools", "volume": map[string]any{}},
			map[string]any{"type": "tmpfs", "target": "/tmp"},
		},
		"deploy": map[string]any{"resources": map[string]any{"limits": map[string]any{"cpus": 2.0, "memory": "2147483648", "pids": 256}}},
	}
	cfg["volumes"].(map[string]any)["ai-scan-scratch-1"] = map[string]any{"name": "codeclarity-dev_ai-scan-scratch-1"}
	cfg["volumes"].(map[string]any)["ai-scan-socket-1"] = map[string]any{"name": "codeclarity-dev_ai-scan-socket-1"}
	if found := run(t, cfg, repo); len(found) != 0 {
		t.Fatalf("expected no violations, got %v", found)
	}
}

func TestMigrationTargets(t *testing.T) {
	if got, ok := migrationTargets(""); !ok || !slices.Equal(got, migrated) {
		t.Errorf("no name should select every database, got %v, %v", got, ok)
	}
	if got, ok := migrationTargets("config"); !ok || !slices.Equal(got, []string{"config"}) {
		t.Errorf("config should select only itself, got %v, %v", got, ok)
	}
	if _, ok := migrationTargets("api"); ok {
		t.Error("a name without migrations should be rejected")
	}
}

func TestKnowledgeOSVRunsInTheBackendContainer(t *testing.T) {
	got := strings.Join(knowledgeOSVArgs(), " ")
	want := "exec -T -w /codeclarity/services/knowledge service-package-follower go run . -knowledge -action update-osv"
	if got != want {
		t.Errorf("knowledgeOSVArgs = %q, want %q", got, want)
	}
}

func TestServiceNames(t *testing.T) {
	for name, want := range map[string]bool{"api": true, "js-sbom": true, "": false, "-v": false, "a b": false, "../x": false} {
		if got := validServiceName(name); got != want {
			t.Errorf("validServiceName(%q) = %v", name, got)
		}
	}
}

func TestParseCertBundle(t *testing.T) {
	dir := t.TempDir()
	if err := ensureCerts(dir); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(dir, "server.key"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("key mode = %v", info.Mode().Perm())
	}
	before, _ := os.ReadFile(filepath.Join(dir, "server.crt"))
	if err := ensureCerts(dir); err != nil {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(filepath.Join(dir, "server.crt"))
	if string(before) != string(after) {
		t.Error("existing certs were regenerated")
	}
}

func TestDumpKnowledgeGateRunsReadOnlyInTheBackendContainer(t *testing.T) {
	got := strings.Join(knowledgeGateArgs([]string{"A=1", "B=2"}), " ")
	want := "exec -T -w /codeclarity/services/knowledge -e A=1 -e B=2 service-package-follower go run . -knowledge -action validate -read-only"
	if got != want {
		t.Errorf("knowledgeGateArgs = %q, want %q", got, want)
	}
}

// writeMigration writes one TypeORM migration file declaring class.
func writeMigration(t *testing.T, dir, folder, file, class string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(dir, folder), 0o755); err != nil {
		t.Fatal(err)
	}
	source := "import { MigrationInterface } from \"typeorm\";\n\nexport class " + class + " implements MigrationInterface {}\n"
	if err := os.WriteFile(filepath.Join(dir, folder, file), []byte(source), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestDumpKnowledgeGateExpectsTheAPIMigrations(t *testing.T) {
	dir := t.TempDir()
	writeMigration(t, dir, "knowledge", "1794528000000-AddUpstreamTotal.ts", "AddUpstreamTotal1794528000000")
	writeMigration(t, dir, "knowledge", "1754600000000-CreateKnowledgeBaseline.ts", "CreateKnowledgeBaseline1754600000000")
	writeMigration(t, dir, "config", "1754600000000-CreateConfigBaseline.ts", "CreateConfigBaseline1754600000000")
	got, err := expectedMigrationsEnv(dir)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"KNOWLEDGE_EXPECTED_MIGRATIONS_KNOWLEDGE=CreateKnowledgeBaseline1754600000000,AddUpstreamTotal1794528000000",
		"KNOWLEDGE_EXPECTED_MIGRATIONS_CONFIG=CreateConfigBaseline1754600000000",
	}
	if !slices.Equal(got, want) {
		t.Errorf("expectedMigrationsEnv = %q, want %q", got, want)
	}
}

func TestDumpKnowledgeGateNeedsAPIMigrations(t *testing.T) {
	dir := t.TempDir()
	writeMigration(t, dir, "knowledge", "1754600000000-CreateKnowledgeBaseline.ts", "CreateKnowledgeBaseline1754600000000")
	if _, err := expectedMigrationsEnv(dir); err == nil {
		t.Error("a missing config migrations folder should be an error")
	}
}

func TestTheBrokerReadsTheRepoAPIMigrations(t *testing.T) {
	if _, err := os.Stat("../../api/package.json"); err != nil {
		t.Skip("the api submodule is not checked out")
	}
	if _, err := expectedMigrationsEnv(filepath.Join("../..", apiMigrationsDir)); err != nil {
		t.Errorf("broker reads %s: %v", apiMigrationsDir, err)
	}
}

func TestDumpKnowledgeRunsTheScriptInTheDBContainer(t *testing.T) {
	got := dumpKnowledgeArgs("echo dumping")
	want := []string{"exec", "-T", "db", "sh", "-c", "echo dumping", "dump-knowledge"}
	if !slices.Equal(got, want) {
		t.Errorf("dumpKnowledgeArgs = %q, want %q", got, want)
	}
}

func TestDumpKnowledgeScriptIsInTheRepo(t *testing.T) {
	if _, err := os.Stat(filepath.Join("../..", dumpKnowledgeScript)); err != nil {
		t.Errorf("broker reads %s: %v", dumpKnowledgeScript, err)
	}
}

func TestDumpKnowledgeTakesNoArgument(t *testing.T) {
	cmd, ok := commands["dump-knowledge"]
	if !ok || cmd.takes {
		t.Errorf("dump-knowledge should be a command without an argument, got %+v, %v", cmd, ok)
	}
}

func TestDumpKnowledgeStopsWhenTheGateFails(t *testing.T) {
	var out bytes.Buffer
	dumped := false
	gate := func(stdout io.Writer) int {
		fmt.Fprintln(stdout, `{"passed": false}`)
		return 1
	}
	dump := func(io.Reader) int {
		dumped = true
		return 0
	}
	if code := gatedDump(&out, gate, dump); code == 0 {
		t.Error("a failed gate should fail the command")
	}
	if dumped {
		t.Error("a failed gate must not dump")
	}
	if !strings.Contains(out.String(), `{"passed": false}`) {
		t.Errorf("the gate report should be shown, got %q", out.String())
	}
}

func TestDumpKnowledgeHandsThePassingReportToTheDump(t *testing.T) {
	var out bytes.Buffer
	var got string
	gate := func(stdout io.Writer) int {
		fmt.Fprintln(stdout, `{"passed": true}`)
		return 0
	}
	dump := func(stdin io.Reader) int {
		raw, _ := io.ReadAll(stdin)
		got = string(raw)
		return 3
	}
	if code := gatedDump(&out, gate, dump); code != 3 {
		t.Errorf("the command should exit with the dump's status, got %d", code)
	}
	if got != "{\"passed\": true}\n" {
		t.Errorf("dump read %q from stdin", got)
	}
}

// updateRun records what updateKnowledge would hand to docker.
type updateRun struct {
	called bool
	env    []string
	args   []string
}

func (u *updateRun) run(env, args []string) int {
	u.called, u.env, u.args = true, env, args
	return 0
}

func TestKnowledgeUpdateRefusesWithoutTheSecretsFile(t *testing.T) {
	var out bytes.Buffer
	var u updateRun
	code := updateKnowledge(&out, filepath.Join(t.TempDir(), ".env.secrets"), func() bool { return true }, u.run)
	if code == 0 || u.called {
		t.Errorf("exit %d, ran %v; want a refusal before docker runs", code, u.called)
	}
	if !strings.Contains(out.String(), ".env.secrets") {
		t.Errorf("output should name the secrets file, got %q", out.String())
	}
}

func writeSecrets(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), ".env.secrets")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestKnowledgeUpdateRefusesAnUnsetKey(t *testing.T) {
	for name, content := range map[string]string{
		"no key":             "OTHER=1\n",
		"empty":              "NVD_API_KEY=\n",
		"empty quotes":       "NVD_API_KEY=\"\"\n",
		"placeholder":        "NVD_API_KEY=!ChangeMe!\n",
		"quoted placeholder": "NVD_API_KEY=\"!ChangeMe!\"\n",
		"commented out":      "# NVD_API_KEY=abc\n",
	} {
		t.Run(name, func(t *testing.T) {
			var out bytes.Buffer
			var u updateRun
			code := updateKnowledge(&out, writeSecrets(t, content), func() bool { return true }, u.run)
			if code == 0 || u.called {
				t.Errorf("exit %d, ran %v; want a refusal before docker runs", code, u.called)
			}
			if !strings.Contains(out.String(), "NVD_API_KEY") {
				t.Errorf("output should name NVD_API_KEY, got %q", out.String())
			}
		})
	}
}

func TestKnowledgeUpdatePassesTheKeyOnlyInTheEnvironment(t *testing.T) {
	const secret = "s3cr3t-nvd-key"
	var out bytes.Buffer
	var u updateRun
	path := writeSecrets(t, "# NVD key\nNVD_API_KEY=\""+secret+"\"\n")
	if code := updateKnowledge(&out, path, func() bool { return true }, u.run); code != 0 {
		t.Fatalf("exit %d, output %q", code, out.String())
	}
	want := "exec -T -w /codeclarity/services/knowledge -e NVD_API_KEY service-package-follower go run . -knowledge -action update"
	if got := strings.Join(u.args, " "); got != want {
		t.Errorf("args = %q, want %q", got, want)
	}
	if !slices.Equal(u.env, []string{"NVD_API_KEY=" + secret}) {
		t.Errorf("env = %q, want only the NVD key", u.env)
	}
	if strings.Contains(out.String(), secret) {
		t.Errorf("output leaks the key: %q", out.String())
	}
}

func TestKnowledgeUpdateStopsWhenTheStackIsNotReady(t *testing.T) {
	var u updateRun
	code := updateKnowledge(io.Discard, writeSecrets(t, "NVD_API_KEY=abc\n"), func() bool { return false }, u.run)
	if code == 0 || u.called {
		t.Errorf("exit %d, ran %v; want a failure without running the update", code, u.called)
	}
}

func TestKnowledgeUpdateTakesNoArgument(t *testing.T) {
	cmd, ok := commands["knowledge-update"]
	if !ok || cmd.takes || cmd.needService {
		t.Errorf("knowledge-update should be a command without an argument, got %+v, %v", cmd, ok)
	}
}

// goneClient is a response whose client has disconnected.
type goneClient struct{ http.ResponseWriter }

func (goneClient) Write([]byte) (int, error) { return 0, errors.New("broken pipe") }

func TestOutputKeepsDrainingAfterTheClientLeaves(t *testing.T) {
	out := &flushWriter{w: goneClient{httptest.NewRecorder()}}
	cmd := exec.Command("sh", "-c", "head -c 1000000 /dev/zero")
	cmd.Stdout = out
	done := make(chan error, 1)
	go func() { done <- cmd.Run() }()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("command failed: %v", err)
		}
	case <-time.After(10 * time.Second):
		_ = cmd.Process.Kill()
		t.Fatal("command blocked once the client was gone")
	}
}

func TestGateWaiverEnv(t *testing.T) {
	got, err := gateWaiverEnv("gcve.*,nvd.configurations", "vulnrichment upstream is empty (CIRCL), see #84")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"KNOWLEDGE_GATE_WAIVE=gcve.*,nvd.configurations",
		"KNOWLEDGE_GATE_WAIVE_REASON=vulnrichment upstream is empty (CIRCL), see #84",
	}
	if !slices.Equal(got, want) {
		t.Errorf("gateWaiverEnv = %q, want %q", got, want)
	}
	if got, err := gateWaiverEnv("", ""); err != nil || got != nil {
		t.Errorf("no waiver = %q, %v; want nothing", got, err)
	}
}

func TestGateWaiverEnvRefuses(t *testing.T) {
	cases := []struct{ name, waive, reason string }{
		{"no reason", "gcve.*", ""},
		{"reason alone", "", "why"},
		{"bare source", "gcve", "why"},
		{"everything", "*", "why"},
		{"shell text", "gcve.*;rm", "why"},
		{"upper case", "GCVE.*", "why"},
		{"newline in reason", "gcve.*", "one\ntwo"},
		{"long reason", "gcve.*", strings.Repeat("a", 301)},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got, err := gateWaiverEnv(c.waive, c.reason); err == nil {
				t.Errorf("accepted %q", got)
			}
		})
	}
}

func TestOnlyDumpKnowledgeTakesAWaiver(t *testing.T) {
	cases := []string{
		"/ps?waive=gcve.*&reason=why",
		"/knowledge-update?reason=why",
		"/dump-knowledge?waive=gcve&reason=why",
		"/dump-knowledge?waive=gcve.*",
	}
	for _, target := range cases {
		t.Run(target, func(t *testing.T) {
			rec := httptest.NewRecorder()
			(&broker{}).handle(rec, httptest.NewRequest(http.MethodPost, target, nil))
			if rec.Code != http.StatusBadRequest {
				t.Errorf("status = %d, want %d", rec.Code, http.StatusBadRequest)
			}
		})
	}
}

// The dev-only setup jobs: test-databases runs psql from the db image, dev-user and
// migrate-test run scripts from the api-dev image, and the API waits on them.
func TestAcceptsTheDevSetupJobs(t *testing.T) {
	cfg, repo := goodConfig(t)
	completed := map[string]any{"condition": "service_completed_successfully", "required": true}
	envFile := []any{map[string]any{"path": filepath.Join(repo, ".cloud/env/.env.dev"), "required": true}}
	services := cfg["services"].(map[string]any)
	services["test-databases"] = map[string]any{
		"image":      "postgres:18.6-alpine@sha256:77f585114c32fbca283dc835b0596f4e52b51b4c6662d7810b2f4084f60a1873",
		"restart":    "no",
		"entrypoint": []any{"/bin/sh", "-c", "createdb codeclarity_test"},
		"env_file":   envFile,
		"depends_on": map[string]any{
			"db": map[string]any{"condition": "service_healthy", "required": true},
		},
	}
	for name, script := range map[string]string{"dev-user": "create-user", "migrate-test": "migrate"} {
		services[name] = map[string]any{
			"image":       "codeclarityce/api-dev:latest",
			"restart":     "no",
			"entrypoint":  []any{"node_modules/.bin/ts-node", "-r", "tsconfig-paths/register", "src/scripts/" + script + ".ts"},
			"env_file":    envFile,
			"environment": map[string]any{"PG_DB_HOST": "db", "PG_DB_PORT": "5432", "PG_DB_NAME_SUFFIX": "_test"},
			"build": map[string]any{
				"context": filepath.Join(repo, "api"), "dockerfile": ".cloud/docker/Dockerfile", "target": "api-dev",
			},
			"depends_on": map[string]any{"test-databases": completed},
			"volumes": []any{
				map[string]any{"type": "bind", "source": filepath.Join(repo, "api"), "target": "/app"},
				map[string]any{"type": "volume", "source": "api_node_modules", "target": "/app/node_modules", "volume": map[string]any{}},
			},
		}
	}
	svc(cfg, "api")["depends_on"] = map[string]any{"dev-user": completed, "migrate-test": completed}
	cfg["volumes"].(map[string]any)["api_node_modules"] = map[string]any{"name": "codeclarity-dev_api_node_modules"}
	if found := run(t, cfg, repo); len(found) != 0 {
		t.Fatalf("expected no violations, got %v", found)
	}
}

// make up runs every setup job, so there is no separate seed command.
func TestSeedIsNotACommand(t *testing.T) {
	rec := httptest.NewRecorder()
	(&broker{}).handle(rec, httptest.NewRequest(http.MethodPost, "/seed", nil))
	if rec.Code != http.StatusNotFound {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusNotFound)
	}
}

// reset wipes every volume, so it runs only with confirm=reset, and no other command takes confirm.
func TestResetNeedsItsConfirmation(t *testing.T) {
	cases := []string{
		"/reset",
		"/reset?confirm=",
		"/reset?confirm=yes",
		"/reset?confirm=RESET",
		"/reset?confirm=reset&service=api",
		"/up?confirm=reset",
		"/down?confirm=reset",
	}
	for _, target := range cases {
		t.Run(target, func(t *testing.T) {
			rec := httptest.NewRecorder()
			(&broker{}).handle(rec, httptest.NewRequest(http.MethodPost, target, nil))
			if rec.Code != http.StatusBadRequest {
				t.Errorf("status = %d, want %d", rec.Code, http.StatusBadRequest)
			}
			if strings.Contains(rec.Body.String(), exitMarker) {
				t.Errorf("a refused reset ran something: %q", rec.Body.String())
			}
			name := strings.TrimPrefix(strings.SplitN(target, "?", 2)[0], "/")
			if !strings.Contains(target, "service=") && !strings.HasPrefix(rec.Body.String(), name+" ") {
				t.Errorf("the refusal does not name %s: %q", name, rec.Body.String())
			}
		})
	}
}

func TestResetRemovesTheStackVolumes(t *testing.T) {
	if got, want := strings.Join(resetDownArgs(), " "), "compose -p codeclarity-dev down -v"; got != want {
		t.Errorf("resetDownArgs() = %q, want %q", got, want)
	}
}
