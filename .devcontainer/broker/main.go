// Broker runs a fixed set of Docker Compose commands for the agent, on its private daemon.
package main

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	log "github.com/sirupsen/logrus"
)

const (
	repoRoot     = "/workspaces/codeclarity-dev"
	dockerHost   = "unix:///run/dockerd/docker.sock"
	listenSocket = "/run/codeclarity-broker/broker.sock"
	resolvedPath = "/var/lib/broker/resolved.json"
	projectName  = "codeclarity-dev"
	exitMarker   = "__BROKER_EXIT__"
)

// The dev stack's Compose file list, relative to the repo root, read on every request.
const composeFilesList = ".cloud/docker/compose-files.txt"

// Databases with migrations, in the order they run.
var migrated = []string{"codeclarity", "knowledge", "plugins", "config"}

var serviceName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]*$`)

func validServiceName(name string) bool {
	return serviceName.MatchString(name)
}

type broker struct {
	mu sync.Mutex
}

// command describes one allowed operation.
type command struct {
	run         func(b *broker, w io.Writer, service string) int
	takes       bool
	needService bool
	// runWaived replaces run for a command that takes a gate waiver, given as environment.
	runWaived func(b *broker, w io.Writer, waiver []string) int
	// confirmed commands run only when the request carries confirm=<command name>.
	confirmed bool
}

var commands = map[string]command{
	"up":               {run: (*broker).up, takes: true},
	"build":            {run: (*broker).build, takes: true},
	"restart":          {run: (*broker).restart, takes: true, needService: true},
	"logs":             {run: (*broker).logs, takes: true, needService: true},
	"pull":             {run: (*broker).pull},
	"down":             {run: (*broker).down},
	"ps":               {run: (*broker).ps},
	"reset":            {run: (*broker).reset, confirmed: true},
	"migrate":          {run: (*broker).migrate, takes: true},
	"knowledge-osv":    {run: (*broker).knowledgeOSV},
	"knowledge-update": {run: (*broker).knowledgeUpdate},
	"dump-knowledge":   {runWaived: (*broker).dumpKnowledge},
	"root-lockfile":    {run: (*broker).rootLockfile},
}

func main() {
	log.SetFormatter(&log.JSONFormatter{})

	if err := os.MkdirAll(filepath.Dir(listenSocket), 0o755); err != nil {
		log.WithError(err).Fatal("cannot create socket directory")
	}
	_ = os.Remove(listenSocket)
	listener, err := net.Listen("unix", listenSocket)
	if err != nil {
		log.WithError(err).Fatal("cannot listen")
	}
	// Only the devcontainer shares this volume, and it runs as a non-root user.
	if err := os.Chmod(listenSocket, 0o666); err != nil {
		log.WithError(err).Fatal("cannot open socket permissions")
	}

	log.Info("broker ready")
	b := &broker{}
	if err := http.Serve(listener, http.HandlerFunc(b.handle)); err != nil {
		log.WithError(err).Fatal("server stopped")
	}
}

func (b *broker) handle(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimPrefix(r.URL.Path, "/")
	service := r.URL.Query().Get("service")
	entry := log.WithFields(log.Fields{"command": name, "service": service})

	cmd, ok := commands[name]
	if r.Method != http.MethodPost || !ok {
		entry.Warn("rejected unknown command")
		http.Error(w, "unknown command", http.StatusNotFound)
		return
	}
	if (service != "" && (!cmd.takes || !validServiceName(service))) || (cmd.needService && service == "") {
		entry.Warn("rejected bad service argument")
		http.Error(w, "bad service argument", http.StatusBadRequest)
		return
	}
	if confirm := r.URL.Query().Get("confirm"); (cmd.confirmed && confirm != name) || (!cmd.confirmed && confirm != "") {
		entry.Warn("rejected a missing or unexpected confirmation")
		msg := name + " takes no confirm"
		if cmd.confirmed {
			msg = fmt.Sprintf("%s needs confirm=%s (make %s CONFIRM=%s)", name, name, name, name)
		}
		http.Error(w, msg, http.StatusBadRequest)
		return
	}
	waive, reason := r.URL.Query().Get("waive"), r.URL.Query().Get("reason")
	if cmd.runWaived == nil && (waive != "" || reason != "") {
		entry.Warn("rejected a waiver on a command without a gate")
		http.Error(w, "this command takes no waiver", http.StatusBadRequest)
		return
	}
	waiver, err := gateWaiverEnv(waive, reason)
	if err != nil {
		entry.WithError(err).Warn("rejected bad waiver")
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	term, err := termSizeFrom(r.URL.Query())
	if err != nil {
		entry.WithError(err).Warn("rejected bad terminal size")
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	// One operation at a time.
	b.mu.Lock()
	defer b.mu.Unlock()

	out := &flushWriter{w: w, term: term}
	start := time.Now()
	var code int
	if cmd.runWaived != nil {
		code = cmd.runWaived(b, out, waiver)
	} else {
		code = cmd.run(b, out, service)
	}
	out.endLine()
	fmt.Fprintf(out, "%s %d\n", exitMarker, code)
	entry.WithFields(log.Fields{"exit": code, "seconds": int(time.Since(start).Seconds())}).Info("command finished")
}

// flushWriter streams output; once the client is gone it discards output so the command still finishes.
type flushWriter struct {
	w    http.ResponseWriter
	gone bool
	// term is the client's terminal size; nil when the client is not on a terminal.
	term *termSize
	// midLine is true when the last byte written was not a newline.
	midLine bool
}

// endLine starts a new line if output stopped mid-line, so the exit marker begins a line.
func (f *flushWriter) endLine() {
	if f.midLine {
		_, _ = f.Write([]byte("\n"))
	}
}

func (f *flushWriter) Write(p []byte) (int, error) {
	if len(p) > 0 {
		f.midLine = p[len(p)-1] != '\n'
	}
	if f.gone {
		return len(p), nil
	}
	if _, err := f.w.Write(p); err != nil {
		f.gone = true
		log.WithError(err).Warn("client left, discarding output")
		return len(p), nil
	}
	if flusher, ok := f.w.(http.Flusher); ok {
		flusher.Flush()
	}
	return len(p), nil
}

func docker(w io.Writer, args ...string) int {
	return dockerIO(w, nil, w, args...)
}

// dockerIO runs docker with its own stdin and stdout; stderr and broker errors go to w.
func dockerIO(w io.Writer, stdin io.Reader, stdout io.Writer, args ...string) int {
	return dockerEnv(w, nil, stdin, stdout, args...)
}

// dockerEnv is dockerIO with extra environment for the docker process, kept out of argv.
func dockerEnv(w io.Writer, env []string, stdin io.Reader, stdout io.Writer, args ...string) int {
	cmd := exec.Command("docker", args...)
	cmd.Env = append(append(os.Environ(), "DOCKER_HOST="+dockerHost), env...)
	if size := terminal(w); size != nil && stdin == nil && stdout == w {
		cmd.Env = append(cmd.Env, "TERM=xterm-256color")
		return runInPTY(cmd, w, *size)
	}
	cmd.Stdin = stdin
	cmd.Stdout = stdout
	cmd.Stderr = w
	if err := cmd.Run(); err != nil {
		if exit, ok := err.(*exec.ExitError); ok {
			return exit.ExitCode()
		}
		fmt.Fprintf(w, "broker: cannot run docker: %v\n", err)
		return 1
	}
	return 0
}

// resolve renders the Compose files, validates the result and saves what passed.
func resolve(w io.Writer) bool {
	files, err := composeFileArgs(repoRoot)
	if err != nil {
		fmt.Fprintf(w, "broker: %v\n", err)
		return false
	}
	args := append(append([]string{"compose"}, files...), "config", "--format", "json")

	var stdout, stderr bytes.Buffer
	cmd := exec.Command("docker", args...)
	cmd.Env = append(os.Environ(), "DOCKER_HOST="+dockerHost)
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		fmt.Fprintf(w, "broker: compose config failed: %v\n%s", err, stderr.String())
		return false
	}

	found, err := validate(stdout.Bytes(), repoRoot)
	if err != nil {
		fmt.Fprintf(w, "broker: %v\n", err)
		return false
	}
	if len(found) > 0 {
		fmt.Fprintln(w, "broker: rejected, nothing was started:")
		for _, v := range found {
			fmt.Fprintf(w, "  %s\n", v)
			log.WithFields(log.Fields{"service": v.Service, "key": v.Key}).Warn("policy violation")
		}
		return false
	}
	if err := os.WriteFile(resolvedPath, stdout.Bytes(), 0o600); err != nil {
		fmt.Fprintf(w, "broker: cannot save resolved config: %v\n", err)
		return false
	}
	return true
}

// composeFileArgs reads the list under root and returns "-f <file>" pairs, skipping blanks and # comments.
func composeFileArgs(root string) ([]string, error) {
	raw, err := os.ReadFile(filepath.Join(root, composeFilesList))
	if err != nil {
		return nil, fmt.Errorf("cannot read the compose file list: %w", err)
	}
	var args []string
	for _, line := range strings.Split(string(raw), "\n") {
		f := strings.TrimSpace(line)
		if f == "" || strings.HasPrefix(f, "#") {
			continue
		}
		if !filepath.IsLocal(f) {
			return nil, fmt.Errorf("compose file list: %q is not a path inside the repo", f)
		}
		args = append(args, "-f", filepath.Join(root, f))
	}
	if len(args) == 0 {
		return nil, fmt.Errorf("compose file list %s names no files", composeFilesList)
	}
	return args, nil
}

func withService(args []string, service string) []string {
	if service != "" {
		return append(args, service)
	}
	return args
}

func resolved(args ...string) []string {
	return append([]string{"compose", "-f", resolvedPath}, args...)
}

func project(args ...string) []string {
	return append([]string{"compose", "-p", projectName}, args...)
}

func prepare(w io.Writer) bool {
	if err := ensureCerts(filepath.Join(repoRoot, ".cloud/docker/certs/rabbitmq")); err != nil {
		fmt.Fprintf(w, "broker: cannot create RabbitMQ certs: %v\n", err)
		return false
	}
	return docker(w, "volume", "create", "pnpm-store") == 0
}

func (b *broker) up(w io.Writer, service string) int {
	if !prepare(w) || !resolve(w) {
		return 1
	}
	return docker(w, withService(resolved("up", "-d"), service)...)
}

func (b *broker) build(w io.Writer, service string) int {
	if !resolve(w) {
		return 1
	}
	return docker(w, withService(resolved("build"), service)...)
}

func (b *broker) pull(w io.Writer, _ string) int {
	if !resolve(w) {
		return 1
	}
	return docker(w, resolved("pull")...)
}

func (b *broker) restart(w io.Writer, service string) int {
	if !resolve(w) {
		return 1
	}
	return docker(w, resolved("restart", service)...)
}

func (b *broker) down(w io.Writer, _ string) int {
	return docker(w, project("down")...)
}

func (b *broker) ps(w io.Writer, _ string) int {
	return docker(w, project("ps", "--all")...)
}

func (b *broker) logs(w io.Writer, service string) int {
	return docker(w, project(logsArgs(terminal(w) != nil, service)...)...)
}

// logsArgs shows the last lines of a service's logs, in colour only on a terminal.
func logsArgs(colour bool, service string) []string {
	args := []string{"logs"}
	if !colour {
		args = append(args, "--no-color")
	}
	return append(args, "--tail", "500", service)
}

// terminal returns the client's terminal size when w streams to a client on a terminal.
func terminal(w io.Writer) *termSize {
	if f, ok := w.(*flushWriter); ok {
		return f.term
	}
	return nil
}

// maxTermSide bounds the rows and columns a client may ask for.
const maxTermSide = 1000

// termSizeFrom reads tty, rows and cols from a request; nil means plain output.
func termSizeFrom(q url.Values) (*termSize, error) {
	tty, rows, cols := q.Get("tty"), q.Get("rows"), q.Get("cols")
	if tty == "" {
		if rows != "" || cols != "" {
			return nil, fmt.Errorf("rows and cols need tty=1")
		}
		return nil, nil
	}
	if tty != "1" {
		return nil, fmt.Errorf("tty must be 1")
	}
	r, errR := strconv.Atoi(rows)
	c, errC := strconv.Atoi(cols)
	if errR != nil || errC != nil || r < 1 || c < 1 || r > maxTermSide || c > maxTermSide {
		return nil, fmt.Errorf("tty=1 needs rows and cols from 1 to %d", maxTermSide)
	}
	return &termSize{rows: uint16(r), cols: uint16(c)}, nil
}

func waitForDB(w io.Writer) bool {
	for i := 0; i < 60; i++ {
		if docker(io.Discard, resolved("exec", "-T", "db", "pg_isready", "-U", "postgres")...) == 0 {
			return true
		}
		time.Sleep(2 * time.Second)
	}
	fmt.Fprintln(w, "broker: database did not become ready")
	return false
}

// migrate applies pending migrations without touching existing data.
func (b *broker) migrate(w io.Writer, db string) int {
	targets, ok := migrationTargets(db)
	if !ok {
		fmt.Fprintf(w, "broker: unknown database %q, expected one of %s\n", db, strings.Join(migrated, ", "))
		return 1
	}
	if !resolve(w) || !waitForDB(w) {
		return 1
	}
	fmt.Fprintf(w, "broker: migrating %s\n", strings.Join(targets, ", "))
	code := docker(w, resolved(migrateArgs(targets...)...)...)
	if code != 0 {
		fmt.Fprintf(w, "broker: the migrate job exited %d\n", code)
	}
	return code
}

// knowledgeOSV refreshes OSV advisories using the stack's own database settings.
func (b *broker) knowledgeOSV(w io.Writer, _ string) int {
	if !resolve(w) || !waitForDB(w) {
		return 1
	}
	return docker(w, resolved(knowledgeOSVArgs()...)...)
}

// knowledgeArgs runs a knowledge action, with extra env, in a Go service container that has the backend source.
func knowledgeArgs(env []string, action ...string) []string {
	args := []string{"exec", "-T", "-w", "/codeclarity/services/knowledge"}
	for _, e := range env {
		args = append(args, "-e", e)
	}
	args = append(args, "service-package-follower", "go", "run", ".", "-knowledge", "-action")
	return append(args, action...)
}

// knowledgeOSVArgs runs the OSV update.
func knowledgeOSVArgs() []string {
	return knowledgeArgs(nil, "update-osv")
}

// knowledgeUpdate runs the full knowledge update, which needs the NVD key and takes hours.
func (b *broker) knowledgeUpdate(w io.Writer, _ string) int {
	ready := func() bool { return resolve(w) && waitForDB(w) }
	run := func(env, args []string) int { return dockerEnv(w, env, nil, w, resolved(args...)...) }
	return updateKnowledge(w, filepath.Join(repoRoot, secretsFile), ready, run)
}

// secretsFile holds developer secrets; it is gitignored and read only when a command needs it.
const secretsFile = ".cloud/env/.env.secrets"

// updateKnowledge runs the full knowledge update with the NVD key from path, passed only in docker's environment.
func updateKnowledge(w io.Writer, path string, ready func() bool, run func(env, args []string) int) int {
	raw, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintf(w, "broker: cannot read %s; copy %s.example and set NVD_API_KEY\n", secretsFile, secretsFile)
		return 1
	}
	key := envValue(raw, "NVD_API_KEY")
	if key == "" || key == "!ChangeMe!" {
		fmt.Fprintf(w, "broker: NVD_API_KEY is not set in %s\n", secretsFile)
		return 1
	}
	if !ready() {
		return 1
	}
	return run([]string{"NVD_API_KEY=" + key}, knowledgeUpdateArgs())
}

// knowledgeUpdateArgs runs the full update; -e names the key so its value stays out of argv.
func knowledgeUpdateArgs() []string {
	return knowledgeArgs([]string{"NVD_API_KEY"}, "update")
}

// envValue returns name's value from env file content, without surrounding quotes.
func envValue(raw []byte, name string) string {
	value := ""
	for _, line := range strings.Split(string(raw), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if ok && strings.TrimSpace(k) == name {
			v = strings.TrimSpace(v)
			if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
				v = v[1 : len(v)-1]
			}
			value = v
		}
	}
	return value
}

// dumpKnowledgeScript dumps knowledge and config with a manifest; it runs inside the db container.
const dumpKnowledgeScript = ".cloud/scripts/dump-knowledge-in-db.sh"

// dumpKnowledge dumps knowledge and config only when the completeness gate passes,
// with any waived checks recorded in the gate report.
func (b *broker) dumpKnowledge(w io.Writer, waiver []string) int {
	script, err := os.ReadFile(filepath.Join(repoRoot, dumpKnowledgeScript))
	if err != nil {
		fmt.Fprintf(w, "broker: cannot read the dump script: %v\n", err)
		return 1
	}
	if !resolve(w) || !waitForDB(w) {
		return 1
	}
	env, err := expectedMigrationsEnv(filepath.Join(repoRoot, apiMigrationsDir))
	if err != nil {
		fmt.Fprintf(w, "broker: warning, the gate falls back to its own migration list: %v\n", err)
	}
	env = append(env, waiver...)
	gate := func(stdout io.Writer) int {
		return dockerIO(w, nil, stdout, resolved(knowledgeGateArgs(env)...)...)
	}
	dump := func(stdin io.Reader) int {
		return dockerIO(w, stdin, w, resolved(dumpKnowledgeArgs(string(script))...)...)
	}
	return gatedDump(w, gate, dump)
}

// gatedDump runs the gate, shows its report, and hands the report to the dump only if it passed.
func gatedDump(w io.Writer, gate func(stdout io.Writer) int, dump func(stdin io.Reader) int) int {
	fmt.Fprintln(w, "broker: running the knowledge completeness gate")
	var report bytes.Buffer
	code := gate(&report)
	_, _ = w.Write(report.Bytes())
	if code != 0 {
		fmt.Fprintf(w, "broker: the completeness gate failed (exit %d), nothing was dumped\n", code)
		return code
	}
	return dump(&report)
}

// waivedChecks is a comma-separated list of <source>.<check> or <source>.* gate check patterns.
var waivedChecks = regexp.MustCompile(`^[a-z_]+\.([a-z_]+|\*)(,[a-z_]+\.([a-z_]+|\*))*$`)

// maxWaiverReason bounds the reason recorded in the gate report.
const maxWaiverReason = 300

// gateWaiverEnv checks a waiver from make's WAIVE and REASON and returns it as the gate's environment.
// The gate itself refuses checks that cannot be waived.
func gateWaiverEnv(waive, reason string) ([]string, error) {
	if waive == "" && reason == "" {
		return nil, nil
	}
	if !waivedChecks.MatchString(waive) {
		return nil, fmt.Errorf("WAIVE must list <source>.<check> or <source>.* patterns, got %q", waive)
	}
	reason = strings.TrimSpace(reason)
	if reason == "" || len(reason) > maxWaiverReason || strings.IndexFunc(reason, unicode.IsControl) >= 0 {
		return nil, fmt.Errorf("REASON must be one line of at most %d characters", maxWaiverReason)
	}
	return []string{"KNOWLEDGE_GATE_WAIVE=" + waive, "KNOWLEDGE_GATE_WAIVE_REASON=" + reason}, nil
}

// knowledgeGateArgs runs the read-only completeness gate; its JSON report is on stdout.
func knowledgeGateArgs(env []string) []string {
	return knowledgeArgs(env, "validate", "-read-only")
}

// apiMigrationsDir holds the API's TypeORM migrations, one folder per database.
const apiMigrationsDir = "api/src/migrations"

var migrationClass = regexp.MustCompile(`export class (\w+)`)

// expectedMigrationsEnv tells the gate to expect the knowledge and config migrations in dir.
func expectedMigrationsEnv(dir string) ([]string, error) {
	var env []string
	for _, db := range []string{"knowledge", "config"} {
		files, err := filepath.Glob(filepath.Join(dir, db, "*.ts"))
		if err != nil {
			return nil, err
		}
		// File names start with the timestamp, so sorting puts them oldest first.
		slices.Sort(files)
		var names []string
		for _, file := range files {
			source, err := os.ReadFile(file)
			if err != nil {
				return nil, err
			}
			if match := migrationClass.FindSubmatch(source); match != nil {
				names = append(names, string(match[1]))
			}
		}
		if len(names) == 0 {
			return nil, fmt.Errorf("no %s migrations in %s", db, dir)
		}
		env = append(env, "KNOWLEDGE_EXPECTED_MIGRATIONS_"+strings.ToUpper(db)+"="+strings.Join(names, ","))
	}
	return env, nil
}

// dumpKnowledgeArgs runs the dump script in the db container, which writes to deployment/dump.
func dumpKnowledgeArgs(script string) []string {
	return []string{"exec", "-T", "db", "sh", "-c", script, "dump-knowledge"}
}

// migrationTargets returns the databases to migrate; no name means all of them.
func migrationTargets(db string) ([]string, bool) {
	if db == "" {
		return migrated, true
	}
	if slices.Contains(migrated, db) {
		return []string{db}, true
	}
	return nil, false
}

// migrateArgs runs the one-shot migrate job, which talks straight to Postgres.
func migrateArgs(dbs ...string) []string {
	return append([]string{"run", "--rm", "migrate"}, dbs...)
}

// reset wipes the stack's containers and volumes, then sets it up again with up.
func (b *broker) reset(w io.Writer, _ string) int {
	if code := docker(w, resetDownArgs()...); code != 0 {
		return code
	}
	return b.up(w, "")
}

// resetDownArgs removes the stack with its named volumes; the external pnpm store stays.
func resetDownArgs() []string {
	return project("down", "-v")
}
