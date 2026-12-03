// agentkey: an agent's keys, held by a per-user service that signs JWS and HTTP messages under a
// policy per key, with protocol modules (AAuth today) on top. agentkeyd is `agentkey serve`.
//
//	agentkey serve | start | stop | status [ID]
//	agentkey identity create|list|show ID
//	agentkey key create ID NAME --purpose oauth-client|dpop|raw [--alg ES256|Ed25519] [policy flags]
//	agentkey key list ID | key delete ID NAME
//	agentkey aauth enroll ID --provider URL --code CODE [--name NAME] [--alg Ed25519|ES256]
//	agentkey aauth import ID DIR            (a durable.key + enrollment.json folder)
//	agentkey aauth rekey ID --code CODE [--store auto|secure-enclave|file]
//	agentkey aauth servers ID [list|add|remove|set] [URL...]
//	agentkey oauth assertion ID [--key K] [--issuer I] | oauth jwks ID [--key K]
//	agentkey oauth set ID KEY [--client-id ID] [--issuer I]... [--max-lifetime D]
//	agentkey grant ID --client NAME [--scope S]... [--out FILE]
//	agentkey revoke ID --client NAME
//	agentkey retire ID [--yes]
package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/shashimalcse/agentkey/internal/core"
	"github.com/shashimalcse/agentkey/internal/identity"
	"github.com/shashimalcse/agentkey/internal/jose"
	"github.com/shashimalcse/agentkey/internal/keystore"
	"github.com/shashimalcse/agentkey/internal/modules/aauth"
	"github.com/shashimalcse/agentkey/internal/modules/oauth"
	"github.com/shashimalcse/agentkey/internal/paths"
	"github.com/shashimalcse/agentkey/internal/server"
)

const durableKeyName = "aauth-durable"

type usageError string

func (e usageError) Error() string { return string(e) }

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "agentkey:", err)
		var u usageError
		if errors.As(err, &u) {
			os.Exit(2)
		}
		os.Exit(1)
	}
}

func run(args []string, out io.Writer) error {
	if len(args) == 0 {
		return usageError("usage: agentkey serve|start|stop|status|identity|key|aauth|oauth|grant|revoke|retire|version")
	}
	data, err := paths.DataDir()
	if err != nil {
		return err
	}
	c := &cli{data: data, ids: paths.Identities(data), out: out}
	switch args[0] {
	case "serve":
		return c.serve()
	case "start":
		return c.start()
	case "stop":
		return c.stop()
	case "status":
		return c.status(args[1:])
	case "identity":
		return c.identity(args[1:])
	case "key":
		return c.key(args[1:])
	case "oauth":
		return c.oauth(args[1:])
	case "aauth":
		return c.aauth(args[1:])
	case "grant":
		return c.grant(args[1:])
	case "revoke":
		return c.revoke(args[1:])
	case "retire":
		return c.retire(args[1:])
	case "version":
		fmt.Fprintln(out, "agentkey", server.Version)
		return nil
	default:
		return usageError("unknown command " + args[0])
	}
}

type cli struct {
	data, ids string
	out       io.Writer
}

func (c *cli) say(format string, a ...any) { fmt.Fprintf(c.out, format+"\n", a...) }

// parse lets flags and positional arguments mix ("enroll my-agent --code X").
func parse(fs *flag.FlagSet, args []string) ([]string, error) {
	fs.SetOutput(io.Discard)
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, usageError(err.Error())
		}
		if fs.NArg() == 0 {
			return pos, nil
		}
		pos = append(pos, fs.Arg(0))
		args = fs.Args()[1:]
	}
}

func want(pos []string, n int, usage string) error {
	if len(pos) != n {
		return usageError("usage: agentkey " + usage)
	}
	return nil
}

// --- daemon -------------------------------------------------------------------------------------

func (c *cli) serve() error {
	if err := os.MkdirAll(c.data, 0o700); err != nil {
		return err
	}
	logger := log.New(os.Stderr, "", log.LstdFlags)
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return err
	}
	admin := "akadmin_" + hex.EncodeToString(raw)
	sock := paths.Socket(c.data)
	l, err := server.Listen(sock)
	if err != nil {
		return err
	}
	if err := identity.WritePrivate(paths.AdminToken(c.data), []byte(admin)); err != nil {
		return err
	}
	if err := identity.WritePrivate(paths.PIDFile(c.data), []byte(strconv.Itoa(os.Getpid()))); err != nil {
		return err
	}
	cr := core.New(c.ids)
	srv := &server.Server{Core: cr, AAuth: aauth.New(cr), OAuth: oauth.New(cr), AdminToken: admin, Logger: logger}
	hs := &http.Server{Handler: srv.Handler(), ConnContext: server.ConnContext, ReadHeaderTimeout: 10 * time.Second}
	done := make(chan os.Signal, 1)
	signal.Notify(done, syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
	go func() {
		<-done
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = hs.Shutdown(ctx)
	}()
	logger.Printf("agentkeyd %s on %s (data %s)", server.Version, sock, c.data)
	err = hs.Serve(l)
	os.Remove(sock)
	os.Remove(paths.PIDFile(c.data))
	os.Remove(paths.AdminToken(c.data))
	logger.Printf("stopped")
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func (c *cli) answers() bool {
	conn, err := net.DialTimeout("unix", paths.Socket(c.data), time.Second)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

func (c *cli) pid() int {
	data, err := os.ReadFile(paths.PIDFile(c.data))
	if err != nil {
		return 0
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || syscall.Kill(pid, 0) != nil {
		return 0
	}
	return pid
}

// start starts agentkeyd in the background. A running agentkeyd older than this agentkey (after an
// upgrade) is restarted on this version.
func (c *cli) start() error {
	if c.answers() {
		v := c.daemonVersion()
		if v == "" || !olderVersion(v, server.Version) {
			c.say("agentkeyd %s is already running (pid %d)", v, c.pid())
			return nil
		}
		c.say("Restarting agentkeyd %s on %s", v, server.Version)
		if err := c.stop(); err != nil {
			return err
		}
	}
	if err := os.MkdirAll(c.data, 0o700); err != nil {
		return err
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	logf, err := os.OpenFile(paths.Log(c.data), os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer logf.Close()
	cmd := exec.Command(self, "serve")
	cmd.Stdout, cmd.Stderr, cmd.Stdin = logf, logf, nil
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true} // outlives the caller
	if err := cmd.Start(); err != nil {
		return err
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case err := <-exited:
			return fmt.Errorf("agentkeyd exited (%v); see %s", err, paths.Log(c.data))
		default:
		}
		if c.answers() {
			c.say("Started agentkeyd (pid %d) on %s", cmd.Process.Pid, paths.Socket(c.data))
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return fmt.Errorf("agentkeyd did not start within 10s; see %s", paths.Log(c.data))
}

// daemonVersion asks the running agentkeyd for its version ("" if it doesn't answer).
func (c *cli) daemonVersion() string {
	hc := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", paths.Socket(c.data))
		},
	}}
	res, err := hc.Get("http://agentkey/v1/health")
	if err != nil {
		return ""
	}
	defer res.Body.Close()
	var h struct {
		Version string `json:"version"`
	}
	if json.NewDecoder(io.LimitReader(res.Body, 4096)).Decode(&h) != nil {
		return ""
	}
	return h.Version
}

// olderVersion reports whether version a (X.Y.Z) is older than b. Unparsable versions are never
// older, so a daemon whose version can't be read is left running.
func olderVersion(a, b string) bool {
	pa, oka := parseVersion(a)
	pb, okb := parseVersion(b)
	if !oka || !okb {
		return false
	}
	for i := range pa {
		if pa[i] != pb[i] {
			return pa[i] < pb[i]
		}
	}
	return false
}

func parseVersion(v string) ([3]int, bool) {
	var p [3]int
	parts := strings.Split(strings.TrimPrefix(v, "v"), ".")
	if len(parts) != 3 {
		return p, false
	}
	for i, s := range parts {
		n, err := strconv.Atoi(s)
		if err != nil || n < 0 {
			return p, false
		}
		p[i] = n
	}
	return p, true
}

func (c *cli) stop() error {
	pid := c.pid()
	if pid == 0 {
		if c.answers() {
			return errors.New("a daemon answers on the socket but the pid file names no live process: stop it by hand")
		}
		c.say("agentkeyd is not running")
		return nil
	}
	if err := syscall.Kill(pid, syscall.SIGTERM); err != nil {
		return err
	}
	for i := 0; i < 100; i++ {
		if c.pid() == 0 && !c.answers() {
			c.say("Stopped agentkeyd (pid %d)", pid)
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return fmt.Errorf("agentkeyd (pid %d) did not stop within 10s", pid)
}

// --- status ---------------------------------------------------------------------------------------

func (c *cli) status(args []string) error {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "machine-readable output")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	running := c.answers()
	names := pos
	if len(names) == 0 {
		if names, err = identity.List(c.ids); err != nil {
			return err
		}
	}
	report := map[string]any{"data_dir": c.data, "socket": paths.Socket(c.data), "running": running, "pid": c.pid()}
	var ids []map[string]any
	problem := false
	for _, name := range names {
		id, err := identity.Load(c.ids, name)
		if err != nil {
			return err
		}
		ids = append(ids, c.describe(id, running))
		if id.AAuth == nil || id.AAuth.Agent == "" {
			problem = true
		}
	}
	report["identities"] = ids
	if *asJSON {
		enc := json.NewEncoder(c.out)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			return err
		}
	} else {
		c.printStatus(report)
	}
	if len(pos) > 0 && problem {
		return errors.New("identity is not enrolled with an AAuth provider")
	}
	return nil
}

func (c *cli) describe(id *identity.Identity, running bool) map[string]any {
	d := map[string]any{"name": id.Name, "dir": id.Dir()}
	keys := map[string]any{}
	for name, k := range id.Keys {
		entry := map[string]any{"purpose": k.Purpose, "alg": k.Alg, "store": k.Store, "hardware": k.Hardware}
		if j, err := jose.JWKFrom(k.PublicJWK); err == nil {
			entry["thumbprint_urn"] = j.JKTURN()
		}
		keys[name] = entry
	}
	d["keys"] = keys
	if clients, err := id.Clients(); err == nil {
		names := make([]string, 0, len(clients))
		for n := range clients {
			names = append(names, n)
		}
		slices.Sort(names)
		d["clients"] = names
	}
	if a := id.AAuth; a != nil {
		aa := map[string]any{"provider": a.Provider, "agent": a.Agent, "durable_key": a.DurableKey, "servers": a.Servers}
		if running {
			if info, err := c.daemonIdentity(id.Name); err == nil {
				if inner, ok := info["aauth"].(map[string]any); ok {
					aa["token_expires_at"] = inner["token_expires_at"]
				}
			}
		}
		d["aauth"] = aa
	}
	return d
}

func (c *cli) printStatus(r map[string]any) {
	if r["running"].(bool) {
		c.say("agentkeyd   running (pid %v) on %s", r["pid"], r["socket"])
	} else {
		c.say("agentkeyd   not running (agentkey start; adapters start it on first use)")
	}
	ids, _ := r["identities"].([]map[string]any)
	if len(ids) == 0 {
		c.say("identities  none (agentkey aauth enroll ID --provider URL --code CODE)")
	}
	for _, d := range ids {
		c.say("")
		c.say("identity    %s   (%s)", d["name"], d["dir"])
		if a, ok := d["aauth"].(map[string]any); ok {
			c.say("  agent     %v via %v", a["agent"], a["provider"])
			if exp, ok := a["token_expires_at"].(float64); ok && exp > 0 {
				left := time.Until(time.Unix(int64(exp), 0)).Round(time.Minute)
				c.say("  token     expires %s (%s left)", time.Unix(int64(exp), 0).Format("2006-01-02 15:04:05"), left)
			} else if r["running"].(bool) {
				c.say("  token     none yet (fetched on first use)")
			}
			servers, _ := a["servers"].([]string)
			if len(servers) == 0 {
				c.say("  servers   none (agentkey aauth servers %s add URL)", d["name"])
			}
			for i, s := range servers {
				label := "  servers  "
				if i > 0 {
					label = "           "
				}
				c.say("%s %s", label, s)
			}
		} else {
			c.say("  aauth     not enrolled")
		}
		keys, _ := d["keys"].(map[string]any)
		for name, k := range keys {
			km := k.(map[string]any)
			note := ""
			if !km["hardware"].(bool) {
				note = "  (a file: it can be copied)"
			}
			c.say("  key       %s: %v %v in %v%s", name, km["purpose"], km["alg"], km["store"], note)
			if urn, ok := km["thumbprint_urn"]; ok {
				c.say("            %v", urn)
			}
		}
		clients, _ := d["clients"].([]string)
		c.say("  clients   %s", strings.Join(clients, ", "))
	}
}

func (c *cli) daemonIdentity(name string) (map[string]any, error) {
	token, err := os.ReadFile(paths.AdminToken(c.data))
	if err != nil {
		return nil, err
	}
	hc := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", paths.Socket(c.data))
		}}}
	req, _ := http.NewRequest("GET", "http://agentkeyd/v1/identities/"+name, nil)
	req.Header.Set("Authorization", "AgentKey "+strings.TrimSpace(string(token)))
	res, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	var out map[string]any
	if err := json.NewDecoder(res.Body).Decode(&out); err != nil {
		return nil, err
	}
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%v", out["error"])
	}
	return out, nil
}

// --- identity -------------------------------------------------------------------------------------

func (c *cli) identity(args []string) error {
	if len(args) == 0 {
		return usageError("usage: agentkey identity create|list|show ID")
	}
	switch args[0] {
	case "create":
		if err := want(args[1:], 1, "identity create ID"); err != nil {
			return err
		}
		id, err := identity.Create(c.ids, args[1])
		if err != nil {
			return err
		}
		c.say("Created identity %s in %s", id.Name, id.Dir())
		return nil
	case "list":
		names, err := identity.List(c.ids)
		if err != nil {
			return err
		}
		for _, n := range names {
			c.say("%s", n)
		}
		return nil
	case "show":
		return c.status(append(args[1:], "--json"))
	default:
		return usageError("usage: agentkey identity create|list|show ID")
	}
}

func (c *cli) loadOrCreate(name string) (*identity.Identity, error) {
	id, err := identity.Load(c.ids, name)
	if errors.Is(err, identity.ErrNotFound) {
		return identity.Create(c.ids, name)
	}
	return id, err
}

// --- aauth ----------------------------------------------------------------------------------------

func (c *cli) aauth(args []string) error {
	if len(args) == 0 {
		return usageError("usage: agentkey aauth enroll|import|rekey|servers ...")
	}
	switch args[0] {
	case "enroll":
		return c.enroll(args[1:])
	case "import":
		return c.importAAuth(args[1:])
	case "servers":
		return c.servers(args[1:])
	case "rekey":
		return c.rekey(args[1:])
	default:
		return usageError("usage: agentkey aauth enroll|import|rekey|servers ...")
	}
}

func (c *cli) enroll(args []string) error {
	fs := flag.NewFlagSet("enroll", flag.ContinueOnError)
	provider := fs.String("provider", "", "agent provider URL")
	code := fs.String("code", "", "one-time enrollment code")
	name := fs.String("name", "", "agent name (default: the identity's name)")
	ks := storeFlags(fs)
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if err := want(pos, 1, "aauth enroll ID --provider URL --code CODE [--name NAME] [--store auto|secure-enclave|file]"); err != nil {
		return err
	}
	if *provider == "" || *code == "" {
		return usageError("--provider and --code are required")
	}
	id, err := c.loadOrCreate(pos[0])
	if err != nil {
		return err
	}
	if id.AAuth != nil && id.AAuth.Agent != "" {
		return fmt.Errorf("identity %s is already enrolled as %s (retire it first)", id.Name, id.AAuth.Agent)
	}
	if id.Keys[durableKeyName] != nil {
		return fmt.Errorf("identity %s already has a %s key", id.Name, durableKeyName)
	}
	key, err := c.createKey(fs, ks, id.Dir(), durableKeyName)
	if err != nil {
		return err
	}
	agentName := *name
	if agentName == "" {
		agentName = id.Name
	}
	// The core signs the enrollment request only for the identity's own provider, so record the
	// provider and the key first; undo both if the provider refuses.
	c.setKey(id, durableKeyName, identity.PurposeAAuthDurable, key)
	id.AAuth = &identity.AAuth{Provider: *provider, DurableKey: durableKeyName}
	if err := id.Save(); err != nil {
		_ = keystore.Delete(key.URI)
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	agent, err := aauth.New(core.New(c.ids)).Enroll(ctx, id.Name, map[string]string{"enroll_code": *code, "name": agentName})
	if err != nil {
		_ = keystore.Delete(key.URI) // the provider never accepted this key: don't keep it
		delete(id.Keys, durableKeyName)
		id.AAuth = nil
		_ = id.Save()
		return fmt.Errorf("enrollment refused: %w", err)
	}
	id.AAuth.Agent = agent
	if err := id.Save(); err != nil {
		return err
	}
	j, _ := jose.JWKFrom(key.PublicJWK)
	c.say("Enrolled identity %s as %s with %s", id.Name, agent, *provider)
	c.say("Durable key %s (%s, %s)", j.JKTURN(), key.Alg, key.Store)
	c.say("Next: agentkey aauth servers %s add URL; agentkey grant %s --client NAME", id.Name, id.Name)
	return nil
}

func (c *cli) setKey(id *identity.Identity, name, purpose string, key *keystore.Created) {
	id.Keys[name] = &identity.Key{Purpose: purpose, URI: key.URI, Alg: key.Alg, Store: key.Store,
		Hardware: key.Hardware, PublicJWK: key.PublicJWK, Created: time.Now().UTC().Truncate(time.Second)}
}

// keyStoreFlags are --store, --alg and --user-presence.
type keyStoreFlags struct {
	store, alg   *string
	userPresence *bool
}

func storeFlags(fs *flag.FlagSet) keyStoreFlags {
	return keyStoreFlags{
		store:        fs.String("store", "auto", "auto, secure-enclave or file"),
		alg:          fs.String("alg", "", "ES256 or Ed25519 (secure-enclave: ES256 only; file default: Ed25519)"),
		userPresence: fs.Bool("user-presence", false, "secure-enclave: ask for Touch ID on every signature"),
	}
}

// createKey makes a key in the chosen store. auto picks the Secure Enclave when it is available
// and the algorithm allows it, else a file, and says which and why.
func (c *cli) createKey(fs *flag.FlagSet, f keyStoreFlags, dir, name string) (*keystore.Created, error) {
	return c.createKeyDefault(fs, f, dir, name, keystore.AlgEd25519)
}

// createKeyDefault is createKey with the algorithm a file key gets when --alg isn't given.
func (c *cli) createKeyDefault(fs *flag.FlagSet, f keyStoreFlags, dir, name, fileAlg string) (*keystore.Created, error) {
	store, alg := *f.store, *f.alg
	switch store {
	case "auto":
		ok, why := keystore.SEAvailable()
		switch {
		case ok && (alg == "" || alg == keystore.AlgES256):
			store = keystore.StoreSecureEnclave
		case ok:
			store, why = keystore.StoreFile, "--alg "+alg+" (the Secure Enclave holds only ES256 keys)"
			fallthrough
		default:
			store = keystore.StoreFile
			c.say("Using a file key: %s", why)
		}
	case keystore.StoreSecureEnclave:
		if ok, why := keystore.SEAvailable(); !ok {
			return nil, errors.New("no Secure Enclave key: " + why)
		}
		if alg != "" && alg != keystore.AlgES256 {
			return nil, usageError("the Secure Enclave holds only ES256 keys")
		}
	case keystore.StoreFile:
	default:
		return nil, usageError("--store must be auto, secure-enclave or file")
	}
	if store == keystore.StoreSecureEnclave {
		return keystore.CreateSE(dir, name, *f.userPresence)
	}
	if *f.userPresence {
		return nil, usageError("--user-presence needs a Secure Enclave key")
	}
	if alg == "" {
		alg = fileAlg
	}
	return keystore.CreateFile(dir, name, alg)
}

// importAAuth takes over an existing enrolled identity folder:
// durable.key (PKCS#8 PEM) and enrollment.json {agent_provider, agent}.
func (c *cli) importAAuth(args []string) error {
	pos, err := parse(flag.NewFlagSet("import", flag.ContinueOnError), args)
	if err != nil {
		return err
	}
	if err := want(pos, 2, "aauth import ID DIR"); err != nil {
		return err
	}
	src, err := filepath.Abs(pos[1])
	if err != nil {
		return err
	}
	var enr struct {
		Provider string `json:"agent_provider"`
		Agent    string `json:"agent"`
	}
	data, err := os.ReadFile(filepath.Join(src, "enrollment.json"))
	if err != nil {
		return fmt.Errorf("%s is not an identity folder: %w", src, err)
	}
	if err := json.Unmarshal(data, &enr); err != nil || enr.Provider == "" || enr.Agent == "" {
		return fmt.Errorf("%s/enrollment.json is not usable", src)
	}
	for _, sock := range []string{"aauthd.sock"} {
		if conn, err := net.DialTimeout("unix", filepath.Join(src, sock), time.Second); err == nil {
			conn.Close()
			return fmt.Errorf("a daemon is serving %s: stop it first", src)
		}
	}
	id, err := c.loadOrCreate(pos[0])
	if err != nil {
		return err
	}
	if id.AAuth != nil || id.Keys[durableKeyName] != nil {
		return fmt.Errorf("identity %s already has an AAuth identity", id.Name)
	}
	key, err := keystore.AdoptFile(filepath.Join(src, "durable.key"), id.Dir(), durableKeyName)
	if err != nil {
		return err
	}
	c.setKey(id, durableKeyName, identity.PurposeAAuthDurable, key)
	id.AAuth = &identity.AAuth{Provider: enr.Provider, Agent: enr.Agent, DurableKey: durableKeyName}
	if err := id.Save(); err != nil {
		return err
	}
	_ = os.Remove(filepath.Join(src, "enrollment.json"))
	c.say("Imported %s into identity %s (%s)", enr.Agent, id.Name, id.Dir())
	if left, _ := os.ReadDir(src); len(left) > 0 {
		var names []string
		for _, e := range left {
			names = append(names, e.Name())
		}
		c.say("Left in %s: %s (no key material)", src, strings.Join(names, ", "))
	}
	return nil
}

func (c *cli) servers(args []string) error {
	pos, err := parse(flag.NewFlagSet("servers", flag.ContinueOnError), args)
	if err != nil {
		return err
	}
	if len(pos) < 1 {
		return usageError("usage: agentkey aauth servers ID [list|add|remove|set] [URL...]")
	}
	id, err := identity.Load(c.ids, pos[0])
	if err != nil {
		return err
	}
	if id.AAuth == nil {
		return fmt.Errorf("identity %s is not enrolled with an AAuth provider", id.Name)
	}
	op, urls := "list", []string(nil)
	if len(pos) > 1 {
		op, urls = pos[1], pos[2:]
	}
	cur := id.AAuth.Servers
	switch op {
	case "list":
		for _, s := range cur {
			c.say("%s", s)
		}
		return nil
	case "add":
		for _, u := range urls {
			if !slices.Contains(cur, u) {
				cur = append(cur, u)
			}
		}
	case "remove":
		cur = slices.DeleteFunc(slices.Clone(cur), func(s string) bool { return slices.Contains(urls, s) })
	case "set":
		cur = slices.Clone(urls)
	default:
		return usageError("usage: agentkey aauth servers ID [list|add|remove|set] [URL...]")
	}
	if err := validateServers(cur); err != nil {
		return err
	}
	if slices.Equal(cur, id.AAuth.Servers) {
		return nil // unchanged: don't touch the file (the daemon reloads on change)
	}
	id.AAuth.Servers = cur
	if err := id.Save(); err != nil {
		return err
	}
	c.say("Identity %s signs for: %s", id.Name, strings.Join(cur, ", "))
	return nil
}

// --- clients --------------------------------------------------------------------------------------

// multi is a repeatable string flag.
type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

func validateServers(servers []string) error {
	for _, s := range servers {
		u, err := url.Parse(s)
		if err != nil || u.Scheme != "https" || u.Host == "" {
			return fmt.Errorf("server %q: need an https URL", s)
		}
	}
	return nil
}

func (c *cli) grant(args []string) error {
	fs := flag.NewFlagSet("grant", flag.ContinueOnError)
	client := fs.String("client", "", "client name, e.g. my-agent")
	var scopes multi
	fs.Var(&scopes, "scope", "keys, aauth, oauth or dpop (repeatable; default aauth)")
	outFile := fs.String("out", "", "write the token to this file (0600) instead of printing it")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if err := want(pos, 1, "grant ID --client NAME [--out FILE]"); err != nil {
		return err
	}
	if *client == "" {
		return usageError("--client is required")
	}
	id, err := identity.Load(c.ids, pos[0])
	if err != nil {
		return err
	}
	token, err := id.Grant(*client, scopes)
	if err != nil {
		return err
	}
	if *outFile == "" {
		fmt.Fprintln(c.out, token)
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(*outFile), 0o700); err != nil {
		return err
	}
	if err := identity.WritePrivate(*outFile, []byte(token)); err != nil {
		return err
	}
	if len(scopes) == 0 {
		scopes = multi{identity.ScopeAAuth}
	}
	c.say("Granted client %s on identity %s (scopes: %s); token in %s", *client, id.Name, scopes.String(), *outFile)
	return nil
}

func (c *cli) revoke(args []string) error {
	fs := flag.NewFlagSet("revoke", flag.ContinueOnError)
	client := fs.String("client", "", "client name")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if err := want(pos, 1, "revoke ID --client NAME"); err != nil {
		return err
	}
	id, err := identity.Load(c.ids, pos[0])
	if err != nil {
		return err
	}
	ok, err := id.Revoke(*client)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("identity %s has no client %q", id.Name, *client)
	}
	c.say("Revoked client %s on identity %s", *client, id.Name)
	return nil
}

func (c *cli) retire(args []string) error {
	fs := flag.NewFlagSet("retire", flag.ContinueOnError)
	yes := fs.Bool("yes", false, "do not ask")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if err := want(pos, 1, "retire ID [--yes]"); err != nil {
		return err
	}
	id, err := identity.Load(c.ids, pos[0])
	if err != nil {
		return err
	}
	if !*yes {
		fmt.Fprintf(c.out, "Delete identity %s and its keys? This cannot be undone. [y/N] ", id.Name)
		line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		if a := strings.ToLower(strings.TrimSpace(line)); a != "y" && a != "yes" {
			c.say("Nothing changed")
			return nil
		}
	}
	for _, k := range id.Keys {
		if err := keystore.Delete(k.URI); err != nil {
			return fmt.Errorf("deleting key %s: %w", k.URI, err)
		}
	}
	if err := os.RemoveAll(id.Dir()); err != nil {
		return err
	}
	c.say("Retired identity %s: its keys are deleted.", id.Name)
	if a := id.AAuth; a != nil && a.Agent != "" {
		c.say("The provider (%s) still lists %s: AAuth bootstrap defines no revocation endpoint,", a.Provider, a.Agent)
		c.say("so remove it there too. Tokens already issued stay valid until they expire.")
	}
	return nil
}

// --- keys -----------------------------------------------------------------------------------------

func (c *cli) key(args []string) error {
	usage := usageError("usage: agentkey key create|list|delete ...")
	if len(args) == 0 {
		return usage
	}
	switch args[0] {
	case "create":
		return c.keyCreate(args[1:])
	case "list":
		pos, err := parse(flag.NewFlagSet("list", flag.ContinueOnError), args[1:])
		if err != nil {
			return err
		}
		if err := want(pos, 1, "key list ID"); err != nil {
			return err
		}
		id, err := identity.Load(c.ids, pos[0])
		if err != nil {
			return err
		}
		names := make([]string, 0, len(id.Keys))
		for n := range id.Keys {
			names = append(names, n)
		}
		slices.Sort(names)
		for _, n := range names {
			k := id.Keys[n]
			j, _ := jose.JWKFrom(k.PublicJWK)
			c.say("%-16s %-16s %-8s %-15s %s", n, k.Purpose, k.Alg, k.Store, j.JKTURN())
		}
		return nil
	case "delete":
		pos, err := parse(flag.NewFlagSet("delete", flag.ContinueOnError), args[1:])
		if err != nil {
			return err
		}
		if err := want(pos, 2, "key delete ID NAME"); err != nil {
			return err
		}
		id, err := identity.Load(c.ids, pos[0])
		if err != nil {
			return err
		}
		k := id.Keys[pos[1]]
		if k == nil {
			return fmt.Errorf("identity %s has no key %q", id.Name, pos[1])
		}
		if id.AAuth != nil && id.AAuth.DurableKey == pos[1] {
			return fmt.Errorf("%s is the identity's AAuth durable key: use agentkey retire", pos[1])
		}
		if err := keystore.Delete(k.URI); err != nil {
			return err
		}
		delete(id.Keys, pos[1])
		delete(id.OAuth, pos[1])
		delete(id.DPoP, pos[1])
		if err := id.Save(); err != nil {
			return err
		}
		c.say("Deleted key %s of identity %s", pos[1], id.Name)
		return nil
	}
	return usage
}

func (c *cli) keyCreate(args []string) error {
	fs := flag.NewFlagSet("key create", flag.ContinueOnError)
	purpose := fs.String("purpose", "", "oauth-client, dpop or raw")
	ks := storeFlags(fs)
	clientID := fs.String("client-id", "", "oauth-client: the client_id")
	maxLifetime := fs.Duration("max-lifetime", 5*time.Minute, "oauth-client: longest assertion lifetime")
	var issuers, origins multi
	fs.Var(&issuers, "issuer", "oauth-client: the issuer identifier of an authorization server the key is registered with (repeatable)")
	fs.Var(&origins, "origin", "dpop: an allowed htu origin, scheme://host[:port] (repeatable)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if err := want(pos, 2, "key create ID NAME --purpose oauth-client|dpop|raw [...]"); err != nil {
		return err
	}
	if err := identity.ValidateName(pos[1]); err != nil {
		return err
	}
	switch *purpose {
	case identity.PurposeOAuthClient:
		if *clientID == "" || len(issuers) == 0 {
			return usageError("an oauth-client key needs --client-id and at least one --issuer")
		}
		for _, i := range issuers {
			if err := identity.ValidateIssuer(i); err != nil {
				return err
			}
		}
	case identity.PurposeDPoP:
		if len(origins) == 0 {
			return usageError("a dpop key needs at least one --origin")
		}
		for _, o := range origins {
			if u, err := url.Parse(o); err != nil || u.Host == "" || (u.Path != "" && u.Path != "/") {
				return fmt.Errorf("origin %q: use scheme://host[:port]", o)
			}
		}
	case identity.PurposeRaw:
	case identity.PurposeAAuthDurable:
		return usageError("aauth-durable keys are created by agentkey aauth enroll")
	default:
		return usageError("--purpose must be oauth-client, dpop or raw")
	}
	id, err := c.loadOrCreate(pos[0])
	if err != nil {
		return err
	}
	if id.Keys[pos[1]] != nil {
		return fmt.Errorf("identity %s already has a key %q", id.Name, pos[1])
	}
	// OAuth servers widely accept ES256 for client assertions and DPoP; few know "Ed25519".
	fileAlg := keystore.AlgEd25519
	if *purpose == identity.PurposeOAuthClient || *purpose == identity.PurposeDPoP {
		fileAlg = keystore.AlgES256
	}
	key, err := c.createKeyDefault(fs, ks, id.Dir(), pos[1], fileAlg)
	if err != nil {
		return err
	}
	c.setKey(id, pos[1], *purpose, key)
	switch *purpose {
	case identity.PurposeOAuthClient:
		if id.OAuth == nil {
			id.OAuth = map[string]*identity.OAuthClient{}
		}
		id.OAuth[pos[1]] = &identity.OAuthClient{ClientID: *clientID, Issuers: issuers,
			MaxLifetime: identity.Duration{Duration: *maxLifetime}}
	case identity.PurposeDPoP:
		if id.DPoP == nil {
			id.DPoP = map[string]*identity.DPoP{}
		}
		id.DPoP[pos[1]] = &identity.DPoP{Origins: origins}
	}
	if err := id.Save(); err != nil {
		_ = keystore.Delete(key.URI)
		return err
	}
	j, _ := jose.JWKFrom(key.PublicJWK)
	c.say("Created %s key %s for identity %s (%s, %s)", *purpose, pos[1], id.Name, key.Alg, key.Store)
	if *purpose == identity.PurposeRaw {
		c.say("Warning: a raw key signs anything a client with scope keys asks for.")
	}
	pub, _ := json.Marshal(j)
	c.say("Public key: %s", pub)
	return nil
}

// rekey enrolls a new durable key for an enrolled identity under the same agent name, switches
// the identity to it and deletes the old key. The identity's clients and servers stay.
func (c *cli) rekey(args []string) error {
	fs := flag.NewFlagSet("rekey", flag.ContinueOnError)
	code := fs.String("code", "", "one-time enrollment code")
	name := fs.String("name", "", "agent name (default: the current agent's)")
	ks := storeFlags(fs)
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if err := want(pos, 1, "aauth rekey ID --code CODE [--store auto|secure-enclave|file]"); err != nil {
		return err
	}
	if *code == "" {
		return usageError("--code is required")
	}
	id, err := identity.Load(c.ids, pos[0])
	if err != nil {
		return err
	}
	a := id.AAuth
	if a == nil || a.Agent == "" || id.Keys[a.DurableKey] == nil {
		return fmt.Errorf("identity %s is not enrolled (use agentkey aauth enroll)", id.Name)
	}
	agentName := *name
	if agentName == "" {
		local, _, _ := strings.Cut(strings.TrimPrefix(a.Agent, "aauth:"), "@")
		agentName = local
	}
	const next = durableKeyName + "-next"
	if id.Keys[next] != nil {
		return fmt.Errorf("identity %s has a %s key from an earlier rekey: delete it first (agentkey key delete %s %s)", id.Name, next, id.Name, next)
	}
	key, err := c.createKey(fs, ks, id.Dir(), next)
	if err != nil {
		return err
	}
	c.setKey(id, next, identity.PurposeAAuthDurable, key)
	if err := id.Save(); err != nil {
		_ = keystore.Delete(key.URI)
		return err
	}
	undo := func() {
		_ = keystore.Delete(key.URI)
		if id, err := identity.Load(c.ids, pos[0]); err == nil {
			delete(id.Keys, next)
			_ = id.Save()
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	agent, err := aauth.New(core.New(c.ids)).EnrollKey(ctx, id.Name, next, map[string]string{"enroll_code": *code, "name": agentName})
	if err != nil {
		undo()
		return fmt.Errorf("enrollment refused: %w", err)
	}
	old := id.Keys[a.DurableKey]
	oldJWK, _ := jose.JWKFrom(old.PublicJWK)
	newKey := id.Keys[next]
	delete(id.Keys, next)
	delete(id.Keys, a.DurableKey)
	id.Keys[durableKeyName] = newKey
	a.DurableKey = durableKeyName
	if agent != a.Agent {
		c.say("Warning: the provider named the new key %s (was %s)", agent, a.Agent)
		a.Agent = agent
	}
	if err := id.Save(); err != nil {
		return err
	}
	if err := keystore.Delete(old.URI); err != nil {
		c.say("Warning: the old key could not be deleted: %v", err)
	}
	// The new key's file was created as aauth-durable-next.*; give it the durable key's name.
	if uri, err := keystore.Rename(newKey.URI, durableKeyName); err == nil {
		newKey.URI = uri
		_ = id.Save()
	}
	j, _ := jose.JWKFrom(newKey.PublicJWK)
	c.say("Identity %s (%s) now uses durable key %s (%s, %s)", id.Name, agent, j.JKTURN(), newKey.Alg, newKey.Store)
	c.say("Deleted the old key %s. Remove its enrollment at %s too: AAuth bootstrap has no revocation endpoint.", oldJWK.JKTURN(), a.Provider)
	return nil
}

// --- oauth ----------------------------------------------------------------------------------------

func (c *cli) oauth(args []string) error {
	usage := usageError("usage: agentkey oauth assertion|jwks|set ...")
	if len(args) == 0 {
		return usage
	}
	switch args[0] {
	case "assertion":
		fs := flag.NewFlagSet("assertion", flag.ContinueOnError)
		key := fs.String("key", "", "the oauth-client key (default: the identity's only one)")
		iss := fs.String("issuer", "", "the issuer identifier of the server the assertion is for (default: the key's only issuer)")
		asJSON := fs.Bool("json", false, "print the full answer")
		pos, err := parse(fs, args[1:])
		if err != nil {
			return err
		}
		if err := want(pos, 1, "oauth assertion ID [--key K] [--issuer I]"); err != nil {
			return err
		}
		a, err := oauth.New(core.New(c.ids)).ClientAssertion(pos[0], *key, *iss)
		if err != nil {
			return err
		}
		if *asJSON {
			b, _ := json.MarshalIndent(a, "", "  ")
			c.say("%s", b)
		} else {
			c.say("%s", a.Assertion)
		}
		return nil
	case "jwks":
		fs := flag.NewFlagSet("jwks", flag.ContinueOnError)
		key := fs.String("key", "", "one oauth-client key (default: all)")
		pos, err := parse(fs, args[1:])
		if err != nil {
			return err
		}
		if err := want(pos, 1, "oauth jwks ID [--key K]"); err != nil {
			return err
		}
		jwks, err := oauth.New(core.New(c.ids)).JWKS(pos[0], *key)
		if err != nil {
			return err
		}
		b, _ := json.MarshalIndent(jwks, "", "  ")
		c.say("%s", b)
		return nil
	case "set":
		fs := flag.NewFlagSet("set", flag.ContinueOnError)
		clientID := fs.String("client-id", "", "the client_id the authorization server assigned")
		maxLifetime := fs.Duration("max-lifetime", 0, "longest assertion lifetime")
		var issuers multi
		fs.Var(&issuers, "issuer", "the issuer identifier of an authorization server the key is registered with (repeatable; replaces the list)")
		pos, err := parse(fs, args[1:])
		if err != nil {
			return err
		}
		if err := want(pos, 2, "oauth set ID KEY [--client-id ID] [--issuer I]... [--max-lifetime D]"); err != nil {
			return err
		}
		id, err := identity.Load(c.ids, pos[0])
		if err != nil {
			return err
		}
		if k := id.Keys[pos[1]]; k == nil || k.Purpose != identity.PurposeOAuthClient {
			return fmt.Errorf("identity %s has no oauth-client key %q", id.Name, pos[1])
		}
		if id.OAuth == nil {
			id.OAuth = map[string]*identity.OAuthClient{}
		}
		cfg := id.OAuth[pos[1]]
		if cfg == nil {
			cfg = &identity.OAuthClient{}
			id.OAuth[pos[1]] = cfg
		}
		if *clientID != "" {
			cfg.ClientID = *clientID
		}
		for _, i := range issuers {
			if err := identity.ValidateIssuer(i); err != nil {
				return err
			}
		}
		if len(issuers) > 0 {
			cfg.Issuers, cfg.Audiences = issuers, nil
		}
		if *maxLifetime > 0 {
			cfg.MaxLifetime = identity.Duration{Duration: *maxLifetime}
		}
		if err := id.Save(); err != nil {
			return err
		}
		c.say("Key %s of identity %s: client_id %s, issuers %s", pos[1], id.Name, cfg.ClientID, strings.Join(cfg.Issuers, ", "))
		if len(cfg.Issuers) == 0 {
			c.say("It signs nothing until it has an issuer: --issuer URL")
		}
		return nil
	}
	return usage
}
