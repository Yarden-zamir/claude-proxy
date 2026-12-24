// Package service runs one portable gateway. Kitshn desired state chooses its
// role and placement; OAuth and application keys remain in the local data dir.
package service

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Yarden-zamir/claude-proxy/internal/accounts"
	"github.com/Yarden-zamir/claude-proxy/internal/core"
	"github.com/Yarden-zamir/claude-proxy/internal/coreconfig"
	"github.com/Yarden-zamir/claude-proxy/internal/coreupdate"
	"github.com/Yarden-zamir/claude-proxy/internal/deploy"
	"github.com/Yarden-zamir/claude-proxy/internal/gateway"
	"github.com/Yarden-zamir/claude-proxy/internal/kitshn"
	"github.com/Yarden-zamir/claude-proxy/internal/placement"
)

type handlerBox struct{ handler http.Handler }

var errListenerStopped = errors.New("proxy listener stopped unexpectedly")

// ErrRestart ends Run after `claude-proxy.deploy` replaced the binary; the caller exits with deploy.ExitRestart.
var ErrRestart = errors.New("a deploy replaced the gateway binary")

// ops are the ops that this plugin registers. `env` carries the release token, so an approval page hides it.
var ops = []kitshn.OpSpec{
	{
		Name:  deploy.OpName,
		Mode:  "call",
		Level: "control",
		Ask:   &kitshn.OpAsk{Text: "Install a claude-proxy release on this machine and restart its gateway[, with {config}].", Secret: []string{"env"}},
	},
	{
		Name:  accounts.ListOp,
		Mode:  "call",
		Level: "control",
		Ask:   &kitshn.OpAsk{Text: "Show the accounts of this proxy, with their email addresses and limits."},
	},
	{
		Name:  accounts.LoginOp,
		Mode:  "session",
		Level: "control",
		Ask:   &kitshn.OpAsk{Text: "Sign in to a {slotId} account on this machine."},
	},
	{
		Name:  accounts.LogoutOp,
		Mode:  "call",
		Level: "control",
		Ask:   &kitshn.OpAsk{Text: "Sign out of {slotId} on this machine[, only the account {accountId}]."},
	},
}

var pluginManifest = kitshn.Manifest{
	Ops:         ops,
	Issues:      accounts.IssueKinds,
	AuthOrigins: accounts.SignInOrigins(),
}

const defaultIssuePollInterval = 60 * time.Second

type managedCore interface {
	accounts.Core
	Running(context.Context) (int, error)
}

type cachedPlacement struct {
	MachineID string          `json:"machineId"`
	Parts     placement.Parts `json:"parts"`
}

type Service struct {
	dataDir    string
	kitshnCLI  string
	instance   string
	clientPath string
	corePort   atomic.Int64
	access     *kitshn.Access
	handler    atomic.Pointer[handlerBox]
	server     *http.Server
	listener   net.Listener
	listenAddr string
	lastState  placement.State
	lastParts  placement.Parts
	machineID  string
	// cardID is this machine's card, persisted in cardIDFile; "" until the first connect creates it.
	cardID     string
	configured bool
	serveError chan error
	listen     func(string, string) (net.Listener, error)
	// K-725: each protocol warning and refusal reason goes to the log once.
	loggedOnce map[string]bool
	// executable is the running binary that a deploy replaces; transport carries its downloads (nil: default).
	executable string
	transport  http.RoundTripper
	deploying  atomic.Bool
	restart    chan struct{}

	// RestartCore restarts the user service of CLIProxyAPI. Without it, the gateway never updates the core.
	RestartCore func() error
	// calls is held by every model call. A core update takes it, so it waits for a moment without calls, and calls
	// that arrive meanwhile wait for the new core.
	calls         sync.RWMutex
	core          managedCore
	issueInterval time.Duration
	issueTrigger  chan struct{}
	// coreProblem says why the last core update failed, and settingsProblem why kitshn's settings do not apply.
	coreProblem, settingsProblem atomic.Pointer[string]
	background                   sync.WaitGroup
}

func New(dataDir, kitshnCLI string) (*Service, error) {
	if !filepath.IsAbs(dataDir) || !filepath.IsAbs(kitshnCLI) {
		return nil, errors.New("data directory and Kitshn executable must be absolute paths")
	}
	if err := os.MkdirAll(dataDir, 0700); err != nil {
		return nil, err
	}
	instance, err := loadInstance(dataDir)
	if err != nil {
		return nil, err
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}
	cardID, err := loadCardID(dataDir)
	if err != nil {
		return nil, err
	}
	config, _ := os.ReadFile(filepath.Join(dataDir, "config.yaml"))
	// An unknown executable stays "", so a deploy refuses instead of replacing the wrong file.
	executable, _ := os.Executable()
	s := &Service{
		dataDir:       dataDir,
		kitshnCLI:     kitshnCLI,
		instance:      instance,
		cardID:        cardID,
		clientPath:    filepath.Join(home, ".claude", "settings.json"),
		access:        kitshn.NewAccess(),
		listen:        net.Listen,
		serveError:    make(chan error, 1),
		loggedOnce:    map[string]bool{},
		executable:    executable,
		restart:       make(chan struct{}, 1),
		issueInterval: defaultIssuePollInterval,
		issueTrigger:  make(chan struct{}, 1),
	}
	s.corePort.Store(int64(coreconfig.Port(config)))
	s.core = core.New(dataDir, func() int { return int(s.corePort.Load()) })
	return s, nil
}

// checkAccounts asks for a new look at the accounts, now instead of at the next poll.
func (s *Service) checkAccounts() {
	select {
	case s.issueTrigger <- struct{}{}:
	default:
	}
}

// updateCore brings CLIProxyAPI to the version of recipe.json, once for each start of the gateway. A deploy starts a new
// gateway, so a new version reaches every machine with the next deploy.
func (s *Service) updateCore(ctx context.Context) {
	if s.RestartCore == nil {
		return
	}
	updater, err := coreupdate.New(s.dataDir)
	if err != nil {
		log.Print(err)
		return
	}
	updater.Restart = s.RestartCore
	updater.Answers = func(ctx context.Context) bool {
		_, err := s.core.Accounts(ctx)
		return err == nil || errors.Is(err, core.ErrKey) // An unknown key is no fault of the new core.
	}
	updater.Idle = func(ctx context.Context) (func(), error) {
		// A core without its management API cannot count its calls, and only the restart that waits here brings that
		// API back. So the calls of this gateway decide alone, and one that an app sends straight to the core can break.
		_, err := s.core.Running(ctx)
		off := errors.Is(err, core.ErrOff)
		// Apps that call the core directly do not hold the lock, so the core counts too. A core that is not there
		// has no calls to lose, and the update may repair it.
		quiet := func() bool {
			if off {
				return true
			}
			ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
			defer cancel()
			running, err := s.core.Running(ctx)
			return err == nil && running == 0 || errors.Is(err, core.ErrUnreachable)
		}
		for deadline := time.Now().Add(24 * time.Hour); time.Now().Before(deadline); {
			if quiet() && s.calls.TryLock() {
				if quiet() {
					return s.calls.Unlock, nil
				}
				s.calls.Unlock()
			}
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(time.Second):
			}
		}
		return nil, errors.New("no moment without calls in 24 hours")
	}
	reloaded := false
	for wait := time.Minute; ; wait = min(2*wait, time.Hour) {
		version, err := updater.Update(ctx)
		if err == nil && !reloaded {
			if _, off := s.core.Accounts(ctx); errors.Is(off, core.ErrOff) {
				reloaded = true // Once: a core that still does not take the key would end its calls again and again.
				log.Print("CLIProxyAPI did not take its management key; restarting it")
				if err = updater.Reload(ctx); err != nil {
					err = fmt.Errorf("%w, also after a restart: %w", off, err)
				}
			}
		}
		if err == nil {
			if version != "" {
				log.Printf("updated CLIProxyAPI to %s", version)
			}
			s.coreProblem.Store(nil)
			s.checkAccounts()
			return
		}
		if ctx.Err() != nil {
			return
		}
		text := err.Error()
		log.Printf("CLIProxyAPI was not updated: %s", text)
		s.coreProblem.Store(&text)
		s.checkAccounts()
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

func loadInstance(dataDir string) (string, error) {
	path := filepath.Join(dataDir, "provider-instance")
	if data, err := os.ReadFile(path); err == nil {
		value := strings.TrimSpace(string(data))
		if decoded, err := hex.DecodeString(value); err != nil || len(decoded) != 16 {
			return "", errors.New("invalid local provider instance")
		}
		return value, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return "", err
	}
	value := hex.EncodeToString(random[:])
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if errors.Is(err, os.ErrExist) {
		return loadInstance(dataDir)
	}
	if err != nil {
		return "", err
	}
	_, err = f.WriteString(value + "\n")
	closeErr := f.Close()
	if err != nil {
		return "", err
	}
	return value, closeErr
}

const cardIDFile = "kitshn-card-id"

// loadCardID returns the persisted endpoint card ID, or "" when no publish created one yet.
func loadCardID(dataDir string) (string, error) {
	data, err := os.ReadFile(filepath.Join(dataDir, cardIDFile))
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	value := strings.TrimSpace(string(data))
	if !validCardID(value) {
		return "", fmt.Errorf("invalid Kitshn card ID in %s; delete the file to create a new card", cardIDFile)
	}
	return value, nil
}

// validCardID matches the kitshn v3 Id pattern ^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$.
func validCardID(value string) bool {
	if value == "" || len(value) > 64 || value[0] == '_' || value[0] == '-' {
		return false
	}
	return !strings.ContainsFunc(value, func(c rune) bool {
		return !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-')
	})
}

func (s *Service) Run(ctx context.Context) error {
	defer s.stop()
	// A core update that already swaps the binary ends before the process does.
	defer s.background.Wait()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	// This is an availability cache, never an access grant. A publisher still
	// rejects all calls until the live daemon verifies the visitor.
	if data, err := os.ReadFile(filepath.Join(s.dataDir, "placement-cache.json")); err == nil {
		var cached cachedPlacement
		if len(data) <= 256*1024 && json.Unmarshal(data, &cached) == nil {
			if err := s.apply(ctx, cached.Parts, cached.MachineID); err != nil {
				log.Print("cached proxy placement could not start")
			}
		}
	}
	s.background.Add(1)
	go func() {
		defer s.background.Done()
		s.updateCore(ctx)
	}()
	delay := time.Second
	for ctx.Err() == nil {
		if err := s.connected(ctx); err != nil && ctx.Err() == nil {
			if errors.Is(err, errListenerStopped) || errors.Is(err, ErrRestart) {
				return err
			}
			// K-725: show a refusal once and keep the normal reconnect cadence,
			// because the running daemon can change under the same binary.
			if refused := (kitshn.RefusedError{}); errors.As(err, &refused) {
				s.logOnce(refused.Error())
			} else {
				log.Print("Kitshn provider connection unavailable")
			}
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case err := <-s.serveError:
			timer.Stop()
			return err
		case <-s.restart:
			timer.Stop()
			return ErrRestart
		case <-timer.C:
		}
		if delay < 15*time.Second {
			delay *= 2
		}
	}
	return nil
}

func (s *Service) connected(ctx context.Context) error {
	client, err := kitshn.Start(ctx, s.kitshnCLI)
	if err != nil {
		return err
	}
	defer client.Close()
	defer s.access.Disconnect(client)
	requestContext, cancel := context.WithTimeout(ctx, 10*time.Second)
	registration, err := client.RegisterManifest(requestContext, pluginManifest)
	cancel()
	if err != nil {
		return err
	}
	if registration.ProtocolWarning != "" {
		s.logOnce(registration.ProtocolWarning)
	}
	// With no card yet, Access stays disconnected and refuses every visitor until the first publish creates the card.
	if s.cardID != "" {
		if err := s.access.Connect(client, s.cardID); err != nil {
			return err
		}
	}
	parts := s.lastParts
	// Drain an immediately pushed state event right after register before
	// checking initial-placement.json.
	drainTimer := time.NewTimer(25 * time.Millisecond)
drain:
	for {
		select {
		case event := <-client.Events():
			if event.Type == "state" {
				if decoded, ok := decodeStateBlob(event.Blob); ok {
					parts = decoded
					break drain
				}
			} else if event.Type == "grants-changed" {
				s.access.Changed(client)
			}
		case <-drainTimer.C:
			break drain
		case <-ctx.Done():
			drainTimer.Stop()
			return nil
		}
	}
	drainTimer.Stop()
	// Installation may seed this machine once. Once Kitshn has any machine part,
	// including {}, that state wins and the installer cannot overwrite it.
	seed := filepath.Join(s.dataDir, "initial-placement.json")
	if len(parts.Machine) == 0 || strings.TrimSpace(string(parts.Machine)) == "null" {
		if initial, err := os.ReadFile(seed); err == nil {
			if _, err := placement.Parse(placement.Parts{Machine: initial}); err != nil {
				return err
			}
			seeded := placement.Parts{Machine: initial}
			requestContext, cancel := context.WithTimeout(ctx, 10*time.Second)
			initialized, err := client.StateInit(requestContext, seeded)
			cancel()
			if err != nil {
				log.Printf("Kitshn could not initialize proxy placement: %q", err.Error())
			} else {
				if initialized {
					parts = seeded
				}
				if err := os.Remove(seed); err != nil && !errors.Is(err, os.ErrNotExist) {
					return err
				}
			}
		}
	} else if err := os.Remove(seed); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	// Before this version, one role published the proxy at an address. Nothing serves it now, so take it down.
	requestContext, cancel = context.WithTimeout(ctx, 5*time.Second)
	if err := client.Withdraw(requestContext); err != nil {
		log.Print("Kitshn could not withdraw an old address of the proxy")
	}
	cancel()
	reportIssues := s.startIssueReporter(ctx, client, kitshn.SpeaksAccounts(registration.Protocol))
	if err := s.sync(ctx, client, parts, registration.MachineID); err != nil {
		// Keep the authenticated session and last good placement. A bad shared
		// value or transient report failure must not disconnect every machine.
		log.Print("proxy placement update could not complete")
	}
	reportIssues(false)
	pollInterval := s.issueInterval
	if pollInterval <= 0 {
		pollInterval = defaultIssuePollInterval
	}
	issueTicker := time.NewTicker(pollInterval)
	defer issueTicker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case err := <-s.serveError:
			return err
		case <-s.restart:
			return ErrRestart
		case op := <-client.Ops():
			// An op runs beside this loop, so a long download never holds back a revocation.
			go s.handleOp(ctx, client, op, s.cardID, s.machineID, parts)
		case session := <-client.Sessions():
			go accounts.Login(ctx, s.core, session, s.cardID, s.checkAccounts)
		case <-s.issueTrigger:
			reportIssues(false)
		case <-issueTicker.C:
			reportIssues(false)
		case <-client.Done():
			if ctx.Err() != nil {
				return nil
			}
			return kitshn.ErrDisconnected
		case event := <-client.Events():
			switch event.Type {
			case "grants-changed":
				s.access.Changed(client)
				reportIssues(true)
			case "state":
				decoded, ok := decodeStateBlob(event.Blob)
				if !ok {
					log.Print("proxy state push could not be decoded")
					continue
				}
				if err := s.sync(ctx, client, decoded, registration.MachineID); err != nil {
					log.Print("proxy placement update could not complete")
				} else {
					parts = decoded
				}
				reportIssues(false)
			}
		}
	}
}

func decodeStateBlob(raw json.RawMessage) (placement.Parts, bool) {
	if len(raw) == 0 || strings.TrimSpace(string(raw)) == "null" {
		return placement.Parts{}, true
	}
	var parts placement.Parts
	if err := json.Unmarshal(raw, &parts); err == nil && (len(parts.Machine) > 0 || len(parts.Shared) > 0) {
		return parts, true
	}
	// Accept a flat machine placement object directly in v3 per-machine plugin state.
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil {
		return placement.Parts{}, false
	}
	return placement.Parts{Machine: raw}, true
}

func (s *Service) logOnce(line string) {
	if !s.loggedOnce[line] {
		s.loggedOnce[line] = true
		log.Print(line)
	}
}

func (s *Service) sync(ctx context.Context, client *kitshn.Client, parts placement.Parts, machineID string) error {
	applyErr := s.apply(ctx, parts, machineID)
	s.settingsProblem.Store(nil)
	if applyErr != nil {
		text := applyErr.Error()
		s.settingsProblem.Store(&text)
	}
	return errors.Join(applyErr, s.report(ctx, client))
}

func (s *Service) report(ctx context.Context, client *kitshn.Client) error {
	requestContext, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	status := "stopped"
	if s.lastState.Enabled {
		status = "running"
	}
	cardID, err := client.EnsureCard(requestContext, s.cardID, s.machineID, map[string]any{"status": status})
	if err != nil || cardID == s.cardID {
		return err
	}
	// A new card: check callers against its grants, and keep its ID so a restart does not create another card.
	// Limit: a failed save is not retried in this session, so the next restart creates one more card.
	// Revisit when the data directory can be unwritable for a long time.
	s.cardID = cardID
	return errors.Join(s.saveCardID(cardID), s.access.Connect(client, cardID))
}

// handleOp answers one op of the daemon. After a deploy that replaced the binary, it asks Run to end only once
// the answer is on the socket, so `kitshn deploy` gets its result before the gateway restarts.
func (s *Service) handleOp(ctx context.Context, client *kitshn.Client, op kitshn.Op, cardID, machineID string, parts placement.Parts) {
	data, restart, err := s.runOp(ctx, client, op, cardID, machineID, parts)
	replyContext, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if replyErr := client.Reply(replyContext, op.ID, data, err); replyErr != nil {
		log.Print("Kitshn op result could not be sent")
	}
	if err != nil {
		log.Printf("%s failed: %q", op.Op, err.Error())
	}
	// Restart even when the answer was lost: the new binary is already in place, and a later crash would start it.
	if restart {
		select {
		case s.restart <- struct{}{}:
		default:
		}
	}
}

func (s *Service) runOp(ctx context.Context, client *kitshn.Client, op kitshn.Op, cardID, machineID string, parts placement.Parts) (any, bool, error) {
	switch op.Op {
	case accounts.ListOp:
		if op.CardID == nil || cardID == "" || *op.CardID != cardID {
			return nil, false, errors.New("claude-proxy.accounts reaches only this machine's proxy card")
		}
		list, err := accounts.List(ctx, s.core, time.Now())
		return map[string]any{"providers": list}, false, err
	case accounts.LogoutOp:
		defer s.checkAccounts()
		result, err := accounts.Logout(ctx, s.core, op.Input, op.CardID, cardID)
		return result, false, err
	case deploy.OpName:
	default:
		return nil, false, fmt.Errorf("claude-proxy has no op %s", op.Op)
	}
	if op.CardID == nil || cardID == "" || *op.CardID != cardID {
		return nil, false, errors.New("claude-proxy.deploy reaches only this machine's claude-proxy card")
	}
	if !s.deploying.CompareAndSwap(false, true) {
		return nil, false, errors.New("another claude-proxy deploy is running on this machine, or it is restarting")
	}
	input, config, err := deploy.ParseInput(op.Input, cardID)
	if err != nil {
		s.deploying.Store(false)
		return nil, false, err
	}
	deployer := &deploy.Deployer{
		Executable: s.executable,
		BinDir:     filepath.Join(s.dataDir, "bin"),
		GOOS:       runtime.GOOS,
		GOARCH:     runtime.GOARCH,
		Transport:  s.transport,
		SetPlacement: func(ctx context.Context, machine json.RawMessage) error {
			return client.SetState(ctx, placement.Parts{Shared: parts.Shared, Machine: machine})
		},
	}
	result, err := deployer.Install(ctx, input, config)
	// After a swap the lock stays taken until the restart, so a second deploy cannot replace `.previous`. A swap
	// that could not be undone after a refused placement still restarts into the new binary.
	if !result.Changed {
		s.deploying.Store(false)
	}
	if err != nil {
		return nil, result.Changed, err
	}
	return result, result.Changed, nil
}

func (s *Service) saveCardID(cardID string) error {
	return writeAtomic(s.dataDir, cardIDFile, []byte(cardID+"\n"))
}

// startIssueReporter reports the problems of the accounts beside the connection loop, so a slow core never blocks a
// revocation. The returned function asks for a report; `true` sends it even when nothing changed.
func (s *Service) startIssueReporter(ctx context.Context, client *kitshn.Client, enabled bool) func(bool) {
	if !enabled {
		return func(bool) {}
	}
	type wish struct {
		cardID string
		always bool
	}
	wishes := make(chan wish, 1)
	go func() {
		var sent []kitshn.CardIssue
		sentCard := ""
		for {
			select {
			case <-ctx.Done():
				return
			case <-client.Done():
				return
			case next := <-wishes:
				now := time.Now()
				list, err := accounts.List(ctx, s.core, now)
				issues := accounts.Issues(list, err, now)
				if problem := s.settingsProblem.Load(); problem != nil {
					issues = append(issues, kitshn.CardIssue{Kind: accounts.IssueSettings, Severity: "critical", Detail: *problem})
				}
				if problem := s.coreProblem.Load(); problem != nil {
					issues = append(issues, kitshn.CardIssue{Kind: accounts.IssueUpdate, Severity: "warning", Detail: *problem})
				}
				issues = accounts.Stamp(issues, sent, now)
				if !next.always && sentCard == next.cardID && reflect.DeepEqual(issues, sent) {
					continue
				}
				if s.reportIssues(ctx, client, next.cardID, issues) {
					sent, sentCard = issues, next.cardID
				} else {
					sentCard = "" // A lost answer may have applied the list: send it again next time.
				}
			}
		}
	}()
	return func(always bool) {
		if s.cardID == "" {
			return
		}
		// One producer: the newest wish replaces one that still waits, and keeps its `always`.
		select {
		case waiting := <-wishes:
			always = always || waiting.always
		default:
		}
		wishes <- wish{s.cardID, always}
	}
}

func (s *Service) reportIssues(ctx context.Context, client *kitshn.Client, cardID string, issues []kitshn.CardIssue) bool {
	send := func(list []kitshn.CardIssue) error {
		reqCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		return client.ReportCardIssues(reqCtx, cardID, list)
	}
	err := send(issues)
	if refused := (kitshn.RefusedError{}); errors.As(err, &refused) && strings.Contains(strings.ToLower(refused.Reason), "no accounts") {
		// The card does not show accounts yet, so kitshn takes only the issues of this plugin.
		err = send(accounts.WithoutSlots(issues))
	}
	return err == nil
}

func (s *Service) apply(_ context.Context, parts placement.Parts, machineID string) error {
	state, err := placement.Parse(parts)
	if err != nil {
		return err
	}
	if s.configured && state == s.lastState && machineID == s.machineID {
		return nil
	}
	if !state.Enabled {
		// Disabled placement stops the gateway; local Claude keeps using its independently supervised core,
		// including after a cached restart.
		var clientErr error
		if port := s.corePort.Load(); port > 0 && port <= 65535 {
			clientErr = configureClient(s.clientPath, s.dataDir, fmt.Sprintf("http://127.0.0.1:%d", port))
		}
		s.stop()
		s.lastState, s.configured = state, clientErr == nil
		s.lastParts, s.machineID = parts, machineID
		s.remember(parts, machineID)
		return clientErr
	}
	config := gateway.Config{
		Listen:   fmt.Sprintf("127.0.0.1:%d", state.ListenPort),
		LocalURL: fmt.Sprintf("http://127.0.0.1:%d", state.ProxyPort),
		KeyFile:  filepath.Join(s.dataDir, "client-key"),
	}
	handler, err := gateway.New(config, s.access)
	if err != nil {
		return err
	}
	handler.OnlyClaude = func(ctx context.Context) bool {
		list, err := s.core.Accounts(ctx)
		return err == nil && !slices.ContainsFunc(list, func(account core.Account) bool { return account.Provider != "claude" })
	}
	var listener net.Listener
	if s.server == nil || s.listenAddr != config.Listen {
		listener, err = s.listen("tcp", config.Listen)
		if err != nil {
			return errors.New("cannot bind proxy listener; another service may use the port")
		}
	}
	if err := configureClient(s.clientPath, s.dataDir, "http://"+config.Listen); err != nil {
		if listener != nil {
			_ = listener.Close()
		}
		return err
	}
	if listener != nil {
		s.stop()
		s.listener, s.listenAddr = listener, config.Listen
		s.server = &http.Server{Handler: http.HandlerFunc(s.serve), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 90 * time.Second}
		server := s.server
		go func() {
			if err := server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
				select {
				case s.serveError <- errListenerStopped:
				default:
				}
			}
		}()
	}
	s.handler.Store(&handlerBox{handler})
	s.corePort.Store(int64(state.ProxyPort))
	s.lastState, s.configured = state, true
	s.lastParts, s.machineID = parts, machineID
	s.remember(parts, machineID)
	return nil
}

func (s *Service) remember(parts placement.Parts, machineID string) {
	// Kitshn is authoritative. A failed availability-cache write must not stop
	// publishing/withdrawal after the live assignment has already been applied.
	if err := s.cache(parts, machineID); err != nil {
		log.Print("proxy placement cache could not be saved")
	}
}

func (s *Service) serve(w http.ResponseWriter, r *http.Request) {
	s.calls.RLock()
	defer s.calls.RUnlock()
	if box := s.handler.Load(); box != nil {
		box.handler.ServeHTTP(w, r)
	} else {
		http.Error(w, "Proxy unavailable", http.StatusServiceUnavailable)
	}
}

func (s *Service) stop() {
	if s.server != nil {
		_ = s.server.Close()
		s.server, s.listener = nil, nil
	}
	s.handler.Store(nil)
}

func (s *Service) cache(parts placement.Parts, machineID string) error {
	data, err := json.Marshal(cachedPlacement{machineID, parts})
	if err != nil {
		return err
	}
	return writeAtomic(s.dataDir, "placement-cache.json", data)
}

// writeAtomic replaces dir/name with data. os.CreateTemp creates the file with mode 0600.
func writeAtomic(dir, name string, data []byte) error {
	temporary, err := os.CreateTemp(dir, "."+name+"-")
	if err != nil {
		return err
	}
	defer os.Remove(temporary.Name())
	_, writeErr := temporary.Write(data)
	closeErr := temporary.Close()
	if writeErr != nil {
		return writeErr
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(temporary.Name(), filepath.Join(dir, name))
}
