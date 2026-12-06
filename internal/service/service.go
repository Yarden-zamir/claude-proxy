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
	"runtime"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Yarden-zamir/claude-proxy/internal/coreconfig"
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
var ops = []kitshn.OpSpec{{
	Name:  deploy.OpName,
	Mode:  "call",
	Level: "control",
	Ask:   &kitshn.OpAsk{Text: "Install a claude-proxy release on this machine and restart its gateway[, with {config}].", Secret: []string{"env"}},
}}

type cachedPlacement struct {
	MachineID string          `json:"machineId"`
	Parts     placement.Parts `json:"parts"`
}

type Service struct {
	dataDir    string
	kitshnCLI  string
	instance   string
	clientPath string
	corePort   int
	access     *kitshn.Access
	handler    atomic.Pointer[handlerBox]
	server     *http.Server
	listener   net.Listener
	listenAddr string
	probeStop  context.CancelFunc
	lastState  placement.State
	lastLink   string
	lastCardID string
	lastParts  placement.Parts
	machineID  string
	// cardID is this machine's endpoint card, persisted in cardIDFile; "" until the first publish creates it.
	cardID     string
	serverURL  string
	peers      []kitshn.Peer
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
	core, _ := os.ReadFile(filepath.Join(dataDir, "config.yaml"))
	// An unknown executable stays "", so a deploy refuses instead of replacing the wrong file.
	executable, _ := os.Executable()
	return &Service{dataDir: dataDir, kitshnCLI: kitshnCLI, instance: instance, cardID: cardID, clientPath: filepath.Join(home, ".claude", "settings.json"), corePort: coreconfig.Port(core), access: kitshn.NewAccess(), listen: net.Listen, serveError: make(chan error, 1), loggedOnce: map[string]bool{}, executable: executable, restart: make(chan struct{}, 1)}, nil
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
	// This is an availability cache, never an access grant. A publisher still
	// rejects all calls until the live daemon verifies the visitor.
	if data, err := os.ReadFile(filepath.Join(s.dataDir, "placement-cache.json")); err == nil {
		var cached cachedPlacement
		if len(data) <= 256*1024 && json.Unmarshal(data, &cached) == nil {
			if err := s.apply(ctx, cached.Parts, cached.MachineID, ""); err != nil {
				log.Print("cached proxy placement could not start")
			}
		}
	}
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
	registration, err := client.Register(requestContext, ops)
	cancel()
	if err != nil {
		return err
	}
	if registration.ProtocolWarning != "" {
		s.logOnce(registration.ProtocolWarning)
	}
	// With no card yet, Access stays disconnected and refuses every visitor until the first publish creates the card.
	if s.cardID != "" {
		if err := s.access.Connect(client, s.cardID, kitshn.IdentityHeaders); err != nil {
			return err
		}
	}
	s.serverURL = registration.Server
	s.peers = registration.Peers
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
			} else if event.Type == "reach-changed" {
				s.peers = event.Peers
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
	link := registration.LinkSocket
	if err := s.sync(ctx, client, parts, registration.MachineID, link); err != nil {
		// Keep the authenticated session and last good placement. A bad shared
		// value or transient report failure must not disconnect every machine.
		log.Print("proxy placement update could not complete")
	}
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
		case <-client.Done():
			if ctx.Err() != nil {
				return nil
			}
			// New local turns can fall back immediately. Existing publishing
			// streams end through Access.Disconnect above.
			_ = s.apply(ctx, s.lastParts, s.machineID, "")
			return kitshn.ErrDisconnected
		case event := <-client.Events():
			switch event.Type {
			case "grants-changed":
				s.access.Changed(client)
			case "reach-changed":
				s.peers = event.Peers
				if err := s.sync(ctx, client, parts, registration.MachineID, link); err != nil {
					log.Print("proxy reach update could not complete")
				}
			case "state":
				decoded, ok := decodeStateBlob(event.Blob)
				if !ok {
					log.Print("proxy state push could not be decoded")
					continue
				}
				if err := s.sync(ctx, client, decoded, registration.MachineID, link); err != nil {
					log.Print("proxy placement update could not complete")
				} else {
					parts = decoded
				}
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

func (s *Service) peerCardID(preferredMachine string) string {
	for _, peer := range s.peers {
		// A kitshn v3 card has a generated ID and the kind CardKind; a kitshn 2 peer has no kind.
		if peer.MachineID == preferredMachine && (peer.Kind == kitshn.CardKind || strings.HasPrefix(peer.CardID, "claude-proxy")) {
			return peer.CardID
		}
	}
	return kitshn.CardID(preferredMachine)
}

func (s *Service) logOnce(line string) {
	if !s.loggedOnce[line] {
		s.loggedOnce[line] = true
		log.Print(line)
	}
}

func (s *Service) sync(ctx context.Context, client *kitshn.Client, parts placement.Parts, machineID, link string) error {
	applyErr := s.apply(ctx, parts, machineID, link)
	return errors.Join(applyErr, s.report(ctx, client))
}

func (s *Service) report(ctx context.Context, client *kitshn.Client) error {
	requestContext, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	publishing := s.lastState.Enabled && s.lastState.Role == "publish"
	var withdrawErr error
	status, hostname := s.lastState.Role, ""
	if publishing {
		status, hostname = "online", kitshn.EndpointHostname(s.serverURL, s.machineID)
	} else {
		// Stop the exposure before anything else, as the card update can fail.
		withdrawErr = client.Withdraw(requestContext)
		if !s.lastState.Enabled {
			status = "stopped"
		}
	}
	cardID, err := client.EnsureCard(requestContext, s.cardID, s.machineID, kitshn.EndpointBody(status, hostname))
	if err != nil {
		return errors.Join(withdrawErr, err)
	}
	var newCardErr error
	if cardID != s.cardID {
		// A new card: check visitors against its grants, and keep its ID so a restart does not create another card.
		// Limit: a failed save is not retried in this session, so the next restart creates one more card.
		// Revisit when the data directory can be unwritable for a long time.
		s.cardID = cardID
		newCardErr = errors.Join(s.saveCardID(cardID), s.access.Connect(client, cardID, kitshn.IdentityHeaders))
	}
	if !publishing {
		return errors.Join(withdrawErr, newCardErr)
	}
	return errors.Join(newCardErr, client.Expose(requestContext, cardID, s.machineID, s.serverURL, s.lastState.ListenPort))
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
	if op.Op != deploy.OpName {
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
		MachineID:  machineID,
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

func (s *Service) apply(ctx context.Context, parts placement.Parts, machineID, link string) error {
	state, err := placement.Parse(parts)
	if err != nil {
		return err
	}
	if err := state.ValidateFor(machineID); err != nil {
		return err
	}
	cardID := ""
	if state.Role == "client" && link != "" {
		cardID = s.peerCardID(state.PreferredMachine)
	}
	if s.configured && state == s.lastState && link == s.lastLink && cardID == s.lastCardID && machineID == s.machineID {
		return nil
	}
	if !state.Enabled {
		// Disabled placement stops sharing/routing; local Claude can keep using
		// its independently supervised core, including after a cached restart.
		var clientErr error
		if s.corePort > 0 && s.corePort <= 65535 {
			if err := configureClient(s.clientPath, s.dataDir, fmt.Sprintf("http://127.0.0.1:%d", s.corePort)); err != nil {
				clientErr = err
			}
		}
		s.stop()
		s.lastState, s.lastLink, s.lastCardID, s.configured = state, link, cardID, true
		s.lastParts, s.machineID = parts, machineID
		s.remember(parts, machineID)
		if clientErr != nil {
			s.configured = false
		}
		return clientErr
	}
	config := gateway.Config{Mode: "router", Listen: fmt.Sprintf("127.0.0.1:%d", state.ListenPort), LocalURL: fmt.Sprintf("http://127.0.0.1:%d", state.ProxyPort), KeyFile: filepath.Join(s.dataDir, "client-key")}
	var handler http.Handler
	var router *gateway.Gateway
	if state.Role == "publish" {
		config.Mode, config.KeyFile = "guard", ""
		handler, err = gateway.NewPublisher(config, filepath.Join(s.dataDir, "client-key"), s.access)
	} else {
		if state.Role == "client" && link != "" {
			config.LinkSocket, config.PreferredMachine, config.CardID, config.ProbeIntervalSeconds = link, state.PreferredMachine, cardID, state.ProbeIntervalSeconds
		}
		router, err = gateway.New(config)
		handler = router
	}
	if err != nil {
		return err
	}
	var listener net.Listener
	if s.server == nil || s.listenAddr != config.Listen {
		listener, err = s.listen("tcp", config.Listen)
		if err != nil {
			return errors.New("cannot bind proxy listener; another service may use the port")
		}
	}
	baseURL := "http://" + config.Listen
	if state.Role == "publish" {
		baseURL = config.LocalURL
	}
	if err := configureClient(s.clientPath, s.dataDir, baseURL); err != nil {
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
	if s.probeStop != nil {
		s.probeStop()
	}
	s.handler.Store(&handlerBox{handler})
	if router != nil {
		probeContext, cancel := context.WithCancel(ctx)
		s.probeStop = cancel
		go router.RunProbes(probeContext)
	}
	s.lastState, s.lastLink, s.lastCardID, s.configured = state, link, cardID, true
	s.corePort = state.ProxyPort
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
	if box := s.handler.Load(); box != nil {
		box.handler.ServeHTTP(w, r)
	} else {
		http.Error(w, "Proxy unavailable", http.StatusServiceUnavailable)
	}
}

func (s *Service) stop() {
	if s.probeStop != nil {
		s.probeStop()
		s.probeStop = nil
	}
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
