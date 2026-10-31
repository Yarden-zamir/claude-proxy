package gateway

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net"
	"regexp"
	"strings"
	"time"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

var windowsLinkSuffix = regexp.MustCompile(`^-link-[0-9a-f]{16}$`)

// The name changes on each daemon start. Ask its checked control pipe for the current link on each dial,
// then check the actual link handle as well; a check on a different connection cannot protect this one.
func dialKitshn(ctx context.Context, config Config) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	control, err := trustedWindowsPipe(ctx, config.KitshnControlPipe)
	if err != nil {
		return nil, err
	}
	defer control.Close()
	deadline, _ := ctx.Deadline()
	if err := control.SetDeadline(deadline); err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = control.Close() })
	defer stop()
	if _, err := control.Write([]byte("{\"id\":\"1\",\"type\":\"status\"}\n")); err != nil {
		return nil, err
	}
	scanner := bufio.NewScanner(control)
	scanner.Buffer(make([]byte, 1024), 65537)
	if !scanner.Scan() {
		return nil, errors.New("Kitshn did not return a bounded status answer")
	}
	var answer struct {
		ID     string `json:"id"`
		Type   string `json:"type"`
		Status struct {
			LinkSocket *string `json:"linkSocket"`
		} `json:"status"`
	}
	if json.Unmarshal(scanner.Bytes(), &answer) != nil || answer.ID != "1" || answer.Type != "status" || answer.Status.LinkSocket == nil {
		return nil, errors.New("Kitshn did not return a current link pipe")
	}
	path := *answer.Status.LinkSocket
	if len(path) <= len(config.KitshnControlPipe) ||
		!strings.EqualFold(path[:len(config.KitshnControlPipe)], config.KitshnControlPipe) ||
		!windowsLinkSuffix.MatchString(path[len(config.KitshnControlPipe):]) {
		return nil, errors.New("Kitshn returned an unexpected link pipe")
	}
	return trustedWindowsPipe(ctx, path)
}

// Only a server running as this Windows user is trusted, matching Kitshn's local pipe boundary.
func trustedWindowsPipe(ctx context.Context, path string) (net.Conn, error) {
	conn, err := winio.DialPipeContext(ctx, path)
	if err != nil {
		return nil, err
	}
	self, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err == nil {
		err = verifyWindowsPipePeer(conn, self.User.Sid)
	}
	if err != nil {
		_ = conn.Close()
		return nil, errors.New("Kitshn pipe server is not the expected Windows user")
	}
	return conn, nil
}

func verifyWindowsPipePeer(conn net.Conn, expected *windows.SID) error {
	handle, ok := conn.(interface{ Fd() uintptr })
	if !ok || expected == nil {
		return errors.New("cannot inspect the connected pipe")
	}
	var pid uint32
	if err := windows.GetNamedPipeServerProcessId(windows.Handle(handle.Fd()), &pid); err != nil || pid == 0 {
		return errors.New("cannot identify the pipe server")
	}
	process, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(process)
	var token windows.Token
	if err := windows.OpenProcessToken(process, windows.TOKEN_QUERY, &token); err != nil {
		return err
	}
	defer token.Close()
	user, err := token.GetTokenUser()
	if err != nil || !windows.EqualSid(user.User.Sid, expected) {
		return errors.New("pipe server has a different user")
	}
	return nil
}
