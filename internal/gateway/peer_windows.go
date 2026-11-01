package gateway

import (
	"context"
	"errors"
	"net"
	"time"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

// Registration supplies the current per-start link pipe. Verify the actual
// connected handle; no status-discovery extension is needed.
func dialKitshn(ctx context.Context, config Config) (net.Conn, error) {
	if !validLinkPipe(config.LinkSocket) {
		return nil, errors.New("Kitshn did not supply a local link pipe")
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	return trustedWindowsPipe(ctx, config.LinkSocket)
}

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
