package relay

import (
	"bufio"
	"bytes"
	"io"
	"strings"
	"testing"
)

// TestRouteCookiesAreHostOnly (audit F11): a route target cannot set a cookie on a parent domain such as hsulab.net,
// in a plain response or in the head of an upgrade; the bytes after the head pass unchanged.
func TestRouteCookiesAreHostOnly(t *testing.T) {
	if got := hostOnlyCookie("sid=x; Path=/; Domain=.hsulab.net; HttpOnly"); got != "sid=x; Path=/; HttpOnly" {
		t.Fatalf("plain response cookie %q", got)
	}
	in := "HTTP/1.1 100 Continue\r\n\r\n" +
		"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nset-cookie: a=b; domain=hsulab.net; Secure\r\n\r\n" +
		"frame-bytes"
	br := bufio.NewReader(strings.NewReader(in))
	var out bytes.Buffer
	if err := copyResponseHeads(&out, br); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.ToLower(out.String()), "domain") {
		t.Fatalf("upgrade head kept a cookie domain: %q", out.String())
	}
	if !strings.Contains(out.String(), "a=b; Secure") || !strings.HasPrefix(out.String(), "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 101") {
		t.Fatalf("upgrade head %q", out.String())
	}
	rest, _ := io.ReadAll(br)
	if string(rest) != "frame-bytes" {
		t.Fatalf("bytes after the head %q", rest)
	}
	huge := bufio.NewReader(strings.NewReader("HTTP/1.1 101 OK\r\n" + strings.Repeat("X-A: "+strings.Repeat("a", 1000)+"\r\n", 100)))
	if err := copyResponseHeads(io.Discard, huge); err == nil {
		t.Fatal("an oversized head was copied")
	}
}

// TestRouteCookieFoldingCannotKeepDomain (review L1): an obs-fold continuation line is joined to its header before the
// Domain rewrite, and no line of the copied head starts with white space, so a folded Domain never reaches the browser.
func TestRouteCookieFoldingCannotKeepDomain(t *testing.T) {
	for name, header := range map[string]string{
		"space fold":     "Set-Cookie: s=x\r\n ;Domain=hsulab.net\r\n",
		"tab fold":       "Set-Cookie: s=x;\r\n\tDomain=.hsulab.net; Path=/\r\n",
		"bare LF":        "Set-Cookie: s=x\n ; domain=hsulab.net\n",
		"folded in name": "X-A: v\r\n Set-Cookie: t=y; Domain=hsulab.net\r\n",
	} {
		in := "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n" + header + "\r\nframe"
		br := bufio.NewReader(strings.NewReader(in))
		var out bytes.Buffer
		if err := copyResponseHeads(&out, br); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for _, line := range strings.Split(out.String(), "\r\n") {
			if strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") {
				t.Fatalf("%s: a continuation line was copied: %q", name, out.String())
			}
			if strings.HasPrefix(strings.ToLower(line), "set-cookie:") && strings.Contains(strings.ToLower(line), "domain") {
				t.Fatalf("%s: a cookie kept its domain: %q", name, out.String())
			}
		}
		if rest, _ := io.ReadAll(br); string(rest) != "frame" {
			t.Fatalf("%s: bytes after the head %q", name, rest)
		}
	}
	// A head line with a raw CR inside a value is refused rather than passed on.
	bad := bufio.NewReader(strings.NewReader("HTTP/1.1 101 OK\r\nX-A: a\rSet-Cookie: z=1; Domain=hsulab.net\r\n\r\n"))
	var out bytes.Buffer
	if err := copyResponseHeads(&out, bad); err == nil && strings.Contains(strings.ToLower(out.String()), "domain") {
		t.Fatalf("a CR inside a value smuggled a cookie: %q", out.String())
	}
}
