// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
// Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.

// Package mailtest provides a fake SMTP server for tests.
package mailtest

import (
	"encoding/base64"
	"net"
	"net/textproto"
	"strings"
	"testing"
)

// FakeServer is a minimal SMTP server used by tests (plain, AUTH PLAIN/LOGIN).
type FakeServer struct {
	Addr     string
	Messages chan string
	Auth     chan string
	ln       net.Listener
}

// StartFake listens on a random local port until the test ends.
func StartFake(t testing.TB) *FakeServer {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &FakeServer{Addr: ln.Addr().String(), Messages: make(chan string, 8), Auth: make(chan string, 8), ln: ln}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go f.serve(c)
		}
	}()
	return f
}

func (f *FakeServer) serve(c net.Conn) {
	defer c.Close()
	tp := textproto.NewConn(c)
	tp.PrintfLine("220 fake ESMTP")
	for {
		l, err := tp.ReadLine()
		if err != nil {
			return
		}
		cmd := strings.ToUpper(strings.Fields(l + " x")[0])
		switch cmd {
		case "EHLO", "HELO":
			tp.PrintfLine("250-fake\r\n250-AUTH PLAIN LOGIN\r\n250 8BITMIME")
		case "AUTH":
			parts := strings.Fields(l)
			if len(parts) == 3 {
				b, _ := base64.StdEncoding.DecodeString(parts[2])
				f.Auth <- string(b)
			}
			tp.PrintfLine("235 ok")
		case "MAIL", "RCPT":
			tp.PrintfLine("250 ok")
		case "DATA":
			tp.PrintfLine("354 go")
			b, _ := tp.ReadDotBytes()
			f.Messages <- string(b)
			tp.PrintfLine("250 queued")
		case "QUIT":
			tp.PrintfLine("221 bye")
			return
		default:
			tp.PrintfLine("502 no")
		}
	}
}
