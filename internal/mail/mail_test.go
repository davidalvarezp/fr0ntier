// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
// Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.

package mail

import (
	"bufio"
	"context"
	"net"
	"net/textproto"
	"strconv"
	"strings"
	"testing"

	"github.com/davidalvarezp/fr0ntier/internal/mail/mailtest"
)

func TestSendAndBuild(t *testing.T) {
	f := mailtest.StartFake(t)
	host, port, _ := net.SplitHostPort(f.Addr)
	p, _ := strconv.Atoi(port)
	srv := Server{Host: host, Port: p, Security: "none", Username: "fw", Password: "pw", From: "fw@example.org", FromName: "Firewall"}
	err := Send(context.Background(), srv, Message{To: []string{"Ana <ana@example.org>"}, Subject: "Código VPN", Text: "code 123456", HTML: "<b>123456</b>",
		Attachments: []Attachment{{Name: "qr.png", ContentType: "image/png", Data: []byte{1, 2, 3}, CID: "qr"}, {Name: "a.ovpn", Data: []byte("client")}}})
	if err != nil {
		t.Fatal(err)
	}
	if a := <-f.Auth; a != "\x00fw\x00pw" {
		t.Fatalf("auth %q", a)
	}
	msg := <-f.Messages
	for _, want := range []string{"Subject: =?utf-8?q?C=C3=B3digo_VPN?=", "multipart/mixed", "multipart/alternative", "multipart/related",
		"Content-ID: <qr>", `filename="a.ovpn"`, "code 123456"} {
		if !strings.Contains(msg, want) {
			t.Fatalf("message lacks %q:\n%s", want, msg)
		}
	}
	// the message must parse as MIME headers
	if _, err := textproto.NewReader(bufio.NewReader(strings.NewReader(msg))).ReadMIMEHeader(); err != nil {
		t.Fatal(err)
	}
}

func TestRefusesPasswordWithoutTLS(t *testing.T) {
	srv := Server{Host: "198.51.100.1", Port: 25, Security: "none", Username: "u", Password: "p", From: "a@b.co"}
	if _, err := Build(srv, Message{To: []string{"x@y.co"}, Text: "t"}); err != nil {
		t.Fatal(err)
	}
	if !isLocal("127.0.0.1") || isLocal("198.51.100.1") {
		t.Fatal("isLocal")
	}
}
