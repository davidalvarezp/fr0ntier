// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
// Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.

// Package mail sends e-mail through the SMTP server configured in fr0ntier
// (one-time codes, authenticator activation, alert notifications). It
// supports implicit TLS (465), STARTTLS (587) and plain SMTP, with PLAIN or
// LOGIN authentication, and builds standards-compliant MIME messages with
// alternative text/HTML bodies, inline images and attachments.
package mail

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/smtp"
	"os"
	"strconv"
	"strings"
	"time"
)

// Server is an outgoing SMTP server.
type Server struct {
	Host     string
	Port     int
	Security string // starttls, tls, none
	Username string
	Password string
	From     string
	FromName string
}

// Attachment is a file attached to (or, with CID set, embedded in) a message.
type Attachment struct {
	Name        string
	ContentType string
	Data        []byte
	CID         string // inline image referenced as cid:<CID> from the HTML body
}

// Message is an e-mail to send.
type Message struct {
	To          []string
	Subject     string
	Text        string
	HTML        string
	Attachments []Attachment
}

// Timeout bounds the whole SMTP conversation.
var Timeout = 20 * time.Second

// Send delivers a message.
func Send(ctx context.Context, srv Server, m Message) error {
	if srv.Host == "" {
		return errors.New("no SMTP server configured")
	}
	from, err := mail.ParseAddress(srv.From)
	if err != nil {
		return fmt.Errorf("invalid sender address: %w", err)
	}
	if len(m.To) == 0 {
		return errors.New("no recipient")
	}
	var rcpt []string
	for _, t := range m.To {
		a, err := mail.ParseAddress(t)
		if err != nil {
			return fmt.Errorf("invalid recipient %q", t)
		}
		rcpt = append(rcpt, a.Address)
	}
	body, err := Build(srv, m)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, Timeout)
	defer cancel()
	addr := net.JoinHostPort(srv.Host, strconv.Itoa(srv.Port))
	tcfg := &tls.Config{ServerName: srv.Host, MinVersion: tls.VersionTLS12}
	d := &net.Dialer{}
	var conn net.Conn
	if srv.Security == "tls" {
		conn, err = (&tls.Dialer{NetDialer: d, Config: tcfg}).DialContext(ctx, "tcp", addr)
	} else {
		conn, err = d.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return fmt.Errorf("connect %s: %w", addr, err)
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	c, err := smtp.NewClient(conn, srv.Host)
	if err != nil {
		conn.Close()
		return fmt.Errorf("smtp greeting: %w", err)
	}
	defer c.Close()
	host, _ := os.Hostname()
	if host == "" {
		host = "fr0ntier"
	}
	if err := c.Hello(host); err != nil {
		return fmt.Errorf("EHLO: %w", err)
	}
	tlsOn := srv.Security == "tls"
	if srv.Security == "starttls" {
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return errors.New("the server does not offer STARTTLS")
		}
		if err := c.StartTLS(tcfg); err != nil {
			return fmt.Errorf("STARTTLS: %w", err)
		}
		tlsOn = true
	}
	if srv.Username != "" {
		if !tlsOn && !isLocal(srv.Host) {
			return errors.New("refusing to send the SMTP password without TLS - use STARTTLS or TLS")
		}
		_, mechs := c.Extension("AUTH")
		var a smtp.Auth
		switch {
		case strings.Contains(strings.ToUpper(mechs), "PLAIN"):
			a = smtp.PlainAuth("", srv.Username, srv.Password, srv.Host)
		case strings.Contains(strings.ToUpper(mechs), "LOGIN"):
			a = &loginAuth{srv.Username, srv.Password}
		default:
			return fmt.Errorf("no supported authentication mechanism (server offers %q)", mechs)
		}
		if err := c.Auth(a); err != nil {
			return fmt.Errorf("authentication failed: %w", err)
		}
	}
	if err := c.Mail(from.Address); err != nil {
		return fmt.Errorf("MAIL FROM: %w", err)
	}
	for _, r := range rcpt {
		if err := c.Rcpt(r); err != nil {
			return fmt.Errorf("RCPT TO %s: %w", r, err)
		}
	}
	w, err := c.Data()
	if err != nil {
		return fmt.Errorf("DATA: %w", err)
	}
	if _, err := w.Write(body); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return fmt.Errorf("message rejected: %w", err)
	}
	return c.Quit()
}

func isLocal(h string) bool {
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// loginAuth implements the LOGIN mechanism (Microsoft 365 and others).
type loginAuth struct{ user, pass string }

func (a *loginAuth) Start(s *smtp.ServerInfo) (string, []byte, error) {
	if !s.TLS && !isLocal(s.Name) {
		return "", nil, errors.New("unencrypted connection")
	}
	return "LOGIN", nil, nil
}

func (a *loginAuth) Next(from []byte, more bool) ([]byte, error) {
	if !more {
		return nil, nil
	}
	switch strings.ToLower(strings.TrimSpace(string(from))) {
	case "username:", "username":
		return []byte(a.user), nil
	case "password:", "password":
		return []byte(a.pass), nil
	}
	return nil, fmt.Errorf("unexpected LOGIN challenge %q", from)
}

func boundary() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return "fr0ntier-" + hex.EncodeToString(b)
}

func header(h *bytes.Buffer, k, v string) { fmt.Fprintf(h, "%s: %s\r\n", k, v) }

func qp(s string) []byte {
	var b bytes.Buffer
	w := quotedprintable.NewWriter(&b)
	_, _ = w.Write([]byte(strings.ReplaceAll(strings.ReplaceAll(s, "\r\n", "\n"), "\n", "\r\n")))
	_ = w.Close()
	return b.Bytes()
}

func b64(data []byte) []byte {
	enc := base64.StdEncoding.EncodeToString(data)
	var b bytes.Buffer
	for len(enc) > 76 {
		b.WriteString(enc[:76] + "\r\n")
		enc = enc[76:]
	}
	b.WriteString(enc + "\r\n")
	return b.Bytes()
}

// Build renders the RFC 5322 / MIME message.
func Build(srv Server, m Message) ([]byte, error) {
	from := (&mail.Address{Name: srv.FromName, Address: srv.From}).String()
	var h bytes.Buffer
	header(&h, "From", from)
	header(&h, "To", strings.Join(m.To, ", "))
	header(&h, "Subject", mime.QEncoding.Encode("utf-8", m.Subject))
	header(&h, "Date", time.Now().Format(time.RFC1123Z))
	id := make([]byte, 16)
	_, _ = rand.Read(id)
	dom := "fr0ntier.local"
	if i := strings.LastIndex(srv.From, "@"); i >= 0 {
		dom = strings.Trim(srv.From[i+1:], "> ")
	}
	header(&h, "Message-ID", fmt.Sprintf("<%s@%s>", hex.EncodeToString(id), dom))
	header(&h, "MIME-Version", "1.0")
	header(&h, "Auto-Submitted", "auto-generated")
	header(&h, "X-Mailer", "fr0ntier")

	var inline, attach []Attachment
	for _, a := range m.Attachments {
		if a.CID != "" {
			inline = append(inline, a)
		} else {
			attach = append(attach, a)
		}
	}
	// alternative part (text + html[+related inline images])
	var alt bytes.Buffer
	altB := boundary()
	textPart := func(b *bytes.Buffer, ct, body string) {
		fmt.Fprintf(b, "Content-Type: %s; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n", ct)
		b.Write(qp(body))
		b.WriteString("\r\n")
	}
	if m.HTML == "" {
		textPart(&alt, "text/plain", m.Text)
	} else {
		fmt.Fprintf(&alt, "Content-Type: multipart/alternative; boundary=%q\r\n\r\n", altB)
		fmt.Fprintf(&alt, "--%s\r\n", altB)
		textPart(&alt, "text/plain", m.Text)
		fmt.Fprintf(&alt, "--%s\r\n", altB)
		if len(inline) == 0 {
			textPart(&alt, "text/html", m.HTML)
		} else {
			relB := boundary()
			fmt.Fprintf(&alt, "Content-Type: multipart/related; boundary=%q\r\n\r\n--%s\r\n", relB, relB)
			textPart(&alt, "text/html", m.HTML)
			for _, a := range inline {
				fmt.Fprintf(&alt, "--%s\r\nContent-Type: %s; name=%q\r\nContent-Transfer-Encoding: base64\r\nContent-ID: <%s>\r\nContent-Disposition: inline; filename=%q\r\n\r\n",
					relB, a.ContentType, a.Name, a.CID, a.Name)
				alt.Write(b64(a.Data))
			}
			fmt.Fprintf(&alt, "--%s--\r\n", relB)
		}
		fmt.Fprintf(&alt, "--%s--\r\n", altB)
	}
	if len(attach) == 0 {
		h.Write(alt.Bytes())
		return h.Bytes(), nil
	}
	mixB := boundary()
	fmt.Fprintf(&h, "Content-Type: multipart/mixed; boundary=%q\r\n\r\n--%s\r\n", mixB, mixB)
	h.Write(alt.Bytes())
	for _, a := range attach {
		ct := a.ContentType
		if ct == "" {
			ct = "application/octet-stream"
		}
		fmt.Fprintf(&h, "--%s\r\nContent-Type: %s; name=%q\r\nContent-Transfer-Encoding: base64\r\nContent-Disposition: attachment; filename=%q\r\n\r\n",
			mixB, ct, a.Name, a.Name)
		h.Write(b64(a.Data))
	}
	fmt.Fprintf(&h, "--%s--\r\n", mixB)
	return h.Bytes(), nil
}
