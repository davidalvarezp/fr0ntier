// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
// Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.

package vpnauth

import (
	"fmt"
	"html"
	"strings"

	"github.com/davidalvarezp/fr0ntier/internal/auth"
	"github.com/davidalvarezp/fr0ntier/internal/config"
	"github.com/davidalvarezp/fr0ntier/internal/mail"
	"github.com/davidalvarezp/fr0ntier/internal/qr"
)

func site(c *config.Config) string {
	if c.System.Domain != "" {
		return c.System.Hostname + "." + c.System.Domain
	}
	return c.System.Hostname
}

func greeting(u *config.User) string {
	if u.FullName != "" {
		return "Hello " + u.FullName + ","
	}
	return "Hello " + u.Name + ","
}

// page wraps an e-mail body in a small, client-safe HTML layout.
func page(title, body, host string) string {
	return `<!DOCTYPE html><html><body style="margin:0;padding:0;background:#f3f5f3;font-family:Segoe UI,Helvetica,Arial,sans-serif;color:#1b2420">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#f3f5f3;padding:24px 0"><tr><td align="center">
<table role="presentation" width="560" cellpadding="0" cellspacing="0" style="max-width:560px;background:#ffffff;border:1px solid #dde3dd;border-radius:10px">
<tr><td style="padding:18px 28px;border-bottom:3px solid #00b300;font-size:18px;font-weight:700;letter-spacing:.04em;color:#006600">fr0ntier</td></tr>
<tr><td style="padding:26px 28px 8px;font-size:15px;line-height:1.55">
<h1 style="font-size:20px;margin:0 0 14px;color:#1b2420">` + html.EscapeString(title) + `</h1>` + body + `</td></tr>
<tr><td style="padding:14px 28px 22px;font-size:12px;color:#6b776f">Sent automatically by the fr0ntier firewall ` + html.EscapeString(host) + `. Do not reply to this message.</td></tr>
</table></td></tr></table></body></html>`
}

// CodeMessage is the e-mail with a one-time VPN verification code.
func CodeMessage(c *config.Config, u *config.User, code string) mail.Message {
	min := c.Auth.EmailCodeTTLSec / 60
	if min < 1 {
		min = 1
	}
	host := site(c)
	text := fmt.Sprintf("%s\n\nYour VPN verification code is:\n\n    %s\n\nIt expires in %d minutes. If you did not try to connect to the VPN, "+
		"change your password and contact your administrator.\n\n-- fr0ntier firewall %s\n", greeting(u), code, min, host)
	body := fmt.Sprintf(`<p>%s</p><p>Your VPN verification code is:</p>
<p style="font-size:30px;font-weight:700;letter-spacing:.3em;font-family:Consolas,Menlo,monospace;background:#eef7ee;border:1px solid #cfe9cf;border-radius:8px;padding:14px 18px;text-align:center;color:#006600">%s</p>
<p>It expires in %d minutes. If you did not try to connect to the VPN, change your password and contact your administrator.</p>`,
		html.EscapeString(greeting(u)), html.EscapeString(code), min)
	return mail.Message{To: []string{u.Email}, Subject: fmt.Sprintf("VPN verification code: %s", code), Text: text,
		HTML: page("VPN verification code", body, host)}
}

// Profile is a VPN profile attached to an activation e-mail.
type Profile struct {
	Instance string
	Name     string
	Data     []byte
}

// ActivationMessage is the welcome e-mail of a VPN user: instructions, the
// authenticator QR code (when the user has TOTP) and optionally the profile.
func ActivationMessage(c *config.Config, u *config.User, prof *Profile) (mail.Message, error) {
	host := site(c)
	var text, body strings.Builder
	fmt.Fprintf(&text, "%s\n\nA VPN account was created for you on %s.\n\nUser name: %s\n", greeting(u), host, u.Name)
	fmt.Fprintf(&body, `<p>%s</p><p>A VPN account was created for you on <b>%s</b>.</p>
<table cellpadding="0" cellspacing="0" style="font-size:14px;margin:0 0 14px"><tr><td style="padding:2px 14px 2px 0;color:#6b776f">User name</td><td style="font-family:Consolas,Menlo,monospace"><b>%s</b></td></tr></table>`,
		html.EscapeString(greeting(u)), html.EscapeString(host), html.EscapeString(u.Name))
	steps := []string{"Install an OpenVPN client: OpenVPN Connect (Windows, macOS, iOS, Android) or OpenVPN / NetworkManager on Linux."}
	if prof != nil {
		steps = append(steps, fmt.Sprintf("Import the attached profile %s.", prof.Name))
	} else {
		steps = append(steps, "Import the VPN profile given by your administrator.")
	}
	steps = append(steps, "Connect with your user name and the password given by your administrator.")
	msg := mail.Message{To: []string{u.Email}, Subject: "Your VPN access to " + host}
	switch u.TwoFactor {
	case "totp":
		if u.TOTPSecret == "" {
			return msg, fmt.Errorf("user %q has no authenticator secret yet - commit the configuration first", u.Name)
		}
		uri := auth.TOTPURI(c.Auth.TOTPIssuer, u.Name, u.TOTPSecret)
		code, err := qr.Encode(uri)
		if err != nil {
			return msg, err
		}
		msg.Attachments = append(msg.Attachments, mail.Attachment{Name: "authenticator.png", ContentType: "image/png", Data: code.PNG(6), CID: "totp-qr"})
		steps = append(steps, "When asked for the authenticator code, type the 6-digit code shown by your authenticator app.")
		fmt.Fprintf(&text, "\nTwo-factor authentication: scan the QR code in the HTML version of this e-mail with an authenticator app "+
			"(Google Authenticator, Microsoft Authenticator, Aegis, 2FAS...) or add this key manually:\n\n    %s\n", u.TOTPSecret)
		fmt.Fprintf(&body, `<p><b>Two-factor authentication.</b> Scan this QR code with an authenticator app (Google Authenticator, Microsoft Authenticator, Aegis, 2FAS…):</p>
<p style="text-align:center"><img src="cid:totp-qr" width="220" height="220" alt="Authenticator QR code" style="border:1px solid #dde3dd;border-radius:8px"></p>
<p style="font-size:13px;color:#6b776f">Or add this key manually: <span style="font-family:Consolas,Menlo,monospace;color:#1b2420">%s</span></p>`, html.EscapeString(spaced(u.TOTPSecret)))
	case "email":
		steps = append(steps, "When asked for a verification code, check your e-mail: a new code is sent at every connection.")
		fmt.Fprintf(&body, `<p><b>Two-factor authentication.</b> Every time you connect, a verification code is sent to this address.</p>`)
		fmt.Fprintf(&text, "\nTwo-factor authentication: every time you connect, a verification code is sent to this address.\n")
	}
	text.WriteString("\nHow to connect:\n")
	body.WriteString(`<p><b>How to connect</b></p><ol style="padding-left:20px;margin-top:0">`)
	for i, s := range steps {
		fmt.Fprintf(&text, "  %d. %s\n", i+1, s)
		fmt.Fprintf(&body, "<li style=\"margin-bottom:6px\">%s</li>", html.EscapeString(s))
	}
	body.WriteString("</ol>")
	if u.Expires != "" {
		fmt.Fprintf(&text, "\nYour access expires on %s.\n", u.Expires)
		fmt.Fprintf(&body, "<p>Your access expires on <b>%s</b>.</p>", html.EscapeString(u.Expires))
	}
	if prof != nil {
		body.WriteString(`<p style="font-size:13px;color:#8a5a00;background:#fff7e6;border:1px solid #f3dfb1;border-radius:8px;padding:10px 12px">The attached profile contains your personal key. Do not share it.</p>`)
		msg.Attachments = append(msg.Attachments, mail.Attachment{Name: prof.Name, ContentType: "application/x-openvpn-profile", Data: prof.Data})
	}
	fmt.Fprintf(&text, "\n-- fr0ntier firewall %s\n", host)
	msg.Text, msg.HTML = text.String(), page("Your VPN access", body.String(), host)
	return msg, nil
}

// TestMessage is sent by "Send test e-mail".
func TestMessage(c *config.Config, to string) mail.Message {
	host := site(c)
	return mail.Message{To: []string{to}, Subject: "fr0ntier test e-mail",
		Text: fmt.Sprintf("This is a test e-mail from the fr0ntier firewall %s. The e-mail server settings work.\n", host),
		HTML: page("Test e-mail", `<p>This is a test e-mail. The e-mail server settings of the firewall work.</p>`, host)}
}

func spaced(s string) string {
	var b strings.Builder
	for i, r := range s {
		if i > 0 && i%4 == 0 {
			b.WriteByte(' ')
		}
		b.WriteRune(r)
	}
	return b.String()
}
