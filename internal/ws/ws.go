// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/vixia
// Additional terms (AGPL-3.0 section 7): keep the "Vixia | By dap" attribution - see NOTICE.

// Package ws is a small RFC 6455 WebSocket server implementation.
package ws

import (
	"bufio"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	OpText   = 1
	OpBinary = 2
	OpClose  = 8
	OpPing   = 9
	OpPong   = 10
	guid     = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
	maxMsg   = 1 << 20
)

type Conn struct {
	c  net.Conn
	br *bufio.Reader
	wm sync.Mutex
}
