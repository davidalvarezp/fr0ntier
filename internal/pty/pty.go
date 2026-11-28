// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
// Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.

// Package pty starts processes on a pseudo terminal (Linux, no cgo).
package pty

import (
	"errors"
	"os"
	"os/exec"
	"strconv"
	"syscall"
	"unsafe"
)

func ioctl(fd, req, arg uintptr) error {
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, fd, req, arg); e != 0 {
		return e
	}
	return nil
}

// Open allocates a new pty pair.
func Open() (master, slave *os.File, err error) {
	m, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, err
	}
	var unlock int32
	if err := ioctl(m.Fd(), syscall.TIOCSPTLCK, uintptr(unsafe.Pointer(&unlock))); err != nil {
		m.Close()
		return nil, nil, err
	}
	var n uint32
	if err := ioctl(m.Fd(), syscall.TIOCGPTN, uintptr(unsafe.Pointer(&n))); err != nil {
		m.Close()
		return nil, nil, err
	}
	s, err := os.OpenFile("/dev/pts/"+strconv.Itoa(int(n)), os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		m.Close()
		return nil, nil, err
	}
	return m, s, nil
}

type winsize struct{ Rows, Cols, X, Y uint16 }

// Setsize resizes the terminal.
func Setsize(f *os.File, cols, rows int) error {
	if cols <= 0 || rows <= 0 {
		return errors.New("bad size")
	}
	ws := winsize{Rows: uint16(rows), Cols: uint16(cols)}
	return ioctl(f.Fd(), syscall.TIOCSWINSZ, uintptr(unsafe.Pointer(&ws)))
}

// Start runs cmd attached to a new pty and returns the master side.
func Start(cmd *exec.Cmd, cols, rows int) (*os.File, error) {
	m, s, err := Open()
	if err != nil {
		return nil, err
	}
	defer s.Close()
	_ = Setsize(m, cols, rows)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = s, s, s
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	if err := cmd.Start(); err != nil {
		m.Close()
		return nil, err
	}
	return m, nil
}

// MakeRaw puts a local terminal into raw mode and returns a restore func.
func MakeRaw(fd uintptr) (func(), error) {
	var old syscall.Termios
	if err := ioctl(fd, syscall.TCGETS, uintptr(unsafe.Pointer(&old))); err != nil {
		return nil, err
	}
	raw := old
	raw.Iflag &^= syscall.IGNBRK | syscall.BRKINT | syscall.PARMRK | syscall.ISTRIP | syscall.INLCR | syscall.IGNCR | syscall.ICRNL | syscall.IXON
	raw.Oflag &^= syscall.OPOST
	raw.Lflag &^= syscall.ECHO | syscall.ECHONL | syscall.ICANON | syscall.ISIG | syscall.IEXTEN
	raw.Cflag &^= syscall.CSIZE | syscall.PARENB
	raw.Cflag |= syscall.CS8
	raw.Cc[syscall.VMIN], raw.Cc[syscall.VTIME] = 1, 0
	if err := ioctl(fd, syscall.TCSETS, uintptr(unsafe.Pointer(&raw))); err != nil {
		return nil, err
	}
	return func() { _ = ioctl(fd, syscall.TCSETS, uintptr(unsafe.Pointer(&old))) }, nil
}

// GetSize returns the size of a local terminal.
func GetSize(fd uintptr) (cols, rows int) {
	var ws winsize
	if ioctl(fd, syscall.TIOCGWINSZ, uintptr(unsafe.Pointer(&ws))) != nil {
		return 80, 24
	}
	return int(ws.Cols), int(ws.Rows)
}
