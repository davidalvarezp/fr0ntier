// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/vixia
// Additional terms (AGPL-3.0 section 7): keep the "Vixia | By dap" attribution - see NOTICE.

// Package hw detects board and operating system facts (Raspberry Pi aware).
package hw

import (
	"bufio"
	"context"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
)

type Info struct {
	Model    string `json:"model"`
	Serial   string `json:"serial"`
	Arch     string `json:"arch"`
	CPUs     int    `json:"cpus"`
	CPUModel string `json:"cpu_model"`
	MemTotal uint64 `json:"mem_total"`
	Kernel   string `json:"kernel"`
	OS       string `json:"os"`
	Hostname string `json:"hostname"`
	BootTime int64  `json:"boot_time"`
	IsPi     bool   `json:"is_raspberry_pi"`
	RootDev  string `json:"root_device"`
	OnSDCard bool   `json:"root_on_sdcard"`
}

func read(p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	return strings.TrimRight(strings.TrimSpace(string(b)), "\x00")
}
