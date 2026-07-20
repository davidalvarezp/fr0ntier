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

func Detect() Info {
	i := Info{Arch: runtime.GOARCH, CPUs: runtime.NumCPU()}
	i.Model = read("/proc/device-tree/model")
	if i.Model == "" {
		i.Model = read("/sys/devices/virtual/dmi/id/product_name")
	}
	if i.Model == "" {
		i.Model = "Generic " + runtime.GOARCH + " system"
	}
	i.IsPi = strings.Contains(i.Model, "Raspberry Pi")
	i.Serial = read("/proc/device-tree/serial-number")
	if fh, err := os.Open("/proc/cpuinfo"); err == nil {
		sc := bufio.NewScanner(fh)
		for sc.Scan() {
			l := sc.Text()
			for _, k := range []string{"model name", "Model", "Hardware"} {
				if strings.HasPrefix(l, k) && i.CPUModel == "" {
					if p := strings.SplitN(l, ":", 2); len(p) == 2 && k == "model name" {
						i.CPUModel = strings.TrimSpace(p[1])
					}
				}
			}
			if strings.HasPrefix(l, "Serial") && i.Serial == "" {
				if p := strings.SplitN(l, ":", 2); len(p) == 2 {
					i.Serial = strings.TrimSpace(p[1])
				}
			}
		}
		fh.Close()
	}
	if i.CPUModel == "" {
		if strings.Contains(i.Model, "Pi 5") {
			i.CPUModel = "Cortex-A76 (BCM2712)"
		} else if strings.Contains(i.Model, "Pi 4") {
			i.CPUModel = "Cortex-A72 (BCM2711)"
		} else if strings.Contains(i.Model, "Pi 3") || strings.Contains(i.Model, "Zero 2") {
			i.CPUModel = "Cortex-A53"
		}
	}
	var si syscall.Sysinfo_t
	if syscall.Sysinfo(&si) == nil {
		i.MemTotal = uint64(si.Totalram) * uint64(si.Unit)
		i.BootTime = time.Now().Unix() - int64(si.Uptime)
	}
	var u syscall.Utsname
	if syscall.Uname(&u) == nil {
		i.Kernel = cstr(u.Release[:])
	}
	i.Hostname, _ = os.Hostname()
	if fh, err := os.Open("/etc/os-release"); err == nil {
		sc := bufio.NewScanner(fh)
		for sc.Scan() {
			if strings.HasPrefix(sc.Text(), "PRETTY_NAME=") {
				i.OS = strings.Trim(strings.TrimPrefix(sc.Text(), "PRETTY_NAME="), `"`)
			}
		}
		fh.Close()
	}
	if fh, err := os.Open("/proc/mounts"); err == nil {
		sc := bufio.NewScanner(fh)
		for sc.Scan() {
			f := strings.Fields(sc.Text())
			if len(f) > 1 && f[1] == "/" {
				i.RootDev = f[0]
				i.OnSDCard = strings.Contains(f[0], "mmcblk")
			}
		}
		fh.Close()
	}
	return i
}
