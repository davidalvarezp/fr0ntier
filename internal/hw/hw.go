// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
// Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.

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

func cstr[T int8 | uint8](b []T) string {
	var s []byte
	for _, c := range b {
		if c == 0 {
			break
		}
		s = append(s, byte(c))
	}
	return string(s)
}

// Throttled returns the Raspberry Pi firmware throttling bitmask, or -1.
//
//	bit0 under-voltage now, bit1 freq capped, bit2 throttled, bit3 soft temp limit
//	bit16..19 same flags "has occurred since boot".
func Throttled() int64 {
	for _, p := range []string{"/sys/devices/platform/soc/soc:firmware/get_throttled", "/sys/devices/platform/soc@107c000000/soc@107c000000:firmware/get_throttled"} {
		if v := read(p); v != "" {
			n, err := strconv.ParseInt(v, 16, 64)
			if err == nil {
				return n
			}
		}
	}
	if _, err := exec.LookPath("vcgencmd"); err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		out, err := exec.CommandContext(ctx, "vcgencmd", "get_throttled").Output()
		if err == nil {
			s := strings.TrimSpace(string(out))
			if i := strings.Index(s, "0x"); i >= 0 {
				n, err := strconv.ParseInt(s[i+2:], 16, 64)
				if err == nil {
					return n
				}
			}
		}
	}
	return -1
}
