// SPDX-License-Identifier: BSD-2-Clause
//go:build linux && amd64

package trace

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

var errUnmapped = errors.New("no matching mapped libfabric.so or libefa-fi.so inode, check the host PID and --lib")

// Attach to the exact device and inode mapped into the selected process.
// --lib accepts the host's path to the same inode when mount namespaces differ.
func mappedLibrary(pid int, specified string) (string, error) {
	f, err := os.Open(fmt.Sprintf("/proc/%d/maps", pid))
	if err != nil {
		return "", err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	found := map[string]string{}
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 6 || !strings.Contains(fields[1], "x") {
			continue
		}
		name := strings.Join(fields[5:], " ")
		if !filepath.IsAbs(name) || !libName(name) || strings.HasSuffix(name, " (deleted)") {
			continue
		}
		path := specified
		if path == "" {
			path = fmt.Sprintf("/proc/%d/root%s", pid, filepath.Clean(name))
		}
		st, err := os.Stat(path)
		if err != nil || !st.Mode().IsRegular() {
			continue
		}
		raw := st.Sys().(*syscall.Stat_t)
		var major, minor uint32
		if _, err := fmt.Sscanf(fields[3], "%x:%x", &major, &minor); err != nil {
			continue
		}
		if raw.Ino != mustInode(fields[4]) || major != unix.Major(raw.Dev) || minor != unix.Minor(raw.Dev) {
			continue
		}
		found[fields[3]+":"+fields[4]] = path
	}
	if err := sc.Err(); err != nil {
		return "", err
	}
	if len(found) == 0 {
		return "", errUnmapped
	}
	if len(found) > 1 {
		return "", errors.New("multiple mapped libfabric/provider images, select one with --lib")
	}
	for _, v := range found {
		return v, nil
	}
	return "", errors.New("no library selected")
}

func mustInode(s string) uint64 { n, _ := strconv.ParseUint(s, 10, 64); return n }

func checkPID(pid int) error {
	if pid < 1 || pid > 1<<31-1 {
		return errors.New("a positive host process ID is required (--pid)")
	}
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return err
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "Tgid:") && strings.TrimSpace(line[5:]) == strconv.Itoa(pid) {
			return nil
		}
	}
	return errors.New("use the host thread group leader PID, not a worker TID")
}
