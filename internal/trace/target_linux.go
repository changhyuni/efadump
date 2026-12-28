// SPDX-License-Identifier: BSD-2-Clause
//go:build linux && amd64

package trace

import (
	"bufio"
	"debug/elf"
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
func mappedLibrary(pid int, specified string) (providerImage, error) {
	f, err := os.Open(fmt.Sprintf("/proc/%d/maps", pid))
	if err != nil {
		return providerImage{}, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	root := fmt.Sprintf("/proc/%d/root", pid)
	found := map[string]providerImage{}
	for sc.Scan() {
		line := sc.Text()
		fields := strings.Fields(line)
		if len(fields) < 6 || !strings.Contains(fields[1], "x") {
			continue
		}
		// The pathname can contain repeated spaces. The first five fields contain no slash.
		_, rest, ok := strings.Cut(line, "/")
		if !ok || !strings.HasPrefix(fields[5], "/") {
			continue
		}
		name := "/" + rest
		if !libName(name) || strings.HasSuffix(name, " (deleted)") {
			continue
		}
		path := specified
		if path == "" {
			path = filepath.Join(root, name)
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
		found[fields[3]+":"+fields[4]] = providerImage{path: path, name: name, targetRoot: root}
	}
	if err := sc.Err(); err != nil {
		return providerImage{}, err
	}
	if len(found) == 0 {
		return providerImage{}, errUnmapped
	}
	if len(found) > 1 {
		return providerImage{}, errors.New("multiple mapped libfabric/provider images, select one with --lib")
	}
	for _, v := range found {
		return v, nil
	}
	return providerImage{}, errors.New("no library selected")
}

// Resolve even absolute debug-package symlinks inside the selected root.
// Pin the file before checking its type so a FIFO or device is never opened
// for reading. A missing or inaccessible tree still permits dynamic symbols.
func targetDebugFile(root, path string) (*elf.File, error) {
	dir, err := unix.Open(root, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) || os.IsPermission(err) {
			return nil, nil
		}
		return nil, err
	}
	defer unix.Close(dir)
	fd, err := unix.Openat2(dir, path, &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_IN_ROOT | unix.RESOLVE_NO_MAGICLINKS,
	})
	if err != nil {
		if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENOSYS) || os.IsPermission(err) {
			return nil, nil
		}
		return nil, err
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return nil, errors.New("target debug file is not regular")
	}
	sf, err := elf.Open(fmt.Sprintf("/proc/self/fd/%d", fd))
	if os.IsPermission(err) {
		return nil, nil
	}
	return sf, err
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
