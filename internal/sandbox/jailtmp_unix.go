//go:build unix

package sandbox

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

var (
	errJailTmpLink = errors.New("symlink")
	errJailTmpPath = errors.New("path")
)

// writeJailTmpExcludeAt adds the temp exclude line under gitDir.
// Each component is opened with O_NOFOLLOW from the workspace directory.
// A symbolic link is not followed. A missing info directory is created
// with mkdirat on the already opened parent.
func writeJailTmpExcludeAt(ws, gitDir string) error {
	ws = filepath.Clean(ws)
	rel, ok := jailExcludeRel(ws, gitDir)
	if !ok {
		skipJailTmpExclude(jailTmpSkipPath)
		return nil
	}
	root, err := openJailDir(ws)
	if err != nil {
		return err
	}
	defer root.close()
	target, err := root.walk(rel)
	if err != nil {
		return skipOrReturn(err)
	}
	defer target.close()
	return skipOrReturn(writeJailExclude(target))
}

func skipOrReturn(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, errJailTmpLink) {
		skipJailTmpExclude(jailTmpSkipLink)
		return nil
	}
	if errors.Is(err, errJailTmpPath) {
		skipJailTmpExclude(jailTmpSkipPath)
		return nil
	}
	return err
}

// jailExcludeRel is the cleaned path of target relative to root.
// A path that leaves root, including through "..", is refused.
func jailExcludeRel(root, target string) (string, bool) {
	root = filepath.Clean(root)
	target = filepath.Clean(target)
	rel, err := filepath.Rel(root, target)
	if err != nil || rel == "." || rel == "" || escapes(rel) || filepath.IsAbs(rel) {
		return "", false
	}
	for _, part := range strings.Split(rel, string(os.PathSeparator)) {
		if part == "" || part == "." || part == ".." {
			return "", false
		}
	}
	return rel, true
}

type jailDir struct {
	fd int
}

func openJailDir(path string) (*jailDir, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	return &jailDir{fd: fd}, nil
}

func (d *jailDir) close() {
	if d == nil || d.fd < 0 {
		return
	}
	_ = unix.Close(d.fd)
	d.fd = -1
}

func (d *jailDir) openDir(name string) (*jailDir, error) {
	fd, err := unix.Openat(d.fd, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ELOOP) || jailSymlinkAt(d.fd, name) {
			return nil, errJailTmpLink
		}
		return nil, err
	}
	return &jailDir{fd: fd}, nil
}

func (d *jailDir) walk(rel string) (*jailDir, error) {
	cur := d
	owned := false
	for _, part := range strings.Split(rel, string(os.PathSeparator)) {
		if part == "" || part == "." {
			continue
		}
		if part == ".." {
			if owned {
				cur.close()
			}
			return nil, errJailTmpPath
		}
		next, err := cur.openDir(part)
		if owned {
			cur.close()
		}
		if err != nil {
			return nil, err
		}
		cur = next
		owned = true
	}
	if !owned {
		return nil, errJailTmpPath
	}
	return cur, nil
}

func jailSymlinkAt(dirfd int, name string) bool {
	var st unix.Stat_t
	if err := unix.Fstatat(dirfd, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return false
	}
	return st.Mode&unix.S_IFMT == unix.S_IFLNK
}

func writeJailExclude(dir *jailDir) error {
	err := unix.Mkdirat(dir.fd, "info", 0o755)
	if err != nil && !errors.Is(err, unix.EEXIST) {
		if errors.Is(err, unix.ELOOP) || jailSymlinkAt(dir.fd, "info") {
			return errJailTmpLink
		}
		return err
	}
	info, err := dir.openDir("info")
	if err != nil {
		return err
	}
	defer info.close()
	fd, err := unix.Openat(info.fd, "exclude", unix.O_RDWR|unix.O_CREAT|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o644)
	if err != nil {
		if errors.Is(err, unix.ELOOP) || jailSymlinkAt(info.fd, "exclude") {
			return errJailTmpLink
		}
		return err
	}
	return writeExcludeFD(fd)
}

func writeExcludeFD(fd int) error {
	f := os.NewFile(uintptr(fd), "exclude")
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() {
		return errJailTmpPath
	}
	b, err := io.ReadAll(f)
	if err != nil {
		return err
	}
	next := appendExcludeLine(string(b))
	if next == string(b) {
		return nil
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	if err := f.Truncate(0); err != nil {
		return err
	}
	_, err = io.WriteString(f, next)
	return err
}
