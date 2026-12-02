//go:build unix

package sandbox

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

const jailGitPointerMax = 8192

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

// writeJailTmpExcludeGitFile reads a gitdir file at ws/.git without following
// a symbolic link. When that directory stays inside the workspace, the exclude
// line is written there, or in its commondir when that path differs and also
// stays inside the workspace.
func writeJailTmpExcludeGitFile(ws string) error {
	ws = filepath.Clean(ws)
	root, err := openJailDir(ws)
	if err != nil {
		return err
	}
	defer root.close()

	fd, err := unix.Openat(root.fd, ".git", unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ELOOP) || jailSymlinkAt(root.fd, ".git") {
			skipJailTmpExclude(jailTmpSkipLink)
			return nil
		}
		skipJailTmpExclude(jailTmpSkipPath)
		return nil
	}
	data, err := readJailFD(fd, jailGitPointerMax)
	if err != nil {
		return skipJailWalk(err)
	}
	pointer, ok := parseGitdir(data)
	if !ok {
		skipJailTmpExclude(jailTmpSkipPath)
		return nil
	}
	gitAbs := resolveGitPointer(ws, pointer)
	rel, ok := jailExcludeRel(ws, gitAbs)
	if !ok {
		skipJailTmpExclude(jailTmpSkipPath)
		return nil
	}
	gitFD, err := root.walk(rel)
	if err != nil {
		return skipJailWalk(err)
	}
	defer gitFD.close()

	commonRel, present, err := readCommondir(gitFD, gitAbs, ws)
	if err != nil {
		return skipJailWalk(err)
	}
	target := gitFD
	if present && commonRel != rel {
		commonFD, err := root.walk(commonRel)
		if err != nil {
			return skipJailWalk(err)
		}
		defer commonFD.close()
		target = commonFD
	}
	return skipOrReturn(writeJailExclude(target))
}

func skipJailWalk(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, errJailTmpLink) {
		skipJailTmpExclude(jailTmpSkipLink)
		return nil
	}
	skipJailTmpExclude(jailTmpSkipPath)
	return nil
}

func readCommondir(gitFD *jailDir, gitAbs, ws string) (string, bool, error) {
	fd, err := unix.Openat(gitFD.fd, "commondir", unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return "", false, nil
		}
		if errors.Is(err, unix.ELOOP) || jailSymlinkAt(gitFD.fd, "commondir") {
			return "", false, errJailTmpLink
		}
		return "", false, err
	}
	data, err := readJailFD(fd, jailGitPointerMax)
	if err != nil {
		return "", false, err
	}
	pointer, ok := parseCommondir(data)
	if !ok {
		return "", false, errJailTmpPath
	}
	abs := resolveGitPointer(gitAbs, pointer)
	rel, ok := jailExcludeRel(ws, abs)
	if !ok {
		return "", false, errJailTmpPath
	}
	return rel, true, nil
}

func resolveGitPointer(base, pointer string) string {
	if filepath.IsAbs(pointer) {
		return filepath.Clean(pointer)
	}
	return filepath.Clean(filepath.Join(base, pointer))
}

func parseGitdir(data []byte) (string, bool) {
	line, ok := firstGitLine(data)
	if !ok {
		return "", false
	}
	const prefix = "gitdir:"
	if !strings.HasPrefix(line, prefix) {
		return "", false
	}
	pointer := strings.TrimSpace(line[len(prefix):])
	if pointer == "" {
		return "", false
	}
	return pointer, true
}

func parseCommondir(data []byte) (string, bool) {
	if bytes.IndexByte(data, 0) >= 0 {
		return "", false
	}
	text := string(data)
	line := text
	if i := strings.IndexAny(text, "\r\n"); i >= 0 {
		if strings.TrimSpace(text[i:]) != "" {
			return "", false
		}
		line = text[:i]
	}
	line = strings.TrimSpace(line)
	if line == "" {
		return "", false
	}
	return line, true
}

func firstGitLine(data []byte) (string, bool) {
	if bytes.IndexByte(data, 0) >= 0 {
		return "", false
	}
	text := string(data)
	if i := strings.IndexAny(text, "\r\n"); i >= 0 {
		text = text[:i]
	}
	return text, true
}

func readJailFD(fd int, max int) ([]byte, error) {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		_ = unix.Close(fd)
		return nil, errJailTmpPath
	}
	f := os.NewFile(uintptr(fd), "git")
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, int64(max)+1))
	if err != nil {
		return nil, err
	}
	if len(b) > max {
		return nil, errJailTmpPath
	}
	return b, nil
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
