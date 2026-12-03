//go:build linux

package permbroker

import (
	"errors"
	"io"

	"golang.org/x/sys/unix"
)

// readBeneath opens rel from the workspace directory with openat2.
// RESOLVE_BENEATH, RESOLVE_NO_SYMLINKS, and RESOLVE_NO_MAGICLINKS reject
// a .. escape and any symlink component. ENOSYS is returned to the caller,
// which asks and does not read.
func readBeneath(root, rel string, limit int) ([]byte, error) {
	if limit < 1 || root == "" || rel == "" {
		return nil, errors.New("openat2 path")
	}
	dirfd, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer unix.Close(dirfd)
	how := &unix.OpenHow{
		Flags:   uint64(unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_CLOEXEC | unix.O_NONBLOCK),
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	}
	fd, err := unix.Openat2(dirfd, rel, how)
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, err
	}
	// A hard link can be a secret file under another name. Refuse it.
	if st.Nlink > 1 {
		return nil, errors.New("hard link")
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return nil, errors.New("not a regular file")
	}
	buf := make([]byte, limit)
	n := 0
	for n < len(buf) {
		got, err := unix.Read(fd, buf[n:])
		n += got
		if got == 0 || errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
	}
	return buf[:n], nil
}
