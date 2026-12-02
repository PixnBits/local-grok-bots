//go:build !unix

package sandbox

// writeJailTmpExcludeAt skips the exclude update. This build cannot open the
// path without following a symbolic link, so nothing is written.
func writeJailTmpExcludeAt(ws, gitDir string) error {
	_ = ws
	_ = gitDir
	skipJailTmpExclude(jailTmpSkipUnsupported)
	return nil
}

// writeJailTmpExcludeGitFile skips the exclude update. This build cannot open
// a gitdir file without following a symbolic link, so nothing is written.
func writeJailTmpExcludeGitFile(ws string) error {
	_ = ws
	skipJailTmpExclude(jailTmpSkipUnsupported)
	return nil
}
