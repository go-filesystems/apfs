//go:build windows

package filesystem_apfs

// pathIsMountpoint: images are never attached through hdiutil on Windows,
// so there is no mountpoint to verify.
func pathIsMountpoint(string) bool { return false }
