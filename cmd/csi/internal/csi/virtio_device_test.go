package csi

import (
	"os"
	"path/filepath"
	"testing"
)

func TestVirtioDevicePathInDir_NotFoundReturnsError(t *testing.T) {
	dir := t.TempDir()
	if _, err := virtioDevicePathInDir(dir, "77027bb0-1cf3-4285-b"); err == nil {
		t.Fatal("expected error when virtio device symlink does not exist yet")
	}
	if _, err := virtioDevicePathInDir(dir, "   "); err == nil {
		t.Fatal("expected error for empty serial")
	}
}

func TestVirtioDevicePathInDir_FindsExactAndTruncatedCandidates(t *testing.T) {
	dir := t.TempDir()

	fullSerial := "77027bb0-1cf3-4285-b123-abcdef123456"
	fullPath := filepath.Join(dir, "virtio-"+fullSerial)
	if err := os.WriteFile(fullPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := virtioDevicePathInDir(dir, fullSerial)
	if err != nil || got != fullPath {
		t.Fatalf("exact candidate: got %q err=%v, want %q", got, err, fullPath)
	}

	shortSerial := "1234567890abcdefghij-tail"
	shortPath := filepath.Join(dir, "virtio-1234567890abcdefghij")
	if err := os.WriteFile(shortPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err = virtioDevicePathInDir(dir, shortSerial)
	if err != nil || got != shortPath {
		t.Fatalf("truncated candidate: got %q err=%v, want %q", got, err, shortPath)
	}
}

func TestVirtioDevicePathInDir_FallbackScsiSerial(t *testing.T) {
	dir := t.TempDir()
	serial := "77027bb0-1cf3-4285-b123-abcdef123456"
	// virtio-scsi exposes scsi-0QEMU_QEMU_HARDDISK_<first 16 chars of serial/truncated serial>.
	scsiName := "scsi-0QEMU_QEMU_HARDDISK_77027bb0-1cf3-4285"
	scsiPath := filepath.Join(dir, scsiName)
	if err := os.WriteFile(scsiPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	// A partition symlink must never be selected over the whole disk.
	if err := os.WriteFile(filepath.Join(dir, scsiName+"-part1"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := virtioDevicePathInDir(dir, serial)
	if err != nil || got != scsiPath {
		t.Fatalf("scsi fallback: got %q err=%v, want %q", got, err, scsiPath)
	}
}
