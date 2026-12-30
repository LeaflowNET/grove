//go:build !linux

package dataplane

import "errors"

var errUnsupportedOS = errors.New("grove-cni linux dataplane is only supported on Linux")

// LinuxDataplane is a cross-platform compile stub on non-Linux development hosts.
type LinuxDataplane struct{}

// NewLinuxDataplane constructs a non-Linux compile stub.
func NewLinuxDataplane() *LinuxDataplane {
	return &LinuxDataplane{}
}

func (d *LinuxDataplane) ConfigureHost() error        { return errUnsupportedOS }
func (d *LinuxDataplane) EnforceMetadataBlock() error { return errUnsupportedOS }
func (d *LinuxDataplane) SetupPod(_ SetupPodInput) (*SetupPodResult, error) {
	return nil, errUnsupportedOS
}
func (d *LinuxDataplane) TeardownPod(_, _, _, _ string) error         { return errUnsupportedOS }
func (d *LinuxDataplane) CheckPod(_, _, _, _ string) error            { return errUnsupportedOS }
func (d *LinuxDataplane) EnsureHostRoute(_, _ string) error           { return errUnsupportedOS }
func (d *LinuxDataplane) ListHostVeths() (map[string]struct{}, error) { return nil, errUnsupportedOS }
