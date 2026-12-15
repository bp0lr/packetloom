package store

import (
	"errors"
	"fmt"
	"os"
)

// ensureManagedDir creates or validates a directory managed by Packetloom.
// It rejects symlinks, components that are not directories, and ownership other
// than the process's effective owner. It does not modify a symlink's target.
func ensureManagedDir(path string, mode os.FileMode) error {
	info, err := os.Lstat(path)
	if err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("store: %s is a symlink; rejected", path)
		}
		if !info.IsDir() {
			return fmt.Errorf("store: %s is not a directory", path)
		}
		if err := checkManagedOwnership(path, info); err != nil {
			return err
		}
		if err := os.Chmod(path, mode); err != nil {
			return fmt.Errorf("store: permissions on %s: %w", path, err)
		}
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("store: inspect %s: %w", path, err)
	}
	if err := os.Mkdir(path, mode); err != nil {
		if errors.Is(err, os.ErrExist) {
			return ensureManagedDir(path, mode)
		}
		return fmt.Errorf("store: create %s: %w", path, err)
	}
	if err := os.Chmod(path, mode); err != nil {
		return fmt.Errorf("store: permissions on %s: %w", path, err)
	}
	return nil
}

// validateManagedDir validates an existing directory without creating it or changing
// permissions.
func validateManagedDir(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("store: inspect %s: %w", path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("store: %s is a symlink; rejected", path)
	}
	if !info.IsDir() {
		return fmt.Errorf("store: %s is not a directory", path)
	}
	return checkManagedOwnership(path, info)
}

// ensureManagedFile validates a preexisting regular file. It returns false if
// it does not exist. It does not follow symlinks and does not chmod the target.
func ensureManagedFile(path string) (bool, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("store: inspeccionar %s: %w", path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return false, fmt.Errorf("store: %s is a symlink; rejected", path)
	}
	if !info.Mode().IsRegular() {
		return false, fmt.Errorf("store: %s is not a regular file", path)
	}
	if err := checkManagedOwnership(path, info); err != nil {
		return false, err
	}
	return true, nil
}

// inspectManagedFile validates and returns the FileInfo of a regular file.
func inspectManagedFile(path string) (os.FileInfo, error) {
	exists, err := ensureManagedFile(path)
	if err != nil {
		return nil, err
	}
	if !exists {
		return nil, os.ErrNotExist
	}
	return os.Lstat(path)
}
