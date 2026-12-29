package localproxy

import (
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// Trust holds the public CA for a supervised child.
type Trust struct {
	CAPath    string
	trustFile *os.File
}

// Keep the public CA in a sealed anonymous file. No writable directory is
// used for trust, even when multiple agents run under the same Unix UID.
func (p *Trust) Setup(pem []byte) error {
	file, err := SealedFile("bx-local-ca", pem)
	if err != nil {
		return fmt.Errorf("proxy CA: %w", err)
	}
	p.trustFile = file
	p.CAPath = fmt.Sprintf("/proc/%d/fd/%d", os.Getpid(), file.Fd())
	return nil
}

// SealedFile returns an anonymous file that nobody can change any more. A child
// that inherits it can open it under /proc/self/fd.
func SealedFile(name string, data []byte) (*os.File, error) {
	fd, err := unix.MemfdCreate(name, unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
	if err != nil {
		return nil, fmt.Errorf("create %s: %w", name, err)
	}
	file := os.NewFile(uintptr(fd), name)
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		return nil, fmt.Errorf("write %s: %w", name, err)
	}
	if _, err := unix.FcntlInt(file.Fd(), unix.F_ADD_SEALS, unix.F_SEAL_WRITE|unix.F_SEAL_GROW|unix.F_SEAL_SHRINK|unix.F_SEAL_SEAL); err != nil {
		_ = file.Close()
		return nil, fmt.Errorf("seal %s: %w", name, err)
	}
	return file, nil
}

// ChildFilePath is where a child finds the first file after those of Trust.
const ChildFilePath = "/proc/self/fd/4"

// ChildCAPath points to the first descriptor after stdin, stdout and stderr.
// The child can open it even when bx is non-dumpable.
const ChildCAPath = "/proc/self/fd/3"

func (p *Trust) ChildFiles() []*os.File { return []*os.File{p.trustFile} }

func (p *Trust) Close() error {
	if p.trustFile == nil {
		return nil
	}
	return p.trustFile.Close()
}
