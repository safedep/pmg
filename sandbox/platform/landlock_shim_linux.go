//go:build linux

package platform

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"unsafe"

	"github.com/landlock-lsm/go-landlock/landlock"
	llsyscall "github.com/landlock-lsm/go-landlock/landlock/syscall"
	"github.com/safedep/dry/log"
	"golang.org/x/sys/unix"
)

// RunLandlockShim runs inside the user namespace that the helper created.
// It applies Landlock, installs the seccomp filter, sends the notify fd to
// the helper and calls execve. It returns only on a failure before execve.
//
// The helper maps the caller to a non-root uid in the namespace, so the
// execve of this binary already dropped every capability. NNP stops the
// target execve from granting any. This assumes the pmg binary itself
// carries no file capabilities.
func RunLandlockShim(policyFile string, notifySocketFd int, args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("shim: no target command")
	}

	// Without TSYNC the filter applies to this thread only. The execve must
	// run on the same thread so the target inherits the filter.
	runtime.LockOSThread()

	// The helper sets the parent-death signal on the thread that it starts,
	// but the runtime can move this goroutine to another thread before the
	// lock. execve keeps only the signal of the calling thread, so without
	// this call the target can outlive the helper and its supervisor.
	if err := unix.Prctl(unix.PR_SET_PDEATHSIG, uintptr(unix.SIGKILL), 0, 0, 0); err != nil {
		return fmt.Errorf("shim: prctl PR_SET_PDEATHSIG: %w", err)
	}

	policy, err := readLandlockPolicyFromFile(policyFile)
	if err != nil {
		return fmt.Errorf("shim: read policy: %w", err)
	}

	if err := checkCgoLandlock(); err != nil {
		return fmt.Errorf("shim: %w", err)
	}

	log.InitZapLogger("pmg", "landlock-shim")

	// Landlock runs before seccomp. It opens each rule path, and the
	// supervisor would deny those opens against the deny list.
	cfg := landlockSelectConfig(policy).BestEffort()
	if err := applyShimFilesystemRules(policy.FilesystemRules, cfg.RestrictPaths); err != nil {
		return fmt.Errorf("shim: landlock restrict: %w", err)
	}

	filter := buildSeccompFilter(seccompFilterSpec{
		Notify:           landlockNotifySyscalls(policy.Network, len(policy.DenyPaths) > 0),
		AllowUnixSockets: policy.AllowUnixSockets,
	})
	notifyFd, err := installSeccompFilter(filter, unix.SECCOMP_FILTER_FLAG_NEW_LISTENER)
	if err != nil {
		return fmt.Errorf("shim: install seccomp: %w", err)
	}

	if err := sendFdToSocket(notifySocketFd, notifyFd); err != nil {
		return fmt.Errorf("shim: send notify fd: %w", err)
	}
	_ = unix.Close(notifyFd)
	_ = unix.Close(notifySocketFd)

	target := args[0]
	env := os.Environ()
	if len(policy.Env) > 0 {
		env = policy.Env
	}
	if err := unix.Exec(target, args, env); err != nil {
		return fmt.Errorf("shim: exec %s: %w", target, err)
	}
	return nil // unreachable
}

// shimMmsghdr matches the kernel's `struct mmsghdr` (x/sys/unix does not
// export one): the msg_hdr followed by the returned message length.
type shimMmsghdr struct {
	Hdr unix.Msghdr
	Len uint32
	_   [4]byte
}

// sendFdToSocket uses sendmmsg, not sendmsg. Under network lockdown the
// filter traps sendmsg, and the filter is already installed. A trapped send
// would wait for a reply from the listener that this send carries.
func sendFdToSocket(sockFd, fd int) error {
	rights := unix.UnixRights(fd)
	buf := []byte{0}
	iov := unix.Iovec{Base: &buf[0], Len: 1}
	msg := unix.Msghdr{Iov: &iov, Iovlen: 1, Control: &rights[0]}
	msg.SetControllen(len(rights))
	mmsg := shimMmsghdr{Hdr: msg}

	_, _, errno := unix.Syscall6(
		unix.SYS_SENDMMSG,
		uintptr(sockFd),
		uintptr(unsafe.Pointer(&mmsg)),
		1, // vlen
		0, // flags
		0, 0,
	)
	runtime.KeepAlive(&buf)
	runtime.KeepAlive(&iov)
	runtime.KeepAlive(&rights)
	runtime.KeepAlive(&mmsg)
	if errno != 0 {
		return fmt.Errorf("sendmmsg: %w", errno)
	}
	if mmsg.Len != uint32(len(buf)) {
		return fmt.Errorf("sendmmsg: short write (%d of %d bytes)", mmsg.Len, len(buf))
	}
	return nil
}

func singleCredentialFile(st *unix.Stat_t) bool {
	return st.Mode&unix.S_IFMT == unix.S_IFREG && st.Nlink == 1
}

// applyShimFilesystemRules installs the Landlock rules. A rule binds to the inode
// at restrict time, so a path that cannot be opened grants nothing.
// IgnoreIfMissing covers a missing path, but a path through a file, such as
// .git/config in a linked worktree where .git is a file, fails with ENOTDIR
// and would abort the sandbox. Skip every path that does not stat.
func applyShimFilesystemRules(fsRules []landlockPathRule, apply func(...landlock.Rule) error) error {
	var rules []landlock.Rule
	for _, r := range fsRules {
		if r.ExactFile {
			// Landlock grants rights to the inode. Give the library the same
			// descriptor we checked, even if the pathname changes during setup.
			fd, err := unix.Openat2(unix.AT_FDCWD, r.Path, &unix.OpenHow{
				Flags: unix.O_PATH | unix.O_CLOEXEC, Resolve: unix.RESOLVE_NO_SYMLINKS,
			})
			if errors.Is(err, unix.ELOOP) {
				log.Warnf("skipping credential grant for %q because the path contains a symbolic link. Use a direct path to the file", r.Path)
				continue
			}
			if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENOTDIR) {
				log.Warnf("skipping credential grant for %q: %v", r.Path, err)
				continue
			}
			if err != nil {
				return fmt.Errorf("open credential file %q: %w", r.Path, err)
			}
			defer func() {
				if err := unix.Close(fd); err != nil {
					log.Warnf("sandbox: failed to close credential file descriptor: %v", err)
				}
			}()
			var st unix.Stat_t
			if err := unix.Fstat(fd, &st); err != nil {
				return fmt.Errorf("stat credential file %q: %w", r.Path, err)
			}
			if !singleCredentialFile(&st) {
				if st.Mode&unix.S_IFMT != unix.S_IFREG {
					log.Warnf("skipping credential grant for %q because it is not a regular file", r.Path)
				} else {
					log.Warnf("skipping credential grant for %q because it has %d hard links. The file must have one", r.Path, st.Nlink)
				}
				continue
			}
			r.Path = fmt.Sprintf("/proc/self/fd/%d", fd)
			r.Access &= landlockFileAccess
		} else {
			info, err := os.Stat(r.Path)
			if err != nil {
				continue
			}
			if !info.IsDir() {
				r.Access &= landlockFileAccess
			}
		}
		if r.Access == 0 {
			// A zero-access rule is a no-op; go-landlock errors on it.
			continue
		}
		rules = append(rules, landlock.PathAccess(
			landlock.AccessFSSet(r.Access), r.Path,
		))
	}
	return apply(rules...)
}

// checkCgoLandlock refuses a run that would never finish. Below Landlock
// ABI 8, go-landlock applies the ruleset to each thread through psx. In a
// cgo build psx finds the threads in /proc/<getpid()>/task. In the shim's
// PID namespace getpid() is 1, but /proc belongs to the parent namespace,
// so psx signals the threads of the parent namespace's init. If that init
// has more than one thread, psx waits forever for their replies.
func checkCgoLandlock() error {
	if !builtWithCgo || os.Getpid() != 1 {
		return nil
	}
	if abi, err := llsyscall.LandlockGetABIVersion(); err != nil || abi >= 8 {
		return nil
	}
	threads, err := os.ReadDir("/proc/1/task")
	if err != nil || len(threads) <= 1 {
		return nil
	}
	return fmt.Errorf("this pmg was built with cgo, and the Landlock driver cannot apply its rules in this PID namespace. Build pmg with CGO_ENABLED=0")
}
