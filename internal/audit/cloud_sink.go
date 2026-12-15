package audit

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/user"
	"strings"

	controltowerv1 "buf.build/gen/go/safedep/api/protocolbuffers/go/safedep/messages/controltower/v1"
	"github.com/google/uuid"
	"github.com/safedep/dry/cloud/endpointsync"
	"github.com/safedep/dry/environment"
	"github.com/safedep/dry/log"
	"github.com/safedep/pmg/config"
	"github.com/safedep/pmg/internal/platform"
)

type cloudSink struct {
	emitter      *endpointsync.EventEmitterClient
	invocationID string
	env          *environment.Environment
	command      string
	workingDir   string
}

func newCloudSink(cfg *config.RuntimeConfig, env *environment.Environment) (*cloudSink, error) {
	emitter, err := endpointsync.NewEventEmitterClient("pmg", pmgToolVersion(),
		cloudSyncOptions(cfg.CloudSyncDBPath())...)
	if err != nil {
		return nil, err
	}

	invocationID, err := uuid.NewRandom()
	if err != nil {
		if closeErr := emitter.Close(); closeErr != nil {
			log.Warnf("failed to close event emitter after invocation ID failure: %v", closeErr)
		}
		return nil, fmt.Errorf("failed to generate invocation ID: %w", err)
	}

	wd, err := os.Getwd()
	if err != nil {
		if closeErr := emitter.Close(); closeErr != nil {
			log.Warnf("failed to close event emitter after getwd failure: %v", closeErr)
		}
		return nil, fmt.Errorf("failed to get working directory: %w", err)
	}

	return &cloudSink{
		emitter:      emitter,
		invocationID: invocationID.String(),
		env:          env,
		workingDir:   wd,
	}, nil
}

func (s *cloudSink) Handle(ctx context.Context, event AuditEvent) error {
	switch event.Type {
	case EventTypeInstallStarted:
		s.command = buildCommand(event.PackageManager, event.Args)
		return nil
	case EventTypeExecStarted:
		s.command = strings.Join(event.Args, " ")
		return nil
	}

	pmgEvents := s.translateToPmgEvents(event)
	if len(pmgEvents) == 0 {
		return nil
	}

	// Every event carries the invocation context. A run that is killed before
	// its session summary, and a daemon that sends its summary only when it
	// stops, still name their CI run, workload and user.
	invocationContext := s.buildInvocationContext()
	for _, pmgEvent := range pmgEvents {
		toolEvent, err := s.emitter.NewEvent()
		if err != nil {
			return fmt.Errorf("failed to create tool event: %w", err)
		}

		toolEvent.SetPmgEvent(pmgEvent)
		toolEvent.SetInvocationId(s.invocationID)
		toolEvent.SetInvocationContext(invocationContext)

		if err := s.emitter.Emit(ctx, toolEvent); err != nil {
			if errors.Is(err, endpointsync.ErrWALFull) {
				log.Warnf("Cloud sync WAL is full, dropping event: %v", err)
				return nil
			}
			return fmt.Errorf("failed to emit cloud event: %w", err)
		}
	}

	return nil
}

func (s *cloudSink) buildInvocationContext() *controltowerv1.EndpointInvocationContext {
	ctx := endpointsync.InvocationContext(s.env)
	ctx.SetCommand(s.command)
	ctx.SetWorkingDirectory(s.workingDir)

	if u := invokingUser(); u != nil {
		ctx.SetUsername(u.Username)
		ctx.SetUsernameUid(u.Uid)
	}

	return ctx
}

// invokingUser resolves the human behind the command. SUDO_USER is honored
// only when the process is actually privileged; otherwise any user could set
// SUDO_USER to spoof cloud-audit attribution to another account.
func invokingUser() *user.User {
	if platform.IsSudo() {
		name := os.Getenv("SUDO_USER")
		if u, err := user.Lookup(name); err == nil {
			return u
		}
		// No passwd entry for the sudo user (minimal containers): keep the
		// attribution sudo recorded rather than reporting root. When SUDO_UID
		// is also absent, fall back to root's uid: a non-root username with
		// uid 0 is correct and signals the command ran under sudo.
		uid := os.Getenv("SUDO_UID")
		if uid == "" {
			uid = "0"
		}
		return &user.User{Username: name, Uid: uid}
	}
	u, err := user.Current()
	if err != nil {
		return nil
	}
	return u
}

func buildCommand(packageManager string, args []string) string {
	if packageManager == "" {
		return ""
	}
	if len(args) == 0 {
		return packageManager
	}
	return packageManager + " " + strings.Join(args, " ")
}

// Close releases the emitter's WAL handle.
func (s *cloudSink) Close() error {
	return s.emitter.Close()
}
