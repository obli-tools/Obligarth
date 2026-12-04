package config

import (
	"fmt"
	"os"
	"runtime/debug"
	"strconv"
	"strings"
)

// Files that give the memory limit of the container (cgroup v2, then v1).
const (
	cgroupV2MemoryMax   = "/sys/fs/cgroup/memory.max"
	cgroupV1MemoryLimit = "/sys/fs/cgroup/memory/memory.limit_in_bytes"
	// cgroupUnlimited: cgroup v1 writes "no limit" as a huge number
	// (9223372036854771712 on 4 KiB pages); anything from 2^60 up is none.
	cgroupUnlimited = int64(1) << 60
)

// Sources of the default soft memory limit.
const (
	MemLimitSourceCgroupV2 = "cgroup-v2"
	MemLimitSourceCgroupV1 = "cgroup-v1"
)

// Reasons why ApplyDefaultMemoryLimit set nothing.
const (
	MemLimitSkipGOMEMLIMIT = "gomemlimit" // GOMEMLIMIT is set: the runtime already applied it
	MemLimitSkipDisabled   = "disabled"   // EDGE_AUTO_MEMLIMIT=off
	MemLimitSkipInvalid    = "invalid"    // EDGE_AUTO_MEMLIMIT has another value (Load refuses it)
	MemLimitSkipNoLimit    = "no_limit"   // no container limit found (or none set)
	MemLimitSkipTooSmall   = "too_small"  // 80 % of the container limit cannot hold one body of EDGE_BODY_MDM
)

// MemLimitLogger is the part of the logger ApplyDefaultMemoryLimit uses.
type MemLimitLogger interface {
	Info(kvs ...any)
	Warn(kvs ...any)
	Debug(kvs ...any)
}

// MemLimitEnv gives ApplyDefaultMemoryLimit its environment; tests replace
// it (on Windows no cgroup file exists and nothing is applied).
type MemLimitEnv struct {
	Getenv         func(string) string
	ReadFile       func(string) ([]byte, error)
	SetMemoryLimit func(int64) int64
}

// MemLimitOutcome says what ApplyDefaultMemoryLimit did.
type MemLimitOutcome struct {
	Limit          int64  // soft limit applied in bytes, 0 when none
	ContainerLimit int64  // limit of the container it derives from
	Source         string // MemLimitSourceCgroupV2 or MemLimitSourceCgroupV1
	Skipped        string // MemLimitSkip*, when nothing was applied
}

// ApplyDefaultMemoryLimit gives the Go runtime a soft memory limit when
// none is configured (lot FIX, AE-B0-R3): without GOMEMLIMIT (an
// installation outside the compose, a forgotten variable) the runtime has
// no soft limit and the large-body budget, derived from it, has no bound
// (DefaultLargeBodyBudget). It then reads the memory limit of the
// container (cgroup v2 memory.max, else cgroup v1 memory.limit_in_bytes)
// and sets 80 % of it, as the compose does with GOMEMLIMIT=410MiB under
// mem_limit 512m. GOMEMLIMIT, when set, always wins; EDGE_AUTO_MEMLIMIT=off
// turns the default off. It must run before Load, which sizes the budget
// from the limit in force.
//
// A container too small for that budget (80 % of its limit, divided by
// LargeBodyAmplification, not above EDGE_BODY_MDM: under about 240 MiB with
// the default 16 MiB) gets no default limit, with a warning: Load would
// otherwise refuse to start where it started before the default existed.
// It keeps the budget of an unlimited runtime (two bodies and 2 MiB), as
// before. An explicit EDGE_LARGE_BODY_BUDGET is the operator's choice: the
// limit is then applied whatever the size.
func ApplyDefaultMemoryLimit(logger MemLimitLogger) MemLimitOutcome {
	return applyDefaultMemoryLimit(logger, MemLimitEnv{Getenv: os.Getenv, ReadFile: os.ReadFile, SetMemoryLimit: debug.SetMemoryLimit})
}

func applyDefaultMemoryLimit(logger MemLimitLogger, env MemLimitEnv) MemLimitOutcome {
	if env.Getenv("GOMEMLIMIT") != "" {
		return MemLimitOutcome{Skipped: MemLimitSkipGOMEMLIMIT}
	}
	switch strings.ToLower(strings.TrimSpace(env.Getenv("EDGE_AUTO_MEMLIMIT"))) {
	case "", "on":
	case "off":
		logger.Debug("msg", "default memory limit disabled", "operation", "EDGE_AUTO_MEMLIMIT")
		return MemLimitOutcome{Skipped: MemLimitSkipDisabled}
	default:
		return MemLimitOutcome{Skipped: MemLimitSkipInvalid}
	}
	limit, source := containerMemoryLimit(env.ReadFile)
	if limit <= 0 {
		logger.Debug("msg", "no container memory limit found: the runtime keeps no soft memory limit", "operation", "GOMEMLIMIT")
		return MemLimitOutcome{Skipped: MemLimitSkipNoLimit}
	}
	soft := limit - limit/5
	if strings.TrimSpace(env.Getenv("EDGE_LARGE_BODY_BUDGET")) == "" {
		// The body size as Load reads it (an invalid value: the default here,
		// Load refuses it anyway).
		p := &parser{getenv: env.Getenv}
		bodyMDM := p.size("EDGE_BODY_MDM", defaultBodyMDM, 1<<10, maxBodyMDM)
		if DefaultLargeBodyBudget(bodyMDM, soft) <= bodyMDM {
			minimum := MinContainerMemory(bodyMDM)
			logger.Warn("msg", fmt.Sprintf("container memory limit of %d MiB too small for a default soft memory limit: 80 %% of it cannot hold "+
				"a body of EDGE_BODY_MDM (%d MiB) in the large-body budget; none is set and the budget stays two bodies and 2 MiB, as without "+
				"a limit. Give the container more than %d MiB, or set GOMEMLIMIT and EDGE_LARGE_BODY_BUDGET, or EDGE_AUTO_MEMLIMIT=off",
				limit>>20, bodyMDM>>20, minimum>>20),
				"operation", "GOMEMLIMIT", "phase", source, "count", limit)
			return MemLimitOutcome{ContainerLimit: limit, Source: source, Skipped: MemLimitSkipTooSmall}
		}
	}
	env.SetMemoryLimit(soft)
	logger.Info("msg", fmt.Sprintf("soft memory limit set to %d MiB, 80 %% of the container limit of %d MiB (GOMEMLIMIT not set)", soft>>20, limit>>20),
		"operation", "GOMEMLIMIT", "phase", source, "count", soft)
	return MemLimitOutcome{Limit: soft, ContainerLimit: limit, Source: source}
}

// MinContainerMemory is the smallest container memory limit whose default
// soft limit (80 %) still gives a large-body budget above one body of
// bodyMDM: 80 % of it over LargeBodyAmplification must exceed bodyMDM.
func MinContainerMemory(bodyMDM int64) int64 {
	need := bodyMDM*LargeBodyAmplification + LargeBodyAmplification // soft/12 > bodyMDM
	return need + need/4 + 1                                        // limit - limit/5 >= need
}

// containerMemoryLimit returns the memory limit of the container and its
// source, or 0 when there is none. cgroup v2 decides when its file exists
// ("max": none); cgroup v1 is read only without it.
func containerMemoryLimit(readFile func(string) ([]byte, error)) (int64, string) {
	if b, err := readFile(cgroupV2MemoryMax); err == nil {
		return parseCgroupLimit(b), MemLimitSourceCgroupV2
	}
	if b, err := readFile(cgroupV1MemoryLimit); err == nil {
		return parseCgroupLimit(b), MemLimitSourceCgroupV1
	}
	return 0, ""
}

// parseCgroupLimit reads a limit in bytes: 0 for "max", a value that does
// not parse, a non-positive one or one from 2^60 up (no limit).
func parseCgroupLimit(b []byte) int64 {
	s := strings.TrimSpace(string(b))
	if s == "" || s == "max" {
		return 0
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n <= 0 || n >= cgroupUnlimited {
		return 0
	}
	return n
}
