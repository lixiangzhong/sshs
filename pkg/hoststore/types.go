package hoststore

import (
	"errors"
	"fmt"
	"strings"
)

const (
	// DefaultPort is the implicit SSH port for hosts and jump hops.
	DefaultPort = 22
	// DefaultUser is the implicit login user for hosts and jump hops.
	DefaultUser = "root"
	// MaxPort is the highest valid SSH port.
	MaxPort = 65535
	// MaxHostTags caps the number of tags attached to one host.
	MaxHostTags = 20
	// MaxTagRunes caps the length of one tag in Unicode code points.
	MaxTagRunes = 32
	// MaxIconRunes caps the length of an icon key.
	MaxIconRunes = 64
	// MaxIconColorRunes caps the length of a semantic icon color key.
	MaxIconColorRunes = 32
	// MaxGroupDepth caps nested group levels.
	MaxGroupDepth = 64
	// MaxJumperDepth caps jump hops in one chain.
	MaxJumperDepth = 64
)

var (
	// ErrConflict means the caller's expected global revision is stale.
	ErrConflict = errors.New("revision conflict")
	// ErrRowConflict means a host row version no longer matches.
	ErrRowConflict = errors.New("host row version conflict")
	// ErrReadOnly means a write was attempted on a read-only store.
	ErrReadOnly = errors.New("store is read-only")
	// ErrJumperCycle means a jumper reference would create a cycle.
	ErrJumperCycle = errors.New("jumper chain contains cycle")
	// ErrJumperDepth means a jumper chain exceeds the depth limit.
	ErrJumperDepth = errors.New("jumper chain exceeds max depth 64")
	// ErrJumperReferenced means another host uses the target as a jumper.
	ErrJumperReferenced = errors.New("host is referenced as jumper")
	// ErrGroupCycle means a group move would create a cycle.
	ErrGroupCycle = errors.New("group move creates cycle")
	// ErrGroupDepth means a group hierarchy exceeds the depth limit.
	ErrGroupDepth = errors.New("group depth exceeds max depth 64")
	// ErrGroupAmbiguous means a group path level matches multiple sibling groups.
	ErrGroupAmbiguous = errors.New("group path matches multiple sibling groups")
	// ErrGroupPathConflict means a group path segment names an existing host.
	ErrGroupPathConflict = errors.New("group path segment conflicts with existing host")
	// ErrGroupNotFound means a group path or parent does not exist.
	ErrGroupNotFound = errors.New("group path not found")
	// ErrBusyTimeout means waiting for the SQLite write lock timed out.
	ErrBusyTimeout = errors.New("database write lock timed out")
	// ErrHostKeyChanged means a different host key is already trusted for the host.
	ErrHostKeyChanged = errors.New("host key mismatch for existing host_id")
	// ErrHostKeyCorrupt means a stored host_keys row is inconsistent.
	ErrHostKeyCorrupt = errors.New("stored host key record is invalid")
)

// GroupEdit is the full desired state of a group. ID empty creates a group.
type GroupEdit struct {
	ID        string
	ParentID  string
	Name      string
	Icon      string
	IconColor string
}

// HostEdit is the full desired state of a host. ID empty creates a host.
type HostEdit struct {
	ID            string
	GroupID       string
	Name          string
	Host          string
	User          string
	Port          int
	KeyPath       string
	PasswordEnc   string
	PassphraseEnc string
	JumperID      string
	Tags          []string
	Icon          string
	IconColor     string
}

// HostRecord is one hosts row with credentials (only for trusted adapters).
type HostRecord struct {
	ID            string
	GroupID       string
	Name          string
	Host          string
	User          string
	Port          int
	KeyPath       string
	PasswordEnc   string
	PassphraseEnc string
	JumperID      string
	SortOrder     int64
	RowVersion    int64
	Tags          []string
	Icon          string
	IconColor     string
	CreatedAt     string
	UpdatedAt     string
}

// ResolvedHost is a host together with its outer-to-inner dial chain.
type ResolvedHost struct {
	Host        HostRecord
	JumperChain []HostRecord
}

// WriteResult is returned by snapshot-returning write methods. Snapshot is
// read inside the same transaction after the revision bump, so it matches the
// committed database state at Revision without a second full-table load.
type WriteResult struct {
	Revision int64
	Snapshot TreeSnapshot
}

// DependentHost names a host that references another host as a jumper.
type DependentHost struct {
	ID   string
	Name string
}

// JumperReferencedError carries the dependent hosts blocking a delete.
type JumperReferencedError struct {
	HostID     string
	Dependents []DependentHost
}

func (e *JumperReferencedError) Error() string {
	names := make([]string, 0, len(e.Dependents))
	for _, dependent := range e.Dependents {
		if dependent.Name != "" {
			names = append(names, dependent.Name)
		} else {
			names = append(names, dependent.ID)
		}
	}
	return fmt.Sprintf("主机被以下主机作为跳板机引用: %s", strings.Join(names, "、"))
}

// Unwrap supports errors.Is(err, ErrJumperReferenced).
func (e *JumperReferencedError) Unwrap() error { return ErrJumperReferenced }
