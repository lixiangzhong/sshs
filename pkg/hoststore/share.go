package hoststore

import (
	"context"
	"database/sql"
	"errors"
	"strings"
)

// SharedHostInput is one host (or nested jumper) from a v1 connection share.
type SharedHostInput struct {
	Name       string
	Host       string
	User       string
	Port       int
	KeyPath    string
	Password   string
	Passphrase string
	Jumper     *SharedHostInput
}

// SharedHostImportOptions configures saving a connection share as a new host.
type SharedHostImportOptions struct {
	ExpectedRevision int64
	GroupID          string
	Target           SharedHostInput
	Codec            SecretCodec
	Tags             []string
}

// SharedHostImportResult reports the created target and how jumpers resolved.
type SharedHostImportResult struct {
	HostID           string
	JumperHostIDs    []string
	CreatedJumperIDs []string
}

// SharedHostPlanHop describes whether one jumper hop would be reused or created.
type SharedHostPlanHop struct {
	Reuse   bool
	HostID  string
	Name    string
	Host    string
	User    string
	Port    int
	KeyPath string
}

// SharedHostPreview shows the planned jumper resolution for a connection share.
type SharedHostPreview struct {
	Hops []SharedHostPlanHop
}

type sharedHostState struct {
	id          string
	jumperID    string
	name        string
	host        string
	user        string
	port        int
	keyPath     string
	password    string
	passphrase  string
	unmatchable bool
}

type sharedHopPlan struct {
	Reuse      bool
	ExistingID string
	Seed       importHostSeed
}

type sharedImportPlan struct {
	Hops   []sharedHopPlan
	Target importHostSeed
}

// PreviewSharedHostImport plans jumper reuse/creation without writing anything.
func (s *Store) PreviewSharedHostImport(ctx context.Context, target SharedHostInput, codec SecretCodec) (SharedHostPreview, error) {
	plan, err := s.planSharedImport(ctx, target, codec)
	if err != nil {
		return SharedHostPreview{}, err
	}
	preview := SharedHostPreview{Hops: make([]SharedHostPlanHop, 0, len(plan.Hops))}
	for _, hop := range plan.Hops {
		preview.Hops = append(preview.Hops, SharedHostPlanHop{
			Reuse:   hop.Reuse,
			HostID:  hop.ExistingID,
			Name:    hop.Seed.name,
			Host:    hop.Seed.host,
			User:    hop.Seed.user,
			Port:    hop.Seed.port,
			KeyPath: hop.Seed.keyPath,
		})
	}
	return preview, nil
}

// ImportSharedHost creates the target host and any missing jumper hosts in one
// revision-guarded transaction, encrypting plaintext share credentials.
func (s *Store) ImportSharedHost(ctx context.Context, options SharedHostImportOptions) (int64, SharedHostImportResult, error) {
	var result SharedHostImportResult
	plan, err := s.planSharedImport(ctx, options.Target, options.Codec)
	if err != nil {
		return 0, result, err
	}
	rev, err := s.writeTx(ctx, options.ExpectedRevision, func(tx *sql.Tx, now string) error {
		if err := ensureGroupExists(ctx, tx, options.GroupID); err != nil {
			return err
		}
		prevID := ""
		for _, hop := range plan.Hops {
			if hop.Reuse {
				prevID = hop.ExistingID
				result.JumperHostIDs = append(result.JumperHostIDs, prevID)
				continue
			}
			edit, err := seedToHostEdit(hop.Seed, "", prevID, nil)
			if err != nil {
				return err
			}
			id, err := createHostInTx(ctx, tx, edit, "", now)
			if err != nil {
				return err
			}
			prevID = id
			result.JumperHostIDs = append(result.JumperHostIDs, id)
			result.CreatedJumperIDs = append(result.CreatedJumperIDs, id)
		}
		targetEdit, err := seedToHostEdit(plan.Target, options.GroupID, prevID, options.Tags)
		if err != nil {
			return err
		}
		id, err := createHostInTx(ctx, tx, targetEdit, options.GroupID, now)
		if err != nil {
			return err
		}
		result.HostID = id
		return nil
	})
	if err != nil {
		return 0, SharedHostImportResult{}, err
	}
	return rev, result, nil
}

func seedToHostEdit(seed importHostSeed, groupID, jumperID string, tags []string) (HostEdit, error) {
	return normalizeHostEdit(HostEdit{
		GroupID:       groupID,
		Name:          seed.name,
		Host:          seed.host,
		User:          seed.user,
		Port:          seed.port,
		KeyPath:       seed.keyPath,
		PasswordEnc:   seed.passwordEnc,
		PassphraseEnc: seed.passphraseEnc,
		JumperID:      jumperID,
		Tags:          tags,
	})
}

func (s *Store) planSharedImport(ctx context.Context, target SharedHostInput, codec SecretCodec) (sharedImportPlan, error) {
	plan := sharedImportPlan{}
	targetSeed, err := prepareSharedSeed(target, codec)
	if err != nil {
		return plan, err
	}
	plan.Target = targetSeed
	var hops []*SharedHostInput
	seen := map[*SharedHostInput]bool{}
	for hop := target.Jumper; hop != nil; hop = hop.Jumper {
		if seen[hop] {
			return plan, ErrJumperCycle
		}
		seen[hop] = true
		hops = append(hops, hop)
		if len(hops) > maxJumperDepth {
			return plan, ErrJumperDepth
		}
	}
	if len(hops) == 0 {
		return plan, nil
	}
	states, err := s.sharedImportStates(ctx, codec)
	if err != nil {
		return plan, err
	}
	prevID := ""
	matching := true
	for _, hop := range hops {
		seed, err := prepareSharedSeed(*hop, codec)
		if err != nil {
			return plan, err
		}
		planned := sharedHopPlan{Seed: seed}
		if matching {
			if match := findSharedHostMatch(states, seed, prevID); match >= 0 {
				planned.Reuse = true
				planned.ExistingID = states[match].id
				prevID = states[match].id
			} else {
				matching = false
			}
		}
		plan.Hops = append(plan.Hops, planned)
	}
	return plan, nil
}

func (s *Store) sharedImportStates(ctx context.Context, codec SecretCodec) ([]sharedHostState, error) {
	hosts, err := loadHosts(ctx, s.db, map[string][]string{})
	if err != nil {
		return nil, err
	}
	states := make([]sharedHostState, 0, len(hosts))
	for _, record := range hosts {
		password, passwordOK, err := decryptExistingSecret(codec, record.PasswordEnc)
		if err != nil {
			return nil, err
		}
		passphrase, passphraseOK, err := decryptExistingSecret(codec, record.PassphraseEnc)
		if err != nil {
			return nil, err
		}
		user := record.User
		if user == "" {
			user = defaultUser
		}
		port := record.Port
		if port <= 0 {
			port = defaultPort
		}
		states = append(states, sharedHostState{
			id:          record.ID,
			jumperID:    record.JumperID,
			name:        strings.TrimSpace(record.Name),
			host:        strings.TrimSpace(record.Host),
			user:        strings.TrimSpace(user),
			port:        port,
			keyPath:     strings.TrimSpace(record.KeyPath),
			password:    password,
			passphrase:  passphrase,
			unmatchable: !passwordOK || !passphraseOK,
		})
	}
	return states, nil
}

func prepareSharedSeed(item SharedHostInput, codec SecretCodec) (importHostSeed, error) {
	seed := importHostSeed{
		name:    strings.TrimSpace(item.Name),
		host:    strings.TrimSpace(item.Host),
		user:    strings.TrimSpace(item.User),
		keyPath: strings.TrimSpace(item.KeyPath),
	}
	if seed.user == "" {
		seed.user = defaultUser
	}
	seed.port = item.Port
	if seed.port <= 0 {
		seed.port = defaultPort
	}
	passwordPlain, passwordEnc, err := sealImportSecret(codec, item.Password)
	if err != nil {
		return seed, err
	}
	passphrasePlain, passphraseEnc, err := sealImportSecret(codec, item.Passphrase)
	if err != nil {
		return seed, err
	}
	seed.passwordPlain, seed.passwordEnc = passwordPlain, passwordEnc
	seed.passphrasePlain, seed.passphraseEnc = passphrasePlain, passphraseEnc
	return seed, nil
}

func decryptExistingSecret(codec SecretCodec, stored string) (string, bool, error) {
	if stored == "" {
		return "", true, nil
	}
	if codec == nil {
		return "", false, nil
	}
	plain, err := codec.Decrypt(stored)
	if err != nil {
		return "", false, errors.New("无法解密既有主机凭据")
	}
	return plain, true, nil
}

func findSharedHostMatch(states []sharedHostState, seed importHostSeed, prevID string) int {
	for index := range states {
		state := states[index]
		if state.unmatchable || state.jumperID != prevID {
			continue
		}
		if state.name == seed.name && state.host == seed.host && state.user == seed.user &&
			state.port == seed.port && state.keyPath == seed.keyPath &&
			state.password == seed.passwordPlain && state.passphrase == seed.passphrasePlain {
			return index
		}
	}
	return -1
}
