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
	Icon       string
	IconColor  string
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
	result, importResult, err := s.importSharedHost(ctx, options, false)
	return result.Revision, importResult, err
}

// ImportSharedHostWithSnapshot is ImportSharedHost plus the committed
// post-write tree.
func (s *Store) ImportSharedHostWithSnapshot(ctx context.Context, options SharedHostImportOptions) (WriteResult, SharedHostImportResult, error) {
	return s.importSharedHost(ctx, options, true)
}

func (s *Store) importSharedHost(ctx context.Context, options SharedHostImportOptions, withSnapshot bool) (WriteResult, SharedHostImportResult, error) {
	var result SharedHostImportResult
	plan, err := s.planSharedImport(ctx, options.Target, options.Codec)
	if err != nil {
		return WriteResult{}, result, err
	}
	writeResult, err := s.runWrite(ctx, &options.ExpectedRevision, withSnapshot, func(tx *sql.Tx, now string) error {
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
		return WriteResult{}, SharedHostImportResult{}, err
	}
	return writeResult, result, nil
}

func seedToHostEdit(seed importHostSeed, groupID, jumperID string, tags []string) (HostEdit, error) {
	return NormalizeHostEdit(HostEdit{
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
		Icon:          seed.icon,
		IconColor:     seed.iconColor,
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
		if len(hops) > MaxJumperDepth {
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
			if match := findHostSeedMatch(states, seed, prevID, ""); match >= 0 {
				planned.Reuse = true
				planned.ExistingID = states[match].ID
				prevID = states[match].ID
			} else {
				matching = false
			}
		}
		plan.Hops = append(plan.Hops, planned)
	}
	return plan, nil
}

func (s *Store) sharedImportStates(ctx context.Context, codec SecretCodec) ([]hostSeedMatch, error) {
	hosts, err := loadHosts(ctx, s.db, map[string][]string{})
	if err != nil {
		return nil, err
	}
	states := make([]hostSeedMatch, 0, len(hosts))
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
			user = DefaultUser
		}
		port := record.Port
		if port <= 0 {
			port = DefaultPort
		}
		states = append(states, hostSeedMatch{
			ID:              record.ID,
			JumperID:        record.JumperID,
			Name:            strings.TrimSpace(record.Name),
			Host:            strings.TrimSpace(record.Host),
			User:            strings.TrimSpace(user),
			Port:            port,
			KeyPath:         strings.TrimSpace(record.KeyPath),
			PasswordPlain:   password,
			PassphrasePlain: passphrase,
			Unmatchable:     !passwordOK || !passphraseOK,
		})
	}
	return states, nil
}

func prepareSharedSeed(item SharedHostInput, codec SecretCodec) (importHostSeed, error) {
	return prepareImportHost(ImportNode{
		Name:       item.Name,
		Host:       item.Host,
		User:       item.User,
		Port:       item.Port,
		KeyPath:    item.KeyPath,
		Password:   item.Password,
		Passphrase: item.Passphrase,
		Icon:       item.Icon,
		IconColor:  item.IconColor,
	}, codec, false)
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
