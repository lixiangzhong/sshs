package hoststore

// hostSeedMatch is the canonical field set used to deduplicate YAML-imported
// and connection-shared hosts against existing rows. Both paths require the
// same normalized plaintext fields and the same direct upstream jumper.
type hostSeedMatch struct {
	ID              string
	JumperID        string
	Name            string
	Host            string
	User            string
	Port            int
	KeyPath         string
	PasswordPlain   string
	PassphrasePlain string
	Unmatchable     bool
}

// matches reports whether candidate can represent seed at the given upstream
// jumper position. excludeID prevents a pending host from matching itself.
func (candidate hostSeedMatch) matches(seed importHostSeed, prevID, excludeID string) bool {
	if candidate.ID == excludeID || candidate.Unmatchable || candidate.JumperID != prevID {
		return false
	}
	return candidate.Name == seed.name && candidate.Host == seed.host && candidate.User == seed.user &&
		candidate.Port == seed.port && candidate.KeyPath == seed.keyPath &&
		candidate.PasswordPlain == seed.passwordPlain && candidate.PassphrasePlain == seed.passphrasePlain
}

// findHostSeedMatch returns the first matching state index, preserving the
// historical first-match-wins behavior shared by import and share dedup.
func findHostSeedMatch(states []hostSeedMatch, seed importHostSeed, prevID, excludeID string) int {
	for index := range states {
		if states[index].matches(seed, prevID, excludeID) {
			return index
		}
	}
	return -1
}
