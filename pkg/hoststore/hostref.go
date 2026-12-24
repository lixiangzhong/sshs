package hoststore

import (
	"crypto/sha256"
	"encoding/hex"
	"strconv"
)

// HostRef derives the opaque host_<64hex> reference pinned to one host row version.
func HostRef(instanceID, hostID string, rowVersion int64) string {
	digest := sha256.New()
	digest.Write([]byte(instanceID))
	digest.Write([]byte{0})
	digest.Write([]byte(hostID))
	digest.Write([]byte{0})
	digest.Write([]byte(strconv.FormatInt(rowVersion, 10)))
	return "host_" + hex.EncodeToString(digest.Sum(nil))
}
