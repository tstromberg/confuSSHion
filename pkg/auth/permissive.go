package auth

import "log"

// PermissiveAuthenticator is an authenticator that allows access to anyone.
type PermissiveAuthenticator struct{}

// NewPermissiveAuthenticator creates an authenticator that allows all access.
func NewPermissiveAuthenticator() *PermissiveAuthenticator {
	return &PermissiveAuthenticator{}
}

// Close stops any background processes.
func (*PermissiveAuthenticator) Close() {}

// Update is a no-op for PermissiveAuthenticator.
func (*PermissiveAuthenticator) Update() error {
	// Nothing to update
	return nil
}

// UpdateLoop is a no-op for PermissiveAuthenticator.
func (*PermissiveAuthenticator) UpdateLoop() {
	// Nothing to update
	log.Println("Permissive authenticator active - all access allowed")
}

// ValidKey always returns "anonymous" for any key.
func (*PermissiveAuthenticator) ValidKey(_ string) *UserInfo {
	// Allow any key, return "anonymous" as the username
	return &UserInfo{Name: "anonymous"}
}
