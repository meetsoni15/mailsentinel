package auth

// Permission represents an authorized action within an organization.
type Permission string

const (
	PermChecksRun     Permission = "checks:run"
	PermResultsRead   Permission = "results:read"
	PermDomainsRead   Permission = "domains:read"
	PermDomainsWrite  Permission = "domains:write"
	PermAPIKeysManage Permission = "apikeys:manage"
	PermOrgAdmin      Permission = "org:admin"
)

var rolePermissions = map[string]map[Permission]bool{
	"owner": {
		PermChecksRun:     true,
		PermResultsRead:   true,
		PermDomainsRead:   true,
		PermDomainsWrite:  true,
		PermAPIKeysManage: true,
		PermOrgAdmin:      true,
	},
	"admin": {
		PermChecksRun:     true,
		PermResultsRead:   true,
		PermDomainsRead:   true,
		PermDomainsWrite:  true,
		PermAPIKeysManage: true,
	},
	"member": {
		PermChecksRun:    true,
		PermResultsRead:  true,
		PermDomainsRead:  true,
		PermDomainsWrite: true,
	},
	"viewer": {
		PermResultsRead: true,
		PermDomainsRead: true,
	},
}

// HasRolePermission reports whether role grants perm.
func HasRolePermission(role string, perm Permission) bool {
	perms, ok := rolePermissions[role]
	if !ok {
		return false
	}
	return perms[perm]
}

// HasScope reports whether an explicit API key permission list grants perm.
func HasScope(scopes []string, perm Permission) bool {
	for _, s := range scopes {
		if s == "*" || s == string(perm) {
			return true
		}
	}
	return false
}
