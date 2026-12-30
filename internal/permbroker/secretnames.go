package permbroker

import "strings"

// secretUse says which caller a basename pattern belongs to.
// One table feeds every caller. A pure-only row does not change the
// ceiling, the protected-path list, or the secret-ask list.
type secretUse uint8

const (
	secretCeiling secretUse = 1 << iota
	secretProtected
	secretAsk
	secretReadonly
	secretPure
)

const (
	secretExact    byte = 'e'
	secretPrefix   byte = 'p'
	secretSuffix   byte = 's'
	secretContains byte = 'c'
)

// secretPat is one basename pattern. Callers pass the case they already
// compare. protectedBase does not lowercase. The ceiling, secret-ask,
// and pure checks do.
type secretPat struct {
	text string
	kind byte
	use  secretUse
}

// secretNames is the shared basename list. Path segments (.ssh, .git/hooks,
// a gh hosts file, .config/git/credentials) stay in the callers, because a
// basename match would change where those names count.
// Rows that only set secretPure remove the static-allow-first model skip.
// They do not refuse the read for auto-allow or the ceiling.
var secretNames = []secretPat{
	{".mcp.json", secretExact, secretProtected | secretPure},
	{".gitattributes", secretExact, secretProtected | secretPure},
	{".envrc", secretExact, secretProtected | secretPure},
	{".bashrc", secretExact, secretProtected | secretPure},
	{".bash_profile", secretExact, secretProtected | secretPure},
	{".bash_login", secretExact, secretProtected | secretPure},
	{".profile", secretExact, secretProtected | secretPure},
	{".zshrc", secretExact, secretProtected | secretPure},
	{".zshenv", secretExact, secretProtected | secretPure},
	{".zprofile", secretExact, secretProtected | secretPure},
	{".zlogin", secretExact, secretProtected | secretPure},
	{".kshrc", secretExact, secretProtected | secretPure},
	{".cshrc", secretExact, secretProtected | secretPure},
	{".tcshrc", secretExact, secretProtected | secretPure},
	{".inputrc", secretExact, secretProtected | secretPure},
	{".gitconfig", secretExact, secretProtected | secretPure},
	{".netrc", secretExact, secretProtected | secretCeiling | secretPure},
	{".pgpass", secretExact, secretProtected | secretPure},
	{".env", secretExact, secretProtected | secretCeiling | secretPure},
	{".credentials", secretExact, secretProtected | secretCeiling | secretPure},
	{"credentials.json", secretExact, secretProtected | secretPure},
	{"id_rsa", secretExact, secretProtected | secretCeiling | secretPure},
	{"id_ed25519", secretExact, secretProtected | secretCeiling | secretPure},
	{"known_hosts", secretExact, secretProtected | secretPure},
	// .env, .env.example, .envrc, and any other base that starts with .env.
	{".env", secretPrefix, secretProtected | secretPure},

	{".git-credentials", secretExact, secretCeiling | secretPure},
	{".npmrc", secretExact, secretCeiling | secretPure},
	{".pypirc", secretExact, secretCeiling | secretPure},
	{"admin-token", secretExact, secretCeiling | secretPure},
	{"github.token", secretExact, secretCeiling | secretPure},
	{"auth.json", secretExact, secretCeiling | secretPure},
	{"id_ecdsa", secretExact, secretCeiling | secretPure},
	{"id_dsa", secretExact, secretCeiling | secretPure},
	{"cookies", secretExact, secretCeiling | secretPure},
	{"cookies.", secretPrefix, secretCeiling | secretPure},
	// credentials, credentials.json, credentials.txt.
	{"credentials", secretPrefix, secretCeiling | secretPure},

	{".pem", secretSuffix, secretAsk | secretPure},
	{".key", secretSuffix, secretAsk | secretPure},
	{"policy.toml", secretExact, secretReadonly | secretPure},

	// Pure skip only. Substrings are the review rule. They also match
	// names such as author.txt and tokenizer.go. That is the rule.
	{"token", secretContains, secretPure},
	{"secret", secretContains, secretPure},
	{"credential", secretContains, secretPure},
	{"passw", secretContains, secretPure},
	{"apikey", secretContains, secretPure},
	{"api_key", secretContains, secretPure},
	{"private", secretContains, secretPure},
	{"auth", secretContains, secretPure},
	{"kube", secretContains, secretPure},
	{"tfstate", secretContains, secretPure},
	{"htpasswd", secretContains, secretPure},
	{".env", secretSuffix, secretPure},
	{".p12", secretSuffix, secretPure},
	{".pfx", secretSuffix, secretPure},
	{".jks", secretSuffix, secretPure},
	{".keystore", secretSuffix, secretPure},
	{".kdbx", secretSuffix, secretPure},
	// The substring and suffix rule does not match these two examples.
	// They are exact pure-only names, not a class of toml or account files.
	{"service-account.json", secretExact, secretPure},
	{"config.toml", secretExact, secretPure},

	// More pure-only names. They do not grow the protected list, the
	// secret-ask list, or the ceiling, and they are not a toml suffix.
	{"service-account", secretContains, secretPure},
	{"service_account", secretContains, secretPure},
	{"serviceaccount", secretContains, secretPure},
	{"adminsdk", secretContains, secretPure},
	{"sa.json", secretExact, secretPure},
	{"id_rsa", secretPrefix, secretPure},
	{"terraform.tfvars", secretExact, secretPure},
	{".my.cnf", secretExact, secretPure},
	{".s3cfg", secretExact, secretPure},
	{".boto", secretExact, secretPure},
	{".bash_history", secretExact, secretPure},
	{"database.yml", secretExact, secretPure},
	{"docker-config.json", secretExact, secretPure},
	{"gcp-key.json", secretExact, secretPure},
	{"wp-config.php", secretExact, secretPure},
	{"settings.py", secretExact, secretPure},
}

// pureSecretPath is true when any spelled segment is a pure-secret name.
// A directory such as secrets/db.txt counts. The caller may pass any case.
func pureSecretPath(p string) bool {
	p = strings.ToLower(strings.ReplaceAll(strings.TrimSpace(p), `\`, "/"))
	if p == "" {
		return false
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "" || seg == "." || seg == ".." {
			continue
		}
		if pureSecretBase(seg) {
			return true
		}
	}
	return false
}

func secretNameHit(base string, use secretUse) bool {
	if base == "" || use == 0 {
		return false
	}
	for _, p := range secretNames {
		if p.use&use == 0 {
			continue
		}
		if secretPatMatch(base, p) {
			return true
		}
	}
	return false
}

func secretPatMatch(base string, p secretPat) bool {
	switch p.kind {
	case secretExact:
		return base == p.text
	case secretPrefix:
		return strings.HasPrefix(base, p.text)
	case secretSuffix:
		return strings.HasSuffix(base, p.text)
	case secretContains:
		return strings.Contains(base, p.text)
	default:
		return false
	}
}

// ceilingDotEnvExempt is the .env.* basename a ceiling must not hard-deny.
// .env.local and every other .env.* name still match.
func ceilingDotEnvExempt(base string) bool {
	switch base {
	case ".env.example", ".env.sample", ".env.template":
		return true
	default:
		return false
	}
}

// pureSecretBase is a basename the static-allow-first pure skip must not
// treat as an ordinary read. The caller lowercases. A hit does not by
// itself refuse auto-allow or the ceiling.
func pureSecretBase(base string) bool {
	return secretNameHit(base, secretPure)
}
