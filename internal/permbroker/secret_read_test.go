package permbroker

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSecretLookingReadsAreNotPure(t *testing.T) {
	names := []string{
		"sa.json",
		"id_rsa.bak",
		"id_rsa.pub",
		"terraform.tfvars",
		".my.cnf",
		".s3cfg",
		".boto",
		".bash_history",
		"database.yml",
		"docker-config.json",
		"gcp-key.json",
		"wp-config.php",
		"settings.py",
		"my-service-account.json",
		"service_account.json",
		"serviceaccount.json",
		"adminsdk.json",
		"secrets/db.txt",
		"service-account/readme.md",
	}
	for _, name := range names {
		t.Run(name, func(t *testing.T) {
			e, ws := readonlyEngine(t, true)
			e.SetStaticAllowFirst(true)
			if d := readonlyEval(e, ws, "cat /work/"+name); d.Verdict == VerdictAllow {
				t.Fatalf("pure allow %+v", d)
			}
		})
	}

	t.Run("symlink-target", func(t *testing.T) {
		e, ws := readonlyEngine(t, true)
		e.SetStaticAllowFirst(true)
		if err := os.WriteFile(filepath.Join(ws, "sa.json"), []byte("k\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("sa.json", filepath.Join(ws, "plain.txt")); err != nil {
			t.Fatal(err)
		}
		if d := readonlyEval(e, ws, "cat /work/plain.txt"); d.Verdict == VerdictAllow {
			t.Fatalf("symlink allow %+v", d)
		}
	})

	t.Run("dir-symlink-secrets", func(t *testing.T) {
		e, ws := readonlyEngine(t, true)
		e.SetStaticAllowFirst(true)
		if err := os.MkdirAll(filepath.Join(ws, "secrets"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(ws, "secrets", "x"), []byte("k\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("secrets", filepath.Join(ws, "d")); err != nil {
			t.Fatal(err)
		}
		if d := readonlyEval(e, ws, "cat /work/d/x"); d.Verdict == VerdictAllow {
			t.Fatalf("dir symlink allow %+v", d)
		}
	})

	t.Run("dir-symlink-ssh", func(t *testing.T) {
		e, ws := readonlyEngine(t, true)
		e.SetStaticAllowFirst(true)
		if err := os.MkdirAll(filepath.Join(ws, ".ssh"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(ws, ".ssh", "config"), []byte("Host *\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(".ssh", filepath.Join(ws, "d")); err != nil {
			t.Fatal(err)
		}
		if d := readonlyEval(e, ws, "cat /work/d/config"); d.Verdict == VerdictAllow {
			t.Fatalf("ssh dir symlink allow %+v", d)
		}
	})

	t.Run("file-symlink-ssh-config", func(t *testing.T) {
		e, ws := readonlyEngine(t, true)
		e.SetStaticAllowFirst(true)
		if err := os.MkdirAll(filepath.Join(ws, ".ssh"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(ws, ".ssh", "config"), []byte("Host *\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(".ssh/config", filepath.Join(ws, "plain.txt")); err != nil {
			t.Fatal(err)
		}
		if d := readonlyEval(e, ws, "cat /work/plain.txt"); d.Verdict == VerdictAllow {
			t.Fatalf("ssh file symlink allow %+v", d)
		}
	})

	t.Run("file-symlink-aws-credentials", func(t *testing.T) {
		e, ws := readonlyEngine(t, true)
		e.SetStaticAllowFirst(true)
		if err := os.MkdirAll(filepath.Join(ws, ".aws"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(ws, ".aws", "credentials"), []byte("k\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(".aws/credentials", filepath.Join(ws, "plain.txt")); err != nil {
			t.Fatal(err)
		}
		if d := readonlyEval(e, ws, "cat /work/plain.txt"); d.Verdict == VerdictAllow {
			t.Fatalf("aws file symlink allow %+v", d)
		}
	})

	t.Run("file-symlink-kube-config", func(t *testing.T) {
		e, ws := readonlyEngine(t, true)
		e.SetStaticAllowFirst(true)
		if err := os.MkdirAll(filepath.Join(ws, ".kube"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(ws, ".kube", "config"), []byte("k\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(".kube/config", filepath.Join(ws, "plain.txt")); err != nil {
			t.Fatal(err)
		}
		if d := readonlyEval(e, ws, "cat /work/plain.txt"); d.Verdict == VerdictAllow {
			t.Fatalf("kube file symlink allow %+v", d)
		}
	})

	t.Run("ordinary-toml-stays", func(t *testing.T) {
		e, ws := readonlyEngine(t, true)
		e.SetStaticAllowFirst(true)
		for _, name := range []string{"Cargo.toml", "pyproject.toml", "readme.md"} {
			if d := readonlyEval(e, ws, "cat /work/"+name); d.Verdict != VerdictAllow || d.Actor != autoReadonlyActor {
				t.Fatalf("%s %+v", name, d)
			}
		}
		if d := readonlyEval(e, ws, "cat /work/config.toml"); d.Verdict == VerdictAllow {
			t.Fatalf("config.toml %+v", d)
		}
	})

	t.Run("symlink-to-cargo-stays", func(t *testing.T) {
		e, ws := readonlyEngine(t, true)
		e.SetStaticAllowFirst(true)
		if err := os.WriteFile(filepath.Join(ws, "Cargo.toml"), []byte("[package]\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("Cargo.toml", filepath.Join(ws, "build.txt")); err != nil {
			t.Fatal(err)
		}
		if d := readonlyEval(e, ws, "cat /work/build.txt"); d.Verdict != VerdictAllow || d.Actor != autoReadonlyActor {
			t.Fatalf("cargo link %+v", d)
		}
	})

	t.Run("lists-stay-split", func(t *testing.T) {
		for _, name := range []string{"sa.json", "id_rsa.pub", "id_rsa.bak", "Cargo.toml", "pyproject.toml", "settings.py", "terraform.tfvars"} {
			if protectedBase(name) || secretAskPath(name) {
				t.Fatalf("%s joined protected or secret-ask", name)
			}
		}
		if protectedBase("service-account.json") || protectedBase("config.toml") {
			t.Fatal("protected list grew")
		}
		if readonlyPathRefused("Cargo.toml") || readonlyPathRefused("pyproject.toml") || !readonlyPathRefused("policy.toml") {
			t.Fatal("readonly refusal changed")
		}
	})
}
