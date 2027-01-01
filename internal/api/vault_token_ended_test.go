package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/nbd-wtf/go-nostr"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/crypto"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/frost"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/storage"
)

// A sign-in outlives its Vault token after 31 days. Every page that then needs
// the key store asks for the password, in the same words, instead of failing.
func TestVaultTokenEnded_AsksForThePassword(t *testing.T) {
	env := setupFrostTestEnv(t)
	defer env.close()
	ctx := t.Context()

	sk := nostr.GeneratePrivateKey()
	pk, _ := nostr.GetPublicKey(sk)
	ct, err := crypto.NewVaultEncryptor(env.handler.vaultClient, env.userID, "user-vault-token-test").EncryptBytes([]byte(sk))
	if err != nil {
		t.Fatal(err)
	}
	if err := env.store.CreateKey(ctx, &storage.Key{ID: "to-split", Name: "k", Pubkey: pk, KeyType: storage.KeyTypeLocal,
		EncryptedNsec: string(ct), EncryptionMethod: "vault", OwnerID: env.userID, CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}

	// The first two rounds need no Vault; the last one stores the share.
	user := newFrostTestUser()
	var r1 frost.Round1Response
	w := postJSON(t, env.mux, "/api/v1/frost/user-dkg/round1", env.authToken, map[string]any{"user_commits_hex": user.commitsHex()})
	_ = json.Unmarshal(w.Body.Bytes(), &r1)
	if w = postJSON(t, env.mux, "/api/v1/frost/user-dkg/round2", env.authToken, frost.Round2Request{SessionID: r1.SessionID, UserShareForSignerHex: user.shareForSigner()}); w.Code != http.StatusOK {
		t.Fatalf("round2: %d %s", w.Code, w.Body.String())
	}

	// The sign-in writes its token in the background; then put the ended one there.
	var sess *storage.UserSession
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		all, err := env.store.ListUserSessions(ctx, env.userID)
		if err != nil || len(all) != 1 {
			t.Fatalf("sessions = %v, %v", all, err)
		}
		if sess = all[0]; sess.VaultToken != "" {
			break
		}
	}
	if sess.VaultToken == "" {
		t.Fatal("the sign-in got no Vault token")
	}
	if err := env.store.UpdateUserSessionVaultToken(ctx, sess.ID, "ended-token"); err != nil {
		t.Fatal(err)
	}

	for name, call := range map[string]func() *httptest.ResponseRecorder{
		"store a new key": func() *httptest.ResponseRecorder {
			return postJSON(t, env.mux, "/api/v1/keys", env.authToken, map[string]any{"name": "n"})
		},
		"finish a threshold key": func() *httptest.ResponseRecorder {
			return postJSON(t, env.mux, "/api/v1/frost/user-dkg/finalize", env.authToken, frost.FinalizeRequest{
				SessionID: r1.SessionID, ConfirmJointPubkeyHex: user.jointPubkeyHex(t, r1.SignerCommitsHex)})
		},
		"split a key": func() *httptest.ResponseRecorder {
			return postJSON(t, env.mux, "/api/v1/keys/to-split/frost-migrate", env.authToken, map[string]string{})
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := call()
			if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), `"password_needed"`) || !strings.Contains(w.Body.String(), "sign in with your password") {
				t.Errorf("= %d %s, want 409 password_needed", w.Code, w.Body.String())
			}
		})
	}
	if key, err := env.store.GetKey(ctx, "to-split"); err != nil || key.KeyType != storage.KeyTypeLocal || key.EncryptedNsec != string(ct) {
		t.Errorf("the refused split changed the key: %+v, %v", key, err)
	}
}
