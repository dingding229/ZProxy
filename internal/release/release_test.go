package release

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"
)

func TestManifestSignVerifyAndKeyRotation(t *testing.T) {
	pub1, priv1Str, err := GenerateKeypair()
	if err != nil {
		t.Fatalf("GenerateKeypair #1: %v", err)
	}
	pub2, priv2Str, err := GenerateKeypair()
	if err != nil {
		t.Fatalf("GenerateKeypair #2: %v", err)
	}
	pubWrong, _, err := GenerateKeypair()
	if err != nil {
		t.Fatalf("GenerateKeypair wrong: %v", err)
	}

	priv1, err := ParsePrivateKey(priv1Str)
	if err != nil {
		t.Fatalf("ParsePrivateKey #1: %v", err)
	}
	priv2, err := ParsePrivateKey(priv2Str)
	if err != nil {
		t.Fatalf("ParsePrivateKey #2: %v", err)
	}

	bin := []byte("fake-agent-binary-v1.2.3")
	sum := sha256.Sum256(bin)
	m := Manifest{
		Version:   "v1.2.3",
		CreatedAt: 1796570000,
		Files: map[string]ManifestFile{
			"linux-amd64": {
				URL:    "zproxy-agent-linux-amd64",
				SHA256: hex.EncodeToString(sum[:]),
				Size:   int64(len(bin)),
			},
		},
	}
	raw, _ := json.Marshal(m)
	sig1 := SignManifest(priv1, raw)
	sig2 := SignManifest(priv2, raw)

	keys1, err := ParsePublicKeys(pub1)
	if err != nil {
		t.Fatalf("ParsePublicKeys #1: %v", err)
	}
	keysBoth, err := ParsePublicKeys(pub1 + "," + pub2)
	if err != nil {
		t.Fatalf("ParsePublicKeys both: %v", err)
	}
	keysWrong, err := ParsePublicKeys(pubWrong)
	if err != nil {
		t.Fatalf("ParsePublicKeys wrong: %v", err)
	}

	// 1. 正确签名
	if err := VerifyManifest(keys1, raw, sig1); err != nil {
		t.Fatalf("valid sig1 rejected: %v", err)
	}

	// 2. 篡改清单 -> 验签失败
	tampered := append([]byte(nil), raw...)
	tampered[len(tampered)-2] ^= 0x01
	if err := VerifyManifest(keys1, tampered, sig1); err == nil {
		t.Fatalf("tampered manifest should fail verification")
	}

	// 3. 篡改二进制 -> sha256 校验失败
	if err := VerifyBinary(bin, m.Files["linux-amd64"]); err != nil {
		t.Fatalf("valid binary rejected: %v", err)
	}
	badBin := append([]byte(nil), bin...)
	badBin[0] ^= 0xff
	if err := VerifyBinary(badBin, m.Files["linux-amd64"]); err == nil {
		t.Fatalf("tampered binary should fail sha256 check")
	}

	// 4. 错误公钥 -> 验签失败
	if err := VerifyManifest(keysWrong, raw, sig1); err == nil {
		t.Fatalf("wrong public key should fail verification")
	}

	// 5. 多公钥轮换：同时配置 pub1,pub2 时，sig1 和 sig2 均通过
	if err := VerifyManifest(keysBoth, raw, sig1); err != nil {
		t.Fatalf("rotation keys should accept sig1: %v", err)
	}
	if err := VerifyManifest(keysBoth, raw, sig2); err != nil {
		t.Fatalf("rotation keys should accept sig2: %v", err)
	}
}

func TestIsNewer(t *testing.T) {
	cases := []struct {
		target  string
		current string
		want    bool
	}{
		{"v1.2.0", "v1.1.9", true},
		{"v1.1.9", "v1.2.0", false},
		{"v1.2.0", "v1.2.0 (abc1234)", false},
		{"v1.0.0", "dev", true},
		{"1.0.0", "0.0.19", true},
		{"1.0.0", "0.0.16", true},
		{"0.0.19", "1.0.0", false},
		{"1.0.0", "1.0.0-rc.1", true},
		{"1.0.0-rc.1", "1.0.0", false},
		{"1.0.0-rc.2", "1.0.0-rc.1", true},
		{"1.0.0-rc.10", "1.0.0-rc.2", true},
		{"1.0.0-rc.1", "1.0.0-beta.1", true},
		{"1.0.1", "1.0.0", true},
		{"1.0.0", "1.0.1", false},
	}
	for _, tc := range cases {
		if got := IsNewer(tc.target, tc.current); got != tc.want {
			t.Errorf("IsNewer(%q, %q) = %v, want %v", tc.target, tc.current, got, tc.want)
		}
	}
}
