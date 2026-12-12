// zproxy-release：开发者本地使用的 Agent 发布清单生成、Ed25519 签名与验签工具。
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"zproxy/internal/release"
	"zproxy/internal/wire"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "keygen":
		err = runKeygen(os.Args[2:])
	case "manifest":
		err = runManifest(os.Args[2:])
	case "sign":
		err = runSign(os.Args[2:])
	case "verify":
		err = runVerify(os.Args[2:])
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "zproxy-release:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `用法:
  zproxy-release keygen   [-out-pub <file>] [-out-priv <file>]
  zproxy-release manifest -version <ver> -dir <release_dir> [-out <manifest.json>]
  zproxy-release sign     -manifest <manifest.json> [-key-file <file>] [-out <manifest.json.sig>]
  zproxy-release verify   -manifest <manifest.json> [-sig <manifest.json.sig> -pub <base64_keys>] [-dir <release_dir>] [-skip-sig]`)
}

func runKeygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	outPub := fs.String("out-pub", "", "写入公钥文件路径（为空则输出到 stdout）")
	outPriv := fs.String("out-priv", "", "写入私钥文件路径（为空则输出到 stdout）")
	_ = fs.Parse(args)

	pub, priv, err := release.GenerateKeypair()
	if err != nil {
		return err
	}
	if *outPub != "" {
		if err := os.WriteFile(*outPub, []byte(pub+"\n"), 0o644); err != nil {
			return err
		}
	}
	if *outPriv != "" {
		if err := os.WriteFile(*outPriv, []byte(priv+"\n"), 0o600); err != nil {
			return err
		}
	}
	if *outPub == "" && *outPriv == "" {
		fmt.Printf("PUBLIC_KEY=%s\nPRIVATE_KEY=%s\n", pub, priv)
	}
	return nil
}

func runManifest(args []string) error {
	fs := flag.NewFlagSet("manifest", flag.ExitOnError)
	version := fs.String("version", "", "发布版本号（例如 1.0.0）")
	dir := fs.String("dir", "", "包含 zproxy-agent-linux-{amd64,arm64} 的目录")
	outPath := fs.String("out", "", "输出 manifest.json 路径（默认 <dir>/manifest.json）")
	protoVer := fs.Int("protocol-version", wire.ProtocolVersion, "协议版本号（默认与 wire.ProtocolVersion 一致）")
	minMaster := fs.String("min-master-version", "", "可选：要求的最低主控版本（如 1.0.0）")
	_ = fs.Parse(args)

	if strings.TrimSpace(*version) == "" || strings.TrimSpace(*dir) == "" {
		return fmt.Errorf("-version and -dir are required")
	}

	files := make(map[string]release.ManifestFile)
	for _, arch := range []string{"linux-amd64", "linux-arm64"} {
		fname := "zproxy-agent-" + arch
		fpath := filepath.Join(*dir, fname)
		sumHex, size, err := hashFileStreaming(fpath)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return err
		}
		files[arch] = release.ManifestFile{
			URL:    fname,
			SHA256: sumHex,
			Size:   size,
		}
	}
	if len(files) == 0 {
		return fmt.Errorf("no zproxy-agent-linux-{amd64,arm64} found in %s", *dir)
	}

	m := release.Manifest{
		Version:          strings.TrimSpace(*version),
		CreatedAt:        time.Now().Unix(),
		ProtocolVersion:  *protoVer,
		MinMasterVersion: strings.TrimSpace(*minMaster),
		Files:            files,
	}
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	dst := *outPath
	if dst == "" {
		dst = filepath.Join(*dir, "manifest.json")
	}
	return os.WriteFile(dst, raw, 0o644)
}

func runSign(args []string) error {
	fs := flag.NewFlagSet("sign", flag.ExitOnError)
	manifestPath := fs.String("manifest", "", "manifest.json 路径")
	keyFile := fs.String("key-file", "", "私钥文件路径（为空时读取环境变量 ZPROXY_RELEASE_KEY）")
	outPath := fs.String("out", "", "输出签名路径（默认 <manifest>.sig）")
	_ = fs.Parse(args)

	if *manifestPath == "" {
		return fmt.Errorf("-manifest is required")
	}
	var privRaw string
	if *keyFile != "" {
		b, err := os.ReadFile(*keyFile)
		if err != nil {
			return err
		}
		privRaw = string(b)
	} else {
		privRaw = os.Getenv("ZPROXY_RELEASE_KEY")
	}
	if strings.TrimSpace(privRaw) == "" {
		return fmt.Errorf("private key required via -key-file or ZPROXY_RELEASE_KEY")
	}
	priv, err := release.ParsePrivateKey(privRaw)
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(*manifestPath)
	if err != nil {
		return err
	}
	if _, err := release.ParseManifest(raw); err != nil {
		return err
	}
	sig := release.SignManifest(priv, raw)
	dst := *outPath
	if dst == "" {
		dst = *manifestPath + ".sig"
	}
	return os.WriteFile(dst, []byte(sig+"\n"), 0o644)
}

func runVerify(args []string) error {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	manifestPath := fs.String("manifest", "", "manifest.json 路径")
	sigPath := fs.String("sig", "", "manifest.json.sig 路径")
	pub := fs.String("pub", "", "受信任公钥（base64，支持逗号分隔）")
	dir := fs.String("dir", "", "可选：二进制文件所在目录；提供时按 manifest.json 逐个校验体积与 SHA-256")
	skipSig := fs.Bool("skip-sig", false, "仅校验文件 SHA-256，跳过 Ed25519 签名校验（仅限无公钥的 edge/dev 构建）")
	_ = fs.Parse(args)

	if *manifestPath == "" {
		return fmt.Errorf("-manifest is required")
	}
	raw, err := os.ReadFile(*manifestPath)
	if err != nil {
		return err
	}
	if !*skipSig {
		if *sigPath == "" || *pub == "" {
			return fmt.Errorf("-sig and -pub are required (unless -skip-sig is set)")
		}
		keys, err := release.ParsePublicKeys(*pub)
		if err != nil {
			return err
		}
		sigBytes, err := os.ReadFile(*sigPath)
		if err != nil {
			return err
		}
		if err := release.VerifyManifest(keys, raw, string(sigBytes)); err != nil {
			return err
		}
	}
	if strings.TrimSpace(*dir) != "" {
		m, err := release.ParseManifest(raw)
		if err != nil {
			return err
		}
		for arch, expected := range m.Files {
			fname := filepath.Base(expected.URL)
			gotSHA, gotSize, err := hashFileStreaming(filepath.Join(*dir, fname))
			if err != nil {
				return fmt.Errorf("read %s (%s): %w", arch, fname, err)
			}
			if gotSize != expected.Size {
				return fmt.Errorf("verify %s (%s): release: binary size mismatch: got %d, want %d", arch, fname, gotSize, expected.Size)
			}
			if !strings.EqualFold(gotSHA, expected.SHA256) {
				return fmt.Errorf("verify %s (%s): release: binary sha256 mismatch: got %s, want %s", arch, fname, gotSHA, expected.SHA256)
			}
		}
	}
	fmt.Println("OK")
	return nil
}

// hashFileStreaming 流式计算文件 SHA-256 与字节数，避免整份二进制一次读入内存（FA-J-12）。
func hashFileStreaming(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}
