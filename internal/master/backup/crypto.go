package backup

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/scrypt"
)

const (
	encMagic              = "ZPBKENC\x00"
	encVersion       byte = 1
	encSaltLen            = 16
	encNoncePrefix        = 7
	encHeaderLen          = len(encMagic) + 1 + 4 + encSaltLen + encNoncePrefix // 36 bytes
	encDefaultChunk       = 64 * 1024
	encMinChunk           = 4 * 1024
	encMaxChunk           = 4 * 1024 * 1024
	encScryptN            = 1 << 15 // 32768
	encScryptR            = 8
	encScryptP            = 1
	encKeyLen             = 32
	encMinPassphrase      = 8
	encSuffix             = ".zenc"
)

var (
	// ErrInvalidEncryptedFormat 表示远程备份文件魔数、版本或头格式无效。
	ErrInvalidEncryptedFormat = errors.New("backup: invalid encrypted backup format")
	// ErrDecryptFailed 表示口令错误或密文被篡改/截断。
	ErrDecryptFailed = errors.New("backup: decrypt failed (wrong passphrase or corrupted data)")
)

// EncryptStream 使用 AES-256-GCM + scrypt 口令派生将 src 分块流式加密写入 dst。
// 文件格式：
//
//	Header (36B) = Magic(8B "ZPBKENC\x00") || Version(1B=1) || ChunkSize(4B BE) || Salt(16B) || NoncePrefix(7B)
//	Chunks       = repeat( CiphertextLen(4B BE) || AES-GCM(plaintext, nonce=NoncePrefix||idx(4B)||final(1B), aad=Header||idx(4B)||final(1B)) )
func EncryptStream(dst io.Writer, src io.Reader, passphrase string) error {
	return encryptStreamWithChunkSize(dst, src, passphrase, encDefaultChunk)
}

func encryptStreamWithChunkSize(dst io.Writer, src io.Reader, passphrase string, chunkSize int) error {
	if passphrase == "" {
		return errors.New("backup: encryption passphrase is required")
	}
	if chunkSize < encMinChunk || chunkSize > encMaxChunk {
		return fmt.Errorf("backup: invalid chunk size %d", chunkSize)
	}

	var header [encHeaderLen]byte
	copy(header[0:8], encMagic)
	header[8] = encVersion
	binary.BigEndian.PutUint32(header[9:13], uint32(chunkSize))
	if _, err := io.ReadFull(rand.Reader, header[13:29]); err != nil {
		return fmt.Errorf("backup: generate salt: %w", err)
	}
	if _, err := io.ReadFull(rand.Reader, header[29:36]); err != nil {
		return fmt.Errorf("backup: generate nonce prefix: %w", err)
	}

	salt := header[13:29]
	noncePrefix := header[29:36]

	key, err := scrypt.Key([]byte(passphrase), salt, encScryptN, encScryptR, encScryptP, encKeyLen)
	if err != nil {
		return fmt.Errorf("backup: derive key: %w", err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return fmt.Errorf("backup: init aes: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return fmt.Errorf("backup: init gcm: %w", err)
	}

	if _, err := dst.Write(header[:]); err != nil {
		return fmt.Errorf("backup: write header: %w", err)
	}

	plainBuf := make([]byte, chunkSize+1) // 多读 1 字节用于预判是否到达 EOF
	var lenBuf [4]byte
	var nonce [12]byte
	copy(nonce[0:7], noncePrefix)
	var aad [encHeaderLen + 5]byte
	copy(aad[0:encHeaderLen], header[:])

	var chunkIdx uint32
	pending := 0
	for {
		n, rerr := readFullOrEOF(src, plainBuf[pending:])
		total := pending + n
		if rerr != nil && !errors.Is(rerr, io.EOF) {
			return fmt.Errorf("backup: read plaintext: %w", rerr)
		}

		isFinal := errors.Is(rerr, io.EOF) && total <= chunkSize
		writeLen := total
		if writeLen > chunkSize {
			writeLen = chunkSize
		}

		var finalFlag byte
		if isFinal {
			finalFlag = 1
		}
		binary.BigEndian.PutUint32(nonce[7:11], chunkIdx)
		nonce[11] = finalFlag
		binary.BigEndian.PutUint32(aad[encHeaderLen:encHeaderLen+4], chunkIdx)
		aad[encHeaderLen+4] = finalFlag

		ct := gcm.Seal(nil, nonce[:], plainBuf[:writeLen], aad[:])
		binary.BigEndian.PutUint32(lenBuf[:], uint32(len(ct)))
		if _, err := dst.Write(lenBuf[:]); err != nil {
			return fmt.Errorf("backup: write chunk length: %w", err)
		}
		if _, err := dst.Write(ct); err != nil {
			return fmt.Errorf("backup: write chunk ciphertext: %w", err)
		}

		if isFinal {
			return nil
		}
		// 剩余 1 字节移到头部进入下一块
		rem := total - writeLen
		if rem > 0 {
			copy(plainBuf[0:rem], plainBuf[writeLen:total])
		}
		pending = rem
		chunkIdx++
		if chunkIdx == 0 {
			return errors.New("backup: stream too large (chunk index overflow)")
		}
	}
}

// DecryptStream 解密由 EncryptStream 生成的密文流并写入 dst。
// 校验魔数、版本、块序、头 AAD 与最终块标记，任何篡改或截断均返回错误。
func DecryptStream(dst io.Writer, src io.Reader, passphrase string) error {
	if passphrase == "" {
		return ErrDecryptFailed
	}

	var header [encHeaderLen]byte
	if _, err := io.ReadFull(src, header[:]); err != nil {
		return fmt.Errorf("%w: truncated header", ErrInvalidEncryptedFormat)
	}
	if string(header[0:8]) != encMagic {
		return fmt.Errorf("%w: bad magic", ErrInvalidEncryptedFormat)
	}
	if header[8] != encVersion {
		return fmt.Errorf("%w: unsupported version %d", ErrInvalidEncryptedFormat, header[8])
	}
	chunkSize := int(binary.BigEndian.Uint32(header[9:13]))
	if chunkSize < encMinChunk || chunkSize > encMaxChunk {
		return fmt.Errorf("%w: invalid chunk size %d", ErrInvalidEncryptedFormat, chunkSize)
	}

	salt := header[13:29]
	noncePrefix := header[29:36]
	key, err := scrypt.Key([]byte(passphrase), salt, encScryptN, encScryptR, encScryptP, encKeyLen)
	if err != nil {
		return fmt.Errorf("backup: derive key: %w", err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return fmt.Errorf("backup: init aes: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return fmt.Errorf("backup: init gcm: %w", err)
	}

	maxCTLen := chunkSize + gcm.Overhead()
	ctBuf := make([]byte, maxCTLen)
	var lenBuf [4]byte
	var nonce [12]byte
	copy(nonce[0:7], noncePrefix)
	var aad [encHeaderLen + 5]byte
	copy(aad[0:encHeaderLen], header[:])

	var chunkIdx uint32
	for {
		_, err := io.ReadFull(src, lenBuf[:])
		if err != nil {
			// 未遇到 final chunk 就到 EOF，说明密文被截断
			return fmt.Errorf("%w: unexpected eof before final chunk", ErrDecryptFailed)
		}
		ctLen := int(binary.BigEndian.Uint32(lenBuf[:]))
		if ctLen < gcm.Overhead() || ctLen > maxCTLen {
			return fmt.Errorf("%w: invalid chunk length %d", ErrDecryptFailed, ctLen)
		}
		if _, err := io.ReadFull(src, ctBuf[:ctLen]); err != nil {
			return fmt.Errorf("%w: truncated chunk payload", ErrDecryptFailed)
		}

		binary.BigEndian.PutUint32(nonce[7:11], chunkIdx)
		binary.BigEndian.PutUint32(aad[encHeaderLen:encHeaderLen+4], chunkIdx)

		// 先按非最终块尝试，若长度等于 chunkSize+overhead 才可能是非最终块；否则按最终块校验。
		var plain []byte
		isFinal := false
		if ctLen == maxCTLen {
			nonce[11] = 0
			aad[encHeaderLen+4] = 0
			plain, err = gcm.Open(nil, nonce[:], ctBuf[:ctLen], aad[:])
			if err != nil {
				// 恰好整除 chunkSize 的最后一块，尝试 finalFlag=1
				nonce[11] = 1
				aad[encHeaderLen+4] = 1
				plain, err = gcm.Open(nil, nonce[:], ctBuf[:ctLen], aad[:])
				if err == nil {
					isFinal = true
				}
			}
		} else {
			nonce[11] = 1
			aad[encHeaderLen+4] = 1
			plain, err = gcm.Open(nil, nonce[:], ctBuf[:ctLen], aad[:])
			if err == nil {
				isFinal = true
			}
		}
		if err != nil {
			return ErrDecryptFailed
		}

		if len(plain) > 0 {
			if _, err := dst.Write(plain); err != nil {
				return fmt.Errorf("backup: write decrypted data: %w", err)
			}
		}
		if isFinal {
			// 确认之后没有多余字节（防止尾部拼接垃圾数据）
			var extra [1]byte
			n, rerr := src.Read(extra[:])
			if n > 0 || (rerr != nil && !errors.Is(rerr, io.EOF)) {
				return fmt.Errorf("%w: trailing data after final chunk", ErrDecryptFailed)
			}
			return nil
		}
		chunkIdx++
		if chunkIdx == 0 {
			return fmt.Errorf("%w: chunk index overflow", ErrDecryptFailed)
		}
	}
}

func readFullOrEOF(r io.Reader, buf []byte) (int, error) {
	total := 0
	for total < len(buf) {
		n, err := r.Read(buf[total:])
		total += n
		if err != nil {
			if errors.Is(err, io.EOF) {
				return total, io.EOF
			}
			return total, err
		}
	}
	return total, nil
}
