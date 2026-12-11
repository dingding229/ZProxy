// Package ipgeo 实现纯 Go 离线 IP 归属地与 ASN 查询（ip2region xdb v4/v6 + DB-IP ASN Lite CSV）。
package ipgeo

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
)

const (
	xdbHeaderLen       = 256
	xdbVectorRows      = 256
	xdbVectorCols      = 256
	xdbVectorIndexSize = 8
	xdbVectorBytes     = xdbVectorRows * xdbVectorCols * xdbVectorIndexSize // 524288 (512 KiB)
	xdbMinBytes        = xdbHeaderLen + xdbVectorBytes                      // 524544
	xdbPolicyVector    = 1
)

// xdbSearcher 采用官方 vector-index 模式：常驻内存仅保留 512 KiB 向量索引，
// 二分查找与地区字符串按需通过 ReadAt (Linux pread) 无锁并发读取。
type xdbSearcher struct {
	ra       io.ReaderAt
	file     *os.File // 非空时 Close 负责关闭匿名临时文件
	fileSize int64
	vector   []byte // 固定 512 KiB
	startPtr uint32
	endPtr   uint32
	isIPv6   bool
	ipBytes  int
	segSize  int
}

// newXDBSearcher 从内存切片构造（用于单元测试和已有字节缓冲的校验）。
func newXDBSearcher(buf []byte, wantIPv6 bool) (*xdbSearcher, error) {
	return newXDBSearcherFromReaderAt(bytes.NewReader(buf), nil, int64(len(buf)), wantIPv6)
}

// newXDBSearcherFromReader 将流（如 gzip 解压流）边校验 SHA-256 边写入匿名临时文件，
// 不在堆上缓存整个未压缩 xdb 文件，常驻内存仅 512 KiB 向量索引。
// 若系统临时目录不可写（例如 Docker --read-only 容器），自动回退到 fallbackTempDir。
func newXDBSearcherFromReader(r io.Reader, wantIPv6 bool, expectedHash string, strictHash bool, fallbackTempDir ...string) (*xdbSearcher, error) {
	f, err := os.CreateTemp("", "zproxy-ipgeo-*.xdb")
	if err != nil && len(fallbackTempDir) > 0 && fallbackTempDir[0] != "" {
		_ = os.MkdirAll(fallbackTempDir[0], 0o755)
		f, err = os.CreateTemp(fallbackTempDir[0], "zproxy-ipgeo-*.xdb")
	}
	if err != nil {
		return nil, fmt.Errorf("ipgeo: create temp xdb: %w", err)
	}
	// Linux 下立即 unlink，进程退出或文件关闭后内核自动回收磁盘空间
	_ = os.Remove(f.Name())

	hash := sha256.New()
	limited := &io.LimitedReader{R: r, N: maxDatasetBytes + 1}
	written, err := io.Copy(f, io.TeeReader(limited, hash))
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("ipgeo: unpack xdb: %w", err)
	}
	if written > maxDatasetBytes {
		_ = f.Close()
		return nil, errors.New("ipgeo: xdb exceeds max size")
	}
	if expectedHash != "" {
		got := fmt.Sprintf("%x", hash.Sum(nil))
		if got != expectedHash && strictHash {
			_ = f.Close()
			return nil, fmt.Errorf("ipgeo: xdb sha256 mismatch: got %s, want %s", got, expectedHash)
		}
	}

	s, err := newXDBSearcherFromReaderAt(f, f, written, wantIPv6)
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return s, nil
}

func newXDBSearcherFromReaderAt(ra io.ReaderAt, file *os.File, size int64, wantIPv6 bool) (*xdbSearcher, error) {
	if size < xdbMinBytes {
		return nil, fmt.Errorf("ipgeo: xdb too short (%d bytes)", size)
	}
	var hdr [xdbHeaderLen]byte
	if _, err := ra.ReadAt(hdr[:], 0); err != nil {
		return nil, fmt.Errorf("ipgeo: read xdb header: %w", err)
	}

	ver := binary.LittleEndian.Uint16(hdr[0:2])
	policy := binary.LittleEndian.Uint16(hdr[2:4])
	startPtr := binary.LittleEndian.Uint32(hdr[8:12])
	endPtr := binary.LittleEndian.Uint32(hdr[12:16])

	if policy != xdbPolicyVector {
		return nil, fmt.Errorf("ipgeo: unsupported xdb index policy %d", policy)
	}

	var isIPv6 bool
	switch ver {
	case 2:
		isIPv6 = false
	case 3:
		ipVer := binary.LittleEndian.Uint16(hdr[16:18])
		switch ipVer {
		case 4:
			isIPv6 = false
		case 6:
			isIPv6 = true
		default:
			return nil, fmt.Errorf("ipgeo: unsupported xdb v3 ip version %d", ipVer)
		}
	default:
		return nil, fmt.Errorf("ipgeo: unsupported xdb version %d", ver)
	}

	if isIPv6 != wantIPv6 {
		return nil, fmt.Errorf("ipgeo: xdb family mismatch (got ipv6=%v, want ipv6=%v)", isIPv6, wantIPv6)
	}

	ipBytes := 4
	if isIPv6 {
		ipBytes = 16
	}
	segSize := ipBytes*2 + 6 // startIP + endIP + dataLen(2) + dataPtr(4)

	if uint64(startPtr) < xdbMinBytes || endPtr < startPtr || uint64(endPtr)+uint64(segSize) > uint64(size) {
		return nil, errors.New("ipgeo: xdb header index range out of bounds")
	}
	if (uint64(endPtr)-uint64(startPtr))%uint64(segSize) != 0 {
		return nil, errors.New("ipgeo: xdb index range not aligned to segment size")
	}

	vector := make([]byte, xdbVectorBytes)
	if _, err := ra.ReadAt(vector, xdbHeaderLen); err != nil {
		return nil, fmt.Errorf("ipgeo: read xdb vector index: %w", err)
	}

	for off := 0; off < xdbVectorBytes; off += xdbVectorIndexSize {
		lo := binary.LittleEndian.Uint32(vector[off : off+4])
		hi := binary.LittleEndian.Uint32(vector[off+4 : off+8])
		if lo == 0 && hi == 0 {
			continue
		}
		if off == xdbVectorBytes-xdbVectorIndexSize && lo == endPtr && uint64(hi) == uint64(endPtr)+uint64(segSize) {
			continue
		}
		if lo < startPtr || hi < lo || hi > endPtr || (lo-startPtr)%uint32(segSize) != 0 || (hi-startPtr)%uint32(segSize) != 0 {
			return nil, errors.New("ipgeo: xdb vector index out of bounds")
		}
	}

	return &xdbSearcher{
		ra:       ra,
		file:     file,
		fileSize: size,
		vector:   vector,
		startPtr: startPtr,
		endPtr:   endPtr,
		isIPv6:   isIPv6,
		ipBytes:  ipBytes,
		segSize:  segSize,
	}, nil
}

func (s *xdbSearcher) Close() {
	if s != nil && s.file != nil {
		_ = s.file.Close()
		s.file = nil
	}
}

// Search 通过常驻向量索引定位桶范围，再用 ReadAt (pread) 在段索引中二分查找。
func (s *xdbSearcher) Search(ip netip.Addr) (string, bool) {
	if s == nil {
		return "", false
	}
	ip = ip.Unmap()
	if s.isIPv6 != ip.Is6() {
		return "", false
	}

	var b []byte
	var ip4 uint32
	if s.isIPv6 {
		a16 := ip.As16()
		b = a16[:]
	} else {
		a4 := ip.As4()
		b = a4[:]
		ip4 = binary.BigEndian.Uint32(b)
	}

	vOff := (int(b[0])*xdbVectorCols + int(b[1])) * xdbVectorIndexSize
	sPtr := binary.LittleEndian.Uint32(s.vector[vOff : vOff+4])
	ePtr := binary.LittleEndian.Uint32(s.vector[vOff+4 : vOff+8])
	if sPtr == 0 || ePtr < sPtr || int64(ePtr)+int64(s.segSize) > s.fileSize {
		return "", false
	}

	var segBuf [38]byte // max(14, 38)
	entry := segBuf[:s.segSize]

	low := 0
	high := int(ePtr-sPtr) / s.segSize
	for low <= high {
		mid := (low + high) >> 1
		pos := int64(sPtr) + int64(mid*s.segSize)
		if _, err := s.ra.ReadAt(entry, pos); err != nil {
			return "", false
		}
		if !s.isIPv6 {
			sip := binary.LittleEndian.Uint32(entry[0:4])
			if ip4 < sip {
				high = mid - 1
				continue
			}
			eip := binary.LittleEndian.Uint32(entry[4:8])
			if ip4 > eip {
				low = mid + 1
				continue
			}
		} else {
			if bytes.Compare(b, entry[0:16]) < 0 {
				high = mid - 1
				continue
			}
			if bytes.Compare(b, entry[16:32]) > 0 {
				low = mid + 1
				continue
			}
		}

		dataLen := int(binary.LittleEndian.Uint16(entry[s.ipBytes*2 : s.ipBytes*2+2]))
		dataPtr := int64(binary.LittleEndian.Uint32(entry[s.ipBytes*2+2 : s.ipBytes*2+6]))
		if dataLen == 0 || dataPtr < xdbMinBytes || dataPtr+int64(dataLen) > s.fileSize {
			return "", false
		}
		var stackData [256]byte
		var dataBuf []byte
		if dataLen <= len(stackData) {
			dataBuf = stackData[:dataLen]
		} else {
			dataBuf = make([]byte, dataLen)
		}
		if _, err := s.ra.ReadAt(dataBuf, dataPtr); err != nil {
			return "", false
		}
		return string(dataBuf), true
	}
	return "", false
}

// IterateV4 顺序遍历 IPv4 xdb 的所有段区间，回调 (first, last, region)。
func (s *xdbSearcher) IterateV4(fn func(first, last uint32, region string) bool) error {
	if s == nil || s.isIPv6 {
		return nil
	}
	return s.iterateSegments(func(entry []byte, region string) bool {
		first := binary.LittleEndian.Uint32(entry[0:4])
		last := binary.LittleEndian.Uint32(entry[4:8])
		if first > last {
			return true
		}
		return fn(first, last, region)
	})
}

// IterateV6 顺序遍历 IPv6 xdb 的所有段区间，回调 (first, last, region)。
func (s *xdbSearcher) IterateV6(fn func(first, last [16]byte, region string) bool) error {
	if s == nil || !s.isIPv6 {
		return nil
	}
	return s.iterateSegments(func(entry []byte, region string) bool {
		var first, last [16]byte
		copy(first[:], entry[0:16])
		copy(last[:], entry[16:32])
		if bytes.Compare(first[:], last[:]) > 0 {
			return true
		}
		return fn(first, last, region)
	})
}

func (s *xdbSearcher) iterateSegments(fn func(entry []byte, region string) bool) error {
	if s == nil || s.segSize <= 0 {
		return nil
	}
	totalSegs := int((uint64(s.endPtr)-uint64(s.startPtr))/uint64(s.segSize)) + 1
	segsPerChunk := (64 << 10) / s.segSize
	if segsPerChunk < 1 {
		segsPerChunk = 1
	}
	chunkBuf := make([]byte, segsPerChunk*s.segSize)
	regionCache := make(map[uint64]string, 4096)
	var stackData [256]byte

	for segIdx := 0; segIdx < totalSegs; {
		nSegs := segsPerChunk
		if segIdx+nSegs > totalSegs {
			nSegs = totalSegs - segIdx
		}
		readBytes := nSegs * s.segSize
		pos := int64(s.startPtr) + int64(segIdx)*int64(s.segSize)
		if _, err := s.ra.ReadAt(chunkBuf[:readBytes], pos); err != nil {
			return fmt.Errorf("ipgeo: iterate xdb at %d: %w", pos, err)
		}
		for i := 0; i < nSegs; i++ {
			entry := chunkBuf[i*s.segSize : (i+1)*s.segSize]
			dataLen := int(binary.LittleEndian.Uint16(entry[s.ipBytes*2 : s.ipBytes*2+2]))
			dataPtr := int64(binary.LittleEndian.Uint32(entry[s.ipBytes*2+2 : s.ipBytes*2+6]))
			if dataLen == 0 || dataPtr < xdbMinBytes || dataPtr+int64(dataLen) > s.fileSize {
				continue
			}
			cacheKey := (uint64(dataPtr) << 16) | uint64(dataLen)
			region, ok := regionCache[cacheKey]
			if !ok {
				var dataBuf []byte
				if dataLen <= len(stackData) {
					dataBuf = stackData[:dataLen]
				} else {
					dataBuf = make([]byte, dataLen)
				}
				if _, err := s.ra.ReadAt(dataBuf, dataPtr); err != nil {
					return fmt.Errorf("ipgeo: read xdb region at %d: %w", dataPtr, err)
				}
				region = string(dataBuf)
				regionCache[cacheKey] = region
			}
			if !fn(entry, region) {
				return nil
			}
		}
		segIdx += nSegs
	}
	return nil
}
