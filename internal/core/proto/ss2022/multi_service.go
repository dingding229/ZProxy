package ss2022

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	mRand "math/rand"
	"net"
	"sync"
	"sync/atomic"
	"time"

	shadowsocks "github.com/sagernet/sing-shadowsocks"
	"github.com/sagernet/sing-shadowsocks/shadowaead"
	"github.com/sagernet/sing-shadowsocks/shadowaead_2022"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/auth"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/cache"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/replay"
	"github.com/sagernet/sing/common/rw"
	"github.com/sagernet/sing/common/udpnat"
	"lukechampine.com/blake3"

	"zproxy/internal/core"
)

const maxMultiUDPSessions = 16384

type userEntry struct {
	id     int64
	psk    []byte
	cipher cipher.Block
}

type userTable struct {
	byHash map[[aes.BlockSize]byte]userEntry
}

// multiService 是并发安全的 SS2022 多用户 EIH 服务端实现（AES-128-GCM / AES-256-GCM）。
// 与 sing-shadowsocks 原生 MultiService 相比：
//  1. 用户表通过 atomic.Pointer 做 copy-on-write 无锁热替换，读侧不持锁，增删用户不重建服务实例；
//  2. 防重放过滤器（replayFilter）、UDP 会话表（udpSessions）与 udpNat 跨热更新持久保留，
//     在途 TCP 握手/长短连接与 UDP 会话均不断开，且防重放与 ±30s 时间戳校验全程保持开启；
//  3. TCP 握手头读取改用 io.ReadFull，修复上游单次 conn.Read 在 TCP 分段到达时误报 ErrBadHeader 导致短连接断开的问题。
type multiService struct {
	method         string
	keySaltLength  int
	psk            []byte
	udpBlockCipher cipher.Block
	handler        shadowsocks.Handler
	timeFunc       func() time.Time

	users        atomic.Pointer[userTable]
	replayFilter replay.Filter
	udpNat       *udpnat.Service[uint64]
	udpSessions  *cache.LruCache[uint64, *udpSession]
}

func newMultiService(method, serverPassword string, udpTimeout int64, handler shadowsocks.Handler, timeFunc func() time.Time) (*multiService, error) {
	if serverPassword == "" {
		return nil, shadowaead_2022.ErrMissingPSK
	}
	var keySaltLength int
	switch method {
	case "2022-blake3-aes-128-gcm":
		keySaltLength = 16
	case "2022-blake3-aes-256-gcm":
		keySaltLength = 32
	default:
		return nil, fmt.Errorf("ss2022: unsupported multi-user method %q", method)
	}

	iPSK, err := base64.StdEncoding.DecodeString(serverPassword)
	if err != nil {
		return nil, E.Cause(err, "decode psk")
	}
	if len(iPSK) < keySaltLength {
		return nil, shadowsocks.ErrBadKey
	} else if len(iPSK) > keySaltLength {
		iPSK = shadowaead_2022.Key(iPSK, keySaltLength)
	}

	udpBlockCipher, err := aes.NewCipher(iPSK)
	if err != nil {
		return nil, err
	}

	s := &multiService{
		method:         method,
		keySaltLength:  keySaltLength,
		psk:            iPSK,
		udpBlockCipher: udpBlockCipher,
		handler:        handler,
		timeFunc:       timeFunc,
		replayFilter:   replay.NewSimple(60 * time.Second),
		udpNat:         udpnat.New[uint64](udpTimeout, handler),
		udpSessions: cache.New[uint64, *udpSession](
			cache.WithAge[uint64, *udpSession](udpTimeout),
			cache.WithUpdateAgeOnGet[uint64, *udpSession](),
			cache.WithSize[uint64, *udpSession](maxMultiUDPSessions),
		),
	}
	s.users.Store(&userTable{byHash: make(map[[aes.BlockSize]byte]userEntry)})
	return s, nil
}

func (s *multiService) now() time.Time {
	if s.timeFunc != nil {
		return s.timeFunc()
	}
	return time.Now()
}

func newAESGCM(key []byte) (cipher.AEAD, error) {
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(blk)
}

// UpdateUsers 构造不可变新用户表并原子替换，不中断在途连接，不重置 replayFilter 与 UDP 会话。
func (s *multiService) UpdateUsers(users []core.User) error {
	byHash := make(map[[aes.BlockSize]byte]userEntry, len(users))
	for _, u := range users {
		if u.Key == "" {
			continue
		}
		key, err := base64.StdEncoding.DecodeString(u.Key)
		if err != nil {
			return E.Cause(err, "decode psk")
		}
		if len(key) < s.keySaltLength {
			return shadowsocks.ErrBadKey
		} else if len(key) > s.keySaltLength {
			key = shadowaead_2022.Key(key, s.keySaltLength)
		}
		blk, err := aes.NewCipher(key)
		if err != nil {
			return err
		}
		var hash [aes.BlockSize]byte
		hash512 := blake3.Sum512(key)
		copy(hash[:], hash512[:])
		byHash[hash] = userEntry{
			id:     u.ID,
			psk:    key,
			cipher: blk,
		}
	}
	s.users.Store(&userTable{byHash: byHash})
	return nil
}

func (s *multiService) NewConnection(ctx context.Context, conn net.Conn, metadata M.Metadata) error {
	err := s.newConnection(ctx, conn, metadata)
	if err != nil {
		err = &shadowsocks.ServerConnError{Conn: conn, Source: metadata.Source, Cause: err}
	}
	return err
}

func (s *multiService) newConnection(ctx context.Context, conn net.Conn, metadata M.Metadata) error {
	requestHeader := make([]byte, s.keySaltLength+aes.BlockSize+shadowaead.Overhead+shadowaead_2022.RequestHeaderFixedChunkLength)
	// 使用 io.ReadFull 读取完整固定握手头，避免 TCP 分段到达时单次 Read 返回短读导致误拒。
	if _, err := io.ReadFull(conn, requestHeader); err != nil {
		if errors.Is(err, io.ErrUnexpectedEOF) {
			return shadowaead.ErrBadHeader
		}
		return err
	}

	requestSalt := requestHeader[:s.keySaltLength]
	if !s.replayFilter.Check(requestSalt) {
		return shadowaead_2022.ErrSaltNotUnique
	}

	var eiHeader [aes.BlockSize]byte
	copy(eiHeader[:], requestHeader[s.keySaltLength:s.keySaltLength+aes.BlockSize])

	keyMaterial := make([]byte, s.keySaltLength*2)
	copy(keyMaterial, s.psk)
	copy(keyMaterial[s.keySaltLength:], requestSalt)
	identitySubkey := buf.NewSize(s.keySaltLength)
	identitySubkey.Extend(identitySubkey.FreeLen())
	blake3.DeriveKey(identitySubkey.Bytes(), "shadowsocks 2022 identity subkey", keyMaterial)
	b, err := aes.NewCipher(identitySubkey.Bytes())
	identitySubkey.Release()
	if err != nil {
		return err
	}
	b.Decrypt(eiHeader[:], eiHeader[:])

	tbl := s.users.Load()
	entry, loaded := tbl.byHash[eiHeader]
	if !loaded {
		return shadowaead_2022.ErrInvalidRequest
	}

	requestKey := shadowaead_2022.SessionKey(entry.psk, requestSalt, s.keySaltLength)
	readCipher, err := newAESGCM(requestKey)
	if err != nil {
		return err
	}
	reader := shadowaead.NewReader(conn, readCipher, shadowaead_2022.MaxPacketSize)

	if err := reader.ReadExternalChunk(requestHeader[s.keySaltLength+aes.BlockSize:]); err != nil {
		return err
	}

	headerType, err := rw.ReadByte(reader)
	if err != nil {
		return E.Cause(err, "read header")
	}
	if headerType != shadowaead_2022.HeaderTypeClient {
		return E.Extend(shadowaead_2022.ErrBadHeaderType, "expected ", shadowaead_2022.HeaderTypeClient, ", got ", headerType)
	}

	var epoch uint64
	if err := binary.Read(reader, binary.BigEndian, &epoch); err != nil {
		return E.Cause(err, "read timestamp")
	}
	diff := int(math.Abs(float64(s.now().Unix() - int64(epoch))))
	if diff > 30 {
		return E.Extend(shadowaead_2022.ErrBadTimestamp, "received ", epoch, ", diff ", diff, "s")
	}

	var length uint16
	if err := binary.Read(reader, binary.BigEndian, &length); err != nil {
		return E.Cause(err, "read length")
	}
	if err := reader.ReadWithLength(length); err != nil {
		return err
	}

	destination, err := M.SocksaddrSerializer.ReadAddrPort(reader)
	if err != nil {
		return E.Cause(err, "read destination")
	}

	var paddingLen uint16
	if err := binary.Read(reader, binary.BigEndian, &paddingLen); err != nil {
		return E.Cause(err, "read padding length")
	}
	if reader.Cached() < int(paddingLen) {
		return shadowaead_2022.ErrBadPadding
	} else if paddingLen > 0 {
		if err := reader.Discard(int(paddingLen)); err != nil {
			return E.Cause(err, "discard padding")
		}
	} else if reader.Cached() == 0 {
		return shadowaead_2022.ErrNoPadding
	}

	protocolConn := &multiServerConn{
		svc:         s,
		Conn:        conn,
		uPSK:        entry.psk,
		reader:      reader,
		requestSalt: requestSalt,
	}
	metadata.Protocol = "shadowsocks"
	metadata.Destination = destination.Unwrap()
	return s.handler.NewConnection(auth.ContextWithUser(ctx, entry.id), protocolConn, metadata)
}

type multiServerConn struct {
	svc         *multiService
	net.Conn
	uPSK        []byte
	access      sync.Mutex
	reader      *shadowaead.Reader
	writer      *shadowaead.Writer
	requestSalt []byte
	broken      bool
}

func (c *multiServerConn) writeResponse(payload []byte) (int, error) {
	if c.broken {
		return 0, net.ErrClosed
	}

	salt := buf.NewSize(c.svc.keySaltLength)
	salt.WriteRandom(salt.FreeLen())

	key := shadowaead_2022.SessionKey(c.uPSK, salt.Bytes(), c.svc.keySaltLength)
	writeCipher, err := newAESGCM(key)
	if err != nil {
		salt.Release()
		return 0, err
	}
	writer := shadowaead.NewWriter(c.Conn, writeCipher, shadowaead_2022.MaxPacketSize)
	header := writer.Buffer()
	header.Write(salt.Bytes())
	salt.Release()

	headerFixedLen := 1 + 8 + c.svc.keySaltLength + 2
	maxFirst := header.FreeLen() - (headerFixedLen + writeCipher.Overhead()) - writeCipher.Overhead()
	if maxFirst > shadowaead_2022.MaxPacketSize {
		maxFirst = shadowaead_2022.MaxPacketSize
	}
	if maxFirst < 0 {
		maxFirst = 0
	}
	firstLen := len(payload)
	if firstLen > maxFirst {
		firstLen = maxFirst
	}
	firstChunk := payload[:firstLen]
	rest := payload[firstLen:]

	headerFixedChunk := buf.NewSize(headerFixedLen)
	common.Must(headerFixedChunk.WriteByte(shadowaead_2022.HeaderTypeServer))
	common.Must(binary.Write(headerFixedChunk, binary.BigEndian, uint64(c.svc.now().Unix())))
	common.Must1(headerFixedChunk.Write(c.requestSalt))
	common.Must(binary.Write(headerFixedChunk, binary.BigEndian, uint16(firstLen)))

	writer.WriteChunk(header, headerFixedChunk.Bytes())
	headerFixedChunk.Release()

	if firstLen > 0 {
		writer.WriteChunk(header, firstChunk)
	}
	if err := writer.BufferedWriter(header.Len()).Flush(); err != nil {
		c.broken = true
		return 0, err
	}
	c.requestSalt = nil
	c.writer = writer
	if len(rest) > 0 {
		n, err := c.writer.Write(rest)
		return firstLen + n, err
	}
	return firstLen, nil
}

func (c *multiServerConn) Read(b []byte) (int, error) {
	return c.reader.Read(b)
}

func (c *multiServerConn) Write(p []byte) (int, error) {
	c.access.Lock()
	defer c.access.Unlock()
	if c.writer != nil {
		return c.writer.Write(p)
	}
	return c.writeResponse(p)
}

func (c *multiServerConn) Close() error {
	c.access.Lock()
	w := c.writer
	c.access.Unlock()
	return common.Close(
		c.Conn,
		common.PtrOrNil(c.reader),
		common.PtrOrNil(w),
	)
}

func (c *multiServerConn) Upstream() any {
	return c.Conn
}

// ---------- UDP 多用户 EIH 处理 ----------

type udpSession struct {
	sessionID       uint64
	remoteSessionID uint64
	packetID        uint64
	cipher          cipher.AEAD
	remoteCipher    cipher.AEAD
	window          shadowaead_2022.SlidingWindow
}

func (s *udpSession) nextPacketID() uint64 {
	return atomic.AddUint64(&s.packetID, 1)
}

func (s *multiService) newUDPSession(uPSK []byte) *udpSession {
	sess := &udpSession{}
	common.Must(binary.Read(rand.Reader, binary.BigEndian, &sess.sessionID))
	sess.packetID--
	sessionIDBytes := make([]byte, 8)
	binary.BigEndian.PutUint64(sessionIDBytes, sess.sessionID)
	key := shadowaead_2022.SessionKey(uPSK, sessionIDBytes, s.keySaltLength)
	var err error
	sess.cipher, err = newAESGCM(key)
	common.Must(err)
	return sess
}

func (s *multiService) NewPacket(ctx context.Context, conn N.PacketConn, buffer *buf.Buffer, metadata M.Metadata) error {
	err := s.newPacket(ctx, conn, buffer, metadata)
	if err != nil {
		buffer.Release()
		err = &shadowsocks.ServerPacketError{Source: metadata.Source, Cause: err}
	}
	return err
}

func (s *multiService) newPacket(ctx context.Context, conn N.PacketConn, buffer *buf.Buffer, metadata M.Metadata) error {
	if buffer.Len() < shadowaead_2022.PacketMinimalHeaderSize {
		return shadowaead_2022.ErrPacketTooShort
	}

	packetHeader := buffer.To(aes.BlockSize)
	s.udpBlockCipher.Decrypt(packetHeader, packetHeader)

	var eiHeader [aes.BlockSize]byte
	s.udpBlockCipher.Decrypt(eiHeader[:], buffer.Range(aes.BlockSize, 2*aes.BlockSize))
	for i := 0; i < aes.BlockSize; i++ {
		eiHeader[i] ^= packetHeader[i]
	}

	tbl := s.users.Load()
	entry, loaded := tbl.byHash[eiHeader]
	if !loaded {
		return shadowaead_2022.ErrInvalidRequest
	}

	var sessionID, packetID uint64
	if err := binary.Read(buffer, binary.BigEndian, &sessionID); err != nil {
		return err
	}
	if err := binary.Read(buffer, binary.BigEndian, &packetID); err != nil {
		return err
	}
	buffer.Advance(aes.BlockSize)

	var err error
	session, sessLoaded := s.udpSessions.LoadOrStore(sessionID, func() *udpSession {
		return s.newUDPSession(entry.psk)
	})
	if !sessLoaded {
		session.remoteSessionID = sessionID
		key := shadowaead_2022.SessionKey(entry.psk, packetHeader[:8], s.keySaltLength)
		session.remoteCipher, err = newAESGCM(key)
		if err != nil {
			s.udpSessions.Delete(sessionID)
			return err
		}
	}

	rollback := func(e error) error {
		if !sessLoaded {
			s.udpSessions.Delete(sessionID)
		}
		return e
	}

	if !session.window.Check(packetID) {
		return rollback(shadowaead_2022.ErrPacketIdNotUnique)
	}

	if _, err = session.remoteCipher.Open(buffer.Index(0), packetHeader[4:16], buffer.Bytes(), nil); err != nil {
		return rollback(E.Cause(err, "decrypt packet"))
	}
	buffer.Truncate(buffer.Len() - shadowaead.Overhead)

	session.window.Add(packetID)

	headerType, err := buffer.ReadByte()
	if err != nil {
		return rollback(E.Cause(err, "decrypt packet"))
	}
	if headerType != shadowaead_2022.HeaderTypeClient {
		return rollback(E.Extend(shadowaead_2022.ErrBadHeaderType, "expected ", shadowaead_2022.HeaderTypeClient, ", got ", headerType))
	}

	var epoch uint64
	if err = binary.Read(buffer, binary.BigEndian, &epoch); err != nil {
		return rollback(err)
	}
	diff := int(math.Abs(float64(s.now().Unix() - int64(epoch))))
	if diff > 30 {
		return rollback(E.Extend(shadowaead_2022.ErrBadTimestamp, "received ", epoch, ", diff ", diff, "s"))
	}

	var paddingLen uint16
	if err = binary.Read(buffer, binary.BigEndian, &paddingLen); err != nil {
		return rollback(E.Cause(err, "read padding length"))
	}
	if int(paddingLen) > buffer.Len() || paddingLen > shadowaead_2022.MaxPaddingLength {
		return rollback(shadowaead_2022.ErrBadPadding)
	}
	buffer.Advance(int(paddingLen))

	destination, err := M.SocksaddrSerializer.ReadAddrPort(buffer)
	if err != nil {
		return rollback(err)
	}

	metadata.Protocol = "shadowsocks"
	metadata.Destination = destination.Unwrap()
	userCipher := entry.cipher
	userID := entry.id
	s.udpNat.NewContextPacket(ctx, sessionID, buffer, metadata, func(natConn N.PacketConn) (context.Context, N.PacketWriter) {
		return auth.ContextWithUser(ctx, userID), &multiPacketWriter{
			svc:            s,
			source:         conn,
			nat:            natConn,
			session:        session,
			udpBlockCipher: userCipher,
		}
	})
	return nil
}

type multiPacketWriter struct {
	svc            *multiService
	source         N.PacketConn
	nat            N.PacketConn
	session        *udpSession
	udpBlockCipher cipher.Block
}

func (w *multiPacketWriter) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	var paddingLen int
	if destination.Port == 53 && buffer.Len() < shadowaead_2022.MaxPaddingLength {
		paddingLen = mRand.Intn(shadowaead_2022.MaxPaddingLength-buffer.Len()) + 1
	}

	hdrLen := 16 + 1 + 8 + 8 + 2 + paddingLen + M.SocksaddrSerializer.AddrPortLen(destination)
	header := buf.With(buffer.ExtendHeader(hdrLen))

	common.Must(
		binary.Write(header, binary.BigEndian, w.session.sessionID),
		binary.Write(header, binary.BigEndian, w.session.nextPacketID()),
		header.WriteByte(shadowaead_2022.HeaderTypeServer),
		binary.Write(header, binary.BigEndian, uint64(w.svc.now().Unix())),
		binary.Write(header, binary.BigEndian, w.session.remoteSessionID),
		binary.Write(header, binary.BigEndian, uint16(paddingLen)),
	)
	if paddingLen > 0 {
		header.Extend(paddingLen)
	}
	if err := M.SocksaddrSerializer.WriteAddrPort(header, destination); err != nil {
		buffer.Release()
		return err
	}

	packetHeader := buffer.To(aes.BlockSize)
	w.session.cipher.Seal(buffer.Index(aes.BlockSize), packetHeader[4:16], buffer.From(aes.BlockSize), nil)
	buffer.Extend(shadowaead.Overhead)
	w.udpBlockCipher.Encrypt(packetHeader, packetHeader)
	return w.source.WritePacket(buffer, M.SocksaddrFromNet(w.nat.LocalAddr()))
}

func (w *multiPacketWriter) FrontHeadroom() int {
	return 16 + 1 + 8 + 8 + 2 + shadowaead_2022.MaxPaddingLength + M.MaxSocksaddrLength
}

func (w *multiPacketWriter) RearHeadroom() int {
	return shadowaead.Overhead
}

func (w *multiPacketWriter) Upstream() any {
	return w.source
}

// fullHeaderReadConn 确保首次 Read 读满调用方请求的握手头长度（io.ReadFull），
// 用于规避 sing-shadowsocks 单用户 Service.newConnection 对握手头只做单次 conn.Read 的分段误拒问题。
type fullHeaderReadConn struct {
	net.Conn
	headerDone bool
}

func (c *fullHeaderReadConn) Read(p []byte) (int, error) {
	if !c.headerDone {
		c.headerDone = true
		return io.ReadFull(c.Conn, p)
	}
	return c.Conn.Read(p)
}
