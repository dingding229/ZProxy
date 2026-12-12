package snell

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sync"

	"zproxy/internal/safego"
)

const (
	// AuditBaseUID 是 Snell 访问审计独立运行用户的保留 UID/GID 起点（不写入 /etc/passwd）。
	AuditBaseUID uint32 = 3000000000
	// AuditMarkPrefix 是 conntrack ct mark 的高 8 位魔数，低 16 位为持久化槽位号（1..65000）。
	AuditMarkPrefix uint32 = 0x5A000000
	auditMarkMask   uint32 = 0xFF000000
	auditSlotMask   uint32 = 0x0000FFFF
	maxAuditSlot    uint32 = 65000
)

// AuditSlot 保存单个 (inboundTag, userID) 的持久化审计身份信息。
type AuditSlot struct {
	Slot   uint32 `json:"slot"`
	UID    uint32 `json:"uid"`
	GID    uint32 `json:"gid"`
	CTMark uint32 `json:"ct_mark"`
	DNSIP  string `json:"dns_ip"`
}

func slotToAuditSlot(slot uint32) AuditSlot {
	return AuditSlot{
		Slot:   slot,
		UID:    AuditBaseUID + slot,
		GID:    AuditBaseUID + slot,
		CTMark: AuditMarkPrefix | (slot & auditSlotMask),
		DNSIP:  fmt.Sprintf("127.18.%d.%d", (slot>>8)&0xff, slot&0xff),
	}
}

// IsAuditDNSIP 判断目标 IP 是否属于 Snell 本地审计 DNS 网段（127.18.0.0/16）。
func IsAuditDNSIP(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	a := addr.Unmap()
	if a.Is4() {
		b := a.As4()
		return b[0] == 127 && b[1] == 18
	}
	return false
}

// SlotAllocator 为开启访问日志的 Snell (tag, userID) 持久化分配稳定槽位，避免 Agent 重启后 UID 漂移。
type SlotAllocator struct {
	path string

	mu       sync.Mutex
	byKey    map[string]uint32
	used     map[uint32]bool
	nextSlot uint32
}

type slotStoreFile struct {
	Slots map[string]uint32 `json:"slots"`
}

func NewSlotAllocator(dataDir string) *SlotAllocator {
	a := &SlotAllocator{
		byKey:    make(map[string]uint32),
		used:     make(map[uint32]bool),
		nextSlot: 1,
	}
	if dataDir != "" {
		a.path = filepath.Join(dataDir, "snell", "audit-slots.json")
		a.load()
	}
	return a
}

func slotKey(tag string, userID int64) string {
	return fmt.Sprintf("%s:%d", tag, userID)
}

func (a *SlotAllocator) load() {
	if a.path == "" {
		return
	}
	raw, err := os.ReadFile(a.path)
	if err != nil {
		return
	}
	var sf slotStoreFile
	if err := json.Unmarshal(raw, &sf); err != nil {
		return
	}
	for k, s := range sf.Slots {
		if s == 0 || s > maxAuditSlot || a.used[s] {
			continue
		}
		a.byKey[k] = s
		a.used[s] = true
		if s >= a.nextSlot {
			a.nextSlot = s + 1
		}
	}
}

func (a *SlotAllocator) saveLocked() error {
	if a.path == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(a.path), 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(slotStoreFile{Slots: a.byKey}, "", "  ")
	if err != nil {
		return err
	}
	if err := safego.WriteFileAtomicSync(a.path, raw, 0o600); err != nil {
		return err
	}
	return nil
}

// Allocate 返回 (tag, userID) 对应的稳定 AuditSlot；若尚未分配则分配新槽位并持久化。
// L06：落盘失败时撤销内存分配并报错，避免重启后身份映射漂移。
func (a *SlotAllocator) Allocate(tag string, userID int64) (AuditSlot, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	k := slotKey(tag, userID)
	if s, ok := a.byKey[k]; ok {
		return slotToAuditSlot(s), nil
	}
	prevNext := a.nextSlot
	for tries := uint32(0); tries < maxAuditSlot; tries++ {
		cand := a.nextSlot
		if cand == 0 || cand > maxAuditSlot {
			cand = 1
		}
		a.nextSlot = cand + 1
		if a.nextSlot > maxAuditSlot {
			a.nextSlot = 1
		}
		if !a.used[cand] {
			a.byKey[k] = cand
			a.used[cand] = true
			if err := a.saveLocked(); err != nil {
				delete(a.byKey, k)
				delete(a.used, cand)
				a.nextSlot = prevNext
				return AuditSlot{}, fmt.Errorf("snell audit: persist slot allocation: %w", err)
			}
			return slotToAuditSlot(cand), nil
		}
	}
	return AuditSlot{}, fmt.Errorf("snell audit: exhausted %d UID slots", maxAuditSlot)
}

// ReclaimUnused 安全回收不再在活跃集合中的历史槽位并落盘（L06）。
// 调用方须确保已关闭对应旧进程/DNS 代理并更新 nft 规则后再调用。
func (a *SlotAllocator) ReclaimUnused(activeKeys map[string]struct{}) (int, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	var removed map[string]uint32
	for k, s := range a.byKey {
		if _, alive := activeKeys[k]; !alive {
			if removed == nil {
				removed = make(map[string]uint32)
			}
			removed[k] = s
		}
	}
	if len(removed) == 0 {
		return 0, nil
	}
	for k, s := range removed {
		delete(a.byKey, k)
		delete(a.used, s)
	}
	if err := a.saveLocked(); err != nil {
		for k, s := range removed {
			a.byKey[k] = s
			a.used[s] = true
		}
		return 0, fmt.Errorf("snell audit: persist slot reclamation: %w", err)
	}
	return len(removed), nil
}
