package ipgeo

import (
	"sync"
	"testing"
)

// TestAudit4_M3_InfoConcurrentSwapDatasetNoRace 验证 M3：
// Info() 持有 dataset 引用计数，并发热更新/释放旧 dataset 时无数据竞争。
func TestAudit4_M3_InfoConcurrentSwapDatasetNoRace(t *testing.T) {
	s := &Service{
		cacheCapacity: 16,
		data:          &dataset{version: "v1"},
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 500; i++ {
			_ = s.Info()
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 200; i++ {
			s.swapDataset(&dataset{version: "v2"})
		}
	}()
	wg.Wait()
}
