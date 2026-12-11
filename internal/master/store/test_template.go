package store

import (
	"context"
	"flag"
	"os"
	"path/filepath"
	"sync"
)

var (
	testTemplateOnce  sync.Once
	testTemplateBytes []byte
	testTemplateErr   error
)

// maybeInitFromTestTemplate 仅在 `go test` 运行且目标文件尚不存在时，
// 复制一次已预跑完所有迁移的模板库字节到 path，避免每个用例重复执行 40+ 个 DDL 迁移。
// 生产二进制中 没有 test.v 标志（不引入 testing 包），零影响。
func maybeInitFromTestTemplate(path string) (bool, error) {
	if flag.Lookup("test.v") == nil || path == "" || path == ":memory:" {
		return false, nil
	}
	if _, err := os.Stat(path); err == nil {
		// 文件已存在（例如迁移升级测试、恢复测试或重开旧库），走完整迁移路径
		return false, nil
	} else if !os.IsNotExist(err) {
		return false, nil
	}

	testTemplateOnce.Do(func() {
		dir, err := os.MkdirTemp("", "zproxy-store-tmpl-*")
		if err != nil {
			testTemplateErr = err
			return
		}
		defer os.RemoveAll(dir)

		tmplPath := filepath.Join(dir, "template.db")
		st, err := openRaw(context.Background(), tmplPath, true)
		if err != nil {
			testTemplateErr = err
			return
		}
		// 将 WAL 刷回主库文件并切回 DELETE 模式，保证仅复制单文件即包含完整 schema 与 goose_db_version
		_, _ = st.DB.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`)
		_, _ = st.DB.Exec(`PRAGMA journal_mode=DELETE`)
		if cerr := st.Close(); cerr != nil {
			testTemplateErr = cerr
			return
		}
		testTemplateBytes, testTemplateErr = os.ReadFile(tmplPath)
	})
	if testTemplateErr != nil || len(testTemplateBytes) == 0 {
		return false, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return false, err
	}
	if err := os.WriteFile(path, testTemplateBytes, 0o600); err != nil {
		return false, err
	}
	return true, nil
}
