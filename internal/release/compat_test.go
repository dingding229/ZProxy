package release

import "testing"

func TestCheckCompatibilityAndIsNewer(t *testing.T) {
	// 旧 manifest 缺失 protocol_version / min_master_version 视为兼容
	oldM := Manifest{Version: "0.0.1"}
	if ok, reason := CheckCompatibility(oldM, 1, "0.0.1"); !ok {
		t.Fatalf("legacy manifest should be compatible, got reason=%q", reason)
	}

	// 协议版本不匹配 -> 不兼容
	badProto := Manifest{Version: "0.0.2", ProtocolVersion: 2}
	if ok, reason := CheckCompatibility(badProto, 1, "0.0.1"); ok || reason == "" {
		t.Fatalf("expected protocol mismatch incompatible, got ok=%v reason=%q", ok, reason)
	}

	// 主控版本低于 min_master_version -> 不兼容
	highMin := Manifest{Version: "0.0.2", ProtocolVersion: 1, MinMasterVersion: "0.2.0"}
	if ok, reason := CheckCompatibility(highMin, 1, "0.1.9"); ok || reason == "" {
		t.Fatalf("expected min_master_version incompatible, got ok=%v reason=%q", ok, reason)
	}
	if ok, reason := CheckCompatibility(highMin, 1, "0.2.0"); !ok {
		t.Fatalf("expected 0.2.0 compatible, got reason=%q", reason)
	}
	// dev / edge 构建不受 min_master_version 阻断
	if ok, reason := CheckCompatibility(highMin, 1, "edge-abc1234"); !ok {
		t.Fatalf("expected edge master compatible, got reason=%q", reason)
	}

	// 版本比较
	if !IsNewer("0.0.2", "0.0.1") || IsNewer("0.0.1", "0.0.2") || IsNewer("0.0.1", "v0.0.1") {
		t.Fatalf("IsNewer semver comparison failed")
	}
}
