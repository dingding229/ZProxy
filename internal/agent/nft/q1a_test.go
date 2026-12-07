package nft

import "testing"

func TestSanitizeCommentStripsBackslashAndSemicolon(t *testing.T) {
	got := sanitizeComment(`hy2-tag\;"` + "\n\r" + `ok`)
	want := "hy2-tagok"
	if got != want {
		t.Fatalf("sanitizeComment = %q, want %q", got, want)
	}
}
