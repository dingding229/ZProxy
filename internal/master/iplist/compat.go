package iplist

import (
	"io"
	"net/netip"
	"net/url"

	"zproxy/internal/master/mod/ipcontrol"
)

// Deprecated: 使用 mod/ipcontrol。
type Fetcher = ipcontrol.Fetcher

// Deprecated: 使用 mod/ipcontrol。
const (
	FetchTimeout = ipcontrol.FetchTimeout
	MaxRedirects = ipcontrol.MaxRedirects
)

// Deprecated: 使用 mod/ipcontrol。
func RedactURL(raw string) string { return ipcontrol.RedactURL(raw) }

// Deprecated: 使用 mod/ipcontrol。
func ValidateFetchURL(raw string) (*url.URL, error) { return ipcontrol.ValidateFetchURL(raw) }

// Deprecated: 使用 mod/ipcontrol。
func DefaultFetcher() *Fetcher { return ipcontrol.DefaultFetcher() }

// Deprecated: 使用 mod/ipcontrol。
type V4Range = ipcontrol.V4Range

// Deprecated: 使用 mod/ipcontrol。
type V6Range = ipcontrol.V6Range

// Deprecated: 使用 mod/ipcontrol。
type BuiltList = ipcontrol.BuiltList

// Deprecated: 使用 mod/ipcontrol。
type CompiledList = ipcontrol.CompiledList

// Deprecated: 使用 mod/ipcontrol。
const (
	MaxPrefixesPerList = ipcontrol.MaxPrefixesPerList
	MaxPrefixesPerNode = ipcontrol.MaxPrefixesPerNode
	MaxFetchBytes      = ipcontrol.MaxFetchBytes
	MinV4PrefixBits    = ipcontrol.MinV4PrefixBits
	MinV6PrefixBits    = ipcontrol.MinV6PrefixBits
)

// Deprecated: 使用 mod/ipcontrol。
var (
	ErrTooManyPrefixes = ipcontrol.ErrTooManyPrefixes
	ErrEmptyList       = ipcontrol.ErrEmptyList
)

// Deprecated: 使用 mod/ipcontrol。
func BuildFromRanges(rawV4 [][2]uint32, rawV6 [][2][16]byte, maxPrefixes int) (*BuiltList, error) {
	return ipcontrol.BuildFromRanges(rawV4, rawV6, maxPrefixes)
}

// Deprecated: 使用 mod/ipcontrol。
func FormatCIDRText(v4, v6 []netip.Prefix) ([]byte, string) { return ipcontrol.FormatCIDRText(v4, v6) }

// Deprecated: 使用 mod/ipcontrol。
func ParseTextList(r io.Reader, maxBytes int64) (rawV4 [][2]uint32, rawV6 [][2][16]byte, err error) {
	return ipcontrol.ParseTextList(r, maxBytes)
}

// Deprecated: 使用 mod/ipcontrol。
func CompileFromPrefixes(v4, v6 []netip.Prefix) *CompiledList {
	return ipcontrol.CompileFromPrefixes(v4, v6)
}

// Deprecated: 使用 mod/ipcontrol。
func ParseCompiledList(body []byte) *CompiledList { return ipcontrol.ParseCompiledList(body) }

// Deprecated: 使用 mod/ipcontrol。
type FileStore = ipcontrol.FileStore

// Deprecated: 使用 mod/ipcontrol。
var (
	ErrCorruptedFile = ipcontrol.ErrCorruptedFile
)

// Deprecated: 使用 mod/ipcontrol。
func NewFileStore(dataDir string) *FileStore { return ipcontrol.NewFileStore(dataDir) }

// Deprecated: 使用 mod/ipcontrol。
func IsValidSHA256(sha string) bool { return ipcontrol.IsValidSHA256(sha) }
