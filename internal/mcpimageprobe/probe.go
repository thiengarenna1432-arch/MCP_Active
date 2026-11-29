package mcpimageprobe

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"image"
	_ "image/jpeg"
	_ "image/png"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/0xmarkhydra/codelocal/internal/mcpgateway"
	_ "github.com/deepteams/webp"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	maxDownloadBytes  int64 = 12 << 20
	maxImageDimension       = 10_000
	maxImagePixels    int64 = 20_000_000
	maxDownloadURL          = 8_192
)

type fileRef struct {
	fileID      string
	downloadURL string
	mimeType    string
}

type probeFailure struct {
	code    string
	message string
}

func (e *probeFailure) Error() string { return e.message }

type probeResult struct {
	OK                 bool   `json:"ok"`
	FileObjectReceived bool   `json:"fileObjectReceived"`
	Downloaded         bool   `json:"downloaded"`
	MIMEType           string `json:"mimeType"`
	DeclaredMIMEType   string `json:"declaredMimeType,omitempty"`
	ByteSize           int64  `json:"byteSize"`
	Width              int    `json:"width"`
	Height             int    `json:"height"`
	SHA256             string `json:"sha256"`
	DecodeOK           bool   `json:"decodeOK"`
	FailureCode        string `json:"failureCode,omitempty"`
}

func NewHandler() http.Handler {
	return newHandler(nil)
}

func newHandler(client *http.Client) http.Handler {
	if client == nil {
		client = safeDownloadClient()
	}

	server := mcp.NewServer(
		&mcp.Implementation{Name: "codelocal-image-probe", Version: "0.1.0"},
		nil,
	)
	server.AddTool(imageProbeTool(), func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		args := map[string]any{}
		if req != nil && req.Params != nil && len(req.Params.Arguments) > 0 {
			if err := json.Unmarshal(req.Params.Arguments, &args); err != nil {
				return result(map[string]any{
					"ok": false, "code": "invalid_arguments", "message": "The probe arguments are invalid.",
				}, true), nil
			}
		}

		ref, received, err := parseFileRef(args)
		if err != nil {
			return result(map[string]any{
				"ok": false, "fileObjectReceived": received, "downloaded": false,
				"decodeOK": false, "failureCode": "invalid_file_object",
				"message": "The file object is missing required fields or contains invalid values.",
			}, true), nil
		}

		data, err := downloadFile(ctx, client, ref.downloadURL)
		if err != nil {
			failure, ok := err.(*probeFailure)
			if !ok {
				failure = &probeFailure{code: "download_failed", message: "The image could not be downloaded safely."}
			}
			return result(map[string]any{
				"ok": true, "fileObjectReceived": true, "downloaded": false,
				"decodeOK": false, "failureCode": failure.code, "message": failure.message,
			}, false), nil
		}

		metadata := inspectImage(data, ref.mimeType)
		metadata.FileObjectReceived = true
		metadata.Downloaded = true
		metadata.OK = metadata.DecodeOK
		return result(metadata, false), nil
	})

	return mcpgateway.NewStandaloneStreamableMCPHandler(server)
}

func imageProbeTool() *mcp.Tool {
	fileSchema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"file_id":      map[string]any{"type": "string", "minLength": 1, "maxLength": 256, "description": "ChatGPT host-issued file ID."},
			"download_url": map[string]any{"type": "string", "minLength": 1, "maxLength": maxDownloadURL, "description": "ChatGPT host-issued temporary HTTPS download URL."},
			"mime_type":    map[string]any{"type": "string", "maxLength": 128, "description": "Optional MIME hint; the probe determines the actual MIME from the downloaded bytes."},
			"file_name":    map[string]any{"type": "string", "maxLength": 256, "description": "Optional original file name; not persisted or returned."},
		},
		"required":             []string{"file_id", "download_url"},
		"additionalProperties": false,
	}
	schema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"file": fileSchema,
		},
		"required":             []string{"file"},
		"additionalProperties": false,
	}
	readOnly, destructive, openWorld := true, false, true
	return &mcp.Tool{
		Name:        "image_probe",
		Title:       "Experimental image transport probe",
		Description: "Experimental, non-persistent diagnostic. Receives one ChatGPT file object, downloads at most 12 MiB into memory, checks actual MIME, byte size, dimensions, SHA-256 and full image decode status. It never writes Workspace files, creates MediaAssets, stores image bytes, or forwards image data through the Hub.",
		InputSchema: schema,
		Meta: mcp.Meta{
			"openai/fileParams": []string{"file"},
			"securitySchemes":   []map[string]any{{"type": "oauth2", "scopes": []string{"mcp:tools"}}},
		},
		Annotations: &mcp.ToolAnnotations{
			ReadOnlyHint:    readOnly,
			DestructiveHint: &destructive,
			OpenWorldHint:   &openWorld,
		},
	}
}

func parseFileRef(args map[string]any) (fileRef, bool, error) {
	raw, ok := args["file"].(map[string]any)
	if !ok {
		return fileRef{}, false, errors.New("file object missing")
	}
	read := func(key string) string {
		value, _ := raw[key].(string)
		return strings.TrimSpace(value)
	}
	ref := fileRef{
		fileID:      read("file_id"),
		downloadURL: read("download_url"),
		mimeType:    normalizeMIMEHint(read("mime_type")),
	}
	if ref.fileID == "" || len(ref.fileID) > 256 || ref.downloadURL == "" || len(ref.downloadURL) > maxDownloadURL {
		return fileRef{}, true, errors.New("file object fields invalid")
	}
	return ref, true, nil
}

func normalizeMIMEHint(value string) string {
	if len(value) > 128 {
		return ""
	}
	mediaType, _, err := mime.ParseMediaType(strings.TrimSpace(value))
	if err != nil {
		return ""
	}
	return strings.ToLower(mediaType)
}

func validateDownloadURL(raw string) (*url.URL, error) {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil || parsed.Fragment != "" {
		return nil, errors.New("invalid HTTPS download URL")
	}
	if port := parsed.Port(); port != "" && port != "443" {
		return nil, errors.New("download URL port is not allowed")
	}
	return parsed, nil
}

var blockedIPPrefixes = func() []netip.Prefix {
	raw := []string{
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
		"169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24",
		"192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24",
		"203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
		"64:ff9b::/96", "100::/64", "2001::/23", "2001:db8::/32",
		"2002::/16", "fc00::/7", "fe80::/10", "ff00::/8",
	}
	out := make([]netip.Prefix, 0, len(raw))
	for _, value := range raw {
		out = append(out, netip.MustParsePrefix(value))
	}
	return out
}()

func publicDownloadIP(ip net.IP) bool {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	addr = addr.Unmap()
	if !addr.IsGlobalUnicast() || addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsUnspecified() || addr.IsMulticast() {
		return false
	}
	for _, prefix := range blockedIPPrefixes {
		if prefix.Contains(addr) {
			return false
		}
	}
	return true
}

func safeDownloadClient() *http.Client {
	dialer := &net.Dialer{Timeout: 8 * time.Second, KeepAlive: 20 * time.Second}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	transport.DisableCompression = true
	transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, errors.New("invalid download host")
		}
		resolved, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil || len(resolved) == 0 {
			return nil, errors.New("download host could not be resolved")
		}
		for _, candidate := range resolved {
			if !publicDownloadIP(candidate.IP) {
				return nil, errors.New("download host is not public")
			}
		}
		var lastErr error
		for _, candidate := range resolved {
			conn, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(candidate.IP.String(), port))
			if dialErr == nil {
				return conn, nil
			}
			lastErr = dialErr
		}
		if lastErr == nil {
			lastErr = errors.New("download connection failed")
		}
		return nil, lastErr
	}

	return &http.Client{
		Timeout:   20 * time.Second,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return errors.New("too many redirects")
			}
			if _, err := validateDownloadURL(req.URL.String()); err != nil {
				return errors.New("redirect rejected")
			}
			return nil
		},
	}
}

func downloadFile(ctx context.Context, client *http.Client, rawURL string) ([]byte, error) {
	parsed, err := validateDownloadURL(rawURL)
	if err != nil {
		return nil, &probeFailure{code: "download_url_rejected", message: "The download URL was rejected by the probe security checks."}
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, parsed.String(), nil)
	if err != nil {
		return nil, &probeFailure{code: "download_failed", message: "The image could not be downloaded safely."}
	}
	request.Header.Set("Accept", "image/png,image/jpeg,image/webp")
	response, err := client.Do(request)
	if err != nil {
		return nil, &probeFailure{code: "download_failed", message: "The image could not be downloaded safely."}
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusUnauthorized || response.StatusCode == http.StatusForbidden ||
		response.StatusCode == http.StatusNotFound || response.StatusCode == http.StatusGone {
		return nil, &probeFailure{code: "file_unavailable", message: "The temporary file is unavailable or has expired."}
	}
	if response.StatusCode != http.StatusOK {
		return nil, &probeFailure{code: "download_failed", message: "The image host did not return a successful response."}
	}
	if response.ContentLength > maxDownloadBytes {
		return nil, &probeFailure{code: "file_too_large", message: "The image exceeds the 12 MiB probe limit."}
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, maxDownloadBytes+1))
	if err != nil {
		return nil, &probeFailure{code: "download_failed", message: "The image response could not be read completely."}
	}
	if int64(len(data)) > maxDownloadBytes {
		return nil, &probeFailure{code: "file_too_large", message: "The image exceeds the 12 MiB probe limit."}
	}
	if len(data) == 0 {
		return nil, &probeFailure{code: "empty_file", message: "The downloaded file is empty."}
	}
	return data, nil
}

func inspectImage(data []byte, declaredMIME string) probeResult {
	digest := sha256.Sum256(data)
	out := probeResult{
		Downloaded:       true,
		MIMEType:         http.DetectContentType(data),
		DeclaredMIMEType: declaredMIME,
		ByteSize:         int64(len(data)),
		SHA256:           hex.EncodeToString(digest[:]),
	}

	signatureMIME := sniffImageMIME(data)
	if signatureMIME == "" {
		out.FailureCode = "unsupported_media_type"
		return out
	}
	out.MIMEType = signatureMIME

	config, configFormat, err := image.DecodeConfig(bytes.NewReader(data))
	if err != nil {
		out.FailureCode = "decode_config_failed"
		return out
	}
	actualMIME := formatMIME(configFormat)
	if actualMIME == "" || actualMIME != signatureMIME {
		out.FailureCode = "mime_mismatch"
		return out
	}
	out.Width, out.Height = config.Width, config.Height
	if config.Width <= 0 || config.Height <= 0 ||
		config.Width > maxImageDimension || config.Height > maxImageDimension ||
		int64(config.Width)*int64(config.Height) > maxImagePixels {
		out.FailureCode = "dimensions_exceeded"
		return out
	}

	_, decodedFormat, err := image.Decode(bytes.NewReader(data))
	if err != nil {
		out.FailureCode = "decode_failed"
		return out
	}
	if decodedFormat != configFormat {
		out.FailureCode = "decoded_format_mismatch"
		return out
	}
	out.DecodeOK = true
	return out
}

func sniffImageMIME(data []byte) string {
	switch {
	case len(data) >= 8 && bytes.Equal(data[:8], []byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a}):
		return "image/png"
	case len(data) >= 3 && data[0] == 0xff && data[1] == 0xd8 && data[2] == 0xff:
		return "image/jpeg"
	case len(data) >= 12 && string(data[:4]) == "RIFF" && string(data[8:12]) == "WEBP":
		return "image/webp"
	default:
		return ""
	}
}

func formatMIME(format string) string {
	switch strings.ToLower(format) {
	case "png":
		return "image/png"
	case "jpeg":
		return "image/jpeg"
	case "webp":
		return "image/webp"
	default:
		return ""
	}
}

func result(value any, isError bool) *mcp.CallToolResult {
	raw, err := json.Marshal(value)
	if err != nil {
		raw = []byte(`{"ok":false,"code":"internal_error","message":"The probe could not format its result."}`)
		isError = true
	}
	return &mcp.CallToolResult{
		Content:           []mcp.Content{&mcp.TextContent{Text: string(raw)}},
		StructuredContent: value,
		IsError:           isError,
	}
}
