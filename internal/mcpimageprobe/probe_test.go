package mcpimageprobe

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"hash/crc32"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func encodedTestImage(t *testing.T, format string) []byte {
	t.Helper()
	source := image.NewRGBA(image.Rect(0, 0, 5, 3))
	source.Set(1, 1, color.RGBA{R: 200, G: 20, B: 40, A: 255})
	var buffer bytes.Buffer
	var err error
	switch format {
	case "png":
		err = png.Encode(&buffer, source)
	case "jpeg":
		err = jpeg.Encode(&buffer, source, &jpeg.Options{Quality: 85})
	default:
		t.Fatalf("unsupported test format %q", format)
	}
	if err != nil {
		t.Fatal(err)
	}
	return buffer.Bytes()
}

func callProbe(t *testing.T, handler http.Handler, args map[string]any) (*mcp.CallToolResult, error) {
	t.Helper()
	server := newTestMCPHTTPServer(t, handler)
	client := mcp.NewClient(&mcp.Implementation{Name: "image-probe-test-client", Version: "1"}, nil)
	session, err := client.Connect(context.Background(), &mcp.StreamableClientTransport{Endpoint: server.URL}, nil)
	if err != nil {
		return nil, err
	}
	defer session.Close()
	return session.CallTool(context.Background(), &mcp.CallToolParams{Name: "image_probe", Arguments: args})
}

func newTestMCPHTTPServer(t *testing.T, handler http.Handler) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	return server
}

func TestImageProbeAdvertisesFileParamsAndDecodesRealMCPObject(t *testing.T) {
	for _, format := range []string{"png", "jpeg"} {
		t.Run(format, func(t *testing.T) {
			data := encodedTestImage(t, format)
			transport := roundTripFunc(func(request *http.Request) (*http.Response, error) {
				if request.URL.Host != "files.example.test" || request.URL.Query().Get("signature") != "do-not-return" {
					t.Fatalf("request did not use the supplied temporary URL")
				}
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Length": []string{strconv.Itoa(len(data))}},
					Body:       io.NopCloser(bytes.NewReader(data)),
					Request:    request,
				}, nil
			})
			handler := newHandler(&http.Client{Transport: transport})

			probeServer := newTestMCPHTTPServer(t, handler)
			client := mcp.NewClient(&mcp.Implementation{Name: "image-probe-schema-test", Version: "1"}, nil)
			session, err := client.Connect(context.Background(), &mcp.StreamableClientTransport{Endpoint: probeServer.URL}, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer session.Close()

			listed, err := session.ListTools(context.Background(), nil)
			if err != nil {
				t.Fatal(err)
			}
			if len(listed.Tools) != 1 || listed.Tools[0].Name != "image_probe" {
				t.Fatalf("probe tool list = %#v", listed.Tools)
			}
			meta := listed.Tools[0].Meta
			fileParams, ok := meta["openai/fileParams"].([]any)
			if !ok || len(fileParams) != 1 || fileParams[0] != "file" {
				t.Fatalf("openai/fileParams metadata = %#v", meta["openai/fileParams"])
			}
			securitySchemes, ok := meta["securitySchemes"].([]any)
			if !ok || len(securitySchemes) != 1 {
				t.Fatalf("OAuth security schemes metadata = %#v", meta["securitySchemes"])
			}
			schemaJSON, err := json.Marshal(listed.Tools[0].InputSchema)
			if err != nil {
				t.Fatalf("marshal input schema: %v", err)
			}

			var schema map[string]any
			if err := json.Unmarshal(schemaJSON, &schema); err != nil {
				t.Fatalf("unmarshal input schema: %v", err)
			}
			properties := schema["properties"].(map[string]any)
			fileSchema := properties["file"].(map[string]any)
			required := fileSchema["required"].([]any)
			if len(required) != 2 || required[0] != "file_id" || required[1] != "download_url" {
				t.Fatalf("file schema required = %#v", required)
			}

			result, err := session.CallTool(context.Background(), &mcp.CallToolParams{
				Name: "image_probe",
				Arguments: map[string]any{
					"file": map[string]any{
						"file_id":      "host-file-123",
						"download_url": "https://files.example.test/upload?id=host-file-123&signature=do-not-return",
						"mime_type":    "image/" + format,
						"file_name":    "uploaded." + format,
					},
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			if result.IsError {
				t.Fatalf("probe returned error: %#v", result.Content)
			}
			fields, ok := result.StructuredContent.(map[string]any)
			if !ok {
				t.Fatalf("structured response = %#v", result.StructuredContent)
			}
			actualMIME := "image/" + format
			if format == "jpeg" {
				actualMIME = "image/jpeg"
			}
			if fields["fileObjectReceived"] != true || fields["downloaded"] != true || fields["decodeOK"] != true ||
				fields["mimeType"] != actualMIME || fields["width"] != float64(5) || fields["height"] != float64(3) {
				t.Fatalf("unexpected probe metadata: %#v", fields)
			}
			if fields["byteSize"] != float64(len(data)) {
				t.Fatalf("byteSize = %#v, want %d", fields["byteSize"], len(data))
			}
			digest := sha256.Sum256(data)
			if fields["sha256"] != hex.EncodeToString(digest[:]) {
				t.Fatalf("SHA-256 mismatch: %#v", fields["sha256"])
			}
			serialized := string(result.Content[0].(*mcp.TextContent).Text)
			if strings.Contains(serialized, "do-not-return") || strings.Contains(serialized, "files.example.test") || strings.Contains(serialized, "host-file-123") {
				t.Fatalf("probe result leaked file reference: %s", serialized)
			}
		})
	}
}

func TestImageProbeSeparatesFileObjectReceiptFromDownloadFailure(t *testing.T) {
	result, err := callProbe(t, newHandler(&http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		t.Fatal("invalid URL must be rejected before a request is sent")
		return nil, nil
	})}), map[string]any{
		"file": map[string]any{
			"file_id":      "received-file-1",
			"download_url": "http://files.example.test/image.png?signature=never-return",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	fields, ok := result.StructuredContent.(map[string]any)
	if !ok {
		t.Fatalf("structured response = %#v", result.StructuredContent)
	}
	if fields["fileObjectReceived"] != true || fields["downloaded"] != false ||
		fields["failureCode"] != "download_url_rejected" {
		t.Fatalf("file receipt and download status were not distinguished: %#v", fields)
	}
	serialized := result.Content[0].(*mcp.TextContent).Text
	if strings.Contains(serialized, "never-return") || strings.Contains(serialized, "files.example.test") {
		t.Fatalf("probe leaked signed URL: %s", serialized)
	}
}

func TestImageProbeDoesNotTrustMagicBytes(t *testing.T) {
	corrupt := append([]byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a}, []byte("not-a-real-png")...)
	metadata := inspectImage(corrupt, "image/png")
	if metadata.DecodeOK {
		t.Fatal("signature-only payload must not pass full image decoding")
	}
	if metadata.FailureCode != "decode_config_failed" && metadata.FailureCode != "decode_failed" {
		t.Fatalf("failureCode = %q", metadata.FailureCode)
	}
	if metadata.SHA256 == "" || metadata.ByteSize != int64(len(corrupt)) {
		t.Fatalf("raw payload metadata missing: %#v", metadata)
	}
}

func TestImageProbeReportsNonImageWithoutClaimingDecodeSuccess(t *testing.T) {
	metadata := inspectImage([]byte("not an image"), "text/plain")
	if metadata.DecodeOK || metadata.FailureCode != "unsupported_media_type" {
		t.Fatalf("unexpected non-image metadata: %#v", metadata)
	}
	if metadata.MIMEType == "" || metadata.SHA256 == "" {
		t.Fatalf("non-image actual MIME/hash missing: %#v", metadata)
	}
}

func TestImageProbeRejectsExcessiveDimensionsBeforeFullDecode(t *testing.T) {
	const width, height = uint32(5000), uint32(5000) // 25 million pixels; above the probe limit.
	ihdr := make([]byte, 13)
	binary.BigEndian.PutUint32(ihdr[0:4], width)
	binary.BigEndian.PutUint32(ihdr[4:8], height)
	ihdr[8], ihdr[9], ihdr[10], ihdr[11], ihdr[12] = 8, 6, 0, 0, 0

	crcInput := append([]byte("IHDR"), ihdr...)
	var chunkLength [4]byte
	binary.BigEndian.PutUint32(chunkLength[:], uint32(len(ihdr)))
	var chunkCRC [4]byte
	binary.BigEndian.PutUint32(chunkCRC[:], crc32.ChecksumIEEE(crcInput))

	data := append([]byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a}, chunkLength[:]...)
	data = append(data, crcInput...)
	data = append(data, chunkCRC[:]...)

	metadata := inspectImage(data, "image/png")
	if metadata.DecodeOK || metadata.FailureCode != "dimensions_exceeded" {
		t.Fatalf("unexpected excessive-dimension result: %#v", metadata)
	}
	if metadata.Width != int(width) || metadata.Height != int(height) {
		t.Fatalf("DecodeConfig dimensions = %dx%d, want %dx%d", metadata.Width, metadata.Height, width, height)
	}
}

func TestImageProbeRejectsOversizedResponseWithoutReadingBody(t *testing.T) {
	body := &countingReader{reader: strings.NewReader("body-must-not-be-read")}
	transport := roundTripFunc(func(request *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode:    http.StatusOK,
			Header:        make(http.Header),
			ContentLength: maxDownloadBytes + 1,
			Body:          io.NopCloser(body),
			Request:       request,
		}, nil
	})
	_, err := downloadFile(context.Background(), &http.Client{Transport: transport}, "https://files.example.test/file")
	failure, ok := err.(*probeFailure)
	if !ok || failure.code != "file_too_large" {
		t.Fatalf("error = %#v, want file_too_large", err)
	}
	if body.reads != 0 {
		t.Fatalf("oversized body was read %d times", body.reads)
	}
}

func TestImageProbeSanitizesExpiredURLFailure(t *testing.T) {
	transport := roundTripFunc(func(request *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusGone,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader("signed url expired")),
			Request:    request,
		}, nil
	})
	_, err := downloadFile(context.Background(), &http.Client{Transport: transport}, "https://files.example.test/file?signature=private-token")
	if err == nil || strings.Contains(err.Error(), "private-token") || strings.Contains(err.Error(), "files.example.test") {
		t.Fatalf("unsafe download error: %v", err)
	}
	failure := err.(*probeFailure)
	if failure.code != "file_unavailable" {
		t.Fatalf("failure code = %q", failure.code)
	}
}

func TestImageProbeExpiredFileResultNeverLeaksSignedURL(t *testing.T) {
	signedURL := "https://files.example.test/image.png?signature=private-probe-token"
	handler := newHandler(&http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusGone,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader("temporary file expired")),
			Request:    request,
		}, nil
	})})
	result, err := callProbe(t, handler, map[string]any{
		"file": map[string]any{"file_id": "expired-file", "download_url": signedURL},
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.IsError {
		t.Fatalf("expired host file should be returned as a controlled probe result: %#v", result.Content)
	}
	fields, ok := result.StructuredContent.(map[string]any)
	if !ok {
		t.Fatalf("structured response = %#v", result.StructuredContent)
	}
	if fields["fileObjectReceived"] != true || fields["downloaded"] != false ||
		fields["failureCode"] != "file_unavailable" {
		t.Fatalf("unexpected expired-file probe result: %#v", fields)
	}
	serialized := result.Content[0].(*mcp.TextContent).Text
	for _, secret := range []string{"private-probe-token", "files.example.test", "expired-file"} {
		if strings.Contains(serialized, secret) {
			t.Fatalf("probe result leaked sensitive file reference %q: %s", secret, serialized)
		}
	}
}

func TestImageProbeRejectsUnsafeURLAndIPAddresses(t *testing.T) {
	for _, raw := range []string{
		"http://files.example.test/image.png",
		"https://user:password@files.example.test/image.png",
		"https://files.example.test:8443/image.png",
		"https://files.example.test/image.png#fragment",
	} {
		if _, err := validateDownloadURL(raw); err == nil {
			t.Fatalf("expected URL to be rejected: %q", raw)
		}
	}
	for _, raw := range []string{"127.0.0.1", "10.0.0.1", "100.64.0.1", "169.254.1.1", "192.0.2.10", "2001:db8::1", "::1"} {
		if publicDownloadIP(net.ParseIP(raw)) {
			t.Fatalf("IP %q should not be considered public", raw)
		}
	}
	if !publicDownloadIP(net.ParseIP("1.1.1.1")) {
		t.Fatal("public IP should be accepted")
	}
}

func TestImageProbeMissingFileObjectIsControlled(t *testing.T) {
	result, err := callProbe(t, newHandler(&http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		t.Fatal("transport must not be called when file object is missing")
		return nil, nil
	})}), map[string]any{})
	if err != nil {
		t.Fatal(err)
	}
	if !result.IsError {
		t.Fatal("missing file object should be a controlled tool error")
	}
}

type countingReader struct {
	reader io.Reader
	reads  int
}

func (r *countingReader) Read(buffer []byte) (int, error) {
	r.reads++
	return r.reader.Read(buffer)
}
