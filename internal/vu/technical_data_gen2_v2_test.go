package vu

import (
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	vuv1 "github.com/way-platform/tachograph-go/proto/gen/go/wayplatform/connect/tachograph/vu/v1"
)

func TestTechnicalData_Gen2V2(t *testing.T) {
	// Discover all matching hexdump files
	hexdumpFiles, err := findHexdumpFiles(vuv1.TransferType_TECHNICAL_DATA_GEN2_V2)
	if err != nil {
		t.Fatalf("Failed to discover hexdump files: %v", err)
	}
	if len(hexdumpFiles) == 0 {
		t.Skip("No hexdump files found for TECHNICAL_DATA_GEN2_V2")
	}

	// Run subtest for each discovered file
	for _, hexdumpPath := range hexdumpFiles {
		// Use relative path from testdata as subtest name
		relPath := strings.TrimPrefix(hexdumpPath, "testdata/records/")
		testName := strings.TrimSuffix(relPath, ".data.hexdump")

		t.Run(testName, func(t *testing.T) {
			// Read hexdump
			data, err := readHexdump(hexdumpPath)
			if err != nil {
				t.Fatalf("Failed to read hexdump: %v", err)
			}

			// Unmarshal
			technicalData, err := unmarshalTechnicalDataGen2V2(data)
			if err != nil {
				t.Fatalf("Failed to unmarshal TechnicalData Gen2V2: %v", err)
			}
			if technicalData == nil {
				t.Fatal("Unmarshal returned nil")
			}

			// Golden JSON comparison
			goldenPath := goldenJSONPath(hexdumpPath)
			loadOrCreateGolden(t, technicalData, goldenPath)

			// Round-trip test - marshal
			marshalOpts := MarshalOptions{}
			marshaled, err := marshalOpts.MarshalTechnicalDataGen2V2(technicalData)
			if err != nil {
				t.Fatalf("Marshal failed: %v", err)
			}

			if diff := cmp.Diff(data, marshaled); diff != "" {
				t.Errorf("Binary round-trip mismatch (-want +got):\n%s", diff)
			}
		})
	}
}


// TestSizeOfTechnicalDataGen2V2SkipsAdditionalRecordArrays verifies that
// additional well-formed arrays are included in the signed data and are not
// mistaken for the trailing ECDSA signature RecordArray.
func TestSizeOfTechnicalDataGen2V2SkipsAdditionalRecordArrays(t *testing.T) {
	var value []byte
	appendArray := func(recordType byte, recordSize, count uint16) {
		value = append(value, recordType, byte(recordSize>>8), byte(recordSize), byte(count>>8), byte(count))
		value = append(value, make([]byte, int(recordSize)*int(count))...)
	}

	// Six arrays defined by the current Gen2 V2 model.
	for _, recordType := range []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06} {
		appendArray(recordType, 0, 0)
	}
	// Additional 9 x 87-byte array reported in real Gen2 V2 vehicle-unit files.
	appendArray(0x1f, 87, 9)
	// The actual signature is a separate 64-byte record in a RecordArray.
	appendArray(0x08, 64, 1)

	totalSize, signatureSize, err := sizeOfTechnicalDataGen2V2(value)
	if err != nil {
		t.Fatalf("sizeOfTechnicalDataGen2V2 returned error: %v", err)
	}
	if totalSize != len(value) {
		t.Fatalf("total size = %d, want %d", totalSize, len(value))
	}
	if signatureSize != 69 {
		t.Fatalf("signature size = %d, want 69", signatureSize)
	}
}
