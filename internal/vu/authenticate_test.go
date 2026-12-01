package vu

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestUnwrapGen2SignatureRecordArray(t *testing.T) {
	signature := make([]byte, 5+64)
	signature[0] = 0x08
	binary.BigEndian.PutUint16(signature[1:3], 64)
	binary.BigEndian.PutUint16(signature[3:5], 1)
	for i := 5; i < len(signature); i++ {
		signature[i] = byte(i)
	}

	got, err := unwrapGen2SignatureRecordArray(signature)
	if err != nil {
		t.Fatalf("unwrapGen2SignatureRecordArray returned error: %v", err)
	}
	if len(got) != 64 {
		t.Fatalf("signature length = %d, want 64", len(got))
	}
	if !bytes.Equal(got, signature[5:]) {
		t.Fatal("unwrapped signature does not match RecordArray payload")
	}
}

func TestUnwrapTechnicalDataGen2V2SignatureRecordArray(t *testing.T) {
	signature := make([]byte, 5+64)
	signature[0] = 0x07
	binary.BigEndian.PutUint16(signature[1:3], 64)
	binary.BigEndian.PutUint16(signature[3:5], 1)
	got, err := unwrapGen2SignatureRecordArray(signature)
	if err != nil {
		t.Fatalf("Technical Data Gen2 V2 signature array was rejected: %v", err)
	}
	if len(got) != 64 {
		t.Fatalf("signature length = %d, want 64", len(got))
	}
}

func TestUnwrapGen2SignatureRecordArrayRejectsInvalidHeaders(t *testing.T) {
	tests := []struct {
		name string
		data []byte
	}{
		{name: "truncated", data: []byte{0x08, 0x00}},
		{name: "wrong record type", data: []byte{0x07, 0x00, 0x40, 0x00, 0x01}},
		{name: "wrong record count", data: []byte{0x08, 0x00, 0x40, 0x00, 0x02}},
		{name: "length mismatch", data: []byte{0x08, 0x00, 0x40, 0x00, 0x01, 0x01}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := unwrapGen2SignatureRecordArray(test.data); err == nil {
				t.Fatal("expected invalid signature RecordArray to be rejected")
			}
		})
	}
}

func TestGen2OverviewSignedDataExcludesCertificateArrays(t *testing.T) {
	var data []byte
	appendCertificate := func(recordType byte, payload []byte) {
		data = append(data, recordType, byte(len(payload)>>8), byte(len(payload)), 0x00, 0x01)
		data = append(data, payload...)
	}
	appendCertificate(0x01, []byte{1, 2, 3, 4})
	appendCertificate(0x02, []byte{5, 6, 7, 8, 9})
	signed := []byte{10, 11, 12, 13}
	data = append(data, signed...)

	got, err := gen2OverviewSignedData(data)
	if err != nil {
		t.Fatalf("gen2OverviewSignedData returned error: %v", err)
	}
	if !bytes.Equal(got, signed) {
		t.Fatalf("signed data = %v, want %v", got, signed)
	}
}
