package vu

import (
	"encoding/binary"
	"testing"
)

// gen2V2Array builds one RecordArray: type, record size, record count, payload.
func gen2V2Array(recordType byte, recordSize, count uint16, payload []byte) []byte {
	buf := make([]byte, 5+len(payload))
	buf[0] = recordType
	binary.BigEndian.PutUint16(buf[1:3], recordSize)
	binary.BigEndian.PutUint16(buf[3:5], count)
	copy(buf[5:], payload)
	return buf
}

// The signature array closes the transfer value. Real vehicle units encode it
// as type 0x07 or 0x08; both must be recognised, and the signature must always
// be the last element, so sizing can never run past it.
func TestSizeOfTechnicalDataGen2V2_SignatureArrayType(t *testing.T) {
	for _, sigType := range []byte{0x07, 0x08} {
		value := []byte{}
		value = append(value, gen2V2Array(0x01, 124, 1, make([]byte, 124))...)
		value = append(value, gen2V2Array(0x02, 28, 1, make([]byte, 28))...)
		value = append(value, gen2V2Array(0x03, 28, 1, make([]byte, 28))...)
		value = append(value, gen2V2Array(0x04, 252, 1, make([]byte, 252))...)
		value = append(value, gen2V2Array(0x05, 20, 0, nil)...)
		value = append(value, gen2V2Array(0x06, 5, 0, nil)...)
		value = append(value, gen2V2Array(sigType, 64, 1, make([]byte, 64))...)

		total, sigSize, err := sizeOfTechnicalDataGen2V2(value)
		if err != nil {
			t.Fatalf("signature array type 0x%02x: %v", sigType, err)
		}
		if total != len(value) {
			t.Fatalf("signature array type 0x%02x: total %d, value %d", sigType, total, len(value))
		}
		if sigSize != 5+64 {
			t.Fatalf("signature array type 0x%02x: signature size %d, want %d", sigType, sigSize, 5+64)
		}
	}
}

// An array of signature type that does not end the value is data, not the
// signature: sizing must keep walking rather than truncate the record.
func TestSizeOfTechnicalDataGen2V2_SignatureTypeArrayMidValueIsData(t *testing.T) {
	value := []byte{}
	value = append(value, gen2V2Array(0x01, 124, 1, make([]byte, 124))...)
	value = append(value, gen2V2Array(0x02, 28, 1, make([]byte, 28))...)
	value = append(value, gen2V2Array(0x03, 28, 1, make([]byte, 28))...)
	value = append(value, gen2V2Array(0x04, 252, 1, make([]byte, 252))...)
	value = append(value, gen2V2Array(0x08, 4, 1, make([]byte, 4))...)
	value = append(value, gen2V2Array(0x07, 64, 1, make([]byte, 64))...)

	total, sigSize, err := sizeOfTechnicalDataGen2V2(value)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if total != len(value) || sigSize != 5+64 {
		t.Fatalf("total %d value %d sigSize %d", total, len(value), sigSize)
	}
}
