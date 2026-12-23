package message

import (
	"reflect"
	"testing"
)

// TestIntegerEncoding verifies the BER encoding of INTEGER values (X.690 8.3.2, 8.3.3):
// minimal big-endian two's complement, with a leading 0x00 if the highest bit
// of the first byte is set (e.g. 128 = 0x00 0x80, not 0x80 = -128).
func TestIntegerEncoding(t *testing.T) {
	testData := []struct {
		value    int64
		expected []byte
	}{
		{0, []byte{0x00}},
		{127, []byte{0x7f}},
		{128, []byte{0x00, 0x80}},
		{255, []byte{0x00, 0xff}},
		{256, []byte{0x01, 0x00}},
		{32767, []byte{0x7f, 0xff}},
		{32768, []byte{0x00, 0x80, 0x00}},
		{2147483647, []byte{0x7f, 0xff, 0xff, 0xff}},
		{-1, []byte{0xff}},
		{-128, []byte{0x80}},
		{-129, []byte{0xff, 0x7f}},
		{-2147483648, []byte{0x80, 0x00, 0x00, 0x00}},
	}

	for _, test := range testData {
		if size := sizeInt64(test.value); size != len(test.expected) {
			t.Errorf("sizeInt64(%d) = %d, expected %d", test.value, size, len(test.expected))
		}

		b := Bytes{bytes: make([]byte, len(test.expected)), offset: len(test.expected)}
		if size := writeInt64(&b, test.value); size != len(test.expected) {
			t.Errorf("writeInt64(%d) wrote %d bytes, expected %d", test.value, size, len(test.expected))
		}
		if b.offset != 0 {
			t.Errorf("writeInt64(%d) left offset %d, expected 0", test.value, b.offset)
		}
		if !reflect.DeepEqual(b.bytes, test.expected) {
			t.Errorf("writeInt64(%d) = % x, expected % x", test.value, b.bytes, test.expected)
		}

		value, err := parseInt64(test.expected)
		if err != nil {
			t.Errorf("parseInt64(% x) failed: %s", test.expected, err)
		} else if value != test.value {
			t.Errorf("parseInt64(% x) = %d, expected %d", test.expected, value, test.value)
		}
	}
}

// TestMessageID128 verifies that a message with an ID >= 128 (first byte with
// the highest bit set) is written with the required leading 0x00 byte.
func TestMessageID128(t *testing.T) {
	sr := SearchResultDone{}
	sr.SetResultCode(0)
	msg := NewLDAPMessageWithProtocolOp(&sr)
	msg.SetMessageID(128)

	bytes, err := msg.Write()
	if err != nil {
		t.Fatalf("Write() failed: %s", err)
	}
	expected := []byte{0x30, 0x0d, 0x02, 0x02, 0x00, 0x80, 0x65, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00}
	if !reflect.DeepEqual(bytes.getBytes(), expected) {
		t.Errorf("message ID 128 encoded as:\nGOT:      % x\nEXPECTED: % x", bytes.getBytes(), expected)
	}
}
