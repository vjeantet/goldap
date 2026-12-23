package message

import (
	"bytes"
	"math"
	"testing"
)

func TestInt64Encoding(t *testing.T) {
	for _, test := range []struct {
		value int64
		want  []byte
	}{
		{0, []byte{0x00}},
		{127, []byte{0x7f}},
		{128, []byte{0x00, 0x80}},
		{255, []byte{0x00, 0xff}},
		{256, []byte{0x01, 0x00}},
		{32767, []byte{0x7f, 0xff}},
		{32768, []byte{0x00, 0x80, 0x00}},
		{math.MaxInt32, []byte{0x7f, 0xff, 0xff, 0xff}},
		{-1, []byte{0xff}},
		{-128, []byte{0x80}},
		{-129, []byte{0xff, 0x7f}},
	} {
		size := sizeInt64(test.value)
		if size != len(test.want) {
			t.Errorf("%d: got size %d, expected %d", test.value, size, len(test.want))
			continue
		}
		b := NewBytes(size, make([]byte, size))
		writeInt64(b, test.value)
		if !bytes.Equal(b.Bytes(), test.want) {
			t.Errorf("%d: got % x, expected % x", test.value, b.Bytes(), test.want)
		}
		if got, err := parseInt64(b.Bytes()); err != nil || got != test.value {
			t.Errorf("%d: read back as %d, %v", test.value, got, err)
		}
	}
}

// A response must carry the message ID of its request, also when the top bit
// of the first byte of that ID is set.
func TestMessageIDRoundTrip(t *testing.T) {
	for _, id := range []int{1, 127, 128, 255, 256, 32768, 40000, math.MaxInt32} {
		m := NewLDAPMessageWithProtocolOp(DelResponse{})
		m.SetMessageID(id)
		data, err := m.Write()
		if err != nil {
			t.Errorf("%d: write: %v", id, err)
			continue
		}
		got, err := ReadLDAPMessage(NewBytes(0, data.Bytes()))
		if err != nil {
			t.Errorf("%d: read: %v", id, err)
			continue
		}
		if got.MessageID().Int() != id {
			t.Errorf("message ID %d read back as %d", id, got.MessageID().Int())
		}
	}
}
