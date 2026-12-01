package message

import (
	"strings"
	"testing"
)

// berHeader encodes a tag and a definite length.
func berHeader(tag byte, length int) []byte {
	switch {
	case length < 0x80:
		return []byte{tag, byte(length)}
	case length < 0x100:
		return []byte{tag, 0x81, byte(length)}
	case length < 0x10000:
		return []byte{tag, 0x82, byte(length >> 8), byte(length)}
	default:
		return []byte{tag, 0x83, byte(length >> 16), byte(length >> 8), byte(length)}
	}
}

func berTLV(tag byte, value []byte) []byte {
	return append(berHeader(tag, len(value)), value...)
}

// searchWithNestedFilter returns a SearchRequest message whose filter is the
// present filter (cn=*) wrapped in depth-1 filters of the given tag.
func searchWithNestedFilter(tag byte, depth int) Bytes {
	// Headers are computed from the inside out and written outermost first,
	// so building a deep filter takes linear time.
	inner := berTLV(0x87, []byte("cn"))
	var headers [][]byte
	size := len(inner)
	for i := 1; i < depth; i++ {
		header := berHeader(tag, size)
		headers = append(headers, header)
		size += len(header)
	}
	filter := make([]byte, 0, size)
	for i := len(headers) - 1; i >= 0; i-- {
		filter = append(filter, headers[i]...)
	}
	filter = append(filter, inner...)

	var request []byte
	request = append(request, 0x04, 0x00)                         // baseObject
	request = append(request, 0x0a, 0x01, 0x00, 0x0a, 0x01, 0x00) // scope, derefAliases
	request = append(request, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00) // sizeLimit, timeLimit
	request = append(request, 0x01, 0x01, 0x00)                   // typesOnly
	request = append(request, filter...)
	request = append(request, 0x30, 0x00) // attributes
	message := append([]byte{0x02, 0x01, 0x01}, berTLV(0x63, request)...)
	return Bytes{offset: 0, bytes: berTLV(0x30, message)}
}

func TestReadFilterDepthLimit(t *testing.T) {
	for _, test := range []struct {
		label string
		tag   byte
	}{
		{"and", 0xa0},
		{"or", 0xa1},
		{"not", 0xa2},
	} {
		bytes := searchWithNestedFilter(test.tag, 100)
		if _, err := ReadLDAPMessage(&bytes); err != nil {
			t.Errorf("%s: %d levels: unexpected error: %.200s", test.label, 100, err)
		}

		for _, depth := range []int{100 + 1, 1000000} {
			bytes = searchWithNestedFilter(test.tag, depth)
			_, err := ReadLDAPMessage(&bytes)
			if err == nil {
				t.Errorf("%s: %d levels: expected an error", test.label, depth)
			} else if !strings.Contains(err.Error(), "filter nested deeper than") {
				t.Errorf("%s: %d levels: unexpected error: %.200s", test.label, depth, err)
			}
		}
	}
}
