package message

import (
	"strings"
	"testing"
)

// Bytes come from the network before any bind: a malformed message must be
// reported as an error, never as a panic.
func TestMalformedMessagesReturnAnError(t *testing.T) {
	for _, test := range []struct {
		label string
		bytes string
	}{
		{"no data", ""},
		{"empty message", "\x30\x00"},
		{"message without operation", "\x30\x03\x02\x01\x01"},
		{"empty search request", "\x30\x05\x02\x01\x01\x63\x00"},
		{"empty boolean in a control", "\x30\x0f\x02\x01\x01\x4a\x01x\xa0\x07\x30\x05\x04\x01a\x01\x00"},
		{"empty extensible match", searchWithFilter("\xa9\x00")},
		{"extensible match without value", searchWithFilter("\xa9\x04\x82\x02cn")},
		{"extensible match with an empty dnAttributes", searchWithFilter("\xa9\x09\x82\x02cn\x83\x01a\x84\x00")},
		{"bind response without result code", "\x30\x05\x02\x01\x01\x61\x00"},
		{"extended response without result code", "\x30\x05\x02\x01\x01\x78\x00"},
	} {
		t.Run(test.label, func(t *testing.T) {
			if _, err := ReadLDAPMessage(NewBytes(0, []byte(test.bytes))); err == nil {
				t.Error("expected an error")
			}
		})
	}
}

// dnAttributes is DEFAULT FALSE: clients leave it out.
func TestExtensibleMatchWithoutDnAttributes(t *testing.T) {
	message, err := ReadLDAPMessage(NewBytes(0, []byte(searchWithFilter("\xa9\x07\x82\x02cn\x83\x01a"))))
	if err != nil {
		t.Fatal(err)
	}
	request := message.ProtocolOp().(SearchRequest)
	filter, ok := request.Filter().(FilterExtensibleMatch)
	if !ok {
		t.Fatalf("got a %T, expected a FilterExtensibleMatch", request.Filter())
	}
	if filter.dnAttributes || filter.matchValue != "a" || *filter.type_ != "cn" {
		t.Errorf("unexpected filter %+v", filter)
	}
}

// searchWithFilter returns a SearchRequest message with an encoded filter.
func searchWithFilter(filter string) string {
	op := "\x04\x00\x0a\x01\x02\x0a\x01\x00\x02\x01\x00\x02\x01\x00\x01\x01\x00" + filter + "\x30\x00"
	op = "\x63" + string(rune(len(op))) + op
	return "\x30" + string(rune(len(op)+3)) + "\x02\x01\x01" + op
}

// FuzzReadLDAPMessage looks for panics, in the decoder and in what a server
// calls on a decoded message:
//
//	go test -fuzz FuzzReadLDAPMessage -fuzztime 5m ./message
func FuzzReadLDAPMessage(f *testing.F) {
	for _, filter := range []string{
		"\x87\x02cn",
		"\xa3\x07\x04\x02cn\x04\x01a",
		"\xa4\x0e\x04\x02cn\x30\x08\x80\x01a\x81\x01b\x82\x00",
		"\xa9\x07\x82\x02cn\x83\x01a",
		"\xa0\x0b\xa2\x04\x87\x02cn\xa1\x03\x87\x01a",
	} {
		f.Add([]byte(searchWithFilter(filter)))
	}
	f.Add([]byte("\x30\x17\x02\x01\x01\x60\x12\x02\x01\x03\x04\x04cn=x\xa3\x07\x04\x05PLAIN"))
	f.Add([]byte("\x30\x12\x02\x01\x01\x60\x0d\x02\x01\x03\x04\x04cn=x\x80\x02pw"))
	f.Add([]byte("\x30\x12\x02\x01\x01\x4a\x01x\xa0\x0a\x30\x08\x04\x01a\x01\x01\xff\x04\x00"))
	f.Add([]byte("\x30\x0c\x02\x01\x01\x61\x07\x0a\x01\x00\x04\x00\x04\x00"))
	f.Add([]byte("\x30\x11\x02\x01\x01\x78\x0c\x0a\x01\x00\x04\x00\x04\x00\x8a\x01a\x8b\x00"))
	f.Add([]byte("\x30\x08\x02\x01\x01\x77\x03\x80\x01a"))
	f.Add([]byte("\x30\x06\x02\x01\x02\x50\x01\x01"))

	f.Fuzz(func(t *testing.T, data []byte) {
		message, err := ReadLDAPMessage(NewBytes(0, data))
		if err != nil {
			return
		}
		if request, ok := message.ProtocolOp().(SearchRequest); ok {
			_ = strings.ToLower(request.FilterString())
		}
		if _, err := message.Write(); err != nil {
			t.Errorf("a decoded message cannot be written: %v", err)
		}
	})
}
