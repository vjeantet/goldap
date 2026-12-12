package message

import "testing"

// The client chooses between a simple and a SASL bind, so the accessor of
// one kind must not panic when the request carries the other.
func TestBindRequestAuthenticationAccessors(t *testing.T) {
	for _, test := range []struct {
		label     string
		bytes     []byte
		choice    string
		simple    OCTETSTRING
		mechanism LDAPString
	}{
		{
			label: "sasl bind",
			bytes: []byte{
				0x30, 0x17, 0x02, 0x01, 0x01,
				0x60, 0x12, 0x02, 0x01, 0x03, 0x04, 0x04, 'c', 'n', '=', 'x',
				// sasl [3] SaslCredentials
				0xa3, 0x07, 0x04, 0x05, 'P', 'L', 'A', 'I', 'N',
			},
			choice:    "sasl",
			mechanism: "PLAIN",
		},
		{
			label: "simple bind",
			bytes: []byte{
				0x30, 0x12, 0x02, 0x01, 0x01,
				0x60, 0x0d, 0x02, 0x01, 0x03, 0x04, 0x04, 'c', 'n', '=', 'x',
				// simple [0] OCTET STRING
				0x80, 0x02, 'p', 'w',
			},
			choice: "simple",
			simple: "pw",
		},
	} {
		message, err := ReadLDAPMessage(NewBytes(0, test.bytes))
		if err != nil {
			t.Errorf("%s: unexpected error: %s", test.label, err)
			continue
		}
		request, ok := message.ProtocolOp().(BindRequest)
		if !ok {
			t.Errorf("%s: got a %T, expected a BindRequest", test.label, message.ProtocolOp())
			continue
		}
		if got := request.AuthenticationChoice(); got != test.choice {
			t.Errorf("%s: AuthenticationChoice: got %q, expected %q", test.label, got, test.choice)
		}
		if got := request.AuthenticationSimple(); got != test.simple {
			t.Errorf("%s: AuthenticationSimple: got %q, expected %q", test.label, got, test.simple)
		}
		if got := request.AuthenticationSasl().Mechanism(); got != test.mechanism {
			t.Errorf("%s: AuthenticationSasl: got mechanism %q, expected %q", test.label, got, test.mechanism)
		}
	}
}
