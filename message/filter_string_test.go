package message

import (
	"runtime"
	"testing"
)

func TestFilterString(t *testing.T) {
	ava := AttributeValueAssertion{attributeDesc: "cn", assertionValue: "a"}
	substrings := func(substring Substring) Filter {
		return FilterSubstrings{type_: "cn", substrings: []Substring{substring}}
	}
	attribute, rule := AttributeDescription("cn"), MatchingRuleId("2.5.13.2")
	for _, test := range []struct {
		label  string
		filter Filter
		want   string
	}{
		{"present", FilterPresent("cn"), "(cn=*)"},
		{"equality", FilterEqualityMatch(ava), "(cn=a)"},
		{"greater or equal", FilterGreaterOrEqual(ava), "(cn>=a)"},
		{"less or equal", FilterLessOrEqual(ava), "(cn<=a)"},
		{"approx", FilterApproxMatch(ava), "(cn~=a)"},
		{"substring initial", substrings(SubstringInitial("a")), "(cn=a*)"},
		{"substring any", substrings(SubstringAny("a")), "(cn=*a*)"},
		{"substring final", substrings(SubstringFinal("a")), "(cn=*a)"},
		{"extensible attribute", FilterExtensibleMatch{type_: &attribute, matchValue: "a"}, "(cn:=a)"},
		{"extensible rule", FilterExtensibleMatch{matchingRule: &rule, matchValue: "a"}, "(:2.5.13.2:=a)"},
		{
			"extensible all fields",
			FilterExtensibleMatch{type_: &attribute, dnAttributes: true, matchingRule: &rule, matchValue: "a"},
			"(cn:dn:2.5.13.2:=a)",
		},
		{"and", FilterAnd{FilterPresent("cn"), FilterEqualityMatch(ava)}, "(&(cn=*)(cn=a))"},
		{"or", FilterOr{FilterPresent("cn"), FilterEqualityMatch(ava)}, "(|(cn=*)(cn=a))"},
		{"not", FilterNot{FilterPresent("cn")}, "(!(cn=*))"},
		{
			"nested",
			FilterAnd{FilterOr{FilterPresent("cn"), FilterNot{FilterEqualityMatch(ava)}}, FilterPresent("sn")},
			"(&(|(cn=*)(!(cn=a)))(sn=*))",
		},
	} {
		request := SearchRequest{filter: test.filter}
		if got := request.FilterString(); got != test.want {
			t.Errorf("%s: got %s, expected %s", test.label, got, test.want)
		}
	}
}

// FilterString runs on filters sent by clients, so its cost must stay
// proportional to their size. Built by concatenation, the string of this
// 40 kB filter took about 850 MB of allocations.
func TestFilterStringAllocatesLinearly(t *testing.T) {
	const children = 20000
	filter := make(FilterAnd, children)
	for i := range filter {
		filter[i] = FilterPresent("")
	}
	request := SearchRequest{filter: filter}

	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	str := request.FilterString()
	runtime.ReadMemStats(&after)

	// "(&" + children * "(=*)" + ")"
	if expected := 4*children + 3; len(str) != expected {
		t.Fatalf("got a string of %d bytes, expected %d", len(str), expected)
	}
	allocated := after.TotalAlloc - before.TotalAlloc
	if limit := uint64(16 * len(str)); allocated > limit {
		t.Errorf("FilterString allocated %d bytes for a string of %d bytes, expected at most %d", allocated, len(str), limit)
	}
}
