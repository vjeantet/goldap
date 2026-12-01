package message

import "fmt"

// maxFilterDepth bounds how deeply and, or and not filters may nest. The
// decoder recurses once per level, so without a bound a small message can
// exhaust the stack, and the error text it builds on the way out grows with
// the square of the depth.
const maxFilterDepth = 100

//
//        Filter ::= CHOICE {
//             and             [0] SET SIZE (1..MAX) OF filter Filter,
//             or              [1] SET SIZE (1..MAX) OF filter Filter,
//             not             [2] Filter,
//             equalityMatch   [3] AttributeValueAssertion,
//
//
//
//Sermersheim                 Standards Track                    [Page 57]
//
//
//RFC 4511                         LDAPv3                        June 2006
//
//
//             substrings      [4] SubstringFilter,
//             greaterOrEqual  [5] AttributeValueAssertion,
//             lessOrEqual     [6] AttributeValueAssertion,
//             present         [7] AttributeDescription,
//             approxMatch     [8] AttributeValueAssertion,
//             extensibleMatch [9] MatchingRuleAssertion,
//             ...  }

func readFilter(bytes *Bytes, depth int) (filter Filter, err error) {
	if depth > maxFilterDepth {
		err = LdapError{fmt.Sprintf("readFilter: filter nested deeper than %d levels", maxFilterDepth)}
		return
	}
	var tagAndLength TagAndLength
	tagAndLength, err = bytes.PreviewTagAndLength()
	if err != nil {
		err = LdapError{fmt.Sprintf("readFilter:\n%s", err.Error())}
		return
	}
	err = tagAndLength.ExpectClass(classContextSpecific)
	if err != nil {
		err = LdapError{fmt.Sprintf("readFilter:\n%s", err.Error())}
		return
	}
	switch tagAndLength.Tag {
	case TagFilterAnd:
		filter, err = readFilterAnd(bytes, depth)
	case TagFilterOr:
		filter, err = readFilterOr(bytes, depth)
	case TagFilterNot:
		filter, err = readFilterNot(bytes, depth)
	case TagFilterEqualityMatch:
		filter, err = readFilterEqualityMatch(bytes)
	case TagFilterSubstrings:
		filter, err = readFilterSubstrings(bytes)
	case TagFilterGreaterOrEqual:
		filter, err = readFilterGreaterOrEqual(bytes)
	case TagFilterLessOrEqual:
		filter, err = readFilterLessOrEqual(bytes)
	case TagFilterPresent:
		filter, err = readFilterPresent(bytes)
	case TagFilterApproxMatch:
		filter, err = readFilterApproxMatch(bytes)
	case TagFilterExtensibleMatch:
		filter, err = readFilterExtensibleMatch(bytes)
	default:
		err = LdapError{fmt.Sprintf("readFilter: invalid tag value %d for filter", tagAndLength.Tag)}
		return
	}
	if err != nil {
		err = LdapError{fmt.Sprintf("readFilter:\n%s", err.Error())}
		return
	}
	return
}
