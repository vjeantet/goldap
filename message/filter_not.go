package message

import "fmt"

func (filterNot FilterNot) getFilterTag() int {
	return TagFilterNot
}

//             not             [2] Filter,
func (filterNot FilterNot) size() (size int) {
	size = filterNot.Filter.size()
	size += sizeTagAndLength(tagSequence, size)
	return
}

func (filterNot *FilterNot) readComponents(bytes *Bytes, depth int) (err error) {
	filterNot.Filter, err = readFilter(bytes, depth+1)
	if err != nil {
		err = LdapError{fmt.Sprintf("readComponents:\n%s", err.Error())}
		return
	}
	return
}

//             not             [2] Filter,
func (filterNot FilterNot) write(bytes *Bytes) (size int) {
	size = filterNot.Filter.write(bytes)
	size += bytes.WriteTagAndLength(classContextSpecific, isCompound, TagFilterNot, size)
	return
}

//             not             [2] Filter,
func readFilterNot(bytes *Bytes, depth int) (filternot FilterNot, err error) {
	err = bytes.ReadSubBytes(classContextSpecific, TagFilterNot, func(bytes *Bytes) error {
		return filternot.readComponents(bytes, depth)
	})
	if err != nil {
		err = LdapError{fmt.Sprintf("readFilterNot:\n%s", err.Error())}
		return
	}
	return
}
