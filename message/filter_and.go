package message

import "fmt"

//             and             [0] SET SIZE (1..MAX) OF filter Filter,

func (filterAnd FilterAnd) getFilterTag() int {
	return TagFilterAnd
}

func (filterAnd FilterAnd) size() (size int) {
	for _, filter := range filterAnd {
		size += filter.size()
	}
	size += sizeTagAndLength(TagFilterAnd, size)
	return
}

func (filterAnd *FilterAnd) readComponents(bytes *Bytes, depth int) (err error) {
	count := 0
	for bytes.HasMoreData() {
		count++
		var filter Filter
		filter, err = readFilter(bytes, depth+1)
		if err != nil {
			err = LdapError{fmt.Sprintf("readComponents (filter %d):\n%s", count, err.Error())}
			return
		}
		*filterAnd = append(*filterAnd, filter)
	}
	if len(*filterAnd) == 0 {
		err = LdapError{"readComponents: expecting at least one Filter"}
		return
	}
	return
}

func (filterAnd FilterAnd) write(bytes *Bytes) (size int) {

	for i := len(filterAnd) - 1; i >= 0; i-- {
		size += filterAnd[i].write(bytes)
	}
	size += bytes.WriteTagAndLength(classContextSpecific, isCompound, TagFilterAnd, size)
	return
}

func readFilterAnd(bytes *Bytes, depth int) (filterand FilterAnd, err error) {
	err = bytes.ReadSubBytes(classContextSpecific, TagFilterAnd, func(bytes *Bytes) error {
		return filterand.readComponents(bytes, depth)
	})
	if err != nil {
		err = LdapError{fmt.Sprintf("readFilterAnd:\n%s", err.Error())}
		return
	}
	return
}
