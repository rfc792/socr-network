package scanner

/*
#cgo CFLAGS: -O2 -Wall
#include "icmp_filter.h"
*/
import "C"

const (
	ICMPFilter = true
)

func StartScanner() error {
	if ICMPFilter {
	} else {
		// 직접 아이피 생성해서 보내야함!
	}
}
