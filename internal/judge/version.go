package judge

import (
	"regexp"
	"strings"
)

// parts splits a version into numeric and alphabetic runs. Separators such as
// dots and dashes are not parts.
var parts = regexp.MustCompile(`[0-9]+|[A-Za-z]+`)

// compareVersions compares versions segment by segment. It reports false when
// either side has nothing that can be compared.
func compareVersions(a, b string) (int, bool) {
	a = strings.TrimPrefix(strings.TrimPrefix(a, "v"), "V")
	b = strings.TrimPrefix(strings.TrimPrefix(b, "v"), "V")
	left := parts.FindAllString(a, -1)
	right := parts.FindAllString(b, -1)
	if len(left) == 0 || len(right) == 0 {
		return 0, false
	}
	for i := 0; i < len(left) && i < len(right); i++ {
		order := comparePart(left[i], right[i])
		if order != 0 {
			return order, true
		}
	}
	switch {
	case len(left) < len(right):
		return -1, true
	case len(left) > len(right):
		return 1, true
	}
	return 0, true
}

func comparePart(a, b string) int {
	aNumber, bNumber := isNumber(a), isNumber(b)
	switch {
	case aNumber && bNumber:
		return compareNumber(a, b)
	case aNumber:
		return -1
	case bNumber:
		return 1
	default:
		return strings.Compare(strings.ToLower(a), strings.ToLower(b))
	}
}

func isNumber(part string) bool {
	return part != "" && part[0] >= '0' && part[0] <= '9'
}

func compareNumber(a, b string) int {
	a = strings.TrimLeft(a, "0")
	b = strings.TrimLeft(b, "0")
	if len(a) != len(b) {
		if len(a) < len(b) {
			return -1
		}
		return 1
	}
	return strings.Compare(a, b)
}

// leadingMajor is the first number in a version.
var leadingMajor = regexp.MustCompile(`^[vV]?(\d+)`)

// sameCycle reports whether two versions are patches of the same release, as
// 8.5.62 and 8.5.100 are, rather than different releases.
func sameCycle(a, b string) bool {
	left, right := leadingMajor.FindStringSubmatch(a), leadingMajor.FindStringSubmatch(b)
	return left != nil && right != nil && left[1] == right[1]
}

// highestVersion returns the greater version. Unreadable versions lose to a
// readable one; two unreadable versions keep the first.
func highestVersion(a, b string) string {
	switch {
	case a == "":
		return b
	case b == "":
		return a
	}
	if order, ok := compareVersions(a, b); ok && order < 0 {
		return b
	}
	return a
}
