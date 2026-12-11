package judge

import (
	"regexp"
	"strconv"
	"strings"

	goversion "github.com/hashicorp/go-version"
)

// A version may carry a distro epoch ("2:1.0"). The epoch is compared first;
// an omitted epoch means zero. The rest of the version is a standard semantic
// version when possible, otherwise a numeric version with an optional vendor
// letter suffix ("1.0.2f"). Anything else is unreadable and the caller must
// review rather than order it.
var vendorVersion = regexp.MustCompile(`^[vV]?([0-9]+(?:\.[0-9]+)*)([A-Za-z])?$`)

// compareVersions compares versions segment by segment. It reports false when
// either side is outside the declared grammar, so a caller never gets a silent
// wrong order for an unsupported form.
func compareVersions(a, b string) (int, bool) {
	a, b = strings.TrimSpace(a), strings.TrimSpace(b)
	if a == "" || b == "" {
		return 0, false
	}
	aEpoch, aRest, aOK := splitEpoch(a)
	bEpoch, bRest, bOK := splitEpoch(b)
	if !aOK || !bOK {
		return 0, false
	}
	if aEpoch != bEpoch {
		if aEpoch < bEpoch {
			return -1, true
		}
		return 1, true
	}
	return compareBody(aRest, bRest)
}

// splitEpoch separates a leading numeric distro epoch. A colon anywhere else
// makes the version unreadable instead of being treated as a separator.
func splitEpoch(value string) (int64, string, bool) {
	colon := strings.IndexByte(value, ':')
	if colon < 0 {
		return 0, value, true
	}
	if colon == 0 || colon == len(value)-1 || strings.Contains(value[colon+1:], ":") {
		return 0, "", false
	}
	epoch, err := strconv.ParseInt(value[:colon], 10, 64)
	if err != nil {
		return 0, "", false
	}
	return epoch, value[colon+1:], true
}

func stripEpoch(value string) string {
	_, rest, ok := splitEpoch(value)
	if !ok {
		return value
	}
	return rest
}

// compareBody compares the part after an epoch. A standard semantic version
// uses the maintained parser; a numeric version with a single vendor letter
// uses the run comparator. Two different grammars are not ordered.
func compareBody(a, b string) (int, bool) {
	left, leftErr := goversion.NewSemver(a)
	right, rightErr := goversion.NewSemver(b)
	if leftErr == nil && rightErr == nil {
		return left.Compare(right), true
	}
	leftVendor, leftOK := parseVendorVersion(a)
	rightVendor, rightOK := parseVendorVersion(b)
	if !leftOK || !rightOK {
		return 0, false
	}
	return compareVendorVersions(leftVendor, rightVendor), true
}

type vendorVersionParts struct {
	numbers []string
	suffix  string
}

func parseVendorVersion(value string) (vendorVersionParts, bool) {
	match := vendorVersion.FindStringSubmatch(value)
	if match == nil {
		return vendorVersionParts{}, false
	}
	return vendorVersionParts{numbers: strings.Split(match[1], "."), suffix: match[2]}, true
}

func compareVendorVersions(a, b vendorVersionParts) int {
	for i := 0; i < len(a.numbers) && i < len(b.numbers); i++ {
		if order := compareNumber(a.numbers[i], b.numbers[i]); order != 0 {
			return order
		}
	}
	switch {
	case len(a.numbers) < len(b.numbers):
		return -1
	case len(a.numbers) > len(b.numbers):
		return 1
	}
	switch {
	case a.suffix == b.suffix:
		return 0
	case a.suffix == "":
		return -1
	case b.suffix == "":
		return 1
	default:
		return strings.Compare(strings.ToLower(a.suffix), strings.ToLower(b.suffix))
	}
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

// leadingMajor is the first number after an optional v and any distro epoch.
var leadingMajor = regexp.MustCompile(`^[vV]?(\d+)`)

// sameCycle reports whether two versions are patches of the same release, as
// 8.5.62 and 8.5.100 are, rather than different releases.
func sameCycle(a, b string) bool {
	left, right := leadingMajor.FindStringSubmatch(stripEpoch(a)), leadingMajor.FindStringSubmatch(stripEpoch(b))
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
