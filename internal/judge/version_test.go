package judge

import "testing"

func TestCompareVersions(t *testing.T) {
	for _, test := range []struct {
		a, b string
		want int
	}{
		{"8.5.62", "8.5.100", -1},
		{"8.5.100", "8.5.62", 1},
		{"115.0", "115.47.0", -1},
		{"11.6", "11.11", -1},
		{"3.0.11", "3.0.13", -1},
		{"1.4.0.0", "1.4.0.0", 0},
		{"10.0.22631", "10.0.22631", 0},
		{"v2.0.0", "2.0.0", 0},
	} {
		got, ok := compareVersions(test.a, test.b)
		if !ok || got != test.want {
			t.Errorf("compareVersions(%q, %q) = %d, %v; want %d, true", test.a, test.b, got, ok, test.want)
		}
	}
	if _, ok := compareVersions("", "1.0"); ok {
		t.Error("an empty version was comparable")
	}
}

func TestSameCycle(t *testing.T) {
	for _, test := range []struct {
		a, b string
		want bool
	}{
		{"8.5.62", "8.5.100", true},
		{"115.0", "115.47.0", true},
		{"1.4.0.0", "2.0.0", false},
		{"3.0.11", "3.0.12", true},
		{"2012", "2019", false},
	} {
		if got := sameCycle(test.a, test.b); got != test.want {
			t.Errorf("sameCycle(%q, %q) = %v, want %v", test.a, test.b, got, test.want)
		}
	}
}
