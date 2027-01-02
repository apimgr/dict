package backup

import "testing"

func TestSizeTarget(t *testing.T) {
	tests := []struct {
		name        string
		value       string
		volumeTotal int64
		want        int64
		wantErr     bool
	}{
		{name: "disabled", value: "false", want: 0},
		{name: "bare megabytes", value: "2048", want: 2048 << 20},
		{name: "gigabytes", value: "2GB", want: 2 << 30},
		{name: "reject unlisted binary unit", value: "2GiB", wantErr: true},
		{name: "percentage", value: "10%", volumeTotal: 1 << 30, want: 1 << 30 / 10},
		{name: "bad percentage", value: "101%", volumeTotal: 1 << 30, wantErr: true},
		{name: "unknown volume", value: "10%", wantErr: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := SizeTarget(test.value, test.volumeTotal)
			if (err != nil) != test.wantErr || err == nil && got != test.want {
				t.Fatalf("SizeTarget(%q) = %d, %v; want %d, error %v", test.value, got, err, test.want, test.wantErr)
			}
		})
	}
}
